#[cfg(target_os = "linux")]
pub(crate) mod defend;
#[cfg(feature = "l9")]
mod dispositions;
pub(crate) mod install;
mod owner;
mod report;
mod shadow;
mod threats;

#[cfg(target_os = "linux")]
pub(crate) use owner::now;

use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use crate::{
    authority::{
        canonical::canonical_document,
        signatures::{LedgerKey, SignerList},
    },
    formats::{Kind, decode_signing_draft, parse_document, parse_document_as},
    ledger::{Checkpoint, HeadComparison, export_a9, export_ocsf, verify_ledger},
};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

pub fn run() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => {
            println!("homefield {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command] if command == "--help" || command == "-h" => {
            usage();
            return ExitCode::SUCCESS;
        }
        #[cfg(target_os = "linux")]
        [command, root, options @ ..] if command == "up" => {
            defend::up(Path::new(root), options).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        [command, root] if command == "defend" => {
            defend::run(Path::new(root)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        [command, root, options @ ..] if command == "shield" => {
            defend::shield(Path::new(root), options).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        [command, root, target] if command == "undo" => {
            defend::undo(Path::new(root), target).map(|()| ExitCode::SUCCESS)
        }
        [command, args @ ..] if command == "threat-graph" => match threats::run(args) {
            Ok(true) => Ok(ExitCode::SUCCESS),
            Ok(false) => return usage(),
            Err(error) => Err(error),
        },
        [command, path] if command == "report" => {
            report::run(Path::new(path)).map(|()| ExitCode::SUCCESS)
        }
        [command, path] if command == "validate" || command == "canonicalize" => {
            run_format(command == "canonicalize", Path::new(path)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, manifest, owner, safety, socket] if command == "range-preflight" => {
            crate::range::run(
                Path::new(manifest),
                Path::new(owner),
                Path::new(safety),
                Path::new(socket),
            )
            .map(|()| ExitCode::SUCCESS)
        }
        [command, ..] if command == "range-preflight" => {
            Err(invalid("range preflight requires the manifest, owner receipt, safety receipt, and controller socket").into())
        }
        #[cfg(unix)]
        [command, socket] if command == "range-stop" => {
            crate::range::control::run_stop(Path::new(socket)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, scope, socket, operation, evidence] if command == "range-plexus-drill" => {
            operation.to_str().ok_or_else(|| invalid("expected a Plexus operation").into())
                .and_then(|operation| crate::range::plexus::run(
                    Path::new(scope), Path::new(socket), operation, Path::new(evidence),
                ))
                .map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, socket] if command == "range-environment" => {
            crate::range::safety::run_environment(Path::new(socket)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, socket] if command == "range-boundary-test" => {
            crate::range::safety::run_boundary_test(Path::new(socket)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, manifest, seed, socket] if command == "range-drill" => {
            match seed.to_str().and_then(|text| text.parse::<u64>().ok()) {
                Some(seed) => crate::range::safety::run_drill(
                    Path::new(manifest),
                    seed,
                    Path::new(socket),
                )
                .map(|()| ExitCode::SUCCESS),
                None => Err(invalid("range seed must be an unsigned 64-bit integer").into()),
            }
        }
        [command, seed, directory] if command == "range-build" || command == "range-exercise" => {
            match seed.to_str().and_then(|text| text.parse::<u64>().ok()) {
                Some(seed) => crate::range::seeded::run(
                    seed,
                    Path::new(directory),
                    command == "range-exercise",
                )
                .map(|()| ExitCode::SUCCESS),
                None => Err(invalid("range seed must be an unsigned 64-bit integer").into()),
            }
        }
        [command, capture, ledger, key, list, installer] if command == "range-telemetry" => {
            load_initial_signers(Path::new(key), Path::new(list), installer)
                .and_then(|signers| crate::range::telemetry::run(Path::new(capture), Path::new(ledger), &signers))
                .map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, root, socket] if command == "mcp-serve" => {
            run_mcp(Path::new(root), Path::new(socket), None).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, root, socket, flag, harness] if command == "mcp-serve" && flag == "--shadow" => {
            run_mcp(Path::new(root), Path::new(socket), Some(Path::new(harness)))
                .map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, socket, token, uid] if command == "mcp-connect" => {
            let Some(uid) = uid.to_str().and_then(|uid| uid.parse().ok()) else {
                return usage();
            };
            run_mcp_client(Path::new(socket), Path::new(token), uid).map(|()| ExitCode::SUCCESS)
        }
        [command, format, directory, public_key]
            if command == "ledger-export" && (format == "a9" || format == "ocsf") =>
        {
            run_export(
                format == "ocsf",
                Path::new(directory),
                Path::new(public_key),
            )
            .map(|()| ExitCode::SUCCESS)
        }
        [
            command,
            directory,
            public_key,
            signers,
            installer,
            options @ ..,
        ] if command == "ledger-verify" => {
            let checkpoint = match options {
                [] => Checkpoint::None,
                [flag, hash] if flag == "--head" && hash.to_str().is_some() => {
                    Checkpoint::Hash(hash.to_str().expect("validated checkpoint text"))
                }
                [flag, path] if flag == "--copy" => Checkpoint::Copy(Path::new(path)),
                _ => return usage(),
            };
            run_verify(
                Path::new(directory),
                Path::new(public_key),
                Path::new(signers),
                installer,
                checkpoint,
            )
        }
        [command, args @ ..] => match owner::dispatch(command, args) {
            Some(result) => result.map(|()| ExitCode::SUCCESS),
            None => return usage(),
        },
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("homefield: {error}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: homefield up <dir> --key <ssh-key> [--log <file>] [--keep <address>]... [--internal <network>]... [--decoy <file> | --no-decoy] [--yes]\n       \
         homefield defend <dir>\n       \
         homefield shield <dir> <cve|shield> | --list | --probe <cve|shield>\n       \
         homefield undo <dir> <address|shield|cve>\n       \
         homefield install <dir> <owner-public-key> <inventory-export>\n       \
         homefield bootstrap <dir> <signed-first-list>\n       \
         homefield map <dir> [inventory-export]\n       \
         homefield check <dir> [--active]\n       \
         homefield decide <dir> <request|-> [--active]\n       \
         homefield review <dir> <decision-hash>\n       \
         homefield answer <dir> <decision-hash> <signed-approval|->\n       \
         homefield resume-approval <dir> <decision-hash>\n       \
         homefield expire-approvals <dir>\n       \
         homefield approval-notices <dir> <approver-id>\n       \
         homefield activate <dir> <signed-policy> [--stage <report>] [--witnesses <request-list>]\n       \
         homefield shadow-stage <dir> <plan>\n       \
         homefield shadow-compare <dir> <report>\n       \
         homefield shadow-verify <dir> <artifact> <harness> <report>\n       \
         homefield range-preflight <manifest.json> <owner-receipt.json> <safety-receipt.json> <controller-socket>\n       \
         homefield range-stop <controller-socket>\n       \
         homefield range-environment <controller-socket>\n       \
         homefield range-boundary-test <controller-socket>\n       \
         homefield range-drill <manifest.json> <seed> <controller-socket>\n       \
         homefield range-plexus-drill <scope.json> <controller-socket> <operation> <evidence-directory>\n       \
         homefield range-build <seed> <new-directory>\n       \
         homefield range-exercise <seed> <new-directory>\n       \
         homefield range-telemetry <capture-directory> <ledger-directory> <ledger-public-key> <initial-signers> <installer>\n       \
         homefield grant <dir> <signed-grant> [loss-statement-file] [--witnesses <request-list>]\n       \
         homefield pause <dir> <restriction-id>\n       \
         homefield lift <dir> <signed-lift> [--witnesses <request-list>]\n       \
         homefield inspect <dir>\n       \
         homefield attach-signature <file|-> <signer-id> <signature-file>\n       \
         homefield <validate|canonicalize> <file|->\n       \
         homefield threat-graph build <sources-directory> <graph.json>\n       \
         homefield threat-graph exploited <graph.json> <product>\n       \
         homefield threat-graph explain <graph.json> <cve>\n       \
         homefield report <history.json|->\n       \
         homefield ledger-export <a9|ocsf> <directory> <ledger-public-key>\n       \
         homefield ledger-verify <directory> <ledger-public-key> <initial-signers> <installer> [--head <hash> | --copy <directory>]"
    );
    #[cfg(feature = "l8")]
    eprintln!("       homefield review-proposal <installation> <proposal-id> [--shadow]");
    #[cfg(all(unix, feature = "l10"))]
    eprintln!("       homefield tool-review <dir> <adapter-id> <tool>");
    #[cfg(unix)]
    eprintln!(
        "       homefield mcp-serve <installation> <socket> [--shadow <harness>]\n       \
         homefield mcp-connect <socket> <token-file> <service-uid>"
    );
    #[cfg(feature = "l1")]
    eprintln!(
        "       homefield promotion-check <dir> [<promotion-id> <observation>]\n       \
         homefield promotion-history <dir>"
    );
    #[cfg(feature = "l9")]
    eprintln!(
        "       homefield disposition-execute <dir> <decision-hash> <target>\n       \
         homefield disposition-draft <dir> <decision-hash> <person>\n       \
         homefield disposition-confirm <dir> <confirmation.json>\n       \
         homefield disposition-expire <dir>"
    );
    ExitCode::from(2)
}

#[cfg(unix)]
fn run_mcp(root: &Path, socket: &Path, harness: Option<&Path>) -> CliResult<()> {
    let schema = crate::properties::first_estate::fact_schema()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match harness {
        Some(path) => runtime.block_on(crate::mcp::serve_shadow(
            root,
            socket,
            schema,
            shadow::load(path)?,
        ))?,
        None => runtime.block_on(crate::mcp::serve(root, socket, schema))?,
    }
    Ok(())
}

#[cfg(unix)]
fn run_mcp_client(socket: &Path, token: &Path, uid: u32) -> CliResult<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(crate::mcp::connect(socket, token, uid));
    // Tokio's stdin reader may still be waiting in a blocking syscall when
    // the server closes its side. The stdio child can exit immediately.
    runtime.shutdown_background();
    result?;
    Ok(())
}

fn load_initial_signers(
    public_key: &Path,
    signers: &Path,
    installer: &OsStr,
) -> CliResult<SignerList> {
    let key = LedgerKey::from_openssh(&fs::read_to_string(public_key)?)?;
    let list = parse_document_as(&fs::read_to_string(signers)?, Kind::Signers)?;
    let installer = installer
        .to_str()
        .ok_or("installer identity must be UTF-8")?;
    Ok(SignerList::verify_first(&list, installer, &key)?)
}

fn run_verify(
    directory: &Path,
    public_key: &Path,
    signers: &Path,
    installer: &OsStr,
    checkpoint: Checkpoint<'_>,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let signers = load_initial_signers(public_key, signers, installer)?;
    let verified = verify_ledger(directory, &signers, checkpoint)?;
    println!(
        "Verified {} local records. Head {}.",
        verified.records,
        verified.head.as_deref().unwrap_or("null")
    );
    let exit = match verified.comparison {
        HeadComparison::Match => {
            println!("Head matches the independent checkpoint.");
            ExitCode::SUCCESS
        }
        HeadComparison::Unanchored => {
            println!("Suffix completeness cannot be established without an independent head.");
            ExitCode::SUCCESS
        }
        HeadComparison::CheckpointBehind { records } => {
            eprintln!(
                "Independent checkpoint covers {records} records. Suffix completeness cannot be established."
            );
            ExitCode::FAILURE
        }
        HeadComparison::LocalBehind { records } => {
            eprintln!(
                "Local ledger is missing {} suffix records from the verified copy.",
                records - verified.records
            );
            ExitCode::FAILURE
        }
        HeadComparison::HashAbsent => {
            eprintln!(
                "Independent head is absent from the valid local chain. The local suffix may be missing or the histories may differ."
            );
            ExitCode::FAILURE
        }
        HeadComparison::Diverged => {
            eprintln!("Local and independent chains verify individually and diverge.");
            ExitCode::FAILURE
        }
    };
    Ok(exit)
}

fn run_export(
    ocsf: bool,
    directory: &Path,
    public_key: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = LedgerKey::from_openssh(&fs::read_to_string(public_key)?)?;
    let output = io::stdout().lock();
    if ocsf {
        export_ocsf(directory, &key, |_| None, output)?;
    } else {
        export_a9(directory, &key, output)?;
    }
    Ok(())
}

fn read_input(path: &Path) -> io::Result<String> {
    if path == Path::new("-") {
        let mut text = String::new();
        io::stdin().lock().read_to_string(&mut text)?;
        Ok(text)
    } else {
        fs::read_to_string(path)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
    }
}

fn run_format(canonicalize: bool, path: &Path) -> CliResult<()> {
    let input = read_input(path)?;
    if canonicalize {
        let document = decode_signing_draft(&input)?;
        let canonical = canonical_document(&document)?;
        io::stdout().lock().write_all(canonical.as_bytes())?;
    } else {
        let document = parse_document(&input)?;
        println!("valid adf/0.1 {}", document.kind());
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
