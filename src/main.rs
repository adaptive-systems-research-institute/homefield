use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use homefield::{
    authority::{
        canonical::canonical_document,
        signatures::{LedgerKey, SignerList},
    },
    formats::{Kind, decode_signing_draft, parse_document, parse_document_as},
    ledger::{Checkpoint, HeadComparison, export_a9, export_ocsf, verify_ledger},
};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => {
            println!("homefield {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command, path] if command == "validate" || command == "canonicalize" => {
            run(command == "canonicalize", Path::new(path)).map(|()| ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        [command, root, socket] if command == "mcp-serve" => {
            run_mcp(Path::new(root), Path::new(socket)).map(|()| ExitCode::SUCCESS)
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
        _ => return usage(),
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
        "usage: homefield <validate|canonicalize> <file|->\n       \
         homefield ledger-export <a9|ocsf> <directory> <ledger-public-key>\n       \
         homefield ledger-verify <directory> <ledger-public-key> <initial-signers> <installer> [--head <hash> | --copy <directory>]"
    );
    #[cfg(unix)]
    eprintln!(
        "       homefield mcp-serve <installation> <socket>\n       \
         homefield mcp-connect <socket> <token-file> <service-uid>"
    );
    ExitCode::from(2)
}

#[cfg(unix)]
fn run_mcp(root: &Path, socket: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let schema = homefield::properties::first_estate::fact_schema()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(homefield::mcp::serve(root, socket, schema))?;
    Ok(())
}

#[cfg(unix)]
fn run_mcp_client(socket: &Path, token: &Path, uid: u32) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(homefield::mcp::connect(socket, token, uid));
    // Tokio's stdin reader may still be waiting in a blocking syscall when
    // the server closes its side. The stdio child can exit immediately.
    runtime.shutdown_background();
    result?;
    Ok(())
}

fn run_verify(
    directory: &Path,
    public_key: &Path,
    signers: &Path,
    installer: &OsStr,
    checkpoint: Checkpoint<'_>,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let key = LedgerKey::from_openssh(&fs::read_to_string(public_key)?)?;
    let list = parse_document_as(&fs::read_to_string(signers)?, Kind::Signers)?;
    let installer = installer
        .to_str()
        .ok_or("installer identity must be UTF-8")?;
    let signers = SignerList::verify_first(&list, installer, &key)?;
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

fn run(canonicalize: bool, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let input = if path == Path::new("-") {
        let mut text = String::new();
        io::stdin().lock().read_to_string(&mut text)?;
        text
    } else {
        fs::read_to_string(path)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?
    };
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
