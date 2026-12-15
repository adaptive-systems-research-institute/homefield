use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use homefield::{
    authority::{canonical::canonical_document, signatures::LedgerKey},
    formats::{decode_signing_draft, parse_document},
    ledger::{export_a9, export_ocsf},
};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("homefield {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [command, path] if command == "validate" || command == "canonicalize" => {
            match run(command == "canonicalize", Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("homefield: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command, format, directory, public_key]
            if command == "ledger-export" && (format == "a9" || format == "ocsf") =>
        {
            match run_export(
                format == "ocsf",
                Path::new(directory),
                Path::new(public_key),
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("homefield: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!(
                "usage: homefield <validate|canonicalize> <file|->\n       homefield ledger-export <a9|ocsf> <directory> <ledger-public-key>"
            );
            ExitCode::from(2)
        }
    }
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
