mod input;
mod report;
mod validate;

#[cfg(test)]
mod tests;

use std::{env, fs, io, path::PathBuf, process::ExitCode};

use homefield::authority::canonical::sha256;
use input::{Bundle, Catalog, Receipts};
use serde::de::DeserializeOwned;

const USAGE: &str = "usage: behavior-catalog CATALOG.json BUNDLE.json [APPROVED-RECEIPTS.json]";

fn main() -> ExitCode {
    if let Err(error) = run() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run() -> Result<(), String> {
    let paths: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let (catalog, bundle, receipts) = match paths.as_slice() {
        [catalog, bundle] => (catalog, bundle, None),
        [catalog, bundle, receipts] => (catalog, bundle, Some(receipts)),
        _ => return Err(USAGE.into()),
    };

    let catalog = read(catalog, "catalog")?;
    let bundle = read(bundle, "bundle")?;
    let receipts = receipts.map(|path| read(path, "receipts")).transpose()?;
    let report = import(&catalog, &bundle, receipts.as_deref())?;
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &report).map_err(|error| error.to_string())?;
    use io::Write;
    writeln!(stdout).map_err(|error| error.to_string())
}

fn read(path: &PathBuf, kind: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("cannot read {kind}: {}", error.kind()))
}

fn parse<T: DeserializeOwned>(bytes: &[u8], kind: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|error| {
        format!(
            "invalid {kind} JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    })
}

fn import(
    catalog: &[u8],
    bundle: &[u8],
    receipts: Option<&[u8]>,
) -> Result<report::Report, String> {
    let definitions: Catalog = parse(catalog, "catalog")?;
    let observations: Bundle = parse(bundle, "bundle")?;
    let approvals: Option<Receipts> = receipts.map(|bytes| parse(bytes, "receipts")).transpose()?;
    validate::catalog(&definitions)?;
    validate::bundle(&definitions, &observations)?;
    validate::receipts(
        &observations,
        approvals.as_ref(),
        &sha256(catalog),
        &sha256(bundle),
    )?;
    Ok(report::build(definitions, observations, approvals))
}
