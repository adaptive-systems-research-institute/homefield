use std::{
    env, fs,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

use homefield::formats::parse_document;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => {
            println!("homefield {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [command, path] if command == "validate" => match validate(Path::new(path)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("homefield: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: homefield validate <file|->");
            ExitCode::from(2)
        }
    }
}

fn validate(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let input = if path == Path::new("-") {
        let mut text = String::new();
        io::stdin().lock().read_to_string(&mut text)?;
        text
    } else {
        fs::read_to_string(path)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?
    };
    let document = parse_document(&input)?;
    println!("valid adf/0.1 {}", document.kind());
    Ok(())
}
