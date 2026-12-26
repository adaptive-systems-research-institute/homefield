#[cfg(not(all(target_os = "linux", target_env = "musl")))]
fn main() -> std::process::ExitCode {
    homefield::cli::run()
}

// musl may report only the currently mapped part of the initial stack.
// Cedar checks available stack space while decoding even shallow entities.
// Use a thread with a known stack size and keep Cedar's recursion checks.
#[cfg(all(target_os = "linux", target_env = "musl"))]
fn main() -> std::process::ExitCode {
    std::thread::Builder::new()
        .name("homefield-cli".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(homefield::cli::run)
        .expect("start Homefield CLI")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
