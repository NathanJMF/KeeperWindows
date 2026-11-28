//! Isolated subprocess binary running script-disabled HTML5 form extraction over JSON stdio.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    match keeper_transports::html_worker::run_worker_stdio(stdin.lock(), stdout.lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "keeper-html-worker error: {err}");
            ExitCode::FAILURE
        }
    }
}
