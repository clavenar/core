mod local;
mod protocol;

mod signals;

use protocol::{Operation, Reply};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: clavenard <serve|features> ABSOLUTE_RUNTIME_DIR";

fn run() -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some("--help".as_ref()) && args.next().is_none() {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let runtime = args.next().map(PathBuf::from);
    let Some(runtime) = runtime.filter(|_| args.next().is_none()) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    };
    match command.as_deref().and_then(|value| value.to_str()) {
        Some("serve") => {
            local::serve(&runtime)?;
            Ok(ExitCode::SUCCESS)
        }
        Some("features") => {
            let response = local::call(&runtime, Operation::Features {})?;
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &response)?;
            writeln!(output)?;
            Ok(if matches!(response.result, Reply::Error { .. }) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("clavenard: {error}");
        ExitCode::FAILURE
    })
}
