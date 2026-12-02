mod goals;
mod local;
mod protocol;

mod signals;

use goals::GoalId;
use protocol::{Operation, Reply};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: clavenard <serve|features> ABSOLUTE_RUNTIME_DIR
       clavenard goal ABSOLUTE_RUNTIME_DIR create NAME
       clavenard goal ABSOLUTE_RUNTIME_DIR <status|close> ID
       clavenard goal ABSOLUTE_RUNTIME_DIR list";

fn goal_operation(mut args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let action = args.next();
    let value = args.next().and_then(|value| value.into_string().ok());
    if action.as_deref() == Some("list".as_ref()) && value.is_none() && args.next().is_none() {
        return Ok(Operation::GoalList {});
    }
    let Some(value) = value.filter(|_| args.next().is_none()) else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    };
    match action.as_deref().and_then(|value| value.to_str()) {
        Some("create") => Ok(Operation::GoalCreate { name: value }),
        Some("status" | "close") => {
            let id = GoalId::try_from(value)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            Ok(if action.as_deref() == Some("close".as_ref()) {
                Operation::GoalClose { id }
            } else {
                Operation::GoalStatus { id }
            })
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    }
}

fn display(response: protocol::Response) -> io::Result<ExitCode> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &response)?;
    writeln!(output)?;
    Ok(if matches!(response.result, Reply::Error { .. }) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn run() -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    if command.as_deref() == Some("--help".as_ref()) && args.next().is_none() {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let runtime = args.next().map(PathBuf::from);
    let Some(runtime) = runtime else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    };
    let operation = match command.as_deref().and_then(|value| value.to_str()) {
        Some("serve") if args.next().is_none() => {
            local::serve(&runtime)?;
            return Ok(ExitCode::SUCCESS);
        }
        Some("features") if args.next().is_none() => Operation::Features {},
        Some("goal") => goal_operation(args)?,
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    };
    display(local::call(&runtime, operation)?)
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("clavenard: {error}");
        ExitCode::FAILURE
    })
}
