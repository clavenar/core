mod cgroup;
mod goals;
mod local;
mod protocol;

mod sandbox;
mod signals;

use goals::GoalId;
use protocol::{Operation, Reply};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: clavenard serve ABSOLUTE_RUNTIME_DIR [--sandbox PROFILE]
       clavenard features ABSOLUTE_RUNTIME_DIR
       clavenard goal ABSOLUTE_RUNTIME_DIR create NAME [--timeout-ms N]
       clavenard goal ABSOLUTE_RUNTIME_DIR <status|close|forget|start|cancel|result|usage> ID
       clavenard goal ABSOLUTE_RUNTIME_DIR list";

fn goal_operation(args: impl Iterator<Item = OsString>) -> io::Result<Operation> {
    let arguments = args
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "goal arguments must be UTF-8"))?;
    match arguments.as_slice() {
        [action] if action == "list" => Ok(Operation::GoalList {}),
        [action, name] if action == "create" => Ok(Operation::GoalCreate {
            name: name.clone(),
            timeout_ms: None,
        }),
        [action, name, flag, value] if action == "create" && flag == "--timeout-ms" => {
            let time = value.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "expected milliseconds")
            })?;
            Ok(Operation::GoalCreate {
                name: name.clone(),
                timeout_ms: Some(time),
            })
        }
        [action, value] => {
            let id = GoalId::try_from(value.clone())
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            match action.as_str() {
                "cancel" => Ok(Operation::GoalCancel { id }),
                "usage" => Ok(Operation::GoalUsage { id }),
                "result" => Ok(Operation::GoalResult { id }),
                "start" => Ok(Operation::GoalStart { id }),
                "status" => Ok(Operation::GoalStatus { id }),
                "close" => Ok(Operation::GoalClose { id }),
                "forget" => Ok(Operation::GoalForget { id }),
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            }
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
        Some("serve") => {
            let profile = match (args.next(), args.next(), args.next()) {
                (None, None, None) => None,
                (Some(flag), Some(path), None) if flag == "--sandbox" => Some(PathBuf::from(path)),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
            };
            local::serve(&runtime, profile.as_deref())?;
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
