//! The Hosted sandbox entry point for the shared bounded Wasm interpreter.

use clavenar_kernel_portable::cpio;
use clv_wasm::{
    DEFAULT_EXECUTION_STEPS, Error, Fuel, MAX_CALL_FRAMES, MAX_EXECUTION_STEPS, MAX_FUNCTIONS,
    MAX_IMPORTS, MAX_INSTRUCTIONS, MAX_LIVE_MEMORY_BYTES, MAX_LOCALS, MAX_MEMORY_PAGES,
    MAX_MODULE_BYTES, MAX_NESTING, MAX_OPERANDS, MAX_PARAMETERS, MAX_PREOPEN_FILES,
    MAX_STDIN_BYTES, MAX_STDOUT_BYTES, MAX_TYPES, Module, WASI_COMMAND_IMPORTS, WasiBindings,
    WasiInputFile,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;

fn read_bounded(path: &str, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "portable input exceeds its byte limit",
        ));
    }
    Ok(bytes)
}

fn integer_arguments(arguments: &[String]) -> Result<Vec<i32>, Error> {
    if arguments.len() > MAX_PARAMETERS {
        return Err(Error::ArgumentCount);
    }
    arguments
        .iter()
        .map(|value| value.parse().map_err(|_| Error::InvalidArgument))
        .collect()
}

fn fuel_option(arguments: &[String]) -> Result<(Fuel, &[String]), Error> {
    match arguments {
        [flag, allowance, remaining @ ..] if flag == "--fuel" => {
            let allowance = allowance.parse().map_err(|_| Error::InvalidArgument)?;
            Ok((Fuel::new(allowance)?, remaining))
        }
        _ => Ok((Fuel::new(DEFAULT_EXECUTION_STEPS)?, arguments)),
    }
}

fn import_approval_option(arguments: &[String]) -> Result<(Option<&str>, &[String]), Error> {
    match arguments {
        [flag, expected, remaining @ ..] if flag == "--wasi-imports-sha256" => {
            if expected.len() != 64
                || !expected
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(Error::InvalidArgument);
            }
            Ok((Some(expected), remaining))
        }
        _ => Ok((None, arguments)),
    }
}

fn command_import_output(module: &Module) -> Vec<u8> {
    let mut output = String::new();
    module
        .write_wasi_imports(&mut output)
        .expect("formatting into a String cannot fail");
    output.into_bytes()
}

fn preopened_files(archive: &[u8]) -> Result<Vec<WasiInputFile<'_>>, Error> {
    let mut files = Vec::new();
    cpio::scan_complete(archive, |entry| {
        if !entry.is_regular() || entry.links != 1 || files.len() == MAX_PREOPEN_FILES {
            return None;
        }
        files.push(WasiInputFile {
            name: entry.name,
            bytes: entry.contents,
        });
        Some(())
    })
    .ok_or(Error::InvalidArgument)?;
    Ok(files)
}

struct Outcome {
    status: u8,
    bytes: Vec<u8>,
}

fn run() -> Result<Outcome, Error> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let metadata = match arguments.as_slice() {
        [option] if option == "--limits" => Some(serde_json::json!({
            "instructions": MAX_INSTRUCTIONS,
            "memory_pages": MAX_MEMORY_PAGES,
            "live_memory_bytes": MAX_LIVE_MEMORY_BYTES,
        })),
        [option] if option == "--module-limits" => Some(serde_json::json!({
            "imports": MAX_IMPORTS,
            "functions": MAX_FUNCTIONS,
            "types": MAX_TYPES,
            "locals": MAX_LOCALS,
            "operands": MAX_OPERANDS,
            "control_blocks": MAX_NESTING,
            "call_frames": MAX_CALL_FRAMES,
        })),
        [option] if option == "--launch-limits" => Some(serde_json::json!({
            "module_bytes": MAX_MODULE_BYTES,
            "stdin_bytes": MAX_STDIN_BYTES,
            "default_fuel": DEFAULT_EXECUTION_STEPS,
            "max_fuel": MAX_EXECUTION_STEPS,
        })),
        [option] if option == "--wasi-command-imports" => {
            Some(serde_json::json!(WASI_COMMAND_IMPORTS))
        }
        _ => None,
    };
    if let Some(metadata) = metadata {
        return Ok(Outcome {
            status: 0,
            bytes: format!("{metadata}\n").into_bytes(),
        });
    }
    let (mut fuel, arguments) = fuel_option(&arguments)?;
    let (import_approval, arguments) = import_approval_option(arguments)?;
    let (module, arguments) = match arguments {
        [flag, remaining @ ..] if flag == "--module" => ("/module", remaining),
        _ => ("/input", arguments),
    };
    let Some((mode, values)) = arguments.split_first() else {
        return Err(Error::InvalidArgument);
    };
    let bytes = read_bounded(module, MAX_MODULE_BYTES).map_err(|_| Error::InvalidModule)?;
    let files_mode = matches!(mode.as_str(), "command-files" | "command-result-files");
    let input = match mode.as_str() {
        "run-stdin"
        | "run-stdio"
        | "command-stdin"
        | "command-result-stdin"
        | "command-files"
        | "command-result-files" => {
            if module != "/module" {
                return Err(Error::MissingStdin);
            }
            Some(read_bounded("/input", MAX_STDIN_BYTES).map_err(|_| Error::MissingStdin)?)
        }
        _ => None,
    };
    match mode.as_str() {
        "command-imports" if values.is_empty() && import_approval.is_none() => {
            let module = Module::parse_wasi_command(&bytes, WasiBindings::default())?;
            Ok(Outcome {
                status: 0,
                bytes: command_import_output(&module),
            })
        }
        "run" | "run-stdin" | "run-stdio" if import_approval.is_none() => {
            let mut capture = [0; MAX_STDOUT_BYTES];
            let stdout = (mode == "run-stdio").then_some(capture.as_mut_slice());
            let bindings = WasiBindings {
                stdin: input.is_some(),
                stdout: stdout.is_some(),
            };
            let module = Module::parse_with_wasi(&bytes, bindings)?;
            let (value, length) = module.run_i32_with_wasi(
                &integer_arguments(values)?,
                &mut fuel,
                input.as_deref(),
                stdout,
            )?;
            let mut bytes = value.to_le_bytes().to_vec();
            bytes.extend_from_slice(&capture[..length]);
            Ok(Outcome { status: 0, bytes })
        }
        "command"
        | "command-stdin"
        | "command-result"
        | "command-result-stdin"
        | "command-files"
        | "command-result-files" => {
            let arguments: Vec<_> = values.iter().map(|value| value.as_bytes()).collect();
            let bindings = WasiBindings {
                stdin: input.is_some() && !files_mode,
                stdout: true,
            };
            let module = Module::parse_wasi_command(&bytes, bindings)?;
            if let Some(expected) = import_approval {
                let observed = Sha256::digest(command_import_output(&module));
                if format!("{observed:x}") != expected {
                    return Err(Error::InvalidArgument);
                }
            }
            let mut stdout = [0; MAX_STDOUT_BYTES];
            let (status, length) = if files_mode {
                let files = preopened_files(input.as_deref().ok_or(Error::InvalidArgument)?)?;
                module.run_wasi_command_with_files(
                    &arguments,
                    &mut fuel,
                    None,
                    Some(&mut stdout),
                    &files,
                )?
            } else {
                module.run_wasi_command_with_args(
                    &arguments,
                    &mut fuel,
                    input.as_deref(),
                    Some(&mut stdout),
                )?
            };
            if matches!(
                mode.as_str(),
                "command-result" | "command-result-stdin" | "command-result-files"
            ) {
                let mut bytes = status.to_le_bytes().to_vec();
                bytes.extend_from_slice(&stdout[..length]);
                return Ok(Outcome { status: 0, bytes });
            }
            let status = u8::try_from(status).map_err(|_| Error::InvalidArgument)?;
            Ok(Outcome {
                status,
                bytes: stdout[..length].to_vec(),
            })
        }
        _ => Err(Error::InvalidArgument),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(outcome) if io::stdout().lock().write_all(&outcome.bytes).is_ok() => {
            ExitCode::from(outcome.status)
        }
        Err(Error::FuelExhausted) => ExitCode::from(2),
        Ok(_) | Err(_) => ExitCode::FAILURE,
    }
}
