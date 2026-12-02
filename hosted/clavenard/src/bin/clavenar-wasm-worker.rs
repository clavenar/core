//! The Hosted sandbox entry point for the shared bounded Wasm interpreter.

use clv_wasm::{Error, MAX_MODULE_BYTES, MAX_PARAMETERS, Module};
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

fn run() -> Result<i32, Error> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let Some((mode, values)) = arguments.split_first() else {
        return Err(Error::InvalidArgument);
    };
    if mode != "run" {
        return Err(Error::InvalidArgument);
    }
    let bytes = read_bounded("/input", MAX_MODULE_BYTES).map_err(|_| Error::InvalidModule)?;
    Module::parse(&bytes)?.run_i32_with_args(&integer_arguments(values)?)
}

fn main() -> ExitCode {
    match run() {
        Ok(value) if io::stdout().lock().write_all(&value.to_le_bytes()).is_ok() => {
            ExitCode::SUCCESS
        }
        Ok(_) | Err(_) => ExitCode::FAILURE,
    }
}
