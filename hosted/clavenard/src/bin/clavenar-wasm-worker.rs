//! The Hosted sandbox entry point for the shared bounded Wasm interpreter.

use clv_wasm::{Error, Fuel, MAX_EXECUTION_STEPS, MAX_MODULE_BYTES, MAX_PARAMETERS, Module};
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
        _ => Ok((Fuel::new(MAX_EXECUTION_STEPS)?, arguments)),
    }
}

fn run() -> Result<i32, Error> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let (mut fuel, arguments) = fuel_option(&arguments)?;
    let Some((mode, values)) = arguments.split_first() else {
        return Err(Error::InvalidArgument);
    };
    if mode != "run" {
        return Err(Error::InvalidArgument);
    }
    let bytes = read_bounded("/input", MAX_MODULE_BYTES).map_err(|_| Error::InvalidModule)?;
    Module::parse(&bytes)?.run_i32_metered(&integer_arguments(values)?, &mut fuel)
}

fn main() -> ExitCode {
    match run() {
        Ok(value) if io::stdout().lock().write_all(&value.to_le_bytes()).is_ok() => {
            ExitCode::SUCCESS
        }
        Err(Error::FuelExhausted) => ExitCode::from(2),
        Ok(_) | Err(_) => ExitCode::FAILURE,
    }
}
