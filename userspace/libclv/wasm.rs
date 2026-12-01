use crate::{fs, net, send_reply};
use clv_abi::agent::SHA256_BYTES;
use clv_abi::wasm::{
    Arguments, CommandArguments, Entry, MAX_ARGUMENTS, MAX_COMMAND_ARGUMENT_BYTES,
    MAX_COMMAND_ARGUMENTS, MAX_FUEL, MAX_STDIN_BYTES, MAX_STDOUT_BYTES, Metered, RESULT_BYTES,
};
use clv_abi::{FileReadError, MESSAGE_MAX_BYTES, ReplyKind, RequestKind};

const _: () = assert!(MAX_ARGUMENTS <= clv_wasm::MAX_PARAMETERS);
const _: () = assert!(clv_abi::wasm::MAX_MODULE_BYTES == clv_wasm::MAX_MODULE_BYTES);
const _: () = assert!(MAX_COMMAND_ARGUMENTS == clv_wasm::MAX_COMMAND_ARGUMENTS);
const _: () = assert!(MAX_COMMAND_ARGUMENT_BYTES == clv_wasm::MAX_COMMAND_ARGUMENT_BYTES);
const DEFAULT_FUEL: usize = clv_wasm::MAX_EXECUTION_STEPS;
const _: () = assert!(MAX_FUEL as usize == DEFAULT_FUEL);
const _: () = assert!(MAX_STDOUT_BYTES == clv_wasm::MAX_STDOUT_BYTES);
const _: () = assert!(MAX_STDIN_BYTES == clv_wasm::MAX_STDIN_BYTES);

#[derive(Clone, Copy)]
struct Evaluation<'a> {
    fuel: usize,
    capture_stdout: bool,
    expected_sha256: Option<[u8; SHA256_BYTES]>,
    stdin_path: Option<&'a [u8]>,
    stdin_sha256: Option<[u8; SHA256_BYTES]>,
    command_arguments: Option<CommandArguments<'a>>,
}

const DEFAULT: Evaluation<'static> = Evaluation {
    fuel: DEFAULT_FUEL,
    capture_stdout: false,
    expected_sha256: None,
    stdin_path: None,
    stdin_sha256: None,
    command_arguments: None,
};

/// Evaluates a WebAssembly launch request and queues its typed reply.
pub fn reply_to_request(
    kind: RequestKind,
    bytes: &[u8],
    directory: Option<usize>,
) -> Option<usize> {
    match kind {
        RequestKind::Wasm => Some(reply_value(bytes, &[], DEFAULT, None)),
        RequestKind::WasmFile => Some(reply_from_file(directory, bytes, &[], DEFAULT)),
        RequestKind::WasmWithArgs | RequestKind::WasmFileWithArgs => {
            let Some((arguments, input)) = Arguments::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            if kind == RequestKind::WasmFileWithArgs {
                Some(reply_from_file(
                    directory,
                    input,
                    arguments.values(),
                    DEFAULT,
                ))
            } else {
                Some(reply_value(input, arguments.values(), DEFAULT, None))
            }
        }
        RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
            let Some((metered, input)) = Metered::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            let (arguments, command_arguments): (&[i32], _) = match &metered.entry {
                Entry::Function(arguments) => (arguments.values(), None),
                Entry::Command(arguments) => (&[], Some(*arguments)),
            };
            let evaluation = Evaluation {
                fuel: usize::from(metered.fuel),
                capture_stdout: metered.capture_stdout,
                expected_sha256: metered.expected_sha256,
                stdin_path: metered.stdin_path,
                stdin_sha256: metered.stdin_sha256,
                command_arguments,
            };
            if kind == RequestKind::WasmFileMetered {
                Some(reply_from_file(directory, input, arguments, evaluation))
            } else if evaluation.expected_sha256.is_some() || evaluation.stdin_path.is_some() {
                send_reply(ReplyKind::WasmRejected, &[]);
                Some(1)
            } else {
                Some(reply_value(input, arguments, evaluation, None))
            }
        }
        _ => None,
    }
}

fn reply_value(
    module: &[u8],
    arguments: &[i32],
    evaluation: Evaluation<'_>,
    stdin: Option<&[u8]>,
) -> usize {
    let mut reply = [0; MESSAGE_MAX_BYTES];
    let result = clv_wasm::Fuel::new(evaluation.fuel).and_then(|mut fuel| {
        let bindings = clv_wasm::WasiBindings {
            stdin: stdin.is_some(),
            stdout: evaluation.capture_stdout,
        };
        let stdout = evaluation
            .capture_stdout
            .then_some(&mut reply[RESULT_BYTES..]);
        if let Some(arguments) = evaluation.command_arguments {
            let (status, written) = clv_wasm::Module::parse_wasi_command(module, bindings)?
                .run_wasi_command_with_args(arguments.values(), &mut fuel, stdin, stdout)?;
            Ok((
                ReplyKind::WasiExited,
                status.to_le_bytes(),
                written,
                status != 0,
            ))
        } else {
            let (value, written) = clv_wasm::Module::parse_with_wasi(module, bindings)?
                .run_i32_with_wasi(arguments, &mut fuel, stdin, stdout)?;
            let kind = if evaluation.capture_stdout {
                ReplyKind::WasmOutput
            } else {
                ReplyKind::WasmValue
            };
            Ok((kind, value.to_le_bytes(), written, false))
        }
    });
    match result {
        Ok((kind, status, written, failed)) => {
            reply[..RESULT_BYTES].copy_from_slice(&status);
            let sent = send_reply(kind, &reply[..RESULT_BYTES + written]);
            net::erase_secret(&mut reply);
            usize::from(!sent || failed)
        }
        Err(error) => {
            let kind = match error {
                clv_wasm::Error::Trap => ReplyKind::WasmTrapped,
                clv_wasm::Error::FuelExhausted => ReplyKind::WasmFuelExhausted,
                _ => ReplyKind::WasmRejected,
            };
            send_reply(kind, &[]);
            1
        }
    }
}

fn reply_from_file(
    directory: Option<usize>,
    path: &[u8],
    arguments: &[i32],
    evaluation: Evaluation<'_>,
) -> usize {
    // An extra byte keeps a longer file from being evaluated as a truncated module.
    let mut buffer = [0; clv_wasm::MAX_MODULE_BYTES + 1];
    let mut input_buffer = [0; MAX_STDIN_BYTES + 1];
    let module = read_granted_file(
        directory,
        path,
        &mut buffer,
        evaluation.expected_sha256.as_ref(),
        fs::read_verified,
    );
    let status = match module {
        Ok(module) => {
            let input = evaluation
                .stdin_path
                .map(|path| {
                    let bytes = read_granted_file(
                        directory,
                        path,
                        &mut input_buffer,
                        evaluation.stdin_sha256.as_ref(),
                        fs::read_verified_wasi_stdin,
                    )?;
                    (bytes.len() <= MAX_STDIN_BYTES)
                        .then_some(bytes)
                        .ok_or(FileReadError::Unavailable)
                })
                .transpose();
            match input {
                Ok(stdin) => reply_value(module, arguments, evaluation, stdin),
                Err(_) => {
                    send_reply(ReplyKind::WasmInputFailed, &[]);
                    1
                }
            }
        }
        Err(error) => {
            let reply = if error == FileReadError::DigestMismatch {
                ReplyKind::WasmDigestMismatch
            } else {
                ReplyKind::ReadFailed
            };
            send_reply(reply, &[]);
            1
        }
    };
    net::erase_secret(&mut buffer);
    net::erase_secret(&mut input_buffer);
    status
}

fn read_granted_file<'a>(
    directory: Option<usize>,
    path: &[u8],
    buffer: &'a mut [u8],
    digest: Option<&[u8; SHA256_BYTES]>,
    verify: impl FnOnce(usize, &'a mut [u8], &[u8; SHA256_BYTES]) -> Result<&'a [u8], FileReadError>,
) -> Result<&'a [u8], FileReadError> {
    let handle = directory
        .and_then(|directory| fs::open_at(directory, path))
        .ok_or(FileReadError::Unavailable)?;
    let result = match digest {
        Some(expected) => verify(handle, buffer, expected),
        None => fs::read_with_options(handle, buffer, false),
    };
    fs::close(handle);
    result
}
