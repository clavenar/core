use crate::{fs, net, send_reply};
use clv_abi::agent::SHA256_BYTES;
use clv_abi::wasm::{Arguments, MAX_ARGUMENTS, MAX_FUEL, MAX_STDOUT_BYTES, Metered, RESULT_BYTES};
use clv_abi::{FileReadError, MESSAGE_MAX_BYTES, ReplyKind, RequestKind};

const _: () = assert!(MAX_ARGUMENTS <= clv_wasm::MAX_PARAMETERS);
const DEFAULT_FUEL: usize = clv_wasm::MAX_EXECUTION_STEPS;
const _: () = assert!(MAX_FUEL as usize == DEFAULT_FUEL);
const _: () = assert!(MAX_STDOUT_BYTES == clv_wasm::MAX_STDOUT_BYTES);

#[derive(Clone, Copy)]
struct Evaluation {
    fuel: usize,
    capture_stdout: bool,
    expected_sha256: Option<[u8; SHA256_BYTES]>,
}

const DEFAULT: Evaluation = Evaluation {
    fuel: DEFAULT_FUEL,
    capture_stdout: false,
    expected_sha256: None,
};

/// Evaluates a WebAssembly launch request and queues its typed reply.
pub fn reply_to_request(
    kind: RequestKind,
    bytes: &[u8],
    directory: Option<usize>,
) -> Option<usize> {
    match kind {
        RequestKind::Wasm => Some(reply_value(bytes, &[], DEFAULT)),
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
                Some(reply_value(input, arguments.values(), DEFAULT))
            }
        }
        RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
            let Some((metered, input)) = Metered::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            let arguments = metered.arguments.values();
            let evaluation = Evaluation {
                fuel: usize::from(metered.fuel),
                capture_stdout: metered.capture_stdout,
                expected_sha256: metered.expected_sha256,
            };
            if kind == RequestKind::WasmFileMetered {
                Some(reply_from_file(directory, input, arguments, evaluation))
            } else if evaluation.expected_sha256.is_some() {
                send_reply(ReplyKind::WasmRejected, &[]);
                Some(1)
            } else {
                Some(reply_value(input, arguments, evaluation))
            }
        }
        _ => None,
    }
}

fn reply_value(module: &[u8], arguments: &[i32], evaluation: Evaluation) -> usize {
    let mut reply = [0; MESSAGE_MAX_BYTES];
    let result = clv_wasm::Fuel::new(evaluation.fuel).and_then(|mut fuel| {
        if evaluation.capture_stdout {
            clv_wasm::Module::parse_with_wasi_stdout(module)?.run_i32_with_stdout(
                arguments,
                &mut fuel,
                &mut reply[RESULT_BYTES..],
            )
        } else {
            clv_wasm::Module::parse(module)?
                .run_i32_metered(arguments, &mut fuel)
                .map(|value| (value, 0))
        }
    });
    match result {
        Ok((value, written)) => {
            let kind = if evaluation.capture_stdout {
                ReplyKind::WasmOutput
            } else {
                ReplyKind::WasmValue
            };
            reply[..RESULT_BYTES].copy_from_slice(&value.to_le_bytes());
            let sent = send_reply(kind, &reply[..RESULT_BYTES + written]);
            net::erase_secret(&mut reply);
            usize::from(!sent)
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
    evaluation: Evaluation,
) -> usize {
    // An extra byte keeps a longer file from being evaluated as a truncated module.
    let mut buffer = [0; clv_wasm::MAX_MODULE_BYTES + 1];
    let module = directory
        .and_then(|directory| fs::open_at(directory, path))
        .ok_or(FileReadError::Unavailable)
        .and_then(|handle| {
            if let Some(expected) = &evaluation.expected_sha256 {
                let result = fs::read_verified(handle, &mut buffer, expected);
                fs::close(handle);
                result
            } else {
                fs::read_and_close(handle, &mut buffer).ok_or(FileReadError::Unavailable)
            }
        });
    let status = match module {
        Ok(module) => reply_value(module, arguments, evaluation),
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
    status
}
