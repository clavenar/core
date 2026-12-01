use crate::{fs, net, send_reply};
use clv_abi::wasm::{Arguments, MAX_ARGUMENTS, MAX_FUEL, Metered};
use clv_abi::{ReplyKind, RequestKind};

const _: () = assert!(MAX_ARGUMENTS <= clv_wasm::MAX_PARAMETERS);
const DEFAULT_FUEL: usize = clv_wasm::MAX_EXECUTION_STEPS;
const _: () = assert!(MAX_FUEL as usize == DEFAULT_FUEL);

/// Evaluates a WebAssembly launch request and queues its typed reply.
pub fn reply_to_request(
    kind: RequestKind,
    bytes: &[u8],
    directory: Option<usize>,
) -> Option<usize> {
    match kind {
        RequestKind::Wasm => Some(reply_value(bytes, &[], DEFAULT_FUEL)),
        RequestKind::WasmFile => Some(reply_from_file(directory, bytes, &[], DEFAULT_FUEL)),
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
                    DEFAULT_FUEL,
                ))
            } else {
                Some(reply_value(input, arguments.values(), DEFAULT_FUEL))
            }
        }
        RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
            let Some((metered, input)) = Metered::decode(bytes) else {
                send_reply(ReplyKind::WasmRejected, &[]);
                return Some(1);
            };
            let arguments = metered.arguments.values();
            let fuel = usize::from(metered.fuel);
            if kind == RequestKind::WasmFileMetered {
                Some(reply_from_file(directory, input, arguments, fuel))
            } else {
                Some(reply_value(input, arguments, fuel))
            }
        }
        _ => None,
    }
}

fn reply_value(module: &[u8], arguments: &[i32], limit: usize) -> usize {
    let result = clv_wasm::Module::parse(module).and_then(|module| {
        let mut fuel = clv_wasm::Fuel::new(limit)?;
        module.run_i32_metered(arguments, &mut fuel)
    });
    match result {
        Ok(value) => usize::from(!send_reply(ReplyKind::WasmValue, &value.to_le_bytes())),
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

fn reply_from_file(directory: Option<usize>, path: &[u8], arguments: &[i32], fuel: usize) -> usize {
    // An extra byte keeps a longer file from being evaluated as a truncated module.
    let mut buffer = [0; clv_wasm::MAX_MODULE_BYTES + 1];
    let module = directory
        .and_then(|directory| fs::open_at(directory, path))
        .and_then(|handle| fs::read_and_close(handle, &mut buffer));
    let status = match module {
        Some(module) => reply_value(module, arguments, fuel),
        None => {
            send_reply(ReplyKind::ReadFailed, &[]);
            1
        }
    };
    net::erase_secret(&mut buffer);
    status
}
