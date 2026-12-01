use crate::{fs, net, send_reply};
use clv_abi::{ReplyKind, RequestKind};

/// Evaluates a WebAssembly launch request and queues its typed reply.
pub fn reply_to_request(
    kind: RequestKind,
    bytes: &[u8],
    directory: Option<usize>,
) -> Option<usize> {
    match kind {
        RequestKind::Wasm => Some(reply_value(bytes)),
        RequestKind::WasmFile => Some(reply_from_file(directory, bytes)),
        _ => None,
    }
}

fn reply_value(module: &[u8]) -> usize {
    match clv_wasm::eval_i32(module) {
        Ok(value) => usize::from(!send_reply(ReplyKind::WasmValue, &value.to_le_bytes())),
        Err(error) => {
            let kind = if error == clv_wasm::Error::Trap {
                ReplyKind::WasmTrapped
            } else {
                ReplyKind::WasmRejected
            };
            send_reply(kind, &[]);
            1
        }
    }
}

fn reply_from_file(directory: Option<usize>, path: &[u8]) -> usize {
    // An extra byte keeps a longer file from being evaluated as a truncated module.
    let mut buffer = [0; clv_wasm::MAX_MODULE_BYTES + 1];
    let module = directory
        .and_then(|directory| fs::open_at(directory, path))
        .and_then(|handle| fs::read_and_close(handle, &mut buffer));
    let status = match module {
        Some(module) => reply_value(module),
        None => {
            send_reply(ReplyKind::ReadFailed, &[]);
            1
        }
    };
    net::erase_secret(&mut buffer);
    status
}
