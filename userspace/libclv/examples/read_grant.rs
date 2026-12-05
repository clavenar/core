#![no_std]
#![no_main]

use clv::{LaunchRequest, agent, bridge, net};
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{ABI_COMPATIBILITY_BASELINE, GrantKind, MESSAGE_MAX_BYTES, ReplyKind, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, handle: usize, grant: usize, second: usize) -> ! {
    if !clv::supports_abi_version(ABI_COMPATIBILITY_BASELINE) {
        clv::exit(3);
    }
    if grant == GrantKind::ReadPair as usize {
        reply_with_pair(handle, second);
    }
    if grant != GrantKind::Directory as usize {
        run_request();
    }

    let file = match grant {
        kind if kind == GrantKind::File as usize => handle,
        kind if kind == GrantKind::Directory as usize => {
            let Some(file) = open_requested_file(handle) else {
                read_failed();
            };
            file
        }
        _ => clv::exit(2),
    };
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let Some(bytes) = clv::fs::read(file, &mut buffer) else {
        read_failed();
    };
    clv::exit(usize::from(!clv::send_reply(ReplyKind::FileData, bytes)));
}

fn reply_with_pair(first: usize, second: usize) -> ! {
    // Reserve one byte to detect a pair that exceeds a single reply.
    let mut buffer = [0; MESSAGE_MAX_BYTES + 1];
    let Some(bytes) = clv::fs::read(first, &mut buffer) else {
        read_failed();
    };
    let first_bytes = bytes.len();
    let Some(bytes) = clv::fs::read(second, &mut buffer[first_bytes..]) else {
        read_failed();
    };
    let length = first_bytes + bytes.len();
    if length > MESSAGE_MAX_BYTES {
        read_failed();
    }
    clv::exit(usize::from(!clv::send_reply(
        ReplyKind::FileData,
        &buffer[..length],
    )));
}

fn run_request() {
    let mut request = [0; 2];
    let Some(LaunchRequest::Received { kind, bytes, .. }) = clv::receive_request(&mut request)
    else {
        return;
    };
    if let Some(code) = net::reply_to_https_request(kind) {
        clv::exit(code);
    }
    match agent::DefinitionId::from_request(kind, bytes) {
        Some(agent::FIND_GREETING_V2) => search_granted_file(),
        Some(agent::FIND_GREETING_V7) => search_host_tool(),
        _ => {}
    }
}

fn search_granted_file() -> ! {
    let invocation = agent::FileToolInvocation {
        tool: TEXT_SEARCH_V1.id,
        argument: b"Hello",
        reply_bytes: 18,
    };
    let Some(helper) = agent::invoke_file_tool(agent::CURRENT_AGENT, &invocation) else {
        clv::send_reply(ReplyKind::DelegationFailed, &[]);
        clv::exit(1);
    };
    clv::exit(agent::forward_helper_reply(helper).unwrap_or(2));
}

fn search_host_tool() -> ! {
    let mut frame = [0; bridge::MAX_FRAME_BYTES];
    let code = match bridge::tool_text(&mut frame) {
        Ok(bytes) if clv::send_reply(ReplyKind::Matches, bytes) => usize::from(bytes.is_empty()),
        Ok(_) => 2,
        Err(reason) => {
            clv::send_reply(ReplyKind::HostToolFailed, &[reason as u8]);
            2
        }
    };
    clv::exit(code);
}

fn open_requested_file(directory: usize) -> Option<usize> {
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    let LaunchRequest::Received {
        kind: RequestKind::ReadFile,
        bytes: path,
        ..
    } = clv::receive_request(&mut buffer)?
    else {
        return None;
    };
    clv::fs::open_at(directory, path)
}

fn read_failed() -> ! {
    clv::send_reply(ReplyKind::ReadFailed, &[]);
    clv::exit(1);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
