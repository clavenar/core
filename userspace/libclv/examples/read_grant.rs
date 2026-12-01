#![no_std]
#![no_main]

use clv::{LaunchRequest, agent};
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{ABI_VERSION, GrantKind, MESSAGE_MAX_BYTES, ReplyKind, RequestKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, handle: usize, grant: usize) -> ! {
    if clv::running_abi_version() != Some(ABI_VERSION) {
        clv::exit(3);
    }

    let file = match grant {
        kind if kind == GrantKind::File as usize => {
            let mut request = [0; 2];
            if let Some(LaunchRequest::Received { kind, bytes, .. }) =
                clv::receive_request(&mut request)
                && agent::DefinitionId::from_request(kind, bytes) == Some(agent::FIND_GREETING_V2)
            {
                search_granted_file();
            }
            handle
        }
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
