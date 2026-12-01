#![no_std]
#![no_main]

#[path = "../../userspace/hello/mcp_client.rs"]
mod mcp_client;

use clv::{LaunchRequest, agent, bridge};
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{GrantKind, MESSAGE_MAX_BYTES};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize) -> ! {
    let mut request = [0; 2];
    let Some(LaunchRequest::Received { kind, bytes, .. }) = clv::receive_request(&mut request)
    else {
        clv::exit(2);
    };
    if grant != GrantKind::File as usize || agent::stage_rename(file, b"final.txt") {
        clv::exit(2);
    }
    if bridge::plan_action().is_err() {
        clv::exit(3);
    }
    if agent::DefinitionId::from_request(kind, bytes) == Some(agent::ORGANIZE_FILE_V4) {
        let mut frame = [0; bridge::MAX_FRAME_BYTES];
        if !matches!(
            bridge::tool_text(&mut frame),
            Err(bridge::BridgeFailure::Unavailable)
        ) {
            clv::exit(5);
        }
        let invocation = agent::FileToolInvocation {
            tool: TEXT_SEARCH_V1.id,
            argument: b"Hello",
            reply_bytes: 1024,
        };
        let mut matches = [0; MESSAGE_MAX_BYTES];
        let Ok(length) = mcp_client::search(&invocation, &mut matches) else {
            clv::exit(6);
        };
        let tool = bridge::tool_text(&mut frame);
        let as_expected = if length == 0 {
            matches!(tool, Err(bridge::BridgeFailure::Unavailable))
        } else {
            tool.is_ok()
        };
        if !as_expected {
            clv::exit(7);
        }
    }
    clv::exit(usize::from(!agent::stage_granted_rename(file)));
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(4);
}
