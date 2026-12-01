#![no_std]
#![no_main]

use clv::{LaunchRequest, agent, bridge, mcp, net};
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{GrantKind, MESSAGE_MAX_BYTES, ReplyKind};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize) -> ! {
    let mut request = [0; 2];
    let Some(LaunchRequest::Received { kind, bytes, .. }) = clv::receive_request(&mut request)
    else {
        clv::exit(2);
    };
    if grant != GrantKind::File as usize {
        clv::exit(2);
    }
    let definition = agent::DefinitionId::from_request(kind, bytes);
    if definition.is_some_and(|definition| definition.intent == agent::PlanIntent::FindGreeting) {
        let rename = agent::stage_rename(file, b"final.txt");
        let replacement = agent::stage_granted_replacement(file);
        clv::exit(usize::from(rename || replacement));
    }
    if agent::stage_rename(file, b"final.txt") {
        clv::exit(2);
    }
    if definition == Some(agent::ORGANIZE_FILE_V5) {
        clv::exit(run_native(file));
    }
    if bridge::plan_action().is_err() {
        clv::exit(3);
    }
    if definition == Some(agent::ORGANIZE_FILE_V4) {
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
        let Ok(length) = mcp::search_granted_file("hello", &invocation, &mut matches) else {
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

fn run_native(file: usize) -> usize {
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    for _ in 0..6 {
        if net::request_https(net::HttpsRequest::McpCall, &mut buffer)
            != Err(net::HttpsStatus::LocalSearchRequired)
        {
            return 5;
        }
    }
    if net::request_https(net::HttpsRequest::McpList, &mut buffer) != Err(net::HttpsStatus::Denied) {
        return 5;
    }
    let invocation = agent::FileToolInvocation {
        tool: TEXT_SEARCH_V1.id,
        argument: b"Hello",
        reply_bytes: 1024,
    };
    if !matches!(
        mcp::search_granted_file("hello", &invocation, &mut buffer),
        Ok(length) if length != 0
    ) {
        return 6;
    }
    if agent::stage_rename(file, b"final.txt") {
        return 7;
    }
    let Ok(search) = net::submit_https(net::HttpsRequest::McpCall) else {
        return 8;
    };
    if net::request_https(net::HttpsRequest::Probe, &mut buffer) != Err(net::HttpsStatus::Denied) {
        return 9;
    }
    match search.wait(&mut buffer) {
        Ok(bytes) if !bytes.is_empty() => usize::from(!agent::stage_granted_rename(file)),
        Err(net::HttpsStatus::FileGrantRevoked) => {
            clv::send_reply(ReplyKind::McpCallFailed, &[net::HttpsStatus::FileGrantRevoked as u8]);
            2
        }
        _ => 8,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(4);
}
