#![no_std]
#![no_main]

use clv::{ChildReply, ChildStatus, LaunchRequest, agent, bridge, fs, mcp, net, pipe, wasm};
use clv_abi::agent::{LAUNCH_REQUEST_MAX_BYTES, decode_granted_file_pair, decode_rename_pair};
use clv_abi::model::{ModelAction, ModelPlan, PLAN_BYTES};
use clv_abi::{GrantKind, MESSAGE_MAX_BYTES, ReplyKind, RequestKind, SYSCALL_ERROR};
#[cfg(target_arch = "riscv64")]
use clv_abi::{PROBE_VALUE, SYS_EXIT, SYS_PROBE, SYS_TIMER_FIRED, SYS_WRITE_CONSOLE};
#[cfg(target_arch = "riscv64")]
use core::arch::global_asm;
use core::panic::PanicInfo;

#[cfg(target_arch = "riscv64")]
global_asm!(
    include_str!("hello.S"),
    probe_call = const SYS_PROBE,
    exit_call = const SYS_EXIT,
    console_call = const SYS_WRITE_CONSOLE,
    timer_call = const SYS_TIMER_FIRED,
    probe_value = const PROBE_VALUE,
    reply_or_report_ready = sym reply_or_report_ready,
    print_granted_hello = sym print_granted_hello,
);

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, handle: usize, grant_kind: usize, extra: usize) -> ! {
    if !clv::supports_abi_version(clv_abi::ABI_VERSION) {
        clv::exit(1);
    }
    while !clv::timer_fired() {
        core::hint::spin_loop();
    }
    let status = reply_or_report_ready(handle, grant_kind, extra);
    if status != SYSCALL_ERROR {
        clv::exit(status);
    }
    if grant_kind != 0 {
        clv::exit(print_granted_hello(handle));
    }
    let greeting = b"Hello from user mode\r\n";
    clv::exit(usize::from(
        clv::write_console(greeting) != Some(greeting.len()),
    ))
}

extern "C" fn reply_or_report_ready(handle: usize, grant_kind: usize, extra: usize) -> usize {
    let mut buffer = [0; LAUNCH_REQUEST_MAX_BYTES];
    match clv::receive_request(&mut buffer) {
        // Submit every rename request so the kernel can attribute a missing grant.
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRename,
            bytes: b"",
            ..
        }) => usize::from(!agent::stage_granted_rename(handle)),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRename,
            bytes,
            ..
        }) => usize::from(!agent::stage_rename(handle, bytes)),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRenamePair,
            bytes,
            ..
        }) => {
            if grant_kind != GrantKind::RenamePair as usize {
                return 1;
            }
            let Some([first, second]) = decode_rename_pair(bytes) else {
                return 1;
            };
            let staged_first = agent::stage_rename(handle, first);
            let staged_second = agent::stage_rename(extra, second);
            usize::from(!(staged_first && staged_second))
        }
        Some(LaunchRequest::Received {
            kind: RequestKind::StageReplacement,
            bytes: b"",
            ..
        }) => usize::from(!agent::stage_granted_replacement(handle)),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageCreation,
            bytes: b"",
            ..
        }) => usize::from(!agent::stage_granted_creation()),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageDeletion,
            bytes: b"",
            ..
        }) => usize::from(!agent::stage_granted_deletion(handle)),
        Some(LaunchRequest::Received {
            kind: RequestKind::ProposeReplacement,
            bytes,
            ..
        }) => usize::from(!agent::stage_proposed_replacement(handle, bytes)),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageGrantedFilePair,
            bytes,
            ..
        }) => decode_granted_file_pair(bytes).map_or(1, |changes| {
            usize::from(!agent::stage_granted_file_pair(
                grant_kind,
                [handle, extra],
                changes,
            ))
        }),
        Some(LaunchRequest::Received {
            kind: RequestKind::DelegateWithFile,
            bytes,
            ..
        }) => supervise_helper(delegate_file(bytes)),
        Some(LaunchRequest::Received {
            kind: kind @ (RequestKind::PlanIntent | RequestKind::PlanDefinition),
            bytes,
            ..
        }) => run_plan(kind, bytes, handle, grant_kind),
        Some(LaunchRequest::Received {
            kind:
                kind @ (RequestKind::HttpsProbe
                | RequestKind::McpInit
                | RequestKind::McpList
                | RequestKind::McpCall
                | RequestKind::McpRead
                | RequestKind::NativeModelPlan),
            ..
        }) => net::reply_to_https_request(kind).unwrap_or(1),
        Some(LaunchRequest::Received {
            kind:
                kind @ (RequestKind::Wasm
                | RequestKind::WasmFile
                | RequestKind::WasmWithArgs
                | RequestKind::WasmFileWithArgs
                | RequestKind::WasmMetered
                | RequestKind::WasmFileMetered),
            bytes,
            ..
        }) => wasm::reply_to_request(
            kind,
            bytes,
            (grant_kind == GrantKind::Directory as usize).then_some(handle),
        )
        .unwrap_or(1),
        _ if grant_kind == GrantKind::File as usize && extra != 0 => {
            let status = copy_file(handle, |bytes| pipe::write(extra, bytes));
            pipe::close(extra);
            status
        }
        _ if grant_kind == GrantKind::File as usize => reply_with_file(Some(handle)),
        Some(LaunchRequest::Received {
            kind: RequestKind::Echo,
            bytes,
            ..
        }) => usize::from(!clv::send_reply(ReplyKind::Echo, bytes)),
        Some(LaunchRequest::Received {
            kind: RequestKind::ReadFile,
            bytes,
            ..
        }) => {
            if grant_kind == GrantKind::Directory as usize {
                reply_with_file(fs::open_at(handle, bytes))
            } else {
                clv::send_reply(ReplyKind::Denied, &[]);
                1
            }
        }
        Some(LaunchRequest::Received {
            kind: RequestKind::Argument,
            ..
        }) => {
            clv::send_reply(ReplyKind::ReadFailed, &[]);
            1
        }
        _ => {
            clv::send_reply(ReplyKind::Echo, b"hello ready");
            // The assembly entry continues with the ordinary greeting or granted file.
            SYSCALL_ERROR
        }
    }
}

fn delegate_file(bytes: &[u8]) -> Option<usize> {
    agent::delegate_from_current(&agent::FileDelegation::decode(bytes)?)
}

fn run_plan(kind: RequestKind, bytes: &[u8], file: usize, grant: usize) -> usize {
    match agent::DefinitionId::from_request(kind, bytes) {
        Some(agent::FIND_GREETING_V1) => {
            let action = include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v1.action"));
            supervise_helper(delegate_file(action))
        }
        Some(agent::FIND_GREETING_V2) => {
            let request = agent::FileToolInvocation::decode(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/find-greeting-v2.action"
            )));
            let helper =
                request.and_then(|request| agent::invoke_file_tool(agent::CURRENT_AGENT, &request));
            supervise_helper(helper)
        }
        Some(agent::FIND_GREETING_V3) => {
            let Some(request) = agent::FileToolInvocation::decode(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/find-greeting-v3.action"
            ))) else {
                return delegation_failed();
            };
            supervise_stdio_tool(&request)
        }
        Some(
            id @ (agent::FIND_GREETING_V4
            | agent::FIND_GREETING_V5
            | agent::FIND_GREETING_V6
            | agent::FIND_GREETING_V8),
        ) => {
            let action: &[u8] = match id {
                agent::FIND_GREETING_V4 => {
                    include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v4.action"))
                }
                agent::FIND_GREETING_V5 => {
                    include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v5.action"))
                }
                agent::FIND_GREETING_V6 => {
                    include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v6.action"))
                }
                _ => include_bytes!(concat!(env!("OUT_DIR"), "/find-greeting-v8.action")),
            };
            let Some(request) = agent::FileToolInvocation::decode(action) else {
                return delegation_failed();
            };
            if id != agent::FIND_GREETING_V4
                && let Err(reason) = bridge::plan_search()
            {
                return host_failure(ReplyKind::HostPlanFailed, reason);
            }
            run_mcp_search(&request, id == agent::FIND_GREETING_V8)
        }
        Some(agent::FIND_GREETING_V7) => {
            let mut frame = [0; bridge::MAX_FRAME_BYTES];
            match bridge::tool_text(&mut frame) {
                Ok(text) => send_matches(text),
                Err(reason) => host_failure(ReplyKind::HostToolFailed, reason),
            }
        }
        Some(agent::FIND_GREETING_V9) => {
            let Some(request) = agent::FileToolInvocation::decode(include_bytes!(concat!(
                env!("OUT_DIR"),
                "/find-greeting-v9.action"
            ))) else {
                return delegation_failed();
            };
            run_model_search(&request)
        }
        Some(agent::ORGANIZE_FILE_V1) => organize_file(
            file,
            grant,
            include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v1.action")),
        ),
        Some(agent::ORGANIZE_FILE_V2) => {
            if let Err(reason) = bridge::plan_search() {
                return host_failure(ReplyKind::HostPlanFailed, reason);
            }
            organize_file(
                file,
                grant,
                include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v2.action")),
            )
        }
        Some(
            id @ (agent::ORGANIZE_FILE_V3 | agent::ORGANIZE_FILE_V4 | agent::ORGANIZE_FILE_V5),
        ) => {
            let (action, peer): (&[u8], _) = match id {
                agent::ORGANIZE_FILE_V4 => (
                    include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v4.action")),
                    OrganizerPeer::Broker,
                ),
                agent::ORGANIZE_FILE_V5 => (
                    include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v5.action")),
                    OrganizerPeer::Native,
                ),
                _ => (
                    include_bytes!(concat!(env!("OUT_DIR"), "/organize-file-v3.action")),
                    OrganizerPeer::None,
                ),
            };
            let Some(request) = agent::FileToolInvocation::decode(action) else {
                return delegation_failed();
            };
            if matches!(peer, OrganizerPeer::Broker)
                && let Err(reason) = bridge::plan_search()
            {
                return host_failure(ReplyKind::HostPlanFailed, reason);
            }
            organize_with_mcp(file, grant, &request, peer)
        }
        _ => delegation_failed(),
    }
}

fn organize_file(file: usize, grant: usize, literal: &[u8]) -> usize {
    if grant != GrantKind::File as usize {
        return 1;
    }
    let mut buffer = [0; 256];
    let Some(contents) = fs::read(file, &mut buffer) else {
        return 1;
    };
    if contents
        .windows(literal.len())
        .any(|window| window == literal)
    {
        return usize::from(!agent::stage_granted_rename(file));
    }
    0
}

enum OrganizerPeer {
    None,
    Broker,
    Native,
}

fn organize_with_mcp(
    file: usize,
    grant: usize,
    invocation: &agent::FileToolInvocation<'_>,
    peer: OrganizerPeer,
) -> usize {
    if grant != GrantKind::File as usize {
        return delegation_failed();
    }
    let mut matches = [0; MESSAGE_MAX_BYTES];
    match mcp::search_granted_file("hello", invocation, &mut matches) {
        Ok(0) => return 0,
        Ok(_) => {}
        Err(kind) => return report_mcp_failure(kind),
    }
    match peer {
        OrganizerPeer::None => {}
        OrganizerPeer::Broker => {
            let mut frame = [0; bridge::MAX_FRAME_BYTES];
            match bridge::tool_text(&mut frame) {
                Ok([]) => return 0,
                Ok(_) => {}
                Err(reason) => return host_failure(ReplyKind::HostToolFailed, reason),
            }
        }
        OrganizerPeer::Native => {
            match net::request_https(net::HttpsRequest::McpCall, &mut matches) {
                Ok([]) => return 0,
                Ok(_) => {}
                Err(status) => {
                    clv::send_reply(ReplyKind::McpCallFailed, &[status as u8]);
                    return 2;
                }
            }
        }
    }
    usize::from(!agent::stage_granted_rename(file))
}

fn run_mcp_search(invocation: &agent::FileToolInvocation<'_>, include_host: bool) -> usize {
    let mut matches = [0; MESSAGE_MAX_BYTES];
    let length = match mcp::search_granted_file("hello", invocation, &mut matches) {
        Ok(length) => length,
        Err(kind) => return report_mcp_failure(kind),
    };
    if !include_host {
        return send_matches(&matches[..length]);
    }
    let mut frame = [0; bridge::MAX_FRAME_BYTES];
    let text = match bridge::tool_text(&mut frame) {
        Ok(text) => text,
        Err(reason) => return host_failure(ReplyKind::HostToolFailed, reason),
    };
    let separator = usize::from(length != 0 && !text.is_empty() && matches[length - 1] != b'\n');
    let end = length + separator + text.len();
    let Some(destination) = matches.get_mut(length..end) else {
        clv::send_reply(ReplyKind::ResultTooLarge, &[]);
        return 2;
    };
    if separator != 0 {
        destination[0] = b'\n';
    }
    destination[separator..].copy_from_slice(text);
    send_matches(&matches[..end])
}

fn run_model_search(invocation: &agent::FileToolInvocation<'_>) -> usize {
    let mut reply = [0; PLAN_BYTES];
    let plan = net::request_https(net::HttpsRequest::ModelPlan, &mut reply)
        .and_then(|bytes| ModelPlan::decode(bytes).ok_or(net::HttpsStatus::InvalidResponse));
    match plan {
        Ok(plan) if plan.action == ModelAction::Search => run_mcp_search(invocation, false),
        Ok(plan) => usize::from(!clv::send_reply(ReplyKind::NativeModelPlan, &plan.encode())),
        Err(status) => {
            clv::send_reply(ReplyKind::NativeModelPlanFailed, &[status as u8]);
            1
        }
    }
}

fn report_mcp_failure(kind: ReplyKind) -> usize {
    if kind == ReplyKind::DelegationFailed {
        return delegation_failed();
    }
    clv::send_reply(kind, &[]);
    2
}

fn send_matches(text: &[u8]) -> usize {
    if clv::send_reply(ReplyKind::Matches, text) {
        usize::from(text.is_empty())
    } else {
        2
    }
}

fn host_failure(kind: ReplyKind, reason: bridge::BridgeFailure) -> usize {
    clv::send_reply(kind, &[reason as u8]);
    2
}

fn delegation_failed() -> usize {
    clv::send_reply(ReplyKind::DelegationFailed, &[]);
    1
}

fn supervise_helper(helper: Option<usize>) -> usize {
    let Some(helper) = helper else {
        return delegation_failed();
    };
    agent::forward_helper_reply(helper).unwrap_or(2)
}

fn supervise_stdio_tool(request: &agent::FileToolInvocation<'_>) -> usize {
    let Some(helper) = agent::invoke_file_tool_stdio(agent::CURRENT_AGENT, request) else {
        return delegation_failed();
    };
    let mut input = [0; MESSAGE_MAX_BYTES];
    let input = &mut input[..request.argument.len()];
    input.copy_from_slice(request.argument);
    let sent = pipe::write_all(helper, input).is_some();
    let stdin_closed = pipe::close_stdin(helper);

    let mut output = [0; MESSAGE_MAX_BYTES];
    let bytes = if sent && stdin_closed {
        pipe::read_to_end(helper, &mut output)
    } else {
        None
    };
    pipe::close(helper);
    let status = clv::wait(helper);
    let (Some(ChildStatus::Exited(code @ 0..=1)), Some(bytes)) = (status, bytes) else {
        let kind = match clv::receive_reply(helper, &mut []) {
            Some(ChildReply::Received {
                kind: kind @ (ReplyKind::ReadFailed | ReplyKind::ResultTooLarge),
                ..
            }) => kind,
            _ => ReplyKind::ReadFailed,
        };
        clv::send_reply(kind, &[]);
        return 2;
    };
    if clv::send_reply(ReplyKind::Matches, bytes) {
        code
    } else {
        2
    }
}

fn reply_with_file(file: Option<usize>) -> usize {
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    match file.and_then(|handle| fs::read_and_close(handle, &mut buffer)) {
        Some(bytes) => usize::from(!clv::send_reply(ReplyKind::FileData, bytes)),
        None => {
            clv::send_reply(ReplyKind::ReadFailed, &[]);
            1
        }
    }
}

extern "C" fn print_granted_hello(directory: usize) -> usize {
    let Some(handle) = fs::open_at(directory, b"hello.txt") else {
        clv::print(b"cannot open hello.txt\r\n");
        return 1;
    };
    copy_file(handle, clv::write_console)
}

fn copy_file(handle: usize, write: impl Fn(&[u8]) -> Option<usize>) -> usize {
    let mut buffer = [0; 128];
    let status = 'file: loop {
        let Some(mut bytes) = fs::read(handle, &mut buffer) else {
            break 1;
        };
        if bytes.is_empty() {
            break 0;
        }
        while !bytes.is_empty() {
            match write(bytes) {
                Some(count) if count > 0 && count <= bytes.len() => bytes = &bytes[count..],
                _ => break 'file 1,
            }
        }
    };
    fs::close(handle);
    status
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
