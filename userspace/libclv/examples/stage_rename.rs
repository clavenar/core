#![no_std]
#![no_main]

use clv::{LaunchRequest, agent, bridge, mcp, net};
use clv_abi::agent::{
    DefinitionId, FileToolInvocation, GrantedFileChange, LAUNCH_REQUEST_MAX_BYTES,
    ORGANIZE_FILE_V4, ORGANIZE_FILE_V5, decode_granted_file_pair, decode_rename_pair,
};
use clv_abi::goal::FILE_REPLACEMENT_MAX_BYTES;
use clv_abi::tool::TEXT_SEARCH_V1;
use clv_abi::{
    ABI_COMPATIBILITY_BASELINE, GrantKind, MESSAGE_MAX_BYTES, PATH_MAX_BYTES, ReplyKind,
    RequestKind,
};
use core::panic::PanicInfo;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
extern "C" fn _start(_task: usize, file: usize, grant: usize, second: usize) -> ! {
    if !clv::supports_abi_version(ABI_COMPATIBILITY_BASELINE) {
        clv::exit(3);
    }

    let mut buffer = [0; LAUNCH_REQUEST_MAX_BYTES];
    let result = match clv::receive_request(&mut buffer) {
        Some(LaunchRequest::Received {
            kind: kind @ RequestKind::PlanDefinition,
            bytes,
            ..
        }) => match DefinitionId::from_request(kind, bytes) {
            Some(ORGANIZE_FILE_V4) => organize_with_mcp(file, grant, true),
            Some(ORGANIZE_FILE_V5) => organize_with_mcp(file, grant, false),
            _ => Err(1),
        },
        Some(LaunchRequest::Received {
            kind: RequestKind::StageReplacement,
            bytes: b"",
            ..
        }) => stage_replacement_and_reply(file, None),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageCreation,
            bytes: b"",
            ..
        }) => clv::agent::stage_granted_creation().then_some(()).ok_or(1),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageDeletion,
            bytes: b"",
            ..
        }) => agent::stage_granted_deletion(file).then_some(()).ok_or(1),
        Some(LaunchRequest::Received {
            kind: RequestKind::ProposeReplacement,
            bytes,
            ..
        }) => stage_replacement_and_reply(file, Some(bytes)),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageGrantedFilePair,
            bytes,
            ..
        }) => stage_file_pair(grant, [file, second], bytes),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRename,
            bytes: name,
            ..
        }) => stage_and_preview(file, name).map(|_| ()),
        Some(LaunchRequest::Received {
            kind: RequestKind::StageRenamePair,
            bytes,
            ..
        }) if grant == GrantKind::RenamePair as usize => {
            let Some([first_name, second_name]) = decode_rename_pair(bytes) else {
                clv::exit(1);
            };
            stage_and_preview(file, first_name).and_then(|base| {
                let second_base = stage_and_preview(second, second_name)?;
                (base == second_base).then_some(()).ok_or(2)
            })
        }
        _ => Err(1),
    };
    clv::exit(result.err().unwrap_or(0));
}

fn organize_with_mcp(file: usize, grant: usize, brokered: bool) -> Result<(), usize> {
    if grant != GrantKind::File as usize {
        return Err(1);
    }
    if brokered && let Err(reason) = bridge::plan_search() {
        clv::send_reply(ReplyKind::HostPlanFailed, &[reason as u8]);
        return Err(2);
    }
    let invocation = FileToolInvocation {
        tool: TEXT_SEARCH_V1.id,
        argument: b"Hello",
        reply_bytes: 1024,
    };
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    match mcp::search_granted_file("clavenar-organizer", &invocation, &mut buffer) {
        Ok(0) => return Ok(()),
        Ok(_) => {}
        Err(kind) => {
            clv::send_reply(kind, &[]);
            return Err(2);
        }
    }
    if brokered {
        let mut frame = [0; bridge::MAX_FRAME_BYTES];
        match bridge::tool_text(&mut frame) {
            Ok([]) => return Ok(()),
            Ok(_) => {}
            Err(reason) => {
                clv::send_reply(ReplyKind::HostToolFailed, &[reason as u8]);
                return Err(2);
            }
        }
    } else {
        match net::request_https(net::HttpsRequest::McpCall, &mut buffer) {
            Ok([]) => return Ok(()),
            Ok(_) => {}
            Err(status) => {
                clv::send_reply(ReplyKind::McpCallFailed, &[status as u8]);
                return Err(2);
            }
        }
    }
    agent::stage_granted_rename(file).then_some(()).ok_or(1)
}

fn stage_file_pair(grant: usize, files: [usize; 2], request: &[u8]) -> Result<(), usize> {
    let changes = decode_granted_file_pair(request).ok_or(1usize)?;
    if !clv::agent::stage_granted_file_pair(grant, files, changes) {
        return Err(1);
    }
    let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
    let base = |file, change, buffer: &mut [u8]| match change {
        GrantedFileChange::Rename => clv::agent::pending_rename(file, buffer).map(|(_, base)| base),
        GrantedFileChange::Replace => {
            clv::agent::pending_replacement(file, buffer).map(|(_, base)| base)
        }
        GrantedFileChange::Delete => clv::agent::pending_deletion(file),
    };
    let first = base(files[0], changes[0], &mut buffer).ok_or(2usize)?;
    (base(files[1], changes[1], &mut buffer) == Some(first))
        .then_some(())
        .ok_or(2)
}

fn stage_replacement_and_reply(file: usize, proposal: Option<&[u8]>) -> Result<(), usize> {
    let mut buffer = [0; FILE_REPLACEMENT_MAX_BYTES];
    if clv::agent::pending_replacement(file, &mut buffer).is_some() {
        return Err(4);
    }
    let staged = match proposal {
        Some(contents) => clv::agent::stage_proposed_replacement(file, contents),
        None => clv::agent::stage_granted_replacement(file),
    };
    if !staged {
        return Err(1);
    }
    let (contents, _) = clv::agent::pending_replacement(file, &mut buffer).ok_or(2usize)?;
    if proposal.is_some_and(|proposal| proposal != contents) {
        return Err(2);
    }
    if contents.len() <= MESSAGE_MAX_BYTES && !clv::send_reply(ReplyKind::FileData, contents) {
        return Err(2);
    }
    Ok(())
}

fn stage_and_preview(file: usize, name: &[u8]) -> Result<u64, usize> {
    let mut buffer = [0; PATH_MAX_BYTES];
    if clv::agent::pending_rename(file, &mut buffer).is_some() {
        return Err(4);
    }
    let staged = if name.is_empty() {
        clv::agent::stage_granted_rename(file)
    } else {
        clv::agent::stage_rename(file, name)
    };
    if !staged {
        return Err(1);
    }
    let (observed, base_revision) = clv::agent::pending_rename(file, &mut buffer).ok_or(2usize)?;
    (name.is_empty() || name == observed)
        .then_some(base_revision)
        .ok_or(2)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    clv::exit(1);
}
