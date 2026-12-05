use clv_abi::agent::{
    AGENT_STATUS_CHECKPOINT, AGENT_STATUS_CHECKPOINT_EXECUTABLE,
    AGENT_STATUS_CHECKPOINT_MODEL_CEILING, AGENT_STATUS_CHECKPOINT_MODEL_USAGE,
    AGENT_STATUS_CHECKPOINT_NATIVE, EncodedDefinitionPin, LAUNCH_REQUEST_MAX_BYTES,
    NATIVE_CHECKPOINT_METADATA_BYTES, RECV_CHECKPOINT, RECV_SHOW_PROTECTED,
    RESUME_WAIT_FOR_RECEIPT, RUN_CHECKPOINT, RUN_HTTPS_PROBE, RUN_MCP_CALL, RUN_MCP_INIT,
    RUN_MCP_LIST, RUN_MCP_READ, RUN_NATIVE_MODEL_PLAN, RUN_PLAN_DEFINITION, RUN_PLAN_INTENT,
    RUN_PROPOSE_REPLACEMENT, RUN_READ_FILE, RUN_REPLY_LIMIT, RUN_STAGE_CREATION,
    RUN_STAGE_DELETION, RUN_STAGE_GRANTED_FILE_PAIR, RUN_STAGE_RENAME, RUN_STAGE_RENAME_PAIR,
    RUN_STAGE_REPLACEMENT, RUN_SUSPENDED, RUN_WASM, RUN_WASM_FILE, RUN_WASM_FILE_METERED,
    RUN_WASM_FILE_WITH_ARGS, RUN_WASM_METERED, RUN_WASM_WITH_ARGS, SHA256_BYTES,
    encode_granted_file_pair, encode_rename_pair,
};
pub use clv_abi::agent::{
    AgentLaunch, AgentLaunchError, AgentStatus, CURRENT_AGENT, CheckpointExecutableStatus,
    CheckpointReply, CheckpointResumeError, CheckpointState, CheckpointStatus, ControlResult,
    DefinitionId, DefinitionPin, FIND_GREETING_V1, FIND_GREETING_V2, FIND_GREETING_V3,
    FIND_GREETING_V4, FIND_GREETING_V5, FIND_GREETING_V6, FIND_GREETING_V7, FIND_GREETING_V8,
    FIND_GREETING_V9, FileDelegation, FileToolInvocation, GrantedFileChange,
    NativeCheckpointStatus, ORGANIZE_FILE_V1, ORGANIZE_FILE_V2, ORGANIZE_FILE_V3, ORGANIZE_FILE_V4,
    ORGANIZE_FILE_V5, PlanIntent, ResumeReceipt,
};
use clv_abi::goal::{
    PREVIEW_GRANTED_DELETION, PREVIEW_GRANTED_RENAME, PREVIEW_GRANTED_REPLACEMENT,
    STAGE_GRANTED_CREATION, STAGE_GRANTED_DELETION, STAGE_GRANTED_FILE_PAIR, STAGE_GRANTED_RENAME,
    STAGE_GRANTED_REPLACEMENT, STAGE_PROPOSED_REPLACEMENT,
};
use clv_abi::tool::{FILE_TOOL_MCP, FILE_TOOL_STDIO};
pub use clv_abi::wasm::{
    Arguments as WasmArguments, CommandArguments as WasiArguments, Entry as WasmEntry,
    Metered as MeteredWasm,
};
use clv_abi::{
    GrantKind, MESSAGE_MAX_BYTES, NO_CHILD_HANDLE, PATH_MAX_BYTES, Program, SYS_AGENT_DELEGATE,
    SYS_AGENT_DELEGATE_WITH_FILE, SYS_AGENT_DELEGATE_WITH_FILE_ARG, SYS_AGENT_INVOKE_FILE_TOOL,
    SYS_AGENT_LAUNCH_SUPERVISOR, SYS_AGENT_RESUME, SYS_AGENT_RESUME_GRANTED, SYS_AGENT_RUN,
    SYS_AGENT_RUN_SUSPENDED, SYS_AGENT_RUN_WITH_REPLY_BUDGET, SYS_AGENT_RUN_WITH_REQUEST,
    SYS_AGENT_STAGE_RENAME, SYS_AGENT_STATUS, SYS_AGENT_STATUS_WITH_DEFINITION, SYS_AGENT_SUSPEND,
    SYS_REPLY_RECV,
};

use super::{
    ChildReply, ChildStatus, ReceiveError, ecall, ecall6, received_bytes, syscall, syscall_result,
    with_stack_bytes,
};

/// Creates the goal's agent and starts its child in one call.
pub fn run(goal: usize, program: usize) -> Option<AgentLaunch> {
    run_with_options(goal, program, false, None)
}

/// Creates the same launch with its child paused at the program entry point.
pub fn run_suspended(goal: usize, program: usize) -> Option<AgentLaunch> {
    run_with_options(goal, program, true, None)
}

/// Reserves the requested bytes, or inherits the goal's available allowance.
pub fn run_with_options(
    goal: usize,
    program: usize,
    suspended: bool,
    reply_bytes: Option<usize>,
) -> Option<AgentLaunch> {
    try_run_with_options(goal, program, suspended, reply_bytes).ok()
}

fn try_run_with_options(
    goal: usize,
    program: usize,
    suspended: bool,
    reply_bytes: Option<usize>,
) -> Result<AgentLaunch, AgentLaunchError> {
    let call = match reply_bytes {
        Some(_) => SYS_AGENT_RUN_WITH_REPLY_BUDGET,
        None if suspended => SYS_AGENT_RUN_SUSPENDED,
        None => SYS_AGENT_RUN,
    };
    let (agent, child, ..) = ecall(
        call,
        goal,
        program,
        reply_bytes.unwrap_or(0),
        usize::from(suspended),
        0,
    );
    Ok(AgentLaunch {
        agent: syscall_result(agent).ok_or_else(|| AgentLaunchError::from_raw(child))?,
        child,
    })
}

/// Queues a file delegation request as part of the agent launch.
pub fn run_with_request(
    goal: usize,
    program: usize,
    suspended: bool,
    reply_bytes: Option<usize>,
    request: &FileDelegation<'_>,
) -> Option<AgentLaunch> {
    launch(
        goal,
        program,
        suspended,
        reply_bytes,
        Some(RunRequest::DelegateWithFile(*request)),
    )
}

pub enum RunRequest<'a> {
    DelegateWithFile(FileDelegation<'a>),
    Plan(PlanIntent),
    Definition(DefinitionId),
    Checkpoint(DefinitionId),
    ReadFile(&'a [u8]),
    /// An empty name requests the destination bound to the file grant.
    StageRename(&'a [u8]),
    StageRenamePair([&'a [u8]; 2]),
    StageReplacement,
    StageCreation,
    StageDeletion,
    ProposeReplacement(&'a [u8]),
    StageGrantedFilePair([GrantedFileChange; 2]),
    HttpsProbe,
    McpInit,
    McpList,
    McpCall,
    McpRead,
    NativeModelPlan,
    CheckpointMcpCall,
    CheckpointMcpRead,
    CheckpointNativeModelPlan,
    ReplaceNativeCheckpoint(u64),
    ReplaceNativeResourceCheckpoint(u64),
    ReplaceNativeModelCheckpoint(u64),
    Wasm(&'a [u8]),
    WasmFile(&'a [u8]),
    WasmWithArgs(&'a [u8], WasmArguments),
    WasmFileWithArgs(&'a [u8], WasmArguments),
    WasmMetered(&'a [u8], MeteredWasm<'a>),
    WasmFileMetered(&'a [u8], MeteredWasm<'a>),
}

/// Launches an agent with an optional typed request in its mailbox.
pub fn launch(
    goal: usize,
    program: usize,
    suspended: bool,
    reply_bytes: Option<usize>,
    request: Option<RunRequest<'_>>,
) -> Option<AgentLaunch> {
    try_launch(goal, program, suspended, reply_bytes, request).ok()
}

/// Reports an agent launch denial as well as the successful handles.
pub fn try_launch(
    goal: usize,
    program: usize,
    suspended: bool,
    reply_bytes: Option<usize>,
    request: Option<RunRequest<'_>>,
) -> Result<AgentLaunch, AgentLaunchError> {
    use AgentLaunchError::Unavailable;

    let Some(request) = request else {
        return try_run_with_options(goal, program, suspended, reply_bytes);
    };
    let mut buffer = [0; LAUNCH_REQUEST_MAX_BYTES];
    let mut flags = if suspended { RUN_SUSPENDED } else { 0 };
    if reply_bytes.is_some() {
        flags |= RUN_REPLY_LIMIT;
    }
    let bytes = match request {
        RunRequest::DelegateWithFile(request) => request
            .encode(buffer.first_chunk_mut().ok_or(Unavailable)?)
            .ok_or(Unavailable)?,
        RunRequest::Plan(intent) => {
            flags |= RUN_PLAN_INTENT;
            buffer[0] = intent as u8;
            &buffer[..1]
        }
        RunRequest::Definition(id) => {
            flags |= RUN_PLAN_DEFINITION;
            buffer[..2].copy_from_slice(&id.encode());
            &buffer[..2]
        }
        RunRequest::Checkpoint(id) => {
            flags |= RUN_PLAN_DEFINITION | RUN_CHECKPOINT;
            buffer[..2].copy_from_slice(&id.encode());
            &buffer[..2]
        }
        RunRequest::ReadFile(path) if (1..=PATH_MAX_BYTES).contains(&path.len()) => {
            flags |= RUN_READ_FILE;
            path
        }
        RunRequest::ReadFile(_) => return Err(Unavailable),
        RunRequest::StageRename(name) => {
            flags |= RUN_STAGE_RENAME;
            let bytes = buffer[..PATH_MAX_BYTES]
                .get_mut(..name.len())
                .ok_or(Unavailable)?;
            bytes.copy_from_slice(name);
            bytes
        }
        RunRequest::StageRenamePair(names) => {
            flags |= RUN_STAGE_RENAME_PAIR;
            encode_rename_pair(names, &mut buffer).ok_or(Unavailable)?
        }
        RunRequest::StageReplacement => {
            flags |= RUN_STAGE_REPLACEMENT;
            &[]
        }
        RunRequest::StageCreation => {
            flags |= RUN_STAGE_CREATION;
            &[]
        }
        RunRequest::StageDeletion => {
            flags |= RUN_STAGE_DELETION;
            &[]
        }
        RunRequest::ProposeReplacement(contents) => {
            flags |= RUN_PROPOSE_REPLACEMENT;
            contents
        }
        RunRequest::StageGrantedFilePair(changes) => {
            flags |= RUN_STAGE_GRANTED_FILE_PAIR;
            buffer[..1].copy_from_slice(&encode_granted_file_pair(changes));
            &buffer[..1]
        }
        RunRequest::HttpsProbe => {
            flags |= RUN_HTTPS_PROBE;
            &[]
        }
        RunRequest::McpInit => {
            flags |= RUN_MCP_INIT;
            &[]
        }
        RunRequest::McpList => {
            flags |= RUN_MCP_LIST;
            &[]
        }
        RunRequest::McpRead | RunRequest::CheckpointMcpRead => {
            flags |= RUN_MCP_READ;
            if matches!(request, RunRequest::CheckpointMcpRead) {
                flags |= RUN_CHECKPOINT;
            }
            &[]
        }
        RunRequest::NativeModelPlan | RunRequest::CheckpointNativeModelPlan => {
            flags |= RUN_NATIVE_MODEL_PLAN;
            if matches!(request, RunRequest::CheckpointNativeModelPlan) {
                flags |= RUN_CHECKPOINT;
            }
            &[]
        }
        RunRequest::McpCall | RunRequest::CheckpointMcpCall => {
            flags |= RUN_MCP_CALL;
            if matches!(request, RunRequest::CheckpointMcpCall) {
                flags |= RUN_CHECKPOINT;
            }
            &[]
        }
        RunRequest::ReplaceNativeCheckpoint(generation)
        | RunRequest::ReplaceNativeResourceCheckpoint(generation)
        | RunRequest::ReplaceNativeModelCheckpoint(generation) => {
            flags |= RUN_CHECKPOINT;
            flags |= match request {
                RunRequest::ReplaceNativeResourceCheckpoint(_) => RUN_MCP_READ,
                RunRequest::ReplaceNativeModelCheckpoint(_) => RUN_NATIVE_MODEL_PLAN,
                _ => RUN_MCP_CALL,
            };
            let bytes = generation.to_le_bytes();
            buffer[..bytes.len()].copy_from_slice(&bytes);
            &buffer[..bytes.len()]
        }
        RunRequest::Wasm(bytes) => {
            flags |= RUN_WASM;
            bytes
        }
        RunRequest::WasmFile(path) => {
            flags |= RUN_WASM_FILE;
            path
        }
        RunRequest::WasmWithArgs(input, arguments)
        | RunRequest::WasmFileWithArgs(input, arguments) => {
            flags |= if matches!(request, RunRequest::WasmFileWithArgs(..)) {
                RUN_WASM_FILE_WITH_ARGS
            } else {
                RUN_WASM_WITH_ARGS
            };
            arguments.encode(input, &mut buffer).ok_or(Unavailable)?
        }
        RunRequest::WasmMetered(input, metered) | RunRequest::WasmFileMetered(input, metered) => {
            flags |= if matches!(request, RunRequest::WasmFileMetered(..)) {
                RUN_WASM_FILE_METERED
            } else {
                RUN_WASM_METERED
            };
            metered.encode(input, &mut buffer).ok_or(Unavailable)?
        }
    };
    let (agent, child_or_error, ..) = ecall6(
        SYS_AGENT_RUN_WITH_REQUEST,
        goal,
        program,
        flags,
        reply_bytes.unwrap_or(0),
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
    );
    Ok(AgentLaunch {
        agent: syscall_result(agent).ok_or_else(|| AgentLaunchError::from_raw(child_or_error))?,
        child: child_or_error,
    })
}

/// Proposes a basename for the file granted to the calling goal agent.
pub fn stage_rename(fd: usize, new_name: &[u8]) -> bool {
    super::fs::submit_rename(new_name, |address, length| {
        syscall(SYS_AGENT_STAGE_RENAME, fd, address, length)
    })
}

/// Stages the exact basename stored in the agent's file grant.
pub fn stage_granted_rename(fd: usize) -> bool {
    ecall(SYS_AGENT_STAGE_RENAME, fd, 0, 0, STAGE_GRANTED_RENAME, 0).0 == 0
}

/// Stages the exact replacement contents stored in the agent's file grant.
pub fn stage_granted_replacement(fd: usize) -> bool {
    ecall(
        SYS_AGENT_STAGE_RENAME,
        fd,
        0,
        0,
        STAGE_GRANTED_REPLACEMENT,
        0,
    )
    .0 == 0
}

/// Stages agent-supplied bytes through a live size-limited replacement grant.
pub fn stage_proposed_replacement(fd: usize, contents: &[u8]) -> bool {
    ecall(
        SYS_AGENT_STAGE_RENAME,
        fd,
        contents.as_ptr().expose_provenance(),
        contents.len(),
        STAGE_PROPOSED_REPLACEMENT,
        0,
    )
    .0 == 0
}

/// Stages the exact basename and contents held by the agent's creation grant.
pub fn stage_granted_creation() -> bool {
    ecall(SYS_AGENT_STAGE_RENAME, 0, 0, 0, STAGE_GRANTED_CREATION, 0).0 == 0
}

/// Stages deletion through the current agent's exact file grant.
pub fn stage_granted_deletion(fd: usize) -> bool {
    ecall(SYS_AGENT_STAGE_RENAME, fd, 0, 0, STAGE_GRANTED_DELETION, 0).0 == 0
}

/// Reads the base revision of the deletion staged through this live file grant.
pub fn pending_deletion(fd: usize) -> Option<u64> {
    let (result, base, ..) = ecall(
        SYS_AGENT_STAGE_RENAME,
        fd,
        0,
        0,
        PREVIEW_GRANTED_DELETION,
        0,
    );
    (result == 0).then_some(base as u64)
}

/// Stages both exact file effects together in startup grant order.
pub fn stage_granted_file_pair(
    grant: usize,
    files: [usize; 2],
    changes: [GrantedFileChange; 2],
) -> bool {
    (grant == GrantKind::RenamePair as usize || grant == GrantKind::FileChangePair as usize)
        && ecall(
            SYS_AGENT_STAGE_RENAME,
            files[0],
            files[1],
            usize::from(encode_granted_file_pair(changes)[0]),
            STAGE_GRANTED_FILE_PAIR,
            0,
        )
        .0 == 0
}

/// Copies the pending basename for this agent's live rename grant and returns its base revision.
pub fn pending_rename(fd: usize, output: &mut [u8]) -> Option<(&[u8], u64)> {
    pending_file_change(fd, output, PREVIEW_GRANTED_RENAME)
}

/// Copies this agent's pending replacement and returns its base revision.
pub fn pending_replacement(fd: usize, output: &mut [u8]) -> Option<(&[u8], u64)> {
    pending_file_change(fd, output, PREVIEW_GRANTED_REPLACEMENT)
}

fn pending_file_change(fd: usize, output: &mut [u8], mode: usize) -> Option<(&[u8], u64)> {
    let (length, revision, ..) = ecall(
        SYS_AGENT_STAGE_RENAME,
        fd,
        output.as_mut_ptr().expose_provenance(),
        output.len(),
        mode,
        0,
    );
    Some((output.get(..syscall_result(length)?)?, revision as u64))
}

/// Starts an ordinary helper using bytes from the live agent's reservation.
pub fn delegate(agent: usize, program: usize, reply_bytes: usize) -> Option<usize> {
    syscall_result(syscall(SYS_AGENT_DELEGATE, agent, program, reply_bytes))
}

/// Gives the helper a fresh read-only handle to the agent's open delegable file.
pub fn delegate_with_file(agent: usize, program: usize, reply_bytes: usize) -> Option<usize> {
    syscall_result(syscall(
        SYS_AGENT_DELEGATE_WITH_FILE,
        agent,
        program,
        reply_bytes,
    ))
}

/// Delegates the agent's file and transfers a copied argument with the launch.
pub fn delegate_with_file_arg(
    agent: usize,
    program: usize,
    reply_bytes: usize,
    argument: &[u8],
) -> Option<usize> {
    delegate_literal(
        SYS_AGENT_DELEGATE_WITH_FILE_ARG,
        agent,
        program,
        reply_bytes,
        argument,
        0,
    )
}

/// Requests the exact registered file tool using the agent's live grant and reservation.
pub fn invoke_file_tool(agent: usize, request: &FileToolInvocation<'_>) -> Option<usize> {
    delegate_literal(
        SYS_AGENT_INVOKE_FILE_TOOL,
        agent,
        request.tool.0.try_into().ok()?,
        request.reply_bytes,
        request.argument,
        0,
    )
}

/// Waits for the helper's reservation to settle, then forwards its typed reply.
pub fn forward_helper_reply(helper: usize) -> Option<usize> {
    let status = super::wait(helper);
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    match (status, super::receive_reply(helper, &mut buffer)) {
        (Some(ChildStatus::Exited(code)), Some(ChildReply::Received { kind, bytes, .. }))
            if super::send_reply(kind, bytes) =>
        {
            Some(code)
        }
        _ => None,
    }
}

/// Invokes the file tool with stdin and stdout using its approved literal.
pub fn invoke_file_tool_stdio(agent: usize, request: &FileToolInvocation<'_>) -> Option<usize> {
    delegate_literal(
        SYS_AGENT_INVOKE_FILE_TOOL,
        agent,
        request.tool.0.try_into().ok()?,
        request.reply_bytes,
        request.argument,
        FILE_TOOL_STDIO,
    )
}

/// Starts the registered file tool as a local MCP server on its stdio pipes.
pub fn invoke_file_tool_mcp(agent: usize, request: &FileToolInvocation<'_>) -> Option<usize> {
    delegate_literal(
        SYS_AGENT_INVOKE_FILE_TOOL,
        agent,
        request.tool.0.try_into().ok()?,
        request.reply_bytes,
        request.argument,
        FILE_TOOL_MCP,
    )
}

fn delegate_literal(
    call: usize,
    agent: usize,
    selector: usize,
    reply_bytes: usize,
    argument: &[u8],
    mode: usize,
) -> Option<usize> {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(argument, |address, length| {
        ecall6(call, agent, selector, reply_bytes, address, length, mode).0
    })
}

/// A running agent delegates its own file and receives the helper's results.
pub fn delegate_from_current(request: &FileDelegation<'_>) -> Option<usize> {
    delegate_with_file_arg(
        CURRENT_AGENT,
        request.program as usize,
        request.reply_bytes,
        request.argument,
    )
}

pub fn status(agent: usize) -> Option<AgentStatus> {
    let (state, child, value, goal) = ecall(SYS_AGENT_STATUS, agent, 0, 0, 0, 0);
    AgentStatus::from_registers(state, child, value, goal)
}

/// Reads checkpoint metadata when the shell has no open goal.
pub fn checkpoint_status() -> Option<CheckpointStatus> {
    let (state, policy, writable, generation) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        AGENT_STATUS_CHECKPOINT,
        0,
        0,
        0,
    );
    CheckpointStatus::from_registers(state, policy, writable, generation)
}

/// Reads the checkpoint storage condition without exposing its contents.
pub fn checkpoint_health() -> Option<clv_abi::goal::JournalHealth> {
    let (writes, invalid_slot, generation, checksum) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        clv_abi::agent::AGENT_STATUS_CHECKPOINT_HEALTH,
        0,
        0,
        0,
    );
    clv_abi::goal::JournalHealth::from_registers(writes, invalid_slot, generation, checksum)
}

/// Reads the last unconfirmed checkpoint append and its failure cause.
pub fn checkpoint_failure() -> Option<clv_abi::goal::JournalFailure> {
    let (cause, generation, checksum, _) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        clv_abi::agent::AGENT_STATUS_CHECKPOINT_FAILURE,
        0,
        0,
        0,
    );
    clv_abi::goal::JournalFailure::from_registers(cause, generation, checksum)
}

/// Reads the measured executable identity and boot match for an external checkpoint.
pub fn checkpoint_executable() -> Option<CheckpointExecutableStatus> {
    let mut digest = [0; SHA256_BYTES];
    let (length, program, boot_image_matches, generation) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        AGENT_STATUS_CHECKPOINT_EXECUTABLE,
        digest.as_mut_ptr().expose_provenance(),
        digest.len(),
        0,
    );
    if length != digest.len() || boot_image_matches > 1 || generation == 0 {
        return None;
    }
    Some(CheckpointExecutableStatus {
        program: Program::from_raw(program)?,
        digest,
        boot_image_matches: boot_image_matches == 1,
        generation: generation as u64,
    })
}

/// Reads the native checkpoint's peer policy, traffic and confirmed failure, if any.
pub fn checkpoint_native() -> Option<NativeCheckpointStatus> {
    let mut bytes = [0; NATIVE_CHECKPOINT_METADATA_BYTES];
    let (length, peer, flags, generation) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        AGENT_STATUS_CHECKPOINT_NATIVE,
        bytes.as_mut_ptr().expose_provenance(),
        bytes.len(),
        0,
    );
    if length != bytes.len() {
        return None;
    }
    NativeCheckpointStatus::decode(&bytes, peer, flags, generation)
}

pub fn checkpoint_model_usage() -> Option<(clv_abi::model::ModelUsage, u64)> {
    let (prompt, generated, generation, _) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        AGENT_STATUS_CHECKPOINT_MODEL_USAGE,
        0,
        0,
        0,
    );
    if generation == 0 {
        return None;
    }
    let usage =
        clv_abi::model::ModelUsage::new(prompt.try_into().ok()?, generated.try_into().ok()?)?;
    Some((usage, generation as u64))
}

pub fn checkpoint_model_ceiling() -> Option<(usize, u64)> {
    let (status, ceiling, generation, _) = ecall(
        SYS_AGENT_STATUS,
        CURRENT_AGENT,
        AGENT_STATUS_CHECKPOINT_MODEL_CEILING,
        0,
        0,
        0,
    );
    (status == 0 && generation != 0).then_some((ceiling, generation as u64))
}

/// Reads an agent's original launch state and its optional definition pin together.
pub fn status_with_definition(
    agent: usize,
    bytes: &mut EncodedDefinitionPin,
) -> Option<(AgentStatus, Option<DefinitionPin<'_>>)> {
    let (state, child, value, goal) = ecall(
        SYS_AGENT_STATUS_WITH_DEFINITION,
        agent,
        bytes.as_mut_ptr().expose_provenance(),
        bytes.len(),
        0,
        0,
    );
    let status = AgentStatus::from_registers(state, child, value, goal)?;
    let pin = if bytes[0] == 0 {
        None
    } else {
        Some(DefinitionPin::decode(bytes)?)
    };
    Some((status, pin))
}

pub fn suspend(agent: usize) -> Option<ControlResult> {
    control_result(syscall(SYS_AGENT_SUSPEND, agent, 0, 0))
}

pub fn resume(agent: usize) -> Result<ControlResult, CheckpointResumeError> {
    let (value, ..) = resume_call(agent)?;
    control_result(value).ok_or(CheckpointResumeError::Unavailable)
}

/// Completes a recovered checkpoint and returns its new goal and launch handles.
pub fn resume_checkpoint() -> Result<(usize, AgentLaunch), CheckpointResumeError> {
    resume_checkpoint_with_program().map(|(goal, launch, _)| (goal, launch))
}

/// Completes a recovered checkpoint and identifies the original worker program.
pub fn resume_checkpoint_with_program()
-> Result<(usize, AgentLaunch, Program), CheckpointResumeError> {
    let (agent, child, goal, program) = resume_call(CURRENT_AGENT)?;
    let program = Program::from_raw(program).ok_or(CheckpointResumeError::Unavailable)?;
    Ok((goal, AgentLaunch { agent, child }, program))
}

fn resume_call(agent: usize) -> Result<(usize, usize, usize, usize), CheckpointResumeError> {
    let (value, child, goal, status) =
        ecall(SYS_AGENT_RESUME, agent, RESUME_WAIT_FOR_RECEIPT, 0, 0, 0);
    syscall_result(value)
        .map(|value| (value, child, goal, status))
        .ok_or_else(|| CheckpointResumeError::from_raw(status))
}

/// Inspects the completed checkpoint reply and its final byte charges.
pub fn receive_checkpoint_reply(
    buffer: &mut [u8],
    show_protected: bool,
) -> Result<CheckpointReply<'_>, ReceiveError> {
    read_checkpoint_reply(buffer, show_protected, None)
}

/// Inspects a completed checkpoint belonging to the selected program.
pub fn receive_checkpoint_reply_for(
    buffer: &mut [u8],
    show_protected: bool,
    program: Program,
) -> Result<CheckpointReply<'_>, ReceiveError> {
    read_checkpoint_reply(buffer, show_protected, Some(program))
}

fn read_checkpoint_reply(
    buffer: &mut [u8],
    show_protected: bool,
    program: Option<Program>,
) -> Result<CheckpointReply<'_>, ReceiveError> {
    let mode = RECV_CHECKPOINT
        | if show_protected {
            RECV_SHOW_PROTECTED
        } else {
            0
        };
    let (length, read_spent, reply_spent, metadata) = ecall(
        SYS_REPLY_RECV,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        program.map_or(NO_CHILD_HANDLE, |program| program as usize + 1),
        mode,
        0,
    );
    CheckpointReply::from_registers(
        received_bytes(buffer, length)?,
        read_spent,
        reply_spent,
        metadata,
    )
    .ok_or(ReceiveError::Unavailable)
}

/// Starts a shell-owned supervisor for this agent's current suspension.
pub fn launch_supervisor(agent: usize, program: Program) -> Option<usize> {
    syscall_result(syscall(
        SYS_AGENT_LAUNCH_SUPERVISOR,
        agent,
        program as usize,
        0,
    ))
}

/// Resumes the child bound to this launch and queues a receipt for the owner.
pub fn resume_granted() -> bool {
    syscall(SYS_AGENT_RESUME_GRANTED, 0, 0, 0) == 0
}

fn control_result(result: usize) -> Option<ControlResult> {
    match result {
        n if n == ControlResult::Applied as usize => Some(ControlResult::Applied),
        n if n == ControlResult::AlreadyFinished as usize => Some(ControlResult::AlreadyFinished),
        _ => None,
    }
}
