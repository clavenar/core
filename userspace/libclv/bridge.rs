pub use clv_abi::bridge::{
    BUDGET_EXHAUSTED, BridgeFailure, MAX_FRAME_BYTES, MODEL_UNAVAILABLE, SEARCH_GREETING, SKIP,
};
use clv_abi::{
    SYS_HOST_BRIDGE,
    bridge::{POLL, SUBMIT, SUBMIT_TOOL, WAIT_FOR_REPLY},
};

use super::{ecall, syscall_result};

/// Requests one plan for the active pinned agent launch.
pub fn plan_action() -> Result<u8, BridgeFailure> {
    let mut frame = [0; MAX_FRAME_BYTES];
    let (bytes, id) = exchange(SUBMIT, &mut frame)?;
    clv_abi::bridge::plan_action(bytes, id).ok_or(BridgeFailure::InvalidReply)
}

/// Waits for the host planner to authorize the pinned search.
pub fn plan_search() -> Result<(), BridgeFailure> {
    match plan_action()? {
        SEARCH_GREETING => Ok(()),
        BUDGET_EXHAUSTED => Err(BridgeFailure::BudgetExhausted),
        SKIP => Err(BridgeFailure::Skipped),
        MODEL_UNAVAILABLE => Err(BridgeFailure::ModelUnavailable),
        _ => Err(BridgeFailure::InvalidReply),
    }
}

/// Returns the bounded text of the active pinned host tool call.
pub fn tool_text(frame: &mut [u8; MAX_FRAME_BYTES]) -> Result<&[u8], BridgeFailure> {
    let (bytes, id) = exchange(SUBMIT_TOOL, frame)?;
    clv_abi::bridge::tool_text(bytes, id)
}

fn exchange(
    submit: usize,
    frame: &mut [u8; MAX_FRAME_BYTES],
) -> Result<(&[u8], u64), BridgeFailure> {
    let id = call(submit, 0, 0, 0)? as u64;
    let count = call(
        POLL,
        frame.as_mut_ptr().expose_provenance(),
        frame.len(),
        WAIT_FOR_REPLY,
    )?;
    let bytes = frame.get(..count).ok_or(BridgeFailure::InvalidReply)?;
    Ok((bytes, id))
}

fn call(
    operation: usize,
    address: usize,
    capacity: usize,
    mode: usize,
) -> Result<usize, BridgeFailure> {
    let (value, reason, ..) = ecall(SYS_HOST_BRIDGE, operation, address, capacity, mode, 0);
    syscall_result(value)
        .ok_or_else(|| BridgeFailure::from_raw(reason).unwrap_or(BridgeFailure::Unavailable))
}
