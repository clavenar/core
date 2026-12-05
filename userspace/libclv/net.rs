pub use clv_abi::MESSAGE_MAX_BYTES;
pub use clv_abi::net::{
    CRYPTO_SEED_BYTES, HTTPS_PROBE_BODY, HttpsPeer, HttpsRequest, HttpsStatus, MAX_FRAME_BYTES,
    MAX_MCP_CATALOG_PAGES, MCP_ARGUMENT_VALUE_MAX_BYTES, MCP_TOKEN_BYTES, McpToken, NETD_RESTARTED,
    crypto_seed, erase_secret, unix_nanos, valid_mcp_result_text,
};

use clv_abi::net::{
    ACK_NETD_READY, COMPLETE_HTTPS_PROBE, FrameOperation, HTTPS_RESULT_BODY, HTTPS_RESULT_WAIT,
    MCP_INIT_REPLY, MCP_LIST_REPLY, NO_RECEIVE_DEADLINE, POLL_HTTPS_PROBE, READ_UNIX_TIME,
    SET_MCP_TOKEN, SUBMIT_HTTPS_PROBE, TAKE_HTTPS_PROBE,
};
use clv_abi::{ReplyKind, RequestKind, SYS_NET_FRAME};

use super::{ecall, syscall, syscall_result};

/// Acknowledges startup after the network interface and sockets are ready.
pub fn acknowledge_ready() -> bool {
    syscall(SYS_NET_FRAME, ACK_NETD_READY, 0, 0) == 0
}

/// Waits for an Ethernet frame or an optional absolute guest monotonic deadline.
/// The result includes current guest monotonic nanoseconds. An empty slice
/// indicates an expired deadline or a retry when the kernel cannot park the caller.
pub fn receive(
    buffer: &mut [u8; MAX_FRAME_BYTES],
    deadline: Option<u64>,
    request: usize,
) -> Option<(&[u8], u64)> {
    let (length, now, _, _) = ecall(
        SYS_NET_FRAME,
        FrameOperation::Receive as usize,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        deadline.unwrap_or(NO_RECEIVE_DEADLINE) as usize,
        request,
    );
    buffer.get(..length).map(|frame| (frame, now as u64))
}

/// Queues a frame from the service's stack. A zero result asks the caller to retry.
pub fn transmit(frame: &[u8], request: usize) -> Option<usize> {
    let (sent, ..) = ecall(
        SYS_NET_FRAME,
        FrameOperation::Transmit as usize,
        frame.as_ptr().expose_provenance(),
        frame.len(),
        0,
        request,
    );
    syscall_result(sent)
}

/// Reads the current Unix seconds for certificate verification.
pub fn unix_time() -> Option<u64> {
    syscall_result(syscall(SYS_NET_FRAME, READ_UNIX_TIME, 0, 0)).map(|time| time as u64)
}

/// Submit the goal's fixed HTTPS operation and collect its result.
pub fn request_https(kind: HttpsRequest, output: &mut [u8]) -> Result<&[u8], HttpsStatus> {
    submit_https(kind)?.wait(output)
}

/// A fixed HTTPS operation admitted for the current agent launch.
pub struct PendingHttps {
    request: usize,
    kind: HttpsRequest,
}

/// Submit a granted operation without waiting for the peer.
pub fn submit_https(kind: HttpsRequest) -> Result<PendingHttps, HttpsStatus> {
    let (request, status, ..) = ecall(SYS_NET_FRAME, SUBMIT_HTTPS_PROBE, kind as usize, 0, 0, 0);
    syscall_result(request)
        .map(|request| PendingHttps { request, kind })
        .ok_or_else(|| HttpsStatus::from_raw(status).unwrap_or(HttpsStatus::Unavailable))
}

impl PendingHttps {
    /// Wait for the exchange to finish and collect its verified result.
    pub fn wait(self, output: &mut [u8]) -> Result<&[u8], HttpsStatus> {
        let mode = if matches!(self.kind, HttpsRequest::Probe | HttpsRequest::McpList) {
            HTTPS_RESULT_WAIT | HTTPS_RESULT_BODY
        } else {
            HTTPS_RESULT_WAIT
        };
        let (status, length, ..) = ecall(
            SYS_NET_FRAME,
            POLL_HTTPS_PROBE,
            self.request,
            output.as_mut_ptr().expose_provenance(),
            output.len(),
            mode,
        );
        match HttpsStatus::from_raw(status).unwrap_or(HttpsStatus::Unavailable) {
            HttpsStatus::Complete
                if matches!(
                    self.kind,
                    HttpsRequest::Probe
                        | HttpsRequest::McpList
                        | HttpsRequest::McpCall
                        | HttpsRequest::McpRead
                        | HttpsRequest::ModelPlan
                ) =>
            {
                output.get(..length).ok_or(HttpsStatus::InvalidResponse)
            }
            HttpsStatus::Complete => Ok(&[]),
            status => Err(status),
        }
    }
}

/// Runs a native network launch request and forwards its typed result to the owner.
pub fn reply_to_https_request(request: RequestKind) -> Option<usize> {
    let (operation, failure) = match request {
        RequestKind::HttpsProbe => (HttpsRequest::Probe, ReplyKind::HttpsFailed),
        RequestKind::McpInit => (HttpsRequest::McpInit, ReplyKind::McpInitFailed),
        RequestKind::McpList => (HttpsRequest::McpList, ReplyKind::McpListFailed),
        RequestKind::McpCall => (HttpsRequest::McpCall, ReplyKind::McpCallFailed),
        RequestKind::McpRead => (HttpsRequest::McpRead, ReplyKind::McpReadFailed),
        RequestKind::NativeModelPlan => (HttpsRequest::ModelPlan, ReplyKind::NativeModelPlanFailed),
        _ => return None,
    };
    let mut buffer = [0; MESSAGE_MAX_BYTES];
    Some(match request_https(operation, &mut buffer) {
        Ok(text) => {
            let reply = match operation {
                HttpsRequest::McpInit => MCP_INIT_REPLY,
                HttpsRequest::McpList if text.is_empty() => MCP_LIST_REPLY,
                _ => text,
            };
            let kind = if operation == HttpsRequest::ModelPlan {
                ReplyKind::NativeModelPlan
            } else {
                ReplyKind::Matches
            };
            usize::from(!super::send_reply(kind, reply))
        }
        Err(status) => {
            super::send_reply(failure, &[status as u8]);
            1
        }
    })
}

pub struct HttpsProbe {
    pub request: usize,
    pub kind: HttpsRequest,
    pub peer: HttpsPeer,
    pub ipv4: [u8; 4],
    pub deadline: u64,
}

/// Sets a one-use credential as the boot shell for a ready MCP goal.
pub fn set_mcp_token(goal: usize, token: &[u8]) -> bool {
    let (result, ..) = ecall(
        SYS_NET_FRAME,
        SET_MCP_TOKEN,
        goal,
        token.as_ptr().expose_provenance(),
        token.len(),
        0,
    );
    result == 0
}

/// Claim a goal-bound HTTPS operation as the dedicated network service.
pub fn take_https_probe(token: &mut McpToken) -> Option<HttpsProbe> {
    let buffer = token.buffer();
    let (request, address, deadline, kind) = ecall(
        SYS_NET_FRAME,
        TAKE_HTTPS_PROBE,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        0,
        0,
    );
    let request = syscall_result(request).filter(|&request| request != 0)?;
    let (peer, ipv4) = HttpsPeer::from_address_register(address)?;
    Some(HttpsProbe {
        request,
        kind: HttpsRequest::from_raw(kind)?,
        peer,
        ipv4,
        deadline: deadline as u64,
    })
}

/// Completes the exchange and returns the final status recorded by the kernel.
pub fn complete_https_probe(
    request: usize,
    status: HttpsStatus,
    result: &[u8],
) -> Option<HttpsStatus> {
    let (completed, final_status, ..) = ecall(
        SYS_NET_FRAME,
        COMPLETE_HTTPS_PROBE,
        request,
        status as usize,
        result.as_ptr().expose_provenance(),
        result.len(),
    );
    if completed != 0 {
        return None;
    }
    HttpsStatus::from_raw(final_status)
}
