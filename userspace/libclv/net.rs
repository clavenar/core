pub use clv_abi::MESSAGE_MAX_BYTES;
pub use clv_abi::net::{
    CRYPTO_SEED_BYTES, HTTPS_PROBE_BODY, HttpsPeer, HttpsRequest, HttpsStatus, MAX_FRAME_BYTES,
    NETD_RESTARTED, crypto_seed, unix_nanos,
};

use clv_abi::SYS_NET_FRAME;
use clv_abi::net::{
    ACK_NETD_READY, COMPLETE_HTTPS_PROBE, FrameOperation, NO_RECEIVE_DEADLINE, POLL_HTTPS_PROBE,
    READ_UNIX_TIME, SUBMIT_HTTPS_PROBE, TAKE_HTTPS_PROBE,
};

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
    let (request, status, ..) = ecall(SYS_NET_FRAME, SUBMIT_HTTPS_PROBE, kind as usize, 0, 0, 0);
    let Some(request) = syscall_result(request) else {
        return Err(HttpsStatus::from_raw(status).unwrap_or(HttpsStatus::Unavailable));
    };
    // Keep the agent runnable so the shell can wait while netd is parked on the NIC.
    loop {
        let (status, length, ..) = ecall(
            SYS_NET_FRAME,
            POLL_HTTPS_PROBE,
            request,
            output.as_mut_ptr().expose_provenance(),
            output.len(),
            0,
        );
        if status == 0 {
            continue;
        }
        return match HttpsStatus::from_raw(status).unwrap_or(HttpsStatus::Unavailable) {
            HttpsStatus::Complete if kind == HttpsRequest::McpCall => {
                output.get(..length).ok_or(HttpsStatus::InvalidResponse)
            }
            HttpsStatus::Complete => Ok(&[]),
            status => Err(status),
        };
    }
}

pub struct HttpsProbe {
    pub request: usize,
    pub kind: HttpsRequest,
    pub peer: HttpsPeer,
    pub ipv4: [u8; 4],
    pub deadline: u64,
}

/// Claim a goal-bound HTTPS operation as the dedicated network service.
pub fn take_https_probe() -> Option<HttpsProbe> {
    let (request, address, deadline, kind) = ecall(SYS_NET_FRAME, TAKE_HTTPS_PROBE, 0, 0, 0, 0);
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
