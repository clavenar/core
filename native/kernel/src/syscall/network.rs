use clv_abi::SYSCALL_ERROR;
use clv_abi::budget::HttpsTxBudget;
use clv_abi::net::{
    ACK_NETD_READY, COMPLETE_HTTPS_PROBE, ETHERNET_HEADER_BYTES, FrameOperation, HTTPS_RESULT_BODY,
    HTTPS_RESULT_WAIT, HttpsRequest, HttpsStatus, MAX_FRAME_BYTES, MCP_TOKEN_BYTES,
    NO_RECEIVE_DEADLINE, POLL_HTTPS_PROBE, READ_UNIX_TIME, SET_MCP_TOKEN, SUBMIT_HTTPS_PROBE,
    TAKE_HTTPS_PROBE,
};

use super::{REG_A0, REG_A1, REG_A2, REG_A3, REG_A4};
use crate::arch::monotonic_nanos;
use crate::arch::riscv64::trap::TrapFrame;
use crate::drivers::uart;
use crate::drivers::virtio::net::{BUFFER_BYTES, NetError, Nic};
use crate::fs::ramfs::RamFs;
use crate::memory::usercopy::UserMemory;
use crate::scheduler::{Scheduler, WaitResult};

pub(super) fn dispatch(
    scheduler: &mut Scheduler,
    fs: &RamFs,
    interface: Option<&mut Nic>,
    frame: &mut TrapFrame,
) -> Result<WaitResult<usize>, NetError> {
    let operation = frame.registers[REG_A0];
    let argument = frame.registers[REG_A1];
    match operation {
        SUBMIT_HTTPS_PROBE => {
            let result = HttpsRequest::from_raw(argument)
                .ok_or(HttpsStatus::Unavailable)
                .and_then(|kind| scheduler.submit_https(fs, kind, interface.is_some()));
            return Ok(WaitResult::Ready(result.unwrap_or_else(|status| {
                frame.registers[REG_A1] = status as usize;
                SYSCALL_ERROR
            })));
        }
        POLL_HTTPS_PROBE => {
            let mode = frame.registers[REG_A4];
            if mode & !(HTTPS_RESULT_WAIT | HTTPS_RESULT_BODY) != 0 {
                return Ok(WaitResult::Unavailable);
            }
            let memory = scheduler.address_space().memory;
            let address = frame.registers[REG_A2];
            let capacity = frame.registers[REG_A3];
            let include_body = mode & HTTPS_RESULT_BODY != 0;
            let Some((status, length)) = scheduler.poll_https(argument, include_body, |result| {
                memory.copy_to_user(result, address, capacity)
            }) else {
                return Ok(WaitResult::Unavailable);
            };
            if status == 0 && mode & HTTPS_RESULT_WAIT != 0 {
                scheduler.wait_for_https_result(frame);
                return Ok(WaitResult::Blocked);
            }
            if let Some(length) = length {
                frame.registers[REG_A1] = length;
            }
            return Ok(WaitResult::Ready(status));
        }
        SET_MCP_TOKEN => {
            let memory = scheduler.address_space().memory;
            let address = frame.registers[REG_A2];
            let length = frame.registers[REG_A3];
            return Ok(
                if scheduler.set_mcp_token(argument, length, |bytes| {
                    memory.copy_from_user(address, bytes)
                }) {
                    WaitResult::Ready(0)
                } else {
                    WaitResult::Unavailable
                },
            );
        }
        _ => {}
    }
    if !scheduler.is_netd() {
        return Ok(WaitResult::Unavailable);
    }
    match operation {
        ACK_NETD_READY => {
            let Some(restarted) = interface.and_then(|_| scheduler.acknowledge_netd_ready()) else {
                return Ok(WaitResult::Unavailable);
            };
            if restarted {
                uart::write(b"netd restarted\r\n");
            }
            return Ok(WaitResult::Ready(0));
        }
        READ_UNIX_TIME => {
            return Ok(scheduler
                .netd_unix_time()
                .map_or(WaitResult::Unavailable, WaitResult::Ready));
        }
        TAKE_HTTPS_PROBE => {
            let memory = scheduler.address_space().memory;
            let capacity = frame.registers[REG_A2];
            let Some((request, address, deadline, kind)) = scheduler.take_https(|token| {
                capacity == MCP_TOKEN_BYTES && memory.copy_to_user(token, argument, capacity)
            }) else {
                return Ok(WaitResult::Ready(0));
            };
            frame.registers[REG_A1] = address;
            frame.registers[REG_A2] = deadline as usize;
            frame.registers[REG_A3] = kind as usize;
            return Ok(WaitResult::Ready(request));
        }
        COMPLETE_HTTPS_PROBE => {
            let memory = scheduler.address_space().memory;
            let address = frame.registers[REG_A3];
            let length = frame.registers[REG_A4];
            return Ok(HttpsStatus::from_raw(frame.registers[REG_A2])
                .and_then(|status| {
                    scheduler.complete_https(argument, status, length, |result| {
                        memory.copy_from_user(address, result)
                    })
                })
                .map_or(WaitResult::Unavailable, |status| {
                    frame.registers[REG_A1] = status as usize;
                    WaitResult::Ready(0)
                }));
        }
        _ => {}
    }
    let Some(operation) = FrameOperation::from_register(operation) else {
        return Ok(WaitResult::Unavailable);
    };
    let address = frame.registers[REG_A1];
    let length = frame.registers[REG_A2];
    let memory = scheduler.address_space().memory;
    let valid = match operation {
        FrameOperation::Receive => length == MAX_FRAME_BYTES && memory.can_write(address, length),
        FrameOperation::Transmit => {
            (ETHERNET_HEADER_BYTES..=MAX_FRAME_BYTES).contains(&length)
                && memory.can_read(address, length)
        }
    };
    if !valid {
        return Ok(WaitResult::Unavailable);
    }
    let Some(nic) = interface else {
        return Ok(WaitResult::Unavailable);
    };
    let requested = frame.registers[REG_A3] as u64;
    let requested = (operation == FrameOperation::Receive && requested != NO_RECEIVE_DEADLINE)
        .then_some(requested);
    let request = frame.registers[REG_A4];
    let scoped = if request == 0 {
        None
    } else {
        let Some(deadline) = scheduler.https_deadline(request) else {
            return Ok(WaitResult::Unavailable);
        };
        Some(deadline)
    };
    let deadline = requested.into_iter().chain(scoped).min();
    let expired = scoped.is_some_and(|at| monotonic_nanos() >= at);
    let result = match operation {
        FrameOperation::Receive if expired || (request == 0 && scheduler.https_queued()) => {
            Ok(Some(0))
        }
        FrameOperation::Transmit if expired => return Ok(WaitResult::Unavailable),
        FrameOperation::Receive => receive(scheduler, nic, memory, address, request),
        FrameOperation::Transmit => {
            let budget = if request == 0 {
                None
            } else {
                let Some(budget) = scheduler.https_transmit_budget(request, length) else {
                    return Ok(WaitResult::Unavailable);
                };
                Some(budget)
            };
            transmit(nic, memory, address, length, budget)
        }
    };
    let length = match result? {
        Some(length) => length,
        None if deadline.is_some_and(|at| monotonic_nanos() >= at) => 0,
        None => {
            scheduler.wait_for_network(frame, operation, deadline);
            return Ok(WaitResult::Blocked);
        }
    };
    if operation == FrameOperation::Receive && length != SYSCALL_ERROR {
        // Return the time only on completion. A parked call keeps its buffer pointer in a1.
        frame.registers[REG_A1] = monotonic_nanos() as usize;
    }
    Ok(WaitResult::Ready(length))
}

fn receive(
    scheduler: &mut Scheduler,
    nic: &mut Nic,
    memory: UserMemory,
    address: usize,
    request: usize,
) -> Result<Option<usize>, NetError> {
    let mut packet = [0; BUFFER_BYTES];
    Ok(nic.receive_frame(&mut packet)?.map(|frame| {
        let length = frame.len();
        let budget = if request == 0 {
            None
        } else {
            let Some(budget) = scheduler.https_receive_budget(request, length) else {
                return SYSCALL_ERROR;
            };
            Some(budget)
        };
        if !memory.copy_to_user(frame, address, MAX_FRAME_BYTES) {
            return SYSCALL_ERROR;
        }
        if let Some(budget) = budget {
            budget.remaining = budget.remaining.map(|remaining| remaining - length);
            budget.received = budget.received.saturating_add(length);
        }
        length
    }))
}

fn transmit(
    nic: &mut Nic,
    memory: UserMemory,
    address: usize,
    length: usize,
    budget: Option<&mut HttpsTxBudget>,
) -> Result<Option<usize>, NetError> {
    if !nic.transmit_ready()? {
        return Ok(None);
    }
    let mut bytes = [0; MAX_FRAME_BYTES];
    let frame = &mut bytes[..length];
    if !memory.copy_from_user(address, frame) {
        return Ok(Some(SYSCALL_ERROR));
    }
    nic.send_frame(frame)?;
    if let Some(budget) = budget {
        budget.remaining = budget.remaining.map(|remaining| remaining - length);
        budget.sent = budget.sent.saturating_add(length);
    }
    Ok(Some(length))
}
