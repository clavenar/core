#![no_std]

//! Native user calls. Paths and outgoing messages are staged on the stack.
//! Receive buffers and direct file and console I/O use caller-owned memory.

pub mod agent;
pub mod bridge;
pub mod fs;
pub mod goal;
pub mod mcp;
pub mod net;
pub mod pipe;
pub mod wasm;
pub use clv_abi::model;

use clv_abi::agent::{RECV_PROTECTED, RECV_SHOW_PROTECTED};
use clv_abi::{
    AbiVersion, ChildEvent, CompletionKind, GrantKind, MESSAGE_MAX_BYTES, NO_CHILD_HANDLE,
    NO_DIRECTORY_GRANT, NO_RAMFS_HANDLE, NativeCpuFeatures, PROBE_ABI_COMPATIBILITY,
    PROBE_ABI_VERSION, PROBE_CPU_FEATURES, READ_CONSOLE_WAIT, ReplyKind, RequestKind,
    SPAWN_READ_HANDLE_LIMIT, SPAWN_READ_HANDLES, SPAWN_READ_HANDLES_STDIO, SPAWN_READ_PAIR,
    SPAWN_STDIO, SYS_EVENT_WAIT, SYS_EXIT, SYS_MESSAGE_RECV, SYS_MESSAGE_SEND, SYS_PROBE,
    SYS_READ_CONSOLE, SYS_REPLY_RECV, SYS_REPLY_SEND, SYS_REQUEST_RECV, SYS_SPAWN, SYS_SPAWN_AT,
    SYS_SPAWN_AT_WITH_MESSAGE, SYS_SPAWN_REQUEST, SYS_SPAWN_WITH_FILE, SYS_SPAWN_WITH_FILE_ARG,
    SYS_SPAWN_WITH_FILE_PIPE, SYS_SPAWN_WITH_MESSAGE, SYS_TIMER_FIRED, SYS_WAIT, SYS_WRITE_CONSOLE,
    SYSCALL_ERROR, WAIT_SHOW_PROTECTED, WaitCompletion,
};
use core::arch::asm;

#[inline]
fn ecall(
    number: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> (usize, usize, usize, usize) {
    ecall6(number, a0, a1, a2, a3, a4, 0)
}

#[cfg(target_arch = "riscv64")]
#[inline(never)]
fn ecall6(
    number: usize,
    mut a0: usize,
    mut a1: usize,
    mut a2: usize,
    mut a3: usize,
    a4: usize,
    a5: usize,
) -> (usize, usize, usize, usize) {
    // SAFETY: The kernel takes the number in a7 and arguments in a0 through a5.
    // Results use a0 through a3. The kernel preserves the other registers.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0,
            inlateout("a1") a1,
            inlateout("a2") a2,
            inlateout("a3") a3,
            in("a4") a4,
            in("a5") a5,
            in("a7") number,
            options(nostack),
        );
    }
    (a0, a1, a2, a3)
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn ecall6(
    number: usize,
    a0: usize,
    mut a1: usize,
    mut a2: usize,
    mut a3: usize,
    a4: usize,
    a5: usize,
) -> (usize, usize, usize, usize) {
    let result;
    // SYSCALL overwrites RCX and R11. The kernel returns four logical results.
    unsafe {
        asm!("syscall",
            inlateout("rax") number => result, in("rdi") a0,
            inlateout("rsi") a1, inlateout("rdx") a2, inlateout("r10") a3,
            in("r8") a4, in("r9") a5, lateout("rcx") _, lateout("r11") _,
            options(nostack));
    }
    (result, a1, a2, a3)
}

fn syscall(number: usize, a0: usize, a1: usize, a2: usize) -> usize {
    ecall(number, a0, a1, a2, 0, 0).0
}

fn with_stack_bytes<const CAPACITY: usize>(
    bytes: &[u8],
    operation: impl FnOnce(usize, usize) -> usize,
) -> Option<usize> {
    let mut buffer = [0; CAPACITY];
    let destination = buffer.get_mut(..bytes.len())?;
    destination.copy_from_slice(bytes);
    syscall_result(operation(
        destination.as_ptr().expose_provenance(),
        destination.len(),
    ))
}

fn syscall_result(value: usize) -> Option<usize> {
    (value != SYSCALL_ERROR).then_some(value)
}

fn read_into(number: usize, handle: usize, buffer: &mut [u8]) -> Option<&[u8]> {
    let count = syscall(
        number,
        handle,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
    );
    buffer.get(..count)
}

fn write_from(number: usize, handle: usize, bytes: &[u8]) -> Option<usize> {
    syscall_result(syscall(
        number,
        handle,
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
    ))
}

pub fn exit(status: usize) -> ! {
    syscall(SYS_EXIT, status, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

pub fn timer_fired() -> bool {
    syscall(SYS_TIMER_FIRED, 0, 0, 0) != 0
}

/// Queries the running kernel's native ABI version.
pub fn running_abi_version() -> Option<AbiVersion> {
    let (marker, major, minor, patch) = ecall(SYS_PROBE, PROBE_ABI_VERSION, 0, 0, 0, 0);
    (marker == PROBE_ABI_VERSION).then_some(AbiVersion {
        major,
        minor,
        patch,
    })
}

/// Checks whether the kernel supports the requested SDK ABI.
pub fn supports_abi_version(required: AbiVersion) -> bool {
    let Some(running) = running_abi_version() else {
        return false;
    };
    if running == required {
        return true;
    }
    let (marker, supported, reserved0, reserved1) = ecall(
        SYS_PROBE,
        PROBE_ABI_COMPATIBILITY,
        required.major,
        required.minor,
        required.patch,
        0,
    );
    marker == PROBE_ABI_COMPATIBILITY && supported == 1 && reserved0 == 0 && reserved1 == 0
}

/// Queries the CPU features the native kernel has enabled for this task.
pub fn running_cpu_features() -> Option<NativeCpuFeatures> {
    let (marker, mask, ..) = ecall(SYS_PROBE, PROBE_CPU_FEATURES, 0, 0, 0, 0);
    (marker == PROBE_CPU_FEATURES).then_some(NativeCpuFeatures::from_mask(mask))
}

pub fn read_console() -> Option<u8> {
    u8::try_from(syscall(SYS_READ_CONSOLE, 0, 0, 0)).ok()
}

/// Waits for one UART byte on the boot shell. Other callers receive `None`.
pub fn read_console_blocking() -> Option<u8> {
    u8::try_from(syscall(SYS_READ_CONSOLE, READ_CONSOLE_WAIT, 0, 0)).ok()
}

/// Writes from caller-owned memory in one syscall.
pub fn write_console(bytes: &[u8]) -> Option<usize> {
    syscall_result(syscall(
        SYS_WRITE_CONSOLE,
        bytes.as_ptr().expose_provenance(),
        bytes.len(),
        0,
    ))
}

/// Stage short messages in one write so other tasks cannot split a diagnostic.
pub fn print(text: &[u8]) {
    let mut buffer = [0; clv_abi::CONSOLE_WRITE_MAX_BYTES];
    for chunk in text.chunks(buffer.len()) {
        let bytes = &mut buffer[..chunk.len()];
        bytes.copy_from_slice(chunk);
        write_console(bytes);
    }
}

pub fn spawn(program: usize, directory: Option<usize>, request: Option<&[u8]>) -> Option<usize> {
    match request {
        Some(bytes) => {
            with_stack_bytes::<MESSAGE_MAX_BYTES>(bytes, |address, length| match directory {
                Some(fd) => ecall(SYS_SPAWN_AT_WITH_MESSAGE, program, fd, address, length, 0).0,
                None => syscall(SYS_SPAWN_WITH_MESSAGE, program, address, length),
            })
        }
        None => syscall_result(match directory {
            Some(fd) => syscall(SYS_SPAWN_AT, program, fd, 0),
            None => syscall(SYS_SPAWN, program, 0, 0),
        }),
    }
}

pub fn spawn_with_file(program: usize, file: usize) -> Option<usize> {
    syscall_result(syscall(SYS_SPAWN_WITH_FILE, program, file, 0))
}

/// Installs one read-only file and a literal argument before the child starts.
pub fn spawn_with_file_arg(program: usize, file: usize, argument: &[u8]) -> Option<usize> {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(argument, |address, length| {
        ecall(SYS_SPAWN_WITH_FILE_ARG, program, file, address, length, 0).0
    })
}

/// Grants a file to the child and returns the parent's handle for pipe reads and wait.
pub fn spawn_with_file_pipe(program: usize, file: usize) -> Option<usize> {
    syscall_result(syscall(SYS_SPAWN_WITH_FILE_PIPE, program, file, 0))
}

/// Starts a child with stdin and stdout pipes addressed by its launch handle.
pub fn spawn_stdio(program: usize) -> Option<usize> {
    syscall_result(syscall(SYS_SPAWN, program, SPAWN_STDIO, 0))
}

/// Starts a child with two read-only files or directories and fresh cursors.
pub fn spawn_read_pair(program: usize, first: usize, second: usize) -> Option<usize> {
    syscall_result(ecall(SYS_SPAWN, program, SPAWN_READ_PAIR, first, second, 0).0)
}

/// Starts a child with one to four read-only handles in the supplied order.
pub fn spawn_read_handles(program: usize, handles: &[usize]) -> Option<usize> {
    spawn_read_handle_list(program, handles, SPAWN_READ_HANDLES)
}

/// Starts a child with read-only handles and pipes for stdin and stdout.
pub fn spawn_read_handles_with_stdio(program: usize, handles: &[usize]) -> Option<usize> {
    spawn_read_handle_list(program, handles, SPAWN_READ_HANDLES_STDIO)
}

fn spawn_read_handle_list(program: usize, handles: &[usize], mode: usize) -> Option<usize> {
    if handles.is_empty() || handles.contains(&NO_RAMFS_HANDLE) {
        return None;
    }
    let mut arguments = [NO_RAMFS_HANDLE; SPAWN_READ_HANDLE_LIMIT];
    arguments.get_mut(..handles.len())?.copy_from_slice(handles);
    let [first, second, third, fourth] = arguments;
    syscall_result(ecall6(SYS_SPAWN, program, mode, first, second, third, fourth).0)
}

/// Decodes the read handle list in a child's entry arguments `a1` through `a3`.
pub fn startup_read_handles(
    first: usize,
    kind: usize,
    count: usize,
) -> Option<core::ops::Range<usize>> {
    if kind != GrantKind::ReadHandles as usize || !(1..=SPAWN_READ_HANDLE_LIMIT).contains(&count) {
        return None;
    }
    Some(first..first.checked_add(count)?)
}

pub fn spawn_request(
    program: usize,
    directory: Option<usize>,
    kind: RequestKind,
    payload: &[u8],
) -> Option<usize> {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(payload, |address, length| {
        ecall(
            SYS_SPAWN_REQUEST,
            program,
            kind as usize,
            address,
            length,
            directory.unwrap_or(NO_DIRECTORY_GRANT),
        )
        .0
    })
}

pub use clv_abi::{ChildCancelReason, TaskCompletion as ChildStatus};

/// Collects a child's completion when its detail is available to the caller.
pub fn wait(handle: usize) -> Option<ChildStatus> {
    match wait_with_options(handle, false)? {
        WaitCompletion::Collected(completion) => Some(completion),
        WaitCompletion::Protected(_) => None,
    }
}

/// Collects a completion or reports its retained protected detail.
pub fn wait_with_options(handle: usize, show_protected: bool) -> Option<WaitCompletion> {
    let flags = if show_protected {
        WAIT_SHOW_PROTECTED
    } else {
        0
    };
    let (tag, value, protected, _) = ecall(SYS_WAIT, handle, flags, 0, 0, 0);
    WaitCompletion::from_registers(tag, value, protected)
}

/// Takes the oldest child notification. Use `wait_with_options` to collect its result.
pub fn event_wait() -> Option<ChildEvent> {
    let (handle, tag, ..) = ecall(SYS_EVENT_WAIT, 0, 0, 0, 0, 0);
    match handle {
        SYSCALL_ERROR => None,
        NO_CHILD_HANDLE => Some(ChildEvent::Empty),
        _ => Some(ChildEvent::Completed {
            handle,
            kind: CompletionKind::from_raw(tag)?,
        }),
    }
}

pub fn send_message(bytes: &[u8]) -> bool {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(bytes, |address, length| {
        syscall(SYS_MESSAGE_SEND, address, length, 0)
    }) == Some(bytes.len())
}

/// Queues a typed reply for the calling child's parent.
pub fn send_reply(kind: ReplyKind, bytes: &[u8]) -> bool {
    with_stack_bytes::<MESSAGE_MAX_BYTES>(bytes, |address, length| {
        syscall(SYS_REPLY_SEND, address, length, kind as usize)
    }) == Some(bytes.len())
}

pub enum ReceiveError {
    Unavailable,
    Protected,
}

fn received_bytes(buffer: &[u8], count: usize) -> Result<&[u8], ReceiveError> {
    if count == RECV_PROTECTED {
        return Err(ReceiveError::Protected);
    }
    buffer.get(..count).ok_or(ReceiveError::Unavailable)
}

fn receive(
    number: usize,
    handle: usize,
    buffer: &mut [u8],
    mode: usize,
) -> Result<(&[u8], usize, usize), ReceiveError> {
    let (count, sender, tag, _) = ecall(
        number,
        buffer.as_mut_ptr().expose_provenance(),
        buffer.len(),
        handle,
        mode,
        0,
    );
    Ok((received_bytes(buffer, count)?, sender, tag))
}

/// Returns the received bytes and the sender's task ID.
pub fn receive_message(handle: usize, buffer: &mut [u8]) -> Option<(&[u8], usize)> {
    let (bytes, sender, _) = receive(SYS_MESSAGE_RECV, handle, buffer, 0).ok()?;
    Some((bytes, sender))
}

pub enum LaunchRequest<'a> {
    Empty,
    Received {
        kind: RequestKind,
        bytes: &'a [u8],
        sender: usize,
    },
}

/// Reads the calling child's launch request. The kernel supplies the sender's task ID.
pub fn receive_request(buffer: &mut [u8]) -> Option<LaunchRequest<'_>> {
    let (bytes, sender, kind) = receive(SYS_REQUEST_RECV, 0, buffer, 0).ok()?;
    if kind == 0 {
        return Some(LaunchRequest::Empty);
    }
    Some(LaunchRequest::Received {
        kind: RequestKind::from_raw(kind)?,
        bytes,
        sender,
    })
}

pub enum ChildReply<'a> {
    Empty,
    Received {
        kind: ReplyKind,
        bytes: &'a [u8],
        sender: usize,
    },
}

/// A received reply has a kind and a sender even when its payload is empty.
pub fn receive_reply(handle: usize, buffer: &mut [u8]) -> Option<ChildReply<'_>> {
    receive_reply_with_options(handle, buffer, false).ok()
}

/// The boot shell can explicitly accept protected reply bytes for display.
pub fn receive_reply_with_options(
    handle: usize,
    buffer: &mut [u8],
    show_protected: bool,
) -> Result<ChildReply<'_>, ReceiveError> {
    let mode = if show_protected {
        RECV_SHOW_PROTECTED
    } else {
        0
    };
    let (bytes, sender, kind) = receive(SYS_REPLY_RECV, handle, buffer, mode)?;
    if kind == 0 {
        return Ok(ChildReply::Empty);
    }
    Ok(ChildReply::Received {
        kind: ReplyKind::from_raw(kind).ok_or(ReceiveError::Unavailable)?,
        bytes,
        sender,
    })
}
