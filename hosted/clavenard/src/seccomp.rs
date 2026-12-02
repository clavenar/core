//! System call allowlist for the AMD64 static worker profile.

use serde::{Deserialize, Serialize};
use std::io;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyscallProfile {
    #[default]
    StaticV1,
}

impl SyscallProfile {
    pub fn filter(self) -> io::Result<Vec<u8>> {
        match self {
            Self::StaticV1 => static_worker(),
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn static_worker() -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the static syscall profile requires AMD64",
    ))
}

#[cfg(target_arch = "x86_64")]
fn static_worker() -> io::Result<Vec<u8>> {
    use libc::*;

    const LOAD_WORD_ABSOLUTE: u16 = 0x20;
    const JUMP_IF_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const NUMBER_OFFSET: u32 = 0;
    const ARCH_OFFSET: u32 = 4;
    const ALLOWED: &[c_long] = &[
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_pread64,
        SYS_pwrite64,
        SYS_close,
        SYS_openat,
        SYS_fstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_lseek,
        SYS_fcntl,
        SYS_getdents64,
        SYS_readlink,
        SYS_readlinkat,
        SYS_access,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_getcwd,
        SYS_mmap,
        SYS_mprotect,
        SYS_munmap,
        SYS_mremap,
        SYS_brk,
        SYS_madvise,
        SYS_arch_prctl,
        SYS_set_tid_address,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_futex,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_getrandom,
        SYS_getpid,
        SYS_getppid,
        SYS_gettid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_prlimit64,
        SYS_sched_getaffinity,
        SYS_sched_yield,
        SYS_poll,
        SYS_ppoll,
        SYS_clone,
        SYS_wait4,
        SYS_waitid,
        SYS_pipe2,
        SYS_dup,
        SYS_dup2,
        SYS_dup3,
        SYS_kill,
        SYS_tgkill,
        SYS_execve,
        SYS_exit,
        SYS_exit_group,
    ];

    let mut bytes = Vec::new();
    let mut instruction = |operation: u16, yes: u8, no: u8, operand: u32| {
        // Bubblewrap takes the native struct sock_filter instruction stream.
        bytes.extend(operation.to_ne_bytes());
        bytes.extend([yes, no]);
        bytes.extend(operand.to_ne_bytes());
    };
    instruction(LOAD_WORD_ABSOLUTE, 0, 0, ARCH_OFFSET);
    instruction(JUMP_IF_EQUAL, 1, 0, AUDIT_ARCH_X86_64);
    instruction(RETURN, 0, 0, SECCOMP_RET_KILL_PROCESS);
    instruction(LOAD_WORD_ABSOLUTE, 0, 0, NUMBER_OFFSET);

    for &number in ALLOWED {
        instruction(JUMP_IF_EQUAL, 0, 1, number as u32);
        instruction(RETURN, 0, 0, SECCOMP_RET_ALLOW);
    }
    // ENOSYS lets libc fall back to the supported form of a syscall, such as clone.
    instruction(RETURN, 0, 0, SECCOMP_RET_ERRNO | ENOSYS as u32);
    Ok(bytes)
}
