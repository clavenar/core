//! Supervise child processes for Hosted workers and provider calls.

use crate::cgroup::{Domain, ResourceUsage};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

pub const OUTPUT_LIMIT: usize = 4096;
const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(10);

fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: Linux accepts a live child PID and zero flags, and returns a new descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful pidfd_open returns a close-on-exec descriptor owned by the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

pub struct WorkerWait<'a> {
    pub process: BorrowedFd<'a>,
    pub stdout: Option<BorrowedFd<'a>>,
    pub deadline: Instant,
}

pub enum Completion {
    Exit { code: Option<i32>, stdout: Vec<u8> },
    Deadline,
    CpuLimit,
    OutputLimit,
}

struct CpuBudget {
    usec: u64,
    next_sample: Instant,
}

pub struct Run {
    child: Child,
    pidfd: OwnedFd,
    domain: Option<Domain>,
    deadline: Instant,
    cpu: Option<CpuBudget>,
    stdout: Option<ChildStdout>,
    output: Vec<u8>,
}

impl Run {
    pub fn spawn(
        command: &mut Command,
        domain: Option<Domain>,
        timeout_ms: u32,
        cpu_ms: Option<u32>,
    ) -> io::Result<Self> {
        command.stdout(Stdio::piped());
        let started = Instant::now();
        let mut child = command.spawn()?;
        let pidfd = match open_pidfd(child.id()) {
            Ok(pidfd) => pidfd,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        let cpu = cpu_ms.map(|budget| CpuBudget {
            usec: u64::from(budget) * 1000,
            next_sample: started,
        });
        let mut run = Self {
            child,
            pidfd,
            domain,
            deadline: started + Duration::from_millis(u64::from(timeout_ms)),
            cpu,
            stdout: None,
            output: Vec::new(),
        };
        let stdout = run.child.stdout.take().expect("piped stdout");
        let fd = stdout.as_raw_fd();
        // SAFETY: fd is the live reader end of the pipe.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        run.stdout = Some(stdout);
        Ok(run)
    }

    pub fn usage(&self) -> io::Result<Option<ResourceUsage>> {
        self.domain.as_ref().map(Domain::usage).transpose()
    }

    pub fn wait_targets(&self) -> WorkerWait<'_> {
        WorkerWait {
            process: self.pidfd.as_fd(),
            stdout: self.stdout.as_ref().map(AsFd::as_fd),
            deadline: self
                .cpu
                .as_ref()
                .map_or(self.deadline, |cpu| self.deadline.min(cpu.next_sample)),
        }
    }

    pub fn stop_supervisor(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() {
            // SAFETY: Signal only the process represented by this live pidfd.
            let signalled = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.pidfd.as_raw_fd(),
                    libc::SIGTERM,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if signalled != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    eprintln!("clavenard supervisor signal: {error}");
                }
            } else {
                let deadline = Instant::now() + Duration::from_millis(200);
                while Instant::now() < deadline && self.child.try_wait()?.is_none() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        self.terminate()
    }

    pub fn terminate(&mut self) -> io::Result<()> {
        if let Some(domain) = &self.domain {
            domain.drain()?;
        }
        if self.child.try_wait()?.is_none() {
            if let Err(error) = self.child.kill()
                && self.child.try_wait()?.is_none()
            {
                return Err(error);
            }
            self.child.wait()?;
        }
        Ok(())
    }

    pub fn poll(&mut self) -> io::Result<Option<Completion>> {
        if self.read_output()? {
            self.terminate()?;
            return Ok(Some(Completion::OutputLimit));
        }
        let status = self.child.try_wait()?;
        let now = Instant::now();
        if status.is_none() && now >= self.deadline {
            self.terminate()?;
            return Ok(Some(Completion::Deadline));
        }
        if let Some(status) = status {
            self.terminate()?;
            // Account for the final CPU work and drain bytes written just before exit.
            if self.cpu_exhausted(now, true)? {
                return Ok(Some(Completion::CpuLimit));
            }
            if self.read_output()? {
                return Ok(Some(Completion::OutputLimit));
            }
            return Ok(Some(Completion::Exit {
                code: status.code(),
                stdout: std::mem::take(&mut self.output),
            }));
        }
        if self.cpu_exhausted(now, false)? {
            self.terminate()?;
            return Ok(Some(Completion::CpuLimit));
        }
        Ok(None)
    }

    fn cpu_exhausted(&mut self, now: Instant, final_sample: bool) -> io::Result<bool> {
        let Some(cpu) = self.cpu.as_mut() else {
            return Ok(false);
        };
        if !final_sample && now < cpu.next_sample {
            return Ok(false);
        }
        cpu.next_sample = now + CPU_SAMPLE_INTERVAL;
        let domain = self
            .domain
            .as_ref()
            .expect("CPU accounting uses a delegated domain");
        Ok(domain.cpu_usec()? >= cpu.usec)
    }

    fn read_output(&mut self) -> io::Result<bool> {
        let Some(stdout) = self.stdout.as_mut() else {
            return Ok(false);
        };
        let mut buffer = [0; 1024];
        loop {
            // Read one byte past the limit to distinguish an exact fit from overflow.
            let count = buffer.len().min(OUTPUT_LIMIT + 1 - self.output.len());
            match stdout.read(&mut buffer[..count]) {
                Ok(0) => {
                    self.stdout = None;
                    return Ok(false);
                }
                Ok(read) if self.output.len() + read > OUTPUT_LIMIT => return Ok(true),
                Ok(read) => self.output.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}
