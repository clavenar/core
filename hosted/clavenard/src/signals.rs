//! Wait for control traffic, worker activity and shutdown signals.

use crate::process::WorkerWait;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;

use std::time::Instant;

pub enum Wake {
    Connection,
    Client(usize),
    WorkerChanged,
    Shutdown,
}

pub struct ClientWait<'a> {
    pub socket: BorrowedFd<'a>,
    pub deadline: Instant,
}

pub fn shutdown_mask() -> io::Result<libc::sigset_t> {
    let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initializes the mask before the other calls use it.
    unsafe {
        let pointer = mask.as_mut_ptr();
        if libc::sigemptyset(pointer) != 0
            || libc::sigaddset(pointer, libc::SIGINT) != 0
            || libc::sigaddset(pointer, libc::SIGTERM) != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(mask.assume_init())
    }
}

pub struct Shutdown {
    signal: OwnedFd,
    deadline: Option<OwnedFd>,
}

impl Shutdown {
    pub fn register() -> io::Result<Self> {
        let mask = shutdown_mask()?;
        // SAFETY: Both calls use the initialized mask without retaining it.
        unsafe {
            let error = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            let fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                signal: OwnedFd::from_raw_fd(fd),
                deadline: None,
            })
        }
    }

    fn arm_deadline(&mut self, boot_millis: Option<u64>) -> io::Result<libc::c_int> {
        let Some(millis) = boot_millis else {
            return Ok(-1);
        };
        let deadline = if let Some(deadline) = &self.deadline {
            deadline
        } else {
            // SAFETY: timerfd_create returns a new descriptor on success.
            let fd = unsafe { libc::timerfd_create(libc::CLOCK_BOOTTIME, libc::TFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: The newly created descriptor has no other owner.
            self.deadline.insert(unsafe { OwnedFd::from_raw_fd(fd) })
        };
        let alarm = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: (millis / 1000) as libc::time_t,
                tv_nsec: ((millis % 1000) * 1_000_000) as libc::c_long,
            },
        };
        let fd = deadline.as_raw_fd();
        // SAFETY: fd is a live timer and alarm is initialized for this call.
        if unsafe {
            libc::timerfd_settime(fd, libc::TFD_TIMER_ABSTIME, &alarm, std::ptr::null_mut())
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    pub fn wait(
        &mut self,
        listener: &UnixListener,
        workers: &[WorkerWait<'_>],
        clients: &[ClientWait<'_>],
        outcome_retry: Option<Instant>,
        supervisor_wakeup_ms: Option<u64>,
    ) -> io::Result<Wake> {
        let mut descriptors = vec![
            readable(self.signal.as_raw_fd()),
            readable(listener.as_raw_fd()),
            readable(self.arm_deadline(supervisor_wakeup_ms)?),
        ];
        for watch in workers.iter() {
            descriptors.push(readable(watch.process.as_raw_fd()));
            if let Some(stdout) = watch.stdout {
                descriptors.push(readable(stdout.as_raw_fd()));
            }
        }
        let client_start = descriptors.len();
        descriptors.extend(
            clients
                .iter()
                .map(|client| readable(client.socket.as_raw_fd())),
        );
        let earliest = clients
            .iter()
            .map(|client| client.deadline)
            .chain(workers.iter().map(|watch| watch.deadline))
            .chain(outcome_retry)
            .min();
        loop {
            let timeout = earliest.map_or(-1, |deadline| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    0
                } else {
                    (remaining.as_millis() + 1).min(i32::MAX as u128) as i32
                }
            });
            // SAFETY: descriptors contains initialized pollfd entries. A negative fd is ignored.
            let ready = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    timeout,
                )
            };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if descriptors[0].revents & libc::POLLIN != 0 {
                return Ok(Wake::Shutdown);
            }
            let now = Instant::now();
            let worker_ready = descriptors[2..client_start]
                .iter()
                .any(|fd| fd.revents != 0)
                || workers.iter().any(|watch| now >= watch.deadline)
                || outcome_retry.is_some_and(|retry| now >= retry);
            if worker_ready {
                return Ok(Wake::WorkerChanged);
            }
            for (index, (client, fd)) in
                clients.iter().zip(&descriptors[client_start..]).enumerate()
            {
                if fd.revents != 0 || now >= client.deadline {
                    return Ok(Wake::Client(index));
                }
            }
            if descriptors[1].revents & libc::POLLIN != 0 {
                return Ok(Wake::Connection);
            }
            if ready == 0 {
                continue;
            }
            return Err(io::Error::other(
                "control listener or shutdown descriptor became unavailable",
            ));
        }
    }
}

fn readable(fd: libc::c_int) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}
