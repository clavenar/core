//! Wake the daemon for process shutdown without an asynchronous handler.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;

pub enum Wake {
    Connection,
    WorkerTick,
    Shutdown,
}

pub struct Shutdown(OwnedFd);

impl Shutdown {
    pub fn register() -> io::Result<Self> {
        let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: sigemptyset initializes mask before the other calls use it.
        unsafe {
            let mask = mask.as_mut_ptr();
            if libc::sigemptyset(mask) != 0
                || libc::sigaddset(mask, libc::SIGINT) != 0
                || libc::sigaddset(mask, libc::SIGTERM) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let error = libc::pthread_sigmask(libc::SIG_BLOCK, mask, std::ptr::null_mut());
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            let fd = libc::signalfd(-1, mask, libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(OwnedFd::from_raw_fd(fd)))
        }
    }

    pub fn wait(&self, listener: &UnixListener, workers_running: bool) -> io::Result<Wake> {
        let timeout = if workers_running { 20 } else { -1 };
        let mut descriptors = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: descriptors contains both readable and writable pollfd entries.
            let ready = unsafe {
                libc::poll(
                    descriptors.as_mut_ptr(),
                    descriptors.len() as libc::nfds_t,
                    timeout,
                )
            };
            if ready == 0 {
                return Ok(Wake::WorkerTick);
            }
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
            if descriptors[1].revents & libc::POLLIN != 0 {
                return Ok(Wake::Connection);
            }
            return Err(io::Error::other(
                "control listener or shutdown descriptor became unavailable",
            ));
        }
    }
}
