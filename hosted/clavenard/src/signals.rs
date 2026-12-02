//! Wait for control traffic, worker activity and shutdown signals.

use crate::sandbox::WorkerWait;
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

    pub fn wait(
        &self,
        listener: &UnixListener,
        worker: Option<WorkerWait<'_>>,
        clients: &[ClientWait<'_>],
    ) -> io::Result<Wake> {
        let mut descriptors = vec![
            readable(self.0.as_raw_fd()),
            readable(listener.as_raw_fd()),
            readable(
                worker
                    .as_ref()
                    .map_or(-1, |watch| watch.process.as_raw_fd()),
            ),
            readable(
                worker
                    .as_ref()
                    .and_then(|watch| watch.stdout)
                    .map_or(-1, |fd| fd.as_raw_fd()),
            ),
        ];
        descriptors.extend(
            clients
                .iter()
                .map(|client| readable(client.socket.as_raw_fd())),
        );
        let earliest = clients
            .iter()
            .map(|client| client.deadline)
            .chain(worker.as_ref().map(|watch| watch.deadline))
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
            let worker_ready = descriptors[2..4].iter().any(|fd| fd.revents != 0)
                || worker.as_ref().is_some_and(|watch| now >= watch.deadline);
            if worker_ready {
                return Ok(Wake::WorkerChanged);
            }
            for (index, (client, fd)) in clients.iter().zip(&descriptors[4..]).enumerate() {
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
