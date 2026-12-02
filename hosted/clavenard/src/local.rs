//! Authenticate local control traffic with Linux Unix socket credentials.

use crate::goals::Goals;
use crate::protocol::{self, Operation, Reply, Request, Response, VERSION};
use crate::sandbox::Sandbox;
use crate::signals::{Shutdown, Wake};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SOCKET_NAME: &str = "clavenard.sock";
const TIMEOUT: Duration = Duration::from_secs(2);

pub fn serve(runtime: &Path, profile: Option<&Path>) -> io::Result<()> {
    if !runtime.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime directory must be absolute",
        ));
    }
    match DirBuilder::new().mode(0o700).create(runtime) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verify_runtime(runtime)?;
    let shutdown = Shutdown::register()?;
    let sandbox = profile.map(Sandbox::load).transpose()?;
    let endpoint = Endpoint::bind(runtime)?;
    let mut goals = Goals::new(sandbox);

    loop {
        goals.reap();
        match shutdown.wait(&endpoint.listener, goals.wait_targets())? {
            Wake::Shutdown => break,
            Wake::WorkerChanged => {}
            Wake::Connection => {
                let (connection, _) = endpoint.listener.accept()?;
                if let Err(error) = serve_connection(connection, &mut goals) {
                    eprintln!("clavenard control connection: {error}");
                }
            }
        }
    }
    Ok(())
}

struct Endpoint {
    listener: UnixListener,
    socket: PathBuf,
    identity: (u64, u64),
    _lock: File,
}

impl Endpoint {
    fn bind(runtime: &Path) -> io::Result<Self> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(runtime.join("clavenard.lock"))?;
        let info = lock.metadata()?;
        if !info.is_file() || info.uid() != effective_uid() || info.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid runtime lock file",
            ));
        }
        // SAFETY: The open descriptor remains owned by Endpoint until shutdown.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::WouldBlock {
                Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "runtime directory is already in use",
                ))
            } else {
                Err(error)
            };
        }

        let socket = runtime.join(SOCKET_NAME);
        remove_stale_socket(&socket)?;
        let listener = UnixListener::bind(&socket)?;
        let info = fs::symlink_metadata(&socket)?;
        let endpoint = Self {
            listener,
            socket,
            identity: (info.dev(), info.ino()),
            _lock: lock,
        };
        fs::set_permissions(&endpoint.socket, Permissions::from_mode(0o600))?;
        Ok(endpoint)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Ok(info) = fs::symlink_metadata(&self.socket)
            && (info.dev(), info.ino()) == self.identity
        {
            let _ = fs::remove_file(&self.socket);
        }
    }
}

fn remove_stale_socket(socket: &Path) -> io::Result<()> {
    let info = match fs::symlink_metadata(socket) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !info.file_type().is_socket() || info.uid() != effective_uid() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "runtime socket path is occupied",
        ));
    }
    match UnixStream::connect(socket) {
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(socket),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "runtime socket is accepting connections",
        )),
    }
}

pub fn call(runtime: &Path, operation: Operation) -> io::Result<Response> {
    verify_runtime(runtime)?;
    let mut stream = UnixStream::connect(runtime.join(SOCKET_NAME))?;
    verify_peer(&stream)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    protocol::write_request(
        &mut stream,
        &Request {
            version: VERSION,
            request: operation,
        },
    )?;
    let response = protocol::read_response(&mut frame_reader(&stream))?;
    if response.version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the daemon uses an unsupported protocol version",
        ));
    }
    Ok(response)
}

fn serve_connection(mut stream: UnixStream, goals: &mut Goals) -> io::Result<()> {
    use protocol::ErrorCode;

    let owner = verify_peer(&stream)?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let result = match protocol::read_request(&mut frame_reader(&stream)) {
        Err(_) => Reply::error(
            ErrorCode::InvalidRequest,
            "expected a supported request within the frame limit",
        ),
        Ok(request) if request.version != VERSION => Reply::error(
            ErrorCode::UnsupportedVersion,
            "expected control protocol version 1",
        ),
        Ok(request) => {
            goals.reap();
            goals.handle(owner, request.request)
        }
    };
    protocol::write_response(&mut stream, &result.into())
}

struct TimedRead<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for TimedRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "control frame deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(self.deadline - now))?;
        self.stream.read(buffer)
    }
}

fn frame_reader(stream: &UnixStream) -> BufReader<TimedRead<'_>> {
    BufReader::new(TimedRead {
        stream,
        deadline: Instant::now() + TIMEOUT,
    })
}

fn verify_runtime(runtime: &Path) -> io::Result<()> {
    let info = fs::symlink_metadata(runtime)?;
    if !runtime.is_absolute()
        || !info.is_dir()
        || info.uid() != effective_uid()
        || info.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory must be an absolute private directory owned by this user",
        ));
    }
    Ok(())
}

fn effective_uid() -> libc::uid_t {
    // SAFETY: geteuid has no arguments and returns the caller's effective UID.
    unsafe { libc::geteuid() }
}

fn verify_peer(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: The writable ucred and length remain valid for getsockopt.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of_val(&peer) || peer.uid != effective_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer UID differs from the control owner",
        ));
    }
    Ok(peer.uid)
}
