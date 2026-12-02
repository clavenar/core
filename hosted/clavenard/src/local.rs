//! Authenticate local control traffic with Linux Unix socket credentials.

use crate::protocol::{self, Operation, Reply, Request, Response, VERSION};
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

const SOCKET_NAME: &str = "clavenard.sock";
const TIMEOUT: Duration = Duration::from_secs(2);

pub fn serve(runtime: &Path) -> io::Result<()> {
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
    let socket = runtime.join(SOCKET_NAME);
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, Permissions::from_mode(0o600))?;

    for connection in listener.incoming() {
        let connection = connection?;
        if let Err(error) = serve_connection(connection) {
            eprintln!("clavenard control connection: {error}");
        }
    }
    Ok(())
}

pub fn call(runtime: &Path, operation: Operation) -> io::Result<Response> {
    verify_runtime(runtime)?;
    let mut stream = UnixStream::connect(runtime.join(SOCKET_NAME))?;
    verify_peer(&stream)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    protocol::write_request(
        &mut stream,
        &Request {
            version: VERSION,
            request: operation,
        },
    )?;
    let response = protocol::read_response(&mut BufReader::new(stream))?;
    if response.version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the daemon uses an unsupported protocol version",
        ));
    }
    Ok(response)
}

fn serve_connection(mut stream: UnixStream) -> io::Result<()> {
    use protocol::ErrorCode;

    verify_peer(&stream)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let result = match protocol::read_request(&mut BufReader::new(&stream)) {
        Err(_) => Reply::Error {
            code: ErrorCode::InvalidRequest,
            message: "expected a supported request within the frame limit".into(),
        },
        Ok(request) if request.version != VERSION => Reply::Error {
            code: ErrorCode::UnsupportedVersion,
            message: "expected control protocol version 1".into(),
        },
        Ok(Request {
            request: Operation::Features {},
            ..
        }) => Reply::Features {
            backend: "linux".into(),
        },
    };
    protocol::write_response(&mut stream, &result.into())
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

fn verify_peer(stream: &UnixStream) -> io::Result<()> {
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
    Ok(())
}
