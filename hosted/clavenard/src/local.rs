//! Authenticate local control traffic with Linux Unix socket credentials.

use crate::backend::{Backend, Backends};
use crate::broker::Broker;
use crate::definitions::Definitions;
use crate::goals::{EgressPolicy, Goals};
use crate::protocol::{self, ErrorCode, Operation, Reply, Request, Response, VERSION};
use crate::publication::PublicationRoot;
use crate::sandbox::Sandbox;
use crate::signals::{ClientWait, Shutdown, Wake};
use crate::store::Store;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, BufReader, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SOCKET_NAME: &str = "clavenard.sock";
const MAX_CONNECTIONS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeSettings {
    version: u16,
    pub sandbox: Option<PathBuf>,
    #[serde(default)]
    additional_sandboxes: Vec<PathBuf>,
    pub machine: Option<PathBuf>,
    pub agents: Option<PathBuf>,
    pub broker: Option<PathBuf>,
    pub worker_slots: Option<u16>,
    pub publish_dir: Option<PathBuf>,
}

impl ServeSettings {
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = crate::sandbox::read_regular(path, 4096)?;
        let result: Self = serde_json::from_slice(&bytes)?;
        let paths = [
            &result.sandbox,
            &result.machine,
            &result.agents,
            &result.broker,
            &result.publish_dir,
        ];
        if result.version != 1
            || paths
                .into_iter()
                .flatten()
                .chain(&result.additional_sandboxes)
                .any(|path| !path.is_absolute())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a version 1 service configuration with absolute paths",
            ));
        }
        if result.additional_sandboxes.len() > 3
            || (!result.additional_sandboxes.is_empty() && result.sandbox.is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "additional_sandboxes needs a default Linux sandbox and at most three profiles",
            ));
        }
        Ok(result)
    }
}

pub fn serve(runtime: &Path, state: Option<&Path>, settings: &ServeSettings) -> io::Result<()> {
    let (profile, machine) = (settings.sandbox.as_deref(), settings.machine.as_deref());
    let (agents, broker) = (settings.agents.as_deref(), settings.broker.as_deref());
    let publish_dir = settings.publish_dir.as_deref();
    ensure_private_directory(runtime)?;
    // Claim the runtime before recovering state. Bind the socket once recovery succeeds.
    let lock = lock_directory(runtime, "clavenard.lock")?;
    remove_stale_socket(runtime)?;
    let mut shutdown = Shutdown::register()?;
    let store = state.map(Store::open).transpose()?;
    let default = match (profile, machine) {
        (Some(path), None) => Some(Backend::Linux(Sandbox::load(path)?)),
        (None, Some(path)) => {
            let state = state.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a Goal Machine requires durable state",
                )
            })?;
            let machine = crate::machine::Machine::load(path, state, runtime)?;
            if (agents.is_some() || broker.is_some())
                && machine.info.classification != Some(EgressPolicy::Internal)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Goal Machine inference requires an Internal profile",
                ));
            }
            Some(Backend::Kvm(machine))
        }
        (None, None) => None,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "select Linux sandboxes or one Goal Machine profile",
            ));
        }
    };
    let worker_slots = settings.worker_slots.unwrap_or(1);
    if !(1..=crate::goals::MAX_WORKER_SLOTS).contains(&worker_slots) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "worker_slots must be between 1 and 4",
        ));
    }
    let mut profiles: Vec<_> = default.into_iter().collect();
    for path in &settings.additional_sandboxes {
        profiles.push(Backend::Linux(Sandbox::load(path)?));
    }
    let backends = Backends::new(profiles, worker_slots)?;
    let definitions = agents
        .map(Definitions::load)
        .transpose()?
        .unwrap_or_default();
    let broker = broker.map(Broker::load).transpose()?;
    if publish_dir.is_some() && store.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "publication needs durable state",
        ));
    }
    let publication = publish_dir.map(PublicationRoot::open).transpose()?;
    if let (Some(store), Some(root)) = (&store, &publication) {
        store.recover_publications(root)?;
    }
    let mut goals = Goals::new(
        backends,
        store,
        definitions,
        broker,
        publication,
        worker_slots,
        effective_uid(),
    )?;
    let endpoint = Endpoint::bind(runtime, lock)?;
    crate::notify::ready()?;
    let mut clients: Vec<Client> = Vec::new();

    loop {
        goals.reap();
        let watchers: Vec<_> = clients.iter().map(Client::wait_target).collect();
        let workers: Vec<_> = goals.wait_targets().collect();
        match shutdown.wait(
            &endpoint.listener,
            &workers,
            &watchers,
            goals.outcome_retry_deadline(),
            goals.next_supervisor_wakeup()?,
        )? {
            Wake::Shutdown => break,
            Wake::WorkerChanged => {}
            Wake::Connection => {
                let (stream, _) = endpoint.listener.accept()?;
                if let Err(error) = accept_client(stream, &mut clients) {
                    eprintln!("clavenard control connection: {error}");
                }
            }
            Wake::Client(index) => match clients[index].read_request() {
                Ok(Inbound::Pending) => {}
                Ok(Inbound::Closed) => {
                    clients.swap_remove(index);
                }
                Ok(inbound) => {
                    let client = clients.swap_remove(index);
                    let result = match inbound {
                        Inbound::Request(operation) => goals.handle(client.owner, operation),
                        Inbound::UnsupportedVersion => Reply::error(
                            ErrorCode::UnsupportedVersion,
                            "expected control protocol version 1",
                        ),
                        _ => Reply::error(
                            ErrorCode::InvalidRequest,
                            "expected a supported request within the frame deadline and limit",
                        ),
                    };
                    if let Err(error) = send_reply(&client.stream, result) {
                        eprintln!("clavenard control reply: {error}");
                    }
                }
                Err(error) => {
                    clients.swap_remove(index);
                    eprintln!("clavenard control connection: {error}");
                }
            },
        }
    }
    goals.shutdown()
}

fn accept_client(stream: UnixStream, clients: &mut Vec<Client>) -> io::Result<()> {
    let owner = verify_peer(&stream)?;
    if clients.len() == MAX_CONNECTIONS {
        return send_reply(
            &stream,
            Reply::error(ErrorCode::Limit, "too many active control connections"),
        );
    }
    stream.set_nonblocking(true)?;
    clients.push(Client {
        stream,
        owner,
        deadline: Instant::now() + TIMEOUT,
        input: Vec::new(),
    });
    Ok(())
}

fn send_reply(stream: &UnixStream, reply: Reply) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(Duration::from_millis(100)))?;
    protocol::write_response(stream, &reply.into())
}

struct Endpoint {
    listener: UnixListener,
    socket: PathBuf,
    identity: (u64, u64),
    _lock: File,
}

impl Endpoint {
    fn bind(runtime: &Path, lock: File) -> io::Result<Self> {
        let socket = runtime.join(SOCKET_NAME);
        let listener = with_socket_address(runtime, |address| UnixListener::bind(address))?;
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

fn with_socket_address<T>(
    runtime: &Path,
    operation: impl FnOnce(&Path) -> io::Result<T>,
) -> io::Result<T> {
    // Keep the socket in the runtime directory using an address that fits in sockaddr_un.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(runtime)?;
    let address = Path::new("/proc/self/fd")
        .join(directory.as_raw_fd().to_string())
        .join(SOCKET_NAME);
    operation(&address)
}

fn remove_stale_socket(runtime: &Path) -> io::Result<()> {
    let socket = runtime.join(SOCKET_NAME);
    let info = match fs::symlink_metadata(&socket) {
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
    match with_socket_address(runtime, |address| UnixStream::connect(address)) {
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
    let mut stream = with_socket_address(runtime, |address| UnixStream::connect(address))?;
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

struct Client {
    stream: UnixStream,
    owner: libc::uid_t,
    deadline: Instant,
    input: Vec<u8>,
}

enum Inbound {
    Pending,
    Closed,
    Malformed,
    UnsupportedVersion,
    Request(Operation),
}

impl Client {
    fn wait_target(&self) -> ClientWait<'_> {
        ClientWait {
            socket: self.stream.as_fd(),
            deadline: self.deadline,
        }
    }

    fn read_request(&mut self) -> io::Result<Inbound> {
        if Instant::now() >= self.deadline {
            return Ok(Inbound::Malformed);
        }
        let mut bytes = [0; 1024];
        while self.input.len() < protocol::MAX_REQUEST {
            let count = bytes.len().min(protocol::MAX_REQUEST - self.input.len());
            match self.stream.read(&mut bytes[..count]) {
                Ok(0) if self.input.is_empty() => return Ok(Inbound::Closed),
                Ok(0) => return Ok(Inbound::Malformed),
                Ok(read) => {
                    if let Some(end) = bytes[..read].iter().position(|byte| *byte == b'\n') {
                        self.input.extend_from_slice(&bytes[..end]);
                        return Ok(match protocol::decode_request(&self.input) {
                            Ok(request) => Inbound::Request(request),
                            Err(protocol::ParseError::Malformed) => Inbound::Malformed,
                            Err(protocol::ParseError::UnsupportedVersion) => {
                                Inbound::UnsupportedVersion
                            }
                        });
                    }
                    self.input.extend_from_slice(&bytes[..read]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(Inbound::Pending);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(Inbound::Malformed)
    }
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

pub fn ensure_private_directory(runtime: &Path) -> io::Result<()> {
    if !runtime.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory must be absolute",
        ));
    }
    match DirBuilder::new().mode(0o700).create(runtime) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verify_runtime(runtime)
}

pub fn open_private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != effective_uid()
        || info.mode() & 0o077 != 0
        || info.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected a private regular file owned by this user",
        ));
    }
    Ok(file)
}

pub fn lock_directory(directory: &Path, name: &str) -> io::Result<File> {
    let lock = open_private_file(&directory.join(name))?;
    // SAFETY: The caller holds the descriptor for the whole exclusive session.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::WouldBlock {
            Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "directory is already in use",
            ))
        } else {
            Err(error)
        };
    }
    Ok(lock)
}

pub fn verify_runtime(runtime: &Path) -> io::Result<()> {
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
