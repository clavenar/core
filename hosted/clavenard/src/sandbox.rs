//! Launch the operator-pinned Linux worker in a private namespace.

use crate::cgroup::{Delegation, Domain, ResourceLimits, ResourceUsage};
use crate::linux_elf;
use crate::publication::{Publication, PublicationSource, PublicationState};
use crate::seccomp::SyscallProfile;
use crate::tool_ledger::ToolEvidence;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_INPUT_BYTES: usize = 2048;
const WORKSPACE_BYTES: u32 = 64 * 1024;
const MAX_PROFILE_BYTES: u64 = 4096;
const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PORTABLE_MODULE_BYTES: u64 = clv_wasm::MAX_MODULE_BYTES as u64;
const MAX_ARGUMENTS: usize = 16;
const MAX_ARG_BYTES: usize = 256;
pub const OUTPUT_LIMIT: usize = 4096;
const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(10);
pub const MAX_WALL_MS: u32 = 3000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u16,
    launcher: PathBuf,
    worker: Image,
    module: Option<Image>,
    limits: Option<ResourceLimits>,
    input_max_bytes: Option<u16>,
    #[serde(default)]
    syscalls: SyscallProfile,
    #[serde(default)]
    arguments: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    file: PathBuf,
    sha256: String,
}

impl Image {
    fn read_checked(&self, limit: u64) -> io::Result<Vec<u8>> {
        let bytes = read_regular(&self.file, limit)?;
        if format!("{:x}", Sha256::digest(&bytes)) != self.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "image SHA-256 differs from the profile",
            ));
        }
        Ok(bytes)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxInfo {
    profile: String,
    worker_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    module_sha256: Option<String>,
    #[serde(default)]
    policy_sha256: String,
    #[serde(default)]
    workspace_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limits: Option<ResourceLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_max_bytes: Option<u16>,
    syscalls: SyscallProfile,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InputReceipt {
    pub sha256: String,
    pub bytes: u16,
    pub state: InputState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_tree: Option<NativeTreeSource>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NativeTreeSource {
    pub source_machine_id: String,
    pub approved_machine_id: String,
    pub tree_sha256: String,
    pub guest_path: String,
    pub file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
}

impl NativeTreeSource {
    fn valid_for(&self, sha256: &str) -> bool {
        crate::ledger::valid_id(&self.source_machine_id)
            && crate::ledger::valid_id(&self.approved_machine_id)
            && crate::protocol::valid_sha256(&self.tree_sha256)
            && self.file_sha256 == sha256
            && self
                .backup_sha256
                .as_deref()
                .is_none_or(crate::protocol::valid_sha256)
            && self.guest_path.strip_prefix("/work/").is_some_and(|name| {
                (1..=32).contains(&name.len())
                    && name.as_bytes()[0].is_ascii_alphanumeric()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
    }

    pub fn matches_bytes(&self, data: &[u8]) -> bool {
        self.valid_for(&format!("{:x}", Sha256::digest(data)))
    }

    fn permits_reissue_from(&self, current: &Self) -> bool {
        self == current
            || (self.backup_sha256.is_some()
                && self.backup_sha256 == current.backup_sha256
                && self.source_machine_id == current.source_machine_id
                && self.tree_sha256 == current.tree_sha256
                && self.guest_path == current.guest_path
                && self.file_sha256 == current.file_sha256)
    }

    pub fn from_export(path: &Path, data: &[u8]) -> io::Result<Self> {
        #[derive(Deserialize)]
        struct Export {
            machine_id: String,
            guest_path: String,
            tree_sha256: String,
            sha256: String,
            bytes: usize,
            native_tree: NativeTreeSource,
        }
        let export: Export = serde_json::from_slice(&read_regular(path, 4096)?)?;
        let source = export.native_tree;
        if export.machine_id != source.approved_machine_id
            || export.guest_path != source.guest_path
            || export.tree_sha256 != source.tree_sha256
            || export.sha256 != source.file_sha256
            || export.bytes != data.len()
            || !source.matches_bytes(data)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the native file export receipt differs from the selected input",
            ));
        }
        Ok(source)
    }
}

pub enum InputOrigin {
    Direct,
    Tool(ToolEvidence),
    Publication(PublicationSource),
    NativeTree(NativeTreeSource),
}

impl InputReceipt {
    pub fn matches_publication(&self, receipt: &Publication) -> bool {
        receipt.state == PublicationState::Published
            && self
                .publication
                .as_ref()
                .is_some_and(|source| source.matches_receipt(receipt))
            && self.sha256 == receipt.scope.output_sha256
            && self.bytes == receipt.scope.bytes
    }

    pub fn valid_for(&self, goal: &crate::goals::GoalId) -> bool {
        usize::from(self.bytes) <= MAX_INPUT_BYTES
            && crate::protocol::valid_sha256(&self.sha256)
            && self.grant_id.as_deref().is_none_or(crate::ledger::valid_id)
            && self
                .publication
                .as_ref()
                .is_none_or(|source| self.tool.is_none() && source.valid_for(goal))
            && self.native_tree.as_ref().is_none_or(|source| {
                self.tool.is_none() && self.publication.is_none() && source.valid_for(&self.sha256)
            })
    }

    pub fn permits_reissued_snapshot(&self, other: &Self) -> bool {
        self.sha256 == other.sha256
            && self.bytes == other.bytes
            && self.tool == other.tool
            && match (&self.native_tree, &other.native_tree) {
                (Some(expected), Some(current)) => expected.permits_reissue_from(current),
                (None, None) => true,
                _ => false,
            }
            && match (&self.publication, &other.publication) {
                (Some(expected), Some(current)) => expected.permits_reissue_from(current),
                (None, None) => true,
                _ => false,
            }
    }

    pub fn matches_payload(&self, bytes: &[u8], origin: &InputOrigin, reissue: bool) -> bool {
        let same_origin = match origin {
            InputOrigin::Direct => {
                self.tool.is_none() && self.publication.is_none() && self.native_tree.is_none()
            }
            InputOrigin::Tool(tool) => {
                self.tool.as_ref() == Some(tool)
                    && self.publication.is_none()
                    && self.native_tree.is_none()
            }
            InputOrigin::Publication(publication) => {
                self.tool.is_none()
                    && self.native_tree.is_none()
                    && self.publication.as_ref().is_some_and(|expected| {
                        expected == publication
                            || reissue && expected.permits_reissue_from(publication)
                    })
            }
            InputOrigin::NativeTree(source) => {
                self.tool.is_none()
                    && self.publication.is_none()
                    && self.native_tree.as_ref().is_some_and(|expected| {
                        expected == source || reissue && expected.permits_reissue_from(source)
                    })
            }
        };
        same_origin
            && usize::from(self.bytes) == bytes.len()
            && self.sha256 == format!("{:x}", Sha256::digest(bytes))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputState {
    Issued,
    Dispatched,
    Discarded,
    Revoked,
}

pub struct InputGrant {
    sealed: Option<File>,
    pub receipt: InputReceipt,
}

impl InputGrant {
    pub fn restored(receipt: InputReceipt) -> Self {
        Self {
            sealed: None,
            receipt,
        }
    }

    pub fn from_bytes(bytes: &[u8], origin: InputOrigin) -> io::Result<Self> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "goal input is too large",
            ));
        }
        let (tool, publication, native_tree) = match origin {
            InputOrigin::Direct => (None, None, None),
            InputOrigin::Tool(tool) => (Some(tool), None, None),
            InputOrigin::Publication(publication) => (None, Some(publication), None),
            InputOrigin::NativeTree(source) => (None, None, Some(source)),
        };
        Ok(Self {
            sealed: Some(seal_bytes(c"clavenar-input", bytes)?),
            receipt: InputReceipt {
                sha256: format!("{:x}", Sha256::digest(bytes)),
                bytes: bytes.len() as u16,
                state: InputState::Issued,
                grant_id: Some(crate::protocol::random_id()?),
                publication,
                tool,
                native_tree,
            },
        })
    }

    pub fn dispatch(&mut self) {
        if self.sealed.take().is_some() {
            self.receipt.state = InputState::Dispatched;
        }
    }

    pub fn revoke(&mut self) {
        self.sealed = None;
        self.receipt.state = InputState::Revoked;
    }

    pub fn discard_unstarted(&mut self) {
        if self.sealed.take().is_some() {
            self.receipt.state = InputState::Discarded;
        }
    }

    pub fn read_file(path: &Path) -> io::Result<Vec<u8>> {
        read_regular(path, MAX_INPUT_BYTES as u64)
    }
}

pub struct Sandbox {
    launcher: PathBuf,
    image: File,
    module: Option<File>,
    filter: File,
    arguments: Vec<String>,
    delegation: Option<Delegation>,
    info: SandboxInfo,
}

impl Sandbox {
    pub fn load(path: &Path) -> io::Result<Self> {
        // SAFETY: geteuid has no arguments.
        if unsafe { libc::geteuid() } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "run the Hosted sandbox as a non-root user",
            ));
        }
        let profile: Profile = serde_json::from_slice(&read_regular(path, MAX_PROFILE_BYTES)?)?;
        if profile.version != 1
            || !profile.launcher.is_absolute()
            || !profile.launcher.metadata()?.is_file()
            || profile
                .input_max_bytes
                .is_some_and(|maximum| usize::from(maximum) > MAX_INPUT_BYTES)
            || profile.arguments.len() > MAX_ARGUMENTS
            || profile
                .arguments
                .iter()
                .any(|arg| arg.len() > MAX_ARG_BYTES || arg.contains('\0'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid static worker profile",
            ));
        }

        let bytes = profile.worker.read_checked(MAX_IMAGE_BYTES)?;
        let digest = profile.worker.sha256;
        let module = profile
            .module
            .as_ref()
            .map(|image| {
                let bytes = image.read_checked(MAX_PORTABLE_MODULE_BYTES)?;
                seal_bytes(c"clavenar-wasm-module", &bytes)
            })
            .transpose()?;
        if !linux_elf::is_static_executable(&bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the profile requires a native static ELF64 worker",
            ));
        }
        let mut policy = Sha256::new();
        policy.update(b"clavenar-linux-static-policy-v1\0");
        policy.update(serde_json::to_vec(&(
            &digest,
            &profile.arguments,
            profile.limits,
            profile.syscalls,
            WORKSPACE_BYTES,
        ))?);
        if let Some(module) = &profile.module {
            policy.update(b"\0wasm-module-sha256\0");
            policy.update(module.sha256.as_bytes());
        }
        if let Some(maximum) = profile.input_max_bytes {
            policy.update(b"\0input-max-bytes\0");
            policy.update(maximum.to_le_bytes());
        }
        let policy_sha256 = format!("{:x}", policy.finalize());
        let filter = seal_bytes(c"clavenar-syscalls", &profile.syscalls.filter()?)?;
        Ok(Self {
            launcher: profile.launcher,
            image: seal_bytes(c"clavenar-worker", &bytes)?,
            module,
            filter,
            arguments: profile.arguments,
            delegation: profile.limits.map(Delegation::discover).transpose()?,
            info: SandboxInfo {
                profile: "linux-static-v1".into(),
                worker_sha256: digest,
                module_sha256: profile.module.map(|image| image.sha256),
                policy_sha256,
                workspace_bytes: WORKSPACE_BYTES,
                limits: profile.limits,
                input_max_bytes: profile.input_max_bytes,
                syscalls: profile.syscalls,
            },
        })
    }

    pub fn info(&self) -> SandboxInfo {
        self.info.clone()
    }

    pub fn policy_sha256(&self) -> &str {
        &self.info.policy_sha256
    }

    pub fn module_sha256(&self) -> Option<&str> {
        self.info.module_sha256.as_deref()
    }

    pub fn worker_sha256(&self) -> &str {
        &self.info.worker_sha256
    }

    pub(super) fn input_max_bytes(&self) -> Option<usize> {
        self.info.input_max_bytes.map(usize::from)
    }

    pub fn limits(&self) -> Option<ResourceLimits> {
        self.info.limits
    }

    pub fn delegation(&self) -> Option<&Delegation> {
        self.delegation.as_ref()
    }

    pub fn spawn(
        &self,
        domain: Option<Domain>,
        timeout_ms: u32,
        cpu_ms: Option<u32>,
        input: Option<&InputGrant>,
    ) -> io::Result<Run> {
        if let (Some(grant), Some(maximum)) = (input, self.input_max_bytes())
            && usize::from(grant.receipt.bytes) > maximum
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the sealed input exceeds this execution profile's byte limit",
            ));
        }
        let procs = domain.as_ref().map(Domain::procs).transpose()?;
        let procs_fd = procs.as_ref().map(AsRawFd::as_raw_fd);
        // Opening the sealed inode again gives each launch its own cursor.
        let image = reopen(&self.image)?;
        let filter = reopen(&self.filter)?;
        let filter_fd = filter.as_raw_fd();
        let input = input
            .and_then(|grant| grant.sealed.as_ref())
            .map(reopen)
            .transpose()?;
        let input_fd = input.as_ref().map(AsRawFd::as_raw_fd);
        let module = self.module.as_ref().map(reopen).transpose()?;
        let module_fd = module.as_ref().map(AsRawFd::as_raw_fd);
        let image_fd = image.as_raw_fd();
        let mut command = Command::new(&self.launcher);
        command
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "--unshare-user",
                "--disable-userns",
                "--assert-userns-disabled",
                "--unshare-pid",
                "--unshare-net",
                "--unshare-uts",
                "--unshare-ipc",
                "--unshare-cgroup",
                "--cap-drop",
                "ALL",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--perms",
                "0555",
                "--ro-bind-data",
            ])
            .arg(image_fd.to_string())
            .args(["/worker", "--perms", "0700", "--size"])
            .arg(WORKSPACE_BYTES.to_string())
            .args(["--tmpfs", "/work", "--chdir", "/work"]);
        command.arg("--seccomp").arg(filter_fd.to_string());
        if let Some(fd) = input_fd {
            command
                .args(["--perms", "0444", "--ro-bind-data"])
                .arg(fd.to_string())
                .arg("/input");
        }
        if let Some(fd) = module_fd {
            command
                .args(["--perms", "0444", "--ro-bind-data"])
                .arg(fd.to_string())
                .arg("/module");
        }
        command.args(["--", "/worker"]).args(&self.arguments);

        // SAFETY: The child uses only fcntl and write on descriptors held until spawn returns.
        unsafe {
            command.pre_exec(move || {
                if let Some(fd) = procs_fd
                    && libc::write(fd, b"0".as_ptr().cast(), 1) != 1
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in [Some(image_fd), Some(filter_fd), input_fd, module_fd]
                    .into_iter()
                    .flatten()
                {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Run::spawn(&mut command, domain, timeout_ms, cpu_ms)
    }
}

pub fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "profile paths must be absolute",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file within the profile limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "profile input has an invalid length",
        ));
    }
    Ok(bytes)
}

fn reopen(file: &File) -> io::Result<File> {
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn seal_bytes(name: &CStr, bytes: &[u8]) -> io::Result<File> {
    // SAFETY: The name is terminated and the new descriptor has a single owner.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a new descriptor.
    let mut image = unsafe { File::from_raw_fd(fd) };
    image.write_all(bytes)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: The descriptor refers to the memfd created above.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(image)
}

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
