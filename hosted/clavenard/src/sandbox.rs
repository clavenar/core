//! Launch the operator-pinned Linux worker in a private namespace.

use crate::cgroup::{Delegation, Domain, ResourceLimits};
use crate::linux_elf::{self, Runtime};
use crate::process::Run;
use crate::publication::{Publication, PublicationSource, PublicationState};
use crate::seccomp::SyscallProfile;
use crate::tool_ledger::ToolEvidence;
use clavenar_kernel_portable::cpio;
use clv_wasm::{MAX_PREOPEN_FILES, WasiInputFile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const MAX_INPUT_BYTES: usize = clv_wasm::MAX_STDIN_BYTES;
const WORKSPACE_BYTES: u32 = 64 * 1024;
const WORKSPACE_PAGE_BYTES: u32 = 4096;
const MAX_PROFILE_BYTES: u64 = 4096;
const MAX_TREE_RECEIPT_BYTES: u64 = 8192;
const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PORTABLE_MODULE_BYTES: u64 = clv_wasm::MAX_MODULE_BYTES as u64;
const MAX_ARGUMENTS: usize = 16;
const MAX_ARG_BYTES: usize = 256;
const MAX_RUNTIME_LIBRARIES: usize = 8;
const MAX_RUNTIME_BYTES: u64 = 8 * 1024 * 1024;

pub(crate) fn valid_workspace_bytes(bytes: u32) -> bool {
    // The AMD64 Linux profile allocates tmpfs data in whole pages.
    (WORKSPACE_PAGE_BYTES..=WORKSPACE_BYTES).contains(&bytes)
        && bytes.is_multiple_of(WORKSPACE_PAGE_BYTES)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u16,
    launcher: PathBuf,
    worker: Image,
    module: Option<Image>,
    glibc_runtime: Option<GlibcProfile>,
    limits: Option<ResourceLimits>,
    input_max_bytes: Option<u16>,
    #[serde(default)]
    input_format: InputFormat,
    #[serde(default)]
    syscalls: SyscallProfile,
    #[serde(default)]
    arguments: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Image {
    pub(crate) file: PathBuf,
    pub(crate) sha256: String,
}

impl Image {
    pub(crate) fn read_checked(&self, limit: u64) -> io::Result<Vec<u8>> {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GlibcProfile {
    loader: Image,
    libraries: Vec<RuntimeLibrary>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeLibrary {
    name: String,
    image: Image,
}

struct ReadOnlyMount {
    target: PathBuf,
    image: File,
    mode: &'static str,
}

impl GlibcProfile {
    fn load(&self, policy: &mut Sha256) -> io::Result<Vec<ReadOnlyMount>> {
        let mut libraries: Vec<_> = self.libraries.iter().collect();
        libraries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        if libraries.len() > MAX_RUNTIME_LIBRARIES
            || libraries.iter().any(|library| {
                !library.name.starts_with("lib")
                    || library.name.len() > 64
                    || !library.name.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+')
                    })
            })
            || libraries
                .windows(2)
                .any(|pair| pair[0].name == pair[1].name)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid glibc runtime library names or count",
            ));
        }

        policy.update(b"\0glibc-runtime-v1\0");
        let mut remaining = MAX_RUNTIME_BYTES;
        let mut mounts = Vec::with_capacity(libraries.len() + 1);
        for (target, image) in std::iter::once((linux_elf::GLIBC_LOADER.to_owned(), &self.loader))
            .chain(
                libraries
                    .iter()
                    .map(|library| (format!("/lib/{}", library.name), &library.image)),
            )
        {
            let bytes = image.read_checked(remaining)?;
            if !linux_elf::shared_runtime(&bytes)
                .is_some_and(|kind| target != linux_elf::GLIBC_LOADER || kind == Runtime::Static)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the glibc runtime requires a standalone loader and native ELF64 shared objects",
                ));
            }
            remaining -= bytes.len() as u64;
            policy.update(serde_json::to_vec(&(&target, &image.sha256))?);
            let mode = if target == linux_elf::GLIBC_LOADER {
                "0555"
            } else {
                "0444"
            };
            mounts.push(ReadOnlyMount {
                target: target.into(),
                image: seal_bytes(c"clavenar-glibc-runtime", &bytes)?,
                mode,
            });
        }
        Ok(mounts)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum InputFormat {
    #[default]
    File,
    Newc,
}

impl InputFormat {
    fn is_file(&self) -> bool {
        *self == Self::File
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
    #[serde(default, skip_serializing_if = "InputFormat::is_file")]
    input_format: InputFormat,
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
        crate::protocol::valid_id(&self.source_machine_id)
            && crate::protocol::valid_id(&self.approved_machine_id)
            && crate::protocol::valid_sha256(&self.tree_sha256)
            && self.file_sha256 == sha256
            && self
                .backup_sha256
                .as_deref()
                .is_none_or(crate::protocol::valid_sha256)
            && self.guest_path.strip_prefix("/work/").is_some_and(|path| {
                path.splitn(4, '/').all(|component| {
                    (1..=64).contains(&component.len())
                        && component.as_bytes()[0].is_ascii_alphanumeric()
                        && component
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                })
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
        let export: Export = serde_json::from_slice(&read_regular(path, MAX_TREE_RECEIPT_BYTES)?)?;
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
    pub fn is_direct(&self) -> bool {
        self.tool.is_none() && self.publication.is_none() && self.native_tree.is_none()
    }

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
            && self
                .grant_id
                .as_deref()
                .is_none_or(crate::protocol::valid_id)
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
            InputOrigin::Direct => self.is_direct(),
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
    pub fn reopen(&self) -> io::Result<File> {
        reopen(
            self.sealed
                .as_ref()
                .ok_or_else(|| io::Error::other("the input grant is no longer sealed"))?,
        )
    }

    pub fn restored(receipt: InputReceipt) -> Self {
        Self {
            sealed: None,
            receipt,
        }
    }

    pub fn delegated(&self) -> io::Result<Self> {
        let sealed = self.reopen()?;
        let mut receipt = self.receipt.clone();
        receipt.grant_id = Some(crate::protocol::random_id()?);
        Ok(Self {
            sealed: Some(sealed),
            receipt,
        })
    }

    pub fn reissue_direct(data: &[u8], receipt: &InputReceipt) -> io::Result<Self> {
        Ok(Self::reuse_receipt(
            seal_bytes(c"clavenar-input", data)?,
            receipt,
        ))
    }

    pub fn reissue_delegation(&self, receipt: &InputReceipt) -> io::Result<Self> {
        if !self.receipt.permits_reissued_snapshot(receipt) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "delegated input differs from its source",
            ));
        }
        Ok(Self::reuse_receipt(self.reopen()?, receipt))
    }

    fn reuse_receipt(sealed: File, previous: &InputReceipt) -> Self {
        let mut receipt = previous.clone();
        receipt.state = InputState::Issued;
        Self {
            sealed: Some(sealed),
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
    runtime: Vec<ReadOnlyMount>,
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
            || (profile.module.is_some() && !profile.input_format.is_file())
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
                "invalid Linux worker profile",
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
        if !profile.input_format.is_file() {
            policy.update(b"\0input-format-newc\0");
        }
        let (profile_name, runtime) = match (linux_elf::runtime(&bytes), profile.glibc_runtime) {
            (Some(Runtime::Static), None) => ("linux-static-v1", Vec::new()),
            (Some(Runtime::Glibc), Some(runtime)) if module.is_none() => {
                ("linux-glibc-v1", runtime.load(&mut policy)?)
            }
            (_, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the profile requires a native static ELF64 worker",
                ));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the profile requires an AMD64 ELF64 worker using the glibc loader",
                ));
            }
        };
        let policy_sha256 = format!("{:x}", policy.finalize());
        let filter = seal_bytes(c"clavenar-syscalls", &profile.syscalls.filter()?)?;
        Ok(Self {
            launcher: profile.launcher,
            image: seal_bytes(c"clavenar-worker", &bytes)?,
            module,
            runtime,
            filter,
            arguments: profile.arguments,
            delegation: profile.limits.map(Delegation::discover).transpose()?,
            info: SandboxInfo {
                profile: profile_name.into(),
                worker_sha256: digest,
                module_sha256: profile.module.map(|image| image.sha256),
                policy_sha256,
                workspace_bytes: WORKSPACE_BYTES,
                limits: profile.limits,
                input_max_bytes: profile.input_max_bytes,
                input_format: profile.input_format,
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

    pub fn requires_input(&self) -> bool {
        !self.info.input_format.is_file()
    }

    pub fn validate_input(&self, bytes: &[u8]) -> io::Result<()> {
        if self.requires_input() {
            archive_files(bytes)?;
        }
        Ok(())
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
        workspace_bytes: Option<u32>,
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
        let mut input = input
            .and_then(|grant| grant.sealed.as_ref())
            .map(reopen)
            .transpose()?;
        let files = if self.requires_input() {
            let archive = input.take().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the worker needs a sealed input archive",
                )
            })?;
            archive_mounts(archive)?
        } else {
            Vec::new()
        };
        let input_fd = input.as_ref().map(AsRawFd::as_raw_fd);
        let module = self.module.as_ref().map(reopen).transpose()?;
        let module_fd = module.as_ref().map(AsRawFd::as_raw_fd);
        let image_fd = image.as_raw_fd();
        let mounts = self
            .runtime
            .iter()
            .chain(&files)
            .map(|mount| Ok((mount, reopen(&mount.image)?)))
            .collect::<io::Result<Vec<_>>>()?;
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
            .arg(
                workspace_bytes
                    .unwrap_or(self.info.workspace_bytes)
                    .to_string(),
            )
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
        if self.requires_input() {
            command.args(["--dir", "/input"]);
        }
        for (mount, image) in &mounts {
            command
                .args(["--perms", mount.mode, "--ro-bind-data"])
                .arg(image.as_raw_fd().to_string())
                .arg(&mount.target);
        }
        if !self.runtime.is_empty() {
            command.args(["--setenv", "LD_LIBRARY_PATH", "/lib"]);
        }
        if workspace_bytes.is_some() || !self.runtime.is_empty() || self.requires_input() {
            command.args(["--remount-ro", "/"]);
        }
        command.args(["--", "/worker"]).args(&self.arguments);

        let inherited_fds: Vec<_> = [Some(image_fd), Some(filter_fd), input_fd, module_fd]
            .into_iter()
            .flatten()
            .chain(mounts.iter().map(|(_, image)| image.as_raw_fd()))
            .collect();
        // SAFETY: The child uses only fcntl and write on descriptors held until spawn returns.
        unsafe {
            command.pre_exec(move || {
                if let Some(fd) = procs_fd
                    && libc::write(fd, b"0".as_ptr().cast(), 1) != 1
                {
                    return Err(io::Error::last_os_error());
                }
                for &fd in &inherited_fds {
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

pub(crate) fn archive_files(bytes: &[u8]) -> io::Result<Vec<WasiInputFile<'_>>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sealed newc input archive",
        )
    };
    let members = cpio::regular_members::<MAX_PREOPEN_FILES>(bytes).ok_or_else(invalid)?;
    let files: Vec<_> = members
        .into_iter()
        .flatten()
        .map(|entry| WasiInputFile {
            name: entry.name,
            bytes: entry.contents,
        })
        .collect();
    WasiInputFile::validate(&files).map_err(|_| invalid())?;
    Ok(files)
}

fn archive_mounts(archive: File) -> io::Result<Vec<ReadOnlyMount>> {
    let mut bytes = Vec::new();
    archive
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the input archive exceeds its byte limit",
        ));
    }
    let root = Path::new("/input");
    archive_files(&bytes)?
        .into_iter()
        .map(|entry| {
            Ok(ReadOnlyMount {
                target: root.join(OsStr::from_bytes(entry.name)),
                image: seal_bytes(c"clavenar-input-file", entry.bytes)?,
                mode: "0444",
            })
        })
        .collect()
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
