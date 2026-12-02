//! Operator admission for the offline native Goal Machine profile.

use crate::cgroup::{Delegation, Domain, ResourceLimits};
use crate::sandbox::{Run, read_regular};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// Linux uapi/linux/kvm.h, _IO(KVMIO, 0x00).
const KVM_GET_API_VERSION: libc::c_ulong = 0xae00;
const KVM_API_VERSION: libc::c_int = 12;
const MAX_PROFILE_BYTES: u64 = 4096;
const MAX_MANIFEST_BYTES: u64 = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachinePlan {
    version: u16,
    bridge: PathBuf,
    bridge_sha256: String,
    bundle: PathBuf,
    bundle_sha256: String,
    limits: ResourceLimits,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineInfo {
    pub profile: String,
    pub accelerator: String,
    pub bridge_sha256: String,
    pub bundle_sha256: String,
    pub policy_sha256: String,
    pub limits: ResourceLimits,
    pub worker_sha256: String,
    pub module_sha256: String,
}

#[derive(Deserialize)]
struct Build {
    target: String,
    local_rank_model_sha256: String,
    portable_worker_sha256: String,
}

impl MachinePlan {
    pub fn inspect(path: &Path) -> io::Result<MachineInfo> {
        Self::read(path)?.check()
    }

    fn read(path: &Path) -> io::Result<Self> {
        serde_json::from_slice(&read_regular(path, MAX_PROFILE_BYTES)?).map_err(io::Error::other)
    }

    fn check(&self) -> io::Result<MachineInfo> {
        if self.version != 1 || !self.bundle.is_absolute() {
            return Err(invalid(
                "expected a version 1 absolute native machine profile",
            ));
        }
        self.limits.validate()?;
        let bridge = read_regular(&self.bridge, 128 * 1024)?;
        if sha256(&bridge) != self.bridge_sha256 {
            return Err(invalid("native machine bridge SHA-256 differs"));
        }
        let manifest = read_regular(&self.bundle.join("SHA256SUMS"), MAX_MANIFEST_BYTES)?;
        if sha256(&manifest) != self.bundle_sha256 {
            return Err(invalid("native release manifest SHA-256 differs"));
        }
        let manifest = std::str::from_utf8(&manifest).map_err(io::Error::other)?;
        let metadata_digest = manifest
            .lines()
            .find_map(|line| line.strip_suffix("  build.json"))
            .ok_or_else(|| invalid("native release manifest lacks build metadata"))?;
        let metadata = read_regular(&self.bundle.join("build.json"), MAX_MANIFEST_BYTES)?;
        if sha256(&metadata) != metadata_digest {
            return Err(invalid("native release build metadata SHA-256 differs"));
        }
        let build: Build = serde_json::from_slice(&metadata)?;
        if build.target != "x86_64-unknown-none"
            || !digest_valid(&build.local_rank_model_sha256)
            || !digest_valid(&build.portable_worker_sha256)
        {
            return Err(invalid(
                "expected AMD64 native release with a measured rank worker",
            ));
        }
        let mut policy = Sha256::new();
        policy.update(b"clavenar-hosted-kvm-rank-v1\0");
        policy.update(serde_json::to_vec(&(
            &self.bridge_sha256,
            &self.bundle_sha256,
            self.limits,
        ))?);
        Ok(MachineInfo {
            profile: "amd64-kvm-rank-v1".into(),
            accelerator: "kvm".into(),
            bridge_sha256: self.bridge_sha256.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            policy_sha256: format!("{:x}", policy.finalize()),
            limits: self.limits,
            worker_sha256: build.portable_worker_sha256,
            module_sha256: build.local_rank_model_sha256,
        })
    }
}

pub struct Machine {
    plan: MachinePlan,
    pub info: MachineInfo,
    pub delegation: Delegation,
    records: PathBuf,
}

impl Machine {
    pub fn load(path: &Path, state: &Path) -> io::Result<Self> {
        if cfg!(not(target_arch = "x86_64")) {
            return Err(invalid(
                "the Goal Machine profile requires an AMD64 Linux host",
            ));
        }
        let plan = MachinePlan::read(path)?;
        let info = plan.check()?;
        check_kvm()?;
        let delegation = Delegation::discover(info.limits)?;
        let records = state.join("machines");
        crate::local::ensure_private_directory(&records)?;
        Ok(Self {
            plan,
            info,
            delegation,
            records,
        })
    }

    pub fn spawn(
        &self,
        id: &str,
        domain: Option<Domain>,
        timeout_ms: u32,
        cpu_ms: Option<u32>,
    ) -> io::Result<Run> {
        let procs = domain
            .as_ref()
            .ok_or_else(|| invalid("a Goal Machine requires a delegated domain"))?
            .procs()?;
        let procs_fd = procs.as_raw_fd();
        // SAFETY: getpid has no arguments.
        let parent = unsafe { libc::getpid() };
        let mut command = Command::new("/usr/bin/python3");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-E", "-B"])
            .arg(&self.plan.bridge)
            .args([
                "--arch",
                "amd64",
                "--accel",
                "kvm",
                "--standalone",
                "--rank-result",
                "--run-goal",
                "local-rank",
                "--bundle",
            ])
            .arg(&self.plan.bundle)
            .arg("--bundle-sha256")
            .arg(&self.plan.bundle_sha256)
            .arg("--lease-ms")
            .arg(timeout_ms.to_string())
            .arg("--machine-dir")
            .arg(self.records.join(id))
            .stdin(Stdio::null())
            .stderr(Stdio::null());

        // SAFETY: The pre-exec closure only calls libc with the live admission fd and parent PID.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                if libc::write(procs_fd, b"0".as_ptr().cast(), 1) != 1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Run::spawn(&mut command, domain, timeout_ms, cpu_ms)
    }
}

fn check_kvm() -> io::Result<()> {
    // SAFETY: geteuid has no arguments.
    if unsafe { libc::geteuid() } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "run Goal Machines as a non-root user",
        ));
    }
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/kvm")?;
    // SAFETY: KVM_GET_API_VERSION accepts a device descriptor and no payload.
    let version = unsafe { libc::ioctl(device.as_raw_fd(), KVM_GET_API_VERSION) };
    if version < 0 {
        return Err(io::Error::last_os_error());
    }
    if version != KVM_API_VERSION {
        return Err(invalid(
            "the Goal Machine requires the stable Linux KVM API",
        ));
    }
    Ok(())
}

fn digest_valid(value: &str) -> bool {
    value.len() == 64 && crate::protocol::decode_hex(value, 32).is_some()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
