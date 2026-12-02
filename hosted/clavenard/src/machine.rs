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

const DEFAULT_COUNTS: [u8; 2] = [4, 1];

fn default_counts() -> [u8; 2] {
    DEFAULT_COUNTS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachinePlan {
    version: u16,
    bridge: PathBuf,
    bridge_sha256: String,
    bundle: PathBuf,
    bundle_sha256: String,
    limits: ResourceLimits,
    #[serde(default = "default_counts")]
    counts: [u8; 2],
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineInfo {
    pub profile: String,
    pub accelerator: String,
    pub counts: [u8; 2],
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
        if self.counts.iter().any(|&count| count > 127) {
            return Err(invalid("rank counts must be between zero and 127"));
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
        if self.counts != DEFAULT_COUNTS {
            policy.update(b"\0counts\0");
            policy.update(self.counts);
        }
        Ok(MachineInfo {
            profile: "amd64-kvm-rank-v1".into(),
            accelerator: "kvm".into(),
            counts: self.counts,
            bridge_sha256: self.bridge_sha256.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            policy_sha256: format!("{:x}", policy.finalize()),
            limits: self.limits,
            worker_sha256: build.portable_worker_sha256,
            module_sha256: build.local_rank_model_sha256,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineReceipt {
    pub machine_id: String,
    pub bundle_sha256: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub spec_sha256: String,
    pub guest_cpu_ns: u64,
    pub output_sha256: String,
}

impl MachineReceipt {
    pub fn validates(&self, output_sha256: &str, output_bytes: usize) -> bool {
        crate::ledger::valid_id(&self.machine_id)
            && [
                &self.bundle_sha256,
                &self.kernel_sha256,
                &self.initrd_sha256,
                &self.spec_sha256,
                &self.output_sha256,
            ]
            .into_iter()
            .all(|sha256| digest_valid(sha256))
            && self.guest_cpu_ns > 0
            && output_bytes == 4
            && self.output_sha256 == output_sha256
    }
}

#[derive(Deserialize)]
struct NativeRecord {
    schema: u16,
    machine_id: String,
    architecture: String,
    accelerator: String,
    state: String,
    exit_status: i32,
    transport: String,
    broker_session: Option<String>,
    kernel_sha256: String,
    initrd_sha256: String,
    release: NativeRelease,
    goal: NativeGoal,
}

#[derive(Deserialize)]
struct NativeRelease {
    manifest_sha256: String,
    local_rank: NativeRank,
}

#[derive(Deserialize)]
struct NativeRank {
    sha256: String,
    worker_sha256: String,
    bytes: u16,
}

#[derive(Deserialize)]
struct NativeGoal {
    state: String,
    definition: String,
    private: bool,
    spec_sha256: String,
    score: i32,
    result_sha256: String,
    cpu_ns: u64,
    reply_bytes: u16,
    read_bytes: u16,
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

    pub fn confirm(&self, id: &str, output: &[u8]) -> io::Result<MachineReceipt> {
        let path = self.records.join(id).join("machine.json");
        let record: NativeRecord =
            serde_json::from_slice(&read_regular(&path, MAX_MANIFEST_BYTES)?)?;
        let [greetings, farewells] = self.info.counts;
        let spec = format!(
            r#"{{"definition":"local-rank","farewells":{farewells},"greetings":{greetings},"schema":1}}"#,
        );
        let spec_sha256 = sha256(spec.as_bytes());
        let goal = record.goal;
        let release = record.release;
        if record.schema != 1
            || record.architecture != "amd64"
            || record.accelerator != "kvm"
            || record.state != "finished"
            || record.exit_status != 0
            || record.transport != "standalone"
            || record.broker_session.is_some()
            || !crate::ledger::valid_id(&record.machine_id)
            || !digest_valid(&record.kernel_sha256)
            || !digest_valid(&record.initrd_sha256)
            || release.manifest_sha256 != self.info.bundle_sha256
            || release.local_rank.sha256 != self.info.module_sha256
            || release.local_rank.worker_sha256 != self.info.worker_sha256
            || release.local_rank.bytes == 0
            || release.local_rank.bytes != goal.read_bytes
            || goal.state != "completed"
            || goal.definition != "local-rank"
            || goal.private
            || goal.reply_bytes != 4
            || goal.cpu_ns == 0
            || goal.spec_sha256 != spec_sha256
            || output != goal.score.to_le_bytes()
            || sha256(output) != goal.result_sha256
        {
            return Err(invalid(
                "the machine result differs from the admitted native release",
            ));
        }
        Ok(MachineReceipt {
            machine_id: record.machine_id,
            bundle_sha256: release.manifest_sha256,
            kernel_sha256: record.kernel_sha256,
            initrd_sha256: record.initrd_sha256,
            spec_sha256: goal.spec_sha256,
            guest_cpu_ns: goal.cpu_ns,
            output_sha256: goal.result_sha256,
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
            .arg("--rank-counts")
            .args(self.info.counts.map(|count| count.to_string()))
            .arg("--lease-ms")
            .arg(timeout_ms.to_string())
            .arg("--machine-dir")
            .arg(self.records.join(id))
            .stdin(Stdio::null())
            .stderr(Stdio::null());

        let shutdown_mask = crate::signals::shutdown_mask()?;
        // SAFETY: The pre-exec closure only calls libc with the live admission fd and parent PID.
        unsafe {
            command.pre_exec(move || {
                if libc::sigprocmask(libc::SIG_UNBLOCK, &shutdown_mask, std::ptr::null_mut()) != 0 {
                    return Err(io::Error::last_os_error());
                }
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
