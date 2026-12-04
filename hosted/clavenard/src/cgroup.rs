//! Admission to a delegated cgroup v2 domain before the worker can execute.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CGROUP2_MAGIC: libc::c_long = 0x63677270;
pub const MAX_CPU_MS: u32 = 3000;
const CPU_PERIOD_US: u32 = 100_000;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub tasks: u16,
    pub memory_mib: u16,
    pub cpu_percent: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_ms: Option<u32>,
}

impl ResourceLimits {
    pub fn validate(self) -> io::Result<()> {
        if !(8..=64).contains(&self.tasks)
            || !(16..=1024).contains(&self.memory_mib)
            || !(1..=100).contains(&self.cpu_percent)
            || self
                .cpu_ms
                .is_some_and(|budget| !(1..=MAX_CPU_MS).contains(&budget))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sandbox resource limits",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceUsage {
    pub cpu_usec: u64,
    pub throttled_usec: u64,
    pub memory_limit_events: u64,
    pub oom_kills: u64,
    pub task_limit_events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_tasks: Option<u64>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainIdentity {
    boot: String,
    device: u64,
    inode: u64,
}

impl DomainIdentity {
    fn read(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a worker domain",
            ));
        }
        Ok(Self {
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

pub struct Delegation {
    parent: PathBuf,
    limits: ResourceLimits,
}

impl Delegation {
    pub fn discover(limits: ResourceLimits) -> io::Result<Self> {
        limits.validate()?;
        let membership = fs::read_to_string("/proc/self/cgroup")?;
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .map(Path::new)
            .filter(|path| {
                path.components()
                    .all(|part| matches!(part, Component::Normal(_)))
            })
            .ok_or_else(missing_delegation)?;
        let manager = Path::new(CGROUP_ROOT).join(relative);
        let parent = manager.parent().ok_or_else(missing_delegation)?;
        // SAFETY: geteuid has no arguments.
        let uid = unsafe { libc::geteuid() };
        if manager.file_name().and_then(|name| name.to_str()) != Some("manager")
            || !parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".service"))
            || fs::metadata(parent)?.uid() != uid
            || !fs::read_to_string(parent.join("cgroup.procs"))?
                .trim()
                .is_empty()
        {
            return Err(missing_delegation());
        }
        let directory = File::open(parent)?;
        let mut info = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: The open directory and writable statfs buffer remain live for the call.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), info.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatfs initialized info on success.
        if unsafe { info.assume_init() }.f_type as libc::c_long != CGROUP2_MAGIC {
            return Err(missing_delegation());
        }
        fs::write(parent.join("cgroup.subtree_control"), "+cpu +memory +pids")?;
        Ok(Self {
            parent: parent.to_owned(),
            limits,
        })
    }

    pub fn recover(&self, id: &str, identity: &DomainIdentity) -> io::Result<Option<Domain>> {
        let path = self.parent.join(format!("clv-goal-{id}"));
        match DomainIdentity::read(&path) {
            Ok(current) if &current == identity => Ok(Some(Domain { path })),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn create(&self, id: &str) -> io::Result<Domain> {
        let path = self.parent.join(format!("clv-goal-{id}"));
        fs::create_dir(&path)?;
        let domain = Domain { path };
        let limits = self.limits;
        let memory = u64::from(limits.memory_mib) * 1024 * 1024;
        let quota = u32::from(limits.cpu_percent) * (CPU_PERIOD_US / 100);
        fs::write(domain.path.join("memory.max"), memory.to_string())?;
        fs::write(domain.path.join("memory.swap.max"), "0")?;
        fs::write(domain.path.join("memory.oom.group"), "1")?;
        fs::write(domain.path.join("pids.max"), limits.tasks.to_string())?;
        fs::write(
            domain.path.join("cpu.max"),
            format!("{quota} {CPU_PERIOD_US}"),
        )?;
        OpenOptions::new()
            .write(true)
            .open(domain.path.join("cgroup.kill"))?;
        Ok(domain)
    }
}

fn missing_delegation() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "run in a cgroup v2 service with Delegate=yes and DelegateSubgroup=manager",
    )
}

pub struct Domain {
    path: PathBuf,
}

impl Domain {
    pub fn identity(&self) -> io::Result<DomainIdentity> {
        DomainIdentity::read(&self.path)
    }

    pub fn procs(&self) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .open(self.path.join("cgroup.procs"))
    }

    pub fn cpu_usec(&self) -> io::Result<u64> {
        counter(
            &fs::read_to_string(self.path.join("cpu.stat"))?,
            "usage_usec",
        )
    }

    pub fn usage(&self) -> io::Result<ResourceUsage> {
        let cpu = fs::read_to_string(self.path.join("cpu.stat"))?;
        let memory = fs::read_to_string(self.path.join("memory.events"))?;
        let tasks = fs::read_to_string(self.path.join("pids.events"))?;
        Ok(ResourceUsage {
            cpu_usec: counter(&cpu, "usage_usec")?,
            throttled_usec: counter(&cpu, "throttled_usec")?,
            memory_limit_events: counter(&memory, "max")?,
            oom_kills: counter(&memory, "oom_kill")?,
            task_limit_events: counter(&tasks, "max")?,
            peak_memory_bytes: self.peak("memory.peak")?,
            peak_tasks: self.peak("pids.peak")?,
        })
    }

    fn peak(&self, name: &str) -> io::Result<Option<u64>> {
        match fs::read_to_string(self.path.join(name)) {
            Ok(raw) => raw.trim().parse().map(Some).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn drain(&self) -> io::Result<()> {
        if !self.populated()? {
            return Ok(());
        }
        fs::write(self.path.join("cgroup.kill"), "1")?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.populated()? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker domain is still populated",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn populated(&self) -> io::Result<bool> {
        let events = fs::read_to_string(self.path.join("cgroup.events"))?;
        let value = events
            .lines()
            .find_map(|line| line.strip_prefix("populated "));
        match value {
            Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing cgroup population counter",
            )),
        }
    }
}

fn counter(counters: &str, name: &str) -> io::Result<u64> {
    counters
        .lines()
        .filter_map(|row| row.split_once(' '))
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing cgroup counter {name}"),
            )
        })?
        .parse()
        .map_err(io::Error::other)
}

impl Drop for Domain {
    fn drop(&mut self) {
        if let Err(error) = self.drain().and_then(|_| fs::remove_dir(&self.path)) {
            eprintln!("clavenard worker domain cleanup: {error}");
        }
    }
}
