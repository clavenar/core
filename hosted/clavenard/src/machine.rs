//! Operator admission for the offline native Goal Machine profile.

use crate::cgroup::ResourceLimits;
use crate::sandbox::read_regular;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};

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

fn digest_valid(value: &str) -> bool {
    value.len() == 64 && crate::protocol::decode_hex(value, 32).is_some()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
