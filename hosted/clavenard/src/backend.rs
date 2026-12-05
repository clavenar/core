//! Execution profiles used by the Hosted goal lifecycle.

use crate::cgroup::{Delegation, Domain, DomainIdentity, ResourceLimits};
use crate::goals::EgressPolicy;
use crate::machine::{Machine, MachineInfo};
use crate::process::Run;
use crate::sandbox::{InputGrant, Sandbox, SandboxInfo};
use serde::{Deserialize, Serialize};
use std::io;

pub enum Backend {
    Linux(Sandbox),
    Kvm(Machine),
}

pub struct Backends(Vec<Backend>);

impl Backends {
    pub fn new(profiles: Vec<Backend>, worker_slots: u16) -> io::Result<Self> {
        for (index, profile) in profiles.iter().enumerate() {
            if profiles[..index]
                .iter()
                .any(|prior| prior.policy_sha256() == profile.policy_sha256())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate sandbox policy digest",
                ));
            }
        }
        if worker_slots > 1
            && (profiles.is_empty() || profiles.iter().any(|profile| profile.limits().is_none()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multiple worker slots require delegated worker limits on every profile",
            ));
        }
        Ok(Self(profiles))
    }

    pub fn lookup(&self, digest: Option<&str>) -> Option<&Backend> {
        match digest {
            Some(digest) => self
                .0
                .iter()
                .find(|profile| profile.policy_sha256() == digest),
            None => self.0.first(),
        }
    }

    pub fn has_alternatives(&self) -> bool {
        self.0.len() > 1
    }

    pub fn alternatives(&self) -> Vec<BackendInfo> {
        self.0.iter().skip(1).map(Backend::info).collect()
    }

    pub fn recover_domain(
        &self,
        id: &str,
        identity: &DomainIdentity,
    ) -> io::Result<Option<Domain>> {
        // All delegated profiles share the service's parent cgroup. The saved
        // domain identity permits draining even if its profile was removed.
        match self.0.iter().find_map(Backend::delegation) {
            Some(delegation) => delegation.recover(id, identity),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BackendInfo {
    Linux(SandboxInfo),
    Kvm(MachineInfo),
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Linux(_) => "linux",
            Self::Kvm(_) => "kvm",
        }
    }

    pub fn info(&self) -> BackendInfo {
        match self {
            Self::Linux(sandbox) => BackendInfo::Linux(sandbox.info()),
            Self::Kvm(machine) => BackendInfo::Kvm(machine.info.clone()),
        }
    }

    pub fn accepts_input(&self) -> bool {
        matches!(self, Self::Linux(_)) || self.requires_input()
    }

    pub fn permits_egress(&self, policy: EgressPolicy) -> bool {
        match self {
            Self::Linux(sandbox) => !policy.protects_result() || sandbox.module_sha256().is_some(),
            Self::Kvm(machine) if policy.protects_result() => {
                Some(policy) == machine.info.classification
            }
            Self::Kvm(machine) => machine.info.classification.is_none(),
        }
    }

    pub fn requires_input(&self) -> bool {
        match self {
            Self::Linux(sandbox) => sandbox.requires_input(),
            Self::Kvm(machine) => machine.info.input_max_bytes.is_some(),
        }
    }

    pub fn input_max_bytes(&self) -> Option<usize> {
        match self {
            Self::Linux(sandbox) => sandbox.input_max_bytes(),
            Self::Kvm(machine) => machine.info.input_max_bytes,
        }
    }

    pub fn limits(&self) -> Option<ResourceLimits> {
        match self {
            Self::Linux(sandbox) => sandbox.limits(),
            Self::Kvm(machine) => Some(machine.info.limits),
        }
    }

    pub fn worker_sha256(&self) -> &str {
        match self {
            Self::Linux(sandbox) => sandbox.worker_sha256(),
            Self::Kvm(machine) => &machine.info.worker_sha256,
        }
    }

    pub fn module_sha256(&self) -> Option<&str> {
        match self {
            Self::Linux(sandbox) => sandbox.module_sha256(),
            Self::Kvm(machine) => Some(&machine.info.module_sha256),
        }
    }

    pub fn policy_sha256(&self) -> &str {
        match self {
            Self::Linux(sandbox) => sandbox.policy_sha256(),
            Self::Kvm(machine) => &machine.info.policy_sha256,
        }
    }

    fn delegation(&self) -> Option<&Delegation> {
        match self {
            Self::Linux(sandbox) => sandbox.delegation(),
            Self::Kvm(machine) => Some(&machine.delegation),
        }
    }

    pub fn prepare_domain(&self, id: &str) -> io::Result<Option<Domain>> {
        self.delegation()
            .map(|delegation| delegation.create(id))
            .transpose()
    }

    pub fn spawn(
        &self,
        id: &str,
        domain: Option<Domain>,
        timeout_ms: u32,
        cpu_ms: Option<u32>,
        workspace_bytes: Option<u32>,
        input: Option<&InputGrant>,
    ) -> io::Result<Run> {
        match self {
            Self::Linux(sandbox) => {
                sandbox.spawn(domain, timeout_ms, cpu_ms, workspace_bytes, input)
            }
            Self::Kvm(machine) => machine.spawn(id, domain, timeout_ms, cpu_ms, input),
        }
    }
}
