//! Operator admission for the offline native Goal Machine profile.

mod launcher;

use self::launcher::{LauncherFiles, LauncherSnapshot, WithdrawalFiles};
use crate::cgroup::{Delegation, Domain, ResourceLimits};
use crate::goals::EgressPolicy;
use crate::process::Run;
use crate::protocol::{decode_hex, encode_hex};
use crate::sandbox::{Image, InputGrant, InputReceipt, InputState, read_regular};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
const MAX_FIRECRACKER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_QUALIFICATION_BYTES: u64 = 1024 * 1024;
const MAX_WITHDRAWALS_BYTES: u64 = 128 * 1024;
const MAX_WITHDRAWALS_SIGNATURE_BYTES: u64 = 2048;
const WASI_COMMAND: &str = "wasi-command";
const DEFAULT_WASI_GOAL: &[u8] = br#"{"definition":"wasi-command","schema":1}"#;

const DEFAULT_COUNTS: [u8; 2] = [4, 1];

fn default_counts() -> [u8; 2] {
    DEFAULT_COUNTS
}

fn legacy_stdin_limit() -> usize {
    64
}

fn legacy_module_limit() -> usize {
    512
}

fn legacy_fuel_limit() -> usize {
    1_024
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachinePlan {
    version: u16,
    bridge: PathBuf,
    bridge_sha256: String,
    launcher_manifest_sha256: Option<String>,
    bundle: PathBuf,
    bundle_sha256: String,
    bundle_publisher_key: Option<String>,
    qemu_sha256: Option<String>,
    qemu_cpu_sha256: Option<String>,
    firecracker: Option<Image>,
    qualification: Option<MachineQualification>,
    withdrawals: Option<MachineWithdrawals>,
    limits: ResourceLimits,
    #[serde(default = "default_counts")]
    counts: [u8; 2],
    #[serde(default)]
    wasi_command: bool,
    #[serde(default)]
    wasi_stdin: bool,
    #[serde(default)]
    wasi_files: bool,
    wasi_goal: Option<WasiGoalLimits>,
    wasi_module: Option<Image>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineQualification {
    report: Image,
    report_sha256: String,
    publisher_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineWithdrawals {
    record: Image,
    signature: Image,
    publisher_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineInfo {
    pub profile: String,
    pub accelerator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<[u8; 2]>,
    pub bridge_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_manifest_sha256: Option<String>,
    pub bundle_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_key_sha256: Option<String>,
    pub policy_sha256: String,
    pub limits: ResourceLimits,
    pub worker_sha256: String,
    pub module_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_format: Option<WasiInputFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_spec_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<EgressPolicy>,
}

#[derive(Deserialize)]
struct Build {
    kernel_version: String,
    target: String,
    firecracker_pvh: Option<bool>,
    local_rank_model_sha256: String,
    portable_worker_sha256: String,
    #[serde(default = "legacy_module_limit")]
    portable_module_max_bytes: usize,
    #[serde(default = "legacy_stdin_limit")]
    portable_stdin_max_bytes: usize,
    #[serde(default = "legacy_fuel_limit")]
    portable_fuel_max_steps: usize,
    wasi_hex_arguments: Option<u8>,
    wasi_command_import_approval: Option<u8>,
    native_abi_probe_sha256: Option<String>,
    native_wasi_import_digest_probe: Option<u8>,
    approved_wasi_command: Option<String>,
    approved_wasi_command_sha256: Option<String>,
    approved_wasi_command_imports_sha256: Option<String>,
    approved_wasi_input: Option<String>,
    approved_wasi_input_sha256: Option<String>,
    approved_wasi_input_format: Option<WasiInputFormat>,
    portable_command_files: Option<u8>,
    confidential_boot_input: Option<u8>,
    internal_boot_input: Option<u8>,
}

struct MeasuredBoot {
    kernel_sha256: String,
    initrd_sha256: String,
    wasi_import_digest_probe: bool,
}

fn manifest_entries(manifest: &[u8]) -> io::Result<BTreeMap<&str, &str>> {
    let mut measurements = BTreeMap::new();
    for line in std::str::from_utf8(manifest)
        .map_err(io::Error::other)?
        .lines()
    {
        let (pin, name) = line
            .split_once("  ")
            .ok_or_else(|| invalid("invalid machine checksum manifest entry"))?;
        if !digest_valid(pin)
            || name.is_empty()
            || matches!(name, "." | "..")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || measurements.insert(name, pin).is_some()
        {
            return Err(invalid(
                "invalid or duplicate machine checksum manifest entry",
            ));
        }
    }
    Ok(measurements)
}

impl MeasuredBoot {
    fn from_release(sums: &BTreeMap<&str, &str>, build: &Build) -> io::Result<Self> {
        let version: Vec<_> = build.kernel_version.split('.').collect();
        if version.len() != 3
            || version
                .iter()
                .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(invalid("expected a versioned AMD64 native release"));
        }
        let base = format!("clavenar-amd64-{}", build.kernel_version);
        let names = [format!("{base}.elf"), format!("{base}-tls.elf")];
        let mut kernels = names.iter().filter_map(|name| sums.get(name.as_str()));
        let kernel = kernels
            .next()
            .ok_or_else(|| invalid("release lacks a measured kernel"))?;
        let initrd = sums
            .get("portable.cpio")
            .ok_or_else(|| invalid("release lacks a measured portable initrd"))?;
        if kernels.next().is_some() {
            return Err(invalid("release has ambiguous kernel measurements"));
        }
        let wasi_import_digest_probe = match build.native_wasi_import_digest_probe {
            None => false,
            Some(1)
                if build.native_abi_probe_sha256.is_some()
                    && sums.get("abi-probe.elf").copied()
                        == build.native_abi_probe_sha256.as_deref() =>
            {
                true
            }
            _ => {
                return Err(invalid(
                    "invalid native WASI import digest probe capability",
                ));
            }
        };
        Ok(Self {
            kernel_sha256: (*kernel).to_owned(),
            initrd_sha256: (*initrd).to_owned(),
            wasi_import_digest_probe,
        })
    }
}

struct Admission {
    info: MachineInfo,
    boot: MeasuredBoot,
    launcher: Option<LauncherFiles>,
    wasi: Option<MeasuredWasiCommand>,
    wasi_spec: Option<Vec<u8>>,
    wasi_module: Option<Vec<u8>>,
    qualification_report: Option<Vec<u8>>,
    withdrawals: Option<WithdrawalFiles>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum WasiSample {
    LinearScore,
    FloatScore,
    SimdScore,
    NetworkScore,
}

impl WasiSample {
    fn files(self) -> (&'static str, &'static str) {
        match self {
            Self::LinearScore => ("linear_score.wasm", "linear_score.bin"),
            Self::FloatScore => ("float_score.wasm", "float_score.bin"),
            Self::SimdScore => ("simd_score.wasm", "simd_score.bin"),
            Self::NetworkScore => ("network_score.wasm", "network_score.bin"),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WasiGoalLimits {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    arguments: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fuel: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_result_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_imports_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packaged_sample: Option<WasiSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classification: Option<EgressPolicy>,
}

impl WasiGoalLimits {
    fn specification(&self, hex_arguments: bool, fuel_limit: usize) -> io::Result<Vec<u8>> {
        if self
            .expected_result_sha256
            .as_deref()
            .is_some_and(|pin| !digest_valid(pin))
        {
            return Err(invalid("expected a lowercase WASI reply SHA-256 digest"));
        }
        if self
            .expected_imports_sha256
            .as_deref()
            .is_some_and(|pin| !digest_valid(pin))
        {
            return Err(invalid("expected a lowercase WASI import SHA-256 digest"));
        }
        if self.arguments.len() > clv_wasm::MAX_COMMAND_ARGUMENTS
            || self
                .arguments
                .iter()
                .map(|value| value.len() + 1)
                .sum::<usize>()
                > clv_wasm::MAX_COMMAND_ARGUMENT_BYTES
            || self.arguments.iter().any(|value| {
                let bytes = value.as_bytes();
                if hex_arguments {
                    return bytes.contains(&0);
                }
                let needs_quotes =
                    bytes.contains(&b' ') || matches!(bytes.first(), Some(b'\'' | b'"'));
                bytes.iter().any(|byte| !(b' '..=b'~').contains(byte))
                    || needs_quotes && bytes.contains(&b'\'') && bytes.contains(&b'"')
            })
        {
            return Err(invalid(
                "WASI arguments must fit the native shell and the portable argument limit",
            ));
        }
        if self
            .fuel
            .is_some_and(|fuel| fuel == 0 || usize::from(fuel) > fuel_limit)
            || self
                .reply_bytes
                .is_some_and(|bytes| !(4..=4 + clv_wasm::MAX_STDOUT_BYTES).contains(&bytes))
        {
            return Err(invalid(
                "WASI fuel or reply allowance exceeds the portable command limits",
            ));
        }
        #[derive(Serialize)]
        struct Spec<'a> {
            definition: &'static str,
            schema: u8,
            #[serde(flatten)]
            limits: &'a WasiGoalLimits,
        }
        serde_json::to_vec(&Spec {
            definition: WASI_COMMAND,
            schema: 1,
            limits: self,
        })
        .map_err(io::Error::other)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WasiInputFormat {
    Newc,
}

#[derive(Deserialize, PartialEq, Eq)]
struct MeasuredInput {
    sha256: String,
    bytes: usize,
    format: Option<WasiInputFormat>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct MeasuredWasiCommand {
    sha256: String,
    bytes: usize,
    worker_sha256: String,
    input: Option<MeasuredInput>,
    imports_sha256: Option<String>,
}

impl MeasuredWasiCommand {
    fn read_sample(
        bundle: &Path,
        build: &Build,
        sums: &BTreeMap<&str, &str>,
        sample: WasiSample,
    ) -> io::Result<Self> {
        let (module, input) = sample.files();
        let module_pin = sums
            .get(module)
            .ok_or_else(|| invalid("native bundle lacks the measured WASI sample"))?;
        let input_pin = sums
            .get(input)
            .ok_or_else(|| invalid("native bundle lacks the measured WASI sample input"))?;
        let code = read_regular(&bundle.join(module), build.portable_module_max_bytes as u64)?;
        let data = read_regular(&bundle.join(input), build.portable_stdin_max_bytes as u64)?;
        if !code.starts_with(b"\0asm\x01\0\0\0")
            || sha256(&code) != *module_pin
            || sha256(&data) != *input_pin
        {
            return Err(invalid("the native WASI sample differs from its manifest"));
        }
        Ok(Self {
            sha256: (*module_pin).into(),
            bytes: code.len(),
            worker_sha256: build.portable_worker_sha256.clone(),
            imports_sha256: None,
            input: Some(MeasuredInput {
                sha256: (*input_pin).into(),
                bytes: data.len(),
                format: None,
            }),
        })
    }

    fn read(bundle: &Path, build: &Build, sums: &BTreeMap<&str, &str>) -> io::Result<Self> {
        let name = "approved-command.wasm";
        let pin = build.approved_wasi_command_sha256.as_deref();
        if build.approved_wasi_command.as_deref() != Some(name)
            || sums.get(name).copied() != pin
            || pin.is_none()
        {
            return Err(invalid("the native release lacks a measured WASI command"));
        }
        let code = read_regular(&bundle.join(name), build.portable_module_max_bytes as u64)?;
        let module = sha256(&code);
        if !code.starts_with(b"\0asm\x01\0\0\0") || Some(module.as_str()) != pin {
            return Err(invalid(
                "the WASI command differs from its measured release",
            ));
        }
        let input_name = "approved-input.bin";
        let input = match (
            build.approved_wasi_input.as_deref(),
            build.approved_wasi_input_sha256.as_deref(),
            sums.get(input_name),
            build.approved_wasi_input_format,
        ) {
            (None, None, None, None) => None,
            (Some(name), Some(pin), Some(&expected), format)
                if name == input_name && pin == expected =>
            {
                let data = read_regular(&bundle.join(name), build.portable_stdin_max_bytes as u64)?;
                if sha256(&data) != pin {
                    return Err(invalid("the WASI input differs from its measured release"));
                }
                if format.is_some() && (build.portable_command_files != Some(1) || data.is_empty())
                {
                    return Err(invalid(
                        "the native release cannot mount its WASI file archive",
                    ));
                }
                Some(MeasuredInput {
                    sha256: pin.into(),
                    bytes: data.len(),
                    format,
                })
            }
            _ => return Err(invalid("inconsistent native WASI input metadata")),
        };
        Ok(Self {
            sha256: module,
            bytes: code.len(),
            worker_sha256: build.portable_worker_sha256.clone(),
            input,
            imports_sha256: None,
        })
    }
}

impl MachinePlan {
    fn requires_input_grant(&self) -> bool {
        self.wasi_stdin || self.wasi_files
    }

    fn packaged_sample(&self) -> Option<WasiSample> {
        self.wasi_goal
            .as_ref()
            .and_then(|goal| goal.packaged_sample)
    }

    pub fn inspect(path: &Path) -> io::Result<MachineInfo> {
        Self::read(path)?.check().map(|admission| admission.info)
    }

    fn read(path: &Path) -> io::Result<Self> {
        serde_json::from_slice(&read_regular(path, MAX_PROFILE_BYTES)?).map_err(io::Error::other)
    }

    fn check_bridge(&self) -> io::Result<()> {
        let bridge = read_regular(&self.bridge, 128 * 1024)?;
        if sha256(&bridge) != self.bridge_sha256 {
            return Err(invalid("native machine bridge SHA-256 differs"));
        }
        Ok(())
    }

    fn check(&self) -> io::Result<Admission> {
        if !self.bundle.is_absolute() {
            return Err(invalid("expected an absolute native machine bundle"));
        }
        if self.counts.iter().any(|&count| count > 127) {
            return Err(invalid("rank counts must be between zero and 127"));
        }
        if self.wasi_command != (self.version == 4)
            || self.wasi_command && self.counts != DEFAULT_COUNTS
            || (self.requires_input_grant()
                || self.wasi_goal.is_some()
                || self.wasi_module.is_some())
                && !self.wasi_command
        {
            return Err(invalid("version 4 selects a WASI command profile"));
        }
        if self.wasi_stdin && self.wasi_files {
            return Err(invalid("select one WASI input grant format"));
        }
        let classification = self.wasi_goal.as_ref().and_then(|goal| goal.classification);
        if classification.is_some()
            && (!matches!(
                classification,
                Some(EgressPolicy::Confidential | EgressPolicy::Internal)
            ) || !self.requires_input_grant())
        {
            return Err(invalid(
                "classified Goal Machines require a sealed WASI input grant",
            ));
        }
        let sample = self.packaged_sample();
        if sample.is_some() && (self.requires_input_grant() || self.wasi_module.is_some()) {
            return Err(invalid(
                "a packaged WASI sample uses its release module and input",
            ));
        }
        self.limits.validate()?;
        let publisher_key_sha256 = self
            .bundle_publisher_key
            .as_deref()
            .map(publisher_pin)
            .transpose()?;
        let launcher = match (
            self.version,
            self.launcher_manifest_sha256.as_deref(),
            &publisher_key_sha256,
        ) {
            (1, None, None) => {
                self.check_bridge()?;
                None
            }
            (2, Some(pin), None) | (3, Some(pin), Some(_)) | (4, Some(pin), _) => {
                Some(LauncherFiles::read(&self.bridge, pin, &self.bridge_sha256)?)
            }
            _ => {
                return Err(invalid(
                    "unsupported native machine profile, launcher manifest or publisher",
                ));
            }
        };
        if self
            .qemu_sha256
            .as_deref()
            .is_some_and(|pin| launcher.is_none() || !digest_valid(pin))
        {
            return Err(invalid(
                "a QEMU SHA-256 pin requires a measured launcher and a valid digest",
            ));
        }
        if self
            .qemu_cpu_sha256
            .as_deref()
            .is_some_and(|pin| self.qemu_sha256.is_none() || !digest_valid(pin))
        {
            return Err(invalid(
                "a QEMU CPU pin requires an approved QEMU executable and a valid digest",
            ));
        }
        let qualification_report = if let Some(approval) = &self.qualification {
            if launcher.is_none() || !digest_valid(&approval.report_sha256) {
                return Err(invalid(
                    "a native qualification requires a measured launcher and report digest",
                ));
            }
            publisher_pin(&approval.publisher_key)?;
            Some(approval.report.read_checked(MAX_QUALIFICATION_BYTES)?)
        } else {
            None
        };
        let withdrawals = if let Some(approval) = &self.withdrawals {
            if launcher.is_none() {
                return Err(invalid("release withdrawals require a measured launcher"));
            }
            publisher_pin(&approval.publisher_key)?;
            Some(WithdrawalFiles {
                record: approval.record.read_checked(MAX_WITHDRAWALS_BYTES)?,
                signature: approval
                    .signature
                    .read_checked(MAX_WITHDRAWALS_SIGNATURE_BYTES)?,
                key: approval.publisher_key.clone(),
            })
        } else {
            None
        };
        let manifest = read_regular(&self.bundle.join("SHA256SUMS"), MAX_MANIFEST_BYTES)?;
        if sha256(&manifest) != self.bundle_sha256 {
            return Err(invalid("native release manifest SHA-256 differs"));
        }
        let sums = manifest_entries(&manifest)?;
        let metadata_digest = sums
            .get("build.json")
            .ok_or_else(|| invalid("native release manifest lacks build metadata"))?;
        let metadata = read_regular(&self.bundle.join("build.json"), MAX_MANIFEST_BYTES)?;
        if sha256(&metadata) != *metadata_digest {
            return Err(invalid("native release build metadata SHA-256 differs"));
        }
        let build: Build = serde_json::from_slice(&metadata)?;
        if build.target != "x86_64-unknown-none"
            || !digest_valid(&build.local_rank_model_sha256)
            || !digest_valid(&build.portable_worker_sha256)
        {
            return Err(invalid(
                "expected AMD64 native release with a measured portable worker",
            ));
        }
        if let Some(binary) = &self.firecracker {
            if launcher.is_none()
                || build.firecracker_pvh != Some(true)
                || !binary.file.is_absolute()
            {
                return Err(invalid(
                    "Firecracker requires a measured launcher, a PVH release and an absolute executable path",
                ));
            }
            if self.qemu_sha256.is_some() || self.qemu_cpu_sha256.is_some() {
                return Err(invalid("Firecracker and QEMU pins are mutually exclusive"));
            }
            binary.read_checked(MAX_FIRECRACKER_BYTES)?;
        }
        if ![
            legacy_stdin_limit(),
            256,
            512,
            1_024,
            2_048,
            4_096,
            clv_wasm::MAX_STDIN_BYTES,
        ]
        .contains(&build.portable_stdin_max_bytes)
        {
            return Err(invalid("unrecognized native portable stdin size limit"));
        }
        if ![
            legacy_module_limit(),
            1_024,
            2_048,
            4_096,
            8_192,
            clv_wasm::MAX_MODULE_BYTES,
        ]
        .contains(&build.portable_module_max_bytes)
        {
            return Err(invalid("unrecognized native portable module size limit"));
        }
        if ![
            legacy_fuel_limit(),
            2_047,
            8_191,
            clv_wasm::MAX_EXECUTION_STEPS,
        ]
        .contains(&build.portable_fuel_max_steps)
        {
            return Err(invalid("unrecognized native portable fuel limit"));
        }
        if build.wasi_hex_arguments.is_some_and(|version| version != 1) {
            return Err(invalid("unrecognized native hex WASI argument capability"));
        }
        let packaged_imports = build.approved_wasi_command_imports_sha256.as_deref();
        if !matches!(build.wasi_command_import_approval, None | Some(1 | 2))
            || (build.wasi_command_import_approval == Some(2)) != packaged_imports.is_some()
            || packaged_imports.is_some_and(|pin| {
                !digest_valid(pin)
                    || build.approved_wasi_command.as_deref() != Some("approved-command.wasm")
                    || build.approved_wasi_command_sha256.is_none()
                    || sums.get("approved-command.wasm").copied()
                        != build.approved_wasi_command_sha256.as_deref()
            })
        {
            return Err(invalid("invalid native WASI import approval capability"));
        }
        let requested_imports = self
            .wasi_goal
            .as_ref()
            .and_then(|spec| spec.expected_imports_sha256.as_deref());
        if requested_imports.is_some() && build.wasi_command_import_approval.is_none() {
            return Err(invalid(
                "the native release does not support a WASI import approval",
            ));
        }
        let boot = MeasuredBoot::from_release(&sums, &build)?;
        let boot_input_support = match classification {
            Some(EgressPolicy::Confidential) => build.confidential_boot_input,
            Some(EgressPolicy::Internal) => build.internal_boot_input,
            _ => None,
        };
        if classification.is_some()
            && (boot_input_support != Some(1) || !boot.wasi_import_digest_probe)
        {
            return Err(invalid(
                "the native release cannot enforce the requested WASI boot label",
            ));
        }
        if self.wasi_files && build.portable_command_files != Some(1) {
            return Err(invalid("the native release cannot mount a WASI file grant"));
        }
        if (self.requires_input_grant() || self.wasi_module.is_some() || sample.is_some())
            && sums.get("portable-worker.elf").copied() != Some(&build.portable_worker_sha256)
        {
            return Err(invalid(
                "WASI execution requires a measured standalone portable worker",
            ));
        }
        let (mut wasi, wasi_module) = if let Some(module) = &self.wasi_module {
            let code = module.read_checked(build.portable_module_max_bytes as u64)?;
            if !code.starts_with(b"\0asm\x01\0\0\0") {
                return Err(invalid(
                    "the pinned WASI command must be a WebAssembly binary module",
                ));
            }
            (
                Some(MeasuredWasiCommand {
                    sha256: module.sha256.clone(),
                    bytes: code.len(),
                    worker_sha256: build.portable_worker_sha256.clone(),
                    input: None,
                    imports_sha256: None,
                }),
                Some(code),
            )
        } else if let Some(sample) = sample {
            (
                Some(MeasuredWasiCommand::read_sample(
                    &self.bundle,
                    &build,
                    &sums,
                    sample,
                )?),
                None,
            )
        } else {
            (
                self.wasi_command
                    .then(|| MeasuredWasiCommand::read(&self.bundle, &build, &sums))
                    .transpose()?,
                None,
            )
        };
        if let Some(command) = &mut wasi
            && let Some(pin) = packaged_imports
            && Some(command.sha256.as_str()) == build.approved_wasi_command_sha256.as_deref()
        {
            if requested_imports.is_some_and(|expected| expected != pin) {
                return Err(invalid(
                    "the WASI import approval differs from the signed release",
                ));
            }
            command.imports_sha256 = Some(pin.into());
        }
        if classification.is_some()
            && requested_imports.is_none()
            && wasi
                .as_ref()
                .is_none_or(|command| command.imports_sha256.is_none())
        {
            return Err(invalid(
                "classified Goal Machines require approved WASI imports",
            ));
        }
        let wasi_spec = self
            .wasi_goal
            .as_ref()
            .map(|spec| {
                spec.specification(
                    build.wasi_hex_arguments == Some(1),
                    build.portable_fuel_max_steps,
                )
            })
            .transpose()?;
        let mut policy = Sha256::new();
        if let Some(pin) = &self.launcher_manifest_sha256 {
            if self.wasi_command {
                policy.update(b"clavenar-hosted-kvm-wasi-command-v4\0");
            } else if publisher_key_sha256.is_some() {
                policy.update(b"clavenar-hosted-kvm-rank-v3\0");
            } else {
                policy.update(b"clavenar-hosted-kvm-rank-v2\0");
            }
            if let Some(publisher) = &publisher_key_sha256 {
                policy.update(publisher.as_bytes());
            }
            policy.update(pin.as_bytes());
        } else {
            policy.update(b"clavenar-hosted-kvm-rank-v1\0");
        }
        policy.update(serde_json::to_vec(&(
            &self.bridge_sha256,
            &self.bundle_sha256,
            self.limits,
        ))?);
        if self.counts != DEFAULT_COUNTS {
            policy.update(b"\0counts\0");
            policy.update(self.counts);
        }
        if self.wasi_stdin {
            policy.update(b"\0wasi-stdin\0");
        } else if self.wasi_files {
            policy.update(b"\0wasi-files\0");
        }
        if let Some(spec) = &wasi_spec {
            policy.update(b"\0wasi-goal\0");
            policy.update(spec);
        }
        if let Some(module) = &self.wasi_module {
            policy.update(b"\0wasi-module\0");
            policy.update(module.sha256.as_bytes());
        }
        if let Some(pin) = &self.qemu_sha256 {
            policy.update(b"\0qemu\0");
            policy.update(pin.as_bytes());
        }
        if let Some(pin) = &self.qemu_cpu_sha256 {
            policy.update(b"\0qemu-cpu\0");
            policy.update(pin.as_bytes());
        }
        if let Some(binary) = &self.firecracker {
            policy.update(b"\0firecracker\0");
            policy.update(binary.sha256.as_bytes());
        }
        if let Some(approval) = &self.qualification {
            policy.update(b"\0qualification\0");
            policy.update(approval.report.sha256.as_bytes());
            policy.update(approval.report_sha256.as_bytes());
            policy.update(sha256(approval.publisher_key.as_bytes()).as_bytes());
        }
        if let Some(approval) = &self.withdrawals {
            policy.update(b"\0release-withdrawals\0");
            policy.update(approval.record.sha256.as_bytes());
            policy.update(approval.signature.sha256.as_bytes());
            policy.update(sha256(approval.publisher_key.as_bytes()).as_bytes());
        }
        let workload = if self.wasi_command {
            WASI_COMMAND
        } else {
            "rank"
        };
        let module_sha256 = wasi
            .as_ref()
            .map_or(build.local_rank_model_sha256, |command| {
                command.sha256.clone()
            });
        let input_format = if self.requires_input_grant() {
            self.wasi_files.then_some(WasiInputFormat::Newc)
        } else {
            wasi.as_ref()
                .and_then(|command| command.input.as_ref()?.format)
        };
        Ok(Admission {
            info: MachineInfo {
                profile: format!("amd64-kvm-{workload}-v{}", self.version),
                accelerator: "kvm".into(),
                firecracker_sha256: self
                    .firecracker
                    .as_ref()
                    .map(|binary| binary.sha256.clone()),
                counts: (!self.wasi_command).then_some(self.counts),
                bridge_sha256: self.bridge_sha256.clone(),
                launcher_manifest_sha256: self.launcher_manifest_sha256.clone(),
                bundle_sha256: self.bundle_sha256.clone(),
                publisher_key_sha256,
                policy_sha256: format!("{:x}", policy.finalize()),
                limits: self.limits,
                worker_sha256: build.portable_worker_sha256,
                module_sha256,
                input_max_bytes: self
                    .requires_input_grant()
                    .then_some(build.portable_stdin_max_bytes),
                input_format,
                goal_spec_sha256: self
                    .wasi_command
                    .then(|| sha256(wasi_spec.as_deref().unwrap_or(DEFAULT_WASI_GOAL))),
                classification,
            },
            boot,
            launcher,
            wasi,
            wasi_spec,
            wasi_module,
            qualification_report,
            withdrawals,
        })
    }
}

fn publisher_pin(key: &str) -> io::Result<String> {
    if !key.strip_prefix("ssh-ed25519 ").is_some_and(|encoded| {
        encoded.len() == 68
            && encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    }) {
        return Err(invalid("expected an OpenSSH Ed25519 publisher key"));
    }
    Ok(sha256(key.as_bytes()))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineReceipt {
    pub machine_id: String,
    pub bundle_sha256: String,
    pub kernel_sha256: String,
    pub initrd_sha256: String,
    pub spec_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker_sha256: Option<String>,
    pub guest_cpu_ns: u64,
    pub output_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_status: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_format: Option<WasiInputFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspected_imports_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<EgressPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential_input_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_input_sha256: Option<String>,
}

impl MachineReceipt {
    pub fn protected_input_sha256(&self) -> Option<&str> {
        match (
            self.classification,
            self.confidential_input_sha256.as_deref(),
            self.internal_input_sha256.as_deref(),
        ) {
            (Some(EgressPolicy::Confidential), Some(pin), None)
            | (Some(EgressPolicy::Internal), None, Some(pin)) => Some(pin),
            _ => None,
        }
    }

    pub fn validates(&self, output_sha256: &str, output_bytes: usize) -> bool {
        let protected = self.classification.is_some();
        let wasi = protected || self.wasi_status.is_some();
        let valid_classification = if protected {
            self.wasi_status.is_none()
                && self.protected_input_sha256().is_some_and(digest_valid)
                && self.inspected_imports_sha256.is_some()
        } else {
            self.confidential_input_sha256.is_none() && self.internal_input_sha256.is_none()
        };
        let valid_size = if wasi {
            (4..=4 + clv_wasm::MAX_STDOUT_BYTES).contains(&output_bytes)
        } else {
            output_bytes == 4
        };
        crate::protocol::valid_id(&self.machine_id)
            && [
                &self.bundle_sha256,
                &self.kernel_sha256,
                &self.initrd_sha256,
                &self.spec_sha256,
                &self.output_sha256,
            ]
            .into_iter()
            .all(|sha256| digest_valid(sha256))
            && self
                .launcher_manifest_sha256
                .as_deref()
                .is_none_or(digest_valid)
            && self.firecracker_sha256.as_deref().is_none_or(digest_valid)
            && self.guest_cpu_ns > 0
            && valid_size
            && (self.input_format.is_none() || wasi)
            && valid_classification
            && self
                .inspected_imports_sha256
                .as_deref()
                .is_none_or(|pin| wasi && digest_valid(pin))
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
    derived_initrd_sha256: Option<String>,
    qemu_sha256: Option<String>,
    qemu_cpu: Option<QemuCpu>,
    vmm: Option<String>,
    firecracker_request_sha256: Option<String>,
    firecracker_sha256: Option<String>,
    qualification_report_sha256: Option<String>,
    release_withdrawals_sha256: Option<String>,
    release: NativeRelease,
    goal: NativeGoal,
}

#[derive(Deserialize)]
struct QemuCpu {
    sha256: String,
}

#[derive(Deserialize)]
struct NativeRelease {
    manifest_sha256: String,
    publisher_key_sha256: Option<String>,
    local_rank: NativeRank,
    approved_wasi_command: Option<MeasuredWasiCommand>,
    portable_worker: Option<NativePortableWorker>,
}

#[derive(Deserialize)]
struct NativePortableWorker {
    sha256: String,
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
    private: Option<bool>,
    spec_sha256: String,
    score: Option<i32>,
    wasi_status: Option<u32>,
    worker_exit_status: Option<i32>,
    packaged_sample: Option<WasiSample>,
    stdout_hex: Option<String>,
    egress_policy: Option<String>,
    classification: Option<EgressPolicy>,
    input_classification: Option<EgressPolicy>,
    module_sha256: Option<String>,
    worker_sha256: Option<String>,
    input_sha256: Option<String>,
    input_bytes: Option<usize>,
    input_format: Option<WasiInputFormat>,
    expected_imports_sha256: Option<String>,
    imports_sha256: Option<String>,
    inspected_imports_sha256: Option<String>,
    inspection_reply_sha256: Option<String>,
    result_sha256: String,
    cpu_ns: u64,
    reply_bytes: usize,
    read_bytes: usize,
}

pub struct Machine {
    plan: MachinePlan,
    launcher: Option<LauncherSnapshot>,
    boot: MeasuredBoot,
    wasi: Option<MeasuredWasiCommand>,
    pub info: MachineInfo,
    pub delegation: Delegation,
    records: PathBuf,
}

impl Machine {
    pub fn load(path: &Path, state: &Path, runtime: &Path) -> io::Result<Self> {
        if cfg!(not(target_arch = "x86_64")) {
            return Err(invalid(
                "the Goal Machine profile requires an AMD64 Linux host",
            ));
        }
        let plan = MachinePlan::read(path)?;
        let Admission {
            info,
            boot,
            launcher,
            wasi,
            wasi_spec,
            wasi_module,
            qualification_report,
            withdrawals,
        } = plan.check()?;
        check_kvm()?;
        let delegation = Delegation::discover(info.limits)?;
        let records = state.join("machines");
        crate::local::ensure_private_directory(&records)?;
        let qualification = qualification_report.as_deref().zip(
            plan.qualification
                .as_ref()
                .map(|approval| approval.publisher_key.as_str()),
        );
        let launcher = launcher
            .map(|files| {
                files.copy_to(
                    runtime,
                    plan.bundle_publisher_key.as_deref(),
                    wasi_spec.as_deref(),
                    wasi_module.as_deref(),
                    qualification,
                    withdrawals,
                )
            })
            .transpose()?;
        Ok(Self {
            plan,
            info,
            delegation,
            boot,
            wasi,
            launcher,
            records,
        })
    }

    pub fn confirm(
        &self,
        id: &str,
        output: &[u8],
        input: Option<&InputReceipt>,
    ) -> io::Result<MachineReceipt> {
        let path = self.records.join(id).join("machine.json");
        let record: NativeRecord =
            serde_json::from_slice(&read_regular(&path, MAX_MANIFEST_BYTES)?)?;
        let goal = record.goal;
        let release = record.release;
        let failure = || invalid("the machine result differs from the admitted native release");
        let classification = self.info.classification;
        let egress_policy = match classification {
            Some(EgressPolicy::Confidential) => "confidential",
            Some(EgressPolicy::Internal) => "internal",
            _ => "offline",
        };
        let initrd = if self.plan.requires_input_grant() || self.plan.wasi_module.is_some() {
            record
                .derived_initrd_sha256
                .as_deref()
                .filter(|pin| digest_valid(pin))
                .ok_or_else(failure)?
        } else if record.derived_initrd_sha256.is_none() {
            &self.boot.initrd_sha256
        } else {
            return Err(failure());
        };
        let firecracker = self.info.firecracker_sha256.as_deref();
        if record.schema != 1
            || record.architecture != "amd64"
            || record.accelerator != "kvm"
            || record.state != "finished"
            || record.exit_status != 0
            || record.transport != "standalone"
            || record.broker_session.is_some()
            || !crate::protocol::valid_id(&record.machine_id)
            || record.kernel_sha256 != self.boot.kernel_sha256
            || record.initrd_sha256 != initrd
            || release.manifest_sha256 != self.info.bundle_sha256
            || release.publisher_key_sha256 != self.info.publisher_key_sha256
            || record.vmm.as_deref() != firecracker.map(|_| "firecracker")
            || record.firecracker_sha256.as_deref() != firecracker
            || record.firecracker_request_sha256.as_deref() != firecracker
            || firecracker.is_some() && (record.qemu_sha256.is_some() || record.qemu_cpu.is_some())
            || self
                .plan
                .qemu_sha256
                .as_ref()
                .is_some_and(|pin| record.qemu_sha256.as_ref() != Some(pin))
            || self.plan.qemu_cpu_sha256.as_ref().is_some_and(|pin| {
                record
                    .qemu_cpu
                    .as_ref()
                    .is_none_or(|cpu| &cpu.sha256 != pin)
            })
            || self.plan.qualification.as_ref().is_some_and(|approval| {
                record.qualification_report_sha256.as_ref() != Some(&approval.report_sha256)
            })
            || self.plan.withdrawals.as_ref().is_some_and(|approval| {
                record.release_withdrawals_sha256.as_ref() != Some(&approval.record.sha256)
            })
            || goal.state != "completed"
            || goal.classification != classification
            || goal.input_classification != classification
            || goal.reply_bytes != output.len()
            || goal.input_format != self.info.input_format
            || goal.cpu_ns == 0
            || sha256(output) != goal.result_sha256
        {
            return Err(failure());
        }
        let (wasi_status, inspected_imports_sha256) = if let Some(command) = &self.wasi {
            let (status, stdout) = output.split_first_chunk::<4>().ok_or_else(failure)?;
            let status = u32::from_le_bytes(*status);
            let input = if self.plan.requires_input_grant() {
                let approved = input
                    .filter(|receipt| {
                        receipt.state == InputState::Dispatched
                            && self
                                .info
                                .input_max_bytes
                                .is_some_and(|limit| usize::from(receipt.bytes) <= limit)
                    })
                    .ok_or_else(failure)?;
                Some((approved.sha256.as_str(), usize::from(approved.bytes)))
            } else {
                command
                    .input
                    .as_ref()
                    .map(|data| (data.sha256.as_str(), data.bytes))
            };
            let sample = self.plan.packaged_sample();
            let limits = self.plan.wasi_goal.as_ref();
            let imports_pin = command
                .imports_sha256
                .as_deref()
                .or_else(|| limits.and_then(|spec| spec.expected_imports_sha256.as_deref()));
            let inspection_pin = imports_pin.filter(|_| self.boot.wasi_import_digest_probe);
            let inspection_reply = inspection_pin
                .and_then(|pin| decode_hex(pin, Sha256::output_size()))
                .map(|bytes| sha256(&bytes));
            let approved = if self.plan.wasi_module.is_some() || sample.is_some() {
                release
                    .portable_worker
                    .as_ref()
                    .is_some_and(|worker| worker.sha256 == command.worker_sha256)
            } else {
                release.approved_wasi_command.as_ref() == Some(command)
            };
            let confirmed_result = if classification.is_some() {
                goal.wasi_status.is_none()
                    && goal.worker_exit_status.is_none()
                    && goal.stdout_hex.is_none()
            } else {
                goal.wasi_status == Some(status)
                    && goal.stdout_hex.as_deref() == Some(&encode_hex(stdout))
            };
            if !approved
                || goal.definition != WASI_COMMAND
                || goal.packaged_sample != sample
                || goal.egress_policy.as_deref() != Some(egress_policy)
                || goal.module_sha256.as_deref() != Some(&command.sha256)
                || goal.worker_sha256.as_deref() != Some(&command.worker_sha256)
                || goal.input_sha256.as_deref() != input.map(|(pin, _)| pin)
                || goal.input_bytes != input.map(|(_, bytes)| bytes)
                || goal.read_bytes != command.bytes + input.map_or(0, |(_, bytes)| bytes)
                || self.info.goal_spec_sha256.as_deref() != Some(&goal.spec_sha256)
                || limits
                    .and_then(|spec| spec.expected_result_sha256.as_deref())
                    .is_some_and(|expected| expected != goal.result_sha256)
                || goal.expected_imports_sha256.as_deref() != imports_pin
                || goal.imports_sha256.as_deref() != imports_pin
                || goal.inspected_imports_sha256.as_deref() != inspection_pin
                || goal.inspection_reply_sha256 != inspection_reply
                || stdout.len() > clv_wasm::MAX_STDOUT_BYTES
                || !confirmed_result
            {
                return Err(failure());
            }
            (
                classification.is_none().then_some(status),
                goal.inspected_imports_sha256,
            )
        } else {
            let [greetings, farewells] = self.plan.counts;
            let spec = format!(
                r#"{{"definition":"local-rank","farewells":{farewells},"greetings":{greetings},"schema":1}}"#,
            );
            if release.local_rank.sha256 != self.info.module_sha256
                || release.local_rank.worker_sha256 != self.info.worker_sha256
                || release.local_rank.bytes == 0
                || usize::from(release.local_rank.bytes) != goal.read_bytes
                || goal.definition != "local-rank"
                || goal.private != Some(false)
                || goal.spec_sha256 != sha256(spec.as_bytes())
                || goal.score.is_none_or(|score| output != score.to_le_bytes())
            {
                return Err(failure());
            }
            (None, None)
        };
        let (confidential_input_sha256, internal_input_sha256) = match classification {
            Some(EgressPolicy::Confidential) => (goal.input_sha256, None),
            Some(EgressPolicy::Internal) => (None, goal.input_sha256),
            _ => (None, None),
        };
        Ok(MachineReceipt {
            machine_id: record.machine_id,
            bundle_sha256: release.manifest_sha256,
            kernel_sha256: record.kernel_sha256,
            initrd_sha256: record.initrd_sha256,
            spec_sha256: goal.spec_sha256,
            launcher_manifest_sha256: self.info.launcher_manifest_sha256.clone(),
            firecracker_sha256: record.firecracker_sha256,
            guest_cpu_ns: goal.cpu_ns,
            output_sha256: goal.result_sha256,
            wasi_status,
            input_format: goal.input_format,
            inspected_imports_sha256,
            classification,
            confidential_input_sha256,
            internal_input_sha256,
        })
    }

    pub fn spawn(
        &self,
        id: &str,
        domain: Option<Domain>,
        timeout_ms: u32,
        cpu_ms: Option<u32>,
        input: Option<&InputGrant>,
    ) -> io::Result<Run> {
        let procs = domain
            .as_ref()
            .ok_or_else(|| invalid("a Goal Machine requires a delegated domain"))?
            .procs()?;
        let procs_fd = procs.as_raw_fd();
        // SAFETY: getpid has no arguments.
        let parent = unsafe { libc::getpid() };
        if self.launcher.is_none() {
            self.plan.check_bridge()?;
        }
        let snapshotted = self.launcher.as_ref().map(LauncherSnapshot::entry);
        let bridge = snapshotted.as_deref().unwrap_or(&self.plan.bridge);
        let mut command = Command::new("/usr/bin/python3");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-E", "-B"])
            .arg(bridge)
            .args(["--arch", "amd64", "--accel", "kvm", "--standalone"]);
        if self.wasi.is_some() {
            command.arg(if self.info.classification.is_some() {
                "--protected-wasi-result"
            } else {
                "--wasi-result"
            });
            if self.plan.wasi_goal.is_some() {
                let launcher = self
                    .launcher
                    .as_ref()
                    .ok_or_else(|| invalid("missing measured launcher"))?;
                let spec_pin = self
                    .info
                    .goal_spec_sha256
                    .as_deref()
                    .ok_or_else(|| invalid("missing WASI goal specification pin"))?;
                command
                    .arg("--goal-spec")
                    .arg(launcher.wasi_spec())
                    .arg("--goal-sha256")
                    .arg(spec_pin);
            } else {
                command.args(["--run-goal", WASI_COMMAND]);
            }
            if let Some(module) = &self.plan.wasi_module {
                let launcher = self
                    .launcher
                    .as_ref()
                    .ok_or_else(|| invalid("missing measured launcher"))?;
                command
                    .arg("--wasi-command")
                    .arg(launcher.wasi_module())
                    .arg("--module-sha256")
                    .arg(&module.sha256);
            }
        } else {
            command
                .args(["--rank-result", "--run-goal", "local-rank", "--rank-counts"])
                .args(self.plan.counts.map(|count| count.to_string()));
        }
        command
            .arg("--bundle")
            .arg(&self.plan.bundle)
            .arg("--bundle-sha256")
            .arg(&self.plan.bundle_sha256)
            .arg("--lease-ms")
            .arg(timeout_ms.to_string())
            .arg("--machine-dir")
            .arg(self.records.join(id))
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        if self.plan.requires_input_grant() {
            let grant = input
                .filter(|grant| {
                    grant.receipt.state == InputState::Issued
                        && self
                            .info
                            .input_max_bytes
                            .is_some_and(|limit| usize::from(grant.receipt.bytes) <= limit)
                })
                .ok_or_else(|| invalid("the WASI command requires a sealed input grant"))?;
            command.stdin(Stdio::from(grant.reopen()?));
            let option = if self.plan.wasi_files {
                "--wasi-files"
            } else {
                "--wasi-stdin-file"
            };
            command
                .args([option, "/proc/self/fd/0", "--stdin-sha256"])
                .arg(&grant.receipt.sha256);
        }
        if self.info.publisher_key_sha256.is_some() {
            let launcher = self
                .launcher
                .as_ref()
                .ok_or_else(|| invalid("missing measured launcher"))?;
            command
                .arg("--bundle-publisher-key")
                .arg(launcher.publisher_key());
        }
        if let Some(pin) = &self.plan.qemu_sha256 {
            command.arg("--qemu-sha256").arg(pin);
        }
        if let Some(pin) = &self.plan.qemu_cpu_sha256 {
            command.arg("--qemu-cpu-sha256").arg(pin);
        }
        if let Some(binary) = &self.plan.firecracker {
            command
                .arg("--firecracker-executable")
                .arg(&binary.file)
                .arg("--firecracker-sha256")
                .arg(&binary.sha256);
        }
        if self.plan.qualification.is_some() {
            let launcher = self
                .launcher
                .as_ref()
                .ok_or_else(|| invalid("missing measured launcher"))?;
            command
                .arg("--qualification")
                .arg(launcher.qualification())
                .arg("--qualification-publisher-key")
                .arg(launcher.qualification_key());
        }
        if self.plan.withdrawals.is_some() {
            let launcher = self
                .launcher
                .as_ref()
                .ok_or_else(|| invalid("missing measured launcher"))?;
            command
                .arg("--release-withdrawals")
                .arg(launcher.withdrawals())
                .arg("--release-withdrawals-publisher-key")
                .arg(launcher.withdrawals_key());
        }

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
    crate::protocol::valid_sha256(value)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
