//! Copy the admitted Python launcher into the private daemon runtime.

use super::{invalid, manifest_entries, sha256};
use crate::sandbox::read_regular;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MANIFEST: &str = "LAUNCHER-SHA256SUMS";
const ENTRY: &str = "host_bridge.py";
const PUBLISHER_KEY: &str = "publisher.pub";
const QUALIFICATION_REPORT: &str = "qualification.json";
const QUALIFICATION_KEY: &str = "qualification.pub";
const WITHDRAWALS_RECORD: &str = "release-withdrawals.json";
const WITHDRAWALS_KEY: &str = "release-withdrawals.pub";
const MAX_FILE_BYTES: u64 = 128 * 1024;
const MAX_LAUNCHER_BYTES: usize = 1024 * 1024;
const MAX_FILES: usize = 32;

pub(super) struct LauncherFiles(Vec<(String, Vec<u8>)>);

pub(super) struct WithdrawalFiles {
    pub(super) record: Vec<u8>,
    pub(super) signature: Vec<u8>,
    pub(super) key: String,
}

impl LauncherFiles {
    pub(super) fn read(bridge: &Path, manifest_pin: &str, bridge_pin: &str) -> io::Result<Self> {
        if !bridge.is_absolute() || bridge.file_name().and_then(|name| name.to_str()) != Some(ENTRY)
        {
            return Err(invalid(
                "expected an absolute packaged Goal Machine launcher",
            ));
        }
        let directory = bridge
            .parent()
            .ok_or_else(|| invalid("missing launcher directory"))?;
        let manifest = read_regular(&directory.join(MANIFEST), super::MAX_MANIFEST_BYTES)?;
        if sha256(&manifest) != manifest_pin {
            return Err(invalid("native launcher manifest SHA-256 differs"));
        }
        let entries = manifest_entries(&manifest)?;
        if entries.len() > MAX_FILES || entries.get(ENTRY) != Some(&bridge_pin) {
            return Err(invalid("invalid native launcher manifest entries"));
        }
        let mut total = 0;
        let mut files = Vec::new();
        for (name, pin) in entries {
            if !name.strip_suffix(".py").is_some_and(|stem| {
                !stem.is_empty()
                    && stem
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            }) {
                return Err(invalid("invalid native launcher module name"));
            }
            let bytes = read_regular(&directory.join(name), MAX_FILE_BYTES)?;
            total += bytes.len();
            if total > MAX_LAUNCHER_BYTES {
                return Err(invalid("native launcher exceeds its combined size limit"));
            }
            if sha256(&bytes) != pin {
                return Err(invalid("native launcher file differs from its manifest"));
            }
            files.push((name.to_owned(), bytes));
        }
        Ok(Self(files))
    }

    pub(super) fn copy_to(
        self,
        runtime: &Path,
        publisher_key: Option<&str>,
        wasi_spec: Option<&[u8]>,
        wasi_module: Option<&[u8]>,
        qualification: Option<(&[u8], &str)>,
        withdrawals: Option<WithdrawalFiles>,
    ) -> io::Result<LauncherSnapshot> {
        let path = runtime.join(format!(
            ".machine-launcher-{}",
            crate::protocol::random_id()?
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        let snapshot = LauncherSnapshot(path);
        let publisher =
            publisher_key.map(|key| (PUBLISHER_KEY.to_owned(), key.as_bytes().to_vec()));
        let specification = wasi_spec.map(|spec| ("wasi-goal.json".to_owned(), spec.to_vec()));
        let module = wasi_module.map(|code| ("wasi-module.wasm".to_owned(), code.to_vec()));
        let qualification = qualification.into_iter().flat_map(|(report, key)| {
            [
                (QUALIFICATION_REPORT.to_owned(), report.to_vec()),
                (QUALIFICATION_KEY.to_owned(), key.as_bytes().to_vec()),
            ]
        });
        let withdrawals = withdrawals.into_iter().flat_map(|files| {
            [
                (WITHDRAWALS_RECORD.to_owned(), files.record),
                (format!("{WITHDRAWALS_RECORD}.sig"), files.signature),
                (WITHDRAWALS_KEY.to_owned(), files.key.into_bytes()),
            ]
        });
        for (name, bytes) in self
            .0
            .into_iter()
            .chain(publisher)
            .chain(specification)
            .chain(module)
            .chain(qualification)
            .chain(withdrawals)
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(snapshot.0.join(name))?;
            file.write_all(&bytes)?;
        }
        Ok(snapshot)
    }
}

pub(super) struct LauncherSnapshot(PathBuf);

impl LauncherSnapshot {
    pub(super) fn entry(&self) -> PathBuf {
        self.0.join(ENTRY)
    }

    pub(super) fn publisher_key(&self) -> PathBuf {
        self.0.join(PUBLISHER_KEY)
    }

    pub(super) fn wasi_spec(&self) -> PathBuf {
        self.0.join("wasi-goal.json")
    }

    pub(super) fn wasi_module(&self) -> PathBuf {
        self.0.join("wasi-module.wasm")
    }

    pub(super) fn qualification(&self) -> PathBuf {
        self.0.join(QUALIFICATION_REPORT)
    }

    pub(super) fn qualification_key(&self) -> PathBuf {
        self.0.join(QUALIFICATION_KEY)
    }

    pub(super) fn withdrawals(&self) -> PathBuf {
        self.0.join(WITHDRAWALS_RECORD)
    }

    pub(super) fn withdrawals_key(&self) -> PathBuf {
        self.0.join(WITHDRAWALS_KEY)
    }
}

impl Drop for LauncherSnapshot {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("clavenard native launcher cleanup: {error}");
        }
    }
}
