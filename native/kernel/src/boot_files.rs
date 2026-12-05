use crate::fs::ramfs::{FileProtection, INITRD_FILE_COUNT, INITRD_FILE_MAX_BYTES, InitrdAssets};
use clavenar_kernel_portable::cpio;

const EXTERNAL_FILE_NAMES: [&[u8]; 2] = [b"external.elf", b"external2.elf"];
const INTERNAL_PREFIX: &[u8] = b"internal/";
const CONFIDENTIAL_PREFIX: &[u8] = b"confidential/";
const SECRET_PREFIX: &[u8] = b"secret/";
pub(crate) const EXTERNAL_IMAGE_COUNT: usize = EXTERNAL_FILE_NAMES.len();
pub(crate) const MAX_EXTERNAL_ELF_BYTES: usize = 128 * 1024;
pub(crate) const MAX_BOOT_PAYLOAD_BYTES: usize = MAX_EXTERNAL_ELF_BYTES * EXTERNAL_IMAGE_COUNT
    + INITRD_FILE_COUNT * (INITRD_FILE_MAX_BYTES + 184 + CONFIDENTIAL_PREFIX.len())
    + 1024; // External names, the directory, trailer and final sector padding.

type ExternalFiles<'a> = [Option<&'a [u8]>; EXTERNAL_IMAGE_COUNT];
pub(crate) const NO_EXTERNAL_FILES: ExternalFiles<'static> = [None; EXTERNAL_IMAGE_COUNT];

pub(crate) fn parse<'a>(payload: &'a [u8], assets: &mut InitrdAssets) -> Option<ExternalFiles<'a>> {
    assets.clear();
    if !cpio::is_newc(payload) {
        return Some([Some(payload), None]);
    }
    let mut external: ExternalFiles<'a> = NO_EXTERNAL_FILES;
    let mut wasm_directory = false;
    let complete = cpio::scan(payload, |entry| {
        if let Some(slot) = EXTERNAL_FILE_NAMES
            .iter()
            .position(|&name| entry.name == name)
        {
            if !entry.is_regular() || external[slot].is_some() {
                return None;
            }
            external[slot] = Some(entry.contents);
        } else if matches!(entry.name, b"wasm" | b"wasm/") {
            if wasm_directory || !entry.is_directory() || !entry.contents.is_empty() {
                return None;
            }
            wasm_directory = true;
        } else if let Some(basename) = entry.name.strip_prefix(b"wasm/") {
            if !entry.is_regular() || entry.links != 1 {
                return None;
            }
            let (basename, protection) =
                if let Some(name) = basename.strip_prefix(CONFIDENTIAL_PREFIX) {
                    (name, FileProtection::Confidential)
                } else if let Some(name) = basename.strip_prefix(SECRET_PREFIX) {
                    (name, FileProtection::Secret)
                } else if let Some(name) = basename.strip_prefix(INTERNAL_PREFIX) {
                    (name, FileProtection::Internal)
                } else {
                    (basename, FileProtection::Ordinary)
                };
            assets.insert(basename, entry.contents, protection)?;
        }
        Some(())
    });
    if complete.is_none() {
        assets.clear();
    }
    complete.map(|()| external)
}

pub(crate) fn report_image(name: &[u8], entry: usize, digest: Option<&[u8; 32]>) {
    use crate::{
        console::{write_hex, write_hex_bytes},
        drivers::uart,
    };
    uart::write(b"User ELF loaded entry=");
    write_hex(entry);
    uart::write(b" program=");
    uart::write(name);
    uart::write(b"\r\n");
    if let Some(digest) = digest {
        uart::write(b"User ELF measured program=");
        uart::write(name);
        uart::write(b" sha256=");
        write_hex_bytes(digest);
        uart::write(b"\r\n");
    }
}
