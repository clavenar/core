use crate::fs::ramfs::InitrdAssets;
use clavenar_kernel_portable::cpio;

const EXTERNAL_FILE_NAMES: [&[u8]; 2] = [b"external.elf", b"external2.elf"];
pub(crate) const EXTERNAL_IMAGE_COUNT: usize = EXTERNAL_FILE_NAMES.len();
pub(crate) const MAX_EXTERNAL_ELF_BYTES: usize = clv_abi::USER_IMAGE_MAX_BYTES * 2;
pub(crate) const MAX_BOOT_PAYLOAD_BYTES: usize = MAX_EXTERNAL_ELF_BYTES * EXTERNAL_IMAGE_COUNT
    + crate::fs::ramfs::INITRD_FILE_COUNT * (clv_abi::wasm::MAX_MODULE_BYTES + 184)
    + 1024; // External names, the directory, trailer and final sector padding.

pub(crate) type BootFiles<'a> = ([Option<&'a [u8]>; EXTERNAL_IMAGE_COUNT], InitrdAssets);

pub(crate) fn empty<'a>() -> BootFiles<'a> {
    ([None; EXTERNAL_IMAGE_COUNT], InitrdAssets::empty())
}

pub(crate) fn parse(payload: &[u8]) -> Option<BootFiles<'_>> {
    if !cpio::is_newc(payload) {
        return Some(([Some(payload), None], InitrdAssets::empty()));
    }
    initramfs_files(payload)
}

fn initramfs_files(payload: &[u8]) -> Option<BootFiles<'_>> {
    let mut external = [None; EXTERNAL_IMAGE_COUNT];
    let mut assets = InitrdAssets::empty();
    let mut wasm_directory = false;
    cpio::scan(payload, |entry| {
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
            assets.insert(basename, entry.contents)?;
        }
        Some(())
    })?;
    Some((external, assets))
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
