use clv_abi::{Program, USER_IMAGE_MAX_BYTES};

// The build and ELF loader share the limits for these bundled images.
pub(crate) const fn shell_image_max_bytes(amd64: bool) -> usize {
    if amd64 { 132 * 1024 } else { 116 * 1024 }
}
#[cfg(target_os = "none")]
pub(crate) const SHELL_IMAGE_MAX_BYTES: usize = shell_image_max_bytes(cfg!(target_arch = "x86_64"));

pub(crate) const fn netd_image_max_bytes(amd64: bool) -> usize {
    if cfg!(feature = "tls-probe") {
        if amd64 { 256 * 1024 } else { 212 * 1024 }
    } else {
        USER_IMAGE_MAX_BYTES
    }
}
#[cfg(target_os = "none")]
pub(crate) const NETD_IMAGE_MAX_BYTES: usize = netd_image_max_bytes(cfg!(target_arch = "x86_64"));

pub(crate) const fn program_image_max_bytes(program: Program) -> usize {
    match program {
        Program::Echo => 16 * 1024,
        Program::Grep => 32 * 1024,
        _ => USER_IMAGE_MAX_BYTES,
    }
}
