use clv_abi::{Program, USER_IMAGE_MAX_BYTES};

// The build and ELF loader share the limits for these bundled images.
pub(crate) const AMD64_SHELL_IMAGE_MAX_BYTES: usize = 128 * 1024;
pub(crate) const SHELL_IMAGE_MAX_BYTES: usize = 108 * 1024;

pub(crate) const NETD_IMAGE_MAX_BYTES: usize = if cfg!(feature = "tls-probe") {
    208 * 1024
} else {
    USER_IMAGE_MAX_BYTES
};

pub(crate) const fn program_image_max_bytes(program: Program) -> usize {
    match program {
        Program::Echo => 16 * 1024,
        Program::Grep => 32 * 1024,
        _ => USER_IMAGE_MAX_BYTES,
    }
}
