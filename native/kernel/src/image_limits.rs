use clv_abi::USER_IMAGE_MAX_BYTES;

// The build and ELF loader share the limits for these two bundled images.
pub(crate) const SHELL_IMAGE_MAX_BYTES: usize = 68 * 1024;

pub(crate) const NETD_IMAGE_MAX_BYTES: usize = if cfg!(feature = "tls-probe") {
    204 * 1024
} else {
    USER_IMAGE_MAX_BYTES
};
