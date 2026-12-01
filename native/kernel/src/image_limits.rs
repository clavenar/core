use clv_abi::USER_IMAGE_MAX_BYTES;

// The build and ELF loader share the limits for these bundled images.
pub(crate) const SHELL_IMAGE_MAX_BYTES: usize = 108 * 1024;
pub(crate) const ECHO_IMAGE_MAX_BYTES: usize = 16 * 1024;
pub(crate) const GREP_IMAGE_MAX_BYTES: usize = 32 * 1024;

pub(crate) const NETD_IMAGE_MAX_BYTES: usize = if cfg!(feature = "tls-probe") {
    208 * 1024
} else {
    USER_IMAGE_MAX_BYTES
};
