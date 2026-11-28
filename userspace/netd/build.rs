use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=CLV_NET_PROFILE_SOURCE");
    let profile = env::var_os("CLV_NET_PROFILE_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("qemu-profile.rs"));
    println!("cargo:rerun-if-changed={}", profile.display());
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::copy(profile, output.join("network-profile.rs"))
        .expect("stage the compiled network profile");
}
