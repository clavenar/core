#[path = "build/definition.rs"]
mod definition;
#[path = "src/image_limits.rs"]
mod image_limits;
#[path = "build/network_profile.rs"]
mod network_profile;

use clv_abi::agent::{
    FIND_GREETING_V1, FIND_GREETING_V2, FIND_GREETING_V3, FIND_GREETING_V4, FIND_GREETING_V5,
    FIND_GREETING_V6, FIND_GREETING_V7, FIND_GREETING_V8, FIND_GREETING_V9, ORGANIZE_FILE_V1,
    ORGANIZE_FILE_V2, ORGANIZE_FILE_V3, ORGANIZE_FILE_V4, ORGANIZE_FILE_V5, SHA256_BYTES,
};
use clv_abi::tool::FILE_TOOLS;
use clv_abi::wasm::{MAX_WASI_COMMAND_IMPORTS, WASI_COMMAND_IMPORT_NAME_BYTES};
use image_limits::{netd_image_max_bytes, program_image_max_bytes, shell_image_max_bytes};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    write_wasi_command_imports(&output);
    let userspace = root.join("userspace");
    for id in [
        FIND_GREETING_V1,
        FIND_GREETING_V2,
        FIND_GREETING_V3,
        FIND_GREETING_V4,
        FIND_GREETING_V5,
        FIND_GREETING_V6,
        FIND_GREETING_V7,
        FIND_GREETING_V8,
        FIND_GREETING_V9,
        ORGANIZE_FILE_V1,
        ORGANIZE_FILE_V2,
        ORGANIZE_FILE_V3,
        ORGANIZE_FILE_V4,
        ORGANIZE_FILE_V5,
    ] {
        definition::build(&userspace.join("hello/definitions"), &output, id);
    }
    let amd64 = env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64");
    let kernel_linker = Path::new(env!("CARGO_MANIFEST_DIR")).join(if amd64 {
        "../linker/amd64.ld"
    } else {
        "../linker/riscv64.ld"
    });
    println!("cargo:rerun-if-changed={}", kernel_linker.display());
    if amd64 {
        // PVH enters at a physical address recorded in the ELF note.
        println!("cargo:rustc-link-arg=-no-pie");
        println!("cargo:rustc-link-arg=-T{}", kernel_linker.display());
    }
    // The nested netd build uses the workspace profile and lockfile.
    for file in ["Cargo.toml", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", root.join(file).display());
    }
    let profile = network_profile::build(userspace.join("netd/qemu-profile.rs"), &output);
    build_user_libraries(&root, &userspace, &output);
    let linker_script = userspace.join(if amd64 { "external.ld" } else { "user.ld" });
    println!("cargo:rerun-if-changed={}", linker_script.display());
    let mut images = String::from("[\n");
    for &(program, name) in clv_abi::PROGRAMS {
        if program.external_slot().is_some() {
            images.push_str("None,\n");
        } else {
            writeln!(images, "Some(include_bytes!(\"{name}.elf\") as &[u8]),").unwrap();
        }
    }
    images.push(']');
    fs::write(output.join("program-images.rs"), images).unwrap();
    let builtins = clv_abi::PROGRAMS
        .iter()
        .filter(|(program, _)| program.external_slot().is_none())
        .map(|&(program, name)| (name, program_image_max_bytes(program)));
    for (name, max_bytes) in
        std::iter::once(("shell", shell_image_max_bytes(amd64))).chain(builtins)
    {
        let program = userspace.join(name);
        println!("cargo:rerun-if-changed={}", program.display());
        let source = match name {
            "hello" if cfg!(feature = "qemu-fault-test") => {
                root.join("tests/fixtures/fault_hello.rs")
            }
            "hello" if cfg!(feature = "qemu-read-denial-test") => {
                root.join("tests/fixtures/read_denial_hello.rs")
            }
            "hello" if cfg!(feature = "qemu-helper-cpu-wait-test") => {
                root.join("tests/fixtures/helper_cpu_wait_hello.rs")
            }
            "hello" if cfg!(feature = "qemu-organizer-policy-test") => {
                root.join("tests/fixtures/organizer_policy_hello.rs")
            }
            "echo" if cfg!(feature = "qemu-reflex-fault-test") => {
                root.join("tests/fixtures/reflex_fault_echo.rs")
            }
            "echo" if cfg!(feature = "qemu-reply-denial-test") => {
                root.join("tests/fixtures/reply_denial_echo.rs")
            }
            "echo" if cfg!(feature = "qemu-uart-input-test") => {
                root.join("tests/fixtures/uart_input_probe.rs")
            }
            "echo" if cfg!(feature = "qemu-user-stack-guard-test") => {
                root.join("tests/fixtures/user_stack_guard_echo.rs")
            }
            "echo" | "grep" if cfg!(feature = "qemu-supervisor-memory-test") => {
                root.join("tests/fixtures/supervisor_memory_probe.rs")
            }
            "echo" | "grep" if cfg!(feature = "qemu-goal-cpu-time-test") => {
                root.join("tests/fixtures/goal_cpu_probe.rs")
            }
            "grep" if cfg!(feature = "qemu-goal-cancel-reason-test") => {
                root.join("tests/fixtures/goal_cpu_probe.rs")
            }
            "shell" if cfg!(feature = "qemu-retained-handle-test") => {
                root.join("tests/fixtures/retained_handle_shell.rs")
            }
            "shell" if cfg!(feature = "qemu-guest-only-stream-test") => {
                root.join("tests/fixtures/guest_only_stream_shell.rs")
            }
            "shell" if cfg!(feature = "qemu-uart-input-test") => {
                root.join("tests/fixtures/uart_input_shell.rs")
            }
            "shell" if cfg!(feature = "qemu-goal-deadline-test") => {
                root.join("tests/fixtures/goal_deadline_shell.rs")
            }
            _ => program.join("main.rs"),
        };
        println!("cargo:rerun-if-changed={}", source.display());
        build_program(&source, &linker_script, &output, name, max_bytes);
    }
    build_netd(&userspace.join("netd"), &linker_script, &output, profile);
    let hashes: Vec<[u8; SHA256_BYTES]> = FILE_TOOLS
        .iter()
        .map(|tool| {
            let image = fs::read(output.join(format!("{}.elf", tool.program.name()))).unwrap();
            Sha256::digest(image).into()
        })
        .collect();
    fs::write(output.join("tool-image-hashes.rs"), format!("{hashes:?}")).unwrap();
}

fn write_wasi_command_imports(output: &Path) {
    let names = clv_wasm::WASI_COMMAND_IMPORTS;
    assert!(!names.is_empty() && names.len() <= MAX_WASI_COMMAND_IMPORTS);
    let mut registry = Vec::with_capacity(names.len() * WASI_COMMAND_IMPORT_NAME_BYTES);
    for name in names {
        let mut entry = [0; WASI_COMMAND_IMPORT_NAME_BYTES];
        entry[..name.len()].copy_from_slice(name.as_bytes());
        registry.extend(entry);
    }
    fs::write(output.join("wasi-command-imports.bin"), registry).unwrap();
}

fn build_user_libraries(root: &Path, userspace: &Path, output: &Path) {
    build_library("clv_abi", &root.join("crates/clv-abi/src"), output, &[]);
    build_library("clv_wasm", &root.join("crates/clv-wasm/src"), output, &[]);
    build_library(
        "clavenar_kernel_portable",
        &root.join("native/kernel/portable/src"),
        output,
        &[],
    );
    build_library(
        "clv",
        &userspace.join("libclv"),
        output,
        &["clv_abi", "clv_wasm", "clavenar_kernel_portable"],
    );
}

fn target_rustc(output: &Path, dependencies: &[&str]) -> Command {
    let mut command = Command::new(env::var_os("RUSTC").unwrap());
    command
        .args(["--edition=2024", "--target"])
        .arg(env::var_os("TARGET").unwrap())
        .args(["-Copt-level=z", "-Cpanic=abort", "-L"])
        .arg(output);
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        command.arg("-Crelocation-model=static");
    }
    for dependency in dependencies {
        command.arg("--extern").arg(dependency);
    }
    command
}

fn build_library(name: &str, directory: &Path, output: &Path, dependencies: &[&str]) {
    println!("cargo:rerun-if-changed={}", directory.display());
    let mut command = target_rustc(output, dependencies);
    if name == "clv_abi" {
        // This direct rustc call otherwise inherits the kernel package version.
        let version = clv_abi::ABI_VERSION;
        command
            .env("CARGO_PKG_VERSION_MAJOR", version.major.to_string())
            .env("CARGO_PKG_VERSION_MINOR", version.minor.to_string())
            .env("CARGO_PKG_VERSION_PATCH", version.patch.to_string());
    }
    let status = command
        .args(["--crate-name", name, "--crate-type=rlib", "--out-dir"])
        .arg(output)
        .arg(directory.join("lib.rs"))
        .status()
        .expect("could not invoke rustc for a user library");
    assert!(status.success(), "could not build {name}");
}

fn build_program(source: &Path, linker_script: &Path, output: &Path, name: &str, max_bytes: usize) {
    let status = target_rustc(output, &["clv_abi", "clv"])
        .arg(format!("--crate-name=clavenar_{name}"))
        .arg("-Clto=fat")
        .args(user_linker_args(linker_script, max_bytes))
        .arg(source)
        .arg("-o")
        .arg(output.join(format!("{name}.elf")))
        .status()
        .expect("could not invoke rustc for the boot user program");
    assert!(status.success(), "could not build the {name} program");
}

fn build_netd(
    source: &Path,
    linker_script: &Path,
    output: &Path,
    profile: network_profile::BuildProfile,
) {
    println!("cargo:rerun-if-changed={}", source.display());
    if cfg!(feature = "qemu-netd-restart-test") {
        println!("cargo:rerun-if-env-changed=CLV_QEMU_NETD_TEST");
    }
    let target = env::var("TARGET").unwrap();
    // The nested Cargo build needs its own target directory and build lock.
    let target_dir = output.join("netd-target");
    let mut cargo = Command::new(env::var_os("CARGO").unwrap());
    cargo
        .args(["rustc", "--locked", "--profile", "netd", "--manifest-path"])
        .arg(source.join("Cargo.toml"))
        .args(["--target", &target, "--target-dir"])
        .arg(&target_dir)
        .env("CLV_NET_PROFILE_SOURCE", profile.source);
    if cfg!(feature = "http-probe") {
        cargo.args(["--features", "http-probe"]);
    }
    if cfg!(feature = "tls-probe") {
        let feature = if cfg!(feature = "qemu-netd-restart-test") {
            "qemu-netd-restart-test"
        } else {
            "tls-probe"
        };
        cargo
            .args(["--features", feature])
            .envs(profile.trust_anchors);
    }
    cargo.arg("--");
    if target == "x86_64-unknown-none" {
        cargo.arg("-Crelocation-model=static");
    }
    let status = cargo
        .args(user_linker_args(
            linker_script,
            netd_image_max_bytes(target == "x86_64-unknown-none"),
        ))
        .status()
        .expect("could not invoke Cargo for netd");
    assert!(status.success(), "could not build netd");
    fs::copy(
        target_dir.join(target).join("netd/netd"),
        output.join("netd.elf"),
    )
    .expect("could not stage the netd image");
}

fn user_linker_args(linker_script: &Path, max_bytes: usize) -> [String; 4] {
    [
        "-Clink-arg=--no-relax".into(),
        "-Clink-arg=--strip-all".into(),
        format!("-Clink-arg=--defsym=USER_IMAGE_MAX_BYTES={max_bytes}"),
        format!("-Clink-arg=-T{}", linker_script.display()),
    ]
}
