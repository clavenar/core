# Clavenar Core

Clavenar is a Rust operating system for running programs and agents with
explicit authority and resource limits. The native kernel boots on RV64
QEMU `virt` with OpenSBI and on the AMD64 QEMU PC with TCG or KVM.
Both targets run isolated ELF programs, the `clsh` shell and RamFS.

[Boot RV64](#build-and-run-the-rv64-kernel) ·
[Boot AMD64](#boot-the-amd64-prototype) ·
[Install Hosted](#install-the-hosted-linux-bundle) ·
[Review deployment evidence](ROADMAP.md#reference-deployment-profiles)

The boot shell owns raw serial input. Launch pipes supply stdin to workloads.
The goal owner can grant file access, set a deadline and limit CPU time,
writable pages, RamFS reads, replies and native HTTPS traffic in each direction.
At goal creation the owner can require a separate supervisor to review a
staged rename. The owner decides whether to publish it.
A durable goal can commit one or two reviewed file changes to a dedicated
VirtIO block journal. The standard tree journal restores up to four saved
files and their ancestor directories at boot. The extended format holds up
to eight files. [Extended tree journal](docs/qemu-walkthroughs.md#use-the-eight-file-native-journal)
[Try a required supervisor review](docs/qemu-walkthroughs.md#require-a-supervisor-review-before-commit) · [Persist a two-file batch](docs/qemu-walkthroughs.md#persist-two-renames-in-one-commit) · [Persist files across goals](docs/qemu-walkthroughs.md#persist-four-files-across-rename-goals) · [Persist a workspace rename](docs/qemu-walkthroughs.md#persist-a-reviewed-workspace-rename)

`goal create --egress offline` blocks native HTTPS and host-broker requests.
The shell can collect ordinary replies and approve local file changes.
Local checkpoints retain the policy across reboot.
[Offline goal walkthrough](docs/qemu-walkthroughs.md#keep-a-reviewed-goal-offline)

`goal create --egress guest-only` blocks native HTTPS, host-broker requests,
direct serial writes from goal members and publication of RamFS renames.
`goal audit --egress` shows kernel-recorded denials of HTTPS, broker and
host-backed checkpoint requests, and direct UART writes.
The boot shell enters the text of a volatile protected file silently with
`write --guest-only` and displays it with `cat --show-protected`. Local MCP
over stdio can search that file or the built-in `/guest-only.txt` with a file
grant. In a guest-only goal, tool streams connect the agent and its helper.
The shell displays a guest-only reply with `recv --show-protected hello`.
Use `wait --show-protected hello` to collect an exit status or fault cause.
[Guest-only walkthrough](docs/qemu-walkthroughs.md#use-a-guest-only-goal) · [Serial output](docs/qemu-walkthroughs.md#restrict-direct-serial-output) · [Rename publication](docs/qemu-walkthroughs.md#block-guest-only-rename-publication) · [Create a guest-only file](docs/qemu-walkthroughs.md#create-a-guest-only-ramfs-file)

A local `find-greeting@2` checkpoint saves the result, both CPU balances
and both writable-page ceilings. After reboot, the shell can resume the
reply step or run `goal cancel --checkpoint` and reuse the writable journal
for a fresh search. A completed reply stays readable on the checkpoint image.
With no open goal, `agent status` shows the saved local or host checkpoint
state, write availability and any recorded egress policy.
The pinned host MCP search can recover its broker receipt using the same
checkpoint image and SQLite journal across boots. The shell can cancel a
recovered pending host checkpoint with `goal cancel --checkpoint`. Any
outstanding reservation stays tied to the original request in the broker.
[Resume a local search checkpoint](docs/qemu-walkthroughs.md#resume-a-local-search-checkpoint) · [Reuse a cancelled local journal](docs/qemu-walkthroughs.md#reuse-a-cancelled-local-journal) · [Recover a host MCP search checkpoint](docs/qemu-walkthroughs.md#recover-a-host-mcp-search-checkpoint) · [Inspect a recovered host checkpoint](docs/qemu-walkthroughs.md#inspect-a-recovered-host-checkpoint) · [Cancel a recovered host checkpoint](docs/qemu-walkthroughs.md#cancel-a-recovered-host-checkpoint)

## Boot the AMD64 prototype

The AMD64 kernel boots one virtual CPU on a QEMU PC and opens the native
`clsh` shell on COM1. Try `help` or `exit` at its prompt. Install the Debian package `qemu-system-x86` and run from
the repository root. Press `Ctrl+a`, then `x`, to exit.

```sh
cargo build --locked -p clavenar-kernel --release --target x86_64-unknown-none
qemu-system-x86_64 -machine pc -accel tcg -smp 1 -m 128M -no-user-config -nodefaults \
  -display none -serial mon:stdio -nic none \
  -no-reboot -kernel target/x86_64-unknown-none/release/clavenar-kernel
```

A raw ELF supplied with `-initrd` starts directly. A `newc` archive registers
`external.elf` and `external2.elf` for explicit launch. For example, type
`run external` or grant the program to a goal.

On a CPU exposing SMEP or SMAP, the PC kernel enables each available
protection. The early serial log reports each enabled facility. The AMD64
suite exercises normal shell and SDK buffer copies with both features on,
both off, and each extension masked individually.

The AMD64 kernel measures the TSC and local APIC against PIT channel zero
with IRQ0 masked during boot. It uses one-shot interrupts for task CPU
allowances and absolute deadlines. A quiet shell with no pending deadline
sleeps until a device interrupt. With the local APIC disabled, the kernel
uses PIT channel zero for scheduling and chains its 16-bit counts for
longer deadlines.

With Python 3.11 or later, run the scheduler, fallback timer and independently
linked ABI checks with `python3 tests/test_amd64.py`.
On a Linux host with access to `/dev/kvm`, use
`CLV_AMD64_ACCEL=kvm python3 tests/test_amd64.py` for hardware acceleration.

The AMD64 native checks workflow uploads the tested TCG boot bundle for a
main-branch push. A manual run also checks AMD64 KVM and retains its own
boot and snapshot receipts. From a clean checkout, build a versioned
AMD64 boot bundle with its portable workloads, blank journals, SHA-256
manifest and launch instructions.

```sh
bundle=$(python3 xtask/native_release.py --arch amd64 --verify-reproducible --bundle-dir target/release-bundles)
CLV_TEST_ARCH=amd64 python3 tests/verify_native_bundle.py "$bundle" --revision "$(git rev-parse HEAD)"
```

To put a host wall-clock limit on a no-NIC VM and its broker, run the following command.

```sh
python3 platforms/qemu-riscv64-virt/host_bridge.py --arch amd64 --accel kvm --mode probe-only --lease-ms 30000
```

The supervisor returns status 124 at expiry. Sending it SIGTERM cancels the
machine and returns 143. The supervisor removes its private boot inputs and
sockets. An explicitly supplied journal or disk persists across runs.

### Run an offline AMD64 microVM

Use the managed launcher with `--board microvm` and a pinned AMD64 bundle.
QEMU boots the release ELF and initrd through qboot. The machine record
includes the board, accelerator and result. This profile uses serial and
supports TCG and KVM.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --arch amd64 --accel kvm --board microvm --standalone \
  --bundle "$amd64_bundle" --bundle-sha256 "$amd64_manifest_sha256" \
  --bundle-publisher-key "$publisher_key" \
  --machine-dir target/microvm-rank --lease-ms 12000 \
  --run-goal local-rank --rank-result | od -An -td4
```

Use `--qboot-firmware "$qboot_rom" --qboot-sha256 "$qboot_sha256"` to
run a specific ROM. The launcher checks a private copy and records the
confirmed firmware digest before the goal starts.

With a bundle that advertises `microvm_virtio_block`, the managed launcher
can attach durable journals through modern VirtIO MMIO. Use the same
publication and recovery options as on AMD64 PC and RV64 virt. The
machine record identifies the transport for a verified scratch tree.
[Back up and recover an approved native tree](docs/qemu-walkthroughs.md#back-up-and-recover-an-approved-native-tree)

Firecracker v1.18 can boot the AMD64 release ELF and initrd directly.
The kernel honors the PVH `pci=off` setting and discovers the VirtIO MMIO
drives described on the boot command line. Set the drive's `cache_type` to
`Writeback` for durable writes. [Firecracker PVH boot](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/pvh.md)

On Linux with access to `/dev/kvm`, use the approved Firecracker
executable and a bundle with `firecracker_pvh` to run a leased goal.
The machine record retains the confirmed Firecracker digest.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --arch amd64 --accel kvm --standalone \
  --firecracker-executable "$firecracker" --firecracker-sha256 "$firecracker_sha256" \
  --bundle "$amd64_bundle" --bundle-sha256 "$amd64_manifest_sha256" \
  --bundle-publisher-key "$publisher_key" \
  --machine-dir target/firecracker-rank --lease-ms 12000 \
  --run-goal local-rank --rank-result | od -An -td4
```

Leased Firecracker guests support the same offline publication, tree
approval and read-only recovery commands.
To use the Firecracker digest from a signed release report, replace
`--firecracker-sha256` with `--firecracker-from-qualification` and supply
the report with `--qualification` and its key with
`--qualification-publisher-key`. Keep `--firecracker-executable` pointed
at the local binary to verify before boot.

Use the `snapshot` command with the same bundle and executable pins to
save and restore an offline goal on one host. With `--wasi-sample simd_score`
and `--retain-wasi-reply`, it verifies the restored reply and its guest audit.
[Firecracker snapshot API](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/snapshotting/snapshot-support.md)

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py snapshot \
  --firecracker-executable "$firecracker" --firecracker-sha256 "$firecracker_sha256" \
  --bundle "$amd64_bundle" --bundle-sha256 "$amd64_manifest_sha256" \
  --bundle-publisher-key "$publisher_key" \
  --wasi-sample simd_score --retain-wasi-reply
```

Add `--output-archive "$snapshot_archive"` to retain the measured state,
memory, and boot files. Save the reported manifest and archive digests
for review and restore on the same host. Use `--verify-only` for offline
review of the saved files.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py snapshot \
  --restore "$snapshot_archive" --manifest-sha256 "$snapshot_manifest_sha256" \
  --archive-sha256 "$snapshot_archive_sha256" \
  --firecracker-executable "$firecracker" --firecracker-sha256 "$firecracker_sha256" \
  --wasi-result | od -An -td4
```

### Boot the AMD64 UEFI image

On Debian 13, install `grub-efi-amd64-bin`, `grub-common`, `mtools`,
`xorriso` and `ovmf` alongside the AMD64 QEMU prerequisites. From a clean
Core checkout, build the bundle and boot its ISO with OVMF.

```sh
bundle=$(python3 -B xtask/native_release.py --arch amd64 --uefi-media --verify-reproducible --bundle-dir target/release-bundles)
ovmf=/usr/share/OVMF
vars=$(mktemp)
cp "$ovmf/OVMF_VARS_4M.fd" "$vars"
qemu-system-x86_64 -machine pc -accel tcg -smp 1 -m 128M -nographic -nic none \
  -drive "if=pflash,unit=0,format=raw,readonly=on,file=$ovmf/OVMF_CODE_4M.fd" \
  -drive "if=pflash,unit=1,format=raw,file=$vars" \
  -drive "if=none,id=ueficd,media=cdrom,format=raw,readonly=on,file=$bundle/clavenar-amd64-uefi.iso" \
  -device virtio-scsi-pci,id=ueficd-controller,disable-legacy=on \
  -device scsi-cd,bus=ueficd-controller.0,drive=ueficd,bootindex=1
```

Look for `Multiboot2 usable RAM=` before the `clsh>` prompt. Run
`ls /initrd` in the guest to see the same portable assets as the native
ELF bundle. Press Ctrl+a, then x, to exit QEMU.

The build checks reproducibility of the ISO, kernel and portable assets.
The verifier measures the kernel, initrd and EFI loaders inside the media.
It boots optical media through VirtIO SCSI and USB storage through an EHCI
controller. It recovers a reviewed file with the journal attached read-only.
With `--managed` it also runs the
leased classifier and verifies a managed tree after a separate owner
approval. Set `CLV_AMD64_ACCEL=kvm` to use KVM. For the bundle you just built, derive
its manifest pin locally. For a downloaded bundle, use the expected pin
from the release.

```sh
amd64_pin=$(sha256sum "$bundle/SHA256SUMS" | cut -d ' ' -f1)
python3 -B tests/verify_amd64_media.py "$bundle" --manifest-sha256 "$amd64_pin" \
  --firmware-code "$ovmf/OVMF_CODE_4M.fd" --firmware-vars "$ovmf/OVMF_VARS_4M.fd" \
  --require-reproducible --check-contents --usb --managed
```

## Run the Hosted control daemon

The Hosted daemon exposes a same-user Unix socket on Linux. Build it
with the repository Rust toolchain and a Linux linker.

```sh
cargo build --locked -p clavenard
runtime=$(mktemp -d)
target/debug/clavenard serve "$runtime" &
daemon=$!
while [ ! -S "$runtime/clavenard.sock" ]; do
  kill -0 "$daemon" || break
  sleep 0.1
done
target/debug/clavenard features "$runtime"
kill "$daemon"
wait "$daemon" || :
rm -r -- "$runtime"
```

The response contains protocol version 1 and backend `linux`.

### Install the Hosted Linux bundle

Build from a clean AMD64 Linux checkout with Rust, a C compiler and
Python 3.11 or later. This emits an extracted bundle and a compressed
archive. The Hosted daemon has its own version and wire protocol.

```sh
out=$(mktemp -d)
bundle=$(python3 -B xtask/hosted_release.py --bundle-dir "$out" \
  --archive --verify-reproducible)
python3 -B xtask/hosted_release.py --verify "$bundle"
```

Add `--signing-key "$publisher_private_key"` to the build to sign the
Hosted checksum manifest with an OpenSSH Ed25519 key. The extracted
bundle and the archive both carry the detached signature. Use the
publisher's approved public key to verify it.

```sh
python3 -B xtask/hosted_release.py --verify "$bundle" \
  --publisher-key "$publisher_public_key"
```

Both `--verify` and `--install` accept the `.tar.gz` produced by `--archive`.
For a signed download, verification with the approved publisher key prints
the `manifest_sha256` used by the install command.
Add `--qualification REPORT --qualification-publisher-key PUBLIC_KEY`
to `--install` to require a signed paired deployment report. The installer
checks the report against the exact Hosted package before staging it.
The same options apply to `--verify`, `--status`, `--select-installed` and
`--rollback`. Supply the report for the release being verified or selected.
The signed report can supply `--manifest-sha256` for these operations.
The receipt records `qualification_report_sha256`, the digest of the
report content covered by the signature.
Apply the current signed release withdrawal list when verifying,
installing or selecting a release. [Release withdrawals](SECURITY.md#withdraw-a-release)

Set `manifest_digest` to the approved SHA-256 of the bundle's
`SHA256SUMS`. For a bundle you just built, run
`manifest_digest=$(sha256sum "$bundle/SHA256SUMS" | cut -d ' ' -f 1)`.
Run the installation as the user who will own the service.
Add `--publisher-key "$publisher_public_key"` to require publisher
verification on the source bundle and its installed copy.

```sh
prefix="$HOME/.local/lib/clavenar-hosted"
python3 -B xtask/hosted_release.py --install "$bundle" --prefix "$prefix" \
  --manifest-sha256 "$manifest_digest" --activate
install -d -m 700 "${XDG_CONFIG_HOME:-$HOME/.config}/clavenar-hosted"
install -d "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
cp -n "$prefix/current/hosted/systemd/service.json" \
  "${XDG_CONFIG_HOME:-$HOME/.config}/clavenar-hosted/service.json"
install -m 644 "$prefix/current/hosted/systemd/clavenard.service" \
  "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/clavenard.service"
systemctl --user daemon-reload
systemctl --user start clavenard.service
"$prefix/current/bin/clavenard" features "$XDG_RUNTIME_DIR/clavenar-hosted"
```

The sample starts the persistent control daemon. To enable execution,
set `sandbox` or `machine` in `service.json` to the absolute path of an
approved profile. Static Linux and Wasm workers use Bubblewrap. The KVM
profile uses a separately built AMD64 native release. Restart the
service after updating its configuration or selecting a release with
`--activate`.

```sh
python3 -B tests/verify_hosted_service.py "$bundle" --manifest-sha256 "$manifest_digest"
```

#### Switch or roll back an installed Hosted release

Pass `--publisher-key "$publisher_public_key"` to check the selected
release's signature during activation, status inspection or rollback.
The receipt includes the verified publisher key digest.

Set `next_bundle` and `next_pin` to the verified replacement package
and its manifest SHA-256. You can stage the package while the service
runs. Record the active manifest pin before switching. Set
`pre_upgrade_backup` to a fresh absolute backup directory. Save its
printed manifest digest before starting the replacement.

```sh
current_pin=$(python3 -B xtask/hosted_release.py --status --prefix "$prefix" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["current"]["manifest_sha256"])')
python3 -B xtask/hosted_release.py --install "$next_bundle" --prefix "$prefix" \
  --manifest-sha256 "$next_pin"
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/clavenar-hosted"
systemctl --user stop clavenard.service
backup_receipt=$("$prefix/current/bin/clavenard" backup "$state_dir" "$pre_upgrade_backup")
backup_pin=$(printf '%s' "$backup_receipt" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["manifest_sha256"])')
python3 -B xtask/hosted_release.py --select-installed --prefix "$prefix" \
  --manifest-sha256 "$next_pin" --current-sha256 "$current_pin" --state "$state_dir" \
  --state-backup "$pre_upgrade_backup" --state-backup-sha256 "$backup_pin"
systemctl --user start clavenard.service
```

The selection records the current and previous manifest digests in one
atomic update. To roll back, stop the service and select the previous
package by its exact digest. `--state` holds the offline state lock
and checks the ledger schema against the selected package's
`build.ledger_schema` declaration. It also checks the SQLite ledger's
structural integrity while it holds the lock. [SQLite integrity check](https://www.sqlite.org/pragma.html#pragma_integrity_check)
The optional backup arguments verify the approved backup with the selected
daemon and compare its ledger digest with the stopped state before the
selection changes. The receipt includes the verified backup manifest digest.
Packages with migration rehearsal apply their schema upgrade to an in-memory
copy of the approved backup and report the resulting schema in the receipt.
Append `--dry-run` to `--select-installed` or `--rollback` to check the
package, stopped ledger and any approved backup before changing the
release selection. The receipt identifies the checked package and the
current and previous manifest digests.

```sh
systemctl --user stop clavenard.service
python3 -B xtask/hosted_release.py --rollback --prefix "$prefix" \
  --manifest-sha256 "$current_pin" --current-sha256 "$next_pin" --state "$state_dir"
systemctl --user start clavenard.service
```

A release can migrate the ledger when it opens it. If the previous
release refuses that schema, restore the pinned pre-upgrade backup
to a fresh private directory and select the old package against that
restored state. Configure its service to serve from the restored
directory. Keep the upgraded state for later recovery. The restored
service starts with the records present at backup time.

For builds that predate the ledger-schema field, verify compatibility
with the preserved state before selecting the package without
`--state`. The service configuration and state stay outside the
release directories.

#### Run the packaged Wasm classifier

Generate a measured worker profile from the active installation and
your Bubblewrap executable. Start a test daemon in a private runtime
directory.

```sh
wasm_run=$(mktemp -d)
python3 -B xtask/hosted_release.py --wasm-profile "$prefix/current" \
  --manifest-sha256 "$manifest_digest" --launcher "$(command -v bwrap)" \
  > "$wasm_run/worker.json"
printf 'Runtime directory %s\n' "$wasm_run"
"$prefix/current/bin/clavenard" serve "$wasm_run" --sandbox "$wasm_run/worker.json"
```

From another terminal, pass the same runtime directory to the
`clavenard goal` commands to create, start and inspect a goal. The
result for the sample counts is `09000000`, a four-byte little-endian 9.
Use the acceptance script to exercise the packaged worker and approved
module together.

```sh
python3 -B tests/verify_hosted_wasm.py --bubblewrap "$(command -v bwrap)" \
  --hosted-bundle "$bundle" --manifest-sha256 "$manifest_digest"
```

For a sealed file input, generate the profile with `--file-counter`
or `--file-words` and issue the input grant before starting the goal.
Both profiles return one unsigned 32-bit little-endian count. The word
profile accepts at most 40 bytes and treats bytes up to ASCII space as
separators. [Approve a recovered native file](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

To run a WASI command, set `module` to its Wasm file and `module_pin`
to its approved SHA-256. Generate the worker profile with the explicit
argument vector and optional sealed stdin.

```sh
python3 -B xtask/hosted_release.py --wasm-profile "$prefix/current" \
  --manifest-sha256 "$manifest_digest" --launcher "$(command -v bwrap)" \
  --wasi-command "$module" --module-sha256 "$module_pin" \
  --wasi-arg tool-name --wasi-stdin > "$wasm_run/worker.json"
```

For a signed Hosted package, supply the approved public key with
`--publisher-key PATH`. Start the daemon with the generated profile.
With `--wasi-stdin`, grant up to 8,192 bytes of input before starting the
goal. The worker passes that input to `_start` on descriptor 0 and
captures up to 60 bytes from descriptor 1.
Core 0.10.260 introduced Hosted ledger schema 16 for 4 KiB input receipts.
Keep the pre-upgrade backup to roll back to a release using schema 15.
The profile defaults to 1,024 fuel units. Use `--wasi-fuel` to approve an
allowance up to the release's declared maximum, currently 16,383.
[Hosted Wasm worker profiles](#verify-the-hosted-wasm-worker)

Add `--wasi-result` to place the full four-byte WASI exit status before
stdout in the goal result. This uses the same binary representation as
the native Goal Machine. A completed command can return any unsigned
32-bit status in this mode.

#### Run a packaged AMD64 Goal Machine

Build or obtain a measured AMD64 native bundle and set `amd64_bundle`
and `amd64_pin` to its path and checksum manifest digest. Generate a
profile from the verified Hosted installation. It pins the Python
launcher and imported modules, the native bundle and the portable
classifier.

```sh
machine_run=$(mktemp -d)
python3 -B xtask/hosted_release.py --machine-profile "$prefix/current" \
  --manifest-sha256 "$manifest_digest" --native-bundle "$amd64_bundle" \
  --native-sha256 "$amd64_pin" > "$machine_run/machine.json"
printf 'Runtime directory %s\n' "$machine_run/run"
"$prefix/current/bin/clavenard" inspect-machine "$machine_run/machine.json"
systemd-run --user --wait --pipe --collect -p Delegate=yes -p DelegateSubgroup=manager \
  "$prefix/current/bin/clavenard" serve "$machine_run/run" \
  --state "$machine_run/state" --machine "$machine_run/machine.json"
```

The Hosted user needs access to `/dev/kvm`. From another terminal, use
`clavenard goal DIRECTORY create`, `start` and `result`, with the runtime
directory printed or saved from `machine_run`. The classifier runs in
an offline guest and returns the sample score `09000000`. The daemon
uses a private copy of the measured launcher for the life of the runtime.

For a native bundle built with `--wasi-command`, add
`--packaged-wasi-command` to the `--machine-profile` command. The daemon
runs the packaged command with its sealed stdin or `--wasi-files` archive
when present. With a file archive, the daemon checks the guest input
digest, byte count and format, and retains `input_format: newc` in the
machine receipt. `goal result` returns four little-endian status bytes
followed by captured stdout. The machine receipt records the WASI status,
which can be nonzero on completion. Add `--native-publisher-key PATH` to
pin the native bundle's signer.

Use `--wasi-sample linear_score` to select the measured quantized model
from the native boot archive. For the floating-point model, use
`--wasi-sample float_score --wasi-fuel 2047`. Hosted checks the module and
input digests and verifies the guest booted the bundle's own initrd.

Add `--wasi-stdin` alongside `--packaged-wasi-command` to use a per-goal
input grant of up to the native bundle's declared limit, currently 8,192 bytes.
Use `clavenard goal DIRECTORY grant-input
ID FILE` before starting the goal. The daemon binds the sealed bytes to
that lease and checks their digest and byte count against the guest's receipt.
Use `--wasi-files` on the machine profile to bind the grant as a read-only
`newc` archive. The same `grant-input` operation supplies the archive bytes
for each lease. This also works with a separately approved WASI module.
The profile can also pin `--wasi-arg` values, `--wasi-fuel` and
`--wasi-reply-bytes`. The fuel allowance defaults to 1,024 and follows
the limits declared by the Hosted and native bundles. The reply
allowance includes the four status bytes.
Use `--wasi-result-sha256` to require an exact reply digest before
the daemon accepts the machine's result.
With an import approval and a Native release that advertises the import
digest probe, the daemon checks both the pre-execution inspection and the
command's import audit. The machine receipt includes
`inspected_imports_sha256` for that run.

A stock native bundle with a measured `portable-worker.elf` can use
`--wasi-command FILE --module-sha256 SHA256` on the machine profile
command. The daemon snapshots the approved module for the lifetime of
the service and measures its private boot archive on each lease.

The package can be staged while the selected service is running. A
state-checked selection or rollback requires the Hosted ledger lock.
The installer reports when another process holds that lock. The
release verifier checks the retained input receipt through activation and
reissues the approved bytes after rollback. A schema downgrade can restore
a pinned pre-migration snapshot.

### Back up Hosted state

Ledger schema 17 stores a measured model or MCP result before settling
its charge. After a restart, Hosted can finish settlement from the saved
result without repeating the call. Keep a pre-upgrade backup to return
to a release that supports only schema 16 or earlier.

Stop the daemon before copying its SQLite ledger. For the packaged
systemd service, the default state directory is
`${XDG_STATE_HOME:-$HOME/.local/state}/clavenar-hosted`.
Choose a private location for the backup.

```sh
systemctl --user stop clavenard.service
snapshot_root=$(mktemp -d)
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/clavenar-hosted"
receipt=$("$prefix/current/bin/clavenard" backup "$state_dir" "$snapshot_root/backup")
snapshot_digest=$(printf '%s' "$receipt" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["manifest_sha256"])')
"$prefix/current/bin/clavenard" verify-backup "$snapshot_root/backup" --sha256 "$snapshot_digest"
"$prefix/current/bin/clavenard" restore "$snapshot_root/backup" "$snapshot_root/restored" \
  --sha256 "$snapshot_digest"
systemctl --user start clavenard.service
```

The backup contains goal records, checkpoints, reviewed publication
metadata and provider accounting. Keep the approved manifest digest
with the backup. The restore creates a new state directory. Start a
separate instance with `--state` to inspect it. Publication approvals
keep their original directory identity.

To also preserve the actual published bytes, add `--publish-dir "$exports"`
to the backup command while the service is stopped. Set `exports` to the
service's private publication directory. The backup verifies the original
directory, destination inode, length and reviewed output digest before
copying each published file. Its manifest records every archived goal and
review digest. Restoring it keeps a private copy named
`publication-GOAL_ID.bin` for each entry.

To recover one file at a new path, supply its goal and original review
digest. Set `goal_id` and `review_digest` from the archived entry.

```sh
"$prefix/current/bin/clavenard" extract-publication "$snapshot_root/backup" \
  "$goal_id" "$snapshot_root/recovered.bin" \
  --sha256 "$snapshot_digest" --review-sha256 "$review_digest"
```

Reissuing the same extraction confirms the existing bytes. An occupied
path with a different file causes an error. Hosted native machine
directories are retained through their own lifecycle.

### Feed a reviewed publication to another Hosted goal

Create a ready goal in a Hosted instance with a configured worker. Grant an
already published result from the same ledger by its source goal and exact
review digest. Set `next_goal`, `goal_id` and `review_digest` to those values,
and `runtime` to the daemon's absolute runtime directory.

```sh
"$prefix/current/bin/clavenard" goal "$runtime" grant-publication-input \
  "$next_goal" "$goal_id" --review-sha256 "$review_digest"
```

For a daemon running from a restored backup, append
`--archive-sha256 "$snapshot_digest"`. The daemon verifies the retained
backup manifest and the publication bytes before sealing the input. After
resuming a checkpoint, reissue the grant with the same source goal and
review digest. An archive-based checkpoint requires the same archive pin.
A live-source checkpoint can use a pinned restore of the same publication
if the original directory is unavailable.

Once both goals are closed, save their audits using `clavenard goal DIRECTORY
audit ID`. The two independent audit digests verify the dispatched input
against the source's reviewed output. Use `--backup` to also verify an
archive-based handoff against the original backup directory.

```sh
"$prefix/current/bin/clavenard" verify-audit "$consumer_audit" \
  --sha256 "$consumer_audit_sha256" --source-audit "$source_audit" \
  --source-sha256 "$source_audit_sha256" --backup "$snapshot_root/backup"
```

### Back up a restored Hosted ledger again

Stop the daemon before copying its state. To carry the recovered files and
their original approval manifest into a backup of the updated ledger,
supply the SHA-256 from the first backup.

```sh
"$prefix/current/bin/clavenard" backup "$restored_state" "$next_backup" \
  --preserve-archive "$snapshot_digest"
next_backup_digest=$(sha256sum "$next_backup/backup.json" | cut -d ' ' -f 1)
"$prefix/current/bin/clavenard" verify-backup "$next_backup" --sha256 "$next_backup_digest"
"$prefix/current/bin/clavenard" restore "$next_backup" "$next_state" \
  --sha256 "$next_backup_digest"
```

Continue to use `"$snapshot_digest"` for the recovered input grant. When
checking the two goal audits against `"$next_backup"`, supply both
`--backup "$next_backup"` and `--backup-sha256 "$next_backup_digest"`.
The verifier also checks the inherited manifest against the pin in the
input receipt. To capture new files from a live publication directory,
make a separate backup with `--publish-dir`.

### Read an approved Hosted audit through MCP

Review a closed goal's audit with `clavenard goal DIRECTORY audit ID`.
Copy its `packet.sha256` after reviewing the record. Configure your MCP
client to start the installed daemon executable as a stdio server with
these arguments, using the service's absolute runtime directory and the
approved goal ID and digest.

```sh
"$prefix/current/bin/clavenard" mcp "$runtime" "$goal_id" --audit-sha256 "$audit_digest"
```

The client negotiates MCP `2025-11-25` and can list and read one resource.
Its JSON contains the goal ID, verified audit digest and counts of model
and tool operations. Each read checks the live audit through the Hosted
owner socket. If the owner forgets the goal or the audit digest changes,
the resource becomes unavailable. [MCP resources](https://modelcontextprotocol.io/specification/2025-11-25/server/resources)

### Verify one deployment revision

Build the RV64 and AMD64 native bundles and the Hosted bundle from the
same clean Core revision. Use `--verify-reproducible` in each builder.
Set `rv64_bundle`, `amd64_bundle` and `bundle` to their paths. Set
`rv64_pin`, `amd64_pin` and `manifest_digest` to their approved
checksum manifest SHA-256 values.
The candidate and previous package paths can also point to release
archives. The verifier stages those packages while it checks their
manifests, publisher signatures and deployment evidence.
Each bundle includes the workspace `Cargo.lock` used by the locked Cargo
build. The paired verifier checks that the file is identical across the
three bundles and records its SHA-256 in the deployment report. The official
workflow derives `--cargo-lock-sha256` from the exact selected Git revision.
An offline reviewer can supply the same pin. The native SDK archive carries
its own lockfile for building the SDK examples.

```sh
python3 -B tests/verify_deployment_release.py \
  --rv64-bundle "$rv64_bundle" --rv64-sha256 "$rv64_pin" \
  --amd64-bundle "$amd64_bundle" --amd64-sha256 "$amd64_pin" \
  --hosted-bundle "$bundle" --manifest-sha256 "$manifest_digest" \
  --revision "$(git rev-parse HEAD)" --require-reproducible \
  --bubblewrap "$(command -v bwrap)"
```

For signed packages, add `--native-publisher-key "$native_publisher_key"`
and `--hosted-publisher-key "$hosted_publisher_key"`. The paired verifier
checks the signatures before any workload runs and records the publisher
digests alongside the package measurements. With `--hosted-kvm`, the
native publisher is also checked in the Goal Machine receipt.

Native bundles advertise offline goal support in their measured metadata.
The launcher confirms `egress=offline` for managed local goals before launch
and records the confirmed policy in the machine receipt. The protected local
search confirms `egress=guest-only` at launch and again after resume.

The report binds the shared Core revision and ABI, the exact executable
images, and the portable result from all three packages. It also checks
the recovered Hosted Wasm input and the original publication approval.

Add `--wasi-command FILE --module-sha256 SHA256` to compare your own
command across the two native guests and the Hosted Linux worker. Use
`--wasi-arg` for explicit arguments, and `--wasi-stdin-file FILE
--stdin-sha256 SHA256` for one input shared by all three runs. An optional
`--wasi-result-sha256` pins the expected status and stdout bytes. The
report records the matching reply digest and measured boot inputs.
Use `--wasi-files FILE --stdin-sha256 SHA256` to compare the same command
with an approved read-only `newc` archive. The signed paired report binds
the format, digest and byte count for every run.
With `--hosted-kvm`, the daemon runs the same command in its delegated
AMD64 Goal Machine and the report includes its matching receipt.
Supply `--rv64-qemu-sha256` or `--amd64-qemu-sha256` to pin the emulator
for the corresponding WASI runs. The AMD64 pin also applies to the Hosted
KVM run when enabled. The report records the measured executable in each
pinned WASI receipt.
An RV64 release built with `--uboot-media` can also run the command
from its boot volume. Package the approved WASI module and input in that
release. Add `--rv64-uboot-firmware PATH --rv64-uboot-sha256 SHA256` to the
deployment check. The report adds the matching reply and measurements of
the U-Boot ELF, boot volume and flat kernel Image.
Use `--rv64-opensbi-firmware PATH --rv64-opensbi-sha256 SHA256` to pin the
same OpenSBI binary for the direct and U-Boot WASI checks.
For AMD64, build with `--uefi-media` and include the approved command and
input. Use `--wasi-uefi optical` or `--wasi-uefi usb` and pin the OVMF
code and initial variable files. The extra receipt records the UEFI image,
firmware, EFI loader and the same approved reply.

To bind the native policy suite to this release, record a JSON receipt
for each target from the same clean revision. Pass each receipt as
`--policy-receipt FILE SHA256` and add `--require-policy-kvm` to require
RV64 TCG, AMD64 TCG and AMD64 KVM. The two AMD64 reports must measure
the same base kernel. [Run native policy conformance](docs/native-syscall-abi.md#native-policy-conformance)

Pass `--native-network-receipt FILE SHA256` for each approved fixture
receipt. The verifier compares the receipt's case roster digest with the
digest recorded in the three packages. Add `--require-network-kvm` for all
three QEMU profiles.
[Collect native network receipts](docs/qemu-walkthroughs.md#verify-native-network-fixture-receipts)

Use `--measure-native-devices` with both native package pins to record QEMU's
journal reads, writes and flushes during publication and checkpoint recovery.
With `--kvm`, the report includes AMD64 KVM alongside the TCG runs.
[Measure native journal device work](docs/qemu-walkthroughs.md#measure-native-journal-device-work)

For a host with AMD64 KVM, add `--kvm` for direct native execution.
Add `--native-snapshots` to save and separately restore an offline VM from
each approved native bundle. The report retains the release, boot inputs,
QEMU runtime and compressed snapshot digests. The snapshot includes the
measured QEMU executable. With `--kvm`, the check covers RV64 TCG, AMD64 TCG
and AMD64 KVM. The corresponding QEMU pins also apply to the snapshot save
and restore when supplied. An RV64 OpenSBI pin retains
the measured firmware with that snapshot and uses it for the separate restore.
Supply pinned `--rv64-uboot-firmware` with an RV64 U-Boot bundle to check
snapshot recovery through that boot volume as well.
With pinned OVMF code and variable files, the verifier also saves and
restores AMD64 optical and USB UEFI guests. It compares their firmware
measurements with the separate UEFI boot check before signing the report.
Use `--native-snapshot-archive FILE` to keep all checked snapshots in one
private archive. The report records its digest and byte length. Pass the
same archive with `--verify-qualification` to verify its exact bytes and
each snapshot's signed measurement offline.
[Restore a selected profile](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)
Add `--tree-journal FILE --tree-journal-sha256 SHA256` to the snapshot check
to attach the same committed RamFS journal read-only on each supported profile.
During offline review, `--tree-journal-sha256` checks the saved and
restored journal measurements against that approval.
Add `--qboot-firmware FILE --qboot-sha256 SHA256` to include offline AMD64
microVM snapshots. Each of these profiles retains the ROM and records its
measurement in the paired report. AMD64 bundles with `microvm_virtio_block`
also retain the approved tree journal. Offline review can require the ROM digest
with `--qboot-sha256 SHA256`.
Set `microvm_snapshots=true` when dispatching the Ubuntu paired deployment
workflow to include both microVM accelerators. The workflow publishes a
test tree, saves it with the snapshots and verifies read-only recovery
on fresh microVMs using the signed release. When WASI import inspection is
required, it also restores the qualified KVM microVM and retains its typed reply.
Use `--firecracker-executable FILE --firecracker-sha256 SHA256` for paired
qualification of the packaged WASI workloads on Firecracker. The signed
report binds each Firecracker reply to the AMD64 release and executable.
When the Hosted package supports Firecracker, the verifier runs the same
workloads through the Hosted daemon and binds the results to its launcher.
The report retains the approved journal produced by a reviewed publication and
verifies that fresh Firecracker and QEMU KVM guests recover the same bytes
through read-only disks.
The verifier also hands a paused goal across those runtimes in both
directions. The signed report records read-only inspection, confirmed resume
or cancellation, and refusal to spend the same checkpoint claim again.
Pass `--firecracker-sha256 SHA256` for offline review of that approval.
Set `firecracker=true` in the Ubuntu paired deployment workflow to verify
the pinned Firecracker release and retain the result of a fresh launch
using the signed AMD64 archive and qualification.
The signed snapshot collection includes an `amd64-kvm-firecracker` profile
with the state, memory, and approved executable measurements. Restore it
with `snapshot --snapshot-profile amd64-kvm-firecracker`, the signed
qualification and `--firecracker-executable FILE --firecracker-from-qualification`.
The workflow retains the typed reply recovered by that restore.
To qualify the packaged Hosted KVM path and its restored output, add
`--hosted-kvm` and prefix the verifier command with
`systemd-run --user --wait --pipe --collect --same-dir -p Delegate=yes -p DelegateSubgroup=manager`.
For an AMD64 bundle built with `--uefi-media`, add `--uefi-code FILE`
and `--uefi-vars FILE` with the OVMF firmware files. This adds the ISO's
embedded measurements and read-only recovery from USB. Add
`--managed-uefi` to check the leased goal on both media and have the
paired RV64 guest recover the approved journal after its original producer
is revoked. With file measurement support, the verifier compares the
restored bytes on AMD64, RV64 and Hosted and checks the sealed Hosted
input approval. Optionally pin the two
firmware files with `--uefi-code-sha256` and `--uefi-vars-sha256`.

Add `--file-experiment` to compare word counts from the approved archive.
With the current bundles, `--experiment-resources` uses a version 5 plan
under the systemd wrapper above. It runs two trials per platform with
pinned boot measurements, delegated cgroup limits and signed shard
packages. Install OpenSSH's `ssh-keygen` for this check.
[Transfer measured shards](docs/qemu-walkthroughs.md#transfer-measured-shard-results)

To verify a native upgrade, add one `--previous-native ARCH DIRECTORY SHA256`
for each of `rv64` and `amd64`. The two bundles must come from the same
previous release. With `--bubblewrap`, the verifier exercises all four
upgrade directions. It measures the journals and checkpoints before and
after each handoff and checks read-only rollback inspection, reviewed
publication, protected resume and cancellation, and interrupted claims.
Same-architecture upgrades also run the previous SDK's packaged file-grant
program, including across ABI version changes. The report binds that
executable to the previous SDK and the candidate kernel. It records
the read and reply charges for a completed run or the explicit ABI
refusal from a version-pinned program. The exact ABI probe runs when
both ABI versions match.
For a supported previous ABI, the upgrade also runs the previous SDK's
packaged stager and reviewer. The report binds both executables to the
previous release and checks the candidate's publication and audit behavior.

Supply the previous Hosted package with `--previous-hosted-bundle DIRECTORY` and
`--previous-hosted-sha256 HASH` to exercise a systemd upgrade and rollback.
When you provide both previous native bundles, use the matching Hosted package.
Use `--previous-native-publisher-key` and
`--previous-hosted-publisher-key` to verify their signatures with the
approved keys for the previous release. The report records those
publisher digests alongside the previous manifest measurements. Native
upgrade checks carry both keys through bundle verification. Hosted
activation and rollback verify the publisher key of the selected package.
For a direct native pair check, use `--first-publisher-key` and
`--second-publisher-key` with the corresponding bundle paths.

For the full Phase 15 gate, add `--qualify-standalone` and
`--native-tap "$native_tap"`. Build both native packages with the same
approved TLS profile. Run in the namespace that owns the TAP with the
approved MCP peer returning `Hello from MCP`. The gate checks both
native checkpoint handoffs, the organizer's approved archive and its
two refused publications on each producer. Populate Cargo's dependency
cache before running the gate. Its native recovery fixtures build offline.
[Standalone organizer walkthrough](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

For the combined signed QEMU and Hosted qualification, use
`--qualify-paired` with the standalone gate's inputs and the systemd
wrapper above. Supply both publisher keys, the full policy and network
receipt matrices, the OVMF files and their pins, and the previous
native and Hosted bundles and their pins. The verifier checks the
receipt matrices before booting the guests. The report lists the
standalone organizer, packaged SDK on RV64 TCG, AMD64 TCG and AMD64 KVM,
device measurements, managed UEFI,
signed firmware trials, Hosted KVM and upgrade and rollback checks.
The packaged SDK receipt includes the measured instruction and linear
memory limits on each profile when the probe advertises that capability.

Add `--sign-qualification KEY` to that run to save a signed report using an
Ed25519 qualification key. Redirect stdout to the report file. To verify it
later, pass `--verify-qualification REPORT` and
`--qualification-publisher-key PUBLIC_KEY` with the three bundle paths,
bundle publisher keys and approved revision. The verifier obtains the three
manifest digests from the signed qualification before opening the bundles.
Any supplied manifest digest must also agree with the signed report. The
check binds the saved QEMU and Linux results to the approved bundles
without starting guests.
Offline review prints `qualification_report_sha256`, the digest of the
signed report contents. Supply it with `--qualification-sha256` when
repeating the review, booting a qualified native release, verifying or
selecting a Hosted release, or restoring a qualified snapshot. Use
`--native-qualification-sha256` when preparing a Hosted Goal Machine
profile from the same reviewed report.
Supply the original `--policy-receipt FILE SHA256` and
`--native-network-receipt FILE SHA256` inputs to check the native coverage
against the signed report. Each supplied roster requires RV64 TCG, AMD64
TCG and AMD64 KVM receipts. Use the source revision whose roster the
releases carry when checking archived network receipts.
The paired deployment artifact includes a `native-coverage` directory.
Each new native receipt records the host system, kernel, CPU architecture
and Linux distribution when available. The signed deployment report retains
these measurements alongside its own verification environment.
The paired workflow uses `--require-native-coverage-host` to check that each
native receipt came from the qualification's recorded Linux distribution and
version. Offline reviewers can apply the same check to every supplied report.
Pass it with `--native-coverage-directory DIR` during offline review to
check both rosters using the profiles and receipt digests in the signed report.
Paired qualification of `.tar.gz` inputs also records their compressed
byte counts and SHA-256 digests. Add `--require-archive-digests` during
offline review to require exact downloads for all supplied bundles. The
signed qualification records the operating system, kernel and machine
architecture of the verifier host.
Use `--snapshot-systemd-resources` during paired qualification to run VM
save and restore with the delegated Linux limits. Pass the same option
during offline review to require the limits and resource measurements
in the signed receipts for every snapshot profile.
Use `--pin-snapshot-qemu-cpu` to measure the QEMU CPU model and features on
save and require the same configuration on restore. Offline review checks
the corresponding CPU measurements against the signed snapshots.
For a Native boot or a Hosted verify or install, pass
`--require-archive-digest` with `--qualification` and `--qualification-publisher-key`.
The command measures the compressed download before extracting it and
records the matching digest and byte count.
Provide the previous native and Hosted bundles and their pins to recheck
the recorded upgrade and rollback sources. Offline review checks all four
native handoffs, including the retained SDK, confirmed journal transitions
and rollback policy. It also checks the Hosted package selections and
the backup and preserved ledger required for a schema-changing rollback.
Include the previous publisher keys when the qualification recorded their
signatures.
Add `--require-abi-continuity` with the previous native pair to require
every previously advertised ABI version on the candidate. A release that
reports the same ABI version must carry the same measured ABI sources.
When the previous pair ships a native SDK, this check also verifies
that each published syscall number stays the same. It checks the probe,
console, launch, status, cancellation, bridge, network, file and Wasm
operation selectors and register values listed by the verifier. It also checks
native program selectors and the representation and numeric values of
selected enums used in messages, registers and durable records. These
comparisons use each supplied retained SDK pair as well.
The WASI continuity check also preserves request flags, fixed audit fields
and the import query's inventory count and name width in retained SDKs.
The host bridge check preserves the frame header size and protocol tags
and compares those tags against the packaged Hosted launcher.
The candidate also preserves published goal creation layouts, egress
policies and request capacity from the previous release and retained pairs.
With the previous Hosted bundle, this check preserves the published Wasm
interpreter, module and launch capacity and every published WASI Preview 1
command import. Deployment verification compares the Hosted worker's measured
inventory with the signed build metadata when the package publishes one.
When the Native packages advertise the query, the RV64 and AMD64 SDK probes
measure the same inventory on each native execution profile.
Offline review checks the same inventory and compares it with the approved
previous package when continuity is required.
During a same-ABI upgrade, the previous release's exact SDK probe must
measure the candidate's inventory when that probe supports the query.
Releases that advertise the WASI import digest query also measure the
SHA-256 of a fixed import list on each native profile. Offline review
checks that measurement, including results from retained SDK probes.
ABI continuity requires the candidate to keep this measured capability
on every architecture that published it, including across ABI revisions.
Supply `--previous-qualification REPORT` and
`--previous-qualification-publisher-key PUBLIC_KEY` with the previous three
archives to require the exact downloads from their earlier qualification.
An optional `--previous-qualification-sha256` pins that report. A newly
signed upgrade records the previous approval and requires it during offline
review.
Offline review evaluates the rule against the supplied approved releases.
It also checks that the signed native ABI probe, file-grant and publication
receipts identify the approved kernel and SDK on each execution profile.
Repeat `--require-abi-version VERSION` to require specific versions chosen
for a release. Paired qualification and offline review both check those
versions against the native compatibility evidence.
Repeat `--require-wasi-command-import NAME` to require specific imports in
the measured Native and Hosted WASI command inventories. Paired qualification
and offline review check those names on all three native profiles and Hosted.
When a package advertises command import inspection, qualification validates
each supplied or packaged WASI command in the Hosted sandbox before running
it. The receipt binds the declared import names to the approved module,
worker and inspection policy. Offline review checks the recorded names
against the published inventory and binds each receipt to the exact packaged
worker.
When the worker supports import approval, qualification passes the measured
digest into the execution profile and records it as `runtime_imports_sha256`.
Compatible native releases and Hosted KVM record the same digest from
their guest audits. Offline review checks each reported runtime approval
against the command's measured import list.
When a run records `inspected_imports_sha256`, offline review checks that
the Native package advertises the digest probe and that the inspection
and execution both match the approved import list. Review also checks the
approved kernel, the Hosted KVM bundle and the stock initrd where used.
Use `--require-wasi-import-approval` to require runtime enforcement for
both packaged scores and every supplied or retained command in a paired
qualification. Signed review can require this evidence from the saved runs.
Use `--require-wasi-import-inspection` to also require a matching
pre-execution inspection on each Native and Hosted KVM run. That
requirement is kept in the signed qualification for offline review.
Combine either requirement with `--require-retained-wasi-workers` to
apply the measured digest to the original workers that support approval.
The saved receipts include a separate inspection when both the retained
worker and the candidate guest support it.
If both native releases package the same command with an import approval,
paired qualification runs that workload by default with its packaged
input, default fuel and empty argument list.
Signed review checks the command, input and import pins against both
native archives and verifies the stock boot measurements.
Use `--wasi-imports-sha256` to approve the exact sorted JSON import list of
the supplied command, including the output's trailing newline in the digest.
Qualification checks the pin before executing that command. Offline review
can check the same pin against the saved inspection receipt.
Repeat `--retained-hosted-migration BUNDLE SHA256` to check packages with
earlier ledger schemas alongside the preceding release. The signed report
records each direct migration, the approved backup used for rollback and
the preserved upgraded ledger. Supply the same bundles during offline review.
Use `--retained-native-sdk ABI ARCH BUNDLE SHA256` for both architectures
of each ABI version the candidate advertises as compatible. The verifier
runs the original SDK readers and any packaged publication programs on the
candidate, including AMD64 KVM with `--kvm`. Specify
`--expect-retained-sdk-refusal ABI` for an original reader that requires an
exact ABI version. The report records its early refusal. Supply the same
inputs during offline review to verify the retained SDK release identities
and expected reader outcomes. When a signed qualification includes retained
SDK results, the Native and Hosted release checks also verify those results
against the recorded SDK and candidate measurements.
Add `--require-retained-sdk-coverage` to paired qualification or offline
review to require both retained SDK archives for every compatible ABI
listed in the candidate's manifests.
Add `--require-retained-wasi` to exercise the original measured linear
model and sealed input from each retained SDK pair on RV64 TCG, AMD64 KVM,
Hosted Wasm and Hosted KVM. Paired qualification reuses a run when the
original module and input digests match. Offline review requires the same
SDK archive pairs. Native and Hosted release checks verify the signed WASI
results when the qualification includes them.
Use `--require-retained-wasi-workers` to also boot the original native WASI
worker from each retained pair on all three native profiles. For earlier
workers that require an exact ABI version, repeat
`--expect-retained-wasi-worker-refusal ABI`. The verifier checks the
refusal before any input reads. Supply the same options during offline
review of that worker evidence.
During offline review, repeat `--additional-qualification REPORT PUBLIC_KEY`
to verify further signed reports for the same deployment. Each report must
match the approved release and any supplied emulator, firmware and archive
pins. The verifier checks matching logical journal write and flush counts
across reports. The result includes each verified report digest, signing key
fingerprint and recorded verification environment.
Pair an additional report with `--additional-snapshot-archive REPORT ARCHIVE`
to verify its saved VM states offline. The result lists the snapshot profiles
verified for that report. Use `--native-snapshot-archive` for the primary report.
Supply `--additional-native-coverage-directory REPORT DIR` to check the native
policy and network receipts from each additional report's own job archive.
The result records the number of receipts rechecked for each report.
Use `--additional-boot-pin REPORT INPUT SHA256` to supply a digest for one
additional report. Supported inputs are `rv64-qemu`, `amd64-qemu`,
`rv64-opensbi`, `rv64-uboot`, `uefi-code` and `uefi-vars`. A report-specific
pin takes precedence over the shared pin for that input. The verified
digests appear with that report in the review output.
Repeat `--require-qualification-distribution ID VERSION` to require specific
Linux environments, such as `debian 13` and `ubuntu 26.04`. Offline review
matches every supplied compressed archive against each report and records
the verified distributions as `qualified_distributions`.
During live qualification, pass `--native-journal-work-dir DIR` to put the
temporary journal images on a chosen mounted filesystem. `DIR` must exist
and be writable. The signed journal measurements record the filesystem
type. The verifier uses its normal temporary directory for the remaining
release checks.

Repeat `--require-native-journal-filesystem FILESYSTEM` to approve the
filesystem types used for journal measurements, for example `ext4`.
Live qualification checks each filesystem before boot and includes the
requirement in its signed report. Offline review checks the recorded
filesystem for every native profile in the primary and additional reports.
Each profile needs a measured filesystem to satisfy this requirement.

Pass `--require-native-journal-retirement` with Core 0.10.331 or later
to qualify a checkpoint flush that outlasts the guest storage deadline.
The verifier checks that the live guest keeps the previous checkpoint and
the attempted receipt. It releases the held flush, then checks the exact
receipt on a read-only reboot. Use the same option in offline review to
require these measurements for every native profile in each report.

Pass `--require-native-publication-retirement` with Core 0.10.331 or later
to qualify a reviewed publication whose flush outlasts the guest deadline.
The live guest keeps the last confirmed tree. A read-only reboot verifies the
attempted receipt and its reviewed batch digest. Live qualification and
offline review require matching recovered receipts across the native profiles.

For offline verification against approved firmware, supply the relevant
`--uefi-code-sha256`, `--uefi-vars-sha256`, `--rv64-uboot-sha256` or
`--rv64-opensbi-sha256` digests. The saved report must contain matching
measurements for each supplied pin.
During offline verification, `--rv64-qemu-sha256` and
`--amd64-qemu-sha256` check the saved WASI and snapshot emulator measurements
where recorded. The report must provide a measurement for each requested
architecture.
Use the signed report when booting a native bundle by adding
`--qualification REPORT --qualification-publisher-key PUBLIC_KEY` to
`host_bridge.py --bundle`. Supply a release directory or its `.tar.gz`
archive. The signed report can supply `--bundle-sha256` for the launch.
The launcher verifies the archived files in a private directory and records
the qualification digest in leased machine records.
Native and Hosted release operations verify the signed ABI observations
and match the ABI list to the approved bundle.
The verifier runs the packaged quantized and floating-point models when
present and checks both scores on the native targets and Hosted modes.
It also compares limits measured by the Native ABI probes with the Hosted
worker's reported limits for instructions, memory, module structure,
sealed stdin and fuel.
Paired qualification runs both models from the AMD64 release archive on
optical and USB UEFI media and records the EFI loader for each run.
When a release packages the linear model, the paired snapshot check saves
and restores its suspended WASI worker on each enabled VM profile.
If the native execution recorded an import approval, the snapshot check
uses the same digest and confirms it in the recovered audit.
A release with the import digest probe and an approved import list
inspects the module in a separate offline goal before saving the VM.
During qualified restore, the archive's WASI sample, queued reply handle
and inspection receipt must match the signed report before QEMU starts.
The restored guest confirms the inspection audit before resuming the
command or releasing its queued reply.
Add `--snapshot-wasi-replies` to retain the sample's completed reply in
each snapshot. Use the same option in signed offline review to require
proof of queued reply recovery for every profile.
Use `--snapshot-wasi-sample simd_score` to select the packaged SIMD
classifier and require that sample again during signed offline review.
The paired CI workflow accepts the selection through `snapshot_wasi_sample`.
Set `rv64_vector_bits` to `128` or `256` in the workflow to run the RV64
WASI workloads and Virtual snapshots with the selected vector CPU.
For local qualification and signed offline review, use
`--rv64-vector-bits 128` or `--rv64-vector-bits 256`. The report checks
that the SIMD score runs and the saved and restored RV64 guests used the
same measured CPU for each boot profile.
If both native releases package the same approved command and sealed
input, pass `--snapshot-wasi-command-result-sha256 SHA256` to qualify that
command's VM recovery. Signed offline review checks the command and input
against both native releases and verifies the recovered reply digest.
Add `--snapshot-wasi-imports-sha256 SHA256` to require the same approved
import list in every restored profile. The signed report includes both
the import approval and its confirmation in each recovered reply.
Use `--require-snapshot-wasi-import-approval` to require this confirmation
in every Virtual profile, including snapshots of the packaged model.
Use `--require-snapshot-wasi-import-inspection` to also require the audit
of a separate inspection before each snapshot. Offline review checks
that the saved and restored receipts agree with the approved import list.
With `require_wasi_import_inspection` enabled, the paired CI workflow also
restores the signed AMD64 KVM USB profile through the operator's snapshot
command and verifies the exported reply.
Repeat `--snapshot-wasi-arg VALUE` to approve the arguments in their
launch order. Signed offline review can require the same argument list.
Use `--snapshot-wasi-fuel` and `--snapshot-wasi-reply-bytes` to qualify
specific limits across both native releases.
Add `--pin-snapshot-qemu-libraries` to measure the QEMU shared libraries
for each save and restore. Signed offline review can require matching
library measurements for every snapshot profile.
When given the retained snapshot archive, offline review also checks
each profile's manifest and saved files against the signed receipt.
The report lists the profiles whose archived state was verified.
With an RV64 bundle built with `--uboot-media`, the paired gate also runs
both models from that boot volume when given `--rv64-uboot-firmware`
and `--rv64-uboot-sha256`. Use the OpenSBI pin options to record the same
firmware measurement for direct and U-Boot model runs.

### Keep a Hosted goal offline

Run this from a shell that can access the running daemon's control socket.

```sh
clavenard goal "$runtime" create "Local analysis" --egress offline
```

The daemon returns `egress` as `offline` in the goal record. The policy
rejects model and tool reservations and dispatch before a provider runs.
An admitted sandbox can still process sealed input. The ledger, logical
checkpoint and closed audit preserve the policy. Ledger schema 15 introduced
the offline goal field. Check the selected release's `build.ledger_schema`
when planning an upgrade or rollback.

### Classify a Hosted Wasm goal as Confidential

Start the daemon with a Linux sandbox profile that pins a Wasm module.
Create the goal before issuing its sealed input grant.

```sh
clavenard goal "$runtime" create "Confidential analysis" --classification confidential
```

The returned goal record includes `egress=confidential` and the measured
sandbox digest. After the worker finishes, collect the result through the
owner's control socket with `clavenard goal "$runtime" result "$goal_id"
--show-protected`. The policy denies provider requests and publication.
The goal status, listing and closed audit report the outcome while keeping
the worker's numeric exit code protected. The closed audit records the
output size and digest. Ledger schema 23 preserves the label through
checkpoint recovery and backup restore.
Previously exported audits keep their original verification digest. A new
audit of the same Confidential goal uses the digest of the protected record.

On Hosted 0.11.231 and a Native AMD64 bundle with Confidential boot-file
support, a WASI Goal Machine can use the same classification. Generate
the machine profile with `--wasi-classification confidential`, an approved
WASI import digest, and either `--wasi-stdin` or `--wasi-files`. Run the
daemon with that profile and create the goal with `--classification
confidential` before granting the input. The daemon verifies the protected
result from the VM and applies the same `--show-protected` rule. Ledger
schema 24 retains the machine's classification and input digest.
[Run a Hosted Goal Machine](#verify-the-hosted-kvm-goal-machine)

### Keep a Hosted Secret goal in memory

Start `clavenard serve "$runtime" --sandbox "$profile"` with a pinned Wasm
module and volatile state. Create the goal with `clavenard goal "$runtime"
create "Secret analysis" --classification secret` before granting input.
Checkpoints, provider requests and publication are denied. Collect the
result with `clavenard goal "$runtime" result "$goal_id" --show-protected`.
From Core 0.11.250, `clavenard goal "$runtime" events "$goal_id"` shows
the last 32 monitored denials and cumulative totals. Events record the
operation category and reason. The goal, output and events expire when
the daemon stops.

### Restrict a Hosted goal to approved inference

Start the daemon with `--state` and an `--agents` file that pins a model
provider. Use `clavenard definitions "$runtime"` to get its definition
name and digest, then create the goal with that exact definition.

```sh
clavenard goal "$runtime" create "Internal analysis" --classification internal \
  --definition "$definition" --definition-sha256 "$definition_sha256" \
  --inference-requests 1
```

The Internal profile admits model requests within the pinned definition
and goal budgets. It denies MCP tool requests and publication. Results
use the protected display path. Ledger schema 25 preserves the label
and inference receipts through backup, checkpoint and audit verification.

For an Internal model request, `clavenard model "$runtime" status
"$goal_id" "$request_id" --show-protected` displays the saved decision to
the owner. Standard model receipts display state and token charges.
New Internal closed audit packets keep the operation and checkpoint
accounting. Earlier audit packets still verify with their original digests.

Ledger schema 26 keeps the salt for an Internal checkpoint's inference
commitment in the private SQLite ledger. New checkpoint manifests
display token accounting and the commitment. Recovery verifies it
against the exact saved model receipts before consuming the claim.

For an Internal checkpoint created with the earlier format,
`clavenard goal "$runtime" checkpoint "$goal_id" --show-protected`
displays the original manifest and digest. Standard inspection and
claim replies show the generation and claim state.

On Hosted 0.11.247 or later, generate a WASI Goal Machine profile
with `--wasi-classification internal`, an approved import digest and
either `--wasi-stdin` or `--wasi-files`. Use a Native AMD64 bundle that
supports Internal boot inputs. Serve the profile with `--machine`,
`--state` and `--agents`. Supply `--broker` for an Ollama definition.
Create the Internal goal with its pinned inference definition before
granting input. The daemon checks the machine's classification and input
digest and serves the result through the owner's protected display.
Ledger schema 27 retains this receipt.

### Run a supervised Hosted goal

On AMD64 Debian 13, install `bubblewrap`, `gcc`, `libc6-dev` and `python3`.
Use an ordinary Linux user with a running systemd user manager. The example
uses an operator-approved static worker, syscall filtering and a delegated
cgroup v2 service. Run the block from the Core root.

```sh
cargo build --locked -p clavenard
daemon_bin="$PWD/target/debug/clavenard"
runtime=$(mktemp -d)
unit="clavenar-example-$$"
rustc --edition=2024 -C target-feature=+crt-static -C strip=symbols -O \
  tests/fixtures/hosted_worker.rs -o "$runtime/worker"
python3 - "$runtime" "$(command -v bwrap)" <<'PY'
import hashlib
import json
import pathlib
import sys

runtime = pathlib.Path(sys.argv[1])
worker = runtime / "worker"
profile = {
    "version": 1,
    "launcher": sys.argv[2],
    "worker": {"file": str(worker), "sha256": hashlib.sha256(worker.read_bytes()).hexdigest()},
    "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 50, "cpu_ms": 150},
}
(runtime / "profile.json").write_text(json.dumps(profile))
PY
systemd-run --user --unit="$unit" --collect \
  -p Type=notify -p Delegate=yes -p DelegateSubgroup=manager \
  "$daemon_bin" serve "$runtime" --sandbox "$runtime/profile.json"

goal=$("$daemon_bin" goal "$runtime" create "Static worker" --timeout-ms 1000 |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["goal"]["id"])')
"$daemon_bin" goal "$runtime" start "$goal"
for attempt in $(seq 1 20); do
  state=$("$daemon_bin" goal "$runtime" status "$goal" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["goal"]["state"])')
  [ "$state" = running ] || break
  sleep 0.1
done
"$daemon_bin" goal "$runtime" result "$goal" |
  python3 -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(sys.stdin)["result"]["stdout_hex"]))'
"$daemon_bin" goal "$runtime" usage "$goal"
"$daemon_bin" goal "$runtime" close "$goal"
"$daemon_bin" goal "$runtime" forget "$goal"
systemctl --user stop "$unit"
rm -r -- "$runtime"
```

Expect `Hosted worker ready`, followed by the final cgroup usage in JSON.
The profile sets the upper limit on CPU time. A goal can narrow it with
`--cpu-ms`. The process can run for up to three seconds by default, and
`--timeout-ms` can set a shorter deadline.

The version 1 service configuration defaults to one active worker.
Set `"worker_slots": 2` alongside the approved sandbox profile to run
two workers concurrently. The daemon accepts up to four slots with
delegated resource limits. Each slot runs in its goal's cgroup.
`clavenard features RUNTIME` reports configured and active slots.

#### Limit the Hosted workspace

Use `goal create --workspace-bytes 4096` to give a Hosted Linux worker
one page of writable `/work` storage. The quota uses 4 KiB increments up to
the default 64 KiB. Linux returns `ENOSPC` when `/work` runs out of space.
The daemon pins the Linux sandbox at creation. Ledger schema 38 retains
the quota in status and audit records through backup and restore, and each
launch starts with a fresh workspace.

#### Set Hosted provider budgets

For a goal with a pinned model definition, `goal create --model-tokens N`
sets an owner token ceiling. `--tool-calls N` sets an independent ceiling
for MCP calls. Each reservation uses the lower of the owner ceiling and
the corresponding definition allowance. A ceiling of zero denies that
kind of reservation. `--inference-requests N` limits the number of model
requests independently of their token usage. A reservation holds one
request through dispatch and through an unknown result. Confirmed outcomes
charge one request, and cancellation before dispatch releases it. The
ledger can retain up to eight model operations per goal.

An approved mock provider can declare `"request_cost_usd_micros": 7` in
its definition. Create a durable goal with that definition pin and
`--model-cost-usd-micros 13` to cap its simulated charges at 13 millionths
of a US dollar. The model reservation holds 7 before dispatch. A confirmed
completion or failure charges 7, an unknown outcome keeps 7 held, and
cancellation before dispatch releases the hold. The cost ceiling applies
alongside the token and request ceilings.

Inspect charged, held and available units with `clavenard model RUNTIME
budget GOAL` or `clavenard tool RUNTIME budget GOAL`. Hosted keeps the
owner ceilings in goal status, checkpoint and audit records through
restart and backup restore. Schema 37 adds the pinned mock request cost
and owner cost ceiling.

#### Reserve CPU for Hosted child goals

Start the delegated Linux service above with `--state "$runtime/state"`
and leave it running for this example. The profile's 150 ms ceiling can
cover two offline children. Run these commands in the same shell.

```sh
supervisor=$("$daemon_bin" goal "$runtime" create "Supervisor" --egress offline --child-cpu-ms 150 |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["goal"]["id"])')
child=$("$daemon_bin" goal "$runtime" create "Static child" --egress offline --parent "$supervisor" --cpu-ms 50 |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["goal"]["id"])')
"$daemon_bin" goal "$runtime" status "$supervisor"
"$daemon_bin" goal "$runtime" start "$child"
"$daemon_bin" goal "$runtime" cancel "$supervisor"
```

The supervisor reports `cpu_ms` of 150 and `hierarchy.reserved_cpu_ms` of
50. The reserved total includes current allowances and settled charges.
Child admission and its reservation commit together. When the child stops,
the ledger charges its measured cgroup CPU time, rounded up to milliseconds
and capped at its allowance. The same transaction releases the unused
portion for another child. Cancelling a queued child returns its full
allowance. A worker outcome with missing usage retains the full charge.

Set `--child-memory-mib 128` on the supervisor command to cap the total
memory reserved by its children. With a Linux profile whose `memory_mib`
is 64, two ready or running children fill that ceiling. The daemon checks
both budgets before admitting a child. The supervisor reports the ceiling
and reserved MiB in `hierarchy.memory`. Schema 34 retains those balances
through restart and backup. A terminal outcome returns the full memory
reservation in the same commit that settles CPU.

Paired release qualification verifies a full memory reservation before
backup, its restoration with the original sealed archive grant, and its
release after the child result commits. It also checks that a second child
is refused when CPU remains available and the memory ceiling is full.
[Hosted paired recovery](tests/verify_hosted_service.py)

Add `--child-deadline-ms 2000` to give the supervisor and its children two
seconds from creation. The daemon wakes at the deadline, stops running
workers and settles queued children as `timed-out`. A child still has its
own worker timeout. Schema 35 retains the original supervisor deadline
across restart and backup. A deadline from another boot expires during
recovery.

The signed Hosted recovery check restores the same archive backup before
and after its supervisor deadline. The unexpired copy can reissue its
original grant and finish. The expired copy settles the queued child,
returns its memory reservation and refuses grant reissue and launch.

Set `--child-limit 1` to allow one queued or running child at a time.
A zero limit allows the supervisor to admit no children. The slot stays
reserved until the child outcome commits, then becomes available even
when the child spent its full CPU allowance. Schema 36 retains the
ceiling and verifies it against the live child records during recovery.

Each child inherits the pinned Linux sandbox and can request up to the
supervisor's wall-time limit for its worker. It can narrow its own `/work`
quota. Offline authority covers pinned execution, private result collection,
status and explicit delegation of a sealed input. Cancelling the supervisor
drains active children before committing its cancellation. Close and forget
retained children before forgetting the supervisor. [Workspace quota](#limit-the-hosted-workspace)

For a worker profile that reads `/input`, use a ready supervisor and
select its current grant by ID when creating the child.

```sh
grant=$("$daemon_bin" goal "$runtime" grant-input "$supervisor" ./input.txt |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["input"]["grant_id"])')
child=$("$daemon_bin" goal "$runtime" create "Read sealed input" --egress offline \
  --parent "$supervisor" --cpu-ms 50 --parent-input "$grant" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["goal"]["id"])')
"$daemon_bin" goal "$runtime" start "$child"
"$daemon_bin" goal "$runtime" revoke-input "$supervisor" --grant-id "$grant"
```

The child receives a distinct read-only grant for the same bytes. Schema
33 records its source grant alongside the CPU allocation in the ledger
and closed-goal audit. Revoking the supervisor's grant cancels ready
and running children that selected it. Revocation for hierarchical goals
uses the explicit command and their reflex watches can observe outcomes.
After restart, the ledger retains the receipts and marks unstarted sealed
input discarded. Reissue the exact original file to restore the source and
the queued children that selected it. The original grant IDs and resource
reservations are retained.

```sh
"$daemon_bin" goal "$runtime" grant-input "$supervisor" ./input.txt --reissue-grant "$grant"
```

To issue different bytes, revoke the earlier source grant and create new
children with the replacement grant.

A delegated Linux profile can mount a sealed `newc` archive read-only
under `/input`. Give the supervisor the archive file and supply its grant
ID with `--parent-input` when creating a child for that profile. The
daemon validates the archive and applies the profile's size limit when
issuing the grant. Recovery uses the same archive and grant IDs.
[Set up an archive profile](#mount-a-sealed-input-archive-in-a-hosted-worker)

#### Recover a Hosted worker outcome

With a durable ledger, the daemon exposes a captured worker result after
the terminal outcome commits. It retries a failed completion write.
Model and MCP receipt settlement also retries a failed ledger write
against the original request, without dispatching the provider again.
Paired qualification checks the owner token, inference request and MCP call
ceilings on the packaged daemon while the provider results recover.
[Hosted recovery qualification](ROADMAP.md#hosted)

Run the local control tests with the built-in Python unittest runner. On
the same AMD64 Linux host, the second command also starts real sandboxes.

```sh
python3 -B tests/test_clavenard.py
CLV_HOSTED_BWRAP="$(command -v bwrap)" python3 -B tests/test_clavenard.py
```

Run the suite in a delegated user service to include cgroup admission,
usage accounting and worker recovery checks.

```sh
systemd-run --user --wait --pipe --collect \
  -p Delegate=yes -p DelegateSubgroup=manager \
  --setenv=CLV_HOSTED_DELEGATED=1 --setenv=CLV_HOSTED_BWRAP="$(command -v bwrap)" \
  /usr/bin/python3 -B "$PWD/tests/test_clavenard.py"
```

### Run a glibc-linked Hosted worker

The AMD64 Linux sandbox accepts a worker linked against the glibc loader
at `/lib64/ld-linux-x86-64.so.2`. The operator supplies the SHA-256 of
the worker, loader and up to eight named shared libraries. Their runtime
files total at most 8 MiB. The daemon verifies them at startup and mounts
sealed copies read-only. The worker keeps the same syscall filter and
private workspace used by the static profile.

For `wc` from GNU Coreutils on AMD64 Debian, use the same `daemon_bin`,
`runtime` and systemd service setup as above. Generate the profile below
in place of the static worker build and profile. Use the reviewed paths
for the executable and shared objects.

```sh
python3 - "$runtime" "$(command -v bwrap)" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys

def image(path):
    path = Path(path).resolve(strict=True)
    return {"file": str(path), "sha256": sha256(path.read_bytes()).hexdigest()}

profile = {
    "version": 1,
    "launcher": sys.argv[2],
    "worker": image("/usr/bin/wc"),
    "arguments": ["-c", "/input"],
    "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 50, "cpu_ms": 150},
    "glibc_runtime": {
        "loader": image("/lib64/ld-linux-x86-64.so.2"),
        "libraries": [{"name": "libc.so.6", "image": image("/usr/lib/x86_64-linux-gnu/libc.so.6")}],
    },
}
(Path(sys.argv[1]) / "profile.json").write_text(json.dumps(profile))
PY
```

After the service starts and the goal is created, grant its input before
`goal start`. The captured output for this sample is `14 /input`.

```sh
printf 'sealed sample\n' > "$runtime/input.txt"
"$daemon_bin" goal "$runtime" grant-input "$goal" "$runtime/input.txt"
```

### Mount a sealed input archive in a Hosted worker

In a static or glibc Linux worker profile, set `"input_format": "newc"`.
Grant an uncompressed `newc` archive to the ready goal before starting
it. The archive can contain up to four regular files with relative
paths, including subdirectories. The 8 KiB input allowance includes
the archive headers. The daemon checks the archive before recording the
grant and mounts its files read-only under `/input`.

```sh
"$daemon_bin" goal "$runtime" grant-input "$goal" "$approved_archive"
"$daemon_bin" goal "$runtime" start "$goal"
```

Set `approved_archive` to the approved archive's path. Use the existing
`arguments` field to pass the mounted paths to the worker. `/work` stays
available for private writes, and the goal audit records the archive's
digest.

### Select an approved Hosted sandbox profile

One daemon can load up to four approved Linux sandbox profiles. In the
version 1 service configuration, set `sandbox` to the default profile and
`additional_sandboxes` to the absolute paths of the other profiles. For
example, a daemon can offer a static worker and a glibc worker that reads
an input archive.

```json
{
  "version": 1,
  "sandbox": "/srv/clavenar/profiles/static.json",
  "additional_sandboxes": ["/srv/clavenar/profiles/wc-archive.json"],
  "worker_slots": 2
}
```

Start the daemon with `--config` pointing to the service configuration.
All profiles need delegated limits when `worker_slots` is greater than
one. The slots apply across the service. `features` reports the default
profile under `sandbox` and any other profiles under `additional_sandboxes`.
Use the reviewed `policy_sha256` value when creating a goal.

```sh
"$daemon_bin" features "$runtime"
"$daemon_bin" goal "$runtime" create "Count approved files" --egress offline \
  --sandbox-sha256 "$approved_policy_sha256"
```

The goal record retains that digest. In a multiple-profile service a goal
created without a digest also binds to the current default. Start, input
grants, and checkpoint resume require the recorded profile after restart.
The offline KVM Goal Machine uses its own service configuration.

### Review the changes in a Hosted file archive

An approved Linux worker can read an input snapshot and write a revised
`newc` archive to captured stdout. After the goal succeeds, stage that
output and supply the original snapshot to `publication diff`. Both
archives use the input snapshot path rules, and the proposed archive
must fit in the 4 KiB capture allowance.

```sh
"$daemon_bin" publication "$runtime" stage "$goal" reviewed.cpio
"$daemon_bin" publication "$runtime" diff "$goal" --base-archive "$approved_archive"
```

The service checks both archives against the review's input and output
digests. The `archive_diff` entries list created, replaced and deleted
files in path order, with byte counts and SHA-256 digests for each
applicable version. `path` shows UTF-8 filenames and `path_hex` preserves
the exact path bytes. Use the `review_sha256` from the receipt to approve
and commit the reviewed archive as one file.

From Core 0.11.249, a Hosted publication approval is valid for five
minutes on the same host boot, including across a daemon restart. If
the approval expires, approve the same `review_sha256` again before
committing. An uncommitted approval from an older ledger also needs a
fresh approval. The service reconciles a recorded publication intent
against the reviewed file after a restart.

### Verify the Hosted organizer

Use the same AMD64 Linux prerequisites. Run Ollama on loopback with cloud
disabled and `qwen2.5:0.5b` available. The approved MCP fixture on port 8765
must expose stateless Streamable HTTP and return `Hello from MCP` for the
literal `Hello`. The test uses an independent review request before it
publishes the worker's file, then verifies the file and receipts after restart.
[Ollama and MCP setup](docs/qemu-walkthroughs.md#verify-brokered-publication-from-a-release-bundle)

```sh
systemd-run --user --wait --pipe --collect \
  -p Delegate=yes -p DelegateSubgroup=manager \
  /usr/bin/python3 -B "$PWD/tests/verify_hosted_organizer.py" \
  --bubblewrap "$(command -v bwrap)" --resources \
  --ollama-model qwen2.5:0.5b --ollama-port 11435 --mcp-port 8765 \
  --checkpoint --audit
```

The receipt reports measured model tokens, one confirmed tool call, and
the worker, review, output, checkpoint and audit digests. The verifier
claims the checkpoint before restarting the daemon. It then resumes and
reissues the sealed input from the settled tool receipt. The final audit
is verified after the daemon stops. The verifier uses a private
temporary state and publication directory. The daemon accepts `--state`
to keep goal records and `--publish-dir` to configure the approved export
directory for another run.

### Verify a Hosted denial reflex

The Hosted state database can retain a one-shot denial watch for an
owned goal. A watch counts new matching denials and records one
snapshot at its threshold. An explicit revocation mode binds the
current grant ID and drains the worker holding it. Preview shows
the predicted action while the worker keeps its grant.

```sh
CLV_HOSTED_BWRAP="$(command -v bwrap)" python3 -B tests/test_clavenard.py \
  SandboxTest.test_denial_threshold_previews_then_drains_a_running_worker
```

The test drives 32 matching denials at threshold 16 in both modes.
Each run records one snapshot and 31 coalesced denials. The owner can
read the counters with `clavenard reflex RUNTIME metrics GOAL` and
collect the snapshot once using the watch generation.

Set `--timeout-ms` when arming a watch to limit its authority to an
elapsed time on the current Linux boot. An identical arm request for
the active generation keeps its original deadline. The daemon freezes
the watch counters at expiry and reports `expired` if it was still
armed. You can collect an alert that fired before the deadline.

Worker stops caused by a limit record one `limit` event when the terminal
outcome commits. The categories are `worker-deadline`, `worker-cpu-limit`,
`worker-memory-limit` and `worker-output-limit`. A watch can subscribe to
one of those categories. The owner sees the same event and watch state
after a daemon restart or backup restore.

```sh
clavenard reflex "$runtime" arm "$goal" input-grant invalid-request 2 --timeout-ms 30000
clavenard reflex "$runtime" status "$goal"
```

### Verify the Hosted Wasm worker

On the same AMD64 Linux host, run the shared bounded Wasm interpreter in
the Bubblewrap sandbox. The verifier builds the same small classifier
that ships in the native release, checks the four-byte score, exercises
WASI arguments and sealed stdin, and verifies a reviewed publication.
The pinned `run-stdio` worker profile uses its admitted module as `/module`
and the read-only goal input as descriptor 0. It requires the `--module` worker
argument and a separate sealed goal input. Its result starts with the
four-byte little-endian function value, followed by up to 60 captured
stdout bytes. The paired deployment check runs the same package fixture
under offline goals on Hosted, RV64 and AMD64 and compares result digests.

```sh
python3 -B tests/verify_hosted_wasm.py --bubblewrap "$(command -v bwrap)"
```

With two extracted native bundles, add `--rv64-bundle "$rv64_bundle"`
and `--amd64-bundle "$amd64_bundle"`. Use `--kvm` when `/dev/kvm` is
available on AMD64. The verifier runs both guests without a NIC or host
service device and compares the module and result digests. Hosted Linux
uses the shared-kernel sandbox. Each native guest runs its own kernel.

In an extracted Hosted release, `bin/clavenar-wasm-worker --wasi-command-imports`
prints the Preview 1 import names recognized by its command parser. The
WASI profile defines each operation's rights and resource requirements.
For a pinned command mounted at `/module`, the worker arguments
`--module command-imports` validate the command and return its declared
WASI imports as a sorted JSON array that preserves repeated declarations.
Generate that profile with `--wasm-profile`, `--wasi-command`,
`--module-sha256` and `--wasi-inspect-imports`. The offline goal returns
the array in `goal-result` as `stdout_hex`. Decode those bytes before
calculating the approval digest.
Pass the SHA-256 of that JSON output to `--wasi-imports-sha256` when
generating its `--wasm-profile`. The Hosted worker checks that approval
before it executes the command.
[WASI command profile](docs/qemu-walkthroughs.md#evaluate-a-webassembly-function-in-an-external-elf)

For a command that opens named files, generate its Hosted profile with
`--wasi-files`. Grant an uncompressed `newc` archive with up to four
regular files with relative paths. The archive, including its headers,
fits in the 8 KiB input grant. The worker exposes those files through a
read-only WASI directory. Use `--wasi-result` to capture the command's status
with its stdout.

### Verify the Hosted KVM Goal Machine

Use an AMD64 Linux host with `/dev/kvm`, QEMU, Python and a systemd user
manager with delegated cgroup v2 controllers. Set `amd64_bundle` to an
extracted AMD64 native release. This profile starts the standalone
classifier with no network or host service device. It records guest CPU
time separately from Linux cgroup usage.

```sh
systemd-run --user --wait --pipe --collect \
  -p Delegate=yes -p DelegateSubgroup=manager \
  /usr/bin/python3 -B "$PWD/tests/verify_hosted_machine.py" --bundle "$amd64_bundle"
```

The check accepts a four-byte rank result only after the native machine
receipt confirms it. It also checks the CPU limit, owner cancellation,
the execution policy after restart and the offline audit. The active
daemon uses `clavenard serve RUNTIME --state STATE --machine PROFILE`.
Run `clavenard inspect-machine PROFILE` to inspect the approved release
and worker before serving. Machine records live in `STATE/machines`.
When generating a Hosted machine profile from a signed native release,
pass `--native-publisher-key "$publisher_public_key"`. This produces a
version 3 profile that includes the publisher in its execution policy.
The launcher verifies the signature before boot and the daemon checks
the publisher recorded by the machine before accepting its output.
For a WASI machine profile, use `--wasi-imports-sha256` to approve the
same import list digest used by the Hosted sandbox. The daemon checks
the native audit against that approval before accepting the reply.
Use `--qemu-sha256` when generating a profile that requires an approved
QEMU executable. The launcher checks the digest and executes a private
copy. The daemon includes the pin in its policy digest and checks the
measured executable before accepting the result.
For Firecracker, generate the profile with
`--firecracker-executable FILE --firecracker-sha256 SHA256`.
Hosted measures the binary before admission and records its digest with
the guest's result.
Add `--native-qualification REPORT --native-qualification-publisher-key PUBLIC_KEY`
when generating a profile for an approved native release. The daemon pins a
private copy of the report and checks the qualification digest in the
native machine record before accepting its output.
Add `--qemu-from-qualification` to use the signed Hosted KVM executable
digest from the same report. It follows the existing QEMU pin checks.
Use `--qemu-cpu-from-qualification` to also pin the approved AMD64 KVM
CPU fingerprint. The daemon binds it to the execution policy and checks
the measured CPU in the native machine record before accepting the result.
With a signed report that measured Firecracker, use
`--firecracker-executable FILE --firecracker-from-qualification` to select
its executable digest.

For a compressed AMD64 guest release, point `--native-bundle` at the
`.tar.gz` and give `--native-store` a directory for the verified guest files.
The generated profile refers to the copy stored under its approved manifest
digest. With `--native-qualification`, add `--require-archive-digest` to
check the signed compressed download before retaining the guest files.

## Build and run the RV64 kernel

Install `rustup` to build Core. The repository selects Rust 1.100.1,
`rustfmt` and the native `riscv64gc-unknown-none-elf` and
`x86_64-unknown-none` targets. The `wasm32-unknown-unknown` target builds
the portable workloads. On Debian 13, `qemu-system-riscv` provides the
RV64 emulator and OpenSBI.
[Toolchain configuration](rust-toolchain.toml)

```sh
sudo apt-get install --no-install-recommends qemu-system-riscv
```

Run these commands from the `core` repository root.

```sh
cargo rustc --locked --manifest-path native/kernel/Cargo.toml \
  --target riscv64gc-unknown-none-elf --target-dir target --release \
  -- -C "link-arg=-T${PWD}/native/linker/riscv64.ld" -C link-arg=--no-relax

qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel
```

After OpenSBI, look for `Clavenar kernel booted` with the package version,
the timer frequency in hexadecimal, ELF entry addresses for `hello`,
`shell`, `echo`, `grep` and `netd`, then
`Sv39 paging enabled` and the green `clsh>` prompt. Type `help` for the
command reference. Press `Ctrl+a`, then `x`, to quit QEMU.

The timer uses `/cpus/timebase-frequency` from the device tree passed by
OpenSBI when the structure is complete and the property is unique.
If the value is missing, invalid or ambiguous, the kernel uses 10 MHz
on firmware identifying itself as QEMU `virt` and stops on other
platforms.
[RISC-V CPU binding](https://raw.githubusercontent.com/torvalds/linux/master/Documentation/devicetree/bindings/riscv/cpus.yaml)

The kernel checks the chosen initramfs against the device tree's RAM
banks, reservation map and static `/reserved-memory` regions. It requires
the entire payload inside one enabled RAM bank, above the kernel and
clear of the device tree's full extent. U-Boot can reserve the exact
chosen archive in the reservation map. Other overlapping reservations
block the mount.
[Devicetree memory description](https://devicetree-specification.readthedocs.io/en/stable/devicenodes.html#memory-node) · [Reservation map](https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html#memory-reservation-block)

The boot hart also checks the supervisor frame pool against those ranges.
It prints `Boot frame pool is outside usable firmware RAM` and stops
before it initializes devices or the allocator if the check fails.

The RV64 console follows `/chosen/stdout-path` to a byte-wide 16550 or
SiFive UART, including a path given through `/aliases`. The selected port
needs a mapped register range and an interrupt routed to the platform's
PLIC. The kernel accepts physical registers at the root and translates
register spans through the `ranges` of each parent bus. Each span must
fit in one unambiguous mapping per bus. QEMU `virt` also boots with its
default port when the firmware console description is unavailable.
[Chosen console path](https://devicetree-specification.readthedocs.io/en/stable/devicenodes.html#chosen-node) · [Devicetree ranges](https://devicetree-specification.readthedocs.io/en/stable/devicetree-basics.html#ranges) · [16550 binding](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/serial/8250.yaml)

On other platforms, boot requires both a supported console and the
supervisor PLIC context before touching their MMIO. The kernel reports
the missing device through the SBI console when firmware provides it.
[SBI Debug Console](https://docs.riscv.org/reference/sbi/_attachments/riscv-sbi.pdf#page=51)

RV64 probes enabled `virtio,mmio` windows routed to the platform's PLIC.
It can discover devices behind up to four levels of firmware buses
and skips subtrees with disabled parents.
The kernel checks the interrupt controller's firmware identity and uses
the selected devices' advertised register spans and interrupt numbers.
The boot hart uses its supervisor context from `interrupts-extended` and
the PLIC register range from firmware. The PLIC enables each interrupt
in its 32-bit bank using the firmware's source count.
[VirtIO MMIO binding](https://raw.githubusercontent.com/torvalds/linux/master/Documentation/devicetree/bindings/virtio/mmio.yaml) · [PLIC enable registers](https://docs.riscv.org/reference/plic/v1.0.0/plic-enables.html)

RV64 enables single- and double-precision floating point in user programs
when firmware advertises a compatible boot hart. The kernel saves a
private register context per task. [RV64 floating-point state](docs/native-syscall-abi.md#rv64-floating-point-state)

For an unoptimized build with debug symbols, replace `--release` in
the Cargo command with `--profile dev`. Pass
`target/riscv64gc-unknown-none-elf/debug/clavenar-kernel` to QEMU's
`-kernel` option.

[Boot with a read-only VirtIO block image](docs/qemu-walkthroughs.md#probe-a-virtio-block-device) · [Recover a marker after reboot](docs/qemu-walkthroughs.md#recover-a-virtio-block-marker-after-reboot) · [Recover a previous journal record](docs/qemu-walkthroughs.md#recover-a-previous-journal-record)

### Boot the RV64 Image through U-Boot

The RV64 release includes a flat `.Image` file covered by `SHA256SUMS`.
Set `image` to that file, `archive` to the bundle's `portable.cpio`,
and `uboot` to a U-Boot ELF built for `qemu-riscv64_smode`. Stage the
image, archive and device tree in QEMU RAM.

```sh
work=$(mktemp -d)
qemu-system-riscv64 -machine virt,dumpdtb="$work/virt.dtb" -m 128M -smp 1 -display none
printf 'booti 82200000 84000000:%x 86000000\n' "$(wc -c < "$archive")"
qemu-system-riscv64 -machine virt -m 128M -smp 1 -bios default -kernel "$uboot" \
  -nographic -nic none \
  -device "loader,file=$image,addr=0x82200000,force-raw=on" \
  -device "loader,file=$archive,addr=0x84000000,force-raw=on" \
  -device "loader,file=$work/virt.dtb,addr=0x86000000,force-raw=on"
```

Interrupt autoboot at the U-Boot console and paste the `booti` command
printed by the host.

U-Boot relocates the image to the supervisor load address. At `clsh>`,
run `ls /initrd` to see the loaded portable modules.
[RISC-V Image header](https://docs.kernel.org/arch/riscv/boot-image-header.html) · [U-Boot booti](https://docs.u-boot.org/en/stable/usage/cmd/booti.html)

### Boot the RV64 U-Boot volume

With Mtools available, build a FAT volume containing the flat image,
the portable archive and an Extlinux entry.

```sh
out=$(mktemp -d)
bundle=$(python3 -B xtask/native_release.py --arch rv64 --bundle-dir "$out" --uboot-media)
volume="$bundle/clavenar-riscv64-uboot.img"
qemu-system-riscv64 -machine virt -m 256M -smp 1 -bios default -kernel "$uboot" \
  -nographic -nic none \
  -drive "if=none,file=$volume,format=raw,id=bootdisk,readonly=on" \
  -device virtio-blk-device,drive=bootdisk
```

Interrupt autoboot and enter these commands at the U-Boot console.

```text
virtio scan
sysboot virtio 0:0 fat ${scriptaddr} /extlinux/extlinux.conf
```

The entry uses the firmware's device tree. At `clsh>`, run
`ls /initrd` to verify the portable modules.
[U-Boot Extlinux entry](https://docs.u-boot.org/en/stable/develop/bootstd/extlinux.html)

To run the offline classifier as a leased Goal Machine, set
`bundle_pin` and `firmware_pin` to the approved SHA-256 digests of
`SHA256SUMS` and the U-Boot ELF. The launcher uses Mtools to check the
volume's Extlinux entry, kernel and archive before starting the VM.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --bundle "$bundle" --bundle-sha256 "$bundle_pin" \
  --uboot-firmware "$uboot" --uboot-firmware-sha256 "$firmware_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/uboot-rank" --run-goal local-rank
python3 -B platforms/qemu-riscv64-virt/host_bridge.py --machine-status "$out/uboot-rank"
```

The receipt records the U-Boot, volume and flat image digests alongside
the classifier result. Use `--bundle-publisher-key PATH` on the launch
when verifying an approved publisher's signature.

For a reproducible emulator selection, pass `--qemu-sha256` with the
approved digest of the installed QEMU executable for the selected
architecture. The launcher executes a private copy and records its
digest as `qemu_sha256` before the goal starts.
When booting with `--qualification` and `--qualification-publisher-key`,
use `--qemu-from-qualification` to take the digest from the signed snapshot
for the selected architecture, accelerator and boot medium.
For standalone boot, `--qemu-cpu-from-qualification` also checks the
snapshot's CPU fingerprint while the VM is paused. The machine receipt
records the measured CPU before the goal starts. Supply `--qemu-cpu-sha256`
with `--qemu-sha256` to specify both approved digests directly.
On RV64 `virt`, add `--rv64-vector-bits 128` or `--rv64-vector-bits 256`
to a standalone QEMU launch. The launcher checks the active V extension
and register width before starting the guest and records the CPU
fingerprint in the machine receipt.
Use `--qemu-executable PATH` with an approved `--qemu-sha256` to launch a
specific QEMU binary through the managed worker.
When the signed snapshot specifies an RV64 vector width,
`--qemu-cpu-from-qualification` also applies that width to the new guest.
For a firmware boot, `--firmware-from-qualification` takes the supplied
OpenSBI, U-Boot, OVMF or qboot files' digests from the same signed boot profile.
Supply the firmware paths as usual. For UEFI, give `--uefi-vars` the
original OVMF variables template used to boot the qualified VM.
For AMD64 microVM, add `--board microvm --qboot-firmware FILE` and select
the qualified TCG or KVM accelerator.

For an explicit RV64 supervisor firmware, pass `--opensbi-firmware PATH`
and its approved digest with `--opensbi-sha256`. The receipt records the
confirmed `opensbi_sha256` alongside the other boot measurements.

### Boot the emulated SiFive HiFive Unleashed

The same RV64 ELF boots on QEMU's `sifive_u` board with the default
OpenSBI firmware. Use two harts for the firmware core and the application
core. The kernel enters on supervisor hart 1 and uses the firmware's
SiFive serial port and supervisor PLIC context.
[QEMU HiFive Unleashed board](https://www.qemu.org/docs/master/system/riscv/sifive_u.html)

```sh
qemu-system-riscv64 -machine sifive_u -smp 2 -m 128M -bios default \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -nographic -nic none
```

Once `clsh>` appears, type `cat /hello.txt` to check the console and
RamFS. The automated test checks for a supervisor external interrupt
when input arrives.

Core 0.11.37 also detects the board's Ethernet controller from the
firmware device tree. The `gem phy` boot line reports the controller
revision, the PHY identifier and the current link state. The probe
leaves receive and transmit DMA disabled.
[FU540 Ethernet subsystem](https://pdos.csail.mit.edu/6.1810/2024/readings/FU540-C000-v1.0.pdf#page=119)

With Core 0.11.39, use `fdtput` from the device-tree-compiler package to
request a local DMA loopback on the emulated board.

```sh
board_check=$(mktemp -d)
qemu-system-riscv64 -machine "sifive_u,dumpdtb=$board_check/unleashed.dtb" \
  -smp 2 -m 128M -bios default -nographic -nic none
fdtput "$board_check/unleashed.dtb" /chosen clavenar,gem-loopback
qemu-system-riscv64 -machine sifive_u -smp 2 -m 128M -bios default \
  -dtb "$board_check/unleashed.dtb" \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -nographic -nic none
```

The `gem loopback` line reports four frames, 2,213 bytes and the elapsed
guest nanoseconds in hexadecimal. The kernel checks the full payload of
each frame and then disables both DMA queues. The shell still starts if
the check fails.

For a fixture connected to QEMU's Ethernet backend, set the device-tree
property `clavenar,gem-peer-check` under `/chosen` or pass
`clavenar.gem-peer-check` in the boot arguments. The kernel sends four
EtherType `0x88b5` frames. The peer swaps the two MAC addresses and XORs
each payload byte with `0x80`. The `gem peer check` line reports the
confirmed frame count, byte count and guest time.
[QEMU network backends](https://qemu.readthedocs.io/en/v10.2.4/system/invocation.html)

Core 0.11.61 starts the native network service on GEM when firmware sets
`clavenar,gem-network` under `/chosen` or in the boot arguments as
`clavenar.gem-network`. `netd` owns the frame syscalls. Core 0.11.62
wakes the service from the firmware-described PLIC interrupt and uses
timer polling when firmware supplies no usable interrupt. The
emulated board passed Ethernet, ARP, ICMP, UDP and TCP checks on a
private link.

Core 0.11.63 lets the RV64 release builder pin that network configuration
in a HiFive Unleashed SD bundle. Pass `--unleashed-gem-network` alongside
the SPL and FIT options. Boot the emulated board with a private QEMU
Ethernet backend to exchange frames with its network service.

For TLS on GEM, trusted board firmware can supply the `/chosen/rng-seed`
property with 32 to 256 fresh random bytes and
`/chosen/clavenar,unix-time-offset-ns` as a positive, big-endian 64-bit
Unix timestamp corresponding to the platform timer's zero point.
Core 0.11.64 consumes and clears the seed in RAM and derives separate
transport and cryptographic seeds for `netd`.

With Core 0.11.65, build the SD bundle with `--unleashed-gem-network`
and an approved `--network-profile` to use `--native-tap` with
`--standalone --unleashed-sd`. The TAP must already route to the peer
and resolver in the signed network profile. The launcher supplies fresh
entropy and the host's current time through a one-use RAM record.
[QEMU generic loader](https://qemu.readthedocs.io/en/v10.2.4/system/generic-loader.html)

The standalone Goal Machine launcher can run the packaged RV64
classifier on this board. Use an approved RV64 bundle and its checksum
manifest digest.

```sh
machine=$(mktemp -d)/job
bridge=platforms/qemu-riscv64-virt/host_bridge.py
python3 -B "$bridge" --board sifive_u --standalone \
  --bundle "$rv64_bundle" --bundle-sha256 "$rv64_pin" \
  --lease-ms 15000 --machine-dir "$machine" --run-goal local-rank
python3 -B "$bridge" --machine-status "$machine"
```

The machine record identifies the emulated board and the measured
kernel and boot archive. The launch uses serial I/O and private RamFS.

For an SD boot, use a bundle built with `--uboot-media` and an approved
HiFive Unleashed S-mode U-Boot ELF built to use QEMU's device tree.
The launcher attaches the measured volume to the board's SD controller
with a temporary write overlay. The example pins an explicit OpenSBI
image for a locally built emulator. The SD path was verified with QEMU
10.2.2 and U-Boot 2024.01. [U-Boot build and boot instructions](https://www.qemu.org/docs/master/system/riscv/sifive_u.html#running-u-boot)

```sh
sd_machine=$(mktemp -d)/job
python3 -B "$bridge" --board sifive_u --standalone \
  --bundle "$rv64_bundle" --bundle-sha256 "$rv64_pin" \
  --qemu-executable "$sd_qemu" --qemu-sha256 "$sd_qemu_pin" \
  --opensbi-firmware "$sd_opensbi" --opensbi-sha256 "$sd_opensbi_pin" \
  --uboot-firmware "$unleashed_uboot" --uboot-firmware-sha256 "$unleashed_pin" \
  --lease-ms 23000 --machine-dir "$sd_machine" --run-goal local-rank
python3 -B "$bridge" --machine-status "$sd_machine"
```

#### Assemble a HiFive Unleashed SD image

Supply the approved SPL and OpenSBI/U-Boot FIT built with
`sifive_unleashed_defconfig`. The RV64 release builder assembles the
firmware and Extlinux volume into a reproducible 32 MiB disk image
with primary and backup GPTs. The signed bundle includes the disk
image and a separate SPL for QEMU.
[HiFive Unleashed firmware build](https://www.qemu.org/docs/master/system/riscv/sifive_u.html#running-u-boot) ·
[GPT disk layout](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html)

```sh
python3 -B xtask/native_release.py --arch rv64 --bundle-dir "$output" \
  --archive --verify-reproducible --signing-key "$release_key" \
  --unleashed-spl "$spl" --unleashed-spl-sha256 "$spl_pin" \
  --unleashed-fit "$fit" --unleashed-fit-sha256 "$fit_pin"
```

From the resulting bundle directory, boot the SD image on QEMU 10.2.2
and check for the Clavenar boot banner and `clsh>`.

```sh
qemu-system-riscv64 -machine sifive_u,msel=11 -accel tcg,thread=single -smp 5 -m 8G \
  -nographic -nic none -bios sifive-unleashed-spl.bin \
  -drive if=sd,format=raw,snapshot=on,file=clavenar-sifive-unleashed-sd.img
```

Core 0.11.47 and later record `tcg_thread` in the signed SD bundle and
the managed launch receipt. A single TCG thread runs all five guest
harts and avoids an SPL stall observed on a four-core host.
[QEMU accelerator options](https://qemu.readthedocs.io/en/v10.2.4/system/invocation.html)

After firmware hands over control, the kernel checks for the SD slot in
the device tree. It reads the card capacity and reports the SHA-256 of
sectors 0 and 1 after the device CRC check. If both GPT copies pass their
checks, it reports the Clavenar boot partition's index, start and length.
The shell still starts if the card is absent or the partition table is
damaged. This path has been tested on the emulated board.
[FU540 SPI registers](https://pdos.csail.mit.edu/6.1810/2024/readings/FU540-C000-v1.0.pdf#page=103) ·
[SD physical layer specification](https://www.sdcard.org/cms/wp-content/themes/sdcard-org/dl.php?f=Part1_Physical_Layer_Simplified_Specification_Ver7.10.pdf#page=39)

Core 0.11.48 can write and recover a marker in a dedicated two-sector
`clavenar-scratch` partition with type `a14f32d9-b9ff-5033-9c46-eec529ffbf02`.
The first sector must contain `CLVDEMO1` followed by zeroes. The kernel
writes `CLVSAVE1` followed by zeroes to a blank second sector, checks
the card status and reads back the full sector. A later boot reports
`spi sd scratch marker recovered` when it reads the same marker.

Add `--unleashed-sd-scratch` to the SD bundle build to include a verified
blank scratch partition. To check recovery, run the signed image from a
writable copy and boot the same copy twice. From the bundle directory,
run this command once to create the copy.

```sh
scratch_dir=$(mktemp -d)
cp clavenar-sifive-unleashed-sd.img "$scratch_dir/scratch.img"
```

Run the following command twice, exiting QEMU with `Ctrl+a`, then `x`
after each `clsh>` prompt.

```sh
qemu-system-riscv64 -machine sifive_u,msel=11 -accel tcg,thread=single -smp 5 -m 8G \
  -nographic -nic none -bios sifive-unleashed-spl.bin \
  -drive "if=sd,format=raw,cache=directsync,file=$scratch_dir/scratch.img"
```

The first boot prints `spi sd scratch marker written and verified`.
The second prints `spi sd scratch marker recovered`.

For `--unleashed-sd` managed goals with this fixture, the launcher makes a
private copy of the signed image. Before sending the first shell command,
it checks the guest confirmation and verifies that the copy differs from
the signed image only in the marker sector. The machine record saves the
result and the changed image digest under `goal.sd_scratch`.

Core 0.11.54 can publish a reviewed RamFS change directly to an SD tree
journal. The writable layout uses a seventeen-sector `clavenar-tree-rw`
partition with type `596f17f4-8413-5f8a-b080-3cb0da17df69` and the
extended journal format. Use `goal status --durable` to check the current
generation and write state. The scheduler checks card progress on timer
wakeups while the shell waits for the commit.

Add `--unleashed-writable-tree` to the SD bundle build to start with an
empty extended journal. To start from an approved publication, also
pass `--unleashed-tree "$tree" --unleashed-tree-sha256 "$tree_pin"`.
To keep a publication across boots, use the writable-copy QEMU command
above and boot the same copy again.

To retain a managed publication from an empty writable SD bundle, run
`publish-note` with `--retain-tree`.

```sh
sd_machine=$(mktemp -d)/job
python3 -B platforms/qemu-riscv64-virt/host_bridge.py --unleashed-sd --standalone \
  --bundle "$sd_bundle" --bundle-sha256 "$sd_bundle_pin" \
  --bundle-publisher-key "$release_key.pub" \
  --qemu-executable "$sd_qemu" --qemu-sha256 "$sd_qemu_pin" \
  --lease-ms 75000 --machine-dir "$sd_machine" --run-goal publish-note --retain-tree
python3 -B platforms/qemu-riscv64-virt/host_bridge.py --machine-status "$sd_machine"
```

Add `--add-to-tree` to publish a successor of the signed starting tree.
The host verifies the committed journal and the rest of the private SD
image, then records `storage.medium` as `unleashed-sd`. The retained tree
and file go through the standard owner review.
[Review and export a native publication](docs/qemu-walkthroughs.md#run-a-disposable-goal-from-a-release)

After approving a retained extended tree, pass `--tree-from-machine`
and its `--tree-sha256` to seed a new managed SD publication from the
same bundle. Use `--add-to-tree` with a publication name that is vacant
in the approved tree. The machine record identifies the signed base SD
image, the derived boot image and the exact journal seed under `firmware`.

Run `inspect-tree` with the same `--tree-from-machine` and `--tree-sha256`
arguments to inspect the approved SD tree. The launcher derives a private
image whose GPT marks the tree read-only, verifies both tables, and checks
the recovered tree and durable status before returning its receipt.

Add `--unleashed-gem-loopback` to the SD bundle build to enable the local
Ethernet DMA check after firmware boot. The signed bundle records the
setting, and the verifier uses Mtools to check the Extlinux argument. The
guest prints its `gem loopback` measurements before the shell starts.
With Core 0.11.41, a managed goal launched with `--unleashed-sd` requires
that report when the signed bundle enables loopback. The machine record
saves its frame count, byte count and guest time under `goal.gem_loopback`.

To provide a read-only input file of up to 4 KiB, add
`--unleashed-input "$board_input" --unleashed-input-sha256 "$board_input_pin"`
when building the SD bundle. The builder writes `CLVINPUT.TXT` into the
FAT16 boot partition and records its digest and byte count in the signed
release metadata. After boot, use `cat /initrd/board-input.txt` to read the file.
[Microsoft FAT specification](https://www.pcjs.org/documents/papers/microsoft/MS_FAT_OVERVIEW_103-2000-12-06.pdf#page=15)

A managed `wasi-command` goal can use the card file as sealed stdin. Set
`unleashed_input_sha256` in its goal specification to the digest approved
at build time and launch with `--unleashed-sd`. The launcher requires the
matching guest boot measurement, and the worker verifies the input digest
again when it reads the file. The receipt includes the input digest, byte
count and offline policy.

Add `--unleashed-tree "$tree_image" --unleashed-tree-sha256 "$tree_pin"`
to restore an approved, committed 17-sector `CLVRNM08` journal. Core
0.11.44 puts it in the `clavenar-tree` GPT partition and measures the
image, generation, checksum, revision and publication digest in the bundle.
The kernel checks both slots and reports the recovered generation and
checksum. The restored files are available in RamFS and the SD journal
remains read-only. A separately attached VirtIO tree journal takes precedence.
From Core 0.11.45, managed SD launches also require the boot report to
match the signed journal digest, revision and publication digest before
starting the goal. The machine record retains these values in `goal.sd_tree`.
With Core 0.11.46, use `goal status --durable` in the shell to query the
restored SD tree. The same managed launch can use `--run-goal inspect-tree`
to check that status against the signed bundle's journal.

With Mtools available, the managed launcher can boot an approved SD bundle
under a lease. Its receipt includes the SD image, SPL and FIT digests.

```sh
sd_machine=$(mktemp -d)/job
python3 -B "$bridge" --unleashed-sd --standalone \
  --bundle "$unleashed_bundle" --bundle-sha256 "$unleashed_bundle_pin" \
  --qemu-executable "$sd_qemu" --qemu-sha256 "$sd_qemu_pin" \
  --lease-ms 75000 --machine-dir "$sd_machine" --run-goal local-rank
python3 -B "$bridge" --machine-status "$sd_machine"
```

To include the SD boot in deployment qualification, add
`--rv64-unleashed-qemu "$sd_qemu" --rv64-unleashed-qemu-sha256 "$sd_qemu_pin"`
to the live verification command. The check compares the packaged SIMD
result with the reference RV64, AMD64 and Hosted runs. For offline review,
pass the QEMU digest flag with the signed qualification and its original
release archives. The verifier checks the board, firmware and boot image
measurements against the approved RV64 bundle.
[Deployment verification](#verify-one-deployment-revision)

A fresh `--unleashed-sd` launch can use `--qemu-from-qualification` with
`--qualification` and `--qualification-publisher-key`. The launcher
checks the SD, SPL and FIT measurements before taking the emulator digest
from the signed report. Use `--qemu-executable` to locate that executable
when it is outside the normal search path.

Set `unleashed_sd` when dispatching the paired deployment workflow to
build and qualify the SD image on Ubuntu. The workflow retains the signed
RV64 archive and the receipt and reply from a fresh qualified SD boot.
[Paired deployment workflow](.github/workflows/deployment.yml)

### Launch an RV64 user program from the boot archive

To launch a separately compiled program on the same kernel, pass its raw
ELF with QEMU's `-initrd` option and type `run external` at the guest prompt.
You can also pass a `newc` archive containing `external.elf`,
`external2.elf`, or both. Each runs in a separate task.
[Independent ELF walkthrough](docs/qemu-walkthroughs.md#launch-an-independently-compiled-elf) · [Rust Cargo example](docs/qemu-walkthroughs.md#build-a-rust-program-with-libclv)

### Build a distributable RV64 ELF

With Python 3.11 or later and the build prerequisites above, run this from
`core`.

```sh
python3 -B xtask/rv64_release.py
```

The command builds the default image with the workspace lockfile and
normalizes source paths in the output. It prints the path to the stripped ELF
under `target/rv64-release/`. Use that path with the quickstart's QEMU
`-kernel` option. Pass `--target-dir DIR` to write the build outputs elsewhere.

From a clean Git checkout, build a versioned boot bundle.

```sh
python3 -B xtask/rv64_release.py --bundle-dir target/release-bundles
```

To sign a native bundle with an OpenSSH Ed25519 publisher key, use the
shared packager with the target architecture. The packager signs the exact
`SHA256SUMS` bytes and verifies the signature before publishing the directory.

```sh
python3 -B xtask/native_release.py --arch rv64 --bundle-dir target/release-bundles \
  --signing-key "$publisher_private_key"

python3 -B xtask/native_release.py --verify-bundle "$native_bundle" \
  --publisher-key "$publisher_public_key"
```

By default the public key for the build comes from the signing key's
companion `.pub` file. Pass `--publisher-key` when it is stored elsewhere.
Give the verifier a publisher key obtained through a trusted channel.
Verification checks every listed file and prints the approved release
identity, including the SHA-256 digest of the publisher key.
[OpenSSH signatures](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS)

Add `--archive` to produce a `.tar.gz` beside the versioned bundle directory.
With `--verify-reproducible`, the builder packs the archive twice and compares
the bytes. Pass the archive itself to `--verify-bundle` with the approved
publisher key. The verifier checks the signed manifest and every archive file
in a temporary directory. Extract the verified archive when ready to boot.

In the printed bundle directory, follow `BOOT.txt` to check the SHA-256
checksums and start QEMU. The packager checks that the checkout is clean
and still at its starting revision before publishing the directory.
`build.json` records that revision, the kernel and ABI versions, target and Rust toolchain.
The native bundle also includes `abi-probe.elf`, linked against the release's
SDK. The paired deployment verifier boots it on the matching kernel and
records its digest after it confirms the running ABI version and supported
goal creation layouts.
During a same-architecture upgrade with the same ABI version, the verifier
also runs the previous release's packaged probe on the candidate kernel.
Both release manifests and the exact older probe are recorded in the
upgrade evidence. Changed ABI sources require a new ABI version.

Each native bundle carries the same `native-sdk.tar` source workspace.
It includes `libclv`, the shared ABI and Wasm crates, and the linker
scripts and examples for both targets. After verifying the bundle,
extract the SDK and use the `libclv` build commands from that directory.

```sh
mkdir -p native-sdk
tar -xf "$native_bundle/native-sdk.tar" -C native-sdk
cd native-sdk
```

The reproducibility check rebuilds the packaged ABI probe, `read-grant.elf`,
`stage-rename.elf` and `review-publication.elf` from the standalone SDK
without a registry connection.
It also compiles `userspace/portable/linear_score.rs` with the SDK's
toolchain and compares the resulting Wasm bytes with the packaged model.
The deployment verifier boots the measured executables. The read-grant
check exercises an ungranted launch, a single approved file with 18
bytes charged to each budget, and a file pair with 13 bytes charged to
each budget in grant order. The publication check runs the stager and
reviewer as separate guest programs and verifies their decisions,
publication and audit.
[Build a program with libclv](docs/qemu-walkthroughs.md#build-a-rust-program-with-libclv)

The bundle includes `lookup.wasm`, `stdout.wasm`, `stream.wasm`,
`command.wasm` and the local classifier `text_rank.wasm`. The stream example
reads the bundled `stdin.bin`. The command example exercises an explicit
argument, the empty environment, captured stdout and WASI exit.
Portable modules can use 64-bit integer intermediates, including arithmetic,
comparisons, conversions and loads and stores in linear memory. Internal
functions and control-flow blocks can return up to two typed values.
The bounded `f32` and `f64` profiles support comparisons, addition,
subtraction, multiplication, division and bit-preserving loads, stores
and reinterpretation. Values can pass through locals, globals and typed
blocks. Arithmetic rounds to nearest with ties to even and uses a
canonical NaN. Native workers query CPU support before using hardware
arithmetic. Both profiles support conversion between floats and signed
and unsigned 32- and 64-bit integers, including trapping and saturating
truncation to integers. Both support rounding and square root through
integer operations that preserve signed zero and work without hardware
floating-point support. Promotion preserves finite values exactly, and
demotion rounds to nearest with ties to even.
[WebAssembly numerics](https://webassembly.github.io/spec/core/exec/numerics.html)
The interpreter supports the 236 fixed-width WebAssembly SIMD instructions
within its module, memory and fuel limits. It supports internal `v128`
values, `v128.const`,
full-vector and lane memory access, widening loads, splat loads and
zero-filling loads. It includes `i32x4.add` and `i32x4.dot_i16x8_s`
for quantized inference. Integer
and floating-point splats and lane access preserve the scalar bits.
`i8x16.shuffle` and `i8x16.swizzle` rearrange vector bytes and charge
one fuel unit per selected lane.
Vector bitwise operations and bit selection work on all 128 bits.
Integer lane comparisons, sign-bit masks and all-lanes tests charge one
fuel unit per lane.
Integer lane arithmetic supports wrapping add, subtract, multiply and
negation, shifts, absolute value, min and max, and signed and unsigned
saturating byte and halfword sums and differences. The quantized
operations also include rounded unsigned averages and signed Q15 products.
Lane conversion supports saturating narrowing, signed and unsigned
widening, widening products and widening sums of adjacent pairs.
Floating-point SIMD lanes support ordered comparisons, arithmetic, min
and max, rounding and square root with the scalar interpreter's rules
for NaNs and signed zero. Native workers check CPU support before
running SIMD addition, subtraction, multiplication or division.
SSE2 on AMD64 and RVV on enabled RV64 harts run those four operations on
packed `f32x4` and `f64x2` lanes with the same rounding and per-lane fuel.
Floating-point lane conversions use the scalar promotion, demotion and
saturating integer conversion rules. The `_zero` conversions clear
unused result lanes.
Vector memory operations charge one fuel unit per byte and the dot
product charges eight lane operations, in addition to the instruction charge.
The four signed dot-product lanes use SSE2 on AMD64 and RVV on enabled
128-bit or 256-bit RV64 harts. The RV64 scalar fallback uses the same
wrapping arithmetic and fuel.
[WebAssembly SIMD encodings](https://github.com/WebAssembly/simd/blob/main/proposals/simd/BinarySIMD.md)
Globals are initialized fresh for every evaluation.
Modules can initialize linear memory from passive data with `memory.init`
and discard those segments with `data.drop` for the current evaluation.
A single function table with up to 16 entries supports typed `call_indirect`
dispatch. Active segments initialize the table, and `table.init` can copy
passive elements during execution. `elem.drop` discards a segment for the
current run. Each evaluation starts with a fresh table.
Code can copy a nullable function reference between slots with `table.get`
and `table.set`. `ref.null func` supplies a null value, and `ref.is_null`
checks it before indirect dispatch.
The bounded `run` entry takes up to four `i32` arguments and returns an `i32`.
[WebAssembly integer instructions](https://webassembly.github.io/spec/core/exec/instructions.html#numeric-instructions)
The SHA-256 values appear in `build.json` and the guest launch commands.
The `portable.cpio` boot archive supplies those files under `/initrd` and
loads the native worker as `external`.

To include your own WASI `_start` module, pass its file and an approved
SHA-256 digest when building the bundle.

```sh
python3 -B xtask/native_release.py --arch rv64 --bundle-dir target/release-bundles \
  --wasi-command "$command_module" --module-sha256 "$approved_module_sha256"
```

Use `--arch amd64` to package the same module for AMD64. The module can be
up to 16 KiB. Each evaluation can use up to 8 KiB of live linear memory,
allocated in 32-byte chunks across the 2 MiB logical address space.
Large lookup tables can stay in passive data segments. `memory.init` copies
the selected bytes into live memory and charges fuel for each byte.
The packager retains the pinned bytes as
`approved-command.wasm` and installs them under `/initrd` in the boot archive.
Pass `--wasi-imports-sha256 SHA256` to bind an import approval to that
module in the release manifest. Managed Native launches, Hosted KVM and
Virtual snapshots inherit the approval. A signed trial plan for the
module must include that same digest.
`BOOT.txt` gives the offline goal commands with the worker and module pins
filled in. Append `--wasi-arg` for a literal command argument or
`--wasi-arg-hex` for exact argument bytes. Add
`--wasi-imports-sha256 <hex>` to the guest shell command on ABI 0.0.232 or
later to approve the exact sorted JSON import list, including its
trailing newline. The managed launcher encodes
UTF-8 arguments as hex on releases that advertise that capability.
On ABI 0.0.234 or later, use `--wasi-inspect-imports` with
`--wasi-command` to obtain the digest from the native worker.
Use a separate goal with a module grant and a 32-byte reply allowance.
Use the default fuel and supply only module options for the inspection.
After the child exits, `recv` prints `WASI imports sha256=<hex>`.
With `--verify-reproducible`, the two archive builds use the same measured
module input.

Add `--wasi-stdin-file "$input_file" --stdin-sha256 "$approved_input_sha256"`
to bundle up to 8,192 bytes as `approved-input.bin`. The file is included in
the bundle and its boot archive. Both the commands in `BOOT.txt` and the
managed launcher bind those bytes as read-only stdin and charge them to
the goal's read budget. The manifest records the stdin limit. Bundles
without that field use the 64-byte limit.

Run the approved command as a standalone Goal Machine with no guest NIC.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py --standalone \
  --bundle "$native_bundle" --bundle-sha256 "$native_bundle_sha256" \
  --run-goal wasi-command --lease-ms 12000 --machine-dir target/wasi-command
```

`machine.json` records the command's `wasi_status`, `stdout_hex` and the
SHA-256 of the four-byte little-endian status followed by stdout. The
launcher checks this result against the closed goal's audit. A nonzero
WASI status can appear in a completed machine record.
Add `--wasi-result` to emit the same binary status and stdout on the host's
standard output. A failed or expired lease emits no result bytes.
Use `--goal-spec` in place of `--run-goal` to specify command arguments,
fuel and the total reply allowance. This example allows 60 stdout bytes
after the status.

```json
{"schema":1,"definition":"wasi-command","arguments":["portable demo"],"fuel":192,"reply_bytes":64}
```

Include `expected_result_sha256` in a goal specification to require a
particular binary reply. A mismatch fails the lease before export.
Include `expected_imports_sha256` to require an approved import list.
The native release must advertise import approval. A completed lease
records the digest confirmed by the guest as `imports_sha256`.
Releases with the import digest probe first inspect the pinned module in
a separate offline goal. Its audited digest appears as
`inspected_imports_sha256`. Inspection grants access only to the module and
a 32-byte reply, and the command starts only after the inspection matches.
When the guest reports a mismatch or exits before checking the digest,
the failed lease keeps the requested digest and the audited outcome.

For direct QEMU boot, a bundle with `portable-worker.elf` can run a different
command per lease. Pass `--wasi-command "$command_module" --module-sha256
"$approved_module_sha256"` to the launcher. Add `--wasi-stdin-file
"$input_file" --stdin-sha256 "$approved_input_sha256"` to supply sealed
stdin. With only the stdin options, the launcher uses the bundle's approved
command. The machine record binds the newly assembled initrd to the release,
module and input digests. The lease removes the private initrd at cleanup.
Follow `BOOT.txt` to boot with a private copy of `ramfs-tree.img` for reviewed
publication or `local-checkpoint.img` for protected search recovery.
The bundle verifier runs the portable worker while recovering the saved
tree from a read-only journal attachment.
Add `--verify-reproducible` to compare the kernel, native worker and Wasm modules with
independent builds. CI requires the hashes to match before
uploading its default RV64 bundle.
The portable workload check prints two per-goal user-mode CPU samples for
each module using QEMU's instruction-count clock at shift 0. The samples
include the worker's request handling and Wasm evaluation. [QEMU invocation reference](https://www.qemu.org/docs/master/system/invocation.html)
Successful `main` runs attach a bundle under **Artifacts** after QEMU boots
its ELF and checks independently compiled programs for relaunch and typed
file and directory grants. The check also commits a reviewed batch by digest
and verifies the files and digest after reboot with the journal read-only.
An independent reviewer accepts or rejects staged file changes, and an
isolated monitor observes publication or discard. The bundle verifier also
connects the brokered organizer to that reviewer. It uses local protocol
fixtures by default. See the walkthrough to run the same check with Ollama
and your MCP fixture.
[Brokered release verification](docs/qemu-walkthroughs.md#verify-brokered-publication-from-a-release-bundle)
[RV64 acceptance runs](https://github.com/clavenar/core/actions/workflows/riscv64.yml)

To package native networking, supply a [network profile](#configure-a-native-network-profile)
with its DER trust anchors.

```sh
python3 -B xtask/rv64_release.py --network-profile network.toml --bundle-dir target/release-bundles
```

The `-tls` bundle identifies the profile and each trust anchor by SHA-256 in
`build.json`. The build verifies those fingerprints against the inputs it
embeds, including when Cargo reuses the target directory. Its ELF boots to
the same shell and can connect to the approved
peers on a configured link. [Route native MCP traffic](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route)

### Test the guest-only shell in QEMU

From `core`, run the host tests for frame allocation, ELF validation, the
shared ABI and the Wasm/WASI interpreter.

```sh
cargo test --locked -p clavenar-kernel-portable -p clv-abi -p clv-wasm
```

With Python 3.11 or later and the build and boot prerequisites above, run the
RV64 guest suite in QEMU.

```sh
python3 -B -m unittest discover -s tests -p test_qemu_guest_only.py -v
```

The suite builds the RV64 release image and boots fresh guests. It also builds
separate fixture images for cases that need a faulting child, a suspended
helper or an injected storage error. A failed shell assertion reports the
command and its console output.
GitHub Actions runs the same suite for the latest push to `main` or update
to a pull request in a Debian 13 container. A separate job runs native MCP
invocation, the reviewed organizer and routed destination checks against
a loopback MCP SDK server. It also checks routed MCP and independent
review from the packaged TLS ELF. [RV64 acceptance workflow](.github/workflows/riscv64.yml)

| Area | What the suite checks |
| --- | --- |
| Boot and isolation | A supervisor read at the stack guard faults before scheduler initialization. User loads and stores to a supervisor marker fault and leave its value intact. [Stack guard](docs/qemu-walkthroughs.md#verify-the-supervisor-stack-guard) · [Supervisor memory isolation](docs/qemu-walkthroughs.md#verify-supervisor-memory-isolation) |
| Console and protected data | Only the boot shell reads raw UART input. The quiet prompt wakes on input, protected file entry stays silent and the shell explicitly collects protected replies and fault details. [UART wakeup](docs/qemu-walkthroughs.md#wait-for-uart-input-at-the-shell) · [Guest-only files](docs/qemu-walkthroughs.md#create-a-guest-only-ramfs-file) |
| Budgets and scheduling | Busy members spend CPU time, suspended members keep their balance and waits report the cancellation reason. The earliest deadline wakes the parked hart. [Helper CPU limits](docs/qemu-walkthroughs.md#limit-cpu-time-for-delegated-helpers) · [Idle deadlines](docs/qemu-walkthroughs.md#wake-at-the-earliest-idle-deadline) |
| Audits and watches | Denials identify their caller. A watch can alert, revoke or expire. Saved audits and replay counts survive goal close and account for overwritten entries. [Read-budget watch](docs/qemu-walkthroughs.md#watch-for-a-read-budget-denial) · [Closed-goal replay](docs/qemu-walkthroughs.md#replay-denials-after-closing-a-goal) |
| Publication and recovery | A denied rename leaves the journal intact. `netd` continues serving Ethernet while a durable commit or checkpoint save waits for storage. The shell can run other commands during the automatic local pause. Reboots exercise recovery, cancellation, storage failures and compatibility with older records. [Publication denial](docs/qemu-walkthroughs.md#block-guest-only-rename-publication) · [Durable commit wait](docs/qemu-walkthroughs.md#verify-a-durable-commit-wait) · [Local checkpoint pause wait](docs/qemu-walkthroughs.md#verify-a-local-checkpoint-pause-disk-wait) · [Checkpoint resume wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-resume-disk-wait) · [Checkpoint cancellation wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-cancellation-disk-wait) |
| Host broker | The shell sleeps while the pending host checkpoint flushes. A confirmed flush allows the search to dispatch. Guest-only denials and unconfirmed saves leave the broker request count at zero. Receipt lookups can recover the original outcome after an abrupt broker and guest stop. [Host checkpoint launch wait](docs/qemu-walkthroughs.md#verify-a-host-checkpoint-launch-disk-wait) · [Receipt wait and retry](docs/qemu-walkthroughs.md#verify-a-blocking-checkpoint-receipt-wait) · [Abrupt-stop recovery](docs/qemu-walkthroughs.md#verify-host-checkpoint-recovery-after-an-abrupt-stop) |

The cases live in `tests/test_qemu_guest_only.py`. Run the recovered host
checkpoint status case by name.

```sh
python3 -B tests/test_qemu_guest_only.py -v GuestOnlyShellTest.test_recovered_host_checkpoint_status
```

### Native networking in QEMU

The quickstart boots with `-nic none`. The network walkthroughs attach a
modern VirtIO-net device and start `netd`, the guest's user-space network
service. The default profile uses smoltcp at `192.0.2.2/24` on a private link.
From the Linux prompt in `core`, run the Ethernet walkthrough with the
command below. It builds the kernel, boots QEMU and closes each VM after
checking its output. Use `--help` to see the other walkthroughs.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py
```

| Kernel build | What to observe |
| --- | --- |
| Default | The guest answers ARP and IPv4 pings, echoes UDP on port `49152`, and echoes a TCP stream on port `49153`. [Ethernet and IP walkthrough](docs/qemu-walkthroughs.md#exchange-an-ethernet-frame-over-virtio-net) |
| `http-probe` | The guest sends `GET /probe` to the fixed diagnostic peer at `192.0.2.1:8080` and checks the HTTP response. [HTTP walkthrough](docs/qemu-walkthroughs.md#fetch-an-http-response-over-native-tcp) |
| `tls-probe` | A goal can grant a verified HTTPS GET, MCP initialization, tool discovery, or one call to the peer's approved tool through `netd`. The fixtures use OpenSSL 3 and Python with TLS 1.3 support. [HTTPS GET](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp) · [MCP initialization](docs/qemu-walkthroughs.md#initialize-mcp-over-native-https) · [MCP tool discovery](docs/qemu-walkthroughs.md#discover-the-mcp-search-tool-over-native-https) · [MCP tool call](docs/qemu-walkthroughs.md#call-the-mcp-search-tool-over-native-https) |

The Ethernet fixture checks that VirtIO interrupts wake `netd` while the
shell waits in `event`. On the silent link between replies, the hart parks
without timer re-arms or user-mode syscalls.

The HTTPS probe uses a separate 32-byte seed from VirtIO RNG for TLS. `netd`
uses the RTC-backed Unix clock to check certificate validity dates.
[Entropy walkthrough](docs/qemu-walkthroughs.md#seed-tcp-with-virtio-rng) · [Clock walkthrough](docs/qemu-walkthroughs.md#check-the-guest-unix-clock)

Agents sleep while `netd` handles a native HTTPS or MCP request. The
`tls` walkthrough delays DNS for 100 ms, checks for zero user-mode syscalls
and unchanged goal CPU time, then releases the answer and verifies the GET.
It also checks guest-only denial for all four operations. [Run the TLS fixture](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp)

With VirtIO-net, user-mode faults, nonzero exits, transmit timeouts,
device reset requests and missed startup, HTTPS claim or cleanup
deadlines share a budget of up to three `netd` restart attempts per
boot. After the first restart, each additional attempt requires at
least two seconds of acknowledged readiness. The service has 500 ms
after launch to acknowledge its initialized interface and sockets. The
kernel admits HTTPS and reports a successful restart after that
acknowledgement.
If `netd` leaves a request unclaimed until the peer timeout (five seconds
by default), the kernel starts recovery. Earlier goal expiry or cancellation
drops the queued request and preserves the restart allowance. Once `netd`
has claimed the request, expiry or caller cancellation gives it 250 ms to
clean up its DNS and TCP state. The goal retains the bytes already charged
in both directions.
Restart uses an attached VirtIO-net device and fresh entropy.
The timer checks NIC reset, MAC configuration and RNG reset. A VirtIO RNG
interrupt wakes recovery when a seed buffer completes. QEMU observes zero
timer interrupts and zero user-mode syscalls over 100 ms while the idle
hart waits for a seed. It also checks shell reads during recovery, fresh
requests after restart and terminal idle when the transport seed is
missing at the deadline with no tasks left. A clean exit, a recovery
timeout or a failure without an eligible restart leaves networking offline.
[Restart budget](docs/qemu-walkthroughs.md#verify-the-native-network-restart-budget) · [Restart walkthrough](docs/qemu-walkthroughs.md#restart-netd-after-a-fault)

### Configure a native network profile

The builder selects static IPv4 settings and the primary HTTPS peer
through `CLV_NET_PROFILE`. Add `[https_secondary]`, `[https_tertiary]`,
`[https_quaternary]` or `[https_peer5]` through `[https_peer8]` to approve
additional peers. Each optional section can be supplied independently
with the same fields as `[https]`.
Save a TOML file like this as `network.toml` and put the DER CA certificates
alongside it.

```toml
guest_ipv4 = "10.23.0.2"
prefix = 24
gateway = "10.23.0.1"
resolver = "192.0.2.53"

[https]
hostname = "mcp.lab.clavenar.test"
ipv4 = "198.51.100.7"
port = 9443
ca_der = "fixture.der"

[https_secondary]
hostname = "mcp2.lab.clavenar.test"
ipv4 = "198.51.100.8"
port = 9444
ca_der = "other.der"
https_path = "/diagnostics/ready"
https_timeout_ms = 1500
https_body = "Clavenar lab ready\n"
mcp_path = "/api/v1/search-mcp/"
```

Supply an on-subnet gateway when the resolver or HTTPS peer is off-subnet.
`netd` queries the resolver on UDP port 53. Its answer must include the
selected peer's `ipv4`. The server's P-256 leaf certificate must match
that peer's `hostname` and chain to its CA with up to two intermediates.
The server may include the exact configured CA certificate at the end.
Hostnames are limited to 64 bytes by the TLS verifier. A relative
`ca_der` path resolves from the profile's directory. The kernel build
checks that each trust anchor is an
X.509 certificate in DER form and reports its path if parsing fails.
An optional `leaf_sha256` in any peer section adds a 64-digit
hexadecimal fingerprint of the complete DER leaf certificate. TLS also
checks the certificate chain and hostname. Compute the fingerprint from
the approved certificate with the command below.

```sh
openssl x509 -in leaf.pem -outform DER | sha256sum
```

Copy the first field into the peer's profile. For rotation, set
`leaf_sha256 = ["current fingerprint", "next fingerprint"]` with two
distinct 64-digit values. Deploy the rebuilt guest image before switching
certificates, then rebuild with only the new fingerprint after the switch.
[OpenSSL certificate fingerprints](https://docs.openssl.org/3.5/man1/openssl-x509/#output-options)

Each peer can set `https_path` for its HTTPS GET probe and `mcp_path` for
its Streamable HTTP endpoint. They default to `/probe` and `/mcp`,
respectively. Both accept an absolute path of up to 128 ASCII bytes
using letters, digits, `/`, `-`, `.`, `_` or `~`, without dot segments
or a leading double slash. [HTTP request targets](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.1)

Set `https_timeout_ms` from 1 to 5000 to bound each HTTPS GET or MCP
exchange with this peer. The default is 5000 ms from admission. An
earlier goal deadline takes precedence.

Set `https_body` to the exact expected GET response body. It takes one
nonempty UTF-8 line within 64 bytes, including an optional final newline.
The default is `Hello from native HTTPS\n`. The boot agent returns the
verified text under the goal reply budget.

For an approved endpoint whose reply can vary, set
`https_response_max_bytes` from 1 to 64 and omit `https_body`. The guest
requests `text/plain` and accepts a nonempty UTF-8 line within that byte
limit, including any final newline. The limit applies to both fixed-length
and chunked responses. The goal's reply allowance also applies to the
returned bytes.

Set `mcp_version = "2026-07-28"` in a peer section to select
per-request MCP. The default is `2025-11-25`. With the newer revision,
`mcp-init` checks `server/discover`, and `mcp-list` and `mcp-call` send
their version and capabilities in each request.
[MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

Set `mcp_tool` in a peer section to pin the name of its approved read-only
tool. The default is `text.search`. A name can contain 1–63 ASCII letters,
digits, periods, underscores or hyphens. The `mcp-list` reply gives the
approved name after verifying its descriptor. Set `mcp_argument` to pin
the required property, type and value. For example,
`mcp_argument = { name = "query", value = "Hello" }` pins a string.
`value = 10` pins a signed 32-bit integer and `value = false` pins a
boolean. The name can contain 1–32 ASCII letters, digits, periods,
underscores or hyphens. A string takes 1–64 UTF-8 bytes on one line
with no surrounding whitespace. A mismatched schema stops discovery
before the tool call.
Use `mcp_pattern` by itself to set the value for the default `pattern`
property. The default value is `Hello`. The client encodes a declared
`Mcp-Param-*` header when the value contains non-ASCII text or matches
the Base64 marker. Integer headers use decimal notation. Boolean
headers use `true` or `false`. Each header represents the same value as
the JSON argument.
[MCP header encoding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#value-encoding)
Use `mcp_arguments = { query = "Hello", exact = true }` to pin two
required arguments. The tool must declare exactly those names and types,
and any annotated headers must have distinct names. Configure the pair
without `mcp_argument` or `mcp_pattern`.
Use `mcp_catalog_pages` to set the peer's discovery limit from one to
three pages. The default is three. A cursor on the last allowed page
ends the operation with a catalog page limit result.

Set `ollama_model = "qwen2.5:0.5b"` on an approved HTTPS peer to enable
native model plans. The peer must serve Ollama in local-only mode and
have the pinned model installed.
[Native model plan walkthrough](docs/qemu-walkthroughs.md#ask-for-a-native-model-plan)

Set `mcp_result_max_bytes` from 1 to 64 to limit the decoded UTF-8 text
from an approved tool call. Both MCP revisions use the same
limit. Its default is 64 bytes. A larger result returns an invalid
response status and the goal's reply allowance applies to accepted text.

Set `mcp_resource = { uri = "catalog://lab/approved-notes", max_bytes = 18 }`
to authorize a peer profile to serve one MCP resource. The URI is an ASCII
identifier with a scheme, limited to 128 bytes. `netd` sends the URI to the
selected peer's MCP endpoint. The resource has a separate decoded text limit
of 1–64 bytes, defaulting to 64. One result item must identify the same URI
and supply a UTF-8 line with an optional final newline. If present, its
media type must be `text/plain`.
[Native resource walkthrough](docs/qemu-walkthroughs.md#read-an-approved-mcp-resource-over-native-https)

For an MCP peer that requires a bearer token, the boot shell can give the
ready goal a one-use credential with `goal mcp-token <token>`. The shell
keeps the input silent and `netd` sends the token in the HTTPS authorization
header for that goal's next authorized MCP exchange.
Set `mcp_bearer_required = true` in the peer section to require a token
before the kernel queues any MCP request to that peer.
[Authenticated MCP walkthrough](docs/qemu-walkthroughs.md#authorize-one-native-mcp-exchange)

From `core`, build a TLS image with the profile.

```sh
CLV_NET_PROFILE="$PWD/network.toml" \
  cargo rustc --locked --manifest-path native/kernel/Cargo.toml \
  --features tls-probe --target riscv64gc-unknown-none-elf \
  --target-dir target/network-profile --release \
  -- -C "link-arg=-T$PWD/native/linker/riscv64.ld" -C link-arg=--no-relax
```

Attach a modern VirtIO-net device on the configured link, a VirtIO RNG
and a usable guest RTC when booting the TLS image.

At `clsh>`, use `--https-peer PEER` on goal creation. The choices are
`primary` (the default), `secondary`, `tertiary`, `quaternary`, and `peer5`
through `peer8`. Goal creation requires the selected slot to be configured.
Each HTTPS operation requires its own goal grant.
Use `goal status --https` to see the selected peer, unused grants and
configured exchange timeout.
Use `goal audit --https` to see admitted exchanges that finished or were
cancelled, including their outcomes, Ethernet byte counts and elapsed time.
Add `--last-closed` to read the most recently closed goal's exchanges.
Each operation uses its configured peer and path. An HTTPS redirect
ends the operation with `redirect denied`. An authenticated HTTP 403
reports `forbidden by peer` and withholds the denial body.

Use `--https-tx-bytes N` to limit Ethernet bytes sent and
`--https-rx-bytes N` to limit Ethernet bytes delivered to `netd` across
the goal's native HTTPS and MCP exchanges. Both allowances default to
unlimited and still count traffic. `goal budget` shows the counts and
remaining allowances. `goal budget --last-closed` shows the most recently
closed goal's final balances for the current boot.

With `CLV_NET_PROFILE` unset, the image uses the default QEMU addresses
and the TLS build takes the primary CA from `CLV_TLS_CA_DER`. The routed
walkthroughs generate their own profiles and certificate files. The Linux
route walkthrough uses TAP, dnsmasq and the MCP fixture served by Uvicorn.
The eight-peer QEMU fixture checks the configured HTTPS probe before and
after recovery of a durable rename and a local agent checkpoint. It also
recovers an eighth-peer MCP result from a cold read-only journal.
[Simulated gateway](docs/qemu-walkthroughs.md#call-mcp-through-an-ipv4-gateway) · [Select an HTTPS peer per goal](docs/qemu-walkthroughs.md#select-an-https-peer-per-goal) · [Linux route setup and prerequisites](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route)

## Run the QEMU host broker

The broker starts QEMU with `-nic none` and connects a dedicated VirtIO
console port. Agents submit bounded requests and sleep while the host handles
them. A complete reply wakes the agent through a console receive interrupt.
The broker journals requests in SQLite and calls Ollama and MCP over
host loopback while agents run in the guest. Clavenar Hosted also
supports executing workers directly on Linux. [Verify a blocking host-bridge wait](docs/qemu-walkthroughs.md#verify-a-blocking-host-bridge-wait) · [Hosted control daemon](#run-the-hosted-control-daemon) · [Deployment modes](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#311-three-deployment-modes-one-programming-model)

A standalone Goal Machine boots with a serial terminal and omits the host
service device and NIC. It can evaluate the bundled local classifier, retain
a private checkpoint or recover a protected search from the other native
architecture. [Local inference](docs/qemu-walkthroughs.md#run-inference-entirely-inside-a-native-guest) · [Checkpoint handoff](docs/qemu-walkthroughs.md#hand-a-paused-search-to-another-native-machine)

After building the kernel, run this from `core` with Python 3.10 or later
and its standard `sqlite3` module.

```sh
python3 platforms/qemu-riscv64-virt/host_bridge.py --budget-units 2
```

The broker gives this VM a two-unit mock allowance and stores its
reservations and replies in `target/host-bridge.sqlite3`.
[Run two goals against the host allowance](docs/qemu-walkthroughs.md#run-a-host-backed-mock-plan)

### Use a local Ollama model

Install Ollama on the Linux host. In a host terminal, start its loopback
server with cloud features disabled. The broker checks this through
`/api/status`. This setup was verified with Ollama 0.40.18.
[Ollama Linux setup](https://docs.ollama.com/linux) · [Local-only settings](https://docs.ollama.com/faq#how-do-i-disable-ollamas-cloud-features)

```sh
OLLAMA_NO_CLOUD=1 ollama serve
```

In a second host terminal in `core`, download the model and start the broker.

```sh
ollama pull qwen2.5:0.5b
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode ollama --ollama-model qwen2.5:0.5b --budget-tokens 2080
```

For a loopback server on another port, pass `--ollama-port` to the broker.
At `clsh>`, use revision 6 to request the model decision.
[Run a model-backed plan](docs/qemu-walkthroughs.md#run-a-model-backed-plan)

### Call a read-only MCP server on the host

Use the broker's `--mode mcp` with a stateless JSON MCP server on
`127.0.0.1`. The broker uses the port given by `--mcp-port` and defaults
to one call per VM. Revision 7 requires the goal's explicit
`--allow-tool host.text.search@1` grant. The walkthrough starts a fixture
server with the MCP Python SDK and shows the guest and journal commands.
[Search a host MCP fixture](docs/qemu-walkthroughs.md#search-a-host-mcp-fixture)

### Run Ollama and both MCP searches in one goal

Start local-only Ollama and the host MCP fixture, then use `--mode combined`
and `find-greeting@8`. Grant both exact tool revisions and a local file.
The broker applies independent model token and host tool call allowances
and records both requests under the same goal and agent launch.
[Run the combined walkthrough](docs/qemu-walkthroughs.md#run-ollama-and-both-mcp-searches-in-one-goal)

### Replay a recorded goal offline

Use `--mode replay` with the recorded journal, session and goal. A combined
goal replays its model decision and any host MCP result. An organizer goal
replays its model decision and evaluates the local file under the new
guest's grants and budgets.
[Replay a combined goal offline](docs/qemu-walkthroughs.md#replay-a-combined-goal-offline) · [Replay an organizer decision](docs/qemu-walkthroughs.md#replay-an-organizer-decision)

## Limit file reads to a directory

At a fresh `clsh>` prompt, give `hello` a file that the shell can read but
that falls outside the goal's permitted directory.

```text
cat /hello.txt
mkdir /work
goal create --read-under /work
goal grant-file /hello.txt
agent run hello
wait hello
recv hello
goal audit --reads
goal close
```

The shell prints `Hello from RamFS` and accepts the grant. When the agent
tries to read it, `hello` exits with status 1 and `recv hello` prints
`cannot read requested file`. The audit identifies the child and reports
`denied=outside-read-scope` and `read_bytes=0`.
[Compare an allowed read with a denied read](docs/qemu-walkthroughs.md#limit-file-reads-to-a-directory)

## Documentation

- [QEMU walkthroughs](docs/qemu-walkthroughs.md) give commands and expected results for guest networking, host-backed plans, goal supervision, reviewed renames and recovery after reboot.
- [Native syscall ABI](docs/native-syscall-abi.md) documents registers, wire formats and error handling.
- [Roadmap](ROADMAP.md) links the current prototype to the native release criteria and the file-organizer demonstration.
- The repository layout locates the native, Hosted and Virtual implementation and describes planned components. [Repository layout](https://github.com/clavenar/specifications/blob/main/engineering/repository-layout.md)

Kernel sources live in [native/kernel](native/kernel/) and the linker script
in [native/linker](native/linker/). The kernel and [user programs](userspace/)
share [ABI definitions](crates/clv-abi/) and the programs call the kernel
through [libclv](userspace/libclv/).
The root Cargo workspace locks the kernel and network service dependencies
together. The kernel builder compiles `netd` with its size-optimized Cargo
profile. [Workspace manifest](Cargo.toml)

## Formatting

Run the formatting checks from the Core repository root.

```sh
cargo fmt --all --check
rustfmt --edition 2024 --check \
  userspace/echo/main.rs userspace/grep/main.rs userspace/hello/main.rs \
  userspace/shell/main.rs
```
