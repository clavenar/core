# Roadmap

RV64 on single-hart QEMU `virt` is the reference platform. The table links working
parts of the prototype to commands that exercise them. Section 23 of the
architecture document defines the full exit criteria for each phase and the
cumulative release gates. Kernel package versions identify individual builds.
The AMD64 PC boots under QEMU TCG and KVM, with preemptible ring-three ELF
tasks, the native shell, RamFS and the shared goal scheduler. VirtIO PCI supplies network, entropy, console and block devices. A leased KVM
guest can execute a declared goal and stage one file for host review. [Development roadmap](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#23-development-roadmap)

Kernel 0.3.99 verifies the standalone organizer from a reproducible TLS
bundle. The pinned worker collects an approved native MCP result. An
independently compiled reviewer approves the staged rename and a third
task observes publication. The committed file, batch digest and revision
survive reboot. [Packaged native acceptance](docs/qemu-walkthroughs.md#run-the-organizer-with-native-mcp)

Kernel 0.3.199 boots a reproducible RV64 bundle with a pinned native worker
and four compiled Wasm fixtures. The bundle check combines mounted boot
assets, read-only RamFS recovery, verified WASI inputs and protected reply
collection after goal close. [RV64 boot bundle](README.md#build-a-distributable-rv64-elf)

Kernel 0.4.91 adds Goal Machine acceptance to both native bundle verifiers.
The host checks the boot and goal digests, supervises the guest and broker,
and exports a committed file after a separate owner decision. Cancelling an
in-flight model request preserves its outstanding host reservation.
[Run a disposable goal from a release](docs/qemu-walkthroughs.md#run-a-disposable-goal-from-a-release)

At kernel 0.4.99 the packaged guest deadline and host machine lease are
checked independently. Both native bundles exercise host cancellation after
guest review and before commit. The AMD64 network fixture observes a quiet
100 ms interval and then sees the local APIC wake the scheduler at the
deadline. The PC also runs with a PIT-only timer on QEMU TCG.
[AMD64 timer and boot checks](README.md#boot-the-amd64-prototype)

The paired release gate exchanges a durable file tree and a protected logical
checkpoint between RV64 and AMD64 in both directions. It checks read-only
recovery, continued publication, cancellation and native ELF identity.
[Exchange native journals](docs/qemu-walkthroughs.md#exchange-journals-between-native-releases)

At kernel 0.4.199 an owner can run a standalone guest with a private
checkpoint disk, retain a measured pause, and give another machine one
claim to resume or cancel it. A goal deadline also takes precedence when a
queued native HTTPS exchange reaches the same cutoff on either architecture.
A later independent service timeout can still restart the network service.
[Managed checkpoint handoff](docs/qemu-walkthroughs.md#hand-a-paused-search-to-another-native-machine) · [Service recovery](docs/qemu-walkthroughs.md#restart-netd-after-a-fault)

The v0.5 userspace reflex verifier drives both revocation and preview in
standalone RV64 and AMD64 guests. At threshold 16 each packaged run records
one monitor wakeup, one delivered snapshot and 15 coalesced denials.
[Verify the bounded userspace reflex](docs/qemu-walkthroughs.md#verify-a-bounded-userspace-reflex)

AMD64 UEFI media boots the native kernel with the packaged archive through
GRUB Multiboot2. The release verifier checks reproducibility, runs the
measured classifier from optical and USB media, and recovers a reviewed
file tree from a read-only VirtIO disk. [AMD64 UEFI quickstart](README.md#boot-the-amd64-uefi-image)

The Hosted Linux prototype creates owned goals over a local Unix socket.
An approved static worker runs in Bubblewrap namespaces, with optional
delegated cgroup CPU, memory and task limits. The daemon captures a bounded
reply, reaps cancelled processes and retains their outcome and usage.
[Supervised Hosted goal](README.md#run-a-supervised-hosted-goal)

The Hosted organizer verifies a real loopback Ollama decision, a
definition-pinned MCP search, a sealed worker input and an owner-reviewed
file. Its durable ledger accounts for confirmed use and holds the
reservation for an interrupted provider call. The reviewed file and
receipts survive daemon restart. [Hosted organizer](README.md#verify-the-hosted-organizer)

Hosted also verifies an owner-bound denial watch on a real Linux worker.
Both preview and apply record one snapshot for a 32-denial burst. Apply
drains the worker holding the exact armed input grant, and restart
reconciles an unfinished action from the recorded grant state.
[Hosted reflex](README.md#verify-a-hosted-denial-reflex)

Hosted checkpoints bind the definition, worker policy, input and effect
receipts. The organizer verifies an exact claim across restart and
checks the closed-goal audit offline. The portable worker runs the
native classifier and bounded WASI inside the Linux sandbox, with
separate module and data pins for reviewed output.
[Hosted Wasm](README.md#verify-the-hosted-wasm-worker)

The Hosted KVM profile runs the pinned AMD64 classifier in the native
kernel with no NIC or host service device. It records the machine
and guest result separately from the cgroup's host usage.
[Hosted Goal Machine](README.md#verify-the-hosted-kvm-goal-machine)

An AMD64 Linux Hosted bundle packages the versioned daemon, static Wasm
worker and approved Python adapters. A manifest-pinned install selects a
release for the systemd user service. Acceptance verifies readiness and
durable state across service restart.
[Hosted installation](README.md#install-the-hosted-linux-bundle)

The Hosted daemon supports up to four configured workers with separate
delegated domains. The acceptance checks independent CPU exhaustion,
grant revocation and recorded usage after abrupt or graceful shutdown.
The deployment verifier checks a shared source revision and portable
result across the RV64, AMD64 and Hosted packages.
[Deployment acceptance](README.md#verify-one-deployment-revision)

| Phase | What runs in QEMU | How to verify it |
| --- | --- | --- |
| 0–1 · Boot and memory | OpenSBI boots the kernel to `clsh>`. Boot activates Sv39 before constructing the scheduler. An unmapped page guards the 160 KiB supervisor stack. | [Build and boot](README.md#build-and-run-the-rv64-kernel) · [Supervisor stack guard](docs/qemu-walkthroughs.md#verify-the-supervisor-stack-guard) |
| 2 · User isolation | Each task has a private stack and guard page. User loads and stores to supervisor memory fault, and the shell can collect the child after either fault. | [User stack guard](docs/qemu-walkthroughs.md#verify-a-user-stack-guard) · [Supervisor memory isolation](docs/qemu-walkthroughs.md#verify-supervisor-memory-isolation) |
| 3 · Scheduling | The shell can launch two independently built ELF programs supplied in one boot archive. Each has a separate Sv39 task and a measured ELF digest. Timer interrupts preempt running tasks. A parked hart wakes for UART input, VirtIO-net, host-bridge replies or its earliest deadline. | [Independent ELFs](docs/qemu-walkthroughs.md#launch-an-independently-compiled-elf) · [UART wakeup](docs/qemu-walkthroughs.md#wait-for-uart-input-at-the-shell) · [Host-bridge wait](docs/qemu-walkthroughs.md#verify-a-blocking-host-bridge-wait) · [Deadline ordering](docs/qemu-walkthroughs.md#wake-at-the-earliest-idle-deadline) |
| 4–5 · File grants and IPC | A child reads through a granted file or directory handle. A parent can use bounded pipes for stdin and stdout and collect a reply, completion event and wait result separately. | [Directory confinement](docs/qemu-walkthroughs.md#limit-file-reads-to-a-directory) · [Pipes and completion events](docs/native-syscall-abi.md#pipes-and-completion-events) |
| 6–7 · Goals and budgets | The shell can suspend, resume and cancel a goal member. Goal and helper CPU and read allowances bound delegated work. The owner can inspect final balances after close. | [Suspend and resume](docs/qemu-walkthroughs.md#suspend-and-resume-an-agent) · [Helper CPU limit](docs/qemu-walkthroughs.md#limit-cpu-time-for-delegated-helpers) · [Saved budgets](docs/qemu-walkthroughs.md#inspect-the-budget-of-a-closed-goal) |
| 8–10 · Agents, publication and tools | The packaged kernel can run a digest-pinned, independently compiled organizer with Ollama and both MCP searches. A separate digest-pinned reviewer can inspect the original bytes at the captured base. Review and commit bind the exact staged batch, including new files. | [Pinned file organizer](docs/qemu-walkthroughs.md#run-a-pinned-file-organizer) · [Independent stager and reviewer](docs/qemu-walkthroughs.md#require-an-independent-reviewer) · [Brokered release verification](docs/qemu-walkthroughs.md#verify-brokered-publication-from-a-release-bundle) |
| 11–12 · Replay and reflexes | The broker replays recorded decisions offline. The shell can replay denial counts after goal close. A bounded watch can revoke file grants at an authorized threshold. | [Offline replay](docs/qemu-walkthroughs.md#replay-a-combined-goal-offline) · [Closed-goal replay](docs/qemu-walkthroughs.md#replay-denials-after-closing-a-goal) · [File revocation](docs/qemu-walkthroughs.md#revoke-file-access-on-a-read-budget-denial) |
| 13–14 · Persistence and recovery | Separate VirtIO block journals restore reviewed files and selected search checkpoints across boots. Shell status views show each journal's confirmed generation. The shell and `netd` can run during an automatic local pause save. The shell sleeps during durable rename commits, host checkpoint launches, checkpoint resumes and cancellations while other tasks run. Host checkpoint recovery uses receipt lookups after an abrupt stop. After a fault or missed service deadline, `netd` can restart once. A VirtIO RNG interrupt wakes recovery when the seed arrives. | [Durable rename batch](docs/qemu-walkthroughs.md#persist-two-renames-in-one-commit) · [Both journals in one boot](docs/qemu-walkthroughs.md#use-both-durable-journals-in-one-boot) · [Interrupted rename recovery](docs/qemu-walkthroughs.md#verify-abrupt-stops-during-a-durable-rename) · [Durable commit wait](docs/qemu-walkthroughs.md#verify-a-durable-commit-wait) · [Local checkpoint pause wait](docs/qemu-walkthroughs.md#verify-a-local-checkpoint-pause-disk-wait) · [Host checkpoint launch wait](docs/qemu-walkthroughs.md#verify-a-host-checkpoint-launch-disk-wait) · [Checkpoint resume wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-resume-disk-wait) · [Checkpoint cancellation wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-cancellation-disk-wait) · [Host receipt retry](docs/qemu-walkthroughs.md#verify-a-blocking-checkpoint-receipt-wait) · [Abrupt-stop recovery](docs/qemu-walkthroughs.md#verify-host-checkpoint-recovery-after-an-abrupt-stop) · [Service recovery](docs/qemu-walkthroughs.md#restart-netd-after-a-fault) |
| 15 · Native networking | `netd` serves Ethernet through TCP. Goal grants authorize HTTPS GET and MCP discovery and calls to one of four build-approved peers under Ethernet transmit and receive budgets. Agents sleep until the result is ready. The native organizer stages a rename after a local match and a successful native MCP search. | [Ethernet fixture](docs/qemu-walkthroughs.md#exchange-an-ethernet-frame-over-virtio-net) · [HTTPS result wait and budgets](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp) · [Peer selection](docs/qemu-walkthroughs.md#select-an-https-peer-per-goal) · [MCP across a Linux route](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route) · [Native organizer](docs/qemu-walkthroughs.md#run-the-organizer-with-native-mcp) |
| 16 · Information flow | Guest-only goals restrict native and brokered egress, serial output and rename publication. The boot shell controls access to protected file contents, replies and completion details. | [Guest-only goal](docs/qemu-walkthroughs.md#use-a-guest-only-goal) · [Publication denial](docs/qemu-walkthroughs.md#block-guest-only-rename-publication) · [Egress audit](docs/native-syscall-abi.md#egress-denial-audit) |
| 17 · AMD64 conformance | The QEMU PC runs the shared native policy suite under TCG and boots under KVM. Paired releases transfer protected search checkpoints and reviewed file trees in both directions. | [Native release interoperability](docs/qemu-walkthroughs.md#exchange-journals-between-native-releases) |
| 18 · Portable execution | Both native targets run integer Wasm, scoped WASI commands and a small trained classifier. QEMU records per-goal user-mode CPU charges. Physical device measurements and larger models remain open. | [Portable worker](docs/qemu-walkthroughs.md#evaluate-a-webassembly-function-in-an-external-elf) · [Wasm audit](docs/native-syscall-abi.md#webassembly-launch-audit) |

The Phase 19 research experiment distributes bounded rank trials across
disposable native machines on one host. It checks matching score digests
under RV64 TCG, AMD64 TCG and AMD64 KVM, records per-machine resource
usage and supports resuming from confirmed results.
[Native rank experiment](docs/qemu-walkthroughs.md#compare-standalone-rank-trials-across-native-machines)

Section 24 maps the file-organizer scenarios to their QEMU walkthroughs and
records the scope of each demonstration. [MVP scenario status](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#241-demonstration-scenario)
