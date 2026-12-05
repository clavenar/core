# QEMU walkthroughs

Run the build commands, Python fixtures and QEMU launchers at the Linux
prompt in the `core` repository. Enter the guest commands at `clsh>` inside
QEMU. Start each independent example with a fresh boot unless it explicitly
continues the previous one. Goal handles and ordinary RamFS changes live for one boot.
[Build and boot the kernel](../README.md#build-and-run-the-rv64-kernel)

- [Verify a bounded userspace reflex](#verify-a-bounded-userspace-reflex)
- [Run inference entirely inside a native guest](#run-inference-entirely-inside-a-native-guest)
- [Compare standalone rank trials across native machines](#compare-standalone-rank-trials-across-native-machines)
  - [Measure an approved file across native machines](#measure-an-approved-file-across-native-machines)
- [Inspect a native checkpoint without a broker](#inspect-a-native-checkpoint-without-a-broker)
- [Hand a paused search to another native machine](#hand-a-paused-search-to-another-native-machine)
  - [Keep the original writable-page ceiling](#keep-the-original-writable-page-ceiling)
- [Exchange journals between native releases](#exchange-journals-between-native-releases)
- [Run a disposable goal from a release](#run-a-disposable-goal-from-a-release)
- [Verify an offline VM snapshot](#verify-an-offline-vm-snapshot)
  - [Pass the approved file to another machine](#pass-the-approved-file-to-another-machine)
- [Limit the host resources of a Goal Machine](#limit-the-host-resources-of-a-goal-machine)
- [Review one artifact from a disposable Goal Machine](#review-one-artifact-from-a-disposable-goal-machine)
- [Boot and shell](#boot-and-shell)
  - [Launch an independently compiled ELF](#launch-an-independently-compiled-elf)
  - [Wait for UART input at the shell](#wait-for-uart-input-at-the-shell)
  - [Verify the supervisor stack guard](#verify-the-supervisor-stack-guard)
  - [Verify a user stack guard](#verify-a-user-stack-guard)
  - [Verify supervisor memory isolation](#verify-supervisor-memory-isolation)
  - [Exchange an Ethernet frame over VirtIO-net](#exchange-an-ethernet-frame-over-virtio-net)
  - [Fetch an HTTP response over native TCP](#fetch-an-http-response-over-native-tcp)
  - [Seed TCP with VirtIO RNG](#seed-tcp-with-virtio-rng)
  - [Check the guest Unix clock](#check-the-guest-unix-clock)
  - [Fetch an HTTPS response over native TCP](#fetch-an-https-response-over-native-tcp)
  - [Restart netd after a fault](#restart-netd-after-a-fault)
  - [Initialize MCP over native HTTPS](#initialize-mcp-over-native-https)
  - [Discover the MCP search tool over native HTTPS](#discover-the-mcp-search-tool-over-native-https)
  - [Call the MCP search tool over native HTTPS](#call-the-mcp-search-tool-over-native-https)
    - [Authorize one native MCP exchange](#authorize-one-native-mcp-exchange)
  - [Call MCP through an IPv4 gateway](#call-mcp-through-an-ipv4-gateway)
  - [Select an HTTPS peer per goal](#select-an-https-peer-per-goal)
    - [Exercise MCP 2026-07-28](#exercise-mcp-2026-07-28)
  - [Call MCP across a Linux route](#call-mcp-across-a-linux-route)
  - [Probe a VirtIO block device](#probe-a-virtio-block-device)
  - [Recover a VirtIO block marker after reboot](#recover-a-virtio-block-marker-after-reboot)
  - [Recover a previous journal record](#recover-a-previous-journal-record)
  - [Probe the QEMU host bridge](#probe-the-qemu-host-bridge)
- [Goals and file grants](#goals-and-file-grants)
  - [Inspect goal CPU time](#inspect-goal-cpu-time)
  - [Limit goal CPU time](#limit-goal-cpu-time)
  - [Limit CPU time for delegated helpers](#limit-cpu-time-for-delegated-helpers)
  - [Inspect the budget of a closed goal](#inspect-the-budget-of-a-closed-goal)
  - [Inspect RamFS read balances](#inspect-ramfs-read-balances)
  - [Collect a goal cancellation reason](#collect-a-goal-cancellation-reason)
  - [Preempt a busy child at the goal deadline](#preempt-a-busy-child-at-the-goal-deadline)
  - [Wait for a suspended child at the goal deadline](#wait-for-a-suspended-child-at-the-goal-deadline)
  - [Wait for a child event at the goal deadline](#wait-for-a-child-event-at-the-goal-deadline)
  - [Wake at the earliest idle deadline](#wake-at-the-earliest-idle-deadline)
  - [Watch for a reply-budget denial](#watch-for-a-reply-budget-denial)
  - [Replay a reply-budget rule](#replay-a-reply-budget-rule)
  - [Replay denials after closing a goal](#replay-denials-after-closing-a-goal)
  - [Restart a faulted goal monitor](#restart-a-faulted-goal-monitor)
  - [Keep a reviewed goal offline](#keep-a-reviewed-goal-offline)
  - [Classify a Native goal as Confidential](#classify-a-native-goal-as-confidential)
  - [Keep a Native Secret goal in RAM](#keep-a-native-secret-goal-in-ram)
  - [Use a guest-only goal](#use-a-guest-only-goal)
  - [Restrict direct serial output](#restrict-direct-serial-output)
  - [Watch for an egress denial](#watch-for-an-egress-denial)
  - [Replay an egress denial rule](#replay-an-egress-denial-rule)
  - [Block guest-only rename publication](#block-guest-only-rename-publication)
  - [Read a protected RamFS input](#read-a-protected-ramfs-input)
  - [Create a guest-only RamFS file](#create-a-guest-only-ramfs-file)
- [Requests, replies and file streams](#requests-replies-and-file-streams)
- [Delegation and read limits](#delegation-and-read-limits)
  - [Watch for a read-scope denial](#watch-for-a-read-scope-denial)
  - [Watch for a read-budget denial](#watch-for-a-read-budget-denial)
  - [Select a read-budget limit for a watch](#select-a-read-budget-limit-for-a-watch)
  - [Replay a read-budget rule](#replay-a-read-budget-rule)
  - [Replay a read-scope rule](#replay-a-read-scope-rule)
  - [Revoke file access on a read-budget denial](#revoke-file-access-on-a-read-budget-denial)
  - [Preview file revocation for a read-budget denial](#preview-file-revocation-for-a-read-budget-denial)
  - [Inspect a read-denial watch](#inspect-a-read-denial-watch)
  - [Expire a read-denial watch](#expire-a-read-denial-watch)
  - [Collect a reflex alert after a monitor fault](#collect-a-reflex-alert-after-a-monitor-fault)
  - [Restart a faulted read-denial watch](#restart-a-faulted-read-denial-watch)
- [Mock planning and registered tools](#mock-planning-and-registered-tools)
  - [Resume a local search checkpoint](#resume-a-local-search-checkpoint)
    - [Verify a local checkpoint pause disk wait](#verify-a-local-checkpoint-pause-disk-wait)
    - [Verify a checkpoint resume disk wait](#verify-a-checkpoint-resume-disk-wait)
  - [Check the checkpoint read allowance](#check-the-checkpoint-read-allowance)
  - [Compare CPU balances after checkpoint recovery](#compare-cpu-balances-after-checkpoint-recovery)
  - [Verify a checkpoint cancellation disk wait](#verify-a-checkpoint-cancellation-disk-wait)
  - [Run a host-backed mock plan](#run-a-host-backed-mock-plan)
    - [Verify a blocking host-bridge wait](#verify-a-blocking-host-bridge-wait)
  - [Run a model-backed plan](#run-a-model-backed-plan)
  - [Search a host MCP fixture](#search-a-host-mcp-fixture)
  - [Recover a host MCP search checkpoint](#recover-a-host-mcp-search-checkpoint)
    - [Verify a blocking checkpoint receipt wait](#verify-a-blocking-checkpoint-receipt-wait)
    - [Verify host checkpoint recovery after an abrupt stop](#verify-host-checkpoint-recovery-after-an-abrupt-stop)
  - [Run Ollama and both MCP searches in one goal](#run-ollama-and-both-mcp-searches-in-one-goal)
  - [Replay a combined goal offline](#replay-a-combined-goal-offline)
- [Reviewed renames](#reviewed-renames)
  - [Review a staged rename through echo](#review-a-staged-rename-through-echo)
  - [Require a supervisor review before commit](#require-a-supervisor-review-before-commit)
  - [Persist a reviewed rename](#persist-a-reviewed-rename)
  - [Persist two renames in one commit](#persist-two-renames-in-one-commit)
    - [Verify a durable rename interrupted between sectors](#verify-a-durable-rename-interrupted-between-sectors)
    - [Verify abrupt stops during a durable rename](#verify-abrupt-stops-during-a-durable-rename)
    - [Use both durable journals in one boot](#use-both-durable-journals-in-one-boot)
    - [Verify a durable commit wait](#verify-a-durable-commit-wait)
  - [Persist four files across rename goals](#persist-four-files-across-rename-goals)
  - [Persist a reviewed workspace rename](#persist-a-reviewed-workspace-rename)
  - [Trace a rename commit to its reviewer](#trace-a-rename-commit-to-its-reviewer)
  - [Publish two renames in one commit](#publish-two-renames-in-one-commit)
  - [Observe a reviewed publication](#observe-a-reviewed-publication)
  - [Run the organizer with native MCP](#run-the-organizer-with-native-mcp)
- [Helper accounting and revocation](#helper-accounting-and-revocation)

## Verify a bounded userspace reflex

Use either native bundle from kernel 0.5.9 or later. From the Core root,
set `bundle` to the extracted release directory and run the standalone recipe.

```sh
out=$(mktemp -d)
host=platforms/qemu-riscv64-virt/host_bridge.py
python3 "$host" --bundle "$bundle" --standalone --lease-ms 15000 \
  --machine-dir "$out/reflex" --run-goal reflex-revoke
python3 "$host" --machine-status "$out/reflex"
```

The guest rejects four file changes outside the authorized directory.
The monitor wakes at the threshold, receives one authenticated snapshot,
and requests revocation. When the original worker resumes, its grant is
already gone and the source file still contains `original`. The receipt
reports `threshold=4`, `suppressed=3`, one wakeup and one delivered sample.

To preview the same rule, use `--goal-spec` with the following fields and a
new machine directory. The preview reports the action it would take and
leaves the staging grant available for the test worker.

```json
{"schema":1,"definition":"reflex-revoke","threshold":16,"preview":true}
```

At the guest prompt, an armed watch exposes its live counters through
`goal observe --metrics`. Use `goal observe --collect --metrics` to
include the final counters alongside the alert.

## Run inference entirely inside a native guest

The bundled `text_rank.wasm` scores two token counts with a small linear
perceptron trained from six labeled examples at build time. It returns a
positive score for greeting-heavy text, a negative score for farewell-heavy
text, and zero for a tie. The owner supplies counts from 0 to 127. The
worker loads the measured module and returns a four-byte signed integer.
The current fixture measures CPU time in the VM.

Start from a clean Core checkout with Python 3.11 or later and QEMU.
For the following AMD64 example, use a Linux host with access to `/dev/kvm`
or omit `--accel kvm` to use TCG.

```sh
out=$(mktemp -d)
bundle=$(python3 -B xtask/native_release.py --arch amd64 --bundle-dir "$out")
bridge=platforms/qemu-riscv64-virt/host_bridge.py
python3 "$bridge" --bundle "$bundle" --accel kvm --lease-ms 15000 \
  --machine-dir "$out/rank" --run-goal local-rank --standalone
python3 "$bridge" --machine-status "$out/rank"
```

The example supplies counts 4 and 1 and records score 9. The receipt includes
the result digest, instruction allowance, module bytes read, four reply bytes
and guest CPU nanoseconds. For RV64 use `--arch rv64` when building and omit
`--accel kvm`. In either guest, the VM has a serial console and boots without a NIC or host service device.
A `--goal-spec` file can choose its own counts or withhold the score.

```json
{"schema":1,"definition":"local-rank","greetings":0,"farewells":3,"fuel":32,"private":true}
```

## Compare standalone rank trials across native machines

Build or extract both native bundles. Set `rv64_bundle` and
`amd64_bundle` to their absolute directories. Use an AMD64 Linux host
with access to `/dev/kvm` for the accelerated trial. Each trial boots
without a NIC or host service device. The coordinator admits at most
eight trials and runs at most two at a time.

```sh
out=$(mktemp -d)
python3 - "$rv64_bundle" "$amd64_bundle" > "$out/plan.json" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys

rv64, amd64 = map(Path, sys.argv[1:])
selections = [
    ("rv64", "tcg", rv64, [4, 1]),
    ("amd64", "tcg", amd64, [4, 1]),
    ("amd64", "kvm", amd64, [4, 1]),
]
trials = [
    {"name": f"{arch}-{accel}", "arch": arch, "accel": accel, "counts": counts,
     "bundle_sha256": sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest()}
    for arch, accel, bundle, counts in selections
]
print(json.dumps({"version": 1, "trials": trials}))
PY
systemd-run --user --wait --pipe --collect \
  -p Delegate=yes -p DelegateSubgroup=manager \
  /usr/bin/python3 -B "$PWD/xtask/rank_experiment.py" "$out/plan.json" \
  --rv64-bundle "$rv64_bundle" --amd64-bundle "$amd64_bundle" \
  --output "$out/results" --workers 2 --resources
```

All three trials should return score 9 with the same digest. The report
records guest CPU time and Linux cgroup counters for each machine, as
well as elapsed wall time. These measurements cover the same input and
module under three configurations on one host. Use `--resume` with the
same plan and resource mode after an interrupted coordinator. It reuses
completed machine receipts and starts trials whose directories are absent.
The printed report digest can verify the retained results file using
`--verify-report "$out/results/report.json" --report-sha256 "$digest"`
instead of the output and execution options.

For a version 1 RV64 trial on the emulated HiFive Unleashed, add
`"board": "sifive_u"` to its trial object. The default RV64 trial uses
QEMU `virt`. Use the same RV64 bundle and counts for both trials to
compare their results and resource measurements. The report retains the
selected board alongside each machine record's digest.

To confirm the original machine records as well as a saved report,
specify the approved bundles and add `--verify-records "$out/results"`.
The verifier reconstructs each trial from the saved machine record and
checks the board, boot inputs, workload result and resource measurements.

### Run independent rank shards

Add the approved `module_sha256` for `text_rank.wasm` to the plan JSON.
Each operator uses the same plan bytes and runs a distinct shard index
with `--shard INDEX TOTAL`. The placement follows plan order. Trial
indices 0 and 2 go to shard 0 when there are two shards. Each worker
host needs only the bundles used by its assigned trials.

Pass the saved `report.json` and its printed digest from each host to
the coordinator. The coordinator can merge both shards without QEMU
or access to the guest disks.

```sh
python3 -B xtask/rank_experiment.py "$out/plan.json" \
  --merge-report "$shard0/report.json" "$shard0_digest" \
  --merge-report "$shard1/report.json" "$shard1_digest" \
  --merge-output "$out/merged"
```

The merged receipt covers each planned trial once and records both
source report digests. The coordinator checks identical results for
matching inputs. The operator supplies the trusted report digests.
Verification of the saved merge needs the same plan and the merged
report digest.

### Measure an approved file across native machines

File plans run the packaged `text_words.wasm` module on one approved
file of up to 40 bytes. Pin its digest in `module_sha256` and omit
`counts` from each trial. The `input` object identifies `guest_path`,
the approved image's `tree_sha256` and the file's `sha256`. Trials boot
offline and attach the journal read-only. [Restore and approve a tree](#back-up-and-recover-an-approved-native-tree)

A version 3 plan also requires `input.backup_sha256`, `resources` set to
`true` and a `boot` object in every trial with `kernel_sha256` and
`initrd_sha256`. Use the kernel and `portable.cpio` entries from each
approved `SHA256SUMS` manifest. All trials on one architecture use the
same release and boot pins. Run the plan in a delegated cgroup v2 service.
The `boot` object can also contain `qemu_sha256` for the approved
QEMU executable. Workers check that pin before starting a VM. Rank
reports and shard verification retain the confirmed digest.
RV64 trials can also pin `opensbi_sha256` in the same object. Supply
the corresponding file with `--opensbi-firmware PATH` on the worker
command that runs those trials.

Set `plan` to the JSON file, `approved_tree` to the approved restore
directory and `results` to a new directory. Use the same `rv64_bundle`
and `amd64_bundle` variables as in the rank example above.

```sh
systemd-run --user --wait --pipe --collect --same-dir \
  -p Delegate=yes -p DelegateSubgroup=manager \
  python3 -B xtask/rank_experiment.py "$plan" \
  --rv64-bundle "$rv64_bundle" --amd64-bundle "$amd64_bundle" \
  --tree-from-machine "$approved_tree" --output "$results" --workers 2
```

The report retains the word count, machine record digest, guest CPU
charge, monotonic lease duration and cgroup counters for each trial.
Repeating a platform adds minima and maxima for guest CPU, lease
duration and cgroup CPU. The firmware deployment check runs two trials per
platform, with each platform assigned to its own executor.

Store the printed `report_sha256` as `report_pin`. Use it to verify the
report, the approved file and the exact local machine records.

```sh
python3 -B xtask/rank_experiment.py "$plan" \
  --verify-report "$results/report.json" --report-sha256 "$report_pin" \
  --tree-from-machine "$approved_tree" --verify-records "$results"
```

For a merged report, repeat `--verify-records` with each original shard
directory. A new approval of the same archive can verify the report or
resume a shard while retaining its confirmed machine receipts. Version 2
plans support an optional archive pin and delegate cgroup measurements
through `--resources`. Their reports can be checked with `--verify-report`
and `--tree-from-machine`.

### Transfer measured shard results

Version 4 plans assign each trial to an `executor`, such as `rv64-tcg` or
`amd64-kvm`. Use `--executor NAME` for execution, report verification and
export. Each worker supplies the bundles for its assigned trials. The
coordinator checks the executor label against the approved plan and
orders packages by executor name.

Executors can pin their own QEMU executable and RV64 OpenSBI binary.
Trials for the same executor and architecture use the same runtime pins.
Across executors, trials on one architecture share the release, kernel
and initrd pins. This lets two workers compare the same command using
approved QEMU builds on different Linux hosts. Timing ranges identify the
runtime pins when one platform and boot medium use multiple builds.

For a version 3 plan, select the worker's partition with `--shard INDEX TOTAL`.
For shard 0 of two, set `results` to its output directory and `report_pin`
to its printed `report_sha256`. Export the exact report and machine records
as one package.

```sh
python3 -B xtask/rank_experiment.py "$plan" --shard 0 2 \
  --tree-from-machine "$approved_tree" \
  --verify-report "$results/report.json" --report-sha256 "$report_pin" \
  --verify-records "$results" --export-shard shard-0.json
```

Repeat for shard 1 and transfer the two packages with their printed
`shard_sha256` pins. On the coordinator, restore and approve the same
pinned archive in `coordinator_tree`. Set `shard0_pin` and `shard1_pin`
to the approved package digests and choose a new `merged` directory.
[Restore and approve a tree](#back-up-and-recover-an-approved-native-tree)

```sh
python3 -B xtask/rank_experiment.py "$plan" \
  --tree-from-machine "$coordinator_tree" \
  --merge-shard shard-0.json "$shard0_pin" \
  --merge-shard shard-1.json "$shard1_pin" --merge-output "$merged"
```

The coordinator checks each package, reconstructs the trial results from
the measured records, and matches them against its recovered file and
the plan's boot pins. The merged report keeps the package and report
digests in shard order.

Version 5 also binds each executor to a distinct Ed25519 public key in
the plan's `executor_keys` object. Use the executor name as the key and
the first two fields of its OpenSSH public key as the value. With
`ssh-keygen` available, export using `--executor NAME` and add
`--signing-key PATH` for the executor's key. On the coordinator, the
same `--merge-shard` command verifies each signature against the key
approved in the plan. [OpenSSH signing and verification](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS)

Use the optional `executor_hosts` object to pin a Linux distribution for
each signed executor. For example, assign `{"id":"debian","version_id":"13"}`
to the executor named `debian`. Each worker checks its distribution before
launching trials and signs the measured host information with its shard.
Offline review checks every shard against its assigned distribution and
retains the reported host information in the merged report.

For an experiment tied to separate Linux boots, add `boot_id_sha256` to
every executor host entry and sign the plan. On each executor, measure it
with `sha256sum /proc/sys/kernel/random/boot_id`. Each executor must have a
distinct digest. The runner checks it before booting a goal and includes it
in the signed shard. A reboot requires a new plan for the new boot digest.

To authenticate the plan itself, the coordinator signs the exact JSON
bytes with an Ed25519 key. Set `coordinator_signing_key` to its private
key and sign after finalizing the trials and executor keys.

```sh
ssh-keygen -Y sign -f "$coordinator_signing_key" -n rank-plan-v1@clavenar.com "$plan"
```

Give workers and reviewers the plan and its adjacent `.sig` file. They
use a separately approved coordinator public key with
`--coordinator-key PATH` on execution, resume, export, merge and review
commands. The launcher checks the signature before it admits any trial.
The reports retain the verified public key's SHA-256, so reviewing a
signed-plan report also requires the coordinator key.

`--merge-output` retains the exact packages alongside `report.json`.
Transfer the directory and the printed `report_sha256` to the reviewer.
On the review host, approve a restore of the pinned input archive and
set `merged_pin` to the approved digest of the merged report.

```sh
python3 -B xtask/rank_experiment.py "$plan" \
  --verify-report "$merged/report.json" --report-sha256 "$merged_pin" \
  --tree-from-machine "$coordinator_tree" --verify-packages
```

The reviewer checks the package pins and signatures, reconstructs the
report from the machine records, and checks its exact bytes against the
approved report.

To run a signed plan from qualified release archives, add
`qualification_report_sha256`, `release_archive_sha256`,
`release_archive_bytes` and `release_publisher_key_sha256` to each trial's
`boot` object. Use one deployment report for the entire plan and take the
archive and publisher measurements from the report for the trial's architecture.
Pass the compressed archive to `--rv64-bundle` or `--amd64-bundle` and give
each executor the same report with `--qualification FILE`,
`--qualification-publisher-key PUBLIC_KEY` and
`--bundle-publisher-key PUBLIC_KEY`. The launcher verifies the original
archive before boot. Shard review checks the recorded archive identity
against the plan.

Run the `Distributed native rank verification` GitHub workflow with a
successful `Paired deployment checks` run ID that includes the packaged
WASI file command. It admits a separate Linux runner and Ed25519 key for
each of RV64 TCG and AMD64 KVM. Review checks the compressed release,
emulator, boot identity, import observations and exact reply from each
runner. The `ranked-deployment` artifact includes the signed plan, both
shards and the verified reply. Rerun all jobs to enroll the replacement
boots after a failed attempt.

### Compare a packaged WASI command in signed shards

A signed trial can pin `qemu_cpu_sha256` in its `boot` object together
with `qemu_sha256`. For RV64 `virt`, set `rv64_vector_bits` to 128 or
256 to run with V enabled. Use each CPU's measured digest for the
corresponding trial. Offline review checks the same pins in the signed
machine records and reports CPU configurations separately in repeat measurements.

Use plan version 6 with native bundles containing the same approved WASI
command. Keep the module digest, executor keys, trial boot pins and
delegated resources from version 5. Replace the top-level `input` field
with `command`. It requires `expected_result_sha256` for the four-byte
WASI status followed by stdout. You can also supply `arguments`, `fuel`
and `reply_bytes`. If the bundles include sealed stdin, put its `sha256`
and `bytes` in `command.input`.
Use `command.expected_imports_sha256` to approve the exact sorted JSON
import list with its trailing newline. Executors check that their release
supports import approval before boot. The coordinator compares the
confirmed guest digest with the signed plan when it reviews the shards.
Set `command.require_import_inspection` to `true` to require a separate
inspection for every trial. Each executor needs a release that advertises
the import digest probe. Signed shards retain the inspected digest and
the coordinator checks it against the plan before merging the results.

To run a sample already in both boot archives, set
`command.packaged_sample` to `linear_score` or `float_score` and pin
that sample's module and input. For `float_score` use `"fuel":2047`
and the digest of `pack("<If", 0, 22.0)` as the expected reply.
The trial receipt names the sample and records the stock initrd digest.

Execute, export and merge using the same signed shard commands. The bundles
carry the module and stdin, so omit `--tree-from-machine`. The merged
report binds each trial to the command specification and records its
status, reply digest and resource measurements. A reviewer can reconstruct
the merged report from the signed packages using `--verify-packages`.

For RV64 U-Boot trials, include the volume, U-Boot ELF and flat kernel
Image digests in each trial's `boot` object under `uboot_volume_sha256`,
`uboot_code_sha256` and `uboot_kernel_image_sha256`. Use the RV64 bundle
with the approved `--uboot-media` and pass `--uboot-firmware PATH` on
the worker. The signed packages retain the confirmed firmware and volume
measurements.
For a HiFive Unleashed SD trial, also set `"board": "sifive_u"` on the
trial and supply the board's S-mode U-Boot ELF. A worker can use
`--rv64-qemu-executable PATH` or `--amd64-qemu-executable PATH` with the
corresponding `qemu_sha256` in the plan. The repeated SD measurements
identify the boot medium as `uboot-extlinux-sd`.
[HiFive Unleashed SD launch](../README.md#boot-the-emulated-sifive-hifive-unleashed)
You can compare that boot with a direct ELF trial using the same bundle,
QEMU and OpenSBI pins. Give the direct trial just those base boot pins.

To measure the complete HiFive Unleashed boot chain, use the bundle built
with `--unleashed-spl` and `--unleashed-fit`. Keep `"board": "sifive_u"` on
the trial and set `unleashed_sd_sha256`, `unleashed_spl_sha256`,
`unleashed_fit_sha256` and `unleashed_kernel_image_sha256` in its `boot`
object. Read the first three digests from `unleashed_sd` in the bundle
manifest and the kernel Image digest from `uboot_media`. If `unleashed_sd`
in the release declares `tcg_thread: single`, include
`"unleashed_tcg_thread": "single"` in the trial's `boot` object. The
firmware receipt confirms the same setting. Pin the QEMU executable for
each executor. The packaged SD trial gets its firmware from
the bundle. An executor can compare it with a VirtIO U-Boot trial using the
same release and QEMU, and pass external OpenSBI and U-Boot only for that
VirtIO trial. The offline report identifies the full chain as `unleashed-sd`.
[Build the SD bundle](../README.md#assemble-a-hifive-unleashed-sd-image)

A full SD trial can use the card file as stdin. Add `unleashed_input_sha256`
to its `boot` object and use the same digest and byte count in the plan's
`command.input`. A trial using initramfs stdin needs identical input bytes
in its approved command. The reviewer checks the worker's input audit for
both paths and the kernel's boot measurement for the SD input. Timing
ranges retain the input source, and the comparison covers one command and
one input across the trials.

With Core 0.11.42, add `"unleashed_gem_loopback": true` to an SD trial's
`boot` object and use a bundle built with `--unleashed-gem-loopback`. Each
signed shard retains the guest's frame count, byte count and elapsed time.
Offline review checks that measurement against the exact machine record.
Repeated trials report the timing range under `gem_loopback_ns`.

For AMD64 UEFI trials, use the bundle built with `--uefi-media`. Set
`uefi_medium` to `optical` or `usb` in the trial's `boot` object and set
`uefi_image_sha256`, `uefi_code_sha256` and `uefi_vars_sha256` to the
release image and OVMF digests. Pass `--uefi-code PATH --uefi-vars PATH`
when executing the selected shard. The runner checks both files before
launch and retains the measured EFI loader digest in the signed package.
Direct, optical and USB trials can share the same AMD64 bundle. When a
plan uses several boot media for a platform, each timing range identifies
its boot medium. Each executor can pin its own firmware and variable
template for that release image. Timing ranges identify firmware pins
when they vary between executors using the same medium.

For an AMD64 microVM trial, set `"board": "microvm"` and add
`qboot_code_sha256` alongside `qemu_sha256` in its `boot` object. Pass
`--qboot-firmware PATH` to the executor. The signed report checks the ROM
from the managed launch receipt and reports microVM timing separately
from the PC profile.

For a signed Firecracker trial, select AMD64 KVM and add
`firecracker_sha256` to its `boot` object. Pass the approved coordinator
key and `--firecracker-executable PATH` to the executor. Firecracker and
QEMU trials can use the same release and workload. The merged report
confirms each launch's executable measurement and lists the timing ranges
by boot profile.

Plan version 7 runs an external module with a stock bundle that contains
the measured `portable-worker.elf`. Keep the version 6 command and add
`derived_initrd_sha256` to each trial's `boot` object. To measure that
archive, run this from Core with the approved bundle, module and stdin
paths and their SHA-256 values.

```sh
PYTHONPATH="$PWD/platforms/qemu-riscv64-virt" python3 -B - \
  "$bundle" "$bundle_pin" "$module" "$module_pin" "$input" "$input_pin" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys
from boot_bundle import boot_bundle, command_boot_archive

bundle, bundle_pin, module, module_pin, input_file, input_pin = sys.argv[1:]
release = boot_bundle(Path(bundle), bundle_pin, verify_files=True)
archive, _ = command_boot_archive(release, Path(module), module_pin, Path(input_file), input_pin)
print(sha256(archive).hexdigest())
PY
```

For a command without stdin, pass `None, None` for the final two
arguments to `command_boot_archive`. Add `--wasi-command "$module"`
and, when applicable, `--wasi-stdin-file "$input"` to the execution
command. The signed plan supplies the digests. Both merge and offline
review verify the actual initrd measurement from the retained receipts.

For a preopened file archive, include `"format": "newc"` alongside its
digest and size in `command.input`. A version 6 plan uses the archive
from an approved packaged command. For an external version 7 or 9
command, calculate the derived initrd with `preopened_files=True` and
execute with `--wasi-files "$input"`. Each accepted trial records
`input_format: newc` from the measured execution. Merge and offline
review check it against the coordinator's signed plan.

After approving the merged report's SHA-256, recover its verified reply
to a file. Use the same coordinator public key and keep the signed
shard packages next to the report.

```sh
python3 -B xtask/rank_experiment.py "$plan" \
  --coordinator-key "$coordinator_key" --verify-packages \
  --verify-report "$merged/report.json" --report-sha256 "$merged_pin" \
  --export-wasi-result "$reply"
```

The file contains the four-byte little-endian WASI status followed by
stdout. The command prints its `wasi_result` digest and length after
checking the signatures and confirming the same bytes in every receipt.
Use those values in a second plan's `command.input` and supply the file
with `--wasi-stdin-file "$reply"` when executing a version 7 plan.

A version 8 plan can recover the input directly from the signed evidence.
Keep the version 7 fields and add `command.upstream` with `plan_sha256`,
`report_sha256` and `coordinator_key_sha256` from the approved producer run.
Keep `command.input` pinned to the producer's reply digest and length.
Sign the downstream plan and give workers the producer plan and its
signature, the merged report with its adjacent shard packages, and the
approved producer coordinator public key.

Add the following option to execution, shard export, merge and review.

```sh
--wasi-input-approval "$producer_plan" "$producer_report" "$producer_key"
```

The worker verifies the producer evidence and leases the recovered reply
as sealed stdin. The downstream report retains the three upstream pins.
Execution uses `--wasi-command` with the downstream module, and the derived
boot archive covers the bytes recovered from the approved report.

A version 9 plan discovers the result by comparing signed replies. Omit
`expected_result_sha256` and sign the plan with the coordinator key.
It accepts the same external module, independent stdin and optional
upstream approval. Every trial must return the same status and stdout
for the coordinator to produce a merged report. Approve that report
before exporting its reply or using it as another trial's input.

A version 10 plan splits a quantized classifier's feature file across
signed trials. In `command`, approve the `newc` archive, give the model
and feature paths as `arguments`, and require import inspection. Set
`expected_batch_sha256` to the hash of one four-byte success status
followed by every row's three little-endian class scores. Each trial
includes a `window` with its zero-based `first` row, `count` from one
through five and `result_sha256` for the status and scores of those rows.
List windows in consecutive order starting at zero. A plan for twelve
rows can use windows `(0, 5)`, `(5, 5)` and `(10, 2)`.

Run the trials with the same signed-plan commands and supply the module
and archive with `--wasi-command` and `--wasi-files`. To run the module
and archive installed in both qualified bundles, set `"packaged":true`
in `command` and pass the pinned bundles. The merged report's
`wasi_batch_result` records the ordered result's digest, byte count and
row count. Use `--verify-packages` and `--export-wasi-result` with the
approved report to reconstruct and export the complete result from the
retained shard packages.

A version 11 plan derives the result of a new feature batch from signed
replicas. Use the same approved archive and paths. Each `window` carries
`first` and `count`. Group at least two trials for each window together,
assign each replica to a distinct executor, and list the groups in row
order starting at zero. The coordinator compares the bytes from every
replica and records one result per window in the combined reply. Offline
export repeats those comparisons from the retained signed packages.

If an unfinished shard has an interrupted trial, repeat its execution
command with the same plan, bundle pins and output directory. Add
`--resume --retry-trial "$trial_name"`. The retry uses a fresh offline
lease after the previous cgroup has been released. The worker keeps the
previous machine directory under `.attempts/` and reuses confirmed results
from the other trials. The completed report covers the confirmed runs.

## Inspect a native checkpoint without a broker

From the Core root, set `bundle` to an extracted native release bundle.
Set `checkpoint` to a saved local checkpoint image, then attach it read-only
and open the guest shell.

```sh
python3 platforms/qemu-riscv64-virt/host_bridge.py --bundle "$bundle" \
  --standalone --checkpoint-disk "$checkpoint" --checkpoint-read-only
```

At `clsh>`, run `agent status`. The checkpoint reports
`journal_writes=unavailable`. The launcher accepts regular local checkpoint
images with the `CLVCHK01` header and a size from 1,536 bytes to 1 MiB in
512-byte sectors. [Recover a brokered checkpoint](#recover-a-host-mcp-search-checkpoint)

## Hand a paused search to another native machine

Run these commands from the Core root. Set `from_bundle` and `to_bundle`
to the extracted RV64 and AMD64 release directories. The two targets can
also be reversed. The host owner must have a private local directory for
the saved state. A machine lease is measured in milliseconds.

```sh
out=$(mktemp -d)
host=platforms/qemu-riscv64-virt/host_bridge.py
python3 "$host" --bundle "$from_bundle" --standalone --lease-ms 15000 \
  --machine-dir "$out/producer" --scratch-checkpoint --retain-checkpoint --run-goal pause-search
digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkpoint"]["sha256"])' "$out/producer/machine.json")
python3 "$host" --bundle "$to_bundle" --standalone --lease-ms 15000 \
  --machine-dir "$out/inspection" --checkpoint-from-machine "$out/producer" \
  --checkpoint-sha256 "$digest" --run-goal inspect-search
python3 "$host" --bundle "$to_bundle" --standalone --lease-ms 15000 \
  --machine-dir "$out/consumer" --checkpoint-from-machine "$out/producer" \
  --checkpoint-sha256 "$digest" --run-goal resume-search
python3 "$host" --machine-status "$out/consumer"
```

The consumer confirms generation two, phase `completed` and disposition
`discarded`. The protected reply stays off the host console and out of the
JSON receipt. The source disk holds guest state, including protected bytes,
in the trusted host owner's private directory. The explicit retention grant
lasts until the owner removes it with `--cancel-machine "$out/producer"`.

Inspection leaves the single recovery claim available. To cancel the work,
choose `cancel-search` when creating the consumer. Its generation-two
receipt records `cancelled`. A resume or cancellation reserves the source
before boot. If the consumer crashes after admission the claim remains spent.

Once the consumer exits, record its disposition on the producer.

```sh
python3 -B "$host" --reconcile-checkpoint "$out/producer" \
  --consumer-machine "$out/consumer" --checkpoint-sha256 "$digest"
```

Look for `checkpoint.completion`. A confirmed receipt includes the settled
generation and CRC-32. A consumer that loses its lease before confirmation
records an unconfirmed outcome. The producer's claim remains spent in
either case. Revoking the retained disk preserves the claim and its
recorded disposition for inspection with `--machine-status`.

### Keep the original writable-page ceiling

The `pause-search` specification accepts a whole-goal writable-page
ceiling with kernel 0.11.273 or later. Core 0.11.280 also accepts a shared
helper ceiling with kernel 0.11.279 or later at each end. Either ceiling
can be selected independently. Run the following with pinned bundles
and fresh machine directories.

```sh
out=$(mktemp -d)
host=platforms/qemu-riscv64-virt/host_bridge.py
from_pin=$(sha256sum "$from_bundle/SHA256SUMS" | cut -d ' ' -f 1)
to_pin=$(sha256sum "$to_bundle/SHA256SUMS" | cut -d ' ' -f 1)
printf '%s\n' '{"schema":1,"definition":"pause-search","writable_page_limit":512,"helper_writable_page_limit":256}' >"$out/pause.json"
goal_pin=$(sha256sum "$out/pause.json" | cut -d ' ' -f 1)

python3 -B "$host" --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/producer" \
  --scratch-checkpoint --retain-checkpoint --goal-spec "$out/pause.json" --goal-sha256 "$goal_pin"
digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkpoint"]["sha256"])' "$out/producer/machine.json")

python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/consumer" \
  --checkpoint-from-machine "$out/producer" --checkpoint-sha256 "$digest" --run-goal resume-search
```

The consumer's `goal` and `checkpoint_completion` report
`writable_page_limit` as `512` and `helper_writable_page_limit` as `256`.
The launcher verifies both against the retained pause and the resumed
guest's budget. The paired Confidential recovery check requires the
same values in the source, inspection and terminal receipts. A bundle
must support the recorded ceilings before it can take the recovery claim.

## Back up and recover an approved native tree

Build or extract an RV64 bundle and an AMD64 bundle. Set `from_bundle`
and `to_bundle` to those directories. Either architecture can produce the
snapshot. Run these commands from the Core root on a host with both QEMU
emulators installed.

```sh
out=$(mktemp -d)
host=platforms/qemu-riscv64-virt/host_bridge.py
from_pin=$(sha256sum "$from_bundle/SHA256SUMS" | cut -d ' ' -f 1)
to_pin=$(sha256sum "$to_bundle/SHA256SUMS" | cut -d ' ' -f 1)

python3 -B "$host" --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/producer" \
  --run-goal publish-note --retain-tree
tree_pin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tree"]["sha256"])' "$out/producer/machine.json")

python3 -B "$host" --tree-inventory "$out/producer" --tree-sha256 "$tree_pin"
python3 -B "$host" --approve-tree "$out/producer" --tree-sha256 "$tree_pin"
receipt=$(python3 -B "$host" --backup-tree "$out/producer" \
  --tree-sha256 "$tree_pin" --output "$out/tree-backup.json")
backup_pin=$(printf '%s' "$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["backup_sha256"])')
```

The inventory prints the paths as hexadecimal bytes plus file lengths and
SHA-256 digests. The approval authorizes the full snapshot including
both journal slots. Store the backup and its exact digest in a private
location. The backup contains file contents. Hold on to the digest
through a trusted channel when moving the backup to another host.

Run the following on the recovery host. Set `out` and `backup_pin` if
you moved the backup there, along with `host`, `to_bundle` and `to_pin`.

```sh
receipt=$(python3 -B "$host" --verify-tree-backup "$out/tree-backup.json" --backup-sha256 "$backup_pin")
tree_pin=$(printf '%s' "$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tree"]["sha256"])')
python3 -B "$host" --restore-tree-backup "$out/tree-backup.json" --backup-sha256 "$backup_pin" \
  --machine-dir "$out/restored"
python3 -B "$host" --approve-tree "$out/restored" --tree-sha256 "$tree_pin"

python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/inspection" \
  --run-goal inspect-tree --tree-from-machine "$out/restored" --tree-sha256 "$tree_pin"
python3 -B "$host" --machine-status "$out/inspection"
```

The restore enters `pending` owner review. The read-only guest checks
the recovered revision and batch digest. The final machine record shows
`storage.state` as `unchanged` and names the admitted snapshot in
`input_tree`.

To publish a successor, use a fresh machine directory and change
`--run-goal inspect-tree` to
`--run-goal rename-input --rename-tree-path /work/note.txt --retain-tree`.
The guest commits `/work/final.txt` at generation two, preserves the
restored copy, and returns a new candidate for owner review. You can set
`--tree-review-ms` when retaining or restoring a tree to limit the time
available for that approval. `--cancel-machine` revokes the private
retained copy.

## Use the eight-file native journal

Select a native release with `ramfs-extended.img` in its checksum manifest.
For a fresh managed tree, add `--extended-tree` to the `publish-note`
launch in the previous walkthrough. The regular image retains up to four
files. The extended image retains up to eight 256-byte files. Both
formats retain up to four mutable directories and two generations.

The following commands upgrade the approved producer from the previous
walkthrough. The upgrade keeps both committed generations and produces
a new image digest for the new layout. Review the upgraded copy before
giving it to a guest.

```sh
upgraded=$(python3 -B "$host" --upgrade-tree "$out/producer" --tree-sha256 "$tree_pin" \
  --machine-dir "$out/upgraded")
extended_pin=$(printf '%s' "$upgraded" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tree"]["sha256"])')
python3 -B "$host" --tree-inventory "$out/upgraded" --tree-sha256 "$extended_pin"
python3 -B "$host" --approve-tree "$out/upgraded" --tree-sha256 "$extended_pin"
python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/extended-inspection" \
  --run-goal inspect-tree --tree-from-machine "$out/upgraded" --tree-sha256 "$extended_pin"
python3 -B "$host" --machine-status "$out/extended-inspection"
```

Look for `input_tree.format` equal to `extended-tree` and
`storage.state` equal to `unchanged`. The owner can keep using or export
the original approved image.

## Replace or delete a reviewed file

Use the approved producer and pinned release from the tree backup
walkthrough. The replacement goal updates the selected file to
`updated` and returns a candidate for owner review.

```sh
python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/replacement" \
  --run-goal replace-input --tree-from-machine "$out/producer" --tree-sha256 "$tree_pin" \
  --tree-file /work/note.txt --retain-tree
python3 -B "$host" --machine-status "$out/replacement"
replacement_pin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tree"]["sha256"])' "$out/replacement/machine.json")
python3 -B "$host" --approve-tree "$out/replacement" --tree-sha256 "$replacement_pin"

python3 -B "$host" --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/deletion" \
  --run-goal delete-input --tree-from-machine "$out/replacement" --tree-sha256 "$replacement_pin" \
  --tree-file /work/note.txt --retain-tree
deletion_pin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tree"]["sha256"])' "$out/deletion/machine.json")
python3 -B "$host" --tree-inventory "$out/deletion" --tree-sha256 "$deletion_pin"
```

The replacement records the original and new file hashes under
`goal.file_update` and preserves the original tree. The deletion's
generation-three candidate retains the `/work` directory. Its
inventory shows zero files. Give it a new owner approval before
handing it to a guest.

For a selected file under `/work`, add `--tree-file PATH` and
`--artifact-sha256 HASH` to `--export-tree`. This exports the file bytes
and prints a JSON receipt. Save the receipt to use it with Hosted's
`goal grant-input --native-tree-receipt FILE`. On a restored tree, the
receipt identifies the original machine, the pinned backup and the
machine that received the latest owner approval.

## Recover an earlier committed tree

Use a pinned tree backup that retains both journal slots. Set `archive`
and `backup_pin` to its path and SHA-256. The verified inventory shows the
earlier generation under `previous`. The `changes` field in tree inventory
and backup verification lists file and directory changes between the two
generations. File rows include the relevant byte counts and SHA-256
digests. A rename appears as deletion at the source and creation at the
destination. Restore the earlier generation to a new owner review and
approve the SHA-256 of the resulting one-slot tree.

```sh
inventory=$(python3 -B "$host" --verify-tree-backup "$archive" --backup-sha256 "$backup_pin")
earlier=$(printf '%s' "$inventory" | python3 -c 'import json,sys; print(json.load(sys.stdin)["previous"]["generation"])')
receipt=$(python3 -B "$host" --restore-tree-backup "$archive" --backup-sha256 "$backup_pin" \
  --tree-generation "$earlier" --machine-dir "$out/earlier")
earlier_pin=$(printf '%s' "$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tree"]["sha256"])')
python3 -B "$host" --approve-tree "$out/earlier" --tree-sha256 "$earlier_pin"
```

The receipt identifies the pinned backup and the selected generation.
Use the approved copy for read-only inspection or as the base for a new
reviewed update.

## Restore one file as a reviewed update

To restore the previous contents of `/work/note.txt` on an approved
replacement tree, use `restore_generation` in the existing
`replace-input` goal. The goal reads the saved bytes from the earlier
slot and stages them against the current tree. The following example
uses the `replacement` machine from [Replace or delete a reviewed file](#replace-or-delete-a-reviewed-file).

```sh
inventory=$(python3 -B "$host" --tree-inventory "$out/replacement" --tree-sha256 "$replacement_pin")
earlier=$(printf '%s' "$inventory" | python3 -c 'import json,sys; print(json.load(sys.stdin)["previous"]["generation"])')
current_file=$(printf '%s' "$inventory" | python3 -c 'import json,sys; print(next(f["sha256"] for f in json.load(sys.stdin)["files"] if f["path_hex"] == b"/work/note.txt".hex()))')
cat > "$out/restore-file.json" <<EOF
{"schema":1,"definition":"replace-input","source":"/work/note.txt","input_sha256":"$current_file","restore_generation":$earlier}
EOF
python3 -B "$host" --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --lease-ms 15000 --machine-dir "$out/restored-file" \
  --goal-spec "$out/restore-file.json" --tree-from-machine "$out/replacement" \
  --tree-sha256 "$replacement_pin" --tree-file /work/note.txt --retain-tree
python3 -B "$host" --machine-status "$out/restored-file"
```

For a note removed in the latest generation, use the approved deletion
tree and a goal specification such as the one below when that tree's
earlier slot is generation 2. Use `--add-to-tree` in place of `--tree-file`.

```json
{"schema":1,"definition":"publish-note","name":"note.txt","restore_generation":2}
```

For a file deleted from an existing retained subdirectory, set
`"directory":"/work/saved"` in the same specification. The approved
current tree supplies the directory scope. A replacement uses the full
file path in `source` and `--tree-file`.

From Core 0.11.206, both forms restore up to 256 exact bytes, including
empty files. The launcher uses the text grant for short shell-safe text
and hexadecimal grants for other contents. Creation and replacement
goal specs can also give explicit `text_hex` bytes such as `"00ff0a"`.
In the guest shell, append `--hex` to `goal grant-create` or
`goal grant-file --stage-write` to decode the literal. Use `""` for an
empty value. The guest independently reviews the batch before committing
a new generation against the current base. The machine receipt records
the selected slot and file digest under `goal.file_restore`. Approve the
new tree digest before a later machine uses the result.

To undo a file creation, choose `delete-input` with the current `source`
and `input_sha256`, and set `restore_generation` to the earlier slot.
Use the approved current tree and `--tree-file` as in the replacement
example. The earlier generation must have no entry at that path. The
reviewed deletion commits a new generation and records `null` for the
historical file's byte count and hash under `goal.file_restore`.

## Apply a reviewed pair to an approved tree

Use the `update-tree` goal to stage two changes in one durable batch.
Read `--tree-inventory` to obtain the current digest of each selected
file. For example, save the following as `pair.json` with those digests.

```json
{
  "schema": 1,
  "definition": "update-tree",
  "changes": [
    {"operation": "replace", "source": "/work/left.bin", "input_sha256": "LEFT_SHA256", "text_hex": "00ff0a"},
    {"operation": "rename", "source": "/work/right.bin", "input_sha256": "RIGHT_SHA256", "destination": "right.saved"}
  ]
}
```

Use `--standalone --goal-spec pair.json` with the pinned release,
`--tree-from-machine`, `--tree-sha256`, `--retain-tree` and a new
`--machine-dir`. Each operation selects a distinct path under `/work`.
A replacement supplies `text` or `text_hex`. A rename supplies an
unused basename in the same directory. A deletion supplies the source
and its digest. Core 0.11.215 also accepts a `create` operation with an
unused absolute `destination` in a retained directory and `text` or
`text_hex`. Each creation needs a free RamFS slot during staging.

An agent stages pairs of changes to existing files using exact grants.
The trusted guest shell stages a pair that includes a creation. A
separate reviewer checks the batch digest before the guest commits.
The machine receipt records both changes under `goal.file_updates`.
Approve the resulting tree digest before using it as another machine's input.

## Roll back a reviewed pair

Use the same `update-tree` workflow with the earlier generation in
place of `changes`. The verified inventory exposes this value as
`previous.generation`.

```json
{"schema":1,"definition":"update-tree","restore_generation":2}
```

The earlier and current slots must have the same directory inventory.
The launcher derives two exact file changes from the earlier bytes.
A same-directory rename can return an unchanged file to its earlier
basename. Core 0.11.215 recreates deleted files with their earlier
bytes when their directories are retained. The guest stages the pair,
obtains a separate review and commits the previous contents as a new
generation. `goal.tree_restore`
records the earlier slot, and `goal.file_updates` records both effects.

## Transfer only the latest committed tree

A full-tree image can retain old file versions in its previous slot.
Inspect the `previous` field before handing off or backing up a snapshot.
To transfer a copy of the deletion from the previous walkthrough, approve
that exact snapshot and prune its previous slot.

```sh
python3 -B "$host" --approve-tree "$out/deletion" --tree-sha256 "$deletion_pin"
pruned=$(python3 -B "$host" --prune-tree-history "$out/deletion" \
  --tree-sha256 "$deletion_pin" --machine-dir "$out/pruned")
pruned_pin=$(printf '%s' "$pruned" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tree"]["sha256"])')
python3 -B "$host" --tree-inventory "$out/pruned" --tree-sha256 "$pruned_pin"
python3 -B "$host" --approve-tree "$out/pruned" --tree-sha256 "$pruned_pin"
```

The inventory reports `previous: null`. The current generation, file
contents and commit receipt carry over. The pruned copy has its own image
digest and owner approval. For later transfers or backups, use that
digest with the `pruned` machine directory.

## Exchange journals between native releases

From a clean Core checkout with both QEMU system emulators installed, build
the two bundles at one revision and exercise the handoff in both directions.

```sh
out=$(mktemp -d)
rv=$(python3 -B xtask/native_release.py --arch rv64 --bundle-dir "$out")
pc=$(python3 -B xtask/native_release.py --arch amd64 --bundle-dir "$out")
python3 -B tests/verify_native_pair.py "$rv" "$pc" --revision "$(git rev-parse HEAD)"
```

A committed RamFS tree can be read, extended and returned. A built-in search
can resume with its protected reply and remaining budget, or be cancelled.
A checkpoint pinned to an independent native ELF retains its exact digest.
Use `CLV_AMD64_ACCEL=kvm` on a Linux host with access to `/dev/kvm`.

## Verify an offline VM snapshot

Run the full-machine checkpoint experiment from `core` with QEMU
support for QMP file migration. It starts a single-vCPU offline guest
with a serial console and 128 MiB of RAM by default.

```sh
python3 -B tests/verify_native_snapshot.py
CLV_TEST_ARCH=amd64 python3 -B tests/verify_native_snapshot.py
CLV_TEST_ARCH=amd64 CLV_AMD64_ACCEL=kvm python3 -B tests/verify_native_snapshot.py
```

The verifier writes a RamFS marker and suspends the child of an offline
goal. It pauses the source VM, saves its state through a local QMP
socket, and terminates the source. A second VM with the same kernel and
machine settings loads the snapshot while paused. After the verifier
resumes it, the shell reads the original marker and confirms the same
suspended child and egress policy. The child then resumes and exits.
The report includes the kernel and snapshot digests, snapshot size and
host elapsed time for each transfer. It also measures the running QEMU
executable and checks the machine settings of both processes.
The source and restore processes run with QEMU's seccomp sandbox. Each
live report includes `qemu_seccomp` after checking the emulator's filters.
[QEMU seccomp options](https://www.qemu.org/docs/master/system/invocation.html)
On Linux, QEMU also exits if the snapshot verifier process dies.
Use `--qemu-sha256` to pin the executable before saving. The restore
checks the saved executable digest and starts a verified private copy.
Add `--pin-qemu-libraries` when saving to require matching shared library
bytes before loading the state. The verifier measures the mapped library
names and files through Linux procfs. Offline review reports the approved
library count and digest for a future restore.
[Linux process memory maps](https://docs.kernel.org/filesystems/proc.html)
Add `--pin-qemu-cpu` to record the QEMU CPU model and configuration digest.
The verifier measures the RV64 model's extensions and version settings,
or the AMD64 CPU's realized CPUID feature words and model details. Restore
checks the destination CPU before loading the saved state. Offline review
reports the original CPU measurement.
[QEMU Machine Protocol reference](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html)
On RV64 `virt`, save with `--rv64-vector-bits 128` or
`--rv64-vector-bits 256` to capture a guest using V. The snapshot pins
that CPU configuration. Restore launches the saved width and checks
the measurement before loading the guest state.
On RV64, use `--opensbi-firmware PATH --opensbi-sha256 SHA256` to boot
with an approved OpenSBI binary. A retained snapshot includes the firmware.
Restore verifies and boots that copy.
Use `--output PATH` to retain the verified kernel, state and manifest
in a new private directory. The report prints the retained manifest's
SHA-256 digest. The experiment removes its temporary files at exit.
Use `--output-archive PATH` to write a private compressed snapshot for
transfer. The report includes both its manifest and archive digests.
Add `--retain-qemu` to include the exact measured executable. Restore
verifies that copy before running it. The recovery host supplies the
compatible shared libraries and any firmware required by QEMU.
[QEMU file migration](https://www.qemu.org/docs/master/devel/migration/main.html#transports)

To snapshot a packaged release, pass `--bundle PATH --bundle-sha256 SHA256`.
Use the native archive or directory and its approved checksum manifest
digest. Add `--bundle-publisher-key PUBLIC_KEY` for publisher verification.
The saved snapshot includes the measured boot archive and release identity.
The installed launcher also accepts these options through its
`snapshot` command. Use `--arch amd64 --accel kvm` for AMD64 KVM.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py snapshot \
  --arch rv64 --bundle "$rv64_bundle" --bundle-sha256 "$rv64_manifest_sha256" \
  --bundle-publisher-key "$publisher_key" --output-archive "$snapshot_archive"
```

Run the same command with `--systemd-resources` from a delegated Linux
service to put both QEMU processes in one cgroup v2 domain.

```sh
systemd-run --user --pipe --wait --collect --working-directory="$PWD" \
  -p Delegate=yes -p DelegateSubgroup=manager \
  python3 -B platforms/qemu-riscv64-virt/host_bridge.py snapshot --systemd-resources \
    --arch rv64 --bundle "$rv64_bundle" --bundle-sha256 "$rv64_manifest_sha256" \
    --bundle-publisher-key "$publisher_key" --output-archive "$snapshot_archive"
```

The domain allows one logical CPU, 512 MiB of memory and 64 tasks, with
swap disabled. The report records its limits and observed resource use.
Apply the same option to a later live restore to give that QEMU process
its own domain. Live restore and offline file verification report the
original limits and resource use in `saved_resource_receipt`. A signed
snapshot restore compares that receipt with the qualification report.

Add `--wasi-sample linear_score` or `--wasi-sample float_score` to suspend
the measured worker for a packaged model. On automated restore the worker
resumes with its sealed input and the verifier checks its WASI result and
audit against the approved module, input and reply digests.
The automated restore report includes `wasi_reply` with the exit status,
hex-encoded stdout and SHA-256 of the typed reply. The verifier checks the
bytes received through the guest console against the same child's audit.
Use `--retain-wasi-reply` with a sample to finish it before saving. The
verifier recovers and collects the already queued reply from the same
child. In console mode, collect that reply with `recv external`.
To snapshot a command packaged with `xtask/native_release.py --wasi-command`,
use `--wasi-command-result-sha256 SHA256` in place of `--wasi-sample`.
Supply the digest of the expected four-byte little-endian exit status
followed by stdout. The offline goal uses the packaged module and its
sealed stdin or its preopened file archive. For a bundle built with
`--wasi-files`, the snapshot records `input_format: newc` and both
suspended and queued recovery check the archive measurements in the
child's audit. The typed reply can include a nonzero exit status.
Add `--wasi-imports-sha256 SHA256` when saving either workload to approve
its exact sorted JSON import list with the trailing newline. The verifier
checks the import audit before saving a queued reply and again when it
collects the reply after restore. The recovered `wasi_reply` includes the
confirmed `imports_sha256`.
Repeat `--wasi-arg VALUE` when the command takes arguments. The approved
snapshot records up to four arguments within 64 bytes including their
terminators. The result digest covers the reply from those arguments.
Use `--wasi-fuel` and `--wasi-reply-bytes` to set the instruction allowance
and reply capacity for that command. Recovery verifies the recorded fuel
and the bytes charged against an explicit reply limit.
Add `--tree-journal "$approved_tree" --tree-journal-sha256 "$tree_sha256"`
to attach a committed native RamFS journal. The snapshot retains the exact
journal bytes and checks the committed generation and revision before save
and after restore. Both VMs attach the journal read-only.

To save a microVM, add `--board microvm --qboot-firmware "$qboot_rom"
--qboot-sha256 "$qboot_sha256"` to the save command with an approved AMD64
bundle. The snapshot retains the ROM and records the microVM settings.
Offline verification checks the ROM digest. Live restore boots the same
machine type with the retained ROM and recovers the saved goal or reply.

To save a guest booted through AMD64 UEFI, use a release with UEFI media
and supply the OVMF code and initial variable store with their approved
digests. The verifier uses `xorriso` and `mcopy` to check the boot image.
Set `uefi_boot` to `optical` or `usb` and use `CLV_AMD64_ACCEL=kvm` for
the KVM profile.

```sh
CLV_TEST_ARCH=amd64 python3 -B tests/verify_native_snapshot.py \
  --bundle "$amd64_bundle" --bundle-sha256 "$amd64_manifest_sha256" \
  --bundle-publisher-key "$publisher_key" \
  --uefi-boot "$uefi_boot" --uefi-code "$ovmf_code" --uefi-code-sha256 "$ovmf_code_sha256" \
  --uefi-vars "$ovmf_vars" --uefi-vars-sha256 "$ovmf_vars_sha256" \
  --retain-qemu --output-archive "$snapshot_archive"
```

The archive retains the boot medium, firmware code and variable store from
the stopped guest. Restore uses the saved medium and a private copy of
that variable store. The approved initial store stays available for new boots.

For RV64 U-Boot, use a release built with `--uboot-media` and pass
`--uboot-firmware "$uboot_elf" --uboot-sha256 "$uboot_sha256"` when saving.
The guest uses 256 MiB of RAM. The snapshot retains the measured U-Boot ELF
and FAT boot volume, together with the OpenSBI binary when supplied.
The verifier uses Mtools to check the boot volume before saving.

To verify a retained directory separately, keep the original
`manifest_sha256` value and use the same architecture and accelerator
settings as the save. Put that value in `snapshot_manifest_sha256`.

```sh
python3 -B tests/verify_native_snapshot.py --restore "$snapshot_directory" \
  --manifest-sha256 "$snapshot_manifest_sha256"
```

The verifier checks the supplied digest, copies and measures the saved
kernel and VM state, and compares the new QEMU process with the measured
runtime before loading the state. It then verifies and resumes the saved
offline child.
Add `--cancel-goal` to cancel a suspended child after restore and close
its goal. The report records the child's handle and the confirmed
`requested` cancellation in `goal_cancellation`. Each restore uses its
own private copy of the snapshot.
Pass the compressed snapshot to `--restore` to recover an archive.
Add `--archive-sha256` with the recorded archive digest to approve the
exact compressed bytes before extraction.

To restore a guest from the archive produced by paired deployment
qualification, pass the signed report, its trusted public key and the
desired profile. The profile selects the architecture, accelerator and
boot medium. The verifier checks the signed archive measurements before
starting QEMU.

```sh
python3 -B tests/verify_native_snapshot.py --restore "$snapshot_collection" \
  --qualification "$signed_report" --qualification-publisher-key "$qualification_key" \
  --snapshot-profile amd64-kvm-usb
```

Add `--verify-only` to either restore command to check the retained files
on a host without QEMU. The verifier uses the recorded architecture and
accelerator for a manifest-pinned snapshot. It reports `snapshot_verified`,
the measured state and kernel digests, and the QEMU digest required for a
future restore. A fresh guest recovery still requires a normal restore.

For an automated WASI restore, add `--wasi-result` to read the verified
reply directly on stdout. Its first four bytes are the little-endian exit
status and the remaining bytes are the command's stdout.

Use `--export-wasi-result "$reply_file"` on the restore command to save
the same bytes to a private file and print the recovery receipt as JSON.
The receipt's `wasi_result` includes the file's SHA-256 and length. A retry
can reuse an existing file with the same bytes. A different file at that
path causes the export to fail.

Combine `--verify-only` and `--export-wasi-result "$reply_file"` with the
signed qualification command above to export the reply on a machine
without QEMU. The verifier measures the retained snapshot files and
checks the reply from the signed record of an earlier guest recovery.
The JSON receipt reports `wasi_reply_source` as `qualification`.

Run the restore command from an interactive terminal with `--console`
to inspect the restored guest. After the same artifact and runtime checks,
`agent status` shows the restored goal state. Use `agent resume` for a
suspended child. For a suspended WASI sample, collect the result with
`wait external` and `recv external` after resuming it.
Press Ctrl+C to stop the private VM. The retained archive stays available
for another restore and the journal remains attached read-only.

## Run a disposable goal from a release

From a clean Core checkout on a Linux AMD64 host with QEMU and access to
`/dev/kvm`, build the package and run the native agent without an interactive
console. The existing bundle verifier also runs this publication on RV64.

```sh
bundle=$(python3 -B xtask/native_release.py --arch amd64 --verify-reproducible --bundle-dir "$(mktemp -d)")
manifest=$(sha256sum "$bundle/SHA256SUMS" | cut -d' ' -f1)
machine=$(mktemp -d)/job
bridge=platforms/qemu-riscv64-virt/host_bridge.py
python3 "$bridge" --bundle "$bundle" --bundle-sha256 "$manifest" --accel kvm \
  --lease-ms 15000 --machine-dir "$machine" --run-goal publish-note
python3 "$bridge" --machine-status "$machine"
```

The boot shell grants eight bytes at `/work/note.txt`, the guest agent stages
them, and a separate guest process reviews the creation. Check the pending
candidate before authorizing host export. For a downloaded package, obtain
the expected manifest digest from the release owner.

If the guest reports an unconfirmed durable publication, `--machine-status`
shows `storage.state` as `unconfirmed` and records the attempted generation,
checksum and reviewed batch digest under `storage.attempt`. When the guest
can still report journal health, the receipt includes the failure cause.
The supervisor saves the attempted receipt before asking the guest for this
detail, so the record remains available after an interrupted lease.
The failed lease leaves the artifact unavailable.

When a managed `update-tree` reports an unconfirmed commit,
`storage.observed_tree` identifies the generation the supervisor could
verify in the private journal after the VM stopped. The receipt includes
the journal digest, revision and batch digest. It can identify the prior
generation and an invalid slot, or the complete successor whose bytes match
the reviewed pair. Reuse requires an owner-approved snapshot.

With `--retain-tree`, a failed `update-tree` lease saves a complete,
verified successor in `recovery-tree.json`. The archive contains the
approved base and the observed journal. `storage.recovery_backup.sha256`
pins the archive. Use the existing `--verify-tree-backup` and
`--restore-tree-backup` commands with that digest. The restored machine
records the unconfirmed attempt and waits for a new tree approval before
any successor or export can use it.

For a signed release, add `--bundle-publisher-key "$publisher_public_key"`
to the launch. The launcher checks the signature and the listed artifacts
before creating the machine. The lifecycle record includes the verified
publisher key digest under `release.publisher_key_sha256`.
[Build and verify a signed native release](../README.md#build-a-distributable-rv64-elf)

```sh
cat "$machine/candidate.bin"
digest=$(sha256sum "$machine/candidate.bin" | cut -d' ' -f1)
python3 "$bridge" --approve-artifact "$machine" --artifact-sha256 "$digest"
python3 "$bridge" --export-artifact "$machine" --artifact-sha256 "$digest" --output "$machine/note.txt"
```

`--run-goal private-search` runs the local tool with guest-only egress and
retains a completion receipt. `host-search` requires `--mcp-port`;
`model-search` uses `--ollama-model` and optionally `--ollama-port`. Live
goals write their SQLite ledger to the private machine directory by default.
Run `--cancel-machine "$machine"` from another terminal to revoke an active
lease. An unresolved provider request retains its reservation in the ledger.

### Pass the approved file to another machine

In the same terminal, start a fresh guest with the producer's approved file.
Its agent renames the file to `/work/final.txt`. A separate guest reviewer
confirms the batch before commit. The resulting candidate has its own owner
decision and a 60-second review window.

```sh
consumer=$(mktemp -d)/job
python3 "$bridge" --bundle "$bundle" --bundle-sha256 "$manifest" --accel kvm \
  --lease-ms 15000 --machine-dir "$consumer" --run-goal rename-input \
  --input-from-machine "$machine" --input-sha256 "$digest" --review-ms 60000
python3 "$bridge" --machine-status "$consumer"
python3 "$bridge" --cancel-machine "$consumer"
```

The consumer receipt identifies its producer and the original guest batch.
Cancellation removes a pending candidate. After the review window elapses,
an owner operation records expiry and removes the candidate. The producer's
approval continues to authorize its original file.

## Limit the host resources of a Goal Machine

From the Core directory on a Linux host with cgroup v2, a systemd user
manager supporting `DelegateSubgroup`, and an AMD64 release bundle, run the
broker and VM under a single CPU, memory and task allowance.

```sh
machine=$(mktemp -d)/job
systemd-run --user --wait --pipe --collect -p Delegate=yes -p DelegateSubgroup=manager \
  --working-directory="$PWD" python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --bundle "$bundle" --accel kvm --run-goal publish-note --lease-ms 15000 \
  --machine-dir "$machine" --systemd-resources --cpu-percent 50 --memory-mib 512 --max-tasks 64
python3 platforms/qemu-riscv64-virt/host_bridge.py --machine-status "$machine"
```

The supervisor stays outside the worker's cgroup. The memory limit covers
the broker and QEMU together, with swap disabled. `resource_usage` records
CPU time, throttling, task-limit events and OOM kills. An operator with an
existing delegated subtree can pass its path through `--cgroup-parent`.
An optional `--cpu-ms 2000` caps total worker CPU across all threads. The
owner samples the Linux usage counter and checks it again before accepting
output. `--cpu-percent` sets bandwidth independently. The receipt distinguishes
`cpu-exhausted`, `memory-exhausted`, and a failed launch at its `task-limit`.
The Linux wall-clock lease includes system suspend.
Reading status after supervisor loss also reconciles that machine's cgroup.

## Review one artifact from a disposable Goal Machine

Build the AMD64 release kernel first. In a host shell, choose a new machine
directory and declare the exact guest file eligible for review.

```sh
bridge=platforms/qemu-riscv64-virt/host_bridge.py
machine_dir=$(mktemp -d)/run
python3 "$bridge" --arch amd64 --accel kvm --mode probe-only --lease-ms 120000 \
  --machine-dir "$machine_dir" --scratch-tree --artifact-path /work/note.txt
```

At the guest prompt run the following commands. After the commit, press
`Ctrl+a`, then `x` to finish QEMU.

```text
mkdir /work
goal create --durable --publish-under /work
goal stage-create note.txt approved
goal run hello
wait hello
goal diff --via echo
goal commit
goal close
```

Back in the same host shell, inspect the candidate, approve its digest and
export the bytes. A different file already at the destination is preserved.

```sh
python3 "$bridge" --machine-status "$machine_dir"
od -An -tx1c "$machine_dir/candidate.bin"
digest=$(sha256sum "$machine_dir/candidate.bin" | cut -d' ' -f1)
python3 "$bridge" --approve-artifact "$machine_dir" --artifact-sha256 "$digest"
python3 "$bridge" --export-artifact "$machine_dir" --artifact-sha256 "$digest" --output note.txt
```

To discard a pending candidate, use `--reject-artifact` with its digest.
A host can revoke a running machine with `--cancel-machine "$machine_dir"`.
Expiry and cancellation discard the scratch journal.

## Run the native AMD64 network service

From the repository root, run these checks with QEMU's PC machine. Each check
builds the kernel it needs and joins the guest NIC to a private socket pair.

```sh
export CLV_TEST_ARCH=amd64
python3 platforms/qemu-riscv64-virt/network_fixture.py ethernet
python3 platforms/qemu-riscv64-virt/network_fixture.py rng
python3 platforms/qemu-riscv64-virt/network_fixture.py rtc
unset CLV_TEST_ARCH
```

The packet check exchanges Ethernet, ARP, ICMP, UDP and TCP with the isolated
`netd` process. The RNG check supplies complete, split and incomplete entropy
reads and inspects the resulting TCP behavior. The RTC check repeats a
timestamped HTTP exchange at two UTC dates. On an AMD64 host with access to
`/dev/kvm`, set `CLV_AMD64_ACCEL=kvm` to run the same checks with KVM.

## Boot and shell

In an ANSI terminal, the shell displays the `clsh>` prompt and help headings
in green. `goal commit` prints `rename committed` in green and
`durable commit outcome unknown` in yellow. Review and goal deadline
expiry also appear in yellow. A commit conflict or a durable storage
failure before submission appears in red. The shell resets the color after
each prompt, heading, or message.

Type `help` for the full command reference. It groups commands by task, shows
their arguments beside short descriptions, and lists options under the command
that accepts them. Type `goal` or `agent` on its own to see just that section.
The shell accepts command lines up to 512 bytes.

The build links the shell, the `netd` service and each built-in program
as separate RV64 ELFs and embeds them in the kernel. To add a shell program,
put its entry point in `userspace/<name>/main.rs` and append its name to the
program registry. The build, shell and kernel use that registry for names
and stable launch selectors. A versioned file tool maps an exact tool ID
to one of those programs. [Program registry](../crates/clv-abi/src/program.rs) · [File tool registry](../crates/clv-abi/src/tool.rs)
The loader accepts static, little-endian ELF64 executables with a
read/execute segment at `0x00400000`. An external ELF may also supply a
separate read/write segment. The first instruction at the entry
must be 16-bit aligned and entirely present in the file-backed segment.
The build and loader use the same image limits. The shell gets 124 KiB on
RV64 and 136 KiB on AMD64. On RV64, the other limits are
`hello` 112 KiB, `echo` 16 KiB, `grep` 32 KiB and TLS-enabled `netd` 212 KiB.
The standard mapped limit is 112 KiB. [Bundled image limits](../native/kernel/src/image_limits.rs)

When linking directly with `userspace/user.ld`, pass the applicable
`--defsym=USER_IMAGE_MAX_BYTES=<bytes>` to the linker. The loader allocates
all frames for the segment's memory size (`p_memsz`) together and zero-fills any
bytes beyond the file data. Boot reports each program's validated entry
address. If an embedded image fails to load, the kernel prints
`User ELF load failed` with the program name and idles.

The kernel activates the initial `hello` task's Sv39 root and prints
`Sv39 paging enabled` before constructing the scheduler. It starts `hello`
as task 1 and the shell as task 2. Task 3 runs ordinary `echo` launches,
including agents and helpers. Task 4 runs `grep`. Task 5 runs `echo` for
immediate goal observations, delegated resumes and rename reviews. Task 6
runs `echo` for a background goal monitor. When a NIC initializes, task 7
runs `netd` with its MAC address. Tasks 8 and 9 are available for the
boot-loaded `external` and `external2` ELFs. Tasks 3, 5 and 6 share the
read/execute pages of one ELF. Each task receives its ID in `a0` and has
its own Sv39 root and read/write, non-executable stack. The shell has an
8 KiB stack. `hello` and each external ELF have a 44 KiB stack. `netd` has a 16 KiB
stack in the standard build, 24 KiB with `http-probe` and 96 KiB with
`tls-probe`. The other tasks have 4 KiB each.
An unmapped 4 KiB guard page sits between the last mapped user image page
and the stack. The initial stack pointer is at the top of the mapped stack.
Syscall inputs can use a readable program mapping or the stack. Output
buffers can use private writable data or the stack. The kernel, UART, PLIC
registers and attached VirtIO transports share supervisor-only mappings.
The boot pool reserves eight shared page-table frames, three private table
frames per task, nine task stacks, up to seven images and private writable
pages for both external tasks. Boot uses a leaf table for each 2 MiB region
that the supervisor image occupies.
The frame pool size is computed from the current image sizes, stack layouts
and enabled network features.
[Frame pool sizing](../native/kernel/src/memory/frame.rs)

The pool, kernel, RV64 supervisor stack and its 4 KiB guard fit within up to
four contiguous 2 MiB regions. Each leaf maps 4 KiB pages with the permissions
of its kernel section. The release build reserves a 320 KiB stack.
The unoptimized build reserves 576 KiB for initramfs, journal recovery and scheduler initialization.
Once Sv39 is active, the shared supervisor page table leaves the page
below the stack unmapped.

OpenSBI timer interrupts drive round-robin scheduling. A `timer switch` line
shows which task was interrupted and which task will run next. The kernel
starts a fresh quantum when the timer fires or a stopped task is replaced.

### Launch an independently compiled ELF

From `core`, build the normal RV64 kernel using the quickstart. Compile
the external fixture separately and supply the resulting ELF via `-initrd`.

```sh
rustc --edition 2024 --target riscv64gc-unknown-none-elf \
  -C panic=abort -C "link-arg=-T$PWD/userspace/user.ld" \
  -C link-arg=--defsym=USER_IMAGE_MAX_BYTES=114688 \
  -C link-arg=--no-relax -C link-arg=--strip-all \
  tests/fixtures/external_probe.rs -o target/external.elf

qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic \
  -nic none -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -initrd target/external.elf
```

QEMU passes the ELF as a raw boot payload. The kernel checks the payload
range before reading it and accepts a file up to 128 KiB. Its loadable
segments fit within a 112 KiB user image. The kernel maps the image in its
own Sv39 task and waits for the boot shell to launch it.

```text
run external
wait external
cat /hello.txt
```

Expect `external ELF`, `external exited 0x000000000000002a` and
`Hello from RamFS`. A malformed ELF reports a load failure for
`external` while the shell still starts. [Kernel quickstart](../README.md#build-and-run-the-rv64-kernel)

To package the ELF with CPIO, run this in the directory containing
`external.elf`.

```sh
printf '%s\n' external.elf | cpio --quiet -o -H newc > programs.cpio
```

Pass `programs.cpio` to QEMU's `-initrd` option. A single uncompressed
`newc` archive can contain `external.elf`, `external2.elf`
or both. Include both names as separate lines in the CPIO input to load
two programs. Run the second with `run external2`. Each ELF file has a
128 KiB input limit and a 112 KiB mapped image limit. A malformed archive
or duplicate entry disables both external slots. If the archive is valid,
a malformed ELF disables its own slot. [CPIO format](https://docs.kernel.org/driver-api/early-userspace/buffer-format.html)

The same archive can contain up to fifteen regular files directly under
`wasm/`. Boot copies them into read-only `/initrd` under their
basenames. A file can hold up to 8 KiB. Names contain up to
64 ASCII letters, digits, dots, underscores or hyphens. Use
`goal grant-file --directory /initrd` for scoped reads. An oversized
asset, reserved basename or invalid path invalidates the archive.
The archive can include a single empty `wasm` directory entry. Each asset
has one link and carries its own data. If journal recovery already
occupies `/initrd`, boot retains the recovered path and reports
the mount conflict.

For each successfully loaded external ELF, the boot log prints
`User ELF measured program=<name> sha256=<digest>`. Compare the digest
with `sha256sum external.elf` or `sha256sum external2.elf`. It covers the
complete ELF file supplied to the loader, including when it comes from
an archive.

To try private writable data, add `--cfg external_data` to the compile
command and use `userspace/external.ld` as its linker script. Start QEMU with
that ELF and run `run external` and `wait external` twice. The fixture
modifies its initialized and zero-filled data before exiting. Both runs
exit with status 42 because the kernel restores the initial data on every
launch. The fixture writes console messages directly from its text and
writable data mappings.

To read a granted file into the external program's zero-filled data, keep
`--cfg external_data` and add `--cfg external_file` before recompiling. Boot
with that ELF and enter these commands at `clsh>`.

```text
goal create --read-bytes 18
goal grant-file /hello.txt
goal run external
wait external
goal budget
```

The fixture tries the read with a read-only destination first and checks that
the kernel rejects it. It then reads the same file into writable data and prints
`Hello from RamFS`. Expect status 42 and `read_bytes=18` after the two attempts.

#### Build a Rust program with libclv

Build the example from `core` with Cargo and the shared `clv` and `clv-abi`
crates. [Example source](../userspace/libclv/examples/read_grant.rs)

```sh
cargo rustc --locked -p clv --example read_grant \
  --target riscv64gc-unknown-none-elf --release -- \
  -C "link-arg=-T$PWD/userspace/user.ld" \
  -C link-arg=--defsym=USER_IMAGE_MAX_BYTES=114688 \
  -C link-arg=--no-relax -C link-arg=--strip-all
```

In the QEMU command above, pass
`target/riscv64gc-unknown-none-elf/release/examples/read_grant` to `-initrd`.
The signed native bundle also carries the independently rebuilt example
as `read-grant.elf`. You can pass that file to `-initrd` with its paired
kernel.
Start the program in a goal with a file grant.

```text
goal create --read-bytes 18 --reply-bytes 18
goal grant-file /hello.txt
goal run external
recv external
wait external
goal budget
```

The startup registers supply the file handle and grant kind. The program
sends up to 64 bytes in one typed file reply. Expect `Hello from RamFS`, exit
status zero and 18 bytes charged to each budget. For a plain `run external`,
the program exits with status 2 because it received no file handle.
The example checks its compiled ABI version against the running kernel at
startup and exits with status 3 if the versions differ or the query is
unavailable. Build the example from the revision recorded in the boot bundle.

The same ELF accepts a directory grant and a typed `ReadFile` request.

```text
mkdir /work
write /work/message.txt inside the grant
askat --read external /work message.txt
wait external
```

The program opens the relative name with `open_at`. An absolute path or a
parent traversal out of `/work` returns `cannot read requested file` and exit
status 1. The directory grant issues read-only handles.

#### Evaluate a WebAssembly function in an external ELF

Use the Cargo command above with `--example wasm_const` and pass
`target/riscv64gc-unknown-none-elf/release/examples/wasm_const` to QEMU's
`-initrd`. At `clsh>`, run `run external` and then `wait external`.
The example passes 1 to an exported function that adds 41. The module's
result of 42 appears as exit status `0x000000000000002a`.

The example links the allocation-free `clv-wasm` interpreter into the worker.
An agent launch accepts up to 64 module bytes inline or 16 KiB from a
file under a directory grant. The launch selects one of two entry points.

| Entry | Arguments | Outcome |
| --- | --- | --- |
| `run` (default) | Up to four `i32` parameters | One signed `i32` result |
| `_start` (`--wasi-command`) | No function parameters. WASI exposes the explicit command arguments through `args_get`. | Unsigned 32-bit exit status, zero on a normal return |

The loader validates every function body before execution. A module can
have up to sixteen signatures, eight named exports and thirty-two functions total.
Up to twenty of those functions can be imports. The launch
controls which streams the module can use.
An optional Wasm start function with no parameters or results initializes
the instance before either entry point runs. Its instructions share the
requested fuel allowance. [WebAssembly start function](https://webassembly.github.io/spec/core/exec/modules.html#instantiation)
Functions can call each other with `call`. Each call gets fresh locals.
The evaluation shares one instruction allowance across the call stack
and traps if it needs more than four active frames.
A module can declare up to four integer globals with constant initial
values. Calls share the globals within an evaluation. Each new evaluation
restores the initial values, and validation disallows writes to immutable globals.
A module can declare one memory32 with up to thirty-two logical 64 KiB pages.
`memory.size` returns the current page count. `memory.grow` returns the
previous count on success and -1 when growth would exceed the limit.
`i32` loads and stores check the effective byte range and allow unaligned
addresses. Byte and halfword loads can extend with or without the sign bit.
Untouched memory reads as zero. Each evaluation has space for 256 live
32-byte chunks, totaling 8 KiB. A chunk becomes available for reuse once
all its bytes are zero. An out-of-range access or a write that needs more
chunks traps.
`memory.copy` handles overlapping ranges. It and `memory.fill` charge one
additional unit of fuel per byte before changing memory.
A module supports up to four data segments. The loader applies active
segments in source order and checks their ranges. An evaluation can
copy passive segments using `memory.init` or release them with
`data.drop`.
The regression suite compiles a Rust lookup module for
`wasm32-unknown-unknown`, copies it to a granted directory and evaluates
it with two different indices. [Lookup module](../tests/fixtures/wasm_lookup.rs) · [WebAssembly memory instructions](https://webassembly.github.io/spec/core/exec/instructions.html#exec-memory-grow)

The interpreter supports constants, addition,
subtraction, multiplication, signed and unsigned comparisons, `nop`, and
bitwise and bit-counting operations. Shift and rotation counts use the low
five bits of their operand. `drop` removes an operand and `select` chooses
between two `i32` values using a third operand as the condition.
Signed and unsigned division and remainder follow Wasm integer rules.
Division by zero and signed division overflow return `Wasm execution
trapped` with a zero-byte reply.
The experimental `clavenar_math.dot_i16` import accepts two linear
memory addresses and a count as `i32` values. It reads up to 64 pairs of
signed little-endian 16-bit integers and returns their dot product as a
wrapping `i32`. AMD64 uses SSE2. Core 0.11.118 uses RVV for the single and
batched integer dot imports when the RV64 kernel enables the vector context.
Other RV64 profiles use scalar multiplication. The single dot import
charges five additional units of fuel per pair on each backend.
[SSE2 paired multiplication and addition](https://doc.rust-lang.org/core/arch/x86_64/fn._mm_madd_epi16.html)

On AMD64 Linux, compare the selected backend with the scalar reference
using the same 64 inputs. The benchmark times arithmetic on resident
buffers.

```sh
cargo test --locked --release -p clv-wasm math::tests::measure_dot_backends -- --ignored --nocapture
```

The interpreter decodes up to 1,024 instructions, holds up to twelve
operands and accepts up to sixteen nested control blocks. A function
can declare up to 24 locals. The native SDK reports the instruction limit
through `clv::wasm::running_interpreter_limits()` and the other limits
through `clv::wasm::running_module_limits()`.
Active element segments can initialize the sixteen-slot function
table with function indices or `ref.func` and `ref.null` expressions.
`table.init` and `table.copy` cost one fuel unit per entry plus the
instruction charge. `table.copy` supports overlapping slices.
`table.grow` returns the previous size or `-1` if growth would exceed the
declared or runtime limit of sixteen slots. `table.fill` assigns one
reference to a range of slots. Both charge one extra fuel unit per slot
written. `table.size` returns the current size. `elem.drop` removes the passive
source for the current run. `table.get` and `table.set` read and write
`funcref` values. An out-of-range index or an indirect call to a null
slot traps. `ref.null func` creates a null reference and `ref.is_null`
returns `1` for null or `0` for an initialized reference.
`ref.func` makes a reference to a function declared by an element segment,
global initializer or export. A declarative element segment allows
function references without initially filling a table slot.
A function can declare up to sixteen locals and access them with `local.get`,
`local.set` and `local.tee`. Integer locals start at zero and `funcref`
locals start as null.
[WebAssembly table instructions](https://webassembly.github.io/spec/core/exec/instructions.html#table-instructions)
A block, loop or conditional can take typed parameters from a declared
function type and return up to two results. Branches to a loop carry
its parameters back to the entry point. The interpreter checks both
branches of a conditional. An `if` can omit `else` when its parameters
also satisfy its result type.
Control constructs can nest eight levels deep.
[WebAssembly block type encoding](https://webassembly.github.io/spec/core/binary/instructions.html#binary-blocktype)
`br` and `br_if` can exit an enclosing block, conditional or function.
`return` exits the function directly. A taken branch carries the target's
values and discards its other operands.
`return_call` and `return_call_indirect` reuse the current call frame and
require the callee to return the same result types. Indirect tail calls
check the table and signature. Every dispatched instruction still costs fuel.
[WebAssembly tail calls](https://webassembly.github.io/spec/core/exec/instructions.html#exec-return-call)
`br_table` selects a validated target using an unsigned index and uses
the default target for an index outside the table.
The default allowance is 1,024 units of fuel, with one
unit charged per dispatched instruction before any extra memory charges.
Exhaustion returns `Wasm execution limit reached` with a zero-byte reply.
`unreachable` returns the trap reply when executed. Validation still checks
instructions after the trap and allows missing operands in the unreachable
part of its control construct.
[WebAssembly validation](https://webassembly.github.io/spec/core/appendix/algorithm.html)
`clv-wasm` validates the complete function and its operand depths before
execution. SDK callers can reuse a validated `Module` and give successive
evaluations one `Fuel` allowance with `run_i32_metered`. The external example
uses an allowance of three instructions.
For an agent launch, supply `--fuel N` between the module or path and the
optional `i32` arguments. The accepted range is 0–1024.
Use `--module-sha256 HEX` after a file-backed module path to require the
expected 32-byte digest. The kernel checks the actual bytes during the
authorized read. A changed file produces `Wasm module digest mismatch`
without delivering its bytes or spending the read allowance.

`goal audit --wasm` shows the admitted launch's handles, module source,
argument count, fuel and stdout option. It also shows the completion kind,
the typed reply, attempted bytes and whether the reply queued or was
collected. Inline modules have a measured
digest and file-backed modules show the expected digest when supplied.
After a matching file read, `verified_module_bytes` reports how many bytes
the kernel checked and delivered.
For a queued public result or command exit, `result_sha256` covers the
four-byte value or status followed by any captured stdout. Guest-only rows omit digests. Use
`goal audit --last-closed --wasm` after the goal closes.
The bundle verifier runs each pinned portable fixture twice with the
same arguments in fresh goals. It compares both result hashes with the
expected payload and verifies collection in the saved audit. This check
runs with the NIC detached. The verifier also repeats the stream fixture
under a guest-only goal, closes the goal, and checks that collecting the
reply requires `recv --show-protected`. The saved audit reports verified
byte counts and collection without hashes or captured bytes.

SDK callers can opt into `parse_with_wasi_stdout` and provide an output
slice to `run_i32_with_stdout`. This profile recognizes the WASI Preview 1
`fd_write` import for descriptor 1. Each call accepts up to four iovecs
and charges fuel per captured byte. Up to 60 bytes reach the caller
after a successful evaluation.
The `fd_close` import closes descriptor 0 or 1 for the current evaluation
when the caller bound that descriptor. A closed descriptor returns
`BADF` on later use. Captured bytes remain available after closing stdout.
`fd_fdstat_get` describes the rights of each bound stream in a 24-byte
Preview 1 record and charges 24 fuel units. The sealed stdin supports
read, seek, tell and file status. Captured stdout supports write, sync
and datasync.
`fd_fdstat_set_rights` reduces a bound descriptor's rights for the
current evaluation. Later calls check those rights and return
`NOTCAPABLE` for operations the module has dropped. Seeking includes
the right to report the current position. Both descriptors have zero
inheriting rights.
`poll_oneoff` reports the number of bytes available to read from the
sealed input or write to the capture buffer. Each call accepts up to
four subscriptions and charges for the subscription, event and result
bytes. Clock subscriptions and the `clock_res_get` and `clock_time_get`
imports report `NOTSUP` for defined clock IDs and `INVAL` for unknown IDs.
WASI commands can call `random_get`. Empty requests succeed. A request for
random bytes returns `NOTSUP` and leaves the destination untouched.
`sched_yield` returns success within the single-threaded interpreter.
`proc_raise` accepts the zero signal as a no-op. It returns `NOTSUP` for
defined signals and `INVAL` for unknown signal numbers.
`fd_sync` and `fd_datasync` return success on open, bound stdout because
writes reach the capture buffer synchronously. An unbound, closed or
other descriptor returns `BADF`. The capture stays inside the evaluation
until the caller accepts the result.
[WASI Preview 1 interface](https://github.com/WebAssembly/WASI/tree/wasi-0.1/preview1)

For a command module, use `parse_wasi_command` and `run_wasi_command`.
The command entry is an exported `_start` with no parameters or results.
A normal return reports status zero and preserves any captured stdout.
Commands can also import `wasi_snapshot_preview1.proc_exit`. It exits
the whole command from any call depth with an unsigned 32-bit status and
preserves stdout captured before the exit.
The `args_sizes_get` and `args_get` imports expose an empty argument vector
by default. A caller of `run_wasi_command_with_args` can supply up to four
byte strings, including any desired `argv[0]`. The strings and their NUL
terminators share a 64-byte limit. The size query charges eight fuel
units. Copying arguments charges four units per pointer and one per string
byte, including each NUL terminator.
`environ_sizes_get` and `environ_get` expose an empty environment in
command mode. Shell and host environment variables remain outside the
WASI process. A command with sealed stdin can discover a preopened directory
named `.` on descriptor 3 using `fd_prestat_get` and `fd_prestat_dir_name`.
Open the relative name `input` or `./input` for read-only access to the same bytes.
Open `.` with the WASI directory flag to obtain a separate read-only
directory descriptor. Opened files and directory descriptors share four
slots, and closing a descriptor frees its slot. `fd_renumber` can move one
open file or directory over another open slot. The move preserves the rights,
flags and position. Stdin, stdout and the preopen keep their reserved numbers.
Each directory handle can pass on only its inherited rights.
Use `fd_readdir` to enumerate its entry and `path_filestat_get` to query
the directory or sealed file. The directory and sealed input have distinct
virtual inode numbers. The `input` directory entry, path lookup and open
descriptors for the sealed bytes report the same inode. `fd_filestat_get`
represents captured stdout as an anonymous output descriptor with a zero
file size.
Portable path resolvers can call `path_readlink` within the sealed directory.
The regular file and directory return `INVAL`, while absent names return
`NOENT`. The probe leaves the result buffer intact.
Commands may also import the Preview 1 calls for creating, removing,
renaming, linking and changing path timestamps. A valid sealed directory
returns `NOTCAPABLE` before any path bytes are read. A missing, closed or
non-directory handle returns `BADF`.
[WASI Preview 1 path imports](https://github.com/WebAssembly/WASI/blob/wasi-0.1/preview1/witx/wasi_snapshot_preview1.witx)
[WASI libc open flags and descriptor rights](https://github.com/WebAssembly/wasi-libc/blob/main/libc-bottom-half/cloudlibc/src/libc/fcntl/openat.c)
Commands without a bound input receive an empty preopen table.
`fd_prestat_get` and `fd_prestat_dir_name` return `BADF` without copying
anything into linear memory.
An open descriptor returns `NOTCAPABLE` for positioned writes, allocation,
resizing and timestamp changes. WASI socket imports return `NOTSOCK` on the
same descriptors. These calls return `BADF` for missing or closed descriptors
and leave result buffers untouched.

Core 0.11.67 adds `Module::run_wasi_command_with_files` for callers of
`clv-wasm`. The interpreter exposes up to four explicitly named files
with a combined 4 KiB limit in the read-only directory. A command can
enumerate the files, open them with independent cursors and read a
separately bound stdin stream.

Core 0.11.69 supports `--wasi-files files.cpio` on a native
`agent run ... --wasm-file ... --wasi-command` request. Place the archive
in the same directory grant as the command. Use `--stdin-sha256` to pin
the archive and `goal audit --wasm` to verify its digest and byte count.

Commands can import `fd_read`, `fd_pread` and `fd_write` before the caller
chooses stream bindings. A call on an unbound stream returns `BADF`, so the
command can handle the missing descriptor. A granted input or output keeps
the same byte limits and fuel charges.
`fd_fdstat_set_flags` allows the nonblocking flag on granted input and
output descriptors and the append flag on writable captured stdout.
`fd_fdstat_get` reports the selected flags.
`fd_advise` accepts standard file access hints for granted sealed inputs.
Input bytes are already resident, so advice leaves the read position intact.
Modules can use up to 20 imports within the 32-function limit and declare
up to 16 function types.
Pass `--wasi-command` after the module or path in `agent run`. This mode
uses repeatable `--wasi-arg <literal>` options for its argument vector.
For example, append `--wasi-command --wasi-arg 'demo tool' --wasi-arg ''`
to pass a two-item vector with an empty second argument. `recv` prints the unsigned WASI status
and any stdout permitted by the goal and launch. `wait` reports worker
status 1 for a nonzero command exit, while the reply carries the exact
command status. The four status bytes and all captured stdout count
toward the reply budget.

The shell uses 1,024 fuel units by default. Add `--fuel VALUE` to
`agent run` to approve up to 16,383 units on the current release.
The launch audit records the approved allowance.

SDK callers can also bind descriptor 0 through `parse_with_wasi` and
`run_i32_with_wasi`. An explicit input slice supplies up to 8,192 bytes.
Core 0.11.125 lets a caller approve enough fuel to read the entire input,
including the fuel charged for the command's own instructions.
`fd_read` checks up to four iovecs before writing to linear memory,
charges fuel for each byte delivered, and returns zero bytes at EOF.
`fd_pread` applies the same checks to an explicit unsigned 64-bit offset
and leaves the current position unchanged.
`fd_tell` reports the sealed input's current position in an eight-byte
little-endian word. `fd_seek` uses a signed 64-bit offset relative to the
start, current position or end. Both validate the full result range and
charge eight fuel units before writing the position. Seeking beyond the
end leaves the next read at EOF. Seeking changes only the evaluation's
position within the sealed input.
`fd_filestat_get` describes descriptor 0 as a regular file and reports
the exact size of the sealed bytes. Its 64-byte result costs 64 fuel
units. Device and inode identifiers, link count and timestamps are zero.

Use `--wasi-stdin <relative-path>` after `--wasm-file <module>` to bind
stdin to a file under the same directory grant. The module and stdin
reads share the goal's read budget. A 513-byte probe detects an oversize
stdin file, and any bytes delivered by that read count toward the budget.
Pair `--stdin-sha256 HEX` with `--wasi-stdin` to verify the whole input
before delivery. A mismatch returns `cannot read Wasm stdin` and leaves
the stdin portion of the read budget available.
The [compiled stream fixture](../tests/fixtures/wasm_stream.rs) passes
bytes read from descriptor 0 to descriptor 1 when the launch grants both
bindings. Its QEMU check tries each binding by itself, then both together
with separate pins for the module and input.

In the shell, pass `--wasi-stdout` after the module or path and before any
integer arguments. For example, an fd-writing module that takes its
descriptor as an argument can be launched with
`agent run hello --wasm-file stdout.wasm --wasi-stdout 1`.
The reply budget covers the four-byte result and the captured bytes.
`recv` escapes control bytes in the captured output and checks the
same guest-only display policy as other replies.

The RV64 boot bundle mounts `stdout.wasm` under `/initrd`. Start QEMU
with `portable.cpio` using the command in `BOOT.txt`, then enter the
following at `clsh>`. [Build the bundle](../README.md#build-a-distributable-rv64-elf)

```text
goal create --read-under /initrd --read-bytes 512 --reply-bytes 8
goal grant-file --directory /initrd
agent run hello --wasm-file stdout.wasm --wasi-stdout --fuel 64 1
wait hello
recv hello
goal close
```

Expect `Wasm result 4` followed by `Wasm stdout "Hi\x1b\n"`.
[WebAssembly binary format](https://webassembly.github.io/spec/core/binary/modules.html)

Run a constant module with the built-in agent at `clsh>`.

```text
goal create --reply-bytes 4
agent run hello --wasm 0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b
wait hello
recv hello
goal budget
goal close
```

The agent exits with status zero, `recv` prints `Wasm result 42`, and the
goal spends four reply bytes. A three-byte allowance leaves the reply
mailbox empty. A malformed module returns `Wasm module rejected`.

To run a module from RamFS, give the goal a read-only directory grant.

```text
mkdir /code
write --hex /code/constant.wasm 0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b
goal create --read-under /code --read-bytes 36 --reply-bytes 4
goal grant-file --directory /code
agent run hello --wasm-file constant.wasm
wait hello
recv hello
goal budget
goal close
```

The goal reads 36 bytes and spends four reply bytes. A path outside the
grant or a read allowance below the file size leaves the read balance
untouched. A guest-only module needs a guest-only goal and explicit result
collection with `recv --show-protected hello`.

The independent `wasm_const` ELF uses the same `clv::wasm` request handler
as `hello`. With that ELF boot-loaded, add `--agent-sha256 SHA256` when
creating the goal and use `agent run external --wasm-file constant.wasm`.
`wait external` and `recv external` report the same outcome and byte counts.

After the module hex or filename, pass up to four signed decimal arguments.
The following module subtracts its second argument from its first.

```text
goal create --reply-bytes 4
agent run hello --wasm 0061736d0100000001070160027f7f017f030201000707010372756e00000a09010700200020016b0b 23 -19
wait hello
recv hello
goal close
```

The result is 42. An argument count that differs from the module signature
produces `Wasm module rejected`.

#### Run a quantized linear model

`userspace/portable/linear_score.rs` runs quantized inference with the
`clavenar_math.dot_i16` import. Its sealed stdin contains 64 signed
little-endian 16-bit weights followed by 64 signed 16-bit features.
It captures the wrapping signed 32-bit score in stdout. Core 0.10.151
also accepts two or three consecutive 64-value feature vectors after the
same weights. Stdout carries the scores in input order. For three
vectors, set `"fuel":2047` in the goal specification and decode the reply
with `unpack("<Iiii", ...)`.

From Core, set `bundle` to the extracted native release and `bundle_pin`
to its approved checksum manifest digest. With Core 0.10.132 or later,
select the sample directly from the measured boot archive.

```sh
model_dir=$(mktemp -d)
printf '%s\n' '{"definition":"wasi-command","packaged_sample":"linear_score","schema":1}' > "$model_dir/goal.json"
goal_pin=$(sha256sum "$model_dir/goal.json" | cut -d' ' -f1)
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --standalone --bundle "$bundle" --bundle-sha256 "$bundle_pin" \
  --lease-ms 12000 --machine-dir "$model_dir/machine" \
  --goal-spec "$model_dir/goal.json" --goal-sha256 "$goal_pin" --wasi-result \
  > "$model_dir/reply.bin"
```

Use `"packaged_sample":"float_score"` and `"fuel":2047` for the
floating-point sample. The expected scores are `159` and `22.0`.
The machine record binds the chosen sample and module and stdin digests
to the stock boot archive.

To supply the sample files as per-run inputs, copy them into a working
directory. Core 0.10.125 and later include the quantized sample.

```sh
model_dir=$(mktemp -d)
cp "$bundle/linear_score.wasm" "$model_dir/model.wasm"
cp "$bundle/linear_score.bin" "$model_dir/input.bin"
```

To reproduce the sample from source, compile the command and generate
the input.

```sh
model_dir=$(mktemp -d)
rustc --edition 2024 --target wasm32-unknown-unknown --crate-type cdylib \
  -C panic=abort -C opt-level=s -Clink-arg=-z -Clink-arg=stack-size=1024 \
  -Clink-arg=--max-memory=65536 -Clink-arg=--strip-all \
  -Clink-arg=--compress-relocations userspace/portable/linear_score.rs \
  -o "$model_dir/model.wasm"

python3 - "$model_dir/input.bin" <<'PY'
from pathlib import Path
from struct import pack
import sys

weights = [n % 7 - 3 for n in range(64)]
features = [n - 32 for n in range(64)]
Path(sys.argv[1]).write_bytes(pack("<128h", *weights, *features))
PY
```

For a managed goal that opens named files, use a command built for those
files and pass `--wasi-files "$archive"` with the archive's digest in
`--stdin-sha256`. The archive contains up to four regular files and is
limited to 8 KiB including headers in Core 0.11.124. Core 0.11.70 records
its measured digest, byte count and `newc` input format in `machine.json`. Core 0.11.119
also accepts relative paths such as `models/weights.bin` for member names.
The runtime exposes their prefixes as read-only subdirectories. An opened
subdirectory descriptor scopes subsequent path lookups to that directory.

To include the archive in signed boot media, pass `--wasi-files` and
`--stdin-sha256` to `xtask/native_release.py` with the approved command.
Core 0.11.71 measures the archive and its input format in the release.
The stock `wasi-command` goal can then read those files from the packaged
initrd on a cold boot.

Run the command with the approved module and input digests.

```sh
module_pin=$(sha256sum "$model_dir/model.wasm" | cut -d' ' -f1)
input_pin=$(sha256sum "$model_dir/input.bin" | cut -d' ' -f1)
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --standalone --bundle "$bundle" --bundle-sha256 "$bundle_pin" \
  --lease-ms 12000 --machine-dir "$model_dir/machine" \
  --run-goal wasi-command --wasi-result \
  --wasi-command "$model_dir/model.wasm" --module-sha256 "$module_pin" \
  --wasi-stdin-file "$model_dir/input.bin" --stdin-sha256 "$input_pin" \
  > "$model_dir/reply.bin"

python3 - "$model_dir/reply.bin" <<'PY'
from pathlib import Path
from struct import unpack
import sys

status, score = unpack("<Ii", Path(sys.argv[1]).read_bytes())
if status:
    raise SystemExit(status)
print(score)
PY
```

The sample prints `159`. The machine record retains the module and input
measurements, read budget usage and the digest of the eight-byte reply.
The Hosted bundle includes the same pair under `assets/`. The paired
deployment report checks the module and input digests against both
native bundles.

Core 0.10.184 uses `clavenar_math.dot_i16_batch` for the quantized model.
It loads the shared 64 weights once and accepts up to five 64-value feature
vectors. Pack the weights followed by the vectors as little-endian `i16`
values. With five vectors, supply the 2,047-unit goal allowance and decode
the status and scores with `unpack("<Iiiiii", ...)`.

With Core 0.11.3 or later, add `--cfg simd_model` to the source build to
evaluate the same quantized model using standard integer SIMD instructions.
The command imports only `fd_read`, `fd_write` and `proc_exit` from
`wasi_snapshot_preview1`. Recompute the module SHA-256 after compiling.
Use the default fuel for one vector or `"fuel":4096` in the goal
specification for up to five.
Core 0.11.4 bundles a single-vector run as `simd_score`. Select it with
`"packaged_sample":"simd_score"` in the Native goal specification or with
`--wasi-sample simd_score` in the Hosted KVM profile generator. The
packaged command reads the approved input and returns `159`.

The integer builds in Core 0.11.115 also accept a two-layer quantized
model and one feature vector in a 700-byte sealed stdin packet. Pack
each field in the order shown, with little-endian numeric values.

| Field | Encoding |
| --- | --- |
| Format | Eight ASCII bytes `CLVQNN01` |
| Features | 64 signed 16-bit values |
| Hidden weights | Four rows of 64 signed 16-bit values |
| Hidden biases | Four signed 32-bit values |
| Class weights | Three rows of four signed 16-bit values |
| Class biases | Three signed 32-bit values |

Each layer adds its dot product and bias with wrapping signed 32-bit
arithmetic. Each hidden unit shifts its score right by eight and clamps
it to the range 0 through 32,767. Use the same per-run command with the
new input digest and a `4096` fuel allowance. Decode the status and the
three class scores with `unpack("<Iiii", ...)`.

To load the model and features from a read-only archive, compile the
same source with `--cfg network_files`. Create a `newc` archive with
`model.bin` and `features.bin` at its root. The model file contains the
eight-byte tag followed by the weights and biases, and the feature file
contains the 64 signed 16-bit values. From the sealed stdin packet above,
take `packet[:8] + packet[136:]` for the model and `packet[8:136]` for the
features. Supply the archive with `--wasi-files`, pin its digest with
`--stdin-sha256` and set `"fuel":16383` in the goal specification. The
output uses the same class order and reply format.

Core 0.11.130 accepts up to five consecutive 64-value feature vectors in
`features.bin`. It emits three scores per vector in input order. A
five-vector reply uses 64 bytes with the status and scores. Decode it
with `unpack("<I15i", ...)`.

Core 0.11.120 also accepts two command arguments for `network_files`, in
model then feature order. For an archive with `models/weights.bin` and
`input/features.bin`, include `"arguments":["models/weights.bin","input/features.bin"]`
in the Native goal specification or pass `--wasi-arg models/weights.bin
--wasi-arg input/features.bin` when generating the Hosted WASI profile.
With no arguments, `model.bin` and `features.bin` remain the defaults.
For a larger sealed feature file, append a zero-based first vector and
a count from one through five. For example,
`"arguments":["models/weights.bin","input/features.bin","7","5"]`
selects vectors 7 through 11 from the same approved archive. Use
`"reply_bytes":64` for five vectors. A range outside the file or a
partial vector returns status 2. This build requires the 1,024 decoded
instruction limit in ABI 0.0.242. Rebuild the module and refresh its
approved digest and import list. The file build imports `args_get`,
`args_sizes_get`, `fd_read`, `fd_seek`, `fd_write`, `path_open` and
`proc_exit`.

Core 0.11.122 supports signed 8-bit hidden weights with
`--cfg compact_network` on the integer build. Use the `CLVQNN02` tag and
pack each of the four hidden rows as 64 signed bytes. Keep the 16-bit
features and class weights and the 32-bit biases. The sealed stdin
packet is 444 bytes. With `network_files`, use a 316-byte model file and
the same separate feature file. The command
widens each hidden row through `clavenar_math.dot_i16_i8_batch` and
preserves the output order, arithmetic and fuel charge of the 16-bit
batch import for equivalent inputs. Use `"fuel":16383` for the file build.

Core 0.11.123 bundles the compact model as `network_score`. Select it in
the Native goal specification with `"packaged_sample":"network_score"`
and `"fuel":4096`. For a Hosted KVM profile, pass
`--wasi-sample network_score --wasi-fuel 4096`. The packaged input returns
the class scores `163`, `-5` and `111` after the four-byte success status.

For a floating-point model, add `--cfg float_model` to the same `rustc`
command. The compiled command accepts 32 or 64 `f32` weights followed by
the same number of `f32` features. Pack them with
`pack(f"<{2 * len(weights)}f", *weights, *features)`. The command multiplies
and adds each pair in order. Decode the status and score with
`unpack("<If", ...)`. Compute fresh module and input digests before launching
the goal.

Core 0.10.153 also accepts 32 weights followed by two 32-value feature
vectors. Pack the three vectors as 96 little-endian `f32` values, set
`"fuel":2047` in the goal specification and decode the two scores with
`unpack("<Iff", ...)`.

The 32-term model fits the default fuel allowance. For 64 terms, create a
goal specification with an explicit allowance.

```sh
printf '%s\n' '{"definition":"wasi-command","fuel":2047,"schema":1}' > "$model_dir/goal.json"
goal_pin=$(sha256sum "$model_dir/goal.json" | cut -d' ' -f1)
```

In the launch command, use `--goal-spec "$model_dir/goal.json" --goal-sha256
"$goal_pin"` in place of `--run-goal wasi-command`. This requires a bundle
that declares a fuel limit of at least 2,047 units. With weights repeating
`[0.75, -1.25, 2.0, 0.5]` and features repeating
`[0.5, -0.5, 0.25, -0.25]`, the 32-term and 64-term scores are 11.0 and
22.0.

Core 0.10.129 introduced the `clavenar_math.dot_f32` import. It reads up to
64 pairs and charges for both input vectors and two arithmetic operations
per pair. Add `--cfg float_dot` with `--cfg float_model` to compile the
optimized model.
AMD64 multiplies four values at a time and adds the products in input
order. From Core 0.11.36, RV64 with approved 128-bit or 256-bit vector
state multiplies groups of values and uses an ordered reduction with the
same rounding. Other RV64 launches use scalar instructions.
Core 0.10.183 uses `clavenar_math.dot_f32_batch` for the optimized sample.
It loads the weights once, charges for every input and output byte and
computes each vector in order. Pack 32 weights and four 32-value feature
vectors as 160 little-endian `f32` values. Use the 2,047-unit goal allowance
and decode the status and four scores with `unpack("<Iffff", ...)`.
Core 0.10.130 adds the optimized 64-term sample as `float_score.wasm` and
`float_score.bin` in the native bundles and under `assets/` in Hosted.
Use these files with the explicit fuel allowance above. The sample
returns the floating-point score `22.0`.

With Core 0.11.35, compile with `--cfg float_model --cfg float_simd` for
standard WebAssembly SIMD and the three WASI imports used by `simd_score`.
The command accepts the same 32-term, 64-term and four-vector inputs as
`float_dot` and adds the products in the same order. Pin the new module
digest and use `"fuel":4096` for four vectors.

#### Run a pinned local search as an independent agent

Boot the `read_grant` ELF from the previous example. Compute its SHA-256
with `sha256sum` on Linux and substitute it for `SHA256` in the guest.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36 --agent-sha256 SHA256
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run external --mock find-greeting@2
wait external
recv external
agent status
goal audit
goal budget
goal close
```

The independent agent calls the same pinned `text.search@1` helper and
receives `Hello from RamFS`. The budgets show 18 read bytes and 36 reply
bytes spent. The definition appears in `agent status` and the audit
attributes the tool to the agent's launch.

#### Stage a reviewed rename as an independent agent

Build the `stage_rename` Cargo example using the same command with
`--example stage_rename`. Pass
`target/riscv64gc-unknown-none-elf/release/examples/stage_rename` to QEMU
with `-initrd`. [Example source](../userspace/libclv/examples/stage_rename.rs)

```text
mkdir /work
write /work/source.txt keep
goal create --rename-under /work --preserve-file /work/source.txt --require-rename-review echo
goal grant-file --stage-rename --destination final.txt /work/source.txt
agent run external --stage-rename
wait external
ls /work
goal diff --via echo
goal commit
cat /work/final.txt
goal audit --publication
```

The external agent stages the exact name from its startup file handle. It
reads the pending basename and base revision through that grant before it
exits. The original name stays visible until the owner commits the
supervisor-reviewed change. Expect `keep` in the published file and the reviewer handle in the
audit. If you supply a different basename after `--stage-rename`, staging
is denied with `destination-not-granted` in the rename audit. A staging grant
without `--destination` requires the agent to supply the name. A plain file
grant leads to `denied=no-rename-grant`.

The example also accepts a pair of renames in grant order and checks both
previews against the same base revision. Use the same
contract and sequence as the [two-file walkthrough](#publish-two-renames-in-one-commit)
with `agent run external` and `wait external`.

### Wait for UART input at the shell

At `clsh>`, the shell parks on an empty UART input queue. On single-hart
QEMU `virt`, UART receive interrupt 10 reaches the hart through the PLIC.
The kernel masks the receive interrupt, completes the claim and wakes the
saved console read. If UART input is the only wake source, the hart masks
its timer interrupt before waiting. The timer serves scheduling, deadlines and
network recovery polls.

Run these focused tests from the Core repository root.

```sh
python3 -B -m unittest discover -s tests \
  -k test_shell_parks_while_waiting_for_uart_input \
  -k test_shell_wakes_for_uart_interrupt_while_goal_child_runs \
  -k test_shell_only_uart_input -v
```

The default image records zero timer re-arms and zero user-mode syscalls in
a quiet 100 ms interval with the NIC disabled. `pwd` and a paste with CRLF
endings wake the shell. A protected write hides its text until an explicit
`cat --show-protected`. A second boot records a supervisor external
interrupt when `pwd` arrives while a goal child spins, then cancels the
child. The UART isolation fixture checks that both read modes deny queued
input to standalone and guest-only children. The shell reads both markers
in full.
[Console and timer calls](native-syscall-abi.md#console-and-timer-calls)

### Verify the supervisor stack guard

Run the guard check from the Core repository root with the QEMU test
prerequisites installed. [QEMU shell tests](../README.md#test-the-guest-only-shell-in-qemu)

```sh
python3 -B -m unittest discover -s tests -k supervisor_stack_guard_fault -v
```

The test boots the `qemu-stack-guard-test` image. After Sv39 setup, the fixture
checks that the scheduler is still uninitialized, prints the guard address
and attempts a read there. The test checks that
`fatal trap` reports load page fault `scause=0x000000000000000d` and that
`stval` equals the guard address.

### Verify a user stack guard

Boot checks that each stack fits above its guard in the user mapping.
It then reserves the stack frames and private page tables together.

Run the user guard check from the Core repository root. [QEMU shell tests](../README.md#test-the-guest-only-shell-in-qemu)

```sh
python3 -B -m unittest discover -s tests -k user_stack_guard_fault -v
```

The test starts a two-page `echo` fixture. It checks that a console write
using a guard-page buffer returns a syscall error. A direct read then
raises a user load page fault at `0x00402000`. The shell collects the
fault with `wait echo` and reads `/hello.txt`.

### Verify supervisor memory isolation

Run the supervisor memory check from the Core repository root. [QEMU shell tests](../README.md#test-the-guest-only-shell-in-qemu)

```sh
python3 -B -m unittest discover -s tests -k user_access_to_supervisor_memory_faults -v
```

The `qemu-supervisor-memory-test` image initializes a marker in writable
supervisor RAM after Sv39 setup. The `echo` and `grep` fixtures probe that
marker in separate child launches. The kernel reports a user load page
fault for `echo` and a user store page fault for `grep`, with the marker
address in `stval` and its original value after each fault. The shell collects
both faults with `wait`, runs `hello` and reads `/hello.txt` in the same boot.

### Exchange an Ethernet frame over VirtIO-net

The kernel reads the MAC address from an attached modern VirtIO-net device,
posts a receive buffer and starts the dedicated `netd` task. On QEMU `virt`,
the NIC transport's PLIC interrupt wakes the service for receive or transmit
readiness. The timer wakes it at a requested receive deadline. A pending
receive or transmit can park the hart when `netd` is the last runnable task.
A receive copies a ready frame to the service's stack and reposts the buffer,
or returns zero bytes at the deadline. Both results carry the current
monotonic time.
A transmit still pending at its 500 ms deadline stops `netd` and triggers
bounded recovery. DMA buffers remain in supervisor memory.
[Restart netd after a fault](#restart-netd-after-a-fault)

`netd` uses smoltcp to answer ARP and IPv4 ICMP echo requests at
`192.0.2.2/24`. It echoes unicast UDP datagrams sent to `192.0.2.2:49152`.
The UDP socket has one receive slot and one transmit slot, each sized for
payloads up to 1,472 bytes. A new valid datagram can replace a reply that
is still waiting on ARP. On `192.0.2.2:49153`, `netd` echoes one TCP stream
at a time with 1 KiB buffers in each direction. The service also answers the
60-byte Ethernet probe `CLVNET01` with `CLVNET02` on experimental EtherType
`0x88b5`.
[Frame I/O syscall](native-syscall-abi.md#network-frame-io) · [smoltcp interface](https://docs.rs/smoltcp/0.14.0/smoltcp/iface/struct.Interface.html#method.poll_ingress_single) · [VirtIO network specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)

From the Linux prompt in `core`, run the fixture. It builds the kernel,
connects each QEMU boot to a private Unix datagram socket, checks the
shell and stops the VM after the checks. [QEMU datagram backend options](https://www.qemu.org/docs/master/system/invocation.html)

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py
```

The first boot verifies Ethernet probe replies, resolves the guest MAC by ARP,
and checks three ICMP and three UDP echo replies, including full 1,500-byte IPv4
packets. It verifies TCP checksums, handshake, byte order and orderly closure.
The fixture withholds one TCP acknowledgement and checks that the guest
retransmits the same bytes and sequence number while the link is silent. It
reads `/hello.txt` during that wait and between the other exchanges.
The second boot reads the same file with the peer silent.

A third boot starts a suspended `hello` with a one-second goal deadline and
blocks the shell in `event`. Two Ethernet probes wake `netd` by interrupt and
receive replies before the goal expires. The QEMU trace shows zero timer
re-arms and zero user-mode syscalls during a quiet 100 ms interval between
the probes.
At expiry, the shell's `event` reports `hello cancelled` and `wait hello`
collects `hello cancelled reason=deadline`.

Run the regular boot command with `-nic none` to check the shell on its
own. [Build and boot the kernel](../README.md#build-and-run-the-rv64-kernel)

### Fetch an HTTP response over native TCP

From the Linux prompt in `core`, run the fixture to build the
`http-probe` kernel and exercise it on the private link.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py http
```

`netd` initiates TCP to `192.0.2.1:8080` and sends an HTTP/1.1
`GET /probe`. It checks a `200` response with a single `Content-Length`
or chunked transfer coding, up to 32 header fields and a five-second
deadline. Headers and the decoded body are each capped at 1 KiB.
Chunked bodies have a 1536-byte wire limit, including chunk framing and
ignored trailers. Up to two informational responses can precede the
final response within the 1 KiB header limit. The fixture splits the
responses across TCP segments, checks the body, and exercises truncation
and a silent peer. Each boot checks `cat /hello.txt` and stops QEMU.
[HTTP/1.1 message framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) · [Chunked transfer coding](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1)

### Seed TCP with VirtIO RNG

When the NIC starts, the kernel requests eight bytes from a modern
VirtIO entropy device. It accumulates short reads within the 500 ms boot
deadline, resets the device and passes the seed to `netd`. The seed
initializes smoltcp's transport randomness. The prototype uses seed zero
when the device is absent or the probe fails.
The `http-probe` and `tls-probe` builds also request a separate 32-byte
sample in the same deadline. A complete sample seeds `ChaCha20Rng` for
source port selection from 57344–65535 and for TLS handshake randomness.
When that sample is unavailable, the HTTP probe uses port 49154 and the
TLS probe reports `entropy unavailable` before trying TCP.
[VirtIO entropy device specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)

Run this at the Linux prompt in `core`. The first two boots use the host
OS RNG and compare the outgoing TCP SYN sequence numbers. The fixture
then checks the absent and stalled device paths, supplies a known seed
in full and split reads, and withholds the rest of an incomplete sample.
Each boot checks the native HTTP response and reads `/hello.txt`.
[QEMU RNG backends](https://www.qemu.org/docs/master/system/invocation.html)

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py rng
```

### Check the guest Unix clock

On RV64 the kernel samples the firmware-advertised Goldfish RTC before
paging and passes the offset from the monotonic clock to `netd`. The
HTTP probe reports Unix nanoseconds in hex at the start and end of an
exchange. A missing clock or an unrepresentable timestamp is reported
as `unavailable`.
[QEMU RTC implementation](https://github.com/qemu/qemu/blob/v10.0.0/hw/rtc/goldfish_rtc.c#L84)

Run this at the Linux prompt in `core`. The fixture boots twice with
different `-rtc` dates, delays the HTTP response by half a second, and
checks the reported time and `cat /hello.txt` during the wait. On RV64
it also checks that plain HTTP works with no supported clock in the
device tree.
[QEMU RTC options](https://www.qemu.org/docs/master/system/invocation.html)

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py rtc
```

### Fetch an HTTPS response over native TCP

With `tls-probe`, the shell can grant a goal one HTTPS request. The
kernel admits it for the live agent and gives the launch ID, allowed
IPv4 address and deadline to `netd`. The fixture issues this sequence
at `clsh>`.

```text
goal create --reply-bytes 24 --allow-https-probe
agent run hello --https-probe
wait hello
recv hello
goal budget
goal close
```

`netd` uses one smoltcp DNS query slot to ask `192.0.2.1:53` for an IPv4
`A` record for `probe.clavenar.test`. It connects to `192.0.2.3:8443`
only if DNS returns the granted address. The guest needs a complete
VirtIO RNG seed and usable Unix time to start the query.

The RV64 client keeps `probe.clavenar.test` for SNI and hostname
verification. It uses `embedded-tls` with `rustpki`, TLS 1.3 and
`TLS_AES_128_GCM_SHA256`. It checks a P-256 certificate path with up to two
intermediates against the fixture CA. The verifier checks the validity
dates, server-auth usage, DNS subject alternative name and the peer's TLS
signature. The fixture accepts chains with one or two intermediates
issued by the configured CA. It rejects chains issued by another CA or
with three intermediates. With two intermediates, the fixture also
accepts the exact configured CA as the final certificate and rejects
an unrelated CA in that position. After authenticating the peer, `netd` sends
`GET /probe` with `Host: probe.clavenar.test:8443` over TLS.
[TLS certificate messages](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.4.2)
`netd` advertises `http/1.1` during TLS negotiation. The fixture
verifies that a server offering HTTP/2 and HTTP/1.1 selects HTTP/1.1.
[TLS application protocol negotiation](https://www.rfc-editor.org/rfc/rfc7301.html#section-3)

The HTTP parser accepts a `200` response under the same framing limits
as the plain HTTP probe. The fixture rejects conflicting length and
transfer headers, an oversized chunk and an invalid chunk delimiter.
The native client requests `Accept-Encoding: identity`. Fixtures exercise
unencoded bodies and reject a body with an unsupported content encoding.
The boot agent offers the verified GET body as a reply. QEMU checks
that a 23-byte reply allowance rejects the 24-byte body.
It also rejects body framing on informational responses, a third
informational response and protocol upgrades.
An authenticated HTTP 403 finishes the exchange with `forbidden by peer`.
QEMU checks the outcome and audit for a GET and a bearer-authorized
MCP call. The private denial body stays out of the reply and console.
An authenticated HTTP 429 reaches the goal as a rate-limit failure. The
fixture sends a `Retry-After` header and sees a single attempt at the
throttled GET, MCP discovery or MCP tool call.
[HTTP 429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)

The TLS fixture returns HTTP 302 for a different path, and the MCP
fixture returns HTTP 307 for a different host during a bearer-authorized
call. Both report `redirect denied` with no follow-up traffic.
[HTTP redirection](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4)
One deadline covers DNS resolution, TCP, TLS, the HTTP exchange and
shutdown. The peer's `https_timeout_ms` starts at admission and defaults
to five seconds. An earlier goal deadline takes precedence. After receiving
a complete authenticated response, `netd` spends at most 250 ms and at most
half the remaining request time on shutdown. The `tls-smoke` fixture
acknowledges the guest's FIN, withholds the peer FIN and verifies that the
agent still receives the complete reply with its expected charges.
[WebPKI name verification](https://docs.rs/rustls-webpki/latest/webpki/struct.EndEntityCert.html#method.verify_is_valid_for_subject_name)

Run this command at the Linux prompt in `core` with OpenSSL 3 and Python 3
with TLS 1.3 support. It generates temporary P-256 credentials and builds
into `target/tls-probe`. The build takes the DER-encoded CA certificate from
`CLV_TLS_CA_DER`. The fixture keeps the private keys on the host.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py tls
```

In one boot, the fixture tries HTTPS GET, MCP initialization, tool discovery,
and a tool call in separate guest-only goals. Each goal has a matching grant,
an egress watch and a 32,768-byte transmit allowance. The fixture matches the
alert to the operation and caller in the audit. It checks the protected
failure reply, zero frames on the host link and zero bytes spent on the
transmit and receive budgets. It then starts an ordinary HTTPS GET on
the same link and holds the DNS answer. During a
quiet 100 ms interval, the QEMU trace records zero user-mode syscalls and
`goal budget` shows the same `cpu_ms` before and after. Releasing the
answer lets the GET finish.
The fixture compares both byte counts with the Ethernet frames on the
link, including after `goal budget --last-closed`.
With ARP already cached, a separate goal sets `--https-rx-bytes 128`.
The DNS reply fits and the TCP SYN-ACK exceeds the remaining balance.
The fixture checks the receive-budget failure, the saved DNS byte count
and a successful fresh HTTPS goal on the same link.

The fixture checks the DNS question at `192.0.2.1`, the TCP connection at
`192.0.2.3` and the decrypted GET. It splits the response across TLS records.
On success, `recv hello` prints `Hello from native HTTPS` and
`goal budget` reports `available=0 reserved=0 spent=24`.
The fixture compares the HTTPS transmit balance before and after close
with the request's Ethernet bytes captured on the host.
In three separate boots the shell enters `wait hello`, `recv hello` or
`event` while both the agent and `netd` are asleep. Returning `NXDOMAIN`
wakes the shell command with the child's exit status, DNS failure reply
or exit event, respectively.
Omitting the grant returns `HTTPS probe grant required` before DNS.
An `NXDOMAIN` reply, a DNS answer of `192.0.2.4`, and a silent resolver
stop at DNS. The fixture tests certificate and HTTP errors as well as
missing entropy and clock. It also tests a shorter goal deadline,
cancels a stalled request and delivers its old response before running
a fresh goal in the same VM. When the peer leaves an HTTP response
incomplete, `netd` cleans up at the exchange deadline and a fresh GET
succeeds through the same service. Each boot reads `/hello.txt` before
the fixture stops QEMU.

The TLS receiver has room for a full TLS 1.3 ciphertext record. One
fixture response puts a 16,000-byte body in a single record. After
decryption the HTTP layer rejects it under the 1 KiB response body limit.
[TLS 1.3 record limits](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2)

An HTTP 401 with a `WWW-Authenticate` challenge from the verified peer
ends the request and reports `authentication required`. The HTTPS
fixture also checks a 401 with no challenge, which reports an invalid
response. The MCP fixture stops at the challenge during discovery or
invocation and observes the original request once.
[HTTP 401](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2)

## Verify the native network restart budget

Run the following from the Core root with Python, OpenSSL and the RV64
emulator installed. For AMD64 set `CLV_TEST_ARCH=amd64`.

```sh
python3 -B platforms/qemu-riscv64-virt/network_fixture.py netd-restart-budget
```

The check uses an isolated virtual link. After an interrupted HTTPS goal,
a new goal confirms that the restarted service can establish a fresh TLS
connection. Each further restart requires two seconds of acknowledged
readiness. After three successful recoveries, a fourth failure leaves
networking offline. The interrupted requests stay closed throughout.

### Restart netd after a fault

With the HTTPS fixture prerequisites, run this at the Linux prompt in `core`.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py netd-restart
```

The fixture builds test images in `target/qemu-netd-restart-test` and
exercises service failures, device reset and entropy recovery. Use
`netd-restart-cleanup` for the HTTPS cleanup checks or
`netd-restart-entropy` for the held-seed checks. Two boots stop the service
after the authenticated peer receives the HTTPS GET, first with a user
breakpoint and then with exit status 1.

Expect `netd restarted` and `HTTPS probe unavailable` for the interrupted
goal. The fixture matches that goal's transmit balance against the frames
seen on the link and checks that the request is sent once. A fresh goal
with an HTTPS grant receives `Hello from native HTTPS` after restart.
A second fault before two seconds of acknowledged readiness reports
`netd restart unavailable`.
In a separate boot, exit status 0 also leaves networking offline. The
next HTTPS goal has zero transmitted bytes, and `clsh` can still read
`/hello.txt`.

The kernel clears the network service's private stack as soon as the
service stops. The fixture checks the zeroed stack on clean exit and
after a fault while the replacement still waits for entropy.

The kernel admits new HTTPS work after `netd` acknowledges startup.
One boot restarts the service and withholds its acknowledgement after
interface and socket setup. The shell reads `/hello.txt`, and a new HTTPS
goal reports unavailable with zero transmitted bytes. The fixture
releases the acknowledgement, sees `netd restarted` and completes a fresh
authorized request. Another boot withholds the acknowledgement on both
launches. Each misses its 500 ms startup deadline. The second timeout
leaves networking offline with the shell usable.

One boot stalls `netd` after its readiness acknowledgement and before it
claims HTTPS. A shorter goal deadline and an explicit cancellation each
drop the queued request and preserve the restart allowance. The shell
reads `/hello.txt` while a later request waits. At the five-second deadline,
the kernel logs `netd HTTPS claim timed out` and restarts the service.
The original goal reports `HTTPS probe timed out` with zero transmit
charges. A fresh authorized request succeeds after recovery. The fixture
then faults the service before the ready interval elapses and observes
networking offline.

One boot makes `netd` spin after the peer receives the first HTTPS GET.
`clsh` reads `/hello.txt` while the service is hung. The goal gets
`HTTPS probe timed out` and keeps its transmit charges. The fixture closes
the goal during the 250 ms cleanup period. When the service misses that
deadline, the kernel logs `netd HTTPS cleanup timed out` and restarts
`netd`. The link stays quiet until a fresh authorized GET succeeds. The
fixture waits for the replacement's healthy interval, then hangs the
service under an earlier goal deadline. The goal is cancelled. When the
cleanup deadline expires, the service restarts again and a fresh authorized
GET succeeds.

Two boots queue the HTTPS goal's first Ethernet frame and withhold
observation of its transmit completion. The fixture sees the ARP request
on the link and reads `/hello.txt` while the frame is pending. The kernel
reports `virtio net transmit timed out` after 500 ms and starts recovery.
In the second boot the timer wakes the parked frame call so it detects
the timeout itself. The original goal reports unavailable and retains
the charge for that frame. The link stays silent until a fresh authorized
HTTPS request, which succeeds. The test faults the service again before
the ready interval elapses and observes networking offline.

Two boots simulate `DEVICE_NEEDS_RESET` in the timer and the frame call
while an HTTPS goal waits for a response to its first frame. The kernel logs
`virtio net device requested reset`. The shell reads `/hello.txt` while reset
acknowledgement is delayed. The interrupted goal reports unavailable and
keeps the frame charge. The link stays quiet through recovery, and a fresh
authorized HTTPS request succeeds. A second reset request in each boot
leaves networking offline.

A restart logs `netd restart pending` before the timer checks NIC reset
and reads a stable MAC configuration. Two fixture images
delay or withhold observation of QEMU's NIC reset acknowledgement. Both
verify that `cat /hello.txt` works while reset is pending. In the delayed
case, an HTTPS goal reports unavailable with zero transmitted bytes during
reset and a fresh authorized request succeeds after restart. In the timeout
case, the driver reports `virtio net reset timed out` at the 500 ms deadline
and keeps the NIC offline without rebuilding its queues.

The fixture withholds the restart seed after requesting a simulated NIC
reset. The shell reads `/hello.txt` while entropy is pending. Releasing
the seed lets `netd` restart and complete a fresh authorized request. In a
separate boot, a new HTTPS goal reports unavailable with zero transmitted
bytes while the seed is held. After the 500 ms deadline, the fixture
checks `netd restart unavailable` and reads the file again.

Two more boots exit the test shell before requesting reset from the frame
syscall. With the RNG buffer pending and no runnable tasks, the QEMU
interrupt trace records zero timer interrupts and zero user-mode syscalls
over 100 ms. The VirtIO RNG interrupt wakes recovery when the seed arrives.
The replacement `netd` answers an Ethernet probe. Withholding the seed past
the 500 ms deadline produces `netd restart unavailable` and `all tasks
exited`. The fixture checks that the timer and link stay quiet after that
point.

A restart requires an acknowledged NIC reset, a stable MAC configuration and
a fresh transport seed from VirtIO RNG. The TLS build also reads a fresh
cryptographic sample for HTTPS. A failed NIC setup or a missing transport
seed leaves networking offline for the rest of the boot.

### Initialize MCP over native HTTPS

On the `tls-probe` build, `--allow-mcp-init` grants one MCP
initialization at `https://probe.clavenar.test:8443/mcp`. The guest reuses
the pinned DNS address and certificate checks from the HTTPS walkthrough.
One goal-bound deadline covers both TLS connections. The first POST
requests protocol version `2025-11-25` and expects an HTTP `200` response
with JSON or a bounded server-sent stream containing one JSON-RPC
reply. `netd` checks the JSON-RPC ID, version,
tools capability and server information before sending
`notifications/initialized` with the negotiated `MCP-Protocol-Version`
header. It expects HTTP `202 Accepted` with an empty fixed-length
or chunked body.
If initialization assigns an `MCP-Session-Id`, the guest accepts up to
128 visible ASCII bytes and sends that ID on subsequent POSTs for the
same operation. Repeated response headers must match the assigned ID.
An authenticated HTTP `404` for a POST carrying a session ID marks that
session expired. During setup, `netd` sends one fresh initialization and
continues under the original goal deadline and transmit budget. A second
expiry or an expiry during the tool invocation ends the operation with
`session expired`. A stateless `404` reports an invalid response.
[MCP session management](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management)
[MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)

Start the loopback Python server from [Search a host MCP fixture](#search-a-host-mcp-fixture)
in the first Linux terminal. In a second Linux terminal, run this command
from `core` to build and run the QEMU fixture. The guest opens both TLS
connections through VirtIO-net. The fixture's HTTPS peer forwards the RPC
messages to the Python server on host loopback.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp
```

The successful QEMU boot runs this sequence at `clsh>` and stops after the
checks.

```text
goal create --reply-bytes 16 --allow-mcp-init
agent run hello --mcp-init
wait hello
recv hello
goal budget
goal close
```

The host prints `Host MCP server accepted initialize` followed by
`Host MCP server accepted notifications/initialized`. The guest prints
`MCP initialized` and `available=0 reserved=0 spent=16`. The other boots
verify that a GET-only grant stops before DNS, that a wrong ID, wrong
version or cancellation prevents the notification, and that a nonempty
HTTP `202` response fails the operation. Two more boots reject a duplicate
session header and a server that changes the session ID after initialization.

### Discover the MCP search tool over native HTTPS

`--allow-mcp-list` grants one discovery exchange at the same pinned
`https://probe.clavenar.test:8443/mcp` endpoint. `netd` completes the two
initialization POSTs and then sends `tools/list` with JSON-RPC ID `2` and
the negotiated `MCP-Protocol-Version` header. It follows up to three
pages of up to 1024 body bytes each. A continuation echoes the server's
opaque cursor in the next bounded request with a fresh JSON-RPC ID.
One kernel request ID and deadline cover the exchange. Its Ethernet frames
count against the goal's transmit and receive budgets.
The guest requires a unique `text.search` descriptor across all pages
and verifies its sole required string `pattern` argument.
[MCP tool discovery](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#listing-tools)

Start the loopback Python server in one Linux terminal.
[Start the MCP fixture](#search-a-host-mcp-fixture)
Run this command from `core` in a second Linux terminal.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-list
```

The successful QEMU boot runs these commands at `clsh>`.

```text
goal create --reply-bytes 12 --allow-mcp-list
agent run hello --mcp-list
wait hello
recv hello
goal budget
goal close
```

The host logs `initialize`, `notifications/initialized`, then `tools/list`.
`recv hello` prints `text.search` and `goal budget` reports
`available=0 reserved=0 spent=12`. The other boots check that an
initialization-only grant stops before DNS, a rejected initialization or
cancellation prevents `tools/list`, and a missing search descriptor,
wrong reply ID or wrong schema fails discovery. An invalid or oversized
cursor or a cursor beyond the third page also fails discovery.

### Call the MCP search tool over native HTTPS

`--allow-mcp-call` grants one search at the pinned MCP endpoint. Over
VirtIO-net, `netd` initializes MCP, validates the `tools/list` response
and sends one `tools/call` for `text.search` with `pattern=Hello`.
One request ID and deadline cover up to six HTTPS connections in the
normal exchange, or up to eleven with one expired setup session. The QEMU
fixture serves as the HTTPS peer and forwards MCP messages to the
loopback Python server. [Native HTTPS ABI](native-syscall-abi.md#goal-authorized-https)

Start the loopback MCP server in the first Linux terminal.
[Start the MCP fixture](#search-a-host-mcp-fixture)
Run the networking fixture from `core` in a second Linux terminal.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-call
```

The successful invocation boot runs this sequence at `clsh>`.

```text
goal create --reply-bytes 14 --allow-mcp-call
agent run hello --mcp-call
wait hello
recv hello
goal budget
goal audit --egress
goal close
```

The server logs one `tools/call text.search`. The guest prints the
server's `Hello from MCP`, reports `available=0 reserved=0 spent=14`
and shows `entries=0 overwritten=0` in the egress audit.

The routed fixture also starts a checkpointed MCP call using a writable
`CLVCHK01` VirtIO block image. Run it with the same loopback server.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-routed
```

The fixture runs `goal create --reply-bytes 64 --allow-mcp-call` and
`agent run --checkpoint hello --mcp-call`. It checks that a read-only
journal blocks launch, a writable journal flushes the pending record before
the call, and the completed result survives reboot. At the second boot,
`agent status` reports `native-completed` and `recv --checkpoint hello`
prints the saved reply without another network request. A boot with only
the pending record reports an unknown outcome on `agent resume`.
[Native MCP checkpoint ABI](native-syscall-abi.md#native-mcp-checkpoint)

The routed fixture repeats the checkpoint with the same independently
compiled `read_grant` ELF loaded on both boots. It checks the pin before
launch and before reading `recv --checkpoint external`. A recovery boot
without the worker reports its saved digest and withholds the reply.

A separate boot is interrupted after the peer processes `tools/call` and
before it returns the reply. The recovered goal reports `native-pending`
and `agent resume` returns the unknown-outcome status. The fixture then
runs `goal cancel --checkpoint` and boots again to verify `native-cancelled`
with the same peer fingerprint. Both recovery boots send zero network
frames.

The fixture also rejects the second journal sector write after the peer
returns a valid result. The audit retains its fingerprint and reports
`collected=no`. The shell receives `MCP call checkpoint write unconfirmed`.
Read-only recovery finds the original pending generation and makes no
second request.

When the authenticated MCP peer returns a tool failure, the fixture
reboots and verifies `checkpoint=native-failed` and
`checkpoint_https_terminal=mcp-tool-failed` in `agent status`.
`recv --checkpoint hello` prints `MCP call tool failed` with a one-byte
reply count. The journal stores the status and traffic metadata.

The successful run reserves exactly 14 reply bytes. A separate run
reserves 13 and verifies `MCP call checkpoint reply allowance exceeded`
in both the live reply and the journal read after reboot. The recovered
status reports `checkpoint=native-failed` with
`checkpoint_https_terminal=checkpoint-reply-limit`.

Read `checkpoint_generation` with `agent status` after closing the goal.
To authorize a fresh call on the same disk, create a new goal and use
`agent run --replace-checkpoint 0x0000000000000002 hello --mcp-call`
when the saved generation is two. The fixture tries a stale generation
first and verifies zero frames and unchanged storage. The new call writes
generation three for pending and four for its completed result.

For a peer that requires a bearer token, supply it with `goal mcp-token`
before the checkpointed launch. The `mcp-modern` fixture checks that a
missing token leaves the journal empty and the call grant unused. It then
completes one authenticated call, recovers the saved reply from read-only
storage and checks that the journal contains no bearer token.

A checkpointed launch can use `goal create --timeout-ms 1000 --reply-bytes 64
--allow-mcp-call`. The fixture leaves the request unanswered and verifies
that `wait hello` reports deadline cancellation and the journal retains the
pending record.

The fixture also runs the independently compiled `read_grant` ELF through
the native transport. For an interactive run, supply that ELF with
`-initrd`, add `--agent-sha256 SHA256` to the goal, then use
`agent run external --mcp-call`, `wait external` and `recv external`.
The fixture verifies the same reply and HTTPS audit for that worker.
A missing grant and a guest-only goal both stop the request before any
network frames leave the guest.
[Build the independent worker](#build-a-rust-program-with-libclv)

The other boots check unconfigured peer slots, the separate grant,
the pinned tool schema, the 64-byte result limit and reply accounting.
The fixture checks that a Unicode result reaches the shell and charges its
UTF-8 byte length. It rejects control characters and embedded line breaks. A
catalog with other tools still permits one pinned search. The paginated
case finds the descriptor on the second page and retains the negotiated
session. Other boots exercise chunked JSON and chunked server-sent events
with comments, an empty priming event and a multiline reply. Server-sent
event responses use the same 1 KiB decoded-body limit. The guest ignores
notifications and requires one complete reply. Duplicate or incomplete
replies and server-initiated requests fail discovery.
An HTTP informational response cannot supply MCP session metadata. The
fixture follows two informational responses before each final MCP reply.
A duplicate `text.search` descriptor in one page or across pages stops
the exchange before invocation. Expiration fixtures verify one renewal
after setup expires, a terminal result after repeated expiry, and one
invocation attempt when expiry occurs at the tool call. A
matching tool execution failure reports `MCP call tool failed`. The
fixture checks that only this status reaches the agent and shell. A
malformed error result still reports `MCP call invalid response`.
A matching JSON-RPC error ends setup, discovery or invocation with
`RPC error`. The fixture covers a JSON reply and a server-sent event.
A wrong response ID or malformed error object reports an invalid response.
A guest-only goal with the protected file and the call grant reports
`MCP call denied by guest-only egress policy`. The fixture checks for
`operation=mcp-call denied=guest-only` with the calling child handle and
verifies that the goal sends zero frames.
Cancellation before the last POST prevents the call. A reply delivered
after cancellation is discarded and a fresh goal in the same VM can call
the tool.

With the default network profile, kernel 0.1.2 and Rust 1.100.1, the
`netd` executable segment is about 166.2 KiB with `tls-probe` and
173.9 KiB with both probe features.
After a successful call, the lowest nonzero stack bytes were about
64.6 KiB and 68.5 KiB below the stack top, respectively. That revision
allowed a 176 KiB image and reserved 96 KiB for the stack.

#### Authorize one native MCP exchange

Boot a TLS image with the authenticated MCP endpoint in its network
profile. At `clsh>`, open a goal with the call grant.

```text
goal create --allow-mcp-call --reply-bytes 14
```

Use `--https-peer secondary` at goal creation when the configured endpoint
is the second peer. Type `goal mcp-token` followed by a space and your
bearer token. The token may contain up to 128 bytes and the shell keeps
its input silent. After `MCP token set`, launch the call.

```text
agent run hello --mcp-call
wait hello
recv hello
goal close
```

`netd` sends the token with the MCP POSTs for this one exchange, including
any required initialization and catalog requests. It sends those headers
after verifying the configured peer's certificate. A rejected credential
reports `MCP call authentication required` when the peer sends a 401
challenge. Request a fresh grant in a new goal for subsequent calls.
Token-bearing exchanges clear their TLS record buffers, HTTP response
buffer and temporary result buffer on success or error. The fixture
checks that certificate rejection ends the credentialed exchange before
any MCP POST.
QEMU tests a single leaf fingerprint and a two-fingerprint rotation pair.
A third certificate with the correct CA and DNS name fails before a POST.
Set `mcp_bearer_required = true` in the peer's profile to require a
token before DNS or TCP begins. The fixture checks that a missing token
leaves the transmit balance untouched and that the next goal needs its
own token. It also checks that the diagnostic HTTPS GET still succeeds
on the same peer.
The `mcp-call` and `mcp-modern` fixtures use a synthetic token and verify
silent entry and the authorization header in each protocol revision. If
the tool result contains the exact bearer token, `netd` clears the result
and reports an invalid response. QEMU verifies the failure message and
checks the console transcript for the synthetic token.
[Bearer authorization header](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1)

### Call MCP through an IPv4 gateway

Start the loopback MCP fixture in the first Linux terminal. Run the routed
walkthrough from `core` in a second Linux terminal.
[Start the MCP fixture](#search-a-host-mcp-fixture)

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-routed
```

The fixture generates a temporary network profile and CA. The guest uses
`10.23.0.2/24` with `10.23.0.1` as its gateway. The host fixture answers ARP
for the gateway's MAC, then checks guest IP packets to the resolver at
`192.0.2.53` and the HTTPS peer at `198.51.100.7:9443`. It checks that the
guest uses `mcp.lab.clavenar.test` for TLS and the HTTP `Host` header.

The successful MCP boot prints `Hello from MCP` and
`available=0 reserved=0 spent=14`. The other boots exercise an HTTPS GET,
a missing call grant, an unapproved DNS answer, and a certificate signed
by a different CA. The walkthrough prints five `Host verified routed`
lines and exits after closing the VMs. [Network profile](../README.md#configure-a-native-network-profile)

### Select an HTTPS peer per goal

Start the loopback MCP fixture in the first Linux terminal. Run this command
from `core` in a second Linux terminal.
[Start the MCP fixture](#search-a-host-mcp-fixture)

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-peers
```

The fixture builds one image with eight peers on the same simulated
routed network. Each peer has its own DNS name, address, port and CA.
The handshake endpoints use the loopback MCP server. The fourth peer
uses the per-request fixture. Each peer returns its own search result
and spends that result's byte length from the reply allowance.
The third peer pins a boolean `detailed` argument. The fourth pins
the integer `offset` at −2,147,483,648. The fixture checks the exact
JSON types and values, the fourth peer's matching
`Mcp-Param-Search-Pattern` header and refusal before invocation when
either peer lists a different type. Peer six checks an encoded UTF-8
argument with quotes and a backslash.
Peers five and seven each declare two required arguments. The fixture
checks the exact values, accepts either order of the required names and
rejects an added or optional argument. The per-request peer also rejects
two annotations that resolve to the same header name.
That peer also sets `mcp_catalog_pages = 1`. When its first catalog page
carries a cursor, the call reports `MCP call catalog page limit reached`.
A fresh goal succeeds when the same peer returns a complete first page.

The fixture exercises calls to all eight peers and HTTPS GETs to the primary
and secondary in one VM. The primary uses the default `/probe` and the
secondary sends its GET to `/diagnostics/ready` from `https_path`.
The secondary probe returns its configured UTF-8 readiness line and
rejects a mismatched body. The tertiary probe delivers a 64-byte line,
including its newline, under an exact 64-byte reply allowance.
A silent secondary request times out after the configured 1500 ms and a
fresh GET succeeds on the same service. A separate goal cancels its caller
at an earlier goal deadline.
A primary MCP call succeeds with a 32,768-byte transmit allowance. The
fixture compares the kernel's sent count with the Ethernet bytes it receives.
With a warm gateway entry, a secondary goal with a 192-byte allowance sends
its DNS query and TCP SYN, then reports `MCP call transmit budget exhausted`.
The fixture checks that the next frame stays off the link. A fresh goal then
calls the primary peer from the same VM. The eighth peer refuses the
primary address and CA. Its completed search reply survives a cold boot
with a read-only journal and no peer traffic.

Peers `peer5` and `peer6` approve `library.lookup` with `query` and
`inventory.find` with `term`, respectively. The fixture checks the
reported discovery name, JSON arguments and per-request MCP headers.
The sixth peer uses a UTF-8 argument and the seventh uses an argument
that matches the Base64 marker. In both cases the decoded header must
match the original argument bytes. A catalog that omits, duplicates or
changes the schema of the approved tool stops before invocation.

Use this sequence for a secondary search with a finite allowance.

```text
goal create --https-peer secondary --allow-mcp-call --reply-bytes 14 --https-tx-bytes 32768
goal status --https
agent run hello --mcp-call
wait hello
recv hello
goal status --https
goal audit --https
goal budget
goal close
goal audit --https --last-closed
```

`goal budget` prints the reply charge and a separate line with
`https_tx_sent` and `https_tx_remaining`. An omitted `--https-tx-bytes`
prints an unlimited balance and still counts sent bytes.
The status view prints `https_peer=secondary grants=mcp-call` before
admission and `https_peer=secondary grants=none` after the call.
Both show the peer's configured `https_timeout_ms=1500` on a separate line.
The audit shows the request ID, child handle, operation, peer, result and
the exchange's `tx_bytes` and `rx_bytes` Ethernet counts. Its
`elapsed_ms` measures guest monotonic time through the recorded outcome.
For an admitted request cancelled before it finishes, the row shows the
child's cancellation reason.
QEMU compares the row before and after closing the goal.

Other boots check that the secondary requires the call grant. Separate
secondary and fourth-peer cases reject an A record pointing to the primary
and a leaf signed by the primary CA, even when its DNS name matches the
selected peer. [Network profile](../README.md#configure-a-native-network-profile)

The same fixture also boots the image with a writable rename snapshot
journal and a separate local checkpoint journal. It runs the configured
secondary GET, commits a rename and saves a paused checkpoint. After
reboot, it verifies the saved file and both recovered generations,
resumes the local search and runs the same HTTPS probe again.

#### Read an approved MCP resource over native HTTPS

The `mcp-peers` check reads a resource from `peer5` with the 2025-11-25
handshake and from `peer6` with the 2026-07-28 per-request metadata. The
handshake read verifies the exact 18-byte reply from the loopback MCP SDK
server. Both profiles check the configured byte limit and reject a mismatching
URI, a binary item, multiple items and a response that echoes the bearer token.
A missing grant and a guest-only goal send zero frames.

On a guest built with a resource on the selected peer, run these shell commands.

```text
goal create --https-peer peer5 --allow-mcp-read --reply-bytes 18
goal status --https
agent run hello --mcp-read
wait hello
recv hello
goal audit --https-results
goal close
```

Use the peer selection and reply allowance from your profile. The read
consumes its own grant. The audit identifies `operation=mcp-read` and
records the length and SHA-256 of verified text. The peer must serve
the exact URI from `mcp_resource` at its configured MCP endpoint.
[Network profile](../README.md#configure-a-native-network-profile)

With a writable `CLVCHK01` journal, use
`agent run --checkpoint hello --mcp-read` in the same sequence. Attach the
journal read-only after reboot and run `agent status` and
`recv --checkpoint hello`. The status identifies the saved resource
operation and the reply preserves the verified UTF-8 bytes within the
reservation. Recovery issues no MCP request. A pending record reports an
unknown outcome and remains available for explicit cancellation.
[Native MCP checkpoint ABI](native-syscall-abi.md#native-mcp-checkpoint)

For paired deployment qualification over Linux TAP, pass
`--native-mcp-resource PEER REPLY` to `tests/verify_deployment_release.py`.
Set `REPLY` to the approved UTF-8 line. The verifier checks the selected
peer, the exact reply, finite Ethernet allowances and zero-frame denials
for missing authority and offline goals. The signed report binds the
results to the booted releases and peer policy.
Add `--native-mcp-resource-recovery` to qualify read-only recovery from
backup in both RV64 and AMD64 directions. Each producer makes one
additional resource request. The signed report includes both journals
with their approved sample reply and checks the recovered bytes against
the live resource audit and peer policy.
[Paired deployment verification](../README.md#verify-one-deployment-revision)

#### Ask for a native model plan

Set `ollama_model = "qwen2.5:0.5b"` on the peer whose HTTPS endpoint
serves a local-only Ollama instance. Use the installed model's exact name.
The guest checks `GET /api/status` before sending one `POST /api/chat`
with a fixed planning prompt. [Ollama chat API](https://docs.ollama.com/api/chat)

```text
goal create --https-peer secondary --allow-native-model-plan --model-tokens 2080 --reply-bytes 5
agent run hello --native-model-plan
wait hello
recv hello
goal budget
goal audit --https-results
goal close
```

`recv` prints the model's search or skip decision and the reported prompt
and generated token counts. When the reply fits the allowance, the audit
binds it to the request, calling launch and selected peer.
`goal budget` reports up
to 2,080 reserved model tokens while the request is live and reports the
verified token total after it settles. A request that transmitted frames
and ended without a verified reply keeps the reservation in
`goal budget --last-closed`. The boot owner can exercise
local denials and invalid provider replies with the `mcp-peers` fixture.
[Native HTTPS model ABI](native-syscall-abi.md#native-https-model-plan)

With `--model-tokens 2079`, the fixed request exceeds the ceiling and
`recv hello` reports `native model plan token budget exhausted`.
The refusal uses no Ethernet bytes. A checkpointed launch checks the same
ceiling before saving its pending record.

With a writable `CLVCHK01` journal attached, replace the launch in that
sequence with `agent run --checkpoint hello --native-model-plan`. After
the goal closes, cold boot the same TLS build with the journal attached
read-only and run these commands at `clsh>`.

```text
agent status
recv --checkpoint hello
```

The status shows `checkpoint_https_operation=native-model-plan`. The
reply reproduces the saved decision and token counts with
`read_bytes=0 reply_bytes=5`. A pending record reports an unknown
outcome on `agent resume` and makes no provider request. To issue a new
plan on a writable journal with a terminal record, create a fresh goal
as above and use `agent run --replace-checkpoint GEN hello --native-model-plan`
with the current `checkpoint_generation`.
[Read-only journal attach](#inspect-a-native-checkpoint-without-a-broker) · [Native checkpoint ABI](native-syscall-abi.md#native-mcp-checkpoint)

#### Search a granted file with a native model decision

With the same configured model peer, run the pinned `find-greeting@9`
plan. The provider receives the fixed planning prompt. The file stays in
the guest and the local tool searches only the granted path for `Hello`.
[Agent definition](../userspace/hello/definitions/find-greeting-v9.toml)

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042 --https-peer secondary --allow-native-model-plan --model-tokens 2080
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --plan find-greeting@9
wait hello
recv hello
goal audit
goal audit --https-results
goal budget
goal close
```

A search decision produces `Hello from RamFS`, one local tool invocation
and 18 bytes charged for reading the file. A skip decision prints the
typed model reply with zero tool invocations and zero file reads. An
invalid model reply ends the goal's worker before any file read.

The managed `native-search` goal can run this plan from a signed TLS
bundle that measures `find-greeting@9`. Pass the following file to the
launcher with `--goal-spec` and the approved `--native-tap`.

```json
{"schema":1,"definition":"native-search","operation":"native-model-plan","peer":"secondary","reply":"search","model_tokens":2080}
```

The machine receipt binds the approved decision and settled token counts
to the measured definition, local search and verified model result. A
goal with `"reply":"skip"` expects a skip decision and receives no file
grant.

#### Exercise MCP 2026-07-28

With the same loopback fixture running, run the mixed-version QEMU case
from `core`.

```sh
python3 platforms/qemu-riscv64-virt/network_fixture.py mcp-modern
```

The primary peer uses the 2025-11-25 handshake. The secondary uses
2026-07-28 at `/api/v1/search-mcp/`. The fixture checks the version,
method and tool headers against the JSON requests. It invokes the search
on both peers in one boot, then checks `server/discover` and a two-page
tool catalog on the secondary. The secondary cases also reject a peer
that omits the pinned version or sends an unsolicited session ID.
A valid `input_required` result ends the call with
`MCP call input required`. QEMU checks for one invocation and keeps
the peer's continuation state out of the shell transcript.
[MCP multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)

When the pinned schema includes an `x-mcp-header` on `pattern`, the guest
requires an HTTP field-name token of 1–64 bytes. It mirrors the pinned
JSON argument into the corresponding `Mcp-Param-*` header. The
fixture serves the annotation on the first catalog page and checks the
header on the later call. A name with a space stops discovery before
the call.
[MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

### Run and recover a managed native MCP call

Use an operator-configured Linux TAP and a native TLS bundle built for
its route. The guest uses the DNS resolver and HTTPS peer measured in
that bundle. Give the launcher access to the TAP in the network
namespace where it runs. The Linux route walkthrough below shows how
to provision the route and start an MCP peer.

Set `from_bundle` and `to_bundle` to TLS bundles for the same approved
profile. Set `native_tap` to the TAP name in your current namespace.
Run from the Core root.

```sh
out=$(mktemp -d)
host=platforms/qemu-riscv64-virt/host_bridge.py
from_pin=$(sha256sum "$from_bundle/SHA256SUMS" | cut -d ' ' -f 1)
to_pin=$(sha256sum "$to_bundle/SHA256SUMS" | cut -d ' ' -f 1)

python3 -B "$host" --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --native-tap "$native_tap" --lease-ms 15000 \
  --run-goal native-record-search --scratch-checkpoint --retain-checkpoint \
  --machine-dir "$out/native-producer"
checkpoint_pin=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["checkpoint"]["sha256"])' "$out/native-producer/machine.json")

python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --run-goal inspect-native-search \
  --checkpoint-from-machine "$out/native-producer" --checkpoint-sha256 "$checkpoint_pin" \
  --machine-dir "$out/native-inspection"
python3 -B "$host" --machine-status "$out/native-inspection"
```

The producer contacts the primary peer once and expects the fixture reply
`Hello from MCP`. The working directory retains the committed checkpoint
and its SHA-256 digest. The inspection uses a read-only copy and the
profile's measured trust anchor. Its machine record reports the recovered
reply digest and traffic counts. Keep the retained checkpoint private.
Use `--cancel-machine "$out/native-producer"` to revoke it.

A settled native checkpoint can also be backed up and restored after the
original producer is revoked. Save the archive in a private local
directory and record its SHA-256 separately.

```sh
python3 -B "$host" --backup-native-checkpoint "$out/native-producer" \
  --checkpoint-sha256 "$checkpoint_pin" --output "$out/native-backup.json"
backup_pin=$(sha256sum "$out/native-backup.json" | cut -d ' ' -f 1)
python3 -B "$host" --verify-native-checkpoint-backup "$out/native-backup.json" \
  --backup-sha256 "$backup_pin"
python3 -B "$host" --cancel-machine "$out/native-producer"
python3 -B "$host" --restore-native-checkpoint-backup "$out/native-backup.json" \
  --backup-sha256 "$backup_pin" --machine-dir "$out/native-restored"
python3 -B "$host" --bundle "$to_bundle" --bundle-sha256 "$to_pin" \
  --standalone --lease-ms 15000 --run-goal inspect-native-search \
  --checkpoint-from-machine "$out/native-restored" --checkpoint-sha256 "$checkpoint_pin" \
  --machine-dir "$out/native-archive-inspection"
```

Append `--recover-backup` to the paired verifier to exercise this
recovery after revoking the producers. For a tool-error fixture also add
`--expected-failure mcp-tool-failed`.

The `native-probe` and `native-search` goals check an HTTPS response
without retaining a checkpoint. To set the peer, expected text and
limits for a native goal, use `--goal-spec` with these fields.

```json
{"schema":1,"definition":"native-record-search","peer":"primary","reply":"Hello from MCP","timeout_ms":5000,"tx_bytes":32768,"rx_bytes":32768}
```

Use the Core 0.11.277 launcher and pinned 0.11.276 or later guest bundles
to set `"writable_page_limit":256` on a `native-record-search` spec. The
launcher checks the guest's budget before dispatch. The retained journal,
backup and read-only inspection carry the same limit for settled and
pending operations.

Set `"operation":"mcp-read"` on the same definition to checkpoint a read
from the selected peer's configured resource. Set `reply` to the exact
expected text of at most 64 UTF-8 bytes including any final newline.
Use signed releases that measure support for resource checkpoints at
both ends. The read-only inspection receipt includes
`"checkpoint_operation":"mcp-read"`.

The same managed backup and inspection commands also carry a Native model
checkpoint. Use signed releases that measure model checkpoint support,
select a peer with `ollama_model` configured, and pass this goal spec
to the producer with `--goal-spec` in place of its `--run-goal` option.

```json
{"schema":1,"definition":"native-record-search","operation":"native-model-plan","peer":"secondary","reply":"search","timeout_ms":5000,"tx_bytes":32768,"rx_bytes":32768}
```

Set `reply` to the expected `search` or `skip` decision. The producer
binds the decision and measured token counts to the guest's result
digest. Backup verification and the read-only inspection check those
same bytes, the peer policy and the original frame charges.

On a release that measures goal creation layout 12, add
`"model_tokens":2080` to set the model token ceiling. The producer
checks the ceiling before launch and records `model_token_ceiling` and
the settled `model_tokens_spent` in the goal receipt. A smaller ceiling
ends the goal with `model-token-budget-exhausted` before dispatch. If
the scratch checkpoint is unchanged, its receipt reports
`"state":"discarded","phase":"not-dispatched"`.

Releases that measure saved model token ceilings carry the configured
ceiling in the checkpoint journal and report it during read-only
inspection. Use that support on both sides when retaining a capped
checkpoint for recovery.

For a known failure, use `expected_failure` in place of `reply`.
`mcp-tool-failed` expects an authenticated tool failure on `mcp-call`.
`mcp-rpc-error` expects a verified JSON-RPC error on `mcp-call` or `mcp-read`.
`checkpoint-reply-limit` reserves one byte and expects a longer verified
result. The terminal checkpoint records the reason and traffic totals.
Model reply-limit records also retain the verified prompt and generation
counts. Use releases that measure model checkpoint usage support at both
ends to inspect those counts from the backup.

If a producer lease expires after confirming the launch, `--retain-checkpoint`
keeps a valid initial native checkpoint with an empty completion slot.
The machine record reports `phase=native-pending`. Use the same backup,
restore and `inspect-native-search` commands to check the saved peer policy
and unknown outcome. The inspection runs without a network device and
has no saved reply to collect.

After restoring a completed model search decision, the owner can apply
it to `/hello.txt` in the offline inspection guest. Point
`--checkpoint-from-machine` and `--checkpoint-sha256` at the approved
restore and pass the following file with `--goal-spec`.

```json
{"schema":1,"definition":"inspect-native-search","apply_model_action":"search"}
```

The guest confirms the decision, peer policy and token counts from the
read-only journal before it creates a fresh offline goal with a local
file and tool grant. The receipt contains the recovered model digest
and the local search reply digest.

To search an owner-approved file, also pass `--tree-from-machine`,
`--tree-sha256` and `--tree-file` for the approved snapshot. Add `source`
and `input_sha256` to the goal spec with the selected `/work` path and
the file digest. The inspection checks both journals before granting the
search. It records the selected file digest, bytes read and matching
text digest, including an empty reply when the file contains no match.
Matching text can occupy up to 64 UTF-8 bytes.

To stage a reviewed rename after a match, use a `rename-input` spec with
`"apply_model_action":"search"` and the selected source, input SHA-256
and destination basename. Supply the same checkpoint and snapshot pins
and add `--retain-tree`. The goal checks both journals and searches the
granted file. A match stages the rename for independent review and
commit in the private tree. The retained successor is available for
the owner's tree approval.

`replace-input` and `delete-input` specs accept `"apply_model_action":"search"`.
Supply the selected source and its `input_sha256`. For a replacement,
supply the owner-approved `text`. The same pinned checkpoint and approved
tree are required. A scoped read-only search must match before the guest
opens a separate offline goal for the reviewed update. An independent
reviewer approves the exact batch. An empty result ends the lease before
any update is staged.

Backing up an approved model-guided rename preserves the read-only model
journal and review in `model_publication`. Tree backup verification
checks the saved search decision and the reviewed batch against the
retained file. Publication proof schema 2 also records the Native
architecture, release manifest and search worker SHA-256. A restored
snapshot carries this record into its new owner review.

Replacement and deletion backups keep the original file and matching
result digests alongside the reviewed batch. When the journal retains the
previous generation, backup verification checks the search against those
original bytes and verifies the exact change. A deletion record identifies
the removed path in the tree inventory. A pruned copy retains the saved
model checkpoint and digests for either update.

After approving a restored rename, use an `inspect-native-search` spec
with `"apply_model_action":"search"`, the renamed file as `source` and
its SHA-256 as `input_sha256`. Pass the restored tree as
`--tree-from-machine` with `--tree-sha256` and select that same file with
`--tree-file`. The pinned bundle must have the recorded peer trust
anchor. With no separate `--checkpoint-from-machine`, the guest replays
the saved decision from the publication record. It verifies both journals
read-only and reports the matching text digest. The receipt links the
replay to the original publisher and approved tree.

After approving the restored tree, export its reviewed file with
`--export-tree`, `--tree-sha256`, `--tree-file`, `--artifact-sha256` and
`--output`. The receipt includes the model publication record and the
Native tree identity. Pass the exported file and saved receipt to Hosted
`grant-input` with `--native-tree-receipt`. The Hosted input receipt
records the exact file, tree, backup and approval used by the worker.
[Hosted input handoff](#run-and-recover-a-native-organizer-publication)

The paired deployment check accepts `--native-model-checkpoint secondary
search` and `--native-model-publication`. It verifies both Native
directions through the reviewed rename, tree restore, offline replay and
Hosted file measurement. The Ubuntu workflow uses these options with its
local fixture. The same requirements can be applied when verifying a
signed qualification offline.

Use the paired acceptance script with the same TAP to exercise both
architectures. The service should observe one tool invocation per
producer, for a total of two.

```sh
python3 -B tests/verify_native_tap.py --tap "$native_tap" \
  --rv64 "$from_bundle" --rv64-sha256 "$from_pin" \
  --amd64 "$to_bundle" --amd64-sha256 "$to_pin"
```

Use `--peer PEER --reply REPLY --recover-backup --json` to record both
directions for a configured peer. In a paired deployment qualification,
`--native-mcp-checkpoint PEER REPLY` includes those observations in the
signed report. The verifier parses each retained journal, reconstructs
its backup digest and checks the cold read-only recovery and transmit
refusal against the signed bundles.

For a paired deployment with a configured model peer, use
`--native-model-checkpoint PEER ACTION` with `tests/verify_deployment_release.py`.
The verifier runs the approved model plan and restores its backup in both
Native directions. It also checks that a one-byte transmit allowance
prevents provider traffic. The signed report binds the original decision
and token counts to the journal and the cold inspection. When both
releases support goal creation layout 12, the verifier checks the
settled charge under a 2,080-token ceiling and a separate pre-dispatch
refusal at 2,079 tokens in each direction. For a search decision, the
paired check also applies the recovered decision to a reviewed snapshot
in the offline inspection guest. The report binds the approved file and
the measured local reply to the recovered checkpoint. Use the same
option with `--verify-qualification` to verify the recorded evidence.

### Run and recover a native organizer publication

Use the paired TLS bundles and the MCP peer from the managed native call
walkthrough. Set `from_bundle` to the RV64 bundle and `to_bundle` to the
AMD64 bundle, with `from_pin` and `to_pin` set to their checksum manifest
digests. Run the verifier in the namespace that owns `native_tap`.

```sh
python3 -B tests/verify_native_tap.py --tap "$native_tap" \
  --rv64 "$from_bundle" --rv64-sha256 "$from_pin" \
  --amd64 "$to_bundle" --amd64-sha256 "$to_pin" \
  --organizer --recover-backup
```

In each direction, an organizer searches its scratch file with a scoped
helper and invokes the approved remote MCP tool using guest HTTPS. The
supervisor checks the reply digest. A separate reviewer and publication
monitor confirm the rename to `/work/reviewed-note.txt` and its committed batch.
The current TLS bundle supplies the measured organizer ELF as
`external2`. The launcher verifies its boot measurement and checks the
suspended plan before letting the worker run.
The host verifies the file export after owner approval, archives the
approved tree, and revokes the original producer. The other architecture
inspects the restored tree read-only after a new owner approval. Add
`--accel kvm` to use hardware acceleration for AMD64.

The peer should observe two `tools/call` requests, one from each
producer. The offline inspection uses a guest without a NIC, and the
additional one-byte transmit allowance case leaves the scratch storage
discarded. A local search miss also leaves the tree empty and sends no
MCP tool request.

To run one organizer with your own scratch text, use a pinned goal
specification. The source and destination are distinct filenames under
`/work`. The source text can contain 1 to 62 printable ASCII characters.
The native tool call sends the fixed search argument `Hello`.

```sh
out=$(mktemp -d)
job="$out/organizer.json"
printf '%s\n' '{"schema":1,"definition":"native-organize","peer":"primary","reply":"Hello from MCP","source_name":"draft.txt","destination":"reviewed.txt","text":"Hello from my scratch file","timeout_ms":7000}' > "$job"
job_pin=$(sha256sum "$job" | cut -d ' ' -f 1)
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --bundle "$from_bundle" --bundle-sha256 "$from_pin" \
  --standalone --native-tap "$native_tap" --lease-ms 15000 \
  --goal-spec "$job" --goal-sha256 "$job_pin" --retain-tree \
  --machine-dir "$out/organizer"
```

`timeout_ms` limits the whole guest goal. The selected peer has its own
timeout from the measured build profile. Set `input_sha256` in the goal
specification to pin the text bytes followed by a carriage return and
newline. The machine receipt records that input digest, the plan digest,
the native reply digest and the reviewed publication revision. Use the
artifact and tree review commands to export the file or move the tree.
[Artifact review](#run-a-disposable-goal-from-a-release) · [Approved tree handoff](#back-up-and-recover-an-approved-native-tree)

The tree inventory's `publication` object shows the verified file,
original machine, reviewed batch, guest roles and MCP result fingerprint.
After approval, the tree backup includes the same object under the backup's
SHA-256. Offline restore keeps the original machine identity and requires
approval of the restored tree before another guest can use it. The next
guest can inspect the resulting provenance in `input_tree.publication`.
[Verify and restore a tree backup](#back-up-and-recover-an-approved-native-tree)

A native bundle that includes `text_bytes.wasm` can run
`--run-goal measure-input` with `--tree-from-machine`,
`--tree-sha256`, and `--tree-file /work/reviewed-note.txt`. The
recipe verifies the pinned module and recovered stdin, then records
the four-byte result and its audit. It writes the module into the
guest's temporary RamFS and attaches the approved journal read-only.
Add `--input-metric words` to count runs of bytes above ASCII space.
This profile accepts up to 40 input bytes and retains the same four-byte
result format. Core 0.11.211's byte-count profile accepts up to 256 bytes.
The selected file can be in a retained subdirectory of `/work` when its
path relative to `/work` fits the native 64-byte path field.
Add `--private-input-result` to keep the reply queued inside the
guest. The lease verifies the protected wait and receive status before
and after closing the goal. The receipt records the input and module
measurements and usage. It omits the count and its result digest.
With a matching Hosted package, the paired verifier also accepts
`--hosted-bundle`, `--hosted-sha256`, and `--bubblewrap`. Add
`--json` to record the matched measurements.

To use the approved bytes as Hosted stdin, set `restored_machine` to
the directory of the restored and re-approved organizer tree.
Use its tree digest for `tree_pin`. Set `guest_path` and `file_pin`
from the tree inventory. Set `hosted_daemon` to the installed
`clavenard` executable, `hosted_runtime` to the active runtime
directory and `goal_id` to an existing ready Hosted goal.

```sh
python3 -B platforms/qemu-riscv64-virt/host_bridge.py \
  --export-tree "$restored_machine" --tree-sha256 "$tree_pin" \
  --tree-file "$guest_path" --artifact-sha256 "$file_pin" \
  --output "$out/approved.txt" > "$out/approved.json"
"$hosted_daemon" goal "$hosted_runtime" grant-input "$goal_id" \
  "$out/approved.txt" --native-tree-receipt "$out/approved.json"
```

The ledger records the selected path, file and journal digests,
the original publisher, the approving machine and the backup digest.
The operator checks the archive and approves the restored tree.
Hosted checks the receipt and sealed stdin bytes. After a checkpoint
claim, a new approval of the same archive can reissue the exact input.
Core 0.11.209 also accepts a file in a retained subdirectory of `/work`.
The receipt can name up to four components below `/work`, with up to
64 shell-safe ASCII characters per component. Use the same export and
grant for a [file restored from history](#restore-one-file-as-a-reviewed-update).
The Hosted package declares this support with ledger schema 22.

### Call MCP across a Linux route

Run the host commands from `core` in one Linux Bash session. This walkthrough
uses two isolated network namespaces. QEMU attaches its VirtIO NIC to a TAP
interface in the router namespace. Linux forwards between `10.23.0.0/24` and
`10.24.0.0/24`. The peer at `10.24.0.2` runs dnsmasq and serves the existing
stateless MCP fixture directly over TLS with Uvicorn. The console remains
available in the QEMU terminal.
[QEMU TAP backend](https://www.qemu.org/docs/master/system/invocation.html) · [dnsmasq options](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) · [Uvicorn TLS settings](https://uvicorn.dev/settings/)

On Debian 13, use the RV64 build prerequisites and install the host tools.
Creating the namespaces and binding DNS port 53 uses `sudo`.
[Build prerequisites](../README.md#build-and-run-the-rv64-kernel)

```sh
sudo apt-get install --no-install-recommends iproute2 dnsmasq-base openssl python3-pip tcpdump
```

Create a temporary directory for the profile, certificates and logs.
Both leaf certificates match the approved hostname. The second is signed
by a different CA so the TLS denial can run with the same guest image.

```bash
lab="$(mktemp -d)" || exit
router="clv-router-${lab##*.}"
peer="clv-mcp-${lab##*.}"
owner="$(id -un)"
python3 -m pip install --target "$lab/deps" 'mcp==1.26.0'

for ca in approved other; do
  openssl ecparam -name prime256v1 -genkey -noout -out "$lab/$ca-ca.key"
  openssl req -new -x509 -sha256 -key "$lab/$ca-ca.key" -days 2 \
    -subj "/CN=Clavenar routed MCP $ca CA" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$lab/$ca-ca.pem"
done
openssl ecparam -name prime256v1 -genkey -noout -out "$lab/mcp.key"
openssl req -new -sha256 -key "$lab/mcp.key" -subj '/CN=mcp.lab.clavenar.test' \
  -out "$lab/mcp.csr"
cat > "$lab/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:mcp.lab.clavenar.test
EOF
for ca in approved other; do
  openssl x509 -req -sha256 -days 1 -in "$lab/mcp.csr" \
    -CA "$lab/$ca-ca.pem" -CAkey "$lab/$ca-ca.key" -set_serial 1 \
    -extfile "$lab/leaf.ext" -out "$lab/$ca-peer.pem"
done
openssl x509 -in "$lab/approved-ca.pem" -outform DER -out "$lab/approved-ca.der"

cat > "$lab/network.toml" <<'EOF'
guest_ipv4 = "10.23.0.2"
prefix = 24
gateway = "10.23.0.1"
resolver = "10.24.0.2"

[https]
hostname = "mcp.lab.clavenar.test"
ipv4 = "10.24.0.2"
port = 9443
ca_der = "approved-ca.der"
EOF
CLV_NET_PROFILE="$lab/network.toml" cargo rustc --locked \
  --manifest-path native/kernel/Cargo.toml --features tls-probe \
  --target riscv64gc-unknown-none-elf --target-dir target/tap-mcp --release \
  -- -C "link-arg=-T${PWD}/native/linker/riscv64.ld" -C link-arg=--no-relax
```

Create the route. Forwarding is enabled inside the router namespace.

```bash
sudo ip netns add "$router"
sudo ip netns add "$peer"
sudo ip -n "$router" tuntap add dev tap0 mode tap user "$(id -u)"
sudo ip -n "$router" addr add 10.23.0.1/24 dev tap0
sudo ip -n "$router" link set tap0 up
sudo ip -n "$router" link add to-mcp type veth peer name to-router netns "$peer"
sudo ip -n "$router" addr add 10.24.0.1/24 dev to-mcp
sudo ip -n "$router" link set to-mcp up
sudo ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
sudo ip -n "$peer" link set lo up
sudo ip -n "$peer" addr add 10.24.0.2/24 dev to-router
sudo ip -n "$peer" link set to-router up
sudo ip -n "$peer" route add 10.23.0.0/24 via 10.24.0.1
```

Define the host commands for each run. `start_services` takes the DNS
answer and the certificate name, either `approved` or `other`. It puts
the current server logs in the temporary directory. `boot_lab` saves
a capture named for the run.

```bash
start_services() {
  sudo ip netns exec "$peer" true || return
  sudo -n ip netns exec "$peer" dnsmasq \
    --conf-file=/dev/null --keep-in-foreground --user="$owner" \
    --pid-file="$lab/dnsmasq.pid" --no-resolv --no-hosts --bind-interfaces \
    --listen-address=10.24.0.2 --host-record="mcp.lab.clavenar.test,$1" \
    --log-queries --log-facility=- > "$lab/dns.log" 2>&1 &
  dns_job=$!

  sudo -n ip netns exec "$peer" runuser -u "$owner" -- \
    env PYTHONPATH="$lab/deps:$PWD/platforms/qemu-riscv64-virt" PYTHONDONTWRITEBYTECODE=1 \
    python3 -u - "$lab/$2-peer.pem" "$lab/mcp.key" > "$lab/https.log" 2>&1 <<'PY' &
import sys

import uvicorn
from mcp_fixture import server

server.settings.transport_security.allowed_hosts.append("mcp.lab.clavenar.test:9443")
uvicorn.run(server.streamable_http_app(), host="10.24.0.2", port=9443,
            ssl_certfile=sys.argv[1], ssl_keyfile=sys.argv[2])
PY
  https_job=$!
}

stop_services() {
  sudo ip netns pids "$peer" | xargs -r sudo kill --
  wait "$dns_job" "$https_job" 2>/dev/null || true
}

boot_lab() {
  sudo ip netns exec "$router" runuser -u "$owner" -- \
    qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default \
    -nographic -nic none -global virtio-mmio.force-legacy=off \
    -netdev tap,id=labnet,ifname=tap0,script=,downscript= \
    -device virtio-net-device,netdev=labnet,mac=52:54:00:12:34:56 \
    -object "filter-dump,id=labcap,netdev=labnet,file=$lab/$1.pcap" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
    -rtc base=utc,clock=host \
    -kernel "$PWD/target/tap-mcp/riscv64gc-unknown-none-elf/release/clavenar-kernel"
}
```

Start the approved services on the host. Use the `ss` command to check that
`10.24.0.2:53` and `10.24.0.2:9443` are listening before booting.

```bash
start_services 10.24.0.2 approved
sudo ip netns exec "$peer" ss -lnut
```

Boot once both listeners appear.

```bash
boot_lab success
```

At the guest's `clsh>` prompt, enter these commands.

```text
goal create --allow-mcp-call --https-tx-bytes 32768 --reply-bytes 14
agent run hello --mcp-call
wait hello
recv hello
goal budget
goal close
```

The guest returns `Hello from MCP` and `available=0 reserved=0 spent=14`.
The transmit line shows positive bytes sent and the remaining allowance.
Press `Ctrl+a`, then `x`, to leave QEMU. On the host, inspect the server
log. It shows four POSTs from `10.23.0.2`, with HTTP statuses 200, 202, 200
and 200, and the fixture prints `tools/call text.search`.

```bash
grep -E 'POST /mcp|tools/call text.search' "$lab/https.log"
```

For each row below, run `stop_services`, then the indicated host start
command. Check the listeners again with `sudo ip netns exec "$peer" ss -lnut`.
Boot with the indicated command and enter the same guest sequence with the
specified transmit allowance. Exit QEMU and inspect `$lab/https.log` after
each case, before restarting the services.

| Start on the host | Boot | Transmit bytes | Guest reply |
| --- | --- | --- | --- |
| `start_services 10.24.0.3 approved` | `boot_lab dns-denied` | 32768 | `MCP call destination denied` |
| `start_services 10.24.0.2 other` | `boot_lab ca-denied` | 32768 | `MCP call TLS failed` |
| `start_services 10.24.0.2 approved` | `boot_lab tx-denied` | 1 | `MCP call transmit budget exhausted` |

Use the captures to check where each exchange stops.

```bash
for run in dns-denied ca-denied tx-denied; do
  printf '\n%s\n' "$run"
  tcpdump -nn -r "$lab/$run.pcap" 'host 10.23.0.2 and (udp port 53 or tcp port 9443)'
done
```

The DNS denial has a DNS answer and zero TCP connections. The CA denial
reaches the TLS handshake and produces zero MCP POSTs in its server log.
The one-byte allowance reports `https_tx_sent=0 https_tx_remaining=1`,
with zero DNS or TCP packets from the request.

After the final run, remove the lab from the Linux shell. The packet captures
and server logs are in `$lab` until this cleanup.

```bash
stop_services
sudo ip netns del "$peer"
sudo ip netns del "$router"
rm -r -- "$lab"
```

### Probe a VirtIO block device

Build the kernel, then run these commands from `core` in a Linux terminal.
They create a 1 MiB image with a known prefix and attach it read-only.

```sh
disk="$(mktemp -d)/probe.img"
truncate -s 1M "$disk"
printf 'CLVBLK01' | dd of="$disk" conv=notrunc status=none

qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -global virtio-mmio.force-legacy=off \
  -drive "file=$disk,format=raw,if=none,id=probe,readonly=on" \
  -device virtio-blk-device,drive=probe
```

Before paging, the kernel reads sector 0 with a 500 ms probe deadline. It
prints the capacity in 512-byte sectors and the first eight bytes in disk
order. The probe resets the device before continuing to `clsh>`.
[VirtIO MMIO and block specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)

With several block devices, boot scans the modern transports for a known
Clavenar disk format. It resets an unformatted device before reusing its
queue memory. The QEMU suite attaches an unformatted disk before a
durable journal, commits a rename batch and recovers it after reboot.
Boot can attach one rename journal and one agent checkpoint journal,
each with its own VirtIO queue and interrupt.
Runtime journal writes also recheck the completion queue every 175 ms while
an append is pending. A recheck can recover a missed interrupt within the
original write and flush deadline.
If boot finds a supported durable journal header, it leaves marker and
scratch journal disks untouched. With only a scratch disk attached, its
normal flush and recovery walkthrough still applies.
When several images have the same durable journal type, boot reports
`multiple durable rename journals` or `multiple agent checkpoint journals`.
It leaves those images untouched and still uses a unique journal of the
other type when present.

```text
virtio block sectors=0x0000000000000800 sector0=0x434c56424c4b3031
```

At `clsh>`, run `cat /hello.txt` to confirm the shell responds. Quit QEMU
with `Ctrl+a`, then `x`. Use the regular boot command to try the same
kernel with no disk. The block line appears when a modern device is
attached, and a failed probe reports the error before continuing to the
shell.

### Recover a VirtIO block marker after reboot

Build the kernel, then run this block at the Linux prompt in `core`. It
creates a fresh scratch image and attaches it writable with QEMU's
write-back cache. [QEMU block cache options](https://www.qemu.org/docs/master/system/invocation.html)

```sh
disk="$(mktemp -t clavenar-demo.XXXXXX)"
truncate -s 1M "$disk"
printf 'CLVDEMO1' | dd of="$disk" conv=notrunc status=none

qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -global virtio-mmio.force-legacy=off \
  -drive "file=$disk,format=raw,if=none,id=demo,cache=writeback,readonly=off" \
  -device virtio-blk-device,drive=demo
```

The demo recognizes `CLVDEMO1` followed by zeros across all of sector 0.
On a writable device with negotiated flush support, it writes `CLVSAVE1`
and zero padding to a blank sector 1. Look for `virtio block demo flushed`
before paging. The kernel prints it after the flush completes.
[VirtIO block specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)

Quit QEMU with `Ctrl+a`, then `x`. In the same Linux terminal, boot with
the existing `$disk` attached read-only.

```sh
qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
  -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
  -global virtio-mmio.force-legacy=off \
  -drive "file=$disk,format=raw,if=none,id=demo,readonly=on" \
  -device virtio-blk-device,drive=demo
```

Look for `virtio block demo recovered` before `clsh>`. That line confirms
the full marker sector matched. In the first boot, a read-only attachment
with a blank sector 1 prints `virtio block demo read-only`, and an
unrecognized, nonblank sector 1 prints `virtio block demo sector 1 occupied`.

### Recover a previous journal record

After building the kernel, run this block at the Linux prompt in `core`.
It creates a scratch image whose sector 0 contains `CLVJNL01` followed by
zeros. The journal uses sectors 1 and 2.

```sh
journal_disk="$(mktemp -t clavenar-journal.XXXXXX)"
truncate -s 1M "$journal_disk"
printf 'CLVJNL01' | dd of="$journal_disk" conv=notrunc status=none

boot_journal() {
  qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
    -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
    -global virtio-mmio.force-legacy=off \
    -drive "file=$journal_disk,format=raw,if=none,id=journal,cache=writeback,readonly=$1" \
    -device virtio-blk-device,drive=journal
}

boot_journal off
```

Before paging, expect `virtio block journal flushed` for generation 1 in
sector 1. Exit QEMU with `Ctrl+a`, then `x`, and run `boot_journal off`
again in the same Linux terminal. The next boot recovers generation 1,
writes generation 2 to sector 2 and reports it flushed.

Exit and run `boot_journal on` from the same terminal. Expect
`virtio block journal recovered` for generation 2 in sector 2 with
`payload_prefix=0x434c56534c4f5432` (`CLVSLOT2`).

Exit QEMU again, change one payload byte in sector 2, then boot read-only.

```sh
printf '\000' | dd of="$journal_disk" bs=1 seek=1040 conv=notrunc status=none
boot_journal on
```

Recovery now reports generation 1 in sector 1 with
`payload_prefix=0x434c56534c4f5431` (`CLVSLOT1`). Each boot selects the
highest valid generation. A writable boot with negotiated flush support
updates the other slot and reports success after the flush. A blank journal
starts at generation 1. Duplicate generations or a nonblank journal with
no valid record produce `virtio block journal invalid slots`.

Each record occupies one 512-byte sector. Integers are little-endian.

| Offset | Field |
| --- | --- |
| 0 | 32-bit format version, currently 1 |
| 4 | 32-bit payload length, up to 492 bytes |
| 8 | 64-bit nonzero generation |
| 16 | Payload followed by zero padding |
| 508 | CRC-32 over bytes 0 through 507 |

[CRC-32 algorithm](https://www.rfc-editor.org/rfc/rfc1952.txt)

### Probe the QEMU host bridge

Run this from an interactive terminal in the Core repository after building
the kernel. The host broker creates a private Unix socket and launches
QEMU with a single modern VirtIO console port. The UART carries `clsh>`.
The boot probe exchanges four-byte `PING` and `PONG` messages after Sv39
activation, with a 500 ms deadline. A successful probe leaves the port
available for the host-backed plan. [VirtIO MMIO and console specification](https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html)

```sh
bridge_journal="$(mktemp -d)/host-bridge.sqlite3"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --journal "$bridge_journal" --budget-units 2
```

Look for `host bridge ready` between `Sv39 paging enabled` and `clsh>`.
At the prompt, run the host-backed mock plan example. Press `Ctrl+a`, then
`x`, to exit QEMU. Use `--mode probe-only` to exercise the boot probe by itself.
[Host-backed mock plan](#run-a-host-backed-mock-plan)

Rerun with `--mode silent-probe` to see `host bridge timed out` before the
shell, or `--mode invalid-probe` to see `host bridge invalid reply`.

### Launch a child and collect its result

Only the boot shell starts with a RamFS working directory (`/`). The initial
`hello` task and children launched without a grant (`run hello`, `run echo`,
or `ask`) start with an empty RamFS handle table. Children access RamFS through
explicit file or directory grants. In a child, `open`, `mkdir`, `unlink`,
`rmdir`, `chdir`, and `getcwd` return -1.

The shell stays interactive after `run`. Every launch starts with a cleared
stack and fresh registers and timer state. A parent can reuse its child's
program slot after exit, fault or goal cancellation.

`run hello <directory>` grants the child a read-only directory handle. The
child starts with that single handle and uses `open_at` to read and print
`hello.txt` from the granted directory.

```text
mkdir /notes
write /notes/hello.txt Hello from notes
run hello /notes
recv hello
wait hello
```

`run hello` sends `hello ready` to the shell, and `run echo` sends
`echo ready`. The shell can collect each reply and status independently.

`event` waits for the next child completion. It prints the child's name and
`exited`, `faulted`, or `cancelled`. Try the following after the boot greeting.

```text
run hello
run echo
event
event
recv echo
wait hello
wait echo
event
```

The first two events report both children in completion order. The echo reply
is still available, both waits report status 0, and the last `event` prints
`no child event`.

## Goals and file grants

### Create a goal and inspect its children

The shell can own one goal at a time. By default a goal can launch one child.
`goal create --children 2` or `--children 3` allows further launches while
at least one member is live. Each successful launch uses one place for the
lifetime of the goal, including the agent itself. The goal finishes when its
last live member stops.
`goal create` prints the new goal handle. `goal run hello` or `goal run echo`
prints the ordinary child's launch handle. `goal status` reports `Ready`,
`Running`, `Completed`, `Failed`, or `Cancelled`. The kernel keeps each
member's original launch handle and outcome until the shell closes the goal
or the shell itself stops.

```text
goal create
goal run echo
event
wait echo
ask --read echo hello.txt
wait echo
goal status
goal close
```

The first `wait echo` reports exit status 0. The second launch reuses the
same program slot and exits with status 1 because `echo` rejects file-read
requests. `goal status` still prints `Completed`, the handle from `goal run`
and exit status 0. A running goal returns `goal busy` on close. Closing a
ready or finished goal makes the slot available for a fresh goal.

`agent run <program>` creates an agent in the current goal and prints two
handles. Each goal can admit at most one agent. The agent handle identifies
the record read by `agent status`.
The child handle identifies replies, completion events and the wait result.
The shell remembers both handles for you. Try this at the QEMU prompt.

```text
goal create
agent run echo
wait echo
ask --read echo hello.txt
wait echo
agent status
goal close
```

The two waits report exit statuses 0 and 1. `agent status` prints the agent
and goal handles, followed by `Completed` with the original child handle and
exit status 0. Closing the goal releases the agent. Plain `run` and `goal run`
launch ordinary children.

### Suspend and resume an agent

`agent suspend` pauses a live agent. `agent resume` continues its child from
the same instruction with its saved registers and stack. To see the paused
state with the stock `echo`, start it suspended at its entry point.

```text
goal create
agent run --suspended echo
agent status
event
agent resume
wait echo
agent status
goal close
```

On a fresh boot, the first status prints `Suspended child=<handle>` and
`event` immediately prints `no child event`. After resume, the wait reports
exit status 0 and the final status prints `Completed` with the same child
handle. While an agent is suspended, its goal is `Running`, `goal close`
reports `goal busy`, and `goal cancel` stops the suspended child. If the child
finishes before you type `agent suspend`, the shell prints `agent already finished`.

### Resume a suspended agent through echo

At a fresh `clsh>` prompt, let `echo` resume an agent that can propose a rename.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
agent run --suspended hello --stage-rename final.txt
agent status
agent resume --via echo
wait hello
goal diff
cat /draft.txt
cat /final.txt
goal commit
cat /final.txt
goal close
```

The first status prints `Suspended child=<handle>`. The resume prints
`resumed by supervisor=<handle>` alongside the goal, agent and original
child handles. The grant covers one suspension. After `hello` exits with
status 0, `goal diff` shows
`rename /draft.txt -> final.txt` and `ready to commit`. The first two
reads print `keep` and `cannot open path`. Once the owner commits, reading
`/final.txt` prints `keep`.

### Observe and resume a suspended echo agent

At a fresh `clsh>` prompt, give the agent just enough reply bytes to send
`echo ready`. The shell uses a second instance of the same executable for
the observation and again for the resume.

```text
goal create --reply-bytes 10
agent run --suspended echo
goal observe echo
agent resume --via echo
wait echo
recv echo
goal budget
goal close
```

The observer reports `Running` for the original child and
`available=0 reserved=10 spent=0`. The resume receipt identifies a
supervisor launch and the same agent and child handles printed at launch.
`wait echo` reports exit 0, `recv echo` prints `echo ready`, and the final
budget shows `available=0 reserved=0 spent=10`. The shell collects each
report by its own handle. `event` labels the two kinds of completion
`echo report exited` and `echo exited`.

### Monitor a goal in the background

At a fresh `clsh>` prompt, arm a monitor while the filesystem agent is
suspended. The prompt returns immediately. The supervisor can resume the
agent while the monitor waits for the goal to finish.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt --reply-bytes 0
goal grant-file --stage-rename /draft.txt
agent run --suspended hello --stage-rename final.txt
goal observe --on-finish echo
goal observe --collect
agent resume --via echo
wait hello
goal observe --collect
goal diff
goal commit
cat /final.txt
goal close
```

The first collection prints `pending`. The second prints `Completed` with the
child handle from `agent run`, exit 0 and `available=0 reserved=0 spent=0`.
The rename stays private until the owner reviews and commits it. The final
read prints `keep`. Collecting again prints `no goal monitor to collect`.

To see cancellation, repeat on a fresh boot through the first collection,
then enter

```text
goal cancel
goal observe --collect
wait hello
goal diff
cat /draft.txt
goal close
```

The monitor reports `Cancelled` for that child with `reason=requested`.
The wait prints `hello cancelled reason=requested`. The diff is empty and
the original file contains `keep`.
A deadline that expires while the agent is suspended also wakes the monitor
and the report includes `reason=deadline` and `deadline=expired`.

### Collect a goal cancellation reason

Enter these commands at a fresh `clsh>` prompt to keep the report after closing
a cancelled goal.

```text
goal create
agent run --suspended hello
goal observe --on-finish echo
goal cancel
goal close
wait hello
wait hello
goal observe --collect
goal observe --collect
```

The first wait prints `hello cancelled reason=requested` and the second
prints `no pending launch`. The first monitor collection prints
`Cancelled` and `reason=requested`. The second prints
`no goal monitor to collect`. The QEMU regressions also collect
`reason=deadline` and `reason=cpu-budget` through `wait` after close.
A later wall deadline preserves a child result already recorded at CPU
exhaustion.

```sh
python3 -B -m unittest discover -s tests -k goal_cancel_reason -v
```

### Preempt a busy child at the goal deadline

Run the focused test from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k goal_deadline_preempts_busy_child -v
```

The fixture sets up a 1 ms wall deadline and launches a spinning `grep`
directly in the guest using the QEMU instruction clock. The child confirms
it ran. The wait and goal status report deadline cancellation, and the CPU
balance shows less than one millisecond used. A fresh goal runs `hello`
to a successful exit in the same boot.

### Wait for a suspended child at the goal deadline

Run the focused test from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k wait_suspended_child_until_goal_deadline -v
```

The test queues a 20 ms deadline, a suspended `hello` launch and `wait hello`
in one batch. The shell blocks while the child is still suspended. With no
runnable task, the kernel waits on the RV64 timer. A second boot runs a
standalone `echo` that exits while the shell is waiting.

In both cases the original wait returns `hello cancelled reason=deadline`,
`goal status` reports `deadline=expired`, and `goal budget` shows `cpu_ms=0`.
The result can be collected once. A fresh goal in the same boot checks that
waiting on an untimed suspended child returns `no pending launch` and that
resuming the child allows a successful exit.

### Wait for a child event at the goal deadline

Run the focused test from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k event_waits_for_suspended_child_until_goal_deadline -v
```

The fixture starts `hello` suspended with a 20 ms goal deadline and issues
`event` while the child is still suspended. The timer wakes the shell at
expiry, and `event` prints `hello cancelled`. The next `event` prints
`no child event`. `wait hello` independently reports
`hello cancelled reason=deadline`, and `goal budget` shows `cpu_ms=0`.

In a second boot, a completed `echo` already has a queued event. The first
`event` prints `echo exited` while `hello` is still suspended, and the next
`event` waits for deadline cancellation. For a fresh untimed goal, `event`
prints `no child event` immediately while the child is suspended.

### Wake at the earliest idle deadline

Run the focused test from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k idle_timer_wakes_for_denial_watch_before_goal_deadline -v
```

The fixture suspends `hello` under a 50 ms goal deadline and arms a read
denial watch with a 10 ms timeout. The first `event` reports
`goal monitor cancelled`. The shell collects `read-denial watch expired`
while `hello` is still suspended. The next `event` reports `hello cancelled`,
and `wait hello` collects `reason=deadline` with zero CPU time charged to
the goal.

In a one-second wait with no NIC, QEMU tracing with `-cpu rv64,sstc=false -d int`
shows one machine timer interrupt while the hart is parked. With a healthy
NIC, queue completions wake the hart through the PLIC. The timer still serves
receive deadlines and the 500 ms transmit watchdog. During a `netd` restart,
it also checks reset acknowledgements, stable MAC configuration and the
seed deadline. A VirtIO RNG interrupt wakes the waiting seed read.
[Ethernet fixture](#exchange-an-ethernet-frame-over-virtio-net) · [Restart fixture](#restart-netd-after-a-fault)

### Restart a faulted goal monitor

At a fresh `clsh>` prompt, arm a finish monitor with one restart available
when you collect its report.

```text
goal create --reply-bytes 10
agent run --suspended echo
goal observe --on-finish echo --restart-once
goal observe --collect
agent resume
wait echo
goal observe --collect
goal budget
goal observe --collect
goal close
```

The first collection prints `pending`. After the agent exits, the monitor
reports `Completed` with `available=0 reserved=0 spent=10`. Collecting
again prints `no goal monitor to collect`.

In a temporary build that faults the first finish monitor before call 68,
collection prints the fault and both launch handles, then collects the
replacement's report in the same command. The goal still spends 10 reply
bytes. If both attempts fault before reporting, collection prints the
second fault and the monitor is finished. A fault after call 68 leaves the
queued report available for one collection. A replacement requires the
original goal to remain open and its deadline to be valid.

### Reserve reply bytes for children

Use `goal create --reply-bytes N` to limit the total bytes its children can send
in replies. Both `goal run` and `agent run` inherit the available balance.
Pass `--reply-bytes N` to reserve any amount up to that balance. The shell
accepts unsigned decimal counts, including zero. A plain `goal create` has
an unlimited budget.

```text
goal create --reply-bytes 16
agent run --reply-bytes 17 echo
agent run --suspended --reply-bytes 12 echo
goal budget
agent resume
wait echo
recv echo
goal budget
goal close
```

The 17-byte request fails and leaves the goal ready. The first budget read
prints `available=4 reserved=12 spent=0`. The message `echo ready` costs 10
bytes when queued. On exit the two unused bytes return to the goal, so the
second read prints `available=6 reserved=0 spent=10`. To see a send denied,
create another 16-byte goal and run `agent run --reply-bytes 9 echo`.
`wait echo` reports exit 1, `recv echo` prints `no message` and `goal budget`
prints `available=16 reserved=0 spent=0`.

To share 24 reply bytes between two children, start the first suspended so
its reservation stays live while the shell launches the second.

```text
goal create --children 2 --reply-bytes 24
agent run --suspended --reply-bytes 12 hello
goal run --reply-bytes 13 echo
goal budget
goal run --reply-bytes 12 echo
wait echo
goal budget
agent resume
wait hello
goal budget
goal close
```

| Checkpoint | Output from `goal budget` |
| --- | --- |
| The kernel rejects the 13-byte request | `available=12 reserved=12 spent=0` |
| `echo` sends `echo ready` and exits | `available=2 reserved=12 spent=10` |
| `hello` resumes, sends `hello ready` and exits | `available=3 reserved=0 spent=21` |

Use `agent delegate --reply-bytes N <program>` to start a helper with
bytes from the current agent's remaining reservation. The shell can do this
while the agent is running or suspended. Each helper uses one launch slot
and starts with an empty RamFS handle table by default.

```text
goal create --children 2 --reply-bytes 64
agent run --suspended --reply-bytes 24 hello
agent delegate --reply-bytes 25 echo
goal budget
agent delegate --reply-bytes 12 echo
wait echo
goal budget
agent resume
wait hello
goal budget
goal close
```

| Checkpoint | Output from `goal budget` |
| --- | --- |
| The 25-byte request exceeds the agent's 24 bytes | `available=40 reserved=24 spent=0` |
| `echo` spends 10 bytes and returns 2 to the suspended agent | `available=40 reserved=14 spent=10` |
| `hello` spends 11 bytes and returns its last 3 to the goal | `available=43 reserved=0 spent=21` |

### Grant a file and limit delegation

`goal grant-file <path>` attaches one read-only file to a ready goal. Both
`goal run` and `agent run` pass that file to their child. Try this in QEMU.

```text
write /note old
goal create --reply-bytes 8
goal grant-file /note
rm /note
write /note new
agent run hello
wait hello
recv hello
goal budget
cat /note
goal close
```

`wait hello` reports exit 0. The reply contains `old` and the two-byte line
ending stored by `write`, so the budget prints `available=3 reserved=0 spent=5`.
`cat /note` prints `new` because the shell recreated the path after the grant.
If you try to grant a directory or attach a second file, the shell prints
`cannot grant file`. The goal keeps its existing grant and balance.

To let the agent pass that file to a helper, attach it with
`goal grant-file --delegable` and request it with `agent delegate --with-file`.
The helper receives its own read-only handle at offset zero.

```text
write /note old
goal create --children 2 --reply-bytes 24
goal grant-file --delegable /note
agent run --suspended --reply-bytes 16 echo
rm /note
write /note new
agent delegate --with-file --reply-bytes 5 hello
wait hello
recv hello
cat /note
agent resume
wait echo
goal budget
goal close
```

`recv hello` prints `old` from the original file object. `cat /note` prints
`new` from the recreated file. Both waits report exit 0. The helper spends
5 reply bytes including the line ending, and `echo ready` costs 10, giving
`available=9 reserved=0 spent=15`.

Use `goal grant-file --delegate-to <program> <path>` to choose which helper
may receive the agent's file. The direct agent can read the file itself. The
kernel checks the recipient when the agent requests a helper with `--with-file`.

```text
write /note old
goal create --children 2 --reply-bytes 24
goal grant-file --delegate-to echo /note
agent run --suspended --reply-bytes 16 echo
agent delegate --with-file --reply-bytes 5 hello
goal audit
goal budget
goal cancel
goal close
```

The audit shows `program=hello bytes=5 file=yes denied=file-recipient-not-allowed`.
The budget reads `available=8 reserved=16 spent=0`, and the helper slot is free.
Repeat from `goal create` with `--delegate-to hello`. After `agent delegate`,
run `wait hello` and `recv hello`. The reply is `old`, the audit shows
`accepted child=<handle>`, and the budget reads `available=8 reserved=11 spent=5`.

### Inspect goal CPU time

`goal budget` prints `cpu_ms` alongside the reply and HTTPS transmit
balances. It sums the RV64 time-counter intervals while the goal's
ordinary children, agent or helpers execute in user mode. The total starts
at zero for each new goal and is reported in whole milliseconds.

Run the focused QEMU test from the Core repository root. [QEMU shell tests](../README.md#test-the-guest-only-shell-in-qemu)

```sh
python3 -B -m unittest discover -s tests -k goal_cpu_time_counts_members_while_running -v
```

The fixture runs a busy `echo` first as a goal child and then as a delegated
helper. Both increase the same total. With the agent suspended, a standalone
`echo` launch leaves the goal total steady. The test opens a fresh goal
and checks zero, then runs a child that spends a quantum before blocking on
stdin. The shell reads the same total twice while that child waits.

### Inspect live goal memory

Run `goal budget` in `clsh` to read `writable_pages` and
`helper_writable_pages`. The first counts the stack and data pages of
live goal members. The second counts the subset assigned to delegated
helpers. Suspended and waiting members retain their pages until they
finish. `goal budget --last-closed` reports zero live pages for the
retained closed goal.

The focused QEMU test compares a suspended agent with a live external
helper, cancels the goal, and checks both balances before collecting the
completions.

```sh
python3 -B -m unittest discover -s tests -k goal_writable_pages -v
```

Set a ceiling with `goal create --writable-pages N`. `goal budget`
reports it as `writable_page_limit`. The kernel checks the requested
member's stack and data pages before admitting it. Exceeding the ceiling
refuses the launch. Delegation records `denied=writable-page-budget` in the
goal audit. Completed members return their pages to the goal's allowance.

```sh
python3 -B -m unittest discover -s tests -k goal_writable_page_limit -v
```

Set `--helper-writable-pages N` to limit the live helper group. A helper
launch needs room in both its shared allowance and the whole goal. The
shell reports the separate ceiling as `helper_writable_page_limit` while
the goal is open and after close.

```sh
python3 -B -m unittest discover -s tests -k helper_writable_page_limit -v
```

A local search checkpoint keeps both ceilings. Add `--writable-pages 512`
and `--helper-writable-pages 256` to the goal creation command in the
[local checkpoint walkthrough](#resume-a-local-search-checkpoint).
After reboot, `agent resume` restores the ceilings and `goal budget` reports
them. If the restored program needs more than the whole-goal ceiling,
the journal remains paused. Host-backed searches and native HTTPS
checkpoints retain the whole-goal ceiling and require an unlimited helper
allowance. [Host-backed search recovery](#recover-a-host-mcp-search-checkpoint) · [Native checkpoint ABI](native-syscall-abi.md#native-mcp-checkpoint)

```sh
python3 -B -m unittest discover -s tests -k local_checkpoint_writable_page_limit -v
python3 -B -m unittest discover -s tests -k local_checkpoint_helper_writable_page_limit -v
```

### Limit goal CPU time

At the `clsh>` prompt, set the shared allowance with `goal create --cpu-ms 100`.
`goal budget` reports `cpu_ms`, `cpu_limit_ms` and `cpu_remaining_ms`. Use
`goal status` to see `reason=cpu-budget` if the timer stops the goal at exhaustion.
Omitting `--cpu-ms` gives an unlimited allowance.

Run the QEMU verification from the Core repository root. The fixture starts a
suspended agent and a child that uses some CPU time, then waits on stdin.
A delegated helper loops without syscalls until it spends the remaining
allowance. QEMU's instruction clock lets the test verify that the helper stops
within a shortened slice. The test checks all three cancellations, zero
remaining time and discard of the staged rename before opening a fresh goal.

```sh
python3 -B -m unittest discover -s tests -k goal_cpu_budget -v
```

### Limit CPU time for delegated helpers

In `clsh`, `goal create --children 3 --cpu-ms 100 --helper-cpu-ms 20` sets
a 100 ms goal limit and a 20 ms allowance shared by all delegated helpers.
Helper time counts toward both limits. `goal budget` displays `helper_cpu_ms`,
`helper_cpu_limit_ms` and `helper_cpu_remaining_ms`.

At helper exhaustion, `wait echo` reports
`echo cancelled reason=helper-cpu-budget` for a shell-owned `echo` helper.
The wait result remains collectable once after close. An agent that owns the
helper receives the typed reason through `clv::wait`. The remaining goal
allowance is available to the agent and ordinary children. A later delegation
attempt shows `denied=helper-cpu-budget` in `goal audit` when its other
admission checks pass.

Run the focused verification from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k goal_helper_cpu_budget -v
```

The fixture spends part of a 3 ms helper allowance in one launch, then
cancels a busy helper from the timer during the next launch. The tests check
that the agent resumes and reads its file and that a refusal leaves a free
slot available for an ordinary child. The 1 ms cutoff runs with QEMU
instruction clock shifts 0 and 3. It verifies that the wait completes and
reports `reason=cpu-budget` when both allowances exhaust on the same trap.

The shell collects its helper's reason once after close. A test agent
delegates a separate busy helper and collects the typed reason once through
`clv::wait`.

### Inspect the budget of a closed goal

At a fresh `clsh>` prompt, run an agent and compare its final budget before
and after closing its goal.

```text
goal create --reply-bytes 32 --https-tx-bytes 128 --cpu-ms 100 --helper-cpu-ms 20
agent run hello
wait hello
recv hello
goal budget
goal close
goal budget --last-closed
```

The saved view prints `goal=<handle>` with the handle from `goal create`,
then the same balances as the final open view. The reply line reads
`available=21 reserved=0 spent=11` and the HTTPS line reads
`https_tx_sent=0 https_tx_remaining=128`. The CPU lines show the final
usage and limits for the whole goal and for delegated helpers.

Open another goal to see how the saved budget is replaced.

```text
goal create --reply-bytes 7
agent run --suspended hello
goal close
goal budget --last-closed
goal cancel
wait hello
goal close
goal budget --last-closed
```

The busy close leaves the first goal's saved balances available. After the
successful close, the saved handle belongs to the second goal and the reply
line reads `available=7 reserved=0 spent=0`. The snapshot is available
within the current boot.

The focused QEMU fixture also verifies a nonzero helper CPU charge.

```sh
python3 -B -m unittest discover -s tests -k goal_budget_after_close -v
```

### Inspect RamFS read balances

At a fresh `clsh>` prompt, give the goal 54 bytes and its helpers 18 bytes.
Run one helper search, then try another before resuming the agent.

```text
goal create --children 3 --allow-helper grep --read-bytes 54 --helper-read-bytes 18
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal budget
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal budget
agent resume
wait hello
recv hello
goal budget
goal close
goal budget --last-closed
```

The first helper delivers 18 bytes and spends from both allowances. The
second reports `cannot read requested file` and consumes zero read bytes.
The agent then delivers another 18 bytes from the goal allowance. The last
open and saved budget views both print these read balances.

```text
read_bytes=36 read_limit_bytes=54 read_remaining_bytes=18
helper_read_bytes=18 helper_read_limit_bytes=18 helper_read_remaining_bytes=0
```

Run the focused QEMU check from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k goal_read_budgets_after_close -v
```

### Watch for a reply-budget denial

Arm a watch at threshold two. Keep `hello` suspended while `echo` sends
one 10-byte reply and then tries another with a nine-byte reservation.

```text
goal create --children 3 --reply-bytes 32
goal observe --on-reply-budget-denial echo --after-denials 2
agent run --suspended --reply-bytes 10 hello
goal run --reply-bytes 10 echo
wait echo
recv echo
event
goal observe --status
goal run --reply-bytes 9 echo
wait echo
recv echo
event
goal observe --status
goal observe --collect
agent resume
wait hello
recv hello
event
event
goal audit --replies
goal budget
goal close
goal observe --collect
goal observe --collect
```

Status shows `denials=0/2` after the successful send and `denials=1/2`
after the refused send. The first collection reports `pending`. Resuming
`hello` produces a second denial when its 11-byte reply exceeds its
10-byte reservation. The two events report `hello exited` and
`goal monitor exited`. The audit shows all three decisions and the budget
shows `available=22 reserved=0 spent=10`. Collection after goal close
reports the first denial with `requested=10` and `suppressed=1`. The next
collection reports `no goal monitor to collect`.

This watch also counts rejected stdout charges and supports the same
`--status`, `--disarm`, `--timeout-ms` and `--restart-once` behavior as the
read watches. The QEMU checks cover stdout and one replacement after a
monitor fault. Run them from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k reply_budget_denial_watch -v
```

### Replay a reply-budget rule

At `clsh>`, keep `hello` suspended while one `echo` launch spends 10 reply
bytes and a second attempts the same reply with just nine bytes reserved.
Then resume `hello` with its 10-byte reservation for an 11-byte reply. Keep
the goal open while replaying its audit at two thresholds.

```text
goal create --children 3 --reply-bytes 32
agent run --suspended --reply-bytes 10 hello
goal run --reply-bytes 10 echo
wait echo
recv echo
goal run --reply-bytes 9 echo
wait echo
recv echo
agent resume
wait hello
recv hello
goal audit --replies
goal observe --replay-reply-budget --after-denials 2
goal observe --replay-reply-budget --after-denials 3
goal budget
goal close
```

Both queries report `matches=2 overwritten=0` and identify the denied
`echo` launch with `requested=10`. The threshold-two query reports
`result=would-trigger` and the threshold-three query reports
`result=below-threshold`. The budget shows `available=22 reserved=0 spent=10`.

Replay counts denied IPC and stdout charges. The default threshold is one,
and `--after-denials` accepts 1–16. The threshold uses the goal's denial
total, including overwritten audit rows. Any queued live alert is still
available through `goal observe --collect`.

The five-denial fixture reports `matches=5 overwritten=1`, `would-trigger`
at threshold five and `below-threshold` at six. It identifies the first
retained denial and verifies zero matches in a fresh goal. A second run
overwrites one successful reply and one refusal and reports `matches=5
overwritten=2`. Run the IPC, stdout and rollover checks from the Core
repository root.

```sh
python3 -B -m unittest discover -s tests -k reply_budget -v
```

### Replay denials after closing a goal

At `clsh>`, run `echo` with a nine-byte reply reservation, then close the
goal to inspect and replay the refusal. [Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
goal create --reply-bytes 9
goal run --reply-bytes 9 echo
wait echo
recv echo
goal close
goal audit --last-closed --replies
goal observe --replay-reply-budget --last-closed
goal create --reply-bytes 9
goal observe --replay-reply-budget
goal observe --replay-reply-budget --last-closed
goal close
goal observe --replay-reply-budget --last-closed
```

The saved reply audit shows one denied charge. The first replay query
identifies the original goal and reports `matches=1` and
`result=would-trigger`. While the second goal is open, replay
shows its zero denials and `--last-closed` still selects the first goal.
After the second close, `--last-closed` shows the second goal's zero denials.

Use `--last-closed` with read-budget, read-scope, reply-budget or egress
replay. `goal audit --last-closed` shows saved delegation decisions. Select
another saved view with `--reads`, `--replies`, `--egress`, `--reflexes`,
`--renames` or `--publication`.
The QEMU suite checks the same 32 matches and 28 overwritten rows before
and after a read-budget goal closes. It verifies that a busy close leaves
the previous snapshot available and that a successful close replaces it.
The scope, reply and egress fixtures check the saved rows and totals.
[QEMU shell tests](../README.md#test-the-guest-only-shell-in-qemu) · [Trace a rename](#trace-a-rename-commit-to-its-reviewer)

### Inspect delegation and reply decisions

Use `goal audit` to see why the kernel accepted or denied each helper launch.
This example uses the boot file and a suspended agent so the three decisions
can be reproduced at the shell prompt.

```text
goal create --children 2 --reply-bytes 24
goal grant-file /hello.txt
agent run --suspended --reply-bytes 16 echo
agent delegate --with-file --reply-bytes 5 hello
agent delegate --reply-bytes 17 hello
agent delegate --reply-bytes 11 hello
wait hello
goal audit
goal budget
goal cancel
goal close
goal audit --last-closed
goal create
goal audit
goal audit --last-closed
goal close
goal audit --last-closed
```

The audit shows `denied=no-delegable-file` for the ordinary file grant,
`denied=insufficient-reply-bytes` for the 17-byte request, and
`accepted child=<handle>` for the 11-byte request. The first two attempts
leave the agent's 16 bytes and the helper slot available. After `wait hello`,
the balance is `available=8 reserved=5 spent=11`.

The goal retains its four most recent decisions in chronological order.
`overwritten` counts older decisions that have been discarded.
`goal audit --last-closed` shows the same rows and original goal handle
after close, even while the new goal's own audit is empty. Closing the new
goal replaces the saved history with its empty audit.

`goal audit --replies` shows whether each child's reply fit its own remaining
allowance. For example, the `echo` helper tries to send the 10 bytes in
`echo ready`.

```text
goal create --children 2 --reply-bytes 24
agent run --suspended --reply-bytes 16 hello
agent delegate --reply-bytes 9 echo
wait echo
goal audit
goal audit --replies
goal budget
goal cancel
goal close
```

Repeat with a 10-byte allowance in the `agent delegate` command. `goal audit`
shows an accepted launch in both runs. The reply audit identifies that same
child handle and shows the decision at the time of the send.

| Helper allowance | Exit status | Reply audit after the child handle | Goal budget after the wait |
| --- | --- | --- | --- |
| 9 | 1 | `bytes=10 remaining_before=9 denied=insufficient-reply-bytes` | `available=8 reserved=16 spent=0` |
| 10 | 0 | `bytes=10 remaining_before=10 sent` | `available=8 reserved=6 spent=10` |

Each goal keeps the last four reply-budget decisions independently of its
delegation history. Both histories can be read repeatedly until `goal close`.

### Cancel a goal

You can cancel a ready goal directly at the shell prompt.

```text
goal create
goal cancel
goal status
event
goal close
```

The status is `Cancelled`. On a fresh boot, `event` prints `no child event`
because this goal never launched a child. Cancelling a running goal stops
all its live members before the command returns. Its status is then
`Cancelled child=<handle>`. For each child it launched, the shell can
collect a completion event, a wait result and any reply already sent through
`recv <name>`. The stock `echo`
exits quickly. If it finished first, `goal cancel` prints `goal already finished`.

To cancel a goal with both a live child and a pending rename, start a fresh boot.

```text
write /draft.txt keep
goal create
goal stage-rename /draft.txt final.txt
agent run --suspended hello
goal cancel
wait hello
goal diff
goal audit --publication
cat /draft.txt
goal close
```

The shell prints `goal cancelled` and `staged rename discarded`. The wait
reports that `hello` was cancelled, the diff is empty, and the audit shows
`outcome=discarded-by-cancel`. The original file still prints `keep`.

### Cancel a reviewed rename

On a fresh boot, let the agent finish and review its proposed rename.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
```

When the diff reports `ready to commit`, cancel the goal twice.

```text
goal cancel
goal cancel
goal audit --publication
goal diff
cat /draft.txt
goal close
```

Both calls print `goal already finished`. The first also prints
`staged rename discarded`. The audit contains exactly one row for
`/draft.txt` and `final.txt`, with `base=2 revision=2 outcome=discarded-by-cancel`.
The diff is empty and `/draft.txt` still contains `keep`.

To check the reverse order, repeat the first block on a fresh boot, then run
these commands while the review is valid.

```text
goal commit
goal cancel
goal audit --publication
cat /final.txt
goal close
```

The audit contains one row with `base=2 revision=3 outcome=published`.
Cancellation prints only `goal already finished`, and `/final.txt` contains `keep`.

### Give a goal a deadline

Paste this block at a fresh `clsh>` prompt. The 15 seconds start at
`goal create`. The first status shows `Running` and the absolute deadline
in guest nanoseconds.

```text
write /draft.txt keep
goal create --timeout-ms 15000
goal stage-rename /draft.txt final.txt
agent run --suspended hello
goal status
```

Leave QEMU running for 15 seconds, then enter

```text
wait hello
goal status
goal diff
goal audit --publication
cat /draft.txt
goal close
```

`wait hello` prints `hello cancelled reason=deadline`. The goal status
shows `Cancelled` and `deadline=expired`. The diff is empty and the audit contains one row
with `base=2 revision=2 outcome=discarded-by-expiry`. The source still
contains `keep`.

To see how the deadline applies after a child finishes, start a fresh boot
and paste this block.

```text
write /draft.txt keep
goal create --timeout-ms 15000 --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
```

The child exits successfully and the diff reports `ready to commit`.
Leave QEMU running for 15 seconds, then enter

```text
goal commit
goal status
goal audit --publication
cat /draft.txt
goal close
```

Commit prints `goal deadline expired`. The goal still reports `Completed`,
and the audit records `discarded-by-expiry`. To try the other ordering,
repeat the setup on a fresh boot and enter `goal commit` immediately after
`goal diff`. Once the deadline passes, the audit still shows one
`outcome=published` and `cat /final.txt` prints `keep`.

### Observe a goal from a separate process

Paste these commands at a fresh `clsh>` prompt. The shell starts `echo`
as a read-only observer and prints the snapshot it collected.

```text
goal create --timeout-ms 15000 --reply-bytes 24
agent run --suspended --reply-bytes 12 hello
goal observe echo
```

The first report shows `Running` with the original `hello` child handle,
an absolute `deadline_ns`, and `available=12 reserved=12 spent=0`. The
observer runs outside the goal even though its only member slot is occupied.
Leave QEMU running for 15 seconds, then enter

```text
goal observe echo
goal audit --replies
wait hello
goal close
```

The second report shows `Cancelled` for the same child, `deadline=expired`
and `available=24 reserved=0 spent=0`. The reply audit shows `entries=0`
and `wait hello` reports `hello cancelled reason=deadline`. Each observation
launches a fresh `echo` and collects its reply and exit status. A running ordinary
`echo` can continue while the observer runs. Immediate observations,
delegated resumes and rename reviews share task 5. A background monitor
can wait in task 6 while any of them runs.

## Requests, replies and file streams

`ask hello hello from shell` launches `hello` with an `Echo` request and prints the
echoed reply `hello from shell`. `ask echo hello from shell` sends the same
request to `echo`. The request is available to the child when it starts.

`askat hello /notes todo.txt` grants access to `/notes` and sends a `ReadFile`
request for `todo.txt`. The shell prints up to 64 bytes of file data, reports an
empty file, or reports a failed read.

```text
mkdir /notes
write /notes/todo.txt Hello from notes
askat hello /notes todo.txt
wait hello
```

Put `--echo` or `--read` before the program name to select a request kind
explicitly. In a fresh QEMU shell, the first two launches below grant the
same directory and send the same bytes. The first prints `hello.txt` and
the second prints `Hello from RamFS`. The third prints
`read denied: no directory grant` because the child has no directory handle.
The fourth grants the root directory but asks for a missing file, so it prints
`cannot read requested file`. The four waits report exit statuses 0, 0, 1 and 1.

```text
askat --echo hello / hello.txt
wait hello
askat hello / hello.txt
wait hello
ask --read hello hello.txt
wait hello
askat hello / missing.txt
wait hello
```

`askfile hello <path>` grants `hello` read access to one file. The shell opens
the file, launches the child and closes its own handle. The child reads directly
from its handle and replies with up to 64 bytes. A directory is rejected at launch.

```text
mkdir /notes
write /notes/report approved
askfile hello /notes/report
wait hello
```

The shell prints `approved` and reports that `hello` exited with status 0.

`askfile --stream hello <path>` grants the same read-only file and a write
end of a 32-byte pipe. The shell reads until EOF and prints the file bytes.
In QEMU, the first two commands below print all 77 bytes of `/about.txt`,
including its line ending. The wait reports exit status 0.

```text
cat /about.txt
askfile --stream hello /about.txt
wait hello
```

An empty file produces no bytes. The shell returns to the prompt at EOF,
and `wait hello` collects the child's exit status or fault separately.
While the shell drains a pipe, the kernel pauses routine switch and exit
traces on the shared UART so they do not interrupt the file contents.
Fault diagnostics still appear immediately.

The shell records the latest successful launch handle for each program.
`wait <program>` waits for completion. For a protected exit or fault it
reports the kind, and `wait --show-protected <program>` collects the
retained status or cause. Ordinary waits collect the exact value once.
`recv <program>` waits for the selected child's reply or completion. A
queued reply remains available after exit or fault. Relaunching a program
invalidates its previous handle and discards the results for that handle.
A failed launch preserves the previous handle and its results.

### Send data through stdin and stdout

The boot shell reads operator input from the UART. `ask --stdio echo`
gives `echo` separate stdin and stdout pipes. The shell writes input and
drains the echoed chunks before sending more. Once all input has been
sent, it closes stdin and reads stdout through EOF.

```text
ask --stdio echo 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz
wait echo
```

The input is longer than a pipe's 32-byte capacity. The shell prints all of
it in order, and `wait echo` reports exit status 0. Run `ask --stdio echo`
with no text to check that closing empty stdin also lets the child exit.

The QEMU suite checks the pipe round trip in the default image. Its UART
fixture starts standalone and guest-only probes with a queued byte. The
boot shell receives each full marker after the probe's read is denied.
[Run the UART-input test](../README.md#test-the-guest-only-shell-in-qemu)

### Search a granted file with grep

`grep -F <pattern> <path>` runs the native search program on one read-only
file. It selects whole lines containing a case-sensitive literal. Single or
double quotes can enclose a pattern with spaces. An empty quoted pattern
selects every line. The shell passes the opened file and the pattern together.
A delegated search receives the same arguments using the agent's file grant.
The interactive shell accepts up to 256 bytes for the entire command line.
The launch argument can hold up to 64 bytes.

```text
write /build.log ERROR disk full
grep -F ERROR /build.log
goal create --children 2 --reply-bytes 32
goal grant-file --delegate-to grep /build.log
agent run --suspended --reply-bytes 32 echo
agent delegate --with-file --reply-bytes 17 grep -F ERROR
wait grep
recv grep
goal audit --replies
goal cancel
goal close
```

Both searches print `ERROR disk full`. The stored CRLF brings the reply to
17 bytes, so the audit shows `bytes=17 remaining_before=17 sent`. Repeat from
`goal create` with a helper allowance of 16. The helper exits with status 2,
`recv grep` prints `no message`, and the audit records
`bytes=17 remaining_before=16 denied=insufficient-reply-bytes`.

The search reads through the file and returns all selected bytes in one reply,
preserving line endings and a final unterminated line. Exit status 0 means a
match, 1 means no matches, and 2 means an input or output error. If the
matching lines exceed 64 bytes in total, the shell prints
`grep result exceeds 64 bytes`. The error reply contains zero file bytes.
An empty match result prints nothing. `wait grep` can also collect the exit
status after a direct search.

## Delegation and read limits

### Restrict delegated helper launches

Use `goal create --allow-helper <program>` to choose the only program an
agent may launch as a helper for that goal. The choice is fixed at creation
and applies whether or not the helper requests a file. The goal owner can
still launch any eligible program directly with `goal run` or `agent run`.
A delegated file must also permit the chosen recipient.

At the QEMU prompt, give a suspended `echo` agent 18 reply bytes and allow
`grep` as its helper.

```text
goal create --children 2 --reply-bytes 18 --allow-helper grep
goal grant-file --delegable /hello.txt
agent run --suspended --reply-bytes 18 echo
agent delegate --reply-bytes 18 hello
goal budget
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal audit
goal audit --replies
goal budget
goal cancel
goal close
```

The `hello` request prints `cannot delegate child`. The first budget check
shows `available=0 reserved=18 spent=0`. The second request uses the open
helper slot, and `recv grep` prints `Hello from RamFS`. With its CRLF the
reply is exactly 18 bytes. The delegation audit shows
`program=hello bytes=18 file=no denied=helper-not-allowed` followed by
an accepted `grep` launch. The reply audit shows `bytes=18 remaining_before=18 sent`,
and the final balance is `available=0 reserved=0 spent=18`.

### Pin the argument for a delegated file

Use `goal grant-file --delegate-to <program> --argument <literal> <path>`
to bind the helper's launch argument to the file grant. The kernel compares
the bytes, including case and spaces, for both shell- and agent-issued
file delegations. Single or double quotes can enclose spaces or an empty
literal. The maximum is 64 bytes.

At a fresh `clsh>` prompt, let the shell request `Hello` and the agent
request `RamFS`. Both strings occur in `/hello.txt`.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument RamFS /hello.txt
agent run --suspended hello --delegate --with-file --reply-bytes 18 grep -F RamFS
agent delegate --with-file --reply-bytes 18 grep -F Hello
goal audit
goal budget
goal audit --reads
agent resume
wait hello
recv hello
goal audit
goal audit --reads
goal budget
goal close
```

The first audit shows `denied=argument-not-allowed caller=shell`.
The agent still holds its full reply reservation (`reserved=36 spent=0`),
and `read_bytes=0`. After `agent resume`, the audit shows an accepted
helper with `caller=agent`. `recv hello` prints `Hello from RamFS` and
the final totals are 18 bytes read and 36 bytes spent on the helper's reply
and the agent's forwarded reply.

The grant controls the argument delivered at launch. An admitted helper
receives a read-only handle to the file and spends from the applicable read
budgets. A helper launched without the file uses the goal's ordinary
delegation rules.

### Limit file reads to a directory

`goal create --read-under /home/work` allows a goal member to read a granted
file only while it belongs to that directory or a descendant. RamFS checks
the opened file on each read by a child, agent or delegated helper. The shell
can grant a file from elsewhere to exercise the denial at read time.

At a fresh `clsh>` prompt, run the same agent in two goals.

```text
mkdir /home
mkdir /home/work
mkdir /private
write /home/work/draft.txt keep
write /private/draft.txt secret
goal create --read-under /home/work
goal grant-file /home/work/draft.txt
agent run hello
wait hello
recv hello
goal audit --reads
goal close

goal create --read-under /home/work
goal grant-file /private/draft.txt
agent run hello
wait hello
recv hello
goal audit --reads
goal close
```

The first reply contains `keep`. The audit reports `read_bytes=6`, including
the line ending written by `write`. In the second run the grant succeeds,
`hello` exits 1 and the reply is `cannot read requested file`. The audit
identifies its child launch handle and shows `bytes=0 denied=outside-read-scope`
and `read_bytes=0`.

A retained file that has been unlinked has no parent in the tree and fails
the same check. The boot files belong to `/`. The shell can combine
`--read-under` with a byte budget or a separate `--rename-under` directory.

### Watch for a read-scope denial

At a fresh `clsh>` prompt, arm the `echo` monitor before starting the goal's
children. The two helpers and the agent will each try to read the granted
file outside the goal's directory. Set the alert threshold to three denials.

```text
mkdir /work
mkdir /private
write /private/input.txt private
goal create --children 3 --allow-helper grep --read-under /work
goal grant-file --delegate-to grep /private/input.txt
goal observe --on-read-denial echo --after-denials 3
goal observe --collect
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F private
wait grep
recv grep
goal observe --collect
agent delegate --with-file --reply-bytes 18 grep -F private
wait grep
recv grep
goal observe --collect
agent resume
wait hello
recv hello
goal audit --reads
goal observe --collect
goal observe --collect
goal close
```

Collection prints `pending` immediately before the first denial and after
each of the two helper denials. All three reads fail and the audit shows
`read_bytes=0`. Collection after the third denial prints one
`read-denial alert` with the goal handle, the first `grep` launch handle,
`requested=128`, and `denied=outside-read-scope suppressed=2`. Match the
launch and request size to the first audit entry. The next collection
prints `no goal monitor to collect`.

The threshold accepts 1 through 16 and defaults to 1. To disarm the watch,
repeat from a fresh boot and enter `goal observe --disarm` after the
second helper denial, before resuming `hello`. The third denial appears in
the audit and collection prints `no goal monitor to collect`. Disarm frees
the slot for another watch. Goal cancellation, expiry and closure also
revoke a watch that has yet to send an alert. An alert already queued
remains collectable after closure. Each watch counts further scope denials
up to collection.

To check automatic cancellation, repeat the first block on a fresh boot
with `--after-denials 4` and stop before `goal close`. After the third
denial, the first collection prints `goal monitor cancelled`. You can
then arm `goal observe --on-finish echo` on the same goal. Collect that
report with `goal observe --collect`.

Run the read-denial watch regressions from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k denial_watch -v
```

The default image checks two goals that each end after one denied read.
At threshold 2, the shell collects the cancellation and starts a finish
monitor on the same goal. At threshold 1, the shell waits for the monitor's
completion event, closes the goal and collects its alert once.

The fixture first disarms a threshold-16 watch after one denial. The next
32 reads are still denied and audited, and collection finds no monitor.
A fresh goal arms another watch and attempts 32 reads with sizes from 1
through 32 bytes. The read audit reports `read_bytes=0`, `entries=4` and
`overwritten=28`. Its retained rows show requests of 29 through 32 bytes.
The single alert identifies the original 1-byte request and reports
`suppressed=31`.

### Watch for a read-budget denial

At a fresh `clsh>` prompt, set a one-byte goal budget and arm an alert
after two budget denials. `grep` and `hello` each request the 18-byte
boot file.

```text
goal create --children 2 --allow-helper grep --read-bytes 1
goal grant-file --delegate-to grep /hello.txt
goal observe --on-read-budget-denial echo --after-denials 2
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal observe --collect
agent resume
wait hello
recv hello
goal audit --reads
goal observe --collect
goal observe --collect
goal close
```

Both reads fail. Collection shows `pending` after `grep`. After `hello`
exits, the watch reports the first `grep` handle with `requested=128`,
`denied=insufficient-read-bytes limit=goal` and `suppressed=1`. The read
audit shows two denials at `remaining_before=1` and `read_bytes=0`.
The next collection prints `no goal monitor to collect`.

To check the helper limit, repeat with `--children 3 --read-bytes 36
--helper-read-bytes 18` and omit `--after-denials 2` to use the default
threshold of one. Run the four commands from `agent delegate` through
`goal observe --collect` twice before resuming `hello`. The first helper
reads 18 bytes and collection shows `pending`. The second helper is denied
and the alert reports `limit=helper suppressed=0`. The resumed `hello`
reads the remaining 18 goal bytes, giving `read_bytes=36` in the audit.

The scope and budget watches share the same monitor slot.

### Select a read-budget limit for a watch

Use `--limit goal` or `--limit helper` to count denials attributed to that
allowance in the read audit. This example arms a goal-limit watch. `grep`
hits the one-byte helper limit and `hello` hits the two-byte goal limit.

```text
goal create --children 2 --allow-helper grep --read-bytes 2 --helper-read-bytes 1
goal grant-file --delegate-to grep /hello.txt
goal observe --on-read-budget-denial echo --limit goal
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal observe --collect
agent resume
wait hello
recv hello
goal audit --reads
goal observe --collect
goal observe --collect
goal close
```

Collection after `grep` reports `pending`. The final alert identifies
`hello` with `requested=64`, `limit=goal` and `suppressed=0`. The read
audit shows both denials and `read_bytes=0`.

For the helper case, use `--limit helper` and skip the collection after
`grep`. The final alert identifies `grep` with `requested=128`,
`limit=helper` and `suppressed=0`. To count both limits, arm the watch with
`--after-denials 2` without a limit selector. That run reports the first
`grep` denial with `suppressed=1`.

### Replay a read-budget rule

Keep the goal open after its children finish to try different selectors and
thresholds on its recorded decisions. At `clsh>`, run a helper read that
spends 18 bytes, a helper denial at the remaining helper allowance, and an
agent denial at the remaining goal allowance.

```text
goal create --children 3 --allow-helper grep --read-bytes 20 --helper-read-bytes 18
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
agent resume
wait hello
recv hello
goal audit --reads
goal observe --replay-read-budget --limit goal
goal observe --replay-read-budget --limit helper
goal observe --replay-read-budget --limit helper --after-denials 2
goal observe --replay-read-budget --after-denials 2
goal audit --reflexes
goal close
```

Each explicit selector reports one match. With `--after-denials 2`, the
helper selector reports `result=below-threshold` and the combined selector
reports `result=would-trigger`. The `first retained match` line identifies
the matching child and requested bytes. The reflex audit is empty.

Replay evaluates the threshold against the goal's denial total for the
selected rule. The default threshold is 1, and `--after-denials` accepts
1–16. At threshold five, the burst test reports 32 matches and
`would-trigger` for the goal and combined rules with 28 rows overwritten.
The helper rule reports zero matches and `below-threshold` on the same goal.

```sh
python3 -B -m unittest discover -s tests -k read_budget_replay -v
```

### Replay a read-scope rule

At a fresh `clsh>` prompt, make a helper read under `/work` exceed its
budget. Then unlink the file while `hello` still holds its descriptor. The
resumed agent's read produces an `outside-read-scope` decision.

```text
mkdir /work
write /work/input.txt RamFS
goal create --children 2 --allow-helper grep --read-under /work --read-bytes 0
goal grant-file --delegate-to grep /work/input.txt
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
rm /work/input.txt
agent resume
wait hello
recv hello
goal audit --reads
goal observe --replay-read-scope
goal observe --replay-read-scope --after-denials 2
goal audit --reflexes
goal close
```

The combined read audit shows both denials. Scope replay reports `matches=1`
and identifies `hello` with `requested=64` on the `first retained match`
line. The result is `would-trigger` at the default threshold of one and
`below-threshold` at two. The reflex audit is empty.

Scope replay uses the combined audit for `--read-under` goals. At threshold
five, the burst test reports 32 matches, 28 overwritten rows and
`result=would-trigger`. The budget rule reports zero denials in that run.
A goal without `--read-under` reports zero scope matches and zero
overwritten scope rows even if its budget audit rolled over.

```sh
python3 -B -m unittest discover -s tests -k read_scope_replay -v
```

### Revoke file access on a read-budget denial

Arm a one-denial budget watch with `--revoke-file`. The 17-byte helper
limit denies `grep`'s read of the 18-byte file while `hello` is suspended.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --helper-read-bytes 17
goal grant-file --delegate-to grep /hello.txt
goal observe --on-read-budget-denial echo --revoke-file
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
event
event
goal audit --reflexes
agent resume
wait hello
recv hello
goal audit --reads
cat /hello.txt
goal observe --collect
goal observe --collect
goal audit --reflexes
goal close
goal audit --last-closed --reflexes
```

The events report `grep exited` and `goal monitor exited`. When the monitor
exits, it has queued its alert and applied the same revocation as
`goal revoke-file`. This covers issued goal descriptors and any staged
rename derived from a revoked grant. `hello` resumes with its old descriptor,
reports `cannot read requested file`, and the audit shows `read_bytes=0`.
The shell still reads `/hello.txt` directly. Collection reports the helper
denial with `action=revoke-file`. The next collection reports `no goal
monitor to collect`. All three reflex audit queries show the same row with
the monitor and first denied child handles, `requested=128`, the helper denial,
`action=revoke-file`, `revoked_descriptors` and `rename_discarded=no`.
The descriptor count includes `hello`'s issued descriptor and includes
`grep`'s if it was live when the action ran.

For the alert-only case, use `goal observe --on-read-budget-denial echo`.
The resumed `hello` reads 18 bytes and collection reports the helper denial.
The active and saved reflex audits report `entries=0 overwritten=0` for
alert-only and dry-run watches. Disarming a pending watch releases its
authority to revoke files.

### Preview file revocation for a read-budget denial

Add `--dry-run` to `--revoke-file` to see which effects the action would
have had. Enter these commands at a fresh `clsh>` prompt. The helper's
17-byte allowance is one byte short of the file size.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --helper-read-bytes 17
goal grant-file --delegate-to grep /hello.txt
goal observe --on-read-budget-denial echo --limit helper --revoke-file --dry-run
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
event
event
goal audit --reflexes
agent resume
wait hello
recv hello
goal audit --reads
goal observe --collect
goal audit --reflexes
goal close
```

The events report `grep exited` and `goal monitor exited`. `recv hello`
prints `Hello from RamFS` and the read audit shows `read_bytes=18`. The
alert includes `action=revoke-file mode=dry-run`, a positive
`would_revoke_descriptors` count and `would_discard_rename=no`. The saved
count includes `hello`'s descriptor even though the agent has exited by
collection. Both reflex audit queries show `entries=0 overwritten=0`.

Repeat with `--dry-run` removed to apply the revocation. The read audit
then shows `read_bytes=0` and the reflex audit has one applied action row.

### Inspect a read-denial watch

At `clsh>`, arm a dry run that needs two helper-budget denials. Use
`goal observe --status` to check the rule and its progress.

```text
goal create --children 3 --allow-helper grep --read-bytes 18 --helper-read-bytes 17
goal grant-file --delegate-to grep /hello.txt
goal observe --on-read-budget-denial echo --limit helper --after-denials 2 --revoke-file --dry-run
goal observe --status
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
event
goal observe --status
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
event
event
goal observe --status
goal observe --status
goal observe --collect
goal observe --status
agent resume
wait hello
recv hello
goal close
```

Status shows `state=armed` at `denials=0/2` and `denials=1/2`, with
`limit=helper` and `action=revoke-file mode=dry-run` on the line. The two events
after the second attempt report `grep exited` and `goal monitor exited`.
Both status reads then show `state=alert-queued` and `denials=2/2`. Collect
the preview once. The next status reports `no read-denial watch`, and
the resumed agent reads `Hello from RamFS`.

### Expire a read-denial watch

At `clsh>`, suspend the agent and arm a live revocation watch with a
one-second timeout.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --helper-read-bytes 17
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello
goal observe --on-read-budget-denial echo --limit helper --revoke-file --timeout-ms 1000
```

Wait until `goal observe --status` shows `state=expired` and `denials=0/1`.
Then delegate the helper read.

```text
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
goal observe --collect
goal audit --reflexes
agent resume
wait hello
recv hello
goal audit --reads
goal close
```

The helper reports `cannot read requested file`. The shell collects
`read-denial watch expired` and the reflex audit shows
`entries=0 overwritten=0`. The resumed agent reads `Hello from RamFS`
and the read audit shows `read_bytes=18`.

The watch tests also cover collecting an accepted alert after the deadline
and a pre-send fault whose pending retry expires. Run the watch checks from
the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k denial_watch -v
```

### Collect a reflex alert after a monitor fault

Run the breakpoint regression from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k fault_at_alert_send -v
```

The test builds `target/qemu-reflex-fault-test` with a replacement `echo`.
At threshold one, it faults just before sending the alert. The shell
reports `faulted scause=0x0000000000000003`, the reflex audit is empty, and
the resumed agent reads 18 bytes. At threshold two, `echo` faults as soon
as the kernel accepts the alert. The resumed agent receives zero bytes,
the reflex audit has one row, and collection prints that alert with
`suppressed=1 action=revoke-file` and the same trap cause. The action row
is identical after collection. In each case the shell can arm a fresh
watch after collecting the result.

### Restart a faulted read-denial watch

Add `--restart-once` to a scope or budget watch to allow one replacement
when `goal observe --collect` receives a fault before the alert send.
The replacement keeps the original first denial, count, threshold and
action, including dry-run mode for a revocation preview. Collection reports
the faulted and replacement launch handles.

Run the watch regressions from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k denial_watch -v
```

The fixture first faults a threshold-one budget watch armed with
`--limit helper --revoke-file --restart-once`. The recovery case records
a second helper denial while the retry is pending. Status shows
`state=retry-pending` at `denials=1/1` and `denials=2/1`, until collection
starts the replacement. The replacement samples
both denials, reports the first helper with `suppressed=1` and applies one
revocation. With `--dry-run` it reports the preview, the resumed agent
reads 18 bytes and the reflex audit is empty.
The second-fault case leaves the watch with one denial so the replacement
faults too. Collection reports its trap cause and the reflex audit is
empty. The tests also revoke pending retries by disarm, goal cancellation,
expiry and goal close. A post-send fault with `--restart-once` reports the
accepted alert and leaves one action row.

### Share a RamFS read budget

`goal create --read-bytes N` sets the total regular-file bytes RamFS may
deliver to the goal's children, agent and helpers combined. Each open file
keeps its own cursor. Each successful read spends from the same goal total,
even when two members read the same file. The default allowance is unlimited.
The reply budget controls IPC output independently.

At the QEMU prompt, let a `grep` helper read the 18-byte boot file before
resuming the `hello` agent that granted it access.

```text
goal create --children 2 --reply-bytes 36 --allow-helper grep --read-bytes 18
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
agent resume
wait hello
recv hello
goal audit --reads
goal close
```

Repeat with `--read-bytes 36` in the first command.

| Read limit | `recv grep` | `recv hello` | `goal audit --reads` |
| --- | --- | --- | --- |
| 18 | `Hello from RamFS` | `cannot read requested file` (exit 1) | `hello` is denied with `remaining_before=0`. The total is `read_bytes=18`. |
| 36 | `Hello from RamFS` | `Hello from RamFS` (exit 0) | Both reads deliver 18 bytes. The total is `read_bytes=36`. |

In both runs `grep` asks for 128 bytes and receives 18, including the CRLF.
Its next read returns zero at EOF. `hello` then asks for 64 bytes with 18
available in its file. A budget denial returns an error before copying data.
If some allowance remains, the caller can retry from the same position with
a smaller buffer.

### Limit reads by delegated helpers

`goal create --helper-read-bytes N` sets a cumulative RamFS read allowance
shared by the goal's delegated helpers. It applies to helpers launched by
the shell or by the agent. Each helper read must fit both the helper
allowance and the goal's remaining read budget. Direct children and the agent
spend only from the goal budget. Either limit can be set independently.

At the `clsh>` prompt, let `grep` try the 18-byte file first, then resume `hello`.

```text
goal create --children 2 --reply-bytes 36 --allow-helper grep --read-bytes 18 --helper-read-bytes 17
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
agent resume
wait hello
recv hello
goal audit --reads
goal close
```

Repeat with the limits below in the first command. The shell's `recv` prints
`Hello from RamFS` after a successful read and `cannot read requested file`
after a denial.

| Goal bytes | Helper bytes | `recv grep` | `recv hello` | Read audit |
| --- | --- | --- | --- | --- |
| 18 | 17 | Read denied | File contents | `grep` denied with `limit=helper`. Total 18 bytes. |
| 18 | 18 | File contents | Read denied | `hello` denied with `limit=goal`. Total 18 bytes. |
| 36 | 18 | File contents | File contents | Both succeed. Total 36 bytes. |

The kernel checks the bytes available at the cursor. With a 17-byte helper
allowance, reading 10 bytes leaves 7. A subsequent 8-byte read fails if
8 bytes remain in the file. Retrying for 7 reads from the same offset.

### Let a running agent delegate a search

At the QEMU prompt, give `hello` a request to run `grep` on its granted file.
The shell launches only `hello`. When scheduled, `hello` asks the kernel to
start its helper with 18 reply bytes and a read-only copy of its file handle.
It waits for the helper to finish, collects the typed reply and forwards it.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep /hello.txt
agent run hello --delegate --with-file --reply-bytes 18 grep -F RamFS
wait hello
recv hello
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

`wait hello` reports exit 0 and `recv hello` prints `Hello from RamFS`.
The accepted entry shows `caller=agent`. Its `caller_child` matches the
`child` printed by `agent run`, and `accepted child` identifies the new
`grep` launch. Only the helper reads the 18-byte file. The reply audit
records two sends of 18 bytes, one by each launch. The final balance is
`available=0 reserved=0 spent=36`.

Repeat with `--allow-helper echo` in the first command. The audit shows
`denied=helper-not-allowed`, `hello` exits 1, and `recv hello` prints
`cannot delegate child`. Both the read and reply totals are zero.

To inspect the goal before delegation, add `--suspended` before `hello` and
run `goal audit`. It shows zero entries until you issue `agent resume`.
An empty match result is forwarded as an empty `Matches` reply with exit 1.

## Mock planning and registered tools

### Run the mock planner

`agent run hello --mock find-greeting` selects revision 1 and sends its
two-byte definition ID to `hello`.
Its deterministic planner chooses `grep -F Hello` and requests 18 reply
bytes for the helper. The kernel checks the live grant when `hello`
requests the delegation. Both `Hello` and `RamFS` occur in `/hello.txt`.

At the QEMU prompt, grant the exact argument the planner will choose.

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting
wait hello
recv hello
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

Repeat the sequence, changing only the grant command to
`goal grant-file --delegate-to grep --argument RamFS /hello.txt`.

| Pinned argument | `recv hello` | `goal audit` | Bytes read | Reply bytes spent |
| --- | --- | --- | ---: | ---: |
| `Hello` | `Hello from RamFS` | Accepted, `caller=agent` | 18 | 36 |
| `RamFS` | `cannot delegate child` | `denied=argument-not-allowed caller=agent` | 0 | 0 |

On success, `grep` sends 18 bytes and `hello` forwards them, then exits 0.
On denial, `hello` sends an empty failure reply and exits 1. Both
delegation records identify the requesting `hello` launch in `caller_child`.

### Run a pinned file organizer

The `organize-file@1` definition scans up to 256 bytes of its granted file
for the literal `Hello`. A match proposes the exact destination stored in
the grant. The storage and review checks apply before publication.
[Pinned definition](../userspace/hello/definitions/organize-file-v1.toml)

```text
mkdir /work
write /work/source.txt Hello from work
goal create --read-under /work --rename-under /work --read-bytes 64 --preserve-file /work/source.txt --require-rename-review echo
goal grant-file --stage-rename --destination final.txt /work/source.txt
agent run hello --mock organize-file@1
agent status
wait hello
goal audit --renames
goal diff --via echo
goal commit
cat /work/final.txt
goal close
```

`agent status` shows `organize-file@1` and the definition digest. A match
stages `final.txt` and the supervisor reviews the diff. Expect the same
contents at `/work/final.txt` after commit. A file without `Hello` completes
with status zero and an empty diff. Exhausting the read budget before the
scan returns status 1 and leaves the original name and contents visible.

With a two-child goal and `--allow-tool text.search@1`, the owner can
also authorize one exact helper argument on the same file.

```text
goal grant-file --stage-rename --destination final.txt --delegate-to grep --argument Hello /work/source.txt
```

The direct agent can stage `final.txt` and delegate `Hello` to `grep`.
The helper receives a separate read-only handle. The QEMU check uses
`find-greeting@4` to exercise local MCP with this grant and verifies
that a different literal receives `argument-not-allowed`.

#### Run the organizer with local MCP

`organize-file@3` invokes the pinned `text.search@1` tool through a
local stdio MCP session. A nonempty match stages the granted basename.
The result stays in the agent and the owner reviews any resulting rename.
[Revision 3 definition](../userspace/hello/definitions/organize-file-v3.toml)

```text
mkdir /work
write /work/source.txt Hello from work
goal create --children 2 --allow-tool text.search@1 --reply-bytes 1042 --read-under /work --read-bytes 64 --rename-under /work --preserve-file /work/source.txt --require-rename-review echo
goal grant-file --stage-rename --destination final.txt --delegate-to grep --argument Hello /work/source.txt
agent run hello --mock organize-file@3
wait hello
goal audit
goal audit --renames
goal diff --via echo
goal commit
cat /work/final.txt
goal close
```

The tool reserves 1,024 reply bytes for the MCP exchange. An incompatible
helper argument, a read-budget denial or an empty result leaves the diff empty.

#### Run the organizer with a host model

Start the local Ollama broker in `ollama` mode and use its guest prompt.
Run the same workspace and grant commands above, then launch
`agent run hello --plan organize-file@2`. [Broker setup](#run-a-model-backed-plan) · [Revision 2 definition](../userspace/hello/definitions/organize-file-v2.toml)

The broker submits a fixed organizer task with `search` and `skip` choices.
The adapter rejects model replies that carry structured tool calls.
The guest's file and destination stay in RamFS and its grant. A `search`
decision runs the same local check, staging and review sequence. A `skip`
decision spends zero read bytes and leaves an empty diff. Use `recv hello` after
the child's exit to see a skipped or refused plan. The SQLite rows for
selector 8 identify the request, goal and launch and record token spending.

The loopback QEMU regression exercises both decisions, a missing exact
destination grant and exhausted host tokens. These cases distinguish a
broker refusal from a dispatch that reports an ordinary skip.
The kernel checks the collected decision during staging. A test worker
that attempts to stage before collecting `search` receives
`denied=plan-required` in the rename audit.

#### Run the organizer with both MCP searches

Start the Ollama and MCP fixtures and boot the broker with `--mode combined`.
[Combined broker setup](#run-ollama-and-both-mcp-searches-in-one-goal) · [Revision 4 definition](../userspace/hello/definitions/organize-file-v4.toml)

```text
mkdir /work
write /work/source.txt Hello from work
goal create --children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 --reply-bytes 1042 --read-under /work --read-bytes 64 --rename-under /work --preserve-file /work/source.txt --require-rename-review echo
goal grant-file --stage-rename --destination final.txt --delegate-to grep --argument Hello /work/source.txt
agent run --suspended hello --plan organize-file@4
goal observe --on-publication echo
agent resume --via echo
wait hello
goal audit
goal audit --renames
cat /work/source.txt
goal diff --via echo
goal commit
goal observe --collect
cat /work/final.txt
goal close
```

The model sees the fixed `search` or `skip` task. A local `Hello` match
allows the agent to invoke `host.text.search@1` against the approved
fixture. The request sends `Hello` to that fixture. Both searches must
return a match before the agent stages the granted name. The owner needs
the supervisor's review to publish. The independent monitor reports
`outcome=published`. In a fresh run, `goal discard` after review leaves
the original name visible and the monitor reports `outcome=discarded`.
A missing grant, skip, local miss or refused remote call leaves the
workspace unchanged. SQLite attributes
plan selector 9 and tool selector 10 to the same goal and launch and
records token and call usage under distinct request IDs.

#### Verify brokered publication from a release bundle

From a clean checkout in `core`, build the bundle and verify it with local
[Ollama](../README.md#use-a-local-ollama-model) and the
[MCP fixture](#search-a-host-mcp-fixture) already running.

```sh
bundle=$(python3 -B xtask/rv64_release.py --bundle-dir "$(mktemp -d)")
python3 -B tests/verify_rv64_bundle.py "$bundle" --revision "$(git rev-parse HEAD)" \
  --ollama-model qwen2.5:0.5b --ollama-port 11435 --mcp-port 8765
```

Omit the service options to use local protocol fixtures. The verifier
boots the packaged kernel with an independently compiled organizer and
reviewer, pins their ELF digests, and runs two fresh goals. It verifies
both the published and discarded trees, the monitor's report, and the
two settled broker requests for each organizer launch. The output shows
the token usage for each run.

For an interactive boot, pass the packaged ELF to the broker's
`--kernel` option and the `newc` archive with both programs to
`--initrd`. Start with `write /work/source.txt approved Hello from work`
in the [combined organizer](#run-the-organizer-with-both-mcp-searches).
Set `--require-rename-review external` and supply the two ELF digests
with `--reviewer-sha256` and `--agent-sha256`.
Run `agent run external2 --plan organize-file@4`, `wait external2`
and `goal diff --via external`. For publication, supply the hash from
`goal diff --digest` to `goal commit --digest SHA256`.
[Build and package both programs](#require-an-independent-reviewer)

#### Run the organizer with native MCP

Boot a [TLS-enabled kernel](#fetch-an-https-response-over-native-tcp)
connected to an approved MCP peer. The organizer uses the peer configured
for the goal. The primary peer is selected by default. The peer must
support its configured `text.search` request.
[Revision 5 definition](../userspace/hello/definitions/organize-file-v5.toml)

```text
mkdir /work
write /work/source.txt Hello from work
goal create --children 2 --allow-tool text.search@1 --allow-mcp-call --reply-bytes 1042 --read-under /work --read-bytes 64 --rename-under /work --preserve-file /work/source.txt --require-rename-review echo
goal grant-file --stage-rename --destination final.txt --delegate-to grep --argument Hello /work/source.txt
agent run hello --plan organize-file@5
wait hello
goal audit
goal audit --https
goal diff --via echo
goal commit
cat /work/final.txt
goal close
```

The delegation audit identifies the local `text.search@1` helper. A
successful native exchange adds an `operation=mcp-call` row for the organizer
launch. `goal audit --https-denials` shows any locally refused call and its
authenticated launch. The original path remains visible until commit. A local miss ends
the run with an empty diff and sends zero Ethernet frames. A missing call
grant or a tool error leaves the diff empty and gives an explanation in
`recv hello`. An edit to the source while the HTTPS request is in
flight also leaves an empty diff. Its staging audit reports
`denied=base-changed`. Use `goal revoke-file` to stop an in-flight search.
The HTTPS audit records `status=file grant revoked` and keeps the bytes
already charged to the exchange.
`goal audit --https-results` shows whether the agent collected the
terminal result and includes the size and SHA-256 of verified text.
It also works with `--last-closed`.

Arm `goal observe --on-https-denial echo` before launch to collect a
bounded alert when the kernel refuses admission. Use
`goal observe --replay-https --last-closed` after close to check whether the
same threshold would trigger from the saved audit. Replay uses only the
recorded counts and leaves pending monitor alerts available.
Both commands accept `--operation https-probe`, `mcp-init`, `mcp-list`, or
`mcp-call`. Replay uses the exact operation count after older rows are
overwritten and shows the first matching row still retained.
Add `--revoke-file` to an armed watch to revoke the goal's file grants
at the threshold. For example, an ungranted HTTPS probe can revoke an
organizer's source grant after the MCP call has been admitted. The action
appears in `goal audit --reflexes`.

The [independent agent and reviewer example](#require-an-independent-reviewer)
also runs this definition. Load both example ELFs in the boot archive.
Write `approved Hello from work` for the reviewer, select
`--require-rename-review external`, and pass both digest flags at goal
creation. Launch `agent run external2 --plan organize-file@5`, run
`wait external2`, then review with `goal diff --via external`. Commit with
the hash from `goal diff --digest`.

Start the [loopback MCP fixture](#search-a-host-mcp-fixture), then run the
isolated QEMU check from the repository root.

```sh
python3 -B platforms/qemu-riscv64-virt/network_fixture.py mcp-call
```

From a clean checkout, verify routed MCP and independent review using the
TLS release bundle built from the fixture's temporary profile and CA.

```sh
python3 -B platforms/qemu-riscv64-virt/network_fixture.py mcp-packaged
```

This boots the packaged ELF and checks the bundle's checksums, source
revision, boot version, network input fingerprints and an independent
rebuild of the ELF. The organizer, reviewer and publication monitor run in
three separate tasks. The verifier checks the organizer's collected result
fingerprint and the reviewer and stager attributed to the committed batch.
It then reboots the same ELF with the tree journal attached read-only and
checks the recovered filename, contents, batch digest and committed
revision. Recovery generates zero network traffic.

The same packaged ELF runs the native MCP checkpoint checks. They recover
the built-in and pinned external agent results and an authenticated failure
from read-only storage. The interrupted run retains its peer identity after
the operator cancels it. These recovery boots also send zero network frames.
Another boot uses a build with a different DER trust anchor for the same
peer. It can inspect the saved fingerprint and traffic counts, and
`recv --checkpoint hello` reports no completed reply under that policy.

#### Replay an organizer decision

Select the session and goal IDs from a settled `organize-file@2` model
request. Run the replay broker with those IDs and a fresh receipt database.
[Replay broker command](#replay-a-combined-goal-offline)

In the fresh guest, recreate the workspace and exact grant, then run
`agent run hello --plan organize-file@2` again. The broker supplies the
recorded decision. A recorded `search` still checks the local file under
the new goal's limits and stages the granted name only on a match.
Use `goal diff --via echo` and `goal discard` to inspect and discard that
proposal. A recorded `skip` leaves an empty diff.

The broker records the fresh goal and launch and the source request ID in
the replay receipt database. The source journal opens read-only, and the
replay broker contacts no model or MCP provider.

The same broker command can replay `organize-file@4`. Choose its recorded
goal and reproduce the dual-tool policy and exact file grant from the
[combined organizer](#run-the-organizer-with-both-mcp-searches). Launch
`organize-file@4` in the fresh guest. The guest runs local MCP again, using
its current file and budget. A fresh match can request the recorded host
tool receipt under the same launch that received the recorded model
decision. A missing tool receipt produces a refusal and leaves the diff
empty. The fresh supervisor can review or discard a new proposal.

### Inspect a pinned agent definition

The build compiles the helper request from the TOML definition and records
the SHA-256 of the exact file bytes. The kernel binds that identity to the
agent at launch. `agent status` reports the pin from suspension through
completion or cancellation, until the owner closes the goal. [Definition source](../userspace/hello/definitions/find-greeting-v1.toml)

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@7
goal status
goal budget
agent run --suspended hello --mock find-greeting@1
agent status
agent resume
wait hello
recv hello
agent status
goal audit
goal close
```

Revision 7 prints `cannot start agent`. The goal remains `Ready` with
`available=36 reserved=0 spent=0`. Revision 1 starts in the same goal.
Both status snapshots show `definition=find-greeting@1 sha256=` followed
by the same 64 hex digits. Compare those digits on the build host with
`sha256sum userspace/hello/definitions/find-greeting-v1.toml` from the
repository root. The agent returns `Hello from RamFS`.

Repeat the sequence with `goal revoke-file` immediately before `agent resume`.
The pin stays visible. The delegation audit shows `denied=no-delegable-file
caller=agent`, and `recv hello` prints `cannot delegate child`. Before
`goal close`, `goal audit --reads` and `goal budget` show zero bytes read
and zero reply bytes spent.

### Invoke a registered file tool

`find-greeting@2` asks the kernel to invoke `text.search@1` with the literal
`Hello` and an 18-byte reply reservation. This tool accepts a read-only
regular-file grant and a literal of 0–64 bytes. The existing `grep`
executable returns matching lines in a `Matches` reply. An empty literal
matches every line. A search with no matches returns an empty `Matches`
reply. Read failures and results exceeding the 64-byte mailbox return
`ReadFailed` and `ResultTooLarge`, respectively. [Revision 2 definition](../userspace/hello/definitions/find-greeting-v2.toml)

```text
goal create --children 2 --allow-helper grep --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@2
wait hello
recv hello
agent status
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

`recv hello` prints `Hello from RamFS`. The delegation audit shows
`program=grep`, the accepted child, `caller=agent`, `tool=text.search@1`
and `elf_sha256=` for the exact linked `grep.elf` embedded in this build.
`agent status` separately reports the SHA-256 of the revision 2 TOML file.
The helper reads 18 bytes and sends 18 reply bytes. Forwarding the result
spends another 18 reply bytes.

Repeat the sequence with `goal grant-file --delegate-to grep --argument RamFS /hello.txt`.
The audit identifies the same tool and image and reports
`denied=argument-not-allowed caller=agent`. The read history is empty.
The only reply is the agent's zero-byte failure, and all 36 reply bytes are
available when the agent exits. The shorthand `find-greeting` still selects
revision 1, whose ordinary program delegation has no tool identity.

### Resume a local search checkpoint

After building the kernel, run this block at the Linux prompt in `core`.
It creates a dedicated local checkpoint image.

```sh
checkpoint_disk="$(mktemp -t clavenar-checkpoint.XXXXXX)"
truncate -s 1M "$checkpoint_disk"
printf 'CLVCHK01' | dd of="$checkpoint_disk" conv=notrunc status=none

boot_checkpoint() {
  qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
    -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
    -global virtio-mmio.force-legacy=off \
    -drive "file=$checkpoint_disk,format=raw,if=none,id=checkpoint,cache=writeback,readonly=${1:-off}" \
    -device virtio-blk-device,drive=checkpoint
}

boot_checkpoint
```

Look for `agent checkpoint journal ready`. At `clsh>`, start the local search.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run --checkpoint hello --mock find-greeting@2
```

Wait for `agent checkpoint saved (paused)`, then run the checks below.

```text
agent status
goal audit
goal audit --reads
goal budget
```

Expect a suspended agent, one `grep` delegation, `read_bytes=18` and
`available=0 reserved=18 spent=18`. Quit QEMU with `Ctrl+a`, then `x`, and run
`boot_checkpoint` again in the same Linux terminal. The boot line says
`agent checkpoint recovered (paused)`. At `clsh>`, resume with the saved image.

```text
agent resume
wait hello
recv --checkpoint hello
recv hello
goal audit
goal audit --reads
goal budget
goal close
```

Both reads print `Hello from RamFS`. The checkpoint read also reports
`read_bytes=18 reply_bytes=36`. The recovered goal has zero new
delegations and zero new read audit entries. It still reports
`read_bytes=18`, and its reply budget shows `available=0 reserved=0 spent=36`.
The original search was already charged for its reply, and this resume
charged for forwarding the result. Both CPU balances match the saved pause.

To checkpoint the independently compiled worker, add
`--agent-sha256 SHA256` to the goal and run
`agent run --checkpoint external --mock find-greeting@2`. Supply the
same `read_grant` ELF through `-initrd` on both boots. After recovery,
`agent resume`, `wait external` and `recv external` collect the
saved result. A boot with a missing or changed ELF reports
`checkpoint program digest mismatch` at resume and preserves the paused
record. With no goal open, `agent status` also shows the saved program
name, ELF digest and whether the boot image matches. After completion,
`recv --checkpoint external` reads the saved result and charges, including
on a read-only boot.
[Build the external worker](#run-a-pinned-local-search-as-an-independent-agent)

To exercise egress recovery, include `--egress guest-only` in the initial
`goal create` on a fresh checkpoint image. Run `goal status` after
`agent resume` and before closing the goal. It shows `egress=guest-only`.
Plain `recv hello` and `recv --checkpoint hello` report that their replies
are protected. Display the queued reply with `recv --show-protected hello`
and the saved reply with `recv --show-protected --checkpoint hello`.
Plain `wait hello` reports the protected completion. Use
`wait --show-protected hello` to collect its exit status.

Quit and run `boot_checkpoint on` a third time to attach the same image
read-only. Look for `agent checkpoint completed`. At `clsh>`, run these
commands.

```text
recv --checkpoint hello
recv --checkpoint hello
agent resume
```

For an ordinary checkpoint, both reads print the saved result and the same
charges. For a guest-only checkpoint, each display uses
`recv --show-protected --checkpoint hello`. `agent resume` reports
`no current agent`. Use a fresh checkpoint image for the next search after
completion.

The QEMU suite automates guest-only resume, read-only reply recovery and
cancellation and reuse across reboots.
[Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

Sector 0 contains `CLVCHK01` followed by zeros. Slots 1 and 2 use the
512-byte journal format. Slot 1 holds odd-numbered paused generations.
Slot 2 holds even-numbered terminal generations. The paused payload starts
with byte 1 and the 34-byte definition pin. Five little-endian 64-bit words
follow in order for the read limit, read bytes spent, reply limit, reply
bytes spent and remaining reply reservation. The next 18 bytes hold the saved
`Matches` reply. Kernel 0.1.86 appends four little-endian 64-bit nanosecond
words for the total CPU limit and usage, then the helper CPU limit and
usage. Kernel 0.1.90 adds one little-endian 64-bit word for the helper read
limit after the CPU fields. In those fields a zero limit means unlimited.
The completion payload uses the same layout with byte 3, the final reply
charge and a zero reply reservation. Guest-only checkpoints use 0x81 and
0x83 for these two tags. The 133-byte payload requires kernel 0.1.90 or later.
The 125-byte payload requires kernel 0.1.86 or later. The 93- and 125-byte
payloads recover with unlimited helper read allowances. The 93-byte
format also recovers with unlimited CPU allowances and zero recorded usage.
A single byte 4 records cancellation.
The legacy single-byte 2 marker still reports `agent checkpoint consumed`.
An invalid nonblank slot blocks recovery because it may have held a
terminal record. Kernel 0.1.40 or later recovers generations above 2 by
requiring the preceding generation in the other slot. A new pause must
follow cancellation, and a terminal update must follow a pause.
[Journal record format](#recover-a-previous-journal-record)

The kernel flushes the completed record before queueing the live reply.
After a crash in that interval, boot with the same image and use
`recv --checkpoint hello` to read the completed reply directly. Add
`--show-protected` before `--checkpoint` for a guest-only reply. In the
boot that saved a paused checkpoint, `agent resume` can finish directly
and `goal cancel` can record cancellation and discard the reply.

The guest-only cancellation case checks `hello cancelled reason=requested` and
`available=18 reserved=0 spent=18`, then boots the same journal writable.
It expects `agent checkpoint cancelled` and checks that resume and both
checkpoint reply reads are unavailable. The test compares the journal
before and after those requests.

#### Verify a local checkpoint pause disk wait

From the Linux shell in `core`, run the four QEMU cases. They build the
release kernel and delay the first write from
`agent run --checkpoint hello --mock find-greeting@2`.

```sh
python3 -B -m unittest discover -s tests -v -k local_checkpoint_pause_storage
```

While the pause write is held, the shell reads `/hello.txt` and `netd`
answers an Ethernet echo. `wait hello` returns after the flush, with the
agent suspended and its reply reserved. Rebooting with the image and
resuming recovers the protected reply with 18 read bytes and 36 reply
bytes charged.

Separate cases issue `agent resume` and `goal cancel` during the held
write. The pause flushes first, then the second write and flush record the
completion or cancellation. A timed-out pause on a reused journal reports
`agent checkpoint storage outcome unknown`. The child exits with code 2,
releases its unused reply reservation and leaves the previous cancellation
visible in the running guest.

#### Verify a checkpoint resume disk wait

From the Linux prompt in `core`, run the three QEMU cases. They build the
release kernel and start a local MCP fixture for the host-backed case.

```sh
python3 -B -m unittest discover -s tests -v -k checkpoint_resume_storage
```

The fixture delays the completion write for a live local checkpoint and
for a recovered host checkpoint whose broker receipt has arrived. In
both cases, the QEMU trace shows zero user-mode syscalls and no timer
re-arms over 100 ms while the guest is idle. `netd` answers an Ethernet
echo with the write still pending.

Once the write and flush complete, the local result retains its
guest-only policy and 36-byte reply charge. The host result reports
`host_calls=1` and `reply_bytes=14`, and the broker sees one tool call and
one lookup for that resume. Both saved replies are available on a
read-only reboot.

The timeout case holds the completion write through the 500 ms storage
deadline. It reports `agent checkpoint storage outcome unknown`, keeps
the checkpoint paused in the running guest and leaves the recovered
goal and reply unpublished.
When a flush stays pending past the same deadline, the driver reports
`virtio block flush timed out`, retires the journal and keeps its DMA
buffers reserved. The shell can still read files and reports the last
confirmed generation. After closing the goal, `agent status` shows the
attempted generation and checksum with `attempt_failure=flush-timeout`.
If the device later finishes the flush, a read-only reboot can validate
the previously unconfirmed slot.

#### Check the checkpoint read allowance

Boot a fresh local checkpoint image and run these commands at `clsh>`.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --helper-read-bytes 17 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run --checkpoint hello --mock find-greeting@2
goal status
goal budget
goal close
```

The shell reports `cannot start agent` and the goal is still `Ready`. The
budget shows `available=36 reserved=0 spent=0`, zero CPU time and zero read
bytes used.

Repeat the first three commands in the same boot with `--helper-read-bytes 18`.
Wait for `agent checkpoint saved (paused)`, reboot with the same image and run
`agent resume`. In the resumed goal, `goal budget` reports
`helper_read_bytes=18 helper_read_limit_bytes=18 helper_read_remaining_bytes=0`.

The focused QEMU test also compares the journal byte for byte after the
refusal. Run it from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k local_checkpoint_read_budget_admission -v
```

#### Compare CPU balances after checkpoint recovery

Start with a fresh local checkpoint image. Use this goal creation command
in the local search walkthrough.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36 --cpu-ms 100 --helper-cpu-ms 20 --helper-read-bytes 20
```

Compare the goal and helper CPU lines from `goal budget` at the saved pause
and after `agent resume` on the next boot. Used, limit and remaining time
match in both views.

The goal's 18-byte read allowance is spent. The helper line shows the
following balance at the saved pause, after recovery and in
`goal budget --last-closed` after `goal close`.

```text
helper_read_bytes=18 helper_read_limit_bytes=20 helper_read_remaining_bytes=2
```

Run the focused QEMU tests from the Core repository root.

```sh
python3 -B -m unittest discover -s tests -k local_checkpoint_cpu -v
```

The tests compare the saved counters and helper read limit across the
record transition. They open both earlier payload formats, check an
exactly spent helper read limit and reject a saved limit below usage or
with a truncated field. They also exhaust each CPU allowance before
the pause and verify that a reboot has no pending checkpoint or saved result.

#### Cancel a recovered local checkpoint

Start with a fresh checkpoint image and run the local search until it reports
`agent checkpoint saved (paused)`. Reboot with `boot_checkpoint` and wait
for `agent checkpoint recovered (paused)`. At `clsh>`, run this command
before opening a goal.

```text
goal cancel --checkpoint
```

The shell reports `agent checkpoint cancelled` after flushing the journal.
The next writable boot reports the same cancellation, and `agent resume`
reports `no current agent`. Both checkpoint reply modes report
`no completed checkpoint reply`.

On a read-only boot started with `boot_checkpoint on`, cancellation reports
`checkpoint journal writes unavailable`. The journal still recovers as
paused on the next writable boot. The QEMU suite checks both attachment modes
and rejection while another goal is open.

The storage fault tests use `blkdebug` and writeback caching with temporary
journals. Both errors report `checkpoint cancellation unconfirmed` and
keep the saved reply private. A rejected write preserves the paused journal
byte for byte and a retry succeeds after reboot. In the flush-error fixture,
the completed write remains readable. The next boot validates the terminal
record and reports `agent checkpoint cancelled`.

The damaged record test changes one checksum byte in a copy of a cancelled
journal with a valid older pause. A writable boot reports
`agent checkpoint journal invalid slots`, and resume and both checkpoint
reply reads are unavailable. Erasing the older pause while keeping the
cancelled record intact produces `agent checkpoint journal invalid generation`.
Both checks compare the image byte for byte after the requests and boot
the intact image to verify cancellation.
Another boot verifies that a rejected checkpoint history resets the
VirtIO block transport. The shell still runs and `netd` answers an
Ethernet echo.
Local completion must match the preceding pause after settling its reply
reservation. The QEMU recovery test also changes the completion's guest-only
tag and recomputes its checksum. Boot rejects the mismatched policy and
keeps the reply private.
[Run the checkpoint cancellation tests](../README.md#test-the-guest-only-shell-in-qemu)

#### Verify a checkpoint cancellation disk wait

From the Linux shell in `core`, run the three QEMU cases. They build the
release kernel and use a local MCP fixture for the host checkpoint.

```sh
python3 -B -m unittest discover -s tests -v -k checkpoint_cancellation_storage
```

The fixture delays the cancellation write for `goal cancel` on a live
local checkpoint and `goal cancel --checkpoint` on a recovered host
checkpoint. `netd` answers an Ethernet echo while the write is pending.
Releasing the write allows the record to flush. The live child reports
`cancelled reason=requested` and releases its unused reply reservation.
Both cancellations survive reboot. The host broker retains one original
call and its reservation while the outcome is unknown.

The timeout case holds the write through the 500 ms deadline. The shell
reports `checkpoint cancellation unconfirmed`. In that boot, `agent status`
still shows a paused checkpoint with journal writes unavailable. On
reboot, the kernel validates the on-disk records again.

#### Reuse a cancelled local journal

After cancelling a paused local checkpoint, quit QEMU and run
`boot_checkpoint` with the same image. The boot log reports
`agent checkpoint cancelled`. At `clsh>`, check the saved state, then
create a new goal and grant its input file.

```text
agent status
agent resume
recv --show-protected --checkpoint hello
goal create --egress guest-only --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run --checkpoint hello --mock find-greeting@2
```

The status shows `checkpoint=cancelled journal_writes=available`. The
resume and reply commands report `no current agent` and
`no completed checkpoint reply`. After cancellation at generation 2,
the new launch flushes its pause at generation 3 and reports
`agent checkpoint saved (paused)`.

Quit QEMU and run `boot_checkpoint` again. The boot log reports
`agent checkpoint recovered (paused)`. At `clsh>`, resume and check the
new goal's policy, budget and saved reply.

```text
agent resume
goal status
goal budget
recv --checkpoint hello
recv --show-protected --checkpoint hello
```

Expect `egress=guest-only` and `available=0 reserved=0 spent=36`. The
plain read asks for explicit display. The second read prints
`Hello from RamFS` and `read_bytes=18 reply_bytes=36`. Completion is saved
at generation 4. The QEMU write-error case rejects the generation 3
write, verifies the cancelled image byte for byte, then retries after
reboot.
[Run the checkpoint reuse tests](../README.md#test-the-guest-only-shell-in-qemu)

#### Inspect a local checkpoint

Run `agent status` when the shell has no open goal to inspect a saved
local checkpoint. A writable, paused guest-only journal reports
`checkpoint=paused egress=guest-only journal_writes=available`.
A read-only attachment shows `journal_writes=unavailable`. Completed
records show `checkpoint=completed` and the stored policy. Cancelled and
legacy consumed records show their terminal state and write availability.
The next line shows the confirmed `checkpoint_generation`.

After an unconfirmed cancellation, the status shows the last validated state
and generation with `journal_writes=unavailable`. The next boot validates the
slot again and can recover the attempted generation.
The cancellation report includes the VirtIO diagnostic, such as a write
failure, flush failure or timeout.

The QEMU suite compares the journal byte for byte after status queries
on writable and read-only boots. The damaged record case reports
`no current agent` after invalid-slot rejection.
[Run the checkpoint status test](../README.md#test-the-guest-only-shell-in-qemu)

### Invoke a registered file tool over stdio

`find-greeting@3` invokes the same `text.search@1` tool with two pipes.
The agent sends the approved literal and closes stdin. `grep` checks the
complete input against the launch literal before reading the file. The
agent drains stdout, collects the helper's exit status and forwards the
result. [Revision 3 definition](../userspace/hello/definitions/find-greeting-v3.toml)

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@3
wait hello
recv hello
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

The shell prints `Hello from RamFS`. The read audit reports `read_bytes=18`.
The reply audit attributes 18 bytes to the helper's stdout and 18 to the
agent's forwarded reply. The final balance is `available=0 reserved=0
spent=36`.

To exercise a denied stdout write, first run
`write /long.txt Hello from a longer line`. Repeat with `--read-bytes 64`
and grant `/long.txt`. The result exceeds the pinned 18-byte helper
reservation. The helper's reply audit reports
`denied=insufficient-reply-bytes`, the shell prints
`cannot read requested file` and the final balance reports `spent=0`.
Arm `goal observe --on-reply-budget-denial echo` before running `hello`
to collect the helper's denied stdout charge as an alert.

### Invoke a registered file tool over MCP

`find-greeting@4` starts `grep` as a local MCP stdio server for the same
registered tool, `text.search@1`. The guest `hello` client sends
`initialize`, `notifications/initialized`, `tools/list` and `tools/call`
using protocol revision `2025-11-25`. The server exposes one tool named
`text.search`. It accepts a `pattern` string, checks the decoded bytes
against the approved literal and searches the granted descriptor once.
Each UTF-8 JSON-RPC frame is capped at 576 bytes including the newline.
[Revision 4 definition](../userspace/hello/definitions/find-greeting-v4.toml) · [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@4
wait hello
recv hello
agent status
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

The shell prints `Hello from RamFS`. The delegation audit records
`tool=text.search@1`, and the read audit reports `read_bytes=18`.
The three encoded stdout responses consume 444 bytes of the helper's
1,024-byte reservation. The agent spends 18 bytes forwarding the
decoded result, leaving `available=580 reserved=0 spent=462`.

Repeat with `--read-bytes 17` to see a tool error. The audit reports
`denied=insufficient-read-bytes` and `read_bytes=0`. The shell prints
`cannot read requested file`. The encoded error response still counts
toward the reply budget.

### Keep a reviewed goal offline

In `clsh`, choose the policy when creating the goal. The same goal can run
local programs and stage an output for an independent reviewer.

```text
goal create --egress offline --require-rename-review echo --publish-under /work
goal stage-create report.txt "local output"
goal run echo
wait echo
goal diff --via echo
goal commit
goal close
```

Create `/work` with `mkdir /work` before the goal. `goal status` shows
`egress=offline` while it is open. An attempted native HTTPS or broker call
returns a policy denial before dispatch. `goal audit --last-closed --egress`
shows `denied=offline` and the authenticated caller. A local search can save
and recover a checkpoint with the same policy.

### Restrict a Native goal to approved inference

Boot a TLS-enabled Native bundle with a pinned model peer configured
as in [Ask for a native model plan](#ask-for-a-native-model-plan).
Select Internal at goal creation and grant one model request to that
peer.

```text
goal create --classification internal --https-peer secondary --allow-native-model-plan --model-tokens 2080 --reply-bytes 5
agent run hello --native-model-plan
wait hello
recv hello
recv --show-protected hello
goal budget
goal audit --https-results
goal close
```

Plain `wait` and `recv` preserve the protected completion detail and
reply. The explicit receive displays the typed model decision. The
HTTPS audit records the approved peer, status and traffic. The model
reply size and digest stay protected.

Internal goals deny MCP, HTTPS probes and host broker requests before
dispatch. `goal audit --egress` attributes the denial to its caller.
Use `write --internal /notes.txt Hello from Clavenar` to label a RamFS
file. Internal goals can receive a grant to it. `cat --show-protected`
lets the boot owner display it explicitly. Local search checkpoints
preserve the Internal label.

On Core 0.11.239 or later, boot with a writable `CLVCHK01` journal and
use `agent run --checkpoint hello --native-model-plan` with the same
model-only grant. After reboot, `agent status` shows the Internal label
and pinned peer. `recv --show-protected --checkpoint hello` collects the
saved decision from a read-only journal. Recovery uses the saved receipt
without contacting the peer again.

For managed local search, use a pinned standalone bundle and set
`"classification":"internal"` in the `private-search` or `pause-search`
goal specification. The launcher checks the label before passing the
file grant to the guest. The retained local checkpoint binds the label
and its measured journal tag. Inspection, resume and cancellation
carry the source label through the existing machine receipt and claim.

For a managed `wasi-command` goal, use a bundle with
`internal_boot_input=1` for per-run input. The launcher binds the
approved stdin or file archive to the read-only Internal boot label
and checks the measured input and result. The machine receipt carries
the classification and digests.

### Classify a Native goal as Confidential

Select `--classification confidential` when opening a goal that will read
Confidential data. The label applies to the agent and its helpers for the
life of the goal. The guest blocks external requests and holds the reply
for explicit collection by the trusted shell. Use `write --confidential`
in the boot shell to label a volatile RamFS file and enter the payload
silently. The label restricts grants and directory lookups to
Confidential goals. The boot shell can display the contents with
`cat --show-protected` and list the name with `ls --show-protected`.

```text
write --confidential /notes.txt Hello from Clavenar
goal create --classification confidential --children 2 --allow-tool text.search@1 --read-bytes 21 --reply-bytes 1045
goal grant-file --delegate-to grep --argument Hello /notes.txt
agent run hello --mock find-greeting@4
wait --show-protected hello
recv --show-protected hello
goal status
goal close
```

`goal status` shows `egress=confidential`. The same classification is
recorded when the local search pauses on a checkpoint disk. After a cold
boot, `agent status` shows the saved classification and `agent resume`
applies it to the continued goal. [Local checkpoint setup](#resume-a-local-search-checkpoint)

In a managed standalone launch, include `"classification":"confidential"`
in the pinned `private-search` or `pause-search` goal specification. Use
`--scratch-checkpoint --retain-checkpoint` to save a `pause-search` goal.
Inspect, resume and cancel inherit the classification from the pinned
checkpoint. The launcher checks the destination bundle's advertised
policy before recording a claim. The machine records the classification
and the checkpoint receipt. The private disk retains the protected reply
for collection by the trusted shell.
[Managed checkpoint handoff](#hand-a-paused-search-to-another-native-machine)

A pinned `wasi-command` goal specification also accepts
`"classification":"confidential"`. Provide the approved import digest
for the selected module. Both import inspection and execution open a
Confidential goal before granting input. The supervisor collects the
protected reply to verify its digest and records the digest and byte
counts. Use `--machine-status` to read that receipt. The `--wasi-result`
output option requires a public WASI command.

For a Confidential WASI command with `--wasi-stdin-file` or `--wasi-files`,
pin the supplied bytes with `--stdin-sha256`. The launcher labels the
input in the derived boot archive and requires a pinned release that
supports Confidential boot files. The guest exposes the input under
`/initrd` only to Confidential goals and the trusted boot shell. The
receipt includes `input_classification`, `input_sha256` and the derived
archive digest. Packaged public samples can still run with protected
execution and results.

The paired deployment qualification labels the Native classifier input on
each QEMU profile. Its offline verifier reconstructs the exact boot archive
from the signed bundle and compares it with the measured digest.
[Verify a deployment offline](../README.md#verify-one-deployment-revision)

### Keep a Native Secret goal in RAM

The boot shell can label a volatile RamFS file and admit it to a Secret
goal. Secret goals inherit protected result collection and deny all
checkpoint launches before the kernel starts a child or writes a journal.

```text
write --secret /sealed.txt Hello from Clavenar
goal create --classification secret --children 2 --allow-tool text.search@1 --read-bytes 21 --reply-bytes 1045
goal grant-file --delegate-to grep --argument Hello /sealed.txt
agent run --checkpoint hello --mock find-greeting@2
goal audit --egress
agent run hello --mock find-greeting@4
wait --show-protected hello
recv --show-protected hello
goal close
```

The checkpoint command reports `checkpoint denied by Secret policy`.
The audit shows `operation=checkpoint-save denied=secret caller=shell`.
The local search returns `Hello from Clavenar` through explicit collection.

For a managed standalone launch, use `"classification":"secret"` in the
hashed `private-search` or `wasi-command` goal specification. A WASI
launch can use `--wasi-stdin-file` or `--wasi-files` with an approved
digest. The launcher labels those inputs and prepares the derived boot
archive in a sealed Linux memory file. From Core 0.11.251, the supervisor
checks the approved digests during the launch.
`--machine-status` reports classification, execution state and resource
usage when measured. If the goal declares a WASI result digest, a
mismatch fails the goal.

### Use a guest-only goal

Choose `--egress guest-only` at goal creation to block native HTTPS and
host-broker requests before dispatch and deny direct serial writes by
goal members. The owner can grant local files and tools and collect
protected replies with `recv --show-protected`. Plain `recv` reports a
pending protected reply and leaves it queued. In a default RV64 boot, run
the local MCP search under the policy. [Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
goal create --egress guest-only --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@4
wait hello
recv --show-protected hello
goal status
goal close
```

The local MCP session runs over pipes between the agent and its helper.
The shell displays `Hello from RamFS` through the protected reply, and
`goal status` prints `egress=guest-only`. The native MCP fixture also checks
the network restriction with an HTTPS grant. That run spends zero transmit
bytes and stops before DNS. [Run the native MCP fixture](#call-the-mcp-search-tool-over-native-https)

The QEMU stream test pauses `find-greeting@4` and submits raw and MCP stdio
requests from a test shell. The delegation audit attributes both
`guest-only-stream` denials to the shell. The reply balance matches the
initial reservation after each denial. The resumed agent then starts its
own MCP helper and returns the protected search result.
[Run the stream test](../README.md#test-the-guest-only-shell-in-qemu)

For the broker check, start a fresh broker and loopback MCP server using
the host search walkthrough. At `clsh>`, grant the host tool and try it
under the guest-only policy. [Start the host MCP broker](#search-a-host-mcp-fixture)

```text
goal create --egress guest-only --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20
agent run hello --plan find-greeting@7
wait hello
goal audit --egress
recv --show-protected hello
goal close
```

The audit shows `operation=host-tool denied=guest-only` with the calling
child handle. `recv --show-protected hello` prints `host tool denied by
guest-only egress policy`. The broker journal has zero requests after this
goal. In the same VM, the ordinary goal in the host search walkthrough
returns `Hello from MCP` and produces one settled journal row. The policy
also blocks a host-backed plan at submit. [Host plan walkthrough](#run-a-host-backed-mock-plan)

The QEMU host-tool test uses `--budget-calls 0` for its two runs. It verifies
the protected failure reply and zero broker requests under the guest-only
goal, then one broker budget denial under an ordinary goal. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

The checkpoint walkthroughs verify the restored policy for a local
search and the denial before a host search starts. [Local search checkpoint](#resume-a-local-search-checkpoint) · [Host search checkpoint](#recover-a-host-mcp-search-checkpoint)

### Restrict direct serial output

After the boot greeting, run `hello` first in an ordinary goal, then in a
guest-only goal. [Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
goal create --reply-bytes 11
goal run hello
wait hello
recv hello
goal audit --egress
goal close
goal create --egress guest-only --reply-bytes 11
goal observe --on-finish echo
agent run hello
wait hello
goal audit --egress
goal status
agent status
goal observe echo
recv --show-protected hello
goal close
goal observe --collect
wait --show-protected hello
wait --show-protected hello
```

The ordinary run prints `task 1 user probe` and `Hello from user mode` and
exits with status 0. Its egress audit is empty. The guest-only console log
shows `task 1 user exit` with the status redacted, and the kernel suppresses
the probe line and scheduler switch traces for that launch. The audit
reports `operation=console-write`,
`denied=guest-only` and `caller=member caller_child=<handle>`.
Plain `wait hello` reports `hello exited (detail protected)`. Goal status,
agent status and both observer reports show `exit=<protected>`. Both replies
print `hello ready` when collected. After closing the guest-only goal, the
first explicit wait reports `hello exited 0x0000000000000001` for the failed
serial write. The second explicit wait reports `no pending launch`.

The QEMU suite matches the denial to the calling launch for both
`agent run hello` and `goal run hello` in guest-only goals. It checks the
ordinary greeting and collects the deferred observer after closing the
guest-only goal. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

The fault case builds a separate image in `target/qemu-fault-test` and runs
the `hello` breakpoint fixture. The ordinary goal exposes breakpoint cause 3
and the trap registers. The guest-only goal logs the fault without register values,
and status and observer reports show `scause=<protected>`. Explicit wait
collects the cause once after goal close. [Run the fault case](../README.md#test-the-guest-only-shell-in-qemu)

### Watch for an egress denial

Boot the default image and run this at `clsh>` to watch for a blocked serial
write with `--operation console-write`. The default threshold is one.
[Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
goal create --egress guest-only --reply-bytes 11
goal observe --on-egress-denial echo --operation console-write
goal observe --status
goal run hello
wait --show-protected hello
recv --show-protected hello
goal audit --egress
goal observe --collect
goal close
```

The alert reports `operation=console-write denied=guest-only`, followed by
`caller=member`, the child launch handle and `suppressed=0`. The caller and
operation match the audit entry. Status shows `operation=console-write`
while the watch is armed.

`--after-denials N` accepts thresholds from 1 to 16. The watch reports the
first matching operation and caller, with `suppressed` counting additional
denials through collection. `goal observe --status` shows progress, and
`--disarm`, `--timeout-ms` and `--restart-once` use the same lifecycle as the
other denial watches. An accepted alert is collectable once after goal close.

The threshold-two QEMU test checks a blocked host checkpoint request from
the shell and a blocked host-tool request from its agent. The first denial
leaves the collection pending. The second queues an alert with
`operation=host-checkpoint denied=guest-only caller=shell suppressed=1`.
The test verifies zero broker requests and compares the checkpoint image
byte for byte.

The operation-filter case arms `--operation host-tool`. The denied
checkpoint keeps the watch at `denials=0/1`. The denied host-tool request
queues an alert for the calling agent with `suppressed=0`.
[Egress operation names](native-syscall-abi.md#egress-denial-audit)

```sh
python3 -B -m unittest discover -s tests -k egress_denial_watch -v
```

### Watch for a file staging denial

At a fresh `clsh>` prompt, give a goal publication scope under `/work`, then
try to stage a replacement outside that directory.

```text
mkdir /work
write /outside.txt original
goal create --publish-under /work
goal observe --on-file-stage-denial echo
goal stage-write /outside.txt proposed
goal observe --status
goal observe --collect
cat /outside.txt
goal close
```

The alert reports `operation=replacement denied=outside-rename-scope`
and `caller=shell`. The file still contains `original`. An agent denial
reports the original child launch. With `--after-denials N`, the monitor
waits for the threshold, reports the first denial and counts additional
ones as suppressed. An atomic pair failure counts once even when both
file audit rows record its disposition.

After the denial, run `goal observe --replay-file-stage --after-denials 2`.
The result says `matches=1` and `result=below-threshold`. After `goal close`,
add `--last-closed` to replay the same history. Replay counts denials that
have rolled out of the four-row history and reports the oldest retained
match. The monitor alert still describes the first denial after arming.

Add `--revoke-file` when arming to revoke the goal's issued file grants on
the alert. The revocation happens before `goal observe --collect`. To
inspect its effect while keeping the grants, add `--dry-run` as well. A
suspended agent can still stage its exact replacement after a dry run.
After applied revocation, the same staging call is refused.

### Replay an egress denial rule

At `clsh>`, record a blocked serial write and replay two thresholds before
closing the goal. [Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
goal create --egress guest-only --reply-bytes 11
goal run hello
wait --show-protected hello
recv --show-protected hello
goal audit --egress
goal observe --replay-egress --operation console-write
goal observe --replay-egress --operation console-write --after-denials 2
goal observe --replay-egress --operation host-tool
goal close
```

The `console-write` queries report `matches=1` and `overwritten=0`. The
default threshold of one returns `would-trigger`, and threshold two returns
`below-threshold`. The `first retained match` line identifies the operation
and the calling member's launch handle. The `host-tool` query reports zero
matches.

`--after-denials` accepts thresholds from 1 to 16. The checkpoint fixture
makes six denied checkpoint requests followed by an agent's denied host-tool
request. Unfiltered replay counts all seven denials with three overwritten
rows. It returns `would-trigger` at seven and `below-threshold` at eight.
With `--operation host-tool --after-denials 2`, replay reports `matches=1`
and `below-threshold`. With `--operation host-checkpoint --after-denials 6`,
it reports `matches=6` and `would-trigger` with three checkpoint rows still
retained. The next goal starts at zero. A separate check replays two denials
and then collects the queued live alert.

```sh
python3 -B -m unittest discover -s tests -k host_checkpoint_denial -k egress_denial_watch -v
```

### Block guest-only rename publication

The QEMU test suite automates this check and verifies recovery of an ordinary
reviewed rename. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

At the Linux prompt, prepare a fresh writable journal using the durable
rename walkthrough. Before `boot_durable off`, copy the image with
`cp "$durable_disk" "$durable_disk.before"`. [Journal setup](#persist-a-reviewed-rename)

After QEMU reports `durable rename journal ready`, enter these commands at
`clsh>`.

```text
write /draft.txt keep
goal create --egress guest-only --durable
goal status
goal create --egress guest-only
goal grant-file --stage-rename /draft.txt
goal stage-rename /draft.txt shell.txt
goal grant-file /draft.txt
agent run hello --stage-rename agent.txt
wait hello
goal audit --renames
goal diff
goal commit
goal close
goal audit --last-closed --renames
goal audit --last-closed --publication
ls /
cat /draft.txt
```

The first creation prints `cannot create durable goal`, and `goal status`
reports `no current goal`. The guest-only goal refuses the rename grant
and the shell's staging attempt. The read grant succeeds. The agent exits
when staging fails, and the wait reports a protected exit. Both staging
audit rows show `name=<unavailable> denied=guest-only` and identify their
callers in the open goal and the saved snapshot. The diff shows
`no staged changes` and the saved publication audit is empty. The directory
lists `draft.txt`, whose contents are `keep`.

Exit QEMU and run `cmp "$durable_disk" "$durable_disk.before"` at the Linux
prompt. A successful comparison produces no output. The durable rename
walkthrough exercises publication and recovery with an ordinary goal.
[Ordinary durable rename](#persist-a-reviewed-rename)

### Read a protected RamFS input

Start a fresh QEMU boot with the default RV64 image.
The trusted shell uses `cat --show-protected` to inspect `/guest-only.txt`.
The kernel requires a guest-only goal to grant this file to a workload.
A standalone child holding the root directory can open its name and is
denied when it reads.
[Build and boot](../README.md#build-and-run-the-rv64-kernel)

```text
cat /guest-only.txt
cat --show-protected /guest-only.txt
goal create --allow-mcp-call --read-bytes 29
goal grant-file /guest-only.txt
goal audit --reads
goal close
askat hello / guest-only.txt
wait hello
askfile --stream hello /guest-only.txt
```

Plain `cat` reports `protected file`. The explicit read prints
`Hello from guest-only RamFS`. The ordinary goal prints `cannot grant file`
and shows `read_bytes=0`. The directory-handle child replies
`cannot read requested file` and exits with status 1.
The direct streaming launch prints `cannot run scoped hello`.

The QEMU suite checks these denials for both the built-in file and a file
created with `write --guest-only`. It reads `/hello.txt` through the same
root directory grant as a control. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

Search the same file with the local MCP tool.

```text
goal create --egress guest-only --children 2 --allow-tool text.search@1 --read-bytes 29 --reply-bytes 1053
goal grant-file --delegate-to grep --argument Hello /guest-only.txt
agent run hello --mock find-greeting@4
wait hello
recv --show-protected hello
goal status
goal audit --reads
goal close
```

The helper completes the search and the audit reports `read_bytes=29`.
The reply is `Hello from guest-only RamFS` and the goal reports
`egress=guest-only`. In the native MCP networking fixture, a guest-only
goal with a grant for the same protected file sends zero frames for the
denied call. [Native MCP fixture](#call-the-mcp-search-tool-over-native-https)

An older durable journal can restore a writable file at this path.
That file keeps the name until it is moved or unlinked, when the fixture
appears. [RamFS access rules](native-syscall-abi.md#ramfs)

Use `ls --show-protected [path]` to include protected filenames in a
shell listing. An ordinary child listing a granted directory sees its
ordinary files and directories. The QEMU check uses an external ELF to confirm that
protected filenames are omitted before any name is copied. It checks that
opening either protected name returns the same error as an absent file.
Use `goal audit --file-grants` to see why the kernel refused a protected
grant. The record identifies the shell and grant mode. Paths and contents
stay out of the audit.

Use `goal grant-file --directory /work` to give members a read-only
directory handle. An existing `--read-under` policy must contain the
granted directory. `goal revoke-file` closes the granted handle and
any file or directory handles opened through it. The QEMU probe verifies
revocation after opening a subdirectory and a file inside it.

Read a protected file through the directory grant with these commands.

```text
mkdir /work
write --guest-only /work/notes.txt private input
goal create --read-under /work --read-bytes 15 --reply-bytes 15 --egress guest-only
goal grant-file --directory /work
agent run hello --read notes.txt
wait --show-protected hello
recv --show-protected hello
goal audit --reads
goal close
```

The read spends 15 bytes including the line ending. An ordinary goal's
lookup of the protected name fails with zero read bytes spent. The same
relative read command accepts a compatible external agent.

### Create a guest-only RamFS file

Start a fresh default QEMU boot and enter these commands at `clsh>`. During
a `write --guest-only`, the shell echoes the command and path. It accepts
the file text silently, including pasted text and backspace edits. The
512-byte line limit includes the command and path. The shell rejects an
overlong line before opening the file and restores normal echo at the next
prompt.
[Build and boot](../README.md#build-and-run-the-rv64-kernel) · [Run the QEMU shell checks](../README.md#test-the-guest-only-shell-in-qemu)

`write --hex <path> HEX` writes exact bytes, including zero bytes, without
a line ending. `write --guest-only --hex <path> HEX` accepts the hexadecimal
input silently. Invalid or incomplete byte pairs are rejected before the
shell opens the destination, preserving any existing contents.

```text
write --guest-only /notes.txt Hello from my guest
write /notes.txt ordinary replacement
cat /notes.txt
cat --show-protected /notes.txt
write --guest-only /notes.txt Hello from my guest again
goal create
goal grant-file /notes.txt
goal close
askat hello / notes.txt
wait hello
```

The ordinary write prints `cannot open path`. Plain `cat` reports
`protected file`, and `cat --show-protected` displays the original text.
The protected rewrite succeeds, and the ordinary goal's grant
prints `cannot grant file`. The standalone child prints `cannot read
requested file` and exits with status 1.

The retained-handle regression keeps a protected file open across unlink
and creation of an ordinary replacement at the same path. A read through
the old handle requires opt-in. A denied read preserves the destination
buffer and cursor, and a new handle reads the ordinary replacement.
[Run the retained-handle case](../README.md#test-the-guest-only-shell-in-qemu)

Search the rewritten file in a guest-only goal.

```text
goal create --egress guest-only --children 2 --allow-tool text.search@1 --read-bytes 27 --reply-bytes 1051
goal grant-file --delegate-to grep --argument Hello /notes.txt
agent run hello --mock find-greeting@4
wait hello
goal audit --reads
goal close
recv hello
recv --show-protected hello
recv --show-protected hello
```

The audit reports `read_bytes=27`. After goal close, plain `recv hello`
reports `protected reply pending`. The first explicit receive prints
`Hello from my guest again`. The second reports `no message`.

The QEMU rename test automates the overwrite and publication denials. It
checks the protected text before reboot and verifies that the protected
file and destination are absent after reboot. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

For the storage check, prepare a fresh writable journal at the Linux prompt.
Copy it with `cp "$durable_disk" "$durable_disk.before"` before running
`boot_durable off`. Enter the following at `clsh>`. [Journal setup](#persist-a-reviewed-rename)

```text
write --guest-only /notes.txt Hello from my guest
goal create --durable --preserve-file /notes.txt
goal create --durable
goal grant-file --stage-rename /notes.txt
goal stage-rename /notes.txt published.txt
goal audit --renames
goal diff
goal close
```

The preservation request, rename grant and staging call fail. The audit
shows `denied=invalid-source`, and the diff has no staged changes. After
stopping QEMU, run `cmp "$durable_disk" "$durable_disk.before"` at the Linux
prompt to confirm the image is intact. Reboot with `boot_durable off` and
run `cat /notes.txt` at `clsh>`. The shell prints `cannot open path`.

### Run a host-backed mock plan

Start the host broker with the two-unit allowance above. In revision 5,
`hello` requests an action from the host before invoking the registered
`text.search@1` tool over MCP. The request carries a launch ID and plan
selector. The approved action selects the literal `Hello` from the pinned
definition, and the goal's grant supplies the file.
[Start the broker](#probe-the-qemu-host-bridge) · [Revision 5 definition](../userspace/hello/definitions/find-greeting-v5.toml)

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@5
wait hello
recv hello
agent status
goal audit
goal audit --reads
goal budget
goal close
```

`recv hello` prints `Hello from RamFS`. The delegation audit shows one
accepted invocation of `text.search@1`, and the read audit shows
`read_bytes=18`. The local MCP session and forwarded result consume
462 guest reply bytes. The host broker reserves two mock units before
dispatch and settles one before replying.

With `--egress guest-only` on the goal, the same launch adds zero broker
requests. Before closing the goal, run `goal audit --egress` to see
`operation=host-plan denied=guest-only` with the caller's child handle.
`recv --show-protected hello` prints `host plan denied by guest-only egress
policy`.

The QEMU regression runs the denied and ordinary goals in one boot and
checks the broker journal after each. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

Repeat the commands in the **same QEMU boot**. With one host unit
available, the broker declines the next request before dispatch.
`recv hello` prints `host plan budget exhausted`, the delegation history
is empty, and `goal audit --reads` reports `read_bytes=0`.

Quit QEMU with `Ctrl+a`, then `x`. In the same host terminal, reopen the
SQLite journal to inspect the recorded maximum and actual usage.

```sh
python3 - "$bridge_journal" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path = Path(sys.argv[1]).resolve().as_uri()
with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as journal:
    print("session request state max_units used_units reply")
    for row in journal.execute(
        "SELECT session_id, request_id, state, max_units, used_units, reply "
        "FROM requests ORDER BY session_id, request_id"
    ):
        print(*row)
PY
```

The two rows share a host session ID and end in `settled 2 1 1` and
`denied 2 0 0`. In the denied row, `max_units` records the required
allowance. Replaying a request with the same session and launch ID
returns the stored reply. Each QEMU launch has its own host session
and allowance, even when it reuses a journal.

Restart the broker with `--mode invalid-plan` or `--mode silent-plan`
and run one goal in that boot. An unapproved action prints
`invalid host plan reply`. A silent planner prints `host plan timed out`
after two seconds. In both cases, the delegation history is empty,
`read_bytes=0`, and the failure reply consumes one reply byte.

To observe cancellation after dispatch, start a fresh `silent-plan` boot.
Enter the first three guest commands above. Give `hello` a moment to send
the request (about half a second), then enter `goal cancel` before the
two-second timeout. `wait hello` prints `hello cancelled reason=requested`,
and the delegation and read histories are empty. After exiting QEMU, use the journal query
above. An `in_flight` row for this session shows that the broker received the
request and still holds its two units. Cancelling before dispatch leaves the
session with no request row. Replaying an `in_flight` request preserves its
reservation.

#### Verify a blocking host-bridge wait

Run this at the Linux prompt in `core`. The tests build the kernel, boot
QEMU with a private VirtIO console and control when the broker replies.

```sh
python3 -B -m unittest discover -s tests -v -k host_bridge_wait
```

The delayed-plan case gives `find-greeting@5` a 20 ms goal CPU budget
and uses QEMU's instruction clock for guest execution. While the broker
holds the reply for 100 ms of host time, the trace records zero user-mode
syscalls and `goal budget --cpu-ns` reports identical balances before and
after. The shell enters `wait hello` and the broker sends the reply in two
pieces. The agent sleeps through the first piece. After the second,
`recv hello` returns `Hello from RamFS` and the broker journal shows
one settled request.

The other cases check a silent broker and an earlier goal deadline, a
framing error, and a cancelled host MCP call whose late reply shares a
receive buffer with the next call's result.

### Run a model-backed plan

Start local-only Ollama on the host and download the model. Then run the
broker from `core` in a host terminal. The broker contacts Ollama on
loopback and sends the fixed greeting task and a two-action JSON schema.
The pinned guest definition supplies the tool and pattern. The goal grant
supplies the file.
[Local model setup](../README.md#use-a-local-ollama-model) · [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs) · [Revision 6 definition](../userspace/hello/definitions/find-greeting-v6.toml)

```sh
bridge_journal="$(mktemp -d)/host-bridge.sqlite3"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --journal "$bridge_journal" --mode ollama \
  --ollama-model qwen2.5:0.5b --budget-tokens 2080
```

Enter these commands at `clsh>`.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --plan find-greeting@6
wait hello
recv hello
agent status
goal audit
goal audit --reads
goal budget
goal close
```

When the model chooses `search`, `recv hello` prints `Hello from RamFS`
and the audit shows `read_bytes=18`. A `skip` decision prints
`host plan skipped the search` with zero file reads. The guest waits at most
30 seconds or until the goal deadline, whichever comes first.

The broker reserves 2,080 tokens before dispatch, using a 2,048-token context
and a 32-token generation limit. It settles the prompt and generation counts
reported by Ollama. Run a second goal in the same VM to see
`host plan budget exhausted` after the first has used some of its allowance.
An invalid decision or exhausted host budget leaves `read_bytes=0`. When
usage is unknown, the journal keeps the reservation `in_flight`.
[Model limits](https://docs.ollama.com/modelfile#valid-parameters-and-values) · [Chat response fields](https://docs.ollama.com/api/chat)

Quit QEMU with `Ctrl+a`, then `x`. From the same host terminal, inspect the
reserved and settled token counts in the journal.

```sh
python3 - "$bridge_journal" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path = Path(sys.argv[1]).resolve().as_uri()
with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as journal:
    print("model request state max_tokens used_tokens prompt_tokens generation_tokens")
    for row in journal.execute("""
        SELECT model, request_id, state, max_units, used_units,
               prompt_tokens, generation_tokens
        FROM requests
        JOIN model_sessions USING (session_id)
        LEFT JOIN token_usage USING (session_id, request_id)
        ORDER BY session_id, request_id
    """):
        print(*row)
PY
```

### Search a host MCP fixture

From `core` in the first Linux terminal, start the loopback server using
the MCP Python SDK. The fixture searches its own two lines. The broker uses
stateless JSON responses over Streamable HTTP and sends the fixed literal
`Hello` to `text.search`. Leave the server running in this terminal.
[MCP Python SDK](https://pypi.org/project/mcp/1.26.0/) · [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#streamable-http)

```sh
mcp_fixture_deps="$(mktemp -d)"
python3 -m pip install --target "$mcp_fixture_deps" 'mcp==1.26.0'
PYTHONPATH="$mcp_fixture_deps" python3 platforms/qemu-riscv64-virt/mcp_fixture.py
```

After building the kernel, run the broker from `core` in a second host
terminal. This VM receives a one-call allowance.

```sh
bridge_journal="$(mktemp -d)/host-bridge.sqlite3"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode mcp --mcp-port 8765 --budget-calls 1 --journal "$bridge_journal"
```

Enter these commands at `clsh>`.

```text
goal create --children 1 --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20
agent run hello --plan find-greeting@7
wait hello
recv hello
goal audit --reads
goal budget
goal close
```

`recv hello` prints `Hello from MCP`. The server prints one
`tools/call text.search` line. The guest audit shows `read_bytes=0`, and
the guest spends 14 reply bytes. Repeat the commands in the same VM to
see `host tool budget exhausted` with zero additional calls. Omit
`--allow-tool host.text.search@1` to see `host tool grant required`.
[Revision 7 definition](../userspace/hello/definitions/find-greeting-v7.toml)

The broker commits a reservation before contacting the MCP server. A
failure before `tools/call` settles zero calls. A correlated tool response
settles one call. A timeout or lost result after dispatch leaves the call
`in_flight` and keeps its reservation. The same VM session and launch ID
reuse the recorded outcome.

Quit QEMU with `Ctrl+a`, then `x`. In the broker's host terminal, inspect
the journal after the successful and exhausted runs.

```sh
python3 - "$bridge_journal" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path = Path(sys.argv[1]).resolve().as_uri()
with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as journal:
    print("session goal launch state max_calls used_calls result")
    for row in journal.execute("""
        SELECT session_id, goal_id, request_id, state, max_units, used_units, result
        FROM mcp_calls JOIN requests USING (session_id, request_id)
        ORDER BY session_id, request_id
    """):
        print(*row)
PY
```

Expect one `settled` row with `1 1 b'Hello from MCP'` and one `denied` row
with `1 0 None`. Match the goal and launch columns to the handles shown
in the guest. Stop the fixture server with `Ctrl+c` in its host terminal.

### Recover a host MCP search checkpoint

The QEMU suite issues six denied checkpoint launches in one guest-only goal.
The audit reports `entries=4 overwritten=2`. A subsequent host-tool denial
appears last with its calling child and raises the overwrite count to three.
The checkpoint image matches its initial bytes and the broker journal contains
zero requests. The next goal starts with an empty audit. Its ordinary launch
writes a pending checkpoint and reaches the broker's `--budget-calls 0`
check. [Run the guest-only QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

Start the [MCP fixture](#search-a-host-mcp-fixture) in a host terminal.
After building the kernel, run the following at the Linux prompt in
`core`. The broker creates the image at the new path and binds one
`find-greeting@7` search to it.

```sh
checkpoint_dir="$(mktemp -d)"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode mcp --mcp-port 8765 --budget-calls 1 \
  --checkpoint-disk "$checkpoint_dir/checkpoint.img" \
  --journal "$checkpoint_dir/bridge.sqlite3"
```

At `clsh>`, issue the search.

```text
goal create --children 1 --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20
agent run --checkpoint hello --plan find-greeting@7
agent status
goal budget
recv --checkpoint hello
```

For the guest-only denial case, add `--egress guest-only` to `goal create`
on a fresh image. The launch prints `host checkpoint denied by guest-only
egress policy`. `goal status` prints `Ready` and `egress=guest-only`.
`goal audit --egress` shows `operation=host-checkpoint denied=guest-only
caller=shell`.
The goal keeps all 20 reply bytes available and the checkpoint image
contains zero saved records. Close that goal to try the ordinary sequence
on the same image.

For an independent worker, pass the `read_grant` ELF as `--initrd` to
both broker commands. Add `--agent-sha256 SHA256` to the guest goal and
run `agent run --checkpoint external --plan find-greeting@7`. After
recovery, collect the reply with `wait external` and `recv external`.
`recv --checkpoint external` exposes the same settled tool charge.
A changed boot image leaves the pending record available for the
matching worker. [Build the external worker](#run-a-pinned-local-search-as-an-independent-agent)

The agent is suspended at a pending checkpoint with 20 reply bytes reserved
and zero spent. The fixture logs one `tools/call text.search`. Wait for
`host checkpoint <id> receipt recorded` in the terminal running QEMU, then
quit QEMU with `Ctrl+a`, then `x`. You can stop the fixture now. From the same
Linux terminal, reboot using the same image and journal.

```sh
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode recover --checkpoint-disk "$checkpoint_dir/checkpoint.img" \
  --journal "$checkpoint_dir/bridge.sqlite3"
```

Look for `agent host checkpoint recovered (pending)`. At `clsh>` enter
the following.

```text
agent resume
wait hello
recv hello
recv --checkpoint hello
recv --checkpoint hello
goal budget
```

`wait hello` reports exit 0. Each receive prints `Hello from MCP`, and
both checkpoint reads report `read_bytes=0 reply_bytes=14 host_calls=1`.
The goal's reply balance is `available=6 reserved=0 spent=14`. The recovery
broker looks up the original receipt through a read-only journal connection.
When a receipt records a service selector, it must identify a checkpoint
search. A mismatched selector leaves the checkpoint pending.
Reboot again with the recovery command to read the completed checkpoint
directly with `recv --checkpoint hello`.

Add `--writable-pages 256` to the guest's `goal create` command to retain a
page ceiling in the checkpoint. After `agent resume`, `goal budget` reports
`writable_page_limit=256`. If the receiving task needs more pages, the kernel
leaves the checkpoint pending and issues no receipt lookup.

To keep durable renames alongside the host checkpoint, prepare the
[pair journal](#persist-two-renames-in-one-commit) and append
`--durable-disk "$pair_disk"` to both broker commands. You can commit and
close a durable rename goal before starting the host search. The recovery
boot restores the renamed files from that image and the checkpoint from
its own disk.

To exercise an unknown outcome, restart the fixture with `import time` and
add `time.sleep(3)` immediately after the tool prints `tools/call text.search`.
Repeat with a fresh checkpoint directory. The broker times out waiting for
the tool and prints `host checkpoint <id> outcome unknown`. After reboot
in recovery mode, `agent resume` prints `host checkpoint outcome unknown`.
Set `bridge_journal="$checkpoint_dir/bridge.sqlite3"` and run the journal
query above. It shows a single `in_flight` row with one reserved call.
Repeated resumes preserve the pending checkpoint and the fixture log contains
one call across both boots.

#### Verify a host checkpoint launch disk wait

From the Linux shell in `core`, run the three QEMU cases. They build the
release kernel and use a local MCP fixture for the successful launch.

```sh
python3 -B -m unittest discover -s tests -v -k host_checkpoint_launch_storage
```

The fixture holds the first write from
`agent run --checkpoint hello --plan find-greeting@7`. The trace shows
the shell asleep and `netd` answers an Ethernet echo with the write still
pending. The broker sees zero search requests until the flush completes.
It then records one call. After reboot, `agent resume` recovers the original
result with `host_calls=1` and `reply_bytes=14`.

The 500 ms timeout and injected flush error both report
`agent checkpoint storage outcome unknown`. The child exits with code 2,
all 20 reply bytes are available again and the broker journal stays
empty of requests. After the failed flush, the written pending record is
visible on reboot. Resuming it reports `host checkpoint outcome unknown`.

#### Verify a blocking checkpoint receipt wait

From the Linux shell in `core`, run the two QEMU cases. They start their own
local MCP fixture and build the release kernel.

```sh
python3 -B -m unittest discover -s tests -v -k host_checkpoint_wait
```

In the first case, `agent resume` waits in the boot that launched the search.
In the second, the guest reboots and the broker holds its reply for the full
ten-second lookup deadline. The shell reports `host checkpoint outcome unknown`,
and `agent status` still reports `checkpoint=host-pending`. A second
`agent resume` accepts the receipt for the new lookup and ignores the late
reply to the first.

Both cases check the QEMU interrupt trace for zero user-mode syscalls over
100 ms while the receipt is withheld. Once the full receipt arrives, the
shell returns `Hello from MCP`. Each case records one MCP call,
`host_calls=1` and `reply_bytes=14`.

#### Verify host checkpoint recovery after an abrupt stop

From the Linux shell in `core`, run the two QEMU cases. They start a local
MCP fixture and stop their own broker and QEMU processes with `SIGKILL`.

```sh
python3 -B -m unittest discover -s tests -v -k host_checkpoint_crash
```

In the first case, the fixture records the tool call and holds its reply.
The broker journal contains one `in_flight` request with one reserved call
when the processes stop. After reboot, two `agent resume` attempts send
receipt lookups for the same operation ID. Each reports an unknown outcome.
The guest still sees a pending checkpoint and SQLite retains the reservation.

The second case stops after the broker logs `receipt recorded`. Recovery
delivers `Hello from MCP` once with `host_calls=1` and `reply_bytes=14`.
A subsequent read-only boot can display that completed record. Each case
checks the recovery exchange over the VirtIO console and observes one MCP
call in total.

The broker also checks the stored receipt against the one-call reservation
and bounded tool text format. Invalid text or accounting leaves the guest
checkpoint pending with an unknown outcome. QEMU verifies that repairing
the fixture receipt restores recovery of the original call.

#### Cancel a recovered host checkpoint

After the recovery boot reports `agent host checkpoint recovered (pending)`,
run these commands at `clsh>` with no goal open.

```text
goal cancel --checkpoint
agent resume
recv --checkpoint hello
```

The shell reports `agent checkpoint cancelled` after flushing the guest
journal. Resume reports `no current agent`, and the read reports
`no completed checkpoint reply`. The cancellation appears again on a
later boot with the same `--mode recover` command. In the unknown-outcome
case, the broker journal still has one `in_flight` row with its original
reservation. The fixture log shows the single tool call.

The QEMU regression drops the MCP reply after receiving the call. It checks
the read-only and open-goal guards, cancels on the writable boot and compares
the broker row after reboot. [Run the QEMU tests](../README.md#test-the-guest-only-shell-in-qemu)

#### Inspect a recovered host checkpoint

Run `agent status` at `clsh>` with no goal open. On a writable boot with a
pending record, it prints `checkpoint=host-pending journal_writes=available`.
The guest journal can show `host-pending` even when the broker has recorded a
receipt. `agent resume` flushes the completed record. Run `goal close`, then
`agent status` to see `host-completed`.
A flushed cancellation reports `host-cancelled`.

The same view works on boots with the bridge offline. A read-only image
reports `journal_writes=unavailable`. The QEMU checks compare the image bytes
after status queries and verify that the resumed reply comes from the
original broker receipt for a single MCP call. Boot requires a completed
host checkpoint to match the original pending operation, definition and
reply budget. The fixture checks rejection after erasing the pending
record or changing the completed record's reply limit and checksum.
[Run the host checkpoint status test](../README.md#test-the-guest-only-shell-in-qemu)

### Run Ollama and both MCP searches in one goal

Start local-only Ollama with `qwen2.5:0.5b` and the MCP fixture in host
terminals. The example uses Ollama on port `11435` and the MCP fixture on
port `8765`. Pass `--ollama-port 11434` if you use Ollama's default port.
[Ollama setup](../README.md#use-a-local-ollama-model) · [MCP fixture](#search-a-host-mcp-fixture)

With the kernel built, run the broker from `core` in another host terminal.

```sh
bridge_journal="$(mktemp -d)/host-bridge.sqlite3"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode combined --ollama-model qwen2.5:0.5b --ollama-port 11435 \
  --mcp-port 8765 --budget-tokens 4160 --budget-calls 1 --journal "$bridge_journal"
```

Enter these commands at `clsh>`.

```text
goal create --children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 --read-bytes 18 --reply-bytes 1088
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --plan find-greeting@8
wait hello
recv hello
goal audit
goal audit --reads
goal budget
goal close
```

When Ollama chooses `search`, `recv hello` prints `Hello from RamFS` and
`Hello from MCP` on separate lines. The guest audit attributes the local
`text.search@1` invocation and 18 bytes read to the helper. The guest
spends 476 reply bytes, including the local MCP traffic. The host fixture
prints one `tools/call text.search` line. A `skip` decision ends the plan
before either search runs.
[Revision 8 definition](../userspace/hello/definitions/find-greeting-v8.toml)

Repeat the guest commands in the same VM. There is enough model allowance for
another inference, and the next `search` decision can still run the local
tool. `recv hello` reports `host tool budget exhausted`. The fixture call
count stays at one. Remove either `--allow-tool` option to see
`plan tool grants required` before the model is contacted.

Quit QEMU with `Ctrl+a`, then `x`. In the broker terminal, inspect the journal.

```sh
python3 - "$bridge_journal" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path = Path(sys.argv[1]).resolve().as_uri()
with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as journal:
    print("session goal launch request resource state reserved used result")
    for row in journal.execute("""
        SELECT r.session_id, o.goal_id, o.launch_id, r.request_id,
               CASE WHEN c.request_id IS NULL THEN 'tokens' ELSE 'calls' END,
               r.state, r.max_units, r.used_units, c.result
        FROM requests AS r
        JOIN request_owners AS o USING (session_id, request_id)
        LEFT JOIN mcp_calls AS c USING (session_id, request_id)
        ORDER BY r.session_id, r.request_id
    """):
        print(*row)
PY
```

The successful goal has two rows with the same session, goal and launch
and distinct request IDs. The model reserves 2,080 tokens and settles its
reported usage. The tool reserves and settles one call. The next goal's tool
row is `denied` with zero calls used. A tool request whose outcome is
unknown remains `in_flight` and keeps its call reservation.

### Replay a combined goal offline

Run the [combined walkthrough](#run-ollama-and-both-mcp-searches-in-one-goal)
and quit QEMU. From the journal query, take the session and goal IDs for
the recorded outcome you want to replay. A successful search has
`tokens settled` and `calls settled` rows. The host tool budget refusal
from the second goal has `tokens settled` and `calls denied` rows. If the
model skipped the searches, that goal has one `tokens settled` row.

In the same host Bash terminal, replace the two placeholders below with
the IDs. `bridge_journal` still points to the recorded database.

```sh
replay_session=RECORDED_SESSION_ID
replay_goal=RECORDED_GOAL_ID
receipt_journal="$(mktemp -d)/replay-receipts.sqlite3"
python3 platforms/qemu-riscv64-virt/host_bridge.py \
  --mode replay --replay-journal "$bridge_journal" \
  --replay-session "$replay_session" --replay-goal "$replay_goal" \
  --journal "$receipt_journal"
```

The broker prints a fresh `replay session` ID and the recorded session,
goal and launch before booting the VM. It opens the source journal
read-only and serves its saved host replies. You can stop both providers
before replay.
The default receipt journal is `target/host-bridge-replay.sqlite3`.
New broker rows store the original service selector with each request.
Receipt reuse checks the selector and owner. Offline replay checks the
recorded selectors for the combined model and MCP tool. Earlier
recordings remain readable through the ownership and accounting checks.

At the new `clsh>` prompt, give the new goal both tool grants and its
local file grant.

```text
goal create --children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 --read-bytes 18 --reply-bytes 1088
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --plan find-greeting@8
wait hello
recv hello
goal audit --reads
goal close
```

The output depends on the recorded outcome.

| Recorded outcome | `recv hello` | Local read audit | Receipt stage and reply |
| --- | --- | --- | --- |
| Model search and successful host MCP call | `Hello from RamFS` and `Hello from MCP` | `read_bytes=18` | `model 1`, `tool 1` |
| Model skip | `host plan skipped the search` | `read_bytes=0` | `model 3` |
| Model search and host MCP budget refusal | `host tool budget exhausted` | `read_bytes=18` | `model 1`, `tool 0` |

After a `search` decision, the local MCP tool searches the fresh guest's
file. Replay binds the saved replies in order to one new goal and launch.
Repeating the guest commands in the same VM reports `host model unavailable`.
Restart replay for another run.

Quit QEMU with `Ctrl+a`, then `x`. In the host terminal, set
`receipt_session` to the new `replay session` ID from the broker output.

```sh
receipt_session=REPLAY_SESSION_ID
python3 - "$receipt_journal" "$receipt_session" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path = Path(sys.argv[1]).resolve().as_uri()
with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as journal:
    print("source_journal source_session source_goal source_launch source_request "
          "goal launch request stage reply result")
    for row in journal.execute("""
        SELECT s.source_journal, s.source_session_id, s.source_goal_id, s.source_launch_id,
               r.source_request_id, r.goal_id, r.launch_id, r.request_id, r.stage, r.reply, r.result
        FROM replay_sessions AS s
        LEFT JOIN replay_receipts AS r ON r.session_id = s.id
        WHERE s.id = ?
        ORDER BY r.request_id
    """, (sys.argv[2],)):
        print(*row)
PY
```

Each receipt links the fresh goal, launch and request to its source and
records the reply the broker selected before sending it to the guest. For
a successful host call, `result` contains `b'Hello from MCP'`. For a
partial replay, use a recorded `search` and omit the `goal grant-file`
command in the new VM. The guest stops at the local search and the query
shows only the model receipt.

A recorded `skip` must be the goal's sole request. A recorded `search`
requires a second row for the same launch with a settled MCP result or a
budget refusal with zero usage. An in-flight request, missing required row,
or inconsistent owner prevents the broker from starting QEMU.

### Require an exact tool revision for a goal

`goal create --allow-tool text.search@1` restricts every helper delegation
for that goal to the registered `text.search@1` invocation. The rule applies
to the agent and to the shell when it delegates on the agent's behalf.
Choose one of `--allow-tool` and `--allow-helper` at creation. The file
grant still controls the recipient and literal, and the goal's read and
reply budgets apply.

```text
goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep --argument Hello /hello.txt
agent run hello --mock find-greeting@2
wait hello
recv hello
goal audit
goal audit --reads
goal audit --replies
goal budget
goal close
```

Repeat the sequence with `agent run hello --mock find-greeting@1`. Both
definitions request the same executable, literal and 18-byte helper allowance.

| Definition | `recv hello` | Delegation audit | Bytes read | Reply bytes spent |
| --- | --- | --- | ---: | ---: |
| `find-greeting@2` | `Hello from RamFS` | Accepted, `caller=agent`, `tool=text.search@1` | 18 | 36 |
| `find-greeting@1` | `cannot delegate child` | `denied=tool-not-allowed caller=agent` | 0 | 0 |

Revision 1 requests `grep` directly. The kernel records the denial before
allocating the helper. Only the agent's zero-byte failure reply appears in
the reply audit, and all 36 reply bytes are available after it exits.

## Reviewed renames

### Stage a private file rename

The goal owner can propose a rename while a goal is ready or running.
Goals have one staging slot by default.
Choose a writable RamFS file and an unused basename in its current directory.
At a fresh `clsh>` prompt, try a path containing `..` and then a valid basename.

```text
mkdir /work
write /work/draft.txt hello
goal create
goal stage-rename /work/draft.txt ../final.txt
goal diff
goal stage-rename /work/draft.txt final.txt
goal diff
ls /work
goal cancel
goal diff
cat /work/draft.txt
goal close
```

The first attempt reports `cannot stage rename`, and the first diff says
`no staged changes`. The second diff prints `rename /work/draft.txt -> final.txt`
and `preview only` while the goal is ready. You can read it repeatedly.
The public directory still lists only `draft.txt`.
After cancellation the diff is empty and `cat` prints `hello`.

Staging retains the original file and records both names at that moment.
If the shell removes the source and creates a new file at the same path,
the pending change still refers to the original file. A completed or failed
goal keeps its diff available for review. Cancelling the goal, closing it
successfully, or exiting the owner releases the pending change.

### Publish a reviewed RamFS rename

After a goal completes successfully, run `goal diff` to review the staged
rename. When RamFS validates the change, the shell prints `ready to commit`
with the deadline on the guest clock and saves its single-use token. Enter
`goal commit` within 60 guest seconds to authorize that exact rename and
check it again. At a fresh QEMU prompt, use
`echo` to bring the goal to a successful completion.

```text
mkdir /work
write /work/draft.txt hello
goal create
goal stage-rename /work/draft.txt final.txt
goal run echo
wait echo
goal diff
goal commit
ls /work
cat /work/final.txt
goal diff
goal close
```

The first diff prints `rename /work/draft.txt -> final.txt` and `ready to commit`.
Commit reports `rename committed`. The directory now lists only `final.txt`.
Its contents are still `hello`, and the final diff says `no staged changes`.
Open handles to the file keep their cursors and access rights.

To see a conflict, reboot and repeat through the first `goal diff`. Then run

```text
write /work/draft.txt revised
goal commit
ls /work
cat /work/draft.txt
goal close
```

Commit reports `commit conflict`. The directory still lists `draft.txt`, and
`cat` prints `revised`. RamFS records a single boot-local revision at staging,
so even a public write in another directory invalidates the proposal. You can
inspect the frozen diff after a conflict. Start a fresh goal to stage and
review a rename against the updated filesystem.

### Let a rename review expire

At a fresh QEMU prompt, create a goal and review the same rename twice.

```text
write /draft.txt hello
goal create --preserve-file /draft.txt
goal stage-rename /draft.txt final.txt
goal run echo
wait echo
goal diff
goal diff
```

Both reviews show the same absolute deadline, in seconds on the guest's
monotonic clock. Leave QEMU running at the prompt for at least 61 seconds
after the first review, then enter

```text
goal commit
cat /draft.txt
goal diff
goal commit
cat /final.txt
goal close
```

The first commit reports `review expired` and `draft.txt` still contains
`hello`. The next diff checks the staged rename again and shows a later
deadline. Commit promptly and `final.txt` contains `hello`.

To check an edit after expiry, repeat the first block from a fresh boot and
leave QEMU running for the same interval. Then enter

```text
write /draft.txt revised
goal diff
goal discard
cat /draft.txt
goal close
```

The diff shows the staged rename and `conflict`. The owner can discard it,
and `draft.txt` contains `revised`.

### Preserve a goal's input file

`goal create --preserve-file <path>` pins one writable RamFS file and copies
its contents at goal creation. To publish a rename, the proposed destination
must receive that same file with exactly those bytes. At a fresh QEMU prompt,
run

```text
mkdir /work
write /work/draft.txt hello
goal create --preserve-file /work/draft.txt
goal stage-rename /work/draft.txt final.txt
goal run echo
wait echo
goal diff
goal commit
ls /work
cat /work/final.txt
goal close
```

To verify each outcome, start the sequence above from a fresh boot. Insert
`write /work/draft.txt revised` at the indicated point. For the three runs
with an extra write, use `cat /work/draft.txt` after `ls /work`.

| When the extra write runs | `goal diff` | `goal commit` | Public file |
| --- | --- | --- | --- |
| No extra write | `ready to commit` | `rename committed` | `final.txt` contains `hello` |
| Between `goal create` and `goal stage-rename` | `postcondition failed` | Requires a passing review | `draft.txt` contains `revised` |
| Between `wait echo` and `goal diff` | `conflict` | Requires a passing review | `draft.txt` contains `revised` |
| Between `goal diff` and `goal commit` | `ready to commit` | `commit conflict` | `draft.txt` contains `revised` |

A rejected review still prints the frozen source and destination. It clears
any earlier token. Repeating `goal diff` after a commit conflict shows that
same rename and reports `conflict`.

Replacing the input with a new file of identical contents before staging
also fails the postcondition. The option can be combined with the existing
goal budgets and helper restrictions. A child needs a separate file grant
to read the input.

### Limit renames to a directory

Use `goal create --rename-under <dir>` to limit a goal's renames to files
in that directory and its descendants. RamFS checks the file's actual parent
at staging, review and commit. The directory stays pinned until the goal closes
or its owner exits. An agent still needs a rename grant for the individual file.
Combine the option with `--preserve-file <path>` to require its original bytes.

At a fresh `clsh>` prompt, try a path that starts in the permitted directory
and resolves to a file in its sibling.

```text
mkdir /work
mkdir /private
write /work/draft.txt keep
write /private/draft.txt private
goal create --rename-under /work
goal stage-rename /work/../private/draft.txt final.txt
goal audit --renames
goal diff
```

The audit shows `denied=outside-rename-scope caller=shell`, and the diff
reports `no staged changes`. In the same goal, authorize the agent to rename
the file in `/work`.

```text
goal grant-file --stage-rename /work/draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
goal commit
cat /work/final.txt
cat /private/draft.txt
goal close
```

The diff shows `rename /work/draft.txt -> final.txt`. Commit reports
`rename committed`, and the two reads print `keep` and `private`.

### Let the goal's agent propose a rename

At a fresh QEMU prompt, give `hello` permission to stage a rename of one
writable file. Its request supplies only the new basename. The kernel uses
the file handle from the agent's own launch to identify the source.

```text
mkdir /work
write /work/draft.txt hello
goal create --preserve-file /work/draft.txt
goal grant-file --stage-rename /work/draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
ls /work
goal commit
cat /work/final.txt
goal close
```

`hello` exits with status 0. `goal diff` shows `rename /work/draft.txt -> final.txt`,
and `ls /work` still lists only `draft.txt`. After `goal commit` reports
`rename committed`, `cat` prints `hello`. The request uses zero file-read
and reply bytes.

To check a read-only grant, repeat from a fresh boot through `goal diff`
using `goal grant-file /work/draft.txt`. The agent exits with status 1
and the diff is empty.

### Review a staged rename through echo

At a fresh `clsh>` prompt, let `hello` stage a rename and ask a separate
`echo` process to review it.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff --via echo
goal commit
cat /final.txt
goal close
```

`hello` exits with status 0. The diff shows `rename /draft.txt -> final.txt`,
identifies the reviewer, goal and base revision, and reports `ready to commit`
with a guest deadline. You can still read `/draft.txt` at this point. Only
after `goal commit` does `/final.txt` contain `keep`.

To see a blocked review, repeat on a fresh boot and insert
`write /draft.txt changed` immediately after `goal create`, before the file
grant. The agent still exits with status 0, but the reviewer reports
`postcondition failed`. The shell refuses the commit. Before closing the
goal, `cat /draft.txt` prints `changed` and `cat /final.txt` fails to open.

### Require a supervisor review before commit

At a fresh `clsh>` prompt, set `--require-rename-review echo` when creating
the goal. This makes a passing review by the separate `echo` supervisor a
condition of publication for this goal.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt --require-rename-review echo
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
goal commit
cat /draft.txt
goal diff --via echo
goal commit
cat /final.txt
goal close
```

The first diff shows `rename /draft.txt -> final.txt` and
`supervisor review required`. The first commit is refused, and reading
`/draft.txt` prints `keep`. The delegated review identifies the supervisor
and reports `ready to commit`. The second commit publishes the rename, and
`/final.txt` contains `keep`. Reading the diff again between approval and
commit preserves the approval and its original deadline.

To check a stale approval, repeat on a fresh boot and insert
`write /draft.txt revised` after `goal diff --via echo`. The second commit
reports `commit conflict`. Before closing the goal, `cat /draft.txt`
prints `revised` and `cat /final.txt` reports `cannot open path`.

### Persist a reviewed rename

From the Linux prompt in `core`, build the kernel and create a dedicated
raw image. Sector 0 contains `CLVRNM01` followed by zeros. The two slots
use the same record format as the journal demo.
[Journal record format](#recover-a-previous-journal-record)

Each payload contains a little-endian 16-bit basename length, the
basename bytes and up to 256 bytes of file data.

```sh
durable_disk="$(mktemp -t clavenar-rename.XXXXXX)"
truncate -s 1M "$durable_disk"
printf 'CLVRNM01' | dd of="$durable_disk" conv=notrunc status=none

boot_durable() {
  qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
    -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
    -global virtio-mmio.force-legacy=off \
    -drive "file=${2:-$durable_disk},format=raw,if=none,id=durable,cache=writeback,readonly=$1,rerror=report,werror=report" \
    -device virtio-blk-device,drive=durable
}

boot_durable off
```

Expect `durable rename journal ready` after Sv39 paging. Paste this block
at `clsh>`.

```text
write /draft.txt keep
goal create --durable --preserve-file /draft.txt --reply-bytes 0
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff --via echo
goal commit
cat /final.txt
goal close
```

`--durable` requires approval from `echo`. After that approval,
`goal commit` prints `rename committed` once the new record has been
flushed and the file is visible as `/final.txt`. The next line prints
`durable commit generation=… checksum=…`.

Exit QEMU with `Ctrl+a`, then `x`. In the same Linux terminal, run
`boot_durable on` to attach the saved image read-only. Look for
`durable rename recovered` before `clsh>` and compare its generation
and checksum with the commit output. Run `cat /final.txt` to see `keep`,
and `cat /draft.txt` to see `cannot open path`.

The journal holds one root-level file. Later durable renames can update
that same file, alternating sectors. Ordinary edits and unlinks in RamFS
are volatile, and boot recovers the highest valid generation.

To inject a write failure, quit QEMU and run this block from the same
Linux terminal.

```sh
fault_config="$(mktemp -t clavenar-rename-fault.XXXXXX)"
printf '%s\n' '[inject-error]' 'event = "write_aio"' 'errno = "5"' > "$fault_config"
boot_durable off "blkdebug:$fault_config:$durable_disk"
```

At `clsh>`, try to rename the recovered file again.

```text
goal create --durable --preserve-file /final.txt --reply-bytes 0
goal grant-file --stage-rename /final.txt
agent run hello --stage-rename replacement.txt
wait hello
goal diff --via echo
goal commit
cat /final.txt
cat /replacement.txt
goal audit --publication
```

Expect `durable commit outcome unknown` and the attempted generation
and checksum, followed by `keep` for `/final.txt` and `cannot open path`
for `/replacement.txt`. The audit records `storage-outcome-unknown` and
the diff stays staged. With this injected write failure, the next boot
reports the previous generation and checksum and recovers `/final.txt`.

### Persist two renames in one commit

From the Linux prompt in `core`, build the kernel and prepare a raw
pair journal. Sector 0 holds `CLVRNM02` followed by zeros. The slots cover
sectors 1–2 and 3–4. Each slot holds both files under one generation and
one CRC-32.

```sh
pair_disk="$(mktemp -t clavenar-rename-pair.XXXXXX)"
truncate -s 1M "$pair_disk"
printf 'CLVRNM02' | dd of="$pair_disk" conv=notrunc status=none

boot_pair() {
  qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic -nic none \
    -kernel target/riscv64gc-unknown-none-elf/release/clavenar-kernel \
    -global virtio-mmio.force-legacy=off \
    -drive "file=${2:-$pair_disk},format=raw,if=none,id=pair,cache=writeback,readonly=$1,rerror=report,werror=report" \
    -device virtio-blk-device,drive=pair
}

boot_pair off
```

At `clsh>`, stage both root-level renames and review them together.

```text
write /draft-a.txt alpha
write /draft-b.txt beta
goal create --durable --rename-limit 2 --preserve-file /draft-a.txt --preserve-file /draft-b.txt
goal grant-file --stage-rename /draft-a.txt
goal grant-file --stage-rename /draft-b.txt
agent run hello --stage-rename final-a.txt --stage-rename final-b.txt
wait hello
goal diff --via echo
goal commit
cat /final-a.txt
cat /final-b.txt
goal close
```

The review lists both renames. Commit writes both sectors and flushes
before it publishes both names. Record the generation and checksum printed
after `rename committed`. Later durable commits must include the same two
file identities.

Quit QEMU with `Ctrl+a`, then `x`, and run `boot_pair on` in the same
Linux terminal. The `durable rename recovered` line before `clsh>` reports
the same generation and checksum. Run `cat /final-a.txt` and
`cat /final-b.txt` again to see `alpha` and `beta`.

To fail the second sector write of the next commit, quit QEMU and run
this block in the same Linux terminal. Sector 4 is the second sector of
the slot that follows the first successful commit.
[QEMU block I/O fault injection](https://www.qemu.org/docs/master/devel/testing/blkdebug.html)

```sh
pair_fault="$(mktemp -t clavenar-pair-fault.XXXXXX)"
printf '%s\n' '[inject-error]' 'event = "write_aio"' 'sector = "4"' 'errno = "5"' > "$pair_fault"
boot_pair off "blkdebug:$pair_fault:$pair_disk"
```

At `clsh>`, stage and review a new name for each file.

```text
goal create --durable --rename-limit 2 --preserve-file /final-a.txt --preserve-file /final-b.txt
goal grant-file --stage-rename /final-a.txt
goal grant-file --stage-rename /final-b.txt
agent run hello --stage-rename next-a.txt --stage-rename next-b.txt
wait hello
goal diff --via echo
goal commit
ls /
goal audit --publication
```

Expect `durable commit outcome unknown` and the attempted generation
and checksum. The listing shows both `final-*.txt` names and the audit
shows two `storage-outcome-unknown` rows. Quit and run `boot_pair on`
again. Both `final-*.txt` files and the previous generation and checksum
come from the intact slot.

To inject a flush failure after both writes, quit from that read-only boot
and run this block in the same Linux terminal.

```sh
pair_flush_fault="$(mktemp -t clavenar-pair-flush-fault.XXXXXX)"
printf '%s\n' '[inject-error]' 'event = "flush_to_disk"' 'errno = "5"' > "$pair_flush_fault"
boot_pair off "blkdebug:$pair_flush_fault:$pair_disk"
```

Repeat the commands that stage and review `next-a.txt` and `next-b.txt`.
Commit prints `durable commit outcome unknown` with the attempted
generation and checksum again. The running guest still lists both
`final-*.txt` files. After quitting, run `boot_pair on` and compare the
boot line with that commit output. In this QEMU example both written
sectors remain readable, so the generation and checksum match the
attempt. Read `/next-a.txt` and `/next-b.txt` to see `alpha` and `beta`.

Integers in the 1,024-byte slot are little-endian.

| Offset | Field |
| --- | --- |
| 0 | 32-bit format version, 2 |
| 4 | 32-bit payload length |
| 8 | 64-bit nonzero generation |
| 16 | Two file entries followed by zero padding |
| 1012 | 64-bit copy of the generation |
| 1020 | CRC-32 over bytes 0 through 1019 |

Each file entry contains a 16-bit basename length, a 16-bit content
length, the basename bytes (1–64 bytes) and the file bytes (0–256 bytes).
The basenames must be distinct. Recovery validates the entire slot before
loading either file. Odd generations occupy the first slot and even
generations occupy the second. When both slots decode successfully, the
generations must be consecutive.

#### Verify a durable rename interrupted between sectors

From the Linux shell in `core`, run the QEMU regression.

```sh
python3 -B -m unittest discover -s tests -v -k durable_commit_crash_between_sectors
```

The test commits two files, then holds the second sector of a new rename
and stops its QEMU process. It checks that the journal contains just the
first sector of the attempted update. The next boot restores both files
from the previous generation. Retrying the rename commits both files under
the next generation, which is readable after a second reboot.

#### Verify abrupt stops during a durable rename

Run both crash cases from the Linux shell in `core`.

```sh
python3 -B -m unittest discover -s tests -v -k durable_commit_crash
```

The second case uses a QEMU block breakpoint to hold the flush after
both sector writes complete. It stops the QEMU process with the host
running and observes both sectors in the backing image. A read-only
boot recovers the newer generation and both new names together.
[QEMU block breakpoints](https://www.qemu.org/docs/master/devel/testing/blkdebug.html#suspend-and-resume)

#### Use both durable journals in one boot

Attach a rename image and a checkpoint image to two modern VirtIO block
devices with distinct drive IDs. The QEMU check uses a local search
checkpoint, first with a pair journal and then with an eight-sector
journal and completion notifications disabled.

```sh
python3 -B -m unittest discover -s tests -v -k durable_and_checkpoint_journals_share_a_boot
```

The fixture commits a rename batch and pauses a search in the same boot.
After reboot, the read-only rename disk recovers both names. The writable
checkpoint disk lets the shell resume the search and collect its reply.
With notifications disabled, the timer rechecks each queue through the
last sector write and flush.

Run the failure isolation case from the Linux prompt in `core`.

```sh
python3 -B -m unittest discover -s tests -v -k checkpoint_disk_failure_preserves_durable_rename
```

QEMU rejects the checkpoint cancellation write. The shell reports the
recovered checkpoint as paused with journal writes unavailable, then
commits both renames on the other disk. A reboot with both disks healthy
recovers both names and lets the shell resume the original checkpoint.

#### Verify a durable commit wait

Run the focused cases from the Linux prompt in `core`.

```sh
python3 -B -m unittest discover -s tests -v -k durable_commit
```

The fixture throttles the journal's second write while the shell waits in
`goal commit`. In a quiet 100 ms interval QEMU sees zero user-mode syscalls
and at most one scheduled completion recheck. `netd` then answers an
Ethernet echo while the second write is still pending.

The fixture releases the write after the goal deadline has passed. The
accepted commit settles under its storage deadline. After the flush,
`goal commit` publishes both names and reports their generation and
checksum. A read-only reboot recovers both files with that same receipt.

In the timeout case, the disk stays throttled through the two-second rename
journal deadline. The shell reports `durable commit outcome unknown`, the audit
records both affected files, and the original names remain visible.

### Revoke a rename grant after review

At a fresh `clsh>` prompt, let the agent propose a rename. Read the diff
after the agent exits to obtain a commit token, then revoke the grant twice.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
goal revoke-file
goal revoke-file
goal commit
goal audit --publication
cat /draft.txt
goal close
```

Both revocations print `file revoked`. Only the first also prints
`staged rename discarded`. Commit asks for a new passing review, the file
still contains `keep`, and the audit shows one row.

```text
source="/draft.txt" new_name="final.txt" base=2 revision=2 outcome=discarded-by-revoke
```

In the same boot, give a new goal the same grant and stage the rename from
the shell. Revoke after review and commit using the token already issued.

```text
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
goal stage-rename /draft.txt final.txt
goal run echo
wait echo
goal diff
goal revoke-file
goal commit
goal audit --publication
cat /final.txt
goal close
```

Revocation prints only `file revoked`. Commit prints `rename committed`,
`cat` prints `keep`, and the sole audit row has `base=2 revision=3 outcome=published`.

### Discard a staged rename

`goal discard` lets the owner withdraw the pending rename and keep the goal
open. At a fresh QEMU prompt, stage a rename, discard it, then let the agent
propose a different name using the same file grant.

```text
write /draft.txt hello
goal create --preserve-file /draft.txt
goal grant-file --stage-rename /draft.txt
goal stage-rename /draft.txt first.txt
goal discard
goal diff
agent run hello --stage-rename final.txt
wait hello
goal diff
```

The first discard prints `rename discarded` and the first diff prints
`no staged changes`. After the agent exits, the second diff shows
`rename /draft.txt -> final.txt` and `ready to commit`. In the same session,
decline that reviewed rename.

```text
goal discard
goal commit
goal discard
goal diff
goal status
goal audit --renames
ls /
cat /draft.txt
goal close
```

Discard invalidates the saved token, so `goal commit` asks for a passing
review. The repeated discard and the diff both print `no staged changes`.
The goal is still completed, and its audit lists both staging decisions.
The file is still named `draft.txt` and contains `hello`. Discard also works
after a review reports `conflict` or `postcondition failed`.

### Inspect rename staging decisions

`goal audit --renames` shows the last four staging decisions for the current
goal. Each row includes the requested basename, the result and the caller.
For an agent, `caller_child` matches the original child handle printed by
`agent run`. At a fresh QEMU prompt, give `hello` read access and ask for a rename.

```text
write /draft.txt hello
goal create
goal grant-file /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal audit --renames
goal diff
goal close
```

The agent exits with status 1. The audit shows `name="final.txt"`,
`denied=no-rename-grant` and `caller=agent`. The diff is empty.
In the same boot, give a new goal permission to stage the rename.

```text
goal create
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff
goal audit --renames
goal revoke-file
goal diff
goal audit --renames
cat /draft.txt
goal close
```

The first diff shows `rename /draft.txt -> final.txt`. Revocation clears
the diff, and both audit reads show the same `staged` decision. The public
file still contains `hello`. After close, `goal audit --last-closed --renames`
shows the same staging history until the next successful close.

### Inspect rename publication decisions

`goal audit --publication` shows the current goal's last four publication
rows, oldest first. These include commits, explicit discards and renames
discarded by cancellation, file grant revocation or goal expiry. Each row
gives the absolute source path and destination basename captured at staging.
`base` is the RamFS revision at staging. `revision` is the public revision
when the kernel made the decision. When a commit consumes an approval, the
decision also includes the goal handle and the reviewer. The owner can use
`goal audit --last-closed --publication` to read the saved decisions,
including discards at close and expiry.

At a fresh QEMU prompt, edit the source after reviewing its rename.

```text
write /draft.txt hello
goal create --preserve-file /draft.txt
goal stage-rename /draft.txt final.txt
goal run echo
wait echo
goal diff
write /draft.txt revised
goal commit
goal discard
goal audit --publication
cat /draft.txt
goal close
```

The commit reports `commit conflict`, and `cat` prints `revised`. The audit
shows two decisions for the same proposal.

```text
source="/draft.txt" new_name="final.txt" base=2 revision=4 outcome=conflict goal=0x0000000000000001 reviewer=owner
source="/draft.txt" new_name="final.txt" base=2 revision=4 outcome=discarded
```

In the same boot, stage the rename against the edited file in a fresh goal.

```text
goal create --preserve-file /draft.txt
goal stage-rename /draft.txt final.txt
goal run echo
wait echo
goal diff
goal commit
goal audit --publication
cat /final.txt
goal close
```

The new goal shows one row with `base=4 revision=5 outcome=published` and
`reviewer=owner`. The file `final.txt` contains `revised`. To see
`outcome=review-expired`, leave QEMU running for at least 61 seconds between
`goal diff` and `goal commit`.

### Persist four files across rename goals

Prepare a raw snapshot journal at the Linux prompt in `core`. Use the
`boot_pair` function from the earlier walkthrough to attach the new disk.
[Define the QEMU boot command](#persist-two-renames-in-one-commit)

```sh
snapshot_disk="$(mktemp -t clavenar-rename-snapshot.XXXXXX)"
truncate -s 1M "$snapshot_disk"
printf 'CLVRNM03' | dd of="$snapshot_disk" conv=notrunc status=none
boot_pair off "$snapshot_disk"
```

In the guest shell, commit the first file.

```text
write /first-draft.txt alpha
goal create --durable --preserve-file /first-draft.txt
goal grant-file --stage-rename /first-draft.txt
agent run hello --stage-rename first.txt
wait hello
goal diff --via echo
goal commit
goal close
```

Repeat with `/second-draft.txt` and `second.txt`, then quit QEMU. Boot
with `boot_pair on "$snapshot_disk"` and read both committed files with
`cat`. The kernel reports recovered generation 2. A goal can stage one
rename or specify `--rename-limit 2` and stage two.

Sector 0 contains `CLVRNM03` and zero padding. Slots occupy sectors 1–3
and 4–6. A slot contains a generation, a 16-bit count followed by the
name and contents of each saved root file, a copy of the generation in
the last sector and a CRC-32 over the preceding bytes. Each file keeps
the 256-byte RamFS limit. The kernel writes the complete alternate slot
and flushes it before publishing the new names.

The QEMU regression commits a pair and then two more files through
separate goals. It overwrites and unlinks earlier files in live RamFS
between commits. After reboot, all four files contain their most recently
committed versions.
An unlinked file still owns its saved name. A single-file durable goal
cannot stage another file at that name. The audit reports
`destination-exists`, and the shell can stage a different name.

Another case rejects the third sector write of generation 2 after the
first two sectors reach the backing image. The guest keeps the staged
names unpublished and reports `virtio block write failed` with an
unknown storage outcome. A healthy boot recovers generation 1 and
reports the skipped slot's starting
sector `0x0000000000000004`. The same commit can then retry at
generation 2, and the next boot recovers it without a slot warning.
[QEMU block error injection](https://www.qemu.org/docs/master/devel/testing/blkdebug.html#rules)

When a slot read returns an I/O error, a valid rename record in the
other slot can still restore the root files. The boot reports
`durable rename journal degraded after read error` and disables journal
writes. Attach a healthy image to use durable commits again. The
checkpoint journal requires both slots to be readable before recovering
agent state.

Run `goal status --durable` to see the attached rename format, write
availability and the latest validated generation and checksum. Compare
both values with the receipt printed by `goal commit` after reboot.
An empty journal shows
`generation=none`. The two journal types can be inspected independently
with `goal status --durable` and `agent status`.
An unconfirmed append adds its attempted receipt and an `attempt_failure`
line during the same boot. A reboot checks the slots on disk and reports
the recovered generation.
Boot recovery polls the blocks it reads. Each writable journal then
enables its own interrupt source for runtime appends.

```sh
python3 -B -m unittest discover -s tests -v -k durable_snapshot -k checkpoint_slot_read_error
```

### Persist a reviewed workspace rename

Prepare a tree journal at the Linux prompt in `core`. Use the same QEMU
function as for the pair journal. [Define `boot_pair`](#persist-two-renames-in-one-commit)

```sh
tree_disk="$(mktemp -t clavenar-rename-tree.XXXXXX)"
truncate -s 1M "$tree_disk"
printf 'CLVRNM04' | dd of="$tree_disk" conv=notrunc status=none
boot_pair off "$tree_disk"
```

In the guest shell, stage and publish one file inside the authorized
workspace.

```text
mkdir /work
mkdir /work/inbox
write /work/inbox/draft.txt keep
goal create --durable --rename-under /work --preserve-file /work/inbox/draft.txt
goal grant-file --stage-rename /work/inbox/draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff --via echo
goal commit
goal status --durable
goal close
```

Expect `durable_format=tree` and generation 1. Quit QEMU, boot with
`boot_pair on "$tree_disk"`, and enter `cat /work/inbox/final.txt` to read
`keep`. Each generation keeps up to four saved files and their ancestor
directories. Files in different directories can share a basename. An
ordinary unlink affects the live view. A saved file and its directory remain
available for recovery from the last committed generation.

Sector 0 contains `CLVRNM04` and zero padding. Alternate slots occupy sectors
1–4 and 5–8. The record uses version 4, a generation footer and the slot
CRC-32. The payload begins with a little-endian 16-bit file count and an
8-bit directory slot count. Each directory slot stores an 8-bit parent tag,
an 8-bit basename length and the name bytes. Two zero bytes denote an empty
slot. Each file stores an 8-bit parent tag, two little-endian 16-bit lengths,
the basename and up to 256 content bytes. Parent tag zero means the root.
Other tags are the one-based indices of occupied directory slots.

Every occupied directory must be an ancestor of a saved file, and every
parent chain must reach the root. The QEMU check supplies a newer slot with
a valid checksum and an unrelated, missing or cyclic directory reference.
Boot recovers the previous generation and reports the skipped slot.

The write-error check refuses sector 8 of generation 2 after the alternate
slot's header was written. The live tree and validated receipt remain at
generation 1. A boot with the healthy disk recovers generation 1 and
permits retry. The retry confirms the same generation 2 checksum, and the
next boot recovers the new filename in its original directory.

To retain the batch digest with each generation, initialize a fresh disk
with `CLVRNM05` in place of `CLVRNM04`. Run `goal diff --digest` before
committing. `goal status --durable` reports `durable_format=tree-digest`
and the same `batch_sha256` after confirmation and after reboot. The format
uses the same nine sectors and prefixes each slot payload with the 32-byte
digest. The slot checksum covers the digest and file state together. If a
write fails, the previously confirmed generation and digest stay visible
until a later successful commit or recovery.

```sh
python3 -B -m unittest discover -s tests -v -k durable_tree
```

#### Recover a reviewed deletion

Boot with a writable `CLVRNM05` journal. With a saved file at
`/work/obsolete.txt`, open `goal create --durable --publish-under /work`
and follow the [reviewed deletion commands](#stage-a-reviewed-file-deletion)
from `goal stage-delete`. After committing, reboot with the same disk.
The source remains absent and `goal status --durable` reports the
confirmed deletion digest. If that was the last saved file, the journal
recovers an empty tree. Its unsaved directories disappear on reboot.

Run the failure and recovery cases from Linux in `core`.

```sh
python3 -B -m unittest discover -s tests -v -k durable_deletion
```

The fixture fails the final sector write of a deletion and replacement.
It checks the previous files and receipt, then retries the same batch
and reboots to read the new tree. A read-only boot recovers the empty
snapshot after the final saved file is deleted.

#### Recover the committed RamFS revision

Initialize a fresh tree journal with `CLVRNM06`. It uses the same nine
sectors as the other tree formats. Each slot stores the 32-byte batch
digest followed by the committed revision as a little-endian 64-bit word,
then the directory and file state. `goal status --durable` reports
`durable_format=tree-revision` and the confirmed `revision`.

The test commits a file, makes a volatile edit and reboots. The next
staged change uses the recovered revision as its base. The test publishes
the deletion and confirms the advanced revision in a read-only boot.

```sh
python3 -B -m unittest discover -s tests -v -k versioned_tree
```

#### Recover empty directories in the committed tree

Initialize a separate nine-sector journal with `CLVRNM07`. A durable
file publication remembers its directory and ancestors. Deleting the
last saved file preserves those directories. The shell reports
`durable_format=full-tree`. Standard `rmdir` refuses a directory held by
the durable tree.

The QEMU regression creates and removes a file in a nested directory,
then verifies the empty directory in a read-only boot. An unrelated
directory created during the first boot remains volatile.

```sh
python3 -B -m unittest discover -s tests -v -k full_tree
```

### Trace a rename commit to its reviewer

At a fresh `clsh>` prompt, require supervisor review and compare the review
receipt with the publication audit.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt --require-rename-review echo
goal grant-file --stage-rename /draft.txt
agent run hello --stage-rename final.txt
wait hello
goal diff --via echo
goal commit
goal audit --publication
cat /final.txt
goal close
goal audit --last-closed --renames
goal audit --last-closed --publication
```

The saved staging row identifies the agent. The live and saved
`outcome=published` rows contain the same goal and reviewer handles as the
receipt printed by `goal diff --via echo`. The `staged_by` field matches
the child handle printed by `agent run`. Reading `/final.txt` prints `keep`.

For a conflict, start again on a fresh boot and insert
`write /draft.txt revised` just before `goal commit`. The audit shows
`outcome=conflict` with that review's handle. Before closing the goal,
`cat /draft.txt` prints `revised` and `cat /final.txt` reports `cannot open path`.
To check token expiry, repeat from a fresh boot and wait at least 61 seconds
between the review and commit. The audit shows `outcome=review-expired`
with the original reviewer.

### Inspect a rename discarded at close

At a fresh `clsh>` prompt, stage a rename and close the goal with the
proposal still pending.

```text
write /draft.txt keep
goal create --preserve-file /draft.txt
goal stage-rename /draft.txt final.txt
goal close
goal audit --last-closed --renames
goal audit --last-closed --publication
cat /draft.txt
```

The first saved audit shows the shell's staging decision. The second shows
`outcome=discarded` for the same proposal. The file remains at `/draft.txt`
and contains `keep`. If the goal expired before close, its saved publication
audit shows the earlier `outcome=discarded-by-expiry` row.

### Publish two renames in one commit

At a fresh `clsh>` prompt, use `--rename-limit 2` to give the goal two
staging slots and repeat `--preserve-file` to capture both inputs at
creation. Grant each file in the order of its proposed name. `hello` stages
both changes against the same RamFS base.

```text
mkdir /work
write /work/draft-a.txt alpha
write /work/draft-b.txt beta
goal create --rename-limit 2 --rename-under /work --require-rename-review echo --preserve-file /work/draft-a.txt --preserve-file /work/draft-b.txt
goal grant-file --stage-rename /work/draft-a.txt
goal grant-file --stage-rename /work/draft-b.txt
agent run hello --stage-rename final-a.txt --stage-rename final-b.txt
wait hello
goal audit --renames
goal diff --via echo
ls /work
goal commit
cat /work/final-a.txt
cat /work/final-b.txt
goal audit --publication
goal close
```

Both staging rows show the same `caller=agent caller_child=` handle.
The diff shows both renames and a single reviewer receipt. Before commit
`ls /work` lists the two draft names. Commit publishes the two final names
together. The reads print `alpha` and `beta`. Both audit rows show
`outcome=published` with the same base revision, new revision and reviewer.

To check a failed postcondition, run the sequence again on a fresh boot with
one of these changes.

- Launch `agent run hello --stage-rename final-a.txt` to stage only the
  first rename.
- Run `write /work/draft-b.txt revised` after `goal create` and before either
  rename is staged.

In both cases `goal diff --via echo` reports `postcondition failed` and
`goal commit` requires a passing review. Use `ls /work` and `cat` on the two
draft paths to verify their names and contents at review time.

For a conflict, start on a fresh boot and run `write /work/draft-b.txt revised`
just before `goal commit`. The commit reports `commit conflict` and both
audit rows report `outcome=conflict`. Before closing the goal, read the original
paths. `draft-a.txt` contains `alpha` and `draft-b.txt` contains `revised`.
Run `ls /work` to confirm the directory still lists the two draft names.

To revoke both grants, run `goal revoke-file` after the supervisor review
and before `goal commit`. The diff becomes empty, both draft names remain
visible, and the publication audit shows two `discarded-by-revoke` rows.

Both sources must be distinct. Each destination must be free in its parent
directory and distinct from any other staged destination there. Discard,
cancellation and goal expiry remove the entire pending batch. Revoking a
file grant also removes the batch if it contains a rename staged under
that grant.

#### Require text in every staged rename source

Add `--require-text "approved change"` to `goal create` to require those
exact bytes in every staged source at review and commit. For the two-file
example, write `first approved change` and `second approved change` into
the two drafts before creating the goal. Both renames can then publish.
Repeat on a fresh boot with `ordinary note` in the second draft. The agent
can stage both names, and the supervisor's review reports
`postcondition failed`. The two original files stay visible until the owner
discards the proposal or closes the goal.

### Stage a reviewed file replacement

Stage the exact replacement bytes for an existing file in a volatile goal.
The publication directory and mandatory text apply at review and commit.

```text
mkdir /work
write /work/source.txt original
goal create --publish-under /work --require-text approved --require-rename-review echo
goal stage-write /work/source.txt "approved replacement"
cat /work/source.txt
goal run echo
wait echo
goal diff --via echo
goal commit
cat /work/source.txt
goal audit --publication
goal close
```

`cat` reads `original` before commit and `approved replacement` after
commit. The diff shows the exact proposed bytes and the audit records the
replacement length and reviewer. Repeat with `goal discard` in place of
`goal commit` to keep the original file. A replacement that omits `approved`
fails review. An intervening write after review makes the commit conflict.

#### Grant an agent an exact replacement

The goal owner can give the agent staging authority for one file and one
exact sequence of replacement bytes. Run this sequence in a fresh guest.

```text
mkdir /work
write /work/source.txt original
goal create --publish-under /work --require-rename-review echo
goal grant-file --stage-write "approved replacement" /work/source.txt
agent run hello --stage-write
wait hello
cat /work/source.txt
goal diff --via echo
goal commit
cat /work/source.txt
goal close
```

The agent exits 0 after staging. The owner sees the original contents
until a reviewed commit. In a fresh run, `goal revoke-file` after the review
discards the proposal and invalidates the review token. Read-only and
rename grants cannot stage a replacement. The independent `stage_rename`
example also handles `agent run external --stage-write`. It reads its
staged replacement through the same grant and returns a typed reply when
the proposed bytes fit in one message. Use `recv external` after waiting
to collect the reply.

#### Let an agent propose a bounded replacement

Run this in a fresh guest. The owner chooses the file and byte limit.
The agent supplies the proposal to stage, and the supervisor reviews it
before the owner can publish it.

```text
mkdir /work
write /work/source.txt original
goal create --publish-under /work --require-rename-review echo
goal grant-file --stage-write-limit 16 /work/source.txt
agent run hello --stage-write "proposed text"
wait hello
goal audit --replacements
cat /work/source.txt
goal diff --via echo
goal commit
cat /work/source.txt
goal close
```

The agent exits 0 and the two reads return `original` and `proposed text`.
The audit shows `replacement_bytes=13 staged` with the agent's child handle.
The agent exits 1 if it exceeds the grant or the public RamFS revision
changes after the grant. `--stage-write ""` proposes an empty file under
a size-limited grant. The shell's typed request carries up to 64 bytes.
A program using `clv::agent::stage_proposed_replacement` can submit up to
256 bytes when its grant allows that many.

### Publish a mixed file batch

Stage a replacement and a rename on two files in a single volatile goal.
The supervisor reviews both against the same base revision.

```text
mkdir /work
write /work/edit.txt original
write /work/source.txt approved source
goal create --publish-under /work --publish-limit 2 --require-text approved --preserve-file /work/source.txt --require-rename-review echo
goal stage-write /work/edit.txt "approved edit"
goal grant-file --stage-rename --destination final.txt /work/source.txt
goal observe --on-publication echo
agent run hello --stage-rename
wait hello
goal diff --digest
goal diff --via echo
cat /work/edit.txt
ls /work
goal commit
goal observe --collect
cat /work/edit.txt
cat /work/final.txt
goal audit --publication
goal close
```

The replacement and the final filename become visible together. The
monitor reports `renames=1 replacements=1`, and both audit rows record the
same new revision. Repeat with `goal discard` to preserve both files. A
write to either source after review makes the whole commit conflict.

`goal diff --digest` reports the captured base revision, two entries and
the SHA-256 digest of the ordered paths and payloads. The same batch reports
the same digest before and after the supervisor review. After a commit or
discard, `goal audit --publication-digest` shows it on each decision row.
Use `goal audit --last-closed --publication-digest` after closing the goal.
To require that exact batch at commit, run `goal commit --digest <hex>`
with the 64 hexadecimal digits printed by `goal diff --digest`. If the
digest differs, the shell reports `batch digest mismatch` and the owner
can retry with the same live review.

Add `--replacement-bytes 13` to the goal creation command to cap the total
replacement data at 13 bytes. `approved edit` uses that allowance, and the
rename contributes zero bytes. Before publication, `goal budget` reports
`replacement_staged_bytes=13 replacement_limit_bytes=13 replacement_remaining_bytes=0`.
A replacement that would exceed the limit is rejected at staging.
`goal audit --replacements` reports `replacement-budget-exceeded` for that
attempt. Committing or discarding the batch restores the allowance.
`goal budget --last-closed` shows the saved limit and zero staged bytes.

For durable publication, attach a [tree journal](#persist-a-reviewed-workspace-rename)
and add `--durable` to the mixed goal. The successful commit reports a
generation and checksum. Reboot with the same disk and check both the
replacement contents and the renamed file. The automated test injects a
failure on the final sector of a mixed write. Both original files stay
visible, and reboot recovers the prior generation. Retrying the same
proposal confirms the generation and checksum reported by the failed
attempt.

#### Stage a new file for review

The goal owner can stage a new file directly in the directory named by
`--publish-under`. Give the command a basename and up to 256 content bytes.
An empty quoted literal stages an empty file. Existing names and names
containing a slash are rejected.

```text
mkdir /work
goal create --publish-under /work --require-text approved --require-rename-review echo
goal stage-create report.txt "approved result"
cat /work/report.txt
goal run echo
wait echo
goal diff --via echo
goal commit
cat /work/report.txt
goal audit --publication-digest
goal close
```

The first `cat` reports `cannot open path`. The diff shows
`create /work/report.txt with "approved result"`. After commit, the second
`cat` prints `approved result` and the audit identifies the target, byte
count and reviewer.

Use `goal discard` in place of `goal commit` to release the pending file
slot. For reboot recovery, attach a
[tree journal](#persist-a-reviewed-workspace-rename) and add `--durable`
to the goal creation command.

#### Grant an agent one new file

The owner supplies the exact name and contents while the goal is ready.
The grant applies to the direct agent at the current RamFS revision.

```text
mkdir /work
goal create --publish-under /work --require-rename-review echo
goal grant-create report.txt "approved result"
agent run hello --stage-create
wait hello
goal diff --via echo
goal commit
goal audit --publication
cat /work/report.txt
goal close
```

The publication audit attributes the creation to the agent's launch.
Use `goal revoke-file` to revoke the grant or discard the batch it staged.
A RamFS change between grant and staging causes a `base-changed` denial.
Inspect the reason with `goal observe --replay-file-stage`.

#### Require an independent reviewer

Build the [review_publication example](../userspace/libclv/examples/review_publication.rs)
with the [libclv build command](#build-a-rust-program-with-libclv), selecting
`--example review_publication`. Pass
`target/riscv64gc-unknown-none-elf/release/examples/review_publication`
to QEMU with `-initrd`.

```text
mkdir /work
goal create --publish-under /work --require-rename-review external
goal grant-create report.txt "approved result"
agent run hello --stage-create
wait hello
goal diff --via external
goal commit
cat /work/report.txt
goal audit --publication
goal close
```

The example approves new `.txt` files under `/work` whose contents start
with `approved `. Try `"draft result"` with an unused basename in a fresh
goal. The shell reports `review rejected by supervisor`, and
`goal audit --publication-digest` records the rejection against the
stager, reviewer and batch digest. Use `goal discard` to remove that
pending file.
The kernel requires a passing decision from that external launch before
commit. The audit identifies the reviewer and the distinct agent launch
that staged the file.

For replacements, the sample reviewer requires the original file to start
with `draft ` and the replacement to start with `approved `. For a rename,
it requires the original to start with `approved ` and both names to end
with `.txt`. The reviewer reads each original by its position in the
previewed batch. A RamFS change after staging makes the original unavailable.

To require the exact reviewer image, add `--reviewer-sha256 SHA256` to
the goal creation command and replace `SHA256` with the 64 hexadecimal
digits from `sha256sum` on the reviewer ELF. Goal creation succeeds only
when the kernel's measurement for `external` matches that digest.

The external reviewer has two seconds to exit, bounded by any earlier goal
deadline. A stalled launch reports `external review timed out` and returns
to the shell. If the goal is still live, the owner can review the pending
batch again or discard it.

To run an independent stager in the same guest, build the
`stage_rename` example too. Name the reviewer ELF `external.elf` and the
stager ELF `external2.elf`, then package both with the
[CPIO command](#launch-an-independently-compiled-elf). Use
`agent run external2 --stage-create` and `wait external2`. The two
boot-loaded programs run in distinct Sv39 tasks.
Add `--agent-sha256 SHA256` to the creation command to require the exact
stager ELF. Substitute the corresponding digest from `sha256sum external2.elf`.
A different program's agent launch reports `agent program digest mismatch`.
The original grant stays available for the matching agent.

#### Stage a reviewed file deletion

At a fresh `clsh>` prompt, stage a deletion in the goal's private batch.
The source is readable until the owner commits the supervisor's approval.

```text
mkdir /work
write /work/obsolete.txt obsolete draft
goal create --publish-under /work --require-rename-review echo
goal stage-delete /work/obsolete.txt
goal run hello
wait hello
cat /work/obsolete.txt
goal audit --deletions
goal diff --via echo
goal commit
cat /work/obsolete.txt
goal audit --publication-digest
goal close
```

Commit reports `deletion committed`, and the second read reports
`cannot open path`. Use `goal discard` in place of commit to keep the file.
The staging audit includes the captured base and caller. Use
`goal audit --last-closed --deletions` after closing the goal.
If you select the independent sample with `--require-rename-review external`,
it reads the original and accepts deletion of a `.txt` file
under `/work` whose contents start with `obsolete `. Use
`goal diff --via external` with that reviewer.

To let the agent stage the deletion, replace `goal stage-delete` and
`goal run hello` with these commands. The grant covers the exact file
at its current revision. The publication audit identifies the agent as stager.

```text
goal grant-file --stage-delete /work/obsolete.txt
agent run hello --stage-delete
```

The independently compiled `stage_rename` example also accepts this
request. Use `goal revoke-file` to revoke the grant and discard its batch.

#### Give one agent both file grants

Run this in a fresh guest. Grant the edits in the order the agent should
stage them. Each grant specifies the exact effect for its file.

```text
mkdir /work
write /work/edit.txt original
write /work/source.txt keep
goal create --publish-under /work --publish-limit 2 --require-rename-review echo
goal grant-file --stage-write "approved edit" /work/edit.txt
goal grant-file --stage-rename --destination final.txt /work/source.txt
agent run hello --stage-file-pair write rename
wait hello
goal diff --via echo
goal commit
goal audit --publication
cat /work/edit.txt
cat /work/final.txt
goal close
```

The agent exits 0 after staging both effects. The audit identifies the same
agent as the stager of each change. The two reads return `approved edit`
and `keep`. Use `write write` for two exact replacements. A launch that
names the operations in the wrong order leaves the goal ready. Revoking the
grants before commit discards both staged effects. The independently built
`stage_rename` example also accepts `agent run external --stage-file-pair`.
If the second file falls outside the publication directory, the agent
exits 1 and `goal diff` shows no staged changes. The first file's staging
audit reports `batch-aborted` for a rename or replacement. The file
staging denial history reports the failed scope check.

To delete the source and still replace the contents of `edit.txt` in one
batch, use `goal grant-file --stage-delete /work/source.txt` for the
second grant and `agent run hello --stage-file-pair write delete`.
The source remains visible until commit. A revision change after the
deletion grant causes the entire staging request to fail.

### Observe a reviewed publication

At a fresh `clsh>` prompt, give `hello` a two-file rename goal confined to
`/home/work`. Arm a read-only `echo` monitor while the worker is suspended.
The shell delegates the resume and the review to separate launches in the
supervisor slot. The monitor has its own launch and address space.

```text
mkdir /home
mkdir /home/work
mkdir /private
write /home/work/draft-a.txt alpha
write /home/work/draft-b.txt beta
write /private/untouched.txt private
goal create --rename-limit 2 --rename-under /home/work --require-rename-review echo --reply-bytes 0 --preserve-file /home/work/draft-a.txt --preserve-file /home/work/draft-b.txt
goal grant-file --stage-rename /home/work/draft-a.txt
goal grant-file --stage-rename /home/work/draft-b.txt
agent run --suspended hello --stage-rename final-a.txt --stage-rename final-b.txt
goal observe --on-publication echo
goal observe --collect
agent resume --via echo
wait hello
goal observe --collect
goal commit
goal diff --via echo
goal observe --collect
ls /home/work
```

All three collections print `pending`. The early commit requires a passing
supervisor review. The review prints its own handle and `ready to commit`,
and the directory still lists both draft names.

Publish the reviewed batch as the shell owner.

```text
goal commit
goal observe --collect
ls /home/work
cat /home/work/final-a.txt
cat /home/work/final-b.txt
cat /private/untouched.txt
goal audit --publication
goal close
```

The monitor reports the goal handle, `outcome=published`, `renames=2` and
the reviewer handle from the passing review. Its reply budget sample shows
`available=0 reserved=0 spent=0`. Both final names appear together, with
`alpha` and `beta` in their original files. The audit attributes both
renames to the same publication and reviewer. The file under `/private`
still contains `private`.

For cancellation, repeat the first block from a fresh boot, then cancel
the reviewed transaction.

```text
goal cancel
goal observe --collect
ls /home/work
cat /home/work/draft-a.txt
cat /home/work/draft-b.txt
cat /private/untouched.txt
goal audit --publication
goal close
```

The worker has already finished, so `goal cancel` reports
`goal already finished` and `staged rename discarded`. The monitor reports
`outcome=discarded-by-cancel` for both renames and identifies the reviewer
whose approval was attached to the batch. The original names and contents
remain visible, and the audit records two discarded renames.

## Helper accounting and revocation

### Share a read allowance across two helper launches

Two different helper programs can run at the same time. Each has one slot
for helper launches, so two launches of `grep` run in sequence.
At a fresh `clsh>` prompt, let the shell launch the first `grep` while
`hello` is suspended. Collect its wait result, reply and completion event
so the running agent can reuse the `grep` program slot for the second search.

```text
goal create --children 3 --allow-helper grep --read-bytes 36 --helper-read-bytes 18 --reply-bytes 54
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello --delegate --with-file --reply-bytes 18 grep -F RamFS
agent delegate --with-file --reply-bytes 18 grep -F RamFS
wait grep
recv grep
event
agent resume
wait hello
recv hello
goal audit
goal audit --reads
goal budget
goal close
```

Both launches are accepted. `goal audit` shows distinct child handles,
first with `caller=shell`, then with `caller=agent`. Each helper receives a
read-only file handle at offset zero. The first returns `Hello from RamFS`
and spends all 18 helper bytes. The second gets `limit=helper` in the read
audit. The agent forwards the failure, so `recv hello` prints
`cannot read requested file`. The read total is
`read_bytes=18` and the reply budget is `available=36 reserved=0 spent=18`.

Repeat with `--helper-read-bytes 36`. Both searches return `Hello from RamFS`
and the read total is `read_bytes=36`. The two helpers each send 18 bytes
and the agent forwards the second result, bringing reply spending to 54 bytes.

### Identify who requested a delegation

At the QEMU prompt, start `hello` suspended in a goal that permits only
`echo` as a helper. Ask for the same `grep` delegation twice, first from the
shell and then by resuming `hello`.

```text
goal create --children 2 --allow-helper echo --read-bytes 18 --reply-bytes 36
goal grant-file --delegate-to grep /hello.txt
agent run --suspended hello --delegate --with-file --reply-bytes 18 grep -F RamFS
agent delegate --with-file --reply-bytes 18 grep -F RamFS
agent resume
wait hello
goal audit
goal close
goal audit --last-closed
```

Both audit queries show two entries with the same `agent` handle,
`program=grep` and `denied=helper-not-allowed`. The first shows
`caller=shell`. The second shows `caller=agent caller_child=<handle>`,
where the handle identifies the original `hello` launch even after its
program slot is reused.

### Revoke a goal's file grant

At the `clsh>` prompt, give `hello` a file, then revoke it while `hello` is
suspended with the descriptor already in its handle table.

```text
goal create --read-bytes 18
goal grant-file /hello.txt
agent run --suspended hello
goal revoke-file
agent resume
wait hello
recv hello
goal audit --reads
cat /hello.txt
goal close
```

`wait hello` reports exit 1 and `recv hello` prints `cannot read requested file`.
The read audit shows `entries=0` and `read_bytes=0`. The shell's `cat`
still prints `Hello from RamFS`.

The QEMU regression repeats this with a guest-only goal and
`/guest-only.txt`. Plain `recv hello` reports a protected reply.
`recv --show-protected hello` reports the read failure, and the read
audit shows zero entries and zero bytes. A fresh grant returns the
protected file and charges 29 read bytes.
[Run the grant revocation test](../README.md#test-the-guest-only-shell-in-qemu)

To check delegation, repeat the two-caller example above with
`--allow-helper grep`. Replace the shell's `agent delegate` command with
`goal revoke-file`, then run `agent resume`, `wait hello` and `goal audit`.
The audit shows `denied=no-delegable-file caller=agent`. If `grep` already
holds a handle when the shell revokes the grant, its next read fails as well.

## Verify native network fixture receipts

Run the private QEMU link fixtures from a clean checkout. Each receipt records
the Core revision, shared ABI, case roster digest, architecture, accelerator
and SHA-256 of every kernel the fixture booted. The host records cases after
its assertions finish. A fixture may build instrumented kernels and use
temporary certificates.

Set `CLV_NETWORK_JOURNAL_DIR` to choose where the TLS fixtures create
their disposable journal images. CI uses tmpfs for these images and
measures deployment journal operations separately on the qualification
host's storage.

The following example collects the TLS smoke receipts on both TCG targets.

```sh
CLV_TEST_ARCH=rv64 python3 -B tests/verify_native_network.py tls-smoke \
  --receipt target/network/tls-smoke-rv64-tcg.json
CLV_TEST_ARCH=amd64 CLV_AMD64_ACCEL=tcg python3 -B tests/verify_native_network.py tls-smoke \
  --receipt target/network/tls-smoke-amd64-tcg.json
sha256sum target/network/tls-smoke-*.json
```

Pass each approved receipt and its digest to
`tests/verify_deployment_release.py --native-network-receipt FILE SHA256`.
Use the modes listed in [the network roster](../tests/native_network_cases.txt)
on both TCG targets for full network qualification. Start the loopback MCP
fixture before collecting the MCP modes. Add an AMD64 KVM receipt for each
mode and `--require-network-kvm` to check all three profiles. The deployment
verifier checks the receipt pins, case coverage and shared release identity.
New qualifications use the current roster. Offline verification of a
signed release uses the current or archived roster matching the digest
in its measured packages.
[Start the loopback MCP fixture](#search-a-host-mcp-fixture)

## Measure native journal device work

Run the device check against a pinned boot bundle.

```sh
python3 -B tests/verify_native_device_io.py "$rv_bundle" --manifest-sha256 "$rv_pin"
python3 -B tests/verify_native_device_io.py "$pc_bundle" --manifest-sha256 "$pc_pin" --accelerator kvm
```

The check uses disposable copies of the compact publication, extended
publication and protected checkpoint journals. It samples QEMU block
statistics around each operation and checks the resulting guest receipt.
The report includes host elapsed time, logical read and write counts,
bytes, flushes and QEMU's accumulated block service times. The numbers
describe the selected QEMU environment with a writeback cache.
On Linux, `storage_filesystem` identifies the filesystem used for the
temporary journal images. If an operation fails, the verifier reports its
phase and the available device counters alongside the guest diagnostic.
Each sample records the digest of the private QEMU executable it runs.
Pass `--qemu-sha256` to the device check to require an approved executable.
Paired qualification uses the same QEMU pins as its firmware and snapshot
checks when supplied.

Add `--require-native-publication-retirement` to the standalone device check
to hold a reviewed publication's flush past the guest deadline. The live
guest keeps the last confirmed tree and reports the attempted receipt. QEMU
then completes the held flush. A read-only reboot verifies the attempted
generation and the reviewed batch digest and confirms both published files.

Use `--measure-native-devices` in the deployment verifier to include RV64
and AMD64 TCG samples in one release report. With `--kvm`, it also includes
the AMD64 KVM sample. Offline review of a signed qualification checks all
three samples against the approved release and recomputes the shared write
and flush counts. It also checks that read-only recovery recorded zero
journal writes and flushes. Native boot, Virtual restore and Hosted release
operations apply the same checks when they use a signed qualification.
