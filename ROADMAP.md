# Roadmap

Section 23 of the architecture document defines the cumulative release
gates. The checks below report the behavior exercised by the prototype.
Kernel package versions identify individual builds. [Development roadmap](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#23-development-roadmap)

## Native and Virtual

RV64 on single-hart QEMU `virt` is the reference platform. The AMD64 PC
boots under QEMU TCG and KVM with preemptible ring-three ELF tasks,
RamFS and the shared goal scheduler. VirtIO PCI supplies network,
entropy, console and block devices. A leased KVM guest can execute a
declared goal and stage a file for host review.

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

Managed AMD64 UEFI boots use pinned OVMF code, a private copy of the
initial variables and the measured release ISO. The same managed
classifier and read-only publication recovery pass under TCG and KVM.
The paired RV64 release opens the resulting approved journal.
[Managed firmware qualification](README.md#boot-the-amd64-uefi-image)

The Virtual V0.6 tree handoff retains a committed RamFS snapshot for
digest-bound owner review. RV64 and AMD64 can recover it read-only or
publish a reviewed successor while preserving the previous journal slot.
An offline backup binds the exact tree bytes and commit receipt. A restore
creates a fresh owner review. An owner can also select an earlier retained
generation from the backup and approve that copy as a recovery base.
[Back up and recover a tree](docs/qemu-walkthroughs.md#back-up-and-recover-an-approved-native-tree)

Native journal status reports the write condition and any unconfirmed
attempt alongside the last confirmed receipt. The paired release verifier
reconciles successful and expired checkpoint claims in both directions.
[Reconcile a checkpoint handoff](docs/qemu-walkthroughs.md#hand-a-paused-search-to-another-native-machine)

The opt-in extended journal supports eight reviewed files on both native
targets. Existing four-file snapshots can be upgraded with their history
intact and reapproved for recovery. [Extended native journal](docs/qemu-walkthroughs.md#use-the-eight-file-native-journal)

A managed successor can replace or remove one selected file under
independent guest review. The inventory includes both retained
generations. To transfer or back up only the newest generation, create
and approve a pruned copy. [Transfer a tree without its previous slot](docs/qemu-walkthroughs.md#transfer-only-the-latest-committed-tree)

The paired recovery check compares the deletion diff against a pinned
backup, restores the previous commit and requires a fresh approval.
It checks the recovered bytes and directory inventory on the other
Native architecture. [Recover an earlier committed tree](docs/qemu-walkthroughs.md#recover-an-earlier-committed-tree)

An approved tree can also supply one historical file to the existing
reviewed creation or replacement goal. Core 0.11.206 grants the exact
retained contents up to 256 bytes. Core 0.11.207 can recreate a deleted
file under a directory retained in the current tree. The guest commits
a new generation against the current base. Paired recovery compares a
restored 256-byte nested file, its preceding generation and the exact
reviewed batch in both Native directions. [Restore one reviewed file](docs/qemu-walkthroughs.md#restore-one-file-as-a-reviewed-update)

Core 0.11.210 can also undo a file creation by verifying absence in the
earlier generation and committing an independently reviewed deletion.
[Undo a file creation](docs/qemu-walkthroughs.md#restore-one-file-as-a-reviewed-update)

Core 0.11.212 stages two exact replacements, deletions or renames through
one managed agent launch and one independently reviewed durable commit.
[Apply a reviewed pair](docs/qemu-walkthroughs.md#apply-a-reviewed-pair-to-an-approved-tree)

Core 0.11.213 can derive a pair of existing file changes from a retained
earlier generation and restore that tree's contents in one new commit.
[Roll back a reviewed pair](docs/qemu-walkthroughs.md#roll-back-a-reviewed-pair)

Core 0.11.214 and ABI 0.0.256 let a creation grant select a canonical
relative path inside the approved publication directory. The grant binds
the resolved parent, basename, bytes and current RamFS revision.
[Scoped creation calls](docs/native-syscall-abi.md#rename-review-and-publication)

Core 0.11.215 can recreate deleted files during a two-file rollback.
The guest shell stages the exact historical bytes within the approved
directory scope. A separate review covers the whole durable batch.
[Roll back a reviewed pair](docs/qemu-walkthroughs.md#roll-back-a-reviewed-pair)

Hosted packaging checks the same launcher limits as the daemon before
publishing an archive. The combined allowance is 1 MiB. Individual
modules retain their 128 KiB limit.

Core 0.11.216 qualifies a two-file rollback from a pinned
deletion backup. The signed report includes both journals so an offline
reviewer can check the original deletion, exact restored bytes, new
batch digest and cold recovery under the other architecture.

Core 0.11.217 also interrupts the rollback after QEMU fails its final
journal sector write. The next read-only boot on the other architecture
recovers the deletion generation with both files still absent. Offline
verification ties that observation to the exact interrupted bytes and
the successful reviewed batch. [Paired Native verifier](tests/verify_native_pair.py)

Core 0.11.218 records the verified journal generation after a managed
commit reports an uncertain result. Core 0.11.219 can retain a complete
successor whose bytes match the reviewed pair. The owner pins the
recovery archive and restores it into a fresh tree review.
[Managed publication recovery](docs/qemu-walkthroughs.md#run-a-disposable-goal-from-a-release)

Core 0.11.220 adds the unconfirmed flush case to paired qualification.
The report binds the continued failure status, exact recovered archive,
fresh owner approval and cold recovery under the other architecture.

Hosted ledger schema 22 accepts the approved Native file receipt for a
retained subdirectory of `/work`. The Hosted grant records the file,
journal and backup digests with the selected path and approving machine.
[Use the approved file in Hosted](docs/qemu-walkthroughs.md#run-the-organizer-with-native-mcp)

Core 0.11.211 measures the complete 256-byte Native file limit with the
same packaged Wasm byte counter in Native and Hosted. Native verification
can select the measured input from a retained directory under `/work`.
[Measure an approved Native file](docs/qemu-walkthroughs.md#run-the-organizer-with-native-mcp)

The standalone network launcher accepts a pinned TLS bundle and one
operator-configured TAP interface. A managed native MCP call records
its traffic and a durable result. Either architecture can inspect the
checkpoint offline with the same measured peer policy. [Native MCP with offline recovery](docs/qemu-walkthroughs.md#run-and-recover-a-managed-native-mcp-call)

A Native peer profile can approve a changing HTTPS GET reply as bounded
plain text. The guest uses the approved path and checks the media type
and byte limit before it returns the reply under the goal's allowance.
The QEMU peer check exercises both fixed-length and chunked responses in
one boot.
[Native network profiles](README.md#configure-a-native-network-profile)

A profile can also set a byte ceiling on the decoded MCP search reply.
The QEMU check exercises an exact-size UTF-8 reply and rejects a longer
result on both supported MCP revisions. Native profiles support up to
eight peers. The original four selectors remain stable. The QEMU check
calls all eight peers, verifies the eighth peer's DNS and CA pins, and
recovers its completed checkpoint with no network traffic.

Each peer can name one approved remote MCP tool and pin one or two
required arguments by name, type and value. Each argument can be a
string, integer or boolean. QEMU verifies the exact invocation on both
wire revisions and rejects missing, duplicate and mismatched descriptors
before a call.

A peer can also pin one MCP resource URI and grant a bounded text read to
a goal. QEMU checks both wire revisions, the exact reply fingerprint and
zero-frame denials. [Native MCP resources](docs/qemu-walkthroughs.md#read-an-approved-mcp-resource-over-native-https)

Paired deployment qualification requires peer, response-limit, resource
authorization and checkpoint checks on each Native profile. Offline
verification uses the roster measured by the signed release.

The checkpoint gate holds the initial journal flush past its deadline.
It verifies zero network dispatch and an unknown outcome after a cold
read-only boot observes the late pending record.

The paired TAP check reads the SDK fixture's approved resource on RV64
TCG, AMD64 TCG and AMD64 KVM. Its signed receipt binds the reply and
traffic to each release, and records missing-grant and offline denials.
The deployment workflow also backs up the completed reads and recovers
them read-only across RV64 and AMD64. The signed report verifies the
resource journal, backup digest, exact reply and peer policy.
[Live resource qualification](docs/qemu-walkthroughs.md#read-an-approved-mcp-resource-over-native-https)
[Native network fixture receipts](docs/qemu-walkthroughs.md#verify-native-network-fixture-receipts)

A settled native MCP result can be backed up, restored, and inspected
after revoking its producer. RV64 and AMD64 verify successful replies
and typed tool, reply-limit and RPC failures. Inspection attaches a
read-only journal to an offline guest and confirms the same peer policy
and traffic totals.
[Archive and inspect a native result](docs/qemu-walkthroughs.md#run-and-recover-a-managed-native-mcp-call)

Paired deployment can verify that path for one explicitly approved peer
and reply. The official TAP fixture uses the secondary profile's named
tool with an approved string query and a boolean that disables history.
The signed report includes both journals and checks
their backup digests, cold offline recovery and transmit refusals.
[Paired native checkpoints](docs/qemu-walkthroughs.md#run-and-recover-a-managed-native-mcp-call)

The pinned Native greeting plan accepts a verified search or skip decision
from an approved local-only model. Its managed goal checks the settled
token budget and the scoped local tool invocation. A skip goal uses no
file grant. [Native model-guided search](docs/qemu-walkthroughs.md#search-a-granted-file-with-a-native-model-decision)

An owner can use a recovered model search decision to run the existing
local search in a fresh offline goal. The guest verifies the decision
against the approved retained journal before granting that search access.
It can also search the selected file from an approved snapshot and stage
a match for the existing independent rename review and durable commit.
The approved publication backup preserves the decision and review record.
An operator can replay the saved search against the renamed file from
that backup. The recorded decision and tree are inspected read-only.
Hosted can seal the exact exported file as input and retain its backup
and approval provenance across restart.
The recorded search can also require a match before opening a separate
reviewed replacement or deletion goal. The owner specifies the exact new
bytes for a replacement. Backups preserve the search result and reviewed
batch for either update.
[Managed model recovery](docs/qemu-walkthroughs.md#run-and-recover-a-managed-native-mcp-call)

The managed standalone organizer uses a scoped local search and a native
MCP call on Linux TAP. An independent reviewer and monitor verify the
committed rename. Both architectures recover each other's approved tree
backups without a NIC. [Native organizer acceptance](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

## Hosted

- An approved static AMD64 worker runs in Bubblewrap with syscall filtering. A delegated profile gives each active goal its own CPU, memory and task limits. The daemon supports up to four configured worker slots and can recover interrupted usage when the original cgroup is available. [Supervised Hosted goal](README.md#run-a-supervised-hosted-goal)
- The organizer uses a real loopback Ollama decision and a pinned MCP search. It resumes a checkpoint after daemon restart, reissues the sealed input from the settled receipt, and verifies the reviewed file and offline audit. Interrupted provider calls retain their reservations. [Hosted organizer](README.md#verify-the-hosted-organizer)
- The denial watch binds revocation to the armed grant. Preview and apply record one snapshot for a 32-denial burst. Apply drains the worker holding the grant. [Hosted reflex](README.md#verify-a-hosted-denial-reflex)
- Core 0.11.257 adds boot-relative expiry to Hosted denial watches. Ledger schema 29 persists the deadline alongside the watch and freezes counters when it expires. A pending action checks the deadline before revoking its exact grant. [Timed Hosted reflex](README.md#verify-a-hosted-denial-reflex)
- Core 0.11.258 qualifies an active revocation and an expired watch during the installed-service upgrade. The signed report checks watch recovery when the upgraded service restarts and verifies the original watch after rollback to its earlier schema. [Paired deployment acceptance](tests/verify_deployment_release.py)
- Core 0.11.263 records worker deadline, CPU, memory and output limit events with the settled outcome in schema 30. A Hosted reflex watch can notify the owner when the matching limit stops work. [Hosted reflex](README.md#verify-a-hosted-denial-reflex)
- Core 0.11.264 adds the worker deadline to paired recovery qualification. The check restores a backup with a pending outcome, observes the running goal and armed watch before the write, and checks that one limit event and its alert survive a second restart. [Hosted outcome qualification](tests/verify_hosted_service.py)
- Core 0.11.265 reserves CPU atomically for offline child goals under a Hosted supervisor. Children inherit its pinned Linux sandbox. Schema 31 preserves the lineage and reserved allowance through backup and restart. Supervisor cancellation drains active children and recovers a pending child cancellation. [Hosted child goals](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.266 settles a child's cgroup CPU charge and returns unused allowance in the outcome transaction. Schema 32 preserves the charge through restart and repeats the same settlement after a held write. [Hosted child CPU settlement](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.267 lets an offline child select one sealed input grant from its supervisor. Schema 33 preserves its source identity alongside lineage and CPU usage. Revoking that grant drains matching children and preserves independent siblings. [Hosted child input](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.268 reissues an exact supervisor input after backup restore. The source and its queued child grants become ready in one transaction with their original IDs. [Hosted child input recovery](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.269 delegates validated `newc` input to children under an approved Linux archive profile. Admission requires the source grant before reserving CPU. Recovery remounts the same archive read-only. [Hosted child workspaces](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.270 adds supervised archive recovery to paired qualification. The signed proof binds the release to the archive and result digests, recorded CPU charge, rejection of an overcommit and restoration of the original grants. [Hosted paired recovery](tests/verify_hosted_service.py)
- Core 0.11.281 can cap the combined memory reserved by Hosted children. Each child reserves its pinned Linux cgroup limit at admission. Schema 34 preserves queued and running reservations through recovery and returns them when the child outcome commits. [Hosted child budgets](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.282 requires proof of the supervisor memory reservation in signed Hosted recovery qualification. The archive worker retains its reservation across backup and input reissue. The check refuses an excess child and confirms that the spent CPU and released memory survive a second restart. [Hosted recovery proof](tests/verify_hosted_service.py)
- Core 0.11.283 can set a shared boot-relative deadline for a Hosted supervisor. Expiry drains running children and settles queued work. Schema 35 retains the deadline across restart and prevents admission while a timed-out outcome is awaiting storage. [Hosted supervisor deadline](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.284 adds the supervisor deadline to signed Hosted recovery qualification. The same pinned archive backup can finish before expiry. An expired restore returns the queued child's memory and CPU allowances and blocks input reissue and execution. [Hosted deadline recovery proof](tests/verify_hosted_service.py)
- Core 0.11.285 bounds the number of queued and running Hosted children per supervisor. A durable terminal outcome returns the slot independently of the spent CPU. Schema 36 verifies the ceiling against the restored child records. [Hosted child count](README.md#reserve-cpu-for-hosted-child-goals)
- Core 0.11.286 implements a fixed mock inference charge under the resource accounting roadmap. A Hosted owner can set a cost ceiling in millionths of a US dollar. Schema 37 retains the ceiling and the approved price. The model ledger holds the charge before dispatch, settles it once and keeps the reservation while the outcome is unknown. [Hosted provider budgets](README.md#set-hosted-provider-budgets)
- Core 0.11.287 lets an owner narrow the private `/work` quota for a Hosted Linux goal. Schema 38 stores the quota and the sandbox pin in the goal record. The recovery test checks actual writes at one-page and two-page quotas. [Hosted filesystem quota](README.md#limit-the-hosted-workspace)
- The same classifier runs as a Hosted Wasm worker or inside an offline AMD64 KVM Goal Machine. The Wasm approval binds the module and output. The audit records KVM guest CPU time separately from host cgroup usage. [Hosted Wasm](README.md#verify-the-hosted-wasm-worker) · [Hosted Goal Machine](README.md#verify-the-hosted-kvm-goal-machine)
- The AMD64 Linux bundle supports a manifest-pinned install and systemd user service. Acceptance verifies readiness, restart, backup and restore, and a shared source revision and portable result across RV64, AMD64 and Hosted. [Hosted installation](README.md#install-the-hosted-linux-bundle) · [Deployment acceptance](README.md#verify-one-deployment-revision)

Hosted offline backups can include verified published files alongside
the ledger. The owner can recover a selected file by its archived review
digest into a fresh private destination. [Hosted state and publication recovery](README.md#back-up-hosted-state)

At kernel 0.6.98 the same published revision recovers a packaged
Hosted Wasm publication after the original file is removed. Its
recovered result digest matches the classifier output from RV64 TCG
and AMD64 KVM. The installed Hosted service and the live Ollama and
MCP organizer also pass restart, restored checkpoint and audit
checks. [Paired deployment acceptance](tests/verify_deployment_release.py)

Paired qualification runs the packaged Wasm worker and model broker
through a temporary ledger write failure. It checks that the worker's
result becomes visible after the write succeeds and that the recorded
model charge survives restart after one HTTP call. The signed proof binds
the observations to the daemon, Wasm worker and release manifest.

Hosted ledger schema 17 stores a measured model or MCP result privately
before its final accounting update. If that update is blocked when the
daemon stops, the next service instance can record the same result and
charge without calling the provider again. Results remain unavailable
until the receipt commits. A dispatch without a durable result retains
its reservation as an unknown outcome.

Current paired releases check model and MCP settlement after stopping
the daemon while those writes are held. The verifier checks the result
and charge for each call and binds the evidence to the packaged broker.

Hosted ledger schema 18 also saves a finished worker's captured result,
execution receipt and measured usage before publishing its terminal
state. The daemon can commit that outcome after restart using the saved
bytes. A worker interrupted before that save retains the interrupted
outcome. The ledger removes the saved result in the terminal transaction.

Paired qualification now backs up the ledger while a finished worker's
terminal write is held. It restores the approved backup, verifies that
the result stays private until the write succeeds, and checks the exact
Wasm reply. The signed proof carries the backup digest and ledger schema.

The Hosted MCP server uses the official Rust SDK for one owner-approved
audit summary over stdio. It rechecks the goal and its audit digest
through the local control socket on each read. [MCP audit resource](README.md#read-an-approved-hosted-audit-through-mcp)

The AMD64 Hosted sandbox can run a glibc-linked ELF with a pinned loader
and named shared libraries. The daemon mounts its verified copies
read-only and includes their measurements in the sandbox policy digest.
The worker receives the same isolated workspace and scoped input grant.
[Run a glibc-linked Hosted worker](README.md#run-a-glibc-linked-hosted-worker)

A Linux worker can receive a bounded immutable input snapshot. The
daemon validates the approved archive before issuing the grant, mounts
its files under `/input` and records the archive digest in the goal audit.
[Hosted input archives](README.md#mount-a-sealed-input-archive-in-a-hosted-worker)

One Hosted daemon can offer several operator-approved Linux execution
profiles for the tool runner. A goal can select a profile by policy
digest. It retains that binding for input admission, resource limits,
execution and checkpoint recovery even if the default changes.
[Hosted profile selection](README.md#select-an-approved-hosted-sandbox-profile)

A Hosted publication review can compare a worker's staged `newc` archive
with the exact sealed input. The reviewer sees the created, replaced and
deleted files before approving publication of the captured archive.
[Hosted archive review](README.md#review-the-changes-in-a-hosted-file-archive)

Paired deployment qualification restores the installed service's staged
archive review after restart, commits the approved output, and grants
it to a goal running under a second approved profile. Offline review
checks the diff, the two policy digests, the source review on the input
grant, and the consumer's reply against the signed package evidence.

Hosted can grant published bytes as sealed input to another goal. A
checkpoint preserves the source approval, and reissuing the grant can
use a pinned archive after the original file is removed. A second backup
can carry the original archive alongside the updated ledger. Two closed
goal audits and the measured backup verify the transferred bytes.
[Hosted publication handoff](README.md#feed-a-reviewed-publication-to-another-hosted-goal)

The Hosted installer can stage and activate a pinned release, inspect
the current and previous selections, and roll back using both manifest
digests. The optional state check holds the offline ledger lock during
the change. The service verifier checks the actual running executable
and the same retained audit through upgrade and rollback.
[Hosted release selection](README.md#switch-or-roll-back-an-installed-hosted-release)

## Persistence release qualification

Core 0.6.199 uses the following acceptance checks for the native and
Hosted persistence paths. The deployment report compares exact release
manifests, the source revision, the shared ABI and the portable result.
The paired release job passed at this revision. The published RV64
workflow recorded failures in the unoptimized boot and both native MCP
fixture jobs. [Published RV64 workflow](https://github.com/clavenar/core/actions/runs/46908107276)

| Deployment | Qualification |
| --- | --- |
| RV64 and AMD64 native | Boot the packaged ELF and independent programs. Exchange approved file trees and protected checkpoints in both directions. Recover, cancel and reconcile claims without replaying an external operation. |
| Native MCP on Linux TAP | Record an authenticated result or typed failure. Back up the journal, revoke the producer and inspect the restore read-only on the other architecture. Observe one tool call per producing VM. |
| AMD64 UEFI | Measure the kernel, initrd and EFI loaders inside independently built media. Boot optical and USB paths, run the classifier and recover the same read-only journal. |
| Hosted Linux and Wasm | Install and restart the service. Back up reviewed bytes, carry the original archive into a later ledger backup and resume using the same sealed input approval. Verify both goal audits against the pinned archive. |
| Hosted KVM | Run the measured offline launcher and worker, review the result and restore its audit without the machine working directory. Upgrade and roll back the Hosted service while preserving its ledger. |

[Paired native recovery](tests/verify_native_pair.py) · [Native TAP qualification](tests/verify_native_tap.py) · [Deployment verifier](tests/verify_deployment_release.py)

The emulated HiFive Unleashed supports reviewed publications on a writable
SD tree journal. Local QEMU checks recovered the last confirmed generation
after a failed sector write. The owner can approve a retained tree, use it
to seed another managed SD publication, inspect it read-only on SD, or
recover it through VirtIO on AMD64 KVM. The verifier checks the private SD
image against the signed media and the approved tree. Physical board
validation remains open. [Writable SD journal](README.md#assemble-a-hifive-unleashed-sd-image)

Paired deployment runs with the Unleashed option publish an approved file
to the blank signed journal and restore it read-only in a fresh SD boot.
The signed report contains the exported journal bytes and both machine
receipts for offline verification. [Paired verification](tests/verify_deployment_release.py)

The emulated board also runs native HTTPS and MCP goals over GEM. The
paired check boots the signed SD image with the measured TLS profile,
calls `text.search` on a private TAP, and records the result digest and
traffic counts. Offline verification binds that receipt to the emulator,
SD image and trust anchors. [HiFive networking](README.md#boot-the-emulated-sifive-hifive-unleashed)

## Standalone release qualification

The Phase 15 check covers RV64 TCG and AMD64 TCG and KVM on an
operator-configured Linux TAP. The reproducible 0.7.25 TLS bundles
contain a separate organizer ELF, the plan it runs and the measured
portable initrd. The managed verifier checks the guest measurement and
the suspended plan before resuming the organizer.

Native task diagnostics start on a fresh line after unterminated console
output. The organizer fixture checks the authenticated reply and TLS
close notification before accepting a reset during TCP cleanup. The
publication, refusal and frame-count checks apply to that exchange.

Each producer makes one approved native MCP call over guest DNS and
HTTPS, then commits the independently reviewed rename. The peer sees
two calls across the pair. The verifier also exercises a local miss
and a transmit allowance denial, owner-approved export, archival and
read-only recovery on the other architecture. [Native organizer qualification](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

The organizer's approved tree backup binds the file and batch to the
original guest, measured release, search helper, reviewer, monitor and
native MCP result fingerprint. The offline consumer retains that
provenance when it verifies the restored tree.

The paired deployment check measures approved organizer bytes with the
same Wasm module on RV64, AMD64 and Hosted. Hosted can preserve the
native journal, archive and approval identities in a sealed input
receipt. The same saved input can be reissued after an offline Hosted
ledger backup and restore, using a fresh approval of the pinned native
archive. [Transfer an approved organizer file](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

The approved file workflow can also run the same bounded word count
on both native targets and Hosted. The native guest-only variant
confirms the protected reply while leaving it queued in the guest.
Hosted binds its 40-byte limit to the measured execution profile and
the recovered checkpoint. [Portable measurement and approval](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication)

## Core 0.7.199 qualification

The standalone gate checks independently rebuilt RV64, AMD64 and
Hosted packages from one pinned Core revision. RV64 uses QEMU TCG.
AMD64 can use TCG or KVM. The gate runs the organizer in both
directions on Linux TAP, checks its local-miss and transmit allowance
refusals, and verifies read-only recovery, protected replies and the
same byte and word counts from the approved archive.

The paired report can include managed AMD64 optical and USB boot,
the firmware journal handoff to RV64 and Hosted, delegated native
file trials, and the Hosted KVM supervisor. Hosted's systemd upgrade
check retains the previous audit, restores its pinned pre-upgrade
ledger when schemas differ, and reopens the preserved upgraded
ledger. [Deployment verification](README.md#verify-one-deployment-revision) · [Native file trials](docs/qemu-walkthroughs.md#measure-an-approved-file-across-native-machines)

The reproducible RV64 TLS bundle passed local standalone qualification.
The published RV64 MCP job failed while linking the instrumented
`claim-timeout` restart fixture at the 2 MiB boot limit. The RV64 guest
suite and the paired native release check passed. [Published RV64 workflow](https://github.com/clavenar/core/actions/runs/46934970202)

## Core 0.8.199 qualification

The release check binds the reproducible RV64, AMD64 and Hosted
packages to one source revision, ABI source digest and shared policy
roster. It runs the standalone organizer over Linux TAP under both
AMD64 accelerators and confirms protected journal recovery. The same
pinned deployment checks the offline WASI stream and classifier,
managed AMD64 optical and USB UEFI boot, Hosted KVM, and the systemd
upgrade and rollback between ledger schemas 14 and 15.

Two independent shards measure the same restored firmware archive twice
per platform. The verifier checks the six result digests, the exact
machine receipts and the Linux cgroup accounting. This qualification
covers QEMU and Linux on one host. Physical boards, new accelerators
and multi-host operations require separate evidence.
[Deployment verifier](README.md#verify-one-deployment-revision) · [Measured file plans](docs/qemu-walkthroughs.md#measure-an-approved-file-across-native-machines)

## Core 0.9.399 qualification

The release builds the RV64, AMD64 and Hosted packages independently and
compares their Core revision, shared ABI and policy measurements. RV64 TCG,
AMD64 TCG and AMD64 KVM each passed 153 native policy cases and 222 network
cases. The native ABI check pins all 78 syscall numbers and exercises the
eleven released goal creation layouts.

The rollout verifier checks upgrades from paired archives in four
directions. It measures the original and updated compact journal,
the retained extended tree, offline checkpoint inspection and resumed or
cancelled checkpoints. It also checks the correct release selection
and retained input receipts through Hosted install, migration and rollback.
Archived releases cover both a schema migration and a same-schema switch.

QEMU samples compare the write and flush counts for reviewed publication
and checkpoint pause, resume and cancellation. The report also includes
read-only inspection and the host elapsed time for each operation. The
package gate covers the standalone organizer over Linux TAP, managed
AMD64 optical and USB UEFI boot, Hosted Wasm and Hosted KVM, and the
two-shard experiment using the approved firmware archive.
[Deployment qualification](README.md#verify-one-deployment-revision) ·
[QEMU journal measurements](docs/qemu-walkthroughs.md#measure-native-journal-device-work)

This checkpoint covers the supported QEMU and Linux profiles on one
host. Physical hardware qualification, accelerator and multi-host
deployment, and the production release review remain open.

## Core 0.10.117 qualification

The reproducibly built RV64, AMD64 and Hosted packages passed publisher
verification. RV64 TCG, AMD64 TCG and AMD64 KVM each passed all 153 native
policy cases and 222 network cases. The full suites passed 209 RV64, 34
AMD64 and 83 Hosted checks. The packaged SDK probe confirmed the ABI
version and the new query for Wasm module, input and fuel limits.
[Native ABI checks](docs/native-syscall-abi.md#native-policy-conformance) ·
[Network fixture receipts](docs/qemu-walkthroughs.md#verify-native-network-fixture-receipts)

The standalone TAP fixture passed with AMD64 TCG and KVM. In both
directions the native organizer made one approved call, published a
reviewed archive and rejected both the local-miss and transmit allowance
cases. RV64 and Hosted measured the same recovered files from the
managed AMD64 UEFI release. The firmware experiment ran two trials per
profile using three signed shards on one host. The separately collected
device report measured the same journal operations on all three profiles.
[Standalone organizer](docs/qemu-walkthroughs.md#run-and-recover-a-native-organizer-publication) ·
[Signed firmware trials](docs/qemu-walkthroughs.md#transfer-measured-shard-results)

Four native upgrade directions passed for both tested source releases.
Hosted switched and rolled back within schema 15 from Core 0.10.116.
The upgrade from Core 0.7.199 migrated schema 14 to 15 and rolled back
with the approved pre-upgrade backup. The combined gate is available
with `--qualify-paired`. [Verify one deployment revision](README.md#verify-one-deployment-revision)

## Core 0.10.128 paired qualification

The signed RV64, AMD64 and Hosted bundles from revision `967ffd37`
passed the combined QEMU and Linux gate. Each of RV64 TCG, AMD64 TCG
and AMD64 KVM passed 153 policy and 222 network cases. The native
organizer, managed UEFI, device I/O and Hosted KVM checks ran on one
Linux host. The released SDK reproduced the quantized model, which
returned 159 on the native and Hosted paths.

All four upgrades from Core 0.10.127 preserved reviewed files and
checkpoints. Each same-architecture upgrade ran the previous SDK's
measured file reader and recorded 18-byte read and reply charges.
Hosted switched and rolled back within ledger schema 15. Core 0.10.135
reran the gate for these same bundles and verified the signed report
against the approved bundle manifests. [Verify the paired qualification](README.md#verify-one-deployment-revision)

## Core 0.10.142 paired qualification

Revision `ba07d97a` passed the signed QEMU and Linux gate with a TLS
bundle on each native target. RV64 TCG, AMD64 TCG and AMD64 KVM each
passed 153 policy and 222 network cases. The gate exercised the measured
ABI and SDK file operations on all three profiles, the standalone
organizer on Linux TAP, both packaged portable models, managed AMD64
UEFI and the delegated Hosted KVM profile.

The four upgrades from Core 0.10.141 retained the reviewed files and
checkpoints. The two same-architecture upgrades also ran the previous
SDK reader, stager and reviewer. Hosted switched and rolled back within
schema 15. The saved signature and all six approved bundles were checked
offline. The execution evidence comes from one Linux host.
[Verify the paired qualification](README.md#verify-one-deployment-revision)

## Core 0.10.150 paired qualification

Revision `1fdf5810` passed the same three-profile matrix. Each profile
passed 153 native policy cases and 222 network cases. The signed report
also records the two shipped model scores from the stock archive on
RV64 direct and U-Boot, AMD64 direct, optical and USB UEFI, and both
Hosted modes. The firmware runs measure OpenSBI, U-Boot, OVMF code and
initial variables, and the EFI loader as applicable.

All four upgrades from 0.10.149 and the Hosted rollback passed on one
Linux host. Offline review checked both sets of bundles and compared
the signed firmware measurements with the approved digests.
[Verify the paired qualification](README.md#verify-one-deployment-revision)

## Core 0.10.161 paired qualification

Revision `0ad198b1` passed the QEMU and Linux release gate using signed
native and Hosted archives. RV64 TCG, AMD64 TCG and AMD64 KVM each passed
153 policy cases and 222 network cases. The AMD64 TCG MCP discovery and
AMD64 KVM entropy cases passed on isolated reruns after initial failures.

Both stock models produced the approved output under the pinned QEMU
executables on direct native boot, U-Boot, optical and USB UEFI, and
Hosted KVM. The Hosted Wasm worker produced the same scores. All four
native upgrades from 0.10.158 passed, including the retained SDK checks
on both same-architecture paths. Hosted switched and rolled back within
ledger schema 15. The combined signature, six archives and approved
firmware and WASI emulator digests passed offline verification.
[Verify the paired qualification](README.md#verify-one-deployment-revision)

The 0.10.175 verifier reruns the original readers for ABI 0.0.215 through
0.0.218 on the 0.10.161 kernels. The 0.0.215 reader requires an exact ABI
version and exits before reading. The 0.0.216–0.0.218 readers each use 18
read bytes and 18 reply bytes on RV64 TCG, AMD64 TCG and AMD64 KVM. The
0.0.217 and 0.0.218 stagers and reviewers pass on the same profiles.
The signed report retains the original SDK identities and reader outcomes.

## Core 0.10.177 paired qualification

Revision `27937fd0` passed the full paired gate on an AMD64 Debian 13
host. RV64 TCG, AMD64 TCG and AMD64 KVM each passed 153 policy cases and
222 network cases. The signed report binds the three current archives,
the three 0.10.176 predecessor archives and eight earlier native SDK
archives. Offline review verified all 14 compressed digests, the original
SDK outcomes and the approved OpenSBI, U-Boot, OVMF and QEMU digests.

The paired run exercised four native upgrade directions and the Hosted
service switch and rollback. The shipped models produced matching replies
on direct native boot, RV64 U-Boot, AMD64 optical and USB UEFI, Hosted
Wasm and Hosted KVM. The 0.10.181 verifier separately saved and restored
private Virtual archives with the measured QEMU executable on every
reference profile.
[Verify the paired qualification](README.md#verify-one-deployment-revision) ·
[Restore an offline VM](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## Core 0.10.188 paired qualification

Revision `6a89078f` ships ABI 0.0.221. On one AMD64 Debian 13 host,
RV64 TCG, AMD64 TCG and AMD64 KVM each passed 153 policy cases and 222
network cases. Offline review checked the exact compressed digests of
the three 0.10.188 releases, their three 0.10.187 predecessors and twelve
retained native SDK archives. The signed report includes OpenSBI, U-Boot,
OVMF and QEMU measurements.

All four native upgrade directions and the Hosted service switch and
rollback passed. The retained 0.0.216–0.0.220 SDK readers each charged
18 read bytes and 18 reply bytes on every native profile. The original
0.0.215 reader refused the newer ABI before reading. The 0.0.217–0.0.220
stagers and reviewers passed on all three profiles.

The paired run saved and restored seven Virtual snapshots. The signed
report binds each snapshot and their combined archive. AMD64 optical and
USB restore also passed under TCG on the Core 0.10.189 GitHub runner.
Core 0.10.192 verifies read-only compact and extended RamFS journals
while restoring a suspended offline guest.
[Verify the paired qualification](README.md#verify-one-deployment-revision) ·
[AMD64 CI run](https://github.com/clavenar/core/actions/runs/47105354128) ·
[Restore an offline VM](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## Core 0.10.199 paired qualification

Revision `5c8f60a7` passed 153 policy cases and 222 network cases on each
of RV64 TCG, AMD64 TCG and AMD64 KVM on an AMD64 Debian 13 host. Offline
review verified the signed measurements of 19 release and SDK archives,
including Core 0.10.198 and the retained Core 0.7.199 Hosted package.

All four native upgrades from 0.10.198 passed. The signed report also
records the original SDK probes for ABI 0.0.215 through 0.0.220. Hosted
exercised both immediate same-schema rollback and migration from ledger
schema 14 to 15. The older service recovered the original audit from the
approved backup. The upgraded ledger could then resume with its newer audit.

The paired run saved and restored eight Virtual profiles, including RV64
U-Boot and AMD64 optical and USB UEFI on TCG and KVM. Every snapshot
recovered the same approved read-only extended RamFS journal. Offline review
matched the archive and each contained snapshot to the signed profile.
[Verify the paired qualification](README.md#verify-one-deployment-revision) ·
[Restore an offline VM](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## Core 0.10.211 paired qualification

Revision `77962fd4` ships ABI 0.0.222. Each native profile passed 153
policy cases and 222 network cases on the AMD64 Debian 13 host. AMD64 KVM
policy and MCP invocation receipts came from separate repeat runs.
Offline review matched 21 release and SDK archives, eight VM snapshots,
and the approved QEMU and firmware digests. The report covers upgrades
from Core 0.10.210 and the retained Hosted schema 14 to 15 migration.
The original SDK probes cover ABI 0.0.215 through 0.0.221.

The Core 0.10.214 GitHub run independently booted AMD64, checked the
native policy roster and restored optical and USB UEFI snapshots under
TCG and KVM. Its receipts cover the AMD64 run on that host. The full
paired qualification above covers the three reference native profiles on
the Debian 13 host.
[Verify the paired qualification](README.md#verify-one-deployment-revision) ·
[AMD64 CI run](https://github.com/clavenar/core/actions/runs/47128957219)

## Core 0.10.220 paired qualification

Revision `c7503939` ships ABI 0.0.223. RV64 TCG, AMD64 TCG and AMD64 KVM
each passed 153 policy cases and 222 network cases. The signed report
also covers the upgrade from 0.10.219, Hosted schema 14 to 15 recovery,
and eight VM saves and restores with verified QEMU seccomp filters.
Offline review matched 23 compressed release and SDK archives.

The paired run checked ABI continuity from the previous release and
qualified the original WASI samples from eight retained ABI pairs on
Native, Hosted Wasm and Hosted KVM. The original 0.0.215 native reader
recorded its expected exact-version refusal. The corresponding WASI
sample completed successfully.

The Core 0.10.220 GitHub run independently verified sandboxed optical
and USB UEFI snapshot restores under AMD64 TCG and KVM.
[Verify the paired qualification](README.md#verify-one-deployment-revision) ·
[AMD64 CI run](https://github.com/clavenar/core/actions/runs/47136153739)

## Core 0.10.226 paired qualification

Revision `72ded70e` qualifies ABI 0.0.225 with the full native policy and
network rosters, the upgrade from 0.10.225, and the retained Hosted schema
14 to 15 recovery. The AMD64 KVM packaged MCP case passed on an isolated
rerun. The signed report and offline review checked 27 archives, ten
retained WASI SDK pairs, and recovery of suspended WASI work on all eight
native VM profiles.

The Core 0.10.227 GitHub run checked offline inspection and live recovery
of optical and USB snapshots. The independent AMD64 KVM job passed on
its second attempt after a split entropy fixture failed in the first.
Core 0.10.231 recovered the queued typed reply on all eight local
profiles with matching QEMU library fingerprints and the read-only tree
journal. [Verify an offline snapshot](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot) ·
[AMD64 CI run](https://github.com/clavenar/core/actions/runs/47142783931)

## Core 0.10.233 paired qualification

Revision `9379657e` passed the 153 policy cases and 222 network cases
on each reference native profile. The Debian 13 qualification retained
27 release and SDK archives, eight VM snapshots, all four upgrades from
0.10.232, and the Hosted schema 14 to 15 recovery.

The eight VM profiles recovered the queued binary reply of an approved
command with 2,048 sealed stdin bytes and exit status 7. Offline review
checks the archived files and library fingerprints. Core 0.10.249
also checked syscall number continuity over the ten retained SDK pairs
using the same signed release inputs.

The installed launcher exposes these snapshot operations through
`host_bridge.py snapshot`. The Ubuntu 26.04 run for Core 0.10.250 passed
all three native policy and network rosters. Its paired job stopped when
AMD64 direct-ELF boot and the verifier both started the ABI probe. Core
0.10.262 loads the probe through an initramfs archive for one shell launch.
[Offline snapshot walkthrough](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot) ·
[Ubuntu CI run](https://github.com/clavenar/core/actions/runs/47163793879)

## Core 0.10.260 portable stdin

Kernel 0.10.260 and ABI 0.0.226 accept 4,096 bytes of sealed WASI stdin.
Signed native and Hosted packages for revision `b9b24612` ran the same
command under RV64 TCG, AMD64 KVM, Hosted Wasm and Hosted KVM. RV64
U-Boot and AMD64 USB UEFI returned the same typed result. All eight
native snapshot profiles recovered the queued reply from the same input.

The paired check exercised all four native upgrade directions from
0.10.256 and verified the Hosted schema 15 to 16 upgrade and rollback.
Core 0.10.261 raises the live Wasm working set to 8 KiB. Its command
buffered all 4,096 input bytes at once and returned both boundary bytes.
Core 0.10.263 accepts the same command packaged as an 8 KiB module.
The paired check recovered that result on all eight native VM profiles.
[Native WASI launch limits](docs/native-syscall-abi.md#console-and-timer-calls) ·
[Hosted release rollback](README.md#switch-or-roll-back-an-installed-hosted-release)

## Core 0.10.269 paired qualification

Revision `f69852d2` ships ABI 0.0.228. On AMD64 Debian 13, RV64 TCG,
AMD64 TCG and AMD64 KVM each passed 153 policy and 222 network cases.
The Core 0.10.275 verifier qualified the signed packages and matched 34
compressed archives and all 57 native job receipts offline.

The qualification checked ABI continuity from Core 0.10.263, including
all four native upgrade directions. It ran the original binaries from
13 retained SDK pairs. The 0.0.215 file reader recorded its expected
exact-version refusal. The retained WASI samples ran on Native, Hosted
Wasm and Hosted KVM.

All eight Virtual profiles recovered the queued WASI reply and the
approved read-only journal under delegated Linux limits. The Hosted
installation migrated ledger schemas 14 and 15 directly to 16, verified
rollback from each approved backup and reactivated each upgraded ledger.
The Core 0.10.277 verifier also measured matching QEMU CPU configurations
on all eight profiles using the same signed release packages.
[Paired verification](README.md#verify-one-deployment-revision) ·
[VM recovery](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## Core 0.10.294 paired qualification

Revision `d89d3347` used the same 34 signed release and SDK archives on
Debian 13 with QEMU 10.0.13 and Ubuntu 26.04 with QEMU 10.2.1. The Ubuntu
lab used nested KVM. Offline review matched 57 native job receipts and
eight VM snapshots from each environment. Every reference native profile
passed 153 policy cases and 222 network cases.

Both runs checked all four native upgrade directions from 0.10.269 and
executed the original binaries from 13 retained SDK pairs. Each run also
verified schema 14 and 15 Hosted backup, migration to schema 16, and
rollback. Native and Hosted compared the same approved portable outputs.
The saved VM profiles restored their queued WASI reply and read-only
journal under delegated cgroup limits.
[Paired verification](README.md#verify-one-deployment-revision) ·
[VM recovery](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## Core 0.10.394 paired qualification

Ubuntu 26.04 verified the signed RV64, AMD64 and Hosted archives from
revision `6729326d` with ABI 0.0.234. RV64 TCG, AMD64 TCG and AMD64 KVM
each passed 154 policy cases and 222 network cases. Offline review matched
57 native receipts, all six current and predecessor archives, and the
requested ABI versions 0.0.216 through 0.0.234. [Ubuntu CI run](https://github.com/clavenar/core/actions/runs/47264366417)

The qualification checked all four upgrade directions from 0.10.371.
Both packaged WASI models passed import approval and separate inspection
on the measured execution paths. All eight Virtual profiles recovered
the inspected imports and typed reply. The device checks verified
read-only recovery after checkpoint and publication flush timeouts on
ext4. [Paired verification](README.md#verify-one-deployment-revision)

Core 0.10.399 passed local signed-package checks, including four Native
upgrade paths and eight VM restores. Its Ubuntu run passed RV64 and AMD64
KVM. The AMD64 TCG packaged MCP fixture timed out before the paired
recovery job could run. The same fixture passed a local AMD64 TCG repeat.
[Ubuntu AMD64 TCG job](https://github.com/clavenar/core/actions/runs/47266332866/job/144817746435)

## Reference deployment profiles

The paired release gate has exercised these profiles on Debian 13 and
Ubuntu 26.04. It records the verification host and signs exact download
measurements for the current and previous release archives. Physical
board validation remains open.

The manually dispatched Paired deployment checks workflow builds one
revision on an Ubuntu 26.04 runner and exercises Native recovery,
Hosted Wasm and Goal Machines, and offline VM recovery. Its artifacts
retain the runner's Linux version, measured firmware, release archives
and VM recovery receipts. The deployment verifier checks the same revision
and case rosters in the RV64 TCG, AMD64 TCG and AMD64 KVM job receipts.
When a native job is retried, it reuses completed receipts from the same
revision and profile after validating the ABI and case rosters.
It also runs the reviewed native organizer against an isolated TLS peer
on Linux TAP and checks that each producer invokes the tool once.
The paired model check uses a controlled TLS endpoint to measure one
decision request per producer. Offline recovery applies the saved decision
to an approved snapshot and verifies the local result in the signed report.
The workflow builds the Git parent by default for native interoperability
and Hosted upgrade and rollback. Set the optional `previous_revision`
dispatch input to the full earlier commit SHA to qualify a specific
upgrade. Offline review checks the signed qualification against both sets
of compressed archives.
Set `previous_deployment_run` to a successful paired deployment run on
`main` to qualify an upgrade from its exact release archives. The run
retains the earlier report and both public keys with the three predecessor
archives. The new signed report binds the earlier approval.
Set `required_abi_versions` to a space-separated list of versions the next
release must support. The paired job checks the list in its live ABI probes
and verifies the same versions from the saved evidence.
Set `required_wasi_command_imports` to name the WASI imports the deployment
must recognize. The paired job measures the Native and Hosted inventories and
verifies the requirement again from the signed report.
Enable `require_wasi_import_approval` to check that the paired runtimes
enforced the exact measured import list for each qualified WASI command.
The check also covers WASI reply recovery in every Virtual snapshot.
Signed review verifies that the approved archives support enforcement.
Set `required_journal_filesystems` to approve the filesystems used for the
native journal measurements. Enable `require_journal_retirement` to check
the running guest and read-only recovery after a held checkpoint flush.
Enable `require_publication_retirement` to verify the last confirmed tree
and recovery of the attempted publication after a held flush. The paired
job verifies these requirements again from the signed report.
Enable `require_wasi_import_inspection` to require separate Native and
Hosted KVM inspections and to match the recovered audits on every Virtual
profile. The job restores the signed AMD64 KVM USB snapshot and checks the
exported bytes against the original reply.
Set `uefi_replay_run` to the ID of a completed main deployment run to
replay its signed AMD64 package on Ubuntu with the original optical and
USB WASI samples. The replay retains the launch state, timing and reply
digest for each accelerator and boot medium.
[Paired deployment checks](.github/workflows/deployment.yml)

Enable `wasi_file_archive` to qualify a command that opens two files from
an approved read-only archive. Both native bundles carry the signed module
and archive. The paired job checks the same reply on the direct and firmware
boot paths, Hosted Wasm and Hosted KVM. Its Virtual snapshots use this
command when no scoring sample is selected. With `unleashed_sd` enabled,
the signed report also binds the archive result to the complete SD boot.

Enable `wasi_feature_windows` to package the compact classifier and an
approved archive with twelve feature vectors. The paired gate selects rows
3 through 7 with 16,383 fuel units and requires the exact 64-byte typed
reply and a separate import inspection. The signed report retains the
arguments and fuel allowance for offline review and Virtual recovery.
Pass the successful run to Distributed native rank verification with
`feature_windows` enabled. Each Linux runner uses its approved native
archive from that signed release and returns its assigned row ranges.
Offline review checks both boot identities and the complete ordered reply.
Enable `feature_agreement` to run a replica of every window on each
runner and derive the reply digest from the signed agreement. The offline
review also checks the result against the independent fixture scores.

Core 0.11.66 qualified the HiFive Unleashed SD boot on Ubuntu. The paired
run published an approved file to a blank card journal and recovered it
from a read-only derived image on a cold boot. The same signed release
executed an authenticated MCP search through GEM on Linux TAP. Offline
review verified six signed release archives, eight Virtual restores and
the SD journal and network receipts. [Ubuntu paired deployment](https://github.com/clavenar/core/actions/runs/47349922399)

The Core 0.11.112 Ubuntu run verified the signed file command and its
import inspection on eleven Virtual recovery profiles, including two
QEMU microVM profiles and Firecracker. Core 0.11.121 ran the original RV64
and AMD64 archives on separate GitHub-hosted runners and reconstructed the
same WASI reply from their signed shards. [Paired recovery](https://github.com/clavenar/core/actions/runs/47391906262) · [Distributed verification](https://github.com/clavenar/core/actions/runs/47402036369)

The Core 0.11.123 Ubuntu run recovered the packaged compact classifier's
typed reply and import inspection on the eleven Virtual profiles.
Offline review checked the exact signed release and predecessor archives.
[Ubuntu paired deployment](https://github.com/clavenar/core/actions/runs/47405194297)

Core 0.11.126 exercises 128 consecutive WASI goals per boot on RV64 TCG,
AMD64 TCG and AMD64 KVM during paired qualification. Each goal must collect
the approved reply and close with the expected read charge and a distinct
child handle. Signed review matches the reuse receipts to the qualified
workload, kernel, initrd and emulator. [Paired verification](README.md#verify-one-deployment-revision)

Core 0.11.142 passed the Ubuntu paired checks against the signed
0.11.132 releases. Offline review verified ABI versions 0.0.238 through
0.0.242, the 64-byte classifier reply on all eleven Virtual restores,
and the emulated Unleashed SD and GEM receipts. The Hosted service
recovered one measured model reply and one MCP reply after restart and
passed the schema 16 to 17 upgrade and rollback.
[Ubuntu paired deployment](https://github.com/clavenar/core/actions/runs/47428415014/attempts/2)

| Deployment | Reference path | Operations covered |
| --- | --- | --- |
| Native RV64 | QEMU `virt` with TCG and OpenSBI | Direct ELF boot, U-Boot media, native policy and network checks, journal recovery. |
| Native AMD64 | QEMU PC with TCG or KVM | Direct ELF boot, native policy and network checks, cross-architecture recovery. The signed model runs also exercise UEFI optical and USB media under KVM. |
| Virtual | Offline QEMU on the native reference machines, AMD64 QEMU microVM and AMD64 Firecracker | Boot and review an approved leased goal. Restore offline guests with the measured kernel and VMM. Retain approved boot files and a read-only RamFS journal on profiles that support it. |
| Hosted Linux | AMD64 Linux with systemd, cgroup v2 and Bubblewrap | Install and verify the service, run a native Linux or Wasm worker, recover state, upgrade and roll back. Access to `/dev/kvm` enables the optional AMD64 QEMU or Firecracker Goal Machine. |

[Verify downloads](README.md#verify-one-deployment-revision) ·
[Install Hosted](README.md#install-the-hosted-linux-bundle) ·
[Restore an offline VM](docs/qemu-walkthroughs.md#verify-an-offline-vm-snapshot)

## v0.8 hardening

Core 0.8.1 maps up to four adjacent 2 MiB supervisor regions on RV64
while retaining 4 KiB page permissions and the stack guard. The
instrumented `claim-timeout` image now crosses the former size limit
and passes the network restart smoke check. [RV64 boot mappings](docs/qemu-walkthroughs.md#verify-the-supervisor-stack-guard)

An offline goal blocks native HTTPS, broker calls and their external
checkpoints. RV64 and AMD64 verify zero service dispatch, retained journal
bytes for denied launches, and local checkpoint recovery with the policy
intact. The same goal still permits independently reviewed local file
publication. [Offline policy](docs/qemu-walkthroughs.md#keep-a-reviewed-goal-offline)

Core 0.11.221 and ABI 0.0.257 add the Native Confidential goal profile.
It applies guest-only restrictions before input admission and preserves
the classification through local checkpoint pause and resume. The policy
roster checks that a mismatched checkpoint classification blocks recovery.
[Confidential goal](docs/qemu-walkthroughs.md#classify-a-native-goal-as-confidential)

Core 0.11.222 carries Confidential classification through managed local
search and checkpoint handoff. A pinned destination release must support
the policy before inspection, resume or cancellation. The reconciled
receipt binds the classification to the original claim.

Core 0.11.223 includes Confidential pause, read-only inspection, resume
and cancellation in both directions of paired Native qualification.
Offline verification checks the measured releases, original classification
and reconciled claim using digests and receipts.

Core 0.11.225 applies Confidential classification to managed Native WASI
import inspection and execution. The machine retains the verified result
digest and byte counts in its receipt.

Core 0.11.226 qualifies the same pinned linear classifier under
Confidential policy on Hosted Linux, RV64 TCG, AMD64 TCG and AMD64 KVM.
The paired verifier matches the approved result and import digests and
checks the measured release identities without exporting the result bytes.

Core 0.11.227 and ABI 0.0.258 label volatile Native RamFS files before
input. A Confidential label gates file grants, directory lookup and reads
and persists on an open handle after unlink. The durable RamFS tree accepts
ordinary files. [Classify a Native goal as Confidential](docs/qemu-walkthroughs.md#classify-a-native-goal-as-confidential)

Core 0.11.228 labels approved per-run WASI input in the managed Native
boot archive. The launcher checks the pinned release before staging input.
The kernel enforces the label at file grant, directory lookup and read.
The receipt records the input classification and digest.

Core 0.11.229 runs the Native Confidential classifier under paired
qualification with a labeled boot input. Offline verification rebuilds
each derived archive from the signed bundle's worker, module and input and
matches its digest to the measured boot receipts.

Managed local goals confirm their egress policy from guest status when
the pinned release advertises offline policy support. Publication and
classifier goals use `offline`. Protected search confirms `guest-only`
both when it starts and after checkpoint resume. Paired checks cover
both native architectures, including managed AMD64 UEFI boots.
[Deployment verification](README.md#verify-one-deployment-revision)

Hosted applies the offline policy to model and tool reservation and
dispatch. The packaged service verifies worker execution with sealed input,
checkpoint claims, empty provider ledgers and an audit retained through the
schema 14 to 15 upgrade. [Hosted offline goal](README.md#keep-a-hosted-goal-offline)

Core 0.11.224 adds Confidential admission to Hosted Linux with a pinned
Wasm sandbox. It requires explicit owner collection of the result, denies
publication and provider requests, and carries the label through ledger
schema 23. [Hosted Confidential goal](README.md#classify-a-hosted-wasm-goal-as-confidential)

Core 0.11.230 protects the worker's numeric completion code in Hosted
Confidential status, listings and audit exports. The audit retains the
outcome, output size and digest.

Core 0.11.231 admits Confidential WASI goals on Hosted AMD64 Goal Machines
with QEMU KVM or Firecracker. It labels the sealed input at boot, verifies
imports and result digests and keeps result collection on the private daemon
pipe. Ledger schema 24 preserves the classified machine receipt.

Core 0.11.232 includes the Hosted Goal Machines in paired Confidential
classifier qualification. The signed report binds their measured boot
archives, input and result digests, import checks and Hosted audit digests
to the same workload used by Native and Hosted Linux.

Core 0.11.233 and ABI 0.0.259 add Secret Native goals and RamFS files.
The kernel admits Secret input only to Secret goals, protects results and
denies checkpoint creation before child admission and journal writes.
[Keep a Secret goal in RAM](docs/qemu-walkthroughs.md#keep-a-native-secret-goal-in-ram)

Core 0.11.234 admits Secret goals in a volatile Hosted Linux Wasm sandbox.
The profile pins the module before granting input, protects result and
completion details and refuses checkpoints and publication.
[Keep a Hosted Secret goal in memory](README.md#keep-a-hosted-secret-goal-in-memory)

Core 0.11.235 adds managed Secret local search and WASI execution. The
launcher uses a sealed memory file for the classified boot archive and
verifies its digest before boot. The managed receipt records the input
label and measured digests. [Keep a Native Secret goal in RAM](docs/qemu-walkthroughs.md#keep-a-native-secret-goal-in-ram)

Core 0.11.236 admits the Internal policy on Hosted Linux. The goal pins
an approved inference definition before reservation, protects results and
refuses tool dispatch and publication. Ledger schema 25 carries the
policy through checkpoints and verified audits.
[Restrict a Hosted goal to approved inference](README.md#restrict-a-hosted-goal-to-approved-inference)

Core 0.11.238 and ABI 0.0.260 add Internal Native goals and files.
The kernel admits only the pinned native model plan with its explicit
grant and refuses other external requests and checkpoints. Results stay
protected through replies, local search recovery and audit.
[Restrict a Native goal to approved inference](docs/qemu-walkthroughs.md#restrict-a-native-goal-to-approved-inference)

Core 0.11.239 carries Internal classification through the approved
Native model checkpoint. The saved reply requires explicit protected
collection. Local search checkpoints use distinct tags and the reader
recognizes the earlier Internal local records and native MCP failures.

Core 0.11.240 requires the Native network qualification to check Internal
model inference and read-only recovery. It verifies the zero-frame MCP
denial, omission of the protected result from the HTTPS audit, and
explicit collection of the saved model decision.

Core 0.11.241 preserves Internal classification in managed local search,
checkpoint inspection, resume and cancellation. The launcher checks
the destination decoder before spending a claim and measures the label
through recovery and reconciliation.

Core 0.11.242 admits Internal per-run WASI stdin and file archives in
managed Native goals. The signed bundle advertises the boot-file label.
The loader binds the label and approved input to the WASI receipt.

Core 0.11.243 protects Hosted Internal model decisions in standard
operation replies and closed audits. The owner can explicitly inspect
the decision while token charges and recovery state remain auditable.

Core 0.11.244 measures the full Internal model receipt in a salted
checkpoint commitment. Ledger schema 26 preserves its private salt
through backup and restore, and the checkpoint exposes token accounting.

Core 0.11.245 applies explicit protected display to older Internal
checkpoint manifests. Their original digests and recovery claims remain
usable through migration.

Core 0.11.246 adds Internal checkpoint recovery to the signed Hosted
outcome qualification. The verifier compares the paused and restored
commitments, checks the charged tokens and confirms one provider call
with protected checkpoint and audit receipts.

Core 0.11.247 admits Internal WASI Goal Machines in Hosted QEMU KVM
and Firecracker profiles. The daemon validates the sealed input label
and protected result, and ledger schema 27 preserves the machine
receipt alongside approved inference accounting.

Core 0.11.248 checks the same Internal WASI classifier on Native RV64
TCG, AMD64 TCG and AMD64 KVM, Hosted Linux and the configured Hosted
Goal Machines. The paired verifier reconstructs the classified boot
archives and checks the protected result, import digests and Hosted
inference accounting.

Core 0.11.249 bounds Hosted publication approval to five minutes on
the same Linux boot. Ledger schema 28 records the deadline with the
review. A fresh approval is required after expiry, and interrupted
commits can still reconcile a file that was already installed.

Core 0.11.250 retains the last 32 Hosted Secret denial events and their
cumulative counts in memory. The owner can page and filter them through
the existing goal events command after closing the goal.

Core 0.11.251 keeps managed Native Secret input and result measurements
in the supervising process. The saved machine record carries the label,
lifecycle and cgroup recovery metadata.

Core 0.11.252 passes the Secret boot archive digest to the VM worker
through the supervisor's private socket. The worker verifies the sealed
archive and returns the measured digest over the same socket before the
supervisor admits the goal.

Core 0.11.253 qualifies managed Secret WASI on the Native QEMU profiles
and Firecracker when configured. The checks exercise a matching and a
mismatched result approval and verify the saved lifecycle records. The
signed report records both outcomes and the measured release and VMM.

Core 0.11.254 and ABI 0.0.261 let the boot shell map two explicit
read-only RamFS handles into one Native child at launch. Each child
handle has its own cursor. The kernel validates both sources before
allocating either handle. [Native spawn ABI](docs/native-syscall-abi.md#process-lifecycle-and-launch-messages)

Core 0.11.255 and ABI 0.0.262 extend this to one to four ordered
read-only handles. A child receives the first local handle and the list
length. The list can mix files and confined directories.
[Native spawn ABI](docs/native-syscall-abi.md#process-lifecycle-and-launch-messages)

Core 0.11.256 and ABI 0.0.263 let a Native child use these handles with
bounded stdin and stdout pipes in the same launch. The shell can attach
the files, close stdin and stream the child's stdout.
[Native spawn ABI](docs/native-syscall-abi.md#process-lifecycle-and-launch-messages)

Core 0.11.259 lets the boot shell send one stdin literal with that
launch. The complete input fits in the existing pipe before the shell
closes stdin and drains stdout. [Native spawn ABI](docs/native-syscall-abi.md#process-lifecycle-and-launch-messages)

Core 0.11.260 and ABI 0.0.264 let a Native goal grant two explicit
read-only files. Both sources must pass the goal's scope and
classification checks. The child's two handles share the read budget
and revoke together. [Goal and agent ABI](docs/native-syscall-abi.md#goal-and-agent-calls)

Core 0.11.261 and ABI 0.0.265 accept confined directory handles in the
same pair. Relative opens and reads remain confined to the granted
directory and the goal's read scope. [Goal and agent ABI](docs/native-syscall-abi.md#goal-and-agent-calls)

Core 0.11.262 runs the packaged SDK reader with a goal pair and records
the exact read and reply charges for each Native profile. ABI continuity
also checks the published spawn selectors and child pipe handle.
[Packaged SDK probe](tests/verify_native_pair.py)

Core 0.11.271 reports live writable stack and data pages per Native goal
and the delegated helper subset. The counts include suspended members
and return to zero when the goal stops. [Native memory accounting](docs/qemu-walkthroughs.md#inspect-live-goal-memory)

Core 0.11.272 adds an optional ceiling to Native child and helper
admission. ABI layout 13 carries the ceiling and retains the earlier
creation layouts. The check refuses excess launches before issuing
startup grants. Finished members release their allowance for later work.
[Native memory ceiling](docs/native-syscall-abi.md#live-writable-pages)

Core 0.11.273 preserves the ceiling in Native local search checkpoints.
Recovery checks the receiving task's writable pages before advancing the
journal. Earlier local records retain their unlimited allowance.
[Native checkpoint budgets](docs/native-syscall-abi.md#local-search-checkpoint)

Core 0.11.274 carries that ceiling through the Virtual V0.6 checkpoint
handoff. The launcher binds it to the retained pause and confirms the
resumed guest's limit before settling the recovery receipt.
[Managed checkpoint ceiling](docs/qemu-walkthroughs.md#keep-the-original-writable-page-ceiling)

Core 0.11.275 retains the ceiling through brokered MCP recovery. The kernel
checks the receiving task's footprint before requesting the saved receipt,
and the original tool call keeps its existing charge.
[Host checkpoint budgets](docs/native-syscall-abi.md#host-mcp-search-checkpoint)

Core 0.11.276 preserves the ceiling in pending and terminal Native HTTPS
records. The journal verifier binds it to the same peer and reply or
measured model outcome. [Native HTTPS checkpoint budgets](docs/native-syscall-abi.md#native-mcp-checkpoint)

Core 0.11.277 applies the ceiling through the existing managed Native HTTPS
recipe. Signed RV64 and AMD64 guests carry it through offline backup and
inspection for an MCP call, a resource read and pending and settled model
decisions. [Managed Native HTTPS recovery](docs/qemu-walkthroughs.md#run-and-recover-a-managed-native-mcp-call)

Core 0.11.278 and ABI 0.0.268 add a shared helper allowance for live writable
pages. Delegation checks both ceilings before issuing startup grants, and
the shell retains the selected helper ceiling for the closed goal.
[Native helper memory ceiling](docs/native-syscall-abi.md#live-writable-pages)

Core 0.11.279 restores both writable-page ceilings with the saved local
search reply. Core 0.11.280 carries both through the Virtual V0.6 handoff.
Paired Confidential recovery checks both ceilings from pause through
inspection and settlement in each architecture direction.
[Managed checkpoint ceilings](docs/qemu-walkthroughs.md#keep-the-original-writable-page-ceiling)

Phase 17 runs the same native scenarios on RV64 TCG and AMD64 TCG in CI.
Local qualification also runs the roster on AMD64 KVM. Receipts bind
the cases to one source revision, ABI source digest and base kernel per
architecture. Individual cases can build instrumented fixtures.
[Native policy verifier](tests/verify_native_policy.py)

## Verification by native phase

| Phase | What runs in QEMU | How to verify it |
| --- | --- | --- |
| 0–1 · Boot and memory | OpenSBI boots the kernel to `clsh>`. Boot activates Sv39 before constructing the scheduler. An unmapped page guards the RV64 supervisor stack, which is 320 KiB in release builds and 576 KiB in unoptimized builds. | [Build and boot](README.md#build-and-run-the-rv64-kernel) · [Supervisor stack guard](docs/qemu-walkthroughs.md#verify-the-supervisor-stack-guard) |
| 2 · User isolation | Each task has a private stack and guard page. User loads and stores to supervisor memory fault, and the shell can collect the child after either fault. | [User stack guard](docs/qemu-walkthroughs.md#verify-a-user-stack-guard) · [Supervisor memory isolation](docs/qemu-walkthroughs.md#verify-supervisor-memory-isolation) |
| 3 · Scheduling | The shell can launch two independently built ELF programs supplied in one boot archive. Each has a separate Sv39 task and a measured ELF digest. Timer interrupts preempt running tasks. A parked hart wakes for UART input, VirtIO-net, host-bridge replies or its earliest deadline. | [Independent ELFs](docs/qemu-walkthroughs.md#launch-an-independently-compiled-elf) · [UART wakeup](docs/qemu-walkthroughs.md#wait-for-uart-input-at-the-shell) · [Host-bridge wait](docs/qemu-walkthroughs.md#verify-a-blocking-host-bridge-wait) · [Deadline ordering](docs/qemu-walkthroughs.md#wake-at-the-earliest-idle-deadline) |
| 4–5 · File grants and IPC | A child reads through a granted file or directory handle. A parent can use bounded pipes for stdin and stdout and collect a reply, completion event and wait result separately. | [Directory confinement](docs/qemu-walkthroughs.md#limit-file-reads-to-a-directory) · [Pipes and completion events](docs/native-syscall-abi.md#pipes-and-completion-events) |
| 6–7 · Goals and budgets | The shell can suspend, resume and cancel a goal member. Goal and helper CPU and read allowances bound delegated work. The owner can inspect final balances after close. | [Suspend and resume](docs/qemu-walkthroughs.md#suspend-and-resume-an-agent) · [Helper CPU limit](docs/qemu-walkthroughs.md#limit-cpu-time-for-delegated-helpers) · [Saved budgets](docs/qemu-walkthroughs.md#inspect-the-budget-of-a-closed-goal) |
| 8–10 · Agents, publication and tools | The packaged kernel can run a digest-pinned, independently compiled organizer with Ollama and both MCP searches. A separate digest-pinned reviewer can inspect the original bytes at the captured base. Review and commit bind the exact staged batch, including new files. | [Pinned file organizer](docs/qemu-walkthroughs.md#run-a-pinned-file-organizer) · [Independent stager and reviewer](docs/qemu-walkthroughs.md#require-an-independent-reviewer) · [Brokered release verification](docs/qemu-walkthroughs.md#verify-brokered-publication-from-a-release-bundle) |
| 11–12 · Replay and reflexes | The broker replays recorded decisions offline. The shell can replay denial counts after goal close. A bounded watch can revoke file grants at an authorized threshold. | [Offline replay](docs/qemu-walkthroughs.md#replay-a-combined-goal-offline) · [Closed-goal replay](docs/qemu-walkthroughs.md#replay-denials-after-closing-a-goal) · [File revocation](docs/qemu-walkthroughs.md#revoke-file-access-on-a-read-budget-denial) |
| 13–14 · Persistence and recovery | Separate VirtIO block journals restore reviewed files and selected search checkpoints across boots. Shell status views show each journal's confirmed generation. The shell and `netd` can run during an automatic local pause save. The shell sleeps during durable rename commits, host checkpoint launches, checkpoint resumes and cancellations while other tasks run. Host checkpoint recovery uses receipt lookups after an abrupt stop. After a fault or missed service deadline, `netd` can restart under a fixed budget. A VirtIO RNG interrupt wakes recovery when the seed arrives. | [Durable rename batch](docs/qemu-walkthroughs.md#persist-two-renames-in-one-commit) · [Both journals in one boot](docs/qemu-walkthroughs.md#use-both-durable-journals-in-one-boot) · [Interrupted rename recovery](docs/qemu-walkthroughs.md#verify-abrupt-stops-during-a-durable-rename) · [Durable commit wait](docs/qemu-walkthroughs.md#verify-a-durable-commit-wait) · [Local checkpoint pause wait](docs/qemu-walkthroughs.md#verify-a-local-checkpoint-pause-disk-wait) · [Host checkpoint launch wait](docs/qemu-walkthroughs.md#verify-a-host-checkpoint-launch-disk-wait) · [Checkpoint resume wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-resume-disk-wait) · [Checkpoint cancellation wait](docs/qemu-walkthroughs.md#verify-a-checkpoint-cancellation-disk-wait) · [Host receipt retry](docs/qemu-walkthroughs.md#verify-a-blocking-checkpoint-receipt-wait) · [Abrupt-stop recovery](docs/qemu-walkthroughs.md#verify-host-checkpoint-recovery-after-an-abrupt-stop) · [Service recovery](docs/qemu-walkthroughs.md#restart-netd-after-a-fault) |
| 15 · Native networking | `netd` serves Ethernet through TCP. Goal grants authorize HTTPS GET and MCP discovery and calls to one of eight build-approved peers under Ethernet transmit and receive budgets. Each peer can pin one tool and its string argument. Agents sleep until the result is ready. The native organizer stages a rename after a local match and a successful native MCP search. | [Ethernet fixture](docs/qemu-walkthroughs.md#exchange-an-ethernet-frame-over-virtio-net) · [HTTPS result wait and budgets](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp) · [Peer selection](docs/qemu-walkthroughs.md#select-an-https-peer-per-goal) · [MCP across a Linux route](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route) · [Native organizer](docs/qemu-walkthroughs.md#run-the-organizer-with-native-mcp) |
| 16 · Information flow | Protected goals apply access checks to inputs, output and completion details. Internal goals allow approved inference. Confidential goals use local processing. Secret goals keep input and results in memory and refuse checkpoints. Offline goals permit independently reviewed publication. | [Confidential goal](docs/qemu-walkthroughs.md#classify-a-native-goal-as-confidential) · [Internal goal](docs/qemu-walkthroughs.md#restrict-a-native-goal-to-approved-inference) · [Secret goal](docs/qemu-walkthroughs.md#keep-a-native-secret-goal-in-ram) · [Egress audit](docs/native-syscall-abi.md#egress-denial-audit) |
| 17 · AMD64 conformance | Core 0.10.117 runs the same 153 policy cases on RV64 TCG, AMD64 TCG and AMD64 KVM. Paired releases transfer protected search checkpoints and reviewed file trees across architectures and versions. The deployment verifier binds the case roster and ABI sources to the approved revision. | [Native release interoperability](docs/qemu-walkthroughs.md#exchange-journals-between-native-releases) |
| 18 · Portable execution | Both native targets and Hosted run the shared Wasm interpreter with bounded integer, floating-point and fixed-width SIMD operations. Paired packages execute the same pinned WASI commands with sealed stdin and bounded stdout, verify fuel rejection and compare results. Local examples include integer, floating-point and SIMD models and file counters. The emulated HiFive Unleashed boots the signed release through U-Boot and SD. Physical board validation remains open. | [Portable worker](docs/qemu-walkthroughs.md#evaluate-a-webassembly-function-in-an-external-elf) · [Local inference](docs/qemu-walkthroughs.md#run-a-quantized-linear-model) · [HiFive Unleashed boot](README.md#boot-the-emulated-sifive-hifive-unleashed) |
| 19 · Native experiments | A worker runs its named assignment with its own native bundle. The coordinator uses its own archive approval and the plan's Ed25519 keys to verify signed shard packages. Offline review checks guest CPU, lease duration, cgroup measurements and the trial results. The SIMD classifier uses SSE2 on AMD64 and can use RVV on QEMU CPU profiles with 128-bit or 256-bit registers. The signed trial roster includes the measured CPU so scalar and vector timings can be compared separately. | [Measured file experiment](docs/qemu-walkthroughs.md#measure-an-approved-file-across-native-machines) · [Shard transfer](docs/qemu-walkthroughs.md#transfer-measured-shard-results) |

Section 24 maps the file-organizer scenarios to their QEMU walkthroughs and
records the scope of each demonstration. [MVP scenario status](https://github.com/clavenar/specifications/blob/main/architecture/architecture-and-vision.md#241-demonstration-scenario)
