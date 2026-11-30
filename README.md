# Clavenar Core

Clavenar is a Rust operating system for running programs and agents with
explicit authority and resource limits. The native RV64 prototype boots on
QEMU `virt` with OpenSBI. It runs isolated ELF programs, a shell and RamFS.
The boot shell owns raw serial input. Launch pipes supply stdin to workloads.
The goal owner can grant file access, set a deadline and limit CPU time,
RamFS reads, replies and native HTTPS transmit bytes.
At goal creation the owner can require a separate supervisor to review a
staged rename. The owner decides whether to publish it.
A durable goal can save one or two root-level files to a dedicated VirtIO
block journal and restore them at boot.
[Try a required supervisor review](docs/qemu-walkthroughs.md#require-a-supervisor-review-before-commit) · [Persist a reviewed rename](docs/qemu-walkthroughs.md#persist-a-reviewed-rename) · [Persist a two-file batch](docs/qemu-walkthroughs.md#persist-two-renames-in-one-commit)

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

A checkpoint can save the result of the local `find-greeting@2` search
with both CPU balances and resume the reply step after reboot. A completed
reply stays readable on the checkpoint image. The shell can cancel a
recovered paused local checkpoint with `goal cancel --checkpoint` and use
the same writable journal for a fresh search. With no open goal,
`agent status` shows the saved local
or host checkpoint state, write availability and the egress policy when stored.
The pinned host MCP search can recover its broker receipt using the same
checkpoint image and SQLite journal across boots. The shell can cancel a
recovered pending host checkpoint with `goal cancel --checkpoint`. Any
outstanding reservation stays tied to the original request in the broker.
[Resume a local search checkpoint](docs/qemu-walkthroughs.md#resume-a-local-search-checkpoint) · [Reuse a cancelled local journal](docs/qemu-walkthroughs.md#reuse-a-cancelled-local-journal) · [Recover a host MCP search checkpoint](docs/qemu-walkthroughs.md#recover-a-host-mcp-search-checkpoint) · [Inspect a recovered host checkpoint](docs/qemu-walkthroughs.md#inspect-a-recovered-host-checkpoint) · [Cancel a recovered host checkpoint](docs/qemu-walkthroughs.md#cancel-a-recovered-host-checkpoint)

## Build and run the RV64 kernel

Install `rustup` to build Core. The repository selects Rust 1.100.1,
`rustfmt` and the `riscv64gc-unknown-none-elf` target. On Debian 13,
`qemu-system-riscv` provides the emulator and pulls in OpenSBI.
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
ELF entry addresses for `hello`, `shell`, `echo`, `grep` and `netd`, then
`Sv39 paging enabled` and the green `clsh>` prompt. Type `help` for the
command reference. Press `Ctrl+a`, then `x`, to quit QEMU.

For an unoptimized build with debug symbols, replace `--release` in
the Cargo command with `--profile dev`. Pass
`target/riscv64gc-unknown-none-elf/debug/clavenar-kernel` to QEMU's
`-kernel` option.

[Boot with a read-only VirtIO block image](docs/qemu-walkthroughs.md#probe-a-virtio-block-device) · [Recover a marker after reboot](docs/qemu-walkthroughs.md#recover-a-virtio-block-marker-after-reboot) · [Recover a previous journal record](docs/qemu-walkthroughs.md#recover-a-previous-journal-record)

### Test the guest-only shell in QEMU

With Python 3 and the build and boot prerequisites above, run this from the
`core` repository root.

```sh
python3 -B -m unittest discover -s tests -v
```

The tests build the default RV64 release image and boot fresh QEMU guests.
They check silent protected file entry, explicit file display, local MCP
replies and exit statuses after goal close, and ordinary reads and waits.
The serial-output test checks the ordinary UART greeting and verifies that
guest-only goal status, agent status and both observer reports show
`exit=<protected>` for the same child. Explicit wait collects the status once.
The egress audit is empty after the ordinary write. The suite checks
`console-write` denial records for both a guest-only agent and an ordinary
child in a guest-only goal.
The UART-input test builds a shell and a console-read probe in
`target/qemu-uart-input-test`. Each probe starts with a byte pending. The
test checks denial in both read modes for standalone and guest-only
children. The shell receives each marker in full. The default image checks
that a quiet prompt with the NIC disabled waits with the timer interrupt
masked and wakes for input. A busy-child fixture verifies a supervisor
external interrupt while a goal member runs. The default image also exercises
`ask --stdio echo` as the launch-pipe control.
[UART input checks](docs/qemu-walkthroughs.md#wait-for-uart-input-at-the-shell)
The fault test uses the `qemu-fault-test` feature to build a breakpoint image
in `target/qemu-fault-test`. It checks trap register visibility in ordinary
and guest-only goals, including the deferred report after close.
The supervisor stack guard test checks a load page fault at the guard address
after paging starts and before the scheduler is initialized. [Guard check](docs/qemu-walkthroughs.md#verify-the-supervisor-stack-guard)
The user stack guard test checks syscall buffer rejection and a child load
page fault. The shell reads RamFS after collecting the fault. [User guard check](docs/qemu-walkthroughs.md#verify-a-user-stack-guard)
The supervisor memory test checks user load and store faults against a mapped
test marker. It verifies the marker's original value and continued shell use.
[Supervisor memory check](docs/qemu-walkthroughs.md#verify-supervisor-memory-isolation)
The goal CPU test checks that a busy child and a delegated helper add time
to the same `goal budget` total. It also checks suspended and pipe-blocked
members, a standalone launch, and a fresh goal. [Goal CPU time](docs/qemu-walkthroughs.md#inspect-goal-cpu-time)
The cap tests check that a busy helper exhausts the whole-goal allowance, that
all live members are cancelled and that staged changes are discarded.
[Limit goal CPU time](docs/qemu-walkthroughs.md#limit-goal-cpu-time)
The helper cap tests check cumulative charges across helper launches, a
timer cutoff, audited refusal of later delegation and continued agent
execution. The 1 ms case checks the cutoff and whole-goal precedence at
two QEMU instruction clock rates. The shell and an agent collect the
helper's cancellation reason through their own wait results.
[Limit CPU time for delegated helpers](docs/qemu-walkthroughs.md#limit-cpu-time-for-delegated-helpers)
The closed-goal budget test compares reply, HTTPS transmit, CPU and RamFS
read balances before and after close. It verifies that a new goal and a
busy close leave the saved balances readable and that the next successful
close replaces them.
[Inspect the budget of a closed goal](docs/qemu-walkthroughs.md#inspect-the-budget-of-a-closed-goal)
The read budget test checks that two successful reads charge the goal, the
helper's read also charges its own allowance and a denial costs zero bytes.
[Inspect RamFS read balances](docs/qemu-walkthroughs.md#inspect-ramfs-read-balances)
The finish monitor tests distinguish explicit cancellation, deadline expiry
and CPU budget exhaustion. The QEMU tests collect each cause once through
`wait` after goal close and also collect the finish monitor report.
[Collect a goal cancellation reason](docs/qemu-walkthroughs.md#collect-a-goal-cancellation-reason)
The wall-deadline test stops a busy child before it records a full
millisecond of CPU time and runs another goal in the same boot.
[Preempt a busy child at the goal deadline](docs/qemu-walkthroughs.md#preempt-a-busy-child-at-the-goal-deadline)
The timed wait test blocks the shell on its suspended child and collects
deadline cancellation with zero CPU charged, even when there are no
runnable tasks.
[Wait for a suspended child at the goal deadline](docs/qemu-walkthroughs.md#wait-for-a-suspended-child-at-the-goal-deadline)
The timed event test checks earlier queued notifications, cancellation at
the deadline and separate collection of the child's wait result.
[Wait for a child event at the goal deadline](docs/qemu-walkthroughs.md#wait-for-a-child-event-at-the-goal-deadline)
The idle timer test checks that a denial-watch timeout wakes the parked
shell before a later goal deadline.
[Wake at the earliest idle deadline](docs/qemu-walkthroughs.md#wake-at-the-earliest-idle-deadline)
The read-denial watch tests check goal and helper budget attribution,
budget limit selection, cancellation on goal completion, and alert collection
after close. They verify opt-in file revocation, the retained action audit
before and after collection, read access after disarm, and a dry-run preview
that preserves the agent's read access and leaves the reflex audit empty.
They check that status queries show progress and leave queued alerts ready
for collection, including after a goal closes.
The timeout cases verify agent read access after a late helper denial and
collection of an alert accepted before the deadline.
Replay checks cover both budget selectors, the combined budget rule and
scope denials in a mixed audit. They verify exact totals after rollover,
including zero helper denials in a goal-budget burst and zero scope matches
for a goal without `--read-under` whose budget audit rolled over.
The reader fixture in `target/qemu-read-denial-test` checks one alert across
a 32-denial burst and supplies the overwritten replay history.
The `target/qemu-reflex-fault-test` image checks collection after a
breakpoint, the one-replacement limit, retention of dry-run mode and
inspection, revocation and timeout of pending retries.
The reply-budget watch tests cover refused IPC replies and stdout charges,
one-time collection after goal close, and a replacement after a fault.
Reply-budget replay counts denied charges and preserves queued alerts. The
fixture in `target/qemu-reply-denial-test` checks the exact total after five
denials roll over the four-entry audit, and checks that a fresh goal starts
at zero.
[Reply-budget watch](docs/qemu-walkthroughs.md#watch-for-a-reply-budget-denial) · [Reply-budget replay](docs/qemu-walkthroughs.md#replay-a-reply-budget-rule)
[Read-scope walkthrough](docs/qemu-walkthroughs.md#watch-for-a-read-scope-denial) · [Read-budget walkthrough](docs/qemu-walkthroughs.md#watch-for-a-read-budget-denial) · [Budget selector](docs/qemu-walkthroughs.md#select-a-read-budget-limit-for-a-watch) · [Read-budget replay](docs/qemu-walkthroughs.md#replay-a-read-budget-rule) · [Read-scope replay](docs/qemu-walkthroughs.md#replay-a-read-scope-rule) · [File revocation walkthrough](docs/qemu-walkthroughs.md#revoke-file-access-on-a-read-budget-denial) · [Dry-run walkthrough](docs/qemu-walkthroughs.md#preview-file-revocation-for-a-read-budget-denial) · [Watch status](docs/qemu-walkthroughs.md#inspect-a-read-denial-watch) · [Watch timeout](docs/qemu-walkthroughs.md#expire-a-read-denial-watch) · [Reflex monitor fault check](docs/qemu-walkthroughs.md#collect-a-reflex-alert-after-a-monitor-fault) · [Read watch restart](docs/qemu-walkthroughs.md#restart-a-faulted-read-denial-watch)
The egress watch cases match a denied serial write to its calling member
and collect one alert for two denials from the shell and agent. The latter
case verifies zero broker requests and an identical checkpoint image.
Egress watches and replay can select one operation. The filtered watch
stays pending through a denied checkpoint and alerts on a denied host-tool
request. Replay checks exact threshold results for the full history and for
a selected operation after audit rollover. It also checks zero matches in a
fresh goal and collection of a queued live alert.
[Egress denial watch](docs/qemu-walkthroughs.md#watch-for-an-egress-denial) · [Egress denial replay](docs/qemu-walkthroughs.md#replay-an-egress-denial-rule)
The closed-goal replay cases use `--last-closed` with read, reply and egress
rules. They check exact totals after closing, replay while another goal is
open, and replacement after the next successful close. Saved audit checks
compare delegation, read, reply, egress, reflex, rename and publication rows
across close. After five delegation attempts, the four saved rows retain
the caller, accepted helper handle and denial reasons in order, with one
overwritten row. The dry-run and alert-only watches have empty saved reflex
audits.
Saved publication rows retain the reviewer on a commit and the outcome on
close-time or expiry discards. Saved guest-only staging denials keep the
requested name hidden.
[Replay after closing](docs/qemu-walkthroughs.md#replay-denials-after-closing-a-goal) · [Inspect delegations](docs/qemu-walkthroughs.md#inspect-delegation-and-reply-decisions) · [Trace a rename](docs/qemu-walkthroughs.md#trace-a-rename-commit-to-its-reviewer)
The directory-read test checks both built-in and writable protected files
against ordinary goals, root directory handles, and direct file streams.
It confirms that the same directory grant can still read `/hello.txt`.
The grant revocation test removes the descriptor from a suspended
guest-only agent. The resumed agent returns a protected read failure with
an empty read audit. A fresh grant returns the file and charges 29 bytes.
The retained-handle test builds a shell fixture in
`target/qemu-retained-handle-test`. It checks that a denied read preserves
the destination buffer and cursor after the protected pathname is reused.
The stream test builds a shell fixture in `target/qemu-guest-only-stream-test`.
It checks the raw and MCP stdio denials and reply budget, then resumes the
same agent to verify that it can use its own MCP stream.
The rename test checks caller-attributed denials for guest-only goals and
for protected files in ordinary durable goals. It verifies that a rejected
overwrite preserves the protected text and compares a temporary writable
VirtIO journal byte for byte after QEMU exits. An ordinary reviewed rename
on the same image verifies recovery across reboot. The host-plan test
runs two goals against the same mock broker. Its temporary SQLite journal
shows zero requests after the guest-only denial and one settled request after
the ordinary goal. The host-tool test checks that a denied MCP call produces
a protected reply and zero broker requests. The host checkpoint test checks
for zero requests and compares the image byte for byte after repeated denials.
It verifies the four-entry egress audit and its reset when a new goal opens.
Both ordinary controls reach the broker's zero-call budget check, and the
ordinary checkpoint launch writes a pending record. The local checkpoint
recovery test checks reply protection and byte charges after resume and
verifies that completion prevents a second resume. The budget recovery tests
compare both CPU balances and the helper read balance across reboot. They
cover both older payload layouts, a saved helper limit below recorded usage
and CPU exhaustion before pause. [Compare budgets after checkpoint recovery](docs/qemu-walkthroughs.md#compare-cpu-balances-after-checkpoint-recovery)
The admission test checks refusal with a 17-byte helper read allowance and
successful pause and recovery with 18 bytes on the same journal.
[Check the checkpoint read allowance](docs/qemu-walkthroughs.md#check-the-checkpoint-read-allowance)
The cancellation test checks the released reply reservation and verifies
that resume and both checkpoint reply reads are unavailable after a writable
reboot. It compares
the journal byte for byte after those requests. The recovered cancellation
case checks rejection on a read-only boot and while a goal is open, then
cancels on a writable boot and verifies the terminal record after reboot.
The storage fault cases inject write and flush errors during cancellation.
The rejected write preserves the paused journal for a retry. The flush-error
fixture recovers cancellation from the terminal record that remains readable.
A damaged terminal checksum blocks recovery even with a valid paused slot.
The test compares the damaged image after a writable boot and checks that
the intact journal recovers as cancelled.
The checkpoint status tests compare the journal after writable and read-only
queries and verify the paused, completed and cancelled states.
The reuse tests verify generations 3 and 4 after cancellation and reject
a pause without its preceding cancellation. A rejected reuse write leaves
the cancelled journal intact and a writable reboot permits a retry.
The recovered host status test queries the pending and completed guest
records on writable and read-only boots and compares the image bytes after
each status check. It resumes with the original receipt from one MCP call
and reads the saved reply with the broker offline.
The recovered host cancellation test drops one MCP reply after dispatch.
It verifies the cancelled status after reboot and confirms that the broker
journal retains the original `in_flight` reservation for the single call.
A failed shell assertion reports the command and its console output.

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
| `tls-probe` | A goal can grant a verified HTTPS GET, MCP initialization, tool discovery, or a `text.search` call through `netd`. The fixtures use OpenSSL 3 and Python with TLS 1.3 support. [HTTPS GET](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp) · [MCP initialization](docs/qemu-walkthroughs.md#initialize-mcp-over-native-https) · [MCP tool discovery](docs/qemu-walkthroughs.md#discover-the-mcp-search-tool-over-native-https) · [MCP tool call](docs/qemu-walkthroughs.md#call-the-mcp-search-tool-over-native-https) |

The Ethernet fixture checks that VirtIO interrupts wake `netd` while the
shell waits in `event`. On the silent link between replies, the hart parks
without timer re-arms or user-mode syscalls.

The HTTPS probe uses a separate 32-byte seed from VirtIO RNG for TLS. `netd`
uses the RTC-backed Unix clock to check certificate validity dates.
[Entropy walkthrough](docs/qemu-walkthroughs.md#seed-tcp-with-virtio-rng) · [Clock walkthrough](docs/qemu-walkthroughs.md#check-the-guest-unix-clock)

The `tls` walkthrough tests guest-only denial for all four native HTTPS
operations and verifies an ordinary GET on the same link. [Run the TLS fixture](docs/qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp)

User-mode faults, nonzero exits, transmit timeouts, VirtIO-net reset
requests, and missed startup, HTTPS claim or cleanup deadlines share one
`netd` restart attempt per boot. The service has 500 ms after launch to
acknowledge its initialized interface and sockets. The kernel admits
HTTPS and reports a successful restart after that acknowledgement.
The kernel reports an HTTPS timeout at the exchange deadline. An unclaimed
request triggers recovery at five seconds. An earlier goal expiry or
cancellation drops the queued request and preserves the restart allowance.
For claimed work, the goal keeps its transmit charges and `netd` gets 250 ms
to clean up its DNS and TCP state before a restart.
Restart uses an attached VirtIO-net device and fresh entropy.
The timer advances NIC reset, MAC configuration and entropy reads. When
recovery is the only pending work, the hart sleeps between polls. QEMU
verifies shell reads during recovery, fresh requests after restart and
terminal idle when recovery times out with no tasks left. Networking stays
offline after a recovery timeout, a later fault or a clean exit.
[Restart walkthrough](docs/qemu-walkthroughs.md#restart-netd-after-a-fault)

### Configure a native network profile

The builder selects static IPv4 settings and the primary HTTPS peer
through `CLV_NET_PROFILE`. Add `[https_secondary]` to approve a second peer.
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
```

Supply an on-subnet gateway when the resolver or HTTPS peer is off-subnet.
`netd` queries the resolver on UDP port 53. Its answer must include the
selected peer's `ipv4`, and the server's P-256 leaf certificate must match
that peer's `hostname` and chain directly to its CA. Hostnames are limited
to 64 bytes by the TLS verifier. A relative `ca_der` path resolves from the
profile's directory.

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

At `clsh>`, select the peer when creating a goal with
`--https-peer primary|secondary`. The default is primary. Each HTTPS
operation still requires its own goal grant.

Set `--https-tx-bytes N` on the goal to limit the Ethernet bytes sent for
all its native HTTPS and MCP exchanges. The default allowance is unlimited.
`goal budget` shows bytes sent and remaining alongside the reply budget.
`goal budget --last-closed` shows the most recently closed goal's final
balances for the current boot.

With `CLV_NET_PROFILE` unset, the image uses the default QEMU addresses
and the TLS build takes the primary CA from `CLV_TLS_CA_DER`. The routed
walkthroughs generate their own profiles and certificate files. The Linux
route walkthrough uses TAP, dnsmasq and the MCP fixture served by Uvicorn.
[Simulated gateway](docs/qemu-walkthroughs.md#call-mcp-through-an-ipv4-gateway) · [Select an HTTPS peer per goal](docs/qemu-walkthroughs.md#select-an-https-peer-per-goal) · [Linux route setup and prerequisites](docs/qemu-walkthroughs.md#call-mcp-across-a-linux-route)

## Run the QEMU host broker

The broker starts QEMU with `-nic none` and connects a dedicated VirtIO
console port. The guest submits bounded requests over that port. The broker
calls Ollama and the MCP server over host loopback and journals requests in SQLite.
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

After recording a combined run, use `--mode replay` with the journal,
recorded session and goal. A saved model decision can skip the searches or
run the local MCP search under the guest's grants and budgets. Replay then
serves the recorded host MCP result or budget refusal for a search.
[Replay a combined goal offline](docs/qemu-walkthroughs.md#replay-a-combined-goal-offline)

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
- [Repository layout](https://github.com/clavenar/specifications/blob/main/engineering/repository-layout.md) maps the native source and the planned Hosted and Virtual components.

Kernel sources live in [native/kernel](native/kernel/) and the linker script
in [native/linker](native/linker/). The kernel and [user programs](userspace/)
share [ABI definitions](crates/clv-abi/) and the programs call the kernel
through [libclv](userspace/libclv/).

## Formatting

Run the formatting checks from the Core repository root.

```sh
cargo fmt --manifest-path native/kernel/Cargo.toml --check
cargo fmt --manifest-path crates/clv-abi/Cargo.toml --check
cargo fmt --manifest-path userspace/netd/Cargo.toml --check
rustfmt --edition 2024 --check \
  userspace/libclv/lib.rs userspace/echo/main.rs userspace/grep/main.rs \
  userspace/hello/main.rs userspace/shell/main.rs
```
