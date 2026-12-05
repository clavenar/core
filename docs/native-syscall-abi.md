# Native syscall ABI

The RV64 and AMD64 kernels share the 78 calls defined by `clv-abi`, numbered
from 0 through 77. The tables use RV64 register names. The RV64 caller places
the call number in `a7`, passes up to six arguments in `a0`–`a5`, and executes
`ecall`. A nonempty input buffer must fit in one
readable mapping of the active task, including its text, data or stack. A
nonempty output buffer must fit in one writable mapping, either private data
or the stack.
[Shared call numbers](../crates/clv-abi/src/lib.rs) · [User-space wrappers](../userspace/libclv/lib.rs)

- [AMD64 calling convention](#amd64-calling-convention)
- [RV64 floating-point state](#rv64-floating-point-state)
- [Console and timer calls](#console-and-timer-calls)
- [RamFS](#ramfs)
- [Process lifecycle and launch messages](#process-lifecycle-and-launch-messages)
- [Typed requests and replies](#typed-requests-and-replies)
- [Pipes and completion events](#pipes-and-completion-events)
- [Network frame I/O](#network-frame-io)
  - [Goal-authorized HTTPS](#goal-authorized-https)
- [Goal and agent calls](#goal-and-agent-calls)
  - [Host bridge requests](#host-bridge-requests)
  - [Goal creation](#goal-creation)
  - [Goal deadlines](#goal-deadlines)
  - [Read-only goal observers](#read-only-goal-observers)
  - [Background goal monitors](#background-goal-monitors)
  - [Delegating one agent resume](#delegating-one-agent-resume)
- [Rename review and publication](#rename-review-and-publication)
  - [Delegating a rename review](#delegating-a-rename-review)
- [Goal membership and delegated authority](#goal-membership-and-delegated-authority)
  - [Local search checkpoint](#local-search-checkpoint)
  - [Host MCP search checkpoint](#host-mcp-search-checkpoint)
- [Audit records](#audit-records)
  - [Delegation audit](#delegation-audit)
  - [Egress denial audit](#egress-denial-audit)
  - [Reflex action audit](#reflex-action-audit)
  - [Reply audit](#reply-audit)
  - [Read audit](#read-audit)
  - [Replay after goal close](#replay-after-goal-close)
  - [Rename staging audit](#rename-staging-audit)
  - [Publication audit](#publication-audit)
- [Status and reply accounting](#status-and-reply-accounting)
  - [Live writable pages](#live-writable-pages)
  - [RamFS read balances](#ramfs-read-balances)
  - [Goal CPU time](#goal-cpu-time)
- [Traps and exit](#traps-and-exit)

## AMD64 calling convention

On the QEMU PC, `SYSCALL` takes the number in `rax` and six arguments in
`rdi`, `rsi`, `rdx`, `r10`, `r8` and `r9`. Results use `rax`, `rsi`,
`rdx` and `r10`. The instruction clobbers `rcx` and `r11`. The kernel
returns through `iretq`. Both CPUs use the same syscall dispatcher, scheduler,
goal budgets and RamFS. Device-backed calls require an attached platform
driver. The PC uses COM1, one-shot APIC or PIT timers, and VirtIO PCI. With
SMEP and SMAP exposed by the CPU, kernel instruction fetches stay in supervisor
pages and user buffers are accessible during validated syscall copies.
A separately linked AMD64 ELF can call `clv::supports_abi_version()` to
check whether the kernel supports the interfaces it needs.

## RV64 floating-point state

When firmware describes a boot hart with F and D and 64-bit floating-point
registers, user programs can use single- and double-precision instructions.
Each launch starts with cleared floating-point registers and `fcsr`.
The kernel preserves the full register state and `fcsr` through syscalls
and timer preemption. The QEMU check exercises two independent tasks, then
reuses a task slot and boots a CPU without the D extension.
[RISC-V floating-point context status](https://docs.riscv.org/reference/isa/priv/machine.html) · [Hart ISA description](https://www.kernel.org/doc/Documentation/devicetree/bindings/riscv/extensions.yaml)

## Console and timer calls

Call 0 with `a0 = 0x434c5641` returns the same marker in `a0` and the
running kernel's `clv-abi` major, minor and patch in `a1`, `a2` and `a3`.
This query produces no console output. `clv::running_abi_version()` checks
the marker and returns the version when the kernel supports the query.
Include the returned version when reporting kernel and SDK diagnostics.

Call 0 with `a0 = 0x434c5643` takes the requested ABI major, minor and patch in
`a1`, `a2` and `a3`. It returns the same marker in `a0`, a support flag
of zero or one in `a1` and zeros in `a2` and `a3`. The current kernel
supports its current ABI and the earlier versions listed in
`crates/clv-abi/compatible-versions.txt`. Native and Hosted release
manifests record that list, and the packaged native probe queries each
listed version. The SDK's
`clv::supports_abi_version()` also recognizes an exact match on kernels
that report their ABI version. The packaged file-grant example requests the
0.0.215 baseline. The portable Wasm example and AMD64 greeting program
request their build's ABI version. A newer kernel can run those same
binaries when it advertises that ABI.

Call 0 with `a0 = 0x434c5650` returns the same marker in `a0`, a CPU feature
mask in `a1` and zero in `a2` and `a3`. Bit 0 reports that the RV64 kernel
preserves F and D registers for the caller. Bit 1 reports that AMD64 SSE2
is enabled for the caller. Bit 2 reports that RV64 V registers and control
state are preserved on a hart with 128-bit or 256-bit vector registers.
The query is silent. The SDK exposes it as
`clv::running_cpu_features()`, which returns `None` when the marker is
unavailable. A reply with a zero mask describes an integer-only RV64 task.
[RISC-V V extension](https://docs.riscv.org/reference/isa/unpriv/v-st-ext)

Call 0 with `a0 = 0x434c5657` returns the same marker in `a0`, the maximum
file-backed Wasm module size in `a1` and the sealed stdin size limit in
`a2`, both in bytes. Bits 0–15 of `a3` hold the default fuel allowance,
bits 16–31 hold the maximum and higher bits are zero. The current kernel
returns 16,384 module bytes, 8,192 stdin bytes and a fuel word of
`0x3fff0400` for the packaged worker. The query is silent. The SDK
exposes it as `clv::wasm::running_limits()` and returns `None` if the
running kernel lacks the marker.

Call 0 with `a0 = 0x434c564d` returns the same marker in `a0`, the decoded
instruction limit in `a1`, the logical linear memory limit in 64 KiB pages
in `a2` and the live memory capacity in bytes in `a3`. The packaged
worker currently returns `1024`, `32` and `8192`. Its sparse backing has
256 live 32-byte chunks. The silent query is available through
`clv::wasm::running_interpreter_limits()`.

Call 0 with `a0 = 0x434c5654` returns the same marker in `a0`.
The four low bytes of `a1` carry the import, function, type and local
limits from least to most significant. The three low bytes of `a2` carry
the operand, nested control block and call frame limits. Remaining bits
and `a3` are zero. The SDK exposes the silent query as
`clv::wasm::running_module_limits()`. ABI 0.0.231 reports 20 imports,
32 functions, 16 types, 24 declared locals, 12 operands, 16 nested control
blocks and four call frames.

Call 0 with `a0 = 0x434c5649` and a zero-based import index in `a1` returns
the same marker in `a0`. Registers `a1` through `a3` carry 24 bytes of the
ASCII name in little-endian order, with zero padding. The inventory has up
to 64 names in lexical order. An index outside it returns three zero words.
`clv::wasm::running_command_import()` returns `None` at the end of the list
or on kernels that lack the query. These names describe the imports the
command parser recognizes. Each call remains subject to the worker's bounded
WASI profile and granted capabilities.

ABI 0.0.232 adds a SHA-256 comparison to call 0 at `a0 = 0x434c5644`.
Pass the import JSON address and byte count in `a1` and `a2`, and the
address of the 32-byte approval in `a3`. The kernel returns the marker in
`a0` and a match bit in `a1`. The other result words are zero. The
comparison accepts at most 543 bytes and an unreadable or empty buffer
returns a clear match bit.

ABI 0.0.234 adds call 0 selector `0x434c5648` to hash the same bounded
list. Here `a3` points to a writable 32-byte destination. The kernel
returns the marker in `a0` and 1 in `a1` after copying the digest.
`clv::wasm::hash_wasi_import_list()` returns `None` when the kernel
cannot hash the supplied bytes or lacks the query.

The metered command request uses the extended header for an import
approval at any valid fuel limit. Option bit 0 puts the 32-byte digest
after the optional module and stdin fields and before the command
arguments. The worker compares the SHA-256 of the sorted JSON import
array, including its trailing newline, before invoking the WASI command.

Extended option bit 1 selects inspection. The request names a WASI
command with empty arguments and no stdin binding, stdout capture or
import approval. The worker validates the module and replies with the
import digest without invoking its entry point. The `WasiImportDigest`
reply tag is 27 and its payload is exactly 32 bytes.

ABI 0.0.238 uses extended option bit 2 to select a read-only `newc`
archive for tag 30 and command entry. The existing WASI input path and
optional digest identify the archive. The worker exposes up to four root
files and the launch audit reports `files=bound`, with the expected digest
and verified byte count when supplied.

Call 0 with `a0 = 0x434c5647` returns the same marker in `a0`, a bitmap
of goal creation request layouts in `a1`, a bitmap of accepted egress policies
in `a2` and the largest request size in bytes in `a3`. Layout version
`n` occupies bit `n - 1`. Each egress policy occupies the bit at its
numeric value. The current kernel returns `0x3fff`, `0x3f` and `304`.
This query is silent on kernels that implement it. The SDK exposes it as
`clv::goal::running_create_support()`. The wrapper returns `None` if an
older kernel replies with the ordinary probe result. A reply with this
marker must report at least 88 bytes and a multiple of eight bytes.
Native release manifests record both bitmaps and the maximum request size.
The paired verifier runs the packaged probe on RV64 TCG, AMD64 TCG and
AMD64 KVM and compares its result with the approved manifests.

For other input values, call 0 returns 42 in `a0`. It prints
`task N user probe` for ordinary callers and returns silently for guest-only
members. Call 3 returns 1 in `a0` once the calling task has received a timer
interrupt and 0 until then. The hello program stores its task ID on its stack
before waiting for the interrupt. It checks that value and its saved
registers after resuming.

Call 2 writes to the console. It takes a user source address in `a0` and a byte
count in `a1`. The kernel accepts up to 256 bytes, copies the full range before
writing, and returns the byte count in `a0`. An empty write returns 0. An
oversized write or an unreadable range returns -1 without output.
The `libclv` print helper and the shell use the same limit. A delegation
audit row fits in one write and stays together when another task prints
to the console.

For live members of a guest-only goal, call 2 records a `console-write`
denial and returns -1 before copying the buffer or writing to the UART,
including for empty writes. The kernel omits switch traces involving those
launches and redacts exit status and trap registers in automatic logs. The
trusted shell uses
`wait --show-protected` to collect the completion detail and
`recv --show-protected` to display the reply. [Egress denial audit](#egress-denial-audit) · [Serial output walkthrough](qemu-walkthroughs.md#restrict-direct-serial-output)

Call 4 lets the boot shell read the UART. It takes a mode in `a0` and returns
one byte in `a0` when input is ready. Mode 0 polls and returns -1 on an empty
queue. Mode 1 (`READ_CONSOLE_WAIT`) waits when the queue is empty. A UART
receive interrupt wakes the shell to retry the saved call. The handler
leaves queued bytes in the UART for the shell to read. An invalid mode or a
caller other than the boot shell receives -1 before the kernel accesses the
UART. Workloads receive stdin through their launch pipes.
[Wait for UART input at the shell](qemu-walkthroughs.md#wait-for-uart-input-at-the-shell) · [Pipes and completion events](#pipes-and-completion-events)

## RamFS

`mkdir /notes` creates a directory, and `cd /notes` enters it. Use `pwd` to
print the current directory and `ls` to list it. Use `ls /` to list the root
or `ls <path>` to list another directory. In `/notes`, `write todo.txt hello`
creates or replaces a file with one line of text, `cat todo.txt` reads it, and
`rm todo.txt` removes it. Use `cd ..` to go up one directory and `rmdir notes`
to remove the empty directory. Use `exit` to stop the shell.

RamFS starts with read-only `/hello.txt`, `/about.txt` and the protected
`/guest-only.txt` fixture. It holds up to four directories besides the root
and four writable files of 256 bytes each.
Ordinary writes, unlinks and directory changes live for one boot. A durable
rename journal can restore one or two writable files. In the shell, absolute
paths start at `/` and relative paths start at its current directory.
Within a path, `.` keeps the directory reached so far and `..` moves to its
parent, staying at `/` when already there. Creating a file or directory
requires an existing parent. Each task can hold four live handles, each with
an independent cursor. Every open or grant receives an opaque ID unique within
the current boot. The kernel accepts that ID from the owning task until the
handle closes or the task stops.

| Call | Arguments | Result in `a0` |
| --- | --- | --- |
| 5 `open` | `a0` path address, `a1` path length up to 64 bytes, `a2` mode | Handle |
| 6 `read` | `a0` file handle, `a1` destination address, `a2` capacity, `a3` flags (bit 0 for shell opt-in, bit 1 for SHA-256 verification, bit 2 to identify verified WASI stdin), `a4` address of the 32-byte expected digest when bit 1 is set | Bytes copied, 0 at EOF, -1 for an invalid or unauthorized request, -2 when the shell must opt in, or -3 for a digest mismatch |
| 7 `readdir` | `a0` directory handle, `a1` destination address, `a2` capacity, `a3` flags | One entry name's byte count, or 0 at end |
| 8 `close` | `a0` handle | 0 |
| 9 `write` | `a0` writable handle, `a1` source address, `a2` byte count | Bytes written |
| 10 `unlink` | `a0` path address, `a1` path length up to 64 bytes | 0 |
| 11 `mkdir` | `a0` path address, `a1` path length up to 64 bytes | 0 |
| 12 `chdir` | `a0` path address, `a1` path length up to 64 bytes | 0 |
| 13 `getcwd` | `a0` destination address, `a1` capacity | Absolute path's byte count |
| 14 `rmdir` | `a0` path address, `a1` path length up to 64 bytes | 0 |
| 17 `open_at` | `a0` directory handle, `a1` path address, `a2` path length up to 64 bytes | Read-only handle |

Open mode 0 opens a path for reading. Modes 1 through 5 return read/write
handles, creating a file if absent and truncating it otherwise. Mode 1
selects an ordinary file. Modes 2–5 select guest-only, Confidential,
Secret and Internal files respectively and require the boot shell. ABI
0.0.258 introduces mode 3, 0.0.259 introduces mode 4 and 0.0.260
introduces mode 5. A write mode that
differs from an existing file's policy returns -1 before truncating it.
For protected writes, the shell echoes the command and path and accepts
the payload silently.
[Create a guest-only file](qemu-walkthroughs.md#create-a-guest-only-ramfs-file) · [Classify a Native goal as Confidential](qemu-walkthroughs.md#classify-a-native-goal-as-confidential)

Call 6 with bit 1 set compares the expected digest with all remaining
bytes at the file cursor before copying. The whole range must fit the
destination. The usual file policy, read scope and budgets apply before
the digest comparison. A mismatch leaves the destination, cursor and
byte balances unchanged. Rust callers can use `clv::fs::read_verified`.
Bit 2 of `a3` classifies a verified read as sealed WASI input. It requires
bit 1 and an expected hash matching the current launch's input pin. The
successful read updates the launch audit with the delivered byte count.

Call 7 includes Internal names for members of live Internal, guest-only,
Confidential and Secret goals. Guest-only names require a live guest-only,
Confidential or Secret goal. Confidential names require a live Confidential
or Secret goal. Secret names require a live Secret goal. Use
`a3=0` for the standard listing. The boot shell can use `a3=1` to include
all protected filenames, as in `ls --show-protected`. Calls 5 and 17
check the same policy before allocating a handle for a protected name.
A refused lookup returns the same error as an absent path.

Directory entries delivered to live goal members count towards their RamFS
read allowances. The goal's read scope also applies to the enumerated
directory. A denied entry leaves the directory cursor at its current position.

File calls return -1 for general errors. Paths and write input must fit in a
readable user mapping. Read destinations use writable user memory. Writes
validate and copy the entire input before changing bytes or the cursor.
Reads and directory listings advance their cursor only after a successful
copy. Directory entries contain the name bytes without a trailing newline or
NUL.

`open_at` starts from a directory handle in the calling task's handle table
and opens an existing file or directory for reading. It rejects absolute
paths and any `..` step above the starting directory.

The protection label belongs to the file. Rewrites and retained handles
after unlink preserve it. File grants, including delegation to a helper,
require a goal with the policy that can read the file. Authorized members
use the default read and are subject to the goal's read scope and budget.
An unauthorized workload read returns -1, including when `open_at`
supplied the handle. Protected files are volatile and ineligible for
reviewed rename publication or the durable RamFS tree.

The trusted Native boot loader accepts a regular newc entry at
`wasm/confidential/<basename>` as a read-only Confidential file at
`/initrd/<basename>`. A duplicate basename in either archive namespace
rejects the archive. Bundles that support these entries record
`confidential_boot_input=1` in their signed build metadata.
Core 0.11.235 accepts `wasm/secret/<basename>` for a read-only Secret
file. Its bundles record `secret_boot_input=1`.
Core 0.11.242 accepts `wasm/internal/<basename>` for a read-only
Internal file. Its bundles record `internal_boot_input=1`.

On a protected file, a default boot-shell read returns -2. The boot shell
uses `a3 = 1` to opt in, as `cat --show-protected <path>` does. Unknown
flags or flag 1 from another task return -1. A policy denial occurs before
copying bytes, charging a read budget or advancing the cursor.
[Protected RamFS input](qemu-walkthroughs.md#read-a-protected-ramfs-input)

An older durable journal can contain a writable file named
`/guest-only.txt`. The recovered file has ordinary file policy and takes
precedence while it occupies that name. The fixture appears when the
basename becomes free.

`chdir` leaves the current directory unchanged on error. `getcwd` writes the
full absolute path, up to 260 bytes, without a trailing NUL. If the destination
is too small or outside writable user memory, it returns -1 and writes nothing.

Unlink removes a writable file's name immediately. Open handles keep the
file alive until the last handle closes. A goal with a read-directory scope
requires a linked file for each read.
Recreating the path while an old handle is open uses a separate slot.
Task exit and user faults close the task's handles.

`rmdir` frees a directory slot as soon as it removes the name. Remove all
linked files and subdirectories first. A live task's working directory, an
open directory handle or an open goal's read or rename scope keeps that
directory in use. Attempts to remove `/` or a path ending in `.` or `..` return -1.

## Process lifecycle and launch messages

Call 1 takes an exit status in `a0` and removes the calling task from the
schedule. A task that exits successfully reports
`user exit status=0x0000000000000000`. With no runnable task and no pending
timer or device work, the kernel prints `all tasks exited` and idles.
Unknown call numbers return -1 in `a0`.

Call 15 (`spawn`) takes a program selector in `a0` and a launch mode in `a1`.
Selectors 0, 1, 2 and 3 choose `hello`, `echo`, `grep` and `external`,
respectively. Selector 3 requires a valid ELF supplied through QEMU's boot
payload. Mode 0 is a plain launch. Mode 1 attaches
[stdin and stdout pipes](#pipes-and-completion-events). Mode 2 takes two
open RamFS handles from the boot shell in `a2` and `a3`. Either handle can
refer to a file or directory. The child receives read-only handles in
`a1` and `a3`, grant kind 5 in `a2`, and independent cursors initially at
zero. Mode 3 takes one to four open RamFS handles in order in `a2` through
`a5`. Fill unused trailing registers with `NO_RAMFS_HANDLE` (all bits set).
The child receives its first handle in `a1`, grant kind 6 in `a2`, and the
count in `a3`. Its handles have consecutive IDs in the supplied order.
The `clv::startup_read_handles` helper decodes that range. The IDs remain
local to the child and become invalid individually on close. A list of
four fills the child's RamFS table. The child can close a handle to make
room for an `open_at` result. Mode 4 uses the same handle list and also
attaches stdin and stdout pipes. The child uses `PIPE_SELF` (0) for its
endpoints. The parent uses the returned launch handle.

The grant modes validate every source before allocating read-only child
handles with independent cursors. They reject protected and goal-scoped
sources. Modes 0 and 1 start with an empty RamFS handle table. All five
modes start without a working directory. The call returns
a fresh, nonzero child handle in `a0` when the task is ready to run and -1 if
the selector or mode is unknown, the image is unavailable, or the slot is
occupied. Child
launches, goals and agents draw distinct handles from one boot-wide sequence.
RamFS allocates its handles independently.

Run `run external --read-pair /input.txt /workspace` in the boot shell
to pass a file handle and a confined directory handle to an ELF that
expects grant kind 5. The program can use the second handle with `open_at`.
Use `run external --read-handles /input.txt /workspace /settings.txt` for
an ELF that expects grant kind 6.
`ask --stdio external --read-handles /input.txt /settings.txt` starts
such an ELF and copies its stdout to the console. Append
`-- 'one literal'` to send up to 32 bytes before stdin closes.

Call 16 (`wait`) takes the child handle in `a0` and flags in `a1` (0 for
default or 1 to collect protected detail). On collection, `a0` contains the
result kind, `a1` holds the full exit status for exit (0) or fault cause for
fault (1), and `a2` is zero. For cancellation (2), `a1` contains the
kernel-supplied reason. `clv::wait` exposes the typed reason and `clsh`
displays it on the cancellation line.

| `a1` | Cause | Shell suffix |
| --- | --- | --- |
| 0 | Unspecified | Plain `cancelled` line |
| 1 | Shared helper CPU allowance exhausted | `reason=helper-cpu-budget` |
| 2 | Owner cancelled the goal | `reason=requested` |
| 3 | Goal deadline expired | `reason=deadline` |
| 4 | Whole-goal CPU allowance exhausted | `reason=cpu-budget` |

A whole-goal stop attaches its reason to every live member it cancels.
When both CPU allowances expire on the same trap, the whole-goal stop
records reason 4 on the affected members.

For a guest-only launch owned by the shell, a default wait reports the exit
or fault kind in `a0`, zero in `a1` and 1 in `a2`. The completion stays
queued after this summary and after goal close. The shell passes flag 1 to
collect it once. A default wait collects cancellation and its reason for a
guest-only launch. An agent waiting for its own helper within the goal receives
the full result. The shell can collect a retained cancellation once after close.

The call returns -1 in `a0` for an invalid handle, invalid flags, a caller
other than the launch parent or an already collected result. A parent can
wait for an agent that is itself waiting on a helper.

The boot shell can block on its own suspended child while the child is a
live member of a goal with a pending wall deadline. If no task can run,
the kernel waits for the RV64 timer. Expiry cancels the child and wakes the
shell, which retries the same `wait` call and collects reason 3. Other waits
on suspended children return -1.

Call 18 (`spawn_at`) takes a program selector in `a0` and a directory handle
from the caller in `a1`. It returns a child handle on success and -1 on error.
The child receives its own directory handle in `a1` and a grant kind of 1 in
`a2`. Launches without a grant set `a2` to 0.

Call 19 (`message_send`) takes a user source address in `a0` and a length from
1 to 64 bytes in `a1`. A launched child can queue one message for its
live parent. The call returns the byte count on success and -1 on error. A
send to a full mailbox preserves its queued message.

Call 20 (`message_recv`) takes a writable user destination in `a0` and its
nonzero capacity in `a1`. The launch parent passes a child handle in `a2` to
receive a reply.
A launched child passes 0 in `a2` to receive its request. The result gives
the byte count in `a0` and the sender's task ID in `a1`. An empty reply mailbox
blocks while the selected child runs. Other empty reads return 0 in both
registers. An invalid handle or an invalid or undersized buffer returns -1
and preserves any queued message.

Call 21 (`spawn_with_message`) takes a program selector in `a0`, a user
address in `a1`, and a length from 1 to 64 bytes in `a2`. It copies the request
before making the child runnable and returns a child handle on success or
-1 on error.
The child starts with the same empty RamFS state as `spawn`. This call
assigns request kind `Echo`. Exit or fault discards any unread request.

Call 22 (`spawn_at_with_message`) takes a program selector in `a0`, a
directory handle in `a1`, a user request address in `a2`, and a length
from 1 to 64 bytes in `a3`. It validates the grant and copies the request
before scheduling the child. It returns a child handle on success or -1 on
error.

This call assigns request kind `ReadFile` to `hello` and `Echo` to `echo`,
matching the original behavior of each program.

Call 23 (`spawn_with_file`) takes a program selector in `a0` and an open
regular file handle owned by the shell in `a1`. It returns a child handle on
success or -1 on error. The child starts with no working directory. Its sole
RamFS handle arrives in `a1`, with grant kind 2 in `a2`. The handle is
read-only even if the parent opened the file for writing. Its cursor starts
at byte zero. Closing the parent's handle or unlinking the name leaves the
child's handle valid. Writes, directory-relative opens through the file
handle, and ordinary path lookups by this child return -1.

## Typed requests and replies

Call 24 (`spawn_request`) takes a program selector in `a0`, request kind in
`a1`, user payload address in `a2`, byte count in `a3`, and an optional
directory handle in `a4`. Use `NO_DIRECTORY_GRANT` (`usize::MAX`) for a
launch without a grant. Handle 0 is valid. The kernel accepts `Echo` (1) and
`ReadFile` (2) with 1 to 64 payload bytes, and `Argument` (3) with 0 to 64.
It copies the payload and records the caller's task ID before the child
runs. Success returns a fresh child
handle. Invalid arguments or a busy child slot return -1.

Call 25 (`request_recv`) lets a launched child receive its request into the
writable user buffer in `a0` with nonzero capacity in `a1`. It returns the
byte count in `a0`, the sender's task ID in `a1`, and the request kind in
`a2`. An empty mailbox returns zero in all three registers. A bad buffer,
insufficient capacity, or a caller without a child launch returns -1 in
`a0`. A failed copy preserves the pending request. Calls 20 and 25 consume
the same request once.

Call 26 (`reply_send`) takes a user payload address in `a0`, length in
`a1`, and reply kind in `a2`. A launched child can queue one reply for
its live parent. The kernel records the sending task's ID. The call returns the
payload length on success. For an empty payload it ignores the address and
returns 0. Invalid arguments or a full mailbox return -1 and preserve any
queued reply.

| Reply kind | Payload | Meaning in the boot programs |
| --- | --- | --- |
| 1 `Echo` | 1–64 bytes | Literal bytes or the child's ready message |
| 2 `FileData` | 0–64 bytes | File contents, including an empty file |
| 3 `Denied` | Empty | `hello` received a read request without a directory grant |
| 4 `ReadFailed` | Empty | The program could not read its input or serve the request |
| 5 `Matches` | 0–64 bytes | All selected lines, or zero bytes for no matches |
| 6 `ResultTooLarge` | Empty | The matched lines exceed the reply capacity |
| 7 `DelegationFailed` | Empty | The agent could not start the requested helper |
| 8 `GoalObservation` | 64 bytes | Kernel snapshot requested by the observer through call 68. Call 26 rejects this tag. |
| 9 `AgentResumed` | 32 bytes | Kernel receipt for a supervisor's successful call 70. Call 26 rejects this tag. |
| 10 `RenameReviewed` | 40 bytes | Kernel receipt for a passing or blocked delegated review through call 75. Call 26 rejects this tag. |
| 11 `HostPlanFailed` | 1 byte | Reason the agent could not obtain an approved host plan. |
| 12 `HostToolFailed` | 1 byte | Reason the agent could not obtain a host tool result. |
| 13 `PublicationObserved` | 64 bytes | Kernel publication snapshot requested by the monitor through call 68. Call 26 rejects this tag. |
| 14 `DenialAlert` | 40 bytes | First [denial](#denial-watch-lifecycle) matching the bound `echo` monitor's trigger, followed by the armed action code. Call 26 requires the exact kernel-supplied event and action. |
| 15 `HttpsFailed` | 1 byte | Failure status for the [goal-authorized HTTPS probe](#goal-authorized-https). |
| 16 `McpInitFailed` | 1 byte | Failure status for [native MCP initialization](#goal-authorized-https). |
| 17 `McpListFailed` | 1 byte | Failure status for [native MCP tool discovery](#goal-authorized-https). |
| 18 `McpCallFailed` | 1 byte | Failure status for the [native MCP search call](#goal-authorized-https). |
| 19 `WasmValue` | 4 bytes | WebAssembly function result as a signed little-endian `i32`. |
| 20 `WasmRejected` | Empty | The worker rejected the supplied module. |
| 21 `WasmTrapped` | Empty | The module trapped during memory initialization or evaluation. |
| 22 `WasmFuelExhausted` | Empty | A WebAssembly evaluation exhausted its instruction allowance. |
| 23 `WasmOutput` | 4–64 bytes | Signed little-endian `i32` result followed by captured WASI stdout. |
| 24 `WasmDigestMismatch` | Empty | The authorized file's bytes differ from the expected module SHA-256. |
| 25 `WasmInputFailed` | Empty | The WASI stdin file could not be read within the grant, read balance or size limit. |
| 26 `WasiExited` | 4–64 bytes | Unsigned little-endian 32-bit WASI command status followed by captured stdout. |
| 27 `WasiImportDigest` | 32 bytes | SHA-256 of the sorted JSON list of declared WASI imports and its trailing newline. |
| 28 `McpReadFailed` | 1 byte | Failure status for the [native MCP resource read](#goal-authorized-https). |
| 29 `NativeModelPlan` | 5 bytes | One action byte, then two little-endian `u16` values for prompt and generated tokens. Actions 1 and 3 select search and skip. |
| 30 `NativeModelPlanFailed` | 1 byte | HTTPS status for a failed [native model plan](#native-https-model-plan). |

For `ReadFile`, `hello` and the external Rust example open the requested path
through their directory grants using `open_at`. They exit with status 0
after a successful reply or status 1 if the request or send fails. [External
Rust example](qemu-walkthroughs.md#build-a-rust-program-with-libclv)

For a child reply, call 27 (`reply_recv`) takes a writable user destination
in `a0`, its capacity in `a1`, and a child handle owned by the caller in `a2`.
It waits for a reply or child completion. On delivery it returns the byte
count in `a0`, the kernel-recorded
sender in `a1`, and the child's reply kind in `a2`. A zero-capacity buffer
can receive a zero-byte reply. During suspension or after completion an empty
mailbox returns zero in all three registers. An invalid handle, invalid buffer
or insufficient capacity returns -1 and leaves the reply available for retry.
The shell uses the reply kind to display the result and collects exit status
separately with `wait`.

Mode 0 in `a3` is the default. Mode 2 (`RECV_SHOW_PROTECTED`) explicitly
authorizes the boot shell to receive a guest-only child's reply. The
kernel records the policy on the launch, so it applies after the child
exits and after the goal closes. A pending protected reply gives the shell
-2 in mode 0 and -1 through legacy call 20. Either denial leaves the reply
queued and returns before copying bytes. A helper's parent inside the goal
uses mode 0. [Guest-only reply walkthrough](qemu-walkthroughs.md#create-a-guest-only-ramfs-file)

Calls 20 and 27 consume the same reply once. Call 20 returns `Echo` bytes
verbatim. For `FileData` it returns the legacy status byte 0 followed by up
to 63 data bytes. `Denied` and `ReadFailed` return the single status byte 1.
`Matches` returns the selected bytes and `ResultTooLarge` an empty payload.
Use call 27 to distinguish their tags. In the other direction, call 27 reads
a legacy call 19 message as `Echo`. For a `ReadFile`
request or single-file grant it recognizes the original file format, mapping
status 0 to `FileData` and a lone status byte 1 to `ReadFailed`.

## Pipes and completion events

Call 15 in mode 1 gives the shell and its child two pipes identified by the
new launch handle. The child starts with zero in `a1` and `a2` and receives
that handle in `a3`. The parent writes the child's stdin and reads its
stdout. The child reads stdin and writes stdout. Each peer can close its
endpoint of either stream independently.

Call 60 in mode 1 or 2 attaches the same two pipes to a registered helper.
The calling agent or shell owns the parent endpoints. The helper receives
its file handle in `a1`, file kind 2 in `a2` and the pipe handle in `a3`.
In a guest-only goal, only the agent can invoke either stream mode. An
otherwise valid shell request fails before helper admission or reply
reservation and records `guest-only-stream` in the delegation audit.

Call 28 (`spawn_with_file_pipe`) takes the program selector in `a0` and the
shell's regular file handle in `a1`. The kernel grants the child an independent
read-only file handle using the same rules as call 23. It also creates a
stdout pipe. At startup the child gets its file in `a1`, grant kind 2 in
`a2` and the stdout handle in `a3`. The parent uses the returned launch
handle to read stdout.

| Call | Arguments | Result in `a0` |
| --- | --- | --- |
| 29 `pipe_read` | `a0` launch handle, `a1` writable user destination, `a2` capacity | Bytes read in order, or 0 at EOF |
| 30 `pipe_write` | `a0` launch handle, `a1` user source, `a2` length | Bytes accepted, possibly a prefix |
| 31 `pipe_close` | `a0` launch handle, `a1` stream (0 stdout or 1 stdin) | 0 after closing the caller's endpoint |

A child can use `PIPE_SELF` in `a0` to address its own endpoints. Pipe
waits, peer wakeups and output accounting use the child's launch handle.

Each pipe holds 32 bytes. A nonempty write can sleep while the pipe is full.
A nonempty read can sleep while it is empty and the writer is open. Both
wake when the peer makes progress or closes its endpoint. If the peer is
already blocked on pipe I/O for this launch, a second operation that would
block returns -1 so its caller can service the other stream. Each transfer
validates the full user buffer before moving bytes. Zero-length I/O on a
connected endpoint returns 0 immediately. An invalid handle, caller, buffer
or stream selection returns -1. An unavailable stream also returns -1.
Call 29 refuses a shell read of stdout from a guest-only launch before
copying or draining the pipe. It checks the launch's retained policy even
after the goal closes.

For a goal member's stdout, the kernel checks the available pipe prefix
against the member's reply reservation before making the bytes readable.
An oversized prefix returns -1 and queues no bytes from that write.
Waits and stdin writes leave the reply reservation untouched.

Closing the writer preserves buffered bytes for the reader. Once drained,
further reads return EOF. Closing the reader discards unread bytes and wakes
a blocked writer, which retries and returns -1. Stopping either task closes
its endpoints. If the parent waits for a result or reply while the child
needs pipe I/O, the wait or receive returns -1 so the parent can service
the stream. A queued reply or completed status can still be collected.
A successful relaunch invalidates the previous launch handle and its pipes.

Call 32 (`event_wait`) takes no arguments. Only the shell can collect events.
It receives the oldest pending completion's launch handle in `a0` and its
kind in `a1` (0 for exit, 1 for fault, 2 for cancellation). While the shell
is alive, the kernel records one notification per completed shell-owned launch,
up to five at a time. Agent-launched helpers deliver replies and wait results
to their agent. The boot greeting has no parent launch and produces no event.
Other callers receive -1 in `a0`.

With an empty queue, the call sleeps while a shell-owned child can make
progress or a suspended shell-owned goal member has a pending deadline. If
no task can run in the latter case, the kernel waits on the RV64 timer.
Expiry queues the child's cancellation event and wakes the shell.
The call returns zero in both registers when there are no outstanding
children or all of them are suspended without a pending deadline, waiting
for a goal to finish or blocked on the shell for pipe I/O. The shell can
resume an agent, drain or close a pipe, and retry. Reading an
event preserves the child's reply, buffered pipe data and wait result.
Collecting any of those first also leaves the event available. A successful
relaunch discards the previous handle's unread event. A failed launch preserves it.

## Network frame I/O

Call 77, `net_frame`, restricts frame I/O and the Unix clock to the
dedicated `netd` boot slot.
When a modern VirtIO-net device initializes successfully, that slot starts
`netd` with the six MAC octets in the low 48 bits of `a1`, in little-endian
order. Since kernel 0.0.89 it also passes the 64-bit smoltcp seed in
`a2`, assembled in little-endian order from VirtIO RNG bytes. Zero is the
prototype fallback when the entropy device is absent or the read fails.
Since 0.0.90, `a3` holds the signed nanosecond offset from the guest
monotonic clock to Unix time. The bit pattern `0x8000000000000000` marks
an unavailable offset. `netd` adds the offset to a monotonic timestamp
with checked arithmetic to obtain Unix nanoseconds.
Since 0.0.91, bit 48 of the startup `a1` marks a complete 32-byte
cryptographic seed. When the bit is set, `a4`–`a7` hold its four
little-endian words in order. The `http-probe` and `tls-probe` builds
request this seed separately from the transport seed.
Since 0.1.43, bit 49 of `a1` marks a restart. The boot-time HTTP probe
uses this flag to run once. The restart reads fresh entropy and rebuilds
the VirtIO-net queues after an acknowledged reset. The kernel retains
the MMIO and DMA mappings in supervisor memory.
Since 0.1.44, a user-mode fault and a nonzero exit with an attached NIC
share one restart attempt per boot. A clean exit or a retired NIC leaves
networking offline.
During recovery, the timer checks NIC and RNG reset acknowledgements and
retries unstable MAC configuration reads. Since 0.2.8, the VirtIO RNG
receive interrupt advances seed reads. A single 500 ms deadline bounds RNG
reset and seed collection. Recovery starts `netd` with a fresh transport
seed and startup frame. If recovery fails, networking stays offline for
the rest of the boot. The kernel disarms the timer when no wake source remains.
Since 0.1.47, a VirtIO-net transmit completion timeout shares the same
restart attempt. Since 0.1.48, the `DEVICE_NEEDS_RESET` status bit also
triggers bounded recovery. An interrupted HTTPS exchange reports
unavailable or its recorded frame-budget failure. The kernel retains
charges for frames transmitted or delivered to the service.
Since 0.1.50, operation 7 acknowledges startup after `netd` initializes
its interface and sockets. Only the starting `netd` task with an attached
NIC can acknowledge, and it has 500 ms after launch. HTTPS submissions
return unavailable before grant consumption until startup completes.
The kernel logs `netd restarted` when the replacement acknowledges.
A missed startup deadline uses the shared restart allowance.

| Operation in `a0` | Stack buffer in `a1` | Size in `a2` | Deadline in `a3` | Result in `a0` | Result in `a1` |
| --- | --- | --- | --- | --- | --- |
| 0 receive | Writable destination | 1,514-byte capacity | Absolute guest monotonic nanoseconds, or 0 to wait for a frame | Actual frame length, or 0 on deadline or queued HTTPS work | Current guest monotonic nanoseconds |
| 1 transmit | Readable source | Frame length from 14 through 1,514 bytes | Unused | Length accepted into the transmit queue | Unspecified |
| 2 read Unix time | Unused | Unused | Unused | Current Unix seconds, or -1 if the clock is unavailable | Unspecified |
| 7 acknowledge startup | Unused | Unused | Unused | 0 on acceptance or -1 on rejection | Unspecified |

Frame operations use Ethernet bytes without a VirtIO header or FCS. An empty
receive queue or a busy transmitter parks the service until a VirtIO interrupt
signals readiness or the applicable deadline elapses. When no task can run,
the hart waits for a local interrupt. The service retries the saved frame call
with its original buffer pointer. A scoped receive at the HTTPS deadline
returns zero before reading the receive queue. An unscoped
receive also returns zero if HTTPS work is queued so `netd` can claim it.
Otherwise, the receive checks for a ready frame before the deadline in `a3`.
Every successful receive, including a zero-length result, puts the current
time in `a1`.

Invalid arguments, ordinary callers and unavailable devices return -1.
A queue failure stops the device path and wakes a pending service call with
an error. An outstanding transmit sets a 500 ms timer deadline. A transmit
completion timeout or a device reset request stops `netd` and invokes bounded
recovery. The NIC interrupt is enabled again when the replacement starts.
Since kernel 0.0.92, operation 2 reads the RTC-backed clock without accessing
the network queues. It derives Unix seconds from the current monotonic time
and the boot offset. Only `netd` can call it.
[QEMU walkthrough](qemu-walkthroughs.md#exchange-an-ethernet-frame-over-virtio-net)

### Goal-authorized HTTPS

On a `tls-probe` build, policy bits 8–11 independently grant one
HTTPS GET probe, MCP initialization, MCP tool discovery, or MCP tool call,
respectively. Bit 22 grants one MCP resource read on a peer that pins a resource
URI. Bit 23 grants one native model plan on a peer that pins an Ollama
model. The GET and MCP use the selected peer's configured paths,
which default to `/probe` and `/mcp`. A goal selects one configured peer
for all its HTTPS grants. Bits 12, 16 and 21 of the [goal policy](#goal-creation) encode
the selection. The default profile configures the primary peer at
`probe.clavenar.test:8443` with address `192.0.2.3`.
[Network profile](../README.md#configure-a-native-network-profile)

`goal status --https` prints a SHA-256 peer policy fingerprint when the
selected peer is available in a TLS build. It covers the generated network
configuration, peer selector, IPv4 address, bearer requirement, timeout,
default probe body and the selected peer's DER trust anchor. The build hashes
the staged certificate bytes and excludes the configured path to that file.

For a guest-only goal, submit returns status 10 before grant consumption
or queueing an exchange.
Admission consumes the operation's grant and binds the operation and peer
to the calling agent's live goal and boot-unique child launch. The GET uses the launch handle
as its request ID. Each MCP and model operation receives a fresh request ID for the
whole exchange. The deadline is the earlier of the peer's configured
timeout from admission and the goal deadline. The default timeout is
five seconds.

| Operation in `a0` | Caller and arguments | Result |
| --- | --- | --- |
| 3 submit | Live goal agent, operation selector in `a1` (0 for GET, 1 for MCP initialization, 2 for MCP tool discovery, 3 for MCP tool call, 4 for MCP resource read, 5 for model plan) | Request ID in `a0`, or -1 with the denial, timeout or availability status in `a1` |
| 4 collect result | Submitting agent, request ID in `a1`, flags in `a4` (bit 0 waits, bit 1 requests GET or MCP discovery text). For a result, writable user destination in `a2` and capacity in `a3`. | Final status in `a0` and copied length in `a1` when returning a result. A pending poll returns 0. An invalid mode, request or result buffer returns -1. |
| 5 take | `netd`, with optional stack destination in `a1` and capacity 128 in `a2` for the one-use bearer token | 0 while idle, or request ID in `a0`, packed peer and IPv4 in `a1`, absolute deadline in nanoseconds in `a2` and operation selector in `a3` |
| 6 complete | `netd`, request ID in `a1` and service status in `a2`. For a successful GET, MCP discovery with a configured name, MCP call, resource read or model plan, user source in `a3` and length in `a4`. | 0 with the recorded final status in `a1`, or -1 for an invalid status, result buffer or stale request |
| 8 set MCP token | Boot shell, ready goal handle in `a1`, user source in `a2` and token length in `a3` | 0 on success or -1 for an invalid token, caller or goal |

The HTTPS probe supplies the verified GET body to requesting callers.
The body must match the configured `https_body` or pass the peer's
bounded plain-text response policy.
Native HTTP requests select identity content encoding. A successful
response may omit `Content-Encoding` or send a single `identity` value.
The existing GET modes 0 and 1 still collect status alone. The boot
agent queues the text as an ordinary reply under the goal reply budget.

A peer with a non-default `mcp_tool` supplies its approved name and a
trailing newline on successful discovery. The default `text.search`
profile supplies status alone. The boot agent sends either name through
its ordinary reply budget.

#### Native HTTPS model plan

The grant authorizes one status check and one fixed planning request to
the selected peer. `netd` sends the chat request only if the peer reports
that cloud processing is disabled. The request names the build-approved
model and caps the prompt and generation at 2,048 and 32 tokens.
The response must name that model, contain a completed search or skip
decision and report token usage within those limits. The five-byte reply
uses the goal's reply allowance and its digest is retained in the HTTPS
result audit when it fits the caller's reply reservation. A smaller
reservation retains the network outcome and model token accounting.
[Native model walkthrough](qemu-walkthroughs.md#ask-for-a-native-model-plan)

Admission reserves the full [model token allowance](#native-model-token-balance).
The byte reply allowance is accounted for separately.

Operation 8 requires an MCP grant and an egress-enabled goal. The token can
contain up to 128 ASCII bearer-token bytes. A successful MCP submission
consumes the goal's token and binds it to the queued exchange. Claim
copies it into the service's empty stack buffer. A claim with an invalid
token destination stays unclaimed. Cancellation or timeout clears a
queued token. The GET probe leaves it in the goal until an MCP submission,
goal cancellation or close.
After a token-bearing exchange, the service clears its buffered HTTP
response and temporary result. Any validated result is handed to the
kernel before the result buffer is cleared.

HTTPS status values are 1 complete, 2 grant denied, 3 unavailable, 4 timed
out, 5 DNS failure, 6 destination denied, 7 TLS failure, 8 invalid
response, 9 transmit budget exhausted, 10 guest-only egress denied,
11 MCP session expired, 12 authentication required, 13 receive budget
exhausted, 14 rate limited, 15 redirect denied, 16 MCP tool failed,
17 MCP RPC error, 18 MCP input required, 19 MCP catalog page limit,
20 forbidden by peer, 21 local search required and 22 file grant revoked.
Status 11 means
the authenticated peer returned HTTP 404 to a POST carrying a negotiated
MCP session ID.
Status 12 means authentication is required. A build profile can
require a bearer token before submitting an MCP operation, or an
authenticated peer can return HTTP 401 with a nonempty
`WWW-Authenticate` header. Both end the request. The local check leaves
the operation's grant available and sends zero frames.
[HTTP 401](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2)

An authenticated HTTP 403 returns status 20 and ends either the HTTPS GET
or the MCP operation. The agent receives the status without the peer's
response body.

An `organize-file@5` MCP call returns status 21 before consuming its grant
if the same agent launch has yet to complete a matching local MCP search
on the current version of its exact rename-and-helper source.
Revoking that source grant stops any pending exchange with status 22 and
revokes its frame access. The exchange retains charges for frames already
sent or received, and the consumed call grant stays spent.

An authenticated HTTP 429 response returns status 14 and ends the
operation. A later request requires another grant.
[HTTP 429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)

An authenticated HTTP 300, 301, 302, 303, 307 or 308 ends the
operation with status 15. The configured peer and request path define
the operation's destination authority. [HTTP redirection](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4)

A matching MCP search result with `isError: true` and an array of content
returns status 16. The agent receives the one-byte status. A successful
tool result supplies its text through the ordinary reply path.
[MCP 2025-11-25 tool errors](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling) · [MCP 2026-07-28 tool errors](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

A matching JSON-RPC error returns status 17 during setup, discovery or
invocation. The bounded reply must carry the request ID, an integer
error code and a string message. The agent receives the one-byte status.
[JSON-RPC response object](https://www.jsonrpc.org/specification#response_object)

A matching per-request MCP tool call or resource read can end with status 18 if the peer
returns an `input_required` result with an input-request object or
continuation state. The operation ends with that status.
[MCP multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)

Discovery returns status 19 when another catalog page would exceed the
selected peer's build-approved page limit. The limit applies per
discovery attempt and defaults to three.
[MCP tool discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#listing-tools)

Since 0.1.49, the kernel records a timeout at the exchange deadline even
if `netd` has yet to complete it. An earlier goal deadline still cancels
the goal. Since 0.1.51, a request that stays queued to its exchange
deadline reports timeout and triggers bounded `netd` recovery. Operation 5
refuses an expired claim. Cancelling a still-queued request before its
deadline drops it and preserves the restart allowance.

An expired or cancelled exchange that `netd` started gives the
service 250 ms to discard its DNS and TCP state. A matching completion
call acknowledges cleanup and returns the recorded failure status. For
a cancelled launch, it returns -1. The kernel discards any result bytes
supplied with a cleanup acknowledgement.
New submissions return unavailable during cleanup, even if the caller
has already collected its timeout or closed the goal. If `netd` misses its
cleanup deadline, the kernel uses the shared bounded restart path.
Since kernel 0.2.5, mode 1 parks the submitting agent while its request is
pending. Service completion, exchange timeout or service failure wakes the
agent to retry the saved call. Both modes consume a terminal result once.
The kernel stages up to 64 bytes for a successful MCP call. `netd` accepts
a single UTF-8 line, including an optional final newline. An invalid
destination leaves the result available for retry. Goal cancellation stops
the waiting launch and revokes its request.

Stopping `netd` preserves any recorded terminal result. An exchange still
queued or running reports unavailable.
Its grant was consumed at admission, and accepted frame bytes remain
charged to its goal. The restarted service takes newly authorized requests.

For operation 5, the low 32 bits of `a1` hold the permitted IPv4 address
as four little-endian octets. The high 32 bits hold the peer selector.
Values 0–3 select primary, secondary, tertiary and quaternary. Values
4–7 select peer5 through peer8.

For frame I/O during the exchange, `netd` puts the request ID in `a4`.
The kernel checks it before accessing the device, including when a parked
call retries. At the operation deadline a scoped receive returns zero, even
with a ready frame, and a scoped transmit returns -1. A stale request ID
returns -1 for either operation. Set `a4` to zero for ordinary `netd`
traffic. A queued request wakes an ordinary receive with a zero-length
result before the kernel polls the NIC. Cancelling or stopping the
submitting launch revokes frame I/O for the exchange and wakes `netd`
to discard its DNS and TCP state.

All HTTPS grants on the goal share its optional transmit limit. Each
request-tagged frame accepted by the transmit queue charges its Ethernet
length, including headers and padding. This covers DNS, ARP, TCP and TLS
traffic sent with the request ID, including retransmitted frames. The
kernel checks the full frame length before enqueueing. A busy transmit
queue parks the caller without spending bytes.
If the frame exceeds the remaining budget, scoped sends and receives then
return -1 for that request. `netd` clears the exchange's DNS or TCP state
and completes it. The kernel records status 9 and retains the bytes already
sent. The owner can read both counters with `goal_budget`.

All HTTPS grants also share an optional receive limit. The kernel checks
the Ethernet length of the dequeued frame before copying it to `netd` and
charges it after a successful copy. An over-budget frame is dropped.
The kernel revokes scoped sends and receives for that request and records
status 13. The remaining bytes and previous receive charges stay available
to the owner through `goal_budget`.

`netd` checks the selected peer's address before connecting. It verifies TLS
against that peer's hostname and CA and uses its hostname and port in the
HTTP `Host` header. MCP initialization covers the `initialize`
and `notifications/initialized` POSTs. Tool discovery continues with
`tools/list` under the same request ID and deadline. The MCP call also
validates the discovery response, then sends one `tools/call` for the
selected peer's approved tool and string argument. The default is
`text.search` with `pattern` set to `Hello`. A declared argument header
carries the same value as the JSON argument. The service accepts a matching successful RPC result
with a single UTF-8 line of up to 64 bytes, including an optional final newline.

The resource operation sends `resources/read` once for the configured URI.
The handshake profile checks the server's `resources` capability at
initialization. The per-request profile mirrors the URI in `Mcp-Name`.
`netd` accepts one text item with the matching URI and an optional
`text/plain` type. The peer's resource limit applies to decoded text bytes.
[MCP resource walkthrough](qemu-walkthroughs.md#read-an-approved-mcp-resource-over-native-https)

The agent returns the GET body, the MCP acknowledgment, the discovered
tool name, the decoded call result or the resource text as `Matches`. Failed operations
send `HttpsFailed`, `McpInitFailed`, `McpListFailed`, `McpCallFailed` or `McpReadFailed`
with the status byte. Queuing a reply spends its payload length from the
agent's reply-byte allowance.
[HTTPS GET](qemu-walkthroughs.md#fetch-an-https-response-over-native-tcp) · [MCP initialization](qemu-walkthroughs.md#initialize-mcp-over-native-https) · [MCP tool discovery](qemu-walkthroughs.md#discover-the-mcp-search-tool-over-native-https) · [MCP tool call](qemu-walkthroughs.md#call-the-mcp-search-tool-over-native-https)

## Goal and agent calls

| Call | Arguments | Result in `a0` |
| --- | --- | --- |
| 33 `goal_create` | `a0` user request address, `a1` request size in bytes (88 for version 1, 96 for version 2, 104 for version 3, 112 for version 4, 120 for version 5, 128 for version 6, 136 for version 7, 208 for version 8, 216 for version 9, 248 for version 10, 280 for version 11, 288 for version 12, 296 for version 13, 304 for version 14). [Request layout](#goal-creation) | Fresh goal handle, or -1 on rejection |
| 34 `goal_run` | `a0` goal handle, `a1` program selector | Fresh child launch handle, or -1 on failure |
| 35 `goal_status` | `a0` goal handle, `a1` view (0 for state, 1 for the guest-only flag, 2 for HTTPS policy, 5 for the selected HTTPS peer policy fingerprint, 7 for egress policy). Set `a0=0` for views 3 (rename journal) and 4 (durable batch digest). Views 4 and 5 take the output address in `a2` and capacity in `a3`. | State tag, with member in `a1`, exit, fault or cancellation detail in `a2` and deadline in `a3` (0 for unlimited, absolute guest nanoseconds while armed, all ones for expired). View 1 returns the guest-only flag, which is set for guest-only, Confidential and Secret goals. View 7 returns 0 for grant-controlled, 1 for guest-only, 2 for offline, 3 for Confidential, 4 for Secret or 5 for Internal. The HTTPS view returns the peer, unused grant mask and peer exchange timeout in milliseconds in `a0`–`a2`. View 3 returns the format, writable flag, generation and CRC-32 in `a0`–`a3`. View 4 returns 32 in `a0`, generation in `a1`, CRC-32 in `a2` and committed RamFS revision or zero in `a3`. View 5 copies 32 bytes and returns their count in `a0`. Failure returns -1 in `a0`. |
| 36 `goal_close` | `a0` goal handle | 0 on release with a [saved goal snapshot](#replay-after-goal-close), 1 while running |
| 37 `goal_cancel` | `a0` goal handle, or `a0=0` and `a1=1` to cancel a recovered checkpoint. [Checkpoint mode](#local-search-checkpoint) | `a0` is 0 for cancellation, 1 for an already completed or failed goal, or -1 on error. On success in goal mode, `a1` is 1 if this call discarded a staged batch, and `a3` holds its discarded content flags. On error, `a2` carries the cancellation reason. |
| 38 `agent_run` | `a0` goal handle, `a1` program selector | Fresh agent handle, with its child launch handle in `a1` |
| 39 `agent_status` | `a0` agent handle, or `a0=0` and `a1=1` for checkpoint status. With `a0=0` and `a1=2`, set the executable digest output address and capacity in `a2` and `a3`. [Checkpoint modes](#local-search-checkpoint) | Agent state tag, with the original child in `a1`, detail in `a2` and owning goal in `a3`. View 1 returns checkpoint state, policy, write availability and confirmed generation in `a0`–`a3`. View 2 returns 32 bytes copied, program selector, boot image match (0 or 1) and confirmed generation in the same registers. |
| 40 `agent_suspend` | `a0` agent handle | 0 when suspended, 1 if the agent already finished |
| 41 `agent_resume` | `a0` agent handle, or 0 to resume a recovered checkpoint. `a1` selects how to collect a host receipt (0 to poll once, 1 to wait). [Host checkpoint](#host-mcp-search-checkpoint) | 0 when applied, 1 if the agent already finished, or fresh agent, child and goal handles in `a0`–`a2` and the program selector in `a3` for a recovered checkpoint. On -1, `a3` carries the resume status. |
| 42 `agent_run_suspended` | `a0` goal handle, `a1` program selector | Fresh agent handle, with its suspended child launch handle in `a1` |
| 43 `goal_budget` | `a0` goal handle, `a1` view (0 for reply, 1 for HTTPS transmit, 2 for CPU time, 3 for RamFS reads, 4 for HTTPS receive, 5 for staged replacement bytes, 6 for model tokens, 7 for writable pages), `a2` scope (0 for open, 1 for most recently closed), `a3` read allowance (0 for the whole goal, 1 for helpers) in view 3 | Reply limit flags with available, reserved and spent bytes in `a1`–`a3`. Each HTTPS view returns 0 for unlimited or 1 for finite, with remaining bytes in `a1` (zero for unlimited) and sent or received bytes in `a2`. The CPU view returns whole-goal used time and limit in `a0` and `a1`, followed by helper used time and limit in `a2` and `a3`. CPU fields use milliseconds and a zero limit means unlimited. The [read view](#ramfs-read-balances) returns 0 for unlimited or 1 for finite, with the limit in `a1` (zero for unlimited) and spent bytes in `a2`. The [replacement view](#staged-replacement-balance) uses the same limit flag and returns staged bytes in `a2`. The [model view](#native-model-token-balance) reports the reservation state and measured usage. The [writable page view](#live-writable-pages) returns total and helper pages. |
| 44 `goal_run_with_reply_budget` | `a0` goal handle, `a1` program selector, `a2` requested reply bytes | Fresh ordinary child launch handle |
| 45 `agent_run_with_reply_budget` | Same as call 44, plus `a3` start mode (0 runnable, 1 suspended) | Fresh agent handle, with the child launch handle in `a1` |
| 46 `goal_grant_file` | `a0` goal handle, `a1` open RamFS handle owned by the shell, `a2=0` for a file, `a2=1` for a read-only directory, or `a2=2` for two read-only files or directories with the second source in `a3` | 0 when attached, -1 on rejection |
| 47 `agent_delegate` | `a0` live agent handle, `a1` program selector, `a2` reply bytes to transfer | Fresh helper launch handle, or -1 on rejection |
| 48 `goal_grant_delegable_file` | `a0` goal handle, `a1` shell file handle | 0 when attached with permission for the goal's agent to delegate read access, or -1 on rejection |
| 49 `agent_delegate_with_file` | `a0` live agent handle, `a1` program selector, `a2` reply bytes to transfer | Fresh helper launch handle with read access to the agent's file, or -1 on rejection |
| 50 `goal_audit` | `a0` goal handle, `a1` shell stack destination, `a2` capacity in bytes, `a3` view (0 for delegations, 1 for egress denials, 2 for applied reflex actions, 3 for HTTPS exchanges, 4 for HTTPS admission denials, 5 for file grants, 6 for [Wasm launches](#webassembly-launch-audit)). Views 1 and 4 use `a4` for the operation filter (0 for all). View 3 uses `a4` for the [HTTPS row layout](#https-exchange-audit). | Retained entry count (0–4), with overwritten count in `a1`, or -1 on failure. Views 1 and 4 also return the selected total in `a2`. |
| 51 `goal_reply_audit` | `a0`–`a2` as in call 50 | Retained reply-budget entry count (0–4), overwritten count in `a1` and total denied charges in `a2`, or -1 on failure |
| 52 `goal_grant_file_to` | `a0` goal handle, `a1` shell file handle, `a2` allowed helper program selector | 0 when attached, -1 on rejection, including an unknown selector |
| 53 `spawn_with_file_arg` | `a0` program selector, `a1` shell file handle, `a2` argument address, `a3` argument length | Fresh child handle with a read-only file and an `Argument` request |
| 54 `agent_delegate_with_file_arg` | `a0` agent handle, `a1` program selector, `a2` reply bytes, `a3` argument address, `a4` argument length | Fresh helper handle with the delegated read-only file and an `Argument` request |
| 55 `goal_read_audit` | `a0`–`a2` as in call 50, with `a3` selecting the [history view](#read-audit) (0 or 1) and `a4` selecting the read-denial total (0 or 2–5) | Retained read entry count (0–4), overwritten count in `a1`, lifetime bytes delivered in `a2` and selected denial total in `a3`, or -1 on failure |
| 56 `agent_run_with_request` | `a0` goal, `a1` program, `a2` flags, `a3` optional agent reply allowance, `a4` request address, `a5` request length | Fresh agent handle, with its child launch handle in `a1`. On -1, `a1` is 0 for a generic failure, 1 for a guest-only host checkpoint denial, 2 for an agent ELF digest mismatch, 3 for a guest-only native HTTPS checkpoint denial, 4 for an unusable native checkpoint replacement generation, 5 when the selected MCP peer requires a bearer token, 6 for an offline host checkpoint denial, 7 for an offline native HTTPS checkpoint denial or 8 for an insufficient model token allowance. |
| 57 `goal_revoke_file` | `a0` goal handle | `a0` is 0 for an owned goal, including a repeat call, or -1 for an invalid handle or caller. On success, `a1` is 1 if this call discarded a batch that used the grant, and `a2` holds its discarded content flags. |
| 58 `goal_grant_file_to_with_arg` | `a0` goal handle, `a1` shell file handle, `a2` helper selector, `a3` literal address, `a4` literal length (0–64 bytes) | 0 when the file and its argument restriction are attached, -1 on rejection |
| 59 `agent_status_with_definition` | `a0` agent handle, `a1` shell stack destination, `a2` capacity in bytes | Same status registers as call 39, plus a 34-byte definition record in the buffer |
| 60 `agent_invoke_file_tool` | `a0` agent handle or zero for self, `a1` versioned tool ID, `a2` reply reservation, `a3` literal address, `a4` literal length (0–64), `a5` mode (0 mailbox, 1 raw stdio, 2 MCP stdio) | Fresh helper handle on admission, or -1 on rejection |
| 61 `goal_stage_rename` | `a0` goal handle, `a4` staging mode. Mode 0 takes the owner's file handle in `a1` and the new basename address and length (1–64) in `a2` and `a3`. Mode 1 takes the owner's file handle in `a1`, replacement address in `a2`, zero in `a3` and length (0–256) in `a5`. Modes 2 and 3 take the new file's canonical path relative to the publication directory, with address and length (1–64) in `a1` and `a2`. Supply the contents address and length (0–256) in `a3` and `a5`. Mode 2 stages the file. Mode 3 grants creation to the goal agent. Mode 4 stages deletion of the owner's file handle in `a1`. Set `a2`, `a3` and `a5` to zero. | 0 when staged or granted, or -1 on rejection |
| 62 `goal_commit` | `a0` goal handle, `a1` review token. With `a4=1`, `a2` points to the expected SHA-256 digest and `a3` is its length (32). | 0 on publication, 1 on conflict, 2 on a failed postcondition, 3 on review expiry, 9 on storage failure before submission, 10 for an unknown storage outcome, 11 on a digest mismatch, or -1 on rejection. `a2` and `a3` carry the [durable receipt](#rename-review-and-publication) when available. |
| 63 `goal_grant_file_for_rename` | `a0` goal handle, `a1` owner's file handle, input address and byte length in `a2` and `a3`. With `a4=0`, input is an optional destination basename. With `a4=1+program`, input encodes a bound basename and helper argument. With `a4=-1`, input contains the exact replacement bytes (0–256). With `a4=-2`, set `a2=0` and put the maximum proposed replacement length (0–256) in `a3`. With `a4=-3` and `a2=a3=0`, grant deletion at the captured revision. | 0 when the ready goal receives the grant, or -1 on rejection |
| 64 `agent_stage_rename` | `a0` granted file handle in modes 0–6 and 8–9. Mode 0 in `a3` takes the new basename address in `a1` and length (1–64 bytes) in `a2`. Mode 1 uses the granted basename. Mode 3 uses the granted replacement contents. Mode 8 stages the granted deletion. Mode 9 previews a deletion staged through that grant. Modes 1, 3, 8 and 9 require `a1=a2=0`. Modes 2 and 4 take an output address and capacity in `a1` and `a2` for a basename or replacement preview respectively. Mode 5 takes proposed replacement bytes at `a1` and their length (0–256 bytes) in `a2` under a size-limited grant. Mode 6 takes two exact startup handles in `a0` and `a1` and the operation mask in `a2`. Mode 7 takes zeros in `a0`–`a2` and stages the goal's exact creation grant. | 0 after staging. Preview modes return the copied length in `a0` (zero in mode 9) and the base revision in `a1`. Returns -1 on rejection. |
| 65 `goal_rename_audit` | `a0` goal handle, `a1` owner's writable destination, `a2` capacity in bytes, `a3` staging view (0 rename, 1 replacement, 2 combined denials, 3 deletion) | Retained staging decision count (0–4), with overwritten count in `a1`, or -1 on failure |
| 66 `goal_discard` | `a0` goal handle | `a0` is 0 when a pending batch was discarded, 1 when the diff was empty, or -1 for an invalid caller or goal. `a1` holds the discarded content flags on success. |
| 67 `goal_launch_observer` | `a0` open goal handle, `a1` program selector | Fresh shell-owned child handle, or -1 on rejection |
| 68 `goal_observe` | `a0` observer's writable user destination, `a1` capacity in bytes | 64 after copying the snapshot and queuing the same record for the parent, or -1 on failure |
| 69 `agent_launch_supervisor` | `a0` suspended agent handle, `a1` program selector | Fresh shell-owned supervisor launch handle, or -1 on rejection |
| 70 `agent_resume_granted` | None | 0 after resuming the bound child and queuing its receipt, or -1 on failure |
| 71 `goal_monitor` | `a2` operation. Arm (0) takes the goal in `a0` and trigger in `a1` (0 finish, 1 publication, 2 read-scope denial, 3 any read-budget denial, 4 goal read-budget denial, 5 helper read-budget denial, 6 reply-budget denial, 7 any egress denial, 8–15 [one egress operation](#egress-denial-watch), 16 [file staging denial](#file-staging-denial-watch)). Triggers 2–16 take the threshold in `a3` (0 for the default of 1). Arm takes the action in `a4` (0 notify, 1 revoke file grants, 2 preview revocation). Actions 1 and 2 require triggers 3–5 or 16. For a denial watch, bit 0 of `a5` allows one replacement and the upper bits encode its timeout in milliseconds (0 for no timeout). Other triggers take zero in `a5`. Operations 1–3 follow the [denial watch lifecycle](#denial-watch-lifecycle). Finish restart (4) takes the original goal in `a0`. Denial watch restart (5) takes the faulted launch in `a0`. Both restart operations take zeros in `a1` and `a3`. [Denial watch status (6)](#read-denial-watch-status) takes the monitor launch handle in `a0` and zeros in `a1` and `a3`. | Fresh shell-owned launch handle or the selected operation's result. Failure returns -1. |
| 72 `goal_launch_rename_reviewer` | `a0` completed goal handle, `a1` reviewer program selector (zero selects `echo`) | Fresh shell-owned launch handle bound to the pending batch, or -1 if the reviewer differs from the goal's policy or cannot start |
| 73 `goal_publication_decisions_with_reviewer` | `a0` goal handle, `a1` owner's writable destination, `a2` capacity in bytes, `a3` zero-based row index, `a4` [history view](#publication-audit) (0–3). Set bit 2 in `a4` to include the original stager or bit 3 to include the stager and batch digest. | Retained row count (0–4) in `a0`, overwritten count in `a1`, reviewer in `a2` and goal handle in `a3`, or -1 in `a0` on failure |
| 74 `goal_rename_diff` | `a0` goal handle, `a1` owner's output address, `a2` capacity in bytes, `a3` = 0 for a preview, 1 for a review or 2 for the batch digest | Modes 0–1 return total bytes in `a0`, number of staged changes in `a1`, approval token or zero in `a2`, and deadline or verdict in `a3`. Mode 2 returns 32 bytes in `a0`, entry count in `a1` and base revision in `a2`. Failure returns -1 in `a0`. |
| 75 `goal_review_batch_granted` | `a2` review mode. Modes 0 (combined) and 1 (preview) take the reviewer's output address and capacity in `a0` and `a1`. Modes 2 (approval) and 3 (rejection) take a SHA-256 digest address and length of 32 in `a0` and `a1`. Mode 4 (read original) takes the zero-based entry in `a0`, output address in `a1` and capacity in `a3`. | Mode 1 returns bytes copied, entry count and base revision in `a0`–`a2`. After queuing a receipt, mode 2 returns zero in `a0` and verdict 1–4 in `a2`. Mode 3 returns zero in `a0` and rejection verdict 6 in `a2`. Mode 0 returns bytes copied, entry count and verdict. Mode 4 returns the original length in `a0` and base revision in `a1`. Invalid inputs or failed delivery return -1 in `a0`. |
| 76 `host_bridge` | `a0` operations 0 submit plan, 1 collect reply, or 2 submit tool. Submit takes zeros in `a1` and `a2`. Collect takes a writable user address in `a1`, capacity 32 in `a2` and mode in `a3` (0 poll, 1 wait). | Submit returns the request ID. Collect returns the length copied. A pending poll returns zero. An error returns -1 in `a0` with a reason in `a1`. |

The read pair mode requires a ready goal with empty file grant slots.
The kernel checks both sources against the goal's read scope and
classification before retaining either. Use
`goal grant-file --read-pair /inputs/first.txt /inputs/second.txt`, then
`goal run external` with an ELF that expects grant kind 5. The child
receives its local read-only handles in `a1` and `a3`. Both reads charge
the same goal budget. For a directory source, `open_at` confines each
lookup to that directory. Derived descriptors inherit the goal grant and
its read budget. Revoking the grant closes both handles and their descendants.

The shell-only journal health views use selector 6 of `goal_status` with
`a0=0` for RamFS and selector 4 of `agent_status` with `a0=0` for a checkpoint
when no goal is open. They return a `JournalWriteState` in `a0`, the ignored
slot's starting sector or zero in `a1`, and the generation and CRC-32 of an
unconfirmed write in `a2` and `a3`. Both attempt fields are zero for an
ordinary confirmed, empty, or write-disabled journal. Use the existing
status views for the last confirmed generation and receipt.

Read the cause of an unconfirmed append with selector 8 of `goal_status`
for RamFS or selector 5 of `agent_status` for a checkpoint. Set `a0=0`
and use the same shell permissions as for the health views. These calls
return the cause in `a0`, the attempted generation in `a1`, its CRC-32
in `a2` and zero in `a3`. Cause tags are 1 for an unavailable device,
2 for a failed write, 3 for a failed flush, 4 for an invalid completion,
5 for an append deadline and 6 for a pending flush that exceeds the
deadline. The result is -1 without an unconfirmed append. Boot recovery
rechecks the on-disk slots independently of this in-memory diagnosis.


### Host bridge requests

Call 76 accepts live agent launches pinned to revisions 5 through 8 of
`find-greeting`. A guest-only goal receives reason 8 at submit before
the kernel sends a bridge request. The kernel selects the request from
the pin and the operation. Revisions 5–7 use the launch handle as the ID of their single
host request. Revision 8 allocates a fresh ID for each of its two requests.
There is one exchange at a time. Submission returns immediately. Since kernel
0.2.6, mode 1 of operation 1 parks the submitting launch until its reply or
a terminal error is ready. Mode 0 polls once. Other modes return unavailable.
On a VirtIO-console receive interrupt, the kernel stages the incoming bytes.
Only a complete matching frame or an error wakes the waiter. The agent retries
its saved call to copy and consume the reply once.

Mock plans have a two-second deadline, model plans a 30-second deadline, and
host tool calls a ten-second deadline. The timer wakes a blocked caller if the
broker stays silent. An earlier goal deadline cancels the launch. Stopping
the launch releases the exchange, and a later request discards its stale reply.

The optional VirtIO console carries the following byte stream after the
boot probe. Each frame starts with its total length in bytes.

| Offset | Field |
| --- | --- |
| 0 | Frame length (11–36 bytes) |
| 1 | Version (1) |
| 2 | Kind (1 plan request, 2 plan reply, 3 tool request, 4 tool reply, or 5 checkpoint lookup reply) |
| 3–10 | Request ID as a little-endian 64-bit integer |
| 11 | Request selector or reply status |

The kernel assembles frames across reads, discards complete frames whose
request ID differs from the pending exchange and retires the port if a
length falls outside the frame bounds. The guest client checks the returned
version, kind and request ID.

#### Host plan requests

Plan replies are 12 bytes. `find-greeting@5` and `find-greeting@6` send
12-byte requests with selectors 1 and 2 respectively.
The host broker handles the selector for its configured planner.
In a reply, status 1 chooses the pinned search, 0 reports host budget
exhaustion, 2 reports an invalid decision, 3 skips the search and 4
reports an unavailable model.

`organize-file@2` sends a 28-byte plan request with selector 8 and
little-endian 64-bit goal and launch IDs at offsets 12 and 20. The kernel
assigns a fresh request ID and verifies that the agent has an exact rename
destination grant before dispatch. The broker journals the three IDs and
uses the fixed organizer task. Status 1 allows the local read and literal
check before requesting staging. Call 64 for this definition requires a
valid status 1 reply collected by the same launch. The guest reads the file
and resolves the destination through its grant.

Failure codes in `a1` are 1 for unavailable or denied, 2 for timeout and 3
for an invalid reply. The agent uses the same codes in a `HostPlanFailed`
reply, code 4 for host budget exhaustion, code 5 for a skipped search,
code 6 for an unavailable model, code 7 for a missing tool grant and
code 8 for guest-only egress denial.
The typed reply spends one byte of the
agent's reply allowance.
[Mock planner walkthrough](qemu-walkthroughs.md#run-a-host-backed-mock-plan) · [Model planner walkthrough](qemu-walkthroughs.md#run-a-model-backed-plan)

#### Host MCP tool requests

Revision 7 requires exact tool ID `0x0000000200000001`
(`host.text.search@1`) in the goal's creation policy. The kernel returns
reason 7 for a missing grant. Submit operations 0 and 2 both work for this
revision. The 20-byte tool request has selector 3
and carries the goal ID as a little-endian 64-bit integer at offsets 12–19.
The kernel supplies both handles from the live agent's membership.

The broker selects its configured endpoint, tool and argument. The tool
reply uses status 1 for success, 0 for host call budget exhaustion,
2 for an invalid tool result and 4 for an unavailable tool or unconfirmed
outcome. A successful reply appends up to 20 printable ASCII bytes with
an optional final line feed. Other statuses have no trailing bytes. The
agent forwards successful text as `Matches`, spending its reply allowance,
or sends a one-byte `HostToolFailed` with reason 1, 2, 3, 4, 7 or 8.
[Host MCP walkthrough](qemu-walkthroughs.md#search-a-host-mcp-fixture)

#### Combined plan and tool requests

Revision 8 requires both `text.search@1` (`0x0000000100000001`) and
`host.text.search@1` (`0x0000000200000001`). The kernel checks both before
submitting a request and returns reason 7 when either grant is absent.
Operation 0 submits the model plan once. A validated `search` reply enables
one host tool request with operation 2. The agent runs the local MCP
search before it submits the host tool request.

Both requests are 28 bytes long. The model uses kind 1 and selector 4,
and the tool uses kind 3 and selector 5. Offsets 12–19 carry the goal ID
and offsets 20–27 carry the launch ID, both little-endian. The kernel
supplies these handles and the request ID. The replies use the plan and
tool formats above. The agent sends both matches in one `Matches` reply
of up to 64 bytes.
[Combined walkthrough](qemu-walkthroughs.md#run-ollama-and-both-mcp-searches-in-one-goal)

`organize-file@4` uses the same wire format with selectors 9 for its
plan and 10 for its tool. Both exact tool grants and a live, bound rename
grant for the pinned helper and argument are required. Before dispatching
the host tool, the kernel checks that a local MCP helper started by the
same agent launch exited with a match. Call 64 requires a valid, nonempty host tool
reply collected by the same launch. Review and commit use the normal
rename publication calls. File contents and the proposed basename stay
in the guest. [Organizer walkthrough](qemu-walkthroughs.md#run-the-organizer-with-both-mcp-searches)

### Native organizer

`organize-file@5` uses `text.search@1` on the granted file and a separate
native MCP call through [call 77](#goal-authorized-https). The approved peer receives its configured
search literal. The local file bytes and destination stay in RamFS. The
kernel checks the bound local helper result before network admission.
An authenticated, nonempty result collected by the same launch enables
rename staging for that source version. A change to the source during
the MCP exchange causes staging to return `base-changed`. Unrelated
RamFS edits preserve the search evidence. A terminal tool error leaves
staging disabled. The owner uses the standard review and commit calls to
publish the proposed name.
[Native organizer walkthrough](qemu-walkthroughs.md#run-the-organizer-with-native-mcp)

### Goal creation

Call 33 copies a single request from the owner's memory. Version 1 uses the
first eleven little-endian 64-bit words. Versions 2 through 7 each append one
word to the preceding version. Version 8 adds nine words to version 7.
Version 9 appends one word to version 8. Version 10 appends four words to
version 9 for the required external reviewer's boot ELF digest. Version 11
appends four words to version 10 for the direct agent's boot ELF digest.
Version 12 adds one word for the model token ceiling. Version 13 appends
the goal's writable page ceiling. Version 14 appends a shared ceiling for
the writable pages of delegated helpers.

| Word | Meaning |
| --- | --- |
| 0 | Request version (1–14) |
| 1 | Lifetime child limit (1, 2 or 3) |
| 2 | Policy flags |
| 3 | Total reply bytes when flag bit 0 is set |
| 4 | Allowed helper program selector when bit 1 is set, or exact tool ID when bit 4 is set |
| 5 | Total RamFS read bytes when bit 2 is set |
| 6 | Helper RamFS read bytes when bit 3 is set |
| 7 | Optional read-directory descriptor |
| 8 | Optional rename-directory descriptor |
| 9 | Optional first preserved-file descriptor |
| 10 | Timeout in milliseconds, zero for an untimed goal |
| 11 | Optional second preserved-file descriptor (version 2 onward) |
| 12 | Optional second exact tool ID, or zero (version 3 onward) |
| 13 | Total HTTPS transmit bytes when flag bit 13 is set, otherwise zero (version 4 onward) |
| 14 | Whole-goal CPU-time limit in milliseconds, zero for unlimited (version 5 onward) |
| 15 | Combined CPU-time limit for delegated helpers in milliseconds, zero for unlimited (version 6 onward) |
| 16 | Total HTTPS receive bytes when flag bit 15 is set, otherwise zero (version 7 onward) |
| 17 | Required publication text length, 1–64 bytes in version 8 and 0–64 bytes in versions 9–14 |
| 18–25 | Required text bytes followed by zero padding (version 8 onward) |
| 26 | Total replacement and creation bytes allowed in one staged batch (version 9 or versions 10–14 with bit 18 set, otherwise zero) |
| 27–30 | Required reviewer's 32 raw SHA-256 bytes in digest order (version 10 or versions 11–14 with bit 19 set, otherwise zero) |
| 31–34 | Required direct agent's 32 raw SHA-256 bytes in digest order (version 11 or versions 12–14 with bit 24 set, otherwise zero) |
| 35 | Maximum native model tokens, including zero (version 12 or versions 13–14 with bit 28 set, otherwise zero) |
| 36 | Whole-goal writable page ceiling, positive in version 13 and zero for unlimited in version 14 |
| 37 | Positive shared helper writable page ceiling (version 14) |

The kernel retains the optional literal with the goal. RamFS checks for
the exact byte sequence in the contents that would be published for each
staged file. A missing match blocks the whole batch. Versions 9–14 use a zero
length and zero padding to omit this postcondition.

Version 9 limits the sum of replacement and creation payload lengths in
the staged batch. Renames and deletions contribute zero bytes. A zero limit permits
empty contents. Versions 10–13 apply the same limit when bit 18 is set.
With that bit clear, word 26 must be zero and the staged byte allowance is
unlimited. `goal create --replacement-bytes N` selects version 9 when no
program digest is supplied.

Bits 1 and 4 are mutually exclusive. With neither set, the goal allows
any helper permitted by its grants. A second tool requires bit 4 and two
distinct registered IDs. A host tool always requires an exact grant. Each
byte budget applies when its flag is set, and zero then means a zero-byte
budget. Bit 5 requires supervisor review by `echo`. Bit 6 allows two staged file changes.
Bit 7 makes the file batch durable and requires supervisor review.
A durable goal requires
a writable journal with flush support. Use the single-file format
(`CLVRNM01`) for bit 7 alone or the pair format (`CLVRNM02`) for bits 6 and 7.
The root snapshot format (`CLVRNM03`) and all tree formats
(`CLVRNM04`–`CLVRNM08`) support either batch size. The tree formats also accept a rename
directory below root. The other formats require a root rename scope.
Durable deletion uses `CLVRNM05` through `CLVRNM08`. A successful deletion can leave a
zero-file snapshot with its own generation, digest and checksum.
View 3 of call 35 is available to the boot shell with or without an open
goal. It reports format 1 for single-file, 2 for pair, 3 for root snapshot,
4 for tree, 5 for tree with batch digest, 6 for tree with batch digest and
committed RamFS revision, 7 for a tree that also retains committed
directories after the last file is deleted, or 8 for the extended tree
with the same directory behavior and room for eight saved files.
The extended capacity applies across commits. A single goal still stages
up to two changes. [Extended tree journal](qemu-walkthroughs.md#use-the-eight-file-native-journal)
Register `a1` is 1 when writes are available and 0 otherwise.
Registers `a2` and `a3` hold the latest validated generation and its CRC-32,
or both zero for an empty journal. An unconfirmed write leaves this
receipt at the previous validated record until recovery.
An unattached journal, invalid argument or unauthorized caller returns
-1 in `a0`. The shell displays this view through `goal status --durable`.
For `CLVRNM05` through `CLVRNM08`, view 4 copies the batch's 32-byte SHA-256
digest from the latest confirmed generation. It returns the committed RamFS
revision for `CLVRNM06` through `CLVRNM08`, and zero for `CLVRNM05`. The shell prints
`batch_sha256` and, when present, `revision` on the same status line.
The kernel restores that revision together with the saved files and
directories. Later volatile writes advance the live revision and the status
continues to show the last confirmed revision.
Bit 8 grants one [native HTTPS probe](#goal-authorized-https) to a live
agent in this goal. Bits 9–11 independently grant one native MCP
initialization, discovery, or invocation, respectively. Bits 12, 16
and 21 encode the HTTPS peer selector from least to most significant.
Values 0–3 select primary, secondary, tertiary and quaternary. Values
4–7 select peer5 through peer8. Goal creation fails if the selected slot
is unconfigured. Bit 22 grants one resource read on a peer with a pinned
URI. Bit 23 grants one model plan on a peer with a pinned Ollama model.
The owner can read it through view 2 of call 35. The mask in `a1` uses
bits 0–5 for the probe, initialization, discovery, invocation, resource read and model plan grants
respectively. Admission clears the operation's bit. The configured
peer timeout in milliseconds is returned in `a2`. The shell reads
these settings through `goal status --https`.
Bit 13 enables a finite HTTPS transmit allowance in versions 4–12. A clear bit
gives an unlimited allowance. Versions 1–3 have an unlimited transmit balance.

Bit 14 sets the guest-only policy for the lifetime of the goal. This blocks
native HTTPS and host-broker requests before dispatch, even when the
operation has a grant. It also blocks direct serial writes by goal members
through call 2 and prevents rename grants, staging and publication. Goal
creation rejects a request with both bit 14 and the durable bit (7) set.
The shell displays `egress=guest-only` from the policy view of call 35.
Bit 20 selects offline egress. Native HTTPS and host-broker requests and
external checkpoint launches fail before dispatch or journal writes. The
owner can collect normal console output and approve local file publication.
ABI 0.0.257 uses bit 25 to select Confidential classification at goal
creation. The guest-only input and output rules apply throughout the goal.
The shell displays `egress=confidential`. ABI 0.0.259 uses bit 26 to
select Secret classification. The shell displays `egress=secret`.
Secret goals deny checkpoint launches before child admission and journal
writes. ABI 0.0.260 uses bit 27 for Internal. It protects local output
and admits the one-use native model plan under an explicit grant, pinned
peer and token budget. Host broker, MCP and probe requests are denied.
Local search and approved native model checkpoints retain the Internal
label. Bits 14, 20 and 25–27 are mutually exclusive. Clearing them selects
grant-controlled egress.
[Confidential walkthrough](qemu-walkthroughs.md#classify-a-native-goal-as-confidential) · [Offline walkthrough](qemu-walkthroughs.md#keep-a-reviewed-goal-offline) · [Guest-only walkthrough](qemu-walkthroughs.md#use-a-guest-only-goal)

Bit 15 enables a finite HTTPS receive allowance in versions 7–13, including a
zero-byte allowance. Earlier versions and requests with bit 15 clear have
an unlimited receive balance.

Bit 17 selects the boot-loaded external ELF as the supervisor in versions
7–12. It requires bit 5 and a successfully loaded external image. For durable
goals, the default supervisor is `echo`.
Version 10 requires bits 5 and 17. Goal creation compares the supplied
digest against the loaded `external` image before assigning a goal handle
or retaining any file. The shell selects version 10 with
`--require-rename-review external --reviewer-sha256 SHA256`.
Versions 11–14 use bit 19 to include that same reviewer constraint. The
shell selects version 11 for an agent digest with no explicit model token
or writable page ceiling. Goal creation requires at
least one loaded external ELF with the requested agent digest. Each direct
agent launch checks the selected image before assigning launch handles,
reserving reply bytes or issuing startup grants. A mismatch returns -1
with reason 2 in `a1`. Other goal children use the existing capability
rules.

Version 12 requires bit 23 and carries the model token ceiling from
`--model-tokens N`. In versions 12–14, bit 24 includes the direct
agent digest. In versions 13–14, bit 28 includes the model token ceiling and
requires bit 23. A clear bit 28 requires word 35 to be zero. Word 36
carries the whole-goal ceiling from `--writable-pages N`. Word 37 carries
the helper ceiling from `--helper-writable-pages N`.

A matching external agent can run `find-greeting@2`, `find-greeting@7`,
`organize-file@4` or `organize-file@5` through call 56 with the
`PlanDefinition` request. The kernel uses the same definition pin, grants
and resource checks as for the embedded worker. Both organizer revisions
require authenticated MCP evidence before staging.
Pinned search definitions carry read-only file authority. Pinned organizer
definitions authorize only scoped rename staging. The kernel checks the
definition's file-effect limits even when the goal supplies a file grant.
The local `find-greeting@2` checkpoint accepts a digest-pinned external worker.

A missing or zero CPU word gives an unlimited allowance for its scope.
A positive value must fit in a 64-bit unsigned nanosecond counter after
conversion. [Goal CPU time](#goal-cpu-time)

An omitted descriptor is `NO_RAMFS_HANDLE` (all ones). Zero is a valid
descriptor. A read or rename directory must be open in the owner's handle
table. The goal pins the selected directories until close or owner exit.
RamFS checks the source's directory ancestry at rename staging, review and
commit. On call 6 it checks the open file's current parent ancestry before
accounting for bytes or changing the cursor. Each preservation descriptor
must resolve to a distinct ordinary linked writable file. Their number
must fit the goal's rename limit. The kernel retains each file and
snapshots all its contents (0–256 bytes), independent of its descriptor
cursor. The owner can close the supplied descriptors after creation.

An unsupported version, wrong size, unreadable buffer, unknown flags,
invalid policy, descriptor, timeout or CPU limit, busy slot, or exhausted handles
returns -1 before allocating a goal handle or pinning resources.

### Goal deadlines

A positive timeout starts at creation on the guest monotonic clock.
Time spent ready, running, suspended or awaiting publication counts toward
the same deadline. The kernel rejects a timeout whose absolute deadline in
nanoseconds cannot be represented below `u64::MAX`.

The RV64 timer uses the earliest of the goal deadline, service deadlines
and the selected task's slice. Creating a timed goal can bring forward the
interrupt already programmed for that slice. Once expiry is processed,
timer selection drops the expired deadline.
[Preempt a busy child at the goal deadline](qemu-walkthroughs.md#preempt-a-busy-child-at-the-goal-deadline)

When a deadline wait leaves no runnable task, the timer arms for the
earliest pending deadline. VirtIO-net queue completions and host-bridge
receive interrupts wake the hart through the PLIC. During a NIC restart
the timer also polls recovery progress at the regular 2.5 ms cadence.
[Wake at the earliest idle deadline](qemu-walkthroughs.md#wake-at-the-earliest-idle-deadline)

The kernel checks the clock on user trap entry. At or after the deadline,
it processes expiry before dispatching a syscall or resuming a task on a
timer interrupt. A syscall admitted before the deadline runs to completion.
Expiry stops all live goal members, closes their descriptors, releases unused
reply reservations and drops the goal's file grants, preserved files and
staged rename. The owner can still read status and audit records, collect
child results and close the goal. A child that already exited or faulted
keeps its result. A previously published rename stays visible. Call 35
continues to report the deadline until close, including after cancellation
or successful publication.

Expiry also wakes the shell when it waits for a suspended member's result
or completion event. The member spends zero CPU time while suspended, and
the original call returns the cancellation.
[Wait for a suspended child at the goal deadline](qemu-walkthroughs.md#wait-for-a-suspended-child-at-the-goal-deadline) ·
[Wait for a child event at the goal deadline](qemu-walkthroughs.md#wait-for-a-child-event-at-the-goal-deadline)

### Read-only goal observers

The goal owner uses call 67 to start an ordinary child in a separate address
space. The kernel binds a one-use inspection grant to the new launch and the
open goal. Call 67 and finish monitors queue the zero-byte `ObserveGoal`
request (kind 8).
Reading this assignment through call 25 leaves the inspection grant live.

An observer starts with an empty RamFS handle table. It runs outside the
goal's membership and budgets. The grant works in every state of an open
goal, including after expiry. Calls 67 and 69 with `echo` share task 5
with the rename reviewer launched by call 72. The kernel reports task 5 as
the sender of their replies. Ordinary `echo` launches, agents and helpers
use task 3. Each launch has its own handle, request and reply mailboxes,
and RamFS handle table. The two slots have separate stacks and Sv39 roots
and share the read/execute image pages. Other program selectors use their ordinary slot.
A busy report slot rejects another `echo` report launch. Reusing either
slot replaces only that slot's previous results.

For a call 67 launch, call 68 takes one atomic sample from the bound goal.
The record contains eight little-endian RV64 words. The first four encode
the state tag, representative child, state detail and deadline as in call
35, including cancellation reason codes and the tags for protected failure
details. The next four encode the budget flags, available reply bytes,
reserved reply bytes and spent reply bytes as in call 43.
The kernel copies the record to the observer and queues identical bytes as a
typed reply under its launch handle. Call 27 reads that reply. The report
uses the observer's mailbox and leaves the goal's reply balance and audit
unchanged.

A successful sample consumes the grant. A short buffer, invalid destination
range or occupied reply mailbox returns -1 before delivery and allows a
retry. Closing the goal, owner exit or observer exit invalidates an unused
call 67 grant. A later goal or launch in the same slot gets a fresh identity.
Goal control, audit, review and publication calls retain their existing
caller checks.

### Background goal monitors

The goal owner uses call 71 to start one background `echo` in task 6. The
monitor has its own stack, Sv39 root and mailboxes, an empty RamFS handle
table and one read-only observation grant. The ordinary `echo` and
synchronous report slots remain available. A second launch returns -1
while the monitor is live or its parent still has a reply or status to collect.

With trigger 0, the monitor waits for goal execution to finish. Call 16
on its handle returns -1 immediately and call 27 returns an empty mailbox.
Once the goal completes, fails or is cancelled, the kernel freezes the
64-byte observation after settling member reservations, then makes the
monitor runnable. It includes the cancellation reason and the deadline at
capture. For an already terminal goal, the kernel captures the snapshot
during call 71.

The monitor uses call 68 to receive and send that frozen record once. The
owner can wait for its exit and receive the typed `GoalObservation` reply
from task 6 by its launch handle. The report survives closing the finished
goal. Closing a ready goal before capture cancels the waiting monitor.
Its wait result is cancellation and its reply mailbox is empty. Owner exit
stops any live monitor.

Operation 4 starts a replacement finish monitor on the same open goal
only while its state is completed or failed and its deadline is valid.
The replacement uses the same observation grant and a fresh launch handle.
It captures the terminal state and settled budget during the replacement
call. The shell consumes the old completion and checks the reply mailbox
before using this operation. With `--restart-once`, it retries at most
once on a fault with an empty mailbox and accepts a valid report already
queued by a faulted monitor.
[Restart walkthrough](qemu-walkthroughs.md#restart-a-faulted-goal-monitor)

With trigger 1, the monitor receives the zero-byte `ObservePublication`
request (kind 14) and waits for the staged batch to be published or
discarded. A review receipt and a rejected commit leave the batch pending.
Successful commit, discard, cancellation, grant revocation, deadline expiry
or closing a goal with a staged batch can resolve it. The kernel retains the
latest snapshot within the open goal for late registration. Starting a new
batch supersedes the previous snapshot. Closing the goal before a batch
exists cancels the waiting monitor.

Call 68 delivers and queues a `PublicationObserved` reply. It contains
eight little-endian RV64 words. The first four are the goal handle, the
[publication outcome code](#publication-audit), the reviewer register and
the packed change counts. Bits 0–31 hold renames, bits 32–47 hold
replacements, bits 48–55 hold creations, and bits 56–63 hold deletions.
For a commit, the reviewer is the one whose approval
was consumed. For a discard, it identifies any approval still attached to
the batch. The reviewer register is zero when absent, all ones for an owner
review, or the supervisor launch handle. The last four words contain the
budget flags and available, reserved and spent reply bytes at resolution.
The frozen report stays collectable after goal close.
[Publication monitor walkthrough](qemu-walkthroughs.md#observe-a-reviewed-publication)

#### Read-denial watch

Trigger 2 arms `echo` for read-scope denials. Trigger 3 counts all
read-budget denials. Triggers 4 and 5 count the denials attributed to the
goal or helper allowance, respectively. Read-budget triggers also support
file revocation and its dry run.

#### Reply-budget denial watch

Trigger 6 counts rejected charges for a goal member's validated send or
stdout write. These are the denied rows in the [reply audit](#reply-audit).
For stdout, the count of requested bytes is the prefix that fit in the pipe
and reached the budget check. Trigger 6 takes action 0 for notification.
[Reply-budget watch walkthrough](qemu-walkthroughs.md#watch-for-a-reply-budget-denial)

#### Egress denial watch

Trigger 7 counts all guest-only policy denials recorded in the
[egress audit](#egress-denial-audit) after arming. `--operation NAME`
selects the trigger `7 + operation code` and counts only that operation.
For example, `host-tool` uses trigger 13. The egress triggers accept
action 0 for notification. Status reports the selected operation when
present. The first event carries the recorded operation and authenticated
caller, including caller zero for a shell request.
[Egress watch walkthrough](qemu-walkthroughs.md#watch-for-an-egress-denial)

#### File staging denial watch

Trigger 16 counts rejected rename, replacement, creation and deletion calls
from the owner or its authenticated agent. An atomic pair contributes one event for
the failed operation. A rejected launch or an unmatched startup grant pair
ends before the staging check. The alert carries the attempted operation,
caller and denial code. The owner can choose notification, file-grant
revocation or a revocation preview. The action or preview is bound to the
first matching denial and applied when the kernel accepts the alert.
[File staging watch walkthrough](qemu-walkthroughs.md#watch-for-a-file-staging-denial)

#### Denial watch lifecycle

The shell can arm a denial watch on a ready or running goal. The kernel
validates the rule and sends a three-byte `WatchDenials` request (kind 15)
containing the selector, threshold (1–16) and action in that order. The
selector uses the trigger
code. The action is 0 for notification, 1 for file-grant revocation or 2
for a dry run of file-grant revocation. Actions 1 and 2 are available for
triggers 3–5 and 16. The watch retains the first matching event and a
saturating 32-bit count. The threshold crossing wakes the monitor.

After receiving the request, `echo` uses call 71, operation 3. It passes
a stack destination in `a0` and capacity in `a1`. The call returns one
40-byte authenticated snapshot when the count reaches the threshold. The first four
little-endian RV64 words hold the first matching event. The fifth holds
the current count. For a read or reply denial, the event holds the goal
handle, child launch handle, requested bytes and reason code. The code
is 0 for outside read scope, 1 for a goal read budget denial, 2 for a
helper read budget denial or 3 for a reply-budget denial. For egress, the
event holds the goal handle, caller's child launch handle or zero for the
shell, [egress operation code](#egress-denial-audit) and reason code 4.
For file staging, the event holds the goal handle, caller's child launch
handle or zero for the shell, [staging denial code](#rename-staging-audit)
and event code 5 for a rename or 6 for a replacement.
Call 71 operation 7 inspects the owner's watch by launch handle in `a0`
with `a1` and `a3` set to zero. It reports actual monitor wakeups in
`a0` and successfully delivered snapshots in `a1`. A read does not
consume the watch. The counters cover the original launch and its one
allowed replacement. An unavailable watch returns -1 in `a0`.

The snapshot can cover several denials. An authorized replacement monitor
receives its own snapshot.

`echo` sends a `DenialAlert` through call 26 once its sample reaches
the threshold. The kernel checks the grant, the delivered count and the
exact 32-byte first event followed by the action code as a little-endian
RV64 word. A successful send consumes the grant. With action 1, the kernel
revokes the watched goal's file grants in the same trap. This uses the
rules of call 57 (`goal_revoke_file`), including closing issued descriptors
and discarding staged file changes derived from the grants. The owner collects
the alert after the action has taken effect. The action also adds a
[reflex audit row](#reflex-action-audit) in the same trap.
With action 2, the kernel saves the predicted descriptor closures and
rename discard at alert acceptance. The goal retains its grants, issued
descriptors and staged changes. The reflex audit records applied actions.

Before the threshold is reached, the owner's call 16 returns -1 and call
27 returns an empty mailbox, allowing the owner to start more work. The
shell displays `pending`.

When the last goal member stops, the kernel revokes a watch whose denial
count is below threshold. The owner can collect the cancelled status and
then reuse the monitor slot. If the count reached the threshold, `echo`
can still send its alert after the members stop.

Operation 1 disarms a watch before it sends an alert and returns 0 on
success. Goal cancellation, expiry and closure revoke that pending grant
as well. After the owner receives the alert and exit status, operation 2
returns the number of denials following the first in `a0`. For a dry run,
`a1` returns the saved descriptor count and `a2` returns 1 if revocation
would have discarded a staged rename, or 0 otherwise. Both registers
return zero for actions 0 and 1. Operations 1 and 2 take the monitor launch
handle in `a0` and zero in `a1`. Taking the result ends the watch. A completed
alert and its result remain collectable after closing the goal or a
subsequent monitor fault. When a denial monitor faults,
`goal observe --collect` prints any accepted alert and reports the monitor
launch handle and trap cause. Collecting the result consumes the reply and
completion so the owner can arm a fresh watch.

With `--restart-once` (bit 0 of `a5` at arm), a fault before the alert send with
an empty mailbox keeps the watch eligible for one replacement. The kernel
retains the first event and continues counting matching denials. After
consuming the fault completion, the owner calls operation 5 with the
faulted launch. The original goal must be open and its deadline valid.
A finished goal remains eligible if the watch reached threshold. The
replacement receives a fresh launch handle and can sample the retained
count with the original trigger, threshold and action. Installing it
consumes the retry. Disarm, goal cancellation, goal expiry and closure
clear a pending retry. A fault after an accepted alert follows alert
collection.
[Read-scope walkthrough](qemu-walkthroughs.md#watch-for-a-read-scope-denial) · [Read-budget walkthrough](qemu-walkthroughs.md#watch-for-a-read-budget-denial) · [Budget selector](qemu-walkthroughs.md#select-a-read-budget-limit-for-a-watch) · [File revocation walkthrough](qemu-walkthroughs.md#revoke-file-access-on-a-read-budget-denial) · [Dry-run walkthrough](qemu-walkthroughs.md#preview-file-revocation-for-a-read-budget-denial) · [Monitor fault walkthrough](qemu-walkthroughs.md#collect-a-reflex-alert-after-a-monitor-fault) · [Read watch restart](qemu-walkthroughs.md#restart-a-faulted-read-denial-watch)

##### Read-denial watch timeout

`--timeout-ms N` sets a deadline from the time the shell arms a denial
watch, using the guest monotonic clock. A replacement uses
the same deadline. The kernel checks the deadline on trap entry and before
accepting the alert. Expiry cancels an armed monitor or retires a pending
retry. The matching denial count stops at expiry. The resource checks
continue to enforce the goal's policy and budgets. An alert accepted before the deadline
remains collectable after it passes.

The expired state stays bound to the monitor launch until the slot is
reused. `goal observe --collect` reports expiry and any retained fault, and
the shell ends collection for that watch. [Timeout walkthrough](qemu-walkthroughs.md#expire-a-read-denial-watch)

##### Read-denial watch status

Operation 6 gives the boot shell a read-only snapshot of the retained
watch for the specified monitor launch. The results are in four registers.

- `a0` holds the watched goal handle, or -1 on failure.
- `a1` holds the current count of matching denials, which can exceed the threshold.
- `a2` holds the three rule bytes in its low 24 bits, with the selector in the lowest byte, then the threshold and action. The upper bits are zero.
- `a3` holds the watch state. State 0 is armed, 1 is retry pending, 2 means the kernel accepted the alert, and 3 is expired.

Status is available after the goal closes if the accepted alert awaits
collection. Status queries leave queued alerts and pending retries
available for `goal observe --collect`. [Status walkthrough](qemu-walkthroughs.md#inspect-a-read-denial-watch)

### Delegating one agent resume

The owner uses call 69 to give a separate process one resume of a live,
suspended agent. It binds the grant to the agent's original child launch
and queues an empty `ResumeAgent` request (kind 9). An `echo` supervisor
uses the same separate slot as an `echo` observer, so it can resume an
agent that is itself running `echo`. The supervisor starts with an empty
RamFS handle table and runs outside the goal's child limit and reply budget.

Call 70 takes its target from the calling launch's grant. On success, it
makes the child runnable at its saved frame and queues an `AgentResumed`
reply in the supervisor's mailbox for the owner. Call 27 returns the
supervisor launch, goal, agent and resumed child handles as four consecutive
little-endian RV64 words. An occupied mailbox makes call 70 fail before the
resume. The supervisor can retry after its parent collects the pending reply.

A resume by the owner or any supervisor ends every grant for that
suspension. A later suspension of the same agent requires a fresh grant.
Repeating call 40 on an already suspended agent preserves the current
suspension. Goal cancellation, expiry, closure or supervisor exit also
invalidates unused resume authority.

## Rename review and publication

Call 63 refuses rename and replacement grants for guest-only goals.
Calls 61 and 64 reject staging before copying the requested data and
record the denial in the staging audit. Call 62 rejects guest-only
publication before consuming a review token or writing to RamFS or the journal.
[Guest-only rename walkthrough](qemu-walkthroughs.md#block-guest-only-rename-publication)

Calls 61, 63 and 64 require an ordinary linked writable file for a rename.
The same requirement applies to preservation descriptors and to the source
check at review and commit. Guest-only writable files live for one boot.

Call 61 requires a free staging slot in a ready or running goal. Each rename
stays in the source directory. The kernel rejects an occupied name, `.`, `..`,
and names containing a slash or NUL. Goals have one slot by default. Bit 6
of the goal creation flags allows two slots. All staged changes share one
base revision. Existing file changes use distinct sources. Rename and creation
destinations must be distinct. A rejected
staging attempt preserves the existing diff.

Call 61 mode 1 stages a replacement under the goal's publication
directory. It uses the owner's existing file descriptor and retains the
same file identity and name on commit. The replacement bytes stay private until
publication. A zero length stages an empty file. The required text check
applies to the proposed contents, and a preserved file must retain its
captured bytes. [QEMU replacement walkthrough](qemu-walkthroughs.md#stage-a-reviewed-file-replacement)

Call 61 mode 2 stages a new ordinary file under the goal's publication
directory. ABI 0.0.256 resolves each validated relative path component
inside that directory. The kernel reserves a writable file slot without
linking it into the directory. Review checks that
the target name is still free and the proposed bytes satisfy the text
postcondition. Publication links the slot, and discard releases it. New file
contents count toward the same byte allowance as replacements.
[QEMU file creation walkthrough](qemu-walkthroughs.md#stage-a-new-file-for-review)

Call 61 mode 3 attaches one exact creation grant to a ready goal, bound to
the current RamFS revision, resolved parent directory and final name. The goal's
direct agent invokes call 64 mode 7. The kernel checks the live
grant, captured revision, target name and batch allowances. A successful
stage consumes the grant and attributes the pending file to the agent's
launch. File-grant revocation removes unused authority and discards a
batch staged with the grant. Cancellation and close release it.
[QEMU agent creation walkthrough](qemu-walkthroughs.md#grant-an-agent-one-new-file)

Call 61 mode 4 stages deletion of a linked ordinary RamFS file inside the
publication scope. The goal must name a supervisor reviewer. The file stays
linked through review. Commit unlinks it at the same revision as other
approved changes, and discard preserves it. A required text postcondition or
a requirement to preserve the file blocks approval of its deletion.
Durable deletion requires a tree journal with a batch digest
(`CLVRNM05` through `CLVRNM08`).
The journal stores the post-commit tree. Removing the last saved file
records a valid empty tree. Recovering it requires kernel 0.3.72 or newer.
[QEMU file deletion walkthrough](qemu-walkthroughs.md#stage-a-reviewed-file-deletion)

Call 63 with selector -3 attaches one file deletion grant to a ready goal
with a required reviewer. The grant holds the exact writable file and the
current RamFS revision. Only a direct agent with that live grant can stage
through call 64 mode 8. The handle authorizes deletion staging only. Other
goal children start without the handle. Revoking the grant discards any
batch staged with it.

The goal owner uses call 74 to read the complete diff in staging order.
Each entry begins with two little-endian 16-bit lengths for the absolute
path and change payload. The path is followed by the payload. Bit 15
of the second length marks replacement bytes. Bit 14 marks new file
contents and the absolute path names the target. With both bits set, the
entry is a deletion and the payload length is zero. When both bits are clear,
the payload is a rename destination basename.
The result in `a1` gives the number of
entries, and `FILE_CHANGE_BATCH_MAX_BYTES` covers the full buffer. An empty
diff accepts zero capacity and returns zero lengths. A short buffer or an invalid
destination range fails before copying any bytes.

Mode 2 reads the SHA-256 digest of a nonempty staged batch. The input starts
with the ASCII domain `clavenar:file-batch:v1` and one NUL byte. Two
little-endian 64-bit words follow for the captured base revision and entry
count. The remaining bytes are the complete preview diff in staging order.
`goal diff --digest` prints the base, count and digest. Review and commit use
the existing approval path.

Set `a3` to 0 to preview the diff or to 1 to request review. For a goal
that allows owner review, the kernel checks the whole diff once the goal
has completed successfully and the full copy has succeeded. RamFS verifies
the revision, each source's identity at its original name, each free
destination and the goal's publication scope. The batch must include every
preserved file with the bytes captured at goal creation. A
conflict takes precedence over a failed postcondition.

The configured journal format determines the file count and scope of a
durable batch. The tree format supports nested directories. Formats that
bind a fixed file set require later commits to include that set. A commit
writes the final names and contents of the staged files, using the saved
version of each unaffected file in retaining formats. RamFS publishes the
prepared batch after confirmed storage. Recovery validates the complete
journal generation before restoring it.

An approved owner review returns a nonzero, single-use token in `a2` and an
absolute guest deadline in nanoseconds in `a3`. With a zero token, `a3`
contains one of these verdicts.

| Verdict | Meaning |
| --- | --- |
| 0 | Preview. Also returned for an empty diff or a goal that allows owner review and has yet to complete successfully. |
| 2 | Conflict. The base revision, original source or destination has changed. |
| 3 | Postcondition failed. A source falls outside the rename scope or lacks required text, the durable batch is incomplete, or a preserved file is missing from the batch or has different contents. |
| 4 | Review unavailable. The kernel cannot prepare publication, represent the deadline or allocate a token. |
| 5 | Supervisor review required. A passing delegated review issues or renews approval. |

The first passing review starts a 60-second token lifetime on the kernel's monotonic
clock. The RV64 kernel scales the RISC-V time counter using
`/cpus/timebase-frequency` from the firmware device tree. At the QEMU
`virt` default of 10 MHz, each tick is 100 nanoseconds. A passing review
reuses a live token. For a
timed goal, the owner review and delegated receipt report the earlier of
the token and goal deadlines. When the review token
expires before the goal deadline, a passing review
issues a fresh token. The goal deadline stays fixed. A blocked verdict
(2–4) clears the token and leaves the frozen diff available. A failed copy
returns -1 before checking the changes or altering their token. Preview
mode preserves the existing review state.
Discard, cancellation, goal expiry, successful close and owner exit invalidate the token.
Revoking a file grant discards the whole batch if a change depended on that
grant and invalidates its token. The discarded content flags in calls 37,
57 and 66 use bit 0 for a replacement and bit 1 for a file creation.

Call 62 checks the caller, goal state, token and any requirement for
supervisor approval. The optional digest check compares the caller's
expected hash with the staged batch from call 74 mode 2. A mismatch on a
live review returns 11 and records `digest-mismatch` in the publication
audit. The owner can retry with the same approval while it is live.
Other attempts with a matching, authorized token consume it. The call
returns 3 if only the token has expired. The batch remains staged for
review or discard. Once the goal expires, call 62 returns -1 for the former
token and the diff is empty. With a live token, it repeats the RamFS checks
before updating any names. A failed check preserves the public files and
staged diff. Success updates all names in the same syscall, advances the
revision once and clears the diff.

For a durable goal, call 62 validates the approval and prepares the batch
before writing to the alternate journal slot. The tree format includes
the saved files' ancestor directories. All sector writes and the flush share a
two-second guest deadline. [Tree journal walkthrough](qemu-walkthroughs.md#persist-a-reviewed-workspace-rename)
Since 0.2.9, the shell sleeps while VirtIO block interrupts advance the
append. Other tasks can run. The kernel retains the prepared batch until
the storage result is known. A competing file revocation or preview waits
for the commit to settle. If the goal deadline passes during the append,
goal expiry is applied after recording the commit outcome.
After a confirmed flush, the call publishes the entire batch and returns 0.
If storage fails before any sector is submitted, the call returns 9. Once
a sector has been submitted, a failure before the flush is confirmed
returns 10 for an unknown storage outcome. Both failures consume the
approval and preserve the original names in the running guest. The batch
remains staged for review or discard until goal cleanup. A journal I/O error
disables further journal writes for that boot.

For a flushed durable commit or an unknown outcome, `a2` returns the
nonzero journal generation and `a3` returns the slot's 32-bit CRC-32,
zero-extended to an RV64 word. Both registers return zero for the other
defined results, including a successful volatile rename. Boot reports the
generation and checksum of the selected record. Compare the two values on the
first boot of the same disk image after the attempt, before another durable
write can reuse the generation.
[Single-file walkthrough](qemu-walkthroughs.md#persist-a-reviewed-rename) · [Pair walkthrough](qemu-walkthroughs.md#persist-two-renames-in-one-commit)

Public file and directory creation or removal, truncating opens, nonempty
writes to linked files and publication advance the revision. A mutation
requiring a new revision fails if the counter is exhausted.

Successful publication, cancellation, goal expiry, close or owner exit
releases the preserved files.

Call 63 retains an ordinary linked writable file while the goal is ready.
A goal with two publication slots can use call 63 twice for distinct files.
The pair can be two rename grants or any two exact grants for renames and
replacements. The agent's issued handles carry read access and the staging
permission for each file. Ordinary direct children receive read access to
the first file. Delegating a file to a helper requires a delegable grant.
A nonzero destination length binds the
agent's issued handle to one valid basename in the source directory. The
kernel copies the name at grant time. Call 64 verifies that the caller is
the goal's live agent, its descriptor carries this goal's rename permission,
and any bound basename matches the proposed name. It uses the same staging
limit, basename checks and publication rules as call 61. By default the owner
can review it directly or delegate one review through call 72. Only the owner
can commit it.
Mode 1 takes the name from the live descriptor. A staging grant created
without an exact basename is insufficient for this mode.

Mode 2 lets a live agent inspect the pending basename it staged through a
descriptor in the current goal. The kernel checks the source identity and
the original launch that staged it. The caller receives the basename and
transaction's base revision. A missing stage, closed or revoked grant,
proposal staged by another caller, or unusable output buffer returns -1.

Mode 3 stages the exact replacement retained in its live file grant.
Only the direct agent holding that grant can use the mode. Publication
scope, postconditions and independent review apply as for the owner's
replacement. Revoking the grant discards the agent's proposal and clears
its approval. [Replacement grant walkthrough](qemu-walkthroughs.md#grant-an-agent-an-exact-replacement)

Mode 4 previews the replacement that the calling launch staged through
its live replacement grant. The caller receives the captured base
revision and the exact proposed bytes. An empty replacement succeeds with
length zero. A missing proposal, revoked grant, a stage issued by another
caller or an insufficient output buffer returns -1.

Mode 5 stages bytes supplied by the direct agent. It requires a live
size-limited grant for that file in the current goal. Call 63 captures
the public RamFS revision at grant time. Mode 5 rejects a changed revision,
bytes above the bound, or a call through an exact or read-only grant.
Mode 3 requires an exact grant. Both staging modes use the same publication
scope and review rules. Mode 4 can preview either kind of proposal.
[Size-limited replacement walkthrough](qemu-walkthroughs.md#let-an-agent-propose-a-bounded-replacement)

Call 63 can also grant delegation to one helper. Set `a4` to one plus
the helper selector. The input starts with a one-byte basename length,
followed by the 1–64 basename bytes and 0–64 exact argument bytes. The
derived helper descriptor carries read access and the original goal's
revocation identity. Staging stays with the direct agent. The existing
goal tool list and budgets apply to every helper launch.

Call 66 accepts the owner's open goal handle in any goal state. It releases
the references held by the pending batch and invalidates its review token.
The owner can discard a proposal even when its review returned no token.
The public file and RamFS revision stay intact. The goal retains its lifecycle
state, file grants, preserved files, budgets and audit history. A ready or
running goal can stage a replacement under the same rules.

### Delegating a rename review

Bit 5 or bit 7 of the creation flags requires an `echo` supervisor review
for the goal's lifetime. Review can be combined with file scopes, budgets
and timeouts.
An owner review that copies the pending diff returns the names, a zero
token and verdict 5.
Direct inspection preserves an existing approval and its deadline.
Call 62 requires the approval that the kernel recorded for the batch
when it queued a passing supervisor receipt.

Call 72 requires a successfully completed goal with a pending diff and
an available reviewer slot. The kernel checks the requested program
against the goal's policy and binds the batch to a fresh supervisor launch.
It queues an empty `ReviewRename` request (kind 10).
The reviewer starts with an empty RamFS handle table and runs outside the
goal's membership and byte budgets. Reading the request through call 25
leaves the grant available. Call 24 cannot issue this assignment.

An external reviewer must exit within two seconds of launch or before the
goal deadline, whichever comes first. The timer cancels the launch with
reason `deadline`, clears its queued reply and invalidates any approval
issued by that launch. The waiting shell becomes runnable. If the goal
deadline expires too, normal goal expiry discards the batch.

Call 75 mode 1 copies the batch's 32-byte SHA-256 digest followed by the
complete diff in call 74's format. The preview leaves the review grant
available. Mode 4 lets that same live launch read the complete original bytes
of a rename, replacement or deletion at the previewed revision. The index follows the
preview order. The original source must still be linked at the captured base.
An empty original returns zero bytes. A creation, an out-of-range entry, a
stale base, or a call without a matching preview returns -1. Reading leaves the
review grant available for a verdict. In mode 2, the same launch supplies the
matching digest from its preview. RamFS then checks the revision, sources,
destinations and goal postconditions. A passing review returns 1 in `a2`.
A blocked review returns 2–4. The kernel queues a `RenameReviewed` reply for the owner
under the reviewer's launch handle. Call 27 returns the reviewer's task ID
(task 5 for `echo`) and five little-endian RV64 words in the payload.

The embedded `echo` reviewer uses modes 1 and 2. Mode 0 remains available
to its reporting slot for callers that combine preview and approval.
An external reviewer receives the preview through mode 1 and submits an
approval request through mode 2 or a rejection through mode 3. Rejection
requires the same preview digest. It clears an earlier approval, keeps the
private batch available and records `rejected-by-reviewer` for each entry.
[External reviewer walkthrough](qemu-walkthroughs.md#require-an-independent-reviewer)

| Word | Meaning |
| --- | --- |
| 0 | Reviewer launch handle |
| 1 | Goal handle |
| 2 | RamFS base revision shared by the staged batch |
| 3 | Owner's commit token on success, zero on a blocked review |
| 4 | Absolute guest deadline in nanoseconds on success, the reason the review was blocked (2–4 above), or 6 for explicit rejection |

If the destination is too small or invalid, or the reply mailbox is full,
call 75 returns -1 and the reviewer can retry. Modes 2 and 3 also return -1 for
a missing preview or mismatched digest and leaves any existing decision
available. Delivering either verdict consumes the grant. A blocked review clears
any earlier token. Removing the pending batch or ending the reviewer launch
invalidates unused authority. A later goal or batch needs a fresh grant.
Only the owner's receipt carries the token. Publication requires the
owner's explicit call 62 and its final RamFS checks.

## Goal membership and delegated authority

The shell owns the goal and controls its agents. Calls 47, 49, 54 and 60 also
accept `CURRENT_AGENT` (zero) when the calling task is itself the goal's live
agent. The kernel resolves its original launch and agent handle. Only the shell
can delegate by supplying an explicit agent handle. An unauthorized caller
or a stale handle returns -1 in `a0`.
The run calls accept a ready goal or a running goal with a place left. They
return -1 for an unknown selector or start mode, a busy program slot, a full
goal, a second agent, insufficient available bytes, or exhausted handles.
A failed launch preserves goal membership, grants, reservations and launch handles.

The kernel binds the child to the goal before its first instruction.
The agent run calls also create and bind the agent in that operation.
Call 56 queues a typed request before the agent starts. Bit 0 starts it
suspended. Bit 1 selects the explicit agent reply allowance in `a3`.
Otherwise the agent inherits the available balance. Bits 2–5 and 7–20 select
the request format. Bit 6 requests a durable checkpoint for the revision 2 or
7 `PlanDefinition` request or for a native MCP call.

| Format flags | Request kind | Payload |
| --- | --- | --- |
| All clear | `DelegateWithFile` (tag 4) | Two little-endian RV64 words for the helper selector and its reply allowance, followed by 0–64 literal argument bytes |
| Bit 2 only | `PlanIntent` (tag 5) | One intent byte. Intent 1 for `hello` pins `find-greeting@1`. Other legacy intents retain their original delivery behavior. |
| Bit 3 only | `PlanDefinition` (tag 6) | Two unsigned bytes for the intent and revision. Intent 1 with revision 1–8 selects a `find-greeting` definition for `hello`. Intent 2 with revision 1–5 selects the corresponding `organize-file` definition for `hello`. |
| Bit 4 only | `StageRename` (tag 7) | 1–64 bytes for a proposed basename, or zero bytes to use the exact basename bound to the grant. The agent calls 64 with its startup file descriptor. |
| Bit 5 only | `StageRenamePair` (tag 11) | One byte with the first basename's length, followed by both basenames in grant order. Each basename is 1–64 bytes. The request length determines the second length. |
| Bit 7 only | `HttpsProbe` (tag 16) | Empty request for `hello`, `external` or `external2`. It asks call 77 to admit the [goal's HTTPS operation](#goal-authorized-https). |
| Bit 8 only | `McpInit` (tag 17) | Empty request for `hello`, `external` or `external2`. It asks call 77 to admit the [goal's MCP initialization](#goal-authorized-https). |
| Bit 9 only | `McpList` (tag 18) | Empty request for `hello`, `external` or `external2`. It asks call 77 to admit the [goal's MCP tool discovery](#goal-authorized-https). |
| Bit 10 only | `McpCall` (tag 19) | Empty request for `hello`, `external` or `external2`. It asks call 77 to admit the [goal's MCP tool call](#goal-authorized-https). |
| Bit 11 only | `StageReplacement` (tag 20) | Empty request for `hello`, `external` or `external2`. The agent uses call 64 mode 3 to stage the replacement already bound to its file grant. |
| Bit 12 only | `ProposeReplacement` (tag 21) | 0–64 proposed replacement bytes for `hello`, `external` or `external2`. The agent uses call 64 mode 5 with a size-limited grant. |
| Bit 13 only | `StageGrantedFilePair` (tag 22) | One byte for `hello`, `external` or `external2`, with the operation mask described below. |
| Bit 14 only | `StageCreation` (tag 23) | Empty request for `hello`, `external` or `external2`. The agent uses call 64 mode 7 to stage the exact new file. |
| Bit 15 only | `StageDeletion` (tag 24) | Empty request for `hello`, `external` or `external2`. The agent uses call 64 mode 8 with its granted file handle. |
| Bit 16 only | `ReadFile` (tag 2) | A path of 1–64 bytes for `hello`, `external` or `external2`. Admission requires a directory grant. The agent resolves the path with call 17 and reads using its goal budget. |
| Bit 17 only | `Wasm` (tag 25) | An inline module of 1–64 bytes for `hello`, `external` or `external2`. The built-in worker evaluates the import-free module in user mode and sends its typed result under the reply budget. |
| Bit 18 only | `WasmFile` (tag 26) | A relative path of 1–64 bytes for `hello`, `external` or `external2`. Admission requires a directory grant. The built-in worker accepts up to 16,384 module bytes under the read scope and budget before evaluating them. |
| Bit 19 only | `WasmWithArgs` (tag 27) | A one-byte argument count from 1 to 4, that many little-endian `i32` arguments and 1–64 module bytes. |
| Bit 20 only | `WasmFileWithArgs` (tag 28) | The same count and `i32` arguments followed by a relative path of 1–64 bytes. Admission requires a directory grant. |
| Bit 21 only | `WasmMetered` (tag 29) | A little-endian `u16` options word with bit 15 enabling WASI stdout, bit 11 selecting command entry and bits 0–10 holding fuel 0–2047. An argument count and its encoded arguments precede 1–64 module bytes. |
| Bit 22 only | `WasmFileMetered` (tag 30) | The same options and argument fields followed by a relative path of 1–64 bytes. Bit 14 adds a 32-byte module SHA-256 after the options word. Bit 13 adds the one-byte length and 1–64 bytes of the stdin path after the optional module digest. Bit 12 requires bit 13 and adds a 32-byte stdin SHA-256 after the stdin path. These fields precede the argument count. Admission requires a directory grant. |
| Bit 23 only | `McpRead` (tag 31) | Empty request for `hello`, `external` or `external2`. Call 77 admits the [goal's configured resource read](#goal-authorized-https). |
| Bit 24 only | `NativeModelPlan` (tag 32) | Empty request for `hello`, `external` or `external2`. Call 77 admits the [goal's configured model plan](#native-https-model-plan). |

For fuel from 2,048 through 8,191, ABI 0.0.224 extends the header of tags
29 and 30. A little-endian `u16` marker `0x1000` is followed by a `u16`
options word and a `u16` fuel value. ABI 0.0.240 uses the same header to
admit fuel up to 16,383. The optional digests, path and argument fields
follow it. The original form encodes fuel up to 2,047.

Unknown flag bits, multiple format bits set, an unreadable buffer or the wrong
length fail before admission. For tag 6 the kernel also verifies that the
definition exists for the selected executable before consuming handles,
reserving bytes or launching the child. The kernel supplies the digest
from its boot image. The agent interprets the workflow and the kernel
checks the live grant at each effect. The organizer reads its startup
file and requests call 64, mode 1 when the pinned literal matches.
Revision 2 first requires a `search` decision from the host planner.
[File organizer walkthrough](qemu-walkthroughs.md#run-a-pinned-file-organizer)

The argument count is a single byte with values from zero to four.
Function mode encodes each argument as a little-endian `i32`.
Command mode encodes a one-byte length and its bytes for each argument.
The length fields and argument bytes total up to 64 bytes. Argument
strings can be empty and must contain no NUL bytes. These arguments
populate the WASI argument vector when the module's parameterless
`_start` export runs. The worker sends the four-byte
status and any captured stdout as one `WasiExited` reply under the goal's
reply budget. The worker exits with status 0 when a zero command status
was delivered and status 1 when the command status is nonzero or the
reply send fails.

Tag 11 requires two rename grants and two basenames of valid lengths.
The kernel supplies both task-local handles before scheduling the agent.
Register `a1` holds the first handle,
`a2` holds grant kind 3 and `a3` holds the second handle. `hello` uses
call 64 once per name and fails if either stage is rejected. The staging
audit records both attempts under the agent's launch handle. Review and
commit require successful goal completion.

Tag 22 requires two exact grants of the requested kinds in grant order.
The startup registers follow the same layout. `a2` is kind 3 for two
renames or kind 4 if either grant is for replacement or deletion. The SDK stages
both files in one call 64, mode 6. Pass the original handles and the same
operation mask used at launch. Mode 6 requires an empty pending batch.
It checks each grant and the combined batch before installing it. A failure
leaves the previous private state intact. The supervisor reviews the batch
after successful completion. [Two exact file grants](qemu-walkthroughs.md#give-one-agent-both-file-grants)

For rename and replacement pairs, bits 0 and 1 select replacement for the
first and second grant when set, and rename when clear. All other bits are
zero. If either grant is for deletion, set bit 7 and use bits 0–1 for the
first operation and bits 2–3 for the second. Operation 0 selects rename,
1 selects replacement and 2 selects deletion. Bits 4–6 must be zero.
Call 64 mode 9 lets an agent confirm the base revision of its own staged
deletion through the live grant.

Call 59 returns lifecycle state and the original agent's definition pin in
one snapshot. The first two bytes hold the intent and revision. The next
32 hold the binary SHA-256 in digest order. An unpinned launch returns
34 zero bytes. Only the shell that owns the agent can inspect it. A stale
handle, a short buffer or an invalid destination returns -1 before copying.

Calls 46, 48, 52 and 58 accept one regular file while the goal is ready.
The kernel retains each granted file independently of the shell's
descriptor, cursor and pathname. Closing or cancelling a ready goal, or
stopping its owner, releases these references. A direct launch uses the
first granted file with a fresh handle at offset zero in `a1`, file kind 2
in `a2` and 0 in `a3`. An agent with a tag 11 or 22 request receives both files.
Direct siblings get independent cursors, even after pathname reuse.
The kernel releases the goal's grant references when all places have
been used or the goal finishes. Exit, fault or cancellation closes any
handles the child still holds.

Call 57 withdraws all file grants for the goal and closes every descriptor
derived from them, including copies already held by helpers. If the
batch contains a rename staged through one of these grants, the call discards
the batch and invalidates its review token. Selectors 0 and 1 of call 73
include these discard rows. The discard flag in `a1` describes that same
revocation. The goal retains its preserved files.
Only the owning shell can call it. Each read and revocation runs
to completion on the boot hart. Bytes delivered earlier stay charged. A later
read using a revoked descriptor fails before copying or charging bytes. Other
opens of the same file keep their own authority and cursor.

Revocation succeeds when the goal has no outstanding grant. The owner can
attach a fresh grant while the goal is still ready. After revocation in a
running goal, later direct launches start with an empty handle table, and
requests to delegate the withdrawn file fail.

Call 48 lets the direct agent delegate to any eligible helper. Call 52 binds the
agent's handle to one helper program for delegation. Ordinary direct children
receive read access. Closing the agent's handle ends its ability
to pass that file on, even while the goal still holds a reference.

Call 58 binds the selected program and an owned copy of its literal argument
to the grant. A zero length pins an explicitly empty argument and ignores the
address. A nonempty literal must fit in a readable user mapping. Calls 54 and
60 must
present the exact bytes to receive the file. Call 49 omits the argument and
therefore receives denial code 12 on a pinned grant, including an empty pin.
A mismatch allocates no helper, file handle or reply reservation. Revoking a
ready goal's file also releases its pinned argument.

Call 60 resolves the requested file tool in the boot registry before helper
admission. The high 32 bits of the ID select the tool family and the low 32
bits select the exact revision. `text.search@1` has ID `0x0000000100000001`.
An unknown revision fails before any helper launch or budget reservation.

Mode 0 delivers an `Argument` request (tag 3). Mode 1 delivers the same
approved literal as `FileToolStdio` (tag 12) and installs both pipes.
In mode 1, `grep` reads stdin through EOF and checks it against the launch
literal before reading the granted file. It writes matching bytes to stdout.
It reports failures in its exit status and can include an empty typed error
reply. `hello` forwards output after collecting the helper's exit status.
A failed helper's partial output remains private to its parent.

Mode 2 delivers the approved literal as `FileToolMcp` (tag 13) and installs
both pipes. `grep` serves the local MCP session in user space. It exposes
`text.search` for the registered `text.search@1` and compares the decoded
pattern with the launch literal before reading from the granted descriptor.
Each stdout byte, including JSON syntax and newline delimiters, consumes
the helper's reply allowance through call 30. Waiting on the helper reports
exit status 0 for a match, 1 for a clean session without a match and 2 for
a failed search or stream. The kernel counts a clean no-match exit as a
completed member when calculating the goal result. Call 60 rejects
unrecognized modes. [Run the MCP session in QEMU](qemu-walkthroughs.md#invoke-a-registered-file-tool-over-mcp)

Calls 47, 49, 54 and 60 check the goal's delegation rule before checking
the program slot or reserving resources. A program rule requires the helper
to resolve to the allowed executable. A tool rule requires call 60 with the
exact registered ID and revision, even when a program request names the same
executable. Direct goal and agent launches use their ordinary admission rules.
On admission they transfer a byte count from zero up to the agent's remaining
allowance before the helper's first instruction. Both shares count toward
the goal's reserved total. Call 47 starts the helper with zero in `a1`, `a2`
and `a3`. Calls 49, 54 and 60 check the selected helper against the recipient on the
agent's open delegable handle before allocating a read-only handle with an
independent cursor.
The new file handle arrives in `a1` and file kind 2 in `a2`. Register `a3`
carries the pipe handle for call 60 in mode 1 or 2 and zero otherwise.
The kernel commits the file grant, reply reservation and launch together.
The caller receives the helper handle and owns its reply and wait result.
The shell receives events for the launches it issues, including helpers it
launches on behalf of an agent. Across different live parents, a stopped
program slot stays busy while its old parent has a pending reply, wait
result, shell event or open pipe reader. This lets the parent collect the
result even when another caller tries to launch the same program.

Calls 53, 54 and 60 copy up to 64 literal argument bytes into the launch mailbox
before the child can run. The child reads the argument with call 25. The
selected delivery mode determines the tag even for an empty argument.
Invalid arguments fail before admission or reservation.

### Local search checkpoint

With bits 3 and 6 set, call 56 admits `find-greeting@2` to a ready,
untimed goal with two child slots and a writable `CLVCHK01` journal.
The journal must be empty or hold a validated cancellation with room
for the next pause and terminal generations.
The goal needs finite read and reply budgets, with at least 18 read bytes
remaining and at least 36 reply bytes for the agent's reservation. Any finite
helper read balance must also have at least 18 bytes remaining. The kernel
checks both read allowances before it allocates a child or reserves reply
bytes. The file grant must pin the built-in `/hello.txt` to `grep` with the
argument `Hello`, and goal policy must allow `text.search@1`. Normal helper
authorization and charging apply to the search. Both CPU allowances and
both writable-page ceilings can be finite. CPU exhaustion before the pause
aborts the save.
[Check the checkpoint read allowance](qemu-walkthroughs.md#check-the-checkpoint-read-allowance)

A digest-pinned external worker can use the same local checkpoint. Both
the program selector and its ELF digest are recorded with the pause.
Resuming after reboot requires that image in the original slot. An absent
or different image returns -1 in `a0` and status 3 in `a3` before any
disk write or recovered goal admission. A matching image resumes under
the original program identity and forwards the saved helper reply.

When the helper exits successfully, the kernel prepares a pause record
with its `Matches` reply, both read limits, read and reply spending, both
CPU balances and any configured writable-page ceilings. The optional helper
ceiling follows the whole-goal ceiling as a little-endian 64-bit page count.
With both words present a zero whole-goal ceiling means unlimited, and the
helper ceiling is positive. Both words precede the optional executable pin.
Older records without a helper ceiling recover with an unlimited helper
allowance. Recovery checks the receiving program against the whole-goal
ceiling before writing the terminal record and restores both limits. The
parent waits for VirtIO block interrupts to advance the write and flush under the 500 ms
storage deadline. Other tasks can run during that wait. After a confirmed
flush, the kernel suspends the parent
before it forwards the reply and wakes the shell if it was waiting on the
child. A submitted pause can finish after the shell exits and recover on
the next boot.

Direct agent control and goal cancellation for that launch wait for the
pause save to settle. If the save fails, the kernel reports the storage
outcome, exits the agent with code 2 and keeps the previous validated
record in memory. [Local checkpoint pause wait](qemu-walkthroughs.md#verify-a-local-checkpoint-pause-disk-wait)

Call 41 with the live agent handle saves the completed reply and final
budget counts before it queues the reply on that launch. Goal cancellation
saves a distinct terminal state before discarding the reply. A new search
uses the next two generations and the new goal's file grant and budgets.

A local paused checkpoint on an unwritable journal returns -1 in `a0` and
5 in `a3` before preparing the reply or admitting a recovered goal.
The shell prints `checkpoint journal writes unavailable`.

Since 0.2.10, a live or recovered resume parks the shell during the
completion write and flush. Both share a 500 ms storage deadline. The
kernel retains the prepared reply, any host receipt and the recovery
launch until storage settles. A confirmed flush lets the saved syscall
publish the result and charge it once. A storage failure returns -1 in
`a0` with 0 in `a3` and preserves the prior checkpoint state in the
running guest. If a submitted append cannot be confirmed, the kernel
prints its generation and checksum with `agent checkpoint storage
outcome unknown`. Recovery validates the journal again at the next boot.
[Checkpoint resume wait](qemu-walkthroughs.md#verify-a-checkpoint-resume-disk-wait)

After reboot the shell can use call 41 with `a0` set to zero and no open
goal. The kernel validates the saved definition pin and the reply reservation,
flushes the completion record, and completes the reply step under fresh
handles. On success `a0`, `a1` and `a2` contain the agent, child and goal handles
respectively. The new goal carries forward the recorded read limits, read
and reply spending, both CPU balances and the guest-only policy. Both read
balances include the recorded bytes because the `grep` helper performed the
search's read. The kernel charges reply bytes for forwarding the saved
result. Forwarding uses zero user-mode CPU time. The continuation has
reply authority and fresh audit histories.
Tags 1 and 3 represent ordinary paused and completed records. Tags 0x81
and 0x83 select guest-only, 0x41 and 0x43 select offline, and 0x21 and 0x23
select Confidential. Tags 0xA1 and 0xA3 select Internal. The reader also
accepts the 0x11 and 0x13 tags used for 133- and 166-byte Internal local
records in Core 0.11.238. Both retained records must use the same policy.
The checkpoint status query reports
policy value 4 for Confidential and 6 for Internal in `a1`. A failed or
unconfirmed write leaves the reply private in the running guest.

The 125- and 133-byte local result formats carry four little-endian 64-bit
CPU fields after the original 93 bytes. The first pair is the goal limit
and used nanoseconds. The second pair is the helper limit and used
nanoseconds. Zero limits mean unlimited. A finite limit reflects a whole
number of milliseconds and exceeds the recorded usage. Helper usage
cannot exceed total usage. The 93-byte format decodes with unlimited CPU
allowances and zero recorded usage.

The 133-byte format appends one little-endian 64-bit helper read limit in
bytes. Zero means unlimited. A finite limit must cover the recorded read
bytes. Both older formats decode with an unlimited helper read allowance.
Embedded workers use the 133-byte format for new paused and completed local
results. A pinned external worker appends its one-byte program selector
and 32-byte ELF digest to that format. The completed record must preserve
the identity from its paused record.
[Compare budgets after checkpoint recovery](qemu-walkthroughs.md#compare-cpu-balances-after-checkpoint-recovery)

With no open goal, the boot shell can query the saved checkpoint using
call 39 with `a0=0` and `a1=AGENT_STATUS_CHECKPOINT` (1). The read-only
query returns the last validated guest journal state in `a0`. Values 0–3
indicate a local paused, completed, cancelled or legacy consumed record.
Values 4–6 indicate a host pending, completed or cancelled record.
The policy in `a1` is 0 for grant-controlled, 1 for guest-only, 2 for a
record without a stored policy or 3 for offline. Register `a2` is 1 when journal writes
are available and 0 otherwise. Register `a3` holds the nonzero generation
of the confirmed record. An unconfirmed write leaves this generation in
place until recovery validates the disk again. An unavailable record or
unauthorized caller gets -1 in `a0`.

View 2 is available for paused local, pending host and completed external checkpoints. It
copies the saved ELF digest and reports whether the original slot holds
that image in the current boot. It returns -1 for a missing record,
destination failure, unauthorized caller or open goal.

The boot shell can cancel a recovered paused local checkpoint or pending host
checkpoint with call 37 using `a0=0` and `a1=GOAL_CANCEL_CHECKPOINT` (1)
while no goal is open.
The shell sleeps while VirtIO block interrupts advance the cancellation
write and flush under the 500 ms storage deadline. The kernel returns 0
after a confirmed flush. Call 37 with the current goal handle uses the
same wait for a live checkpoint and stops the goal's children after the
flush. An unconfirmed save preserves the prior checkpoint and any live
child in the running guest.

On failure both modes return -1 in `a0`. The reason in `a2` is 0 for an
unavailable goal, checkpoint or caller, 1 when an open goal prevents
recovered cancellation, 2 when journal writes are unavailable, or 3
when cancellation could not be confirmed.
[Checkpoint cancellation disk wait](qemu-walkthroughs.md#verify-a-checkpoint-cancellation-disk-wait)

To read a completed checkpoint, the shell uses call 27 with mode 1 or 3
in `a3`. Set `a2` to one plus the program selector to require a matching
record, or to `NO_CHILD_HANDLE` to accept any completed checkpoint.
Mode 3 combines `RECV_CHECKPOINT`
and `RECV_SHOW_PROTECTED`. A saved guest-only reply returns -2 in mode 1
before copying bytes. This protection follows the record after reboot.
Registers `a0` and `a1` supply the user stack destination and capacity.
On success the call copies the saved reply and returns its length in `a0`,
read bytes spent in `a1`, and reply bytes spent in `a2`. The low byte of
`a3` is the reply kind. The high bits are zero
for a local checkpoint or one plus the number of spent host calls for a
host checkpoint. This read can be repeated from a read-only image and adds zero
charges. The kernel requires a completed record with the current definition
pin. Other states, unauthorized callers and invalid buffers return -1.
Existing single-byte consumed records remain terminal. A reboot after the
completion flush can recover the saved reply even if the mailbox step
was interrupted.
[Checkpoint walkthrough](qemu-walkthroughs.md#resume-a-local-search-checkpoint)

### Host MCP search checkpoint

Call 56 with bits 3 and 6 admits `find-greeting@7` with a writable, empty
`CLVHCP01` journal and an available bridge. The goal must be ready and
untimed and have unlimited CPU allowances, one child slot, a zero-byte
read limit, the exact `host.text.search@1` grant and a finite reply budget with
at least 20 bytes reserved. It takes no file grant and bit 0 must be clear. The goal must allow
broker egress. A guest-only goal receives call 56 failure reason 1 before
launch or pending journal creation. The kernel holds the admitted agent
suspended for the receipt.

The disk header contains the eight-byte magic, the broker's 16-byte session
ID and zero padding. The pending record (tag 5) contains that ID, the
34-byte definition pin, the tool ID, reply limit and reservation. The last
three fields are little-endian 64-bit words. The checkpoint is bound to one
broker session for its lifetime.

A digest-pinned external worker can use the same host checkpoint. Tags 7
and 8 identify its pending and completed records. They append the one-byte
program selector and 32-byte ELF digest after the budget fields. In a
completed record, the saved receipt follows that identity. Recovery
requires the matching ELF in the same slot before requesting a receipt.

A finite writable-page ceiling sets bit 7 of the tag and adds one positive
little-endian `u64` after the reply reservation. The recovered goal keeps
that ceiling. If the receiving task needs more pages, the kernel leaves the
record pending before it asks the broker for the saved result. Older records
recover with an unlimited ceiling.

Call 56 parks the shell while the pending record writes and flushes under
the 500 ms storage deadline. The kernel submits the search after a
confirmed flush. On a rejected or unconfirmed save, the kernel reports the
storage outcome, exits the child with code 2 and releases its reply
reservation. The call returns the admitted handles for collection.
If a pending record survives a reboot, recovery looks up the saved
operation ID. An absent broker receipt reports an unknown outcome.

The dispatch frame is a 36-byte tool request with selector 6, the
operation ID at offsets 12–27 and the little-endian goal handle at offsets
28–35. Its request ID is the child launch handle. The broker records the
operation and its reservation together before contacting the tool. Call 41
queries the result over a 28-byte tool request with selector 7, the saved
operation ID and a fresh request ID. The broker selects the receipt only
from the session bound to this image.

The lookup reply uses kind 5. Status 5 alone reports an unknown outcome.
A settled reply uses the tool's status, then one byte for calls charged
and the optional result text. Before publishing a typed `Matches` or
`HostToolFailed` reply, the kernel flushes the completed record (tag 6)
with the same fields and the receipt appended. Its byte charge is the
length of the typed reply. A live or recovered resume rechecks the pinned
definition and limited tool scope. After recovery the new goal can only
finish the reply.

Call 41 checks that the journal can accept the completion record before
requesting a host receipt. An unwritable pending checkpoint returns -1 in
`a0` and 5 in `a3`. Its saved reservation remains pending.

Call 41 accepts two receipt modes for both live and recovered checkpoints.
With `a1=0`, a pending lookup returns -1 in `a0` and 1 in `a3`. With
`a1=1` (`RESUME_WAIT_FOR_RECEIPT`), the shell sleeps while the lookup is
pending. A complete matching reply wakes it through the VirtIO-console
receive interrupt. If the broker reports an unknown outcome or the ten-second
lookup deadline expires, either mode returns -1 in `a0` and 2 in `a3`.
The checkpoint stays pending. A later resume issues a fresh lookup for the
same operation and preserves the original host-call accounting. Other errors,
including an unsupported mode, return -1 with 0 in `a3`. An external
program mismatch returns -1 with 3 in `a3` and preserves the pending record.
Once a usable receipt arrives, either mode waits for the completion
record to flush under the storage deadline above. The kernel uses the
retained receipt to finish the saved resume.

Call 37 cancels a pending host checkpoint using the same storage wait. A
confirmed flush of the terminal record (tag 4) releases any guest receipt
lookup. The original call retains its accounting in the broker journal,
including its reservation when the outcome is unknown.
[Host checkpoint walkthrough](qemu-walkthroughs.md#recover-a-host-mcp-search-checkpoint)

### Native MCP checkpoint

Call 56 accepts `RUN_CHECKPOINT` with `RUN_MCP_CALL`, `RUN_MCP_READ` or
`RUN_NATIVE_MODEL_PLAN` for the built-in `hello` agent or a digest-pinned
external agent. The ready goal needs one child slot, only the grant for
the requested HTTPS operation, no file grant and a positive, finite reply
reservation. It also needs a configured TLS peer and a writable
`CLVCHK01` journal. A read uses the URI pinned in the peer policy.
Guest-only and offline policies block launch and record a shell-attributed
denial for the requested operation. Internal goals can checkpoint the
approved model plan. They deny MCP checkpoints.

Before the agent can run, the kernel flushes tag 9, the one-byte peer
selector and the 32-byte peer policy fingerprint. A write failure stops the
agent before dispatch. A peer requiring an MCP bearer token must have it set
before an MCP launch. A missing token leaves the grant and journal available.
The one-use MCP token stays in guest memory.
The goal deadline also applies during storage admission and bounds the
network exchange. A deadline reached before a terminal result preserves
the pending record.

After reboot, `agent status` reports `checkpoint=native-pending`. Call 41
returns -1 with reason 4 in `a3`, and the shell prints an unknown outcome
for the saved operation. Recovery leaves the journal
and network untouched. `goal cancel --checkpoint` can retire a pending
record after the live goal is closed. Cancellation flushes tag 13 for
`hello` or 14 for an external worker, with the original peer and executable
identity. The next boot reports `checkpoint=native-cancelled`. The
operator can then authorize a fresh goal with its own grant.

Resource checkpoints set bit 5 of the journal tag for pending,
completed, cancelled, RPC error and reply limit records. The remaining
fields have the same encoding as tool checkpoints.

Model checkpoints set bit 6 of the journal tag for pending, completed,
cancelled and reply limit records. Their peer policy digest also pins
the Ollama paths and the fixed request template, including its response
schema and token limits.

For an Internal model checkpoint, bit 7 of the peer byte carries the
classification. Both records retain that bit and the same peer selector
and policy digest. `agent status` reports `egress=internal`.
`recv --show-protected --checkpoint hello` explicitly reads the saved
decision.

Model records with an owner-supplied ceiling also set bit 7 and store the
little-endian 64-bit ceiling after the peer policy and any external ELF
identity. The pending and terminal records carry the same ceiling. A
replacement starts with the new goal's ceiling. Uncapped records keep
their earlier layout. Call 39 view 7 returns 0 in `a0`, the saved ceiling
in `a1` and its generation in `a2` for a checkpoint with matching peer
policy. Otherwise it returns -1 in `a0`. The shell prints that value as
`checkpoint_model_token_ceiling=`.

A finite writable-page ceiling sets bit 6 of the peer byte. It adds one
positive little-endian `u64` after the executable identity and token ceiling
when present. Pending and terminal records carry the same page ceiling.
The host can verify it from the journal with the peer policy and outcome.
The kernel checks the live goal's ceiling before it writes a pending record.

The native checkpoint view distinguishes pending, completed, failed and
cancelled records. State 10 (`NativeFailed`) retains the original peer
fingerprint and traffic totals. Bits 0 and 1 of the native metadata
flags report a peer-policy match and the presence of traffic totals.
Bits 2–3 encode 0 for no failure, 1 for an MCP tool failure, 2 for an
exceeded checkpoint reply allowance or 3 for a verified MCP RPC error.
Bit 4 identifies a resource read. Bit 5 identifies a model plan. A nonzero
reason requires recorded traffic. `agent status` reports the saved resource
or model operation in `checkpoint_https_operation=` and failures as
`checkpoint=native-failed` with the reason in `checkpoint_https_terminal=`.

A successful native exchange appends tag 10 with the same peer binding,
two little-endian 64-bit frame byte totals (transmit and receive), and the
verified reply. MCP replies use a UTF-8 line of up to 64 bytes. Model
replies use the [five-byte plan](#native-https-model-plan) with the saved
decision and reported token counts. The kernel waits for the
flush before allowing the agent to collect the result. A failed flush
returns HTTPS status 23 to the live agent. An exchange that ends without
a verified receipt leaves the pending record. Recovery preserves the
unknown outcome without dispatching another exchange.

A verified MCP tool failure also settles the checkpoint. Tag 15 for
`hello` or 16 for an external worker retains the same peer binding and
frame totals. The saved reply is `McpCallFailed` with one status byte.
The provider's error body stays outside the journal.

A matching MCP JSON-RPC error settles the exchange with status 17.
Tag 19 for `hello` or 20 for an external worker retains the same peer
binding and frame totals. Recovery returns the one-byte status through
`McpCallFailed` or `McpReadFailed` according to the saved operation.
The journal contains the typed status and traffic.

If the verified result exceeds the agent's remaining reply reservation,
tag 17 for `hello` or 18 for an external worker keeps the peer binding and
frame totals. The kernel withholds the result bytes and delivers status 24
to the live agent and on recovery, using operation-specific failure
envelopes. A model reply limit uses `NativeModelPlanFailed` and appends
only the reported prompt and generation counts as two little-endian
16-bit words. Earlier model limit records still recover their failure
and traffic totals.

External native records use tags 11 and 12 for pending and completed.
They place the program selector and its 32-byte ELF digest directly
after the peer policy digest. The boot shell pins that ELF on goal creation.
Inspecting the external result requires the matching boot slot, ELF and
peer policy. The status view still identifies the saved ELF if it is absent
or mismatched at boot.

After reboot, `checkpoint=native-completed` reports the terminal record.
`recv --checkpoint hello` inspects its saved reply and byte count with no
network operation. The boot configuration must match the saved peer policy.
The saved reply counts its own bytes even if the original agent stopped
before it could send them to the live shell.

`agent run --replace-checkpoint GEN <program> --mcp-call` or
`--mcp-read` or `--native-model-plan` starts a new authorized exchange on
the same journal once `GEN` identifies its terminal native record.
Call 56 uses the native checkpoint flags and an eight-byte little-endian generation in the
request buffer. The agent receives an empty request of the selected
kind. The kernel checks the generation and flushes the next pending
record before dispatch. Ordinary checkpoint launches leave completed
records available for inspection.

For `agent_status` with `a0=0` and `a1=3`, the boot shell supplies an
output address in `a2` and a capacity of at least 48 bytes in `a3`. With
no goal open, the kernel copies the recorded 32-byte peer policy digest
followed by two little-endian 64-bit frame byte totals (zeros for pending
and cancelled records). It returns 48 in `a0`, the peer in `a1`, flags in `a2`
and the record generation in `a3`. Flag bit 0 means the peer policy
matches this boot. Bit 1 indicates that the frame totals are present.
`agent status` displays this metadata without copying the saved reply.

For `agent_status` with `a0=0` and `a1=6`, a terminal model record with
a matching peer policy returns prompt tokens in `a0`, generated tokens
in `a1` and the generation in `a2`. When measured usage is available,
the shell displays it alongside the same generation's checkpoint status.

## Audit records

Only the boot shell can read audit records. It supplies the original handle
of the open or most recently closed goal. Calls 50, 51, 55 and 65 copy up to
four retained entries in one call, oldest first. Call 73 copies one
publication entry by index.
A short buffer or a nonzero capacity extending outside the caller's stack
returns -1 before copying any bytes. Zero capacity succeeds for an empty audit.
Reads preserve the entries and the overwritten count, which saturates at
the largest RV64 unsigned value. [Snapshot lifetime and replay](#replay-after-goal-close)

### Delegation audit

Call 50 with view 0 reads the delegation decisions from calls 47, 49, 54 and 60.
Use `goal audit` for the open goal and `goal audit --last-closed` for the
saved delegation history.
The kernel records accepted and denied requests after authenticating the
caller and resolving the agent handle. Each 104-byte entry starts with nine
little-endian RV64 words followed by 32 digest bytes in SHA-256 order.
The words hold the agent handle, requested program selector, requested reply
bytes, file flag (0 or 1), decision code, helper launch handle, caller,
tool state and requested tool ID. On acceptance, code 0 accompanies the
new child's handle. On denial, the code identifies the first failed check
and the handle is zero. A caller of zero identifies the shell. A nonzero
caller is the calling agent's original child launch handle.

Tool state 0 identifies an ordinary program request and has zeroed tool
fields. State 1 records an unresolved ID with a zero digest. State 2 records
the exact registered ID and the digest of its embedded ELF, including when
the live grant denies the request. For an unresolved ID the program word is
all ones and the unknown-selector denial uses code 2. The shell displays
that denial as `unknown-tool`.

| Denial code | Reason |
| --- | --- |
| 1 | Agent already finished |
| 2 | Unknown program selector |
| 3 | Program slot busy |
| 4 | Launch handles exhausted |
| 5 | Goal child limit reached |
| 6 | Insufficient reply bytes in the agent's reservation |
| 7 | Agent has no open delegable file |
| 8 | RamFS file handles exhausted |
| 9 | The agent's file grant does not permit the selected helper program |
| 10 | Invalid argument length, caller buffer or tool mode |
| 11 | The goal does not allow this program as a delegated helper |
| 12 | The file grant requires an argument and the launch omits it or supplies different bytes |
| 13 | The goal requires an exact tool revision and this delegation requests a program or a different registered tool |
| 14 | The shell requested raw or MCP stdio for a guest-only helper (`guest-only-stream`) |
| 15 | The delegated helpers exhausted their shared CPU allowance (`helper-cpu-budget`) |
| 16 | The helper would exceed the whole-goal or shared helper writable page ceiling (`writable-page-budget`) |

### File grant audit

Call 50 view 5, with `a4=0`, returns up to four file grant decisions from
the open or most recently closed goal. Each decision contains two
little-endian RV64 words for the grant mode and decision. Modes 0–8 select
read, delegation, rename, rename and delegation, exact replacement,
bounded replacement proposal, deletion, directory, and a read-only
pair. Decision 0 means granted.
Codes 1–7 report goal not ready, outside policy, no grant slot, invalid
source, protected source, invalid destination, and duplicate source.

The kernel attributes these decisions to the boot shell. The audit
preserves the mode and outcome without storing names, contents or
arguments. Use `goal audit --file-grants [--last-closed]`.

### Egress denial audit

Call 50 with view 1 reads guest-only, offline, Secret and Internal policy denials. The kernel
authenticates the live goal agent and records denied HTTPS or broker
submissions before grant consumption or dispatch.
A denied console write identifies the live goal member and is recorded
before the kernel reads the caller's buffer. The host-backed checkpoint
record identifies the shell and is recorded before child creation or
writing a pending checkpoint. A Secret checkpoint denial records the shell
as the caller before any local or external checkpoint launch. An
Internal MCP checkpoint denial records the requested MCP operation.

For view 1, `a4` selects all operations (0) or one operation from the table
below. The kernel returns the corresponding denial total for the open goal
in `a2`. Totals include overwritten rows and saturate at the largest
unsigned RV64 value. Each snapshot returns the last four rows across all
operations and their shared overwritten count in `a1`.

Each entry contains three little-endian RV64 words. The first word is the
caller's original child launch handle, or zero for the shell. The second
holds the operation code below. The third holds denial code 1 for
`denied=guest-only`, 2 for `denied=offline`, 3 for `denied=secret` or 4 for
`denied=internal`.
The record contains only these kernel-supplied
fields. Use `goal audit --egress` while the goal is open. Console write
denials display `caller=member` and the calling child's launch handle in
`caller_child`. This applies to agents, helpers and ordinary goal children.

| Operation code | Operation | Watch trigger |
| --- | --- | --- |
| 1 | Native HTTPS probe (`https-probe`) | 8 |
| 2 | Native MCP initialization (`mcp-init`) | 9 |
| 3 | Native MCP discovery (`mcp-list`) | 10 |
| 4 | Native MCP invocation (`mcp-call`) | 11 |
| 5 | Host plan request (`host-plan`) | 12 |
| 6 | Host tool request (`host-tool`) | 13 |
| 7 | Host-backed checkpoint launch (`host-checkpoint`) | 14 |
| 8 | Direct UART write (`console-write`) | 15 |
| 9 | Native MCP resource read (`mcp-read`) | 23 |
| 10 | Native model plan (`native-model-plan`) | 25 |
| 11 | Checkpoint launch denied by classification (`checkpoint-save`) | 26 |

`goal observe --replay-egress` evaluates the threshold against the total in
`a2` from one call 50 snapshot. `--operation NAME` selects the corresponding
operation total. The shell displays the first retained matching operation
and caller when available.
[Egress denial replay](qemu-walkthroughs.md#replay-an-egress-denial-rule)

### HTTPS exchange audit

The boot shell can also select view 4 to read the four most recent HTTPS
admission denials, including after goal close. Each row has four little-endian
64-bit words for the authenticated child launch, operation selector, peer
selector and refusal status. These denials have no request ID and use no
Ethernet budget. The shell displays them with `goal audit --https-denials`.
View 4 returns the full retained rows and counts the selected operation
across the goal's lifetime. Selectors 1–6 count HTTPS GET, MCP initialization,
discovery, tool invocation, resource read or model plan, respectively.
Monitor selector 17 subscribes to every admission refusal. Selectors 18–22
subscribe to GET and the four MCP operations individually. Selector 24
subscribes to model plan refusals. The denial-event
layout carries the child launch in word 1 and packs the
operation, peer and status into the first three bytes of word 2. The
remaining bytes are zero and word 3 contains event code 9.
The owner may arm this watch with the existing file-revocation action or
its dry-run form. A committed revocation also terminates a native organizer
exchange that depends on the revoked grant.


View 3 of call 50 records an admitted exchange when it receives a terminal
[HTTPS status](#goal-authorized-https) or its caller is cancelled. The
boot shell can read up to four rows in termination order for the open
or most recently closed goal. With `a4=0`, each row has five little-endian
RV64 words for the request ID, original child launch handle, operation
selector, peer selector and outcome. The selectors and HTTPS status use
the same codes as call 77.
For cancellation, the outcome word is `0x100 + reason` using the child reason
from call 16 (`wait`).
Set `a4=1` to append two words per row for Ethernet bytes queued for
transmission and bytes copied to `netd` under that request. These counts
follow the same accounting as the goal's HTTPS frame budgets.
Set `a4=2` to include those counts and an eighth word with the monotonic
elapsed time in nanoseconds. It runs from admission until the kernel
records the terminal status or cancellation.
Set `a4=3` to append the verified result length in word 8 and its SHA-256
in words 9–12. A successful GET, tool invocation, resource read or model plan
records the hash of the bytes accepted from `netd` for grant-controlled
goals. An exchange without auditable result bytes uses all ones
in word 8 and zeros in words 9–12. The history stores the fingerprint.
Set `a4=4` to append word 13, which is 1 once the original caller collects
the terminal status and any requested text. It starts at 0. A failed
copy leaves the collection flag at 0 and the result available to retry.
Use `goal audit --https` on the open goal or add `--last-closed` to read
its final saved audit. Both commands show byte counts and `elapsed_ms`
rounded down to a whole millisecond.
Use `goal audit --https-results` to include collection status and the
verified result size and SHA-256 when available.

### WebAssembly launch audit

Call 50 with view 6 and selector 0 reads up to four admitted launches
from the open or most recently closed goal. Each 96-byte row holds
the 64-bit agent and child handles, then eight option bytes containing
source (1 inline, 2 file), argument count, little-endian 16-bit fuel,
stdout, completion and entry mode, digest flags, reply tag and reply delivery.
The option byte uses bit 0 for stdout capture, bits 1–6 for completion
(0 pending, 1 exited, 2 faulted, 3 cancelled) and bit 7 for command mode.
Bit 7 of
the reply tag records collection and bits 0–6 contain the tag. The
delivery byte uses bit 7 for a queued reply and bits 0–6 for the
attempted byte count. Both reply fields are zero before a typed send.
In a guest-only audit view, tag 127 represents a protected reply and
bits 0–6 of the delivery byte are zero. The queued and collected bits
retain their usual meanings. The shell reports `reply=protected` for
open and closed goals. Explicit reply collection still uses
`recv --show-protected`.
The history retains the first queued reply, or the latest attempt
while the reply allowance withholds delivery. The next 32 bytes
hold the inline module's measured digest or the expected file digest.
The next little-endian word holds the number of verified module bytes
plus one, or zero before verified delivery. A successful call 6
must use the same digest as the admitted Wasm launch to set this field.
The final 32 bytes hold the SHA-256 of the exact payload of a queued
public Wasm value, stdout or command exit reply. Bit 0 of the digest flags marks a module digest,
and bit 1 marks a result digest. Guest-only rows zero both flags and
digest fields. A withheld reply leaves the result digest field empty.
The history stores launch metadata and omits module bytes, paths and
argument values.
Only a successful reply receive marks collection. That update can also
reach the most recently closed goal.

Set selector `a4=1` to append five words to each launch row. Word 12 uses
bit 0 for a bound stdin file and bit 1 for an expected stdin SHA-256.
Bits 8–63 contain the verified stdin byte count plus one, or zero before
delivery. This distinguishes a verified empty file from an unread one.
Words 13–16 carry that hash or all zeros when bit 1 is clear. Guest-only
rows clear the digest flag and words.

ABI 0.0.233 adds selector `a4=2` for the same row followed by five more
words. Word 17 is zero without a visible import approval, 1 while the
comparison is pending, 2 after a mismatch and 3 after a match. Words
18–21 carry the expected SHA-256 when word 17 is nonzero. The kernel
records the first comparison made by that launch against its admitted
digest. Guest-only rows zero all five words. The shell's
`goal audit --wasm` displays the approval and result for both open and
closed goals.

### Reflex action audit

Call 50 with view 2 reads `goal audit --reflexes` for an open goal or
`goal audit --last-closed --reflexes` for the saved goal. The kernel records
one row when it accepts a budget watch's revocation alert and applies the
action. The four most recent rows are retained in execution order. The
overwritten count records how many earlier rows were evicted. The owner can
read the same history before and after collecting the alert and after close.

Each entry is eight little-endian RV64 words. The first is the monitor
launch handle. The next five are the [read-denial alert](#read-denial-watch)
words for goal, denied child, requested bytes, denial reason and action.
The last two words are the number of issued file descriptors closed by the
action and a flag for whether the action discarded a staged rename. The
flag is 0 for no and 1 for yes. The audit records applied actions. An
alert-only or disarmed watch leaves the history empty on a fresh goal.
[File revocation walkthrough](qemu-walkthroughs.md#revoke-file-access-on-a-read-budget-denial)

### Reply audit

Call 51 returns the decisions recorded when a goal member's `message_send`,
`reply_send` or stdout `pipe_write` reaches the budget check. The kernel
validates the destination and user buffer first. Pipe rows report the bytes
that fit in the available space for that write. Each 32-byte entry contains four
little-endian RV64 words in order. They hold the caller's original child
launch handle, byte count submitted to the budget check, remaining allowance
before the send, and flags. For a sent reply, the flags are 0 for a finite
allowance or 1 for an unlimited allowance (remaining word zero). A value of
2 means the reservation was too small. A valid zero-byte send gets an entry.

The total in `a2` counts the open goal's denied IPC and stdout charges,
including decisions overwritten in the audit. The count saturates at the
largest unsigned RV64 value. `goal observe --replay-reply-budget` evaluates
its threshold against this total and reports the first retained row flagged
2 when available. [Reply-budget replay](qemu-walkthroughs.md#replay-a-reply-budget-rule)

### Read audit

Call 55 reads decisions from RamFS call 6. The view in `a3` chooses the
retained history. View 1 uses the budget history for goals without a
directory scope.

| View | Retained decisions |
| --- | --- |
| 0 | Reads that reached the budget check |
| 1 | Budget decisions and directory-scope denials, as shown by `goal audit --reads` |

Each history has its own last four entries and overwritten count. Both
report the same lifetime bytes delivered in `a2`, which saturates at the
largest RV64 unsigned value for unlimited goals. This is the whole-goal
total reported by the [read balance view](#ramfs-read-balances) of call 43.

`a4` selects the goal's denial total returned in `a3`. The read-watch
selector codes are 2 for directory-scope denials, 3 for all read-budget
denials, 4 for goal-budget denials and 5 for helper-budget denials.
With selector 0 the total is zero. The count includes overwritten
decisions and saturates at the largest unsigned RV64 value. Invalid
views or selectors fail before the kernel copies the history.

Each 48-byte entry contains six little-endian RV64 words. For a budget
decision they carry the original child launch handle, requested buffer
capacity, bytes available for this read at the file cursor, prior allowance,
flags and the effective allowance scope. Flags are 0 for a finite successful
read, 1 for an unlimited successful read (prior allowance word zero), and 2
for a budget denial. EOF and valid zero-capacity reads have zero cost and
receive entries. Invalid handles and buffers fail before these checks.

For a helper, the prior allowance is the smaller applicable balance. A scope
of zero identifies the goal allowance and one identifies the helper allowance.
The goal takes precedence when the remaining amounts are equal. A successful
copy charges the goal once and, for a helper, spends the same number of bytes
from its helper allowance. Denials preserve both balances and the cursor.

For a directory-scope denial the words are the caller's child launch handle,
requested capacity, zero, zero, flag 4 and zero. This records the request
without disclosing the file's length.

`goal observe --replay-read-budget` uses view 0 with the selected budget
rule. `goal observe --replay-read-scope` uses view 1 and selector 2 for a
goal configured with `--read-under`. A goal without a directory scope has
an empty scope history for replay. The shell evaluates the threshold
against the denial total and reports the first retained match when available.
[Budget replay](qemu-walkthroughs.md#replay-a-read-budget-rule) · [Scope replay](qemu-walkthroughs.md#replay-a-read-scope-rule)

### Replay after goal close

On a successful call 36, the kernel keeps the delegation, read, reply,
egress, HTTPS exchange, reflex action, rename staging and publication histories in one
read-only snapshot. It saves the final reply and HTTPS byte counts and balances
and the whole-goal and helper balances for CPU and RamFS reads. It also
saves the replacement allowance after releasing staged data. Calls 50
(views 0–3), 51, 55, 65 and 73 accept the snapshot's original goal handle
from the boot shell.
The retained rows, overwritten counts and selected totals come from the
same snapshot. Only a successful close replaces the saved snapshot during
the boot shell's session.

`--last-closed` selects the saved handle, including while another goal is
open. Use it on a `goal observe --replay-*` command or on `goal audit`.
Delegations are the default audit view. Select another view with
`--reads`, `--replies`, `--egress`, `--https`, `--reflexes`, `--renames` or `--publication`.
[Replay after closing](qemu-walkthroughs.md#replay-denials-after-closing-a-goal) · [Inspect delegations](qemu-walkthroughs.md#inspect-delegation-and-reply-decisions) · [Trace a rename](qemu-walkthroughs.md#trace-a-rename-commit-to-its-reviewer)

The boot shell uses scope 0 on call 43 with the open goal handle and scope
1 with the original saved handle. Both scopes support all budget views.
An invalid scope, handle or caller returns -1. The shell command
`goal budget --last-closed` prints the saved handle and final balances.
For CPU view 2, set `a3=0` for whole milliseconds or `a3=1` for
nanoseconds. Both views report the same user-mode charge. The zero
limit still means unlimited. Use `goal budget --cpu-ns` for precise
CPU totals and add `--last-closed` to read the saved balance.
[Closed-goal budget](qemu-walkthroughs.md#inspect-the-budget-of-a-closed-goal)

### Staged replacement balance

View 5 returns a zero flag and zero limit for an unlimited goal, or
a flag of one and the configured limit in `a1`. The count in `a2` covers
replacement and creation bytes held by the current private batch. A rename contributes
zero, and a failed staging attempt leaves the count unchanged. A successful
commit, discard or close releases the staged bytes. Scope 1 therefore
reports the most recently closed goal's configured limit and zero staged
bytes.

### Native model token balance

View 6 on call 43 reports the token accounting for a goal with a model
grant. At admission the kernel reserves 2,048 prompt tokens and 32
generated tokens before the network service can send frames.

| State in `a0` | Accounting |
| --- | --- |
| 8 | The grant is available with its configured ceiling, or 2,080 tokens by default. |
| 9 | The kernel holds all 2,080 tokens while the request is live or its outcome is unknown. |
| 10 | The exchange ended before transmitting a frame. The reservation is released. |
| 11 | A verified reply settled the reservation with prompt tokens in `a1` and generated tokens in `a2`. |

With a configured ceiling, `a0` includes bit 4 and `a3` carries the
ceiling. A ceiling below 2,080 makes an ordinary admission return HTTPS
status 26 before dispatch. A checkpointed launch fails before writing
its pending record. Values in `a1` and `a2` are zero for states 8–10. An ungranted model
operation or a goal without a model grant cannot reserve tokens. Once
admission consumes the grant, the unused portion of the reservation is
unavailable for a new exchange. Scope 1 preserves the finished balance
for the most recently closed goal. Verified usage settles the reservation
even when the checkpoint reply allowance withholds the plan.

### Rename staging audit

Call 65 view 0 lets the owner read rename staging decisions from calls 61 and 64.
The kernel records each attempt after authenticating the goal owner or
its live agent. Each 88-byte row starts with three little-endian RV64 words
for the caller, decision and copied basename length. Caller zero identifies
the shell. An agent row carries the original child launch handle. The final
64 bytes contain the submitted name followed by zero padding. An empty name
has length zero. An oversized name, unreadable buffer, guest-only denial
or unavailable granted name uses length `u64::MAX` and a zeroed name field.
The shell quotes and escapes
copied bytes and displays `<unavailable>` when the row omits the name.

| Decision code | Result |
| --- | --- |
| 0 | `staged` |
| 1 | `no-rename-grant` — the agent lacks an open descriptor with this goal's staging permission |
| 2 | `invalid-basename` — the name is empty, exceeds 64 bytes, is `.` or `..`, or contains a slash or NUL |
| 3 | `destination-exists` — the name already exists in the source directory |
| 4 | `already-staged` — the active goal has filled its staging slots |
| 5 | `invalid-source` — the owner's descriptor is invalid or the source is unavailable as an ordinary linked writable file |
| 6 | `goal-inactive` — the goal has completed, failed or been cancelled |
| 7 | `invalid-buffer` — the nonempty name does not fit in a readable user mapping |
| 8 | `outside-rename-scope` — the source falls outside the goal's directory tree or its durable file scope |
| 9 | `base-changed` — the additional rename comes from a different RamFS revision |
| 10 | `source-already-staged` — the source file already has a staged rename |
| 11 | `destination-already-staged` — another staged rename targets the same destination path |
| 12 | `guest-only` — the goal's egress policy denies rename staging |
| 13 | `destination-not-granted` — the agent proposed a basename different from the one granted for this file |
| 14 | `destination-required` — the agent requested the granted basename from a staging grant without an exact destination |
| 15 | `plan-required` — the model-backed organizer has yet to collect a valid `search` decision |
| 16 | `host-tool-required` — the combined organizer has yet to collect a nonempty host tool reply |
| 19 | `batch-aborted` — the file passed its staging checks but the second file failed in the same atomic staging call |
| 21 | `no-file-slots` — RamFS has no free writable slot for a new file |
| 22 | `no-creation-grant` — the calling agent has no live creation grant |
| 23 | `deletion-review-required` — the goal has no required supervisor reviewer |
| 24 | `deletion-journal-unsupported` — the durable publication cannot record a deletion |
| 25 | `no-deletion-grant` — the calling agent has no matching live deletion grant |
| 26 | `native-tool-required` — the native organizer has yet to collect a nonempty native MCP reply |
| 27 | `definition-effect-denied` — the pinned agent definition excludes the requested file effect |

Each row reports the first failed check. The kernel checks the guest-only
policy before copying the bounded input, then checks the goal state and
staging slot, resolves the file descriptor and validates the source and
destination. A failed launch or shell path open ends before a staging call.
Revocation, cancellation, goal expiry and publication preserve earlier
decisions. A successful close saves the staging history in the snapshot.

#### Replacement staging audit

View 1 returns the four most recent replacement staging attempts in their
own history. The kernel authenticates the same callers as for view 0.
Each row contains three little-endian RV64 words for the caller, decision
and byte count. The byte count describes the accepted replacement or the
length supplied by the caller. `u64::MAX` means the count is unavailable.
Guest-only denials always omit the count. The row contains neither the file
contents nor the path. Separate overwritten counts track the two views.

Replacement staging uses the applicable shared decision codes above.
`base-changed` also covers a size-limited grant whose captured revision
has changed. Code 17 (`no-replacement-grant`) means the agent lacks a
live grant of the required kind. Code 18 (`replacement-too-large`) means
the proposed length exceeds the granted limit or maximum replacement size.
Code 20 (`replacement-budget-exceeded`) means adding the replacement would
exceed the goal's batch byte limit. An atomic pair with this result leaves
the pending batch empty.
`goal audit --replacements` reads the open goal's audit. After a successful
close, `goal audit --last-closed --replacements` reads the retained snapshot.

#### Replay file staging denials

View 2 records each file staging denial in call order, including when a
watch is absent. Each 32-byte row uses the same event format as the file
staging watch. Event codes 5–8 identify rename, replacement, creation and
deletion in that order. An aborted pair records only the operation that failed.
The retained and overwritten counts sum to the total denials, saturating
at the largest RV64 unsigned count. This view has its own four-row history
and survives goal close in the saved snapshot.

`goal observe --replay-file-stage [--last-closed] [--after-denials N]`
evaluates the threshold for that snapshot and prints the oldest retained
denial. It leaves live watches, queued alerts and the file batch intact.
[File staging watch and replay](qemu-walkthroughs.md#watch-for-a-file-staging-denial)

#### Deletion staging audit

View 3 returns the four most recent deletion staging decisions. A row is
544 bytes, starting with four little-endian RV64 words for the caller,
staging decision, captured base revision and source path length. A staged
deletion includes its absolute source path followed by zero padding.
Denied or aborted attempts record their decision with a zero revision and
path length. This audit records metadata only. Read it with
`goal audit --deletions` or `goal audit --last-closed --deletions`.
[Reviewed deletion walkthrough](qemu-walkthroughs.md#stage-a-reviewed-file-deletion)

### Publication audit

Call 73 reads an indexed publication row. Each view includes commit
decisions made with a matching review token, explicit reviewer rejections,
explicit discards and discards at close. The selector in `a4` controls
which other discards appear.

| Selector | Additional discards |
| --- | --- |
| 0 | Cancellation and file grant revocation |
| 1 | Cancellation, file grant revocation and goal expiry |
| 2 | — |
| 3 | Cancellation |

Later decisions can follow a revocation. Discards caused by cancellation
or goal expiry form the final rows. Each view reports its last four rows,
oldest first, and its own overwritten count, which saturates at the largest
RV64 unsigned value. A discard, cancellation, revocation, goal expiry or
successful close adds a row for each proposal it removes. A discard at
close uses outcome code 5. An attempted commit with a matching token records
one row per staged file change with a shared outcome, base revision, observed
revision and reviewer.

Each 552-byte row starts with five little-endian 64-bit words giving the
outcome, base revision, observed revision, source path length and destination
basename length. For a rename, the remaining 512 bytes contain the two names
followed by zero padding. Bit 63 of the fifth header word marks a replacement.
Bit 62 marks a creation. Either bit alone changes the remaining length to a
content byte count. Both bits mark deletion and the remaining length is zero.
The row stores the absolute source or creation target path and
zero padding. With bit 2 set in `a4`, the 560-byte row appends a little-endian
word containing the original agent launch that staged that file change.
Zero identifies shell staging. The shell quotes and escapes names and prints
this value as `staged_by`. Every publication row retains it through task slot
reuse, discard and goal close. A published batch advances the revision by one.

With bit 3 set in `a4`, the 592-byte row includes the stager and appends the
32-byte SHA-256 digest defined by call 74 mode 2. Every row for the same
decision carries the digest of the complete staged batch. Use
`goal audit --publication-digest` to show the `batch_sha256` field and
`goal audit --last-closed --publication-digest` to read it after goal close.

| Outcome code | Shell output |
| --- | --- |
| 0 | `published` |
| 1 | `conflict` |
| 2 | `postcondition-failed` |
| 3 | `review-expired` |
| 4 | `unavailable` |
| 5 | `discarded` |
| 6 | `discarded-by-cancel` |
| 7 | `discarded-by-revoke` |
| 8 | `discarded-by-expiry` |
| 9 | `storage-failed` |
| 10 | `storage-outcome-unknown` |
| 11 | `digest-mismatch` |
| 12 | `rejected-by-reviewer` |

Register `a2` contains the supervisor's launch handle for a delegated
approval or explicit rejection, all ones for an owner's direct approval, or zero for a discard
or an empty history.
Register `a3` returns the goal handle on success. Commit rows identify the
reviewer whose approval the kernel checked. Rejection rows identify the
bound launch that declined the batch. A passing review
replaces the stored reviewer even when it reuses a live token. Another launch
in the same task slot leaves earlier attribution intact. The shell prints the
goal handle and reviewer on rows with an attributed review, using
`reviewer=owner` for a direct review.

The owner can reuse a single stack buffer to read indices zero through
`count - 1`. For the open goal, the shell checks call 35 and uses selector 1
if the goal has expired. Selector 0 keeps its rows and overwritten count
stable across expiry. For the saved goal, the shell uses selector 1 to
include any expiry discard. Index zero on an empty history returns zero
and accepts zero capacity. An invalid view, index, destination range or
short buffer fails before copying any bytes.

## Status and reply accounting

`agent_status` uses the running and terminal tags below and tag 6 for a
suspended child (`a2` is zero). It always returns the original child handle
on success. `goal_status` reports tag 1 throughout a live child's suspension.

| `goal_status` tag | State | `a1` | `a2` |
| --- | --- | --- | --- |
| 0 | Ready | 0 | 0 |
| 1 | Running | Child handle | 0 |
| 2 | Completed | Child handle | Exit status 0 |
| 3 | Failed | Child handle | Nonzero exit status |
| 4 | Failed | Child handle | Fault cause |
| 5 | Cancelled | Cancelled child handle, or 0 if cancelled while ready | Goal cancellation reason |
| 7 | Failed with protected exit status | Child handle | 0 |
| 8 | Failed with protected fault cause | Child handle | 0 |

Guest-only goals use tags 7 and 8 in goal status, both agent status calls,
and immediate and finish observer snapshots. The shell can request the
exact value through call 16.

For tag 5, `a2` is 1 for an explicit cancellation, 2 for deadline expiry
and 3 for CPU budget exhaustion. Zero denotes an unspecified cause in
legacy reports, member-only cancellations and the agent status calls.
The kernel records the cause when a ready or running goal is cancelled.
A later cancel request or wall deadline preserves that cause.
`goal status` and observer reports display it as `reason=requested`,
`reason=deadline` or `reason=cpu-budget`.
[Cancellation walkthrough](qemu-walkthroughs.md#collect-a-goal-cancellation-reason)

`goal_status` reports the earliest-launched live member. Once all members
have stopped, it reports a cancelled member first, then a member that failed,
then a successful member.
Launch order breaks ties. `agent_status` always reports the agent's own
child, including after that child stops while a sibling runs.

Call 35 reports the deadline in `a3` independently of the execution state
in `a0`–`a2`. Expiry before the first launch produces `Cancelled` with no
child. A goal whose members had already finished can report `Completed` or
`Failed` together with an expired deadline.

If an agent exits or faults, the kernel records its completion and cancels
all its live helpers in launch order before scheduling another task. Each
helper releases its unused reply reservation. The shell can collect events
and wait results for the agent and for each helper the shell launched.
An agent-issued helper's results belong to that agent.

The owner's direct suspend and resume calls (40 and 41) succeed when a live
agent is already in the requested state. A paused child keeps its slot and
any queued reply. Suspension and resumption produce no completion event.

`goal_cancel` stops each live member by its original launch handle in launch
order. The kernel queues one event per cancelled shell-owned child. Repeating
cancellation returns 0 even after another launch reuses a slot. Cancelling a
ready goal produces no event.

Execution and publication have separate results. A completed or failed goal
retains its execution status. If it still has a staged rename, the same
cancellation removes the proposal, invalidates its review token and returns
1 in `a1`. A second cancellation returns 0 in `a1`. If commit ran first,
the published file remains visible and cancellation also returns 0 in `a1`.

Goal and agent status reads are repeatable and survive reuse of the child's
program slot. Closing the goal releases its agent identity. The child's pending
reply, event and wait status remain available under the usual launch rules.
If the shell exits or faults, the kernel cancels every live member by its
original launch handle, even when suspended. It releases the goal and its agent
before scheduling another task. Children launched outside the goal can still
run to completion, including a newer launch in the same program slot.

The kernel reserves each child's reply allowance when it binds the launch.
Calls 34, 38 and 42 reserve all available bytes. Calls 44 and 45 can also
delegate a finite allowance from an unlimited goal. With a finite goal,
`available + reserved + spent` always equals the original limit. Call 43's
reply view returns 0 for finite balances, 1 for unlimited available bytes with
a finite reservation, and 3 while both are unlimited. An unlimited field has
register value 0 and prints as `unlimited`. Finite counts span the full RV64
unsigned range. For an unlimited goal, a finite reservation total or spent total
larger than that maximum prints as the maximum. Each child's reservation is
tracked separately, so the reserved total becomes exact as soon as it fits.

The HTTPS transmit view of call 43 reports this goal's cumulative
request-tagged bytes and its remaining balance. Sent bytes saturate at the
RV64 unsigned maximum for an unlimited goal. The shell prints
`https_tx_sent` and `https_tx_remaining` on a separate line.

The HTTPS receive view counts the full Ethernet length of each frame
successfully copied to `netd` under the running request ID. The count
includes link control and DNS frames delivered on those receives. The
shell prints `https_rx_received` and `https_rx_remaining`. The counter
saturates at the RV64 unsigned maximum for an unlimited goal.

Each successful `message_send` or `reply_send` moves the byte count returned
by the call from reserved to spent. A valid zero-byte reply costs zero. A
failed send, including one that exceeds the reservation, leaves the mailbox
and budget intact. Reading a reply or suspending and resuming the child
preserves the counters. Exit, fault and cancellation return that child's
unused bytes to its funding source. A helper returns its balance to its live
agent. When the agent stops, all remaining bytes from that delegation become
available to the goal. The shell can inspect the final counters after close
through the saved budget view.
Children launched outside the goal use their own mailbox independently.

### Live writable pages

View 7 of `goal_budget` takes zero in `a3`. It returns marker 8 in `a0`,
the number of live writable stack and data pages in `a1`, and the
delegated helper subset in `a2`. It returns the ceiling in `a3`, with
zero for an unlimited goal. Each page is 4 KiB on the current
RV64 and AMD64 profiles. Old kernels return ordinary reply flags for
unknown views. The SDK recognizes the marker before decoding counts.

Use `a3 = 1` to read the shared helper ceiling. The kernel returns the
same marker, zero in `a1` and `a2`, and the helper ceiling in `a3`.
A zero value means the helper group has no separate ceiling. The SDK
exposes a finite value with `clv::goal::helper_writable_page_limit()`.

A suspended or waiting goal member still counts while it is live. A
finished member leaves the total before its completion is collected.
The count covers private writable user mappings. The physical allocator
reserves frames at boot and retains them for task-slot reuse. Admission
checks the live total plus the prospective member before installing the
member or granting its startup file handles. Helpers also need room in
their shared allowance. Completed helpers return their pages to both
allowances. Local search checkpoints retain both ceilings. Host-backed
search and native HTTPS checkpoints retain the whole-goal ceiling and
require an unlimited separate helper allowance.
[Inspect goal memory](qemu-walkthroughs.md#inspect-live-goal-memory)

### RamFS read balances

View 3 of call 43 returns the selected byte balance. Use `a3 = 0` for
the whole goal or `a3 = 1` for its delegated helpers. Other allowance
selectors return -1. A finite zero-byte limit has flag 1, and an unlimited
allowance has flag 0. Spent bytes count successful copies and saturate at
the largest unsigned RV64 value for an unlimited allowance.

The allowance covers both file contents and directory entry names. End of
directory returns zero without adding an audit record or spending bytes.

A helper read charges both balances. An agent or ordinary child read
charges the whole-goal balance. A helper's next read must fit the remaining
bytes of both allowances. The shell prints used, limit and remaining
bytes for each allowance in both the open and saved views.
[Inspect RamFS read balances](qemu-walkthroughs.md#inspect-ramfs-read-balances)

### Goal CPU time

View 2 of call 43 reports user-mode CPU usage and limits for the whole goal
and its delegated helpers. RV64 trap entry and return sample the time counter
around each interval, including active user-mode polling. All members charge
the goal counter. Delegated helpers also charge their own shared counter,
which accumulates across launches for the life of the goal.

When scheduling a capped member, the kernel starts with the smallest of
the applicable CPU balances and the regular quantum. A positive CPU
slice gets at least 6.4 microseconds of lead, rounded up to a timer tick,
to allow for SBI timer setup and return to user mode. An earlier
goal or service deadline can shorten that slice. The minimum lead and
interrupt delivery latency can extend the last measured interval.

The kernel charges measured nanoseconds on trap entry. At whole-goal
exhaustion it cancels every live member before syscall dispatch, releases
grants and discards staged changes. At helper exhaustion it cancels live
helpers, returns their unused reply reservations and lets the agent
and ordinary children continue. Whole-goal exhaustion takes precedence
when both allowances expire on the same trap.

After helper exhaustion, the kernel declines an otherwise admissible
delegation before reserving reply bytes or opening descriptors. The
delegation audit records `denied=helper-cpu-budget`. Each stopped helper's
parent can collect the same reason on its cancellation result through
call 16.

`goal budget` rounds used time down and remaining time up to whole
milliseconds for both CPU counters. The shell can query their final
balances with `goal budget --last-closed`. The finish monitor can still
report CPU exhaustion after close.
Fresh goals start at zero. Local checkpoint recovery restores both CPU
balances at nanosecond precision. Host checkpoint admission requires
unlimited goal and helper CPU allowances. [Limit goal CPU time](qemu-walkthroughs.md#limit-goal-cpu-time) · [Limit CPU time for delegated helpers](qemu-walkthroughs.md#limit-cpu-time-for-delegated-helpers) · [Compare CPU balances after checkpoint recovery](qemu-walkthroughs.md#compare-cpu-balances-after-checkpoint-recovery)

## Traps and exit

User exceptions print `task N fault`. For an ordinary task the line includes
`scause` (trap cause), `sepc` (instruction address) and `stval` (additional
information when available). For a guest-only goal member the line ends after
`fault`. The shell can collect its child's cause with `wait --show-protected`.
The kernel removes the faulting task from the schedule and prints
`fault switch` if another task is runnable. Once the last task stops, the
kernel continues pending timer or device work. When no wake source remains,
it prints `all tasks exited` and idles.

Each user stack has an unmapped 4 KiB guard immediately below it. A direct
read there takes a user load page fault and records the guard address in
`stval`. The guard is outside all valid syscall input and output ranges.
[User guard check](qemu-walkthroughs.md#verify-a-user-stack-guard)

User reads and writes to the mapped supervisor test marker take the same
user fault path. The tests verify the load and store page fault causes and
the original marker value after each access.
[Supervisor memory check](qemu-walkthroughs.md#verify-supervisor-memory-isolation)

Supervisor faults and unexpected interrupts print `fatal trap` and stop
execution. Once Sv39 is active, an access to the unmapped 4 KiB page below
the supervisor stack faults through this path, with the access address in
`stval`. [Guard check](qemu-walkthroughs.md#verify-the-supervisor-stack-guard)


### Native policy conformance

Run the shared shell transcripts from the repository root. The roster in
[tests/native_policy_cases.txt](../tests/native_policy_cases.txt) covers protected
I/O, capability grants, private publication, goal and helper budgets, broker
denials and checkpoint recovery. Timer cases use the instruction clock under
TCG and the hardware timer under AMD64 KVM. The KVM run requires access to
`/dev/kvm`.

```sh
CLV_TEST_ARCH=rv64 python3 tests/test_qemu_guest_only.py --native-policy
CLV_TEST_ARCH=amd64 CLV_AMD64_ACCEL=tcg python3 tests/test_qemu_guest_only.py --native-policy
CLV_TEST_ARCH=amd64 CLV_AMD64_ACCEL=kvm python3 tests/test_qemu_guest_only.py --native-policy
```

Set `CLV_NATIVE_POLICY_REPORT` to a distinct JSON path for each run from a
clean tracked checkout. Run both AMD64 variants from the same checkout so
their receipts measure the same base kernel. Pass each receipt and its
SHA-256 to `tests/verify_native_policy.py --receipt FILE SHA256` with the
approved `--revision`. Include `--require-kvm` to require all three
configurations.
