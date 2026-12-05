use super::{color, print_line};
use clv::print;

// NUL separates columns and newline separates entries in the packed help text.
macro_rules! entries {
    ($($entry:ident { $($syntax:literal => $description:literal),+ $(,)? }),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub(super) enum Entry { $($entry),+ }
        const TEXT: &[u8] = concat!(
            $(
                $($syntax, "\0", $description, "\0",)+
                "\n",
            )+
        ).as_bytes();
    };
}

entries! {
    Shell {
        "help" => "List commands and options",
        "exit" => "Exit the shell",
    },

    FileList {
        "pwd" => "Show the current directory",
        "ls [--show-protected] [path]" => "List directory entries",
    },
    Cd { "cd <path>" => "Change directory" },
    Mkdir { "mkdir <path>" => "Create a directory" },
    Rmdir { "rmdir <path>" => "Remove an empty directory" },
    Cat {
        "cat [--show-protected] <path>" => "Print file contents",
        "  --show-protected" => "Explicitly display a protected file",
    },
    Write {
        "write <path> <text>" => "Create or overwrite an ordinary file with one line",
        "write --internal <path> <text>" => "Write one line to an Internal file with silent text entry",
        "write --guest-only <path> <text>" => "Write one line to a guest-only file with silent text entry",
        "write --confidential <path> <text>" => "Write one line to a Confidential file with silent text entry",
        "write --secret <path> <text>" => "Write one line to a Secret file with silent text entry",
        "write [--internal | --guest-only | --confidential | --secret] --hex <path> HEX" => "Write exact bytes supplied as hex",
    },
    Rm { "rm <path>" => "Remove a file" },
    Grep { "grep -F <pattern> <path>" => "Print matching lines (literal search)" },

    Run {
        "run <program>" => "Start a child program",
        "run hello <dir>" => "Let hello read hello.txt from <dir>",
        "run external --read-pair <first> <second>" => "Pass two read-only RamFS handles",
        "run external --read-handles <path> [<path> ...]" => "Pass one to four ordered read-only RamFS handles",
    },
    Ask {
        "ask [--echo | --read] <program> <text>" =>
            "Send a request and print the reply (default --echo)",
        "ask --stdio echo [<text>]" => "Send input through stdin and print stdout",
        "ask --stdio external --read-handles <path> [<path> ...] [-- <literal>]" =>
            "Pass read-only handles and an optional stdin literal, then print stdout",
    },
    AskAt {
        "askat [--read | --echo] hello|external|external2 <dir> <payload>" =>
            "Send a request with a directory grant (default --read)",
    },
    AskFile {
        "askfile [--stream] hello <path>" => "Print file data from one reply or a stream",
    },
    Recv {
        "recv [--show-protected] <program>" => "Collect a child reply",
        "recv [--show-protected] --checkpoint <program>" => "Read that program's completed checkpoint reply",
        "  --show-protected" => "Explicitly display a guest-only reply",
    },
    Wait {
        "wait [--show-protected] <program>" => "Wait for the child's completion",
        "  --show-protected" => "Collect a guest-only exit code or fault cause",
    },
    Event { "event" => "Get the next completion event" },

    GoalCreate {
        "goal create [options]" => "Open a goal",
        "  --children 1|2|3" => "Limit child launches",
        "  --timeout-ms N" => "Expire the goal after N milliseconds",
        "  --cpu-ms N" => "Limit total user-mode CPU time across goal members in milliseconds",
        "  --helper-cpu-ms N" => "Limit combined user-mode CPU time across delegated helpers in milliseconds",
        "  --reply-bytes N" => "Limit reply bytes",
        "  --egress guest-only" => "Keep protected data and output inside the guest",
        "  --egress offline" => "Block native HTTPS and host-broker requests for this goal",
        "  --classification internal" => "Protect local data and permit only approved native inference",
        "  --classification confidential" => "Classify the goal before admitting protected data",
        "  --classification secret" => "Classify a local goal and disable checkpoints",
        "  --read-bytes N" => "Limit all file reads in bytes",
        "  --writable-pages N" => "Limit live writable stack and data pages",
        "  --helper-writable-pages N" => "Limit writable pages used by delegated helpers",
        "  --read-under <dir>" => "Limit file reads to this directory tree",
        "  --helper-read-bytes N" => "Limit helper reads in bytes",
        "  --preserve-file <path>" => "Require original bytes (repeat with --publish-limit 2)",
        "  --require-text <literal>" => "Require this text in each file to be published",
        "  --publish-under <dir>" => "Limit staged file changes to this directory tree",
        "  --rename-under <dir>" => "Alias for --publish-under",
        "  --publish-limit 1|2" => "Limit staged file changes in one commit (default 1)",
        "  --replacement-bytes N" => "Limit total staged replacement and creation bytes",
        "  --rename-limit 1|2" => "Alias for --publish-limit",
        "  --require-rename-review <echo|external>" => "Require a supervisor program to approve the staged batch",
        "  --reviewer-sha256 SHA256" => "Require the loaded external reviewer to match this ELF digest",
        "  --agent-sha256 SHA256" => "Require the direct agent to match this boot ELF digest",
        "  --durable" => "Save one or two reviewed files to a matching journal",
        "  --allow-helper <program> | --allow-tool <name@rev>" =>
            "Allow one helper or up to two exact tools (repeat --allow-tool)",
        "  --allow-https-probe" => "Authorize one GET to the native HTTPS fixture",
        "  --allow-mcp-init" => "Authorize one native MCP initialization",
        "  --allow-mcp-list" => "Authorize one native MCP tool discovery",
        "  --allow-mcp-call" => "Authorize one call to the peer's approved MCP tool",
        "  --allow-mcp-read" => "Authorize one read of the peer's approved MCP resource",
        "  --allow-native-model-plan" => "Authorize one native model plan",
        "  --model-tokens N" => "Limit model tokens",
        "  --https-peer PEER" => "Select primary (default), secondary, tertiary, quaternary or peer5 through peer8",
        "  --https-tx-bytes N" => "Limit Ethernet bytes sent for all HTTPS grants on this goal",
        "  --https-rx-bytes N" => "Limit Ethernet bytes delivered for all HTTPS grants on this goal",
    },
    McpToken { "goal mcp-token <token>" => "Silently enter a bearer token for one native MCP exchange" },
    GrantFile {
        "goal grant-file [mode] <path>" => "Grant a read-only file. Choose at most one mode",
        "  --directory" => "Grant read-only access confined to this directory",
        "  --read-pair <first> <second>" => "Grant two read-only files or confined directories",
        "  --stage-rename" => "Grant staging access (repeat for a two-rename goal)",
        "  --stage-rename --destination <basename>" => "Limit staging to one exact basename",
        "  --stage-write <literal> <path> [--hex]" => "Grant exact replacement bytes. --hex decodes the literal",
        "  --stage-delete" => "Grant one file deletion at the current revision",
        "  --stage-write-limit N" => "Allow a proposal of up to N bytes on the current revision (max 256)",
        "  --stage-rename --destination <basename> --delegate-to <program> --argument <literal>" =>
            "Grant an exact rename and an exact read-only helper call on the same file",
        "  --delegable" => "Allow any helper to receive it",
        "  --delegate-to <program> [--argument <literal>]" =>
            "Choose the helper and optionally its argument",
    },
    RevokeFile { "goal revoke-file" => "Revoke the grant and discard its staged rename" },
    GoalRun { "goal run [--reply-bytes N] <program>" => "Start a child in the goal" },
    GoalObserve {
        "goal observe echo" => "Read goal state, deadline and reply budget through echo",
        "goal observe --on-finish echo [--restart-once]" =>
            "Start a monitor for the final goal state and budget",
        "  --restart-once" => "Retry once on collection after a fault before a report",
        "goal observe --on-publication echo" => "Monitor the publication or discard of a rename",
        "goal observe --on-read-denial echo [--after-denials N] [--restart-once] [--timeout-ms N]" =>
            "Alert after N out-of-scope reads (default 1, max 16)",
        "goal observe --on-read-budget-denial echo [--limit goal|helper] [--after-denials N] [--revoke-file [--dry-run]] [--restart-once] [--timeout-ms N]" =>
            "Alert after N goal or helper read-budget denials (default 1, max 16)",
        "  --limit goal|helper" => "Count denials attributed to the selected budget",
        "  --revoke-file" => "Revoke the goal's file grants at the alert threshold",
        "  --dry-run" => "Preview closed descriptors and discarded file changes (requires --revoke-file)",
        "goal observe --on-reply-budget-denial echo [--after-denials N] [--restart-once] [--timeout-ms N]" =>
            "Alert after N reply-budget denials (default 1, max 16)",
        "goal observe --on-egress-denial echo [--operation NAME] [--after-denials N] [--restart-once] [--timeout-ms N]" =>
            "Alert after N guest-only egress denials (default 1, max 16)",
        "goal observe --on-https-denial echo [--operation NAME] [--after-denials N] [--revoke-file [--dry-run]]" =>
            "Alert on local HTTPS admission refusals",
        "goal observe --on-file-stage-denial echo [--after-denials N] [--revoke-file [--dry-run]] [--restart-once] [--timeout-ms N]" =>
            "Alert on rejected rename or replacement staging",
        "  --operation NAME" => "Match one operation in the egress or HTTPS admission audit",
        "  --timeout-ms N" => "Expire the watch N milliseconds after arming it",
        "goal observe --replay-read-scope [--last-closed] [--after-denials N]" =>
            "Evaluate a threshold against retained read-scope denials",
        "goal observe --replay-read-budget [--last-closed] [--limit goal|helper] [--after-denials N]" =>
            "Evaluate a threshold against retained read-budget denials",
        "goal observe --replay-reply-budget [--last-closed] [--after-denials N]" =>
            "Evaluate a threshold against retained reply-budget denials",
        "goal observe --replay-egress [--last-closed] [--operation NAME] [--after-denials N]" =>
            "Evaluate a threshold against the goal's guest-only egress denials",
        "goal observe --replay-https [--last-closed] [--operation NAME] [--after-denials N]" =>
            "Evaluate a threshold against recorded HTTPS admission refusals",
        "goal observe --replay-file-stage [--last-closed] [--after-denials N]" =>
            "Evaluate a threshold against rejected file staging",
        "  --last-closed" => "Replay the most recently closed goal",
        "goal observe --metrics" => "Show the monitor wakeups and delivered samples",
        "goal observe --status" => "Show the current denial rule, count and state",
        "goal observe --disarm" => "Disarm the pending denial watch",
        "goal observe --collect [--metrics]" => "Collect the report and optional delivery counts",
    },
    StageRename { "goal stage-rename <source> <new-name>" => "Stage a file rename" },
    StageWrite { "goal stage-write <path> <literal> [--hex]" => "Stage exact replacement contents for an existing file" },
    StageCreate { "goal stage-create <relative-path> <literal> [--hex]" => "Stage a new file under the approved publication directory" },
    StageDelete { "goal stage-delete <path>" => "Stage a file deletion that requires supervisor review" },
    GrantCreate {
        "goal grant-create <relative-path> <literal> [--hex]" => "Give the agent one exact new file under the approved directory",
        "  --hex" => "Decode the literal as hexadecimal bytes",
    },
    GoalDiff {
        "goal diff [--via echo|external]" => "Review staged file changes directly or through the configured supervisor",
        "goal diff --digest" => "Show the SHA-256 digest and base revision of the staged batch",
    },
    GoalActions {
        "goal commit [--digest SHA256]" => "Publish reviewed changes with an optional batch digest check",
        "goal discard" => "Drop the staged file changes",
        "goal status [--https|--durable]" => "Show goal state, HTTPS settings or rename journal status",
        "goal budget [--last-closed]" => "Show reply, HTTPS, CPU, read and staged content budgets",
        "goal budget --cpu-ns [--last-closed]" => "Show CPU charges and limits in nanoseconds",
    },
    Audit {
        "goal audit [--replies | --reads | --renames | --replacements | --deletions | --publication | --egress | --https | --reflexes]" =>
            "Show audit records (default is delegations)",
        "goal audit --publication-digest" => "Show publication decisions with their batch digests",
        "goal audit --https-denials" => "Show native HTTPS requests refused before admission",
        "goal audit --https-results" => "Show HTTPS exchange metadata and verified result fingerprints",
        "goal audit --wasm" => "Show Wasm launch settings and module pins",
        "goal audit --file-grants" => "Show shell file grant decisions",
        "goal audit --last-closed [view]" =>
            "Show saved audit records (default is delegations)",
    },
    GoalEnd {
        "goal cancel" => "Stop live children and discard a staged rename",
        "goal cancel --checkpoint" => "Cancel a recovered paused or pending checkpoint",
        "goal close" => "Release a ready or finished goal",
    },

    AgentRun {
        "agent run [--suspended] [--checkpoint] [--reply-bytes N] <program> [request]" =>
            "Start an agent with an optional typed request",
        "  --checkpoint" => "Save a pinned search or an approved native MCP or model result",
        "  --replace-checkpoint GEN" => "Replace a terminal native HTTPS checkpoint at generation GEN",
        "  --stage-rename [<new-name>]" => "Use the granted name or supply one (repeat with names for two files)",
        "  --stage-write [<literal>]" => "Use the exact grant or propose bytes within a size-limited grant",
        "  --stage-create" => "Stage the new file authorized by goal grant-create",
        "  --stage-delete" => "Stage the exact deletion authorized by goal grant-file",
        "  --read <relative-path>" => "Read a file under the goal's directory grant",
        "  --wasm HEX [--fuel N] [I32 ...]" => "Evaluate an inline WebAssembly module of up to 64 bytes",
        "  --wasm-file <path> [--fuel N] [I32 ...]" => "Evaluate a module under the goal's directory grant",
        "  --wasi-stdout" => "Capture WASI stdout in a Wasm reply",
        "  --wasi-command" => "Run a WASI command's _start export",
        "  --wasi-inspect-imports" => "Read a WASI command's import digest before execution",
        "  --wasi-imports-sha256 <hex>" => "Verify the command's declared WASI imports before execution",
        "  --wasi-arg <literal>" => "Append one of up to four WASI command arguments",
        "  --wasi-arg-hex <hex>" => "Append one WASI argument as exact bytes",
        "  --wasi-stdin <path>" => "Read WASI stdin under the module's directory grant",
        "  --wasi-files <path>" => "Open files from a read-only newc archive under the directory grant",
        "  --stdin-sha256 <hex>" => "Require a SHA-256 for the WASI input file or archive",
        "  --module-sha256 <hex>" => "Verify a file-backed Wasm module before evaluation",
        "  --stage-file-pair <rename|write|delete> <rename|write|delete>" => "Use two exact grants in grant order",
        "  --mock find-greeting[@REV]" => "Run revision 1 (default), 2, 3 (stdio), 4 (MCP) or 5 (host)",
        "  --mock organize-file@1" => "Stage a granted name when the file contains Hello",
        "  --plan organize-file@2" => "Ask the host model whether to run the local file check",
        "  --mock organize-file@3" => "Stage a granted name after a matching local MCP search",
        "  --plan organize-file@4" => "Use both MCP searches with hello or a digest-pinned external agent",
        "  --plan organize-file@5" => "Use local and native MCP with hello or a digest-pinned external agent",
        "  --plan find-greeting@6" => "Use the host model to choose the pinned search",
        "  --plan find-greeting@7" => "Call host.text.search@1 with an explicit goal grant",
        "  --plan find-greeting@8" => "Use the host model and both granted MCP searches",
        "  --https-probe" => "Fetch the granted native HTTPS fixture",
        "  --mcp-init" => "Initialize the granted native MCP fixture",
        "  --mcp-list" => "Discover the search tool at the granted native MCP fixture",
        "  --mcp-call" => "Search for Hello at the granted native MCP fixture",
        "  --mcp-read" => "Read the granted peer's approved MCP resource",
        "  --native-model-plan" => "Ask the model for a decision",
        "  --delegate --with-file --reply-bytes N grep -F <pattern>" =>
            "Ask grep to search the file",
    },
    Delegate {
        "agent delegate [--with-file] --reply-bytes N <program>" =>
            "Launch a hello or echo helper",
        "agent delegate --with-file --reply-bytes N grep -F <pattern>" =>
            "Launch grep to search the granted file",
    },
    AgentActions {
        "agent status" => "Show agent state or a saved checkpoint",
        "agent suspend" => "Pause the agent",
        "agent resume [--via echo]" => "Resume an agent or a recovered checkpoint",
    },
}

pub(super) fn all() {
    use Entry::*;
    section(b"Shell", &[Shell]);
    print(b"  Replace <values>. Brackets mark optional items. | separates choices.\r\n");
    section(
        b"Files and directories",
        &[FileList, Cd, Mkdir, Rmdir, Cat, Write, Rm, Grep],
    );
    section(
        b"Programs and messages",
        &[Run, Ask, AskAt, AskFile, Recv, Wait, Event],
    );
    print(b"\r\n  Built-in programs");
    for &(_, name) in clv_abi::PROGRAMS {
        print(b"  ");
        print(name.as_bytes());
    }
    print(b"\r\n");
    goals();
    agents();
}

pub(super) fn goals() {
    use Entry::*;
    section(
        b"Goals",
        &[
            GoalCreate,
            McpToken,
            GrantFile,
            RevokeFile,
            GoalRun,
            GoalObserve,
            StageRename,
            GoalDiff,
            GoalActions,
            Audit,
            GoalEnd,
        ],
    );
}

pub(super) fn agents() {
    use Entry::*;
    section(b"Agents", &[AgentRun, Delegate, AgentActions]);
}

fn section(title: &[u8], entries: &[Entry]) {
    print(b"\r\n");
    color::print_line(color::GREEN, title);
    for entry in entries {
        entry.print(b"  ");
    }
}

impl Entry {
    pub(super) fn usage(self) {
        self.print(b"usage: ");
    }

    fn print(self, mut prefix: &[u8]) {
        const PADDING: [u8; 30] = [b' '; 30];
        let Some(rows) = TEXT.split(|&byte| byte == b'\n').nth(self as usize) else {
            return;
        };
        let mut fields = rows.split(|&byte| byte == 0);
        while let (Some(syntax), Some(description)) = (fields.next(), fields.next()) {
            let gap: &[u8] = if syntax.len() <= PADDING.len() - 2 {
                &PADDING[syntax.len()..]
            } else {
                b"\r\n      "
            };
            print_line(&[prefix, syntax, gap, description]);
            prefix = b"  ";
        }
    }
}
