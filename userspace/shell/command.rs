macro_rules! keywords {
    ($kind:ident { $($variant:ident => $name:literal),+ $(,)? }) => {
        #[derive(Clone, Copy)]
        pub(super) enum $kind { $($variant,)+ Unknown }

        impl $kind {
            pub(super) fn parse(word: &[u8]) -> Self {
                // Store one NUL per spelling to keep the boot shell's lookup tables compact.
                const NAMES: &[u8] = concat!($($name, "\0",)+).as_bytes();
                const VALUES: &[$kind] = &[$($kind::$variant),+];
                for (name, &value) in NAMES.split(|&byte| byte == 0).zip(VALUES) {
                    if name == word {
                        return value;
                    }
                }
                Self::Unknown
            }
        }
    };
}

keywords!(Command {
    Help => "help",
    Pwd => "pwd",
    Cd => "cd",
    Ls => "ls",
    Mkdir => "mkdir",
    Rmdir => "rmdir",
    Cat => "cat",
    Write => "write",
    Rm => "rm",
    Run => "run",
    Ask => "ask",
    AskAt => "askat",
    AskFile => "askfile",
    Grep => "grep",
    Recv => "recv",
    Wait => "wait",
    Event => "event",
    Goal => "goal",
    Agent => "agent",
    Exit => "exit",
    Empty => "",
});

keywords!(Subcommand {
    Create => "create",
    McpToken => "mcp-token",
    GrantFile => "grant-file",
    GrantCreate => "grant-create",
    StageRename => "stage-rename",
    StageWrite => "stage-write",
    StageCreate => "stage-create",
    StageDelete => "stage-delete",
    Diff => "diff",
    Commit => "commit",
    Discard => "discard",
    RevokeFile => "revoke-file",
    Run => "run",
    Audit => "audit",
    Observe => "observe",
    Budget => "budget",
    Status => "status",
    Cancel => "cancel",
    Close => "close",
    Delegate => "delegate",
    Suspend => "suspend",
    Resume => "resume",
});

keywords!(GoalFlag {
    TimeoutMs => "--timeout-ms",
    CpuMs => "--cpu-ms",
    HelperCpuMs => "--helper-cpu-ms",
    WritablePages => "--writable-pages",
    HelperWritablePages => "--helper-writable-pages",
    ReplyBytes => "--reply-bytes",
    Children => "--children",
    ReadBytes => "--read-bytes",
    Read => "--read",
    ReadUnder => "--read-under",
    HelperReadBytes => "--helper-read-bytes",
    AllowHelper => "--allow-helper",
    AllowTool => "--allow-tool",
    HttpsPeer => "--https-peer",
    HttpsTxBytes => "--https-tx-bytes",
    HttpsRxBytes => "--https-rx-bytes",
    Egress => "--egress",
    Classification => "--classification",
    AllowHttpsProbe => "--allow-https-probe",
    HttpsProbe => "--https-probe",
    AllowMcpInit => "--allow-mcp-init",
    McpInit => "--mcp-init",
    AllowMcpList => "--allow-mcp-list",
    McpList => "--mcp-list",
    AllowMcpCall => "--allow-mcp-call",
    McpCall => "--mcp-call",
    AllowMcpRead => "--allow-mcp-read",
    McpRead => "--mcp-read",
    AllowNativeModelPlan => "--allow-native-model-plan",
    ModelTokens => "--model-tokens",
    NativeModelPlan => "--native-model-plan",
    Wasm => "--wasm",
    WasmFile => "--wasm-file",
    PreserveFile => "--preserve-file",
    RequireText => "--require-text",
    RenameUnder => "--rename-under",
    PublishUnder => "--publish-under",
    RenameLimit => "--rename-limit",
    PublishLimit => "--publish-limit",
    ReplacementBytes => "--replacement-bytes",
    RequireRenameReview => "--require-rename-review",
    ReviewerSha256 => "--reviewer-sha256",
    AgentSha256 => "--agent-sha256",
    Durable => "--durable",
    Suspended => "--suspended",
    Checkpoint => "--checkpoint",
    ReplaceCheckpoint => "--replace-checkpoint",
    WithFile => "--with-file",
    Directory => "--directory",
    Delegable => "--delegable",
    DelegateTo => "--delegate-to",
    Argument => "--argument",
    Delegate => "--delegate",
    Mock => "--mock",
    Plan => "--plan",
    StageRename => "--stage-rename",
    StageWrite => "--stage-write",
    StageCreate => "--stage-create",
    StageDelete => "--stage-delete",
    StageWriteLimit => "--stage-write-limit",
    StageFilePair => "--stage-file-pair",
    Destination => "--destination",
});
