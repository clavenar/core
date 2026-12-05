use clv_abi::audit::EgressOperation;
use clv_abi::goal::{
    EgressPolicy, EncodedGoalCreate, GoalCreateRequest, GoalCreateSupport, GoalMonitorKind,
};
use clv_abi::net::HttpsRequest;

// Released native call numbers are shared by the independent RV64 and AMD64 ELFs.
macro_rules! syscall_numbers {
    ($($name:ident = $expected:literal),+ $(,)?) => {
        #[test]
        fn native_call_numbers_stay_stable() {
            $(assert_eq!(clv_abi::$name, $expected, stringify!($name));)+
        }
    };
}

syscall_numbers! {
    SYS_PROBE = 0,
    SYS_EXIT = 1,
    SYS_WRITE_CONSOLE = 2,
    SYS_TIMER_FIRED = 3,
    SYS_READ_CONSOLE = 4,
    SYS_OPEN = 5,
    SYS_READ = 6,
    SYS_READDIR = 7,
    SYS_CLOSE = 8,
    SYS_WRITE = 9,
    SYS_UNLINK = 10,
    SYS_MKDIR = 11,
    SYS_CHDIR = 12,
    SYS_GETCWD = 13,
    SYS_RMDIR = 14,
    SYS_SPAWN = 15,
    SYS_WAIT = 16,
    SYS_OPEN_AT = 17,
    SYS_SPAWN_AT = 18,
    SYS_MESSAGE_SEND = 19,
    SYS_MESSAGE_RECV = 20,
    SYS_SPAWN_WITH_MESSAGE = 21,
    SYS_SPAWN_AT_WITH_MESSAGE = 22,
    SYS_SPAWN_WITH_FILE = 23,
    SYS_SPAWN_REQUEST = 24,
    SYS_REQUEST_RECV = 25,
    SYS_REPLY_SEND = 26,
    SYS_REPLY_RECV = 27,
    SYS_SPAWN_WITH_FILE_PIPE = 28,
    SYS_PIPE_READ = 29,
    SYS_PIPE_WRITE = 30,
    SYS_PIPE_CLOSE = 31,
    SYS_EVENT_WAIT = 32,
    SYS_GOAL_CREATE = 33,
    SYS_GOAL_RUN = 34,
    SYS_GOAL_STATUS = 35,
    SYS_GOAL_CLOSE = 36,
    SYS_GOAL_CANCEL = 37,
    SYS_AGENT_RUN = 38,
    SYS_AGENT_STATUS = 39,
    SYS_AGENT_SUSPEND = 40,
    SYS_AGENT_RESUME = 41,
    SYS_AGENT_RUN_SUSPENDED = 42,
    SYS_GOAL_BUDGET = 43,
    SYS_GOAL_RUN_WITH_REPLY_BUDGET = 44,
    SYS_AGENT_RUN_WITH_REPLY_BUDGET = 45,
    SYS_GOAL_GRANT_FILE = 46,
    SYS_AGENT_DELEGATE = 47,
    SYS_GOAL_GRANT_DELEGABLE_FILE = 48,
    SYS_AGENT_DELEGATE_WITH_FILE = 49,
    SYS_GOAL_AUDIT = 50,
    SYS_GOAL_REPLY_AUDIT = 51,
    SYS_GOAL_GRANT_FILE_TO = 52,
    SYS_SPAWN_WITH_FILE_ARG = 53,
    SYS_AGENT_DELEGATE_WITH_FILE_ARG = 54,
    SYS_GOAL_READ_AUDIT = 55,
    SYS_AGENT_RUN_WITH_REQUEST = 56,
    SYS_GOAL_REVOKE_FILE = 57,
    SYS_GOAL_GRANT_FILE_TO_WITH_ARG = 58,
    SYS_AGENT_STATUS_WITH_DEFINITION = 59,
    SYS_AGENT_INVOKE_FILE_TOOL = 60,
    SYS_GOAL_STAGE_RENAME = 61,
    SYS_GOAL_COMMIT = 62,
    SYS_GOAL_GRANT_FILE_FOR_RENAME = 63,
    SYS_AGENT_STAGE_RENAME = 64,
    SYS_GOAL_RENAME_AUDIT = 65,
    SYS_GOAL_DISCARD = 66,
    SYS_GOAL_LAUNCH_OBSERVER = 67,
    SYS_GOAL_OBSERVE = 68,
    SYS_AGENT_LAUNCH_SUPERVISOR = 69,
    SYS_AGENT_RESUME_GRANTED = 70,
    SYS_GOAL_MONITOR = 71,
    SYS_GOAL_LAUNCH_RENAME_REVIEWER = 72,
    SYS_GOAL_PUBLICATION_DECISIONS_WITH_REVIEWER = 73,
    SYS_GOAL_RENAME_DIFF = 74,
    SYS_GOAL_REVIEW_BATCH_GRANTED = 75,
    SYS_HOST_BRIDGE = 76,
    SYS_NET_FRAME = 77,
}

// A raw request fixture independent of the current SDK encoder.
fn goal_create_wire(version: u64) -> [[u8; 8]; 39] {
    let mut words = [0; 39];
    words[0] = version;
    words[1] = 1; // One child.
    words[7..=9].fill(u64::MAX); // Unset directory and first-file handles.
    words[11] = u64::MAX; // Unset second-file handle.
    if version == 8 {
        words[17] = 1;
        words[18] = u64::from(b'A');
    }
    if version == 10 {
        words[2] = (1 << 5) | (1 << 17); // Digest-pinned external reviewer.
        words[27..31].fill(0x5151_5151_5151_5151);
    }
    if version == 11 {
        words[31..35].fill(0x9292_9292_9292_9292); // Direct agent digest.
    }
    if version == 12 {
        words[2] = 1 << 23; // Native model grant.
        words[35] = 2079;
    }
    if version == 13 {
        words[36] = 24;
    }
    if version == 14 {
        words[37] = 12;
    }
    words.map(u64::to_le_bytes)
}

macro_rules! goal_create_layouts {
    ($($name:ident ($version:literal, $bytes:literal)),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                let wire = goal_create_wire($version);
                let words = $bytes / 8;
                let decoded = GoalCreateRequest::decode(&wire[..words]).unwrap();
                assert_eq!(decoded.policy.options.child_limit, 1);
                assert_eq!(decoded.policy.egress, EgressPolicy::Scoped);
                assert!(GoalCreateRequest::decode(&wire[..words - 1]).is_none());
                assert!(GoalCreateRequest::decode(&wire[..words + 1]).is_none());
                assert!(GoalCreateSupport::CURRENT.supports_version($version));
            }
        )+
    };
}

goal_create_layouts! {
    goal_create_v1(1, 88),
    goal_create_v2(2, 96),
    goal_create_v3(3, 104),
    goal_create_v4(4, 112),
    goal_create_v5(5, 120),
    goal_create_v6(6, 128),
    goal_create_v7(7, 136),
    goal_create_v8(8, 208),
    goal_create_v9(9, 216),
    goal_create_v10(10, 248),
    goal_create_v11(11, 280),
    goal_create_v12(12, 288),
    goal_create_v13(13, 296),
    goal_create_v14(14, 304),
}

#[test]
fn goal_model_ceiling_round_trips_with_both_elf_pins() {
    let mut wire = goal_create_wire(12);
    wire[2] = ((1u64 << 23) | (1 << 24) | (1 << 19) | (1 << 17) | (1 << 5)).to_le_bytes();
    wire[27..31].fill([0x51; 8]);
    wire[31..35].fill([0x92; 8]);
    let decoded = GoalCreateRequest::decode(&wire[..36]).unwrap();
    assert_eq!(decoded.policy.model_token_limit, Some(2079));
    assert_eq!(decoded.policy.agent_digest, Some([0x92; 32]));
    assert_eq!(decoded.files.rename.reviewer_digest, Some([0x51; 32]));
    let mut encoded: EncodedGoalCreate = [[0; 8]; _];
    assert_eq!(decoded.encode(&mut encoded).unwrap(), &wire[..36]);

    let mut ungranted = goal_create_wire(12);
    ungranted[2] = [0; 8];
    assert!(GoalCreateRequest::decode(&ungranted[..36]).is_none());
}

#[test]
fn rejects_unadvertised_goal_creation_layouts() {
    for version in [0, 15, 64, u64::MAX] {
        let wire = goal_create_wire(version);
        assert!(GoalCreateRequest::decode(&wire[..11]).is_none());
    }
    for version in [0, 15, 64, u32::MAX] {
        assert!(!GoalCreateSupport::CURRENT.supports_version(version));
    }
}

#[test]
fn goal_creation_capability_registers_match_the_supported_layouts() {
    let registers = [0x434c_5647, 0x3fff, 0x3f, 304];
    assert_eq!(GoalCreateSupport::CURRENT.registers(), registers);
    assert_eq!(
        GoalCreateSupport::from_registers(registers),
        Some(GoalCreateSupport::CURRENT)
    );
    let legacy = GoalCreateSupport::from_registers([0x434c_5647, 0xfff, 0x7, 288]).unwrap();
    assert!(legacy.supports_egress(EgressPolicy::GuestOnly));
    assert!(!legacy.supports_egress(EgressPolicy::Confidential));
    let confidential = GoalCreateSupport::from_registers([0x434c_5647, 0xfff, 0xf, 288]).unwrap();
    assert!(confidential.supports_egress(EgressPolicy::Confidential));
    assert!(!confidential.supports_egress(EgressPolicy::Secret));
    let secret = GoalCreateSupport::from_registers([0x434c_5647, 0xfff, 0x1f, 288]).unwrap();
    assert!(secret.supports_egress(EgressPolicy::Secret));
    assert!(!secret.supports_egress(EgressPolicy::Internal));
    assert_eq!(GoalCreateSupport::from_registers([42, 0, 0, 0]), None);
}

#[test]
fn native_cpu_feature_registers_stay_stable() {
    use clv_abi::{NativeCpuFeatures, PROBE_CPU_FEATURES};

    assert_eq!(PROBE_CPU_FEATURES, 0x434c_5650);
    assert_eq!(NativeCpuFeatures::RV64_FD.mask(), 1);
    assert_eq!(NativeCpuFeatures::AMD64_SSE2.mask(), 2);
    let unknown = NativeCpuFeatures::from_mask(5);
    assert_eq!(unknown.mask(), 5);
    assert!(unknown.contains(NativeCpuFeatures::RV64_FD));
    assert!(!unknown.contains(NativeCpuFeatures::AMD64_SSE2));
}

#[test]
fn native_wasm_limits_registers_stay_stable() {
    use clv_abi::wasm::WasmLimits;

    let registers = [0x434c_5657, 16_384, 8_192, 0x3fff_0400];
    assert_eq!(WasmLimits::CURRENT.registers(), registers);
    assert_eq!(
        WasmLimits::from_registers(registers),
        Some(WasmLimits::CURRENT)
    );
    assert_eq!(
        WasmLimits::from_registers([registers[0], 4_096, 512, 0x07ff_0400]),
        Some(WasmLimits {
            module_bytes: 4_096,
            stdin_bytes: 512,
            max_fuel: 2_047,
            ..WasmLimits::CURRENT
        })
    );
    assert_eq!(WasmLimits::from_registers([42, 0, 0, 0]), None);
    assert_eq!(
        WasmLimits::from_registers([registers[0], registers[1], registers[2], 0x0400_0401]),
        None
    );
}

#[test]
fn native_wasm_interpreter_limits_registers_stay_stable() {
    use clv_abi::wasm::WasmInterpreterLimits;

    let registers = [0x434c_564d, 1_024, 32, 8_192];
    assert_eq!(WasmInterpreterLimits::CURRENT.registers(), registers);
    assert_eq!(
        WasmInterpreterLimits::from_registers(registers),
        Some(WasmInterpreterLimits::CURRENT)
    );
    assert_eq!(WasmInterpreterLimits::from_registers([42, 0, 0, 0]), None);
    assert_eq!(
        WasmInterpreterLimits::from_registers([registers[0], 512, 1, 65_537]),
        None
    );
}

#[test]
fn reads_sparse_goal_creation_capabilities() {
    let support = GoalCreateSupport::from_registers([0x434c_5647, 0xa, 0x5, 280]).unwrap();
    assert!(support.supports_version(2));
    assert!(support.supports_version(4));
    assert!(!support.supports_version(1));
    assert!(!support.supports_version(3));
    assert!(support.supports_egress(EgressPolicy::Scoped));
    assert!(support.supports_egress(EgressPolicy::Offline));
    assert!(!support.supports_egress(EgressPolicy::GuestOnly));
}

fn decode_goal_fields(
    version: u64,
    words: usize,
    fields: &[(usize, u64)],
) -> Option<GoalCreateRequest> {
    let mut wire = goal_create_wire(version);
    for &(offset, value) in fields {
        wire[offset] = value.to_le_bytes();
    }
    GoalCreateRequest::decode(&wire[..words])
}

#[test]
fn goal_reply_limit_retains_explicit_zero() {
    let denied = decode_goal_fields(1, 11, &[(2, 1)]).unwrap();
    assert_eq!(denied.policy.options.reply_limit, Some(0));
    let unlimited = decode_goal_fields(1, 11, &[(3, 17)]).unwrap();
    assert_eq!(unlimited.policy.options.reply_limit, None);
}

#[test]
fn goal_read_limit_is_independent() {
    let request = decode_goal_fields(1, 11, &[(2, 1 << 2), (6, 12)]).unwrap();
    assert_eq!(request.policy.read_limits.goal, Some(0));
    assert_eq!(request.policy.read_limits.helpers, None);
}

#[test]
fn helper_read_limit_is_independent() {
    let request = decode_goal_fields(1, 11, &[(2, 1 << 3), (6, 17)]).unwrap();
    assert_eq!(request.policy.read_limits.goal, None);
    assert_eq!(request.policy.read_limits.helpers, Some(17));
}

#[test]
fn helper_program_selector_is_exact() {
    let request =
        decode_goal_fields(1, 11, &[(2, 1 << 1), (4, clv_abi::Program::Echo as u64)]).unwrap();
    assert!(request.policy.options.allowed_helper == Some(clv_abi::Program::Echo));
    assert!(decode_goal_fields(1, 11, &[(2, 1 << 1), (4, u64::MAX)]).is_none());
}

#[test]
fn helper_and_tool_selectors_are_exclusive() {
    assert!(decode_goal_fields(3, 13, &[(2, 0x12), (4, 1)]).is_none());
}

#[test]
fn first_tool_id_decodes_as_64_bits() {
    let id = (2 << 32) | 1;
    let request = decode_goal_fields(1, 11, &[(2, 1 << 4), (4, id)]).unwrap();
    assert!(request.policy.allowed_tools == [Some(clv_abi::tool::ToolId(id)), None]);
}

#[test]
fn second_tool_requires_first_tool() {
    assert!(decode_goal_fields(3, 13, &[(12, 0x2_0000_0001)]).is_none());
}

#[test]
fn second_tool_must_differ() {
    let id = 0x2_0000_0001;
    assert!(decode_goal_fields(3, 13, &[(2, 1 << 4), (4, id), (12, id)]).is_none());
}

#[test]
fn second_tool_remains_a_distinct_id() {
    let ids = [0x1_0000_0001, 0x2_0000_0001];
    let request = decode_goal_fields(3, 13, &[(2, 1 << 4), (4, ids[0]), (12, ids[1])]).unwrap();
    assert!(request.policy.allowed_tools == ids.map(|id| Some(clv_abi::tool::ToolId(id))));
}

#[test]
fn goal_zero_directory_handle_is_present() {
    let request = decode_goal_fields(1, 11, &[(7, 0), (8, 41)]).unwrap();
    assert_eq!(request.files.read_directory, Some(0));
    assert_eq!(request.files.rename.directory, Some(41));
    assert!(
        goal_create_wire(1)[7..=9]
            .iter()
            .all(|word| *word == u64::MAX.to_le_bytes())
    );
}

#[test]
fn goal_preserved_file_order_is_stable() {
    let request = decode_goal_fields(2, 12, &[(2, 1 << 6), (9, 2), (11, 0)]).unwrap();
    assert_eq!(request.files.rename.preserve_files, [Some(2), Some(0)]);
    let legacy = decode_goal_fields(1, 11, &[(9, 2)]).unwrap();
    assert_eq!(legacy.files.rename.preserve_files, [Some(2), None]);
}

#[test]
fn goal_timeout_units_are_milliseconds() {
    assert_eq!(decode_goal_fields(1, 11, &[]).unwrap().timeout_ms, None);
    assert_eq!(
        decode_goal_fields(1, 11, &[(10, 250)]).unwrap().timeout_ms,
        Some(250)
    );
}

#[test]
fn unknown_goal_policy_bits_are_rejected() {
    assert!(decode_goal_fields(11, 35, &[(2, 1 << 24)]).is_none());
}

#[test]
fn resource_grant_and_watch_selectors_preserve_existing_policy() {
    let request = decode_goal_fields(11, 35, &[(2, 1 << 22)]).unwrap();
    assert!(request.policy.allow_mcp_read);
    assert!(!request.policy.allow_mcp_call);
    assert!(!request.policy.allow_native_model_plan);
    let plan = decode_goal_fields(11, 35, &[(2, 1 << 23)]).unwrap();
    assert!(plan.policy.allow_native_model_plan && !plan.policy.allow_mcp_read);
    let selectors = [
        (16, GoalMonitorKind::FileStageDenial),
        (
            22,
            GoalMonitorKind::HttpsDenial(Some(HttpsRequest::McpRead)),
        ),
        (
            23,
            GoalMonitorKind::EgressDenial(Some(EgressOperation::McpRead)),
        ),
        (
            24,
            GoalMonitorKind::HttpsDenial(Some(HttpsRequest::ModelPlan)),
        ),
        (
            25,
            GoalMonitorKind::EgressDenial(Some(EgressOperation::NativeModelPlan)),
        ),
        (
            26,
            GoalMonitorKind::EgressDenial(Some(EgressOperation::CheckpointSave)),
        ),
    ];
    for (selector, watch) in selectors {
        assert_eq!(watch.register(), selector);
        assert!(GoalMonitorKind::from_register(selector) == Some(watch));
    }
}

#[test]
fn conflicting_egress_flags_are_rejected() {
    assert!(decode_goal_fields(7, 17, &[(2, (1 << 14) | (1 << 20))]).is_none());
    assert!(decode_goal_fields(7, 17, &[(2, (1 << 25) | (1 << 26))]).is_none());
}

#[test]
fn offline_wire_policy_has_stable_bit() {
    let request = decode_goal_fields(7, 17, &[(2, 1 << 20)]).unwrap();
    assert_eq!(request.policy.egress, EgressPolicy::Offline);
}

#[test]
fn guest_only_wire_policy_has_stable_bit() {
    let request = decode_goal_fields(1, 11, &[(2, 1 << 14)]).unwrap();
    assert_eq!(request.policy.egress, EgressPolicy::GuestOnly);
}

#[test]
fn durable_goal_requires_builtin_review_by_default() {
    let request = decode_goal_fields(7, 17, &[(2, 1 << 7)]).unwrap();
    assert!(request.policy.durable);
    assert!(request.policy.publication_reviewer() == Some(clv_abi::Program::Echo));
}

#[test]
fn external_reviewer_requires_the_extended_layout() {
    let flags = (1 << 5) | (1 << 17);
    assert!(decode_goal_fields(6, 16, &[(2, flags)]).is_none());
    let request = decode_goal_fields(7, 17, &[(2, flags)]).unwrap();
    assert!(request.policy.required_reviewer == Some(clv_abi::Program::External));
}

#[test]
fn external_reviewer_requires_review_flag() {
    assert!(decode_goal_fields(7, 17, &[(2, 1 << 17)]).is_none());
}

#[test]
fn v8_requires_nonempty_publication_literal() {
    assert!(decode_goal_fields(8, 26, &[(17, 0), (18, 0)]).is_none());
}

#[test]
fn publication_literal_fills_64_bytes() {
    let literal = [b'B'; 64];
    let word = u64::from_le_bytes([b'B'; 8]);
    let mut fields = vec![(17, 64)];
    fields.extend((18..26).map(|offset| (offset, word)));
    let request = decode_goal_fields(8, 26, &fields).unwrap();
    assert_eq!(
        request.files.rename.required_text.unwrap().as_bytes(),
        literal
    );
}

#[test]
fn publication_literal_requires_zero_padding() {
    assert!(decode_goal_fields(8, 26, &[(19, 1)]).is_none());
}

#[test]
fn v9_zero_replacement_limit_is_present() {
    let request = decode_goal_fields(9, 27, &[]).unwrap();
    assert!(request.files.rename.required_text.is_none());
    assert_eq!(request.files.rename.replacement_limit, Some(0));
}

#[test]
fn replacement_flag_requires_version_ten() {
    assert!(decode_goal_fields(9, 27, &[(2, 1 << 18)]).is_none());
}

#[test]
fn inactive_replacement_field_must_be_zero() {
    assert!(decode_goal_fields(10, 31, &[(26, 1)]).is_none());
}

#[test]
fn v11_reviewer_digest_requires_separate_flag() {
    assert!(decode_goal_fields(11, 35, &[(27, 1)]).is_none());
    let request = decode_goal_fields(11, 35, &[]).unwrap();
    assert!(request.files.rename.reviewer_digest.is_none());
    assert_eq!(request.policy.agent_digest, Some([0x92; 32]));
}

#[test]
fn v11_keeps_agent_and_reviewer_digests_distinct() {
    let flags = (1 << 5) | (1 << 17) | (1 << 19);
    let reviewer = [0x51; 32];
    let word = u64::from_le_bytes([0x51; 8]);
    let fields = [(2, flags), (27, word), (28, word), (29, word), (30, word)];
    let request = decode_goal_fields(11, 35, &fields).unwrap();
    assert_eq!(request.files.rename.reviewer_digest, Some(reviewer));
    assert_eq!(request.policy.agent_digest, Some([0x92; 32]));
}

#[test]
fn legacy_layout_rejects_missing_frame_allowances() {
    assert!(decode_goal_fields(3, 13, &[(2, 1 << 13)]).is_none());
    assert!(decode_goal_fields(6, 16, &[(2, 1 << 15)]).is_none());
}

#[test]
fn v7_zero_frame_allowances_are_enforced() {
    let request = decode_goal_fields(7, 17, &[(2, (1 << 13) | (1 << 15))]).unwrap();
    assert_eq!(request.policy.https_tx_limit, Some(0));
    assert_eq!(request.policy.https_rx_limit, Some(0));
}

#[test]
fn inactive_frame_allowances_must_be_zero() {
    assert!(decode_goal_fields(7, 17, &[(13, 4096)]).is_none());
    assert!(decode_goal_fields(7, 17, &[(16, 4096)]).is_none());
}

#[test]
fn goal_cpu_milliseconds_are_bounded() {
    let max = u64::MAX / 1_000_000;
    let request = decode_goal_fields(5, 15, &[(14, max)]).unwrap();
    assert_eq!(request.policy.cpu_limit_ms, Some(max as usize));
    assert!(decode_goal_fields(5, 15, &[(14, max + 1)]).is_none());
}

#[test]
fn helper_cpu_milliseconds_are_bounded() {
    let max = u64::MAX / 1_000_000;
    let request = decode_goal_fields(6, 16, &[(15, max)]).unwrap();
    assert_eq!(request.policy.helper_cpu_limit_ms, Some(max as usize));
    assert!(decode_goal_fields(6, 16, &[(15, max + 1)]).is_none());
}

#[test]
fn goal_deadlines_check_conversion_and_addition() {
    use clv_abi::goal::GoalDeadline;
    assert!(GoalDeadline::after_millis(u64::MAX, 1).is_none());
    assert!(GoalDeadline::after_millis(0, usize::MAX).is_none());
    assert!(GoalDeadline::after_millis(0, (u64::MAX / 1_000_000) as usize).is_some());
}

#[test]
fn https_peer_bits_select_eight_exact_slots() {
    use clv_abi::net::HttpsPeer;
    for (flags, peer) in [
        (0, HttpsPeer::Primary),
        (1 << 12, HttpsPeer::Secondary),
        (1 << 16, HttpsPeer::Tertiary),
        ((1 << 12) | (1 << 16), HttpsPeer::Quaternary),
        (1 << 21, HttpsPeer::Peer5),
        ((1 << 12) | (1 << 21), HttpsPeer::Peer6),
        ((1 << 16) | (1 << 21), HttpsPeer::Peer7),
        ((1 << 12) | (1 << 16) | (1 << 21), HttpsPeer::Peer8),
    ] {
        let request = decode_goal_fields(7, 17, &[(2, flags)]).unwrap();
        assert!(request.policy.https_peer == peer);
        assert!(!request.policy.allow_https_probe);
        assert_eq!(request.policy.registers().unwrap()[1], flags as usize);
    }
    assert!(HttpsPeer::from_selector(8).is_none());
}

#[test]
fn goal_byte_limits_have_independent_flags() {
    let request = decode_goal_fields(1, 11, &[(2, 0x0d), (3, 0), (5, 0), (6, 17)]).unwrap();
    assert_eq!(request.policy.options.reply_limit, Some(0));
    assert_eq!(request.policy.read_limits.goal, Some(0));
    assert_eq!(request.policy.read_limits.helpers, Some(17));
}

#[test]
fn native_egress_selector_values_are_stable() {
    for (raw, policy) in [
        (0, EgressPolicy::Scoped),
        (1, EgressPolicy::GuestOnly),
        (2, EgressPolicy::Offline),
        (3, EgressPolicy::Confidential),
        (4, EgressPolicy::Secret),
        (5, EgressPolicy::Internal),
    ] {
        assert_eq!(EgressPolicy::from_raw(raw), Some(policy));
        assert_eq!(policy as usize, raw);
    }
    assert_eq!(EgressPolicy::from_raw(6), None);
    let internal = decode_goal_fields(7, 17, &[(2, 1 << 27)]).unwrap();
    assert_eq!(internal.policy.egress, EgressPolicy::Internal);
    assert_eq!(internal.policy.registers().unwrap()[1], 1 << 27);
    assert!(internal.policy.egress.protects_output());
}

#[test]
fn goal_child_limit_is_checked_before_encoding_and_after_copy() {
    let mut output: EncodedGoalCreate = [[0; 8]; _];
    for children in [0, 4, u64::MAX] {
        assert!(decode_goal_fields(1, 11, &[(1, children)]).is_none());
        let mut request = decode_goal_fields(7, 17, &[]).unwrap();
        request.policy.options.child_limit = children as usize;
        assert!(request.encode(&mut output).is_none());
    }
    for children in 1..=3 {
        let request = decode_goal_fields(7, 17, &[(1, children)]).unwrap();
        assert!(request.encode(&mut output).is_some());
    }
}

#[test]
fn goal_timeout_encoding_rejects_duration_overflow() {
    let mut output: EncodedGoalCreate = [[0; 8]; _];
    let largest = u64::MAX / 1_000_000;
    let mut allowed = decode_goal_fields(7, 17, &[(10, largest)]).unwrap();
    assert!(allowed.encode(&mut output).is_some());
    allowed.timeout_ms = Some(largest as usize + 1);
    assert!(allowed.encode(&mut output).is_none());
    assert!(decode_goal_fields(7, 17, &[(10, largest + 1)]).is_none());
}

#[test]
fn durable_goal_accepts_offline_policy_without_accepting_guest_only() {
    let mut output: EncodedGoalCreate = [[0; 8]; _];
    let flags = (1 << 7) | (1 << 20);
    let mut allowed = decode_goal_fields(7, 17, &[(2, flags)]).unwrap();
    assert!(allowed.encode(&mut output).is_some());
    allowed.policy.egress = EgressPolicy::GuestOnly;
    assert!(allowed.encode(&mut output).is_none());
    assert!(decode_goal_fields(7, 17, &[(2, (1 << 7) | (1 << 14))]).is_none());
    assert!(decode_goal_fields(7, 17, &[(2, (1 << 7) | (1 << 27))]).is_none());
    assert!(decode_goal_fields(7, 17, &[(2, (1 << 25) | (1 << 27))]).is_none());
}

#[test]
fn capability_query_checks_wire_alignment_without_capping_future_decoders() {
    let expected = 0x434c_5647;
    for length in [0, 80, 89, 279, usize::MAX] {
        assert_eq!(
            GoalCreateSupport::from_registers([expected, 1, 1, length]),
            None
        );
    }
    let current = GoalCreateSupport::from_registers([expected, 1, 1, 88]).unwrap();
    assert_eq!(current.maximum_bytes, 88);
    let future = GoalCreateSupport::from_registers([expected, 1 << 11, 0x7, 312]).unwrap();
    assert!(future.supports_version(12));
    assert_eq!(future.maximum_bytes, 312);
}

#[test]
fn preserved_file_count_cannot_exceed_the_batch_limit() {
    let mut output: EncodedGoalCreate = [[0; 8]; _];
    let mut request = decode_goal_fields(7, 17, &[(2, 1 << 6), (9, 1), (11, 2)]).unwrap();
    assert!(request.encode(&mut output).is_some());
    request.policy.rename_limit = 1;
    assert!(request.encode(&mut output).is_none());
    assert!(decode_goal_fields(7, 17, &[(9, 1), (11, 2)]).is_none());
}
