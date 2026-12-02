"""Goal and user-mode behavior required on both native architectures."""

from hashlib import file_digest, sha256
import json
from pathlib import Path
from subprocess import check_output
import tomllib

CASES = (
    'ordinary_reads_and_wait',
    'guest_only_file_display',
    'guest_only_directory_reads',
    'guest_only_file_grant_revocation',
    'agent_reads_under_a_directory_grant',
    'delegation_audit_after_goal_close',
    'rename_grant_is_bound_to_destination',
    'reviewed_file_replacement_stays_private_until_commit',
    'file_batch_digest_binds_order_base_and_payload',
    'recovered_local_checkpoint_status',
    'external_elf_evaluates_a_wasm_constant',
    'wasi_stdin_pin_preserves_guest_only_policy_and_read_accounting',
    'wasi_command_replies_preserve_exit_status_and_stdout',
    'hex_writes_preserve_bytes_and_guest_only_policy',
    'guest_only_names_are_hidden_in_granted_directory',
    'reply_and_wait_after_goal_close',
    'nonzero_wait_after_goal_close',
    'goal_read_budgets_after_close',
    'guest_only_goal_child_console_write_denial',
    'read_denial_watch_cancels_when_goal_finishes_below_threshold',
    'read_denial_watch_delivers_final_read_alert_after_close',
    'read_denial_watch_burst_and_disarm',
    'file_stage_denial_watch_coalesces_a_shell_burst',
    'reply_budget_replay_accounts_for_overwritten_decisions',
    'read_budget_replay_filters_retained_denials',
    'read_scope_replay_filters_mixed_denials',
    'read_budget_denial_watch_file_revocation_outcomes',
    'agent_can_stage_the_granted_rename_destination',
    'file_grant_can_bind_a_rename_and_an_exact_helper',
    'rename_review_requires_literal_in_every_staged_file',
    'agent_replacement_uses_live_exact_grant_and_review',
    'agent_replacement_proposal_respects_granted_limit_and_revision',
    'mixed_file_changes_publish_as_one_revision',
    'agent_deletion_pair_stages_all_or_nothing',
    'durable_creation_recovers_contents_and_batch_digest',
    'durable_deletion_recovers_prior_and_empty_snapshots',
    'versioned_tree_recovers_the_committed_ramfs_revision',
    'full_tree_rejects_detached_empty_directories',
    'full_tree_recovers_empty_committed_directories',
    'guest_only_checkpoint_recovery',
    'offline_checkpoint_recovery',
    'offline_checkpoint_rejects_changed_or_mixed_policy',
    'offline_host_plan_denial',
    'offline_host_checkpoint_and_tool_denial',
    'offline_reviewed_publication_recovers',
    'reuse_cancelled_local_checkpoint',
    'agent_wasm_result_is_charged_to_its_reply_budget',
    'agent_wasm_file_pin_verifies_the_bytes_before_evaluation',
    'wasi_stdio_bindings_are_independent_and_compose',
    'wasi_command_receives_only_its_explicit_arguments',
    'wasi_command_environment_is_empty_with_explicit_arguments',
    'wasi_fdstat_reports_only_bound_stdio_rights',
    'closed_wasm_audit_tracks_only_authorized_reply_collection',
)


def source_identity(root):
    revision = check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root):
        raise ValueError("a native policy receipt requires a clean tracked checkout")
    versions = {}
    for key, path in (("core_version", "native/kernel/Cargo.toml"), ("abi_version", "crates/clv-abi/Cargo.toml")):
        with (root / path).open("rb") as manifest:
            versions[key] = tomllib.load(manifest)["package"]["version"]
    files = check_output(["git", "ls-files", "-z", "crates/clv-abi"], cwd=root).split(b"\0")[:-1]
    digest = sha256(b"clavenar-abi-sources-v1\0")
    for name in sorted(files):
        digest.update(name + b"\0" + sha256((root / name.decode("utf-8")).read_bytes()).digest())
    return {"revision": revision, "abi_source_sha256": digest.hexdigest(), **versions}


def write_report(root, destination, identity, kernel, arch, accel):
    if source_identity(root) != identity:
        raise ValueError("source identity changed during native policy verification")
    with kernel.open("rb") as executable:
        boot = file_digest(executable, "sha256").hexdigest()
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": 1, **identity, "architecture": arch, "accelerator": accel,
              "base_kernel_sha256": boot, "cases": list(CASES)}
    destination.write_text(json.dumps(report, sort_keys=True) + "\n")
