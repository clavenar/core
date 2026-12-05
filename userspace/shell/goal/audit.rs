use crate::{
    ConsoleLine,
    children::{child_cancel_detail, https_status_label},
    help::Entry,
};
use clv::goal;
use clv_abi::agent::SHA256_BYTES;
use clv_abi::audit::{
    AUDIT_CAPACITY, DelegationDenial, DelegationRecordWithTool, DeletionRecord, DenialDetail,
    DenialReason, EgressDenial, EgressOperation, EgressRecord, FileGrantAction, FileGrantDecision,
    FileGrantDenial, PublicationAuditView, PublicationOutcome, PublicationRecord,
    PublicationReviewer, PublishedFileChange, ReadDecision, ReadLimitScope, ReflexRecord,
    RenameDenial, RenameRecord, ReplacementRecord, ReplyRecord,
};
use clv_abi::goal::{DenialAction, FileChangeKind};
use clv_abi::net::{
    HttpsAuditOutcome, HttpsAuditWithCollection, HttpsAuditWithTiming, HttpsDenial,
    HttpsResultDigest,
};
use clv_abi::tool::FILE_TOOLS;
use clv_abi::{LaunchParent, Program};

use super::{DIGITS, amount, decimal, hex, hex_digest, print, print_line, split_word};

enum View {
    Delegations,
    FileGrants,
    Egress,
    Https,
    HttpsResults,
    HttpsDenials,
    Wasm,
    Reflexes,
    Replies,
    Reads,
    Renames,
    Replacements,
    Deletions,
    Publication { include_digest: bool },
}

pub(super) fn show(handle: Option<usize>, closed_handle: Option<usize>, arguments: &[u8]) {
    let (option, last_closed) = match split_word(arguments) {
        (b"--last-closed", option) | (option, b"--last-closed") => (option, true),
        (option, b"") => (option, false),
        _ => return Entry::Audit.usage(),
    };
    let view = match option {
        b"" => View::Delegations,
        b"--file-grants" => View::FileGrants,
        b"--egress" => View::Egress,
        b"--https" => View::Https,
        b"--https-results" => View::HttpsResults,
        b"--https-denials" => View::HttpsDenials,
        b"--wasm" => View::Wasm,
        b"--reflexes" => View::Reflexes,
        b"--replies" => View::Replies,
        b"--reads" => View::Reads,
        b"--renames" => View::Renames,
        b"--replacements" => View::Replacements,
        b"--deletions" => View::Deletions,
        b"--publication" => View::Publication {
            include_digest: false,
        },
        b"--publication-digest" => View::Publication {
            include_digest: true,
        },
        _ => return Entry::Audit.usage(),
    };
    let handle = if last_closed { closed_handle } else { handle };
    let Some(handle) = handle else {
        return print(if last_closed {
            b"no closed goal to audit\r\n"
        } else {
            b"no current goal\r\n"
        });
    };
    if show_rows(handle, view, last_closed).is_none() {
        print(b"cannot read goal audit\r\n");
    }
}

fn show_rows(handle: usize, view: View, last_closed: bool) -> Option<()> {
    match view {
        View::Publication { include_digest } => {
            // Expiry may append a terminal row between syscalls. Pick a stable view
            // for an open goal. A closed snapshot can include every terminal row.
            let view = if last_closed
                || goal::status_with_deadline(handle)?.1 == goal::GoalDeadline::Expired
            {
                PublicationAuditView::WithExpiry
            } else {
                PublicationAuditView::Decisions
            };
            let read_row = |index, record: &mut _| {
                goal::publication_decision_row_with_digest(handle, index, view, record)
            };
            let mut record = [[0; 8]; _];
            let (count, overwritten, mut reviewer) = read_row(0, &mut record)?;
            print_header(handle, count, overwritten);
            for index in 0..count {
                if index != 0 {
                    (_, _, reviewer) = read_row(index, &mut record)?;
                }
                let (entry, stager, digest) = PublicationRecord::decode_with_digest(&record)?;
                print_publication(
                    handle,
                    entry,
                    reviewer,
                    stager,
                    include_digest.then_some(digest),
                );
            }
            Some(())
        }
        View::Renames => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::rename_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(RenameRecord::decode),
                print_rename,
            )
        }
        View::Replacements => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::replacement_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(ReplacementRecord::decode),
                print_replacement,
            )
        }
        View::Deletions => {
            let mut records = [[[0; 8]; _]; AUDIT_CAPACITY];
            let (rows, overwritten) = goal::deletion_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(DeletionRecord::decode),
                print_deletion,
            )
        }
        View::Reads => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten, total) = goal::read_decision_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(ReadDecision::decode),
                print_read,
            )?;
            print_line(&[b"read_bytes=", decimal(total, &mut [0; DIGITS])]);
            Some(())
        }
        View::Replies => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::reply_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(ReplyRecord::decode),
                print_reply,
            )
        }
        View::Delegations => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::audit_with_tool(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(DelegationRecordWithTool::decode),
                print_delegation,
            )
        }
        View::FileGrants => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::file_grant_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(FileGrantDecision::decode),
                print_file_grant,
            )
        }
        View::Egress => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::egress_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(EgressRecord::decode),
                print_egress,
            )
        }
        View::Https => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::https_audit_with_timing(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(HttpsAuditWithTiming::decode),
                |timing| print_https(timing, None),
            )
        }
        View::HttpsResults => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::https_audit_with_collection(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(HttpsAuditWithCollection::decode),
                |record| {
                    print_https(
                        record.exchange.timing,
                        Some((record.collected, record.exchange.result)),
                    );
                },
            )
        }
        View::HttpsDenials => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::https_denial_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(HttpsDenial::decode),
                |denial| {
                    let mut line = ConsoleLine::new();
                    write_https_denial(&mut line, denial);
                    line.finish(&[]);
                },
            )
        }
        View::Reflexes => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::reflex_audit_rows(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter().map(ReflexRecord::decode),
                print_reflex,
            )
        }
        View::Wasm => {
            let mut records = [Default::default(); AUDIT_CAPACITY];
            let (rows, overwritten) = goal::wasm_audit_with_imports(handle, &mut records)?;
            print_snapshot(
                handle,
                overwritten,
                rows.iter()
                    .map(clv_abi::wasm::LaunchAuditWithImports::decode),
                print_wasm_launch,
            )
        }
    }
}

fn print_wasm_launch(record: clv_abi::wasm::LaunchAuditWithImports) {
    use clv_abi::wasm::ModuleSource;
    let row = record.execution.launch;
    let (source, hash_label): (&[u8], &[u8]) = match row.source {
        ModuleSource::Inline => (b"inline", b" module_sha256="),
        ModuleSource::File => (b"file", b" expected_sha256="),
    };
    let mut line = ConsoleLine::new();
    line.write(b"agent=");
    line.write(&hex(row.agent));
    line.write(b" child=");
    line.write(&hex(row.child));
    line.write(b" source=");
    line.write(source);
    line.write(b" args=");
    line.write(decimal(usize::from(row.arguments), &mut [0; DIGITS]));
    line.write(b" fuel=");
    line.write(decimal(usize::from(row.fuel), &mut [0; DIGITS]));
    line.write(if row.capture_stdout {
        b" stdout=enabled"
    } else {
        b" stdout=disabled"
    });
    if let Some(digest) = row.module_sha256 {
        line.write(hash_label);
        line.write(&hex_digest(&digest));
    }
    if let Some(reply) = row.reply {
        use clv_abi::ReplyKind;
        line.write(b" reply=");
        if let Some(kind) = reply.kind {
            let label: &[u8] = match kind {
                ReplyKind::WasmValue => b"value",
                ReplyKind::WasmOutput => b"stdout",
                ReplyKind::WasmRejected => b"rejected",
                ReplyKind::WasmTrapped => b"trapped",
                ReplyKind::WasmFuelExhausted => b"fuel-exhausted",
                ReplyKind::WasmDigestMismatch => b"digest-mismatch",
                ReplyKind::WasmInputFailed => b"stdin-failed",
                ReplyKind::WasiExited => b"wasi-exit",
                ReplyKind::WasiImportDigest => b"wasi-import-digest",
                ReplyKind::ReadFailed => b"read-failed",
                _ => b"unknown",
            };
            line.write(label);
            line.write(b" reply_bytes=");
            line.write(decimal(usize::from(reply.bytes), &mut [0; DIGITS]));
        } else {
            line.write(b"protected");
        }
        line.write(if reply.queued {
            b" queued=yes"
        } else {
            b" queued=no"
        });
        line.write(if reply.collected {
            b" collected=yes"
        } else {
            b" collected=no"
        });
    } else {
        line.write(b" reply=none");
    }
    use clv_abi::CompletionKind;
    line.write(match row.completion {
        None => b" completion=pending",
        Some(CompletionKind::Exited) => b" completion=exited",
        Some(CompletionKind::Faulted) => b" completion=faulted",
        Some(CompletionKind::Cancelled) => b" completion=cancelled",
    });
    if let Some(bytes) = row.verified_module_bytes {
        line.write(b" verified_module_bytes=");
        line.write(decimal(usize::from(bytes), &mut [0; DIGITS]));
    }
    if let Some(digest) = row.result_sha256 {
        line.write(b" result_sha256=");
        line.write(&hex_digest(&digest));
    }
    if row.command {
        line.write(b" entry=command");
    }
    if let Some(stdin) = record.execution.stdin {
        let (bound, pin, size): (&[u8], &[u8], &[u8]) = if stdin.preopened_files {
            (
                b" files=bound",
                b" expected_files_sha256=",
                b" verified_files_bytes=",
            )
        } else {
            (
                b" stdin=bound",
                b" expected_stdin_sha256=",
                b" verified_stdin_bytes=",
            )
        };
        line.write(bound);
        if let Some(digest) = stdin.expected_sha256 {
            line.write(pin);
            line.write(&hex_digest(&digest));
        }
        if let Some(bytes) = stdin.verified_bytes {
            line.write(size);
            line.write(decimal(usize::from(bytes), &mut [0; DIGITS]));
        }
    }
    if let Some(approval) = record.imports {
        line.write(b" expected_imports_sha256=");
        line.write(&hex_digest(&approval.expected_sha256));
        line.write(match approval.matched {
            None => b" imports=unchecked",
            Some(false) => b" imports=mismatch",
            Some(true) => b" imports=matched",
        });
    }
    line.finish(&[]);
}

fn print_snapshot<Record>(
    handle: usize,
    overwritten: usize,
    entries: impl ExactSizeIterator<Item = Option<Record>>,
    print_entry: impl Fn(Record),
) -> Option<()> {
    print_header(handle, entries.len(), overwritten);
    for entry in entries {
        print_entry(entry?);
    }
    Some(())
}

fn print_header(handle: usize, count: usize, overwritten: usize) {
    print_line(&[
        b"goal=",
        &hex(handle),
        b" entries=",
        decimal(count, &mut [0; DIGITS]),
        b" overwritten=",
        decimal(overwritten, &mut [0; DIGITS]),
    ]);
}

fn caller_fields(caller: LaunchParent, child: &mut [u8; 18]) -> (&'static [u8], &[u8]) {
    match caller {
        LaunchParent::Shell => (b" caller=shell", b""),
        LaunchParent::Agent(handle) => {
            *child = hex(handle);
            (b" caller=agent caller_child=", child)
        }
    }
}

fn print_file_grant(decision: FileGrantDecision) {
    let mode: &[u8] = match decision.action {
        FileGrantAction::Read => b"read",
        FileGrantAction::Delegate => b"delegate",
        FileGrantAction::Rename => b"stage-rename",
        FileGrantAction::RenameAndDelegate => b"stage-rename-and-delegate",
        FileGrantAction::Replace => b"stage-write",
        FileGrantAction::ProposeReplacement => b"propose-write",
        FileGrantAction::Delete => b"stage-delete",
        FileGrantAction::Directory => b"directory",
        FileGrantAction::ReadPair => b"read-pair",
    };
    let outcome: &[u8] = match decision.outcome {
        Ok(()) => b" granted",
        Err(FileGrantDenial::GoalNotReady) => b" denied=goal-not-ready",
        Err(FileGrantDenial::OutsidePolicy) => b" denied=outside-policy",
        Err(FileGrantDenial::NoSlot) => b" denied=no-grant-slot",
        Err(FileGrantDenial::InvalidSource) => b" denied=invalid-source",
        Err(FileGrantDenial::ProtectedSource) => b" denied=protected-source",
        Err(FileGrantDenial::InvalidDestination) => b" denied=invalid-destination",
        Err(FileGrantDenial::DuplicateSource) => b" denied=duplicate-source",
    };
    print_line(&[b"mode=", mode, outcome, b" caller=shell"]);
}

fn print_egress(record: EgressRecord) {
    let mut line = ConsoleLine::new();
    write_egress(&mut line, record);
    line.finish(&[]);
}

fn print_https(timing: HttpsAuditWithTiming, metadata: Option<(bool, Option<HttpsResultDigest>)>) {
    let traffic = timing.traffic;
    let record = traffic.exchange;
    let (status, detail): (&[u8], &[u8]) = match record.outcome {
        HttpsAuditOutcome::Status(status) => (https_status_label(status), b""),
        HttpsAuditOutcome::Cancelled(reason) => (b"cancelled", child_cancel_detail(reason)),
    };
    let mut line = ConsoleLine::new();
    for part in [
        b"request=",
        &hex(record.request)[..],
        b" child=",
        &hex(record.child),
        b" operation=",
        EgressOperation::from(record.operation).name(),
        b" peer=",
        record.peer.name(),
        b" status=",
        status,
        detail,
        b" tx_bytes=",
        decimal(traffic.tx_bytes, &mut [0; DIGITS]),
        b" rx_bytes=",
        decimal(traffic.rx_bytes, &mut [0; DIGITS]),
        b" elapsed_ms=",
        decimal((timing.elapsed_ns / 1_000_000) as usize, &mut [0; DIGITS]),
    ] {
        line.write(part);
    }
    if let Some((collected, result)) = metadata {
        line.write(if collected {
            b" collected=yes"
        } else {
            b" collected=no"
        });
        if let Some(result) = result {
            line.write(b" result_bytes=");
            line.write(decimal(result.length, &mut [0; DIGITS]));
            line.write(b" result_sha256=");
            line.write(&hex_digest(&result.sha256));
        }
    }
    line.finish(&[]);
}

fn write_https_denial(line: &mut ConsoleLine, denial: HttpsDenial) {
    line.write(b"child=");
    line.write(&hex(denial.child));
    line.write(b" operation=");
    line.write(EgressOperation::from(denial.operation).name());
    line.write(b" peer=");
    line.write(denial.peer.name());
    line.write(b" status=");
    line.write(https_status_label(denial.status));
}

fn write_egress(line: &mut ConsoleLine, record: EgressRecord) {
    let reason: &[u8] = match record.denial {
        EgressDenial::GuestOnly => b"guest-only",
        EgressDenial::Offline => b"offline",
        EgressDenial::Secret => b"secret",
        EgressDenial::Internal => b"internal",
    };
    let mut caller_child = [0; 18];
    let (caller, child) = match (record.operation, record.caller_child) {
        (EgressOperation::ConsoleWrite, Some(handle)) => {
            caller_child = hex(handle);
            (
                b" caller=member caller_child=".as_slice(),
                caller_child.as_slice(),
            )
        }
        (_, child) => caller_fields(
            child.map_or(LaunchParent::Shell, LaunchParent::Agent),
            &mut caller_child,
        ),
    };
    line.write(b"operation=");
    line.write(record.operation.name());
    line.write(b" denied=");
    line.write(reason);
    line.write(caller);
    line.write(child);
}

fn print_delegation(record: DelegationRecordWithTool<'_>) {
    let entry = record.delegation;
    let child;
    let (decision, detail): (&[u8], &[u8]) = match entry.decision.outcome {
        Ok(handle) => {
            child = hex(handle);
            (b" accepted child=", &child)
        }
        Err(DelegationDenial::UnknownProgram) if record.tool.is_some() => {
            (b" denied=", b"unknown-tool")
        }
        Err(reason) => (b" denied=", denial_name(reason)),
    };
    let mut caller_child = [0; 18];
    let (caller, identity) = caller_fields(entry.caller, &mut caller_child);
    let request = entry.decision.request;
    let raw_id;
    let digest;
    let mut tool_name: &[u8] = b"";
    let mut image_hash: &[u8] = b"";
    if let Some(tool) = record.tool {
        raw_id = hex(tool.id.0 as usize);
        tool_name = FILE_TOOLS
            .iter()
            .find(|item| item.id == tool.id)
            .map_or(&raw_id[..], |item| item.name.as_bytes());
        if let Some(hash) = tool.image_sha256 {
            digest = hex_digest(hash);
            image_hash = &digest;
        }
    }
    print_line(&[
        b"agent=",
        &hex(request.agent),
        b" program=",
        Program::from_raw(request.program)
            .map(|program| program.name().as_bytes())
            .unwrap_or(&hex(request.program)),
        b" bytes=",
        decimal(request.reply_bytes, &mut [0; DIGITS]),
        b" file=",
        if request.with_file { b"yes" } else { b"no" },
        decision,
        detail,
        caller,
        identity,
        if tool_name.is_empty() { b"" } else { b" tool=" },
        tool_name,
        if image_hash.is_empty() {
            b""
        } else {
            b" elf_sha256="
        },
        image_hash,
    ]);
}

fn staging_decision_label(outcome: Result<(), RenameDenial>) -> &'static [u8] {
    match outcome {
        Ok(()) => b" staged",
        Err(RenameDenial::NoRenameGrant) => b" denied=no-rename-grant",
        Err(RenameDenial::InvalidBasename) => b" denied=invalid-basename",
        Err(RenameDenial::DestinationExists) => b" denied=destination-exists",
        Err(RenameDenial::AlreadyStaged) => b" denied=already-staged",
        Err(RenameDenial::InvalidSource) => b" denied=invalid-source",
        Err(RenameDenial::GoalInactive) => b" denied=goal-inactive",
        Err(RenameDenial::InvalidBuffer) => b" denied=invalid-buffer",
        Err(RenameDenial::OutsideRenameScope) => b" denied=outside-rename-scope",
        Err(RenameDenial::BaseChanged) => b" denied=base-changed",
        Err(RenameDenial::SourceAlreadyStaged) => b" denied=source-already-staged",
        Err(RenameDenial::DestinationAlreadyStaged) => b" denied=destination-already-staged",
        Err(RenameDenial::GuestOnly) => b" denied=guest-only",
        Err(RenameDenial::DestinationNotGranted) => b" denied=destination-not-granted",
        Err(RenameDenial::DestinationRequired) => b" denied=destination-required",
        Err(RenameDenial::PlanRequired) => b" denied=plan-required",
        Err(RenameDenial::HostToolRequired) => b" denied=host-tool-required",
        Err(RenameDenial::NativeToolRequired) => b" denied=native-tool-required",
        Err(RenameDenial::DefinitionEffectDenied) => b" denied=definition-effect-denied",
        Err(RenameDenial::NoReplacementGrant) => b" denied=no-replacement-grant",
        Err(RenameDenial::ReplacementTooLarge) => b" denied=replacement-too-large",
        Err(RenameDenial::BatchAborted) => b" denied=batch-aborted",
        Err(RenameDenial::ReplacementBudgetExceeded) => b" denied=replacement-budget-exceeded",
        Err(RenameDenial::NoFileSlots) => b" denied=no-file-slots",
        Err(RenameDenial::NoCreationGrant) => b" denied=no-creation-grant",
        Err(RenameDenial::DeletionReviewRequired) => b" denied=deletion-review-required",
        Err(RenameDenial::DeletionJournalUnsupported) => b" denied=deletion-journal-unsupported",
        Err(RenameDenial::NoDeletionGrant) => b" denied=no-deletion-grant",
    }
}

fn print_rename(entry: RenameRecord<'_>) {
    let mut line = ConsoleLine::new();
    line.write(b"name=");
    if let Some(name) = entry.basename {
        line.quoted(name);
    } else {
        line.write(b"<unavailable>");
    }
    let mut child = [0; 18];
    let (caller, identity) = caller_fields(entry.caller, &mut child);
    line.finish(&[staging_decision_label(entry.outcome), caller, identity]);
}

fn print_replacement(entry: ReplacementRecord) {
    let mut digits = [0; DIGITS];
    let bytes = entry
        .bytes
        .map_or(&b"<unavailable>"[..], |bytes| decimal(bytes, &mut digits));
    let mut child = [0; 18];
    let (caller, identity) = caller_fields(entry.caller, &mut child);
    print_line(&[
        b"replacement_bytes=",
        bytes,
        staging_decision_label(entry.outcome),
        caller,
        identity,
    ]);
}

fn print_deletion(entry: DeletionRecord<'_>) {
    let mut line = ConsoleLine::new();
    line.write(b"source=");
    if let Ok(staged) = &entry.outcome {
        line.quoted(staged.source);
        line.write(b" base=");
        line.write(decimal(staged.base_revision as usize, &mut [0; DIGITS]));
    } else {
        line.write(b"<unavailable>");
    }
    let mut child = [0; 18];
    let (caller, identity) = caller_fields(entry.caller, &mut child);
    line.finish(&[
        staging_decision_label(entry.outcome.map(|_| ())),
        caller,
        identity,
    ]);
}

pub(super) fn publication_outcome_label(outcome: PublicationOutcome) -> &'static [u8] {
    use goal::CommitResult;

    match outcome {
        PublicationOutcome::Commit(CommitResult::Committed) => b"published",
        PublicationOutcome::Commit(CommitResult::Conflict) => b"conflict",
        PublicationOutcome::Commit(CommitResult::PostconditionFailed) => b"postcondition-failed",
        PublicationOutcome::Commit(CommitResult::ReviewExpired) => b"review-expired",
        PublicationOutcome::Commit(CommitResult::StorageFailed) => b"storage-failed",
        PublicationOutcome::Commit(CommitResult::DigestMismatch) => b"digest-mismatch",
        PublicationOutcome::Commit(CommitResult::StorageOutcomeUnknown) => {
            b"storage-outcome-unknown"
        }
        PublicationOutcome::Unavailable => b"unavailable",
        PublicationOutcome::Discarded => b"discarded",
        PublicationOutcome::DiscardedByCancel => b"discarded-by-cancel",
        PublicationOutcome::DiscardedByRevoke => b"discarded-by-revoke",
        PublicationOutcome::DiscardedByExpiry => b"discarded-by-expiry",
        PublicationOutcome::ReviewerRejected => b"rejected-by-reviewer",
    }
}

pub(super) fn publication_reviewer_label(
    reviewer: PublicationReviewer,
    handle: &mut [u8; 18],
) -> &[u8] {
    match reviewer {
        PublicationReviewer::Owner => b"owner",
        PublicationReviewer::Supervisor(launch) => {
            *handle = hex(launch.get());
            handle
        }
    }
}

fn print_publication(
    goal: usize,
    entry: PublicationRecord<'_>,
    reviewer: Option<PublicationReviewer>,
    stager: LaunchParent,
    digest: Option<&[u8; SHA256_BYTES]>,
) {
    let mut line = ConsoleLine::new();
    line.write(
        if matches!(entry.change, PublishedFileChange::Create { .. }) {
            b"target="
        } else {
            b"source="
        },
    );
    line.quoted(entry.source);
    match entry.change {
        PublishedFileChange::Rename(name) => {
            line.write(b" new_name=");
            line.quoted(name);
        }
        PublishedFileChange::Replace { length } => {
            line.write(b" replacement_bytes=");
            line.write(decimal(length, &mut [0; DIGITS]));
        }
        PublishedFileChange::Create { length } => {
            line.write(b" creation_bytes=");
            line.write(decimal(length, &mut [0; DIGITS]));
        }
        PublishedFileChange::Delete => line.write(b" deletion"),
    }
    let mut base = [0; DIGITS];
    let mut revision = [0; DIGITS];
    for part in [
        b" base=",
        decimal(entry.base_revision as usize, &mut base),
        b" revision=",
        decimal(entry.revision as usize, &mut revision),
        b" outcome=",
        publication_outcome_label(entry.outcome),
    ] {
        line.write(part);
    }
    if let Some(reviewer) = reviewer {
        line.write(b" goal=");
        line.write(&hex(goal));
        line.write(b" reviewer=");
        line.write(publication_reviewer_label(reviewer, &mut [0; 18]));
    }
    let child;
    let stager = match stager {
        LaunchParent::Shell => b"shell",
        LaunchParent::Agent(handle) => {
            child = hex(handle);
            &child[..]
        }
    };
    line.write(b" staged_by=");
    line.write(stager);
    if let Some(digest) = digest {
        line.write(b" batch_sha256=");
        line.write(&hex_digest(digest));
    }
    line.finish(&[]);
}

fn print_reply(entry: ReplyRecord) {
    print_line(&[
        b"child=",
        &hex(entry.child),
        b" bytes=",
        decimal(entry.bytes, &mut [0; DIGITS]),
        b" remaining_before=",
        amount(entry.remaining_before, &mut [0; DIGITS]),
        if entry.sent {
            b" sent"
        } else {
            denial_reason_label(DenialReason::ReplyBudget)
        },
    ]);
}

pub(super) fn denial_reason_label(reason: DenialReason) -> &'static [u8] {
    match reason {
        DenialReason::OutsideScope => b" denied=outside-read-scope",
        DenialReason::Budget(ReadLimitScope::Goal) => b" denied=insufficient-read-bytes limit=goal",
        DenialReason::Budget(ReadLimitScope::Helper) => {
            b" denied=insufficient-read-bytes limit=helper"
        }
        DenialReason::ReplyBudget => b" denied=insufficient-reply-bytes",
    }
}

pub(super) fn denial_action_label(action: DenialAction) -> &'static [u8] {
    match action {
        DenialAction::Notify => b"",
        DenialAction::RevokeFile => b" action=revoke-file",
        DenialAction::PreviewRevokeFile => b" action=revoke-file mode=dry-run",
    }
}

fn print_reflex(record: ReflexRecord) {
    let mut line = ConsoleLine::new();
    line.write(b"monitor=");
    line.write(&hex(record.monitor));
    line.write(b" ");
    write_denial_detail(&mut line, record.alert.first.detail);
    line.finish(&[
        denial_action_label(record.alert.action),
        b" revoked_descriptors=",
        decimal(record.revoked_descriptors, &mut [0; DIGITS]),
        if record.rename_discarded {
            b" rename_discarded=yes"
        } else {
            b" rename_discarded=no"
        },
    ]);
}

pub(super) fn write_denial_detail(line: &mut ConsoleLine, detail: DenialDetail) {
    match detail {
        DenialDetail::ByteRequest {
            child,
            requested,
            reason,
        } => {
            line.write(b"child=");
            line.write(&hex(child));
            line.write(b" requested=");
            line.write(decimal(requested, &mut [0; DIGITS]));
            line.write(denial_reason_label(reason));
        }
        DenialDetail::Egress(record) => write_egress(line, record),
        DenialDetail::Https(record) => write_https_denial(line, record),
        DenialDetail::FileStage {
            caller,
            operation,
            reason,
        } => {
            line.write(match operation {
                FileChangeKind::Rename => b"operation=rename",
                FileChangeKind::Replace => b"operation=replacement",
                FileChangeKind::Create => b"operation=creation",
                FileChangeKind::Delete => b"operation=deletion",
            });
            let mut child = [0; 18];
            let (caller, identity) = caller_fields(caller, &mut child);
            line.write(staging_decision_label(Err(reason)));
            line.write(caller);
            line.write(identity);
        }
    }
}

fn print_read(decision: ReadDecision) {
    let entry = match decision {
        ReadDecision::Budget(entry) => entry,
        ReadDecision::OutsideScope { child, requested } => {
            return print_line(&[
                b"child=",
                &hex(child),
                b" requested=",
                decimal(requested, &mut [0; DIGITS]),
                b" bytes=0",
                denial_reason_label(DenialReason::OutsideScope),
            ]);
        }
    };
    let read = &entry.read;
    print_line(&[
        b"child=",
        &hex(read.child),
        b" requested=",
        decimal(read.requested, &mut [0; DIGITS]),
        b" bytes=",
        decimal(read.bytes, &mut [0; DIGITS]),
        b" remaining_before=",
        amount(read.remaining_before, &mut [0; DIGITS]),
        if read.delivered {
            b" read"
        } else {
            denial_reason_label(DenialReason::Budget(entry.limit))
        },
    ]);
}

fn denial_name(reason: DelegationDenial) -> &'static [u8] {
    match reason {
        DelegationDenial::AgentFinished => b"agent-finished",
        DelegationDenial::UnknownProgram => b"unknown-program",
        DelegationDenial::ProgramBusy => b"program-busy",
        DelegationDenial::LaunchHandlesExhausted => b"launch-handles-exhausted",
        DelegationDenial::GoalFull => b"goal-full",
        DelegationDenial::InsufficientReplyBytes => b"insufficient-reply-bytes",
        DelegationDenial::NoDelegableFile => b"no-delegable-file",
        DelegationDenial::FileHandlesExhausted => b"file-handles-exhausted",
        DelegationDenial::FileRecipientNotAllowed => b"file-recipient-not-allowed",
        DelegationDenial::InvalidArgument => b"invalid-argument",
        DelegationDenial::HelperNotAllowed => b"helper-not-allowed",
        DelegationDenial::ArgumentNotAllowed => b"argument-not-allowed",
        DelegationDenial::ToolNotAllowed => b"tool-not-allowed",
        DelegationDenial::GuestOnlyStream => b"guest-only-stream",
        DelegationDenial::HelperCpuBudget => b"helper-cpu-budget",
        DelegationDenial::WritablePageBudget => b"writable-page-budget",
    }
}
