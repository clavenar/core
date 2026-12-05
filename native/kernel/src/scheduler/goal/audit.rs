use clv_abi::agent::SHA256_BYTES;
use clv_abi::audit::{
    AUDIT_CAPACITY, DeletionRecord, DenialDetail, DenialEvent, EgressDenial, EgressOperation,
    EgressRecord, EncodedDeletionRecord, EncodedDenialEvent, EncodedEgressRecord,
    EncodedFileGrantDecision, EncodedPublicationRecordWithDigest,
    EncodedPublicationRecordWithStager, EncodedRecordWithTool, EncodedReflexRecord,
    EncodedRenameRecord, EncodedReplacementRecord, EncodedReplyRecord, GOAL_AUDIT_DELETIONS,
    GOAL_AUDIT_FILE_STAGE_DENIALS, GOAL_AUDIT_REPLACEMENTS, HTTPS_AUDIT_WITH_COLLECTION,
    HTTPS_AUDIT_WITH_RESULT, HTTPS_AUDIT_WITH_TIMING, HTTPS_AUDIT_WITH_TRAFFIC,
    PublicationAuditView, PublicationOutcome, PublicationReviewer, RenameDenial, RenameRecord,
    ReplacementRecord, ReplyRecord, StagedDeletion,
};
use clv_abi::goal::{FileChange, MAX_GOAL_RENAMES};
use clv_abi::net::{
    EncodedHttpsAuditWithCollection, EncodedHttpsDenial, HttpsDenial, HttpsRequest,
};
use clv_abi::wasm::{
    Arguments, DEFAULT_FUEL, EncodedLaunchAudit, EncodedLaunchAuditWithImports, Entry,
    EvaluationReply, ImportAudit, LAUNCH_AUDIT_WITH_STDIN_WORDS, LAUNCH_AUDIT_WORDS, LaunchAudit,
    LaunchAuditWithImports, LaunchAuditWithStdin, Metered, ModuleSource, StdinAudit,
    WASM_AUDIT_WITH_IMPORTS, WASM_AUDIT_WITH_STDIN,
};
use clv_abi::{CompletionKind, LaunchParent, ReplyKind, RequestKind};
use sha2::{Digest, Sha256};

use crate::fs::ramfs::{RamFs, StagedFileChange, StagedFileChanges};
use crate::ipc::{Message, MessageKind};
use crate::scheduler::Scheduler;

#[derive(Default)]
pub(super) struct WasmReadPins {
    module: Option<[u8; SHA256_BYTES]>,
    stdin: Option<[u8; SHA256_BYTES]>,
}

/// Histories retained together on close. `GoalReads` records file reads alongside their charges.
#[derive(Default)]
pub(super) struct GoalAudit {
    pub(super) delegations: AuditHistory<EncodedRecordWithTool>,
    pub(super) file_grants: AuditHistory<EncodedFileGrantDecision>,
    egress: EgressHistory,
    pub(super) https: AuditHistory<EncodedHttpsAuditWithCollection>,
    pub(super) https_denials: HttpsDenialHistory,
    pub(super) reflexes: AuditHistory<EncodedReflexRecord>,
    pub(super) replies: ReplyHistory,
    pub(super) renames: AuditHistory<EncodedRenameRecord>,
    pub(super) replacements: AuditHistory<EncodedReplacementRecord>,
    deletions: AuditHistory<EncodedDeletionRecord>,
    pub(super) file_stage_denials: AuditHistory<EncodedDenialEvent>,
    pub(super) publication: PublicationHistory,
    wasm: AuditHistory<EncodedLaunchAuditWithImports>,
}

impl GoalAudit {
    pub(super) fn record_wasm_launch(
        &mut self,
        agent: usize,
        child: usize,
        request: &Message,
        protected: bool,
    ) -> Option<WasmReadPins> {
        let MessageKind::Request(kind) = request.kind else {
            return None;
        };
        let source = match kind {
            RequestKind::Wasm | RequestKind::WasmWithArgs | RequestKind::WasmMetered => {
                ModuleSource::Inline
            }
            RequestKind::WasmFile
            | RequestKind::WasmFileWithArgs
            | RequestKind::WasmFileMetered => ModuleSource::File,
            _ => return None,
        };
        let mut row = LaunchAudit {
            agent,
            child,
            source,
            arguments: 0,
            fuel: DEFAULT_FUEL,
            capture_stdout: false,
            module_sha256: None,
            reply: None,
            completion: None,
            verified_module_bytes: None,
            result_sha256: None,
            command: false,
        };
        let mut stdin = None;
        let mut stdin_sha256 = None;
        let mut imports = None;
        let bytes = request.bytes(false);
        let input = match kind {
            RequestKind::WasmWithArgs | RequestKind::WasmFileWithArgs => {
                let (arguments, input) = Arguments::decode(bytes)?;
                row.arguments = arguments.values().len() as u8;
                input
            }
            RequestKind::WasmMetered | RequestKind::WasmFileMetered => {
                let (metered, input) = Metered::decode(bytes)?;
                row.arguments = match metered.entry {
                    Entry::Function(arguments) => arguments.values().len() as u8,
                    Entry::Command(arguments) | Entry::CommandFiles(arguments) => {
                        row.command = true;
                        arguments.values().len() as u8
                    }
                };
                row.fuel = metered.fuel;
                row.capture_stdout = metered.capture_stdout;
                row.module_sha256 = metered.expected_sha256;
                if !protected {
                    imports = metered.imports_sha256.map(|expected_sha256| ImportAudit {
                        expected_sha256,
                        matched: None,
                    });
                }
                stdin_sha256 = metered.stdin_sha256;
                stdin = metered.stdin_path.map(|_| StdinAudit {
                    expected_sha256: if protected {
                        None
                    } else {
                        metered.stdin_sha256
                    },
                    verified_bytes: None,
                    preopened_files: matches!(metered.entry, Entry::CommandFiles(_)),
                });
                input
            }
            _ => bytes,
        };
        let expected = if source == ModuleSource::File {
            row.module_sha256
        } else {
            None
        };
        if protected {
            row.module_sha256 = None;
        } else if source == ModuleSource::Inline {
            row.module_sha256 = Some(Sha256::digest(input).into());
        }
        self.wasm.record(
            LaunchAuditWithImports {
                execution: LaunchAuditWithStdin { launch: row, stdin },
                imports,
            }
            .encode(),
        );
        Some(WasmReadPins {
            module: expected,
            stdin: stdin_sha256,
        })
    }

    fn wasm_row_mut(&mut self, child: usize) -> Option<&mut EncodedLaunchAuditWithImports> {
        let handle = (child as u64).to_le_bytes();
        self.wasm.entries[..self.wasm.len]
            .iter_mut()
            .find(|row| row[1] == handle)
    }

    fn wasm_launch_mut(&mut self, child: usize) -> Option<&mut EncodedLaunchAudit> {
        self.wasm_row_mut(child)?.first_chunk_mut()
    }

    fn record_wasm_collection(&mut self, child: usize, kind: ReplyKind) {
        if let Some(row) = self.wasm_launch_mut(child) {
            let mut launch = LaunchAudit::decode(row).expect("stored Wasm launch row");
            if let Some(reply) = &mut launch.reply
                && reply.kind == Some(kind)
                && reply.queued
            {
                reply.collected = true;
                *row = launch.encode();
            }
        }
    }

    pub(super) fn record_wasm_completion(&mut self, child: usize, kind: CompletionKind) {
        if let Some(row) = self.wasm_launch_mut(child) {
            let mut launch = LaunchAudit::decode(row).expect("stored Wasm launch row");
            launch.completion = Some(kind);
            *row = launch.encode();
        }
    }

    pub(super) fn record_https_collection(&mut self, request: usize) {
        // The outstanding exchange is exclusive, so its terminal row is the most recent row.
        if let Some([row @ .., collected]) = self.https.entries[..self.https.len].last_mut()
            && u64::from_le_bytes(row[0]) == request as u64
        {
            *collected = 1u64.to_le_bytes();
        }
    }

    pub(super) fn record_deletion(
        &mut self,
        caller: LaunchParent,
        outcome: Result<&StagedFileChange, RenameDenial>,
    ) {
        let outcome = outcome.map(|stage| StagedDeletion {
            base_revision: stage.base_revision(),
            source: stage.diff().source,
        });
        self.deletions.record(
            DeletionRecord { caller, outcome }
                .encode()
                .expect("staged deletion source fits the audit row"),
        );
    }

    pub(super) fn record_exact_file_stage(
        &mut self,
        caller: LaunchParent,
        change: FileChange<'_>,
        accepted: Option<&StagedFileChange>,
        outcome: Result<(), RenameDenial>,
    ) {
        match change {
            FileChange::Rename(basename) => self.renames.record(
                RenameRecord {
                    caller,
                    basename: Some(basename),
                    outcome,
                }
                .encode(),
            ),
            FileChange::Replace(contents) => self.replacements.record(
                ReplacementRecord {
                    caller,
                    bytes: Some(contents.len()),
                    outcome,
                }
                .encode(),
            ),
            FileChange::Delete => self.record_deletion(
                caller,
                outcome.map(|()| accepted.expect("accepted deletion is in the batch")),
            ),
            FileChange::Create(_) => unreachable!("creation uses its own grant"),
        }
    }
}

pub(super) struct AuditHistory<Record, const CAPACITY: usize = AUDIT_CAPACITY> {
    entries: [Record; CAPACITY],
    len: usize,
    overwritten: usize,
}

impl<const WORDS: usize, const CAPACITY: usize> Default
    for AuditHistory<[[u8; 8]; WORDS], CAPACITY>
{
    fn default() -> Self {
        Self {
            entries: [[[0; 8]; WORDS]; CAPACITY],
            len: 0,
            overwritten: 0,
        }
    }
}

impl<const WORDS: usize, const CAPACITY: usize> AuditHistory<[[u8; 8]; WORDS], CAPACITY> {
    pub(super) fn record(&mut self, entry: [[u8; 8]; WORDS]) {
        if self.len == self.entries.len() {
            self.entries.copy_within(1.., 0);
            self.overwritten = self.overwritten.saturating_add(1);
        } else {
            self.len += 1;
        }
        self.entries[self.len - 1] = entry;
    }

    pub(super) fn read(&self, copy: impl FnOnce(&[u8]) -> bool) -> Option<(usize, usize)> {
        let bytes = self.entries[..self.len].as_flattened().as_flattened();
        copy(bytes).then_some((self.len, self.overwritten))
    }

    fn read_prefix<const PREFIX: usize>(
        &self,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        self.read_projected(copy, |entry| Some(*entry.first_chunk::<PREFIX>()?))
    }

    fn read_projected<const PREFIX: usize>(
        &self,
        copy: impl FnOnce(&[u8]) -> bool,
        mut project: impl FnMut(&[[u8; 8]; WORDS]) -> Option<[[u8; 8]; PREFIX]>,
    ) -> Option<(usize, usize)> {
        let mut rows = [[[0; 8]; PREFIX]; CAPACITY];
        for (row, entry) in rows.iter_mut().zip(&self.entries[..self.len]) {
            *row = project(entry)?;
        }
        let bytes = rows[..self.len].as_flattened().as_flattened();
        copy(bytes).then_some((self.len, self.overwritten))
    }
}

#[derive(Default)]
struct EgressHistory {
    rows: AuditHistory<EncodedEgressRecord>,
    totals: [usize; EgressOperation::COUNT],
}

impl EgressHistory {
    fn record(&mut self, record: EgressRecord) {
        let total = &mut self.totals[record.operation.index()];
        *total = total.saturating_add(1);
        self.rows.record(record.encode());
    }

    fn read(
        &self,
        operation: Option<EgressOperation>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let (count, overwritten) = self.rows.read(copy)?;
        let total = match operation {
            Some(operation) => self.totals[operation.index()],
            None => count.saturating_add(overwritten),
        };
        Some((count, overwritten, total))
    }
}

#[derive(Default)]
pub(super) struct HttpsDenialHistory {
    rows: AuditHistory<EncodedHttpsDenial>,
    totals: [usize; HttpsRequest::ALL.len()],
}

impl HttpsDenialHistory {
    pub(super) fn record(&mut self, denial: HttpsDenial) {
        let total = &mut self.totals[denial.operation as usize];
        *total = total.saturating_add(1);
        self.rows.record(denial.encode());
    }

    fn read(
        &self,
        operation: Option<HttpsRequest>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let (count, overwritten) = self.rows.read(copy)?;
        let total = match operation {
            Some(operation) => self.totals[operation as usize],
            None => count.saturating_add(overwritten),
        };
        Some((count, overwritten, total))
    }
}

#[derive(Default)]
pub(super) struct ReplyHistory {
    rows: AuditHistory<EncodedReplyRecord>,
    denials: usize,
}

impl ReplyHistory {
    pub(super) fn record(&mut self, record: ReplyRecord) {
        if !record.sent {
            self.denials = self.denials.saturating_add(1);
        }
        self.rows.record(record.encode());
    }

    fn read(&self, copy: impl FnOnce(&[u8]) -> bool) -> Option<(usize, usize, usize)> {
        let (count, overwritten) = self.rows.read(copy)?;
        Some((count, overwritten, self.denials))
    }
}

// Keep the publication row prefix intact for callers of every audit view.
type PublicationEntry = [[u8; 8]; size_of::<EncodedPublicationRecordWithDigest>() / 8 + 1];

#[derive(Default)]
pub(super) struct PublicationHistory {
    explicit: AuditHistory<PublicationEntry>,
    // Revocations and explicit decisions can interleave. Each view keeps its own last four rows.
    with_revocations: AuditHistory<PublicationEntry>,
    // Cancellation or expiry can remove the final batch only once.
    terminal: AuditHistory<PublicationEntry, MAX_GOAL_RENAMES>,
    terminal_outcome: Option<PublicationOutcome>,
}

impl PublicationHistory {
    pub(super) fn record(
        &mut self,
        fs: &RamFs,
        changes: &StagedFileChanges,
        outcome: PublicationOutcome,
        reviewer: Option<PublicationReviewer>,
    ) {
        let approval = reviewer
            .map_or(0, PublicationReviewer::register)
            .to_le_bytes();
        let digest = changes.digest();
        for change in changes.iter() {
            let mut row: PublicationEntry = [[0; 8]; _];
            let [record @ .., review] = &mut row;
            let (entry, hash) =
                record.split_at_mut(size_of::<EncodedPublicationRecordWithStager>() / 8);
            entry.copy_from_slice(&change.publication_record(fs, outcome));
            hash.as_flattened_mut().copy_from_slice(&digest);
            *review = approval;
            match outcome {
                PublicationOutcome::DiscardedByCancel | PublicationOutcome::DiscardedByExpiry => {
                    self.terminal.record(row);
                    self.terminal_outcome = Some(outcome);
                }
                PublicationOutcome::DiscardedByRevoke => self.with_revocations.record(row),
                PublicationOutcome::Commit(_)
                | PublicationOutcome::Unavailable
                | PublicationOutcome::Discarded
                | PublicationOutcome::ReviewerRejected => {
                    self.explicit.record(row);
                    self.with_revocations.record(row);
                }
            }
        }
    }

    fn read_row(
        &self,
        index: usize,
        view: PublicationAuditView,
        record_bytes: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        let terminal = &self.terminal.entries[..self.terminal.len];
        let cancellation = if self.terminal_outcome == Some(PublicationOutcome::DiscardedByCancel) {
            terminal
        } else {
            &[]
        };
        let (history, tail) = match view {
            PublicationAuditView::Explicit => (&self.explicit, &[][..]),
            PublicationAuditView::WithCancellation => (&self.explicit, cancellation),
            PublicationAuditView::Decisions => (&self.with_revocations, cancellation),
            PublicationAuditView::WithExpiry => (&self.with_revocations, terminal),
        };
        let total = history.len + tail.len();
        let skipped = total.saturating_sub(AUDIT_CAPACITY);
        let count = total - skipped;
        let (bytes, reviewer) = if index == 0 && count == 0 {
            (&[][..], 0)
        } else {
            let [record @ .., approval] = history.entries[skipped..history.len]
                .iter()
                .chain(tail)
                .nth(index)?;
            (
                record.as_flattened().get(..record_bytes)?,
                usize::from_le_bytes(*approval),
            )
        };
        copy(bytes).then_some((count, history.overwritten.saturating_add(skipped), reviewer))
    }
}

impl super::Goal {
    pub(in crate::scheduler) fn record_wasm_reply(
        &mut self,
        child: usize,
        kind: ReplyKind,
        bytes: &[u8],
        queued: bool,
    ) {
        let Some(reply) = EvaluationReply::new(kind, bytes.len(), queued) else {
            return;
        };
        if let Some(row) = self.audit.wasm_launch_mut(child) {
            let mut decoded = LaunchAudit::decode(row).expect("stored Wasm launch row");
            if !decoded.reply.is_some_and(|previous| previous.queued) {
                decoded.reply = Some(reply);
                if queued
                    && !self.egress.protects_output()
                    && matches!(
                        kind,
                        ReplyKind::WasmValue
                            | ReplyKind::WasmOutput
                            | ReplyKind::WasiExited
                            | ReplyKind::WasiImportDigest
                    )
                {
                    decoded.result_sha256 = Some(Sha256::digest(bytes).into());
                }
                *row = decoded.encode();
            }
        }
    }
}

impl Scheduler {
    pub(crate) fn matches_wasi_stdin_pin(&self, digest: &[u8; SHA256_BYTES]) -> bool {
        self.tasks[self.current]
            .launch
            .as_ref()
            .and_then(|launch| self.goal.as_ref()?.live_member(launch.handle))
            .is_some_and(|member| member.wasm_pins.stdin.as_ref() == Some(digest))
    }

    pub(crate) fn record_verified_wasm_input(
        &mut self,
        digest: &[u8; SHA256_BYTES],
        bytes: usize,
        stdin: bool,
    ) {
        let Some(child) = self.tasks[self.current]
            .launch
            .as_ref()
            .map(|launch| launch.handle)
        else {
            return;
        };
        let Some(goal) = &mut self.goal else {
            return;
        };
        let Some(member) = goal.live_member(child) else {
            return;
        };
        if stdin {
            if member.wasm_pins.stdin.as_ref() == Some(digest)
                && bytes <= clv_abi::wasm::MAX_STDIN_BYTES
                && let Some(row) = goal
                    .audit
                    .wasm_row_mut(child)
                    .and_then(|row| row.first_chunk_mut())
            {
                let mut launch = LaunchAuditWithStdin::decode(row).expect("stored Wasm stdin row");
                if let Some(binding) = &mut launch.stdin {
                    binding.verified_bytes = Some(bytes as u16);
                    *row = launch.encode();
                }
            }
        } else if member.wasm_pins.module.as_ref() == Some(digest)
            && let Some(row) = goal.audit.wasm_launch_mut(child)
            && let Ok(bytes) = u16::try_from(bytes)
        {
            let mut launch = LaunchAudit::decode(row).expect("stored Wasm launch row");
            launch.verified_module_bytes = Some(bytes);
            *row = launch.encode();
        }
    }

    pub(crate) fn record_wasi_import_comparison(
        &mut self,
        digest: &[u8; SHA256_BYTES],
        matched: bool,
    ) {
        let Some(child) = self.tasks[self.current]
            .launch
            .as_ref()
            .map(|launch| launch.handle)
        else {
            return;
        };
        let Some(goal) = &mut self.goal else {
            return;
        };
        if goal.live_member(child).is_some()
            && let Some(row) = goal.audit.wasm_row_mut(child)
        {
            let mut launch = LaunchAuditWithImports::decode(row).expect("stored Wasm import audit");
            if let Some(approval) = &mut launch.imports
                && &approval.expected_sha256 == digest
                && approval.matched.is_none()
            {
                approval.matched = Some(matched);
                *row = launch.encode();
            }
        }
    }

    pub(in crate::scheduler) fn record_wasm_collection(&mut self, child: usize, kind: ReplyKind) {
        if let Some(goal) = &mut self.goal {
            goal.audit.record_wasm_collection(child, kind);
        }
        if let Some(closed) = &mut self.last_closed_audit {
            closed.audit.record_wasm_collection(child, kind);
        }
    }

    pub(crate) fn goal_wasm_audit(
        &self,
        handle: usize,
        selector: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let (history, protected) = self
            .shell_goal(handle)
            .map(|goal| (&goal.audit.wasm, goal.protects_output()))
            .or_else(|| {
                self.shell_closed_goal_audit(handle)
                    .map(|closed| (&closed.audit.wasm, closed.protected_output))
            })?;
        if protected {
            let redact = |row: &EncodedLaunchAuditWithImports| {
                let mut launch =
                    LaunchAuditWithImports::decode(row).expect("stored Wasm audit row");
                let reply = &mut launch.execution.launch.reply;
                *reply = reply.map(EvaluationReply::redacted);
                launch.imports = None;
                launch.encode()
            };
            return match selector {
                0 => history.read_projected(copy, |row| {
                    Some(*redact(row).first_chunk::<LAUNCH_AUDIT_WORDS>()?)
                }),
                WASM_AUDIT_WITH_STDIN => history.read_projected(copy, |row| {
                    Some(*redact(row).first_chunk::<LAUNCH_AUDIT_WITH_STDIN_WORDS>()?)
                }),
                WASM_AUDIT_WITH_IMPORTS => history.read_projected(copy, |row| Some(redact(row))),
                _ => None,
            };
        }
        match selector {
            0 => history.read_prefix::<LAUNCH_AUDIT_WORDS>(copy),
            WASM_AUDIT_WITH_STDIN => history.read_prefix::<LAUNCH_AUDIT_WITH_STDIN_WORDS>(copy),
            WASM_AUDIT_WITH_IMPORTS => history.read(copy),
            _ => None,
        }
    }

    fn shell_audit(&self, handle: usize) -> Option<&GoalAudit> {
        self.shell_goal(handle).map(|goal| &goal.audit).or_else(|| {
            self.shell_closed_goal_audit(handle)
                .map(|closed| &closed.audit)
        })
    }

    pub(super) fn record_egress_denial(
        &mut self,
        caller_child: Option<usize>,
        operation: EgressOperation,
        denial: EgressDenial,
    ) {
        let goal = self.goal.as_mut().expect("an egress denial has a goal");
        let record = EgressRecord {
            caller_child,
            operation,
            denial,
        };
        goal.audit.egress.record(record);
        let event = DenialEvent {
            goal: goal.handle,
            detail: DenialDetail::Egress(record),
        };
        self.record_denial(event);
    }

    pub(crate) fn record_console_write_denial(&mut self) -> bool {
        let Some(child) = self.current_protected_launch() else {
            return false;
        };
        let denial = self
            .goal
            .as_ref()
            .and_then(|goal| goal.egress_denial(EgressOperation::ConsoleWrite))
            .expect("a protected console writer has an egress restriction");
        self.record_egress_denial(Some(child), EgressOperation::ConsoleWrite, denial);
        true
    }

    pub(crate) fn goal_delegation_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        self.shell_audit(handle)?.delegations.read(copy)
    }

    pub(crate) fn goal_egress_audit(
        &self,
        handle: usize,
        operation: Option<EgressOperation>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        self.shell_audit(handle)?.egress.read(operation, copy)
    }

    pub(crate) fn goal_reflex_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        self.shell_audit(handle)?.reflexes.read(copy)
    }

    pub(crate) fn goal_https_audit(
        &self,
        handle: usize,
        view: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let history = &self.shell_audit(handle)?.https;
        match view {
            0 => history.read_prefix::<5>(copy),
            HTTPS_AUDIT_WITH_TRAFFIC => history.read_prefix::<7>(copy),
            HTTPS_AUDIT_WITH_TIMING => history.read_prefix::<8>(copy),
            HTTPS_AUDIT_WITH_RESULT => history.read_prefix::<13>(copy),
            HTTPS_AUDIT_WITH_COLLECTION => history.read(copy),
            _ => None,
        }
    }

    pub(crate) fn goal_https_denials(
        &self,
        handle: usize,
        operation: Option<HttpsRequest>,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        self.shell_audit(handle)?
            .https_denials
            .read(operation, copy)
    }

    pub(crate) fn goal_file_grant_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        self.shell_audit(handle)?.file_grants.read(copy)
    }

    pub(crate) fn goal_reply_audit(
        &self,
        handle: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        self.shell_audit(handle)?.replies.read(copy)
    }

    pub(crate) fn goal_staging_audit(
        &self,
        handle: usize,
        view: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize)> {
        let audit = self.shell_audit(handle)?;
        match view {
            0 => audit.renames.read(copy),
            GOAL_AUDIT_REPLACEMENTS => audit.replacements.read(copy),
            GOAL_AUDIT_FILE_STAGE_DENIALS => audit.file_stage_denials.read(copy),
            GOAL_AUDIT_DELETIONS => audit.deletions.read(copy),
            _ => None,
        }
    }

    pub(crate) fn goal_publication_audit(
        &self,
        handle: usize,
        index: usize,
        view: PublicationAuditView,
        record_bytes: usize,
        copy: impl FnOnce(&[u8]) -> bool,
    ) -> Option<(usize, usize, usize)> {
        self.shell_audit(handle)?
            .publication
            .read_row(index, view, record_bytes, copy)
    }
}
