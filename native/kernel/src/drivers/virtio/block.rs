use super::control::Control;
mod journal;
#[cfg(target_arch = "riscv64")]
mod sd_target;
#[cfg(target_arch = "x86_64")]
mod transport;

#[cfg(target_arch = "riscv64")]
use super::Device;
use super::queue::{DEVICE_WRITES, Descriptor, NEXT, Ring, RingMemory};
use crate::arch::monotonic_nanos;
use crate::fs::ramfs::RenameJournalFormat;
use clv_abi::bridge::CheckpointId;
use clv_abi::goal::{
    CommitReceipt, JournalFailure, JournalFailureCause, JournalHealth, JournalWriteState,
};
use core::num::NonZeroU64;
use core::task::Poll;

use journal::{Append, AppendTarget, Format, Journal, RecoveryMode};
pub(crate) use journal::{JournalLoadError, JournalProbe, JournalRecord, JournalUpdate};
#[cfg(target_arch = "riscv64")]
use sd_target::SdTarget;
#[cfg(target_arch = "x86_64")]
use transport::Device;

const BLOCK_DEVICE: u32 = 2;
const BLOCK_READ_ONLY: u32 = 1 << 5;
const BLOCK_FLUSH: u32 = 1 << 9;
pub(crate) const JOURNAL_TYPES: usize = 2;
const DMA_SLOTS: usize = JOURNAL_TYPES + 1;
const REQUEST_QUEUE: u32 = 0;
const IO_TIMEOUT_NS: u64 = 500_000_000;
const RENAME_JOURNAL_TIMEOUT_NS: u64 = 2_000_000_000;
// Even one checkpoint sector needs time for a write and a flush.
const JOURNAL_POLL_INTERVAL_NS: u64 = 175_000_000;
const POLL_ONLY_INTERVAL_NS: u64 = 1_000_000;
const SECTOR_BYTES: usize = 512;
const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
const STATUS_OK: u8 = 0;
const STATUS_IO_ERROR: u8 = 1;
const STATUS_UNSUPPORTED: u8 = 2;

type Sector = [u8; SECTOR_BYTES];
const DEMO_SECTOR: u64 = 1;
const BLANK_SECTOR: Sector = [0; SECTOR_BYTES];
pub(crate) const DEMO_HEADER: Sector = padded_sector(b"CLVDEMO1");
pub(crate) const DEMO_MARKER: Sector = padded_sector(b"CLVSAVE1");
const DURABLE_HEADER: Sector = padded_sector(b"CLVRNM01");
const DURABLE_PAIR_HEADER: Sector = padded_sector(b"CLVRNM02");
const DURABLE_SNAPSHOT_HEADER: Sector = padded_sector(b"CLVRNM03");
const DURABLE_TREE_HEADER: Sector = padded_sector(b"CLVRNM04");
const DURABLE_TREE_DIGEST_HEADER: Sector = padded_sector(b"CLVRNM05");
const DURABLE_TREE_REVISION_HEADER: Sector = padded_sector(b"CLVRNM06");
const DURABLE_FULL_TREE_HEADER: Sector = padded_sector(b"CLVRNM07");
const DURABLE_EXTENDED_TREE_HEADER: Sector = padded_sector(b"CLVRNM08");
const CHECKPOINT_HEADER: Sector = padded_sector(b"CLVCHK01");
const HOST_CHECKPOINT_MAGIC: &[u8; 8] = b"CLVHCP01";

const fn padded_sector(prefix: &[u8; 8]) -> Sector {
    let mut sector = BLANK_SECTOR;
    sector.split_at_mut(8).0.copy_from_slice(prefix);
    sector
}

fn host_checkpoint_operation(header: &Sector) -> Option<CheckpointId> {
    let (operation, padding) = header
        .strip_prefix(HOST_CHECKPOINT_MAGIC)?
        .split_first_chunk()?;
    (*operation != [0; size_of::<CheckpointId>()] && padding.iter().all(|&byte| byte == 0))
        .then_some(*operation)
}

#[repr(C)]
struct RequestHeader {
    kind: u32,
    reserved: u32,
    sector: u64,
}

impl RequestHeader {
    const fn new(kind: u32, sector: u64) -> Self {
        Self {
            kind: kind.to_le(),
            reserved: 0,
            sector: sector.to_le(),
        }
    }
}

struct RequestMemory {
    header: RequestHeader,
    data: Sector,
    status: u8,
}

enum Request<'a> {
    Read(u64),
    Write(u64, &'a Sector),
    Flush,
}

struct BlockMemory {
    queue: RingMemory<4>,
    request: RequestMemory,
}

// Keep this memory reserved even if a device does not acknowledge reset.
static mut DMA: [BlockMemory; DMA_SLOTS] = [const {
    BlockMemory {
        queue: RingMemory::empty(),
        request: RequestMemory {
            header: RequestHeader::new(READ, 0),
            data: BLANK_SECTOR,
            status: u8::MAX,
        },
    }
}; DMA_SLOTS];

pub(crate) struct Probe {
    pub(crate) sectors: u64,
    pub(crate) prefix: [u8; 8],
    pub(crate) scratch: Option<ScratchProbe>,
    pub(crate) journal: Option<JournalDevice>,
}

pub(crate) enum ScratchProbe {
    Marker(Result<DemoOutcome, ProbeError>),
    Journal(Result<JournalProbe, JournalLoadError>),
}

pub(crate) enum DemoOutcome {
    Flushed,
    Recovered,
    Blocked(WriteRestriction),
    Occupied,
    TooSmall,
}

pub(crate) enum WriteRestriction {
    ReadOnly,
    FlushUnavailable,
}

#[derive(Clone, Copy)]
pub(crate) enum ProbeError {
    Device,
    DuplicateJournal { checkpoint: bool },
    Empty,
    Read,
    Write,
    Flush,
    InvalidCompletion,
    Timeout,
    FlushTimeout,
}

impl ProbeError {
    pub(crate) const fn diagnostic(self) -> &'static [u8] {
        match self {
            Self::Device => b"virtio block unavailable\r\n",
            Self::DuplicateJournal { checkpoint: false } => b"multiple durable rename journals\r\n",
            Self::DuplicateJournal { checkpoint: true } => {
                b"multiple agent checkpoint journals\r\n"
            }
            Self::Empty => b"virtio block empty\r\n",
            Self::Read => b"virtio block read failed\r\n",
            Self::Write => b"virtio block write failed\r\n",
            Self::Flush => b"virtio block flush failed\r\n",
            Self::InvalidCompletion => b"virtio block invalid completion\r\n",
            Self::Timeout => b"virtio block timed out\r\n",
            Self::FlushTimeout => b"virtio block flush timed out\r\n",
        }
    }
}

struct Transfer {
    expected_length: usize,
    io_error: ProbeError,
}

struct Block {
    device: Device,
    queue: Ring<4>,
    request: *mut RequestMemory,
    sectors: u64,
    features: u32,
    deadline: u64,
}

pub(crate) struct JournalDevice {
    block: Block,
    kind: JournalKind,
}

#[derive(Clone, Copy)]
enum JournalKind {
    Renames(RenameJournalFormat),
    Checkpoint(Option<CheckpointId>),
}

enum DiskKind {
    Durable(JournalKind),
    ScratchMarker,
    ScratchJournal,
    Other,
}

impl JournalKind {
    fn format(self) -> Format {
        match self {
            Self::Renames(RenameJournalFormat::Single) | Self::Checkpoint(_) => {
                Format::SingleSector
            }
            Self::Renames(RenameJournalFormat::Pair) => Format::TwoSectors,
            Self::Renames(RenameJournalFormat::ExtendedTree) => Format::EightSectors,
            Self::Renames(RenameJournalFormat::Snapshot) => Format::ThreeSectors,
            Self::Renames(
                RenameJournalFormat::Tree
                | RenameJournalFormat::TreeWithDigest
                | RenameJournalFormat::TreeWithRevision
                | RenameJournalFormat::FullTree,
            ) => Format::FourSectors,
        }
    }

    fn rename_format(self) -> Option<RenameJournalFormat> {
        match self {
            Self::Renames(format) => Some(format),
            Self::Checkpoint(_) => None,
        }
    }

    fn io_deadline(self) -> u64 {
        let timeout = match self {
            Self::Renames(_) => RENAME_JOURNAL_TIMEOUT_NS,
            Self::Checkpoint(_) => IO_TIMEOUT_NS,
        };
        monotonic_nanos().saturating_add(timeout)
    }
}

impl JournalDevice {
    #[cfg(target_arch = "riscv64")]
    pub(crate) fn base(&self) -> usize {
        self.block.device.base()
    }

    pub(crate) fn rename_format(&self) -> Option<RenameJournalFormat> {
        self.kind.rename_format()
    }

    pub(crate) fn is_checkpoint(&self) -> bool {
        matches!(self.kind, JournalKind::Checkpoint(_))
    }

    pub(crate) fn checkpoint_operation(&self) -> Option<CheckpointId> {
        match self.kind {
            JournalKind::Checkpoint(operation) => operation,
            _ => None,
        }
    }

    pub(crate) fn open_journal<T>(
        mut self,
        decode: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<(JournalDisk, Option<T>, Option<T>), JournalLoadError> {
        self.block.deadline = self.kind.io_deadline();
        let mode = if self.is_checkpoint() {
            RecoveryMode::Checkpoint
        } else {
            RecoveryMode::Rename
        };
        let (journal, recovered, previous) =
            match Journal::load(&mut self.block, self.kind.format(), mode, decode) {
                Ok(loaded) => loaded,
                Err(error) => {
                    self.block.device.reset(self.block.deadline);
                    return Err(error);
                }
            };
        Ok((
            JournalDisk::new(
                JournalTarget::Virtio(JournalWriter::new(self.block)),
                self.kind,
                journal,
            ),
            recovered,
            previous,
        ))
    }
}

#[cfg(target_arch = "riscv64")]
pub(crate) struct ReadOnlyTree<T> {
    pub(crate) latest: Option<(JournalRecord, T)>,
    pub(crate) previous: Option<T>,
    pub(crate) degraded: bool,
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn read_extended_tree<T>(
    sectors: u64,
    read: impl FnMut(u64) -> Option<Sector>,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<ReadOnlyTree<T>, JournalLoadError> {
    let (journal, latest, previous) = load_extended_tree(sectors, read, decode)?;
    Ok(ReadOnlyTree {
        latest: journal.latest.zip(latest),
        previous,
        degraded: journal.had_read_error || journal.invalid_slot_sector.is_some(),
    })
}

#[cfg(target_arch = "riscv64")]
fn load_extended_tree<T>(
    sectors: u64,
    mut read: impl FnMut(u64) -> Option<Sector>,
    decode: impl Fn(&[u8]) -> Option<T>,
) -> Result<(Journal, Option<T>, Option<T>), JournalLoadError> {
    if sectors != 17 {
        return Err(JournalLoadError::TooSmall);
    }
    let mut read = |sector| read(sector).ok_or(ProbeError::Read);
    if read(0).map_err(JournalLoadError::Io)? != DURABLE_EXTENDED_TREE_HEADER {
        return Err(JournalLoadError::InvalidSlots);
    }
    Journal::load_from(
        sectors,
        read,
        Format::EightSectors,
        RecoveryMode::Rename,
        decode,
    )
}

struct JournalWriter<T: AppendTarget> {
    target: T,
    append: Option<Append<T::Transfer>>,
}

impl<T: AppendTarget> JournalWriter<T> {
    fn new(target: T) -> Self {
        Self {
            target,
            append: None,
        }
    }

    fn begin(&mut self, journal: &Journal, payload: &[u8]) -> Result<(), JournalUpdate> {
        self.append = Some(journal.begin_append(&mut self.target, payload)?);
        Ok(())
    }

    fn poll(&mut self, journal: &mut Journal) -> Poll<JournalUpdate> {
        let Some(append) = &mut self.append else {
            return Poll::Pending;
        };
        let outcome = journal.poll_append(&mut self.target, append);
        if outcome.is_ready() {
            self.append = None;
        }
        outcome
    }
}

enum JournalTarget {
    Virtio(JournalWriter<Block>),
    #[cfg(target_arch = "riscv64")]
    Sd(JournalWriter<SdTarget>),
}

pub(crate) struct JournalDisk {
    target: JournalTarget,
    kind: JournalKind,
    journal: Journal,
    next_poll_ns: Option<u64>,
    retirement: Option<Retirement>,
    revision_exhausted: bool,
}

enum Retirement {
    Failed,
    Unconfirmed {
        attempt: JournalRecord,
        cause: ProbeError,
    },
}

pub(crate) enum JournalSaveError {
    Failed,
    OutcomeUnknown {
        attempt: JournalRecord,
        cause: ProbeError,
    },
}

impl JournalDisk {
    fn new(target: JournalTarget, kind: JournalKind, journal: Journal) -> Self {
        Self {
            target,
            kind,
            journal,
            next_poll_ns: None,
            retirement: None,
            revision_exhausted: false,
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn open_sd_tree<T>(
        card: crate::drivers::spi_sd::Card,
        partition: clavenar_kernel_portable::gpt::Partition,
        decode: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<(Self, Option<T>, Option<T>), JournalLoadError> {
        let target = SdTarget::new(card, partition);
        let (journal, saved, previous) = load_extended_tree(
            target.sectors(),
            |sector| target.read_sector(sector),
            decode,
        )?;
        let kind = JournalKind::Renames(RenameJournalFormat::ExtendedTree);
        Ok((
            Self::new(JournalTarget::Sd(JournalWriter::new(target)), kind, journal),
            saved,
            previous,
        ))
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn sd_base(&self) -> Option<usize> {
        match &self.target {
            JournalTarget::Virtio(_) => None,
            JournalTarget::Sd(writer) => Some(writer.target.base()),
        }
    }

    pub(crate) fn reject_recovery(self) {
        match self.target {
            JournalTarget::Virtio(writer) => {
                writer.target.device.reset(writer.target.deadline);
            }
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(_) => {}
        }
    }

    pub(crate) fn is_writable(&self) -> bool {
        self.write_state() == JournalWriteState::Ready
    }

    pub(crate) fn write_state(&self) -> JournalWriteState {
        if let Some(retirement) = &self.retirement {
            return match retirement {
                Retirement::Failed => JournalWriteState::Failed,
                Retirement::Unconfirmed { .. } => JournalWriteState::Unconfirmed,
            };
        }
        if self.journal.had_read_error {
            return JournalWriteState::ReadError;
        }
        if self.revision_exhausted {
            return JournalWriteState::RevisionExhausted;
        }
        if self
            .latest_record()
            .is_some_and(|record| record.generation == u64::MAX)
        {
            return JournalWriteState::GenerationExhausted;
        }
        let restriction = match &self.target {
            JournalTarget::Virtio(writer) => writer.target.write_restriction(),
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(writer) => writer.target.write_restriction(),
        };
        match restriction {
            Some(WriteRestriction::ReadOnly) => JournalWriteState::ReadOnly,
            Some(WriteRestriction::FlushUnavailable) => JournalWriteState::FlushUnavailable,
            None => JournalWriteState::Ready,
        }
    }

    pub(crate) fn health(&self) -> JournalHealth {
        let attempt = match self.retirement {
            Some(Retirement::Unconfirmed { attempt, .. }) => Some(attempt.receipt()),
            _ => None,
        };
        JournalHealth {
            writes: self.write_state(),
            invalid_slot_sector: self.invalid_slot_sector().and_then(NonZeroU64::new),
            attempt,
        }
    }

    pub(crate) fn failure(&self) -> Option<JournalFailure> {
        let Some(Retirement::Unconfirmed { attempt, cause }) = self.retirement else {
            return None;
        };
        let cause = match cause {
            ProbeError::Device => JournalFailureCause::Device,
            ProbeError::Write => JournalFailureCause::Write,
            ProbeError::Flush => JournalFailureCause::Flush,
            ProbeError::InvalidCompletion => JournalFailureCause::InvalidCompletion,
            ProbeError::Timeout => JournalFailureCause::AppendTimeout,
            ProbeError::FlushTimeout => JournalFailureCause::FlushTimeout,
            ProbeError::DuplicateJournal { .. } | ProbeError::Empty | ProbeError::Read => {
                return None;
            }
        };
        Some(JournalFailure {
            cause,
            attempt: attempt.receipt(),
        })
    }

    pub(crate) fn exhaust_revision(&mut self) {
        self.revision_exhausted = true;
    }

    pub(crate) fn had_read_error(&self) -> bool {
        self.journal.had_read_error
    }

    pub(crate) fn invalid_slot_sector(&self) -> Option<u64> {
        self.journal.invalid_slot_sector
    }

    pub(crate) fn interrupt_source(&self) -> Option<u32> {
        match &self.target {
            JournalTarget::Virtio(writer) => {
                let source = writer.target.device.interrupt_source();
                (source != u32::MAX).then_some(source)
            }
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(_) => None,
        }
    }

    pub(crate) fn enable_interrupt(&self) {
        // Recovery polls at boot. Runtime interrupts advance journal appends.
        // The QEMU fixture leaves notifications disabled to exercise the timer recheck.
        if self.is_writable()
            && !cfg!(feature = "qemu-journal-poll-test")
            && self.interrupt_source().is_some()
            && let JournalTarget::Virtio(writer) = &self.target
        {
            writer.target.queue.enable_interrupts();
            writer.target.device.set_interrupt(true);
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn acknowledge_interrupt(&self) {
        match &self.target {
            JournalTarget::Virtio(writer) => writer.target.device.acknowledge_interrupt(),
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(_) => {}
        }
    }

    pub(crate) fn writable_rename_format(&self, count: usize) -> Option<RenameJournalFormat> {
        self.rename_format()
            .filter(|format| format.accepts_batch(count) && self.is_writable())
    }

    pub(crate) fn rename_format(&self) -> Option<RenameJournalFormat> {
        self.kind.rename_format()
    }

    pub(crate) fn latest_record(&self) -> Option<JournalRecord> {
        self.journal.latest
    }

    pub(crate) fn begin_save(&mut self, payload: &[u8]) -> Result<(), JournalSaveError> {
        if self.next_poll_ns.is_some()
            || !self.is_writable()
            || payload.len() > self.journal.format.payload_capacity()
        {
            return Err(JournalSaveError::Failed);
        }
        let submitted = match &mut self.target {
            JournalTarget::Virtio(writer) => {
                writer.target.deadline = self.kind.io_deadline();
                writer.begin(&self.journal, payload)
            }
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(writer) => writer.begin(&self.journal, payload),
        };
        match submitted {
            Ok(()) => {
                self.schedule_poll(monotonic_nanos());
                Ok(())
            }
            Err(_) => {
                self.retire(Retirement::Failed);
                Err(JournalSaveError::Failed)
            }
        }
    }

    fn schedule_poll(&mut self, now: u64) {
        let interval = if self.interrupt_source().is_some() {
            JOURNAL_POLL_INTERVAL_NS
        } else {
            POLL_ONLY_INTERVAL_NS
        };
        let next = now.saturating_add(interval);
        self.next_poll_ns = Some(match &self.target {
            JournalTarget::Virtio(writer) => next.min(writer.target.deadline),
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(_) => next,
        });
    }

    pub(crate) fn save_wakeup(&self) -> Option<u64> {
        self.next_poll_ns
    }

    pub(crate) fn poll_save(
        &mut self,
        source: Option<u32>,
    ) -> Poll<Result<JournalRecord, JournalSaveError>> {
        let Some(next_poll) = self.next_poll_ns else {
            return Poll::Pending;
        };
        let now = monotonic_nanos();
        if now < next_poll && (source.is_none() || source != self.interrupt_source()) {
            return Poll::Pending;
        }
        let outcome = match &mut self.target {
            JournalTarget::Virtio(writer) => writer.poll(&mut self.journal),
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(writer) => writer.poll(&mut self.journal),
        };
        let Poll::Ready(outcome) = outcome else {
            // SPI and suppressed VirtIO interrupts advance on the timer.
            self.schedule_poll(now);
            return Poll::Pending;
        };
        self.next_poll_ns = None;
        Poll::Ready(match outcome {
            JournalUpdate::Flushed(record) => Ok(record),
            JournalUpdate::Unconfirmed(cause, attempt) => {
                self.retire(Retirement::Unconfirmed { attempt, cause });
                Err(JournalSaveError::OutcomeUnknown { attempt, cause })
            }
            _ => unreachable!("a submitted append either flushed or has an unknown outcome"),
        })
    }

    fn retire(&mut self, retirement: Retirement) {
        // Keep the DMA buffers reserved for this boot. A transport reset can
        // wait on the same stalled backend while a request is still in flight.
        self.retirement = Some(retirement);
        match &self.target {
            JournalTarget::Virtio(writer) => {
                writer.target.device.set_interrupt(false);
                if !writer.target.queue.is_pending() {
                    writer.target.device.request_reset();
                }
            }
            #[cfg(target_arch = "riscv64")]
            JournalTarget::Sd(_) => {}
        }
    }
}

impl JournalRecord {
    pub(crate) fn receipt(self) -> CommitReceipt {
        CommitReceipt {
            generation: NonZeroU64::new(self.generation).expect("journal generations are nonzero"),
            checksum: self.checksum,
        }
    }
}

fn io_deadline() -> u64 {
    monotonic_nanos().saturating_add(IO_TIMEOUT_NS)
}

/// # Safety
/// Call once on the boot CPU with the transport windows accessible and DMA
/// storage identity-mapped. Keep these mappings while the devices are in use.
pub(crate) unsafe fn probe() -> [Option<Result<Probe, ProbeError>>; JOURNAL_TYPES] {
    // SAFETY: The boot caller guarantees access to the transport windows.
    let devices = unsafe { Device::matching(BLOCK_DEVICE) };
    let dma = (&raw mut DMA).cast::<BlockMemory>();
    let mut selected = [None, None];
    let mut slots_used = 0;
    let mut fallback = None;
    // Scratch diagnostics can write at boot. Defer them until the scan finds no durable journal.
    let mut scratch = None;
    for device in devices {
        let deadline = io_deadline();
        if !device.reset(deadline) {
            fallback.get_or_insert(Err(ProbeError::Timeout));
            continue;
        }
        // SAFETY: One spare slot remains when both types have claimed a queue.
        // Any prior device using this slot acknowledged reset before the scan continued.
        let mut block = unsafe { Block::new(device, dma.add(slots_used), deadline) };
        let report = match block.start().and_then(|()| block.inspect()) {
            Ok((mut probe, DiskKind::Durable(kind))) => {
                let checkpoint = matches!(kind, JournalKind::Checkpoint(_));
                let slot = usize::from(checkpoint);
                if selected[slot].is_none() {
                    probe.journal = Some(JournalDevice { block, kind });
                    selected[slot] = Some(Ok(probe));
                    slots_used += 1;
                    continue;
                }
                if let Some(Ok(Probe {
                    journal: Some(previous),
                    ..
                })) = selected[slot].take()
                {
                    // Its DMA slot stays reserved even if the device does not acknowledge reset.
                    previous.block.device.reset(io_deadline());
                }
                selected[slot] = Some(Err(ProbeError::DuplicateJournal { checkpoint }));
                Ok((probe, DiskKind::Durable(kind)))
            }
            report => report,
        };
        // An unacknowledged reset leaves the DMA storage reserved for that device.
        if !block.device.reset(deadline) {
            if slots_used == 0 {
                selected[0] = Some(Err(ProbeError::Timeout));
            }
            return selected;
        }
        if matches!(
            report,
            Ok((_, DiskKind::ScratchMarker | DiskKind::ScratchJournal))
        ) {
            scratch.get_or_insert(block.device);
        }
        fallback.get_or_insert(report.map(|(probe, _)| probe));
    }
    if slots_used == 0 {
        selected[0] = match scratch {
            Some(device) => {
                // SAFETY: The scan retained no queues and reset every device that used DMA.
                let mut block = unsafe { Block::new(device, dma, io_deadline()) };
                Some(block.run_scratch())
            }
            None => fallback,
        };
    }
    selected
}

impl Block {
    /// # Safety
    /// The device must be in reset and the DMA slot idle and identity-mapped.
    unsafe fn new(device: Device, memory: *mut BlockMemory, deadline: u64) -> Self {
        // SAFETY: The caller guarantees exclusive access to this idle slot.
        unsafe {
            Self {
                device,
                queue: Ring::new(&raw mut (*memory).queue, REQUEST_QUEUE),
                request: &raw mut (*memory).request,
                sectors: 0,
                features: 0,
                deadline,
            }
        }
    }

    fn start(&mut self) -> Result<(), ProbeError> {
        self.features = self
            .device
            .negotiate(BLOCK_READ_ONLY | BLOCK_FLUSH)
            .ok_or(ProbeError::Device)?;
        // SAFETY: Capacity is the 64-bit field at offset zero of the block configuration.
        self.sectors =
            unsafe { self.device.config_u64(0, self.deadline) }.ok_or(ProbeError::Timeout)?;
        if self.sectors == 0 {
            return Err(ProbeError::Empty);
        }
        if !self.queue.configure(&self.device) || !self.device.start() {
            return Err(ProbeError::Device);
        }
        Ok(())
    }

    fn inspect(&mut self) -> Result<(Probe, DiskKind), ProbeError> {
        let first = self.read_sector(0)?;
        let kind = match first {
            DEMO_HEADER => DiskKind::ScratchMarker,
            journal::HEADER => DiskKind::ScratchJournal,
            DURABLE_HEADER => DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::Single)),
            DURABLE_PAIR_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::Pair))
            }
            DURABLE_SNAPSHOT_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::Snapshot))
            }
            DURABLE_TREE_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::Tree))
            }
            DURABLE_TREE_DIGEST_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::TreeWithDigest))
            }
            DURABLE_TREE_REVISION_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::TreeWithRevision))
            }
            DURABLE_FULL_TREE_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::FullTree))
            }
            DURABLE_EXTENDED_TREE_HEADER => {
                DiskKind::Durable(JournalKind::Renames(RenameJournalFormat::ExtendedTree))
            }
            CHECKPOINT_HEADER => DiskKind::Durable(JournalKind::Checkpoint(None)),
            _ => host_checkpoint_operation(&first).map_or(DiskKind::Other, |operation| {
                DiskKind::Durable(JournalKind::Checkpoint(Some(operation)))
            }),
        };
        Ok((
            Probe {
                sectors: self.sectors,
                prefix: *first.first_chunk().expect("a sector holds eight bytes"),
                scratch: None,
                journal: None,
            },
            kind,
        ))
    }

    fn run_scratch(&mut self) -> Result<Probe, ProbeError> {
        let report = (|| {
            self.start()?;
            let (mut probe, kind) = self.inspect()?;
            probe.scratch = match kind {
                DiskKind::ScratchMarker => Some(ScratchProbe::Marker(self.persist_marker())),
                DiskKind::ScratchJournal => Some(ScratchProbe::Journal(journal::run(self))),
                _ => None,
            };
            Ok(probe)
        })();
        if !self.device.reset(self.deadline) {
            return Err(ProbeError::Timeout);
        }
        report
    }

    fn read_sector(&mut self, sector: u64) -> Result<Sector, ProbeError> {
        self.transfer(Request::Read(sector))?;
        // SAFETY: The completion covers the full sector and returns ownership of the buffer.
        Ok(unsafe { (&raw const (*self.request).data).read_volatile() })
    }

    fn persist_marker(&mut self) -> Result<DemoOutcome, ProbeError> {
        if self.sectors <= DEMO_SECTOR {
            return Ok(DemoOutcome::TooSmall);
        }
        let sector = self.read_sector(DEMO_SECTOR)?;
        if sector == DEMO_MARKER {
            return Ok(DemoOutcome::Recovered);
        }
        if sector != BLANK_SECTOR {
            return Ok(DemoOutcome::Occupied);
        }
        if let Some(restriction) = self.write_restriction() {
            return Ok(DemoOutcome::Blocked(restriction));
        }

        self.transfer(Request::Write(DEMO_SECTOR, &DEMO_MARKER))?;
        self.transfer(Request::Flush)?;
        Ok(DemoOutcome::Flushed)
    }

    fn write_restriction(&self) -> Option<WriteRestriction> {
        if self.features & BLOCK_READ_ONLY != 0 {
            Some(WriteRestriction::ReadOnly)
        } else if self.features & BLOCK_FLUSH == 0 {
            Some(WriteRestriction::FlushUnavailable)
        } else {
            None
        }
    }

    fn transfer(&mut self, request: Request<'_>) -> Result<(), ProbeError> {
        let transfer = self.submit(request)?;
        loop {
            if let Poll::Ready(result) = self.poll_transfer(&transfer) {
                return result;
            }
            core::hint::spin_loop();
        }
    }

    fn submit(&mut self, request: Request<'_>) -> Result<Transfer, ProbeError> {
        let (kind, sector, io_error) = match request {
            Request::Read(sector) => (READ, sector, ProbeError::Read),
            Request::Write(sector, _) => (WRITE, sector, ProbeError::Write),
            Request::Flush => (FLUSH, 0, ProbeError::Flush),
        };
        if sector >= self.sectors {
            return Err(io_error);
        }
        if monotonic_nanos() >= self.deadline {
            return Err(ProbeError::Timeout);
        }
        if self.queue.is_pending() || !self.device.operational() {
            return Err(ProbeError::Device);
        }

        // SAFETY: No request is pending, so the driver owns the resident DMA buffer.
        let (header, data, status) = unsafe {
            let header = &raw mut (*self.request).header;
            let data = &raw mut (*self.request).data;
            let status = &raw mut (*self.request).status;
            header.write(RequestHeader::new(kind, sector));
            status.write(u8::MAX);
            if let Request::Write(_, source) = request {
                data.write(*source);
            }
            (header, data, status)
        };
        let head = Descriptor::new(header.addr(), size_of::<RequestHeader>(), NEXT, 1);
        let tail = Descriptor::new(status.addr(), 1, DEVICE_WRITES, 0);
        let data_flags = if kind == READ { DEVICE_WRITES } else { 0 };
        // SAFETY: The chain points to resident DMA memory held through completion or reset.
        let submitted = unsafe {
            if kind == FLUSH {
                self.queue.submit(&[head, tail])
            } else {
                self.queue.submit(&[
                    head,
                    Descriptor::new(data.addr(), SECTOR_BYTES, NEXT | data_flags, 2),
                    tail,
                ])
            }
        };
        submitted.map_err(|_| ProbeError::Device)?;
        self.queue.notify(&self.device);

        Ok(Transfer {
            expected_length: if kind == READ { SECTOR_BYTES + 1 } else { 1 },
            io_error,
        })
    }

    fn poll_transfer(&mut self, transfer: &Transfer) -> Poll<Result<(), ProbeError>> {
        if monotonic_nanos() >= self.deadline {
            let error = if matches!(transfer.io_error, ProbeError::Flush) {
                ProbeError::FlushTimeout
            } else {
                ProbeError::Timeout
            };
            return Poll::Ready(Err(error));
        }
        if !self.device.operational() {
            return Poll::Ready(Err(ProbeError::Device));
        }
        let Some(length) = self
            .queue
            .complete()
            .map_err(|_| ProbeError::InvalidCompletion)?
        else {
            return Poll::Pending;
        };
        if length == 0 {
            return Poll::Ready(Err(ProbeError::InvalidCompletion));
        }
        // SAFETY: The used entry returns the resident buffer with a fresh status.
        let status = unsafe { (&raw const (*self.request).status).read_volatile() };
        Poll::Ready(match status {
            STATUS_OK if length == transfer.expected_length => Ok(()),
            STATUS_IO_ERROR | STATUS_UNSUPPORTED => Err(transfer.io_error),
            _ => Err(ProbeError::InvalidCompletion),
        })
    }
}
