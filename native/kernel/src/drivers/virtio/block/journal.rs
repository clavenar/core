use core::task::Poll;

use super::{
    Block, ProbeError, Request, SECTOR_BYTES, Sector, Transfer, WriteRestriction, padded_sector,
};

pub(super) const HEADER: Sector = padded_sector(b"CLVJNL01");
const DEMO_PAYLOADS: [&[u8]; 2] = [b"CLVSLOT1", b"CLVSLOT2"];

const RECORD_HEADER_BYTES: usize = 16;
const MAX_SLOT_BYTES: usize = Format::EightSectors.slot_sectors() * SECTOR_BYTES;
type Slot = [u8; MAX_SLOT_BYTES];

#[derive(Clone, Copy)]
#[repr(u32)]
pub(super) enum Format {
    SingleSector = 1,
    TwoSectors = 2,
    ThreeSectors = 3,
    EightSectors = 8,
    FourSectors = 4,
}

impl Format {
    const fn slot_sectors(self) -> usize {
        self as usize
    }

    fn slot_bytes(self) -> usize {
        self.slot_sectors() * SECTOR_BYTES
    }

    fn slot_start(self, slot: usize) -> u64 {
        1 + (slot * self.slot_sectors()) as u64
    }

    fn checksum_offset(self) -> usize {
        self.slot_bytes() - size_of::<u32>()
    }

    fn payload_end(self) -> usize {
        match self {
            Self::SingleSector => self.checksum_offset(),
            Self::TwoSectors | Self::ThreeSectors | Self::FourSectors | Self::EightSectors => {
                self.checksum_offset() - size_of::<u64>()
            }
        }
    }

    pub(super) fn payload_capacity(self) -> usize {
        self.payload_end() - RECORD_HEADER_BYTES
    }

    fn read_slot(
        self,
        read_sector: &mut impl FnMut(u64) -> Result<Sector, ProbeError>,
        slot: usize,
    ) -> Result<Slot, JournalLoadError> {
        let mut bytes = [0; MAX_SLOT_BYTES];
        let (sectors, _) = bytes[..self.slot_bytes()].as_chunks_mut::<SECTOR_BYTES>();
        for (offset, sector) in sectors.iter_mut().enumerate() {
            *sector =
                read_sector(self.slot_start(slot) + offset as u64).map_err(JournalLoadError::Io)?;
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy)]
struct Record<'a> {
    generation: u64,
    payload: &'a [u8],
}

impl<'a> Record<'a> {
    fn decode(slot: &'a Slot, format: Format) -> Option<(Self, u32)> {
        let (record, checksum) = slot[..format.slot_bytes()].split_at(format.checksum_offset());
        let checksum = u32::from_le_bytes(checksum.try_into().ok()?);
        let version = u32::from_le_bytes(record[..4].try_into().ok()?);
        let length = u32::from_le_bytes(record[4..8].try_into().ok()?) as usize;
        let generation = u64::from_le_bytes(record[8..16].try_into().ok()?);
        let (body, footer) = record.split_at(format.payload_end());
        let (payload, padding) = body[RECORD_HEADER_BYTES..].split_at_checked(length)?;
        if version != format as u32
            || generation == 0
            || (format.slot_sectors() > 1 && footer != generation.to_le_bytes())
            || padding.iter().any(|&byte| byte != 0)
            || crc32(record) != checksum
        {
            return None;
        }
        Some((
            Self {
                generation,
                payload,
            },
            checksum,
        ))
    }

    fn encode(self, format: Format) -> Option<(Slot, u32)> {
        if self.generation == 0 || self.payload.len() > format.payload_capacity() {
            return None;
        }
        let mut slot = [0; MAX_SLOT_BYTES];
        let (record, checksum) = slot[..format.slot_bytes()].split_at_mut(format.checksum_offset());
        record[..4].copy_from_slice(&(format as u32).to_le_bytes());
        record[4..8].copy_from_slice(&(self.payload.len() as u32).to_le_bytes());
        record[8..16].copy_from_slice(&self.generation.to_le_bytes());
        record[RECORD_HEADER_BYTES..][..self.payload.len()].copy_from_slice(self.payload);
        if format.slot_sectors() > 1 {
            // Detect a stale tail sector before checking the full slot checksum.
            record[format.payload_end()..].copy_from_slice(&self.generation.to_le_bytes());
        }
        let crc = crc32(record);
        checksum.copy_from_slice(&crc.to_le_bytes());
        Some((slot, crc))
    }

    fn report(self, sector: u64, checksum: u32) -> JournalRecord {
        let mut prefix = [0; 8];
        let length = self.payload.len().min(prefix.len());
        prefix[..length].copy_from_slice(&self.payload[..length]);
        JournalRecord {
            generation: self.generation,
            checksum,
            sector,
            prefix,
        }
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let low_bit = crc & 1;
            crc >>= 1;
            if low_bit != 0 {
                crc ^= 0xedb8_8320;
            }
        }
    }
    !crc
}

#[derive(Clone, Copy)]
pub(crate) struct JournalRecord {
    pub(crate) generation: u64,
    pub(crate) checksum: u32,
    pub(crate) sector: u64,
    pub(crate) prefix: [u8; 8],
}

pub(crate) struct JournalProbe {
    pub(crate) recovered: Option<JournalRecord>,
    pub(crate) update: JournalUpdate,
}

pub(crate) enum JournalUpdate {
    Flushed(JournalRecord),
    Blocked(WriteRestriction),
    GenerationExhausted,
    Failed(ProbeError),
    Unconfirmed(ProbeError, JournalRecord),
}

pub(crate) enum JournalLoadError {
    TooSmall,
    InvalidSlots,
    Io(ProbeError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryMode {
    Scratch,
    Rename,
    Checkpoint,
}

pub(super) struct Journal {
    pub(super) format: Format,
    pub(super) latest: Option<JournalRecord>,
    pub(super) had_read_error: bool,
    pub(super) invalid_slot_sector: Option<u64>,
}

pub(super) trait AppendTarget {
    type Transfer;

    fn write_restriction(&self) -> Option<WriteRestriction>;
    fn submit(&mut self, request: Request<'_>) -> Result<Self::Transfer, ProbeError>;
    fn poll(&mut self, transfer: &mut Self::Transfer) -> Poll<Result<(), ProbeError>>;
}

impl AppendTarget for Block {
    type Transfer = Transfer;

    fn write_restriction(&self) -> Option<WriteRestriction> {
        Block::write_restriction(self)
    }

    fn submit(&mut self, request: Request<'_>) -> Result<Transfer, ProbeError> {
        Block::submit(self, request)
    }

    fn poll(&mut self, transfer: &mut Transfer) -> Poll<Result<(), ProbeError>> {
        self.poll_transfer(transfer)
    }
}

pub(super) struct Append<T> {
    record: JournalRecord,
    slot: Slot,
    // The slot's sectors are written in order, followed by one flush.
    offset: usize,
    transfer: T,
}

impl Journal {
    pub(super) fn load<T>(
        block: &mut Block,
        format: Format,
        mode: RecoveryMode,
        decode: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<(Self, Option<T>, Option<T>), JournalLoadError> {
        Self::load_from(
            block.sectors,
            |sector| block.read_sector(sector),
            format,
            mode,
            decode,
        )
    }

    pub(super) fn load_from<T>(
        sectors: u64,
        mut read_sector: impl FnMut(u64) -> Result<Sector, ProbeError>,
        format: Format,
        mode: RecoveryMode,
        decode: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<(Self, Option<T>, Option<T>), JournalLoadError> {
        if sectors < 1 + 2 * format.slot_sectors() as u64 {
            return Err(JournalLoadError::TooSmall);
        }
        let mut had_read_error = false;
        let mut read_slot = |slot| match format.read_slot(&mut read_sector, slot) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(JournalLoadError::Io(ProbeError::Read)) if mode == RecoveryMode::Rename => {
                // A failed read completed and released the queue, so try the other slot.
                had_read_error = true;
                Ok(None)
            }
            Err(error) => Err(error),
        };
        let slots = [read_slot(0)?, read_slot(1)?];
        let mut records = [0, 1].map(|slot| {
            let (record, checksum) = Record::decode(slots[slot].as_ref()?, format)?;
            let value = decode(record.payload)?;
            Some((record.report(format.slot_start(slot), checksum), value))
        });
        let invalid_slot_sector = slots
            .iter()
            .zip(&records)
            .position(|(slot, record)| {
                record.is_none()
                    && slot
                        .as_ref()
                        .is_some_and(|bytes| bytes != &[0; MAX_SLOT_BYTES])
            })
            .map(|slot| format.slot_start(slot));
        // A damaged checkpoint slot may have contained a consumption record.
        if mode == RecoveryMode::Checkpoint && invalid_slot_sector.is_some() {
            return Err(JournalLoadError::InvalidSlots);
        }
        // Appends alternate between an odd generation in slot zero and an even one in slot one.
        if records.iter().enumerate().any(|(slot, entry)| {
            entry
                .as_ref()
                .is_some_and(|(record, _)| record.generation % 2 == slot as u64)
        }) {
            return Err(JournalLoadError::InvalidSlots);
        }
        records.sort_unstable_by_key(|entry| entry.as_ref().map(|(record, _)| record.generation));
        let [previous, latest] = records;
        if let Some((record, value)) = latest {
            if let Some((prior, _)) = &previous
                && prior.generation.checked_add(1) != Some(record.generation)
            {
                return Err(JournalLoadError::InvalidSlots);
            }
            Ok((
                Self {
                    format,
                    latest: Some(record),
                    had_read_error,
                    invalid_slot_sector,
                },
                Some(value),
                previous.map(|(_, value)| value),
            ))
        } else if had_read_error {
            Err(JournalLoadError::Io(ProbeError::Read))
        } else if invalid_slot_sector.is_none() {
            Ok((
                Self {
                    format,
                    latest: None,
                    had_read_error: false,
                    invalid_slot_sector: None,
                },
                None,
                None,
            ))
        } else {
            Err(JournalLoadError::InvalidSlots)
        }
    }

    fn next_slot(&self) -> usize {
        // Keep the latest record intact while writing its replacement.
        usize::from(
            self.latest
                .is_some_and(|record| record.sector == self.format.slot_start(0)),
        )
    }

    pub(super) fn begin_append<T: AppendTarget>(
        &self,
        target: &mut T,
        payload: &[u8],
    ) -> Result<Append<T::Transfer>, JournalUpdate> {
        if let Some(restriction) = target.write_restriction() {
            return Err(JournalUpdate::Blocked(restriction));
        }
        let generation = self.latest.map_or(0, |record| record.generation);
        let Some(generation) = generation.checked_add(1) else {
            return Err(JournalUpdate::GenerationExhausted);
        };
        let record = Record {
            generation,
            payload,
        };
        let (slot, checksum) = record
            .encode(self.format)
            .expect("the journal caller bounds the payload");
        let sector = self.format.slot_start(self.next_slot());
        let record = record.report(sector, checksum);
        let first = slot
            .first_chunk()
            .expect("a slot contains at least one sector");
        let transfer = target
            .submit(Request::Write(sector, first))
            .map_err(JournalUpdate::Failed)?;
        Ok(Append {
            record,
            slot,
            offset: 0,
            transfer,
        })
    }

    pub(super) fn poll_append<T: AppendTarget>(
        &mut self,
        target: &mut T,
        append: &mut Append<T::Transfer>,
    ) -> Poll<JournalUpdate> {
        let Poll::Ready(result) = target.poll(&mut append.transfer) else {
            return Poll::Pending;
        };
        if let Err(error) = result {
            return Poll::Ready(JournalUpdate::Unconfirmed(error, append.record));
        }
        let sector_count = self.format.slot_sectors();
        if append.offset == sector_count {
            if self.invalid_slot_sector == Some(append.record.sector) {
                self.invalid_slot_sector = None;
            }
            self.latest = Some(append.record);
            return Poll::Ready(JournalUpdate::Flushed(append.record));
        }

        append.offset += 1;
        let request = if append.offset == sector_count {
            Request::Flush
        } else {
            let (sectors, _) = append.slot.as_chunks::<SECTOR_BYTES>();
            Request::Write(
                append.record.sector + append.offset as u64,
                &sectors[append.offset],
            )
        };
        match target.submit(request) {
            Ok(transfer) => {
                append.transfer = transfer;
                Poll::Pending
            }
            Err(error) => Poll::Ready(JournalUpdate::Unconfirmed(error, append.record)),
        }
    }
}

pub(super) fn run(block: &mut Block) -> Result<JournalProbe, JournalLoadError> {
    let (mut journal, _, _) =
        Journal::load(block, Format::SingleSector, RecoveryMode::Scratch, |_| {
            Some(())
        })?;
    let recovered = journal.latest;
    let payload = DEMO_PAYLOADS[journal.next_slot()];
    let update = match journal.begin_append(block, payload) {
        Ok(mut append) => loop {
            if let Poll::Ready(update) = journal.poll_append(block, &mut append) {
                break update;
            }
            core::hint::spin_loop();
        },
        Err(update) => update,
    };
    Ok(JournalProbe { recovered, update })
}
