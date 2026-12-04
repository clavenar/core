//! Boot-time journal selection, recovery and RamFS publication for native guests.
use crate::console::write_hex;
use crate::drivers::{uart, virtio::block};
use crate::fs::ramfs::{InitrdAssets, RamFs, RenameJournalFormat, SavedFiles};
use crate::scheduler::Scheduler;

#[cfg(target_arch = "riscv64")]
use crate::console::write_hex_bytes;
#[cfg(target_arch = "riscv64")]
use crate::drivers::spi_sd;
#[cfg(target_arch = "riscv64")]
use clavenar_kernel_portable::gpt::Partition;
#[cfg(target_arch = "riscv64")]
use clv_abi::agent::SHA256_BYTES;
#[cfg(target_arch = "riscv64")]
use sha2::{Digest, Sha256};

pub(crate) struct Storage([Option<block::JournalDevice>; block::JOURNAL_TYPES]);

impl Storage {
    /// The boot CPU must have exclusive access to transport registers and DMA buffers.
    pub(crate) unsafe fn discover() -> Self {
        Self(unsafe { block::probe() }.map(|result| result.and_then(report_block_probe)))
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn bases(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().flatten().map(block::JournalDevice::base)
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn has_tree_journal(&self) -> bool {
        self.0
            .iter()
            .flatten()
            .any(|disk| disk.rename_format().is_some())
    }

    pub(crate) fn install(
        self,
        scheduler: &mut Scheduler,
        fs: &mut RamFs,
        assets: &mut InitrdAssets,
    ) {
        for disk in self.0.into_iter().flatten() {
            if disk.is_checkpoint() {
                scheduler.attach_checkpoint_disk(disk);
            } else {
                scheduler.attach_durable_disk(recover_durable_disk(disk, fs));
            }
        }
        if !fs.mount_initrd(assets) {
            uart::write(b"User initramfs assets conflict with the recovered /initrd path\r\n");
        }
    }
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn probe_sd_scratch(card: &mut spi_sd::Card, partition: Partition) {
    let result = (|| -> Result<&'static [u8], spi_sd::Error> {
        let first = u32::try_from(partition.start).map_err(|_| spi_sd::Error::Address)?;
        if partition.sectors != 2 || card.read_sector(first)? != block::DEMO_HEADER {
            return Ok(b"spi sd scratch layout rejected\r\n");
        }
        let marker = first.checked_add(1).ok_or(spi_sd::Error::Address)?;
        match card.read_sector(marker)? {
            block::DEMO_MARKER => Ok(b"spi sd scratch marker recovered\r\n"),
            blank if blank.iter().all(|&byte| byte == 0) => {
                card.write_sector(marker, &block::DEMO_MARKER)?;
                Ok(b"spi sd scratch marker written and verified\r\n")
            }
            _ => Ok(b"spi sd scratch marker slot occupied\r\n"),
        }
    })();
    uart::write(match result {
        Ok(message) => message,
        Err(error) => error.diagnostic(),
    });
}

#[cfg(target_arch = "riscv64")]
pub(crate) enum SdBootTree {
    ReadOnly(SdTree),
    Writable {
        disk: block::JournalDisk,
        saved: Option<SavedFiles>,
        previous: Option<SavedFiles>,
    },
}

#[cfg(target_arch = "riscv64")]
impl SdBootTree {
    pub(crate) fn open_writable(card: spi_sd::Card, partition: Partition) -> Option<Self> {
        let load = block::JournalDisk::open_sd_tree(card, partition, |payload| {
            SavedFiles::decode(payload, RenameJournalFormat::ExtendedTree)
        });
        match load {
            Ok((disk, saved, previous)) => Some(Self::Writable {
                disk,
                saved,
                previous,
            }),
            Err(error) => {
                uart::write(match error {
                    block::JournalLoadError::TooSmall => {
                        b"spi sd writable tree requires seventeen sectors\r\n"
                    }
                    block::JournalLoadError::InvalidSlots => {
                        b"spi sd writable tree invalid header or slots\r\n"
                    }
                    block::JournalLoadError::Io(_) => b"spi sd writable tree read failed\r\n",
                });
                None
            }
        }
    }

    pub(crate) fn mmio_window(&self) -> Option<usize> {
        match self {
            Self::ReadOnly(_) => None,
            Self::Writable { disk, .. } => disk.sd_base(),
        }
    }

    pub(crate) fn install(self, scheduler: &mut Scheduler, fs: &mut RamFs) {
        match self {
            Self::ReadOnly(tree) => tree.install(scheduler, fs),
            Self::Writable {
                disk,
                saved,
                previous,
            } => {
                scheduler.attach_durable_disk(install_durable_journal(disk, saved, previous, fs));
            }
        }
    }
}

#[cfg(target_arch = "riscv64")]
pub(crate) struct SdTree {
    files: SavedFiles,
    record: block::JournalRecord,
    digest: Option<[u8; SHA256_BYTES]>,
}

#[cfg(target_arch = "riscv64")]
impl SdTree {
    pub(crate) fn read(
        partition: Partition,
        mut read: impl FnMut(u64) -> Option<[u8; 512]>,
    ) -> Option<Self> {
        let format = RenameJournalFormat::ExtendedTree;
        let mut digest = Sha256::new();
        let mut measured_sectors = 0;
        let recovered = match block::read_extended_tree(
            partition.sectors,
            |offset| {
                let sector = read(partition.start + offset)?;
                // Recovery reads the header followed by both slots in sector order.
                digest.update(sector);
                measured_sectors += 1;
                Some(sector)
            },
            |payload| SavedFiles::decode(payload, format),
        ) {
            Ok(recovered) => recovered,
            Err(error) => {
                uart::write(match error {
                    block::JournalLoadError::TooSmall => {
                        b"spi sd tree journal requires seventeen sectors\r\n"
                    }
                    block::JournalLoadError::InvalidSlots => {
                        b"spi sd tree journal invalid header or slots\r\n"
                    }
                    block::JournalLoadError::Io(_) => b"spi sd tree journal read failed\r\n",
                });
                return None;
            }
        };
        let (record, files) = recovered.latest?;
        if inconsistent_revisions(Some(&files), recovered.previous.as_ref()) {
            uart::write(b"spi sd tree journal inconsistent revisions\r\n");
            return None;
        }
        if recovered.degraded {
            uart::write(b"spi sd tree journal recovered a surviving slot\r\n");
        }
        Some(Self {
            files,
            record,
            digest: (measured_sectors == partition.sectors).then(|| digest.finalize().into()),
        })
    }

    pub(crate) fn install(self, scheduler: &mut Scheduler, fs: &mut RamFs) {
        let format = RenameJournalFormat::ExtendedTree;
        fs.set_durable_format(format);
        fs.restore_durable_files(self.files, format);
        scheduler.record_read_only_tree(self.record.receipt());
        let (batch, revision) = fs
            .durable_batch()
            .expect("extended tree records its publication");
        let revision = revision.expect("extended tree records its revision");
        uart::write(b"spi sd tree recovered generation=");
        write_hex(self.record.generation as usize);
        uart::write(b" checksum=");
        write_hex(self.record.checksum as usize);
        uart::write(b" revision=");
        write_hex(revision.get() as usize);
        uart::write(b" batch_sha256=");
        write_hex_bytes(batch);
        uart::write(b" sha256=");
        if let Some(digest) = self.digest {
            write_hex_bytes(&digest);
        } else {
            uart::write(b"unreadable");
        }
        uart::write(b"\r\n");
    }
}

fn inconsistent_revisions(saved: Option<&SavedFiles>, previous: Option<&SavedFiles>) -> bool {
    previous
        .and_then(SavedFiles::revision)
        .zip(saved.and_then(SavedFiles::revision))
        .is_some_and(|(earlier, latest)| earlier >= latest)
}

fn recover_durable_disk(disk: block::JournalDevice, fs: &mut RamFs) -> Option<block::JournalDisk> {
    use block::JournalLoadError;
    let format = disk.rename_format()?;
    let (journal, saved, previous) = match disk
        .open_journal(|payload| SavedFiles::decode(payload, format))
    {
        Ok(recovered) => recovered,
        Err(error) => {
            uart::write(match error {
                JournalLoadError::TooSmall => match format {
                    RenameJournalFormat::ExtendedTree => {
                        b"durable rename journal needs seventeen sectors\r\n"
                    }
                    RenameJournalFormat::Single => {
                        b"durable rename journal needs three sectors\r\n"
                    }
                    RenameJournalFormat::Pair => b"durable rename journal needs five sectors\r\n",
                    RenameJournalFormat::Snapshot => {
                        b"durable rename journal needs seven sectors\r\n"
                    }
                    RenameJournalFormat::Tree
                    | RenameJournalFormat::TreeWithDigest
                    | RenameJournalFormat::TreeWithRevision
                    | RenameJournalFormat::FullTree => {
                        b"durable rename journal needs nine sectors\r\n"
                    }
                },
                JournalLoadError::InvalidSlots => b"durable rename journal invalid slots\r\n",
                JournalLoadError::Io(error) => error.diagnostic(),
            });
            return None;
        }
    };
    install_durable_journal(journal, saved, previous, fs)
}

fn install_durable_journal(
    mut journal: block::JournalDisk,
    saved: Option<SavedFiles>,
    previous: Option<SavedFiles>,
    fs: &mut RamFs,
) -> Option<block::JournalDisk> {
    let format = journal.rename_format()?;
    if inconsistent_revisions(saved.as_ref(), previous.as_ref()) {
        uart::write(b"durable rename journal inconsistent revisions\r\n");
        journal.reject_recovery();
        return None;
    }
    fs.set_durable_format(format);
    if let Some(files) = saved {
        if files
            .revision()
            .is_some_and(|revision| revision.get() == u64::MAX)
        {
            journal.exhaust_revision();
        }
        fs.restore_durable_files(files, format);
        let record = journal
            .latest_record()
            .expect("recovered files have a journal record");
        uart::write(b"durable rename recovered generation=");
        write_hex(record.generation as usize);
        uart::write(b" checksum=");
        write_hex(record.checksum as usize);
        uart::write(b"\r\n");
    }
    if journal.had_read_error() {
        uart::write(b"durable rename journal degraded after read error\r\n");
    }
    if let Some(sector) = journal.invalid_slot_sector() {
        uart::write(b"durable rename journal ignored invalid slot sector=");
        write_hex(sector as usize);
        uart::write(b"\r\n");
    }
    uart::write(if journal.is_writable() {
        b"durable rename journal ready\r\n"
    } else {
        b"durable rename journal writes unavailable\r\n"
    });
    Some(journal)
}

fn report_block_probe(
    result: Result<block::Probe, block::ProbeError>,
) -> Option<block::JournalDevice> {
    match result {
        Ok(probe) => {
            uart::write(b"virtio block sectors=");
            write_hex(probe.sectors as usize);
            uart::write(b" sector0=");
            write_hex(u64::from_be_bytes(probe.prefix) as usize);
            uart::write(b"\r\n");
            use block::{DemoOutcome, JournalLoadError, ScratchProbe, WriteRestriction};
            match probe.scratch {
                Some(ScratchProbe::Marker(demo)) => uart::write(match demo {
                    Ok(DemoOutcome::Flushed) => b"virtio block demo flushed\r\n",
                    Ok(DemoOutcome::Recovered) => b"virtio block demo recovered\r\n",
                    Ok(DemoOutcome::Blocked(WriteRestriction::ReadOnly)) => {
                        b"virtio block demo read-only\r\n"
                    }
                    Ok(DemoOutcome::Blocked(WriteRestriction::FlushUnavailable)) => {
                        b"virtio block demo flush unavailable\r\n"
                    }
                    Ok(DemoOutcome::Occupied) => b"virtio block demo sector 1 occupied\r\n",
                    Ok(DemoOutcome::TooSmall) => b"virtio block demo needs two sectors\r\n",
                    Err(error) => error.diagnostic(),
                }),
                Some(ScratchProbe::Journal(Ok(probe))) => report_journal(probe),
                Some(ScratchProbe::Journal(Err(error))) => uart::write(match error {
                    JournalLoadError::TooSmall => b"virtio block journal needs three sectors\r\n",
                    JournalLoadError::InvalidSlots => b"virtio block journal invalid slots\r\n",
                    JournalLoadError::Io(error) => error.diagnostic(),
                }),
                None => {}
            }
            probe.journal
        }
        Err(error) => {
            uart::write(error.diagnostic());
            None
        }
    }
}

fn report_journal(probe: block::JournalProbe) {
    use block::{JournalUpdate, WriteRestriction};

    if let Some(record) = &probe.recovered {
        write_journal_record(b"recovered", record);
    }
    match probe.update {
        JournalUpdate::Flushed(record) => write_journal_record(b"flushed", &record),
        JournalUpdate::Blocked(WriteRestriction::ReadOnly) if probe.recovered.is_none() => {
            uart::write(b"virtio block journal empty\r\n");
        }
        JournalUpdate::Blocked(WriteRestriction::ReadOnly) => {}
        JournalUpdate::Blocked(WriteRestriction::FlushUnavailable) => {
            uart::write(b"virtio block journal flush unavailable\r\n");
        }
        JournalUpdate::GenerationExhausted => {
            uart::write(b"virtio block journal generation exhausted\r\n");
        }
        JournalUpdate::Failed(error) | JournalUpdate::Unconfirmed(error, _) => {
            uart::write(error.diagnostic());
        }
    }
}

fn write_journal_record(action: &[u8], record: &block::JournalRecord) {
    uart::write(b"virtio block journal ");
    uart::write(action);
    uart::write(b" generation=");
    write_hex(record.generation as usize);
    uart::write(b" sector=");
    write_hex(record.sector as usize);
    uart::write(b" payload_prefix=");
    write_hex(u64::from_be_bytes(record.prefix) as usize);
    uart::write(b"\r\n");
}
