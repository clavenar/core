//! Adapt a partition on the SD card to the native journal writer.

use core::task::Poll;

use clavenar_kernel_portable::gpt::Partition;

use crate::drivers::spi_sd;

use super::journal::AppendTarget;
use super::{ProbeError, Request, Sector, WriteRestriction};

pub(super) struct SdTarget {
    card: spi_sd::Card,
    partition: Partition,
}

pub(super) enum SdTransfer {
    Sector { address: u32, data: Option<Sector> },
    Flush,
}

impl SdTarget {
    pub(super) fn new(card: spi_sd::Card, partition: Partition) -> Self {
        Self { card, partition }
    }

    pub(super) fn base(&self) -> usize {
        self.card.base()
    }

    pub(super) fn sectors(&self) -> u64 {
        self.partition.sectors
    }

    pub(super) fn read_sector(&self, sector: u64) -> Option<Sector> {
        self.card.read_sector(self.address(sector)?).ok()
    }

    fn address(&self, sector: u64) -> Option<u32> {
        if sector >= self.partition.sectors {
            return None;
        }
        u32::try_from(self.partition.start.checked_add(sector)?).ok()
    }
}

impl AppendTarget for SdTarget {
    type Transfer = SdTransfer;

    fn write_restriction(&self) -> Option<WriteRestriction> {
        self.card
            .is_write_protected()
            .then_some(WriteRestriction::ReadOnly)
    }

    fn submit(&mut self, request: Request<'_>) -> Result<Self::Transfer, ProbeError> {
        Ok(match request {
            Request::Write(sector, data) => SdTransfer::Sector {
                address: self.address(sector).ok_or(ProbeError::Write)?,
                data: Some(*data),
            },
            Request::Flush => SdTransfer::Flush,
            Request::Read(_) => return Err(ProbeError::Read),
        })
    }

    fn poll(&mut self, transfer: &mut Self::Transfer) -> Poll<Result<(), ProbeError>> {
        let SdTransfer::Sector { address, data } = transfer else {
            // Each sector has already finished programming and passed readback.
            return Poll::Ready(Ok(()));
        };
        if let Some(data) = data.take() {
            // Start the command after the journal records the pending append.
            // A failed command can leave that slot only partly programmed.
            return match self.card.begin_write(*address, &data) {
                Ok(()) => Poll::Pending,
                Err(error) => Poll::Ready(Err(write_error(error))),
            };
        }
        self.card
            .poll_write()
            .map(|result| result.map_err(write_error))
    }
}

fn write_error(error: spi_sd::Error) -> ProbeError {
    match error {
        spi_sd::Error::Timeout => ProbeError::Timeout,
        spi_sd::Error::Busy | spi_sd::Error::Address => ProbeError::Device,
        _ => ProbeError::Write,
    }
}
