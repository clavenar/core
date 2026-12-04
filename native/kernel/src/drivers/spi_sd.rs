//! SD sector access over the HiFive Unleashed's SiFive SPI controller.

use core::ptr::without_provenance_mut;
use core::task::Poll;

use crate::arch::{monotonic_nanos, order_device_accesses};

const SCKDIV: usize = 0x00;
const SCKMODE: usize = 0x04;
const CSID: usize = 0x10;
const CSDEF: usize = 0x14;
const CSMODE: usize = 0x18;
const FORMAT: usize = 0x40;
const TXDATA: usize = 0x48;
const RXDATA: usize = 0x4c;
const INTERRUPT_ENABLE: usize = 0x70;
const CS_HOLD: u32 = 2;
const CS_OFF: u32 = 3;
const FIFO_NOT_READY: u32 = 1 << 31;
const INIT_NS: u64 = 1_500_000_000;
const READ_NS: u64 = 1_000_000_000;
const WRITE_NS: u64 = 1_000_000_000;
const FIFO_WAIT_NS: u64 = 50_000_000;
const SECTOR_BYTES: usize = 512;
const DUMMY: u8 = 0xff;
const IDLE: u8 = 1;
const HIGH_CAPACITY: u32 = 1 << 30;
const CSD_WRITE_PROTECT: u8 = 0x30;
const STATUS_WRITE_PROTECT: u8 = 0x20;

pub(crate) enum Error {
    Timeout,
    Response,
    Address,
    Checksum,
    WriteProtected,
    ReadBack,
    Busy,
}

impl Error {
    pub(crate) fn diagnostic(&self) -> &'static [u8] {
        match self {
            Self::Timeout => b"spi sd timed out\r\n",
            Self::Response => b"spi sd card rejected the command or data\r\n",
            Self::Address => b"spi sd sector is out of range\r\n",
            Self::Checksum => b"spi sd sector checksum mismatch\r\n",
            Self::WriteProtected => b"spi sd card is write-protected\r\n",
            Self::ReadBack => b"spi sd written sector does not match readback\r\n",
            Self::Busy => b"spi sd already has a write in progress\r\n",
        }
    }
}

struct Spi(usize);

impl Spi {
    fn read(&self, offset: usize) -> u32 {
        // SAFETY: Card::initialize admits the accessible SPI register span.
        unsafe { without_provenance_mut::<u32>(self.0 + offset).read_volatile() }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: Card::initialize admits the accessible SPI register span.
        unsafe { without_provenance_mut::<u32>(self.0 + offset).write_volatile(value) };
        order_device_accesses();
    }

    fn exchange(&self, byte: u8, deadline: u64) -> Result<u8, Error> {
        self.ready(TXDATA, deadline)?;
        self.write(TXDATA, u32::from(byte));
        Ok(self.ready(RXDATA, deadline)? as u8)
    }

    fn ready(&self, offset: usize, deadline: u64) -> Result<u32, Error> {
        let now = monotonic_nanos();
        if now >= deadline {
            return Err(Error::Timeout);
        }
        // Bound each stalled FIFO without charging the entire sector to that wait.
        let wait_until = deadline.min(now.saturating_add(FIFO_WAIT_NS));
        loop {
            let value = self.read(offset);
            if value & FIFO_NOT_READY == 0 {
                return Ok(value);
            }
            if monotonic_nanos() >= wait_until {
                return Err(Error::Timeout);
            }
        }
    }

    fn selected<T>(
        &self,
        deadline: u64,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let result = self.select(deadline).and_then(|()| operation());
        let trailing_clocks = self.deselect(deadline);
        result.and_then(|value| trailing_clocks.map(|()| value))
    }

    fn select(&self, deadline: u64) -> Result<(), Error> {
        self.write(CSMODE, CS_HOLD);
        self.exchange(DUMMY, deadline).map(|_| ())
    }

    fn deselect(&self, deadline: u64) -> Result<(), Error> {
        self.write(CSMODE, CS_OFF);
        self.exchange(DUMMY, deadline).map(|_| ())
    }

    fn command(&self, opcode: u8, argument: u32, deadline: u64) -> Result<u8, Error> {
        let [a, b, c, d] = argument.to_be_bytes();
        let packet = [0x40 | opcode, a, b, c, d];
        for byte in packet.into_iter().chain([command_crc(packet)]) {
            self.exchange(byte, deadline)?;
        }
        for _ in 0..8 {
            let status = self.exchange(DUMMY, deadline)?;
            if status < 0x80 {
                return Ok(status);
            }
        }
        Err(Error::Timeout)
    }

    fn read_word(&self, deadline: u64) -> Result<u32, Error> {
        let mut bytes = [0; 4];
        for byte in &mut bytes {
            *byte = self.exchange(DUMMY, deadline)?;
        }
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_data<const N: usize>(
        &self,
        opcode: u8,
        address: u32,
        deadline: u64,
    ) -> Result<[u8; N], Error> {
        self.selected(deadline, || {
            if self.command(opcode, address, deadline)? != 0 {
                return Err(Error::Response);
            }
            loop {
                match self.exchange(DUMMY, deadline)? {
                    DUMMY => {}
                    0xfe => break,
                    _ => return Err(Error::Response),
                }
            }
            self.read_payload(deadline)
        })
    }

    fn read_payload<const N: usize>(&self, deadline: u64) -> Result<[u8; N], Error> {
        let mut data = [0; N];
        for byte in &mut data {
            *byte = self.exchange(DUMMY, deadline)?;
        }
        let check = u16::from_be_bytes([
            self.exchange(DUMMY, deadline)?,
            self.exchange(DUMMY, deadline)?,
        ]);
        if check != data_crc(&data) {
            return Err(Error::Checksum);
        }
        Ok(data)
    }

    fn advance_write(&self, write: &mut SectorWrite, deadline: u64) -> Result<Poll<()>, Error> {
        let byte = self.exchange(DUMMY, deadline)?;
        match write.phase {
            WritePhase::Response if byte == DUMMY => {}
            WritePhase::Response => match byte & 0x1f {
                0x05 => write.phase = WritePhase::Programming,
                0x0b => return Err(Error::Checksum),
                _ => return Err(Error::Response),
            },
            // The card holds its data line low while it programs the block.
            WritePhase::Programming if byte == DUMMY => {
                self.deselect(deadline)?;
                self.check_write_status(deadline)?;
                let deadline = monotonic_nanos().saturating_add(READ_NS);
                self.select(deadline)?;
                if self.command(17, write.address, deadline)? != 0 {
                    return Err(Error::Response);
                }
                write.phase = WritePhase::Readback;
                write.deadline = deadline;
            }
            WritePhase::Programming => {}
            WritePhase::Readback if byte == DUMMY => {}
            WritePhase::Readback => {
                if byte != 0xfe {
                    return Err(Error::Response);
                }
                if self.read_payload(deadline)? != write.expected {
                    return Err(Error::ReadBack);
                }
                self.deselect(deadline)?;
                return Ok(Poll::Ready(()));
            }
        }
        Ok(Poll::Pending)
    }

    fn check_write_status(&self, deadline: u64) -> Result<(), Error> {
        self.selected(deadline, || {
            let first = self.command(13, 0, deadline)?;
            let second = self.exchange(DUMMY, deadline)?;
            if second & STATUS_WRITE_PROTECT != 0 {
                return Err(Error::WriteProtected);
            }
            if first != 0 || second != 0 {
                return Err(Error::Response);
            }
            Ok(())
        })
    }
}

enum WritePhase {
    Response,
    Programming,
    Readback,
}

struct SectorWrite {
    phase: WritePhase,
    address: u32,
    deadline: u64,
    expected: [u8; SECTOR_BYTES],
}

pub(crate) struct Card {
    spi: Spi,
    block_addressing: bool,
    sectors: u64,
    write_protected: bool,
    write: Option<SectorWrite>,
}

impl Card {
    /// # Safety
    /// The caller must exclusively own the accessible HiFive Unleashed QSPI2 registers.
    pub(crate) unsafe fn initialize(base: usize) -> Result<Self, Error> {
        let spi = Spi(base);
        spi.write(INTERRUPT_ENABLE, 0);
        spi.write(CSMODE, CS_OFF);
        spi.write(CSID, 0);
        spi.write(CSDEF, 1);
        spi.write(SCKMODE, 0);
        // The largest divisor keeps the FU540's TLCLK / 8192 within the SD initialization range.
        spi.write(SCKDIV, 0xfff);
        spi.write(FORMAT, 8 << 16);
        for _ in 0..8 {
            spi.read(RXDATA);
        }

        let deadline = monotonic_nanos().saturating_add(INIT_NS);
        // A fresh card needs at least 74 clocks with chip select deasserted.
        for _ in 0..10 {
            spi.exchange(DUMMY, deadline)?;
        }
        if spi.selected(deadline, || spi.command(0, 0, deadline))? != IDLE {
            return Err(Error::Response);
        }
        let version_two = spi.selected(deadline, || match spi.command(8, 0x1aa, deadline)? {
            IDLE if spi.read_word(deadline)? == 0x1aa => Ok(true),
            0x05 => Ok(false), // An idle legacy card reports an illegal CMD8.
            _ => Err(Error::Response),
        })?;
        let high_capacity = if version_two { HIGH_CAPACITY } else { 0 };
        loop {
            if spi.selected(deadline, || spi.command(55, 0, deadline))? != IDLE {
                return Err(Error::Response);
            }
            match spi.selected(deadline, || spi.command(41, high_capacity, deadline))? {
                0 => break,
                IDLE => {}
                _ => return Err(Error::Response),
            }
        }
        let ocr = spi.selected(deadline, || {
            if spi.command(58, 0, deadline)? != 0 {
                return Err(Error::Response);
            }
            spi.read_word(deadline)
        })?;
        if ocr & (1 << 31) == 0 {
            return Err(Error::Response);
        }
        let block_addressing = ocr & HIGH_CAPACITY != 0;
        let csd = spi.read_data::<16>(9, 0, deadline)?;
        let sectors = card_sectors(csd, block_addressing)?;
        if !block_addressing
            && spi.selected(deadline, || spi.command(16, SECTOR_BYTES as u32, deadline))? != 0
        {
            return Err(Error::Response);
        }
        // FU540 TLCLK is at most 750 MHz. Dividing by 128 stays below the slot's 20 MHz limit.
        spi.write(SCKDIV, 63);
        Ok(Self {
            spi,
            block_addressing,
            sectors,
            write_protected: csd[14] & CSD_WRITE_PROTECT != 0,
            write: None,
        })
    }

    pub(crate) fn sectors(&self) -> u64 {
        self.sectors
    }

    pub(crate) fn base(&self) -> usize {
        self.spi.0
    }

    pub(crate) fn is_write_protected(&self) -> bool {
        self.write_protected
    }

    pub(crate) fn read_sector(&self, sector: u32) -> Result<[u8; SECTOR_BYTES], Error> {
        if self.write.is_some() {
            return Err(Error::Busy);
        }
        let address = self.address(sector)?;
        let deadline = monotonic_nanos().saturating_add(READ_NS);
        self.spi.read_data(17, address, deadline)
    }

    pub(crate) fn write_sector(
        &mut self,
        sector: u32,
        data: &[u8; SECTOR_BYTES],
    ) -> Result<(), Error> {
        self.begin_write(sector, data)?;
        loop {
            if let Poll::Ready(result) = self.poll_write() {
                return result;
            }
            core::hint::spin_loop();
        }
    }

    pub(crate) fn begin_write(
        &mut self,
        sector: u32,
        data: &[u8; SECTOR_BYTES],
    ) -> Result<(), Error> {
        if self.write.is_some() {
            return Err(Error::Busy);
        }
        if self.write_protected {
            return Err(Error::WriteProtected);
        }
        let address = self.address(sector)?;
        let deadline = monotonic_nanos().saturating_add(WRITE_NS);
        self.spi.selected(deadline, || {
            if self.spi.command(59, 1, deadline)? != 0 {
                return Err(Error::Response);
            }
            Ok(())
        })?;
        let submitted = self.spi.select(deadline).and_then(|()| {
            if self.spi.command(24, address, deadline)? != 0 {
                return Err(Error::Response);
            }
            // Give the card the write gap before sending the single-block token.
            self.spi.exchange(DUMMY, deadline)?;
            self.spi.exchange(0xfe, deadline)?;
            for byte in data.iter().copied().chain(data_crc(data).to_be_bytes()) {
                self.spi.exchange(byte, deadline)?;
            }
            Ok(())
        });
        if let Err(error) = submitted {
            let _ = self.spi.deselect(deadline);
            return Err(error);
        }
        self.write = Some(SectorWrite {
            phase: WritePhase::Response,
            address,
            deadline,
            expected: *data,
        });
        Ok(())
    }

    pub(crate) fn poll_write(&mut self) -> Poll<Result<(), Error>> {
        let Some(write) = &mut self.write else {
            return Poll::Pending;
        };
        let deadline = write.deadline;
        match self.spi.advance_write(write, deadline) {
            Ok(Poll::Pending) => Poll::Pending,
            result => {
                if result.is_err() {
                    let _ = self.spi.deselect(deadline);
                }
                self.write = None;
                Poll::Ready(result.map(|_| ()))
            }
        }
    }

    fn address(&self, sector: u32) -> Result<u32, Error> {
        if u64::from(sector) >= self.sectors {
            return Err(Error::Address);
        }
        if self.block_addressing {
            Ok(sector)
        } else {
            sector
                .checked_mul(SECTOR_BYTES as u32)
                .ok_or(Error::Address)
        }
    }
}

fn card_sectors(csd: [u8; 16], block_addressing: bool) -> Result<u64, Error> {
    match (csd[0] >> 6, block_addressing) {
        (0, false) => {
            let size =
                u64::from(u16::from_be_bytes([csd[6] & 3, csd[7]])) << 2 | u64::from(csd[8] >> 6);
            let multiplier = ((csd[9] & 3) << 1) | (csd[10] >> 7);
            let block_shift = csd[5] & 0x0f;
            let bytes = (size + 1) << (multiplier + 2 + block_shift);
            Ok(bytes / SECTOR_BYTES as u64)
        }
        (1, true) => {
            let size = u64::from(u32::from_be_bytes([0, csd[7] & 0x3f, csd[8], csd[9]]));
            Ok((size + 1) * 1024)
        }
        _ => Err(Error::Response),
    }
}

fn command_crc(bytes: [u8; 5]) -> u8 {
    let mut crc = 0u8;
    for mut byte in bytes {
        for _ in 0..8 {
            crc <<= 1;
            if (byte ^ crc) & 0x80 != 0 {
                crc ^= 0x09;
            }
            byte <<= 1;
        }
    }
    (crc << 1) | 1
}

fn data_crc(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            let polynomial = if crc & 0x8000 == 0 { 0 } else { 0x1021 };
            crc = (crc << 1) ^ polynomial;
        }
    }
    crc
}
