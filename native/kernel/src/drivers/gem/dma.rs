use core::ptr::{addr_of, addr_of_mut};

use clv_abi::net::{ETHERNET_HEADER_BYTES, MAX_FRAME_BYTES};

use super::{NETWORK_CONFIG, NETWORK_CONTROL, Registers};
use crate::arch::{monotonic_nanos, order_device_accesses};
use crate::drivers::plic;

const DMA_CONFIG: usize = 0x10;
const TX_STATUS: usize = 0x14;
const RX_QUEUE: usize = 0x18;
const TX_QUEUE: usize = 0x1c;
const RX_STATUS: usize = 0x20;
const INTERRUPT_STATUS: usize = 0x24;
const INTERRUPT_ENABLE: usize = 0x28;
const INTERRUPT_DISABLE: usize = 0x2c;
const STATION_ADDRESS_LOW: usize = 0x88;
const STATION_ADDRESS_HIGH: usize = 0x8c;
const DESIGN_CONFIG6: usize = 0x294;

const LOCAL_LOOPBACK: u32 = 1 << 1;
const RECEIVE_ENABLE: u32 = 1 << 2;
const TRANSMIT_ENABLE: u32 = 1 << 3;
const TRANSMIT_START: u32 = 1 << 9;
const PROMISCUOUS: u32 = 1 << 4;
const NO_BROADCAST: u32 = 1 << 5;
const FCS_REMOVE: u32 = 1 << 17;
const DATA_BUS_WIDTH_MASK: u32 = 3 << 21;
const PRIORITY_QUEUES_MASK: u32 = 0xfffe;
const RX_PACKET_BUFFER_FULL: u32 = 3 << 8;
const TX_PACKET_BUFFER_FULL: u32 = 1 << 10;
const DMA_BURST_INCR4: u32 = 4;
const RX_WRAP: u32 = 1 << 1;
const RX_USED: u32 = 1;
const RX_COMPLETE_FRAME: u32 = (1 << 14) | (1 << 15);
const TX_LAST: u32 = 1 << 15;
const TX_WRAP: u32 = 1 << 30;
const TX_USED: u32 = 1 << 31;
const FRAME_LENGTH_MASK: u32 = 0x1fff;
const FRAME_INTERRUPTS: u32 = (1 << 1) | (1 << 7);

const BUFFER_BYTES: usize = MAX_FRAME_BYTES.next_multiple_of(64);
const LOOPBACK_NS: u64 = 100_000_000;
const PEER_NS: u64 = 500_000_000;
const POLL_NS: u64 = 1_000_000;
const TRANSMIT_NS: u64 = 500_000_000;
const MIN_FRAME_BYTES: usize = 60;
const FRAME_SIZES: [usize; 4] = [60, 127, 512, MAX_FRAME_BYTES];
const LOOPBACK_HEADER: [u8; ETHERNET_HEADER_BYTES] = [
    0x02, 0x43, 0x4c, 0x56, 0x00, 0x01, 0x02, 0x43, 0x4c, 0x56, 0x00, 0x02, 0x88, 0xb5,
];

#[repr(C, align(64))]
struct Descriptor {
    address: u32,
    status: u32,
}

#[repr(C, align(64))]
struct FrameBuffer([u8; BUFFER_BYTES]);

// Keep the buffers and descriptors resident even if a controller stalls.
static mut RX_DESCRIPTOR: Descriptor = Descriptor {
    address: 0,
    status: 0,
};
static mut TX_DESCRIPTOR: Descriptor = Descriptor {
    address: 0,
    status: TX_USED,
};
static mut RX_BUFFER: FrameBuffer = FrameBuffer([0; BUFFER_BYTES]);
static mut TX_BUFFER: FrameBuffer = FrameBuffer([0; BUFFER_BYTES]);

pub(crate) struct Measurement {
    pub(crate) frames: usize,
    pub(crate) bytes: usize,
    pub(crate) elapsed_ns: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameCheck {
    Loopback,
    Peer,
}

impl FrameCheck {
    pub(crate) fn prefix(self) -> &'static [u8] {
        match self {
            Self::Loopback => b"gem loopback ",
            Self::Peer => b"gem peer check ",
        }
    }
}

pub(crate) enum Error {
    Address,
    Queues,
    Timeout,
    Frame,
    Mac,
}

impl Error {
    pub(crate) fn diagnostic(&self) -> &'static [u8] {
        match self {
            Self::Address => b"requires 32-bit DMA addresses\r\n",
            Self::Queues => b"requires a single queue pair\r\n",
            Self::Timeout => b"timed out\r\n",
            Self::Frame => b"returned a different frame\r\n",
            Self::Mac => b"requires a unicast station address\r\n",
        }
    }
}

/// # Safety
/// The boot hart has stopped the accessible GEM after probing it. The DMA
/// device must see coherent physical memory while paging is disabled. Call
/// once and keep the resident buffers allocated for the rest of the boot.
pub(crate) unsafe fn check_frames(base: usize, check: FrameCheck) -> Result<Measurement, Error> {
    let registers = Registers(base);
    let network_config = registers.read(NETWORK_CONFIG);
    let dma_config = registers.read(DMA_CONFIG);
    // SAFETY: The caller owns the controller and its coherent descriptors.
    unsafe { configure_queues(&registers) }?;
    let station_address = if check == FrameCheck::Peer {
        let address = (
            registers.read(STATION_ADDRESS_LOW),
            registers.read(STATION_ADDRESS_HIGH),
        );
        // The probe source MAC becomes the destination of every peer reply.
        let source = &LOOPBACK_HEADER[6..12];
        registers.write(
            STATION_ADDRESS_LOW,
            u32::from_le_bytes(source[..4].try_into().unwrap()),
        );
        registers.write(
            STATION_ADDRESS_HIGH,
            u16::from_le_bytes(source[4..].try_into().unwrap()).into(),
        );
        Some(address)
    } else {
        None
    };
    let loopback_config = if check == FrameCheck::Loopback {
        PROMISCUOUS
    } else {
        0
    };
    let loopback_control = if check == FrameCheck::Loopback {
        LOCAL_LOOPBACK
    } else {
        0
    };
    registers.write(
        NETWORK_CONFIG,
        (network_config & DATA_BUS_WIDTH_MASK) | loopback_config | FCS_REMOVE,
    );
    let started = monotonic_nanos();
    let deadline = started.saturating_add(if check == FrameCheck::Loopback {
        LOOPBACK_NS
    } else {
        PEER_NS
    });
    let control = loopback_control | RECEIVE_ENABLE | TRANSMIT_ENABLE;
    let result = FRAME_SIZES
        .iter()
        .enumerate()
        .try_for_each(|(index, &length)| {
            // SAFETY: The boot hart owns both DMA buffers between completed transfers.
            unsafe { transfer(&registers, check, control, length, index as u8, deadline) }
        });

    registers.write(NETWORK_CONTROL, 0);
    registers.write(RX_STATUS, u32::MAX);
    registers.write(TX_STATUS, u32::MAX);
    registers.write(NETWORK_CONFIG, network_config);
    registers.write(DMA_CONFIG, dma_config);
    if let Some((low, high)) = station_address {
        registers.write(STATION_ADDRESS_LOW, low);
        registers.write(STATION_ADDRESS_HIGH, high);
    }
    result?;
    Ok(Measurement {
        frames: FRAME_SIZES.len(),
        bytes: FRAME_SIZES.iter().sum(),
        elapsed_ns: monotonic_nanos().saturating_sub(started),
    })
}

/// The caller owns the stopped controller and its coherent DMA storage.
unsafe fn configure_queues(registers: &Registers) -> Result<(), Error> {
    if registers.read(DESIGN_CONFIG6) & PRIORITY_QUEUES_MASK != 0 {
        return Err(Error::Queues);
    }
    let address = |location: usize| u32::try_from(location).map_err(|_| Error::Address);
    let rx_queue = address(addr_of!(RX_DESCRIPTOR).addr())?;
    let tx_queue = address(addr_of!(TX_DESCRIPTOR).addr())?;
    let rx_buffer = address(addr_of!(RX_BUFFER).addr())?;
    let tx_buffer = address(addr_of!(TX_BUFFER).addr())?;
    registers.write(INTERRUPT_DISABLE, u32::MAX);
    // Choose 32-bit descriptors and one full frame per RX buffer.
    registers.write(
        DMA_CONFIG,
        ((BUFFER_BYTES / 64) as u32) << 16
            | RX_PACKET_BUFFER_FULL
            | TX_PACKET_BUFFER_FULL
            | DMA_BURST_INCR4,
    );
    // SAFETY: The stopped controller cannot own either resident descriptor.
    unsafe {
        addr_of_mut!(RX_DESCRIPTOR.status).write_volatile(0);
        addr_of_mut!(RX_DESCRIPTOR.address).write_volatile(rx_buffer | RX_WRAP);
        addr_of_mut!(TX_DESCRIPTOR.address).write_volatile(tx_buffer);
        addr_of_mut!(TX_DESCRIPTOR.status).write_volatile(TX_WRAP | TX_USED);
    }
    order_device_accesses();
    registers.write(RX_QUEUE, rx_queue);
    registers.write(TX_QUEUE, tx_queue);
    Ok(())
}

pub(crate) enum LinkError {
    TransmitTimeout,
    FrameLength,
    TransmitBusy,
}

impl LinkError {
    pub(crate) fn report(self) {
        crate::drivers::uart::write(match self {
            Self::TransmitTimeout => b"gem net transmit timed out\r\n",
            Self::FrameLength => b"gem net invalid transmit length\r\n",
            Self::TransmitBusy => b"gem net transmit queue busy\r\n",
        });
    }
}

pub(crate) struct Nic {
    registers: Registers,
    mac: [u8; 6],
    interrupt: Option<u32>,
    next_poll: Option<u64>,
    transmit_deadline: Option<u64>,
}

impl Nic {
    /// The caller owns the stopped GEM and its coherent DMA storage. Keep its
    /// registers and buffers mapped at their physical addresses until shutdown.
    pub(crate) unsafe fn attach(base: usize, interrupt: Option<u32>) -> Result<Self, Error> {
        let registers = Registers(base);
        let low = registers.read(STATION_ADDRESS_LOW);
        let high = registers.read(STATION_ADDRESS_HIGH) as u16;
        let [a, b, c, d] = low.to_le_bytes();
        let [e, f] = high.to_le_bytes();
        let mac = [a, b, c, d, e, f];
        if a & 1 != 0 || mac == [0; 6] {
            return Err(Error::Mac);
        }
        // SAFETY: The boot caller owns the stopped controller and its DMA storage.
        unsafe { configure_queues(&registers) }?;
        // Writing the high word admits this station address to the receive filter.
        registers.write(STATION_ADDRESS_LOW, low);
        registers.write(STATION_ADDRESS_HIGH, u32::from(high));
        let config = registers.read(NETWORK_CONFIG);
        registers.write(
            NETWORK_CONFIG,
            (config & !(PROMISCUOUS | NO_BROADCAST)) | FCS_REMOVE,
        );
        registers.write(NETWORK_CONTROL, RECEIVE_ENABLE | TRANSMIT_ENABLE);
        Ok(Self {
            registers,
            mac,
            interrupt,
            next_poll: interrupt.is_none().then(monotonic_nanos),
            transmit_deadline: None,
        })
    }

    pub(crate) fn base(&self) -> usize {
        self.registers.0
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        self.next_poll
            .into_iter()
            .chain(self.transmit_deadline)
            .min()
    }

    pub(crate) fn interrupt_source(&self) -> Option<u32> {
        self.interrupt
    }

    pub(crate) fn enable_interrupt(&self) {
        if let Some(source) = self.interrupt {
            self.acknowledge_interrupt();
            plic::enable(source);
            self.registers.write(INTERRUPT_ENABLE, FRAME_INTERRUPTS);
        }
    }

    pub(crate) fn acknowledge_interrupt(&self) {
        self.registers.read(INTERRUPT_STATUS);
    }

    pub(crate) fn shutdown(self) {
        self.registers.write(INTERRUPT_DISABLE, u32::MAX);
        if let Some(source) = self.interrupt {
            plic::disable(source);
        }
        self.registers.write(NETWORK_CONTROL, 0);
    }

    pub(crate) fn transmit_ready(&mut self) -> Result<bool, LinkError> {
        // SAFETY: The resident descriptor is readable even when the device owns it.
        let transmit = unsafe { addr_of!(TX_DESCRIPTOR.status).read_volatile() };
        if transmit & TX_USED != 0 {
            self.transmit_deadline = None;
            return Ok(true);
        }
        if self
            .transmit_deadline
            .is_none_or(|deadline| monotonic_nanos() >= deadline)
        {
            return Err(LinkError::TransmitTimeout);
        }
        Ok(false)
    }

    pub(crate) fn poll(&mut self) -> Result<(bool, bool), LinkError> {
        self.next_poll = self
            .interrupt
            .is_none()
            .then(|| monotonic_nanos().saturating_add(POLL_NS));
        // SAFETY: Reading the ownership bit does not modify the device's descriptor.
        let receive = unsafe { addr_of!(RX_DESCRIPTOR.address).read_volatile() } & RX_USED != 0;
        Ok((receive, self.transmit_ready()?))
    }

    pub(crate) fn receive_frame<'a>(&mut self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        // SAFETY: Only the device can hand back the resident RX descriptor.
        let address = unsafe { addr_of!(RX_DESCRIPTOR.address).read_volatile() };
        if address & RX_USED == 0 {
            return None;
        }
        order_device_accesses();
        // SAFETY: The device returned this descriptor and the fixed RX buffer.
        let status = unsafe { addr_of!(RX_DESCRIPTOR.status).read_volatile() };
        let length = (status & FRAME_LENGTH_MASK) as usize;
        let frame = if status & RX_COMPLETE_FRAME == RX_COMPLETE_FRAME
            && (ETHERNET_HEADER_BYTES..=MAX_FRAME_BYTES).contains(&length)
            && let Some(data) = packet.get_mut(..length)
        {
            let source = addr_of!(RX_BUFFER).cast::<u8>();
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = unsafe { source.add(index).read_volatile() };
            }
            Some(&packet[..length])
        } else {
            None
        };
        // SAFETY: Release the descriptor only after the frame is copied or discarded.
        unsafe { addr_of_mut!(RX_DESCRIPTOR.status).write_volatile(0) };
        order_device_accesses();
        unsafe { addr_of_mut!(RX_DESCRIPTOR.address).write_volatile(address & !RX_USED) };
        order_device_accesses();
        self.registers.write(RX_STATUS, u32::MAX);
        // A control write also refreshes the emulated controller's cached descriptor.
        self.registers
            .write(NETWORK_CONTROL, RECEIVE_ENABLE | TRANSMIT_ENABLE);
        frame
    }

    pub(crate) fn send_frame(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        if !(ETHERNET_HEADER_BYTES..=MAX_FRAME_BYTES).contains(&frame.len()) {
            return Err(LinkError::FrameLength);
        }
        if !self.transmit_ready()? {
            return Err(LinkError::TransmitBusy);
        }
        let length = frame.len().max(MIN_FRAME_BYTES);
        // SAFETY: The device returned the TX descriptor and its buffer.
        unsafe {
            queue_frame(
                &self.registers,
                RECEIVE_ENABLE | TRANSMIT_ENABLE,
                length,
                |index| frame.get(index).copied().unwrap_or(0),
            );
        }
        self.transmit_deadline = Some(monotonic_nanos().saturating_add(TRANSMIT_NS));
        Ok(())
    }
}

/// The controller has returned its TX descriptor and buffer.
unsafe fn queue_frame(
    registers: &Registers,
    control: u32,
    length: usize,
    byte: impl Fn(usize) -> u8,
) {
    let target = addr_of_mut!(TX_BUFFER).cast::<u8>();
    for index in 0..length {
        unsafe { target.add(index).write_volatile(byte(index)) };
    }
    order_device_accesses();
    unsafe { addr_of_mut!(TX_DESCRIPTOR.status).write_volatile(TX_WRAP | TX_LAST | length as u32) };
    order_device_accesses();
    registers.write(NETWORK_CONTROL, control | TRANSMIT_START);
}

/// # Safety
/// The previous transfer has completed, or the queues are still disabled.
unsafe fn transfer(
    registers: &Registers,
    check: FrameCheck,
    control: u32,
    length: usize,
    sequence: u8,
    deadline: u64,
) -> Result<(), Error> {
    let request = |index: usize| {
        LOOPBACK_HEADER
            .get(index)
            .copied()
            .unwrap_or_else(|| (index as u8).wrapping_add(sequence))
    };
    let expected = |index: usize| match check {
        FrameCheck::Loopback => request(index),
        FrameCheck::Peer if index < 12 => request((index + 6) % 12),
        FrameCheck::Peer if index < ETHERNET_HEADER_BYTES => request(index),
        FrameCheck::Peer => request(index) ^ 0x80,
    };
    let rx_data = addr_of!(RX_BUFFER).cast::<u8>();
    // SAFETY: The device returned both descriptors before we reuse their fixed buffers.
    unsafe {
        let address = addr_of!(RX_DESCRIPTOR.address).read_volatile();
        addr_of_mut!(RX_DESCRIPTOR.status).write_volatile(0);
        order_device_accesses();
        addr_of_mut!(RX_DESCRIPTOR.address).write_volatile(address & !RX_USED);
        queue_frame(registers, control, length, request);
    }
    while monotonic_nanos() < deadline {
        // SAFETY: Read the device-owned descriptor words with volatile accesses.
        let (rx, tx) = unsafe {
            (
                addr_of!(RX_DESCRIPTOR.address).read_volatile(),
                addr_of!(TX_DESCRIPTOR.status).read_volatile(),
            )
        };
        if rx & RX_USED == 0 || tx & TX_USED == 0 {
            continue;
        }
        order_device_accesses();
        // SAFETY: Both descriptors have been returned and the RX buffer has fixed size.
        let valid = unsafe {
            let status = addr_of!(RX_DESCRIPTOR.status).read_volatile();
            status & (RX_COMPLETE_FRAME | FRAME_LENGTH_MASK) == RX_COMPLETE_FRAME | length as u32
                && (0..length).all(|index| rx_data.add(index).read_volatile() == expected(index))
        };
        return if valid { Ok(()) } else { Err(Error::Frame) };
    }
    Err(Error::Timeout)
}
