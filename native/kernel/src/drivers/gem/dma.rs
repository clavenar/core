use core::ptr::{addr_of, addr_of_mut};

use clv_abi::net::{ETHERNET_HEADER_BYTES, MAX_FRAME_BYTES};

use super::{NETWORK_CONFIG, NETWORK_CONTROL, Registers};
use crate::arch::{monotonic_nanos, order_device_accesses};

const DMA_CONFIG: usize = 0x10;
const TX_STATUS: usize = 0x14;
const RX_QUEUE: usize = 0x18;
const TX_QUEUE: usize = 0x1c;
const RX_STATUS: usize = 0x20;
const INTERRUPT_DISABLE: usize = 0x2c;
const STATION_ADDRESS_LOW: usize = 0x88;
const STATION_ADDRESS_HIGH: usize = 0x8c;
const DESIGN_CONFIG6: usize = 0x294;

const LOCAL_LOOPBACK: u32 = 1 << 1;
const RECEIVE_ENABLE: u32 = 1 << 2;
const TRANSMIT_ENABLE: u32 = 1 << 3;
const TRANSMIT_START: u32 = 1 << 9;
const PROMISCUOUS: u32 = 1 << 4;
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

const BUFFER_BYTES: usize = MAX_FRAME_BYTES.next_multiple_of(64);
const LOOPBACK_NS: u64 = 100_000_000;
const PEER_NS: u64 = 500_000_000;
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
}

impl Error {
    pub(crate) fn diagnostic(&self) -> &'static [u8] {
        match self {
            Self::Address => b"requires 32-bit DMA addresses\r\n",
            Self::Queues => b"requires a single queue pair\r\n",
            Self::Timeout => b"timed out\r\n",
            Self::Frame => b"returned a different frame\r\n",
        }
    }
}

/// # Safety
/// The boot hart has stopped the accessible GEM after probing it. The DMA
/// device must see coherent physical memory while paging is disabled. Call
/// once and keep the resident buffers allocated for the rest of the boot.
pub(crate) unsafe fn check_frames(base: usize, check: FrameCheck) -> Result<Measurement, Error> {
    let registers = Registers(base);
    if registers.read(DESIGN_CONFIG6) & PRIORITY_QUEUES_MASK != 0 {
        return Err(Error::Queues);
    }

    let address = |location: usize| u32::try_from(location).map_err(|_| Error::Address);
    let rx_queue = address(addr_of!(RX_DESCRIPTOR).addr())?;
    let tx_queue = address(addr_of!(TX_DESCRIPTOR).addr())?;
    let rx_buffer = address(addr_of!(RX_BUFFER).addr())?;
    let tx_buffer = address(addr_of!(TX_BUFFER).addr())?;

    let network_config = registers.read(NETWORK_CONFIG);
    let dma_config = registers.read(DMA_CONFIG);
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
    registers.write(INTERRUPT_DISABLE, u32::MAX);
    registers.write(
        NETWORK_CONFIG,
        (network_config & DATA_BUS_WIDTH_MASK) | loopback_config | FCS_REMOVE,
    );
    // Choose 32-bit descriptors, packet buffers and one full frame per RX buffer.
    registers.write(
        DMA_CONFIG,
        ((BUFFER_BYTES / 64) as u32) << 16
            | RX_PACKET_BUFFER_FULL
            | TX_PACKET_BUFFER_FULL
            | DMA_BURST_INCR4,
    );
    // SAFETY: Both queue descriptors are resident and no DMA queue is active.
    unsafe {
        addr_of_mut!(RX_DESCRIPTOR.address).write_volatile(rx_buffer | RX_WRAP);
        addr_of_mut!(TX_DESCRIPTOR.address).write_volatile(tx_buffer);
    }
    order_device_accesses();
    registers.write(RX_QUEUE, rx_queue);
    registers.write(TX_QUEUE, tx_queue);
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
    let tx_data = addr_of_mut!(TX_BUFFER).cast::<u8>();
    let rx_data = addr_of!(RX_BUFFER).cast::<u8>();
    // SAFETY: The device returned both descriptors before we reuse their fixed buffers.
    unsafe {
        for index in 0..length {
            tx_data.add(index).write_volatile(request(index));
        }
        let address = addr_of!(RX_DESCRIPTOR.address).read_volatile();
        addr_of_mut!(RX_DESCRIPTOR.status).write_volatile(0);
        order_device_accesses();
        addr_of_mut!(RX_DESCRIPTOR.address).write_volatile(address & !RX_USED);
        addr_of_mut!(TX_DESCRIPTOR.status).write_volatile(TX_WRAP | TX_LAST | length as u32);
    }
    order_device_accesses();
    registers.write(NETWORK_CONTROL, control | TRANSMIT_START);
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
