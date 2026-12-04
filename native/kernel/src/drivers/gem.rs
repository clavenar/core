//! Boot-time PHY discovery and frame checks through the Unleashed's Cadence GEM.

mod dma;

pub(crate) use dma::{FrameCheck, LinkError, Nic, check_frames};

use core::ptr::without_provenance_mut;

use crate::arch::{monotonic_nanos, order_device_accesses};

const NETWORK_CONTROL: usize = 0x00;
const NETWORK_CONFIG: usize = 0x04;
const NETWORK_STATUS: usize = 0x08;
const PHY_MAINTENANCE: usize = 0x34;
const MODULE_ID: usize = 0xfc;

const MANAGEMENT_PORT_ENABLE: u32 = 1 << 4;
const MANAGEMENT_IDLE: u32 = 1 << 2;
const MDC_DIVISOR_MASK: u32 = 7 << 18;
const MDC_DIVIDE_BY_224: u32 = 7 << 18;
const CLAUSE_22_READ: u32 = (1 << 30) | (2 << 28) | (2 << 16);
const PHY_ADDRESS: u32 = 0;
const PHY_STATUS: u32 = 1;
const PHY_ID_HIGH: u32 = 2;
const PHY_ID_LOW: u32 = 3;
const LINK_UP: u16 = 1 << 2;
const PROBE_NS: u64 = 10_000_000;

pub(crate) struct Phy {
    pub(crate) module_id: u32,
    pub(crate) identifier: u32,
    pub(crate) link_up: bool,
}

pub(crate) enum Error {
    Module,
    Timeout,
    MissingPhy,
}

impl Error {
    pub(crate) fn diagnostic(&self) -> &'static [u8] {
        match self {
            Self::Module => b"gem controller identification failed\r\n",
            Self::Timeout => b"gem phy management timed out\r\n",
            Self::MissingPhy => b"gem phy did not respond\r\n",
        }
    }
}

/// # Safety
/// The boot hart owns the accessible, aligned FU540 GEM register window. The
/// platform timer must be initialized and the PHY must be wired at address zero.
pub(crate) unsafe fn probe(base: usize) -> Result<Phy, Error> {
    let registers = Registers(base);
    let module_id = registers.read(MODULE_ID);
    if module_id == u32::MAX || (module_id >> 16) & 0x0fff < 2 {
        return Err(Error::Module);
    }

    // Take over the MAC from firmware with both DMA paths disabled.
    registers.write(NETWORK_CONTROL, 0);
    let config = registers.read(NETWORK_CONFIG);
    registers.write(
        NETWORK_CONFIG,
        (config & !MDC_DIVISOR_MASK) | MDC_DIVIDE_BY_224,
    );
    registers.write(NETWORK_CONTROL, MANAGEMENT_PORT_ENABLE);
    let result = registers.phy(module_id, monotonic_nanos().saturating_add(PROBE_NS));
    registers.write(NETWORK_CONTROL, 0);
    registers.write(NETWORK_CONFIG, config);
    result
}

struct Registers(usize);

impl Registers {
    fn read(&self, offset: usize) -> u32 {
        // SAFETY: The boot hart supplies the complete register window to probe.
        unsafe { without_provenance_mut::<u32>(self.0 + offset).read_volatile() }
    }

    fn write(&self, offset: usize, value: u32) {
        // SAFETY: The boot hart supplies the complete register window to probe.
        unsafe { without_provenance_mut::<u32>(self.0 + offset).write_volatile(value) };
        order_device_accesses();
    }

    fn phy(&self, module_id: u32, deadline: u64) -> Result<Phy, Error> {
        let high = self.read_phy(PHY_ID_HIGH, deadline)?;
        let low = self.read_phy(PHY_ID_LOW, deadline)?;
        let identifier = (u32::from(high) << 16) | u32::from(low);
        if matches!(identifier, 0 | u32::MAX) {
            return Err(Error::MissingPhy);
        }
        // The first status read clears the PHY's latched link-down indication.
        self.read_phy(PHY_STATUS, deadline)?;
        let status = self.read_phy(PHY_STATUS, deadline)?;
        if status == u16::MAX {
            return Err(Error::MissingPhy);
        }
        Ok(Phy {
            module_id,
            identifier,
            link_up: status & LINK_UP != 0,
        })
    }

    fn read_phy(&self, register: u32, deadline: u64) -> Result<u16, Error> {
        self.wait_idle(deadline)?;
        self.write(
            PHY_MAINTENANCE,
            CLAUSE_22_READ | (PHY_ADDRESS << 23) | (register << 18),
        );
        self.wait_idle(deadline)?;
        Ok(self.read(PHY_MAINTENANCE) as u16)
    }

    fn wait_idle(&self, deadline: u64) -> Result<(), Error> {
        while monotonic_nanos() < deadline {
            if self.read(NETWORK_STATUS) & MANAGEMENT_IDLE != 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }
}
