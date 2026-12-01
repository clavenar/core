use crate::arch::{
    amd64::pci::{self, Endpoint, Transport},
    monotonic_nanos,
};
use core::ops::Deref;

pub(super) struct Device(Endpoint);

impl Deref for Device {
    type Target = Transport;
    fn deref(&self) -> &Transport {
        &self.0.transport
    }
}

impl Device {
    /// The caller must own the device and retain the supervisor BAR mappings.
    pub(super) unsafe fn matching(kind: u32) -> impl Iterator<Item = Self> {
        pci::endpoints()
            .filter(move |dev| u32::from(dev.kind) == kind)
            .map(Self)
    }

    pub(super) unsafe fn discover(kind: u32) -> Option<Self> {
        unsafe { Self::matching(kind) }.next()
    }

    pub(super) fn base(&self) -> usize {
        self.common.base
    }

    pub(super) fn interrupt_source(&self) -> u32 {
        self.0.irq.map(u32::from).unwrap_or(u32::MAX)
    }

    pub(super) fn set_interrupt(&self, enabled: bool) {
        if let Some(line) = self.0.irq {
            if enabled {
                crate::arch::amd64::pic::enable(line);
            }
            // Mask this function independently of peers sharing the same INTx line.
            self.0.function.set_interrupt(enabled);
        }
    }

    pub(super) fn acknowledge_interrupt(&self) {
        // Reading the ISR capability clears the device's PCI INTx assertion.
        unsafe { (self.isr.base as *const u8).read_volatile() };
    }

    fn generation(&self) -> u8 {
        unsafe { ((self.common.base + 21) as *const u8).read_volatile() }
    }

    pub(super) unsafe fn config_u64(&self, offset: usize, deadline: u64) -> Option<u64> {
        let window = self.device?;
        let addr = window.at(offset, 8, 4)?;
        while monotonic_nanos() < deadline {
            let generation = self.generation();
            let low = unsafe { (addr as *const u32).read_volatile() };
            let high = unsafe { ((addr + 4) as *const u32).read_volatile() };
            if self.generation() == generation {
                return Some((u64::from(high) << 32) | u64::from(low));
            }
        }
        None
    }

    pub(super) unsafe fn try_config_bytes<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let addr = self.device?.at(offset, N, 1)?;
        let generation = self.generation();
        let data = core::array::from_fn(|i| unsafe { ((addr + i) as *const u8).read_volatile() });
        (self.generation() == generation).then_some(data)
    }

    fn read16(&self, offset: usize) -> u16 {
        unsafe { ((self.common.base + offset) as *const u16).read_volatile() }
    }

    fn write16(&self, offset: usize, value: u16) {
        unsafe { ((self.common.base + offset) as *mut u16).write_volatile(value) };
    }

    fn queue_notification(&self) -> Option<usize> {
        let offset = usize::from(self.read16(30)).checked_mul(self.multiplier as usize)?;
        self.notify.at(offset, 2, 2)
    }

    pub(super) fn set_queue(
        &self,
        index: u32,
        size: u32,
        descriptor: u64,
        available: u64,
        used: u64,
    ) -> bool {
        let (Ok(index), Ok(size)) = (u16::try_from(index), u16::try_from(size)) else {
            return false;
        };
        if index >= self.read16(18) {
            return false;
        }
        self.write16(22, index);
        if self.read16(28) != 0 || self.read16(24) < size || self.queue_notification().is_none() {
            return false;
        }
        self.write16(24, size);
        for (reg, address) in [(32, descriptor), (40, available), (48, used)] {
            let ptr = (self.common.base + reg) as *mut u32;
            unsafe {
                ptr.write_volatile(address as u32);
                ptr.add(1).write_volatile((address >> 32) as u32);
            }
        }
        self.0.function.enable_dma();
        self.write16(28, 1);
        self.read16(28) == 1
    }

    pub(super) fn notify(&self, index: u32) {
        if let Ok(index) = u16::try_from(index) {
            self.write16(22, index);
            if let Some(address) = self.queue_notification() {
                unsafe { (address as *mut u16).write_volatile(index) };
            }
        }
    }
}
