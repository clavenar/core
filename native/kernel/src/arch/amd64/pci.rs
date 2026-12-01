//! PCI configuration mechanism one on the reference PC's root bus.
use super::io::{read_u32, write_u16, write_u32};
use super::pvh::BootInfo;
use clavenar_kernel_portable::virtio_pci::Region;

#[derive(Clone, Copy)]
pub(super) struct Function {
    pub(super) slot: u8,
    pub(super) function: u8,
}

impl Function {
    fn select(self, offset: u8) {
        let address = 0x8000_0000
            | (u32::from(self.slot) << 11)
            | (u32::from(self.function) << 8)
            | u32::from(offset & !3);
        // Single boot CPU, with interrupts disabled during configuration access.
        write_u32(0xcf8, address);
    }

    pub(super) fn read32(self, offset: u8) -> u32 {
        self.select(offset);
        read_u32(0xcfc)
    }

    pub(super) fn read8(self, offset: u8) -> u8 {
        (self.read32(offset) >> (8 * (offset & 3))) as u8
    }

    pub(super) fn capabilities(self) -> Option<clavenar_kernel_portable::virtio_pci::Capabilities> {
        let mut config = [0; 256];
        for (i, bytes) in config.chunks_exact_mut(4).enumerate() {
            bytes.copy_from_slice(&self.read32((i * 4) as u8).to_le_bytes());
        }
        clavenar_kernel_portable::virtio_pci::parse(&config)
    }

    fn write32(self, offset: u8, value: u32) {
        self.select(offset);
        write_u32(0xcfc, value);
    }

    fn set_command(self, command: u16) {
        self.select(4);
        // A 16-bit write avoids acknowledging write-one-to-clear PCI status bits.
        write_u16(0xcfc, command);
    }

    fn bar(self, index: u8) -> Option<Window> {
        let reg = 0x10 + index * 4;
        let low = self.read32(reg);
        let wide = low & 7 == 4;
        if low & 1 != 0 || !matches!(low & 7, 0 | 4) || (wide && index == 5) {
            return None;
        }
        let high = if wide { self.read32(reg + 4) } else { 0 };
        let base = ((u64::from(high) << 32) | u64::from(low & !15)) as usize;
        if base == 0 {
            return None;
        }

        // Probe only during boot. Restore the entire BAR and command even for an invalid size.
        let command = self.read32(4) as u16;
        self.set_command(command & !7);
        self.write32(reg, u32::MAX);
        if wide {
            self.write32(reg + 4, u32::MAX);
        }
        let mask_low = self.read32(reg) & !15;
        let mask_high = if wide { self.read32(reg + 4) } else { u32::MAX };
        if wide {
            self.write32(reg + 4, high);
        }
        self.write32(reg, low);
        self.set_command(command);
        let mask = ((u64::from(mask_high) << 32) | u64::from(mask_low)) as usize;
        let length = (!mask).checked_add(1)?;
        (length.is_power_of_two() && base.is_multiple_of(length)).then_some(Window { base, length })
    }

    pub(super) fn transport(self, map: &BootInfo) -> Option<Transport> {
        let caps = self.capabilities()?;
        let mut bars = [None; 6];
        let mut resolve = |region: Region| {
            let slot = &mut bars[usize::from(region.bar)];
            if slot.is_none() {
                *slot = self.bar(region.bar);
            }
            let bar = (*slot)?;
            let offset = region.offset as usize;
            let length = region.length as usize;
            let base = bar.base.checked_add(offset)?;
            let end = base.checked_add(length)?;
            if offset.checked_add(length)? > bar.length
                || end > 1usize << 47
                || map.overlaps_ram(base, end)
            {
                return None;
            }
            Some(Window { base, length })
        };
        Some(Transport {
            common: resolve(caps.common)?,
            notify: resolve(caps.notify)?,
            multiplier: caps.multiplier,
            isr: resolve(caps.isr)?,
            device: match caps.device {
                Some(region) => Some(resolve(region)?),
                None => None,
            },
        })
    }

    fn virtio_kind(self) -> Option<u16> {
        let id = self.read32(0);
        if id as u16 != 0x1af4 || self.read8(0x0e) & 0x7f != 0 {
            return None;
        }
        let kind = match (id >> 16) as u16 {
            id @ 0x1041..=0x107f => id - 0x1040,
            0x1000..=0x103f => (self.read32(0x2c) >> 16) as u16,
            _ => return None,
        };
        (kind != 0).then_some(kind)
    }
}

pub(super) fn virtio_functions() -> impl Iterator<Item = (Function, u16)> {
    (0..32).flat_map(|slot| {
        let first = Function { slot, function: 0 };
        let count = if first.read32(0) as u16 == 0xffff {
            0
        } else if first.read8(0x0e) & 0x80 != 0 {
            8
        } else {
            1
        };
        (0..count).filter_map(move |function| {
            let device = Function { slot, function };
            Some((device, device.virtio_kind()?))
        })
    })
}

#[derive(Clone, Copy)]
pub(super) struct Window {
    pub(super) base: usize,
    pub(super) length: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Transport {
    pub(super) common: Window,
    pub(super) notify: Window,
    pub(super) multiplier: u32,
    pub(super) isr: Window,
    pub(super) device: Option<Window>,
}
