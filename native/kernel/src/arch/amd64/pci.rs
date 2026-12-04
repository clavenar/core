//! PCI configuration mechanism one on the reference PC's root bus.
use super::io::{read_u32, write_u16, write_u32};
use super::{boot::BootInfo, serial};
use crate::drivers::virtio::control::Control;
use clavenar_kernel_portable::frame::FRAME_SIZE;
use clavenar_kernel_portable::virtio_pci::Region;
use core::fmt::Write;

#[derive(Clone, Copy)]
pub(crate) struct Function {
    pub(super) slot: u8,
    pub(crate) function: u8,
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

    pub(crate) fn read8(self, offset: u8) -> u8 {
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

    pub(crate) fn enable_dma(self) {
        self.set_command(self.read32(4) as u16 | 6);
    }

    pub(crate) fn set_interrupt(self, enabled: bool) {
        let cmd = self.read32(4) as u16;
        self.set_command(if enabled {
            cmd & !(1 << 10)
        } else {
            cmd | (1 << 10)
        });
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
            if base < 1 << 30
                || offset.checked_add(length)? > bar.length
                || end > 1usize << 47
                || map.overlaps_ram(
                    base & !(FRAME_SIZE - 1),
                    end.checked_next_multiple_of(FRAME_SIZE)?,
                )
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
pub(crate) struct Window {
    pub(crate) base: usize,
    pub(super) length: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Transport {
    pub(crate) common: Window,
    pub(crate) notify: Window,
    pub(crate) multiplier: u32,
    pub(crate) isr: Window,
    pub(crate) device: Option<Window>,
}

impl Window {
    pub(crate) fn at(self, offset: usize, bytes: usize, align: usize) -> Option<usize> {
        let address = self.base.checked_add(offset)?;
        (offset.checked_add(bytes)? <= self.length && address.is_multiple_of(align))
            .then_some(address)
    }
    pub(super) fn pages(self) -> impl Iterator<Item = usize> {
        let start = self.base & !(FRAME_SIZE - 1);
        let end = (self.base + self.length).next_multiple_of(FRAME_SIZE);
        (start..end).step_by(FRAME_SIZE)
    }
}

impl Transport {
    pub(super) fn windows(self) -> impl Iterator<Item = Window> {
        [
            Some(self.common),
            Some(self.notify),
            Some(self.isr),
            self.device,
        ]
        .into_iter()
        .flatten()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Endpoint {
    pub(crate) function: Function,
    pub(crate) kind: u16,
    pub(crate) irq: Option<u8>,
    pub(crate) transport: Transport,
}

pub(super) struct Devices([Option<Endpoint>; 8]);

impl Devices {
    pub(super) fn discover(map: &BootInfo) -> Self {
        let mut devices = [None; 8];
        if !map.pci_enabled {
            return Self(devices);
        }
        let mut slots = devices.iter_mut();
        for (function, kind) in virtio_functions() {
            // The kernel drives only net, block, console and entropy devices.
            // Firmware can use other endpoints, such as a SCSI boot drive.
            if !matches!(kind, 1..=4) {
                continue;
            }
            let _ = write!(
                serial::Writer,
                "PCI virtio 00:{:02x}.{} type={kind}\r\n",
                function.slot,
                function.function
            );
            let Some(mut transport) = function.transport(map) else {
                continue;
            };
            // Only the defined common registers, ISR byte and bounded queue/config
            // windows are mapped. Device accessors check offsets against these spans.
            transport.common.length = 56;
            transport.isr.length = 1;
            transport.notify.length = transport.notify.length.min(64 * 1024);
            if let Some(window) = &mut transport.device {
                window.length = window.length.min(FRAME_SIZE);
            }
            let Some(slot) = slots.next() else { break };
            let _ = write!(
                serial::Writer,
                "PCI modern transport capabilities present common={:#x} notify={:#x}\r\n",
                transport.common.base,
                transport.notify.base
            );
            *slot = Some(Endpoint {
                function,
                kind,
                irq: super::pic::pci_line(function.read8(0x3c), function.read8(0x3d)),
                transport,
            });
        }
        Self(devices)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.0.iter().flatten().copied()
    }

    pub(super) fn enable_memory(&self) {
        // All task roots now map these BARs. Discovery finishes before driver use.
        unsafe { (&raw mut ENDPOINTS).write(self.0) };
        for dev in self.iter() {
            dev.function.set_interrupt(false);
            dev.function.set_command(dev.function.read32(4) as u16 | 2);
            let high = dev.transport.device_features(1);
            let _ = write!(
                serial::Writer,
                "PCI virtio type={} version1={}\r\n",
                dev.kind,
                high & 1
            );
        }
    }
}

impl Control for Transport {
    fn read_status(&self) -> u8 {
        unsafe { ((self.common.base + 20) as *const u8).read_volatile() }
    }
    fn write_status(&self, value: u8) {
        unsafe { ((self.common.base + 20) as *mut u8).write_volatile(value) };
    }
    fn device_features(&self, bank: u32) -> u32 {
        // The common configuration capability provides these aligned fields.
        unsafe {
            (self.common.base as *mut u32).write_volatile(bank);
            ((self.common.base + 4) as *const u32).read_volatile()
        }
    }
    fn accept_features(&self, bank: u32, bits: u32) {
        unsafe {
            ((self.common.base + 8) as *mut u32).write_volatile(bank);
            ((self.common.base + 12) as *mut u32).write_volatile(bits);
        }
    }
}

static mut ENDPOINTS: [Option<Endpoint>; 8] = [None; 8];
pub(crate) fn endpoints() -> impl Iterator<Item = Endpoint> {
    // The registry is written once before the first driver attaches.
    unsafe { (&raw const ENDPOINTS).read() }
        .into_iter()
        .flatten()
}
