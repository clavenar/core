//! PCI configuration mechanism one on the reference PC's root bus.
use super::io::{read_u32, write_u32};

#[derive(Clone, Copy)]
pub(super) struct Function {
    pub(super) slot: u8,
    pub(super) function: u8,
}

impl Function {
    pub(super) fn read32(self, offset: u8) -> u32 {
        let address = 0x8000_0000
            | (u32::from(self.slot) << 11)
            | (u32::from(self.function) << 8)
            | u32::from(offset & !3);
        // Single boot CPU, with interrupts disabled during configuration access.
        write_u32(0xcf8, address);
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
