use super::super::{control::Control, mmio, pci, queue::QueueTransport};

pub(super) enum Device {
    Pci(pci::Device),
    Mmio(mmio::Device),
}

impl Device {
    pub(super) unsafe fn matching(kind: u32) -> impl Iterator<Item = Self> {
        unsafe {
            pci::Device::matching(kind)
                .map(Self::Pci)
                .chain(mmio::Device::matching(kind).map(Self::Mmio))
        }
    }

    pub(super) fn interrupt_source(&self) -> u32 {
        match self {
            Self::Pci(device) => device.interrupt_source(),
            Self::Mmio(_) => u32::MAX,
        }
    }

    pub(super) fn set_interrupt(&self, enabled: bool) {
        if let Self::Pci(device) = self {
            device.set_interrupt(enabled);
        }
    }

    pub(super) unsafe fn config_u64(&self, offset: usize, deadline: u64) -> Option<u64> {
        unsafe {
            match self {
                Self::Pci(device) => device.config_u64(offset, deadline),
                Self::Mmio(device) => device.config_u64(offset, deadline),
            }
        }
    }
}

impl Control for Device {
    fn read_status(&self) -> u8 {
        match self {
            Self::Pci(device) => device.read_status(),
            Self::Mmio(device) => device.read_status(),
        }
    }

    fn write_status(&self, value: u8) {
        match self {
            Self::Pci(device) => device.write_status(value),
            Self::Mmio(device) => device.write_status(value),
        }
    }

    fn device_features(&self, bank: u32) -> u32 {
        match self {
            Self::Pci(device) => device.device_features(bank),
            Self::Mmio(device) => device.device_features(bank),
        }
    }

    fn accept_features(&self, bank: u32, bits: u32) {
        match self {
            Self::Pci(device) => device.accept_features(bank, bits),
            Self::Mmio(device) => device.accept_features(bank, bits),
        }
    }
}

impl QueueTransport for Device {
    fn set_queue(&self, index: u32, size: u32, descriptor: u64, available: u64, used: u64) -> bool {
        match self {
            Self::Pci(device) => device.set_queue(index, size, descriptor, available, used),
            Self::Mmio(device) => device.set_queue(index, size, descriptor, available, used),
        }
    }

    fn notify(&self, index: u32) {
        match self {
            Self::Pci(device) => device.notify(index),
            Self::Mmio(device) => device.notify(index),
        }
    }
}
