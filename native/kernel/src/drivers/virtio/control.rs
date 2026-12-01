use crate::arch::monotonic_nanos;

const ACKNOWLEDGE: u8 = 1;
const DRIVER: u8 = 2;
const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
const DEVICE_NEEDS_RESET: u8 = 64;
const FAILED: u8 = 128;
const VERSION_1: u32 = 1; // Upper feature word, bit 32.

#[derive(Clone, Copy)]
pub(crate) struct DeviceStatus(u8);

impl DeviceStatus {
    fn has(self, required: u8) -> bool {
        self.0 & (required | DEVICE_NEEDS_RESET | FAILED) == required
    }

    pub(super) fn operational(self) -> bool {
        self.has(FEATURES_OK | DRIVER_OK)
    }
    pub(super) fn reset_requested(self) -> bool {
        self.0 & (DEVICE_NEEDS_RESET | FAILED) == DEVICE_NEEDS_RESET
    }

    #[cfg(feature = "qemu-netd-restart-test")]
    pub(super) fn with_reset_request(self) -> Self {
        Self(self.0 | DEVICE_NEEDS_RESET)
    }
}

/// The status machine and feature agreement are identical on modern MMIO and PCI.
pub(crate) trait Control {
    fn read_status(&self) -> u8;
    fn write_status(&self, value: u8);
    fn device_features(&self, bank: u32) -> u32;
    fn accept_features(&self, bank: u32, bits: u32);

    fn status(&self) -> DeviceStatus {
        DeviceStatus(self.read_status())
    }
    fn request_reset(&self) {
        self.write_status(0);
    }
    fn reset_acknowledged(&self) -> bool {
        self.read_status() == 0
    }
    fn operational(&self) -> bool {
        self.status().operational()
    }

    fn reset(&self, deadline: u64) -> bool {
        self.request_reset();
        while !self.reset_acknowledged() {
            if monotonic_nanos() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    fn negotiate(&self, supported: u32) -> Option<u32> {
        self.write_status(ACKNOWLEDGE);
        self.write_status(ACKNOWLEDGE | DRIVER);
        let features = self.device_features(0) & supported;
        if self.device_features(1) & VERSION_1 == 0 {
            return None;
        }
        self.accept_features(0, features);
        self.accept_features(1, VERSION_1);
        self.write_status(ACKNOWLEDGE | DRIVER | FEATURES_OK);
        self.status().has(FEATURES_OK).then_some(features)
    }

    fn start(&self) -> bool {
        self.write_status(ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
        self.operational()
    }
}
