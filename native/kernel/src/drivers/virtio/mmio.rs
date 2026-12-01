use core::ptr::{without_provenance, without_provenance_mut};

use crate::arch::{monotonic_nanos, order_device_accesses};

// QEMU RV64 virt provides eight 4 KiB transport windows after the UART.
const FIRST_WINDOW: usize = 0x1000_1000;
const WINDOW_SIZE: usize = 0x1000;
const WINDOWS: usize = 8;
const FIRST_INTERRUPT: u32 = 1;

const MAGIC_VALUE: u32 = 0x7472_6976;
const MODERN_VERSION: u32 = 2;
const VERSION_1_HIGH_BIT: u32 = 1; // VIRTIO_F_VERSION_1 is feature bit 32.

const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const DEVICE_ID: usize = 0x008;
const DEVICE_FEATURES: usize = 0x010;
const DEVICE_FEATURES_SEL: usize = 0x014;
const DRIVER_FEATURES: usize = 0x020;
const DRIVER_FEATURES_SEL: usize = 0x024;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM_MAX: usize = 0x034;
const QUEUE_NUM: usize = 0x038;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const INTERRUPT_STATUS: usize = 0x060;
const INTERRUPT_ACK: usize = 0x064;
const STATUS: usize = 0x070;
const QUEUE_DESC: usize = 0x080;
const QUEUE_DRIVER: usize = 0x090;
const QUEUE_DEVICE: usize = 0x0a0;
const CONFIG_GENERATION: usize = 0x0fc;
const CONFIG: usize = 0x100;

const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
const DEVICE_NEEDS_RESET: u32 = 64;
const FAILED: u32 = 128;
const USED_BUFFER_INTERRUPT: u32 = 1;
const CONFIG_CHANGE_INTERRUPT: u32 = 2;

#[derive(Clone, Copy)]
pub(super) struct DeviceStatus(u32);

impl DeviceStatus {
    fn has(self, required: u32) -> bool {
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

pub(super) struct Device {
    base: usize,
}

impl Device {
    /// # Safety
    /// All QEMU virt transport windows must be accessible to the supervisor
    /// during discovery. Keep the selected window mapped while using the device.
    pub(super) unsafe fn discover(device_id: u32) -> Option<Self> {
        // SAFETY: The caller guarantees access while scanning the windows.
        unsafe { Self::matching(device_id) }.next()
    }

    /// # Safety
    /// All QEMU virt transport windows must remain accessible while iterating.
    /// Keep a selected window mapped while using its device.
    pub(super) unsafe fn matching(device_id: u32) -> impl Iterator<Item = Self> {
        (0..WINDOWS)
            .map(|slot| Self {
                base: FIRST_WINDOW + slot * WINDOW_SIZE,
            })
            .filter(move |device| {
                device.read(MAGIC) == MAGIC_VALUE
                    && device.read(VERSION) == MODERN_VERSION
                    && device.read(DEVICE_ID) == device_id
            })
    }

    pub(super) fn base(&self) -> usize {
        self.base
    }

    pub(super) fn interrupt_source(&self) -> u32 {
        FIRST_INTERRUPT + ((self.base - FIRST_WINDOW) / WINDOW_SIZE) as u32
    }

    pub(super) fn acknowledge_interrupt(&self) {
        let pending =
            self.read(INTERRUPT_STATUS) & (USED_BUFFER_INTERRUPT | CONFIG_CHANGE_INTERRUPT);
        if pending != 0 {
            self.write(INTERRUPT_ACK, pending);
        }
    }

    pub(super) fn reset(&self, deadline: u64) -> bool {
        self.request_reset();
        loop {
            if self.reset_acknowledged() {
                return true;
            }
            if monotonic_nanos() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    pub(super) fn request_reset(&self) {
        self.write(STATUS, 0);
    }

    pub(super) fn reset_acknowledged(&self) -> bool {
        self.read(STATUS) == 0
    }

    pub(super) fn negotiate(&self, supported_features: u32) -> Option<u32> {
        self.write(STATUS, ACKNOWLEDGE);
        self.write(STATUS, ACKNOWLEDGE | DRIVER);

        self.write(DEVICE_FEATURES_SEL, 0);
        let features = self.read(DEVICE_FEATURES) & supported_features;
        self.write(DEVICE_FEATURES_SEL, 1);
        if self.read(DEVICE_FEATURES) & VERSION_1_HIGH_BIT == 0 {
            return None;
        }
        // Accept VERSION_1 and the device-specific features supported by the driver.
        self.write(DRIVER_FEATURES_SEL, 0);
        self.write(DRIVER_FEATURES, features);
        self.write(DRIVER_FEATURES_SEL, 1);
        self.write(DRIVER_FEATURES, VERSION_1_HIGH_BIT);
        self.write(STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK);
        self.status().has(FEATURES_OK).then_some(features)
    }

    /// # Safety
    /// The device must expose a 64-bit configuration field at this aligned offset.
    pub(super) unsafe fn config_u64(&self, offset: usize, deadline: u64) -> Option<u64> {
        while monotonic_nanos() < deadline {
            if let Some(value) = self.config_snapshot(|| {
                let low = self.read(CONFIG + offset);
                let high = self.read(CONFIG + offset + 4);
                (u64::from(high) << 32) | u64::from(low)
            }) {
                return Some(value);
            }
        }
        None
    }

    /// # Safety
    /// The device must expose these configuration fields as readable bytes.
    pub(super) unsafe fn try_config_bytes<const LENGTH: usize>(
        &self,
        offset: usize,
    ) -> Option<[u8; LENGTH]> {
        self.config_snapshot(|| {
            core::array::from_fn(|index| {
                let address = without_provenance::<u8>(self.base + CONFIG + offset + index);
                // SAFETY: The caller guarantees the device exposes each byte field.
                unsafe { address.read_volatile() }
            })
        })
    }

    fn config_snapshot<T>(&self, read: impl FnOnce() -> T) -> Option<T> {
        let generation = self.read(CONFIG_GENERATION);
        let value = read();
        (self.read(CONFIG_GENERATION) == generation).then_some(value)
    }

    pub(super) fn set_queue(
        &self,
        index: u32,
        size: u32,
        descriptor: u64,
        available: u64,
        used: u64,
    ) -> bool {
        self.write(QUEUE_SEL, index);
        if self.read(QUEUE_READY) != 0 || self.read(QUEUE_NUM_MAX) < size {
            return false;
        }
        self.write(QUEUE_NUM, size);
        self.write_address(QUEUE_DESC, descriptor);
        self.write_address(QUEUE_DRIVER, available);
        self.write_address(QUEUE_DEVICE, used);
        self.write(QUEUE_READY, 1);
        self.read(QUEUE_READY) == 1
    }

    pub(super) fn start(&self) -> bool {
        self.write(STATUS, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
        self.operational()
    }

    pub(super) fn operational(&self) -> bool {
        self.status().operational()
    }

    pub(super) fn status(&self) -> DeviceStatus {
        DeviceStatus(self.read(STATUS))
    }

    pub(super) fn notify(&self, index: u32) {
        self.write(QUEUE_NOTIFY, index);
    }

    fn write_address(&self, register: usize, address: u64) {
        self.write(register, address as u32);
        self.write(register + 4, (address >> 32) as u32);
    }

    fn read(&self, register: usize) -> u32 {
        order_device_accesses();
        let address = without_provenance::<u32>(self.base + register);
        // SAFETY: The selected transport exposes aligned 32-bit registers.
        let value = u32::from_le(unsafe { address.read_volatile() });
        order_device_accesses();
        value
    }

    fn write(&self, register: usize, value: u32) {
        order_device_accesses();
        let address = without_provenance_mut::<u32>(self.base + register);
        // SAFETY: The selected transport exposes aligned 32-bit registers.
        unsafe { address.write_volatile(value.to_le()) };
    }
}
