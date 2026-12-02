use clavenar_kernel_portable::fdt::DeviceTree;
use core::ptr::{without_provenance, without_provenance_mut};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use crate::arch::{monotonic_nanos, order_device_accesses};
use crate::drivers::{plic, uart};
use crate::memory::{frame::FRAME_SIZE, sv39};

pub(crate) const MAX_MMIO_WINDOWS: usize = 8;
static WINDOWS: [WindowSlot; MAX_MMIO_WINDOWS] = [const { WindowSlot::empty() }; MAX_MMIO_WINDOWS];

const MAGIC_VALUE: u32 = 0x7472_6976;
const MODERN_VERSION: u32 = 2;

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

const USED_BUFFER_INTERRUPT: u32 = 1;
const CONFIG_CHANGE_INTERRUPT: u32 = 2;

pub(super) struct Device {
    base: usize,
    bytes: usize,
    interrupt: u32,
}

struct WindowSlot {
    base: AtomicUsize,
    bytes: AtomicUsize,
    interrupt: AtomicU32,
}

impl WindowSlot {
    const fn empty() -> Self {
        Self {
            base: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            interrupt: AtomicU32::new(0),
        }
    }

    fn device(&self) -> Option<Device> {
        let base = self.base.load(Ordering::Relaxed);
        (base != 0).then(|| Device {
            base,
            bytes: self.bytes.load(Ordering::Relaxed),
            interrupt: self.interrupt.load(Ordering::Relaxed),
        })
    }
}

/// # Safety
/// The boot hart configures the slots once from firmware before device access.
/// The firmware descriptions must refer to accessible MMIO registers.
pub(crate) unsafe fn configure_mmio(tree: &DeviceTree<'_>, controller: u32) -> Option<()> {
    let mut windows: [Option<Device>; MAX_MMIO_WINDOWS] = [const { None }; MAX_MMIO_WINDOWS];
    let mut count = 0;
    tree.virtio_mmio(|window| {
        if window.interrupt_parent != controller {
            return Some(());
        }
        let base = usize::try_from(window.base).ok()?;
        let bytes = usize::try_from(window.bytes).ok()?;
        if base == 0
            || !sv39::supports_mmio_page(base)
            || base == uart::mmio_page()
            || !(CONFIG..=FRAME_SIZE).contains(&bytes)
            || !plic::supports_source(window.interrupt)
            || window.interrupt == uart::interrupt_source()
            || windows[..count]
                .iter()
                .flatten()
                .any(|device| device.base == base || device.interrupt == window.interrupt)
        {
            return None;
        }
        *windows.get_mut(count)? = Some(Device {
            base,
            bytes,
            interrupt: window.interrupt,
        });
        count += 1;
        Some(())
    })?;
    // Keep discovery in physical address order when firmware orders its nodes differently.
    windows[..count].sort_unstable_by_key(|window| window.as_ref().map(|device| device.base));
    for (slot, device) in WINDOWS.iter().zip(windows.into_iter().flatten()) {
        slot.bytes.store(device.bytes, Ordering::Relaxed);
        slot.interrupt.store(device.interrupt, Ordering::Relaxed);
        slot.base.store(device.base, Ordering::Relaxed);
    }
    Some(())
}

impl Device {
    /// # Safety
    /// The firmware transport windows must be accessible to the supervisor
    /// during discovery. Keep the selected window mapped while using the device.
    pub(super) unsafe fn discover(device_id: u32) -> Option<Self> {
        // SAFETY: The caller guarantees access while scanning the windows.
        unsafe { Self::matching(device_id) }.next()
    }

    /// # Safety
    /// The firmware transport windows must remain accessible while iterating.
    /// Keep a selected window mapped while using its device.
    pub(super) unsafe fn matching(device_id: u32) -> impl Iterator<Item = Self> {
        WINDOWS
            .iter()
            .filter_map(WindowSlot::device)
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
        self.interrupt
    }

    pub(super) fn set_interrupt(&self, enabled: bool) {
        if enabled {
            plic::enable(self.interrupt_source());
        } else {
            plic::disable(self.interrupt_source());
        }
    }

    pub(super) fn acknowledge_interrupt(&self) {
        let pending =
            self.read(INTERRUPT_STATUS) & (USED_BUFFER_INTERRUPT | CONFIG_CHANGE_INTERRUPT);
        if pending != 0 {
            self.write(INTERRUPT_ACK, pending);
        }
    }

    /// # Safety
    /// The device must expose a 64-bit configuration field at this aligned offset.
    pub(super) unsafe fn config_u64(&self, offset: usize, deadline: u64) -> Option<u64> {
        let register = self.config_register(offset, 8)?;
        while monotonic_nanos() < deadline {
            if let Some(value) = self.config_snapshot(|| {
                let low = self.read(register);
                let high = self.read(register + 4);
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
        let register = self.config_register(offset, LENGTH)?;
        self.config_snapshot(|| {
            core::array::from_fn(|index| {
                let address = without_provenance::<u8>(self.base + register + index);
                // SAFETY: The caller guarantees the device exposes each byte field.
                unsafe { address.read_volatile() }
            })
        })
    }

    fn config_register(&self, offset: usize, bytes: usize) -> Option<usize> {
        let register = CONFIG.checked_add(offset)?;
        (register.checked_add(bytes)? <= self.bytes).then_some(register)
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

impl super::control::Control for Device {
    fn read_status(&self) -> u8 {
        self.read(STATUS) as u8
    }
    fn write_status(&self, value: u8) {
        self.write(STATUS, u32::from(value));
    }
    fn device_features(&self, bank: u32) -> u32 {
        self.write(DEVICE_FEATURES_SEL, bank);
        self.read(DEVICE_FEATURES)
    }
    fn accept_features(&self, bank: u32, bits: u32) {
        self.write(DRIVER_FEATURES_SEL, bank);
        self.write(DRIVER_FEATURES, bits);
    }
}
