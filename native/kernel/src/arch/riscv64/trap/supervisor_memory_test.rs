use clv_abi::Program;

use super::TrapFrame;
use crate::console::write_hex;
use crate::drivers::uart;
use crate::programs::task_index;

const MARKER_VALUE: usize = 0x51a4_5a5a_19c0_ffee;
static mut MARKER: usize = 0;

pub(super) fn initialize() {
    // SAFETY: Only the boot hart runs this after activating the supervisor mappings.
    unsafe { (&raw mut MARKER).write_volatile(MARKER_VALUE) };
    report_marker();
}

pub(crate) fn configure_probe(slot: usize, frame: &mut TrapFrame) {
    let store = slot == task_index(Program::Grep);
    if store || slot == task_index(Program::Echo) {
        frame.set_startup_args((&raw const MARKER).addr(), usize::from(store), 0);
    }
}

pub(super) fn report_if_marker_fault(address: usize) {
    if address == (&raw const MARKER).addr() {
        report_marker();
    }
}

fn report_marker() {
    let marker = &raw const MARKER;
    // SAFETY: Boot and the user trap handler read the marker on the same hart.
    let value = unsafe { marker.read_volatile() };
    uart::write(b"supervisor test marker=");
    write_hex(marker.addr());
    uart::write(b" value=");
    write_hex(value);
    uart::write(b"\r\n");
}
