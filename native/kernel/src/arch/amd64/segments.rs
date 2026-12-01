use core::arch::asm;

#[repr(C, packed)]
pub(super) struct Descriptor {
    limit: u16,
    base: usize,
}

impl Descriptor {
    pub(super) fn table<T>(table: *const T) -> Self {
        Self {
            limit: u16::try_from(size_of::<T>() - 1).unwrap(),
            base: table.addr(),
        }
    }
}

#[repr(C, packed)]
struct TaskState {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    io_map: u16,
}

const _: () = assert!(size_of::<TaskState>() == 104);
static mut TSS: TaskState = TaskState {
    reserved0: 0,
    rsp: [0; 3],
    reserved1: 0,
    ist: [0; 7],
    reserved2: 0,
    reserved3: 0,
    // Outside the segment limit. Ring three has no I/O bitmap permissions.
    io_map: size_of::<TaskState>() as u16,
};

// Null, kernel code/data, user data/code, and the two words of the TSS.
static mut GDT: [u64; 7] = [
    0,
    0x00af9b000000ffff,
    0x00cf93000000ffff,
    0x00cff3000000ffff,
    0x00affb000000ffff,
    0,
    0,
];

/// Called once before installing gates that use a privilege or interrupt stack.
pub(super) unsafe fn install() -> u16 {
    unsafe extern "C" {
        static privilege_stack_top: u8;
        static double_fault_stack_top: u8;
    }
    let table = &raw mut GDT;
    let tss = &raw mut TSS;
    let base = tss.addr() as u64;
    let limit = (size_of::<TaskState>() - 1) as u64;
    unsafe {
        (*tss).rsp = [(&raw const privilege_stack_top).addr() as u64, 0, 0];
        (*tss).ist = [
            (&raw const double_fault_stack_top).addr() as u64,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        (*table)[5] =
            limit | ((base & 0x00ff_ffff) << 16) | (0x89 << 40) | ((base & 0xff00_0000) << 32);
        (*table)[6] = base >> 32;
    }
    let descriptor = Descriptor::table(table);
    let active: u16;
    // The kernel CS and SS selectors retain their boot GDT definitions.
    unsafe {
        asm!("lgdt [{}]", "ltr ax", "str ax", in(reg) &descriptor, inout("ax") 0x28u16 => active, options(nostack))
    };
    active
}
