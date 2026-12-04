#![no_std]
#![no_main]

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.entry")]
pub extern "C" fn _start(task: usize) -> ! {
    let Some(features) = clv::running_cpu_features() else {
        clv::exit(4);
    };
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::{asm, x86_64::_rdtsc};
        if !features.contains(clv_abi::NativeCpuFeatures::AMD64_SSE2) {
            clv::exit(5);
        }
        let initial: usize;
        unsafe { asm!("movq {value}, xmm15", value = out(reg) initial, options(nomem, nostack)) };
        if initial != 0 {
            clv::exit(1);
        }
        unsafe { asm!("movq xmm15, {value}", value = in(reg) task, options(nomem, nostack)) };
        let start = unsafe { _rdtsc() };
        while unsafe { _rdtsc() }.wrapping_sub(start) < 200_000_000 {
            clv::running_abi_version();
            let saved: usize;
            unsafe { asm!("movq {value}, xmm15", value = out(reg) saved, options(nomem, nostack)) };
            if saved != task {
                clv::exit(2);
            }
        }
        clv::print(if task % 2 == 0 {
            b"simd even preserved\r\n"
        } else {
            b"simd odd preserved\r\n"
        });
    }
    #[cfg(target_arch = "riscv64")]
    let status = if features.contains(clv_abi::NativeCpuFeatures::RV64_V) {
        check_rv64_vector(task)
    } else if features.contains(clv_abi::NativeCpuFeatures::RV64_FD) {
        check_rv64_float(task)
    } else {
        5
    };
    #[cfg(not(target_arch = "riscv64"))]
    let status = 0;
    let _ = task;
    clv::exit(status)
}

#[cfg(target_arch = "riscv64")]
fn check_rv64_float(task: usize) -> usize {
    use core::arch::asm;

    let mut started = *b"floating-point task ?\r\n";
    started[b"floating-point task ".len()] = b'0' + task as u8;
    clv::print(&started);

    let status: usize;
    let control = if task.is_multiple_of(2) { 0x21 } else { 0x42 };
    // SAFETY: This fixture uses caller-saved registers and the timer probe syscall.
    unsafe {
        asm!(
            "li t4, 1",
            "frcsr t1",
            "bnez t1, 4f",
            "fmv.x.d t1, f31",
            "bnez t1, 4f",
            "fmv.d.x f31, t0",
            "li t1, 0x3fa00000", // f32 1.25
            "fmv.w.x f0, t1",
            "fadd.s f2, f0, f0",
            "li t1, 0x3ff4000000000000", // f64 1.25
            "fmv.d.x f0, t1",
            "fadd.d f1, f0, f0",
            "fscsr t3",
            "li t2, 50000",
            "li t4, 2",
            "2:",
            "ecall",
            "fmv.x.d t1, f31",
            "bne t1, t0, 4f",
            "frcsr t1",
            "bne t1, t3, 4f",
            "addi t2, t2, -1",
            "bnez t2, 2b",
            "beqz a0, 4f",
            "fmv.x.w t1, f2",
            "li t2, 0x40200000", // f32 2.5
            "bne t1, t2, 4f",
            "fmv.x.d t1, f1",
            "li t2, 0x4004000000000000", // f64 2.5
            "bne t1, t2, 4f",
            "li t4, 0",
            "4:",
            in("t0") task, in("t3") control, in("a7") clv_abi::SYS_TIMER_FIRED,
            lateout("t1") _, lateout("t2") _, lateout("t4") status,
            lateout("a0") _, lateout("a1") _, lateout("a2") _, lateout("a3") _,
            lateout("f0") _, lateout("f1") _, lateout("f2") _, lateout("f31") _,
            options(nostack),
        );
    }
    status
}

#[cfg(target_arch = "riscv64")]
fn check_rv64_vector(task: usize) -> usize {
    let mut started = *b"vector task ?\r\n";
    started[b"vector task ".len()] = b'0' + task as u8;
    clv::print(&started);
    unsafe extern "C" {
        fn riscv64_check_vector(task: usize) -> usize;
    }
    // SAFETY: The running kernel advertised that it enables and preserves V.
    unsafe { riscv64_check_vector(task) }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
    .pushsection .text.riscv64_check_vector, "ax", @progbits
    .option push
    .option arch, +v
    .global riscv64_check_vector
    .hidden riscv64_check_vector
    .type riscv64_check_vector, @function
riscv64_check_vector:
    mv t5, a0
    csrr t0, vstart
    csrr t1, vcsr
    or t0, t0, t1
    csrr t1, vl
    or t0, t0, t1
    bnez t0, .Lvector_initial_failed
    vsetvli t6, zero, e8, m1, tu, mu
    .irp reg, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    vmv.x.s t0, v\reg
    bnez t0, .Lvector_initial_failed
    addi t0, t5, \reg
    vmv.v.x v\reg, t0
    .endr
    andi t3, t5, 1
    addi t3, t3, 4
    vsetvli zero, t3, e8, m1, ta, ma
    csrr t0, vtype
    andi t4, t5, 7
    csrw vcsr, t4
    csrwi vstart, 1
    li t2, 20000
    li a7, {timer_fired}
.Lvector_loop:
    ecall
    csrr t1, vstart
    li t6, 1
    bne t1, t6, .Lvector_saved_failed
    csrr t1, vcsr
    bne t1, t4, .Lvector_saved_failed
    csrr t1, vl
    bne t1, t3, .Lvector_saved_failed
    csrr t1, vtype
    bne t1, t0, .Lvector_saved_failed
    csrw vstart, zero
    .irp reg, 0, 8, 16, 24, 31
    vmv.x.s t1, v\reg
    addi t6, t5, \reg
    bne t1, t6, .Lvector_saved_failed
    .endr
    csrwi vstart, 1
    addi t2, t2, -1
    bnez t2, .Lvector_loop
    beqz a0, .Lvector_saved_failed
    csrw vstart, zero
    vsetvli t1, zero, e8, m1, tu, mu
    addi t1, t1, -1
    vslidedown.vx v0, v31, t1
    vmv.x.s t0, v0
    addi t1, t5, 31
    bne t0, t1, .Lvector_saved_failed
    li a0, 0
    ret
.Lvector_initial_failed:
    li a0, 1
    ret
.Lvector_saved_failed:
    li a0, 2
    ret
    .size riscv64_check_vector, . - riscv64_check_vector
    .option pop
    .popsection
"#,
    timer_fired = const clv_abi::SYS_TIMER_FIRED,
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    clv::exit(3)
}
