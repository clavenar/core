    .section .text.entry, "ax", @progbits
    .balign 4
    .globl _start
    .type _start, @function
_start:
    # RISC-V Image v0.2 header. Link at the S-mode offset from RAM start.
    .option push
    .option norvc
    j .Lstart_rv64
    nop
    .option pop
    .dword 0x200000
    .dword __kernel_end - _start
    .dword 0
    .word 2
    .word 0
    .dword 0
    .dword 0x5643534952
    .word 0x05435352
    .word 0

.Lstart_rv64:
    csrci sstatus, 2  # Clear SIE.
    csrw sie, zero
    csrw sscratch, zero
    # A flat image can start in RAM previously used by firmware.
    lla t0, __bss_start
    lla t1, __bss_end
.Lclear_bss:
    bgeu t0, t1, .Lbss_ready
    sd zero, 0(t0)
    addi t0, t0, 8
    j .Lclear_bss
.Lbss_ready:
    lla sp, __stack_top
    lla t0, supervisor_trap_entry
    csrw stvec, t0
    tail kernel_main
    .size _start, . - _start

    .section .stack, "aw", @nobits
    .space {supervisor_stack_bytes}
