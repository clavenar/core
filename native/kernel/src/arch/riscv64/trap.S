    .section .text.trap, "ax", @progbits
    .balign 4
    .globl supervisor_trap_entry
    .type supervisor_trap_entry, @function
supervisor_trap_entry:
    # sscratch holds the supervisor stack top in U-mode and zero in S-mode.
    csrrw sp, sscratch, sp
    beqz sp, .Lsupervisor_trap

    addi sp, sp, -{frame_size}
    sd a3, 104(sp)  # Save user a3 before sampling the user interval.
    rdtime a3
    sd zero, 0(sp)
    .irp reg, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    sd x\reg, (8 * \reg)(sp)
    .endr

    csrrw t0, sscratch, zero
    sd t0, 16(sp)  # Saved user sp (x2).
    csrr t0, sepc
    sd t0, {sepc_offset}(sp)
    csrr t0, sstatus
    sd t0, {sstatus_offset}(sp)
    li t1, {fp_status_mask}
    and t2, t0, t1
    beqz t2, .Luser_fp_saved
    # Save the departing task's complete FLEN=64 state before running Rust.
    lla t2, riscv64_active_fp
    ld t2, 0(t2)
    .irp reg, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    fsd f\reg, (8 * \reg)(t2)
    .endr
    frcsr t0
    sd t0, {fp_fcsr_offset}(t2)
    csrc sstatus, t1
.Luser_fp_saved:
    ld t0, {sstatus_offset}(sp)
    li t1, {vector_status_mask}
    and t2, t0, t1
    beqz t2, .Luser_vector_saved
    .option push
    .option arch, +v
    lla t2, riscv64_active_vector
    ld t2, 0(t2)
    csrr t3, vstart
    sd t3, {vstart_offset}(t2)
    csrr t3, vcsr
    sd t3, {vcsr_offset}(t2)
    csrr t3, vl
    sd t3, {vl_offset}(t2)
    csrr t3, vtype
    sd t3, {vtype_offset}(t2)
    # Whole-register transfers use the hart width independently of vl and vtype.
    csrw vstart, zero
    csrr t4, vlenb
    slli t4, t4, 3
    vs8r.v v0, (t2)
    add t3, t2, t4
    vs8r.v v8, (t3)
    add t3, t3, t4
    vs8r.v v16, (t3)
    add t3, t3, t4
    vs8r.v v24, (t3)
    csrc sstatus, t1
    .option pop
.Luser_vector_saved:

    mv a0, sp
    csrr a1, scause
    csrr a2, stval
    lla t0, .Luser_entry_tick
    ld t0, 0(t0)
    sub a3, a3, t0
    call supervisor_user_trap

.Lrestore_user:
    ld t0, {sepc_offset}(sp)
    csrw sepc, t0
    ld t0, {sstatus_offset}(sp)
    csrw sstatus, t0
    li t1, {fp_status_mask}
    and t1, t0, t1
    beqz t1, .Luser_fp_restored
    # The scheduler selected the incoming context when it activated the address space.
    lla t2, riscv64_active_fp
    ld t2, 0(t2)
    .irp reg, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    fld f\reg, (8 * \reg)(t2)
    .endr
    ld t1, {fp_fcsr_offset}(t2)
    fscsr t1
    csrw sstatus, t0
.Luser_fp_restored:
    li t1, {vector_status_mask}
    and t1, t0, t1
    beqz t1, .Luser_vector_restored
    .option push
    .option arch, +v
    lla t2, riscv64_active_vector
    ld t2, 0(t2)
    csrw vstart, zero
    csrr t4, vlenb
    slli t4, t4, 3
    vl8re8.v v0, (t2)
    add t3, t2, t4
    vl8re8.v v8, (t3)
    add t3, t3, t4
    vl8re8.v v16, (t3)
    add t3, t3, t4
    vl8re8.v v24, (t3)
    ld t3, {vtype_offset}(t2)
    ld t4, {vl_offset}(t2)
    vsetvl zero, t4, t3
    ld t3, {vcsr_offset}(t2)
    csrw vcsr, t3
    # Restore a user's restart position only after the vector transfers.
    ld t3, {vstart_offset}(t2)
    csrw vstart, t3
    csrw sstatus, t0
    .option pop
.Luser_vector_restored:
    lla t0, __stack_top
    csrw sscratch, t0
    .irp reg, 1, 3, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    ld x\reg, (8 * \reg)(sp)
    .endr
    # Start the next user interval after the supervisor handler and switch.
    lla t0, .Luser_entry_tick
    rdtime t1
    sd t1, 0(t0)
    ld t0, 40(sp)
    ld t1, 48(sp)
    ld sp, 16(sp)
    sret

.Lsupervisor_trap:
    csrw sscratch, zero
    li t0, {sum_mask}
    csrc sstatus, t0
    lla sp, __stack_top
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    tail supervisor_trap_fatal
    .size supervisor_trap_entry, . - supervisor_trap_entry

    .balign 4
    .globl enter_user
    .type enter_user, @function
enter_user:
    fence.i
    mv sp, a0
    j .Lrestore_user
    .size enter_user, . - enter_user

    .section .bss.user_entry_tick, "aw", @nobits
    .balign 8
.Luser_entry_tick:
    .zero 8
