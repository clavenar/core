.section .text,"ax"
.macro exception number
exception_\number:
.if !(\number == 8 || \number == 10 || \number == 11 || \number == 12 || \number == 13 || \number == 14 || \number == 17 || \number == 21 || \number == 29 || \number == 30)
    push 0
.endif
    push \number
    jmp exception_common
.endm
.irp vector,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48
    exception \vector
.endr

.global amd64_spurious
amd64_spurious:
    // The local APIC does not expect an EOI for its spurious vector.
    iretq

exception_common:
    cld
    // Interrupt gates preserve AC. Clear the live flag before Rust runs,
    // preserving the interrupted flags on the hardware return frame.
    pushfq
    and qword ptr [rsp], ~(1 << 18)
    popfq
.irp register,rbx,rcx,rdi,rbp,r8,r9,r11,r12,r13,r14,r15,r10,rdx,rsi,rax
    push \register
.endr
    xor esi, esi
    test byte ptr [rsp + {cs_offset}], 3
    jz 2f
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rip + user_started]
    mov rsi, rax
    mov rcx, [rip + amd64_active_fx]
    fxsave64 [rcx]
    fxrstor64 [rip + amd64_kernel_fx]
2:
    mov r12, rsp
    mov rdi, rsp
    and rsp, -16
    call amd64_trap
    mov rsp, r12
restore_frame:
    test byte ptr [rsp + {cs_offset}], 3
    jz 2f
    mov rcx, [rip + amd64_active_fx]
    fxrstor64 [rcx]
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov [rip + user_started], rax
2:
.irp register,rax,rsi,rdx,r10,r15,r14,r13,r12,r11,r9,r8,rbp,rdi,rcx,rbx
    pop \register
.endr
    add rsp, 16
    iretq

.global amd64_enter_frame
amd64_enter_frame:
    // The full initial context has the same layout as a saved user trap.
    mov ax, 0x1b
    mov ds, ax
    mov es, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    mov rsp, rdi
    jmp restore_frame

.section .rodata,"a"
.balign 8
.global exception_entries
exception_entries:
.irp vector,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48
    .quad exception_\vector
.endr

.section .bss,"aw",@nobits
.balign 8
user_started:
    .skip 8
syscall_user_sp:
    .skip 8

.section .text,"ax"
.global amd64_syscall_entry
amd64_syscall_entry:
    // SYSCALL delivers RIP in RCX and flags in R11 but leaves RSP unchanged.
    // IF is masked. Only this CPU uses the scratch slot and privilege stack.
    mov [rip + syscall_user_sp], rsp
    lea rsp, [rip + privilege_stack_top]
    push 0x1b
    push qword ptr [rip + syscall_user_sp]
    push r11
    push 0x23
    push rcx
    sub qword ptr [rsp], 2 // retry blocked calls at their SYSCALL instruction
    push 0
    push 256
    jmp exception_common
