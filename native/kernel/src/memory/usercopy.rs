use core::arch::asm;

#[cfg(target_arch = "riscv64")]
pub(crate) const SSTATUS_SUM: usize = 1 << 18;

#[derive(Clone, Copy)]
pub(crate) struct UserRange {
    pub(crate) base: usize,
    pub(crate) size: usize,
}

impl UserRange {
    fn end(self) -> usize {
        self.base + self.size
    }

    fn contains(self, address: usize, length: usize) -> bool {
        length == 0
            || (address >= self.base
                && address
                    .checked_add(length)
                    .is_some_and(|end| end <= self.end()))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct UserMemory {
    pub(crate) stack: UserRange,
    pub(crate) text: UserRange,
    pub(crate) data: Option<UserRange>,
}

impl UserMemory {
    pub(crate) fn stack_top(self) -> usize {
        self.stack.end()
    }

    pub(crate) fn can_read(self, address: usize, length: usize) -> bool {
        self.stack.contains(address, length)
            || self.text.contains(address, length)
            || self.data.is_some_and(|data| data.contains(address, length))
    }

    pub(crate) fn can_write(self, address: usize, length: usize) -> bool {
        self.stack.contains(address, length)
            || self.data.is_some_and(|data| data.contains(address, length))
    }

    pub(crate) fn read_buffer<'a>(
        self,
        address: usize,
        length: usize,
        buffer: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let bytes = buffer.get_mut(..length)?;
        self.copy_from_user(address, bytes).then_some(bytes)
    }

    pub(crate) fn copy_from_user(self, source: usize, destination: &mut [u8]) -> bool {
        if !self.can_read(source, destination.len()) {
            return false;
        }
        // SAFETY: The source lies in a readable mapping of the active task.
        // The destination slice is writable supervisor memory.
        unsafe {
            copy_bytes(
                source,
                destination.as_mut_ptr().expose_provenance(),
                destination.len(),
            );
        }
        true
    }

    pub(crate) fn copy_to_user(self, source: &[u8], destination: usize, capacity: usize) -> bool {
        if source.len() > capacity || !self.can_write(destination, capacity) {
            return false;
        }
        // SAFETY: The source slice is readable supervisor memory and the copied
        // bytes fit within a writable mapping of the active task.
        unsafe {
            copy_bytes(
                source.as_ptr().expose_provenance(),
                destination,
                source.len(),
            );
        }
        true
    }
}

// The caller supplies readable and writable ranges on the active address space.
#[cfg(target_arch = "riscv64")]
unsafe fn copy_bytes(source: usize, destination: usize, length: usize) {
    if length == 0 {
        return;
    }
    // SAFETY: The syscall handler keeps supervisor interrupts disabled.
    // SUM is enabled only during the copy.
    unsafe {
        asm!(
            "csrs sstatus, {sum}",
            "2:",
            "lbu {byte}, 0({source})",
            "sb {byte}, 0({destination})",
            "addi {source}, {source}, 1",
            "addi {destination}, {destination}, 1",
            "addi {count}, {count}, -1",
            "bnez {count}, 2b",
            "csrc sstatus, {sum}",
            source = inout(reg) source => _,
            destination = inout(reg) destination => _,
            count = inout(reg) length => _,
            byte = out(reg) _,
            sum = in(reg) SSTATUS_SUM,
            options(nostack),
        );
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn copy_bytes(source: usize, destination: usize, length: usize) {
    // The syscall path masks interrupts. Keep the access override in the
    // same assembly block as the complete bounds-checked copy.
    unsafe {
        if crate::arch::smap_enabled() {
            asm!("stac", "rep movsb", "clac", inout("rsi") source => _, inout("rdi") destination => _,
                 inout("rcx") length => _, options(nostack));
        } else {
            asm!("rep movsb", inout("rsi") source => _, inout("rdi") destination => _,
                 inout("rcx") length => _, options(nostack, preserves_flags));
        }
    }
}
