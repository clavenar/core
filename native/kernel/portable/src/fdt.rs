//! Read boot properties and physical memory ranges from a flattened devicetree.

use core::ops::Range;

pub const HEADER_BYTES: usize = 40;
const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;
const MAX_MMIO_DEPTH: usize = 5;
const MAX_MMIO_PATH: usize = 256;

pub fn declared_size(header: &[u8]) -> Option<usize> {
    let header = header.get(..HEADER_BYTES)?;
    if word_at(header, 0)? != MAGIC || word_at(header, 20)? < 17 || word_at(header, 24)? > 17 {
        return None;
    }
    let size = word_at(header, 4)? as usize;
    (size >= HEADER_BYTES).then_some(size)
}

pub struct DeviceTree<'a> {
    total_bytes: usize,
    structure: &'a [u8],
    strings: &'a [u8],
    reservations: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UartKind {
    Ns16550,
    SiFive,
}

pub struct ConsoleUart {
    pub kind: UartKind,
    pub base: u64,
    pub bytes: u64,
    pub register_shift: u32,
    pub interrupt: u32,
    pub interrupt_parent: u32,
}

#[derive(Clone, Copy)]
pub struct MmioWindow {
    pub base: u64,
    pub bytes: u64,
    pub interrupt: u32,
    pub interrupt_parent: u32,
}

pub struct Plic {
    pub base: u64,
    pub bytes: u64,
    pub handle: u32,
    pub sources: u32,
    pub context: usize,
}

enum Event<'a> {
    Begin(&'a [u8]),
    Property(&'a [u8], &'a [u8]),
    End,
}

#[derive(Default)]
struct MemoryNode<'a> {
    device_type: Option<&'a [u8]>,
    status: Option<&'a [u8]>,
    reg: Option<&'a [u8]>,
}

#[derive(Default)]
struct MmioNode<'a> {
    path_end: usize,
    compatible: Option<&'a [u8]>,
    status: Option<&'a [u8]>,
    reg: Option<&'a [u8]>,
    interrupts: Option<&'a [u8]>,
    interrupts_extended: Option<&'a [u8]>,
    interrupt_parent: Option<&'a [u8]>,
    interrupt_controller: Option<&'a [u8]>,
    interrupt_cells: Option<&'a [u8]>,
    phandle: Option<&'a [u8]>,
    sources: Option<&'a [u8]>,
}

impl<'a> DeviceTree<'a> {
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let bytes = bytes.get(..declared_size(bytes)?)?;
        let structure_start = word_at(bytes, 8)? as usize;
        let strings_start = word_at(bytes, 12)? as usize;
        let reservation_start = word_at(bytes, 16)? as usize;
        if reservation_start < HEADER_BYTES
            || !reservation_start.is_multiple_of(8)
            || !structure_start.is_multiple_of(4)
        {
            return None;
        }
        let structure_end = structure_start.checked_add(word_at(bytes, 36)? as usize)?;
        let strings_end = strings_start.checked_add(word_at(bytes, 32)? as usize)?;
        Some(Self {
            total_bytes: bytes.len(),
            structure: bytes
                .get(..strings_start)?
                .get(structure_start..structure_end)?,
            strings: bytes.get(strings_start..strings_end)?,
            reservations: bytes.get(reservation_start..structure_start)?,
        })
    }

    pub fn property(&self, path: &[u8], key: &[u8]) -> Option<&'a [u8]> {
        self.find_property(path, key)?
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn is_qemu_virt(&self) -> bool {
        compatible(self.property(b"", b"compatible"), b"riscv-virtio")
    }

    fn find_property(&self, path: &[u8], key: &[u8]) -> Option<Option<&'a [u8]>> {
        let path = path.strip_prefix(b"/").unwrap_or(path);
        let components = path.split(|&byte| byte == b'/');
        let target_depth = if path.is_empty() {
            1
        } else {
            components.clone().count() + 1
        };
        let mut matched_depth = 0;
        let mut seen = false;
        let mut value = None;
        self.walk(|depth, event| {
            match event {
                Event::Begin(name) => {
                    if depth == 1
                        || (matched_depth + 1 == depth
                            && depth <= target_depth
                            && !name.is_empty()
                            && components.clone().nth(depth - 2) == Some(name))
                    {
                        matched_depth = depth;
                        if depth == target_depth && core::mem::replace(&mut seen, true) {
                            return None;
                        }
                    }
                }
                Event::Property(name, data)
                    if depth == target_depth && matched_depth == depth && name == key =>
                {
                    if value.replace(data).is_some() {
                        return None;
                    }
                }
                Event::End if matched_depth == depth => matched_depth -= 1,
                _ => {}
            }
            Some(())
        })?;
        Some(value)
    }

    /// Resolve a supported console and translate its register span.
    pub fn console_uart(&self) -> Option<ConsoleUart> {
        let path = self.resolve_path(self.property(b"chosen", b"stdout-path")?)?;
        if let Some(input) = self.find_property(b"chosen", b"stdin-path")?
            && self.resolve_path(input)? != path
        {
            return None;
        }
        if !enabled(self.find_property(path, b"status")?) {
            return None;
        }
        let types = self.property(path, b"compatible");
        let shift = self.word_property(path, b"reg-shift", Some(0))?;
        let kind = if compatible(types, b"ns16550a")
            && self.word_property(path, b"reg-io-width", Some(1))? == 1
        {
            UartKind::Ns16550
        } else if compatible(types, b"sifive,uart0")
            && shift == 0
            && self.word_property(path, b"reg-io-width", Some(4))? == 4
        {
            UartKind::SiFive
        } else {
            return None;
        };
        let parent = parent_path(path);
        let (base, bytes) = self.mmio_range(parent, self.property(path, b"reg")?)?;
        Some(ConsoleUart {
            kind,
            base,
            bytes,
            register_shift: shift,
            interrupt: self.word_property(path, b"interrupts", None)?,
            interrupt_parent: self.interrupt_parent(path)?,
        })
    }

    /// Find a single enabled Goldfish RTC with both time registers accessible.
    pub fn goldfish_rtc(&self) -> Option<u64> {
        let mut rtc = None;
        self.mmio_nodes(|parent, node| {
            if enabled(node.status) && compatible(node.compatible, b"google,goldfish-rtc") {
                let (base, bytes) = self.mmio_range(parent, node.reg?)?;
                if base == 0 || !base.is_multiple_of(4) || bytes < 8 || rtc.replace(base).is_some()
                {
                    return None;
                }
            }
            Some(())
        })?;
        rtc
    }

    /// Locate the enabled chip-select-zero SD slot on the HiFive Unleashed's QSPI2 bus.
    pub fn unleashed_sd_controller(&self) -> Option<u64> {
        let board = self.property(b"", b"compatible");
        let bus = b"/soc/spi@10050000";
        let card = b"/soc/spi@10050000/mmc@0";
        if !compatible(board, b"sifive,hifive-unleashed-a00")
            || !compatible(self.property(bus, b"compatible"), b"sifive,spi0")
            || !compatible(self.property(card, b"compatible"), b"mmc-spi-slot")
            || !enabled(self.find_property(bus, b"status")?)
            || !enabled(self.find_property(card, b"status")?)
            || self.word_property(card, b"reg", None)? != 0
        {
            return None;
        }
        let (base, bytes) = self.mmio_range(parent_path(bus), self.property(bus, b"reg")?)?;
        (base == 0x1005_0000 && bytes >= 0x74).then_some(base)
    }

    /// Locate the enabled FU540 Ethernet controller and its on-board MDIO PHY.
    pub fn unleashed_ethernet_controller(&self) -> Option<(u64, u64)> {
        let board = self.property(b"", b"compatible");
        let controller = b"/soc/ethernet@10090000";
        let phy = b"/soc/ethernet@10090000/ethernet-phy@0";
        if !compatible(board, b"sifive,hifive-unleashed-a00")
            || !compatible(
                self.property(controller, b"compatible"),
                b"sifive,fu540-c000-gem",
            )
            || self.property(controller, b"phy-mode")? != b"gmii\0"
            || !enabled(self.find_property(controller, b"status")?)
            || !enabled(self.find_property(phy, b"status")?)
            || phandle(self.property(controller, b"phy-handle")?)?
                != phandle(self.property(phy, b"phandle")?)?
            || self.word_property(phy, b"reg", None)? != 0
        {
            return None;
        }
        let parent = parent_path(controller);
        let [address_cells, size_cells] = self.bus_reg_cells(parent)?;
        let range_bytes = (address_cells + size_cells) as usize * size_of::<u32>();
        let registers = self.property(controller, b"reg")?;
        // The firmware describes the MAC first and the TX clock selector second.
        if registers.len() != 2 * range_bytes {
            return None;
        }
        let (base, bytes) = self.mmio_range(parent, &registers[..range_bytes])?;
        (base == 0x1009_0000 && (0x100..=0x2000).contains(&bytes)).then_some((base, bytes))
    }

    /// Resolve the GEM interrupt on the PLIC already selected by the boot hart.
    pub fn unleashed_ethernet_interrupt(&self, plic: u32) -> Option<u32> {
        let controller = b"/soc/ethernet@10090000";
        if self.interrupt_parent(controller)? != plic {
            return None;
        }
        self.word_property(controller, b"interrupts", None)
    }

    /// Visit enabled VirtIO transports reachable through firmware MMIO buses.
    pub fn virtio_mmio(&self, mut visit: impl FnMut(MmioWindow) -> Option<()>) -> Option<()> {
        self.mmio_nodes(|parent, node| {
            if compatible(node.compatible, b"virtio,mmio") && enabled(node.status) {
                let (base, bytes) = self.mmio_range(parent, node.reg?)?;
                let interrupt_parent = match node.interrupt_parent {
                    Some(value) => phandle(value)?,
                    None => self.interrupt_parent(parent)?,
                };
                visit(MmioWindow {
                    base,
                    bytes,
                    interrupt: u32::from_be_bytes(node.interrupts?.try_into().ok()?),
                    interrupt_parent,
                })?;
            }
            Some(())
        })
    }

    /// Identify the PLIC and its supervisor context for the boot hart.
    pub fn plic(&self, hart: u64, preferred: Option<u32>) -> Option<Plic> {
        let cpu = self.cpu_interrupt_controller(hart)?;
        let mut controller = None;
        self.mmio_nodes(|parent, node| {
            if enabled(node.status)
                && (compatible(node.compatible, b"riscv,plic0")
                    || compatible(node.compatible, b"sifive,plic-1.0.0"))
            {
                let handle = phandle(node.phandle?)?;
                if preferred.is_some_and(|preferred| preferred != handle) {
                    return Some(());
                }
                let (base, bytes) = self.mmio_range(parent, node.reg?)?;
                let sources = u32::from_be_bytes(node.sources?.try_into().ok()?);
                let context = supervisor_context(node.interrupts_extended?, cpu)?;
                if node.interrupt_controller != Some(b"")
                    || node.interrupt_cells != Some(&1_u32.to_be_bytes())
                    || !(1..1024).contains(&sources)
                    || controller
                        .replace(Plic {
                            base,
                            bytes,
                            handle,
                            sources,
                            context,
                        })
                        .is_some()
                {
                    return None;
                }
            }
            Some(())
        })?;
        let controller = controller?;
        let mut uses = 0;
        self.walk(|_, event| {
            if let Event::Property(b"phandle", value) = event
                && phandle(value) == Some(controller.handle)
            {
                uses += 1;
            }
            Some(())
        })?;
        (uses == 1).then_some(controller)
    }

    fn cpu_interrupt_controller(&self, hart: u64) -> Option<u32> {
        const SUFFIX: &[u8] = b"/interrupt-controller";
        let (mut path, end) = self.cpu_path(hart)?;
        let controller_end = end + SUFFIX.len();
        path.get_mut(end..controller_end)?.copy_from_slice(SUFFIX);
        let controller = &path[..controller_end];
        if !compatible(self.property(controller, b"compatible"), b"riscv,cpu-intc")
            || self.property(controller, b"interrupt-controller")? != b""
            || self.word_property(controller, b"#interrupt-cells", None)? != 1
        {
            return None;
        }
        phandle(self.property(controller, b"phandle")?)
    }

    /// Identify a boot hart with 64-bit floating-point registers.
    pub fn hart_has_double_float(&self, hart: u64) -> Option<bool> {
        let (path, end) = self.cpu_path(hart)?;
        let cpu = &path[..end];
        if let Some(extensions) = self.find_property(cpu, b"riscv,isa-extensions")? {
            return Some(
                self.property(cpu, b"riscv,isa-base") == Some(b"rv64i\0")
                    && compatible(Some(extensions), b"f")
                    && compatible(Some(extensions), b"d")
                    && !compatible(Some(extensions), b"q"),
            );
        }
        let isa = string_value(self.property(cpu, b"riscv,isa")?)?;
        Some(
            isa.strip_prefix(b"rv64imafd")
                .is_some_and(|suffix| !suffix.starts_with(b"q")),
        )
    }

    /// Identify an RV64 boot hart with the standard V extension.
    pub fn hart_has_vector(&self, hart: u64) -> Option<bool> {
        let (path, end) = self.cpu_path(hart)?;
        let cpu = &path[..end];
        let extensions = self.find_property(cpu, b"riscv,isa-extensions")?;
        Some(
            self.property(cpu, b"riscv,isa-base") == Some(b"rv64i\0")
                && compatible(extensions, b"v"),
        )
    }

    fn cpu_path(&self, hart: u64) -> Option<([u8; 128], usize)> {
        let address_cells = self.cells(b"cpus", b"#address-cells", None)?;
        let mut in_cpus = false;
        let mut selected = None;
        self.walk(|depth, event| {
            match (depth, event) {
                (2, Event::Begin(name)) => in_cpus = name == b"cpus",
                (3, Event::Begin(name)) if in_cpus && name.starts_with(b"cpu@") => {
                    const PREFIX: &[u8] = b"/cpus/";
                    let mut path = [0; 128];
                    let end = PREFIX.len() + name.len();
                    path[..PREFIX.len()].copy_from_slice(PREFIX);
                    path.get_mut(PREFIX.len()..end)?.copy_from_slice(name);
                    let mut reg = self.property(&path[..end], b"reg")?;
                    let id = take_cells(&mut reg, address_cells)?;
                    if id != hart || !enabled(self.find_property(&path[..end], b"status")?) {
                        return Some(());
                    }
                    if !reg.is_empty()
                        || self.property(&path[..end], b"device_type")? != b"cpu\0"
                        || selected.replace((path, end)).is_some()
                    {
                        return None;
                    }
                }
                _ => {}
            }
            Some(())
        })?;
        selected
    }

    fn interrupt_parent(&self, mut path: &[u8]) -> Option<u32> {
        loop {
            if let Some(value) = self.find_property(path, b"interrupt-parent")? {
                return phandle(value);
            }
            if path.is_empty() {
                return None;
            }
            path = parent_path(path);
        }
    }

    fn mmio_nodes(&self, mut visit: impl FnMut(&[u8], MmioNode<'a>) -> Option<()>) -> Option<()> {
        let mut path = [0; MAX_MMIO_PATH];
        let mut nodes: [Option<MmioNode<'a>>; MAX_MMIO_DEPTH] = core::array::from_fn(|_| None);
        self.walk(|depth, event| {
            let Some(index) = depth.checked_sub(2).filter(|&index| index < nodes.len()) else {
                return Some(());
            };
            match event {
                Event::Begin(name) => {
                    let start = if index == 0 {
                        0
                    } else {
                        let Some(parent) = nodes[index - 1].as_ref() else {
                            return Some(());
                        };
                        if !enabled(parent.status)
                            || (index > 1 && !compatible(parent.compatible, b"simple-bus"))
                        {
                            return Some(());
                        }
                        parent.path_end
                    };
                    let path_end = start + 1 + name.len();
                    if name.is_empty() || name.contains(&b'/') || path_end > path.len() {
                        return Some(());
                    }
                    path[start] = b'/';
                    path[start + 1..path_end].copy_from_slice(name);
                    nodes[index] = Some(MmioNode {
                        path_end,
                        ..MmioNode::default()
                    });
                }
                Event::Property(name, value) => {
                    let Some(node) = nodes[index].as_mut() else {
                        return Some(());
                    };
                    let field = match name {
                        b"compatible" => &mut node.compatible,
                        b"status" => &mut node.status,
                        b"reg" => &mut node.reg,
                        b"interrupts" => &mut node.interrupts,
                        b"interrupts-extended" => &mut node.interrupts_extended,
                        b"interrupt-parent" => &mut node.interrupt_parent,
                        b"interrupt-controller" => &mut node.interrupt_controller,
                        b"#interrupt-cells" => &mut node.interrupt_cells,
                        b"phandle" => &mut node.phandle,
                        b"riscv,ndev" => &mut node.sources,
                        _ => return Some(()),
                    };
                    if field.replace(value).is_some() {
                        return None;
                    }
                }
                Event::End => {
                    if let Some(node) = nodes[index].take() {
                        visit(parent_path(&path[..node.path_end]), node)?;
                    }
                }
            }
            Some(())
        })
    }

    fn mmio_range(&self, mut parent: &[u8], reg: &[u8]) -> Option<(u64, u64)> {
        let mut cells = self.bus_reg_cells(parent)?;
        let (mut base, size) = single_reg_range(reg, cells)?;
        while !parent.is_empty() {
            if !enabled(self.find_property(parent, b"status")?) {
                return None;
            }
            let ancestor = parent_path(parent);
            let ancestor_cells = self.bus_reg_cells(ancestor)?;
            base = translate_mmio(
                self.property(parent, b"ranges")?,
                cells,
                ancestor_cells[0],
                base,
                size,
            )?;
            parent = ancestor;
            cells = ancestor_cells;
        }
        Some((base, size))
    }

    fn bus_reg_cells(&self, path: &[u8]) -> Option<[u32; 2]> {
        if path.is_empty() {
            return self.root_reg_cells();
        }
        Some([
            self.cells(path, b"#address-cells", None)?,
            self.cells(path, b"#size-cells", None)?,
        ])
    }

    fn resolve_path(&self, property: &'a [u8]) -> Option<&'a [u8]> {
        let path = string_value(property)?.split(|&byte| byte == b':').next()?;
        if path.starts_with(b"/") {
            return Some(path);
        }
        let alias = string_value(self.property(b"aliases", path)?)?;
        alias.starts_with(b"/").then_some(alias)
    }

    fn walk(&self, mut visit: impl FnMut(usize, Event<'a>) -> Option<()>) -> Option<()> {
        let mut structure = self.structure;
        let mut depth = 0_usize;
        let mut saw_root = false;
        loop {
            match take_word(&mut structure)? {
                BEGIN_NODE => {
                    let name = string_at(structure, 0)?;
                    structure = structure.get((name.len() + 1).checked_next_multiple_of(4)?..)?;
                    if depth == 0 {
                        if saw_root || !name.is_empty() {
                            return None;
                        }
                        saw_root = true;
                    }
                    depth += 1;
                    visit(depth, Event::Begin(name))?;
                }
                END_NODE if depth != 0 => {
                    visit(depth, Event::End)?;
                    depth -= 1;
                }
                PROPERTY if depth != 0 => {
                    let length = take_word(&mut structure)? as usize;
                    let name = take_word(&mut structure)? as usize;
                    let value = structure.get(..length)?;
                    structure = structure.get(length.checked_next_multiple_of(4)?..)?;
                    visit(
                        depth,
                        Event::Property(string_at(self.strings, name)?, value),
                    )?;
                }
                NOP => {}
                END if saw_root && depth == 0 && structure.is_empty() => return Some(()),
                _ => return None,
            }
        }
    }

    /// Check that one advertised memory bank contains the entire requested range.
    pub fn contains_ram(&self, start: u64, end: u64) -> bool {
        self.admits_ram(start, end, false)
    }

    /// Resolve the chosen archive, including a reservation for its exact extent.
    pub fn initramfs(&self) -> Option<Range<u64>> {
        let address = |name| -> Option<u64> {
            let value = self.property(b"chosen", name)?;
            if value.len() == 4 {
                Some(u64::from(u32::from_be_bytes(value.try_into().ok()?)))
            } else {
                Some(u64::from_be_bytes(value.try_into().ok()?))
            }
        };
        let start = address(b"linux,initrd-start")?;
        let end = address(b"linux,initrd-end")?;
        self.admits_ram(start, end, true).then_some(start..end)
    }

    fn admits_ram(&self, start: u64, end: u64, allow_exact_reservation: bool) -> bool {
        let Some(cells) = self.root_reg_cells() else {
            return false;
        };
        start < end
            && self.memory_contains(start, end, cells) == Some(true)
            && self.reservation_overlaps(start, end, allow_exact_reservation) == Some(false)
            && self.reserved_memory_overlaps(start, end, cells) == Some(false)
    }

    fn word_property(&self, node: &[u8], property: &[u8], default: Option<u32>) -> Option<u32> {
        match self.find_property(node, property)? {
            Some(value) => Some(u32::from_be_bytes(value.try_into().ok()?)),
            None => default,
        }
    }

    fn cells(&self, node: &[u8], property: &[u8], default: Option<u32>) -> Option<u32> {
        let cells = self.word_property(node, property, default)?;
        matches!(cells, 1 | 2).then_some(cells)
    }

    fn root_reg_cells(&self) -> Option<[u32; 2]> {
        Some([
            self.cells(b"", b"#address-cells", Some(2))?,
            self.cells(b"", b"#size-cells", Some(1))?,
        ])
    }

    fn memory_contains(&self, start: u64, end: u64, cells: [u32; 2]) -> Option<bool> {
        let mut node = None::<MemoryNode<'a>>;
        let mut covered = false;
        self.walk(|depth, event| {
            if depth != 2 {
                return Some(());
            }
            match event {
                Event::Begin(name) => {
                    if name == b"memory" || name.starts_with(b"memory@") {
                        node = Some(MemoryNode::default());
                    }
                }
                Event::Property(name, value) => {
                    if let Some(node) = node.as_mut() {
                        let field = match name {
                            b"device_type" => &mut node.device_type,
                            b"status" => &mut node.status,
                            b"reg" => &mut node.reg,
                            _ => return Some(()),
                        };
                        if field.replace(value).is_some() {
                            return None;
                        }
                    }
                }
                Event::End => {
                    if let Some(memory) = node.take()
                        && memory.device_type == Some(b"memory\0")
                        && enabled(memory.status)
                    {
                        covered |= any_reg_range(memory.reg?, cells, |base, limit| {
                            base <= start && end <= limit
                        })?;
                    }
                }
            }
            Some(())
        })?;
        Some(covered)
    }

    fn reserved_memory_overlaps(&self, start: u64, end: u64, cells: [u32; 2]) -> Option<bool> {
        let parent = b"reserved-memory";
        if !enabled(self.find_property(parent, b"status")?) {
            return Some(false);
        }
        let mut in_reserved = false;
        let mut saw_reserved = false;
        let mut reg = None;
        let mut status = None;
        let mut overlaps = false;
        self.walk(|depth, event| {
            match (depth, event) {
                (2, Event::Begin(name)) => {
                    in_reserved = name == parent;
                    saw_reserved |= in_reserved;
                }
                (3, Event::Property(b"reg", value)) if in_reserved => {
                    if reg.replace(value).is_some() {
                        return None;
                    }
                }
                (3, Event::Property(b"status", value)) if in_reserved => {
                    if status.replace(value).is_some() {
                        return None;
                    }
                }
                (3, Event::End) if in_reserved => {
                    if let Some(reg) = reg.take()
                        && enabled(status)
                    {
                        overlaps |=
                            any_reg_range(reg, cells, |base, limit| base < end && start < limit)?;
                    }
                    status = None;
                }
                _ => {}
            }
            Some(())
        })?;
        // The reserved-memory bus uses the root cell layout and no address translation.
        if saw_reserved
            && (self.property(parent, b"ranges")? != b""
                || [
                    self.cells(parent, b"#address-cells", None)?,
                    self.cells(parent, b"#size-cells", None)?,
                ] != cells)
        {
            return None;
        }
        Some(overlaps)
    }

    fn reservation_overlaps(&self, start: u64, end: u64, allow_exact: bool) -> Option<bool> {
        let mut entries = self.reservations;
        let mut overlaps = false;
        let mut exact_reservation_seen = false;
        loop {
            let base = take_cells(&mut entries, 2)?;
            let size = take_cells(&mut entries, 2)?;
            if base == 0 && size == 0 {
                return Some(overlaps);
            }
            let limit = base.checked_add(size)?;
            if size != 0 && base < end && start < limit {
                if allow_exact && base == start && limit == end && !exact_reservation_seen {
                    // U-Boot identifies the same bytes in both /chosen and the reservation map.
                    exact_reservation_seen = true;
                } else {
                    overlaps = true;
                }
            }
        }
    }
}

fn enabled(status: Option<&[u8]>) -> bool {
    status.is_none_or(|status| status == b"okay\0")
}

fn parent_path(path: &[u8]) -> &[u8] {
    &path[..path.iter().rposition(|&byte| byte == b'/').unwrap_or(0)]
}

fn translate_mmio(
    mut ranges: &[u8],
    [child_cells, size_cells]: [u32; 2],
    parent_cells: u32,
    base: u64,
    size: u64,
) -> Option<u64> {
    if ranges.is_empty() {
        address_limit(base, size, parent_cells)?;
        return Some(base);
    }
    let limit = address_limit(base, size, child_cells)?;
    let mut translated = None;
    while !ranges.is_empty() {
        let child = take_cells(&mut ranges, child_cells)?;
        let parent = take_cells(&mut ranges, parent_cells)?;
        let length = take_cells(&mut ranges, size_cells)?;
        let child_limit = address_limit(child, length, child_cells)?;
        address_limit(parent, length, parent_cells)?;
        if length != 0 && base < child_limit && child < limit {
            if base < child || limit > child_limit || translated.is_some() {
                return None;
            }
            translated = Some(parent + (base - child));
        }
    }
    translated
}

fn address_limit(base: u64, size: u64, cells: u32) -> Option<u64> {
    let limit = base.checked_add(size)?;
    (cells == 2 || limit <= 1_u64 << 32).then_some(limit)
}

fn supervisor_context(entries: &[u8], cpu: u32) -> Option<usize> {
    const SUPERVISOR_EXTERNAL: u32 = 9;
    let (entries, []) = entries.as_chunks::<8>() else {
        return None;
    };
    let mut contexts = entries.iter().enumerate().filter(|(_, entry)| {
        phandle(&entry[..4]) == Some(cpu) && word_at(*entry, 4) == Some(SUPERVISOR_EXTERNAL)
    });
    let (context, _) = contexts.next()?;
    contexts.next().is_none().then_some(context)
}

fn phandle(bytes: &[u8]) -> Option<u32> {
    let handle = u32::from_be_bytes(bytes.try_into().ok()?);
    (handle != 0 && handle != u32::MAX).then_some(handle)
}

fn compatible(value: Option<&[u8]>, expected: &[u8]) -> bool {
    value
        .and_then(|value| value.strip_suffix(b"\0"))
        .is_some_and(|value| value.split(|&byte| byte == 0).any(|kind| kind == expected))
}

fn single_reg_range(mut reg: &[u8], [address_cells, size_cells]: [u32; 2]) -> Option<(u64, u64)> {
    let base = take_cells(&mut reg, address_cells)?;
    let size = take_cells(&mut reg, size_cells)?;
    address_limit(base, size, address_cells)?;
    (reg.is_empty() && size != 0).then_some((base, size))
}

fn any_reg_range(
    mut reg: &[u8],
    [address_cells, size_cells]: [u32; 2],
    mut matches: impl FnMut(u64, u64) -> bool,
) -> Option<bool> {
    if reg.is_empty() {
        return None;
    }
    let mut matched = false;
    while !reg.is_empty() {
        let base = take_cells(&mut reg, address_cells)?;
        let size = take_cells(&mut reg, size_cells)?;
        let limit = base.checked_add(size)?;
        matched |= size != 0 && matches(base, limit);
    }
    Some(matched)
}

fn string_at(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let string = bytes.get(offset..)?;
    string.get(..string.iter().position(|&byte| byte == 0)?)
}

fn string_value(bytes: &[u8]) -> Option<&[u8]> {
    let value = bytes.strip_suffix(b"\0")?;
    (!value.contains(&0)).then_some(value)
}

fn word_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(offset..)?.first_chunk()?))
}

fn take_word(bytes: &mut &[u8]) -> Option<u32> {
    let (word, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(u32::from_be_bytes(*word))
}

fn take_cells(bytes: &mut &[u8], cells: u32) -> Option<u64> {
    let first = u64::from(take_word(bytes)?);
    match cells {
        1 => Some(first),
        2 => Some((first << 32) | u64::from(take_word(bytes)?)),
        _ => None,
    }
}
