//! Little-endian E820-style physical memory regions from a boot loader.

pub const REGION_BYTES: usize = 24;
const AVAILABLE: u32 = 1;
const ACPI_NVS: u32 = 4;

#[derive(Clone, Copy)]
pub struct MemoryMap<'a> {
    bytes: &'a [u8],
    stride: usize,
}

struct Region {
    start: u64,
    length: u64,
    kind: u32,
}

impl Region {
    fn end(&self) -> u64 {
        // Every entry passed the range check in MemoryMap::new.
        self.start + self.length
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.length != 0 && self.start < end && start < self.end()
    }
}

impl<'a> MemoryMap<'a> {
    pub fn new(bytes: &'a [u8], stride: usize) -> Option<Self> {
        if stride < REGION_BYTES
            || !stride.is_multiple_of(8)
            || bytes.is_empty()
            || !bytes.len().is_multiple_of(stride)
        {
            return None;
        }
        let map = Self { bytes, stride };
        map.regions()
            .all(|region| region.start.checked_add(region.length).is_some())
            .then_some(map)
    }

    fn regions(&self) -> impl Iterator<Item = Region> + '_ {
        self.bytes.chunks_exact(self.stride).map(|entry| Region {
            start: u64::from_le_bytes(entry[..8].try_into().unwrap()),
            length: u64::from_le_bytes(entry[8..16].try_into().unwrap()),
            kind: u32::from_le_bytes(entry[16..20].try_into().unwrap()),
        })
    }

    pub fn overlaps_ram(&self, start: u64, end: u64) -> bool {
        start < end
            && self
                .regions()
                .any(|region| region.kind == AVAILABLE && region.overlaps(start, end))
    }

    pub fn contains_ram(&self, start: u64, end: u64) -> bool {
        self.contains_kind(start, end, AVAILABLE)
    }

    pub fn contains_acpi_nvs(&self, start: u64, end: u64) -> bool {
        self.contains_kind(start, end, ACPI_NVS)
    }

    fn contains_kind(&self, start: u64, end: u64, kind: u32) -> bool {
        start < end
            && self
                .regions()
                .any(|region| region.kind == kind && region.start <= start && end <= region.end())
            && !self
                .regions()
                .any(|region| region.kind != kind && region.overlaps(start, end))
    }

    pub fn usable_bytes(&self) -> Option<u64> {
        self.regions()
            .filter(|region| region.kind == AVAILABLE)
            .try_fold(0u64, |sum, region| sum.checked_add(region.length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(start: u64, length: u64, kind: u32) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&start.to_le_bytes());
        bytes[8..16].copy_from_slice(&length.to_le_bytes());
        bytes[16..20].copy_from_slice(&kind.to_le_bytes());
        bytes[24..].fill(0xff); // A future entry can carry extra data.
        bytes
    }

    #[test]
    fn reads_entries_with_padding_and_respects_reserved_memory() {
        let entries = [region(4096, 4096, 1), region(5120, 1024, 2)];
        let map = MemoryMap::new(entries.as_flattened(), 32).unwrap();
        assert_eq!(map.usable_bytes(), Some(4096));
        assert!(map.contains_ram(4096, 5120));
        assert!(map.contains_ram(6144, 8192));
        assert!(!map.contains_ram(4096, 8192));
        assert!(map.overlaps_ram(5120, 6144));
        assert!(!map.overlaps_ram(8192, 8192));
    }

    #[test]
    fn rejects_truncated_misaligned_and_overflowing_entries() {
        let valid = region(0, 128, 1);
        assert!(MemoryMap::new(&valid[..24], 24).is_some());
        assert!(MemoryMap::new(&valid[..23], 24).is_none());
        assert!(MemoryMap::new(&valid[..25], 25).is_none());
        assert!(MemoryMap::new(&region(u64::MAX, 1, 1), 32).is_none());
    }
}
