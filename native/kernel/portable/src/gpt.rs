//! Locate Clavenar partitions using both GPT copies on a 512-byte-sector disk.

const SECTOR_BYTES: usize = 512;
const ENTRY_BYTES: usize = 128;
const MAX_ENTRIES: usize = 128;
const MIN_HEADER_BYTES: usize = 92;
const EFI_SYSTEM_PARTITION: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const TREE_JOURNAL_PARTITION: [u8; 16] = [
    0x2e, 0x1a, 0x9b, 0xb9, 0x7e, 0xa0, 0x1c, 0x5d, 0xb6, 0xf1, 0xb4, 0x45, 0x48, 0x1d, 0x08, 0x4f,
];
const WRITABLE_TREE_PARTITION: [u8; 16] = [
    0xf4, 0x17, 0x6f, 0x59, 0x13, 0x84, 0x8a, 0x5f, 0xb0, 0x80, 0x3c, 0xb0, 0xda, 0x17, 0xdf, 0x69,
];
const SCRATCH_PARTITION: [u8; 16] = [
    0xd9, 0x32, 0x4f, 0xa1, 0xff, 0xb9, 0x33, 0x50, 0x9c, 0x46, 0xee, 0xc5, 0x29, 0xff, 0xbf, 0x02,
];
const CLAVENAR_NAME: &[u8] = b"c\0l\0a\0v\0e\0n\0a\0r\0";
const TREE_JOURNAL_NAME: &[u8] = b"c\0l\0a\0v\0e\0n\0a\0r\0-\0t\0r\0e\0e\0";
const WRITABLE_TREE_NAME: &[u8] = b"c\0l\0a\0v\0e\0n\0a\0r\0-\0t\0r\0e\0e\0-\0r\0w\0";
const SCRATCH_NAME: &[u8] = b"c\0l\0a\0v\0e\0n\0a\0r\0-\0s\0c\0r\0a\0t\0c\0h\0";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Read,
    Header,
    Table,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Partition {
    pub index: usize,
    pub start: u64,
    pub sectors: u64,
}

#[derive(Default)]
pub struct ClavenarPartitions {
    pub boot: Option<Partition>,
    pub tree_journal: Option<Partition>,
    pub writable_tree: Option<Partition>,
    pub scratch: Option<Partition>,
}

#[derive(PartialEq, Eq)]
struct Geometry {
    disk: [u8; 16],
    first_usable: u64,
    last_usable: u64,
    entries: usize,
    table_crc: u32,
}

struct Header {
    other: u64,
    table_start: u64,
    geometry: Geometry,
}

impl Header {
    fn decode(mut sector: [u8; SECTOR_BYTES], location: u64) -> Result<Self, Error> {
        let size = word(&sector, 12) as usize;
        if &sector[..8] != b"EFI PART"
            || word(&sector, 8) != 0x1_0000
            || !(MIN_HEADER_BYTES..=SECTOR_BYTES).contains(&size)
            || word(&sector, 20) != 0
            || wide(&sector, 24) != location
        {
            return Err(Error::Header);
        }
        let expected = word(&sector, 16);
        sector[16..20].fill(0);
        if !crc32(!0, &sector[..size]) != expected {
            return Err(Error::Header);
        }
        let geometry = Geometry {
            disk: sector[56..72].try_into().unwrap(),
            first_usable: wide(&sector, 40),
            last_usable: wide(&sector, 48),
            entries: word(&sector, 80) as usize,
            table_crc: word(&sector, 88),
        };
        if geometry.disk == [0; 16]
            || geometry.first_usable > geometry.last_usable
            || !(1..=MAX_ENTRIES).contains(&geometry.entries)
            || word(&sector, 84) as usize != ENTRY_BYTES
        {
            return Err(Error::Header);
        }
        Ok(Self {
            other: wide(&sector, 32),
            table_start: wide(&sector, 72),
            geometry,
        })
    }
}

/// Return the Clavenar ESP and optional tree and scratch partitions after checking both GPTs.
/// An image occupies the sectors covered by its protective MBR, even on a larger card.
pub fn clavenar_partitions(
    sectors: u64,
    mut read: impl FnMut(u64) -> Option<[u8; SECTOR_BYTES]>,
) -> Result<ClavenarPartitions, Error> {
    let mbr = read(0).ok_or(Error::Read)?;
    if mbr[510..] != [0x55, 0xaa] || mbr[450] != 0xee {
        return Ok(ClavenarPartitions::default());
    }
    let last = u64::from(word(&mbr, 458));
    if word(&mbr, 454) != 1 || !(3..sectors).contains(&last) {
        return Err(Error::Header);
    }
    let primary = Header::decode(read(1).ok_or(Error::Read)?, 1)?;
    let backup = Header::decode(read(last).ok_or(Error::Read)?, last)?;
    let geometry = &primary.geometry;
    let table_bytes = geometry.entries * ENTRY_BYTES;
    let table_sectors = table_bytes.div_ceil(SECTOR_BYTES) as u64;
    if primary.other != last
        || backup.other != 1
        || primary.geometry != backup.geometry
        || primary.table_start != 2
        || primary.table_start + table_sectors > geometry.first_usable
        || backup.table_start <= geometry.last_usable
        || backup.table_start.checked_add(table_sectors) != Some(last)
    {
        return Err(Error::Header);
    }

    let mut spans = [(0, 0); MAX_ENTRIES];
    let mut used = 0;
    let mut partitions = ClavenarPartitions::default();
    let mut checksum = !0;
    for offset in 0..table_sectors {
        let front = read(primary.table_start + offset).ok_or(Error::Read)?;
        let back = read(backup.table_start + offset).ok_or(Error::Read)?;
        let base = offset as usize * SECTOR_BYTES;
        let filled = (table_bytes - base).min(SECTOR_BYTES);
        if front[..filled] != back[..filled] {
            return Err(Error::Table);
        }
        checksum = crc32(checksum, &front[..filled]);
        for (index, entry) in front[..filled].chunks_exact(ENTRY_BYTES).enumerate() {
            if entry[..16] == [0; 16] {
                continue;
            }
            let first = wide(entry, 32);
            let last = wide(entry, 40);
            if entry[16..32] == [0; 16]
                || first < geometry.first_usable
                || last > geometry.last_usable
                || first > last
                || spans[..used]
                    .iter()
                    .any(|&(start, end)| first <= end && start <= last)
            {
                return Err(Error::Table);
            }
            spans[used] = (first, last);
            used += 1;

            let attributes = wide(entry, 48);
            let bootable = attributes & 4 != 0;
            let selected =
                if bootable && entry[..16] == EFI_SYSTEM_PARTITION && named(entry, CLAVENAR_NAME) {
                    Some(&mut partitions.boot)
                } else if entry[..16] == TREE_JOURNAL_PARTITION && named(entry, TREE_JOURNAL_NAME) {
                    Some(&mut partitions.tree_journal)
                } else if attributes == 0
                    && entry[..16] == WRITABLE_TREE_PARTITION
                    && named(entry, WRITABLE_TREE_NAME)
                {
                    Some(&mut partitions.writable_tree)
                } else if attributes == 0
                    && entry[..16] == SCRATCH_PARTITION
                    && named(entry, SCRATCH_NAME)
                {
                    Some(&mut partitions.scratch)
                } else {
                    None
                };
            if let Some(selected) = selected
                && selected
                    .replace(Partition {
                        index: base / ENTRY_BYTES + index + 1,
                        start: first,
                        sectors: last - first + 1,
                    })
                    .is_some()
            {
                return Err(Error::Table);
            }
        }
    }
    if !checksum != geometry.table_crc
        || (partitions.tree_journal.is_some() && partitions.writable_tree.is_some())
    {
        return Err(Error::Table);
    }
    Ok(partitions)
}

fn named(entry: &[u8], expected: &[u8]) -> bool {
    entry[56..]
        .strip_prefix(expected)
        .is_some_and(|tail| tail.iter().all(|&byte| byte == 0))
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn wide(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn crc32(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let polynomial = if crc & 1 == 0 { 0 } else { 0xedb8_8320 };
            crc = (crc >> 1) ^ polynomial;
        }
    }
    crc
}
