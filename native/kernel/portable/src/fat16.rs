//! Read the optional boot input from the root of a FAT16 boot partition.

use crate::gpt::BootPartition;

const SECTOR_BYTES: usize = 512;
const DIRECTORY_ENTRY_BYTES: usize = 32;
const MAX_ROOT_ENTRIES: u64 = 512;
const BOOT_INPUT_NAME: &[u8; 11] = b"CLVINPUTTXT";
pub const BOOT_INPUT_BYTES: usize = 4096;
type Sector = [u8; SECTOR_BYTES];

pub enum Error {
    Read,
    Volume,
    Directory,
    Chain,
}

struct Volume {
    first_fat: u64,
    fat_sectors: u64,
    root: u64,
    data: u64,
    cluster_sectors: u64,
    clusters: u64,
}

impl Volume {
    fn decode(bpb: &Sector, partition_sectors: u64) -> Result<Self, Error> {
        let cluster_sectors = u64::from(bpb[13]);
        let first_fat = u64::from(half(bpb, 14));
        let root_entries = u64::from(half(bpb, 17));
        let total16 = u64::from(half(bpb, 19));
        let total32 = u64::from(word(bpb, 32));
        let fat_sectors = u64::from(half(bpb, 22));
        let entries_per_sector = (SECTOR_BYTES / DIRECTORY_ENTRY_BYTES) as u64;
        if bpb[510..] != [0x55, 0xaa]
            || half(bpb, 11) as usize != SECTOR_BYTES
            || !cluster_sectors.is_power_of_two()
            || cluster_sectors > 128
            || first_fat == 0
            || bpb[16] != 2
            || !(1..=MAX_ROOT_ENTRIES).contains(&root_entries)
            || !root_entries.is_multiple_of(entries_per_sector)
            || (total16 != 0 && total32 != 0)
            || fat_sectors == 0
        {
            return Err(Error::Volume);
        }
        let total = total16 + total32;
        let root = first_fat + 2 * fat_sectors;
        let data = root + root_entries / entries_per_sector;
        if total > partition_sectors || data >= total {
            return Err(Error::Volume);
        }
        let clusters = (total - data) / cluster_sectors;
        if !(4085..65525).contains(&clusters)
            || clusters + 2 > fat_sectors * (SECTOR_BYTES as u64 / 2)
        {
            return Err(Error::Volume);
        }
        Ok(Self {
            first_fat,
            fat_sectors,
            root,
            data,
            cluster_sectors,
            clusters,
        })
    }

    fn find_input(
        &self,
        read: &mut impl FnMut(u64) -> Result<Sector, Error>,
    ) -> Result<Option<Input>, Error> {
        let mut input = None;
        for offset in self.root..self.data {
            let sector = read(offset)?;
            for entry in sector.chunks_exact(DIRECTORY_ENTRY_BYTES) {
                if entry[0] == 0 {
                    return Ok(input);
                }
                if &entry[..11] != BOOT_INPUT_NAME || entry[11] & 0x18 != 0 {
                    continue;
                }
                let bytes = word(entry, 28) as usize;
                let first_cluster = half(entry, 26);
                if input.is_some()
                    || half(entry, 20) != 0
                    || bytes > BOOT_INPUT_BYTES
                    || (bytes == 0) != (first_cluster == 0)
                {
                    return Err(Error::Directory);
                }
                input = Some(Input {
                    first_cluster,
                    bytes,
                });
            }
        }
        Ok(input)
    }

    fn follow_cluster(
        &self,
        cluster: u16,
        read: &mut impl FnMut(u64) -> Result<Sector, Error>,
    ) -> Result<u16, Error> {
        let offset = usize::from(cluster) * 2;
        let sector = self.first_fat + (offset / SECTOR_BYTES) as u64;
        let entry = offset % SECTOR_BYTES;
        let next = half(&read(sector)?, entry);
        if next != half(&read(sector + self.fat_sectors)?, entry) {
            return Err(Error::Chain);
        }
        Ok(next)
    }

    fn read_input(
        &self,
        input: Input,
        data: &mut [u8],
        read: &mut impl FnMut(u64) -> Result<Sector, Error>,
    ) -> Result<(), Error> {
        let mut remaining = data;
        let mut cluster = input.first_cluster;
        while !remaining.is_empty() {
            if !(2..0xfff0).contains(&cluster) || u64::from(cluster) > self.clusters + 1 {
                return Err(Error::Chain);
            }
            let first = self.data + u64::from(cluster - 2) * self.cluster_sectors;
            for offset in first..first + self.cluster_sectors {
                let copy = remaining.len().min(SECTOR_BYTES);
                let (head, tail) = remaining.split_at_mut(copy);
                head.copy_from_slice(&read(offset)?[..copy]);
                remaining = tail;
                if remaining.is_empty() {
                    break;
                }
            }
            cluster = self.follow_cluster(cluster, read)?;
            if remaining.is_empty() && cluster < 0xfff8 {
                return Err(Error::Chain);
            }
        }
        Ok(())
    }
}

struct Input {
    first_cluster: u16,
    bytes: usize,
}

/// Copy the complete CLVINPUT.TXT file, checking both FAT copies for its chain.
pub fn read_boot_input(
    partition: BootPartition,
    output: &mut [u8; BOOT_INPUT_BYTES],
    mut read_sector: impl FnMut(u64) -> Option<Sector>,
) -> Result<Option<usize>, Error> {
    let mut read = |relative| {
        if relative >= partition.sectors {
            return Err(Error::Volume);
        }
        let sector = partition.start.checked_add(relative).ok_or(Error::Volume)?;
        read_sector(sector).ok_or(Error::Read)
    };
    let volume = Volume::decode(&read(0)?, partition.sectors)?;
    let Some(input) = volume.find_input(&mut read)? else {
        return Ok(None);
    };
    let bytes = input.bytes;
    volume.read_input(input, &mut output[..bytes], &mut read)?;
    Ok(Some(bytes))
}

fn half(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
