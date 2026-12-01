//! VirtIO vendor capabilities in a conventional 256-byte PCI header.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

#[derive(Clone, Copy)]
pub struct Capabilities {
    pub common: Region,
    pub notify: Region,
    pub multiplier: u32,
    pub isr: Region,
    pub device: Option<Region>,
}

pub fn parse(config: &[u8; 256]) -> Option<Capabilities> {
    if config[6] & 0x10 == 0 {
        return None;
    }
    let mut next = usize::from(config[0x34]);
    let mut visited = 0u64;
    let (mut common, mut notify, mut isr, mut device) = (None, None, None, None);
    while next != 0 {
        if next < 0x40 || !next.is_multiple_of(4) {
            return None;
        }
        let bit = 1u64 << (next / 4);
        if visited & bit != 0 {
            return None;
        }
        visited |= bit;
        let base = next;
        let header = config.get(base..base + 2)?;
        next = usize::from(header[1]);
        if header[0] != 9 {
            continue;
        }
        let size = usize::from(*config.get(base + 2)?);
        let cap = config.get(base..base.checked_add(size)?)?;
        let kind = *cap.get(3)?;
        if !(1..=4).contains(&kind) {
            continue;
        }
        let region = Region {
            bar: *cap.get(4)?,
            offset: word(cap, 8)?,
            length: word(cap, 12)?,
        };
        if !memory_bar(config, region.bar) || region.length == 0 {
            continue;
        }
        match kind {
            1 if common.is_none() && region.length >= 56 && region.offset.is_multiple_of(4) => {
                common = Some(region)
            }
            2 if notify.is_none() && region.length >= 2 && region.offset.is_multiple_of(2) => {
                let multiplier = word(cap, 16)?;
                if multiplier == 0 || (multiplier >= 2 && multiplier.is_power_of_two()) {
                    notify = Some((region, multiplier));
                }
            }
            3 if isr.is_none() => isr = Some(region),
            4 if device.is_none() => device = Some(region),
            _ => {}
        }
    }
    let (notify, multiplier) = notify?;
    Some(Capabilities {
        common: common?,
        notify,
        multiplier,
        isr: isr?,
        device,
    })
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn memory_bar(config: &[u8; 256], wanted: u8) -> bool {
    let mut bar = 0u8;
    while bar < 6 {
        let value = word(config, 0x10 + usize::from(bar) * 4).unwrap();
        let kind = (value >> 1) & 3;
        if bar == wanted {
            return value & 1 == 0 && (kind == 0 || kind == 2 && bar < 5);
        }
        bar += if value & 1 == 0 && kind == 2 { 2 } else { 1 };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    fn header() -> [u8; 256] {
        let mut c = [0; 256];
        c[6] = 0x10;
        c[0x34] = 0x50;
        c[0x10] = 4;
        for (start, next, kind, size) in
            [(0x50, 0x60, 1, 16), (0x60, 0x74, 2, 20), (0x74, 0, 3, 16)]
        {
            c[start..start + 4].copy_from_slice(&[9, next, size, kind]);
            c[start + 12] = 64;
        }
        c[0x70] = 4;
        c
    }
    #[test]
    fn bounded_memory_capabilities() {
        let c = header();
        let caps = parse(&c).unwrap();
        assert_eq!(caps.multiplier, 4);
        assert!(caps.device.is_none());
        for (offset, value) in [(0x51, 0x50), (0x51, 0xfe), (0x62, 16), (0x54, 1), (0x70, 3)] {
            let mut bad = c;
            bad[offset] = value;
            assert!(parse(&bad).is_none());
        }
    }
}
