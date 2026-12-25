//! IDENTIFY DEVICE and SMART READ DATA, decoded as far as the standard and common use fix them.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// 1 when the drive has no spinning parts.
    pub rotation: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub id: u8,
    pub value: u8,
    pub worst: u8,
    pub raw: u64,
}

fn swapped(sector: &[u8], words: std::ops::Range<usize>) -> Option<String> {
    let bytes: Vec<u8> = words.flat_map(|word| [sector[word * 2 + 1], sector[word * 2]]).collect();
    let text: String = bytes.iter().map(|byte| if *byte == 0 { ' ' } else { char::from(*byte) }).collect();
    text.chars().all(|c| (' '..='~').contains(&c)).then(|| text.trim().to_string())
}

/// None when the sector is not an IDENTIFY DEVICE answer.
pub fn identity(sector: &[u8]) -> Option<Identity> {
    if sector.len() != 512 || sector[1] & 0x80 != 0 {
        return None;
    }
    let model = swapped(sector, 27..47).filter(|model| !model.is_empty())?;
    // Word 255: A5h and a checksum, where the drive fills it in.
    if sector[510] == 0xA5 && sector.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
        return None;
    }
    Some(Identity { model, serial: swapped(sector, 10..20)?, firmware: swapped(sector, 23..27)?, rotation: u16::from_le_bytes([sector[434], sector[435]]) })
}

/// None when the checksum of the sector is wrong.
pub fn attributes(sector: &[u8]) -> Option<Vec<Attribute>> {
    if sector.len() != 512 || sector.iter().all(|byte| *byte == 0) || sector.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
        return None;
    }
    let row = |entry: &[u8]| {
        let mut raw = [0u8; 8];
        raw[..6].copy_from_slice(&entry[5..11]);
        Attribute { id: entry[0], value: entry[3], worst: entry[4], raw: u64::from_le_bytes(raw) }
    };
    Some(sector[2..362].chunks_exact(12).filter(|entry| entry[0] != 0).map(row).collect())
}

/// Degrees Celsius from attribute 194, else 190. The low byte of the raw value is the current reading.
pub fn temperature(attributes: &[Attribute]) -> Option<i32> {
    [194, 190].iter().find_map(|id| attributes.iter().find(|a| a.id == *id)).map(|a| (a.raw & 0xFF) as i32).filter(|c| (1..120).contains(c))
}

/// Power-on hours. Some drives keep other counters in the upper bytes of the raw value.
pub fn hours(attributes: &[Attribute]) -> Option<u64> {
    attributes.iter().find(|a| a.id == 9).map(|a| a.raw & 0xFFFF_FFFF)
}
