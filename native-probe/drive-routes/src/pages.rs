//! Is this page what was asked for, and does it belong to this drive? Some drivers answer a request with another page, or
//! with another drive's page, and report success.

/// What Windows or Linux itself says about the disk, before any NVMe read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// STORAGE_BUS_TYPE: 7 USB, 8 RAID, 11 SATA, 17 NVMe.
    pub bus: u32,
}

fn text(page: &[u8], from: usize, to: usize) -> Option<String> {
    let field = page.get(from..to)?;
    let end = field.iter().rposition(|byte| !matches!(byte, 0 | b' ')).map_or(0, |last| last + 1);
    field[..end].iter().all(|byte| (0x20..0x7F).contains(byte)).then(|| String::from_utf8_lossy(&field[..end]).trim().to_string())
}

pub fn model(page: &[u8]) -> String {
    text(page, 24, 64).unwrap_or_default()
}
pub fn serial(page: &[u8]) -> String {
    text(page, 4, 24).unwrap_or_default()
}
pub fn firmware(page: &[u8]) -> String {
    text(page, 64, 72).unwrap_or_default()
}

/// The most namespaces the drive can have, at least 1.
pub fn namespaces(controller: &[u8]) -> u32 {
    controller.get(516..520).map_or(1, |four| u32::from_le_bytes([four[0], four[1], four[2], four[3]])).max(1)
}

/// A real Identify Controller page has readable text in all three name fields and a model that starts at once. Intel RST
/// answers this request with the namespace page, which has sizes and flags in those places.
pub fn is_controller(page: &[u8]) -> bool {
    page.len() == 4096
        && page[24] > b' '
        && text(page, 24, 64).is_some()
        && text(page, 4, 24).is_some()
        && text(page, 64, 72).is_some()
}

/// A namespace in use has a size and a format whose block size is a power of two from 512 bytes up.
pub fn is_namespace(page: &[u8]) -> bool {
    if page.len() != 4096 || page[..8].iter().all(|byte| *byte == 0) {
        return false;
    }
    let format = usize::from(page[26] & 0xF | page[26] >> 1 & 0x30);
    (9..=20).contains(&page[130 + format * 4])
}

/// A health log has a temperature a running drive can have and percentages that are percentages.
pub fn is_health(log: &[u8]) -> bool {
    log.len() == 512 && (200..=450).contains(&u16::from_le_bytes([log[1], log[2]])) && log[3] <= 100 && log[4] <= 100
}

fn key(text: &str) -> String {
    text.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_uppercase()).collect()
}

/// The name without the "NVMe " some drivers put in front of it. The drive's own page never starts that way by itself:
/// when it does, the full name is the drive's.
pub fn plain_model<'a>(listed: &'a str, page_model: Option<&str>) -> &'a str {
    let listed = listed.trim();
    if page_model.is_some_and(|own| own.trim() == listed) {
        return listed;
    }
    match listed.get(..5) {
        Some(front) if front.eq_ignore_ascii_case("NVMe ") && listed.len() > 5 => listed[5..].trim(),
        _ => listed,
    }
}

/// How a page was tied to the disk that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tie {
    Serial,
    NamespaceId,
    Name,
}

/// Ties the answer to the disk by its own serial number or by the namespace identifier Windows shows in place of a serial
/// (0025_3800_1122_3344. is EUI-64 0025380011223344). A driver's pass-through takes only a port and a path, so there the
/// name alone is not enough: two drives of one model can sit behind one port.
pub fn tie(listed: &Listed, controller: &[u8], namespace: Option<&[u8]>, same_handle: bool) -> Option<Tie> {
    let wanted = key(&listed.serial);
    if wanted.len() >= 6 {
        if key(&serial(controller)) == wanted {
            return Some(Tie::Serial);
        }
        if let Some(page) = namespace.filter(|page| is_namespace(page)) {
            let hex = |range: std::ops::Range<usize>| page[range].iter().map(|byte| format!("{byte:02X}")).collect::<String>();
            let ids = [hex(120..128), hex(104..120)];
            if ids.iter().any(|id| id.bytes().any(|digit| digit != b'0') && wanted.starts_with(id.as_str())) {
                return Some(Tie::NamespaceId);
            }
        }
    }
    let own = model(controller);
    // SCSI translation cuts the name short, so the listed name may be the front part of the drive's own.
    let front = key(plain_model(&listed.model, Some(&own)));
    (same_handle && front.len() >= 4 && key(&own).starts_with(&front)).then_some(Tie::Name)
}
