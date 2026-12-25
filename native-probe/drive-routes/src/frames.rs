//! Request buffers for every read route, and the checks on what comes back. Pure functions: nothing here opens a device.
//!
//! Only four reads can be expressed: Identify, Get Log Page (always with Retain Asynchronous Event where the route can
//! carry it), Get Features, and the two ATA reads. There is no way to build another opcode from outside this file.
//!
//! Layouts: winioctl.h and ntddscsi.h (Windows SDK 10.0.26100), the NVMe Base Specification for the command dwords, SAT-4
//! for ATA PASS-THROUGH (16), and CrystalDiskInfo (MIT, AtaSmart.h) for the drivers' own pass-through structures. The
//! place of the completion entry in the Intel RST reply was measured on driver 19.2.0.1003.

/// A read the crate can send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    IdentifyController,
    IdentifyNamespace { nsid: u32 },
    Log { id: u8, length: usize },
    /// `select`: 0 current, 2 saved, 3 supported capabilities.
    Feature { id: u8, select: u8, length: usize },
}

impl Command {
    pub fn length(self) -> usize {
        match self {
            Command::IdentifyController | Command::IdentifyNamespace { .. } => 4096,
            Command::Log { length, .. } | Command::Feature { length, .. } => length,
        }
    }
    fn valid(self) -> bool {
        match self {
            Command::IdentifyController => true,
            Command::IdentifyNamespace { nsid } => nsid != 0,
            Command::Log { length, .. } => (4..=4096).contains(&length) && length % 4 == 0,
            Command::Feature { select, length, .. } => matches!(select, 0 | 2 | 3) && length <= 4096,
        }
    }
    /// The 64-byte submission entry with no data pointers; the driver or kernel fills those in.
    pub fn submission(self) -> [u8; 64] {
        let (opcode, nsid, cdw10) = match self {
            Command::IdentifyController => (0x06, 0, 1),
            Command::IdentifyNamespace { nsid } => (0x06, nsid, 0),
            Command::Log { id, length } => (0x02, u32::MAX, ((length as u32 / 4 - 1) << 16) | RETAIN_EVENT | u32::from(id)),
            // Error Recovery (05h) is a setting of the namespace, the others here are of the controller.
            Command::Feature { id, select, .. } => (0x0A, u32::from(id == 5), u32::from(select) << 8 | u32::from(id)),
        };
        let mut entry = [0u8; 64];
        entry[0] = opcode;
        entry[4..8].copy_from_slice(&nsid.to_le_bytes());
        entry[40..44].copy_from_slice(&cdw10.to_le_bytes());
        entry
    }
}

/// Get Log Page CDW10 bit 15: the read keeps a pending event, so it changes nothing in the drive.
const RETAIN_EVENT: u32 = 1 << 15;

/// What a drive answered: the data and completion dword 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub data: Vec<u8>,
    pub dw0: u32,
}

/// Why a buffer that came back is not an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadReply {
    /// The driver reported a failure of its own.
    Driver(u32),
    /// The drive refused the command: status code type and status code.
    Drive { kind: u8, code: u8 },
    Malformed,
}

fn put32(buffer: &mut [u8], at: usize, value: u32) {
    buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn get32(buffer: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buffer.get(at..at + 4)?.try_into().ok()?))
}
fn completion(entry: &[u8]) -> Result<u32, BadReply> {
    let status = u16::from_le_bytes([entry[14], entry[15]]) >> 1;
    if status & 0x7FF != 0 {
        return Err(BadReply::Drive { kind: (status >> 8 & 7) as u8, code: status as u8 });
    }
    Ok(u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]))
}

// ---- Microsoft's storage query (IOCTL_STORAGE_QUERY_PROPERTY) ----

pub const QUERY_HEAD: usize = 48;

/// `property` is 49 (adapter) or 50 (device).
pub fn query_request(property: u32, command: Command) -> Option<Vec<u8>> {
    if !command.valid() || !matches!(property, 49 | 50) {
        return None;
    }
    let (kind, value, sub) = match command {
        Command::IdentifyController => (1, 1, 0),
        Command::IdentifyNamespace { nsid } => (1, 0, nsid),
        Command::Log { id, .. } => (2, u32::from(id), 0),
        Command::Feature { id, select, .. } => (3, u32::from(select) << 8 | u32::from(id), 0),
    };
    let length = command.length();
    let mut buffer = vec![0u8; QUERY_HEAD + length];
    put32(&mut buffer, 0, property);
    put32(&mut buffer, 8, 3);
    put32(&mut buffer, 12, kind);
    put32(&mut buffer, 16, value);
    put32(&mut buffer, 20, sub);
    put32(&mut buffer, 24, if length > 0 { 40 } else { 0 });
    put32(&mut buffer, 28, length as u32);
    if kind == 2 {
        put32(&mut buffer, 44, 1);
    }
    Some(buffer)
}

pub fn query_reply(buffer: &[u8], returned: usize, command: Command) -> Result<Reply, BadReply> {
    let buffer = &buffer[..returned.min(buffer.len())];
    let word = |at| get32(buffer, at).ok_or(BadReply::Malformed);
    if word(8)? != 3 {
        return Err(BadReply::Malformed);
    }
    let (offset, length, dw0) = (word(24)? as usize, word(28)? as usize, word(32)?);
    let wanted = command.length();
    if wanted == 0 {
        return Ok(Reply { data: Vec::new(), dw0 });
    }
    if offset < 40 || length < wanted {
        return Err(BadReply::Malformed);
    }
    let data = buffer.get(8 + offset..8 + offset + wanted).ok_or(BadReply::Malformed)?;
    Ok(Reply { data: data.to_vec(), dw0 })
}

// ---- The drivers' own pass-through, behind IOCTL_SCSI_MINIPORT on \\.\ScsiN: ----

/// Where Windows put the disk: \\.\ScsiN: and the path, target and unit behind it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address {
    pub port: u8,
    pub path: u8,
    pub target: u8,
    pub lun: u8,
}

const DATA: usize = 4096;
const SRB: usize = 28;

fn srb(buffer: &mut [u8], signature: &[u8; 8], control: u32, seconds: u32) {
    let rest = (buffer.len() - SRB) as u32;
    put32(buffer, 0, SRB as u32);
    buffer[4..12].copy_from_slice(signature);
    put32(buffer, 12, seconds);
    put32(buffer, 16, control);
    put32(buffer, 24, rest);
}

const RST_DATA: usize = 0xA4;
/// Measured: the 16-byte completion entry starts one byte after the submission entry's end at 60h.
const RST_COMPLETION: usize = 0x61;

/// Intel RST (service names starting iaStor), signature IntelNvm.
pub fn rst_request(address: Address, command: Command) -> Option<Vec<u8>> {
    if !command.valid() {
        return None;
    }
    let mut buffer = vec![0u8; RST_DATA + DATA];
    srb(&mut buffer, b"IntelNvm", 0xF000_2808, 10);
    buffer[0x1C] = 1;
    buffer[0x1D] = address.path;
    buffer[0x1E] = address.target;
    buffer[0x1F] = address.lun;
    buffer[0x20..0x60].copy_from_slice(&command.submission());
    put32(&mut buffer, 0x74, RST_DATA as u32);
    put32(&mut buffer, 0x78, DATA as u32);
    Some(buffer)
}

pub fn rst_reply(buffer: &[u8], returned: usize, command: Command) -> Result<Reply, BadReply> {
    if returned.min(buffer.len()) < RST_DATA + command.length() {
        return Err(BadReply::Malformed);
    }
    // SRB_IO_CONTROL.ReturnCode: this driver answers with the SRB status, where 1 is success.
    match get32(buffer, 20) {
        Some(0 | 1) => {}
        code => return Err(BadReply::Driver(code.unwrap_or(u32::MAX))),
    }
    let dw0 = completion(&buffer[RST_COMPLETION..RST_COMPLETION + 16])?;
    Ok(Reply { data: buffer[RST_DATA..RST_DATA + command.length()].to_vec(), dw0 })
}

const MINI_COMMAND: usize = SRB + 24;
const MINI_COMPLETION: usize = MINI_COMMAND + 64;
const MINI_DATA: usize = MINI_COMPLETION + 16 + 20;

/// The open NVMe pass-through. `NvmeMini` is Intel's own NVMe driver and the drivers built from the OFA source;
/// `NvmeRAID` is Intel VROC, which takes the drive's address in the return code field.
pub fn miniport_request(raid: bool, address: Address, command: Command) -> Option<Vec<u8>> {
    if !command.valid() {
        return None;
    }
    let mut buffer = vec![0u8; MINI_DATA + DATA];
    srb(&mut buffer, if raid { b"NvmeRAID" } else { b"NvmeMini" }, 0xE000_2000, 10);
    if raid {
        put32(&mut buffer, 20, 0x8600_0000 | u32::from(address.path) << 16 | u32::from(address.target) << 8 | u32::from(address.lun));
    }
    buffer[MINI_COMMAND..MINI_COMPLETION].copy_from_slice(&command.submission());
    put32(&mut buffer, MINI_COMPLETION + 16, 2); // drive to host
    put32(&mut buffer, MINI_COMPLETION + 24, DATA as u32);
    put32(&mut buffer, MINI_COMPLETION + 32, (MINI_DATA + DATA) as u32);
    Some(buffer)
}

pub fn miniport_reply(raid: bool, buffer: &[u8], returned: usize, command: Command) -> Result<Reply, BadReply> {
    if returned.min(buffer.len()) < MINI_DATA + command.length() {
        return Err(BadReply::Malformed);
    }
    let code = get32(buffer, 20).ok_or(BadReply::Malformed)?;
    // VROC may leave the address it was given in this field.
    if code != 0 && !(raid && (code == 1 || code >> 24 == 0x86)) {
        return Err(BadReply::Driver(code));
    }
    let dw0 = completion(&buffer[MINI_COMPLETION..MINI_COMPLETION + 16])?;
    Ok(Reply { data: buffer[MINI_DATA..MINI_DATA + command.length()].to_vec(), dw0 })
}

// ---- SCSI commands ----

/// One SCSI command: `out` is what is sent to the bridge or driver first, if anything, never to the drive's media.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scsi {
    pub cdb: Vec<u8>,
    pub out: Option<Vec<u8>>,
    pub length: usize,
}

/// Which SCSI wrapping carries an NVMe read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrapping {
    Realtek,
    Asmedia,
    Jmicron,
    /// Samsung's own NVMe driver answers a private security protocol itself.
    Samsung,
}

/// The SCSI commands for one NVMe read, in order; the last one returns the data. None when the wrapping cannot carry it.
/// Realtek, ASMedia and Samsung cannot carry Retain Asynchronous Event, so only the health log goes through them.
pub fn scsi_commands(wrapping: Wrapping, command: Command) -> Option<Vec<Scsi>> {
    if !command.valid() {
        return None;
    }
    let length = command.length();
    let entry = command.submission();
    let low = entry[40];
    let carried = matches!(command, Command::IdentifyController | Command::IdentifyNamespace { nsid: 1 } | Command::Log { id: 2, length: 512 });
    if wrapping != Wrapping::Jmicron && !carried {
        return None;
    }
    let read = |cdb: Vec<u8>| Scsi { cdb, out: None, length };
    Some(match wrapping {
        Wrapping::Realtek => {
            let mut cdb = vec![0u8; 16];
            cdb[0] = 0xE4;
            cdb[1..3].copy_from_slice(&(length as u16).to_le_bytes());
            cdb[3] = entry[0];
            cdb[4] = low;
            vec![read(cdb)]
        }
        Wrapping::Asmedia => {
            let mut cdb = vec![0u8; 16];
            cdb[0] = 0xE6;
            cdb[1] = entry[0];
            cdb[3] = low;
            cdb[6] = entry[43];
            cdb[7] = entry[42];
            vec![read(cdb)]
        }
        Wrapping::Jmicron => {
            if length == 0 {
                return None;
            }
            let mut packet = vec![0u8; 512];
            packet[..4].copy_from_slice(b"NVME");
            packet[8..72].copy_from_slice(&entry);
            let cdb = |direction: u8, bytes: usize| {
                let mut cdb = vec![0u8; 12];
                cdb[0] = 0xA1;
                cdb[1] = 0x80 | direction;
                cdb[3..6].copy_from_slice(&(bytes as u32).to_be_bytes()[1..]);
                cdb
            };
            let padded = length.div_ceil(512) * 512;
            vec![Scsi { cdb: cdb(0, 512), out: Some(packet), length: 0 }, Scsi { cdb: cdb(2, padded), out: None, length: padded }]
        }
        Wrapping::Samsung => {
            let page = if entry[0] == 0x06 { 5 } else { 6 };
            let mut packet = vec![0u8; DATA];
            packet[0] = low;
            packet[4..8].copy_from_slice(&entry[4..8]);
            // The lengths in these two commands are the driver's own fixed values, not the transfer size.
            let cdb = |opcode: u8, bytes: u32| {
                let mut cdb = vec![0u8; 16];
                cdb[0] = opcode;
                cdb[1] = 0xFE;
                cdb[3] = page;
                cdb[6..10].copy_from_slice(&bytes.to_be_bytes());
                cdb
            };
            vec![Scsi { cdb: cdb(0xB5, 64), out: Some(packet), length: 0 }, Scsi { cdb: cdb(0xA2, 256), out: None, length }]
        }
    })
}

pub const SPT_SIZE: usize = 56;
const SPT_SENSE: usize = 32;
const SPT_DATA: usize = 88;

/// SCSI_PASS_THROUGH on 64-bit Windows, with sense and data behind it.
pub fn scsi_request(scsi: &Scsi) -> Option<Vec<u8>> {
    if scsi.cdb.is_empty() || scsi.cdb.len() > 16 {
        return None;
    }
    let bytes = scsi.out.as_ref().map_or(scsi.length, Vec::len);
    let mut buffer = vec![0u8; SPT_DATA + bytes];
    buffer[0..2].copy_from_slice(&(SPT_SIZE as u16).to_le_bytes());
    buffer[6] = scsi.cdb.len() as u8;
    buffer[7] = SPT_SENSE as u8;
    buffer[8] = u8::from(scsi.out.is_none());
    put32(&mut buffer, 12, bytes as u32);
    put32(&mut buffer, 16, 10);
    buffer[24..32].copy_from_slice(&(SPT_DATA as u64).to_le_bytes());
    put32(&mut buffer, 32, SPT_SIZE as u32);
    buffer[36..36 + scsi.cdb.len()].copy_from_slice(&scsi.cdb);
    if let Some(out) = &scsi.out {
        buffer[SPT_DATA..].copy_from_slice(out);
    }
    Some(buffer)
}

pub fn scsi_reply(buffer: &[u8], length: usize) -> Result<Vec<u8>, BadReply> {
    if buffer.len() < SPT_DATA + length {
        return Err(BadReply::Malformed);
    }
    if buffer[2] != 0 {
        return Err(BadReply::Driver(u32::from(buffer[2])));
    }
    Ok(buffer[SPT_DATA..SPT_DATA + length].to_vec())
}

// ---- ATA reads ----

/// The two ATA reads: IDENTIFY DEVICE and SMART READ DATA. Both return one 512-byte sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtaRead {
    Identify,
    SmartData,
}

impl AtaRead {
    /// Features, count, LBA low, LBA mid, LBA high, device, command.
    fn registers(self) -> [u8; 7] {
        match self {
            AtaRead::Identify => [0, 1, 0, 0, 0, 0xA0, 0xEC],
            AtaRead::SmartData => [0xD0, 1, 0, 0x4F, 0xC2, 0xA0, 0xB0],
        }
    }
}

pub const ATA_SIZE: usize = 48;

/// ATA_PASS_THROUGH_EX on 64-bit Windows with the sector behind it.
pub fn ata_request(read: AtaRead) -> Vec<u8> {
    let mut buffer = vec![0u8; ATA_SIZE + 512];
    buffer[0..2].copy_from_slice(&(ATA_SIZE as u16).to_le_bytes());
    buffer[2..4].copy_from_slice(&3u16.to_le_bytes()); // drive ready, data in
    put32(&mut buffer, 8, 512);
    put32(&mut buffer, 12, 10);
    buffer[24..32].copy_from_slice(&(ATA_SIZE as u64).to_le_bytes());
    buffer[40..47].copy_from_slice(&read.registers());
    buffer
}

pub fn ata_reply(buffer: &[u8]) -> Result<Vec<u8>, BadReply> {
    let sector = buffer.get(ATA_SIZE..ATA_SIZE + 512).ok_or(BadReply::Malformed)?;
    // Status register: error bit or device fault.
    if buffer[46] & 0x21 != 0 {
        return Err(BadReply::Driver(u32::from(buffer[40])));
    }
    Ok(sector.to_vec())
}

/// ATA PASS-THROUGH (16), PIO data in, for drivers and USB bridges that translate SCSI to ATA.
pub fn sat_command(read: AtaRead) -> Scsi {
    let [features, count, low, mid, high, device, command] = read.registers();
    let cdb = vec![0x85, 0x08, 0x0E, 0, features, 0, count, 0, low, 0, mid, 0, high, device, command, 0];
    Scsi { cdb, out: None, length: 512 }
}
