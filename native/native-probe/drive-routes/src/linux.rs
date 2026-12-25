//! Linux: the kernel's NVMe driver passes admin reads itself, also behind VMD. USB bridges take the same SCSI commands as
//! on Windows, through SG_IO.
use crate::frames::{self, AtaRead, Command, Reply, Wrapping};
use crate::pages::Listed;
use crate::{find_route, usb_route, Driver, Failure, Found, Refusal, Route, Transport};
use std::ffi::{c_int, c_ulong, c_void};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

const NVME_ADMIN: c_ulong = 0xC048_4E41;
const SG_IO: c_ulong = 0x2285;

/// struct nvme_passthru_cmd, linux/nvme_ioctl.h.
#[repr(C)]
#[derive(Default)]
struct Admin {
    opcode: u8,
    flags: u8,
    reserved: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    address: u64,
    metadata_length: u32,
    length: u32,
    cdw10: u32,
    rest: [u32; 5],
    timeout_ms: u32,
    result: u32,
}

/// struct sg_io_hdr, scsi/sg.h.
#[repr(C)]
struct SgHeader {
    interface: c_int,
    direction: c_int,
    cdb_length: u8,
    sense_length: u8,
    iovec_count: u16,
    transfer: u32,
    data: *mut c_void,
    cdb: *const u8,
    sense: *mut u8,
    timeout_ms: u32,
    flags: u32,
    pack_id: c_int,
    user: *mut c_void,
    status: u8,
    masked: u8,
    message: u8,
    sense_written: u8,
    host: u16,
    driver: u16,
    residual: c_int,
    duration: u32,
    info: u32,
}

fn failure() -> Failure {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(1 | 13) => Failure::Denied,
        _ => Failure::Refused,
    }
}

fn scsi(file: &File, commands: &[frames::Scsi]) -> Result<Vec<u8>, Failure> {
    let mut data = Vec::new();
    for command in commands {
        let (direction, mut buffer) = match &command.out {
            Some(out) => (-2, out.clone()),
            None => (-3, vec![0u8; command.length]),
        };
        let mut sense = [0u8; 32];
        let mut header = SgHeader {
            interface: c_int::from(b'S'),
            direction,
            cdb_length: command.cdb.len() as u8,
            sense_length: 32,
            iovec_count: 0,
            transfer: buffer.len() as u32,
            data: buffer.as_mut_ptr().cast(),
            cdb: command.cdb.as_ptr(),
            sense: sense.as_mut_ptr(),
            timeout_ms: 10_000,
            flags: 0,
            pack_id: 0,
            user: std::ptr::null_mut(),
            status: 0,
            masked: 0,
            message: 0,
            sense_written: 0,
            host: 0,
            driver: 0,
            residual: 0,
            duration: 0,
            info: 0,
        };
        // SAFETY: every pointer in the header is valid for its length until the call returns.
        if unsafe { ioctl(file.as_raw_fd(), SG_IO, &mut header) } != 0 {
            return Err(failure());
        }
        if header.status != 0 || header.host != 0 {
            return Err(Failure::Refused);
        }
        data = buffer;
    }
    Ok(data)
}

struct Send<'a>(&'a Drive);

impl Transport for Send<'_> {
    fn send(&mut self, route: Route, command: Command) -> Result<Reply, Failure> {
        let wrapping = match route {
            Route::LinuxNvme => {
                let file = File::open(&self.0.controller).map_err(|error| if error.kind() == std::io::ErrorKind::PermissionDenied { Failure::Denied } else { Failure::Refused })?;
                let entry = command.submission();
                let word = |at: usize| u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]]);
                let mut data = vec![0u8; command.length()];
                let mut admin = Admin { opcode: entry[0], nsid: word(4), address: data.as_mut_ptr() as u64, length: data.len() as u32, cdw10: word(40), timeout_ms: 10_000, ..Default::default() };
                // SAFETY: `admin` matches the kernel's structure and points at a buffer of the length it names.
                let status = unsafe { ioctl(file.as_raw_fd(), NVME_ADMIN, &mut admin) };
                return match status {
                    0 => Ok(Reply { data, dw0: admin.result }),
                    status if status > 0 => Err(Failure::Drive { kind: (status >> 8 & 7) as u8, code: status as u8 }),
                    _ => Err(failure()),
                };
            }
            Route::RealtekUsb => Wrapping::Realtek,
            Route::AsmediaUsb => Wrapping::Asmedia,
            Route::JmicronUsb => Wrapping::Jmicron,
            _ => return Err(Failure::Refused),
        };
        let commands = frames::scsi_commands(wrapping, command).ok_or(Failure::Refused)?;
        let mut data = scsi(&self.0.block()?, &commands)?;
        data.truncate(command.length());
        Ok(Reply { data, dw0: 0 })
    }
}

/// One block device: /dev/nvme0n1 or /dev/sda.
pub struct Drive {
    path: PathBuf,
    controller: PathBuf,
    pub listed: Listed,
    pub driver: Driver,
}

fn text(path: PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_default().trim().to_string()
}
fn hex(path: PathBuf) -> Option<u16> {
    u16::from_str_radix(text(path).trim_start_matches("0x"), 16).ok()
}

impl Drive {
    pub fn open(path: &str) -> Result<Self, Refusal> {
        Self::open_in(path, Path::new("/sys"))
    }

    fn open_in(path: &str, sys: &Path) -> Result<Self, Refusal> {
        let name = path.strip_prefix("/dev/").filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric())).ok_or(Refusal::NoDisk)?;
        let device = std::fs::canonicalize(sys.join("block").join(name).join("device")).map_err(|_| Refusal::NoDisk)?;
        let nvme = name.starts_with("nvme");
        let mut driver = Driver { service: if nvme { "nvme".into() } else { String::new() }, ..Default::default() };
        for folder in device.ancestors() {
            if driver.usb.is_none() {
                driver.usb = hex(folder.join("idVendor")).zip(hex(folder.join("idProduct")));
            }
            if folder.join("class").is_file() && folder.join("vendor").is_file() {
                driver.pci = hex(folder.join("vendor")).zip(hex(folder.join("device")));
                driver.board = hex(folder.join("subsystem_vendor")).zip(hex(folder.join("subsystem_device")));
                if driver.service.is_empty() {
                    driver.service = std::fs::read_link(folder.join("driver")).ok().and_then(|to| to.file_name().map(|name| name.to_string_lossy().into_owned())).unwrap_or_default();
                }
                break;
            }
        }
        let listed = Listed {
            model: text(device.join("model")),
            serial: text(device.join("serial")),
            firmware: text(device.join(if nvme { "firmware_rev" } else { "rev" })),
            bus: if nvme { 17 } else if driver.usb.is_some() { 7 } else { 11 },
        };
        let controller = Path::new("/dev").join(device.file_name().unwrap_or_default());
        Ok(Self { path: PathBuf::from(path), controller, listed, driver })
    }

    fn block(&self) -> Result<File, Failure> {
        File::open(&self.path).map_err(|error| if error.kind() == std::io::ErrorKind::PermissionDenied { Failure::Denied } else { Failure::Refused })
    }

    pub fn found(&self) -> Result<Found, Refusal> {
        let routes = if self.listed.bus == 17 { vec![Route::LinuxNvme] } else { usb_route(self.driver.usb).into_iter().collect() };
        find_route(&routes, &self.listed, &self.driver, &mut Send(self))
    }

    pub fn read(&self, command: Command) -> Result<(Route, Reply), Refusal> {
        let route = self.found()?.route;
        let driver = self.driver.plain_name();
        Send(self).send(route, command).map(|reply| (route, reply)).map_err(|failure| match failure {
            Failure::Denied => Refusal::NeedsAdministrator { driver },
            Failure::Refused => Refusal::DriverRefuses { driver },
            Failure::Drive { kind, code } => Refusal::DriveRefuses { kind, code },
        })
    }

    pub fn ata(&self, read: AtaRead) -> Result<(Route, Vec<u8>), Refusal> {
        let driver = self.driver.plain_name();
        let good = |sector: &Vec<u8>| match read {
            AtaRead::Identify => crate::ata::identity(sector).is_some(),
            AtaRead::SmartData => crate::ata::attributes(sector).is_some(),
        };
        match self.block().and_then(|file| scsi(&file, &[frames::sat_command(read)])) {
            Ok(sector) if good(&sector) => Ok((Route::ScsiToAta, sector)),
            Err(Failure::Denied) => Err(Refusal::NeedsAdministrator { driver }),
            _ => Err(Refusal::DriverRefuses { driver }),
        }
    }
}
