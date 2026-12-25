//! Windows: opens the disk, finds the driver behind it and sends the requests built in `frames`.
use crate::frames::{self, Address, AtaRead, BadReply, Command, Reply, Wrapping};
use crate::pages::Listed;
use crate::{find_route, nvme_routes, trusted_without_route, Driver, Failure, Found, Refusal, Route, Transport};
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const c_void, disposition: u32, flags: u32, template: *const c_void) -> isize;
    fn DeviceIoControl(handle: isize, code: u32, input: *const c_void, in_len: u32, output: *mut c_void, out_len: u32, returned: *mut u32, overlapped: *mut c_void) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid(u32, u16, u16, [u8; 8]);
#[repr(C)]
struct PropertyKey(Guid, u32);

#[link(name = "cfgmgr32")]
extern "system" {
    fn CM_Get_Device_Interface_List_SizeW(length: *mut u32, class: *const Guid, device: *const u16, flags: u32) -> u32;
    fn CM_Get_Device_Interface_ListW(class: *const Guid, device: *const u16, buffer: *mut u16, length: u32, flags: u32) -> u32;
    fn CM_Get_Device_Interface_PropertyW(path: *const u16, key: *const PropertyKey, kind: *mut u32, buffer: *mut u8, size: *mut u32, flags: u32) -> u32;
    fn CM_Locate_DevNodeW(node: *mut u32, id: *const u16, flags: u32) -> u32;
    fn CM_Get_Parent(parent: *mut u32, node: u32, flags: u32) -> u32;
    fn CM_Get_Device_IDW(node: u32, buffer: *mut u16, length: u32, flags: u32) -> u32;
    fn CM_Get_DevNode_PropertyW(node: u32, key: *const PropertyKey, kind: *mut u32, buffer: *mut u8, size: *mut u32, flags: u32) -> u32;
}

const DISKS: Guid = Guid(0x53F5_6307, 0xB6BF, 0x11D0, [0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B]);
const DEVICE: Guid = Guid(0xA45C_254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]);
const INSTANCE: PropertyKey = PropertyKey(Guid(0x78C3_4FC8, 0x104A, 0x4ACA, [0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57]), 256);
const DESCRIPTION: PropertyKey = PropertyKey(DEVICE, 2);
const SERVICE: PropertyKey = PropertyKey(DEVICE, 6);
const VERSION: PropertyKey = PropertyKey(Guid(0xA8B8_65DD, 0x2E3D, 0x4094, [0xAD, 0x97, 0xE5, 0x93, 0xA7, 0x0C, 0x75, 0xD6]), 3);
const fn pci(id: u32) -> PropertyKey {
    PropertyKey(Guid(0x3AB2_2E31, 0x8264, 0x4B4E, [0x9A, 0xF5, 0xA8, 0xD2, 0xD8, 0xE3, 0x3E, 0x62]), id)
}

const QUERY_PROPERTY: u32 = 0x002D_1400;
const DEVICE_NUMBER: u32 = 0x002D_1080;
const SCSI_ADDRESS: u32 = 0x0004_1018;
const SCSI_MINIPORT: u32 = 0x0004_D008;
const SCSI_PASS_THROUGH: u32 = 0x0004_D004;
const ATA_PASS_THROUGH: u32 = 0x0004_D02C;
const READ_WRITE: u32 = 0xC000_0000;
const ACCESS_DENIED: u32 = 5;

struct Handle(isize);
impl Handle {
    fn open(path: &str, access: u32) -> Result<Self, u32> {
        let name = wide(path);
        // SAFETY: `name` ends in a zero and outlives the call. Opening shares the disk and changes nothing.
        let handle = unsafe { CreateFileW(name.as_ptr(), access, 3, std::ptr::null(), 3, 0, std::ptr::null()) };
        if handle == -1 {
            // SAFETY: reads this thread's last error.
            Err(unsafe { GetLastError() })
        } else {
            Ok(Self(handle))
        }
    }
    fn control(&self, code: u32, input: &[u8], output: &mut [u8]) -> Result<usize, u32> {
        let mut returned = 0u32;
        // SAFETY: both buffers are valid for the lengths passed, and the call waits for the result.
        let ok = unsafe {
            DeviceIoControl(self.0, code, input.as_ptr().cast(), input.len() as u32, output.as_mut_ptr().cast(), output.len() as u32, &mut returned, std::ptr::null_mut())
        };
        // SAFETY: reads this thread's last error.
        if ok == 0 { Err(unsafe { GetLastError() }) } else { Ok(returned as usize) }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `open` and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text).encode_wide().chain([0]).collect()
}
fn u16s(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0).collect();
    String::from_utf16_lossy(&units)
}
fn word(bytes: &[u8], at: usize) -> u32 {
    bytes.get(at..at + 4).map_or(0, |part| u32::from_le_bytes([part[0], part[1], part[2], part[3]]))
}

fn listed(disk: &Handle) -> Option<Listed> {
    let mut out = vec![0u8; 4096];
    let got = disk.control(QUERY_PROPERTY, &[0u8; 12], &mut out).ok()?;
    let out = &out[..got];
    let text = |at: usize| match word(out, at) as usize {
        0 => String::new(),
        from => out.get(from..).map_or(String::new(), |rest| rest.iter().take_while(|byte| **byte != 0).map(|byte| char::from(*byte)).collect::<String>().trim().to_string()),
    };
    let (vendor, product) = (text(12), text(16));
    let model = [vendor, product].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ");
    Some(Listed { model, serial: text(24), firmware: text(20), bus: word(out, 28) })
}

fn property(node: u32, key: &PropertyKey) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; 1024];
    let (mut kind, mut size) = (0u32, buffer.len() as u32);
    // SAFETY: the buffer is valid for `size` bytes and the key is a static.
    let status = unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, buffer.as_mut_ptr(), &mut size, 0) };
    buffer.truncate(size as usize);
    (status == 0).then_some(buffer)
}
fn number(node: u32, id: u32) -> Option<u32> {
    property(node, &pci(id)).filter(|value| value.len() == 4).map(|value| word(&value, 0))
}

/// Two hexadecimal numbers after the given marks in a device's instance ID.
fn ids(instance: &str, first: &str, second: &str) -> Option<(u16, u16)> {
    let after = |mark: &str| u16::from_str_radix(instance.split_once(mark)?.1.get(..4)?, 16).ok();
    Some((after(first)?, after(second)?))
}

fn disk_node(disk: u32) -> Option<u32> {
    let mut length = 0u32;
    // SAFETY: plain out-parameter calls; the second fills the buffer sized by the first.
    let paths = unsafe {
        if CM_Get_Device_Interface_List_SizeW(&mut length, &DISKS, std::ptr::null(), 0) != 0 || length == 0 {
            return None;
        }
        let mut buffer = vec![0u16; length as usize];
        if CM_Get_Device_Interface_ListW(&DISKS, std::ptr::null(), buffer.as_mut_ptr(), length, 0) != 0 {
            return None;
        }
        buffer
    };
    for path in paths.split(|unit| *unit == 0).filter(|path| !path.is_empty()) {
        let text = String::from_utf16_lossy(path);
        let mut out = [0u8; 12];
        let Ok(handle) = Handle::open(&text, 0) else { continue };
        if handle.control(DEVICE_NUMBER, &[], &mut out).is_err() || word(&out, 4) != disk {
            continue;
        }
        let name = wide(&text);
        let mut buffer = vec![0u8; 1024];
        let (mut kind, mut size, mut node) = (0u32, buffer.len() as u32, 0u32);
        // SAFETY: valid buffer and size; the instance ID it returns ends in a zero.
        let status = unsafe { CM_Get_Device_Interface_PropertyW(name.as_ptr(), &INSTANCE, &mut kind, buffer.as_mut_ptr(), &mut size, 0) };
        if status != 0 {
            continue;
        }
        let instance = wide(&u16s(&buffer[..size as usize]));
        // SAFETY: `instance` ends in a zero.
        if unsafe { CM_Locate_DevNodeW(&mut node, instance.as_ptr(), 0) } == 0 {
            return Some(node);
        }
    }
    None
}

/// The PCIe link of the drive: speed as a generation, and lanes; now and at most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub speed: Option<u32>,
    pub width: Option<u32>,
    pub max_speed: Option<u32>,
    pub max_width: Option<u32>,
}

fn driver(disk: u32) -> (Driver, Option<Link>) {
    let mut found = Driver::default();
    let mut link = None;
    let Some(mut node) = disk_node(disk) else { return (found, None) };
    for _ in 0..8 {
        let mut parent = 0u32;
        // SAFETY: plain out-parameter call.
        if unsafe { CM_Get_Parent(&mut parent, node, 0) } != 0 {
            break;
        }
        node = parent;
        let mut buffer = vec![0u16; 512];
        // SAFETY: the buffer is valid for its length.
        if unsafe { CM_Get_Device_IDW(node, buffer.as_mut_ptr(), buffer.len() as u32, 0) } != 0 {
            break;
        }
        let end = buffer.iter().position(|unit| *unit == 0).unwrap_or(0);
        let instance = String::from_utf16_lossy(&buffer[..end]).to_ascii_uppercase();
        if found.service.is_empty() {
            let text = |key: &PropertyKey| property(node, key).map(|value| u16s(&value)).unwrap_or_default();
            found.service = text(&SERVICE);
            found.description = text(&DESCRIPTION);
            found.version = text(&VERSION);
        }
        if found.usb.is_none() && instance.starts_with("USB\\") {
            found.usb = ids(&instance, "VID_", "PID_");
        }
        if instance.starts_with("PCI\\") {
            found.pci = ids(&instance, "VEN_", "DEV_");
            // SUBSYS_ is the device ID and then the vendor ID, eight digits in one.
            found.board = instance.split_once("SUBSYS_").and_then(|(_, rest)| u32::from_str_radix(rest.get(..8)?, 16).ok()).filter(|both| *both != 0).map(|both| (both as u16, (both >> 16) as u16));
            // Class 01h subclass 04h is a RAID controller; VMD shows itself as one.
            found.hides_drive = found.usb.is_some() || (number(node, 3), number(node, 4)) == (Some(1), Some(4));
            let some = |id| number(node, id).filter(|value| *value > 0);
            let read = Link { speed: some(9), width: some(10), max_speed: some(11), max_width: some(12) };
            link = (!found.hides_drive && read.speed.is_some() && read.width.is_some()).then_some(read);
            break;
        }
    }
    (found, link)
}

struct Send<'a> {
    number: u32,
    disk: &'a Handle,
    driver: &'a Driver,
}

fn failure(error: u32) -> Failure {
    if error == ACCESS_DENIED { Failure::Denied } else { Failure::Refused }
}
fn answer(result: Result<Reply, BadReply>) -> Result<Reply, Failure> {
    result.map_err(|bad| match bad {
        BadReply::Drive { kind, code } => Failure::Drive { kind, code },
        BadReply::Driver(_) | BadReply::Malformed => Failure::Refused,
    })
}

impl Send<'_> {
    fn address(&self) -> Result<Address, Failure> {
        let mut out = [0u8; 8];
        self.disk.control(SCSI_ADDRESS, &[], &mut out).map_err(failure)?;
        Ok(Address { port: out[4], path: out[5], target: out[6], lun: out[7] })
    }
    fn miniport(&self, build: impl Fn(Address) -> Option<Vec<u8>>, parse: impl Fn(&[u8], usize) -> Result<Reply, BadReply>) -> Result<Reply, Failure> {
        let address = self.address()?;
        let request = build(address).ok_or(Failure::Refused)?;
        let port = Handle::open(&format!(r"\\.\Scsi{}:", address.port), READ_WRITE).map_err(failure)?;
        let mut out = request.clone();
        let returned = port.control(SCSI_MINIPORT, &request, &mut out).map_err(failure)?;
        answer(parse(&out, returned))
    }
    fn scsi(&self, commands: &[frames::Scsi]) -> Result<Vec<u8>, Failure> {
        let disk = Handle::open(&format!(r"\\.\PhysicalDrive{}", self.number), READ_WRITE).map_err(failure)?;
        let mut data = Vec::new();
        for command in commands {
            let request = frames::scsi_request(command).ok_or(Failure::Refused)?;
            let mut out = request.clone();
            disk.control(SCSI_PASS_THROUGH, &request, &mut out).map_err(failure)?;
            data = frames::scsi_reply(&out, command.length).map_err(|_| Failure::Refused)?;
        }
        Ok(data)
    }
    fn wrapped(&self, wrapping: Wrapping, command: Command) -> Result<Reply, Failure> {
        let commands = frames::scsi_commands(wrapping, command).ok_or(Failure::Refused)?;
        let mut data = self.scsi(&commands)?;
        data.truncate(command.length());
        Ok(Reply { data, dw0: 0 })
    }
}

impl Transport for Send<'_> {
    fn send(&mut self, route: Route, command: Command) -> Result<Reply, Failure> {
        // A namespace's page and settings are a question for the disk, never for the adapter.
        let property = match route {
            Route::AdapterQuery if !matches!(command, Command::IdentifyNamespace { .. } | Command::Feature { id: 5, .. }) => 49,
            _ => 50,
        };
        match route {
            Route::AdapterQuery | Route::DeviceQuery => {
                let request = frames::query_request(property, command).ok_or(Failure::Refused)?;
                let mut out = request.clone();
                let returned = self.disk.control(QUERY_PROPERTY, &request, &mut out).map_err(failure)?;
                answer(frames::query_reply(&out, returned, command))
            }
            Route::IntelRst if self.driver.is("iaStor") => self.miniport(|address| frames::rst_request(address, command), |out, got| frames::rst_reply(out, got, command)),
            Route::IntelVroc | Route::NvmeMiniport => {
                let raid = route == Route::IntelVroc;
                self.miniport(|address| frames::miniport_request(raid, address, command), |out, got| frames::miniport_reply(raid, out, got, command))
            }
            Route::SamsungDriver => self.wrapped(Wrapping::Samsung, command),
            Route::RealtekUsb => self.wrapped(Wrapping::Realtek, command),
            Route::AsmediaUsb => self.wrapped(Wrapping::Asmedia, command),
            Route::JmicronUsb => self.wrapped(Wrapping::Jmicron, command),
            _ => Err(Failure::Refused),
        }
    }
}

/// What was learned about a disk: the route, or why there is none. A refusal is asked again after a while.
type Known = HashMap<(u32, String), (Result<Route, Refusal>, Instant)>;
static KNOWN: OnceLock<Mutex<Known>> = OnceLock::new();
const ASK_AGAIN: Duration = Duration::from_secs(300);

fn known<T>(use_it: impl FnOnce(&mut Known) -> T) -> T {
    let mut known = KNOWN.get_or_init(Mutex::default).lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    use_it(&mut known)
}

/// The temperatures Windows reports for a disk. None for a value the drive does not report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Temperatures {
    pub current: Option<i32>,
    pub warning: Option<i32>,
    pub critical: Option<i32>,
    pub sensors: Vec<i32>,
}

/// StorageDeviceTemperatureProperty is 52. The first entry is the drive's own temperature, the others its sensors.
/// 8000h stands for a value that is not reported.
pub fn temperatures(descriptor: &[u8]) -> Option<Temperatures> {
    let value = |at: usize| descriptor.get(at..at + 2).map(|two| i32::from(i16::from_le_bytes([two[0], two[1]]))).filter(|c| (-60..=200).contains(c));
    let limit = |at: usize| value(at).filter(|c| *c > 0);
    let count = usize::from(*descriptor.get(12)?) | usize::from(*descriptor.get(13)?) << 8;
    let all: Vec<Option<i32>> = (0..count.min(16)).map(|index| value(26 + index * 16)).collect();
    let current = (*all.first()?)?;
    Some(Temperatures { current: Some(current), warning: limit(10).or_else(|| limit(28)), critical: limit(8), sensors: all.into_iter().skip(1).flatten().collect() })
}

/// One physical disk and the driver that serves it.
pub struct Drive {
    number: u32,
    handle: Handle,
    pub listed: Listed,
    pub driver: Driver,
    pub link: Option<Link>,
    found: Option<Result<Found, Refusal>>,
}

impl Drive {
    pub fn open(number: u32) -> Result<Self, Refusal> {
        let handle = Handle::open(&format!(r"\\.\PhysicalDrive{number}"), 0).map_err(|_| Refusal::NoDisk)?;
        let listed = listed(&handle).ok_or(Refusal::NoDisk)?;
        let (driver, link) = driver(number);
        Ok(Self { number, handle, listed, driver, link, found: None })
    }

    fn key(&self) -> (u32, String) {
        (self.number, format!("{}|{}", self.listed.model, self.listed.serial))
    }

    /// The route to this drive and its own Identify Controller page. Tried once, then remembered for this drive.
    pub fn found(&mut self) -> Result<&Found, Refusal> {
        if self.found.is_none() {
            let key = self.key();
            let earlier = known(|known| known.get(&key).cloned());
            let mut send = Send { number: self.number, disk: &self.handle, driver: &self.driver };
            let result = match earlier {
                Some((Err(refusal), when)) if when.elapsed() < ASK_AGAIN => Err(refusal),
                Some((Ok(route), _)) => find_route(&[route], &self.listed, &self.driver, &mut send).or_else(|_| find_route(&nvme_routes(&self.driver), &self.listed, &self.driver, &mut send)),
                _ => find_route(&nvme_routes(&self.driver), &self.listed, &self.driver, &mut send),
            };
            known(|known| known.insert(key, (result.as_ref().map(|found| found.route).map_err(Clone::clone), Instant::now())));
            self.found = Some(result);
        }
        self.found.as_ref().map_or(Err(Refusal::NoDisk), |found| found.as_ref().map_err(Clone::clone))
    }

    /// Which namespace of the drive this disk is; 1 when nothing says otherwise.
    pub fn nsid(&mut self) -> u32 {
        self.found().ok().and_then(|found| found.nsid).unwrap_or(1)
    }

    /// One read over the drive's route. Where that route is closed to this user, the health log and the namespace page
    /// still come from Windows' own query, because those prove themselves.
    pub fn read(&mut self, command: Command) -> Result<(Route, Reply), Refusal> {
        let route = match self.found() {
            Ok(found) => found.route,
            Err(refusal) => {
                if self.listed.bus != 7 {
                    let mut send = Send { number: self.number, disk: &self.handle, driver: &self.driver };
                    if let Ok(reply) = send.send(Route::DeviceQuery, command) {
                        if trusted_without_route(command, &reply.data) {
                            return Ok((Route::DeviceQuery, reply));
                        }
                    }
                }
                return Err(refusal);
            }
        };
        let mut send = Send { number: self.number, disk: &self.handle, driver: &self.driver };
        let driver = || self.driver.plain_name();
        match send.send(route, command) {
            Ok(reply) => Ok((route, reply)),
            Err(Failure::Denied) => Err(Refusal::NeedsAdministrator { driver: driver() }),
            Err(Failure::Drive { kind, code }) => Err(Refusal::DriveRefuses { kind, code }),
            Err(Failure::Refused) => Err(Refusal::DriverRefuses { driver: driver() }),
        }
    }

    /// One ATA read for a SATA drive, through Windows' ATA pass-through and then through SCSI to ATA translation.
    pub fn ata(&mut self, read: AtaRead) -> Result<(Route, Vec<u8>), Refusal> {
        let good = |sector: &[u8]| match read {
            AtaRead::Identify => crate::ata::identity(sector).is_some(),
            AtaRead::SmartData => crate::ata::attributes(sector).is_some(),
        };
        let mut denied = false;
        match Handle::open(&format!(r"\\.\PhysicalDrive{}", self.number), READ_WRITE) {
            Err(error) => denied = error == ACCESS_DENIED,
            Ok(disk) => {
                let request = frames::ata_request(read);
                let mut out = request.clone();
                if self.driver.usb.is_none() && disk.control(ATA_PASS_THROUGH, &request, &mut out).is_ok() {
                    if let Some(sector) = frames::ata_reply(&out).ok().filter(|sector| good(sector)) {
                        return Ok((Route::AtaPassThrough, sector));
                    }
                }
                let send = Send { number: self.number, disk: &self.handle, driver: &self.driver };
                if let Some(sector) = send.scsi(&[frames::sat_command(read)]).ok().filter(|sector| good(sector)) {
                    return Ok((Route::ScsiToAta, sector));
                }
            }
        }
        let driver = self.driver.plain_name();
        Err(if denied { Refusal::NeedsAdministrator { driver } } else { Refusal::DriverRefuses { driver } })
    }

    /// Temperatures from Windows' own property, which needs no administrator and works for NVMe and most SATA drives.
    pub fn temperatures(&self) -> Option<Temperatures> {
        let mut query = [0u8; 12];
        query[0] = 52;
        let mut out = [0u8; 512];
        let got = self.handle.control(QUERY_PROPERTY, &query, &mut out).ok()?;
        temperatures(&out[..got])
    }
}
