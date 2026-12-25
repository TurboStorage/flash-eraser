//! Which drivers serve each named disk, and the filter drivers on it and on its volumes. Reads the device tree, the
//! service entries and the driver files. No disk is opened and nothing is sent to a drive.
//! The drivers come from the disk's own device node: a driver loaded on the computer says nothing about one drive.

use crate::protocol::DriverTarget;
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DriverFile {
    pub service: String,
    pub file: String,
    /// From the numbers in the file's version information; empty when it could not be read.
    pub version: String,
    pub description: String,
    pub maker: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveFilters {
    pub disk: Vec<DriverFile>,
    pub volumes: Vec<DriverFile>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveDrivers {
    pub disk: u32,
    pub error: Option<String>,
    pub controller: Option<DriverFile>,
    pub disk_driver: Option<DriverFile>,
    /// None: Windows did not give the disk's driver stack.
    pub filters: Option<DriveFilters>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriversResult {
    pub drives: Vec<DriveDrivers>,
}

/// The filters among the drivers Windows stacked for one device: all but its own drivers, that of the bus below, and ACPI.
#[cfg_attr(not(windows), allow(dead_code))]
fn filters_in(stack: &[String], own: &[&str]) -> Vec<String> {
    let name = |object: &String| object.rsplit('\\').next().unwrap_or_default().to_string();
    stack
        .iter()
        .map(name)
        .filter(|service| !service.is_empty() && !own.iter().chain(&["ACPI", "pci"]).any(|known| known.eq_ignore_ascii_case(service)))
        .collect()
}

/// Where a driver's file is, from the path in its service entry. Without one it is in the usual folder.
#[cfg_attr(not(windows), allow(dead_code))]
fn driver_file(service: &str, image: &str, windows: &str) -> String {
    let image = image.trim().trim_matches('"');
    let lower = image.to_ascii_lowercase();
    if image.is_empty() {
        format!(r"{windows}\System32\drivers\{service}.sys")
    } else if let Some(front) = ["\\systemroot\\", "%systemroot%\\"].iter().find(|front| lower.starts_with(**front)) {
        format!(r"{windows}\{}", &image[front.len()..])
    } else if let Some(rest) = image.strip_prefix(r"\??\") {
        rest.to_string()
    } else if lower.starts_with("system32\\") {
        format!(r"{windows}\{image}")
    } else {
        image.to_string()
    }
}

/// VS_FIXEDFILEINFO (verrsrc.h): dwSignature FEEF04BDh at 0, dwFileVersionMS at 8, dwFileVersionLS at 12.
/// The version as text can come from a language file that updates leave alone, so the numbers are used.
#[cfg_attr(not(windows), allow(dead_code))]
fn fixed_version(info: &[u8]) -> Option<String> {
    let word = |at: usize| info.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    (word(0)? == 0xFEEF_04BD).then_some(())?;
    let (high, low) = (word(8)?, word(12)?);
    Some(format!("{}.{}.{}.{}", high >> 16, high & 0xFFFF, low >> 16, low & 0xFFFF))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);
    /// DEVPROPKEY (devpropdef.h).
    #[repr(C)]
    pub(super) struct PropertyKey(pub Guid, pub u32);

    #[link(name = "cfgmgr32")]
    extern "system" {
        fn CM_Locate_DevNodeW(node: *mut u32, id: *const u16, flags: u32) -> u32;
        fn CM_Get_Parent(parent: *mut u32, node: u32, flags: u32) -> u32;
        fn CM_Get_DevNode_PropertyW(node: u32, key: *const PropertyKey, kind: *mut u32, buffer: *mut u8, size: *mut u32, flags: u32) -> u32;
        fn CM_Get_Device_Interface_List_SizeW(length: *mut u32, class: *const Guid, device: *const u16, flags: u32) -> u32;
        fn CM_Get_Device_Interface_ListW(class: *const Guid, device: *const u16, buffer: *mut u16, length: u32, flags: u32) -> u32;
        fn CM_Get_Device_Interface_PropertyW(path: *const u16, key: *const PropertyKey, kind: *mut u32, buffer: *mut u8, size: *mut u32, flags: u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumeNameForVolumeMountPointW(mount: *const u16, name: *mut u16, length: u32) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(root: isize, key: *const u16, value: *const u16, flags: u32, kind: *mut u32, data: *mut c_void, size: *mut u32) -> i32;
    }
    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(file: *const u16, nothing: *mut u32) -> u32;
        fn GetFileVersionInfoW(file: *const u16, nothing: u32, length: u32, data: *mut c_void) -> i32;
        fn VerQueryValueW(block: *const c_void, name: *const u16, value: *mut *const c_void, length: *mut u32) -> i32;
    }

    const LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    /// RRF_RT_REG_SZ or RRF_RT_REG_EXPAND_SZ, with RRF_NOEXPAND.
    const TEXT_VALUE: u32 = 0x1000_0000 | 6;
    const DEVICE: Guid = Guid(0xA45C_254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]);
    /// DEVPKEY_Device_Service, and DEVPKEY_Device_Stack: the drivers Windows stacked for a device, top first.
    const SERVICE: PropertyKey = PropertyKey(DEVICE, 6);
    const STACK: PropertyKey = PropertyKey(Guid(0x540B_947E, 0x8B40, 0x45BC, [0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2]), 14);
    /// GUID_DEVINTERFACE_VOLUME and DEVPKEY_Device_InstanceId.
    const VOLUMES: Guid = Guid(0x53F5_630D, 0xB6BF, 0x11D0, [0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B]);
    const INSTANCE: PropertyKey = PropertyKey(Guid(0x78C3_4FC8, 0x104A, 0x4ACA, [0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57]), 256);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    fn units(bytes: &[u8]) -> Vec<u16> {
        bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect()
    }
    fn first_text(bytes: &[u8]) -> String {
        let all = units(bytes);
        let end = all.iter().position(|unit| *unit == 0).unwrap_or(all.len());
        String::from_utf16_lossy(&all[..end])
    }

    fn property(node: u32, key: &PropertyKey) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; 8192];
        let (mut kind, mut size) = (0u32, buffer.len() as u32);
        // SAFETY: the buffer is valid for `size` bytes and the key is a constant.
        let status = unsafe { CM_Get_DevNode_PropertyW(node, key, &mut kind, buffer.as_mut_ptr(), &mut size, 0) };
        buffer.truncate(size as usize);
        (status == 0).then_some(buffer)
    }

    fn locate(instance: &str) -> Option<u32> {
        let name = wide(instance);
        let mut node = 0u32;
        // SAFETY: `name` ends in a zero and outlives the call.
        (unsafe { CM_Locate_DevNodeW(&mut node, name.as_ptr(), 0) } == 0).then_some(node)
    }

    /// Volume GUID path (lower case) to its device node, for every volume present.
    fn volume_nodes() -> HashMap<String, u32> {
        let mut found = HashMap::new();
        let mut length = 0u32;
        // SAFETY: plain out-parameter call.
        if unsafe { CM_Get_Device_Interface_List_SizeW(&mut length, &VOLUMES, std::ptr::null(), 0) } != 0 || length == 0 {
            return found;
        }
        let mut paths = vec![0u16; length as usize];
        // SAFETY: the buffer is as long as the call above asked for.
        if unsafe { CM_Get_Device_Interface_ListW(&VOLUMES, std::ptr::null(), paths.as_mut_ptr(), length, 0) } != 0 {
            return found;
        }
        for path in paths.split(|unit| *unit == 0).filter(|path| !path.is_empty()) {
            let text = String::from_utf16_lossy(path);
            let mount = wide(&format!(r"{text}\"));
            let mut name = [0u16; 64];
            // SAFETY: `mount` ends in a zero and `name` is valid for the length passed.
            if unsafe { GetVolumeNameForVolumeMountPointW(mount.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
                continue;
            }
            let end = name.iter().position(|unit| *unit == 0).unwrap_or(0);
            let interface = wide(&text);
            let mut buffer = vec![0u8; 1024];
            let (mut kind, mut size) = (0u32, buffer.len() as u32);
            // SAFETY: the name ends in a zero, and the buffer is valid for `size` bytes.
            if unsafe { CM_Get_Device_Interface_PropertyW(interface.as_ptr(), &INSTANCE, &mut kind, buffer.as_mut_ptr(), &mut size, 0) } != 0 {
                continue;
            }
            if let Some(node) = locate(&first_text(&buffer[..size as usize])) {
                found.insert(String::from_utf16_lossy(&name[..end]).to_ascii_lowercase(), node);
            }
        }
        found
    }

    fn stack_of(node: u32) -> Option<Vec<String>> {
        let all = units(&property(node, &STACK)?);
        Some(all.split(|unit| *unit == 0).filter(|part| !part.is_empty()).map(String::from_utf16_lossy).collect())
    }

    /// Name, maker and version of a driver, from its file.
    fn read_file(service: &str) -> DriverFile {
        let (key, value) = (wide(&format!(r"SYSTEM\CurrentControlSet\Services\{service}")), wide("ImagePath"));
        let mut image = vec![0u8; 2048];
        let mut size = image.len() as u32;
        // SAFETY: both names end in a zero and the buffer is valid for `size` bytes.
        let status = unsafe { RegGetValueW(LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), TEXT_VALUE, std::ptr::null_mut(), image.as_mut_ptr().cast(), &mut size) };
        let image = if status == 0 { first_text(&image[..(size as usize).min(image.len())]) } else { String::new() };
        let path = driver_file(service, &image, &std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        let mut found = DriverFile { service: service.into(), file: path.rsplit('\\').next().unwrap_or_default().to_string(), ..Default::default() };
        let file = wide(&path);
        // SAFETY: the name ends in a zero, and the block is as long as Windows asked for.
        let block = unsafe {
            let length = GetFileVersionInfoSizeW(file.as_ptr(), std::ptr::null_mut());
            let mut block = vec![0u8; length as usize];
            (length > 0 && GetFileVersionInfoW(file.as_ptr(), 0, length, block.as_mut_ptr().cast()) != 0).then_some(block)
        };
        let Some(block) = block else { return found };
        // Windows counts texts in characters, and the other values in bytes.
        let ask = |name: &str, width: usize| -> Option<Vec<u8>> {
            let name = wide(name);
            let (mut at, mut length) = (std::ptr::null(), 0u32);
            // SAFETY: the block came from Windows and outlives the copy made here.
            let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), name.as_ptr(), &mut at, &mut length) } != 0 && !at.is_null();
            let bytes = length as usize * width;
            let inside = at as usize >= block.as_ptr() as usize && (at as usize).saturating_add(bytes) <= block.as_ptr() as usize + block.len();
            // SAFETY: checked to lie inside the block.
            (ok && inside).then(|| unsafe { std::slice::from_raw_parts(at.cast::<u8>(), bytes) }.to_vec())
        };
        let language = ask(r"\VarFileInfo\Translation", 1)
            .filter(|list| list.len() >= 4)
            .map_or("040904b0".into(), |list| format!("{:04x}{:04x}", u16::from_le_bytes([list[0], list[1]]), u16::from_le_bytes([list[2], list[3]])));
        let text = |what: &str| ask(&format!(r"\StringFileInfo\{language}\{what}"), 2).map(|value| first_text(&value).trim().to_string()).unwrap_or_default();
        found.description = text("FileDescription");
        found.maker = text("CompanyName");
        found.version = ask(r"\", 1).and_then(|info| fixed_version(&info)).unwrap_or_default();
        found
    }

    pub fn query(targets: &[DriverTarget]) -> DriversResult {
        let mut files: HashMap<String, DriverFile> = HashMap::new();
        let mut file = |service: &str| files.entry(service.to_string()).or_insert_with(|| read_file(service)).clone();
        let volumes = if targets.iter().any(|target| !target.volumes.is_empty()) { volume_nodes() } else { HashMap::new() };
        let drives = targets
            .iter()
            .map(|target| {
                let mut out = DriveDrivers { disk: target.disk, ..Default::default() };
                let Some(node) = locate(&target.instance) else {
                    out.error = Some("Windows has no device with the ID it listed for this disk".into());
                    return out;
                };
                let service = |node: u32| property(node, &SERVICE).map(|value| first_text(&value)).unwrap_or_default();
                let disk_service = service(node);
                let (mut at, mut controller_service) = (node, String::new());
                for _ in 0..8 {
                    let mut parent = 0u32;
                    // SAFETY: plain out-parameter call.
                    if unsafe { CM_Get_Parent(&mut parent, at, 0) } != 0 {
                        break;
                    }
                    at = parent;
                    controller_service = service(at);
                    if !controller_service.is_empty() {
                        break;
                    }
                }
                out.disk_driver = (!disk_service.is_empty()).then(|| file(&disk_service));
                out.controller = (!controller_service.is_empty()).then(|| file(&controller_service));
                out.filters = stack_of(node).map(|stack| {
                    let disk = filters_in(&stack, &[&disk_service, &controller_service]).iter().map(|name| file(name)).collect();
                    let mut names: Vec<String> = Vec::new();
                    for volume in &target.volumes {
                        let Some(volume_node) = volumes.get(&volume.to_ascii_lowercase()) else { continue };
                        for name in filters_in(&stack_of(*volume_node).unwrap_or_default(), &["volume", "volmgr"]) {
                            if !names.iter().any(|known| known.eq_ignore_ascii_case(&name)) {
                                names.push(name);
                            }
                        }
                    }
                    DriveFilters { disk, volumes: names.iter().map(|name| file(name)).collect() }
                });
                out
            })
            .collect();
        DriversResult { drives }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn property_key_layout_matches_devpropdef() {
            assert_eq!(std::mem::size_of::<Guid>(), 16);
            assert_eq!(std::mem::size_of::<PropertyKey>(), 20);
            assert_eq!(std::mem::offset_of!(PropertyKey, 1), 16);
        }
    }
}

#[cfg(windows)]
pub fn query_drivers(targets: &[DriverTarget]) -> Result<DriversResult, String> {
    Ok(win::query(targets))
}

#[cfg(not(windows))]
pub fn query_drivers(_targets: &[DriverTarget]) -> Result<DriversResult, String> {
    Err("drivers subcommand is Windows-only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_are_what_is_left_of_the_stack() {
        let stack = |names: &str| names.split(' ').map(|name| format!(r"\Driver\{name}")).collect::<Vec<_>>();
        assert_eq!(filters_in(&stack("partmgr disk EhStorClass stornvme"), &["disk", "stornvme"]), ["partmgr", "EhStorClass"]);
        assert_eq!(filters_in(&stack("volsnap volume fvevol volmgr"), &["volume", "volmgr"]), ["volsnap", "fvevol"]);
        assert!(filters_in(&stack("UASPStor ACPI USBHUB3"), &["uaspstor", "usbhub3"]).is_empty());
    }

    #[test]
    fn a_drivers_file_is_found_from_its_entry() {
        let file = |image: &str| driver_file("abc", image, r"C:\Windows");
        assert_eq!(file(""), r"C:\Windows\System32\drivers\abc.sys");
        assert_eq!(file(r"\SystemRoot\System32\drivers\x.sys"), r"C:\Windows\System32\drivers\x.sys");
        assert_eq!(file(r"%SystemRoot%\x.sys"), r"C:\Windows\x.sys");
        assert_eq!(file(r"System32\drivers\x.sys"), r"C:\Windows\System32\drivers\x.sys");
        assert_eq!(file(r"\??\D:\tool\x.sys"), r"D:\tool\x.sys");
    }

    #[test]
    fn the_version_is_read_from_the_numbers() {
        let mut info = vec![0u8; 52];
        info[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
        info[8..12].copy_from_slice(&0x000A_0000u32.to_le_bytes());
        info[12..16].copy_from_slice(&0x65F4_2884u32.to_le_bytes());
        assert_eq!(fixed_version(&info).as_deref(), Some("10.0.26100.10372"));
        assert_eq!(fixed_version(&info[..15]), None);
        info[0] = 0;
        assert_eq!(fixed_version(&info), None);
    }
}
