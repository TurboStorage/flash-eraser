use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PciId {
    pub vendor_id: String,
    pub device_id: String,
    pub subsystem: Option<String>,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcieLinkInfo {
    pub current_speed: Option<String>,
    pub current_width: Option<u32>,
    pub max_speed: Option<String>,
    pub max_width: Option<u32>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverInfo {
    pub service: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    pub provider: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbLinkInfo {
    pub usb_id: String,
    pub speed: Option<String>,
    pub driver: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskLinkEntry {
    pub disk_number: u32,
    pub disk_instance: String,
    pub controller_instance: Option<String>,
    pub name: Option<String>,
    pub location: Option<String>,
    pub pci: Option<PciId>,
    pub usb: Option<UsbLinkInfo>,
    pub link: PcieLinkInfo,
    pub driver: DriverInfo,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinksResult {
    pub disks: HashMap<String, DiskLinkEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MountEntry {
    pub letter: String,
    pub drive_type: u32,
    pub label: String,
    pub dos_device: String,
    #[serde(rename = "virtual")]
    pub is_virtual: bool,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MountsResult {
    pub mounts: Vec<MountEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TempSensorReading {
    pub index: u16,
    pub celsius: i16,
    pub over_threshold: bool,
    pub under_threshold: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TempResult {
    pub disk_number: u32,
    pub temperature_celsius: Option<i16>,
    pub warning_celsius: Option<i16>,
    pub critical_celsius: Option<i16>,
    pub sensors: Vec<TempSensorReading>,
}

pub fn pcie_speed_label(code: u32) -> Option<String> {
    match code {
        0 => None,
        1 => Some("2.5 GT/s (Gen1)".into()),
        2 => Some("5 GT/s (Gen2)".into()),
        3 => Some("8 GT/s (Gen3)".into()),
        4 => Some("16 GT/s (Gen4)".into()),
        5 => Some("32 GT/s (Gen5)".into()),
        6 => Some("64 GT/s (Gen6)".into()),
        other => Some(format!("code {other}")),
    }
}

pub fn parse_pci_instance_id(id: &str) -> Option<PciId> {
    let upper = id.to_ascii_uppercase();
    let rest = upper.strip_prefix("PCI\\")?;
    let mut ven = None;
    let mut dev = None;
    let mut subsys = None;
    let mut rev = None;
    let head = rest.split('\\').next().unwrap_or(rest);
    for part in head.split('&') {
        if let Some(v) = part.strip_prefix("VEN_") {
            if v.len() == 4 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                ven = Some(format!("0x{}", v.to_ascii_lowercase()));
            }
        } else if let Some(d) = part.strip_prefix("DEV_") {
            if d.len() == 4 && d.bytes().all(|b| b.is_ascii_hexdigit()) {
                dev = Some(format!("0x{}", d.to_ascii_lowercase()));
            }
        } else if let Some(s) = part.strip_prefix("SUBSYS_") {
            if s.len() == 8 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                subsys = Some(format!("0x{}", s.to_ascii_lowercase()));
            }
        } else if let Some(r) = part.strip_prefix("REV_") {
            if r.len() == 2 && r.bytes().all(|b| b.is_ascii_hexdigit()) {
                rev = Some(format!("0x{}", r.to_ascii_lowercase()));
            }
        }
    }
    Some(PciId {
        vendor_id: ven?,
        device_id: dev?,
        subsystem: subsys,
        revision: rev,
    })
}

pub fn parse_usb_vid_pid(id: &str) -> Option<String> {
    let upper = id.to_ascii_uppercase();
    let rest = upper.strip_prefix("USB\\")?;
    let head = rest.split('\\').next().unwrap_or(rest);
    let mut vid = None;
    let mut pid = None;
    for part in head.split('&') {
        if let Some(v) = part.strip_prefix("VID_") {
            if v.len() == 4 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
                vid = Some(v.to_ascii_lowercase());
            }
        } else if let Some(p) = part.strip_prefix("PID_") {
            if p.len() == 4 && p.bytes().all(|b| b.is_ascii_hexdigit()) {
                pid = Some(p.to_ascii_lowercase());
            }
        }
    }
    Some(format!("{}:{}", vid?, pid?))
}

/// Pure classifier ported from MapIO `classify_mount` (QueryDosDeviceW target + volume label).
/// Returns `(is_virtual, kind, detail)`.
pub fn classify_mount_strings(dos_device: &str, label: &str) -> (bool, String, String) {
    let dev = dos_device.to_ascii_lowercase();
    let low = label.to_ascii_lowercase();
    if dev.contains("imdisk") {
        return (true, "ramdisk".into(), "RAM Disk (ImDisk)".into());
    }
    if dev.contains("ramdisk") || low.contains("ramdisk") || low.contains("ram disk") {
        return (true, "ramdisk".into(), "RAM Disk".into());
    }
    if [
        "google drive",
        "onedrive",
        "dropbox",
        "icloud",
        "pcloud",
        "box drive",
        "nextcloud",
    ]
    .iter()
    .any(|k| low.contains(k))
    {
        return (true, "cloud".into(), "Cloud / Virtual".into());
    }
    if dev.starts_with("\\??\\") {
        return (true, "subst".into(), "SUBST / Virtual".into());
    }
    if !dev.is_empty() && !dev.starts_with("\\device\\harddiskvolume") {
        return (true, "virtual".into(), "Virtual mount".into());
    }
    (false, "physical".into(), String::new())
}

/// Parse `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` (24-byte header + N * 16-byte `STORAGE_TEMPERATURE_INFO`).
/// Returns `(primary_celsius, warning_celsius, critical_celsius, sensors)`.
pub fn parse_temp_descriptor(out: &[u8]) -> Option<(Option<i16>, Option<i16>, Option<i16>, Vec<TempSensorReading>)> {
    const FIRST_INFO: usize = 24;
    const INFO_SIZE: usize = 16;
    if out.len() < FIRST_INFO {
        return None;
    }
    let crit_raw = i16::from_le_bytes([out[8], out[9]]);
    let warn_raw = i16::from_le_bytes([out[10], out[11]]);
    // The warning limit is also the first entry's own upper limit, which some drivers fill in alone.
    let first_limit = out.get(FIRST_INFO + 4..FIRST_INFO + 6).map(|b| i16::from_le_bytes([b[0], b[1]]));
    let warning_celsius = [Some(warn_raw), first_limit].into_iter().flatten().find(|c| *c > 0 && *c < 200);
    let critical_celsius = (crit_raw > 0 && crit_raw < 200).then_some(crit_raw);

    let count = u16::from_le_bytes([out[12], out[13]]) as usize;
    let mut sensors = Vec::new();
    let mut primary = None;
    for i in 0..count.min(16) {
        let off = FIRST_INFO + i * INFO_SIZE;
        if off + INFO_SIZE > out.len() {
            break;
        }
        let index = u16::from_le_bytes([out[off], out[off + 1]]);
        let temp = i16::from_le_bytes([out[off + 2], out[off + 3]]);
        // OverThreshold and UnderThreshold are limits in Celsius; 8000h means the drive has none.
        let limit = |at: usize| Some(i16::from_le_bytes([out[at], out[at + 1]])).filter(|c| (-60..200).contains(c));
        let over_threshold = limit(off + 4).is_some_and(|c| temp >= c);
        let under_threshold = limit(off + 6).is_some_and(|c| temp <= c);
        if temp > -50 && temp < 150 {
            if primary.is_none() && temp > 0 {
                primary = Some(temp);
            }
            sensors.push(TempSensorReading {
                index,
                celsius: temp,
                over_threshold,
                under_threshold,
            });
        }
    }
    if primary.is_none() && sensors.is_empty() {
        return None;
    }
    Some((primary, warning_celsius, critical_celsius, sensors))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use windows::core::{GUID, HSTRING, PCWSTR};
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Get_Device_IDW, CM_Get_Parent, CR_SUCCESS, DIGCF_DEVICEINTERFACE,
        DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Devices::Properties::{
        DEVPKEY_Device_Address, DEVPKEY_Device_DeviceDesc, DEVPKEY_Device_DriverDesc,
        DEVPKEY_Device_DriverProvider, DEVPKEY_Device_DriverVersion, DEVPKEY_Device_FriendlyName,
        DEVPKEY_Device_LocationInfo, DEVPKEY_Device_Service, DEVPKEY_NAME, DEVPROPKEY, DEVPROPTYPE,
    };
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING, QueryDosDeviceW,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;

    pub fn open_dev(path: &str, access: u32) -> Option<HANDLE> {
        let hpath = HSTRING::from(path);
        let h = unsafe {
            CreateFileW(
                &hpath,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .ok()?;
        if h.is_invalid() {
            None
        } else {
            Some(h)
        }
    }

    pub fn ioctl(h: HANDLE, code: u32, in_buf: &[u8], out_buf: &mut [u8]) -> Option<usize> {
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                code,
                if in_buf.is_empty() {
                    None
                } else {
                    Some(in_buf.as_ptr() as *const c_void)
                },
                in_buf.len() as u32,
                if out_buf.is_empty() {
                    None
                } else {
                    Some(out_buf.as_mut_ptr() as *mut c_void)
                },
                out_buf.len() as u32,
                Some(&mut ret),
                None,
            )
        }
        .is_ok();
        if ok {
            Some(ret as usize)
        } else {
            None
        }
    }

    fn rd_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn prop_u32(dev_inst: u32, key: &DEVPROPKEY) -> Option<u32> {
        let mut ptype = DEVPROPTYPE(0);
        let mut val = [0u8; 8];
        let mut len = val.len() as u32;
        let rc = unsafe {
            CM_Get_DevNode_PropertyW(dev_inst, key, &mut ptype, Some(val.as_mut_ptr()), &mut len, 0)
        };
        if rc == CR_SUCCESS && len >= 4 {
            Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]))
        } else {
            None
        }
    }

    fn prop_str(dev_inst: u32, key: &DEVPROPKEY) -> Option<String> {
        let mut ptype = DEVPROPTYPE(0);
        let mut len = 0u32;
        let _ = unsafe { CM_Get_DevNode_PropertyW(dev_inst, key, &mut ptype, None, &mut len, 0) };
        if len < 2 || len > 4096 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let rc = unsafe {
            CM_Get_DevNode_PropertyW(dev_inst, key, &mut ptype, Some(buf.as_mut_ptr()), &mut len, 0)
        };
        if rc != CR_SUCCESS {
            return None;
        }
        let words: Vec<u16> = buf[..len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&w| w != 0)
            .collect();
        let s = String::from_utf16_lossy(&words).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    }

    fn dev_id(dev_inst: u32) -> String {
        let mut buf = [0u16; 512];
        if unsafe { CM_Get_Device_IDW(dev_inst, &mut buf, 0) } != CR_SUCCESS {
            return String::new();
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn query_usb_hub_speed(hub_instance_id: &str, port: u32, ctx: &str) -> Option<String> {
        if hub_instance_id.is_empty() || port == 0 {
            return None;
        }
        const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX: u32 = 0x0022_0448;
        const IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2: u32 = 0x0022_045C;
        let path = format!(
            "\\\\?\\{}#{{f18a0e88-c30c-11d0-8815-00a0c906bed8}}",
            hub_instance_id.replace('\\', "#")
        );
        let h = open_dev(&path, GENERIC_WRITE.0).or_else(|| open_dev(&path, 0))?;

        let mut v2_in = [0u8; 16];
        v2_in[0..4].copy_from_slice(&port.to_le_bytes());
        v2_in[4..8].copy_from_slice(&16u32.to_le_bytes());
        v2_in[8..12].copy_from_slice(&0x07u32.to_le_bytes());
        let mut v2_out = v2_in;
        let ok_v2 = ioctl(h, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2, &v2_in, &mut v2_out)
            .filter(|&n| n >= 16)
            .is_some();

        let mut ex_in = [0u8; 64];
        ex_in[0..4].copy_from_slice(&port.to_le_bytes());
        let mut ex_out = ex_in;
        let ok_ex = ioctl(h, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, &ex_in, &mut ex_out)
            .filter(|&n| n >= 24)
            .is_some();
        unsafe {
            let _ = CloseHandle(h);
        }

        let flags = if ok_v2 { rd_u32(&v2_out, 12) } else { 0 };
        let ss_cap = (flags & 1) != 0;
        let ss_op = (flags & 2) != 0;
        let ssp_cap = (flags & 4) != 0;
        let ssp_op = (flags & 8) != 0;

        if ssp_op {
            if ctx.contains("20g") || ctx.contains("2x2") {
                return Some("USB 20 Gbps".into());
            }
            return Some("USB 10 Gbps".into());
        }
        if ss_op || (ok_ex && ex_out[23] == 3) {
            return Some(if ssp_cap {
                "USB 5 Gbps (max 10 Gbps)".into()
            } else {
                "USB 5 Gbps".into()
            });
        }
        if ok_ex {
            let base = match ex_out[23] {
                2 => "USB 480 Mbps",
                1 => "USB 12 Mbps",
                0 => "USB 1.5 Mbps",
                _ => return None,
            };
            if ssp_cap {
                return Some(format!("{base} (max 10 Gbps)"));
            }
            if ss_cap {
                return Some(format!("{base} (max 5 Gbps)"));
            }
            return Some(base.into());
        }
        None
    }

    pub fn query_links(filter_disk: Option<u32>) -> Result<LinksResult, String> {
        const PCI_FMTID: GUID = GUID::from_u128(0x3ab22e31_8264_4b4e_9af5_a8d2d8e33e62);
        // Numbers from pciprop.h. 7 and 8 are the payload sizes, not the link.
        const DEVPKEY_PCI_MAX_LINK_SPEED: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_FMTID, pid: 11 };
        const DEVPKEY_PCI_MAX_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_FMTID, pid: 12 };
        const DEVPKEY_PCI_CURRENT_LINK_SPEED: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_FMTID, pid: 9 };
        const DEVPKEY_PCI_CURRENT_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_FMTID, pid: 10 };
        const GUID_DEVINTERFACE_DISK: GUID = GUID::from_u128(0x53f56307_b6bf_11d0_94f2_00a0c91efb8b);

        let mut disks = HashMap::new();
        let h_dev = unsafe {
            SetupDiGetClassDevsW(
                Some(&GUID_DEVINTERFACE_DISK),
                None,
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }
        .map_err(|e| format!("SetupDiGetClassDevsW failed: {e}"))?;

        let mut idx = 0u32;
        loop {
            let mut if_data = SP_DEVICE_INTERFACE_DATA {
                cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            if unsafe { SetupDiEnumDeviceInterfaces(h_dev, None, &GUID_DEVINTERFACE_DISK, idx, &mut if_data) }.is_err() {
                break;
            }
            idx += 1;

            let mut needed = 0u32;
            let _ = unsafe { SetupDiGetDeviceInterfaceDetailW(h_dev, &if_data, None, 0, Some(&mut needed), None) };
            if needed < 8 || needed > 8192 {
                continue;
            }
            let mut detail_buf = vec![0u8; needed as usize];
            detail_buf[0..4].copy_from_slice(&(if cfg!(target_pointer_width = "64") { 8u32 } else { 6u32 }).to_le_bytes());
            let mut dev_info = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    h_dev,
                    &if_data,
                    Some(detail_buf.as_mut_ptr() as *mut _),
                    needed,
                    None,
                    Some(&mut dev_info),
                )
            }
            .is_err()
            {
                continue;
            }

            let path_w: Vec<u16> = detail_buf[4..needed as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&w| w != 0)
                .collect();
            let path = String::from_utf16_lossy(&path_w);
            let Some(h) = open_dev(&path, 0) else { continue };
            let mut num_buf = [0u8; 12];
            let disk_num = ioctl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut num_buf).map(|_| rd_u32(&num_buf, 4));
            unsafe {
                let _ = CloseHandle(h);
            }
            let Some(n) = disk_num else { continue };
            if let Some(want) = filter_disk {
                if n != want {
                    continue;
                }
            }

            let disk_instance = dev_id(dev_info.DevInst);
            let mut ancestors = Vec::new();
            let mut cur = dev_info.DevInst;
            for _ in 0..6 {
                let mut parent = 0u32;
                if unsafe { CM_Get_Parent(&mut parent, cur, 0) } != CR_SUCCESS || parent == 0 {
                    break;
                }
                let id = dev_id(parent);
                ancestors.push((parent, id));
                cur = parent;
            }

            let direct_parent = ancestors.first().cloned();
            let controller_node = ancestors
                .iter()
                .find(|(_, id)| {
                    let up = id.to_ascii_uppercase();
                    up.starts_with("PCI\\") || up.starts_with("USB\\")
                })
                .or(direct_parent.as_ref());

            let usb_node = ancestors.iter().find(|(_, id)| parse_usb_vid_pid(id).is_some());
            let pci_node = ancestors.iter().find(|(_, id)| parse_pci_instance_id(id).is_some());

            let (ctrl_inst, ctrl_id) = match controller_node {
                Some((inst, id)) => (*inst, Some(id.clone())),
                None => (0, None),
            };
            let parent_inst = direct_parent.as_ref().map(|(i, _)| *i).unwrap_or(0);
            let prop_node = if ctrl_inst != 0 { ctrl_inst } else { parent_inst };

            let svc = prop_str(prop_node, &DEVPKEY_Device_Service)
                .or_else(|| if parent_inst != 0 { prop_str(parent_inst, &DEVPKEY_Device_Service) } else { None });
            let svc_l = svc.as_deref().unwrap_or("").to_ascii_lowercase();

            let p_for_pci = if usb_node.is_none() { pci_node.map(|(i, _)| *i).unwrap_or(prop_node) } else { 0 };
            let cur_s = if p_for_pci != 0 { prop_u32(p_for_pci, &DEVPKEY_PCI_CURRENT_LINK_SPEED).filter(|&v| v > 0) } else { None };
            let cur_w = if p_for_pci != 0 { prop_u32(p_for_pci, &DEVPKEY_PCI_CURRENT_LINK_WIDTH).filter(|&v| v > 0) } else { None };
            let max_s = if p_for_pci != 0 { prop_u32(p_for_pci, &DEVPKEY_PCI_MAX_LINK_SPEED).filter(|&v| v > 0) } else { None };
            let max_w = if p_for_pci != 0 { prop_u32(p_for_pci, &DEVPKEY_PCI_MAX_LINK_WIDTH).filter(|&v| v > 0) } else { None };

            let gp_id = ancestors.get(1).map(|(_, id)| id.as_str()).unwrap_or("");
            let port = if parent_inst != 0 { prop_u32(parent_inst, &DEVPKEY_Device_Address).unwrap_or(0) } else { 0 };
            let mut ctx_parts = Vec::new();
            for (inst, _) in ancestors.iter().take(3) {
                if let Some(s) = prop_str(*inst, &DEVPKEY_Device_FriendlyName) { ctx_parts.push(s); }
                if let Some(s) = prop_str(*inst, &DEVPKEY_Device_DeviceDesc) { ctx_parts.push(s); }
            }
            let ctx = ctx_parts.join(" ").to_ascii_lowercase();

            let is_tb = ctx.contains("thunderbolt") || ctx.contains("usb4") || svc_l.contains("nhi");
            let summary = if let (Some(cs), Some(cw)) = (cur_s, cur_w) {
                let cur = format!("PCIe {cs}.0 x{cw}");
                if let (Some(ms), Some(mw)) = (max_s, max_w) {
                    if cs < ms || cw < mw {
                        Some(format!("{cur} (max {ms}.0 x{mw})"))
                    } else if is_tb {
                        Some(format!("Thunderbolt / {cur}"))
                    } else {
                        Some(cur)
                    }
                } else {
                    Some(cur)
                }
            } else if is_tb {
                if ctx.contains("usb4") { Some("USB4 (40 Gbps)".into()) } else { Some("Thunderbolt".into()) }
            } else if svc_l == "uaspstor" || svc_l == "usbstor" || ctx.contains("usb") || usb_node.is_some() {
                if let Some(usb_spd) = query_usb_hub_speed(gp_id, port, &ctx) {
                    Some(usb_spd)
                } else if ctx.contains("20g") || ctx.contains("3.2 gen 2x2") {
                    Some("USB 20 Gbps".into())
                } else if ctx.contains("10g") || ctx.contains("3.2") || ctx.contains("3.1") {
                    Some("USB 10 Gbps".into())
                } else if ctx.contains("3.0") || ctx.contains("superspeed") || ctx.contains("xhci") {
                    Some("USB 5 Gbps".into())
                } else {
                    Some("USB".into())
                }
            } else if svc_l == "storahci" || svc_l.starts_with("iastor") || svc_l.contains("sata") {
                Some("SATA".into())
            } else if svc_l == "vhdmp" {
                Some("Virtual Disk".into())
            } else {
                None
            };

            let usb = usb_node.and_then(|(u_inst, u_id)| {
                let uid = parse_usb_vid_pid(u_id)?;
                Some(UsbLinkInfo {
                    usb_id: uid,
                    speed: if summary.as_deref().unwrap_or("").starts_with("USB") {
                        summary.clone()
                    } else {
                        None
                    },
                    driver: prop_str(*u_inst, &DEVPKEY_Device_Service),
                })
            });

            let pci = pci_node.and_then(|(_, id)| parse_pci_instance_id(id));

            let protocol = if svc_l == "stornvme" || svc_l == "nvmedisk" || svc_l.contains("nvme") {
                Some(format!("NVMe ({})", svc.as_deref().unwrap_or("")))
            } else if svc_l == "storahci" {
                Some("AHCI (storahci)".into())
            } else if svc_l.starts_with("iastor") {
                Some(format!("AHCI/RAID ({})", svc.as_deref().unwrap_or("")))
            } else if svc_l == "uaspstor" {
                Some("USB UASP".into())
            } else if svc_l == "usbstor" {
                Some("USB Mass Storage".into())
            } else if svc_l == "vhdmp" {
                Some("VHDX / Virtual".into())
            } else {
                svc.clone()
            };

            disks.insert(
                n.to_string(),
                DiskLinkEntry {
                    disk_number: n,
                    disk_instance,
                    controller_instance: ctrl_id,
                    name: if prop_node != 0 {
                        prop_str(prop_node, &DEVPKEY_NAME)
                            .or_else(|| prop_str(prop_node, &DEVPKEY_Device_FriendlyName))
                    } else {
                        None
                    },
                    location: if prop_node != 0 {
                        prop_str(prop_node, &DEVPKEY_Device_LocationInfo)
                    } else {
                        None
                    },
                    pci,
                    usb,
                    link: PcieLinkInfo {
                        current_speed: cur_s.and_then(pcie_speed_label),
                        current_width: cur_w,
                        max_speed: max_s.and_then(pcie_speed_label),
                        max_width: max_w,
                        summary,
                    },
                    driver: DriverInfo {
                        service: svc,
                        description: if prop_node != 0 { prop_str(prop_node, &DEVPKEY_Device_DriverDesc) } else { None },
                        version: if prop_node != 0 { prop_str(prop_node, &DEVPKEY_Device_DriverVersion) } else { None },
                        provider: if prop_node != 0 { prop_str(prop_node, &DEVPKEY_Device_DriverProvider) } else { None },
                    },
                    protocol,
                },
            );
        }

        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(h_dev);
        }
        Ok(LinksResult { disks })
    }

    pub fn query_mounts() -> Result<MountsResult, String> {
        let mask = unsafe { GetLogicalDrives() };
        let mut mounts = Vec::new();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root = HSTRING::from(format!("{letter}:\\"));
            let drive_type = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
            if drive_type != 2 && drive_type != 3 && drive_type != 4 && drive_type != 6 {
                continue;
            }
            let mut label_buf = [0u16; 256];
            let _ = unsafe {
                GetVolumeInformationW(
                    PCWSTR(root.as_ptr()),
                    Some(&mut label_buf),
                    None,
                    None,
                    None,
                    None,
                )
            };
            let lend = label_buf.iter().position(|&c| c == 0).unwrap_or(0);
            let label = String::from_utf16_lossy(&label_buf[..lend]);

            let dev_name = HSTRING::from(format!("{letter}:"));
            let mut dos_buf = [0u16; 512];
            let n = unsafe { QueryDosDeviceW(PCWSTR(dev_name.as_ptr()), Some(&mut dos_buf)) } as usize;
            let dos_device = if n > 0 {
                let end = dos_buf.iter().position(|&c| c == 0).unwrap_or(n);
                String::from_utf16_lossy(&dos_buf[..end])
            } else {
                String::new()
            };
            let (is_virtual, kind, detail) = classify_mount_strings(&dos_device, &label);
            mounts.push(MountEntry {
                letter: format!("{letter}:"),
                drive_type,
                label,
                dos_device,
                is_virtual,
                kind,
                detail,
            });
        }
        Ok(MountsResult { mounts })
    }

    pub fn query_temp(disk: u32) -> Result<TempResult, String> {
        let path = format!("\\\\.\\PhysicalDrive{disk}");
        let h = open_dev(&path, GENERIC_READ.0 | GENERIC_WRITE.0)
            .or_else(|| open_dev(&path, GENERIC_READ.0))
            .or_else(|| open_dev(&path, 0))
            .ok_or_else(|| format!("could not open PhysicalDrive{disk}"))?;
        let mut q = [0u8; 12];
        q[0..4].copy_from_slice(&52u32.to_le_bytes()); // StorageDeviceTemperatureProperty
        let mut out = [0u8; 512];
        let got = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out);
        unsafe {
            let _ = CloseHandle(h);
        }
        let len = got.ok_or_else(|| "StorageDeviceTemperatureProperty unsupported or denied".to_string())?;
        let (temperature_celsius, warning_celsius, critical_celsius, sensors) =
            parse_temp_descriptor(&out[..len.min(out.len())])
                .ok_or_else(|| "temperature descriptor empty or unreadable".to_string())?;
        Ok(TempResult {
            disk_number: disk,
            temperature_celsius,
            warning_celsius,
            critical_celsius,
            sensors,
        })
    }
}

#[cfg(windows)]
pub use win::{ioctl, open_dev, query_links, query_mounts, query_temp, IOCTL_STORAGE_QUERY_PROPERTY};

#[cfg(not(windows))]
pub fn query_links(_filter_disk: Option<u32>) -> Result<LinksResult, String> {
    Err("links subcommand is Windows-only".into())
}

#[cfg(not(windows))]
pub fn query_mounts() -> Result<MountsResult, String> {
    Err("mounts subcommand is Windows-only".into())
}

#[cfg(not(windows))]
pub fn query_temp(_disk: u32) -> Result<TempResult, String> {
    Err("temp IOCTL subcommand is Windows-only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_temp_descriptor_bounds_and_sensors() {
        assert!(parse_temp_descriptor(&[0u8; 23]).is_none());
        let mut buf = vec![0u8; 24 + 32];
        buf[8..10].copy_from_slice(&75i16.to_le_bytes()); // critical
        buf[10..12].copy_from_slice(&70i16.to_le_bytes()); // warning
        buf[12..14].copy_from_slice(&2u16.to_le_bytes()); // info count
        // Sensor 0
        buf[24..26].copy_from_slice(&0u16.to_le_bytes());
        buf[26..28].copy_from_slice(&42i16.to_le_bytes());
        buf[28] = 0;
        // Sensor 1
        buf[40..42].copy_from_slice(&1u16.to_le_bytes());
        buf[42..44].copy_from_slice(&51i16.to_le_bytes());
        buf[44] = 1;
        let (prim, warn, crit, sensors) = parse_temp_descriptor(&buf).unwrap();
        assert_eq!(prim, Some(42));
        assert_eq!(warn, Some(70));
        assert_eq!(crit, Some(75));
        assert_eq!(sensors.len(), 2);
        assert_eq!(sensors[1].celsius, 51);
        assert!(sensors[1].over_threshold);
    }

    #[test]
    fn temp_descriptor_handles_empty_and_out_of_range() {
        let mut buf = vec![0u8; 24 + 16];
        buf[12..14].copy_from_slice(&1u16.to_le_bytes());
        buf[26..28].copy_from_slice(&999i16.to_le_bytes());
        assert!(parse_temp_descriptor(&buf).is_none());
    }

    #[test]
    fn classifies_mounts_accurately() {
        assert_eq!(
            classify_mount_strings("\\Device\\ImDisk0", "RAM").1,
            "ramdisk"
        );
        assert_eq!(
            classify_mount_strings("\\Device\\Ramdisk", "").1,
            "ramdisk"
        );
        assert_eq!(
            classify_mount_strings("\\Device\\HarddiskVolume9", "Google Drive").1,
            "cloud"
        );
        assert_eq!(
            classify_mount_strings("\\??\\C:\\work", "Work").1,
            "subst"
        );
        assert_eq!(
            classify_mount_strings("\\Device\\VeraCryptVolumeD", "Secret").1,
            "virtual"
        );
        assert_eq!(
            classify_mount_strings("\\Device\\HarddiskVolume3", "NVMe").0,
            false
        );
    }

    #[test]
    fn parses_pci_and_usb_instance_ids() {
        let p = parse_pci_instance_id("PCI\\VEN_1987&DEV_5026&SUBSYS_50261987&REV_01\\4&abc").unwrap();
        assert_eq!(p.vendor_id, "0x1987");
        assert_eq!(p.device_id, "0x5026");
        assert_eq!(p.subsystem.as_deref(), Some("0x50261987"));
        assert_eq!(p.revision.as_deref(), Some("0x01"));
        assert_eq!(
            parse_usb_vid_pid("USB\\VID_0BDA&PID_9210\\0123456789").as_deref(),
            Some("0bda:9210")
        );
        assert!(parse_usb_vid_pid("PCI\\VEN_1987&DEV_5026\\x").is_none());
    }
}
