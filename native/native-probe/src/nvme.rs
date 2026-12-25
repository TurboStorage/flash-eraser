#[cfg(windows)]
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

use crate::protocol::NvmeQueryMode;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvmeSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dw0: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NvmeQueryResult {
    pub build: Option<u32>,
    pub access: Option<String>,
    pub open_error: Option<String>,
    pub trim_enabled: Option<bool>,
    pub trim_error: Option<String>,
    /// The storage driver that serves the drive and the way the reads reached it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_driver: Option<StorageDriver>,
    pub sections: BTreeMap<String, NvmeSection>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageDriver {
    pub name: String,
    pub service: String,
    pub version: String,
    pub route: Option<String>,
    pub experimental: bool,
    pub hides_drive: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct QuerySpec {
    pub name: &'static str,
    pub prop: u32,
    pub fallback_prop: u32,
    pub data_type: u32,
    pub value: u32,
    pub sub_value: u32,
    pub length: usize,
    pub optional: bool,
}

// Mirrors WINDOWS_QUERIES in nvme-query.js
pub const BASE_QUERIES: &[QuerySpec] = &[
    QuerySpec { name: "identifyController", prop: 49, fallback_prop: 50, data_type: 1, value: 1, sub_value: 0, length: 4096, optional: false },
    QuerySpec { name: "identifyNamespace", prop: 50, fallback_prop: 50, data_type: 1, value: 0, sub_value: 1, length: 4096, optional: false },
    QuerySpec { name: "log:error", prop: 49, fallback_prop: 50, data_type: 2, value: 0x01, sub_value: 0, length: 4096, optional: false },
    QuerySpec { name: "log:smart", prop: 49, fallback_prop: 50, data_type: 2, value: 0x02, sub_value: 0, length: 512, optional: false },
    QuerySpec { name: "log:firmware", prop: 49, fallback_prop: 50, data_type: 2, value: 0x03, sub_value: 0, length: 512, optional: false },
    QuerySpec { name: "log:selfTest", prop: 49, fallback_prop: 50, data_type: 2, value: 0x06, sub_value: 0, length: 564, optional: true },
    QuerySpec { name: "log:sanitize", prop: 49, fallback_prop: 50, data_type: 2, value: 0x81, sub_value: 0, length: 512, optional: true },
    QuerySpec { name: "log:supportedLogs", prop: 49, fallback_prop: 50, data_type: 2, value: 0x00, sub_value: 0, length: 1024, optional: true },
    QuerySpec { name: "log:commandEffects", prop: 49, fallback_prop: 50, data_type: 2, value: 0x05, sub_value: 0, length: 4096, optional: true },
    QuerySpec { name: "log:featureSupport", prop: 49, fallback_prop: 50, data_type: 2, value: 0x12, sub_value: 0, length: 1024, optional: true },
    QuerySpec { name: "feat:1", prop: 49, fallback_prop: 50, data_type: 3, value: 0x01, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:2", prop: 49, fallback_prop: 50, data_type: 3, value: 0x02, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:4", prop: 49, fallback_prop: 50, data_type: 3, value: 0x04, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:5", prop: 49, fallback_prop: 50, data_type: 3, value: 0x05, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:6", prop: 49, fallback_prop: 50, data_type: 3, value: 0x06, sub_value: 0, length: 0, optional: true },
    QuerySpec { name: "feat:7", prop: 49, fallback_prop: 50, data_type: 3, value: 0x07, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:8", prop: 49, fallback_prop: 50, data_type: 3, value: 0x08, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:10", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0a, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:11", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0b, sub_value: 0, length: 0, optional: false },
    QuerySpec { name: "feat:12", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0c, sub_value: 0, length: 256, optional: true },
    QuerySpec { name: "feat:13", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0d, sub_value: 0, length: 0, optional: true },
    QuerySpec { name: "feat:14", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0e, sub_value: 0, length: 8, optional: true },
    QuerySpec { name: "feat:15", prop: 49, fallback_prop: 50, data_type: 3, value: 0x0f, sub_value: 0, length: 0, optional: true },
    QuerySpec { name: "feat:16", prop: 49, fallback_prop: 50, data_type: 3, value: 0x10, sub_value: 0, length: 0, optional: true },
    QuerySpec { name: "feat:17", prop: 49, fallback_prop: 50, data_type: 3, value: 0x11, sub_value: 0, length: 0, optional: true },
];

pub const POLL_NAMES: &[&str] = &["identifyController", "identifyNamespace", "log:selfTest"];

pub fn optional_support(id_buf: &[u8]) -> HashSet<&'static str> {
    let mut allow = HashSet::new();
    if id_buf.len() < 4096 {
        return allow;
    }
    let ver = u32::from_le_bytes([id_buf[80], id_buf[81], id_buf[82], id_buf[83]]);
    let major = ver >> 16;
    if major >= 2 {
        allow.insert("log:supportedLogs");
        allow.insert("log:featureSupport");
    }
    if (id_buf[261] & 0x20) != 0 {
        allow.insert("log:supportedLogs");
    }
    if (id_buf[261] & 0x02) != 0 {
        allow.insert("log:commandEffects");
    }
    // OACS bit 4: Device Self-test. VWC bit 0: a volatile write cache is present.
    if (id_buf[256] & 0x10) != 0 {
        allow.insert("log:selfTest");
    }
    if (id_buf[525] & 0x01) != 0 {
        allow.insert("feat:6");
    }
    let sanicap = u32::from_le_bytes([id_buf[328], id_buf[329], id_buf[330], id_buf[331]]);
    if (sanicap & 0x7) != 0 {
        allow.insert("log:sanitize");
    }
    if (id_buf[265] & 0x01) != 0 {
        allow.insert("feat:12");
    }
    let hmpre = u32::from_le_bytes([id_buf[272], id_buf[273], id_buf[274], id_buf[275]]);
    if hmpre > 0 {
        allow.insert("feat:13");
    }
    let oncs = u16::from_le_bytes([id_buf[520], id_buf[521]]);
    if (oncs & 0x40) != 0 {
        allow.insert("feat:14");
    }
    let kas = u16::from_le_bytes([id_buf[320], id_buf[321]]);
    if kas > 0 {
        allow.insert("feat:15");
    }
    let hctma = u16::from_le_bytes([id_buf[322], id_buf[323]]);
    if (hctma & 0x01) != 0 {
        allow.insert("feat:16");
    }
    // CTRATT bit 1: Non-Operational Power State Permissive Mode
    if (id_buf[96] & 0x02) != 0 {
        allow.insert("feat:17");
    }
    allow
}

pub fn supported_vendor_logs(log00_buf: &[u8]) -> Vec<u8> {
    let mut ids = Vec::new();
    if log00_buf.len() < 1024 {
        return ids;
    }
    for i in 0xC0u16..=0xFFu16 {
        let off = (i as usize) * 4;
        let entry = u32::from_le_bytes([log00_buf[off], log00_buf[off + 1], log00_buf[off + 2], log00_buf[off + 3]]);
        if (entry & 1) != 0 {
            ids.push(i as u8);
        }
    }
    ids
}

/// STORAGE_PROTOCOL_NVME_DATA_TYPE value for Get Log Page.
pub const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
/// Offset of ProtocolDataRequestSubValue4 in the query buffer:
/// 8 (STORAGE_PROPERTY_QUERY head) + 36 (field offset in STORAGE_PROTOCOL_SPECIFIC_DATA).
pub const SUB_VALUE4_OFFSET: usize = 8 + 36;

/// Builds the `IOCTL_STORAGE_QUERY_PROPERTY` input buffer (STORAGE_PROPERTY_QUERY with a
/// STORAGE_PROTOCOL_SPECIFIC_DATA in AdditionalParameters) for an NVMe Identify, Get Log Page
/// or Get Features query.
///
/// Read-only means no controller state change: every Get Log Page sets SubValue4 = 1, which is
/// RAE (Retain Asynchronous Event, bit 0) with LSP (bits 4:1) = 0. Without RAE a log read can
/// clear a pending asynchronous event the host has not seen.
pub fn build_protocol_query(property_id: u32, data_type: u32, value: u32, sub_value: u32, length: usize) -> Vec<u8> {
    const HEAD: usize = 8;
    const PSD: usize = 40;
    let mut buf = vec![0u8; HEAD + PSD + length];
    let w = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    w(&mut buf, 0, property_id);
    w(&mut buf, 4, 0); // PropertyStandardQuery
    w(&mut buf, HEAD, 3); // ProtocolTypeNvme
    w(&mut buf, HEAD + 4, data_type);
    w(&mut buf, HEAD + 8, value);
    w(&mut buf, HEAD + 12, sub_value);
    w(&mut buf, HEAD + 16, if length > 0 { PSD as u32 } else { 0 });
    w(&mut buf, HEAD + 20, length as u32);
    if data_type == NVME_DATA_TYPE_LOG_PAGE {
        w(&mut buf, SUB_VALUE4_OFFSET, 1); // RAE = 1, LSP = 0
    }
    buf
}

/// Get Log Page CDW10 for a Linux NVME_IOCTL_ADMIN_CMD read: LID in bits 7:0, LSP (11:8) = 0,
/// RAE (bit 15) = 1, NUMDL (31:16) = dwords - 1. `bytes` must be a non-zero multiple of 4, at most 256 KiB.
pub const fn linux_get_log_cdw10(lid: u8, bytes: usize) -> u32 {
    (((bytes / 4 - 1) as u32 & 0xFFFF) << 16) | (1 << 15) | (lid as u32)
}

/// Validates and parses a `STORAGE_PROTOCOL_DATA_DESCRIPTOR` returned from `IOCTL_STORAGE_QUERY_PROPERTY`.
pub fn parse_protocol_descriptor(out: &[u8], expected_len: usize) -> Result<(Vec<u8>, u32), String> {
    const HEAD: usize = 8;
    const PSD: usize = 40;
    if out.len() < HEAD + PSD {
        return Err("short protocol data descriptor".into());
    }
    let off = i32::from_le_bytes([out[HEAD + 16], out[HEAD + 17], out[HEAD + 18], out[HEAD + 19]]);
    let len = i32::from_le_bytes([out[HEAD + 20], out[HEAD + 21], out[HEAD + 22], out[HEAD + 23]]);
    let dw0 = u32::from_le_bytes([out[HEAD + 24], out[HEAD + 25], out[HEAD + 26], out[HEAD + 27]]);
    if expected_len == 0 {
        return Ok((Vec::new(), dw0));
    }
    if off < PSD as i32 || len <= 0 {
        return Err("malformed protocol data descriptor".into());
    }
    let start = HEAD + off as usize;
    let end = start.saturating_add(len as usize);
    if end > out.len() {
        return Err("protocol data descriptor exceeds buffer".into());
    }
    Ok((out[start..end].to_vec(), dw0))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartTempSensor {
    pub sensor: u8,
    pub celsius: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartTempsDecoded {
    pub temperature_c: Option<f64>,
    pub sensors: Vec<SmartTempSensor>,
    pub warning_temp_minutes: u32,
    pub critical_temp_minutes: u32,
    pub throttle1_transitions: u32,
    pub throttle2_transitions: u32,
    pub throttle1_seconds: u32,
    pub throttle2_seconds: u32,
}

fn k2c(k: u16) -> Option<f64> {
    if k == 0 {
        None
    } else {
        Some(f64::from(k) - 273.0)
    }
}

pub fn decode_smart_temps(buf: &[u8]) -> Option<SmartTempsDecoded> {
    if buf.len() < 232 {
        return None;
    }
    let comp_k = u16::from_le_bytes([buf[1], buf[2]]);
    let mut sensors = Vec::new();
    for i in 0..8usize {
        let k = u16::from_le_bytes([buf[200 + i * 2], buf[200 + i * 2 + 1]]);
        if let Some(c) = k2c(k) {
            sensors.push(SmartTempSensor {
                sensor: (i + 1) as u8,
                celsius: c,
            });
        }
    }
    let rd = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    Some(SmartTempsDecoded {
        temperature_c: k2c(comp_k),
        sensors,
        warning_temp_minutes: rd(192),
        critical_temp_minutes: rd(196),
        throttle1_transitions: rd(216),
        throttle2_transitions: rd(220),
        throttle1_seconds: rd(224),
        throttle2_seconds: rd(228),
    })
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::discovery::{ioctl, open_dev, IOCTL_STORAGE_QUERY_PROPERTY};
    use drive_routes::{Command, Drive, Refusal, Reply, Route};
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(info: *mut OSVERSIONINFOW) -> i32;
    }

    // GetVersionExW reports Windows 8 (build 9200) to programs without a compatibility manifest.
    // RtlGetVersion always reports the running build.
    pub(super) fn os_build_number() -> Option<u32> {
        let mut info = OSVERSIONINFOW {
            dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        let status = unsafe { RtlGetVersion(&mut info) };
        (status == 0 && info.dwBuildNumber > 0).then_some(info.dwBuildNumber)
    }

    pub fn open_disk_read_or_query(disk: u32) -> Result<(HANDLE, &'static str), String> {
        let path = format!("\\\\.\\PhysicalDrive{disk}");
        if let Some(h) = open_dev(&path, GENERIC_READ.0) {
            return Ok((h, "read"));
        }
        if let Some(h) = open_dev(&path, 0) {
            return Ok((h, "query-only"));
        }
        Err(format!("could not open PhysicalDrive{disk} (Access is denied or device missing)"))
    }

    pub fn query_storage_protocol(
        h: HANDLE,
        property_id: u32,
        data_type: u32,
        value: u32,
        sub_value: u32,
        length: usize,
    ) -> Result<(Vec<u8>, u32), String> {
        let buf = build_protocol_query(property_id, data_type, value, sub_value, length);
        let mut out = vec![0u8; buf.len()];
        let err = unsafe { windows::Win32::Foundation::GetLastError() };
        let _ = err;
        let ret = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &buf, &mut out);
        match ret {
            Some(_) => parse_protocol_descriptor(&out, length),
            None => {
                let win_err = std::io::Error::last_os_error();
                Err(format!("{win_err}"))
            }
        }
    }

    pub fn query_trim_enabled(h: HANDLE) -> Result<bool, String> {
        let mut q = [0u8; 12];
        q[0..4].copy_from_slice(&8u32.to_le_bytes()); // StorageDeviceTrimProperty
        let mut out = [0u8; 12];
        let ret = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out)
            .ok_or_else(|| format!("StorageDeviceTrimProperty failed: {}", std::io::Error::last_os_error()))?;
        if ret < 9 {
            return Err("short DEVICE_TRIM_DESCRIPTOR".into());
        }
        Ok(out[8] != 0)
    }

    /// The read behind one entry of the list, or None for a name that is not a read.
    fn command(q: &QuerySpec, error_entries: usize) -> Option<Command> {
        Some(match (q.data_type, q.value) {
            (1, 1) => Command::IdentifyController,
            (1, 0) => Command::IdentifyNamespace { nsid: q.sub_value },
            (2, 1) => Command::Log { id: 1, length: 64 * error_entries.clamp(1, 64) },
            (2, id) => Command::Log { id: id as u8, length: q.length },
            (3, id) => Command::Feature { id: id as u8, select: 0, length: q.length },
            _ => return None,
        })
    }

    fn section(answer: Result<(Route, Reply), Refusal>) -> NvmeSection {
        match answer {
            Ok((_, reply)) => NvmeSection { data: Some(B64.encode(reply.data)), dw0: Some(reply.dw0), error: None },
            Err(refusal) => NvmeSection { data: None, dw0: None, error: Some(refusal.to_string()) },
        }
    }

    pub fn run_nvme_query(
        disk: Option<u32>,
        _device: Option<&str>,
        mode: &NvmeQueryMode,
        probe_vendor: bool,
        vendor_ids: &[u8],
    ) -> Result<NvmeQueryResult, String> {
        let disk = disk.ok_or("--disk is required on Windows")?;
        let mut res = NvmeQueryResult {
            build: os_build_number(),
            access: None,
            open_error: None,
            trim_enabled: None,
            trim_error: None,
            storage_driver: None,
            sections: BTreeMap::new(),
        };

        let (h, access) = match open_disk_read_or_query(disk) {
            Ok(v) => v,
            Err(e) => {
                res.open_error = Some(e);
                return Ok(res);
            }
        };
        res.access = Some(access.to_string());

        if *mode == NvmeQueryMode::Trim {
            match query_trim_enabled(h) {
                Ok(v) => res.trim_enabled = Some(v),
                Err(e) => res.trim_error = Some(e),
            }
            unsafe { let _ = CloseHandle(h); }
            return Ok(res);
        }

        let mut drive = match Drive::open(disk) {
            Ok(drive) => drive,
            Err(refusal) => {
                res.open_error = Some(refusal.to_string());
                unsafe { let _ = CloseHandle(h); }
                return Ok(res);
            }
        };
        let found = drive.found().map(|found| (found.route, found.controller.clone()));
        let page = found.as_ref().ok().map(|(_, page)| page.clone()).unwrap_or_default();
        res.storage_driver = Some(StorageDriver {
            name: drive.driver.plain_name(),
            service: drive.driver.service.clone(),
            version: drive.driver.version.clone(),
            route: found.as_ref().ok().map(|(route, _)| route.name().to_string()),
            experimental: found.as_ref().is_ok_and(|(route, _)| !route.proven()),
            hides_drive: drive.driver.hides_drive,
            reason: found.as_ref().err().map(ToString::to_string),
        });
        let entries = page.get(262).map_or(1, |last| usize::from(*last) + 1);
        let allow = optional_support(&page);
        let poll = *mode == NvmeQueryMode::Poll;
        for q in BASE_QUERIES.iter().filter(|q| (!poll || POLL_NAMES.contains(&q.name)) && (!q.optional || allow.contains(q.name))) {
            let answer = match (q.name, &found) {
                ("identifyController", Ok((route, page))) => Ok((*route, Reply { data: page.clone(), dw0: 0 })),
                _ => match command(q, entries) {
                    Some(command) => drive.read(command),
                    None => continue,
                },
            };
            res.sections.insert(q.name.to_string(), section(answer));
        }
        if poll {
            unsafe { let _ = CloseHandle(h); }
            return Ok(res);
        }

        // Every namespace up to 32, matching nvme-query.js MAX_NSID_PROBE
        if page.len() >= 520 {
            let nn = u32::from_le_bytes([page[516], page[517], page[518], page[519]]);
            for nsid in 2..=nn.min(32) {
                res.sections.insert(format!("identifyNamespace:{nsid}"), section(drive.read(Command::IdentifyNamespace { nsid })));
            }
        }

        // Vendor logs: explicit list, or --probe-vendor (0xC0..=0xFF), or supportedLogs (00h)
        let mut v_ids: Vec<u8> = if !vendor_ids.is_empty() {
            vendor_ids.to_vec()
        } else if probe_vendor {
            (0xC0u8..=0xFFu8).collect()
        } else if let Some(sec00) = res.sections.get("log:supportedLogs").and_then(|s| s.data.as_ref()) {
            B64.decode(sec00).map(|b| supported_vendor_logs(&b)).unwrap_or_default()
        } else {
            Vec::new()
        };
        v_ids.sort_unstable();
        v_ids.dedup();
        for vid in v_ids {
            let full = section(drive.read(Command::Log { id: vid, length: 4096 }));
            if full.data.is_some() {
                res.sections.insert(format!("vlog:{vid}"), full);
                continue;
            }
            let short = section(drive.read(Command::Log { id: vid, length: 512 }));
            if short.data.is_some() {
                res.sections.insert(format!("vlog:{vid}:512"), short);
            } else {
                res.sections.insert(format!("vlog:{vid}"), full);
            }
        }

        unsafe { let _ = CloseHandle(h); }
        Ok(res)
    }
}

#[cfg(windows)]
pub use win::{open_disk_read_or_query, query_storage_protocol, query_trim_enabled, run_nvme_query};

#[cfg(not(windows))]
pub fn run_nvme_query(
    _disk: Option<u32>,
    _device: Option<&str>,
    _mode: &NvmeQueryMode,
    _probe_vendor: bool,
    _vendor_ids: &[u8],
) -> Result<NvmeQueryResult, String> {
    Err("nvme-query subcommand is Windows-only for IOCTL_STORAGE_QUERY_PROPERTY".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_support_matches_nvme_query_js() {
        let mut id = vec![0u8; 4096];
        id[80..84].copy_from_slice(&(2u32 << 16).to_le_bytes()); // NVMe 2.0
        id[261] = 0x22; // LPA bit 5 + bit 1
        id[328..332].copy_from_slice(&0x5u32.to_le_bytes()); // SANICAP CES+OWS
        id[265] = 0x01; // APSTA
        id[272..276].copy_from_slice(&16u32.to_le_bytes()); // HMPRE
        id[520..522].copy_from_slice(&0x40u16.to_le_bytes()); // ONCS timestamp
        id[320..322].copy_from_slice(&1u16.to_le_bytes()); // KAS
        id[322..324].copy_from_slice(&1u16.to_le_bytes()); // HCTMA
        assert!(!optional_support(&id).contains("feat:17"), "feature 11h needs CTRATT bit 1");
        id[96..100].copy_from_slice(&2u32.to_le_bytes()); // CTRATT NOPSPM
        let allow = optional_support(&id);
        for key in [
            "log:supportedLogs",
            "log:featureSupport",
            "log:commandEffects",
            "log:sanitize",
            "feat:12",
            "feat:13",
            "feat:14",
            "feat:15",
            "feat:16",
            "feat:17",
        ] {
            assert!(allow.contains(key), "missing {key}");
        }
    }

    #[test]
    fn protocol_descriptor_bounds_checked() {
        let mut buf = vec![0u8; 8 + 40 + 16];
        buf[8 + 16..8 + 20].copy_from_slice(&40i32.to_le_bytes());
        buf[8 + 20..8 + 24].copy_from_slice(&16i32.to_le_bytes());
        buf[8 + 24..8 + 28].copy_from_slice(&0x1234u32.to_le_bytes());
        buf[8 + 40..8 + 56].fill(0xAA);
        let (data, dw0) = parse_protocol_descriptor(&buf, 16).unwrap();
        assert_eq!(dw0, 0x1234);
        assert_eq!(data.len(), 16);
        assert!(data.iter().all(|&b| b == 0xAA));

        // Out-of-bounds length must fail
        buf[8 + 20..8 + 24].copy_from_slice(&64i32.to_le_bytes());
        assert!(parse_protocol_descriptor(&buf, 16).is_err());
    }

    #[test]
    fn decodes_smart_02h_temps_and_throttling() {
        let mut buf = vec![0u8; 512];
        buf[1..3].copy_from_slice(&335u16.to_le_bytes()); // 62 C
        buf[192..196].copy_from_slice(&10u32.to_le_bytes());
        buf[196..200].copy_from_slice(&1u32.to_le_bytes());
        buf[200..202].copy_from_slice(&330u16.to_le_bytes());
        buf[216..220].copy_from_slice(&3u32.to_le_bytes());
        buf[220..224].copy_from_slice(&2u32.to_le_bytes());
        buf[224..228].copy_from_slice(&40u32.to_le_bytes());
        buf[228..232].copy_from_slice(&12u32.to_le_bytes());
        let d = decode_smart_temps(&buf).unwrap();
        assert_eq!(d.temperature_c, Some(62.0));
        assert_eq!(d.sensors.len(), 1);
        assert_eq!(d.sensors[0].celsius, 57.0);
        assert_eq!(d.warning_temp_minutes, 10);
        assert_eq!(d.critical_temp_minutes, 1);
        assert_eq!(d.throttle1_transitions, 3);
        assert_eq!(d.throttle2_transitions, 2);
        assert_eq!(d.throttle1_seconds, 40);
        assert_eq!(d.throttle2_seconds, 12);
    }

    fn u32_at(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    #[test]
    fn every_log_page_query_sets_rae_and_lsp_zero() {
        // Every log spec the scan can send: base list, vendor logs at 4096 and 512 bytes.
        let mut logs: Vec<(u32, u32, u32, u32, usize)> = BASE_QUERIES
            .iter()
            .filter(|q| q.data_type == NVME_DATA_TYPE_LOG_PAGE)
            .flat_map(|q| [(q.prop, q.data_type, q.value, q.sub_value, q.length), (q.fallback_prop, q.data_type, q.value, q.sub_value, q.length)])
            .collect();
        assert_eq!(logs.len(), 2 * 8, "the base list has 8 log pages");
        for vid in 0xC0u32..=0xFF {
            for len in [4096usize, 512] {
                for prop in [49u32, 50] {
                    logs.push((prop, NVME_DATA_TYPE_LOG_PAGE, vid, 0, len));
                }
            }
        }
        for (prop, dt, value, sub, len) in logs {
            let b = build_protocol_query(prop, dt, value, sub, len);
            assert_eq!(b.len(), 8 + 40 + len);
            assert_eq!(u32_at(&b, 0), prop);
            assert_eq!(u32_at(&b, 8), 3, "ProtocolTypeNvme");
            assert_eq!(u32_at(&b, 12), NVME_DATA_TYPE_LOG_PAGE);
            assert_eq!(u32_at(&b, 16), value, "log id");
            assert_eq!(u32_at(&b, SUB_VALUE4_OFFSET), 1, "SubValue4 must be RAE=1, LSP=0 for log 0x{value:02x}");
            assert_eq!(u32_at(&b, 8 + 28), 0, "SubValue2 (offset high)");
            assert_eq!(u32_at(&b, 8 + 32), 0, "SubValue3 (LSI)");
        }
    }

    #[test]
    fn identify_and_feature_queries_leave_subvalue4_zero() {
        for q in BASE_QUERIES.iter().filter(|q| q.data_type != NVME_DATA_TYPE_LOG_PAGE) {
            let b = build_protocol_query(q.prop, q.data_type, q.value, q.sub_value, q.length);
            assert_eq!(u32_at(&b, SUB_VALUE4_OFFSET), 0, "{}", q.name);
            assert_eq!(u32_at(&b, 8 + 20), q.length as u32, "{}", q.name);
        }
    }

    #[test]
    fn linux_get_log_cdw10_sets_rae_bit15_and_lsp_zero() {
        let smart = linux_get_log_cdw10(0x02, 512);
        assert_eq!(smart, (127 << 16) | 0x8000 | 0x02);
        for (lid, len) in [(0x01u8, 4096usize), (0x02, 512), (0x03, 512), (0x06, 564), (0xC0, 4096)] {
            let c = linux_get_log_cdw10(lid, len);
            assert_ne!(c & (1 << 15), 0, "RAE");
            assert_eq!((c >> 8) & 0xF, 0, "LSP");
            assert_eq!(c & 0xFF, lid as u32);
            assert_eq!(c >> 16, (len / 4 - 1) as u32);
        }
    }

}

#[cfg(all(test, windows))]
mod windows_build_tests {
    #[test]
    fn reports_the_running_build_not_the_compatibility_build() {
        let shown = std::process::Command::new("cmd").args(["/c", "ver"]).output().unwrap();
        let text = String::from_utf8_lossy(&shown.stdout).to_string();
        let build = super::win::os_build_number().unwrap();
        assert_ne!(build, 9200);
        assert!(text.contains(&format!(".{build}")), "{text} vs {build}");
    }
}
