use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::nvme::{decode_smart_temps, SmartTempSensor};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorTickResult {
    pub t: u64,
    pub temperature_c: Option<f64>,
    pub sensors: Vec<SmartTempSensor>,
    pub warning_temp_minutes: Option<u32>,
    pub critical_temp_minutes: Option<u32>,
    pub throttle1_transitions: Option<u32>,
    pub throttle2_transitions: Option<u32>,
    pub throttle1_seconds: Option<u32>,
    pub throttle2_seconds: Option<u32>,
    pub warning_c: Option<f64>,
    pub critical_c: Option<f64>,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
    pub temp_source: Option<String>,
    pub speed_source: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn k2c(k: u16) -> Option<f64> {
    if k == 0 {
        None
    } else {
        Some(f64::from(k) - 273.0)
    }
}

pub fn decode_thresholds(id_buf: &[u8]) -> (Option<f64>, Option<f64>) {
    if id_buf.len() < 270 {
        return (None, None);
    }
    let w = u16::from_le_bytes([id_buf[266], id_buf[267]]);
    let c = u16::from_le_bytes([id_buf[268], id_buf[269]]);
    (k2c(w), k2c(c))
}

pub fn parse_linux_block_stat(text: &str) -> Option<(u64, u64)> {
    let cols: Vec<&str> = text.split_whitespace().collect();
    if cols.len() < 7 {
        return None;
    }
    let read_sectors: u64 = cols[2].parse().ok()?;
    let write_sectors: u64 = cols[6].parse().ok()?;
    Some((read_sectors * 512, write_sectors * 512))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    // Linux include/uapi/linux/nvme_ioctl.h:
    // struct nvme_passthru_cmd {
    //   __u8 opcode; __u8 flags; __u16 rsvd1; __u32 nsid;
    //   __u32 cdw2; __u32 cdw3; __u64 metadata; __u64 addr;
    //   __u32 metadata_len; __u32 data_len;
    //   __u32 cdw10; __u32 cdw11; __u32 cdw12; __u32 cdw13;
    //   __u32 cdw14; __u32 cdw15; __u32 timeout_ms; __u32 result;
    // };
    // NVME_IOCTL_ADMIN_CMD = _IOWR('N', 0x41, struct nvme_passthru_cmd) = 0xC0484E41
    const NVME_IOCTL_ADMIN_CMD: libc::c_ulong = 0xC048_4E41;

    #[repr(C)]
    #[derive(Default)]
    struct NvmeAdminCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }

    fn nvme_admin_read(ctrl_path: &str, opcode: u8, nsid: u32, cdw10: u32, len: usize) -> Option<Vec<u8>> {
        let f = OpenOptions::new().read(true).open(ctrl_path).ok()?;
        let mut buf = vec![0u8; len];
        let mut cmd = NvmeAdminCmd {
            opcode,
            nsid,
            addr: buf.as_mut_ptr() as u64,
            data_len: len as u32,
            cdw10,
            timeout_ms: 5000,
            ..Default::default()
        };
        let rc = unsafe { libc::ioctl(f.as_raw_fd(), NVME_IOCTL_ADMIN_CMD, &mut cmd) };
        if rc == 0 {
            Some(buf)
        } else {
            None
        }
    }

    fn resolve_nvme_ctrl(dev_name: &str) -> Option<String> {
        let link = std::fs::read_link(format!("/sys/block/{dev_name}/device")).ok()?;
        let base = link.file_name()?.to_str()?;
        if base.starts_with("nvme") && !base.contains('n') {
            Some(format!("/dev/{base}"))
        } else if let Some(prefix) = dev_name.strip_suffix(|c: char| c.is_ascii_digit()) {
            let trimmed = prefix.trim_end_matches('n');
            if trimmed.starts_with("nvme") {
                Some(format!("/dev/{trimmed}"))
            } else {
                None
            }
        } else {
            None
        }
    }

    fn read_hwmon_temps(ctrl_name: &str) -> Vec<f64> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(format!("/sys/class/nvme/{ctrl_name}")) else {
            return out;
        };
        for e in entries.flatten() {
            let name = e.file_name();
            if name.to_string_lossy().starts_with("hwmon") {
                if let Ok(files) = std::fs::read_dir(e.path()) {
                    let mut paths: Vec<_> = files
                        .flatten()
                        .filter(|f| {
                            let n = f.file_name();
                            let s = n.to_string_lossy();
                            s.starts_with("temp") && s.ends_with("_input")
                        })
                        .map(|f| f.path())
                        .collect();
                    paths.sort();
                    for p in paths {
                        if let Ok(raw) = std::fs::read_to_string(p) {
                            if let Ok(milli) = raw.trim().parse::<f64>() {
                                out.push((milli / 1000.0 * 10.0).round() / 10.0);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn run_monitor_tick(
        _disk: Option<u32>,
        device: Option<&str>,
        include_identify: bool,
    ) -> Result<MonitorTickResult, String> {
        let dev = device.ok_or("--device is required on Linux")?;
        let name = Path::new(dev)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid device path")?;
        let stat_path = format!("/sys/block/{name}/stat");
        let io = std::fs::read_to_string(&stat_path)
            .ok()
            .and_then(|s| parse_linux_block_stat(&s));

        let mut res = MonitorTickResult {
            t: now_ms(),
            temperature_c: None,
            sensors: Vec::new(),
            warning_temp_minutes: None,
            critical_temp_minutes: None,
            throttle1_transitions: None,
            throttle2_transitions: None,
            throttle1_seconds: None,
            throttle2_seconds: None,
            warning_c: None,
            critical_c: None,
            read_bytes: io.map(|x| x.0),
            write_bytes: io.map(|x| x.1),
            temp_source: None,
            speed_source: io.map(|_| stat_path),
        };

        if let Some(ctrl) = resolve_nvme_ctrl(name) {
            let ctrl_name = Path::new(&ctrl).file_name().unwrap().to_string_lossy().to_string();
            // SMART Log 02h via NVME_IOCTL_ADMIN_CMD (512 bytes => numdl = 127), RAE set, LSP 0
            let cdw10_smart = crate::nvme::linux_get_log_cdw10(0x02, 512);
            if let Some(smart) = nvme_admin_read(&ctrl, 0x02, 0xFFFF_FFFF, cdw10_smart, 512) {
                if let Some(decoded) = decode_smart_temps(&smart) {
                    res.temperature_c = decoded.temperature_c;
                    res.sensors = decoded.sensors;
                    res.warning_temp_minutes = Some(decoded.warning_temp_minutes);
                    res.critical_temp_minutes = Some(decoded.critical_temp_minutes);
                    res.throttle1_transitions = Some(decoded.throttle1_transitions);
                    res.throttle2_transitions = Some(decoded.throttle2_transitions);
                    res.throttle1_seconds = Some(decoded.throttle1_seconds);
                    res.throttle2_seconds = Some(decoded.throttle2_seconds);
                    res.temp_source = Some("NVMe SMART 02h (NVME_IOCTL_ADMIN_CMD)".into());
                }
            }
            if include_identify {
                if let Some(id_buf) = nvme_admin_read(&ctrl, 0x06, 0, 1, 4096) {
                    let (w, c) = decode_thresholds(&id_buf);
                    res.warning_c = w;
                    res.critical_c = c;
                }
            }
            if res.temperature_c.is_none() {
                let temps = read_hwmon_temps(&ctrl_name);
                if !temps.is_empty() {
                    res.temperature_c = Some(temps[0]);
                    res.sensors = temps
                        .iter()
                        .skip(1)
                        .enumerate()
                        .map(|(i, &c)| SmartTempSensor {
                            sensor: (i + 1) as u8,
                            celsius: c,
                        })
                        .collect();
                    res.temp_source = Some("hwmon".into());
                }
            }
        }

        Ok(res)
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::discovery::query_temp;
    use crate::nvme::{open_disk_read_or_query, query_storage_protocol};
    use crate::perf::query_disk_perf_raw;
    use windows::Win32::Foundation::CloseHandle;

    pub fn run_monitor_tick(
        disk: Option<u32>,
        _device: Option<&str>,
        include_identify: bool,
    ) -> Result<MonitorTickResult, String> {
        let disk = disk.ok_or("--disk is required on Windows")?;
        let perf = query_disk_perf_raw(disk).ok();

        let mut res = MonitorTickResult {
            t: now_ms(),
            temperature_c: None,
            sensors: Vec::new(),
            warning_temp_minutes: None,
            critical_temp_minutes: None,
            throttle1_transitions: None,
            throttle2_transitions: None,
            throttle1_seconds: None,
            throttle2_seconds: None,
            warning_c: None,
            critical_c: None,
            read_bytes: perf.as_ref().map(|p| p.bytes_read),
            write_bytes: perf.as_ref().map(|p| p.bytes_written),
            temp_source: None,
            speed_source: perf.as_ref().map(|_| format!("IOCTL_DISK_PERFORMANCE({disk})")),
        };

        if let Ok((h, _)) = open_disk_read_or_query(disk) {
            let smart_buf = query_storage_protocol(h, 50, 2, 2, 0, 512)
                .or_else(|_| query_storage_protocol(h, 49, 2, 2, 0, 512))
                .ok()
                .map(|(b, _)| b);
            if let Some(ref sb) = smart_buf {
                if let Some(decoded) = decode_smart_temps(sb) {
                    res.temperature_c = decoded.temperature_c;
                    res.sensors = decoded.sensors;
                    res.warning_temp_minutes = Some(decoded.warning_temp_minutes);
                    res.critical_temp_minutes = Some(decoded.critical_temp_minutes);
                    res.throttle1_transitions = Some(decoded.throttle1_transitions);
                    res.throttle2_transitions = Some(decoded.throttle2_transitions);
                    res.throttle1_seconds = Some(decoded.throttle1_seconds);
                    res.throttle2_seconds = Some(decoded.throttle2_seconds);
                    res.temp_source = Some("NVMe SMART 02h (native-probe)".into());
                }
            }
            if include_identify {
                if let Some(found) = drive_routes::Drive::open(disk).ok().and_then(|mut drive| drive.found().ok().cloned()) {
                    let (w, c) = decode_thresholds(&found.controller);
                    res.warning_c = w;
                    res.critical_c = c;
                }
            }
            unsafe {
                let _ = CloseHandle(h);
            }
        }

        if res.temperature_c.is_none() {
            if let Ok(t) = query_temp(disk) {
                if let Some(c) = t.temperature_celsius {
                    res.temperature_c = Some(c as f64);
                    res.warning_c = res.warning_c.or(t.warning_celsius.map(|x| x as f64));
                    res.critical_c = res.critical_c.or(t.critical_celsius.map(|x| x as f64));
                    res.temp_source = Some("StorageDeviceTemperatureProperty".into());
                }
            }
        }

        Ok(res)
    }
}

#[cfg(target_os = "linux")]
pub use linux::run_monitor_tick;

#[cfg(windows)]
pub use win::run_monitor_tick;

#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn run_monitor_tick(
    _disk: Option<u32>,
    _device: Option<&str>,
    _include_identify: bool,
) -> Result<MonitorTickResult, String> {
    Err("unsupported platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_thresholds_and_linux_block_stat() {
        let mut id = vec![0u8; 4096];
        id[266..268].copy_from_slice(&348u16.to_le_bytes());
        id[268..270].copy_from_slice(&358u16.to_le_bytes());
        assert_eq!(decode_thresholds(&id), (Some(75.0), Some(85.0)));

        assert_eq!(
            parse_linux_block_stat("  100 0 2000 50 300 0 4000 70 0 80 120"),
            Some((2000 * 512, 4000 * 512))
        );
        assert_eq!(parse_linux_block_stat("1 2"), None);
    }
}
