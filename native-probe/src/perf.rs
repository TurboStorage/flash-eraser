use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPerfSnapshot {
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub read_count: u32,
    pub write_count: u32,
    pub queue_depth: u32,
    pub split_count: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPerfResult {
    pub quiet: Option<bool>,
    pub sample_ms: u64,
    pub delta_read_bytes: Option<u64>,
    pub delta_write_bytes: Option<u64>,
    pub delta_read_ops: Option<u64>,
    pub delta_write_ops: Option<u64>,
    pub queue_depth: Option<u64>,
    pub io_scheduler: Option<String>,
    pub write_cache_policy: Option<String>,
    pub source: String,
}

/// Parses a Windows `DISK_PERFORMANCE` buffer returned by `IOCTL_DISK_PERFORMANCE (0x0007_0020)`.
pub fn parse_disk_performance(buf: &[u8]) -> Option<DiskPerfSnapshot> {
    if buf.len() < 56 {
        return None;
    }
    let i64_le = |o: usize| i64::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3], buf[o + 4], buf[o + 5], buf[o + 6], buf[o + 7]]);
    let u32_le = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    let bytes_read = i64_le(0).max(0) as u64;
    let bytes_written = i64_le(8).max(0) as u64;
    let read_count = u32_le(40);
    let write_count = u32_le(44);
    let queue_depth = u32_le(48);
    let split_count = u32_le(52);
    Some(DiskPerfSnapshot {
        bytes_read,
        bytes_written,
        read_count,
        write_count,
        queue_depth,
        split_count,
    })
}

pub fn assess_quiet(before: &DiskPerfSnapshot, after: &DiskPerfSnapshot, sample_ms: u64) -> DiskPerfResult {
    let dr = after.bytes_read.saturating_sub(before.bytes_read);
    let dw = after.bytes_written.saturating_sub(before.bytes_written);
    let dro = (after.read_count as u64).saturating_sub(before.read_count as u64);
    let dwo = (after.write_count as u64).saturating_sub(before.write_count as u64);
    let qd = after.queue_depth as u64;
    let quiet = dr == 0 && dw == 0 && dro == 0 && dwo == 0 && qd == 0;
    DiskPerfResult {
        quiet: Some(quiet),
        sample_ms,
        delta_read_bytes: Some(dr),
        delta_write_bytes: Some(dw),
        delta_read_ops: Some(dro),
        delta_write_ops: Some(dwo),
        queue_depth: Some(qd),
        io_scheduler: None,
        write_cache_policy: None,
        source: "Windows IOCTL_DISK_PERFORMANCE".into(),
    }
}

/// Extracts the active Linux I/O scheduler from `/sys/block/<dev>/queue/scheduler` (e.g. `"none [mq-deadline] kyber"` -> `"mq-deadline"`).
pub fn parse_linux_scheduler(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        if let Some(inner) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return Some(inner.to_string());
            }
        }
    }
    let trimmed = text.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_string()) }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::discovery::{ioctl, open_dev};
    use std::thread::sleep;
    use std::time::Duration;
    use windows::Win32::Foundation::CloseHandle;

    const IOCTL_DISK_PERFORMANCE: u32 = 0x0007_0020;

    pub fn query_disk_perf_raw(disk: u32) -> Result<DiskPerfSnapshot, String> {
        let path = format!("\\\\.\\PhysicalDrive{disk}");
        let h = open_dev(&path, 0).ok_or_else(|| format!("could not open PhysicalDrive{disk}"))?;
        let mut out = [0u8; 128];
        let got = ioctl(h, IOCTL_DISK_PERFORMANCE, &[], &mut out);
        unsafe {
            let _ = CloseHandle(h);
        }
        let len = got.ok_or_else(|| format!("IOCTL_DISK_PERFORMANCE failed: {}", std::io::Error::last_os_error()))?;
        parse_disk_performance(&out[..len]).ok_or_else(|| "short DISK_PERFORMANCE response".into())
    }

    pub fn query_disk_perf(disk: Option<u32>, _device: Option<&str>) -> Result<DiskPerfResult, String> {
        let disk = disk.ok_or("--disk is required on Windows")?;
        let before = query_disk_perf_raw(disk)?;
        let sample_ms = 100u64;
        sleep(Duration::from_millis(sample_ms));
        let after = query_disk_perf_raw(disk)?;
        Ok(assess_quiet(&before, &after, sample_ms))
    }
}

#[cfg(windows)]
pub use win::{query_disk_perf, query_disk_perf_raw};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::path::Path;
    use std::thread::sleep;
    use std::time::Duration;

    fn read_stat(name: &str) -> Option<(u64, u64, u64, u64, u64)> {
        let s = std::fs::read_to_string(format!("/sys/block/{name}/stat")).ok()?;
        let cols: Vec<u64> = s.split_whitespace().filter_map(|t| t.parse().ok()).collect();
        if cols.len() < 9 {
            return None;
        }
        // fields: 0=reads, 2=read_sectors, 4=writes, 6=write_sectors, 8=in_flight
        Some((cols[0], cols[2] * 512, cols[4], cols[6] * 512, cols[8]))
    }

    pub fn query_disk_perf(_disk: Option<u32>, device: Option<&str>) -> Result<DiskPerfResult, String> {
        let dev = device.ok_or("--device is required on Linux")?;
        let name = Path::new(dev).file_name().and_then(|n| n.to_str()).ok_or("invalid device")?;
        let scheduler = std::fs::read_to_string(format!("/sys/block/{name}/queue/scheduler"))
            .ok()
            .and_then(|s| parse_linux_scheduler(&s));
        let write_cache = std::fs::read_to_string(format!("/sys/block/{name}/queue/write_cache"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let before = read_stat(name);
        let sample_ms = 100u64;
        sleep(Duration::from_millis(sample_ms));
        let after = read_stat(name);

        let (quiet, dr, dw, dro, dwo, qd) = match (before, after) {
            (Some(b), Some(a)) => {
                let dro = a.0.saturating_sub(b.0);
                let dr = a.1.saturating_sub(b.1);
                let dwo = a.2.saturating_sub(b.2);
                let dw = a.3.saturating_sub(b.3);
                let qd = a.4;
                (Some(dr == 0 && dw == 0 && dro == 0 && dwo == 0 && qd == 0), Some(dr), Some(dw), Some(dro), Some(dwo), Some(qd))
            }
            _ => (None, None, None, None, None, None),
        };

        Ok(DiskPerfResult {
            quiet,
            sample_ms,
            delta_read_bytes: dr,
            delta_write_bytes: dw,
            delta_read_ops: dro,
            delta_write_ops: dwo,
            queue_depth: qd,
            io_scheduler: scheduler,
            write_cache_policy: write_cache,
            source: "Linux sysfs block stat & queue".into(),
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::query_disk_perf;

#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn query_disk_perf(_disk: Option<u32>, _device: Option<&str>) -> Result<DiskPerfResult, String> {
    Err("unsupported platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disk_performance_and_assesses_quiet_state() {
        let mut buf = vec![0u8; 88];
        buf[0..8].copy_from_slice(&1024i64.to_le_bytes());
        buf[8..16].copy_from_slice(&4096i64.to_le_bytes());
        buf[40..44].copy_from_slice(&10u32.to_le_bytes());
        buf[44..48].copy_from_slice(&20u32.to_le_bytes());
        buf[48..52].copy_from_slice(&0u32.to_le_bytes());
        buf[52..56].copy_from_slice(&1u32.to_le_bytes());
        let before = parse_disk_performance(&buf).unwrap();
        assert_eq!(before.bytes_read, 1024);
        assert_eq!(before.bytes_written, 4096);

        let quiet = assess_quiet(&before, &before, 100);
        assert_eq!(quiet.quiet, Some(true));
        assert_eq!(quiet.delta_read_bytes, Some(0));

        let mut busy_after = before.clone();
        busy_after.bytes_written += 65536;
        busy_after.write_count += 4;
        let busy = assess_quiet(&before, &busy_after, 100);
        assert_eq!(busy.quiet, Some(false));
        assert_eq!(busy.delta_write_bytes, Some(65536));
    }

    #[test]
    fn parses_linux_scheduler() {
        assert_eq!(parse_linux_scheduler("none [mq-deadline] kyber\n").as_deref(), Some("mq-deadline"));
        assert_eq!(parse_linux_scheduler("[none]\n").as_deref(), Some("none"));
        assert_eq!(parse_linux_scheduler(""), None);
    }
}
