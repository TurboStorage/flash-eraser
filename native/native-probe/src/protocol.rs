use serde::Serialize;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_DISK_NUMBER: u32 = 4096;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope<T: Serialize> {
    pub schema_version: u32,
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T: Serialize> Envelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: true,
            data: Some(data),
            error: None,
        }
    }
}

impl Envelope<serde_json::Value> {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvmeQueryMode {
    Full,
    Poll,
    Trim,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeProtocol {
    Realtek,
    Asmedia,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpectMode {
    None,
    Zeros,
    Ones,
    Pattern(Vec<u8>),
    Seed(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleTarget {
    Disk(u32),
    Volume(String),
}

#[derive(Debug, Clone)]
pub enum Command {
    Links {
        disk: Option<u32>,
    },
    Mounts,
    Temp {
        disk: u32,
    },
    NvmeQuery {
        disk: Option<u32>,
        device: Option<String>,
        mode: NvmeQueryMode,
        probe_vendor: bool,
        vendor_ids: Vec<u8>,
    },
    UsbBridge {
        disk: Option<u32>,
        device: Option<String>,
        protocol: BridgeProtocol,
    },
    Handles {
        target: HandleTarget,
    },
    ScanDirect {
        path: String,
        offset: u64,
        length: Option<u64>,
        chunk_bytes: usize,
        threads: usize,
        samples: usize,
        reread: bool,
        hash: bool,
        expect: ExpectMode,
        no_bisect: bool,
        max_bad_chunks: u64,
        time_budget_seconds: f64,
        use_io_uring: bool,
    },
    MonitorTick {
        disk: Option<u32>,
        device: Option<String>,
        include_identify: bool,
    },
    DiskPerf {
        disk: Option<u32>,
        device: Option<String>,
    },
    Drivers {
        targets: Vec<DriverTarget>,
    },
}

/// One listed disk to name the drivers of: its number, its device instance ID and its volume GUID paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverTarget {
    pub disk: u32,
    pub instance: String,
    pub volumes: Vec<String>,
}

fn parse_drivers(rest: &[String]) -> Result<Command, String> {
    let mut targets: Vec<DriverTarget> = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        let value = words.next().ok_or_else(|| format!("{word} requires a value"))?;
        match (word.as_str(), targets.last_mut()) {
            ("--disk", _) => targets.push(DriverTarget { disk: parse_disk(value)?, instance: String::new(), volumes: Vec::new() }),
            ("--id", Some(target)) if !value.is_empty() && value.len() <= 400 && !value.chars().any(char::is_control) => target.instance = value.clone(),
            ("--volume", Some(target)) if value.starts_with(r"\\?\Volume{") && value.ends_with(r"}\") && value.len() == 49 => target.volumes.push(value.clone()),
            _ => return Err(format!("unknown or misplaced argument: {word}")),
        }
    }
    if targets.is_empty() || targets.len() > 256 || targets.iter().any(|target| target.instance.is_empty()) {
        return Err("drivers takes --disk N --id ID [--volume PATH] for each disk".into());
    }
    Ok(Command::Drivers { targets })
}

// Note: PartialEq is implemented manually above for Command because f64 doesn't implement Eq,
// so let's implement PartialEq cleanly on ScanDirect fields or derive PartialEq without Eq.
impl PartialEq for Command {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Links { disk: a }, Self::Links { disk: b }) => a == b,
            (Self::Mounts, Self::Mounts) => true,
            (Self::Drivers { targets: a }, Self::Drivers { targets: b }) => a == b,
            (Self::Temp { disk: a }, Self::Temp { disk: b }) => a == b,
            (
                Self::NvmeQuery {
                    disk: d1,
                    device: dev1,
                    mode: m1,
                    probe_vendor: p1,
                    vendor_ids: v1,
                },
                Self::NvmeQuery {
                    disk: d2,
                    device: dev2,
                    mode: m2,
                    probe_vendor: p2,
                    vendor_ids: v2,
                },
            ) => d1 == d2 && dev1 == dev2 && m1 == m2 && p1 == p2 && v1 == v2,
            (
                Self::UsbBridge {
                    disk: d1,
                    device: dev1,
                    protocol: p1,
                },
                Self::UsbBridge {
                    disk: d2,
                    device: dev2,
                    protocol: p2,
                },
            ) => d1 == d2 && dev1 == dev2 && p1 == p2,
            (Self::Handles { target: a }, Self::Handles { target: b }) => a == b,
            (
                Self::MonitorTick {
                    disk: d1,
                    device: dev1,
                    include_identify: i1,
                },
                Self::MonitorTick {
                    disk: d2,
                    device: dev2,
                    include_identify: i2,
                },
            ) => d1 == d2 && dev1 == dev2 && i1 == i2,
            (
                Self::DiskPerf {
                    disk: d1,
                    device: dev1,
                },
                Self::DiskPerf {
                    disk: d2,
                    device: dev2,
                },
            ) => d1 == d2 && dev1 == dev2,
            _ => false,
        }
    }
}

fn parse_disk(s: &str) -> Result<u32, String> {
    let n: u32 = s.parse().map_err(|_| format!("invalid disk number: {s}"))?;
    if n > MAX_DISK_NUMBER {
        return Err(format!("disk number out of range (0..={MAX_DISK_NUMBER})"));
    }
    Ok(n)
}

pub fn validate_linux_dev(s: &str) -> Result<String, String> {
    if !s.starts_with("/dev/") || s.len() > 64 {
        return Err("invalid device path".into());
    }
    let name = &s[5..];
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return Err("invalid device name".into());
    }
    Ok(s.to_string())
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let sub = args.first().map(String::as_str).ok_or_else(|| "missing subcommand".to_string())?;
    let rest = &args[1..];
    match sub {
        "links" => {
            let mut disk = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        let v = rest.get(i).ok_or("--disk requires a value")?;
                        disk = Some(parse_disk(v)?);
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            Ok(Command::Links { disk })
        }
        "drivers" => parse_drivers(rest),
        "mounts" => {
            if !rest.is_empty() {
                return Err(format!("unknown argument: {}", rest[0]));
            }
            Ok(Command::Mounts)
        }
        "temp" => {
            let mut disk = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        let v = rest.get(i).ok_or("--disk requires a value")?;
                        disk = Some(parse_disk(v)?);
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            Ok(Command::Temp {
                disk: disk.ok_or("--disk is required")?,
            })
        }
        "nvme-query" => {
            let mut disk = None;
            let mut device = None;
            let mut mode = NvmeQueryMode::Full;
            let mut probe_vendor = false;
            let mut vendor_ids = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        disk = Some(parse_disk(rest.get(i).ok_or("--disk requires a value")?)?);
                    }
                    "--device" => {
                        i += 1;
                        device = Some(validate_linux_dev(rest.get(i).ok_or("--device requires a value")?)?);
                    }
                    "--mode" => {
                        i += 1;
                        mode = match rest.get(i).ok_or("--mode requires a value")?.as_str() {
                            "full" => NvmeQueryMode::Full,
                            "poll" => NvmeQueryMode::Poll,
                            "trim" => NvmeQueryMode::Trim,
                            m => return Err(format!("invalid mode: {m}")),
                        };
                    }
                    "--probe-vendor" => probe_vendor = true,
                    "--vendor-ids" => {
                        i += 1;
                        let raw = rest.get(i).ok_or("--vendor-ids requires a value")?;
                        for tok in raw.split(',').filter(|t| !t.is_empty()) {
                            let id = if let Some(h) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
                                u8::from_str_radix(h, 16).map_err(|_| format!("invalid vendor log id: {tok}"))?
                            } else {
                                tok.parse::<u8>().map_err(|_| format!("invalid vendor log id: {tok}"))?
                            };
                            if id < 0xC0 {
                                return Err(format!("vendor log id out of range (0xC0..=0xFF): {tok}"));
                            }
                            vendor_ids.push(id);
                        }
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            if disk.is_none() && device.is_none() {
                return Err("--disk or --device is required".into());
            }
            Ok(Command::NvmeQuery {
                disk,
                device,
                mode,
                probe_vendor,
                vendor_ids,
            })
        }
        "usb-bridge" => {
            let mut disk = None;
            let mut device = None;
            let mut protocol = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        disk = Some(parse_disk(rest.get(i).ok_or("--disk requires a value")?)?);
                    }
                    "--device" => {
                        i += 1;
                        device = Some(validate_linux_dev(rest.get(i).ok_or("--device requires a value")?)?);
                    }
                    "--protocol" => {
                        i += 1;
                        protocol = Some(match rest.get(i).ok_or("--protocol requires a value")?.as_str() {
                            "realtek" => BridgeProtocol::Realtek,
                            "asmedia" => BridgeProtocol::Asmedia,
                            p => return Err(format!("unsupported bridge protocol: {p}")),
                        });
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            if disk.is_none() && device.is_none() {
                return Err("--disk or --device is required".into());
            }
            Ok(Command::UsbBridge {
                disk,
                device,
                protocol: protocol.ok_or("--protocol is required")?,
            })
        }
        "handles" => {
            let mut disk = None;
            let mut volume = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        disk = Some(parse_disk(rest.get(i).ok_or("--disk requires a value")?)?);
                    }
                    "--volume" => {
                        i += 1;
                        let v = rest.get(i).ok_or("--volume requires a value")?;
                        if v.is_empty() || v.len() > 128 || v.contains('\0') {
                            return Err("invalid volume specifier".into());
                        }
                        volume = Some(v.clone());
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            let target = match (disk, volume) {
                (Some(d), None) => HandleTarget::Disk(d),
                (None, Some(v)) => HandleTarget::Volume(v),
                _ => return Err("specify exactly one of --disk or --volume".into()),
            };
            Ok(Command::Handles { target })
        }
        "scan-direct" => {
            let mut path = None;
            let mut offset = 0u64;
            let mut length = None;
            let mut chunk_mib = 4usize;
            let mut threads = 8usize;
            let mut samples = 0usize;
            let mut reread = false;
            let mut hash = true;
            let mut expect = ExpectMode::None;
            let mut no_bisect = false;
            let mut max_bad_chunks = 0u64;
            let mut time_budget_seconds = 0.0f64;
            let mut use_io_uring = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--path" => {
                        i += 1;
                        let p = rest.get(i).ok_or("--path requires a value")?;
                        if p.is_empty() || p.len() > 4096 || p.contains('\0') {
                            return Err("invalid path".into());
                        }
                        path = Some(p.clone());
                    }
                    "--offset" => {
                        i += 1;
                        offset = rest.get(i).ok_or("--offset requires a value")?.parse().map_err(|_| "invalid offset")?;
                    }
                    "--length" => {
                        i += 1;
                        length = Some(rest.get(i).ok_or("--length requires a value")?.parse().map_err(|_| "invalid length")?);
                    }
                    "--chunk-mib" => {
                        i += 1;
                        chunk_mib = rest.get(i).ok_or("--chunk-mib requires a value")?.parse().map_err(|_| "invalid chunk-mib")?;
                        if ![1, 2, 4, 8, 16].contains(&chunk_mib) {
                            return Err("chunk-mib must be 1, 2, 4, 8, or 16".into());
                        }
                    }
                    "--threads" => {
                        i += 1;
                        threads = rest.get(i).ok_or("--threads requires a value")?.parse().map_err(|_| "invalid threads")?;
                        if threads == 0 || threads > 64 {
                            return Err("threads must be 1..=64".into());
                        }
                    }
                    "--samples" => {
                        i += 1;
                        samples = rest.get(i).ok_or("--samples requires a value")?.parse().map_err(|_| "invalid samples")?;
                    }
                    "--reread" => reread = true,
                    "--no-hash" => hash = false,
                    "--no-bisect" => no_bisect = true,
                    "--io-uring" => use_io_uring = true,
                    "--max-bad-chunks" => {
                        i += 1;
                        max_bad_chunks = rest.get(i).ok_or("--max-bad-chunks requires a value")?.parse().map_err(|_| "invalid max-bad-chunks")?;
                    }
                    "--time-budget-seconds" => {
                        i += 1;
                        time_budget_seconds = rest.get(i).ok_or("--time-budget-seconds requires a value")?.parse().map_err(|_| "invalid time-budget-seconds")?;
                        if !time_budget_seconds.is_finite() || time_budget_seconds < 0.0 {
                            return Err("invalid time-budget-seconds".into());
                        }
                    }
                    "--expect" => {
                        i += 1;
                        let mode = rest.get(i).ok_or("--expect requires a value")?.as_str();
                        expect = match mode {
                            "none" => ExpectMode::None,
                            "zeros" => ExpectMode::Zeros,
                            "ones" => ExpectMode::Ones,
                            "pattern" => {
                                i += 1;
                                let hex = rest.get(i).ok_or("--expect pattern requires hex bytes")?;
                                ExpectMode::Pattern(decode_hex_bytes(hex)?)
                            }
                            "seed" => {
                                i += 1;
                                let s = rest.get(i).ok_or("--expect seed requires u64")?;
                                ExpectMode::Seed(s.parse().map_err(|_| "invalid seed")?)
                            }
                            other => return Err(format!("invalid expect mode: {other}")),
                        };
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            Ok(Command::ScanDirect {
                path: path.ok_or("--path is required")?,
                offset,
                length,
                chunk_bytes: chunk_mib * 1024 * 1024,
                threads,
                samples,
                reread,
                hash,
                expect,
                no_bisect,
                max_bad_chunks,
                time_budget_seconds,
                use_io_uring,
            })
        }
        "monitor-tick" => {
            let mut disk = None;
            let mut device = None;
            let mut include_identify = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        disk = Some(parse_disk(rest.get(i).ok_or("--disk requires a value")?)?);
                    }
                    "--device" => {
                        i += 1;
                        device = Some(validate_linux_dev(rest.get(i).ok_or("--device requires a value")?)?);
                    }
                    "--identify" => include_identify = true,
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            if disk.is_none() && device.is_none() {
                return Err("--disk or --device is required".into());
            }
            Ok(Command::MonitorTick {
                disk,
                device,
                include_identify,
            })
        }
        "disk-perf" => {
            let mut disk = None;
            let mut device = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--disk" => {
                        i += 1;
                        disk = Some(parse_disk(rest.get(i).ok_or("--disk requires a value")?)?);
                    }
                    "--device" => {
                        i += 1;
                        device = Some(validate_linux_dev(rest.get(i).ok_or("--device requires a value")?)?);
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
                i += 1;
            }
            if disk.is_none() && device.is_none() {
                return Err("--disk or --device is required".into());
            }
            Ok(Command::DiskPerf { disk, device })
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > 8192 {
        return Err("pattern hex must be non-empty even length <= 8192".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for pair in b.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex")?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| "invalid hex")?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_subcommand_and_arbitrary_flags() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["raw-ioctl".into()]).is_err());
        assert!(parse_args(&["links".into(), "--bogus".into()]).is_err());
        assert!(parse_args(&["temp".into(), "--disk".into(), "9999".into()]).is_err());
        assert!(parse_args(&["usb-bridge".into(), "--disk".into(), "1".into(), "--protocol".into(), "jmicron".into()]).is_err());
        assert!(parse_args(&["nvme-query".into(), "--disk".into(), "1".into(), "--vendor-ids".into(), "0x02".into()]).is_err());
    }

    #[test]
    fn parses_valid_typed_subcommands() {
        assert_eq!(parse_args(&["mounts".into()]).unwrap(), Command::Mounts);
        assert_eq!(
            parse_args(&["temp".into(), "--disk".into(), "2".into()]).unwrap(),
            Command::Temp { disk: 2 }
        );
        assert_eq!(
            parse_args(&[
                "nvme-query".into(),
                "--disk".into(),
                "0".into(),
                "--mode".into(),
                "trim".into()
            ])
            .unwrap(),
            Command::NvmeQuery {
                disk: Some(0),
                device: None,
                mode: NvmeQueryMode::Trim,
                probe_vendor: false,
                vendor_ids: vec![],
            }
        );
        assert_eq!(
            parse_args(&[
                "usb-bridge".into(),
                "--disk".into(),
                "3".into(),
                "--protocol".into(),
                "realtek".into()
            ])
            .unwrap(),
            Command::UsbBridge {
                disk: Some(3),
                device: None,
                protocol: BridgeProtocol::Realtek,
            }
        );
    }

    #[test]
    fn envelope_serializes_schema_version_one() {
        let json = serde_json::to_string(&Envelope::ok(serde_json::json!({ "x": 1 }))).unwrap();
        assert!(json.contains("\"schemaVersion\":1"));
        assert!(json.contains("\"ok\":true"));
        let err = serde_json::to_string(&Envelope::err("nope")).unwrap();
        assert!(err.contains("\"schemaVersion\":1"));
        assert!(err.contains("\"ok\":false"));
        assert!(err.contains("\"error\":\"nope\""));
    }
}

#[cfg(test)]
mod driver_arguments {
    use super::*;

    fn parse(words: &[&str]) -> Result<Command, String> {
        parse_args(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn each_disk_takes_its_id_and_volumes() {
        let volume = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\";
        let got = parse(&["drivers", "--disk", "0", "--id", r"SCSI\DISK\1", "--volume", volume, "--disk", "2", "--id", r"USBSTOR\DISK\2"]).unwrap();
        let target = |disk, instance: &str, volumes: &[&str]| DriverTarget { disk, instance: instance.into(), volumes: volumes.iter().map(|v| v.to_string()).collect() };
        assert_eq!(got, Command::Drivers { targets: vec![target(0, r"SCSI\DISK\1", &[volume]), target(2, r"USBSTOR\DISK\2", &[])] });
        for bad in [&["drivers"][..], &["drivers", "--id", "x"], &["drivers", "--disk", "0"], &["drivers", "--disk", "0", "--id", "x", "--volume", r"C:\"], &["drivers", "--disk", "0", "--id"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
