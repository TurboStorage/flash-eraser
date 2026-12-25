#[cfg(windows)]
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Serialize;
use std::collections::BTreeMap;

use crate::protocol::BridgeProtocol;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeQueryResult {
    pub usb_id: Option<String>,
    pub bridge_name: Option<String>,
    pub protocol: String,
    pub open_error: Option<String>,
    pub sections: BTreeMap<String, BridgeSection>,
}

pub fn allowlisted_bridge(usb_id: &str) -> Option<(&'static str, BridgeProtocol)> {
    match usb_id.to_ascii_lowercase().as_str() {
        "0bda:9210" => Some(("Realtek RTL9210", BridgeProtocol::Realtek)),
        "0bda:9211" => Some(("Realtek RTL9211", BridgeProtocol::Realtek)),
        "0bda:9220" => Some(("Realtek RTL9220", BridgeProtocol::Realtek)),
        "174c:2362" => Some(("ASMedia ASM2362", BridgeProtocol::Asmedia)),
        "174c:2364" => Some(("ASMedia ASM2364", BridgeProtocol::Asmedia)),
        _ => None,
    }
}

/// Only Identify Controller and Identify Namespace 1 go through a bridge. Get Log Page is
/// refused: the Realtek E4h and ASMedia E6h CDBs carry only the low byte(s) of CDW10 and cannot
/// set RAE (bit 15), so a log read through them could clear a pending asynchronous event.
fn check_read(opcode: u8, cdw10: u32, nsid: u32) -> Result<(), String> {
    if opcode == 0x06 && (cdw10 == 1 || (cdw10 == 0 && nsid == 1)) {
        return Ok(());
    }
    Err("only Identify is allowed through a bridge (log reads cannot carry RAE)".into())
}

pub fn realtek_cdb(opcode: u8, cdw10: u32, nsid: u32, size: usize) -> Result<[u8; 16], String> {
    check_read(opcode, cdw10, nsid)?;
    if size > u16::MAX as usize {
        return Err("size overflow".into());
    }
    let mut c = [0u8; 16];
    c[0] = 0xE4;
    c[1..3].copy_from_slice(&(size as u16).to_le_bytes());
    c[3] = opcode;
    c[4] = (cdw10 & 0xFF) as u8;
    Ok(c)
}

pub fn asmedia_cdb(opcode: u8, cdw10: u32, nsid: u32, cdw12: u32, cdw13: u32) -> Result<[u8; 16], String> {
    check_read(opcode, cdw10, nsid)?;
    let mut c = [0u8; 16];
    let hi = ((cdw10 >> 16) & 0xFFFF) as u16;
    c[0] = 0xE6;
    c[1] = opcode;
    c[3] = (cdw10 & 0xFF) as u8;
    c[6] = (hi >> 8) as u8;
    c[7] = (hi & 0xFF) as u8;
    c[8..12].copy_from_slice(&cdw13.to_be_bytes());
    c[12..16].copy_from_slice(&cdw12.to_be_bytes());
    Ok(c)
}

pub fn bridge_reads(protocol: &BridgeProtocol) -> Result<Vec<(&'static str, [u8; 16], usize)>, String> {
    // Identify only: no Get Log Page through a bridge (see check_read).
    let specs: [(&'static str, u8, u32, u32, usize); 2] = [
        ("identifyController", 0x06, 1, 0, 4096),
        ("identifyNamespace", 0x06, 0, 1, 4096),
    ];
    let mut out = Vec::with_capacity(specs.len());
    for (name, op, cdw10, nsid, size) in specs {
        let cdb = match protocol {
            BridgeProtocol::Realtek => realtek_cdb(op, cdw10, nsid, size)?,
            BridgeProtocol::Asmedia => asmedia_cdb(op, cdw10, nsid, 0, 0)?,
        };
        out.push((name, cdb, size));
    }
    Ok(out)
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::discovery::{open_dev, query_links};
    use std::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows::Win32::System::IO::DeviceIoControl;

    const IOCTL_SCSI_PASS_THROUGH_DIRECT: u32 = 0x0004_D014;
    const SCSI_IOCTL_DATA_IN: u8 = 1;

    #[repr(C)]
    struct ScsiPassThroughDirect {
        length: u16,
        scsi_status: u8,
        path_id: u8,
        target_id: u8,
        lun: u8,
        cdb_length: u8,
        sense_info_length: u8,
        data_in: u8,
        data_transfer_length: u32,
        time_out_value: u32,
        data_buffer: *mut c_void,
        sense_info_offset: u32,
        cdb: [u8; 16],
    }

    #[repr(C)]
    struct SptdBuf {
        spt: ScsiPassThroughDirect,
        sense: [u8; 32],
    }

    fn sptd_read_in(h: HANDLE, cdb: &[u8; 16], length: usize) -> Result<Vec<u8>, String> {
        let mut data = vec![0u8; length];
        let spt_len = std::mem::size_of::<ScsiPassThroughDirect>();
        let mut buf = SptdBuf {
            spt: ScsiPassThroughDirect {
                length: spt_len as u16,
                scsi_status: 0,
                path_id: 0,
                target_id: 0,
                lun: 0,
                cdb_length: 16,
                sense_info_length: 32,
                data_in: SCSI_IOCTL_DATA_IN,
                data_transfer_length: length as u32,
                time_out_value: 10,
                data_buffer: data.as_mut_ptr() as *mut c_void,
                sense_info_offset: spt_len as u32,
                cdb: *cdb,
            },
            sense: [0u8; 32],
        };
        let mut returned = 0u32;
        let total = std::mem::size_of::<SptdBuf>() as u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_SCSI_PASS_THROUGH_DIRECT,
                Some(&buf as *const _ as *const c_void),
                total,
                Some(&mut buf as *mut _ as *mut c_void),
                total,
                Some(&mut returned),
                None,
            )
        }
        .is_ok();
        if !ok {
            return Err(format!("{}", std::io::Error::last_os_error()));
        }
        if buf.spt.scsi_status != 0 {
            return Err(format!("SCSI status 0x{:02x}", buf.spt.scsi_status));
        }
        Ok(data)
    }

    pub fn run_usb_bridge(
        disk: Option<u32>,
        _device: Option<&str>,
        protocol: &BridgeProtocol,
    ) -> Result<BridgeQueryResult, String> {
        let disk = disk.ok_or("--disk is required on Windows")?;
        let proto_name = match protocol {
            BridgeProtocol::Realtek => "realtek",
            BridgeProtocol::Asmedia => "asmedia",
        };
        // Enforce strict VID:PID allowlist via SetupAPI link discovery before touching the drive.
        let links = query_links(Some(disk))?;
        let entry = links
            .disks
            .get(&disk.to_string())
            .ok_or_else(|| format!("disk {disk} not found in SetupAPI"))?;
        let usb = entry
            .usb
            .as_ref()
            .ok_or_else(|| format!("disk {disk} is not attached via USB"))?;
        let (bname, bproto) = allowlisted_bridge(&usb.usb_id)
            .ok_or_else(|| format!("USB VID:PID {} is not in the bridge allowlist", usb.usb_id))?;
        if bproto != *protocol {
            return Err(format!(
                "bridge {} uses {:?}, requested {proto_name}",
                usb.usb_id, bproto
            ));
        }

        let mut res = BridgeQueryResult {
            usb_id: Some(usb.usb_id.clone()),
            bridge_name: Some(bname.to_string()),
            protocol: proto_name.to_string(),
            open_error: None,
            sections: BTreeMap::new(),
        };

        let path = format!("\\\\.\\PhysicalDrive{disk}");
        let Some(h) = open_dev(&path, GENERIC_READ.0 | GENERIC_WRITE.0) else {
            res.open_error = Some(format!("{}", std::io::Error::last_os_error()));
            return Ok(res);
        };

        let reads = bridge_reads(protocol)?;
        for (name, cdb, size) in reads {
            match sptd_read_in(h, &cdb, size) {
                Ok(data) => {
                    res.sections.insert(
                        name.to_string(),
                        BridgeSection {
                            data: Some(B64.encode(data)),
                            error: None,
                        },
                    );
                }
                Err(e) => {
                    res.sections.insert(
                        name.to_string(),
                        BridgeSection {
                            data: None,
                            error: Some(e),
                        },
                    );
                }
            }
        }
        unsafe { let _ = CloseHandle(h); }
        Ok(res)
    }
}

#[cfg(windows)]
pub use win::run_usb_bridge;

#[cfg(not(windows))]
pub fn run_usb_bridge(
    _disk: Option<u32>,
    device: Option<&str>,
    protocol: &BridgeProtocol,
) -> Result<BridgeQueryResult, String> {
    let dev = device.ok_or("--device is required on Linux")?;
    let proto_name = match protocol {
        BridgeProtocol::Realtek => "realtek",
        BridgeProtocol::Asmedia => "asmedia",
    };
    let _reads = bridge_reads(protocol)?;
    // SG_IO pass-through can be implemented via libc::ioctl(SG_IO = 0x2285) when needed;
    // bridges.js on Linux also falls back to /usr/bin/sg_raw.
    Err(format!("Linux native SG_IO for {dev} ({proto_name}) falls back to sg_raw"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_allowlist_and_cdbs_match_smartmontools() {
        assert_eq!(allowlisted_bridge("0BDA:9210").unwrap().0, "Realtek RTL9210");
        assert_eq!(allowlisted_bridge("174C:2362").unwrap().0, "ASMedia ASM2362");
        assert!(allowlisted_bridge("152D:0583").is_none()); // JMicron not allowed
        assert!(allowlisted_bridge("1234:5678").is_none());

        let rtl = realtek_cdb(0x06, 1, 0, 4096).unwrap();
        let hex: String = rtl.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "e4001006010000000000000000000000");

        let asm = asmedia_cdb(0x06, 1, 0, 0, 0).unwrap();
        assert_eq!(asm[0], 0xE6);
        assert_eq!(asm[1], 0x06);
        assert_eq!(asm[3], 0x01);

        assert!(realtek_cdb(0x02, 2, 0, 4096).is_err());
        assert!(realtek_cdb(0x84, 4, 0, 0).is_err());
        assert!(asmedia_cdb(0x80, 0, 1, 0, 0).is_err());
    }

    #[test]
    fn bridges_send_no_log_reads() {
        // Get Log Page cannot carry RAE through E4h/E6h, so it is refused for every LID and NSID.
        for cdw10 in [2u32, (127 << 16) | 2, (127 << 16) | 0x8002, (127 << 16) | 1, (127 << 16) | 3] {
            for nsid in [0u32, 0xFFFF_FFFF] {
                assert!(realtek_cdb(0x02, cdw10, nsid, 512).is_err());
                assert!(asmedia_cdb(0x02, cdw10, nsid, 0, 0).is_err());
            }
        }
        for proto in [BridgeProtocol::Realtek, BridgeProtocol::Asmedia] {
            let reads = bridge_reads(&proto).unwrap();
            let names: Vec<&str> = reads.iter().map(|r| r.0).collect();
            assert_eq!(names, ["identifyController", "identifyNamespace"]);
            for (name, cdb, _) in &reads {
                let opcode = match proto {
                    BridgeProtocol::Realtek => cdb[3],
                    BridgeProtocol::Asmedia => cdb[1],
                };
                assert_eq!(opcode, 0x06, "{name} must be Identify");
            }
        }
    }

}
