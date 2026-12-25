use serde::Serialize;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::protocol::{EraseMethod, EraseScope};

/// Safety gate: real block-device destructive execution stays disabled unless explicitly
/// enabled on an isolated sacrificial station per `docs/HARDWARE-VALIDATION.md`.
#[derive(Debug, Clone, Copy)]
pub struct HardwareGate {
    pub sacrificial_station_enabled: bool,
}

impl Default for HardwareGate {
    fn default() -> Self {
        Self {
            sacrificial_station_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecPlanPreview {
    pub method: EraseMethod,
    pub scope: EraseScope,
    pub command_description: String,
    pub cdb_or_cdw10: Option<String>,
    pub hardware_gate_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverwriteVerifyResult {
    pub bytes_written: u64,
    pub bytes_verified: u64,
    pub mismatches: u64,
    pub passed: bool,
}

/// Deterministic `splitmix64` matching `native-probe::scan::splitmix64` and `overwrite-stream.js`.
#[inline]
pub fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Builds a bounded SCSI SANITIZE (0x48) CDB for Block Erase (0x02), Crypto Erase (0x03),
/// or Overwrite (0x01) — finite service actions only, never arbitrary CDBs.
pub fn scsi_sanitize_cdb(action: u8) -> Result<[u8; 16], String> {
    if !matches!(action, 0x01 | 0x02 | 0x03) {
        return Err(format!("disallowed SCSI SANITIZE service action: 0x{action:02x}"));
    }
    let mut cdb = [0u8; 16];
    cdb[0] = 0x48; // SANITIZE
    cdb[1] = action & 0x1F;
    Ok(cdb)
}

/// Builds a bounded NVMe Sanitize CDW10 (opcode 0x84): SANACT=2 (Block), 3 (Overwrite), 4 (Crypto).
pub fn nvme_sanitize_cdw10(sanact: u32, owpass: u32) -> Result<u32, String> {
    if !matches!(sanact, 2..=4) {
        return Err(format!("disallowed NVMe SANACT: {sanact}"));
    }
    if owpass > 15 {
        return Err("owpass out of range (0..=15)".into());
    }
    Ok((sanact & 0x7) | ((owpass & 0xF) << 4))
}

/// Builds a bounded ATA SECURITY ERASE UNIT command descriptor (0xF4) — never arbitrary opcodes.
pub fn ata_security_erase_cmd(enhanced: bool) -> u8 {
    let _ = enhanced;
    0xF4 // SECURITY ERASE UNIT
}

pub fn preview_method(method: &EraseMethod, scope: &EraseScope, gate: HardwareGate) -> ExecPlanPreview {
    let (desc, cmd_hex) = match method {
        EraseMethod::Overwrite => ("Host 4 KiB-aligned splitmix64 overwrite + full read-back verify", None),
        EraseMethod::NvmeSanitize => (
            "NVMe Admin Sanitize (0x84, SANACT=Block/Crypto) + Sanitize Status (81h) poll",
            Some(format!("cdw10=0x{:08x}", nvme_sanitize_cdw10(2, 0).unwrap())),
        ),
        EraseMethod::ScsiSanitize => {
            let cdb = scsi_sanitize_cdb(0x02).unwrap();
            let hex: String = cdb.iter().map(|b| format!("{b:02x}")).collect();
            ("SCSI SANITIZE (0x48) + TEST UNIT READY / REQUEST SENSE poll", Some(hex))
        }
        EraseMethod::AtaSanitize => (
            "ATA SECURITY ERASE PREPARE (0xF3) -> SECURITY ERASE UNIT (0xF4)",
            Some(format!("ata_cmd=0x{:02x}", ata_security_erase_cmd(false))),
        ),
    };
    ExecPlanPreview {
        method: method.clone(),
        scope: scope.clone(),
        command_description: desc.into(),
        cdb_or_cdw10: cmd_hex,
        hardware_gate_enabled: gate.sacrificial_station_enabled,
    }
}

/// Executes a bounded host overwrite + read-back verification against a regular image file
/// (never a raw `/dev/` or `\\.\PhysicalDrive` path unless `gate.sacrificial_station_enabled`).
pub fn overwrite_and_verify_file(
    path: &Path,
    seed: u64,
    gate: HardwareGate,
) -> Result<OverwriteVerifyResult, String> {
    let pstr = path.to_string_lossy();
    let is_raw_dev = pstr.starts_with("/dev/") || pstr.starts_with("\\\\.\\");
    if is_raw_dev && !gate.sacrificial_station_enabled {
        return Err("raw device overwrite blocked: sacrificial_station_enabled is false".into());
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !is_raw_dev && !meta.is_file() {
        return Err("target must be a regular file when hardware gate is disabled".into());
    }
    let len = meta.len();
    if len == 0 || len % 4096 != 0 {
        return Err("file length must be a non-zero multiple of 4096".into());
    }
    let blocks = len / 4096;

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("open rw: {e}"))?;

    let mut buf = vec![0u8; 4096];
    for blk in 0..blocks {
        let first_word = blk * 512;
        for (k, slot) in buf.chunks_exact_mut(8).enumerate() {
            let v = splitmix64(seed ^ (first_word + k as u64));
            slot.copy_from_slice(&v.to_le_bytes());
        }
        f.write_all(&buf).map_err(|e| format!("write block {blk}: {e}"))?;
    }
    f.sync_all().map_err(|e| format!("sync: {e}"))?;

    // Verify pass
    f.seek(SeekFrom::Start(0)).map_err(|e| format!("seek: {e}"))?;
    let mut mismatches = 0u64;
    for blk in 0..blocks {
        f.read_exact(&mut buf).map_err(|e| format!("read block {blk}: {e}"))?;
        let first_word = blk * 512;
        let ok = buf.chunks_exact(8).enumerate().all(|(k, slot)| {
            let got = u64::from_le_bytes([
                slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
            ]);
            got == splitmix64(seed ^ (first_word + k as u64))
        });
        if !ok {
            mismatches += 1;
        }
    }

    Ok(OverwriteVerifyResult {
        bytes_written: len,
        bytes_verified: len,
        mismatches,
        passed: mismatches == 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn finite_cdb_and_cdw10_builders_reject_arbitrary_actions() {
        assert_eq!(scsi_sanitize_cdb(0x02).unwrap()[0], 0x48);
        assert!(scsi_sanitize_cdb(0x99).is_err());
        assert_eq!(nvme_sanitize_cdw10(4, 0).unwrap(), 4);
        assert!(nvme_sanitize_cdw10(1, 0).is_err());
        assert!(nvme_sanitize_cdw10(3, 16).is_err());
    }

    #[test]
    fn raw_device_blocked_when_gate_disabled_and_image_overwrite_verifies() {
        let gate = HardwareGate::default();
        assert!(overwrite_and_verify_file(Path::new("/dev/nvme0n1"), 77, gate).is_err());
        assert!(overwrite_and_verify_file(Path::new("\\\\.\\PhysicalDrive0"), 77, gate).is_err());

        let img = std::env::temp_dir().join(format!("fe-exec-test-{}.bin", Uuid::new_v4()));
        std::fs::write(&img, vec![0u8; 4096 * 4]).unwrap();
        let res = overwrite_and_verify_file(&img, 77, gate).unwrap();
        assert!(res.passed);
        assert_eq!(res.bytes_written, 4096 * 4);
        assert_eq!(res.mismatches, 0);
        let _ = std::fs::remove_file(&img);
    }
}
