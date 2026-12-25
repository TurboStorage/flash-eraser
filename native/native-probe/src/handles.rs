use serde::Serialize;
use std::collections::HashSet;

use crate::protocol::HandleTarget;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleInfo {
    pub pid: u32,
    pub process_name: String,
    pub path: String,
    pub dos_path: Option<String>,
    pub access_mask: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HandlesResult {
    pub target_prefixes: Vec<String>,
    pub holders: Vec<HandleInfo>,
    pub skipped_blacklisted: usize,
    pub limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlacklistKey {
    Object(u64),
    PidHandle(u32, usize),
}

/// Tracks kernel `FILE_OBJECT` pointers (or `(pid, handle)` pairs when unprivileged)
/// whose `GetFinalPathNameByHandleW` timed out (>120 ms), so they are never queried twice.
#[derive(Debug, Default)]
pub struct BlacklistState {
    stuck: HashSet<BlacklistKey>,
    pub skipped_count: usize,
}

impl BlacklistState {
    pub fn key_for(object: u64, pid: u32, handle: usize) -> BlacklistKey {
        if object != 0 {
            BlacklistKey::Object(object)
        } else {
            BlacklistKey::PidHandle(pid, handle)
        }
    }

    pub fn is_blocked(&mut self, key: &BlacklistKey) -> bool {
        if self.stuck.contains(key) {
            self.skipped_count += 1;
            true
        } else {
            false
        }
    }

    pub fn mark_stuck(&mut self, key: BlacklistKey) {
        self.stuck.insert(key);
    }

    pub fn len(&self) -> usize {
        self.stuck.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumePrefix {
    pub nt_prefix: String,
    pub display_prefix: Option<String>,
}

/// Case-insensitively matches an NT handle path (e.g. `\Device\HarddiskVolume3\dir\file.txt`)
/// against a list of target `\Device\HarddiskVolumeN` prefixes, returning the matched prefix
/// and an optional DOS display path (e.g. `D:\dir\file.txt`).
pub fn match_nt_prefix(nt_path: &str, prefixes: &[VolumePrefix]) -> Option<(String, Option<String>)> {
    let low = nt_path.to_ascii_lowercase();
    for p in prefixes {
        let p_clean = p.nt_prefix.trim_end_matches('\\');
        let p_low = p_clean.to_ascii_lowercase();
        if low == p_low {
            return Some((p_clean.to_string(), p.display_prefix.clone()));
        }
        if low.len() > p_low.len()
            && low.starts_with(&p_low)
            && nt_path.as_bytes().get(p_clean.len()) == Some(&b'\\')
        {
            let rest = &nt_path[p_clean.len()..];
            let dos = p
                .display_prefix
                .as_ref()
                .map(|d| format!("{}{}", d.trim_end_matches('\\'), rest));
            return Some((p_clean.to_string(), dos));
        }
    }
    None
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::discovery::{ioctl, open_dev};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
    use std::time::Duration;
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE, LUID,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FindFirstVolumeW, FindNextVolumeW,
        FindVolumeClose, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileType, GetFinalPathNameByHandleW,
        GetLogicalDrives, OPEN_EXISTING, QueryDosDeviceW, VOLUME_NAME_NT,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_DUP_HANDLE,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    };

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, ret_len: *mut u32) -> i32;
    }

    const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    const HANDLE_TIMEOUT_MS: u64 = 120;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Entry {
        object: usize,
        pid: usize,
        handle: usize,
        access: u32,
        backtrace: u16,
        type_index: u16,
        attributes: u32,
        reserved: u32,
    }

    pub fn enable_debug_privilege() {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
                return;
            }
            let mut luid = LUID::default();
            let name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
            if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(name.as_ptr()), &mut luid).is_ok() {
                let mut tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    ..Default::default()
                };
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
            }
            let _ = CloseHandle(token);
        }
    }

    fn snapshot() -> Vec<Entry> {
        let mut len: u32 = 1 << 22;
        loop {
            let mut buf = vec![0u8; len as usize];
            let mut ret = 0u32;
            let st = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_EXTENDED_HANDLE_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    len,
                    &mut ret,
                )
            };
            if st == STATUS_INFO_LENGTH_MISMATCH {
                len = (ret.max(len) as u64 * 3 / 2).min(1 << 30) as u32;
                continue;
            }
            if st < 0 {
                return Vec::new();
            }
            let head = std::mem::size_of::<usize>() * 2;
            let count = unsafe { *(buf.as_ptr() as *const usize) };
            let max = (buf.len().saturating_sub(head)) / std::mem::size_of::<Entry>();
            let count = count.min(max);
            let first = unsafe { buf.as_ptr().add(head) as *const Entry };
            return (0..count)
                .map(|i| unsafe { std::ptr::read_unaligned(first.add(i)) })
                .collect();
        }
    }

    fn encode_wide_z(s: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn file_type_index() -> Option<u16> {
        let own = std::process::id() as usize;
        let exe = encode_wide_z(std::env::current_exe().ok()?.as_os_str());
        let h = unsafe {
            CreateFileW(
                PCWSTR(exe.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .ok()?;
        let fresh = snapshot();
        let idx = fresh
            .iter()
            .find(|e| e.pid == own && e.handle == h.0 as usize)
            .map(|e| e.type_index);
        unsafe {
            let _ = CloseHandle(h);
        }
        idx
    }

    fn query_dup(dup: HANDLE) -> Option<String> {
        unsafe {
            let out = if GetFileType(dup) == FILE_TYPE_DISK {
                let mut buf = vec![0u16; 1024];
                let n = GetFinalPathNameByHandleW(
                    dup,
                    &mut buf,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NT.0),
                ) as usize;
                if n > 0 && n < buf.len() {
                    Some(String::from_utf16_lossy(&buf[..n]))
                } else {
                    None
                }
            } else {
                None
            };
            let _ = CloseHandle(dup);
            out
        }
    }

    struct Querier {
        tx: SyncSender<usize>,
        rx: Receiver<Option<String>>,
    }

    impl Querier {
        fn new() -> Self {
            let (tx, wrx) = sync_channel::<usize>(1);
            let (wtx, rx) = sync_channel::<Option<String>>(1);
            let _ = std::thread::Builder::new()
                .name("fe-handle-query".into())
                .spawn(move || {
                    while let Ok(h) = wrx.recv() {
                        if wtx.send(query_dup(HANDLE(h as *mut c_void))).is_err() {
                            break;
                        }
                    }
                });
            Self { tx, rx }
        }

        fn ask(&mut self, dup: HANDLE) -> (Option<String>, bool) {
            if self.tx.send(dup.0 as usize).is_err() {
                *self = Querier::new();
                return (None, false);
            }
            match self.rx.recv_timeout(Duration::from_millis(HANDLE_TIMEOUT_MS)) {
                Ok(p) => (p, false),
                Err(_) => {
                    *self = Querier::new();
                    (None, true)
                }
            }
        }
    }

    fn query_dos_device(name: &str) -> Option<String> {
        let h = HSTRING::from(name);
        let mut buf = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(PCWSTR(h.as_ptr()), Some(&mut buf)) } as usize;
        if n == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(n);
        let s = String::from_utf16_lossy(&buf[..end]);
        if s.is_empty() { None } else { Some(s) }
    }

    fn drive_letter_nt_map() -> HashMap<String, String> {
        let mut map = HashMap::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let dos = format!("{letter}:");
            if let Some(nt) = query_dos_device(&dos) {
                map.insert(nt.to_ascii_lowercase(), dos);
            }
        }
        map
    }

    fn volume_disk_numbers(vol_guid_no_slash: &str) -> Vec<u32> {
        let Some(h) = open_dev(vol_guid_no_slash, 0) else {
            return Vec::new();
        };
        let mut out = [0u8; 512];
        let got = ioctl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out);
        unsafe {
            let _ = CloseHandle(h);
        }
        let Some(len) = got else { return Vec::new() };
        if len < 8 {
            return Vec::new();
        }
        let count = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
        let mut disks = Vec::new();
        for i in 0..count.min(16) {
            let off = 8 + i * 24;
            if off + 4 > len {
                break;
            }
            disks.push(u32::from_le_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]));
        }
        disks
    }

    fn resolve_target_prefixes(target: &HandleTarget) -> Result<Vec<VolumePrefix>, String> {
        let letters = drive_letter_nt_map();
        match target {
            HandleTarget::Volume(v) => {
                let trimmed = v.trim().trim_end_matches('\\');
                if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
                    let nt = query_dos_device(trimmed)
                        .ok_or_else(|| format!("drive letter {trimmed} not mapped"))?;
                    return Ok(vec![VolumePrefix {
                        nt_prefix: nt,
                        display_prefix: Some(trimmed.to_ascii_uppercase()),
                    }]);
                }
                if trimmed.to_ascii_lowercase().starts_with("\\device\\") {
                    let disp = letters.get(&trimmed.to_ascii_lowercase()).cloned();
                    return Ok(vec![VolumePrefix {
                        nt_prefix: trimmed.to_string(),
                        display_prefix: disp,
                    }]);
                }
                // Expect \\?\Volume{GUID} or Volume{GUID}
                let guid_part = trimmed
                    .strip_prefix("\\\\?\\")
                    .or_else(|| trimmed.strip_prefix("\\??\\"))
                    .unwrap_or(trimmed);
                let nt = query_dos_device(guid_part)
                    .ok_or_else(|| format!("volume {trimmed} not found via QueryDosDeviceW"))?;
                let disp = letters.get(&nt.to_ascii_lowercase()).cloned();
                Ok(vec![VolumePrefix {
                    nt_prefix: nt,
                    display_prefix: disp,
                }])
            }
            HandleTarget::Disk(disk) => {
                let mut prefixes = Vec::new();
                let mut buf = [0u16; 260];
                let h_find = unsafe { FindFirstVolumeW(&mut buf) }
                    .map_err(|e| format!("FindFirstVolumeW failed: {e}"))?;
                if h_find == INVALID_HANDLE_VALUE {
                    return Ok(prefixes);
                }
                loop {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    let vol_slash = String::from_utf16_lossy(&buf[..end]);
                    let vol_no_slash = vol_slash.trim_end_matches('\\');
                    if volume_disk_numbers(vol_no_slash).contains(disk) {
                        let guid_name = vol_no_slash.strip_prefix("\\\\?\\").unwrap_or(vol_no_slash);
                        if let Some(nt) = query_dos_device(guid_name) {
                            let disp = letters.get(&nt.to_ascii_lowercase()).cloned();
                            prefixes.push(VolumePrefix {
                                nt_prefix: nt,
                                display_prefix: disp,
                            });
                        }
                    }
                    if unsafe { FindNextVolumeW(h_find, &mut buf) }.is_err() {
                        break;
                    }
                }
                unsafe {
                    let _ = FindVolumeClose(h_find);
                }
                Ok(prefixes)
            }
        }
    }

    fn process_name(pid: u32, cache: &mut HashMap<u32, String>) -> String {
        if let Some(n) = cache.get(&pid) {
            return n.clone();
        }
        let name = unsafe {
            let Ok(ph) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                let s = format!("pid {pid}");
                cache.insert(pid, s.clone());
                return s;
            };
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(
                ph,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
            .is_ok();
            let _ = CloseHandle(ph);
            if ok && size > 0 {
                let full = String::from_utf16_lossy(&buf[..size as usize]);
                full.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&full)
                    .trim_end_matches(".exe")
                    .to_string()
            } else {
                format!("pid {pid}")
            }
        };
        cache.insert(pid, name.clone());
        name
    }

    pub fn find_handles(target: &HandleTarget) -> Result<HandlesResult, String> {
        enable_debug_privilege();
        let prefixes = resolve_target_prefixes(target)?;
        if prefixes.is_empty() {
            return Ok(HandlesResult {
                target_prefixes: Vec::new(),
                holders: Vec::new(),
                skipped_blacklisted: 0,
                limited: false,
            });
        }
        let target_prefixes: Vec<String> = prefixes.iter().map(|p| p.nt_prefix.clone()).collect();
        let Some(ti) = file_type_index() else {
            return Err("could not resolve File object type index".into());
        };

        let own = std::process::id();
        let mut querier = Querier::new();
        let mut blacklist = BlacklistState::default();
        let mut procs: HashMap<u32, Option<HANDLE>> = HashMap::new();
        let mut proc_names: HashMap<u32, String> = HashMap::new();
        let mut seen_entries: HashSet<(u32, String)> = HashSet::new();
        let mut holders = Vec::new();
        let mut limited = false;

        for e in snapshot() {
            let pid = e.pid as u32;
            if e.type_index != ti || pid == own || pid <= 4 {
                continue;
            }
            let key = BlacklistState::key_for(e.object as u64, pid, e.handle);
            if blacklist.is_blocked(&key) {
                continue;
            }
            let ph = *procs.entry(pid).or_insert_with(|| {
                match unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) } {
                    Ok(h) => Some(h),
                    Err(_) => {
                        limited = true;
                        None
                    }
                }
            });
            let Some(ph) = ph else { continue };
            let mut dup = HANDLE::default();
            if unsafe {
                DuplicateHandle(
                    ph,
                    HANDLE(e.handle as *mut c_void),
                    GetCurrentProcess(),
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            }
            .is_err()
            {
                continue;
            }
            let (p, stuck) = querier.ask(dup);
            if stuck {
                blacklist.mark_stuck(key);
                continue;
            }
            let Some(nt_path) = p else { continue };
            let Some((_matched_prefix, dos_path)) = match_nt_prefix(&nt_path, &prefixes) else {
                continue;
            };
            if !seen_entries.insert((pid, nt_path.clone())) {
                continue;
            }
            let pname = process_name(pid, &mut proc_names);
            holders.push(HandleInfo {
                pid,
                process_name: pname,
                path: nt_path,
                dos_path,
                access_mask: e.access,
            });
        }

        for h in procs.into_values().flatten() {
            unsafe {
                let _ = CloseHandle(h);
            }
        }

        holders.sort_by(|a, b| a.process_name.cmp(&b.process_name).then(a.pid.cmp(&b.pid)).then(a.path.cmp(&b.path)));
        Ok(HandlesResult {
            target_prefixes,
            holders,
            skipped_blacklisted: blacklist.skipped_count,
            limited,
        })
    }
}

#[cfg(windows)]
pub use win::find_handles;

#[cfg(not(windows))]
pub fn find_handles(_target: &HandleTarget) -> Result<HandlesResult, String> {
    Err("handles subcommand is Windows-only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_nt_volume_prefixes_and_maps_dos_paths() {
        let prefixes = vec![
            VolumePrefix {
                nt_prefix: "\\Device\\HarddiskVolume10".into(),
                display_prefix: Some("F:".into()),
            },
            VolumePrefix {
                nt_prefix: "\\Device\\HarddiskVolume1".into(),
                display_prefix: Some("C:".into()),
            },
        ];
        // Volume1 must NOT match Volume10!
        let m10 = match_nt_prefix("\\Device\\HarddiskVolume10\\test\\open.bin", &prefixes).unwrap();
        assert_eq!(m10.0, "\\Device\\HarddiskVolume10");
        assert_eq!(m10.1.as_deref(), Some("F:\\test\\open.bin"));

        let exact = match_nt_prefix("\\device\\harddiskvolume1", &prefixes).unwrap();
        assert_eq!(exact.0, "\\Device\\HarddiskVolume1");
        assert_eq!(exact.1.as_deref(), Some("C:"));

        assert!(match_nt_prefix("\\Device\\HarddiskVolume2\\other.txt", &prefixes).is_none());
        assert!(match_nt_prefix("\\Device\\HarddiskVolume100\\other.txt", &prefixes).is_none());
    }

    #[test]
    fn blacklist_state_blocks_stuck_objects_and_pid_handles() {
        let mut bl = BlacklistState::default();
        let k_obj = BlacklistState::key_for(0xFFFF_AA00_1234, 100, 4);
        assert!(!bl.is_blocked(&k_obj));
        bl.mark_stuck(k_obj.clone());
        assert!(bl.is_blocked(&k_obj));
        assert!(bl.is_blocked(&BlacklistState::key_for(0xFFFF_AA00_1234, 200, 8)));
        assert_eq!(bl.skipped_count, 2);

        let k_unpriv = BlacklistState::key_for(0, 4242, 0x10);
        assert!(!bl.is_blocked(&k_unpriv));
        bl.mark_stuck(k_unpriv.clone());
        assert!(bl.is_blocked(&k_unpriv));
        assert_eq!(bl.len(), 2);
    }
}
