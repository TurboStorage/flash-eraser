use serde::Serialize;
use std::io::{Read, Write};

use crate::protocol::MAX_MESSAGE_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    pub os_user_id: String,
    pub pid: Option<u32>,
    pub is_elevated: bool,
    pub auth_mechanism: &'static str,
}

impl Principal {
    pub fn is_authorized_for_read(&self) -> bool {
        !self.os_user_id.is_empty()
    }

    pub fn is_authorized_for_destructive(&self) -> bool {
        !self.os_user_id.is_empty() && self.is_elevated
    }
}

/// Reads a single 4-byte little-endian length-prefixed frame, failing closed on EOF,
/// zero length, or frames larger than `MAX_MESSAGE_BYTES`.
pub fn read_framed<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("frame header read failed: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(format!("invalid frame length {len} (max {MAX_MESSAGE_BYTES})"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| format!("frame payload read failed: {e}"))?;
    Ok(payload)
}

/// Writes a 4-byte little-endian length-prefixed frame.
pub fn write_framed<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err("response exceeds MAX_MESSAGE_BYTES".into());
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&len)
        .and_then(|_| writer.write_all(payload))
        .and_then(|_| writer.flush())
        .map_err(|e| format!("frame write failed: {e}"))
}

#[cfg(windows)]
pub mod win {
    use super::*;
    use std::ffi::c_void;
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        FlushFileBuffers, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\FlashEraserService";

    pub fn authenticate_pipe_client(pipe: HANDLE) -> Result<Principal, String> {
        let mut pid = 0u32;
        unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }
            .map_err(|e| format!("GetNamedPipeClientProcessId failed: {e}"))?;
        let ph = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
        let mut token = HANDLE::default();
        let tok_res = unsafe { OpenProcessToken(ph, TOKEN_QUERY, &mut token) };
        unsafe { let _ = CloseHandle(ph); }
        tok_res.map_err(|e| format!("OpenProcessToken failed: {e}"))?;

        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        let mut user_buf = vec![0u8; needed.max(64) as usize];
        let u_ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(user_buf.as_mut_ptr() as *mut c_void),
                user_buf.len() as u32,
                &mut needed,
            )
        };
        let sid_str = if u_ok.is_ok() {
            let tu = unsafe { &*(user_buf.as_ptr() as *const TOKEN_USER) };
            let mut pstr = PWSTR::null();
            if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut pstr) }.is_ok() && !pstr.is_null() {
                unsafe { pstr.to_string().unwrap_or_default() }
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let mut elev = TOKEN_ELEVATION::default();
        let mut elev_len = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let is_elevated = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elev as *mut _ as *mut c_void),
                elev_len,
                &mut elev_len,
            )
        }
        .is_ok()
            && elev.TokenIsElevated != 0;

        unsafe { let _ = CloseHandle(token); }
        if sid_str.is_empty() {
            return Err("could not resolve client Windows SID".into());
        }
        Ok(Principal {
            os_user_id: sid_str,
            pid: Some(pid),
            is_elevated,
            auth_mechanism: "windows-named-pipe-sid",
        })
    }

    pub struct PipeStream(pub HANDLE);

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut n = 0u32;
            unsafe { ReadFile(self.0, Some(buf), Some(&mut n), None) }
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            Ok(n as usize)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut n = 0u32;
            unsafe { WriteFile(self.0, Some(buf), Some(&mut n), None) }
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            Ok(n as usize)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            unsafe { FlushFileBuffers(self.0) }
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
        }
    }

    pub fn serve_named_pipe<F>(pipe_name: &str, handler: F) -> Result<(), String>
    where
        F: Fn(&Principal, &[u8]) -> Vec<u8> + Send + Sync,
    {
        let hname = HSTRING::from(pipe_name);
        loop {
            let pipe = unsafe {
                CreateNamedPipeW(
                    &hname,
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    1,
                    MAX_MESSAGE_BYTES as u32,
                    MAX_MESSAGE_BYTES as u32,
                    0,
                    None,
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                return Err(format!("CreateNamedPipeW failed: {}", std::io::Error::last_os_error()));
            }
            let connected = unsafe { ConnectNamedPipe(pipe, None) }.is_ok()
                || std::io::Error::last_os_error().raw_os_error() == Some(535); // ERROR_PIPE_CONNECTED
            if connected {
                if let Ok(principal) = authenticate_pipe_client(pipe) {
                    let mut stream = PipeStream(pipe);
                    if let Ok(req) = read_framed(&mut stream) {
                        let resp = handler(&principal, &req);
                        let _ = write_framed(&mut stream, &resp);
                    }
                }
            }
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
        }
    }
}

#[cfg(unix)]
pub mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub const DEFAULT_SOCKET_PATH: &str = "/run/flash-eraser/service.sock";

    pub fn authenticate_unix_peer(stream: &UnixStream) -> Result<Principal, String> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(format!("getsockopt(SO_PEERCRED) failed: {}", std::io::Error::last_os_error()));
        }
        Ok(Principal {
            os_user_id: format!("uid:{}:gid:{}", cred.uid, cred.gid),
            pid: Some(cred.pid as u32),
            is_elevated: cred.uid == 0,
            auth_mechanism: "unix-so-peercred",
        })
    }

    pub fn serve_unix_socket<F>(sock_path: &str, handler: F) -> Result<(), String>
    where
        F: Fn(&Principal, &[u8]) -> Vec<u8>,
    {
        let _ = std::fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path).map_err(|e| format!("bind {sock_path}: {e}"))?;
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660));
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let Ok(principal) = authenticate_unix_peer(&stream) else { continue };
            if let Ok(req) = read_framed(&mut stream) {
                let resp = handler(&principal, &req);
                let _ = write_framed(&mut stream, &resp);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn framing_roundtrips_and_rejects_oversized_or_empty() {
        let mut buf = Vec::new();
        write_framed(&mut buf, b"{\"ok\":true}").unwrap();
        let mut cur = Cursor::new(buf);
        assert_eq!(read_framed(&mut cur).unwrap(), b"{\"ok\":true}");

        // Zero-length frame rejected
        let zero = [0u8, 0, 0, 0];
        assert!(read_framed(&mut Cursor::new(zero)).is_err());

        // Oversized frame rejected before allocation
        let huge = ((MAX_MESSAGE_BYTES as u32) + 1).to_le_bytes();
        assert!(read_framed(&mut Cursor::new(huge)).is_err());
    }

    #[test]
    fn principal_requires_elevation_for_destructive_ops() {
        let user = Principal {
            os_user_id: "S-1-5-21-1001".into(),
            pid: Some(42),
            is_elevated: false,
            auth_mechanism: "windows-named-pipe-sid",
        };
        assert!(user.is_authorized_for_read());
        assert!(!user.is_authorized_for_destructive());

        let admin = Principal { is_elevated: true, ..user };
        assert!(admin.is_authorized_for_destructive());
    }
}
