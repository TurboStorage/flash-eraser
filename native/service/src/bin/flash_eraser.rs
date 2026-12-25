#![cfg_attr(windows, windows_subsystem = "windows")]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn find_app_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("src/server/server.js").exists() {
                return dir.to_path_buf();
            }
            if let Some(parent) = dir.parent() {
                if parent.join("src/server/server.js").exists() {
                    return parent.to_path_buf();
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn find_edge() -> Option<PathBuf> {
    let candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ];
    candidates.iter().map(Path::new).find(|p| p.exists()).map(Path::to_path_buf)
}

fn main() {
    let root = find_app_root();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let mut cmd = Command::new("node");
    cmd.arg("src/server/server.js")
        .args(&args)
        .current_dir(&root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => std::process::exit(1),
    };

    let mut url = None;
    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("Flash Eraser: ") {
                url = Some(rest.trim().to_string());
                break;
            }
        }
    }

    let Some(app_url) = url else {
        let _ = child.kill();
        std::process::exit(1);
    };

    if let Some(edge) = find_edge() {
        let profile = root.join("data").join("tmp").join("app-profile");
        let _ = std::fs::create_dir_all(&profile);
        let mut ui = Command::new(edge)
            .arg(format!("--app={app_url}"))
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .spawn();
        if let Ok(ref mut p) = ui {
            let _ = p.wait();
            let _ = child.kill();
            return;
        }
    }

    #[cfg(windows)]
    {
        let _ = Command::new("cmd")
            .args(["/d", "/c", "start", "", &app_url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    let _ = child.wait();
}
