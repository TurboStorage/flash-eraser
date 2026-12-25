fn main() {
    #[cfg(windows)]
    {
        let manifest_dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let ico = manifest_dir.join("..").join("..").join("ui").join("flash-eraser.ico");
        println!("cargo:rerun-if-changed={}", ico.display());
        if ico.exists() {
            let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
            let rc_path = out_dir.join("flash-eraser.rc");
            let res_path = out_dir.join("flash-eraser.res");
            let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
            std::fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n")).unwrap();

            let rc_exe = find_rc_exe();
            if let Some(rc) = rc_exe {
                let status = std::process::Command::new(rc)
                    .args(["/nologo", "/fo"])
                    .arg(&res_path)
                    .arg(&rc_path)
                    .status();
                if matches!(status, Ok(s) if s.success()) && res_path.exists() {
                    println!("cargo:rustc-link-arg-bin=flash-eraser={}", res_path.display());
                }
            }
        }
    }
}

#[cfg(windows)]
fn find_rc_exe() -> Option<std::path::PathBuf> {
    let kit_base = std::path::Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kit_base) {
        let mut versions: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        versions.sort();
        versions.reverse();
        for v in versions {
            let p = v.join("x64").join("rc.exe");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}
