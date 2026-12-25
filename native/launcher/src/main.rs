#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("flash-eraser GUI launcher is Windows-only; run node src/server/server.js");
}

#[cfg(windows)]
fn main() {
    win::run();
}

#[cfg(windows)]
mod win {
    use std::cell::RefCell;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::rc::Rc;
    use std::time::Duration;

    use webview2_com::Microsoft::Web::WebView2::Win32::{
        CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2Controller, ICoreWebView2Environment,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
    };
    use webview2_com::{
        CreateCoreWebView2ControllerCompletedHandler,
        CreateCoreWebView2EnvironmentCompletedHandler, WebResourceRequestedEventHandler,
        WindowCloseRequestedEventHandler, take_pwstr,
    };
    use windows::core::{w, HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{GetStockObject, HBRUSH, BLACK_BRUSH};
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows::Win32::UI::Shell::{IsUserAnAdmin, SetCurrentProcessExplicitAppUserModelID};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetClientRect, GetMessageW, LoadCursorW,
        LoadIconW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, ShowWindow, TranslateMessage,
        CW_USEDEFAULT, IDC_ARROW, IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_YESNO, MSG, SW_SHOW, WM_CLOSE, WM_DESTROY, WM_SIZE, WNDCLASSW,
        WS_OVERLAPPEDWINDOW,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    thread_local! {
        static CONTROLLER: RefCell<Option<ICoreWebView2Controller>> = const { RefCell::new(None) };
        static NODE_CHILD: RefCell<Option<Child>> = const { RefCell::new(None) };
        static SERVER: RefCell<Option<SocketAddr>> = const { RefCell::new(None) };
    }

    unsafe fn layout(hwnd: HWND, ctrl: &ICoreWebView2Controller) {
        let mut r = RECT::default();
        let _ = GetClientRect(hwnd, &mut r);
        let _ = ctrl.SetBounds(r);
    }

    // Variables the server gets from the user. Everything else is left out: a program running as the user can set
    // variables that make Node, .NET or PowerShell load its code, and an elevated start inherits them.
    const KEEP: [&str; 20] = [
        "ALLUSERSPROFILE", "APPDATA", "COMPUTERNAME", "FLASH_ERASER_NO_NATIVE", "HOMEDRIVE", "HOMEPATH",
        "LOCALAPPDATA", "NUMBER_OF_PROCESSORS", "OS", "PORT", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
        "PROGRAMDATA", "PUBLIC", "SYSTEMDRIVE", "TEMP", "TMP", "USERDOMAIN", "USERNAME", "USERPROFILE",
    ];

    // Where the Node installer says it put Node, for the whole PC. Only an administrator can write this entry.
    fn installed_node() -> Option<PathBuf> {
        let mut buf = [0u16; 512];
        let mut size = std::mem::size_of_val(&buf) as u32;
        let ok = unsafe {
            RegGetValueW(HKEY_LOCAL_MACHINE, w!("SOFTWARE\\Node.js"), w!("InstallPath"), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr().cast()), Some(&mut size))
        };
        if ok.is_err() {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0)?;
        let exe = PathBuf::from(String::from_utf16_lossy(&buf[..len])).join("node.exe");
        (exe.is_absolute() && exe.is_file()).then_some(exe)
    }

    // Node with an environment of its own: system folders as Windows reports them, plus KEEP.
    fn node_command() -> Command {
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
        if n == 0 || n > buf.len() {
            std::process::exit(1);
        }
        let win = String::from_utf16_lossy(&buf[..n]);
        let drive = &win[..2];
        let usual = PathBuf::from(format!("{drive}\\Program Files\\nodejs\\node.exe"));
        // The Node.js that came in the package, goes first.
        let own = find_app_root().join("node").join("node.exe");
        let node = if own.is_file() { Some(own) } else if usual.is_file() { Some(usual) } else { installed_node() };
        // The user can change PATH, so as administrator Node is never looked for there.
        let node = match node {
            Some(n) => n,
            None if unsafe { IsUserAnAdmin() }.as_bool() => {
                let text = w!("Node.js is not installed for all users of this PC, so Flash Eraser cannot run as administrator.\n\nInstall Node.js with its Windows installer, then start Flash Eraser again.");
                unsafe { MessageBoxW(None, text, w!("Flash Eraser"), MB_ICONERROR) };
                std::process::exit(1);
            }
            None => PathBuf::from("node"),
        };
        let mut cmd = Command::new(node);
        cmd.env_clear();
        for (name, value) in std::env::vars_os() {
            if KEEP.contains(&name.to_string_lossy().to_uppercase().as_str()) {
                cmd.env(name, value);
            }
        }
        cmd.env("SystemRoot", &win)
            .env("windir", &win)
            .env("ComSpec", format!("{win}\\System32\\cmd.exe"))
            .env("PATH", format!("{win}\\System32;{win};{win}\\System32\\Wbem;{win}\\System32\\WindowsPowerShell\\v1.0"))
            .env("PATHEXT", ".COM;.EXE;.BAT;.CMD")
            .env("PSModulePath", format!("{win}\\System32\\WindowsPowerShell\\v1.0\\Modules;{drive}\\Program Files\\WindowsPowerShell\\Modules"));
        cmd
    }

    // 32 random bytes from Windows, as hex.
    fn session_key() -> String {
        let mut bytes = [0u8; 32];
        if unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }.is_err() {
            std::process::exit(1);
        }
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // The server, below the app folder. The app folder is the one that holds it.
    const SERVER_JS: &str = "src/server/server.js";

    fn find_app_root() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join(SERVER_JS).exists() {
                    return dir.to_path_buf();
                }
                if let Some(parent) = dir.parent() {
                    if parent.join(SERVER_JS).exists() {
                        return parent.to_path_buf();
                    }
                }
            }
        }
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    // The job the server reports as running, or None when it runs none or does not answer.
    fn running_job(addr: SocketAddr) -> Option<&'static str> {
        let wait = Duration::from_secs(2);
        let mut s = TcpStream::connect_timeout(&addr, wait).ok()?;
        s.set_read_timeout(Some(wait)).ok()?;
        s.set_write_timeout(Some(wait)).ok()?;
        write!(s, "GET /api/running HTTP/1.1\r\nHost: {addr}\r\nX-Flash-Eraser-Request: running\r\nConnection: close\r\n\r\n").ok()?;
        let mut reply = Vec::new();
        // What arrived before a time limit still counts.
        let _ = s.take(8192).read_to_end(&mut reply);
        let reply = String::from_utf8_lossy(&reply);
        [("erase", "An erase"), ("drive action", "A drive change"), ("scan", "A media scan"), ("self-test", "A self-test request")]
            .into_iter()
            .find(|(kind, _)| reply.contains(&format!("\"running\":\"{kind}\"")))
            .map(|(_, name)| name)
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_SIZE => {
                CONTROLLER.with(|c| {
                    if let Some(ref ctrl) = *c.borrow() {
                        layout(hwnd, ctrl);
                    }
                });
                LRESULT(0)
            }
            // Closing stops the server, not a job it has already started, so a running job asks first.
            WM_CLOSE => {
                let job = SERVER.with(|s| *s.borrow()).and_then(running_job);
                if let Some(job) = job {
                    let text = HSTRING::from(format!("{job} is running. If you close Flash Eraser, it may carry on, and its result will not be recorded.\n\nClose anyway?"));
                    if MessageBoxW(Some(hwnd), &text, w!("Flash Eraser"), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
                        return LRESULT(0);
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_DESTROY => {
                CONTROLLER.with(|c| {
                    if let Some(ctrl) = c.borrow_mut().take() {
                        let _ = ctrl.Close();
                    }
                });
                NODE_CHILD.with(|n| {
                    if let Some(mut ch) = n.borrow_mut().take() {
                        let _ = ch.kill();
                        let _ = ch.wait();
                    }
                });
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run() {
        let root = find_app_root();
        let args: Vec<String> = std::env::args().skip(1).collect();

        // Settings another program could have left in the user's environment: they would change this window's
        // browser. The server's environment is built in node_command.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().to_uppercase().starts_with("WEBVIEW2_") {
                std::env::remove_var(&name);
            }
        }

        let mut cmd = node_command();
        cmd.arg(SERVER_JS)
            .args(&args)
            .arg("--window-key")
            .current_dir(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => std::process::exit(1),
        };

        // The session key: only this process and the server know it. It goes over the pipe, never on a command
        // line, and this window's own requests carry it (add_WebResourceRequested below).
        let key = session_key();
        let sent = child.stdin.take().is_some_and(|mut pipe| writeln!(pipe, "{key}").is_ok());
        if !sent {
            let _ = child.kill();
            std::process::exit(1);
        }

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

        NODE_CHILD.with(|n| *n.borrow_mut() = Some(child));
        SERVER.with(|s| *s.borrow_mut() = app_url.trim_start_matches("http://").trim_end_matches('/').parse().ok());

        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            let _ = SetCurrentProcessExplicitAppUserModelID(w!("FlashEraser.Workbench"));
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let icon = LoadIconW(Some(hinst.into()), PCWSTR(1usize as *const u16)).unwrap_or_default();
            let cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();
            let class_name = w!("FlashEraserMainWindow");

            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                hIcon: icon,
                hCursor: cursor,
                hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
                lpszClassName: class_name,
                ..Default::default()
            };
            RegisterClassW(&wc);

            let admin = IsUserAnAdmin().as_bool();
            let title = HSTRING::from(if admin { "Flash Eraser (Admin)" } else { "Flash Eraser" });

            let hwnd = CreateWindowExW(
                Default::default(),
                class_name,
                &title,
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                1280,
                840,
                None,
                None,
                Some(hinst.into()),
                None,
            )
            .expect("CreateWindowExW");

            let _ = ShowWindow(hwnd, SW_SHOW);

            // WebView2 cannot share a data folder between a normal and an administrator window. Both folders
            // take the permissions of data\tmp. The server has already refused a link in their place.
            let folder = if admin { "webview2-admin" } else { "webview2" };
            let user_data = root.join("data").join("tmp").join(folder);
            let _ = std::fs::create_dir_all(&user_data);
            let ud_h = HSTRING::from(user_data.to_string_lossy().as_ref());
            let api = HSTRING::from(format!("{}/api/*", app_url.trim_end_matches('/')));
            let api_prefix = api.to_string_lossy().trim_end_matches('*').to_string();
            let session = Rc::new((api, api_prefix, HSTRING::from(key)));
            let target_url = Rc::new(HSTRING::from(app_url));

            let env_handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
                move |res, env: Option<ICoreWebView2Environment>| {
                    res?;
                    if let Some(env) = env {
                        let url_clone = Rc::clone(&target_url);
                        let session = Rc::clone(&session);
                        let ctrl_handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
                            move |res, ctrl: Option<ICoreWebView2Controller>| {
                                res?;
                                if let Some(ctrl) = ctrl {
                                    layout(hwnd, &ctrl);
                                    let _ = ctrl.SetIsVisible(true);
                                    if let Ok(wv) = ctrl.CoreWebView2() {
                                        // The page closes the window with window.close() after a restart as administrator.
                                        let on_close = WindowCloseRequestedEventHandler::create(Box::new(move |_, _| {
                                            PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))
                                        }));
                                        let mut token = 0;
                                        let _ = wv.add_WindowCloseRequested(&on_close, &mut token);
                                        // The key is added to requests for this server's /api/ only. The address is
                                        // compared again here: the filter's wildcard matches anywhere in an address.
                                        let for_requests = Rc::clone(&session);
                                        let on_request = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
                                            let Some(args) = args else { return Ok(()) };
                                            let request = args.Request()?;
                                            let mut uri = PWSTR::null();
                                            request.Uri(&mut uri)?;
                                            if take_pwstr(uri).starts_with(&for_requests.1) {
                                                request.Headers()?.SetHeader(w!("X-Flash-Eraser-Session"), &for_requests.2)?;
                                            }
                                            Ok(())
                                        }));
                                        wv.AddWebResourceRequestedFilter(&session.0, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?;
                                        wv.add_WebResourceRequested(&on_request, &mut token)?;
                                        let _ = wv.Navigate(PCWSTR(url_clone.as_ptr()));
                                    }
                                    CONTROLLER.with(|c| *c.borrow_mut() = Some(ctrl));
                                }
                                Ok(())
                            },
                        ));
                        env.CreateCoreWebView2Controller(hwnd, &ctrl_handler)?;
                    }
                    Ok(())
                },
            ));

            let _ = CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                PCWSTR(ud_h.as_ptr()),
                None,
                &env_handler,
            );

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).into() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            CoUninitialize();
        }
    }
}
