use flash_eraser_service::cert::{verify_certificate, SigningKey};
use flash_eraser_service::policy::LeaseAndReplayGuard;
use flash_eraser_service::store::JobStore;
use flash_eraser_service::{handle_request, now_ms, ServiceState};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn default_data_dir() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("verify-cert") {
        let Some(file) = args.get(1) else {
            eprintln!("usage: flash-eraser-service verify-cert <cert.json>");
            std::process::exit(2);
        };
        let raw = std::fs::read_to_string(file).unwrap_or_else(|e| {
            eprintln!("read {file}: {e}");
            std::process::exit(1);
        });
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("invalid JSON: {e}");
            std::process::exit(1);
        });
        let v = verify_certificate(&val);
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        std::process::exit(if v.checksum_ok && v.signature_ok { 0 } else { 1 });
    }

    let data = default_data_dir();
    let mut store = JobStore::open(&data.join("flash-eraser.db")).expect("open SQLite job store");
    let recovered = store.recover_on_startup(now_ms() as i64).unwrap_or(0);
    if recovered > 0 {
        eprintln!("recovered {recovered} interrupted job(s) on startup");
    }
    let signing_key = SigningKey::load_or_create(&data.join("keys").join("cert-ed25519.pkcs8"))
        .expect("load or create Ed25519 signing key");

    let state = Arc::new(Mutex::new(ServiceState {
        store,
        guard: LeaseAndReplayGuard::default(),
        signing_key,
        inventory: None,
    }));

    #[cfg(windows)]
    {
        let pipe = flash_eraser_service::ipc::win::DEFAULT_PIPE_NAME;
        eprintln!("flash-eraser-service listening on {pipe}");
        flash_eraser_service::ipc::win::serve_named_pipe(pipe, move |p, req| {
            handle_request(&state, p, req)
        })
        .expect("named pipe server");
    }

    #[cfg(unix)]
    {
        let sock = flash_eraser_service::ipc::unix::DEFAULT_SOCKET_PATH;
        eprintln!("flash-eraser-service listening on {sock}");
        flash_eraser_service::ipc::unix::serve_unix_socket(sock, move |p, req| {
            handle_request(&state, p, req)
        })
        .expect("unix socket server");
    }
}
