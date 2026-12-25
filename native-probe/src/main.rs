use native_probe::protocol::{parse_args, Command, Envelope};
use serde::Serialize;

fn print_ok<T: Serialize>(data: T) -> ! {
    println!("{}", serde_json::to_string(&Envelope::ok(data)).unwrap());
    std::process::exit(0);
}

fn print_err(msg: String) -> ! {
    println!("{}", serde_json::to_string(&Envelope::err(msg)).unwrap());
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => print_err(e),
    };

    match cmd {
        Command::Links { disk } => match native_probe::discovery::query_links(disk) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::Drivers { targets } => match native_probe::drivers::query_drivers(&targets) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::Mounts => match native_probe::discovery::query_mounts() {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::Temp { disk } => match native_probe::discovery::query_temp(disk) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::NvmeQuery {
            disk,
            device,
            mode,
            probe_vendor,
            vendor_ids,
        } => match native_probe::nvme::run_nvme_query(disk, device.as_deref(), &mode, probe_vendor, &vendor_ids) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::UsbBridge {
            disk,
            device,
            protocol,
        } => match native_probe::bridge::run_usb_bridge(disk, device.as_deref(), &protocol) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::Handles { target } => match native_probe::handles::find_handles(&target) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::ScanDirect {
            path,
            offset,
            length,
            chunk_bytes,
            threads,
            samples,
            reread,
            hash,
            expect,
            no_bisect,
            max_bad_chunks,
            time_budget_seconds,
            use_io_uring,
        } => match native_probe::scan::run_scan_direct(
            &path,
            offset,
            length,
            chunk_bytes,
            threads,
            samples,
            reread,
            hash,
            &expect,
            no_bisect,
            max_bad_chunks,
            time_budget_seconds,
            use_io_uring,
        ) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::MonitorTick {
            disk,
            device,
            include_identify,
        } => match native_probe::monitor::run_monitor_tick(disk, device.as_deref(), include_identify) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
        Command::DiskPerf { disk, device } => match native_probe::perf::query_disk_perf(disk, device.as_deref()) {
            Ok(v) => print_ok(v),
            Err(e) => print_err(e),
        },
    }
}
