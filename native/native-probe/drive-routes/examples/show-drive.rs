//! Shows which driver and route serve a drive, and what it answers. Names the drive by the serial the system lists.
use drive_routes::{pages, Command, Drive};

fn main() {
    let wanted = std::env::args().nth(1).expect("the serial number the system lists");
    #[cfg(windows)]
    let drives = (0..32).filter_map(|number| Drive::open(number).ok());
    #[cfg(target_os = "linux")]
    let drives = std::fs::read_dir("/sys/block").expect("/sys/block").flatten().filter_map(|entry| Drive::open(&format!("/dev/{}", entry.file_name().to_string_lossy())).ok());
    let mut matching: Vec<Drive> = drives.filter(|drive| drive.listed.serial == wanted).collect();
    assert_eq!(matching.len(), 1, "exactly one drive must have this serial");
    #[allow(unused_mut)]
    let mut drive = matching.remove(0);
    println!("listed  {:?}\ndriver  {} {} ({})", drive.listed, drive.driver.plain_name(), drive.driver.version, drive.driver.service);
    println!("pci     {:04X?} hides the drive: {}", drive.driver.pci, drive.driver.hides_drive);
    #[cfg(windows)]
    println!("link    {:?}\ntemp    {:?}", drive.link, drive.temperatures());
    let page = match drive.found() {
        Ok(found) => {
            println!("route   {} (tied by {:?})", found.route.name(), found.tie);
            Some(found.controller.clone())
        }
        Err(refusal) => {
            println!("route   none: {refusal}");
            None
        }
    };
    if let Some(page) = &page {
        println!("drive   {} | {} | {}", pages::model(page), pages::serial(page), pages::firmware(page));
        for id in [1u8, 2, 4, 8, 11] {
            println!("feature {id:02X} {:X?}", drive.read(Command::Feature { id, select: 0, length: 0 }).map(|(_, reply)| reply.dw0));
        }
    }
    match drive.read(Command::Log { id: 2, length: 512 }) {
        Ok((route, reply)) => println!("health  {} C, spare {}, used {}, errors {} through {}", i32::from(u16::from_le_bytes([reply.data[1], reply.data[2]])) - 273, reply.data[3], reply.data[5], reply.data[176], route.name()),
        Err(refusal) => println!("health  {refusal}"),
    }
}
