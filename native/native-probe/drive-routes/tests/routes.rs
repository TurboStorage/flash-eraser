//! Three drive models the routes were checked on, with made-up serial numbers and readings, and made-up answers for the
//! drivers and bridges that were not at hand.
use drive_routes::frames::{self, Address, AtaRead, BadReply, Wrapping};
use drive_routes::*;
use std::collections::HashMap;

macro_rules! page {
    ($name:literal) => {
        include_bytes!(concat!("../fixtures/", $name, ".bin")).to_vec()
    };
}

/// Answers from a table and remembers what was asked.
#[derive(Default)]
struct Fake {
    answers: HashMap<(Route, &'static str), Result<Vec<u8>, Failure>>,
    asked: Vec<Route>,
}
impl Fake {
    fn with(mut self, route: Route, what: &'static str, answer: Result<Vec<u8>, Failure>) -> Self {
        self.answers.insert((route, what), answer);
        self
    }
}
impl Transport for Fake {
    fn send(&mut self, route: Route, command: Command) -> Result<Reply, Failure> {
        self.asked.push(route);
        let what = match command {
            Command::IdentifyController => "controller",
            Command::IdentifyNamespace { .. } => "namespace",
            _ => "other",
        };
        self.answers.get(&(route, what)).cloned().unwrap_or(Err(Failure::Refused)).map(|data| Reply { data, dw0: 0 })
    }
}

fn samsung() -> Listed {
    Listed { model: "NVMe Samsung SSD 980 PRO 2TB".into(), serial: "0025_3800_1122_3344.".into(), firmware: "5B2QGXA7".into(), bus: 17 }
}
fn plextor() -> Listed {
    Listed { model: "PLEXTOR PX-1TM9PGN +".into(), serial: "0023_0300_1122_3344.".into(), firmware: "1.01".into(), bus: 17 }
}
fn driver(service: &str) -> Driver {
    Driver { service: service.into(), ..Default::default() }
}
fn find(listed: &Listed, driver: &Driver, fake: &mut Fake) -> Result<Found, Refusal> {
    find_route(&nvme_routes(driver), listed, driver, fake)
}

#[test]
fn a_namespace_page_is_never_taken_for_the_controller() {
    let wrong = page!("980pro-query-identify");
    assert!(!pages::is_controller(&wrong));
    assert!(pages::is_namespace(&wrong));
    for name in [page!("980pro-identify"), page!("m9p-identify")] {
        assert!(pages::is_controller(&name) && !pages::is_namespace(&name));
    }
    assert!(!pages::is_controller(&[0; 4096]) && !pages::is_controller(&[0xFF; 4096]) && !pages::is_controller(&[]));
}

#[test]
fn intel_rst_is_reached_through_its_own_pass_through() {
    let intel = driver("iaStorVD");
    let mut fake = Fake::default()
        .with(Route::DeviceQuery, "controller", Ok(page!("980pro-query-identify")))
        .with(Route::IntelRst, "controller", Ok(page!("980pro-identify")))
        .with(Route::IntelRst, "namespace", Ok(page!("980pro-namespace")));
    let found = find(&samsung(), &intel, &mut fake).unwrap();
    assert_eq!((found.route, found.tie), (Route::IntelRst, Tie::NamespaceId));
    assert_eq!((pages::model(&found.controller).as_str(), pages::serial(&found.controller).as_str()), ("Samsung SSD 980 PRO 2TB", "S0MADEUP000001A"));
    assert_eq!(fake.asked, [Route::AdapterQuery, Route::DeviceQuery, Route::IntelRst, Route::IntelRst]);
}

#[test]
fn another_drive_behind_the_same_port_is_refused() {
    let mut namespace = page!("980pro-namespace");
    namespace[127] ^= 1;
    let mut fake = Fake::default().with(Route::IntelRst, "controller", Ok(page!("980pro-identify"))).with(Route::IntelRst, "namespace", Ok(namespace));
    let refusal = find(&samsung(), &driver("iaStorVD"), &mut fake).unwrap_err();
    assert_eq!(refusal.to_string(), "Intel's RST driver did not return this drive's own page. A RAID volume has none.");
}

#[test]
fn without_administrator_the_reason_says_so_and_health_still_reads() {
    let mut fake = Fake::default().with(Route::DeviceQuery, "controller", Ok(page!("980pro-query-identify"))).with(Route::IntelRst, "controller", Err(Failure::Denied));
    let refusal = find(&samsung(), &driver("iaStorVD"), &mut fake).unwrap_err();
    assert_eq!(refusal.to_string(), "Intel's RST driver answers this only for an administrator.");
    assert!(trusted_without_route(Command::Log { id: 2, length: 512 }, &page!("980pro-health")));
    assert!(!trusted_without_route(Command::Log { id: 2, length: 512 }, &[0; 512]));
    assert!(!trusted_without_route(Command::Feature { id: 4, select: 0, length: 0 }, &[]));
}

#[test]
fn microsofts_driver_answers_the_first_question() {
    let mut fake = Fake::default().with(Route::AdapterQuery, "controller", Ok(page!("m9p-identify"))).with(Route::AdapterQuery, "namespace", Ok(page!("m9p-namespace")));
    let found = find(&plextor(), &driver("stornvme"), &mut fake).unwrap();
    assert_eq!((found.route, found.tie), (Route::AdapterQuery, Tie::NamespaceId));
    assert_eq!(pages::model(&found.controller), "PLEXTOR PX-1TM9PGN +");
    // The drive's own serial number ties it too, for drivers that list that one.
    let own = Listed { serial: "P00000000001".into(), ..plextor() };
    assert_eq!(pages::tie(&own, &found.controller, None, false), Some(Tie::Serial));
}

#[test]
fn a_private_request_goes_only_to_the_driver_it_belongs_to() {
    let routes = |service| nvme_routes(&driver(service));
    let common = [Route::AdapterQuery, Route::DeviceQuery];
    for service in ["stornvme", "nvmedisk", "rcbottom", "rcraid", "amdnvme", "storahci", ""] {
        assert_eq!(routes(service), common, "{service}");
    }
    for (service, route) in [("iaStorAC", Route::IntelRst), ("iaStorVD", Route::IntelRst), ("iaVROC", Route::IntelVroc), ("secnvme", Route::SamsungDriver), ("IaNVMe", Route::NvmeMiniport), ("nvme", Route::NvmeMiniport)] {
        assert_eq!(routes(service), [common[0], common[1], route], "{service}");
        assert_eq!(route.proven(), route == Route::IntelRst);
    }
    let usb = |ids| nvme_routes(&Driver { usb: Some(ids), ..driver("UASPStor") });
    assert_eq!((usb((0x0BDA, 0x9210)), usb((0x174C, 0x2362)), usb((0x152D, 0x0583))), (vec![Route::RealtekUsb], vec![Route::AsmediaUsb], vec![Route::JmicronUsb]));
    assert!(usb((0x0781, 0x5591)).is_empty(), "an unknown bridge is asked nothing");
}

#[test]
fn the_drivers_name_for_the_drive_loses_its_prefix() {
    assert_eq!(pages::plain_model("NVMe Samsung SSD 980 PRO 2TB", None), "Samsung SSD 980 PRO 2TB");
    assert_eq!(pages::plain_model("PLEXTOR PX-1TM9PGN +", None), "PLEXTOR PX-1TM9PGN +");
    assert_eq!(pages::plain_model("NVMe CL1-3D256-Q11", Some("NVMe CL1-3D256-Q11")), "NVMe CL1-3D256-Q11");
    assert_eq!(pages::plain_model("NVMe ", None), "NVMe");
}

#[test]
fn every_log_read_keeps_the_pending_event() {
    let log = Command::Log { id: 2, length: 512 };
    let entry = log.submission();
    assert_eq!(entry[40..44], [0x02, 0x80, 0x7F, 0x00]);
    let query = frames::query_request(49, log).unwrap();
    assert_eq!((query[44], query.len()), (1, 560));
    assert_eq!(frames::rst_request(Address::default(), log).unwrap()[0x20 + 41] & 0x80, 0x80);
    assert_eq!(frames::miniport_request(true, Address::default(), log).unwrap()[52 + 41] & 0x80, 0x80);
    assert_eq!(frames::scsi_commands(Wrapping::Jmicron, log).unwrap()[0].out.as_ref().unwrap()[8 + 41] & 0x80, 0x80);
    // Bridges that cannot carry the bit take the health log and no other.
    for wrapping in [Wrapping::Realtek, Wrapping::Asmedia, Wrapping::Samsung] {
        assert!(frames::scsi_commands(wrapping, log).is_some());
        assert!(frames::scsi_commands(wrapping, Command::Log { id: 1, length: 64 }).is_none());
        assert!(frames::scsi_commands(wrapping, Command::Feature { id: 2, select: 0, length: 0 }).is_none());
    }
}

/// The completion the Intel driver returned for the temperature threshold: 355 K.
#[test]
fn the_intel_reply_carries_the_setting_and_the_drives_refusal() {
    let feature = Command::Feature { id: 4, select: 0, length: 0 };
    let address = Address { port: 0, path: 2, target: 0, lun: 0 };
    let mut reply = frames::rst_request(address, feature).unwrap();
    assert_eq!((reply.len(), &reply[4..12], reply[0x1D], reply[0x20], reply[0x48]), (0x10A4, &b"IntelNvm"[..], 2, 0x0A, 4));
    reply[20] = 1;
    reply[0x61..0x71].copy_from_slice(&[0x63, 1, 0, 0, 0, 0, 0, 0, 0x12, 0, 0, 0, 0x12, 0, 1, 0]);
    let length = reply.len();
    assert_eq!(frames::rst_reply(&reply, length, feature), Ok(Reply { data: vec![], dw0: 0x163 }));
    reply[0x6F] = 0x02 << 1 | 1;
    assert_eq!(frames::rst_reply(&reply, length, feature), Err(BadReply::Drive { kind: 0, code: 2 }));
    reply[20] = 4;
    assert_eq!(frames::rst_reply(&reply, length, feature), Err(BadReply::Driver(4)));
    assert_eq!(frames::rst_reply(&reply, 28, feature), Err(BadReply::Malformed));
}

#[test]
fn other_drivers_replies_are_read_from_their_places() {
    let command = Command::Log { id: 2, length: 512 };
    let address = Address { port: 1, path: 0, target: 3, lun: 0 };
    for raid in [false, true] {
        let mut reply = frames::miniport_request(raid, address, command).unwrap();
        assert_eq!(&reply[4..12], if raid { b"NvmeRAID" } else { b"NvmeMini" });
        assert_eq!(u32::from_le_bytes(reply[20..24].try_into().unwrap()), if raid { 0x8600_0300 } else { 0 });
        reply[152..664].copy_from_slice(&page!("m9p-health"));
        let length = reply.len();
        assert_eq!(frames::miniport_reply(raid, &reply, length, command).unwrap().data, page!("m9p-health"));
        reply[20..24].copy_from_slice(&0xE000_0001u32.to_le_bytes());
        assert_eq!(frames::miniport_reply(raid, &reply, length, command), Err(BadReply::Driver(0xE000_0001)));
    }
}

#[test]
fn usb_bridge_commands_match_the_known_ones() {
    let identify = |wrapping| frames::scsi_commands(wrapping, Command::IdentifyController).unwrap();
    assert_eq!(identify(Wrapping::Realtek)[0].cdb[..5], [0xE4, 0x00, 0x10, 0x06, 0x01]);
    assert_eq!(identify(Wrapping::Asmedia)[0].cdb[..4], [0xE6, 0x06, 0x00, 0x01]);
    let jmicron = identify(Wrapping::Jmicron);
    assert_eq!((&jmicron[0].cdb[..6], &jmicron[1].cdb[..6]), (&[0xA1, 0x80, 0, 0, 2, 0][..], &[0xA1, 0x82, 0, 0, 0x10, 0][..]));
    let packet = jmicron[0].out.as_ref().unwrap();
    assert_eq!((&packet[..4], packet[8], packet[0x30]), (&b"NVME"[..], 6, 1));
    let samsung = identify(Wrapping::Samsung);
    assert_eq!((&samsung[0].cdb[..10], &samsung[1].cdb[..10]), (&[0xB5, 0xFE, 0, 5, 0, 0, 0, 0, 0, 0x40][..], &[0xA2, 0xFE, 0, 5, 0, 0, 0, 0, 1, 0][..]));
    let request = frames::scsi_request(&identify(Wrapping::Realtek)[0]).unwrap();
    assert_eq!((request.len(), request[0], request[6], request[8], request[24], request[32], request[36]), (88 + 4096, 56, 16, 1, 88, 56, 0xE4));
    let mut refused = request;
    refused[2] = 2;
    assert_eq!(frames::scsi_reply(&refused, 4096), Err(BadReply::Driver(2)));
}

#[test]
fn a_bridge_that_renames_the_drive_still_shows_the_drives_own_name() {
    let listed = Listed { model: "Realtek RTL9210B-CG".into(), serial: "012345678906".into(), firmware: "F002".into(), bus: 7 };
    let bridge = Driver { usb: Some((0x0BDA, 0x9210)), ..driver("UASPStor") };
    let mut fake = Fake::default().with(Route::RealtekUsb, "controller", Ok(page!("m9p-identify")));
    let found = find(&listed, &bridge, &mut fake).unwrap();
    assert_eq!((found.route, pages::serial(&found.controller).as_str()), (Route::RealtekUsb, "P00000000001"));
}

fn ata_sector() -> Vec<u8> {
    let mut sector = vec![0u8; 512];
    let mut put = |word: usize, text: &str, words: usize| {
        for (index, pair) in format!("{text:<width$}", width = words * 2).as_bytes().chunks(2).enumerate() {
            (sector[(word + index) * 2], sector[(word + index) * 2 + 1]) = (pair[1], pair[0]);
        }
    };
    put(10, "MADEUP0001", 10);
    put(23, "FW01", 4);
    put(27, "Example SATA SSD", 20);
    sector[434] = 1;
    sector[510] = 0xA5;
    sector[511] = 0u8.wrapping_sub(sector.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    sector
}

#[test]
fn sata_reads_are_built_and_decoded() {
    let request = frames::ata_request(AtaRead::SmartData);
    assert_eq!((request[0], request[2], request[8..12].to_vec(), request[24], &request[40..47]), (48, 3, vec![0, 2, 0, 0], 48, &[0xD0, 1, 0, 0x4F, 0xC2, 0xA0, 0xB0][..]));
    let cdb = frames::sat_command(AtaRead::Identify).cdb;
    assert_eq!((cdb[0], cdb[1], cdb[2], cdb[6], cdb[14]), (0x85, 0x08, 0x0E, 1, 0xEC));
    let sector = ata_sector();
    let identity = ata::identity(&sector).unwrap();
    assert_eq!((identity.model.as_str(), identity.serial.as_str(), identity.firmware.as_str(), identity.rotation), ("Example SATA SSD", "MADEUP0001", "FW01", 1));
    let mut torn = sector;
    torn[60] ^= 1;
    assert_eq!(ata::identity(&torn), None);
    let mut smart = vec![0u8; 512];
    smart[2..14].copy_from_slice(&[9, 0x32, 0, 99, 99, 0x10, 0x27, 0, 0, 7, 0, 0]);
    smart[14..26].copy_from_slice(&[194, 0x22, 0, 64, 45, 36, 0, 20, 0, 55, 0, 0]);
    smart[511] = 0u8.wrapping_sub(smart.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    let attributes = ata::attributes(&smart).unwrap();
    assert_eq!((ata::temperature(&attributes), ata::hours(&attributes)), (Some(36), Some(10_000)));
    assert_eq!(ata::attributes(&[0; 512]), None);
}

#[cfg(windows)]
#[test]
fn a_limit_that_is_not_reported_is_not_a_temperature() {
    let samsung = drive_routes::temperatures(&page!("980pro-temperature")).unwrap();
    assert_eq!((samsung.current, samsung.warning, samsung.critical, samsung.sensors), (Some(45), Some(82), None, vec![]));
    let plextor = drive_routes::temperatures(&page!("m9p-temperature")).unwrap();
    assert_eq!((plextor.current, plextor.warning, plextor.critical, plextor.sensors), (Some(40), Some(83), Some(85), vec![40]));
}

/// The second disk of a drive that is split in two: the same controller, its own identifier and size.
#[test]
fn the_second_part_of_a_split_drive_is_told_from_the_first() {
    let mut controller = page!("p200-identify").to_vec();
    controller[516] = 4;
    let first = page!("p200-namespace").to_vec();
    let mut second = first.clone();
    second[0..8].copy_from_slice(&250_000_000u64.to_le_bytes());
    second[120..128].copy_from_slice(&[0x64, 0x79, 0xA7, 0x55, 0x66, 0x77, 0x88, 0x99]);
    let mut send = Parts { controller, parts: vec![first, second], asked: Vec::new() };
    let disk = |serial: &str| Listed { model: "PCIe SSD".into(), serial: serial.into(), firmware: "ECFQ52.1".into(), bus: 17 };
    let own = driver("stornvme");
    let find = |serial: &str, send: &mut Parts| find_route(&nvme_routes(&own), &disk(serial), &own, send).unwrap();
    assert_eq!(find("0011_A711_2233_4455.", &mut send).nsid, Some(1));
    assert_eq!(find("0011_A755_6677_8899.", &mut send).nsid, Some(2));
    // The controller's own number is the same for both parts, so it does not say which one this is.
    assert_eq!(find("7FE00000000000001234", &mut send).nsid, None);
    // One namespace at most: no second question.
    send.controller[516] = 1;
    send.asked.clear();
    assert_eq!(find("7FE00000000000001234", &mut send).nsid, Some(1));
    assert_eq!(send.asked, [1]);
}

struct Parts {
    controller: Vec<u8>,
    parts: Vec<Vec<u8>>,
    asked: Vec<u32>,
}
impl Transport for Parts {
    fn send(&mut self, _: Route, command: Command) -> Result<Reply, Failure> {
        let data = match command {
            Command::IdentifyController => self.controller.clone(),
            Command::IdentifyNamespace { nsid } => {
                self.asked.push(nsid);
                self.parts.get(nsid as usize - 1).cloned().unwrap_or_else(|| vec![0; 4096])
            }
            _ => return Err(Failure::Refused),
        };
        Ok(Reply { data, dw0: 0 })
    }
}
