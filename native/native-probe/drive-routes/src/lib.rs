//! Read-only drive queries that work whichever storage driver serves the drive.
//!
//! Each route is tried in order and the first one that gives a real page for that exact drive is kept and remembered, so
//! a refresh goes straight to it. Every answer is checked: a driver that reports success can still return another page.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ata;
pub mod frames;
pub mod pages;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

pub use frames::{AtaRead, Command, Reply};
#[cfg(target_os = "linux")]
pub use linux::Drive;
pub use pages::{Listed, Tie};
#[cfg(windows)]
pub use windows::{temperatures, Drive, Link, Temperatures};

/// A way to reach the drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    AdapterQuery,
    DeviceQuery,
    IntelRst,
    IntelVroc,
    NvmeMiniport,
    SamsungDriver,
    RealtekUsb,
    AsmediaUsb,
    JmicronUsb,
    LinuxNvme,
    AtaPassThrough,
    ScsiToAta,
}

impl Route {
    pub fn name(self) -> &'static str {
        match self {
            Route::AdapterQuery => "Windows storage query",
            Route::DeviceQuery => "Windows storage query for the disk",
            Route::IntelRst => "Intel RST pass-through",
            Route::IntelVroc => "Intel VROC pass-through",
            Route::NvmeMiniport => "NVMe driver pass-through",
            Route::SamsungDriver => "Samsung driver pass-through",
            Route::RealtekUsb => "Realtek USB bridge",
            Route::AsmediaUsb => "ASMedia USB bridge",
            Route::JmicronUsb => "JMicron USB bridge",
            Route::LinuxNvme => "Linux NVMe driver",
            Route::AtaPassThrough => "Windows ATA pass-through",
            Route::ScsiToAta => "SCSI to ATA translation",
        }
    }
    /// Read successfully on a real drive with this code. The others are built from their published structures only.
    pub fn proven(self) -> bool {
        matches!(self, Route::AdapterQuery | Route::DeviceQuery | Route::IntelRst)
    }
    /// The request goes to the disk itself, not to a port with an address on it.
    pub fn same_handle(self) -> bool {
        !matches!(self, Route::IntelRst | Route::IntelVroc | Route::NvmeMiniport)
    }
}

/// The driver that serves the drive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Driver {
    pub service: String,
    pub description: String,
    pub version: String,
    /// Vendor and device ID of the controller Windows shows. Behind a RAID or VMD driver that is not the drive.
    pub pci: Option<(u16, u16)>,
    /// Vendor and device ID of the board, which many brands leave at the controller maker's own numbers.
    pub board: Option<(u16, u16)>,
    pub usb: Option<(u16, u16)>,
    /// The controller is a RAID or VMD controller that hides the drive's own PCIe function.
    pub hides_drive: bool,
}

impl Driver {
    fn is(&self, front: &str) -> bool {
        self.service.get(..front.len()).is_some_and(|start| start.eq_ignore_ascii_case(front))
    }
    pub fn plain_name(&self) -> String {
        let known = if cfg!(target_os = "linux") && self.service == "nvme" {
            "Linux's NVMe driver"
        } else if self.is("stornvme") || self.is("nvmedisk") {
            "Microsoft's NVMe driver"
        } else if self.is("storahci") {
            "Microsoft's SATA driver"
        } else if self.is("iaVROC") {
            "Intel's VROC driver"
        } else if self.is("iaStor") {
            "Intel's RST driver"
        } else if self.is("secnvme") {
            "Samsung's NVMe driver"
        } else if self.is("rcbottom") || self.is("rcraid") || self.is("amd") {
            "AMD's storage driver"
        } else if self.is("UASPStor") || self.is("USBSTOR") {
            "Microsoft's USB storage driver"
        } else {
            return if self.service.is_empty() { "The storage driver".into() } else { format!("The storage driver {}", self.service) };
        };
        known.into()
    }
}

/// Which routes to try for an NVMe read, in order. A driver's private request is sent only to that driver.
pub fn nvme_routes(driver: &Driver) -> Vec<Route> {
    if let Some(bridge) = usb_route(driver.usb) {
        return vec![bridge];
    }
    if driver.usb.is_some() {
        return Vec::new();
    }
    let mut routes = vec![Route::AdapterQuery, Route::DeviceQuery];
    if driver.is("iaVROC") {
        routes.push(Route::IntelVroc);
    } else if driver.is("iaStor") {
        routes.push(Route::IntelRst);
    } else if driver.is("secnvme") {
        routes.push(Route::SamsungDriver);
    } else if driver.is("IaNVMe") || driver.service.eq_ignore_ascii_case("nvme") || driver.is("ocznvme") || driver.is("nvmeofa") {
        routes.push(Route::NvmeMiniport);
    }
    routes
}

/// USB bridges by their vendor and product number.
pub fn usb_route(usb: Option<(u16, u16)>) -> Option<Route> {
    Some(match usb? {
        (0x0BDA, 0x9210 | 0x9211 | 0x9220 | 0x9221) => Route::RealtekUsb,
        (0x174C, 0x2362 | 0x2364 | 0x2365) => Route::AsmediaUsb,
        (0x152D, 0x0562 | 0x0583 | 0x0586 | 0x2583) => Route::JmicronUsb,
        _ => return None,
    })
}

/// Why a read has no answer, in words that can be shown as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoDisk,
    NeedsAdministrator { driver: String },
    /// Nothing the crate knows gets this read through the driver.
    DriverRefuses { driver: String },
    /// Answers came back, but none belongs to this drive, as with a RAID volume.
    NotThisDrive { driver: String },
    DriveRefuses { kind: u8, code: u8 },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NoDisk => f.write_str("The drive could not be opened."),
            Refusal::NeedsAdministrator { driver } => write!(f, "{driver} answers this only for an administrator."),
            Refusal::DriverRefuses { driver } => write!(f, "{driver} does not pass this request to the drive."),
            Refusal::NotThisDrive { driver } => write!(f, "{driver} did not return this drive's own page. A RAID volume has none."),
            Refusal::DriveRefuses { kind, code } => write!(f, "The drive refused this request (status {kind:X}h/{code:02X}h)."),
        }
    }
}

/// What one route did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Denied,
    Refused,
    Drive { kind: u8, code: u8 },
}

/// Sends one read over one route.
pub trait Transport {
    fn send(&mut self, route: Route, command: Command) -> Result<Reply, Failure>;
}

/// The route found for a drive, with its own Identify Controller page.
#[derive(Clone, Debug)]
pub struct Found {
    pub route: Route,
    pub tie: Tie,
    pub controller: Vec<u8>,
    /// Which namespace of the drive this disk is. None when the drive can have several and nothing names this one.
    pub nsid: Option<u32>,
}

/// Tries the routes in order and keeps the first that returns this drive's own Identify Controller page.
pub fn find_route(routes: &[Route], listed: &Listed, driver: &Driver, transport: &mut impl Transport) -> Result<Found, Refusal> {
    let (mut denied, mut other, mut refused) = (false, false, None);
    for &route in routes {
        let controller = match transport.send(route, Command::IdentifyController) {
            Ok(reply) if pages::is_controller(&reply.data) => reply.data,
            Ok(_) => continue,
            Err(Failure::Denied) => {
                denied = true;
                continue;
            }
            Err(Failure::Drive { kind, code }) => {
                refused = Some((kind, code));
                continue;
            }
            Err(Failure::Refused) => continue,
        };
        let mut page = |nsid| transport.send(route, Command::IdentifyNamespace { nsid }).ok().map(|reply| reply.data);
        let mut tied = pages::tie(listed, &controller, page(1).as_deref(), route.same_handle());
        let most = pages::namespaces(&controller);
        let mut nsid = (most == 1 || tied == Some(Tie::NamespaceId)).then_some(1);
        // A drive can be split into several disks. The identifier tells which part this disk is.
        if nsid.is_none() {
            nsid = (2..=most.min(32)).find(|nsid| pages::tie(listed, &controller, page(*nsid).as_deref(), route.same_handle()) == Some(Tie::NamespaceId));
            if nsid.is_some() {
                tied = Some(Tie::NamespaceId);
            }
        }
        let bridge = matches!(route, Route::RealtekUsb | Route::AsmediaUsb | Route::JmicronUsb);
        match tied {
            Some(tie) => return Ok(Found { route, tie, controller, nsid }),
            // A bridge shows Windows its own name and number, and there is one drive behind its disk handle.
            None if bridge => return Ok(Found { route, tie: Tie::Name, controller, nsid }),
            None => other = true,
        }
    }
    let driver = driver.plain_name();
    Err(match (denied, other, refused) {
        (true, ..) => Refusal::NeedsAdministrator { driver },
        (_, true, _) => Refusal::NotThisDrive { driver },
        (_, _, Some((kind, code))) => Refusal::DriveRefuses { kind, code },
        _ => Refusal::DriverRefuses { driver },
    })
}

/// Logs that can be taken from Windows' own query when the full route is not open to this user. The health log proves
/// itself, and the namespace page too. Settings do not: Intel RST answers 0 for settings the drive has.
pub fn trusted_without_route(command: Command, data: &[u8]) -> bool {
    match command {
        Command::Log { id: 2, .. } => pages::is_health(data),
        Command::IdentifyNamespace { .. } => pages::is_namespace(data),
        _ => false,
    }
}
