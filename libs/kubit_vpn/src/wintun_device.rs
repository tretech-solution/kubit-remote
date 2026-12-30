//! The Windows adapter: Wintun, the layer-3 driver of WireGuard. Its `wintun.dll` is signed
//! by WireGuard LLC and ships next to the KuBIT Remote exe, so KuBIT signs no driver.
//!
//! Wintun removes an adapter when the handle of the process that created it closes, so
//! dropping the device (or the process dying) leaves nothing behind.

use crate::{
    device::TunDevice,
    link::{Link, LINK_PREFIX},
    tunnel::Side,
};
use std::{io, net::Ipv4Addr, path::Path, sync::Arc};

/// Shown in Windows' network connections while a VPN session is open. One name and GUID
/// per side, so a PC can host one link and control another at the same time.
pub const HOST_ADAPTER_NAME: &str = "KuBIT VPN";
pub const CONTROLLER_ADAPTER_NAME: &str = "KuBIT VPN (technician)";
const TUNNEL_TYPE: &str = "KuBIT";
/// Fixed, so Windows keeps one network profile for the adapter instead of adding
/// "Network 2", "Network 3" ... for every session.
const HOST_ADAPTER_GUID: u128 = 0x4b75_4249_5456_504e_8a3c_51d2_0e6f_7a91;
const CONTROLLER_ADAPTER_GUID: u128 = 0x4b75_4249_5456_504e_8a3c_51d2_0e6f_7a92;

fn adapter_identity(side: Side) -> (&'static str, u128) {
    match side {
        Side::Host => (HOST_ADAPTER_NAME, HOST_ADAPTER_GUID),
        Side::Controller => (CONTROLLER_ADAPTER_NAME, CONTROLLER_ADAPTER_GUID),
    }
}
/// Bytes of the receive and send rings; a power of two within Wintun's limits.
const RING_CAPACITY: u32 = 0x40_0000;

pub struct WintunDevice {
    session: Arc<wintun::Session>,
    adapter: Arc<wintun::Adapter>,
}

impl WintunDevice {
    /// Loads `dll`, creates `side`'s adapter and gives it that side's address of `link`.
    /// Needs an elevated (SYSTEM or administrator) process: the driver and the IP Helper
    /// calls both do.
    pub fn open(dll: &Path, side: Side, link: &Link) -> Result<Self, String> {
        let (name, guid) = adapter_identity(side);
        let local_ip: Ipv4Addr = match side {
            Side::Host => link.host_ip(),
            Side::Controller => link.controller_ip(),
        };
        // Unsafe because it loads native code: `dll` is the signed copy in the install
        // folder, which only administrators can write.
        let wintun = unsafe { wintun::load_from_path(dll) }
            .map_err(|e| format!("Cannot load {}: {}", dll.display(), e))?;
        let adapter = match wintun::Adapter::create(&wintun, name, TUNNEL_TYPE, Some(guid)) {
            Ok(adapter) => adapter,
            Err(create) => wintun::Adapter::open(&wintun, name)
                .map_err(|open| format!("Cannot create the VPN adapter: {} ({})", create, open))?,
        };
        let luid = adapter.get_luid();
        ip_helper::add_address(&luid, local_ip, LINK_PREFIX as u8)
            .map_err(|e| format!("Cannot set the VPN address: {}", e))?;
        ip_helper::set_mtu(&luid, link.mtu() as u32)
            .map_err(|e| format!("Cannot set the VPN MTU: {}", e))?;
        let session = adapter
            .start_session(RING_CAPACITY)
            .map_err(|e| format!("Cannot start the VPN session: {}", e))?;
        Ok(Self {
            session: Arc::new(session),
            adapter,
        })
    }

    /// The Windows interface index, for firewall rules and diagnostics.
    pub fn interface_index(&self) -> Option<u32> {
        self.adapter.get_adapter_index().ok()
    }
}

/// The adapter's IPv4 configuration through the IP Helper API, as WireGuard does it:
/// no netsh process, no quoting of the adapter name, and a Win32 error code on failure.
mod ip_helper {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::{
        NetworkManagement::{
            IpHelper::{
                CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
                InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::AF_INET,
    };

    const NO_ERROR: u32 = 0;
    const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
    /// `IpDadStatePreferred`: usable at once, without duplicate address detection, which
    /// has nothing to detect on a point-to-point link.
    const DAD_STATE_PREFERRED: i32 = 4;

    fn check(what: &str, code: u32) -> Result<(), String> {
        if code == NO_ERROR {
            Ok(())
        } else {
            Err(format!("{} failed with Win32 error {}", what, code))
        }
    }

    pub fn add_address(luid: &NET_LUID_LH, ip: Ipv4Addr, prefix: u8) -> Result<(), String> {
        // Safety: the row is a plain C struct initialized by the API before it is filled in;
        // the union fields written are the IPv4 ones that `si_family` selects.
        unsafe {
            let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = *luid;
            row.Address.si_family = AF_INET;
            row.Address.Ipv4.sin_family = AF_INET;
            row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            row.OnLinkPrefixLength = prefix;
            row.DadState = DAD_STATE_PREFERRED as _;
            match CreateUnicastIpAddressEntry(&row) as u32 {
                // A reused adapter may still have it.
                ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
                code => check("CreateUnicastIpAddressEntry", code),
            }
        }
    }

    pub fn set_mtu(luid: &NET_LUID_LH, mtu: u32) -> Result<(), String> {
        // Safety: as above; the row is read back from the system before one field changes.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut row);
            row.Family = AF_INET;
            row.InterfaceLuid = *luid;
            check("GetIpInterfaceEntry", GetIpInterfaceEntry(&mut row) as u32)?;
            row.NlMtu = mtu;
            // Must be 0 for IPv4, or SetIpInterfaceEntry rejects the row.
            row.SitePrefixLength = 0;
            check("SetIpInterfaceEntry", SetIpInterfaceEntry(&mut row) as u32)
        }
    }
}

fn io_error(e: wintun::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.to_string())
}

impl TunDevice for WintunDevice {
    fn read_batch(&self, max_packets: usize, max_bytes: usize) -> io::Result<Vec<Vec<u8>>> {
        let first = self.session.receive_blocking().map_err(io_error)?;
        let mut bytes = first.bytes().len();
        let mut out = vec![first.bytes().to_vec()];
        drop(first);
        while out.len() < max_packets && bytes < max_bytes {
            match self.session.try_receive() {
                Ok(Some(p)) => {
                    bytes += p.bytes().len();
                    out.push(p.bytes().to_vec());
                }
                Ok(None) => break,
                Err(e) => {
                    // Hand over what was read; the next call reports the error.
                    log::debug!("Wintun try_receive: {}", e);
                    break;
                }
            }
        }
        Ok(out)
    }

    fn write(&self, packet: &[u8]) -> bool {
        let Ok(len) = u16::try_from(packet.len()) else {
            return false;
        };
        match self.session.allocate_send_packet(len) {
            Ok(mut p) => {
                p.bytes_mut().copy_from_slice(packet);
                self.session.send_packet(p);
                true
            }
            Err(_) => false,
        }
    }

    fn shutdown(&self) {
        self.session.shutdown().ok();
    }
}
