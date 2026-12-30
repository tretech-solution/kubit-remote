//! The Windows adapter: Wintun, the layer-3 driver of WireGuard. Its `wintun.dll` is signed
//! by WireGuard LLC and ships next to the KuBIT Remote exe, so KuBIT signs no driver.
//!
//! Wintun removes an adapter when the handle of the process that created it closes, so
//! dropping the device (or the process dying) leaves nothing behind.

use crate::{device::TunDevice, link::Link};
use std::{io, net::Ipv4Addr, path::Path, sync::Arc};

/// Shown in Windows' network connections while a VPN session is open.
pub const ADAPTER_NAME: &str = "KuBIT VPN";
const TUNNEL_TYPE: &str = "KuBIT";
/// Fixed, so Windows keeps one network profile for the adapter instead of adding
/// "Network 2", "Network 3" ... for every session.
const ADAPTER_GUID: u128 = 0x4b75_4249_5456_504e_8a3c_51d2_0e6f_7a91;
/// Bytes of the receive and send rings; a power of two within Wintun's limits.
const RING_CAPACITY: u32 = 0x40_0000;

pub struct WintunDevice {
    session: Arc<wintun::Session>,
    adapter: Arc<wintun::Adapter>,
}

impl WintunDevice {
    /// Loads `dll`, creates the adapter and gives it `local_ip` of `link`. Needs an
    /// elevated (SYSTEM or administrator) process: the driver and `netsh` both do.
    pub fn open(dll: &Path, local_ip: Ipv4Addr, link: &Link) -> Result<Self, String> {
        // Unsafe because it loads native code: `dll` is the signed copy in the install
        // folder, which only administrators can write.
        let wintun = unsafe { wintun::load_from_path(dll) }
            .map_err(|e| format!("Cannot load {}: {}", dll.display(), e))?;
        let adapter = match wintun::Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, Some(ADAPTER_GUID)) {
            Ok(adapter) => adapter,
            Err(create) => wintun::Adapter::open(&wintun, ADAPTER_NAME)
                .map_err(|open| format!("Cannot create the VPN adapter: {} ({})", create, open))?,
        };
        adapter
            .set_address(local_ip)
            .map_err(|e| format!("Cannot set the VPN address: {}", e))?;
        adapter
            .set_netmask(link.netmask())
            .map_err(|e| format!("Cannot set the VPN netmask: {}", e))?;
        adapter
            .set_mtu(link.mtu() as usize)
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
