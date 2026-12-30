//! KuBIT VPN, controlled side (Phase 24.A).
//!
//! A login with `Vpn` asks for a point-to-point link. Once the login is authorized, this PC
//! gets the `.2` address of the /30 the controller chose on a "KuBIT VPN" Wintun adapter,
//! and IPv4 packets between the link's two addresses travel as `VpnFrame`s on the
//! connection. The link lives exactly as long as the connection, and a PC has at most one.
//!
//! Off unless `allow-vpn` is "Y" (the local setting, or the KuBIT Assist policy that syncs
//! it), because a link reaches every port of this PC that its firewall leaves open. The
//! option is read again while the link runs, so turning it off closes an open link.

use super::connection::Sender;
use base::message_proto::*;
use hbb_common::{bytes::Bytes, config::Config, log, tokio};
use kubit_vpn::Link;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// "Y" allows VPN logins to this PC. An `allow-` option, so an unset value means "no".
pub const OPTION_ALLOW_VPN: &str = "allow-vpn";

/// How often an open link re-reads `allow-vpn`.
const PERMISSION_RECHECK: Duration = Duration::from_secs(2);

const BUSY: &str = "Another KuBIT VPN session is already open on this PC";

static LINK_ACTIVE: AtomicBool = AtomicBool::new(false);

fn permitted() -> bool {
    Config::get_bool_option(OPTION_ALLOW_VPN)
}

/// Checks a VPN login before approval. The adapter is only set up once the login is
/// authorized ([`HostVpn::start`]).
pub fn check_login(vpn: &Vpn) -> Result<Link, String> {
    if !permitted() {
        return Err("No permission of VPN".to_owned());
    }
    platform_ready()?;
    let link = Link::new(vpn.network, vpn.mtu).map_err(|e| e.to_string())?;
    if LINK_ACTIVE.load(Ordering::Acquire) {
        return Err(BUSY.to_owned());
    }
    Ok(link)
}

/// What the connection window on this PC shows for the session.
pub fn cm_label(link: &Link) -> String {
    format!("VPN {} \u{21c4} {}", link.controller_ip(), link.host_ip())
}

#[cfg(windows)]
fn wintun_dll() -> Result<std::path::PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(exe.with_file_name("wintun.dll"))
}

#[cfg(windows)]
fn platform_ready() -> Result<(), String> {
    // The adapter needs the driver and the IP Helper API, so the elevated server of an installed
    // KuBIT Remote; a portable copy runs as the user.
    if !crate::platform::is_installed() || !crate::platform::is_root() {
        return Err("KuBIT VPN needs KuBIT Remote installed on the remote PC".to_owned());
    }
    if !wintun_dll()?.is_file() {
        return Err("KuBIT VPN is not installed on the remote PC (wintun.dll is missing)".to_owned());
    }
    Ok(())
}

#[cfg(not(windows))]
fn platform_ready() -> Result<(), String> {
    Err("KuBIT VPN is only available on Windows".to_owned())
}

#[cfg(windows)]
async fn open_device(link: Link) -> Result<Arc<dyn kubit_vpn::TunDevice>, String> {
    let dll = wintun_dll()?;
    // Loading the driver and setting up the adapter block for a second or two.
    let device = tokio::task::spawn_blocking(move || {
        kubit_vpn::wintun_device::WintunDevice::open(&dll, link.host_ip(), &link)
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(Arc::new(device))
}

#[cfg(not(windows))]
async fn open_device(_link: Link) -> Result<Arc<dyn kubit_vpn::TunDevice>, String> {
    Err("KuBIT VPN is only available on Windows".to_owned())
}

/// Holds the PC's single link; released on drop.
struct Slot;

impl Slot {
    fn take() -> Option<Self> {
        LINK_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        LINK_ACTIVE.store(false, Ordering::Release);
    }
}

fn vpn_message(frame: VpnFrame) -> Message {
    let mut msg = Message::new();
    msg.set_vpn_frame(frame);
    msg
}

fn send_frame(tx: &Sender, frame: VpnFrame) -> bool {
    tx.send((tokio::time::Instant::now(), Arc::new(vpn_message(frame))))
        .is_ok()
}

fn packets_frame(batch: Vec<Vec<u8>>) -> VpnFrame {
    let mut frame = VpnFrame::new();
    frame.set_packets(VpnPackets {
        packets: batch.into_iter().map(Bytes::from).collect(),
        ..Default::default()
    });
    frame
}

pub struct HostVpn {
    // Dropped first: stops the pump before the slot is released.
    tunnel: kubit_vpn::Tunnel,
    tx: Sender,
    last_permission_check: Mutex<Instant>,
    _slot: Slot,
}

impl HostVpn {
    /// Brings the adapter up with this PC's address and starts the packet pump.
    pub async fn start(link: Link, tx: Sender) -> Result<Self, String> {
        let slot = Slot::take().ok_or_else(|| BUSY.to_owned())?;
        let device = open_device(link).await?;
        let out = tx.clone();
        let tunnel = kubit_vpn::Tunnel::start(link, kubit_vpn::Side::Host, device, move |batch| {
            send_frame(&out, packets_frame(batch))
        })
        .map_err(|e| e.to_string())?;
        log::info!(
            "KuBIT VPN up: this PC {} <-> technician {} (mtu {})",
            link.host_ip(),
            link.controller_ip(),
            link.mtu()
        );
        Ok(Self {
            tunnel,
            tx,
            last_permission_check: Mutex::new(Instant::now()),
            _slot: slot,
        })
    }

    /// Tells the controller the link is up; sent right after the login response.
    pub fn ready_message(&self) -> Message {
        let link = self.tunnel.link();
        let mut frame = VpnFrame::new();
        frame.set_ready(VpnReady {
            network: link.network(),
            mtu: link.mtu() as u32,
            window: kubit_vpn::window::SEND_WINDOW,
            ..Default::default()
        });
        vpn_message(frame)
    }

    /// Handles a frame from the controller. Err carries the reason to close the
    /// connection: VPN turned off here, or a peer breaking the protocol.
    pub fn handle(&self, frame: VpnFrame) -> Result<(), &'static str> {
        self.check_still_permitted()?;
        match frame.union {
            Some(vpn_frame::Union::Packets(p)) => {
                if let Some(total) = self.tunnel.deliver(&p.packets) {
                    let mut ack = VpnFrame::new();
                    ack.set_ack(VpnAck {
                        received: total,
                        ..Default::default()
                    });
                    send_frame(&self.tx, ack);
                }
                Ok(())
            }
            Some(vpn_frame::Union::Ack(a)) => {
                if self.tunnel.on_ack(a.received) {
                    Ok(())
                } else {
                    log::warn!("KuBIT VPN: the controller acknowledged more than was sent");
                    Err("VPN protocol error")
                }
            }
            Some(vpn_frame::Union::Ready(_)) => {
                log::debug!("KuBIT VPN: ignoring ready on the controlled side");
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn check_still_permitted(&self) -> Result<(), &'static str> {
        let mut last = self.last_permission_check.lock().unwrap();
        if last.elapsed() < PERMISSION_RECHECK {
            return Ok(());
        }
        *last = Instant::now();
        if permitted() {
            Ok(())
        } else {
            log::info!("KuBIT VPN: allow-vpn was turned off, closing the link");
            Err("VPN was turned off on the remote PC")
        }
    }
}

impl Drop for HostVpn {
    fn drop(&mut self) {
        let s = self.tunnel.stats();
        log::info!(
            "KuBIT VPN down: sent {} packets / {} bytes, received {} packets / {} bytes, dropped {} congested, {} filtered, {} adapter full",
            s.sent_packets,
            s.sent_bytes,
            s.received_packets,
            s.received_bytes,
            s.dropped_congested,
            s.dropped_filtered,
            s.dropped_full
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vpn(network: u32) -> Vpn {
        Vpn {
            network,
            ..Default::default()
        }
    }

    #[test]
    fn one_link_per_pc() {
        let first = Slot::take().expect("free");
        assert!(Slot::take().is_none());
        drop(first);
        assert!(Slot::take().is_some());
    }

    #[test]
    fn vpn_is_off_unless_allowed() {
        // Unset (the default) is "no": an `allow-` option.
        assert!(!hbb_common::config::option2bool(OPTION_ALLOW_VPN, ""));
        assert!(!hbb_common::config::option2bool(OPTION_ALLOW_VPN, "N"));
        assert!(hbb_common::config::option2bool(OPTION_ALLOW_VPN, "Y"));
        if !permitted() {
            assert_eq!(
                check_login(&vpn(kubit_vpn::link::RANGE_BASE)),
                Err("No permission of VPN".to_owned())
            );
        }
    }

    #[test]
    fn packets_frame_keeps_order() {
        let frame = packets_frame(vec![vec![1], vec![2, 2]]);
        match frame.union {
            Some(vpn_frame::Union::Packets(p)) => {
                assert_eq!(p.packets, vec![Bytes::from(vec![1u8]), Bytes::from(vec![2u8, 2])]);
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn cm_label_names_both_ends() {
        let link = Link::nth(1, 0).unwrap();
        assert_eq!(cm_label(&link), "VPN 100.96.0.5 \u{21c4} 100.96.0.6");
    }
}
