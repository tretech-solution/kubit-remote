//! KuBIT VPN in the server process: both ends' adapters live here, because only this
//! elevated (SYSTEM) process of an installed KuBIT Remote may create them.
//!
//! Controlled side (Phase 24.A). A login with `Vpn` asks for a point-to-point link. Once the
//! login is authorized, this PC gets the `.2` address of the /30 the controller chose on a
//! "KuBIT VPN" Wintun adapter, and IPv4 packets between the link's two addresses travel as
//! `VpnFrame`s on the connection. The link lives exactly as long as the connection, and a
//! PC hosts at most one. Off unless `allow-vpn` is "Y" (the local setting, or the KuBIT
//! Assist policy that syncs it), because a link reaches every port of this PC that its
//! firewall leaves open. The option is read again while the link runs, so turning it off
//! closes an open link.
//!
//! Technician side (Phase 24.B). The KuBIT Remote window that runs the VPN session is not
//! elevated, so it asks this process for the "KuBIT VPN (technician)" adapter on the
//! protected `_vpn` pipe and relays `VpnFrame`s between the pipe and the connection.

use super::connection::Sender;
use base::message_proto::*;
use hbb_common::{bytes::Bytes, config::Config, log, tokio};
use kubit_vpn::{Link, Side};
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

const BUSY: &str = "Another KuBIT VPN session is already open on the remote PC";
const CONTROLLER_BUSY: &str = "This PC already has a KuBIT VPN session open. Close it first.";

/// One link per side and PC.
static HOST_LINK_ACTIVE: AtomicBool = AtomicBool::new(false);
static CONTROLLER_LINK_ACTIVE: AtomicBool = AtomicBool::new(false);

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
    if HOST_LINK_ACTIVE.load(Ordering::Acquire) {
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
    // The adapter needs the driver and the IP Helper API, so the elevated server of an
    // installed KuBIT Remote; a portable copy runs as the user.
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
async fn open_device(side: Side, link: Link) -> Result<Arc<dyn kubit_vpn::TunDevice>, String> {
    let dll = wintun_dll()?;
    // Loading the driver and setting up the adapter block for a second or two.
    let device = tokio::task::spawn_blocking(move || {
        kubit_vpn::wintun_device::WintunDevice::open(&dll, side, &link)
    })
    .await
    .map_err(|e| e.to_string())??;
    if side == Side::Host {
        if let Some(index) = device.interface_index() {
            make_link_private(index);
        }
    }
    Ok(Arc::new(device))
}

/// Windows puts a new adapter on the Public profile, whose firewall rules block what the
/// technician came for (ping, shared folders, Remote Desktop). The remote PC allowed the
/// link, and the tunnel only lets the technician's address in, so its adapter, and only
/// that one, goes on the Private profile. The profile appears a few seconds after the
/// address, hence the retries; it is gone with the adapter.
#[cfg(windows)]
fn make_link_private(interface_index: u32) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::thread::spawn(move || {
        let command = format!(
            "Set-NetConnectionProfile -InterfaceIndex {} -NetworkCategory Private -ErrorAction Stop",
            interface_index
        );
        for _ in 0..15 {
            let ok = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &command])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                log::info!("KuBIT VPN: adapter {} is on the Private profile", interface_index);
                return;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        log::warn!(
            "KuBIT VPN: could not put adapter {} on the Private profile; the firewall may block the technician",
            interface_index
        );
    });
}

#[cfg(not(windows))]
async fn open_device(_side: Side, _link: Link) -> Result<Arc<dyn kubit_vpn::TunDevice>, String> {
    Err("KuBIT VPN is only available on Windows".to_owned())
}

/// Holds a side's single link; released on drop.
struct Slot(&'static AtomicBool);

impl Slot {
    fn take(flag: &'static AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Slot(flag))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn vpn_message(frame: VpnFrame) -> Message {
    let mut msg = Message::new();
    msg.set_vpn_frame(frame);
    msg
}

fn packets_frame(batch: Vec<Vec<u8>>) -> VpnFrame {
    let mut frame = VpnFrame::new();
    frame.set_packets(VpnPackets {
        packets: batch.into_iter().map(Bytes::from).collect(),
        ..Default::default()
    });
    frame
}

/// Carries a frame to the other end; false once it is gone.
type FrameSink = Arc<dyn Fn(VpnFrame) -> bool + Send + Sync>;

/// One adapter and its packet pump: the part both sides share.
struct Endpoint {
    // Dropped first: stops the pump, which removes the adapter.
    tunnel: kubit_vpn::Tunnel,
    sink: FrameSink,
}

impl Endpoint {
    async fn open(side: Side, link: Link, sink: FrameSink) -> Result<Self, String> {
        let device = open_device(side, link).await?;
        let out = sink.clone();
        let tunnel = kubit_vpn::Tunnel::start(link, side, device, move |batch| {
            out(packets_frame(batch))
        })
        .map_err(|e| e.to_string())?;
        Ok(Self { tunnel, sink })
    }

    fn ready_frame(&self) -> VpnFrame {
        let link = self.tunnel.link();
        let mut frame = VpnFrame::new();
        frame.set_ready(VpnReady {
            network: link.network(),
            mtu: link.mtu() as u32,
            window: kubit_vpn::window::SEND_WINDOW,
            ..Default::default()
        });
        frame
    }

    /// A frame from the other end. Err carries the reason to close: a peer breaking the
    /// protocol.
    fn handle(&self, frame: VpnFrame) -> Result<(), &'static str> {
        match frame.union {
            Some(vpn_frame::Union::Packets(p)) => {
                if let Some(total) = self.tunnel.deliver(&p.packets) {
                    let mut ack = VpnFrame::new();
                    ack.set_ack(VpnAck {
                        received: total,
                        ..Default::default()
                    });
                    (self.sink)(ack);
                }
                Ok(())
            }
            Some(vpn_frame::Union::Ack(a)) => {
                if self.tunnel.on_ack(a.received) {
                    Ok(())
                } else {
                    log::warn!("KuBIT VPN: the other end acknowledged more than was sent");
                    Err("VPN protocol error")
                }
            }
            // The controlled side announces the link; nothing to do with it here.
            Some(vpn_frame::Union::Ready(_)) => Ok(()),
            _ => Ok(()),
        }
    }

    fn log_down(&self, side: &str) {
        let s = self.tunnel.stats();
        log::info!(
            "KuBIT VPN down ({}): sent {} packets / {} bytes, received {} packets / {} bytes, dropped {} congested, {} filtered, {} adapter full",
            side,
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

/// The controlled side of a link, owned by its connection.
pub struct HostVpn {
    endpoint: Endpoint,
    last_permission_check: Mutex<Instant>,
    _slot: Slot,
}

impl HostVpn {
    /// Brings the adapter up with this PC's address and starts the packet pump.
    pub async fn start(link: Link, tx: Sender) -> Result<Self, String> {
        let slot = Slot::take(&HOST_LINK_ACTIVE).ok_or_else(|| BUSY.to_owned())?;
        let sink: FrameSink = Arc::new(move |frame| {
            tx.send((tokio::time::Instant::now(), Arc::new(vpn_message(frame))))
                .is_ok()
        });
        let endpoint = Endpoint::open(Side::Host, link, sink).await?;
        log::info!(
            "KuBIT VPN up: this PC {} <-> technician {} (mtu {})",
            link.host_ip(),
            link.controller_ip(),
            link.mtu()
        );
        Ok(Self {
            endpoint,
            last_permission_check: Mutex::new(Instant::now()),
            _slot: slot,
        })
    }

    /// Tells the controller the link is up; sent right after the login response.
    pub fn ready_message(&self) -> Message {
        vpn_message(self.endpoint.ready_frame())
    }

    /// Handles a frame from the controller. Err carries the reason to close the
    /// connection: VPN turned off here, or a peer breaking the protocol.
    pub fn handle(&self, frame: VpnFrame) -> Result<(), &'static str> {
        self.check_still_permitted()?;
        self.endpoint.handle(frame)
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
        self.endpoint.log_down("controlled side");
    }
}

/// The `_vpn` pipe's first frame from the technician window, and this process' answer.
/// Every later frame, both ways, is one protobuf-encoded `VpnFrame`.
pub mod pipe {
    use serde_derive::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    pub struct Open {
        pub network: u32,
        pub mtu: u32,
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    pub struct Opened {
        /// Empty when the adapter is up.
        pub error: String,
    }
}

/// Serves the technician windows of this session on the `_vpn` pipe. Runs in the
/// elevated server process of an installed KuBIT Remote.
#[cfg(windows)]
pub fn start_controller_pipe() {
    std::thread::spawn(|| {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                log::error!("KuBIT VPN pipe: no runtime: {}", e);
                return;
            }
        };
        rt.block_on(async {
            if let Err(e) = crate::ipc::start_vpn_listener(serve_controller).await {
                log::error!("KuBIT VPN pipe: {}", e);
            }
        });
    });
}

#[cfg(windows)]
async fn serve_controller(mut stream: crate::ipc::Connection) {
    use hbb_common::protobuf::Message as _;

    async fn reply(stream: &mut crate::ipc::Connection, error: &str) -> bool {
        let answer = pipe::Opened {
            error: error.to_owned(),
        };
        match serde_json::to_vec(&answer) {
            Ok(v) => stream.send_raw(Bytes::from(v)).await.is_ok(),
            Err(_) => false,
        }
    }

    let open = match hbb_common::timeout(5_000, stream.next_raw()).await {
        Ok(Ok(bytes)) => match serde_json::from_slice::<pipe::Open>(&bytes) {
            Ok(open) => open,
            Err(e) => {
                log::warn!("KuBIT VPN pipe: bad open request: {}", e);
                return;
            }
        },
        _ => return,
    };
    let link = match Link::new(open.network, open.mtu) {
        Ok(link) => link,
        Err(e) => {
            reply(&mut stream, &e.to_string()).await;
            return;
        }
    };
    let ready = platform_ready().map_err(|_| {
        "KuBIT VPN needs KuBIT Remote installed on this PC (with its service running)".to_owned()
    });
    if let Err(e) = ready {
        reply(&mut stream, &e).await;
        return;
    }
    let Some(_slot) = Slot::take(&CONTROLLER_LINK_ACTIVE) else {
        reply(&mut stream, CONTROLLER_BUSY).await;
        return;
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<VpnFrame>();
    let sink: FrameSink = Arc::new(move |frame| tx.send(frame).is_ok());
    let endpoint = match Endpoint::open(Side::Controller, link, sink).await {
        Ok(endpoint) => endpoint,
        Err(e) => {
            log::warn!("KuBIT VPN: the technician adapter could not start: {}", e);
            reply(&mut stream, &e).await;
            return;
        }
    };
    if !reply(&mut stream, "").await {
        return;
    }
    log::info!(
        "KuBIT VPN up: technician {} <-> remote PC {} (mtu {})",
        link.controller_ip(),
        link.host_ip(),
        link.mtu()
    );
    loop {
        tokio::select! {
            res = stream.next_raw() => {
                let Ok(bytes) = res else { break };
                match VpnFrame::parse_from_bytes(&bytes) {
                    Ok(frame) => {
                        if let Err(reason) = endpoint.handle(frame) {
                            log::warn!("KuBIT VPN: closing the technician link: {}", reason);
                            break;
                        }
                    }
                    Err(e) => {
                        log::warn!("KuBIT VPN pipe: bad frame: {}", e);
                        break;
                    }
                }
            }
            Some(frame) = rx.recv() => {
                let Ok(bytes) = frame.write_to_bytes() else { break };
                if stream.send_raw(Bytes::from(bytes)).await.is_err() {
                    break;
                }
            }
        }
    }
    endpoint.log_down("technician side");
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
    fn one_link_per_side() {
        let first = Slot::take(&HOST_LINK_ACTIVE).expect("free");
        assert!(Slot::take(&HOST_LINK_ACTIVE).is_none());
        // The other side has its own.
        let technician = Slot::take(&CONTROLLER_LINK_ACTIVE).expect("free");
        drop(first);
        assert!(Slot::take(&HOST_LINK_ACTIVE).is_some());
        drop(technician);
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

    #[test]
    fn pipe_messages_round_trip() {
        let open = pipe::Open {
            network: kubit_vpn::link::RANGE_BASE,
            mtu: 1400,
        };
        let v = serde_json::to_vec(&open).unwrap();
        assert_eq!(serde_json::from_slice::<pipe::Open>(&v).unwrap(), open);
    }
}
