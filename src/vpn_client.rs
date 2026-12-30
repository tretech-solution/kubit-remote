//! KuBIT VPN, technician side (Phase 24.B).
//!
//! A VPN session is a port forward session whose login asks for `Vpn` instead of a mapping.
//! This window is not elevated, so the "KuBIT VPN (technician)" adapter lives in the
//! elevated server process of the installed KuBIT Remote (`server/vpn.rs`); this side
//! relays `VpnFrame`s between the connection and that process' `_vpn` pipe and reports the
//! link's state to the window.
//!
//! Order: log in with the link -> the remote PC brings its adapter up and sends `VpnReady`
//! -> this PC's adapter comes up -> packets flow. Frames that arrive while this PC's
//! adapter is starting wait here; the other end's send window bounds them.

use crate::client::*;
use crate::server::vpn::pipe;
use crate::ui_session_interface::{InvokeUiSession, Session};
use base::message_proto::*;
use hbb_common::{
    allow_err,
    anyhow::anyhow,
    bail,
    bytes::Bytes,
    config::READ_TIMEOUT,
    log,
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    timeout,
    tokio::{self, sync::mpsc},
    ResultType, Stream,
};
use kubit_vpn::Link;
use std::time::Duration;

/// How long the remote PC may take to bring its adapter up after the login.
const READY_TIMEOUT_MS: u64 = 30_000;
/// How long this PC's adapter may take.
const ADAPTER_TIMEOUT_MS: u64 = 20_000;
const STATUS_EVERY: Duration = Duration::from_secs(1);

/// A random link of the range. A PC hosts one link and controls one, so two links only
/// clash when both meet on one PC; a random pick makes that unlikely.
pub fn pick_link() -> Link {
    let n = hbb_common::rand::random::<u32>() % kubit_vpn::link::LINK_COUNT;
    Link::nth(n, 0).unwrap_or_else(|| {
        Link::new(kubit_vpn::link::RANGE_BASE, 0).expect("the range's first link is valid")
    })
}

/// What the window shows: pushed as the `kubit_vpn` event.
struct Reporter<'a, T: InvokeUiSession> {
    handler: &'a Session<T>,
    link: Link,
    sent: u64,
    received: u64,
}

impl<'a, T: InvokeUiSession> Reporter<'a, T> {
    fn push(&self, state: &str, error: &str) {
        let status = serde_json::json!({
            "state": state,
            "local": self.link.controller_ip().to_string(),
            "remote": self.link.host_ip().to_string(),
            "mtu": self.link.mtu(),
            "sent": self.sent,
            "received": self.received,
            "error": error,
        });
        self.handler.ui_handler.kubit_vpn_status(&status.to_string());
    }
}

fn vpn_message(frame: VpnFrame) -> Message {
    let mut msg = Message::new();
    msg.set_vpn_frame(frame);
    msg
}

fn packet_bytes(frame: &VpnFrame) -> u64 {
    match &frame.union {
        Some(vpn_frame::Union::Packets(p)) => p.packets.iter().map(|b| b.len() as u64).sum(),
        _ => 0,
    }
}

fn close_reason(msg: &Message) -> Option<String> {
    match &msg.union {
        Some(message::Union::Misc(misc)) => match &misc.union {
            Some(misc::Union::CloseReason(reason)) if !reason.is_empty() => Some(reason.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// Runs a VPN session until the window closes it or the link fails.
pub async fn run<T: InvokeUiSession>(
    handler: Session<T>,
    mut ui_receiver: mpsc::UnboundedReceiver<Data>,
    key: &str,
    token: &str,
) {
    let Some(link) = handler.lc.read().unwrap().kubit_vpn else {
        return;
    };
    let mut status = Reporter {
        handler: &handler,
        link,
        sent: 0,
        received: 0,
    };
    status.push("connecting", "");
    match session(&handler, &mut ui_receiver, link, key, token, &mut status).await {
        Ok(()) => status.push("closed", ""),
        Err(err) => {
            let err = err.to_string();
            log::warn!("KuBIT VPN session ended: {}", err);
            status.push("error", &err);
            handler.msgbox("error", "KuBIT VPN", &err, "");
        }
    }
}

async fn session<T: InvokeUiSession>(
    handler: &Session<T>,
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    link: Link,
    key: &str,
    token: &str,
    status: &mut Reporter<'_, T>,
) -> ResultType<()> {
    #[cfg(not(windows))]
    {
        let _ = (handler, ui_receiver, link, key, token, status);
        bail!("KuBIT VPN is only available on Windows")
    }
    #[cfg(windows)]
    {
        // Fail before bothering the remote PC: the adapter needs the installed service.
        if !crate::platform::is_installed() {
            bail!("Install KuBIT Remote on this PC to use KuBIT VPN: its service creates the VPN adapter.");
        }
        let id = handler.get_id();
        let password = handler.password.clone();
        let ((mut stream, direct, pk, kcp, _stream_type), (feedback, rendezvous_server)) =
            Client::start(&id, key, token, ConnType::PORT_FORWARD, handler.clone()).await?;
        // Keeps a KCP transport alive for the whole session.
        let _kcp = kcp;
        let mut trust = crate::trusted_devices::client::Session::new(
            &handler.get_lch().read().unwrap(),
            stream.is_secured(),
            pk.as_deref(),
        )?;
        handler.update_direct(Some(direct));
        if !stream.is_secured() && !crate::common::is_direct_ip_access(&id) {
            if !confirm_insecure_connection(handler, ui_receiver).await {
                return Ok(());
            }
        }
        let _keep_it = hc_connection(feedback, rendezvous_server, token).await;

        if !login(handler, ui_receiver, &password, &mut trust, &mut stream).await? {
            return Ok(());
        }
        status.push("waiting", "");
        let Some(early) = wait_ready(handler, ui_receiver, link, &mut stream).await? else {
            return Ok(());
        };

        status.push("adapter", "");
        let mut pipe = crate::ipc::connect(3_000, crate::POSTFIX_VPN)
            .await
            .map_err(|_| anyhow!("KuBIT VPN needs KuBIT Remote installed on this PC, with its service running."))?;
        let open = serde_json::to_vec(&pipe::Open {
            network: link.network(),
            mtu: link.mtu() as u32,
        })?;
        pipe.send_raw(Bytes::from(open)).await?;
        let answer = timeout(ADAPTER_TIMEOUT_MS, pipe.next_raw())
            .await
            .map_err(|_| anyhow!("The VPN adapter on this PC did not start in time."))??;
        let opened: pipe::Opened = serde_json::from_slice(&answer)?;
        if !opened.error.is_empty() {
            bail!("{}", opened.error);
        }
        for frame in early {
            status.received += packet_bytes(&frame);
            pipe.send_raw(Bytes::from(frame.write_to_bytes()?)).await?;
        }
        log::info!(
            "KuBIT VPN up: this PC {} <-> remote PC {}",
            link.controller_ip(),
            link.host_ip()
        );
        status.push("connected", "");

        let mut tick = tokio::time::interval(STATUS_EVERY);
        loop {
            tokio::select! {
                res = timeout(READ_TIMEOUT, stream.next()) => match res {
                    Err(_) => bail!("The connection to the remote PC timed out."),
                    Ok(Some(Ok(bytes))) => {
                        let msg = Message::parse_from_bytes(&bytes)?;
                        if let Some(reason) = close_reason(&msg) {
                            bail!("{}", reason);
                        }
                        match msg.union {
                            Some(message::Union::VpnFrame(frame)) => {
                                status.received += packet_bytes(&frame);
                                pipe.send_raw(Bytes::from(frame.write_to_bytes()?))
                                    .await
                                    .map_err(|_| anyhow!("The VPN adapter on this PC stopped."))?;
                            }
                            Some(message::Union::TestDelay(t)) => {
                                handler.handle_test_delay(t, &mut stream).await;
                            }
                            _ => {}
                        }
                    }
                    Ok(Some(Err(err))) => bail!("Connection closed: {}", err),
                    Ok(None) => bail!("The remote PC closed the connection."),
                },
                res = pipe.next_raw() => {
                    let bytes = res.map_err(|_| anyhow!("The VPN adapter on this PC stopped."))?;
                    let frame = VpnFrame::parse_from_bytes(&bytes)?;
                    status.sent += packet_bytes(&frame);
                    stream.send(&vpn_message(frame)).await?;
                }
                d = ui_receiver.recv() => match d {
                    Some(Data::Close) | None => break,
                    Some(Data::Message(msg)) => {
                        let msg = trust.outgoing(msg);
                        allow_err!(stream.send(&msg).await);
                    }
                    _ => {}
                },
                _ = tick.tick() => status.push("connected", ""),
            }
        }
        Ok(())
    }
}

/// Logs in with the link. Ok(false) when the session ended on the way (the window closed,
/// or a login error the window already showed).
#[cfg(windows)]
async fn login<T: InvokeUiSession>(
    handler: &Session<T>,
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    password: &str,
    trust: &mut crate::trusted_devices::client::Session,
    stream: &mut Stream,
) -> ResultType<bool> {
    let mut received = false;
    let mut challenge = None;
    let mut pending_login = None;
    let supported = loop {
        tokio::select! {
            res = timeout(READ_TIMEOUT, stream.next()) => match res {
                Err(_) => bail!("Timeout"),
                Ok(Some(Ok(bytes))) => {
                    if !received {
                        received = true;
                        handler.update_received(true);
                    }
                    let msg_in = Message::parse_from_bytes(&bytes)?;
                    match msg_in.union {
                        Some(message::Union::Hash(hash)) => {
                            challenge = Some(hash.clone());
                            if !crate::port_forward::hash_arrived(handler, password, hash, pending_login.take(), "", 0, false, trust, stream).await {
                                return Ok(false);
                            }
                        }
                        Some(message::Union::LoginResponse(lr)) => match trust.respond(lr, handler).await.union {
                            Some(login_response::Union::Error(err)) => {
                                if !handler.handle_login_error(&err) {
                                    return Ok(false);
                                }
                            }
                            Some(login_response::Union::PeerInfo(pi)) => {
                                let supported = pi.features.as_ref().map_or(false, |f| f.vpn);
                                handler.handle_peer_info(pi);
                                break supported;
                            }
                            _ => {}
                        },
                        Some(message::Union::TestDelay(t)) => {
                            handler.handle_test_delay(t, stream).await;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Err(err))) => bail!("Connection closed: {}", err),
                Ok(None) => bail!("Reset by the peer"),
            },
            d = ui_receiver.recv() => match d {
                Some(Data::Login(login)) => match &challenge {
                    Some(hash) => crate::port_forward::login_from_ui(handler, hash, login, "", 0, false, trust, stream).await,
                    None => pending_login = Some(login),
                },
                Some(Data::Close) | None => return Ok(false),
                Some(Data::Message(msg)) => {
                    let msg = trust.outgoing(msg);
                    allow_err!(stream.send(&msg).await);
                }
                _ => {}
            },
        }
    };
    // A KuBIT Remote from before 24.A does not know `Vpn` and logs it in as a remote
    // session; leave at once.
    if !supported {
        bail!("The remote PC's KuBIT Remote does not support KuBIT VPN yet. Update it and try again.");
    }
    Ok(true)
}

/// Waits for the remote PC's `VpnReady`. Returns the frames that came before it, or None
/// when the window closed meanwhile.
#[cfg(windows)]
async fn wait_ready<T: InvokeUiSession>(
    handler: &Session<T>,
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    link: Link,
    stream: &mut Stream,
) -> ResultType<Option<Vec<VpnFrame>>> {
    let mut early = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(READY_TIMEOUT_MS);
    loop {
        tokio::select! {
            res = tokio::time::timeout_at(deadline, stream.next()) => match res {
                Err(_) => bail!("The remote PC did not start KuBIT VPN."),
                Ok(Some(Ok(bytes))) => {
                    let msg = Message::parse_from_bytes(&bytes)?;
                    if let Some(reason) = close_reason(&msg) {
                        bail!("{}", reason);
                    }
                    match msg.union {
                        Some(message::Union::VpnFrame(frame)) => match &frame.union {
                            Some(vpn_frame::Union::Ready(ready)) => {
                                if ready.network != link.network() || ready.mtu != link.mtu() as u32 {
                                    bail!("The remote PC answered with another VPN link.");
                                }
                                return Ok(Some(early));
                            }
                            _ => early.push(frame),
                        },
                        Some(message::Union::TestDelay(t)) => {
                            handler.handle_test_delay(t, stream).await;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Err(err))) => bail!("Connection closed: {}", err),
                Ok(None) => bail!("The remote PC closed the connection."),
            },
            d = ui_receiver.recv() => match d {
                Some(Data::Close) | None => return Ok(None),
                _ => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picked_links_are_valid() {
        for _ in 0..1000 {
            let link = pick_link();
            assert_eq!(Link::new(link.network(), 0), Ok(link));
        }
    }

    #[test]
    fn counts_packet_bytes_only() {
        let mut frame = VpnFrame::new();
        frame.set_packets(VpnPackets {
            packets: vec![Bytes::from(vec![0u8; 3]), Bytes::from(vec![0u8; 5])],
            ..Default::default()
        });
        assert_eq!(packet_bytes(&frame), 8);
        let mut ack = VpnFrame::new();
        ack.set_ack(VpnAck::default());
        assert_eq!(packet_bytes(&ack), 0);
    }
}
