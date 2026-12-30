//! The host side of a link on a real Wintun adapter: a UDP socket on the host address
//! talks to a fake controller that only sees the packets the tunnel hands over.
//!
//! Needs an elevated Windows process and the signed `wintun.dll`; it runs when
//! `KUBIT_VPN_WINTUN_DLL` names the DLL (the CI check sets it) and is skipped otherwise.
#![cfg(windows)]

use kubit_vpn::{packet, wintun_device::WintunDevice, Link, Side, Tunnel};
use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    path::PathBuf,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

const CONTROLLER_PORT: u16 = 40_000;

fn checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in header.chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4/UDP with a valid header checksum and no UDP checksum (allowed for IPv4).
fn udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    let c = checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

fn udp_payload(p: &[u8]) -> Option<(u16, &[u8])> {
    (p.len() >= 28 && p[9] == 17).then(|| (u16::from_be_bytes([p[22], p[23]]), &p[28..]))
}

/// Windows needs a moment before a new address can be bound.
fn bind_when_ready(ip: Ipv4Addr) -> UdpSocket {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match UdpSocket::bind(SocketAddrV4::new(ip, 0)) {
            Ok(s) => return s,
            Err(e) if Instant::now() < deadline => {
                eprintln!("waiting for {}: {}", ip, e);
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => panic!("{} never became usable: {}", ip, e),
        }
    }
}

#[test]
fn host_link_on_a_real_adapter() {
    let Some(dll) = std::env::var_os("KUBIT_VPN_WINTUN_DLL").map(PathBuf::from) else {
        eprintln!("KUBIT_VPN_WINTUN_DLL not set; skipped");
        return;
    };
    let link = Link::nth(4242, 0).unwrap();
    let device = WintunDevice::open(&dll, Side::Host, &link).expect("adapter");
    let host_index = device.interface_index();
    eprintln!("adapter up, interface index {:?}", host_index);
    let (tx, rx) = mpsc::channel::<Vec<Vec<u8>>>();
    let mut tunnel =
        Tunnel::start(link, Side::Host, Arc::new(device), move |b| tx.send(b).is_ok()).unwrap();

    let socket = bind_when_ready(link.host_ip());
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let host = match socket.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        other => panic!("{}", other),
    };
    let controller = SocketAddrV4::new(link.controller_ip(), CONTROLLER_PORT);

    // Host -> controller: what the PC sends to the technician comes out of the tunnel.
    socket.send_to(b"hello technician", controller).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut seen = false;
    while !seen && Instant::now() < deadline {
        let Ok(batch) = rx.recv_timeout(Duration::from_secs(1)) else {
            continue;
        };
        for p in &batch {
            assert_eq!(
                packet::ipv4_endpoints(p),
                Some((link.host_ip(), link.controller_ip())),
                "only link traffic leaves the tunnel"
            );
            if udp_payload(p) == Some((CONTROLLER_PORT, &b"hello technician"[..])) {
                seen = true;
            }
        }
    }
    assert!(seen, "the UDP packet never left the tunnel");

    // Controller -> host: a packet the technician sends reaches the socket.
    tunnel.deliver(&[udp(controller, host, b"hello customer")]);
    let mut buf = [0u8; 64];
    let (n, from) = socket.recv_from(&mut buf).expect("packet from the controller");
    assert_eq!(&buf[..n], b"hello customer");
    assert_eq!(from, std::net::SocketAddr::V4(controller));

    // A packet claiming another source is dropped before the adapter sees it.
    let spoofed = SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 1), CONTROLLER_PORT);
    tunnel.deliver(&[udp(spoofed, host, b"spoofed")]);
    socket.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    assert!(socket.recv_from(&mut buf).is_err(), "a spoofed packet got through");

    // The technician's adapter is a second one: a PC can host a link and control another.
    let other = Link::nth(4243, 0).unwrap();
    let technician = WintunDevice::open(&dll, Side::Controller, &other).expect("technician adapter");
    assert_ne!(technician.interface_index(), host_index, "one adapter per side");
    drop(technician);

    let stats = tunnel.stats();
    eprintln!("{:?}", stats);
    assert_eq!(stats.received_packets, 1);
    assert!(stats.dropped_filtered >= 1);
    tunnel.stop();
}
