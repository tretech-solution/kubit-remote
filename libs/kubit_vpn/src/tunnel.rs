//! The packet pump of one VPN link.
//!
//! A reader thread takes what the local adapter emits, keeps the packets addressed to the
//! peer that fit in the send window, and hands them to `send` in batches; the connection
//! turns each batch into one message. Packets from the peer come in through
//! [`Tunnel::deliver`], which filters them, writes them to the adapter and says when to
//! acknowledge.

use crate::{
    device::TunDevice,
    link::Link,
    packet,
    window::{AckCounter, SendWindow, SEND_WINDOW},
};
use std::{
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
};

/// One batch is one message on the connection: few enough packets to keep latency low,
/// big enough to keep the per-message overhead small.
pub const MAX_BATCH_PACKETS: usize = 64;
pub const MAX_BATCH_BYTES: usize = 60 * 1024;

/// Which end of the link this tunnel is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The controlled (customer) PC, `.2` of the link.
    Host,
    /// The technician's PC, `.1` of the link.
    Controller,
}

#[derive(Debug, Default)]
pub struct Stats {
    sent_packets: AtomicU64,
    sent_bytes: AtomicU64,
    received_packets: AtomicU64,
    received_bytes: AtomicU64,
    /// Outgoing packets dropped because the send window was full.
    dropped_congested: AtomicU64,
    /// Packets in either direction that were not between the link's two addresses.
    dropped_filtered: AtomicU64,
    /// Incoming packets the adapter could not take.
    dropped_full: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub dropped_congested: u64,
    pub dropped_filtered: u64,
    pub dropped_full: u64,
}

impl Stats {
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        StatsSnapshot {
            sent_packets: get(&self.sent_packets),
            sent_bytes: get(&self.sent_bytes),
            received_packets: get(&self.received_packets),
            received_bytes: get(&self.received_bytes),
            dropped_congested: get(&self.dropped_congested),
            dropped_filtered: get(&self.dropped_filtered),
            dropped_full: get(&self.dropped_full),
        }
    }
}

pub struct Tunnel {
    link: Link,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    device: Arc<dyn TunDevice>,
    window: Arc<Mutex<SendWindow>>,
    acks: Mutex<AckCounter>,
    stats: Arc<Stats>,
    reader: Option<JoinHandle<()>>,
}

impl Tunnel {
    /// Starts pumping. `send` gets every outgoing batch and returns false once the
    /// connection is gone, which ends the reader.
    pub fn start<F>(
        link: Link,
        side: Side,
        device: Arc<dyn TunDevice>,
        send: F,
    ) -> std::io::Result<Self>
    where
        F: FnMut(Vec<Vec<u8>>) -> bool + Send + 'static,
    {
        let (local, peer) = match side {
            Side::Host => (link.host_ip(), link.controller_ip()),
            Side::Controller => (link.controller_ip(), link.host_ip()),
        };
        let window = Arc::new(Mutex::new(SendWindow::new(SEND_WINDOW)));
        let stats = Arc::new(Stats::default());
        let reader = {
            let device = device.clone();
            let window = window.clone();
            let stats = stats.clone();
            let mtu = link.mtu();
            std::thread::Builder::new()
                .name("kubit-vpn-reader".to_owned())
                .spawn(move || read_loop(&*device, local, peer, mtu, &window, &stats, send))?
        };
        Ok(Self {
            link,
            local,
            peer,
            device,
            window,
            acks: Mutex::new(AckCounter::default()),
            stats,
            reader: Some(reader),
        })
    }

    pub fn link(&self) -> Link {
        self.link
    }

    /// Writes the peer's packets to the adapter. Returns the running total to acknowledge
    /// when it is time to send one.
    pub fn deliver<P: AsRef<[u8]>>(&self, packets: &[P]) -> Option<u64> {
        let mut total = 0usize;
        for p in packets {
            let p = p.as_ref();
            total += p.len();
            if !packet::allowed(p, self.peer, self.local, self.link.mtu()) {
                Stats::add(&self.stats.dropped_filtered, 1);
            } else if self.device.write(p) {
                Stats::add(&self.stats.received_packets, 1);
                Stats::add(&self.stats.received_bytes, p.len() as u64);
            } else {
                Stats::add(&self.stats.dropped_full, 1);
            }
        }
        self.acks.lock().unwrap().on_receive(total)
    }

    /// The peer's acknowledgement; false for one that acknowledges more than was sent.
    pub fn on_ack(&self, received: u64) -> bool {
        self.window.lock().unwrap().on_ack(received)
    }

    pub fn stats(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// Stops the reader and waits for it. Idempotent; also done on drop.
    pub fn stop(&mut self) {
        self.device.shutdown();
        if let Some(reader) = self.reader.take() {
            reader.join().ok();
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_loop<F>(
    device: &dyn TunDevice,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    mtu: u16,
    window: &Mutex<SendWindow>,
    stats: &Stats,
    mut send: F,
) where
    F: FnMut(Vec<Vec<u8>>) -> bool,
{
    loop {
        let batch = match device.read_batch(MAX_BATCH_PACKETS, MAX_BATCH_BYTES) {
            Ok(batch) => batch,
            Err(e) => {
                log::debug!("KuBIT VPN reader stops: {}", e);
                return;
            }
        };
        let mut out = Vec::with_capacity(batch.len());
        {
            let mut window = window.lock().unwrap();
            for p in batch {
                if !packet::allowed(&p, local, peer, mtu) {
                    Stats::add(&stats.dropped_filtered, 1);
                } else if !window.try_send(p.len()) {
                    Stats::add(&stats.dropped_congested, 1);
                } else {
                    Stats::add(&stats.sent_packets, 1);
                    Stats::add(&stats.sent_bytes, p.len() as u64);
                    out.push(p);
                }
            }
        }
        if !out.is_empty() && !send(out) {
            log::debug!("KuBIT VPN reader stops: the connection is gone");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{packet::tests::udp, window::ACK_EVERY};
    use std::{
        collections::VecDeque,
        sync::{mpsc, Condvar},
        time::Duration,
    };

    #[derive(Default)]
    struct FakeDevice {
        inbox: Mutex<(VecDeque<Vec<u8>>, bool)>,
        ready: Condvar,
        written: Mutex<Vec<Vec<u8>>>,
        full: std::sync::atomic::AtomicBool,
    }

    impl FakeDevice {
        fn emit(&self, p: Vec<u8>) {
            self.inbox.lock().unwrap().0.push_back(p);
            self.ready.notify_all();
        }
    }

    impl TunDevice for FakeDevice {
        fn read_batch(&self, max_packets: usize, max_bytes: usize) -> std::io::Result<Vec<Vec<u8>>> {
            let mut inbox = self.inbox.lock().unwrap();
            while inbox.0.is_empty() && !inbox.1 {
                inbox = self.ready.wait(inbox).unwrap();
            }
            if inbox.1 {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "shut down"));
            }
            let mut out = Vec::new();
            let mut bytes = 0;
            while let Some(p) = inbox.0.pop_front() {
                bytes += p.len();
                out.push(p);
                if out.len() >= max_packets || bytes >= max_bytes {
                    break;
                }
            }
            Ok(out)
        }

        fn write(&self, packet: &[u8]) -> bool {
            if self.full.load(Ordering::Relaxed) {
                return false;
            }
            self.written.lock().unwrap().push(packet.to_vec());
            true
        }

        fn shutdown(&self) {
            self.inbox.lock().unwrap().1 = true;
            self.ready.notify_all();
        }
    }

    fn link() -> Link {
        Link::nth(3, 0).unwrap()
    }

    fn start(side: Side) -> (Tunnel, Arc<FakeDevice>, mpsc::Receiver<Vec<Vec<u8>>>) {
        let device = Arc::new(FakeDevice::default());
        let (tx, rx) = mpsc::channel();
        let tunnel = Tunnel::start(link(), side, device.clone(), move |b| tx.send(b).is_ok()).unwrap();
        (tunnel, device, rx)
    }

    fn next(rx: &mpsc::Receiver<Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
        rx.recv_timeout(Duration::from_secs(5)).expect("a batch")
    }

    #[test]
    fn host_sends_only_packets_to_the_controller() {
        let (tunnel, device, rx) = start(Side::Host);
        let l = link();
        let good = udp(l.host_ip(), l.controller_ip(), b"to technician");
        device.emit(udp(l.host_ip(), Ipv4Addr::new(100, 96, 0, 15), b"broadcast"));
        device.emit(udp(l.host_ip(), Ipv4Addr::new(239, 255, 255, 250), b"ssdp"));
        device.emit(vec![0x60; 48]);
        device.emit(good.clone());
        let mut got = Vec::new();
        while got.is_empty() {
            got = next(&rx);
        }
        assert_eq!(got, vec![good]);
        let s = tunnel.stats();
        assert_eq!((s.sent_packets, s.dropped_filtered), (1, 3));
    }

    #[test]
    fn host_writes_only_packets_from_the_controller() {
        let (tunnel, device, _rx) = start(Side::Host);
        let l = link();
        let good = udp(l.controller_ip(), l.host_ip(), b"from technician");
        let spoofed = udp(Ipv4Addr::new(10, 0, 0, 1), l.host_ip(), b"spoofed");
        let past_host = udp(l.controller_ip(), Ipv4Addr::new(192, 168, 1, 1), b"lan");
        assert_eq!(tunnel.deliver(&[good.clone(), spoofed, past_host]), None);
        assert_eq!(*device.written.lock().unwrap(), vec![good]);
        let s = tunnel.stats();
        assert_eq!((s.received_packets, s.dropped_filtered), (1, 2));
    }

    #[test]
    fn controller_side_mirrors_the_host() {
        let (tunnel, device, rx) = start(Side::Controller);
        let l = link();
        let out = udp(l.controller_ip(), l.host_ip(), b"out");
        device.emit(out.clone());
        assert_eq!(next(&rx), vec![out]);
        let inbound = udp(l.host_ip(), l.controller_ip(), b"in");
        tunnel.deliver(&[inbound.clone()]);
        assert_eq!(*device.written.lock().unwrap(), vec![inbound]);
    }

    #[test]
    fn acknowledges_everything_received_including_drops() {
        let (tunnel, device, _rx) = start(Side::Host);
        let l = link();
        let p = udp(l.controller_ip(), l.host_ip(), &[0u8; 1000]);
        let per_call = 10 * p.len() as u64;
        let calls = ACK_EVERY / per_call + 1;
        device.full.store(true, Ordering::Relaxed);
        let mut acked = None;
        for _ in 0..calls {
            acked = acked.or(tunnel.deliver(&vec![p.clone(); 10]));
        }
        assert_eq!(acked, Some(calls * per_call));
        assert_eq!(tunnel.stats().dropped_full, calls * 10);
    }

    #[test]
    fn a_full_window_drops_until_acknowledged() {
        let (tunnel, device, rx) = start(Side::Host);
        let l = link();
        let p = udp(l.host_ip(), l.controller_ip(), &[0u8; 1372]);
        let fits = (SEND_WINDOW / p.len() as u64) as usize;
        for _ in 0..fits + 5 {
            device.emit(p.clone());
        }
        let mut sent = 0;
        while sent < fits {
            sent += next(&rx).len();
        }
        std::thread::sleep(Duration::from_millis(100));
        let s = tunnel.stats();
        assert_eq!(s.sent_packets as usize, fits);
        assert_eq!(s.dropped_congested, 5);
        assert!(tunnel.on_ack(s.sent_bytes));
        device.emit(p.clone());
        assert_eq!(next(&rx).len(), 1);
        assert!(!tunnel.on_ack(s.sent_bytes * 2));
    }

    #[test]
    fn stop_ends_the_reader() {
        let (mut tunnel, _device, rx) = start(Side::Host);
        tunnel.stop();
        tunnel.stop();
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn a_gone_connection_ends_the_reader() {
        let device = Arc::new(FakeDevice::default());
        let l = link();
        let mut tunnel = Tunnel::start(l, Side::Host, device.clone(), |_| false).unwrap();
        device.emit(udp(l.host_ip(), l.controller_ip(), b"x"));
        let reader = tunnel.reader.take().unwrap();
        reader.join().unwrap();
    }
}
