//! What may cross the tunnel: well-formed IPv4 packets between the link's two addresses,
//! nothing else. That keeps the link point-to-point in both directions: the controller
//! cannot reach past the customer's PC, and the customer's PC leaks no broadcast,
//! multicast or IPv6 chatter to the technician.

use std::net::Ipv4Addr;

const IPV4_MIN_HEADER: usize = 20;

/// Source and destination of a well-formed IPv4 packet.
pub fn ipv4_endpoints(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < IPV4_MIN_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = (packet[0] & 0x0f) as usize * 4;
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_len < IPV4_MIN_HEADER || header_len > total_len || total_len > packet.len() {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some((src, dst))
}

/// Whether `packet` goes exactly from `src` to `dst` and fits in `mtu`.
pub fn allowed(packet: &[u8], src: Ipv4Addr, dst: Ipv4Addr, mtu: u16) -> bool {
    packet.len() <= mtu as usize && ipv4_endpoints(packet) == Some((src, dst))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal IPv4/UDP packet. Checksums are left zero: the filter never reads them.
    pub(crate) fn udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    const A: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);

    #[test]
    fn reads_the_endpoints() {
        assert_eq!(ipv4_endpoints(&udp(A, B, b"x")), Some((A, B)));
    }

    #[test]
    fn rejects_malformed_packets() {
        assert_eq!(ipv4_endpoints(&[]), None);
        assert_eq!(ipv4_endpoints(&[0x45; 19]), None);
        let mut v6 = udp(A, B, b"x");
        v6[0] = 0x60;
        assert_eq!(ipv4_endpoints(&v6), None);
        let mut short_ihl = udp(A, B, b"x");
        short_ihl[0] = 0x44;
        assert_eq!(ipv4_endpoints(&short_ihl), None);
        let mut too_long = udp(A, B, b"x");
        too_long[2..4].copy_from_slice(&1000u16.to_be_bytes());
        assert_eq!(ipv4_endpoints(&too_long), None);
        let mut ihl_past_total = udp(A, B, b"x");
        ihl_past_total[0] = 0x4f;
        ihl_past_total[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(ipv4_endpoints(&ihl_past_total), None);
    }

    #[test]
    fn allows_only_the_given_direction() {
        let p = udp(A, B, b"x");
        assert!(allowed(&p, A, B, 1400));
        assert!(!allowed(&p, B, A, 1400));
        let broadcast = udp(B, Ipv4Addr::new(100, 96, 0, 3), b"x");
        assert!(!allowed(&broadcast, B, A, 1400));
        let elsewhere = udp(A, Ipv4Addr::new(192, 168, 1, 10), b"x");
        assert!(!allowed(&elsewhere, A, B, 1400));
    }

    #[test]
    fn enforces_the_mtu() {
        let p = udp(A, B, &[0u8; 1000]);
        assert!(allowed(&p, A, B, 1028));
        assert!(!allowed(&p, A, B, 1027));
    }
}
