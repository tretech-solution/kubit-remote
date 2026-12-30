//! The addresses of one VPN link.
//!
//! Every link is a /30 inside 100.96.0.0/12, part of the shared address space of
//! RFC 6598 that is never routed on the internet. The controller picks the /30 (it
//! knows which links it already has open) and the controlled side only checks it:
//! `.1` is the controller, `.2` the controlled PC.

use std::{fmt, net::Ipv4Addr};

/// First address of the range links are taken from.
pub const RANGE_BASE: u32 = u32::from_be_bytes([100, 96, 0, 0]);
/// Prefix length of the range.
pub const RANGE_PREFIX: u32 = 12;
/// Prefix length of one link.
pub const LINK_PREFIX: u32 = 30;
/// Number of links the range holds.
pub const LINK_COUNT: u32 = 1 << (LINK_PREFIX - RANGE_PREFIX);

/// The outer connection is a stream, so the inner MTU never fragments anything on the
/// way; it only bounds one packet. 1400 leaves room for the controller's own VPNs.
pub const DEFAULT_MTU: u16 = 1400;
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 1500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    network: u32,
    mtu: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The network is not inside 100.96.0.0/12.
    OutsideRange,
    /// The network is not the first address of a /30.
    NotAligned,
    /// The MTU is outside `MIN_MTU..=MAX_MTU`.
    BadMtu,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LinkError::OutsideRange => "VPN network is outside 100.96.0.0/12",
            LinkError::NotAligned => "VPN network is not the start of a /30",
            LinkError::BadMtu => "VPN MTU is out of range",
        })
    }
}

impl std::error::Error for LinkError {}

impl Link {
    /// `network` is the /30's first address as a number (`u32::from(Ipv4Addr)`);
    /// an `mtu` of 0 means [`DEFAULT_MTU`].
    pub fn new(network: u32, mtu: u32) -> Result<Self, LinkError> {
        if network >> (32 - RANGE_PREFIX) != RANGE_BASE >> (32 - RANGE_PREFIX) {
            return Err(LinkError::OutsideRange);
        }
        if network & !link_mask() != 0 {
            return Err(LinkError::NotAligned);
        }
        let mtu = if mtu == 0 { DEFAULT_MTU as u32 } else { mtu };
        if mtu < MIN_MTU as u32 || mtu > MAX_MTU as u32 {
            return Err(LinkError::BadMtu);
        }
        Ok(Self {
            network,
            mtu: mtu as u16,
        })
    }

    /// The `n`-th link of the range, for a controller handing one out per session.
    pub fn nth(n: u32, mtu: u32) -> Option<Self> {
        if n >= LINK_COUNT {
            return None;
        }
        Self::new(RANGE_BASE + (n << (32 - LINK_PREFIX)), mtu).ok()
    }

    pub fn network(&self) -> u32 {
        self.network
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn controller_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 1)
    }

    pub fn host_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 2)
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(link_mask())
    }
}

fn link_mask() -> u32 {
    u32::MAX << (32 - LINK_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn addresses_of_a_link() {
        let link = Link::new(ip(100, 96, 0, 4), 0).unwrap();
        assert_eq!(link.controller_ip(), Ipv4Addr::new(100, 96, 0, 5));
        assert_eq!(link.host_ip(), Ipv4Addr::new(100, 96, 0, 6));
        assert_eq!(link.netmask(), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(link.mtu(), DEFAULT_MTU);
    }

    #[test]
    fn range_edges() {
        assert!(Link::new(ip(100, 96, 0, 0), 0).is_ok());
        assert!(Link::new(ip(100, 111, 255, 252), 0).is_ok());
        assert_eq!(Link::new(ip(100, 95, 255, 252), 0), Err(LinkError::OutsideRange));
        assert_eq!(Link::new(ip(100, 112, 0, 0), 0), Err(LinkError::OutsideRange));
        assert_eq!(Link::new(ip(192, 168, 1, 0), 0), Err(LinkError::OutsideRange));
    }

    #[test]
    fn only_the_start_of_a_slash_30() {
        for d in 1..4 {
            assert_eq!(Link::new(ip(100, 96, 0, d), 0), Err(LinkError::NotAligned));
        }
    }

    #[test]
    fn mtu_bounds() {
        assert!(Link::new(RANGE_BASE, MIN_MTU as u32).is_ok());
        assert!(Link::new(RANGE_BASE, MAX_MTU as u32).is_ok());
        assert_eq!(Link::new(RANGE_BASE, MIN_MTU as u32 - 1), Err(LinkError::BadMtu));
        assert_eq!(Link::new(RANGE_BASE, MAX_MTU as u32 + 1), Err(LinkError::BadMtu));
    }

    #[test]
    fn nth_covers_the_range_and_stops() {
        assert_eq!(Link::nth(0, 0).unwrap().network(), RANGE_BASE);
        assert_eq!(Link::nth(1, 0).unwrap().network(), ip(100, 96, 0, 4));
        assert_eq!(
            Link::nth(LINK_COUNT - 1, 0).unwrap().network(),
            ip(100, 111, 255, 252)
        );
        assert!(Link::nth(LINK_COUNT, 0).is_none());
    }
}
