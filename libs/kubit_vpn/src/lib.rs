//! KuBIT VPN (Phase 24): a point-to-point IPv4 link between the technician's PC and the
//! customer's PC, carried inside the encrypted KuBIT Remote connection the two already
//! share. Like TeamViewer VPN, each side gets a virtual adapter with one address of a
//! /30, and only traffic between those two addresses crosses the tunnel.
//!
//! The crate knows nothing about the wire protocol: the connection code hands it the
//! packets of a `VpnFrame` and sends whatever batches the tunnel gives back. The
//! adapter is an extension point ([`device::TunDevice`]); Wintun is the Windows one.

pub mod device;
pub mod link;
pub mod packet;
pub mod tunnel;
pub mod window;

#[cfg(windows)]
pub mod wintun_device;

pub use device::TunDevice;
pub use link::{Link, LinkError};
pub use tunnel::{Side, Stats, Tunnel};
