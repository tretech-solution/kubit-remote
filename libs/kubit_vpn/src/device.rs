//! The virtual adapter, as the tunnel sees it.

/// A layer-3 virtual network adapter. Wintun is the Windows implementation; tests use an
/// in-memory one.
pub trait TunDevice: Send + Sync + 'static {
    /// Blocks until a packet is readable, then returns it together with whatever else is
    /// already queued, up to about `max_packets` packets or `max_bytes` bytes. Fails once
    /// [`TunDevice::shutdown`] has been called.
    fn read_batch(&self, max_packets: usize, max_bytes: usize) -> std::io::Result<Vec<Vec<u8>>>;

    /// Hands one packet to the operating system. False when the adapter cannot take it
    /// now (its ring is full); the packet is then dropped, as a router would.
    fn write(&self, packet: &[u8]) -> bool;

    /// Makes a blocked or later `read_batch` fail. Idempotent.
    fn shutdown(&self);
}
