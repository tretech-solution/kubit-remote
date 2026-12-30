//! Flow control. Each side may have `SEND_WINDOW` bytes of packets on their way before
//! the peer acknowledges them. Past that, packets are dropped instead of queued: TCP
//! inside the tunnel reads the loss as congestion and slows down, so a slow relay never
//! makes the connection's send queue grow without bound.

/// Throughput is about window / round trip: 4 MiB at 50 ms is 80 MiB/s.
pub const SEND_WINDOW: u64 = 4 * 1024 * 1024;
/// The receiver acknowledges at least this often, so at most this much plus what is in
/// transit counts against the sender's window.
pub const ACK_EVERY: u64 = 256 * 1024;

#[derive(Debug)]
pub struct SendWindow {
    sent: u64,
    acked: u64,
    window: u64,
}

impl SendWindow {
    pub fn new(window: u64) -> Self {
        Self {
            sent: 0,
            acked: 0,
            window,
        }
    }

    /// Takes `len` bytes of the window; false (and nothing taken) when they do not fit.
    pub fn try_send(&mut self, len: usize) -> bool {
        let len = len as u64;
        if self.in_flight() + len > self.window {
            return false;
        }
        self.sent += len;
        true
    }

    /// `received` is the peer's running total. False for an acknowledgement of bytes that
    /// were never sent, which only a broken or hostile peer produces.
    pub fn on_ack(&mut self, received: u64) -> bool {
        if received > self.sent {
            return false;
        }
        self.acked = self.acked.max(received);
        true
    }

    pub fn in_flight(&self) -> u64 {
        self.sent - self.acked
    }
}

#[derive(Debug, Default)]
pub struct AckCounter {
    received: u64,
    acked: u64,
}

impl AckCounter {
    /// Counts `len` received bytes, dropped ones included (the sender charged them), and
    /// returns the running total once it is time to acknowledge.
    pub fn on_receive(&mut self, len: usize) -> Option<u64> {
        self.received += len as u64;
        if self.received - self.acked >= ACK_EVERY {
            self.acked = self.received;
            return Some(self.received);
        }
        None
    }

    pub fn received(&self) -> u64 {
        self.received
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_fills_and_drains() {
        let mut w = SendWindow::new(1000);
        assert!(w.try_send(600));
        assert!(!w.try_send(500));
        assert!(w.try_send(400));
        assert!(!w.try_send(1));
        assert!(w.on_ack(600));
        assert_eq!(w.in_flight(), 400);
        assert!(w.try_send(600));
    }

    #[test]
    fn stale_and_bogus_acks() {
        let mut w = SendWindow::new(1000);
        assert!(w.try_send(500));
        assert!(w.on_ack(400));
        assert!(w.on_ack(100));
        assert_eq!(w.in_flight(), 100);
        assert!(!w.on_ack(501));
        assert_eq!(w.in_flight(), 100);
    }

    #[test]
    fn acks_every_ack_every_bytes() {
        let mut c = AckCounter::default();
        assert_eq!(c.on_receive((ACK_EVERY - 1) as usize), None);
        assert_eq!(c.on_receive(1), Some(ACK_EVERY));
        assert_eq!(c.on_receive(10), None);
        assert_eq!(c.received(), ACK_EVERY + 10);
    }

    #[test]
    fn a_receiver_acking_keeps_a_busy_sender_going() {
        let mut w = SendWindow::new(SEND_WINDOW);
        let mut c = AckCounter::default();
        for _ in 0..100_000 {
            assert!(w.try_send(1400));
            if let Some(total) = c.on_receive(1400) {
                assert!(w.on_ack(total));
            }
        }
        assert!(w.in_flight() < ACK_EVERY + 1400);
    }
}
