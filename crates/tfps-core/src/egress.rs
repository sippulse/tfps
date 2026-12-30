//! Which outgoing datagrams are this host's own answers, and which are copies.
//!
//! A packet socket bound to `ETH_P_IP` only receives incoming frames. When TFPS runs on
//! the softswitch's own host, the softswitch's `401`s leave as outgoing frames and are
//! never seen, so the failed-authentication rule cannot fire (issue #12). The capture
//! therefore also reads outgoing frames, and this filter decides which of them count.
//!
//! An outgoing message is skipped when the same UDP payload, or the same message out of a
//! TCP stream, was already seen within a short window:
//!
//! - **as an incoming frame**: the host is forwarding it (a softswitch in a bridged
//!   container behind DNAT, or a router). The incoming copy was already counted.
//! - **as an outgoing frame**: the same datagram leaves through stacked devices (a VLAN
//!   and its parent, a bond and its slave) and the tap sees it once per device.
//!
//! The window is far shorter than SIP's T1 (500 ms), so a genuine retransmission of a
//! response is still counted, as it would be on a host that sees it arrive.
//!
//! The payload is compared, not the IP header: NAT rewrites addresses and ports, but
//! leaves the SIP message untouched.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;

/// How long a payload is remembered, in milliseconds. A forwarded or stacked-device copy
/// arrives microseconds after the first; a SIP retransmission arrives 500 ms later.
pub const DUPLICATE_WINDOW_MS: u64 = 200;

/// Above this many remembered payloads the expired ones are pruned. Above twice that the
/// memory is cleared: under a flood, counting a duplicate is better than growing without
/// bound.
const PRUNE_AT: usize = 4096;

/// Remembers recent payloads and judges outgoing frames against them.
pub struct EgressFilter {
    window_ms: u64,
    hasher: RandomState,
    /// Payload hash, then when it was last seen (ms on the caller's monotonic clock).
    seen: HashMap<u64, u64>,
    /// Size at which the next prune runs. Moves up after a prune that freed little, so a
    /// flood of live payloads does not rescan the map on every insert.
    prune_at: usize,
}

impl Default for EgressFilter {
    fn default() -> Self {
        Self::new(DUPLICATE_WINDOW_MS)
    }
}

impl EgressFilter {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms,
            hasher: RandomState::new(),
            seen: HashMap::new(),
            prune_at: PRUNE_AT,
        }
    }

    /// Records the payload of an incoming datagram.
    pub fn note_incoming(&mut self, payload: &[u8], now_ms: u64) {
        self.remember(payload, now_ms);
    }

    /// `true` when an outgoing datagram is this host's own and must be counted, `false`
    /// when it is a forwarded or stacked-device copy of one already seen.
    pub fn accept_outgoing(&mut self, payload: &[u8], now_ms: u64) -> bool {
        let key = self.hasher.hash_one(payload);
        let fresh = match self.seen.get(&key) {
            Some(&at) => now_ms.saturating_sub(at) >= self.window_ms,
            None => true,
        };
        // Refresh only when counted: a copy must not extend the window of its original,
        // or a steady stream of copies would hide a retransmission.
        if fresh {
            self.remember_key(key, now_ms);
        }
        fresh
    }

    /// How many payloads are remembered. Exposed for the bound test.
    pub fn remembered(&self) -> usize {
        self.seen.len()
    }

    fn remember(&mut self, payload: &[u8], now_ms: u64) {
        let key = self.hasher.hash_one(payload);
        self.remember_key(key, now_ms);
    }

    fn remember_key(&mut self, key: u64, now_ms: u64) {
        if self.seen.len() >= self.prune_at {
            let window = self.window_ms;
            self.seen
                .retain(|_, at| now_ms.saturating_sub(*at) < window);
            if self.seen.len() >= 2 * PRUNE_AT {
                self.seen.clear();
            }
            self.prune_at = (self.seen.len() + PRUNE_AT / 4).max(PRUNE_AT);
        }
        self.seen.insert(key, now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REJECT: &[u8] = b"SIP/2.0 401 Unauthorized\r\nCall-ID: a@b\r\nCSeq: 2 REGISTER\r\n\r\n";
    const REQUEST: &[u8] = b"REGISTER sip:pbx.example.com SIP/2.0\r\nCall-ID: a@b\r\n\r\n";

    #[test]
    fn an_answer_generated_on_this_host_is_counted() {
        let mut f = EgressFilter::default();
        f.note_incoming(REQUEST, 1_000);
        assert!(f.accept_outgoing(REJECT, 1_001));
    }

    #[test]
    fn a_forwarded_copy_of_an_incoming_datagram_is_not_counted_twice() {
        // Docker/DNAT: the softswitch's 401 arrives on docker0, then leaves on eth0.
        let mut f = EgressFilter::default();
        f.note_incoming(REJECT, 5_000);
        assert!(!f.accept_outgoing(REJECT, 5_000));
    }

    #[test]
    fn a_frame_leaving_through_stacked_devices_is_counted_once() {
        // eth0.100 then eth0: two taps, one datagram.
        let mut f = EgressFilter::default();
        assert!(f.accept_outgoing(REJECT, 7_000));
        assert!(!f.accept_outgoing(REJECT, 7_000));
        assert!(!f.accept_outgoing(REJECT, 7_001));
    }

    #[test]
    fn a_retransmission_after_t1_is_counted_again() {
        let mut f = EgressFilter::default();
        assert!(f.accept_outgoing(REJECT, 10_000));
        assert!(f.accept_outgoing(REJECT, 10_500));
    }

    #[test]
    fn the_window_is_exclusive_at_its_end() {
        let mut f = EgressFilter::new(200);
        f.note_incoming(REJECT, 0);
        assert!(!f.accept_outgoing(REJECT, 199));
        let mut f = EgressFilter::new(200);
        f.note_incoming(REJECT, 0);
        assert!(f.accept_outgoing(REJECT, 200));
    }

    #[test]
    fn payloads_differing_only_in_a_trailing_or_embedded_byte_are_distinct() {
        let mut f = EgressFilter::default();
        f.note_incoming(b"SIP/2.0 401 Unauthorized\r\n", 0);
        assert!(f.accept_outgoing(b"SIP/2.0 401 Unauthorized\r\n\0", 0));
        assert!(f.accept_outgoing(b"SIP/2.0 401 Unauth\0rized\r\n", 0));
        assert!(f.accept_outgoing(b"SIP/2.0 401 Unauth\\rized\r\n", 0));
        assert!(f.accept_outgoing(b"SIP/2.0 401 Unauthorized\r", 0));
    }

    #[test]
    fn an_empty_payload_is_handled_like_any_other() {
        let mut f = EgressFilter::default();
        assert!(f.accept_outgoing(b"", 0));
        assert!(!f.accept_outgoing(b"", 1));
        f.note_incoming(b"", 1_000);
        assert!(!f.accept_outgoing(b"", 1_000));
    }

    #[test]
    fn an_outgoing_datagram_does_not_hide_a_later_incoming_one() {
        // Incoming frames are always counted; the filter only judges outgoing ones.
        let mut f = EgressFilter::default();
        assert!(f.accept_outgoing(REQUEST, 0));
        f.note_incoming(REQUEST, 1);
        assert!(!f.accept_outgoing(REQUEST, 2));
    }

    #[test]
    fn memory_stays_bounded_under_a_flood_of_distinct_payloads() {
        let mut f = EgressFilter::default();
        for i in 0u64..100_000 {
            // All inside one window: nothing has expired, so only the hard bound helps.
            f.note_incoming(&i.to_be_bytes(), 0);
        }
        assert!(
            f.remembered() <= 2 * PRUNE_AT,
            "remembered {}",
            f.remembered()
        );
    }

    #[test]
    fn expired_payloads_are_pruned() {
        let mut f = EgressFilter::default();
        for i in 0u64..(PRUNE_AT as u64 + 10) {
            f.note_incoming(&i.to_be_bytes(), 0);
        }
        // Much later, fresh traffic reaches the next prune threshold: everything from t=0
        // is gone, only the fresh payloads stay.
        let fresh = PRUNE_AT as u64 / 4 + 20;
        for i in 0..fresh {
            f.note_incoming(&(1_000_000 + i).to_be_bytes(), 10_000);
        }
        assert!(
            f.remembered() <= fresh as usize,
            "remembered {}",
            f.remembered()
        );
    }
}
