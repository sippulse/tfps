//! IPv4 UDP and TCP parsing — the minimum needed to reach the SIP payload.
//!
//! Capture delivers raw IP packets (`AF_PACKET`/`SOCK_DGRAM`, or an XDP payload later).
//! Nothing here builds state or validates checksums: the goal is to find the SIP datagram
//! and the source address — the **peer**, the only non-forgeable identity from the
//! system's observation point (`CONTEXT.md`, entry "Peer").

use std::net::Ipv4Addr;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
const IPV4_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const TCP_MIN_HEADER: usize = 20;

/// A UDP datagram located inside an IPv4 packet.
#[derive(Debug, Clone, Copy)]
pub struct UdpDatagram<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// A TCP segment located inside an IPv4 packet. [`crate::tcp`] turns them into messages.
#[derive(Debug, Clone, Copy)]
pub struct TcpSegment<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub syn: bool,
    pub payload: &'a [u8],
}

/// What a packet was, when it is neither usable IPv4/UDP nor IPv4/TCP.
///
/// The distinction matters: this project defines itself by **not failing silently**, and
/// ignoring an entire traffic family without counting it would be the same failure it
/// criticises in `fail2ban`. IPv6 is a real blind spot and must be visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    Ipv6,
    /// Any IPv4 fragment. A first fragment carries ports but not the whole SIP message;
    /// this system does not reassemble, so it is a counted blind spot, never judged.
    LaterFragment,
    Other,
}

/// Classifies traffic that is neither UDP nor TCP so blind spots can be counted.
pub fn classify_other(pkt: &[u8]) -> Unreadable {
    if pkt.is_empty() {
        return Unreadable::Other;
    }
    match pkt[0] >> 4 {
        6 => Unreadable::Ipv6,
        4 if pkt.len() >= IPV4_MIN_HEADER => {
            let frag = u16::from_be_bytes([pkt[6] & 0x1f, pkt[7]]);
            let more = pkt[6] & 0x20 != 0;
            if frag != 0 || more {
                Unreadable::LaterFragment
            } else {
                Unreadable::Other
            }
        }
        _ => Unreadable::Other,
    }
}

/// The addresses and the L4 part of an unfragmented IPv4 packet carrying `proto`.
///
/// Returns `None` for anything else — including non-first fragments. **A non-initial
/// fragment has no L4 header**, one of the limitations recorded in the eBPF research: the
/// observer sees loose fragments and only the first carries ports.
fn parse_ipv4(pkt: &[u8], proto: u8) -> Option<(Ipv4Addr, Ipv4Addr, &[u8])> {
    if pkt.len() < IPV4_MIN_HEADER {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < IPV4_MIN_HEADER || pkt.len() < ihl {
        return None;
    }
    if pkt[9] != proto {
        return None;
    }

    // Fragmentation: never judge a fragment as a complete packet. A zero-offset first
    // fragment carries the L4 header but not the rest of the SIP message; letting the
    // parser see it made a partial request look authoritative while the softswitch
    // reassembled something else. Count the blind spot instead.
    let more_fragments = pkt[6] & 0x20 != 0;
    let frag_offset = u16::from_be_bytes([pkt[6] & 0x1f, pkt[7]]);
    if more_fragments || frag_offset != 0 {
        return None;
    }

    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    // Some paths deliver a buffer larger than the declared `total_len` (Ethernet
    // padding). Trusting the smaller of the two avoids reading junk as if it were SIP.
    let end = total_len.clamp(ihl, pkt.len());

    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    Some((src, dst, pkt.get(ihl..end)?))
}

/// Locates a TCP segment inside an IPv4 packet; `None` for anything else.
pub fn parse_ipv4_tcp(pkt: &[u8]) -> Option<TcpSegment<'_>> {
    let (src, dst, tcp) = parse_ipv4(pkt, IPPROTO_TCP)?;
    if tcp.len() < TCP_MIN_HEADER {
        return None;
    }
    let header = usize::from(tcp[12] >> 4) * 4;
    if header < TCP_MIN_HEADER {
        return None;
    }
    Some(TcpSegment {
        src,
        dst,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        syn: tcp[13] & 0x02 != 0,
        payload: tcp.get(header..)?,
    })
}

/// Locates a UDP datagram inside an IPv4 packet; `None` for anything else.
pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<UdpDatagram<'_>> {
    let (src, dst, udp) = parse_ipv4(pkt, IPPROTO_UDP)?;
    if udp.len() < UDP_HEADER {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let payload_end = udp_len.clamp(UDP_HEADER, udp.len());

    Some(UdpDatagram {
        src,
        dst,
        src_port,
        dst_port,
        payload: &udp[UDP_HEADER..payload_end],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal IPv4/UDP packet with the given payload.
    fn packet(payload: &[u8], proto: u8, frag_offset: u16) -> Vec<u8> {
        let total = (IPV4_MIN_HEADER + UDP_HEADER + payload.len()) as u16;
        let mut p = vec![0u8; IPV4_MIN_HEADER];
        p[0] = 0x45; // version 4, IHL 5
        p[2..4].copy_from_slice(&total.to_be_bytes());
        let frag = frag_offset.to_be_bytes();
        p[6] = frag[0] & 0x1f;
        p[7] = frag[1];
        p[9] = proto;
        p[12..16].copy_from_slice(&[10, 0, 0, 5]);
        p[16..20].copy_from_slice(&[10, 0, 0, 1]);

        let udp_len = (UDP_HEADER + payload.len()) as u16;
        p.extend_from_slice(&5060u16.to_be_bytes());
        p.extend_from_slice(&5060u16.to_be_bytes());
        p.extend_from_slice(&udp_len.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn extracts_payload_and_source() {
        let pkt = packet(b"INVITE sip:1@x SIP/2.0\r\n", IPPROTO_UDP, 0);
        let d = parse_ipv4_udp(&pkt).unwrap();
        assert_eq!(d.src, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(d.dst_port, 5060);
        assert_eq!(d.payload, b"INVITE sip:1@x SIP/2.0\r\n");
    }

    #[test]
    fn ignores_what_is_not_udp() {
        assert!(parse_ipv4_udp(&packet(b"x", 6, 0)).is_none(), "TCP");
    }

    #[test]
    fn ignores_non_initial_fragments() {
        // No L4 header; reading ports here would mean reading mid-payload.
        assert!(parse_ipv4_udp(&packet(b"xxxxxxxx", IPPROTO_UDP, 185)).is_none());
    }

    #[test]
    fn ignores_a_first_fragment_too() {
        // MF=1, offset 0: the UDP header is present, but the SIP message is not. Judging
        // this partial datagram was a detection/false-positive hazard.
        let mut p = packet(b"INVITE sip:x@pbx SIP/2.0\r\n", IPPROTO_UDP, 0);
        p[6] |= 0x20; // MF
        assert!(parse_ipv4_udp(&p).is_none());
        assert_eq!(classify_other(&p), Unreadable::LaterFragment);
    }

    #[test]
    fn ethernet_padding_does_not_become_payload() {
        let mut pkt = packet(b"INVITE", IPPROTO_UDP, 0);
        pkt.extend_from_slice(&[0u8; 20]); // frame padding
        let d = parse_ipv4_udp(&pkt).unwrap();
        assert_eq!(
            d.payload, b"INVITE",
            "padding must not leak into the payload"
        );
    }

    #[test]
    fn classifies_blind_spots_instead_of_ignoring_them() {
        // IPv6: first nibble is 6.
        assert_eq!(classify_other(&[0x60, 0, 0, 0]), Unreadable::Ipv6);
        // Non-initial fragment.
        assert_eq!(
            classify_other(&packet(b"xxxx", IPPROTO_UDP, 185)),
            Unreadable::LaterFragment
        );
    }

    #[test]
    fn a_tcp_segment_is_read_past_its_options_and_without_padding() {
        let mut p = packet(b"", IPPROTO_TCP, 0);
        p.truncate(IPV4_MIN_HEADER);
        let mut tcp = vec![0u8; 24]; // four bytes of options
        tcp[..4].copy_from_slice(&[0x9c, 0x40, 0x13, 0xc4]);
        tcp[4..8].copy_from_slice(&0xfeed_beefu32.to_be_bytes());
        tcp[12] = 6 << 4;
        tcp[13] = 0x19; // ACK, PSH, FIN
        p.extend_from_slice(&tcp);
        p.extend_from_slice(b"OPTIONS");
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0; 6]); // frame padding
        let s = parse_ipv4_tcp(&p).unwrap();
        assert_eq!((s.src_port, s.dst_port, s.seq), (40_000, 5060, 0xfeed_beef));
        assert_eq!((s.syn, s.payload), (false, &b"OPTIONS"[..]));
        assert!(parse_ipv4_udp(&p).is_none(), "TCP is not UDP");

        p[IPV4_MIN_HEADER + 12] = 0xf0; // a header longer than the segment
        assert!(parse_ipv4_tcp(&p).is_none());
        p[IPV4_MIN_HEADER + 12] = 0x40; // and one shorter than the minimum
        assert!(parse_ipv4_tcp(&p).is_none());
    }

    #[test]
    fn rejects_junk_without_panicking() {
        assert!(parse_ipv4_udp(&[]).is_none());
        assert!(parse_ipv4_udp(&[0x45]).is_none());
        assert!(parse_ipv4_udp(&[0xff; 20]).is_none(), "invalid version");
        // IHL below the legal minimum.
        let mut p = packet(b"x", IPPROTO_UDP, 0);
        p[0] = 0x43;
        assert!(parse_ipv4_udp(&p).is_none());
    }
}
