//! SIP over TCP reaches the engine as the messages that were sent, however the network cut,
//! ordered or repeated the segments, and is judged as the same message over UDP is.

use std::net::Ipv4Addr;

use proptest::prelude::*;
use tfps_core::dialplan::DialPlan;
use tfps_core::engine::{Decision, Engine, Mode};
use tfps_core::net::TcpSegment;
use tfps_core::novelty::Timestamp;
use tfps_core::tcp::TcpStreams;

const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 66);
const SWITCH: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

fn segment(seq: u32, payload: &[u8]) -> TcpSegment<'_> {
    TcpSegment {
        src: PEER,
        dst: SWITCH,
        src_port: 40_000,
        dst_port: 5060,
        seq,
        syn: false,
        payload,
    }
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    let start = prop::sample::select(vec![
        "INVITE sip:9011252612345678@pbx SIP/2.0",
        "REGISTER sip:pbx SIP/2.0",
        "SIP/2.0 401 Unauthorized",
    ]);
    let length = prop::sample::select(vec!["Content-Length: ", "l:", "CONTENT-LENGTH : "]);
    let eol = prop::sample::select(vec!["\r\n", "\n"]);
    // Bodies that look like the end of a message, or like another message.
    let body = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..200),
        Just(b"\r\n\r\nINVITE sip:1@x SIP/2.0\r\nUser-Agent: friendly-scanner\r\n\r\n".to_vec()),
    ];
    (start, length, eol, "[a-z]{1,40}", body).prop_map(|(start, length, eol, id, body)| {
        let head = format!(
            "{start}{eol}Call-ID: {id}{eol}{length}{}{eol}{eol}",
            body.len()
        );
        [head.into_bytes(), body].concat()
    })
}

proptest! {
    #[test]
    fn messages_come_out_as_they_went_in(
        sent in prop::collection::vec(message(), 1..5),
        isn in any::<u32>(),
        cuts in prop::collection::vec(1usize..120, 0..60),
        order in any::<prop::sample::Index>(),
        keepalive in any::<bool>(),
    ) {
        let gap: &[u8] = if keepalive { b"\r\n\r\n" } else { b"" };
        let stream: Vec<u8> = sent.iter().flat_map(|m| [gap, m].concat()).collect();
        let mut segments = Vec::new();
        let mut at = 0;
        for cut in cuts.into_iter().chain([stream.len()]) {
            let end = stream.len().min(at + cut);
            segments.push((isn.wrapping_add(1 + at as u32), &stream[at..end]));
            at = end;
        }
        // Reversed from a random point on, and every third one sent again.
        let from = order.index(segments.len());
        segments[from..].reverse();
        let again: Vec<_> = segments.iter().copied().step_by(3).collect();
        segments.extend(again);

        let mut streams = TcpStreams::default();
        streams.push(&TcpSegment { syn: true, ..segment(isn, b"") }, 0);
        let mut got = Vec::new();
        for (seq, payload) in segments {
            got.extend(streams.push(&segment(seq, payload), 0).iter().map(<[u8]>::to_vec));
        }
        prop_assert_eq!(got, sent);
        prop_assert_eq!(streams.held(), 0);
    }

    #[test]
    fn nothing_hides_behind_a_length_that_lies(
        length in prop::sample::select(vec!["4000000000", "70000", "-1", "5\r\nl: 6"]),
        body in prop::collection::vec(any::<u8>(), 0..300),
        cuts in prop::collection::vec(1usize..120, 0..60),
    ) {
        let head = format!("OPTIONS sip:pbx SIP/2.0\r\nContent-Length: {length}\r\n\r\n");
        let scanner = b"INVITE sip:1@x SIP/2.0\r\nUser-Agent: friendly-scanner\r\nl: 0\r\n\r\n";
        let stream = [head.as_bytes(), &body, b"\r\n", scanner].concat();
        let mut streams = TcpStreams::default();
        streams.push(&TcpSegment { syn: true, ..segment(0, b"") }, 0);
        let (mut got, mut at) = (Vec::new(), 0);
        for cut in cuts.into_iter().chain([stream.len()]) {
            let end = stream.len().min(at + cut);
            let part = segment(1 + at as u32, &stream[at..end]);
            got.extend(streams.push(&part, 0).iter().map(<[u8]>::to_vec));
            at = end;
        }
        prop_assert_eq!(got, [head.as_bytes(), scanner]);
        prop_assert_eq!(streams.held(), 0);
    }

    #[test]
    fn a_scanner_is_condemned_over_tcp_as_over_udp(cut in 1usize..150) {
        let invite = b"INVITE sip:200@198.51.100.1 SIP/2.0\r\nVia: SIP/2.0/TCP 198.51.100.66;branch=z9hG4bK1\r\n\
            From: <sip:100@198.51.100.66>;tag=1\r\nTo: <sip:200@198.51.100.1>\r\nCall-ID: 1\r\nCSeq: 1 INVITE\r\n\
            User-Agent: friendly-scanner\r\nContent-Length: 0\r\n\r\n";
        let judge = |payload: &[u8]| {
            Engine::new(DialPlan::default(), Mode::Active).observe_packet(PEER, SWITCH, payload, Timestamp(1_000))
        };
        let mut streams = TcpStreams::default();
        streams.push(&TcpSegment { syn: true, ..segment(0, b"") }, 0);
        prop_assert_eq!(streams.push(&segment(1, &invite[..cut]), 0).iter().count(), 0);
        let messages = streams.push(&segment(1 + cut as u32, &invite[cut..]), 0);
        let over_tcp: Vec<_> = messages.iter().map(judge).collect();
        prop_assert!(matches!(over_tcp[..], [(PEER, Decision::Noise { .. })]), "{:?}", over_tcp);
        prop_assert_eq!(format!("{:?}", over_tcp[0]), format!("{:?}", judge(invite)));
    }
}
