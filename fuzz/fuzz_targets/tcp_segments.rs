//! A stream cut into segments that arrive shuffled and repeated. The messages found when it
//! arrives in one piece must be found again, in order, whatever the cuts.
//!
//! More may be found after them: where the stream stops being SIP, a later segment that
//! begins with a start line is read again, and one piece has no later segment. Behind a
//! message whose length is not believed, such a segment also counts, so the comparison ends
//! with that message.
#![no_main]

use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;
use tfps_core::net::TcpSegment;
use tfps_core::tcp::TcpStreams;

fn segment(seq: u32, syn: bool, payload: &[u8]) -> TcpSegment<'_> {
    TcpSegment {
        src: Ipv4Addr::new(192, 0, 2, 1),
        dst: Ipv4Addr::new(192, 0, 2, 2),
        src_port: 40_000,
        dst_port: 5060,
        seq,
        syn,
        payload,
    }
}

fn messages(segments: &[(usize, &[u8])], isn: u32) -> Vec<Vec<u8>> {
    let mut streams = TcpStreams::default();
    streams.push(&segment(isn, true, b""), 0);
    let mut all = Vec::new();
    for (at, payload) in segments {
        let seq = isn.wrapping_add(1 + *at as u32);
        all.extend(
            streams
                .push(&segment(seq, false, payload), 0)
                .iter()
                .map(<[u8]>::to_vec),
        );
    }
    all
}

/// Whether the end of this message is not known from its length: a line end sent after it
/// is then passed over as unread, and is a keep-alive otherwise.
fn endless(message: &[u8]) -> bool {
    let mut streams = TcpStreams::default();
    streams.push(&segment(0, true, b""), 0);
    streams.push(&segment(1, false, message), 0);
    let next = 1 + message.len() as u32;
    streams.push(&segment(next, false, b"\r\n"), 0).unread
}

fuzz_target!(|input: (u32, Vec<u8>, &[u8])| {
    let (isn, cuts, stream) = input;
    let mut whole = messages(&[(0, stream)], isn);
    if let Some(i) = whole.iter().position(|m| endless(m)) {
        whole.truncate(i + 1);
    }

    let mut segments = Vec::new();
    let (mut at, mut i) = (0, 0);
    while at < stream.len() && i < 100 {
        let len = cuts.get(i).map_or(stream.len(), |c| 1 + usize::from(*c));
        let end = stream.len().min(at + len);
        segments.push((at, &stream[at..end]));
        (at, i) = (end, i + 1);
    }
    segments.push((at, &stream[at..]));
    for (i, c) in cuts.iter().enumerate().take(segments.len()) {
        match c % 4 {
            0 => segments.swap(i, usize::from(*c) / 4 % (i + 1)),
            1 if segments.len() < 120 => segments.push(segments[i]),
            _ => {}
        }
    }
    let cut = messages(&segments, isn);
    assert!(cut.starts_with(&whole), "{whole:?} became {cut:?}");
});
