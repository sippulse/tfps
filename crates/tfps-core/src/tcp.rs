//! SIP over TCP — from captured segments back to whole messages.
//!
//! A UDP datagram is one SIP message; a TCP segment is any piece of a byte stream. This
//! puts the pieces in order and cuts the stream where RFC 3261 §18.3 says a message ends:
//! after the headers and `Content-Length` bytes of body. The messages then go through the
//! same engine as a UDP payload.
//!
//! It only listens, so it cannot ask for what it missed. A connection that was open before
//! TFPS started, or that lost a segment on the way to the capture, is picked up again at
//! the next segment that begins with a SIP start line. Behind a message whose length makes
//! no sense, or is more than is kept here, the next start line counts as well, wherever it
//! is: one bad `Content-Length` must not hide the rest of the connection.
//!
//! Every bound here is a bound on what a sender can make this process hold. Past them a
//! connection is forgotten, which costs at most the message being assembled. What a sender
//! can still do is confuse the observer on purpose, with segments the softswitch rejects
//! and this does not (a wrong checksum, a forged SYN). That is a limit of every
//! passive observer, and is recorded in the README.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ops::Range;

use crate::net::TcpSegment;
use crate::sip::is_start_line;

/// The longest message put together, the most a UDP datagram could carry. Of a longer one
/// the headers are still judged and the body is skipped.
pub const MAX_MESSAGE: usize = 65_535;
/// The longest start line looked for in a skipped body, when it arrives in pieces.
const MAX_START_LINE: usize = 8 * 1024;
/// How long a missing segment is waited for. A sender retransmits well within it.
pub const GAP_MS: u64 = 1_000;
/// Segments kept for one connection while an earlier one is missing.
const MAX_PENDING: usize = 128;
/// What one waiting segment costs beside its bytes, so that many tiny ones are not free.
const PENDING_OVERHEAD: usize = 64;
/// Bytes held for all connections together.
const MAX_HELD: usize = 16 * 1024 * 1024;
/// Connections in each of the two generations of [`Generations`].
const GENERATION: usize = 16_384;

/// One direction of a connection.
type Key = (Ipv4Addr, Ipv4Addr, u16, u16);

/// A map that forgets what was not used lately, without ever scanning: entries move to the
/// recent half when used, and a full recent half replaces the older one.
struct Generations<V> {
    recent: HashMap<Key, V>,
    older: HashMap<Key, V>,
}

impl<V> Generations<V> {
    fn new() -> Self {
        Self {
            recent: HashMap::new(),
            older: HashMap::new(),
        }
    }

    fn insert(&mut self, key: Key, value: V) {
        self.older.remove(&key);
        if self.recent.len() >= GENERATION {
            self.age();
        }
        self.recent.insert(key, value);
    }

    fn remove(&mut self, key: &Key) -> Option<V> {
        self.recent.remove(key).or_else(|| self.older.remove(key))
    }

    /// Forgets the older half and returns it.
    fn age(&mut self) -> HashMap<Key, V> {
        std::mem::replace(&mut self.older, std::mem::take(&mut self.recent))
    }

    fn len(&self) -> usize {
        self.recent.len() + self.older.len()
    }
}

/// What is known about the position in the stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sync {
    /// `next` is the sequence number of the next byte to read.
    Known,
    /// Picked up midway, or a segment never came: pieces wait for a start line.
    Seeking,
    /// Not SIP, or not cut into messages any more. Nothing is kept, and only a segment
    /// that begins with a start line brings it back.
    Lost,
}

struct Flow {
    /// The first data byte, when the connection was seen opening.
    first: Option<u32>,
    sync: Sync,
    next: u32,
    /// The start of a message whose end has not arrived.
    partial: Vec<u8>,
    frame: Frame,
    /// Segments that arrived ahead of a missing one.
    pending: Vec<(u32, Vec<u8>)>,
    gap_since: u64,
}

impl Flow {
    fn new(sync: Sync, next: u32) -> Self {
        Self {
            first: None,
            sync,
            next,
            partial: Vec::new(),
            frame: Frame::default(),
            pending: Vec::new(),
            gap_since: 0,
        }
    }

    fn opened(first: u32) -> Self {
        Self {
            first: Some(first),
            ..Self::new(Sync::Known, first)
        }
    }

    fn held(&self) -> usize {
        let waiting: usize = self
            .pending
            .iter()
            .map(|(_, p)| p.len() + PENDING_OVERHEAD)
            .sum();
        self.partial.len() + waiting
    }

    fn lose(&mut self) {
        *self = Self {
            first: self.first,
            ..Self::new(Sync::Lost, self.next)
        };
    }

    fn start_at(&mut self, seq: u32) {
        self.sync = Sync::Known;
        self.next = seq;
        self.partial = Vec::new();
        self.frame = Frame::default();
    }

    /// Keeps a segment for later; `false` when there is no room for it.
    fn wait(&mut self, seq: u32, payload: &[u8]) -> bool {
        if self.pending.iter().any(|(s, p)| *s == seq && p == payload) {
            return true; // a retransmission of one already waiting
        }
        if self.pending.len() >= MAX_PENDING || self.held() + payload.len() > MAX_MESSAGE {
            return false;
        }
        self.pending.push((seq, payload.to_vec()));
        true
    }

    /// Starts at the earliest waiting segment that begins a message.
    fn resume(&mut self) {
        let first = self
            .pending
            .iter()
            .filter(|(_, p)| begins_message(p))
            .map(|(seq, _)| *seq)
            .min_by_key(|seq| seq.wrapping_sub(self.next) as i32);
        if let Some(seq) = first {
            self.start_at(seq);
        }
    }

    /// Whether this segment, the next one, begins a message inside a body that is being
    /// skipped. [`Frame::cut`] sees the start lines that follow a line end; this is for one
    /// that follows anything else but has a segment of its own.
    fn restarts_with(&self, payload: &[u8]) -> bool {
        let skip = self.frame.skip.saturating_sub(self.partial.len());
        let Some(end) = memchr::memchr(b'\n', &payload[..skip.min(payload.len())]) else {
            return false;
        };
        if self.partial.is_empty() || !is_start_line(&payload[..end]) {
            return false;
        }
        // Not when it only completes a start line that began in an earlier segment.
        let line = [&self.partial, &payload[..end]].concat();
        let method = line
            .split(|b| matches!(b, b' ' | b'\t'))
            .next()
            .unwrap_or_default();
        !(is_start_line(&line) && method.iter().all(u8::is_ascii_uppercase))
    }

    /// Appends to `partial` every waiting segment that now follows.
    fn drain(&mut self) {
        while let Some(i) = self
            .pending
            .iter()
            .position(|(seq, _)| seq.wrapping_sub(self.next) as i32 <= 0)
        {
            let (seq, payload) = self.pending.swap_remove(i);
            let known = self.next.wrapping_sub(seq) as usize;
            if let Some(fresh) = payload.get(known..) {
                self.partial.extend_from_slice(fresh);
                self.next = self.next.wrapping_add(fresh.len() as u32);
            }
        }
    }
}

/// How far the search through the message at the front of the stream has come. Kept between
/// segments, so a message sent byte by byte is still read only once.
#[derive(Default)]
struct Frame {
    start_line: bool,
    searched: usize,
    /// Length of the message, once its headers are complete.
    total: Option<usize>,
    /// Bytes still to be passed over: a body too long to keep, or without end when its
    /// length is not known.
    skip: usize,
}

/// The stream cannot be cut into messages from here on.
struct NotSip;

impl Frame {
    /// Adds the complete messages in `data` to `found` and returns where the incomplete
    /// rest begins.
    fn cut(&mut self, data: &[u8], found: &mut Vec<Range<usize>>) -> Result<usize, NotSip> {
        let mut pos = 0;
        loop {
            if self.skip > 0 {
                pos += self.pass_over(&data[pos..]);
                if self.skip > 0 {
                    return Ok(pos);
                }
            }
            if !self.start_line {
                // Keep-alives and stray line ends between messages.
                while self.searched == 0 && matches!(data.get(pos), Some(b'\r' | b'\n')) {
                    pos += 1;
                }
            }
            let rest = &data[pos..];
            if rest.is_empty() {
                return Ok(pos);
            }
            if !matches!(rest[0], b' ' | b'\t' | b'!'..=b'~') {
                return Err(NotSip); // TLS, among others: known from its first byte
            }
            let total = match self.total {
                Some(total) => total,
                None => {
                    let Some(end) = self.headers_end(rest)? else {
                        return if rest.len() > MAX_MESSAGE {
                            Err(NotSip)
                        } else {
                            Ok(pos)
                        };
                    };
                    match content_length(&rest[..end]) {
                        Some(body) if end + body <= MAX_MESSAGE => end + body,
                        body => {
                            // Where it ends is anyone's guess, but what it says is not.
                            found.push(pos..pos + end);
                            pos += end;
                            *self = Self {
                                skip: body.unwrap_or(usize::MAX),
                                ..Self::default()
                            };
                            continue;
                        }
                    }
                }
            };
            if rest.len() < total {
                self.total = Some(total);
                return Ok(pos);
            }
            found.push(pos..pos + total);
            pos += total;
            *self = Self::default();
        }
    }

    /// How much of `data` to pass over while skipping: up to the end of the body or to a
    /// start line inside it, whichever comes first. `skip` is 0 once either was reached.
    fn pass_over(&mut self, data: &[u8]) -> usize {
        let body = &data[..self.skip.min(data.len())];
        let mut line = 0;
        while let Some(i) = memchr::memchr(b'\n', &body[line.max(self.searched)..]) {
            let end = line.max(self.searched) + i;
            if is_start_line(&body[line..end]) {
                *self = Self::default();
                return line;
            }
            line = end + 1;
        }
        // The last line may be a start line whose rest has not arrived.
        let rest = body.len() - line;
        let wait = body.len() < self.skip && rest <= MAX_START_LINE;
        let passed = if wait { line } else { body.len() };
        self.searched = if wait { rest } else { 0 };
        self.skip -= passed;
        passed
    }

    /// Where the headers end, past the empty line; `None` when that has not arrived.
    /// Lines end in `\r\n` or in a bare `\n`, as in the parser.
    fn headers_end(&mut self, msg: &[u8]) -> Result<Option<usize>, NotSip> {
        while let Some(i) = memchr::memchr(b'\n', &msg[self.searched..]) {
            let i = self.searched + i;
            self.searched = i;
            if !self.start_line {
                if !is_start_line(&msg[..i]) {
                    return Err(NotSip);
                }
                self.start_line = true;
            }
            match msg[i + 1..] {
                [b'\n', ..] => return Ok(Some(i + 2)),
                [b'\r', b'\n', ..] => return Ok(Some(i + 3)),
                [] | [b'\r'] => return Ok(None), // look at this line end again
                _ => self.searched = i + 1,
            }
        }
        self.searched = msg.len();
        Ok(None)
    }
}

fn begins_message(payload: &[u8]) -> bool {
    memchr::memchr(b'\n', payload).is_some_and(|end| is_start_line(&payload[..end]))
}

/// The length of the body. A message without the header has none (it is mandatory over
/// TCP); `None` when the header makes no sense or two of them disagree.
fn content_length(headers: &[u8]) -> Option<usize> {
    let mut length = None;
    for line in headers.split(|b| *b == b'\n') {
        if !matches!(line.first(), Some(b'c' | b'C' | b'l' | b'L')) {
            continue;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        if !name.eq_ignore_ascii_case(b"content-length") && !name.eq_ignore_ascii_case(b"l") {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let value: u32 = std::str::from_utf8(value).ok()?.parse().ok()?;
        if length.is_some_and(|l| l != value) {
            return None;
        }
        length = Some(value);
    }
    Some(length.unwrap_or(0) as usize)
}

/// What one segment completed.
pub struct Messages<'a> {
    data: &'a [u8],
    found: &'a [Range<usize>],
    /// The segment carried bytes that are not readable as SIP (TLS, most often).
    pub unread: bool,
}

impl<'a> Messages<'a> {
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let data = self.data;
        self.found.iter().map(move |r| &data[r.clone()])
    }
}

/// Every TCP connection on the watched ports, each direction on its own.
pub struct TcpStreams {
    flows: Generations<Flow>,
    /// First data byte of connections that were opened but have sent nothing. Apart from
    /// `flows`, so a SYN flood cannot push out connections that carry SIP.
    opened: Generations<u32>,
    held: usize,
    /// The bytes the last [`Messages`] point into, when they came from several segments.
    joined: Vec<u8>,
    found: Vec<Range<usize>>,
}

impl Default for TcpStreams {
    fn default() -> Self {
        Self {
            flows: Generations::new(),
            opened: Generations::new(),
            held: 0,
            joined: Vec::new(),
            found: Vec::new(),
        }
    }
}

impl TcpStreams {
    /// Takes one captured segment and returns the messages it completed. `now_ms` is any
    /// monotonic clock.
    pub fn push<'a>(&'a mut self, seg: &TcpSegment<'a>, now_ms: u64) -> Messages<'a> {
        self.found.clear();
        let key = (seg.src, seg.dst, seg.src_port, seg.dst_port);
        // SYN takes one sequence number, before any data sent with it.
        let seq = seg.seq.wrapping_add(u32::from(seg.syn));
        if seg.syn {
            self.opened.insert(key, seq);
        }
        let mut result = Messages {
            data: seg.payload,
            found: &[],
            unread: false,
        };
        if seg.payload.is_empty() {
            return result;
        }

        let first = self.opened.remove(&key);
        let flow = self.flows.remove(&key);
        if let Some(flow) = &flow {
            self.held -= flow.held();
        }
        let mut flow = match (flow, first) {
            // Unless this SYN was a repeated one, the same addresses and ports are being
            // used again for a new connection.
            (Some(flow), None) => flow,
            (Some(flow), Some(_)) if flow.first == first => flow,
            (_, Some(first)) => Flow::opened(first),
            (None, None) => Flow::new(Sync::Seeking, seq),
        };

        // Negative when the segment, or part of it, was already read.
        let ahead = seq.wrapping_sub(flow.next) as i32;
        let end = seq.wrapping_add(seg.payload.len() as u32);
        match flow.sync {
            Sync::Lost if ahead < 0 => {}
            Sync::Lost if begins_message(seg.payload) => flow.start_at(seq),
            Sync::Lost => {
                flow.next = end;
                result.unread = true;
            }
            Sync::Known if ahead > 0 => {
                if flow.pending.is_empty() {
                    flow.gap_since = now_ms;
                }
                if !flow.wait(seq, seg.payload) || now_ms.saturating_sub(flow.gap_since) > GAP_MS {
                    flow.sync = Sync::Seeking;
                    flow.wait(seq, seg.payload);
                    flow.resume();
                }
            }
            Sync::Known if ahead == 0 && flow.restarts_with(seg.payload) => flow.start_at(seq),
            Sync::Seeking if begins_message(seg.payload) => flow.start_at(seq),
            Sync::Seeking if seg.payload.first().is_some_and(|b| *b < b' ' && *b >= 0x14) => {
                // A TLS record, on a connection older than this process.
                flow.lose();
                flow.next = end;
                result.unread = true;
            }
            Sync::Seeking => {
                if !flow.wait(seq, seg.payload) {
                    flow.lose();
                    flow.next = end;
                    result.unread = true;
                }
            }
            Sync::Known => {}
        }

        if flow.sync == Sync::Known {
            let known = flow.next.wrapping_sub(seq) as usize;
            let fresh = if flow.next.wrapping_sub(seq) as i32 >= 0 {
                seg.payload.get(known..).unwrap_or_default()
            } else {
                &[]
            };
            flow.next = flow.next.wrapping_add(fresh.len() as u32);
            let cut = if flow.partial.is_empty() && flow.pending.is_empty() {
                // The usual case: whole messages, read where they are.
                result.data = fresh;
                let cut = flow.frame.cut(fresh, &mut self.found);
                if let Ok(rest) = cut {
                    flow.partial = fresh[rest..].to_vec();
                }
                cut
            } else {
                let before = flow.next;
                flow.partial.extend_from_slice(fresh);
                flow.drain();
                if flow.next != before || !fresh.is_empty() {
                    flow.gap_since = now_ms; // what is missing now is another segment
                }
                let cut = flow.frame.cut(&flow.partial, &mut self.found);
                if !matches!(cut, Ok(0)) || !self.found.is_empty() {
                    self.joined = std::mem::take(&mut flow.partial);
                    if let Ok(rest) = cut {
                        flow.partial = self.joined[rest..].to_vec();
                    }
                }
                result.data = &self.joined;
                cut
            };
            // Bytes passed over are not judged, and are counted like any other blind spot.
            if cut.is_err() || flow.frame.skip > 0 {
                result.unread = self.found.is_empty();
            }
            if cut.is_err() {
                flow.lose();
            }
        }

        result.found = &self.found;
        // Kept after the connection closes as well, or a late retransmission would be taken
        // for a new message.
        self.held += flow.held();
        if self.flows.recent.len() >= GENERATION {
            forget(&mut self.held, self.flows.age());
        }
        self.flows.insert(key, flow);
        while self.held > MAX_HELD {
            forget(&mut self.held, self.flows.age());
        }
        result
    }

    /// Bytes held for messages that are not complete. Exposed for the bound test.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Connections remembered, those that sent nothing included. For the bound test.
    pub fn connections(&self) -> usize {
        self.flows.len() + self.opened.len()
    }
}

fn forget(held: &mut usize, flows: HashMap<Key, Flow>) {
    *held -= flows.values().map(Flow::held).sum::<usize>();
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCANNER: &str = "INVITE sip:200@pbx SIP/2.0\r\nCall-ID: a\r\nUser-Agent: friendly-scanner\r\nContent-Length: 4\r\n\r\nbody";
    const OPTIONS: &str = "OPTIONS sip:pbx SIP/2.0\r\nCall-ID: b\r\nl: 0\r\n\r\n";

    fn segment(seq: u32, payload: &[u8]) -> TcpSegment<'_> {
        TcpSegment {
            src: Ipv4Addr::new(198, 51, 100, 66),
            dst: Ipv4Addr::new(198, 51, 100, 1),
            src_port: 40_000,
            dst_port: 5060,
            seq,
            syn: false,
            payload,
        }
    }

    fn open(s: &mut TcpStreams, isn: u32) {
        s.push(
            &TcpSegment {
                syn: true,
                ..segment(isn, b"")
            },
            0,
        );
    }

    fn read(s: &mut TcpStreams, seq: u32, payload: &str, at: u64) -> Vec<String> {
        s.push(&segment(seq, payload.as_bytes()), at)
            .iter()
            .map(|m| String::from_utf8(m.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn a_message_split_at_every_byte_is_read_whole() {
        for at in 1..SCANNER.len() {
            let mut s = TcpStreams::default();
            open(&mut s, 99);
            let (a, b) = SCANNER.split_at(at);
            assert!(read(&mut s, 100, a, 0).is_empty());
            assert_eq!(
                read(&mut s, 100 + at as u32, b, 0),
                [SCANNER],
                "cut at {at}"
            );
            assert_eq!(s.held(), 0);
        }
    }

    #[test]
    fn segments_out_of_order_repeated_and_across_the_sequence_wrap() {
        let mut s = TcpStreams::default();
        let isn = u32::MAX - 20;
        open(&mut s, isn);
        let at = |i: usize| isn.wrapping_add(1 + i as u32);
        assert!(read(&mut s, at(60), &SCANNER[60..], 0).is_empty());
        assert!(read(&mut s, at(60), &SCANNER[60..], 0).is_empty());
        assert!(read(&mut s, at(0), &SCANNER[..30], 0).is_empty());
        assert_eq!(read(&mut s, at(10), &SCANNER[10..60], 0), [SCANNER]);
        assert!(read(&mut s, at(0), SCANNER, 0).is_empty(), "retransmission");
        assert_eq!(read(&mut s, at(SCANNER.len()), OPTIONS, 0), [OPTIONS]);
    }

    #[test]
    fn several_messages_and_keepalives_in_one_segment() {
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        let all = format!("\r\n\r\n{SCANNER}{OPTIONS}\r\n\r\n{OPTIONS}");
        assert_eq!(read(&mut s, 1, &all, 0), [SCANNER, OPTIONS, OPTIONS]);
    }

    #[test]
    fn a_connection_older_than_the_process_is_picked_up() {
        let mut s = TcpStreams::default();
        assert!(read(&mut s, 500, "tail of something\r\n\r\n", 0).is_empty());
        assert_eq!(read(&mut s, 521, OPTIONS, 0), [OPTIONS]);
        // Its second half first: nothing said where the stream began.
        let mut s = TcpStreams::default();
        assert!(read(&mut s, 540, &SCANNER[40..], 0).is_empty());
        assert_eq!(read(&mut s, 500, &SCANNER[..40], 0), [SCANNER]);
    }

    #[test]
    fn a_segment_the_capture_lost_does_not_blind_the_connection() {
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        assert!(read(&mut s, 1_000, OPTIONS, 0).is_empty(), "may still come");
        let next = 1_000 + OPTIONS.len() as u32;
        assert_eq!(read(&mut s, next, SCANNER, GAP_MS + 1), [OPTIONS, SCANNER]);
    }

    #[test]
    fn a_reused_port_is_a_new_connection() {
        let mut s = TcpStreams::default();
        open(&mut s, 5_000);
        assert!(read(&mut s, 5_001, &SCANNER[..40], 0).is_empty());
        // Reset, then opened again from the same port; the second segment comes first.
        open(&mut s, 77);
        assert!(read(&mut s, 98, &SCANNER[20..], 0).is_empty());
        assert_eq!(read(&mut s, 78, &SCANNER[..20], 0), [SCANNER]);
    }

    #[test]
    fn tls_is_reported_unread_and_nothing_is_kept() {
        for opened in [true, false] {
            let mut s = TcpStreams::default();
            if opened {
                open(&mut s, 0);
            }
            for i in 0..3u32 {
                let m = s.push(&segment(1 + i * 6, b"\x16\x03\x01\x02\x00\x01"), 0);
                assert!(m.unread && m.iter().count() == 0);
            }
            assert_eq!(s.held(), 0);
        }
    }

    #[test]
    fn a_length_that_lies_does_not_hide_the_headers() {
        let msg = |l: &str| format!("INVITE sip:1@x SIP/2.0\r\nUser-Agent: sipcli\r\n{l}\r\n\r\n");
        for l in [
            "Content-Length: 5\r\nl: 0",
            "Content-Length: -1",
            "Content-Length:",
            "Content-Length: 99999999999999999999",
            "Content-Length: 4000000000",
        ] {
            let mut s = TcpStreams::default();
            open(&mut s, 0);
            assert_eq!(read(&mut s, 1, &msg(l), 0), [msg(l)], "{l}");
        }
    }

    #[test]
    fn a_length_that_lies_does_not_hide_what_follows() {
        let bad = |l: &str| format!("OPTIONS sip:1@x SIP/2.0\r\nContent-Length: {l}\r\n\r\n");
        for l in ["4000000000", "70000", "-1", "99999999999999999999"] {
            for body in ["", "abc\r\n", "a b c\r\n\r\nd\n"] {
                let head = bad(l);
                let all = format!("{head}{body}{SCANNER}{OPTIONS}");
                let sent = [head.as_str(), SCANNER, OPTIONS];
                // In one segment, and cut anywhere behind the headers.
                for at in head.len()..all.len() {
                    let mut s = TcpStreams::default();
                    open(&mut s, 0);
                    let mut got = read(&mut s, 1, &all[..at], 0);
                    got.extend(read(&mut s, 1 + at as u32, &all[at..], 0));
                    assert_eq!(got, sent, "{l}, cut at {at}");
                }
                // One byte per segment.
                let mut s = TcpStreams::default();
                open(&mut s, 0);
                let got: Vec<_> = (0..all.len())
                    .flat_map(|i| read(&mut s, 1 + i as u32, &all[i..=i], 0))
                    .collect();
                assert_eq!(got, sent, "{l}, byte by byte");
                assert_eq!(s.held(), 0);
            }
            // No line end before the next message, but it has a segment of its own.
            for body in ["not a line", "abc"] {
                let mut s = TcpStreams::default();
                open(&mut s, 0);
                let head = format!("{}{body}", bad(l));
                assert_eq!(read(&mut s, 1, &head, 0), [bad(l)]);
                let seq = 1 + head.len() as u32;
                assert_eq!(read(&mut s, seq, SCANNER, 0), [SCANNER], "{l}, {body}");
            }
        }
    }

    #[test]
    fn what_is_passed_over_is_reported_and_not_kept() {
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        let head = "INVITE sip:1@x SIP/2.0\r\nContent-Length: 4000000000\r\n\r\n";
        assert_eq!(read(&mut s, 1, head, 0), [head]);
        let noise = "x".repeat(1_000);
        for i in 0..100 {
            let seq = 1 + (head.len() + i * noise.len()) as u32;
            let m = s.push(&segment(seq, noise.as_bytes()), 0);
            assert!(m.unread && m.iter().count() == 0);
            assert!(s.held() <= MAX_START_LINE);
        }
    }

    #[test]
    fn a_body_too_long_to_keep_is_skipped_and_the_next_message_read() {
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        let head = "INVITE sip:1@x SIP/2.0\r\nContent-Length: 70000\r\n\r\n";
        assert_eq!(read(&mut s, 1, head, 0), [head]);
        let seq = 1 + head.len() as u32;
        assert!(read(&mut s, seq, &"a line\r\n".repeat(7_500), 0).is_empty());
        let rest = format!("{}{SCANNER}", "x".repeat(10_000));
        assert_eq!(read(&mut s, seq + 60_000, &rest, 0), [SCANNER]);
        assert_eq!(s.held(), 0);
    }

    #[test]
    fn what_is_read_over_udp_is_read_over_tcp() {
        let tail = "\r\nUser-Agent: friendly-scanner\r\nl: 0\r\n\r\n";
        for line in [
            "INVITE sip:200@pbx sip/2.0",
            "INVITE  sip:200@pbx   SIP/2.0",
            "INVITE\tsip:200@pbx\tSIP/2.0",
            "INVITE sip:200@pbx SIP/2.0 ",
            " INVITE sip:200@pbx SIP/2.0",
            "INVITE sip:1 union select@pbx SIP/2.0",
            "sip/2.0  401 Unauthorized",
        ] {
            let msg = format!("{line}{tail}");
            assert!(crate::sip::parse(msg.as_bytes()).is_some(), "{line:?}");
            let all = format!("{OPTIONS}\r\n{msg}{OPTIONS}");
            for at in 1..all.len() {
                let mut s = TcpStreams::default();
                open(&mut s, 0);
                let mut got = read(&mut s, 1, &all[..at], 0);
                got.extend(read(&mut s, 1 + at as u32, &all[at..], 0));
                assert_eq!(got, [OPTIONS, &msg, OPTIONS], "{line:?}, cut at {at}");
            }
            // On a connection older than the process, and behind a length that lies.
            let mut s = TcpStreams::default();
            assert_eq!(read(&mut s, 500, &msg, 0), [msg.as_str()], "{line:?}");
            let bad = "OPTIONS sip:1@x SIP/2.0\r\nl: 4000000000\r\n\r\n";
            let mut s = TcpStreams::default();
            open(&mut s, 0);
            let got = read(&mut s, 1, &format!("{bad}{msg}"), 0);
            assert_eq!(got, [bad, &msg], "{line:?}");
        }
    }

    #[test]
    fn a_message_inside_a_body_is_not_a_message() {
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        let msg = format!(
            "MESSAGE sip:1@x SIP/2.0\r\nContent-Length: {}\r\n\r\n{SCANNER}",
            SCANNER.len()
        );
        assert_eq!(read(&mut s, 1, &msg, 0), [msg]);
    }

    #[test]
    fn memory_is_bounded_whatever_is_sent() {
        let mut s = TcpStreams::default();
        let half = format!("INVITE sip:1@x SIP/2.0\r\nX: {}", "x".repeat(4_000));
        for i in 0..100_000u32 {
            let from = TcpSegment {
                src: Ipv4Addr::from(i),
                ..segment(1, half.as_bytes())
            };
            s.push(&from, 0);
            s.push(
                &TcpSegment {
                    syn: true,
                    payload: b"",
                    src: Ipv4Addr::from(!i),
                    ..from
                },
                0,
            );
            assert!(s.held() <= MAX_HELD && s.connections() <= 4 * GENERATION);
        }
        // One connection, a byte at a time, always leaving the first out.
        let mut s = TcpStreams::default();
        open(&mut s, 0);
        for i in 0..10_000u32 {
            s.push(&segment(2 + i, b"x"), 0);
            assert!(s.held() <= MAX_MESSAGE + PENDING_OVERHEAD);
        }
    }
}
