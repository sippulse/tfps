//! Optional [APIBAN](https://apiban.org) integration — a collaborative list of SIP
//! attacker IPs, fed by honeypots.
//!
//! **In the background, never on the packet path.** This is exactly where the 2023 TFPS
//! died: a **synchronous `rest_get()` per INVITE**, with no cache and 4 workers — a ceiling
//! of ~26 INVITEs/s, and any apiban.org outage froze the decision for every call. Here the
//! fetch runs on its own thread and delivers over a channel; if the network drops, the
//! system carries on with the list it already has.
//!
//! The product is **complete without this**. It is optional, and the only configuration
//! field that enables it is the key.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use tfps_core::disposition::{gate, Gate};

/// Interval between fetches. APIBAN is incremental by ID, so each fetch brings only what
/// appeared since the previous one.
const POLL_SECS: u64 = 300;

/// Pause between pages of a feed that has more to give.
const PAGE_SECS: u64 = 2;

/// Ceiling of addresses per response.
const MAX_PER_FETCH: usize = 5_000;

/// Ceiling of feed addresses in force at once: half the block map. The map evicts its least
/// recently used entry when full, so a feed allowed to fill it would push out the blocks
/// this host placed on its own evidence.
pub const MAX_FEED: usize = crate::xdp::MAX_BLOCKED / 2;

/// Addresses applied per turn of the packet loop, so a full page never holds it up.
pub const APPLY_CHUNK: usize = 250;

/// The feed addresses in force, bounded at [`MAX_FEED`].
#[derive(Debug)]
pub struct InForce {
    ttl: u32,
    since: HashMap<Ipv4Addr, u32>,
    refused: u64,
}

impl InForce {
    pub fn new(ttl: u32) -> Self {
        Self {
            ttl,
            since: HashMap::new(),
            refused: 0,
        }
    }

    /// Makes room for `ip`, or refuses it when the ceiling is reached.
    pub fn admit(&mut self, ip: Ipv4Addr, now: u32) -> bool {
        if self.since.len() >= MAX_FEED && !self.since.contains_key(&ip) {
            // A pass over the table, at most once per second's worth of refusals.
            if self.refused.is_multiple_of(APPLY_CHUNK as u64) {
                let ttl = self.ttl;
                self.since.retain(|_, t| now.saturating_sub(*t) < ttl);
            }
            if self.since.len() >= MAX_FEED {
                self.refused += 1;
                return false;
            }
        }
        self.since.insert(ip, now);
        true
    }

    /// Addresses refused since the start.
    pub fn refused(&self) -> u64 {
        self.refused
    }
}

/// Can this address be the source of an attack from the Internet? A feed that lists a
/// private, loopback or multicast address is wrong, and blocking it could cut off the
/// operator's own network.
pub fn is_global(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

/// A feed ID is a number. It goes into the next URL, the database and the journal.
pub fn is_valid_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// A batch of addresses to condemn, plus the ID to resume from.
#[derive(Debug, Default)]
pub struct Batch {
    pub ips: Vec<Ipv4Addr>,
    pub next_id: Option<String>,
}

/// What applying one batch actually did.
///
/// Four disjoint outcomes, and every address in the batch lands in exactly one.
/// `blocked` is a tally of writes the kernel accepted, not the batch size less
/// what we refused ourselves — counting the second and reporting it as the first
/// is what let the feed claim addresses it had never blocked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Addresses the kernel is now dropping.
    pub blocked: u64,
    /// Exempt before the kernel: the operator's ignore list, and the rule that matched.
    pub exempt: Vec<(Ipv4Addr, String)>,
    /// Refused before the kernel: a registered peer that authenticated.
    pub known: Vec<Ipv4Addr>,
    /// Reached the kernel and was rejected, with the reason.
    pub failed: Vec<(Ipv4Addr, String)>,
}

/// Applies one feed batch, refusing locally first and writing what is left.
///
/// Every input is a closure so the whole decision is drivable from a test: the
/// real caller passes the ignore list, the engine's registered peers and the XDP
/// map, none of which a test can supply.
pub fn apply<E, K, B>(ips: &[Ipv4Addr], mut exempt: E, mut known_peer: K, mut block: B) -> Applied
where
    E: FnMut(Ipv4Addr) -> Option<String>,
    K: FnMut(Ipv4Addr) -> bool,
    B: FnMut(Ipv4Addr) -> Result<(), String>,
{
    let mut out = Applied::default();
    for &ip in ips {
        // The same gate as the perimeter's verdict (`tfps_core::disposition::gate`): a
        // third-party feed listing your own range is exactly what the ignore list is
        // for, and a registered customer's IP on the feed proved valid credentials.
        match gate(exempt(ip), known_peer(ip)) {
            Gate::Exempt(rule) => out.exempt.push((ip, rule)),
            Gate::KnownPeer => out.known.push(ip),
            // The kernel is the only party that can say the address is now blocked.
            // Its answer is the count.
            Gate::Enforce => match block(ip) {
                Ok(()) => out.blocked += 1,
                Err(e) => out.failed.push((ip, e)),
            },
        }
    }
    out
}

/// Starts periodic fetching on a thread. The caller drains the channel whenever it suits.
///
/// `start_id` comes from what was persisted: resuming from the last ID avoids re-downloading
/// the whole list on every restart.
pub fn spawn(key: String, start_id: Option<String>) -> Receiver<Batch> {
    // One batch waiting at most: a reader that falls behind stops the fetching.
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut id = start_id.unwrap_or_else(|| "100".to_string());
        loop {
            match fetch(&key, &id) {
                Ok(b) => {
                    // Another page only when this one had addresses **and** moved the
                    // cursor. Addresses without a usable ID used to be fetched again at
                    // once, forever.
                    let advanced = b.next_id.as_ref().is_some_and(|next| *next != id);
                    let more = advanced && !b.ips.is_empty();
                    if let Some(next) = b.next_id.clone() {
                        id = next;
                    }
                    if tx.send(b).is_err() {
                        return; // the main process is gone
                    }
                    let pause = if more { PAGE_SECS } else { POLL_SECS };
                    std::thread::sleep(Duration::from_secs(pause));
                }
                Err(e) => {
                    // A network failure is not fatal and must not be silent.
                    eprintln!(
                        "WARNING: APIBAN unreachable ({e}); carrying on with the current list"
                    );
                    std::thread::sleep(Duration::from_secs(POLL_SECS));
                }
            }
        }
    });
    rx
}

fn fetch(key: &str, id: &str) -> Result<Batch, String> {
    let url = format!("https://apiban.org/api/{key}/banned/{id}");
    // A dedicated agent whose DNS does not go through the C library. On a static musl
    // binary the system resolver cannot talk to the systemd-resolved stub (127.0.0.53) and
    // fails with EAI_AGAIN; and returning an IPv6 address on a host with no v6 route yields
    // EHOSTUNREACH. Our resolver skips the stub and returns only IPv4, sidestepping both.
    //
    // A 4xx is returned, not raised: APIBAN answers "no new bans" with status 400, and
    // treating that as an error turned every quiet poll into a WARNING (one per five
    // minutes, two thousand a week on a real host). `received` decides what a status means.
    let agent = ureq::Agent::with_parts(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .build(),
        ureq::unversioned::transport::DefaultConnector::default(),
        MuslSafeResolver,
    );
    let mut response = agent.get(&url).call().map_err(|e| format!("{e}"))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("reading response: {e}"))?;
    received(status, &body)
}

/// What a reply means, decided from the status and the body together.
///
/// A 200 is a batch. A 4xx whose body is APIBAN's own "nothing new" reply is an empty
/// batch, because that is what it is — the feed is reachable, current, and quiet.
/// Anything else is reported with the status and the start of the body, so that the
/// next surprise from the API is diagnosable from the journal alone.
fn received(status: u16, body: &str) -> Result<Batch, String> {
    // The quiet reply is {"ipaddress":["no new bans"],"ID":"none"}. Match the ID field
    // itself, not the bare token: an unauthorized key answers
    // {"ipaddress":"none","ID":"unauthorized"}, which also contains "none", and a revoked
    // key that reads as a quiet feed would be silent forever.
    let id_is_none = body
        .split("\"ID\"")
        .nth(1)
        .and_then(|rest| between(rest, '"', '"'))
        == Some("none");
    let nothing_new = id_is_none || body.contains("no new bans");
    match status {
        200..=299 => Ok(parse(body)),
        400..=499 if nothing_new => Ok(Batch::default()),
        _ => {
            let head: String = body.chars().take(80).collect();
            Err(format!("http status: {status}, body: {head:?}"))
        }
    }
}

/// A resolver that does its own DNS, independent of the C library's `getaddrinfo`.
#[derive(Debug)]
struct MuslSafeResolver;

impl ureq::unversioned::resolver::Resolver for MuslSafeResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        use std::net::{IpAddr, SocketAddr};
        let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
        let host = authority.host();
        let port = authority.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("http") {
                80
            } else {
                443
            }
        });

        let mut out = self.empty();
        // If it is already an IP, use it as-is.
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, port));
            return Ok(out);
        }
        // A fixed lookup budget; ureq's own global timeout still bounds the whole call.
        let _ = timeout;
        match dns::resolve_a(host, Duration::from_secs(5)) {
            Some(ip) => {
                out.push(SocketAddr::new(IpAddr::V4(ip), port));
                Ok(out)
            }
            None => Err(ureq::Error::HostNotFound),
        }
    }
}

/// A minimal DNS A-record client, so resolution never touches `getaddrinfo`.
mod dns {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};

    /// Real nameservers, skipping the systemd-resolved stub the C library cannot use, with
    /// public fallbacks so a broken `resolv.conf` still resolves.
    fn nameservers() -> Vec<IpAddr> {
        let stub = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53));
        let mut out: Vec<IpAddr> = Vec::new();
        // The uplink file lists the real servers; the stub file lists 127.0.0.53.
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(txt) = std::fs::read_to_string(path) {
                for line in txt.lines() {
                    if let Some(rest) = line.trim().strip_prefix("nameserver ") {
                        if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                            if ip != stub && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        for ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            let ip = IpAddr::V4(ip);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// Looks up the first IPv4 for `host`, trying each nameserver until one answers.
    pub fn resolve_a(host: &str, timeout: Duration) -> Option<Ipv4Addr> {
        for ns in nameservers() {
            let q = query(random_id(), host)?;
            let any: SocketAddr = if ns.is_ipv4() {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let Ok(sock) = UdpSocket::bind(any) else {
                continue;
            };
            // Connected: the kernel discards whatever does not come from the nameserver.
            if sock.connect((ns, 53)).is_err() || sock.send(&q).is_err() {
                continue;
            }
            let deadline = Instant::now() + timeout;
            let mut buf = [0u8; 512];
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
                    break;
                }
                let Ok(n) = sock.recv(&mut buf) else {
                    break;
                };
                // Something else than the answer to this question is not a reason to stop
                // waiting for it.
                if !answers(&buf[..n], &q) {
                    continue;
                }
                match first_a(&buf[..n]) {
                    Some(ip) => return Some(ip),
                    None => break,
                }
            }
        }
        None
    }

    /// Unpredictable without a dependency: the standard hasher is keyed by the system's
    /// random source.
    fn random_id() -> u16 {
        use std::hash::{BuildHasher, Hasher};
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish() as u16
    }

    fn query(id: u16, host: &str) -> Option<Vec<u8>> {
        let mut q: Vec<u8> = Vec::with_capacity(64);
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in host.split('.').filter(|l| !l.is_empty()) {
            if label.len() > 63 {
                return None;
            }
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // end, type A, class IN
        Some(q)
    }

    /// Is `msg` a response to `q`: same ID, and the same question echoed back?
    fn answers(msg: &[u8], q: &[u8]) -> bool {
        msg.len() >= q.len()
            && msg[..2] == q[..2]
            && msg[2] & 0x80 != 0
            && msg[4..6] == q[4..6]
            && msg[12..q.len()].eq_ignore_ascii_case(&q[12..])
    }

    fn first_a(msg: &[u8]) -> Option<Ipv4Addr> {
        if msg.len() < 12 {
            return None;
        }
        let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
        let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
        let mut i = 12;
        for _ in 0..qd {
            i = skip_name(msg, i)?;
            i += 4;
        }
        for _ in 0..an {
            i = skip_name(msg, i)?;
            if i + 10 > msg.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
            let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
            i += 10;
            if rtype == 1 && rdlen == 4 && i + 4 <= msg.len() {
                return Some(Ipv4Addr::new(msg[i], msg[i + 1], msg[i + 2], msg[i + 3]));
            }
            i += rdlen;
        }
        None
    }

    /// Steps past a DNS name (labels or a compression pointer).
    fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
        loop {
            let len = *msg.get(i)?;
            if len & 0xc0 == 0xc0 {
                return Some(i + 2);
            }
            if len == 0 {
                return Some(i + 1);
            }
            i += 1 + len as usize;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_the_answer_to_this_question_is_accepted() {
            let q = query(0x1234, "apiban.org").unwrap();
            let mut good = q.clone();
            good[2] |= 0x80;
            assert!(answers(&good, &q));
            assert!(!answers(&q, &q), "a query is not a response");
            for i in [0, 1, 5, 13, q.len() - 1] {
                let mut bad = good.clone();
                bad[i] ^= 0x01;
                assert!(!answers(&bad, &q), "byte {i}");
            }
            assert!(!answers(&good[..q.len() - 1], &q));
        }

        #[test]
        fn parses_an_a_record_from_a_real_looking_response() {
            // A minimal response: 1 question, 1 answer A = 1.2.3.4.
            let msg = [
                0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // header
                1, b'x', 0, 0, 1, 0, 1, // question x. A IN
                0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4, // answer
            ];
            assert_eq!(first_a(&msg), Some(Ipv4Addr::new(1, 2, 3, 4)));
        }

        #[test]
        fn a_truncated_message_does_not_panic() {
            for cut in 0..40 {
                let _ = first_a(&[0u8; 40][..cut]);
            }
        }

        #[test]
        fn nameservers_never_include_the_stub_and_always_offer_a_fallback() {
            let ns = nameservers();
            assert!(!ns.contains(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))));
            assert!(!ns.is_empty());
        }
    }
}

/// Extracts addresses and the next ID from an APIBAN response.
///
/// Hand-written rather than deserialised because the format is shallow and stable, and
/// because tolerating unknown fields without failing matters more here than strictness: a
/// change in the feed must not take the defence down.
fn parse(body: &str) -> Batch {
    let mut ips = Vec::new();
    let mut next_id = None;

    if let Some(rest) = body.split("\"ID\"").nth(1) {
        if let Some(v) = between(rest, '"', '"') {
            if is_valid_id(v) {
                next_id = Some(v.to_string());
            }
        }
    }
    if let Some(arr) = body.split("\"ipaddress\"").nth(1) {
        let arr = arr.split(']').next().unwrap_or("");
        for tok in arr.split(',') {
            if let Some(v) = between(tok, '"', '"') {
                if let Ok(ip) = v.trim().parse::<Ipv4Addr>() {
                    if is_global(ip) {
                        ips.push(ip);
                    }
                    if ips.len() >= MAX_PER_FETCH {
                        break;
                    }
                }
            }
        }
    }
    Batch { ips, next_id }
}

fn between(s: &str, open: char, close: char) -> Option<&str> {
    let start = s.find(open)? + open.len_utf8();
    let rest = &s[start..];
    let end = rest.find(close)?;
    Some(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_addresses_and_the_next_id() {
        let body = r#"{"ID":"1698425647","ipaddress":["45.134.144.130","185.243.5.75"]}"#;
        let b = parse(body);
        assert_eq!(b.next_id.as_deref(), Some("1698425647"));
        assert_eq!(
            b.ips,
            vec![
                Ipv4Addr::new(45, 134, 144, 130),
                Ipv4Addr::new(185, 243, 5, 75)
            ]
        );
    }

    #[test]
    fn a_response_with_nothing_new_does_not_break() {
        let b = parse(r#"{"ID":"none","ipaddress":["no new bans"]}"#);
        assert!(b.next_id.is_none(), "`none` is not an ID to resume from");
        assert!(b.ips.is_empty(), "text that is not an IP is discarded");
    }

    // THE DEFECT. APIBAN says "nothing new" with HTTP 400, and the client raised every
    // 4xx before the body was read, so the parser above -- which already understood the
    // reply -- never saw it. Every quiet poll became `WARNING: APIBAN unreachable`.
    #[test]
    fn nothing_new_with_a_400_status_is_an_empty_batch_not_an_outage() {
        let b = received(400, r#"{"ipaddress":["no new bans"],"ID":"none"}"#)
            .expect("a quiet feed is not an unreachable one");
        assert!(b.ips.is_empty());
        assert!(b.next_id.is_none(), "there is no ID to advance to");
    }

    // NEGATIVE CONTROLS. A 4xx that is not the quiet reply is still an error, and so is
    // anything 5xx even with a body that mentions bans -- and the message carries the
    // status and the body, so the journal says what the API actually said.
    #[test]
    fn other_failures_are_still_reported_with_what_the_api_said() {
        // APIBAN's real unauthorized body, which also contains the token "none". Seen
        // with status 503 in practice and documented as 403; loud either way.
        let unauthorized = r#"{"ipaddress":"none","ID":"unauthorized"}"#;
        for status in [403, 503] {
            let e = received(status, unauthorized).expect_err("a refused key is an outage");
            assert!(
                e.contains(&status.to_string()) && e.contains("unauthorized"),
                "{e}"
            );
        }
        let e = received(500, "no new bans").expect_err("a server error is an outage");
        assert!(e.contains("500"), "{e}");
    }

    #[test]
    fn a_normal_batch_is_still_a_batch() {
        let b = received(200, r#"{"ipaddress":["195.96.139.178"],"ID":"1789480638"}"#).unwrap();
        assert_eq!(b.ips, vec![Ipv4Addr::new(195, 96, 139, 178)]);
        assert_eq!(b.next_id.as_deref(), Some("1789480638"));
    }

    #[test]
    fn junk_in_the_feed_does_not_take_the_defence_down() {
        // A format change must not become a panic: the worst acceptable outcome is adding
        // nothing this round.
        for body in ["", "{}", "not json at all", r#"{"ipaddress":[123]}"#] {
            let b = parse(body);
            assert!(b.ips.is_empty());
        }
    }

    #[test]
    fn respects_the_per_batch_ceiling() {
        let many: Vec<String> = (0..MAX_PER_FETCH + 100)
            .map(|i| format!("\"45.{}.{}.1\"", i / 256, i % 256))
            .collect();
        let body = format!("{{\"ID\":\"5\",\"ipaddress\":[{}]}}", many.join(","));
        assert_eq!(parse(&body).ips.len(), MAX_PER_FETCH);
    }

    #[test]
    fn only_a_number_is_an_id() {
        for bad in ["", "none", "1/../x", "1 2", "123456789012345678901", "1\n"] {
            assert!(!is_valid_id(bad), "{bad:?}");
        }
        assert!(is_valid_id("1789480638"));
        let b = parse(r#"{"ID":"5/../../x","ipaddress":["45.1.1.1"]}"#);
        assert_eq!((b.ips.len(), b.next_id), (1, None));
    }

    #[test]
    fn addresses_that_are_not_on_the_internet_are_dropped() {
        let b = parse(
            r#"{"ID":"5","ipaddress":["0.0.0.0","10.1.1.1","127.0.0.1","192.168.0.1",
            "169.254.1.1","100.64.0.1","224.0.0.1","255.255.255.255","198.18.0.1","45.1.1.1"]}"#,
        );
        assert_eq!(b.ips, vec![Ipv4Addr::new(45, 1, 1, 1)]);
    }

    #[test]
    fn the_feed_never_takes_more_than_its_share_of_the_map() {
        let mut f = InForce::new(100);
        let ip = |i: usize| Ipv4Addr::from(0x2d00_0000 + i as u32);
        assert!((0..MAX_FEED).all(|i| f.admit(ip(i), 0)));
        assert!(!f.admit(ip(MAX_FEED), 1));
        assert!(f.admit(ip(0), 1), "one already in force is refreshed");
        assert_eq!(f.refused(), 1);
        // Once they expire there is room again.
        assert!((0..APPLY_CHUNK).any(|i| f.admit(ip(MAX_FEED + i), 200)));
    }

    // ---- applying a batch ----

    fn feed_ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(45, 134, 144, last)
    }

    // THE DEFECT. The kernel write's result was discarded, and the count was the
    // batch size less the addresses refused locally. So a map that is full, or
    // not writable, or not there, produced "N addresses condemned" having
    // blocked none of them -- while the perimeter's own block path, four hundred
    // lines away, alarms on exactly that failure. One rule, two behaviours, and
    // the silent one is on the path fed by a third party.
    #[test]
    fn a_refused_kernel_write_is_not_counted_as_condemned() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(
            &batch,
            |_| None,
            |_| false,
            |a| {
                if a == feed_ip(2) {
                    Err("map is full".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(
            out.blocked, 2,
            "an address the kernel refused was never condemned"
        );
        assert_eq!(
            out.failed,
            vec![(feed_ip(2), "map is full".to_string())],
            "and the refusal must be reportable, with its reason"
        );
    }

    // The whole feed refused is the case that matters most: the integration
    // looks healthy and protects nothing.
    #[test]
    fn a_feed_that_blocks_nothing_reports_nothing_condemned() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(&batch, |_| None, |_| false, |_| Err("no map".into()));
        assert_eq!(out.blocked, 0);
        assert_eq!(out.failed.len(), 3);
    }

    // NEGATIVE CONTROL. The happy path must be untouched: every address the
    // kernel accepted is still counted exactly once.
    #[test]
    fn every_accepted_address_is_still_counted_once() {
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(&batch, |_| None, |_| false, |_| Ok(()));
        assert_eq!(out.blocked, 3);
        assert!(out.failed.is_empty());
        assert!(out.exempt.is_empty());
        assert!(out.known.is_empty());
    }

    // NEGATIVE CONTROL. A local refusal is not a failure. Conflating the two
    // would turn every ignore-list hit into an alarm.
    #[test]
    fn a_local_refusal_is_not_a_kernel_failure() {
        let batch = [feed_ip(1), feed_ip(2)];
        let out = apply(
            &batch,
            |a| (a == feed_ip(1)).then(|| "10.0.0.0/8".to_string()),
            |a| a == feed_ip(2),
            |_| Ok(()),
        );
        assert_eq!(out.blocked, 0, "neither address reached the kernel");
        assert!(out.failed.is_empty(), "a refusal we made is not a failure");
        assert_eq!(out.exempt, vec![(feed_ip(1), "10.0.0.0/8".to_string())]);
        assert_eq!(out.known, vec![feed_ip(2)]);
    }

    // Precedence, and that a refused address touches nothing. The ignore list
    // outranks a learned registration, and neither reaches the map.
    #[test]
    fn a_refused_address_never_reaches_the_kernel() {
        let seen = std::cell::RefCell::new(Vec::new());
        let batch = [feed_ip(1), feed_ip(2), feed_ip(3)];
        let out = apply(
            &batch,
            |a| (a == feed_ip(1)).then(|| "10.0.0.0/8".to_string()),
            |a| a == feed_ip(1) || a == feed_ip(2),
            |a| {
                seen.borrow_mut().push(a);
                Ok(())
            },
        );
        assert_eq!(
            *seen.borrow(),
            vec![feed_ip(3)],
            "only the address nothing refused is written"
        );
        assert_eq!(
            out.exempt.len(),
            1,
            "the curated list outranks the learned registration"
        );
        assert!(out.known.iter().all(|a| *a != feed_ip(1)));
        assert_eq!(out.blocked, 1);
    }

    // An empty batch says nothing at all -- there is no line to print, and the
    // caller must not be told a total that did not move.
    #[test]
    fn an_empty_batch_condemns_nothing() {
        let out = apply(&[], |_| None, |_| false, |_| Ok(()));
        assert_eq!(out, Applied::default());
        assert_eq!(out.blocked, 0);
    }

    // The counter and the report must agree. A count that is not the number of
    // accepted writes is the defect in another shape.
    #[test]
    fn the_count_always_equals_the_writes_the_kernel_accepted() {
        for failing in 0..=4usize {
            let batch: Vec<Ipv4Addr> = (1..=4).map(feed_ip).collect();
            let out = apply(
                &batch,
                |_| None,
                |_| false,
                |a| {
                    if (a.octets()[3] as usize) <= failing {
                        Err("refused".into())
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(
                out.blocked as usize,
                4 - failing,
                "failing={failing}: condemned must equal the accepted writes"
            );
            assert_eq!(out.failed.len(), failing, "failing={failing}");
        }
    }
}
