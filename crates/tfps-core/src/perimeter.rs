//! Perimeter — noise removal by user-agent signature and URI shape.
//!
//! **It does not exist to catch fraud.** It exists to keep garbage out of the behavioural
//! baseline: if scanning feeds a pair's baseline, the model learns that a burst to a
//! strange destination is normal there, and the defence poisons itself (`SPEC.md` §7).
//!
//! It is also the **product's retention hook**: a packet removed here dies at `XDP_DROP`
//! and therefore **never appears in sngrep** — the operator installs it, opens a capture,
//! and the garbage is gone.
//!
//! Calibrated expectations, and they are modest: in the Java-era TFPS the user-agent rule
//! fired 260 times over 19 months, with the list frozen at 16 signatures for a decade. As
//! *detection* that is nearly useless — a competent attacker uses a normal UA. As a
//! **volume filter** it is adequate, because lazy scanners with default UAs are the vast
//! majority of packets.

/// Known tool signatures.
///
/// Inherited from the `dialplan` table (dpid 99997) of the 2023 TFPS, converted from regex
/// to simple matching — every one of them was a start anchor or a literal string, and a
/// prefix matcher avoids a regex dependency on the hot path.
static SIGNATURES: &[(&str, Match)] = &[
    ("sipcli", Match::Prefix),
    ("friendly", Match::Prefix),
    ("VaxUserAgent", Match::Prefix),
    ("VaxSIPUserAgent", Match::Prefix),
    ("sivus", Match::Prefix),
    ("Nsauditor", Match::Prefix),
    ("SipReg", Match::Prefix),
    ("Custom SIP", Match::Prefix),
    ("Nmap NSE", Match::Prefix),
    ("sipscan", Match::Prefix),
    ("sipsorcery", Match::Prefix),
    ("pplsip", Match::Prefix),
    ("SipClient", Match::Prefix),
    ("sipvicious", Match::Prefix),
    ("smap", Match::Exact),
    ("PBX", Match::Exact),
    ("Trixbox", Match::Exact),
    ("opensip", Match::Exact),
];

/// Injection patterns that show up in attack URIs.
///
/// Inherited from rule **R12** of the 2023 `tfps.m4`, which ran seven checks over `$au`,
/// `$ru`, `$rU`, `$fU`, `$fu` and `Contact`. Unlike a user-agent, this has **no innocent
/// explanation** in a dialled Request-URI: no real destination carries a single quote or
/// `--`. The engine deliberately scans only the Request-URI, not From/To user names, which
/// can legitimately be names (`o'brien@`, `select@`).
static INJECTION: &[&str] = &[
    "'",   // single quote — the classic
    "%27", // percent-encoded single quote
    "--",  // SQL comment
    "\\",  // escape
    "%24", // `$`
    "%60", // backtick
    "==", "?=?",   // seen in the field
    "union", // `UNION SELECT`
    "select", ";", // command separator outside a parameter
];

/// Scanner **identities** — markers that give a scanning source away in its `From`, `To`,
/// `Contact` or Request-URI, not in its `User-Agent`. Two kinds live here: research scanners
/// that **self-identify** (Censys, Shodan, LeakIX and friends publish who they are so people
/// can opt out — a real caller is never `@censys.io`), and tool/service domains that only a
/// scanner uses. Matched case-insensitively as a substring, so `censysinspect@censys.io`
/// and `<sip:...@sip5060.net>` are both caught.
///
/// Only the URI is read, never the display name, and a marker counts only as a whole word.
/// The caller of a transit call chooses the display name while the packet's source is the
/// carrier's trunk, so one call from "Amit Tiwari" (`iwar`) used to condemn the trunk.
///
/// The bar for adding one: it must not appear in legitimate traffic. Domains and tool names
/// clear it; a bare word like `test` or an extension like `100` does not, and is left out.
static SCANNER_IDS: &[&str] = &[
    // Research / measurement scanners that announce themselves.
    "censys.io",
    "censysinspect",
    "shodan.io",
    "shodan",
    "leakix",
    "l9scan",
    "l9tcpid",
    "internet-measurement.com",
    "internetmeasurement",
    "projectdiscovery",
    "binaryedge",
    "bufferover",
    "rapid7",
    "stretchoid",
    "netsystemsresearch",
    "onyphe",
    // Scanning tools/services that show up in From/To/Contact.
    "sip5060.net",
    "sipvicious",
    "friendly-scanner",
    "friendly-request",
    "sundayddr",
    "sipcli",
    "sipsak",
    "sip-scan",
    "siposkope",
    "sipptk",
    "vaxsipuseragent",
    "iwar",
    "warvox",
    "siprecon",
];

/// The ASCII characters of `s`, one bit each. A text holding a marker holds all of its
/// characters, so comparing two sets rules out nearly every marker without searching for it.
const fn ascii_set(s: &str) -> u128 {
    let b = s.as_bytes();
    let (mut set, mut i) = (0u128, 0);
    while i < b.len() {
        if b[i] < 128 {
            set |= 1 << b[i];
        }
        i += 1;
    }
    set
}

const fn ascii_sets<const N: usize>(markers: &[&str]) -> [u128; N] {
    let (mut sets, mut i) = ([0u128; N], 0);
    while i < N {
        sets[i] = ascii_set(markers[i]);
        i += 1;
    }
    sets
}

static INJECTION_SETS: [u128; INJECTION.len()] = ascii_sets(INJECTION);
static SCANNER_SETS: [u128; SCANNER_IDS.len()] = ascii_sets(SCANNER_IDS);

/// The markers that `text` has every character of.
fn candidates<'a>(
    text: &str,
    markers: &'a [&'static str],
    sets: &'a [u128],
) -> impl Iterator<Item = &'static str> + 'a {
    let have = ascii_set(text);
    markers
        .iter()
        .zip(sets)
        .filter(move |(_, set)| have & **set == **set)
        .map(|(m, _)| *m)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    /// Starts with the signature. Covers `^sipcli`, `^friendly`, and so on.
    Prefix,
    /// Equals the signature exactly. Covers `^PBX$`, `^Trixbox$`, `^opensip$` — anchored
    /// at both ends, because `PBX` as a prefix would match a real PBX's legitimate UA.
    Exact,
}

/// Noise filter, with per-signature counts.
///
/// The counting is not decoration: `SPEC.md` §12 requires reporting patterns that match
/// zero times. A signature that has not fired in three months is rotten, and the operator
/// needs to know — precisely what `fail2ban` never did.
#[derive(Debug, Clone)]
pub struct NoiseFilter {
    hits: Vec<u64>,
    /// Signatures added from a file, with their own counts.
    extra: Vec<(String, Match, u64)>,
    /// Injection patterns added from a file.
    extra_injection: Vec<String>,
    injections: u64,
    /// Scanner identity markers added from a file.
    extra_scanners: Vec<String>,
    scanner_hits: u64,
}

impl Default for NoiseFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseFilter {
    pub fn new() -> Self {
        Self {
            hits: vec![0; SIGNATURES.len()],
            extra: Vec::new(),
            extra_injection: Vec::new(),
            injections: 0,
            extra_scanners: Vec::new(),
            scanner_hits: 0,
        }
    }

    /// Does the user-agent match a known scanning-tool signature?
    ///
    /// Case-insensitive comparison: the 2023 TFPS had `^[sS][iI][vV][uU][sS]` written out
    /// by hand for exactly this reason.
    pub fn is_noise(&mut self, user_agent: Option<&str>) -> Option<&'static str> {
        let ua = user_agent?.trim();
        if ua.is_empty() {
            // A missing user-agent is common in legitimate traffic (the Java-era TFPS saw
            // 6,843 INVITEs with no UA). Absence is **not** noise.
            return None;
        }
        for (i, (sig, kind)) in SIGNATURES.iter().enumerate() {
            if matches_sig(ua, sig, *kind) {
                self.hits[i] += 1;
                return Some(sig);
            }
        }
        // File signatures come second: the built-ins keep the report's stable counts.
        for (sig, kind, n) in &mut self.extra {
            if matches_sig(ua, sig, *kind) {
                *n += 1;
                return Some("<file>");
            }
        }
        None
    }

    /// Signatures and how many times each matched, for the report.
    pub fn hits(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        SIGNATURES
            .iter()
            .zip(&self.hits)
            .map(|((sig, _), n)| (*sig, *n))
    }

    /// Adds a user-agent signature coming from a file.
    ///
    /// **It adds, never replaces.** A file that replaced would make an operator who writes
    /// three lines silently lose the 18 built-ins — a silent downgrade, precisely the
    /// failure this project condemns in `fail2ban`.
    ///
    /// Syntax: `text` matches by prefix; `=text` matches exactly (equivalent to `^…$`).
    pub fn add_signature(&mut self, raw: &str) {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            return;
        }
        let (kind, sig) = match raw.strip_prefix('=') {
            Some(rest) => (Match::Exact, rest.trim()),
            None => (Match::Prefix, raw),
        };
        if !sig.is_empty() {
            self.extra.push((sig.to_string(), kind, 0));
        }
    }

    /// Adds an injection pattern coming from a file.
    pub fn add_injection(&mut self, raw: &str) {
        let raw = raw.trim();
        if !raw.is_empty() && !raw.starts_with('#') {
            self.extra_injection.push(raw.to_ascii_lowercase());
        }
    }

    /// How many signatures the filter knows in total — built-ins plus file entries.
    pub fn signature_count(&self) -> (usize, usize) {
        (SIGNATURES.len(), self.extra.len())
    }

    pub fn injection_count(&self) -> (usize, usize) {
        (INJECTION.len(), self.extra_injection.len())
    }

    /// Does the URI carry an injection pattern?
    ///
    /// **Only the `user@host` part of each URI is examined**, and that boundary is the
    /// whole safety of this rule. Handing it the raw header value scans the *display name*
    /// too, where an apostrophe or a double hyphen is an ordinary surname: `"O'Brien"`,
    /// `"Smith--Jones"`, `"Select Cars Ltd"` were all condemned as SQL injection by the
    /// previous version — and a perimeter block takes the whole source IP off the network
    /// for an hour, so one call from the wrong customer removed their PBX.
    ///
    /// Nor is it applied to the whole message: `Via`, `User-Agent` and the SDP body contain
    /// legitimate characters that would match by accident.
    pub fn injection_in_uri(&mut self, uris: &[Option<&str>]) -> Option<&'static str> {
        for raw in uris.iter().flatten() {
            let Some(addr) = uri_addr(raw) else {
                continue;
            };
            let lower = addr.to_ascii_lowercase();
            // Everything before the `@` is the user part. Without one, only `tel:` has a
            // user; `sip:host` is a host alone.
            let (user, host) = match lower.split_once('@') {
                Some((u, h)) => (u, h),
                None => ("", lower.as_str()),
            };
            for pat in candidates(&lower, INJECTION, &INJECTION_SETS) {
                let hit = match pat {
                    ";" => has_foreign_param(user),
                    // `--` starts every internationalised host label (`xn--`), and these
                    // words sit inside real domains (`creditunion`).
                    "--" => user.contains(pat),
                    "union" | "select" => has_sql_word(user, pat),
                    _ => user.contains(pat) || host.contains(pat),
                };
                if hit {
                    self.injections += 1;
                    return Some(pat);
                }
            }
            for pat in &self.extra_injection {
                if lower.contains(pat.as_str()) {
                    self.injections += 1;
                    return Some("<file>");
                }
            }
        }
        None
    }

    pub fn injections(&self) -> u64 {
        self.injections
    }

    /// Does any field (`From`, `To`, `Contact`, Request-URI) carry a known scanner identity?
    ///
    /// Applies to **every method** — scanners announce themselves in `OPTIONS` as readily as
    /// in `INVITE` — and catches the self-identifying research scanners the user-agent list
    /// misses, because their tell is the domain, not the UA (Censys, Shodan, LeakIX…).
    pub fn scanner_id(&mut self, fields: &[Option<&str>]) -> Option<&'static str> {
        for field in fields.iter().flatten() {
            let Some(addr) = uri_addr(field) else {
                continue;
            };
            let lower = addr.to_ascii_lowercase();
            for id in candidates(&lower, SCANNER_IDS, &SCANNER_SETS) {
                if has_word(&lower, id) {
                    self.scanner_hits += 1;
                    return Some(id);
                }
            }
            for id in &self.extra_scanners {
                if has_word(&lower, id) {
                    self.scanner_hits += 1;
                    return Some("<file>");
                }
            }
        }
        None
    }

    /// Adds a scanner identity marker from a file (lower-cased for case-insensitive match).
    pub fn add_scanner(&mut self, raw: &str) {
        let raw = raw.trim();
        if !raw.is_empty() && !raw.starts_with('#') {
            self.extra_scanners.push(raw.to_ascii_lowercase());
        }
    }

    pub fn scanner_count(&self) -> (usize, usize) {
        (SCANNER_IDS.len(), self.extra_scanners.len())
    }

    pub fn scanner_hits(&self) -> u64 {
        self.scanner_hits
    }

    /// Signatures that never matched — the candidates for being rotten.
    pub fn cold_signatures(&self) -> Vec<&'static str> {
        self.hits()
            .filter(|(_, n)| *n == 0)
            .map(|(s, _)| s)
            .collect()
    }
}

/// How many **failed** authentications within the window condemn a source.
///
/// A failure is a request that **carried a credential** and was answered with another
/// `401`/`407`. That pairing is the whole signal, and it is what separates this from
/// counting challenges: every legitimate `REGISTER` receives a `401` with a nonce before
/// being resent with `Authorization`, so counting challenges would block every customer on
/// the network. A phone with the right password is challenged once and then succeeds; one
/// with the wrong password is challenged again, and again.
///
/// Five in ten minutes matches the `maxretry`/`findtime` defaults of the `fail2ban`
/// Asterisk jail — deliberately, since that threshold has a decade of field use behind it.
/// The difference is where the evidence comes from: the wire, immediately, instead of a log
/// file that the softswitch may not even be writing. Counted per AOR: a success for one
/// account must not wipe a run against another.
pub const AUTH_FAILURES_TO_BLOCK: usize = 5;

/// How many failed authentications condemn a source **whichever accounts they name**.
///
/// The per-AOR threshold alone is walked around by rotating accounts. Twenty leaves room for
/// an office behind one NAT with several misconfigured phones, each of which would reach
/// the per-AOR threshold first.
pub const AUTH_FAILURES_TOTAL_TO_BLOCK: usize = 20;

/// Window for the failure counter, in seconds.
pub const AUTH_FAILURE_WINDOW_SECS: u32 = 600;

/// Backstop: how many authenticated attempts within a short window condemn a source even
/// when **no response is ever observed**.
///
/// This exists because the failure rule needs to see the softswitch's `401`, and there are
/// real deployments where it never appears: a proxy that drops junk before authenticating
/// it (measured on the reference server: 1 outbound packet in 45 seconds, against hundreds
/// inbound), or a response path over TLS. Without this backstop, a credential-stuffing run
/// against such a server would meet a counter that structurally cannot rise — which is
/// precisely the silent blindness this project exists to avoid.
///
/// It is looser than the failure rule because it cannot tell success from failure, only
/// volume: a legitimate phone sends one per registration cycle, typically every 300 s.
pub const AUTH_ATTEMPTS_TO_BLOCK: usize = 50;

/// Window for the backstop above, in seconds.
///
/// Measured on the reference server: **2 challenges in 45 s** of legitimate traffic, about
/// 2.7/min. Fifty per minute leaves roughly 18× headroom. A large NAT aggregating many
/// phones can still approach it — which is why the rule is a backstop, the block is
/// temporary, and a NAT belongs in `ignoreip`.
pub const AUTH_WINDOW_SECS: u32 = 60;

/// A sliding count of the last `N` events, sized exactly to the threshold it serves.
///
/// If the oldest of `N` timestamps is still inside the window, the threshold has been
/// reached — so nothing older than the last `N` events ever needs storing. Constant memory
/// per source, no allocation, and no background sweep.
#[derive(Debug, Clone)]
pub struct SlidingCount<const N: usize> {
    stamps: [u32; N],
    len: u8,
    next: u8,
}

impl<const N: usize> Default for SlidingCount<N> {
    fn default() -> Self {
        Self {
            stamps: [0; N],
            len: 0,
            next: 0,
        }
    }
}

impl<const N: usize> SlidingCount<N> {
    /// Records an event and reports how many fall inside `span`, and whether that reached
    /// `N`.
    pub fn record(&mut self, now: u32, span: u32) -> (u32, bool) {
        self.stamps[self.next as usize] = now;
        self.next = ((self.next as usize + 1) % N) as u8;
        if (self.len as usize) < N {
            self.len += 1;
        }
        let n = self.count_within(now, span);
        (n, n as usize >= N)
    }

    /// How many events fall inside `span`, without recording one.
    pub fn count_within(&self, now: u32, span: u32) -> u32 {
        self.stamps[..self.len as usize]
            .iter()
            .filter(|s| now.saturating_sub(**s) < span)
            .count() as u32
    }

    /// Forgets everything. Called when a credential is **accepted**: a success means the
    /// earlier rejections were someone typing a password wrong, not an attack.
    pub fn clear(&mut self) {
        self.len = 0;
        self.next = 0;
    }
}

/// The last `N` events of one source inside a window, each tagged with an AOR hash.
///
/// Always compact: expired and removed entries give their slot back. A ring that only marked
/// them empty let a source with one valid account push its own evidence out, by spending a
/// slot on every success.
#[derive(Debug, Clone)]
struct Recent<const N: usize> {
    entries: [(u64, u32); N],
    len: usize,
}

impl<const N: usize> Default for Recent<N> {
    fn default() -> Self {
        Self {
            entries: [(0, 0); N],
            len: 0,
        }
    }
}

impl<const N: usize> Recent<N> {
    fn live(&self) -> &[(u64, u32)] {
        &self.entries[..self.len]
    }

    fn retain(&mut self, keep: impl Fn(&(u64, u32)) -> bool) {
        let mut kept = 0;
        for i in 0..self.len {
            if keep(&self.entries[i]) {
                self.entries[kept] = self.entries[i];
                kept += 1;
            }
        }
        self.len = kept;
    }

    /// Drops what left the window, then appends. When full, the oldest gives way.
    fn push(&mut self, id: u64, now: u32, span: u32) {
        self.retain(|(_, t)| now.saturating_sub(*t) < span);
        if self.len == N {
            self.entries.copy_within(1.., 0);
            self.len -= 1;
        }
        self.entries[self.len] = (id, now);
        self.len += 1;
    }
}

/// The distinct extensions (AORs) one source has probed with REGISTER inside a window,
/// tracked by a hash of the target user with capacity `N`.
///
/// The count is of *distinct* extensions, not raw attempts, and that is the whole safety
/// argument: a legitimate endpoint registers its own one — or, for a multi-line device, its
/// own few — AOR(s), so it never climbs however many times it retransmits or re-registers,
/// and whether or not its responses are ever captured. Only a source spraying REGISTERs
/// across many *different* extensions rises, which is the definition of enumeration.
#[derive(Debug, Default)]
pub struct RegProbes<const N: usize>(Recent<N>);

impl<const N: usize> RegProbes<N> {
    /// Records a probe against extension `id` (a hash of the AOR) at `now`, and returns how
    /// many *distinct* extensions fall inside `span`. A repeat of an extension already inside
    /// the window refreshes it without growing the count — so retransmissions and periodic
    /// re-registrations of the same AOR never accumulate.
    pub fn record(&mut self, id: u64, now: u32, span: u32) -> u32 {
        self.remove(id);
        self.0.push(id, now, span);
        self.0.len as u32
    }

    /// Forgets one accepted AOR. A success for one extension must not wipe the probes of
    /// every other extension: that was the enumeration bypass.
    pub fn remove(&mut self, id: u64) {
        self.0.retain(|(i, _)| *i != id);
    }
}

/// Failed authentications for one source, counted **per AOR** and in total.
///
/// A single successful login must not wipe failures recorded while guessing a *different*
/// account: an attacker holding one valid credential could otherwise alternate it with
/// guesses and keep the counter at zero forever.
///
/// The capacity is the total threshold. Until that many failures are inside the window all
/// of them are held, so the per-AOR count is exact; from then on the total itself fires.
#[derive(Debug, Clone, Default)]
pub struct AuthFailures(Recent<AUTH_FAILURES_TOTAL_TO_BLOCK>);

/// Tags an entry of [`AuthFailures`] as ambiguous, so it is not counted with its AOR's own.
const AMBIGUOUS: u64 = 1 << 63;

impl AuthFailures {
    /// Records a rejection for `aor`. Reports the count that matters — the total once it
    /// reached its own threshold, this AOR's otherwise — and whether it condemns.
    pub fn record(&mut self, aor: u64, now: u32, span: u32) -> (u32, bool) {
        self.0.push(aor, now, span);
        let total = self.0.len;
        if total >= AUTH_FAILURES_TOTAL_TO_BLOCK {
            return (total as u32, true);
        }
        let n = self.0.live().iter().filter(|(a, _)| *a == aor).count();
        (n as u32, n >= AUTH_FAILURES_TO_BLOCK)
    }

    /// Records a refusal that may not be about the password. It counts towards the total
    /// and never towards this AOR's own threshold.
    pub fn record_ambiguous(&mut self, aor: u64, now: u32, span: u32) -> (u32, bool) {
        self.0.push(aor ^ AMBIGUOUS, now, span);
        let total = self.0.len;
        (total as u32, total >= AUTH_FAILURES_TOTAL_TO_BLOCK)
    }

    /// Forgets the failures for one accepted AOR, ambiguous ones included.
    pub fn clear_aor(&mut self, aor: u64) {
        self.0.retain(|(a, _)| *a != aor && *a != aor ^ AMBIGUOUS);
    }
}

/// Authenticated attempts for one source, regardless of outcome. The volume backstop.
pub type AuthAttempts = SlidingCount<AUTH_ATTEMPTS_TO_BLOCK>;

fn matches_sig(ua: &str, sig: &str, kind: Match) -> bool {
    match kind {
        // Byte comparison, not `ua[..sig.len()]`: the User-Agent is arbitrary UTF-8 and a
        // multibyte character straddling the signature length would panic the daemon.
        Match::Prefix => {
            ua.len() >= sig.len() && ua.as_bytes()[..sig.len()].eq_ignore_ascii_case(sig.as_bytes())
        }
        Match::Exact => ua.eq_ignore_ascii_case(sig),
    }
}

/// The `user@host` of a SIP URI, with the display name and the header parameters removed.
///
/// Everything this rule inspects passes through here. The display name is free text an
/// end-user chose; the parameters (`;tag=`, `;transport=tcp`) are structured and
/// legitimate. Injection lands in the user part or the host, and nowhere else.
fn uri_addr(value: &str) -> Option<&str> {
    // A `From`/`To` value is `[display-name] <addr-spec> *(;param)`, or a bare `addr-spec`
    // with its own `*(;param)`. The scan must reach `user@host` and nothing else.
    let inner = crate::sip::addr_spec(value);
    let start = crate::sip::find_scheme(inner)?;
    let rest = &inner[start..];

    // The boundary between the address and its parameters is the `@`: a `;` *before* it is
    // userinfo — a real attack shape, `sip:a;drop@host` — and must be kept; a `;` *after*
    // the host is a legitimate URI parameter (`;transport=tcp`) and is dropped. `>` and
    // whitespace always end it; `?` never does (`sip:?=?@host` is an attack).
    let host_from = rest.find('@').map(|i| i + 1).unwrap_or(0);
    let tail = rest[host_from..]
        .find(['>', ';', ' ', '\t'])
        .map(|i| host_from + i)
        .unwrap_or(rest.len());
    Some(&rest[..tail])
}

/// Parameters a user part may legitimately carry: number portability and trunk groups
/// (RFC 3966, RFC 4694, RFC 4904) and the calling-party ones carriers add.
const USER_PARAMS: &[&str] = &[
    "npdi",
    "rn",
    "rn-context",
    "cic",
    "cic-context",
    "phone-context",
    "ext",
    "isub",
    "isub-encoding",
    "postd",
    "enumdi",
    "tgrp",
    "trunk-context",
    "cpc",
    "oli",
];

/// Does the user part carry a `;` that is not one of the known telephone parameters?
fn has_foreign_param(user: &str) -> bool {
    user.split(';').skip(1).any(|p| {
        let name = p.split('=').next().unwrap_or("");
        !USER_PARAMS.contains(&name)
    })
}

/// Is `word` present with no letter or digit touching it on either side?
fn has_word(text: &str, word: &str) -> bool {
    // The plain search answers first: nearly every message has none of the markers.
    text.contains(word) && word_neighbours(text, word).next().is_some()
}

/// A SQL keyword used **as SQL**: a whole word next to something that separates tokens in a
/// statement. A name such as `credit.union` or a user called `select` is neither.
fn has_sql_word(user: &str, word: &str) -> bool {
    if !user.contains(word) {
        return false;
    }
    let decoded = percent_decode(user);
    let separates = |c: Option<char>| {
        c.is_some_and(|c| {
            c.is_whitespace() || matches!(c, '+' | '/' | '*' | '(' | ')' | '\'' | '"')
        })
    };
    let found = word_neighbours(&decoded, word).any(|(a, b)| separates(a) || separates(b));
    found
}

/// The characters on each side of every whole-word occurrence of `word`.
fn word_neighbours<'a>(
    text: &'a str,
    word: &'a str,
) -> impl Iterator<Item = (Option<char>, Option<char>)> + 'a {
    text.match_indices(word)
        .map(move |(i, _)| {
            (
                text[..i].chars().next_back(),
                text[i + word.len()..].chars().next(),
            )
        })
        .filter(|(a, b)| {
            let touches = |c: &Option<char>| c.is_some_and(|c| c.is_alphanumeric());
            !touches(a) && !touches(b)
        })
}

/// Decodes `%XX`, each byte read as one character. Enough to find ASCII separators.
fn percent_decode(s: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], hex(b.get(i + 1)), hex(b.get(i + 2))) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8 as char);
                i += 3;
            }
            _ => {
                out.push(b[i] as char);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_the_classic_scanners() {
        let mut f = NoiseFilter::new();
        for ua in [
            "friendly-scanner",
            "sipcli/v1.8",
            "pplsip",
            "sipvicious 0.3.3",
            "Nmap NSE",
            "VaxSIPUserAgent/3.0",
        ] {
            assert!(f.is_noise(Some(ua)).is_some(), "should catch {ua}");
        }
    }

    #[test]
    fn does_not_catch_a_legitimate_user_agent() {
        let mut f = NoiseFilter::new();
        for ua in [
            "Grandstream GXP2140 1.0.9.14",
            "Asterisk PBX 18.9.0",
            "Z 5.5.5 rv2.10.16.6",
            "OpenSIPS (3.2.0 (x86_64/linux))",
            "Cisco-SIPGateway/IOS-12.x",
            "FPBX-2.8.1(1.8.20.0)",
        ] {
            assert!(f.is_noise(Some(ua)).is_none(), "false positive on {ua}");
        }
    }

    #[test]
    fn double_anchoring_avoids_a_false_positive_on_a_real_pbx() {
        let mut f = NoiseFilter::new();
        // `^PBX$` from the 2023 TFPS: only a UA that is exactly "PBX" is a scanner.
        assert!(f.is_noise(Some("PBX")).is_some());
        assert!(f.is_noise(Some("PBX Asterisk 18")).is_none());
        assert!(f.is_noise(Some("opensip")).is_some());
        assert!(f.is_noise(Some("OpenSIPS (3.2.0)")).is_none());
    }

    #[test]
    fn a_multibyte_user_agent_does_not_panic() {
        // The prefix matcher compares bytes. An earlier `ua[..sig.len()]` panicked when a
        // multibyte character straddled a signature length; one UDP packet could abort the
        // daemon and (on restart) drop the unpinned XDP block map.
        let mut f = NoiseFilter::new();
        for ua in ["aaaaaé", "éééé", "xéxx", "Grandstream GXP2140"] {
            assert!(f.is_noise(Some(ua)).is_none(), "{ua}");
        }
        // Non-ASCII after a real signature still matches.
        assert!(f.is_noise(Some("sipcli/é")).is_some());
    }

    #[test]
    fn a_missing_user_agent_is_not_noise() {
        // The Java-era TFPS saw 6,843 legitimate INVITEs with no user-agent. Treating
        // absence as noise would discard good traffic — and poison the volume measurement.
        let mut f = NoiseFilter::new();
        assert!(f.is_noise(None).is_none());
        assert!(f.is_noise(Some("")).is_none());
        assert!(f.is_noise(Some("   ")).is_none());
    }

    #[test]
    fn case_does_not_matter() {
        let mut f = NoiseFilter::new();
        assert!(f.is_noise(Some("SIPVICIOUS")).is_some());
        assert!(f.is_noise(Some("SiVuS")).is_some());
    }

    #[test]
    fn catches_injection_in_a_uri() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001'@pbx.com",
            "sip:admin--@pbx.com",
            "sip:x%27or%271%27=%271@pbx.com",
            "sip:?=?@pbx.com",
            "sip:1 union select@pbx.com",
            "sip:a;drop@pbx.com",
            "SIP:1001'@pbx.com",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "should catch injection in {uri}"
            );
        }
        assert_eq!(f.injections(), 7);
    }

    #[test]
    fn does_not_catch_a_legitimate_uri() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001@pbx.example.com",
            "<sip:5511999998888@gw.example.com>;tag=abc123",
            "sip:200@10.0.0.5:5060;transport=udp",
            "\"Ext 200\" <sip:200@pbx.com>;tag=x",
            "sip:+5511999998888@carrier.net;user=phone",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_none(),
                "false positive on {uri}"
            );
        }
    }

    #[test]
    fn a_parameter_semicolon_is_not_injection() {
        // `;tag=`, `;transport=` and `;user=phone` are legitimate and frequent. It only
        // counts when the `;` sits in the user part, before the `@`.
        let mut f = NoiseFilter::new();
        assert!(f
            .injection_in_uri(&[Some("sip:200@pbx.com;transport=tcp")])
            .is_none());
        assert!(f.injection_in_uri(&[Some("sip:20;0@pbx.com")]).is_some());
    }

    #[test]
    fn ordinary_display_names_are_not_sql_injection() {
        // Every one of these was blocked by the first version of this rule, because it was
        // handed the whole header value. A perimeter block condemns the source IP for an
        // hour: one call from a customer called O'Brien removed their PBX from the network.
        let mut f = NoiseFilter::new();
        for from in [
            "\"O'Brien\" <sip:1001@pbx.example.com>;tag=abc",
            "\"Smith--Jones\" <sip:1002@pbx.example.com>;tag=abc",
            "\"Sébastien D'Arcy\" <sip:1003@pbx.example.com>;tag=abc",
            "\"Select Cars Ltd\" <sip:1004@pbx.example.com>;tag=abc",
            "\"Credit Union Desk\" <sip:1005@pbx.example.com>;tag=abc",
            "\"Ext == 200\" <sip:1006@pbx.example.com>;tag=abc",
            // A display name that itself contains a URI must not smuggle the scan back
            // into free text.
            "\"call sip:o'brien now\" <sip:1007@pbx.example.com>;tag=abc",
        ] {
            assert_eq!(
                f.injection_in_uri(&[Some("sip:00442039967796@pbx"), Some(from)]),
                None,
                "display name wrongly condemned: {from}"
            );
        }
    }

    #[test]
    fn a_display_name_cannot_hide_an_attack_uri_from_the_scan() {
        // The first fix scoped to the bracketed URI, which a crafted display name could
        // capture: `"<x>" <sip:...>` put the brackets inside the quoted name. These must
        // still be caught.
        let mut f = NoiseFilter::new();
        for uri in [
            "\"<unknown>\" <sip:1001'--@pbx.com>;tag=x",
            "\"Anonymous <hidden>\" <sip:x'or'1'='1@pbx.com>",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "attack hidden behind a display name: {uri}"
            );
        }
    }

    #[test]
    fn a_display_name_that_merely_contains_sip_is_not_an_attack() {
        // The addr-spec is the bracketed URI, not the `sip:` that happens to sit in a
        // quoted name. `"call sip:me; now" <sip:1001@pbx.com>` is a legitimate call.
        let mut f = NoiseFilter::new();
        assert_eq!(
            f.injection_in_uri(&[Some("\"call sip:me; now\" <sip:1001@pbx.com>")]),
            None
        );
    }

    #[test]
    fn a_semicolon_in_a_display_name_is_not_an_attack() {
        // The `;` check must not read the display name, or an ordinary punctuated name
        // trips it.
        let mut f = NoiseFilter::new();
        assert_eq!(
            f.injection_in_uri(&[Some("\"Reception; front desk\" <sip:1001@pbx.com>")]),
            None
        );
    }

    #[test]
    fn an_attack_in_the_user_part_still_fires_after_the_narrowing() {
        // The narrowing must not cost detection: these are the real attack shapes.
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1001'@pbx.com",
            "sip:admin--@pbx.com",
            "sip:x%27or%271%27=%271@pbx.com",
            "sip:?=?@pbx.com",
            "<sip:1 union select@pbx.com>",
            "sip:a;drop@pbx.com",
        ] {
            assert!(
                f.injection_in_uri(&[Some(uri)]).is_some(),
                "attack no longer detected: {uri}"
            );
        }
    }

    #[test]
    fn self_identifying_scanners_are_caught_by_identity() {
        let mut f = NoiseFilter::new();
        // The user's real example: Censys OPTIONS, identified by From/To, not the UA.
        assert_eq!(
            f.scanner_id(&[
                Some("sip:test.echo@sip5060.net"),
                Some("<sip:censysinspect@censys.io>")
            ]),
            Some("sip5060.net")
        );
        assert!(f
            .scanner_id(&[Some("\"censysinspect\" <sip:probe@censys.io>")])
            .is_some());
        assert!(f.scanner_id(&[Some("<sip:100@shodan.io>")]).is_some());
        assert!(f
            .scanner_id(&[Some("<sip:s@internet-measurement.com>")])
            .is_some());
        assert!(f.scanner_id(&[Some("<sip:x@sipvicious.pro>")]).is_some());
        // A legitimate caller is not a scanner.
        assert!(f
            .scanner_id(&[
                Some("sip:5511999998888@carrier.com"),
                Some("<sip:1001@pbx.example.com>")
            ])
            .is_none());
        let mut g = NoiseFilter::new();
        g.add_scanner("mynewscanner.example");
        assert_eq!(
            g.scanner_id(&[Some("<sip:a@mynewscanner.example>")]),
            Some("<file>")
        );
    }

    #[test]
    fn ordinary_numbers_and_hosts_are_not_injection() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:+12025551212;npdi;rn=+12025550100@pbx;user=phone",
            "sip:1234;phone-context=+1@pbx",
            "sip:100@xn--mnchen-3ya.example",
            "sip:100@pbx.creditunion.example",
            "sip:pbx.select-telecom.example",
            "sip:credit.union@pbx",
            "sip:select@pbx",
        ] {
            assert_eq!(f.injection_in_uri(&[Some(uri)]), None, "{uri}");
        }
    }

    #[test]
    fn sql_is_still_injection_however_it_is_spaced() {
        let mut f = NoiseFilter::new();
        for uri in [
            "sip:1%20union%20all@pbx",
            "sip:1/**/union/**/all@pbx",
            "sip:1+select+x@pbx",
            "sip:1;npdi;drop@pbx",
            "sip:1;npdi drop@pbx",
            "sip:100@pbx'",
        ] {
            assert!(f.injection_in_uri(&[Some(uri)]).is_some(), "{uri}");
        }
    }

    #[test]
    fn a_caller_name_never_condemns_the_trunk_that_carried_it() {
        let mut f = NoiseFilter::new();
        for from in [
            "\"AMIT TIWARI\" <sip:1001@carrier.example>;tag=x",
            "\"Rapid7 Helpdesk\" <sip:1001@carrier.example>;tag=x",
            "\"sipvicious\" <sip:1001@carrier.example>;tag=shodan",
            "\"x\\\" <sip:a@shodan.io>\" <sip:1001@carrier.example>",
            "<sip:tiwari@carrier.example>",
        ] {
            assert_eq!(f.scanner_id(&[Some(from)]), None, "{from}");
        }
    }

    #[test]
    fn rotating_accounts_reaches_the_total() {
        let mut f = AuthFailures::default();
        let fired = (0..AUTH_FAILURES_TOTAL_TO_BLOCK as u32)
            .position(|i| f.record(u64::from(i % 5), i, AUTH_FAILURE_WINDOW_SECS).1);
        assert_eq!(fired, Some(AUTH_FAILURES_TOTAL_TO_BLOCK - 1));
    }

    #[test]
    fn a_success_cannot_push_other_evidence_out() {
        // One valid account (99) is used between guesses, to spend slots.
        let mut f = AuthFailures::default();
        let mut p = RegProbes::<16>::default();
        let (mut failed, mut probed) = (false, 0);
        for i in 0..10u32 {
            failed |= f.record(1, i, 600).1;
            probed = p.record(u64::from(i), i, 600);
            for _ in 0..4 {
                f.record(99, i, 600);
                f.clear_aor(99);
                p.record(99, i, 600);
                p.remove(99);
            }
        }
        assert!(failed);
        assert_eq!(probed, 10);
    }

    #[test]
    fn a_file_adds_and_never_replaces() {
        let mut f = NoiseFilter::new();
        f.add_signature("MyLocalScanner");
        f.add_signature("=ExactlyThis");
        f.add_signature("# ignored comment");
        f.add_signature("   ");

        // The new one works…
        assert!(f.is_noise(Some("MyLocalScanner/2.0")).is_some());
        assert!(f.is_noise(Some("ExactlyThis")).is_some());
        assert!(
            f.is_noise(Some("ExactlyThis and more")).is_none(),
            "= is double-anchored"
        );
        // …and the built-ins still apply. That is the point: it adds, it does not replace.
        assert!(f.is_noise(Some("friendly-scanner")).is_some());
        assert_eq!(
            f.signature_count(),
            (18, 2),
            "comments and blanks do not count"
        );
    }

    #[test]
    fn file_injection_patterns_also_add() {
        let mut f = NoiseFilter::new();
        f.add_injection("xp_cmdshell");
        assert!(f
            .injection_in_uri(&[Some("sip:a xp_cmdshell b@x")])
            .is_some());
        assert!(
            f.injection_in_uri(&[Some("sip:1001'@x")]).is_some(),
            "the built-in still fires"
        );
        assert_eq!(f.injection_count(), (11, 1));
    }

    #[test]
    fn the_legitimate_digest_challenge_does_not_fire() {
        // A phone registers every 300 s. Even across a full hour it comes nowhere close to
        // the volume backstop.
        let mut a = AuthAttempts::default();
        for cycle in 0..12u32 {
            let (_, blocks) = a.record(cycle * 300, AUTH_WINDOW_SECS);
            assert!(!blocks, "periodic legitimate registration must never block");
        }
    }

    #[test]
    fn the_volume_backstop_fires() {
        let mut a = AuthAttempts::default();
        let mut fired = false;
        for i in 0..AUTH_ATTEMPTS_TO_BLOCK as u32 {
            let (_, b) = a.record(1000 + i, AUTH_WINDOW_SECS); // one per second
            fired = b;
        }
        assert!(fired, "20 attempts in 20 s must block");
    }

    #[test]
    fn five_rejected_credentials_condemn_the_source() {
        // The rule that matters: rejections, not challenges. Five in ten minutes is the
        // fail2ban default, and a run of guesses reaches it easily.
        let mut f = AuthFailures::default();
        let mut fired = false;
        for i in 0..AUTH_FAILURES_TO_BLOCK as u32 {
            let (_, b) = f.record(1001, 1000 + i * 30, AUTH_FAILURE_WINDOW_SECS);
            fired = b;
        }
        assert!(fired, "5 rejected credentials in 10 minutes must block");
    }

    #[test]
    fn an_accepted_credential_forgets_the_earlier_rejections() {
        // Someone mistyping a password four times and then getting it right must not be
        // blocked by their next mistake an hour later. Only a *run* of failures is an
        // attack.
        let mut f = AuthFailures::default();
        for i in 0..(AUTH_FAILURES_TO_BLOCK as u32 - 1) {
            assert!(!f.record(1001, 1000 + i, AUTH_FAILURE_WINDOW_SECS).1);
        }
        f.clear_aor(1001);
        let (n, blocks) = f.record(1001, 1100, AUTH_FAILURE_WINDOW_SECS);
        assert_eq!(n, 1, "the successful login wiped the slate");
        assert!(!blocks);
    }

    #[test]
    fn the_window_slides_instead_of_resetting() {
        let mut a = AuthAttempts::default();
        // 19 attempts, not enough.
        for i in 0..(AUTH_ATTEMPTS_TO_BLOCK as u32 - 1) {
            assert!(!a.record(1000 + i, AUTH_WINDOW_SECS).1);
        }
        // Much later, an isolated attempt must not add up with the old ones.
        let (n, blocks) = a.record(1000 + AUTH_WINDOW_SECS * 3, AUTH_WINDOW_SECS);
        assert_eq!(n, 1);
        assert!(!blocks);
    }

    #[test]
    fn counts_per_signature_and_reports_the_cold_ones() {
        let mut f = NoiseFilter::new();
        f.is_noise(Some("friendly-scanner"));
        f.is_noise(Some("friendly-scanner"));
        f.is_noise(Some("sipcli/v1.8"));

        let hot: Vec<_> = f.hits().filter(|(_, n)| *n > 0).collect();
        assert_eq!(hot.len(), 2);
        assert!(hot.contains(&("friendly", 2)));
        assert!(hot.contains(&("sipcli", 1)));

        // The rest never matched — that is what the report needs to say.
        assert!(f.cold_signatures().contains(&"pplsip"));
        assert!(!f.cold_signatures().contains(&"friendly"));
    }
}
