//! Just enough SIP parsing for TFPS — and nothing beyond it.
//!
//! This module is **not a SIP stack**. It extracts from a datagram the fields the system
//! needs to decide and to forge a response, and ignores everything else. The boundary is in
//! `SPEC.md` §1: *it does not speak SIP beyond forging responses*.
//!
//! Parsing borrows from the input buffer (zero-copy) unless a header is folded; then only
//! that header is joined into an owned string. The decision path runs per international
//! INVITE, so the common case does not allocate.

use std::borrow::Cow;

/// SIP method. Only the ones the system observes; everything else is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Invite,
    Register,
    Bye,
    Cancel,
    Ack,
    Options,
    Other,
}

impl Method {
    fn from_token(tok: &str) -> Self {
        // SIP methods are case-sensitive and uppercase (RFC 3261 §7.1).
        match tok {
            "INVITE" => Self::Invite,
            "REGISTER" => Self::Register,
            "BYE" => Self::Bye,
            "CANCEL" => Self::Cancel,
            "ACK" => Self::Ack,
            "OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }
}

/// A SIP request, borrowing from the original buffer.
///
/// The `via`, `from`, `to`, `call_id` and `cseq` fields are kept **raw** because forging a
/// response reuses them literally (RFC 3261 §17.1.3, and `SPEC.md` §8). Not normalising
/// here is deliberate: rewriting what you are about to copy back only creates room for
/// error.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub method: Method,
    /// Raw Request-URI, exactly as it arrived on the request line.
    pub request_uri: &'a str,
    /// User part of the Request-URI — the dialled number, still **not canonical**.
    pub request_user: Option<&'a str>,
    pub via: Option<Cow<'a, str>>,
    pub from: Option<Cow<'a, str>>,
    pub to: Option<Cow<'a, str>>,
    pub call_id: Option<Cow<'a, str>>,
    pub cseq: Option<Cow<'a, str>>,
    pub user_agent: Option<Cow<'a, str>>,
    pub p_asserted_identity: Option<Cow<'a, str>>,
    /// The credential presented. Its **presence** is the brute-force signal: a `REGISTER`
    /// carrying `Authorization` is a password attempt, whereas the `401` preceding it is
    /// just the normal challenge.
    pub authorization: Option<Cow<'a, str>>,
    /// A line continuation occurred and was joined into the header value (RFC 3261 §7.3.1).
    pub folded: bool,
    /// The first duplicated singleton header (From/To/Call-ID/CSeq/User-Agent/...); a
    /// second copy makes the message ambiguous, so the engine condemns it rather than
    /// guessing which copy the softswitch will use.
    pub duplicate: Option<&'static str>,
}

impl<'a> Request<'a> {
    /// User part of `From` — the A-number, an **unverified assertion** by the sender (see
    /// `CONTEXT.md`, entry "A-number").
    pub fn from_user(&self) -> Option<&str> {
        self.from.as_deref().and_then(uri_user)
    }

    /// User part of `To` — for a REGISTER, the extension (AOR) being registered. The
    /// registration-scan rule counts how many *distinct* ones a single source probes.
    pub fn to_user(&self) -> Option<&str> {
        self.to.as_deref().and_then(uri_user)
    }

    /// The `From` tag, needed to match a forged response.
    pub fn from_tag(&self) -> Option<&str> {
        self.from.as_deref().and_then(|v| param(v, "tag"))
    }

    /// The topmost `Via` `branch` — the transaction matcher of RFC 3261 §17.1.3.
    pub fn via_branch(&self) -> Option<&str> {
        self.via.as_deref().and_then(|v| param(v, "branch"))
    }

    /// Did this request carry a credential?
    ///
    /// **This is the whole authentication signal.** A request without one that receives a
    /// `401` is the normal digest handshake; a request *with* one that receives a `401` is
    /// a rejected password.
    pub fn is_authenticated_attempt(&self) -> bool {
        self.authorization.is_some()
    }
}

/// Extracts the user part from a SIP URI embedded in a header value.
///
/// The display name is free text and may itself contain `sip:`; it is skipped first, the
/// bracketed addr-spec is preferred, and the scheme is matched case-insensitively. Returns
/// a slice into `value`.
fn uri_user(value: &str) -> Option<&str> {
    let v = value.trim_start();
    let after_name = match v.strip_prefix('"') {
        Some(rest) => match rest.find('"') {
            Some(q) => &rest[q + 1..],
            None => rest,
        },
        None => v,
    };
    let inner = match (after_name.find('<'), after_name.find('>')) {
        (Some(a), Some(b)) if b > a => &after_name[a + 1..b],
        _ => after_name,
    };
    let start = find_scheme(inner)?;
    let rest = &inner[start..];
    let end = rest.find('@').unwrap_or_else(|| {
        rest.find(|c: char| c == '>' || c == ';' || c == '?' || c.is_whitespace())
            .unwrap_or(rest.len())
    });
    let user = &rest[..end];
    if user.is_empty() {
        None
    } else {
        Some(user)
    }
}

/// Byte offset just after a case-insensitive `sip:` / `sips:` / `tel:` scheme.
pub(crate) fn find_scheme(value: &str) -> Option<usize> {
    for scheme in ["sip:", "sips:", "tel:"] {
        if let Some(i) = find_ascii_ci(value, scheme) {
            return Some(i + scheme.len());
        }
    }
    None
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .as_bytes()
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Extracts a `;name=value` parameter from a header value.
fn param<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    for part in value.split(';').skip(1) {
        let part = part.trim();
        // A valueless parameter such as `;rport` is legal and must not hide a later
        // `;branch=...`; skip it instead of abandoning the whole header.
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(name) {
            let v = v.trim();
            let end = v
                .find(|c: char| c == ',' || c == '>' || c.is_whitespace())
                .unwrap_or(v.len());
            return Some(&v[..end]);
        }
    }
    None
}

/// The lines of a message, ended by `\r\n` or by the bare `\n` some stacks send.
///
/// Splits where `str::lines` does, but finds the line ends with `memchr`: every byte of the
/// headers is searched for one, so this search decides how fast the parser is.
struct Lines<'a>(Option<&'a str>);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let rest = self.0?;
        let Some(end) = memchr::memchr(b'\n', rest.as_bytes()) else {
            self.0 = None;
            return Some(rest);
        };
        self.0 = Some(&rest[end + 1..]);
        let line = &rest[..end];
        Some(line.strip_suffix('\r').unwrap_or(line))
    }
}

/// Splits a header line into its trimmed name and value; `None` when it has no colon.
fn split_header(line: &str) -> Option<(&str, &str)> {
    // A name is a few bytes long, so a plain loop finds the colon sooner than a search
    // built for long text.
    let colon = line.bytes().position(|b| b == b':')?;
    Some((trim(&line[..colon]), trim(&line[colon + 1..])))
}

/// `str::trim`, with a shortcut for the usual header: at most one leading space, then
/// visible ASCII at both ends. Anything else, Unicode whitespace included, takes the full
/// path, so the result is always that of `str::trim`.
fn trim(s: &str) -> &str {
    let s = s.strip_prefix(' ').unwrap_or(s);
    match s.as_bytes() {
        [first, .., last] if first.is_ascii_graphic() && last.is_ascii_graphic() => s,
        _ => s.trim(),
    }
}

/// The headers this module reads; every other one is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    Via,
    From,
    To,
    CallId,
    CSeq,
    UserAgent,
    PAssertedIdentity,
    Authorization,
    ProxyAuthorization,
}

impl Header {
    /// Recognises a header name in any case, or its compact form from RFC 3261 §20.
    ///
    /// The length is looked at first, so a header this module does not read costs at most
    /// two comparisons.
    fn from_name(name: &str) -> Option<Self> {
        let candidates: &[Self] = match name.len() {
            1 => {
                return match name.as_bytes()[0].to_ascii_lowercase() {
                    b'v' => Some(Self::Via),
                    b'f' => Some(Self::From),
                    b't' => Some(Self::To),
                    b'i' => Some(Self::CallId),
                    _ => None,
                }
            }
            2 => &[Self::To],
            3 => &[Self::Via],
            4 => &[Self::From, Self::CSeq],
            7 => &[Self::CallId],
            10 => &[Self::UserAgent],
            13 => &[Self::Authorization],
            19 => &[Self::PAssertedIdentity, Self::ProxyAuthorization],
            _ => return None,
        };
        candidates
            .iter()
            .copied()
            .find(|h| name.eq_ignore_ascii_case(h.label()))
    }

    fn label(self) -> &'static str {
        match self {
            Self::Via => "Via",
            Self::From => "From",
            Self::To => "To",
            Self::CallId => "Call-ID",
            Self::CSeq => "CSeq",
            Self::UserAgent => "User-Agent",
            Self::PAssertedIdentity => "P-Asserted-Identity",
            Self::Authorization => "Authorization",
            Self::ProxyAuthorization => "Proxy-Authorization",
        }
    }
}

/// A SIP response.
///
/// It carries `via`, `call_id` and `cseq` because a response has to be **matched back to
/// the request that provoked it**: a `401` only means "the credential was wrong" if the
/// request it answers actually carried one. Without that pairing, the challenge every
/// legitimate registration receives is indistinguishable from a failed password.
#[derive(Debug, Clone, Copy)]
pub struct Response<'a> {
    pub status: u16,
    pub call_id: Option<&'a str>,
    /// Topmost `Via`, copied verbatim from the request by the responder.
    pub via: Option<&'a str>,
    pub cseq: Option<&'a str>,
}

impl<'a> Response<'a> {
    /// The `branch` of the topmost `Via` — the transaction identifier of RFC 3261 §17.1.3.
    pub fn via_branch(&self) -> Option<&'a str> {
        self.via.and_then(|v| param(v, "branch"))
    }

    /// Is this a **digest challenge** — `401` from a registrar, `407` from a proxy?
    ///
    /// Named in full because `CONTEXT.md` reserves plain "challenge" for a verdict that
    /// diverts a suspicious call to voice verification. Two different things; one word
    /// between them would be a silent bug.
    pub fn is_digest_challenge(&self) -> bool {
        self.status == 401 || self.status == 407
    }

    /// Did the request succeed? Any `2xx`.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Identifies the transaction a request and its responses share.
///
/// The `branch` of the topmost `Via` is the exact identifier (RFC 3261 §17.1.3) and the
/// responder copies it verbatim, so it matches without ambiguity. `Call-ID` + `CSeq` is the
/// fallback for the pre-3261 stacks that still appear in the wild.
///
/// **`CSeq` is part of the key on purpose**: a client retrying a password keeps one
/// `Call-ID` and increments `CSeq`, so keying on `Call-ID` alone would collapse an entire
/// guessing run into a single countable failure.
pub fn transaction_key(
    branch: Option<&str>,
    call_id: Option<&str>,
    cseq: Option<&str>,
) -> Option<String> {
    // Both halves are attacker-controlled and a datagram can carry tens of kilobytes of
    // either, so the key is capped: a real RFC 3261 branch is around forty characters, and
    // an unbounded key would turn the pending-transaction ceiling into a memory multiplier.
    const MAX_KEY_LEN: usize = 128;
    let clip = |s: &str| {
        let mut end = MAX_KEY_LEN.min(s.len());
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s[..end].to_string()
    };
    if let Some(b) = branch {
        if !b.is_empty() {
            return Some(clip(b));
        }
    }
    let c = call_id?;
    Some(clip(&format!("{c}|{}", cseq.unwrap_or(""))))
}

/// A SIP message is either a request or a response. The distinction matters for
/// observability: counting a response as "not SIP" would make an operator conclude they
/// are capturing the wrong interface — and this whole project defines itself by not
/// failing silently.
#[derive(Debug, Clone)]
pub enum Message<'a> {
    Request(Box<Request<'a>>),
    Response(Response<'a>),
    /// The CRLF keepalive of RFC 5626 §4.4.1 — a client behind NAT sends `\r\n\r\n` and
    /// the server replies `\r\n`, purely to hold the NAT pinhole open.
    ///
    /// Its own category out of reporting honesty: on a 5060 port with residential clients
    /// **this is most of the packets**, and counting it as "not SIP" would make an operator
    /// conclude they are capturing the wrong interface.
    Keepalive,
}

/// Parses a SIP datagram, request or response.
pub fn parse(buf: &[u8]) -> Option<Message<'_>> {
    // Keepalive first: the most frequent case and the cheapest to recognise.
    if buf.len() <= 4 && !buf.is_empty() && buf.iter().all(|b| matches!(b, b'\r' | b'\n')) {
        return Some(Message::Keepalive);
    }
    let text = core::str::from_utf8(buf).ok()?;
    if text.starts_with("SIP/") {
        return parse_response(text).map(Message::Response);
    }
    parse_request_text(text).map(|r| Message::Request(Box::new(r)))
}

fn parse_response(text: &str) -> Option<Response<'_>> {
    let mut lines = Lines(Some(text));
    let status_line = lines.next()?;
    let mut parts = status_line.split(' ');
    let _version = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;

    let (mut call_id, mut via, mut cseq) = (None, None, None);
    for line in lines {
        if line.is_empty() {
            break;
        }
        // Responses are not used to judge a caller, but they gate auth/completion state.
        // A folded or duplicated transaction header is ambiguous; ignore the whole response
        // rather than let a forged copy move state. Multiple Via is legal; keep the topmost.
        if line.starts_with(' ') || line.starts_with('\t') {
            return None;
        }
        let Some((name, value)) = split_header(line) else {
            continue;
        };
        match Header::from_name(name) {
            Some(Header::Via) => {
                via.get_or_insert(value);
            }
            Some(Header::CallId) if call_id.is_none() => call_id = Some(value),
            Some(Header::CSeq) if cseq.is_none() => cseq = Some(value),
            Some(Header::CallId | Header::CSeq) => return None,
            _ => {}
        }
    }
    Some(Response {
        status,
        call_id,
        via,
        cseq,
    })
}

/// Parses a SIP datagram.
///
/// Returns `None` when the buffer is not UTF-8 or does not start with a plausible request
/// line. **That is not a system error and never a reason to block** — `SPEC.md` §4:
/// whatever cannot be interpreted falls out of scope and passes.
pub fn parse_request(buf: &[u8]) -> Option<Request<'_>> {
    // SIP headers are ASCII in practice. A non-UTF-8 payload is junk or is not SIP; the
    // handling is the same either way: not this system's business.
    parse_request_text(core::str::from_utf8(buf).ok()?)
}

fn parse_request_text(text: &str) -> Option<Request<'_>> {
    let mut lines = Lines(Some(text));
    let request_line = lines.next()?;

    let mut parts = request_line.split(' ');
    let method = Method::from_token(parts.next()?);
    let request_uri = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("SIP/") {
        return None;
    }

    let mut req = Request {
        method,
        request_uri,
        request_user: uri_user(request_uri),
        via: None,
        from: None,
        to: None,
        call_id: None,
        cseq: None,
        user_agent: None,
        p_asserted_identity: None,
        authorization: None,
        folded: false,
        duplicate: None,
    };

    // The header a continuation line would extend: the previous one, if it was kept.
    let mut last: Option<Header> = None;
    let mut credential: Option<Header> = None;

    for line in lines {
        if line.is_empty() {
            break; // end of headers; the body (SDP) is irrelevant
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            req.folded = true;
            if let Some(header) = last {
                append(field_mut(&mut req, header), line.trim());
            }
            continue;
        }
        last = None;
        let Some((name, value)) = split_header(line) else {
            continue;
        };
        let Some(header) = Header::from_name(name) else {
            continue;
        };

        let field = field_mut(&mut req, header);
        if field.is_none() {
            *field = Some(Cow::Borrowed(value));
            last = Some(header);
            if matches!(header, Header::Authorization | Header::ProxyAuthorization) {
                credential = Some(header);
            }
            continue;
        }
        match header {
            // Only the topmost Via matters: it is what the response reuses. A second Via is
            // legal (proxies append them), so it is ignored rather than called ambiguous.
            Header::Via => {}
            // Authorization and Proxy-Authorization are different credentials and may
            // legitimately coexist; the first is enough for presence.
            Header::Authorization | Header::ProxyAuthorization if credential != Some(header) => {}
            _ => {
                req.duplicate.get_or_insert(header.label());
            }
        }
    }

    Some(req)
}

/// Where a header's value is kept. The two credential headers share one field.
fn field_mut<'r, 'a>(req: &'r mut Request<'a>, header: Header) -> &'r mut Option<Cow<'a, str>> {
    match header {
        Header::Via => &mut req.via,
        Header::From => &mut req.from,
        Header::To => &mut req.to,
        Header::CallId => &mut req.call_id,
        Header::CSeq => &mut req.cseq,
        Header::UserAgent => &mut req.user_agent,
        Header::PAssertedIdentity => &mut req.p_asserted_identity,
        Header::Authorization | Header::ProxyAuthorization => &mut req.authorization,
    }
}

/// Joins one folded continuation (RFC 3261 §7.3.1) into the previous header value.
fn append<'a>(field: &mut Option<Cow<'a, str>>, part: &str) {
    if let Some(v) = field {
        let mut joined = String::with_capacity(v.len() + 1 + part.len());
        joined.push_str(v);
        joined.push(' ');
        joined.push_str(part);
        *field = Some(Cow::Owned(joined));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &str = concat!(
        "INVITE sip:9011252612345678@pbx.example.com SIP/2.0\r\n",
        "Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK776asdhds;rport\r\n",
        "Max-Forwards: 70\r\n",
        "From: \"Ext 200\" <sip:200@pbx.example.com>;tag=1928301774\r\n",
        "To: <sip:9011252612345678@pbx.example.com>\r\n",
        "Call-ID: a84b4c76e66710@pc33.example.com\r\n",
        "CSeq: 314159 INVITE\r\n",
        "User-Agent: Grandstream GXP2140 1.0.9.14\r\n",
        "Content-Type: application/sdp\r\n",
        "Content-Length: 131\r\n",
        "\r\n",
        "v=0\r\no=- 53655765 2353687637 IN IP4 10.0.0.5\r\n",
    );

    #[test]
    fn extracts_the_fields_of_an_invite() {
        let r = parse_request(INVITE.as_bytes()).expect("must parse");
        assert_eq!(r.method, Method::Invite);
        assert_eq!(r.request_user, Some("9011252612345678"));
        assert_eq!(r.from_user(), Some("200"));
        assert_eq!(r.from_tag(), Some("1928301774"));
        assert_eq!(r.via_branch(), Some("z9hG4bK776asdhds"));
        assert_eq!(
            r.call_id.as_deref(),
            Some("a84b4c76e66710@pc33.example.com")
        );
        assert_eq!(r.cseq.as_deref(), Some("314159 INVITE"));
        assert_eq!(
            r.user_agent.as_deref(),
            Some("Grandstream GXP2140 1.0.9.14")
        );
        assert!(!r.folded);
    }

    #[test]
    fn distinguishes_register_with_and_without_a_credential() {
        // Without `Authorization`: the first REGISTER, which only triggers the challenge.
        let without = "REGISTER sip:pbx SIP/2.0\r\nFrom: <sip:1@pbx>\r\n\r\n";
        assert!(parse_request(without.as_bytes())
            .unwrap()
            .authorization
            .is_none());
        // With `Authorization`: a password attempt — the thing that gets counted.
        let with = "REGISTER sip:pbx SIP/2.0\r\n\
                   From: <sip:1@pbx>\r\n\
                   Authorization: Digest username=\"1001\", response=\"abc\"\r\n\r\n";
        let r = parse_request(with.as_bytes()).unwrap();
        assert!(r.authorization.is_some());
        assert_eq!(r.method, Method::Register);
    }

    #[test]
    fn accepts_the_compact_form_and_bare_lf() {
        let msg = "INVITE sip:5511999998888@example.com SIP/2.0\n\
                   v: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bKabc\n\
                   f: <sip:1000@example.com>;tag=xyz\n\
                   t: <sip:5511999998888@example.com>\n\
                   i: call-123\n\
                   CSeq: 1 INVITE\n\
                   \n";
        let r = parse_request(msg.as_bytes()).expect("must parse");
        assert_eq!(r.from_user(), Some("1000"));
        assert_eq!(r.via_branch(), Some("z9hG4bKabc"));
        assert_eq!(r.call_id.as_deref(), Some("call-123"));
    }

    #[test]
    fn only_the_topmost_via_is_kept() {
        let msg = "INVITE sip:1@e.com SIP/2.0\r\n\
                   Via: SIP/2.0/UDP top;branch=FIRST\r\n\
                   Via: SIP/2.0/UDP bottom;branch=SECOND\r\n\
                   \r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.via_branch(), Some("FIRST"));
    }

    #[test]
    fn a_display_name_cannot_hide_the_real_aor() {
        // A valid quoted display name containing its own sip: URI is free text. The real
        // addr-spec is the bracketed one; taking the first "sip:" let an enumerator keep
        // to_user constant while varying the true To.
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   To: \"sip:constant@x\" <sip:1001@pbx>\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.to_user(), Some("1001"));
    }

    #[test]
    fn a_valueless_via_parameter_does_not_hide_the_branch() {
        // `;rport` (no '=') is legal; the parser used to abandon the whole header there,
        // falling back to Call-ID|CSeq and losing the response pairing.
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   Via: SIP/2.0/UDP 10.0.0.5;rport;branch=z9hG4bK1\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.via_branch(), Some("z9hG4bK1"));
    }

    #[test]
    fn the_uri_scheme_is_case_insensitive() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   To: <SIP:1001@pbx>\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.to_user(), Some("1001"));
    }

    #[test]
    fn duplicate_singleton_headers_are_flagged() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   From: <sip:first@pbx>;tag=a\r\n\
                   From: <sip:second@pbx>;tag=b\r\n\
                   Call-ID: first\r\n\
                   Call-ID: second\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.from_user(), Some("first"), "the first copy is kept");
        assert_eq!(r.duplicate, Some("From"), "the ambiguity is recorded");
    }

    #[test]
    fn a_folded_user_agent_is_joined() {
        let msg = "REGISTER sip:pbx SIP/2.0\r\n\
                   User-Agent:\r\n\
                   \tsipvicious\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert!(r.folded);
        assert_eq!(r.user_agent.as_deref().map(str::trim), Some("sipvicious"));
    }

    #[test]
    fn a_folded_or_duplicate_response_is_ignored() {
        // Folding or duplicating a transaction header in a response is ambiguous; ignore
        // the response rather than let a forged copy move auth/completion state.
        let folded = "SIP/2.0 200 OK\r\nVia:\r\n z9hG4bK1\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\r\n";
        let duplicate = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP x;branch=z\r\nCall-ID: a\r\nCall-ID: b\r\nCSeq: 1 INVITE\r\n\r\n";
        assert!(parse(folded.as_bytes()).is_none());
        assert!(parse(duplicate.as_bytes()).is_none());
    }

    #[test]
    fn a_folded_header_is_flagged() {
        let msg = "INVITE sip:1@e.com SIP/2.0\r\n\
                   From: <sip:200@e.com>\r\n\
                   \t;tag=continuacao\r\n\
                   \r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert!(r.folded, "a line continuation must be flagged");
    }

    #[test]
    fn tel_uri_without_an_at_sign() {
        let msg = "INVITE tel:+5511999998888 SIP/2.0\r\n\r\n";
        let r = parse_request(msg.as_bytes()).unwrap();
        assert_eq!(r.request_user, Some("+5511999998888"));
    }

    #[test]
    fn a_response_is_not_mistaken_for_junk() {
        // The case that showed up in the first real-traffic run: 8 of 10 packets on port
        // 5060 were responses, and the counter said "not SIP".
        let msg = "SIP/2.0 200 OK\r\n\
                   Via: SIP/2.0/UDP 1.2.3.4;branch=z9hG4bK1\r\n\
                   Call-ID: abc-123\r\n\
                   CSeq: 1 INVITE\r\n\r\n";
        match parse(msg.as_bytes()).expect("must parse") {
            Message::Response(r) => {
                assert_eq!(r.status, 200);
                assert_eq!(r.call_id, Some("abc-123"));
            }
            other => panic!("expected a response, got {other:?}"),
        }
        // And a request is still a request.
        assert!(matches!(
            parse(INVITE.as_bytes()),
            Some(Message::Request(_))
        ));
        // Junk is still junk.
        assert!(parse(b"not sip at all").is_none());
    }

    #[test]
    fn a_nat_keepalive_is_not_junk() {
        // Seen on the first deployment: 6 of 8 packets on a real 5060 were 2-byte
        // payloads. They are softphones behind NAT holding the pinhole open.
        for ka in [&b"\r\n"[..], &b"\r\n\r\n"[..], &b"\n"[..]] {
            assert!(
                matches!(parse(ka), Some(Message::Keepalive)),
                "should recognise a keepalive from {ka:?}"
            );
        }
        // An empty payload is not a keepalive; it is a packet with no content.
        assert!(parse(b"").is_none());
        // And a 4-byte payload that is not CRLF is still junk.
        assert!(parse(b"abcd").is_none());
    }

    #[test]
    fn an_error_response_is_recognised_too() {
        for (raw, code) in [
            ("SIP/2.0 403 Forbidden\r\n\r\n", 403u16),
            ("SIP/2.0 486 Busy Here\r\n\r\n", 486),
        ] {
            match parse(raw.as_bytes()).unwrap() {
                Message::Response(r) => assert_eq!(r.status, code),
                _ => panic!("expected a response"),
            }
        }
    }

    #[test]
    fn non_sip_is_rejected_without_panicking() {
        assert!(parse_request(b"binary junk \xff\xfe").is_none());
        assert!(parse_request(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"").is_none());
        assert!(parse_request(b"INVITE\r\n").is_none());
    }

    #[test]
    fn an_unknown_method_is_not_an_invite() {
        let msg = "SUBSCRIBE sip:1@e.com SIP/2.0\r\n\r\n";
        assert_eq!(parse_request(msg.as_bytes()).unwrap().method, Method::Other);
    }
}
