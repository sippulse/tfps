//! The SIP parser as it was before it was made faster, kept only as a **reference**.
//!
//! `sip.rs` must give the same answer as this for every input. The property tests
//! (`tests/sip_properties.rs`), the fuzz target (`fuzz/fuzz_targets/sip_differential.rs`)
//! and the `parse_throughput` example all include this file. It is not compiled into the
//! product. Do not optimise it: being the plain, slow version is its job. Change it only
//! when the parser's behaviour is meant to change, in the same commit.

use std::borrow::Cow;

use tfps_core::sip::{Message, Method, Request, Response};

const MAX_CHALLENGES: usize = 4;

fn method(tok: &str) -> Method {
    match tok {
        "INVITE" => Method::Invite,
        "REGISTER" => Method::Register,
        "BYE" => Method::Bye,
        "CANCEL" => Method::Cancel,
        "ACK" => Method::Ack,
        "OPTIONS" => Method::Options,
        _ => Method::Other,
    }
}

/// Matches a header name, accepting the compact form from RFC 3261 §20.
fn header_is(name: &str, long: &str, compact: Option<&str>) -> bool {
    name.eq_ignore_ascii_case(long) || compact.is_some_and(|c| name.eq_ignore_ascii_case(c))
}

pub fn parse(buf: &[u8]) -> Option<Message<'_>> {
    // Keepalive first: the most frequent case and the cheapest to recognise.
    let msg = skip_leading_crlf(buf);
    if msg.is_empty() {
        return (!buf.is_empty()).then_some(Message::Keepalive);
    }
    if msg.len() >= 4 && msg[..4].eq_ignore_ascii_case(b"SIP/") {
        return parse_response(msg).map(Message::Response);
    }
    parse_request(msg).map(|r| Message::Request(Box::new(r)))
}

/// RFC 3261 §7.5: a receiver ignores any CRLF before the start line.
fn skip_leading_crlf(buf: &[u8]) -> &[u8] {
    let n = buf
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n'))
        .count();
    &buf[n..]
}

/// Lines ended by LF, with or without a CR before it.
fn lines(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    buf.split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
}

/// A header's bytes as text. Bytes that are not UTF-8 are read as Latin-1: every byte keeps
/// a distinct character, so two different values never collapse into one, and a stray byte
/// never makes the message unreadable.
fn text(raw: &[u8]) -> Cow<'_, str> {
    match core::str::from_utf8(raw) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(raw.iter().map(|b| *b as char).collect()),
    }
}

/// Splits a header line at its colon. `None` when it has none or the name is not text.
fn header(line: &[u8]) -> Option<(&str, Cow<'_, str>)> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = core::str::from_utf8(line[..colon].trim_ascii()).ok()?;
    Some((name, text(line[colon + 1..].trim_ascii())))
}

fn is_folded(line: &[u8]) -> bool {
    matches!(line.first(), Some(b' ' | b'\t'))
}

fn parse_response(buf: &[u8]) -> Option<Response<'_>> {
    let mut lines = lines(buf);
    let mut parts = lines
        .next()?
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|p| !p.is_empty());
    let _version = parts.next()?;
    let status: u16 = core::str::from_utf8(parts.next()?).ok()?.parse().ok()?;

    #[derive(Clone, Copy)]
    enum Last {
        Via,
        CallId,
        CSeq,
        Challenge,
    }
    let mut last: Option<Last> = None;
    let mut res = Response {
        status,
        call_id: None,
        via: None,
        cseq: None,
        challenges: Vec::new(),
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        // A responder copies the request's transaction headers verbatim, folds included, so
        // a folded response is unfolded exactly as the request was. Discarding it let a
        // sender hide its own rejections by folding a header.
        if is_folded(line) {
            let part = text(line.trim_ascii());
            match last {
                Some(Last::Via) => append(&mut res.via, &part),
                Some(Last::CallId) => append(&mut res.call_id, &part),
                Some(Last::CSeq) => append(&mut res.cseq, &part),
                Some(Last::Challenge) => {
                    if let Some(c) = res.challenges.last_mut() {
                        *c = Cow::Owned(format!("{c} {part}"));
                    }
                }
                None => {}
            }
            continue;
        }
        last = None;
        let Some((name, value)) = header(line) else {
            continue;
        };
        // Multiple Via is legal; keep the topmost. A duplicated Call-ID or CSeq is
        // ambiguous: ignore the response rather than let a forged copy move state.
        if header_is(name, "Via", Some("v")) {
            if res.via.is_none() {
                res.via = Some(value);
                last = Some(Last::Via);
            }
        } else if header_is(name, "Call-ID", Some("i")) {
            if res.call_id.is_some() {
                return None;
            }
            res.call_id = Some(value);
            last = Some(Last::CallId);
        } else if header_is(name, "CSeq", None) {
            if res.cseq.is_some() {
                return None;
            }
            res.cseq = Some(value);
            last = Some(Last::CSeq);
        } else if (header_is(name, "WWW-Authenticate", None)
            || header_is(name, "Proxy-Authenticate", None))
            && res.challenges.len() < MAX_CHALLENGES
        {
            res.challenges.push(value);
            last = Some(Last::Challenge);
        }
    }
    Some(res)
}

/// Parses a SIP request.
///
/// Returns `None` when the buffer does not start with a plausible request line. **That is
/// not a system error and never a reason to block** — `SPEC.md` §4: whatever cannot be
/// interpreted falls out of scope and passes.
///
/// Only the headers are read. The body may hold any bytes at all.
pub fn parse_request(buf: &[u8]) -> Option<Request<'_>> {
    let mut lines = lines(skip_leading_crlf(buf));
    let request_line = lines.next()?.trim_ascii();

    // First token, last token, and whatever sits between them is the Request-URI. An attack
    // URI may itself contain spaces (`sip:1 union select@pbx`), and splitting on every space
    // would read its second word as the version and let the message through unjudged.
    let ws = |b: &u8| matches!(b, b' ' | b'\t');
    let first = request_line.iter().position(ws)?;
    let last_ws = request_line.iter().rposition(ws)?;
    let version = &request_line[last_ws + 1..];
    if version.len() < 4 || !version[..4].eq_ignore_ascii_case(b"SIP/") {
        return None;
    }
    let method = method(core::str::from_utf8(&request_line[..first]).ok()?);
    let uri = request_line.get(first..last_ws)?.trim_ascii();
    if uri.is_empty() {
        return None;
    }

    let mut req = Request {
        method,
        request_uri: text(uri),
        via: None,
        from: None,
        to: None,
        call_id: None,
        cseq: None,
        user_agent: None,
        p_asserted_identity: None,
        authorization: None,
        second_authorization: None,
        folded: false,
        duplicate: None,
    };

    #[derive(Clone, Copy)]
    enum Last {
        Via,
        From,
        To,
        CallId,
        CSeq,
        UserAgent,
        PAsserted,
        Authorization,
        SecondAuthorization,
    }

    let mut last: Option<Last> = None;
    let mut auth_name: Option<&'static str> = None;

    for line in lines {
        if line.is_empty() {
            break; // end of headers; the body (SDP) is irrelevant
        }
        if is_folded(line) {
            req.folded = true;
            let part = &text(line.trim_ascii());
            match last {
                Some(Last::Via) => append(&mut req.via, part),
                Some(Last::From) => append(&mut req.from, part),
                Some(Last::To) => append(&mut req.to, part),
                Some(Last::CallId) => append(&mut req.call_id, part),
                Some(Last::CSeq) => append(&mut req.cseq, part),
                Some(Last::UserAgent) => append(&mut req.user_agent, part),
                Some(Last::PAsserted) => append(&mut req.p_asserted_identity, part),
                Some(Last::Authorization) => append(&mut req.authorization, part),
                Some(Last::SecondAuthorization) => append(&mut req.second_authorization, part),
                None => {}
            }
            continue;
        }
        let Some((name, value)) = header(line) else {
            last = None;
            continue;
        };

        // Only the topmost Via matters: it is what the response reuses. A second Via is
        // legal (proxies append them), so it is ignored rather than called ambiguous.
        if header_is(name, "Via", Some("v")) {
            if req.via.is_none() {
                req.via = Some(value);
                last = Some(Last::Via);
            } else {
                last = None; // a continuation of the ignored Via is not the topmost one
            }
            continue;
        }

        let field = if header_is(name, "From", Some("f")) {
            Some((Last::From, "From"))
        } else if header_is(name, "To", Some("t")) {
            Some((Last::To, "To"))
        } else if header_is(name, "Call-ID", Some("i")) {
            Some((Last::CallId, "Call-ID"))
        } else if header_is(name, "CSeq", None) {
            Some((Last::CSeq, "CSeq"))
        } else if header_is(name, "User-Agent", None) {
            Some((Last::UserAgent, "User-Agent"))
        } else if header_is(name, "P-Asserted-Identity", None) {
            Some((Last::PAsserted, "P-Asserted-Identity"))
        } else {
            None
        };

        if let Some((kind, label)) = field {
            let slot = match kind {
                Last::From => &mut req.from,
                Last::To => &mut req.to,
                Last::CallId => &mut req.call_id,
                Last::CSeq => &mut req.cseq,
                Last::UserAgent => &mut req.user_agent,
                Last::PAsserted => &mut req.p_asserted_identity,
                Last::Via | Last::Authorization | Last::SecondAuthorization => unreachable!(),
            };
            if slot.is_some() {
                req.duplicate.get_or_insert(label);
                last = None;
            } else {
                *slot = Some(value);
                last = Some(kind);
            }
            continue;
        }

        if header_is(name, "Authorization", None) || header_is(name, "Proxy-Authorization", None) {
            let label = if header_is(name, "Authorization", None) {
                "Authorization"
            } else {
                "Proxy-Authorization"
            };
            match auth_name {
                Some(prev) if prev == label => {
                    req.duplicate.get_or_insert(label);
                    last = None;
                }
                // Authorization and Proxy-Authorization are different credentials and may
                // legitimately coexist, so the second is kept beside the first.
                Some(_) if req.second_authorization.is_none() => {
                    req.second_authorization = Some(value);
                    last = Some(Last::SecondAuthorization);
                }
                Some(_) => {
                    req.duplicate.get_or_insert(label);
                    last = None;
                }
                None if req.authorization.is_none() => {
                    req.authorization = Some(value);
                    auth_name = Some(label);
                    last = Some(Last::Authorization);
                }
                None => {
                    last = None;
                }
            }
            continue;
        }

        last = None;
    }

    Some(req)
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
