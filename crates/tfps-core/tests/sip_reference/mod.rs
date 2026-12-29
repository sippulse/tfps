//! The SIP parser as it was before it was made faster, kept only as a **reference**.
//!
//! `sip.rs` must give the same answer as this for every input. The property tests
//! (`tests/sip_properties.rs`), the fuzz target (`fuzz/fuzz_targets/sip_differential.rs`)
//! and the `parse_throughput` example all include this file. It is not compiled into the
//! product. Do not optimise it: being the plain, slow version is its job. Change it only
//! when the parser's behaviour is meant to change, in the same commit.

use std::borrow::Cow;

use tfps_core::sip::{Message, Method, Request, Response};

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

fn find_scheme(value: &str) -> Option<usize> {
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

fn header_is(name: &str, long: &str, compact: Option<&str>) -> bool {
    name.eq_ignore_ascii_case(long) || compact.is_some_and(|c| name.eq_ignore_ascii_case(c))
}

pub fn parse(buf: &[u8]) -> Option<Message<'_>> {
    // Keepalive first: the most frequent case and the cheapest to recognise.
    if buf.len() <= 4 && !buf.is_empty() && buf.iter().all(|b| matches!(b, b'\r' | b'\n')) {
        return Some(Message::Keepalive);
    }
    let text = core::str::from_utf8(buf).ok()?;
    if text.starts_with("SIP/") {
        return parse_response(text).map(Message::Response);
    }
    parse_request(buf).map(|r| Message::Request(Box::new(r)))
}

fn parse_response(text: &str) -> Option<Response<'_>> {
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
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
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if via.is_none() && header_is(name, "Via", Some("v")) {
            via = Some(value);
        } else if header_is(name, "Call-ID", Some("i")) {
            if call_id.is_some() {
                return None;
            }
            call_id = Some(value);
        } else if header_is(name, "CSeq", None) {
            if cseq.is_some() {
                return None;
            }
            cseq = Some(value);
        }
    }
    Some(Response {
        status,
        call_id,
        via,
        cseq,
    })
}

pub fn parse_request(buf: &[u8]) -> Option<Request<'_>> {
    // SIP headers are ASCII in practice. A non-UTF-8 payload is junk or is not SIP; the
    // handling is the same either way: not this system's business.
    let text = core::str::from_utf8(buf).ok()?;

    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let request_line = lines.next()?;

    let mut parts = request_line.split(' ');
    let method = method(parts.next()?);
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
    }

    let mut last: Option<Last> = None;
    let mut auth_name: Option<&'static str> = None;

    for line in lines {
        if line.is_empty() {
            break; // end of headers; the body (SDP) is irrelevant
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            req.folded = true;
            let part = line.trim();
            match last {
                Some(Last::Via) => append(&mut req.via, part),
                Some(Last::From) => append(&mut req.from, part),
                Some(Last::To) => append(&mut req.to, part),
                Some(Last::CallId) => append(&mut req.call_id, part),
                Some(Last::CSeq) => append(&mut req.cseq, part),
                Some(Last::UserAgent) => append(&mut req.user_agent, part),
                Some(Last::PAsserted) => append(&mut req.p_asserted_identity, part),
                Some(Last::Authorization) => append(&mut req.authorization, part),
                None => {}
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            last = None;
            continue;
        };
        let name = name.trim();
        let value = value.trim();

        // Only the topmost Via matters: it is what the response reuses. A second Via is
        // legal (proxies append them), so it is ignored rather than called ambiguous.
        if header_is(name, "Via", Some("v")) {
            if req.via.is_none() {
                req.via = Some(Cow::Borrowed(value));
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
                Last::Via | Last::Authorization => unreachable!(),
            };
            if slot.is_some() {
                req.duplicate.get_or_insert(label);
                last = None;
            } else {
                *slot = Some(Cow::Borrowed(value));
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
                Some(_) => {
                    // Authorization and Proxy-Authorization are different credentials and
                    // may legitimately coexist; the first is enough for presence.
                    last = None;
                }
                None if req.authorization.is_none() => {
                    req.authorization = Some(Cow::Borrowed(value));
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

fn append<'a>(field: &mut Option<Cow<'a, str>>, part: &str) {
    if let Some(v) = field {
        let mut joined = String::with_capacity(v.len() + 1 + part.len());
        joined.push_str(v);
        joined.push(' ');
        joined.push_str(part);
        *field = Some(Cow::Owned(joined));
    }
}
