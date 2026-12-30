//! Properties of the SIP parser, checked on generated messages.
//!
//! Two kinds. Against the reference parser: every input is read the same way. Against the
//! message the test itself wrote: the fields come back as they went in, whatever the case
//! of the names, the line ends or the order of the headers.

use std::borrow::Cow;

use proptest::prelude::*;
use tfps_core::sip::{parse, parse_request, transaction_key, Message, Method};

mod sip_reference;

/// Both parsers read `input` the same way. `Debug` covers every field of a message.
fn assert_same_as_reference(input: &[u8]) -> Result<(), TestCaseError> {
    prop_assert_eq!(
        format!("{:?}", parse(input)),
        format!("{:?}", sip_reference::parse(input))
    );
    prop_assert_eq!(
        format!("{:?}", parse_request(input)),
        format!("{:?}", sip_reference::parse_request(input))
    );
    Ok(())
}

/// Pieces that matter to the parser, joined at random to reach its corners.
fn fragment() -> impl Strategy<Value = Vec<u8>> {
    let text = prop::sample::select(vec![
        "INVITE",
        "REGISTER",
        "OPTIONS",
        " ",
        "  ",
        "\t",
        "\r",
        "\n",
        "\r\n",
        "\r\n\r\n",
        "\r\n ",
        "\n\t",
        ":",
        " : ",
        ";",
        "=",
        ",",
        "\"",
        "<",
        ">",
        "@",
        "?",
        "sip:",
        "SIPS:",
        "tel:",
        "SIP/2.0",
        "sip/2.0",
        "SIP/2.0 401 Unauthorized\r\n",
        "SIP/2.0 99999 x\r\n",
        "INVITE sip:1@e.com SIP/2.0\r\n",
        "Via",
        "v",
        "From",
        "F",
        "to",
        "t",
        "Call-ID",
        "i",
        "cseq",
        "User-Agent",
        "P-Asserted-Identity",
        "Authorization",
        "Proxy-Authorization",
        "WWW-Authenticate",
        "Contact",
        "tag=1",
        "branch=z9hG4bK1",
        ";rport",
        "\u{b}",
        "\u{c}",
        "\u{85}",
        "\u{a0}",
        "\u{2003}",
        "\u{e9}",
    ])
    .prop_map(|s| s.as_bytes().to_vec());
    prop_oneof![
        12 => text,
        2 => "[ -~]{0,12}".prop_map(String::into_bytes),
        1 => prop::collection::vec(any::<u8>(), 1..4),
    ]
}

/// One line of a message, well formed or nearly so: a header the parser reads, a
/// continuation, or junk, with any line end. Few names and values, so that duplicates,
/// folds after each kind of line and mixed credentials all come up often.
fn line() -> impl Strategy<Value = Vec<u8>> {
    let name = prop::sample::select(vec![
        "Via",
        "v",
        "From",
        "f",
        "To",
        "t",
        "Call-ID",
        "i",
        "CSeq",
        "User-Agent",
        "P-Asserted-Identity",
        "Authorization",
        "Proxy-Authorization",
        "AUTHORIZATION",
        "WWW-Authenticate",
        "Proxy-Authenticate",
        "Contact",
        "x",
        "",
    ]);
    let pad = || {
        prop::sample::select(vec![
            "", "", " ", "\t ", "\r", "\u{b}", "\u{85}", "\u{2003}",
        ])
    };
    let value = prop::sample::select(vec![
        "",
        "a",
        "<sip:1@e>;tag=2",
        "\"sip:x@y\" <SIPS:2@e>",
        "SIP/2.0/UDP h;rport;branch=b",
        "tel:+1",
        "1 INVITE",
        "a:b",
        "\u{e9}",
    ]);
    let end = prop::sample::select(vec!["\r\n", "\r\n", "\r\n", "\n", "\r\r\n", "\r", ""]);
    let text = prop_oneof![
        8 => (name, pad(), pad(), value.clone(), pad())
            .prop_map(|(n, p, q, v, r)| format!("{n}{p}:{q}{v}{r}")),
        3 => (prop::sample::select(vec![" ", "\t"]), value.clone(), pad())
            .prop_map(|(lead, v, p)| format!("{lead}{v}{p}")),
        1 => value.prop_map(str::to_string),
    ];
    (text, end).prop_map(|(t, e)| format!("{t}{e}").into_bytes())
}

/// A header value: visible ASCII at both ends, nothing the parser gives a meaning to.
fn value() -> impl Strategy<Value = String> {
    "[a-z0-9]([a-z0-9 .@/-]{0,30}[a-z0-9])?"
}

/// Every header the parser keeps as a singleton: its spellings, long form first.
const SINGLETONS: [&[&str]; 6] = [
    &["From", "f"],
    &["To", "t"],
    &["Call-ID", "i"],
    &["CSeq"],
    &["User-Agent"],
    &["P-Asserted-Identity"],
];

fn header_name(which: usize, spelling: prop::sample::Index, upper: &[bool]) -> String {
    let names = SINGLETONS[which];
    names[spelling.index(names.len())]
        .chars()
        .zip(upper.iter().cycle())
        .map(|(c, up)| {
            if *up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn field<'r>(r: &'r tfps_core::sip::Request<'_>, which: usize) -> &'r Option<Cow<'r, str>> {
    match which {
        0 => &r.from,
        1 => &r.to,
        2 => &r.call_id,
        3 => &r.cseq,
        4 => &r.user_agent,
        _ => &r.p_asserted_identity,
    }
}

/// Found by the fuzz target: the last line has no line end, only half of one.
#[test]
fn a_message_cut_inside_a_line_end_is_read_as_the_reference_reads_it() {
    for input in [
        "SIP/2.0 401\r",
        "INVITE sip:1@e SIP/2.0\r",
        "SIP/2.0 200 OK\r\ni: a\r",
    ] {
        assert!(parse(input.as_bytes()).is_some(), "{input:?}");
        assert_same_as_reference(input.as_bytes()).unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn any_bytes_are_read_as_the_reference_reads_them(
        input in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        assert_same_as_reference(&input)?;
    }

    #[test]
    fn sip_like_input_is_read_as_the_reference_reads_it(
        start in prop::sample::select(vec![
            "", "INVITE sip:1@e.com SIP/2.0\r\n", "SIP/2.0 200 OK\r\n",
            "\r\n\r\nREGISTER  sip:1 union@e.com\tsip/2.0 \r\n", "sip/2.0  401\tNo\n",
        ]),
        pieces in prop_oneof![
            3 => prop::collection::vec(line(), 0..12),
            1 => prop::collection::vec(fragment(), 0..40),
        ],
    ) {
        let mut input = start.as_bytes().to_vec();
        input.extend(pieces.concat());
        assert_same_as_reference(&input)?;
    }

    #[test]
    fn headers_come_back_as_written(
        order in Just([0usize, 1, 2, 3, 4, 5]).prop_shuffle(),
        kept in 0usize..=6,
        values in prop::collection::vec(value(), 6),
        spellings in prop::collection::vec(any::<prop::sample::Index>(), 6),
        upper in prop::collection::vec(any::<bool>(), 1..20),
        padding in prop::collection::vec("[ \t]{0,3}", 6),
        bare_lf in any::<bool>(),
        body in "[a-zA-Z0-9:=\r\n ]{0,40}",
    ) {
        let end = if bare_lf { "\n" } else { "\r\n" };
        let mut message = format!("INVITE sip:900@pbx SIP/2.0{end}Max-Forwards: 70{end}");
        for &which in &order[..kept] {
            let name = header_name(which, spellings[which], &upper);
            let pad = &padding[which];
            message.push_str(&format!("{name}{pad}:{pad}{}{pad}{end}", values[which]));
        }
        message.push_str(end);
        message.push_str(&body); // nothing after the blank line is a header

        let r = parse_request(message.as_bytes()).expect("a request");
        prop_assert_eq!(r.method, Method::Invite);
        prop_assert!(matches!(r.request_uri, Cow::Borrowed("sip:900@pbx")));
        prop_assert_eq!(r.request_user(), Some("900"));
        prop_assert!(!r.folded);
        prop_assert_eq!(r.duplicate, None);
        for (which, value) in values.iter().enumerate() {
            let expected = order[..kept].contains(&which).then_some(value.as_str());
            prop_assert_eq!(field(&r, which).as_deref(), expected);
            // The common case does not allocate: an unfolded value borrows the packet.
            prop_assert!(!matches!(field(&r, which), Some(Cow::Owned(_))));
        }
    }

    #[test]
    fn a_second_copy_of_a_singleton_is_flagged_and_never_replaces_the_first(
        which in 0usize..6,
        first in value(),
        second in value(),
        spellings in prop::collection::vec(any::<prop::sample::Index>(), 2),
        upper in prop::collection::vec(any::<bool>(), 1..20),
    ) {
        let message = format!(
            "INVITE sip:1@e SIP/2.0\r\n{}: {first}\r\nContact: x\r\n{}: {second}\r\n\r\n",
            header_name(which, spellings[0], &upper),
            header_name(which, spellings[1], &upper),
        );
        let r = parse_request(message.as_bytes()).expect("a request");
        prop_assert_eq!(field(&r, which).as_deref(), Some(first.as_str()));
        prop_assert_eq!(r.duplicate, Some(SINGLETONS[which][0]));
    }

    #[test]
    fn a_response_pairs_with_the_request_it_answers(
        branch in "[a-zA-Z0-9]{0,200}",
        call_id in value(),
        cseq in 1u32..,
    ) {
        // A 401 counts as a failed password only through this pairing.
        let copied = format!(
            "Via: SIP/2.0/UDP 10.0.0.5;branch={branch};rport\r\n\
             Call-ID: {call_id}\r\nCSeq: {cseq} REGISTER\r\n\r\n"
        );
        let request = format!("REGISTER sip:pbx SIP/2.0\r\n{copied}");
        let response = format!("SIP/2.0 401 Unauthorized\r\n{copied}");
        let request = parse_request(request.as_bytes()).expect("a request");
        let Some(Message::Response(response)) = parse(response.as_bytes()) else {
            return Err(TestCaseError::fail("not read as a response"));
        };
        prop_assert!(response.is_digest_challenge());
        let asked = transaction_key(
            request.via_branch(), request.call_id.as_deref(), request.cseq.as_deref(),
        );
        let answered = transaction_key(
            response.via_branch(), response.call_id.as_deref(), response.cseq.as_deref(),
        );
        prop_assert!(asked.as_ref().is_some_and(|k| !k.is_empty() && k.len() <= 128));
        prop_assert_eq!(asked, answered);
    }
}
