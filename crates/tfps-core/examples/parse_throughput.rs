//! Measures the SIP parser alone, against the reference parser it replaced.
//!
//! Both run in one process over the same messages, in alternating rounds, so a change in
//! the machine's load falls on both. The fastest round of each is reported. Run with:
//!
//! ```sh
//! cargo run --release -p tfps-core --example parse_throughput
//! ```

use std::hint::black_box;
use std::time::Instant;

use tfps_core::sip::{self, Message};

#[path = "../tests/sip_reference/mod.rs"]
mod sip_reference;

const ROUNDS: usize = 15;
const PER_ROUND: usize = 200_000;

fn invite() -> String {
    "INVITE sip:00442039967796@pbx.example.com SIP/2.0\r\n\
     Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK776asdhds\r\n\
     Max-Forwards: 70\r\n\
     From: \"Desk\" <sip:1001@pbx.example.com>;tag=1928301774\r\n\
     To: <sip:00442039967796@pbx.example.com>\r\n\
     Call-ID: a84b4c76e66710@pc33.example.com\r\n\
     CSeq: 314159 INVITE\r\n\
     Contact: <sip:1001@10.0.0.5:5060>\r\n\
     User-Agent: Grandstream GXP2170 1.0.9.135\r\n\
     Content-Type: application/sdp\r\n\
     Content-Length: 0\r\n\r\n"
        .to_string()
}

fn register() -> String {
    "REGISTER sip:pbx.example.com SIP/2.0\r\n\
     Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK776asdhdt;rport\r\n\
     Max-Forwards: 70\r\n\
     From: <sip:1001@pbx.example.com>;tag=1928301775\r\n\
     To: <sip:1001@pbx.example.com>\r\n\
     Call-ID: a84b4c76e66711@pc33.example.com\r\n\
     CSeq: 2 REGISTER\r\n\
     Contact: <sip:1001@10.0.0.5:5060>;expires=3600\r\n\
     Authorization: Digest username=\"1001\", realm=\"pbx\", nonce=\"5f1c\", \
     uri=\"sip:pbx.example.com\", response=\"6629fae49393a05397450978507c4ef1\"\r\n\
     User-Agent: Grandstream GXP2170 1.0.9.135\r\n\
     Content-Length: 0\r\n\r\n"
        .to_string()
}

fn response() -> String {
    "SIP/2.0 401 Unauthorized\r\n\
     Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK776asdhdt;rport=5060\r\n\
     From: <sip:1001@pbx.example.com>;tag=1928301775\r\n\
     To: <sip:1001@pbx.example.com>;tag=as58f4201b\r\n\
     Call-ID: a84b4c76e66711@pc33.example.com\r\n\
     CSeq: 2 REGISTER\r\n\
     Server: Asterisk PBX\r\n\
     WWW-Authenticate: Digest algorithm=MD5, realm=\"pbx\", nonce=\"5f1c\"\r\n\
     Content-Length: 0\r\n\r\n"
        .to_string()
}

/// Nanoseconds per message for one round.
fn round(parse: impl Fn(&[u8]) -> Option<Message<'_>>, message: &[u8]) -> f64 {
    let start = Instant::now();
    for _ in 0..PER_ROUND {
        black_box(parse(black_box(message)));
    }
    start.elapsed().as_nanos() as f64 / PER_ROUND as f64
}

fn main() {
    println!("parser only, single core, fastest of {ROUNDS} rounds of {PER_ROUND}\n");
    for (label, message) in [
        ("INVITE", invite()),
        ("REGISTER with credential", register()),
        ("401 response", response()),
    ] {
        let message = message.as_bytes();
        assert!(sip::parse(message).is_some(), "{label} does not parse");
        let (mut before, mut after) = (f64::MAX, f64::MAX);
        for _ in 0..ROUNDS {
            before = before.min(round(sip_reference::parse, message));
            after = after.min(round(sip::parse, message));
        }
        println!(
            "{label:<26} reference {before:>5.0} ns   current {after:>5.0} ns   {:.2}x",
            before / after
        );
    }
}
