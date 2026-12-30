//! Any datagram, read by the SIP parser and by the slower one it replaced. The two must
//! agree on every field; `Debug` covers them all.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tfps_core::sip;

#[path = "../../crates/tfps-core/tests/sip_reference/mod.rs"]
mod sip_reference;

fuzz_target!(|data: &[u8]| {
    assert_eq!(
        format!("{:?}", sip::parse(data)),
        format!("{:?}", sip_reference::parse(data))
    );
    assert_eq!(
        format!("{:?}", sip::parse_request(data)),
        format!("{:?}", sip_reference::parse_request(data))
    );
});
