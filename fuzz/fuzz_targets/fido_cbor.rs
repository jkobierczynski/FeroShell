// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Any bytes as CBOR from a security key: decoding never panics, and what
//! decodes re-encodes to something that decodes to the same value.

#![no_main]

use feroshell_fido::cbor;
use feroshell_fido::ctap2;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((v, _rest)) = cbor::decode(data) {
        let again = cbor::decode_all(&v.encode()).expect("an encoding decodes");
        assert_eq!(again, v);
        let _ = ctap2::parse_info(&v);
    }
    let _ = ctap2::parse_attested(data, "ssh:");
});
