// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Any bytes as a message body: decoding never panics, and whatever is
//! accepted encodes back to exactly the same bytes.

#![no_main]

use feroshell_ipc::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &[u8]| {
    if let Ok(m) = Message::decode(body) {
        let frame = m.encode().expect("an accepted message encodes");
        assert_eq!(&frame[4..], body, "{m:?}");
        // Each side refuses what only the other may send; every message
        // has at least one sender.
        assert!(
            m.sent_by(feroshell_ipc::Side::Window) || m.sent_by(feroshell_ipc::Side::Worker)
        );
    }
});
