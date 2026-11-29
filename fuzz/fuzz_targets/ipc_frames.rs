// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A byte stream from the other process, cut into frames as the reader
//! does: never panics, never takes more than the stream holds, and a
//! length over the cap is refused before its body arrives.

#![no_main]

use feroshell_ipc::{MAX_FRAME, Message, next_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut buf = Vec::new();
    // Feed in uneven pieces, as a pipe delivers them.
    for (i, chunk) in data.chunks(1 + data.len() % 7).enumerate() {
        buf.extend_from_slice(chunk);
        loop {
            let before = buf.len();
            match next_frame(&mut buf) {
                Ok(Some(body)) => {
                    assert!(body.len() <= MAX_FRAME);
                    assert_eq!(buf.len(), before - 4 - body.len());
                    let _ = Message::decode(&body);
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
        let _ = i;
    }
});
