// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The window's check before it signs for a worker. Never panics, and
//! whatever it lets through really is a login request for this user with
//! this key.

#![no_main]

use feroshell_ipc::userauth::{USERAUTH_REQUEST, check_sign_request};
use libfuzzer_sys::fuzz_target;

fn string<'a>(r: &mut &'a [u8]) -> &'a [u8] {
    let n = u32::from_be_bytes([r[0], r[1], r[2], r[3]]) as usize;
    let s = &r[4..4 + n];
    *r = &r[4 + n..];
    s
}

fuzz_target!(|input: (Vec<u8>, Vec<u8>, u32, bool)| {
    let (blob, data, flags, rsa) = input;
    if check_sign_request(&blob, &data, flags, "me", rsa).is_ok() {
        // Accepted: walk it again without checks (would panic if malformed).
        let mut r = data.as_slice();
        let sid = string(&mut r);
        assert!(matches!(sid.len(), 32 | 48 | 64));
        assert_eq!(r[0], USERAUTH_REQUEST);
        r = &r[1..];
        assert_eq!(string(&mut r), b"me");
        assert_eq!(string(&mut r), b"ssh-connection");
        assert_eq!(string(&mut r), b"publickey");
        assert_eq!(r[0], 1);
        r = &r[1..];
        let _alg = string(&mut r);
        assert_eq!(string(&mut r), blob.as_slice());
        assert!(r.is_empty());
    }
});
