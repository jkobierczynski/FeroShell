// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! What a hostile Mosh server (or anyone on the path who holds the key)
//! can send: arbitrary datagrams, and arbitrary payloads sealed with the
//! session key so they get past the authentication into the fragment
//! assembly, zlib and protobuf readers. Nothing may panic, and the client
//! keeps sending only bounded datagrams.

#![no_main]

use feroshell_mosh::crypto::Session;
use feroshell_mosh::{Client, Key, parse_connect, parse_ssh_connection};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_connect(data);
    let _ = parse_ssh_connection(data);
    let _ = feroshell_mosh::wire::Instruction::decode(data);
    let _ = feroshell_mosh::wire::decode_host(data);
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let key = Key::parse("4NeCCgvZFe2RnPgrcU1PQw").unwrap_or_else(|| unreachable!());
    let server = Session::new(&key);
    let mut c = Client::new(&key, 80, 24, 1);
    let mut now = 0u64;
    let size = usize::from(mode & 0x3f).max(1) * 16;
    for (i, chunk) in rest.chunks(size).enumerate() {
        now += 7;
        let seq = i as u64;
        let datagram = if mode & 0x80 == 0 {
            server.seal_from_server(seq, 1, u16::from(mode), chunk)
        } else {
            chunk.to_vec()
        };
        let _ = c.receive(now, &datagram);
        if mode & 0x40 != 0 {
            c.keys(now, chunk);
        }
        for d in c.tick(now) {
            assert!(d.len() <= 1280);
        }
        let _ = c.wakeup(now);
    }
});
