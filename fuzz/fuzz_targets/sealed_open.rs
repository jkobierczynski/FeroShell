// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Feeds arbitrary text, as a hostile or damaged export would hold it, to
//! the encrypted file's header reader and to opening it with a key. Nothing
//! may panic, no cost outside the accepted bounds may be taken, and only
//! what this key sealed opens.

#![no_main]

use std::sync::OnceLock;

use feroshell_sealed::{Kdf, Key, header};
use libfuzzer_sys::fuzz_target;

fn key() -> &'static Key {
    static KEY: OnceLock<Key> = OnceLock::new();
    KEY.get_or_init(|| Key::with_kdf("fuzzing passphrase", Kdf::LOWEST).expect("key"))
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(h) = header(text) {
        assert!(h.kdf.acceptable(), "{:?}", h.kdf);
    }
    if let Ok(content) = key().open(text) {
        // Opened: it must round-trip through this key.
        let again = key().seal(&content).expect("seal");
        assert_eq!(*key().open(&again).expect("open"), *content);
    }
});
