// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Checks an update file the way FeroShell does:
//! `cargo run -p feroshell-update --example verify -- update.txt update.txt.sig [KEY]`
//! with KEY the base64 public key (default: the one built in).

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(file), Some(sig)) = (args.first(), args.get(1)) else {
        eprintln!("usage: verify update.txt update.txt.sig [base64 public key]");
        std::process::exit(2);
    };
    let key = match args.get(2) {
        Some(k) => {
            use base64ct::{Base64, Encoding};
            Base64::decode_vec(k.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
        }
        None => feroshell_update::public_key(),
    };
    let Some(key) = key else {
        eprintln!("no public key (this build has none; pass one)");
        std::process::exit(2);
    };
    let read = |p: &str| std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    match feroshell_update::verify(&read(file), &read(sig), &key) {
        Ok(u) => println!(
            "ok: version {} released {} {}",
            u.version, u.released, u.url
        ),
        Err(e) => {
            eprintln!("refused: {e}");
            std::process::exit(1);
        }
    }
}
