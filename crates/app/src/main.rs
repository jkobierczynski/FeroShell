// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! FeroShell application entry point.
//!
//! The UI toolkit is chosen in phase 2 (see `docs/PROJECT.md` §6).

fn main() {
    println!("FeroShell {}", env!("CARGO_PKG_VERSION"));
    let _ = feroshell_platform::os_name();
}
