// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Per-OS implementations of the `fero-core` traits (storage, secrets, agent,
//! clock) for FeroShell: `~/.ssh`, XDG directories, `%APPDATA%`, `~/Library`,
//! OS keychains and SSH agents.

/// Name of the operating system this build targets.
#[must_use]
pub fn os_name() -> &'static str {
    std::env::consts::OS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_name_is_supported() {
        assert!(matches!(os_name(), "linux" | "macos" | "windows"));
    }
}
