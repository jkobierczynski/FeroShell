// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The client side of Mosh (mobile shell, <https://mosh.org>), protocol
//! version 2 as mosh 1.3 and 1.4 speak it, without any I/O.
//!
//! Mosh logs in over SSH only to start `mosh-server new` on the host,
//! which prints `MOSH CONNECT <port> <key>` ([`parse_connect`]) and waits
//! for UDP datagrams on that port. From then on the SSH connection is not
//! needed: every datagram is AES-128-OCB sealed with the 128-bit key
//! ([`crypto`]), carries a sequence number and two 16-bit timestamps for the
//! round-trip time, and one fragment ([`fragment`]) of a zlib-compressed
//! instruction ([`wire`]). An instruction says "from your state `old`, here
//! is how to reach my state `new`; I have your state `ack`".
//!
//! The client's state is the list of keystrokes and window sizes it has
//! sent; the server's is its screen, sent as the escape sequences that
//! repaint a terminal from one screen to the next. [`Client`] keeps both
//! sides of that: feed it datagrams and keystrokes, and it says what to
//! send and when, and what to show.
//!
//! This client keeps one copy of the server's screen (the application's
//! terminal), so it takes only a diff from the screen it shows. A diff from
//! an older one is dropped and the server resends from the screen this
//! client acknowledged once its retransmission timer runs out. Mosh's
//! local echo (predictions) is not here.

pub mod crypto;
pub mod fragment;
mod transport;
pub mod wire;

pub use transport::{Client, Event, MAX_DATAGRAM};

/// The 16-byte session key, printed by `mosh-server` as 22 base64
/// characters (the `==` left off).
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 16]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(…)")
    }
}

impl Key {
    /// The key from its printed form, as mosh's `Base64Key`: exactly 22
    /// characters of the standard alphabet that encode 16 bytes and
    /// nothing more.
    #[must_use]
    pub fn parse(printed: &str) -> Option<Self> {
        let b = printed.as_bytes();
        if b.len() != 22 {
            return None;
        }
        let mut bits: u32 = 0;
        let mut n = 0u32;
        let mut out = [0u8; 16];
        let mut i = 0;
        for &c in b {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            bits = (bits << 6) | u32::from(v);
            n += 6;
            if n >= 8 {
                n -= 8;
                *out.get_mut(i)? = u8::try_from((bits >> n) & 0xff).ok()?;
                i += 1;
            }
        }
        // 22 × 6 = 132 bits: the 4 left over must be zero, or another
        // printing of the same key would also be taken.
        if i != 16 || bits & ((1 << n) - 1) != 0 {
            return None;
        }
        Some(Self(out))
    }

    /// The raw bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// What `mosh-server new` printed, once it has said where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    /// The UDP port the server listens on.
    pub port: u16,
    /// The session key.
    pub key: Key,
}

/// Looks for `MOSH CONNECT <port> <key>` on a line of the server's output.
#[must_use]
pub fn parse_connect(output: &[u8]) -> Option<Connect> {
    let text = String::from_utf8_lossy(output);
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("MOSH CONNECT ")?;
        let mut parts = rest.split_whitespace();
        let port = parts.next()?.parse::<u16>().ok().filter(|&p| p != 0)?;
        let key = Key::parse(parts.next()?)?;
        Some(Connect { port, key })
    })
}

/// The command line that starts the server, as mosh's `mosh` script runs
/// it: reply from the address SSH came in on (`-s`), 256 colours, and
/// `lang` (a UTF-8 locale such as `LANG=C.UTF-8`) for a host whose own
/// locale is not UTF-8. `server` is the program (`mosh-server`, or a
/// path); `$SSH_CONNECTION` is printed first so that the client can also
/// try the address the host saw.
#[must_use]
pub fn server_command(server: &str, lang: &str) -> String {
    format!(
        "echo \"MOSH SSH $SSH_CONNECTION\"; {} new -s -c 256 -l {}",
        shell_word(server),
        shell_word(lang)
    )
}

/// The host's own address from the `MOSH SSH` line [`server_command`]
/// prints: the third word of `$SSH_CONNECTION`.
#[must_use]
pub fn parse_ssh_connection(output: &[u8]) -> Option<std::net::IpAddr> {
    let text = String::from_utf8_lossy(output);
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("MOSH SSH ")?;
        rest.split_whitespace().nth(2)?.parse().ok()
    })
}

/// A word for a POSIX shell (and fish): left alone when plain, else single
/// quoted.
fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@%+,".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        // 16 zero bytes, and mosh's own example form.
        assert_eq!(
            Key::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap().bytes(),
            &[0; 16]
        );
        let k = Key::parse("4NeCCgvZFe2RnPgrcU1PQw").unwrap();
        assert_eq!(k.bytes()[0], 0xe0);
        assert_eq!(k.bytes()[15], 0x43);
        // Leftover bits set, wrong length, wrong letters.
        assert!(Key::parse("AAAAAAAAAAAAAAAAAAAAAB").is_none());
        assert!(Key::parse("AAAAAAAAAAAAAAAAAAAAA").is_none());
        assert!(Key::parse("AAAAAAAAAAAAAAAAAAAAA=").is_none());
        assert!(Key::parse("AAAAAAAAAAAAAAAAAAAAA-").is_none());
        assert_eq!(format!("{k:?}"), "Key(…)");
    }

    #[test]
    fn connect_line() {
        let out = b"MOSH SSH 10.0.0.2 51000 10.0.0.9 22\r\n\r\nMOSH CONNECT 60001 4NeCCgvZFe2RnPgrcU1PQw\r\n";
        let c = parse_connect(out).unwrap();
        assert_eq!(c.port, 60001);
        assert_eq!(c.key, Key::parse("4NeCCgvZFe2RnPgrcU1PQw").unwrap());
        assert_eq!(parse_ssh_connection(out), Some("10.0.0.9".parse().unwrap()));
        assert!(parse_connect(b"MOSH CONNECT 0 4NeCCgvZFe2RnPgrcU1PQw").is_none());
        assert!(parse_connect(b"MOSH CONNECT 60001 short").is_none());
        assert!(parse_connect(b"bash: mosh-server: command not found").is_none());
        assert!(parse_ssh_connection(b"MOSH SSH \n").is_none());
    }

    #[test]
    fn command() {
        assert_eq!(
            server_command("mosh-server", "LANG=C.UTF-8"),
            "echo \"MOSH SSH $SSH_CONNECTION\"; mosh-server new -s -c 256 -l LANG=C.UTF-8"
        );
        assert_eq!(
            server_command("/opt/my mosh/mosh-server", "LANG=it's"),
            "echo \"MOSH SSH $SSH_CONNECTION\"; '/opt/my mosh/mosh-server' new -s -c 256 \
             -l 'LANG=it'\\''s'"
        );
    }
}
