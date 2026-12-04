// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Datagrams as mosh's `Network::Connection` and `Crypto::Session` make
//! them: the low 8 bytes of the 12-byte nonce (direction bit and sequence
//! number) in the clear, then AES-128-OCB3 of two 16-bit timestamps and the
//! payload, with a 16-byte tag and no associated data.

use aes::Aes128;
use ocb3::aead::{AeadInOut, KeyInit};
use ocb3::{Nonce, Ocb3, Tag};

use crate::Key;

/// Bytes a datagram adds to its payload: nonce, timestamps, tag.
pub const OVERHEAD: usize = 8 + 4 + 16;

/// The high bit of the nonce: set on what the server sends.
const TO_CLIENT: u64 = 1 << 63;

/// "No timestamp" in either field.
pub const NO_TIMESTAMP: u16 = u16::MAX;

/// A packet's contents once opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The sender's sequence number (without the direction bit).
    pub seq: u64,
    /// The sender's clock, in milliseconds modulo 2¹⁶.
    pub timestamp: u16,
    /// The receiver's last timestamp, advanced by how long the sender held
    /// it; [`NO_TIMESTAMP`] if it has none recent.
    pub timestamp_reply: u16,
    /// A fragment.
    pub payload: Vec<u8>,
}

/// Seals what the client sends and opens what the server sends.
pub struct Session {
    cipher: Ocb3<Aes128>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session")
    }
}

fn nonce(direction_seq: u64) -> Nonce<ocb3::consts::U12> {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&direction_seq.to_be_bytes());
    n.into()
}

impl Session {
    /// For this key.
    #[must_use]
    pub fn new(key: &Key) -> Self {
        Self {
            cipher: Ocb3::new(key.bytes().into()),
        }
    }

    /// A client-to-server datagram.
    #[must_use]
    pub fn seal(&self, seq: u64, timestamp: u16, timestamp_reply: u16, payload: &[u8]) -> Vec<u8> {
        self.seal_as(seq & !TO_CLIENT, timestamp, timestamp_reply, payload)
    }

    fn seal_as(&self, direction_seq: u64, ts: u16, reply: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(OVERHEAD + payload.len());
        out.extend_from_slice(&direction_seq.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&reply.to_be_bytes());
        out.extend_from_slice(payload);
        // Encrypting a slice in memory cannot fail (only lengths beyond
        // OCB's limits could, far past a datagram).
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce(direction_seq), &[], (&mut out[8..]).into())
            .unwrap_or_default();
        out.extend_from_slice(&tag);
        out
    }

    /// A server-to-client datagram, or `None` if it is not one sealed with
    /// this key in that direction (or is too short).
    #[must_use]
    pub fn open(&self, datagram: &[u8]) -> Option<Packet> {
        self.open_as(datagram, true)
    }

    fn open_as(&self, datagram: &[u8], to_client: bool) -> Option<Packet> {
        if datagram.len() < OVERHEAD {
            return None;
        }
        let (head, rest) = datagram.split_at(8);
        let direction_seq = u64::from_be_bytes(head.try_into().ok()?);
        if (direction_seq & TO_CLIENT != 0) != to_client {
            return None;
        }
        let (body, tag) = rest.split_at(rest.len() - 16);
        let mut body = body.to_vec();
        let tag = Tag::<ocb3::consts::U16>::try_from(tag).ok()?;
        self.cipher
            .decrypt_inout_detached(&nonce(direction_seq), &[], body.as_mut_slice().into(), &tag)
            .ok()?;
        let ts = u16::from_be_bytes([*body.first()?, *body.get(1)?]);
        let reply = u16::from_be_bytes([*body.get(2)?, *body.get(3)?]);
        body.drain(..4);
        Some(Packet {
            seq: direction_seq & !TO_CLIENT,
            timestamp: ts,
            timestamp_reply: reply,
            payload: body,
        })
    }

    /// A server-to-client datagram, for tests and the fuzzer standing in
    /// for a server.
    #[must_use]
    pub fn seal_from_server(&self, seq: u64, ts: u16, reply: u16, payload: &[u8]) -> Vec<u8> {
        self.seal_as(seq | TO_CLIENT, ts, reply, payload)
    }

    /// A client-to-server datagram opened, as the server would.
    #[must_use]
    pub fn open_from_client(&self, datagram: &[u8]) -> Option<Packet> {
        self.open_as(datagram, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let key = Key::parse("4NeCCgvZFe2RnPgrcU1PQw").unwrap();
        let s = Session::new(&key);
        let d = s.seal(7, 1000, NO_TIMESTAMP, b"hello");
        assert_eq!(d.len(), OVERHEAD + 5);
        assert_eq!(&d[..8], &7u64.to_be_bytes());
        let p = s.open_from_client(&d).unwrap();
        assert_eq!(
            (p.seq, p.timestamp, p.timestamp_reply),
            (7, 1000, NO_TIMESTAMP)
        );
        assert_eq!(p.payload, b"hello");
        // The client does not take its own direction back.
        assert!(s.open(&d).is_none());
        let back = s.seal_from_server(3, 5, 6, b"");
        assert_eq!(s.open(&back).unwrap().seq, 3);
        for i in 0..back.len() {
            let mut t = back.clone();
            t[i] ^= 1;
            assert!(s.open(&t).is_none(), "byte {i}");
        }
        assert!(s.open(&back[..OVERHEAD - 1]).is_none());
        let other = Session::new(&Key::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap());
        assert!(other.open(&back).is_none());
    }

    /// RFC 7253's first example (empty input, nonce BBAA99887766554433221100)
    /// through the same cipher, to tie it to the standard.
    #[test]
    fn rfc7253() {
        let key: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let c: Ocb3<Aes128> = Ocb3::new(&key.into());
        let n: [u8; 12] = [
            0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
        ];
        let tag = c
            .encrypt_inout_detached(&n.into(), &[], (&mut [][..]).into())
            .unwrap();
        assert_eq!(
            tag.as_slice(),
            [
                0x78, 0x54, 0x07, 0xBF, 0xFF, 0xC8, 0xAD, 0x9E, 0xDC, 0xC5, 0x52, 0x0A, 0xC9, 0x11,
                0x1E, 0xE6
            ]
            .as_slice()
        );
    }
}
