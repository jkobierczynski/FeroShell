// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The few protocol-buffer messages mosh sends, written and read by hand
//! (proto2, `transportinstruction.proto`, `userinput.proto`,
//! `hostinput.proto`). Reading skips fields it does not know and refuses
//! anything malformed; nothing read can make it allocate more than the
//! input's size.

/// `TransportBuffers.Instruction`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Instruction {
    /// 2 for every mosh since 1.0.
    pub protocol_version: u32,
    /// The receiver state the diff starts from.
    pub old_num: u64,
    /// The state it leads to (`u64::MAX`: the sender is shutting down).
    pub new_num: u64,
    /// The latest of the other side's states the sender has.
    pub ack_num: u64,
    /// The sender keeps no states older than this.
    pub throwaway_num: u64,
    /// A `UserMessage` or `HostMessage`, or empty.
    pub diff: Vec<u8>,
    /// Random padding.
    pub chaff: Vec<u8>,
}

/// What mosh calls `MOSH_PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: u32 = 2;

/// One field of a message as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

/// The fields of a message, in order; `None` once it is malformed.
fn fields(mut b: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let key = varint(&mut b)?;
        let field = key >> 3;
        if field == 0 {
            return None;
        }
        let value = match key & 7 {
            0 => Value::Varint(varint(&mut b)?),
            1 => {
                b = b.get(8..)?;
                Value::Fixed
            }
            2 => {
                let len = usize::try_from(varint(&mut b)?).ok()?;
                let (v, rest) = (b.get(..len)?, b.get(len..)?);
                b = rest;
                Value::Bytes(v)
            }
            5 => {
                b = b.get(4..)?;
                Value::Fixed
            }
            _ => return None,
        };
        out.push((field, value));
    }
    Some(out)
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    for i in 0..10 {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(u8::try_from(v & 0x7f).unwrap_or(0) | 0x80);
        v >>= 7;
    }
    out.push(u8::try_from(v).unwrap_or(0));
}

fn put_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

fn put_bytes(out: &mut Vec<u8>, field: u64, v: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

impl Instruction {
    /// Serialised, all fields present (as mosh sets them all).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.diff.len() + self.chaff.len() + 48);
        put_uint(&mut out, 1, u64::from(self.protocol_version));
        put_uint(&mut out, 2, self.old_num);
        put_uint(&mut out, 3, self.new_num);
        put_uint(&mut out, 4, self.ack_num);
        put_uint(&mut out, 5, self.throwaway_num);
        put_bytes(&mut out, 6, &self.diff);
        put_bytes(&mut out, 7, &self.chaff);
        out
    }

    /// Read; `None` if malformed or a field has the wrong type.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut i = Self::default();
        for (field, value) in fields(b)? {
            match (field, value) {
                (1, Value::Varint(v)) => i.protocol_version = u32::try_from(v).ok()?,
                (2, Value::Varint(v)) => i.old_num = v,
                (3, Value::Varint(v)) => i.new_num = v,
                (4, Value::Varint(v)) => i.ack_num = v,
                (5, Value::Varint(v)) => i.throwaway_num = v,
                (6, Value::Bytes(v)) => i.diff = v.to_vec(),
                (7, Value::Bytes(v)) => i.chaff = v.to_vec(),
                (1..=7, _) => return None,
                _ => {}
            }
        }
        Some(i)
    }
}

/// What the client sends: keystrokes and window sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserEvent {
    /// Bytes typed (or pasted).
    Keys(Vec<u8>),
    /// The window's size in cells.
    Resize {
        /// Columns.
        cols: u16,
        /// Rows.
        rows: u16,
    },
}

/// A `ClientBuffers.UserMessage` with these events, keystrokes in a row
/// joined into one instruction (as mosh's `UserStream::diff_from`).
#[must_use]
pub fn encode_user(events: &[UserEvent]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keys: Vec<u8> = Vec::new();
    let flush = |out: &mut Vec<u8>, keys: &mut Vec<u8>| {
        if !keys.is_empty() {
            let mut ks = Vec::with_capacity(keys.len() + 4);
            put_bytes(&mut ks, 4, keys);
            let mut inst = Vec::with_capacity(ks.len() + 4);
            put_bytes(&mut inst, 2, &ks);
            put_bytes(out, 1, &inst);
            keys.clear();
        }
    };
    for e in events {
        match e {
            UserEvent::Keys(k) => keys.extend_from_slice(k),
            UserEvent::Resize { cols, rows } => {
                flush(&mut out, &mut keys);
                let mut r = Vec::new();
                put_uint(&mut r, 5, u64::from(*cols));
                put_uint(&mut r, 6, u64::from(*rows));
                let mut inst = Vec::new();
                put_bytes(&mut inst, 3, &r);
                put_bytes(&mut out, 1, &inst);
            }
        }
    }
    flush(&mut out, &mut keys);
    out
}

/// What a `HostBuffers.HostMessage` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    /// Terminal output that repaints the screen.
    Bytes(Vec<u8>),
    /// The server's screen size.
    Resize {
        /// Columns.
        cols: i64,
        /// Rows.
        rows: i64,
    },
    /// The server has applied the user's input up to this state (for
    /// local echo).
    EchoAck(u64),
}

/// A `HostMessage` read; `None` if malformed.
#[must_use]
pub fn decode_host(b: &[u8]) -> Option<Vec<HostEvent>> {
    let mut out = Vec::new();
    for (field, value) in fields(b)? {
        let Value::Bytes(inst) = value else {
            if field == 1 {
                return None;
            }
            continue;
        };
        if field != 1 {
            continue;
        }
        for (ext, v) in fields(inst)? {
            let Value::Bytes(body) = v else { continue };
            match ext {
                2 => {
                    for (f, v) in fields(body)? {
                        if let (4, Value::Bytes(s)) = (f, v) {
                            out.push(HostEvent::Bytes(s.to_vec()));
                        }
                    }
                }
                3 => {
                    let (mut cols, mut rows) = (0, 0);
                    for (f, v) in fields(body)? {
                        match (f, v) {
                            // int32: negative values come as 10-byte varints.
                            (5, Value::Varint(x)) => cols = i64::from(x as i32),
                            (6, Value::Varint(x)) => rows = i64::from(x as i32),
                            _ => {}
                        }
                    }
                    out.push(HostEvent::Resize { cols, rows });
                }
                7 => {
                    for (f, v) in fields(body)? {
                        if let (8, Value::Varint(n)) = (f, v) {
                            out.push(HostEvent::EchoAck(n));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some(out)
}

/// A `HostMessage` with these events, for tests and the fuzzer standing in
/// for a server.
#[must_use]
pub fn encode_host(events: &[HostEvent]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        let mut inst = Vec::new();
        match e {
            HostEvent::Bytes(b) => {
                let mut hb = Vec::new();
                put_bytes(&mut hb, 4, b);
                put_bytes(&mut inst, 2, &hb);
            }
            HostEvent::Resize { cols, rows } => {
                let mut r = Vec::new();
                put_uint(&mut r, 5, *cols as u64);
                put_uint(&mut r, 6, *rows as u64);
                put_bytes(&mut inst, 3, &r);
            }
            HostEvent::EchoAck(n) => {
                let mut a = Vec::new();
                put_uint(&mut a, 8, *n);
                put_bytes(&mut inst, 7, &a);
            }
        }
        put_bytes(&mut out, 1, &inst);
    }
    out
}

/// A `UserMessage` read, as the server would (for tests).
#[must_use]
pub fn decode_user(b: &[u8]) -> Option<Vec<UserEvent>> {
    let mut out = Vec::new();
    for (field, value) in fields(b)? {
        let (1, Value::Bytes(inst)) = (field, value) else {
            continue;
        };
        for (ext, v) in fields(inst)? {
            let Value::Bytes(body) = v else { continue };
            match ext {
                2 => {
                    for (f, v) in fields(body)? {
                        if let (4, Value::Bytes(k)) = (f, v) {
                            out.push(UserEvent::Keys(k.to_vec()));
                        }
                    }
                }
                3 => {
                    let (mut cols, mut rows) = (0, 0);
                    for (f, v) in fields(body)? {
                        match (f, v) {
                            (5, Value::Varint(x)) => cols = u16::try_from(x).ok()?,
                            (6, Value::Varint(x)) => rows = u16::try_from(x).ok()?,
                            _ => {}
                        }
                    }
                    out.push(UserEvent::Resize { cols, rows });
                }
                _ => {}
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_round_trip() {
        let i = Instruction {
            protocol_version: 2,
            old_num: 3,
            new_num: u64::MAX,
            ack_num: 300,
            throwaway_num: 1,
            diff: b"diff".to_vec(),
            chaff: vec![0xff; 3],
        };
        let b = i.encode();
        assert_eq!(&b[..2], &[0x08, 0x02]);
        assert_eq!(Instruction::decode(&b), Some(i));
        // An unknown field is skipped; a known one of the wrong type is not.
        let mut extra = b.clone();
        extra.extend_from_slice(&[0x45, 1, 2, 3, 4]); // field 8, fixed32
        assert!(Instruction::decode(&extra).is_some());
        assert!(Instruction::decode(&[0x12, 0x00]).is_none()); // old_num as bytes
        assert!(Instruction::decode(&[0x32, 0x05, 1]).is_none()); // short
        assert!(Instruction::decode(&[0x08; 11]).is_none());
        assert!(Instruction::decode(&[0x00, 0x00]).is_none()); // field 0
        assert!(Instruction::decode(&[0x0b]).is_none()); // group
    }

    #[test]
    fn user_messages() {
        let ev = [
            UserEvent::Resize { cols: 80, rows: 24 },
            UserEvent::Keys(b"l".to_vec()),
            UserEvent::Keys(b"s\r".to_vec()),
        ];
        let b = encode_user(&ev);
        // What protoc's encoder gives for the same message.
        assert_eq!(
            b,
            [
                0x0a, 0x06, 0x1a, 0x04, 0x28, 0x50, 0x30, 0x18, //
                0x0a, 0x07, 0x12, 0x05, 0x22, 0x03, b'l', b's', b'\r'
            ]
        );
        assert_eq!(
            decode_user(&b).unwrap(),
            [
                UserEvent::Resize { cols: 80, rows: 24 },
                UserEvent::Keys(b"ls\r".to_vec())
            ]
        );
        assert!(encode_user(&[]).is_empty());
    }

    #[test]
    fn host_messages() {
        let ev = vec![
            HostEvent::Resize {
                cols: 100,
                rows: 30,
            },
            HostEvent::Bytes(b"\x1b[H".to_vec()),
            HostEvent::EchoAck(9),
        ];
        assert_eq!(decode_host(&encode_host(&ev)).unwrap(), ev);
        let neg = encode_host(&[HostEvent::Resize { cols: -1, rows: 2 }]);
        assert_eq!(
            decode_host(&neg).unwrap(),
            [HostEvent::Resize { cols: -1, rows: 2 }]
        );
        assert!(decode_host(&[0x08, 0x01]).is_none());
        assert_eq!(decode_host(&[]).unwrap(), []);
    }
}
