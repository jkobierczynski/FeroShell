// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The CBOR (RFC 8949) CTAP2 needs: integers, byte and text strings,
//! arrays, maps, booleans and null. Encoding writes CTAP2's canonical form
//! (shortest lengths; callers give map keys in canonical order). Decoding
//! takes what a security key sends and is bounded: definite lengths only,
//! limited depth and item count, every length checked against what is
//! left, so a hostile device can only make it fail.

use std::fmt;

/// Deepest nesting decoded.
const MAX_DEPTH: usize = 16;

/// Most items (array elements, map entries) in one decoded message.
const MAX_ITEMS: usize = 4096;

#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(i) => write!(f, "{i}"),
            Value::Bytes(b) => write!(f, "h'{}'", hex(b)),
            Value::Text(t) => write!(f, "{t:?}"),
            Value::Array(a) => f.debug_list().entries(a).finish(),
            Value::Map(m) => f
                .debug_map()
                .entries(m.iter().map(|(k, v)| (k, v)))
                .finish(),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Null => f.write_str("null"),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Why decoding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bad CBOR: {}", self.0)
    }
}

impl std::error::Error for DecodeError {}

impl Value {
    /// A map entry by integer key.
    #[must_use]
    pub fn get(&self, key: i64) -> Option<&Value> {
        self.get_key(&Value::Int(key))
    }

    /// A map entry by text key.
    #[must_use]
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn get_key(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The canonical encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Value::Int(i) if *i >= 0 => head(out, 0, i.unsigned_abs()),
            // -1 - n is encoded as n.
            Value::Int(i) => head(out, 1, (-1 - i).unsigned_abs()),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                for v in a {
                    v.encode_into(out);
                }
            }
            Value::Map(m) => {
                head(out, 5, m.len() as u64);
                for (k, v) in m {
                    k.encode_into(out);
                    v.encode_into(out);
                }
            }
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Null => out.push(0xf6),
        }
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

/// A map from integer keys (CTAP2 command parameters), in key order.
#[must_use]
pub fn int_map(entries: Vec<(i64, Value)>) -> Value {
    let mut e = entries;
    // Canonical order for integer keys: 0, 1, …, then -1, -2, …
    e.sort_by_key(|(k, _)| if *k >= 0 { (0, *k) } else { (1, -*k) });
    Value::Map(e.into_iter().map(|(k, v)| (Value::Int(k), v)).collect())
}

/// A map from text keys, in CTAP2's canonical order (shorter first, then
/// bytewise).
#[must_use]
pub fn text_map(entries: Vec<(&str, Value)>) -> Value {
    let mut e = entries;
    e.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then(a.cmp(b)));
    Value::Map(
        e.into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect(),
    )
}

/// Decode one value from the start of `data`; returns it and the rest.
///
/// # Errors
/// Malformed, unsupported (floats, tags, indefinite lengths) or beyond the
/// limits.
pub fn decode(data: &[u8]) -> Result<(Value, &[u8]), DecodeError> {
    let mut d = Decoder { data, items: 0 };
    let v = d.value(0)?;
    Ok((v, d.data))
}

/// Decode `data`, which must hold exactly one value.
///
/// # Errors
/// As [`decode`], or bytes are left over.
pub fn decode_all(data: &[u8]) -> Result<Value, DecodeError> {
    let (v, rest) = decode(data)?;
    if !rest.is_empty() {
        return Err(DecodeError("trailing bytes"));
    }
    Ok(v)
}

struct Decoder<'a> {
    data: &'a [u8],
    items: usize,
}

impl Decoder<'_> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        let (&b, rest) = self.data.split_first().ok_or(DecodeError("truncated"))?;
        self.data = rest;
        Ok(b)
    }

    fn take(&mut self, n: u64) -> Result<&[u8], DecodeError> {
        let n = usize::try_from(n).map_err(|_| DecodeError("length too large"))?;
        if n > self.data.len() {
            return Err(DecodeError("length past the end"));
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    fn argument(&mut self, info: u8) -> Result<u64, DecodeError> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.byte()?),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().unwrap_or([0; 2]),
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().unwrap_or([0; 4]),
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap_or([0; 8])),
            _ => return Err(DecodeError("indefinite or reserved length")),
        })
    }

    fn count(&mut self, n: u64) -> Result<usize, DecodeError> {
        let n = usize::try_from(n).map_err(|_| DecodeError("too many items"))?;
        // Every item takes at least a byte.
        if n > self.data.len() {
            return Err(DecodeError("more items than bytes"));
        }
        self.items = self.items.saturating_add(n);
        if self.items > MAX_ITEMS {
            return Err(DecodeError("too many items"));
        }
        Ok(n)
    }

    fn value(&mut self, depth: usize) -> Result<Value, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError("nested too deeply"));
        }
        let b = self.byte()?;
        let (major, info) = (b >> 5, b & 0x1f);
        Ok(match major {
            0 => Value::Int(
                i64::try_from(self.argument(info)?)
                    .map_err(|_| DecodeError("integer too large"))?,
            ),
            1 => {
                let n = i64::try_from(self.argument(info)?)
                    .map_err(|_| DecodeError("integer too large"))?;
                Value::Int(-1 - n)
            }
            2 => {
                let n = self.argument(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.argument(info)?;
                let t = std::str::from_utf8(self.take(n)?)
                    .map_err(|_| DecodeError("text is not UTF-8"))?;
                Value::Text(t.to_owned())
            }
            4 => {
                let arg = self.argument(info)?;
                let n = self.count(arg)?;
                let mut a = Vec::with_capacity(n);
                for _ in 0..n {
                    a.push(self.value(depth + 1)?);
                }
                Value::Array(a)
            }
            5 => {
                let arg = self.argument(info)?;
                let n = self.count(arg)?;
                let mut m = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    let v = self.value(depth + 1)?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => return Err(DecodeError("unsupported simple value or float")),
            },
            _ => return Err(DecodeError("tags are not supported")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Examples from RFC 8949 Appendix A.
    #[test]
    fn rfc_8949_examples() {
        let cases: Vec<(Value, &str)> = vec![
            (Value::Int(0), "00"),
            (Value::Int(23), "17"),
            (Value::Int(24), "1818"),
            (Value::Int(100), "1864"),
            (Value::Int(1000), "1903e8"),
            (Value::Int(1_000_000), "1a000f4240"),
            (Value::Int(1_000_000_000_000), "1b000000e8d4a51000"),
            (Value::Int(-1), "20"),
            (Value::Int(-10), "29"),
            (Value::Int(-100), "3863"),
            (Value::Int(-1000), "3903e7"),
            (Value::Bool(false), "f4"),
            (Value::Bool(true), "f5"),
            (Value::Null, "f6"),
            (Value::Bytes(vec![]), "40"),
            (Value::Bytes(vec![1, 2, 3, 4]), "4401020304"),
            (Value::Text(String::new()), "60"),
            (Value::Text("IETF".into()), "6449455446"),
            (Value::Text("\u{00fc}".into()), "62c3bc"),
            (Value::Array(vec![]), "80"),
            (
                Value::Array(vec![
                    Value::Int(1),
                    Value::Array(vec![Value::Int(2), Value::Int(3)]),
                    Value::Array(vec![Value::Int(4), Value::Int(5)]),
                ]),
                "8301820203820405",
            ),
            (
                Value::Array((1..=25).map(Value::Int).collect()),
                "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
            ),
            (Value::Map(vec![]), "a0"),
            (
                Value::Map(vec![
                    (Value::Int(1), Value::Int(2)),
                    (Value::Int(3), Value::Int(4)),
                ]),
                "a201020304",
            ),
            (
                text_map(vec![
                    ("a", Value::Int(1)),
                    ("b", Value::Array(vec![Value::Int(2), Value::Int(3)])),
                ]),
                "a26161016162820203",
            ),
        ];
        for (v, hx) in cases {
            assert_eq!(v.encode(), h(hx), "{v:?}");
            assert_eq!(decode_all(&h(hx)).unwrap(), v, "{hx}");
        }
    }

    #[test]
    fn canonical_key_order() {
        let m = int_map(vec![
            (-2, Value::Int(0)),
            (3, Value::Int(0)),
            (-1, Value::Int(0)),
            (1, Value::Int(0)),
        ]);
        let keys: Vec<_> = match m {
            Value::Map(m) => m.into_iter().map(|(k, _)| k.as_int().unwrap()).collect(),
            _ => unreachable!(),
        };
        assert_eq!(keys, [1, 3, -1, -2]);
        let m = text_map(vec![
            ("type", Value::Null),
            ("id", Value::Null),
            ("alg", Value::Null),
        ]);
        assert_eq!(
            m.encode(),
            [
                &[0xa3][..],
                &h("626964f6"),
                &h("63616c67f6"),
                &h("6474797065f6")
            ]
            .concat()
        );
    }

    #[test]
    fn hostile_input_only_fails() {
        for bad in [
            &h("5f")[..],                 // indefinite bytes
            &h("9f")[..],                 // indefinite array
            &h("c0")[..],                 // tag
            &h("f97e00")[..],             // half float
            &h("5a00010000")[..],         // 64 KiB of bytes promised, none there
            &h("9bffffffffffffffff")[..], // absurd array
            &h("62c3")[..],               // truncated text
            &h("62ff00")[..],             // invalid UTF-8
            &h("1bffffffffffffffff")[..], // integer beyond i64
        ] {
            assert!(decode(bad).is_err(), "{bad:02x?}");
        }
        // Too deep.
        let deep = vec![0x81u8; 64];
        assert!(decode(&deep).is_err());
        // Leftovers are refused by decode_all but returned by decode.
        assert!(decode_all(&h("0000")).is_err());
        assert_eq!(decode(&h("0001")).unwrap().1, &[1]);
    }
}
