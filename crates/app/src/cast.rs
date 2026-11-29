// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session recordings in asciicast v2, the format of asciinema: a JSON
//! header line, then one `[time, "o", "text"]` line per piece of output
//! (`"r"` with `"COLSxROWS"` for a resize). Only the host's output is
//! recorded, never what is typed.
//!
//! Writing and reading need only JSON strings and numbers, so this module
//! has its own small encoder and a strict parser for exactly these lines,
//! with size limits, instead of a JSON crate.

use std::time::Instant;

/// Longest line read from a recording.
const MAX_LINE: usize = 4 * 1024 * 1024;

/// `s` as a JSON string, quotes included.
#[must_use]
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Turns output into asciicast lines.
#[derive(Debug)]
pub struct CastEncoder {
    start: Instant,
    /// The start of a UTF-8 sequence cut off at the end of a chunk.
    carry: Vec<u8>,
}

impl CastEncoder {
    /// A recording starting now; returns the encoder and the header line.
    #[must_use]
    pub fn new(cols: u16, rows: u16, title: &str) -> (Self, String) {
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let header = format!(
            "{{\"version\": 2, \"width\": {cols}, \"height\": {rows}, \"timestamp\": {unix}, \"title\": {}, \"env\": {{\"TERM\": \"xterm-256color\"}}}}\n",
            json_string(title)
        );
        (
            Self {
                start: Instant::now(),
                carry: Vec::new(),
            },
            header,
        )
    }

    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Output from the host, as a line (empty when nothing is complete).
    pub fn output(&mut self, bytes: &[u8]) -> String {
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(bytes);
        // Keep an incomplete UTF-8 sequence at the end for next time.
        let cut = incomplete_tail(&data);
        self.carry = data.split_off(data.len() - cut);
        if data.is_empty() {
            return String::new();
        }
        let text = String::from_utf8_lossy(&data);
        format!("[{:.6}, \"o\", {}]\n", self.now(), json_string(&text))
    }

    /// The terminal changed size.
    #[must_use]
    pub fn resize(&self, cols: u16, rows: u16) -> String {
        format!("[{:.6}, \"r\", \"{cols}x{rows}\"]\n", self.now())
    }
}

/// How many bytes at the end of `data` start a UTF-8 character that is
/// not complete yet (0 to 3).
fn incomplete_tail(data: &[u8]) -> usize {
    for back in 1..=3.min(data.len()) {
        let b = data[data.len() - back];
        if b & 0xc0 == 0x80 {
            continue; // a continuation byte: look further back
        }
        let need = match b {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => return 0,
        };
        return if need > back { back } else { 0 };
    }
    0
}

/// A recording read back.
#[derive(Debug, Clone, PartialEq)]
pub struct Recording {
    pub cols: u16,
    pub rows: u16,
    pub title: String,
    /// Output events: seconds from the start, and the text.
    pub events: Vec<(f64, String)>,
}

impl Recording {
    /// The length in seconds.
    #[must_use]
    pub fn duration(&self) -> f64 {
        self.events.last().map_or(0.0, |e| e.0)
    }
}

/// Read an asciicast v2 file (FeroShell's or asciinema's). Input events
/// and markers are skipped; resizes too, as the player keeps its pane's
/// size.
///
/// # Errors
/// A message for a file that is not asciicast v2.
pub fn parse(text: &str) -> Result<Recording, String> {
    let mut lines = text.lines();
    let header = lines.next().ok_or("the file is empty")?;
    let mut p = Parser::new(header);
    let fields = p
        .object()
        .map_err(|e| format!("not an asciicast header: {e}"))?;
    let num = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n == k)
            .and_then(|(_, v)| match v {
                Value::Number(x) => Some(*x),
                _ => None,
            })
    };
    if num("version") != Some(2.0) {
        return Err("only asciicast version 2 can be played".into());
    }
    let dim = |k: &str| {
        num(k)
            .filter(|x| *x >= 1.0 && *x <= 1000.0)
            .map(|x| x as u16)
            .ok_or_else(|| format!("the header has no valid {k}"))
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (cols, rows) = (dim("width")?, dim("height")?);
    let title = fields
        .iter()
        .find_map(|(n, v)| match v {
            Value::String(s) if n == "title" => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let mut events = Vec::new();
    for (n, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LINE {
            return Err(format!("line {} is too long", n + 2));
        }
        let mut p = Parser::new(line);
        let ev = p.array().map_err(|e| format!("line {}: {e}", n + 2))?;
        match ev.as_slice() {
            [Value::Number(t), Value::String(kind), Value::String(data)] => {
                if kind == "o" && t.is_finite() && *t >= 0.0 {
                    events.push((*t, data.clone()));
                }
            }
            _ => return Err(format!("line {}: not an event", n + 2)),
        }
    }
    Ok(Recording {
        cols,
        rows,
        title,
        events,
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Number(f64),
    String(String),
    /// Anything else (objects, arrays, true, null): skipped.
    Other,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }

    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), String> {
        self.ws();
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}'", char::from(c)))
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }

    fn object(&mut self) -> Result<Vec<(String, Value)>, String> {
        self.eat(b'{')?;
        let mut out = Vec::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.eat(b':')?;
            let v = self.value()?;
            out.push((k, v));
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => return Err("expected ',' or '}'".into()),
            }
        }
    }

    fn array(&mut self) -> Result<Vec<Value>, String> {
        self.eat(b'[')?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            out.push(self.value()?);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(out);
                }
                _ => return Err("expected ',' or ']'".into()),
            }
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        self.depth += 1;
        if self.depth > 32 {
            return Err("nested too deep".into());
        }
        let v = match self.peek() {
            Some(b'"') => Value::String(self.string()?),
            Some(b'{') => {
                self.object()?;
                Value::Other
            }
            Some(b'[') => {
                self.array()?;
                Value::Other
            }
            Some(b't' | b'f' | b'n') => {
                while self.i < self.s.len() && self.s[self.i].is_ascii_alphabetic() {
                    self.i += 1;
                }
                Value::Other
            }
            Some(_) => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                    )
                {
                    self.i += 1;
                }
                let n = std::str::from_utf8(&self.s[start..self.i])
                    .ok()
                    .and_then(|t| t.parse::<f64>().ok())
                    .ok_or("a bad number")?;
                Value::Number(n)
            }
            None => return Err("unexpected end".into()),
        };
        self.depth -= 1;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.s.get(self.i) != Some(&b'"') {
            return Err("expected a string".into());
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&b) = self.s.get(self.i) else {
                return Err("unterminated string".into());
            };
            self.i += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or("unterminated string")?;
                    self.i += 1;
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code)
                                && self.s.get(self.i..self.i + 2) == Some(b"\\u")
                            {
                                self.i += 2;
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                }
                            }
                            char::from_u32(code).unwrap_or('\u{fffd}')
                        }
                        _ => return Err("a bad escape".into()),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                _ => out.push(b),
            }
        }
        String::from_utf8(out).map_err(|_| "a string that is not UTF-8".into())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let h = self.s.get(self.i..self.i + 4).ok_or("a short \\u escape")?;
        self.i += 4;
        std::str::from_utf8(h)
            .ok()
            .and_then(|t| u32::from_str_radix(t, 16).ok())
            .ok_or_else(|| "a bad \\u escape".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let (mut enc, header) = CastEncoder::new(80, 24, "web \"01\"");
        let mut file = header;
        file.push_str(&enc.output(b"\x1b[1mhi\x1b[0m\r\n"));
        file.push_str(&enc.resize(100, 30));
        // A UTF-8 character split over two chunks.
        let check = "✓".as_bytes();
        assert!(enc.output(&check[..1]).is_empty());
        file.push_str(&enc.output(&check[1..]));
        file.push_str(&enc.output(b"tab\there \\ \x07"));
        let rec = parse(&file).unwrap();
        assert_eq!((rec.cols, rec.rows), (80, 24));
        assert_eq!(rec.title, "web \"01\"");
        let texts: Vec<&str> = rec.events.iter().map(|e| e.1.as_str()).collect();
        assert_eq!(texts, ["\x1b[1mhi\x1b[0m\r\n", "✓", "tab\there \\ \x07"]);
    }

    #[test]
    fn asciinema_files_play() {
        let file = r##"{"version": 2, "width": 120, "height": 40, "timestamp": 1700000000, "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}, "theme": {"fg": "#fff"}}
[0.25, "o", "\u001b[32m$\u001b[0m "]
[1.5, "i", "ls\r"]
[1.6, "m", ""]
[2.0, "o", "caf\u00e9 \ud83d\ude00\r\n"]
"##;
        let rec = parse(file).unwrap();
        assert_eq!((rec.cols, rec.rows), (120, 40));
        assert_eq!(rec.events.len(), 2);
        assert_eq!(rec.events[1].1, "café 😀\r\n");
        assert!((rec.duration() - 2.0).abs() < 1e-9);
    }

    #[test]
    fn bad_files_are_refused() {
        assert!(parse("").is_err());
        assert!(parse("{\"version\": 1, \"width\": 80, \"height\": 24}").is_err());
        assert!(parse("{\"version\": 2, \"width\": 0, \"height\": 24}").is_err());
        assert!(parse("{\"version\": 2, \"width\": 80, \"height\": 24}\n[1, \"o\"").is_err());
        let deep = format!(
            "{{\"version\": 2, \"width\": 80, \"height\": 24, \"x\": {}}}",
            "[".repeat(100)
        );
        assert!(parse(&deep).is_err());
    }
}
