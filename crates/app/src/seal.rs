// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Tamper evidence for logs and recordings.
//!
//! Beside each log `X` FeroShell writes `X.chain`: a header line, then a
//! seal line `<offset> <hash>` at least every [`SEAL_EVERY`] while output
//! comes and when the log ends. Each hash is SHA-256 over the hash before
//! it and the log's bytes since the last seal, so a changed byte, a cut or
//! an addition shows up at the seal it falls under. When a log ends, its
//! last seal also goes into `log-index.chain` in the log folder, where
//! every line hashes the line before it; a log rewritten together with its
//! own chain then no longer matches the index.
//!
//! This makes changes visible, not impossible: someone who can write the
//! log folder can rewrite a log, its chain and the index together. Copy the
//! index somewhere else when a log has to hold up later.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// How often a running log is sealed (when output comes).
pub const SEAL_EVERY: Duration = Duration::from_secs(10);

/// The chain file's first line, before the log's file name.
const MAGIC: &str = "feroshell-log-chain 1";

/// The index of finished logs in a log folder.
pub const INDEX: &str = "log-index.chain";

/// Appends to an index are one at a time within FeroShell.
static INDEX_LOCK: Mutex<()> = Mutex::new(());

type Hash = [u8; 32];

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut h = [0u8; 32];
    for (i, out) in h.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(h)
}

fn genesis(file_name: &str) -> Hash {
    Sha256::digest(format!("{MAGIC} {file_name}").as_bytes()).into()
}

/// The chain path for log `log`.
#[must_use]
pub fn chain_path(log: &Path) -> PathBuf {
    let mut s = log.as_os_str().to_owned();
    s.push(".chain");
    PathBuf::from(s)
}

fn file_name(log: &Path) -> String {
    log.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Seals a log as it is written.
pub struct Sealer {
    chain: File,
    index: PathBuf,
    name: String,
    offset: u64,
    last: Hash,
    pending: Sha256,
    dirty: bool,
    sealed_at: Instant,
}

impl Sealer {
    /// Start the chain for the new, empty log `log`.
    ///
    /// # Errors
    /// When the chain file cannot be created.
    pub fn new(log: &Path, create: impl Fn(&Path) -> io::Result<File>) -> io::Result<Self> {
        let name = file_name(log);
        let mut chain = create(&chain_path(log))?;
        writeln!(chain, "{MAGIC} {name}")?;
        let last = genesis(&name);
        Ok(Self {
            chain,
            index: log.with_file_name(INDEX),
            name,
            offset: 0,
            last,
            pending: Sha256::new_with_prefix(last),
            dirty: false,
            sealed_at: Instant::now(),
        })
    }

    /// Bytes just written to the log.
    pub fn update(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.pending.update(bytes);
            self.offset += bytes.len() as u64;
            self.dirty = true;
        }
    }

    /// Seal now if output came since the last seal and it is time.
    ///
    /// # Errors
    /// When the chain cannot be written.
    pub fn maybe_seal(&mut self) -> io::Result<()> {
        if self.dirty && self.sealed_at.elapsed() >= SEAL_EVERY {
            self.seal()?;
        }
        Ok(())
    }

    fn seal(&mut self) -> io::Result<()> {
        let pending = std::mem::replace(&mut self.pending, Sha256::new());
        self.last = pending.finalize().into();
        self.pending = Sha256::new_with_prefix(self.last);
        self.dirty = false;
        self.sealed_at = Instant::now();
        writeln!(self.chain, "{} {}", self.offset, hex(&self.last))?;
        self.chain.flush()
    }

    /// The log ends: a last seal, and an index entry.
    ///
    /// # Errors
    /// When the chain or the index cannot be written.
    pub fn finish(mut self) -> io::Result<()> {
        self.seal()?;
        self.chain.sync_all()?;
        append_index(&self.index, self.offset, &self.last, &self.name)
    }
}

fn index_line_hash(prev: &Hash, body: &str) -> Hash {
    let mut h = Sha256::new_with_prefix(prev);
    h.update(body.as_bytes());
    h.finalize().into()
}

/// The last line hash of an index (zeros for none).
fn index_tail(index: &Path) -> io::Result<Hash> {
    let mut last = [0u8; 32];
    match File::open(index) {
        Ok(f) => {
            for line in BufReader::new(f).lines() {
                let line = line?;
                if let Some(h) = line.split(' ').next().and_then(unhex) {
                    last = h;
                }
            }
            Ok(last)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(last),
        Err(e) => Err(e),
    }
}

fn append_index(index: &Path, bytes: u64, last: &Hash, name: &str) -> io::Result<()> {
    let _guard = INDEX_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = index_tail(index)?;
    let body = format!("{bytes} {} {name}", hex(last));
    let line = format!("{} {body}\n", hex(&index_line_hash(&prev, &body)));
    let mut o = OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(index)?;
    f.write_all(line.as_bytes())?;
    f.sync_all()
}

/// What a check of a log found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every byte matches its seals, and the index (for a finished log).
    Intact {
        /// Bytes covered by the last seal.
        bytes: u64,
        /// The log ended and is in the index.
        finished: bool,
    },
    /// The bytes from `from` up to `to` differ from what was sealed.
    Changed { from: u64, to: u64 },
    /// The log is shorter than its seals say.
    CutShort { sealed: u64, actual: u64 },
    /// Bytes after the last seal (a running log has these until its next
    /// seal; a finished one must not).
    AddedTo {
        sealed: u64,
        actual: u64,
        finished: bool,
    },
    /// The chain file is missing or not a chain.
    NoChain(String),
    /// The log matches its chain, but the index does not hold it as it is
    /// (or the index itself was changed).
    IndexMismatch(String),
}

impl Verdict {
    /// One sentence for the user.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Verdict::Intact {
                bytes,
                finished: true,
            } => format!("Intact: all {bytes} bytes match their seals and the log index."),
            Verdict::Intact {
                bytes,
                finished: false,
            } => format!(
                "Intact so far: {bytes} bytes match their seals. The log has not ended (or FeroShell stopped before it could finish it), so it is not in the index."
            ),
            Verdict::Changed { from, to } => {
                format!(
                    "Changed: the bytes between offset {from} and {to} are not what was written."
                )
            }
            Verdict::CutShort { sealed, actual } => {
                format!("Cut short: {actual} bytes, but {sealed} were sealed.")
            }
            Verdict::AddedTo {
                sealed,
                actual,
                finished: true,
            } => format!("Added to: the log ended at {sealed} bytes but now has {actual}."),
            Verdict::AddedTo {
                sealed,
                actual,
                finished: false,
            } => format!(
                "Intact up to {sealed} bytes; the {} bytes after that are not sealed yet (the log is still running, or FeroShell stopped before sealing them).",
                actual - sealed
            ),
            Verdict::NoChain(why) => format!("Cannot check: {why}"),
            Verdict::IndexMismatch(why) => {
                format!("The log matches its own chain, but not the log index: {why}")
            }
        }
    }
}

/// Check log `log` against its chain and its folder's index.
#[must_use]
pub fn verify(log: &Path) -> Verdict {
    match verify_inner(log) {
        Ok(v) => v,
        Err(e) => Verdict::NoChain(e.to_string()),
    }
}

fn verify_inner(log: &Path) -> io::Result<Verdict> {
    let name = file_name(log);
    let chain = match fs::read_to_string(chain_path(log)) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Verdict::NoChain(format!(
                "{} is missing",
                file_name(&chain_path(log))
            )));
        }
        Err(e) => return Err(e),
    };
    let mut lines = chain.lines();
    if lines.next() != Some(format!("{MAGIC} {name}").as_str()) {
        return Ok(Verdict::NoChain(
            "the chain file is not for this log (or not a FeroShell log chain)".into(),
        ));
    }
    let mut seals = Vec::new();
    for l in lines {
        let parsed = l
            .split_once(' ')
            .and_then(|(o, h)| Some((o.parse::<u64>().ok()?, unhex(h)?)));
        match parsed {
            Some(s) => seals.push(s),
            None => {
                return Ok(Verdict::NoChain(format!(
                    "a broken line in the chain: {l:?}"
                )));
            }
        }
    }
    let actual = fs::metadata(log)?.len();
    let mut f = File::open(log)?;
    let mut prev = genesis(&name);
    let mut at = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    for &(offset, hash) in &seals {
        if offset < at {
            return Ok(Verdict::NoChain("the seals go backwards".into()));
        }
        if offset > actual {
            return Ok(Verdict::CutShort {
                sealed: seals.last().map_or(offset, |s| s.0),
                actual,
            });
        }
        let mut h = Sha256::new_with_prefix(prev);
        let mut left = offset - at;
        while left > 0 {
            let want = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
            f.read_exact(&mut buf[..want])?;
            h.update(&buf[..want]);
            left -= want as u64;
        }
        let got: Hash = h.finalize().into();
        if got != hash {
            return Ok(Verdict::Changed {
                from: at,
                to: offset,
            });
        }
        prev = hash;
        at = offset;
    }
    // The index: the entry for this log, and the index's own chain.
    let index = log.with_file_name(INDEX);
    let mut finished = None;
    if let Ok(text) = fs::read_to_string(&index) {
        let mut prev_line = [0u8; 32];
        for line in text.lines() {
            let Some((h, body)) = line.split_once(' ') else {
                return Ok(Verdict::IndexMismatch("a broken line in the index".into()));
            };
            if unhex(h) != Some(index_line_hash(&prev_line, body)) {
                return Ok(Verdict::IndexMismatch(
                    "the index itself was changed (a line does not follow from the one before)"
                        .into(),
                ));
            }
            prev_line = index_line_hash(&prev_line, body);
            let mut parts = body.splitn(3, ' ');
            let (bytes, last, entry) = (parts.next(), parts.next(), parts.next());
            if entry == Some(name.as_str()) {
                finished = Some((
                    bytes.and_then(|b| b.parse::<u64>().ok()),
                    last.and_then(unhex),
                ));
            }
        }
    }
    let finished_ok = match finished {
        None => false,
        Some((Some(b), Some(h))) if Some(&(b, h)) == seals.last() => true,
        Some(_) => {
            return Ok(Verdict::IndexMismatch(
                "the index holds another ending for this log".into(),
            ));
        }
    };
    if actual > at {
        return Ok(Verdict::AddedTo {
            sealed: at,
            actual,
            finished: finished_ok,
        });
    }
    Ok(Verdict::Intact {
        bytes: at,
        finished: finished_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("feroshell-seal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn create(p: &Path) -> io::Result<File> {
        OpenOptions::new().write(true).create_new(true).open(p)
    }

    /// A finished log of these pieces, sealed after each.
    fn write_log(d: &Path, name: &str, pieces: &[&[u8]]) -> PathBuf {
        let log = d.join(name);
        let mut f = create(&log).unwrap();
        let mut s = Sealer::new(&log, create).unwrap();
        for p in pieces {
            f.write_all(p).unwrap();
            s.update(p);
            s.seal().unwrap();
        }
        s.finish().unwrap();
        log
    }

    #[test]
    fn an_untouched_log_is_intact() {
        let d = dir("ok");
        let log = write_log(&d, "a.log", &[b"hello\n", b"world\n"]);
        assert_eq!(
            verify(&log),
            Verdict::Intact {
                bytes: 12,
                finished: true
            }
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn changes_cuts_and_additions_are_found() {
        let d = dir("bad");
        let log = write_log(&d, "a.log", &[b"first\n", b"second\n", b"third\n"]);
        let good = fs::read(&log).unwrap();

        let mut changed = good.clone();
        changed[8] = b'X';
        fs::write(&log, &changed).unwrap();
        assert_eq!(verify(&log), Verdict::Changed { from: 6, to: 13 });

        fs::write(&log, &good[..10]).unwrap();
        assert_eq!(
            verify(&log),
            Verdict::CutShort {
                sealed: 19,
                actual: 10
            }
        );

        let mut more = good.clone();
        more.extend_from_slice(b"forged\n");
        fs::write(&log, &more).unwrap();
        assert!(matches!(
            verify(&log),
            Verdict::AddedTo {
                sealed: 19,
                finished: true,
                ..
            }
        ));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_log_rewritten_with_its_chain_no_longer_matches_the_index() {
        let d = dir("rewrite");
        let log = write_log(&d, "a.log", &[b"the truth\n"]);
        let _other = write_log(&d, "b.log", &[b"another log\n"]);
        // Rewrite a.log and its chain from scratch; the index keeps the old
        // ending (the forger would have to rewrite the index too).
        fs::remove_file(&log).unwrap();
        fs::remove_file(chain_path(&log)).unwrap();
        let mut f = create(&log).unwrap();
        let mut s = Sealer::new(&log, create).unwrap();
        f.write_all(b"a lie\n").unwrap();
        s.update(b"a lie\n");
        s.seal().unwrap();
        drop(s);
        assert!(
            matches!(verify(&log), Verdict::IndexMismatch(_)),
            "{:?}",
            verify(&log)
        );

        // Editing a line of the index breaks the index's own chain.
        let idx = d.join(INDEX);
        let text = fs::read_to_string(&idx)
            .unwrap()
            .replacen("a.log", "x.log", 1);
        fs::write(&idx, text).unwrap();
        let b = d.join("b.log");
        assert!(matches!(verify(&b), Verdict::IndexMismatch(m) if m.contains("index itself")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_running_log_is_intact_up_to_its_last_seal() {
        let d = dir("running");
        let log = d.join("r.log");
        let mut f = create(&log).unwrap();
        let mut s = Sealer::new(&log, create).unwrap();
        f.write_all(b"sealed\n").unwrap();
        s.update(b"sealed\n");
        s.seal().unwrap();
        f.write_all(b"not yet").unwrap();
        s.update(b"not yet");
        assert_eq!(
            verify(&log),
            Verdict::AddedTo {
                sealed: 7,
                actual: 14,
                finished: false
            }
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn no_chain() {
        let d = dir("none");
        let log = d.join("n.log");
        fs::write(&log, b"x").unwrap();
        assert!(matches!(verify(&log), Verdict::NoChain(_)));
        let _ = fs::remove_dir_all(&d);
    }
}
