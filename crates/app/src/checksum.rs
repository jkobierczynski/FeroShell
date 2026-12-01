// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! SHA-256 sums on both ends of a transfer, to check it arrived whole.
//!
//! The server's sum comes from `sha256sum` on an exec channel of the same
//! connection (SFTP itself cannot hash), as FeroSSH does it. The file's name
//! never goes on that command line: the server hands the line to the user's
//! login shell, which may be `cmd.exe` or PowerShell, and no one quoting is
//! safe in all of them. The command is fixed and the name goes to
//! `xargs -0` on stdin instead.
//!
//! A server that runs no commands (an SFTP-only account) cannot hash; a
//! resumed transfer, which must be checked, then reads the server's file
//! back over SFTP ([`remote_by_reading`]).

use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use fero_core::ssh::ChannelEvent;

use crate::remote::RemoteSftp;
use crate::session::ExecOpener;

/// The command a remote checksum runs. It holds no part of the file's
/// name, so the login shell has nothing to misread, whichever shell it is.
const COMMAND: &str = "xargs -0 sha256sum -b --";

/// What the checksum command reads on stdin: the name, ended by a NUL.
/// `None` for a name holding a NUL, which no command could be given.
fn input(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let mut v = path.as_bytes().to_vec();
    v.push(0);
    Some(v)
}

/// The hash `sha256sum` printed: 64 hex digits first on the line, after a
/// `\` when the name needed escaping.
fn parse_sum(output: &[u8]) -> Option<String> {
    let line = output.strip_prefix(b"\\").unwrap_or(output);
    let hex = line.get(..64)?;
    let ok = hex.iter().all(u8::is_ascii_hexdigit) && line.get(64).is_none_or(|b| *b == b' ');
    ok.then(|| String::from_utf8_lossy(hex).to_ascii_lowercase())
}

/// How long the server gets: a minute, plus a second per 50 MB.
fn allowed(size: u64) -> Duration {
    Duration::from_secs(60 + size / 50_000_000)
}

/// The server's SHA-256 of `path` (`size` bytes, for the time allowed).
///
/// # Errors
/// Why there is no sum (no `sha256sum` or `xargs`, a name that cannot be
/// passed, too slow, the connection went).
pub async fn remote(exec: &ExecOpener, path: &str, size: u64) -> Result<String, String> {
    const NONE: &str = "the server has no xargs or sha256sum";
    let input = input(path).ok_or("the name cannot be passed to a command")?;
    let run = async {
        let ch = exec
            .open(COMMAND.to_owned())
            .await
            .map_err(|_| "the connection went".to_owned())?
            .map_err(|e| {
                if e == crate::session::NO_COMMANDS {
                    e
                } else {
                    NONE.to_owned()
                }
            })?;
        let (mut reader, writer) = ch.split();
        writer.write(&input).await.map_err(|e| e.to_string())?;
        writer.eof();
        let mut output = Vec::new();
        let mut status = None;
        while let Some(ev) = reader.next_event().await {
            match ev {
                ChannelEvent::Data(d) if output.len() < 4096 => output.extend_from_slice(&d),
                ChannelEvent::ExitStatus(s) => status = Some(s),
                _ => {}
            }
        }
        let _ = writer.close().await;
        match (status, parse_sum(&output)) {
            (Some(0) | None, Some(sum)) => Ok(sum),
            _ => Err(NONE.to_owned()),
        }
    };
    tokio::time::timeout(allowed(size), run)
        .await
        .map_err(|_| "sha256sum took too long".to_owned())?
}

/// Hashes what is written to it.
struct HashWriter(Sha256);

impl tokio::io::AsyncWrite for HashWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.update(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// The SHA-256 of the server's `path`, read whole over SFTP: for a server
/// that cannot run `sha256sum`. `keep_going` is told the bytes read so far
/// and stops the reading when it says `false`.
///
/// # Errors
/// The file could not be read, or the reading was stopped.
pub async fn remote_by_reading(
    sftp: &RemoteSftp,
    path: &str,
    keep_going: &mut (dyn FnMut(u64) -> bool + Send),
) -> Result<String, String> {
    let mut w = HashWriter(Sha256::new());
    sftp.download(path, 0, &mut w, keep_going)
        .await
        .map_err(|e| format!("reading it back failed: {e}"))?;
    Ok(hex(&w.0.finalize()))
}

/// Lower-case hex, as `sha256sum` prints it.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The SHA-256 of the local file `path`.
///
/// # Errors
/// The file could not be read.
pub async fn local(path: &Path) -> Result<String, String> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut f = std::fs::File::open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("{}: {e}", p.display()))?;
            if n == 0 {
                break;
            }
            h.update(buf.get(..n).unwrap_or_default());
        }
        Ok(hex(&h.finalize()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[tokio::test]
    async fn the_hash_writer_hashes_as_sha256sum_prints() {
        use tokio::io::AsyncWriteExt;
        let mut w = HashWriter(Sha256::new());
        w.write_all(b"a").await.unwrap();
        w.write_all(b"bc").await.unwrap();
        assert_eq!(hex(&w.0.finalize()), ABC);
    }

    #[test]
    fn sums_are_read_from_sha256sum_lines() {
        assert_eq!(
            parse_sum(format!("{ABC} *a b\n").as_bytes()).as_deref(),
            Some(ABC)
        );
        // An escaped name (a newline or backslash in it).
        assert_eq!(
            parse_sum(format!("\\{} *a\\nb\n", ABC.to_uppercase()).as_bytes()).as_deref(),
            Some(ABC)
        );
        assert_eq!(parse_sum(b""), None);
        assert_eq!(
            parse_sum(b"sha256sum: x: No such file or directory\n"),
            None
        );
        assert_eq!(parse_sum(format!("{ABC}0 x").as_bytes()), None);
    }

    #[test]
    fn names_go_on_stdin_with_a_nul() {
        assert_eq!(input("/a b;rm -rf ~"), Some(b"/a b;rm -rf ~\0".to_vec()));
        assert_eq!(input(""), None);
        assert_eq!(input("a\0b"), None);
        assert!(!COMMAND.contains('{'));
    }

    #[test]
    fn local_sums() {
        let p = std::env::temp_dir().join(format!("feroshell-sum-{}", std::process::id()));
        std::fs::write(&p, b"abc").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(rt.block_on(local(&p)).unwrap(), ABC);
        std::fs::remove_file(&p).unwrap();
    }
}
