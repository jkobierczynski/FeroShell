// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Per-OS implementations of the `fero-core` traits for FeroShell.
//!
//! - [`TcpConnector`]: plain TCP to the SSH server
//! - [`FileStorage`]: `known_hosts` in an OpenSSH-format file
//! - [`SystemAgent`]: `SSH_AUTH_SOCK` on Unix, the OpenSSH named pipe on Windows
//! - [`default_known_hosts`] gives `~/.ssh/known_hosts` (`%USERPROFILE%\.ssh` on Windows)
//!
//! OS keychains and XDG / `%APPDATA%` / `~/Library` locations follow in phase 3.

use std::io;
use std::path::{Path, PathBuf};

use fero_core::traits::{AgentConnector, BoxFuture, BoxedStream, Connector, Storage, StorageKey};

/// Name of the operating system this build targets.
#[must_use]
pub fn os_name() -> &'static str {
    std::env::consts::OS
}

/// The user's home directory, from `HOME` (Unix) or `USERPROFILE` (Windows).
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `~/.ssh/known_hosts`, shared with OpenSSH.
#[must_use]
pub fn default_known_hosts() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh").join("known_hosts"))
}

/// Connects with TCP (`TCP_NODELAY` on).
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect((host, port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxedStream)
        })
    }
}

/// Stores `known_hosts` in one file. Writes go to a temporary file that is
/// then renamed over the original.
#[derive(Debug, Clone)]
pub struct FileStorage {
    known_hosts: PathBuf,
}

impl FileStorage {
    /// Use `known_hosts` as the `known_hosts` file.
    #[must_use]
    pub fn new(known_hosts: impl Into<PathBuf>) -> Self {
        Self {
            known_hosts: known_hosts.into(),
        }
    }

    /// The `known_hosts` path.
    #[must_use]
    pub fn known_hosts_path(&self) -> &Path {
        &self.known_hosts
    }
}

impl Storage for FileStorage {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        match key {
            StorageKey::KnownHosts => match std::fs::read(&self.known_hosts) {
                Ok(d) => Ok(Some(d)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            _ => Ok(None),
        }
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        match key {
            StorageKey::KnownHosts => {
                if let Some(dir) = self.known_hosts.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let tmp = self.known_hosts.with_extension("feroshell-tmp");
                std::fs::write(&tmp, data)?;
                std::fs::rename(&tmp, &self.known_hosts)
            }
            _ => Err(io::Error::other("unsupported storage key")),
        }
    }
}

/// The system SSH agent: `SSH_AUTH_SOCK` on Unix, the Windows OpenSSH agent
/// pipe (`\\.\pipe\openssh-ssh-agent`) on Windows.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAgent;

impl AgentConnector for SystemAgent {
    fn connect(&self) -> BoxFuture<'_, io::Result<BoxedStream>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let path = std::env::var_os("SSH_AUTH_SOCK")
                    .ok_or_else(|| io::Error::other("SSH_AUTH_SOCK is not set"))?;
                let s = tokio::net::UnixStream::connect(path).await?;
                Ok(Box::new(s) as BoxedStream)
            }
            #[cfg(windows)]
            {
                let s = tokio::net::windows::named_pipe::ClientOptions::new()
                    .open(r"\\.\pipe\openssh-ssh-agent")?;
                Ok(Box::new(s) as BoxedStream)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_name_is_supported() {
        assert!(matches!(os_name(), "linux" | "macos" | "windows"));
    }

    #[test]
    fn file_storage_round_trip() {
        let dir = std::env::temp_dir().join(format!("feroshell-test-{}", std::process::id()));
        let path = dir.join("sub").join("known_hosts");
        let s = FileStorage::new(&path);
        assert_eq!(s.read(&StorageKey::KnownHosts).unwrap(), None);
        s.write(&StorageKey::KnownHosts, b"line\n").unwrap();
        assert_eq!(
            s.read(&StorageKey::KnownHosts).unwrap().as_deref(),
            Some(&b"line\n"[..])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
