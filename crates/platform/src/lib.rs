// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Per-OS implementations of the `fero-core` traits for FeroShell.
//!
//! - [`TcpConnector`]: plain TCP to the SSH server
//! - [`FileStorage`]: `known_hosts` (shared with OpenSSH) and the saved
//!   session profiles, in files
//! - [`SystemAgent`]: `SSH_AUTH_SOCK` on Unix, the OpenSSH named pipe on Windows
//! - [`Keychain`]: the OS keychain (Windows Credential Manager, macOS
//!   Keychain, Secret Service on Linux) for remembered key passphrases
//! - [`Paths`]: where FeroShell keeps its files on each OS

mod keychain;

use std::io;
use std::path::{Path, PathBuf};

use fero_core::traits::{AgentConnector, BoxFuture, BoxedStream, Connector, Storage, StorageKey};

pub use keychain::Keychain;

/// Name of the operating system this build targets.
#[must_use]
pub fn os_name() -> &'static str {
    std::env::consts::OS
}

/// The user's home directory, from `HOME` (Unix) or `USERPROFILE` (Windows).
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env_path(var)
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `~/.ssh/known_hosts`, shared with OpenSSH.
#[must_use]
pub fn default_known_hosts() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".ssh").join("known_hosts"))
}

/// The user's downloads folder (`~/Downloads` or the XDG download
/// directory), or the home directory if there is none.
#[must_use]
pub fn downloads_dir() -> Option<PathBuf> {
    let home = home_dir()?;
    if !cfg!(windows)
        && !cfg!(target_os = "macos")
        && let Some(d) = env_path("XDG_DOWNLOAD_DIR").filter(|p| p.is_absolute() && p.is_dir())
    {
        return Some(d);
    }
    let d = home.join("Downloads");
    Some(if d.is_dir() { d } else { home })
}

/// The login name of the current user (`USER` / `USERNAME`), if known.
#[must_use]
pub fn user_name() -> Option<String> {
    let var = if cfg!(windows) { "USERNAME" } else { "USER" };
    std::env::var(var).ok().filter(|u| !u.is_empty())
}

/// Expand a leading `~` (as typed by the user, for example in a key path)
/// to the home directory.
#[must_use]
pub fn expand_home(path: &str) -> PathBuf {
    let rest = path
        .strip_prefix("~/")
        .or_else(|| path.strip_prefix("~\\"))
        .or((path == "~").then_some(""));
    match (rest, home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// Where FeroShell keeps its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// FeroShell's own directory: `$XDG_CONFIG_HOME/feroshell` (or
    /// `~/.config/feroshell`) on Linux, `~/Library/Application
    /// Support/FeroShell` on macOS, `%APPDATA%\FeroShell` on Windows.
    /// `FEROSHELL_CONFIG_DIR` overrides it.
    pub config_dir: PathBuf,
    /// `known_hosts`, shared with OpenSSH (`~/.ssh/known_hosts`).
    /// `FEROSHELL_KNOWN_HOSTS` overrides it (used by tests).
    pub known_hosts: PathBuf,
    /// OpenSSH's client configuration (`~/.ssh/config`), read only.
    /// `FEROSHELL_SSH_CONFIG` overrides it (used by tests).
    pub ssh_config: PathBuf,
    /// Default folder for session logs: `$XDG_STATE_HOME/feroshell/logs`
    /// (or `~/.local/state/feroshell/logs`) on Linux,
    /// `~/Library/Logs/FeroShell` on macOS, `%LOCALAPPDATA%\FeroShell\logs`
    /// on Windows. `FEROSHELL_LOG_DIR` overrides it.
    pub log_dir: PathBuf,
    /// The connection log, `connections.log`: next to the default log
    /// folder (`$XDG_STATE_HOME/feroshell` on Linux,
    /// `%LOCALAPPDATA%\FeroShell` on Windows) and in the config directory
    /// on macOS. In the config directory too when `FEROSHELL_CONFIG_DIR`
    /// is set; `FEROSHELL_CONNECTION_LOG` overrides it.
    pub connection_log: PathBuf,
    /// Portable: everything FeroShell writes is in a `FeroShell-data`
    /// folder beside the program ([`portable_dir`]).
    pub portable: bool,
}

/// The folder beside the program that makes FeroShell portable.
pub const PORTABLE_DIR: &str = "FeroShell-data";

/// Where a portable folder for the program at `exe` would be: beside the
/// program, beside the `.app` bundle on macOS, and beside the AppImage
/// file (`appimage`, from `$APPIMAGE`) on Linux.
#[must_use]
pub fn portable_dir_candidate(exe: &Path, appimage: Option<&Path>) -> Option<PathBuf> {
    if let Some(image) = appimage.filter(|p| p.is_absolute()) {
        return Some(image.parent()?.join(PORTABLE_DIR));
    }
    let dir = exe.parent()?;
    // `Name.app/Contents/MacOS/name`: beside `Name.app`.
    if dir.file_name().is_some_and(|n| n == "MacOS")
        && let Some(contents) = dir
            .parent()
            .filter(|c| c.file_name().is_some_and(|n| n == "Contents"))
        && let Some(bundle) = contents
            .parent()
            .filter(|b| b.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
    {
        return Some(bundle.parent()?.join(PORTABLE_DIR));
    }
    Some(dir.join(PORTABLE_DIR))
}

/// The portable data folder, if a folder (not a file) of that name sits
/// beside this program.
#[must_use]
pub fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let appimage = if cfg!(target_os = "linux") {
        env_path("APPIMAGE")
    } else {
        None
    };
    portable_dir_candidate(&exe, appimage.as_deref()).filter(|d| d.is_dir())
}

impl Paths {
    /// The paths of a portable FeroShell keeping everything in `data`:
    /// settings, sessions and the vault in it, `known_hosts` there
    /// (instead of `~/.ssh/known_hosts`), logs in `logs` and the
    /// connection log beside them. `~/.ssh/config` is still read.
    /// The `FEROSHELL_*` overrides still apply.
    #[must_use]
    pub fn portable(data: &Path) -> Self {
        let home = home_dir().unwrap_or_default();
        Self {
            config_dir: env_path("FEROSHELL_CONFIG_DIR").unwrap_or_else(|| data.to_path_buf()),
            known_hosts: env_path("FEROSHELL_KNOWN_HOSTS")
                .unwrap_or_else(|| data.join("known_hosts")),
            ssh_config: env_path("FEROSHELL_SSH_CONFIG")
                .unwrap_or_else(|| home.join(".ssh").join("config")),
            log_dir: env_path("FEROSHELL_LOG_DIR").unwrap_or_else(|| data.join("logs")),
            connection_log: env_path("FEROSHELL_CONNECTION_LOG")
                .unwrap_or_else(|| data.join("connections.log")),
            portable: true,
        }
    }

    /// [`Paths::portable`] when a portable folder is beside the program,
    /// else [`Paths::standard`].
    #[must_use]
    pub fn detect() -> Option<Self> {
        match portable_dir() {
            Some(data) => Some(Self::portable(&data)),
            None => Self::standard(),
        }
    }

    /// The standard locations for this OS, or `None` if the home directory
    /// is unknown.
    #[must_use]
    pub fn standard() -> Option<Self> {
        let home = home_dir()?;
        let config_dir = env_path("FEROSHELL_CONFIG_DIR").unwrap_or_else(|| {
            if cfg!(windows) {
                env_path("APPDATA")
                    .unwrap_or_else(|| home.join("AppData").join("Roaming"))
                    .join("FeroShell")
            } else if cfg!(target_os = "macos") {
                home.join("Library")
                    .join("Application Support")
                    .join("FeroShell")
            } else {
                env_path("XDG_CONFIG_HOME")
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(".config"))
                    .join("feroshell")
            }
        });
        let connection_log = env_path("FEROSHELL_CONNECTION_LOG").unwrap_or_else(|| {
            let dir = if env_path("FEROSHELL_CONFIG_DIR").is_some() || cfg!(target_os = "macos") {
                config_dir.clone()
            } else if cfg!(windows) {
                env_path("LOCALAPPDATA")
                    .unwrap_or_else(|| home.join("AppData").join("Local"))
                    .join("FeroShell")
            } else {
                env_path("XDG_STATE_HOME")
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(".local").join("state"))
                    .join("feroshell")
            };
            dir.join("connections.log")
        });
        Some(Self {
            portable: false,
            connection_log,
            config_dir,
            known_hosts: env_path("FEROSHELL_KNOWN_HOSTS")
                .unwrap_or_else(|| home.join(".ssh").join("known_hosts")),
            ssh_config: env_path("FEROSHELL_SSH_CONFIG")
                .unwrap_or_else(|| home.join(".ssh").join("config")),
            log_dir: env_path("FEROSHELL_LOG_DIR").unwrap_or_else(|| {
                if cfg!(windows) {
                    env_path("LOCALAPPDATA")
                        .unwrap_or_else(|| home.join("AppData").join("Local"))
                        .join("FeroShell")
                        .join("logs")
                } else if cfg!(target_os = "macos") {
                    home.join("Library").join("Logs").join("FeroShell")
                } else {
                    env_path("XDG_STATE_HOME")
                        .filter(|p| p.is_absolute())
                        .unwrap_or_else(|| home.join(".local").join("state"))
                        .join("feroshell")
                        .join("logs")
                }
            }),
        })
    }

    /// The saved session profiles.
    #[must_use]
    pub fn profiles(&self) -> PathBuf {
        self.config_dir.join("profiles.toml")
    }

    /// The scripts folder (Tools › Scripts): one file per script, in
    /// folders per category, as FeroSSH's `scripts` folder.
    #[must_use]
    pub fn scripts(&self) -> PathBuf {
        self.config_dir.join("scripts")
    }

    /// The application settings.
    #[must_use]
    pub fn settings(&self) -> PathBuf {
        self.config_dir.join("settings.toml")
    }

    /// A [`FileStorage`] for these paths.
    #[must_use]
    pub fn storage(&self) -> FileStorage {
        FileStorage::new(&self.known_hosts).with_profiles(self.profiles())
    }
}

/// Read a whole file; `Ok(None)` if it does not exist.
///
/// # Errors
/// Any other I/O error.
pub fn read_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(d) => Ok(Some(d)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Replace a file atomically: write a temporary file next to it, then rename
/// it over the original. Creates missing parent directories.
///
/// # Errors
/// Any I/O error; the original file is then unchanged.
pub fn write_file_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".feroshell-tmp");
    let tmp = path.with_file_name(name);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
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

/// Reads the files `Include` lines of an `ssh_config` name: relative
/// paths are relative to `ssh_dir` (OpenSSH: `~/.ssh`), `~/` is the home
/// directory, and `*` and `?` may appear in the file name (not in folder
/// names). Matches are read in lexical order, as OpenSSH does.
#[derive(Debug, Clone)]
pub struct SshConfigIncludes {
    /// The directory relative `Include` paths start from.
    pub ssh_dir: PathBuf,
    /// The home directory, for `~/`.
    pub home: PathBuf,
}

impl fero_core::ssh_config::Includes for SshConfigIncludes {
    fn read(&self, pattern: &str) -> Vec<(String, String)> {
        let path = match pattern.strip_prefix('~') {
            Some(rest) if rest.starts_with(['/', '\\']) => {
                self.home.join(rest.trim_start_matches(['/', '\\']))
            }
            _ if Path::new(pattern).is_absolute() => PathBuf::from(pattern),
            _ => self.ssh_dir.join(pattern),
        };
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Vec::new();
        };
        let name = name.to_string_lossy();
        let mut found: Vec<PathBuf> = if name.contains(['*', '?']) {
            std::fs::read_dir(dir)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                        .filter(|e| {
                            fero_core::ssh_config::match_pattern(
                                &e.file_name().to_string_lossy(),
                                &name,
                            )
                        })
                        .map(|e| e.path())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            vec![path.clone()]
        };
        found.sort();
        found
            .into_iter()
            .filter_map(|p| {
                let text = std::fs::read_to_string(&p).ok()?;
                let stem = p.file_stem()?.to_string_lossy().into_owned();
                Some((stem, text))
            })
            .collect()
    }
}

/// Stores `known_hosts` and (optionally) the session profiles in files.
/// Writes are atomic (temporary file, then rename).
#[derive(Debug, Clone)]
pub struct FileStorage {
    known_hosts: PathBuf,
    profiles: Option<PathBuf>,
}

impl FileStorage {
    /// Use `known_hosts` as the `known_hosts` file. Profiles are not stored
    /// unless [`with_profiles`](Self::with_profiles) is used.
    #[must_use]
    pub fn new(known_hosts: impl Into<PathBuf>) -> Self {
        Self {
            known_hosts: known_hosts.into(),
            profiles: None,
        }
    }

    /// Store profiles in `path`.
    #[must_use]
    pub fn with_profiles(mut self, path: impl Into<PathBuf>) -> Self {
        self.profiles = Some(path.into());
        self
    }

    /// The `known_hosts` path.
    #[must_use]
    pub fn known_hosts_path(&self) -> &Path {
        &self.known_hosts
    }

    fn path(&self, key: &StorageKey) -> Option<&Path> {
        match key {
            StorageKey::KnownHosts => Some(&self.known_hosts),
            StorageKey::Profiles => self.profiles.as_deref(),
            _ => None,
        }
    }
}

impl Storage for FileStorage {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        match self.path(key) {
            Some(p) => read_file(p),
            None => Ok(None),
        }
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        match self.path(key) {
            Some(p) => write_file_atomic(p, data),
            None => Err(io::Error::other("unsupported storage key")),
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

/// Open a web page in the default browser. Only `http://` and
/// `https://` URLs are passed on (the caller checks them; this refuses
/// anything else as well, so no other program can be started this way).
///
/// # Errors
/// Another kind of URL, or the browser could not be started.
pub fn open_url(url: &str) -> std::io::Result<()> {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://"))
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only http and https links are opened",
        ));
    }
    // Windows: Explorer hands a URL to the default browser, without a
    // shell (`cmd /c start` would read `&` in the URL).
    spawn_detached(
        if cfg!(windows) {
            "explorer"
        } else if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        },
        url.as_ref(),
    )
}

/// Show `dir` in the system's file manager.
///
/// # Errors
/// When the file manager cannot be started.
pub fn open_in_file_manager(dir: &Path) -> std::io::Result<()> {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    spawn_detached(program, dir.as_os_str())
}

/// The longest notification title and text passed on (characters).
const NOTIFY_TITLE_MAX: usize = 80;
const NOTIFY_BODY_MAX: usize = 300;

/// `text` fit for a notification: control characters made spaces, at
/// most `max` characters.
#[must_use]
pub fn notification_text(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
    }
    out.trim().to_owned()
}

/// Show a desktop notification with the system's own tool: `notify-send`
/// (Linux, BSD), `osascript` (macOS) or Windows PowerShell (a toast). The
/// texts come from servers, so they never pass through a shell or a
/// script's source: they are program arguments (`notify-send`, the
/// AppleScript's `argv`) or environment variables (PowerShell).
///
/// # Errors
/// When the tool cannot be started (not installed). Whether the system
/// shows the notification is not known.
pub fn notify(title: &str, body: &str) -> std::io::Result<()> {
    let title = notification_text(title, NOTIFY_TITLE_MAX);
    let body = notification_text(body, NOTIFY_BODY_MAX);
    let mut cmd = notify_command(&title, &body);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn().map(|mut child| {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    })
}

#[cfg(target_os = "macos")]
fn notify_command(title: &str, body: &str) -> std::process::Command {
    let mut c = std::process::Command::new("osascript");
    c.args([
        "-e",
        "on run argv",
        "-e",
        "display notification (item 2 of argv) with title (item 1 of argv)",
        "-e",
        "end run",
        title,
        body,
    ]);
    c
}

// Windows PowerShell 5.1 (WinRT types load there, not in pwsh 7). The
// toast is shown under PowerShell's app id: a desktop app needs an
// installed shortcut for its own.
#[cfg(windows)]
const NOTIFY_SCRIPT: &str = "$ErrorActionPreference='Stop';\
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];\
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime];\
$t=[Security.SecurityElement]::Escape([string]$env:FEROSHELL_NOTIFY_TITLE);\
$b=[Security.SecurityElement]::Escape([string]$env:FEROSHELL_NOTIFY_BODY);\
$x=New-Object Windows.Data.Xml.Dom.XmlDocument;\
$x.LoadXml(\"<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>\");\
$id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';\
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))";

/// A PowerShell script for `-EncodedCommand`: UTF-16LE, base64.
#[cfg(any(windows, test))]
fn encoded_command(script: &str) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(windows)]
fn notify_command(title: &str, body: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    // No console window flashes up.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut c = std::process::Command::new("powershell.exe");
    // -EncodedCommand: no quoting of the script on the command line.
    let encoded = encoded_command(NOTIFY_SCRIPT);
    c.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
        .env("FEROSHELL_NOTIFY_TITLE", title)
        .env("FEROSHELL_NOTIFY_BODY", body)
        .creation_flags(CREATE_NO_WINDOW);
    c
}

#[cfg(not(any(windows, target_os = "macos")))]
fn notify_command(title: &str, body: &str) -> std::process::Command {
    let mut c = std::process::Command::new("notify-send");
    // `--`: a text starting with `-` is not an option.
    c.args(["--app-name=FeroShell", "--", title, body]);
    c
}

/// Start `program` with one argument, its output discarded, and reap it
/// when it exits.
fn spawn_detached(program: &str, arg: &std::ffi::OsStr) -> std::io::Result<()> {
    std::process::Command::new(program)
        .arg(arg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|mut child| {
            // Reaped when it exits, so no zombie is left behind.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("feroshell-test-{tag}-{}", std::process::id()))
    }

    #[test]
    fn notification_text_is_cleaned_and_cut() {
        assert_eq!(notification_text("a\x1b[31mb\nc", 80), "a [31mb c");
        assert_eq!(notification_text("abcdef", 4), "abc…");
        assert_eq!(notification_text("abcd", 4), "abcd");
    }

    #[test]
    fn encoded_command_is_utf16_base64() {
        // [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('dir'))
        assert_eq!(encoded_command("dir"), "ZABpAHIA");
        assert_eq!(encoded_command("ab"), "YQBiAA==");
    }

    /// The toast script at least parses (showing a toast needs a desktop).
    #[cfg(windows)]
    #[test]
    fn toast_script_parses() {
        let ok = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$null=[scriptblock]::Create($env:FEROSHELL_TEST_SCRIPT)",
            ])
            .env("FEROSHELL_TEST_SCRIPT", NOTIFY_SCRIPT)
            .status()
            .expect("powershell.exe runs");
        assert!(ok.success());
    }

    #[test]
    fn os_name_is_supported() {
        assert!(matches!(os_name(), "linux" | "macos" | "windows"));
    }

    #[test]
    fn file_storage_round_trip() {
        let dir = temp("storage");
        let s = FileStorage::new(dir.join("sub").join("known_hosts"));
        assert_eq!(s.read(&StorageKey::KnownHosts).unwrap(), None);
        s.write(&StorageKey::KnownHosts, b"line\n").unwrap();
        assert_eq!(
            s.read(&StorageKey::KnownHosts).unwrap().as_deref(),
            Some(&b"line\n"[..])
        );
        // Profiles are refused until a path is configured.
        assert!(s.write(&StorageKey::Profiles, b"x").is_err());
        let s = s.with_profiles(dir.join("profiles.toml"));
        s.write(&StorageKey::Profiles, b"a").unwrap();
        s.write(&StorageKey::Profiles, b"b").unwrap();
        assert_eq!(
            s.read(&StorageKey::Profiles).unwrap().as_deref(),
            Some(&b"b"[..])
        );
        // No temporary files are left behind.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn home_expansion() {
        let home = home_dir().unwrap();
        assert_eq!(expand_home("~/.ssh/id"), home.join(".ssh/id"));
        assert_eq!(expand_home("~"), home);
        assert_eq!(expand_home("/abs/~x"), PathBuf::from("/abs/~x"));
        assert_eq!(expand_home("~other/x"), PathBuf::from("~other/x"));
    }

    #[test]
    fn portable_folder_places() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            portable_dir_candidate(&p("/opt/fs/feroshell"), None),
            Some(p("/opt/fs").join(PORTABLE_DIR))
        );
        assert_eq!(
            portable_dir_candidate(
                &p("/Volumes/USB/FeroShell.app/Contents/MacOS/feroshell"),
                None
            ),
            Some(p("/Volumes/USB").join(PORTABLE_DIR))
        );
        // Only a real bundle counts.
        assert_eq!(
            portable_dir_candidate(&p("/x/Contents/MacOS/feroshell"), None),
            Some(p("/x/Contents/MacOS").join(PORTABLE_DIR))
        );
        // AppImage is Linux only; Unix paths are not absolute on Windows.
        #[cfg(unix)]
        assert_eq!(
            portable_dir_candidate(
                &p("/tmp/.mount_abc/usr/bin/feroshell"),
                Some(&p("/media/usb/FeroShell.AppImage"))
            ),
            Some(p("/media/usb").join(PORTABLE_DIR))
        );
        // A relative $APPIMAGE is ignored.
        assert_eq!(
            portable_dir_candidate(&p("/a/feroshell"), Some(&p("x.AppImage"))),
            Some(p("/a").join(PORTABLE_DIR))
        );
    }

    #[test]
    fn portable_paths_stay_in_the_folder() {
        if [
            "FEROSHELL_CONFIG_DIR",
            "FEROSHELL_KNOWN_HOSTS",
            "FEROSHELL_LOG_DIR",
            "FEROSHELL_CONNECTION_LOG",
        ]
        .iter()
        .any(|v| std::env::var_os(v).is_some())
        {
            return;
        }
        let data = std::env::temp_dir().join(PORTABLE_DIR);
        let p = Paths::portable(&data);
        assert!(p.portable);
        for f in [&p.config_dir, &p.known_hosts, &p.log_dir, &p.connection_log] {
            assert!(f.starts_with(&data), "{f:?}");
        }
        assert!(p.ssh_config.ends_with(Path::new(".ssh").join("config")));
    }

    #[test]
    fn standard_paths_are_absolute() {
        let p = Paths::standard().unwrap();
        assert!(p.config_dir.is_absolute(), "{p:?}");
        assert!(
            p.known_hosts
                .ends_with(Path::new(".ssh").join("known_hosts"))
        );
        assert_eq!(p.profiles().file_name().unwrap(), "profiles.toml");
    }

    #[test]
    fn ssh_config_includes_from_disk() {
        use fero_core::ssh_config::hosts;
        let home = std::env::temp_dir().join(format!("feroshell-inc-{}", std::process::id()));
        let ssh = home.join(".ssh");
        let conf = ssh.join("conf.d");
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::write(conf.join("b.conf"), "Host bee\n").unwrap();
        std::fs::write(conf.join("a.conf"), "Host ay\n").unwrap();
        std::fs::write(conf.join("skip.txt"), "Host no\n").unwrap();
        let inc = SshConfigIncludes {
            ssh_dir: ssh,
            home: home.clone(),
        };
        let list = hosts("Include conf.d/*.conf ~/.ssh/conf.d/b.conf", &inc);
        let names: Vec<&str> = list.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["ay", "bee"]);
        assert_eq!(list[0].folder.as_deref(), Some("a"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
