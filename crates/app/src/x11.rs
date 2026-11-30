// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! X11 forwarding (`ForwardX11`), on the window's side, as FeroSSH's.
//!
//! The server gets a made-up cookie. When an X program there connects, the
//! sandboxed worker hands the connection to the window unread. The window
//! reads the program's connection setup, checks that it carries that
//! made-up cookie, and puts the real one from `~/.Xauthority` in its place
//! (or none, for an X server that needs none) before anything reaches the
//! local display, as OpenSSH does. A connection with any other cookie is
//! closed. The real cookie never leaves this process.
//!
//! This is OpenSSH's *trusted* forwarding (`ssh -Y`): X programs on the
//! server can see and type into other windows of the local display. That
//! is why it is off by default.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The first TCP port of X displays: display N listens on 6000 + N.
const X11_BASE_PORT: u16 = 6000;

/// The authorisation protocol used towards the server.
const MIT_COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// Longest authorisation name or data accepted in a setup.
const MAX_AUTH_FIELD: usize = 256;

/// Seconds an X program has to send its connection setup.
const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// X connections open at once per connection; more are closed.
const MAX_OPEN: usize = 64;

/// Where the local X server listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A Unix socket (`:0` is `/tmp/.X11-unix/X0`; XQuartz gives a path).
    Unix(PathBuf),
    /// TCP (`host:0` is port 6000 on `host`).
    Tcp(String, u16),
}

/// A display as `DISPLAY` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Display {
    pub target: Target,
    pub number: u16,
    pub screen: u32,
    /// The display is on this computer (for `.Xauthority` entries).
    local: bool,
}

impl Display {
    /// Parses `:0`, `:0.0`, `unix:0`, `localhost:10.0`, `[::1]:0`, or a
    /// socket path with a display number (`/private/tmp/…/org.xquartz:0`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (host, rest) = if let Some(v6) = text.strip_prefix('[') {
            let (h, rest) = v6.split_once(']')?;
            (h, rest.strip_prefix(':')?)
        } else {
            text.rsplit_once(':')?
        };
        let (number, screen) = match rest.split_once('.') {
            Some((n, s)) => (n, s.parse().ok()?),
            None => (rest, 0),
        };
        let number: u16 = number.parse().ok()?;
        let port = X11_BASE_PORT.checked_add(number)?;
        let target = if host.starts_with('/') {
            Target::Unix(PathBuf::from(host))
        } else if host.is_empty() || host == "unix" {
            if cfg!(windows) {
                Target::Tcp("127.0.0.1".into(), port)
            } else {
                Target::Unix(PathBuf::from(format!("/tmp/.X11-unix/X{number}")))
            }
        } else {
            Target::Tcp(host.to_owned(), port)
        };
        let local = matches!(target, Target::Unix(_))
            || matches!(host, "localhost" | "127.0.0.1" | "::1" | "");
        Some(Self {
            target,
            number,
            screen,
            local,
        })
    }
}

/// The real authorisation for a display: a name and its data.
#[derive(Clone, PartialEq, Eq)]
pub struct Auth {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("name", &String::from_utf8_lossy(&self.name))
            .finish_non_exhaustive()
    }
}

/// `.Xauthority` address families.
const FAMILY_INTERNET: u16 = 0;
const FAMILY_INTERNET6: u16 = 6;
const FAMILY_LOCAL: u16 = 256;
const FAMILY_WILD: u16 = 65535;

/// The `MIT-MAGIC-COOKIE-1` entry of an `.Xauthority` file for `display`
/// on `hostname`. Local displays match `FamilyLocal` entries of this host
/// (or the only one, when the host name is unknown) and loopback
/// addresses; remote ones match their address. `None`: no entry (an X
/// server without access control needs none).
#[must_use]
pub fn find_auth(file: &[u8], display: &Display, hostname: Option<&str>) -> Option<Auth> {
    let mut r = file;
    let mut locals = Vec::new();
    let mut matched = None;
    while !r.is_empty() {
        let family = u16::from_be_bytes(*r.first_chunk::<2>()?);
        r = &r[2..];
        let mut field = || {
            let n = usize::from(u16::from_be_bytes(*r.first_chunk::<2>()?));
            let v = r.get(2..2 + n)?;
            r = &r[2 + n..];
            Some(v)
        };
        let (address, number, name, data) = (field()?, field()?, field()?, field()?);
        let number_ok = number.is_empty() || number == display.number.to_string().as_bytes();
        if !number_ok || name != MIT_COOKIE {
            continue;
        }
        let auth = Auth {
            name: name.to_vec(),
            data: data.to_vec(),
        };
        let host = match &display.target {
            Target::Tcp(h, _) => h.as_str(),
            Target::Unix(_) => "",
        };
        let hit = match family {
            FAMILY_WILD => true,
            FAMILY_LOCAL if display.local => {
                if hostname.is_some_and(|h| h.as_bytes() == address) {
                    true
                } else {
                    locals.push(auth.clone());
                    false
                }
            }
            FAMILY_INTERNET => {
                (display.local && address == [127, 0, 0, 1])
                    || host
                        .parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|a| a.octets() == address)
            }
            FAMILY_INTERNET6 => host
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|a| a.octets() == address),
            _ => false,
        };
        if hit && matched.is_none() {
            matched = Some(auth);
        }
    }
    matched.or_else(|| (locals.len() == 1).then(|| locals.remove(0)))
}

/// This computer's name, as `.Xauthority` records it for local displays.
fn hostname() -> Option<String> {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())?;
    let h = h.trim().to_owned();
    (!h.is_empty()).then_some(h)
}

/// The `.Xauthority` file: `XAUTHORITY`, else `~/.Xauthority`.
fn xauthority_path() -> Option<PathBuf> {
    std::env::var_os("XAUTHORITY")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".Xauthority")))
}

/// A client's connection setup: what precedes the authorisation, and the
/// authorisation itself.
#[derive(Debug, PartialEq, Eq)]
struct Setup {
    big_endian: bool,
    major: u16,
    minor: u16,
    name: Vec<u8>,
    data: Vec<u8>,
}

fn pad4(n: usize) -> usize {
    (4 - n % 4) % 4
}

async fn read_setup<S: AsyncRead + Unpin>(s: &mut S) -> Option<Setup> {
    let mut head = [0u8; 12];
    s.read_exact(&mut head).await.ok()?;
    let big_endian = match head[0] {
        b'B' => true,
        b'l' => false,
        _ => return None,
    };
    let u16_at = |i: usize| {
        let b = [head[i], head[i + 1]];
        if big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    let (major, minor) = (u16_at(2), u16_at(4));
    let (name_len, data_len) = (usize::from(u16_at(6)), usize::from(u16_at(8)));
    if name_len > MAX_AUTH_FIELD || data_len > MAX_AUTH_FIELD {
        return None;
    }
    let mut name = vec![0u8; name_len + pad4(name_len)];
    s.read_exact(&mut name).await.ok()?;
    name.truncate(name_len);
    let mut data = vec![0u8; data_len + pad4(data_len)];
    s.read_exact(&mut data).await.ok()?;
    data.truncate(data_len);
    Some(Setup {
        big_endian,
        major,
        minor,
        name,
        data,
    })
}

fn write_setup(s: &Setup) -> Vec<u8> {
    let u16b = |v: usize| {
        let v = u16::try_from(v).unwrap_or(0);
        if s.big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut out = vec![if s.big_endian { b'B' } else { b'l' }, 0];
    out.extend(u16b(usize::from(s.major)));
    out.extend(u16b(usize::from(s.minor)));
    out.extend(u16b(s.name.len()));
    out.extend(u16b(s.data.len()));
    out.extend([0, 0]);
    out.extend(&s.name);
    out.extend(std::iter::repeat_n(0, pad4(s.name.len())));
    out.extend(&s.data);
    out.extend(std::iter::repeat_n(0, pad4(s.data.len())));
    out
}

/// Equal without telling how much matched (timing).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// X11 forwarding of one connection.
pub struct X11Forwarding {
    display: Display,
    /// The real authorisation (`None`: the X server needs none).
    real: Option<Auth>,
    /// The made-up cookie the server got.
    fake: [u8; 16],
    open: AtomicUsize,
    /// Told once about a refused connection or an unreachable display.
    notice: Box<dyn Fn(String) + Send + Sync>,
    told: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for X11Forwarding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Forwarding")
            .field("display", &self.display)
            .finish_non_exhaustive()
    }
}

/// Why X11 cannot be forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X11Error {
    /// `DISPLAY` is not set: no local X server.
    NoDisplay,
    /// `DISPLAY` is set to something unknown.
    BadDisplay(String),
}

impl std::fmt::Display for X11Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDisplay => f.write_str(
                "X11 forwarding is on, but there is no local X server (DISPLAY is not set)",
            ),
            Self::BadDisplay(d) => write!(
                f,
                "X11 forwarding is on, but DISPLAY ({}) is not a display FeroShell can use",
                fero_core::sanitize::single_line(d)
            ),
        }
    }
}

impl X11Forwarding {
    /// Forwarding to this process's `DISPLAY`, with its `.Xauthority`.
    ///
    /// # Errors
    /// No usable `DISPLAY`.
    pub fn from_env(notice: Box<dyn Fn(String) + Send + Sync>) -> Result<Self, X11Error> {
        let text = std::env::var("DISPLAY").map_err(|_| X11Error::NoDisplay)?;
        if text.trim().is_empty() {
            return Err(X11Error::NoDisplay);
        }
        let display = Display::parse(&text).ok_or(X11Error::BadDisplay(text))?;
        let real = xauthority_path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|f| find_auth(&f, &display, hostname().as_deref()));
        Ok(Self::new(display, real, notice))
    }

    fn new(
        display: Display,
        real: Option<Auth>,
        notice: Box<dyn Fn(String) + Send + Sync>,
    ) -> Self {
        let mut fake = [0u8; 16];
        getrandom::fill(&mut fake).expect("OS random number generator");
        Self {
            display,
            real,
            fake,
            open: AtomicUsize::new(0),
            notice,
            told: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The made-up cookie and screen, for the `x11-req`.
    #[must_use]
    pub fn request(&self) -> (Vec<u8>, u32) {
        (self.fake.to_vec(), self.display.screen)
    }

    fn tell(&self, text: String) {
        if !self.told.swap(true, Ordering::Relaxed) {
            (self.notice)(text);
        }
    }
}

/// Serve one X connection a program on the server made.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut stream: S,
    x: std::sync::Arc<X11Forwarding>,
) {
    if x.open.fetch_add(1, Ordering::Relaxed) >= MAX_OPEN {
        x.open.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    serve_one(&mut stream, &x).await;
    x.open.fetch_sub(1, Ordering::Relaxed);
}

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin + Send>(stream: &mut S, x: &X11Forwarding) {
    let Ok(Some(mut setup)) = tokio::time::timeout(SETUP_TIMEOUT, read_setup(stream)).await else {
        return;
    };
    if setup.name != MIT_COOKIE || !same(&setup.data, &x.fake) {
        x.tell("An X11 connection without the right cookie was refused.".into());
        return;
    }
    match &x.real {
        Some(a) => {
            setup.name.clone_from(&a.name);
            setup.data.clone_from(&a.data);
        }
        None => {
            setup.name.clear();
            setup.data.clear();
        }
    }
    let first = write_setup(&setup);
    match &x.display.target {
        #[cfg(unix)]
        Target::Unix(path) => match tokio::net::UnixStream::connect(path).await {
            Ok(mut local) => pump(stream, &mut local, &first).await,
            Err(e) => x.tell(format!(
                "X11: the local display {} cannot be reached: {e}",
                path.display()
            )),
        },
        #[cfg(not(unix))]
        Target::Unix(path) => x.tell(format!(
            "X11: Unix socket displays ({}) are not supported here",
            path.display()
        )),
        Target::Tcp(host, port) => {
            match tokio::net::TcpStream::connect((host.as_str(), *port)).await {
                Ok(mut local) => pump(stream, &mut local, &first).await,
                Err(e) => x.tell(format!(
                    "X11: the local display {host}:{} cannot be reached: {e}",
                    port - X11_BASE_PORT
                )),
            }
        }
    }
}

async fn pump<A, B>(remote: &mut A, local: &mut B, first: &[u8])
where
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    if local.write_all(first).await.is_err() {
        return;
    }
    let _ = fero_core::forward::pump(remote, local).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn entry(family: u16, address: &[u8], number: &str, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = family.to_be_bytes().to_vec();
        for f in [address, number.as_bytes(), name, data] {
            out.extend(u16::try_from(f.len()).unwrap().to_be_bytes());
            out.extend(f);
        }
        out
    }

    #[test]
    fn displays_parse() {
        let d = Display::parse(":0").unwrap();
        assert_eq!((d.number, d.screen), (0, 0));
        if cfg!(unix) {
            assert_eq!(d.target, Target::Unix("/tmp/.X11-unix/X0".into()));
        }
        let d = Display::parse("localhost:10.2").unwrap();
        assert_eq!(d.target, Target::Tcp("localhost".into(), 6010));
        assert_eq!(d.screen, 2);
        assert!(d.local);
        assert_eq!(
            Display::parse("[::1]:1").unwrap().target,
            Target::Tcp("::1".into(), 6001)
        );
        let mac = Display::parse("/private/tmp/com.apple.launchd.abc/org.xquartz:0").unwrap();
        assert_eq!(
            mac.target,
            Target::Unix("/private/tmp/com.apple.launchd.abc/org.xquartz".into())
        );
        let far = Display::parse("10.0.0.5:0").unwrap();
        assert!(!far.local);
        for bad in ["", "0", ":x", ":70000", "host:"] {
            assert_eq!(Display::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_right_xauthority_entry_is_found() {
        let d = Display::parse(":1").unwrap();
        let file = [
            entry(FAMILY_LOCAL, b"other", "1", MIT_COOKIE, &[1; 16]),
            entry(FAMILY_LOCAL, b"me", "0", MIT_COOKIE, &[2; 16]),
            entry(FAMILY_LOCAL, b"me", "1", b"XDM-AUTHORIZATION-1", &[3; 16]),
            entry(FAMILY_LOCAL, b"me", "1", MIT_COOKIE, &[4; 16]),
        ]
        .concat();
        assert_eq!(find_auth(&file, &d, Some("me")).unwrap().data, [4; 16]);
        // Host name unknown: two candidates, so none.
        assert_eq!(find_auth(&file, &d, None), None);
        let one = entry(FAMILY_LOCAL, b"box", "1", MIT_COOKIE, &[5; 16]);
        assert_eq!(find_auth(&one, &d, None).unwrap().data, [5; 16]);
        // Loopback TCP and wildcards.
        let tcp = Display::parse("localhost:1").unwrap();
        let file = entry(FAMILY_INTERNET, &[127, 0, 0, 1], "1", MIT_COOKIE, &[6; 16]);
        assert_eq!(find_auth(&file, &tcp, None).unwrap().data, [6; 16]);
        let wild = entry(FAMILY_WILD, b"", "", MIT_COOKIE, &[7; 16]);
        assert_eq!(find_auth(&wild, &d, Some("me")).unwrap().data, [7; 16]);
        // A remote display does not get a local cookie.
        let far = Display::parse("10.0.0.5:1").unwrap();
        assert_eq!(find_auth(&one, &far, Some("box")), None);
        // Truncated files end the search.
        assert_eq!(find_auth(&one[..one.len() - 3], &d, None), None);
    }

    fn setup_bytes(big: bool, name: &[u8], data: &[u8]) -> Vec<u8> {
        write_setup(&Setup {
            big_endian: big,
            major: 11,
            minor: 0,
            name: name.to_vec(),
            data: data.to_vec(),
        })
    }

    #[tokio::test]
    async fn setups_roundtrip_in_both_byte_orders() {
        for big in [false, true] {
            let b = setup_bytes(big, MIT_COOKIE, &[9; 16]);
            assert_eq!(b.len(), 12 + 20 + 16);
            let s = read_setup(&mut &b[..]).await.unwrap();
            assert_eq!(
                (s.major, s.name.as_slice(), s.data.len()),
                (11, MIT_COOKIE, 16)
            );
            assert_eq!(write_setup(&s), b);
        }
        assert_eq!(read_setup(&mut &b"x\0\0\0\0\0\0\0\0\0\0\0"[..]).await, None);
        let mut long = setup_bytes(false, MIT_COOKIE, &[1; 16]);
        long[6] = 0xff;
        long[7] = 0xff;
        assert_eq!(read_setup(&mut &long[..]).await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_cookie_is_checked_and_swapped() {
        let dir = std::env::temp_dir().join(format!("feroshell-x11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("X5");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let display = Display {
            target: Target::Unix(sock),
            number: 5,
            screen: 0,
            local: true,
        };
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let t = told.clone();
        let x = std::sync::Arc::new(X11Forwarding::new(
            display,
            Some(Auth {
                name: MIT_COOKIE.to_vec(),
                data: vec![0xaa; 16],
            }),
            Box::new(move |m| t.lock().unwrap().push(m)),
        ));
        let (fake, _) = x.request();

        // The right made-up cookie: the X server sees the real one.
        let (mut ours, theirs) = tokio::io::duplex(4096);
        tokio::spawn(serve(theirs, x.clone()));
        ours.write_all(&setup_bytes(false, MIT_COOKIE, &fake))
            .await
            .unwrap();
        ours.write_all(b"request").await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let mut got = vec![0u8; 48 + 7];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(
            &got[..48],
            setup_bytes(false, MIT_COOKIE, &[0xaa; 16]).as_slice()
        );
        assert_eq!(&got[48..], b"request");
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0u8; 5];
        ours.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");

        // Any other cookie: closed, nothing reaches the X server.
        let (mut ours, theirs) = tokio::io::duplex(4096);
        tokio::spawn(serve(theirs, x.clone()));
        ours.write_all(&setup_bytes(false, MIT_COOKIE, &[0; 16]))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(ours.read(&mut buf).await.unwrap(), 0);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(told.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
