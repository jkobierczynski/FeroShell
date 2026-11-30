// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Agent forwarding (`ForwardAgent`), on the window's side, as FeroSSH's.
//!
//! The worker hands each agent channel a server opens to the window
//! unread. The window answers two requests only: the list of keys, and a
//! signature. Both go to the user's own agent (`SSH_AUTH_SOCK`, the
//! Windows OpenSSH agent), never to key files: as with OpenSSH, forwarding
//! hands on the agent, not keys on disk.
//!
//! Every signature asks the user first. The question names the host that
//! asks, the key, and what is to be signed: a login as some user to
//! another server, or an `SSHSIG` signature such as a git commit's.
//! Anything else is refused without asking
//! ([`feroshell_ipc::userauth::check_forwarded`]): adding, removing or
//! locking keys, extensions, other data. The user can refuse one request,
//! or every request of this connection from then on. Questions wait their
//! turn, a few at most: a server cannot bury the user in them.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use fero_core::traits::{AgentConnector, BoxFuture, BoxedStream};
use feroshell_ipc::userauth::{Forwarded, check_forwarded};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Signatures waiting for an answer on one connection; past this a
/// request is refused at once.
pub const MAX_WAITING: usize = 4;

/// Largest agent message accepted (the agent protocol allows 256 KiB).
const MAX_MESSAGE: usize = 256 * 1024;

/// Keys listed at most.
const MAX_KEYS: usize = 64;

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;

/// What the user decides about one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Sign this once.
    Allow,
    /// Refuse this one.
    Refuse,
    /// Refuse this one and every later request of the connection.
    RefuseAll,
}

/// A signature to ask about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// `user@host` of the connection that asks.
    pub host: String,
    /// The key: its type and SHA-256 fingerprint, and its comment.
    pub key: String,
    /// What it is for, as a sentence part ("to log in as …").
    pub what: String,
}

/// Who asks the user (a tab of the connection).
pub trait Asker: Send + Sync {
    /// Ask, and wait for the answer.
    fn ask_sign(&self, q: Question) -> BoxFuture<'_, Decision>;
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Agent forwarding of one connection.
pub struct Forwarding {
    /// `user@host`, for the question.
    host: String,
    /// RSA keys allowed (with SHA-2 signatures only).
    allow_rsa_sha2: bool,
    /// The user's agent.
    agent: Arc<dyn AgentConnector>,
    /// The tabs that may ask, newest last; one that is gone is skipped.
    askers: Mutex<Vec<Weak<dyn Asker>>>,
    /// The user refused everything from this connection.
    refused_all: AtomicBool,
    /// Signatures waiting for an answer.
    waiting: AtomicUsize,
    /// One question at a time.
    turn: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Forwarding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarding")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl Forwarding {
    /// Forwarding for the connection to `host` (`user@host`).
    #[must_use]
    pub fn new(host: String, allow_rsa_sha2: bool, agent: Arc<dyn AgentConnector>) -> Self {
        Self {
            host,
            allow_rsa_sha2,
            agent,
            askers: Mutex::new(Vec::new()),
            refused_all: AtomicBool::new(false),
            waiting: AtomicUsize::new(0),
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// A tab of this connection that can ask from now on.
    pub fn add_asker(&self, asker: &Arc<dyn Asker>) {
        let mut a = lock(&self.askers);
        a.retain(|w| w.strong_count() > 0);
        a.push(Arc::downgrade(asker));
    }

    fn asker(&self) -> Option<Arc<dyn Asker>> {
        lock(&self.askers).iter().rev().find_map(Weak::upgrade)
    }

    /// Ask about `q`, a question at a time; refuses when too many wait,
    /// when everything was refused, or when no tab is left to ask in.
    async fn decide(&self, q: Question) -> Decision {
        if self.refused_all.load(Ordering::Relaxed) {
            return Decision::Refuse;
        }
        if self.waiting.fetch_add(1, Ordering::Relaxed) >= MAX_WAITING {
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            return Decision::Refuse;
        }
        let d = {
            let _turn = self.turn.lock().await;
            if self.refused_all.load(Ordering::Relaxed) {
                Decision::Refuse
            } else {
                match self.asker() {
                    Some(a) => a.ask_sign(q).await,
                    None => Decision::Refuse,
                }
            }
        };
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        if d == Decision::RefuseAll {
            self.refused_all.store(true, Ordering::Relaxed);
        }
        d
    }
}

fn string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = r.split_first_chunk::<4>()?;
    let n = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() < n {
        return None;
    }
    let (s, tail) = rest.split_at(n);
    *r = tail;
    Some(s)
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(s);
}

async fn read_message<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.ok()?;
    let n = usize::try_from(u32::from_be_bytes(len)).ok()?;
    if n == 0 || n > MAX_MESSAGE {
        return None;
    }
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn write_message<S: AsyncWrite + Unpin>(s: &mut S, body: &[u8]) -> Option<()> {
    let mut out = Vec::with_capacity(body.len() + 4);
    put_string(&mut out, body);
    s.write_all(&out).await.ok()?;
    s.flush().await.ok()
}

/// A key the user's agent listed.
#[derive(Debug, Clone)]
struct Listed {
    blob: Vec<u8>,
    comment: String,
}

/// The keys in an `IDENTITIES_ANSWER`, the ones FeroShell may use.
fn parse_identities(msg: &[u8], allow_rsa_sha2: bool) -> Option<Vec<Listed>> {
    let (&kind, mut r) = msg.split_first()?;
    if kind != IDENTITIES_ANSWER {
        return None;
    }
    let (n, rest) = r.split_first_chunk::<4>()?;
    r = rest;
    let n = u32::from_be_bytes(*n);
    let mut keys = Vec::new();
    for _ in 0..n {
        let blob = string(&mut r)?;
        let comment = string(&mut r)?;
        let mut b = blob;
        let usable = match string(&mut b)? {
            b"ssh-ed25519"
            | b"ecdsa-sha2-nistp256"
            | b"ecdsa-sha2-nistp384"
            | b"ecdsa-sha2-nistp521" => true,
            b"ssh-rsa" => allow_rsa_sha2,
            _ => false,
        };
        if usable && keys.len() < MAX_KEYS {
            keys.push(Listed {
                blob: blob.to_vec(),
                comment: String::from_utf8_lossy(comment).into_owned(),
            });
        }
    }
    Some(keys)
}

fn identities_answer(keys: &[Listed]) -> Vec<u8> {
    let mut out = vec![IDENTITIES_ANSWER];
    out.extend_from_slice(&u32::try_from(keys.len()).unwrap_or(0).to_be_bytes());
    for k in keys {
        put_string(&mut out, &k.blob);
        put_string(&mut out, k.comment.as_bytes());
    }
    out
}

/// The key as the question names it.
fn describe_key(k: &Listed) -> String {
    let what = russh::keys::PublicKey::from_bytes(&k.blob).map_or_else(
        |_| "a key".to_owned(),
        |p| {
            format!(
                "{} key {}",
                p.algorithm().as_str(),
                p.fingerprint(russh::keys::HashAlg::Sha256)
            )
        },
    );
    let comment = fero_core::sanitize::single_line(&k.comment);
    if comment.trim().is_empty() {
        what
    } else {
        format!("{what} (\"{comment}\")")
    }
}

/// What a request is for, as the question says it.
fn describe_use(f: &Forwarded) -> String {
    match f {
        Forwarded::Login { user, host_key } => {
            let user = fero_core::sanitize::single_line(user);
            match host_key
                .as_deref()
                .and_then(|k| russh::keys::PublicKey::from_bytes(k).ok())
            {
                Some(k) => format!(
                    "to log in as {user} to another server (its host key is {})",
                    k.fingerprint(russh::keys::HashAlg::Sha256)
                ),
                None => format!("to log in as {user} to another server"),
            }
        }
        Forwarded::SshSig { namespace } => {
            let namespace = fero_core::sanitize::single_line(namespace);
            if namespace == "git" {
                "to sign something for git (a commit or tag, namespace \"git\")".to_owned()
            } else {
                format!("to sign data (SSHSIG, namespace \"{namespace}\")")
            }
        }
    }
}

type Upstream = Option<BoxedStream>;

async fn ask_agent(f: &Forwarding, up: &mut Upstream, msg: &[u8]) -> Option<Vec<u8>> {
    if up.is_none() {
        *up = Some(f.agent.connect().await.ok()?);
    }
    let s = up.as_mut()?;
    if write_message(s, msg).await.is_none() {
        *up = None;
        return None;
    }
    let r = read_message(s).await;
    if r.is_none() {
        *up = None;
    }
    r
}

/// Answer one agent channel a program on the server opened, until it
/// closes.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, f: Arc<Forwarding>) {
    let mut up: Upstream = None;
    let mut listed: Vec<Listed> = Vec::new();
    while let Some(msg) = read_message(&mut stream).await {
        let reply = match msg[0] {
            _ if f.refused_all.load(Ordering::Relaxed) => None,
            REQUEST_IDENTITIES => {
                // No agent of the user's: an empty list, as ssh-add shows.
                let keys = match ask_agent(&f, &mut up, &[REQUEST_IDENTITIES]).await {
                    Some(answer) => parse_identities(&answer, f.allow_rsa_sha2),
                    None => Some(Vec::new()),
                };
                keys.map(|k| {
                    listed = k;
                    identities_answer(&listed)
                })
            }
            SIGN_REQUEST => sign(&f, &mut up, &listed, &msg).await,
            _ => None,
        };
        let reply = reply.unwrap_or_else(|| vec![FAILURE]);
        if write_message(&mut stream, &reply).await.is_none() {
            return;
        }
    }
}

async fn sign(f: &Forwarding, up: &mut Upstream, listed: &[Listed], msg: &[u8]) -> Option<Vec<u8>> {
    let mut r = &msg[1..];
    let blob = string(&mut r)?;
    let data = string(&mut r)?;
    let flags = u32::from_be_bytes(*r.first_chunk::<4>()?);
    if r.len() != 4 {
        return None;
    }
    // Only a key the agent listed on this channel.
    let key = listed.iter().find(|k| k.blob == blob)?;
    let what = check_forwarded(blob, data, flags, f.allow_rsa_sha2).ok()?;
    let q = Question {
        host: f.host.clone(),
        key: describe_key(key),
        what: describe_use(&what),
    };
    if f.decide(q).await != Decision::Allow {
        return None;
    }
    ask_agent(f, up, msg).await
}

/// The question's text.
#[must_use]
pub fn question_text(q: &Question) -> String {
    format!(
        "{} asks to use your {} through agent forwarding, {}.",
        fero_core::sanitize::single_line(&q.host),
        q.key,
        q.what
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn blob() -> Vec<u8> {
        russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]))
            .public_key()
            .to_bytes()
            .unwrap()
    }

    /// An agent that lists one key and signs anything with a fixed blob.
    struct FakeAgent {
        blob: Vec<u8>,
        signed: Arc<AtomicUsize>,
    }

    impl AgentConnector for FakeAgent {
        fn connect(&self) -> BoxFuture<'_, std::io::Result<BoxedStream>> {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let blob = self.blob.clone();
            let signed = self.signed.clone();
            tokio::spawn(async move {
                let mut s = theirs;
                while let Some(m) = read_message(&mut s).await {
                    let reply = match m[0] {
                        REQUEST_IDENTITIES => {
                            let mut out = vec![IDENTITIES_ANSWER, 0, 0, 0, 2];
                            put_string(&mut out, &blob);
                            put_string(&mut out, b"me@laptop");
                            // A key type FeroShell does not use.
                            let mut dsa = Vec::new();
                            put_string(&mut dsa, b"ssh-dss");
                            put_string(&mut out, &dsa);
                            put_string(&mut out, b"old");
                            out
                        }
                        SIGN_REQUEST => {
                            signed.fetch_add(1, Ordering::Relaxed);
                            vec![14, 0, 0, 0, 1, 9]
                        }
                        _ => vec![FAILURE],
                    };
                    if write_message(&mut s, &reply).await.is_none() {
                        return;
                    }
                }
            });
            Box::pin(async move { Ok(Box::new(ours) as BoxedStream) })
        }
    }

    struct Fixed(Mutex<Vec<Decision>>, Mutex<Vec<Question>>);

    impl Asker for Fixed {
        fn ask_sign(&self, q: Question) -> BoxFuture<'_, Decision> {
            lock(&self.1).push(q);
            let d = lock(&self.0).pop().unwrap_or(Decision::Refuse);
            Box::pin(async move { d })
        }
    }

    fn login(user: &str, key: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        put_string(&mut d, &[7; 32]);
        d.push(50);
        put_string(&mut d, user.as_bytes());
        put_string(&mut d, b"ssh-connection");
        put_string(&mut d, b"publickey");
        d.push(1);
        put_string(&mut d, b"ssh-ed25519");
        put_string(&mut d, key);
        d
    }

    fn sign_req(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = vec![SIGN_REQUEST];
        put_string(&mut m, key);
        put_string(&mut m, data);
        m.extend_from_slice(&0u32.to_be_bytes());
        m
    }

    async fn roundtrip<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, m: &[u8]) -> Vec<u8> {
        write_message(s, m).await.unwrap();
        read_message(s).await.unwrap()
    }

    #[tokio::test]
    async fn lists_usable_keys_and_asks_before_every_signature() {
        let signed = Arc::new(AtomicUsize::new(0));
        let f = Arc::new(Forwarding::new(
            "me@build".into(),
            false,
            Arc::new(FakeAgent {
                blob: blob(),
                signed: signed.clone(),
            }),
        ));
        // Answers are popped from the end.
        let asker = Arc::new(Fixed(
            Mutex::new(vec![Decision::RefuseAll, Decision::Refuse, Decision::Allow]),
            Mutex::new(Vec::new()),
        ));
        let a: Arc<dyn Asker> = asker.clone();
        f.add_asker(&a);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve(server, f.clone()));

        // A sign request for a key not listed yet is refused unasked.
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("git", &blob()))).await;
        assert_eq!(r, vec![FAILURE]);
        let ids = roundtrip(&mut client, &[REQUEST_IDENTITIES]).await;
        let keys = parse_identities(&ids, false).unwrap();
        assert_eq!(keys.len(), 1, "the DSA key is left out");
        // Allowed once: signed by the user's agent.
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("git", &blob()))).await;
        assert_eq!(r[0], 14);
        // Refused: not signed.
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("root", &blob()))).await;
        assert_eq!(r, vec![FAILURE]);
        // Not a login nor SSHSIG: refused without asking.
        let r = roundtrip(&mut client, &sign_req(&blob(), b"anything at all")).await;
        assert_eq!(r, vec![FAILURE]);
        // Adding keys and other requests: refused.
        assert_eq!(
            roundtrip(&mut client, &[17, 0, 0, 0, 0]).await,
            vec![FAILURE]
        );
        // Refuse all: this and later ones, unasked.
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("x", &blob()))).await;
        assert_eq!(r, vec![FAILURE]);
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("y", &blob()))).await;
        assert_eq!(r, vec![FAILURE]);
        assert_eq!(
            roundtrip(&mut client, &[REQUEST_IDENTITIES]).await,
            vec![FAILURE]
        );
        assert_eq!(signed.load(Ordering::Relaxed), 1);
        let asked = lock(&asker.1);
        assert_eq!(asked.len(), 3);
        assert!(asked[0].what.contains("log in as git"), "{:?}", asked[0]);
        assert!(
            asked[0].key.contains("ssh-ed25519 key SHA256:"),
            "{:?}",
            asked[0]
        );
        assert!(asked[0].key.contains("me@laptop"));
        assert!(question_text(&asked[0]).starts_with("me@build asks to use your "));
    }

    #[tokio::test]
    async fn nobody_to_ask_means_no() {
        let f = Arc::new(Forwarding::new(
            "me@build".into(),
            false,
            Arc::new(FakeAgent {
                blob: blob(),
                signed: Arc::new(AtomicUsize::new(0)),
            }),
        ));
        {
            // The tab that asked is gone.
            let a: Arc<dyn Asker> = Arc::new(Fixed(
                Mutex::new(vec![Decision::Allow]),
                Mutex::new(Vec::new()),
            ));
            f.add_asker(&a);
        }
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve(server, f));
        roundtrip(&mut client, &[REQUEST_IDENTITIES]).await;
        let r = roundtrip(&mut client, &sign_req(&blob(), &login("git", &blob()))).await;
        assert_eq!(r, vec![FAILURE]);
    }

    #[test]
    fn sshsig_and_hostbound_logins_are_described() {
        let mut sig = b"SSHSIG".to_vec();
        put_string(&mut sig, b"git");
        put_string(&mut sig, b"");
        put_string(&mut sig, b"sha512");
        put_string(&mut sig, &[1; 64]);
        let w = check_forwarded(&blob(), &sig, 0, false).unwrap();
        assert!(describe_use(&w).contains("git"));
        // A host-bound login names the other server's key.
        let mut d = Vec::new();
        put_string(&mut d, &[7; 32]);
        d.push(50);
        put_string(&mut d, b"deploy");
        put_string(&mut d, b"ssh-connection");
        put_string(&mut d, b"publickey-hostbound-v00@openssh.com");
        d.push(1);
        put_string(&mut d, b"ssh-ed25519");
        put_string(&mut d, &blob());
        put_string(&mut d, &blob());
        let w = check_forwarded(&blob(), &d, 0, false).unwrap();
        let text = describe_use(&w);
        assert!(
            text.contains("log in as deploy") && text.contains("SHA256:"),
            "{text}"
        );
        // Bad hashes, short blobs, trailing bytes.
        let mut bad = b"SSHSIG".to_vec();
        put_string(&mut bad, b"git");
        put_string(&mut bad, b"");
        put_string(&mut bad, b"sha1");
        put_string(&mut bad, &[1; 20]);
        assert!(check_forwarded(&blob(), &bad, 0, false).is_err());
        let mut longer = login("git", &blob());
        longer.push(0);
        assert!(check_forwarded(&blob(), &longer, 0, false).is_err());
        assert!(check_forwarded(&blob(), &login("git", &blob()), 2, false).is_err());
    }
}
