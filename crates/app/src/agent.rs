// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The SSH agent the window serves to an SSH worker while it
//! authenticates.
//!
//! The worker never holds a private key. To log in with a key it talks
//! the agent protocol to the window, which answers from the key file it
//! decoded or passes the request on to the system agent. Before anything
//! is signed the window checks that the data is exactly a public key login
//! request (RFC 4252 §7) for the user of this connection, with the key
//! that was offered and an algorithm the profile allows. So a worker taken
//! over by a hostile server can make the window sign one thing only: a
//! login of this user, which it could have asked for anyway. Every other
//! agent request is refused.

use std::sync::Arc;

use fero_core::ssh::PrivateKey;
use fero_core::traits::AgentConnector;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::ssh_key::{HashAlg, Signature};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest agent message accepted (the agent protocol allows 256 KiB).
const MAX_MESSAGE: usize = 256 * 1024;

/// Signatures one authentication may ask for.
const MAX_SIGNATURES: usize = 16;

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
#[cfg(test)]
use feroshell_ipc::userauth::USERAUTH_REQUEST;
use feroshell_ipc::userauth::{RSA_SHA2_256, RSA_SHA2_512};

/// What signs.
#[derive(Clone)]
pub enum KeySource {
    /// A key the window decoded from a file.
    Key(Arc<PrivateKey>),
    /// The system agent (`SSH_AUTH_SOCK`, the Windows OpenSSH pipe).
    System(Arc<dyn AgentConnector>),
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySource::Key(_) => f.write_str("Key(…)"),
            KeySource::System(_) => f.write_str("System"),
        }
    }
}

/// Talks to the user while a security key signs: the touch and PIN
/// questions, and how it ended.
pub trait SecurityKeyUi: feroshell_fido::Prompts + Send + Sync {
    /// The signature is made or failed; take the touch question back.
    fn done(&self, result: Result<(), &feroshell_fido::Error>);

    /// The security keys to try (tests plug in a software one).
    ///
    /// # Errors
    /// None plugged in, or none can be opened.
    fn devices(&self) -> Result<Vec<feroshell_fido::Device>, feroshell_fido::Error> {
        crate::fido_devices::devices()
    }

    /// Sign through Windows' security key service instead of
    /// [`Self::devices`] (real keys on Windows).
    fn through_windows(&self) -> bool {
        crate::fido_devices::through_windows()
    }
}

/// The rules for one authentication.
#[derive(Clone)]
pub struct Policy {
    pub source: KeySource,
    /// The user of this connection.
    pub user: String,
    /// RSA keys allowed (with SHA-2 signatures only).
    pub allow_rsa_sha2: bool,
    /// For a FIDO key (`sk-…`): who asks for the touch and PIN. Without
    /// it such a key does not sign.
    pub security_key: Option<std::sync::Arc<dyn SecurityKeyUi>>,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("source", &self.source)
            .field("user", &self.user)
            .field("allow_rsa_sha2", &self.allow_rsa_sha2)
            .finish_non_exhaustive()
    }
}

/// Sign `data` with the security key that holds `key` (blocking: it waits
/// for a touch).
fn sign_with_security_key(
    key: &PrivateKey,
    data: &[u8],
    ui: &dyn SecurityKeyUi,
) -> Result<Vec<u8>, feroshell_fido::Error> {
    let sig = if ui.through_windows() {
        crate::fido_devices::windows_sign(key, data)?
    } else {
        let devices = ui.devices()?;
        let mut dev = feroshell_fido::device_for(devices, key)?;
        feroshell_fido::ssh::sign(&mut dev, key, data, ui)?
    };
    sig.encode_vec()
        .map_err(|_| feroshell_fido::Error::Protocol("cannot encode the signature"))
}

/// Read one SSH string (`u32` big-endian length, bytes).
fn string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    if r.len() < 4 {
        return None;
    }
    let n = usize::try_from(u32::from_be_bytes([r[0], r[1], r[2], r[3]])).ok()?;
    let rest = &r[4..];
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

use feroshell_ipc::userauth::check_sign_request;

/// Sign `data` with `key` (SSH signature blob).
fn sign(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let sig: Signature = match key.key_data() {
        KeypairData::Rsa(kp) => {
            let hash = match flags {
                RSA_SHA2_256 => HashAlg::Sha256,
                RSA_SHA2_512 => HashAlg::Sha512,
                _ => return None,
            };
            (kp, Some(hash)).try_sign(data).ok()?
        }
        _ => key.try_sign(data).ok()?,
    };
    sig.encode_vec().ok()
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

/// Serve the agent protocol on `stream` until it closes.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, policy: Policy) {
    let mut system = None;
    let mut signed = 0;
    while let Some(msg) = read_message(&mut stream).await {
        let reply = match msg[0] {
            REQUEST_IDENTITIES => identities(&policy, &mut system, &msg).await,
            SIGN_REQUEST if signed < MAX_SIGNATURES => {
                signed += 1;
                sign_request(&policy, &mut system, &msg).await
            }
            _ => None,
        };
        let reply = reply.unwrap_or_else(|| vec![FAILURE]);
        if write_message(&mut stream, &reply).await.is_none() {
            return;
        }
    }
}

type Upstream = Option<fero_core::traits::BoxedStream>;

/// Pass `msg` to the system agent and return its answer.
async fn ask_system(policy: &Policy, system: &mut Upstream, msg: &[u8]) -> Option<Vec<u8>> {
    let KeySource::System(agent) = &policy.source else {
        return None;
    };
    if system.is_none() {
        *system = Some(agent.connect().await.ok()?);
    }
    let s = system.as_mut()?;
    write_message(s, msg).await?;
    read_message(s).await
}

async fn identities(policy: &Policy, system: &mut Upstream, msg: &[u8]) -> Option<Vec<u8>> {
    match &policy.source {
        KeySource::Key(key) => {
            let blob = key.public_key().to_bytes().ok()?;
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend_from_slice(&1u32.to_be_bytes());
            put_string(&mut out, &blob);
            put_string(&mut out, b"");
            Some(out)
        }
        KeySource::System(_) => ask_system(policy, system, msg).await,
    }
}

async fn sign_request(policy: &Policy, system: &mut Upstream, msg: &[u8]) -> Option<Vec<u8>> {
    let mut r = &msg[1..];
    let blob = string(&mut r)?;
    let data = string(&mut r)?;
    if r.len() != 4 {
        return None;
    }
    let flags = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
    check_sign_request(blob, data, flags, &policy.user, policy.allow_rsa_sha2).ok()?;
    match &policy.source {
        KeySource::Key(key) => {
            if key.public_key().to_bytes().ok()?.as_slice() != blob {
                return None;
            }
            let sig = if feroshell_fido::ssh::is_security_key(key) {
                let ui = policy.security_key.clone()?;
                let (key, data) = (key.clone(), data.to_vec());
                tokio::task::spawn_blocking(move || {
                    let r = sign_with_security_key(&key, &data, &*ui);
                    ui.done(r.as_ref().map(|_| ()));
                    r.ok()
                })
                .await
                .ok()??
            } else {
                sign(key, data, flags)?
            };
            let mut out = vec![SIGN_RESPONSE];
            put_string(&mut out, &sig);
            Some(out)
        }
        KeySource::System(_) => ask_system(policy, system, msg).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_encoding::Decode as _;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn key() -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
    }

    /// A login request as an SSH client builds it.
    fn login(sid_len: usize, user: &str, alg: &[u8], blob: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        put_string(&mut d, &vec![9; sid_len]);
        d.push(USERAUTH_REQUEST);
        put_string(&mut d, user.as_bytes());
        put_string(&mut d, b"ssh-connection");
        put_string(&mut d, b"publickey");
        d.push(1);
        put_string(&mut d, alg);
        put_string(&mut d, blob);
        d
    }

    #[test]
    fn only_logins_for_this_user_and_key_are_signed() {
        let blob = key().public_key().to_bytes().unwrap();
        let ok = login(32, "me", b"ssh-ed25519", &blob);
        assert_eq!(check_sign_request(&blob, &ok, 0, "me", false), Ok(()));
        // Another user, another key, another algorithm, flags.
        assert!(check_sign_request(&blob, &ok, 0, "root", false).is_err());
        let other = PrivateKey::from(Ed25519Keypair::from_seed(&[8; 32]));
        let other_blob = other.public_key().to_bytes().unwrap();
        assert!(check_sign_request(&other_blob, &ok, 0, "me", false).is_err());
        let wrong_alg = login(32, "me", b"rsa-sha2-256", &blob);
        assert!(check_sign_request(&blob, &wrong_alg, 0, "me", false).is_err());
        assert!(check_sign_request(&blob, &ok, RSA_SHA2_256, "me", false).is_err());
        // Odd session ids, extra bytes, a cut-off request.
        for len in [0, 20, 33, 65] {
            let d = login(len, "me", b"ssh-ed25519", &blob);
            assert!(
                check_sign_request(&blob, &d, 0, "me", false).is_err(),
                "{len}"
            );
        }
        let mut longer = ok.clone();
        longer.push(0);
        assert!(check_sign_request(&blob, &longer, 0, "me", false).is_err());
        for cut in 0..ok.len() {
            assert!(check_sign_request(&blob, &ok[..cut], 0, "me", false).is_err());
        }
        // Not a login at all (for example a git commit signature).
        assert!(check_sign_request(&blob, b"tree 1234\nauthor x", 0, "me", false).is_err());
    }

    #[test]
    fn rsa_needs_permission_and_sha2() {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-rsa");
        put_string(&mut blob, &[1, 0, 1]);
        put_string(&mut blob, &[0xc0; 64]);
        let d256 = login(32, "me", b"rsa-sha2-256", &blob);
        let d512 = login(64, "me", b"rsa-sha2-512", &blob);
        let sha1 = login(32, "me", b"ssh-rsa", &blob);
        assert!(check_sign_request(&blob, &d256, RSA_SHA2_256, "me", false).is_err());
        assert_eq!(
            check_sign_request(&blob, &d256, RSA_SHA2_256, "me", true),
            Ok(())
        );
        assert_eq!(
            check_sign_request(&blob, &d512, RSA_SHA2_512, "me", true),
            Ok(())
        );
        assert!(check_sign_request(&blob, &d256, RSA_SHA2_512, "me", true).is_err());
        assert!(check_sign_request(&blob, &sha1, 0, "me", true).is_err());
    }

    #[tokio::test]
    async fn the_agent_answers_and_refuses() {
        let k = Arc::new(key());
        let blob = k.public_key().to_bytes().unwrap();
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve(
            server,
            Policy {
                source: KeySource::Key(k.clone()),
                user: "me".into(),
                allow_rsa_sha2: false,
                security_key: None,
            },
        ));
        // Identities: just this key.
        write_message(&mut client, &[REQUEST_IDENTITIES])
            .await
            .unwrap();
        let ids = read_message(&mut client).await.unwrap();
        assert_eq!(ids[0], IDENTITIES_ANSWER);
        let mut r = &ids[5..];
        assert_eq!(string(&mut r).unwrap(), blob.as_slice());
        // A good login is signed, and the signature verifies.
        let data = login(32, "me", b"ssh-ed25519", &blob);
        let mut req = vec![SIGN_REQUEST];
        put_string(&mut req, &blob);
        put_string(&mut req, &data);
        req.extend_from_slice(&0u32.to_be_bytes());
        write_message(&mut client, &req).await.unwrap();
        let resp = read_message(&mut client).await.unwrap();
        assert_eq!(resp[0], SIGN_RESPONSE);
        let mut r = &resp[1..];
        let mut sig_blob = string(&mut r).unwrap();
        let sig = Signature::decode(&mut sig_blob).unwrap();
        russh::keys::signature::Verifier::verify(k.public_key(), &data, &sig).unwrap();
        // Anything else is refused, and adding keys is not possible.
        let mut bad = vec![SIGN_REQUEST];
        put_string(&mut bad, &blob);
        put_string(&mut bad, b"hello");
        bad.extend_from_slice(&0u32.to_be_bytes());
        write_message(&mut client, &bad).await.unwrap();
        assert_eq!(read_message(&mut client).await.unwrap(), vec![FAILURE]);
        write_message(&mut client, &[17, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(read_message(&mut client).await.unwrap(), vec![FAILURE]);
    }

    /// The window's side of a security key login, with the software key.
    struct SoftUi {
        key: feroshell_fido::soft::SoftKey,
        done: std::sync::Mutex<Vec<String>>,
        /// Clicks Cancel when asked to touch.
        cancel_on_touch: bool,
        cancelled: std::sync::atomic::AtomicBool,
    }

    impl SoftUi {
        fn new(key: feroshell_fido::soft::SoftKey) -> Self {
            Self {
                key,
                done: std::sync::Mutex::new(Vec::new()),
                cancel_on_touch: false,
                cancelled: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl feroshell_fido::Prompts for SoftUi {
        fn touch(&self) {
            if self.cancel_on_touch {
                self.cancelled
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        fn cancelled(&self) -> bool {
            self.cancelled.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl SecurityKeyUi for SoftUi {
        fn done(&self, result: Result<(), &feroshell_fido::Error>) {
            self.done
                .lock()
                .unwrap()
                .push(result.map_or_else(|e| e.to_string(), |()| "ok".into()));
        }
        fn devices(&self) -> Result<Vec<feroshell_fido::Device>, feroshell_fido::Error> {
            Ok(vec![feroshell_fido::Device::open(
                self.key.transport(),
                "soft".into(),
            )?])
        }
        fn through_windows(&self) -> bool {
            false
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn security_keys_sign_logins_through_the_ui() {
        use feroshell_fido::soft::{Config, SoftKey};
        let soft = SoftKey::new(Config::default());
        let made = {
            let mut dev = feroshell_fido::Device::open(soft.transport(), "soft".into()).unwrap();
            let e = feroshell_fido::ssh::Enrollment::new(feroshell_fido::ssh::KeyType::Ed25519);
            feroshell_fido::ssh::enroll(&mut dev, &e, &feroshell_fido::NoPrompts).unwrap()
        };
        // The key file reads as FeroShell reads key files.
        let text = made
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap();
        let info = fero_core::ssh::inspect_private_key(&text).unwrap();
        assert!(!info.encrypted);
        let k = Arc::new(fero_core::ssh::decode_private_key(&text, None).unwrap());
        assert!(feroshell_fido::ssh::is_security_key(&k));
        let blob = k.public_key().to_bytes().unwrap();
        let alg = b"sk-ssh-ed25519@openssh.com";

        let ask = |ui: Option<Arc<SoftUi>>, user: &str| {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(serve(
                server,
                Policy {
                    source: KeySource::Key(k.clone()),
                    user: "me".into(),
                    allow_rsa_sha2: false,
                    security_key: ui.map(|u| u as Arc<dyn SecurityKeyUi>),
                },
            ));
            let data = login(32, user, alg, &blob);
            let blob = blob.clone();
            async move {
                let mut req = vec![SIGN_REQUEST];
                put_string(&mut req, &blob);
                put_string(&mut req, &data);
                req.extend_from_slice(&0u32.to_be_bytes());
                write_message(&mut client, &req).await.unwrap();
                (data, read_message(&mut client).await.unwrap())
            }
        };
        let ui = Arc::new(SoftUi::new(soft.clone()));
        let (data, resp) = ask(Some(ui.clone()), "me").await;
        assert_eq!(resp[0], SIGN_RESPONSE, "{:?}", ui.done.lock().unwrap());
        let mut r = &resp[1..];
        let mut sig_blob = string(&mut r).unwrap();
        let sig = Signature::decode(&mut sig_blob).unwrap();
        russh::keys::signature::Verifier::verify(k.public_key(), &data, &sig).unwrap();
        assert_eq!(*ui.done.lock().unwrap(), ["ok"]);
        assert_eq!(soft.log().touches, 2, "enrolment and login");

        // Another user's login is refused before the key is touched; so is
        // any login without a UI to ask for the touch.
        assert_eq!(ask(Some(ui.clone()), "root").await.1, vec![FAILURE]);
        assert_eq!(ask(None, "me").await.1, vec![FAILURE]);
        assert_eq!(soft.log().touches, 2);
        assert_eq!(ui.done.lock().unwrap().len(), 1);

        // A security key that does not hold it: refused, and said why.
        let other = Arc::new(SoftUi::new(SoftKey::new(Config::default())));
        assert_eq!(ask(Some(other.clone()), "me").await.1, vec![FAILURE]);
        let why = other.done.lock().unwrap().clone();
        assert!(why[0].contains("does not hold this key"), "{why:?}");

        // Cancel while the key waits for its touch: no signature, and the
        // UI hears it was cancelled.
        let slow = SoftKey::new(Config {
            touch: feroshell_fido::soft::Touch::After(std::time::Duration::from_secs(5)),
            ..Config::default()
        });
        let slow_made = {
            let mut dev = feroshell_fido::Device::open(slow.transport(), "soft".into()).unwrap();
            let e = feroshell_fido::ssh::Enrollment::new(feroshell_fido::ssh::KeyType::Ed25519);
            feroshell_fido::ssh::enroll(&mut dev, &e, &feroshell_fido::NoPrompts).unwrap()
        };
        let mut canceller = SoftUi::new(slow.clone());
        canceller.cancel_on_touch = true;
        let canceller = Arc::new(canceller);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve(
            server,
            Policy {
                source: KeySource::Key(Arc::new(slow_made.clone())),
                user: "me".into(),
                allow_rsa_sha2: false,
                security_key: Some(canceller.clone() as Arc<dyn SecurityKeyUi>),
            },
        ));
        let slow_blob = slow_made.public_key().to_bytes().unwrap();
        let mut req = vec![SIGN_REQUEST];
        put_string(&mut req, &slow_blob);
        put_string(&mut req, &login(32, "me", alg, &slow_blob));
        req.extend_from_slice(&0u32.to_be_bytes());
        let start = std::time::Instant::now();
        write_message(&mut client, &req).await.unwrap();
        assert_eq!(read_message(&mut client).await.unwrap(), vec![FAILURE]);
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
        assert_eq!(*canceller.done.lock().unwrap(), ["cancelled"]);
        assert_eq!(slow.log().cancels, 1);
    }
}
