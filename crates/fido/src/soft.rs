// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A software security key, for tests: CTAPHID and the CTAP2 subset SSH
//! uses (getInfo, makeCredential, getAssertion, clientPIN with protocols
//! one and two), answering through [`Transport`] as a USB key would.
//! Keys never leave it; touches are simulated with KEEPALIVE packets.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::FromSec1Point;
use p256::{PublicKey, Sec1Point};
use sha2::{Digest as _, Sha256};
use ssh_key::private::Ed25519Keypair;

use crate::cbor::{self, Value, int_map, text_map};
use crate::ctap2::{COSE_EDDSA, COSE_ES256};
use crate::ctaphid::{self, REPORT, Transport};
use crate::pin::{self, Protocol};

/// How the simulated user behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// Touches at once.
    Yes,
    /// Touches after this long.
    After(Duration),
    /// Never touches (the request can only be cancelled or time out).
    Never,
}

/// What the soft key is like.
#[derive(Debug, Clone)]
pub struct Config {
    pub pin: Option<String>,
    /// CTAP 2.1 (PIN protocol two, permissions) rather than 2.0.
    pub ctap21: bool,
    pub ed25519: bool,
    pub touch: Touch,
    /// Wrap credentials with this secret, as real security keys do: the
    /// credential id then carries what is needed to sign, and a soft key
    /// with the same secret signs for credentials made before (across
    /// runs). `None`: credentials live in memory only.
    pub master: Option<[u8; 32]>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pin: None,
            ctap21: true,
            ed25519: true,
            touch: Touch::Yes,
            master: None,
        }
    }
}

enum Secret {
    Ed25519(Ed25519Keypair),
    P256(SigningKey),
}

struct Credential {
    id: Vec<u8>,
    rp_hash: [u8; 32],
    secret: Secret,
}

/// What a test can look at afterwards.
#[derive(Debug, Default, Clone)]
pub struct Log {
    pub touches: u32,
    pub cancels: u32,
    pub pin_tries: u32,
    pub assertions: u32,
}

struct State {
    config: Config,
    cid: u32,
    credentials: Vec<Credential>,
    counter: u32,
    retries: u32,
    /// Wrong PINs since power-up (three in a row block until replug).
    wrong_in_a_row: u32,
    key_agreement: p256::SecretKey,
    token: Option<(Vec<u8>, i64, Option<String>)>,
    log: Log,
    /// Waiting for a touch that never comes: the CBOR request waiting.
    waiting: bool,
    /// An answer sent when the (late) touch comes.
    late: Option<(std::time::Instant, u32, Vec<u8>)>,
}

/// One soft key; clone the handle to keep it after giving the transport
/// away (several transports to the same key are like several programs).
#[derive(Clone)]
pub struct SoftKey(Arc<Mutex<State>>);

impl SoftKey {
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self(Arc::new(Mutex::new(State {
            config,
            cid: 0x1000_0000,
            credentials: Vec::new(),
            counter: 0,
            retries: 8,
            wrong_in_a_row: 0,
            key_agreement: pin::random_secret().expect("random"),
            token: None,
            log: Log::default(),
            waiting: false,
            late: None,
        })))
    }

    /// A transport to this key.
    #[must_use]
    pub fn transport(&self) -> Box<dyn Transport> {
        Box::new(SoftTransport {
            key: self.clone(),
            out: VecDeque::new(),
            partial: None,
        })
    }

    #[must_use]
    pub fn log(&self) -> Log {
        self.state().log.clone()
    }

    /// Change the simulated user.
    pub fn set_touch(&self, touch: Touch) {
        self.state().config.touch = touch;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Partial {
    cid: u32,
    cmd: u8,
    len: usize,
    data: Vec<u8>,
    seq: u8,
}

struct SoftTransport {
    key: SoftKey,
    out: VecDeque<[u8; REPORT]>,
    partial: Option<Partial>,
}

impl Transport for SoftTransport {
    fn write(&mut self, p: &[u8; REPORT]) -> std::io::Result<()> {
        let cid = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        if p[4] & 0x80 != 0 {
            let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
            let mut data = p[7..].to_vec();
            data.truncate(len);
            self.partial = Some(Partial {
                cid,
                cmd: p[4] & 0x7f,
                len,
                data,
                seq: 0,
            });
        } else if let Some(m) = &mut self.partial {
            if m.cid != cid || p[4] != m.seq {
                self.partial = None;
                return Ok(());
            }
            m.seq += 1;
            let want = (m.len - m.data.len()).min(REPORT - 5);
            m.data.extend_from_slice(&p[5..5 + want]);
        }
        if self.partial.as_ref().is_some_and(|m| m.data.len() >= m.len) {
            let m = self.partial.take().expect("checked");
            self.handle(m.cid, m.cmd, &m.data);
        }
        Ok(())
    }

    fn read(&mut self, timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
        if let Some(p) = self.out.pop_front() {
            return Ok(Some(p));
        }
        let mut s = self.key.state();
        if let Some((at, cid, _)) = &s.late {
            if std::time::Instant::now() >= *at {
                let (_, cid, answer) = s.late.take().expect("checked");
                s.waiting = false;
                s.log.touches += 1;
                drop(s);
                self.reply(cid, ctaphid::CMD_CBOR, &answer);
                return Ok(self.out.pop_front());
            }
            let cid = *cid;
            drop(s);
            std::thread::sleep(timeout.min(Duration::from_millis(20)));
            return Ok(Some(
                ctaphid::packets(cid, ctaphid::CMD_KEEPALIVE, &[ctaphid::KEEPALIVE_UPNEEDED])[0],
            ));
        }
        if s.waiting {
            // Still waiting for the touch: a KEEPALIVE now and then.
            let cid = s.cid;
            drop(s);
            std::thread::sleep(timeout.min(Duration::from_millis(20)));
            return Ok(Some(
                ctaphid::packets(cid, ctaphid::CMD_KEEPALIVE, &[ctaphid::KEEPALIVE_UPNEEDED])[0],
            ));
        }
        Ok(None)
    }
}

impl SoftTransport {
    fn reply(&mut self, cid: u32, cmd: u8, data: &[u8]) {
        self.out.extend(ctaphid::packets(cid, cmd, data));
    }

    fn handle(&mut self, cid: u32, cmd: u8, data: &[u8]) {
        match cmd {
            ctaphid::CMD_INIT => {
                let mut s = self.key.state();
                s.cid += 1;
                let mut r = data.to_vec();
                r.extend(s.cid.to_be_bytes());
                r.extend([2, 1, 0, 0, ctaphid::CAP_CBOR | 0x08]);
                drop(s);
                self.reply(cid, cmd, &r);
            }
            ctaphid::CMD_PING => self.reply(cid, cmd, data),
            ctaphid::CMD_CANCEL => {
                let mut s = self.key.state();
                if s.waiting {
                    s.waiting = false;
                    s.late = None;
                    s.log.cancels += 1;
                    drop(s);
                    self.reply(cid, ctaphid::CMD_CBOR, &[0x2d]);
                }
            }
            ctaphid::CMD_CBOR => {
                let Some((&command, params)) = data.split_first() else {
                    return self.reply(cid, ctaphid::CMD_ERROR, &[1]);
                };
                let params = if params.is_empty() {
                    Ok(Value::Map(vec![]))
                } else {
                    cbor::decode_all(params)
                };
                let answer = match params {
                    Ok(p) => self.key.command(command, &p),
                    Err(_) => Err(0x12),
                };
                match answer {
                    Ok(Answer::Now(v)) => {
                        let mut r = vec![0];
                        r.extend(v.encode());
                        self.reply(cid, cmd, &r);
                    }
                    Ok(Answer::AfterTouch(v)) => {
                        // UPNEEDED first, as a real key does.
                        self.reply(cid, ctaphid::CMD_KEEPALIVE, &[ctaphid::KEEPALIVE_UPNEEDED]);
                        let mut s = self.key.state();
                        if s.config.touch == Touch::Never {
                            s.waiting = true;
                            return;
                        }
                        if let Touch::After(d) = s.config.touch {
                            let mut r = vec![0];
                            r.extend(v.encode());
                            s.waiting = true;
                            s.late = Some((std::time::Instant::now() + d, cid, r));
                            return;
                        }
                        s.log.touches += 1;
                        drop(s);
                        let mut r = vec![0];
                        r.extend(v.encode());
                        self.reply(cid, cmd, &r);
                    }
                    Err(status) => self.reply(cid, cmd, &[status]),
                }
            }
            _ => self.reply(cid, ctaphid::CMD_ERROR, &[1]),
        }
    }
}

enum Answer {
    Now(Value),
    AfterTouch(Value),
}

impl SoftKey {
    fn command(&self, command: u8, p: &Value) -> Result<Answer, u8> {
        let mut s = self.state();
        match command {
            0x04 => Ok(Answer::Now(s.info())),
            0x06 => s.client_pin(p).map(Answer::Now),
            0x01 => s.make_credential(p),
            0x02 => s.get_assertion(p),
            _ => Err(0x01),
        }
    }
}

impl State {
    fn info(&self) -> Value {
        let mut options = vec![("rk", Value::Bool(false)), ("up", Value::Bool(true))];
        options.push(("clientPin", Value::Bool(self.config.pin.is_some())));
        if self.config.ctap21 {
            options.push(("pinUvAuthToken", Value::Bool(true)));
        }
        let mut algs = vec![COSE_ES256];
        if self.config.ed25519 {
            algs.push(COSE_EDDSA);
        }
        let mut m = vec![
            (
                1,
                Value::Array(if self.config.ctap21 {
                    vec![
                        Value::Text("FIDO_2_0".into()),
                        Value::Text("FIDO_2_1".into()),
                    ]
                } else {
                    vec![Value::Text("FIDO_2_0".into())]
                }),
            ),
            (3, Value::Bytes(vec![0; 16])),
            (4, text_map(options)),
            (
                6,
                Value::Array(if self.config.ctap21 {
                    vec![Value::Int(2), Value::Int(1)]
                } else {
                    vec![Value::Int(1)]
                }),
            ),
        ];
        if self.config.ctap21 {
            m.push((
                10,
                Value::Array(
                    algs.iter()
                        .map(|a| {
                            text_map(vec![
                                ("alg", Value::Int(*a)),
                                ("type", Value::Text("public-key".into())),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
        int_map(m)
    }

    fn protocol(&self, p: &Value) -> Result<Protocol, u8> {
        match p.get(1).and_then(Value::as_int) {
            Some(1) => Ok(Protocol::One),
            Some(2) if self.config.ctap21 => Ok(Protocol::Two),
            _ => Err(0x02),
        }
    }

    fn shared(&self, protocol: Protocol, platform: &Value) -> Result<Vec<u8>, u8> {
        let x = platform.get(-2).and_then(Value::as_bytes).ok_or(0x11u8)?;
        let y = platform.get(-3).and_then(Value::as_bytes).ok_or(0x11u8)?;
        let point = Sec1Point::from_bytes(&[&[4u8][..], x, y].concat()).map_err(|_| 0x11u8)?;
        let pk = Option::<PublicKey>::from(PublicKey::from_sec1_point(&point)).ok_or(0x11u8)?;
        let z = diffie_hellman(self.key_agreement.to_nonzero_scalar(), pk.as_affine());
        let z = z.raw_secret_bytes().to_vec();
        Ok(match protocol {
            Protocol::One => Sha256::digest(&z).to_vec(),
            Protocol::Two => {
                let mut s = pin::hkdf_sha256(&[0; 32], &z, b"CTAP2 HMAC key");
                s.extend(pin::hkdf_sha256(&[0; 32], &z, b"CTAP2 AES key"));
                s
            }
        })
    }

    fn client_pin(&mut self, p: &Value) -> Result<Value, u8> {
        let protocol = self.protocol(p)?;
        match p.get(2).and_then(Value::as_int) {
            Some(1) => Ok(int_map(vec![(3, Value::Int(i64::from(self.retries)))])),
            Some(2) => Ok(int_map(vec![(
                1,
                pin::cose_p256(&self.key_agreement.public_key()),
            )])),
            Some(sub @ (5 | 9)) => {
                let Some(real) = self.config.pin.clone() else {
                    return Err(0x35);
                };
                if self.retries == 0 {
                    return Err(0x32);
                }
                if self.wrong_in_a_row >= 3 {
                    return Err(0x34);
                }
                if sub == 9 && !self.config.ctap21 {
                    return Err(0x01);
                }
                let shared = self.shared(protocol, p.get(3).ok_or(0x14u8)?)?;
                let aes = match protocol {
                    Protocol::One => &shared[..],
                    Protocol::Two => &shared[32..],
                };
                let enc = p.get(6).and_then(Value::as_bytes).ok_or(0x14u8)?;
                let got = pin::decrypt(protocol, aes, enc).map_err(|_| 0x31u8)?;
                self.log.pin_tries += 1;
                self.retries -= 1;
                if got[..] != pin::pin_hash(&real)[..] {
                    self.wrong_in_a_row += 1;
                    // A new key agreement after a wrong PIN, as keys do.
                    self.key_agreement = pin::random_secret().expect("random");
                    return Err(if self.retries == 0 {
                        0x32
                    } else if self.wrong_in_a_row >= 3 {
                        0x34
                    } else {
                        0x31
                    });
                }
                self.retries = 8;
                self.wrong_in_a_row = 0;
                let mut token = vec![0u8; 32];
                getrandom::fill(&mut token).expect("random");
                let permissions = if sub == 9 {
                    p.get(9).and_then(Value::as_int).ok_or(0x14u8)?
                } else {
                    3
                };
                let rp = p.get(10).and_then(Value::as_text).map(str::to_owned);
                self.token = Some((token.clone(), permissions, rp));
                Ok(int_map(vec![(
                    2,
                    Value::Bytes(pin::encrypt(protocol, aes, &token)),
                )]))
            }
            _ => Err(0x02),
        }
    }

    /// Checks `pinUvAuthParam` (keys 8/9 or 6/7); `Ok(true)` if the PIN
    /// was verified.
    fn check_pin_auth(
        &self,
        p: &Value,
        auth_key: i64,
        cdh: &[u8],
        permission: i64,
        rp: &str,
    ) -> Result<bool, u8> {
        let Some(param) = p.get(auth_key).and_then(Value::as_bytes) else {
            return if self.config.pin.is_some() && permission == 1 {
                Err(0x36)
            } else {
                Ok(false)
            };
        };
        let protocol = self.protocol(&int_map(vec![(
            1,
            p.get(auth_key + 1).cloned().unwrap_or(Value::Null),
        )]))?;
        let (token, perms, token_rp) = self.token.as_ref().ok_or(0x33u8)?;
        if perms & permission == 0 || token_rp.as_deref().is_some_and(|t| t != rp) {
            return Err(0x3c);
        }
        if pin::authenticate(protocol, token, cdh) != param {
            return Err(0x33);
        }
        Ok(true)
    }

    fn make_credential(&mut self, p: &Value) -> Result<Answer, u8> {
        let cdh = p.get(1).and_then(Value::as_bytes).ok_or(0x14u8)?.to_vec();
        let rp = p
            .get(2)
            .and_then(|r| r.get_text("id"))
            .and_then(Value::as_text)
            .ok_or(0x14u8)?
            .to_owned();
        let algs: Vec<i64> = p
            .get(4)
            .and_then(Value::as_array)
            .ok_or(0x14u8)?
            .iter()
            .filter_map(|x| x.get_text("alg").and_then(Value::as_int))
            .collect();
        let uv = self.check_pin_auth(p, 8, &cdh, 1, &rp)?;
        let rp_hash: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).expect("random");
        let (alg, secret, cose) = if algs.contains(&COSE_EDDSA) && self.config.ed25519 {
            let seed = match &self.config.master {
                Some(m) => wrap(m, b"seed", 0, &nonce, &rp_hash),
                None => {
                    let mut seed = [0u8; 32];
                    getrandom::fill(&mut seed).expect("random");
                    seed
                }
            };
            let kp = Ed25519Keypair::from_seed(&seed);
            let cose = int_map(vec![
                (1, Value::Int(1)),
                (3, Value::Int(COSE_EDDSA)),
                (-1, Value::Int(6)),
                (-2, Value::Bytes(kp.public.0.to_vec())),
            ]);
            (COSE_EDDSA, Secret::Ed25519(kp), cose)
        } else if algs.contains(&COSE_ES256) {
            let k = match &self.config.master {
                Some(m) => p256::SecretKey::from_slice(&wrap(m, b"seed", 1, &nonce, &rp_hash))
                    .map_err(|_| 0x7fu8)?,
                None => pin::random_secret().expect("random"),
            };
            let mut cose = pin::cose_p256(&k.public_key());
            if let Value::Map(m) = &mut cose {
                for (key, v) in m.iter_mut() {
                    if *key == Value::Int(3) {
                        *v = Value::Int(COSE_ES256);
                    }
                }
            }
            (COSE_ES256, Secret::P256(SigningKey::from(k)), cose)
        } else {
            return Err(0x26);
        };
        let id = match &self.config.master {
            Some(m) => {
                let a = u8::from(alg == COSE_ES256);
                let mut id = vec![a];
                id.extend(nonce);
                id.extend(&wrap(m, b"id", a, &nonce, &rp_hash)[..16]);
                id
            }
            None => {
                let mut id = vec![0u8; 48];
                getrandom::fill(&mut id).expect("random");
                id
            }
        };
        self.counter += 1;
        let mut auth = rp_hash.to_vec();
        auth.push(0x41 | if uv { 0x04 } else { 0 });
        auth.extend(self.counter.to_be_bytes());
        auth.extend([0u8; 16]);
        auth.extend(u16::try_from(id.len()).expect("small").to_be_bytes());
        auth.extend(&id);
        auth.extend(cose.encode());
        self.credentials.push(Credential {
            id,
            rp_hash,
            secret,
        });
        Ok(Answer::AfterTouch(int_map(vec![
            (1, Value::Text("none".into())),
            (2, Value::Bytes(auth)),
            (3, Value::Map(vec![])),
        ])))
    }

    fn get_assertion(&mut self, p: &Value) -> Result<Answer, u8> {
        let rp = p.get(1).and_then(Value::as_text).ok_or(0x14u8)?.to_owned();
        let cdh = p.get(2).and_then(Value::as_bytes).ok_or(0x14u8)?.to_vec();
        let rp_hash: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
        let allowed: Vec<Vec<u8>> = p
            .get(3)
            .and_then(Value::as_array)
            .ok_or(0x14u8)?
            .iter()
            .filter_map(|c| {
                c.get_text("id")
                    .and_then(Value::as_bytes)
                    .map(<[u8]>::to_vec)
            })
            .collect();
        let up = p
            .get(5)
            .and_then(|o| o.get_text("up"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let uv = self.check_pin_auth(p, 6, &cdh, 2, &rp)?;
        if let Some(m) = self.config.master {
            for id in &allowed {
                if !self.credentials.iter().any(|c| &c.id == id)
                    && let Some(c) = unwrap(&m, id, rp_hash)
                {
                    self.credentials.push(c);
                }
            }
        }
        let i = self
            .credentials
            .iter()
            .position(|c| c.rp_hash == rp_hash && allowed.contains(&c.id))
            .ok_or(0x2eu8)?;
        self.counter += 1;
        let mut auth = rp_hash.to_vec();
        auth.push(u8::from(up) | if uv { 0x04 } else { 0 });
        auth.extend(self.counter.to_be_bytes());
        let signed = [&auth[..], &cdh].concat();
        let c = &self.credentials[i];
        let sig = match &c.secret {
            Secret::Ed25519(kp) => {
                use signature::Signer as _;
                let k = ssh_key::PrivateKey::from(kp.clone());
                let s: ssh_key::Signature = k.try_sign(&signed).map_err(|_| 0x7fu8)?;
                s.as_bytes().to_vec()
            }
            Secret::P256(k) => {
                use signature::Signer as _;
                let s: p256::ecdsa::Signature = k.sign(&signed);
                s.to_der().as_bytes().to_vec()
            }
        };
        let answer = int_map(vec![
            (
                1,
                text_map(vec![
                    ("id", Value::Bytes(c.id.clone())),
                    ("type", Value::Text("public-key".into())),
                ]),
            ),
            (2, Value::Bytes(auth)),
            (3, Value::Bytes(sig)),
        ]);
        self.log.assertions += 1;
        Ok(if up {
            Answer::AfterTouch(answer)
        } else {
            Answer::Now(answer)
        })
    }
}

/// HMAC-SHA-256 of a wrapped credential's parts under `master`.
fn wrap(master: &[u8; 32], what: &[u8], alg: u8, nonce: &[u8], rp_hash: &[u8; 32]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(master).expect("HMAC takes any key length");
    m.update(what);
    m.update(&[alg]);
    m.update(nonce);
    m.update(rp_hash);
    m.finalize().into_bytes().into()
}

/// The credential a wrapped `id` stands for, if this master made it.
fn unwrap(master: &[u8; 32], id: &[u8], rp_hash: [u8; 32]) -> Option<Credential> {
    let (&a, rest) = id.split_first()?;
    if rest.len() != 32 || a > 1 {
        return None;
    }
    let (nonce, tag) = rest.split_at(16);
    let want = wrap(master, b"id", a, nonce, &rp_hash);
    // Not secret-dependent timing worth guarding in a test key.
    if want[..16] != *tag {
        return None;
    }
    let seed = wrap(master, b"seed", a, nonce, &rp_hash);
    let secret = if a == 0 {
        Secret::Ed25519(Ed25519Keypair::from_seed(&seed))
    } else {
        Secret::P256(SigningKey::from(p256::SecretKey::from_slice(&seed).ok()?))
    };
    Some(Credential {
        id: id.to_vec(),
        rp_hash,
        secret,
    })
}
