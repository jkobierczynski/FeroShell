// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! FIDO keys as OpenSSH uses them (`PROTOCOL.u2f` in OpenSSH): making a
//! new `sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`
//! key (as `ssh-keygen -t ed25519-sk`), and signing with one.
//!
//! The private key file only holds the credential id ("key handle") and
//! flags; the private key never leaves the security key. A signature is
//! the authenticator's signature over SHA-256 of the application, the
//! flags, the counter and SHA-256 of the data, with flags and counter
//! appended, which ssh-key encodes and checks.

use sha2::{Digest as _, Sha256};
use ssh_key::private::{self, KeypairData};
use ssh_key::public::{self, EcdsaPublicKey};
use ssh_key::{Algorithm, PrivateKey, Signature};

use crate::ctap2::{self, COSE_EDDSA, COSE_ES256, FLAG_UV, Info, PinToken};
use crate::ctaphid::Device;
use crate::{Error, Prompts, Result};

/// The key flags OpenSSH stores (`sk-api.h`).
pub const USER_PRESENCE_REQUIRED: u8 = 0x01;
pub const USER_VERIFICATION_REQUIRED: u8 = 0x04;
pub const RESIDENT_KEY: u8 = 0x20;

/// The application OpenSSH uses unless told otherwise.
pub const DEFAULT_APPLICATION: &str = "ssh:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// `ed25519-sk`
    Ed25519,
    /// `ecdsa-sk` (P-256)
    EcdsaP256,
}

impl KeyType {
    pub(crate) fn cose(self) -> i64 {
        match self {
            KeyType::Ed25519 => COSE_EDDSA,
            KeyType::EcdsaP256 => COSE_ES256,
        }
    }
}

/// What a new key should be.
#[derive(Debug, Clone)]
pub struct Enrollment {
    pub key_type: KeyType,
    /// `ssh:` or `ssh:something`.
    pub application: String,
    /// Shown by some keys; OpenSSH uses `openssh`.
    pub user: String,
    /// Each use needs a touch (OpenSSH's default; off is
    /// `-O no-touch-required`).
    pub touch_required: bool,
    /// Each use needs the PIN (`-O verify-required`).
    pub verify_required: bool,
    pub comment: String,
}

impl Enrollment {
    #[must_use]
    pub fn new(key_type: KeyType) -> Self {
        Self {
            key_type,
            application: DEFAULT_APPLICATION.into(),
            user: "openssh".into(),
            touch_required: true,
            verify_required: false,
            comment: String::new(),
        }
    }
}

/// Make a new key on `dev`. The touch (and PIN, if the key has one) are
/// asked through `prompts`.
///
/// # Errors
/// The key refused or failed; the user cancelled; the key cannot make
/// keys of this type.
pub fn enroll(dev: &mut Device, e: &Enrollment, prompts: &dyn Prompts) -> Result<PrivateKey> {
    check_application(&e.application)?;
    let info = ctap2::get_info(dev)?;
    if let Some(algs) = &info.algorithms
        && !algs.contains(&e.key_type.cose())
    {
        return Err(Error::Unsupported(match e.key_type {
            KeyType::Ed25519 => "this security key cannot make Ed25519 keys; try ECDSA",
            KeyType::EcdsaP256 => "this security key cannot make ECDSA P-256 keys",
        }));
    }
    if e.verify_required && info.client_pin != Some(true) {
        return Err(Error::PinNotSet);
    }
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge).map_err(|_| Error::Protocol("no random numbers"))?;
    let client_data_hash: [u8; 32] = Sha256::digest(challenge).into();
    let mut token = if info.client_pin == Some(true) {
        Some(pin_token(
            dev,
            &info,
            ctap2::PERMISSION_MAKE_CREDENTIAL,
            &e.application,
            prompts,
        )?)
    } else {
        None
    };
    let cred = loop {
        match ctap2::make_credential(
            dev,
            &e.application,
            &e.user,
            e.key_type.cose(),
            &client_data_hash,
            token.as_ref(),
            prompts,
        ) {
            Err(Error::Ctap(0x36)) if token.is_none() => {
                token = Some(pin_token(
                    dev,
                    &info,
                    ctap2::PERMISSION_MAKE_CREDENTIAL,
                    &e.application,
                    prompts,
                )?);
            }
            r => break r?,
        }
    };
    key_from_credential(e, cred)
}

/// The key file for a credential the security key made for `e`.
pub(crate) fn key_from_credential(e: &Enrollment, cred: ctap2::Credential) -> Result<PrivateKey> {
    let mut flags = 0;
    if e.touch_required {
        flags |= USER_PRESENCE_REQUIRED;
    }
    if e.verify_required {
        flags |= USER_VERIFICATION_REQUIRED;
    }
    let keypair = match e.key_type {
        KeyType::Ed25519 => {
            let pk: [u8; 32] = cred
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Protocol("bad Ed25519 key"))?;
            KeypairData::SkEd25519(private::SkEd25519::new(
                public::SkEd25519::new(public::Ed25519PublicKey(pk), e.application.clone()),
                flags,
                cred.id,
            )?)
        }
        KeyType::EcdsaP256 => {
            let EcdsaPublicKey::NistP256(point) =
                EcdsaPublicKey::from_sec1_bytes(&cred.public_key)?
            else {
                return Err(Error::Protocol("bad P-256 key"));
            };
            KeypairData::SkEcdsaSha2NistP256(private::SkEcdsaSha2NistP256::new(
                public::SkEcdsaSha2NistP256::new(point, e.application.clone()),
                flags,
                cred.id,
            )?)
        }
    };
    Ok(PrivateKey::new(keypair, e.comment.clone())?)
}

/// An SSH application string: `ssh:` and at most 64 bytes.
pub(crate) fn check_application(application: &str) -> Result<()> {
    if !application.starts_with("ssh:") || application.len() > 64 {
        return Err(Error::Protocol("the application must start with ssh:"));
    }
    Ok(())
}

/// What a key file holds: application, credential id, flags.
pub(crate) struct SkParts<'a> {
    pub(crate) application: &'a str,
    pub(crate) key_handle: &'a [u8],
    pub(crate) flags: u8,
    algorithm: Algorithm,
}

pub(crate) fn parts(key: &PrivateKey) -> Result<SkParts<'_>> {
    match key.key_data() {
        KeypairData::SkEd25519(k) => Ok(SkParts {
            application: k.public().application(),
            key_handle: k.key_handle(),
            flags: k.flags(),
            algorithm: Algorithm::SkEd25519,
        }),
        KeypairData::SkEcdsaSha2NistP256(k) => Ok(SkParts {
            application: k.public().application(),
            key_handle: k.key_handle(),
            flags: k.flags(),
            algorithm: Algorithm::SkEcdsaSha2NistP256,
        }),
        _ => Err(Error::Protocol("not a security key")),
    }
}

/// Is `key` a FIDO security key (`sk-…`)?
#[must_use]
pub fn is_security_key(key: &PrivateKey) -> bool {
    parts(key).is_ok()
}

/// The key wants the PIN for every use (`verify-required`).
#[must_use]
pub fn needs_pin(key: &PrivateKey) -> bool {
    parts(key).is_ok_and(|p| p.flags & USER_VERIFICATION_REQUIRED != 0)
}

/// Does `dev` hold `key`? Asks without a touch where the key allows it;
/// `None` when the key cannot tell without one.
pub fn holds(dev: &mut Device, key: &PrivateKey) -> Option<bool> {
    let p = parts(key).ok()?;
    let probe = [0u8; 32];
    match ctap2::get_assertion(
        dev,
        p.application,
        p.key_handle,
        &probe,
        false,
        None,
        &crate::NoPrompts,
    ) {
        Ok(_) => Some(true),
        Err(Error::Ctap(0x2e)) => Some(false),
        Err(_) => None,
    }
}

/// Sign `data` with `key` on `dev`.
///
/// # Errors
/// Not this security key (`Error::WrongKey`), the user cancelled, the PIN
/// was wrong too often, or the key failed. The signature is checked
/// against the public key before it is returned.
pub fn sign(
    dev: &mut Device,
    key: &PrivateKey,
    data: &[u8],
    prompts: &dyn Prompts,
) -> Result<Signature> {
    let p = parts(key)?;
    let client_data_hash: [u8; 32] = Sha256::digest(data).into();
    let presence = p.flags & USER_PRESENCE_REQUIRED != 0;
    let verify = p.flags & USER_VERIFICATION_REQUIRED != 0;
    let mut info: Option<Info> = None;
    let mut token = None;
    if verify {
        let i = ctap2::get_info(dev)?;
        token = Some(pin_token(
            dev,
            &i,
            ctap2::PERMISSION_GET_ASSERTION,
            p.application,
            prompts,
        )?);
        info = Some(i);
    }
    let a = loop {
        match ctap2::get_assertion(
            dev,
            p.application,
            p.key_handle,
            &client_data_hash,
            presence,
            token.as_ref(),
            prompts,
        ) {
            Err(Error::Ctap(0x2e)) => return Err(Error::WrongKey),
            Err(Error::Ctap(0x36)) if token.is_none() => {
                let i = match info.take() {
                    Some(i) => i,
                    None => ctap2::get_info(dev)?,
                };
                token = Some(pin_token(
                    dev,
                    &i,
                    ctap2::PERMISSION_GET_ASSERTION,
                    p.application,
                    prompts,
                )?);
            }
            r => break r?,
        }
    };
    signature_from_assertion(key, data, &a)
}

/// The SSH signature for an assertion over `SHA256(data)` with `key`,
/// checked before it is used.
pub(crate) fn signature_from_assertion(
    key: &PrivateKey,
    data: &[u8],
    a: &ctap2::Assertion,
) -> Result<Signature> {
    let p = parts(key)?;
    if p.flags & USER_VERIFICATION_REQUIRED != 0 && a.flags & FLAG_UV == 0 {
        return Err(Error::Protocol("the key did not verify the PIN"));
    }
    let raw = match p.algorithm {
        Algorithm::SkEd25519 => {
            if a.signature.len() != 64 {
                return Err(Error::Protocol("bad Ed25519 signature"));
            }
            a.signature.clone()
        }
        _ => {
            let sig = p256::ecdsa::Signature::from_der(&a.signature)
                .map_err(|_| Error::Protocol("bad ECDSA signature"))?;
            Signature::try_from(sig)?.as_bytes().to_vec()
        }
    };
    let mut bytes = raw;
    bytes.push(a.flags);
    bytes.extend(a.counter.to_be_bytes());
    let sig = Signature::new(p.algorithm, bytes)?;
    // A key that answered wrongly is caught here, not by the server.
    use signature::Verifier as _;
    key.public_key()
        .key_data()
        .verify(data, &sig)
        .map_err(|_| Error::Protocol("the security key's signature does not verify"))?;
    Ok(sig)
}

/// Ask for the PIN until the key takes it.
fn pin_token(
    dev: &mut Device,
    info: &Info,
    permissions: i64,
    rp_id: &str,
    prompts: &dyn Prompts,
) -> Result<PinToken> {
    let protocol = info
        .pin_protocol()
        .ok_or(Error::Protocol("no PIN protocol in common"))?;
    let mut retries = ctap2::pin_retries(dev, protocol).ok();
    let mut wrong = false;
    // PINs refused here (too short or long) do not cost the key a try,
    // but are not asked for forever either.
    let mut malformed = 0;
    loop {
        if retries == Some(0) {
            return Err(Error::PinBlocked);
        }
        let pin = prompts.pin(retries, wrong).ok_or(Error::Cancelled)?;
        if pin.chars().count() < 4 || pin.len() > 63 {
            malformed += 1;
            if malformed >= 5 {
                return Err(Error::Cancelled);
            }
            wrong = true;
            continue;
        }
        match ctap2::pin_token(dev, info, &pin, permissions, rp_id) {
            Ok(t) => return Ok(t),
            Err(Error::Ctap(0x31)) => {
                wrong = true;
                retries = ctap2::pin_retries(dev, protocol).ok();
            }
            Err(Error::Ctap(0x32)) => return Err(Error::PinBlocked),
            Err(Error::Ctap(0x34)) => return Err(Error::PinAuthBlocked),
            Err(Error::Ctap(0x35)) => return Err(Error::PinNotSet),
            Err(e) => return Err(e),
        }
    }
}
