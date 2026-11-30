// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The CTAP2 commands SSH needs (CTAP 2.1 §6): getInfo, makeCredential,
//! getAssertion and clientPIN (retries, key agreement, PIN token).

use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{self, Value, int_map, text_map};
use crate::ctaphid::Device;
use crate::pin::{self, Protocol};
use crate::{Error, Prompts, Result};

pub(crate) const MAKE_CREDENTIAL: u8 = 0x01;
pub(crate) const GET_ASSERTION: u8 = 0x02;
pub(crate) const GET_INFO: u8 = 0x04;
pub(crate) const CLIENT_PIN: u8 = 0x06;

pub(crate) const PIN_GET_RETRIES: i64 = 1;
pub(crate) const PIN_GET_KEY_AGREEMENT: i64 = 2;
pub(crate) const PIN_GET_TOKEN: i64 = 5;
pub(crate) const PIN_GET_TOKEN_WITH_PERMISSIONS: i64 = 9;

/// Permissions for a PIN token (CTAP 2.1 §6.5.5.7).
pub const PERMISSION_MAKE_CREDENTIAL: i64 = 0x01;
pub const PERMISSION_GET_ASSERTION: i64 = 0x02;

pub const COSE_ES256: i64 = -7;
pub const COSE_EDDSA: i64 = -8;

/// Authenticator data flags.
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// What the key says about itself.
#[derive(Debug, Clone, Default)]
pub struct Info {
    pub versions: Vec<String>,
    /// A PIN is set (`Some(true)`), can be set (`Some(false)`), or the key
    /// has no PINs (`None`).
    pub client_pin: Option<bool>,
    /// Supports `getPinUvAuthTokenUsingPinWithPermissions`.
    pub pin_uv_auth_token: bool,
    pub pin_protocols: Vec<i64>,
    /// COSE algorithms, if the key lists them (CTAP 2.1).
    pub algorithms: Option<Vec<i64>>,
}

impl Info {
    /// The PIN protocol to use: two if offered, else one.
    #[must_use]
    pub fn pin_protocol(&self) -> Option<Protocol> {
        if self.pin_protocols.contains(&2) {
            Some(Protocol::Two)
        } else if self.pin_protocols.contains(&1) || self.pin_protocols.is_empty() {
            // CTAP 2.0 keys may leave the list out; they all speak one.
            Some(Protocol::One)
        } else {
            None
        }
    }
}

/// authenticatorGetInfo.
///
/// # Errors
/// The key failed or answered wrongly.
pub fn get_info(dev: &mut Device) -> Result<Info> {
    let r = dev.cbor(GET_INFO, None, &crate::NoPrompts)?;
    parse_info(&cbor::decode_all(&r)?)
}

#[doc(hidden)]
pub fn parse_info(v: &Value) -> Result<Info> {
    let versions = v
        .get(1)
        .and_then(Value::as_array)
        .ok_or(Error::Protocol("getInfo without versions"))?
        .iter()
        .filter_map(|x| x.as_text().map(str::to_owned))
        .collect();
    let options = v.get(4);
    let opt = |name: &str| {
        options
            .and_then(|o| o.get_text(name))
            .and_then(Value::as_bool)
    };
    let pin_protocols = v
        .get(6)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_int).collect())
        .unwrap_or_default();
    let algorithms = v.get(10).and_then(Value::as_array).map(|a| {
        a.iter()
            .filter(|p| p.get_text("type").and_then(Value::as_text) == Some("public-key"))
            .filter_map(|p| p.get_text("alg").and_then(Value::as_int))
            .collect()
    });
    Ok(Info {
        versions,
        client_pin: opt("clientPin"),
        pin_uv_auth_token: opt("pinUvAuthToken") == Some(true),
        pin_protocols,
        algorithms,
    })
}

/// A PIN token and how to use it.
pub struct PinToken {
    pub protocol: Protocol,
    token: Zeroizing<Vec<u8>>,
}

impl PinToken {
    /// `pinUvAuthParam` for `client_data_hash`.
    #[must_use]
    pub fn auth(&self, client_data_hash: &[u8]) -> Vec<u8> {
        pin::authenticate(self.protocol, &self.token, client_data_hash)
    }
}

/// How many PIN tries are left.
///
/// # Errors
/// The key failed.
pub fn pin_retries(dev: &mut Device, protocol: Protocol) -> Result<u32> {
    let p = int_map(vec![
        (1, Value::Int(protocol as i64)),
        (2, Value::Int(PIN_GET_RETRIES)),
    ]);
    let r = cbor::decode_all(&dev.cbor(CLIENT_PIN, Some(&p.encode()), &crate::NoPrompts)?)?;
    r.get(3)
        .and_then(Value::as_int)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::Protocol("getRetries without a count"))
}

/// A PIN token for `permissions` on relying party `rp_id`.
///
/// # Errors
/// [`Error::Ctap`] with `PIN_INVALID` (0x31), `PIN_BLOCKED` (0x32),
/// `PIN_AUTH_BLOCKED` (0x34) and so on.
pub fn pin_token(
    dev: &mut Device,
    info: &Info,
    pin_text: &str,
    permissions: i64,
    rp_id: &str,
) -> Result<PinToken> {
    let protocol = info
        .pin_protocol()
        .ok_or(Error::Protocol("no PIN protocol in common"))?;
    let p = int_map(vec![
        (1, Value::Int(protocol as i64)),
        (2, Value::Int(PIN_GET_KEY_AGREEMENT)),
    ]);
    let r = cbor::decode_all(&dev.cbor(CLIENT_PIN, Some(&p.encode()), &crate::NoPrompts)?)?;
    let peer = r.get(1).ok_or(Error::Protocol("no keyAgreement"))?;
    let shared = protocol.encapsulate(peer)?;
    let pin_hash_enc = shared.encrypt(&pin::pin_hash(pin_text));
    let mut params = vec![
        (1, Value::Int(protocol as i64)),
        (3, shared.platform_key.clone()),
        (6, Value::Bytes(pin_hash_enc)),
    ];
    if info.pin_uv_auth_token {
        params.push((2, Value::Int(PIN_GET_TOKEN_WITH_PERMISSIONS)));
        params.push((9, Value::Int(permissions)));
        params.push((10, Value::Text(rp_id.to_owned())));
    } else {
        params.push((2, Value::Int(PIN_GET_TOKEN)));
    }
    let r = cbor::decode_all(&dev.cbor(
        CLIENT_PIN,
        Some(&int_map(params).encode()),
        &crate::NoPrompts,
    )?)?;
    let enc = r
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("no PIN token"))?;
    let token = shared.decrypt(enc)?;
    if !(token.len() == 16 || token.len() == 32) {
        return Err(Error::Protocol("PIN token of a wrong length"));
    }
    Ok(PinToken { protocol, token })
}

/// A credential the key made.
#[derive(Debug, Clone)]
pub struct Credential {
    pub id: Vec<u8>,
    /// COSE algorithm.
    pub alg: i64,
    /// Ed25519: the 32-byte key. ES256: SEC1 uncompressed (65 bytes).
    pub public_key: Vec<u8>,
    pub flags: u8,
}

/// authenticatorMakeCredential, non-resident, for `rp_id`.
///
/// # Errors
/// The key failed (for example `UNSUPPORTED_ALGORITHM` 0x26, or
/// `PIN_REQUIRED` 0x36 without a token), or answered wrongly.
pub fn make_credential(
    dev: &mut Device,
    rp_id: &str,
    user_name: &str,
    alg: i64,
    client_data_hash: &[u8; 32],
    token: Option<&PinToken>,
    prompts: &dyn Prompts,
) -> Result<Credential> {
    let mut params = vec![
        (1, Value::Bytes(client_data_hash.to_vec())),
        (
            2,
            text_map(vec![
                ("id", Value::Text(rp_id.to_owned())),
                ("name", Value::Text(rp_id.to_owned())),
            ]),
        ),
        (
            3,
            // OpenSSH's user id: 32 zero bytes.
            text_map(vec![
                ("id", Value::Bytes(vec![0; 32])),
                ("name", Value::Text(user_name.to_owned())),
                ("displayName", Value::Text(user_name.to_owned())),
            ]),
        ),
        (
            4,
            Value::Array(vec![text_map(vec![
                ("alg", Value::Int(alg)),
                ("type", Value::Text("public-key".into())),
            ])]),
        ),
    ];
    if let Some(t) = token {
        params.push((8, Value::Bytes(t.auth(client_data_hash))));
        params.push((9, Value::Int(t.protocol as i64)));
    }
    let r =
        cbor::decode_all(&dev.cbor(MAKE_CREDENTIAL, Some(&int_map(params).encode()), prompts)?)?;
    let auth_data = r
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("no authData"))?;
    let cred = parse_attested(auth_data, rp_id)?;
    if cred.alg != alg {
        return Err(Error::Protocol(
            "the key made a credential of another algorithm",
        ));
    }
    Ok(cred)
}

/// Authenticator data with an attested credential.
#[doc(hidden)]
pub fn parse_attested(a: &[u8], rp_id: &str) -> Result<Credential> {
    if a.len() < 37 + 18 {
        return Err(Error::Protocol("authData too short"));
    }
    if a[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(Error::Protocol("authData is for another relying party"));
    }
    let flags = a[32];
    if flags & FLAG_AT == 0 {
        return Err(Error::Protocol("authData without a credential"));
    }
    let id_len = usize::from(u16::from_be_bytes([a[53], a[54]]));
    let rest = &a[55..];
    if id_len == 0 || id_len > 255 || rest.len() < id_len {
        return Err(Error::Protocol("bad credential id length"));
    }
    let (id, rest) = rest.split_at(id_len);
    let (key, rest) = cbor::decode(rest)?;
    if flags & FLAG_ED == 0 && !rest.is_empty() {
        return Err(Error::Protocol("bytes after the credential"));
    }
    let (alg, public_key) = cose_public_key(&key)?;
    Ok(Credential {
        id: id.to_vec(),
        alg,
        public_key,
        flags,
    })
}

/// A COSE public key: (algorithm, key bytes as SSH wants them).
fn cose_public_key(k: &Value) -> Result<(i64, Vec<u8>)> {
    let kty = k.get(1).and_then(Value::as_int);
    let alg = k.get(3).and_then(Value::as_int);
    let crv = k.get(-1).and_then(Value::as_int);
    let x = k.get(-2).and_then(Value::as_bytes);
    match (kty, alg, crv, x) {
        // OKP, EdDSA, Ed25519
        (Some(1), Some(COSE_EDDSA), Some(6), Some(x)) if x.len() == 32 => {
            Ok((COSE_EDDSA, x.to_vec()))
        }
        // EC2, ES256, P-256
        (Some(2), Some(COSE_ES256), Some(1), Some(x)) if x.len() == 32 => {
            let y = k
                .get(-3)
                .and_then(Value::as_bytes)
                .filter(|y| y.len() == 32)
                .ok_or(Error::Protocol("EC2 key without y"))?;
            Ok((COSE_ES256, [&[4u8][..], x, y].concat()))
        }
        _ => Err(Error::Protocol("a public key type SSH cannot use")),
    }
}

/// What getAssertion returned.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub flags: u8,
    pub counter: u32,
    /// The signature as the key made it (DER for ES256).
    pub signature: Vec<u8>,
}

/// authenticatorGetAssertion with one allowed credential.
///
/// # Errors
/// The key failed (`NO_CREDENTIALS` 0x2E if the credential is not this
/// key's), or answered wrongly.
#[allow(clippy::too_many_arguments)]
pub fn get_assertion(
    dev: &mut Device,
    rp_id: &str,
    credential_id: &[u8],
    client_data_hash: &[u8; 32],
    user_presence: bool,
    token: Option<&PinToken>,
    prompts: &dyn Prompts,
) -> Result<Assertion> {
    let mut params = vec![
        (1, Value::Text(rp_id.to_owned())),
        (2, Value::Bytes(client_data_hash.to_vec())),
        (
            3,
            Value::Array(vec![text_map(vec![
                ("id", Value::Bytes(credential_id.to_vec())),
                ("type", Value::Text("public-key".into())),
            ])]),
        ),
    ];
    if !user_presence {
        params.push((5, text_map(vec![("up", Value::Bool(false))])));
    }
    if let Some(t) = token {
        params.push((6, Value::Bytes(t.auth(client_data_hash))));
        params.push((7, Value::Int(t.protocol as i64)));
    }
    let r =
        cbor::decode_all(&dev.cbor(GET_ASSERTION, Some(&int_map(params).encode()), prompts)?)?;
    if let Some(id) = r
        .get(1)
        .and_then(|c| c.get_text("id"))
        .and_then(Value::as_bytes)
        && id != credential_id
    {
        return Err(Error::Protocol("the key signed with another credential"));
    }
    let auth_data = r
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("no authData"))?;
    let signature = r
        .get(3)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("no signature"))?;
    assertion(auth_data, signature, rp_id)
}

/// An assertion's authenticator data (rpIdHash, flags, counter) and
/// signature, checked for `rp_id`.
///
/// # Errors
/// Extensions or a wrong length (SSH signs exactly those 37 bytes), or
/// another relying party.
pub fn assertion(auth_data: &[u8], signature: &[u8], rp_id: &str) -> Result<Assertion> {
    if auth_data.len() != 37 {
        return Err(Error::Protocol(
            "authData with extensions or of a wrong length",
        ));
    }
    if auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(Error::Protocol("authData is for another relying party"));
    }
    Ok(Assertion {
        flags: auth_data[32],
        counter: u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]),
        signature: signature.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The getInfo example of CTAP 2.1 §6.4 (versions, extensions, aaguid,
    /// options, maxMsgSize, pinUvAuthProtocols).
    #[test]
    fn get_info_example_from_the_spec() {
        let bytes = h(concat!(
            "a60182665532465f5632684649444f5f325f30",
            "0282637576696b686d61632d736563726574",
            "0350f8a011f38c0a4d15800617111f9edc7d",
            "04a462726bf5627570f564706c6174f469636c69656e7450696ef4",
            "051904b0",
            "068101"
        ));
        let info = parse_info(&cbor::decode_all(&bytes).unwrap()).unwrap();
        assert_eq!(info.versions, ["U2F_V2", "FIDO_2_0"]);
        assert_eq!(info.client_pin, Some(false));
        assert!(!info.pin_uv_auth_token);
        assert_eq!(info.pin_protocol(), Some(Protocol::One));
        assert_eq!(info.algorithms, None);
    }

    #[test]
    fn attested_credentials_are_checked() {
        let rp = Sha256::digest(b"ssh:").to_vec();
        let key = int_map(vec![
            (1, Value::Int(1)),
            (3, Value::Int(COSE_EDDSA)),
            (-1, Value::Int(6)),
            (-2, Value::Bytes(vec![9; 32])),
        ])
        .encode();
        let make = |rp: &[u8], flags: u8, id_len: u16, key: &[u8]| {
            let mut a = rp.to_vec();
            a.push(flags);
            a.extend(5u32.to_be_bytes());
            a.extend([0u8; 16]);
            a.extend(id_len.to_be_bytes());
            a.extend(vec![0xaa; 40]);
            a.extend_from_slice(key);
            a
        };
        let c = parse_attested(&make(&rp, 0x41, 40, &key), "ssh:").unwrap();
        assert_eq!(
            (c.alg, c.id.len(), c.public_key),
            (COSE_EDDSA, 40, vec![9; 32])
        );
        // Another relying party, no AT flag, an id past the end, trailing
        // bytes, a key SSH cannot use.
        assert!(parse_attested(&make(&[0; 32], 0x41, 40, &key), "ssh:").is_err());
        assert!(parse_attested(&make(&rp, 0x01, 40, &key), "ssh:").is_err());
        assert!(parse_attested(&make(&rp, 0x41, 4000, &key), "ssh:").is_err());
        assert!(parse_attested(&[make(&rp, 0x41, 40, &key), vec![0]].concat(), "ssh:").is_err());
        let rsa = int_map(vec![(1, Value::Int(3)), (3, Value::Int(-257))]).encode();
        assert!(parse_attested(&make(&rp, 0x41, 40, &rsa), "ssh:").is_err());
    }
}
