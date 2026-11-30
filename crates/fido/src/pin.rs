// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! PIN/UV auth protocols one and two (CTAP 2.1 §6.5.6, §6.5.7): how a PIN
//! reaches the key encrypted and how a PIN token proves the PIN was
//! given. ECDH on P-256 with a fresh key per exchange, AES-256-CBC and
//! HMAC-SHA-256, all from crates already in FeroShell's tree.

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::elliptic_curve::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{PublicKey, Sec1Point, SecretKey};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{Value, int_map};
use crate::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

/// Which protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    One = 1,
    Two = 2,
}

/// The secret shared with the key for one PIN exchange.
pub struct Shared {
    pub protocol: Protocol,
    /// Protocol one: 32 bytes for both. Two: HMAC key, then AES key.
    secret: Zeroizing<Vec<u8>>,
    /// Our public key, as a COSE key for the key's `keyAgreement`.
    pub platform_key: Value,
}

impl Protocol {
    /// Agree on a shared secret with the key's `keyAgreement` (COSE).
    ///
    /// # Errors
    /// The key's public key is not a valid P-256 point.
    pub fn encapsulate(self, peer: &Value) -> Result<Shared> {
        let x = peer
            .get(-2)
            .and_then(Value::as_bytes)
            .ok_or(Error::Protocol("keyAgreement without x"))?;
        let y = peer
            .get(-3)
            .and_then(Value::as_bytes)
            .ok_or(Error::Protocol("keyAgreement without y"))?;
        if x.len() != 32 || y.len() != 32 || peer.get(1).and_then(Value::as_int) != Some(2) {
            return Err(Error::Protocol("keyAgreement is not a P-256 key"));
        }
        let mut sec1 = vec![4u8];
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);
        let point =
            Sec1Point::from_bytes(&sec1).map_err(|_| Error::Protocol("bad keyAgreement point"))?;
        let peer = Option::<PublicKey>::from(PublicKey::from_sec1_point(&point))
            .ok_or(Error::Protocol("keyAgreement point not on the curve"))?;
        let ours = random_secret()?;
        let z = diffie_hellman(ours.to_nonzero_scalar(), peer.as_affine());
        let z = z.raw_secret_bytes();
        let secret = match self {
            Protocol::One => Sha256::digest(z.as_slice()).to_vec(),
            Protocol::Two => {
                let mut s = hkdf_sha256(&[0; 32], z.as_slice(), b"CTAP2 HMAC key");
                s.extend(hkdf_sha256(&[0; 32], z.as_slice(), b"CTAP2 AES key"));
                s
            }
        };
        Ok(Shared {
            protocol: self,
            secret: Zeroizing::new(secret),
            platform_key: cose_p256(&ours.public_key()),
        })
    }
}

impl Shared {
    fn aes_key(&self) -> &[u8] {
        match self.protocol {
            Protocol::One => &self.secret,
            Protocol::Two => &self.secret[32..],
        }
    }

    fn hmac_key(&self) -> &[u8] {
        &self.secret[..32]
    }

    /// Encrypt (`data` is a whole number of AES blocks).
    #[must_use]
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        encrypt(self.protocol, self.aes_key(), data)
    }

    /// Decrypt what the key encrypted.
    ///
    /// # Errors
    /// Wrong length.
    pub fn decrypt(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(self.protocol, self.aes_key(), data)
    }

    /// `authenticate` with the shared secret's HMAC key.
    #[must_use]
    pub fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        authenticate(self.protocol, self.hmac_key(), msg)
    }
}

/// A new random P-256 secret key.
pub(crate) fn random_secret() -> Result<SecretKey> {
    loop {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut b[..]).map_err(|_| Error::Protocol("no random numbers"))?;
        // Only zero and values past the order fail, about 2^-32 of the time.
        if let Ok(k) = SecretKey::from_slice(&b[..]) {
            return Ok(k);
        }
    }
}

/// `encrypt(key, data)` of the protocol.
#[must_use]
pub fn encrypt(protocol: Protocol, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    if protocol == Protocol::Two {
        // A failing random source would only make the IV predictable, which
        // protocol two still tolerates far better than leaking the PIN; but
        // fail loudly rather than quietly in tests and use.
        getrandom::fill(&mut iv).expect("OS random number generator");
    }
    let Ok(enc) = cbc::Encryptor::<Aes256>::new_from_slices(key, &iv) else {
        return Vec::new();
    };
    let ct = enc.encrypt_padded_vec::<NoPadding>(data);
    match protocol {
        Protocol::One => ct,
        Protocol::Two => [&iv[..], &ct].concat(),
    }
}

/// `decrypt(key, data)` of the protocol.
///
/// # Errors
/// Not a whole number of blocks (after the IV, for protocol two).
pub fn decrypt(protocol: Protocol, key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (iv, ct) = match protocol {
        Protocol::One => ([0u8; 16], data),
        Protocol::Two => {
            if data.len() < 16 {
                return Err(Error::Protocol("encrypted data without an IV"));
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&data[..16]);
            (iv, &data[16..])
        }
    };
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(Error::Protocol("encrypted data is not whole blocks"));
    }
    let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
        .map_err(|_| Error::Protocol("bad AES key"))?;
    dec.decrypt_padded_vec::<NoPadding>(ct)
        .map(Zeroizing::new)
        .map_err(|_| Error::Protocol("cannot decrypt"))
}

/// `authenticate(key, msg)`: HMAC-SHA-256, cut to 16 bytes in protocol
/// one.
#[must_use]
pub fn authenticate(protocol: Protocol, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return Vec::new();
    };
    mac.update(msg);
    let out = mac.finalize().into_bytes().to_vec();
    match protocol {
        Protocol::One => out[..16].to_vec(),
        Protocol::Two => out,
    }
}

/// HKDF-SHA-256 (RFC 5869) for 32 bytes of output.
#[must_use]
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Vec<u8> {
    let prk = {
        let mut m = HmacSha256::new_from_slice(salt).expect("HMAC takes any key length");
        m.update(ikm);
        m.finalize().into_bytes()
    };
    let mut m = HmacSha256::new_from_slice(&prk).expect("HMAC takes any key length");
    m.update(info);
    m.update(&[1]);
    m.finalize().into_bytes().to_vec()
}

/// A P-256 public key as a COSE key for ECDH (alg -25).
#[must_use]
pub fn cose_p256(key: &PublicKey) -> Value {
    let p = key.to_sec1_point(false);
    let b = p.as_bytes();
    int_map(vec![
        (1, Value::Int(2)),
        (3, Value::Int(-25)),
        (-1, Value::Int(1)),
        (-2, Value::Bytes(b[1..33].to_vec())),
        (-3, Value::Bytes(b[33..65].to_vec())),
    ])
}

/// The first 16 bytes of SHA-256 of the PIN, as `pinHashEnc` wants it.
#[must_use]
pub fn pin_hash(pin: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Sha256::digest(pin.as_bytes())[..16].to_vec())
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

    /// RFC 5869 test case 1, first 32 bytes of the output.
    #[test]
    fn hkdf_known_answer() {
        let okm = hkdf_sha256(
            &h("000102030405060708090a0b0c"),
            &h("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            &h("f0f1f2f3f4f5f6f7f8f9"),
        );
        assert_eq!(
            okm,
            h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
    }

    /// RFC 4231 test case 2 (HMAC-SHA-256).
    #[test]
    fn hmac_known_answer() {
        let full = authenticate(Protocol::Two, b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            full,
            h("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            authenticate(Protocol::One, b"Jefe", b"what do ya want for nothing?"),
            full[..16]
        );
    }

    /// NIST SP 800-38A F.2.5 (CBC-AES256), first block.
    #[test]
    fn aes_cbc_known_answer() {
        let key = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = h("000102030405060708090a0b0c0d0e0f");
        let pt = h("6bc1bee22e409f96e93d7e117393172a");
        let ct = h("f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        // Protocol two carries the IV in front.
        let data = [&iv[..], &ct].concat();
        assert_eq!(&decrypt(Protocol::Two, &key, &data).unwrap()[..], &pt[..]);
        // Protocol one: IV zero, nothing in front; round trip.
        let c1 = encrypt(Protocol::One, &key, &pt);
        assert_eq!(c1.len(), 16);
        assert_eq!(&decrypt(Protocol::One, &key, &c1).unwrap()[..], &pt[..]);
        let c2 = encrypt(Protocol::Two, &key, &pt);
        assert_eq!(c2.len(), 32);
        assert_eq!(&decrypt(Protocol::Two, &key, &c2).unwrap()[..], &pt[..]);
        assert!(decrypt(Protocol::Two, &key, &iv).is_err());
        assert!(decrypt(Protocol::One, &key, &pt[..15]).is_err());
    }

    #[test]
    fn both_sides_agree() {
        for proto in [Protocol::One, Protocol::Two] {
            // The key's side, played by a second ephemeral key.
            let device = random_secret().unwrap();
            let ours = proto.encapsulate(&cose_p256(&device.public_key())).unwrap();
            let x = ours.platform_key.get(-2).unwrap().as_bytes().unwrap();
            let y = ours.platform_key.get(-3).unwrap().as_bytes().unwrap();
            let point = Sec1Point::from_bytes(&[&[4u8][..], x, y].concat()).unwrap();
            let platform = Option::<PublicKey>::from(PublicKey::from_sec1_point(&point)).unwrap();
            let z = diffie_hellman(device.to_nonzero_scalar(), platform.as_affine());
            let theirs = proto.encapsulate_with_z(z.raw_secret_bytes().as_slice());
            let msg = ours.encrypt(&[7u8; 16]);
            assert_eq!(&theirs.decrypt(&msg).unwrap()[..], &[7u8; 16]);
            assert_eq!(ours.authenticate(b"x"), theirs.authenticate(b"x"));
        }
    }

    impl Protocol {
        fn encapsulate_with_z(self, z: &[u8]) -> Shared {
            let secret = match self {
                Protocol::One => Sha256::digest(z).to_vec(),
                Protocol::Two => {
                    let mut s = hkdf_sha256(&[0; 32], z, b"CTAP2 HMAC key");
                    s.extend(hkdf_sha256(&[0; 32], z, b"CTAP2 AES key"));
                    s
                }
            };
            Shared {
                protocol: self,
                secret: Zeroizing::new(secret),
                platform_key: Value::Null,
            }
        }
    }

    #[test]
    fn bad_peer_keys_are_refused() {
        let mut k = cose_p256(&random_secret().unwrap().public_key());
        if let Value::Map(m) = &mut k {
            for (key, v) in m.iter_mut() {
                if *key == Value::Int(-3) {
                    *v = Value::Bytes(vec![1; 32]);
                }
            }
        }
        assert!(Protocol::Two.encapsulate(&k).is_err());
        assert!(Protocol::Two.encapsulate(&Value::Null).is_err());
    }
}
