// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The check the window makes before it signs anything for a worker: the
//! data must be exactly a public key login request (RFC 4252 §7) for this
//! connection's user, with the offered key and an algorithm that fits it.
//! Here (not in the app) so it can be fuzzed.

/// `SSH_MSG_USERAUTH_REQUEST`.
pub const USERAUTH_REQUEST: u8 = 50;
/// Agent sign flag: RSA with SHA-256.
pub const RSA_SHA2_256: u32 = 2;
/// Agent sign flag: RSA with SHA-512.
pub const RSA_SHA2_512: u32 = 4;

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

fn byte(r: &mut &[u8]) -> Option<u8> {
    let (&b, rest) = r.split_first()?;
    *r = rest;
    Some(b)
}

/// Check that `data` may be signed with the key `blob`: it must be a
/// complete public key login request for `user` naming this key and an
/// algorithm that fits it and `flags`.
///
/// # Errors
/// Why the request is refused.
pub fn check_sign_request(
    blob: &[u8],
    data: &[u8],
    flags: u32,
    user: &str,
    allow_rsa_sha2: bool,
) -> Result<(), &'static str> {
    let mut b = blob;
    let key_type = string(&mut b).ok_or("malformed key")?;
    let expected_alg: &[u8] = match key_type {
        b"ssh-ed25519"
        | b"ecdsa-sha2-nistp256"
        | b"ecdsa-sha2-nistp384"
        | b"ecdsa-sha2-nistp521" => {
            if flags != 0 {
                return Err("signature flags on a key that has none");
            }
            key_type
        }
        b"ssh-rsa" => {
            if !allow_rsa_sha2 {
                return Err("RSA keys are not allowed for this session");
            }
            match flags {
                RSA_SHA2_256 => b"rsa-sha2-256",
                RSA_SHA2_512 => b"rsa-sha2-512",
                // SHA-1 (no flag) is never signed.
                _ => return Err("RSA without SHA-2"),
            }
        }
        _ => return Err("unsupported key type"),
    };
    let mut r = data;
    let session_id = string(&mut r).ok_or("not a login request")?;
    // SHA-256, SHA-384 or SHA-512 exchange hashes (SHA-1 kex is not offered).
    if !matches!(session_id.len(), 32 | 48 | 64) {
        return Err("not a login request (session id)");
    }
    if byte(&mut r) != Some(USERAUTH_REQUEST) {
        return Err("not a login request");
    }
    if string(&mut r) != Some(user.as_bytes()) {
        return Err("a login for another user");
    }
    if string(&mut r) != Some(b"ssh-connection".as_slice()) {
        return Err("a login for another service");
    }
    if string(&mut r) != Some(b"publickey".as_slice()) {
        return Err("not a public key login");
    }
    if byte(&mut r) != Some(1) {
        return Err("not a signed login request");
    }
    if string(&mut r) != Some(expected_alg) {
        return Err("algorithm does not match the key");
    }
    if string(&mut r) != Some(blob) {
        return Err("a login with another key");
    }
    if !r.is_empty() {
        return Err("extra data after the login request");
    }
    Ok(())
}
