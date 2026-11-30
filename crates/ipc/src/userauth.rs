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

/// What a program on a server asks the forwarded agent to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forwarded {
    /// A login to another server, as `user`. OpenSSH 8.9 and later name
    /// that server's host key (`publickey-hostbound`).
    Login {
        user: String,
        host_key: Option<Vec<u8>>,
    },
    /// An `SSHSIG` signature (`ssh-keygen -Y sign`, git's SSH signing) in
    /// this namespace.
    SshSig { namespace: String },
}

/// The signature algorithm `key_type` signs with for `flags`, or why not.
fn algorithm_for(key_type: &[u8], flags: u32, allow_rsa_sha2: bool) -> Result<&[u8], &'static str> {
    match key_type {
        b"ssh-ed25519"
        | b"ecdsa-sha2-nistp256"
        | b"ecdsa-sha2-nistp384"
        | b"ecdsa-sha2-nistp521"
        | b"sk-ssh-ed25519@openssh.com"
        | b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            if flags != 0 {
                return Err("signature flags on a key that has none");
            }
            Ok(key_type)
        }
        b"ssh-rsa" => {
            if !allow_rsa_sha2 {
                return Err("RSA keys are not allowed for this session");
            }
            match flags {
                RSA_SHA2_256 => Ok(b"rsa-sha2-256"),
                RSA_SHA2_512 => Ok(b"rsa-sha2-512"),
                // SHA-1 (no flag) is never signed.
                _ => Err("RSA without SHA-2"),
            }
        }
        _ => Err("unsupported key type"),
    }
}

/// The longest session id a forwarded login may carry (SHA-512).
const MAX_SESSION_ID: usize = 64;

/// The `SSHSIG` magic preamble.
const SSHSIG: &[u8] = b"SSHSIG";

/// Checks what a program on the server asks the forwarded agent to sign
/// with the key `blob`: a complete public key login request naming this
/// key (for any user, to any server), or an `SSHSIG` blob with a
/// namespace and a SHA-2 hash. Anything else is refused, so the forwarded
/// agent is no general signing oracle. RSA needs `allow_rsa_sha2` and a
/// SHA-2 flag that fits the algorithm.
///
/// # Errors
/// Why the request is refused.
pub fn check_forwarded(
    blob: &[u8],
    data: &[u8],
    flags: u32,
    allow_rsa_sha2: bool,
) -> Result<Forwarded, &'static str> {
    let mut b = blob;
    let key_type = string(&mut b).ok_or("malformed key")?;
    let expected_alg = algorithm_for(key_type, flags, allow_rsa_sha2)?;
    if let Some(mut r) = data.strip_prefix(SSHSIG) {
        let namespace = string(&mut r)
            .and_then(|n| std::str::from_utf8(n).ok())
            .filter(|n| !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_graphic()))
            .ok_or("an SSHSIG blob without a namespace")?;
        string(&mut r).ok_or("truncated")?;
        if !matches!(string(&mut r), Some(b"sha256" | b"sha512")) {
            return Err("an SSHSIG blob with an unknown hash");
        }
        let hash = string(&mut r).ok_or("truncated")?;
        if !matches!(hash.len(), 32 | 64) || !r.is_empty() {
            return Err("a malformed SSHSIG blob");
        }
        return Ok(Forwarded::SshSig {
            namespace: namespace.to_owned(),
        });
    }
    let mut r = data;
    let session_id = string(&mut r).ok_or("neither a login nor an SSHSIG signature")?;
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
        return Err("neither a login nor an SSHSIG signature");
    }
    if byte(&mut r) != Some(USERAUTH_REQUEST) {
        return Err("neither a login nor an SSHSIG signature");
    }
    let user = string(&mut r)
        .and_then(|u| std::str::from_utf8(u).ok())
        .filter(|u| !u.is_empty() && u.len() <= 256 && !u.chars().any(char::is_control))
        .ok_or("a login with a malformed user name")?;
    if string(&mut r) != Some(b"ssh-connection".as_slice()) {
        return Err("a login for another service");
    }
    let hostbound = match string(&mut r) {
        Some(b"publickey") => false,
        Some(b"publickey-hostbound-v00@openssh.com") => true,
        _ => return Err("a login for another service"),
    };
    if byte(&mut r) != Some(1) {
        return Err("not a signed login request");
    }
    if string(&mut r) != Some(expected_alg) {
        return Err("algorithm does not match the key");
    }
    if string(&mut r) != Some(blob) {
        return Err("a login with another key");
    }
    let host_key = if hostbound {
        let k = string(&mut r).ok_or("a host-bound login without a host key")?;
        string(&mut { k }).ok_or("a host-bound login without a host key")?;
        Some(k.to_vec())
    } else {
        None
    };
    if !r.is_empty() {
        return Err("extra data after the login request");
    }
    Ok(Forwarded::Login {
        user: user.to_owned(),
        host_key,
    })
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
    let expected_alg = algorithm_for(key_type, flags, allow_rsa_sha2)?;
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
