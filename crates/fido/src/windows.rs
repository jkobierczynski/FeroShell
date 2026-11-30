// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Security keys on Windows, through the system's WebAuthn service
//! (`webauthn.dll`, Windows 10 1903 and later).
//!
//! Windows lets only administrators talk to security keys directly, so
//! FeroShell asks Windows, which shows its own dialogs: the PIN, "touch
//! your security key", and the choice of a phone or tablet over a QR code
//! and Bluetooth. FeroShell's own touch and PIN prompts are not used here.
//!
//! The challenge goes to Windows as the "client data", which Windows
//! hashes with SHA-256. That is exactly the hash OpenSSH's security key
//! signatures cover, so the result is an ordinary `sk-` signature (as
//! OpenSSH for Windows does through libfido2).

// FFI to webauthn.dll and user32.dll: the calls, and reading the buffers
// Windows returns. Each `unsafe` block says why it is sound.
#![allow(unsafe_code)]

use std::ptr;

use ssh_key::{PrivateKey, Signature};
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_1, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETER,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIAL_ATTESTATION, WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CREDENTIALS, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED, WebAuthNAuthenticatorGetAssertion,
    WebAuthNAuthenticatorMakeCredential, WebAuthNFreeAssertion, WebAuthNFreeCredentialAttestation,
    WebAuthNGetErrorName,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows_sys::core::HRESULT;

use crate::ssh::{self, Enrollment};
use crate::{Error, Result, ctap2};

/// How long Windows waits for the user.
const TIMEOUT_MS: u32 = 120_000;

// From winerror.h.
const NTE_EXISTS: HRESULT = 0x8009_000F_u32.cast_signed();
const NTE_NOT_FOUND: HRESULT = 0x8009_0011_u32.cast_signed();
const NTE_INVALID_PARAMETER: HRESULT = 0x8009_0027_u32.cast_signed();
const NTE_NOT_SUPPORTED: HRESULT = 0x8009_0029_u32.cast_signed();
const NTE_DEVICE_NOT_FOUND: HRESULT = 0x8009_0035_u32.cast_signed();
const NTE_USER_CANCELLED: HRESULT = 0x8009_0036_u32.cast_signed();
const HRESULT_ERROR_TIMEOUT: HRESULT = 0x8007_05B4_u32.cast_signed();

/// `s` as a NUL-terminated UTF-16 string.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn len32(b: &[u8]) -> Result<u32> {
    u32::try_from(b.len()).map_err(|_| Error::Protocol("too long for Windows"))
}

/// A copy of `n` bytes at `p` (none for a null pointer).
///
/// # Safety
/// `p` is null or points to `n` readable bytes.
unsafe fn copy(p: *const u8, n: u32) -> Vec<u8> {
    if p.is_null() || n == 0 {
        return Vec::new();
    }
    // SAFETY: the caller promises `n` readable bytes at `p`, which is not null.
    unsafe { std::slice::from_raw_parts(p, n as usize) }.to_vec()
}

fn error(hr: HRESULT) -> Error {
    match hr {
        NTE_USER_CANCELLED => Error::Cancelled,
        NTE_NOT_FOUND => Error::WrongKey,
        NTE_DEVICE_NOT_FOUND => Error::NoDevice,
        HRESULT_ERROR_TIMEOUT => Error::Timeout,
        NTE_NOT_SUPPORTED => Error::Unsupported(
            "Windows or the security key cannot do this (Ed25519 needs a recent \
             Windows and key; try ECDSA)",
        ),
        NTE_EXISTS => Error::Protocol("the security key already holds such a credential"),
        NTE_INVALID_PARAMETER => Error::Protocol("Windows refused the request as invalid"),
        hr => {
            // SAFETY: WebAuthNGetErrorName takes any HRESULT and returns a
            // static NUL-terminated string (or null).
            let name = unsafe { WebAuthNGetErrorName(hr) };
            let mut text = String::new();
            if !name.is_null() {
                let mut n = 0;
                // SAFETY: `name` is a NUL-terminated UTF-16 string; we read
                // up to its NUL, and at most 200 characters.
                while n < 200 && unsafe { *name.add(n) } != 0 {
                    n += 1;
                }
                // SAFETY: the `n` characters before the NUL are readable.
                text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, n) });
            }
            Error::Platform(format!(
                "Windows security key service: {text} (0x{:08x})",
                hr.cast_unsigned()
            ))
        }
    }
}

/// Frees what WebAuthNAuthenticatorGetAssertion returned.
struct Assertion(*mut WEBAUTHN_ASSERTION);

impl Drop for Assertion {
    fn drop(&mut self) {
        // SAFETY: the pointer came from WebAuthNAuthenticatorGetAssertion
        // and is freed once, here.
        unsafe { WebAuthNFreeAssertion(self.0) };
    }
}

/// Frees what WebAuthNAuthenticatorMakeCredential returned.
struct Attestation(*mut WEBAUTHN_CREDENTIAL_ATTESTATION);

impl Drop for Attestation {
    fn drop(&mut self) {
        // SAFETY: the pointer came from WebAuthNAuthenticatorMakeCredential
        // and is freed once, here.
        unsafe { WebAuthNFreeCredentialAttestation(self.0) };
    }
}

/// Sign `data` with the security key (or phone) holding `key`, through
/// Windows. Blocks while Windows' dialog is up.
///
/// # Errors
/// Cancelled, no or the wrong security key, or Windows failed.
pub fn sign(key: &PrivateKey, data: &[u8]) -> Result<Signature> {
    let p = ssh::parts(key)?;
    let rp_id = wide(p.application);
    let mut client_data = data.to_vec();
    let cd = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: len32(&client_data)?,
        pbClientDataJSON: client_data.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut id = p.key_handle.to_vec();
    let mut cred = WEBAUTHN_CREDENTIAL {
        dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
        cbId: len32(&id)?,
        pbId: id.as_mut_ptr(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    };
    let opt = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: 1,
            pCredentials: &raw mut cred,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: if p.flags & ssh::USER_VERIFICATION_REQUIRED != 0 {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        } else {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        },
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_ASSERTION = ptr::null_mut();
    // SAFETY: no arguments; returns a window handle or null, both of which
    // WebAuthn takes (the dialog's parent).
    let hwnd = unsafe { GetForegroundWindow() };
    // SAFETY: `rp_id` is NUL-terminated UTF-16; `cd`, `opt` and what they
    // point to (`client_data`, `cred`, `id`) live until after the call;
    // `out` is a valid place for the result pointer.
    let hr = unsafe {
        WebAuthNAuthenticatorGetAssertion(
            hwnd,
            rp_id.as_ptr(),
            &raw const cd,
            &raw const opt,
            &raw mut out,
        )
    };
    if hr != 0 {
        return Err(error(hr));
    }
    if out.is_null() {
        return Err(Error::Protocol("Windows returned no assertion"));
    }
    let a = Assertion(out);
    // SAFETY: Windows returned success and a non-null assertion, valid
    // until it is freed (when `a` drops, after these copies).
    let (auth_data, signature, cred_id) = unsafe {
        let w = &*a.0;
        (
            copy(w.pbAuthenticatorData, w.cbAuthenticatorData),
            copy(w.pbSignature, w.cbSignature),
            copy(w.Credential.pbId, w.Credential.cbId),
        )
    };
    drop(a);
    if !cred_id.is_empty() && cred_id != p.key_handle {
        return Err(Error::Protocol("the key signed with another credential"));
    }
    let assertion = ctap2::assertion(&auth_data, &signature, p.application)?;
    ssh::signature_from_assertion(key, data, &assertion)
}

/// Make a new key through Windows (a security key, or a phone or tablet).
///
/// # Errors
/// Cancelled, or Windows or the security key refused.
pub fn enroll(e: &Enrollment) -> Result<PrivateKey> {
    ssh::check_application(&e.application)?;
    let rp_id = wide(&e.application);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: rp_id.as_ptr(),
        pwszName: rp_id.as_ptr(),
        pwszIcon: ptr::null(),
    };
    // OpenSSH's user id: 32 zero bytes.
    let mut user_id = [0u8; 32];
    let user_name = wide(&e.user);
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: 32,
        pbId: user_id.as_mut_ptr(),
        pwszName: user_name.as_ptr(),
        pwszIcon: ptr::null(),
        pwszDisplayName: user_name.as_ptr(),
    };
    let mut param = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: i32::try_from(e.key_type.cose()).map_err(|_| Error::Protocol("bad algorithm"))?,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &raw mut param,
    };
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge).map_err(|_| Error::Protocol("no random numbers"))?;
    let cd = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: 32,
        pbClientDataJSON: challenge.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let opt = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_1,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        // A security key, or a phone or tablet; not Windows Hello on this PC.
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: if e.verify_required {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        } else {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        },
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = ptr::null_mut();
    // SAFETY: as in `sign`.
    let hwnd = unsafe { GetForegroundWindow() };
    // SAFETY: every pointer argument points to a live value above (and the
    // strings and buffers they point to live until after the call); `out`
    // is a valid place for the result pointer.
    let hr = unsafe {
        WebAuthNAuthenticatorMakeCredential(
            hwnd,
            &raw const rp,
            &raw const user,
            &raw const params,
            &raw const cd,
            &raw const opt,
            &raw mut out,
        )
    };
    if hr != 0 {
        return Err(error(hr));
    }
    if out.is_null() {
        return Err(Error::Protocol("Windows returned no credential"));
    }
    let att = Attestation(out);
    // SAFETY: Windows returned success and a non-null attestation, valid
    // until it is freed (when `att` drops, after this copy).
    let auth_data = unsafe {
        let w = &*att.0;
        copy(w.pbAuthenticatorData, w.cbAuthenticatorData)
    };
    drop(att);
    let cred = ctap2::parse_attested(&auth_data, &e.application)?;
    if i64::from(param.lAlg) != cred.alg {
        return Err(Error::Protocol("the security key made another kind of key"));
    }
    ssh::key_from_credential(e, cred)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_nul_terminated_utf16() {
        assert_eq!(wide("ssh:"), [0x73, 0x73, 0x68, 0x3a, 0]);
    }

    #[test]
    fn cancel_and_wrong_key_are_told_apart() {
        assert!(matches!(error(NTE_USER_CANCELLED), Error::Cancelled));
        assert!(matches!(error(NTE_NOT_FOUND), Error::WrongKey));
        assert!(matches!(error(HRESULT_ERROR_TIMEOUT), Error::Timeout));
    }
}
