// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The CTAP2 client and the SSH layer against the software security key.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use feroshell_fido::soft::{Config, SoftKey, Touch};
use feroshell_fido::ssh::{self, Enrollment, KeyType};
use feroshell_fido::{Device, Error, Prompts};
use signature::Verifier as _;
use ssh_key::Algorithm;
use zeroize::Zeroizing;

/// A user who types PINs from a list and counts what they were asked.
#[derive(Default)]
struct User {
    pins: Mutex<Vec<&'static str>>,
    asked: AtomicU32,
    told_wrong: AtomicU32,
    touches: AtomicU32,
    cancel: AtomicBool,
}

impl User {
    fn with_pins(pins: &[&'static str]) -> Self {
        Self {
            pins: Mutex::new(pins.iter().rev().copied().collect()),
            ..Self::default()
        }
    }
}

impl Prompts for User {
    fn touch(&self) {
        self.touches.fetch_add(1, Ordering::Relaxed);
    }
    fn pin(&self, _retries: Option<u32>, wrong: bool) -> Option<Zeroizing<String>> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if wrong {
            self.told_wrong.fetch_add(1, Ordering::Relaxed);
        }
        self.pins
            .lock()
            .unwrap()
            .pop()
            .map(|p| Zeroizing::new(p.to_owned()))
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

fn open(key: &SoftKey) -> Device {
    Device::open(key.transport(), "soft key".into()).unwrap()
}

#[test]
fn ed25519_and_ecdsa_keys_are_made_and_sign() {
    for kt in [KeyType::Ed25519, KeyType::EcdsaP256] {
        let key = SoftKey::new(Config::default());
        let mut dev = open(&key);
        let user = User::default();
        let mut e = Enrollment::new(kt);
        e.comment = "me@example".into();
        let k = ssh::enroll(&mut dev, &e, &user).unwrap();
        assert!(ssh::is_security_key(&k));
        assert_eq!(
            k.algorithm(),
            match kt {
                KeyType::Ed25519 => Algorithm::SkEd25519,
                KeyType::EcdsaP256 => Algorithm::SkEcdsaSha2NistP256,
            }
        );
        assert_eq!(
            user.touches.load(Ordering::Relaxed),
            1,
            "enrolling asks for a touch"
        );
        // The key file holds no secret: it round-trips through OpenSSH's
        // format without one.
        let file = k.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let back = ssh_key::PrivateKey::from_openssh(&*file).unwrap();
        assert_eq!(back.public_key(), k.public_key());

        let sig = ssh::sign(&mut dev, &back, b"login data", &user).unwrap();
        assert_eq!(sig.algorithm(), k.algorithm());
        k.public_key()
            .key_data()
            .verify(b"login data", &sig)
            .unwrap();
        assert!(
            k.public_key()
                .key_data()
                .verify(b"other data", &sig)
                .is_err()
        );
        // User present, counter after the enrolment.
        let b = sig.as_bytes();
        assert_eq!(b[b.len() - 5], 0x01);
        assert_eq!(u32::from_be_bytes(b[b.len() - 4..].try_into().unwrap()), 2);
        assert_eq!(user.touches.load(Ordering::Relaxed), 2);
        assert_eq!(user.asked.load(Ordering::Relaxed), 0, "no PIN on this key");
    }
}

#[test]
fn keys_without_ed25519_say_so() {
    let key = SoftKey::new(Config {
        ed25519: false,
        ..Config::default()
    });
    let err = ssh::enroll(
        &mut open(&key),
        &Enrollment::new(KeyType::Ed25519),
        &User::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("try ECDSA"), "{err}");
}

#[test]
fn no_touch_required_keys_sign_without_a_touch() {
    let key = SoftKey::new(Config::default());
    let mut dev = open(&key);
    let mut e = Enrollment::new(KeyType::Ed25519);
    e.touch_required = false;
    let k = ssh::enroll(&mut dev, &e, &User::default()).unwrap();
    let user = User::default();
    let sig = ssh::sign(&mut dev, &k, b"x", &user).unwrap();
    assert_eq!(user.touches.load(Ordering::Relaxed), 0);
    let b = sig.as_bytes();
    assert_eq!(b[b.len() - 5], 0x00);
}

#[test]
fn pins_with_both_protocols() {
    for ctap21 in [true, false] {
        let key = SoftKey::new(Config {
            pin: Some("1234".into()),
            ctap21,
            ..Config::default()
        });
        let mut dev = open(&key);
        // A PIN is set: enrolling needs it; one wrong try first.
        let user = User::with_pins(&["9999", "1234"]);
        let k = ssh::enroll(&mut dev, &Enrollment::new(KeyType::EcdsaP256), &user).unwrap();
        assert_eq!(user.asked.load(Ordering::Relaxed), 2, "ctap21={ctap21}");
        assert_eq!(user.told_wrong.load(Ordering::Relaxed), 1);
        // A plain key signs without the PIN.
        let user = User::default();
        ssh::sign(&mut dev, &k, b"x", &user).unwrap();
        assert_eq!(user.asked.load(Ordering::Relaxed), 0);

        // verify-required: every signature needs it, and says so.
        let mut e = Enrollment::new(KeyType::Ed25519);
        e.verify_required = true;
        let k = ssh::enroll(&mut dev, &e, &User::with_pins(&["1234"])).unwrap();
        assert!(ssh::needs_pin(&k));
        let user = User::with_pins(&["1234"]);
        let sig = ssh::sign(&mut dev, &k, b"y", &user).unwrap();
        let b = sig.as_bytes();
        assert_eq!(b[b.len() - 5], 0x05, "present and verified");
        k.public_key().key_data().verify(b"y", &sig).unwrap();
        // No PIN given: cancelled, nothing signed.
        assert!(matches!(
            ssh::sign(&mut dev, &k, b"y", &User::default()),
            Err(Error::Cancelled)
        ));
    }
}

#[test]
fn verify_required_needs_a_pin_set() {
    let key = SoftKey::new(Config::default());
    let mut e = Enrollment::new(KeyType::Ed25519);
    e.verify_required = true;
    assert!(matches!(
        ssh::enroll(&mut open(&key), &e, &User::default()),
        Err(Error::PinNotSet)
    ));
}

#[test]
fn wrong_pins_block_until_replug() {
    let key = SoftKey::new(Config {
        pin: Some("1234".into()),
        ..Config::default()
    });
    let user = User::with_pins(&["0000", "1111", "2222", "1234"]);
    let r = ssh::enroll(&mut open(&key), &Enrollment::new(KeyType::Ed25519), &user);
    assert!(matches!(r, Err(Error::PinAuthBlocked)), "{r:?}");
    assert_eq!(key.log().pin_tries, 3);
    // Short PINs are not sent to the key at all.
    let key = SoftKey::new(Config {
        pin: Some("1234".into()),
        ..Config::default()
    });
    let user = User::with_pins(&["12", "1234"]);
    ssh::enroll(&mut open(&key), &Enrollment::new(KeyType::Ed25519), &user).unwrap();
    assert_eq!(key.log().pin_tries, 1);
}

#[test]
fn another_keys_credentials_are_refused() {
    let a = SoftKey::new(Config::default());
    let b = SoftKey::new(Config::default());
    let k = ssh::enroll(
        &mut open(&a),
        &Enrollment::new(KeyType::Ed25519),
        &User::default(),
    )
    .unwrap();
    assert!(matches!(
        ssh::sign(&mut open(&b), &k, b"x", &User::default()),
        Err(Error::WrongKey)
    ));
    // With both plugged in, the one holding the key is found without a
    // touch.
    let devs = vec![open(&b), open(&a)];
    let mut d = feroshell_fido::device_for(devs, &k).unwrap();
    assert_eq!(a.log().touches, 1, "only the enrolment's touch");
    ssh::sign(&mut d, &k, b"x", &User::default()).unwrap();
    assert_eq!(a.log().assertions, 2, "the probe and the signature");
    assert_eq!(b.log().assertions, 0);
}

#[test]
fn waiting_for_a_touch_can_be_cancelled() {
    let key = SoftKey::new(Config::default());
    let mut dev = open(&key);
    let k = ssh::enroll(
        &mut dev,
        &Enrollment::new(KeyType::Ed25519),
        &User::default(),
    )
    .unwrap();
    key.set_touch(Touch::Never);
    let user = User::default();
    std::thread::scope(|s| {
        s.spawn(|| {
            while user.touches.load(Ordering::Relaxed) == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            user.cancel.store(true, Ordering::Relaxed);
        });
        let r = ssh::sign(&mut dev, &k, b"x", &user);
        assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    });
    assert_eq!(key.log().cancels, 1);
    // The channel still works afterwards.
    key.set_touch(Touch::Yes);
    ssh::sign(&mut dev, &k, b"x", &User::default()).unwrap();
    assert_eq!(dev.ping(b"still here").unwrap(), b"still here");
}

#[test]
fn long_messages_cross_many_packets() {
    let key = SoftKey::new(Config::default());
    let mut dev = open(&key);
    let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(dev.ping(&data).unwrap(), data);
}

#[test]
fn a_late_touch_is_waited_for() {
    let key = SoftKey::new(Config {
        touch: Touch::After(std::time::Duration::from_millis(300)),
        ..Config::default()
    });
    let mut dev = open(&key);
    let user = User::default();
    let start = std::time::Instant::now();
    let k = ssh::enroll(&mut dev, &Enrollment::new(KeyType::Ed25519), &user).unwrap();
    assert!(start.elapsed() >= std::time::Duration::from_millis(300));
    assert_eq!(user.touches.load(Ordering::Relaxed), 1);
    ssh::sign(&mut dev, &k, b"x", &user).unwrap();
    assert_eq!(key.log().touches, 2);
}

#[test]
fn wrapped_credentials_outlive_the_key_object() {
    for kt in [KeyType::Ed25519, KeyType::EcdsaP256] {
        let config = || Config {
            master: Some([7; 32]),
            ..Config::default()
        };
        let made = ssh::enroll(
            &mut open(&SoftKey::new(config())),
            &Enrollment::new(kt),
            &User::default(),
        )
        .unwrap();
        // Another run of the same soft key signs for it.
        let sig = ssh::sign(
            &mut open(&SoftKey::new(config())),
            &made,
            b"login",
            &User::default(),
        )
        .unwrap();
        made.public_key().key_data().verify(b"login", &sig).unwrap();
        // A soft key with another secret does not.
        let other = SoftKey::new(Config {
            master: Some([8; 32]),
            ..Config::default()
        });
        assert!(ssh::sign(&mut open(&other), &made, b"login", &User::default()).is_err());
    }
}

#[test]
fn cancel_stops_a_waiting_touch() {
    let key = SoftKey::new(Config {
        touch: Touch::After(std::time::Duration::from_secs(5)),
        ..Config::default()
    });
    let made = {
        let k = SoftKey::new(Config::default());
        let _ = k;
        ssh::enroll(
            &mut open(&key),
            &Enrollment::new(KeyType::Ed25519),
            &User::default(),
        )
    };
    // Enrolment above waited for its touch; now cancel the login's.
    let made = made.unwrap();
    struct Canceller(AtomicBool);
    impl Prompts for Canceller {
        fn touch(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
        fn cancelled(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }
    let start = std::time::Instant::now();
    let r = ssh::sign(
        &mut open(&key),
        &made,
        b"login",
        &Canceller(AtomicBool::new(false)),
    );
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(key.log().cancels, 1);
    assert_eq!(key.log().touches, 1, "only the enrolment's");
}
