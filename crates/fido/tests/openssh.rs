// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! What the soft key and this crate make, checked by OpenSSH itself: the
//! private key file reads with `ssh-keygen -y`, and an SSHSIG signature
//! made through the security key verifies with `ssh-keygen -Y verify`
//! (the same sk signature check sshd runs on a login). Skipped without
//! `ssh-keygen`, unless `FEROSHELL_REQUIRE_SSHD=1`.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use feroshell_fido::soft::{Config, SoftKey};
use feroshell_fido::ssh::{self, Enrollment, KeyType};
use feroshell_fido::{Device, NoPrompts};
use ssh_key::{HashAlg, LineEnding, SshSig};

fn ssh_keygen() -> Option<PathBuf> {
    let ok = Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        assert!(
            std::env::var_os("FEROSHELL_REQUIRE_SSHD").is_none(),
            "ssh-keygen is required"
        );
        eprintln!("no ssh-keygen: skipped");
        return None;
    }
    Some("ssh-keygen".into())
}

#[test]
fn openssh_reads_the_keys_and_verifies_the_signatures() {
    let Some(keygen) = ssh_keygen() else { return };
    let d = std::env::temp_dir().join(format!("fido-openssh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for (kt, name) in [(KeyType::Ed25519, "ed"), (KeyType::EcdsaP256, "ec")] {
        let soft = SoftKey::new(Config::default());
        let mut dev = Device::open(soft.transport(), "soft".into()).unwrap();
        let mut e = Enrollment::new(kt);
        e.comment = format!("{name}@test");
        let key = ssh::enroll(&mut dev, &e, &NoPrompts).unwrap();

        let file = d.join(name);
        std::fs::write(&file, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let out = Command::new(&keygen)
            .arg("-y")
            .arg("-f")
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let theirs = String::from_utf8(out.stdout).unwrap();
        let ours = key.public_key().to_openssh().unwrap();
        assert_eq!(
            theirs.split_whitespace().take(2).collect::<Vec<_>>(),
            ours.split_whitespace().take(2).collect::<Vec<_>>()
        );

        // SSHSIG: the security key signs the to-be-signed blob.
        let msg = b"a message for OpenSSH\n";
        let tbs = SshSig::signed_data("file", HashAlg::Sha512, msg).unwrap();
        let sig = ssh::sign(&mut dev, &key, &tbs, &NoPrompts).unwrap();
        let sshsig = SshSig::new(
            key.public_key().key_data().clone(),
            "file",
            HashAlg::Sha512,
            sig,
        )
        .unwrap();
        std::fs::write(d.join("msg"), msg).unwrap();
        std::fs::write(d.join("msg.sig"), sshsig.to_pem(LineEnding::LF).unwrap()).unwrap();
        std::fs::write(d.join("allowed"), format!("me {ours}\n")).unwrap();
        let verify = |m: &[u8]| {
            std::fs::write(d.join("msg"), m).unwrap();
            Command::new(&keygen)
                .args(["-Y", "verify", "-n", "file", "-I", "me", "-f"])
                .arg(d.join("allowed"))
                .arg("-s")
                .arg(d.join("msg.sig"))
                .stdin(std::fs::File::open(d.join("msg")).unwrap())
                .output()
                .unwrap()
        };
        let out = verify(msg);
        assert!(
            out.status.success(),
            "{name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!verify(b"another message\n").status.success());
    }
    std::fs::remove_dir_all(&d).unwrap();
}
