// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

use super::*;

/// One of every message, with every kind of field filled in.
pub(crate) fn samples() -> Vec<Message> {
    let entry = Entry {
        name: "a\u{1b}[31mb".into(),
        kind: EntryKind::Symlink,
        size: Some(7),
        modified: None,
        permissions: Some(0o120_777),
    };
    let mut v = vec![
        Message::Connect {
            req: 1,
            connect: Connect {
                host: "example.org".into(),
                port: 2222,
                user: "me".into(),
                allow_rsa_sha2: true,
                legacy: true,
                keepalive_secs: 30,
                keepalive_max: 3,
                timeout_secs: 0,
                known_hosts: b"|1|abc= ssh-ed25519 AAAA\n".to_vec(),
                update_host_keys: true,
                verify_dns: VerifyDns::Ask,
            },
        },
        Message::AuthNone { req: 2 },
        Message::AuthPassword {
            req: 3,
            password: Secret::new("hunter2"),
        },
        Message::AuthKbd { req: 4 },
        Message::AuthAgent { req: 5 },
        Message::OpenShell {
            req: 6,
            chan: 7,
            command: None,
            pty: Some(Pty {
                cols: 80,
                rows: 24,
                pixel_width: 0,
                pixel_height: 0,
            }),
            agent: true,
            x11: Some(X11Auth {
                cookie: vec![7; 16],
                screen: 0,
            }),
        },
        Message::OpenShell {
            req: 6,
            chan: 8,
            command: Some("tmux -CC new".into()),
            pty: None,
            agent: false,
            x11: None,
        },
        Message::OpenTunnel {
            req: 9,
            chan: 10,
            host: "db".into(),
            port: 5432,
            originator: "::1".into(),
            originator_port: 50000,
        },
        Message::RemoteForward {
            req: 11,
            fwd: 1,
            address: "localhost".into(),
            port: 0,
            socks: false,
        },
        Message::RemoteForward {
            req: 14,
            fwd: 2,
            address: "*".into(),
            port: 1080,
            socks: true,
        },
        Message::CancelRemoteForward { req: 12, fwd: 1 },
        Message::OpenSftp { req: 13, sftp: 2 },
        Message::Disconnect { req: 15 },
        Message::Resize {
            chan: 7,
            pty: Pty {
                cols: 100,
                rows: 30,
                pixel_width: 800,
                pixel_height: 600,
            },
        },
        Message::Ready {
            sandbox: Sandbox::On {
                detail: "seccomp, Landlock ABI 6".into(),
            },
        },
        Message::Ready {
            sandbox: Sandbox::Failed {
                reason: "no seccomp".into(),
            },
        },
        Message::Ready {
            sandbox: Sandbox::Off,
        },
        Message::Ready {
            sandbox: Sandbox::Unsupported,
        },
        Message::OpenTransport {
            req: 1,
            chan: WORKER_IDS,
            host: "h".into(),
            port: 22,
        },
        Message::HostKeyUnknown {
            req: 2,
            host: "h".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc".into(),
            key: "ssh-ed25519 AAAA".into(),
            dns: DnsVerdict::Mismatch { validated: true },
        },
        Message::HostKeyUnknown {
            req: 6,
            host: "h".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc".into(),
            key: "ssh-ed25519 AAAA".into(),
            dns: DnsVerdict::Failed("no answer".into()),
        },
        Message::SshfpLookup {
            req: 7,
            host: "h.example".into(),
        },
        Message::HostKeysUpdate {
            added: vec!["ssh-ed25519 AAAA".into()],
            removed: vec![],
        },
        Message::KnownHostsWrite {
            data: b"h ssh-ed25519 AAAA\n".to_vec(),
        },
        Message::KbdPrompt {
            req: 3,
            name: "n".into(),
            instructions: "i".into(),
            prompts: vec![
                KbdPrompt {
                    prompt: "Password: ".into(),
                    echo: false,
                },
                KbdPrompt {
                    prompt: "Code: ".into(),
                    echo: true,
                },
            ],
        },
        Message::OpenAgent {
            chan: WORKER_IDS + 1,
        },
        Message::AgentChannel {
            chan: WORKER_IDS + 3,
        },
        Message::Incoming {
            chan: WORKER_IDS + 2,
            fwd: 1,
            originator: "10.0.0.1".into(),
            originator_port: 4000,
            target: None,
        },
        Message::Incoming {
            chan: WORKER_IDS + 4,
            fwd: 2,
            originator: "10.0.0.1".into(),
            originator_port: 4001,
            target: Some(("example.com".into(), 443)),
        },
        Message::Ended {
            end: SessionEnd::Lost("reset".into()),
        },
        Message::Ended {
            end: SessionEnd::ServerDisconnected {
                reason: "ByApplication".into(),
                message: "bye".into(),
            },
        },
        Message::Data {
            chan: 7,
            data: vec![1, 2, 3],
        },
        Message::ExtData {
            chan: 7,
            ext: 1,
            data: vec![],
        },
        Message::Eof { chan: 7 },
        Message::Close { chan: 7 },
        Message::Window {
            chan: 7,
            credit: 4096,
        },
        Message::ExitStatus { chan: 7, status: 1 },
    ];
    let ops = [
        SftpOp::Canonicalize(".".into()),
        SftpOp::List("/".into()),
        SftpOp::Stat("/etc".into()),
        SftpOp::Mkdir("/tmp/x".into()),
        SftpOp::RemoveFile("/tmp/x/y".into()),
        SftpOp::RemoveDir("/tmp/x".into()),
        SftpOp::Rename {
            from: "a".into(),
            to: "b".into(),
        },
        SftpOp::SetPermissions {
            path: "f".into(),
            mode: 0o4755,
        },
        SftpOp::Download {
            path: "f".into(),
            offset: 10,
            chan: 20,
        },
        SftpOp::Upload {
            path: "f".into(),
            offset: 0,
            chan: 21,
        },
        SftpOp::Close,
    ];
    for op in ops {
        v.push(Message::Sftp {
            req: 16,
            sftp: 2,
            op,
        });
    }
    let errors = vec![
        ErrorInfo::Transient {
            io_kind: IoKind::ConnectionRefused,
            message: "refused".into(),
        },
        ErrorInfo::Timeout {
            host: "h".into(),
            seconds: 30,
        },
        ErrorInfo::TunnelRefused {
            server: "j".into(),
            destination: "t:22".into(),
            reason: "no".into(),
        },
        ErrorInfo::ForwardRefused {
            server: "s".into(),
            listen: "l".into(),
        },
        ErrorInfo::HostKeyChanged {
            host: "h".into(),
            presented: "SHA256:a".into(),
            expected: vec!["SHA256:b".into(), "SHA256:c".into()],
        },
        ErrorInfo::HostKeyRevoked {
            host: "h".into(),
            fingerprint: "SHA256:a".into(),
        },
        ErrorInfo::HostKeyNotAccepted {
            host: "h".into(),
            fingerprint: "SHA256:a".into(),
        },
        ErrorInfo::AuthCancelled,
        ErrorInfo::Cancelled,
        ErrorInfo::Sftp {
            kind: SftpErrorKind::PermissionDenied,
            message: "no".into(),
        },
        ErrorInfo::Other("x".into()),
    ];
    let mut replies: Vec<Reply> = errors.into_iter().map(Reply::Error).collect();
    replies.extend([
        Reply::Done,
        Reply::Connected(Negotiated {
            kex: "mlkem768x25519-sha256".into(),
            host_key: "ssh-ed25519".into(),
            cipher: "chacha20-poly1305@openssh.com".into(),
            mac: "none".into(),
            host_cert: "CA SHA256:x, key ID web".into(),
            host_key_fingerprint: "ssh-ed25519 SHA256:abc".into(),
        }),
        Reply::DnsAnswer {
            id: 9,
            answer: vec![1, 2, 3],
        },
        Reply::Auth(AuthResult::Success),
        Reply::Auth(AuthResult::Failure {
            remaining: vec![AuthMethod::PublicKey, AuthMethod::KeyboardInteractive],
            partial_success: true,
        }),
        Reply::Port(8080),
        Reply::Entries {
            entries: vec![entry.clone(), entry.clone()],
            more: true,
        },
        Reply::Entry(entry),
        Reply::Path("/home/me".into()),
        Reply::Count(1 << 40),
        Reply::Accept(false),
        Reply::Answers(None),
        Reply::Answers(Some(vec![Secret::new("123456")])),
    ]);
    for reply in replies {
        v.push(Message::Reply { req: 99, reply });
    }
    v
}

#[test]
fn every_message_round_trips() {
    for m in samples() {
        let frame = m.encode().unwrap();
        let mut buf = frame.clone();
        let body = next_frame(&mut buf).unwrap().unwrap();
        assert!(buf.is_empty());
        assert_eq!(Message::decode(&body).unwrap(), m, "{m:?}");
    }
}

#[test]
fn every_message_has_one_sender() {
    for m in samples() {
        let window = m.sent_by(Side::Window);
        let worker = m.sent_by(Side::Worker);
        assert!(window || worker, "{m:?}");
    }
    assert!(!READY.sent_by(Side::Window));
    assert!(!Message::Disconnect { req: 1 }.sent_by(Side::Worker));
}

#[test]
fn truncated_and_padded_frames_are_refused() {
    for m in samples() {
        let frame = m.encode().unwrap();
        let body = &frame[4..];
        for cut in 0..body.len() {
            assert!(Message::decode(&body[..cut]).is_err(), "{m:?} cut at {cut}");
        }
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(Message::decode(&longer).is_err(), "{m:?} padded");
    }
}

#[test]
fn bad_fields_are_refused() {
    // Wrong version.
    let mut f = READY.encode().unwrap();
    f[4] = PROTOCOL_VERSION + 1;
    assert!(Message::decode(&f[4..]).is_err());
    // Unknown tag.
    assert!(Message::decode(&[PROTOCOL_VERSION, 255]).is_err());
    // A boolean that is not 0 or 1.
    let mut f = Message::Reply {
        req: 1,
        reply: Reply::Accept(true),
    }
    .encode()
    .unwrap();
    let last = f.len() - 1;
    f[last] = 2;
    assert!(Message::decode(&f[4..]).is_err());
    // Text that is not UTF-8.
    let mut f = Message::Reply {
        req: 1,
        reply: Reply::Path("ab".into()),
    }
    .encode()
    .unwrap();
    let last = f.len() - 1;
    f[last] = 0xff;
    assert!(Message::decode(&f[4..]).is_err());
    // A list longer than allowed, without the items.
    let mut body = vec![PROTOCOL_VERSION, 80, 1, 0, 0, 0, 5];
    body.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(Message::decode(&body).is_err());
}

#[test]
fn oversized_fields_do_not_encode() {
    let m = Message::Data {
        chan: 1,
        data: vec![0; MAX_DATA + 1],
    };
    assert!(m.encode().is_err());
    let m = Message::Reply {
        req: 1,
        reply: Reply::Path("x".repeat(MAX_STRING + 1)),
    };
    assert!(m.encode().is_err());
    // The frame length is checked before waiting for the body.
    let mut buf = u32::try_from(MAX_FRAME + 1).unwrap().to_le_bytes().to_vec();
    assert!(next_frame(&mut buf).is_err());
}

#[test]
fn frames_split_anywhere_reassemble() {
    let frames: Vec<u8> = samples().iter().flat_map(|m| m.encode().unwrap()).collect();
    for step in [1, 3, 7, 64, 1000] {
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for chunk in frames.chunks(step) {
            buf.extend_from_slice(chunk);
            while let Some(body) = next_frame(&mut buf).unwrap() {
                got.push(Message::decode(&body).unwrap());
            }
        }
        assert_eq!(got, samples());
    }
}

#[test]
fn secrets_do_not_print() {
    let m = Message::AuthPassword {
        req: 1,
        password: Secret::new("hunter2"),
    };
    assert!(!format!("{m:?}").contains("hunter2"));
}

const READY: Message = Message::Ready {
    sandbox: Sandbox::Off,
};

#[test]
fn unknown_sandbox_states_are_refused() {
    let f = READY.encode().unwrap();
    let mut body = f[4..].to_vec();
    *body.last_mut().unwrap() = 4;
    assert!(Message::decode(&body).is_err());
}
