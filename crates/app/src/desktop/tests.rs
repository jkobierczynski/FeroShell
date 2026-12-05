// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

use super::*;

#[test]
fn fit_keeps_shape_and_centres() {
    assert_eq!(
        fit((0.0, 0.0, 200.0, 100.0), 100, 100),
        (50.0, 0.0, 150.0, 100.0)
    );
    // Only a little larger than the picture: drawn at its own size.
    assert_eq!(
        fit((0.0, 0.0, 104.0, 104.0), 100, 100),
        (2.0, 2.0, 102.0, 102.0)
    );
    assert_eq!(fit((0.0, 0.0, 10.0, 10.0), 0, 5), (0.0, 0.0, 0.0, 0.0));
}

#[test]
fn titles_lose_controls_and_bidi() {
    assert_eq!(clean_title("a\u{202e}b\x1b[1mc\n"), "ab[1mc");
}

#[test]
fn budget_refuses_more_than_a_message_holds() {
    let b = Budget::default();
    assert!(!b.take(MAX_NET + 1));
    assert!(b.take(MAX_NET));
    b.give(MAX_NET);
    b.close();
    assert!(!b.take(1));
}

#[test]
fn pins_round_trip_and_bad_lines_are_errors() {
    let dir = std::env::temp_dir().join(format!("fs-pins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = PinStore {
        path: dir.join("rdp_pins"),
        key: pin_key("jump", 22, "10.0.0.5", 3389),
    };
    assert_eq!(store.pin().unwrap(), None);
    store.remember(&hex(&[7u8; 32])).unwrap();
    assert_eq!(store.pin().unwrap(), Some([7u8; 32]));
    // Replaced, not duplicated.
    store.remember(&hex(&[9u8; 32])).unwrap();
    assert_eq!(store.pin().unwrap(), Some([9u8; 32]));
    let text = std::fs::read_to_string(&store.path).unwrap();
    assert_eq!(text.lines().count(), 1);
    std::fs::write(&store.path, format!("{} zz\n", store.key)).unwrap();
    assert!(store.pin().is_err());
    std::fs::write(&store.path, format!("{}\n", store.key)).unwrap();
    assert!(store.pin().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passwords_never_grow_their_buffer() {
    let mut pw = password_buffer();
    let cap = pw.capacity();
    for _ in 0..1000 {
        type_into(&mut pw, 'é');
    }
    assert_eq!(pw.capacity(), cap);
    assert!(pw.len() <= MAX_TYPED_PASSWORD);
}

/// A viewer that echoes nothing but what the test scripts.
fn fake_viewer() -> (Viewer, std::net::TcpStream) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let b = l.accept().unwrap().0;
    let viewer = Viewer {
        to: Box::new(a.try_clone().unwrap()),
        from: Box::new(a),
        process: Box::new(()),
    };
    (viewer, b)
}

fn session(protocol: Protocol) -> Session {
    Session {
        protocol,
        width: 64,
        height: 32,
        layout: 0x409,
        user: "me".into(),
        password: None,
        fixed: false,
        clipboard: (true, true),
        pins: None,
        program: Vec::new(),
        agents: Vec::new(),
    }
}

/// The tunnel: the other end of a TCP connection.
fn tunnel() -> (Tunnel, std::net::TcpStream) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let t = Tunnel::tcp(&l.local_addr().unwrap().to_string()).unwrap();
    (t, l.accept().unwrap().0)
}

fn read_msg(s: &mut std::net::TcpStream) -> ToViewer {
    feroshell_viewer_proto::pipe::decode_wiped(read_frame(s).unwrap().unwrap()).unwrap()
}

fn wait(d: &mut Desktop, pred: impl Fn(&[Update]) -> bool) -> Vec<Update> {
    let mut all = Vec::new();
    for _ in 0..200 {
        all.extend(d.poll());
        if pred(&all) {
            return all;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("not seen: {all:?}");
}

#[test]
fn bytes_flow_both_ways_and_the_picture_is_checked() {
    let (t, mut server) = tunnel();
    let (v, mut pipe) = fake_viewer();
    let mut d = Desktop::start(t, session(Protocol::Vnc), v, || {}).unwrap();
    assert!(matches!(
        read_msg(&mut pipe),
        ToViewer::Start { width: 64, .. }
    ));
    assert!(matches!(
        read_msg(&mut pipe),
        ToViewer::ClipboardRules { .. }
    ));
    server.write_all(b"RFB 003.008\n").unwrap();
    assert_eq!(
        read_msg(&mut pipe),
        ToViewer::Net(b"RFB 003.008\n".to_vec())
    );
    write_frame(&mut pipe, &FromViewer::Net(b"hi".to_vec()).encode()).unwrap();
    let mut got = [0u8; 2];
    server.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hi");
    write_frame(
        &mut pipe,
        &FromViewer::Size {
            width: 4,
            height: 2,
        }
        .encode(),
    )
    .unwrap();
    wait(&mut d, |u| u.contains(&Update::Redraw));
    assert!(d.running());
    assert_eq!(d.image().unwrap().width, 4);
    // Off the screen: the session ends.
    let bad = FromViewer::Pixels {
        x: 3,
        y: 0,
        width: 2,
        height: 1,
        data: vec![0, 0],
    };
    write_frame(&mut pipe, &bad.encode()).unwrap();
    wait(&mut d, |u| u.iter().any(|x| matches!(x, Update::Ended(_))));
    assert!(d.ended());
}

#[test]
fn a_preset_password_refuses_a_server_that_asks_none() {
    let (t, _server) = tunnel();
    let (v, mut pipe) = fake_viewer();
    let mut s = session(Protocol::Vnc);
    s.password = Some(Zeroizing::new("pw".into()));
    let mut d = Desktop::start(t, s, v, || {}).unwrap();
    write_frame(&mut pipe, &FromViewer::NoPassword.encode()).unwrap();
    wait(&mut d, |u| u.iter().any(|x| matches!(x, Update::Ended(_))));
}

#[test]
fn rdp_prompts_for_user_then_password() {
    let (t, _server) = tunnel();
    let (v, mut pipe) = fake_viewer();
    let mut d = Desktop::start(t, session(Protocol::Rdp), v, || {}).unwrap();
    let _ = read_msg(&mut pipe);
    let _ = read_msg(&mut pipe);
    write_frame(&mut pipe, &FromViewer::NeedPassword.encode()).unwrap();
    let u = wait(&mut d, |u| u.iter().any(|x| matches!(x, Update::Ask(_))));
    assert!(u.contains(&Update::Ask("User name [me]: ".into())));
    assert_eq!(d.char('\r').as_deref(), Some("\r\nPassword: "));
    assert_eq!(read_msg(&mut pipe), ToViewer::User("me".into()));
    assert_eq!(d.char('x'), None);
    assert_eq!(d.char('\r').as_deref(), Some("\r\n"));
    assert_eq!(
        read_msg(&mut pipe),
        ToViewer::Password(Secret::new(b"x".to_vec()))
    );
}

#[test]
fn first_rdp_certificate_is_pinned_then_enforced() {
    let dir = std::env::temp_dir().join(format!("fs-pin2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = PinStore {
        path: dir.join("pins"),
        key: "k".into(),
    };
    for (sha, ok) in [([1u8; 32], true), ([1u8; 32], true), ([2u8; 32], false)] {
        let (t, _server) = tunnel();
        let (v, mut pipe) = fake_viewer();
        let mut s = session(Protocol::Rdp);
        s.pins = Some(store.clone());
        let mut d = Desktop::start(t, s, v, || {}).unwrap();
        write_frame(&mut pipe, &FromViewer::Fingerprint(sha).encode()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let u = d.poll();
        assert_eq!(
            u.iter().any(|x| matches!(x, Update::Ended(_))),
            !ok,
            "{u:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_checkout_build_of_the_viewer_is_found_beside_the_apps() {
    let root = std::env::temp_dir().join(format!("fs-viewer-{}", std::process::id()));
    let name = "feroshell-viewer";
    for (app, viewer) in [
        ("target/release", "viewer/target/release"),
        (
            "target/x86_64-pc-windows-msvc/debug",
            "viewer/target/x86_64-pc-windows-msvc/debug",
        ),
    ] {
        std::fs::create_dir_all(root.join(viewer)).unwrap();
        std::fs::write(root.join(viewer).join(name), b"").unwrap();
        assert_eq!(
            checkout_viewer(&root.join(app), name),
            Some(root.join(viewer).join(name))
        );
    }
    assert_eq!(checkout_viewer(&root.join("bin"), name), None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_viewer_says_how_to_get_it() {
    let e = missing_viewer(std::path::Path::new("/nowhere/feroshell-viewer"), &"x");
    assert!(e.to_string().contains("`viewer` folder"), "{e}");
}
