// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

use ferostream_client::decode::{Decoder, Output};
use ferostream_proto::tile::Tile;

use super::*;

/// What the desk sent the agent, decoded.
fn sent(desk: &mut Desk) -> Vec<Message> {
    let mut d = Decoder::new(false);
    let mut out = Vec::new();
    d.push(ferostream_proto::PREAMBLE, &mut out).unwrap();
    d.push(&std::mem::take(&mut desk.net), &mut out).unwrap();
    out.into_iter()
        .filter_map(|o| match o {
            Output::Message(m) => Some(m),
            Output::Upload(_) => None,
        })
        .collect()
}

fn hello() -> Message {
    Message::Hello {
        version: VERSION,
        software: "agent".into(),
    }
}

fn window(id: u32, x: i32, y: i32, w: u16, h: u16) -> Message {
    Message::WindowNew {
        window: id,
        x,
        y,
        width: w,
        height: h,
        kind: WindowKind::Normal,
        transient_for: 0,
        title: "xterm".into(),
    }
}

/// A desk the agent greeted, with a 100x50 window at (10, 40).
fn desk() -> Desk {
    let mut d = Desk::new(800, 600);
    d.program(vec!["xterm".into(), "-e".into(), "top".into()]);
    d.agent(hello());
    d.agent(window(1, 10, 40, 100, 50));
    let _ = sent(&mut d);
    d.events.clear();
    d
}

#[test]
fn nothing_goes_to_the_agent_before_it_says_hello() {
    let mut d = Desk::new(800, 600);
    d.pointer(1, 5, 5);
    d.clipboard_rules(true, true);
    assert!(d.net.is_empty());
    d.agent(hello());
    let m = sent(&mut d);
    assert!(matches!(
        &m[0],
        Message::Hello {
            version: VERSION,
            ..
        }
    ));
    assert!(matches!(&m[1], Message::Start { width, height, argv, .. }
        if (*width, *height) == SCREEN && argv == &vec!["xterm".to_owned()]));
    assert!(m.iter().any(|m| matches!(m, Message::Monitors { monitors }
        if monitors.len() == 1 && monitors[0].width == 800 && monitors[0].height == 600)));
    assert!(d.events.contains(&FromViewer::Size {
        width: 800,
        height: 600
    }));
}

#[test]
fn the_program_and_its_arguments_go_to_the_agent() {
    let mut d = Desk::new(800, 600);
    d.program(vec!["gimp".into(), "a b.png".into()]);
    d.agent(hello());
    let m = sent(&mut d);
    assert!(m.iter().any(|m| matches!(m, Message::Start { argv, .. }
        if argv == &vec!["gimp".to_owned(), "a b.png".to_owned()])));
}

#[test]
fn another_protocol_version_fails_with_advice() {
    let mut d = Desk::new(800, 600);
    d.agent(Message::Hello {
        version: VERSION + 1,
        software: "new".into(),
    });
    assert!(d.failed);
    assert!(matches!(&d.events[0], FromViewer::Failed(m) if m.contains("protocol")));
}

#[test]
fn a_window_is_focused_and_named() {
    let mut d = Desk::new(800, 600);
    d.agent(hello());
    let _ = sent(&mut d);
    d.agent(window(1, 10, 40, 100, 50));
    let m = sent(&mut d);
    assert!(m.contains(&Message::Focus { window: 1 }));
    assert!(d.events.contains(&FromViewer::Name("xterm".into())));
}

#[test]
fn a_window_under_the_top_edge_is_moved_down_for_its_title_bar() {
    let mut d = Desk::new(800, 600);
    d.agent(hello());
    let _ = sent(&mut d);
    d.agent(window(1, 0, 0, 100, 50));
    let m = sent(&mut d);
    assert!(m.contains(&Message::WindowMove {
        window: 1,
        x: 0,
        y: BAR,
        width: 100,
        height: 50
    }));
}

#[test]
fn pixels_show_once_the_frame_ends_and_are_acked() {
    let mut d = desk();
    d.dirty = None;
    d.agent(Message::Tile(Tile::lz4(
        1,
        0,
        0,
        2,
        1,
        &[0x10, 0x20, 0x30, 0, 1, 2, 3, 0],
    )));
    assert_eq!(d.dirty, None);
    d.agent(Message::FrameEnd { window: 1, seq: 7 });
    assert_eq!(sent(&mut d), vec![Message::FrameAck { window: 1, seq: 7 }]);
    let mut out = Vec::new();
    d.flush(&mut out).unwrap();
    let mut r = out.as_slice();
    let frame = crate::pipe::read_frame(&mut r).unwrap().unwrap();
    let Some(FromViewer::Pixels {
        x,
        y,
        width,
        height,
        data,
    }) = FromViewer::decode(&frame)
    else {
        panic!("no pixels");
    };
    assert_eq!((x, y, width, height), (10, 40, 2, 1));
    assert_eq!(data, vec![0x0030_2010, 0x0003_0201]);
}

#[test]
fn the_pointer_in_a_window_goes_to_it_in_its_coordinates() {
    let mut d = desk();
    d.pointer(0, 15, 45);
    d.pointer(1, 15, 45);
    d.pointer(0, 15, 45);
    assert_eq!(
        sent(&mut d),
        vec![
            Message::PointerMove {
                window: 1,
                x: 5,
                y: 5
            },
            Message::PointerButton {
                window: 1,
                x: 5,
                y: 5,
                button: 1,
                down: true
            },
            Message::PointerButton {
                window: 1,
                x: 5,
                y: 5,
                button: 1,
                down: false
            },
        ]
    );
}

#[test]
fn a_held_button_keeps_the_pointer_with_its_window() {
    let mut d = desk();
    d.pointer(1, 15, 45);
    let _ = sent(&mut d);
    d.pointer(1, 300, 300);
    assert_eq!(
        sent(&mut d),
        vec![Message::PointerMove {
            window: 1,
            x: 290,
            y: 260
        }]
    );
}

#[test]
fn the_wheel_is_buttons_four_and_five() {
    let mut d = desk();
    d.pointer(0, 15, 45);
    let _ = sent(&mut d);
    d.pointer(16, 15, 45);
    d.pointer(0, 15, 45);
    let m = sent(&mut d);
    assert!(
        m.iter()
            .all(|m| matches!(m, Message::PointerButton { button: 5, .. }))
    );
    assert_eq!(m.len(), 2);
}

#[test]
fn dragging_the_title_bar_moves_the_window_on_release() {
    let mut d = desk();
    // Title bar: y 18..40.
    d.pointer(1, 20, 30);
    d.pointer(1, 70, 130);
    assert!(
        sent(&mut d)
            .iter()
            .all(|m| !matches!(m, Message::WindowMove { .. }))
    );
    d.pointer(0, 70, 130);
    assert!(sent(&mut d).contains(&Message::WindowMove {
        window: 1,
        x: 60,
        y: 140,
        width: 100,
        height: 50
    }));
}

#[test]
fn the_close_box_closes_the_window() {
    let mut d = desk();
    d.pointer(1, 100, 30);
    assert_eq!(sent(&mut d), vec![Message::WindowClose { window: 1 }]);
}

#[test]
fn a_double_click_on_the_title_fills_the_pane_and_back() {
    let mut d = desk();
    for _ in 0..2 {
        d.pointer(1, 20, 30);
        d.pointer(0, 20, 30);
    }
    assert!(sent(&mut d).contains(&Message::WindowMove {
        window: 1,
        x: 0,
        y: BAR,
        width: 800,
        height: 600 - 22
    }));
    // The pane grows: so does the window.
    d.resize(1000, 700);
    assert!(sent(&mut d).contains(&Message::WindowMove {
        window: 1,
        x: 0,
        y: BAR,
        width: 1000,
        height: 700 - 22
    }));
    for _ in 0..2 {
        d.pointer(1, 20, 10);
        d.pointer(0, 20, 10);
    }
    assert!(sent(&mut d).contains(&Message::WindowMove {
        window: 1,
        x: 10,
        y: 40,
        width: 100,
        height: 50
    }));
}

#[test]
fn the_edge_resizes() {
    let mut d = desk();
    // Right edge: x 110..116.
    d.pointer(1, 112, 60);
    d.pointer(1, 212, 200);
    d.pointer(0, 212, 200);
    assert!(sent(&mut d).contains(&Message::WindowMove {
        window: 1,
        x: 10,
        y: 40,
        width: 202,
        height: 50
    }));
}

#[test]
fn clicking_the_desktop_takes_the_keyboard_away() {
    let mut d = desk();
    d.pointer(1, 500, 500);
    assert_eq!(sent(&mut d), vec![Message::Focus { window: 0 }]);
    assert!(d.events.contains(&FromViewer::Name(String::new())));
}

#[test]
fn a_window_gone_gives_the_focus_to_the_next() {
    let mut d = desk();
    d.agent(window(2, 300, 300, 50, 50));
    let _ = sent(&mut d);
    d.agent(Message::WindowGone { window: 2 });
    assert_eq!(sent(&mut d), vec![Message::Focus { window: 1 }]);
}

#[test]
fn keys_go_as_keysyms() {
    let mut d = desk();
    d.keys(vec![(true, 0x61), (false, 0x61)]);
    assert_eq!(
        sent(&mut d),
        vec![
            Message::Key {
                keysym: 0x61,
                down: true
            },
            Message::Key {
                keysym: 0x61,
                down: false
            }
        ]
    );
}

#[test]
fn the_clipboard_follows_the_rules() {
    let mut d = desk();
    d.clipboard("x");
    d.agent(Message::Clipboard { text: "y".into() });
    assert!(sent(&mut d).is_empty());
    assert!(d.events.is_empty());
    d.clipboard_rules(true, true);
    d.clipboard("x");
    d.agent(Message::Clipboard { text: "y".into() });
    assert!(sent(&mut d).contains(&Message::Clipboard { text: "x".into() }));
    assert!(d.events.contains(&FromViewer::Clipboard("y".into())));
}

#[test]
fn the_program_ending_ends_the_session() {
    let mut d = desk();
    d.agent(Message::Exited { code: 3 });
    assert!(d.failed);
    assert!(matches!(&d.events[0], FromViewer::Failed(m) if m.contains('3')));
}

#[test]
fn the_size_is_kept_in_bounds() {
    let mut d = Desk::new(10, 10);
    assert_eq!((d.width, d.height), (320, 200));
    d.resize(9000, 9000);
    assert_eq!((d.width, d.height), SCREEN);
}

#[test]
fn every_title_character_has_a_glyph() {
    assert_ne!(glyph('A'), [0; 8]);
    assert_eq!(glyph('é'), glyph('?'));
}
