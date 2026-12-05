// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Remote apps (phase 25): the viewer's FeroStream client.
//!
//! FeroStream's agent runs a program on the SSH host, on a private X
//! display (Xvfb) of its own, and sends each of its windows: where it is,
//! its title and its pixels. This side reads what the agent sends (only
//! here, in the sandbox), lays the windows out on a desktop the size of
//! the pane, and hands the window that desktop as plain pixels, the way
//! the VNC and RDP clients hand theirs. It draws a title bar above each
//! ordinary window: drag it to move the window, double-click it to fill
//! the pane, and its × closes the window. Dragging just past a window's
//! right or bottom edge resizes it.
//!
//! The desktop's coordinates are the X display's: a window drawn at
//! (x, y) is at (x, y) on the host, so menus the program opens land where
//! the host puts them. Every move made here goes to the agent too.
//!
//! Before the agent runs, the host may ask for it
//! ([`FromViewer::Upload`]): the window, not this process, has the file.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use ferostream_client::decode::{Decoder, Output};
use ferostream_client::fb::Framebuffer;
use ferostream_proto::{Message, Monitor, Packing, VERSION, WindowKind};

use crate::keysym::{Keyboard, Keys};
use crate::pipe::{FromViewer, MAX_NET, ToViewer, clip_text};
use crate::viewer::{next, send, send_pixels};

/// The X display's size: the most the pane can grow to. Xvfb's screen
/// cannot change size once started, so it starts this big.
pub const SCREEN: (u16, u16) = (3840, 2160);
/// Height of a window's title bar, drawn above it.
const BAR: i32 = 22;
/// Width of the strip past a window's right and bottom edges that
/// resizes it.
const EDGE: i32 = 6;
/// Two clicks on a title bar this close together fill the pane.
const DOUBLE_CLICK: Duration = Duration::from_millis(400);

const DESK: u32 = 0x0026_2a30;
const BAR_ACTIVE: u32 = 0x0035_5f9e;
const BAR_IDLE: u32 = 0x004a_4d52;
const CLOSE_ACTIVE: u32 = 0x00c4_3b3b;
const TEXT_ACTIVE: u32 = 0x00ff_ffff;
const TEXT_IDLE: u32 = 0x00c8_c8c8;
const OUTLINE: u32 = 0x00ff_ffff;

/// One of the program's windows.
#[derive(Debug)]
struct Win {
    x: i32,
    y: i32,
    fb: Framebuffer,
    kind: WindowKind,
    title: String,
    /// What a window filling the pane had before.
    restore: Option<(i32, i32, u16, u16)>,
    /// What changed since the agent's last [`Message::FrameEnd`] for it,
    /// in window pixels (left, top, right, bottom).
    pending: Option<Rect>,
}

impl Win {
    fn w(&self) -> i32 {
        i32::from(self.fb.width)
    }

    fn h(&self) -> i32 {
        i32::from(self.fb.height)
    }

    /// Whether it gets a title bar (a menu or splash screen does not).
    fn decorated(&self) -> bool {
        matches!(
            self.kind,
            WindowKind::Normal | WindowKind::Dialog | WindowKind::Utility
        )
    }

    /// Everything drawn for it: the window, its title bar and resize
    /// strips.
    fn area(&self) -> Rect {
        if self.decorated() {
            (
                self.x,
                self.y - BAR,
                self.x + self.w() + EDGE,
                self.y + self.h() + EDGE,
            )
        } else {
            (self.x, self.y, self.x + self.w(), self.y + self.h())
        }
    }
}

/// Left, top, right, bottom (right and bottom not included).
type Rect = (i32, i32, i32, i32);

fn union(a: Option<Rect>, b: Rect) -> Rect {
    match a {
        None => b,
        Some(a) => (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3)),
    }
}

/// What is under the pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hit {
    Nothing,
    Close(u32),
    Bar(u32),
    /// A resize strip: whether it is the right edge, the bottom edge, or
    /// both (the corner).
    Resize(u32, bool, bool),
    /// The window itself, at this point in it.
    App(u32, i32, i32),
}

/// A drag in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drag {
    /// Moving a window by its title bar: where in the window it was
    /// taken.
    Move { win: u32, dx: i32, dy: i32 },
    /// Resizing: the size so far, shown as an outline.
    Resize {
        win: u32,
        right: bool,
        bottom: bool,
        w: i32,
        h: i32,
    },
    /// A button held in the program's window: the pointer stays with it
    /// (as X's implicit grab does).
    App(u32),
}

/// The desktop and the program's windows on it.
#[derive(Debug)]
pub struct Desk {
    width: u16,
    height: u16,
    pixels: Vec<u32>,
    wins: HashMap<u32, Win>,
    /// Bottom to top.
    stack: Vec<u32>,
    focus: Option<u32>,
    dirty: Option<Rect>,
    drag: Option<Drag>,
    buttons: u8,
    pointer: (i32, i32),
    last_bar_click: Option<(u32, Instant)>,
    argv: Vec<String>,
    /// Which ways copied text may travel: to the host, from the host.
    clip: (bool, bool),
    /// The agent said hello; until then nothing is sent to it (the host
    /// may still be reading the agent's upload).
    greeted: bool,
    /// The title last passed on.
    title: String,
    /// Frames for the agent.
    net: Vec<u8>,
    /// What goes to the window.
    events: Vec<FromViewer>,
    failed: bool,
}

impl Desk {
    pub fn new(width: u16, height: u16) -> Self {
        let (width, height) = clamp_size(width, height);
        Desk {
            width,
            height,
            pixels: vec![DESK; usize::from(width) * usize::from(height)],
            wins: HashMap::new(),
            stack: Vec::new(),
            focus: None,
            dirty: None,
            drag: None,
            buttons: 0,
            pointer: (0, 0),
            last_bar_click: None,
            argv: Vec::new(),
            clip: (false, false),
            greeted: false,
            title: String::new(),
            net: Vec::new(),
            events: Vec::new(),
            failed: false,
        }
    }

    fn tell_agent(&mut self, m: &Message) {
        if self.greeted {
            self.net.extend(m.encode());
        }
    }

    fn fail(&mut self, why: String) {
        if !self.failed {
            self.failed = true;
            self.events.push(FromViewer::Failed(why));
        }
    }

    fn mark(&mut self, r: Rect) {
        self.dirty = Some(union(self.dirty, r));
    }

    fn mark_win(&mut self, id: u32) {
        if let Some(w) = self.wins.get(&id) {
            let a = w.area();
            self.mark(a);
        }
    }

    fn monitors(&self) -> Message {
        Message::Monitors {
            monitors: vec![Monitor {
                x: 0,
                y: 0,
                width: self.width,
                height: self.height,
            }],
        }
    }

    // ------------------------------------------------------- from the agent

    /// What the agent sent.
    pub fn agent(&mut self, m: Message) {
        match m {
            Message::Hello { version, .. } if version != VERSION => self.fail(format!(
                "The FeroStream agent on the host speaks protocol {version}; this \
                 FeroShell speaks {VERSION}. Remove ~/.local/bin/ferostream-agent on the \
                 host so FeroShell puts its own there, or update FeroShell."
            )),
            Message::Hello { .. } => self.greet(),
            Message::Ping { token } => self.tell_agent(&Message::Pong { token }),
            Message::WindowNew {
                window,
                x,
                y,
                width,
                height,
                kind,
                title,
                ..
            } => self.window_new(window, x, y, width, height, kind, title),
            Message::WindowConfigure {
                window,
                x,
                y,
                width,
                height,
            } => {
                self.mark_win(window);
                if let Some(w) = self.wins.get_mut(&window) {
                    w.x = x;
                    w.y = y;
                    w.fb.resize(width, height);
                    w.pending = None;
                }
                self.mark_win(window);
            }
            Message::WindowTitle { window, title } => {
                if let Some(w) = self.wins.get_mut(&window) {
                    w.title = title;
                }
                self.mark_win(window);
                self.say_title();
            }
            Message::WindowActivate { window } => {
                if self.wins.get(&window).is_some_and(Win::decorated) {
                    self.raise(window);
                }
            }
            Message::WindowGone { window } => self.gone(window),
            Message::Tile(t) => {
                let id = t.window;
                if let Some(w) = self.wins.get_mut(&id)
                    && let Some(c) = w.fb.apply(&t)
                {
                    let r = (
                        i32::from(c.x),
                        i32::from(c.y),
                        i32::from(c.x) + i32::from(c.width),
                        i32::from(c.y) + i32::from(c.height),
                    );
                    w.pending = Some(union(w.pending, r));
                }
            }
            Message::TileCopy {
                window,
                x,
                y,
                width,
                height,
                to_x,
                to_y,
            } => {
                if let Some(w) = self.wins.get_mut(&window)
                    && let Some(c) = w.fb.copy(x, y, width, height, to_x, to_y)
                {
                    let r = (
                        i32::from(c.x),
                        i32::from(c.y),
                        i32::from(c.x) + i32::from(c.width),
                        i32::from(c.y) + i32::from(c.height),
                    );
                    w.pending = Some(union(w.pending, r));
                }
            }
            Message::FrameEnd { window, seq } => {
                if let Some(w) = self.wins.get_mut(&window) {
                    if let Some(p) = w.pending.take() {
                        let r = (w.x + p.0, w.y + p.1, w.x + p.2, w.y + p.3);
                        self.mark(r);
                    }
                    self.tell_agent(&Message::FrameAck { window, seq });
                }
            }
            Message::Clipboard { text } if self.clip.1 => {
                if let Some(t) = clip_text(&text) {
                    self.events.push(FromViewer::Clipboard(t));
                }
            }
            Message::Exited { code } => self.fail(if code == 0 {
                "The program ended.".into()
            } else {
                format!("The program ended (exit code {code}).")
            }),
            Message::Error { message } => self.fail(format!("The FeroStream agent: {message}")),
            // A window state, icons, the pointer's shape, size hints and the
            // session id: not used here.
            _ => {}
        }
    }

    /// The agent is up: who we are, the program, and how big the display
    /// is.
    fn greet(&mut self) {
        if self.greeted {
            return;
        }
        self.greeted = true;
        let argv = if self.argv.is_empty() {
            vec!["xterm".to_owned()]
        } else {
            self.argv.clone()
        };
        let msgs = [
            Message::Hello {
                version: VERSION,
                software: format!("FeroShell {}", env!("CARGO_PKG_VERSION")),
            },
            Message::Start {
                width: SCREEN.0,
                height: SCREEN.1,
                dpi: 96,
                argv,
            },
            Message::Packing {
                mode: Packing::Auto,
            },
            Message::ClipboardRules {
                send: self.clip.1,
                selection: false,
            },
            self.monitors(),
        ];
        for m in &msgs {
            self.tell_agent(m);
        }
        self.events.push(FromViewer::Size {
            width: self.width,
            height: self.height,
        });
        self.mark((0, 0, i32::from(self.width), i32::from(self.height)));
    }

    #[allow(clippy::too_many_arguments)]
    fn window_new(
        &mut self,
        id: u32,
        x: i32,
        y: i32,
        width: u16,
        height: u16,
        kind: WindowKind,
        title: String,
    ) {
        self.gone(id);
        let mut w = Win {
            x,
            y,
            fb: Framebuffer::new(width, height),
            kind,
            title,
            restore: None,
            pending: None,
        };
        // Its title bar in the pane: no window starts above or left of it.
        if w.decorated() && (w.y < BAR || w.x < 0) {
            w.x = w.x.max(0);
            w.y = w.y.max(BAR);
            self.tell_agent(&Message::WindowMove {
                window: id,
                x: w.x,
                y: w.y,
                width,
                height,
            });
        }
        let decorated = w.decorated();
        self.wins.insert(id, w);
        self.stack.push(id);
        self.mark_win(id);
        if decorated {
            self.raise(id);
        }
    }

    fn gone(&mut self, id: u32) {
        if !self.wins.contains_key(&id) {
            return;
        }
        self.mark_win(id);
        self.wins.remove(&id);
        self.stack.retain(|&w| w != id);
        if matches!(self.drag, Some(Drag::Move { win, .. } | Drag::Resize { win, .. } | Drag::App(win)) if win == id)
        {
            self.drag = None;
        }
        if self.focus == Some(id) {
            self.focus = None;
            let next = self
                .stack
                .iter()
                .rev()
                .copied()
                .find(|w| self.wins.get(w).is_some_and(Win::decorated));
            match next {
                Some(n) => self.raise(n),
                None => self.say_title(),
            }
        }
    }

    /// Puts a window on top with the keyboard.
    fn raise(&mut self, id: u32) {
        self.stack.retain(|&w| w != id);
        self.stack.push(id);
        if let Some(old) = self.focus.replace(id)
            && old != id
        {
            self.mark_win(old);
        }
        self.mark_win(id);
        self.tell_agent(&Message::Focus { window: id });
        self.say_title();
    }

    fn say_title(&mut self) {
        let title = self
            .focus
            .and_then(|f| self.wins.get(&f))
            .map(|w| w.title.clone())
            .unwrap_or_default();
        if title != self.title {
            self.title.clone_from(&title);
            self.events.push(FromViewer::Name(title));
        }
    }

    // ---------------------------------------------------------- from the user

    /// The program to run (sent once the agent is up).
    pub fn program(&mut self, argv: Vec<String>) {
        self.argv = argv;
    }

    pub fn clipboard_rules(&mut self, to_host: bool, from_host: bool) {
        self.clip = (to_host, from_host);
        self.tell_agent(&Message::ClipboardRules {
            send: from_host,
            selection: false,
        });
    }

    pub fn clipboard(&mut self, text: &str) {
        if self.clip.0
            && let Some(text) = clip_text(text)
        {
            self.tell_agent(&Message::Clipboard { text });
        }
    }

    pub fn keys(&mut self, keys: Keys) {
        for (down, keysym) in keys {
            self.tell_agent(&Message::Key { keysym, down });
        }
    }

    /// The pane is now this size.
    pub fn resize(&mut self, width: u16, height: u16) {
        let (width, height) = clamp_size(width, height);
        if (width, height) == (self.width, self.height) {
            return;
        }
        self.width = width;
        self.height = height;
        self.pixels = vec![DESK; usize::from(width) * usize::from(height)];
        let m = self.monitors();
        self.tell_agent(&m);
        // Windows filling the pane follow it.
        let full: Vec<u32> = self
            .wins
            .iter()
            .filter(|(_, w)| w.restore.is_some())
            .map(|(&id, _)| id)
            .collect();
        for id in full {
            self.place(id, 0, BAR, i32::from(width), i32::from(height) - BAR);
        }
        if self.greeted {
            self.events.push(FromViewer::Size { width, height });
            self.mark((0, 0, i32::from(width), i32::from(height)));
        }
    }

    /// Moves and sizes a window, here and on the host.
    fn place(&mut self, id: u32, x: i32, y: i32, w: i32, h: i32) {
        let side = |v: i32| {
            u16::try_from(v.clamp(1, i32::from(ferostream_proto::MAX_WINDOW_SIDE))).unwrap_or(1)
        };
        let (w, h) = (side(w), side(h));
        self.mark_win(id);
        let Some(win) = self.wins.get_mut(&id) else {
            return;
        };
        win.x = x;
        win.y = y;
        win.fb.resize(w, h);
        self.mark_win(id);
        self.tell_agent(&Message::WindowMove {
            window: id,
            x,
            y,
            width: w,
            height: h,
        });
    }

    /// Fills the pane with a window, or puts it back as it was.
    fn toggle_full(&mut self, id: u32) {
        let Some(w) = self.wins.get_mut(&id) else {
            return;
        };
        match w.restore.take() {
            Some((x, y, rw, rh)) => self.place(id, x, y, i32::from(rw), i32::from(rh)),
            None => {
                w.restore = Some((w.x, w.y, w.fb.width, w.fb.height));
                let (pw, ph) = (i32::from(self.width), i32::from(self.height));
                self.place(id, 0, BAR, pw, ph - BAR);
            }
        }
    }

    fn hit(&self, px: i32, py: i32) -> Hit {
        // Menus and the like are above everything.
        let order = self
            .stack
            .iter()
            .rev()
            .filter(|id| self.wins.get(id).is_some_and(|w| !w.decorated()))
            .chain(
                self.stack
                    .iter()
                    .rev()
                    .filter(|id| self.wins.get(id).is_some_and(Win::decorated)),
            );
        for &id in order {
            let Some(w) = self.wins.get(&id) else {
                continue;
            };
            let (x, y, ww, wh) = (w.x, w.y, w.w(), w.h());
            if px >= x && px < x + ww && py >= y && py < y + wh {
                return Hit::App(id, px - x, py - y);
            }
            if !w.decorated() {
                continue;
            }
            if px >= x && px < x + ww && py >= y - BAR && py < y {
                return if px >= x + ww - BAR {
                    Hit::Close(id)
                } else {
                    Hit::Bar(id)
                };
            }
            if w.restore.is_none() {
                let right = px >= x + ww && px < x + ww + EDGE && py >= y && py < y + wh + EDGE;
                let bottom = py >= y + wh && py < y + wh + EDGE && px >= x && px < x + ww + EDGE;
                if right || bottom {
                    return Hit::Resize(id, px >= x + ww, py >= y + wh);
                }
            }
        }
        Hit::Nothing
    }

    /// The pointer, as the VNC viewer gets it: buttons as bits (left,
    /// middle, right, wheel up, wheel down) and where on the desktop.
    pub fn pointer(&mut self, buttons: u8, x: u16, y: u16) {
        let (x, y) = (i32::from(x), i32::from(y));
        let pressed = buttons & !self.buttons;
        let released = self.buttons & !buttons;
        self.buttons = buttons;
        let moved = (x, y) != self.pointer;
        self.pointer = (x, y);

        match self.drag {
            Some(Drag::Move { win, dx, dy }) => {
                if let Some(w) = self.wins.get(&win) {
                    let (nx, ny) = ((x - dx).max(-w.w() + BAR * 2), (y - dy).max(BAR));
                    if (nx, ny) != (w.x, w.y) {
                        self.mark_win(win);
                        if let Some(w) = self.wins.get_mut(&win) {
                            w.x = nx;
                            w.y = ny;
                        }
                        self.mark_win(win);
                    }
                }
                if released & 1 != 0 {
                    self.drag = None;
                    if let Some(w) = self.wins.get(&win) {
                        let (wx, wy, ww, wh) = (w.x, w.y, w.w(), w.h());
                        self.place(win, wx, wy, ww, wh);
                    }
                }
                return;
            }
            Some(Drag::Resize {
                win,
                right,
                bottom,
                w: ow,
                h: oh,
            }) => {
                if let Some(w) = self.wins.get(&win) {
                    let nw = if right { (x - w.x).max(BAR * 3) } else { ow };
                    let nh = if bottom { (y - w.y).max(BAR) } else { oh };
                    let (wx, wy) = (w.x, w.y);
                    self.mark((wx, wy - BAR, wx + ow.max(nw) + EDGE, wy + oh.max(nh) + EDGE));
                    self.drag = Some(Drag::Resize {
                        win,
                        right,
                        bottom,
                        w: nw,
                        h: nh,
                    });
                    if released & 1 != 0 {
                        self.drag = None;
                        self.place(win, wx, wy, nw, nh);
                    }
                } else {
                    self.drag = None;
                }
                return;
            }
            _ => {}
        }

        let hit = self.hit(x, y);
        if pressed & 0b111 != 0 && !matches!(self.drag, Some(Drag::App(_))) {
            match hit {
                Hit::Close(id) if pressed & 1 != 0 => {
                    self.tell_agent(&Message::WindowClose { window: id });
                    return;
                }
                Hit::Bar(id) if pressed & 1 != 0 => {
                    self.raise(id);
                    let now = Instant::now();
                    let double = self
                        .last_bar_click
                        .is_some_and(|(w, at)| w == id && now - at < DOUBLE_CLICK);
                    if double {
                        self.last_bar_click = None;
                        self.toggle_full(id);
                    } else if let Some(w) = self.wins.get(&id) {
                        self.last_bar_click = Some((id, now));
                        self.drag = Some(Drag::Move {
                            win: id,
                            dx: x - w.x,
                            dy: y - w.y,
                        });
                    }
                    return;
                }
                Hit::Resize(id, right, bottom) if pressed & 1 != 0 => {
                    self.raise(id);
                    if let Some(w) = self.wins.get(&id) {
                        self.drag = Some(Drag::Resize {
                            win: id,
                            right,
                            bottom,
                            w: w.w(),
                            h: w.h(),
                        });
                    }
                    return;
                }
                Hit::App(id, ..) => {
                    if self.wins.get(&id).is_some_and(Win::decorated) && self.focus != Some(id) {
                        self.raise(id);
                    }
                    self.drag = Some(Drag::App(id));
                }
                Hit::Nothing => {
                    if let Some(old) = self.focus.take() {
                        self.mark_win(old);
                        self.tell_agent(&Message::Focus { window: 0 });
                        self.say_title();
                    }
                    return;
                }
                _ => return,
            }
        }

        // To the program: the window holding the pointer, else the one
        // under it.
        let target = match (self.drag, hit) {
            (Some(Drag::App(id)), _) => Some(id),
            (_, Hit::App(id, ..)) => Some(id),
            _ => None,
        };
        let Some(id) = target else {
            return;
        };
        let Some((wx, wy)) = self.wins.get(&id).map(|w| (w.x, w.y)) else {
            return;
        };
        let (rx, ry) = (x - wx, y - wy);
        if moved {
            self.tell_agent(&Message::PointerMove {
                window: id,
                x: rx,
                y: ry,
            });
        }
        for bit in 0..5u8 {
            let mask = 1 << bit;
            let down = pressed & mask != 0;
            if down || released & mask != 0 {
                self.tell_agent(&Message::PointerButton {
                    window: id,
                    x: rx,
                    y: ry,
                    button: bit + 1,
                    down,
                });
            }
        }
        if buttons & 0b111 == 0 && matches!(self.drag, Some(Drag::App(_))) {
            self.drag = None;
        }
    }

    // -------------------------------------------------------------- drawing

    /// Draws what changed into the desktop and passes it on.
    fn draw(&mut self) -> Option<Rect> {
        let r = self.dirty.take()?;
        let (pw, ph) = (i32::from(self.width), i32::from(self.height));
        let (l, t, rr, b) = (r.0.max(0), r.1.max(0), r.2.min(pw), r.3.min(ph));
        if l >= rr || t >= b {
            return None;
        }
        let clip = (l, t, rr, b);
        for y in t..b {
            let row = usize::try_from(y * pw).unwrap_or(0);
            if let Some(px) = self.pixels.get_mut(
                row + usize::try_from(l).unwrap_or(0)..row + usize::try_from(rr).unwrap_or(0),
            ) {
                px.fill(DESK);
            }
        }
        let order: Vec<u32> = self
            .stack
            .iter()
            .filter(|id| self.wins.get(id).is_some_and(Win::decorated))
            .chain(
                self.stack
                    .iter()
                    .filter(|id| self.wins.get(id).is_some_and(|w| !w.decorated())),
            )
            .copied()
            .collect();
        for id in order {
            self.draw_win(id, clip);
        }
        if let Some(Drag::Resize { win, w, h, .. }) = self.drag
            && let Some(wn) = self.wins.get(&win)
        {
            let (x, y) = (wn.x, wn.y);
            self.outline((x, y - BAR, x + w, y + h), clip);
        }
        Some(clip)
    }

    fn put(&mut self, x: i32, y: i32, c: u32, clip: Rect) {
        if x >= clip.0 && x < clip.2 && y >= clip.1 && y < clip.3 {
            let i = usize::try_from(y * i32::from(self.width) + x).unwrap_or(usize::MAX);
            if let Some(p) = self.pixels.get_mut(i) {
                *p = c;
            }
        }
    }

    fn fill(&mut self, r: Rect, c: u32, clip: Rect) {
        let (l, t, rr, b) = (
            r.0.max(clip.0),
            r.1.max(clip.1),
            r.2.min(clip.2),
            r.3.min(clip.3),
        );
        let pw = i32::from(self.width);
        for y in t..b {
            let row = y * pw;
            if let (Ok(s), Ok(e)) = (usize::try_from(row + l), usize::try_from(row + rr))
                && let Some(px) = self.pixels.get_mut(s..e)
            {
                px.fill(c);
            }
        }
    }

    fn outline(&mut self, r: Rect, clip: Rect) {
        self.fill((r.0, r.1, r.2, r.1 + 2), OUTLINE, clip);
        self.fill((r.0, r.3 - 2, r.2, r.3), OUTLINE, clip);
        self.fill((r.0, r.1, r.0 + 2, r.3), OUTLINE, clip);
        self.fill((r.2 - 2, r.1, r.2, r.3), OUTLINE, clip);
    }

    fn draw_win(&mut self, id: u32, clip: Rect) {
        let Some(w) = self.wins.get(&id) else {
            return;
        };
        let (x, y, ww, wh) = (w.x, w.y, w.w(), w.h());
        let decorated = w.decorated();
        let active = self.focus == Some(id);
        let title: Vec<char> = w.title.chars().collect();
        // The window's pixels.
        let (l, t, r, b) = (
            x.max(clip.0),
            y.max(clip.1),
            (x + ww).min(clip.2),
            (y + wh).min(clip.3),
        );
        let pw = i32::from(self.width);
        for py in t..b {
            let src = usize::try_from(((py - y) * ww + (l - x)) * 4).unwrap_or(usize::MAX);
            let n = usize::try_from(r - l).unwrap_or(0);
            let dst = usize::try_from(py * pw + l).unwrap_or(usize::MAX);
            if let (Some(s), Some(d)) = (
                w.fb.pixels.get(src..src + n * 4),
                self.pixels.get_mut(dst..dst + n),
            ) {
                for (o, &[b, g, r, _]) in d.iter_mut().zip(s.as_chunks::<4>().0) {
                    *o = u32::from_le_bytes([b, g, r, 0]);
                }
            }
        }
        if !decorated {
            return;
        }
        // The title bar: the title, and the close box on the right.
        let bar = (x, y - BAR, x + ww, y);
        self.fill(bar, if active { BAR_ACTIVE } else { BAR_IDLE }, clip);
        let cb = (x + ww - BAR, y - BAR, x + ww, y);
        if active {
            self.fill(cb, CLOSE_ACTIVE, clip);
        }
        let ink = if active { TEXT_ACTIVE } else { TEXT_IDLE };
        for i in 0..10 {
            let (cx, cy) = (cb.0 + 6 + i, cb.1 + 6 + i);
            self.put(cx, cy, ink, clip);
            self.put(cx + 1, cy, ink, clip);
            self.put(cb.0 + 15 - i, cy, ink, clip);
            self.put(cb.0 + 16 - i, cy, ink, clip);
        }
        let room = usize::try_from((ww - BAR - 12) / 8).unwrap_or(0);
        let mut tx = x + 6;
        let ty = y - BAR + 7;
        let shown: Vec<char> = if title.len() > room {
            let keep = room.saturating_sub(1);
            title.iter().take(keep).copied().chain(['~']).collect()
        } else {
            title
        };
        for c in shown {
            let glyph = glyph(c);
            for (gy, row) in glyph.iter().enumerate() {
                for gx in 0..8 {
                    if row & (1 << gx) != 0 {
                        self.put(tx + gx, ty + i32::try_from(gy).unwrap_or(0), ink, clip);
                    }
                }
            }
            tx += 8;
        }
    }

    /// Sends what is waiting: bytes for the agent, events, changed pixels.
    pub fn flush(&mut self, out: &mut impl Write) -> io::Result<()> {
        let net = std::mem::take(&mut self.net);
        for chunk in net.chunks(MAX_NET) {
            send(out, &FromViewer::Net(chunk.to_vec()))?;
        }
        for e in std::mem::take(&mut self.events) {
            send(out, &e)?;
        }
        if self.greeted
            && !self.failed
            && let Some((l, t, r, b)) = self.draw()
        {
            let pw = usize::from(self.width);
            let (l, t, r, b) = (
                usize::try_from(l).unwrap_or(0),
                usize::try_from(t).unwrap_or(0),
                usize::try_from(r).unwrap_or(0),
                usize::try_from(b).unwrap_or(0),
            );
            let mut data = Vec::with_capacity((r - l) * (b - t));
            for y in t..b {
                data.extend_from_slice(self.pixels.get(y * pw + l..y * pw + r).unwrap_or_default());
            }
            let side = |v: usize| u16::try_from(v).unwrap_or(0);
            send_pixels(out, (side(l), side(t), side(r - l)), &data)?;
        }
        Ok(())
    }
}

fn clamp_size(width: u16, height: u16) -> (u16, u16) {
    (width.clamp(320, SCREEN.0), height.clamp(200, SCREEN.1))
}

/// An 8x8 glyph, rows top to bottom, bit 0 the leftmost pixel.
fn glyph(c: char) -> [u8; 8] {
    let i = usize::try_from(u32::from(c)).unwrap_or(0);
    font8x8::legacy::BASIC_LEGACY
        .get(i)
        .copied()
        .filter(|_| (0x20..0x7f).contains(&i))
        .unwrap_or(font8x8::legacy::BASIC_LEGACY[usize::from(b'?')])
}

/// A remote app session: runs until the window closes the pipe, the
/// connection ends or the program ends.
pub fn session(
    mut input: impl Read,
    mut output: impl Write,
    (width, height): (u16, u16),
) -> io::Result<()> {
    let mut desk = Desk::new(width, height);
    let mut decoder = Decoder::new(false);
    let mut keyboard = Keyboard::default();
    let mut found = Vec::new();
    while let Some(msg) = next(&mut input, &mut output)? {
        match msg {
            ToViewer::Net(bytes) => {
                let r = decoder.push(&bytes, &mut found);
                for o in found.drain(..) {
                    match o {
                        Output::Upload(arch) => desk.events.push(FromViewer::Upload(arch)),
                        Output::Message(m) => desk.agent(m),
                    }
                }
                if let Err(e) = r {
                    desk.fail(format!(
                        "The remote app's host sent something FeroShell could not read: {e}"
                    ));
                }
            }
            ToViewer::Closed => {
                let why = if desk.greeted {
                    "The remote app's connection closed."
                } else {
                    "The host ended the connection before the FeroStream agent started."
                };
                desk.fail(why.into());
            }
            ToViewer::Program(argv) => desk.program(argv),
            ToViewer::Key {
                vk,
                scan,
                extended,
                down,
            } => {
                let k = keyboard.key(vk, extended, scan, down);
                desk.keys(k);
            }
            ToViewer::Char(c) => {
                let k = keyboard.char(c);
                desk.keys(k);
            }
            ToViewer::Release => {
                let k = keyboard.release_all();
                desk.keys(k);
            }
            ToViewer::Pointer { buttons, x, y } => desk.pointer(buttons, x, y),
            ToViewer::Resize { width, height } => desk.resize(width, height),
            ToViewer::Clipboard(text) => desk.clipboard(&text),
            ToViewer::ClipboardRules { to_host, from_host } => {
                desk.clipboard_rules(to_host, from_host);
            }
            ToViewer::Start { .. }
            | ToViewer::User(_)
            | ToViewer::Password(_)
            | ToViewer::PinnedFingerprint(_) => {}
        }
        desk.flush(&mut output)?;
        if desk.failed {
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests;
