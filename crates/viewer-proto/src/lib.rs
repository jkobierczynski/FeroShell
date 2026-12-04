// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
// Ported from FeroSSH's viewer crate (MIT OR Apache-2.0, same author).

//! What FeroShell's window and its desktop viewer process share: the pipe
//! protocol between them ([`pipe`]), the screen the window draws from the
//! viewer's frames ([`framebuffer`]) and the key translation for VNC
//! ([`keysym`]).
//!
//! The VNC and RDP clients themselves are in the `feroshell-viewer`
//! process (the `viewer/` workspace beside this one): they decode what the
//! server sends, so they run sandboxed, with no network or files, and the
//! window passes them the server's bytes.

pub mod framebuffer;
pub mod keysym;
pub mod pipe;

/// The largest remote screen side, in pixels.
pub const MAX_SIDE: u16 = 8192;
/// The most pixels a remote screen may have: an 8K screen.
pub const MAX_PIXELS: usize = 7680 * 4320;

/// A pixel from its low three bytes, blue first: `0x00RRGGBB`.
pub(crate) fn rgb(&[b, g, r, _]: &[u8; 4]) -> u32 {
    u32::from_le_bytes([b, g, r, 0])
}
