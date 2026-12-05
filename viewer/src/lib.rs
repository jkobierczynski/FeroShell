// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
// Ported from FeroSSH's viewer crate (MIT OR Apache-2.0, same author).

//! The built-in desktop viewer's protocol code: VNC (RFB, RFC 6143) and
//! RDP clients, and the pipe protocol between FeroShell's window and the
//! sandboxed viewer process.
//!
//! FeroShell built with the app's `desktop` feature (on by default) uses
//! this crate, in its `feroshell-viewer` process.
//!
//! The pieces, from the network inwards:
//!
//! - [`vnc::Client`] and the RDP session in `rdp` read what the server
//!   sends and decode it into pixels. They run in the viewer process,
//!   sandboxed without network or file access, so a bug in a decoder
//!   reaches nothing worth having.
//! - [`viewer::run`] is that process: it reads the server's bytes from
//!   the window over a pipe, and sends back decoded rectangles and the
//!   bytes for the server, framed as [`pipe`] describes.
//! - [`framebuffer::Framebuffer`] is the window's copy of the remote
//!   screen. It trusts nothing the viewer says: every rectangle is checked
//!   against the screen before it is drawn.
//! - [`keysym`] turns keys into the X keysyms VNC sends; RDP sends the
//!   keys' scan codes. Keys travel as Windows virtual-key and scan codes on
//!   every platform: the window translates its toolkit's keys to them.
//!
//! The window only ever connects the viewer to the server through an SSH
//! tunnel: VNC's own security (none, or the DES "VNC password") is no
//! protection on an open network, and the RDP server's TLS certificate is
//! not checked against anything (the SSH host key already identified the
//! machine).

pub use feroshell_viewer_proto::{MAX_PIXELS, MAX_SIDE, framebuffer, keysym, pipe};

#[cfg(feature = "rdp")]
pub mod rdp;
#[cfg(feature = "rdp")]
mod rdp_guard;
#[cfg(feature = "stream")]
pub mod stream;
pub mod viewer;
#[cfg(feature = "vnc")]
pub mod vnc;
#[cfg(feature = "vnc")]
mod zrle;

/// A pixel from its low three bytes, blue first: `0x00RRGGBB`.
pub(crate) fn rgb(&[b, g, r, _]: &[u8; 4]) -> u32 {
    u32::from_le_bytes([b, g, r, 0])
}
