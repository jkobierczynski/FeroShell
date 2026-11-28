// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Toolkit-independent glue for the phase 2 UI prototypes.
//!
//! The phase 2 prototypes (egui, and gpui until it was dropped) used exactly the same code for everything
//! that is not drawing or input handling, so that the comparison in
//! `docs/ui-decision.md` measures the toolkits and nothing else:
//!
//! - [`config`]: command-line options
//! - [`session`]: the SSH session on a background tokio runtime
//! - [`input`]: key and paste encoding (xterm sequences)
//! - [`render`]: a styled snapshot of the visible screen
//! - [`selection`]: mouse selection and copying text

pub mod config;
pub mod input;
pub mod render;
pub mod selection;
pub mod session;

pub use config::Config;
pub use session::{SessionHandle, Status};
