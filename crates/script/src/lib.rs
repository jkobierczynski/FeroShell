// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! FeroShell's scripts, without any I/O but the scripts folder: what a
//! script is ([`steps`]), its file ([`file`]), the folder of them
//! ([`store`]) and host patterns ([`pattern`]). The app runs them.

pub mod file;
pub mod library;
pub mod pattern;
pub mod record;
pub mod runner;
pub mod steps;
pub mod store;
pub mod text;
pub mod trigger;

pub use steps::{Snippet, Step};
