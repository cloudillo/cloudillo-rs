// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Compatibility suite: frozen per-release corpora that every later release must still honour.
//!
//! - `tokens`: the golden action-token corpus (`corpus/<version>/tokens/`).
//! - `snapshots`: response snapshots of remote-facing endpoints (`corpus/<version>/snapshots/`).
//! - `static_assets`: br-only `dist/` assets served to clients without br (shares this suite's
//!   server).
//! - `static_checks`: source scans, e.g. no `deny_unknown_fields` outside an allowlist.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod server;
mod snapshots;
mod static_assets;
mod static_checks;
mod tokens;
