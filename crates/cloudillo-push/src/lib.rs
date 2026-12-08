// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Push notification module
//!
//! Handles Web Push notifications for offline users.
//!
//! # Features
//!
//! - Push subscription management (register/unregister endpoints)
//! - VAPID authentication (RFC 8292)
//! - Web Push encryption (RFC 8188, 8291)
//! - Per-user notification type settings
//!
//! # Settings
//!
//! Users control which notifications reach them by push / email via settings:
//! - `notify.push` / `notify.email` - Master switches
//! - `notify.{push,email}.<category>` - messages, connections, files, invites, mentions,
//!   social, calendar, system (`security` has no toggle and always pushes)

pub mod handler;
pub mod notify;
pub mod send;
pub mod settings;

mod prelude;

pub use send::{NotificationPayload, PushResult, send_notification, send_to_tenant};

use crate::prelude::*;

pub fn register_settings(
	registry: &mut cloudillo_core::settings::SettingsRegistry,
) -> ClResult<()> {
	settings::register_settings(registry)
}

// vim: ts=4
