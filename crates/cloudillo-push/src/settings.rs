// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Notification settings registration
//!
//! All `notify.*` settings live here — push (`notify.push.*`) and email
//! (`notify.email.*`) preferences share one registration call by design,
//! since they are user-facing notification routing toggles for the same
//! underlying events. `cloudillo-push` owns the unified "notifications"
//! subsystem; do not split these into `cloudillo-email::settings` without
//! also moving the dispatcher boundary.

use crate::prelude::*;
use cloudillo_core::settings::{
	PermissionLevel, SettingDefinition, SettingScope, SettingValue, SettingsRegistry,
};

/// Register all push notification settings
pub fn register_settings(registry: &mut SettingsRegistry) -> ClResult<()> {
	// Server-wide off switch, above every tenant's `notify.push`: false refuses new
	// subscriptions and sends nothing (`handler::post_subscription`, `send::send_to_tenant`).
	registry.register(
		SettingDefinition::builder("notify.push_allowed")
			.description("Allow push notifications on this server")
			.default(SettingValue::Bool(true))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Master switch for push notifications
	registry.register(
		SettingDefinition::builder("notify.push")
			.description("Enable push notifications")
			.default(SettingValue::Bool(true))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.build()?,
	)?;

	// Master switch for email notifications (opt-in)
	registry.register(
		SettingDefinition::builder("notify.email")
			.description("Enable email notifications")
			.default(SettingValue::Bool(false))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.build()?,
	)?;

	// Category toggles of the notification inbox (`notify::category_of`).
	for (category, label, push_default) in [
		// Direct messages (MSG). By email, when the user is offline, the grouped offline
		// throttle decides whether an enabled message actually emails (`notify::notify_message`).
		("messages", "direct messages", true),
		("connections", "connection requests", true),
		("files", "shared files", true),
		("invites", "invitations and join requests", true),
		("mentions", "mentions", true),
		("social", "comments, reactions, follows and badges", false),
		("signins", "sign-ins from a new network", true),
		("calendar", "calendar reminders", true),
		("system", "system and background task events", false),
	] {
		registry.register(
			SettingDefinition::builder(format!("notify.push.{category}"))
				.description(format!("Push notifications for {label}"))
				.default(SettingValue::Bool(push_default))
				.scope(SettingScope::Tenant)
				.permission(PermissionLevel::User)
				.build()?,
		)?;
		registry.register(
			SettingDefinition::builder(format!("notify.email.{category}"))
				.description(format!("Email notifications for {label}"))
				.default(SettingValue::Bool(push_default))
				.scope(SettingScope::Tenant)
				.permission(PermissionLevel::User)
				.build()?,
		)?;
	}

	Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
	use super::*;
	use crate::notify::category_of;
	use cloudillo_core::settings::DefinitionMatch;

	#[test]
	fn every_category_has_push_and_email_keys() {
		let mut reg = SettingsRegistry::new();
		register_settings(&mut reg).unwrap();
		let reg = reg.freeze();
		let exact = |key: &str| matches!(reg.get_match(key), Some(DefinitionMatch::Exact(_)));
		// One kind per `category_of` arm, except `security`.
		for kind in [
			"action.CONN",
			"action.FSHR",
			"action.INVT",
			"msg.mention",
			"msg",
			"action.REACT",
			"calendar.alarm",
			"system.quota",
			"security.login",
		] {
			let cat = category_of(kind);
			assert!(exact(&format!("notify.push.{cat}")), "notify.push.{cat}");
			assert!(exact(&format!("notify.email.{cat}")), "notify.email.{cat}");
		}
		// Security notifications always go out: no toggle.
		assert_eq!(category_of("security.passkey"), "security");
		assert!(!exact("notify.push.security"));
		assert!(!exact("notify.email.security"));
	}
}

// vim: ts=4
