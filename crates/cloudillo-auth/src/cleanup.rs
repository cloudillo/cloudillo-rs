// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Periodic cleanup task for expired auth data (API keys, verification codes) and for
//! related-action tokens orphaned by an unverified `/api/inbox` bundle.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use cloudillo_core::scheduler::{Task, TaskId};

use crate::prelude::*;

/// Cleanup task for expired authentication data
///
/// Removes expired API keys and verification codes, and warns about API keys expiring soon.
/// Scheduled to run daily at 3 AM via cron.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthCleanupTask;

#[async_trait]
impl Task<App> for AuthCleanupTask {
	fn kind() -> &'static str {
		"auth.cleanup"
	}

	fn build(_id: TaskId, _context: &str) -> ClResult<Arc<dyn Task<App>>> {
		Ok(Arc::new(AuthCleanupTask))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(String::new())
	}

	fn kind_of(&self) -> &'static str {
		"auth.cleanup"
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		info!("Running auth cleanup task");

		// Cleanup expired API keys
		match app.auth_adapter.cleanup_expired_api_keys().await {
			Ok(count) => {
				if count > 0 {
					info!("Cleaned up {} expired API keys", count);
				}
			}
			Err(e) => {
				warn!("Failed to cleanup expired API keys: {}", e);
			}
		}

		// Warn once about keys expiring within 14 days; a PATCH that moves the expiry re-arms it.
		match app.auth_adapter.list_api_keys_expiring(Timestamp::from_now(14 * 86400)).await {
			Ok(keys) => {
				for (tn_id, key) in keys {
					let data = serde_json::json!({
						"summary": key.name.as_deref().unwrap_or(&key.key_prefix),
						"keyId": key.key_id,
						"expiresAt": key.expires_at,
					});
					let kind = "security.apikey.expiring";
					crate::handler::notify_security(app, tn_id, kind, data).await;
					if let Err(e) = app.auth_adapter.mark_api_key_expiry_warned(key.key_id).await {
						warn!("Failed to mark API key {} expiry warned: {}", key.key_id, e);
					}
				}
			}
			Err(e) => {
				warn!("Failed to list expiring API keys: {}", e);
			}
		}

		// Cleanup expired verification codes
		match app.auth_adapter.cleanup_expired_verification_codes().await {
			Ok(count) => {
				if count > 0 {
					info!("Cleaned up {} expired verification codes", count);
				}
			}
			Err(e) => {
				warn!("Failed to cleanup expired verification codes: {}", e);
			}
		}

		// Related-action tokens orphaned by an unverified `/api/inbox` bundle. Seven days is
		// well past any legitimate wait for a main action to arrive.
		let cutoff = Timestamp::from_now(-7 * 24 * 3600);
		match app.meta_adapter.cleanup_orphaned_action_tokens(cutoff).await {
			Ok(count) => {
				if count > 0 {
					info!("Cleaned up {} orphaned action tokens", count);
				}
			}
			Err(e) => {
				warn!("Failed to cleanup orphaned action tokens: {}", e);
			}
		}

		// Cleanup expired QR login sessions
		if let Ok(store) = app.ext::<crate::qr_login::QrLoginStore>() {
			let count = store.cleanup_expired();
			if count > 0 {
				info!("Cleaned up {} expired QR login sessions", count);
			}
		}

		if let Ok(store) = app.ext::<crate::qr_pair::PairStore>() {
			let count = store.cleanup_expired();
			if count > 0 {
				info!("Cleaned up {} expired QR pairing sessions", count);
			}
		}

		if let Ok(store) = app.ext::<crate::totp::MfaStore>() {
			let count = store.cleanup_expired();
			if count > 0 {
				info!("Cleaned up {} expired MFA login/enroll entries", count);
			}
		}
		// Governor maps keep a key per IP and per federated identity ever seen
		app.rate_limiter.retain_recent();
		if let Ok(fails) = app.ext::<crate::audit::LoginFails>() {
			let count = crate::audit::prune_login_fails(fails);
			if count > 0 {
				info!("Cleaned up {} expired failed-login windows", count);
			}
		}

		Ok(())
	}
}

// vim: ts=4
