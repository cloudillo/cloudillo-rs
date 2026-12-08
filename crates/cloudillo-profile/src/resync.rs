// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! `POST /api/profiles/resync` — force-refresh every profile a tenant has a relationship with.
//!
//! The nightly [`crate::sync::ProfileRefreshBatchTask`] is node-wide, only touches profiles
//! stale for 24h, caps each run and gives up on profiles failing for a week. This is the
//! manual counterpart for one tenant: every following / follower / connected profile,
//! never-synced stubs and abandoned ones included, is re-fetched without an etag (so pictures
//! re-sync too). One run covers at most [`RESYNC_MAX_PROFILES`], least recently synced first.
//!
//! Gated by `require_leader` (route in `cloudillo/src/routes/tables/profile.rs`). Throttled
//! twice: the scheduler key dedups a press during a run, and `profile.resync_at` enforces a
//! cooldown between runs. The outcome arrives as a `profileResyncDone` message on the
//! tenant's WebSocket bus: `{ ok, refreshed, notModified, errors }`.

use crate::prelude::*;
use cloudillo_core::scheduler::{Task, TaskId};
use cloudillo_core::settings::SettingValue;
use cloudillo_types::types::{ApiResponse, TaskAccepted};

use async_trait::async_trait;
use axum::{Json, extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Minimum seconds between two manual re-syncs of one tenant.
const RESYNC_COOLDOWN_SECS: i64 = 3600;
/// Tenant setting holding the last manual re-sync request (unix seconds).
const RESYNC_AT_KEY: &str = "profile.resync_at";
/// Most profiles one run refreshes.
const RESYNC_MAX_PROFILES: u32 = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileResyncTask {
	pub tn_id: TnId,
}

#[async_trait]
impl Task<App> for ProfileResyncTask {
	fn kind() -> &'static str {
		"profile.resync"
	}
	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		let task: ProfileResyncTask = serde_json::from_str(ctx)?;
		Ok(Arc::new(task))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(serde_json::to_string(self)?)
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		let tn_id = self.tn_id;
		let id_tags =
			match app.meta_adapter.list_related_profile_tags(tn_id, RESYNC_MAX_PROFILES).await {
				Ok(id_tags) => id_tags,
				Err(e) => {
					warn!(tn_id = %tn_id, error = %e, "Profile resync: listing failed");
					notify(app, tn_id, serde_json::json!({ "ok": false })).await;
					return Err(e);
				}
			};
		let items = id_tags.into_iter().map(|id_tag| (tn_id, id_tag, None)).collect();
		let crate::sync::RefreshTally { refreshed, not_modified, errors } =
			crate::sync::refresh_many(app, items).await;

		info!(
			tn_id = %tn_id,
			refreshed, not_modified, errors, "Profile resync complete"
		);
		notify(
			app,
			tn_id,
			serde_json::json!({
				"ok": true,
				"refreshed": refreshed,
				"notModified": not_modified,
				"errors": errors,
			}),
		)
		.await;
		Ok(())
	}
}

/// `profileResyncDone` WS message plus a `system.task` notification.
async fn notify(app: &App, tn_id: TnId, data: serde_json::Value) {
	let ok = data["ok"].as_bool().unwrap_or(false);
	let summary = data["refreshed"].as_u64().map(|refreshed| {
		let errors = data["errors"].as_u64().unwrap_or(0);
		format!("{refreshed} profiles refreshed, {errors} errors")
	});
	cloudillo_core::ws_broadcast::notify_tenant(app, tn_id, "profileResyncDone", data).await;
	cloudillo_core::notify::notify_system_task(app, tn_id, "resync", ok, summary).await;
}

/// POST /api/profiles/resync — schedule a full profile re-sync for the calling tenant.
///
/// Answers 429 `E-RATE-LIMITED` (details `{ level: "profile.resync", retryAfter }`) within
/// [`RESYNC_COOLDOWN_SECS`] of the previous request. A press while a run is pending gets
/// the same task back through the per-tenant scheduler key. No retry policy: a failed
/// run is reported, and the user can press again after the cooldown.
#[axum::debug_handler]
pub async fn post_profile_resync(
	State(app): State<App>,
	tn_id: TnId,
) -> ClResult<(StatusCode, Json<ApiResponse<TaskAccepted>>)> {
	let now = Timestamp::now().0;
	let resync_at = app.settings.get_int(tn_id, RESYNC_AT_KEY).await?;
	// A stamp in the future (clock went backwards) counts as the cooldown being over.
	let elapsed = now - resync_at;
	if (0..RESYNC_COOLDOWN_SECS).contains(&elapsed) {
		return Err(Error::RateLimited {
			level: "profile.resync",
			retry_after_secs: u64::try_from(RESYNC_COOLDOWN_SECS - elapsed).unwrap_or(0),
		});
	}

	// Claim the cooldown before scheduling, so a failed schedule can't be retried in a tight
	// loop past it; on failure the previous value is restored. Concurrent presses that both
	// pass the check share one task through the scheduler key, so no lock is needed.
	app.settings.set_system(tn_id, RESYNC_AT_KEY, SettingValue::Int(now)).await?;
	let scheduled = app
		.scheduler
		.task(Arc::new(ProfileResyncTask { tn_id }))
		.key(format!("profile.resync:{}", tn_id.0))
		.now()
		.await;
	let task_id = match scheduled {
		Ok(id) => id,
		Err(e) => {
			let restore = SettingValue::Int(resync_at);
			if let Err(re) = app.settings.set_system(tn_id, RESYNC_AT_KEY, restore).await {
				warn!(tn_id = %tn_id, error = %re, "Profile resync: restoring cooldown failed");
			}
			return Err(e);
		}
	};

	info!(tn_id = %tn_id, %task_id, "Profile resync requested");

	Ok((StatusCode::ACCEPTED, Json(ApiResponse::new(TaskAccepted { task_id }))))
}

// vim: ts=4
