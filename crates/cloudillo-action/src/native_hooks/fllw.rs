// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! FLLW (Follow) action native hooks
//!
//! Handles one-way follow relationship:
//! - on_create: Updates local profile when following someone
//! - on_receive: Handles incoming follow/unfollow notifications

use crate::history_sync::schedule_history_sync;
use crate::hooks::{HookContext, HookResult};
use crate::prelude::*;
use cloudillo_types::meta_adapter::UpsertProfileFields;

/// FLLW on_create hook - Handle follow action creation
///
/// Logic:
/// - None (normal follow): Set audience's profile: following=true
/// - DEL (unfollow): Set audience's following=null
pub async fn on_create(app: App, context: HookContext) -> ClResult<HookResult> {
	debug!("Native hook: FLLW on_create for action {}", context.action_id);

	let tn_id = context.tn_id;
	let Some(audience) = &context.audience else {
		warn!("FLLW on_create: No audience specified");
		return Ok(HookResult::default());
	};

	match context.subtype.as_deref() {
		None => {
			// Normal follow: update audience's profile
			info!("FLLW: {} is now following {}", context.issuer, audience);

			// Ensure audience profile exists locally (sync from remote if needed)
			if let Err(e) = cloudillo_core::ensure_profile(&app, tn_id, audience).await {
				warn!(
					"FLLW: Failed to sync audience profile {}: {} - continuing anyway",
					audience, e
				);
			}

			let profile_upsert =
				UpsertProfileFields { following: Patch::Value(true), ..Default::default() };

			if let Err(e) = app.meta_adapter.upsert_profile(tn_id, audience, &profile_upsert).await
			{
				warn!("FLLW: Failed to update audience profile {}: {}", audience, e);
			} else {
				debug!("FLLW: Updated audience profile (following=true)");
			}
			cloudillo_core::schedule_badge_resync(&app, tn_id, audience).await;

			if context.effects.propagate {
				schedule_history_sync(&app, tn_id, audience).await;
			}
		}
		Some("DEL") => {
			// Unfollow: remove follow status
			info!("FLLW:DEL: {} is no longer following {}", context.issuer, audience);

			let profile_upsert =
				UpsertProfileFields { following: Patch::Null, ..Default::default() };

			if let Err(e) = app.meta_adapter.upsert_profile(tn_id, audience, &profile_upsert).await
			{
				warn!("FLLW:DEL: Failed to update audience profile {}: {}", audience, e);
			} else {
				debug!("FLLW:DEL: Updated audience profile (following=null)");
			}
			// `/me` serves badges only from issuers in good standing.
			app.profile_me.invalidate(tn_id);
		}
		Some(subtype) => {
			warn!("FLLW on_create: Unknown subtype '{}', ignoring", subtype);
		}
	}

	Ok(HookResult::default())
}

/// FLLW on_receive hook - Handle incoming follow/unfollow notification
///
/// This hook is called when someone follows or unfollows us.
/// The action itself (stored in DB) represents the follow relationship.
/// We just need to:
/// - Check if user allows followers (`cloudillo_core::settings::ALLOW_FOLLOWERS_SETTING`)
/// - Sync the issuer's profile (the follower) if not already known
/// - Record the directional `follower` flag on the issuer's profile
/// - Log the event for auditing
///
/// Note: Unlike CONN, FLLW doesn't require acceptance - it's a one-way relationship
pub async fn on_receive(app: App, context: HookContext) -> ClResult<HookResult> {
	let tn_id = context.tn_id;
	// A follow of someone else changes nothing here. `refuse_foreign_audience` (process.rs) is
	// skipped for pre-approved and relayed arrivals, so a FLLW bundled in a pre-approved set
	// could otherwise make its issuer our follower. A missing `aud` is refused as well.
	if context.audience.as_deref() != Some(context.tenant_tag.as_str()) {
		info!("FLLW: Ignoring follow from {} not addressed to us", context.issuer);
		return Ok(HookResult {
			continue_processing: false,
			status: Some('D'),
			..Default::default()
		});
	}
	let audience = context.tenant_tag.as_str();

	// Check if target user allows followers
	let allow_followers = app
		.settings
		.get_bool(tn_id, cloudillo_core::settings::ALLOW_FOLLOWERS_SETTING)
		.await
		.unwrap_or(true);

	if !allow_followers {
		// Silently drop rather than PermissionDenied: `allow_followers` is public
		// (`/api/me/full` `settings.allowFollowers`), so an error hides nothing and only
		// invites retry storms. Mirror CONN's ignore-mode: rest the action at 'D' and
		// continue; the post-store pipeline (process.rs) writes this status once.
		info!(
			"FLLW: Ignoring follow from {} - {} does not accept followers",
			context.issuer, audience
		);
		return Ok(HookResult { status: Some('D'), ..Default::default() });
	}

	let mut notify = None;
	match context.subtype.as_deref() {
		None => {
			info!("FLLW: {} started following {}", context.issuer, audience);
			if context.issuer != context.tenant_tag
				&& context.audience.as_deref().is_none_or(|a| a == context.tenant_tag)
			{
				let mut n = context.notification("action.FLLW", serde_json::json!({}));
				n.group_key = Some("fllw".into());
				notify = Some(n);
			}

			// Ensure issuer profile exists locally (sync from remote if needed)
			// This ensures we have info about our new follower
			if let Err(e) = cloudillo_core::ensure_profile(&app, tn_id, &context.issuer).await {
				warn!(
					"FLLW: Failed to sync follower profile {}: {} - continuing anyway",
					context.issuer, e
				);
			}

			// Record the explicit, directional follower flag: the issuer now
			// follows us and should receive our broadcasts.
			let follower_upsert =
				UpsertProfileFields { follower: Patch::Value(true), ..Default::default() };
			if let Err(e) =
				app.meta_adapter.upsert_profile(tn_id, &context.issuer, &follower_upsert).await
			{
				warn!("FLLW: Failed to set follower for {}: {}", context.issuer, e);
			}
		}
		Some("DEL") => {
			info!("FLLW:DEL: {} stopped following {}", context.issuer, audience);

			let follower_upsert =
				UpsertProfileFields { follower: Patch::Null, ..Default::default() };
			if let Err(e) =
				app.meta_adapter.upsert_profile(tn_id, &context.issuer, &follower_upsert).await
			{
				warn!("FLLW:DEL: Failed to clear follower for {}: {}", context.issuer, e);
			}
		}
		Some(subtype) => {
			warn!("FLLW on_receive: Unknown subtype '{}', ignoring", subtype);
		}
	}

	// The action itself is already stored by the action verifier. Beyond that,
	// this hook maintains the directional `follower` flag on the issuer's
	// profile (set above), which is the single source of truth consumed by the
	// broadcast path via `list_follower_tags`.

	Ok(HookResult { notify, ..Default::default() })
}

// vim: ts=4
