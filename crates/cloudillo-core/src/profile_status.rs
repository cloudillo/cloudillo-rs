// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Lifting the automatic `Suspended` profile status on verified contact.

use cloudillo_types::meta_adapter::{ProfileStatus, UpsertProfileFields};

use crate::prelude::*;

/// Only an inbound action whose `iat` is this recent counts as proof of life.
pub const FRESH_CONTACT_SECS: i64 = 3600;

/// The single S → A rule: `Suspended` lifts to `Active`, every other status is left alone.
pub fn lifted(status: Option<ProfileStatus>) -> Patch<ProfileStatus> {
	if status == Some(ProfileStatus::Suspended) {
		Patch::Value(ProfileStatus::Active)
	} else {
		Patch::Undefined
	}
}

/// Lift `Suspended → Active` for `id_tag` (missing row → no-op); failures are logged, not returned.
///
/// Suspended is the automatic "unreachable" state set by `cloudillo_profile::sync::apply_refresh`;
/// the PATCH endpoints refuse `S`, so only sync sets it. Inbound actions call this directly
/// before their permission checks and leave the refresh to post-store, once accepted.
/// `synced_at` is left alone; `apply_refresh` applies [`lifted`] in its own synced/etag upsert.
pub async fn lift_suspended(app: &App, tn_id: TnId, id_tag: &str) {
	log_lift(lift(app, tn_id, id_tag, false).await, id_tag);
}

/// Lift and set `synced_at` to now: the contact refresh's failure path, where the verified
/// contact proves liveness and the bump holds the 24h throttle (also for an Active row).
pub async fn touch_contact_synced(app: &App, tn_id: TnId, id_tag: &str) {
	log_lift(lift(app, tn_id, id_tag, true).await, id_tag);
}

fn log_lift(res: ClResult<()>, id_tag: &str) {
	if let Err(e) = res {
		warn!(id_tag = %id_tag, error = %e, "failed to lift suspended profile");
	}
}

/// A verified contact from `id_tag`: lift its automatic suspension now (callers' role reads must
/// see `Active`), and refresh its profile in the background (throttled to once per 24h). The
/// tenant's own tag is skipped. Used by the auth handler after its credential checks; inbound
/// actions use [`lift_suspended`] plus post-store's refresh instead.
pub async fn lift_and_refresh(app: &App, tn_id: TnId, id_tag: &str) {
	let own = app.meta_adapter.read_tenant(tn_id).await.ok().map(|t| t.id_tag);
	if own.as_deref() == Some(id_tag) {
		return;
	}
	lift_suspended(app, tn_id, id_tag).await;
	let (app, id_tag) = (app.clone(), Box::<str>::from(id_tag));
	tokio::spawn(async move { crate::refresh_on_contact(&app, tn_id, &id_tag).await });
}

async fn lift(app: &App, tn_id: TnId, id_tag: &str, bump_synced: bool) -> ClResult<()> {
	// Read-then-upsert isn't atomic: a concurrent refresh-failure suspend can win; the next
	// verified contact lifts it again.
	let p = match app.meta_adapter.read_profile(tn_id, id_tag).await {
		Ok((_, p)) => p,
		Err(Error::NotFound) => return Ok(()),
		Err(e) => return Err(e),
	};
	let status = lifted(p.status);
	let changed = !status.is_undefined();
	if !changed && !bump_synced {
		return Ok(());
	}
	let synced = if bump_synced { Patch::Value(true) } else { Patch::Undefined };
	let fields = UpsertProfileFields { status, synced, ..Default::default() };
	app.meta_adapter.upsert_profile(tn_id, id_tag, &fields).await?;
	if changed {
		// The status gates whether `/me` serves this peer's badges.
		app.profile_me.invalidate(tn_id);
		info!(id_tag = %id_tag, "Suspended profile lifted");
	}
	Ok(())
}
