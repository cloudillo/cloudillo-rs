// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! `/api/me**`, `/api/profiles/**`, `/api/profiles/batch`, `/api/registrations/**`,
//! `/api/communities`.
//!
//! `/api/me/**` is this node's tenant; `/api/profiles/{idTag}` is every other profile.
//!
//! Also holds `/api/admin/profiles/{idTag}` — it is an `/api/admin` URL but a
//! profile handler under the profile ABAC guard, so it lives with the rest of
//! the `check_perm_profile` family. `routes/tables/admin.rs` cross-references it.
//!
//! ## Method matrix
//!
//! | Path | GET | POST | PUT | PATCH | DELETE |
//! |---|---|---|---|---|---|
//! | `/api/me`                              | `public_discovery()` ᴳ | | | `tenant_profile()` ᴸ | |
//! | `/api/me/full`                         | `recovery_public()` ᴳ | | | | |
//! | `/api/me/app-domain`                   | `public_discovery()` ᴳ | | | | |
//! | `/api/me/image`                        | | | `tenant_profile()` ᴸ ᴮ | | |
//! | `/api/me/cover`                        | | | `tenant_profile()` ᴸ ᴮ | | |
//! | `/api/me/idp-status`                   | `own()` ᴱ | | | | |
//! | `/api/me/idp/resend`                   | | `own()` ᴱ | | | |
//! | `/api/me/summary`                      | `own()` ᴱ | | | | |
//! | `/api/profiles`                        | `own()` ᴱ ᵀ | | | | |
//! | `/api/profiles/batch`                  | `batch()` ᴾ | | | | |
//! | `/api/profiles/resync`                 | | `tenant_profile()` ᴸ | | | |
//! | `/api/profiles/{idTag}`                | `read()` ᶜ | | | `write()` ᶜ | |
//! | `/api/profiles/{idTag}/refresh`        | | `own()` ᴱ | | | |
//! | `/api/profiles/{idTag}/settings`       | `own()` ᴱ | | | | |
//! | `/api/profiles/{idTag}/settings/{name}` | `own()` ᴱ | | `own()` ᴱ | | |
//! | `/api/communities`                     | | `own()` ᴱ | | | |
//! | `/api/registrations`                   | | `registration()` ᴿ | | | |
//! | `/api/registrations/verify`            | | `registration()` ᴿ | | | |
//! | `/api/admin/profiles/{idTag}`          | | | | `admin()` ᶜ | |
//! | `/api/channels`                        | `channels_public()` ᴼ | `channels_admin()` ᴱ | | | |
//! | `/api/channels/{name}`                 | | | | `channels_admin()` ᴱ | `channels_admin()` ᴱ |
//! | `/api/channels/{name}/members`         | `channels_admin()` ᴱ | | | | |
//! | `/api/partners/map`                    | `partners_own()` ᴱ | | | | |
//! | `/api/partners/sync`                   | | `partners_own()` ᴱ | | | |
//!
//! ᴳ public + rate-limited only, ᴼ optional auth under `"general"` — the handler filters
//! by the reader, ᴿ public under the strict `"auth"` bucket,
//! ᶜ auth + ABAC, ᴱ auth only — handler self-enforces, ᴸ `require_leader` (unscoped
//! leader), ᴾ **any valid token,
//! scope ignored** (see [`batch`]). ᴮ carries its own body-limit layer. ᵀ any token
//! lists, but the handler projects per caller tier — only an unscoped leader sees hidden
//! statuses and relationship fields, and connections follow `profile.connection_visibility`
//! (`cloudillo_core::profile_visibility::RequesterTier::from_auth`). The guard
//! on each fn is in `routes/protected.rs` / `routes/public.rs`.
//!
//! `/api/profiles/{idTag}` spans two guards — `GET` under
//! `check_perm_profile("read")`, `PATCH` under `("write")`. They cannot be chained.
//!
//! `/api/me` spans the public and protected tiers: the `GET` is unauthenticated
//! tenant discovery, the `PATCH` edits the **tenant's** record (its name, `x`, images), so
//! it sits under `require_leader` with the other tenant-owned resources: the owner, or a
//! community's leader. A session merely held on the host is not enough.

use axum::{
	Router,
	routing::{get, patch, post, put},
};

use crate::prelude::*;
use crate::routes::policy::upload_body_limit;
use crate::settings;
use cloudillo_profile::{
	channel, community, handler, idp_status, list, media, partners, register, resync, update,
};

/// Profile reads, gated by `check_perm_profile("read")`.
///
/// Every route here **must** capture the subject as `{idTag}` — the guard reads
/// it by name. It extracts `Auth` (no guest path), so this table must sit inside
/// `require_auth`. Other captures are ignored.
pub(crate) fn read() -> Router<App> {
	Router::new().route("/api/profiles/{idTag}", get(list::get_profile_by_id_tag))
}

/// Reduced public profile projection for a set of id_tags, mounted under
/// `cloudillo_core::middleware::require_auth_public_data` — **any valid token
/// reaches this, scope ignored, including a share-link `file:` token.**
///
/// Its own table because it is the only route on that tier, and being alone in a table is
/// what makes the tier's inventory test in `routes/protected.rs` a one-line assertion
/// rather than a judgement call. Do not add routes here to save a table; add a table.
///
/// The admission rule for the tier is on
/// `cloudillo_core::middleware::require_auth_public_data`; the use case and the
/// disclosure it accepts are on `cloudillo_profile::list::get_profiles_batch`.
pub(crate) fn batch() -> Router<App> {
	Router::new().route("/api/profiles/batch", get(list::get_profiles_batch))
}

/// Relationship changes, gated by `check_perm_profile("write")` — the subject
/// must be captured as `{idTag}`.
pub(crate) fn write() -> Router<App> {
	Router::new().route("/api/profiles/{idTag}", patch(update::patch_profile_relationship))
}

/// Tenant-admin profile changes, gated by `check_perm_profile("admin")` — the
/// subject must be captured as `{idTag}`.
pub(crate) fn admin() -> Router<App> {
	Router::new().route("/api/admin/profiles/{idTag}", patch(update::patch_profile_admin))
}

/// Channel administration — authentication only; every handler self-enforces moderator+
/// (`cloudillo_profile::channel::require_moderator`). No `{idTag}` capture, so the
/// `check_perm_profile` family does not fit.
pub(crate) fn channels_admin() -> Router<App> {
	Router::new()
		.route("/api/channels", post(channel::post_channel))
		.route(
			"/api/channels/{name}",
			patch(channel::patch_channel).delete(channel::delete_channel),
		)
		.route("/api/channels/{name}/members", get(channel::list_channel_members))
}

/// The channel porch: rooms the reader may see, each with whether they can enter.
/// Optional auth; the handler filters by visibility and computes the status.
pub(crate) fn channels_public() -> Router<App> {
	Router::new().route("/api/channels", get(channel::list_channels))
}

/// The owner's connection map and its sync trigger. Auth only; handlers require the
/// unscoped tenant owner.
pub(crate) fn partners_own() -> Router<App> {
	Router::new()
		.route("/api/partners/map", get(partners::get_partner_map))
		.route("/api/partners/sync", post(partners::sync_partners))
}

/// The caller's own profile — authentication only, no ABAC guard.
///
/// - `/api/me/idp-status` and `/api/me/idp/resend` are the pull-on-demand IDP
///   onboarding gate. Active only during onboarding (`ui.onboarding === 'verify-idp'`);
///   once cleared, no client should be calling them.
/// - `/api/me/summary` is the caller's per-node status read (new-activity counts, knocks,
///   inbox counts, CONN requests, unread conversations). Every node serves it, to its owner and
///   to proxied community members; the handler gates each field by the caller's tier itself.
/// - `POST /api/communities` creates a community profile (`idTag` in the body).
/// - `POST /api/profiles/{idTag}/refresh` forces an immediate re-sync of the
///   caller's local mirror of `{idTag}`, bypassing the scheduled
///   staleness/abandonment window. Auth-only: the handler checks the caller
///   already tracks `{idTag}` before refreshing (mirrors the
///   `/api/files/{id}/refresh` precedent).
/// - `/api/profiles/{idTag}/settings**` are `{idTag}`'s **own** preferences on this
///   tenant — the first surface here owned by a member rather than the tenant. The
///   handlers admit the profile itself only (leaders and moderators excluded)
///   and refuse scoped tokens outright; see
///   `cloudillo_core::settings::handler::may_access_profile_settings`.
pub(crate) fn own() -> Router<App> {
	Router::new()
		.route("/api/profiles", get(list::list_profiles))
		.route("/api/me/idp-status", get(idp_status::get_me_idp_status))
		.route("/api/me/idp/resend", post(idp_status::post_me_resend_activation))
		.route("/api/me/summary", get(cloudillo_action::summary::get_me_summary))
		.route("/api/communities", post(community::post_community))
		.route("/api/profiles/{idTag}/refresh", post(update::post_profile_refresh))
		.route("/api/profiles/{idTag}/settings", get(settings::handler::list_profile_settings))
		.route(
			"/api/profiles/{idTag}/settings/{name}",
			get(settings::handler::get_profile_setting).put(settings::handler::put_profile_setting),
		)
}

/// The tenant's own profile record (name, `x`, profile and cover image), gated by
/// `require_leader`: the owner, or an unscoped community leader.
pub(crate) fn tenant_profile() -> Router<App> {
	Router::new()
		.route("/api/me", patch(update::patch_own_profile))
		// Profile/cover images are buffered whole into memory (`Bytes`).
		.route("/api/me/image", put(media::put_profile_image).layer(upload_body_limit()))
		.route("/api/me/cover", put(media::put_cover_image).layer(upload_body_limit()))
		.route("/api/profiles/resync", post(resync::post_profile_resync))
}

/// Profile creation. Attack surface: account enumeration, spam registration —
/// mounted under the strict `"auth"` rate-limit bucket.
pub(crate) fn registration() -> Router<App> {
	Router::new()
		.route("/api/registrations", post(register::post_register))
		.route("/api/registrations/verify", post(register::post_verify_profile))
}

/// Unauthenticated tenant discovery. Mounted under the `"general"` bucket.
pub(crate) fn public_discovery() -> Router<App> {
	Router::new()
		.route("/api/me", get(handler::get_tenant_profile_base))
		.route("/api/me/app-domain", get(handler::get_tenant_app_domain))
}

/// Full tenant profile for the recovery/reset page. Mounted under the
/// `"general"` bucket with the ban bypassed — a failed-login auto-ban must not
/// lock a user out of account recovery. No secrets are exposed.
pub(crate) fn recovery_public() -> Router<App> {
	Router::new().route("/api/me/full", get(handler::get_tenant_profile))
}

#[cfg(test)]
mod tests {
	/// The routes each table declares, as `"verb path"`. Only handles single-line
	/// `.route(..)` declarations, which is all the tables read here have.
	fn declared_routes(table_fn: &str) -> Vec<String> {
		let src = include_str!("profile.rs");
		let (_, rest) =
			src.split_once(&format!("pub(crate) fn {table_fn}()")).expect("table fn exists");
		let (body, _) = rest.split_once("\n}").expect("table fn body is delimited");

		let mut routes = Vec::new();
		for line in body.lines().filter(|l| !l.trim_start().starts_with("//")) {
			let Some((_, rest)) = line.split_once(".route(\"") else { continue };
			let Some((path, rest)) = rest.split_once('"') else { continue };
			let verb =
				rest.trim_start_matches(',').trim_start().split('(').next().unwrap_or_default();
			routes.push(format!("{verb} {path}"));
		}
		routes
	}

	/// Pins the declared route sets of `batch()` and `read()`.
	///
	/// `batch()` is the sole table on the scope-agnostic `require_auth_public_data` tier: a
	/// second route added there would inherit that guard without touching
	/// `routes/protected.rs`, where the tier's inventory test lives. `read()` is pinned so
	/// the `{idTag}` capture the `check_perm_profile` guard reads by name cannot drift.
	#[test]
	fn batch_and_read_route_sets_are_pinned() {
		assert_eq!(declared_routes("batch"), ["get /api/profiles/batch"]);
		assert_eq!(declared_routes("read"), ["get /api/profiles/{idTag}"]);
	}
}

// vim: ts=4
