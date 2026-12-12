// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Channel administration (moderator+) and the public porch listing.

use axum::{
	Json,
	extract::{Path, State},
	http::StatusCode,
	response::{IntoResponse, Response},
};
use cloudillo_types::extract::JsonBody;
use serde::{Deserialize, Serialize};

use crate::prelude::*;
use cloudillo_core::IdTag;
use cloudillo_core::abac::{self, VisibilityLevel, relationship_level};
use cloudillo_core::channels::{absolute_channel, can_enter, reader_roster};
use cloudillo_core::extract::{Auth, OptionalAuth};
use cloudillo_core::file_access;
use cloudillo_core::roles::{
	FOLLOWER_LEVEL, MODERATOR_LEVEL, highest_role_level, is_moderator, role_level,
};
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::meta_adapter::{Channel, UpdateChannelData};
use cloudillo_types::types::{ApiResponse, ScopeSet};
use cloudillo_types::validation::validate_channel_name;

/// One room on the porch. `status` is `in`, `needs:<role>` or `invitation-only`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PorchEntry {
	name: Box<str>,
	title: Option<Box<str>>,
	descr: Option<Box<str>>,
	status: String,
	/// Admin fields — only for the tenant and moderator+ readers.
	#[serde(flatten)]
	admin: Option<PorchAdmin>,
	/// Member fields — for readers with status `in` and admins.
	#[serde(flatten)]
	member: Option<PorchMember>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PorchAdmin {
	#[serde(with = "cloudillo_types::api_enums::visibility::opt")]
	visibility: Option<char>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PorchMember {
	min_role: Option<Box<str>>,
	closed: bool,
	/// Roster size; closed rooms only.
	#[serde(skip_serializing_if = "Option::is_none")]
	member_count: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateChannelRequest {
	name: String,
	title: Option<String>,
	descr: Option<String>,
	/// Visibility word (`api_enums::visibility`): public, verified, followers,
	/// connected; absent/`null`/`direct` = Direct (a secret room).
	#[serde(default, with = "cloudillo_types::api_enums::visibility::opt")]
	visibility: Option<char>,
	/// Role floor; absent/`null` = `public`.
	min_role: Option<String>,
	#[serde(default)]
	closed: bool,
}

/// Channel names are immutable: a `name` key is a 400; other unknown fields are ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchChannelRequest {
	#[serde(default)]
	name: Patch<serde::de::IgnoredAny>,
	#[serde(default)]
	title: Patch<String>,
	#[serde(default)]
	descr: Patch<String>,
	#[serde(
		default,
		deserialize_with = "cloudillo_types::api_enums::visibility::patch::deserialize"
	)]
	visibility: Patch<char>,
	#[serde(default)]
	min_role: Patch<String>,
	#[serde(default)]
	closed: Patch<bool>,
}

/// Scoped tokens (share links, app tokens) never administer the tenant's rooms.
fn reject_scoped(auth: &AuthCtx, what: &str) -> ClResult<()> {
	if auth.scope.is_some() {
		warn!("Rejecting {} by {}: scoped token", what, auth.id_tag);
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

fn require_moderator(auth: &AuthCtx) -> ClResult<()> {
	reject_scoped(auth, "channel admin")?;
	if !is_moderator(&auth.roles) {
		warn!("Rejecting channel admin by {}: moderator+ required", auth.id_tag);
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// Room creation: moderator+, or the tenant's `room.create_role` floor. A stored value
/// outside the member roles (unknown, or `follower` and below) falls back to moderator.
async fn require_room_creator(app: &App, auth: &AuthCtx) -> ClResult<()> {
	reject_scoped(auth, "room creation")?;
	if is_moderator(&auth.roles) {
		return Ok(());
	}
	let need = app
		.settings
		.get_string(auth.tn_id, "room.create_role")
		.await
		.ok()
		.and_then(|r| role_level(&r))
		.filter(|&l| l > FOLLOWER_LEVEL)
		.unwrap_or(MODERATOR_LEVEL);
	if highest_role_level(&auth.roles) < need {
		warn!("Rejecting room creation by {}: below room.create_role", auth.id_tag);
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// `S` (Subscribed) is left out: a channel has no container subscribers, so it would be Direct.
fn validate_channel_visibility(c: char) -> ClResult<()> {
	if matches!(c, 'P' | 'V' | 'F' | 'C') {
		Ok(())
	} else {
		Err(Error::ValidationError(format!("invalid channel visibility: {c}")))
	}
}

fn validate_min_role(role: &str) -> ClResult<()> {
	if role_level(role).is_some() {
		Ok(())
	} else {
		Err(Error::ValidationError(format!("unknown role: {role}")))
	}
}

/// Porch status of one room for a non-tenant reader.
fn porch_status(c: &Channel, roles: &[Box<str>], rostered: bool, hatted: bool) -> String {
	if can_enter(c.min_role.as_deref(), c.closed, roles, rostered, hatted) {
		"in".into()
	} else if !can_enter(c.min_role.as_deref(), false, roles, false, hatted) {
		format!("needs:{}", c.min_role.as_deref().unwrap_or("public"))
	} else {
		"invitation-only".into()
	}
}

/// GET /api/channels — the porch: every room the reader may see, with whether they can enter.
pub async fn list_channels(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(maybe_auth): OptionalAuth,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<PorchEntry>>>)> {
	// Drive entries narrow: the subject's own standing (scope cleared), then only rooms they can
	// enter that lie in a scoped drive (any entry). No admin view through a drive-scoped token.
	// `messages:post:~room` entries narrow the same way, to their listed rooms.
	// A key of file roots only keeps the scoped evaluation.
	let drives = maybe_auth
		.as_ref()
		.and_then(|a| a.scope.as_deref())
		.and_then(ScopeSet::parse)
		.filter(|set| set.has_drives() || !set.post_channels.is_empty());
	let unscoped = drives.as_ref().and(maybe_auth.as_ref()).map(file_access::unscoped_auth);
	let eval_auth = unscoped.as_ref().or(maybe_auth.as_ref());
	let (reader, roles, hatted): (&str, &[Box<str>], bool) = match eval_auth {
		Some(auth) => (auth.id_tag.as_ref(), &auth.roles[..], auth.hat.is_some()),
		None => ("", &[], false),
	};
	let is_tenant = eval_auth.is_some_and(|a| abac::is_tenant_self(a, &tenant_id_tag));
	let is_real_auth = eval_auth.is_some() && !reader.is_empty() && reader != "guest";
	let is_admin =
		drives.is_none() && (is_tenant || eval_auth.is_some_and(abac::is_unscoped_moderator));

	// `follower` ("they follow us") is the direction the visibility ladder means.
	let rel = abac::subject_relation_to_tenant(&app, tn_id, reader).await?;
	let access = relationship_level(is_tenant, rel.connected, rel.follower, is_real_auth);

	let channels = app.meta_adapter.list_channels(tn_id).await?;
	let roster = if is_real_auth && !is_tenant {
		reader_roster(&app, tn_id, reader, &channels, hatted).await?
	} else {
		Vec::new()
	};

	let mut entries = Vec::new();
	for c in channels {
		if !is_admin && !access.can_access(VisibilityLevel::from_char(c.visibility)) {
			continue;
		}
		let status = if is_tenant {
			"in".into()
		} else {
			porch_status(&c, roles, roster.contains(&c.name), hatted)
		};
		if let Some(set) = &drives {
			let room = absolute_channel(&tenant_id_tag, &c.name);
			let listed = set.post_channels.iter().any(|r| *r == *c.name);
			if status != "in"
				|| (!listed
					&& file_access::drive_level(set, Some(&*room), &tenant_id_tag).is_none())
			{
				continue;
			}
		}
		let member = if is_admin || status == "in" {
			// One roster query per closed room; add a grouped count if porches grow.
			let member_count = if c.closed {
				Some(app.meta_adapter.list_channel_members(tn_id, &c.name).await?.len())
			} else {
				None
			};
			Some(PorchMember { min_role: c.min_role, closed: c.closed, member_count })
		} else {
			None
		};
		let admin = is_admin.then_some(PorchAdmin { visibility: c.visibility });
		entries.push(PorchEntry {
			name: c.name,
			title: c.title,
			descr: c.descr,
			status,
			admin,
			member,
		});
	}

	Ok((StatusCode::OK, Json(ApiResponse::new(entries))))
}

/// POST /api/channels — create a room (moderator+, or down to `room.create_role`).
pub async fn post_channel(
	State(app): State<App>,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<CreateChannelRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<Channel>>)> {
	require_room_creator(&app, &auth).await?;
	if !validate_channel_name(&req.name) {
		return Err(Error::ValidationError(format!("invalid channel name: {}", req.name)));
	}
	if let Some(c) = req.visibility {
		validate_channel_visibility(c)?;
	}
	if let Some(r) = &req.min_role {
		validate_min_role(r)?;
	}

	let now = Timestamp::now();
	let channel = Channel {
		name: req.name.into(),
		title: req.title.map(Into::into),
		descr: req.descr.map(Into::into),
		visibility: req.visibility,
		min_role: req.min_role.map(Into::into),
		closed: req.closed,
		created_at: now.into(),
		updated_at: now.into(),
	};
	app.meta_adapter.create_channel(auth.tn_id, &channel).await?;
	let channel = app.meta_adapter.read_channel(auth.tn_id, &channel.name).await?;

	Ok((StatusCode::CREATED, Json(ApiResponse::new(channel))))
}

/// PATCH /api/channels/{name} — edit a room (moderator+). The name never changes.
pub async fn patch_channel(
	State(app): State<App>,
	Auth(auth): Auth,
	Path(name): Path<String>,
	JsonBody(req): JsonBody<PatchChannelRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<Channel>>)> {
	require_moderator(&auth)?;
	if !matches!(req.name, Patch::Undefined) {
		return Err(Error::ValidationError("channel name is immutable".into()));
	}
	if let Patch::Value(c) = req.visibility {
		validate_channel_visibility(c)?;
	}
	if let Patch::Value(r) = &req.min_role {
		validate_min_role(r)?;
	}

	let data = UpdateChannelData {
		title: req.title,
		descr: req.descr,
		visibility: req.visibility,
		min_role: req.min_role,
		closed: req.closed,
	};
	app.meta_adapter.update_channel(auth.tn_id, &name, &data).await?;
	let channel = app.meta_adapter.read_channel(auth.tn_id, &name).await?;

	Ok((StatusCode::OK, Json(ApiResponse::new(channel))))
}

/// DELETE /api/channels/{name} — delete a room and its roster (moderator+). Refused with 409
/// and `details.fileCount` while the room's drive holds live entries; trashed and attachment
/// content stays stamped and fails closed for everyone but the tenant.
pub async fn delete_channel(
	State(app): State<App>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Path(name): Path<String>,
) -> ClResult<Response> {
	require_moderator(&auth)?;
	// Count and delete are not one transaction; an upload in between is left stamped
	// and fails closed like trashed content.
	let channel = absolute_channel(&tenant_id_tag, &name);
	let file_count = app.meta_adapter.count_channel_entries(auth.tn_id, &channel).await?;
	if file_count > 0 {
		return Err(Error::ChannelNotEmpty { file_count });
	}
	app.meta_adapter.delete_channel(auth.tn_id, &name).await?;
	Ok(StatusCode::NO_CONTENT.into_response())
}

/// GET /api/channels/{name}/members — a closed room's roster (moderator+, or a member of it).
pub async fn list_channel_members(
	State(app): State<App>,
	Auth(auth): Auth,
	Path(name): Path<String>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<Box<str>>>>)> {
	reject_scoped(&auth, "member list")?;
	let members = if is_moderator(&auth.roles) {
		// Distinguish a missing room from an empty roster.
		app.meta_adapter.read_channel(auth.tn_id, &name).await?;
		app.meta_adapter.list_channel_members(auth.tn_id, &name).await?
	} else {
		// Members see their own roster. A non-member gets 403 whether or not the room exists.
		let members = app.meta_adapter.list_channel_members(auth.tn_id, &name).await?;
		if !members.contains(&auth.id_tag) {
			warn!("Rejecting member list of {} by {}: not a member", name, auth.id_tag);
			return Err(Error::PermissionDenied);
		}
		members
	};
	Ok((StatusCode::OK, Json(ApiResponse::new(members))))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn channel(min_role: Option<&str>, closed: bool) -> Channel {
		Channel {
			name: "room".into(),
			title: None,
			descr: None,
			visibility: Some('P'),
			min_role: min_role.map(Into::into),
			closed,
			created_at: Timestamp(0).into(),
			updated_at: Timestamp(0).into(),
		}
	}

	#[test]
	fn porch_status_covers_each_outcome() {
		let follower: Vec<Box<str>> = vec!["follower".into()];
		assert_eq!(porch_status(&channel(None, false), &[], false, false), "in");
		assert_eq!(
			porch_status(&channel(Some("moderator"), false), &follower, false, false),
			"needs:moderator"
		);
		assert_eq!(
			porch_status(&channel(Some("follower"), true), &follower, false, false),
			"invitation-only"
		);
		assert_eq!(porch_status(&channel(Some("follower"), true), &follower, true, false), "in");
		// A hat never counts as rostered.
		assert_eq!(
			porch_status(&channel(Some("follower"), true), &follower, true, true),
			"invitation-only"
		);
	}
}

// vim: ts=4
