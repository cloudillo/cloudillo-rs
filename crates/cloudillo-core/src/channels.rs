// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Channel enterability — the per-request predicate every channel-aware read, write and
//! fanout path consumes.

use crate::prelude::*;
use crate::roles::{highest_role_level, role_level};
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::meta_adapter::{Channel, ListActionOptions, ProfileRelation};

/// Whether a reader may enter a channel.
///
/// The floor is `min_role` (`None` = `public`); an unparsable stored floor fails closed.
/// A closed room also needs a roster row, and a hatted reader never counts as rostered:
/// the hat replaces the reader's standing, it never adds to it.
pub fn can_enter(
	min_role: Option<&str>,
	closed: bool,
	reader_roles: &[Box<str>],
	rostered: bool,
	hatted: bool,
) -> bool {
	let Some(floor) = role_level(min_role.unwrap_or("public")) else {
		return false;
	};
	highest_role_level(reader_roles) >= floor && (!closed || (rostered && !hatted))
}

pub use cloudillo_types::types::absolute_channel;

/// Bare names of the closed rooms `reader` is rostered in; empty when no room is closed or
/// the reader is hatted (a hat never counts as rostered).
pub async fn reader_roster(
	app: &App,
	tn_id: TnId,
	reader: &str,
	channels: &[Channel],
	hatted: bool,
) -> ClResult<Vec<Box<str>>> {
	if !hatted && channels.iter().any(|c| c.closed) {
		app.meta_adapter.list_member_channels(tn_id, reader).await
	} else {
		Ok(Vec::new())
	}
}

/// Absolute forms of the tenant's channels the reader may enter, or `None` for no filter
/// at all (the reader is the tenant itself).
// ponytail: IN-list per request, uncached; cache per (tn_id, reader, roles-hash) if it shows in a profile.
pub async fn enterable_channels(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	reader: &str,
	reader_roles: &[Box<str>],
	hatted: bool,
) -> ClResult<Option<Vec<Box<str>>>> {
	if reader == tenant_id_tag {
		return Ok(None);
	}
	let channels = app.meta_adapter.list_channels(tn_id).await?;
	let roster = reader_roster(app, tn_id, reader, &channels, hatted).await?;
	Ok(Some(
		channels
			.iter()
			.filter(|c| {
				let rostered = roster.contains(&c.name);
				can_enter(c.min_role.as_deref(), c.closed, reader_roles, rostered, hatted)
			})
			.map(|c| absolute_channel(tenant_id_tag, &c.name))
			.collect(),
	))
}

/// Channels the caller may enter (`None` = the tenant itself, no gate). A caller naming the
/// tenant without being it (share link, via-embed) is gated as a guest.
pub async fn reader_enterable_channels(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	maybe_auth: Option<&AuthCtx>,
	subject_id_tag: &str,
	subject_roles: &[Box<str>],
) -> ClResult<Option<Vec<Box<str>>>> {
	let hatted = maybe_auth.is_some_and(|a| a.hat.is_some());
	let impostor =
		maybe_auth.is_some_and(|a| crate::abac::names_tenant_without_being_it(a, tenant_id_tag));
	let (reader, reader_roles) =
		if impostor { ("guest", &[][..]) } else { (subject_id_tag, subject_roles) };
	enterable_channels(app, tn_id, tenant_id_tag, reader, reader_roles, hatted).await
}

/// Who is listing, as the action-listing guards read it. A credential naming the tenant
/// without being it (share link, via-embed) has `auth = None` and reads as a guest.
#[derive(Clone, Copy)]
pub struct ViewerFlags<'a> {
	pub auth: Option<&'a AuthCtx>,
	pub is_tenant: bool,
	/// `abac`'s leader override, which a delegated (scoped) token never gets.
	pub is_leader: bool,
	pub is_moderator: bool,
}

/// The one place the action-listing viewer flags are decided.
pub fn viewer_flags<'a>(maybe_auth: Option<&'a AuthCtx>, tenant_id_tag: &str) -> ViewerFlags<'a> {
	let is_tenant = maybe_auth.is_some_and(|a| crate::abac::is_tenant_self(a, tenant_id_tag));
	let auth = maybe_auth.filter(|a| !crate::abac::names_tenant_without_being_it(a, tenant_id_tag));
	ViewerFlags {
		auth,
		is_tenant,
		is_leader: auth.is_some_and(crate::abac::is_unscoped_leader),
		is_moderator: auth.is_some_and(crate::abac::is_unscoped_moderator),
	}
}

/// Fill `opts` with the action-listing guards for `viewer`, shared by `GET /api/actions` and
/// `GET /api/tags?source=posts` so both see the same rows: viewer id, relayed-hat exclusion,
/// channel gate, visibility guard, and `hide_pending` (pending moderation `C` rows, except
/// the viewer's own) for anyone but the tenant and its moderators, unless `keep_pending`
/// (the knock queue, already narrowed). Returns the viewer's relation when it was loaded
/// (guarded authenticated callers), for later filters.
pub async fn apply_viewer_guard(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	viewer: &ViewerFlags<'_>,
	opts: &mut ListActionOptions,
	exclude_relayed: bool,
	keep_pending: bool,
) -> ClResult<Option<ProfileRelation>> {
	let ViewerFlags { auth: maybe_auth, is_tenant, is_leader, is_moderator } = *viewer;
	let (subject, roles, hatted): (&str, &[Box<str>], bool) = match maybe_auth {
		Some(auth) => (&auth.id_tag, &auth.roles[..], auth.hat.is_some()),
		None => ("", &[], false),
	};

	if maybe_auth.is_some() {
		opts.viewer_id_tag = Some(subject.to_string());
	}
	// Hatted actions we relayed as the hat (hat_tag == us) are addressed elsewhere, under the
	// destination's visibility: only the tenant itself lists them.
	if exclude_relayed || !is_tenant {
		opts.exclude_hat_tag = Some(tenant_id_tag.to_string());
	}
	// Channel gate: rows in rooms the reader cannot enter are absent (None = the tenant).
	opts.enterable_channels =
		enterable_channels(app, tn_id, tenant_id_tag, subject, roles, hatted).await?;
	// Pending moderation is the tenant's and its moderators'.
	opts.hide_pending = !is_tenant && !is_moderator && !keep_pending;
	// SQL visibility guard: tenant/leader sees everything; a viewer is guarded to what they
	// may view; guest → Public only.
	let mut known_rel = None;
	opts.visibility_guard = if is_tenant || is_leader {
		Patch::Undefined
	} else if maybe_auth.is_some() {
		opts.viewer_relation = crate::abac::subject_relation_to_tenant(app, tn_id, subject).await?;
		known_rel = Some(opts.viewer_relation);
		Patch::Value(subject.to_string())
	} else {
		Patch::Null
	};
	Ok(known_rel)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn roles(r: &[&str]) -> Vec<Box<str>> {
		r.iter().map(|&s| s.into()).collect()
	}

	#[test]
	fn floor_admits_below_denies_above() {
		let contrib = roles(&["contributor"]);
		assert!(can_enter(Some("supporter"), false, &contrib, false, false));
		assert!(can_enter(None, false, &[], false, false));
		assert!(!can_enter(Some("moderator"), false, &contrib, false, false));
	}

	#[test]
	fn closed_room_needs_roster() {
		let contrib = roles(&["contributor"]);
		assert!(can_enter(Some("follower"), true, &contrib, true, false));
		assert!(!can_enter(Some("follower"), true, &contrib, false, false));
	}

	#[test]
	fn closed_room_rostered_but_hatted_denies() {
		let contrib = roles(&["contributor"]);
		assert!(!can_enter(Some("follower"), true, &contrib, true, true));
	}

	#[test]
	fn roster_below_floor_denies() {
		let follower = roles(&["follower"]);
		assert!(!can_enter(Some("contributor"), true, &follower, true, false));
	}

	#[test]
	fn unknown_min_role_denies() {
		let leader = roles(&["leader"]);
		assert!(!can_enter(Some("overlord"), false, &leader, false, false));
	}

	#[test]
	fn absolute_form() {
		assert_eq!(&*absolute_channel("team.example", "club"), "@team.example~club");
	}
}
