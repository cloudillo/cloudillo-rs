// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Visibility filtering for actions

use std::collections::{HashMap, HashSet};

use cloudillo_core::abac::{
	ViewCheckContext, VisibilityLevel, can_view_item, visibility_needs_relation,
};
use cloudillo_types::meta_adapter::ActionView;

use crate::prelude::*;

/// Filter actions by visibility based on the subject's access level
///
/// This function filters a list of actions to only include those the subject
/// is allowed to see based on:
/// - The action's visibility level
/// - The subject's relationship **to this tenant** (`follower` = "they follow us", `connected`)
/// - Whether the subject is in the audience (for Direct visibility)
/// - Whether the subject subscribes to the action's container (visibility `S` or none)
///
/// `known_rel`: the subject's relation to this tenant, if the caller already loaded it.
pub async fn filter_actions_by_visibility(
	app: &App,
	tn_id: TnId,
	subject_id_tag: &str,
	is_authenticated: bool,
	tenant_id_tag: &str,
	known_rel: Option<cloudillo_types::meta_adapter::ProfileRelation>,
	actions: Vec<ActionView>,
) -> ClResult<Vec<ActionView>> {
	// If no actions, return early
	if actions.is_empty() {
		return Ok(actions);
	}

	// `follower` is "they follow us" — the question the visibility rules ask. Relationship rows
	// are tenant-scoped, so the reader's relation to *this tenant* is the only one this node can
	// answer; scoring the issuer's row asked "do we follow the author", which is not the reader's
	// standing at all. Same value `cloudillo_file::perm::load_file_attrs` and
	// `file_access::check_file_access` read.
	//
	// Only loaded when some action in the batch can actually be swayed by it: `can_view_item`
	// consults the two flags solely to lift the subject from Verified/Public to
	// Follower/Connected, which changes the answer only for the levels
	// `visibility_needs_relation` names. Direct and Subscribed are settled by the audience
	// branch, Public and Verified by `is_real_auth`.
	let needs_relation = actions
		.iter()
		.any(|a| visibility_needs_relation(VisibilityLevel::from_char(a.visibility)));
	let rel = if let Some(rel) = known_rel {
		rel
	} else if needs_relation {
		cloudillo_core::abac::subject_relation_to_tenant(app, tn_id, subject_id_tag).await?
	} else {
		cloudillo_types::meta_adapter::ProfileRelation::default()
	};

	// Batch load subscribers for every distinct container that gates a row (see
	// `subscriber_container`).
	let container_ids: HashSet<&str> = actions.iter().filter_map(subscriber_container).collect();
	let container_ids: Vec<&str> = container_ids.into_iter().collect();
	let subscribers_map = load_subscribers(app, tn_id, &container_ids).await;

	// Filter actions based on visibility
	debug!(
		"filter_actions_by_visibility: subject={}, is_auth={}, tenant={}, action_count={}",
		subject_id_tag,
		is_authenticated,
		tenant_id_tag,
		actions.len()
	);
	// Discovery: a listed community group shows to every community member, joined
	// or not. Read once per batch, and only when the batch holds one.
	let is_member = actions.iter().any(is_listed_group)
		&& crate::helpers::community_level(app.meta_adapter.as_ref(), tn_id, subject_id_tag).await
			> cloudillo_core::roles::FOLLOWER_LEVEL;

	let filtered = actions
		.into_iter()
		.filter(|action| {
			let issuer_tag = action.issuer.id_tag.as_ref();

			// Build audience list for Direct visibility check
			let mut audience: Vec<&str> =
				action.audience.as_ref().map(|a| vec![a.id_tag.as_ref()]).unwrap_or_default();

			// Active subscribers of the row's container join its audience.
			if let Some(c) = subscriber_container(action)
				&& subscribers_map.get(c).is_some_and(|subs| subs.contains(subject_id_tag))
			{
				audience.push(subject_id_tag);
			}
			if is_member && is_listed_group(action) {
				audience.push(subject_id_tag);
			}

			let allowed = can_view_item(&ViewCheckContext {
				subject_id_tag,
				is_authenticated,
				item_owner_id_tag: issuer_tag,
				tenant_id_tag,
				visibility: action.visibility,
				subject_is_follower: rel.follower,
				subject_connected_to_owner: rel.connected,
				audience_tags: Some(&audience),
			});
			if !allowed {
				debug!(
					"FILTERED OUT action={}: subject={}, issuer={}, tenant={}, visibility={:?}, audience={:?}",
					action.action_id,
					subject_id_tag,
					issuer_tag,
					tenant_id_tag,
					action.visibility,
					audience
				);
			}
			allowed
		})
		.collect();

	Ok(filtered)
}

/// A listed community group's CONV row (`x.createdBy` set, `join` = `role` | `request`), which
/// community members may read unjoined. The CONV keeps its 'S', so its MSG and SUBS
/// rows are not opened. Shared by the list filter and `perm::load_action_attrs`; the SQL twin is
/// the discovery arm of the meta adapter's `push_action_visibility_predicate`.
pub(crate) fn is_listed_group(action: &ActionView) -> bool {
	&*action.typ == "CONV"
		&& crate::helpers::conv_created_by(action.x.as_ref()).is_some()
		&& crate::helpers::conv_listed(action.content.as_ref())
}

/// Resolve the container id whose subscribers may read a Subscribed ('S') action.
///
/// One general rule: `root_id ?? subject ?? action_id`.
/// - CONV itself → `action_id` (its own subscribers are its members)
/// - MSG → `root_id` (the thread's root CONV)
/// - SUBS / INVT → `subject` (parent is forbidden, so `root_id` is empty)
fn subscribed_container_id(action: &ActionView) -> &str {
	action
		.root_id
		.as_deref()
		.or(action.subject.as_deref())
		.unwrap_or(action.action_id.as_ref())
}

/// The container whose active subscribers may read `action`, or `None` when no subscriber
/// bridge applies. Subscribed ('S') rows resolve via `subscribed_container_id`; Direct rows
/// (no visibility) only via `root_id` or themselves, never via `subject`: a Direct INVT/APRV
/// naming a CONV must not open to that CONV's subscribers. Shared by the list filter and
/// the single-action GET (`perm::load_action_attrs`), so the two never disagree; the SQL
/// twin is the subscriber EXISTS in the meta adapter's `push_visibility_guard`.
pub(crate) fn subscriber_container(action: &ActionView) -> Option<&str> {
	match action.visibility {
		Some('S') => Some(subscribed_container_id(action)),
		None | Some('D') => Some(action.root_id.as_deref().unwrap_or(&action.action_id)),
		_ => None,
	}
}

/// Load subscribers for a list of action IDs
///
/// Returns a map of action_id -> set of subscriber id_tags
pub(crate) async fn load_subscribers(
	app: &App,
	tn_id: TnId,
	action_ids: &[&str],
) -> HashMap<String, HashSet<String>> {
	let mut subscribers_map: HashMap<String, HashSet<String>> = HashMap::new();

	for action_id in action_ids {
		let subs_opts = crate::helpers::active_subs_opts(action_id);

		if let Ok(subs) = app.meta_adapter.list_actions(tn_id, &subs_opts).await {
			let issuer_tags: HashSet<String> =
				subs.into_iter().map(|a| a.issuer.id_tag.to_string()).collect();
			subscribers_map.insert((*action_id).to_string(), issuer_tags);
		}
	}

	subscribers_map
}

/// Does `subject` count as a follower of `tenant` in `tn_id`'s DB?
/// Reads the explicit, directional `follower` flag (set by FLLW/CONN hooks):
/// true iff `subject` follows `tenant`. Replaces the old symmetric-`connected`
/// assumption, which wrongly treated a one-way community membership as mutual.
pub(crate) async fn subject_has_peer_relation_to_tenant(
	app: &App,
	tn_id: TnId,
	subject_id_tag: &str,
	tenant_id_tag: &str,
) -> ClResult<bool> {
	if subject_id_tag == tenant_id_tag {
		return Ok(true);
	}
	// `subject_relation_to_tenant` reads `get_relationships`, not `read_profile`: the latter
	// filters out never-synced stubs, which can still carry a real `follower` flag
	// (`native_hooks/fllw.rs`). A database fault propagates rather than reading as "not a
	// follower".
	Ok(cloudillo_core::abac::subject_relation_to_tenant(app, tn_id, subject_id_tag)
		.await?
		.follower)
}

#[cfg(test)]
mod tests {
	use super::*;
	use cloudillo_types::meta_adapter::{ProfileRef, ProfileRelation, ProfileType};

	fn action_view(
		action_id: &str,
		typ: &str,
		root_id: Option<&str>,
		subject: Option<&str>,
	) -> ActionView {
		ActionView {
			action_id: action_id.into(),
			typ: typ.into(),
			sub_typ: None,
			parent_id: None,
			root_id: root_id.map(Into::into),
			issuer: ProfileRef {
				id_tag: "alice.example.com".into(),
				name: "Alice".into(),
				typ: ProfileType::Person,
				profile_pic: None,
			},
			audience: None,
			content: None,
			attachments: None,
			subject: subject.map(Into::into),
			subject_profile: None,
			subject_action: None,
			created_at: Timestamp(0).into(),
			received_at: None,
			expires_at: None,
			status: Some("A".into()),
			stat: None,
			visibility: Some('S'),
			flags: None,
			reader_state: None,
			user_data: None,
			x: None,
			hat: None,
			channel: None,
			via: None,
			token: None,
			delivery_error: None,
		}
	}

	#[test]
	fn test_subscribed_container_id_conv_is_itself() {
		// CONV has no root_id/subject → container is its own action_id.
		let conv = action_view("a1~conv", "CONV", None, None);
		assert_eq!(subscribed_container_id(&conv), "a1~conv");
	}

	#[test]
	fn test_subscribed_container_id_msg_uses_root() {
		// MSG carries root_id = CONV → container is the root.
		let msg = action_view("a2~msg", "MSG", Some("a1~conv"), None);
		assert_eq!(subscribed_container_id(&msg), "a1~conv");
	}

	#[test]
	fn test_subscribed_container_id_subs_uses_subject() {
		// SUBS/INVT forbid parent (no root_id) and reference the CONV via subject.
		let subs = action_view("a3~subs", "SUBS", None, Some("a1~conv"));
		assert_eq!(subscribed_container_id(&subs), "a1~conv");
		let invt = action_view("a4~invt", "INVT", None, Some("a1~conv"));
		assert_eq!(subscribed_container_id(&invt), "a1~conv");
	}

	#[test]
	fn test_subscribed_container_id_root_beats_subject() {
		// General rule is root_id ?? subject ?? action_id — root wins when both present.
		let a = action_view("a5~x", "MSG", Some("a1~root"), Some("a9~subj"));
		assert_eq!(subscribed_container_id(&a), "a1~root");
	}

	#[test]
	fn direct_row_never_bridges_through_subject() {
		// A Direct INVT naming a CONV resolves to itself (no SUBS row targets it).
		let mut invt = action_view("a4~invt", "INVT", None, Some("a1~conv"));
		invt.visibility = None;
		assert_eq!(subscriber_container(&invt), Some("a4~invt"));
		// A Direct child still inherits its root container.
		let mut cmnt = action_view("a6~cmnt", "CMNT", Some("a1~conv"), None);
		cmnt.visibility = None;
		assert_eq!(subscriber_container(&cmnt), Some("a1~conv"));
	}

	/// The reader's own standing decides, never the tenant's opinion of the author:
	/// `follower` ("they follow us"), not `following` ("we follow them"). Passing the wrong
	/// column is the bug this table exists to catch, and it reads identically on the file paths.
	#[test]
	fn a_follower_only_action_admits_our_follower_not_someone_we_follow() {
		let view = |rel: ProfileRelation| ViewCheckContext {
			subject_id_tag: "carol.example",
			is_authenticated: true,
			item_owner_id_tag: "bob.example",
			tenant_id_tag: "alice.example",
			visibility: Some('F'),
			subject_is_follower: rel.follower,
			subject_connected_to_owner: rel.connected,
			audience_tags: None,
		};

		let we_follow_them = ProfileRelation { following: true, follower: false, connected: false };
		let they_follow_us = ProfileRelation { following: false, follower: true, connected: false };

		assert!(
			!can_view_item(&view(we_follow_them)),
			"our own follow confers nothing on a reader"
		);
		assert!(can_view_item(&view(they_follow_us)));
	}
}

// vim: ts=4
