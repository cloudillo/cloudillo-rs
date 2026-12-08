// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! FSHR (File Share) action native hooks
//!
//! Handles file sharing lifecycle:
//! - on_receive: Auto-accepts per `file.share_accept`, otherwise sets status to 'C' (confirmation required)
//! - on_accept: Creates file entry when user accepts the share

use crate::hooks::{HookContext, HookResult};
use crate::prelude::*;
use cloudillo_core::file_access;
use cloudillo_core::share_access::{
	ShareStanding, ensure_grant_within, ensure_standing, share_standing_for_actor,
};
use cloudillo_types::meta_adapter::{
	CreateFile, CreateShareEntry, FileStatus, ROOT_PARENT_ID, SHARED_PARENT_ID,
};
use cloudillo_types::types::AccessLevel;

/// Map an FSHR sub-type to the `share_entries` / `file_user_data` permission char.
///
/// Both sides of the federation go through it — the sender's `on_create` share entry and the
/// recipient's `on_accept` cached badge — so a sub-type can never mean two different things.
/// `"DEL"` is handled by the callers before this point.
fn perm_char_for_sub_typ(sub_typ: Option<&str>) -> char {
	match sub_typ {
		Some("ADMIN") => 'A',
		Some("WRITE") => 'W',
		Some("COMMENT") => 'C',
		_ => 'R',
	}
}

/// A grantee dropping their own grant needs no standing over the file — revoking access one holds
/// is never an escalation.
fn is_self_revocation(issuer: &str, audience: &str) -> bool {
	issuer == audience
}

/// Gate an FSHR-driven `share_entries` write against the subject file, exactly as
/// `POST /api/files/{id}/shares` gates the direct write.
///
/// The hook is the *second* door to `share_entries`. `POST /api/actions` refuses FSHR outright
/// (`handler::post_action`: the `server_emitted` DSL flag), so the only emitters are
/// `cloudillo_file::share::{create_share, delete_share}`, which cleared `require_share_manager`.
/// This check is defence in depth behind them. Note that `context.issuer` is always the tenant on
/// the outbound path, which is why the door had to close in `post_action`: a member's FSHR would
/// pass here as the tenant's.
///
/// `permission` is `Some` only for granting sub-types; a revocation hands out nothing, so it needs
/// manager standing but no grant ceiling.
async fn authorize_share_change(
	app: &App,
	context: &HookContext,
	resource_id: &str,
	permission: Option<char>,
) -> ClResult<()> {
	let authority = share_standing_for_actor(
		app,
		context.tn_id,
		resource_id,
		&context.issuer,
		&context.tenant_tag,
	)
	.await?;
	ensure_standing(authority.standing, ShareStanding::Manager, &context.issuer, resource_id)?;
	if let Some(permission) = permission {
		ensure_grant_within(
			AccessLevel::from_perm_char(permission),
			authority.grant_ceiling,
			&context.issuer,
			resource_id,
		)?;
	}
	Ok(())
}

/// FSHR on_create hook - Create share_entry on the sender's side
///
/// When a file/directory is shared (`/api/files/{id}/shares`), this hook ensures
/// the corresponding share_entry is created so that the recipient can access
/// the shared content. For DEL subtype, removes the share_entry instead.
///
/// Every write here passes [`authorize_share_change`] first — defence in depth for the only
/// emitters (`cloudillo_file::share::create_share` / `delete_share`), which already cleared
/// `require_share_manager`; `POST /api/actions` refuses FSHR before this hook could run. Hooks run
/// post-store with no rollback, so a denial deletes the offending action row explicitly: leaving
/// it stored would keep it visible to listings, federation relay and future hooks even though it
/// grants nothing. `cloudillo_core::file_access::fshr_grant_level`
/// honouring an FSHR row solely when its issuer is the row's upstream source remains as defence in
/// depth, covering the window before the delete and any row that predates this check.
pub async fn on_create(app: App, context: HookContext) -> ClResult<HookResult> {
	let tn_id = context.tn_id;

	let Some(ref resource_id) = context.subject else {
		tracing::warn!("FSHR on_create: Missing subject (file_id)");
		return Ok(HookResult::default());
	};

	let Some(ref audience) = context.audience else {
		tracing::warn!("FSHR on_create: Missing audience");
		return Ok(HookResult::default());
	};

	let is_del = context.subtype.as_deref() == Some("DEL");
	let permission = perm_char_for_sub_typ(context.subtype.as_deref());

	// The subject is a content id (a folder: its entry id); share entries are keyed by the
	// placement. A content placed several times names no single entry: `create_share` /
	// `delete_share` already wrote the entry they resolved, so the hook only checks it is settled.
	let entries = cloudillo_core::file_access::access_entries(&app, tn_id, resource_id).await?;
	// Narrowed to the one entry that settles it, and still authorized below: the early return
	// must not let a non-manager re-emit (store, federate, notify) a grant that already exists.
	let mut settled = false;
	let entries = if entries.len() > 1 {
		let mut holder = None;
		for file in &entries {
			let shares = app
				.meta_adapter
				.list_share_entries(tn_id, 'F', &file.entry_id, None, None)
				.await?;
			if shares.iter().any(|e| {
				e.subject_type == 'U'
					&& e.subject_id.as_ref() == audience.as_str()
					&& (is_del || e.permission == permission)
			}) {
				holder = Some(file.clone());
				break;
			}
		}
		match (holder, is_del) {
			// The grant is already stored.
			(Some(file), false) => {
				settled = true;
				vec![file]
			}
			// Nothing to revoke.
			(None, true) => {
				settled = true;
				entries.into_iter().take(1).collect()
			}
			// Ambiguous: Conflict below.
			_ => entries,
		}
	} else {
		entries
	};
	let check = match entries.as_slice() {
		[file] if is_del && is_self_revocation(&context.issuer, audience) => Ok(&file.entry_id),
		[file] => {
			authorize_share_change(&app, &context, &file.entry_id, (!is_del).then_some(permission))
				.await
				.map(|()| &file.entry_id)
		}
		[] => Err(Error::NotFound),
		_ => Err(Error::Conflict("FSHR subject names several entries".into())),
	};
	let resource_id: &str = match check {
		Ok(entry_id) => entry_id,
		Err(e) => {
			tracing::warn!(
				issuer = %context.issuer,
				subject = %resource_id,
				sub_typ = ?context.subtype,
				audience = %audience,
				"FSHR on_create denied: issuer may not manage this file's share set"
			);
			// Best effort: a failed cleanup must never turn a denial into a success, so the
			// original error is returned either way.
			if let Err(del_err) = app.meta_adapter.delete_action(tn_id, &context.action_id).await {
				tracing::warn!(
					action_id = %context.action_id,
					error = %del_err,
					"FSHR on_create: failed to remove the denied action row; it grants nothing \
					 (file_access::fshr_grant_level requires the issuer to be the file's \
					 upstream source) but will remain visible until the next cleanup"
				);
			} else {
				cloudillo_core::search_index_action(&app, tn_id, &context.action_id);
			}
			return Err(e);
		}
	};
	if settled {
		return Ok(HookResult::default());
	}

	if is_del {
		// Remove the share entry
		let entries =
			app.meta_adapter.list_share_entries(tn_id, 'F', resource_id, None, None).await?;
		for entry in entries {
			if entry.subject_type == 'U' && entry.subject_id.as_ref() == audience.as_str() {
				app.meta_adapter.delete_share_entry(tn_id, entry.id).await?;
				tracing::info!(
					"FSHR on_create: Deleted share entry for {} on {}",
					audience,
					resource_id
				);
			}
		}
		return Ok(HookResult::default());
	}

	// The action carries no `expiresAt`, and the adapter's upsert assigns `expires_at =
	// excluded.expires_at` — so read the existing row first, or a re-emitted FSHR quietly turns an
	// expiring grant into a permanent one.
	let existing = app
		.meta_adapter
		.list_share_entries(tn_id, 'F', resource_id, None, None)
		.await?
		.into_iter()
		.find(|e| e.subject_type == 'U' && e.subject_id.as_ref() == audience.as_str());

	if let Some(ref entry) = existing
		&& entry.permission == permission
	{
		// `create_share` already stored exactly this grant. Skipping the upsert also preserves
		// `created_by`, which the hook would otherwise rewrite to the issuer.
		return Ok(HookResult::default());
	}

	let entry = CreateShareEntry {
		subject_type: 'U',
		subject_id: audience.clone(),
		permission,
		expires_at: existing.and_then(|e| e.expires_at).map(Into::into),
	};

	match app
		.meta_adapter
		.create_share_entry(tn_id, 'F', resource_id, &context.issuer, &entry)
		.await
	{
		Ok(_) => {
			tracing::info!(
				"FSHR on_create: Created share entry for {} on {} (perm={})",
				audience,
				resource_id,
				permission
			);
		}
		Err(e) => {
			tracing::warn!("FSHR on_create: Failed to create share entry: {}", e);
			return Err(e);
		}
	}

	Ok(HookResult::default())
}

/// FSHR on_receive hook - Handle incoming file share request
///
/// Logic:
/// - Refuse a share whose subject we hold mirrored from a different upstream source, or as a
///   local non-BLOB
/// - If we are the audience and subType is not DEL: auto-accept per `file.share_accept`
///   (materialize into `__shared__`, rest at 'A', notify with `autoAccepted: true`), otherwise
///   set status to 'C' (confirmation required)
/// - DEL subtype doesn't require confirmation
pub async fn on_receive(app: App, context: HookContext) -> ClResult<HookResult> {
	tracing::debug!(
		"Native hook: FSHR on_receive for action {} from {} to {:?}",
		context.action_id,
		context.issuer,
		context.audience
	);

	// This hook only ever runs on the *recipient's* node (`post_store.rs` dispatches `OnCreate`
	// outbound and `OnReceive` inbound), so a mirrored entry we already hold for the subject is one
	// an earlier `on_accept` created, carrying `upstream_tag = issuer`. Judging it by its *owner*
	// would be wrong twice over: that resolves to the recipient tenant, which is never the issuer,
	// so every follow-up FSHR — a permission upgrade, a re-share, a `DEL` revocation — would be
	// refused; and on a community tenant a member could satisfy the test on their own local entry.
	//
	// Upstream is a placement column, so every entry is judged on its own. A missing entry is the
	// ordinary case — `on_accept` creates a reference for it. A reference from a different upstream
	// means the sender is claiming authority over content that is not theirs. A local entry is fine
	// for a BLOB (the reference beside it never touches the local bytes), but any other type carries
	// a single entry, so a reference beside a local one would make its id ambiguous. Refuse
	// outright rather than leaning on `file_access`'s issuer check, so no junk row lands. `file_access::fshr_grant_level` tests the
	// same tag from the other side — the two must agree or one gate contradicts the other.
	// A lookup error refuses too: failing open would let the sender skip the check.
	if let Some(file_id) = &context.subject {
		cloudillo_file::management::check_reference_subject(
			&app,
			context.tn_id,
			file_id,
			&context.issuer,
		)
		.await?;
	}

	// Check if we are the audience
	let is_audience = context.audience.as_ref() == Some(&context.tenant_tag);

	// The upstream revoking our grant: the badge `on_accept` cached in `file_user_data` goes with
	// it, or `cloudillo_file::filter` (which prefers the cache for a reference) keeps listing the
	// old level. Cleared, the list falls back to the live grant.
	if is_audience
		&& context.subtype.as_deref() == Some("DEL")
		&& let Some(file_id) = &context.subject
	{
		// The share is withdrawn: its notification goes to "withdrawn". Only the issuer's own
		// share: a DEL from anyone else must not archive it.
		cloudillo_core::notify::revoke_latest_action(
			&app,
			context.tn_id,
			"FSHR",
			Some(context.issuer.as_str()),
			Some(file_id.as_str()),
			Some(context.tenant_tag.as_str()),
		)
		.await;

		let entries = cloudillo_core::file_access::access_entries(&app, context.tn_id, file_id)
			.await
			.unwrap_or_else(|err| {
				tracing::warn!("FSHR on_receive: failed to look up the mirror entries: {}", err);
				Vec::new()
			});
		let mirrors = entries
			.iter()
			.filter(|e| e.upstream_tag.as_deref() == Some(context.issuer.as_str()));
		for e in mirrors {
			if let Err(err) = app
				.meta_adapter
				.update_file_user_data(
					context.tn_id,
					&context.tenant_tag,
					&e.entry_id,
					Patch::Undefined,
					Patch::Undefined,
					Patch::Null,
				)
				.await
			{
				tracing::warn!("FSHR on_receive: failed to clear the cached access_level: {}", err);
			}
		}
	}

	// Non-DEL shares addressed to us: auto-accept per `file.share_accept`, else require
	// confirmation. The resting status is declared here and written once by the post-store
	// pipeline (process.rs); `None` rests at 'A' (default).
	if is_audience && context.subtype.as_deref() != Some("DEL") {
		let field = |k: &str| context.content.as_ref().and_then(|c| c.get(k)).cloned();
		let mut data = serde_json::json!({
			"fileName": field("fileName"),
			"fileTp": field("fileTp"),
			"subType": context.subtype,
		});

		// Replays without state effects must not create files, so they never auto-accept.
		// A malformed share (materialize error) falls back to manual confirmation.
		if context.effects.state && auto_accept(&app, &context).await {
			match materialize_share(&app, &context, None).await {
				Ok(()) => {
					tracing::info!("FSHR: Auto-accepted file share from {}", context.issuer);
					data["autoAccepted"] = serde_json::Value::Bool(true);
					let notify = context.notification("action.FSHR", data);
					return Ok(HookResult { notify: Some(notify), ..Default::default() });
				}
				Err(err) => tracing::warn!(
					"FSHR: auto-accept of {} failed, falling back to confirmation: {}",
					context.action_id,
					err
				),
			}
		}

		tracing::info!(
			"FSHR: Received file share from {} - setting status to confirmation required",
			context.issuer
		);
		let notify = context.notification("action.FSHR", data);
		return Ok(HookResult { status: Some('C'), notify: Some(notify), ..Default::default() });
	}

	Ok(HookResult::default())
}

/// Whether `file.share_accept` auto-accepts this share: `all` always, `manual` (default) never
/// (also the fallback when the setting cannot be read), `connections` when the issuer is a
/// connection of the tenant that is not blocked, suspended or banned. On a community tenant
/// `connections` additionally needs the issuer to hold moderator+ there: a plain member's share
/// waits for a moderator.
async fn auto_accept(app: &App, context: &HookContext) -> bool {
	let mode = app
		.settings
		.get_string(context.tn_id, "file.share_accept")
		.await
		.unwrap_or_else(|_| "manual".into());
	match mode.as_str() {
		"all" => true,
		"connections" => {
			let community = context.tenant_type == "community";
			app.meta_adapter.read_profile(context.tn_id, &context.issuer).await.is_ok_and(
				|(_, p)| {
					p.connected.is_connected()
						&& !p
							.status
							.is_some_and(|s| crate::helpers::INACTIVE_MEMBER_STATUSES.contains(&s))
						&& (!community
							|| p.roles.as_deref().is_some_and(cloudillo_core::roles::is_moderator))
				},
			)
		}
		_ => false,
	}
}

/// FSHR on_accept hook - Create file entry when user accepts the share
///
/// The optional `parentId` hook var (from the accept body) picks where the entry lands; see
/// [`materialize_share`].
pub async fn on_accept(app: App, context: HookContext) -> ClResult<HookResult> {
	tracing::debug!(
		"Native hook: FSHR on_accept for action {} from {}",
		context.action_id,
		context.issuer
	);
	// A DEL rests at 'A' like an auto-accepted share, so the accept route lets it through:
	// it withdraws a share, there is nothing to place.
	if context.subtype.as_deref() == Some("DEL") {
		return Err(Error::ValidationError("FSHR: a revocation cannot be accepted".into()));
	}
	let parent_id = context.vars.get("parentId").and_then(|v| v.as_str()).map(str::to_owned);
	materialize_share(&app, &context, parent_id).await?;
	Ok(HookResult::default())
}

/// Where an accepted share lands: `None` → `SHARED_PARENT_ID`, `"__root__"` → the drive root
/// (NULL), otherwise a live local folder of the tenant (validation error if it is not one).
/// Returns `(parent_id, channel)` for the new entry.
async fn resolve_share_parent(
	app: &App,
	context: &HookContext,
	parent_id: Option<String>,
) -> ClResult<(Option<String>, Option<Box<str>>)> {
	let Some(parent_id) = parent_id else {
		return Ok((Some(SHARED_PARENT_ID.to_string()), None));
	};
	if parent_id == ROOT_PARENT_ID {
		return Ok((None, None));
	}
	let invalid = || Error::ValidationError("parentId is not a folder".into());
	// The caller's own gate (read, Write, trash, room entry) ran in `post_action_accept`
	// (`cloudillo_file::management::check_share_parent`). Here only the tenant-side shape is
	// checked, resolving as the tenant: a live local folder, not a reference.
	let ctx = file_access::FileAccessCtx {
		user_id_tag: &context.tenant_tag,
		tenant_id_tag: &context.tenant_tag,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let parent = match file_access::resolve_placement(
		app,
		context.tn_id,
		&parent_id,
		&ctx,
		AccessLevel::Read,
	)
	.await
	{
		Ok(r) => r.file_view,
		Err(Error::NotFound | Error::PermissionDenied) => return Err(invalid()),
		Err(e) => return Err(e),
	};
	// A reference folder (another share) is browsed upstream, so it takes no local children.
	if parent.file_tp.as_deref() != Some("FLDR")
		|| parent.upstream_tag.is_some()
		|| file_access::in_trash(app, context.tn_id, &parent).await?
	{
		return Err(invalid());
	}
	Ok((Some(parent.entry_id.to_string()), parent.channel))
}

/// Create the recipient's reference entry for an FSHR share (status Active, `upstream_tag` =
/// issuer) under `parent_id` as resolved by [`resolve_share_parent`], and seed its cached
/// access level from the sub-type.
pub async fn materialize_share(
	app: &App,
	context: &HookContext,
	parent_id: Option<String>,
) -> ClResult<()> {
	let tn_id = context.tn_id;
	let missing = |what: &str| Error::ValidationError(format!("FSHR: missing {}", what));

	let content = context.content.as_ref().ok_or_else(|| missing("content"))?;
	let content_type = content
		.get("contentType")
		.and_then(|v| v.as_str())
		.ok_or_else(|| missing("contentType"))?;
	let file_name = content
		.get("fileName")
		.and_then(|v| v.as_str())
		.ok_or_else(|| missing("fileName"))?;
	let file_tp = content
		.get("fileTp")
		.and_then(|v| v.as_str())
		.ok_or_else(|| missing("fileTp"))?;
	// Subject contains the file_id
	let file_id = context.subject.as_ref().ok_or_else(|| missing("subject"))?;

	tracing::info!(
		"FSHR: Accepting file share - creating file entry for {} from {} (type: {})",
		file_id,
		context.issuer,
		file_tp
	);

	// Another origin's reference or a local non-BLOB already holds this id (e.g. a second
	// pending FSHR for it from a different upstream): `on_receive` checked before either was
	// accepted, so check again now.
	cloudillo_file::management::check_reference_subject(app, tn_id, file_id, &context.issuer)
		.await?;

	// A reference from this upstream already exists (a repeat share, or accepting one that was
	// auto-accepted): refresh it in place instead of adding a second entry.
	let access_perm = perm_char_for_sub_typ(context.subtype.as_deref());
	let existing = cloudillo_core::file_access::access_entries(app, tn_id, file_id)
		.await?
		.into_iter()
		.find(|e| e.upstream_tag.as_deref() == Some(context.issuer.as_str()));
	if let Some(entry) = existing {
		if parent_id.is_some() {
			let (parent_id, channel) = resolve_share_parent(app, context, parent_id).await?;
			app.meta_adapter
				.move_entry_subtree(
					tn_id,
					&entry.entry_id,
					parent_id.as_deref(),
					channel.as_deref(),
				)
				.await?;
		}
		seed_access_level(app, context, &entry.entry_id, access_perm).await;
		return Ok(());
	}

	let (parent_id, channel) = resolve_share_parent(app, context, parent_id).await?;

	// Create file entry with status 'A' (active) and visibility direct (most restricted - owner and tenant can see)
	let create_opts = CreateFile {
		file_id: Some(file_id.clone().into()),
		parent_id: parent_id.map(Into::into),
		channel,
		upstream_tag: Some(context.issuer.clone().into()), // Shared files: upstream is the sharer
		content_type: content_type.into(),
		file_name: file_name.into(),
		file_tp: Some(file_tp.into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};

	let entry_id = match app.meta_adapter.create_file(tn_id, create_opts).await {
		Ok(file_result) => {
			tracing::info!("FSHR: Created shared file entry: {:?}", file_result);
			cloudillo_core::search_index_file(app, tn_id, &file_result.entry_id);
			file_result.entry_id
		}
		Err(e) => {
			tracing::error!("FSHR: Failed to create file entry: {}", e);
			return Err(e);
		}
	};

	seed_access_level(app, context, &entry_id, access_perm).await;
	Ok(())
}

/// Seed the recipient's cached access_level so the badge appears on first list without a refresh
/// round-trip; matches what `refresh_file` writes on subsequent reconciliations.
async fn seed_access_level(app: &App, context: &HookContext, entry_id: &str, perm: char) {
	if let Err(e) = app
		.meta_adapter
		.update_file_user_data(
			context.tn_id,
			&context.tenant_tag,
			entry_id,
			Patch::Undefined,
			Patch::Undefined,
			Patch::Value(perm),
		)
		.await
	{
		tracing::warn!(
			"FSHR on_accept: failed to seed cached access_level on file_user_data: {}",
			e
		);
	}
}

/// Only the pure decisions — everything else here needs a whole `App`. The resource-level half is
/// tested in `cloudillo_core::share_access`, and `on_receive`'s upstream guard has its companion
/// check tested as `cloudillo_core::file_access::fshr_grant_level`.
#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn perm_char_agrees_with_the_access_level_vocabulary() {
		// `authorize_share_change` caps the grant by converting the char straight back, so a
		// sub-type disagreeing with `AccessLevel` would be capped as a different level than it
		// stores.
		for (sub_typ, level) in [
			("ADMIN", AccessLevel::Admin),
			("WRITE", AccessLevel::Write),
			("COMMENT", AccessLevel::Comment),
		] {
			let c = perm_char_for_sub_typ(Some(sub_typ));
			assert_eq!(Some(c), level.to_perm_char(), "{sub_typ} must map to {level:?}");
			assert_eq!(AccessLevel::from_perm_char(c), level);
		}

		// Unknown and absent sub-types fall back to read, so an unrecognized vocabulary word can
		// never over-grant.
		for sub_typ in [None, Some("READ"), Some("write"), Some("")] {
			assert_eq!(perm_char_for_sub_typ(sub_typ), 'R');
		}
		assert_eq!(AccessLevel::Read.to_perm_char(), Some('R'));
	}

	#[test]
	fn self_revocation_is_the_only_ungated_del() {
		// A grantee dropping their own grant needs no standing; dropping anyone else's is share
		// management and goes through `authorize_share_change`.
		assert!(is_self_revocation("bob.example.com", "bob.example.com"));
		assert!(!is_self_revocation("bob.example.com", "alice.example.com"));
		// Exact match only — no prefix/suffix relationship counts.
		assert!(!is_self_revocation("bob.example.com", "sub.bob.example.com"));
		assert!(!is_self_revocation("", "alice.example.com"));
	}
}

// vim: ts=4
