// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! CMNT (Comment) action native hooks
//!
//! Handles comment lifecycle:
//! - on_create: Recomputes the parent action's comment stats for local comments
//! - on_receive: Recomputes the parent action's comment stats for incoming comments
//!
//! `actions.comments` holds the total comment count (federated as STAT `c`) and
//! `actions.comments_ts` the last-comment timestamp (epoch seconds = the newest
//! active child comment's created_at, federated as STAT `ct`). Both are
//! recomputed from the live child rows (see `recompute_comment_stats`) on every
//! create/delete so the count and the unread dot never drift. The reader's own
//! thread state lives in the root action's `A:<type>` reader-state row: every
//! node holding the thread stamps its `lastAt` and recomputes its `unread`
//! (update-only, `stamp_reader_thread`); the client compares `lastCommentAt`
//! with `readerState.readAt`.
//!
//! Both hooks gate on `ownership::owns_subject` (the parent stands in for the
//! "subject" here) — community-hosted posts have their `audience` set to the
//! community, so an issuer-only check would skip the count update on the
//! community tenant that actually hosts the post.
//!
//! After persisting the new count we emit a STAT action via
//! `stat_emit::emit_stat_for_subject` so followers learn about the change in
//! real time instead of waiting for the next outbox poll.

use crate::hooks::{HookContext, HookResult};
use crate::native_hooks::ownership::owns_subject;
use crate::native_hooks::stat_emit::emit_stat_for_subject;
use crate::prelude::*;
use cloudillo_core::notify::NewNotification;
use cloudillo_types::meta_adapter::{
	ActionCountGroupBy, ActionView, ListActionOptions, UpdateActionDataOptions,
};

/// CMNT on_create hook - Handle local comment creation
///
/// Recomputes the parent action's comment stats (count + last-comment timestamp)
/// from its live child rows if we own the parent. Both create and delete
/// subtypes recompute, so the count and unread dot stay correct without drift.
pub async fn on_create(app: App, context: HookContext) -> ClResult<HookResult> {
	tracing::debug!("Native hook: CMNT on_create for action {}", context.action_id);

	let tn_id = context.tn_id;
	let Some(parent_id) = &context.parent else {
		tracing::warn!("CMNT on_create: No parent specified");
		return Ok(HookResult::default());
	};

	let Some(parent_action) = app.meta_adapter.get_action(tn_id, parent_id).await? else {
		tracing::debug!("CMNT on_create: Parent action {} not found locally", parent_id);
		return Ok(HookResult::default());
	};

	// Auto-subscribe the local commenter to this thread at Tracking level
	// (coalesce — never downgrades an existing Watching/Muted choice). Runs
	// regardless of ownership: commenting on a remote post still tracks it on
	// our node, where the root action is cached. No-op if the root isn't cached.
	if context.subtype.as_deref() != Some("DEL") {
		let root_id = parent_action.root_id.as_deref().unwrap_or(parent_id.as_str());
		super::auto_track_root(&app, tn_id, root_id, "CMNT on_create").await;
	}
	stamp_reader_thread(&app, &context, &parent_action, parent_id).await;

	if !owns_subject(&parent_action, &context.tenant_tag) {
		tracing::debug!(
			"CMNT on_create: Parent {} not owned by us ({}) — skipping count update (non-authoritative for subject — STAT mirror path will handle counters)",
			parent_id,
			context.tenant_tag
		);
		return Ok(HookResult::default());
	}

	// Recompute the parent's comment stats from its live child rows (count of
	// active CMNT children + newest active child's created_at). Recomputing —
	// rather than ±1 / max-with-incoming — keeps both the federated count and the
	// unread-dot timestamp correct across creates and deletes without drift.
	let (count, comments_ts) = recompute_comment_stats(&app, tn_id, parent_id, &["CMNT"]).await?;
	tracing::info!(
		"CMNT{} on_create: {} on {} → STAT broadcast (count={}, ts={})",
		if context.subtype.as_deref() == Some("DEL") { ":DEL" } else { "" },
		context.issuer,
		parent_id,
		count,
		comments_ts
	);

	let update_opts = UpdateActionDataOptions {
		comments: Patch::Value(count),
		comments_ts: if comments_ts > 0 {
			Patch::Value(Timestamp(comments_ts))
		} else {
			Patch::Null
		},
		..Default::default()
	};

	if let Err(e) = app.meta_adapter.update_action_data(tn_id, parent_id, &update_opts).await {
		tracing::warn!(
			"CMNT on_create: Failed to update parent {} comment stats: {}",
			parent_id,
			e
		);
		return Ok(HookResult::default());
	}

	emit_stat_for_subject(&app, tn_id, &context.tenant_tag, parent_id, context.effects).await;

	Ok(HookResult::default())
}

/// CMNT on_receive hook - Handle incoming comment
///
/// Recomputes the parent action's comment stats (count + last-comment timestamp)
/// from its live child rows if we own the parent (per `ownership::owns_subject`,
/// which honours community-hosted posts). Both create and delete subtypes
/// recompute, so the count and unread dot stay correct without drift.
pub async fn on_receive(app: App, context: HookContext) -> ClResult<HookResult> {
	tracing::debug!("Native hook: CMNT on_receive for action {}", context.action_id);

	let tn_id = context.tn_id;
	let Some(parent_id) = &context.parent else {
		tracing::warn!("CMNT on_receive: No parent specified");
		return Ok(HookResult::default());
	};

	// Get parent action to check ownership
	let Some(parent_action) = app.meta_adapter.get_action(tn_id, parent_id).await? else {
		tracing::debug!("CMNT on_receive: Parent action {} not found locally", parent_id);
		return Ok(HookResult::default());
	};

	let owned = owns_subject(&parent_action, &context.tenant_tag);
	// The post author (we host the post) auto-tracks their own thread (coalesce) —
	// before the reader-state stamp, so a row it creates gets this comment too.
	if owned {
		let root_id = parent_action.root_id.as_deref().unwrap_or(parent_id.as_str());
		super::auto_track_root(&app, tn_id, root_id, "CMNT on_receive").await;
	}
	stamp_reader_thread(&app, &context, &parent_action, parent_id).await;
	let notify = comment_notification(&app, &context, &parent_action, parent_id).await;

	if !owned {
		tracing::debug!(
			"CMNT on_receive: Parent {} not owned by us ({}) — skipping count update (non-authoritative for subject — STAT mirror path will handle counters)",
			parent_id,
			context.tenant_tag
		);
		return Ok(HookResult { notify, ..Default::default() });
	}

	// Recompute the parent's comment stats from its live child rows — see the
	// on_create path for the rationale (count + newest-child timestamp, no drift).
	let (count, comments_ts) = recompute_comment_stats(&app, tn_id, parent_id, &["CMNT"]).await?;
	tracing::info!(
		"CMNT{} on_receive: {} on our action {} → STAT broadcast (count={}, ts={})",
		if context.subtype.as_deref() == Some("DEL") { ":DEL" } else { "" },
		context.issuer,
		parent_id,
		count,
		comments_ts
	);

	let update_opts = UpdateActionDataOptions {
		comments: Patch::Value(count),
		comments_ts: if comments_ts > 0 {
			Patch::Value(Timestamp(comments_ts))
		} else {
			Patch::Null
		},
		..Default::default()
	};

	if let Err(e) = app.meta_adapter.update_action_data(tn_id, parent_id, &update_opts).await {
		tracing::warn!(
			"CMNT on_receive: Failed to update parent {} comment stats: {}",
			parent_id,
			e
		);
		return Ok(HookResult { notify, ..Default::default() });
	}

	emit_stat_for_subject(&app, tn_id, &context.tenant_tag, parent_id, context.effects).await;

	Ok(HookResult { notify, ..Default::default() })
}

/// `action.CMNT` notification (group `cmnt:<root>`, data `{root, snippet}`) when someone
/// else comments on content the tenant authored — its own post on any host, or a reply to
/// its own comment. Not for edits, deletes, or a thread the tenant muted.
async fn comment_notification(
	app: &App,
	context: &HookContext,
	parent_action: &ActionView,
	parent_id: &str,
) -> Option<NewNotification> {
	if context.subtype.is_some()
		|| context.issuer == context.tenant_tag
		|| *parent_action.issuer.id_tag != *context.tenant_tag
	{
		return None;
	}
	let root_id = parent_action.root_id.as_deref().unwrap_or(parent_id);
	if thread_muted(app, context.tn_id, root_id).await {
		return None;
	}
	let mut n = context.notification(
		"action.CMNT",
		serde_json::json!({
			"root": root_id,
			"snippet": crate::helpers::content_snippet(context.content.as_ref()),
		}),
	);
	n.group_key = Some(format!("cmnt:{root_id}").into());
	Some(n)
}

/// The tenant muted the thread rooted at `root_id` (`notify = 'M'` on the root action's
/// reader-state row; an expired `notifyUntil` reads as unset). Best-effort: `false` on a
/// missing row or read error. Muted threads create no CMNT/REACT notification at all.
pub(crate) async fn thread_muted(app: &App, tn_id: TnId, root_id: &str) -> bool {
	matches!(
		app.meta_adapter.get_action(tn_id, root_id).await,
		Ok(Some(root)) if root.reader_state.as_ref().and_then(|r| r.notify) == Some('M')
	)
}

/// Stamp the reader's thread row (`A:<root type>`, ref = the root action) with this
/// comment and recompute its `unread`. Update-only: the row comes from auto-track or
/// `PATCH /api/reader-state`. Runs on every node holding the thread, owner or mirror,
/// so it sits before the ownership gate. Edit/delete markers only recompute.
/// Best-effort: failures are logged.
async fn stamp_reader_thread(
	app: &App,
	context: &HookContext,
	parent_action: &ActionView,
	parent_id: &str,
) {
	let tn_id = context.tn_id;
	let root_id = parent_action.root_id.as_deref().unwrap_or(parent_id);
	let kind = match app.meta_adapter.action_reader_kind(tn_id, root_id).await {
		Ok(Some(kind)) => kind,
		Ok(None) => return,
		Err(e) => {
			tracing::warn!("CMNT: reader kind of root {} failed: {}", root_id, e);
			return;
		}
	};
	if !matches!(context.subtype.as_deref(), Some("DEL" | "UPD")) {
		crate::helpers::stamp_reader_row(app, context, &kind, root_id, false).await;
	}
	crate::helpers::recompute_reader_row(app, tn_id, &context.action_id, &kind, root_id).await;
}

/// Recompute `(comment_count, last_comment_ts)` for `parent_id` from its live
/// children of `child_types`: grouped count excluding DEL markers, plus the
/// newest active child's `created_at` (drives the unread dot). `(0, 0)` when
/// empty. `child_types` selects the children — `&["CMNT"]` for a post's comment
/// thread, `&["MSG"]` for a group CONV (structurally a post with comments, so it
/// reuses the same `comments`/`comments_ts` columns).
pub(crate) async fn recompute_comment_stats(
	app: &App,
	tn_id: TnId,
	parent_id: &str,
	child_types: &[&str],
) -> ClResult<(u32, i64)> {
	let typ: Vec<String> = child_types.iter().map(|t| (*t).to_string()).collect();

	// Count active children (exclude DEL/UPD markers), like count_reposts.
	let count_opts = ListActionOptions {
		typ: Some(typ.clone()),
		parent_id: Some(parent_id.to_string()),
		..Default::default() // status unset → default "active" filter
	};
	let grouped = app
		.meta_adapter
		.count_actions_grouped(tn_id, &count_opts, ActionCountGroupBy::SubType)
		.await?;
	let total: i64 = grouped
		.into_iter()
		.filter(|(sub_type, _)| !matches!(sub_type.as_deref(), Some("DEL" | "UPD")))
		.map(|(_, cnt)| cnt)
		.sum();
	let count = u32::try_from(total).unwrap_or(u32::MAX);

	// Newest active child's created_at → last-comment timestamp for the dot.
	let newest_opts = ListActionOptions {
		typ: Some(typ),
		parent_id: Some(parent_id.to_string()),
		sort: Some("created".into()),
		sort_dir: Some("desc".into()),
		limit: Some(1),
		exclude_sub_typ: Some(Box::from([Box::from("DEL") as Box<str>, Box::from("UPD")])),
		..Default::default()
	};
	let newest = app.meta_adapter.list_actions(tn_id, &newest_opts).await?;
	let comments_ts = newest.first().map_or(0, |a| a.created_at.0);

	Ok((count, comments_ts))
}

// vim: ts=4
