// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use axum::{
	Json,
	extract::{ConnectInfo, Path, State},
	http::StatusCode,
	response::IntoResponse,
};
use cloudillo_types::extract::{JsonBody, Query};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

use cloudillo_types::hasher::hash;
use cloudillo_types::utils::{decode_jwt_no_verify, normalize_id_tag};

use cloudillo_core::{
	IdTag,
	extract::{Auth, OptionalAuth},
	file_access,
	rate_limit::RateLimitApi,
	roles,
};
use cloudillo_types::auth_adapter::ActionToken;
use cloudillo_types::meta_adapter;
use cloudillo_types::types::{self, ApiResponse};

use crate::{
	dsl::DslEngine,
	filter::filter_actions_by_visibility,
	helpers,
	perm::may_see_pending,
	prelude::*,
	process::{check_supported, token_supported},
	task::{self, ActionVerifierTask, CreateAction},
};

pub async fn list_actions(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(maybe_auth): OptionalAuth,
	Query(opts): Query<meta_adapter::ListActionOptions>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<meta_adapter::ActionView>>>)> {
	let res = list_actions_for(&app, tn_id, &tenant_id_tag, maybe_auth.as_ref(), opts).await?;
	Ok((StatusCode::OK, Json(res)))
}

/// `GET /api/actions` for `maybe_auth`, with its visibility guards (also `/api/me/summary`).
pub(crate) async fn list_actions_for(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	maybe_auth: Option<&cloudillo_types::auth_adapter::AuthCtx>,
	mut opts: meta_adapter::ListActionOptions,
) -> ClResult<ApiResponse<Vec<meta_adapter::ActionView>>> {
	opts.apply_include();
	// A share link or via-embed naming the tenant is anonymous here (`viewer.auth = None`).
	let viewer = cloudillo_core::channels::viewer_flags(maybe_auth, tenant_id_tag);
	let cloudillo_core::channels::ViewerFlags { is_tenant, is_leader, is_moderator, .. } = viewer;
	// `subscribed` reads the tenant's own follow state.
	if opts.subscribed == Some(true) && !is_tenant {
		return Err(Error::PermissionDenied);
	}
	// `status=` narrows, never widens: only visible statuses pass (unknown ones too stay out),
	// and pending moderation (`C`) is limited in SQL (`hide_pending`) to the tenant's, its
	// moderators' and the caller's own rows. A group moderator+
	// asking for `C` alone gets the knocks (SUBS) on their own groups, narrowed by `subject`
	// in the query itself so `limit` stays exact.
	let mut knocks_only = false;
	if let Some(status) = opts.status.take() {
		knocks_only = !is_tenant && !is_moderator && status.iter().all(|s| s == "C");
		let mut status: Vec<String> = status
			.into_iter()
			.filter(|s| meta_adapter::VISIBLE_ACTION_STATUSES.contains(&s.as_str()))
			.collect();
		if knocks_only && !status.is_empty() {
			let groups = match viewer.auth {
				Some(auth) => moderated_groups(app, tn_id, &auth.id_tag).await?,
				None => Vec::new(),
			};
			let subject: Vec<String> = match opts.subject.take() {
				Some(asked) => asked.into_iter().filter(|s| groups.contains(s)).collect(),
				None => groups,
			};
			if subject.is_empty()
				|| opts.typ.as_ref().is_some_and(|t| !t.iter().any(|t| t == "SUBS"))
			{
				status.clear();
			}
			opts.typ = Some(vec!["SUBS".into()]);
			opts.subject = Some(subject);
		}
		if status.is_empty() {
			let response = if opts.count == Some(true) {
				ApiResponse::count_only(0)
			} else {
				ApiResponse::with_next(Vec::new(), None)
			};
			return Ok(response);
		}
		opts.status = Some(status);
	}

	// A CONV listing lists groups: its settings updates and deletes are CONV rows too.
	if opts.typ.as_deref().is_some_and(|t| t == ["CONV"]) && opts.exclude_sub_typ.is_none() {
		opts.exclude_sub_typ = Some(Box::from([Box::from("UPD"), Box::from("DEL")]));
	}

	// Filter actions by visibility based on subject's access level
	let (subject_id_tag, is_authenticated) = match viewer.auth {
		Some(auth) => (auth.id_tag.as_ref(), true),
		None => ("", false),
	};

	// Home feed composition: when serving the merged home feed (no explicit
	// audience/audienceType and not a thread/single-action fetch), drop posts
	// addressed to communities the reader opted out of home
	// (`profiles.hidden_in_home = 1`). Explicit community/profile feeds and
	// thread/comment fetches (parent_id/root_id/action_id/subject) are left
	// untouched so a hidden community's own feed and threads still resolve.
	let is_home_feed = is_authenticated
		&& opts.audience.is_none()
		&& opts.audience_type.is_none()
		&& opts.parent_id.is_none()
		&& opts.root_id.is_none()
		&& opts.action_id.is_none()
		&& opts.subject.is_none()
		&& opts.container.is_none();
	if is_home_feed {
		let communities = app
			.meta_adapter
			.list_profiles(
				tn_id,
				&meta_adapter::ListProfileOptions {
					typ: Some(meta_adapter::ProfileType::Community),
					hidden_in_home: Some(true),
					..Default::default()
				},
			)
			.await?;
		let hidden: Vec<String> = communities.into_iter().map(|p| p.id_tag.to_string()).collect();
		if !hidden.is_empty() {
			opts.exclude_audiences = Some(hidden.into_boxed_slice());
		}
	}

	// Viewer id, relayed-hat exclusion, channel gate, pending (`C`) hiding and the SQL visibility
	// guard (`push_visibility_guard`, the query-level equivalent of
	// `filter_actions_by_visibility` below) for both the count and the list, so neither a
	// private aggregate nor a cursor anchored on a hidden row leaks on this guest route.
	// `known_rel` is reused by the defense-in-depth filters below.
	let known_rel = cloudillo_core::channels::apply_viewer_guard(
		app,
		tn_id,
		tenant_id_tag,
		&viewer,
		&mut opts,
		is_home_feed,
		// The knock queue: `C` SUBS already narrowed to the groups this caller moderates.
		knocks_only,
	)
	.await?;
	// The tenant's own mutes hide rooms from its unfiltered feed; `?channel=` bypasses them.
	if is_tenant && opts.channel.is_none() {
		let muted: Vec<Box<str>> = app
			.settings
			.list_by_prefix(tn_id, &["chan.mute".to_string()])
			.await?
			.into_iter()
			.filter(|(_, v, _)| matches!(v, cloudillo_core::settings::SettingValue::Bool(true)))
			.filter_map(|(k, _, _)| k.strip_prefix("chan.mute.").map(Box::from))
			.collect();
		if !muted.is_empty() {
			opts.muted_channels = Some(muted);
		}
	}

	// Read-receipt reciprocity: a tenant that sends none is shown none but its own. The CONV
	// owner still stores and relays members' receipts; only listing hides them.
	if !app.settings.get_bool(tn_id, "msg.send_read_receipts").await.unwrap_or(true) {
		opts.rcpt_issuer = Some(tenant_id_tag.into());
	}

	// Default 20, hard max 200; the adapter reads `opts.limit` and fetches one extra row.
	let limit = opts.limit.unwrap_or(20).clamp(1, 200);
	opts.limit = Some(limit);
	let limit = limit as usize;
	let sort_field = opts.sort.as_deref().unwrap_or("created");

	// Aggregate-only path. Wire contract: a `count=true` response has an empty `data`
	// array and surfaces the count only under the top-level `total`.
	if opts.count == Some(true) {
		let n = app.meta_adapter.count_actions(tn_id, &opts).await?;
		return Ok(ApiResponse::count_only(n));
	}

	let mut actions = app.meta_adapter.list_actions(tn_id, &opts).await?;

	// More exists when the adapter returned its extra row. Decide it, and take the cursor
	// anchor, on the raw rows: they are already SQL-guarded, and the defense-in-depth filter
	// below may still drop rows, so judging by what survives it would end paging early.
	let has_more = actions.len() > limit;
	actions.truncate(limit);
	// Build next cursor from the last raw row. The cursor's sort value must be the same
	// column the keyset query orders by, so sort=received cursors carry received_at
	// (falling back to created_at if a row has no received_at).
	let next_cursor = match actions.last() {
		Some(last) if has_more => {
			let sort_ts = if sort_field == "received" {
				last.received_at.map_or(last.created_at.0, |t| t.0)
			} else {
				last.created_at.0
			};
			let sort_value = serde_json::Value::Number(sort_ts.into());
			Some(types::CursorData::new(sort_field, sort_value, &last.action_id).encode())
		}
		_ => None,
	};

	let mut filtered = if is_leader {
		actions
	} else {
		filter_actions_by_visibility(
			app,
			tn_id,
			subject_id_tag,
			is_authenticated,
			tenant_id_tag,
			known_rel,
			actions,
		)
		.await?
	};

	// `include=subject` embeds each subject as the adapter read it: hold it to a listed row's
	// read rules, or a public REPOST carries a post the caller cannot read.
	if opts.include_subject == Some(true) {
		let enterable = opts.enterable_channels.as_deref();
		let hidden_hat = opts.exclude_hat_tag.as_deref();
		let candidates: Vec<_> = filtered
			.iter_mut()
			.filter_map(|a| a.subject_action.take().map(|s| *s))
			.filter(|s| {
				let status = s.status.as_deref().unwrap_or("A");
				meta_adapter::VISIBLE_ACTION_STATUSES.contains(&status)
					&& s.channel.as_ref().is_none_or(|c| enterable.is_none_or(|e| e.contains(c)))
					&& s.hat.as_ref().is_none_or(|h| hidden_hat != Some(&*h.id_tag))
			})
			.collect();
		// A held subject: the same rule as `GET /api/actions/{id}`.
		let mut subjects = Vec::with_capacity(candidates.len());
		let knocks = &mut std::collections::HashMap::new();
		for s in candidates {
			if may_see_pending(app, tn_id, &viewer, &s, knocks).await? {
				subjects.push(s);
			}
		}
		let subjects = if is_leader {
			subjects
		} else {
			filter_actions_by_visibility(
				app,
				tn_id,
				subject_id_tag,
				is_authenticated,
				tenant_id_tag,
				known_rel,
				subjects,
			)
			.await?
		};
		let by_id: std::collections::HashMap<_, _> =
			subjects.into_iter().map(|s| (s.action_id.clone(), s)).collect();
		for a in &mut filtered {
			a.subject_action =
				a.subject.as_deref().and_then(|id| by_id.get(id)).map(|s| Box::new(s.clone()));
		}
	}
	// Reader state is the account's own, not SADM's (as `/api/reader-state`).
	if !is_tenant {
		filtered.iter_mut().for_each(strip_private);
	}

	let response = ApiResponse::with_next(filtered, next_cursor);

	Ok(response)
}

/// Drops the tenant's own state from a view served to anyone else (embedded subject included).
fn strip_private(a: &mut meta_adapter::ActionView) {
	a.reader_state = None;
	if let Some(s) = a.subject_action.as_mut() {
		s.reader_state = None;
	}
}

/// `<A|P>:<TYPE>` with an upper-case ASCII type (`P:MSG`, `A:CONV`, …).
fn valid_reader_kind(kind: &str) -> bool {
	kind.split_once(':').is_some_and(|(class, typ)| {
		matches!(class, "A" | "P") && !typ.is_empty() && typ.bytes().all(|b| b.is_ascii_uppercase())
	})
}

/// `CursorData.s` of a reader-state cursor; `id` packs `"<kind> <ref>"` (kinds hold no space).
const READER_CURSOR_SORT: &str = "lastAt";

/// Decode a `GET /api/reader-state` cursor into the adapter keyset `(sort_ts, kind, ref)`.
fn decode_reader_cursor(cursor: &str) -> Option<(types::Timestamp, Box<str>, Box<str>)> {
	let c = types::CursorData::decode(cursor).filter(|c| c.s == READER_CURSOR_SORT)?;
	let (kind, ref_) = c.id.split_once(' ')?;
	Some((types::Timestamp(c.int_value()?), kind.into(), ref_.into()))
}

/// Query of `GET /api/reader-state`. `kind`: comma-separated kinds (`P:MSG,A:CONV`), absent =
/// every kind; `sort`: only `lastAt` (the default); `limit`: 1..=200, default 50 (clamped);
/// `cursor`: the previous page's `next`; `include`: `ref`, `last` (the `lastId` action).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListReaderStateQuery {
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	kind: Option<Vec<String>>,
	sort: Option<String>,
	limit: Option<u32>,
	cursor: Option<String>,
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	include: Option<Vec<String>>,
}

/// One `GET /api/reader-state` row: the [`meta_adapter::ReaderState`] plus, for `P:*` rows
/// with `include=ref`, the wire profile (the adapter embed itself is not serialized).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReaderStateItem {
	#[serde(flatten)]
	state: meta_adapter::ReaderState,
	#[serde(skip_serializing_if = "Option::is_none")]
	profile: Option<types::ProfileView>,
}

/// Wire form of a `P:*` row's `include=ref` profile. The owner's own view, so unfiltered;
/// no `msgState`/`feedState` — the row itself is that state.
fn reader_profile_info(p: meta_adapter::Profile<Box<str>>) -> types::ProfileView {
	types::ProfileView {
		id_tag: p.id_tag.to_string(),
		name: p.name.to_string(),
		r#type: Some(p.typ.as_str().to_string()),
		profile_pic: p.profile_pic.map(|s| s.to_string()),
		status: p.status,
		connected: Some(p.connected.is_connected()),
		following: Some(p.following),
		follower: Some(p.follower),
		trust: p.trust,
		roles: p.roles.map(|r| r.iter().map(ToString::to_string).collect()),
		..Default::default()
	}
}

/// `GET /api/reader-state` — one page of the reader's own follow state, newest activity
/// first (`COALESCE(lastAt, createdAt) DESC, kind, ref`), cursor-paginated. Owner only.
/// 400 on an invalid `kind`, `sort`, `include` or `cursor`.
pub async fn list_reader_state(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Query(q): Query<ListReaderStateQuery>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<ReaderStateItem>>>)> {
	// Reader state is the tenant owner's alone, never federated.
	if !cloudillo_core::abac::is_tenant_self(&auth, &id_tag) {
		return Err(Error::PermissionDenied);
	}
	if q.sort.as_deref().is_some_and(|s| s != READER_CURSOR_SORT) {
		return Err(Error::ValidationError("unknown sort".into()));
	}
	let kinds: Vec<Box<str>> = q.kind.unwrap_or_default().into_iter().map(Into::into).collect();
	if let Some(bad) = kinds.iter().find(|k| !valid_reader_kind(k)) {
		return Err(Error::ValidationError(format!("invalid kind: {bad}")));
	}
	let mut include_ref = false;
	let mut include_last = false;
	for inc in q.include.unwrap_or_default() {
		match inc.as_str() {
			"ref" => include_ref = true,
			"last" => include_last = true,
			_ => return Err(Error::ValidationError(format!("unknown include: {inc}"))),
		}
	}
	let cursor = match q.cursor.as_deref() {
		None => None,
		Some(c) => Some(
			decode_reader_cursor(c)
				.ok_or_else(|| Error::ValidationError("invalid cursor".into()))?,
		),
	};
	let limit = q.limit.unwrap_or(50).clamp(1, 200);
	// One extra row tells whether another page exists.
	let opts = meta_adapter::ListReaderStateOptions {
		kinds,
		limit: limit + 1,
		cursor,
		include_ref,
		include_last,
	};
	let mut rows = app.meta_adapter.list_reader_state(tn_id, &opts).await?;
	let page = usize::try_from(limit).unwrap_or(50);
	let has_more = rows.len() > page;
	rows.truncate(page);
	let next_cursor = rows.last().filter(|_| has_more).map(|r| {
		let ts = r.last_at.unwrap_or(r.created_at);
		let id = format!("{} {}", r.kind, r.ref_);
		types::CursorData::new(READER_CURSOR_SORT, serde_json::Value::from(ts.0), &id).encode()
	});
	let data = rows
		.into_iter()
		.map(|mut state| {
			let profile = state.profile.take().map(|p| reader_profile_info(*p));
			ReaderStateItem { state, profile }
		})
		.collect();

	let response = ApiResponse::with_next(data, next_cursor);
	Ok((StatusCode::OK, Json(response)))
}

/// `PATCH /api/reader-state/{kind}/{ref}` — upsert the reader's own state for one followed
/// thing; body [`meta_adapter::PatchReaderState`] (absent = unchanged, `null` = reset,
/// `readAt` forward-only and not nullable). `kind` is `P:<TYPE>` (ref = a locally known
/// profile idTag) or `A` / `A:<TYPE>` (ref = a local action id; the type always comes from
/// the action row, a mismatching `A:<TYPE>` is a 400). 200 + the stored row as a
/// [`ReaderStateItem`] (no `profile`); 400 bad kind / notify / body;
/// 403 non-owner; 404 unknown ref. When `readAt` advances on `P:MSG` / `A:CONV` a read
/// receipt goes out (the adapter already cleared `U` and recomputed `unread`).
pub async fn patch_reader_state(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path((kind, ref_)): Path<(String, String)>,
	JsonBody(body): JsonBody<serde_json::Value>,
) -> ClResult<(StatusCode, Json<ApiResponse<ReaderStateItem>>)> {
	if !cloudillo_core::abac::is_tenant_self(&auth, &id_tag) {
		return Err(Error::PermissionDenied);
	}
	// Decoded here so a bad body (`readAt: null`, a non-RFC3339 time) names the reader-state
	// patch in its 400. Unknown fields are ignored.
	let patch: meta_adapter::PatchReaderState = serde_json::from_value(body)
		.map_err(|e| Error::ValidationError(format!("invalid reader-state patch: {e}")))?;
	let (kind, ref_) = if kind == "A" || kind.starts_with("A:") {
		let actual = app
			.meta_adapter
			.action_reader_kind(tn_id, &ref_)
			.await?
			.ok_or(Error::NotFound)?;
		if kind != "A" && kind != actual {
			return Err(Error::ValidationError(format!("kind {kind} does not match the action")));
		}
		(actual, ref_)
	} else if matches!(kind.as_str(), "P:MSG" | "P:POST") {
		let ref_ = normalize_id_tag(&ref_).into_owned();
		// read_profile returns Error::NotFound when the row is absent.
		app.meta_adapter.read_profile(tn_id, &ref_).await?;
		(kind, ref_)
	} else {
		return Err(Error::ValidationError(format!("invalid kind: {kind}")));
	};
	// The stored (clamped) watermark, so a receipt never runs ahead of it.
	let read_at = app.meta_adapter.patch_reader_state(tn_id, &kind, &ref_, &patch, true).await?;
	if let Some(read_at) = read_at {
		let conv =
			if kind == "A:CONV" { app.meta_adapter.get_action(tn_id, &ref_).await? } else { None };
		send_read_receipt(&app, tn_id, &id_tag, &kind, &ref_, read_at, conv.as_ref()).await;
	}
	let state = app
		.meta_adapter
		.get_reader_state(tn_id, &kind, &ref_)
		.await?
		.ok_or(Error::NotFound)?;
	Ok((StatusCode::OK, Json(ApiResponse::new(ReaderStateItem { state, profile: None }))))
}

/// Body of `PATCH /api/actions/{id}/user-data`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchActionUserDataRequest {
	/// Star (private bookmark); `null` / `false` clears
	#[serde(default)]
	pub starred: types::Patch<bool>,
}

/// `PATCH /api/actions/{id}/user-data` — set the tenant owner's private star on an action.
/// Stars live only on the reader's home node (`action_user_data`), never federated, so the
/// action need not be stored here (a community post seen in a community feed). 200 +
/// [`meta_adapter::ActionUserData`]; 403 for anyone but the owner.
pub async fn patch_action_user_data(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Path(action_id): Path<String>,
	JsonBody(req): JsonBody<PatchActionUserDataRequest>,
) -> ClResult<Json<ApiResponse<meta_adapter::ActionUserData>>> {
	if !cloudillo_core::abac::is_tenant_self(&auth, &tenant_id_tag) {
		return Err(Error::PermissionDenied);
	}
	// A draft is only ever starred by its canonical `@<a_id>`: `@07` would star an id no
	// listing ever reads back; the adapter refuses the `@` form of a published row (NotFound).
	if let Some(rest) = action_id.strip_prefix('@') {
		let a_id: u64 = rest.parse().map_err(|_| Error::NotFound)?;
		if format!("@{a_id}") != action_id {
			return Err(Error::NotFound);
		}
	}
	let user_data =
		app.meta_adapter.update_action_user_data(tn_id, &action_id, req.starred).await?;
	Ok(Json(ApiResponse::new(user_data)))
}

/// Most ids one `GET /api/actions/user-data` takes.
const MAX_USER_DATA_IDS: usize = 100;

#[derive(Debug, Deserialize)]
pub struct GetActionUserDataQuery {
	/// Comma-separated action ids, at most [`MAX_USER_DATA_IDS`].
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	pub ids: Option<Vec<String>>,
}

/// `GET /api/actions/user-data?ids=a,b,…` — the owner's data for those actions, as
/// `{ [actionId]: ActionUserData }`; ids with none are absent. Lets a community view read the
/// stars kept on the reader's home node. Owner only (403); 400 past [`MAX_USER_DATA_IDS`].
pub async fn get_action_user_data(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Query(q): Query<GetActionUserDataQuery>,
) -> ClResult<Json<ApiResponse<std::collections::HashMap<Box<str>, meta_adapter::ActionUserData>>>>
{
	if !cloudillo_core::abac::is_tenant_self(&auth, &tenant_id_tag) {
		return Err(Error::PermissionDenied);
	}
	let ids: Vec<&str> = q.ids.iter().flatten().map(String::as_str).collect();
	if ids.len() > MAX_USER_DATA_IDS {
		return Err(Error::ValidationError(format!("at most {MAX_USER_DATA_IDS} ids")));
	}
	Ok(Json(ApiResponse::new(app.meta_adapter.get_action_user_data(tn_id, &ids).await?)))
}

/// After the owner's read watermark advanced, tell the other side — the DM
/// peer (`P:MSG`), or every member of a group CONV through its owner (`A:CONV`). Skipped
/// when the owner turned `msg.send_read_receipts` off. Best-effort: the watermark is
/// already stored.
async fn send_read_receipt(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	kind: &str,
	ref_: &str,
	read_at: types::Timestamp,
	conv: Option<&meta_adapter::ActionView>,
) {
	let (subject, audience): (Option<Box<str>>, Option<Box<str>>) = match (kind, conv) {
		("P:MSG", _) if ref_ != id_tag => (None, Some(ref_.into())),
		("A:CONV", Some(conv)) => {
			let owner = crate::native_hooks::ownership::conv_owner(conv);
			(Some(conv.action_id.clone()), (owner != id_tag).then(|| owner.into()))
		}
		_ => return,
	};
	if !app.settings.get_bool(tn_id, "msg.send_read_receipts").await.unwrap_or(true) {
		return;
	}
	let rcpt = CreateAction {
		typ: "RCPT".into(),
		subject,
		audience_tag: audience,
		content: Some(serde_json::json!(read_at.0)),
		..Default::default()
	};
	if let Err(e) = task::create_action(app, tn_id, id_tag, rcpt).await {
		warn!("read receipt for {} {} failed: {}", kind, ref_, e);
	}
}

/// Attachments are client-supplied file ids, so require the caller can already *read* each
/// one through a **local** entry the caller may publish (`may_publish_entry`, the gate
/// `task.rs::may_attach` re-applies when signing), so a refusal is a 4xx up front rather than a
/// creator task failing on every retry. Without this an action could name any file id in the
/// tenant.
///
/// Checked in the **unresolved** `@<f_id>` form: `files.file_id` is NULL until
/// `FileIdGeneratorTask` finalizes the row, and the whole `collect_file_deps` dependency
/// machinery exists because the client posts before that happens — resolving here would fail
/// the ordinary "upload a photo, then post it" flow. `resolve_file` accepts either form.
///
/// Only a BLOB attaches, and each id is rewritten to its content id, never the caller's entry
/// id: the granting entry's `file_id` is the content id, or `@<f_id>` while still pending.
///
/// Shared by create, draft PATCH and draft publish: a draft is re-checked on publish, which
/// also catches access revoked after it was saved.
async fn check_attachments(
	app: &App,
	tn_id: TnId,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	id_tag: &str,
	file_ids: &mut [Box<str>],
) -> ClResult<()> {
	// Before the loop, not downstream in `create_action_as`: the ladder walk per entry is
	// exactly what must not run.
	helpers::check_attachment_count(Some(file_ids))?;
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), id_tag);
	for file_id in file_ids.iter_mut() {
		// Local entries only: a reference (Pin / Place / FSHR) holds no local bytes, so it must
		// not lend a grant to the local content it names.
		let mut entries = file_access::access_entries(app, tn_id, file_id).await?;
		entries.retain(|e| e.upstream_tag.is_none());
		let admitted = match file_access::admitted(app, tn_id, entries, &ctx, None).await {
			Ok(admitted) => admitted,
			// Both collapse to 403 on purpose: a 404 here would tell the caller whether a file
			// id they cannot reach exists.
			Err(Error::NotFound | Error::PermissionDenied) => Vec::new(),
			// A database fault is not a denial and must not be logged as one.
			Err(e) => return Err(e),
		};
		let Some((view, _)) = admitted.into_iter().find(|(v, level)| {
			level.can_read() && cloudillo_file::management::may_publish_entry(v, &auth.id_tag)
		}) else {
			warn!("Rejecting action by {}: attachment {} not reachable", auth.id_tag, file_id);
			return Err(Error::PermissionDenied);
		};
		if view.file_tp.as_deref() != Some("BLOB") {
			return Err(Error::ValidationError("only a BLOB file can be attached".into()));
		}
		*file_id = view.file_id.ok_or(Error::NotFound)?;
	}
	Ok(())
}

/// `POST /api/actions` body: [`CreateAction`] with `visibility` as a word (`direct` = none)
/// and `flags` as an [`cloudillo_types::api_enums::ActionFlags`] object, converted to the
/// stored chars before signing. `CreateAction`'s own serde stays char-based: scheduler
/// payloads (`ActionCreatorTask`, `DraftPublishTask`) persist it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateActionRequest {
	#[serde(default, with = "cloudillo_types::api_enums::visibility::opt")]
	pub visibility: Option<char>,
	#[serde(default, with = "cloudillo_types::api_enums::flags::opt")]
	pub flags: Option<Box<str>>,
	/// Free-form extension object; stored as `CreateAction.x`. A body key `x` is ignored.
	pub extra: Option<serde_json::Value>,
	/// RFC3339 only (`CreateAction`'s own `Timestamp` also takes integers).
	pub expires_at: Option<types::ApiTime>,
	pub publish_at: Option<types::ApiTime>,
	#[serde(flatten)]
	pub action: CreateAction,
}

#[axum::debug_handler]
pub async fn post_action(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<CreateActionRequest>,
) -> ClResult<axum::response::Response> {
	let action = CreateAction {
		visibility: req.visibility,
		flags: req.flags,
		x: req.extra,
		expires_at: req.expires_at.map(Into::into),
		publish_at: req.publish_at.map(Into::into),
		// Stamped by this server only: `"api"` when the caller authenticated with a key. The
		// key's name stays local (it reaches every federated peer otherwise); a client-supplied
		// `via` never survives.
		via: auth.api_key.as_ref().map(|_| "api".into()),
		..req.action
	};
	let (action, ephemeral) = gate_create(&app, tn_id, &auth, &id_tag, action).await?;

	// Issued as the tenant, posted by `auth.id_tag` — on a community tenant those differ, and the
	// attachment visibility upgrade needs the member, not the community.
	let action_id = task::create_action_as(&app, tn_id, &id_tag, &auth.id_tag, action).await?;
	debug!("actionId {:?}", &action_id);
	if ephemeral {
		let response = ApiResponse::new(serde_json::json!({ "id": action_id }));
		return Ok((StatusCode::ACCEPTED, Json(response)).into_response());
	}

	// `get_action`, not a viewer-less `list_actions`: the list's draft guard hides the caller's
	// own fresh draft ('R') when no viewer is named.
	let mut created =
		app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;
	if !cloudillo_core::abac::is_tenant_self(&auth, &id_tag) {
		strip_private(&mut created);
	}

	let response = ApiResponse::new(created);

	Ok((StatusCode::CREATED, Json(response)).into_response())
}

/// Every gate an action passes before it is signed as the tenant: run on create, and through
/// [`gate_draft`] on draft publish and on a PATCH to a scheduled draft — a draft's final shape is
/// what gets signed. The outbound checks of `create_action_as` follow on either path.
/// Returns the action as `before_create` hooks left it, and whether its type is ephemeral.
async fn gate_create(
	app: &App,
	tn_id: TnId,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	id_tag: &str,
	mut action: CreateAction,
) -> ClResult<(CreateAction, bool)> {
	// Defense-in-depth: apkg:publish scoped keys can only create APKG actions
	if let Some(ref scope) = auth.scope
		&& scope.as_ref() == "apkg:publish"
		&& action.typ.as_ref() != "APKG"
	{
		return Err(Error::PermissionDenied);
	}
	let (typ, embedded_sub) = helpers::extract_type_and_subtype(&action.typ);
	// The subtype may ride in `type` or in `subType`; both gates below read it from here, and
	// the rest of the pipeline reads the embedded one, so the two must not disagree.
	if let (Some(embedded), Some(explicit)) = (embedded_sub.as_deref(), action.sub_typ.as_deref())
		&& embedded != explicit
	{
		return Err(Error::ValidationError("conflicting subtype in type and subType".into()));
	}
	let sub_typ = action.sub_typ.as_deref().map(str::to_owned).or(embedded_sub);
	// `messages:post:~room` keys: MSG only, into a listed room of this tenant. Judged on the
	// effective channel (a reply takes its thread's, as `create_action_as` does), so a listed
	// `channel` beside a parent in an unlisted room is refused; an unknown context or the open
	// floor fails closed. Room membership and parent read still apply below.
	if let Some(set) = auth.scope.as_deref().and_then(types::ScopeSet::parse)
		&& !set.post_channels.is_empty()
	{
		let (_, channel) = helpers::inherit_context(
			app.meta_adapter.as_ref(),
			tn_id,
			None,
			action.channel.clone(),
			action.parent_id.as_deref(),
			action.subject.as_deref(),
		)
		.await;
		let listed = channel.as_deref().is_some_and(|ch| {
			set.post_channels
				.iter()
				.any(|room| *cloudillo_core::channels::absolute_channel(id_tag, room) == *ch)
		});
		if typ != "MSG" || !listed {
			return Err(Error::PermissionDenied);
		}
	}
	// One spelling for BDG (`type: "BDG"`, `subType: "STD"`): the outbound key is built from the
	// raw `type` (`task::create_action`), the inbound one from the base type, so a bare
	// `type: "BDG:STD"` would key as `BDG:STD:STD:…` here and never dedup against its receiver.
	if typ == "BDG" {
		action.typ = "BDG".into();
		action.sub_typ = sub_typ.clone().map(Into::into);
	}
	// Strict known-check: an unknown type or unlisted subtype is refused outright, never signed
	// (a receiver would refuse it anyway, and `definition_for` would fall back to the base type).
	let dsl = app.ext::<Arc<DslEngine>>()?;
	let full = match &sub_typ {
		Some(sub) => format!("{typ}:{sub}"),
		None => typ.clone(),
	};
	if !dsl.is_known(&full) {
		return Err(Error::Unsupported(format!("unknown action type: {}", full)));
	}
	// `server_emitted` types (PTNR, FSHR, STAT, IDP:REG, PRINVT, RCPT) come from hooks and dedicated
	// endpoints, never a client's to sign as the tenant. An outbound hook cannot gate them: its
	// `issuer` is the tenant.
	if dsl
		.definition_for(&typ, sub_typ.as_deref())
		.and_then(|d| d.behavior.server_emitted)
		== Some(true)
	{
		return Err(Error::PermissionDenied);
	}
	// Ephemeral types (PRES, CSIG) are never stored, so there is no row to return below.
	let ephemeral = dsl
		.definition_for(&typ, sub_typ.as_deref())
		.and_then(|d| d.behavior.ephemeral)
		.unwrap_or(false);
	// Actions signed as the tenant that commit it to a relationship or endorsement: an APRV or
	// an accepted join request is the moderator's (as `/accept`); every other CONN (request,
	// UPD, empty or unknown subtype) and every FLLW the leader's (as the relationship PATCH).
	let needed = match (typ.as_str(), sub_typ.as_deref()) {
		("APRV" | "BDG", _) | ("CONN", Some("ACC")) => roles::MODERATOR_LEVEL,
		// `CONN:DEL` is the hierarchy guard's below.
		("CONN", Some("DEL")) => 0,
		("CONN" | "FLLW", _) => roles::LEADER_LEVEL,
		_ => 0,
	};
	if roles::highest_role_level(&auth.roles) < needed {
		return Err(Error::PermissionDenied);
	}

	// A child of a parent held here needs read on it, through the same path as GET (subscriber
	// bridge included); a deleted parent reads as missing there, so it rejects new children too.
	// A parent absent locally (a remote thread not mirrored here) is allowed, as inbound does.
	// `get_action_type` sees every status; an `@a_id` reference is always local.
	if let Some(parent_id) = action.parent_id.as_deref()
		&& (parent_id.starts_with('@')
			|| app.meta_adapter.get_action_type(tn_id, parent_id).await?.is_some())
	{
		crate::perm::check_action_read(app, tn_id, parent_id, auth, id_tag).await?;
	}
	// A held ('C') action subject (a REACT's, a REPOST's) is as hidden as a held parent. Only the
	// hold is checked: a subject the actor cannot read yet (a CONV a SUBS joins) stays allowed.
	if let Some(subject_id) = action.subject.as_deref()
		&& matches!(
			crate::subject_ref::parse_subject_ref(subject_id),
			Some(crate::subject_ref::SubjectRef::Action(_))
		) && let Some(subject) = app.meta_adapter.get_action(tn_id, subject_id).await?
		&& !may_see_pending(
			app,
			tn_id,
			&cloudillo_core::channels::viewer_flags(Some(auth), id_tag),
			&subject,
			&mut std::collections::HashMap::new(),
		)
		.await?
	{
		return Err(Error::NotFound);
	}

	// Role-hierarchy guard on community member removal (CONN:DEL). The authoritative
	// outbound check: only moderators+ may remove a member, and an actor may only remove a
	// member strictly below them (leaders may also remove peer leaders). Personal disconnects
	// are skipped, as is audience == the tenant itself, which `create_action_as` refuses.
	if typ == "CONN"
		&& sub_typ.as_deref() == Some("DEL")
		&& let Some(ref audience_tag) = action.audience_tag
		&& &**audience_tag != id_tag
	{
		let tenant = app.meta_adapter.read_tenant(tn_id).await?;
		if tenant.typ == meta_adapter::ProfileType::Community {
			let target_roles = match app.meta_adapter.read_profile_roles(tn_id, audience_tag).await
			{
				Ok(roles) => roles,
				Err(Error::NotFound) => None,
				Err(e) => return Err(e),
			}
			.unwrap_or_default();
			if !roles::can_manage_member_by_roles(&auth.roles, &target_roles) {
				warn!(
					"Rejecting CONN:DEL by {} against {} in community {}: insufficient role (actor_level={}, target_level={})",
					auth.id_tag,
					audience_tag,
					tn_id,
					roles::highest_role_level(&auth.roles),
					roles::highest_role_level(&target_roles)
				);
				return Err(Error::PermissionDenied);
			}
		}
	}

	// Canonical-form validation before the gate below, not after it: `is_community_invt`
	// routes on a raw `==` against the tenant tag, so a non-canonical `@Club.Example.COM`
	// aimed at the local `club.example.com` would miss the gate entirely. `create_action`
	// checks both fields again — cheap, and it keeps that function self-contained for its
	// other callers (`DraftPublishTask`).
	if let Some(audience_tag) = action.audience_tag.as_deref() {
		helpers::check_identity_field("audience", audience_tag)?;
	}
	if let Some(subject) = action.subject.as_deref() {
		helpers::check_subject_field(subject)?;
	}
	if let Some(file_ids) = action.attachments.as_mut() {
		check_attachments(app, tn_id, auth, id_tag, file_ids).await?;
	}

	// Type-specific pre-store gates (`before_create`): `on_create` runs after the row is stored
	// at 'A' and has no acting user, so a denial there could not prevent the row.
	let action = crate::hooks::run_before_create(
		app,
		crate::hooks::BeforeCreate {
			tn_id,
			tenant_tag: id_tag.into(),
			actor: auth.id_tag.clone(),
			actor_roles: auth.roles.clone(),
			typ,
			sub_typ,
			action,
		},
	)
	.await?;
	// Shape check last, on what the hooks returned: a PATCHed draft re-gated on publish must not
	// sign a token every peer would refuse (e.g. a POST:IMG left without an attachment).
	crate::task::validate_shape(dsl, &action)?;
	Ok((action, ephemeral))
}

/// [`gate_create`] plus the outbound checks `create_action_as` runs: a draft is signed by
/// `ActionCreatorTask` directly, so a re-gated draft would skip them otherwise.
async fn gate_draft(
	app: &App,
	tn_id: TnId,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	id_tag: &str,
	action: CreateAction,
) -> ClResult<(CreateAction, bool)> {
	let (action, ephemeral) = gate_create(app, tn_id, auth, id_tag, action).await?;
	task::check_outbound(app, tn_id, id_tag, &auth.id_tag, &action).await?;
	Ok((action, ephemeral))
}

#[derive(Debug, Deserialize)]
pub struct Inbox {
	token: String,
	related: Option<Vec<String>>,
}

/// Hard cap on the `related` bundle `/api/inbox` accepts.
///
/// `/api/inbox` is unauthenticated, and every stored related token that is not the primary's
/// declared subject now takes the fully-checked path in `process_related_actions`, which can
/// cost one outbound key fetch per distinct issuer. Without a cap a single accepted request
/// buys an attacker as many outbound requests as fits in the 1 MiB body limit.
///
/// `build_outbox_item` is the only producer in this tree and emits at most four (STAT,
/// subject token, subject STAT, bridged primary), so this is 2x the real ceiling. Raise it
/// only alongside a producer that actually needs more — the cost of a generous cap is paid
/// in outbound key fetches on an unauthenticated route.
/// Shared with `history_sync.rs`, which pre-stores the identical bundle from a peer-controlled
/// outbox response and must bound the same cost.
pub(crate) const MAX_RELATED_TOKENS: usize = 8;

#[axum::debug_handler]
pub async fn post_inbox(
	State(app): State<App>,
	tn_id: TnId,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	JsonBody(inbox): JsonBody<Inbox>,
) -> ClResult<(StatusCode, Json<ApiResponse<()>>)> {
	let dsl = app.ext::<Arc<DslEngine>>()?;
	// Pre-decode for the strict known-check and the PoW requirement, so both errors are returned
	// synchronously to the client. Refusing unverified is safe: it only refuses, and nothing is
	// stored or scheduled. An undecodable token falls through to the verifier's backstop.
	if let Ok(action_preview) = decode_jwt_no_verify::<ActionToken>(&inbox.token) {
		if let Err(e) = check_supported(dsl, &action_preview) {
			debug!(issuer = %action_preview.iss, error = %e, "inbox: refusing unsupported action");
			return Err(e);
		}
		// Check PoW requirement for CONN actions
		if action_preview.t.starts_with("CONN")
			&& let Err(pow_err) = app.rate_limiter.verify_pow(&addr.ip(), &inbox.token)
		{
			debug!("CONN action from {} requires PoW: {:?}", action_preview.iss, pow_err);
			return Err(pow_err.into());
		}
	}

	let action_id = hash("a", inbox.token.as_bytes());

	// Pass client address for rate limiting integration
	let client_address: Option<Box<str>> = Some(addr.ip().to_string().into());

	// Store related actions first (they wait for APRV verification before being processed)
	// Related actions are stored with ack_token pointing to the main action
	// They will be processed AFTER the main action (APRV) is verified
	if let Some(related_tokens) = inbox.related {
		// Reject the whole request rather than truncating: a truncated bundle would leave
		// the APRV referencing tokens that were never stored.
		if related_tokens.len() > MAX_RELATED_TOKENS {
			warn!(
				count = related_tokens.len(),
				client = %addr.ip(),
				"inbox: related token bundle over cap, rejecting"
			);
			return Err(Error::ValidationError("Too many related tokens".into()));
		}
		for related_token in related_tokens {
			let related_id = hash("a", related_token.as_bytes());
			// An unknown or undecodable related token is dropped; the primary proceeds.
			if !token_supported(dsl, &related_token) {
				debug!(related_id = %related_id, "inbox: skipping unsupported related action");
				continue;
			}
			debug!(
				"Storing related action {} (waiting for {} verification)",
				related_id, action_id
			);

			// Store the related action token with ack_token linking to the APRV
			// Status 'W' = waiting for APRV verification
			// The APRV on_receive hook will process these after verifying the APRV
			if let Err(e) = app
				.meta_adapter
				.create_inbound_action(tn_id, &related_id, &related_token, Some(&action_id))
				.await
			{
				// Ignore duplicate errors - action may already exist
				debug!("Related action {} storage: {} (may be duplicate)", related_id, e);
			}
		}
	}

	// Process main action (APRV) - its on_receive hook will trigger related action processing.
	// Use the default retry policy (10 attempts, 60s..3600s exponential back-off) so the
	// verifier can recover from transient failures during attachment sync — e.g. a
	// momentarily unreachable source server or a slow blob fetch.
	let task = ActionVerifierTask::new(tn_id, inbox.token.into(), client_address.clone());
	let _task_id = app.scheduler.task(task).with_automatic_retry().await?;

	let response = ApiResponse::new(());

	Ok((StatusCode::CREATED, Json(response)))
}

/// POST /api/inbox/sync - Synchronously process incoming action (e.g., IDP:REG)
///
/// This endpoint processes certain action types synchronously and returns the hook's response.
/// Used for action types like IDP:REG that need immediate feedback.
/// Uses token-based authentication like /inbox but processes synchronously and returns the hook result.
#[axum::debug_handler]
pub async fn post_inbox_sync(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(_id_tag): IdTag,
	ConnectInfo(socket_addr): ConnectInfo<std::net::SocketAddr>,
	JsonBody(inbox): JsonBody<Inbox>,
) -> ClResult<(StatusCode, Json<ApiResponse<serde_json::Value>>)> {
	use crate::process::process_inbound_action_token;

	debug!("POST /api/inbox/sync - Processing synchronous action");

	// Pre-decode for the strict known-check and the PoW requirement (same as post_inbox)
	if let Ok(action_preview) = decode_jwt_no_verify::<ActionToken>(&inbox.token) {
		if let Err(e) = check_supported(app.ext::<Arc<DslEngine>>()?, &action_preview) {
			debug!(issuer = %action_preview.iss, error = %e, "inbox/sync: refusing unsupported");
			return Err(e);
		}
		if action_preview.t.starts_with("CONN")
			&& let Err(pow_err) = app.rate_limiter.verify_pow(&socket_addr.ip(), &inbox.token)
		{
			debug!("CONN action from {} requires PoW: {:?}", action_preview.iss, pow_err);
			return Err(pow_err.into());
		}
	}

	// Create action ID from token hash
	let action_id_box = hash("a", inbox.token.as_bytes());
	let action_id = action_id_box.to_string();

	// Extract client IP address for hooks that need it (e.g., IDP:REG with "auto" address)
	let client_address = Some(socket_addr.ip().to_string());

	// Process the action synchronously and get the hook result
	let hook_result = process_inbound_action_token(
		&app,
		tn_id,
		&action_id,
		&inbox.token,
		true,
		client_address,
		crate::post_store::Origin::Live,
	)
	.await
	.map_err(|e| {
		warn!(error = %e, "Failed to process synchronous action");
		e
	})?;

	// Extract the return value from the hook result (or empty object if no return value)
	let response_data = hook_result.unwrap_or(serde_json::json!({}));

	debug!("POST /api/inbox/sync - Synchronous action {} processed successfully", action_id);

	let response = ApiResponse::new(response_data);

	Ok((StatusCode::CREATED, Json(response)))
}

/// The viewer whose `userData` an action response carries: the caller's own. A credential
/// naming the tenant without being it (share link, via-embed) has none.
fn own_viewer<'a>(
	auth: &'a cloudillo_types::auth_adapter::AuthCtx,
	tenant_id_tag: &str,
) -> Option<&'a str> {
	(!cloudillo_core::abac::names_tenant_without_being_it(auth, tenant_id_tag))
		.then_some(auth.id_tag.as_ref())
}

/// GET /api/actions/{id} - Get a single action
pub async fn get_action_by_id(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(maybe_auth): OptionalAuth,
	Path(action_id): Path<String>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::ActionView>>)> {
	let viewer = maybe_auth.as_ref().and_then(|a| own_viewer(a, &tenant_id_tag));
	let action = app.meta_adapter.get_action_for_viewer(tn_id, &action_id, viewer).await?;
	let flags = cloudillo_core::channels::viewer_flags(maybe_auth.as_ref(), &tenant_id_tag);
	let is_account = flags.is_tenant;

	let action = match action {
		Some(mut a) => {
			// Held for moderation ('C'): `may_see_pending`. An embedded held subject too.
			let knocks = &mut std::collections::HashMap::new();
			if !may_see_pending(&app, tn_id, &flags, &a, knocks).await? {
				return Err(Error::NotFound);
			}
			if let Some(sub) = a.subject_action.as_deref()
				&& !may_see_pending(&app, tn_id, &flags, sub, knocks).await?
			{
				a.subject_action = None;
			}
			Some(a)
		}
		None => None,
	};

	match action {
		Some(a)
			if crate::helpers::rcpt_hidden(
				&app,
				tn_id,
				&a.typ,
				&a.issuer.id_tag,
				&tenant_id_tag,
			)
			.await =>
		{
			Err(Error::NotFound)
		}
		Some(mut a) => {
			if !is_account {
				strip_private(&mut a);
			}
			let response = ApiResponse::new(a);
			Ok((StatusCode::OK, Json(response)))
		}
		None => Err(Error::NotFound),
	}
}

/// DELETE /api/actions/{id} - Delete action
pub async fn delete_action(
	State(app): State<App>,
	tn_id: TnId,
	Path(action_id): Path<String>,
) -> ClResult<StatusCode> {
	app.meta_adapter.delete_action(tn_id, &action_id).await?;
	// Cheap; a deleted BDG must drop out of the cached /me.
	app.profile_me.invalidate(tn_id);
	cloudillo_core::search_index_action(&app, tn_id, &action_id);
	info!("Deleted action {}", action_id);

	Ok(StatusCode::NO_CONTENT)
}

/// Optional body of POST /api/actions/{id}/accept.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptActionRequest {
	/// FSHR: target folder for the accepted share (`"__root__"` = drive root; absent = the
	/// `__shared__` landing place). Passed to the hook as the `parentId` var.
	pub parent_id: Option<String>,
}

/// POST /api/actions/{id}/accept - Accept an action
pub async fn post_action_accept(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path(action_id): Path<String>,
	body: axum::body::Bytes,
) -> ClResult<StatusCode> {
	// Optional body: clients send `Content-Type: application/json` with no body at all, which
	// `Option<JsonBody<_>>` rejects, so an empty body means "no options".
	let req: AcceptActionRequest = if body.is_empty() {
		AcceptActionRequest::default()
	} else {
		serde_json::from_slice(&body)
			.map_err(|e| Error::ValidationError(format!("invalid accept body: {e}")))?
	};
	info!("User {} accepting action {}", auth.id_tag, action_id);

	// Fetch the action from database
	let action = app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;

	// Authority first: a moderator of the tenant, or the profile the action is addressed to.
	// Only an authorized caller learns (400) that the action is not resolvable here.
	if !crate::native_hooks::ownership::accept_authority(&action, &auth.id_tag, &auth.roles)
		&& !crate::native_hooks::ownership::knock_authority(
			&app,
			tn_id,
			&action,
			&auth.id_tag,
			&["C"],
		)
		.await?
	{
		return Err(Error::PermissionDenied);
	}
	if !crate::native_hooks::ownership::accept_applicable(&action, &id_tag, &auth.id_tag) {
		return Err(Error::ValidationError("action is not resolvable in this inbox".into()));
	}
	// Pending ('C'), or an auto-accepted ('A') FSHR grant (not a DEL) that may still be placed. An active
	// action of any other type has nothing left to accept, and re-running the status update,
	// on_accept hook and APRV would duplicate them.
	// A rejected ('X') or deleted row is already a 404 above (`get_action` hides it).
	let pending = action.status.as_deref() == Some("C");
	let dsl = app.ext::<Arc<DslEngine>>()?;
	let resolved_type = dsl.resolve_action_type(&action.typ, action.sub_typ.as_deref());
	let has_on_accept = match &resolved_type {
		Some(t) => dsl.has_hook(&app, t, crate::hooks::HookType::OnAccept).await?,
		None => false,
	};
	let replaceable = action.status.as_deref() == Some("A")
		&& action.typ.as_ref() == "FSHR"
		&& action.sub_typ.as_deref() != Some("DEL")
		&& has_on_accept;
	if !(pending || replaceable) {
		return Err(Error::ValidationError("action is not awaiting a response".into()));
	}
	// The placement is the caller's own create: checked as the caller, not as the tenant the
	// hook resolves for.
	if let Some(p) = req.parent_id.as_deref() {
		cloudillo_file::management::check_share_parent(&app, &auth, &id_tag, p).await?;
	}

	if let Some(resolved_type) = resolved_type.filter(|_| has_on_accept) {
		use crate::hooks::{HookContext, HookType};

		let tenant_type = app.meta_adapter.read_tenant(tn_id).await?.typ.as_str();
		let hook_context = HookContext::builder()
			.action_id(&*action.action_id)
			.action_type(&*action.typ)
			.subtype(action.sub_typ.clone().map(|s| s.to_string()))
			.issuer(&*action.issuer.id_tag)
			.audience(action.audience.as_ref().map(|a| a.id_tag.to_string()))
			.parent(action.parent_id.clone().map(|s| s.to_string()))
			.subject(action.subject.clone().map(|s| s.to_string()))
			.content(action.content.clone())
			.attachments(
				action
					.attachments
					.clone()
					.map(|v| v.iter().map(|a| a.file_id.to_string()).collect()),
			)
			.created_at(format!("{}", action.created_at.0))
			.expires_at(action.expires_at.map(|ts| format!("{}", ts.0)))
			.tenant(tn_id, &*id_tag, tenant_type)
			.inbound()
			.vars(
				req.parent_id
					.iter()
					.map(|p| ("parentId".to_string(), serde_json::Value::from(p.as_str())))
					.collect(),
			)
			.build();

		if let Err(e) =
			dsl.execute_hook(&app, &resolved_type, HookType::OnAccept, hook_context).await
		{
			warn!(
				action_id = %action_id,
				action_type = %action.typ,
				user = %auth.id_tag,
				tenant_id = %tn_id.0,
				error = %e,
				"DSL on_accept hook failed"
			);
			// The accept did not take effect: fail the request and leave the action at 'C'.
			return Err(e);
		}
	}

	if !pending {
		info!(action_id = %action_id, user = %auth.id_tag, "Active action re-accepted (placed)");
		return Ok(StatusCode::NO_CONTENT);
	}

	let is_approvable = dsl
		.definition_for(&action.typ, action.sub_typ.as_deref())
		.is_some_and(|d| d.behavior.approvable.unwrap_or(false));

	// A held approvable action's attachments were kept owner-only: widen them to its audience
	// (`pending`, so the row is at 'C'). Before the status write, so a failure leaves it at 'C'.
	if is_approvable && action.visibility.is_some() {
		app.meta_adapter
			.set_managed_entries_visibility(tn_id, &action_id, action.visibility)
			.await?;
	}

	// Update action status to 'A' (Accepted)
	let update_opts = cloudillo_types::meta_adapter::UpdateActionDataOptions {
		status: cloudillo_types::types::Patch::Value(crate::status::ACTIVE),
		..Default::default()
	};
	app.meta_adapter.update_action_data(tn_id, &action_id, &update_opts).await?;
	// The decision is made: its inbox notification is read. Best-effort.
	if let Err(e) = app.meta_adapter.read_notifications_by_ref(tn_id, &action_id).await {
		warn!(action_id = %action_id, error = %e, "failed to mark notifications read on accept");
	}
	cloudillo_core::search_index_action(&app, tn_id, &action_id);
	// A held REPOST ran no `on_receive` hook: its repost count of our post moves now.
	if &*action.typ == "REPOST"
		&& let Some(subject_id) = action.subject.as_deref()
		&& let Some(subject) = app.meta_adapter.get_action(tn_id, subject_id).await?
		&& crate::native_hooks::ownership::owns_subject(&subject, &id_tag)
	{
		crate::native_hooks::repost::refresh_repost_stat(
			&app,
			tn_id,
			&id_tag,
			subject_id,
			crate::post_store::Effects::ALL,
		)
		.await?;
	}

	// If action type is approvable, create APRV action to signal approval to the issuer
	if is_approvable {
		// Create APRV action with:
		// - audience = action.issuer_tag (original sender receives the approval)
		// - subject = action_id (the action being approved)
		// - visibility = 'F' so APRV broadcasts to our followers
		let aprv_action = CreateAction {
			typ: "APRV".into(),
			audience_tag: Some(action.issuer.id_tag.clone()),
			subject: Some(action_id.clone().into()),
			visibility: Some('F'),
			..Default::default()
		};

		match task::create_action(&app, tn_id, &id_tag, aprv_action).await {
			Ok(_) => {
				info!(
					action_id = %action_id,
					issuer = %action.issuer.id_tag,
					"APRV action created for accepted action"
				);
			}
			Err(e) => {
				warn!(
					action_id = %action_id,
					error = %e,
					"Failed to create APRV action for accepted action"
				);
				// Don't fail the accept request if APRV creation fails
			}
		}
	}

	info!(
		action_id = %action_id,
		action_type = %action.typ,
		user = %auth.id_tag,
		"Action accepted"
	);

	Ok(StatusCode::NO_CONTENT)
}

/// The groups whose knocks `id_tag` may see and resolve without being a tenant moderator: the
/// subjects of their own active SUBS rows holding a moderator+ `x.role`. A mapped community
/// moderator/leader is a tenant moderator already (`is_unscoped_moderator`).
async fn moderated_groups(app: &App, tn_id: TnId, id_tag: &str) -> ClResult<Vec<String>> {
	let opts = meta_adapter::ListActionOptions {
		typ: Some(vec!["SUBS".into()]),
		issuer: Some(id_tag.into()),
		status: Some(vec!["A".into()]),
		exclude_sub_typ: Some(Box::from([Box::from("DEL")])),
		// ponytail: single page, add paging if one member holds >1000 groups
		limit: Some(1000),
		..Default::default()
	};
	Ok(app
		.meta_adapter
		.list_actions(tn_id, &opts)
		.await?
		.into_iter()
		.filter(|s| {
			helpers::get_subscription_role(s.x.as_ref()) >= helpers::SubscriptionRole::Moderator
		})
		.filter_map(|s| s.subject.map(Into::into))
		.collect())
}

/// POST /api/actions/{id}/reject - Reject an action
pub async fn post_action_reject(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path(action_id): Path<String>,
) -> ClResult<StatusCode> {
	info!("User {} rejecting action {}", auth.id_tag, action_id);

	// Fetch the action from database
	let action = app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;

	// Authority first: a moderator of the tenant, or the profile the action is addressed to.
	// Only an authorized caller learns (400) that the action is not resolvable here.
	if !crate::native_hooks::ownership::accept_authority(&action, &auth.id_tag, &auth.roles)
		&& !crate::native_hooks::ownership::knock_authority(
			&app,
			tn_id,
			&action,
			&auth.id_tag,
			&["C", "A"],
		)
		.await?
		|| !crate::native_hooks::ownership::kick_allowed(&app, tn_id, &action, &auth.id_tag).await?
	{
		return Err(Error::PermissionDenied);
	}
	if !crate::native_hooks::ownership::accept_applicable(&action, &id_tag, &auth.id_tag) {
		return Err(Error::ValidationError("action is not resolvable in this inbox".into()));
	}

	// Execute DSL on_reject hook if action type has one
	let dsl = app.ext::<Arc<DslEngine>>()?;
	if let Some(resolved_type) = dsl.resolve_action_type(&action.typ, action.sub_typ.as_deref()) {
		use crate::hooks::{HookContext, HookType};

		let tenant_type = app.meta_adapter.read_tenant(tn_id).await?.typ.as_str();
		let hook_context = HookContext::builder()
			.action_id(&*action.action_id)
			.action_type(&*action.typ)
			.subtype(action.sub_typ.clone().map(|s| s.to_string()))
			.issuer(&*action.issuer.id_tag)
			.audience(action.audience.as_ref().map(|a| a.id_tag.to_string()))
			.parent(action.parent_id.clone().map(|s| s.to_string()))
			.subject(action.subject.clone().map(|s| s.to_string()))
			.content(action.content.clone())
			.attachments(
				action
					.attachments
					.clone()
					.map(|v| v.iter().map(|a| a.file_id.to_string()).collect()),
			)
			.created_at(format!("{}", action.created_at.0))
			.expires_at(action.expires_at.map(|ts| format!("{}", ts.0)))
			.tenant(tn_id, &*id_tag, tenant_type)
			.inbound()
			.build();

		if let Err(e) =
			dsl.execute_hook(&app, &resolved_type, HookType::OnReject, hook_context).await
		{
			warn!(
				action_id = %action_id,
				action_type = %action.typ,
				user = %auth.id_tag,
				tenant_id = %tn_id.0,
				error = %e,
				"DSL on_reject hook failed"
			);
			// Don't fail the request if hook fails - log and continue
		}
	}

	// A rejected approvable action's attachments go back to owner-only (an active one had them
	// at its audience). Only this action's managed entries: another sharing the content keeps its.
	if dsl
		.definition_for(&action.typ, action.sub_typ.as_deref())
		.is_some_and(|d| d.behavior.approvable.unwrap_or(false))
	{
		app.meta_adapter.set_managed_entries_visibility(tn_id, &action_id, None).await?;
	}

	let update_opts = cloudillo_types::meta_adapter::UpdateActionDataOptions {
		status: cloudillo_types::types::Patch::Value(crate::status::REJECTED),
		..Default::default()
	};
	app.meta_adapter.update_action_data(tn_id, &action_id, &update_opts).await?;
	// The decision is made: its inbox notification is read. Best-effort.
	if let Err(e) = app.meta_adapter.read_notifications_by_ref(tn_id, &action_id).await {
		warn!(action_id = %action_id, error = %e, "failed to mark notifications read on reject");
	}
	if cloudillo_types::badges::is_badge_type(&action.typ) {
		app.profile_me.invalidate(tn_id);
	}
	cloudillo_core::search_index_action(&app, tn_id, &action_id);

	info!(
		action_id = %action_id,
		action_type = %action.typ,
		user = %auth.id_tag,
		"Action rejected"
	);

	Ok(StatusCode::NO_CONTENT)
}

/// Request body for PATCH /api/actions/{id}.
///
/// Allowed only for drafts (status `R`) and scheduled actions (status `S`).
/// `publishAt` updates the scheduled publish time; the convention here is that
/// scheduled drafts store the target publish instant in the `created_at`
/// column (see `publish_draft` and `task::handle_create_action`), so we map
/// `publishAt` → `UpdateActionDataOptions::created_at`. State transitions
/// (draft → scheduled/published) still go through POST /actions/:id/publish.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchActionRequest {
	/// Editable (`null` = none): a draft is re-gated as a whole on publish, and on PATCH once
	/// scheduled. Must match a subtype embedded in the stored `type` (`CONN:DEL`).
	#[serde(default, rename = "subType")]
	pub sub_typ: cloudillo_types::types::Patch<Box<str>>,
	/// Not clearable through PATCH (`null` = no change).
	pub content: Option<serde_json::Value>,
	/// `null` clears the attachment list.
	#[serde(default)]
	pub attachments: cloudillo_types::types::Patch<Vec<Box<str>>>,
	/// Visibility word; `null` / `"direct"` clears it to NULL (direct).
	#[serde(
		default,
		deserialize_with = "cloudillo_types::api_enums::visibility::patch::deserialize"
	)]
	pub visibility: cloudillo_types::types::Patch<char>,
	/// [`cloudillo_types::api_enums::ActionFlags`] object; `null` clears to the defaults.
	#[serde(default, deserialize_with = "cloudillo_types::api_enums::flags::patch::deserialize")]
	pub flags: cloudillo_types::types::Patch<String>,
	/// Extensible metadata; `null` clears it.
	#[serde(rename = "extra", default)]
	pub x: cloudillo_types::types::Patch<serde_json::Value>,
	/// Scheduled publish time; `null` is refused (the readers need a time).
	#[serde(default)]
	pub publish_at: cloudillo_types::types::Patch<cloudillo_types::types::ApiTime>,
	/// Room of a root draft; `null` moves it back to the open floor.
	#[serde(default)]
	pub channel: cloudillo_types::types::Patch<String>,
}

/// PATCH /api/actions/{id} - Update a draft action
pub async fn patch_action(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path(action_id): Path<String>,
	JsonBody(mut req): JsonBody<PatchActionRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::ActionView>>)> {
	// Only drafts can be updated
	if !action_id.starts_with('@') {
		return Err(Error::ValidationError("Only draft actions can be updated".into()));
	}

	// Verify the action exists and is a draft/scheduled owned by this user. Read, gate, write and
	// re-enqueue under the draft lock: the status checked is the status written over.
	let _draft = task::DRAFT_LOCK.lock().await;
	let action = app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;
	if !matches!(action.status.as_deref(), Some("R" | "S")) {
		return Err(Error::ValidationError("Only draft actions can be updated".into()));
	}
	if action.issuer.id_tag.as_ref() != auth.id_tag.as_ref() {
		return Err(Error::PermissionDenied);
	}
	// A subtype embedded in `type` (`CONN:DEL`) is fixed: `post_action` refuses that conflict too.
	if let Some(embedded) = helpers::extract_type_and_subtype(&action.typ).1
		&& !req.sub_typ.is_undefined()
		&& req.sub_typ.value().map(AsRef::as_ref) != Some(embedded.as_str())
	{
		return Err(Error::ValidationError("conflicting subtype in type and subType".into()));
	}
	// Same rule as create: only a root takes an explicit room, and it must be enterable.
	// A null would clear the channel a reply inherited from its thread, so it is refused too.
	if !req.channel.is_undefined()
		&& !task::is_root_action(action.parent_id.as_deref(), action.subject.as_deref())
	{
		return Err(Error::ValidationError("only a root action takes a channel".into()));
	}
	if let cloudillo_types::types::Patch::Value(channel) = &req.channel {
		task::check_root_channel(
			&app,
			tn_id,
			&id_tag,
			&auth.id_tag,
			action.audience.as_ref().map(|a| a.id_tag.as_ref()),
			channel,
		)
		.await?;
	}

	// `created_at` is read back as a plain timestamp; NULL would 500 every read of the draft.
	if matches!(req.publish_at, cloudillo_types::types::Patch::Null) {
		return Err(Error::ValidationError("publishAt cannot be cleared".into()));
	}
	if let cloudillo_types::types::Patch::Value(file_ids) = &mut req.attachments {
		check_attachments(&app, tn_id, &auth, &id_tag, file_ids).await?;
	}
	// A scheduled draft's `DraftPublishTask` runs with no acting user, so the edited shape is
	// gated here (a failed gate leaves the row untouched), then written, then the task re-enqueued
	// with it. The draft lock covers the window against the task's own publish.
	let at = req.publish_at.value().copied().unwrap_or(action.created_at);
	let mut merged = task::draft_to_create(&action);
	let opts = apply_patch(req, &mut merged);
	let gated = if action.status.as_deref() == Some("S") {
		Some(gate_draft(&app, tn_id, &auth, &id_tag, merged).await?.0)
	} else {
		None
	};

	app.meta_adapter.update_action_data(tn_id, &action_id, &opts).await?;
	if opts.affects_search_index() {
		cloudillo_core::search_index_action(&app, tn_id, &action_id);
	}

	// Re-fetch the updated action, with the caller's (the issuer's) own `userData`
	let updated = app
		.meta_adapter
		.get_action_for_viewer(tn_id, &action_id, own_viewer(&auth, &id_tag))
		.await?
		.ok_or(Error::NotFound)?;
	if let Some(gated) = gated {
		let row = task::draft_to_create(&updated);
		let at = cloudillo_types::types::Timestamp::from(at);
		let a_id = draft_a_id(&action_id)?;
		// The queued task no longer matches the row: without a new one the draft never publishes.
		if let Err(e) =
			schedule_draft_publish(&app, tn_id, &id_tag, &auth.id_tag, a_id, gated, row, at).await
		{
			revert_to_draft(&app, tn_id, &action_id).await?;
			return Err(e);
		}
	}

	let response = ApiResponse::new(updated);
	Ok((StatusCode::OK, Json(response)))
}

/// Apply `req` to the draft `base` (the shape the PATCH leaves) and return the matching row
/// update. Destructured exhaustively: a field added to [`PatchActionRequest`] fails to compile
/// until it is handled here.
fn apply_patch(
	req: PatchActionRequest,
	base: &mut CreateAction,
) -> meta_adapter::UpdateActionDataOptions {
	let PatchActionRequest {
		sub_typ,
		content,
		attachments,
		visibility,
		flags,
		x,
		publish_at,
		channel,
	} = req;
	if let Some(v) = sub_typ.as_option() {
		base.sub_typ = v.cloned();
	}
	let content_str = content.as_ref().and_then(|v| serde_json::to_string(v).ok());
	if content.is_some() {
		base.content = content;
	}
	if let Some(v) = attachments.as_option() {
		base.attachments = v.cloned();
	}
	if let Some(v) = visibility.as_option() {
		base.visibility = v.copied();
	}
	if let Some(v) = flags.as_option() {
		base.flags = v.map(|f| f.as_str().into());
	}
	if let Some(v) = x.as_option() {
		base.x = v.cloned();
	}
	if let Some(v) = channel.as_option() {
		base.channel = v.map(|c| c.as_str().into());
	}
	meta_adapter::UpdateActionDataOptions {
		content: content_str.map_or(Patch::Undefined, Patch::Value),
		attachments: attachments
			.map(|a| a.iter().map(AsRef::as_ref).collect::<Vec<&str>>().join(",")),
		visibility,
		flags,
		x,
		// Scheduled-publish time is stored as `created_at` for actions in state R/S; this lets
		// ComposePanel auto-save persist schedule edits without going through publish.
		created_at: publish_at.map(Into::into),
		channel,
		sub_typ: sub_typ.map(String::from),
		..Default::default()
	}
}

/// Back to draft ('R'): a queued `DraftPublishTask` then no-ops. The status decides search
/// visibility, so the row is re-indexed.
async fn revert_to_draft(app: &App, tn_id: TnId, action_id: &str) -> ClResult<()> {
	let opts =
		meta_adapter::UpdateActionDataOptions { status: Patch::Value('R'), ..Default::default() };
	app.meta_adapter.update_action_data(tn_id, action_id, &opts).await?;
	cloudillo_core::search_index_action(app, tn_id, action_id);
	Ok(())
}

/// The `a_id` of a draft id `@{a_id}`.
fn draft_a_id(action_id: &str) -> ClResult<u64> {
	action_id
		.strip_prefix('@')
		.ok_or(Error::NotFound)?
		.parse()
		.map_err(|_| Error::NotFound)
}

/// (Re-)enqueue the keyed `DraftPublishTask` that signs `action` (gated from the draft `row`) at
/// `at`. Tenant as issuer, `actor` as the acting user: the same split `post_action` makes, so a
/// draft publishes with exactly the authority a direct post would have had.
#[allow(clippy::too_many_arguments)]
async fn schedule_draft_publish(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	actor: &str,
	a_id: u64,
	action: CreateAction,
	row: CreateAction,
	at: cloudillo_types::types::Timestamp,
) -> ClResult<()> {
	let publish_task =
		task::DraftPublishTask::new(tn_id, id_tag.into(), actor.into(), a_id, action, row, at);
	app.scheduler
		.task(publish_task)
		.key(format!("draft:{},{}", tn_id, a_id))
		.at(at)
		.await?;
	Ok(())
}

/// Request body for POST /api/actions/{id}/publish
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishDraftRequest {
	/// Optional scheduled publish time. If set, the draft will be published at this time.
	pub publish_at: Option<cloudillo_types::types::ApiTime>,
}

/// POST /api/actions/{id}/publish - Publish a draft action
pub async fn publish_draft(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path(action_id): Path<String>,
	JsonBody(req): JsonBody<PublishDraftRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::ActionView>>)> {
	// Only drafts can be published
	if !action_id.starts_with('@') {
		return Err(Error::ValidationError("Only draft actions can be published".into()));
	}

	// Verify the action exists and is a draft/scheduled owned by this user
	let _draft = task::DRAFT_LOCK.lock().await;
	let action = app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;
	if !matches!(action.status.as_deref(), Some("R" | "S")) {
		return Err(Error::ValidationError("Only draft actions can be published".into()));
	}
	if action.issuer.id_tag.as_ref() != auth.id_tag.as_ref() {
		return Err(Error::PermissionDenied);
	}

	let a_id = draft_a_id(&action_id)?;

	// The draft's final shape passes every create gate again: it may have been edited since
	// `post_action` gated it, and access (attachments, parent, roles) may have been revoked.
	// A scheduled draft refused for good goes back to 'R', so its queued task no-ops; a
	// transient error leaves it scheduled.
	let row = task::draft_to_create(&action);
	let (draft_action, ephemeral) = match gate_draft(&app, tn_id, &auth, &id_tag, row.clone()).await
	{
		Ok(gated) => gated,
		Err(e) => {
			if action.status.as_deref() == Some("S")
				&& (!e.is_retryable() || matches!(e, Error::NotFound))
			{
				revert_to_draft(&app, tn_id, &action_id).await?;
			}
			return Err(e);
		}
	};
	if ephemeral {
		return Err(Error::ValidationError("an ephemeral action cannot be a draft".into()));
	}

	if let Some(publish_at) = req.publish_at.map(cloudillo_types::types::Timestamp::from) {
		// Scheduled publish: set status to 'S', update created_at, schedule DraftPublishTask
		// Different scheduled_at ensures scheduler replaces the old task on reschedule
		let opts = meta_adapter::UpdateActionDataOptions {
			status: cloudillo_types::types::Patch::Value('S'),
			created_at: cloudillo_types::types::Patch::Value(publish_at),
			..Default::default()
		};
		app.meta_adapter.update_action_data(tn_id, &action_id, &opts).await?;
		cloudillo_core::search_index_action(&app, tn_id, &action_id);

		schedule_draft_publish(
			&app,
			tn_id,
			&id_tag,
			&auth.id_tag,
			a_id,
			draft_action,
			row,
			publish_at,
		)
		.await?;
	} else {
		// Immediate publish: set status to 'P', update created_at to now, schedule ActionCreatorTask
		// Old DraftPublishTask (if any) will no-op since status is no longer 'S'
		let now = cloudillo_types::types::Timestamp::now();
		let opts = meta_adapter::UpdateActionDataOptions {
			status: cloudillo_types::types::Patch::Value('P'),
			created_at: cloudillo_types::types::Patch::Value(now),
			..Default::default()
		};
		app.meta_adapter.update_action_data(tn_id, &action_id, &opts).await?;
		cloudillo_core::search_index_action(&app, tn_id, &action_id);

		let file_deps =
			task::collect_file_deps(&app, tn_id, draft_action.attachments.as_ref()).await?;
		let creator_task = task::ActionCreatorTask::new(
			tn_id,
			id_tag.as_ref().into(),
			auth.id_tag.clone(),
			a_id,
			draft_action,
		);
		app.scheduler
			.task(creator_task)
			.key(format!("{},{}", tn_id, a_id))
			.depend_on(file_deps)
			.schedule()
			.await?;
	}

	// Re-fetch the action (`get_action`: the list's draft guard would hide a scheduled 'S' row)
	let result = app
		.meta_adapter
		.get_action_for_viewer(tn_id, &action_id, own_viewer(&auth, &id_tag))
		.await?
		.ok_or(Error::NotFound)?;

	let response = ApiResponse::new(result);
	Ok((StatusCode::OK, Json(response)))
}

/// POST /api/actions/{id}/cancel - Cancel a scheduled draft (back to draft status)
pub async fn cancel_scheduled(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	Path(action_id): Path<String>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::ActionView>>)> {
	// Only drafts can be cancelled
	if !action_id.starts_with('@') {
		return Err(Error::ValidationError("Only draft actions can be cancelled".into()));
	}

	// Verify the action exists and is scheduled, owned by this user
	let _draft = task::DRAFT_LOCK.lock().await;
	let action = app.meta_adapter.get_action(tn_id, &action_id).await?.ok_or(Error::NotFound)?;
	if action.status.as_deref() != Some("S") {
		return Err(Error::ValidationError("Only scheduled drafts can be cancelled".into()));
	}
	if action.issuer.id_tag.as_ref() != auth.id_tag.as_ref() {
		return Err(Error::PermissionDenied);
	}

	// The DraftPublishTask will no-op when it fires since status is no longer 'S'
	revert_to_draft(&app, tn_id, &action_id).await?;

	// Re-fetch the updated action, with the caller's (the issuer's) own `userData`
	let updated = app
		.meta_adapter
		.get_action_for_viewer(tn_id, &action_id, own_viewer(&auth, &id_tag))
		.await?
		.ok_or(Error::NotFound)?;

	let response = ApiResponse::new(updated);
	Ok((StatusCode::OK, Json(response)))
}

/// Auxiliary action types that ride along with primaries (do NOT count against limit)
const HISTORY_SYNC_AUXILIARY_TYPES: &[&str] = &["APRV", "STAT"];

/// Default item limit when setting is unset
const HISTORY_SYNC_DEFAULT_LIMIT: i64 = 10;
/// Hard upper bound on the number of items a single /api/outbox call returns.
/// Applies regardless of the caller-supplied `limit` and the per-tenant
/// admin setting — keeps the response size and the per-call signing cost
/// (one STAT per primary) bounded for federated peers.
const HISTORY_SYNC_HARD_LIMIT: i64 = 100;

/// Query parameters for GET /api/outbox
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxQuery {
	/// Earliest action time (RFC 3339). Caller-supplied lower bound;
	/// clamped at most to `now`. Workload control comes from the count cap.
	pub created_after: Option<types::ApiTime>,
	/// Maximum number of primary actions to return. Clamped to server's limit setting.
	pub limit: Option<u32>,
}

/// One item in the outbox response. Same envelope shape as the `/inbox`
/// delivery payload (`Inbox { token, related }`): the receiver pre-stores
/// every `related` token as an inbound action linked to the primary `token`,
/// then processes the primary — its post-store hook drives the related tokens
/// via `process_related_actions` exactly like `/inbox` does.
///
/// Case A — tenant's own wall post: `token` is the primary (POST/REPOST/...),
/// `related` carries a freshly-minted STAT.
///
/// Case B — 3rd-party post on tenant's wall (audience-bridge): `token` is the
/// tenant's most recent active APRV approving the post; `related` carries the
/// 3rd-party post itself plus the STAT. The receiver follows the tenant, so
/// the APRV passes its inbound-permission check, and the bridged post is
/// processed via the pre-approved related-token path.
#[derive(Debug, Serialize)]
pub struct OutboxItem {
	pub token: Box<str>,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub related: Vec<Box<str>>,
}

/// Response body for GET /api/outbox
#[derive(Debug, Serialize)]
pub struct OutboxResponse {
	pub items: Vec<OutboxItem>,
}

/// Derive the list of primary action types from the DSL: types where
/// `broadcast=true` and `local_only != true`, minus the auxiliary exception list.
/// Today this yields `POST` and `REPOST`; future broadcast user-content types
/// added to a DSL definition automatically extend history sync.
fn derive_primary_types(dsl: &DslEngine) -> Vec<String> {
	let mut types: Vec<String> = dsl
		.list_action_types()
		.into_iter()
		.filter(|t| {
			let Some(b) = dsl.get_behavior(t) else {
				return false;
			};
			let broadcast = b.broadcast.unwrap_or(false);
			let local_only = b.local_only.unwrap_or(false);
			let is_aux = HISTORY_SYNC_AUXILIARY_TYPES.contains(&t.as_str());
			broadcast && !local_only && !is_aux
		})
		// `list_action_types` returns definition *keys*, which include combined
		// `"TYPE:SUBTYPE"` entries (`POST:LDOC`). This list becomes `ListActionOptions::typ`
		// → `a.type IN (…)`, and `actions.type` stores the base type with the subtype in
		// `sub_type` — so a combined key matches nothing. Harmless for `POST:LDOC` (the plain
		// `POST` key covers it) but a subtype-only definition would silently select zero.
		// `unwrap_or` is an `Option` fallback, not `.unwrap()`: `split` always yields one item.
		.map(|t| t.split(':').next().unwrap_or(&t).to_string())
		.collect();
	types.sort_unstable();
	types.dedup();
	types
}

/// Read the configured per-fetch item cap for history sync, falling back to the default.
async fn read_limit_setting(app: &App, tn_id: TnId) -> i64 {
	app.settings
		.get_int(tn_id, "federation.history_sync.limit")
		.await
		.unwrap_or(HISTORY_SYNC_DEFAULT_LIMIT)
}

/// Extract `(reactions_string, comment_count, last_comment_ts, reposts_count)`
/// from `ActionView.stat`. Returns zeros if absent. The reactions field is a
/// CSV-like string of reaction-type counts, passed through unchanged. The
/// comment count is served as `commentCount` (STAT `c`); the last-comment
/// timestamp (epoch seconds) is served as an ISO 8601 string (`lastCommentAt`)
/// and parsed back here for STAT `ct`.
fn extract_counters(stat: Option<&serde_json::Value>) -> (Option<String>, i64, i64, i64) {
	let Some(stat) = stat else {
		return (None, 0, 0, 0);
	};
	let reactions = stat.get("reactions").and_then(|v| v.as_str()).map(String::from);
	let comment_count = stat.get("commentCount").and_then(serde_json::Value::as_i64).unwrap_or(0);
	let comments_ts = stat
		.get("lastCommentAt")
		.and_then(|v| serde_json::from_value::<types::Timestamp>(v.clone()).ok())
		.map_or(0, |t| t.0);
	let reposts = stat.get("reposts").and_then(serde_json::Value::as_i64).unwrap_or(0);
	(reactions, comment_count, comments_ts, reposts)
}

/// Mint a fresh STAT token for the primary action carrying its current counters.
/// Returns `None` if reactions, comments, and reposts are all absent/zero (no
/// useful info).
///
/// TODO(perf): this signs an ES384 (P-384) JWT on every outbox call. For popular
/// tenants with many federated followers regularly polling /api/outbox, that's
/// `min(limit, primaries)` signing ops per call. When this becomes hot, cache
/// the minted STAT in `actions.token_stat` (or analogous) keyed on
/// `(action_id, counter_hash)` and reuse it until the counters change.
async fn mint_stat_token(
	app: &App,
	tn_id: TnId,
	primary_id: &str,
	stat: Option<&serde_json::Value>,
) -> Option<Box<str>> {
	let (reactions, comment_count, comments_ts, reposts) = extract_counters(stat);
	if reactions.is_none() && comment_count == 0 && comments_ts == 0 && reposts == 0 {
		return None;
	}

	let mut content = serde_json::Map::new();
	if let Some(r) = reactions {
		content.insert("r".into(), serde_json::Value::String(r));
	}
	if comment_count > 0 {
		content.insert("c".into(), serde_json::Value::from(comment_count));
	}
	if comments_ts > 0 {
		content.insert("ct".into(), serde_json::Value::from(comments_ts));
	}
	if reposts > 0 {
		content.insert("rp".into(), serde_json::Value::from(reposts));
	}

	let create = task::CreateAction {
		typ: "STAT".into(),
		parent_id: Some(primary_id.into()),
		content: Some(serde_json::Value::Object(content)),
		..Default::default()
	};

	match app.auth_adapter.create_action_token(tn_id, create).await {
		Ok(token) => Some(token),
		Err(e) => {
			warn!(primary_id = %primary_id, error = %e, "Failed to mint STAT token");
			None
		}
	}
}

/// Find the most recent active APRV by `tenant` approving `primary_id` and
/// return its token. Used for the audience-bridge case in /outbox: when the
/// primary's issuer is a 3rd party but it lives on the tenant's wall, the
/// tenant's APRV is the trusted gate that lets the receiver pre-approve and
/// process the bridged primary.
///
/// Visibility against the requester is re-enforced via
/// `filter_actions_by_visibility`. Returns `None` if no eligible APRV exists.
async fn find_tenant_aprv_token(
	app: &App,
	tn_id: TnId,
	primary_id: &str,
	requester_id_tag: &str,
	tenant_id_tag: &str,
) -> Option<Box<str>> {
	let opts = meta_adapter::ListActionOptions {
		typ: Some(vec!["APRV".into()]),
		subject: Some(vec![primary_id.to_string()]),
		status: Some(vec!["A".into()]),
		issuer: Some(tenant_id_tag.to_string()),
		viewer_id_tag: Some(requester_id_tag.to_string()),
		sort: Some("created".into()),
		sort_dir: Some("desc".into()),
		limit: Some(1),
		..Default::default()
	};

	let aprvs = match app.meta_adapter.list_actions(tn_id, &opts).await {
		Ok(rs) => rs,
		Err(e) => {
			warn!(primary_id = %primary_id, error = %e, "list tenant APRVs failed");
			return None;
		}
	};

	let filtered = match filter_actions_by_visibility(
		app,
		tn_id,
		requester_id_tag,
		true,
		tenant_id_tag,
		None,
		aprvs,
	)
	.await
	{
		Ok(v) => v,
		Err(e) => {
			warn!(primary_id = %primary_id, error = %e, "filter tenant APRVs failed");
			return None;
		}
	};

	let aprv = filtered.into_iter().next()?;
	match app.meta_adapter.get_action_token(tn_id, &aprv.action_id).await {
		Ok(Some(token)) => Some(token),
		Ok(None) => {
			debug!(action_id = %aprv.action_id, "tenant APRV token missing, skipping");
			None
		}
		Err(e) => {
			warn!(action_id = %aprv.action_id, error = %e, "tenant APRV token fetch failed");
			None
		}
	}
}

/// Build a single outbox item for `action`, type-agnostically.
///
/// The shape is driven entirely by the generic action-token fields, NOT by the
/// action type:
///   - own action, no subject → primary = action, related = [STAT(action)]
///   - own action WITH subject → related also carries the subject token + its
///     STAT (so a receiver who doesn't follow the subject's issuer can still
///     verify and render it). REPOST inherits this for free.
///   - 3rd-party action on the tenant's wall → primary = tenant's APRV bridge,
///     with the action's own token prepended to related[].
///
/// Comments/`parent` tokens are deliberately never bundled — comments are not
/// federated; they surface as a STAT counter fetched on demand. Returns `None`
/// to skip the item (missing primary token, or a bridged primary with no APRV).
async fn build_outbox_item(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::ActionView,
	requester_id_tag: &str,
	tenant_id_tag: &str,
) -> Option<OutboxItem> {
	let action_token = match app.meta_adapter.get_action_token(tn_id, &action.action_id).await {
		Ok(Some(t)) => t,
		Ok(None) => {
			debug!(action_id = %action.action_id, "primary token missing, skipping");
			return None;
		}
		Err(e) => {
			warn!(action_id = %action.action_id, error = %e, "primary token fetch failed");
			return None;
		}
	};

	let mut related: Vec<Box<str>> = Vec::new();

	// STAT snapshot of the action itself (kept live later by STAT relay).
	if let Some(stat) = mint_stat_token(app, tn_id, &action.action_id, action.stat.as_ref()).await {
		related.push(stat);
	}

	// Subject-keyed bundling: if the action references another action, ship that
	// reference + its STAT. Receiver dedupes if already stored; emits without the
	// entry if a token is locally unavailable rather than dropping the primary.
	if let Some(subject_id) = action.subject.as_deref() {
		match app.meta_adapter.get_action_token(tn_id, subject_id).await {
			Ok(Some(sub_tok)) => related.push(sub_tok),
			Ok(None) => {
				debug!(subject_id = %subject_id, "outbox: subject token missing, emitting without it");
			}
			Err(e) => {
				warn!(subject_id = %subject_id, error = %e, "outbox: subject token fetch failed");
			}
		}
		// Only mint a STAT for the subject when this tenant is its authoritative
		// owner. For the common REPOST case the subject is a 3rd-party post. The
		// receiver now accepts a STAT for any target it holds (R2), but a STAT we
		// self-mint for a subject we don't own would be ignored by the receiver's
		// `stat.rs` hook (which only mirrors counters from the subject's
		// authoritative owner) — so minting it is wasted work and bandwidth. The
		// subject *token* is still bundled above so the receiver can render the
		// original without following its issuer.
		if let Ok(Some(sub_action)) = app.meta_adapter.get_action(tn_id, subject_id).await
			&& crate::native_hooks::ownership::owns_subject(&sub_action, tenant_id_tag)
			&& let Some(sub_stat) =
				mint_stat_token(app, tn_id, subject_id, sub_action.stat.as_ref()).await
		{
			related.push(sub_stat);
		}
	}

	let issuer_is_tenant = action.issuer.id_tag.as_ref() == tenant_id_tag;
	if issuer_is_tenant {
		// Receiver follows the tenant → primary passes the inbound permission
		// check directly.
		Some(OutboxItem { token: action_token, related })
	} else {
		// 3rd-party-on-wall: the tenant's APRV is the trusted bridge; without it
		// the receiver can't ingest the primary. Skip rather than emit a rejected
		// item.
		let Some(aprv_token) =
			find_tenant_aprv_token(app, tn_id, &action.action_id, requester_id_tag, tenant_id_tag)
				.await
		else {
			debug!(
				action_id = %action.action_id,
				issuer = %action.issuer.id_tag,
				"outbox: no tenant APRV for bridged primary, skipping"
			);
			return None;
		};
		related.insert(0, action_token);
		// A hatted primary: the hat's endorsement proves the attribution to the mirror.
		if let Some(hat) = action.hat.as_ref().map(|h| &*h.id_tag)
			&& hat != tenant_id_tag
		{
			match crate::hat::find_hat_endorsement_token(app, tn_id, &action.action_id, hat).await {
				Ok(Some(evidence)) => related.push(evidence),
				Ok(None) => debug!(action_id = %action.action_id, "outbox: no hat endorsement"),
				Err(e) => {
					warn!(action_id = %action.action_id, error = %e, "outbox: hat endorsement fetch failed");
				}
			}
		}
		Some(OutboxItem { token: aprv_token, related })
	}
}

/// GET /api/outbox - Return a bounded tail of primary actions (POST, REPOST, ...)
/// addressable to the authenticated requester, plus auxiliary tokens (APRV approvals
/// and a freshly-minted STAT) that the receiver should process AFTER each primary.
///
/// Visibility is enforced server-side via `filter_actions_by_visibility`. The
/// item count is capped by `HISTORY_SYNC_HARD_LIMIT` and a per-tenant admin
/// setting; the age window is purely caller-controlled (clamped at most to
/// `now` to reject future timestamps) since the count cap already bounds work.
#[axum::debug_handler]
pub async fn get_outbox(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Query(query): Query<OutboxQuery>,
) -> ClResult<(StatusCode, Json<ApiResponse<OutboxResponse>>)> {
	let requester = auth.id_tag.clone();

	// Per-tenant admin setting is itself capped by the hard limit so an admin
	// can lower the cap but never raise it above the protocol-level bound.
	let limit_cap = read_limit_setting(&app, tn_id).await.clamp(0, HISTORY_SYNC_HARD_LIMIT);

	let now = Timestamp::now().0;
	// The caller picks the age window; we only reject future timestamps. The
	// count cap below bounds workload regardless of how far back `createdAfter`
	// reaches, so there's no need for a server-side floor.
	let since_ts = query.created_after.map_or(0, |t| t.0.min(now));
	// Caller-supplied `limit` is also clamped to the hard cap; missing or
	// over-large values default to the (already-clamped) per-tenant cap.
	let requested_limit = query.limit.map_or(limit_cap, i64::from);
	let effective_limit = requested_limit.clamp(0, limit_cap);
	// Bound is statically `[0, HISTORY_SYNC_HARD_LIMIT]`, so the conversion
	// always succeeds; `unwrap_or(0)` is a clippy-clean unreachable fallback.
	let effective_limit_u32: u32 = effective_limit.try_into().unwrap_or(0);
	if effective_limit_u32 == 0 {
		let response = ApiResponse::new(OutboxResponse { items: Vec::new() });
		return Ok((StatusCode::OK, Json(response)));
	}

	// Federation outbox is for known peers only. Skip the relationship check
	// for self-pulls (tenant's own UI fetching its outbox); for everyone else,
	// require either `following` or `connected` to be true. Non-peers get 403
	// rather than an empty list — HistoryFetchTask retries a 403 briefly, then
	// drops the task, and we avoid leaking peer-relation existence as a probe surface.
	if requester.as_ref() != tenant_id_tag.as_ref() {
		// `following` on profiles[requester] would mean "tenant follows requester",
		// which is the wrong direction for gating the outbox. Use the same
		// peer-relation predicate as filter_actions_by_visibility: connected OR
		// an active inbound FLLW from requester.
		let related = crate::filter::subject_has_peer_relation_to_tenant(
			&app,
			tn_id,
			requester.as_ref(),
			tenant_id_tag.as_ref(),
		)
		.await?;
		if !related {
			debug!(
				requester = %requester,
				tenant = %tenant_id_tag,
				"outbox: requester is not a known relation, denying access"
			);
			return Err(Error::PermissionDenied);
		}
	}

	let dsl = app.ext::<Arc<DslEngine>>()?;
	let primary_types = derive_primary_types(dsl.as_ref());
	if primary_types.is_empty() {
		let response = ApiResponse::new(OutboxResponse { items: Vec::new() });
		return Ok((StatusCode::OK, Json(response)));
	}

	// The tenant's "wall" includes BOTH (a) actions the tenant issued, and
	// (b) actions issued by 3rd parties addressed to the tenant (audience=
	// tenant) that the tenant has approved via an APRV. Filtering by audience
	// with the coalesce-aware semantics covers both, since
	// `coalesce(audience, issuer_tag) = tenant` matches case (a) when audience
	// is NULL and case (b) when audience equals the tenant.
	// Fetch newest-first so the per-call cap selects the most recent items;
	// reverse afterwards so the receiver processes them chronologically.
	let opts = meta_adapter::ListActionOptions {
		typ: Some(primary_types),
		status: Some(vec!["A".into()]),
		audience: Some(tenant_id_tag.to_string()),
		created_after: Some(types::ApiTime(since_ts)),
		limit: Some(effective_limit_u32),
		sort: Some("created".into()),
		sort_dir: Some("desc".into()),
		viewer_id_tag: Some(requester.to_string()),
		..Default::default()
	};

	// Propagate errors as 5xx so the polling peer retries via HistoryFetchTask
	// rather than concluding "the tenant has no recent posts".
	let primaries = app.meta_adapter.list_actions(tn_id, &opts).await?;

	let mut primaries = filter_actions_by_visibility(
		&app,
		tn_id,
		&requester,
		true,
		&tenant_id_tag,
		None,
		primaries,
	)
	.await?;
	// Newest-first → chronological for the downstream loop. Reversing here
	// (after visibility filtering) keeps the per-item APRV/STAT pairing tight.
	primaries.reverse();

	let mut items: Vec<OutboxItem> = Vec::with_capacity(primaries.len());
	for primary in primaries {
		// Generic, type-agnostic bundling (subject-keyed). REPOST and any future
		// subject-referencing broadcast type get correct bundling for free.
		if let Some(item) =
			build_outbox_item(&app, tn_id, &primary, &requester, &tenant_id_tag).await
		{
			items.push(item);
		}
	}

	let response = ApiResponse::new(OutboxResponse { items });
	Ok((StatusCode::OK, Json(response)))
}

/// Body for `POST /api/actions/verify`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyTokensBody {
	tokens: Vec<String>,
	/// Sync the issuer's profile first (allowed for a single token only).
	#[serde(default)]
	sync: bool,
}

/// The verified token's issuer, from this tenant's cached profile row.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyTokenIssuer {
	id_tag: Box<str>,
	name: Box<str>,
	#[serde(rename = "type")]
	typ: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	profile_pic: Option<Box<str>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyTokenResult {
	status: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	issuer: Option<VerifyTokenIssuer>,
}

fn check_verify_body(body: &VerifyTokensBody) -> ClResult<()> {
	if body.tokens.len() > 100 {
		return Err(Error::ValidationError("at most 100 tokens per request".into()));
	}
	if body.sync && body.tokens.len() > 1 {
		return Err(Error::ValidationError("sync verifies a single token".into()));
	}
	Ok(())
}

/// Maps a `verify_action_token` result to the wire status: `"invalid"` per
/// [`Error::is_invalid_token`], anything else — network failure, failure-cache
/// `ServiceUnavailable` — is transient.
fn verify_status<T>(res: &ClResult<T>) -> &'static str {
	match res {
		Ok(_) => "verified",
		Err(e) if e.is_invalid_token() => "invalid",
		Err(_) => "error",
	}
}

/// `POST /api/actions/verify` — verify action tokens with this node's cached issuer keys.
///
/// Owner only: a key fetch spends this tenant's outbound budget. Without `sync`, only
/// tokens from issuers already in the profile table are verified; the rest come back
/// `"unknown"` with no outbound request for the profile.
pub async fn post_verify_tokens(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(id_tag): IdTag,
	JsonBody(body): JsonBody<VerifyTokensBody>,
) -> ClResult<Json<ApiResponse<Vec<VerifyTokenResult>>>> {
	if !cloudillo_core::abac::is_tenant_self(&auth, &id_tag) {
		return Err(Error::PermissionDenied);
	}
	check_verify_body(&body)?;

	let mut profiles: std::collections::HashMap<Box<str>, Option<meta_adapter::Profile<Box<str>>>> =
		std::collections::HashMap::new();
	let mut results = Vec::with_capacity(body.tokens.len());
	// sequential is fine for ≤100 tokens (the failure cache stops a dead issuer
	// from stalling the loop); go concurrent if latency becomes a problem.
	for token in &body.tokens {
		let Ok(claims) = decode_jwt_no_verify::<ActionToken>(token) else {
			results.push(VerifyTokenResult { status: "invalid", issuer: None });
			continue;
		};
		let iss = claims.iss;
		if !profiles.contains_key(&iss) {
			let found = if body.sync {
				cloudillo_core::fetch_profile(&app, tn_id, &iss).await
			} else {
				app.meta_adapter.read_profile(tn_id, &iss).await
			};
			profiles.insert(iss.clone(), found.ok().map(|(_, p)| p));
		}
		let Some(profile) = profiles.get(&iss).and_then(Option::as_ref) else {
			let status = if body.sync { "error" } else { "unknown" };
			results.push(VerifyTokenResult { status, issuer: None });
			continue;
		};

		let res = crate::process::verify_action_token(&app, tn_id, token, None).await;
		let status = verify_status(&res);
		let issuer = res.is_ok().then(|| VerifyTokenIssuer {
			id_tag: profile.id_tag.clone(),
			name: profile.name.clone(),
			typ: profile.typ.as_str(),
			profile_pic: profile.profile_pic.clone(),
		});
		results.push(VerifyTokenResult { status, issuer });
	}

	Ok(Json(ApiResponse::new(results)))
}

#[cfg(test)]
mod verify_tests {
	use super::*;

	#[test]
	fn verify_status_arms() {
		assert_eq!(verify_status(&Ok(())), "verified");
		assert_eq!(verify_status::<()>(&Err(Error::Unauthorized)), "invalid");
		assert_eq!(verify_status::<()>(&Err(Error::ValidationError("x".into()))), "invalid");
		assert_eq!(verify_status::<()>(&Err(Error::PermissionDenied)), "invalid");
		assert_eq!(verify_status::<()>(&Err(Error::ServiceUnavailable("x".into()))), "error");
		assert_eq!(verify_status::<()>(&Err(Error::NotFound)), "error");
	}

	#[test]
	fn publish_at_patch_shapes() -> Result<(), serde_json::Error> {
		let p: PatchActionRequest = serde_json::from_str(r#"{"publishAt":null}"#)?;
		assert!(matches!(p.publish_at, Patch::Null));
		let p: PatchActionRequest = serde_json::from_str("{}")?;
		assert!(matches!(p.publish_at, Patch::Undefined));
		let p: PatchActionRequest =
			serde_json::from_str(r#"{"publishAt":"2026-11-09T12:00:00Z"}"#)?;
		assert!(
			matches!(p.publish_at, Patch::Value(t) if t.to_iso_string() == "2026-11-09T12:00:00Z")
		);
		assert!(serde_json::from_str::<PatchActionRequest>(r#"{"publishAt":1700000000}"#).is_err());
		Ok(())
	}

	#[test]
	fn create_and_reader_state_times_are_rfc3339_only() -> Result<(), serde_json::Error> {
		let base = r#""type":"POST","content":"hi""#;
		let req: CreateActionRequest = serde_json::from_str(&format!(
			r#"{{{base},"expiresAt":"2026-11-09T12:00:00Z","publishAt":"2026-11-10T12:00:00Z"}}"#
		))?;
		let action = CreateAction {
			expires_at: req.expires_at.map(Into::into),
			publish_at: req.publish_at.map(Into::into),
			..req.action
		};
		assert_eq!(
			action.expires_at.map(|t| t.to_iso_string()).as_deref(),
			Some("2026-11-09T12:00:00Z")
		);
		assert_eq!(
			action.publish_at.map(|t| t.to_iso_string()).as_deref(),
			Some("2026-11-10T12:00:00Z")
		);
		for key in ["expiresAt", "publishAt"] {
			let body = format!(r#"{{{base},"{key}":1700000000}}"#);
			assert!(serde_json::from_str::<CreateActionRequest>(&body).is_err(), "{key}");
		}

		let t: meta_adapter::PatchReaderState =
			serde_json::from_str(r#"{"readAt":"2026-11-09T12:00:00Z"}"#)?;
		assert!(t.read_at.is_some() && matches!(t.notify_until, Patch::Undefined));
		let t: meta_adapter::PatchReaderState = serde_json::from_str(r#"{"notifyUntil":null}"#)?;
		assert!(t.read_at.is_none() && matches!(t.notify_until, Patch::Null));
		for body in [
			r#"{"readAt":null}"#,
			r#"{"readAt":1700000000}"#,
			r#"{"notifyUntil":1700000000}"#,
		] {
			assert!(
				serde_json::from_str::<meta_adapter::PatchReaderState>(body).is_err(),
				"{body}"
			);
		}
		Ok(())
	}

	#[test]
	fn sync_takes_one_token() {
		let body = |n: usize, sync| VerifyTokensBody { tokens: vec![String::new(); n], sync };
		assert!(check_verify_body(&body(1, true)).is_ok());
		assert!(check_verify_body(&body(2, true)).is_err());
		assert!(check_verify_body(&body(100, false)).is_ok());
		assert!(check_verify_body(&body(101, false)).is_err());
	}
}

// vim: ts=4
