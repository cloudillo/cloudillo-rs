// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Action management and federation

use sqlx::{Row, SqlitePool};

use crate::utils::{Db, begin_write, escape_like, inspect, parse_str_list, push_in};
use cloudillo_types::meta_adapter::{
	Action, ActionData, ActionId, ActionUserData, ActionView, AttachmentView, AudienceType,
	FinalizeActionOptions, ListActionOptions, ProfileRef, ProfileRelation, ProfileStatus,
	ProfileType, UpdateActionDataOptions, VISIBLE_ACTION_STATUSES,
};
use cloudillo_types::utils::normalize_id_tag;
use cloudillo_types::{prelude::*, types::ApiTime};

/// Map a DB visibility column value to the ActionView representation.
/// Storage uses 'D' for Direct uniformly; ActionView treats Direct as None to
/// keep the wire/token format unchanged.
fn db_visibility_to_action(s: Option<String>) -> Option<char> {
	s.and_then(|s| s.chars().next()).filter(|c| *c != 'D')
}

/// `content` is declared `json` (NUMERIC affinity), so SQLite stores a bare-number content
/// (RCPT's epoch seconds) as INTEGER/REAL. Read it back as JSON text either way.
fn content_text(row: &sqlx::sqlite::SqliteRow) -> Result<Option<String>, sqlx::Error> {
	row.try_get::<Option<String>, _>("content")
		.or_else(|_| row.try_get::<Option<i64>, _>("content").map(|n| n.map(|n| n.to_string())))
		.or_else(|_| row.try_get::<Option<f64>, _>("content").map(|n| n.map(|n| n.to_string())))
}

/// Most distinct hashtags indexed per post; the rest are ignored.
const MAX_POST_TAGS: usize = 32;
/// Longest indexed hashtag, in chars; longer ones are skipped.
const MAX_TAG_LEN: usize = 64;

/// `LEFT JOIN` of the owner's `action_user_data` row (stars) onto `actions a`, as `aud`, and
/// of the tenant as `vt` when the viewer is its owner (stars are the owner's alone); the
/// viewer id_tag is bound right after it. Select `aud_starred` and `aud_owner` with it.
macro_rules! aud_join {
	() => {
		concat!(
			" LEFT JOIN action_user_data aud ON aud.tn_id=a.tn_id",
			" AND aud.action_id=coalesce(a.action_id, '@'||a.a_id)",
			" LEFT JOIN tenants vt ON vt.tn_id=a.tn_id AND vt.id_tag="
		)
	};
}

/// The select columns [`aud_join!`] feeds: `aud_starred`, `aud_owner`.
macro_rules! aud_cols {
	() => {
		"aud.starred AS aud_starred, vt.tn_id IS NOT NULL AS aud_owner, "
	};
}

/// Read a row's [`ActionUserData`]: `Some` only when the viewer owns the tenant.
fn user_data_from_row(
	row: &sqlx::sqlite::SqliteRow,
) -> Result<Option<ActionUserData>, sqlx::Error> {
	if !row.try_get::<bool, _>("aud_owner")? {
		return Ok(None);
	}
	Ok(Some(ActionUserData { starred: row.try_get::<Option<i64>, _>("aud_starred")? == Some(1) }))
}

/// Hashtags in a post's text: `#` followed by a run of letters, combining marks, digits or `_`
/// — the frontend's `#[\p{L}\p{M}\p{N}_]+` (`shell/src/apps/feed.tsx` `feedTags`). Tags
/// come without `#`, case kept, deduped in order, at most [`MAX_POST_TAGS`], each at most
/// [`MAX_TAG_LEN`] chars.
/// `content` is the stored JSON: a string, or (LDOC) an object whose commentary is `text`;
/// anything unparsable is scanned raw.
pub(crate) fn extract_hashtags(content: &str, sub_type: Option<&str>) -> Vec<String> {
	static RE: std::sync::LazyLock<Option<regex::Regex>> =
		std::sync::LazyLock::new(|| regex::Regex::new(r"#([\p{L}\p{M}\p{N}_]+)").ok());
	let Some(re) = RE.as_ref() else { return Vec::new() };
	let parsed = serde_json::from_str::<serde_json::Value>(content).ok();
	let text = match &parsed {
		Some(serde_json::Value::String(s)) => s.as_str(),
		Some(v) if sub_type == Some("LDOC") => v.get("text").and_then(|t| t.as_str()).unwrap_or(""),
		Some(_) => "",
		None => content,
	};
	let mut tags: Vec<String> = Vec::new();
	for tag in re.captures_iter(text).filter_map(|c| c.get(1)).map(|m| m.as_str()) {
		if tag.chars().count() > MAX_TAG_LEN || tags.iter().any(|t| t == tag) {
			continue;
		}
		tags.push(tag.to_owned());
		if tags.len() == MAX_POST_TAGS {
			break;
		}
	}
	tags
}

/// Replace the `action_tags` rows of action `a_id` with the hashtags of its content.
/// Only POSTs and REPOSTs are indexed; any other type just loses its rows.
async fn write_tags(
	conn: &mut sqlx::SqliteConnection,
	tn_id: TnId,
	a_id: i64,
	typ: &str,
	sub_type: Option<&str>,
	content: Option<&str>,
) -> ClResult<()> {
	sqlx::query("DELETE FROM action_tags WHERE tn_id=? AND a_id=?")
		.bind(tn_id.0)
		.bind(a_id)
		.execute(&mut *conn)
		.await
		.db()?;
	if !matches!(typ, "POST" | "REPOST") {
		return Ok(());
	}
	insert_tags(
		conn,
		i64::from(tn_id.0),
		a_id,
		extract_hashtags(content.unwrap_or_default(), sub_type),
	)
	.await
	.db()
}

/// Insert `tags` for action `a_id` (duplicates ignored); shared with the v77 backfill.
pub(crate) async fn insert_tags(
	conn: &mut sqlx::SqliteConnection,
	tn_id: i64,
	a_id: i64,
	tags: Vec<String>,
) -> Result<(), sqlx::Error> {
	for tag in tags {
		sqlx::query("INSERT OR IGNORE INTO action_tags (tn_id, a_id, tag) VALUES (?, ?, ?)")
			.bind(tn_id)
			.bind(a_id)
			.bind(tag)
			.execute(&mut *conn)
			.await?;
	}
	Ok(())
}

/// Build `ActionView.hat` from the `ph` join columns (`hat_tag`, `hat_name`,
/// `hat_profile_pic`). A hat community with no local profile row (a mirror
/// node) still resolves, named by its id_tag, so attribution never vanishes.
fn hat_info(row: &sqlx::sqlite::SqliteRow) -> ClResult<Option<ProfileRef>> {
	let Some(id_tag) = row.try_get::<Option<Box<str>>, _>("hat_tag").db()? else {
		return Ok(None);
	};
	let name = row
		.try_get::<Option<Box<str>>, _>("hat_name")
		.db()?
		.unwrap_or_else(|| id_tag.clone());
	Ok(Some(ProfileRef {
		id_tag,
		name,
		typ: ProfileType::Community,
		profile_pic: row.try_get::<Option<Box<str>>, _>("hat_profile_pic").db()?,
	}))
}

/// Append `AND (<col> IS NULL OR <col> IN (:enterable))`; an empty set leaves the open floor only.
pub(crate) fn push_channel_gate(
	mut query: sqlx::QueryBuilder<sqlx::Sqlite>,
	col: &str,
	enterable: &[Box<str>],
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
	query.push(" AND ");
	crate::utils::push_channel_in(&mut query, col, enterable);
	query
}

/// Append the WHERE filters shared by `list`, `count`, and `count_grouped`.
/// Caller has already emitted `... WHERE a.tn_id=<bind>`; this appends `AND ...`
/// clauses. Operates on alias `a`, with `pi` (issuer profile) and `pa`
/// (effective-audience profile) joins available for the profile-status and
/// audience-type filters. Does NOT touch sort/cursor/limit (list-only).
fn push_action_filters(
	mut query: sqlx::QueryBuilder<sqlx::Sqlite>,
	opts: &ListActionOptions,
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
	if let Some(status) = &opts.status {
		query.push(" AND coalesce(a.status, 'A') IN ");
		query = push_in(query, status);
	} else if opts.container.is_some() {
		// Superseded (D) and rejected (X) joins and invites are conversation history.
		query.push(" AND (coalesce(a.status, 'A') IN ");
		query = push_in(query, VISIBLE_ACTION_STATUSES);
		query.push(" OR (coalesce(a.status, 'A') IN ('D','X') AND a.type IN ('SUBS','INVT')))");
	} else {
		query.push(" AND coalesce(a.status, 'A') IN ");
		query = push_in(query, VISIBLE_ACTION_STATUSES);
	}
	// Drafts ('R') and scheduled ('S') rows are private to their issuer, whether
	// the status was asked for explicitly or not. No viewer → never visible.
	query.push(" AND ");
	push_draft_guard(&mut query, "a", opts.viewer_id_tag.as_deref());
	if opts.hide_pending {
		query.push(" AND ");
		push_issuer_only_guard(&mut query, "a", opts.viewer_id_tag.as_deref(), "('C')");
	}
	if let Some(typ) = &opts.typ {
		query.push(" AND a.type IN ");
		query = push_in(query, typ.as_slice());
	}
	if let Some(sub_typ) = &opts.sub_typ {
		// `none` selects rows without a sub-type (text posts); OR-ed with the named ones.
		let named: Vec<&str> =
			sub_typ.iter().map(String::as_str).filter(|v| *v != "none").collect();
		let with_none = named.len() < sub_typ.len();
		query.push(" AND (");
		if with_none {
			query.push("a.sub_type IS NULL");
		}
		if !named.is_empty() {
			if with_none {
				query.push(" OR ");
			}
			query.push("a.sub_type IN ");
			query = push_in(query, named.as_slice());
		}
		query.push(")");
	}
	if let Some(starred) = opts.starred {
		// EXISTS rather than a join, so `count`/`count_grouped` need no extra alias.
		// Stars are the viewer's own: no viewer has none.
		if let Some(viewer) = opts.viewer_id_tag.as_deref() {
			query.push(if starred { " AND EXISTS (" } else { " AND NOT EXISTS (" });
			query.push(
				"SELECT 1 FROM action_user_data aud2
				JOIN tenants t2 ON t2.tn_id=aud2.tn_id
				WHERE aud2.tn_id=a.tn_id
				AND aud2.action_id=coalesce(a.action_id, '@'||a.a_id)
				AND aud2.starred=1 AND t2.id_tag=",
			);
			query.push_bind(normalize_id_tag(viewer).into_owned());
			query.push(")");
		} else if starred {
			query.push(" AND 1=0");
		}
	}
	if let Some(excluded_sub) = opts.exclude_sub_typ.as_ref().filter(|v| !v.is_empty()) {
		let codes: Vec<&str> = excluded_sub.iter().map(AsRef::as_ref).collect();
		// NULL sub_type (the active join/follow/subscribe row) is kept; only
		// explicitly-listed tombstone subtypes (DEL) are excluded.
		query.push(" AND (a.sub_type IS NULL OR a.sub_type NOT IN ");
		query = push_in(query, codes.as_slice());
		query.push(")");
	}
	if let Some(issuer) = &opts.issuer {
		query
			.push(" AND a.issuer_tag=")
			.push_bind(normalize_id_tag(issuer).into_owned());
	}
	if let Some(audience) = &opts.audience {
		// `audience IS NULL` means "on the issuer's wall" (see
		// helpers::effective_audience), so this matches both T's own rows and
		// 3rd-party rows addressed to T (federation history sync).
		query
			.push(" AND coalesce(a.audience, a.issuer_tag)=")
			.push_bind(normalize_id_tag(audience).into_owned());
	}
	if let Some(excluded_aud) = opts.exclude_audiences.as_ref().filter(|v| !v.is_empty()) {
		// Drop posts whose effective audience the reader opted out of their home
		// feed (hidden_in_home communities). Same effective-audience expression
		// the inclusive `audience` filter uses above.
		let codes: Vec<&str> = excluded_aud.iter().map(String::as_str).collect();
		query.push(" AND coalesce(a.audience, a.issuer_tag) NOT IN ");
		query = push_in(query, codes.as_slice());
	}
	if let Some(hat) = &opts.exclude_hat_tag {
		// Hide posts this tenant only relayed as a hat community.
		query
			.push(" AND (a.hat_tag IS NULL OR a.hat_tag!=")
			.push_bind(normalize_id_tag(hat).into_owned())
			.push(")");
	}
	if let Some(enterable) = &opts.enterable_channels {
		query = push_channel_gate(query, "a.channel", enterable);
	}
	if let Some(muted) = opts.muted_channels.as_ref().filter(|v| !v.is_empty()) {
		query.push(" AND (a.channel IS NULL OR a.channel NOT IN ");
		query = push_in(query, muted.as_slice());
		query.push(")");
	}
	if let Some(rcpt_issuer) = &opts.rcpt_issuer {
		query
			.push(" AND (a.type <> 'RCPT' OR a.issuer_tag = ")
			.push_bind(normalize_id_tag(rcpt_issuer).into_owned())
			.push(")");
	}
	if let Some(channel) = &opts.channel {
		query.push(" AND a.channel=").push_bind(channel.clone());
	}
	if let Some(audience_type) = opts.audience_type {
		// Filter on the effective-audience profile's type. `pa` joins on
		// `coalesce(audience, issuer_tag)`. Strict on `pa.type`: unknown remote
		// profiles (no `pa` row) are excluded rather than guessed-as-Personal.
		match audience_type {
			AudienceType::Personal => {
				query.push(" AND pa.type='P'");
			}
			AudienceType::Community => {
				query.push(" AND pa.type='C'");
			}
		}
	}
	if let Some(involved) = &opts.involved {
		if let Some(viewer) = &opts.viewer_id_tag {
			if viewer == involved {
				// All actions where the user is issuer OR audience (their own DM
				// history). `audience IS NULL` (on-own-wall posts) still satisfies
				// `issuer_tag=me`, so no COALESCE is needed.
				query
					.push(" AND (a.issuer_tag=")
					.push_bind(normalize_id_tag(involved).into_owned())
					.push(" OR a.audience=")
					.push_bind(normalize_id_tag(involved).into_owned())
					.push(")");
			} else {
				// Conversation between viewer and involved person
				query
					.push(" AND ((a.issuer_tag=")
					.push_bind(normalize_id_tag(viewer).into_owned())
					.push(" AND a.audience=")
					.push_bind(normalize_id_tag(involved).into_owned())
					.push(") OR (a.issuer_tag=")
					.push_bind(normalize_id_tag(involved).into_owned())
					.push(" AND a.audience=")
					.push_bind(normalize_id_tag(viewer).into_owned())
					.push("))");
			}
		} else {
			// No viewer (unauthenticated): fall back to simple OR
			query
				.push(" AND (a.audience=")
				.push_bind(normalize_id_tag(involved).into_owned())
				.push(" OR a.issuer_tag=")
				.push_bind(normalize_id_tag(involved).into_owned())
				.push(")");
		}
	}
	if let Some(parent_id) = &opts.parent_id {
		query.push(" AND a.parent_id=").push_bind(parent_id);
	}
	if let Some(root_id) = &opts.root_id {
		query.push(" AND a.root_id=").push_bind(root_id);
	}
	if let Some(c) = &opts.container {
		query
			.push(" AND (a.parent_id=")
			.push_bind(c)
			.push(" OR a.action_id=")
			.push_bind(c)
			.push(" OR (a.parent_id IS NULL AND a.subject=")
			.push_bind(c)
			.push(") OR (a.parent_id IS NULL AND a.type='SUBS' AND a.subject IN (SELECT s.action_id FROM actions s WHERE s.tn_id=a.tn_id AND s.type='SUBS' AND s.subject=")
			.push_bind(c)
			.push(")))");
	}
	if let Some(subject) = &opts.subject {
		if subject.is_empty() {
			query.push(" AND 1=0"); // explicit empty set → no rows (was: matched all)
		} else {
			query.push(" AND a.subject IN ");
			query = push_in(query, subject);
		}
	}
	// Range filters apply to the same column the caller sorts by, so the Unread
	// "since" boundary uses received_at for the home feed (sort=received) and
	// created_at otherwise. "received" coalesces to created_at to match the
	// cursor's NULL fallback.
	let range_col = if opts.sort.as_deref() == Some("received") {
		"coalesce(a.received_at, a.created_at)"
	} else {
		"a.created_at"
	};
	if let Some(created_after) = &opts.created_after {
		query.push(format!(" AND {range_col}>")).push_bind(created_after.0);
	}
	if let Some(created_before) = &opts.created_before {
		query.push(format!(" AND {range_col}<")).push_bind(created_before.0);
	}
	if opts.attachments == Some(true) {
		query.push(" AND a.attachments IS NOT NULL AND a.attachments!=''");
	}
	if opts.subscribed == Some(true) {
		// Watching + Tracking count as "followed"; Muted and an expired `notify_until`
		// are excluded. reader_state is per tenant (the reader's own), so this needs no
		// viewer-scoping. EXISTS rather than a join so the count paths work unchanged.
		query.push(
			" AND EXISTS (SELECT 1 FROM reader_state rsf WHERE rsf.tn_id=a.tn_id \
			 AND rsf.kind='A:'||a.type AND rsf.ref=a.action_id AND rsf.notify IN ('W','T') \
			 AND coalesce(rsf.notify_until, unixepoch() + 1) > unixepoch())",
		);
	}
	// Materialize excluded-status codes ahead of push_bind so the &str slice
	// outlives the QueryBuilder (push_in takes references with lifetime 'a).
	let excluded_status_codes: Option<Vec<&str>> = opts
		.exclude_issuer_profile_status
		.as_ref()
		.filter(|v| !v.is_empty())
		.map(|excluded| {
			excluded
				.iter()
				.map(|s| match s {
					ProfileStatus::Active => "A",
					ProfileStatus::Blocked => "B",
					ProfileStatus::Muted => "M",
					ProfileStatus::Suspended => "S",
					ProfileStatus::Banned => "X",
				})
				.collect()
		});
	if let Some(codes) = excluded_status_codes.as_ref() {
		// Reuses the `pi` LEFT JOIN above. NULL pi.status (missing profile or
		// stored-as-NULL Active) is NOT excluded — open-federation default.
		query.push(" AND (pi.status IS NULL OR pi.status NOT IN ");
		query = push_in(query, codes.as_slice());
		query.push(")");
	}
	if let Some(tag) = &opts.tag {
		// Exact, case-sensitive match on the post hashtag index (`write_tags`).
		query
			.push(
				" AND EXISTS (SELECT 1 FROM action_tags t \
				 WHERE t.tn_id = a.tn_id AND t.a_id = a.a_id AND t.tag = ",
			)
			.push_bind(tag.clone())
			.push(")");
	}
	if let Some(search) = &opts.search {
		query
			.push(" AND a.content LIKE ")
			.push_bind(format!("%{}%", escape_like(search)))
			.push(" ESCAPE '\\'");
	}
	if let Some(visibility) = &opts.visibility
		&& !visibility.is_empty()
	{
		query.push(" AND a.visibility IN ");
		query = push_in(query, visibility);
	}
	if let Some(action_id) = &opts.action_id {
		// Handle both @{a_id} placeholders and real action_ids
		if let Some(a_id_str) = action_id.strip_prefix('@') {
			// Query by a_id
			if let Ok(a_id) = a_id_str.parse::<i64>() {
				query.push(" AND a.a_id=").push_bind(a_id);
			} else {
				// Invalid a_id format - no results
				query.push(" AND 1=0");
			}
		} else {
			// Query by action_id
			query.push(" AND a.action_id=").push_bind(action_id);
		}
	}
	if opts.exclude_own_issuer == Some(true)
		&& let Some(viewer) = &opts.viewer_id_tag
	{
		query
			.push(" AND a.issuer_tag<>")
			.push_bind(normalize_id_tag(viewer).into_owned());
	}
	query
}

/// Append only the profile joins the active filters in `opts` reference, then
/// ` WHERE a.tn_id=<bind>`. `pi` (issuer profile) backs
/// `exclude_issuer_profile_status`; `pa` (effective-audience) backs
/// `audience_type`. SQLite does not elide unused LEFT JOINs (per-row index
/// probe), so skipping them when unreferenced is a real saving. The emitted
/// aliases must stay a superset of what `push_action_filters` references.
fn push_count_from_where(
	mut query: sqlx::QueryBuilder<sqlx::Sqlite>,
	tn_id: TnId,
	opts: &ListActionOptions,
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
	if opts.exclude_issuer_profile_status.as_ref().is_some_and(|v| !v.is_empty()) {
		query.push(" LEFT JOIN profiles pi ON pi.tn_id=a.tn_id AND pi.id_tag=a.issuer_tag");
	}
	if opts.audience_type.is_some() {
		query.push(
			" LEFT JOIN profiles pa ON pa.tn_id=a.tn_id AND pa.id_tag=coalesce(a.audience, a.issuer_tag)",
		);
	}
	// No join for the visibility guard: `push_action_visibility_predicate` reads
	// the reader's relation from bound values, not from the issuer's profile row.
	query.push(" WHERE a.tn_id=");
	query.push_bind(tn_id.0);
	query
}

/// Append the query-level visibility guard for the aggregate `count()` path —
/// the SQL equivalent of `abac::can_view_item` /
/// `SubjectAccessLevel::can_access`, so guests/non-privileged callers can't
/// enumerate private aggregates that ABAC hides on the row-list path
/// (`filter_actions_by_visibility`). Needs no join of its own — see
/// [`push_action_visibility_predicate`], which carries the actual expression.
///
/// - `Patch::Undefined` → no guard (tenant see-all / internal callers).
/// - `Patch::Null` → guest: only Public ('P') rows.
/// - `Patch::Value(v)` → viewer `v`: full OR-group (Public/Verified,
///   the reader's follow/connect relation to the tenant from
///   `opts.viewer_relation`, own-issuer, addressed audience, Subscribed 'S').
///
/// Omits `subject_has_peer_relation_to_tenant`, which only *widens* audience for
/// Direct rows the viewer is already addressed on — can under-count, never leak.
fn push_visibility_guard(
	mut query: sqlx::QueryBuilder<sqlx::Sqlite>,
	opts: &ListActionOptions,
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
	match &opts.visibility_guard {
		Patch::Undefined => {}
		Patch::Null => {
			query.push(" AND ");
			push_action_visibility_predicate(&mut query, "a", None);
		}
		Patch::Value(v) => {
			query.push(" AND ");
			push_action_visibility_predicate(&mut query, "a", Some((v, opts.viewer_relation)));
		}
	}
	query
}

/// The query-level translation of `abac::can_view_item` for one action row.
///
/// Written against an arbitrary row alias, so `crate::search` can apply the
/// *same* predicate to a `search_docs` row without reproducing `list`'s FROM
/// clause. The follower / connected arms test the **reader's** relation to the
/// tenant (`abac::subject_relation_to_tenant`, resolved once by the handler and
/// bound here), exactly as `abac::check_visibility` does for a single GET — never
/// the issuer's profile.
///
/// Emits a self-contained parenthesised boolean expression — no leading `AND` —
/// so a caller can drop it anywhere an expression is legal. `viewer = None` is
/// the guest case, where every non-Public arm collapses away.
///
/// `alias` is `&'static str` so the compiler enforces that it can only be a
/// literal from this crate, never caller input — interpolating it is
/// injection-safe; every viewer value goes through `push_bind`.
pub(crate) fn push_action_visibility_predicate(
	query: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
	alias: &'static str,
	viewer: Option<(&str, ProfileRelation)>,
) {
	let Some((viewer, rel)) = viewer else {
		query.push(format!("({alias}.visibility = 'P')"));
		return;
	};
	// Connected implies follower-level access, as in `SubjectAccessLevel`.
	query.push(format!(
		"({alias}.visibility = 'P' OR {alias}.visibility = 'V' \
		 OR ({alias}.visibility = 'F' AND "
	));
	query.push_bind(rel.follower || rel.connected);
	query.push(format!(") OR ({alias}.visibility = 'C' AND "));
	query.push_bind(rel.connected);
	query.push(format!(") OR {alias}.issuer_tag = "));
	let viewer = normalize_id_tag(viewer);
	query.push_bind(viewer.clone().into_owned());
	query.push(format!(" OR {alias}.audience = "));
	query.push_bind(viewer.clone().into_owned());
	// Discovery, the twin of `filter::is_listed_group`: a listed community group shows to any
	// community member, i.e. an unrestricted profile holding a stored role above `follower`
	// (`ROLE_HIERARCHY[2..]`, constants, matched against the comma-separated `p.roles` the way
	// `parse_roles` splits it).
	let member_roles = cloudillo_types::roles::ROLE_HIERARCHY[2..]
		.iter()
		.map(|r| format!("instr(',' || p.roles || ',', ',{r},') > 0"))
		.collect::<Vec<_>>()
		.join(" OR ");
	query.push(format!(
		" OR ({alias}.type = 'CONV' AND json_extract({alias}.x, '$.createdBy') IS NOT NULL \
		  AND json_extract({alias}.content, '$.join') IN ('role', 'request') \
		  AND EXISTS (SELECT 1 FROM profiles p WHERE p.tn_id = {alias}.tn_id AND p.id_tag = "
	));
	query.push_bind(viewer.clone().into_owned());
	query
		.push(format!(" AND ({member_roles}) AND coalesce(p.status, '') NOT IN ('S', 'B', 'X')))"));
	query.push(format!(
		" OR (coalesce({alias}.visibility, 'D') IN ('S', 'D') \
		      AND EXISTS (SELECT 1 FROM actions s \
		      WHERE s.tn_id = {alias}.tn_id AND s.type = 'SUBS' AND s.status = 'A' \
		        AND (s.sub_type IS NULL OR s.sub_type <> 'DEL') \
		        AND s.issuer_tag = "
	));
	query.push_bind(viewer.into_owned());
	// Mirrors `filter::subscriber_container`: only 'S' rows bridge through `subject`.
	query.push(format!(
		" AND s.subject = CASE WHEN {alias}.visibility = 'S' \
		   THEN COALESCE({alias}.root_id, {alias}.subject, {alias}.action_id) \
		   ELSE COALESCE({alias}.root_id, {alias}.action_id) END)))"
	));
}

/// Drafts ('R') and scheduled ('S') rows are visible only to their issuer.
pub(crate) fn push_draft_guard(
	query: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
	alias: &'static str,
	viewer: Option<&str>,
) {
	push_issuer_only_guard(query, alias, viewer, "('R', 'S')");
}

/// Rows whose status is in `statuses` (a SQL list literal) are visible only to their issuer.
/// Self-contained parenthesised expression, like the visibility predicate;
/// `viewer = None` (or guest) hides every such row.
pub(crate) fn push_issuer_only_guard(
	query: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
	alias: &'static str,
	viewer: Option<&str>,
	statuses: &'static str,
) {
	query.push(format!("(coalesce({alias}.status, 'A') NOT IN {statuses}"));
	if let Some(viewer) = viewer.filter(|v| !v.is_empty() && *v != "guest") {
		query.push(format!(" OR {alias}.issuer_tag = "));
		query.push_bind(normalize_id_tag(viewer).into_owned());
	}
	query.push(")");
}

/// Count actions matching `opts` (same filters as `list`), with NO limit/sort/
/// cursor. Generic and type-agnostic — callers supply the business filters.
/// Backs the `count=true` flag on `GET /actions` (via the `count_actions` trait
/// method) and the repost dedup/supersede/audience regression tests below, which
/// guard the same `push_action_filters` SQL that `count_grouped` relies on.
///
/// When `opts.visibility_guard` is set (guest `Patch::Null` / viewer
/// `Patch::Value`), the count applies `push_visibility_guard` — the query-level
/// ABAC translation of `abac::can_view_item` — so the result is a
/// post-visibility count. `list` applies the same guard; `filter_actions_by_visibility`
/// (`cloudillo-action`) is the Rust equivalent, kept pinned by the parity tests below.
/// `Patch::Undefined` (the default for every in-crate test and internal caller)
/// counts every matching row.
pub(crate) async fn count(db: &SqlitePool, tn_id: TnId, opts: &ListActionOptions) -> ClResult<i64> {
	let query = sqlx::QueryBuilder::new("SELECT COUNT(DISTINCT a.a_id) FROM actions a");
	let mut query = push_guarded_where(query, tn_id, opts);
	query.build_query_scalar::<i64>().fetch_one(db).await.db()
}

/// The guarded `WHERE a.tn_id=… AND <filters> AND <visibility>` that `count` uses, for any
/// aggregate over `actions a` (post tags in `crate::tag`). The caller's FROM may join more.
pub(crate) fn push_guarded_where(
	query: sqlx::QueryBuilder<sqlx::Sqlite>,
	tn_id: TnId,
	opts: &ListActionOptions,
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
	let query = push_count_from_where(query, tn_id, opts);
	let query = push_action_filters(query, opts);
	push_visibility_guard(query, opts)
}

/// Count actions matching `opts`, grouped by `group_by`. Returns
/// `(group_value, count)` pairs (group value NULL-able). Used to derive
/// per-reaction-type counts without baking reaction semantics into the adapter.
pub(crate) async fn count_grouped(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &ListActionOptions,
	group_by: cloudillo_types::meta_adapter::ActionCountGroupBy,
) -> ClResult<Vec<(Option<String>, i64)>> {
	use cloudillo_types::meta_adapter::ActionCountGroupBy;
	// Fixed column mapping — never interpolate caller input (injection-safe).
	let col = match group_by {
		ActionCountGroupBy::SubType => "a.sub_type",
	};
	let mut query = sqlx::QueryBuilder::new(format!(
		"SELECT {col} AS grp, COUNT(DISTINCT a.a_id) AS cnt FROM actions a"
	));
	query = push_count_from_where(query, tn_id, opts);
	query = push_action_filters(query, opts);
	query.push(format!(" GROUP BY {col}"));
	let rows = query.build().fetch_all(db).await.db()?;
	let mut out = Vec::with_capacity(rows.len());
	for r in &rows {
		let grp: Option<String> = r.try_get("grp").db()?;
		let cnt: i64 = r.try_get("cnt").db()?;
		out.push((grp, cnt));
	}
	Ok(out)
}

/// Fetch the viewer's active reposts of `subject_ids`, keyed by subject and then
/// by target audience: `{subject_action_id: {target: repost_action_id}}`.
///
/// Shared by `list()` (batched over many subjects) and `get()` (a single
/// subject) so the two read paths cannot drift on the `type='REPOST'` /
/// `status NOT IN ('D')` / issuer filter. Returns an empty map for an empty
/// input. Errors are logged via `inspect` and surfaced to the caller, which
/// decides whether to degrade gracefully.
async fn fetch_own_repost_ids(
	db: &SqlitePool,
	tn_id: TnId,
	subject_ids: &[&str],
	viewer: &str,
) -> ClResult<std::collections::HashMap<String, serde_json::Map<String, serde_json::Value>>> {
	use std::collections::HashMap;
	let mut map: HashMap<String, serde_json::Map<String, serde_json::Value>> = HashMap::new();
	if subject_ids.is_empty() {
		return Ok(map);
	}
	let mut q = sqlx::QueryBuilder::new(
		"SELECT subject, coalesce(audience, issuer_tag) as target, action_id
		FROM actions WHERE tn_id=",
	);
	q.push_bind(tn_id.0);
	q.push(" AND type='REPOST' AND coalesce(status,'A') NOT IN ('D') AND issuer_tag=");
	q.push_bind(viewer);
	q.push(" AND subject IN ");
	q = push_in(q, subject_ids);
	let rows = q.build().fetch_all(db).await.db()?;
	for r in &rows {
		let subject: Option<String> = r.try_get("subject").ok().flatten();
		let target: Option<String> = r.try_get("target").ok().flatten();
		let aid: Option<String> = r.try_get("action_id").ok().flatten();
		if let (Some(subject), Some(target), Some(aid)) = (subject, target, aid) {
			map.entry(subject).or_default().insert(target, serde_json::Value::String(aid));
		}
	}
	Ok(map)
}

/// List actions with filtering options
pub(crate) async fn list(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &ListActionOptions,
) -> ClResult<Vec<ActionView>> {
	let mut query = sqlx::QueryBuilder::new(concat!(
		"SELECT DISTINCT a.a_id, a.type, a.sub_type, a.action_id, a.parent_id, a.root_id, a.issuer_tag,
		pi.name as issuer_name, pi.profile_pic as issuer_profile_pic, pi.type as issuer_type,
		a.audience, pa.name as audience_name, pa.profile_pic as audience_profile_pic, pa.type as audience_type,
		a.subject, ps.id_tag as subject_id_tag, ps.name as subject_name, ps.profile_pic as subject_profile_pic, ps.type as subject_type,
		a.hat_tag, a.via, a.channel, ph.name as hat_name, ph.profile_pic as hat_profile_pic,
		a.content, a.created_at, a.received_at, a.expires_at,
		own.sub_type as own_reaction,
		a.attachments, a.status, a.reactions, a.comments, a.comments_ts, a.reposts, a.visibility, a.flags, a.x, a.delivery_error, ",
		aud_cols!(),
		crate::reader_state::rs_cols!("rs"),
		"
		FROM actions a
		LEFT JOIN profiles pi ON pi.tn_id=a.tn_id AND pi.id_tag=a.issuer_tag
		LEFT JOIN profiles pa ON pa.tn_id=a.tn_id AND pa.id_tag=coalesce(a.audience, a.issuer_tag)
		LEFT JOIN profiles ps ON ps.tn_id=a.tn_id
			AND a.subject LIKE '@%'
			AND ps.id_tag = substr(a.subject, 2)
		LEFT JOIN profiles ph ON ph.tn_id=a.tn_id AND ph.id_tag=a.hat_tag
		LEFT JOIN reader_state rs ON rs.tn_id=a.tn_id AND rs.kind='A:'||a.type AND rs.ref=a.action_id
		LEFT JOIN actions own ON own.tn_id=a.tn_id AND own.subject=a.action_id AND own.issuer_tag=",
	));
	query.push_bind(opts.viewer_id_tag.as_deref().map(|v| normalize_id_tag(v).into_owned()));
	query.push(concat!(
		" AND own.type='REACT' AND own.sub_type!='DEL' AND coalesce(own.status, 'A') NOT IN ('D')",
		aud_join!(),
	));
	query.push_bind(opts.viewer_id_tag.as_deref().map(|v| normalize_id_tag(v).into_owned()));
	query.push(" WHERE a.tn_id=");
	query.push_bind(tn_id.0);

	query = push_action_filters(query, opts);
	// Same SQL guard as `count`, so the keyset cursor and `has_more` the handler takes from
	// the raw rows never point at a row the viewer may not see. No-op for `Undefined`.
	query = push_visibility_guard(query, opts);

	// Determine the ordering column. The home feed passes sort="received" so it
	// orders by ingestion time (received_at); every other caller keeps the
	// default author-time (created_at) ordering. This column also drives the
	// keyset cursor and the created_after/created_before range filters (see
	// push_action_filters) so pagination and the Unread "since" boundary stay
	// consistent with the sort.
	//
	// The "received" branch coalesces to created_at so NULL received_at rows
	// (inserted via non-create() paths) sort and keyset-compare consistently
	// with the cursor, which the handler builds from created_at when
	// received_at is NULL. Tradeoff: coalesce(...) is not directly served by
	// idx_actions_received (on received_at), but NULL received_at is rare (the
	// base schema DEFAULTs it and migration 36 backfills), so the correctness
	// is worth the minor planner cost.
	let order_col = if opts.sort.as_deref() == Some("received") {
		"coalesce(a.received_at, a.created_at)"
	} else {
		"a.created_at"
	};
	let sort_dir = match opts.sort_dir.as_deref() {
		Some("asc") => "ASC",
		_ => "DESC", // Default DESC for actions
	};
	let is_desc = sort_dir == "DESC";

	// Parse cursor for keyset pagination
	if let Some(cursor_str) = &opts.cursor
		&& let Some(cursor) = cloudillo_types::types::CursorData::decode(cursor_str)
	{
		// Resolve the cursor row's a_id: `@<a_id>` for pending actions (NULL action_id),
		// otherwise by action_id. A vanished row keeps paging from the cursor timestamp with a
		// sentinel tie-breaker (rows sharing it may repeat), never a restart at page 1.
		let cursor_a_id: Option<i64> = if let Some(a_id_str) = cursor.id.strip_prefix('@') {
			match a_id_str.parse::<i64>() {
				Ok(a_id) => sqlx::query_scalar("SELECT a_id FROM actions WHERE tn_id=? AND a_id=?")
					.bind(tn_id.0)
					.bind(a_id)
					.fetch_optional(db)
					.await
					.db()?,
				Err(_) => None,
			}
		} else {
			sqlx::query_scalar("SELECT a_id FROM actions WHERE tn_id=? AND action_id=?")
				.bind(tn_id.0)
				.bind(&cursor.id)
				.fetch_optional(db)
				.await
				.db()?
		};
		let cursor_a_id = cursor_a_id.unwrap_or(if is_desc { i64::MAX } else { i64::MIN });

		// Keyset pagination: (created_at, a_id) < (cursor_ts, cursor_a_id) for DESC
		// Note: push_bind() adds bind placeholders, don't use ? in push() strings
		let comparison = if is_desc { "<" } else { ">" };
		if let Some(ts) = cursor.int_value() {
			query.push(format!(" AND ({}, a.a_id) {} (", order_col, comparison));
			query.push_bind(ts);
			query.push(", ");
			query.push_bind(cursor_a_id);
			query.push(")");
		}
	}

	query.push(format!(" ORDER BY {} {}, a.a_id {}", order_col, sort_dir, sort_dir));

	// Fetch limit+1 to determine hasMore
	// Note: SQLite doesn't allow bound parameters in LIMIT clause, so we use format!
	let limit = i64::from(opts.limit.unwrap_or(20));
	query.push(format!(" LIMIT {}", limit + 1));

	debug!("SQL: {}", query.sql().as_str());

	let res = query.build().fetch_all(db).await.db()?;

	let mut actions = Vec::new();
	for row in res {
		// action_id might be NULL for pending actions - use @{a_id} placeholder
		let action_id: Box<str> = row.try_get::<Option<String>, _>("action_id").db()?.map_or_else(
			|| {
				// NULL action_id - construct @{a_id} placeholder
				let a_id: i64 = row.try_get("a_id").unwrap_or(0);
				format!("@{}", a_id).into_boxed_str()
			},
			String::into_boxed_str,
		);

		let issuer_tag = row.try_get::<Box<str>, _>("issuer_tag").db()?;
		let audience_tag = row.try_get::<Option<Box<str>>, _>("audience").db()?;

		// collect attachments
		let attachments = row.try_get::<Option<Box<str>>, _>("attachments").db()?;
		let attachments = if let Some(attachments) = &attachments {
			let mut attachments = parse_str_list(attachments)
				.iter()
				.map(|a| AttachmentView { file_id: a.clone(), dim: None, local_variants: None })
				.collect::<Vec<_>>();
			for a in &mut attachments {
				// Handle both @{f_id} placeholders and real file_ids
				let query_result = if let Some(f_id_str) = a.file_id.strip_prefix('@') {
					// Query by f_id
					if let Ok(f_id) = f_id_str.parse::<i64>() {
						sqlx::query(concat!(
							"SELECT x->>'dim' as dim FROM files o WHERE o.tn_id=? AND o.f_id=",
							canon_f_id!("o.tn_id")
						))
						.bind(tn_id.0)
						.bind(f_id)
						.fetch_one(db)
						.await
					} else {
						Err(sqlx::Error::RowNotFound)
					}
				} else {
					// Query by file_id
					sqlx::query("SELECT x->>'dim' as dim FROM files WHERE tn_id=? AND file_id=?")
						.bind(tn_id.0)
						.bind(&a.file_id)
						.fetch_one(db)
						.await
				};

				if let Ok(file_res) = query_result.inspect_err(inspect)
					&& let Ok(Some(dim_str)) = file_res.try_get::<Option<&str>, _>("dim")
					&& !dim_str.is_empty()
				{
					a.dim = serde_json::from_str(dim_str)?;
				}

				// Query local variants
				let variants = if let Some(f_id_str) = a.file_id.strip_prefix('@') {
					// Query by f_id for placeholder IDs
					if let Ok(f_id) = f_id_str.parse::<i64>() {
						crate::file::list_available_variants_by_fid(db, tn_id, f_id).await.ok()
					} else {
						None
					}
				} else {
					// Query by file_id for real IDs
					crate::file::list_available_variants(db, tn_id, &a.file_id).await.ok()
				};
				if let Some(variants) = variants
					&& !variants.is_empty()
				{
					a.local_variants = Some(variants);
				}
				debug!("attachment: {:?}", a);
			}
			Some(attachments)
		} else {
			None
		};

		// stat - reactions, comment count, last-comment time (`comments_ts` epoch, served ISO),
		// reposts. The client computes the unread dot from lastCommentAt vs readerState.readAt.
		let reactions: Option<String> = row.try_get("reactions").ok().flatten();
		let comment_count: i64 = row.try_get("comments").unwrap_or(0);
		let last_comment_at: Option<i64> = row.try_get("comments_ts").ok().flatten();
		let own_reaction: Option<String> = row.try_get("own_reaction").ok().flatten();
		let reposts: i64 = row.try_get("reposts").unwrap_or(0);
		let mut stat_obj = serde_json::json!({});
		if comment_count > 0 {
			stat_obj["commentCount"] = serde_json::Value::from(comment_count);
		}
		if let Some(ts) = last_comment_at {
			stat_obj["lastCommentAt"] = serde_json::Value::String(Timestamp(ts).to_iso_string());
		}
		if let Some(reactions) = reactions {
			stat_obj["reactions"] = serde_json::Value::String(reactions);
		}
		if let Some(own_reaction) = own_reaction {
			stat_obj["ownReaction"] = serde_json::Value::String(own_reaction);
		}
		if reposts > 0 {
			stat_obj["reposts"] = serde_json::Value::from(reposts);
		}
		let stat = Some(stat_obj);
		let visibility: Option<String> = row.try_get("visibility").ok().flatten();
		let visibility = db_visibility_to_action(visibility);
		actions.push(ActionView {
			action_id,
			typ: row.try_get::<Box<str>, _>("type").db()?,
			sub_typ: row.try_get::<Option<Box<str>>, _>("sub_type").db()?,
			parent_id: row.try_get::<Option<Box<str>>, _>("parent_id").db()?,
			root_id: row.try_get::<Option<Box<str>>, _>("root_id").db()?,
			issuer: ProfileRef {
				id_tag: issuer_tag,
				name: row.try_get::<Box<str>, _>("issuer_name").db()?,
				typ: match row.try_get::<Option<&str>, _>("issuer_type").db()? {
					Some("C") => ProfileType::Community,
					_ => ProfileType::Person,
				},
				profile_pic: row.try_get::<Option<Box<str>>, _>("issuer_profile_pic").db()?,
			},
			audience: if let Some(audience_tag) = audience_tag {
				Some(ProfileRef {
					id_tag: audience_tag,
					name: row.try_get::<Box<str>, _>("audience_name").db()?,
					typ: match row.try_get::<Option<&str>, _>("audience_type").db()? {
						Some("C") => ProfileType::Community,
						_ => ProfileType::Person,
					},
					profile_pic: row.try_get::<Option<Box<str>>, _>("audience_profile_pic").db()?,
				})
			} else {
				None
			},
			subject: row.try_get("subject").db()?,
			subject_profile: match row.try_get::<Option<Box<str>>, _>("subject_id_tag").db()? {
				Some(id_tag) => Some(ProfileRef {
					id_tag,
					name: row
						.try_get::<Option<Box<str>>, _>("subject_name")
						.db()?
						.unwrap_or_else(|| "Unknown".into()),
					typ: match row.try_get::<Option<&str>, _>("subject_type").db()? {
						Some("C") => ProfileType::Community,
						_ => ProfileType::Person,
					},
					profile_pic: row.try_get::<Option<Box<str>>, _>("subject_profile_pic").db()?,
				}),
				None => None,
			},
			hat: hat_info(&row)?,
			via: row.try_get("via").ok().flatten(),
			channel: row.try_get("channel").ok().flatten(),
			// Hydrated below for REPOST rows.
			subject_action: None,
			content: content_text(&row).db()?.and_then(|s| serde_json::from_str(&s).ok()),
			attachments,
			created_at: row.try_get("created_at").map(ApiTime).db()?,
			received_at: row.try_get::<Option<i64>, _>("received_at").ok().flatten().map(ApiTime),
			expires_at: row.try_get("expires_at").map(|ts: Option<i64>| ts.map(ApiTime)).db()?,
			status: row.try_get("status").db()?,
			stat,
			visibility,
			flags: row.try_get("flags").db()?,
			reader_state: crate::reader_state::parse_row(&row, "rs").db()?,
			user_data: user_data_from_row(&row).db()?,
			x: row
				.try_get::<Option<String>, _>("x")
				.db()?
				.and_then(|s| serde_json::from_str(&s).ok()),
			token: None,
			delivery_error: row.try_get("delivery_error").ok().flatten(),
		});
	}

	// Opt-in (include=tokens): populate each action's raw signed JWS from
	// action_tokens (e.g. the engagement dialog's signature-verification path).
	if opts.include_tokens == Some(true) && !actions.is_empty() {
		let ids: Vec<&str> = actions.iter().map(|a| a.action_id.as_ref()).collect();
		let mut q =
			sqlx::QueryBuilder::new("SELECT action_id, token FROM action_tokens WHERE tn_id=");
		q.push_bind(tn_id.0);
		q.push(" AND action_id IN ");
		q = push_in(q, &ids);
		drop(ids);
		match q.build().fetch_all(db).await {
			Ok(rows) => {
				use std::collections::HashMap;
				let mut map: HashMap<String, Box<str>> = HashMap::new();
				for r in &rows {
					let aid: Option<String> = r.try_get("action_id").ok().flatten();
					let token: Option<Box<str>> = r.try_get("token").ok().flatten();
					if let (Some(aid), Some(token)) = (aid, token) {
						map.insert(aid, token);
					}
				}
				for a in &mut actions {
					if let Some(token) = map.get(a.action_id.as_ref()) {
						a.token = Some(token.clone());
					}
				}
			}
			Err(e) => warn!("list: include=tokens fetch failed: {e}"),
		}
	}

	// Opt-in (include=subject): embed each row's referenced action (with its
	// `stat`) so the client renders the shared/referenced post without a second
	// round-trip. Generic across types (REPOST→post, SUBS→CONV, ...). The inner
	// get() passes hydrate_subject=false, so hydration is one level only.
	if opts.include_subject == Some(true) {
		for action in &mut actions {
			if let Some(subject_id) = action.subject.clone()
				&& !subject_id.starts_with('@')
				&& let Ok(Some(sub)) =
					get(db, tn_id, &subject_id, opts.viewer_id_tag.as_deref(), false).await
			{
				action.subject_action = Some(Box::new(sub));
			}
		}
	}

	// 2. The viewer's own reposts of any listed action, keyed by target audience,
	//    merged into stat.ownRepostIds (drives ✓-badges and the undo affordance).
	if let Some(viewer) = opts.viewer_id_tag.as_deref()
		&& !actions.is_empty()
	{
		let ids: Vec<&str> = actions.iter().map(|a| a.action_id.as_ref()).collect();
		match fetch_own_repost_ids(db, tn_id, &ids, viewer).await {
			Ok(map) => {
				// `ids` borrows `actions` immutably; it is dropped here before the
				// mutable pass below.
				drop(ids);
				for a in &mut actions {
					if let Some(obj) = map.get(a.action_id.as_ref())
						&& !obj.is_empty() && let Some(stat) = a.stat.as_mut()
					{
						stat["ownRepostIds"] = serde_json::Value::Object(obj.clone());
					}
				}
			}
			Err(e) => warn!("list: ownRepostIds fetch failed: {e}"),
		}
	}

	Ok(actions)
}

/// Create a new action (creates pending action with a_id, no action_id yet)
pub(crate) async fn create(
	db: &SqlitePool,
	tn_id: TnId,
	action: &Action<&str>,
	key: Option<&str>,
) -> ClResult<ActionId<Box<str>>> {
	// If action already has action_id (inbound federation), check if it exists
	if !action.action_id.is_empty() {
		let action_id_exists =
			sqlx::query("SELECT action_id FROM actions WHERE tn_id=? AND action_id=?")
				.bind(tn_id.0)
				.bind(action.action_id)
				.fetch_optional(db)
				.await
				.db()?
				.and_then(|row| row.get(0));

		if let Some(action_id) = action_id_exists {
			return Ok(ActionId::ActionId(action_id));
		}
	}

	// Inbound actions with a key: newer wins. If a live row holding the key was created
	// later, the incoming one is stored retired ('D'); otherwise it retires the old rows.
	// The check, the supersede and the insert share one transaction. A same-second tie
	// (`created_at` is the token `iat`, in seconds) lets the incoming action win.
	// Outbound actions supersede in finalize().
	let mut tx = begin_write(db).await?;
	let mut superseded_on_arrival = false;
	if !action.action_id.is_empty()
		&& let Some(key) = key
	{
		// A failed ('F') newer row never wins. Pending ('P'/'V') rows still count as live.
		// If a pending newer row later fails, the older one stays retired;
		// re-evaluate the key on verification failure if that matters.
		// Rejected ('X') rows count on purpose: a newer rejection keeps blocking an older replay.
		let newer: Option<i64> = sqlx::query_scalar(
			"SELECT 1 FROM actions WHERE tn_id=? AND key=? \
			 AND coalesce(status, 'A') NOT IN ('D', 'F') AND created_at>? LIMIT 1",
		)
		.bind(tn_id.0)
		.bind(key)
		.bind(action.created_at.0)
		.fetch_optional(&mut *tx)
		.await
		.db()?;
		if newer.is_some() {
			info!("Inbound action with key: {}, a newer one is live; storing it retired", key);
			superseded_on_arrival = true;
		} else {
			info!("Inbound action with key: {}, deleting old entries", key);
			supersede_by_key(&mut tx, tn_id, key, None).await?;
		}
	}

	let status = if superseded_on_arrival { "D" } else { "P" };
	// Storage uses 'D' for Direct uniformly; ActionView still maps 'D' → None at
	// the read-side boundary, keeping the wire/token format unchanged.
	// Never write NULL here — migration 25 (schema.rs) backfilled NULLs to 'D'
	// and the fresh-DB schema declares the column NOT NULL DEFAULT 'D'.
	let visibility = action.visibility.unwrap_or('D').to_string();
	let x_json = action.x.as_ref().and_then(|v| serde_json::to_string(v).ok());
	// `received_at` is stamped with the LOCAL insert time via the `unixepoch()`
	// SQL literal (NOT a bind, NOT the federated `created_at`) so the home feed
	// orders/tracks by arrival. Setting it explicitly — rather than relying on
	// the column DEFAULT — is required because migrated DBs add the column via
	// ALTER without a default (SQLite forbids a non-constant default there), so
	// the default only exists on fresh DBs. See schema migration 36.
	let res = sqlx::query(
		"INSERT INTO actions (tn_id, action_id, key, type, sub_type, parent_id, root_id, issuer_tag, audience, subject, content, created_at, received_at, expires_at, attachments, status, visibility, flags, x, hat_tag, via, channel)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch(), ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING a_id"
	)
		.bind(tn_id.0)
		.bind(if action.action_id.is_empty() { None } else { Some(action.action_id) })
		.bind(key)
		.bind(action.typ)
		.bind(action.sub_typ)
		.bind(action.parent_id)
		.bind(action.root_id)
		.bind(normalize_id_tag(action.issuer_tag).as_ref())
		.bind(action.audience_tag.map(|a| normalize_id_tag(a).into_owned()))
		.bind(action.subject)
		.bind(action.content)
		.bind(action.created_at.0)
		.bind(action.expires_at.map(|t| t.0))
		.bind(action.attachments.as_ref().map(|s| s.join(",")))
		.bind(status)
		.bind(visibility)
		.bind(action.flags)
		.bind(x_json)
		.bind(action.hat_tag.map(|h| normalize_id_tag(h).into_owned()))
		.bind(action.via)
		.bind(action.channel)
		.fetch_one(&mut *tx)
		.await
		.db()?;
	let a_id: i64 = res.get(0);
	write_tags(&mut tx, tn_id, a_id, action.typ, action.sub_typ, action.content).await?;
	tx.commit().await.db()?;

	if superseded_on_arrival {
		return Ok(ActionId::SupersededOnArrival);
	}
	Ok(ActionId::AId(a_id.cast_unsigned()))
}

/// Finalize action - atomically set action_id, update attachments/subject/audience/key, and transition from 'P' to 'A' status
pub(crate) async fn finalize(
	db: &SqlitePool,
	tn_id: TnId,
	a_id: u64,
	action_id: &str,
	options: FinalizeActionOptions<'_>,
) -> ClResult<()> {
	// First check if action exists and what its current action_id is
	let existing = sqlx::query("SELECT action_id, status FROM actions WHERE tn_id=? AND a_id=?")
		.bind(tn_id.0)
		.bind(a_id.cast_signed())
		.fetch_optional(db)
		.await
		.db()?;

	match existing {
		None => {
			// Action doesn't exist at all
			return Err(Error::NotFound);
		}
		Some(row) => {
			let existing_action_id: Option<String> = row.try_get("action_id").ok().flatten();
			let status: Option<String> = row.try_get("status").ok().flatten();

			if let Some(existing_id) = existing_action_id {
				// Already has an action_id - check if it matches
				if existing_id == action_id {
					// Idempotent success - already set to the correct value
					return Ok(());
				}
				// Different action_id - this is a conflict
				let msg = format!(
					"Attempted to finalize a_id={} to action_id={} but already set to {}",
					a_id, action_id, existing_id
				);
				error!("{}", msg);
				return Err(Error::Conflict(msg));
			}

			// action_id is NULL - verify status is 'P'
			if status.as_deref() != Some("P") {
				let msg = format!(
					"Attempted to finalize a_id={} but status is {:?}, expected 'P'",
					a_id, status
				);
				error!("{}", msg);
				return Err(Error::Conflict(msg));
			}
		}
	}

	// Update NULL action_id to new value, update attachments/subject/audience/key, and transition status from 'P' to 'A'
	let mut tx = begin_write(db).await?;

	let attachments_str = options.attachments.map(|a| a.join(","));
	let res = sqlx::query(
		"UPDATE actions SET action_id=?, attachments=?, subject=COALESCE(?, subject), audience=COALESCE(?, audience), key=COALESCE(?, key), status='A' WHERE tn_id=? AND a_id=? AND action_id IS NULL AND status='P'"
	)
		.bind(action_id)
		.bind(attachments_str)
		.bind(options.subject)
		.bind(options.audience_tag.map(|a| normalize_id_tag(a).into_owned()))
		.bind(options.key)
		.bind(tn_id.0)
		.bind(a_id.cast_signed())
		.execute(&mut *tx)
		.await
		.db()?;

	if res.rows_affected() > 0 {
		// Stars set on the draft (`@<a_id>`) follow it to its published id.
		sqlx::query(
			"UPDATE OR REPLACE action_user_data SET action_id = ? \
			 WHERE tn_id = ? AND action_id = '@' || ?",
		)
		.bind(action_id)
		.bind(tn_id.0)
		.bind(a_id.cast_signed())
		.execute(&mut *tx)
		.await
		.db()?;
	}

	if res.rows_affected() == 0 {
		// Race condition - someone else just set it between our check and update.
		// Re-check what value was set (idempotent verification)
		let current = sqlx::query("SELECT action_id FROM actions WHERE tn_id=? AND a_id=?")
			.bind(tn_id.0)
			.bind(a_id.cast_signed())
			.fetch_optional(&mut *tx)
			.await
			.db()?;

		tx.rollback().await.db()?;

		if let Some(row) = current
			&& let Some(existing_id) = row.try_get::<Option<String>, _>("action_id").ok().flatten()
		{
			if existing_id == action_id {
				// Idempotent success - another task set it to the same value
				return Ok(());
			}
			// Conflict - set to different value
			let msg = format!(
				"Race condition: a_id={} was set to {} instead of {}",
				a_id, existing_id, action_id
			);
			error!("{}", msg);
			return Err(Error::Conflict(msg));
		}

		return Err(Error::Internal("Failed to finalize action".into()));
	}

	// Handle key-based deduplication for finalized actions
	let action = sqlx::query("SELECT key FROM actions WHERE tn_id=? AND a_id=?")
		.bind(tn_id.0)
		.bind(a_id.cast_signed())
		.fetch_one(&mut *tx)
		.await
		.db()?;

	let key: Option<String> = action.try_get("key").ok().flatten();

	if let Some(key) = &key {
		info!("Finalizing with key: {}", key);
		// Delete old entries with the same key (key-based deduplication)
		supersede_by_key(&mut tx, tn_id, key, Some(a_id)).await?;
	}

	tx.commit().await.db()?;
	Ok(())
}

/// Get action_id from a_id
pub(crate) async fn get_id(db: &SqlitePool, tn_id: TnId, a_id: u64) -> ClResult<Box<str>> {
	let res = sqlx::query("SELECT action_id FROM actions WHERE tn_id=? AND a_id=?")
		.bind(tn_id.0)
		.bind(a_id.cast_signed())
		.fetch_one(db)
		.await
		.inspect_err(inspect)
		.map_err(|_| Error::NotFound)?;

	let action_id: String = res.try_get("action_id").map_err(|_| Error::NotFound)?;
	Ok(action_id.into_boxed_str())
}

/// Lightweight probe: the action's `type` column only (no joins/hydration).
pub(crate) async fn get_type(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
) -> ClResult<Option<Box<str>>> {
	let res = sqlx::query("SELECT type FROM actions WHERE tn_id=? AND action_id=?")
		.bind(tn_id.0)
		.bind(action_id)
		.fetch_optional(db)
		.await
		.db()?;

	match res {
		Some(row) => {
			let typ: String = row.try_get("type").db()?;
			Ok(Some(typ.into_boxed_str()))
		}
		None => Ok(None),
	}
}

/// Create an inbound action
pub(crate) async fn create_inbound(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	token: &str,
	ack_token: Option<&str>,
) -> ClResult<()> {
	match ack_token {
		// A bundled token: link it to its primary, but never re-arm `ack` on a row that has
		// already been processed (its `ack` was cleared by the `None` arm below).
		Some(ack) => {
			sqlx::query(
				"INSERT OR IGNORE INTO action_tokens (tn_id, action_id, token, status, ack, created_at)
				VALUES (?, ?, ?, 'P', ?, unixepoch())",
			)
			.bind(tn_id.0)
			.bind(action_id)
			.bind(token)
			.bind(ack)
			.execute(db)
			.await
			.db()?;
		}
		// The action's own token, stored once processing succeeded. Clearing `ack` is what
		// takes the row out of `cleanup_orphaned_tokens`' reach — but only for the tokens
		// that get here: `store_inbound_action` returns early on an already-active,
		// superseded or unexpected-status duplicate, so those keep their `ack` and are
		// reaped at the 7-day cutoff. See `cleanup_orphaned_tokens`.
		//
		// `created_at` is restamped on the conflict too, so it means "when this token was last
		// stored" for both writers (`store_token` already restamps). Harmless for the sweep:
		// it only considers `ack IS NOT NULL` rows, and this arm is the one that clears `ack`.
		None => {
			sqlx::query(
				"INSERT INTO action_tokens (tn_id, action_id, token, status, ack, created_at)
				VALUES (?, ?, ?, 'P', NULL, unixepoch())
				ON CONFLICT(action_id, tn_id) DO UPDATE SET ack = NULL, created_at = unixepoch()",
			)
			.bind(tn_id.0)
			.bind(action_id)
			.bind(token)
			.execute(db)
			.await
			.db()?;
		}
	}
	Ok(())
}

/// Delete related-action tokens orphaned by an `/api/inbox` bundle whose main token never
/// verified. Only acked rows are eligible: `ack` is cleared when the action itself is stored
/// (see `create_inbound`'s `None` arm). A bare row — never bundled, or bundled and since
/// processed — is the action's own token and is deleted with the action.
///
/// `ack IS NOT NULL` is a close proxy for "the primary never verified", not a proof of it:
/// `store_inbound_action` returns `Ok(false)` on a duplicate that is already active,
/// superseded or in an unexpected status, *before* reaching `create_inbound`, so those rows
/// keep their `ack` and are reaped here too. The cost is that a `get_related_tokens` re-bundle
/// past the cutoff comes back short — not a correctness problem, since the peer already holds
/// the action those tokens duplicate.
///
/// Deleted in batches — this runs on the single write connection, and the first sweep after
/// deployment can face an arbitrarily large backlog. Correctness is unaffected either way.
pub(crate) async fn cleanup_orphaned_tokens(db: &SqlitePool, before: Timestamp) -> ClResult<u64> {
	// `rowid IN (SELECT … LIMIT ?)`, not `DELETE … LIMIT`: the latter needs SQLite built with
	// SQLITE_ENABLE_UPDATE_DELETE_LIMIT. `idx_action_tokens_orphan` backs the subquery.
	const CLEANUP_BATCH: i64 = 500;

	let mut total = 0u64;
	loop {
		let res = sqlx::query(
			"DELETE FROM action_tokens WHERE rowid IN \
			 (SELECT rowid FROM action_tokens WHERE ack IS NOT NULL AND created_at < ? LIMIT ?)",
		)
		.bind(before.0)
		.bind(CLEANUP_BATCH)
		.execute(db)
		.await
		.db()?;
		let n = res.rows_affected();
		total += n;
		if n < CLEANUP_BATCH as u64 {
			return Ok(total);
		}
	}
}

/// Get related action tokens by APRV action_id
/// Returns (action_id, token) pairs for actions that have ack = aprv_action_id
pub(crate) async fn get_related_tokens(
	db: &SqlitePool,
	tn_id: TnId,
	aprv_action_id: &str,
) -> ClResult<Vec<(Box<str>, Box<str>)>> {
	// `ORDER BY rowid` is load-bearing, not decoration: `action_tokens` is an ordinary rowid
	// table, so this is the order `post_inbox` stored the bundle in. `process.rs`'s rule R2
	// requires the bridged primary token to be processed before the STAT that references it.
	let rows = sqlx::query(
		"SELECT action_id, token FROM action_tokens WHERE tn_id = ? AND ack = ? ORDER BY rowid",
	)
	.bind(tn_id.0)
	.bind(aprv_action_id)
	.fetch_all(db)
	.await
	.db()?;

	let mut result = Vec::with_capacity(rows.len());
	for row in rows {
		let action_id: String = row.try_get("action_id").db()?;
		let token: String = row.try_get("token").db()?;
		result.push((action_id.into_boxed_str(), token.into_boxed_str()));
	}

	Ok(result)
}

/// Get action data
pub(crate) async fn get_data(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
) -> ClResult<Option<ActionData>> {
	let res = sqlx::query(
		"SELECT subject, reactions, comments, comments_ts, stat_at FROM actions WHERE tn_id=? AND action_id=?",
	)
	.bind(tn_id.0)
	.bind(action_id)
	.fetch_optional(db)
	.await
	.db()?;

	match res {
		Some(row) => Ok(Some(ActionData {
			subject: row.try_get("subject").ok().flatten(),
			reactions: row.try_get::<Option<String>, _>("reactions").ok().flatten().map(Into::into),
			comments: row.try_get::<Option<i64>, _>("comments").ok().flatten(),
			comments_ts: row.try_get::<Option<i64>, _>("comments_ts").ok().flatten().map(Timestamp),
			stat_at: row.try_get::<Option<i64>, _>("stat_at").ok().flatten().map(Timestamp),
		})),
		None => Ok(None),
	}
}

/// Get action by key
pub(crate) async fn get_by_key(
	db: &SqlitePool,
	tn_id: TnId,
	action_key: &str,
) -> ClResult<Option<Action<Box<str>>>> {
	let res = sqlx::query("SELECT action_id, type, sub_type, issuer_tag, parent_id, root_id, audience, content, attachments, subject, created_at, expires_at, visibility, flags, x, hat_tag, via, channel
		FROM actions WHERE tn_id=? AND key=? AND coalesce(status, 'A') NOT IN ('D', 'X')
		ORDER BY a_id DESC LIMIT 1")
		.bind(tn_id.0)
		.bind(action_key)
		.fetch_optional(db).await;

	match res {
		Ok(Some(row)) => {
			let attachments_str: Option<Box<str>> = row.try_get("attachments").ok().flatten();
			let attachments = attachments_str.map(|s| parse_str_list(&s).to_vec());
			let visibility: Option<String> = row.try_get("visibility").ok().flatten();
			let visibility = db_visibility_to_action(visibility);

			Ok(Some(Action {
				action_id: row.try_get("action_id").db()?,
				typ: row.try_get("type").db()?,
				sub_typ: row.try_get("sub_type").ok().flatten(),
				issuer_tag: row.try_get("issuer_tag").db()?,
				parent_id: row.try_get("parent_id").ok().flatten(),
				root_id: row.try_get("root_id").ok().flatten(),
				audience_tag: row.try_get("audience").ok().flatten(),
				content: content_text(&row).db()?.map(Into::into),
				attachments,
				subject: row.try_get("subject").ok().flatten(),
				created_at: row.try_get("created_at").map(Timestamp).db()?,
				expires_at: row
					.try_get("expires_at")
					.ok()
					.and_then(|v: Option<i64>| v.map(Timestamp)),
				visibility,
				flags: row.try_get("flags").ok().flatten(),
				x: row
					.try_get::<Option<String>, _>("x")
					.ok()
					.flatten()
					.and_then(|s| serde_json::from_str(&s).ok()),
				hat_tag: row.try_get("hat_tag").ok().flatten(),
				via: row.try_get("via").ok().flatten(),
				channel: row.try_get("channel").ok().flatten(),
			}))
		}
		Ok(None) => Ok(None),
		Err(_) => Err(Error::DbError),
	}
}

/// Store action token
pub(crate) async fn store_token(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	token: &str,
) -> ClResult<()> {
	sqlx::query(
		"INSERT OR REPLACE INTO action_tokens (tn_id, action_id, token, status, created_at)
		VALUES (?, ?, ?, 'L', unixepoch())",
	)
	.bind(tn_id.0)
	.bind(action_id)
	.bind(token)
	.execute(db)
	.await
	.db()?;

	Ok(())
}

/// Set the sender-side terminal delivery error of an action (e.g. `"unsupported"`)
pub(crate) async fn set_delivery_error(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	error: &str,
) -> ClResult<()> {
	sqlx::query("UPDATE actions SET delivery_error=? WHERE tn_id=? AND action_id=?")
		.bind(error)
		.bind(tn_id.0)
		.bind(action_id)
		.execute(db)
		.await
		.db()?;

	Ok(())
}

/// Delete an action token (an edited / deleted MSG must not keep serving its original text)
pub(crate) async fn delete_token(db: &SqlitePool, tn_id: TnId, action_id: &str) -> ClResult<()> {
	sqlx::query("DELETE FROM action_tokens WHERE tn_id = ? AND action_id = ?")
		.bind(tn_id.0)
		.bind(action_id)
		.execute(db)
		.await
		.db()?;
	Ok(())
}

/// Get action token
pub(crate) async fn get_token(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
) -> ClResult<Option<Box<str>>> {
	let res = sqlx::query("SELECT token FROM action_tokens WHERE tn_id=? AND action_id=?")
		.bind(tn_id.0)
		.bind(action_id)
		.fetch_optional(db)
		.await;

	match res {
		Ok(Some(row)) => Ok(Some(row.try_get("token").db()?)),
		Ok(None) => Ok(None),
		Err(_) => Err(Error::DbError),
	}
}

/// Update action data
pub(crate) async fn update_data(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	opts: &UpdateActionDataOptions,
) -> ClResult<()> {
	// Build dynamic UPDATE query based on which fields are set
	let mut set_clauses = Vec::new();

	if !opts.subject.is_undefined() {
		set_clauses.push("subject = ?");
	}
	if !opts.reactions.is_undefined() {
		set_clauses.push("reactions = ?");
	}
	if !opts.comments.is_undefined() {
		set_clauses.push("comments = ?");
	}
	if !opts.comments_ts.is_undefined() {
		set_clauses.push("comments_ts = ?");
	}
	if !opts.reposts.is_undefined() {
		set_clauses.push("reposts = ?");
	}
	if !opts.status.is_undefined() {
		set_clauses.push("status = ?");
	}
	if !opts.visibility.is_undefined() {
		set_clauses.push("visibility = ?");
	}
	if !opts.x.is_undefined() {
		set_clauses.push("x = ?");
	}
	if !opts.content.is_undefined() {
		set_clauses.push("content = ?");
	}
	if !opts.attachments.is_undefined() {
		set_clauses.push("attachments = ?");
	}
	if !opts.flags.is_undefined() {
		set_clauses.push("flags = ?");
	}
	if !opts.sub_typ.is_undefined() {
		set_clauses.push("sub_type = ?");
	}
	if !opts.created_at.is_undefined() {
		set_clauses.push("created_at = ?");
	}
	if !opts.stat_at.is_undefined() {
		set_clauses.push("stat_at = ?");
	}
	if !opts.channel.is_undefined() {
		set_clauses.push("channel = ?");
	}

	if set_clauses.is_empty() {
		return Ok(()); // Nothing to update
	}

	// Support both action_id and @{a_id} format
	let where_clause = if action_id.starts_with('@') {
		"WHERE tn_id = ? AND a_id = ?"
	} else {
		"WHERE tn_id = ? AND action_id = ?"
	};
	let sql = format!("UPDATE actions SET {} {}", set_clauses.join(", "), where_clause);

	let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));

	// Bind values in the same order as set_clauses
	if !opts.subject.is_undefined() {
		let val: Option<&str> = match &opts.subject {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.reactions.is_undefined() {
		let val: Option<&str> = match &opts.reactions {
			Patch::Null => None,
			Patch::Value(v) => {
				if v.is_empty() {
					None
				} else {
					Some(v.as_str())
				}
			}
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.comments.is_undefined() {
		let val: Option<u32> = match &opts.comments {
			Patch::Null => None,
			Patch::Value(v) => Some(*v),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.comments_ts.is_undefined() {
		let val: Option<i64> = match &opts.comments_ts {
			Patch::Null => None,
			Patch::Value(ts) => Some(ts.0),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.reposts.is_undefined() {
		let val: Option<u32> = match &opts.reposts {
			Patch::Null => None,
			Patch::Value(v) => Some(*v),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.status.is_undefined() {
		let val: Option<String> = match &opts.status {
			Patch::Null => None,
			Patch::Value(c) => Some(c.to_string()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.visibility.is_undefined() {
		// 'D' (Direct) is the storage representation of None on the wire/Patch::Null.
		let val: String = match &opts.visibility {
			Patch::Null => "D".to_string(),
			Patch::Value(c) => c.to_string(),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.x.is_undefined() {
		let val: Option<String> = match &opts.x {
			Patch::Null => None,
			Patch::Value(v) => serde_json::to_string(v).ok(),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.content.is_undefined() {
		let val: Option<&str> = match &opts.content {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.attachments.is_undefined() {
		let val: Option<&str> = match &opts.attachments {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.flags.is_undefined() {
		let val: Option<&str> = match &opts.flags {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.sub_typ.is_undefined() {
		let val: Option<&str> = match &opts.sub_typ {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.created_at.is_undefined() {
		let val: Option<i64> = match &opts.created_at {
			Patch::Null => None,
			Patch::Value(ts) => Some(ts.0),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.stat_at.is_undefined() {
		let val: Option<i64> = match &opts.stat_at {
			Patch::Null => None,
			Patch::Value(ts) => Some(ts.0),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}
	if !opts.channel.is_undefined() {
		let val: Option<&str> = match &opts.channel {
			Patch::Null => None,
			Patch::Value(v) => Some(v.as_str()),
			Patch::Undefined => unreachable!(),
		};
		query = query.bind(val);
	}

	// Bind WHERE clause params
	query = query.bind(tn_id.0);
	if let Some(a_id_str) = action_id.strip_prefix('@') {
		let a_id: i64 = a_id_str.parse().map_err(|_| Error::NotFound)?;
		query = query.bind(a_id);
	} else {
		query = query.bind(action_id);
	}

	let mut tx = begin_write(db).await?;
	let res = query.execute(&mut *tx).await.db()?;

	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}

	// Draft content or sub-type rewrite: re-index the hashtags from the row as it now stands.
	if !opts.content.is_undefined() || !opts.sub_typ.is_undefined() {
		let mut q = sqlx::QueryBuilder::new(
			"SELECT a_id, type, sub_type, content FROM actions WHERE tn_id=",
		);
		q.push_bind(tn_id.0);
		if let Some(a_id_str) = action_id.strip_prefix('@') {
			let a_id: i64 = a_id_str.parse().map_err(|_| Error::NotFound)?;
			q.push(" AND a_id=").push_bind(a_id);
		} else {
			q.push(" AND action_id=").push_bind(action_id);
		}
		let row = q.build().fetch_one(&mut *tx).await.db()?;
		let a_id: i64 = row.try_get("a_id").db()?;
		let typ: String = row.try_get("type").db()?;
		let sub_type: Option<String> = row.try_get("sub_type").db()?;
		let content = content_text(&row).db()?;
		write_tags(&mut tx, tn_id, a_id, &typ, sub_type.as_deref(), content.as_deref()).await?;
	}
	tx.commit().await.db()?;

	Ok(())
}

/// Get a single action by action_id with issuer and audience profiles.
///
/// `hydrate_subject` controls whether a REPOST row embeds its referenced
/// `subject_action`. Top-level callers pass `true` for a single embedded level;
/// the internal recursive call passes `false`, capping hydration at exactly one
/// level. This bound is structural — it does NOT rely on create-time
/// canonicalization, so a non-conformant federated repost-of-a-repost (or even
/// a cyclic A→B→A pair) can never drive unbounded recursion / stack overflow.
pub(crate) async fn get(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	viewer_id_tag: Option<&str>,
	hydrate_subject: bool,
) -> ClResult<Option<ActionView>> {
	let viewer_tag = viewer_id_tag.map(|v| normalize_id_tag(v).into_owned());
	// Handle @{a_id} format for drafts/pending actions
	let row = if let Some(a_id_str) = action_id.strip_prefix('@') {
		let a_id: i64 = a_id_str.parse().map_err(|_| Error::NotFound)?;
		sqlx::query(concat!(
			"SELECT a.a_id, a.type, a.sub_type, a.action_id, a.parent_id, a.root_id, a.issuer_tag,
			pi.name as issuer_name, pi.profile_pic as issuer_profile_pic, pi.type as issuer_type,
			a.audience, pa.name as audience_name, pa.profile_pic as audience_profile_pic, pa.type as audience_type,
			a.subject, ps.id_tag as subject_id_tag, ps.name as subject_name, ps.profile_pic as subject_profile_pic, ps.type as subject_type,
			a.hat_tag, a.via, a.channel, ph.name as hat_name, ph.profile_pic as hat_profile_pic,
			a.content, a.created_at, a.received_at, a.expires_at,
			a.attachments, a.status, a.reactions, a.comments, a.comments_ts, a.reposts, a.visibility, a.flags, a.x, a.delivery_error, ",
			aud_cols!(),
			crate::reader_state::rs_cols!("rs"),
			"
			FROM actions a
			LEFT JOIN profiles pi ON pi.tn_id=a.tn_id AND pi.id_tag=a.issuer_tag
			LEFT JOIN profiles pa ON pa.tn_id=a.tn_id AND pa.id_tag=coalesce(a.audience, a.issuer_tag)
			LEFT JOIN profiles ps ON ps.tn_id=a.tn_id
				AND a.subject LIKE '@%'
				AND ps.id_tag = substr(a.subject, 2)
			LEFT JOIN profiles ph ON ph.tn_id=a.tn_id AND ph.id_tag=a.hat_tag
			LEFT JOIN reader_state rs ON rs.tn_id=a.tn_id AND rs.kind='A:'||a.type AND rs.ref=a.action_id
			",
			aud_join!(),
			"?
			WHERE a.tn_id=? AND a.a_id=? AND coalesce(a.status, 'A') NOT IN ('D', 'X')",
		))
		.bind(viewer_tag.as_deref())
		.bind(tn_id.0)
		.bind(a_id)
		.fetch_optional(db)
		.await
		.db()?
	} else {
		sqlx::query(concat!(
			"SELECT a.a_id, a.type, a.sub_type, a.action_id, a.parent_id, a.root_id, a.issuer_tag,
			pi.name as issuer_name, pi.profile_pic as issuer_profile_pic, pi.type as issuer_type,
			a.audience, pa.name as audience_name, pa.profile_pic as audience_profile_pic, pa.type as audience_type,
			a.subject, ps.id_tag as subject_id_tag, ps.name as subject_name, ps.profile_pic as subject_profile_pic, ps.type as subject_type,
			a.hat_tag, a.via, a.channel, ph.name as hat_name, ph.profile_pic as hat_profile_pic,
			a.content, a.created_at, a.received_at, a.expires_at,
			a.attachments, a.status, a.reactions, a.comments, a.comments_ts, a.reposts, a.visibility, a.flags, a.x, a.delivery_error, ",
			aud_cols!(),
			crate::reader_state::rs_cols!("rs"),
			"
			FROM actions a
			LEFT JOIN profiles pi ON pi.tn_id=a.tn_id AND pi.id_tag=a.issuer_tag
			LEFT JOIN profiles pa ON pa.tn_id=a.tn_id AND pa.id_tag=coalesce(a.audience, a.issuer_tag)
			LEFT JOIN profiles ps ON ps.tn_id=a.tn_id
				AND a.subject LIKE '@%'
				AND ps.id_tag = substr(a.subject, 2)
			LEFT JOIN profiles ph ON ph.tn_id=a.tn_id AND ph.id_tag=a.hat_tag
			LEFT JOIN reader_state rs ON rs.tn_id=a.tn_id AND rs.kind='A:'||a.type AND rs.ref=a.action_id
			",
			aud_join!(),
			"?
			WHERE a.tn_id=? AND a.action_id=? AND coalesce(a.status, 'A') NOT IN ('D', 'X')",
		))
		.bind(viewer_tag.as_deref())
		.bind(tn_id.0)
		.bind(action_id)
		.fetch_optional(db)
		.await
		.db()?
	};

	let Some(row) = row else {
		return Ok(None);
	};

	let issuer_tag = row.try_get::<Box<str>, _>("issuer_tag").db()?;
	let audience_tag = row.try_get::<Option<Box<str>>, _>("audience").db()?;

	// Parse attachments
	let attachments = row.try_get::<Option<Box<str>>, _>("attachments").db()?;
	let attachments = if let Some(attachments) = &attachments {
		let mut attachments = parse_str_list(attachments)
			.iter()
			.map(|a| AttachmentView { file_id: a.clone(), dim: None, local_variants: None })
			.collect::<Vec<_>>();
		for a in &mut attachments {
			// Query file dimensions
			let query_result = if let Some(f_id_str) = a.file_id.strip_prefix('@') {
				if let Ok(f_id) = f_id_str.parse::<i64>() {
					sqlx::query(concat!(
						"SELECT x->>'dim' as dim FROM files o WHERE o.tn_id=? AND o.f_id=",
						canon_f_id!("o.tn_id")
					))
					.bind(tn_id.0)
					.bind(f_id)
					.fetch_one(db)
					.await
				} else {
					Err(sqlx::Error::RowNotFound)
				}
			} else {
				sqlx::query("SELECT x->>'dim' as dim FROM files WHERE tn_id=? AND file_id=?")
					.bind(tn_id.0)
					.bind(&a.file_id)
					.fetch_one(db)
					.await
			};

			if let Ok(file_res) = query_result.inspect_err(inspect)
				&& let Ok(Some(dim_str)) = file_res.try_get::<Option<&str>, _>("dim")
				&& !dim_str.is_empty()
			{
				a.dim = serde_json::from_str(dim_str)?;
			}

			// Query local variants
			let variants = if let Some(f_id_str) = a.file_id.strip_prefix('@') {
				// Query by f_id for placeholder IDs
				if let Ok(f_id) = f_id_str.parse::<i64>() {
					crate::file::list_available_variants_by_fid(db, tn_id, f_id).await.ok()
				} else {
					None
				}
			} else {
				// Query by file_id for real IDs
				crate::file::list_available_variants(db, tn_id, &a.file_id).await.ok()
			};
			if let Some(variants) = variants
				&& !variants.is_empty()
			{
				a.local_variants = Some(variants);
			}
		}
		Some(attachments)
	} else {
		None
	};

	// Build stat: reactions, comment count, last-comment time (`comments_ts` epoch, served ISO),
	// reposts.
	let reactions: Option<String> = row.try_get("reactions").ok().flatten();
	let comment_count: i64 = row.try_get("comments").unwrap_or(0);
	let last_comment_at: Option<i64> = row.try_get("comments_ts").ok().flatten();
	let reposts: i64 = row.try_get("reposts").unwrap_or(0);
	let mut stat_obj = serde_json::json!({});
	if comment_count > 0 {
		stat_obj["commentCount"] = serde_json::Value::from(comment_count);
	}
	if let Some(ts) = last_comment_at {
		stat_obj["lastCommentAt"] = serde_json::Value::String(Timestamp(ts).to_iso_string());
	}
	if let Some(reactions) = reactions {
		stat_obj["reactions"] = serde_json::Value::String(reactions);
	}
	if reposts > 0 {
		stat_obj["reposts"] = serde_json::Value::from(reposts);
	}
	// Per-user stat, only when a viewer is supplied. Mirrors the list path's
	// own_reaction (lines 341-360) and ownRepostIds (lines 468-505) so an
	// embedded subject_action carries the viewer's reaction/repost state.
	if let Some(viewer) = viewer_id_tag {
		// 'X' is not excluded on purpose: a REACT is never rejected.
		let own_reaction: Option<String> = sqlx::query_scalar(
			"SELECT sub_type FROM actions
			WHERE tn_id=? AND subject=? AND issuer_tag=? AND type='REACT'
				AND sub_type!='DEL' AND coalesce(status, 'A') NOT IN ('D') LIMIT 1",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(viewer)
		.fetch_optional(db)
		.await
		.ok()
		.flatten();
		if let Some(own_reaction) = own_reaction {
			stat_obj["ownReaction"] = serde_json::Value::String(own_reaction);
		}
		// Viewer's active reposts of this action, keyed by target audience.
		// Shares fetch_own_repost_ids with list() so the filter can't drift.
		let own_reposts =
			fetch_own_repost_ids(db, tn_id, &[action_id], viewer).await.unwrap_or_default();
		if let Some(map) = own_reposts.get(action_id)
			&& !map.is_empty()
		{
			stat_obj["ownRepostIds"] = serde_json::Value::Object(map.clone());
		}
	}
	let stat = Some(stat_obj);

	let visibility: Option<String> = row.try_get("visibility").ok().flatten();
	let visibility = db_visibility_to_action(visibility);

	// action_id might be NULL for draft/pending actions - use @{a_id} placeholder
	let result_action_id: Box<str> =
		row.try_get::<Option<String>, _>("action_id").db()?.map_or_else(
			|| {
				let a_id: i64 = row.try_get("a_id").unwrap_or(0);
				format!("@{}", a_id).into_boxed_str()
			},
			String::into_boxed_str,
		);

	let mut action = ActionView {
		action_id: result_action_id,
		typ: row.try_get::<Box<str>, _>("type").db()?,
		sub_typ: row.try_get::<Option<Box<str>>, _>("sub_type").db()?,
		parent_id: row.try_get::<Option<Box<str>>, _>("parent_id").db()?,
		root_id: row.try_get::<Option<Box<str>>, _>("root_id").db()?,
		issuer: ProfileRef {
			id_tag: issuer_tag,
			name: row
				.try_get::<Option<Box<str>>, _>("issuer_name")
				.db()?
				.unwrap_or_else(|| "Unknown".into()),
			typ: match row.try_get::<Option<&str>, _>("issuer_type").db()? {
				Some("C") => ProfileType::Community,
				_ => ProfileType::Person,
			},
			profile_pic: row.try_get::<Option<Box<str>>, _>("issuer_profile_pic").db()?,
		},
		audience: if let Some(audience_tag) = audience_tag {
			Some(ProfileRef {
				id_tag: audience_tag,
				name: row
					.try_get::<Option<Box<str>>, _>("audience_name")
					.db()?
					.unwrap_or_else(|| "Unknown".into()),
				typ: match row.try_get::<Option<&str>, _>("audience_type").db()? {
					Some("C") => ProfileType::Community,
					_ => ProfileType::Person,
				},
				profile_pic: row.try_get::<Option<Box<str>>, _>("audience_profile_pic").db()?,
			})
		} else {
			None
		},
		subject: row.try_get("subject").db()?,
		subject_profile: match row.try_get::<Option<Box<str>>, _>("subject_id_tag").db()? {
			Some(id_tag) => Some(ProfileRef {
				id_tag,
				name: row
					.try_get::<Option<Box<str>>, _>("subject_name")
					.db()?
					.unwrap_or_else(|| "Unknown".into()),
				typ: match row.try_get::<Option<&str>, _>("subject_type").db()? {
					Some("C") => ProfileType::Community,
					_ => ProfileType::Person,
				},
				profile_pic: row.try_get::<Option<Box<str>>, _>("subject_profile_pic").db()?,
			}),
			None => None,
		},
		// Hydrated below for REPOST rows (see post-construction embed).
		hat: hat_info(&row)?,
		via: row.try_get("via").ok().flatten(),
		channel: row.try_get("channel").ok().flatten(),
		subject_action: None,
		content: content_text(&row).db()?.and_then(|s| serde_json::from_str(&s).ok()),
		attachments,
		created_at: row.try_get("created_at").map(ApiTime).db()?,
		received_at: row.try_get::<Option<i64>, _>("received_at").ok().flatten().map(ApiTime),
		expires_at: row.try_get("expires_at").map(|ts: Option<i64>| ts.map(ApiTime)).db()?,
		status: row.try_get("status").db()?,
		stat,
		visibility,
		flags: row.try_get("flags").db()?,
		reader_state: crate::reader_state::parse_row(&row, "rs").db()?,
		user_data: user_data_from_row(&row).db()?,
		x: row
			.try_get::<Option<String>, _>("x")
			.db()?
			.and_then(|s| serde_json::from_str(&s).ok()),
		token: None,
		delivery_error: row.try_get("delivery_error").ok().flatten(),
	};

	// Embed the shared original for REPOST rows so a single-action fetch (e.g. a
	// repost permalink) renders without a second round trip — mirrors list().
	// The inner call passes hydrate_subject=false, so the embedded subject never
	// re-hydrates *its* subject: hydration is capped at one level structurally,
	// independent of whether the stored data was canonicalized.
	if hydrate_subject
		&& action.typ.as_ref() == "REPOST"
		&& let Some(subject_id) = action.subject.clone()
		&& !subject_id.starts_with('@')
		&& let Ok(Some(sub)) = Box::pin(get(db, tn_id, &subject_id, viewer_id_tag, false)).await
	{
		action.subject_action = Some(Box::new(sub));
	}

	Ok(Some(action))
}

/// Soft-delete the live actions holding `key` (except `keep`, the superseding draft), and their
/// managed attachment entries with them.
async fn supersede_by_key(
	tx: &mut sqlx::SqliteConnection,
	tn_id: TnId,
	key: &str,
	keep: Option<u64>,
) -> ClResult<()> {
	let keep = keep.map(u64::cast_signed);
	let old: Vec<Box<str>> = sqlx::query_scalar(
		"SELECT action_id FROM actions WHERE tn_id=? AND key=? AND a_id IS NOT ? \
		 AND coalesce(status, 'A')!='D' AND action_id IS NOT NULL",
	)
	.bind(tn_id.0)
	.bind(key)
	.bind(keep)
	.fetch_all(&mut *tx)
	.await
	.db()?;
	for action_id in &old {
		crate::file::delete_action_entries(tx, tn_id, action_id).await?;
	}
	sqlx::query(
		"UPDATE actions SET status='D' WHERE tn_id=? AND key=? AND a_id IS NOT ? \
		 AND coalesce(status, 'A')!='D'",
	)
	.bind(tn_id.0)
	.bind(key)
	.bind(keep)
	.execute(&mut *tx)
	.await
	.db()?;
	Ok(())
}

/// Delete action (soft delete for published, hard delete for drafts). A published action's
/// managed attachment entries go in the same transaction (drafts never have any), as do the
/// owner's `action_user_data` row (star) and its `action_tags`. A draft's hard delete
/// leaves both to the `trg_actions_hard_delete` trigger.
pub(crate) async fn delete(db: &SqlitePool, tn_id: TnId, action_id: &str) -> ClResult<()> {
	let mut tx = begin_write(db).await?;
	if let Some(a_id_str) = action_id.strip_prefix('@') {
		// Draft action: hard delete by a_id, only if status='R'
		let a_id: i64 = a_id_str.parse().map_err(|_| Error::NotFound)?;
		sqlx::query("DELETE FROM actions WHERE tn_id=? AND a_id=? AND status='R'")
			.bind(tn_id.0)
			.bind(a_id)
			.execute(&mut *tx)
			.await
			.db()?;
	} else {
		// Published action: soft delete by marking status as 'D', and drop it from the
		// hashtag index (the guard hides it already; housekeeping).
		crate::file::delete_action_entries(&mut tx, tn_id, action_id).await?;
		sqlx::query(
			"DELETE FROM action_tags WHERE tn_id=? \
			 AND a_id IN (SELECT a_id FROM actions WHERE tn_id=? AND action_id=?)",
		)
		.bind(tn_id.0)
		.bind(tn_id.0)
		.bind(action_id)
		.execute(&mut *tx)
		.await
		.db()?;
		sqlx::query("UPDATE actions SET status = 'D' WHERE tn_id = ? AND action_id = ?")
			.bind(tn_id.0)
			.bind(action_id)
			.execute(&mut *tx)
			.await
			.db()?;
		sqlx::query("DELETE FROM action_user_data WHERE tn_id = ? AND action_id = ?")
			.bind(tn_id.0)
			.bind(action_id)
			.execute(&mut *tx)
			.await
			.db()?;
	}
	tx.commit().await.db()?;

	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	use cloudillo_types::meta_adapter::ActionCountGroupBy;
	use sqlx::sqlite;

	/// The predicate is spliced into a bigger expression by both
	/// `push_visibility_guard` and `crate::search`, so its parenthesisation has
	/// to be self-contained: balanced, and one boolean expression rather than a
	/// bare OR-chain that would bind loosely against a surrounding `AND`.
	fn predicate_sql(alias: &'static str, viewer: Option<&str>) -> String {
		let mut q = sqlx::QueryBuilder::<sqlx::Sqlite>::new("");
		let viewer = viewer.map(|v| (v, ProfileRelation::default()));
		push_action_visibility_predicate(&mut q, alias, viewer);
		q.into_sql().as_str().to_owned()
	}

	fn is_balanced(sql: &str) -> bool {
		let mut depth = 0i32;
		for c in sql.chars() {
			match c {
				'(' => depth += 1,
				')' => depth -= 1,
				_ => {}
			}
			if depth < 0 {
				return false;
			}
		}
		depth == 0
	}

	#[test]
	fn the_visibility_predicate_is_one_balanced_expression() {
		for viewer in [None, Some("bob.example")] {
			let sql = predicate_sql("a", viewer);
			assert!(sql.starts_with('('), "must open its own group: {sql}");
			assert!(sql.ends_with(')'), "must close its own group: {sql}");
			assert!(is_balanced(&sql), "unbalanced parentheses: {sql}");
		}
	}

	#[test]
	fn the_predicate_follows_its_alias_and_binds_the_viewer() {
		let sql = predicate_sql("d", Some("bob.example"));
		assert!(sql.contains("d.issuer_tag"), "{sql}");
		assert!(!sql.contains("a.issuer_tag"), "the alias must not be hard-coded: {sql}");
		// The reader's relation is bound, never looked up per row on the issuer. (The
		// listed-group discovery arm reads the *viewer's* profile by a bound tag.)
		assert_eq!(sql.matches("profiles").count(), 1, "{sql}");
		let lookups: Vec<_> = sql.match_indices("p.id_tag = ").collect();
		assert_eq!(lookups.len(), 1, "{sql}");
		assert!(sql[lookups[0].0..].starts_with("p.id_tag = ?"), "{sql}");
		// Viewer values are bound, never interpolated.
		assert!(!sql.contains("bob.example"), "{sql}");
	}

	// Single-connection write pool over a temp DB file, mirroring
	// `MetaAdapterSqlite::new` (WAL, one write connection). Same pattern as the
	// file.rs test harness.
	async fn test_pool(dir: &std::path::Path) -> SqlitePool {
		let opts = sqlite::SqliteConnectOptions::new()
			.filename(dir.join("meta.db"))
			.create_if_missing(true)
			.journal_mode(sqlite::SqliteJournalMode::Wal);
		let db = sqlite::SqlitePoolOptions::new()
			.max_connections(1)
			.connect_with(opts)
			.await
			.expect("connect test pool");
		crate::schema::init_db(&db).await.expect("init schema");
		db
	}

	// Insert one finalized (status 'A') action row directly. Bypasses create()
	// so tests can mint many distinct rows for one subject without the
	// pending→finalize dance.
	async fn insert_action(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		typ: &str,
		sub_type: &str,
		subject: &str,
	) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, issuer_tag, subject, status, visibility, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 'A', 'P', unixepoch())",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(typ)
		.bind(sub_type)
		.bind("alice.example")
		.bind(subject)
		.execute(db)
		.await
		.expect("insert action");
	}

	// Build a public REPOST Action for the keyed-create tests. Empty `sub_type`
	// → None (a normal repost); "DEL" → the un-repost marker.
	fn repost_action<'a>(
		action_id: &'a str,
		sub_type: &'a str,
		subject: &'a str,
		issuer: &'a str,
		audience: &'a str,
	) -> Action<&'a str> {
		Action {
			action_id,
			typ: "REPOST",
			sub_typ: if sub_type.is_empty() { None } else { Some(sub_type) },
			issuer_tag: issuer,
			audience_tag: Some(audience),
			subject: Some(subject),
			visibility: Some('P'),
			..Default::default()
		}
	}

	// Drive the real keyed create() path for an inbound action so the key-based
	// supersede SQL actually runs (insert_action writes rows directly and bypasses
	// it). A non-empty action_id marks the action inbound — the branch that
	// supersedes prior rows sharing the same key, exactly the mechanism that turns
	// a REPOST:DEL into a real deletion and dedups repeated reposts. The supersede
	// key is derived from the action itself ({type}:{subject}:{issuer}:{audience}).
	async fn create_keyed(db: &SqlitePool, tn_id: TnId, action: &Action<&str>) {
		let key = format!(
			"{}:{}:{}:{}",
			action.typ,
			action.subject.unwrap_or_default(),
			action.issuer_tag,
			action.audience_tag.unwrap_or_default(),
		);
		create(db, tn_id, action, Some(&key)).await.expect("create keyed action");
	}

	// H1 regression: count() must report the true total, not the LIMIT-20
	// saturated value the old `list_actions().len()` path returned (21).
	#[tokio::test]
	async fn count_reposts_does_not_saturate_at_limit() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let subject = "a1~the-shared-post";

		for i in 0..25 {
			insert_action(&db, tn_id, &format!("a1~repost-{i}"), "REPOST", "", subject).await;
		}

		let opts = ListActionOptions {
			typ: Some(vec!["REPOST".into()]),
			subject: Some(vec![subject.to_string()]),
			..Default::default()
		};

		// count() sees all 25 active reposts.
		let n = count(&db, tn_id, &opts).await.expect("count");
		assert_eq!(n, 25, "count() must report the true repost total");

		// The old buggy path (list + len) saturates at limit+1 = 21.
		let listed = list(&db, tn_id, &opts).await.expect("list");
		assert_eq!(listed.len(), 21, "list() is capped at LIMIT+1, proving why count() is needed");
	}

	// H1 regression (real keyed flow): a REPOST:DEL un-repost with the same
	// {subject,issuer,audience} key as the original REPOST must supersede it
	// (status→'D'), dropping the live repost count to 0. The previous version of
	// this test inserted a standalone DEL row and asserted the live total stayed
	// 3 — it enshrined the bug (REPOST had key_pattern: None, so :DEL never
	// superseded anything). With REPOST now keyed, the un-repost actually deletes.
	#[tokio::test]
	async fn count_reposts_keyed_del_supersedes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let subject = "a1~the-shared-post";
		let issuer = "bob.example";
		let audience = "bob.example"; // boost to own wall

		let opts = ListActionOptions {
			typ: Some(vec!["REPOST".into()]),
			subject: Some(vec![subject.to_string()]),
			..Default::default()
		};

		// A single keyed repost.
		create_keyed(&db, tn_id, &repost_action("a1~repost-1", "", subject, issuer, audience))
			.await;
		assert_eq!(count(&db, tn_id, &opts).await.expect("count"), 1, "one live repost");

		// The un-repost: same {subject,issuer,audience} ⇒ same key ⇒ supersedes the
		// original. The DEL marker row is grouped separately and excluded by the
		// caller-side filter, so the live total returns to 0.
		create_keyed(&db, tn_id, &repost_action("a1~unrepost-1", "DEL", subject, issuer, audience))
			.await;

		let grouped = count_grouped(&db, tn_id, &opts, ActionCountGroupBy::SubType)
			.await
			.expect("count_grouped");
		let live: i64 = grouped
			.iter()
			.filter(|(g, _)| g.as_deref() != Some("DEL"))
			.map(|(_, c)| *c)
			.sum();
		assert_eq!(live, 0, "un-repost must supersede the original; live count back to 0");
	}

	// H2 regression: two keyed reposts of the same {subject,issuer,audience}
	// collapse to a single live row (the prior is superseded to status='D'), so a
	// peer cannot inflate the count by re-delivering the same repost.
	#[tokio::test]
	async fn count_reposts_keyed_dedup() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let subject = "a1~the-shared-post";
		let issuer = "bob.example";
		let audience = "community.example"; // wall-repost to a community

		create_keyed(&db, tn_id, &repost_action("a1~repost-1", "", subject, issuer, audience))
			.await;
		create_keyed(&db, tn_id, &repost_action("a1~repost-2", "", subject, issuer, audience))
			.await;

		let opts = ListActionOptions {
			typ: Some(vec!["REPOST".into()]),
			subject: Some(vec![subject.to_string()]),
			..Default::default()
		};
		assert_eq!(
			count(&db, tn_id, &opts).await.expect("count"),
			1,
			"duplicate reposts of the same target collapse to one live row"
		);
	}

	// Fan-out regression: relationship recipient queries filter on
	// status='A' + exclude_sub_typ=['DEL']. A severed FLLW (the only remaining
	// row is the FLLW:DEL tombstone, which rests at status 'A') must NOT be
	// returned; the active join (sub_type NULL) must be. Guards the ex-member
	// fan-out bug — see crates/cloudillo-action/src/{post_store,fanout,task}.rs.
	#[tokio::test]
	async fn list_excludes_del_subtype_tombstones() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		// Active follow from alice: sub_type NULL.
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, issuer_tag, status, visibility, created_at)
			VALUES (?, 'a1~fllw-alice', 'FLLW', NULL, 'alice.example', 'A', 'P', unixepoch())",
		)
		.bind(tn_id.0)
		.execute(&db)
		.await
		.expect("insert active fllw");

		// Severed follow from bob: the only remaining FLLW row is the DEL
		// tombstone, resting at status 'A'.
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, issuer_tag, status, visibility, created_at)
			VALUES (?, 'a1~fllw-bob-del', 'FLLW', 'DEL', 'bob.example', 'A', 'P', unixepoch())",
		)
		.bind(tn_id.0)
		.execute(&db)
		.await
		.expect("insert fllw del");

		let opts = ListActionOptions {
			typ: Some(vec!["FLLW".into()]),
			status: Some(vec!["A".into()]),
			exclude_sub_typ: Some(Box::from([Box::from("DEL")])),
			..Default::default()
		};

		let listed = list(&db, tn_id, &opts).await.expect("list");
		let issuers: Vec<&str> = listed.iter().map(|a| a.issuer.id_tag.as_ref()).collect();
		assert_eq!(
			issuers,
			vec!["alice.example"],
			"only the active follow survives the DEL filter"
		);
	}

	// Store a POST through the real create() path (which writes `action_tags`), then
	// mark it active. `content` is the raw text; it is stored JSON-encoded.
	async fn create_post(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		sub_type: Option<&str>,
		visibility: Option<char>,
		text: &str,
	) {
		let content = serde_json::to_string(text).expect("encode content");
		let action = Action {
			action_id,
			typ: "POST",
			sub_typ: sub_type,
			issuer_tag: VIS_ISSUER,
			content: Some(content.as_str()),
			visibility,
			..Default::default()
		};
		create(db, tn_id, &action, None).await.expect("create post");
		sqlx::query("UPDATE actions SET status='A' WHERE tn_id=? AND action_id=?")
			.bind(tn_id.0)
			.bind(action_id)
			.execute(db)
			.await
			.expect("activate post");
	}

	fn post_ids(listed: &[ActionView]) -> Vec<String> {
		let mut ids: Vec<String> = listed.iter().map(|a| a.action_id.to_string()).collect();
		ids.sort();
		ids
	}

	#[tokio::test]
	async fn list_filters_by_sub_type_with_none_token() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~text", None, Some('P'), "plain").await;
		create_post(&db, tn_id, "a1~img", Some("IMG"), Some('P'), "pic").await;
		create_post(&db, tn_id, "a1~vid", Some("VIDEO"), Some('P'), "clip").await;

		let opts = |sub: &[&str]| ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			sub_typ: Some(sub.iter().map(ToString::to_string).collect()),
			..Default::default()
		};
		let listed = list(&db, tn_id, &opts(&["none"])).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~text"], "`none` matches sub_type IS NULL");
		let listed = list(&db, tn_id, &opts(&["none", "IMG"])).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~img", "a1~text"], "tokens are OR-ed");
	}

	#[tokio::test]
	async fn list_starred_filter_and_user_data() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		own_tenant(&db, tn_id).await;
		create_post(&db, tn_id, "a1~one", None, Some('P'), "one").await;
		// Starred before the copy exists: the star waits for it.
		crate::action_user_data::update(&db, tn_id, "a1~two", Patch::Value(true))
			.await
			.expect("star");
		create_post(&db, tn_id, "a1~two", None, Some('P'), "two").await;

		let opts = |starred: Option<bool>| ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			viewer_id_tag: Some(VIS_VIEWER.into()),
			starred,
			..Default::default()
		};
		let listed = list(&db, tn_id, &opts(Some(true))).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~two"]);
		assert_eq!(count(&db, tn_id, &opts(Some(true))).await.expect("count"), 1);

		let listed = list(&db, tn_id, &opts(None)).await.expect("list");
		for a in &listed {
			let starred = a.user_data.as_ref().expect("owner → userData").starred;
			assert_eq!(starred, &*a.action_id == "a1~two", "{}", a.action_id);
		}

		// Stars are the owner's: another viewer sees no userData and no starred rows.
		let mut other = opts(Some(true));
		other.viewer_id_tag = Some("someone.else".into());
		assert!(list(&db, tn_id, &other).await.expect("list").is_empty());
		assert_eq!(count(&db, tn_id, &other).await.expect("count"), 0);
		other.starred = None;
		assert!(
			list(&db, tn_id, &other)
				.await
				.expect("list")
				.iter()
				.all(|a| a.user_data.is_none())
		);
		let got = get(&db, tn_id, "a1~two", Some("someone.else"), false).await.expect("get");
		assert!(got.expect("row").user_data.is_none());
		let got = get(&db, tn_id, "a1~two", Some(VIS_VIEWER), false).await.expect("get");
		assert!(got.expect("row").user_data.expect("owner").starred);

		let listed = list(&db, tn_id, &opts(Some(false))).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~one"]);
		assert_eq!(count(&db, tn_id, &opts(Some(false))).await.expect("count"), 1);

		// No viewer: `starred=false` is no filter at all.
		let mut anon = opts(Some(false));
		anon.viewer_id_tag = None;
		let listed = list(&db, tn_id, &anon).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~one", "a1~two"]);
	}

	/// Make [`VIS_VIEWER`] the owner of `tn_id`, so it sees the tenant's stars.
	async fn own_tenant(db: &SqlitePool, tn_id: TnId) {
		sqlx::query("INSERT INTO tenants (tn_id, id_tag, type) VALUES (?, ?, 'P')")
			.bind(tn_id.0)
			.bind(VIS_VIEWER)
			.execute(db)
			.await
			.expect("tenant");
	}

	#[tokio::test]
	async fn list_tag_filter_is_exact() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~design", None, Some('P'), "about #design").await;
		create_post(&db, tn_id, "a1~des", None, Some('P'), "about #des stuff").await;

		let opts = |tag: &str| ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			tag: Some(tag.into()),
			..Default::default()
		};
		let listed = list(&db, tn_id, &opts("des")).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~des"], "#des must not match #design");
		let listed = list(&db, tn_id, &opts("Design")).await.expect("list");
		assert!(listed.is_empty(), "tag match is case-sensitive");
	}

	#[tokio::test]
	async fn post_tags_are_guarded_and_kept_out_of_file_tags() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~pub", None, Some('P'), "#open #shared").await;
		create_post(&db, tn_id, "a1~direct", None, None, "#secret #shared").await;

		let tags = |v: &[crate::TagInfo]| -> Vec<(String, Option<u32>)> {
			v.iter().map(|t| (t.tag.clone(), t.count)).collect()
		};

		// Guest: only the public post's tags, counted over visible posts only.
		let guest = vis_count_opts(Patch::Null);
		let got = crate::tag::list_posts(&db, tn_id, None, true, None, &guest)
			.await
			.expect("tags");
		assert_eq!(tags(&got), vec![("open".into(), Some(1)), ("shared".into(), Some(1))]);
		let got = crate::tag::list_posts(&db, tn_id, Some("se"), false, None, &guest)
			.await
			.expect("tags");
		assert!(got.is_empty(), "prefix autocomplete must not reveal #secret");

		// Unguarded (tenant): both posts.
		let owner = vis_count_opts(Patch::Undefined);
		let got = crate::tag::list_posts(&db, tn_id, None, true, None, &owner)
			.await
			.expect("tags");
		assert_eq!(
			tags(&got),
			vec![("shared".into(), Some(2)), ("open".into(), Some(1)), ("secret".into(), Some(1))]
		);

		// The default (files) source never sees post hashtags.
		for with_counts in [true, false] {
			let got = crate::tag::list(&db, tn_id, None, with_counts, None).await.expect("tags");
			assert!(got.is_empty(), "file tags leaked post tags: {got:?}");
		}
	}

	// Store a draft-stage row (no action_id) through create(); `status` is 'P' as create()
	// leaves it, or 'R' for a draft. Returns its a_id.
	async fn create_unpublished(
		db: &SqlitePool,
		tn_id: TnId,
		typ: &str,
		text: &str,
		status: &str,
	) -> i64 {
		let content = serde_json::to_string(text).expect("encode content");
		let action = Action {
			action_id: "",
			typ,
			issuer_tag: VIS_ISSUER,
			content: Some(content.as_str()),
			visibility: Some('P'),
			..Default::default()
		};
		let ActionId::AId(a_id) = create(db, tn_id, &action, None).await.expect("create") else {
			panic!("expected an a_id");
		};
		let a_id = a_id.cast_signed();
		sqlx::query("UPDATE actions SET status=? WHERE tn_id=? AND a_id=?")
			.bind(status)
			.bind(tn_id.0)
			.bind(a_id)
			.execute(db)
			.await
			.expect("set status");
		a_id
	}

	async fn tags_of(db: &SqlitePool, a_id: i64) -> Vec<String> {
		sqlx::query_scalar("SELECT tag FROM action_tags WHERE a_id=? ORDER BY tag")
			.bind(a_id)
			.fetch_all(db)
			.await
			.expect("tags")
	}

	#[test]
	fn hashtag_extraction_parity_and_caps() {
		assert_eq!(extract_hashtags("\"#हिंदी\"", None), vec!["हिंदी"], "combining marks stay");
		assert_eq!(extract_hashtags("\"#cafe\u{301}\"", None), vec!["cafe\u{301}"], "decomposed");
		assert_eq!(extract_hashtags("\"#a-b\"", None), vec!["a"]);

		let many = (0..40).map(|i| format!("#t{i}")).collect::<Vec<_>>().join(" ");
		let got = extract_hashtags(&serde_json::to_string(&many).expect("json"), None);
		assert_eq!(got.len(), MAX_POST_TAGS);
		assert_eq!(got.first().map(String::as_str), Some("t0"));

		let long = format!("#{} #ok", "x".repeat(MAX_TAG_LEN + 1));
		let got = extract_hashtags(&serde_json::to_string(&long).expect("json"), None);
		assert_eq!(got, vec!["ok"], "an over-long tag is dropped");
		let edge = format!("#{}", "y".repeat(MAX_TAG_LEN));
		assert_eq!(extract_hashtags(&serde_json::to_string(&edge).expect("json"), None).len(), 1);
	}

	#[tokio::test]
	async fn repost_hashtags_are_indexed() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let a_id = create_unpublished(&db, TnId(1), "REPOST", "look #x", "A").await;
		assert_eq!(tags_of(&db, a_id).await, vec!["x"]);
		let a_id = create_unpublished(&db, TnId(1), "CMNT", "no #y", "A").await;
		assert!(tags_of(&db, a_id).await.is_empty(), "only POST/REPOST are indexed");
	}

	#[tokio::test]
	async fn update_data_reindexes_on_content_and_sub_type() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let a_id = create_unpublished(&db, tn_id, "POST", "#old", "R").await;
		let id = format!("@{a_id}");

		let opts = UpdateActionDataOptions {
			content: Patch::Value(serde_json::to_string("#new #two").expect("json")),
			..Default::default()
		};
		update_data(&db, tn_id, &id, &opts).await.expect("update content");
		assert_eq!(tags_of(&db, a_id).await, vec!["new", "two"]);

		// LDOC reads `text` from an object: a sub_type-only patch must re-index.
		sqlx::query("UPDATE actions SET content=? WHERE a_id=?")
			.bind(r##"{"text":"#ldoc"}"##)
			.bind(a_id)
			.execute(&db)
			.await
			.expect("raw content");
		let opts =
			UpdateActionDataOptions { sub_typ: Patch::Value("LDOC".into()), ..Default::default() };
		update_data(&db, tn_id, &id, &opts).await.expect("update sub_type");
		assert_eq!(tags_of(&db, a_id).await, vec!["ldoc"]);
	}

	#[tokio::test]
	async fn count_matches_list_for_sub_type_and_tag() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~text", None, Some('P'), "#a").await;
		create_post(&db, tn_id, "a1~img", Some("IMG"), Some('P'), "#a #b").await;
		create_post(&db, tn_id, "a1~vid", Some("VIDEO"), Some('P'), "#b").await;

		let base = || ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			..Default::default()
		};
		let cases = [
			ListActionOptions { sub_typ: Some(vec!["none".into()]), ..base() },
			ListActionOptions { tag: Some("b".into()), ..base() },
			ListActionOptions {
				sub_typ: Some(vec!["none".into(), "IMG".into()]),
				tag: Some("a".into()),
				..base()
			},
		];
		for opts in &cases {
			let n = list(&db, tn_id, opts).await.expect("list").len();
			assert_eq!(
				count(&db, tn_id, opts).await.expect("count"),
				i64::try_from(n).unwrap_or(-1)
			);
		}
	}

	#[tokio::test]
	async fn draft_hard_delete_drops_tags_and_stars() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let a_id = create_unpublished(&db, tn_id, "POST", "#gone", "R").await;
		let id = format!("@{a_id}");
		crate::action_user_data::update(&db, tn_id, &id, Patch::Value(true))
			.await
			.expect("star");

		delete(&db, tn_id, &id).await.expect("delete draft");
		assert!(tags_of(&db, a_id).await.is_empty(), "trigger drops the draft's tags");
		let stars: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM action_user_data")
			.fetch_one(&db)
			.await
			.expect("count");
		assert_eq!(stars, 0, "trigger drops the draft's stars");
	}

	#[tokio::test]
	async fn soft_delete_drops_tags() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		create_post(&db, TnId(1), "a1~p", None, Some('P'), "#bye").await;
		delete(&db, TnId(1), "a1~p").await.expect("delete");
		let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM action_tags")
			.fetch_one(&db)
			.await
			.expect("count");
		assert_eq!(n, 0);
	}

	#[tokio::test]
	async fn finalize_keeps_draft_star() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		own_tenant(&db, tn_id).await;
		let a_id = create_unpublished(&db, tn_id, "POST", "star me", "P").await;
		crate::action_user_data::update(&db, tn_id, &format!("@{a_id}"), Patch::Value(true))
			.await
			.expect("star draft");

		finalize(&db, tn_id, a_id.cast_unsigned(), "a1~pub", FinalizeActionOptions::default())
			.await
			.expect("finalize");

		let opts = ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			viewer_id_tag: Some(VIS_VIEWER.into()),
			starred: Some(true),
			..Default::default()
		};
		let listed = list(&db, tn_id, &opts).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~pub"], "the star follows the published id");

		// The `@<a_id>` of a published row is no longer starrable (reads still answer).
		let err = crate::action_user_data::update(&db, tn_id, &format!("@{a_id}"), Patch::Null)
			.await
			.expect_err("published @a_id");
		assert!(matches!(err, Error::NotFound), "{err:?}");
		let err =
			crate::action_user_data::update(&db, tn_id, &format!("@{a_id}"), Patch::Value(true))
				.await
				.expect_err("star published @a_id");
		assert!(matches!(err, Error::NotFound), "{err:?}");
	}

	#[tokio::test]
	async fn unstar_deletes_and_never_inserts() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let rows = |db: SqlitePool| async move {
			sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM action_user_data")
				.fetch_one(&db)
				.await
				.expect("count")
		};
		let ud = crate::action_user_data::update(&db, tn_id, "a1~never", Patch::Value(false))
			.await
			.expect("unstar");
		assert!(!ud.starred);
		assert_eq!(rows(db.clone()).await, 0, "unstarring a never-starred id inserts nothing");

		crate::action_user_data::update(&db, tn_id, "a1~x", Patch::Value(true))
			.await
			.expect("star");
		assert_eq!(rows(db.clone()).await, 1);
		let ud = crate::action_user_data::update(&db, tn_id, "a1~x", Patch::Null)
			.await
			.expect("unstar");
		assert!(!ud.starred);
		assert_eq!(rows(db.clone()).await, 0, "unstar deletes the row");
	}

	#[tokio::test]
	async fn post_tags_hide_pending_moderation_under_default_status() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~ok", None, Some('P'), "#open").await;
		create_post(&db, tn_id, "a1~pend", None, Some('P'), "#pending").await;
		sqlx::query("UPDATE actions SET status='C' WHERE action_id='a1~pend'")
			.execute(&db)
			.await
			.expect("pending");
		// The tags route's status plus `apply_viewer_guard`'s flag for a non-moderator.
		let mut guest = vis_count_opts(Patch::Null);
		guest.status = Some(vec!["A".into(), "C".into()]);
		guest.hide_pending = true;
		let got = crate::tag::list_posts(&db, tn_id, None, false, None, &guest)
			.await
			.expect("tags");
		let names: Vec<&str> = got.iter().map(|t| t.tag.as_str()).collect();
		assert_eq!(names, vec!["open"]);
	}

	#[tokio::test]
	async fn post_tags_skip_drafts_under_tags_route_status() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~ok", None, Some('P'), "#open").await;
		create_unpublished(&db, tn_id, "POST", "#draft", "R").await;
		let opts = ListActionOptions {
			status: Some(vec!["A".into(), "C".into()]),
			viewer_id_tag: Some(VIS_ISSUER.into()),
			..Default::default()
		};
		let got = crate::tag::list_posts(&db, tn_id, None, false, None, &opts)
			.await
			.expect("tags");
		let names: Vec<&str> = got.iter().map(|t| t.tag.as_str()).collect();
		assert_eq!(names, vec!["open"]);
	}

	#[tokio::test]
	async fn hide_pending_keeps_container_history_and_own_pending() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		for (id, typ, issuer, parent, subject, status) in [
			("a1~subs-old", "SUBS", VIS_ISSUER, None, Some(VIS_CONTAINER), "D"),
			("a1~knock", "POST", VIS_VIEWER, Some(VIS_CONTAINER), None, "C"),
		] {
			sqlx::query(
				"INSERT INTO actions (tn_id, action_id, type, issuer_tag, parent_id, subject,
				status, visibility, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'P', unixepoch())",
			)
			.bind(tn_id.0)
			.bind(id)
			.bind(typ)
			.bind(issuer)
			.bind(parent)
			.bind(subject)
			.bind(status)
			.execute(&db)
			.await
			.expect("insert");
		}
		let opts = |viewer: &str| ListActionOptions {
			container: Some(VIS_CONTAINER.into()),
			viewer_id_tag: Some(viewer.into()),
			hide_pending: true,
			..Default::default()
		};
		let own = opts(VIS_VIEWER);
		let listed = list(&db, tn_id, &own).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~knock", "a1~subs-old"]);
		assert_eq!(count(&db, tn_id, &own).await.expect("count"), 2);
		let other = opts("someone.else");
		let listed = list(&db, tn_id, &other).await.expect("list");
		assert_eq!(post_ids(&listed), vec!["a1~subs-old"], "D SUBS kept, other's C hidden");
		assert_eq!(count(&db, tn_id, &other).await.expect("count"), 1);
	}

	#[tokio::test]
	async fn hard_delete_keeps_published_star() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		create_post(&db, tn_id, "a1~x", None, Some('P'), "x").await;
		crate::action_user_data::update(&db, tn_id, "a1~x", Patch::Value(true))
			.await
			.expect("star");
		sqlx::query("DELETE FROM actions WHERE action_id='a1~x'")
			.execute(&db)
			.await
			.expect("purge");
		let stars: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM action_user_data")
			.fetch_one(&db)
			.await
			.expect("count");
		assert_eq!(stars, 1, "a star may name an action with no local copy");
	}

	// A boost (own wall) and a wall-repost (community) of the same subject by the
	// same issuer have DISTINCT keys (audience differs) and therefore coexist as
	// two independent, independently un-repostable rows — the model the
	// ownRepostIds-by-target design assumes.
	#[tokio::test]
	async fn count_reposts_keyed_distinct_audiences_coexist() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let subject = "a1~the-shared-post";
		let issuer = "bob.example";

		create_keyed(&db, tn_id, &repost_action("a1~repost-1", "", subject, issuer, "bob.example"))
			.await;
		create_keyed(
			&db,
			tn_id,
			&repost_action("a1~repost-2", "", subject, issuer, "community.example"),
		)
		.await;

		let opts = ListActionOptions {
			typ: Some(vec!["REPOST".into()]),
			subject: Some(vec![subject.to_string()]),
			..Default::default()
		};
		assert_eq!(
			count(&db, tn_id, &opts).await.expect("count"),
			2,
			"reposts to distinct audiences are distinct keys and coexist"
		);
	}

	// Grouped count over >20 same-type reactions returns the true per-type total.
	#[tokio::test]
	async fn count_grouped_reactions_true_total() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let subject = "a1~liked-post";

		for i in 0..23 {
			insert_action(&db, tn_id, &format!("a1~like-{i}"), "REACT", "LIKE", subject).await;
		}
		// A removed reaction (REACT:DEL) must not inflate the LIKE total.
		insert_action(&db, tn_id, "a1~del-1", "REACT", "DEL", subject).await;

		let opts = ListActionOptions {
			typ: Some(vec!["REACT".into()]),
			subject: Some(vec![subject.to_string()]),
			..Default::default()
		};
		let grouped = count_grouped(&db, tn_id, &opts, ActionCountGroupBy::SubType)
			.await
			.expect("count_grouped");

		let like = grouped.iter().find(|(g, _)| g.as_deref() == Some("LIKE")).map(|(_, c)| *c);
		assert_eq!(like, Some(23), "LIKE total must reflect all 23 active reactions");
		let del = grouped.iter().find(|(g, _)| g.as_deref() == Some("DEL")).map(|(_, c)| *c);
		assert_eq!(del, Some(1), "DEL rows are grouped separately; caller excludes them");
	}

	// Guards the conditional `pa` join: when `audience_type` is set, count() must
	// add the effective-audience profile join so the filter resolves correctly.
	// The default (counter) path omits the join entirely; this path must not.
	#[tokio::test]
	async fn count_filters_by_audience_type_via_conditional_join() {
		use cloudillo_types::meta_adapter::AudienceType;
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		// Two audience profiles: one community, one personal.
		for (id_tag, typ) in [("community.example", "C"), ("person.example", "P")] {
			sqlx::query("INSERT INTO profiles (tn_id, id_tag, name, type) VALUES (?, ?, ?, ?)")
				.bind(tn_id.0)
				.bind(id_tag)
				.bind(id_tag)
				.bind(typ)
				.execute(&db)
				.await
				.expect("insert profile");
		}

		// Two POSTs addressed to those audiences.
		for (action_id, audience) in
			[("a1~p-community", "community.example"), ("a1~p-person", "person.example")]
		{
			sqlx::query(
				"INSERT INTO actions (tn_id, action_id, type, issuer_tag, audience, status, visibility, created_at)
				VALUES (?, ?, 'POST', 'alice.example', ?, 'A', 'P', unixepoch())",
			)
			.bind(tn_id.0)
			.bind(action_id)
			.bind(audience)
			.execute(&db)
			.await
			.expect("insert post");
		}

		let opts = ListActionOptions {
			typ: Some(vec!["POST".into()]),
			audience_type: Some(AudienceType::Community),
			..Default::default()
		};
		let n = count(&db, tn_id, &opts).await.expect("count");
		assert_eq!(n, 1, "only the community-addressed POST matches audienceType=community");
	}

	// Insert a finalized MSG with explicit parent_id/audience/created_at so the
	// child-counter and keyset tests control thread membership and ordering
	// (`insert_action` is too coarse: fixed created_at, no parent_id/audience).
	#[allow(clippy::too_many_arguments)]
	async fn insert_msg(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		sub_type: &str,
		parent_id: &str,
		issuer: &str,
		audience: &str,
		created_at: i64,
	) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, parent_id, issuer_tag, audience, status, visibility, created_at)
			VALUES (?, ?, 'MSG', ?, ?, ?, ?, 'A', 'P', ?)",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(sub_type)
		.bind(parent_id)
		.bind(issuer)
		.bind(audience)
		.bind(created_at)
		.execute(db)
		.await
		.expect("insert msg");
	}

	// Insert one CMNT child of `parent_id` with an explicit created_at, so the
	// CMNT-vs-MSG type-isolation assertions can mix child types under one parent.
	async fn insert_cmnt_child(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		parent_id: &str,
		created_at: i64,
	) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, parent_id, issuer_tag, status, visibility, created_at)
			VALUES (?, ?, 'CMNT', '', ?, 'alice.example', 'A', 'P', ?)",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(parent_id)
		.bind(created_at)
		.execute(db)
		.await
		.expect("insert cmnt child");
	}

	// E1/E9: a group CONV's `comments`/`comments_ts` are driven by its MSG children
	// via the same primitives the native MSG hook composes (grouped count + newest
	// list, then update_action_data), isolating MSG from CMNT children under the
	// same parent.
	#[tokio::test]
	async fn conv_counters_track_msg_children() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let conv = "a1~conv";

		// The CONV container itself.
		insert_action(&db, tn_id, conv, "CONV", "", "").await;

		// Three live group messages with increasing created_at, plus one MSG:DEL
		// tombstone that must NOT inflate the count.
		insert_msg(&db, tn_id, "a1~msg-1", "", conv, "bob.example", "community.example", 100).await;
		insert_msg(&db, tn_id, "a1~msg-2", "", conv, "carol.example", "community.example", 200)
			.await;
		insert_msg(&db, tn_id, "a1~msg-3", "", conv, "bob.example", "community.example", 300).await;
		insert_msg(&db, tn_id, "a1~msg-del", "DEL", conv, "bob.example", "community.example", 350)
			.await;
		// A CMNT child of the same CONV: must be ignored by the MSG-typed recompute.
		insert_cmnt_child(&db, tn_id, "a1~cmnt-1", conv, 400).await;

		// Count active MSG children (mirrors recompute_comment_stats' grouped count).
		let count_opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			parent_id: Some(conv.to_string()),
			..Default::default()
		};
		let grouped = count_grouped(&db, tn_id, &count_opts, ActionCountGroupBy::SubType)
			.await
			.expect("count_grouped MSG");
		let msg_count: i64 = grouped
			.iter()
			.filter(|(g, _)| g.as_deref() != Some("DEL"))
			.map(|(_, c)| *c)
			.sum();
		assert_eq!(msg_count, 3, "three live MSG children (DEL tombstone excluded)");

		// Newest active MSG child's created_at → comments_ts.
		let newest_opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			parent_id: Some(conv.to_string()),
			sort: Some("created".into()),
			sort_dir: Some("desc".into()),
			limit: Some(1),
			exclude_sub_typ: Some(Box::from([Box::from("DEL") as Box<str>])),
			..Default::default()
		};
		let newest = list(&db, tn_id, &newest_opts).await.expect("newest MSG");
		let comments_ts = newest.first().map_or(0, |a| a.created_at.0);
		assert_eq!(comments_ts, 300, "comments_ts is the newest live MSG child's created_at");

		// Persist onto the CONV row and read it back (this is the actual "bump").
		update_data(
			&db,
			tn_id,
			conv,
			&UpdateActionDataOptions {
				comments: Patch::Value(u32::try_from(msg_count).expect("msg_count fits u32")),
				comments_ts: Patch::Value(Timestamp(comments_ts)),
				..Default::default()
			},
		)
		.await
		.expect("update_data");

		let data = get_data(&db, tn_id, conv).await.expect("get_data").expect("CONV row");
		assert_eq!(data.comments, Some(3), "CONV.comments reflects its MSG children");
		assert_eq!(data.comments_ts.map(|t| t.0), Some(300), "CONV.comments_ts = newest MSG");

		// Type isolation: the CMNT child is counted only under the CMNT-typed recompute.
		let cmnt_opts = ListActionOptions {
			typ: Some(vec!["CMNT".into()]),
			parent_id: Some(conv.to_string()),
			..Default::default()
		};
		let cmnt_grouped = count_grouped(&db, tn_id, &cmnt_opts, ActionCountGroupBy::SubType)
			.await
			.expect("count_grouped CMNT");
		let cmnt_count: i64 = cmnt_grouped
			.iter()
			.filter(|(g, _)| g.as_deref() != Some("DEL"))
			.map(|(_, c)| *c)
			.sum();
		assert_eq!(cmnt_count, 1, "CMNT child counted separately from MSG children");
	}

	// `include=subject` hydrates `subject_action` (with its `stat`) for
	// ANY row whose subject is a real action id (SUBS→CONV as well as REPOST).
	// Without the flag it's omitted even for a REPOST.
	#[tokio::test]
	async fn list_include_subject_hydrates_any_type() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let conv = "a1~conv";

		// The shared subject: a CONV carrying a comment count, so its hydrated stat
		// has a non-empty commentCount.
		insert_action(&db, tn_id, conv, "CONV", "", "").await;
		update_data(
			&db,
			tn_id,
			conv,
			&UpdateActionDataOptions { comments: Patch::Value(5), ..Default::default() },
		)
		.await
		.expect("seed conv comments");

		// A SUBS membership row and a REPOST row, both referencing the CONV as subject.
		insert_action(&db, tn_id, "a1~subs", "SUBS", "", conv).await;
		insert_action(&db, tn_id, "a1~rp", "REPOST", "", conv).await;

		let base = ListActionOptions {
			typ: Some(vec!["SUBS".into(), "REPOST".into()]),
			..Default::default()
		};

		// With the flag: both rows get a hydrated subject carrying the CONV's stat.
		let with_flag = ListActionOptions { include_subject: Some(true), ..base };
		let listed = list(&db, tn_id, &with_flag).await.expect("list include_subject");
		assert_eq!(listed.len(), 2, "both rows returned");
		for a in &listed {
			let sub = a
				.subject_action
				.as_ref()
				.unwrap_or_else(|| panic!("subject_action hydrated for {}", a.typ));
			let cc = sub
				.stat
				.as_ref()
				.and_then(|s| s.get("commentCount"))
				.and_then(serde_json::Value::as_i64);
			assert_eq!(
				cc,
				Some(5),
				"hydrated subject carries its stat (commentCount) for {}",
				a.typ
			);
		}

		// Without the flag: subject_action omitted for every row, REPOST included.
		let no_flag = ListActionOptions {
			typ: Some(vec!["SUBS".into(), "REPOST".into()]),
			..Default::default()
		};
		let listed = list(&db, tn_id, &no_flag).await.expect("list no flag");
		assert_eq!(listed.len(), 2, "both rows returned");
		for a in &listed {
			assert!(
				a.subject_action.is_none(),
				"subject_action omitted without include=subject (type {})",
				a.typ
			);
		}
	}

	// E5: keyset pagination (`cursor` over created_at + a_id) composes with the
	// `involved` and `parentId` filters for MSG, never dropping or duplicating rows.
	#[tokio::test]
	async fn keyset_cursor_composes_with_involved_and_parent() {
		use cloudillo_types::types::CursorData;

		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let conv = "a1~conv";
		let viewer = "alice.example";
		let peer = "bob.example";

		// Five MSGs in the CONV, a DM thread alice<->bob, distinct created_at.
		for (i, ts) in [100, 200, 300, 400, 500].into_iter().enumerate() {
			let id = format!("a1~msg-{i}");
			insert_msg(&db, tn_id, &id, "", conv, viewer, peer, ts).await;
		}
		// A decoy MSG in a different conversation/parent that the filters must exclude.
		insert_msg(&db, tn_id, "a1~decoy", "", "a1~other-conv", viewer, "carol.example", 250).await;

		// Page through 2 at a time, holding parentId + involved constant.
		let mk_opts = |cursor: Option<String>| ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			parent_id: Some(conv.to_string()),
			involved: Some(peer.to_string()),
			viewer_id_tag: Some(viewer.to_string()),
			limit: Some(2),
			cursor,
			..Default::default()
		};

		let mut seen: Vec<i64> = Vec::new();
		let mut cursor: Option<String> = None;
		for _ in 0..5 {
			let opts = mk_opts(cursor.take());
			let page = list(&db, tn_id, &opts).await.expect("page");
			// list() fetches limit+1; emulate the handler taking `limit` and building
			// the next cursor from the last kept row.
			let has_more = page.len() > 2;
			let kept: Vec<_> = page.into_iter().take(2).collect();
			for a in &kept {
				seen.push(a.created_at.0);
			}
			if has_more && let Some(last) = kept.last() {
				let c = CursorData::new(
					"created",
					serde_json::Value::Number(last.created_at.0.into()),
					&last.action_id,
				);
				cursor = Some(c.encode());
			} else {
				break;
			}
		}

		assert_eq!(
			seen,
			vec![500, 400, 300, 200, 100],
			"cursor + involved + parentId paginate the CONV thread with no gaps/dupes and exclude the decoy"
		);
	}

	// `createdAfter` is a strict `>` and composes with `sortDir=asc` under
	// `parentId`, so a client loads the window after a target message (target excluded).
	#[tokio::test]
	async fn created_after_asc_under_parent() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		for (i, ts) in [100, 200, 300, 400].into_iter().enumerate() {
			let id = format!("a1~msg-{i}");
			insert_msg(&db, tn_id, &id, "", "a1~conv", "alice.example", "bob.example", ts).await;
		}
		insert_msg(&db, tn_id, "a1~decoy", "", "a1~other", "alice.example", "bob.example", 350)
			.await;

		let opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			parent_id: Some("a1~conv".into()),
			created_after: Some(cloudillo_types::types::ApiTime(200)),
			sort_dir: Some("asc".into()),
			limit: Some(10),
			..Default::default()
		};
		let got: Vec<i64> = list(&db, tn_id, &opts)
			.await
			.expect("list")
			.iter()
			.map(|a| a.created_at.0)
			.collect();
		assert_eq!(got, vec![300, 400], "strict createdAfter, ascending, decoy excluded");
	}

	// DM side: `createdAfter` + `sortDir=asc` under `involved` (both directions
	// of the alice<->bob thread, parent NULL), excluding another peer's DM.
	#[tokio::test]
	async fn created_after_asc_under_involved() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let rows = [
			("a1~d1", "alice.example", "bob.example", 100),
			("a1~d2", "bob.example", "alice.example", 200),
			("a1~d3", "alice.example", "bob.example", 300),
			("a1~d4", "bob.example", "alice.example", 400),
			("a1~decoy", "alice.example", "carol.example", 250),
		];
		for (id, iss, aud, ts) in rows {
			sqlx::query(
				"INSERT INTO actions (tn_id, action_id, type, issuer_tag, audience, status, visibility, created_at)
				VALUES (?, ?, 'MSG', ?, ?, 'A', 'D', ?)",
			)
			.bind(tn_id.0)
			.bind(id)
			.bind(iss)
			.bind(aud)
			.bind(ts)
			.execute(&db)
			.await
			.expect("insert dm");
		}

		let opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			involved: Some("bob.example".into()),
			viewer_id_tag: Some("alice.example".into()),
			created_after: Some(cloudillo_types::types::ApiTime(100)),
			sort_dir: Some("asc".into()),
			limit: Some(10),
			..Default::default()
		};
		let got: Vec<i64> = list(&db, tn_id, &opts)
			.await
			.expect("list")
			.iter()
			.map(|a| a.created_at.0)
			.collect();
		assert_eq!(got, vec![200, 300, 400], "strict createdAfter, ascending, other peer excluded");
	}

	#[tokio::test]
	async fn rcpt_numeric_content_decodes() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		// NUMERIC affinity of `content json` stores this TEXT as INTEGER.
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, issuer_tag, content, status, visibility, created_at)
			VALUES (?, 'a1~r', 'RCPT', 'alice.example', ?, 'A', 'P', 100)",
		)
		.bind(tn_id.0)
		.bind("1761560520")
		.execute(&db)
		.await
		.expect("insert rcpt");
		let opts = ListActionOptions { typ: Some(vec!["RCPT".into()]), ..Default::default() };
		let rows = list(&db, tn_id, &opts).await.expect("list");
		assert_eq!(rows.len(), 1);
		assert_eq!(rows[0].content, Some(serde_json::json!(1_761_560_520)));
	}

	// The MSG:UPD / MSG:DEL hook (`native_hooks::msg::apply_edit`) rewrites the
	// target in place through `update_data` — content + `x` — and the row stays listed.
	#[tokio::test]
	async fn msg_edit_rewrites_target_in_place() {
		use cloudillo_types::types::Patch;
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		insert_msg(&db, tn_id, "a1~m", "", "a1~conv", "alice.example", "bob.example", 100).await;
		let opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			parent_id: Some("a1~conv".into()),
			..Default::default()
		};

		let edit = UpdateActionDataOptions {
			content: Patch::Value("\"edited\"".into()),
			x: Patch::Value(serde_json::json!({ "editedAt": 150 })),
			..Default::default()
		};
		update_data(&db, tn_id, "a1~m", &edit).await.expect("edit");
		let rows = list(&db, tn_id, &opts).await.expect("list");
		assert_eq!(rows.len(), 1);
		assert_eq!(rows[0].content, Some(serde_json::json!("edited")));
		assert_eq!(rows[0].x, Some(serde_json::json!({ "editedAt": 150 })));

		let del = UpdateActionDataOptions {
			content: Patch::Null,
			attachments: Patch::Null,
			x: Patch::Value(serde_json::json!({ "deletedBy": "carol.example" })),
			..Default::default()
		};
		update_data(&db, tn_id, "a1~m", &del).await.expect("delete");
		let rows = list(&db, tn_id, &opts).await.expect("list");
		assert_eq!(rows.len(), 1, "a tombstone stays listed");
		assert_eq!(rows[0].content, None);
		assert_eq!(rows[0].x, Some(serde_json::json!({ "deletedBy": "carol.example" })));
	}

	// A cursor naming a vanished row pages on from its timestamp, never restarts at page 1.
	#[tokio::test]
	async fn stale_cursor_pages_forward() {
		use cloudillo_types::types::CursorData;

		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		insert_msg(&db, tn_id, "a1~m", "", "a1~c", "alice.example", "bob.example", 100).await;
		let page = async |v: i64| {
			let cursor = CursorData::new("created", v.into(), "a1~gone").encode();
			let opts = ListActionOptions { cursor: Some(cursor), ..Default::default() };
			list(&db, tn_id, &opts).await.expect("stale cursor pages on").len()
		};
		assert_eq!(page(101).await, 1, "older row is listed");
		assert_eq!(page(100).await, 1, "a row sharing the timestamp may repeat");
		assert_eq!(page(99).await, 0, "no restart at page 1");
	}

	// A pending action (NULL action_id, listed as `@<a_id>`) on a page
	// boundary must still page forward with no duplicates.
	#[tokio::test]
	async fn pending_action_cursor_pages_forward() {
		use cloudillo_types::types::CursorData;

		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		for (i, ts) in [100, 200, 300, 400].into_iter().enumerate() {
			let id = format!("a1~msg-{i}");
			insert_msg(&db, tn_id, &id, "", "a1~c", "alice.example", "bob.example", ts).await;
		}
		// The second-newest row is pending: it lands last on page 1.
		sqlx::query("UPDATE actions SET action_id=NULL WHERE action_id='a1~msg-2'")
			.execute(&db)
			.await
			.expect("null action_id");

		let mut seen: Vec<i64> = Vec::new();
		let mut cursor: Option<String> = None;
		for _ in 0..5 {
			let opts =
				ListActionOptions { limit: Some(2), cursor: cursor.take(), ..Default::default() };
			let page = list(&db, tn_id, &opts).await.expect("page");
			let has_more = page.len() > 2;
			let kept: Vec<_> = page.into_iter().take(2).collect();
			seen.extend(kept.iter().map(|a| a.created_at.0));
			match kept.last() {
				Some(last) if has_more => {
					if seen.len() == 2 {
						assert!(last.action_id.starts_with('@'), "page 1 ends on the pending row");
					}
					cursor = Some(
						CursorData::new("created", last.created_at.0.into(), &last.action_id)
							.encode(),
					);
				}
				_ => break,
			}
		}
		assert_eq!(seen, vec![400, 300, 200, 100]);
	}

	// A3 regression: `involved:<viewer>` (self-branch) returns every row where the
	// viewer is issuer OR audience (full DM history), not just notes-to-self.
	#[tokio::test]
	async fn involved_self_returns_issuer_or_audience() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		let me = "alice.example";
		let peer = "bob.example";

		// Outbound DM (me → peer), inbound DM (peer → me), and a note-to-self.
		insert_msg(&db, tn_id, "a1~out", "", "a1~dm", me, peer, 100).await;
		insert_msg(&db, tn_id, "a1~in", "", "a1~dm", peer, me, 200).await;
		insert_msg(&db, tn_id, "a1~self", "", "a1~dm", me, me, 300).await;
		// A third-party DM the viewer is not part of — must be excluded.
		insert_msg(&db, tn_id, "a1~other", "", "a1~dm2", peer, "carol.example", 400).await;

		let opts = ListActionOptions {
			typ: Some(vec!["MSG".into()]),
			involved: Some(me.to_string()),
			viewer_id_tag: Some(me.to_string()),
			sort: Some("created".into()),
			sort_dir: Some("desc".into()),
			..Default::default()
		};
		let rows = list(&db, tn_id, &opts).await.expect("list");
		let mut ids: Vec<&str> = rows.iter().map(|a| a.action_id.as_ref()).collect();
		ids.sort_unstable();
		assert_eq!(
			ids,
			vec!["a1~in", "a1~out", "a1~self"],
			"involved:<viewer> returns issuer-OR-audience rows and excludes third-party DMs"
		);
	}

	// A1 regression: an array-valued `subject` filters with `subject IN (...)`,
	// returning rows for every listed subject.
	#[tokio::test]
	async fn subject_array_matches_all_listed() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		insert_action(&db, tn_id, "a1~s1", "SUBS", "", "grp-a").await;
		insert_action(&db, tn_id, "a1~s2", "SUBS", "", "grp-b").await;
		insert_action(&db, tn_id, "a1~s3", "SUBS", "", "grp-c").await;

		let opts = ListActionOptions {
			typ: Some(vec!["SUBS".into()]),
			subject: Some(vec!["grp-a".into(), "grp-b".into()]),
			status: Some(vec!["A".into()]),
			..Default::default()
		};
		let rows = list(&db, tn_id, &opts).await.expect("list");
		let mut ids: Vec<&str> = rows.iter().map(|a| a.action_id.as_ref()).collect();
		ids.sort_unstable();
		assert_eq!(
			ids,
			vec!["a1~s1", "a1~s2"],
			"subject:[grp-a,grp-b] returns rows for both subjects and excludes grp-c"
		);

		// And the generic count() path applies the same array filter.
		let n = count(&db, tn_id, &opts).await.expect("count");
		assert_eq!(n, 2, "count() honors the array subject filter");

		// L1: an explicit empty subject set must fail closed (match nothing), not all
		// rows. Query-string callers can't reach it; this guards the Rust-caller path.
		let empty_opts = ListActionOptions {
			typ: Some(vec!["SUBS".into()]),
			subject: Some(vec![]),
			status: Some(vec!["A".into()]),
			..Default::default()
		};
		let empty_rows = list(&db, tn_id, &empty_opts).await.expect("list");
		assert!(empty_rows.is_empty(), "empty subject set must match no rows");
		let empty_n = count(&db, tn_id, &empty_opts).await.expect("count");
		assert_eq!(empty_n, 0, "empty subject set must count zero rows");
	}

	// ---- H1: count-path visibility guard parity ------------------------------
	//
	// Pin the SQL `push_visibility_guard` to the Rust ABAC rule (`can_view_item` /
	// `SubjectAccessLevel::can_access`): seed one action per visibility level plus
	// own-issuer and addressed-audience rows, then assert `count()` per guard state.

	const VIS_ISSUER: &str = "carol.example";
	const VIS_VIEWER: &str = "viewer.example";
	const VIS_CONTAINER: &str = "a1~conv-1";

	// Insert one finalized POST row with an explicit issuer/audience/visibility.
	async fn insert_vis(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		issuer: &str,
		audience: Option<&str>,
		visibility: &str,
	) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, issuer_tag, audience, status, visibility, created_at)
			VALUES (?, ?, 'POST', ?, ?, 'A', ?, unixepoch())",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(issuer)
		.bind(audience)
		.bind(visibility)
		.execute(db)
		.await
		.expect("insert vis action");
	}

	// Insert an active SUBS membership row (issuer subscribes to `subject`).
	async fn insert_subs_membership(db: &SqlitePool, tn_id: TnId, issuer: &str, subject: &str) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, issuer_tag, subject, status, visibility, created_at)
			VALUES (?, ?, 'SUBS', ?, ?, 'A', 'P', unixepoch())",
		)
		.bind(tn_id.0)
		.bind(format!("a1~subs-{issuer}"))
		.bind(issuer)
		.bind(subject)
		.execute(db)
		.await
		.expect("insert subs membership");
	}

	// Seed one row per visibility level ('P','V','F','C','S','D') from
	// VIS_ISSUER, plus own-issuer and addressed-audience rows (both Direct, so they
	// match only via the issuer/audience arms). The 'S' row's action_id is its
	// container id.
	async fn seed_vis_rows(db: &SqlitePool, tn_id: TnId) {
		insert_vis(db, tn_id, "a1~p", VIS_ISSUER, None, "P").await;
		insert_vis(db, tn_id, "a1~v", VIS_ISSUER, None, "V").await;
		insert_vis(db, tn_id, "a1~f", VIS_ISSUER, None, "F").await;
		insert_vis(db, tn_id, "a1~c", VIS_ISSUER, None, "C").await;
		insert_vis(db, tn_id, VIS_CONTAINER, VIS_ISSUER, None, "S").await;
		insert_vis(db, tn_id, "a1~d", VIS_ISSUER, None, "D").await;
		insert_vis(db, tn_id, "a1~own", VIS_VIEWER, None, "D").await;
		insert_vis(db, tn_id, "a1~aud", VIS_ISSUER, Some(VIS_VIEWER), "D").await;
	}

	// Count only the seeded POST content rows (excludes SUBS membership rows) under
	// the given visibility guard.
	fn vis_count_opts(guard: Patch<String>) -> ListActionOptions {
		vis_count_opts_rel(guard, ProfileRelation::default())
	}

	fn vis_count_opts_rel(guard: Patch<String>, rel: ProfileRelation) -> ListActionOptions {
		ListActionOptions {
			typ: Some(vec!["POST".into()]),
			status: Some(vec!["A".into()]),
			visibility_guard: guard,
			viewer_relation: rel,
			..Default::default()
		}
	}

	#[tokio::test]
	async fn count_guard_guest_only_public() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;

		// Patch::Null (guest): only the Public row is visible.
		let n = count(&db, tn_id, &vis_count_opts(Patch::Null)).await.expect("count");
		assert_eq!(n, 1, "guest count sees only the Public row");
	}

	#[tokio::test]
	async fn count_guard_authed_non_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;

		// Patch::Value(viewer), no relationship row: Public, Verified, own-issuer,
		// and addressed-audience rows only.
		let guard = Patch::Value(VIS_VIEWER.to_string());
		let n = count(&db, tn_id, &vis_count_opts(guard)).await.expect("count");
		assert_eq!(n, 4, "authed non-follower sees P, V, own-issuer, addressed-audience");
	}

	#[tokio::test]
	async fn count_guard_following_adds_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;
		// A reader who follows the tenant sees the 'F' row.
		let rel = ProfileRelation { follower: true, ..Default::default() };
		let guard = Patch::Value(VIS_VIEWER.to_string());
		let n = count(&db, tn_id, &vis_count_opts_rel(guard, rel)).await.expect("count");
		assert_eq!(n, 5, "following adds the follower row");
	}

	#[tokio::test]
	async fn count_guard_connected_adds_connected() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;
		// Connected satisfies the follower OR-arm AND the connected
		// arm: P, V, own, aud, F, C.
		let rel = ProfileRelation { connected: true, ..Default::default() };
		let guard = Patch::Value(VIS_VIEWER.to_string());
		let n = count(&db, tn_id, &vis_count_opts_rel(guard, rel)).await.expect("count");
		assert_eq!(n, 6, "connected adds the follower and connected rows");
	}

	#[tokio::test]
	async fn count_guard_subscriber_bridge() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;
		let guard = || Patch::Value(VIS_VIEWER.to_string());

		// Non-member: the Subscribed 'S' row is not visible → 4 (P, V, own, aud).
		let before = count(&db, tn_id, &vis_count_opts(guard())).await.expect("count");
		assert_eq!(before, 4, "non-member does not see the Subscribed row");

		// Active SUBS membership to the container → the 'S' row becomes visible.
		insert_subs_membership(&db, tn_id, VIS_VIEWER, VIS_CONTAINER).await;
		let after = count(&db, tn_id, &vis_count_opts(guard())).await.expect("count");
		assert_eq!(after, 5, "active member sees the Subscribed row via the bridge");
	}

	#[tokio::test]
	async fn count_guard_undefined_sees_all() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		seed_vis_rows(&db, tn_id).await;

		// Patch::Undefined (tenant/owner see-all): every seeded POST row counts.
		let n = count(&db, tn_id, &vis_count_opts(Patch::Undefined)).await.expect("count");
		assert_eq!(n, 8, "tenant see-all counts every row regardless of visibility");
	}

	// The listed-group discovery arm admits a community member (a stored role above
	// `follower`), not a profile whose only stored role is `public`.
	#[tokio::test]
	async fn listed_conv_discovery_needs_a_role_above_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, issuer_tag, content, x, status, \
			 visibility, created_at) VALUES (?, 'a1~conv', 'CONV', 'club.example', \
			 '{\"join\":\"role\"}', '{\"createdBy\":\"leader.example\"}', 'A', 'D', unixepoch())",
		)
		.bind(tn_id.0)
		.execute(&db)
		.await
		.expect("insert conv");
		for (id_tag, roles) in [("pub.example", "public"), ("member.example", "public,contributor")]
		{
			sqlx::query("INSERT INTO profiles (tn_id, id_tag, name, roles) VALUES (?, ?, 'x', ?)")
				.bind(tn_id.0)
				.bind(id_tag)
				.bind(roles)
				.execute(&db)
				.await
				.expect("insert profile");
		}
		let seen = async |viewer: &str| {
			let opts = ListActionOptions {
				typ: Some(vec!["CONV".into()]),
				visibility_guard: Patch::Value(viewer.to_string()),
				..Default::default()
			};
			count(&db, tn_id, &opts).await.expect("count")
		};
		assert_eq!(seen("pub.example").await, 0, "a `public`-only profile is not a member");
		assert_eq!(seen("member.example").await, 1, "a contributor discovers the group");
	}

	// `rcpt_issuer` hides every RCPT but that issuer's, in SQL (so pagination stays whole),
	// and leaves other types alone.
	#[tokio::test]
	async fn rcpt_issuer_keeps_only_own_receipts() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		insert_vis(&db, tn_id, "a1~post", VIS_ISSUER, None, "P").await;
		for (id, issuer) in [("a1~r1", "me.example"), ("a1~r2", VIS_ISSUER)] {
			sqlx::query(
				"INSERT INTO actions (tn_id, action_id, type, issuer_tag, status, visibility, \
				 created_at) VALUES (?, ?, 'RCPT', ?, 'A', 'P', unixepoch())",
			)
			.bind(tn_id.0)
			.bind(id)
			.bind(issuer)
			.execute(&db)
			.await
			.expect("insert rcpt");
		}
		let opts = |rcpt_issuer: Option<&str>| ListActionOptions {
			rcpt_issuer: rcpt_issuer.map(Into::into),
			..Default::default()
		};
		assert_eq!(count(&db, tn_id, &opts(None)).await.expect("count"), 3);
		assert_eq!(count(&db, tn_id, &opts(Some("me.example"))).await.expect("count"), 2);
		let rows = list(&db, tn_id, &opts(Some("me.example"))).await.expect("list");
		let mut ids: Vec<_> = rows.iter().map(|a| a.action_id.to_string()).collect();
		ids.sort();
		assert_eq!(ids, ["a1~post", "a1~r1"]);
	}
}
