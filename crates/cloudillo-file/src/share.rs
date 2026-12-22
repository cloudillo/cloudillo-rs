// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Share entry management handlers
//!
//! Provides HTTP handlers for managing file share entries. Permission checking is
//! manual, via `require_share_manager` (mutating the share set) or the weaker
//! `require_share_reader` (listing it); both reject scoped (share-link) tokens.
//! Creating user shares ('U') also generates FSHR actions for federation.
//!
//! Both gates live in `cloudillo_core::share_access` so the ref endpoints in `cloudillo-ref` can
//! apply the same rule: a `refId` is a bearer credential, so handing one out is re-sharing.
//!
//! [`list_shares_by_subject`] is the one exception: it gates per `subjectType` rather than on share
//! standing. Scoped credentials never reach it (`scope_permits`).

use axum::{
	Json,
	extract::{ConnectInfo, Path, State},
	http::StatusCode,
};
use cloudillo_types::extract::{JsonBody, Query};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;

use crate::prelude::*;
use cloudillo_core::CreateActionFn;
use cloudillo_core::abac;
use cloudillo_core::audit;
use cloudillo_core::extract::{Auth, IdTag};
use cloudillo_core::file_access::{self, FileAccessCtx};
use cloudillo_core::share_access::{
	ensure_grant_within, require_share_manager, require_share_reader, require_unscoped_file_access,
};
use cloudillo_types::action_types::CreateAction;
use cloudillo_types::auth_adapter::AuditCategory;
use cloudillo_types::meta_adapter::{self, CreateShareEntry, ShareEntry, UpdateShareEntryOptions};
use cloudillo_types::types::{AccessLevel, ApiResponse, ApiTime, CursorData};

/// Validate the share-permission vocabulary. The 4 valid values match the
/// `permission CHAR(1)` column in `share_entries`.
fn validate_share_permission(c: char) -> ClResult<()> {
	if matches!(c, 'R' | 'C' | 'W' | 'A') {
		Ok(())
	} else {
		Err(Error::ValidationError("permission must be read, comment, write or admin".into()))
	}
}

/// `'A'` (admin) only means something for a **user** subject.
///
/// Admin is the right to manage a share set under an identity, and `share_access` refuses every
/// scoped caller — so a link ('L') grantee could never exercise it, and a file/embed ('F') subject
/// is not an identity at all. Storing `'A'` on either is a no-op that later reads as an admin grant.
fn validate_admin_subject(permission: char, subject_type: char) -> ClResult<()> {
	if permission == 'A' && subject_type != 'U' {
		return Err(Error::ValidationError(
			"permission admin is only valid for subjectType user; share links and file embeds \
			 cannot manage a share set"
				.into(),
		));
	}
	Ok(())
}

/// The audited `subjectId`: a link's ('L') subject id is its bearer secret, so it stays out.
fn audit_subject(t: char, id: &str) -> Option<&str> {
	(t != 'L').then_some(id)
}

/// Record one `sharing.*` / `access.*` audit event; `audit::record` drops it when the category
/// is off for this tenant. `actor` is `None` for an anonymous caller.
pub(crate) async fn record_audit(
	app: &App,
	category: AuditCategory,
	event: &str,
	tn_id: TnId,
	actor: Option<&str>,
	addr: &SocketAddr,
	details: serde_json::Value,
) {
	let (tn_id, details) = (Some(tn_id), Some(details));
	audit::record_event(app, category, event, "success", tn_id, actor, addr, details).await;
}

/// The FSHR subject (`FSHR:{subject}:{audience}`): the content id, which the recipient mirrors
/// and asks the sender back for; a folder has none and goes by its entry id.
fn fshr_subject(file_view: &meta_adapter::FileView) -> Box<str> {
	file_view.file_id.as_deref().unwrap_or(&file_view.entry_id).into()
}

/// `?cursor=&limit=` for the share listings (default 100, max 500)
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharePageQuery {
	pub cursor: Option<String>,
	pub limit: Option<u32>,
}

/// `(limit, after_id)` from the query; a cursor that is not a share cursor is a 400.
/// Not a `#[serde(flatten)]` struct: flatten breaks numeric fields under urlencoded queries.
fn resolve_page(cursor: Option<&str>, limit: Option<u32>) -> ClResult<(u32, Option<i64>)> {
	let after = CursorData::parse_int(cursor, "share")?;
	Ok((limit.unwrap_or(100).clamp(1, 500), after))
}

/// Truncate a `limit + 1` fetch to `limit` and return the next-page cursor, if any
fn share_page(entries: &mut Vec<ShareEntry>, limit: u32) -> Option<String> {
	if entries.len() <= limit as usize {
		return None;
	}
	entries.truncate(limit as usize);
	entries.last().map(|e| CursorData::int("share", e.id))
}

/// The share entry `share_id` of the file `entry_id`; `NotFound` if it belongs to another
/// resource.
async fn share_entry_of(
	app: &App,
	tn_id: TnId,
	share_id: i64,
	entry_id: &str,
) -> ClResult<ShareEntry> {
	app.meta_adapter
		.read_share_entry(tn_id, share_id)
		.await?
		.filter(|e| e.resource_type == 'F' && &*e.resource_id == entry_id)
		.ok_or(Error::NotFound)
}

/// GET /api/files/{file_id}/shares — List share entries for a file
pub async fn list_shares(
	State(app): State<App>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	tn_id: TnId,
	Path(file_id): Path<String>,
	Query(page): Query<SharePageQuery>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<ShareEntry>>>)> {
	let (limit, after_id) = resolve_page(page.cursor.as_deref(), page.limit)?;
	let authority = require_share_reader(&app, tn_id, &file_id, &auth, &tenant_id_tag).await?;
	file_access::require_entry_or_content_id(&authority.access.file_view, &file_id)?;
	// Share entries are keyed by the placement (`entry_id`), not the id the path named.
	let entry_id = &authority.access.file_view.entry_id;

	let mut entries = app
		.meta_adapter
		.list_share_entries(tn_id, 'F', entry_id, Some(limit + 1), after_id)
		.await?;
	let next = share_page(&mut entries, limit);

	let response = ApiResponse::with_next(entries, next);
	Ok((StatusCode::OK, Json(response)))
}

/// `POST /api/files/{file_id}/shares` body: [`CreateShareEntry`] with `expiresAt` as RFC3339
/// only (the adapter type's `Timestamp` also takes integers).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareRequest {
	pub expires_at: Option<ApiTime>,
	#[serde(flatten)]
	pub entry: CreateShareEntry,
}

/// Create a share entry of the file `entry_id` and audit it. The caller has checked that `actor`
/// may.
pub async fn create_entry_audited(
	app: &App,
	tn_id: TnId,
	entry_id: &str,
	actor: &str,
	addr: &SocketAddr,
	input: &CreateShareEntry,
) -> ClResult<ShareEntry> {
	let entry = app.meta_adapter.create_share_entry(tn_id, 'F', entry_id, actor, input).await?;
	record_audit(
		app,
		AuditCategory::Sharing,
		"sharing.share.create",
		tn_id,
		Some(actor),
		addr,
		json!({
			"shareId": entry.id,
			"fileId": entry_id,
			"subjectType": entry.subject_type,
			"subjectId": audit_subject(entry.subject_type, &entry.subject_id),
			"permission": entry.permission,
			"expiresAt": entry.expires_at,
		}),
	)
	.await;
	Ok(entry)
}

/// POST /api/files/{file_id}/shares — Create a share entry
pub async fn create_share(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	tn_id: TnId,
	Path(file_id): Path<String>,
	JsonBody(req): JsonBody<CreateShareRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<ShareEntry>>)> {
	let mut input = CreateShareEntry { expires_at: req.expires_at.map(Into::into), ..req.entry };
	// Authorization before body validation, per the ordering convention in
	// `cloudillo_core::share_access`.
	let authority = require_share_manager(&app, tn_id, &file_id, &auth, &tenant_id_tag).await?;
	let file = &authority.access.file_view;
	file_access::require_entry_or_content_id(file, &file_id)?;
	if matches!(input.subject_type, 'F' | 'L') {
		file_access::require_can_expose(&app, tn_id, file, &auth, &tenant_id_tag).await?;
	}

	// Validate input
	if !matches!(input.subject_type, 'U' | 'L' | 'F') {
		return Err(Error::ValidationError("subjectType must be user, link or file".into()));
	}
	validate_share_permission(input.permission)?;
	validate_admin_subject(input.permission, input.subject_type)?;
	if input.subject_id.is_empty() {
		return Err(Error::ValidationError("subjectId cannot be empty".into()));
	}
	// A user subject must be a real id tag: anonymous callers must never match a share entry.
	if input.subject_type == 'U' {
		let canonical = cloudillo_types::validation::canonicalize_id_tag(&input.subject_id)
			.map_err(|_| Error::ValidationError("subjectId must be a valid id tag".into()))?
			.into_owned();
		if canonical == "guest" {
			return Err(Error::ValidationError("subjectId must be a valid id tag".into()));
		}
		input.subject_id = canonical;
	}

	// For file subjects, validate and strip tenant prefix (e.g. "host:fileId" → "fileId")
	if input.subject_type == 'F'
		&& let Some((prefix, bare_id)) = input.subject_id.split_once(':')
	{
		if prefix != &*tenant_id_tag {
			return Err(Error::ValidationError(
				"cross-tenant file references are not supported".into(),
			));
		}
		if bare_id.contains(':') {
			return Err(Error::ValidationError(
				"invalid subject_id format: unexpected extra colon".into(),
			));
		}
		input.subject_id = bare_id.to_string();
	}
	// A file subject is stored as its entry id: the one entry of it the caller's context admits.
	if input.subject_type == 'F' {
		let ctx = FileAccessCtx::from_auth(Some(&auth), &tenant_id_tag);
		let subject =
			file_access::resolve_placement(&app, tn_id, &input.subject_id, &ctx, AccessLevel::Read)
				.await?;
		input.subject_id = subject.file_view.entry_id.into();
	}
	// A link subject is stored as `ref_hash(code)`, never the code (meta DB v72).
	if input.subject_type == 'L' {
		input.subject_id = cloudillo_types::hasher::ref_hash(&input.subject_id).into();
	}
	let entry_id = &authority.access.file_view.entry_id;

	// Manager standing is not Write-derived — a `leader` over a locally originating row qualifies
	// at `AccessLevel::Read` — so cap the grant at the caller's ceiling or they could hand
	// themselves more than they hold. Runs after `validate_share_permission`, which makes the
	// char safe to convert.
	ensure_grant_within(
		AccessLevel::from_perm_char(input.permission),
		authority.grant_ceiling,
		&auth.id_tag,
		&file_id,
	)?;

	// Create share entry
	let entry = create_entry_audited(&app, tn_id, entry_id, &auth.id_tag, &addr, &input).await?;

	// For user shares, also create FSHR action for federation (best-effort)
	if input.subject_type == 'U' {
		let file_view = &authority.access.file_view;
		// The grant federates at its real level, including `'A'`: the remote grantee manages shares
		// on the owner's node under their own identity, resolved from the row created above.
		let sub_typ: Option<Box<str>> = match input.permission {
			'A' => Some("ADMIN".into()),
			'W' => Some("WRITE".into()),
			'C' => Some("COMMENT".into()),
			_ => None,
		};

		let content_type = file_view.content_type.as_deref().unwrap_or("application/octet-stream");
		let file_tp = file_view.file_tp.as_deref().unwrap_or("BLOB");

		let action = CreateAction {
			typ: "FSHR".into(),
			sub_typ,
			audience_tag: Some(input.subject_id.clone().into()),
			subject: Some(fshr_subject(file_view)),
			content: Some(json!({
				"contentType": content_type,
				"fileName": file_view.file_name,
				"fileTp": file_tp,
			})),
			..Default::default()
		};

		if let Ok(create_action_fn) = app.ext::<CreateActionFn>()
			&& let Err(e) = create_action_fn(&app, tn_id, &auth.id_tag, action).await
		{
			warn!(
				"Failed to create FSHR action for share {}->{}: {}",
				file_id, input.subject_id, e
			);
		}
	}

	let response = ApiResponse::new(entry);
	Ok((StatusCode::CREATED, Json(response)))
}

/// DELETE /api/files/{file_id}/shares/{share_id} — Delete a share entry
pub async fn delete_share(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	tn_id: TnId,
	Path((file_id, share_id)): Path<(String, i64)>,
) -> ClResult<StatusCode> {
	let authority = require_share_manager(&app, tn_id, &file_id, &auth, &tenant_id_tag).await?;
	file_access::require_entry_or_content_id(&authority.access.file_view, &file_id)?;
	let file_view = &authority.access.file_view;

	// Load share entry before deleting (need subject info for FSHR revocation)
	let entry = share_entry_of(&app, tn_id, share_id, &file_view.entry_id).await?;

	// Delete the share entry
	app.meta_adapter.delete_share_entry(tn_id, share_id).await?;
	record_audit(
		&app,
		AuditCategory::Sharing,
		"sharing.share.delete",
		tn_id,
		Some(&auth.id_tag),
		&addr,
		json!({
			"shareId": entry.id,
			"fileId": entry.resource_id,
			"subjectType": entry.subject_type,
			"subjectId": audit_subject(entry.subject_type, &entry.subject_id),
			"permission": entry.permission,
		}),
	)
	.await;

	// For user shares, also create FSHR DEL action (best-effort). The FSHR is keyed by content, so
	// while a sibling entry still shares it to the same user, a DEL would overwrite that grant's
	// row: skip it, and the last revocation federates.
	let sibling_grant = match file_view.file_id.as_deref() {
		Some(content) if entry.subject_type == 'U' => !app
			.meta_adapter
			.check_content_share_access(tn_id, content, &entry.subject_id)
			.await?
			.is_empty(),
		_ => false,
	};
	if entry.subject_type == 'U' && !sibling_grant {
		let action = CreateAction {
			typ: "FSHR".into(),
			sub_typ: Some("DEL".into()),
			audience_tag: Some(entry.subject_id.clone()),
			subject: Some(fshr_subject(file_view)),
			..Default::default()
		};

		if let Ok(create_action_fn) = app.ext::<CreateActionFn>()
			&& let Err(e) = create_action_fn(&app, tn_id, &auth.id_tag, action).await
		{
			warn!(
				"Failed to create FSHR DEL action for share {}->{}: {}",
				entry.resource_id, entry.subject_id, e
			);
		}
	}

	Ok(StatusCode::NO_CONTENT)
}

/// Request body for PATCH /api/files/{file_id}/shares/{share_id}.
///
/// Each field uses `Patch<T>` semantics: omitted = leave unchanged,
/// explicit `null` = clear, value = set.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateShareRequest {
	/// `read` | `comment` | `write` | `admin` → stored `R` | `C` | `W` | `A`.
	/// `null` is rejected — to revoke, DELETE the share entry.
	#[serde(
		default,
		deserialize_with = "cloudillo_types::api_enums::share_permission::patch::deserialize"
	)]
	pub permission: Patch<char>,
	/// ISO 8601 timestamp string. `null` clears expiration.
	#[serde(rename = "expiresAt", default)]
	pub expires_at: Patch<ApiTime>,
}

/// PATCH /api/files/{file_id}/shares/{share_id} — Update a share entry's
/// permission level and/or expiration. Does not emit any FSHR action; the
/// share entry is the source of truth, the FSHR is a one-shot notification.
pub async fn update_share(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	tn_id: TnId,
	Path((file_id, share_id)): Path<(String, i64)>,
	JsonBody(req): JsonBody<UpdateShareRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<ShareEntry>>)> {
	let authority = require_share_manager(&app, tn_id, &file_id, &auth, &tenant_id_tag).await?;
	let file = &authority.access.file_view;
	file_access::require_entry_or_content_id(file, &file_id)?;
	// Only the stored row says which subject kind this entry targets.
	let entry = share_entry_of(&app, tn_id, share_id, &file.entry_id).await?;
	// As on create: a lapsed entry given a new expiry works again.
	if matches!(entry.subject_type, 'F' | 'L') {
		file_access::require_can_expose(&app, tn_id, file, &auth, &tenant_id_tag).await?;
	}

	// Reject empty PATCH at the handler boundary.
	if req.permission.is_undefined() && req.expires_at.is_undefined() {
		return Err(Error::ValidationError("no fields to update".into()));
	}

	let permission_patch: Patch<char> = match req.permission {
		Patch::Undefined => Patch::Undefined,
		Patch::Null => {
			return Err(Error::ValidationError(
				"permission cannot be cleared on share entries; DELETE the entry instead".into(),
			));
		}
		Patch::Value(c) => {
			validate_share_permission(c)?;
			// `'A'` on a link or an embed is as meaningless here as on create.
			validate_admin_subject(c, entry.subject_type)?;
			// Same cap as create_share: a manager may not raise an entry past their own ceiling.
			ensure_grant_within(
				AccessLevel::from_perm_char(c),
				authority.grant_ceiling,
				&auth.id_tag,
				&file_id,
			)?;
			Patch::Value(c)
		}
	};

	// Validate expires_at is in the future when set (mirrors create_ref).
	if let Patch::Value(exp) = req.expires_at
		&& exp.0 <= Timestamp::now().0
	{
		return Err(Error::ValidationError("Expiration time must be in the future".into()));
	}

	let opts = UpdateShareEntryOptions {
		permission: permission_patch,
		expires_at: req.expires_at.map(Into::into),
	};

	let updated = app
		.meta_adapter
		.update_share_entry(tn_id, share_id, 'F', &authority.access.file_view.entry_id, &opts)
		.await?;
	record_audit(
		&app,
		AuditCategory::Sharing,
		"sharing.share.update",
		tn_id,
		Some(&auth.id_tag),
		&addr,
		json!({
			"shareId": updated.id,
			"fileId": updated.resource_id,
			"subjectType": updated.subject_type,
			"subjectId": audit_subject(updated.subject_type, &updated.subject_id),
			"permission": updated.permission,
			"expiresAt": updated.expires_at,
		}),
	)
	.await;

	// No FSHR emission on PATCH: the action is a one-shot notification, not the
	// source of truth. Re-emitting would re-introduce duplicate-FSHR rows.

	let response = ApiResponse::new(updated);
	Ok((StatusCode::OK, Json(response)))
}

// ========================================================================
// Share entry queries (not scoped to a single file)
// ========================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSharesBySubjectQuery {
	/// `user` | `link` | `file`, converted to the stored char.
	#[serde(default, with = "cloudillo_types::api_enums::share_subject::opt")]
	pub subject_type: Option<char>,
	pub subject_id: String,
	/// Opaque cursor from a previous page's `next`
	pub cursor: Option<String>,
	/// Page size (default 100, max 500)
	pub limit: Option<u32>,
}

/// GET /api/shares?subjectId={id}[&subjectType=file] — List share entries by subject
///
/// Scoped credentials never reach this route (`scope_permits`). Callers are gated per
/// `subjectType`, since each answers a different question:
/// - `file` (or absent) — plain access to the subject file, not share standing
/// - `user` — the subject themselves, the tenant account, or a leader
/// - `link` — the tenant account alone
/// - anything else — a validation error rather than an ungated fall-through
///
/// `subjectId` accepts an optional `@` prefix, matching what `create_share` strips before storing.
pub async fn list_shares_by_subject(
	State(app): State<App>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	tn_id: TnId,
	Query(query): Query<ListSharesBySubjectQuery>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<ShareEntry>>>)> {
	let (limit, after_id) = resolve_page(query.cursor.as_deref(), query.limit)?;
	// `create_share` strips the `@` before storing, so normalize once here — for the gate AND the
	// query. Normalizing only for the gate let `@alice.example.com` clear it and then match nothing.
	// The file-access check below keeps the raw value: `@{f_id}` is a live file address form.
	let subject_id = query.subject_id.strip_prefix('@').unwrap_or(&query.subject_id);
	// A file subject is stored as its entry id; set from the access check that resolves it.
	let mut file_entry_id: Option<Box<str>> = None;

	match query.subject_type {
		// A file subject: "which containers embed this file". Plain read access to the file.
		None | Some('F') => {
			let res =
				require_unscoped_file_access(&app, tn_id, &query.subject_id, &auth, &tenant_id_tag)
					.await?;
			file_entry_id = Some(res.file_view.entry_id);
		}
		// A user subject: "which files is this user shared into" — their own share map, so
		// without this gate any member could enumerate anyone's.
		Some('U') => {
			// A share link or via-embed carries the tenant's id_tag without being the tenant.
			let impostor = abac::names_tenant_without_being_it(&auth, &tenant_id_tag);
			let is_self = !impostor && auth.id_tag.as_ref() == subject_id;
			let is_tenant = abac::is_tenant_self(&auth, &tenant_id_tag);
			if !is_self && !is_tenant && !cloudillo_core::roles::is_leader(&auth.roles) {
				warn!(
					subject = %auth.id_tag,
					target = %subject_id,
					"Share-by-subject listing denied - self, tenant account or leader required"
				);
				return Err(Error::PermissionDenied);
			}
		}
		// A link subject: the subject_id IS a bearer credential. Tenant account only.
		Some('L') => {
			if !abac::is_tenant_self(&auth, &tenant_id_tag) {
				warn!(
					subject = %auth.id_tag,
					"Share-by-subject listing denied - link subjects are the tenant account's"
				);
				return Err(Error::PermissionDenied);
			}
		}
		Some(other) => {
			return Err(Error::ValidationError(format!("unsupported subjectType '{other}'")));
		}
	}

	// Link subjects are stored hashed; the caller presents the code.
	let link_hash =
		(query.subject_type == Some('L')).then(|| cloudillo_types::hasher::ref_hash(subject_id));
	let mut entries = app
		.meta_adapter
		.list_share_entries_by_subject(
			tn_id,
			query.subject_type,
			file_entry_id.as_deref().or(link_hash.as_deref()).unwrap_or(subject_id),
			Some(limit + 1),
			after_id,
		)
		.await?;
	let next = share_page(&mut entries, limit);

	let response = ApiResponse::with_next(entries, next);
	Ok((StatusCode::OK, Json(response)))
}

// vim: ts=4
