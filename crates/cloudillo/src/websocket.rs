// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! WebSocket upgrade handlers
//!
//! Routes WebSocket connections to appropriate protocol handlers:
//! - `/ws/bus` - Notification bus (presence, typing, actions, events)
//! - `/ws/file-changes` - `filesChanged` hints for a scoped device API key
//! - `/ws/rtdb/:file_id` - Real-time database changes for a file
//! - `/ws/crdt/:doc_id` - Collaborative document editing

use axum::{
	extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
	extract::{ConnectInfo, Path, RawQuery, State},
	http::HeaderMap,
	response::Response,
};
use cloudillo_types::extract::Query;
use futures::{FutureExt, SinkExt, StreamExt};
use serde::Deserialize;
use std::net::SocketAddr;
use tokio::sync::broadcast::error::RecvError;

use crate::crdt;
use crate::rtdb;
use cloudillo_core::OptionalAuth;
use cloudillo_core::audit;
use cloudillo_core::extract::IdTag;
use cloudillo_core::file_access::{self, FileAccessError};
use cloudillo_core::middleware::{WsLiveness, WsRecheck, ws_auth_live};
use cloudillo_core::ws_bus::{self, BusMessage};
use cloudillo_types::auth_adapter::{AuditCategory, AuditEvent, AuthCtx};
use cloudillo_types::meta_adapter::{CreateFile, FileStatus, FileView};
use cloudillo_types::types::{AccessLevel, ScopeSet, TokenScope};
use cloudillo_types::utils::{normalize_id_tag, random_id};

/// Record `access.doc.open` once per accepted connection (gated by the `access` category).
/// `actor` is the asserted identity: `None` for a guest or an anonymous share-link token.
async fn audit_doc_open(
	app: &crate::app::App,
	tn_id: u32,
	actor: Option<&str>,
	addr: &SocketAddr,
	details: serde_json::Value,
) {
	let ev = AuditEvent {
		tn_id: Some(crate::types::TnId(tn_id)),
		details: Some(details),
		..AuditEvent::new(AuditCategory::Access, "access.doc.open", "success")
	};
	audit::record_by(app, ev, actor, addr).await;
}

/// `access.doc.open` details for a CRDT socket (`crdt`) or side-channel write (`crdt-update`).
fn crdt_audit_details(
	doc_id: &str,
	content_id: &str,
	level: AccessLevel,
	read_only: bool,
	kind: &str,
) -> serde_json::Value {
	serde_json::json!({
		"fileId": doc_id,
		"contentId": content_id,
		"access": level.as_str(),
		"readOnly": read_only,
		"kind": kind,
	})
}

/// Maximum size of a single inbound WebSocket frame.
///
/// axum/tungstenite default to 16 MiB frames and 64 MiB messages, which is far
/// more than any legitimate CRDT update / RTDB transaction / bus event and lets
/// a single connection pin large buffers. These caps bound per-connection
/// memory while staying generous enough for large collaborative documents.
/// It is also the CRDT socket's whole-message cap and must equal `crdt::LARGE_UPDATE_BYTES`,
/// so larger updates go to [`post_crdt_update`]. The client mirrors it as `WS_UPDATE_MAX`
/// (`libs/crdt/src/large-update-socket.ts`).
const WS_MAX_FRAME_SIZE: usize = crdt::LARGE_UPDATE_BYTES; // 4 MiB

/// Maximum size of a reassembled inbound WebSocket message (bus, RTDB, file changes; the CRDT
/// socket uses [`WS_MAX_FRAME_SIZE`] instead).
const WS_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024; // 16 MiB

/// Apply the conservative frame/message size caps to a WebSocket upgrade.
/// Oversized frames/messages cause tungstenite to close the socket.
fn limit_ws(ws: WebSocketUpgrade) -> WebSocketUpgrade {
	ws.max_frame_size(WS_MAX_FRAME_SIZE).max_message_size(WS_MAX_MESSAGE_SIZE)
}

/// Query parameters for WebSocket file access endpoints
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccessQuery {
	/// Requested access mode: "read", "comment" or "write"
	/// - "read": Force read-only mode (even if user has write permission)
	/// - "comment": Require comment permission
	/// - "write": Require write permission (reject if user only has read)
	/// - None: Use computed access level based on permissions
	///
	/// Read through [`AccessQuery::mode`], which falls back to `access`.
	pub mode: Option<String>,
	/// Pre-rename name of `mode`, still sent by stale cached bundles (and alongside `mode` by
	/// current clients, for older servers). Not a serde alias: an alias rejects a query that
	/// carries both. Without it a stale bundle's forced read-only would be silently dropped.
	// Drop once no client sends access= any more
	pub access: Option<String>,
	/// Container file_id when opening an embedded file (caps access by share entry)
	pub via: Option<String>,
	/// Opt in to the RTDB presence channel: `presence=true`.
	///
	/// Presence is connection-level, never a subscription — the flag is fixed for the
	/// socket's lifetime, which is what makes reconnect correct by construction: the
	/// URL carries it, so a reconnect re-enables presence and gets a fresh roster.
	/// `get_ws_crdt` shares this struct and ignores the field; CRDT awareness is
	/// always on there.
	#[serde(default, deserialize_with = "de_flag")]
	pub presence: bool,
	/// CRDT only: the epoch of the content the client holds, `new` if it holds nothing, `none`
	/// if its content has no epoch. Clients that predate epochs send nothing.
	pub epoch: Option<String>,
	/// CRDT only: lock the document for a conversion. The value is a nonce chosen by the client
	/// (see [`crdt::valid_nonce`]), which it repeats in the convert request.
	pub convert: Option<String>,
	/// With `convert`: close other people's connections too (`force=1`).
	#[serde(default, deserialize_with = "de_flag")]
	pub force: bool,
}

impl AccessQuery {
	/// Requested access mode: `mode=`, else the legacy `access=`.
	pub fn mode(&self) -> Option<&str> {
		self.mode.as_deref().or(self.access.as_deref())
	}
}

/// Query-string bool that also takes the legacy `1` (stale bundles send `presence=1`);
/// anything else is false rather than a 400 for the whole query.
fn de_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
	Ok(matches!(String::deserialize(d)?.as_str(), "1" | "true"))
}

/// Helper to close WebSocket with error code
async fn close_with_error(mut socket: WebSocket, code: u16, reason: &'static str) {
	let _ = socket
		.send(Message::Close(Some(CloseFrame { code, reason: reason.into() })))
		.await;
	let _ = socket.close().await;
}

/// Create WebSocket close response for unauthenticated requests
fn ws_close_unauthenticated(ws: WebSocketUpgrade) -> Response {
	ws.on_upgrade(|socket| close_with_error(socket, 4401, "Unauthorized - authentication required"))
}

/// Determine final access level based on query parameter and computed access
///
/// Returns `Ok(AccessLevel)` or `Err(())` if write access was requested but not available
fn resolve_access(query: &AccessQuery, computed: AccessLevel) -> Result<AccessLevel, ()> {
	match query.mode() {
		Some("read") => Ok(AccessLevel::Read), // Force read-only
		Some("comment") => {
			// Comment requested: allow if computed is Comment or higher
			if computed.can_comment() { Ok(AccessLevel::Comment) } else { Err(()) }
		}
		Some("write") => {
			// Write requested: only if computed is Write or better
			if computed.can_write() { Ok(AccessLevel::Write) } else { Err(()) }
		}
		_ => Ok(computed), // Use computed access
	}
}

/// Validate a store file_id (`s~{app_id}` format)
///
/// Returns:
/// - `Ok(Some(app_id))` — valid store ID
/// - `Ok(None)` — not a store ID (no `s~` prefix)
/// - `Err(())` — has `s~` prefix but invalid app_id
fn validate_store_id(file_id: &str) -> Result<Option<&str>, ()> {
	let Some(app_id) = file_id.strip_prefix("s~") else {
		return Ok(None);
	};

	if app_id.is_empty() || app_id.len() > 64 {
		return Err(());
	}

	// External app format: name@domain
	if app_id.contains('@') {
		let parts: Vec<&str> = app_id.splitn(2, '@').collect();
		if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
			return Err(());
		}
		// Name part: alphanumeric + hyphens/underscores, starts with letter
		let name = parts[0];
		let first = name.as_bytes()[0];
		if !first.is_ascii_lowercase() {
			return Err(());
		}
		if !name
			.bytes()
			.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
		{
			return Err(());
		}
		// Domain part: basic check for valid hostname chars
		if !parts[1]
			.bytes()
			.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
		{
			return Err(());
		}
		return Ok(Some(app_id));
	}

	// Internal app format: alphanumeric + hyphens/underscores, starts with letter or `_`
	let first = app_id.as_bytes()[0];
	if !first.is_ascii_lowercase() && first != b'_' {
		return Err(());
	}
	if !app_id
		.bytes()
		.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
	{
		return Err(());
	}

	Ok(Some(app_id))
}

/// Auto-create a store file record if it does not already exist
///
/// Store files (`s~{app_id}`) are lazily created on first WebSocket connection.
/// The `file_tp` is set based on the endpoint ("RTDB" or "CRDT").
/// Creation is idempotent — concurrent calls for the same file_id are safe.
async fn ensure_store_file(
	app: &crate::app::App,
	tn_id: crate::types::TnId,
	store_file_id: &str,
	file_tp: &str,
	app_id: &str,
) -> Result<(), FileAccessError> {
	// Check if file already exists
	match app.meta_adapter.read_file(tn_id, store_file_id).await {
		Ok(Some(_)) => return Ok(()),
		Ok(None) => {} // Proceed to create
		Err(e) => return Err(FileAccessError::InternalError(e.to_string())),
	}

	// Create store file — idempotent (create_file with explicit file_id)
	let create_opts = CreateFile {
		file_id: Some(store_file_id.into()),
		file_tp: Some(file_tp.into()),
		content_type: "application/json".into(),
		file_name: app_id.into(),
		status: Some(FileStatus::Active),
		..Default::default()
	};

	match app.meta_adapter.create_file(tn_id, create_opts).await {
		Ok(_) => {
			cloudillo_core::search_index_file(app, tn_id, store_file_id);
			Ok(())
		}
		Err(_) => {
			// Race condition: another connection may have created it concurrently
			match app.meta_adapter.read_file(tn_id, store_file_id).await {
				Ok(Some(_)) => Ok(()),
				_ => Err(FileAccessError::InternalError("Failed to create store file".into())),
			}
		}
	}
}

/// Validate a meta database file_id (`{parent_file_id}~meta` format)
///
/// Returns:
/// - `Some(parent_file_id)` — valid meta ID, returns the parent file_id
/// - `None` — not a meta ID (no `~meta` suffix)
fn validate_meta_id(file_id: &str) -> Option<&str> {
	file_id.strip_suffix("~meta").filter(|parent| !parent.is_empty())
}

/// Auto-create a meta database file record if it does not already exist
///
/// Meta databases (`{file_id}~meta`) store comments and other metadata
/// separate from the document content. They are lazily created on first
/// WebSocket connection. Access is inherited from the parent file.
/// Creation is idempotent — concurrent calls for the same file_id are safe.
pub async fn ensure_meta_file(
	app: &crate::app::App,
	tn_id: crate::types::TnId,
	meta_file_id: &str,
	parent_file_id: &str,
) -> Result<(), FileAccessError> {
	// Check if meta file already exists
	match app.meta_adapter.read_file(tn_id, meta_file_id).await {
		Ok(Some(_)) => return Ok(()),
		Ok(None) => {} // Proceed to create
		Err(e) => return Err(FileAccessError::InternalError(e.to_string())),
	}

	// A part joins its root's drive: the tree's channel filters must see it with the root.
	let channel = match app.meta_adapter.read_file(tn_id, parent_file_id).await {
		Ok(root) => root.and_then(|r| r.channel),
		Err(e) => return Err(FileAccessError::InternalError(e.to_string())),
	};

	// Create meta file — idempotent (create_file with explicit file_id)
	let create_opts = CreateFile {
		file_id: Some(meta_file_id.into()),
		file_tp: Some("RTDB".into()),
		content_type: "application/json".into(),
		file_name: meta_file_id.into(),
		status: Some(FileStatus::Active),
		root_id: Some(parent_file_id.into()),
		channel,
		..Default::default()
	};

	match app.meta_adapter.create_file(tn_id, create_opts).await {
		Ok(_) => {
			cloudillo_core::search_index_file(app, tn_id, meta_file_id);
			Ok(())
		}
		Err(_) => {
			// Race condition: another connection may have created it concurrently
			match app.meta_adapter.read_file(tn_id, meta_file_id).await {
				Ok(Some(_)) => Ok(()),
				_ => Err(FileAccessError::InternalError("Failed to create meta file".into())),
			}
		}
	}
}

/// Which file WebSocket endpoint is asking
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsKind {
	Crdt,
	Rtdb,
}

/// Why `ws_file_access` refused a connection
pub enum WsDeny {
	/// The file access check failed (not found / denied / internal)
	Access(FileAccessError),
	/// `?mode=` asked for more than the subject has
	WriteDenied,
	/// An `s~` store file exists with the other endpoint's type, or a meta database (`~meta`,
	/// always RTDB) was asked for as CRDT
	TypeMismatch,
	/// An `s~` id with an invalid app id
	InvalidStore,
}

impl std::fmt::Display for WsDeny {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(match self {
			WsDeny::Access(FileAccessError::NotFound) => "not_found",
			WsDeny::Access(FileAccessError::AccessDenied) => "access_denied",
			WsDeny::Access(FileAccessError::InternalError(_)) => "internal_error",
			WsDeny::WriteDenied => "write_denied",
			WsDeny::TypeMismatch => "type_mismatch",
			WsDeny::InvalidStore => "invalid_store",
		})
	}
}

impl From<WsDeny> for cloudillo_types::error::Error {
	fn from(deny: WsDeny) -> Self {
		match deny {
			WsDeny::Access(e) => Self::from(e),
			WsDeny::WriteDenied => Self::PermissionDenied,
			WsDeny::TypeMismatch => Self::Conflict("store type mismatch".into()),
			WsDeny::InvalidStore => Self::ValidationError("invalid store id".into()),
		}
	}
}

/// The close `(code, reason)` for a refusal, at connect and on a live socket's re-check alike.
fn deny_close(deny: &WsDeny) -> (u16, &'static str) {
	match deny {
		WsDeny::Access(FileAccessError::NotFound) => (4404, "File not found"),
		WsDeny::Access(FileAccessError::AccessDenied) => (4403, "Access denied"),
		WsDeny::Access(FileAccessError::InternalError(_)) => (4500, "Internal error"),
		WsDeny::WriteDenied => (4403, "Write access denied"),
		WsDeny::TypeMismatch => (4409, "Store type mismatch"),
		WsDeny::InvalidStore => (4400, "Invalid store ID"),
	}
}

fn ws_close_for_deny(ws: WebSocketUpgrade, deny: &WsDeny) -> Response {
	let (code, reason) = deny_close(deny);
	ws.on_upgrade(move |socket| close_with_error(socket, code, reason))
}

/// The 60s re-check of an open CRDT/RTDB socket ([`WsLiveness`]): `auth`'s token liveness
/// (share-link ref, session cutoff — 4401), then [`ws_file_access`] on the path's original
/// `file_id` with the connect-time query, so the level compares like for like. Guests re-run
/// only the file check.
fn ws_recheck(
	app: &crate::app::App,
	tn_id: crate::types::TnId,
	tenant_id_tag: &str,
	auth: Option<&AuthCtx>,
	file_id: &str,
	query: &AccessQuery,
	kind: WsKind,
) -> WsRecheck {
	let ctx = std::sync::Arc::new((
		app.clone(),
		tenant_id_tag.to_owned(),
		auth.cloned(),
		file_id.to_owned(),
		query.clone(),
	));
	std::sync::Arc::new(move || {
		let ctx = ctx.clone();
		async move {
			let (app, tenant, auth, file_id, query) = &*ctx;
			if let Some(auth) = auth {
				match ws_auth_live(app, auth, tenant).await {
					Ok(()) => {}
					Err(cloudillo_types::error::Error::Unauthorized) => {
						return Err((4401, "Session no longer valid"));
					}
					Err(_) => return Err((4500, "Internal error")),
				}
			}
			ws_file_access(app, tn_id, tenant, auth.as_ref(), file_id, query, kind)
				.await
				.map(|(level, ..)| level)
				.map_err(|deny| match deny {
					// An explicit `access=write` connect lost write: reconnect at the lower level
					WsDeny::WriteDenied => (4401, "Write access revoked"),
					deny => deny_close(&deny),
				})
		}
		.boxed()
	})
}

/// Lazily creates an `s~` store row ahead of [`ws_file_access`], but only for a caller who may
/// create content (unscoped, contributor or above, as `check_perm_create`); for anyone
/// else the missing row is refused there. Anything but a store id is left alone.
pub async fn ws_prepare_store(
	app: &crate::app::App,
	tn_id: crate::types::TnId,
	auth: Option<&cloudillo_types::auth_adapter::AuthCtx>,
	file_id: &str,
	kind: WsKind,
) -> Result<(), WsDeny> {
	let app_id = match validate_store_id(file_id) {
		Ok(Some(app_id)) => app_id,
		Ok(None) => return Ok(()),
		Err(()) => return Err(WsDeny::InvalidStore),
	};
	let creator =
		auth.is_some_and(|a| a.scope.is_none() && cloudillo_core::roles::is_contributor(&a.roles));
	if !creator {
		return Ok(());
	}
	let file_tp = match kind {
		WsKind::Crdt => "CRDT",
		WsKind::Rtdb => "RTDB",
	};
	ensure_store_file(app, tn_id, file_id, file_tp, app_id)
		.await
		.map_err(WsDeny::Access)
}

/// The pre-upgrade access decision for `/ws/rtdb/{id}` and `/ws/crdt/{id}`.
///
/// Pure with respect to the connection: no store/meta auto-creation (the handlers do
/// that first). A `{parent}~meta` RTDB file is checked against its parent. Guests
/// (`auth: None`) get Read; RTDB downgrades Comment to Read outside meta databases. The kept
/// original of a converted document (`kept_for`) is read-only for everybody. Meta databases are
/// refused for [`WsKind::Crdt`], by content id or entry id.
///
/// Returns the level and the resolved content id (`{content}~meta` for a meta id): an entry id
/// in the path must open the content's document, not a new one named after the entry. Also the
/// row that granted the level (the parent's for a meta id).
pub async fn ws_file_access(
	app: &crate::app::App,
	tn_id: crate::types::TnId,
	tenant_id_tag: &str,
	auth: Option<&cloudillo_types::auth_adapter::AuthCtx>,
	file_id: &str,
	query: &AccessQuery,
	kind: WsKind,
) -> Result<(AccessLevel, String, FileView), WsDeny> {
	let (store_tp, meta_parent) = match kind {
		WsKind::Crdt => ("CRDT", None),
		WsKind::Rtdb => ("RTDB", validate_meta_id(file_id)),
	};

	// Check file access (with scope for share links)
	let ctx = file_access::FileAccessCtx::from_auth(auth, tenant_id_tag);
	let result = file_access::check_file_access(
		app,
		tn_id,
		meta_parent.unwrap_or(file_id),
		&ctx,
		query.via.as_deref(),
	)
	.await
	.map_err(WsDeny::Access)?;
	// A reference (Pin / Place / FSHR) holds no content here: its document lives upstream.
	if result.file_view.upstream_tag.is_some() {
		return Err(WsDeny::Access(FileAccessError::NotFound));
	}

	// Verify store type matches endpoint
	if file_id.starts_with("s~") && result.file_view.file_tp.as_deref() != Some(store_tp) {
		return Err(WsDeny::TypeMismatch);
	}

	// A folder has no content to open.
	let Some(file_id) = result.file_view.file_id.as_deref() else {
		return Err(WsDeny::Access(FileAccessError::NotFound));
	};
	// The CRDT store keys documents by the first 24 bytes of an id, so `{id}~meta` would open
	// `{id}`'s own content, past its conversion lock and `kept_for`.
	if kind == WsKind::Crdt && validate_meta_id(file_id).is_some() {
		return Err(WsDeny::TypeMismatch);
	}
	let content_id = match meta_parent {
		Some(_) => format!("{file_id}~meta"),
		None => file_id.to_string(),
	};
	// Guests are always read-only
	if auth.is_none() {
		return Ok((AccessLevel::Read, content_id, result.file_view));
	}
	let computed = match &result.file_view.kept_for {
		Some(_) => result.access_level.min(AccessLevel::Read),
		None => result.access_level,
	};
	let al = resolve_access(query, computed).map_err(|()| WsDeny::WriteDenied)?;
	// For non-meta RTDB, downgrade Comment to Read (comment users can only write to
	// meta databases, not the main document RTDB)
	if kind == WsKind::Rtdb && meta_parent.is_none() && al == AccessLevel::Comment {
		return Ok((AccessLevel::Read, content_id, result.file_view));
	}
	Ok((al, content_id, result.file_view))
}

/// Who may open the tenant bus: the tenant account's own session, nobody else. The bus carries
/// the tenant's traffic (inbound actions, file and maintenance events), and the shell only ever
/// connects to its own tenant's bus. A member, a visitor, a scoped token or an API key (`cl_`,
/// `idp_`; no `exp`) is refused.
pub fn ws_bus_admission(a: &cloudillo_types::auth_adapter::AuthCtx, tenant_id_tag: &str) -> bool {
	a.exp.is_some() && cloudillo_core::abac::is_tenant_self(a, tenant_id_tag)
}

/// WebSocket upgrade handler for the notification bus; admission is [`ws_bus_admission`].
pub async fn get_ws_bus(
	ws: WebSocketUpgrade,
	State(app): State<crate::app::App>,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
) -> Response {
	use tracing::{debug, warn};

	debug!("WebSocket bus request");

	let ws = limit_ws(ws);
	let Some(auth_ctx) = auth else {
		warn!("Bus WebSocket rejected - no authentication");
		return ws_close_unauthenticated(ws);
	};
	if !ws_bus_admission(&auth_ctx, &tenant_id_tag) {
		warn!(subject = %auth_ctx.id_tag, "Bus WebSocket rejected - not the tenant account");
		return ws_close_for_deny(ws, &WsDeny::Access(FileAccessError::AccessDenied));
	}

	let user_id = auth_ctx.id_tag.to_string();
	let tn_id = auth_ctx.tn_id;
	debug!("Bus WebSocket authenticated: user_id={}, tn_id={}", user_id, tn_id.0);
	let liveness = WsLiveness {
		level: AccessLevel::Write,
		exp: auth_ctx.exp,
		recheck: ws_bus_recheck(&app, &auth_ctx, &tenant_id_tag),
	};
	ws.on_upgrade(move |socket| {
		ws_bus::handle_bus_connection(socket, user_id, tn_id, app, liveness)
	})
}

/// The bus's [`WsLiveness`] re-check: only token liveness ([`ws_auth_live`]); the level is
/// fixed, as admission has no file to re-check.
pub fn ws_bus_recheck(app: &crate::app::App, auth: &AuthCtx, tenant_id_tag: &str) -> WsRecheck {
	let ctx = std::sync::Arc::new((app.clone(), auth.clone(), tenant_id_tag.to_owned()));
	std::sync::Arc::new(move || {
		let ctx = ctx.clone();
		async move {
			let (app, auth, tenant) = &*ctx;
			match ws_auth_live(app, auth, tenant).await {
				Ok(()) => Ok(AccessLevel::Write),
				Err(cloudillo_types::error::Error::Unauthorized) => {
					Err((4401, "Session no longer valid"))
				}
				Err(_) => Err((4500, "Internal error")),
			}
		}
		.boxed()
	})
}

/// Who may open `/ws/file-changes`: an API key (no `exp`) whose scope holds at least one
/// delegated entry, and every delegated entry a file root or drive (capabilities and post rooms
/// may ride along) — the account's own key or a member-bound one (the middleware already bound
/// it to the host tenant). Sessions and share links (`exp`), unscoped, `idp_`, DAV,
/// notification, `apkg:` and `rfile:` keys are refused. Hints are confined to the key's scope
/// ([`hint_in_scope`]).
pub fn ws_file_changes_admission(a: &AuthCtx) -> bool {
	a.exp.is_none()
		&& a.scope.as_deref().and_then(ScopeSet::parse).is_some_and(|s| {
			!s.delegated.is_empty()
				&& s.delegated
					.iter()
					.all(|e| matches!(e, TokenScope::File { .. } | TokenScope::Drive { .. }))
		})
}

/// WebSocket upgrade handler for `filesChanged` hints; admission is
/// [`ws_file_changes_admission`]. The client refetches `GET /api/file-changes` on each hint.
pub async fn get_ws_file_changes(
	ws: WebSocketUpgrade,
	State(app): State<crate::app::App>,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
	headers: HeaderMap,
	RawQuery(query): RawQuery,
) -> Response {
	use tracing::warn;

	let ws = limit_ws(ws);
	let Some(auth_ctx) = auth else {
		warn!("File-changes WebSocket rejected - no authentication");
		return ws_close_unauthenticated(ws);
	};
	if !ws_file_changes_admission(&auth_ctx) {
		warn!(subject = %auth_ctx.id_tag, "File-changes WebSocket rejected - not a scoped tenant key");
		return ws_close_for_deny(ws, &WsDeny::Access(FileAccessError::AccessDenied));
	}

	// The raw key, the same way `authenticate` reads it, for the periodic revocation recheck.
	let token = match headers.get("Authorization").and_then(|h| h.to_str().ok()) {
		Some(h) => h.strip_prefix("Bearer ").map(|t| t.trim().to_string()),
		None => {
			cloudillo_core::middleware::extract_token_from_query(query.as_deref().unwrap_or(""))
		}
	};
	let Some(token) = token else {
		return ws_close_unauthenticated(ws);
	};

	ws.on_upgrade(move |socket| {
		handle_file_changes_connection(socket, auth_ctx, tenant_id_tag, token, app)
	})
}

/// How often an open `/ws/file-changes` socket rechecks that its key still exists unchanged.
const KEY_RECHECK: std::time::Duration = std::time::Duration::from_mins(5);

/// Whether a `filesChanged` broadcast (`data.entries`) concerns a key scoped by `auth.scope`:
/// some entry lies in a live folder of one of its `file:` roots, or, when it has a drive entry,
/// is readable under the whole scope (`check_file_access` resolves roots and drives alike).
/// No entries means "location unknown": true. Errors and NotFound fail closed.
async fn hint_in_scope(
	app: &crate::app::App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	data: &serde_json::Value,
) -> bool {
	let entries: Vec<&str> = data["entries"]
		.as_array()
		.map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
		.unwrap_or_default();
	if entries.is_empty() {
		return true;
	}
	let Some(scope) = auth.scope.as_deref() else { return false };
	// one ancestry walk per hint per socket (DirCache memoized); batch if
	// file-change sockets get numerous.
	let drives = file_access::has_drive_entry(Some(scope));
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	for id in entries {
		if matches!(file_access::within_scope_folder(app, auth.tn_id, scope, id).await, Ok(true)) {
			return true;
		}
		if drives
			&& let Ok(r) = file_access::check_file_access(app, auth.tn_id, id, &ctx, None).await
			&& r.access_level.can_read()
		{
			return true;
		}
	}
	false
}

/// Forward the tenant's `filesChanged` broadcasts that concern the key's scope
/// ([`hint_in_scope`]), nothing else; inbound frames are dropped. Closes once the key is
/// revoked or its scope changed, checked every [`KEY_RECHECK`].
async fn handle_file_changes_connection(
	socket: WebSocket,
	auth_ctx: AuthCtx,
	tenant_id_tag: Box<str>,
	token: String,
	app: crate::app::App,
) {
	use cloudillo_core::ws_broadcast::FILE_CHANGES_SLOT;
	let tn_id = auth_ctx.tn_id;
	let mut last_checked = std::time::Instant::now();
	let conn_id = random_id().unwrap_or_default();
	let mut rx = app.broadcast.register_user(tn_id, FILE_CHANGES_SLOT, &conn_id).await;
	let (mut tx, mut inbound) = socket.split();
	let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(30));
	// Always an empty hint, whatever the broadcast carried: the key's view of the change is
	// the feed it refetches, which `get_file_changes` confines to its scope.
	let hint = || BusMessage::new("filesChanged", serde_json::json!({})).to_ws_message().ok();

	loop {
		let frame = tokio::select! {
			msg = rx.recv() => match msg {
				Ok(m) if m.cmd == "filesChanged" => {
					if !hint_in_scope(&app, &auth_ctx, &tenant_id_tag, &m.data).await {
						continue;
					}
					hint()
				}
				Ok(_) => continue,
				// A skipped message may have been a hint; the client refetches regardless.
				Err(RecvError::Lagged(_)) => hint(),
				Err(RecvError::Closed) => break,
			},
			msg = inbound.next() => match msg {
				Some(Ok(Message::Close(_)) | Err(_)) | None => break,
				Some(Ok(_)) => continue,
			},
			_ = heartbeat.tick() => {
				if last_checked.elapsed() >= KEY_RECHECK {
					// the key check is a hash verify on the worker pool, so it runs at
					// most every 5 minutes, and a revoked key keeps its socket up to that long.
					// The shared resolver also drops a member key whose member lost `leader`.
					let live = cloudillo_core::middleware::resolve_api_key(&app, &token, tn_id)
						.await
						.is_ok_and(|v| v.scopes == auth_ctx.scope);
					if !live {
						break;
					}
					last_checked = std::time::Instant::now();
				}
				Some(Message::Ping(vec![].into()))
			}
		};
		let Some(frame) = frame else { continue };
		if tx.send(frame).await.is_err() {
			break;
		}
	}

	app.broadcast.unregister_user(tn_id, FILE_CHANGES_SLOT, &conn_id).await;
}

/// WebSocket upgrade handler for RTDB subscriptions
///
/// Route: `/ws/rtdb/:file_id`
/// Query params: `?mode=read` or `?mode=write`, `?presence=true` to opt in to the
/// presence channel.
/// Requires authentication.
/// Connects to real-time database changes for a specific file.
/// Checks file access level and passes read_only flag to connection handler.
#[expect(clippy::too_many_arguments, reason = "axum extractors")]
pub async fn get_ws_rtdb(
	ws: WebSocketUpgrade,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Path(file_id): Path<String>,
	Query(query): Query<AccessQuery>,
	State(app): State<crate::app::App>,
	crate::types::TnId(tn_id): crate::types::TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
) -> Response {
	use tracing::{info, warn};

	info!("WebSocket RTDB request for file_id: {}, mode={:?}", file_id, query.mode());

	let ws = limit_ws(ws);
	let is_guest = auth.is_none();
	let presence_enabled = query.presence;

	// Asserted identity: only a credential that names a person may be asserted as a lock
	// holder or as the author of per-user file activity. A share-link token has no `sub`,
	// so `AuthCtx::id_tag` fell back to `iss` — the tenant OWNER — and passing that down
	// would let an untrusted visitor take, hold and break hard locks as the owner. A
	// `file:`-scoped token minted for a signed-in user (cloudillo-auth `?via=`) is NOT
	// anonymous and keeps its real identity.
	//
	// Canonicalised here rather than downstream: this is the RTDB lock owner and is
	// matched byte-exact, while `record_file_access` normalises internally — the two must
	// not disagree.
	let identity_id_tag = auth
		.as_ref()
		.filter(|ctx| !ctx.anonymous)
		.map(|ctx| normalize_id_tag(&ctx.id_tag).into_owned());

	let user_id = auth.as_ref().map(|a| a.id_tag.to_string()).unwrap_or_default();
	let user_tn_id = auth.as_ref().map_or(crate::types::TnId(tn_id), |a| a.tn_id);

	let kind = WsKind::Rtdb;
	if let Err(deny) =
		ws_prepare_store(&app, crate::types::TnId(tn_id), auth.as_ref(), &file_id, kind).await
	{
		warn!("RTDB WebSocket rejected ({}): user={}, file={}", deny, user_id, file_id);
		return ws_close_for_deny(ws, &deny);
	}

	let (access_level, content_id, _) = match ws_file_access(
		&app,
		crate::types::TnId(tn_id),
		&tenant_id_tag,
		auth.as_ref(),
		&file_id,
		&query,
		kind,
	)
	.await
	{
		Ok(res) => res,
		Err(deny) => {
			warn!("RTDB WebSocket rejected ({}): user={}, file={}", deny, user_id, file_id);
			return ws_close_for_deny(ws, &deny);
		}
	};
	let liveness = WsLiveness {
		level: access_level,
		exp: auth.as_ref().and_then(|a| a.exp),
		recheck: ws_recheck(
			&app,
			crate::types::TnId(tn_id),
			&tenant_id_tag,
			auth.as_ref(),
			&file_id,
			&query,
			kind,
		),
	};

	// Auto-create meta database for authenticated users, once access is granted.
	// Meta DBs ({parent_content_id}~meta) store comments and metadata
	if !is_guest
		&& let Some(parent_id) = validate_meta_id(&content_id)
		&& let Err(e) =
			ensure_meta_file(&app, crate::types::TnId(tn_id), &content_id, parent_id).await
	{
		return ws_close_for_deny(ws, &WsDeny::Access(e));
	}
	info!(
		"RTDB WebSocket ({}): user={}, file={}",
		access_level.as_str(),
		if is_guest { "*guest" } else { &user_id },
		file_id
	);
	audit_doc_open(
		&app,
		tn_id,
		identity_id_tag.as_deref(),
		&addr,
		serde_json::json!({
			"fileId": file_id,
			"contentId": content_id,
			"access": access_level.as_str(),
			"kind": "rtdb",
		}),
	)
	.await;
	ws.on_upgrade(move |socket| {
		// `identity_id_tag`, deliberately *not* `is_guest` — that only governs meta-file
		// auto-creation above, and a `file:{id}:W` share-link visitor keeps write access while
		// losing only the asserted identity.
		rtdb::handle_rtdb_connection(
			socket,
			identity_id_tag,
			content_id,
			app,
			user_tn_id,
			access_level,
			presence_enabled,
			liveness,
		)
	})
}

/// WebSocket upgrade handler for CRDT documents
///
/// Route: `/ws/crdt/:doc_id`
/// Query params: `?mode=read` or `?mode=write`
/// Supports authenticated and guest (unauthenticated) access.
/// Guest access is read-only and only allowed for public files.
/// Checks file access level and passes read_only flag to connection handler.
/// `convert=<nonce>[&force=1]` locks the document for a conversion while the socket is open; it
/// needs a document that the caller may convert (4403, see `convert::check_convertible`), and a
/// valid nonce (4400).
#[expect(clippy::too_many_arguments, reason = "axum extractors")]
pub async fn get_ws_crdt(
	ws: WebSocketUpgrade,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Path(doc_id): Path<String>,
	Query(query): Query<AccessQuery>,
	State(app): State<crate::app::App>,
	crate::types::TnId(tn_id): crate::types::TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
) -> Response {
	use tracing::{info, warn};

	info!("WebSocket CRDT request for doc_id: {}, mode={:?}", doc_id, query.mode());

	// Whole messages capped at one frame (4 MiB), so a fragmented message cannot reach the
	// 16 MiB cap; larger updates use the HTTP side channel (spooled; permit only for apply).
	let ws = limit_ws(ws).max_message_size(WS_MAX_FRAME_SIZE);
	let is_guest = auth.is_none();

	// Awareness identity: only a credential that names a person may be asserted on the
	// wire. A share-link token has no `sub`, so `AuthCtx::id_tag` fell back to `iss` —
	// the tenant OWNER — and stamping that would make an untrusted visitor appear as the
	// document owner in everyone's roster. A `file:`-scoped token minted for a signed-in
	// user (cloudillo-auth `?via=`) is NOT anonymous and keeps its real identity.
	//
	// Canonicalised here rather than downstream: this is the identity peers see and is
	// matched byte-exact against what `record_file_access` normalises internally — the
	// two must not disagree.
	let awareness_id_tag = auth
		.as_ref()
		.filter(|ctx| !ctx.anonymous)
		.map(|ctx| normalize_id_tag(&ctx.id_tag).into_owned());

	let user_id = auth.as_ref().map(|a| a.id_tag.to_string()).unwrap_or_default();

	let kind = WsKind::Crdt;
	if let Err(deny) =
		ws_prepare_store(&app, crate::types::TnId(tn_id), auth.as_ref(), &doc_id, kind).await
	{
		warn!("CRDT WebSocket rejected ({}): user={}, file={}", deny, user_id, doc_id);
		return ws_close_for_deny(ws, &deny);
	}

	let (access_level, content_id, view) = match ws_file_access(
		&app,
		crate::types::TnId(tn_id),
		&tenant_id_tag,
		auth.as_ref(),
		&doc_id,
		&query,
		kind,
	)
	.await
	{
		Ok(res) => res,
		Err(deny) => {
			warn!("CRDT WebSocket rejected ({}): user={}, doc={}", deny, user_id, doc_id);
			return ws_close_for_deny(ws, &deny);
		}
	};
	let liveness = WsLiveness {
		level: access_level,
		exp: auth.as_ref().and_then(|a| a.exp),
		recheck: ws_recheck(
			&app,
			crate::types::TnId(tn_id),
			&tenant_id_tag,
			auth.as_ref(),
			&doc_id,
			&query,
			kind,
		),
	};
	// CRDT: only Write-or-better can edit; Comment (and a guest's Read) is read-only
	let read_only = !access_level.can_write();
	// `holder_tag`, not `awareness_id_tag`: an owner session has no `sub` but is a person.
	let holder_tag = auth
		.as_ref()
		.and_then(AuthCtx::holder_tag)
		.map(|tag| normalize_id_tag(tag).into_owned());
	if let Some(nonce) = &query.convert {
		let allowed = match auth.as_ref().filter(|_| holder_tag.is_some()) {
			Some(auth) => {
				let tn_id = crate::types::TnId(tn_id);
				crate::convert::check_convertible(
					&app,
					tn_id,
					&tenant_id_tag,
					auth,
					access_level,
					&view,
				)
				.await
			}
			None => Err(cloudillo_types::error::Error::PermissionDenied),
		};
		if let Err(e) = allowed {
			warn!("CRDT conversion rejected ({}): user={}, doc={}", e, user_id, doc_id);
			return ws_close_for_deny(ws, &WsDeny::WriteDenied);
		}
		if !crdt::valid_nonce(nonce) {
			return ws.on_upgrade(|socket| close_with_error(socket, 4400, "Invalid convert nonce"));
		}
	}
	info!(
		"CRDT WebSocket ({}): user={}, doc={}",
		if read_only { "read-only" } else { "read-write" },
		if is_guest { "*guest" } else { &user_id },
		doc_id
	);
	audit_doc_open(
		&app,
		tn_id,
		awareness_id_tag.as_deref(),
		&addr,
		crdt_audit_details(&doc_id, &content_id, access_level, read_only, "crdt"),
	)
	.await;
	ws.on_upgrade(move |socket| {
		// `awareness_id_tag`, deliberately *not* `is_guest`: a `file:{id}:W` share-link
		// visitor keeps write access while losing only the asserted identity.
		crdt::handle_crdt_connection(
			socket,
			awareness_id_tag,
			holder_tag,
			content_id,
			app,
			// The request tenant: the middleware refuses tokens issued for another one.
			crate::types::TnId(tn_id),
			read_only,
			query.epoch,
			query.convert.map(|nonce| crdt::LockRequest { nonce, force: query.force }),
			liveness,
		)
	})
}

/// A side-channel update body: in memory (small) or spooled to `tmp_dir` (large).
pub(crate) enum UpdateBody {
	Memory(axum::body::Bytes),
	Spooled(crate::file::TempFileGuard),
}

/// Read a `crdt-update` or `convert` body against its `Content-Length`: 411 without one, 413 over
/// `LARGE_HTTP_MAX`, 400 if the body is shorter or longer. Over `LARGE_UPDATE_BYTES` it is
/// spooled to `tmp_dir` without a large-apply permit, so a slow upload holds only the caller's own
/// slots: the user's for `crdt-update`; the document's and one of the user's `CONVERTS_PER_USER`
/// for `convert`, which bounds it by `crdt::CONVERT_MAX`.
#[allow(clippy::result_large_err)] // axum early-return `Response`, error path only
pub(crate) async fn read_update_body(
	app: &crate::app::App,
	headers: &HeaderMap,
	body: axum::body::Body,
) -> Result<UpdateBody, Response> {
	use axum::http::{StatusCode, header};
	use axum::response::IntoResponse;
	use cloudillo_types::error::Error;

	let declared = headers
		.get(header::CONTENT_LENGTH)
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.parse::<usize>().ok());
	let Some(declared) = declared else {
		return Err(StatusCode::LENGTH_REQUIRED.into_response());
	};
	if declared > crdt::LARGE_HTTP_MAX {
		return Err(StatusCode::PAYLOAD_TOO_LARGE.into_response());
	}
	let bad_length = || Error::ValidationError("body shorter or longer than Content-Length".into());
	if declared > crdt::LARGE_UPDATE_BYTES {
		use futures::TryStreamExt;
		let guard = crate::file::TempFileGuard::scratch(&app.opts.tmp_dir, "crdt", ".upd")
			.map_err(IntoResponse::into_response)?;
		// Mapped first: unmapped, a client abort would become a 502 `NetworkError`.
		let stream = body.into_data_stream().map_err(|_| bad_length());
		match crate::file::write_capped(guard.path(), stream, declared as u64, |_| {}).await {
			Ok(Some(n)) if n == declared as u64 => Ok(UpdateBody::Spooled(guard)),
			// More bytes than declared is a bad length too: 413 is only for the declared size.
			Ok(_) => Err(bad_length().into_response()),
			Err(e) => Err(e.into_response()),
		}
	} else {
		match axum::body::to_bytes(body, declared).await {
			// hyper errors on a short body over the wire; a body that just ends early does not
			Ok(data) if data.len() == declared => Ok(UpdateBody::Memory(data)),
			_ => Err(bad_length().into_response()),
		}
	}
}

/// Bring an [`UpdateBody`] into memory. A spooled one first waits (without bound) for a
/// large-apply permit, which bounds how many large updates sit in memory at once.
#[allow(clippy::result_large_err)] // axum early-return `Response`, error path only
pub(crate) async fn load_update_body(
	body: UpdateBody,
) -> Result<(axum::body::Bytes, Option<tokio::sync::SemaphorePermit<'static>>), Response> {
	use axum::response::IntoResponse;
	use cloudillo_types::error::Error;

	match body {
		UpdateBody::Memory(data) => Ok((data, None)),
		UpdateBody::Spooled(guard) => {
			let permit = crdt::large_apply_permit().await.map_err(IntoResponse::into_response)?;
			let data = tokio::fs::read(guard.path())
				.await
				.map_err(|e| Error::from(e).into_response())?;
			drop(guard);
			Ok((axum::body::Bytes::from(data), Some(permit)))
		}
	}
}

/// `POST /api/files/{id}/crdt-update` — the side channel for a Yjs update too large for a
/// `/ws/crdt` frame. The body is a y-sync message (Update or SyncStep2); the doc must be open
/// on this node.
///
/// `?epoch=` is the epoch of the content the client holds, as on `/ws/crdt`. 409
/// `E-CRDT-REPLACED` if it does not match the document's, 409 `E-CORE-CONFLICT` if the doc is not
/// open here; 503 while the doc is being converted.
///
/// Signed-in writers only (anonymous share-link writers keep the WS path). One request per
/// user at a time (429). See [`read_update_body`] for the `Content-Length` contract; a large
/// body is spooled with no permit and only the apply takes one.
///
/// No `ws_prepare_store`: an open doc already has its store row (the socket's upgrade made
/// it), so a refused request must not create one. The apply runs in its own task, so a client
/// disconnect cannot cancel it between store and broadcast.
#[expect(clippy::too_many_arguments, reason = "axum extractors")]
pub async fn post_crdt_update(
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Path(doc_id): Path<String>,
	Query(query): Query<AccessQuery>,
	State(app): State<crate::app::App>,
	tn_id: crate::types::TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
	headers: HeaderMap,
	body: axum::body::Body,
) -> Response {
	use axum::http::StatusCode;
	use axum::response::IntoResponse;
	use cloudillo_types::error::Error;

	// `names_holder`, not `!anonymous`: an owner session is sub-less too.
	let Some(auth) = auth.filter(AuthCtx::names_holder) else {
		return Error::Unauthorized.into_response();
	};
	let deny = |deny: WsDeny| -> Response {
		tracing::warn!("CRDT update rejected ({}): user={}, doc={}", deny, auth.id_tag, doc_id);
		Error::from(deny).into_response()
	};
	let (level, content_id, _) = match ws_file_access(
		&app,
		tn_id,
		&tenant_id_tag,
		Some(&auth),
		&doc_id,
		&query,
		WsKind::Crdt,
	)
	.await
	{
		Ok((level, ..)) if !level.can_write() => return deny(WsDeny::WriteDenied),
		Ok(res) => res,
		Err(d) => return deny(d),
	};
	let id_tag = normalize_id_tag(&auth.id_tag).into_owned();
	// Held until the apply finishes.
	let Some(slot) = crdt::http_update_slot(tn_id, crdt::HttpSlot::User(id_tag.clone())) else {
		return StatusCode::TOO_MANY_REQUESTS.into_response();
	};
	// Refuse before reading a body that could only be refused.
	if !crdt::doc_is_open(tn_id, &content_id).await {
		return Error::Conflict("document is not open on this node".into()).into_response();
	}
	let body = match read_update_body(&app, &headers, body).await {
		Ok(b) => b,
		Err(r) => return r,
	};
	// Audited once the body is in, before any permit wait.
	audit_doc_open(
		&app,
		tn_id.0,
		Some(&id_tag),
		&addr,
		crdt_audit_details(&doc_id, &content_id, level, false, "crdt-update"),
	)
	.await;
	// Before the spawn, so a disconnect while waiting for the permit drops the request.
	let (data, permit) = match load_update_body(body).await {
		Ok(v) => v,
		Err(r) => return r,
	};
	let applied = tokio::spawn(async move {
		let _held = (permit, slot);
		let epoch = query.epoch.as_deref();
		crdt::apply_http_update(&app, tn_id, &content_id, id_tag, epoch, data).await
	})
	.await;
	match applied {
		Ok(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
		Ok(Err(e)) => e.into_response(),
		Err(_) => Error::Internal("CRDT update task failed".into()).into_response(),
	}
}

#[cfg(test)]
mod tests {
	use super::{AccessQuery, ws_bus_admission, ws_file_changes_admission};
	use cloudillo_types::auth_adapter::AuthCtx;
	use cloudillo_types::types::{Timestamp, TnId};

	fn ctx(scope: Option<&str>, exp: Option<Timestamp>, roles: &[&str]) -> AuthCtx {
		AuthCtx {
			scope: scope.map(Box::from),
			exp,
			..AuthCtx::subject(
				TnId(1),
				"alice.idp.test",
				roles.iter().map(|r| Box::from(*r)).collect(),
			)
		}
	}

	#[test]
	fn bus_admits_only_the_tenant_account() {
		let exp = Some(Timestamp::from_now(60));
		let host = "alice.idp.test";
		// The account's own session.
		assert!(ws_bus_admission(&ctx(None, exp, &["leader"]), host));
		// An `idp_` key on its own IdP host (no scope, no expiry, no roles); a key or an
		// API key of the account (no expiry); a scoped token.
		assert!(!ws_bus_admission(&ctx(None, None, &[]), host));
		assert!(!ws_bus_admission(&ctx(None, None, &["leader"]), host));
		assert!(!ws_bus_admission(&ctx(Some("file:f1~x:R"), exp, &["leader"]), host));
		// Another tenant's session, a leader or moderator there included.
		assert!(!ws_bus_admission(&ctx(None, exp, &["leader"]), "club.test"));
		assert!(!ws_bus_admission(&ctx(None, exp, &["moderator"]), "club.test"));
	}

	#[test]
	fn file_changes_admits_only_scoped_keys() {
		let exp = Some(Timestamp::from_now(60));
		// File- and drive-scoped API keys (no expiry); the middleware bound them to the host.
		for s in ["file:f1~x:R", "file:*:R", "file:__root__:W", "file:*:R,notifications:read"] {
			assert!(ws_file_changes_admission(&ctx(Some(s), None, &["leader"])), "{s}");
		}
		// A share link and a session carry `exp`.
		assert!(!ws_file_changes_admission(&ctx(Some("file:f1~x:R"), exp, &[])));
		assert!(!ws_file_changes_admission(&ctx(None, exp, &["leader"])));
		// An unscoped tenant key; an `idp_` key (no scope, no expiry, no roles).
		assert!(!ws_file_changes_admission(&ctx(None, None, &["leader"])));
		assert!(!ws_file_changes_admission(&ctx(None, None, &[])));
		// Keys without a file or drive entry, and a malformed scope.
		for s in [
			"carddav:read",
			"notifications:read",
			"apkg:publish",
			"rfile:bob.example:f1~x:R",
			"bogus",
			"",
		] {
			assert!(!ws_file_changes_admission(&ctx(Some(s), None, &["leader"])), "{s}");
		}
	}

	fn query(q: &str) -> AccessQuery {
		let uri: axum::http::Uri = format!("/ws?{q}").parse().unwrap();
		axum::extract::Query::<AccessQuery>::try_from_uri(&uri).unwrap().0
	}

	#[test]
	fn access_query_accepts_legacy_and_new_forms() {
		let q = query("access=read&presence=1");
		assert_eq!(q.mode(), Some("read"));
		assert!(q.presence);
		let q = query("mode=write&presence=true");
		assert_eq!(q.mode(), Some("write"));
		assert!(q.presence);
		let q = query("mode=read&access=read");
		assert_eq!(q.mode(), Some("read"));
		let q = query("token=x");
		assert_eq!(q.mode(), None);
		assert!(!q.presence);
		assert_eq!(q.epoch, None);
		assert_eq!(query("mode=write&epoch=none").epoch.as_deref(), Some("none"));
		assert!(q.convert.is_none() && !q.force);
		let q = query("mode=write&convert=nonce-aaaa&force=1");
		assert_eq!(q.convert.as_deref(), Some("nonce-aaaa"));
		assert!(q.force);
	}
}

// vim: ts=4
