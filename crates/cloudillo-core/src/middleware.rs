// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Custom middlewares

use crate::extract::RequestId;
use crate::extract::{Auth, IdTag};
use crate::prelude::*;
use axum::{
	body::Body,
	extract::State,
	http::{Request, header, response::Response},
	middleware::Next,
};
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::types::{
	AccessLevel, DriveTarget, ScopeSet, TokenScope, delegated_scope, scope_for_log,
};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Tenant API key prefix (validated by auth adapter)
const TENANT_API_KEY_PREFIX: &str = "cl_";

/// IDP API key prefix (validated by identity provider adapter)
const IDP_API_KEY_PREFIX: &str = "idp_";

/// API key type for routing to correct validation adapter
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiKeyType {
	/// Tenant API key (cl_ prefix) - validated by auth adapter
	Tenant,
	/// IDP API key (idp_ prefix) - validated by identity provider adapter
	Idp,
}

/// Check if a token is an API key and return its type
fn get_api_key_type(token: &str) -> Option<ApiKeyType> {
	if token.starts_with(TENANT_API_KEY_PREFIX) {
		Some(ApiKeyType::Tenant)
	} else if token.starts_with(IDP_API_KEY_PREFIX) {
		Some(ApiKeyType::Idp)
	} else {
		None
	}
}

// Type aliases for permission check middleware components
pub type PermissionCheckInput =
	(State<App>, Auth, axum::extract::Path<String>, Request<Body>, Next);
pub type PermissionCheckOutput =
	Pin<Box<dyn Future<Output = Result<axum::response::Response, Error>> + Send>>;

/// Wrapper struct for permission check middleware factories
///
/// This struct wraps a closure that implements the permission check middleware pattern.
/// It takes a static permission action string and returns a middleware factory function.
#[derive(Clone)]
pub struct PermissionCheckFactory<F>
where
	F: Fn(
			State<App>,
			Auth,
			axum::extract::Path<String>,
			Request<Body>,
			Next,
		) -> PermissionCheckOutput
		+ Clone
		+ Send
		+ Sync,
{
	handler: F,
}

impl<F> PermissionCheckFactory<F>
where
	F: Fn(
			State<App>,
			Auth,
			axum::extract::Path<String>,
			Request<Body>,
			Next,
		) -> PermissionCheckOutput
		+ Clone
		+ Send
		+ Sync,
{
	pub fn new(handler: F) -> Self {
		Self { handler }
	}

	pub fn call(
		&self,
		state: State<App>,
		auth: Auth,
		path: axum::extract::Path<String>,
		req: Request<Body>,
		next: Next,
	) -> PermissionCheckOutput {
		(self.handler)(state, auth, path, req, next)
	}
}

/// Extract token from query parameters
pub fn extract_token_from_query(query: &str) -> Option<String> {
	for param in query.split('&') {
		if param.starts_with("token=") {
			let token = param.strip_prefix("token=")?;
			if !token.is_empty() {
				// For JWT tokens, just use as-is (they don't contain special chars that need decoding)
				// URL decoding is typically only needed for form-encoded data
				return Some(token.to_string());
			}
		}
	}
	None
}

/// Owner/leader gate. Must be layered *after* `require_auth`, which installs `Auth`.
///
/// *Delegated* credentials — share links, apkg-publish and `rfile:` keys — are rejected
/// before the role check: tenant API keys are minted with the *full* owner role set
/// regardless of their `scopes` column, so a role test alone would let one through.
///
/// A scope list carrying at least one capability (`carddav:*` / `caldav:*` /
/// `notifications:*`) is deliberately not rejected here, whatever its delegated
/// entry — `crate::scope::scope_permits` already confined every entry fail-closed in
/// `require_auth`, and a second rejection would 403 a key on its own routes (a DAV key
/// on pim, `notifications:read` on `GET /api/notifications`, `notifications:push` on the
/// subscription routes). Any lone delegated entry is rejected, and so is a malformed list.
pub async fn require_leader(
	Auth(auth_ctx): Auth,
	req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	require_role(&auth_ctx, crate::roles::is_leader, "leader")?;
	Ok(next.run(req).await)
}

/// Moderator gate: [`require_leader`] with the bar lowered to `moderator` (the notification
/// inbox, which moderators work from). Same scope rule.
pub async fn require_moderator(
	Auth(auth_ctx): Auth,
	req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	require_role(&auth_ctx, crate::roles::is_moderator, "moderator")?;
	Ok(next.run(req).await)
}

/// The scope rule of [`require_leader`], then the role test `has_role`.
fn require_role(auth_ctx: &AuthCtx, has_role: fn(&[Box<str>]) -> bool, role: &str) -> ClResult<()> {
	let scope_passes = auth_ctx
		.scope
		.as_deref()
		.is_none_or(|s| ScopeSet::parse(s).is_some_and(|set| !set.caps.is_empty()));
	if !scope_passes {
		warn!(
			subject = %auth_ctx.id_tag,
			scope = ?auth_ctx.scope.as_deref().map(scope_for_log),
			role,
			"Role permission denied - delegated token or malformed scope"
		);
		return Err(Error::PermissionDenied);
	}
	if !has_role(&auth_ctx.roles) {
		warn!(subject = %auth_ctx.id_tag, roles = ?auth_ctx.roles, role, "Role permission denied");
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// The tenant account itself. Must be layered *after* `require_auth`.
///
/// Strictly stronger than [`require_leader`]: on a community tenant `leader` is held by
/// ordinary member profiles, who are not the account. Credentials that authenticate *as*
/// the tenant — an auth API key, a passkey enrollment — must be behind this, not that.
pub async fn require_tenant_self(
	Auth(auth_ctx): Auth,
	req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	let id_tag = req
		.extensions()
		.get::<IdTag>()
		.ok_or_else(|| Error::Internal("IdTag not found in request extensions".into()))?
		.0
		.clone();
	crate::abac::require_tenant_self(&auth_ctx, &id_tag, "tenant credentials")?;
	Ok(next.run(req).await)
}

/// Whether [`authenticate`] applies [`crate::scope::scope_permits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeGate {
	/// Normal protected-API behaviour.
	Enforce,
	/// The scope-agnostic tier — see [`require_auth_public_data`].
	Skip,
}

/// An `idp_` key manages identities from its IdP's host, which is the identity's parent domain
/// (the IdP splits an identity at its first dot). Anywhere else (the identity's own tenant, a
/// community it belongs to) the key is not that identity's credential.
fn idp_key_on_its_host(key_id_tag: &str, host: &str) -> bool {
	key_id_tag
		.split_once('.')
		.is_some_and(|(label, parent)| !label.is_empty() && parent == host)
}

/// Full credential validation for the protected API surface.
///
/// Validates all three credential families (`cl_` tenant API key, `idp_` key,
/// JWT), resolves the tenant, and — under [`ScopeGate::Enforce`] — applies
/// [`crate::scope::scope_permits`]. On success `Auth` is installed in the
/// request extensions.
///
/// The [`ScopeGate`] is the **only** difference between [`require_auth`] and
/// [`require_auth_public_data`]; both delegate here so the validation itself can
/// never drift between them. Keep both wrappers one-line delegations — inlining
/// either body is what would silently drop token validation from one tier.
async fn authenticate(
	state: App,
	mut req: Request<Body>,
	next: Next,
	gate: ScopeGate,
) -> ClResult<Response<Body>> {
	// Extract IdTag from request extensions (inserted by webserver)
	let id_tag = req
		.extensions()
		.get::<IdTag>()
		.ok_or_else(|| {
			warn!("IdTag not found in request extensions");
			Error::PermissionDenied
		})?
		.clone();

	// Convert IdTag to TnId via database lookup
	let tn_id = state.auth_adapter.read_tn_id(&id_tag.0).await.map_err(|_| {
		warn!("Failed to resolve tenant ID for id_tag: {}", id_tag.0);
		Error::PermissionDenied
	})?;

	// Try to get token from Authorization header first
	let token = if let Some(auth_header) =
		req.headers().get("Authorization").and_then(|h| h.to_str().ok())
	{
		if let Some(token) = auth_header.strip_prefix("Bearer ") {
			token.trim().to_string()
		} else {
			warn!(
				header_len = auth_header.len(),
				"Authorization header present but doesn't start with 'Bearer '"
			);
			return Err(Error::PermissionDenied);
		}
	} else {
		// Fallback: try to get token from query parameter (for WebSocket)
		let query_token = extract_token_from_query(req.uri().query().unwrap_or(""));
		if query_token.is_none() {
			warn!("No Authorization header and no token query parameter found");
		}
		query_token.ok_or(Error::PermissionDenied)?
	};

	// Validate token based on type
	let claims = match get_api_key_type(&token) {
		Some(ApiKeyType::Tenant) => {
			// Validate tenant API key (cl_ prefix)
			let validation = resolve_api_key(&state, &token, tn_id).await.map_err(|e| {
				warn!("Tenant API key validation failed: {:?}", e);
				Error::PermissionDenied
			})?;
			touch_api_key(&state, &validation, req.extensions()).await;

			AuthCtx::from_api_key(validation)
		}
		Some(ApiKeyType::Idp) => {
			// Validate IDP API key (idp_ prefix)
			let idp_adapter = state.idp_adapter.as_ref().ok_or_else(|| {
				warn!("IDP API key used but Identity Provider not available");
				Error::Unauthorized
			})?;

			let auth_id_tag = idp_adapter
				.verify_api_key(&token)
				.await
				.map_err(|e| {
					warn!("IDP API key validation error: {:?}", e);
					Error::PermissionDenied
				})?
				.ok_or_else(|| {
					warn!("IDP API key validation failed: key not found or expired");
					Error::PermissionDenied
				})?;

			// Only on its IdP's host: on the identity's own tenant it would name the tenant
			// without being it, and elsewhere it is not that identity's credential either.
			if !idp_key_on_its_host(&auth_id_tag, &id_tag.0) {
				warn!(id_tag = %auth_id_tag, host = %id_tag.0, "IDP API key refused off its IdP's host");
				return Err(Error::PermissionDenied);
			}

			AuthCtx {
				tn_id, // From request host lookup
				id_tag: auth_id_tag.into(),
				roles: Box::new([]), // IDP keys don't have roles
				scope: None,
				anonymous: false,
				hat: None,
				exp: None,
				// IdP keys are not session-derived: each use counts as a fresh login
				auth_time: Some(Timestamp::now()),
				api_key: None,
			}
		}
		None => {
			// Validate JWT token (existing flow)
			state.auth_adapter.validate_access_token(tn_id, &id_tag.0, &token).await?
		}
	};
	share_link_live(&state, &claims).await?;
	session_live(&state, &claims, &id_tag.0).await?;

	// Enforce scope restrictions centrally and fail-closed: a scope string the
	// matcher doesn't recognise grants nothing anywhere (see `crate::scope`).
	if gate == ScopeGate::Enforce
		&& !crate::scope::scope_permits(claims.scope.as_deref(), req.method(), req.uri().path())
	{
		warn!(
			scope = ?claims.scope.as_deref().map(scope_for_log),
			path = %req.uri().path(),
			"Scoped token denied access to non-matching endpoint"
		);
		let refusal = KeyRefusal::of(&claims, &req);
		if let Some(refusal) = refusal {
			refusal.record(&state, &claims).await;
		}
		return Err(Error::PermissionDenied);
	}

	req.extensions_mut().insert(Auth(claims));

	Ok(next.run(req).await)
}

/// Unscoped tenant API keys (full-owner login tokens minted without a second factor) are
/// refused when the account has TOTP enrolled, or under `auth.mfa=required`.
pub async fn unscoped_key_refused(app: &App, tn_id: TnId) -> ClResult<bool> {
	Ok(app.auth_adapter.get_totp(tn_id).await?.is_some()
		|| app.settings.get_string(cloudillo_types::types::SHARED_TN, "auth.mfa").await?
			== "required")
}

/// [`unscoped_key_refused`] applied to a presented key. Scoped keys, DAV app passwords
/// included, stay usable. A read error propagates, so this fails closed.
pub async fn api_key_refused_by_mfa(
	app: &App,
	validation: &cloudillo_types::auth_adapter::ApiKeyValidation,
) -> ClResult<bool> {
	if validation.scopes.is_some() {
		return Ok(false);
	}
	let refused = unscoped_key_refused(app, validation.tn_id).await?;
	if refused {
		warn!(
			key_id = validation.key_id,
			"Unscoped API key refused: auth.mfa=required or TOTP enrolled"
		);
	}
	Ok(refused)
}

/// A member-bound or `community`-owned key's scope: `file:` (no share-link ref) and drive
/// entries and/or `messages:post:~{room}` entries, at least one in all, no capabilities. A
/// community key also refuses `file:*` (it would reach rooms the minting leader never entered).
/// Checked at mint, on PATCH and on every use; anything else grants nothing (fail closed).
pub fn key_scope_ok(set: &ScopeSet, community: bool) -> bool {
	set.caps.is_empty()
		&& (!set.delegated.is_empty() || !set.post_channels.is_empty())
		&& set.delegated.iter().all(|ts| match ts {
			TokenScope::File { ref_id, .. } => ref_id.is_none(),
			TokenScope::Drive { drive, .. } => !(community && matches!(drive, DriveTarget::All)),
			_ => false,
		})
}

/// The member's live, expanded roles — `Some` only if they still hold `leader`. Read errors and
/// missing profiles give `None` (fail closed).
pub async fn live_leader_roles(app: &App, tn_id: TnId, id_tag: &str) -> Option<String> {
	let roles = app.meta_adapter.read_profile_roles(tn_id, id_tag).await.ok()??;
	let expanded = crate::roles::expand_roles(&roles);
	crate::roles::is_leader(&crate::roles::parse_roles(&expanded)).then_some(expanded)
}

/// Record a resolved key's use with the request's client IP. `ConnectInfo` already holds the
/// proxy-aware client (`rate_limit::extractors::rewrite_client_ip` runs ahead of routing).
/// Best effort: the adapter logs a failed write and the request goes on. Takes the request's
/// extensions, not the request, so the future stays `Send` (`Body` is not `Sync`).
/// Skips the write (and the writer lock) when the key was touched from the same IP within the
/// last 60s; the adapter's `WHERE` guard still covers concurrent requests.
pub async fn touch_api_key(
	app: &App,
	key: &cloudillo_types::auth_adapter::ApiKeyValidation,
	ext: &axum::http::Extensions,
) {
	let ip = ext
		.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
		.map(|c| c.0.ip().to_string());
	let fresh = key.last_used_at.is_some_and(|t| t.0 >= Timestamp::now().0 - 60)
		&& key.last_used_ip.as_deref() == ip.as_deref();
	if !fresh {
		let _ = app.auth_adapter.touch_api_key(key.key_id, ip.as_deref()).await;
	}
}

/// How long one key's refusal suppresses that key's further refusals in the audit.
const KEY_REFUSAL_DEDUPE: Duration = Duration::from_mins(10);

// Process-local and capped; a restart or >10k distinct refusals re-audits early.
/// Key id → when its refusal was last audited.
type KeyRefusalCache = lru::LruCache<i64, std::time::Instant>;

/// Longest request path an `auth.apikey.refused` row stores, in bytes.
const MAX_REFUSAL_PATH: usize = 128;
/// Longest request method an `auth.apikey.refused` row stores, in bytes.
const MAX_REFUSAL_METHOD: usize = 16;
static KEY_REFUSALS: std::sync::LazyLock<parking_lot::Mutex<KeyRefusalCache>> =
	std::sync::LazyLock::new(|| {
		parking_lot::Mutex::new(lru::LruCache::new(
			std::num::NonZeroUsize::new(10_000).unwrap_or(std::num::NonZeroUsize::MIN),
		))
	});

/// A `scope_permits` refusal of an API-key request, copied out of the request so nothing
/// borrowed from it (`Body` is not `Sync`) lives across the audit write.
struct KeyRefusal {
	key_id: i64,
	method: Box<str>,
	path: Box<str>,
	addr: Option<std::net::SocketAddr>,
}

/// `s` cut to at most `max` bytes, on a char boundary.
fn clip(s: &str, max: usize) -> &str {
	let mut i = max.min(s.len());
	while !s.is_char_boundary(i) {
		i -= 1;
	}
	s.get(..i).unwrap_or_default()
}

impl KeyRefusal {
	/// `Some` only for key traffic whose key was not refused in the last [`KEY_REFUSAL_DEDUPE`].
	/// Path and method are truncated ([`MAX_REFUSAL_PATH`], [`MAX_REFUSAL_METHOD`]).
	fn of(claims: &AuthCtx, req: &Request<Body>) -> Option<Self> {
		let key_id = claims.api_key.as_ref()?.key_id;
		let now = std::time::Instant::now();
		let mut seen = KEY_REFUSALS.lock();
		if seen.get(&key_id).is_some_and(|at| now.duration_since(*at) < KEY_REFUSAL_DEDUPE) {
			return None;
		}
		seen.put(key_id, now);
		drop(seen);
		let method = req.method().as_str();
		let path = req.uri().path();
		let addr = req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>();
		Some(Self {
			key_id,
			method: clip(method, MAX_REFUSAL_METHOD).into(),
			path: clip(path, MAX_REFUSAL_PATH).into(),
			addr: addr.map(|c| c.0),
		})
	}

	/// Write `auth.apikey.refused` (details `{keyId, method, path}`) under the key's tenant.
	async fn record(self, app: &App, claims: &AuthCtx) {
		use cloudillo_types::auth_adapter::{AuditCategory, AuditEvent};
		let details = serde_json::json!({
			"keyId": self.key_id,
			"method": &*self.method,
			"path": &*self.path,
		});
		let ev = AuditEvent {
			tn_id: Some(claims.tn_id),
			actor: Some(claims.id_tag.clone()),
			details: Some(details),
			..AuditEvent::new(AuditCategory::Auth, "auth.apikey.refused", "fail")
		};
		match self.addr {
			Some(addr) => crate::audit::record_by(app, ev, Some(&claims.id_tag), &addr).await,
			None => crate::audit::record(app, ev).await,
		}
	}
}

/// Validate a `cl_` key for `host_tn_id`: the one path every key use goes through. Checks the
/// tenant match and the MFA rule; a member-bound key (`sub`) also needs a valid member scope and
/// a member who is still `leader` — its roles are re-read from the live profile on every use. A
/// community-owned key must still pass [`key_scope_ok`]: it is never unscoped. A member key's
/// file roots are capped at the member's live access ([`member_live_scopes`]).
pub async fn resolve_api_key(
	app: &App,
	token: &str,
	host_tn_id: TnId,
) -> ClResult<cloudillo_types::auth_adapter::ApiKeyValidation> {
	let mut validation = app.auth_adapter.validate_api_key(token).await?;
	if validation.tn_id != host_tn_id {
		warn!(
			"API key tenant mismatch: key belongs to {:?} but request is for {:?}",
			validation.tn_id, host_tn_id
		);
		return Err(Error::PermissionDenied);
	}
	if api_key_refused_by_mfa(app, &validation).await? {
		return Err(Error::PermissionDenied);
	}
	let community = &*validation.kind == cloudillo_types::auth_adapter::API_KEY_KIND_COMMUNITY;
	if community || validation.sub.is_some() {
		let set = validation.scopes.as_deref().and_then(ScopeSet::parse);
		if !set.is_some_and(|set| key_scope_ok(&set, community)) {
			warn!(
				key_id = validation.key_id,
				community, "Member/community API key refused: bad scope"
			);
			return Err(Error::PermissionDenied);
		}
	}
	if let Some(sub) = validation.sub.clone() {
		let Some(roles) = live_leader_roles(app, validation.tn_id, &sub).await else {
			warn!(key_id = validation.key_id, "Member API key refused: member is not a leader");
			return Err(Error::PermissionDenied);
		};
		let parsed = crate::roles::parse_roles(&roles);
		let Some(scopes) = member_live_scopes(app, &validation, &sub, &parsed).await? else {
			warn!(key_id = validation.key_id, "Member API key refused: no file root still reached");
			return Err(Error::PermissionDenied);
		};
		validation.scopes = Some(scopes.into());
		validation.roles = Some(roles.into());
	}
	Ok(validation)
}

/// A member key's scope list, each `file:` root capped at the member's live access to it:
/// lowered, or dropped once they lost it. Drive and post entries pass as they are (they only
/// narrow the member). `None` when nothing is left.
// One access lookup per file root per request; cache per (key, root) if it shows up.
async fn member_live_scopes(
	app: &App,
	validation: &cloudillo_types::auth_adapter::ApiKeyValidation,
	sub: &str,
	roles: &[Box<str>],
) -> ClResult<Option<String>> {
	use crate::file_access::{self, FileAccessCtx};
	let scopes = validation.scopes.as_deref().unwrap_or_default();
	if ScopeSet::parse(scopes).is_some_and(|set| set.file_roots().next().is_none()) {
		return Ok(Some(scopes.to_owned()));
	}
	let tenant_id_tag = app.auth_adapter.read_id_tag(validation.tn_id).await?;
	let ctx = FileAccessCtx {
		user_id_tag: sub,
		tenant_id_tag: &tenant_id_tag,
		user_roles: roles,
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let mut entries = Vec::new();
	for entry in scopes.split(',').map(str::trim) {
		match TokenScope::parse(entry) {
			Some(TokenScope::File { file_id, access, .. }) => {
				let held =
					file_access::check_file_access(app, validation.tn_id, &file_id, &ctx, None)
						.await
						.ok()
						.map(|r| r.access_level);
				if let Some(c) = held.and_then(|h| file_access::scope_char_within(access, h)) {
					entries.push(format!("file:{file_id}:{c}"));
				}
			}
			_ => entries.push(entry.to_owned()),
		}
	}
	Ok((!entries.is_empty()).then(|| entries.join(",")))
}

pub async fn require_auth(
	State(state): State<App>,
	req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	authenticate(state, req, next, ScopeGate::Enforce).await
}

/// Like [`require_auth`], but **skips the scope gate**. It relaxes *scope*, never
/// *validity*: an expired, forged, wrong-tenant or unparseable token is rejected here
/// exactly as `require_auth` rejects it.
///
/// # The admission rule — read before mounting anything here
///
/// > **Mount a route under this layer only if every field of its response is already
/// > obtainable without authentication elsewhere.**
///
/// That rule is what makes the admission safe, and the admission is total: *any* valid
/// credential reaches this tier with **no** scope filtering. Exhaustively —
///
/// - every `file:{file_id}:{R|C|W}` share-link token,
/// - every `apkg:publish` token,
/// - every `carddav:*` / `caldav:*` capability key,
/// - every scope string [`crate::scope::scope_permits`] does **not** recognise — the
///   case it exists to fail closed on, since tenant API keys are minted with the full
///   owner role set regardless of their `scopes` column,
/// - and every scope family added in future, admitted the day it is added with no diff
///   touching this file.
///
/// The share-link token is the worked example because it is the most adversarial: a
/// credential handed to an untrusted third party for one document, which
/// `scope_permits` otherwise confines to `/api/files/**`, `/api/uploads/**`,
/// `/api/variants/**`, `/api/search` and the CRDT/RTDB sockets. Mounting a route here hands that third party the route, with no
/// ABAC behind it unless the compose site adds one.
///
/// It exists because [`crate::scope::scope_permits`] is a central path list, and growing
/// it is how a scope quietly widens: the list drifts away from the routes it governs and
/// no reviewer of a route change ever sees it. Expressing the relaxation as a mount puts
/// the decision in the diff that adds the route, and leaves `scope.rs` untouched — so
/// every other `/api/profiles/*` route stays denied to a file-scoped token.
///
/// The mounted set is pinned by
/// `crate::routes::protected::tests::public_data_tier_holds_exactly_the_admitted_tables`
/// in the `cloudillo` crate. Currently: `GET /api/profiles/batch` — the reduced 4-field
/// profile projection, which is `GET /api/me` minus `keys`, plus an owner-only `badges`
/// field the handler fills only for the tenant account itself (`abac::is_tenant_self`),
/// never for a scoped or share-link token.
pub async fn require_auth_public_data(
	State(state): State<App>,
	req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	authenticate(state, req, next, ScopeGate::Skip).await
}

/// The `(file_id, ref_id, access)` of a share-link token: a `file:` scope carrying a ref id.
fn share_link_scope(auth: &AuthCtx) -> Option<(String, String, AccessLevel)> {
	// `delegated_scope` is `ScopeSet::single`: a share link is always the only entry.
	match auth.scope.as_deref().and_then(delegated_scope)? {
		TokenScope::File { file_id, ref_id: Some(ref_id), access } => {
			Some((file_id, ref_id, access))
		}
		_ => None,
	}
}

/// A share-link token (a `file:` scope carrying its ref id, `ref_hash(code)`, never the code)
/// lives only as long as its ref: gone, expired, or downgraded below the token's level is
/// `Unauthorized`. The scope's hash is the refs key, so it goes to `get_ref` unchanged.
// One PK lookup per link request; LRU by ref_id invalidated on ref PATCH/DELETE if it shows
// in profiles.
async fn share_link_live(app: &App, auth: &AuthCtx) -> ClResult<()> {
	let Some((file_id, ref_id, access)) = share_link_scope(auth) else {
		return Ok(());
	};
	let now = Timestamp::now();
	let live = app.meta_adapter.get_ref(auth.tn_id, &ref_id).await?.is_some_and(|r| {
		r.expires_at.is_none_or(|e| e.0 > now.0)
			&& AccessLevel::from_perm_char(r.access_level.unwrap_or('R')) >= access
	});
	if live {
		Ok(())
	} else {
		warn!(
			tn_id = %auth.tn_id.0, file_id = %file_id,
			"Share-link token refused: its ref is gone, expired or downgraded"
		);
		Err(Error::Unauthorized)
	}
}

/// A token naming the tenant itself — an owner session, or a scoped token minted from one
/// (iframe/app `file:` tokens copy the session's `auth_time`) — that began before the tenant's
/// `sessions_valid_after` (set by password change/reset and "sign out everywhere") is
/// `Unauthorized`. Strict, in whole seconds: a token minted in the cutoff's second survives.
/// Share links (bound to their ref by [`share_link_live`]), federated visitors and API keys
/// (`auth_time` = now) are never cut.
async fn session_live(app: &App, auth: &AuthCtx, tenant: &str) -> ClResult<()> {
	if auth.id_tag.as_ref() != tenant || share_link_scope(auth).is_some() {
		return Ok(());
	}
	let Some(cutoff) = app.auth_adapter.get_sessions_valid_after(auth.tn_id).await? else {
		return Ok(());
	};
	if auth.auth_time.unwrap_or(Timestamp(0)).0 < cutoff.0 {
		warn!(tn_id = %auth.tn_id.0, "Session refused: it began before sessions_valid_after");
		return Err(Error::Unauthorized);
	}
	Ok(())
}

/// The connect-time token checks ([`share_link_live`], [`session_live`]) again, for the
/// periodic re-check of an open CRDT/RTDB socket. `Unauthorized` means close 4401.
pub async fn ws_auth_live(app: &App, auth: &AuthCtx, tenant: &str) -> ClResult<()> {
	share_link_live(app, auth).await?;
	session_live(app, auth, tenant).await
}

/// How often an open CRDT/RTDB socket re-runs its access decision ([`WsLiveness::lost`]).
const WS_RECHECK: Duration = Duration::from_mins(1);

/// An open socket's current access level, or the close `(code, reason)` it must end with.
pub type WsRecheck = Arc<
	dyn Fn() -> futures::future::BoxFuture<'static, Result<AccessLevel, (u16, &'static str)>>
		+ Send
		+ Sync,
>;

/// What an open CRDT/RTDB socket must keep proving after connect: its token has not expired,
/// and every [`WS_RECHECK`] the connect-time access decision (re-run by `recheck`) still holds.
pub struct WsLiveness {
	/// The level granted at connect; a lower re-checked level is a downgrade.
	pub level: AccessLevel,
	/// The token's `exp`; `None` (guests, API keys) arms no timer.
	pub exp: Option<Timestamp>,
	pub recheck: WsRecheck,
}

impl WsLiveness {
	/// Resolves with the close `(code, reason)` once the socket must end: 4401 at `exp` or on a
	/// downgrade (the client renews and reconnects at its new level), else the recheck's own
	/// code (4403/4404 terminal, 4500 retried). Never resolves while the socket stays valid.
	pub async fn lost(&self) -> (u16, &'static str) {
		let expiry = async {
			match self.exp {
				Some(exp) => {
					let secs = u64::try_from(exp.0.saturating_sub(Timestamp::now().0)).unwrap_or(0);
					tokio::time::sleep(Duration::from_secs(secs)).await;
				}
				None => std::future::pending::<()>().await,
			}
		};
		tokio::pin!(expiry);
		let mut tick = tokio::time::interval(WS_RECHECK);
		tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
		// The first tick is immediate, and connect has only just checked.
		tick.tick().await;
		loop {
			tokio::select! {
				() = &mut expiry => return (4401, "Token expired"),
				_ = tick.tick() => match (self.recheck)().await {
					Ok(level) if level >= self.level => {}
					Ok(_) => return (4401, "Access downgraded"),
					Err(close) => return close,
				},
			}
		}
	}
}

pub async fn optional_auth(
	State(state): State<App>,
	mut req: Request<Body>,
	next: Next,
) -> ClResult<Response<Body>> {
	// Try to extract IdTag (optional for this middleware)
	let id_tag = req.extensions().get::<IdTag>().cloned();

	// Try to get token from Authorization header first
	let token = if let Some(auth_header) =
		req.headers().get(header::AUTHORIZATION).and_then(|h| h.to_str().ok())
	{
		auth_header.strip_prefix("Bearer ").map(|token| token.trim().to_string())
	} else if req.uri().path().starts_with("/ws/")
		|| req.uri().path().starts_with("/api/files/")
		|| req.uri().path().starts_with("/api/variants/")
	{
		// Fallback: try to get token from query parameter (for WebSocket, file and variant
		// endpoints — `<img src>` cannot send a header)
		let query = req.uri().query().unwrap_or("");
		extract_token_from_query(query)
	} else {
		None
	};

	// Only validate if both id_tag and token are present
	if let (Some(id_tag), Some(ref token)) = (id_tag, token) {
		// Try to get tn_id
		match state.auth_adapter.read_tn_id(&id_tag.0).await {
			Ok(tn_id) => {
				// Try to validate token based on type
				let claims_result: Result<Result<AuthCtx, Error>, Error> =
					match get_api_key_type(token) {
						Some(ApiKeyType::Tenant) => {
							// Validate tenant API key (cl_ prefix)
							// Borrow only the extensions: capturing `req` (Body is !Sync)
							// would make this future !Send.
							let ext = req.extensions();
							async {
								let validation = resolve_api_key(&state, token, tn_id).await?;
								touch_api_key(&state, &validation, ext).await;
								Ok(Ok(AuthCtx::from_api_key(validation)))
							}
							.await
						}
						Some(ApiKeyType::Idp) => {
							// Validate IDP API key (idp_ prefix)
							if let Some(idp_adapter) = state.idp_adapter.as_ref() {
								match idp_adapter.verify_api_key(token).await {
									// Off its IdP's host: `authenticate` refuses it with 403;
									// here, like every refused credential in this tier, it is
									// a 401 — never a guest.
									Ok(Some(t)) if !idp_key_on_its_host(&t, &id_tag.0) => {
										warn!(id_tag = %t, "IDP API key refused off its IdP's host");
										Err(Error::PermissionDenied)
									}
									Ok(Some(auth_id_tag)) => Ok(Ok(AuthCtx {
										tn_id,
										id_tag: auth_id_tag.into(),
										roles: Box::new([]),
										scope: None,
										anonymous: false,
										hat: None,
										exp: None,
										// IdP keys are not session-derived: each use counts as a fresh login
										auth_time: Some(Timestamp::now()),
										api_key: None,
									})),
									Ok(None) => {
										warn!(
											"IDP API key validation failed: key not found or expired"
										);
										Err(Error::PermissionDenied)
									}
									Err(e) => {
										warn!("IDP API key validation error: {:?}", e);
										Err(e)
									}
								}
							} else {
								warn!("IDP API key used but Identity Provider not available");
								Err(Error::Unauthorized)
							}
						}
						None => {
							// Validate JWT token
							state
								.auth_adapter
								.validate_access_token(tn_id, &id_tag.0, token)
								.await
								.map(Ok)
						}
					};

				match claims_result {
					Ok(Ok(claims)) => {
						share_link_live(&state, &claims).await?;
						session_live(&state, &claims, &id_tag.0).await?;
						// Same fail-closed decision as `require_auth`, but a denial
						// here degrades to unauthenticated rather than 403.
						let allowed = crate::scope::scope_permits(
							claims.scope.as_deref(),
							req.method(),
							req.uri().path(),
						);
						if allowed {
							req.extensions_mut().insert(Auth(claims));
						} else {
							warn!(
								scope = ?claims.scope.as_deref().map(scope_for_log),
								path = %req.uri().path(),
								"Scoped token denied access in optional_auth, treating as unauthenticated"
							);
							let refusal = KeyRefusal::of(&claims, &req);
							if let Some(refusal) = refusal {
								refusal.record(&state, &claims).await;
							}
						}
					}
					// A presented token that fails validation is a 401, never a
					// silent step-down to anonymous.
					Ok(Err(e)) => {
						warn!("Token validation failed (tenant mismatch): {:?}", e);
						return Err(Error::Unauthorized);
					}
					Err(e @ (Error::Unauthorized | Error::PermissionDenied)) => {
						warn!("Token validation failed: {:?}", e);
						return Err(Error::Unauthorized);
					}
					// A backend fault is not a bad credential: surface it as such.
					Err(e) => {
						warn!("Token validation error: {:?}", e);
						return Err(e);
					}
				}
			}
			Err(e) => {
				warn!("Failed to resolve tenant ID: {:?}", e);
			}
		}
	}

	Ok(next.run(req).await)
}

/// Add or generate request ID, attach a `request` span carrying its short
/// form, and store the full id in extensions. The custom log formatter
/// (`crate::log::CloudilloFormat`) uses the `request` span's `id` field to
/// prefix every event line with `REQ:<short>`.
///
/// If the outer transport layer (see `cloudillo::webserver::create_server`)
/// has already inserted a `RequestId` extension and entered the `request` span,
/// `RequestId::install` returns a span that just re-uses the existing id.
pub async fn request_id_middleware(mut req: Request<Body>, next: Next) -> Response<Body> {
	let span = RequestId::install(&mut req);
	let request_id = req.extensions().get::<RequestId>().map(|r| r.0.clone()).unwrap_or_default();

	let mut response = {
		use tracing::Instrument;
		next.run(req).instrument(span).await
	};

	if let Ok(header_value) = request_id.parse() {
		response.headers_mut().insert("X-Request-ID", header_value);
	}
	response
}

#[cfg(test)]
mod tests {
	use super::*;
	use axum::{Router, http::StatusCode, middleware, routing::get};
	use tower::ServiceExt;

	#[test]
	fn clip_stops_at_char_boundary() {
		let path = format!("{}é", "a".repeat(127));
		assert_eq!(clip(&path, 128).len(), 127);
		assert_eq!(clip("GET", 16), "GET");
	}

	#[test]
	fn member_key_scope_is_file_and_drive_entries() {
		let member_key_scope_ok =
			|s: &str| ScopeSet::parse(s).is_some_and(|set| key_scope_ok(&set, false));
		for ok in [
			"file:*:W",
			"file:*:R",
			"file:__root__:R",
			"file:~room:W",
			"file:f1~abc:R",
			"file:f1~abc:W,file:__root__:R",
			"file:f1~abc:R,file:f1~def:W",
			"file:__root__:W,file:~room:R,file:*:R",
			"messages:post:~general",
			"messages:post:~general,messages:post:~fin",
			"file:f1~abc:R,messages:post:~general",
		] {
			assert!(member_key_scope_ok(ok), "{ok}");
		}
		for bad in [
			"",
			"bogus",
			"carddav:read",
			"apkg:publish",
			"rfile:bob.test:f1~abc:R",
			"file:*:W,notifications:read",
			"file:*:W,file:*:R",
			"file:f1~abc:R:refhash",
			"file:f1~abc:R,notifications:read",
			"file:f1~abc:R,file:f1~abc:W",
			"file:f1~abc:R,apkg:publish",
			"messages:post:~general,notifications:read",
			"messages:post:~general,apkg:publish",
			"messages:post:~general,carddav:read",
			"messages:post:~general,messages:post:~general",
		] {
			assert!(!member_key_scope_ok(bad), "{bad}");
		}
	}

	#[test]
	fn community_key_scope_shape() {
		let ok = |s: &str| ScopeSet::parse(s).is_some_and(|set| key_scope_ok(&set, true));
		for good in [
			"file:__root__:R",
			"file:~room:W",
			"file:f1~abc:W,file:__root__:R",
			"messages:post:~general",
			"file:~room:W,messages:post:~general",
		] {
			assert!(ok(good), "{good}");
		}
		for bad in [
			"",
			"file:*:R",
			"file:__root__:W,file:*:R",
			"caldav:read",
			"file:f1~abc:R,notifications:read",
			"file:f1~abc:R:refhash",
			"rfile:bob.test:f1~abc:R",
			"apkg:publish",
			"messages:post:~general,notifications:read",
			"messages:post:~general,apkg:publish",
			"messages:post:~general,file:*:R",
		] {
			assert!(!ok(bad), "{bad}");
		}
	}

	#[test]
	fn idp_key_only_on_its_idp_host() {
		assert!(idp_key_on_its_host("bob.idp.test", "idp.test"));
		assert!(!idp_key_on_its_host("idp.test", "idp.test"));
		assert!(!idp_key_on_its_host("alice.test", "club.test"));
		assert!(!idp_key_on_its_host("xidp.test", "idp.test"));
		assert!(!idp_key_on_its_host(".idp.test", "idp.test"));
		assert!(!idp_key_on_its_host("alice.b.idp.test", "idp.test"));
		assert!(idp_key_on_its_host("alice.b.idp.test", "b.idp.test"));
	}

	fn auth_ctx(roles: &[&str], scope: Option<&str>) -> AuthCtx {
		AuthCtx {
			scope: scope.map(Box::from),
			..AuthCtx::subject(
				TnId(1),
				"alice.example.com",
				roles.iter().map(|r| Box::from(*r)).collect(),
			)
		}
	}

	/// Drives `require_leader` without `require_auth` or `App` state — `Auth`
	/// reads straight from request extensions (see `crate::extract`).
	async fn run_require_leader(auth: Option<AuthCtx>) -> StatusCode {
		let app: Router = Router::new()
			.route("/x", get(|| async { "ok" }))
			.layer(middleware::from_fn(require_leader));

		let mut req = Request::builder().uri("/x").body(Body::empty()).expect("build request");
		if let Some(ctx) = auth {
			req.extensions_mut().insert(Auth(ctx));
		}

		app.oneshot(req).await.expect("router responds").status()
	}

	#[tokio::test]
	async fn require_leader_allows_leader() {
		assert_eq!(run_require_leader(Some(auth_ctx(&["leader"], None))).await, StatusCode::OK);
	}

	#[tokio::test]
	async fn require_leader_denies_non_leader_roles() {
		assert_eq!(
			run_require_leader(Some(auth_ctx(&["contributor"], None))).await,
			StatusCode::FORBIDDEN
		);
	}

	#[tokio::test]
	async fn require_leader_denies_role_less_principal() {
		// The federated stranger: authenticated, but carries no roles.
		assert_eq!(run_require_leader(Some(auth_ctx(&[], None))).await, StatusCode::FORBIDDEN);
	}

	#[tokio::test]
	async fn require_leader_denies_delegated_token_with_leader_roles() {
		// Tenant API keys carry the full owner role set regardless of scope, so a
		// delegated (share-link) token must be rejected on its scope, not its roles.
		assert_eq!(
			run_require_leader(Some(auth_ctx(&["leader"], Some("file:f1~abc:W")))).await,
			StatusCode::FORBIDDEN
		);
	}

	#[tokio::test]
	async fn require_leader_allows_capability_token_with_leader_roles() {
		// A capability scope is not a delegation, so it passes on its roles;
		// `crate::scope::scope_permits` is what confines it to its own routes.
		assert_eq!(
			run_require_leader(Some(auth_ctx(&["leader"], Some("carddav:read")))).await,
			StatusCode::OK
		);
	}

	#[tokio::test]
	async fn require_leader_scope_lists() {
		for (scope, want) in [
			// A capability passes on roles, whatever the delegated entry beside it.
			("file:f1~abc:W,notifications:read,notifications:push", StatusCode::OK),
			("file:f1~abc:W,carddav:read", StatusCode::OK),
			// Lone delegations never pass, `device:` is no longer a scope kind.
			("file:f1~abc:W", StatusCode::FORBIDDEN),
			("rfile:bob.example:f1~x:W", StatusCode::FORBIDDEN),
			("device:f1~abc", StatusCode::FORBIDDEN),
			("apkg:publish", StatusCode::FORBIDDEN),
			// Malformed lists never degrade into "capability key, pass on roles".
			("carddav:read,", StatusCode::FORBIDDEN),
			("carddav:read,bogus", StatusCode::FORBIDDEN),
			("file:a:R,apkg:publish", StatusCode::FORBIDDEN),
			("nonsense", StatusCode::FORBIDDEN),
			("", StatusCode::FORBIDDEN),
		] {
			assert_eq!(
				run_require_leader(Some(auth_ctx(&["leader"], Some(scope)))).await,
				want,
				"{scope}"
			);
		}
	}

	#[tokio::test]
	async fn require_leader_denies_missing_auth() {
		// Fail closed when the `Auth` extension is absent entirely.
		assert_eq!(run_require_leader(None).await, StatusCode::FORBIDDEN);
	}

	/// Driving the real middleware needs a full `App` (adapters, DB) that no unit test
	/// here can build, so pin the half that can be pinned: *why* the permissive tier is
	/// needed at all.
	#[test]
	fn file_scope_needs_the_permissive_tier_for_the_batch_route() {
		use crate::scope::scope_permits;
		use axum::http::Method;

		let s = Some("file:f1~abc:R");

		// The whole reason `require_auth_public_data` exists: under `require_auth`
		// this request is a 403.
		assert!(!scope_permits(s, &Method::GET, "/api/profiles/batch"));

		// ...and `scope.rs` is deliberately untouched, so every other profile route
		// stays denied to a file-scoped token exactly as before.
		assert!(!scope_permits(s, &Method::GET, "/api/profiles/alice.example.com"));
		assert!(!scope_permits(s, &Method::PATCH, "/api/profiles/alice.example.com"));
		assert!(!scope_permits(s, &Method::POST, "/api/profiles/alice.example.com/refresh"));
		assert!(!scope_permits(s, &Method::POST, "/api/communities"));
		assert!(!scope_permits(s, &Method::GET, "/api/profiles"));
	}
}

// vim: ts=4
