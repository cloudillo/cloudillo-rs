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
use cloudillo_types::types::{AccessLevel, ScopeSet, TokenScope, delegated_scope, scope_for_log};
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
			let validation = state.auth_adapter.validate_api_key(&token).await.map_err(|e| {
				warn!("Tenant API key validation failed: {:?}", e);
				Error::PermissionDenied
			})?;

			// Verify API key belongs to requested tenant
			if validation.tn_id != tn_id {
				warn!(
					"API key tenant mismatch: key belongs to {:?} but request is for {:?}",
					validation.tn_id, tn_id
				);
				return Err(Error::PermissionDenied);
			}
			if api_key_refused_by_mfa(&state, &validation).await? {
				return Err(Error::PermissionDenied);
			}

			AuthCtx {
				tn_id: validation.tn_id,
				id_tag: validation.id_tag,
				roles: validation.roles.map(|r| crate::roles::parse_roles(&r)).unwrap_or_default(),
				scope: validation.scopes,
				anonymous: false,
				hat: None,
				exp: None,
				auth_time: validation.auth_time,
			}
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
/// field the handler fills only for the tenant account itself (`abac::is_tenant_account`),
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
							async {
								let validation = state.auth_adapter.validate_api_key(token).await?;
								// Verify API key belongs to requested tenant
								if validation.tn_id != tn_id
									|| api_key_refused_by_mfa(&state, &validation).await?
								{
									return Ok(Err(Error::PermissionDenied));
								}
								Ok(Ok(AuthCtx {
									tn_id: validation.tn_id,
									id_tag: validation.id_tag,
									roles: validation
										.roles
										.map(|r| crate::roles::parse_roles(&r))
										.unwrap_or_default(),
									scope: validation.scopes,
									anonymous: false,
									hat: None,
									exp: None,
									auth_time: validation.auth_time,
								}))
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
			tn_id: TnId(1),
			id_tag: "alice.example.com".into(),
			roles: roles.iter().map(|r| Box::from(*r)).collect(),
			scope: scope.map(Box::from),
			anonymous: false,
			hat: None,
			exp: None,
			auth_time: None,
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
