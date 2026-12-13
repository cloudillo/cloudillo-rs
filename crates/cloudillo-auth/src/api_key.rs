// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! API Key management endpoints

use axum::{
	Json,
	extract::{ConnectInfo, Path, State},
	http::{HeaderMap, StatusCode, header},
};
use cloudillo_types::extract::{JsonBody, Query};
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::net::SocketAddr;

use crate::audit::{record_auth, verify_own_password};

use cloudillo_core::{Auth, extract::IdTag};
use cloudillo_types::{
	auth_adapter::{
		API_KEY_KIND_COMMUNITY, ApiKeyInfo, ApiKeyListFilter, AuthCtx, CreateApiKeyOptions,
		CreatedApiKey, RateTier,
	},
	types::{ApiResponse, ApiTime, ScopeSet, TokenScope},
};

use crate::prelude::*;

/// Request to create a new API key
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyReq {
	name: Option<String>,
	scopes: Option<String>,
	expires_at: Option<ApiTime>,
	/// `normal` (the default) or `bulk`, see [`parse_rate_tier`]
	rate_tier: Option<String>,
	/// Required for an unscoped key, see [`require_reauth`]
	reauth: Option<Reauth>,
}

/// Proof of presence for minting an owner credential: the password or a fresh passkey
/// assertion. No TOTP variant: unscoped keys are refused outright while TOTP is enrolled.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reauth {
	password: Option<String>,
	webauthn: Option<crate::webauthn::Assertion>,
}

/// Response for creating an API key (includes plaintext key shown only once)
#[skip_serializing_none]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApiKeyRes {
	#[serde(rename = "id")]
	key_id: String,
	key_prefix: String,
	plaintext_key: String,
	name: Option<String>,
	scopes: Option<String>,
	expires_at: Option<ApiTime>,
	created_at: ApiTime,
}

impl From<CreatedApiKey> for CreateApiKeyRes {
	fn from(created: CreatedApiKey) -> Self {
		Self {
			key_id: created.info.key_id.to_string(),
			key_prefix: created.info.key_prefix.to_string(),
			plaintext_key: created.plaintext_key.to_string(),
			name: created.info.name.map(|s| s.to_string()),
			scopes: created.info.scopes.map(|s| s.to_string()),
			expires_at: created.info.expires_at,
			created_at: created.info.created_at,
		}
	}
}

/// Response for API key list/read operations
#[skip_serializing_none]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyListItem {
	#[serde(rename = "id")]
	key_id: String,
	key_prefix: String,
	name: Option<String>,
	scopes: Option<String>,
	expires_at: Option<ApiTime>,
	last_used_at: Option<ApiTime>,
	created_at: ApiTime,
	/// The member a member-bound key acts as; absent for the account's own keys.
	sub: Option<String>,
	/// `user`, `remember` or `community` (acts as the community, any leader manages it).
	kind: String,
	/// The id_tag that minted a member-bound or community-owned key.
	created_by: Option<String>,
	/// Client IP of the last use (written at most once a minute, or when it changes).
	last_used_ip: Option<String>,
	/// `normal` or `bulk`: the key's own rate bucket.
	rate_tier: String,
}

impl From<ApiKeyInfo> for ApiKeyListItem {
	fn from(info: ApiKeyInfo) -> Self {
		Self {
			key_id: info.key_id.to_string(),
			key_prefix: info.key_prefix.to_string(),
			name: info.name.map(|s| s.to_string()),
			scopes: info.scopes.map(|s| s.to_string()),
			expires_at: info.expires_at,
			last_used_at: info.last_used_at,
			created_at: info.created_at,
			sub: info.sub.map(|s| s.to_string()),
			kind: info.kind.to_string(),
			created_by: info.created_by.map(|s| s.to_string()),
			last_used_ip: info.last_used_ip.map(|s| s.to_string()),
			rate_tier: info.rate_tier.to_string(),
		}
	}
}

/// Request to update an API key; absent fields keep their stored value
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApiKeyReq {
	#[serde(default)]
	name: Patch<String>,
	#[serde(default)]
	scopes: Patch<String>,
	#[serde(default)]
	expires_at: Patch<ApiTime>,
	/// `normal` or `bulk`; absent keeps the stored tier
	rate_tier: Option<String>,
	/// Required when dropping a key's scopes, see [`require_reauth`]
	reauth: Option<Reauth>,
}

/// Request to roll a key's secret
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollApiKeyReq {
	/// Required to roll an unscoped key, see [`require_reauth`]
	reauth: Option<Reauth>,
}

/// Validate a requested rate tier: `normal` or `bulk`.
fn parse_rate_tier(tier: Option<&str>) -> ClResult<Option<RateTier>> {
	tier.map(|t| {
		RateTier::parse(t).ok_or(Error::InvalidField {
			field: "rateTier",
			message: "rateTier must be \"normal\" or \"bulk\"".into(),
		})
	})
	.transpose()
}

/// A member or community key's tier: `bulk` is for the account's own keys only.
// No aggregate bucket per `sub`, so a leader may still mint many `normal` keys.
fn member_rate_tier(tier: Option<&str>) -> ClResult<Option<RateTier>> {
	let tier = parse_rate_tier(tier)?;
	if tier == Some(RateTier::Bulk) {
		warn!("bulk rate tier refused on a member or community key");
		return Err(Error::PermissionDenied);
	}
	Ok(tier)
}

/// An unscoped key logs in as the owner; it is refused while MFA is enrolled or required.
async fn refuse_unscoped_under_mfa(app: &App, tn_id: TnId) -> ClResult<()> {
	if cloudillo_core::middleware::unscoped_key_refused(app, tn_id).await? {
		return Err(Error::ValidationError(
			"unscoped API keys are disabled while MFA is enrolled or required".into(),
		));
	}
	Ok(())
}

/// The owner routes edit and roll only the account's own keys: a member-bound or community key
/// is managed through `/api/auth/member-api-keys`, whose rules (leader reach, no `bulk`) the
/// owner routes do not apply. Listing, reading and deleting stay open to the owner.
fn require_account_key(key: &ApiKeyInfo) -> ClResult<()> {
	if key.sub.is_some() || &*key.kind == API_KEY_KIND_COMMUNITY {
		warn!(key_id = key.key_id, "owner route refused on a member or community key");
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// A blank `scopes` is unscoped (see the adapter's `validate_api_key`), so treat it as absent.
fn non_blank(s: Option<String>) -> Option<String> {
	s.filter(|s| !s.trim().is_empty())
}

/// Merge a PATCH field against the stored value.
fn merge<T>(patch: Patch<T>, current: Option<T>) -> Option<T> {
	match patch {
		Patch::Undefined => current,
		Patch::Null => None,
		Patch::Value(v) => Some(v),
	}
}

/// `auth.remember_days` bound for an unscoped key — a full-owner credential that logs in
/// directly ("stay logged in"), so it counts as a fresh login and its `expires_at` is all that
/// bounds the session. The expiry may not pass `base + days`; 0 disables unscoped keys.
/// With `strict`, a `requested` date past the bound (plus one day: the client sends the chosen
/// date as local end of day) is refused, not rewritten, so the request and the result agree.
/// Without it (a stored date, e.g. a legacy key over the cap) the date is clamped to the bound.
async fn clamp_unscoped_expiry(
	app: &App,
	tn_id: TnId,
	base: Timestamp,
	requested: Option<Timestamp>,
	strict: bool,
) -> ClResult<Option<Timestamp>> {
	let days = app.settings.get_int(tn_id, "auth.remember_days").await?;
	if days <= 0 {
		warn!("unscoped API key refused - auth.remember_days is 0");
		return Err(Error::PermissionDenied);
	}
	let max = base.add_seconds(days.saturating_mul(86400));
	match requested {
		None => Ok(Some(max)),
		Some(t) if !strict || t <= max.add_seconds(86400) => Ok(Some(t.min(max))),
		Some(_) => Err(Error::InvalidField {
			field: "expiresAt",
			message: format!("full-access keys expire at most {days} days after creation"),
		}),
	}
}

/// Re-authenticate before minting an owner credential (an unscoped key, a passkey). An unscoped
/// key logs in as the owner and counts as a fresh login on each use, so a session age check is
/// not enough: the key itself, or a session exchanged from it, would mint its successor forever.
/// Only an interactive session (`exp` set; API-key, IdP-key and DAV contexts have none) with a
/// fresh proof passes.
pub(crate) async fn require_reauth(
	app: &App,
	addr: &SocketAddr,
	auth: &AuthCtx,
	reauth: Option<&Reauth>,
) -> ClResult<()> {
	if auth.exp.is_none() {
		warn!(subject = %auth.id_tag, "owner credential refused - not an interactive session");
		return Err(Error::PermissionDenied);
	}
	match reauth {
		Some(Reauth { password: Some(pw), webauthn: None }) => {
			let details = serde_json::json!({ "method": "password" });
			verify_own_password(app, addr, auth, pw, "auth.reauth", details).await
		}
		Some(Reauth { password: None, webauthn: Some(assertion) }) => {
			crate::webauthn::verify_reauth(app, addr, auth.tn_id, &auth.id_tag, assertion).await
		}
		_ => {
			warn!(subject = %auth.id_tag, "owner credential refused - no re-authentication");
			Err(Error::PermissionDenied)
		}
	}
}

/// Mint the "remember me" key of a login that asked for one: unscoped, named after the device,
/// bounded by `auth.remember_days`. `None` when that is 0, while MFA is enrolled or required
/// (the MFA middleware would refuse the key), or when minting fails; the login itself stands,
/// and the client reports that it could not remember the device.
pub(crate) async fn mint_remember_key(
	app: &App,
	addr: &SocketAddr,
	tn_id: TnId,
	id_tag: &str,
	name: Option<&str>,
) -> Option<String> {
	let mint = async || {
		if app.settings.get_int(tn_id, "auth.remember_days").await? <= 0
			|| cloudillo_core::middleware::unscoped_key_refused(app, tn_id).await?
		{
			return Ok(None);
		}
		let now = Timestamp::now();
		let opts = CreateApiKeyOptions {
			name: Some(name.unwrap_or("Remembered device")),
			expires_at: clamp_unscoped_expiry(app, tn_id, now, None, true).await?,
			..Default::default()
		};
		let created = app.auth_adapter.create_api_key(tn_id, opts).await?;
		// Marked so a password change/reset or "sign out everywhere" deletes it. Unmarked it
		// would be an owner key surviving those, so it must not outlive a failed mark.
		let kind = cloudillo_types::auth_adapter::API_KEY_KIND_REMEMBER;
		if let Err(e) = app.auth_adapter.set_api_key_kind(tn_id, created.info.key_id, kind).await {
			let _ = app.auth_adapter.delete_api_key(tn_id, created.info.key_id).await;
			return Err(e);
		}
		let details = serde_json::json!({
			"keyId": created.info.key_id,
			"keyPrefix": &*created.info.key_prefix,
			"remember": true,
		});
		record_auth(app, "auth.apikey.create", "success", Some(tn_id), id_tag, addr, Some(details))
			.await;
		ClResult::Ok(Some(created.plaintext_key.to_string()))
	};
	mint().await.unwrap_or_else(|e| {
		warn!(error = %e, "remember-me key not minted");
		None
	})
}

/// Parse a key's `scopes`: every entry must be known, per [`ScopeSet::parse`] (up to
/// `ScopeSet::MAX_DELEGATED` delegated entries, no target twice, exclusive kinds alone).
fn parse_scope_set(scopes: Option<&str>) -> ClResult<Option<ScopeSet>> {
	scopes
		.map(|s| {
			ScopeSet::parse(s).ok_or(Error::InvalidField {
				field: "scopes",
				message: "invalid scope list".into(),
			})
		})
		.transpose()
}

/// Every delegated entry of an API key must be bindable. `file:{id}:{R|W}` names a live (active,
/// untrashed) entry of this tenant, a folder or a single file, and carries no share-link ref.
/// `rfile:{id_tag}:{id}:{R|W}` names another context; its root is checked there, at exchange.
/// A drive scope (`file:__root__` / `file:*` / `file:~name`) names a drive of this tenant: the
/// main drive and `*` always exist, a room must exist. `rfile:` drive targets are checked remotely.
/// Every `messages:post:~{room}` entry names an existing room of this tenant.
async fn check_file_key_root(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	set: Option<&ScopeSet>,
) -> ClResult<()> {
	use cloudillo_core::file_access;
	use cloudillo_types::{meta_adapter::FileStatus, types::DriveTarget};
	// Every delegated entry must pass its own rule; the first failure refuses the key.
	for entry in set.map_or(&[][..], |s| s.delegated.as_slice()) {
		match entry {
			TokenScope::File { file_id, ref_id, .. } => {
				let live = match file_access::resolve_scope_entry(&app.meta_adapter, tn_id, file_id)
					.await
				{
					Some(view) => {
						matches!(view.status, FileStatus::Active)
							&& !file_access::in_trash(app, tn_id, &view).await?
					}
					None => false,
				};
				if ref_id.is_some() || !live {
					return Err(Error::InvalidField {
						field: "scopes",
						message: "file scope root must be an active entry, without a share ref"
							.into(),
					});
				}
			}
			TokenScope::RemoteFile { id_tag, .. } if id_tag.eq_ignore_ascii_case(tenant_id_tag) => {
				return Err(Error::InvalidField {
					field: "scopes",
					message: "remote file scope must name another context".into(),
				});
			}
			TokenScope::Drive { drive: DriveTarget::Room(name), .. } => {
				app.meta_adapter.read_channel(tn_id, name).await.map_err(|_| {
					Error::InvalidField {
						field: "scopes",
						message: "drive scope room not found".into(),
					}
				})?;
			}
			_ => {}
		}
	}
	for name in set.map_or(&[][..], |s| s.post_channels.as_slice()) {
		app.meta_adapter
			.read_channel(tn_id, name)
			.await
			.map_err(|_| Error::InvalidField {
				field: "scopes",
				message: "post scope room not found".into(),
			})?;
	}
	Ok(())
}

/// Mint core shared by `POST /api/auth/api-keys` and QR pairing: validates `opts.scopes`
/// (parse, then [`check_file_key_root`]), creates the key and audits it. Callers minting an
/// unscoped key (`scopes: None`) must gate it first (MFA, re-auth, expiry clamp), as
/// [`create_api_key`] does. `tenant_id_tag` is the context the key binds to; `id_tag` is the
/// minting actor, recorded in the audit log.
pub(crate) async fn mint_api_key(
	app: &App,
	addr: &SocketAddr,
	tn_id: TnId,
	tenant_id_tag: &str,
	id_tag: &str,
	opts: CreateApiKeyOptions<'_>,
) -> ClResult<CreatedApiKey> {
	let set = parse_scope_set(opts.scopes)?;
	check_file_key_root(app, tn_id, tenant_id_tag, set.as_ref()).await?;
	let created = app.auth_adapter.create_api_key(tn_id, opts).await?;
	record_auth(
		app,
		"auth.apikey.create",
		"success",
		Some(tn_id),
		id_tag,
		addr,
		Some(serde_json::json!({
			"keyId": created.info.key_id,
			"keyPrefix": &*created.info.key_prefix,
			"by": id_tag,
		})),
	)
	.await;
	let summary = created.info.name.as_deref().unwrap_or(&created.info.key_prefix);
	let data = serde_json::json!({
		"summary": summary,
		"keyId": created.info.key_id,
		"createdBy": id_tag,
	});
	crate::handler::notify_security(app, tn_id, "security.apikey", data).await;
	Ok(created)
}

/// POST /api/auth/api-keys - Create a new API key
pub async fn create_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<CreateApiKeyReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<CreateApiKeyRes>>)> {
	info!("Creating API key for tenant {}", auth.id_tag);

	let scopes = non_blank(req.scopes);
	let tier = parse_rate_tier(req.rate_tier.as_deref())?;
	let mut expires_at = req.expires_at.map(Timestamp::from);
	if scopes.is_none() {
		refuse_unscoped_under_mfa(&app, auth.tn_id).await?;
		// An unscoped key logs in as the owner: re-authenticate.
		require_reauth(&app, &addr, &auth, req.reauth.as_ref()).await?;
		expires_at =
			clamp_unscoped_expiry(&app, auth.tn_id, Timestamp::now(), expires_at, true).await?;
	}
	// Every API key counts as a fresh login on each use, so it carries no login time. It is
	// bounded by `expires_at`; an unscoped key also by `auth.remember_days` and re-auth to mint.
	let opts = CreateApiKeyOptions {
		name: req.name.as_deref(),
		scopes: scopes.as_deref(),
		expires_at,
		rate_tier: tier,
		..Default::default()
	};

	let created = mint_api_key(&app, &addr, auth.tn_id, &auth.id_tag, &auth.id_tag, opts).await?;

	let response_data = CreateApiKeyRes::from(created);

	info!(
		"Created API key {} ({}) for tenant {}",
		response_data.key_id, response_data.key_prefix, auth.id_tag
	);

	let response = ApiResponse::new(response_data);
	Ok((StatusCode::CREATED, Json(response)))
}

/// GET /api/auth/api-keys - List all API keys for the authenticated tenant
pub async fn list_api_keys(
	State(app): State<App>,
	Auth(auth): Auth,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<ApiKeyListItem>>>)> {
	let keys = app.auth_adapter.list_api_keys(auth.tn_id, ApiKeyListFilter::All).await?;

	let response_data: Vec<ApiKeyListItem> = keys.into_iter().map(Into::into).collect();

	let response = ApiResponse::new(response_data);
	Ok((StatusCode::OK, Json(response)))
}

/// GET /api/auth/api-keys/{key_id} - Get a specific API key
pub async fn get_api_key(
	State(app): State<App>,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
) -> ClResult<(StatusCode, Json<ApiResponse<ApiKeyListItem>>)> {
	let key = app.auth_adapter.read_api_key(auth.tn_id, key_id).await?;

	let response_data: ApiKeyListItem = key.into();

	let response = ApiResponse::new(response_data);
	Ok((StatusCode::OK, Json(response)))
}

/// PATCH /api/auth/api-keys/{key_id} - Update an API key
pub async fn update_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
	JsonBody(req): JsonBody<UpdateApiKeyReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<ApiKeyListItem>>)> {
	info!("Updating API key {} for tenant {}", key_id, auth.id_tag);

	// Merge against the stored row, then decide whether the result is unscoped. Bounded from
	// the key's creation, not from now: an unscoped key authenticates as the owner and could
	// otherwise push its own expiry forward forever.
	let tier = parse_rate_tier(req.rate_tier.as_deref())?;
	let current = app.auth_adapter.read_api_key(auth.tn_id, key_id).await?;
	require_account_key(&current)?;
	let name = merge(req.name, current.name.map(String::from));
	let was_scoped = current.scopes.as_deref().is_some_and(|s| !s.trim().is_empty());
	let scopes = non_blank(merge(req.scopes, current.scopes.map(String::from)));
	let set = parse_scope_set(scopes.as_deref())?;
	check_file_key_root(&app, auth.tn_id, &auth.id_tag, set.as_ref()).await?;
	// Only a new date is checked strictly: a legacy key stored past the cap still renames.
	let explicit = matches!(req.expires_at, Patch::Value(_));
	let mut expires_at =
		merge(req.expires_at.map(Timestamp::from), current.expires_at.map(Timestamp::from));
	if scopes.is_none() && was_scoped {
		// Dropping the scopes turns the key into an owner login: same bar as minting one.
		refuse_unscoped_under_mfa(&app, auth.tn_id).await?;
		require_reauth(&app, &addr, &auth, req.reauth.as_ref()).await?;
	}
	if scopes.is_none() {
		expires_at = clamp_unscoped_expiry(
			&app,
			auth.tn_id,
			current.created_at.into(),
			expires_at,
			explicit,
		)
		.await?;
		if expires_at.is_some_and(|t| t <= Timestamp::now()) {
			return Err(Error::ValidationError(
				"unscoped key is older than auth.remember_days; create a new key".into(),
			));
		}
	}

	let updated = app
		.auth_adapter
		.update_api_key(
			auth.tn_id,
			key_id,
			name.as_deref(),
			scopes.as_deref(),
			expires_at,
			tier.map(RateTier::as_str),
		)
		.await?;
	record_auth(
		&app,
		"auth.apikey.update",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		Some(serde_json::json!({ "keyId": key_id })),
	)
	.await;

	let response_data: ApiKeyListItem = updated.into();

	info!("Updated API key {} for tenant {}", key_id, auth.id_tag);

	let response = ApiResponse::new(response_data);
	Ok((StatusCode::OK, Json(response)))
}

/// DELETE /api/auth/api-keys/{key_id} - Delete an API key
pub async fn delete_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
) -> ClResult<StatusCode> {
	info!("Deleting API key {} for tenant {}", key_id, auth.id_tag);

	app.auth_adapter.delete_api_key(auth.tn_id, key_id).await?;
	record_auth(
		&app,
		"auth.apikey.delete",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		Some(serde_json::json!({ "keyId": key_id })),
	)
	.await;

	info!("Deleted API key {} for tenant {}", key_id, auth.id_tag);

	Ok(StatusCode::NO_CONTENT)
}

/// Roll a key's secret and audit it as `auth.apikey.roll {keyId, by}`.
async fn roll_and_audit(
	app: &App,
	addr: &SocketAddr,
	auth: &AuthCtx,
	key_id: i64,
) -> ClResult<CreateApiKeyRes> {
	let rolled = app.auth_adapter.roll_api_key(auth.tn_id, key_id).await?;
	record_auth(
		app,
		"auth.apikey.roll",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		addr,
		Some(serde_json::json!({ "keyId": key_id, "by": &*auth.id_tag })),
	)
	.await;
	info!("Rolled API key {} by {}", key_id, auth.id_tag);
	Ok(rolled.into())
}

/// POST /api/auth/api-keys/{key_id}/roll - New secret for the same key; the old one stops working
/// at once. An unscoped key logs in as the owner, so rolling it needs the same re-auth as minting.
pub async fn roll_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
	JsonBody(req): JsonBody<RollApiKeyReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<CreateApiKeyRes>>)> {
	let current = app.auth_adapter.read_api_key(auth.tn_id, key_id).await?;
	require_account_key(&current)?;
	if non_blank(current.scopes.map(String::from)).is_none() {
		require_reauth(&app, &addr, &auth, req.reauth.as_ref()).await?;
	}
	let res = roll_and_audit(&app, &addr, &auth, key_id).await?;
	Ok((StatusCode::OK, Json(ApiResponse::new(res))))
}

/// DELETE /api/auth/current-api-key - A tenant API key deletes itself.
///
/// `AuthCtx` carries no key id, so the bearer is re-validated here to find it. Only a `cl_`
/// key in the `Authorization` header qualifies; access tokens, share links, sessions and
/// `idp_` keys get 403. `scope_permits` admits this route for every valid scope set.
pub async fn delete_self_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	Auth(auth): Auth,
	headers: HeaderMap,
) -> ClResult<StatusCode> {
	let token = headers
		.get(header::AUTHORIZATION)
		.and_then(|h| h.to_str().ok())
		.and_then(|h| h.strip_prefix("Bearer "))
		.map(str::trim)
		.filter(|t| t.starts_with("cl_"))
		.ok_or(Error::PermissionDenied)?;
	let validation = app
		.auth_adapter
		.validate_api_key(token)
		.await
		.map_err(|_| Error::PermissionDenied)?;
	if validation.tn_id != auth.tn_id {
		return Err(Error::PermissionDenied);
	}

	app.auth_adapter.delete_api_key(auth.tn_id, validation.key_id).await?;
	record_auth(
		&app,
		"auth.apikey.delete",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		Some(serde_json::json!({ "keyId": validation.key_id, "self": true })),
	)
	.await;

	info!("API key {} deleted itself for tenant {}", validation.key_id, auth.id_tag);
	Ok(StatusCode::NO_CONTENT)
}

/// Request to mint a member-bound or community-owned key; `scopes` is mandatory.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateMemberApiKeyReq {
	name: Option<String>,
	scopes: Option<String>,
	expires_at: Option<ApiTime>,
	/// `"member"` (the default): the key acts as the minting leader and dies with their role.
	/// `"community"`: it acts as the community, always scoped and expiring within a year.
	owner: Option<String>,
	/// `normal` (the default) or `bulk`
	rate_tier: Option<String>,
}

/// Longest life of a community-owned key, counted from its mint.
const COMMUNITY_KEY_MAX_SECS: i64 = 365 * 86400;

/// A community-owned key must expire, at most a year after `minted`.
fn check_community_expiry(minted: Timestamp, expires_at: Option<Timestamp>) -> ClResult<()> {
	match expires_at {
		Some(t) if t <= minted.add_seconds(COMMUNITY_KEY_MAX_SECS) => Ok(()),
		_ => Err(Error::InvalidField {
			field: "expiresAt",
			message: "a community key must expire within a year of its creation".into(),
		}),
	}
}

/// Preamble of the routes on one managed key: the caller must be a leader
/// ([`require_member_leader`]) and the key their own member key or any community-owned key.
/// Returns the key, whether it is community-owned and the leader's live roles. Any other key is
/// `NotFound`, so it is not leaked.
async fn managed_key(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	key_id: i64,
) -> ClResult<(ApiKeyInfo, bool, Box<[Box<str>]>)> {
	let roles = require_member_leader(app, auth, tenant_id_tag).await?;
	let key = app.auth_adapter.read_api_key(auth.tn_id, key_id).await?;
	let community = if &*key.kind == API_KEY_KIND_COMMUNITY {
		true
	} else if key.sub.as_deref() == Some(&*auth.id_tag) {
		false
	} else {
		return Err(Error::NotFound);
	};
	Ok((key, community, roles))
}

/// A community key's stored grant must be within the calling leader's reach: re-capped at it,
/// it must come out unchanged (`validated_scope` lowers a level silently rather than failing).
async fn require_within_reach(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	roles: &[Box<str>],
	key: &ApiKeyInfo,
) -> ClResult<()> {
	let stored = key.scopes.as_deref().map(String::from);
	let capped =
		leader_capped_scopes(app, auth, tenant_id_tag, roles, stored.clone(), true).await?;
	if stored.as_deref() != Some(&*capped) {
		warn!(subject = %auth.id_tag, key_id = key.key_id, "community key beyond the leader's reach");
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// The scope list of a member-bound (`community: false`) or community-owned key, capped at the
/// calling leader's reach. The rejoined list is re-parsed by the caller ([`mint_api_key`] or the
/// PATCH), so a target collapsing onto another fails there.
/// - Shape: `middleware::key_scope_ok` (400).
/// - Each file root must be reachable by the leader; `validated_scope` caps it at their access
///   and binds a BLOB content id to its entry (403).
/// - Community keys only, since they act as the community rather than the leader: a `~room`
///   entry must be a room the leader may enter (`channels::enterable_channels`), and `__root__`
///   must be within the leader's role level on the main drive (`file_access::role_access_level`)
///   (403). The same holds for a `messages:post:~{room}` room. A member key's drive or post entry
///   only narrows the member, so it needs no check.
async fn leader_capped_scopes(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	live_roles: &[Box<str>],
	scopes: Option<String>,
	community: bool,
) -> ClResult<String> {
	use cloudillo_core::{channels, file_access, middleware};
	use cloudillo_types::types::DriveTarget;
	let shape_ok =
		|s: &str| ScopeSet::parse(s).is_some_and(|set| middleware::key_scope_ok(&set, community));
	let requested =
		non_blank(scopes).filter(|s| shape_ok(s)).ok_or_else(|| Error::InvalidField {
			field: "scopes",
			message: if community {
				"file, drive or post-channel scopes are required, without capabilities or `file:*`"
					.into()
			} else {
				"file, drive or post-channel scopes are required, without capabilities".into()
			},
		})?;
	let rooms = if community {
		channels::enterable_channels(
			app,
			auth.tn_id,
			tenant_id_tag,
			&auth.id_tag,
			live_roles,
			false,
		)
		.await?
		.unwrap_or_default()
	} else {
		Vec::new()
	};
	let mut entries = Vec::new();
	for entry in requested.split(',').map(str::trim) {
		let entry = match TokenScope::parse(entry) {
			Some(TokenScope::File { .. }) => crate::handler::validated_scope(
				app,
				auth.tn_id,
				tenant_id_tag,
				&auth.id_tag,
				live_roles,
				false,
				false,
				Some(entry),
			)
			.await?
			.ok_or(Error::PermissionDenied)?,
			Some(TokenScope::Drive { drive, access }) if community => {
				let reached = match &drive {
					DriveTarget::Main => file_access::role_access_level(live_roles) >= access,
					DriveTarget::Room(name) => {
						rooms.contains(&channels::absolute_channel(tenant_id_tag, name))
					}
					DriveTarget::All => false,
				};
				if !reached {
					warn!(subject = %auth.id_tag, scope = entry, "community key drive beyond the leader's reach");
					return Err(Error::PermissionDenied);
				}
				entry.to_owned()
			}
			None if community => match cloudillo_types::types::parse_post_channel(entry) {
				Some(name) if !rooms.contains(&channels::absolute_channel(tenant_id_tag, name)) => {
					warn!(subject = %auth.id_tag, scope = entry, "community key post room beyond the leader's reach");
					return Err(Error::PermissionDenied);
				}
				_ => entry.to_owned(),
			},
			_ => entry.to_owned(),
		};
		entries.push(entry);
	}
	Ok(entries.join(","))
}

/// One version of a key's grant, for [`scope_widens`].
struct KeyGrant<'a> {
	set: &'a ScopeSet,
	expires_at: Option<Timestamp>,
}

/// Whether `new` allows some (target, level) that `old` denied, under most-specific-wins
/// (`file_access::scope_resolve`). Pure, so it cannot see the file tree, and errs towards
/// "widens":
/// - a capability or post room `old` lacked, or an expiry moved later or removed;
/// - an entry whose target `old` did not name, or named at a lower level;
/// - a removed entry when a remaining one grants more than it did: entries under a removed file
///   root may fall to a wider folder root or drive entry, a removed specific drive to `file:*`.
fn scope_widens(old: &KeyGrant<'_>, new: &KeyGrant<'_>) -> bool {
	use cloudillo_types::types::{DriveTarget, same_target};
	let level = |ts: &TokenScope| match ts {
		TokenScope::File { access, .. }
		| TokenScope::RemoteFile { access, .. }
		| TokenScope::Drive { access, .. } => Some(*access),
		TokenScope::ApkgPublish => None,
	};
	let (old_d, new_d) = (&old.set.delegated, &new.set.delegated);
	let caps = new.set.caps.iter().any(|c| !old.set.caps.contains(c))
		|| new.set.post_channels.iter().any(|r| !old.set.post_channels.contains(r));
	let expiry = match (old.expires_at, new.expires_at) {
		(Some(o), Some(n)) => n > o,
		(Some(_), None) => true,
		(None, _) => false,
	};
	let added = new_d
		.iter()
		.any(|n| !old_d.iter().any(|o| same_target(o, n) && level(o) >= level(n)));
	let removed = old_d.iter().filter(|o| !new_d.iter().any(|n| same_target(o, n))).any(|o| {
		new_d.iter().any(|n| {
			level(n) > level(o)
				&& (!matches!(o, TokenScope::Drive { .. })
					|| matches!(n, TokenScope::Drive { drive: DriveTarget::All, .. }))
		})
	});
	caps || expiry || added || removed
}

/// The caller of a member-key route: an unscoped, unhatted session of a member (not the
/// account, which has `/api/auth/api-keys`; not SADM) who is a `leader` on its live profile.
/// The `r` claim is not trusted: roles are re-read, as the key itself re-reads them on use.
/// Returns the live roles, so a mint caps its scope with them rather than the token's `r`.
async fn require_member_leader(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
) -> ClResult<Box<[Box<str>]>> {
	if auth.scope.is_some()
		|| auth.hat.is_some()
		|| cloudillo_core::abac::is_admin(auth)
		|| auth.id_tag.as_ref() == tenant_id_tag
	{
		warn!(subject = %auth.id_tag, "member API key route refused - not a member session");
		return Err(Error::PermissionDenied);
	}
	let Some(roles) =
		cloudillo_core::middleware::live_leader_roles(app, auth.tn_id, &auth.id_tag).await
	else {
		warn!(subject = %auth.id_tag, "member API key route refused - not a leader");
		return Err(Error::PermissionDenied);
	};
	Ok(cloudillo_core::roles::parse_roles(&roles))
}

/// Most keys one leader may hold via `/api/auth/member-api-keys` (see `ApiKeyListFilter::Leader`).
const MAX_MEMBER_KEYS: usize = 20;

/// POST /api/auth/member-api-keys - A community leader mints a key that acts as them
/// (`owner: "member"`, the default) or as the community (`owner: "community"`)
pub async fn create_member_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<CreateMemberApiKeyReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<CreateApiKeyRes>>)> {
	let live_roles = require_member_leader(&app, &auth, &tenant_id_tag).await?;
	// Each key has its own rate bucket, so the cap bounds a leader's total budget.
	let held = app
		.auth_adapter
		.list_api_keys(auth.tn_id, ApiKeyListFilter::Leader(&auth.id_tag))
		.await?
		.len();
	if held >= MAX_MEMBER_KEYS {
		return Err(Error::ValidationError("too many member API keys".into()));
	}
	let tier = member_rate_tier(req.rate_tier.as_deref())?;
	let community = match req.owner.as_deref() {
		None | Some("member") => false,
		Some("community") => true,
		Some(_) => {
			return Err(Error::InvalidField {
				field: "owner",
				message: "owner must be \"member\" or \"community\"".into(),
			});
		}
	};
	let scopes =
		leader_capped_scopes(&app, &auth, &tenant_id_tag, &live_roles, req.scopes, community)
			.await?;
	let expires_at = req.expires_at.map(Timestamp::from);
	if community {
		check_community_expiry(Timestamp::now(), expires_at)?;
	}

	// Scoped, so no re-auth (settled: scoped keys need none).
	let opts = CreateApiKeyOptions {
		name: req.name.as_deref(),
		scopes: Some(&scopes),
		expires_at,
		sub: (!community).then_some(&*auth.id_tag),
		kind: community.then_some(API_KEY_KIND_COMMUNITY),
		created_by: Some(&auth.id_tag),
		rate_tier: tier,
	};
	let created = mint_api_key(&app, &addr, auth.tn_id, &tenant_id_tag, &auth.id_tag, opts).await?;
	info!(
		"Created {} API key {} by {} on {}",
		if community { "community" } else { "member" },
		created.info.key_id,
		auth.id_tag,
		tenant_id_tag
	);
	Ok((StatusCode::CREATED, Json(ApiResponse::new(created.into()))))
}

/// GET /api/auth/member-api-keys - The calling leader's own member keys and every
/// community-owned key
pub async fn list_member_api_keys(
	State(app): State<App>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<ApiKeyListItem>>>)> {
	require_member_leader(&app, &auth, &tenant_id_tag).await?;
	let keys = app
		.auth_adapter
		.list_api_keys(auth.tn_id, ApiKeyListFilter::Leader(&auth.id_tag))
		.await?;
	let items = keys
		.into_iter()
		.map(|k| {
			let mut item = ApiKeyListItem::from(k);
			// Leaders see who acted, not where they connect from (as admin rows in `get_audit`).
			item.last_used_ip = None;
			item
		})
		.collect();
	Ok((StatusCode::OK, Json(ApiResponse::new(items))))
}

/// PATCH /api/auth/member-api-keys/{key_id} - Edit the calling leader's own member key or any
/// community-owned key (name, scopes, expiresAt, rateTier but not `bulk`; `reauth` is ignored).
/// An edit of scopes or expiry runs the merged scopes through the create rules again, capped at
/// the *editing* leader's reach; a rename or tier change leaves them as stored. A community key
/// edit that widens its grant ([`scope_widens`]) notifies the community's leaders.
pub async fn update_member_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
	JsonBody(req): JsonBody<UpdateApiKeyReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<ApiKeyListItem>>)> {
	let (current, community, live_roles) = managed_key(&app, &auth, &tenant_id_tag, key_id).await?;
	let tier = member_rate_tier(req.rate_tier.as_deref())?;
	let old_scopes = current.scopes.as_deref().map(String::from);
	let old_expires = current.expires_at.map(Timestamp::from);
	// Extending the expiry widens the grant as much as a scope edit does.
	let touches_grant = !req.scopes.is_undefined() || !req.expires_at.is_undefined();

	let name = merge(req.name, current.name.map(String::from));
	let expires_at = merge(req.expires_at.map(Timestamp::from), old_expires);
	let scopes = if touches_grant {
		let scopes = merge(req.scopes, old_scopes.clone());
		let scopes =
			leader_capped_scopes(&app, &auth, &tenant_id_tag, &live_roles, scopes, community)
				.await?;
		if community {
			check_community_expiry(current.created_at.into(), expires_at)?;
		}
		let set = parse_scope_set(Some(&scopes))?;
		check_file_key_root(&app, auth.tn_id, &tenant_id_tag, set.as_ref()).await?;
		Some(scopes)
	} else {
		old_scopes.clone()
	};

	let updated = app
		.auth_adapter
		.update_api_key(
			auth.tn_id,
			key_id,
			name.as_deref(),
			scopes.as_deref(),
			expires_at,
			tier.map(RateTier::as_str),
		)
		.await?;
	record_auth(
		&app,
		"auth.apikey.update",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		Some(serde_json::json!({ "keyId": key_id, "by": &*auth.id_tag })),
	)
	.await;

	if community && touches_grant {
		let old_set = old_scopes.as_deref().and_then(ScopeSet::parse);
		let new_set = scopes.as_deref().and_then(ScopeSet::parse);
		let widened = match (&old_set, &new_set) {
			(Some(o), Some(n)) => scope_widens(
				&KeyGrant { set: o, expires_at: old_expires },
				&KeyGrant { set: n, expires_at },
			),
			_ => true,
		};
		if widened {
			let summary = updated.name.as_deref().unwrap_or(&updated.key_prefix);
			let data = serde_json::json!({
				"summary": summary,
				"keyId": key_id,
				"by": &*auth.id_tag,
				"before": { "scopes": old_scopes, "expiresAt": old_expires },
				"after": { "scopes": &scopes, "expiresAt": expires_at },
			});
			crate::handler::notify_security(&app, auth.tn_id, "security.apikey.widen", data).await;
		}
	}
	info!("Updated API key {} by {} on {}", key_id, auth.id_tag, tenant_id_tag);
	let mut item = ApiKeyListItem::from(updated);
	// Leaders see who acted, not where they connect from (as in `list_member_api_keys`).
	item.last_used_ip = None;
	Ok((StatusCode::OK, Json(ApiResponse::new(item))))
}

/// DELETE /api/auth/member-api-keys/{key_id} - Delete one of the calling leader's own keys or
/// any community-owned key
pub async fn delete_member_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
) -> ClResult<StatusCode> {
	managed_key(&app, &auth, &tenant_id_tag, key_id).await?;
	app.auth_adapter.delete_api_key(auth.tn_id, key_id).await?;
	record_auth(
		&app,
		"auth.apikey.delete",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		Some(serde_json::json!({ "keyId": key_id, "by": &*auth.id_tag })),
	)
	.await;
	Ok(StatusCode::NO_CONTENT)
}

/// POST /api/auth/member-api-keys/{key_id}/roll - Roll the secret of the calling leader's own
/// member key or of any community-owned key. Always scoped, so no re-auth. A community key's
/// grant must be within the rolling leader's reach ([`require_within_reach`]): the new secret
/// would hand it to them.
pub async fn roll_member_api_key(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
) -> ClResult<(StatusCode, Json<ApiResponse<CreateApiKeyRes>>)> {
	let (key, community, roles) = managed_key(&app, &auth, &tenant_id_tag, key_id).await?;
	if community {
		require_within_reach(&app, &auth, &tenant_id_tag, &roles, &key).await?;
	}
	let res = roll_and_audit(&app, &addr, &auth, key_id).await?;
	Ok((StatusCode::OK, Json(ApiResponse::new(res))))
}

/// GET /api/auth/member-api-keys/{key_id}/audit - Audit rows about the calling leader's own
/// member key or a community-owned key (`details.keyId`), newest first. Gated like the PATCH; the
/// usual audit filters apply, with `keyId` forced to the path's key.
pub async fn get_member_api_key_audit(
	State(app): State<App>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Path(key_id): Path<i64>,
	Query(q): Query<cloudillo_core::audit::AuditFilter>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<cloudillo_types::auth_adapter::AuditEventRow>>>)> {
	managed_key(&app, &auth, &tenant_id_tag, key_id).await?;
	let mut query = q.into_query(Some(auth.tn_id), None)?;
	query.key_id = Some(key_id);
	let (mut events, next_cursor) = cloudillo_core::audit::list_page(&app, query).await?;
	// Leaders see who acted, not where they connect from (as admin rows in `get_audit`).
	for r in &mut events {
		r.event.ip = None;
	}
	let next = next_cursor.map(|c| cloudillo_types::types::CursorData::int("audit", c));
	Ok((StatusCode::OK, Json(ApiResponse::with_next(events, next))))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn widens(old: &str, new: &str) -> bool {
		let (o, n) = (ScopeSet::parse(old).unwrap(), ScopeSet::parse(new).unwrap());
		let at = Some(Timestamp(100));
		scope_widens(&KeyGrant { set: &o, expires_at: at }, &KeyGrant { set: &n, expires_at: at })
	}

	#[test]
	fn scope_widens_cases() {
		assert!(widens("file:__root__:R", "file:__root__:R,file:~room:R"));
		assert!(widens("file:__root__:R", "file:__root__:W"));
		// A nested root that lowered its drive: dropping it raises the folder to W.
		assert!(widens("file:__root__:W,file:f1~abc:R", "file:__root__:W"));
		assert!(!widens("file:__root__:W", "file:__root__:R"));
		assert!(!widens("file:__root__:R,file:~room:R", "file:__root__:R"));
		assert!(!widens("file:__root__:W,file:f1~abc:W", "file:__root__:W"));
		assert!(!widens("file:__root__:R,file:~room:W", "file:__root__:R"));
		assert!(widens("file:__root__:R", "file:__root__:R,messages:post:~general"));
		assert!(widens("messages:post:~general", "messages:post:~general,messages:post:~fin"));
		assert!(!widens("messages:post:~general,messages:post:~fin", "messages:post:~general"));
		assert!(!widens("rfile:peer.test:f1~x:W", "rfile:peer.test:f1~x:R"));
		assert!(widens("rfile:peer.test:f1~x:R", "rfile:peer.test:f1~x:W"));

		let set = ScopeSet::parse("file:__root__:R").unwrap();
		let at = |t: Option<Timestamp>| KeyGrant { set: &set, expires_at: t };
		assert!(scope_widens(&at(Some(Timestamp(1))), &at(Some(Timestamp(2)))));
		assert!(scope_widens(&at(Some(Timestamp(1))), &at(None)));
		assert!(!scope_widens(&at(Some(Timestamp(2))), &at(Some(Timestamp(1)))));
	}
}

// vim: ts=4
