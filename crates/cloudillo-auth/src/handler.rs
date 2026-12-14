// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use axum::{
	Json,
	extract::{ConnectInfo, State},
	http::{HeaderMap, StatusCode},
};
use cloudillo_types::extract::{JsonBody, Query};
use cloudillo_types::hasher::{ref_hash, ref_log_id};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_with::skip_serializing_none;
use std::net::{IpAddr, SocketAddr};

use crate::audit::{penalize, record_auth, verify_own_password};
use crate::totp;
use cloudillo_core::{
	ActionVerifyFn, Auth,
	extract::{IdTag, OptionalAuth},
	profile_status::lift_and_refresh,
	roles::{active_member_role, expand_roles, expand_roles_preserving_extras},
	settings::SettingValue,
};
use cloudillo_email::{EmailModule, EmailTaskParams, get_tenant_lang};
use cloudillo_ref::service::{CreateRefInternalParams, create_ref_internal};
use cloudillo_types::{
	action_types::{ACCESS_TOKEN_EXPIRY, CreateAction},
	auth_adapter::{self, ActionToken, ListTenantsOptions},
	meta_adapter::{
		self, PASSWORD_REF_TYPE, ProfileStatus, ProfileType, SHARE_FILE_REF_TYPE, WELCOME_REF_TYPE,
	},
	roles::{check_hat_aprv, hat_peer, map_hat_role, parse_hat_roles},
	types::{AccessLevel, ApiResponse, ScopeSet, TokenScope, scope_for_log},
	utils::decode_jwt_no_verify,
	validation::validate_id_tag,
};

use crate::prelude::*;

/// Longest `exp` a PROXY token may carry to be traded for a session.
///
/// `cloudillo_core::request::create_proxy_token` mints them with 60s; the slack covers
/// clock skew between federated servers. See the `t == "PROXY"` gate in
/// [`post_access_token`].
const PROXY_TOKEN_MAX_LIFETIME: i64 = 300;

/// # Login
#[skip_serializing_none]
#[derive(Clone, Serialize)]
pub struct Login {
	// auth data
	#[serde(rename = "tnId")]
	tn_id: TnId,
	#[serde(rename = "idTag")]
	id_tag: String,
	roles: Option<Vec<String>>,
	token: String,
	// profile data
	name: String,
	#[serde(rename = "profilePic")]
	profile_pic: String,
	settings: Vec<(String, String)>,
	/// The "remember me" API key, when the login asked for one (`remember`)
	#[serde(rename = "apiKey")]
	pub(crate) api_key: Option<String>,
}

#[derive(Serialize)]
pub struct IdTagRes {
	#[serde(rename = "idTag")]
	id_tag: String,
}

pub async fn get_id_tag(
	State(app): State<App>,
	req: axum::http::Request<axum::body::Body>,
) -> ClResult<(StatusCode, Json<IdTagRes>)> {
	let host = req
		.uri()
		.host()
		.or_else(|| req.headers().get(axum::http::header::HOST).and_then(|h| h.to_str().ok()))
		.unwrap_or_default();
	let id_tag = app.auth_adapter.read_id_tag_by_domain(host).await?;

	Ok((StatusCode::OK, Json(IdTagRes { id_tag: id_tag.into() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantDomainQuery {
	domain: String,
}

/// `GET /.well-known/cloudillo/tenant?domain=<host>` — the reverse proxy's on-demand TLS
/// `ask` hook: 200 when the host names a tenant here, else 404. No auth, empty body, so it
/// reveals only yes/no.
pub async fn get_tenant_domain(
	State(app): State<App>,
	Query(q): Query<TenantDomainQuery>,
) -> StatusCode {
	match app.auth_adapter.read_id_tag_by_domain(&q.domain).await {
		Ok(_) => StatusCode::OK,
		Err(Error::NotFound) => StatusCode::NOT_FOUND,
		Err(e) => {
			warn!("tenant domain check failed: {}", e);
			StatusCode::INTERNAL_SERVER_ERROR
		}
	}
}

pub async fn return_login(
	app: &App,
	auth: auth_adapter::AuthLogin,
) -> ClResult<(StatusCode, Json<Login>)> {
	// Fetch tenant data for name and profile_pic
	// Use read_tenant since the user is logging into their own tenant
	let tenant = app.meta_adapter.read_tenant(auth.tn_id).await.ok();

	let (name, profile_pic) = match tenant {
		Some(t) => (t.name.to_string(), t.profile_pic.map(|p| p.to_string())),
		None => (auth.id_tag.to_string(), None),
	};

	let login = Login {
		tn_id: auth.tn_id,
		id_tag: auth.id_tag.to_string(),
		roles: auth.roles.map(|roles| roles.iter().map(ToString::to_string).collect()),
		token: auth.token.to_string(),
		name,
		profile_pic: profile_pic.unwrap_or_default(),
		settings: vec![],
		api_key: None,
	};

	Ok((StatusCode::OK, Json(login)))
}

/// # POST /api/auth/login
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginReq {
	id_tag: String,
	password: String,
	/// Also mint a "remember me" API key (see [`crate::api_key::mint_remember_key`]). Skipped
	/// (no `apiKey`) while MFA is enrolled or required: the MFA middleware refuses unscoped keys.
	#[serde(default)]
	remember: Option<bool>,
	device_name: Option<String>,
}

/// Password-login result: a session, or the MFA step (see [`totp::MfaChallenge`]).
#[derive(Serialize)]
#[serde(untagged)]
pub enum LoginRes {
	Login(Login),
	Mfa(totp::MfaChallenge),
}

/// `security.*` notification to the tenant (and a community's leaders), grouped into one
/// unread row per `group_key`. Best effort: `notify` logs its own errors.
pub(crate) async fn notify_security(app: &App, tn_id: TnId, kind: &str, data: serde_json::Value) {
	let group_key = (kind == "security.login").then(|| kind.into());
	let n = cloudillo_core::notify::NewNotification::system(kind, data, group_key);
	cloudillo_core::notify::notify(app, tn_id, n).await;
}

/// IPv4 /24 or IPv6 /64 of `a` matches the stored IP `b`; unparsable `b` never matches.
fn same_network(a: IpAddr, b: &str) -> bool {
	match (a.to_canonical(), b.parse::<IpAddr>().map(|b| b.to_canonical())) {
		(IpAddr::V4(a), Ok(IpAddr::V4(b))) => a.octets()[..3] == b.octets()[..3],
		(IpAddr::V6(a), Ok(IpAddr::V6(b))) => a.segments()[..4] == b.segments()[..4],
		_ => false,
	}
}

/// `security.login` only for a sign-in from a network with no successful login since the later
/// of 30 days ago and the latest credential change (see `list_login_ips`), so the first sign-in
/// after a recovery step always alerts. Call before `record_auth` so this login is not in the
/// history yet. A failed history read, or an unknown `ip`, alerts (without an `ip` field).
// IP-prefix only; a shared /24 (CGNAT, VPN/cloud egress, office NAT) never alerts, and
// one login quiets its network for 30d. Add UA/device signal if that matters.
async fn notify_login(app: &App, tn_id: TnId, ip: Option<IpAddr>, method: &str) {
	// A reset-link login is a recovery step: alert whatever network it came from.
	let familiar = method != "link"
		&& match ip {
			Some(ip) => app
				.auth_adapter
				.list_login_ips(tn_id, Timestamp::from_now(-30 * 24 * 3600))
				.await
				.is_ok_and(|ips| ips.iter().any(|seen| same_network(ip, seen))),
			None => false,
		};
	if !familiar {
		let mut data = json!({ "method": method });
		if let Some(ip) = ip {
			data["ip"] = json!(ip.to_string());
		}
		notify_security(app, tn_id, "security.login", data).await;
	}
}

/// A successful sign-in: new-network alert for `alert_ip`, then the `auth.login` audit row
/// with `addr`.
pub(crate) async fn login_succeeded(
	app: &App,
	tn_id: TnId,
	actor: &str,
	addr: &SocketAddr,
	method: &str,
	alert_ip: Option<IpAddr>,
) {
	notify_login(app, tn_id, alert_ip, method).await;
	let details = Some(json!({ "method": method }));
	record_auth(app, "auth.login", "success", Some(tn_id), actor, addr, details).await;
}

pub async fn post_login(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	JsonBody(login): JsonBody<LoginReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<LoginRes>>)> {
	let auth = app.auth_adapter.check_tenant_password(&login.id_tag, &login.password).await;

	if let Ok(auth) = auth {
		let (tn_id, actor) = (auth.tn_id, auth.id_tag.clone());
		// Password is right but MFA applies: drop the token just minted; the session is
		// minted in `post_login_mfa` once the code checks out.
		if let Some(challenge) = totp::login_challenge(&app, tn_id, &actor).await? {
			let response = ApiResponse::new(LoginRes::Mfa(challenge));
			return Ok((StatusCode::OK, Json(response)));
		}
		let (_status, Json(mut login_data)) = return_login(&app, auth).await?;
		login_succeeded(&app, tn_id, &actor, &addr, "password", Some(addr.ip())).await;
		if login.remember == Some(true) {
			let name = login.device_name.as_deref();
			login_data.api_key =
				crate::api_key::mint_remember_key(&app, &addr, tn_id, &actor, name).await;
		}
		let response = ApiResponse::new(LoginRes::Login(login_data));
		Ok((StatusCode::OK, Json(response)))
	} else {
		// Penalize rate limit for failed login attempt
		penalize(&app, &addr);
		let tn_id = app.auth_adapter.read_tn_id(&login.id_tag).await.ok();
		let details = json!({ "method": "password" });
		crate::audit::record_auth_fail(&app, "auth.login", tn_id, &login.id_tag, &addr, details)
			.await;
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
		Err(Error::BadPassword)
	}
}

/// # POST /api/auth/login/mfa
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginMfaReq {
	mfa_token: String,
	code: String,
	/// See [`LoginReq::remember`]
	#[serde(default)]
	remember: Option<bool>,
	device_name: Option<String>,
}

/// Second step of a password login: trade `{mfaToken, code}` for the session `Login`.
/// The token is single use; a wrong code re-parks it, up to 5 attempts in its 5 min TTL.
/// 403 = wrong code, the token is still live; 410 = the token is gone (unknown, expired,
/// or out of attempts), the user must enter the password again; 429 `E-RATE-LIMITED`
/// (`details.level = "account"`) = [`totp::MFA_LOCK_THRESHOLD`] wrong codes on this account in
/// the last hour, the token is dropped. The owner alert comes from the failed-login alert that
/// every wrong code already feeds (`record_auth_fail`).
pub async fn post_login_mfa(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	JsonBody(req): JsonBody<LoginMfaReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<Login>>)> {
	let store = app.ext::<totp::MfaStore>()?;
	let Some(pending) = store.take_login(&req.mfa_token) else {
		penalize(&app, &addr);
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
		return Err(Error::Gone);
	};
	let (tn_id, id_tag) = (pending.tn_id, pending.id_tag.clone());
	let lock_key = tn_id.0.to_string();
	// Reserve a failure slot up front (parallel guesses cannot pass the lock); refunded below
	if let Err(wait) = totp::MFA_FAILS.hit(&lock_key, totp::MFA_LOCK_THRESHOLD) {
		warn!(?tn_id, id_tag = %id_tag, "MFA step locked - too many failed codes");
		return Err(Error::RateLimited { level: "account", retry_after_secs: wait.as_secs() });
	}
	// A DB error re-parks the token (using up one attempt) instead of dropping the login
	let ok = match totp::check_login_code(&app, &pending, &req.code).await {
		Ok(ok) => ok,
		Err(e) => {
			totp::MFA_FAILS.unhit(&lock_key);
			let _ = store.retry_login(req.mfa_token, pending);
			return Err(e);
		}
	};
	if !ok {
		penalize(&app, &addr);
		let details = json!({ "method": "mfa" });
		crate::audit::record_auth_fail(&app, "auth.login", Some(tn_id), &id_tag, &addr, details)
			.await;
		let live = store.retry_login(req.mfa_token, pending);
		tokio::time::sleep(std::time::Duration::from_secs(1)).await;
		return Err(if live { Error::PermissionDenied } else { Error::Gone });
	}
	totp::MFA_FAILS.unhit(&lock_key);
	if pending.enroll_secret.is_some() {
		record_auth(
			&app,
			"auth.mfa.enroll",
			"success",
			Some(tn_id),
			&id_tag,
			&addr,
			Some(json!({ "forced": true })),
		)
		.await;
		totp::notify_mfa_enrolled(&app, tn_id, &id_tag, &addr).await;
	}
	// Host binding is trivially met: `id_tag` is the tenant whose password was just checked,
	// the same identity `check_tenant_password` mints for.
	let auth = app.auth_adapter.create_tenant_login(&id_tag, &id_tag, Timestamp::now()).await?;
	let (_status, Json(mut login_data)) = return_login(&app, auth).await?;
	login_succeeded(&app, tn_id, &id_tag, &addr, "mfa", Some(addr.ip())).await;
	if req.remember == Some(true) {
		let name = req.device_name.as_deref();
		login_data.api_key =
			crate::api_key::mint_remember_key(&app, &addr, tn_id, &id_tag, name).await;
	}
	let response = ApiResponse::new(login_data);
	Ok((StatusCode::OK, Json(response)))
}

/// Absolute session lifetime: refuse to extend a session that began more than the tenant's
/// `auth.session_timeout` seconds ago. Every path that mints a fresh session from a presented
/// one (`post_session_renew`, the session, `via` and hatted branches of
/// `post_access_token`, `post_proxy_token`, QR approval) calls this
/// with `AuthCtx::auth_time` and copies it forward.
pub(crate) async fn check_session_age(
	app: &App,
	tn_id: TnId,
	auth_time: Timestamp,
) -> ClResult<()> {
	let timeout = app.settings.get_int(tn_id, "auth.session_timeout").await?;
	if Timestamp::now().0 - auth_time.0 > timeout {
		warn!(
			auth_time = auth_time.0,
			timeout, "session past auth.session_timeout - renewal refused"
		);
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// # POST /api/auth/session/renew
/// Trades the presented session for a fresh owner login. No body; no session → 401.
pub async fn post_session_renew(
	State(app): State<App>,
	IdTag(id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
) -> ClResult<(StatusCode, Json<ApiResponse<Login>>)> {
	let auth = auth.ok_or(Error::Unauthorized)?;
	// Only the account itself trades a session for an owner login. A share-link
	// token's `id_tag` *is* the tenant (it is minted `sub: None`), so it would satisfy the
	// host binding in `create_tenant_login` and trade a read-only file scope for an owner
	// session; a role-less credential naming the tenant must not either. Denied at once.
	if !cloudillo_core::abac::is_tenant_self(&auth, &id_tag) {
		warn!(subject = %auth.id_tag, "session renew denied - not the account");
		return Err(Error::PermissionDenied);
	}
	info!("session renew for {}", &auth.id_tag);
	let auth_time = auth.auth_time.unwrap_or(Timestamp(0));
	check_session_age(&app, auth.tn_id, auth_time).await?;
	// A session whose `id_tag` is not this host's tenant fails the adapter's host binding.
	// Tokens here are bearer-only and stored per origin, so an ordinary same-origin session
	// cannot produce that mismatch — it means a credential minted elsewhere is being
	// presented. Denied outright, with the delay kept as an anti-enumeration measure for
	// the adapter's other failure modes (absent or disabled tenant).
	match app.auth_adapter.create_tenant_login(&auth.id_tag, &id_tag, auth_time).await {
		Ok(auth_login) => {
			let (_status, Json(login_data)) = return_login(&app, auth_login).await?;
			Ok((StatusCode::OK, Json(ApiResponse::new(login_data))))
		}
		Err(e) => {
			warn!(subject = %auth.id_tag, host = %id_tag, error = %e, "session renew denied");
			tokio::time::sleep(std::time::Duration::from_secs(1)).await;
			Err(Error::PermissionDenied)
		}
	}
}

/// Request body for logout endpoint
#[derive(Deserialize, Default)]
pub struct LogoutReq {
	/// Optional API key to delete on logout (for "stay logged in" cleanup)
	#[serde(rename = "apiKey")]
	api_key: Option<String>,
	/// Sign out everywhere: end every session of the account (see [`cut_sessions`]). Only the
	/// account itself may ask.
	#[serde(default)]
	everywhere: bool,
}

/// POST /auth/logout - Invalidate current access token
pub async fn post_logout(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(host_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<LogoutReq>,
) -> ClResult<StatusCode> {
	if req.everywhere {
		if !cloudillo_core::abac::is_tenant_self(&auth, &host_id_tag) {
			warn!(subject = %auth.id_tag, "sign out everywhere denied - not the account");
			return Err(Error::PermissionDenied);
		}
		cut_sessions(&app, auth.tn_id).await?;
		info!("User {} signed out everywhere", auth.id_tag);
	}

	// Note: Token invalidation could be implemented with a token blacklist table
	// For now, tokens remain valid until expiration (short-lived access tokens)

	// If API key provided, validate it belongs to this user and delete it
	if let Some(ref api_key) = req.api_key {
		match app.auth_adapter.validate_api_key(api_key).await {
			Ok(validation) if validation.tn_id == auth.tn_id => {
				if let Err(e) = app.auth_adapter.delete_api_key(auth.tn_id, validation.key_id).await
				{
					warn!("Failed to delete API key {} on logout: {:?}", validation.key_id, e);
				} else {
					info!(
						"Deleted API key {} for user {} on logout",
						validation.key_id, auth.id_tag
					);
				}
			}
			Ok(_) => {
				warn!("API key provided at logout does not belong to user {}", auth.id_tag);
			}
			Err(e) => {
				// Invalid/expired key, ignore silently (might already be deleted)
				debug!("API key validation failed on logout: {:?}", e);
			}
		}
	}

	info!("User {} logged out", auth.id_tag);
	record_auth(&app, "auth.logout", "success", Some(auth.tn_id), &auth.id_tag, &addr, None).await;

	Ok(StatusCode::NO_CONTENT)
}

/// # POST /api/auth/password
#[derive(Deserialize)]
pub struct PasswordReq {
	#[serde(rename = "currentPassword")]
	current_password: String,
	#[serde(rename = "newPassword")]
	new_password: String,
	/// This device holds a remembered-device key: the change deletes it, so mint it a new one
	/// (`apiKey` in the response). Same rules as `remember` on login.
	#[serde(default)]
	remember: Option<bool>,
	#[serde(rename = "deviceName")]
	device_name: Option<String>,
}

/// Changes the password, ends every older session ([`cut_sessions`]) and returns a fresh login
/// for this device (`token`, plus `apiKey` when `remember`).
pub async fn post_password(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(host_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<PasswordReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<Login>>)> {
	// Validate new password strength
	if req.new_password.trim().is_empty() {
		return Err(Error::ValidationError("Password cannot be empty or only whitespace".into()));
	}

	if req.new_password.len() < 8 {
		return Err(Error::ValidationError("Password must be at least 8 characters".into()));
	}

	if req.new_password == req.current_password {
		return Err(Error::ValidationError(
			"New password must be different from current password".into(),
		));
	}

	let (pw, event) = (&req.current_password, "auth.password.change");
	verify_own_password(&app, &addr, &auth, pw, event, serde_json::Value::Null).await?;

	// Cut before the change too: a cut that fails must not leave a new password with live
	// sessions. The cut after closes the window between the two.
	cut_sessions(&app, auth.tn_id).await?;
	app.auth_adapter.update_tenant_password(&auth.id_tag, &req.new_password).await?;
	record_auth(
		&app,
		"auth.password.change",
		"success",
		Some(auth.tn_id),
		&auth.id_tag,
		&addr,
		None,
	)
	.await;

	info!("User {} successfully changed their password", auth.id_tag);
	cut_sessions(&app, auth.tn_id).await?;

	// Minted after the cutoff, with `auth_time = now`, so this device stays logged in
	let login = app
		.auth_adapter
		.create_tenant_login(&auth.id_tag, &host_id_tag, Timestamp::now())
		.await?;
	let (_status, Json(mut login_data)) = return_login(&app, login).await?;
	if req.remember == Some(true) {
		let name = req.device_name.as_deref();
		login_data.api_key =
			crate::api_key::mint_remember_key(&app, &addr, auth.tn_id, &auth.id_tag, name).await;
	}
	Ok((StatusCode::OK, Json(ApiResponse::new(login_data))))
}

/// End every owner session that began before now (`sessions_valid_after`, enforced by the
/// auth middleware), drop pending MFA logins (they would mint a session newer than the cutoff)
/// and delete the remembered-device keys. User-created API keys survive.
async fn cut_sessions(app: &App, tn_id: TnId) -> ClResult<()> {
	app.ext::<totp::MfaStore>()?.drop_tenant(tn_id);
	app.auth_adapter.set_sessions_valid_after(tn_id, Timestamp::now()).await?;
	app.auth_adapter.delete_remembered_api_keys(tn_id).await?;
	Ok(())
}

/// # POST /api/auth/access-token
/// Gets an access token. Every credential rides in the JSON body; the body may be omitted
/// (no `Content-Type`) for the bare session mode. Modes:
/// 1. `token` (action token to exchange)
/// 2. `refId` (share link to exchange for a scoped token; consumes a use unless `refresh` with a
///    live Bearer token scoped to the same ref)
/// 3. `apiKey` (API key to exchange for an access token)
/// 4. `via` (cross-document link: get token for target file via source file; bearer session)
/// 5. none of the above (re-mint from the `Authorization` bearer session, optional `scope`)
#[derive(Deserialize, Default)]
pub struct AccessTokenReq {
	token: Option<String>,
	scope: Option<String>,
	/// Share link ref_id to exchange for a scoped access token
	#[serde(rename = "refId")]
	ref_id: Option<String>,
	/// API key to exchange for an access token
	#[serde(rename = "apiKey")]
	api_key: Option<String>,
	/// If true with refId and the request carries a live Bearer token scoped to the same ref,
	/// re-mint without consuming a use; otherwise this is a normal (counted) redemption
	refresh: Option<bool>,
	/// Source file_id for cross-document link access (requires scope param with target file)
	via: Option<String>,
	/// Hat endorsement (an `APRV` from the hat community, see [`post_hat_endorse`]). Only
	/// with `token`; the session then carries the mapped role and `h`.
	hat: Option<String>,
}

/// `hat=` rides only on a bare PROXY exchange: combined with any other mode it would mean a
/// hatted session that is also scoped, share-linked or API-keyed, which nothing defines.
fn hat_params_valid(query: &AccessTokenReq) -> bool {
	query.hat.is_none()
		|| (query.token.is_some()
			&& query.scope.is_none()
			&& query.ref_id.is_none()
			&& query.api_key.is_none()
			&& query.via.is_none())
}

/// [`hat_peer`] for a partner that just signed the endorsement, so a connected Suspended
/// partner counts.
fn signed_hat_peer<S: AsRef<str>>(
	p: &meta_adapter::Profile<S>,
) -> (ProfileType, bool, Option<&str>) {
	let (typ, usable, map) = hat_peer(p);
	let back = p.status == Some(ProfileStatus::Suspended) && p.connected.is_connected();
	(typ, usable || back, map)
}

/// B-side check of a session hat endorsement, returning the local role it maps to.
///
/// `proxy` is the caller's verified PROXY (already `aud`/expiry-checked), `endorsement` the
/// verified `APRV` from the hat community, `peer` that community's local profile row as
/// [`hat_peer`] gives it. The shared part is [`check_hat_aprv`]. Signature
/// verification does not require `exp`, so the endorsement's expiry is checked here.
fn check_session_hat(
	proxy: &ActionToken,
	endorsement: &ActionToken,
	us: &str,
	now: i64,
	peer: Option<(ProfileType, bool, Option<&str>)>,
) -> ClResult<Box<str>> {
	let deny = |why: &str| {
		warn!(member = %proxy.iss, hat = %endorsement.iss, "Hat session denied - {why}");
		Err(Error::PermissionDenied)
	};
	let local = match check_hat_aprv(endorsement, us, peer) {
		Ok(local) => local,
		Err(why) => return deny(why),
	};
	if endorsement.iss.as_ref() == us || endorsement.iss == proxy.iss {
		return deny("self-endorsement");
	}
	if endorsement.sub.as_deref().and_then(|s| s.strip_prefix('@')) != Some(&*proxy.iss) {
		return deny("endorsement names another member");
	}
	match endorsement.exp.map(|e| e.0) {
		Some(exp) if exp > now && exp <= now + PROXY_TOKEN_MAX_LIFETIME => Ok(local),
		_ => deny("endorsement expiry missing, past or too distant"),
	}
}

/// The `sub` a *derived* token (`via` cross-document link) should carry.
///
/// A derived token inherits the caller's identity, because the caller is the person who
/// will be editing the embedded document. It carries none only when the caller has none
/// to pass on — an anonymous share-link visitor, whose `AuthCtx::id_tag` is the tenant
/// owner by `iss` fallback and must never be asserted as a person.
///
/// Keyed on [`auth_adapter::AuthCtx::anonymous`], NOT on `scope`: a `file:`-scoped token
/// minted for a signed-in user names a real person, and chaining a second `via` hop
/// must not silently demote them to a guest. The token's *authority* is unaffected
/// either way — it comes from the freshly computed `file:` scope, and `r` is `None`.
fn derived_sub(auth: &auth_adapter::AuthCtx) -> Option<&str> {
	(!auth.anonymous).then_some(&*auth.id_tag)
}

/// Whether an inbound action token may be traded for a session.
///
/// **PROXY only.** PROXY is minted for exactly this exchange
/// (`cloudillo_core::request::create_proxy_token`, 60s `exp`); every *other* action type is
/// handed to third parties by design — `/api/actions?include=tokens` is unauthenticated,
/// `/api/outbox` reaches any follower, CONV fan-out and roster backfill reach every member —
/// so without this any signed action token naming this tenant in `aud` is a bearer credential
/// minting a full-role session as its issuer.
///
/// **And it must expire soon.** `verify_jwt_signature` in cloudillo-action cannot require `exp`
/// globally (ordinary federated posts legitimately carry none), so the requirement lives here,
/// on the one path where a missing or distant expiry turns a captured token into a standing
/// credential. `max_exp` is `now + PROXY_TOKEN_MAX_LIFETIME`; the slack over PROXY's own 60s
/// covers clock skew between federated servers.
fn proxy_exchange_allowed(typ: &str, exp: Option<i64>, max_exp: i64) -> bool {
	typ == "PROXY" && exp.is_some_and(|e| e <= max_exp)
}

/// The role set a re-minted session token should carry, re-read from storage rather than
/// copied from the presented `r` claim — these tokens are renewable indefinitely, so carrying
/// `r` forward would let an out-of-band revocation never take effect.
///
/// The tenant account itself gets the base `leader` hierarchy plus the extras in
/// `tenants.roles` (`SADM`), mirroring auth-adapter-sqlite's `build_tenant_owner_roles`; a
/// failed `read_tenant` still leaves the base hierarchy. For everyone else the outcomes are
/// kept apart: a revocation returns `Ok(None)` (row present, no roles) or `Err(NotFound)`
/// (profile deleted), and both narrow. Only a genuinely transient `Err` falls back to the
/// presented claim rather than presenting as a downgrade.
/// `None` means "no roles" (an empty set never becomes `Some("")`).
///
/// The "is this the tenant account" comparison stays a plain `==`; both sides are canonical by
/// construction — see [`cloudillo_types::utils::normalize_id_tag`] for why that rule holds.
async fn reread_roles(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &auth_adapter::AuthCtx,
) -> ClResult<Option<String>> {
	// The revocation choke point for the tenant's active state, for every caller and not just
	// the account: a deleted, suspended or expired tenant (what `assert_tenant_active` rejects
	// at login) must not keep minting refreshes for a community member either — they take the
	// `read_profile_roles` branch below. A *failed* read is not a denial; it only narrows.
	//
	// ponytail: a community member pays two reads per refresh here, and they cannot be merged —
	// `read_tenant` is on the **auth** adapter, `read_profile_roles` on the **meta** adapter,
	// different databases. Revisit only with a measurement, and then by moving the status into
	// the roles' adapter rather than caching a revocation gate.
	let tenant = app.auth_adapter.read_tenant(tenant_id_tag).await.ok();
	if tenant.as_ref().is_some_and(|t| {
		!auth_adapter::tenant_active(
			t.status.as_deref(),
			t.suspended_at.map(|t| t.0),
			t.expires_at.map(|t| t.0),
		)
	}) {
		warn!(
			subject = %auth.id_tag,
			tenant = %tenant_id_tag,
			"Role re-read denied - tenant inactive"
		);
		return Err(Error::PermissionDenied);
	}

	let expanded = if auth.id_tag.as_ref() == tenant_id_tag {
		let mut roles: Vec<Box<str>> = vec!["leader".into()];
		// A failed read keeps the plain `leader` hierarchy.
		if let Some(extra) = tenant.and_then(|t| t.roles) {
			roles.extend(extra.iter().cloned());
		}
		Some(expand_roles_preserving_extras(&roles))
	} else {
		match app.meta_adapter.read_profile_roles(tn_id, &auth.id_tag).await {
			Ok(Some(roles)) => Some(expand_roles(&roles)),
			// A deleted profile surfaces as `Err(NotFound)`, not `Ok(None)` — that is a
			// revocation, not a transient fault, so it narrows just like a NULL `roles`.
			Ok(None) | Err(Error::NotFound) => None,
			Err(e) => {
				warn!(
					"Failed to re-read roles for {} in tn_id {:?}, keeping presented set: {}",
					auth.id_tag, tn_id, e
				);
				Some(auth.roles.iter().map(AsRef::as_ref).collect::<Vec<&str>>().join(","))
			}
		}
	};
	Ok(narrow_to_presented(expanded, &auth.roles).filter(|s| !s.is_empty()))
}

/// Intersect a re-read role set with the presented one: a re-read may only *narrow*.
///
/// Defence in depth: a credential that names the tenant while carrying no roles must not be
/// turned into a full owner session by an unintersected re-read.
/// A JWT session's presented set was minted by the same expansion, so this never costs it a
/// role it legitimately holds; an out-of-band *promotion* simply waits for the next login.
fn narrow_to_presented(expanded: Option<String>, presented: &[Box<str>]) -> Option<String> {
	let presented: std::collections::HashSet<&str> = presented.iter().map(AsRef::as_ref).collect();
	expanded
		.map(|s| s.split(',').filter(|r| presented.contains(r)).collect::<Vec<&str>>().join(","))
}

/// The four DAV capability scopes, comma-separated, normalised — or `None` if `requested`
/// contains anything else. Parsed by [`ScopeSet`] like every other scope list, so `", "`
/// separators are tolerated the same way.
fn normalized_dav_scope(requested: &str) -> Option<String> {
	use cloudillo_types::types::Capability;
	let set = ScopeSet::parse(requested)
		.filter(|set| set.delegated.is_empty() && set.post_channels.is_empty())?;
	let dav = |c: &Capability| {
		matches!(
			c,
			Capability::CardDavRead
				| Capability::CardDavWrite
				| Capability::CalDavRead
				| Capability::CalDavWrite
		)
	};
	set.caps
		.iter()
		.all(dav)
		.then(|| set.caps.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(","))
}

/// Validate a client-requested `?scope=` against what the caller can actually reach, returning the
/// scope string to stamp into the minted token.
///
/// Without this, `?scope=file:{id}:W` was a self-service capability mint: `file_access`'s scope
/// short-circuit treats a matching file scope as *the* grant, on the assumption that only a server
/// that checked the access ever minted one. Same `min()` cap as the `via` branch.
///
/// Every call site rejects a *scoped* caller before reaching here (the `auth.scope.is_some()` guard
/// in the session branch, hatted or not; the federated branch authenticates with an action token,
/// which carries no scope), so `apkg:publish` only needs the role test.
///
/// Its `App`-dependent half — the `check_file_access` call — is covered indirectly by
/// `cloudillo_core::tests::file_access_scope::scope_mint_denies_strangers_and_caps_at_real_access`,
/// which pins the ladder and the `scope_char_within` cap this composes. There is no `App` test
/// harness in the tree to pin the composition itself.
#[expect(clippy::too_many_arguments, reason = "caller identity flags")]
pub(crate) async fn validated_scope(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	caller_id_tag: &str,
	caller_roles: &[Box<str>],
	caller_hatted: bool,
	proxy: bool,
	requested: Option<&str>,
) -> ClResult<Option<String>> {
	use cloudillo_core::file_access::{self, FileAccessCtx};
	use tracing::warn;

	let Some(requested) = requested else { return Ok(None) };

	// Fail closed on an unrecognised scope: `scope::scope_permits` grants a non-`TokenScope`
	// string nothing outside the DAV families, so minting one would produce a token that is
	// useless at best and, on any looser consumer, unrestricted.
	let Some(token_scope) = TokenScope::parse(requested) else {
		// The DAV capability families are the one legitimate non-`TokenScope` value here.
		// They only ever narrow a session (`scope::scope_permits` allowlists them for the
		// DAV surface and denies everything else), so no authorisation test is needed.
		return normalized_dav_scope(requested)
			.map(Some)
			.ok_or_else(|| Error::ValidationError("Invalid scope format".into()));
	};

	match token_scope {
		TokenScope::File { file_id, access, .. } => {
			let ctx = FileAccessCtx {
				user_id_tag: caller_id_tag,
				tenant_id_tag,
				user_roles: caller_roles,
				hatted: caller_hatted,
				scope: None,
				names_holder: true,
			};
			let denied = || {
				warn!("Scope denied: {} has no access to file {}", caller_id_tag, file_id);
				Error::PermissionDenied
			};
			// A write scope is a placement: by content id it resolves to the one entry the
			// caller is admitted to (409 when several), then caps as any scope. A read scope
			// takes the read union.
			let result = if access > AccessLevel::Read {
				let floor = AccessLevel::Read;
				match file_access::resolve_placement(app, tn_id, &file_id, &ctx, floor).await {
					Ok(r) => r,
					Err(e @ Error::Conflict(_)) => return Err(e),
					Err(_) => return Err(denied()),
				}
			} else {
				file_access::check_file_access(app, tn_id, &file_id, &ctx, None)
					.await
					.map_err(|_| denied())?
			};

			// `to_scope_char` caps admin at 'W' — a scope never carries share-management
			// authority. `None` only for `AccessLevel::None`, which `check_file_access`
			// already turned into `Err`.
			// A BLOB content id is granted through one of its entries: bind the scope to that
			// entry, so it never reaches a private sibling of the same content.
			let fv = &result.file_view;
			let scope_id = if fv.file_tp.as_deref() == Some("BLOB") && *fv.entry_id != *file_id {
				&*fv.entry_id
			} else {
				&*file_id
			};
			let scope_char = file_access::scope_char_within(access, result.access_level)
				.ok_or(Error::PermissionDenied)?;
			Ok(Some(format!("file:{}:{}", scope_id, scope_char)))
		}
		// Grants no file access, but `scope::scope_permits` allowlists it for app publishing,
		// so it must not be self-mintable either. Mirrors `require_leader`.
		TokenScope::ApkgPublish => {
			if !cloudillo_core::roles::is_leader(caller_roles) {
				warn!("apkg:publish scope denied for non-leader {}", caller_id_tag);
				return Err(Error::PermissionDenied);
			}
			Ok(Some(requested.to_string()))
		}
		// A remote-file scope lives only on a tenant API key, which is itself the bearer; no
		// access token is ever minted carrying it.
		TokenScope::RemoteFile { .. } => {
			warn!("rfile scope denied for access-token mint by {}", caller_id_tag);
			Err(Error::PermissionDenied)
		}
		// A drive scope narrows the holder's own access, so it is only minted on the receiving
		// PROXY exchange (an `rfile:` key brokered here), never for app tokens or a hat.
		TokenScope::Drive { drive, access } => {
			if !proxy {
				warn!("drive scope denied for access-token mint by {}", caller_id_tag);
				return Err(Error::PermissionDenied);
			}
			// Narrowing would deny a room the subject cannot enter anyway; refuse early so the
			// client gets a clear error. `None` = the tenant itself, no gate.
			if let cloudillo_types::types::DriveTarget::Room(name) = &drive {
				let enterable = cloudillo_core::channels::enterable_channels(
					app,
					tn_id,
					tenant_id_tag,
					caller_id_tag,
					caller_roles,
					caller_hatted,
				)
				.await?;
				let room = cloudillo_core::channels::absolute_channel(tenant_id_tag, name);
				if enterable.is_some_and(|list| !list.contains(&room)) {
					warn!("drive scope denied: {} cannot enter room {}", caller_id_tag, name);
					return Err(Error::PermissionDenied);
				}
			}
			let level = access.to_scope_char().ok_or(Error::PermissionDenied)?;
			Ok(Some(format!("file:{drive}:{level}")))
		}
	}
}

/// Expiry for a hatted session's child token, which may only be a `file:` scope and never
/// outlives its parent. Anything else is 401: the param-less refresh would re-read roles and drop
/// the mapped one, and other scopes would widen the hat's reach. No parent `exp` fails closed.
fn hatted_scope_exp(
	parent_exp: Option<Timestamp>,
	requested: Option<&str>,
	now: Timestamp,
) -> ClResult<Timestamp> {
	if !matches!(requested.and_then(TokenScope::parse), Some(TokenScope::File { .. })) {
		return Err(Error::Unauthorized);
	}
	let parent = parent_exp.ok_or(Error::Unauthorized)?;
	Ok(Timestamp((now.0 + ACCESS_TOKEN_EXPIRY).min(parent.0)))
}

/// A presented token that cannot be verified is a 401. A bad signature against a cached key
/// surfaces as the failed key refetch (`NetworkError` / blocked `ServiceUnavailable`), so
/// those count too; local faults (DB, I/O, internal) stay 5xx.
fn verify_failure_is_401(e: Error) -> Error {
	match e {
		Error::Parse
		| Error::NotFound
		| Error::PermissionDenied
		| Error::ValidationError(_)
		| Error::NetworkError(_)
		| Error::Timeout
		| Error::ServiceUnavailable(_) => {
			warn!("Presented token failed verification: {:?}", e);
			Error::Unauthorized
		}
		e => e,
	}
}

pub async fn post_access_token(
	State(app): State<App>,
	tn_id: TnId,
	id_tag: IdTag,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	OptionalAuth(maybe_auth): OptionalAuth,
	body: Option<JsonBody<AccessTokenReq>>,
) -> ClResult<(StatusCode, Json<ApiResponse<serde_json::Value>>)> {
	use tracing::warn;

	let query = body.map(|JsonBody(b)| b).unwrap_or_default();

	debug!("Got access token request for id_tag={} with scope={:?}", id_tag.0, query.scope);

	if !hat_params_valid(&query) {
		return Err(Error::ValidationError("hat requires token and excludes other modes".into()));
	}

	// Cross-document link: get scoped token for target file via source file
	if let Some(ref via_file_id) = query.via {
		// Requires scope param: "file:{target_file_id}:{R|W}"
		let scope_str = query
			.scope
			.as_deref()
			.ok_or_else(|| Error::ValidationError("scope parameter required with via".into()))?;

		let token_scope = TokenScope::parse(scope_str)
			.ok_or_else(|| Error::ValidationError("Invalid scope format".into()))?;

		let TokenScope::File { file_id: ref target_file_id, access: requested_access, .. } =
			token_scope
		else {
			return Err(Error::ValidationError("scope must be a file scope".into()));
		};

		debug!(
			"Via token request: via={}, target={}, access={:?}",
			via_file_id, target_file_id, requested_access
		);

		// Caller must be authenticated (either session or scoped token)
		let auth = maybe_auth.as_ref().ok_or(Error::Unauthorized)?;

		// Parse via reference: could be "id_tag:file_id" or just "file_id"
		let via_bare_file_id =
			via_file_id.split_once(':').map_or(via_file_id.as_str(), |(_, fid)| fid);

		// Share entries and scopes name entries; resolve both ids like `read_file` does. A
		// missing or ambiguous id grants nothing.
		let via_entry_id = app
			.meta_adapter
			.read_file(tn_id, via_bare_file_id)
			.await
			.ok()
			.flatten()
			.ok_or(Error::PermissionDenied)?
			.entry_id;
		// The scope is minted on the linked entry, never a content id (which binds no entry).
		let target_entry_id = app
			.meta_adapter
			.read_file(tn_id, target_file_id)
			.await
			.ok()
			.flatten()
			.ok_or(Error::PermissionDenied)?
			.entry_id;

		// Check caller has access to the via (source) file, and remember the ceiling that
		// access imposes. A scoped caller must never hand out more than it holds: a
		// `file:X:R` guest re-scoping through an embed link stored at `'W'` would
		// otherwise walk the whole embed graph with write access.
		let mut caller_cap: Option<AccessLevel> = None;
		// A link-minted caller's ref rides along: the embed dies with its link.
		let mut caller_ref: Option<String> = None;
		let caller_has_via_access = if let Some(ref caller_scope) = auth.scope {
			// Must be scoped to the via file (bare id), and the level it carries caps
			// whatever is minted below.
			if let Some(TokenScope::File { file_id: ref scope_fid, access, ref_id }) =
				cloudillo_types::types::delegated_scope(caller_scope)
			{
				caller_cap = Some(access);
				caller_ref = ref_id;
				// The same resolution file access applies: a content-id scope binds no entry.
				match cloudillo_core::file_access::resolve_scope_entry(
					&app.meta_adapter,
					tn_id,
					scope_fid,
				)
				.await
				{
					Some(v) => v.entry_id == via_entry_id,
					None => false,
				}
			} else {
				false
			}
		} else {
			// Session-authenticated user: verify actual file access using bare file_id
			use cloudillo_core::file_access::{self, FileAccessCtx};
			// Unscoped branch: `from_auth` carries `scope: None`.
			let ctx = FileAccessCtx::from_auth(Some(auth), &id_tag.0);
			match file_access::check_file_access(&app, tn_id, via_bare_file_id, &ctx, None).await {
				Ok(result) => {
					// The level the caller actually holds on the via file caps the
					// mint, exactly as the scoped arm's `access` does. `is_ok()`
					// alone succeeds at `Read`, so discarding this let a read-only
					// caller mint `:W` off a `'W'` embed link.
					caller_cap = Some(result.access_level);
					true
				}
				Err(_) => false,
			}
		};

		if !caller_has_via_access {
			warn!("Via token denied: caller has no access to source file {}", via_file_id);
			return Err(Error::PermissionDenied);
		}

		// Look up share entry: resource=target/embedded, subject=via/container
		let link_perm = app
			.meta_adapter
			.check_share_access(tn_id, 'F', &target_entry_id, 'F', &via_entry_id)
			.await?
			.ok_or_else(|| {
				warn!(
					"Via token denied: no file link from {} to {}",
					via_bare_file_id, target_file_id
				);
				Error::PermissionDenied
			})?;

		// Determine effective access: min(requested, link_permission, caller's own level).
		// Both arms above set `caller_cap` whenever `caller_has_via_access` holds, and the
		// handler has already returned when it does not — so the `None` default is
		// unreachable and fails closed if a future arm forgets to set it.
		//
		// `scope_char_within` caps admin at 'W' — a scope never carries share-management
		// authority. Its `None` arm is unreachable here: the link permission came from a
		// stored share entry.
		let asked = requested_access.min(AccessLevel::from_perm_char(link_perm));
		let caller_ceiling = caller_cap.unwrap_or(AccessLevel::None);
		let scope_char = cloudillo_core::file_access::scope_char_within(asked, caller_ceiling)
			.ok_or(Error::PermissionDenied)?;
		let target_scope = match &caller_ref {
			Some(r) => format!("file:{}:{}:{}", target_entry_id, scope_char, r),
			None => format!("file:{}:{}", target_entry_id, scope_char),
		};

		// Re-scoping a session is a renewal too; see `check_session_age`.
		let auth_time = auth.auth_time.unwrap_or(Timestamp(0));
		check_session_age(&app, tn_id, auth_time).await?;

		let token_result = app
			.auth_adapter
			.create_access_token(
				tn_id,
				&auth_adapter::AccessToken {
					iss: &id_tag.0,
					sub: derived_sub(auth),
					r: None,
					scope: Some(&target_scope),
					exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
					h: None,
					auth_time: Some(auth_time),
				},
			)
			.await?;

		info!(
			"Issued access token: id_tag={} sub={} scope={} via=cross_doc_link",
			id_tag.0,
			derived_sub(auth).unwrap_or("anonymous"),
			format_args!("file:{}:{}", target_entry_id, scope_char)
		);
		debug!("Created via token for {} at level {}", target_file_id, scope_char);
		let response = ApiResponse::new(json!({
			"token": token_result,
			"scope": target_scope,
			"resourceId": target_file_id,
			// Derived from the minted char, not recomputed: `scope_char_within` is the one
			// place the cap lives, and `to_scope_char` already caps Admin at 'W'.
			"accessLevel": AccessLevel::from_perm_char(scope_char).as_str(),
		}));
		return Ok((StatusCode::OK, Json(response)));
	}

	// If token is provided in query, verify it; otherwise use authenticated session
	if let Some(token_param) = query.token {
		debug!("Verifying action token from query parameter");
		let verify_fn = app.ext::<ActionVerifyFn>()?;
		let auth_action = verify_fn(&app, tn_id, &token_param, Some(&addr.ip()))
			.await
			.map_err(verify_failure_is_401)?;
		if *auth_action.aud.as_ref().ok_or(Error::PermissionDenied)?.as_ref() != *id_tag.0 {
			warn!("Auth action issuer {} doesn't match id_tag {}", auth_action.iss, id_tag.0);
			return Err(Error::PermissionDenied);
		}

		// See [`proxy_exchange_allowed`] for why PROXY, and only a short-lived one, is the
		// single action type tradeable for a session.
		let max_exp = Timestamp::from_now(PROXY_TOKEN_MAX_LIFETIME).0;
		if !proxy_exchange_allowed(&auth_action.t, auth_action.exp.map(|e| e.0), max_exp) {
			if auth_action.t.as_ref() == "PROXY" {
				warn!(
					issuer = %auth_action.iss,
					exp = ?auth_action.exp,
					"Access-token exchange denied - PROXY expiry missing or too distant"
				);
			} else {
				warn!(
					issuer = %auth_action.iss,
					action_type = %auth_action.t,
					"Access-token exchange denied - not a PROXY token"
				);
			}
			return Err(Error::PermissionDenied);
		}
		debug!(
			"Got auth action: iss={} sub={:?} exp={:?}",
			auth_action.iss, auth_action.sub, auth_action.exp
		);

		// Hatted session: `(hat community, local role)`. The mapped role *replaces* whatever
		// the member holds here directly, and is never persisted — it lives in the token only.
		let hat = match query.hat.as_deref() {
			Some(hat_token) => {
				let endorsement = verify_fn(&app, tn_id, hat_token, Some(&addr.ip()))
					.await
					.map_err(verify_failure_is_401)?;
				let peer = match app.meta_adapter.read_profile(tn_id, &endorsement.iss).await {
					Ok((_, p)) => Some(p),
					Err(Error::NotFound) => None,
					Err(e) => return Err(e),
				};
				let local = check_session_hat(
					&auth_action,
					&endorsement,
					&id_tag.0,
					Timestamp::now().0,
					peer.as_ref().map(signed_hat_peer),
				)?;
				// The hat never lifts a restriction we placed on the member directly. Suspended
				// is not ours: the member is lifted below.
				match app.meta_adapter.read_profile(tn_id, &auth_action.iss).await {
					Ok((_, p))
						if p.status.is_some_and(|s| {
							s != ProfileStatus::Suspended && s.restricts_access()
						}) =>
					{
						warn!(member = %auth_action.iss, "Hat session denied - member restricted");
						return Err(Error::PermissionDenied);
					}
					Ok(_) | Err(Error::NotFound) => {}
					Err(e) => return Err(e),
				}
				// Every credential check passed: a fresh PROXY/APRV proves the peer is reachable.
				// Later refusals (scope, token mint) refuse the request, not the credential, so
				// the lift stands.
				lift_and_refresh(&app, tn_id, &endorsement.iss).await;
				Some((endorsement.iss, local))
			}
			None => None,
		};
		// Same proof of life as the hat partner above; lifted before the role read below,
		// which must see `Active`.
		lift_and_refresh(&app, tn_id, &auth_action.iss).await;

		debug!(
			"Creating access token with t={}, u={}, scope={:?}",
			id_tag.0,
			auth_action.iss,
			query.scope.as_deref()
		);

		// Fetch profile roles from meta adapter and expand them
		// Hat replaces, never adds: a hatted session does not consult the direct roles at all.
		let read = match &hat {
			Some((_, local)) => Ok(Some(vec![local.clone()].into())),
			None => app.meta_adapter.read_profile_roles(tn_id, &auth_action.iss).await,
		};
		let profile_roles = match read {
			Ok(roles) => {
				debug!(
					"Found profile roles for {} in tn_id {:?}: {:?}",
					auth_action.iss, tn_id, roles
				);
				roles
			}
			Err(Error::NotFound) => {
				// Stranger requesting a federated access token — no local
				// profile, so no roles. Expected case in cross-instance flows.
				debug!(
					"No profile yet for {} in tn_id {:?}, issuing token without roles",
					auth_action.iss, tn_id
				);
				None
			}
			Err(e) => {
				warn!(
					"Failed to read profile roles for {} in tn_id {:?}: {}",
					auth_action.iss, tn_id, e
				);
				None
			}
		};

		let expanded_roles = profile_roles
			.as_ref()
			.map(|roles| expand_roles(roles))
			.filter(|s| !s.is_empty());

		debug!("Expanded roles for access token: {:?}", expanded_roles);

		// The caller may only be handed a scope for a file they can already reach.
		let caller_roles = expanded_roles
			.as_deref()
			.map(cloudillo_core::roles::parse_roles)
			.unwrap_or_default();
		let scope = validated_scope(
			&app,
			tn_id,
			&id_tag.0,
			&auth_action.iss,
			&caller_roles,
			hat.is_some(), // caller_hatted
			true,          // proxy
			query.scope.as_deref(),
		)
		.await?;

		let token_result = app
			.auth_adapter
			.create_access_token(
				tn_id,
				&auth_adapter::AccessToken {
					iss: &id_tag.0,
					sub: Some(&auth_action.iss),
					r: expanded_roles.as_deref(),
					scope: scope.as_deref(),
					exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
					h: hat.as_ref().map(|(h, _)| &**h),
					auth_time: None,
				},
			)
			.await?;
		info!(
			"Issued access token: id_tag={} sub={} scope={:?} hat={:?} via=action_token",
			id_tag.0, auth_action.iss, scope, hat
		);
		let mut body = json!({ "token": token_result });
		if let Some((hat_tag, role)) = &hat {
			body["hat"] = json!(hat_tag);
			body["role"] = json!(role);
		}
		let response = ApiResponse::new(body);
		Ok((StatusCode::OK, Json(response)))
	} else if let Some(code) = query.ref_id {
		// Exchange share link ref for scoped access token (no auth required). The request
		// carries the link code; refs are stored and scoped by its hash.
		let ref_id = ref_hash(&code);
		let is_refresh = query.refresh.unwrap_or(false);
		debug!("Exchanging share-link ref for scoped access token (refresh={})", is_refresh);

		let link_err = |e: Error| {
			warn!("Failed to resolve share-link ref: {}", e);
			match e {
				Error::NotFound => Error::ValidationError("Invalid or expired share link".into()),
				Error::ValidationError(_) | Error::RefExpired | Error::RefUsed => e,
				_ => Error::ValidationError("Invalid share link".into()),
			}
		};
		// A refresh is free only for the holder of a live token minted from this same ref (the
		// middleware has already refused an expired token or a revoked ref). It checks the ref's
		// tenant, type and expiry but not its count, so a spent single-use link keeps refreshing
		// while its token lives. Anything else redeems the link and consumes a use.
		let live_refresh = is_refresh
			&& maybe_auth.as_ref().is_some_and(|a| {
				a.tn_id == tn_id
					&& matches!(
						a.scope.as_deref().and_then(cloudillo_types::types::delegated_scope),
						Some(cloudillo_types::types::TokenScope::File { ref_id: Some(ref r), .. })
							if r.as_str() == &*ref_id
					)
			});
		let ref_data = if live_refresh {
			let ref_data = app
				.meta_adapter
				.get_ref(tn_id, &ref_id)
				.await?
				.ok_or_else(|| link_err(Error::NotFound))?;
			if ref_data.r#type.as_ref() != SHARE_FILE_REF_TYPE {
				return Err(Error::ValidationError("Invalid share link".into()));
			}
			if ref_data.expires_at.is_some_and(|e| e.0 <= Timestamp::now().0) {
				return Err(Error::RefExpired);
			}
			ref_data
		} else {
			// Validate, bind to this tenant, and only then consume, so a wrong-host request
			// cannot burn the ref.
			let (ref_tn_id, _ref_id_tag, ref_data) = app
				.meta_adapter
				.validate_ref(&ref_id, &[SHARE_FILE_REF_TYPE])
				.await
				.map_err(link_err)?;
			if ref_tn_id != tn_id {
				warn!(
					"Ref tenant mismatch: ref belongs to {:?} but request is for {:?}",
					ref_tn_id, tn_id
				);
				return Err(Error::PermissionDenied);
			}
			app.meta_adapter
				.use_ref(&ref_id, &[SHARE_FILE_REF_TYPE])
				.await
				.map_err(link_err)?;
			ref_data
		};

		// Extract resource_id (file_id) and access_level
		let file_id = ref_data
			.resource_id
			.ok_or_else(|| Error::ValidationError("Share link missing resource_id".into()))?;
		// `to_scope_char` caps admin at 'W', so a ref that somehow carried 'A' cannot emit
		// `file:{id}:A` — which `TokenScope::parse` rejects outright, silently denying the link.
		let access_level = AccessLevel::from_perm_char(ref_data.access_level.unwrap_or('R'));

		// Scope format: "file:{file_id}:{R|C|W}". `from_perm_char` never returns `None`, so
		// `to_scope_char`'s `None` arm is unreachable; deny rather than mint an unsupported scope.
		// The token's own claim adds `:{ref_hash(code)}`, so the middleware can refuse it once the
		// ref is revoked; the client is shown the plain scope. The claim is readable by whoever
		// holds the token (app iframes included), so it carries the hash, never the code: the hash
		// cannot be redeemed as a link.
		let scope_char = access_level.to_scope_char().ok_or(Error::PermissionDenied)?;
		let scope = format!("file:{}:{}", file_id, scope_char);
		let token_scope = format!("{}:{}", scope, ref_id);
		debug!("Creating scoped access token with scope={}", scope);

		let token_result = app
			.auth_adapter
			.create_access_token(
				tn_id,
				&auth_adapter::AccessToken {
					iss: &id_tag.0,
					sub: None, // Anonymous/guest access
					r: None,   // No roles for share link access
					scope: Some(&token_scope),
					exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
					h: None,
					auth_time: None,
				},
			)
			.await?;

		info!("Issued access token: id_tag={} sub=anonymous scope={} via=ref_id", id_tag.0, scope);
		debug!("Got scoped access token for share link");
		let mut result = json!({
			"token": token_result,
			"scope": scope,
			"resourceId": file_id.to_string(),
			// Same cap as the scope: a share link never reports admin.
			"accessLevel": access_level.min(AccessLevel::Write).as_str(),
		});
		if let Some(ref params) = ref_data.params {
			result["params"] = json!(params);
		}
		let response = ApiResponse::new(result);
		Ok((StatusCode::OK, Json(response)))
	} else if let Some(api_key) = query.api_key {
		// Exchange API key for access token (no auth required)
		debug!("Exchanging API key for access token");

		// Validate the API key: tenant binding, MFA rule, and a member key's live leader roles
		let validation = cloudillo_core::middleware::resolve_api_key(&app, &api_key, tn_id)
			.await
			.map_err(|e| {
			warn!("API key validation failed: {:?}", e);
			Error::PermissionDenied
		})?;

		// A member key is used directly, never exchanged: a JWT would freeze the member's roles
		// until it expires, while direct use re-reads them on every request.
		if validation.sub.is_some() {
			warn!("API key exchange refused: member key");
			return Err(Error::PermissionDenied);
		}
		// `validate_api_key` records nothing; this exchange is a key use like any other
		let _ = app
			.auth_adapter
			.touch_api_key(validation.key_id, Some(&addr.ip().to_string()))
			.await;

		// A key carrying a capability (DAV, notifications) reaches its routes directly, and an
		// `rfile:` key is only good for the proxy-token broker: neither is exchanged for an
		// access token. A list that does not parse is refused rather than read as unscoped.
		if let Some(s) = validation.scopes.as_deref() {
			let Some(set) = ScopeSet::parse(s) else {
				warn!("API key exchange refused: malformed scope list");
				return Err(Error::PermissionDenied);
			};
			if set.delegated.iter().any(|ts| matches!(ts, TokenScope::RemoteFile { .. })) {
				warn!("API key exchange refused: rfile key");
				return Err(Error::PermissionDenied);
			}
			if !set.caps.is_empty() {
				warn!("API key exchange refused: capability key");
				return Err(Error::PermissionDenied);
			}
		}

		debug!(
			"Creating access token from API key for id_tag={}, scopes={:?}",
			validation.id_tag, validation.scopes
		);

		// Create access token with API key's scopes
		let token_result = app
			.auth_adapter
			.create_access_token(
				tn_id,
				&auth_adapter::AccessToken {
					iss: &id_tag.0,
					sub: Some(&validation.id_tag),
					r: validation.roles.as_deref(),
					scope: validation.scopes.as_deref(),
					exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
					h: None,
					auth_time: validation.auth_time,
				},
			)
			.await?;

		info!(
			"Issued access token: id_tag={} sub={} scope={:?} via=api_key",
			id_tag.0, validation.id_tag, validation.scopes
		);

		let response = ApiResponse::new(json!({ "token": token_result }));
		Ok((StatusCode::OK, Json(response)))
	} else {
		// Use authenticated session token - requires auth
		let auth = maybe_auth.ok_or(Error::Unauthorized)?;

		// A scoped token (e.g. a share link) must never mint a broader session token.
		// Only this bare, param-less branch is closed: `via` (cross-document
		// re-scoping) accepts a scoped bearer and `refId` needs no auth at all —
		// which is why `cloudillo_core::scope` still allowlists this path for `file:*`.
		if auth.scope.is_some() {
			warn!("Scoped token attempted to mint an unscoped session token");
			return Err(Error::PermissionDenied);
		}
		// A hatted session is refreshed by re-running the handshake, never by a role re-read:
		// the mapped roles are not stored here, so a re-read would mint a role-less session.
		// Its one mint is a `file:` scope for iframe apps, keeping the presented `r` and `h`.
		let auth_time = auth.auth_time.unwrap_or(Timestamp(0));
		if let Some(hat) = auth.hat.as_deref() {
			check_session_age(&app, tn_id, auth_time).await?;
			let exp = hatted_scope_exp(auth.exp, query.scope.as_deref(), Timestamp::now())?;
			let scope = validated_scope(
				&app,
				tn_id,
				&id_tag.0,
				&auth.id_tag,
				&auth.roles,
				true,  // caller_hatted
				false, // proxy
				query.scope.as_deref(),
			)
			.await?;
			let roles = auth.roles.join(",");
			let token_result = app
				.auth_adapter
				.create_access_token(
					tn_id,
					&auth_adapter::AccessToken {
						iss: &id_tag.0,
						sub: Some(&auth.id_tag),
						r: Some(roles.as_str()).filter(|r| !r.is_empty()),
						scope: scope.as_deref(),
						exp,
						h: Some(hat),
						auth_time: Some(auth_time),
					},
				)
				.await?;
			info!(
				"Issued access token: id_tag={} sub={} scope={:?} hat={} via=hatted_session",
				id_tag.0, auth.id_tag, scope, hat
			);
			let response = ApiResponse::new(json!({ "token": token_result }));
			return Ok((StatusCode::OK, Json(response)));
		}

		debug!(
			"Using authenticated session for id_tag={}, scope={:?}",
			auth.id_tag,
			query.scope.as_deref()
		);

		// A session token minted here is a renewal too; see `check_session_age`.
		check_session_age(&app, tn_id, auth_time).await?;

		// Re-read rather than copy the presented `r` claim forward; see `reread_roles`.
		let expanded_roles = reread_roles(&app, tn_id, &id_tag.0, &auth).await?;

		// The caller may only be handed a scope for a file they can already reach.
		// Scored on the *re-read* set above, not the presented token's `r` claim — that claim
		// is what the re-read exists to distrust, and it decides both `ApkgPublish` and the
		// role rung of `file_access`.
		let caller_roles = expanded_roles
			.as_deref()
			.map(cloudillo_core::roles::parse_roles)
			.unwrap_or_default();
		let scope = validated_scope(
			&app,
			tn_id,
			&id_tag.0,
			&auth.id_tag,
			&caller_roles,
			auth.hat.is_some(), // caller_hatted
			false,              // proxy
			query.scope.as_deref(),
		)
		.await?;

		let token_result = app
			.auth_adapter
			.create_access_token(
				tn_id,
				&auth_adapter::AccessToken {
					iss: &id_tag.0,
					sub: Some(&auth.id_tag),
					r: expanded_roles.as_deref(),
					scope: scope.as_deref(),
					exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
					h: None,
					auth_time: Some(auth_time),
				},
			)
			.await?;
		info!(
			"Issued access token: id_tag={} sub={} scope={:?} via=session",
			id_tag.0, auth.id_tag, scope
		);
		let response = ApiResponse::new(json!({ "token": token_result }));
		Ok((StatusCode::OK, Json(response)))
	}
}

/// # POST /api/auth/hat-endorse
/// Body `{peer, token}`.
/// Runs at the hat community: vouches, to `peer`, for the PROXY issuer's role here. The
/// endorsement is a plain 60s `APRV` minted straight through the auth adapter and never
/// stored — a credential for one `access-token` `hat` exchange, not an action.
#[derive(Deserialize)]
pub struct HatEndorseReq {
	peer: String,
	token: String,
}

pub async fn post_hat_endorse(
	State(app): State<App>,
	tn_id: TnId,
	id_tag: IdTag,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	JsonBody(query): JsonBody<HatEndorseReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<serde_json::Value>>)> {
	let verify_fn = app.ext::<ActionVerifyFn>()?;
	let proxy = verify_fn(&app, tn_id, &query.token, Some(&addr.ip()))
		.await
		.map_err(verify_failure_is_401)?;
	let max_exp = Timestamp::from_now(PROXY_TOKEN_MAX_LIFETIME).0;
	if proxy.aud.as_deref() != Some(&*id_tag.0)
		|| !proxy_exchange_allowed(&proxy.t, proxy.exp.map(|e| e.0), max_exp)
	{
		warn!(issuer = %proxy.iss, "Hat endorsement denied - not a short-lived PROXY to us");
		return Err(Error::PermissionDenied);
	}
	if !validate_id_tag(&query.peer) || query.peer == *id_tag.0 || query.peer == *proxy.iss {
		return Err(Error::ValidationError("invalid peer".into()));
	}

	// A fresh PROXY to us proves the member is reachable; lifted before the role read below,
	// which must see `Active`. A later role or peer refusal refuses the endorsement, not the
	// credential, so the lift stands.
	lift_and_refresh(&app, tn_id, &proxy.iss).await;
	// No active role here, no hat.
	let role = active_member_role(&app, tn_id, &proxy.iss).await?.ok_or(Error::NotFound)?;

	let peer = match app.meta_adapter.read_profile(tn_id, &query.peer).await {
		Ok((_, p)) => Some(p),
		Err(Error::NotFound) => None,
		Err(e) => return Err(e),
	};
	let peer = peer.as_ref().map(|p| {
		let (typ, usable, _) = hat_peer(p);
		(typ, usable, p.peer_hat_roles.as_deref())
	});
	check_endorse_peer(peer, &role).inspect_err(|e| {
		if matches!(e, Error::PermissionDenied) {
			warn!(peer = %query.peer, "Hat endorsement denied - not a usable connected community");
		}
	})?;

	let token = app
		.auth_adapter
		.create_action_token(
			tn_id,
			CreateAction {
				typ: "APRV".into(),
				audience_tag: Some(query.peer.as_str().into()),
				subject: Some(format!("@{}", proxy.iss).into()),
				content: Some(json!({ "r": role })),
				expires_at: Some(Timestamp::from_now(60)),
				..Default::default()
			},
		)
		.await?;
	info!(
		"Issued hat endorsement: hat={} member={} peer={} role={}",
		id_tag.0, proxy.iss, query.peer, role
	);
	let response = ApiResponse::new(json!({ "token": token }));
	Ok((StatusCode::OK, Json(response)))
}

/// May we endorse `role` to `peer`, given as `(type, usable, peer_hat_roles)`? Only to a
/// connected, unrestricted community (`PermissionDenied`). Advisory skip (`NotFound`): the
/// peer's published map already refuses this role. An absent or unparsable map endorses
/// anyway — the peer decides.
fn check_endorse_peer(peer: Option<(ProfileType, bool, Option<&str>)>, role: &str) -> ClResult<()> {
	let Some((ProfileType::Community, true, map)) = peer else {
		return Err(Error::PermissionDenied);
	};
	if let Some(map) = map.and_then(parse_hat_roles)
		&& map_hat_role(&map, role).is_none()
	{
		return Err(Error::NotFound);
	}
	Ok(())
}

/// # POST /api/auth/proxy-token
/// Generate a proxy token for federation (allows this user to authenticate on behalf of the server)
/// Body `{idTag?, hat?}`, may be omitted. If `idTag` is provided and different from the current server, this will
/// perform a federated token exchange with the target server.
/// An `rfile:{idTag}:{fileId}:{R|W}` key gets only a token from its bound `idTag`, capped by the
/// remote at `file:{fileId}:{R|W}`; a differing `idTag` or any `hat` is refused.
#[skip_serializing_none]
#[derive(Serialize)]
pub struct ProxyTokenRes {
	token: String,
	/// User's roles in this context (extracted from JWT for federated tokens)
	roles: Option<Vec<String>>,
	/// Hat community the session was entered with (`hat` only)
	hat: Option<String>,
	/// Local role the target mapped the hat to (`hat` only)
	role: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct ProxyTokenReq {
	#[serde(rename = "idTag")]
	id_tag: Option<String>,
	/// Enter `idTag` wearing this community's hat (requires a federated `idTag`)
	hat: Option<String>,
}

/// `data` of the `ApiResponse` envelope around a federated token exchange.
#[derive(Deserialize)]
struct TokenEnvelope {
	data: TokenData,
}

#[derive(Deserialize)]
struct TokenData {
	token: String,
	role: Option<String>,
}

/// Hat session handshake from the member's own node: a PROXY to the hat community buys a
/// short-lived endorsement, which a second PROXY presents at the target. Returns the target's
/// access token and the local role it mapped the hat to.
///
/// Errors keep the remote's status class (`Request::post`, i.e. `error_for_status`): 404 →
/// `NotFound` (no role at the hat, or the hat's published map for the target skips it),
/// 401/403 → `PermissionDenied`, 429/503 → `ServiceUnavailable`, 400/413/422 →
/// `ValidationError`, anything else → `NetworkError`.
async fn hat_session(
	app: &App,
	tn_id: TnId,
	target: &str,
	hat: &str,
) -> ClResult<(String, Option<String>)> {
	let mint_proxy = |aud: &str| {
		app.auth_adapter.create_action_token(
			tn_id,
			CreateAction {
				typ: "PROXY".into(),
				audience_tag: Some(aud.into()),
				expires_at: Some(Timestamp::from_now(60)),
				..Default::default()
			},
		)
	};
	let proxy = mint_proxy(hat).await?;
	let endorsement: TokenEnvelope = app
		.request
		.post(tn_id, hat, "/auth/hat-endorse", &json!({ "peer": target, "token": proxy }))
		.await?;
	let hat_token = endorsement.data.token;
	let proxy = mint_proxy(target).await?;
	let session: TokenEnvelope = app
		.request
		.post(tn_id, target, "/auth/access-token", &json!({ "token": proxy, "hat": hat_token }))
		.await?;
	Ok((session.data.token, session.data.role))
}

pub async fn post_proxy_token(
	State(app): State<App>,
	IdTag(own_id_tag): IdTag,
	Auth(auth): Auth,
	body: Option<JsonBody<ProxyTokenReq>>,
) -> ClResult<(StatusCode, Json<ApiResponse<ProxyTokenRes>>)> {
	let query = body.map(|JsonBody(b)| b).unwrap_or_default();
	// An `rfile:` key is the one delegated token this route serves, and only for its binding.
	// It returns unconditionally: it must never reach the unscoped branches below.
	if let Some(TokenScope::RemoteFile { id_tag, file_id, access }) =
		auth.scope.as_deref().and_then(cloudillo_types::types::delegated_scope)
	{
		return remote_file_proxy_token(
			&app,
			&own_id_tag,
			&auth,
			&query,
			&id_tag,
			&file_id,
			access,
		)
		.await;
	}
	// `scope::scope_permits` keeps every other delegated token off this route. Fail closed
	// here as well, for both branches: a share-link token must never be able to renew itself
	// past its link's revocation, and re-deriving roles below would hand it the tenant's own
	// (its `id_tag` *is* the tenant, since it is minted `sub: None`).
	if auth.scope.is_some() {
		warn!(subject = %auth.id_tag, scope = ?auth.scope.as_deref().map(scope_for_log), "Proxy token denied - delegated token");
		return Err(Error::PermissionDenied);
	}
	// Before `reread_roles`, which falls back to the presented `r` on a transient error: a
	// hatted session re-enters through the handshake, in either branch.
	if auth.hat.is_some() {
		return Err(Error::Unauthorized);
	}
	// Both branches mint from the presented session; see `check_session_age`.
	let auth_time = auth.auth_time.unwrap_or(Timestamp(0));
	check_session_age(&app, auth.tn_id, auth_time).await?;
	if let Some(hat) = query.hat.as_deref() {
		// Both name remote hosts, so they must be canonical id_tags.
		let bad_target = |t: &str| !validate_id_tag(t) || t == hat || t == own_id_tag.as_ref();
		if !validate_id_tag(hat)
			|| hat == own_id_tag.as_ref()
			|| query.id_tag.as_deref().is_none_or(bad_target)
		{
			return Err(Error::ValidationError("hat needs a distinct federated idTag".into()));
		}
	}

	// Re-read rather than copy the presented `r` claim forward; see `reread_roles`.
	let expanded_roles = reread_roles(&app, auth.tn_id, &own_id_tag, &auth).await?;

	// If target idTag is specified and different from own server, use federation
	if let Some(ref target_id_tag) = query.id_tag
		&& target_id_tag != own_id_tag.as_ref()
	{
		// Federated exchange mints a token in which the *tenant* vouches for the caller
		// toward a remote server, so it stays owner/leader-only — and that standing is
		// re-read from storage above, not taken from the presented `r` claim, which a
		// since-revoked leader would otherwise keep presenting until their token expired.
		// The local branch below is an ordinary self-scoped session token and needs only auth.
		let reread = cloudillo_core::roles::parse_roles(expanded_roles.as_deref().unwrap_or(""));
		if !cloudillo_core::roles::is_leader(&reread) {
			warn!(
				subject = %auth.id_tag,
				target = %target_id_tag,
				"Federated proxy token denied - owner/leader required"
			);
			return Err(Error::PermissionDenied);
		}

		debug!("Getting federated proxy token for {} -> {}", &auth.id_tag, target_id_tag);

		// Mint fresh on each call: clients want full TTL, cache is for server-to-server only.
		let (token, role) = match query.hat.as_deref() {
			Some(hat) => hat_session(&app, auth.tn_id, target_id_tag, hat).await?,
			None => (app.request.create_proxy_token(auth.tn_id, target_id_tag).await?.into(), None),
		};

		let roles = federated_token_roles(&token);

		info!(
			"Issued proxy token: id_tag={} sub={} target={} hat={:?} via=federation",
			own_id_tag, auth.id_tag, target_id_tag, query.hat
		);
		let response =
			ApiResponse::new(ProxyTokenRes { token, roles, hat: query.hat.clone(), role });
		return Ok((StatusCode::OK, Json(response)));
	}

	// Default: create local access token (valid on own server)
	debug!("Generating local access token for {}", &auth.id_tag);

	let roles_str = expanded_roles.unwrap_or_default();
	let token = app
		.auth_adapter
		.create_access_token(
			auth.tn_id,
			&auth_adapter::AccessToken {
				iss: &own_id_tag,
				sub: Some(&auth.id_tag),
				r: if roles_str.is_empty() { None } else { Some(&roles_str) },
				scope: None,
				exp: Timestamp::from_now(ACCESS_TOKEN_EXPIRY),
				h: None,
				auth_time: Some(auth_time),
			},
		)
		.await?;

	info!("Issued proxy token: id_tag={} sub={} via=local", own_id_tag, auth.id_tag);
	// Return roles alongside token for local context
	let roles: Vec<String> = roles_str
		.split(',')
		.filter(|s| !s.is_empty())
		.map(ToString::to_string)
		.collect();
	let response = ApiResponse::new(ProxyTokenRes {
		token: token.to_string(),
		roles: Some(roles),
		hat: None,
		role: None,
	});

	Ok((StatusCode::OK, Json(response)))
}

/// The `r` claim of a token a remote signed for us, for `ProxyTokenRes::roles`.
fn federated_token_roles(token: &str) -> Option<Vec<String>> {
	#[derive(Deserialize)]
	struct AccessTokenClaims {
		r: Option<String>,
	}
	match decode_jwt_no_verify::<AccessTokenClaims>(token) {
		Ok(claims) => {
			debug!("Decoded federated token, roles claim: {:?}", claims.r);
			claims.r.map(|r| r.split(',').map(String::from).collect())
		}
		Err(e) => {
			warn!("Failed to decode federated token for roles: {:?}", e);
			None
		}
	}
}

/// The `rfile:` branch of `post_proxy_token`: `idTag` and scope come only from the key's
/// binding. The remote mints and caps the token at the member's real access (its
/// `validated_scope`); this node only vouches for identity. Minted fresh, never cached.
/// A drive target (`__root__`, `~name`, `*`) is forwarded unchanged as `file:{target}:{lvl}`;
/// the remote narrows it to the member's own access.
async fn remote_file_proxy_token(
	app: &App,
	own_id_tag: &str,
	auth: &auth_adapter::AuthCtx,
	query: &ProxyTokenReq,
	id_tag: &str,
	file_id: &str,
	access: AccessLevel,
) -> ClResult<(StatusCode, Json<ApiResponse<ProxyTokenRes>>)> {
	if query.hat.is_some() || auth.hat.is_some() {
		warn!(subject = %auth.id_tag, "Proxy token denied - hat with a remote-file key");
		return Err(Error::PermissionDenied);
	}
	if query.id_tag.as_deref().is_some_and(|t| t != id_tag) || id_tag == own_id_tag {
		warn!(
			subject = %auth.id_tag,
			bound = %id_tag,
			"Proxy token denied - idTag not the key's binding"
		);
		return Err(Error::PermissionDenied);
	}
	// API keys are not sessions (no expiry by design); re-read leader standing.
	let reread = reread_roles(app, auth.tn_id, own_id_tag, auth).await?;
	if !cloudillo_core::roles::is_leader(&cloudillo_core::roles::parse_roles(
		reread.as_deref().unwrap_or(""),
	)) {
		warn!(
			subject = %auth.id_tag,
			target = %id_tag,
			"Remote-file proxy token denied - owner/leader required"
		);
		return Err(Error::PermissionDenied);
	}
	// `RemoteFile` parses only R or W, so `None` here is unreachable; fail closed regardless.
	let level = access.to_scope_char().ok_or(Error::PermissionDenied)?;
	let scope = format!("file:{file_id}:{level}");
	let token: String =
		app.request.create_scoped_proxy_token(auth.tn_id, id_tag, &scope).await?.into();
	let roles = federated_token_roles(&token);
	info!(
		"Issued proxy token: id_tag={} sub={} target={} scope={} via=rfile",
		own_id_tag, auth.id_tag, id_tag, scope
	);
	let response = ApiResponse::new(ProxyTokenRes { token, roles, hat: None, role: None });
	Ok((StatusCode::OK, Json(response)))
}

/// # POST /api/auth/password/set
/// Set password using a reference (welcome or password reset)
/// This endpoint is used during registration (welcome ref) and password reset flows.
/// An account with TOTP set up must also send `code`: missing → 400 `mfa code required`,
/// wrong → 403; either way the ref is kept and the password is unchanged.
#[derive(Deserialize)]
pub struct SetPasswordReq {
	#[serde(rename = "refId")]
	ref_id: String,
	#[serde(rename = "newPassword")]
	new_password: String,
	/// TOTP code; required when the account has MFA set up
	#[serde(default)]
	code: Option<String>,
	/// This device holds a remembered-device key; see [`PasswordReq`]. On the MFA step it is
	/// sent again to `/api/auth/login/mfa`.
	#[serde(default)]
	remember: Option<bool>,
	#[serde(rename = "deviceName")]
	device_name: Option<String>,
}

pub async fn post_set_password(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	IdTag(host_id_tag): IdTag,
	JsonBody(req): JsonBody<SetPasswordReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<LoginRes>>)> {
	// Validate new password strength
	if req.new_password.trim().is_empty() {
		return Err(Error::ValidationError("Password cannot be empty or only whitespace".into()));
	}

	if req.new_password.len() < 8 {
		return Err(Error::ValidationError("Password must be at least 8 characters".into()));
	}

	// The request carries the link code; refs are keyed by its hash.
	let ref_hash = ref_hash(&req.ref_id);

	// Validate the ref non-destructively first so we can refuse to consume
	// the counter when the IDP-activation gate is still engaged. The user
	// will retry from the same welcome link after activating their identity.
	let (tn_id, id_tag, _) = app
		.meta_adapter
		.validate_ref(&ref_hash, &[WELCOME_REF_TYPE, PASSWORD_REF_TYPE])
		.await
		.map_err(|e| {
			warn!(ref_hash = %ref_log_id(&ref_hash), error = %e, "Failed to validate ref");
			match e {
				Error::NotFound => Error::ValidationError("Invalid or expired reference".into()),
				Error::ValidationError(_) | Error::RefExpired | Error::RefUsed => e,
				_ => Error::ValidationError("Invalid reference".into()),
			}
		})?;

	// Bind the ref to the host tenant before any mutation. `validate_ref` is
	// tenant-agnostic, so without this a ref belonging to tenant A could be
	// posted to tenant B's host and A's password would be changed (a
	// cross-tenant write) before `create_tenant_login` below refused the
	// session. Same check as the `refId` branch in `post_access_token`.
	if id_tag.as_ref() != host_id_tag.as_ref() {
		warn!(
			ref_owner = %id_tag,
			host = %host_id_tag,
			"set-password ref does not belong to the host tenant"
		);
		return Err(Error::PermissionDenied);
	}

	// Defence-in-depth: the frontend gates the password form on
	// /api/refs/{refId}/idp-status, but a curl client could otherwise post
	// straight here with an active welcome ref. Reject while the gate is
	// engaged; the counter is preserved (validate_ref doesn't decrement) so
	// the user can retry after activating.
	//
	// Fail closed on transient settings-adapter errors — if we cannot tell
	// whether the gate is engaged we must not silently allow the password set.
	match app.settings.get(tn_id, "ui.onboarding").await {
		Ok(Some(SettingValue::String(ref s))) if s == "verify-idp" => {
			return Err(Error::ValidationError(
				"Identity is not yet activated. Please click the activation link \
				 in your identity-provider email first."
					.into(),
			));
		}
		Ok(Some(_) | None) => {}
		Err(e) => {
			warn!(error = %e, ?tn_id, "Failed to read ui.onboarding gate; rejecting set-password");
			return Err(Error::ValidationError(
				"Unable to verify identity activation status, please try again".into(),
			));
		}
	}

	// A reset link proves email access only: an enrolled account also needs its code, checked
	// before anything changes.
	let enrolled = app.auth_adapter.get_totp(tn_id).await?;
	if let Some((secret, last_step)) = &enrolled {
		let Some(code) = req.code.as_deref() else {
			return Err(Error::ValidationError("mfa code required".into()));
		};
		let check = totp::spend_code(&app, &addr, tn_id, secret, *last_step, code).await?;
		if let totp::CodeCheck::Wrong = check {
			let details = json!({ "method": "set-password" });
			crate::audit::record_auth_fail(
				&app,
				"auth.login",
				Some(tn_id),
				&id_tag,
				&addr,
				details,
			)
			.await;
			tokio::time::sleep(std::time::Duration::from_secs(1)).await;
			return Err(Error::PermissionDenied);
		}
	}

	info!(
		tn_id = ?tn_id,
		id_tag = %id_tag,
		"Setting password via reference"
	);

	// Consume the ref now that we're committed to the success path. Both types are single-use
	// here: a reopened `welcome` link gets 410 E-REF-USED from `validate_ref` above, and the shell
	// sends the user to login (onboarding resumes from `ui.onboarding`). Unlimited (NULL count)
	// refs stay usable.
	app.meta_adapter
		.use_ref(&ref_hash, &[WELCOME_REF_TYPE, PASSWORD_REF_TYPE])
		.await
		.map_err(|e| {
			warn!(ref_hash = %ref_log_id(&ref_hash), error = %e, "Failed to use ref");
			match e {
				Error::NotFound => Error::ValidationError("Invalid or expired reference".into()),
				Error::ValidationError(_) | Error::RefExpired | Error::RefUsed => e,
				_ => Error::ValidationError("Invalid reference".into()),
			}
		})?;

	// Cut on both sides of the change, as in `post_password`
	cut_sessions(&app, tn_id).await?;
	app.auth_adapter.update_tenant_password(&id_tag, &req.new_password).await?;
	// Before the MFA step below too: `post_login_mfa` mints its session with `auth_time = now`
	cut_sessions(&app, tn_id).await?;

	info!(
		tn_id = ?tn_id,
		id_tag = %id_tag,
		"Password set successfully, generating login token"
	);

	// Not enrolled but `auth.mfa = required`: hand out the same forced-enroll step as
	// `post_login` instead of a session (finished at `/api/auth/login/mfa`). An enrolled
	// account already passed its code above.
	if enrolled.is_none()
		&& let Some(challenge) = totp::login_challenge(&app, tn_id, &id_tag).await?
	{
		let response = ApiResponse::new(LoginRes::Mfa(challenge));
		return Ok((StatusCode::OK, Json(response)));
	}

	// Create a login token for the user. `id_tag == host_id_tag` is enforced by
	// the guard above, so the auth adapter's host binding cannot fail here.
	let auth = app
		.auth_adapter
		.create_tenant_login(&id_tag, &host_id_tag, Timestamp::now())
		.await?;

	// Return login info using the existing return_login helper
	let (_status, Json(mut login_data)) = return_login(&app, auth).await?;
	login_succeeded(&app, tn_id, &id_tag, &addr, "link", Some(addr.ip())).await;
	// `cut_sessions` above dropped this device's remembered key too: hand it a new one
	if req.remember == Some(true) {
		let name = req.device_name.as_deref();
		login_data.api_key =
			crate::api_key::mint_remember_key(&app, &addr, tn_id, &id_tag, name).await;
	}
	let response = ApiResponse::new(LoginRes::Login(login_data));

	Ok((StatusCode::OK, Json(response)))
}

/// # POST /api/onboarding/complete
/// Finish the onboarding wizard, for the tenant account itself.
///
/// `post_set_password` already consumed the `welcome` ref, so this endpoint consumes nothing: it
/// checks that `refId` is a welcome ref of this tenant (403 otherwise) and returns 204, also on a
/// retried Finish. Clearing the `ui.onboarding` gate is done by the frontend via
/// `settings.update` to avoid a double-clear race.
#[derive(Deserialize)]
pub struct CompleteOnboardingReq {
	#[serde(rename = "refId")]
	ref_id: String,
}

pub async fn post_complete_onboarding(
	State(app): State<App>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<CompleteOnboardingReq>,
) -> ClResult<StatusCode> {
	// The account itself, SADM excluded: no other session may retire its welcome link.
	if !cloudillo_core::abac::is_tenant_self(&auth, &tenant_id_tag) {
		warn!(caller = %auth.id_tag, "complete-onboarding: not the account itself");
		return Err(Error::PermissionDenied);
	}
	// Tenant-scoped lookup, so a used ref still proves ownership and a foreign one is not found.
	// `refId` is the link code from the welcome URL; refs are keyed by its hash.
	let ref_hash = ref_hash(&req.ref_id);
	match app.meta_adapter.get_ref(auth.tn_id, &ref_hash).await? {
		Some(r) if &*r.r#type == WELCOME_REF_TYPE => {
			info!(id_tag = %auth.id_tag, "Onboarding completed");
		}
		_ => {
			warn!(caller = %auth.id_tag, "complete-onboarding: not a welcome ref of this tenant");
			return Err(Error::PermissionDenied);
		}
	}

	// Close the onboarding passkey exemption (`webauthn::in_onboarding`): drop every welcome ref.
	// A retried Finish then finds no ref and gets 403; the shell only logs that.
	let opts = meta_adapter::ListRefsOptions {
		typ: Some(WELCOME_REF_TYPE.to_string()),
		..Default::default()
	};
	for r in app.meta_adapter.list_refs(auth.tn_id, &opts).await? {
		app.meta_adapter.delete_ref(auth.tn_id, &r.ref_id).await?;
	}

	Ok(StatusCode::NO_CONTENT)
}

/// # POST /api/auth/password/reset
/// Request a password reset email (user-initiated)
/// Always returns success to prevent email enumeration
#[derive(Deserialize)]
pub struct ForgotPasswordReq {
	email: String,
}

#[derive(Serialize)]
pub struct ForgotPasswordRes {
	message: String,
}

/// Password-reset requests, sliding hour, keyed `"<tn_id>:<ip>"`.
static RESET_HOURLY: std::sync::LazyLock<cloudillo_core::alert::WindowCounter> =
	std::sync::LazyLock::new(|| {
		cloudillo_core::alert::WindowCounter::new(std::time::Duration::from_hours(1))
	});
/// Password-reset requests, sliding day, keyed `"<tn_id>:<ip>"` and `"<tn_id>"`.
static RESET_DAILY: std::sync::LazyLock<cloudillo_core::alert::WindowCounter> =
	std::sync::LazyLock::new(|| {
		cloudillo_core::alert::WindowCounter::new(std::time::Duration::from_hours(24))
	});

pub async fn post_forgot_password(
	State(app): State<App>,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	id_tag_ext: Option<IdTag>,
	JsonBody(req): JsonBody<ForgotPasswordReq>,
) -> ClResult<(StatusCode, Json<ApiResponse<ForgotPasswordRes>>)> {
	let email = req.email.trim().to_lowercase();

	info!(email = %email, ip = %addr.ip(), "Password reset requested");

	// Success response (always returned for security)
	let success_response = || {
		ApiResponse::new(ForgotPasswordRes {
			message: "If an account with this email exists, a password reset link has been sent."
				.to_string(),
		})
	};

	// Basic email validation
	if !email.contains('@') || email.len() < 5 {
		return Ok((StatusCode::OK, Json(success_response())));
	}

	// Scope lookup to the current Host's tenant so that when the same email is
	// registered against multiple tenants we only match the one the user is on.
	let Some(IdTag(host_id_tag)) = id_tag_ext else {
		info!(email = %email, "No Host/IdTag on request; returning silent success");
		return Ok((StatusCode::OK, Json(success_response())));
	};

	let auth_opts =
		ListTenantsOptions { status: None, q: Some(&host_id_tag), limit: Some(10), offset: None };
	let tenants = match app.auth_adapter.list_tenants(&auth_opts).await {
		Ok(t) => t,
		Err(e) => {
			warn!(id_tag = %host_id_tag, error = ?e, "Failed to look up tenant by id_tag");
			return Ok((StatusCode::OK, Json(success_response())));
		}
	};

	// Pick exact id_tag match, then verify email matches the submitted email.
	let tenant = tenants.into_iter().find(|t| {
		t.id_tag.as_ref() == host_id_tag.as_ref() && t.email.as_deref() == Some(email.as_str())
	});

	let Some(tenant) = tenant else {
		info!(id_tag = %host_id_tag, "Host tenant has no matching email (not revealing)");
		return Ok((StatusCode::OK, Json(success_response())));
	};

	let tn_id = tenant.tn_id;
	let id_tag = tenant.id_tag.to_string();

	// Quota, in memory (lost on restart): per (tenant, client IP) 3/hour and 5/day, per
	// tenant 20/day, so one outsider cannot use up the owner's quota.
	let ip_key = format!("{}:{}", tn_id.0, addr.ip());
	let tn_key = tn_id.0.to_string();
	// A refused request may leave an earlier quota's hit counted: fine for an abuse quota.
	if RESET_HOURLY.hit(&ip_key, 3).is_err()
		|| RESET_DAILY.hit(&ip_key, 5).is_err()
		|| RESET_DAILY.hit(&tn_key, 20).is_err()
	{
		info!(tn_id = ?tn_id, id_tag = %id_tag, ip = %addr.ip(), "Password reset rate limited");
		return Ok((StatusCode::OK, Json(success_response())));
	}

	let now = Timestamp::now().0;

	// Get tenant meta data for the name
	let user_name = app
		.meta_adapter
		.read_tenant(tn_id)
		.await
		.map_or_else(|_| id_tag.clone(), |t| t.name.to_string());

	// Create password reset ref
	let expires_at = Some(Timestamp(now + 86400)); // 24 hours
	let (ref_id, reset_url) = match create_ref_internal(
		&app,
		tn_id,
		CreateRefInternalParams {
			id_tag: &id_tag,
			typ: PASSWORD_REF_TYPE,
			description: Some("User-initiated password reset"),
			expires_at,
			path_prefix: "/reset-password",
			..Default::default()
		},
	)
	.await
	{
		Ok(result) => result,
		Err(e) => {
			warn!(tn_id = ?tn_id, id_tag = %id_tag, error = ?e, "Failed to create password reset ref");
			return Ok((StatusCode::OK, Json(success_response())));
		}
	};

	// A new code replaces the previous one only when the same IP asked for both: refs store
	// no IP, and invalidating unconditionally would let an outsider kill the owner's link.
	// The swap stores the hash, the refs key, so the code never sits in memory.
	let new_ref_hash = ref_hash(&ref_id);
	if let Some(prev) = cloudillo_core::alert::swap_last_reset(tn_id, addr.ip(), &new_ref_hash)
		&& let Err(e) = app.meta_adapter.delete_ref(tn_id, &prev).await
	{
		warn!(
			tn_id = ?tn_id,
			ref_hash = %ref_log_id(&prev),
			error = ?e,
			"Failed to invalidate previous password reset ref"
		);
	}

	// Get tenant's preferred language
	let lang = get_tenant_lang(&app.settings, tn_id).await;

	// A password reset is for the user's own account, so the email is branded with
	// the user's id_tag (subject prefix + sender name), not the node's base tenant.
	let email_params = EmailTaskParams {
		to: email.clone(),
		subject: None,
		template_name: "password_reset".to_string(),
		template_vars: serde_json::json!({
			"identity_tag": user_name,
			"idTag": id_tag,
			"instance_name": "Cloudillo",
			"reset_link": reset_url,
			"expire_hours": 24,
		}),
		lang,
		custom_key: Some(format!("pw-reset:{}:{}", tn_id.0, now)),
		from_name_override: Some(format!("Cloudillo | {}", id_tag.to_uppercase())),
		delay_seconds: None,
		notify_guard: None,
	};

	if let Err(e) =
		EmailModule::schedule_email_task(&app.scheduler, &app.settings, tn_id, email_params).await
	{
		warn!(tn_id = ?tn_id, id_tag = %id_tag, error = ?e, "Failed to schedule password reset email");
		// Still return success to not reveal anything
	} else {
		info!(
			tn_id = ?tn_id,
			id_tag = %id_tag,
			ref_hash = %ref_log_id(&new_ref_hash),
			"Password reset email scheduled"
		);
	}

	Ok((StatusCode::OK, Json(success_response())))
}

// ============================================================================
// POST /api/auth/login/init — unauthenticated login-page bootstrap
// ============================================================================

/// QR session, a "passkeys exist" flag (the challenge itself is minted at prompt time) and
/// the masked email for forgot-password.
#[skip_serializing_none]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginInitResponse {
	qr: crate::qr_login::InitResponse,
	passkeys: bool,
	masked_email: Option<String>,
}

/// An authenticated caller is refused with 400: renewing a session is
/// `POST /api/auth/session/renew`, which is ban-enforced; this route is not.
pub async fn post_login_init(
	State(app): State<App>,
	OptionalAuth(auth): OptionalAuth,
	tn_id: TnId,
	id_tag: IdTag,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	headers: HeaderMap,
) -> ClResult<(StatusCode, Json<ApiResponse<LoginInitResponse>>)> {
	if auth.is_some() {
		return Err(Error::ValidationError(
			"already authenticated - use POST /api/auth/session/renew".into(),
		));
	}
	let qr = crate::qr_login::create_session(&app, tn_id, &addr, &headers)?;
	let passkeys = crate::webauthn::has_passkeys(&app, tn_id).await;
	let masked_email = match app.auth_adapter.read_tenant(&id_tag.0).await {
		Ok(profile) => profile.email.as_deref().and_then(cloudillo_types::utils::mask_email),
		Err(_) => None,
	};
	let response = ApiResponse::new(LoginInitResponse { qr, passkeys, masked_email });
	Ok((StatusCode::OK, Json(response)))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn auth_ctx(anonymous: bool, scope: Option<&str>) -> auth_adapter::AuthCtx {
		auth_adapter::AuthCtx {
			scope: scope.map(Box::from),
			anonymous,
			..auth_adapter::AuthCtx::subject(TnId(1), "alice.example.com", Box::default())
		}
	}

	#[test]
	fn same_network_matches_v4_24_and_v6_64() {
		let v4: IpAddr = [203, 0, 113, 7].into();
		assert!(same_network(v4, "203.0.113.200"));
		assert!(!same_network(v4, "203.0.114.7"));
		let v6: IpAddr = "2001:db8:1:2::1".parse().unwrap();
		assert!(same_network(v6, "2001:db8:1:2:ffff::9"));
		assert!(!same_network(v6, "2001:db8:1:3::1"));
		assert!(!same_network(v4, "garbage"));
		assert!(!same_network(v4, "2001:db8:1:2::1"));
		// IPv4-mapped IPv6 compares as IPv4, either side
		assert!(same_network(v4, "::ffff:203.0.113.9"));
		let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
		assert!(same_network(mapped, "203.0.113.7"));
		assert!(!same_network(mapped, "203.0.114.7"));
	}

	#[test]
	fn a_re_read_never_upgrades_a_credential_that_carries_no_roles() {
		// A role-less credential naming the tenant: without the intersection the tenant
		// branch would mint it a full owner.
		assert_eq!(narrow_to_presented(Some("leader,moderator".into()), &[]), Some(String::new()));
	}

	#[test]
	fn a_re_read_keeps_the_roles_a_session_legitimately_holds() {
		let presented: Vec<Box<str>> = vec!["leader".into(), "moderator".into()];
		assert_eq!(
			narrow_to_presented(Some("leader,moderator".into()), &presented),
			Some("leader,moderator".into())
		);
	}

	#[test]
	fn a_re_read_drops_roles_the_presented_set_never_had() {
		let presented: Vec<Box<str>> = vec!["moderator".into()];
		assert_eq!(
			narrow_to_presented(Some("leader,moderator".into()), &presented),
			Some("moderator".into())
		);
	}

	#[test]
	fn derived_sub_keeps_a_session_callers_identity() {
		assert_eq!(derived_sub(&auth_ctx(false, None)), Some("alice.example.com"));
	}

	#[test]
	fn derived_sub_keeps_a_scoped_signed_in_callers_identity() {
		// Keying on `scope` instead would demote a signed-in user following a second
		// `via` hop to a nameless guest — no awareness idTag, an `anon:` RTDB lock
		// owner, no `file_user_data` row.
		assert_eq!(derived_sub(&auth_ctx(false, Some("file:f1~abc:W"))), Some("alice.example.com"));
	}

	#[test]
	fn derived_sub_asserts_nothing_for_an_anonymous_caller() {
		// A share-link visitor's `id_tag` is the tenant owner by `iss` fallback —
		// there is no person to name.
		assert_eq!(derived_sub(&auth_ctx(true, Some("file:f1~abc:R"))), None);
	}

	/// Only PROXY, and only with a near expiry. Every other action type is handed to third
	/// parties by design, so accepting one here makes it a bearer credential.
	#[test]
	fn only_a_short_lived_proxy_token_is_exchangeable() {
		let max = 1_000;
		assert!(proxy_exchange_allowed("PROXY", Some(940), max));
		assert!(proxy_exchange_allowed("PROXY", Some(max), max), "the boundary is inclusive");

		assert!(!proxy_exchange_allowed("PROXY", None, max), "a missing exp never expires");
		assert!(!proxy_exchange_allowed("PROXY", Some(max + 1), max), "too distant");
		// The types a third party can legitimately hold.
		for typ in ["POST", "APRV", "CONN", "STAT", ""] {
			assert!(!proxy_exchange_allowed(typ, Some(940), max), "{typ} must not be exchangeable");
		}
	}

	const NOW: i64 = 1_000;

	fn proxy() -> ActionToken {
		ActionToken { iss: "alice.example".into(), t: "PROXY".into(), ..Default::default() }
	}

	fn endorsement() -> ActionToken {
		ActionToken {
			iss: "a.example".into(),
			t: "APRV".into(),
			aud: Some("b.example".into()),
			sub: Some("@alice.example".into()),
			c: Some(json!({ "r": "contributor" })),
			exp: Some(Timestamp(NOW + 60)),
			..Default::default()
		}
	}

	const PEER: Option<(ProfileType, bool, Option<&str>)> =
		Some((ProfileType::Community, true, Some("contributor:supporter")));

	fn check(
		e: &ActionToken,
		peer: Option<(ProfileType, bool, Option<&str>)>,
	) -> ClResult<Box<str>> {
		check_session_hat(&proxy(), e, "b.example", NOW, peer)
	}

	#[test]
	fn a_valid_hat_endorsement_maps_the_role() {
		assert_eq!(check(&endorsement(), PEER).ok().as_deref(), Some("supporter"));
	}

	/// Session-plane rejections, each on its own.
	#[test]
	fn session_hat_rejections() {
		let denied = |e: ActionToken, peer| matches!(check(&e, peer), Err(Error::PermissionDenied));
		let e = endorsement;

		assert!(
			denied(ActionToken { sub: Some("@mallory.example".into()), ..e() }, PEER),
			"wrong member"
		);
		assert!(denied(ActionToken { aud: Some("c.example".into()), ..e() }, PEER), "wrong aud");
		assert!(denied(ActionToken { t: "POST".into(), ..e() }, PEER), "not an APRV");
		assert!(denied(ActionToken { exp: Some(Timestamp(NOW - 1)), ..e() }, PEER), "expired");
		assert!(denied(ActionToken { exp: None, ..e() }, PEER), "missing exp");
		let far = Some(Timestamp(NOW + PROXY_TOKEN_MAX_LIFETIME + 1));
		assert!(denied(ActionToken { exp: far, ..e() }, PEER), "exp too distant");
		assert!(
			denied(ActionToken { c: Some(json!({ "r": "king" })), ..e() }, PEER),
			"unknown role"
		);
		assert!(denied(ActionToken { c: Some(json!("contributor")), ..e() }, PEER), "no c.r");

		assert!(denied(e(), None), "no peer profile");
		assert!(denied(e(), Some((ProfileType::Community, true, None))), "NULL map");
		assert!(
			denied(e(), Some((ProfileType::Community, false, Some("contributor:supporter")))),
			"not connected"
		);
		assert!(
			denied(e(), Some((ProfileType::Person, true, Some("contributor:supporter")))),
			"not a community"
		);
		assert!(
			denied(e(), Some((ProfileType::Community, true, Some("moderator:supporter")))),
			"unmapped"
		);
		assert!(
			denied(e(), Some((ProfileType::Community, true, Some("contributor:leader")))),
			"a hand-edited leader target is refused on read"
		);
	}

	/// A hatted session mints a `file:` scope only, capped at the parent token's expiry.
	#[test]
	fn hatted_scope_mint_is_file_only_and_capped() {
		let now = Timestamp(NOW);
		let file = Some("file:f1~abc:R");
		let parent = |d| Some(Timestamp(NOW + d));

		let exp = |p, s| hatted_scope_exp(p, s, now).map(|t| t.0);
		assert_eq!(exp(parent(10), file).ok(), Some(NOW + 10), "capped at parent exp");
		assert_eq!(
			exp(parent(ACCESS_TOKEN_EXPIRY * 2), file).ok(),
			Some(NOW + ACCESS_TOKEN_EXPIRY),
			"capped at the access-token TTL"
		);

		let unauthorized = |p, s| matches!(exp(p, s), Err(Error::Unauthorized));
		assert!(unauthorized(parent(10), None), "param-less refresh");
		assert!(unauthorized(parent(10), Some("apkg:publish")), "non-file scope");
		assert!(unauthorized(parent(10), Some("dav:rw")), "DAV scope");
		assert!(unauthorized(None, file), "no parent exp fails closed");
	}

	#[test]
	fn endorse_peer_checks() {
		const C: ProfileType = ProfileType::Community;
		let denied = |r: ClResult<()>| matches!(r, Err(Error::PermissionDenied));
		assert!(denied(check_endorse_peer(None, "contributor")), "no profile");
		let person = Some((ProfileType::Person, true, None));
		assert!(denied(check_endorse_peer(person, "contributor")), "a person");
		assert!(denied(check_endorse_peer(Some((C, false, None)), "contributor")), "unusable");
		let skips = Some((C, true, Some("moderator:contributor")));
		assert!(matches!(check_endorse_peer(skips, "contributor"), Err(Error::NotFound)));
		let maps = Some((C, true, Some("contributor:supporter")));
		assert!(check_endorse_peer(maps, "contributor").is_ok());
		assert!(check_endorse_peer(maps, "leader").is_ok(), "falls back to a lower mapped role");
		assert!(check_endorse_peer(Some((C, true, None)), "contributor").is_ok(), "no map");
		let invalid = Some((C, true, Some("contributor:leader")));
		assert!(check_endorse_peer(invalid, "moderator").is_ok(), "invalid map: the peer decides");
	}

	#[test]
	fn hat_rides_only_on_a_bare_proxy_exchange() {
		let q = |token: bool, scope: bool| AccessTokenReq {
			token: token.then(|| "t".into()),
			scope: scope.then(|| "file:f1~x:R".into()),
			ref_id: None,
			api_key: None,
			refresh: None,
			via: None,
			hat: Some("h".into()),
		};
		assert!(hat_params_valid(&q(true, false)));
		assert!(!hat_params_valid(&q(true, true)), "hat with scope");
		assert!(!hat_params_valid(&q(false, false)), "hat without token");
	}

	/// The DAV capability families are not `TokenScope` values, so `validated_scope` would
	/// otherwise 400 them. They only ever narrow a session, so they pass through — but
	/// nothing else does, or the fail-closed mint is back to stamping arbitrary strings.
	#[test]
	fn only_known_dav_capability_scopes_pass_through() {
		assert_eq!(normalized_dav_scope("carddav:read").as_deref(), Some("carddav:read"));
		assert_eq!(
			normalized_dav_scope("carddav:read,caldav:write").as_deref(),
			Some("carddav:read,caldav:write")
		);
		assert_eq!(
			normalized_dav_scope("carddav:read, caldav:write").as_deref(),
			Some("carddav:read,caldav:write"),
			"`, ` separators are tolerated like ScopeSet::parse does"
		);

		assert_eq!(normalized_dav_scope("carddav:reader"), None);
		assert_eq!(normalized_dav_scope("carddav"), None);
		assert_eq!(normalized_dav_scope(""), None);
		assert_eq!(normalized_dav_scope("carddav:read,bogus"), None, "one bad entry sinks it");
		assert_eq!(
			normalized_dav_scope("notifications:read"),
			None,
			"access tokens never carry notifications:read"
		);
	}
}

// vim: ts=4
