// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Authentication and token management

use std::sync::Arc;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use sqlx::{Row, SqlitePool};

use crate::crypto;
use crate::utils::{Db, map_res};
use crate::{IDP_API_KEY, TOTP_SECRET};
use cloudillo_types::{
	action_types,
	auth_adapter::{AccessToken, ActionToken, AuthCtx, AuthLogin},
	prelude::*,
	roles::expand_roles_preserving_extras,
	secret_box::{self, SecretBox},
	utils::{normalize_id_tag, parse_roles},
	worker::WorkerPool,
};

/// Validate an access token (JWT) and return the authenticated user context
pub(crate) async fn validate_access_token(
	jwt_secret: &DecodingKey,
	tn_id: TnId,
	id_tag: &str,
	token: &str,
) -> ClResult<AuthCtx> {
	let token_data =
		decode::<AccessToken<Box<str>>>(token, jwt_secret, &Validation::new(Algorithm::HS256))
			.map_err(|_| Error::Unauthorized)?;

	// Bind the token to the requesting tenant. Every access token is minted with
	// `iss` == the id_tag of the tenant it grants access to (see cloudillo-auth
	// get_access_token / get_proxy_token). The HS256 secret is shared across all
	// tenants on this server, so without this check a token minted for tenant A
	// would validate at tenant B's host and leak A-scoped roles into B's context.
	if token_data.claims.iss.as_ref() != id_tag {
		warn!(
			token_iss = %token_data.claims.iss,
			requested = %id_tag,
			"Access token issuer does not match requested tenant"
		);
		return Err(Error::Unauthorized);
	}

	// Use `sub` (the actual user identity) when present, fall back to `iss`.
	// Access tokens always set `iss` to the local tenant; for federated and
	// external users `sub` carries the real user identity (id_tag).
	let auth_time = Some(token_data.claims.auth_time_or_fallback());
	Ok(AuthCtx {
		tn_id,
		anonymous: token_data.claims.sub.is_none(),
		id_tag: token_data.claims.sub.unwrap_or(token_data.claims.iss),
		roles: parse_roles(token_data.claims.r.as_deref().unwrap_or("")),
		scope: token_data.claims.scope,
		hat: token_data.claims.h,
		exp: Some(token_data.claims.exp),
		auth_time,
		api_key: None,
	})
}

/// Get or generate the JWT secret for HS256 signing
pub(crate) async fn ensure_jwt_secret(db: &SqlitePool, sb: &SecretBox) -> ClResult<String> {
	use base64::Engine;
	use rand::Rng;

	match crate::variable::read_var(db, sb, TnId(0), "jwt_secret").await {
		Ok(secret) => Ok(secret.into()),
		Err(Error::NotFound) => {
			// Generate new secret (32 random bytes, base64 encoded)
			let mut secret_bytes = [0u8; 32];
			rand::rng().fill_bytes(&mut secret_bytes);
			let secret_str = base64::engine::general_purpose::STANDARD.encode(secret_bytes);
			crate::variable::update_var(db, sb, TnId(0), "jwt_secret", &secret_str).await?;
			info!("Generated new JWT secret");
			Ok(secret_str)
		}
		Err(e) => Err(e),
	}
}

/// Build tenant owner roles string by merging base leader roles with DB roles.
/// Tenant owners always have the full role hierarchy up to leader, plus any extra roles from DB
/// (like site-admin).
///
/// Delegates to [`expand_roles_preserving_extras`] rather than concatenating a hardcoded base,
/// because access-token refresh (`cloudillo_auth::handler`) builds the same string that way — a
/// second implementation here would deduplicate and filter differently and silently widen or
/// narrow the owner's authority depending on which path issued their token.
pub(crate) fn build_tenant_owner_roles(db_roles: Option<&str>) -> Box<str> {
	// `parse_roles` drops empty segments, so `None` / `""` degrades to plain `leader`.
	let mut roles: Vec<Box<str>> = vec!["leader".into()];
	roles.extend(parse_roles(db_roles.unwrap_or("")).into_vec());
	expand_roles_preserving_extras(&roles).into()
}

/// Reject tenants that may not log in: soft-deleted (status='X' = purging in progress),
/// suspended by an admin (`suspended_at` set) or past their `expires_at`.
/// Already issued access tokens are not revoked (they run out within `ACCESS_TOKEN_EXPIRY`).
pub(crate) fn assert_tenant_active(
	status: Option<&str>,
	suspended_at: Option<i64>,
	expires_at: Option<i64>,
) -> ClResult<()> {
	if !cloudillo_types::auth_adapter::tenant_active(status, suspended_at, expires_at) {
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// Columns `assert_tenant_active` reads, for the login SELECTs below.
fn assert_tenant_row_active(row: &sqlx::sqlite::SqliteRow) -> ClResult<()> {
	let status: Option<&str> = row.try_get("status").db()?;
	let suspended_at: Option<i64> = row.try_get("suspended_at").db()?;
	let expires_at: Option<i64> = row.try_get("expires_at").db()?;
	assert_tenant_active(status, suspended_at, expires_at)
}

/// Check tenant password
pub(crate) async fn check_tenant_password(
	db: &SqlitePool,
	worker: &Arc<WorkerPool>,
	id_tag: &str,
	password: &str,
	jwt_secret_str: &str,
) -> ClResult<AuthLogin> {
	let res = sqlx::query(
		"SELECT tn_id, id_tag, password, roles, status, suspended_at, expires_at
		FROM tenants WHERE id_tag = ?1",
	)
	.bind(normalize_id_tag(id_tag).as_ref())
	.fetch_one(db)
	.await;

	match res {
		Err(_) => Err(Error::PermissionDenied),
		Ok(row) => {
			let tn_id: TnId = row.try_get("tn_id").map(TnId).db()?;
			assert_tenant_row_active(&row)?;
			let password_hash: Box<str> = row.try_get("password").db()?;
			let db_roles: Option<&str> = row.try_get("roles").db()?;

			let needs_rehash = crypto::password_needs_rehash(&password_hash);
			let old_hash = needs_rehash.then(|| password_hash.clone());
			crypto::check_password(worker, password, password_hash).await?;

			// Transparent upgrade to the current bcrypt cost; a failure here never blocks login.
			// Conditional on the old hash: a password change during the bcrypt run must win.
			if let Some(old_hash) = old_hash {
				match crypto::generate_password_hash(worker, password).await {
					Ok(new_hash) => {
						if let Err(e) = sqlx::query(
							"UPDATE tenants SET password=?1 WHERE tn_id=?2 AND password=?3",
						)
						.bind(new_hash.as_ref())
						.bind(tn_id.0)
						.bind(old_hash.as_ref())
						.execute(db)
						.await
						{
							warn!("password rehash failed for tn_id={}: {}", tn_id.0, e);
						}
					}
					Err(e) => warn!("password rehash failed for tn_id={}: {}", tn_id.0, e),
				}
			}

			let roles_str = build_tenant_owner_roles(db_roles);
			let access_token = AccessToken {
				iss: Box::from(id_tag),
				sub: None,
				scope: None,
				r: Some(roles_str.clone()),
				exp: Timestamp::from_now(action_types::ACCESS_TOKEN_EXPIRY),
				h: None,
				auth_time: Some(Timestamp::now()),
			};
			let token = crypto::generate_access_token(
				worker,
				access_token,
				jwt_secret_str.to_string().into_boxed_str(),
			)
			.await?;

			Ok(AuthLogin {
				tn_id: row.try_get("tn_id").map(TnId).db()?,
				id_tag: Box::from(id_tag),
				roles: Some(parse_roles(&roles_str)),
				token,
			})
		}
	}
}

/// Update tenant password with hashing
pub(crate) async fn update_tenant_password(
	db: &SqlitePool,
	worker: &Arc<WorkerPool>,
	id_tag: &str,
	password: &str,
) -> ClResult<()> {
	let password_hash = crypto::generate_password_hash(worker, password).await?;
	let res = sqlx::query("UPDATE tenants SET password=?2 WHERE id_tag = ?1")
		.bind(normalize_id_tag(id_tag).as_ref())
		.bind(password_hash)
		.execute(db)
		.await
		.db()?;
	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	Ok(())
}

/// Update IDP API key for federated identity
pub(crate) async fn update_idp_api_key(
	db: &SqlitePool,
	sb: &SecretBox,
	id_tag: &str,
	api_key: &str,
) -> ClResult<()> {
	let id_tag = normalize_id_tag(id_tag);
	let sealed = sb.encrypt(api_key, &idp_aad(&id_tag))?;
	sqlx::query("UPDATE tenants SET idp_api_key=?2 WHERE id_tag = ?1")
		.bind(id_tag.as_ref())
		.bind(sealed)
		.execute(db)
		.await
		.db()?;
	Ok(())
}

fn idp_aad(id_tag: &str) -> String {
	secret_box::aad(IDP_API_KEY.0, IDP_API_KEY.1, id_tag)
}

fn totp_aad(tn_id: TnId) -> String {
	secret_box::aad(TOTP_SECRET.0, TOTP_SECRET.1, &tn_id.0.to_string())
}

/// Read the TOTP secret and last accepted step of a tenant (`None` = not enrolled)
pub(crate) async fn get_totp(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
) -> ClResult<Option<(Box<str>, Option<i64>)>> {
	let row = sqlx::query("SELECT totp_secret, totp_last_step FROM tenants WHERE tn_id = ?1")
		.bind(tn_id.0)
		.fetch_one(db)
		.await;
	let res: Option<(Box<str>, Option<i64>)> = map_res(row, |row| {
		let secret: Option<Box<str>> = row.try_get("totp_secret")?;
		let last_step: Option<i64> = row.try_get("totp_last_step")?;
		Ok(secret.map(|s| (s, last_step)))
	})?;
	match res {
		Some((secret, last_step)) => {
			Ok(Some((sb.decrypt(&secret, &totp_aad(tn_id))?.into(), last_step)))
		}
		None => Ok(None),
	}
}

/// Enroll the TOTP secret with its first accepted step, only if not enrolled yet.
/// `false` = already enrolled (the stored secret is left alone).
pub(crate) async fn enroll_totp(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
	secret: &str,
	step: i64,
) -> ClResult<bool> {
	let res = sqlx::query(
		"UPDATE tenants SET totp_secret = ?2, totp_last_step = ?3
		WHERE tn_id = ?1 AND totp_secret IS NULL",
	)
	.bind(tn_id.0)
	.bind(sb.encrypt(secret, &totp_aad(tn_id))?)
	.bind(step)
	.execute(db)
	.await
	.db()?;
	Ok(res.rows_affected() > 0)
}

/// Clear (disable) the TOTP secret and the last accepted step
pub(crate) async fn clear_totp(db: &SqlitePool, tn_id: TnId) -> ClResult<()> {
	let res = sqlx::query(
		"UPDATE tenants SET totp_secret = NULL, totp_last_step = NULL WHERE tn_id = ?1",
	)
	.bind(tn_id.0)
	.execute(db)
	.await
	.db()?;
	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	Ok(())
}

/// Record an accepted TOTP step. Compare-and-set: returns `false` when `step` is not newer
/// than the stored one, so two concurrent logins cannot both spend the same code.
pub(crate) async fn set_totp_last_step(db: &SqlitePool, tn_id: TnId, step: i64) -> ClResult<bool> {
	let res = sqlx::query(
		"UPDATE tenants SET totp_last_step = ?2
		WHERE tn_id = ?1 AND (totp_last_step IS NULL OR totp_last_step < ?2)",
	)
	.bind(tn_id.0)
	.bind(step)
	.execute(db)
	.await
	.db()?;
	Ok(res.rows_affected() > 0)
}

/// Read the tenant's session cutoff (`None` = none set, or no such tenant)
pub(crate) async fn get_sessions_valid_after(
	db: &SqlitePool,
	tn_id: TnId,
) -> ClResult<Option<Timestamp>> {
	let at: Option<Option<i64>> =
		sqlx::query_scalar("SELECT sessions_valid_after FROM tenants WHERE tn_id = ?1")
			.bind(tn_id.0)
			.fetch_optional(db)
			.await
			.db()?;
	Ok(at.flatten().map(Timestamp))
}

/// Set the tenant's session cutoff
pub(crate) async fn set_sessions_valid_after(
	db: &SqlitePool,
	tn_id: TnId,
	at: Timestamp,
) -> ClResult<()> {
	let res = sqlx::query("UPDATE tenants SET sessions_valid_after = ?2 WHERE tn_id = ?1")
		.bind(tn_id.0)
		.bind(at.0)
		.execute(db)
		.await
		.db()?;
	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	Ok(())
}

/// Create a login session and return auth token
pub(crate) async fn create_tenant_login(
	db: &SqlitePool,
	worker: &Arc<WorkerPool>,
	id_tag: &str,
	host_id_tag: &str,
	auth_time: Timestamp,
	jwt_secret_str: &str,
) -> ClResult<AuthLogin> {
	// An owner login is authority over the account, so the identity being logged in as
	// must be the tenant this host serves. Every caller reaches `id_tag` from a value a
	// federated visitor can control — a token's `sub`, a ref, a WebAuthn challenge — and
	// without this the same call mints `leader` (+ the tenant row's `SADM`) for *any*
	// id_tag on the server. Checked here rather than at the call sites so a new caller
	// cannot miss it.
	if id_tag != host_id_tag {
		warn!(
			subject = %id_tag,
			host = %host_id_tag,
			"Tenant login denied - caller is not the tenant account"
		);
		return Err(Error::PermissionDenied);
	}

	let res = sqlx::query(
		"SELECT tn_id, id_tag, roles, status, suspended_at, expires_at FROM tenants WHERE id_tag = ?1",
	)
	.bind(normalize_id_tag(id_tag).as_ref())
	.fetch_one(db)
	.await;

	match res {
		// A missing row means "no tenant of that name here", which the login routes render as
		// "you have no account here". Every *other* sqlx error is a real fault and must stay
		// one — swallowing it into `PermissionDenied` told the client they were not logged in.
		Err(sqlx::Error::RowNotFound) => Err(Error::PermissionDenied),
		Err(e) => Err::<AuthLogin, _>(e).db(),
		Ok(row) => {
			let _tn_id = row.try_get("tn_id").map(TnId).db()?;
			assert_tenant_row_active(&row)?;
			let db_roles: Option<&str> = row.try_get("roles").db()?;

			let roles_str = build_tenant_owner_roles(db_roles);
			let access_token = AccessToken {
				iss: Box::from(id_tag),
				sub: None,
				scope: None,
				r: Some(roles_str.clone()),
				exp: Timestamp::from_now(action_types::ACCESS_TOKEN_EXPIRY),
				h: None,
				auth_time: Some(auth_time),
			};
			let token = crypto::generate_access_token(
				worker,
				access_token,
				jwt_secret_str.to_string().into_boxed_str(),
			)
			.await?;

			Ok(AuthLogin {
				tn_id: row.try_get("tn_id").map(TnId).db()?,
				id_tag: Box::from(id_tag),
				roles: Some(parse_roles(&roles_str)),
				token,
			})
		}
	}
}

/// Create an access token
pub(crate) async fn create_access_token(
	db: &SqlitePool,
	worker: &Arc<WorkerPool>,
	tn_id: TnId,
	data: &AccessToken<&str>,
	jwt_secret_str: &str,
) -> ClResult<Box<str>> {
	let id_tag: Box<str> = map_res(
		sqlx::query("SELECT tn_id, id_tag FROM tenants WHERE tn_id = ?")
			.bind(tn_id.0)
			.fetch_one(db)
			.await,
		|row| row.try_get("id_tag"),
	)?;

	// Use roles from data parameter (user's roles in this context),
	// NOT from tenants table (which is the tenant's system roles)
	let access_token = AccessToken {
		iss: id_tag,
		sub: data.sub.map(Box::from),
		scope: data.scope.map(Box::from),
		r: data.r.map(Box::from),
		exp: data.exp,
		h: data.h.map(Box::from),
		auth_time: data.auth_time,
	};

	let token = crypto::generate_access_token(
		worker,
		access_token,
		jwt_secret_str.to_string().into_boxed_str(),
	)
	.await?;

	Ok(token)
}

/// Create an action token for federation
pub(crate) async fn create_action_token(
	db: &SqlitePool,
	worker: &Arc<WorkerPool>,
	sb: &SecretBox,
	tn_id: TnId,
	action: action_types::CreateAction,
) -> ClResult<Box<str>> {
	let res = sqlx::query(
		"SELECT t.id_tag, k.key_id, k.private_key FROM tenants t
		JOIN keys k ON t.tn_id = k.tn_id
		WHERE t.tn_id=? AND (k.status IS NULL OR k.status='A')
		ORDER BY k.key_id DESC LIMIT 1",
	)
	.bind(tn_id.0)
	.fetch_optional(db)
	.await
	.db()?
	.ok_or_else(|| Error::Internal("no signing key for tenant".into()))?;
	let id_tag: &str = res.try_get("id_tag").db()?;
	let key_id: Box<str> = res.try_get("key_id").db()?;
	let sealed: &str = res.try_get("private_key").db()?;
	let private_key: Box<str> =
		sb.decrypt(sealed, &crate::profile_key::key_aad(tn_id, &key_id))?.into();

	let mut typ = action.typ.to_string();
	if let Some(sub_typ) = &action.sub_typ {
		typ = typ + ":" + sub_typ;
	}
	let action_data = ActionToken {
		t: typ.into(),
		iss: id_tag.into(),
		k: key_id,
		p: action.parent_id,
		aud: action.audience_tag,
		c: action.content.clone(),
		a: action.attachments,
		sub: action.subject,
		exp: action.expires_at,
		iat: Timestamp::now(),
		f: action.flags,
		v: action.visibility,
		nonce: None, // PoW nonce is added by clients, not server
		h: action.hat,
		via: action.via,
		ch: action.channel,
		crit: None,
	};
	let token = crypto::generate_action_token(worker, action_data, private_key).await?;

	Ok(token)
}

#[cfg(test)]
mod tests {
	use super::*;
	use jsonwebtoken::{EncodingKey, Header, encode};

	fn make_token_with_roles(secret: &[u8], iss: &str, roles: Option<&str>) -> String {
		let claims = AccessToken {
			iss,
			sub: Some(iss),
			scope: None::<&str>,
			r: roles,
			exp: Timestamp::from_now(3600),
			h: None,
			auth_time: None,
		};
		encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret))
			.expect("encode token")
	}

	fn make_token(secret: &[u8], iss: &str) -> String {
		make_token_with_roles(secret, iss, Some("leader"))
	}

	/// A share-link token as `cloudillo_auth`'s ref exchange mints it: a `file:`
	/// scope and **no** `sub`.
	fn make_anonymous_token(secret: &[u8], iss: &str, scope: &str) -> String {
		let claims = AccessToken {
			iss,
			sub: None::<&str>,
			scope: Some(scope),
			r: None,
			exp: Timestamp::from_now(3600),
			h: None,
			auth_time: None,
		};
		encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret))
			.expect("encode token")
	}

	/// A `sub`-less token's `id_tag` falls back to `iss` — the *tenant owner*.
	/// Everything that asserts an identity on the holder's behalf (CRDT awareness
	/// stamping in `cloudillo::websocket::get_ws_crdt`) reads `anonymous` to
	/// refuse doing so; without the flag it would stamp the owner's id_tag onto
	/// an anonymous share-link visitor.
	#[tokio::test]
	async fn validate_access_token_marks_subless_token_anonymous() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_anonymous_token(secret, "a.example", "file:f1~abc:W");

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("token accepted");
		assert!(ctx.anonymous, "a token without `sub` must be anonymous");
		assert_eq!(ctx.id_tag.as_ref(), "a.example", "id_tag falls back to iss");
		// The scope — and therefore the share link's authority — is untouched.
		assert_eq!(ctx.scope.as_deref(), Some("file:f1~abc:W"));
	}

	/// The mirror image: a `file:`-scoped token minted for a signed-in user (the
	/// `?via=` cross-document path) carries a real `sub` and must keep its
	/// identity. Scope alone is *not* an anonymity signal.
	#[tokio::test]
	async fn validate_access_token_keeps_identity_of_scoped_sub_bearing_token() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let claims = AccessToken {
			iss: "a.example",
			sub: Some("bob.example"),
			scope: Some("file:f1~abc:W"),
			r: Some("public"),
			exp: Timestamp::from_now(3600),
			h: None,
			auth_time: None,
		};
		let token =
			encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret))
				.expect("encode token");

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("token accepted");
		assert!(!ctx.anonymous, "a token carrying `sub` names a person");
		assert_eq!(ctx.id_tag.as_ref(), "bob.example");
		assert_eq!(ctx.hat, None, "a token without `h` carries no hat");
	}

	/// A hatted session's `h` claim survives into `AuthCtx.hat`, next to its mapped roles.
	#[tokio::test]
	async fn validate_access_token_round_trips_hat() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let claims = AccessToken {
			iss: "b.example",
			sub: Some("alice.example"),
			scope: None,
			r: Some("public,follower,supporter,contributor"),
			exp: Timestamp::from_now(3600),
			h: Some("a.example"),
			auth_time: None,
		};
		let token =
			encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret))
				.expect("encode token");

		let ctx = validate_access_token(&dec, TnId(1), "b.example", &token)
			.await
			.expect("token accepted");
		assert_eq!(ctx.hat.as_deref(), Some("a.example"));
		assert_eq!(ctx.id_tag.as_ref(), "alice.example");
		assert_eq!(ctx.scope, None, "a hat is not a scope");
	}

	#[test]
	fn tenant_owner_login_reproduces_the_refresh_role_string() {
		// Login mints the owner's roles here; access-token refresh mints them in
		// `cloudillo_auth::handler` as `expand_roles_preserving_extras(["leader", ...extras])`,
		// with the extras read from `tenants.roles`. The two must be byte-identical, or the site
		// admin's authority silently widens or narrows depending on which issued their token.
		// Asserted against the refresh path's expression rather than a hardcoded string, so a
		// change to the expansion rules can never drift the two apart unnoticed.
		let refresh = |extras: &[&str]| {
			let mut roles: Vec<Box<str>> = vec!["leader".into()];
			roles.extend(extras.iter().map(|r| Box::from(*r)));
			expand_roles_preserving_extras(&roles)
		};

		for (db_roles, extras) in [
			(None, &[][..]),
			(Some(""), &[][..]),
			(Some("SADM"), &["SADM"][..]),
			// Concatenation kept the hierarchy word and the duplicate; the shared expansion
			// drops both — this pair is the drift the old implementation had.
			(Some("moderator,SADM"), &["moderator", "SADM"][..]),
			(Some("SADM,SADM"), &["SADM", "SADM"][..]),
		] {
			assert_eq!(
				build_tenant_owner_roles(db_roles).as_ref(),
				refresh(extras),
				"login and refresh disagree for db_roles={db_roles:?}"
			);
		}

		// And the degenerate inputs still yield the plain hierarchy, not an empty or dangling set.
		assert_eq!(
			build_tenant_owner_roles(None).as_ref(),
			"public,follower,supporter,contributor,moderator,leader"
		);
	}

	#[tokio::test]
	async fn validate_access_token_rejects_issuer_mismatch() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_token(secret, "a.example");

		let res = validate_access_token(&dec, TnId(1), "b.example", &token).await;
		assert!(matches!(res, Err(Error::Unauthorized)));
	}

	#[tokio::test]
	async fn validate_access_token_accepts_matching_issuer() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_token(secret, "a.example");

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("matching issuer accepted");
		assert_eq!(ctx.id_tag.as_ref(), "a.example");
		assert!(ctx.roles.iter().any(|r| r.as_ref() == "leader"));
	}

	/// A single empty role string would read as "has a role" in the role-based
	/// file access path and hand federated strangers read access to tenant files.
	#[tokio::test]
	async fn validate_access_token_missing_roles_yields_empty_slice() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_token_with_roles(secret, "a.example", None);

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("token accepted");
		assert!(ctx.roles.is_empty(), "expected no roles, got {:?}", ctx.roles);
	}

	#[tokio::test]
	async fn validate_access_token_empty_roles_claim_yields_empty_slice() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_token_with_roles(secret, "a.example", Some(""));

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("token accepted");
		assert!(ctx.roles.is_empty(), "expected no roles, got {:?}", ctx.roles);
	}

	#[tokio::test]
	async fn validate_access_token_parses_role_list() {
		let secret = b"test-secret-bytes-for-hs256-signing";
		let dec = DecodingKey::from_secret(secret);
		let token = make_token_with_roles(secret, "a.example", Some("public,leader"));

		let ctx = validate_access_token(&dec, TnId(1), "a.example", &token)
			.await
			.expect("token accepted");
		let roles: Vec<&str> = ctx.roles.iter().map(AsRef::as_ref).collect();
		assert_eq!(roles, vec!["public", "leader"]);
	}

	/// Suspended and expired tenants are refused at password login; resume restores it.
	#[tokio::test]
	async fn suspended_and_expired_tenants_cannot_log_in() {
		use cloudillo_types::auth_adapter::{AuthAdapter, CreateTenantData};

		let tmp = tempfile::TempDir::new().unwrap();
		let adapter = crate::AuthAdapterSqlite::new(Arc::new(WorkerPool::new(1, 1, 1)), tmp.path())
			.await
			.unwrap();
		let id_tag = "alice.example";
		let data = CreateTenantData {
			vfy_code: None,
			email: Some("alice@example.com"),
			password: Some("correct horse"),
			roles: None,
		};
		let tn_id = adapter.create_tenant(id_tag, data).await.unwrap();
		adapter.check_tenant_password(id_tag, "correct horse").await.unwrap();

		adapter.set_tenant_suspended(tn_id, true).await.unwrap();
		assert!(adapter.check_tenant_password(id_tag, "correct horse").await.is_err());
		assert!(adapter.create_tenant_login(id_tag, id_tag, Timestamp::now()).await.is_err());

		adapter.set_tenant_suspended(tn_id, false).await.unwrap();
		adapter.check_tenant_password(id_tag, "correct horse").await.unwrap();

		adapter
			.set_tenant_expiry(tn_id, Some(Timestamp(Timestamp::now().0 - 1)))
			.await
			.unwrap();
		assert!(adapter.check_tenant_password(id_tag, "correct horse").await.is_err());

		adapter.set_tenant_expiry(tn_id, Some(Timestamp::from_now(3600))).await.unwrap();
		adapter.check_tenant_password(id_tag, "correct horse").await.unwrap();
	}

	/// A cost-10 hash is upgraded to the current cost on the next successful login.
	#[tokio::test]
	async fn login_rehashes_low_cost_password() {
		use cloudillo_types::auth_adapter::{AuthAdapter, CreateTenantData};

		let tmp = tempfile::TempDir::new().unwrap();
		let adapter = crate::AuthAdapterSqlite::new(Arc::new(WorkerPool::new(1, 1, 1)), tmp.path())
			.await
			.unwrap();
		let id_tag = "bob.example";
		let data = CreateTenantData {
			vfy_code: None,
			email: Some("bob@example.com"),
			password: Some("placeholder"),
			roles: None,
		};
		let tn_id = adapter.create_tenant(id_tag, data).await.unwrap();
		let old = bcrypt::hash("correct horse", 10).unwrap();
		sqlx::query("UPDATE tenants SET password=?1 WHERE tn_id=?2")
			.bind(&old)
			.bind(tn_id.0)
			.execute(&adapter.db)
			.await
			.unwrap();

		assert!(adapter.check_tenant_password(id_tag, "wrong").await.is_err());
		let stored: String = sqlx::query_scalar("SELECT password FROM tenants WHERE tn_id=?1")
			.bind(tn_id.0)
			.fetch_one(&adapter.db)
			.await
			.unwrap();
		assert_eq!(stored, old, "failed login must not rehash");

		adapter.check_tenant_password(id_tag, "correct horse").await.unwrap();
		let stored: String = sqlx::query_scalar("SELECT password FROM tenants WHERE tn_id=?1")
			.bind(tn_id.0)
			.fetch_one(&adapter.db)
			.await
			.unwrap();
		assert!(stored.starts_with("$2b$12$"), "stored hash not upgraded: {stored}");
		assert!(!crypto::password_needs_rehash(&stored));
		adapter.check_tenant_password(id_tag, "correct horse").await.unwrap();
	}

	#[test]
	fn api_key_hash_is_sha256_hex_and_rejects_legacy_bcrypt() {
		let h = crypto::hash_api_key("cl_abc");
		assert_eq!(h.len(), 64);
		assert!(crypto::verify_api_key("cl_abc", &h));
		assert!(!crypto::verify_api_key("cl_abd", &h));
		let legacy = bcrypt::hash("cl_abc", 4).unwrap();
		assert!(!crypto::verify_api_key("cl_abc", &legacy));
	}
}
