// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! API Key management for the SQLite auth adapter

use sqlx::SqlitePool;
use std::sync::Arc;

use cloudillo_types::{
	auth_adapter::{
		API_KEY_KIND_COMMUNITY, API_KEY_KIND_REMEMBER, ApiKeyInfo, ApiKeyListFilter,
		ApiKeyValidation, CreateApiKeyOptions, CreatedApiKey, RateTier,
	},
	prelude::*,
	types::ApiTime,
	worker::WorkerPool,
};

use crate::crypto;

/// Row type for API key validation candidates
/// (key_id, tn_id, key_hash, scopes, expires_at, roles, status, suspended_at, tenant expires_at,
/// sub, kind, name, rate_tier)
type ApiKeyCandidateRow = (
	i64,
	i32,
	String,
	Option<String>,
	Option<i64>,
	Option<String>,
	Option<String>,
	Option<i64>,
	Option<i64>,
	Option<String>,
	String,
	Option<String>,
	String,
	Option<i64>,
	Option<String>,
);

/// (key_id, key_prefix, name, scopes, expires_at, last_used_at, created_at, sub, kind,
/// created_by, last_used_ip, rate_tier)
type ApiKeyInfoRow = (
	i64,
	String,
	Option<String>,
	Option<String>,
	Option<i64>,
	Option<i64>,
	i64,
	Option<String>,
	String,
	Option<String>,
	Option<String>,
	String,
);

fn info_from_row(row: ApiKeyInfoRow) -> ApiKeyInfo {
	let (
		key_id,
		key_prefix,
		name,
		scopes,
		expires_at,
		last_used_at,
		created_at,
		sub,
		kind,
		created_by,
		last_used_ip,
		rate_tier,
	) = row;
	ApiKeyInfo {
		key_id,
		key_prefix: key_prefix.into(),
		name: name.map(Into::into),
		scopes: scopes.map(Into::into),
		expires_at: expires_at.map(ApiTime),
		last_used_at: last_used_at.map(ApiTime),
		created_at: ApiTime(created_at),
		sub: sub.map(Into::into),
		kind: kind.into(),
		created_by: created_by.map(Into::into),
		last_used_ip: last_used_ip.map(Into::into),
		rate_tier: rate_tier.into(),
	}
}

/// Create a new API key for a tenant
pub async fn create_api_key(
	db: &SqlitePool,
	_worker: &Arc<WorkerPool>,
	tn_id: TnId,
	opts: CreateApiKeyOptions<'_>,
) -> ClResult<CreatedApiKey> {
	// Generate the key
	let (plaintext_key, key_prefix) = crypto::generate_api_key();

	// Hash the key for storage
	let key_hash = crypto::hash_api_key(&plaintext_key);

	// Insert into database
	let key_id = sqlx::query_scalar::<_, i64>(
		"INSERT INTO api_keys
			(tn_id, key_prefix, key_hash, name, scopes, expires_at, sub, kind, created_by,
			rate_tier)
		VALUES (?, ?, ?, ?, ?, ?, ?, COALESCE(?, 'user'), ?, COALESCE(?, 'normal'))
		RETURNING key_id",
	)
	.bind(tn_id.0)
	.bind(&key_prefix)
	.bind(key_hash.as_ref())
	.bind(opts.name)
	.bind(opts.scopes)
	.bind(opts.expires_at.map(|t| t.0))
	.bind(opts.sub)
	.bind(opts.kind)
	.bind(opts.created_by)
	.bind(opts.rate_tier.map(RateTier::as_str))
	.fetch_one(db)
	.await
	.map_err(|e| {
		error!("Failed to insert API key: {}", e);
		Error::DbError
	})?;

	// Read back the created key info
	let info = read_api_key(db, tn_id, key_id).await?;

	Ok(CreatedApiKey { info, plaintext_key: plaintext_key.into() })
}

/// Validate an API key and return associated tenant info.
///
/// Read-only: `last_used_at` / `last_used_ip` are written by [`touch_api_key`], which the
/// middleware calls once the client IP is known.
pub async fn validate_api_key(
	db: &SqlitePool,
	_worker: &Arc<WorkerPool>,
	key: &str,
) -> ClResult<ApiKeyValidation> {
	// Extract prefix from the key (cl_ + first 8 chars of random part)
	if !key.starts_with(crypto::API_KEY_PREFIX) {
		return Err(Error::Unauthorized);
	}

	let prefix_len = crypto::API_KEY_PREFIX.len() + 8;
	let key_prefix = key.get(..prefix_len).ok_or(Error::Unauthorized)?;

	// Find API keys with matching prefix
	let candidates: Vec<ApiKeyCandidateRow> = sqlx::query_as(
		"SELECT ak.key_id, ak.tn_id, ak.key_hash, ak.scopes, ak.expires_at, t.roles,
				t.status, t.suspended_at, t.expires_at, ak.sub, ak.kind, ak.name, ak.rate_tier,
				ak.last_used_at, ak.last_used_ip
			FROM api_keys ak
			JOIN tenants t ON ak.tn_id = t.tn_id
			WHERE ak.key_prefix = ?",
	)
	.bind(key_prefix)
	.fetch_all(db)
	.await
	.map_err(|e| {
		error!("Failed to query API keys: {}", e);
		Error::DbError
	})?;

	if candidates.is_empty() {
		return Err(Error::Unauthorized);
	}

	// Try to verify against each candidate (usually just one due to unique prefix)
	for (
		key_id,
		tn_id,
		key_hash,
		scopes,
		expires_at,
		roles,
		tn_status,
		tn_suspended_at,
		tn_expires_at,
		sub,
		kind,
		name,
		rate_tier,
		last_used_at,
		last_used_ip,
	) in candidates
	{
		// Purging, suspended or expired tenants get no API-key access
		if crate::auth::assert_tenant_active(tn_status.as_deref(), tn_suspended_at, tn_expires_at)
			.is_err()
		{
			continue;
		}
		// Check expiration first (cheap check)
		if let Some(exp) = expires_at {
			let now = std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH)
				.map_err(|_| Error::Unauthorized)?
				.as_secs()
				.cast_signed();
			if exp < now {
				continue; // Expired, try next candidate
			}
		}

		// Verify the key hash (SHA-256; legacy bcrypt hashes never match)
		if crypto::verify_api_key(key, &key_hash) {
			let last_used_at = last_used_at.map(Timestamp);
			let last_used_ip: Option<Box<str>> = last_used_ip.map(Into::into);
			let tn_id = TnId(u32::try_from(tn_id).unwrap_or_default());
			let scopes: Option<Box<str>> = scopes.filter(|s| !s.trim().is_empty()).map(Into::into);

			// A member-bound key acts as its member, never as the account: no owner roles here,
			// the caller (`middleware::resolve_api_key`) reads them from the live profile.
			if let Some(sub) = sub {
				return Ok(ApiKeyValidation {
					tn_id,
					id_tag: sub.clone().into(),
					key_id,
					scopes,
					roles: None,
					auth_time: Some(Timestamp::now()),
					sub: Some(sub.into()),
					kind: kind.into(),
					name: name.map(Into::into),
					rate_tier: rate_tier.into(),
					last_used_at,
					last_used_ip,
				});
			}

			// Get tenant id_tag
			let id_tag: String = sqlx::query_scalar("SELECT id_tag FROM tenants WHERE tn_id = ?")
				.bind(tn_id.0)
				.fetch_one(db)
				.await
				.map_err(|_| Error::Unauthorized)?;

			// A scoped key still carries the owner role set, and that is deliberate: a
			// `carddav:`/`caldav:` capability key reaches routes gated by `require_leader`
			// (PIM), and its confinement comes from `scope::scope_permits`, which fails
			// closed on every path outside its family. A *delegated* scope (`file:`,
			// `apkg:publish`) does not benefit — `require_leader` rejects anything
			// `TokenScope::parse` recognises, and `abac::check_default_rules` gives a
			// scoped subject neither the leader override nor tenant ownership.
			let expanded_roles = crate::auth::build_tenant_owner_roles(roles.as_deref());
			return Ok(ApiKeyValidation {
				tn_id,
				id_tag: id_tag.into(),
				key_id,
				// A blank `scopes` column means "unscoped"; as a capability list with
				// zero capabilities it would deny everything in `scope::scope_permits`.
				scopes,
				roles: Some(expanded_roles),
				auth_time: Some(Timestamp::now()),
				sub: None,
				kind: kind.into(),
				name: name.map(Into::into),
				rate_tier: rate_tier.into(),
				last_used_at,
				last_used_ip,
			});
		}
	}

	Err(Error::Unauthorized)
}

/// Record a key's use: `last_used_at` and `last_used_ip`, coalesced to one write per key per
/// 60s unless the client IP changed. Each write also fires the `api_keys_updated_at` trigger.
pub async fn touch_api_key(db: &SqlitePool, key_id: i64, ip: Option<&str>) -> ClResult<()> {
	sqlx::query(
		"UPDATE api_keys SET last_used_at = unixepoch(), last_used_ip = ?2
			WHERE key_id = ?1
				AND (last_used_at IS NULL OR last_used_at < unixepoch() - 60
					OR last_used_ip IS NOT ?2)",
	)
	.bind(key_id)
	.bind(ip)
	.execute(db)
	.await
	.map_err(|e| {
		warn!("Failed to touch API key {}: {}", key_id, e);
		Error::DbError
	})?;
	Ok(())
}

/// List API keys for a tenant (without exposing hashes), narrowed by `filter`
pub async fn list_api_keys(
	db: &SqlitePool,
	tn_id: TnId,
	filter: ApiKeyListFilter<'_>,
) -> ClResult<Vec<ApiKeyInfo>> {
	// (sub to match, also include community-owned keys)
	let (sub, community) = match filter {
		ApiKeyListFilter::All => (None, false),
		ApiKeyListFilter::Leader(sub) => (Some(sub), true),
	};
	let rows: Vec<ApiKeyInfoRow> = sqlx::query_as(
		"SELECT key_id, key_prefix, name, scopes, expires_at, last_used_at, created_at, sub,
				kind, created_by, last_used_ip, rate_tier
			FROM api_keys
			WHERE tn_id = ?1 AND (?2 IS NULL OR sub = ?2 OR (?3 AND kind = ?4))
			ORDER BY created_at DESC",
	)
	.bind(tn_id.0)
	.bind(sub)
	.bind(community)
	.bind(API_KEY_KIND_COMMUNITY)
	.fetch_all(db)
	.await
	.map_err(|e| {
		error!("Failed to list API keys: {}", e);
		Error::DbError
	})?;

	Ok(rows.into_iter().map(info_from_row).collect())
}

/// Read a specific API key by ID
pub async fn read_api_key(db: &SqlitePool, tn_id: TnId, key_id: i64) -> ClResult<ApiKeyInfo> {
	let row: ApiKeyInfoRow = sqlx::query_as(
		"SELECT key_id, key_prefix, name, scopes, expires_at, last_used_at, created_at, sub,
				kind, created_by, last_used_ip, rate_tier
			FROM api_keys
			WHERE tn_id = ? AND key_id = ?",
	)
	.bind(tn_id.0)
	.bind(key_id)
	.fetch_optional(db)
	.await
	.map_err(|e| {
		error!("Failed to read API key: {}", e);
		Error::DbError
	})?
	.ok_or(Error::NotFound)?;

	Ok(info_from_row(row))
}

/// Update an API key (name, scopes, expiration; `rate_tier` `None` keeps the current tier).
/// Moving `expires_at` clears `expiry_warned_at`, so the new expiry is warned about again.
pub async fn update_api_key(
	db: &SqlitePool,
	tn_id: TnId,
	key_id: i64,
	name: Option<&str>,
	scopes: Option<&str>,
	expires_at: Option<Timestamp>,
	rate_tier: Option<&str>,
) -> ClResult<ApiKeyInfo> {
	// Check that the key exists and belongs to this tenant
	let exists: Option<i64> =
		sqlx::query_scalar("SELECT key_id FROM api_keys WHERE tn_id = ? AND key_id = ?")
			.bind(tn_id.0)
			.bind(key_id)
			.fetch_optional(db)
			.await
			.map_err(|e| {
				error!("Failed to check API key existence: {}", e);
				Error::DbError
			})?;

	if exists.is_none() {
		return Err(Error::NotFound);
	}

	// Update the key
	sqlx::query(
		"UPDATE api_keys SET name = ?1, scopes = ?2, expires_at = ?3,
				rate_tier = COALESCE(?4, rate_tier),
				expiry_warned_at = CASE WHEN expires_at IS ?3 THEN expiry_warned_at ELSE NULL END
			WHERE tn_id = ?5 AND key_id = ?6",
	)
	.bind(name)
	.bind(scopes)
	.bind(expires_at.map(|t| t.0))
	.bind(rate_tier)
	.bind(tn_id.0)
	.bind(key_id)
	.execute(db)
	.await
	.map_err(|e| {
		error!("Failed to update API key: {}", e);
		Error::DbError
	})?;

	// Read back the updated key
	read_api_key(db, tn_id, key_id).await
}

/// Roll an API key's secret: a new prefix and hash on the same row, so the old secret stops
/// working at once while the key id, grant and history stay.
pub async fn roll_api_key(db: &SqlitePool, tn_id: TnId, key_id: i64) -> ClResult<CreatedApiKey> {
	let (plaintext_key, key_prefix) = crypto::generate_api_key();
	let key_hash = crypto::hash_api_key(&plaintext_key);
	let result = sqlx::query(
		"UPDATE api_keys SET key_prefix = ?, key_hash = ? WHERE tn_id = ? AND key_id = ?",
	)
	.bind(&key_prefix)
	.bind(key_hash.as_ref())
	.bind(tn_id.0)
	.bind(key_id)
	.execute(db)
	.await
	.map_err(|e| {
		error!("Failed to roll API key: {}", e);
		Error::DbError
	})?;
	if result.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	let info = read_api_key(db, tn_id, key_id).await?;
	Ok(CreatedApiKey { info, plaintext_key: plaintext_key.into() })
}

/// Keys of every tenant expiring after now and at or before `before`, not yet warned about.
/// Remembered-device keys are left out: they are renewed by logging in again.
pub async fn list_api_keys_expiring(
	db: &SqlitePool,
	before: Timestamp,
) -> ClResult<Vec<(TnId, ApiKeyInfo)>> {
	// tn_id, then the `ApiKeyInfoRow` columns
	type ExpiringRow = (
		i32,
		i64,
		String,
		Option<String>,
		Option<String>,
		Option<i64>,
		Option<i64>,
		i64,
		Option<String>,
		String,
		Option<String>,
		Option<String>,
		String,
	);
	let rows: Vec<ExpiringRow> = sqlx::query_as(
		"SELECT tn_id, key_id, key_prefix, name, scopes, expires_at, last_used_at, created_at,
					sub, kind, created_by, last_used_ip, rate_tier
				FROM api_keys
				WHERE kind != ? AND expires_at > unixepoch() AND expires_at <= ?
					AND expiry_warned_at IS NULL",
	)
	.bind(API_KEY_KIND_REMEMBER)
	.bind(before.0)
	.fetch_all(db)
	.await
	.map_err(|e| {
		error!("Failed to list expiring API keys: {}", e);
		Error::DbError
	})?;
	Ok(rows
		.into_iter()
		.map(|(tn, a, b, c, d, e, f, g, h, i, j, k, l)| {
			let tn_id = TnId(u32::try_from(tn).unwrap_or_default());
			(tn_id, info_from_row((a, b, c, d, e, f, g, h, i, j, k, l)))
		})
		.collect())
}

/// Record that a key's coming expiry was warned about (cleared again when `expires_at` moves)
pub async fn mark_api_key_expiry_warned(db: &SqlitePool, key_id: i64) -> ClResult<()> {
	sqlx::query("UPDATE api_keys SET expiry_warned_at = unixepoch() WHERE key_id = ?")
		.bind(key_id)
		.execute(db)
		.await
		.map_err(|e| {
			error!("Failed to mark API key expiry warned: {}", e);
			Error::DbError
		})?;
	Ok(())
}

/// Delete an API key
pub async fn delete_api_key(db: &SqlitePool, tn_id: TnId, key_id: i64) -> ClResult<()> {
	let result = sqlx::query("DELETE FROM api_keys WHERE tn_id = ? AND key_id = ?")
		.bind(tn_id.0)
		.bind(key_id)
		.execute(db)
		.await
		.map_err(|e| {
			error!("Failed to delete API key: {}", e);
			Error::DbError
		})?;

	if result.rows_affected() == 0 {
		return Err(Error::NotFound);
	}

	Ok(())
}

/// Set an API key's kind (`'user'` / `'remember'`)
pub async fn set_api_key_kind(
	db: &SqlitePool,
	tn_id: TnId,
	key_id: i64,
	kind: &str,
) -> ClResult<()> {
	let result = sqlx::query("UPDATE api_keys SET kind = ? WHERE tn_id = ? AND key_id = ?")
		.bind(kind)
		.bind(tn_id.0)
		.bind(key_id)
		.execute(db)
		.await
		.map_err(|e| {
			error!("Failed to set API key kind: {}", e);
			Error::DbError
		})?;
	if result.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	Ok(())
}

/// Delete a tenant's remembered-device keys
pub async fn delete_remembered_api_keys(db: &SqlitePool, tn_id: TnId) -> ClResult<u64> {
	let result = sqlx::query("DELETE FROM api_keys WHERE tn_id = ? AND kind = ?")
		.bind(tn_id.0)
		.bind(API_KEY_KIND_REMEMBER)
		.execute(db)
		.await
		.map_err(|e| {
			error!("Failed to delete remembered API keys: {}", e);
			Error::DbError
		})?;
	Ok(result.rows_affected())
}

/// Cleanup expired API keys
pub async fn cleanup_expired_api_keys(db: &SqlitePool) -> ClResult<u32> {
	let result = sqlx::query(
		"DELETE FROM api_keys WHERE expires_at IS NOT NULL AND expires_at < unixepoch()",
	)
	.execute(db)
	.await
	.map_err(|e| {
		error!("Failed to cleanup expired API keys: {}", e);
		Error::DbError
	})?;

	Ok(u32::try_from(result.rows_affected()).unwrap_or_default())
}

// vim: ts=4
