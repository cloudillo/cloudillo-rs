// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Reference/bookmark management
//!
//! Handles named references or bookmarks that can be used to mark important resources.
//!
//! `refs.ref_id` is `ref_hash(code)`: every lookup here takes the hash, and only `create` sees
//! the code. Re-copyable types also keep the code in `sealed_code`, sealed with the
//! `SecretBox` under `aad("refs", "sealed_code", ref_id)`.

use sqlx::{Row, SqlitePool};

use cloudillo_types::hasher::{ref_hash, ref_log_id};
use cloudillo_types::meta_adapter::{
	CreateRefOptions, ListRefsOptions, RECOPYABLE_REF_TYPES, RefData, UpdateRefOptions,
};
use cloudillo_types::secret_box::{PREFIX, SecretBox, aad};
use cloudillo_types::{prelude::*, types::ApiTime};

use crate::utils::{Db, begin_write, push_patch};

/// AAD of a ref's sealed code; `ref_id` is the hash
pub(crate) fn sealed_code_aad(ref_id: &str) -> String {
	aad("refs", "sealed_code", ref_id)
}

fn row_to_ref_data(row: &sqlx::sqlite::SqliteRow, sb: &SecretBox) -> RefData {
	let ref_id: Box<str> = row.get("ref_id");
	let created_at: i64 = row.get("created_at");
	let expires_at: Option<i64> = row.get("expires_at");
	let count: Option<i32> = row.get("count");
	let access_level: Option<String> = row.get("access_level");
	let sealed_code: Option<String> = row.get("sealed_code");
	// The code is a copy-link convenience: an unreadable one degrades to "not copyable", it
	// never fails the lookup (redemption does not need it).
	let code = sealed_code.and_then(|v| match sb.decrypt(&v, &sealed_code_aad(&ref_id)) {
		Ok(code) => Some(code.into()),
		Err(err) => {
			warn!(ref_hash = %ref_log_id(&ref_id), error = %err, "cannot unseal refs.sealed_code");
			None
		}
	});

	RefData {
		ref_id,
		code,
		created_by: row.get("created_by"),
		r#type: row.get("type"),
		description: row.get("description"),
		created_at: ApiTime(created_at),
		expires_at: expires_at.map(ApiTime),
		count: count.and_then(|c| u32::try_from(c).ok()),
		resource_id: row.get("resource_id"),
		access_level: access_level.and_then(|s| s.chars().next()),
		params: row.get("params"),
	}
}

/// `<ref is live>` on the `refs` columns behind `prefix` (`""` or an alias like `"r."`): neither
/// expired nor used up. The one definition of a live link.
pub(crate) fn push_live_ref(
	q: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
	prefix: &str,
	now: Timestamp,
) {
	q.push(format!("({prefix}expires_at IS NULL OR {prefix}expires_at > "))
		.push_bind(now.0)
		.push(format!(") AND ({prefix}count IS NULL OR {prefix}count > 0)"));
}

/// List references with optional filtering
pub(crate) async fn list(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
	opts: &ListRefsOptions,
) -> ClResult<Vec<RefData>> {
	let mut query = sqlx::QueryBuilder::new("SELECT * FROM refs WHERE tn_id = ");
	query.push_bind(tn_id.0);

	if let Some(ref typ) = opts.typ {
		query.push(" AND type = ");
		query.push_bind(typ.as_str());
	}

	if let Some(ref resource_id) = opts.resource_id {
		query.push(" AND resource_id = ");
		query.push_bind(resource_id.as_str());
	}

	if let Some(ref filter) = opts.filter {
		let now = Timestamp::now();
		match filter.as_ref() {
			"active" => {
				query.push(" AND ");
				push_live_ref(&mut query, "", now);
			}
			"used" => {
				query.push(" AND count IS NOT NULL AND count = 0");
			}
			"expired" => {
				query.push(" AND expires_at IS NOT NULL AND expires_at <= ");
				query.push_bind(now.0);
			}
			_ => {} // 'all' - no filter
		}
	}

	// The cursor carries no ref id: `created_at <= v`, then skip the `n` rows at exactly `v`
	// already returned (they sort first). A row added or deleted at `v` mid-walk shifts by one.
	if let Some((created_at, _)) = opts.after {
		query.push(" AND created_at <= ");
		query.push_bind(created_at);
	}

	query.push(" ORDER BY created_at DESC, ref_id DESC");

	let offset = opts.after.map_or(0, |(_, n)| n);
	if opts.limit.is_some() || offset > 0 {
		query.push(" LIMIT ");
		// -1 = no limit in SQLite; OFFSET needs a LIMIT clause
		query.push_bind(opts.limit.map_or(-1, i64::from));
	}
	if offset > 0 {
		query.push(" OFFSET ");
		query.push_bind(i64::from(offset));
	}

	let rows = query.build().fetch_all(db).await.db()?;

	Ok(rows.iter().map(|row| row_to_ref_data(row, sb)).collect())
}

/// Get a single reference by its hash
pub(crate) async fn get(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
	ref_id: &str,
) -> ClResult<Option<RefData>> {
	let row = sqlx::query("SELECT * FROM refs WHERE tn_id = ? AND ref_id = ?")
		.bind(tn_id.0)
		.bind(ref_id)
		.fetch_optional(db)
		.await
		.db()?;

	Ok(row.map(|row| row_to_ref_data(&row, sb)))
}

/// Create a new reference keyed by `ref_hash(code)`
pub(crate) async fn create(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
	code: &str,
	opts: &CreateRefOptions,
) -> ClResult<RefData> {
	let now = Timestamp::now();
	let ref_id = ref_hash(code);
	let recopyable = RECOPYABLE_REF_TYPES.contains(&opts.typ.as_str());
	// Disabled box (ALLOW_PLAINTEXT_SECRETS=1): stored as plaintext, sealed on the first keyed start
	let sealed_code =
		if recopyable { Some(sb.encrypt(code, &sealed_code_aad(&ref_id))?) } else { None };

	// Convert access_level char to string for storage
	let access_level_str = opts.access_level.map(|c| c.to_string());

	sqlx::query(
		"INSERT INTO refs (tn_id, ref_id, type, description, created_at, expires_at, count, resource_id, access_level, params, sealed_code, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
	)
		.bind(tn_id.0)
		.bind(&*ref_id)
		.bind(opts.typ.as_str())
		.bind(opts.description.as_deref())
		.bind(now.0)
		.bind(opts.expires_at.map(|t| t.0))
		.bind(opts.count.map(u32::cast_signed)) // None = unlimited (NULL in DB)
		.bind(opts.resource_id.as_deref())
		.bind(access_level_str.as_deref())
		.bind(opts.params.as_deref())
		.bind(sealed_code.as_deref())
		.bind(opts.created_by.as_deref())
		.execute(db)
		.await
		.db()?;

	Ok(RefData {
		ref_id,
		code: recopyable.then(|| code.into()),
		created_by: opts.created_by.clone().map(Into::into),
		r#type: opts.typ.clone().into(),
		description: opts.description.clone().map(Into::into),
		created_at: now.into(),
		expires_at: opts.expires_at.map(Into::into),
		count: opts.count, // None = unlimited
		resource_id: opts.resource_id.clone().map(Into::into),
		access_level: opts.access_level,
		params: opts.params.clone().map(Into::into),
	})
}

/// Delete a reference
pub(crate) async fn delete(db: &SqlitePool, tn_id: TnId, ref_id: &str) -> ClResult<()> {
	sqlx::query("DELETE FROM refs WHERE tn_id = ? AND ref_id = ?")
		.bind(tn_id.0)
		.bind(ref_id)
		.execute(db)
		.await
		.db()?;

	Ok(())
}

/// Update fields of an existing reference using `Patch<T>` semantics.
///
/// Only `Patch::Value`/`Patch::Null` columns are written; `Patch::Undefined`
/// columns are left alone. The `updated_at` column is maintained by the
/// `refs_updated_at` trigger. Returns the post-update row via `RETURNING`.
pub(crate) async fn update(
	db: &SqlitePool,
	sb: &SecretBox,
	tn_id: TnId,
	ref_id: &str,
	opts: &UpdateRefOptions,
) -> ClResult<RefData> {
	// Empty-patch path: no UPDATE to issue — just re-read.
	// (Handler enforces non-empty, but adapter must be safe to call.)
	let any_change = !opts.description.is_undefined()
		|| !opts.expires_at.is_undefined()
		|| !opts.count.is_undefined()
		|| !opts.access_level.is_undefined();

	if !any_change {
		return get(db, sb, tn_id, ref_id).await?.ok_or(Error::NotFound);
	}

	// A patch is "resurrecting" when it would re-enable a fully-used (count=0)
	// ref: either raising the counter (Value(n>0)) or clearing it to unlimited
	// (Null). For such patches, an extra WHERE clause blocks the UPDATE when
	// the current row's count is 0 — closing the TOCTOU between the handler's
	// snapshot read and this write.
	let is_resurrecting = matches!(opts.count, Patch::Value(n) if n > 0) || opts.count.is_null();

	let mut query = sqlx::QueryBuilder::new("UPDATE refs SET ");
	let mut has = false;
	has = push_patch!(query, has, "description", &opts.description, |v| v.as_str());
	has = push_patch!(query, has, "expires_at", &opts.expires_at, |v| v.0);
	has = push_patch!(query, has, "count", &opts.count, |v| (*v).cast_signed());
	// Last field — no further chaining, so we don't reassign `has`.
	let _: bool = push_patch!(query, has, "access_level", &opts.access_level, |c| c.to_string());

	query.push(" WHERE tn_id = ").push_bind(tn_id.0);
	query.push(" AND ref_id = ").push_bind(ref_id);
	if is_resurrecting {
		query.push(" AND (count IS NULL OR count > 0)");
	}
	query.push(" RETURNING *");

	let row = query.build().fetch_optional(db).await.db()?;

	match row {
		Some(row) => Ok(row_to_ref_data(&row, sb)),
		None if is_resurrecting => {
			// Disambiguate: did the row not exist, or did the guard block it?
			match get(db, sb, tn_id, ref_id).await? {
				Some(existing) if existing.count == Some(0) => Err(Error::ValidationError(
					"cannot resurrect a fully-used ref; create a new ref instead".to_string(),
				)),
				_ => Err(Error::NotFound),
			}
		}
		None => Err(Error::NotFound),
	}
}

/// Type and expiry checks shared by `validate_ref` and `use_ref`
fn check_type_and_expiry(ref_data: &RefData, expected_types: &[&str]) -> ClResult<()> {
	if !expected_types.contains(&&*ref_data.r#type) {
		return Err(Error::ValidationError(format!(
			"Invalid ref type: expected one of {:?}, got {}",
			expected_types, ref_data.r#type
		)));
	}
	if let Some(exp) = ref_data.expires_at
		&& exp.0 <= Timestamp::now().0
	{
		return Err(Error::RefExpired);
	}
	Ok(())
}

/// `(TnId, id_tag)` of a `refs r JOIN tenants t` row
fn owner(row: &sqlx::sqlite::SqliteRow) -> ClResult<(TnId, Box<str>)> {
	let tn_id: i64 = row.get("tn_id");
	let id_tag: Box<str> = row.get("id_tag");
	Ok((TnId(u32::try_from(tn_id).map_err(|_| Error::DbError)?), id_tag))
}

/// Validate a reference (by hash) without consuming it
/// Performs global lookup across all tenants
/// Returns (TnId, id_tag, RefData) on success
pub(crate) async fn validate_ref(
	db: &SqlitePool,
	sb: &SecretBox,
	ref_id: &str,
	expected_types: &[&str],
) -> ClResult<(TnId, Box<str>, RefData)> {
	// Look up the ref globally (across all tenants) and get tenant info
	let row = sqlx::query(
		"SELECT r.*, t.id_tag FROM refs r INNER JOIN tenants t ON r.tn_id = t.tn_id
		 WHERE r.ref_id = ?",
	)
	.bind(ref_id)
	.fetch_optional(db)
	.await
	.db()?
	.ok_or(Error::NotFound)?;

	let ref_data = row_to_ref_data(&row, sb);
	check_type_and_expiry(&ref_data, expected_types)?;

	// Validate count > 0 on the raw column (NULL = unlimited; a corrupt negative is used up)
	let count: Option<i32> = row.get("count");
	if count.is_some_and(|c| c <= 0) {
		return Err(Error::RefUsed);
	}

	let (tn_id, id_tag) = owner(&row)?;
	Ok((tn_id, id_tag, ref_data))
}

/// Use/consume a reference (by hash) - validates and decrements counter
/// Performs global lookup across all tenants
/// Returns (TnId, id_tag, RefData) on success
pub(crate) async fn use_ref(
	db: &SqlitePool,
	sb: &SecretBox,
	ref_id: &str,
	expected_types: &[&str],
) -> ClResult<(TnId, Box<str>, RefData)> {
	// Start a transaction to ensure atomicity
	let mut tx = begin_write(db).await?;

	// Look up the ref globally (across all tenants) and get tenant info
	let row = sqlx::query(
		"SELECT r.*, t.id_tag FROM refs r INNER JOIN tenants t ON r.tn_id = t.tn_id
		 WHERE r.ref_id = ?",
	)
	.bind(ref_id)
	.fetch_optional(&mut *tx)
	.await
	.db()?
	.ok_or(Error::NotFound)?;

	let mut ref_data = row_to_ref_data(&row, sb);
	check_type_and_expiry(&ref_data, expected_types)?;

	// Atomically decrement counter (only if count is not NULL = unlimited). The raw column, so a
	// corrupt negative count (mapped to `None` in `RefData`) is refused, not read as unlimited.
	let raw_count: Option<i32> = row.get("count");
	if let Some(count) = raw_count {
		let result =
			sqlx::query("UPDATE refs SET count = count - 1 WHERE ref_id = ? AND count > 0")
				.bind(ref_id)
				.execute(&mut *tx)
				.await
				.db()?;
		if result.rows_affected() == 0 {
			return Err(Error::RefUsed);
		}
		ref_data.count = u32::try_from((count - 1).max(0)).ok();
	}

	// Commit transaction
	tx.commit().await.db()?;

	let (tn_id, id_tag) = owner(&row)?;
	Ok((tn_id, id_tag, ref_data))
}

/// Re-credit one use taken by `use_ref` (by hash). A single UPDATE is atomic, so it cannot race
/// a concurrent `use_ref`; a NULL (unlimited) count stays NULL.
pub(crate) async fn release_ref(db: &SqlitePool, ref_id: &str) -> ClResult<()> {
	sqlx::query("UPDATE refs SET count = count + 1 WHERE ref_id = ? AND count IS NOT NULL")
		.bind(ref_id)
		.execute(db)
		.await
		.db()?;
	Ok(())
}

/// Startup pass over `refs.sealed_code`, modelled on the auth adapter's `init_secrets`. With a
/// key, seal every value still in plaintext (migration v72 and `ALLOW_PLAINTEXT_SECRETS=1` runs
/// write it so); without one, refuse a database that holds sealed codes. No canary of its own:
/// the auth adapter's canary already proves the shared key.
pub(crate) async fn seal_codes(db: &SqlitePool, sb: &SecretBox) -> ClResult<()> {
	if !sb.is_enabled() {
		let sealed =
			sqlx::query("SELECT 1 FROM refs WHERE substr(sealed_code, 1, length(?1)) = ?1 LIMIT 1")
				.bind(PREFIX)
				.fetch_optional(db)
				.await
				.db()?;
		if sealed.is_some() {
			return Err(Error::ConfigError(
				"meta database holds sealed ref codes but SECRET_KEY is not set".into(),
			));
		}
		return Ok(());
	}

	let mut tx = begin_write(db).await?;
	let rows = sqlx::query(
		"SELECT ref_id, sealed_code FROM refs \
		 WHERE sealed_code IS NOT NULL AND substr(sealed_code, 1, length(?1)) <> ?1",
	)
	.bind(PREFIX)
	.fetch_all(&mut *tx)
	.await
	.db()?;
	for row in &rows {
		let ref_id: String = row.get("ref_id");
		let code: String = row.get("sealed_code");
		sqlx::query("UPDATE refs SET sealed_code = ? WHERE ref_id = ?")
			.bind(sb.encrypt(&code, &sealed_code_aad(&ref_id))?)
			.bind(&ref_id)
			.execute(&mut *tx)
			.await
			.db()?;
	}
	tx.commit().await.db()?;
	if !rows.is_empty() {
		info!("Sealed {} plaintext ref code(s) in the meta database", rows.len());
	}
	Ok(())
}
