// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Database schema initialization and migrations
//!
//! Every `id_tag` column here holds the same canonical (UTS #46 U-label) form the meta
//! database uses — see `cloudillo_types::utils::normalize_id_tag`. The invariant is
//! enforced on write by the adapter, not by the schema, and there is no backfill
//! migration: every deployed id_tag is already canonical ASCII. `certs.domain` is not an
//! id_tag but is still a DNS host, so it is held in the same form — the TLS resolver
//! decodes the SNI name to it before looking a cert up by domain. `tenants.name` is NOT
//! an id_tag and stays byte-exact.

use cloudillo_types::prelude::error;
use sqlx::{Sqlite, SqlitePool, Transaction};

/// The database version from the vars table: `None` when there is no row (a fresh DB), `Err`
/// when it can't be read or parsed — never "fresh", which would skip every migration.
async fn get_db_version(tx: &mut Transaction<'_, Sqlite>) -> Result<Option<i64>, sqlx::Error> {
	let Some(v) =
		sqlx::query_scalar::<_, String>("SELECT value FROM vars WHERE key = 'db_version'")
			.fetch_optional(&mut **tx)
			.await?
	else {
		return Ok(None);
	};
	v.parse()
		.map(Some)
		.map_err(|e| sqlx::Error::Protocol(format!("unreadable db_version {v:?}: {e}")))
}

/// Set the database version in vars table
async fn set_db_version(tx: &mut Transaction<'_, Sqlite>, version: i64) -> Result<(), sqlx::Error> {
	sqlx::query("INSERT OR REPLACE INTO vars (key, value) VALUES ('db_version', ?)")
		.bind(version.to_string())
		.execute(&mut **tx)
		.await?;
	Ok(())
}

// Current schema version - update this when adding new migrations
const CURRENT_DB_VERSION: i64 = 16;

/// Initialize the database schema and run migrations
pub(crate) async fn init_db(db: &SqlitePool) -> Result<(), sqlx::Error> {
	let mut tx = db.begin().await?;

	// Create vars table first (needed for version tracking)
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS vars (
		key text NOT NULL,
		value text NOT NULL,
		created_at INTEGER DEFAULT (unixepoch()),
		updated_at INTEGER DEFAULT (unixepoch()),
		PRIMARY KEY(key)
	)",
	)
	.execute(&mut *tx)
	.await?;

	let mut version = get_db_version(&mut tx)
		.await
		.inspect_err(|e| error!("auth DB: {e}"))?
		.unwrap_or(0);
	// Refuse before any DDL below touches a schema this binary doesn't know. `new()` flattens
	// the error to `DbError`, so the log line is where the text survives.
	if version > CURRENT_DB_VERSION {
		let msg = format!(
			"auth DB schema v{version} is newer than this binary (v{CURRENT_DB_VERSION}); \
			 restore a backup or upgrade"
		);
		error!("{msg}");
		return Err(sqlx::Error::Protocol(msg));
	}

	// Schema creation - safe to run every time (uses IF NOT EXISTS)

	// Tenants
	// status: 'A' = Active (normal). 'S' = Suspended (set by ACME renewal task once a
	// cert has expired with renewal still failing — flipped back to 'A' on next success).
	// 'X' = Purging (soft-deleted; admin force-purge in progress. Login is blocked.
	// A retry of the purge endpoint resumes destructive cleanup from the failed step.)
	// Admin suspension/expiry is NOT a status letter (ACME owns 'S'): `suspended_at` (set =
	// suspended) and `expires_at` (unix secs; login refused once reached) are separate columns.
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS tenants (
			tn_id integer NOT NULL,
			id_tag text,
			email text,
			password text,
			status char(1),
			roles text,
			vapid_public_key text,
			vapid_private_key text,
			idp_api_key text,
			totp_secret text,
			totp_last_step INTEGER,
			suspended_at INTEGER,
			expires_at INTEGER,
			sessions_valid_after INTEGER,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(tn_id)
		)",
	)
	.execute(&mut *tx)
	.await?;

	// Keys
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS keys (
			tn_id integer NOT NULL,
			key_id text NOT NULL,
			status char(1),
			expires_at INTEGER,
			public_key text,
			private_key text,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(tn_id, key_id)
		)",
	)
	.execute(&mut *tx)
	.await?;

	// Certs
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS certs (
			tn_id integer NOT NULL,
			status char(1),
			id_tag text,
			domain text,
			expires_at INTEGER,
			cert text,
			key text,
			last_renewal_attempt_at INTEGER,
			last_renewal_error TEXT,
			failure_count INTEGER NOT NULL DEFAULT 0,
			notified_at INTEGER,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(tn_id)
		)",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_certs_idTag ON certs (id_tag)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_certs_domain ON certs (domain)")
		.execute(&mut *tx)
		.await?;

	// Events
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS events (
			ev_id integer NOT NULL,
			tn_id integer NOT NULL,
			type text NOT NULL,
			ip text,
			data text,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(ev_id)
		)",
	)
	.execute(&mut *tx)
	.await?;

	// User verification
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS user_vfy (
			vfy_code text NOT NULL,
			email text NOT NULL,
			func text NOT NULL,
			id_tag text,
			data text,
			expires_at INTEGER,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(vfy_code)
		)",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_user_vfy_email ON user_vfy (email)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_user_vfy_expires ON user_vfy(expires_at)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_user_vfy_email_func ON user_vfy(email, func)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_user_vfy_idtag_func ON user_vfy(id_tag, func)")
		.execute(&mut *tx)
		.await?;

	// WebAuthn
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS webauthn (
			tn_id integer NOT NULL,
			credential_id text NOT NULL,
			counter integer NOT NULL DEFAULT 0,
			public_key text NOT NULL,
			description text,
			created_at INTEGER DEFAULT (unixepoch()),
			updated_at INTEGER DEFAULT (unixepoch()),
			PRIMARY KEY(tn_id, credential_id)
		)",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_webauthn_tn_id ON webauthn (tn_id)")
		.execute(&mut *tx)
		.await?;

	// Triggers for automatic updated_at on INSERT
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS vars_insert_at AFTER INSERT ON vars FOR EACH ROW \
			BEGIN UPDATE vars SET updated_at = unixepoch() WHERE key = NEW.key; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS tenants_insert_at AFTER INSERT ON tenants FOR EACH ROW \
			BEGIN UPDATE tenants SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
			"CREATE TRIGGER IF NOT EXISTS keys_insert_at AFTER INSERT ON keys FOR EACH ROW \
			BEGIN UPDATE keys SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id AND key_id = NEW.key_id; END",
		)
		.execute(&mut *tx)
		.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS certs_insert_at AFTER INSERT ON certs FOR EACH ROW \
			BEGIN UPDATE certs SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS events_insert_at AFTER INSERT ON events FOR EACH ROW \
			BEGIN UPDATE events SET updated_at = unixepoch() WHERE ev_id = NEW.ev_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS user_vfy_insert_at AFTER INSERT ON user_vfy FOR EACH ROW \
			BEGIN UPDATE user_vfy SET updated_at = unixepoch() WHERE vfy_code = NEW.vfy_code; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
			"CREATE TRIGGER IF NOT EXISTS webauthn_insert_at AFTER INSERT ON webauthn FOR EACH ROW \
			BEGIN UPDATE webauthn SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id AND credential_id = NEW.credential_id; END",
		)
		.execute(&mut *tx)
		.await?;

	// Triggers for automatic updated_at on UPDATE
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS vars_updated_at AFTER UPDATE ON vars FOR EACH ROW \
			BEGIN UPDATE vars SET updated_at = unixepoch() WHERE key = NEW.key; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS tenants_updated_at AFTER UPDATE ON tenants FOR EACH ROW \
			BEGIN UPDATE tenants SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
			"CREATE TRIGGER IF NOT EXISTS keys_updated_at AFTER UPDATE ON keys FOR EACH ROW \
			BEGIN UPDATE keys SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id AND key_id = NEW.key_id; END",
		)
		.execute(&mut *tx)
		.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS certs_updated_at AFTER UPDATE ON certs FOR EACH ROW \
			BEGIN UPDATE certs SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS events_updated_at AFTER UPDATE ON events FOR EACH ROW \
			BEGIN UPDATE events SET updated_at = unixepoch() WHERE ev_id = NEW.ev_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS user_vfy_updated_at AFTER UPDATE ON user_vfy FOR EACH ROW \
			BEGIN UPDATE user_vfy SET updated_at = unixepoch() WHERE vfy_code = NEW.vfy_code; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS webauthn_updated_at AFTER UPDATE ON webauthn FOR EACH ROW \
		BEGIN UPDATE webauthn SET updated_at = unixepoch() WHERE tn_id = NEW.tn_id AND credential_id = NEW.credential_id; END",
	)
	.execute(&mut *tx)
	.await?;

	// API Keys table
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS api_keys (
		key_id INTEGER PRIMARY KEY AUTOINCREMENT,
		tn_id INTEGER NOT NULL,
		key_prefix TEXT NOT NULL,
		key_hash TEXT NOT NULL,
		name TEXT,
		scopes TEXT,
		expires_at INTEGER,
		last_used_at INTEGER,
		kind TEXT NOT NULL DEFAULT 'user',
		sub TEXT,
		created_by TEXT,
		last_used_ip TEXT,
		rate_tier TEXT NOT NULL DEFAULT 'normal',
		expiry_warned_at INTEGER,
		created_at INTEGER DEFAULT (unixepoch()),
		updated_at INTEGER DEFAULT (unixepoch()),
		FOREIGN KEY (tn_id) REFERENCES tenants(tn_id) ON DELETE CASCADE
	)",
	)
	.execute(&mut *tx)
	.await?;

	// Indexes for api_keys
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_api_keys_tn_id ON api_keys (tn_id)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys (key_prefix)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_api_keys_expires ON api_keys (expires_at)")
		.execute(&mut *tx)
		.await?;

	// Triggers for api_keys
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS api_keys_insert_at AFTER INSERT ON api_keys FOR EACH ROW \
		BEGIN UPDATE api_keys SET updated_at = unixepoch() WHERE key_id = NEW.key_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS api_keys_updated_at AFTER UPDATE ON api_keys FOR EACH ROW \
		BEGIN UPDATE api_keys SET updated_at = unixepoch() WHERE key_id = NEW.key_id; END",
	)
	.execute(&mut *tx)
	.await?;

	// Proxy sites table
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS proxy_sites (
		site_id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT NOT NULL,
		backend_url TEXT NOT NULL,
		status CHAR(1) NOT NULL DEFAULT 'A',
		proxy_type TEXT NOT NULL DEFAULT 'basic',
		cert TEXT,
		cert_key TEXT,
		cert_expires_at INTEGER,
		config TEXT,
		created_by INTEGER,
		created_at INTEGER DEFAULT (unixepoch()),
		updated_at INTEGER DEFAULT (unixepoch())
	)",
	)
	.execute(&mut *tx)
	.await?;

	sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_sites_domain ON proxy_sites (domain)")
		.execute(&mut *tx)
		.await?;

	// Triggers for proxy_sites
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS proxy_sites_insert_at AFTER INSERT ON proxy_sites FOR EACH ROW \
		BEGIN UPDATE proxy_sites SET updated_at = unixepoch() WHERE site_id = NEW.site_id; END",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query(
		"CREATE TRIGGER IF NOT EXISTS proxy_sites_updated_at AFTER UPDATE ON proxy_sites FOR EACH ROW \
		BEGIN UPDATE proxy_sites SET updated_at = unixepoch() WHERE site_id = NEW.site_id; END",
	)
	.execute(&mut *tx)
	.await?;

	// Audit trail (append-only; tn_id NULL = server-wide event)
	sqlx::query(
		"CREATE TABLE IF NOT EXISTS audit_event (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,
		tn_id INTEGER,
		actor TEXT,
		event TEXT NOT NULL,
		category TEXT NOT NULL,
		ip TEXT,
		outcome TEXT NOT NULL,
		details TEXT
	)",
	)
	.execute(&mut *tx)
	.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_event_tn_ts ON audit_event (tn_id, ts)")
		.execute(&mut *tx)
		.await?;
	sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_event_ts ON audit_event (ts)")
		.execute(&mut *tx)
		.await?;

	// Fresh database: skip migrations (schema already has all columns)
	if version == 0 {
		set_db_version(&mut tx, CURRENT_DB_VERSION).await?;
		#[allow(unused_assignments)]
		{
			version = CURRENT_DB_VERSION;
		}
	}

	// Migrations for existing databases
	// Version 3: Add proxy_sites table (CREATE TABLE IF NOT EXISTS handles fresh DBs)
	// Note: We skip to version 4 because the CREATE TABLE above already includes
	// the proxy_type column that version 4 would add via ALTER TABLE
	if version > 0 && version < 3 {
		// Table was already created above with IF NOT EXISTS (including proxy_type), just bump version
		set_db_version(&mut tx, 4).await?;
		version = 4;
	}

	// Version 4: Add proxy_type column to proxy_sites
	if version == 3 {
		sqlx::query("ALTER TABLE proxy_sites ADD COLUMN proxy_type TEXT NOT NULL DEFAULT 'basic'")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 4).await?;
		version = 4;
	}

	// Version 5: Remove redundant 'P' (Pending) status from proxy sites
	if version == 4 {
		sqlx::query("UPDATE proxy_sites SET status = 'A' WHERE status = 'P'")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 5).await?;
		version = 5;
	}

	// Version 6: Add ACME renewal failure-tracking columns to certs
	if version == 5 {
		sqlx::query("ALTER TABLE certs ADD COLUMN last_renewal_attempt_at INTEGER")
			.execute(&mut *tx)
			.await?;
		sqlx::query("ALTER TABLE certs ADD COLUMN last_renewal_error TEXT")
			.execute(&mut *tx)
			.await?;
		sqlx::query("ALTER TABLE certs ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0")
			.execute(&mut *tx)
			.await?;
		sqlx::query("ALTER TABLE certs ADD COLUMN notified_at INTEGER")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 6).await?;
		version = 6;
	}

	// Version 7: audit_event table (created above with IF NOT EXISTS), just bump version
	if version == 6 {
		set_db_version(&mut tx, 7).await?;
		version = 7;
	}

	// Version 8: TOTP MFA columns on tenants
	if version == 7 {
		sqlx::query("ALTER TABLE tenants ADD COLUMN totp_secret TEXT")
			.execute(&mut *tx)
			.await?;
		sqlx::query("ALTER TABLE tenants ADD COLUMN totp_last_step INTEGER")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 8).await?;
		version = 8;
	}

	// Version 9: admin suspension and expiry columns on tenants
	if version == 8 {
		sqlx::query("ALTER TABLE tenants ADD COLUMN suspended_at INTEGER")
			.execute(&mut *tx)
			.await?;
		sqlx::query("ALTER TABLE tenants ADD COLUMN expires_at INTEGER")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 9).await?;
		version = 9;
	}

	// Version 10: original login time behind an API key
	if version == 9 {
		sqlx::query("ALTER TABLE api_keys ADD COLUMN auth_time INTEGER")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 10).await?;
		version = 10;
	}

	// Version 11: keys timestamps (DBs predating versioned migrations never got them)
	if version == 10 {
		for (col, alter) in [
			("created_at", "ALTER TABLE keys ADD COLUMN created_at INTEGER"),
			("updated_at", "ALTER TABLE keys ADD COLUMN updated_at INTEGER"),
		] {
			let exists: i64 =
				sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('keys') WHERE name = ?")
					.bind(col)
					.fetch_one(&mut *tx)
					.await?;
			if exists == 0 {
				// SQLite rejects a non-constant DEFAULT on ADD COLUMN; INSERTs set created_at
				sqlx::query(alter).execute(&mut *tx).await?;
			}
		}
		set_db_version(&mut tx, 11).await?;
		version = 11;
	}

	// Version 12: `device:` keys become `file:` keys; API keys no longer carry a login time
	if version == 11 {
		let rows: Vec<(i64, String)> =
			sqlx::query_as("SELECT key_id, scopes FROM api_keys WHERE scopes LIKE '%device:%'")
				.fetch_all(&mut *tx)
				.await?;
		for (key_id, scopes) in rows {
			if let Some(scopes) = migrate_device_scope(&scopes) {
				sqlx::query("UPDATE api_keys SET scopes = ? WHERE key_id = ?")
					.bind(scopes)
					.bind(key_id)
					.execute(&mut *tx)
					.await?;
			}
		}
		sqlx::query("ALTER TABLE api_keys DROP COLUMN auth_time")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 12).await?;
		version = 12;
	}

	// Version 13: per-tenant session cutoff, and the api-key kind (`'remember'` marks the
	// remembered-device keys that password change/reset and "sign out everywhere" delete)
	if version == 12 {
		for alter in [
			"ALTER TABLE tenants ADD COLUMN sessions_valid_after INTEGER",
			"ALTER TABLE api_keys ADD COLUMN kind TEXT NOT NULL DEFAULT 'user'",
		] {
			sqlx::query(alter).execute(&mut *tx).await?;
		}
		set_db_version(&mut tx, 13).await?;
		version = 13;
	}

	// Version 14: member-bound api keys (`sub` = the member; NULL = the account's own key)
	if version == 13 {
		sqlx::query("ALTER TABLE api_keys ADD COLUMN sub TEXT")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 14).await?;
		version = 14;
	}

	// Version 15: `created_by` = the id_tag that minted a member-bound or community-owned key
	if version == 14 {
		sqlx::query("ALTER TABLE api_keys ADD COLUMN created_by TEXT")
			.execute(&mut *tx)
			.await?;
		set_db_version(&mut tx, 15).await?;
		version = 15;
	}

	// Version 16: key ops — coalesced last-use IP, per-key rate tier, expiry-warning marker
	if version == 15 {
		for sql in [
			"ALTER TABLE api_keys ADD COLUMN last_used_ip TEXT",
			"ALTER TABLE api_keys ADD COLUMN rate_tier TEXT NOT NULL DEFAULT 'normal'",
			"ALTER TABLE api_keys ADD COLUMN expiry_warned_at INTEGER",
		] {
			sqlx::query(sql).execute(&mut *tx).await?;
		}
		set_db_version(&mut tx, 16).await?;
		#[allow(unused_assignments)]
		{
			version = 16;
		}
	}

	tx.commit().await?;

	Ok(())
}

/// v12 scope rewrite: `device:X` → `file:X:W`, plus `notifications:read` and
/// `notifications:push` when missing. `None` when the list has no `device:` entry.
fn migrate_device_scope(scopes: &str) -> Option<String> {
	let mut found = false;
	let mut out: Vec<String> = scopes
		.split(',')
		.map(str::trim)
		.filter(|e| !e.is_empty())
		.map(|e| match e.strip_prefix("device:") {
			Some(root) => {
				found = true;
				format!("file:{root}:W")
			}
			None => e.to_string(),
		})
		.collect();
	if !found {
		return None;
	}
	for cap in ["notifications:read", "notifications:push"] {
		if !out.iter().any(|e| e == cap) {
			out.push(cap.to_string());
		}
	}
	Some(out.join(","))
}

#[cfg(test)]
mod tests {
	use sqlx::sqlite::SqlitePoolOptions;

	use super::*;

	/// A v6 database (before audit, TOTP and suspension) migrates to the current version.
	#[tokio::test]
	async fn migrates_v6_to_current() {
		let db = SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.unwrap();
		init_db(&db).await.unwrap();
		// Roll the fresh schema back to its v6 shape.
		for sql in [
			"DROP TABLE audit_event",
			"ALTER TABLE tenants DROP COLUMN totp_secret",
			"ALTER TABLE tenants DROP COLUMN totp_last_step",
			"ALTER TABLE tenants DROP COLUMN suspended_at",
			"ALTER TABLE tenants DROP COLUMN expires_at",
			"ALTER TABLE tenants DROP COLUMN sessions_valid_after",
			"ALTER TABLE api_keys DROP COLUMN kind",
			"ALTER TABLE api_keys DROP COLUMN sub",
			"ALTER TABLE api_keys DROP COLUMN created_by",
			"ALTER TABLE api_keys DROP COLUMN last_used_ip",
			"ALTER TABLE api_keys DROP COLUMN rate_tier",
			"ALTER TABLE api_keys DROP COLUMN expiry_warned_at",
			"ALTER TABLE keys DROP COLUMN created_at",
			"ALTER TABLE keys DROP COLUMN updated_at",
			"UPDATE vars SET value = '6' WHERE key = 'db_version'",
		] {
			sqlx::query(sql).execute(&db).await.unwrap();
		}
		init_db(&db).await.unwrap();
		let version: String = sqlx::query_scalar("SELECT value FROM vars WHERE key = 'db_version'")
			.fetch_one(&db)
			.await
			.unwrap();
		assert_eq!(version, CURRENT_DB_VERSION.to_string());
		for sql in [
			"SELECT totp_secret, totp_last_step, suspended_at, expires_at, sessions_valid_after \
			 FROM tenants",
			"SELECT kind, sub, created_by, last_used_ip, rate_tier, expiry_warned_at FROM api_keys",
			"SELECT created_at, updated_at FROM keys",
			"SELECT id, ts, tn_id, actor, event, category, ip, outcome, details FROM audit_event",
		] {
			sqlx::query(sql).fetch_all(&db).await.unwrap();
		}
		// v10 added `auth_time`, v12 dropped it again
		assert!(sqlx::query("SELECT auth_time FROM api_keys").fetch_all(&db).await.is_err());
	}

	#[test]
	fn device_scope_migration() {
		assert_eq!(
			migrate_device_scope("device:f1~a").as_deref(),
			Some("file:f1~a:W,notifications:read,notifications:push")
		);
		assert_eq!(
			migrate_device_scope(" device:f1~a , notifications:read ").as_deref(),
			Some("file:f1~a:W,notifications:read,notifications:push")
		);
		assert_eq!(migrate_device_scope("file:f1~a:R,carddav:read"), None);
		assert_eq!(migrate_device_scope(""), None);
	}

	/// A DB stamped by a newer binary is refused, not downgraded.
	#[tokio::test]
	async fn newer_db_version_refused() {
		let db = SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.unwrap();
		init_db(&db).await.unwrap();
		sqlx::query("UPDATE vars SET value = ? WHERE key = 'db_version'")
			.bind((CURRENT_DB_VERSION + 1).to_string())
			.execute(&db)
			.await
			.unwrap();
		let err = init_db(&db).await.err().map(|e| e.to_string()).unwrap_or_default();
		assert!(err.contains("newer than this binary"), "got {err:?}");
	}
}
