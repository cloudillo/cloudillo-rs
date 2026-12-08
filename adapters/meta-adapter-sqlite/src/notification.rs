// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Notification inbox database operations (`notifications` table)

use crate::utils::{Db, begin_write, escape_like};
use cloudillo_types::{
	meta_adapter::{ListNotificationOptions, NewNotification, Notification, NotificationCounts},
	prelude::*,
	roles::{ROLE_HIERARCHY, role_level},
	types::{ApiTime, CursorData},
};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, sqlite::SqliteRow};

macro_rules! cols {
	() => {
		"notif_id, seq, kind, ref, actor, for_role, data, group_key, push, \
		 created_at, updated_at, read_at, archived_at"
	};
}
const COLS: &str = cols!();

/// Next per-tenant `seq`; binds the tenant as `?1`.
const NEXT_SEQ: &str = "(SELECT COALESCE(MAX(seq), 0) + 1 FROM notifications WHERE tn_id = ?1)";

/// The row's `ref` action is awaiting a response (status `C`).
const REF_PENDING: &str = "EXISTS (SELECT 1 FROM actions a WHERE a.tn_id = notifications.tn_id \
	AND a.action_id = notifications.ref AND a.status = 'C')";

/// ` AND …` restricting rows to those visible to `roles` (`None` = no filter). A row's
/// `for_role` is the minimum role that sees it; NULL means leaders only. The `IN` list holds only
/// `ROLE_HIERARCHY` literals, never caller input.
fn role_filter(roles: Option<&[Box<str>]>) -> String {
	let Some(roles) = roles else { return String::new() };
	match roles.iter().filter_map(|r| role_level(r)).max() {
		None => " AND 0".into(),
		Some(max) => {
			let list = ROLE_HIERARCHY[..=max]
				.iter()
				.map(|r| format!("'{r}'"))
				.collect::<Vec<_>>()
				.join(",");
			format!(" AND COALESCE(for_role, 'leader') IN ({list})")
		}
	}
}

fn push_kind_prefix(q: &mut QueryBuilder<Sqlite>, kind_prefix: Option<&str>) {
	if let Some(prefix) = kind_prefix {
		q.push(" AND kind LIKE ")
			.push_bind(format!("{}%", escape_like(prefix)))
			.push(" ESCAPE '\\'");
	}
}

fn json_str(v: &serde_json::Value) -> ClResult<String> {
	serde_json::to_string(v).map_err(|e| Error::Internal(format!("json serialization failed: {e}")))
}

fn parse_json(raw: Option<String>) -> Option<serde_json::Value> {
	raw.and_then(|s| serde_json::from_str(&s).ok())
}

fn map_row(row: &SqliteRow) -> Result<Notification, sqlx::Error> {
	Ok(Notification {
		notif_id: row.try_get("notif_id")?,
		seq: row.try_get::<i64, _>("seq")?.cast_unsigned(),
		kind: row.try_get("kind")?,
		ref_: row.try_get("ref")?,
		actor: row.try_get("actor")?,
		for_role: row.try_get("for_role")?,
		data: parse_json(row.try_get("data")?).unwrap_or_else(|| serde_json::json!({})),
		group_key: row.try_get("group_key")?,
		push: parse_json(row.try_get("push")?),
		created_at: ApiTime(row.try_get("created_at")?),
		updated_at: ApiTime(row.try_get("updated_at")?),
		read_at: row.try_get::<Option<i64>, _>("read_at")?.map(ApiTime),
		archived_at: row.try_get::<Option<i64>, _>("archived_at")?.map(ApiTime),
	})
}

async fn fetch<'e, E>(ex: E, tn_id: TnId, notif_id: &'e str) -> ClResult<Notification>
where
	E: sqlx::Executor<'e, Database = Sqlite>,
{
	// a `'static` query: a `format!` temporary cannot outlive the caller-chosen `'e`
	let row = sqlx::query(concat!(
		"SELECT ",
		cols!(),
		" FROM notifications WHERE tn_id = ? AND notif_id = ?"
	))
	.bind(tn_id.0)
	.bind(notif_id)
	.fetch_optional(ex)
	.await
	.db()?
	.ok_or(Error::NotFound)?;
	map_row(&row).db()
}

/// Insert, or update the unread, unarchived row sharing `group_key` (new `seq`, `updated_at`,
/// `actor`, and `data` merged by [`NewNotification::group_data`]; `push` cleared, the push sender
/// rewrites it if the new event is pushed). One transaction, so
/// `seq = MAX + 1` and the `count` / `actors` merge cannot race.
pub async fn upsert(
	db: &SqlitePool,
	tn_id: TnId,
	n: &NewNotification,
) -> ClResult<(Notification, bool)> {
	let mut tx = begin_write(db).await?;

	let group_row: Option<(String, Option<String>)> = match &n.group_key {
		Some(group_key) => sqlx::query_as(
			"SELECT notif_id, data FROM notifications WHERE tn_id = ? AND group_key = ? \
			 AND read_at IS NULL AND archived_at IS NULL ORDER BY seq DESC LIMIT 1",
		)
		.bind(tn_id.0)
		.bind(group_key.as_ref())
		.fetch_optional(&mut *tx)
		.await
		.db()?,
		None => None,
	};

	let data = match (&n.group_key, &group_row) {
		(None, _) => json_str(&n.data)?,
		(Some(_), None) => json_str(&n.group_data(None))?,
		(Some(_), Some((_, old))) => {
			let old = parse_json(old.clone()).unwrap_or_else(|| serde_json::json!({}));
			json_str(&n.group_data(Some(&old)))?
		}
	};

	let (notif_id, inserted) = if let Some((notif_id, _)) = group_row {
		sqlx::query(sqlx::AssertSqlSafe(format!(
			"UPDATE notifications SET seq = {NEXT_SEQ}, updated_at = unixepoch(), \
			 data = ?2, actor = ?3, push = NULL WHERE tn_id = ?1 AND notif_id = ?4"
		)))
		.bind(tn_id.0)
		.bind(&data)
		.bind(n.actor.as_deref())
		.bind(&notif_id)
		.execute(&mut *tx)
		.await
		.db()?;
		(notif_id, false)
	} else {
		let notif_id: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
			"INSERT INTO notifications \
			 (notif_id, tn_id, seq, kind, ref, actor, for_role, data, group_key) \
			 VALUES (lower(hex(randomblob(16))), ?1, {NEXT_SEQ}, ?2, ?3, ?4, ?5, ?6, ?7) \
			 RETURNING notif_id"
		)))
		.bind(tn_id.0)
		.bind(n.kind.as_ref())
		.bind(n.ref_.as_deref())
		.bind(n.actor.as_deref())
		.bind(n.for_role.as_deref())
		.bind(&data)
		.bind(n.group_key.as_deref())
		.fetch_one(&mut *tx)
		.await
		.db()?;
		(notif_id, true)
	};

	let row = fetch(&mut *tx, tn_id, &notif_id).await?;
	tx.commit().await.db()?;
	Ok((row, inserted))
}

/// Inbox page (`seq DESC`, `limit + 1` rows, cursor `v` = last `seq`) or, with `since_seq`,
/// the Android catch-up (`seq ASC`, at most `limit` rows).
pub async fn list(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &ListNotificationOptions,
) -> ClResult<Vec<Notification>> {
	let mut q = QueryBuilder::new(format!("SELECT {COLS} FROM notifications WHERE tn_id = "));
	q.push_bind(tn_id.0);
	q.push(role_filter(opts.caller_roles.as_deref()));
	push_kind_prefix(&mut q, opts.kind_prefix.as_deref());
	if let Some(r) = &opts.ref_ {
		q.push(" AND ref = ").push_bind(r.clone());
	}
	let limit = i64::from(opts.limit.unwrap_or(20));

	if let Some(since) = opts.since_seq {
		q.push(" AND seq > ").push_bind(i64::try_from(since).unwrap_or(i64::MAX));
		q.push(format!(" ORDER BY seq ASC LIMIT {limit}"));
	} else {
		match opts.unread {
			Some(true) => {
				q.push(" AND read_at IS NULL");
			}
			Some(false) => {
				q.push(" AND read_at IS NOT NULL");
			}
			None => {}
		}
		q.push(if opts.archived == Some(true) {
			" AND archived_at IS NOT NULL"
		} else {
			" AND archived_at IS NULL"
		});
		if let Some(seq) = CursorData::parse_int(opts.cursor.as_deref(), "seq")? {
			q.push(" AND seq < ").push_bind(seq);
		}
		q.push(format!(" ORDER BY seq DESC LIMIT {}", limit + 1));
	}

	let rows = q.build().fetch_all(db).await.db()?;
	rows.iter().map(map_row).collect::<Result<_, _>>().db()
}

/// `Some(true)` sets the timestamp if unset, `Some(false)` clears it; `seq` is untouched.
/// A row hidden from `roles` is `NotFound`, like an absent one.
pub async fn update(
	db: &SqlitePool,
	tn_id: TnId,
	notif_id: &str,
	read: Option<bool>,
	archived: Option<bool>,
	roles: Option<&[Box<str>]>,
) -> ClResult<Notification> {
	let set = |col: &str, v: bool| {
		if v { format!("{col} = COALESCE({col}, unixepoch())") } else { format!("{col} = NULL") }
	};
	let mut sets: Vec<String> =
		[read.map(|v| set("read_at", v)), archived.map(|v| set("archived_at", v))]
			.into_iter()
			.flatten()
			.collect();
	if sets.is_empty() {
		// no-op SET, so the role-gated WHERE still decides visibility
		sets.push("read_at = read_at".into());
	}
	let res = sqlx::query(sqlx::AssertSqlSafe(format!(
		"UPDATE notifications SET {} WHERE tn_id = ? AND notif_id = ?{}",
		sets.join(", "),
		role_filter(roles)
	)))
	.bind(tn_id.0)
	.bind(notif_id)
	.execute(db)
	.await
	.db()?;
	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	fetch(db, tn_id, notif_id).await
}

pub async fn read_all(
	db: &SqlitePool,
	tn_id: TnId,
	kind_prefix: Option<&str>,
	roles: Option<&[Box<str>]>,
) -> ClResult<u64> {
	let mut q = QueryBuilder::new(
		"UPDATE notifications SET read_at = unixepoch() WHERE read_at IS NULL AND tn_id = ",
	);
	q.push_bind(tn_id.0);
	q.push(role_filter(roles));
	push_kind_prefix(&mut q, kind_prefix);
	Ok(q.build().execute(db).await.db()?.rows_affected())
}

pub async fn set_push(
	db: &SqlitePool,
	tn_id: TnId,
	notif_id: &str,
	push: &serde_json::Value,
) -> ClResult<()> {
	let res = sqlx::query("UPDATE notifications SET push = ? WHERE tn_id = ? AND notif_id = ?")
		.bind(json_str(push)?)
		.bind(tn_id.0)
		.bind(notif_id)
		.execute(db)
		.await
		.db()?;
	if res.rows_affected() == 0 {
		return Err(Error::NotFound);
	}
	Ok(())
}

pub async fn count(
	db: &SqlitePool,
	tn_id: TnId,
	roles: Option<&[Box<str>]>,
) -> ClResult<NotificationCounts> {
	let row = sqlx::query(sqlx::AssertSqlSafe(format!(
		"SELECT \
		 COALESCE(SUM(read_at IS NULL AND archived_at IS NULL), 0) AS unread, \
		 COALESCE(SUM(archived_at IS NULL AND updated_at > COALESCE((SELECT rs.read_at \
		 FROM reader_state rs WHERE rs.tn_id = ?1 AND rs.kind = 'N:inbox' AND rs.ref = ''), 0)), 0) \
		 AS unseen, \
		 COALESCE(SUM(archived_at IS NULL AND {REF_PENDING}), 0) AS pending \
		 FROM notifications WHERE tn_id = ?1{}",
		role_filter(roles)
	)))
	.bind(tn_id.0)
	.fetch_one(db)
	.await
	.db()?;
	let get = |col: &str| -> ClResult<u32> {
		Ok(u32::try_from(row.try_get::<i64, _>(col).db()?).unwrap_or(u32::MAX))
	};
	Ok(NotificationCounts {
		unread: get("unread")?,
		unseen: get("unseen")?,
		pending: get("pending")?,
	})
}

/// Archive every row with `ref_`, merging `data_patch` (RFC 7396) into `data`.
pub async fn archive_by_ref(
	db: &SqlitePool,
	tn_id: TnId,
	ref_: &str,
	data_patch: Option<&serde_json::Value>,
) -> ClResult<u64> {
	let sql = if data_patch.is_some() {
		"UPDATE notifications SET archived_at = COALESCE(archived_at, unixepoch()), \
		 data = json_patch(COALESCE(data, '{}'), ?3) WHERE tn_id = ?1 AND ref = ?2"
	} else {
		"UPDATE notifications SET archived_at = COALESCE(archived_at, unixepoch()) \
		 WHERE tn_id = ?1 AND ref = ?2"
	};
	let mut q = sqlx::query(sql).bind(tn_id.0).bind(ref_);
	if let Some(patch) = data_patch {
		q = q.bind(json_str(patch)?);
	}
	Ok(q.execute(db).await.db()?.rows_affected())
}

pub async fn read_by_ref(db: &SqlitePool, tn_id: TnId, ref_: &str) -> ClResult<u64> {
	let res = sqlx::query(
		"UPDATE notifications SET read_at = unixepoch() \
		 WHERE tn_id = ? AND ref = ? AND read_at IS NULL",
	)
	.bind(tn_id.0)
	.bind(ref_)
	.execute(db)
	.await
	.db()?;
	Ok(res.rows_affected())
}

/// Seen watermark in `reader_state` (`N:inbox`, ref ''); forward-only like every `read_at` there.
pub async fn set_seen(db: &SqlitePool, tn_id: TnId, until: Timestamp) -> ClResult<()> {
	sqlx::query(
		"INSERT INTO reader_state (tn_id, kind, ref, read_at) VALUES (?, 'N:inbox', '', ?) \
		 ON CONFLICT (tn_id, kind, ref) DO UPDATE SET \
		 read_at = max(coalesce(reader_state.read_at, 0), excluded.read_at), \
		 updated_at = unixepoch()",
	)
	.bind(tn_id.0)
	.bind(until.0)
	.execute(db)
	.await
	.db()?;
	Ok(())
}

/// Cross-tenant retention. A read / archived row ages from its latest of `updated_at`, `read_at`
/// and `archived_at` against `read_before`, an unread one from `updated_at` against
/// `unread_before`. Never deletes a row whose `ref` action is at `C`, nor a tenant's max-`seq`
/// row, so `MAX(seq) + 1` never reuses a `seq` a device has already seen.
// The kept max-seq row outlives retention on a quiet tenant; a per-tenant seq counter lifts that.
pub async fn prune(
	db: &SqlitePool,
	read_before: Timestamp,
	unread_before: Timestamp,
) -> ClResult<u64> {
	let res = sqlx::query(sqlx::AssertSqlSafe(format!(
		"DELETE FROM notifications WHERE \
		 ((read_at IS NULL AND archived_at IS NULL AND updated_at < ?2) \
		 OR ((read_at IS NOT NULL OR archived_at IS NOT NULL) \
		 AND MAX(updated_at, COALESCE(read_at, 0), COALESCE(archived_at, 0)) < ?1)) \
		 AND NOT {REF_PENDING} \
		 AND seq < (SELECT MAX(n.seq) FROM notifications n WHERE n.tn_id = notifications.tn_id)"
	)))
	.bind(read_before.0)
	.bind(unread_before.0)
	.execute(db)
	.await
	.db()?;
	Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
	use super::*;
	use sqlx::sqlite;

	async fn test_pool(dir: &std::path::Path) -> SqlitePool {
		let opts = sqlite::SqliteConnectOptions::new()
			.filename(dir.join("meta.db"))
			.create_if_missing(true)
			.journal_mode(sqlite::SqliteJournalMode::Wal);
		let db = sqlite::SqlitePoolOptions::new()
			.max_connections(1)
			.connect_with(opts)
			.await
			.expect("connect test pool");
		crate::schema::init_db(&db).await.expect("init schema");
		db
	}

	fn new(group_key: Option<&str>, ref_: Option<&str>) -> NewNotification {
		NewNotification {
			kind: "action.FSHR".into(),
			ref_: ref_.map(Into::into),
			actor: Some("alice.example".into()),
			for_role: None,
			data: serde_json::json!({}),
			group_key: group_key.map(Into::into),
		}
	}

	#[tokio::test]
	async fn group_upsert_and_prune_keeps_pending() {
		let dir = tempfile::TempDir::new().unwrap();
		let db = test_pool(dir.path()).await;
		let tn = TnId(1);

		// insert, then update the unread row in place (same id, higher seq)
		let (a, inserted) = upsert(&db, tn, &new(Some("g"), None)).await.unwrap();
		assert!(inserted);
		let (b, inserted) = upsert(&db, tn, &new(Some("g"), None)).await.unwrap();
		assert!(!inserted);
		assert_eq!(a.notif_id, b.notif_id);
		assert!(b.seq > a.seq);
		assert_eq!(a.data["count"], 1);
		assert_eq!(b.data["count"], 2);
		assert_eq!(b.data["actors"], serde_json::json!(["alice.example"]));

		// distinct actors: newest first, deduped, capped at 3
		for actor in ["bob.example", "carol.example", "bob.example", "dave.example"] {
			let mut n = new(Some("g"), None);
			n.actor = Some(actor.into());
			upsert(&db, tn, &n).await.unwrap();
		}
		let b = fetch(&db, tn, &b.notif_id).await.unwrap();
		assert_eq!(b.data["count"], 6);
		assert_eq!(
			b.data["actors"],
			serde_json::json!(["dave.example", "bob.example", "carol.example"])
		);

		// once read, the group opens a new row
		update(&db, tn, &b.notif_id, Some(true), None, None).await.unwrap();
		let (c, inserted) = upsert(&db, tn, &new(Some("g"), None)).await.unwrap();
		assert!(inserted);
		assert_ne!(c.notif_id, b.notif_id);

		// a row whose ref action is at 'C' survives prune; a plain old row does not
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, issuer_tag, status) \
			 VALUES (1, 'act-c', 'FSHR', 'alice.example', 'C')",
		)
		.execute(&db)
		.await
		.unwrap();
		let (pending, _) = upsert(&db, tn, &new(None, Some("act-c"))).await.unwrap();
		let (plain, _) = upsert(&db, tn, &new(None, Some("act-gone"))).await.unwrap();
		// a later row, so neither row under test is kept as the tenant's max-seq row
		let (last, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		sqlx::query("UPDATE notifications SET updated_at = 0 WHERE notif_id <> ?")
			.bind(last.notif_id.as_ref())
			.execute(&db)
			.await
			.unwrap();

		prune(&db, Timestamp(1), Timestamp(1)).await.unwrap();
		assert!(fetch(&db, tn, &pending.notif_id).await.is_ok());
		assert!(matches!(fetch(&db, tn, &plain.notif_id).await, Err(Error::NotFound)));
		assert!(fetch(&db, tn, &last.notif_id).await.is_ok());
	}

	#[tokio::test]
	async fn prune_uses_separate_read_and_unread_cutoffs() {
		let dir = tempfile::TempDir::new().unwrap();
		let db = test_pool(dir.path()).await;
		let tn = TnId(1);

		let (unread, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		let (read, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		update(&db, tn, &read.notif_id, Some(true), None, None).await.unwrap();
		let (last, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		// marking read does not touch `updated_at`, but the read time counts too: age both
		sqlx::query(
			"UPDATE notifications SET updated_at = 1500, \
			 read_at = CASE WHEN read_at IS NULL THEN NULL ELSE 1500 END WHERE notif_id <> ?",
		)
		.bind(last.notif_id.as_ref())
		.execute(&db)
		.await
		.unwrap();

		// read rows go before 2000, unread ones only before 1000
		assert_eq!(prune(&db, Timestamp(2000), Timestamp(1000)).await.unwrap(), 1);
		assert!(fetch(&db, tn, &unread.notif_id).await.is_ok());
		assert!(matches!(fetch(&db, tn, &read.notif_id).await, Err(Error::NotFound)));
	}

	#[tokio::test]
	async fn prune_ages_read_rows_from_read_time() {
		let dir = tempfile::TempDir::new().unwrap();
		let db = test_pool(dir.path()).await;
		let tn = TnId(1);
		let now = Timestamp::now().0;

		let (old, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		let (last, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		sqlx::query("UPDATE notifications SET updated_at = ? WHERE notif_id <> ?")
			.bind(now - 60 * 86_400)
			.bind(last.notif_id.as_ref())
			.execute(&db)
			.await
			.unwrap();
		// a 60-day-old unread row, read now, outlives the 30-day read cutoff
		update(&db, tn, &old.notif_id, Some(true), None, None).await.unwrap();
		let read_before = Timestamp(now - 30 * 86_400);
		let unread_before = Timestamp(now - 90 * 86_400);
		assert_eq!(prune(&db, read_before, unread_before).await.unwrap(), 0);
		assert!(fetch(&db, tn, &old.notif_id).await.is_ok());
	}

	#[tokio::test]
	async fn prune_keeps_long_unread_row_read_today() {
		let dir = tempfile::TempDir::new().unwrap();
		let db = test_pool(dir.path()).await;
		let tn = TnId(1);
		let now = Timestamp::now().0;

		let (old, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		let (last, _) = upsert(&db, tn, &new(None, None)).await.unwrap();
		sqlx::query("UPDATE notifications SET updated_at = ? WHERE notif_id <> ?")
			.bind(now - 95 * 86_400)
			.bind(last.notif_id.as_ref())
			.execute(&db)
			.await
			.unwrap();
		// past the 90-day unread cutoff, but read now: the read cutoff applies, from the read time
		update(&db, tn, &old.notif_id, Some(true), None, None).await.unwrap();
		let read_before = Timestamp(now - 30 * 86_400);
		let unread_before = Timestamp(now - 90 * 86_400);
		assert_eq!(prune(&db, read_before, unread_before).await.unwrap(), 0);
		assert!(fetch(&db, tn, &old.notif_id).await.is_ok());
	}

	#[tokio::test]
	async fn group_upsert_clears_push() {
		let dir = tempfile::TempDir::new().unwrap();
		let db = test_pool(dir.path()).await;
		let tn = TnId(1);

		let (a, _) = upsert(&db, tn, &new(Some("g"), None)).await.unwrap();
		set_push(&db, tn, &a.notif_id, &serde_json::json!({"title": "T"}))
			.await
			.unwrap();
		assert!(fetch(&db, tn, &a.notif_id).await.unwrap().push.is_some());
		let (b, inserted) = upsert(&db, tn, &new(Some("g"), None)).await.unwrap();
		assert!(!inserted);
		assert!(b.push.is_none());
	}
}

// vim: ts=4
