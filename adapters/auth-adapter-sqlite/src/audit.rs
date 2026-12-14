// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Audit trail store (append, list, purge). No update or delete-by-id path exists.

use sqlx::{Row, SqlitePool};

use crate::utils::Db;
use cloudillo_types::{
	auth_adapter::{AuditCategory, AuditEvent, AuditEventRow, AuditQuery},
	prelude::*,
	types::ApiTime,
};

pub(crate) async fn append_audit_event(db: &SqlitePool, ev: &AuditEvent) -> ClResult<()> {
	sqlx::query(
		"INSERT INTO audit_event (ts, tn_id, actor, event, category, ip, outcome, details)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
	)
	.bind(ev.ts.0)
	.bind(ev.tn_id.map(|t| t.0))
	.bind(ev.actor.as_deref())
	.bind(&*ev.event)
	.bind(ev.category.as_str())
	.bind(ev.ip.as_deref())
	.bind(&*ev.outcome)
	.bind(ev.details.as_ref().map(serde_json::Value::to_string))
	.execute(db)
	.await
	.db()?;
	Ok(())
}

pub(crate) async fn list_audit_events(
	db: &SqlitePool,
	q: &AuditQuery,
) -> ClResult<Vec<AuditEventRow>> {
	let mut query = sqlx::QueryBuilder::new(
		"SELECT id, ts, tn_id, actor, event, category, ip, outcome, details \
		FROM audit_event WHERE 1=1",
	);
	if let Some(tn_id) = q.tn_id {
		query.push(" AND tn_id = ").push_bind(tn_id.0);
	}
	if let Some(from) = q.from {
		query.push(" AND ts >= ").push_bind(from.0);
	}
	if let Some(to) = q.to {
		query.push(" AND ts <= ").push_bind(to.0);
	}
	if let Some(category) = q.category {
		query.push(" AND category = ").push_bind(category.as_str());
	}
	if let Some(prefix) = q.event_prefix.as_deref() {
		// Plain prefix compare: no LIKE, so `_` and `%` in event names need no escaping
		let len = i64::try_from(prefix.chars().count()).unwrap_or(i64::MAX);
		query
			.push(" AND substr(event, 1, ")
			.push_bind(len)
			.push(") = ")
			.push_bind(prefix.to_owned());
	}
	if let Some(actor) = q.actor.as_deref() {
		query.push(" AND actor = ").push_bind(actor.to_owned());
	}
	if let Some(outcome) = q.outcome.as_deref() {
		query.push(" AND outcome = ").push_bind(outcome.to_owned());
	}
	if let Some(key_id) = q.key_id {
		query.push(" AND json_extract(details, '$.keyId') = ").push_bind(key_id);
	}
	if let Some(cursor) = q.cursor {
		query.push(" AND id < ").push_bind(cursor);
	}
	query.push(" ORDER BY id DESC");
	if let Some(limit) = q.limit {
		query.push(" LIMIT ").push_bind(limit);
	}

	let rows = query.build().fetch_all(db).await.db()?;
	rows.iter()
		.map(|row| -> Result<AuditEventRow, sqlx::Error> {
			let category: String = row.try_get("category")?;
			let details: Option<String> = row.try_get("details")?;
			Ok(AuditEventRow {
				id: row.try_get("id")?,
				event: AuditEvent {
					ts: ApiTime(row.try_get("ts")?),
					tn_id: row.try_get::<Option<u32>, _>("tn_id")?.map(TnId),
					actor: row.try_get::<Option<String>, _>("actor")?.map(Into::into),
					event: row.try_get::<String, _>("event")?.into(),
					// Only `record` writes this column, always from the enum
					category: AuditCategory::parse(&category).unwrap_or(AuditCategory::Admin),
					ip: row.try_get::<Option<String>, _>("ip")?.map(Into::into),
					outcome: row.try_get::<String, _>("outcome")?.into(),
					details: details.and_then(|d| serde_json::from_str(&d).ok()),
				},
			})
		})
		.collect::<Result<Vec<_>, _>>()
		.db()
}

pub(crate) async fn list_login_ips(
	db: &SqlitePool,
	tn_id: TnId,
	from: Timestamp,
) -> ClResult<Vec<Box<str>>> {
	// 5000 distinct IPs cap; past it a familiar network may alert. Group by network prefix
	// in SQL if a tenant ever gets there.
	let ips: Vec<String> = sqlx::query_scalar(
		"SELECT DISTINCT ip FROM audit_event WHERE tn_id = ?1 AND outcome = 'success' \
		AND event = 'auth.login' AND ip IS NOT NULL \
		AND ts >= max(?2, coalesce((SELECT max(ts) FROM audit_event WHERE tn_id = ?1 \
			AND outcome = 'success' AND (event IN ('auth.password.change', 'auth.mfa.enroll', \
			'auth.mfa.disable', 'auth.passkey.add', 'auth.passkey.remove') \
			OR (event = 'auth.login' AND json_extract(details, '$.method') = 'link'))), 0)) \
		LIMIT 5000",
	)
	.bind(tn_id.0)
	.bind(from.0)
	.fetch_all(db)
	.await
	.db()?;
	Ok(ips.into_iter().map(Into::into).collect())
}

pub(crate) async fn purge_audit_events(db: &SqlitePool, before: Timestamp) -> ClResult<u64> {
	let res = sqlx::query("DELETE FROM audit_event WHERE ts < ?")
		.bind(before.0)
		.execute(db)
		.await
		.db()?;
	Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
	use std::sync::Arc;

	use cloudillo_types::{auth_adapter::AuthAdapter, worker::WorkerPool};

	use super::*;
	use crate::AuthAdapterSqlite;

	#[tokio::test]
	async fn append_list_purge() {
		let tmp = tempfile::TempDir::new().unwrap();
		let adapter = AuthAdapterSqlite::new(Arc::new(WorkerPool::new(1, 1, 1)), tmp.path())
			.await
			.unwrap();

		let old = AuditEvent {
			ts: ApiTime(1000),
			tn_id: Some(TnId(1)),
			actor: Some("alice.test".into()),
			details: Some(serde_json::json!({ "method": "password" })),
			..AuditEvent::new(AuditCategory::Auth, "auth.login", "fail")
		};
		let new = AuditEvent {
			ts: ApiTime(2000),
			tn_id: Some(TnId(1)),
			ip: Some("127.0.0.1".into()),
			..AuditEvent::new(AuditCategory::Sharing, "sharing.share.create", "success")
		};
		let global = AuditEvent {
			ts: ApiTime(3000),
			..AuditEvent::new(AuditCategory::Admin, "admin.settings.change", "success")
		};
		for ev in [&old, &new, &global] {
			adapter.append_audit_event(ev).await.unwrap();
		}

		// All rows, newest first
		let all = adapter.list_audit_events(&AuditQuery::default()).await.unwrap();
		assert_eq!(all.len(), 3);
		assert_eq!(&*all[0].event.event, "admin.settings.change");
		assert!(all[0].event.tn_id.is_none());

		// Tenant filter excludes the server-wide row; round-trip of every field
		let own = adapter
			.list_audit_events(&AuditQuery { tn_id: Some(TnId(1)), ..Default::default() })
			.await
			.unwrap();
		assert_eq!(own.len(), 2);
		let login = &own[1].event;
		assert_eq!(login.ts.0, 1000);
		assert_eq!(login.actor.as_deref(), Some("alice.test"));
		assert_eq!(login.category, AuditCategory::Auth);
		assert_eq!(&*login.outcome, "fail");
		assert_eq!(login.details, Some(serde_json::json!({ "method": "password" })));
		assert_eq!(own[0].event.ip.as_deref(), Some("127.0.0.1"));

		// Prefix, category, range, cursor + limit
		let q = AuditQuery { event_prefix: Some("auth.".into()), ..Default::default() };
		assert_eq!(adapter.list_audit_events(&q).await.unwrap().len(), 1);
		let q = AuditQuery { category: Some(AuditCategory::Sharing), ..Default::default() };
		assert_eq!(adapter.list_audit_events(&q).await.unwrap().len(), 1);
		let q = AuditQuery {
			from: Some(Timestamp(2000)),
			to: Some(Timestamp(3000)),
			..Default::default()
		};
		assert_eq!(adapter.list_audit_events(&q).await.unwrap().len(), 2);
		let q = AuditQuery { cursor: Some(all[0].id), limit: Some(1), ..Default::default() };
		let page = adapter.list_audit_events(&q).await.unwrap();
		assert_eq!(page.len(), 1);
		assert_eq!(page[0].id, all[1].id);

		// Purge strictly before the cutoff
		assert_eq!(adapter.purge_audit_events(Timestamp(2000)).await.unwrap(), 1);
		assert_eq!(adapter.list_audit_events(&AuditQuery::default()).await.unwrap().len(), 2);
	}

	#[tokio::test]
	async fn login_ips_reset_at_credential_change() {
		let tmp = tempfile::TempDir::new().unwrap();
		let adapter = AuthAdapterSqlite::new(Arc::new(WorkerPool::new(1, 1, 1)), tmp.path())
			.await
			.unwrap();
		let ev = |ts, event, ip: &str, method: &str| AuditEvent {
			ts: ApiTime(ts),
			tn_id: Some(TnId(1)),
			ip: Some(ip.into()),
			details: Some(serde_json::json!({ "method": method })),
			..AuditEvent::new(AuditCategory::Auth, event, "success")
		};
		let ips = || async { adapter.list_login_ips(TnId(1), Timestamp(0)).await.unwrap() };

		adapter
			.append_audit_event(&ev(10, "auth.login", "10.0.0.1", "password"))
			.await
			.unwrap();
		adapter
			.append_audit_event(&ev(20, "auth.password.change", "10.0.0.1", ""))
			.await
			.unwrap();
		adapter
			.append_audit_event(&ev(30, "auth.login", "10.0.0.2", "password"))
			.await
			.unwrap();
		assert_eq!(ips().await, vec![Box::<str>::from("10.0.0.2")]);

		// A reset-link login resets too, and is itself in the new window
		adapter
			.append_audit_event(&ev(40, "auth.login", "10.0.0.3", "link"))
			.await
			.unwrap();
		assert_eq!(ips().await, vec![Box::<str>::from("10.0.0.3")]);

		// A failed credential event does not reset
		let failed =
			AuditEvent { outcome: "fail".into(), ..ev(50, "auth.mfa.disable", "10.0.0.3", "") };
		adapter.append_audit_event(&failed).await.unwrap();
		adapter
			.append_audit_event(&ev(60, "auth.login", "10.0.0.4", "password"))
			.await
			.unwrap();
		let mut got = ips().await;
		got.sort();
		assert_eq!(got, vec![Box::<str>::from("10.0.0.3"), "10.0.0.4".into()]);
	}
}

// vim: ts=4
