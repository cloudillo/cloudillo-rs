// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Push subscription database operations

use crate::utils::Db;
use cloudillo_types::{
	meta_adapter::{PushSubscription, PushSubscriptionData},
	prelude::*,
	types::ApiTime,
};
use sqlx::{Row, SqlitePool};

/// List all push subscriptions for a tenant
pub async fn list(db: &SqlitePool, tn_id: TnId) -> ClResult<Vec<PushSubscription>> {
	let rows = sqlx::query(
		"SELECT subs_id, subscription, created_at
		 FROM subscriptions
		 WHERE tn_id = ?",
	)
	.bind(tn_id.0)
	.fetch_all(db)
	.await
	.db()?;

	let mut subscriptions = Vec::with_capacity(rows.len());
	for row in rows {
		let subscription_json: String = row.try_get("subscription").db()?;
		let subscription_data: PushSubscriptionData = serde_json::from_str(&subscription_json)
			.map_err(|e| Error::Internal(format!("Invalid subscription JSON: {}", e)))?;

		subscriptions.push(PushSubscription {
			id: u64::try_from(row.try_get::<i64, _>("subs_id").db()?).unwrap_or_default(),
			subscription: subscription_data,
			created_at: ApiTime(row.try_get::<i64, _>("created_at").db()?),
		});
	}

	Ok(subscriptions)
}

/// Create a new push subscription
pub async fn create(
	db: &SqlitePool,
	tn_id: TnId,
	subscription: &PushSubscriptionData,
) -> ClResult<u64> {
	let subscription_json = serde_json::to_string(subscription)
		.map_err(|e| Error::Internal(format!("Failed to serialize subscription: {}", e)))?;

	let result = sqlx::query(
		"INSERT INTO subscriptions (tn_id, subscription)
		 VALUES (?, ?)",
	)
	.bind(tn_id.0)
	.bind(&subscription_json)
	.execute(db)
	.await
	.db()?;

	Ok(u64::try_from(result.last_insert_rowid()).unwrap_or_default())
}

/// Delete a push subscription by ID
pub async fn delete(db: &SqlitePool, tn_id: TnId, subscription_id: u64) -> ClResult<()> {
	sqlx::query("DELETE FROM subscriptions WHERE tn_id = ? AND subs_id = ?")
		.bind(tn_id.0)
		.bind(subscription_id.cast_signed())
		.execute(db)
		.await
		.db()?;

	Ok(())
}

#[cfg(test)]
mod tests {
	use sqlx::sqlite::SqlitePoolOptions;

	// v78 rewrites a legacy TEXT created_at to its epoch, so `list` decodes it.
	#[tokio::test]
	async fn text_created_at() {
		let db = SqlitePoolOptions::new()
			.max_connections(1)
			.connect("sqlite::memory:")
			.await
			.expect("connect");
		crate::schema::init_db(&db).await.expect("init");
		for created_at in ["2025-11-03 12:00:00", "1762171200", "nope"] {
			sqlx::query(
				"INSERT INTO subscriptions (tn_id, subscription, created_at) VALUES (1, ?, ?)",
			)
			.bind(r#"{"endpoint":"https://push.example/x","keys":{"p256dh":"a","auth":"b"}}"#)
			.bind(created_at)
			.execute(&db)
			.await
			.expect("insert");
		}

		sqlx::query("UPDATE vars SET value = '77' WHERE key = 'db_version'")
			.execute(&db)
			.await
			.expect("rewind");
		crate::schema::init_db(&db).await.expect("migrate");

		let rows: Vec<(i64, String)> = sqlx::query_as(
			"SELECT created_at, typeof(created_at) FROM subscriptions ORDER BY subs_id",
		)
		.fetch_all(&db)
		.await
		.expect("read");
		let now = super::Timestamp::now().0;
		assert_eq!(rows.len(), 3);
		assert_eq!(rows[0].0, 1_762_171_200);
		assert_eq!(rows[1].0, 1_762_171_200);
		assert!((now - rows[2].0).abs() < 5, "garbage -> now, got {}", rows[2].0);
		assert!(rows.iter().all(|(_, ty)| ty == "integer"));
		assert_eq!(super::list(&db, super::TnId(1)).await.expect("list").len(), 3);
	}
}

// vim: ts=4
