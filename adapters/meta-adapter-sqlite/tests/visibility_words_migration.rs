// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! v67: post visibility settings and profile section markers move from P/F/C to words.
//! v68: the dropped second-degree rung ('2') becomes Followers ('F').
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use cloudillo_meta_adapter_sqlite::MetaAdapterSqlite;
use cloudillo_types::worker::WorkerPool;
use sqlx::sqlite::SqlitePoolOptions;
use std::sync::Arc;
use tempfile::TempDir;

async fn open(dir: &TempDir) {
	let worker = Arc::new(WorkerPool::new(1, 1, 1));
	drop(MetaAdapterSqlite::new(worker, dir.path()).await.expect("open meta.db"));
}

#[tokio::test]
async fn v67_rewrites_visibility_letters_to_words() {
	let dir = TempDir::new().expect("temp dir");
	open(&dir).await;
	let db_url = format!("sqlite://{}/meta.db", dir.path().display());

	// Seed letter-era rows and roll the version back to 66.
	{
		let pool = SqlitePoolOptions::new().connect(&db_url).await.unwrap();
		for q in [
			r#"INSERT INTO settings (tn_id, name, value) VALUES
				(1, 'profile.default_visibility', '"C"'),
				(1, 'profile.visibility_cap', '"F"'),
				(2, 'profile.default_visibility', '"P"'),
				(1, 'profile.other', '"F"')"#,
			r#"INSERT INTO tenants (tn_id, id_tag, type, name, x) VALUES
				(1, 'a.test', 'P', 'A',
				 '{"bio":"F","bio.vis":"F","work.vis":"C","web.vis":"P","x.vis":"moderator","sections":"bio,work","flag":true}'),
				(2, 'b.test', 'P', 'B', 'not json')"#,
			"UPDATE vars SET value = '66' WHERE key = 'db_version'",
		] {
			sqlx::query(q).execute(&pool).await.unwrap();
		}
		pool.close().await;
	}

	open(&dir).await;

	let pool = SqlitePoolOptions::new().connect(&db_url).await.unwrap();
	let settings: Vec<(i64, String, String)> =
		sqlx::query_as("SELECT tn_id, name, value FROM settings ORDER BY tn_id, name")
			.fetch_all(&pool)
			.await
			.unwrap();
	let got = |tn: i64, name: &str| {
		settings
			.iter()
			.find(|(t, n, _)| *t == tn && n == name)
			.map(|(_, _, v)| v.as_str())
	};
	assert_eq!(got(1, "profile.default_visibility"), Some(r#""connected""#));
	assert_eq!(got(1, "profile.visibility_cap"), Some(r#""followers""#));
	assert_eq!(got(2, "profile.default_visibility"), Some(r#""public""#));
	assert_eq!(got(1, "profile.other"), Some(r#""F""#), "unrelated setting untouched");

	let x: String = sqlx::query_scalar("SELECT x FROM tenants WHERE tn_id = 1")
		.fetch_one(&pool)
		.await
		.unwrap();
	let x: serde_json::Value = serde_json::from_str(&x).unwrap();
	assert_eq!(
		x,
		serde_json::json!({
			"bio": "F",
			"bio.vis": "followers",
			"work.vis": "connected",
			"web.vis": "public",
			"x.vis": "moderator",
			"sections": "bio,work",
			"flag": true,
		})
	);

	let bad: String = sqlx::query_scalar("SELECT x FROM tenants WHERE tn_id = 2")
		.fetch_one(&pool)
		.await
		.unwrap();
	assert_eq!(bad, "not json", "invalid JSON row untouched");
}

#[tokio::test]
async fn v68_maps_second_degree_to_followers() {
	let dir = TempDir::new().expect("temp dir");
	open(&dir).await;
	let db_url = format!("sqlite://{}/meta.db", dir.path().display());

	{
		let pool = SqlitePoolOptions::new().connect(&db_url).await.unwrap();
		for q in [
			"INSERT INTO actions (tn_id, type, issuer_tag, visibility) VALUES
				(1, 'POST', 'a.test', '2'), (1, 'POST', 'a.test', 'C')",
			"INSERT INTO entries (e_id, tn_id, entry_id, visibility) VALUES
				(1, 1, 'e1', '2'), (2, 1, 'e2', 'P')",
			"INSERT INTO channels (tn_id, name, visibility) VALUES (1, 'a', '2'), (1, 'b', 'V')",
			"UPDATE vars SET value = '67' WHERE key = 'db_version'",
		] {
			sqlx::query(q).execute(&pool).await.unwrap();
		}
		pool.close().await;
	}

	open(&dir).await;

	let pool = SqlitePoolOptions::new().connect(&db_url).await.unwrap();
	for (q, rest) in [
		("SELECT visibility FROM actions ORDER BY a_id", "C"),
		("SELECT visibility FROM entries ORDER BY e_id", "P"),
		("SELECT visibility FROM channels ORDER BY name", "V"),
	] {
		let vis: Vec<String> = sqlx::query_scalar(q).fetch_all(&pool).await.unwrap();
		assert_eq!(vis, ["F", rest], "{q}");
	}
}
