// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Meta adapter query and filter tests
//!
//! Tests querying and filtering metadata
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

mod common;

use cloudillo_meta_adapter_sqlite::MetaAdapterSqlite;
use cloudillo_types::meta_adapter::{
	Action, CreateFile, FileStatus, ListActionOptions, ListFileOptions, ListTaskOptions,
	MANAGED_PARENT_ID, MetaAdapter, ProfileBadgeRow, ProfileConnectionStatus, ProfileStatus,
	ProfileTrust, ProfileType, TRASH_PARENT_ID, UpdateFileOptions, UpsertProfileFields,
};
use cloudillo_types::types::{Patch, Timestamp, TnId};
use cloudillo_types::worker::WorkerPool;
use std::sync::Arc;
use tempfile::TempDir;

async fn create_test_adapter() -> (MetaAdapterSqlite, TempDir) {
	let temp_dir = TempDir::new().expect("Failed to create temp directory");

	// Create a simple worker pool for the adapter
	let worker_pool = Arc::new(WorkerPool::new(1, 1, 1));

	let adapter = common::new_adapter(worker_pool, temp_dir.path()).await;

	(adapter, temp_dir)
}

#[tokio::test]
async fn test_list_actions_basic() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create test tenant
	adapter.create_tenant(tn_id, "test_user").await.ok();

	// List actions with default options
	let opts = ListActionOptions::default();
	let result = adapter.list_actions(tn_id, &opts).await;

	// Should execute successfully
	assert!(result.is_ok(), "Should list actions");

	if let Ok(actions) = result {
		// Initially should be empty or have minimal actions
		let _ = actions; // Just verify we got a result
	}
}

#[tokio::test]
async fn test_list_actions_with_issuer_filter() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create test tenant
	adapter.create_tenant(tn_id, "test_user").await.ok();

	// List actions filtered by issuer
	let opts = ListActionOptions { issuer: Some("alice".into()), ..Default::default() };

	let result = adapter.list_actions(tn_id, &opts).await;

	assert!(result.is_ok(), "Should list actions with issuer filter");
}

#[tokio::test]
async fn test_list_actions_exclude_own_issuer() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create test tenant
	adapter.create_tenant(tn_id, "test_user").await.ok();

	// excludeOwnIssuer drops rows whose issuer == the viewer (authenticated request).
	let opts = ListActionOptions {
		exclude_own_issuer: Some(true),
		viewer_id_tag: Some("test_user".into()),
		..Default::default()
	};

	let result = adapter.list_actions(tn_id, &opts).await;

	assert!(result.is_ok(), "Should list actions excluding own issuer");
}

#[tokio::test]
async fn test_list_actions_with_type_filter() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create test tenant
	adapter.create_tenant(tn_id, "test_user").await.ok();

	// List actions filtered by type
	let opts = ListActionOptions { typ: Some(vec!["POST".into()]), ..Default::default() };

	let result = adapter.list_actions(tn_id, &opts).await;

	assert!(result.is_ok(), "Should list actions with type filter");
}

// Helpers for the not_parent_id filter tests: create a folder and a plain file
// under a parent. Both use the same tenant; we don't care about visibility
// since these tests run without `visible_levels` set (owner-level access).
async fn make_folder(
	adapter: &MetaAdapterSqlite,
	tn_id: TnId,
	file_id: &str,
	name: &str,
	parent: Option<&str>,
) {
	let opts = CreateFile {
		file_id: Some(file_id.into()),
		parent_id: parent.map(Into::into),
		content_type: "application/x-folder".into(),
		file_name: name.into(),
		file_tp: Some("FLDR".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	adapter.create_file(tn_id, opts).await.expect("create folder");
}

async fn make_file(
	adapter: &MetaAdapterSqlite,
	tn_id: TnId,
	file_id: &str,
	name: &str,
	parent: Option<&str>,
) {
	let opts = CreateFile {
		file_id: Some(file_id.into()),
		parent_id: parent.map(Into::into),
		content_type: "text/plain".into(),
		file_name: name.into(),
		file_tp: Some("BLOB".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	adapter.create_file(tn_id, opts).await.expect("create file");
}

#[tokio::test]
async fn include_tree_children_returns_document_tree_members() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_file(&adapter, tn_id, "f_root", "tree.txt", None).await;
	adapter
		.create_file(
			tn_id,
			CreateFile {
				file_id: Some("f_child".into()),
				root_id: Some("f_root".into()),
				content_type: "text/plain".into(),
				file_name: "tree.txt".into(),
				file_tp: Some("BLOB".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.expect("create tree child");

	// The default listing is a file browser's: containers, not their parts.
	let opts = ListFileOptions { file_name: Some("tree".into()), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	assert_eq!(result.len(), 1, "tree children must stay hidden by default");
	assert_eq!(result[0].index_id(), "f_root");

	// The maintenance sweeps set the flag, and must see every document.
	let opts = ListFileOptions {
		file_name: Some("tree".into()),
		include_tree_children: true,
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<&str> =
		result.iter().map(cloudillo_types::meta_adapter::FileView::index_id).collect();
	assert_eq!(ids.len(), 2, "got {ids:?}");
	assert!(ids.contains(&"f_child"), "the sweep must reach documents inside a tree: {ids:?}");
}

#[tokio::test]
async fn test_list_files_not_parent_id_excludes_in_folder() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_a", "FolderA", None).await;
	make_file(&adapter, tn_id, "f_in", "needle.txt", Some("fld_a")).await;
	make_file(&adapter, tn_id, "f_out", "needle.txt", None).await;

	// Without not_parent_id: both rows visible
	let opts = ListFileOptions { file_name: Some("needle".into()), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(names.iter().any(|n| n == "f_in"), "in-folder file should be present");
	assert!(names.iter().any(|n| n == "f_out"), "out-of-folder file should be present");

	// With not_parent_id = fld_a: only the out-of-folder match remains
	let opts = ListFileOptions {
		file_name: Some("needle".into()),
		not_parent_id: Some("fld_a".into()),
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(!names.iter().any(|n| n == "f_in"), "in-folder file must be excluded");
	assert!(names.iter().any(|n| n == "f_out"), "out-of-folder file should remain");
}

#[tokio::test]
async fn test_list_files_not_parent_id_nonexistent_passes_all() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_b", "FolderB", None).await;
	make_file(&adapter, tn_id, "f_b1", "doc.txt", Some("fld_b")).await;
	make_file(&adapter, tn_id, "f_b2", "doc.txt", None).await;

	let opts = ListFileOptions {
		file_name: Some("doc".into()),
		not_parent_id: Some("does_not_exist".into()),
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(names.iter().any(|n| n == "f_b1"));
	assert!(names.iter().any(|n| n == "f_b2"));
}

// A cursor whose row is gone pages on from its sort value (never restarts at page 1).
#[tokio::test]
async fn test_list_files_stale_cursor_pages_forward() {
	use cloudillo_types::types::{CursorData, Timestamp};
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	make_file(&adapter, tn_id, "f_c", "c.txt", None).await;

	let page = async |v: i64| {
		let cursor = CursorData::new("created", v.into(), "nonexistent").encode();
		let opts = ListFileOptions { cursor: Some(cursor), ..Default::default() };
		let files = adapter.list_files(tn_id, &opts).await.expect("stale cursor pages on");
		files.iter().map(|f| f.index_id().to_string()).collect::<Vec<_>>()
	};
	assert_eq!(page(Timestamp::now().0 + 1_000).await, ["f_c"], "older row is listed");
	assert!(page(1_000).await.is_empty(), "no restart at page 1");
}

#[tokio::test]
async fn test_list_files_sort_modified_pages_by_coalesced_time() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	// f_tie shares f_mid's created_at, so e_id breaks the tie
	let files = [("f_old", 1_000), ("f_mid", 2_000), ("f_new", 3_000), ("f_tie", 2_000)];
	for (id, created) in files {
		let opts = CreateFile {
			file_id: Some(id.into()),
			content_type: "text/plain".into(),
			file_name: format!("{id}.txt").into(),
			file_tp: Some("BLOB".into()),
			status: Some(FileStatus::Active),
			created_at: Some(Timestamp(created)),
			..Default::default()
		};
		adapter.create_file(tn_id, opts).await.expect("create file");
	}
	// Editing the oldest file moves it to the top; the others fall back to created_at.
	adapter
		.record_file_modification(tn_id, "test_user", "f_old")
		.await
		.expect("modify");

	// Limit 1 makes every NULL/non-NULL and tie boundary a page boundary.
	let pages = async |dir: &str| {
		let mut ids = Vec::new();
		let mut cursor = None;
		loop {
			let opts = ListFileOptions {
				sort: Some("modified".into()),
				sort_dir: Some(dir.into()),
				user_id_tag: Some("test_user".into()),
				limit: Some(1),
				cursor: cursor.take(),
				..Default::default()
			};
			let page = adapter.list_files(tn_id, &opts).await.expect("list ok");
			let Some(last) = page.last() else { break };
			cursor = Some(last.list_cursor("modified", false).encode());
			ids.extend(page.iter().map(|f| f.index_id().to_string()));
			assert!(ids.len() <= 4, "paging must not repeat rows: {ids:?}");
		}
		ids
	};
	assert_eq!(pages("desc").await, ["f_old", "f_new", "f_tie", "f_mid"]);
	assert_eq!(pages("asc").await, ["f_mid", "f_tie", "f_new", "f_old"]);
}

#[tokio::test]
async fn test_list_files_sort_recent_pages_by_coalesced_time() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	// f_tie shares f_mid's created_at, so e_id breaks the tie
	let files = [("f_old", 1_000), ("f_mid", 2_000), ("f_new", 3_000), ("f_tie", 2_000)];
	for (id, created) in files {
		let opts = CreateFile {
			file_id: Some(id.into()),
			content_type: "text/plain".into(),
			file_name: format!("{id}.txt").into(),
			file_tp: Some("BLOB".into()),
			status: Some(FileStatus::Active),
			created_at: Some(Timestamp(created)),
			..Default::default()
		};
		adapter.create_file(tn_id, opts).await.expect("create file");
	}
	// Opening the oldest file moves it to the top; the others fall back to created_at.
	adapter.record_file_access(tn_id, "test_user", "f_old").await.expect("access");

	// Limit 1 makes every NULL/non-NULL and tie boundary a page boundary.
	let pages = async |dir: &str| {
		let mut ids = Vec::new();
		let mut cursor = None;
		loop {
			let opts = ListFileOptions {
				sort: Some("recent".into()),
				sort_dir: Some(dir.into()),
				user_id_tag: Some("test_user".into()),
				limit: Some(1),
				cursor: cursor.take(),
				..Default::default()
			};
			let page = adapter.list_files(tn_id, &opts).await.expect("list ok");
			let Some(last) = page.last() else { break };
			cursor = Some(last.list_cursor("recent", false).encode());
			ids.extend(page.iter().map(|f| f.index_id().to_string()));
			assert!(ids.len() <= 4, "paging must not repeat rows: {ids:?}");
		}
		ids
	};
	assert_eq!(pages("desc").await, ["f_old", "f_new", "f_tie", "f_mid"]);
	assert_eq!(pages("asc").await, ["f_mid", "f_tie", "f_new", "f_old"]);
}

#[tokio::test]
async fn test_list_files_by_id_includes_managed() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_file(&adapter, tn_id, "f_mgd", "avatar.png", Some("__managed__")).await;

	// By-id lookup without parent_id must return the managed file.
	let opts = ListFileOptions { file_id: Some(vec!["f_mgd".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(names.iter().any(|n| n == "f_mgd"), "by-id lookup should return managed file");

	// A plain browse must NOT return the managed file.
	let opts = ListFileOptions { file_name: Some("avatar".into()), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(!names.iter().any(|n| n == "f_mgd"), "browse must exclude managed file");
}

#[tokio::test]
async fn test_list_files_by_id_includes_trash() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_file(&adapter, tn_id, "f_trash", "deleted.txt", Some("__trash__")).await;

	// By-id lookup without parent_id must return the trashed file.
	let opts = ListFileOptions { file_id: Some(vec!["f_trash".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(names.iter().any(|n| n == "f_trash"), "by-id lookup should return trashed file");

	// A plain browse must NOT return the trashed file.
	let opts = ListFileOptions { file_name: Some("deleted".into()), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let names: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(!names.iter().any(|n| n == "f_trash"), "browse must exclude trashed file");
}

#[tokio::test]
async fn test_list_tasks() {
	let (adapter, _temp) = create_test_adapter().await;

	// List tasks with default options
	let opts = ListTaskOptions::default();

	let result = adapter.list_tasks(opts).await;

	// Should execute successfully
	assert!(result.is_ok(), "Should list tasks");

	if let Ok(tasks) = result {
		// May be empty initially
		let _ = tasks; // Just verify we got a result
	}
}

#[tokio::test]
async fn test_list_stale_profiles_includes_suspended() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	// Both rows are stale: `synced` is left `Undefined`, so `synced_at` stays
	// NULL, which qualifies as stale and within the give-up window. Only
	// relationship rows are polled, so both are followed.
	let active = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Person),
		following: Patch::Value(true),
		..Default::default()
	};
	adapter.upsert_profile(tn_id, "alice", &active).await.expect("upsert active");

	let suspended = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Person),
		status: Patch::Value(ProfileStatus::Suspended),
		following: Patch::Value(true),
		..Default::default()
	};
	adapter
		.upsert_profile(tn_id, "bob", &suspended)
		.await
		.expect("upsert suspended");

	let stale = adapter
		.list_stale_profiles(0, 7 * 86400, 100)
		.await
		.expect("list stale profiles");
	let id_tags: Vec<String> = stale.iter().map(|(_, id_tag, _)| id_tag.to_string()).collect();

	assert!(id_tags.iter().any(|t| t == "alice"), "active stale profile must be returned");
	// Retrying is how an unreachable (Suspended) profile recovers
	assert!(id_tags.iter().any(|t| t == "bob"), "suspended stale profile must be returned");
}

#[tokio::test]
async fn test_list_stale_profiles_orders_suspended_last() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	let active = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Person),
		following: Patch::Value(true),
		..Default::default()
	};
	for id_tag in ["alice", "carol"] {
		adapter.upsert_profile(tn_id, id_tag, &active).await.expect("upsert active");
	}
	let suspended = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Person),
		status: Patch::Value(ProfileStatus::Suspended),
		following: Patch::Value(true),
		..Default::default()
	};
	adapter
		.upsert_profile(tn_id, "bob", &suspended)
		.await
		.expect("upsert suspended");

	let ids = |rows: Vec<(TnId, Box<str>, Option<Box<str>>)>| -> Vec<String> {
		rows.iter().map(|(_, id_tag, _)| id_tag.to_string()).collect()
	};
	// The tenant's own row has no relationship, so only alice and carol precede bob.
	let all = ids(adapter.list_stale_profiles(0, 7 * 86400, 100).await.expect("list all"));
	let n_active = u32::try_from(all.iter().filter(|t| *t != "bob").count()).unwrap();
	assert_eq!(n_active, 2, "both active rows are stale, the own row is not polled");

	let first = ids(adapter.list_stale_profiles(0, 7 * 86400, n_active).await.expect("list"));
	assert!(!first.iter().any(|t| t == "bob"), "S row is ordered after every active row");
	let more = ids(adapter.list_stale_profiles(0, 7 * 86400, n_active + 1).await.expect("list"));
	assert!(more.iter().any(|t| t == "bob"), "S row still fits the next slot");
}

/// A raw connection to the same `meta.db`, so a test can age `created_at`, which
/// the adapter's own surface always sets to now.
async fn raw_pool(dir: &TempDir) -> sqlx::SqlitePool {
	sqlx::SqlitePool::connect(&format!("sqlite://{}", dir.path().join("meta.db").display()))
		.await
		.expect("raw pool")
}

/// Push every `created_at` of the tenant's profile rows `days` into the past.
async fn age_profiles(raw: &sqlx::SqlitePool, tn_id: TnId, days: i64) {
	sqlx::query("UPDATE profiles SET created_at = unixepoch() - ? WHERE tn_id = ?")
		.bind(days * 86400)
		.bind(tn_id.0)
		.execute(raw)
		.await
		.expect("age profiles");
}

async fn profile_ids(raw: &sqlx::SqlitePool, tn_id: TnId) -> Vec<String> {
	sqlx::query_scalar("SELECT id_tag FROM profiles WHERE tn_id = ? ORDER BY id_tag")
		.bind(tn_id.0)
		.fetch_all(raw)
		.await
		.expect("list profile ids")
}

fn person(f: UpsertProfileFields) -> UpsertProfileFields {
	UpsertProfileFields { typ: Patch::Value(ProfileType::Person), ..f }
}

#[tokio::test]
async fn test_list_stale_profiles_polls_relationships_only() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	let rows = [
		("stranger", person(UpsertProfileFields::default())),
		("fan", person(UpsertProfileFields { follower: Patch::Value(true), ..Default::default() })),
		(
			"friend",
			person(UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				..Default::default()
			}),
		),
		(
			"pending",
			person(UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::RequestPending),
				..Default::default()
			}),
		),
		(
			"trusted",
			person(UpsertProfileFields {
				trust: Patch::Value(ProfileTrust::Always),
				..Default::default()
			}),
		),
	];
	for (id_tag, fields) in &rows {
		adapter.upsert_profile(tn_id, id_tag, fields).await.expect("upsert");
	}

	let stale = adapter.list_stale_profiles(0, 7 * 86400, 100).await.expect("list stale");
	let mut ids: Vec<String> = stale.iter().map(|(_, t, _)| t.to_string()).collect();
	ids.sort();
	assert_eq!(ids, ["fan", "friend", "pending"], "only relationship rows are polled");
}

#[tokio::test]
async fn test_list_stale_profiles_gives_up_on_old_never_synced_stub() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	let followed =
		person(UpsertProfileFields { following: Patch::Value(true), ..Default::default() });
	adapter.upsert_profile(tn_id, "stub", &followed).await.expect("upsert stub");

	let listed =
		|rows: Vec<(TnId, Box<str>, Option<Box<str>>)>| rows.iter().any(|(_, t, _)| &**t == "stub");
	// Never synced (`synced_at` NULL): the give-up window is anchored on `created_at`.
	let fresh = adapter.list_stale_profiles(0, 7 * 86400, 100).await.expect("list");
	assert!(listed(fresh), "a recent never-synced stub is still retried");

	age_profiles(&raw, tn_id, 8).await;
	let old = adapter.list_stale_profiles(0, 7 * 86400, 100).await.expect("list");
	assert!(!listed(old), "a stub older than disable_after_secs is no longer retried");
}

#[tokio::test]
async fn test_delete_expired_unknown_profiles_keeps_relationships_and_decisions() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	let other_tn = TnId(2);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	adapter.create_tenant(other_tn, "other_user").await.ok();

	let status = |s| person(UpsertProfileFields { status: Patch::Value(s), ..Default::default() });
	let rows = [
		// deleted: idle, no relationship, no local decision ('A'/'S' are sync-written)
		("stranger", person(UpsertProfileFields::default())),
		("stranger-a", status(ProfileStatus::Active)),
		("stranger-s", status(ProfileStatus::Suspended)),
		// kept: relationship
		("fan", person(UpsertProfileFields { follower: Patch::Value(true), ..Default::default() })),
		(
			"idol",
			person(UpsertProfileFields { following: Patch::Value(true), ..Default::default() }),
		),
		(
			"friend",
			person(UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				..Default::default()
			}),
		),
		(
			"pending",
			person(UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::RequestPending),
				..Default::default()
			}),
		),
		// kept: local decision
		("blocked", status(ProfileStatus::Blocked)),
		("muted", status(ProfileStatus::Muted)),
		("banned", status(ProfileStatus::Banned)),
		(
			"trusted",
			person(UpsertProfileFields {
				trust: Patch::Value(ProfileTrust::Always),
				..Default::default()
			}),
		),
		(
			"roled",
			person(UpsertProfileFields {
				roles: Patch::Value(Some(vec!["contributor".into()])),
				..Default::default()
			}),
		),
		// kept: heard from recently (`synced_at` = now)
		("fresh", person(UpsertProfileFields { synced: Patch::Value(true), ..Default::default() })),
	];
	for (id_tag, fields) in &rows {
		adapter.upsert_profile(tn_id, id_tag, fields).await.expect("upsert");
	}
	adapter
		.upsert_profile(other_tn, "stranger", &person(UpsertProfileFields::default()))
		.await
		.expect("upsert other tenant");
	let badge = ProfileBadgeRow { community: "club".into(), verified: None };
	adapter
		.replace_profile_badges(tn_id, "stranger", std::slice::from_ref(&badge))
		.await
		.expect("seed badge");

	// Every row, the tenant's own included (no flags, NULL `synced_at`), is idle by `created_at`.
	age_profiles(&raw, tn_id, 100).await;
	age_profiles(&raw, other_tn, 100).await;
	let other_before = profile_ids(&raw, other_tn).await;

	let n = adapter
		.delete_expired_unknown_profiles(tn_id, 30 * 86400, 1000)
		.await
		.expect("delete expired");
	assert_eq!(n, 3, "the three idle strangers are deleted");

	let left = profile_ids(&raw, tn_id).await;
	for gone in ["stranger", "stranger-a", "stranger-s"] {
		assert!(!left.iter().any(|t| t == gone), "{gone} must be deleted");
	}
	for kept in [
		"fan",
		"idol",
		"friend",
		"pending",
		"blocked",
		"muted",
		"banned",
		"trusted",
		"roled",
		"fresh",
		"test_user",
	] {
		assert!(left.iter().any(|t| t == kept), "{kept} must be kept");
	}
	let holders = adapter.list_profile_badge_holders(tn_id, "club").await.expect("holders");
	assert!(holders.is_empty(), "the deleted profile's badges go with it");
	assert_eq!(profile_ids(&raw, other_tn).await, other_before, "other tenant untouched");
}

#[tokio::test]
async fn test_delete_expired_unknown_profiles_respects_limit() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	for id_tag in ["s1", "s2", "s3"] {
		adapter
			.upsert_profile(tn_id, id_tag, &person(UpsertProfileFields::default()))
			.await
			.expect("upsert");
	}
	age_profiles(&raw, tn_id, 100).await;

	let first = adapter.delete_expired_unknown_profiles(tn_id, 86400, 2).await.expect("delete");
	assert_eq!(first, 2, "limit caps one call");
	let second = adapter.delete_expired_unknown_profiles(tn_id, 86400, 2).await.expect("delete");
	assert_eq!(second, 1, "the next call continues");
	assert_eq!(profile_ids(&raw, tn_id).await, ["test_user"], "only the own row is left");
}

#[tokio::test]
async fn test_delete_expired_unknown_profiles_keeps_conversation_state() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	for id_tag in ["chatter", "reader", "idle"] {
		adapter
			.upsert_profile(tn_id, id_tag, &person(UpsertProfileFields::default()))
			.await
			.expect("upsert");
	}
	for (kind, id_tag) in [("P:MSG", "chatter"), ("P:POST", "reader")] {
		sqlx::query("INSERT INTO reader_state (tn_id, kind, ref) VALUES (?, ?, ?)")
			.bind(tn_id.0)
			.bind(kind)
			.bind(id_tag)
			.execute(&raw)
			.await
			.expect("seed reader_state");
	}
	age_profiles(&raw, tn_id, 100).await;

	let n = adapter
		.delete_expired_unknown_profiles(tn_id, 86400, 100)
		.await
		.expect("delete");
	assert_eq!(n, 1, "only the row without reader state goes");
	assert_eq!(profile_ids(&raw, tn_id).await, ["chatter", "reader", "test_user"]);
	let states: i64 = sqlx::query_scalar("SELECT count(*) FROM reader_state WHERE tn_id = ?")
		.bind(tn_id.0)
		.fetch_one(&raw)
		.await
		.expect("count reader_state");
	assert_eq!(states, 2, "reader state is never deleted by expiry");
}

#[tokio::test]
async fn test_delete_expired_unknown_profiles_without_tenants_row() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	adapter
		.upsert_profile(tn_id, "stranger", &person(UpsertProfileFields::default()))
		.await
		.expect("upsert");
	age_profiles(&raw, tn_id, 100).await;
	sqlx::query("DELETE FROM tenants WHERE tn_id = ?")
		.bind(tn_id.0)
		.execute(&raw)
		.await
		.expect("drop tenants row");

	// The own-row guard reads `tenants`: without that row its `NOT IN` set is empty and matches
	// nothing, so the tenant's own profile row is deleted too. The guard depends on that row.
	let n = adapter
		.delete_expired_unknown_profiles(tn_id, 86400, 100)
		.await
		.expect("delete");
	assert_eq!(n, 2, "stranger + the test_user row create_tenant wrote, unguarded without tenants");
	assert!(!profile_ids(&raw, tn_id).await.iter().any(|t| t == "stranger"));
}

#[tokio::test]
async fn test_list_related_profile_tags() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	let connected =
		|c| person(UpsertProfileFields { connected: Patch::Value(c), ..Default::default() });
	let rows = [
		("stranger", person(UpsertProfileFields::default())),
		("fan", person(UpsertProfileFields { follower: Patch::Value(true), ..Default::default() })),
		(
			"idol",
			person(UpsertProfileFields { following: Patch::Value(true), ..Default::default() }),
		),
		("friend", connected(ProfileConnectionStatus::Connected)),
		("pending", connected(ProfileConnectionStatus::RequestPending)),
		("former", connected(ProfileConnectionStatus::Disconnected)),
	];
	for (id_tag, fields) in &rows {
		adapter.upsert_profile(tn_id, id_tag, fields).await.expect("upsert");
	}
	// A never-synced stub (NULL type) the tenant follows, and the own row in a relationship.
	sqlx::query(
		"INSERT INTO profiles (tn_id, id_tag, name, following) VALUES (?, 'stub', 'stub', 1)",
	)
	.bind(tn_id.0)
	.execute(&raw)
	.await
	.expect("seed stub");
	sqlx::query("UPDATE profiles SET following = 1 WHERE tn_id = ? AND id_tag = 'test_user'")
		.bind(tn_id.0)
		.execute(&raw)
		.await
		.expect("relate own row");

	let list = |limit| {
		let adapter = &adapter;
		async move {
			let ids = adapter.list_related_profile_tags(tn_id, limit).await.expect("list");
			ids.iter().map(ToString::to_string).collect::<Vec<String>>()
		}
	};
	assert_eq!(
		list(100).await,
		["fan", "friend", "idol", "pending", "stub"],
		"relationship rows incl. the stub, never the own row"
	);

	// Least recently synced first, never-synced (NULL) rows lead; `limit` caps the list.
	for (id_tag, age) in [("fan", 100), ("friend", 200)] {
		sqlx::query(
			"UPDATE profiles SET synced_at = unixepoch() - ? WHERE tn_id = ? AND id_tag = ?",
		)
		.bind(age)
		.bind(tn_id.0)
		.bind(id_tag)
		.execute(&raw)
		.await
		.expect("set synced_at");
	}
	assert_eq!(list(4).await, ["idol", "pending", "stub", "friend"]);
}

#[tokio::test]
async fn test_delete_expired_unknown_profiles_keeps_referenced() {
	let (adapter, temp) = create_test_adapter().await;
	let raw = raw_pool(&temp).await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();
	let ids = [
		"issuer",
		"audience",
		"hat",
		"owner",
		"upstream",
		"sharee",
		"partner",
		"community",
		"idle",
	];
	for id_tag in ids {
		adapter
			.upsert_profile(tn_id, id_tag, &person(UpsertProfileFields::default()))
			.await
			.expect("upsert");
	}
	let seeds = [
		"INSERT INTO actions (tn_id, action_id, type, issuer_tag, audience, created_at)
			VALUES (?1, 'a1~x', 'POST', 'issuer', NULL, unixepoch())",
		"INSERT INTO actions (tn_id, action_id, type, issuer_tag, audience, created_at)
			VALUES (?1, 'a1~y', 'MSG', 'test_user', 'audience', unixepoch())",
		"INSERT INTO actions (tn_id, action_id, type, issuer_tag, hat_tag, created_at)
			VALUES (?1, 'a1~z', 'POST', 'test_user', 'hat', unixepoch())",
		"INSERT INTO entries (tn_id, entry_id, status, owner_tag, file_name)
			VALUES (?1, 'f1~e', 'A', 'owner', 'x.txt')",
		"INSERT INTO entries (tn_id, entry_id, status, upstream_tag, file_name)
			VALUES (?1, 'f1~u', 'A', 'upstream', 'y.txt')",
		"INSERT INTO share_entries (tn_id, resource_type, resource_id, subject_type, subject_id,
			permission, created_by) VALUES (?1, 'F', 'f1~e', 'U', 'sharee', 'R', 'test_user')",
		"INSERT INTO partner_edge (tn_id, community, partner) VALUES (?1, 'community', 'partner')",
	];
	for sql in seeds {
		sqlx::query(sql).bind(tn_id.0).execute(&raw).await.expect(sql);
	}
	age_profiles(&raw, tn_id, 100).await;

	let n = adapter
		.delete_expired_unknown_profiles(tn_id, 86400, 100)
		.await
		.expect("delete");
	assert_eq!(n, 1, "only the unreferenced control row goes");
	assert_eq!(
		profile_ids(&raw, tn_id).await,
		[
			"audience",
			"community",
			"hat",
			"issuer",
			"owner",
			"partner",
			"sharee",
			"test_user",
			"upstream"
		]
	);
}

async fn make_image(
	adapter: &MetaAdapterSqlite,
	tn_id: TnId,
	file_id: &str,
	name: &str,
	parent: Option<&str>,
) {
	let opts = CreateFile {
		file_id: Some(file_id.into()),
		parent_id: parent.map(Into::into),
		content_type: "image/png".into(),
		file_name: name.into(),
		file_tp: Some("BLOB".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	adapter.create_file(tn_id, opts).await.expect("create image");
}

#[tokio::test]
async fn test_list_files_content_type_filter_with_include_folders() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_imgs", "Photos", None).await;
	make_image(&adapter, tn_id, "f_img", "pic.png", None).await;
	make_file(&adapter, tn_id, "f_txt", "notes.txt", None).await;

	// content_type=image/* without include_folders: only the image (folders excluded)
	let opts = ListFileOptions { content_type: Some(vec!["image/*".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_img"), "image must be present");
	assert!(!ids.iter().any(|n| n == "f_txt"), "text file must be filtered out");
	assert!(!ids.iter().any(|n| n == "fld_imgs"), "folder excluded without include_folders");

	// content_type=image/* with include_folders: image + folder, still no text file
	let opts = ListFileOptions {
		content_type: Some(vec!["image/*".into()]),
		include_folders: true,
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_img"), "image must be present");
	assert!(ids.iter().any(|n| n == "fld_imgs"), "folder must pass via include_folders");
	assert!(!ids.iter().any(|n| n == "f_txt"), "text file must stay filtered out");
}

#[tokio::test]
async fn test_list_files_file_type_filter_with_include_folders() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_docs", "Docs", None).await;
	make_image(&adapter, tn_id, "f_pic", "pic.png", None).await;

	// type=BLOB with include_folders: the BLOB image and the folder, even though
	// a folder is file_tp='FLDR', not 'BLOB'.
	let opts = ListFileOptions {
		file_type: Some(vec!["BLOB".into()]),
		include_folders: true,
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_pic"), "BLOB file must be present");
	assert!(ids.iter().any(|n| n == "fld_docs"), "folder must pass via include_folders");

	// Without include_folders the folder is excluded.
	let opts = ListFileOptions { file_type: Some(vec!["BLOB".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_pic"), "BLOB file must be present");
	assert!(!ids.iter().any(|n| n == "fld_docs"), "folder excluded without include_folders");
}

#[tokio::test]
async fn test_list_files_file_type_fldr_matches_local_folders() {
	// A local folder has no `files` row, so its type is only derived ('FLDR'); the
	// filter must match that (the files sidebar lists pinned folders with type=FLDR).
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_docs", "Docs", None).await;
	make_image(&adapter, tn_id, "f_pic", "pic.png", None).await;

	let opts = ListFileOptions { file_type: Some(vec!["FLDR".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert_eq!(ids, vec!["fld_docs".to_string()]);
}

#[tokio::test]
async fn test_list_files_empty_filter_vectors_apply_no_constraint() {
	// An empty filter vector must behave as "no constraint" rather than emitting
	// broken SQL (e.g. `IN ()` or a dangling `AND ()`). Not reachable from HTTP
	// today (deserialize_split returns None for empties), but a direct Rust caller
	// could hand the adapter Some(vec![]).
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "test_user").await.ok();

	make_folder(&adapter, tn_id, "fld_e", "Empties", None).await;
	make_file(&adapter, tn_id, "f_e", "data.txt", None).await;

	// Empty file_type + content_type, without include_folders.
	let opts = ListFileOptions {
		file_type: Some(vec![]),
		content_type: Some(vec![]),
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("empty filters: list ok");
	assert!(!result.is_empty(), "empty filters must not exclude everything");

	// Same with include_folders: true (the branch that emitted a leading `OR`).
	let opts = ListFileOptions {
		file_type: Some(vec![]),
		content_type: Some(vec![]),
		include_folders: true,
		..Default::default()
	};
	adapter
		.list_files(tn_id, &opts)
		.await
		.expect("empty filters with include_folders: list ok");
}

#[tokio::test]
async fn test_list_files_local_only_excludes_remote() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "team-alice").await.ok();

	// Local file created by a community member: upstream_tag is NULL, owner_tag
	// is the member (NOT the tenant). This is the case the picker must include.
	let local = CreateFile {
		file_id: Some("f_local".into()),
		content_type: "image/png".into(),
		file_name: "local.png".into(),
		file_tp: Some("BLOB".into()),
		owner_tag: Some("alice.home.w9.hu".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	adapter.create_file(tn_id, local).await.expect("create local");

	// Remote/federated cached copy: upstream_tag set to the origin node.
	let remote = CreateFile {
		file_id: Some("f_remote".into()),
		content_type: "image/png".into(),
		file_name: "remote.png".into(),
		file_tp: Some("BLOB".into()),
		upstream_tag: Some("bob.example.com".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	adapter.create_file(tn_id, remote).await.expect("create remote");

	// Without local_only: both rows visible.
	let opts = ListFileOptions { content_type: Some(vec!["image/*".into()]), ..Default::default() };
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_local"));
	assert!(ids.iter().any(|n| n == "f_remote"));

	// With local_only: the member-created local file remains, remote excluded.
	let opts = ListFileOptions {
		content_type: Some(vec!["image/*".into()]),
		local_only: true,
		..Default::default()
	};
	let result = adapter.list_files(tn_id, &opts).await.expect("list ok");
	let ids: Vec<String> = result.iter().map(|f| f.index_id().to_string()).collect();
	assert!(ids.iter().any(|n| n == "f_local"), "member-created local file must remain");
	assert!(!ids.iter().any(|n| n == "f_remote"), "remote cached file must be excluded");
}

/// A mirrored row (`upstream_tag` set) answers to the same relationship ladder as a local one.
/// A cross-context placement (a community Pin) is created locally at `'C'` by the placing
/// member — `handler::default_cross_context_visibility` — so gating mirrors to `'P'` made
/// every community pin permanently invisible to the very members it was placed for.
/// Provenance is enforced where it belongs: `abac::check_visibility` withholds *owner*
/// standing from a mirror, so a Direct row (an FSHR share) still needs the share entry.
#[tokio::test]
async fn test_list_files_mirrored_rows_follow_the_visibility_ladder() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "team-alice").await.ok();

	let file = |file_id: &str, upstream: Option<&str>, visibility: char| CreateFile {
		file_id: Some(file_id.into()),
		content_type: "image/png".into(),
		file_name: format!("{file_id}.png").into(),
		file_tp: Some("BLOB".into()),
		upstream_tag: upstream.map(Into::into),
		visibility: Some(visibility),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	for f in [
		file("f_local_c", None, 'C'),
		file("f_local_p", None, 'P'),
		file("f_mirror_c", Some("bob.example.com"), 'C'),
		file("f_mirror_p", Some("bob.example.com"), 'P'),
	] {
		adapter.create_file(tn_id, f).await.expect("create file");
	}

	// A connected viewer — a community member seeing a pin. `'C'` is admitted whether the
	// row originated here or upstream.
	let connected = ListFileOptions { visible_levels: Some(vec!['P', 'C']), ..Default::default() };
	let result = adapter.list_files(tn_id, &connected).await.expect("list ok");
	assert_eq!(file_ids(&result), vec!["f_local_c", "f_local_p", "f_mirror_c", "f_mirror_p"]);

	// An unauthenticated viewer reaches only the Public rung, mirrored or not.
	let anonymous = ListFileOptions { visible_levels: Some(vec!['P']), ..Default::default() };
	let result = adapter.list_files(tn_id, &anonymous).await.expect("list ok");
	assert_eq!(file_ids(&result), vec!["f_local_p", "f_mirror_p"]);

	// Owner / tenant and the inherited-folder-share bypass both leave `visible_levels` at
	// `None`, which is no filter at all.
	let result = adapter.list_files(tn_id, &ListFileOptions::default()).await.expect("list ok");
	assert_eq!(file_ids(&result), vec!["f_local_c", "f_local_p", "f_mirror_c", "f_mirror_p"]);
}

/// A file at an explicit location, with an explicit `hidden` flag.
async fn create_file_at(
	adapter: &MetaAdapterSqlite,
	tn_id: TnId,
	file_id: &str,
	file_name: &str,
	parent_id: Option<&str>,
	hidden: bool,
) {
	adapter
		.create_file(
			tn_id,
			CreateFile {
				file_id: Some(file_id.into()),
				parent_id: parent_id.map(Into::into),
				hidden,
				content_type: "text/plain".into(),
				file_name: file_name.into(),
				file_tp: Some("BLOB".into()),
				status: Some(FileStatus::Active),
				visibility: Some('P'),
				..Default::default()
			},
		)
		.await
		.expect("create file");
}

fn file_ids(files: &[cloudillo_types::meta_adapter::FileView]) -> Vec<&str> {
	let mut ids: Vec<&str> =
		files.iter().map(cloudillo_types::meta_adapter::FileView::index_id).collect();
	ids.sort_unstable();
	ids
}

/// A pending upload is never browsed (by parent), not even by its owner; by id and by an
/// explicit `status=P` only the owner named in `pending_viewer` sees it.
#[tokio::test]
async fn pending_rows_are_listed_to_their_owner_only() {
	let (adapter, _dir) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "club").await.ok();
	make_folder(&adapter, tn_id, "fld_p", "Uploads", None).await;
	let pending = CreateFile {
		file_id: Some("f_pend".into()),
		parent_id: Some("fld_p".into()),
		owner_tag: Some("bob".into()),
		content_type: "text/plain".into(),
		file_name: "upload.txt".into(),
		file_tp: Some("BLOB".into()),
		status: Some(FileStatus::Pending),
		..Default::default()
	};
	adapter.create_file(tn_id, pending).await.expect("create pending");

	let by_parent = |viewer: Option<&str>| ListFileOptions {
		parent_id: Some("fld_p".into()),
		pending_viewer: viewer.map(Into::into),
		..Default::default()
	};
	let by_id = |viewer: Option<&str>| ListFileOptions {
		file_id: Some(vec!["f_pend".into()]),
		pending_viewer: viewer.map(Into::into),
		..Default::default()
	};
	let by_status = |viewer: Option<&str>| ListFileOptions {
		status: Some(FileStatus::Pending),
		pending_viewer: viewer.map(Into::into),
		..Default::default()
	};
	// Browse never lists a pending row, not even to its owner.
	for viewer in [None, Some("carol"), Some("club"), Some("bob")] {
		let rows = adapter.list_files(tn_id, &by_parent(viewer)).await.expect("list");
		assert!(file_ids(&rows).is_empty(), "parent: {viewer:?} must not browse the pending row");
	}
	for (what, opts) in
		[("id", by_id as fn(Option<&str>) -> ListFileOptions), ("status", by_status)]
	{
		for other in [None, Some("carol"), Some("club")] {
			let rows = adapter.list_files(tn_id, &opts(other)).await.expect("list");
			assert!(file_ids(&rows).is_empty(), "{what}: {other:?} must not see bob's pending row");
		}
		let rows = adapter.list_files(tn_id, &opts(Some("bob"))).await.expect("list");
		assert_eq!(file_ids(&rows), vec!["f_pend"], "{what}: the owner sees it");
	}
}

/// `sweep_all` is what lets the weekly search sweep *remove* index rows, not only
/// add them: a file the browse listing hides is a file the sweep would never
/// re-verify, so a write path that forgot its index call would leave a trashed
/// file searchable by name forever.
#[tokio::test]
async fn the_sweep_listing_returns_the_rows_a_browse_listing_hides() {
	let (adapter, _dir) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.ok();

	create_file_at(&adapter, tn_id, "f1~plain", "sima.txt", None, false).await;
	create_file_at(&adapter, tn_id, "f1~hidden", "rejtett.txt", None, true).await;
	create_file_at(&adapter, tn_id, "f1~managed", "kezelt.txt", Some(MANAGED_PARENT_ID), false)
		.await;
	create_file_at(&adapter, tn_id, "f1~trashed", "kukazott.txt", Some(TRASH_PARENT_ID), false)
		.await;
	create_file_at(&adapter, tn_id, "f1~deleted", "torolt.txt", None, false).await;
	adapter
		.update_file_data(
			tn_id,
			"f1~deleted",
			&UpdateFileOptions { status: Patch::Value('D'), ..Default::default() },
		)
		.await
		.expect("soft delete");

	let browse = adapter.list_files(tn_id, &ListFileOptions::default()).await.expect("browse");
	assert_eq!(file_ids(&browse), vec!["f1~plain"]);

	let opts = ListFileOptions { sweep_all: true, ..Default::default() };
	let sweep = adapter.list_files(tn_id, &opts).await.expect("sweep");
	assert_eq!(
		file_ids(&sweep),
		vec!["f1~deleted", "f1~hidden", "f1~managed", "f1~plain", "f1~trashed"]
	);
}

/// `exclude_sub_typ` must filter in SQL, before the `LIMIT` — the property both community-INVT
/// gates rest on (`conn::has_pending_invitation`, `invt::pending_invitation_issuer`). Filtering
/// the fetched page in Rust instead let a handful of `INVT:DEL` rows push the real invitation
/// out of the window, silently turning the gate into "no invitation on record".
#[tokio::test]
async fn exclude_sub_typ_filters_before_the_limit() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "club.example.com").await.ok();

	let now = Timestamp::now();
	let invt = |action_id: &'static str, sub_typ, created_at| Action {
		action_id,
		typ: "INVT",
		sub_typ,
		issuer_tag: "mod.example.com",
		parent_id: None,
		root_id: None,
		audience_tag: Some("stranger.example.com"),
		content: None,
		attachments: None,
		subject: Some("@club.example.com"),
		created_at,
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};

	// The invitation is the oldest row; the revocations sort ahead of it (created_at DESC).
	adapter
		.create_action(tn_id, &invt("a1~invt", None, now), None)
		.await
		.expect("create invt");
	let dels = ["a1~d0", "a1~d1", "a1~d2", "a1~d3", "a1~d4", "a1~d5", "a1~d6", "a1~d7", "a1~d8"];
	for (i, id) in (1i64..).zip(dels) {
		adapter
			.create_action(tn_id, &invt(id, Some("DEL"), now.add_seconds(i)), None)
			.await
			.expect("create invt:del");
	}

	let opts = ListActionOptions {
		typ: Some(vec!["INVT".into()]),
		subject: Some(vec!["@club.example.com".into()]),
		audience: Some("stranger.example.com".into()),
		exclude_sub_typ: Some(Box::from([Box::from("DEL") as Box<str>])),
		limit: Some(1),
		..Default::default()
	};
	let res = adapter.list_actions(tn_id, &opts).await.expect("list_actions");
	assert_eq!(res.len(), 1);
	assert_eq!(res[0].action_id.as_ref(), "a1~invt");
	assert!(res[0].sub_typ.is_none());
}
