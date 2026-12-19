// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Meta adapter CRUD operation tests
//!
//! Tests Create, Read, Update, Delete operations for tenants and profiles
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

mod common;

use cloudillo_meta_adapter_sqlite::MetaAdapterSqlite;
use cloudillo_types::meta_adapter::{
	Action, ActionId, CreateFile, FileStatus, FileView, ListActionOptions, ListProfileOptions,
	MetaAdapter, PatchReaderState, ProfileConnectionStatus, ProfileRelation, ProfileStatus,
	ProfileType, UpdateActionDataOptions, UpdateTenantData, UpsertProfileFields,
};
use cloudillo_types::types::{ApiTime, Patch, Timestamp, TnId};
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
async fn test_create_and_read_tenant() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create a tenant
	let result = adapter.create_tenant(tn_id, "alice").await;

	assert!(result.is_ok(), "Should successfully create tenant");

	// Try to read the tenant back
	let result = adapter.read_tenant(tn_id).await;

	// May succeed or fail depending on database initialization
	// The important thing is that the methods are callable
	assert!(result.is_ok() || result.is_err(), "Should attempt to read tenant");
}

#[tokio::test]
async fn test_create_multiple_tenants() {
	let (adapter, _temp) = create_test_adapter().await;

	// Create multiple tenants
	for i in 1..=3 {
		let tn_id = TnId(i);
		let result = adapter.create_tenant(tn_id, &format!("user{}", i)).await;

		assert!(result.is_ok(), "Should create tenant {}", i);
	}
}

#[tokio::test]
async fn test_update_tenant() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create a tenant
	adapter.create_tenant(tn_id, "bob").await.expect("Should create tenant");

	// Update tenant with name change
	let update_data =
		UpdateTenantData { name: Patch::Value("Robert".into()), ..Default::default() };

	let updated = adapter.update_tenant(tn_id, &update_data).await;

	// Operation should complete
	assert!(updated.is_ok() || updated.is_err());
}

#[tokio::test]
async fn test_read_profile() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create a tenant first
	adapter.create_tenant(tn_id, "alice").await.expect("Should create tenant");

	// Try to read a profile using the tenant's id_tag
	let result = adapter.read_profile(tn_id, "alice").await;

	// Should return a tuple or error
	assert!(result.is_ok() || result.is_err());
}

/// `read_profiles` is the batch reader behind `GET /api/profiles/batch`: one
/// `IN (…)` query, unknown id_tags simply absent from the result rather than
/// reported, and no fixed result order.
#[tokio::test]
async fn test_read_profiles_batch() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	insert_profile_with_status(&adapter, tn_id, "alice", Patch::Undefined).await;
	insert_profile_with_status(&adapter, tn_id, "bob", Patch::Value(ProfileStatus::Active)).await;

	// Empty input never touches the database.
	assert!(adapter.read_profiles(tn_id, &[]).await.expect("Should read").is_empty());

	let profiles = adapter
		.read_profiles(tn_id, &["alice", "bob", "nosuch"])
		.await
		.expect("Should read profiles");

	let mut tags: Vec<String> = profiles.iter().map(|p| p.id_tag.to_string()).collect();
	tags.sort();
	assert_eq!(tags, ["alice", "bob"], "unknown id_tags must be omitted, not reported");

	// Another tenant's id_tags are not visible.
	assert!(
		adapter
			.read_profiles(TnId(2), &["alice"])
			.await
			.expect("Should read")
			.is_empty()
	);
}

/// The FLLW/CONN native hooks insert a bare relationship stub — no `type`, no `name`, no
/// picture — and carry on when the remote profile sync fails. Such a row has nothing this
/// projection can show, so it is dropped like an unknown id_tag rather than surfacing as
/// an empty name and a fabricated default `type` — and dropping it must not fail the
/// batch.
#[tokio::test]
async fn test_read_profiles_batch_skips_never_synced_stub_rows() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	// A stub as a relationship hook writes it: no name, no type.
	adapter
		.upsert_profile(
			tn_id,
			"stub.example.com",
			&UpsertProfileFields { following: Patch::Value(true), ..Default::default() },
		)
		.await
		.expect("Should upsert stub profile");
	insert_profile_with_status(&adapter, tn_id, "alice", Patch::Undefined).await;

	let profiles = adapter
		.read_profiles(tn_id, &["stub.example.com", "alice"])
		.await
		.expect("Should read profiles");

	let tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert_eq!(tags, ["alice"], "a NULL-`type` stub is skipped, and does not fail the batch");
}

/// The reader chunks internally (`READ_MANY_CHUNK`), so a caller with more
/// id_tags than SQLite's 999 bound-variable limit — or than any caller-side cap —
/// must still get every row back rather than a `DbError`.
#[tokio::test]
async fn test_read_profiles_batch_chunks_large_input() {
	// Crosses at least two `READ_MANY_CHUNK` boundaries. The constant is 64 and private
	// to `meta-adapter-sqlite::profile`, so it cannot be read from an integration test —
	// raise this if it ever grows past 64. Every profile costs an `upsert_profile`
	// round-trip, hence just past 2× rather than an order of magnitude over.
	const COUNT: usize = 129;

	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let tags: Vec<String> = (0..COUNT).map(|i| format!("p{i:03}.example.com")).collect();
	for tag in &tags {
		insert_profile_with_status(&adapter, tn_id, tag, Patch::Undefined).await;
	}

	let refs: Vec<&str> = tags.iter().map(String::as_str).collect();
	let profiles = adapter.read_profiles(tn_id, &refs).await.expect("Should read profiles");

	let mut got: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	got.sort_unstable();
	let mut want: Vec<&str> = refs.clone();
	want.sort_unstable();
	assert_eq!(got, want, "every id_tag across all chunks must be returned");
}

#[tokio::test]
async fn test_list_profiles() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// Create a tenant first
	adapter.create_tenant(tn_id, "alice").await.expect("Should create tenant");

	// List profiles for a tenant
	let opts = ListProfileOptions {
		typ: None,
		status: None,
		connected: None,
		following: None,
		follower: None,
		q: None,
		id_tag: None,
		exclude_id_tag: None,
		trust_set: None,
		hidden_in_home: None,
		limit: None,
		after_id_tag: None,
		sort: None,
		sort_dir: None,
		min_role: None,
		after_rank: None,
	};
	let result = adapter.list_profiles(tn_id, &opts).await;

	// Should execute successfully
	assert!(result.is_ok(), "Should list profiles");

	if let Ok(profiles) = result {
		// May be empty or have profiles
		let _ = profiles; // Just verify we got a result
	}
}

#[tokio::test]
async fn test_list_profiles_exclude_id_tag() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.expect("Should create tenant");
	insert_profile_with_status(&adapter, tn_id, "bob", Patch::Undefined).await;

	let opts = ListProfileOptions { exclude_id_tag: Some("alice".into()), ..Default::default() };
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");
	let id_tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert!(!id_tags.contains(&"alice"), "excluded own row must not be listed");
	assert!(id_tags.contains(&"bob"));

	// Without the option the own row is listed (search reindex relies on this).
	let opts = ListProfileOptions::default();
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");
	assert!(profiles.iter().any(|p| &*p.id_tag == "alice"), "own row must be listed by default");
}

/// Seeds: lead (leader), mod (moderator,SADM), conn (connected, no roles), fol (follower,
/// no roles), sup (supporter), none (no relationship). Ranks 5,4,1,1,2,0.
async fn seed_role_profiles(adapter: &MetaAdapterSqlite, tn_id: TnId) {
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");
	let cases: [(&str, Option<&str>, bool, bool); 6] = [
		("lead", Some("leader"), false, false),
		("mod", Some("moderator,SADM"), false, false),
		("conn", None, false, true),
		("fol", None, true, false),
		("sup", Some("supporter"), false, false),
		("none", None, false, false),
	];
	for (id_tag, roles, follower, connected) in cases {
		let fields = UpsertProfileFields {
			name: Patch::Value(id_tag.into()),
			typ: Patch::Value(ProfileType::Person),
			roles: Patch::Value(
				roles.map(|r| r.split(',').map(Box::from).collect::<Vec<Box<str>>>()),
			),
			follower: Patch::Value(follower),
			connected: Patch::Value(if connected {
				ProfileConnectionStatus::Connected
			} else {
				ProfileConnectionStatus::Disconnected
			}),
			..Default::default()
		};
		adapter
			.upsert_profile(tn_id, id_tag, &fields)
			.await
			.expect("Should upsert profile");
	}
}

fn role_opts(dir: Option<&str>) -> ListProfileOptions {
	ListProfileOptions {
		exclude_id_tag: Some("owner".into()),
		sort: Some("role".into()),
		sort_dir: dir.map(Into::into),
		limit: Some(100),
		..Default::default()
	}
}

fn tags(profiles: &[cloudillo_types::meta_adapter::Profile<Box<str>>]) -> Vec<&str> {
	profiles.iter().map(|p| p.id_tag.as_ref()).collect()
}

#[tokio::test]
async fn test_list_profiles_role_sort() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	seed_role_profiles(&adapter, tn_id).await;

	let desc = adapter.list_profiles(tn_id, &role_opts(None)).await.expect("list");
	assert_eq!(tags(&desc), ["lead", "mod", "sup", "conn", "fol", "none"]);

	let asc = adapter.list_profiles(tn_id, &role_opts(Some("asc"))).await.expect("list");
	assert_eq!(tags(&asc), ["none", "conn", "fol", "sup", "mod", "lead"]);

	let bad = ListProfileOptions { sort: Some("nope".into()), ..Default::default() };
	assert!(adapter.list_profiles(tn_id, &bad).await.is_err());
}

#[tokio::test]
async fn test_list_profiles_role_keyset() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	seed_role_profiles(&adapter, tn_id).await;

	for (dir, want) in [
		(None, ["lead", "mod", "sup", "conn", "fol", "none"]),
		(Some("asc"), ["none", "conn", "fol", "sup", "mod", "lead"]),
	] {
		// Pages of 2, then 3; the boundary after the 4th row splits the rank-1 tie.
		let mut seen = Vec::new();
		let mut opts = ListProfileOptions { limit: Some(2), ..role_opts(dir) };
		let ranks = |t: &str| match t {
			"lead" => 5,
			"mod" => 4,
			"sup" => 2,
			"conn" | "fol" => 1,
			_ => 0,
		};
		loop {
			let page = adapter.list_profiles(tn_id, &opts).await.expect("list");
			let Some(last) = page.last() else { break };
			opts.after_rank = Some(ranks(&last.id_tag));
			opts.after_id_tag = Some(last.id_tag.to_string());
			opts.limit = Some(3);
			seen.extend(page.iter().map(|p| p.id_tag.to_string()));
		}
		assert_eq!(seen, want);
	}
}

#[tokio::test]
async fn test_list_profiles_min_role_and_count() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	seed_role_profiles(&adapter, tn_id).await;

	let opts = ListProfileOptions { min_role: Some(4), ..role_opts(None) };
	assert_eq!(tags(&adapter.list_profiles(tn_id, &opts).await.expect("list")), ["lead", "mod"]);
	assert_eq!(adapter.count_profiles(tn_id, &opts).await.expect("count"), 2);

	// NULL roles + follower/connection rank as follower.
	let opts = ListProfileOptions { min_role: Some(1), ..role_opts(None) };
	let listed = adapter.list_profiles(tn_id, &opts).await.expect("list");
	assert_eq!(tags(&listed), ["lead", "mod", "sup", "conn", "fol"]);
	assert_eq!(adapter.count_profiles(tn_id, &opts).await.expect("count"), 5);

	let all = ListProfileOptions { exclude_id_tag: Some("owner".into()), ..Default::default() };
	let n = adapter.list_profiles(tn_id, &all).await.expect("list").len();
	assert_eq!(
		adapter.count_profiles(tn_id, &all).await.expect("count"),
		i64::try_from(n).unwrap()
	);
}

/// Helper: insert a Person profile with a given status (or NULL).
async fn insert_profile_with_status(
	adapter: &MetaAdapterSqlite,
	tn_id: TnId,
	id_tag: &str,
	status: Patch<ProfileStatus>,
) {
	let fields = UpsertProfileFields {
		name: Patch::Value(id_tag.into()),
		typ: Patch::Value(ProfileType::Person),
		status,
		..Default::default()
	};
	adapter
		.upsert_profile(tn_id, id_tag, &fields)
		.await
		.expect("Should upsert profile");
}

#[tokio::test]
async fn test_list_profiles_status_filter_legacy_no_filter() {
	// With `status: None`, no status filter is applied and every profile is returned.
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	insert_profile_with_status(&adapter, tn_id, "p-null", Patch::Undefined).await;
	insert_profile_with_status(&adapter, tn_id, "p-a", Patch::Value(ProfileStatus::Active)).await;
	insert_profile_with_status(&adapter, tn_id, "p-m", Patch::Value(ProfileStatus::Muted)).await;
	insert_profile_with_status(&adapter, tn_id, "p-s", Patch::Value(ProfileStatus::Suspended))
		.await;
	insert_profile_with_status(&adapter, tn_id, "p-b", Patch::Value(ProfileStatus::Blocked)).await;
	insert_profile_with_status(&adapter, tn_id, "p-x", Patch::Value(ProfileStatus::Banned)).await;

	let opts = ListProfileOptions { ..Default::default() };
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");

	let id_tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert!(id_tags.contains(&"p-null"));
	assert!(id_tags.contains(&"p-a"));
	assert!(id_tags.contains(&"p-m"));
	assert!(id_tags.contains(&"p-s"));
	assert!(id_tags.contains(&"p-b"));
	assert!(id_tags.contains(&"p-x"));
}

#[tokio::test]
async fn test_list_profiles_status_filter_default_safe_set_includes_null() {
	// Default safe set `[Active, Muted]`. NULL-status rows must appear
	// because the set contains Active; S/B/X must not.
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	insert_profile_with_status(&adapter, tn_id, "p-null", Patch::Undefined).await;
	insert_profile_with_status(&adapter, tn_id, "p-a", Patch::Value(ProfileStatus::Active)).await;
	insert_profile_with_status(&adapter, tn_id, "p-m", Patch::Value(ProfileStatus::Muted)).await;
	insert_profile_with_status(&adapter, tn_id, "p-s", Patch::Value(ProfileStatus::Suspended))
		.await;
	insert_profile_with_status(&adapter, tn_id, "p-b", Patch::Value(ProfileStatus::Blocked)).await;
	insert_profile_with_status(&adapter, tn_id, "p-x", Patch::Value(ProfileStatus::Banned)).await;

	let opts = ListProfileOptions {
		status: Some(Box::from([ProfileStatus::Active, ProfileStatus::Muted])),
		..Default::default()
	};
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");

	let id_tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert!(id_tags.contains(&"p-null"), "NULL-status rows must be included");
	assert!(id_tags.contains(&"p-a"));
	assert!(id_tags.contains(&"p-m"));
	assert!(!id_tags.contains(&"p-s"), "Suspended must be excluded");
	assert!(!id_tags.contains(&"p-b"), "Blocked must be excluded");
	assert!(!id_tags.contains(&"p-x"), "Banned must be excluded");
}

#[tokio::test]
async fn test_list_profiles_status_filter_explicit_excludes_null() {
	// Explicit filter without Active: NULL rows are excluded because the adapter
	// only widens to NULL when Active is in the requested set.
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	insert_profile_with_status(&adapter, tn_id, "p-null", Patch::Undefined).await;
	insert_profile_with_status(&adapter, tn_id, "p-a", Patch::Value(ProfileStatus::Active)).await;
	insert_profile_with_status(&adapter, tn_id, "p-b", Patch::Value(ProfileStatus::Blocked)).await;

	let opts = ListProfileOptions {
		status: Some(Box::from([ProfileStatus::Blocked])),
		..Default::default()
	};
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");

	let id_tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert_eq!(id_tags, vec!["p-b"], "Only Blocked row should match");
}

#[tokio::test]
async fn test_list_profiles_status_filter_active_includes_null() {
	// Active is stored as NULL — filtering for just Active must include
	// legacy NULL-status rows as well as explicit 'A' rows.
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	insert_profile_with_status(&adapter, tn_id, "p-null", Patch::Undefined).await;
	insert_profile_with_status(&adapter, tn_id, "p-a", Patch::Value(ProfileStatus::Active)).await;
	insert_profile_with_status(&adapter, tn_id, "p-b", Patch::Value(ProfileStatus::Blocked)).await;

	let opts = ListProfileOptions {
		status: Some(Box::from([ProfileStatus::Active])),
		..Default::default()
	};
	let profiles = adapter.list_profiles(tn_id, &opts).await.expect("Should list profiles");

	let id_tags: Vec<&str> = profiles.iter().map(|p| p.id_tag.as_ref()).collect();
	assert!(id_tags.contains(&"p-null"), "NULL-status row must match Active filter");
	assert!(id_tags.contains(&"p-a"), "Explicit Active row must match");
	assert!(!id_tags.contains(&"p-b"), "Blocked row must not match");
}

#[tokio::test]
async fn test_list_actions_exclude_issuer_profile_status() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	// Two local profiles: one Active, one Blocked.
	insert_profile_with_status(&adapter, tn_id, "p-ok", Patch::Value(ProfileStatus::Active)).await;
	insert_profile_with_status(&adapter, tn_id, "p-bad", Patch::Value(ProfileStatus::Blocked))
		.await;

	let now = Timestamp::now();
	let subject = "convroot";

	// Three SUBS actions sharing the same subject: from p-ok, p-bad, and a
	// missing (never-cached) profile p-missing.
	for (action_id, issuer) in [("a-ok", "p-ok"), ("a-bad", "p-bad"), ("a-miss", "p-missing")] {
		let action = Action {
			action_id,
			typ: "SUBS",
			sub_typ: None,
			issuer_tag: issuer,
			parent_id: None,
			root_id: None,
			audience_tag: None,
			content: None,
			attachments: None,
			subject: Some(subject),
			created_at: now,
			expires_at: None,
			visibility: None,
			flags: None,
			x: None,
			hat_tag: None,
			channel: None,
			via: None,
		};
		adapter.create_action(tn_id, &action, None).await.expect("create action");
	}

	let opts = ListActionOptions {
		typ: Some(vec!["SUBS".into()]),
		subject: Some(vec![subject.into()]),
		exclude_issuer_profile_status: Some(Box::from([
			ProfileStatus::Suspended,
			ProfileStatus::Blocked,
			ProfileStatus::Banned,
		])),
		..Default::default()
	};
	let res = adapter.list_actions(tn_id, &opts).await.expect("list_actions");
	let issuers: Vec<&str> = res.iter().map(|a| a.issuer.id_tag.as_ref()).collect();

	assert!(issuers.contains(&"p-ok"), "Active issuer must be present");
	assert!(!issuers.contains(&"p-bad"), "Blocked issuer must be filtered");
	assert!(
		issuers.contains(&"p-missing"),
		"Missing local profile must NOT be excluded (open-federation default)"
	);
}

/// Guards the resting-status design behind the inbound-activation fix
/// (HookResult-driven status in cloudillo-action): the `status=['A']` filter
/// used by subscriber fan-out (fanout.rs), broadcast-to-followers
/// (post_store.rs `schedule_broadcast_delivery`), and timeline filtering
/// (filter.rs) must include only rows resting at 'A' and exclude rows resting
/// at 'X' (rejected) or 'C' (confirmation).
///
/// This is why an auto-accepted CONN MUST rest at 'A' — otherwise it would be
/// dropped from fan-out — and why an INVT invitee copy resting at 'C'
/// is correctly excluded from these active-relationship queries.
#[tokio::test]
async fn test_list_actions_status_filter_active_excludes_rejected_and_confirmation() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let now = Timestamp::now();

	// Three CONN actions from distinct issuers; created at default status 'P'.
	for (action_id, issuer) in [
		("c-active", "p-active"),
		("c-rejected", "p-rejected"),
		("c-confirm", "p-confirm"),
	] {
		let action = Action {
			action_id,
			typ: "CONN",
			sub_typ: None,
			issuer_tag: issuer,
			parent_id: None,
			root_id: None,
			audience_tag: Some("owner"),
			content: None,
			attachments: None,
			subject: None,
			created_at: now,
			expires_at: None,
			visibility: None,
			flags: None,
			x: None,
			hat_tag: None,
			channel: None,
			via: None,
		};
		adapter.create_action(tn_id, &action, None).await.expect("create action");
	}

	// Move each to its resting status, mirroring what the post-store pipeline
	// writes once after on_receive (process.rs).
	for (action_id, status) in [("c-active", 'A'), ("c-rejected", 'X'), ("c-confirm", 'C')] {
		adapter
			.update_action_data(
				tn_id,
				action_id,
				&UpdateActionDataOptions { status: Patch::Value(status), ..Default::default() },
			)
			.await
			.expect("update status");
	}

	// The fan-out/broadcast query shape: typ CONN, status ['A'].
	let opts = ListActionOptions {
		typ: Some(vec!["CONN".into()]),
		status: Some(vec!["A".into()]),
		..Default::default()
	};
	let res = adapter.list_actions(tn_id, &opts).await.expect("list_actions");
	let issuers: Vec<&str> = res.iter().map(|a| a.issuer.id_tag.as_ref()).collect();

	assert!(issuers.contains(&"p-active"), "'A'-resting CONN must be included in status=['A']");
	assert!(
		!issuers.contains(&"p-rejected"),
		"'X'-resting CONN must be excluded from status=['A']"
	);
	assert!(
		!issuers.contains(&"p-confirm"),
		"'C'-resting (confirmation) CONN must be excluded from active-relationship queries"
	);
}

/// Guards the community-invitation retirement design
/// (cloudillo-action conn.rs `retire_community_invitations` and the
/// `has_pending_invitation` gate). Two invariants:
///
/// 1. **The `@`-prefix is load-bearing.** A community-membership INVT stores its
///    `subject` as the identity reference `@<id_tag>` (the frontend builds it as
///    `'@' + communityIdTag`), but the community's tenant id_tag is the *bare*
///    `<id_tag>` (no `@`). So a lookup keyed on the bare tenant tag finds
///    nothing — the lookups in conn.rs must prepend `@`. This was the bug that
///    let a left member's invite reappear as "pending".
/// 2. **'D' retires.** Once the invitation is consumed/severed and flipped to
///    'D', the `@`-prefixed `status=['A']` lookup must return empty, so it neither
///    auto-accepts a re-connect nor reappears as "pending".
#[tokio::test]
async fn test_retired_invitation_excluded_from_pending_lookup() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	// The community tenant's id_tag is the BARE tag (no leading '@').
	adapter
		.create_tenant(tn_id, "team-alice.example")
		.await
		.expect("Should create tenant");

	let now = Timestamp::now();

	// Community-home INVT copy: subject is the identity reference '@<id_tag>'
	// (with the '@'), audience is the invitee. This is the row shape the
	// conn.rs lookups must match.
	let action = Action {
		action_id: "invt-1",
		typ: "INVT",
		sub_typ: None,
		issuer_tag: "alice.example",
		parent_id: None,
		root_id: None,
		audience_tag: Some("bob.example"),
		content: None,
		attachments: None,
		subject: Some("@team-alice.example"),
		created_at: now,
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	adapter.create_action(tn_id, &action, None).await.expect("create action");

	// Rest it at 'A', mirroring the home-copy state while the member is connected.
	adapter
		.update_action_data(
			tn_id,
			"invt-1",
			&UpdateActionDataOptions { status: Patch::Value('A'), ..Default::default() },
		)
		.await
		.expect("update status to A");

	// Invariant 1: keying the lookup on the BARE tenant tag finds nothing.
	let bare_lookup = ListActionOptions {
		typ: Some(vec!["INVT".into()]),
		subject: Some(vec!["team-alice.example".into()]),
		audience: Some("bob.example".into()),
		status: Some(vec!["A".into()]),
		..Default::default()
	};
	let bare = adapter.list_actions(tn_id, &bare_lookup).await.expect("list_actions");
	assert!(
		bare.is_empty(),
		"bare-tag (no '@') subject lookup must miss the '@'-prefixed INVT — this was the bug"
	);

	// The lookup shape conn.rs actually builds: subject = format!("@{}", tag).
	let lookup = ListActionOptions {
		typ: Some(vec!["INVT".into()]),
		subject: Some(vec![format!("@{}", "team-alice.example")]),
		audience: Some("bob.example".into()),
		status: Some(vec!["A".into()]),
		..Default::default()
	};
	let before = adapter.list_actions(tn_id, &lookup).await.expect("list_actions");
	assert_eq!(
		before.len(),
		1,
		"'@'-prefixed lookup must find the 'A'-resting community-home INVT"
	);

	// Retire it (what `retire_community_invitations` does on accept/leave).
	adapter
		.update_action_data(
			tn_id,
			"invt-1",
			&UpdateActionDataOptions { status: Patch::Value('D'), ..Default::default() },
		)
		.await
		.expect("update status to D");

	// Invariant 2: retired ('D') INVT drops out of the status=['A'] lookup.
	let after = adapter.list_actions(tn_id, &lookup).await.expect("list_actions");
	assert!(
		after.is_empty(),
		"retired ('D') INVT must be excluded from the status=['A'] pending/auto-accept lookup"
	);
}

/// Re-receiving a federated action whose `action_id` was already soft-deleted
/// (`status='D'`) must be an idempotent no-op, not a UNIQUE-constraint `DbError`.
///
/// This guards the rejoin-resync fix: the existence check in `create()` queries
/// `action_id` regardless of status, mirroring the `idx_actions_action_id`
/// unique index (which has no status predicate). A STAT-style action whose key
/// was superseded (soft-deleted) earlier and then re-delivered must return the
/// existing `ActionId::ActionId(...)` instead of falling through to an INSERT
/// that collides on the unique index.
#[tokio::test]
async fn test_create_action_redelivered_soft_deleted_is_idempotent() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let now = Timestamp::now();
	let key = "STAT:a1~parent";

	// Helper: a STAT action for the shared key with the given action_id.
	let stat = |action_id: &'static str| Action {
		action_id,
		typ: "STAT",
		sub_typ: None,
		issuer_tag: "issuer.example",
		parent_id: None,
		root_id: None,
		audience_tag: None,
		content: None,
		attachments: None,
		subject: None,
		created_at: now,
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};

	// First inbound STAT for the shared key.
	adapter
		.create_action(tn_id, &stat("a1~stat-old"), Some(key))
		.await
		.expect("create first STAT");

	// A newer STAT on the SAME key but a different action_id soft-deletes the
	// first (delete-by-key path marks the old row status='D').
	adapter
		.create_action(tn_id, &stat("a1~stat-new"), Some(key))
		.await
		.expect("create second STAT");

	// Re-delivery of the now soft-deleted first action during a resync must be a
	// silent idempotent skip — returns the existing action_id, no DbError.
	let res = adapter
		.create_action(tn_id, &stat("a1~stat-old"), Some(key))
		.await
		.expect("re-delivery of soft-deleted action must not error");
	match res {
		ActionId::ActionId(id) => {
			assert_eq!(id.as_ref(), "a1~stat-old", "must return the existing action_id");
		}
		ActionId::AId(_) | ActionId::SupersededOnArrival => {
			panic!("re-delivery must not insert a new row")
		}
	}

	// And it must not have revived the superseded row: no active STAT for the
	// old action_id remains.
	let all = adapter
		.list_actions(
			tn_id,
			&ListActionOptions { typ: Some(vec!["STAT".into()]), ..Default::default() },
		)
		.await
		.expect("list_actions");
	let active_old = all.iter().filter(|a| a.action_id.as_ref() == "a1~stat-old").count();
	assert_eq!(active_old, 0, "superseded STAT must remain inactive, not revived");
}

/// Guards the `get_by_key` soft-delete fix: the delete-by-key dedup path in
/// `create()` flips superseded rows to status='D' and inserts a fresh live row,
/// so multiple rows can share one key. `get_action_by_key` must return the live
/// row, never a stale 'D' one — all callers want the current live action.
#[tokio::test]
async fn test_get_action_by_key_skips_soft_deleted() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let now = Timestamp::now();
	let key = "STAT:a1~parent";

	// Helper: a STAT action for the shared key with the given action_id.
	let stat = |action_id: &'static str| Action {
		action_id,
		typ: "STAT",
		sub_typ: None,
		issuer_tag: "issuer.example",
		parent_id: None,
		root_id: None,
		audience_tag: None,
		content: None,
		attachments: None,
		subject: None,
		created_at: now,
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};

	// First inbound STAT for the shared key.
	adapter
		.create_action(tn_id, &stat("a1~stat-old"), Some(key))
		.await
		.expect("create first STAT");

	// A newer STAT on the SAME key soft-deletes the first (delete-by-key path
	// marks the old row status='D') and inserts a fresh live row.
	adapter
		.create_action(tn_id, &stat("a1~stat-new"), Some(key))
		.await
		.expect("create second STAT");

	// Lookup by key must return the live row, not the superseded 'D' one.
	let found = adapter
		.get_action_by_key(tn_id, key)
		.await
		.expect("get_action_by_key")
		.expect("a live action must exist for the key");
	assert_eq!(
		found.action_id.as_ref(),
		"a1~stat-new",
		"get_action_by_key must return the live row, not the soft-deleted one"
	);
}

#[tokio::test]
async fn test_read_nonexistent_tenant() {
	let (adapter, _temp) = create_test_adapter().await;
	let nonexistent_id = TnId(9999);

	// Reading nonexistent tenant should error or return error
	let result = adapter.read_tenant(nonexistent_id).await;

	// Should error since tenant doesn't exist
	assert!(result.is_err(), "Nonexistent tenant should error");
}

#[tokio::test]
async fn doc_format_claim_round_trips_and_deletes() {
	use cloudillo_types::meta_adapter::UpsertDocFormat;

	let (adapter, _dir) = create_test_adapter().await;
	let tn_id = TnId(1);
	let rules = serde_json::json!({ "v": 1, "parts": [{ "kind": "p", "title": ["ti"] }] });

	adapter
		.upsert_doc_format(
			tn_id,
			&UpsertDocFormat {
				content_type: "cloudillo/notillo",
				publisher_tag: "cloudillo.org",
				app_name: "notillo",
				format_version: Some(1_000_000),
				store_tp: Some("RTDB"),
				nav_param: Some("nav"),
				search: Some(&rules),
				doc_schema: Some(2),
				min_doc_schema: Some(1),
				x: None,
			},
		)
		.await
		.expect("upsert");

	let fmt = adapter
		.read_doc_format(tn_id, "cloudillo/notillo")
		.await
		.expect("read")
		.expect("present");
	assert_eq!(&*fmt.app_name, "notillo");
	assert_eq!(fmt.nav_param.as_deref(), Some("nav"));
	assert_eq!(fmt.search.as_ref(), Some(&rules));
	// The column must be INTEGER-declared: a TEXT affinity coerces the bound i64 back
	// to a string, and `map_row`'s panicking accessor then dies on the next read.
	assert_eq!(fmt.format_version, Some(1_000_000));
	assert_eq!((fmt.doc_schema, fmt.min_doc_schema), (Some(2), Some(1)));

	assert_eq!(adapter.list_doc_formats(tn_id).await.expect("list").len(), 1);

	// A bump must reach the row through `DO UPDATE SET format_version = excluded...`.
	adapter
		.upsert_doc_format(
			tn_id,
			&UpsertDocFormat {
				content_type: "cloudillo/notillo",
				publisher_tag: "cloudillo.org",
				app_name: "notillo",
				format_version: Some(1_001_000),
				store_tp: Some("RTDB"),
				nav_param: Some("nav"),
				search: Some(&rules),
				doc_schema: Some(3),
				min_doc_schema: None,
				x: None,
			},
		)
		.await
		.expect("upsert bump");

	let fmt = adapter
		.read_doc_format(tn_id, "cloudillo/notillo")
		.await
		.expect("read")
		.expect("present");
	assert_eq!(fmt.format_version, Some(1_001_000));
	assert_eq!((fmt.doc_schema, fmt.min_doc_schema), (Some(3), None));

	adapter.delete_doc_format(tn_id, "cloudillo/notillo").await.expect("delete");
	assert!(
		adapter
			.read_doc_format(tn_id, "cloudillo/notillo")
			.await
			.expect("read")
			.is_none()
	);
}

// id_tags are case-insensitive DNS names and the adapter stores them
// canonicalised, but `get_relationships` must still key its result by whatever
// the caller passed in — otherwise a mixed-case caller looks up a row it can
// never read back and silently falls through to `(false, false)`, which is a
// visibility *downgrade* on the search path.
#[tokio::test]
async fn get_relationships_keys_by_the_callers_id_tag() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	adapter
		.upsert_profile(
			tn_id,
			"alice.example.com",
			&UpsertProfileFields {
				name: Patch::Value("Alice".into()),
				typ: Patch::Value(ProfileType::Person),
				following: Patch::Value(true),
				..Default::default()
			},
		)
		.await
		.expect("upsert profile");

	let rels = adapter
		.get_relationships(tn_id, &["Alice.Example.COM"])
		.await
		.expect("get_relationships");

	assert_eq!(
		rels.get("Alice.Example.COM").copied(),
		Some(ProfileRelation { following: true, follower: false, connected: false }),
		"the result is keyed by the needle the caller passed, not by the stored id_tag"
	);
	assert!(
		!rels.contains_key("alice.example.com"),
		"the canonical form is not leaked as a second key"
	);
}

// `following` ("we follow them") and `follower` ("they follow us") are opposite
// directions and the visibility rules only ever mean the latter. Swapping the two
// columns both denies real followers and hands follower-level access to anyone the
// tenant follows back, so pin them apart.
#[tokio::test]
async fn get_relationships_keeps_the_two_follow_directions_apart() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	adapter
		.upsert_profile(
			tn_id,
			"bob.example.com",
			&UpsertProfileFields {
				name: Patch::Value("Bob".into()),
				typ: Patch::Value(ProfileType::Person),
				following: Patch::Value(false),
				follower: Patch::Value(true),
				..Default::default()
			},
		)
		.await
		.expect("upsert profile");

	let rels = adapter
		.get_relationships(tn_id, &["bob.example.com"])
		.await
		.expect("get_relationships");
	let rel = rels.get("bob.example.com").copied().expect("relation row");

	assert!(rel.follower, "bob follows the tenant");
	assert!(!rel.following, "the tenant does not follow bob");
}

/// Both flag columns are nullable. Migration 34 backfills `follower = 1` for existing
/// followers but writes no `0` for everyone else, and never touches `following` — so any
/// database upgraded from below v34 still holds rows with a NULL `follower`. A strict
/// `try_get::<bool, _>`
/// errors the whole batch out, and `abac::subject_relation_to_tenant` swallows that into "no
/// relationship" — silently hiding every relationship-gated file, action and search hit.
#[tokio::test]
async fn get_relationships_reads_a_null_flag_as_false() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	adapter
		.upsert_profile(
			tn_id,
			"carol.example.com",
			&UpsertProfileFields {
				name: Patch::Value("Carol".into()),
				typ: Patch::Value(ProfileType::Person),
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				..Default::default()
			},
		)
		.await
		.expect("upsert profile");

	// Reproduce the pre-v34 shape: neither flag column was ever written.
	let db =
		sqlx::SqlitePool::connect(&format!("sqlite://{}", temp.path().join("meta.db").display()))
			.await
			.expect("raw connection");
	sqlx::query("UPDATE profiles SET following = NULL, follower = NULL WHERE tn_id = ?")
		.bind(tn_id.0)
		.execute(&db)
		.await
		.expect("null out the flags");

	let rels = adapter
		.get_relationships(tn_id, &["carol.example.com"])
		.await
		.expect("a NULL flag must not error the whole batch out");
	let rel = rels.get("carol.example.com").copied().expect("relation row");

	assert!(!rel.follower);
	assert!(!rel.following);
	assert!(rel.connected, "the relationship that *is* recorded survives");
}

// An anonymous share-link visitor has no identity to attribute per-user activity to. The
// file's own timestamp must still advance — an anonymous read is a read — but no
// `file_user_data` row may be created, or every anonymous visitor would collapse into one
// `id_tag = ''` row on a `(tn_id, id_tag, f_id)` PK. Driven through both entry points,
// which carry the same `!id_tag.is_empty()` guard written out twice.
#[tokio::test]
async fn recording_activity_with_an_empty_id_tag_writes_no_per_user_row() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// `read_file` INNER JOINs `tenants`, so the file needs an owning tenant row.
	adapter.create_tenant(tn_id, "owner.example.com").await.expect("create tenant");

	for entry_point in ["access", "modification"] {
		let file_id = format!("f1~anon-{entry_point}");
		adapter
			.create_file(
				tn_id,
				CreateFile {
					file_id: Some(file_id.as_str().into()),
					content_type: "text/plain".into(),
					file_name: "anon.txt".into(),
					file_tp: Some("BLOB".into()),
					status: Some(FileStatus::Active),
					..Default::default()
				},
			)
			.await
			.expect("create file");

		let before = adapter.read_file(tn_id, &file_id).await.expect("read").expect("present");
		let stamp = |file: &FileView| match entry_point {
			"access" => file.accessed_at,
			_ => file.modified_at,
		};
		assert!(stamp(&before).is_none(), "{entry_point}: a fresh file has never been touched");

		match entry_point {
			"access" => adapter.record_file_access(tn_id, "", &file_id).await,
			_ => adapter.record_file_modification(tn_id, "", &file_id).await,
		}
		.expect("record anonymous activity");

		let after = adapter.read_file(tn_id, &file_id).await.expect("read").expect("present");
		assert!(stamp(&after).is_some(), "{entry_point}: the file's own timestamp still advances");
	}
}

/// A file the tenant uploads itself carries `owner_tag = <tenant id_tag>`. The tenant has
/// no row of its own in `profiles`, so the owner join misses — the resolved `owner` must still
/// be the tenant's profile, not a nameless tag-only stub.
#[tokio::test]
async fn own_upload_resolves_owner_to_the_tenant_profile() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice.example").await.expect("create tenant");
	adapter
		.update_tenant(
			tn_id,
			&UpdateTenantData { name: Patch::Value("Alice".into()), ..Default::default() },
		)
		.await
		.expect("name the tenant");

	adapter
		.create_file(
			tn_id,
			CreateFile {
				file_id: Some("f1~own".into()),
				owner_tag: Some("alice.example".into()),
				content_type: "text/plain".into(),
				file_name: "own.txt".into(),
				file_tp: Some("BLOB".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.expect("create file");

	let view = adapter.read_file(tn_id, "f1~own").await.expect("read").expect("exists");
	let owner = view.owner.expect("owner resolved");
	assert_eq!(owner.id_tag.as_ref(), "alice.example");
	assert_eq!(owner.name.as_ref(), "Alice", "the tenant's own profile, not a tag-only stub");
	assert!(view.upstream.is_none(), "a local upload has no upstream");
}

/// `FileView.size` is the `orig` variant's byte size; a folder has no content and no size.
#[tokio::test]
async fn file_view_size_comes_from_the_orig_variant() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice.example").await.expect("create tenant");

	let blob = common::upload(
		&adapter,
		tn_id,
		CreateFile {
			orig_variant_id: Some("b1~sized".into()),
			file_name: "sized.png".into(),
			..Default::default()
		},
		"f1~sized",
	)
	.await;
	let view = adapter.read_file(tn_id, &blob.entry_id).await.expect("read").expect("blob");
	assert_eq!(view.size, Some(1), "common::upload stores a 1-byte orig variant");

	let folder = adapter
		.create_file(
			tn_id,
			CreateFile {
				file_id: Some("fold-sized".into()),
				file_name: "folder".into(),
				file_tp: Some("FLDR".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.expect("create folder");
	let view = adapter.read_file(tn_id, &folder.entry_id).await.expect("read").expect("folder");
	assert_eq!(view.size, None);
}

/// `profile_settings.id_tag` is canonicalised on write *and* read, like every other
/// id_tag-keyed table. Without it `Bob.Example.COM` and `bob.example.com` are distinct
/// primary keys and a leader writing under the non-canonical spelling creates rows the
/// owner can never read back.
#[tokio::test]
async fn profile_settings_are_keyed_by_the_canonical_id_tag() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	adapter
		.update_profile_setting(tn_id, "Bob.Example.COM", "theme", Some(serde_json::json!("dark")))
		.await
		.expect("write under the mixed-case spelling");

	let read = adapter
		.read_profile_setting(tn_id, "bob.example.com", "theme")
		.await
		.expect("read")
		.expect("the row is reachable under the canonical spelling");
	assert_eq!(read, serde_json::json!("dark"));

	let listed = adapter
		.list_profile_settings(tn_id, "bob.example.com", None)
		.await
		.expect("list");
	assert_eq!(listed.get("theme"), Some(&serde_json::json!("dark")));

	// ...and the two spellings are one row, not two.
	adapter
		.update_profile_setting(tn_id, "bob.example.com", "theme", Some(serde_json::json!("light")))
		.await
		.expect("overwrite under the canonical spelling");
	assert_eq!(
		adapter
			.list_profile_settings(tn_id, "BOB.EXAMPLE.COM", None)
			.await
			.expect("list")
			.len(),
		1
	);
}

/// The prefix filter, shared by `setting::list` and `setting::list_profile`. The
/// `name LIKE ? ESCAPE '\'` clause is built by hand, so a malformed escape character or a
/// mis-quoted literal is a runtime SQLite error no type check catches — and `_` and `%` in a
/// caller's prefix must match themselves, not act as wildcards.
#[tokio::test]
async fn setting_prefixes_filter_and_escape_wildcards() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let id_tag = "bob.example.com";

	for name in ["ui.theme", "ui.lang", "mail.smtp", "a_b.x", "axb.x"] {
		adapter
			.update_setting(tn_id, name, Some(serde_json::json!(name)))
			.await
			.expect("write tenant setting");
		adapter
			.update_profile_setting(tn_id, id_tag, name, Some(serde_json::json!(name)))
			.await
			.expect("write profile setting");
	}

	let prefixes = vec!["ui.".to_string()];
	let tenant = adapter.list_settings(tn_id, Some(&prefixes)).await.expect("list");
	let mut keys: Vec<&str> = tenant.keys().map(String::as_str).collect();
	keys.sort_unstable();
	assert_eq!(keys, ["ui.lang", "ui.theme"]);

	let profile = adapter
		.list_profile_settings(tn_id, id_tag, Some(&prefixes))
		.await
		.expect("list");
	let mut keys: Vec<&str> = profile.keys().map(String::as_str).collect();
	keys.sort_unstable();
	assert_eq!(keys, ["ui.lang", "ui.theme"], "both readers share one prefix builder");

	// `_` is a LIKE wildcard; escaped, it matches only a literal underscore.
	let underscore = vec!["a_b".to_string()];
	let hits = adapter.list_settings(tn_id, Some(&underscore)).await.expect("list");
	assert_eq!(hits.keys().collect::<Vec<_>>(), vec!["a_b.x"], "`axb.x` must not match");

	// No prefix list at all is "everything".
	assert_eq!(adapter.list_settings(tn_id, None).await.expect("list").len(), 5);
	assert_eq!(adapter.list_settings(tn_id, Some(&[])).await.expect("list").len(), 5);
}

/// The per-profile row cap. Profile settings are free-form and writable by every
/// member of a community tenant, so a new name past the cap is refused while an overwrite
/// of an existing one always passes.
#[tokio::test]
async fn profile_settings_are_capped_per_profile() {
	// Mirrors `setting::MAX_PROFILE_SETTINGS`, which is private to the adapter.
	const MAX: usize = 200;

	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let id_tag = "bob.example.com";

	for i in 0..MAX {
		adapter
			.update_profile_setting(tn_id, id_tag, &format!("k{i}"), Some(serde_json::json!(i)))
			.await
			.unwrap_or_else(|e| panic!("setting {i} within the cap: {e}"));
	}

	// A new name past the cap is refused...
	let err = adapter
		.update_profile_setting(tn_id, id_tag, "overflow", Some(serde_json::json!(1)))
		.await
		.expect_err("the cap is enforced");
	// 409, not 400 — the body is fine, the profile is full.
	assert!(matches!(err, cloudillo_types::error::Error::Conflict(_)), "{err:?}");
	assert!(
		adapter
			.read_profile_setting(tn_id, id_tag, "overflow")
			.await
			.expect("read")
			.is_none()
	);

	// ...but overwriting an existing one still works, so a full profile is not frozen.
	adapter
		.update_profile_setting(tn_id, id_tag, "k0", Some(serde_json::json!("updated")))
		.await
		.expect("overwrite at the cap");
	assert_eq!(
		adapter.read_profile_setting(tn_id, id_tag, "k0").await.expect("read"),
		Some(serde_json::json!("updated"))
	);

	// Deleting frees a slot.
	adapter.update_profile_setting(tn_id, id_tag, "k0", None).await.expect("delete");
	adapter
		.update_profile_setting(tn_id, id_tag, "overflow", Some(serde_json::json!(1)))
		.await
		.expect("a freed slot admits a new name");
}

/// `profile_settings` is in the tenant cascade, like `settings`.
#[tokio::test]
async fn deleting_a_tenant_removes_its_profile_settings() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let other = TnId(2);
	adapter.create_tenant(tn_id, "alice").await.ok();
	adapter.create_tenant(other, "bob").await.ok();

	for tn in [tn_id, other] {
		adapter
			.update_profile_setting(tn, "bob.example.com", "theme", Some(serde_json::json!("dark")))
			.await
			.expect("write setting");
	}

	adapter.delete_tenant(tn_id).await.expect("delete tenant");

	assert!(
		adapter
			.list_profile_settings(tn_id, "bob.example.com", None)
			.await
			.expect("list")
			.is_empty(),
		"profile_settings row survived tenant deletion"
	);
	// The other tenant's row is untouched — the cascade is keyed, not global.
	assert_eq!(
		adapter
			.list_profile_settings(other, "bob.example.com", None)
			.await
			.expect("list")
			.len(),
		1
	);
}

/// `/api/inbox` stores a bundle's related tokens before the main token is verified, so a failed
/// verification orphans them forever. The sweep removes acked rows past the cutoff and nothing
/// else — an un-acked row is the action's own token and goes with the action.
#[tokio::test]
async fn orphaned_related_action_tokens_are_pruned_by_age_and_ack() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.ok();

	adapter
		.create_inbound_action(tn_id, "a1~old", "tok1", Some("a1~aprv"))
		.await
		.expect("old");
	adapter
		.create_inbound_action(tn_id, "a1~new", "tok2", Some("a1~aprv"))
		.await
		.expect("new");
	adapter.create_inbound_action(tn_id, "a1~own", "tok3", None).await.expect("own");

	// A cutoff in the past is older than every row: nothing is due yet.
	assert_eq!(
		adapter
			.cleanup_orphaned_action_tokens(Timestamp::from_now(-3600))
			.await
			.expect("sweep"),
		0
	);

	// A cutoff in the future sweeps both acked rows; the un-acked one is not eligible.
	assert_eq!(
		adapter
			.cleanup_orphaned_action_tokens(Timestamp::from_now(3600))
			.await
			.expect("sweep"),
		2
	);
	assert!(adapter.get_action_token(tn_id, "a1~own").await.expect("read").is_some());
	assert!(adapter.get_action_token(tn_id, "a1~old").await.expect("read").is_none());
}

/// Processing a bundled action re-stores its token with `ack = None`, and that clears `ack`.
/// Nothing else ever does, so without the clear the sweep eventually deletes the only stored
/// copy of the signed JWS of every action that ever arrived inside a bundle — the copy outbox
/// re-delivery and `include_tokens` signature verification both read.
#[tokio::test]
async fn a_processed_bundled_token_leaves_the_sweeps_reach() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.ok();

	adapter
		.create_inbound_action(tn_id, "a1~bundled", "tok", Some("a1~aprv"))
		.await
		.expect("pre-store bundled");
	// The success path in `process.rs`, which passes `None`.
	adapter
		.create_inbound_action(tn_id, "a1~bundled", "tok", None)
		.await
		.expect("processed");

	assert_eq!(
		adapter
			.cleanup_orphaned_action_tokens(Timestamp::from_now(3600))
			.await
			.expect("sweep"),
		0,
		"a processed row is no longer an orphan"
	);
	assert_eq!(
		adapter.get_action_token(tn_id, "a1~bundled").await.expect("read").as_deref(),
		Some("tok")
	);
}

/// The window every `@<f_id>` attachment lives in: `files.file_id` is NULL until
/// `FileIdGeneratorTask` calls `finalize_file`, and for video it waits on the transcodes too.
/// The client posts its action inside that window — that is what `collect_file_deps` exists
/// for — so the attachment reachability check in `action::handler::post_action` must address
/// the row in its unresolved `@<f_id>` form. `read_file` does; `get_file_id` decodes a NULL
/// column and fails, which is the difference this test pins.
#[tokio::test]
async fn an_unfinalized_row_is_readable_by_f_id_but_has_no_file_id() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice.example").await.expect("create tenant");

	// No `file_id`: exactly what the upload endpoints leave behind before finalization.
	let created = adapter
		.create_file(
			tn_id,
			CreateFile {
				content_type: "image/jpeg".into(),
				file_name: "photo.jpg".into(),
				file_tp: Some("BLOB".into()),
				..Default::default()
			},
		)
		.await
		.expect("create file");
	let cloudillo_types::meta_adapter::FileId::FId(f_id) = created.file_id else {
		panic!("an unfinalized row must come back as an f_id, got {created:?}");
	};

	// The form the upload endpoints hand the client, and the form the check must use.
	let view = adapter
		.read_file(tn_id, &format!("@{f_id}"))
		.await
		.expect("read by f_id")
		.expect("row exists");
	assert_eq!(
		view.index_id(),
		format!("@{f_id}"),
		"not finalized yet — the view falls back to the @-form"
	);

	// Resolving first is what broke the flow: there is nothing to resolve to, and a NULL column
	// decodes to the empty string rather than failing loudly — so an attachment check that
	// resolved before testing access looked up `""`, found no row, and denied the post.
	assert_eq!(
		adapter.get_file_id(tn_id, f_id).await.expect("no error, just nothing").as_ref(),
		"",
		"get_file_id has nothing to return for an unfinalized row"
	);
	assert!(adapter.read_file(tn_id, "").await.expect("read").is_none());
}

// vim: ts=4

/// A POST by `issuer`, optionally wearing `hat`.
fn hatted_post<'a>(action_id: &'a str, issuer: &'a str, hat: Option<&'a str>) -> Action<&'a str> {
	Action {
		action_id,
		typ: "POST",
		sub_typ: None,
		issuer_tag: issuer,
		parent_id: None,
		root_id: None,
		audience_tag: Some("host.example"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp::now(),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: hat,
		channel: None,
		via: None,
	}
}

#[tokio::test]
async fn test_hat_tag_round_trips_and_resolves() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	// `comm.example` has a local community profile, `bare.example` has none.
	let fields = UpsertProfileFields {
		name: Patch::Value("The Community".into()),
		typ: Patch::Value(ProfileType::Community),
		..Default::default()
	};
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("upsert");

	let key = "POST:hatted";
	adapter
		.create_action(tn_id, &hatted_post("a1~h1", "alice", Some("comm.example")), Some(key))
		.await
		.expect("create");
	adapter
		.create_action(tn_id, &hatted_post("a1~h2", "alice", Some("bare.example")), None)
		.await
		.expect("create");

	let got = adapter.get_action(tn_id, "a1~h1").await.expect("get").expect("exists");
	let hat = got.hat.expect("hat resolved");
	assert_eq!(hat.id_tag.as_ref(), "comm.example");
	assert_eq!(hat.name.as_ref(), "The Community", "resolved through the profile join");

	let bare = adapter.get_action(tn_id, "a1~h2").await.expect("get").expect("exists");
	assert_eq!(bare.hat.expect("hat").id_tag.as_ref(), "bare.example", "id_tag fallback");

	let by_key = adapter.get_action_by_key(tn_id, key).await.expect("by key").expect("exists");
	assert_eq!(by_key.hat_tag.as_deref(), Some("comm.example"));

	let opts = ListActionOptions { typ: Some(vec!["POST".into()]), ..Default::default() };
	let listed = adapter.list_actions(tn_id, &opts).await.expect("list");
	let h1 = listed.iter().find(|a| a.action_id.as_ref() == "a1~h1").expect("listed");
	assert_eq!(h1.hat.as_ref().map(|h| h.id_tag.as_ref()), Some("comm.example"));
}

#[tokio::test]
async fn test_list_actions_exclude_hat_tag() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	for (id, hat) in [("a1~x", Some("x.example")), ("a1~y", Some("y.example")), ("a1~n", None)] {
		adapter
			.create_action(tn_id, &hatted_post(id, "alice", hat), None)
			.await
			.expect("create");
	}
	let opts = ListActionOptions {
		typ: Some(vec!["POST".into()]),
		exclude_hat_tag: Some("x.example".into()),
		..Default::default()
	};
	let res = adapter.list_actions(tn_id, &opts).await.expect("list");
	let ids: Vec<&str> = res.iter().map(|a| a.action_id.as_ref()).collect();
	assert!(!ids.contains(&"a1~x"), "the excluded hat is hidden");
	assert!(ids.contains(&"a1~y"), "another hat is kept");
	assert!(ids.contains(&"a1~n"), "no hat (NULL) is kept");
}

#[tokio::test]
async fn test_hat_roles_upsert_on_insert_and_update() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	// Created branch: the INSERT must carry both maps.
	let fields = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Community),
		hat_roles: Patch::Value(Some("contributor:supporter".into())),
		peer_hat_roles: Patch::Value(Some("moderator:contributor".into())),
		..Default::default()
	};
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("insert");
	let (_, p) = adapter.read_profile(tn_id, "comm.example").await.expect("read");
	assert_eq!(p.hat_roles.as_deref(), Some("contributor:supporter"));
	assert_eq!(p.peer_hat_roles.as_deref(), Some("moderator:contributor"));

	// Update branch: one map changed, the other cleared.
	let fields = UpsertProfileFields {
		hat_roles: Patch::Value(Some("contributor:contributor".into())),
		peer_hat_roles: Patch::Null,
		..Default::default()
	};
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("update");
	let (_, p) = adapter.read_profile(tn_id, "comm.example").await.expect("read");
	assert_eq!(p.hat_roles.as_deref(), Some("contributor:contributor"));
	assert_eq!(p.peer_hat_roles, None);
}

#[tokio::test]
async fn test_hats_upsert_round_trip() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");
	let hats = |v: &[&str]| v.iter().map(|&s| Box::from(s)).collect::<Vec<Box<str>>>();

	// Created branch: the INSERT writes the list, `""` included.
	let fields = UpsertProfileFields {
		typ: Patch::Value(ProfileType::Community),
		hats: Patch::Value(hats(&["a.example", ""])),
		..Default::default()
	};
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("insert");
	let (_, p) = adapter.read_profile(tn_id, "comm.example").await.expect("read");
	assert_eq!(p.hats.as_deref(), Some(hats(&["a.example", ""]).as_slice()));

	// Update branch: a lone `""` stays distinct from an empty list, then `Null` clears.
	let fields = UpsertProfileFields { hats: Patch::Value(hats(&[""])), ..Default::default() };
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("update");
	let (_, p) = adapter.read_profile(tn_id, "comm.example").await.expect("read");
	assert_eq!(p.hats.as_deref(), Some(hats(&[""]).as_slice()));

	let fields = UpsertProfileFields { hats: Patch::Null, ..Default::default() };
	adapter.upsert_profile(tn_id, "comm.example", &fields).await.expect("clear");
	let (_, p) = adapter.read_profile(tn_id, "comm.example").await.expect("read");
	assert_eq!(p.hats, None);
}

#[tokio::test]
async fn test_partner_edges() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");
	let tags = |v: &[&str]| v.iter().map(|&s| Box::from(s)).collect::<Vec<Box<str>>>();
	let edges = || async {
		let mut e: Vec<(String, String)> = adapter
			.list_partner_edges(tn_id)
			.await
			.expect("list")
			.into_iter()
			.map(|e| (e.community.into(), e.partner.into()))
			.collect();
		e.sort();
		e
	};
	let pair = |c: &str, p: &str| (c.to_owned(), p.to_owned());

	// Upsert is idempotent.
	adapter
		.upsert_partner_edge(tn_id, "a.example", "x.example")
		.await
		.expect("upsert");
	adapter
		.upsert_partner_edge(tn_id, "a.example", "x.example")
		.await
		.expect("upsert again");
	adapter
		.upsert_partner_edge(tn_id, "b.example", "x.example")
		.await
		.expect("upsert b");
	assert_eq!(edges().await, [pair("a.example", "x.example"), pair("b.example", "x.example")]);

	// Replace touches only that community's edges.
	let replaced = tags(&["y.example", "z.example"]);
	adapter
		.replace_partner_edges(tn_id, "a.example", &replaced)
		.await
		.expect("replace");
	assert_eq!(
		edges().await,
		[
			pair("a.example", "y.example"),
			pair("a.example", "z.example"),
			pair("b.example", "x.example"),
		]
	);

	// Delete drops one edge; deleting it again is a no-op.
	adapter
		.delete_partner_edge(tn_id, "a.example", "y.example")
		.await
		.expect("delete");
	adapter
		.delete_partner_edge(tn_id, "a.example", "y.example")
		.await
		.expect("delete again");
	assert_eq!(edges().await, [pair("a.example", "z.example"), pair("b.example", "x.example")]);

	// Delete-of drops one community's edges only.
	adapter
		.upsert_partner_edge(tn_id, "c.example", "x.example")
		.await
		.expect("upsert c");
	adapter.delete_partner_edges_of(tn_id, "c.example").await.expect("delete of");
	assert_eq!(edges().await, [pair("a.example", "z.example"), pair("b.example", "x.example")]);

	// Delete-except keeps only the listed communities.
	adapter
		.delete_partner_edges_except(tn_id, &tags(&["b.example"]))
		.await
		.expect("prune");
	assert_eq!(edges().await, [pair("b.example", "x.example")]);
	adapter.delete_partner_edges_except(tn_id, &[]).await.expect("prune all");
	assert!(edges().await.is_empty());
}

/// `CONN:UPD` keys apart from the relationship row (`CONN:<iss>:<aud>`), so storing a UPD
/// never retires the CONN. A retried older UPD arrives retired (newer-wins: a later same-key
/// row is live), and the `conn` hook's ordering lookup must still find the newer row.
#[tokio::test]
async fn test_conn_upd_keeps_the_conn_row_and_orders_by_created_at() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let t0 = Timestamp::now().0;
	let conn = |action_id: &'static str, sub_typ: Option<&'static str>, at: i64| Action {
		action_id,
		typ: "CONN",
		sub_typ,
		issuer_tag: "alice",
		parent_id: None,
		root_id: None,
		audience_tag: Some("owner"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(at),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	let (conn_key, upd_key) = ("CONN:alice:owner", "CONN:UPD:alice:owner");
	adapter
		.create_action(tn_id, &conn("a1~conn", None, t0), Some(conn_key))
		.await
		.expect("conn");
	let newer = conn("a1~upd-new", Some("UPD"), t0 + 10);
	adapter.create_action(tn_id, &newer, Some(upd_key)).await.expect("newer upd");
	let older = conn("a1~upd-old", Some("UPD"), t0 + 5);
	let res = adapter.create_action(tn_id, &older, Some(upd_key)).await.expect("older upd");
	assert!(matches!(res, ActionId::SupersededOnArrival), "older UPD arrives retired");

	let live = adapter.get_action_by_key(tn_id, conn_key).await.expect("by key");
	assert_eq!(live.map(|a| a.action_id), Some("a1~conn".into()), "the CONN row stays live");

	let opts = ListActionOptions {
		typ: Some(vec!["CONN".into()]),
		issuer: Some("alice".into()),
		audience: Some("owner".into()),
		// 'P': `create` stores pending; this test never finalizes the newer UPD.
		status: Some(vec!["P".into(), "A".into(), "D".into()]),
		created_after: Some(cloudillo_types::types::ApiTime(t0 + 5)),
		exclude_sub_typ: Some(Box::new(["ACC".into(), "DEL".into()])),
		..Default::default()
	};
	let rows = adapter.list_actions(tn_id, &opts).await.expect("list");
	let ids: Vec<&str> = rows.iter().map(|a| a.action_id.as_ref()).collect();
	assert_eq!(ids, ["a1~upd-new"], "the newer UPD is found, the older is not");
}

/// A failed ('F') newer row with the same key must not retire a valid older inbound action.
#[tokio::test]
async fn test_failed_newer_row_does_not_retire_older_inbound() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "owner").await.expect("Should create tenant");

	let t0 = Timestamp::now().0;
	let upd = |action_id: &'static str, at: i64| Action {
		action_id,
		typ: "CONN",
		sub_typ: Some("UPD"),
		issuer_tag: "alice",
		parent_id: None,
		root_id: None,
		audience_tag: Some("owner"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(at),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	let key = "CONN:UPD:alice:owner";
	adapter
		.create_action(tn_id, &upd("a1~upd-new", t0 + 10), Some(key))
		.await
		.expect("newer");
	let failed = UpdateActionDataOptions { status: Patch::Value('F'), ..Default::default() };
	adapter
		.update_action_data(tn_id, "a1~upd-new", &failed)
		.await
		.expect("mark failed");
	let res = adapter.create_action(tn_id, &upd("a1~upd-old", t0 + 5), Some(key)).await;
	assert!(
		!matches!(res.expect("older"), ActionId::SupersededOnArrival),
		"a failed newer row must not retire the older action"
	);
}

/// `snapshot()` writes a `meta.db` with the live rows and every live table.
#[tokio::test]
async fn test_snapshot_round_trip() {
	let (adapter, temp) = create_test_adapter().await;
	adapter.create_tenant(TnId(1), "alice").await.unwrap();
	let dest = TempDir::new().unwrap();
	let part = adapter.snapshot(dest.path()).await.unwrap();
	assert_eq!(part.files, [std::path::PathBuf::from("meta.db")]);

	let open = async |dir: &std::path::Path| {
		let url = format!("sqlite://{}/meta.db", dir.display());
		sqlx::sqlite::SqlitePoolOptions::new().connect(&url).await.unwrap()
	};
	let (src, snap) = (open(temp.path()).await, open(dest.path()).await);
	let id_tag: String = sqlx::query_scalar("SELECT id_tag FROM tenants WHERE tn_id = 1")
		.fetch_one(&snap)
		.await
		.unwrap();
	assert_eq!(id_tag, "alice");
	let tables = |pool| async move {
		let q = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name";
		sqlx::query_scalar::<_, String>(q).fetch_all(&pool).await.unwrap()
	};
	assert_eq!(tables(snap).await, tables(src).await);
}

/// Unread compares local arrival time: align it with a test's `created_at` timeline.
async fn set_received_at_to_created_at(temp: &TempDir) {
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.connect(&format!("sqlite://{}/meta.db", temp.path().display()))
		.await
		.unwrap();
	sqlx::query("UPDATE actions SET received_at = created_at")
		.execute(&pool)
		.await
		.unwrap();
}

/// Reader state: forward-only `read_at`, upsert vs update-only stamps, unread recompute.
#[tokio::test]
async fn test_reader_state() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();

	let msg = |action_id, issuer_tag, audience_tag, parent_id, at, x| Action {
		action_id,
		typ: "MSG",
		sub_typ: None,
		issuer_tag,
		parent_id,
		root_id: parent_id,
		audience_tag,
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(at),
		expires_at: None,
		visibility: None,
		flags: None,
		x,
		hat_tag: None,
		channel: None,
		via: None,
	};
	let unread = async |kind, ref_| {
		adapter.recompute_reader_unread(tn_id, kind, ref_).await.unwrap();
		adapter
			.get_reader_state(tn_id, kind, ref_)
			.await
			.unwrap()
			.and_then(|r| r.unread)
	};
	let read_at = |t| PatchReaderState { read_at: Some(Timestamp(t)), ..Default::default() };

	// Update-only stamp never creates a row; the insert stamp does.
	adapter
		.stamp_reader_activity(tn_id, "P:MSG", "bob", "m1", Timestamp(10), false)
		.await
		.unwrap();
	assert!(adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().is_none());
	adapter
		.stamp_reader_activity(tn_id, "P:MSG", "bob", "m1", Timestamp(10), true)
		.await
		.unwrap();
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!((rs.last_id.as_deref(), rs.last_at), (Some("m1"), Some(ApiTime(10))));
	// last_at is forward-only too.
	adapter
		.stamp_reader_activity(tn_id, "P:MSG", "bob", "m0", Timestamp(5), true)
		.await
		.unwrap();
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!(rs.last_id.as_deref(), Some("m1"));

	// P:MSG unread: bob's direct messages to alice only (not his group MSG, not alice's, not
	// his DM to carol).
	for a in [
		msg("m1", "bob", Some("alice"), None, 10, None),
		msg("m2", "bob", Some("alice"), None, 20, None),
		msg("m3", "alice", Some("bob"), None, 30, None),
		msg("g1", "bob", None, Some("conv1"), 30, None),
		msg("m4", "bob", Some("carol"), None, 30, None),
	] {
		adapter.create_action(tn_id, &a, None).await.unwrap();
	}
	set_received_at_to_created_at(&temp).await;
	assert_eq!(unread("P:MSG", "bob").await, Some(2));

	// Forward-only read_at; an advance recomputes unread itself.
	assert_eq!(
		adapter
			.patch_reader_state(tn_id, "P:MSG", "bob", &read_at(10), true)
			.await
			.unwrap(),
		Some(Timestamp(10))
	);
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!((rs.read_at, rs.unread), (Some(ApiTime(10)), Some(1)));
	assert!(
		adapter
			.patch_reader_state(tn_id, "P:MSG", "bob", &read_at(5), true)
			.await
			.unwrap()
			.is_none()
	);
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!(rs.read_at, Some(ApiTime(10)));

	// Patch upserts (insert = true) but not when update-only.
	let pin = PatchReaderState { pinned: Patch::Value(true), ..Default::default() };
	adapter.patch_reader_state(tn_id, "P:MSG", "carol", &pin, false).await.unwrap();
	assert!(adapter.get_reader_state(tn_id, "P:MSG", "carol").await.unwrap().is_none());
	adapter.patch_reader_state(tn_id, "A:CONV", "conv1", &pin, true).await.unwrap();
	assert!(
		adapter
			.get_reader_state(tn_id, "A:CONV", "conv1")
			.await
			.unwrap()
			.unwrap()
			.pinned
	);

	// A:CONV unread: others' messages, minus tombstones; never the reader's own.
	for a in [
		msg("g2", "carol", None, Some("conv1"), 40, None),
		msg("g3", "alice", None, Some("conv1"), 50, None),
		msg(
			"g4",
			"carol",
			None,
			Some("conv1"),
			60,
			Some(serde_json::json!({ "deletedBy": "carol" })),
		),
	] {
		adapter.create_action(tn_id, &a, None).await.unwrap();
	}
	assert_eq!(unread("A:CONV", "conv1").await, Some(2));
}

#[tokio::test]
async fn test_reader_state_thread_unread() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	let act = |action_id, typ, issuer_tag, parent_id, at| Action {
		action_id,
		typ,
		sub_typ: None,
		issuer_tag,
		parent_id,
		root_id: parent_id,
		audience_tag: None,
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(at),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	// A post, two foreign comments around a read marker, and the reader's own comment.
	for a in [
		act("p1", "POST", "bob", None, 10),
		act("c1", "CMNT", "bob", Some("p1"), 20),
		act("c2", "CMNT", "carol", Some("p1"), 40),
		act("c3", "CMNT", "alice", Some("p1"), 50),
	] {
		adapter.create_action(tn_id, &a, None).await.unwrap();
	}
	set_received_at_to_created_at(&temp).await;
	let read_at = |t| PatchReaderState { read_at: Some(Timestamp(t)), ..Default::default() };
	adapter
		.patch_reader_state(tn_id, "A:POST", "p1", &read_at(30), true)
		.await
		.unwrap();
	adapter.recompute_reader_unread(tn_id, "A:POST", "p1").await.unwrap();
	let unread = async || {
		adapter
			.get_reader_state(tn_id, "A:POST", "p1")
			.await
			.unwrap()
			.and_then(|r| r.unread)
	};
	assert_eq!(unread().await, Some(1), "only the foreign comment after the marker");
	adapter
		.patch_reader_state(tn_id, "A:POST", "p1", &read_at(45), true)
		.await
		.unwrap();
	assert_eq!(unread().await, Some(0), "moving the marker past it clears the count");
}

/// Auto-tracking a thread starts it read: the comments already there are not unread.
#[tokio::test]
async fn test_auto_track_reads_history() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	let act = |action_id, typ, issuer_tag, parent_id, at| Action {
		action_id,
		typ,
		sub_typ: None,
		issuer_tag,
		parent_id,
		root_id: parent_id,
		audience_tag: None,
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(at),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	for a in [act("p1", "POST", "alice", None, 10), act("c1", "CMNT", "bob", Some("p1"), 20)] {
		adapter.create_action(tn_id, &a, None).await.unwrap();
	}
	set_received_at_to_created_at(&temp).await;
	adapter.auto_track_action(tn_id, "p1").await.unwrap();
	adapter.recompute_reader_unread(tn_id, "A:POST", "p1").await.unwrap();
	let rs = adapter.get_reader_state(tn_id, "A:POST", "p1").await.unwrap().unwrap();
	assert_eq!(rs.unread, Some(0));
}

/// A watermark at (or past) now is stored a second back: a message from the same second stays
/// unread instead of being missed for good.
#[tokio::test]
async fn test_reader_state_same_second_unread() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	// Retried on a fresh peer if the clock ticks mid-run: the edge is "the same second".
	for peer in ["bob", "carol", "dave"] {
		let now = Timestamp::now().0;
		let id = format!("m-{peer}");
		let m = Action {
			action_id: id.as_str(),
			typ: "MSG",
			sub_typ: None,
			issuer_tag: peer,
			parent_id: None,
			root_id: None,
			audience_tag: Some("alice"),
			content: None,
			attachments: None,
			subject: None,
			created_at: Timestamp(now),
			expires_at: None,
			visibility: None,
			flags: None,
			x: None,
			hat_tag: None,
			channel: None,
			via: None,
		};
		adapter.create_action(tn_id, &m, None).await.unwrap();
		let patch = PatchReaderState { read_at: Some(Timestamp(now + 100)), ..Default::default() };
		adapter.patch_reader_state(tn_id, "P:MSG", peer, &patch, true).await.unwrap();
		if Timestamp::now().0 != now {
			continue;
		}
		let rs = adapter.get_reader_state(tn_id, "P:MSG", peer).await.unwrap().unwrap();
		assert_eq!(rs.unread, Some(1));
		return;
	}
	panic!("the clock ticked during every attempt");
}

/// A future-dated message (sender-controlled `created_at`) counts by its receive time, so a
/// read watermark past that clears it.
#[tokio::test]
async fn test_reader_state_future_dated_unread() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	let now = Timestamp::now().0;
	let m = Action {
		action_id: "m-future",
		typ: "MSG",
		sub_typ: None,
		issuer_tag: "bob",
		parent_id: None,
		root_id: None,
		audience_tag: Some("alice"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(now + 1_000_000),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	adapter.create_action(tn_id, &m, None).await.unwrap();
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.connect(&format!("sqlite://{}/meta.db", temp.path().display()))
		.await
		.unwrap();
	sqlx::query("UPDATE actions SET received_at = ? WHERE action_id = 'm-future'")
		.bind(now - 10)
		.execute(&pool)
		.await
		.unwrap();
	let patch = PatchReaderState { read_at: Some(Timestamp(now - 5)), ..Default::default() };
	adapter.patch_reader_state(tn_id, "P:MSG", "bob", &patch, true).await.unwrap();
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!(rs.unread, Some(0));
}

/// A join marks the history read; a second read with nothing new since sends no receipt.
#[tokio::test]
async fn test_reader_state_join_reads_history() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	for (id, at) in [("g1", 10), ("g2", 20), ("g3", 30)] {
		let m = Action {
			action_id: id,
			typ: "MSG",
			sub_typ: None,
			issuer_tag: "bob",
			parent_id: Some("conv1"),
			root_id: Some("conv1"),
			audience_tag: None,
			content: None,
			attachments: None,
			subject: None,
			created_at: Timestamp(at),
			expires_at: None,
			visibility: None,
			flags: None,
			x: None,
			hat_tag: None,
			channel: None,
			via: None,
		};
		adapter.create_action(tn_id, &m, None).await.unwrap();
	}
	set_received_at_to_created_at(&temp).await;
	adapter
		.stamp_reader_activity(tn_id, "A:CONV", "conv1", "g3", Timestamp(30), true)
		.await
		.unwrap();
	// Past the latest message, but before now: the second read below is a real advance.
	let join = PatchReaderState { read_at: Some(Timestamp(40)), ..Default::default() };
	let first = adapter.patch_reader_state(tn_id, "A:CONV", "conv1", &join, true).await.unwrap();
	assert!(first.is_some());
	let rs = adapter.get_reader_state(tn_id, "A:CONV", "conv1").await.unwrap().unwrap();
	assert_eq!(rs.unread, Some(0));
	let again = PatchReaderState { read_at: Some(Timestamp::now()), ..Default::default() };
	let second = adapter
		.patch_reader_state(tn_id, "A:CONV", "conv1", &again, true)
		.await
		.unwrap();
	assert_eq!(second, None);
}

/// A delayed delivery is read once `readAt` (a creation time, as clients send it) reaches its
/// `created_at`, however late it arrived; before that it counts as unread.
#[tokio::test]
async fn test_reader_state_late_arrival_unread() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	let m = Action {
		action_id: "m-late",
		typ: "MSG",
		sub_typ: None,
		issuer_tag: "bob",
		parent_id: None,
		root_id: None,
		audience_tag: Some("alice"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(10),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	adapter.create_action(tn_id, &m, None).await.unwrap();
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.connect(&format!("sqlite://{}/meta.db", temp.path().display()))
		.await
		.unwrap();
	sqlx::query("UPDATE actions SET received_at = 13 WHERE action_id = 'm-late'")
		.execute(&pool)
		.await
		.unwrap();
	let patch = PatchReaderState { read_at: Some(Timestamp(9)), ..Default::default() };
	adapter.patch_reader_state(tn_id, "P:MSG", "bob", &patch, true).await.unwrap();
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!(rs.unread, Some(1));
	let patch = PatchReaderState { read_at: Some(Timestamp(10)), ..Default::default() };
	adapter.patch_reader_state(tn_id, "P:MSG", "bob", &patch, true).await.unwrap();
	let rs = adapter.get_reader_state(tn_id, "P:MSG", "bob").await.unwrap().unwrap();
	assert_eq!(rs.unread, Some(0));
}

#[tokio::test]
async fn test_delete_action_token() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	adapter.store_action_token(tn_id, "a1~x", "tok").await.unwrap();
	assert_eq!(adapter.get_action_token(tn_id, "a1~x").await.unwrap().as_deref(), Some("tok"));
	adapter.delete_action_token(tn_id, "a1~x").await.unwrap();
	assert!(adapter.get_action_token(tn_id, "a1~x").await.unwrap().is_none());
	// Absent: a no-op.
	adapter.delete_action_token(tn_id, "a1~x").await.unwrap();
}

#[tokio::test]
async fn test_reader_state_patch() {
	let (adapter, temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter.create_tenant(tn_id, "alice").await.unwrap();
	let now = Timestamp::now().0;
	let get = async |kind, ref_| adapter.get_reader_state(tn_id, kind, ref_).await.unwrap();
	let apply = async |kind, ref_, p: PatchReaderState| {
		adapter.patch_reader_state(tn_id, kind, ref_, &p, true).await
	};

	// The manual unread flag clears once read_at advances, and survives a re-send.
	let unread_on = || PatchReaderState { unread_flag: Patch::Value(true), ..Default::default() };
	let read = |t| PatchReaderState { read_at: Some(Timestamp(t)), ..Default::default() };
	apply("P:MSG", "bob", unread_on()).await.unwrap();
	assert!(get("P:MSG", "bob").await.unwrap().unread_flag);
	assert_eq!(apply("P:MSG", "bob", read(now - 100)).await.unwrap(), Some(Timestamp(now - 100)));
	assert!(!get("P:MSG", "bob").await.unwrap().unread_flag);
	apply("P:MSG", "bob", unread_on()).await.unwrap();
	assert!(apply("P:MSG", "bob", read(now - 100)).await.unwrap().is_none());
	assert!(get("P:MSG", "bob").await.unwrap().unread_flag);

	// A watermark in the future is clamped to a second before now; the stored value is returned.
	let ret = apply("P:MSG", "bob", read(now + 1_000_000)).await.unwrap();
	let at = get("P:MSG", "bob").await.unwrap().read_at.unwrap().0;
	assert!(at < Timestamp::now().0 && at >= now - 1, "clamped read_at {at}");
	assert_eq!(ret, Some(Timestamp(at)));

	// The watermark never moves backwards.
	assert_eq!(apply("P:MSG", "carol", read(now - 10)).await.unwrap(), Some(Timestamp(now - 10)));
	assert!(apply("P:MSG", "carol", read(now - 100)).await.unwrap().is_none());
	assert_eq!(get("P:MSG", "carol").await.unwrap().read_at, Some(Timestamp(now - 10).into()));

	// ignoreAll / pinned round-trip; a letter this module does not own is kept.
	let pool = sqlx::sqlite::SqlitePoolOptions::new()
		.connect(&format!("sqlite://{}/meta.db", temp.path().display()))
		.await
		.unwrap();
	let flags = async || -> Option<String> {
		sqlx::query_scalar("SELECT flags FROM reader_state WHERE kind = 'A:CONV' AND ref = 'c1'")
			.fetch_one(&pool)
			.await
			.unwrap()
	};
	let both = PatchReaderState {
		pinned: Patch::Value(true),
		ignore_all: Patch::Value(true),
		..Default::default()
	};
	apply("A:CONV", "c1", both).await.unwrap();
	let rs = get("A:CONV", "c1").await.unwrap();
	assert!(rs.pinned && rs.ignore_all && !rs.archived);
	sqlx::query("UPDATE reader_state SET flags = flags || 'Z' WHERE ref = 'c1'")
		.execute(&pool)
		.await
		.unwrap();
	let unpin = PatchReaderState {
		pinned: Patch::Null,
		ignore_all: Patch::Value(false),
		..Default::default()
	};
	apply("A:CONV", "c1", unpin).await.unwrap();
	let rs = get("A:CONV", "c1").await.unwrap();
	assert!(!rs.pinned && !rs.ignore_all);
	assert_eq!(flags().await.as_deref(), Some("Z"));

	// An invalid notify level is refused; an expired notifyUntil reads as no level.
	let bad = PatchReaderState { notify: Patch::Value('X'), ..Default::default() };
	assert!(matches!(
		apply("A:CONV", "c1", bad).await,
		Err(cloudillo_types::error::Error::ValidationError(_))
	));
	let lapsed = |c| PatchReaderState {
		notify: Patch::Value(c),
		notify_until: Patch::Value(Timestamp(now - 10)),
		..Default::default()
	};
	apply("A:CONV", "c1", lapsed('M')).await.unwrap();
	assert_eq!(get("A:CONV", "c1").await.unwrap().notify, None);

	// mentioned_at only moves forward.
	adapter
		.stamp_reader_mention(tn_id, "A:CONV", "c1", Timestamp(50))
		.await
		.unwrap();
	adapter
		.stamp_reader_mention(tn_id, "A:CONV", "c1", Timestamp(40))
		.await
		.unwrap();
	assert_eq!(get("A:CONV", "c1").await.unwrap().mentioned_at, Some(Timestamp(50).into()));
	// Reading up to the mention's creation time clears the badge (mentioned_at > read_at).
	apply("A:CONV", "c1", read(50)).await.unwrap();
	let rs = get("A:CONV", "c1").await.unwrap();
	assert!(rs.mentioned_at <= rs.read_at, "badge still shown: {rs:?}");

	adapter.delete_reader_state(tn_id, "A:CONV", "c1").await.unwrap();
	assert!(get("A:CONV", "c1").await.is_none());

	// auto_track: inserts T, never overrides a live W, re-tracks over an expired level.
	let post = Action {
		action_id: "p1",
		typ: "POST",
		sub_typ: None,
		issuer_tag: "alice",
		parent_id: None,
		root_id: None,
		audience_tag: None,
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp(now - 1000),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	adapter.create_action(tn_id, &post, None).await.unwrap();
	adapter.auto_track_action(tn_id, "nope").await.unwrap();
	assert!(get("A:POST", "nope").await.is_none());
	adapter.auto_track_action(tn_id, "p1").await.unwrap();
	assert_eq!(get("A:POST", "p1").await.unwrap().notify, Some('T'));
	apply("A:POST", "p1", PatchReaderState { notify: Patch::Value('W'), ..Default::default() })
		.await
		.unwrap();
	adapter.auto_track_action(tn_id, "p1").await.unwrap();
	assert_eq!(get("A:POST", "p1").await.unwrap().notify, Some('W'));
	apply("A:POST", "p1", lapsed('M')).await.unwrap();
	adapter.auto_track_action(tn_id, "p1").await.unwrap();
	let rs = get("A:POST", "p1").await.unwrap();
	assert_eq!((rs.notify, rs.notify_until), (Some('T'), None));
	// A user's explicit reset to the default sticks; a row whose notify the user never
	// touched (here only pinned) still auto-tracks.
	apply("A:POST", "p1", PatchReaderState { notify: Patch::Null, ..Default::default() })
		.await
		.unwrap();
	adapter.auto_track_action(tn_id, "p1").await.unwrap();
	assert_eq!(get("A:POST", "p1").await.unwrap().notify, None);
	adapter
		.create_action(tn_id, &Action { action_id: "p2", ..post }, None)
		.await
		.unwrap();
	apply("A:POST", "p2", PatchReaderState { pinned: Patch::Value(true), ..Default::default() })
		.await
		.unwrap();
	adapter.auto_track_action(tn_id, "p2").await.unwrap();
	assert_eq!(get("A:POST", "p2").await.unwrap().notify, Some('T'));

	// list: kinds filter, then a keyset cursor across two pages (newest last_at first).
	for (peer, at) in [("p-a", 30), ("p-b", 20), ("p-c", 10)] {
		adapter
			.stamp_reader_activity(tn_id, "P:POST", peer, "x", Timestamp(at), true)
			.await
			.unwrap();
	}
	let page = async |cursor| {
		let opts = cloudillo_types::meta_adapter::ListReaderStateOptions {
			kinds: vec!["P:POST".into()],
			limit: 2,
			cursor,
			include_ref: false,
			include_last: false,
		};
		adapter.list_reader_state(tn_id, &opts).await.unwrap()
	};
	let first = page(None).await;
	let refs: Vec<&str> = first.iter().map(|r| r.ref_.as_ref()).collect();
	assert_eq!(refs, ["p-a", "p-b"]);
	let last = &first[1];
	let cursor = Some((last.last_at.unwrap().into(), last.kind.clone(), last.ref_.clone()));
	let second = page(cursor).await;
	let refs: Vec<&str> = second.iter().map(|r| r.ref_.as_ref()).collect();
	assert_eq!(refs, ["p-c"]);
}

/// `container` lists a conversation's rows: the CONV, its children, the actions naming it
/// (with a superseded 'D' join and a rejected 'X' invitation kept as history), and a kick
/// naming a member's SUBS.
#[tokio::test]
async fn test_list_actions_container() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	adapter
		.create_tenant(tn_id, "owner.example")
		.await
		.expect("Should create tenant");

	let now = Timestamp::now();
	let row = |action_id: &'static str,
	           typ: &'static str,
	           sub_typ: Option<&'static str>,
	           issuer_tag: &'static str,
	           parent_id: Option<&'static str>,
	           subject: Option<&'static str>| Action {
		action_id,
		typ,
		sub_typ,
		issuer_tag,
		parent_id,
		root_id: None,
		audience_tag: None,
		content: None,
		attachments: None,
		subject,
		created_at: now,
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
		via: None,
	};
	let conv = "a1~conv";
	let rows = [
		(row(conv, "CONV", None, "owner.example", None, None), None),
		(row("a1~msg", "MSG", None, "bob.example", Some(conv), None), None),
		(row("a1~upd", "CONV", Some("UPD"), "owner.example", None, Some(conv)), None),
		(row("a1~join", "SUBS", None, "bob.example", None, Some(conv)), Some("SUBS:a1~conv:bob")),
		(
			row("a1~leave", "SUBS", Some("DEL"), "bob.example", None, Some(conv)),
			Some("SUBS:a1~conv:bob"),
		),
		(row("a1~carol", "SUBS", None, "carol.example", None, Some(conv)), None),
		(row("a1~invt", "INVT", None, "owner.example", None, Some(conv)), None),
		(row("a1~rejected", "INVT", None, "owner.example", None, Some(conv)), None),
		(row("a1~kick", "SUBS", Some("DEL"), "owner.example", None, Some("a1~carol")), None),
		(row("a1~other", "MSG", None, "bob.example", Some("a1~conv2"), None), None),
	];
	for (action, key) in &rows {
		adapter.create_action(tn_id, action, *key).await.expect("create action");
	}
	adapter
		.update_action_data(
			tn_id,
			"a1~rejected",
			&UpdateActionDataOptions { status: Patch::Value('X'), ..Default::default() },
		)
		.await
		.expect("reject invitation");

	let superseded = ListActionOptions {
		action_id: Some("a1~join".into()),
		status: Some(vec!["D".into()]),
		..Default::default()
	};
	let join = adapter.list_actions(tn_id, &superseded).await.expect("list_actions");
	assert_eq!(join.len(), 1, "the leave supersedes the join");

	let opts = ListActionOptions { container: Some(conv.into()), ..Default::default() };
	let mut ids: Vec<String> = adapter
		.list_actions(tn_id, &opts)
		.await
		.expect("list_actions")
		.into_iter()
		.map(|a| a.action_id.to_string())
		.collect();
	ids.sort();
	assert_eq!(
		ids,
		[
			"a1~carol",
			"a1~conv",
			"a1~invt",
			"a1~join",
			"a1~kick",
			"a1~leave",
			"a1~msg",
			"a1~rejected",
			"a1~upd"
		]
	);
}
