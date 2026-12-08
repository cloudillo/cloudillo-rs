// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Notification inbox adapter tests: the `for_role` filter, counts, revocation and the
//! role-gated update.
#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use cloudillo_meta_adapter_sqlite::MetaAdapterSqlite;
use cloudillo_types::error::Error;
use cloudillo_types::meta_adapter::{
	Action, ListNotificationOptions, MetaAdapter, NewNotification, UpdateActionDataOptions,
};
use cloudillo_types::types::{CursorData, Patch, Timestamp, TnId};
use cloudillo_types::worker::WorkerPool;
use serde_json::json;
use std::sync::Arc;
use tempfile::TempDir;

const TN: TnId = TnId(1);

async fn create_test_adapter() -> (MetaAdapterSqlite, TempDir) {
	let temp_dir = TempDir::new().expect("Failed to create temp directory");
	let worker_pool = Arc::new(WorkerPool::new(1, 1, 1));
	let adapter = MetaAdapterSqlite::new(worker_pool, temp_dir.path())
		.await
		.expect("Failed to create adapter");
	adapter.create_tenant(TN, "owner").await.expect("create tenant");
	(adapter, temp_dir)
}

fn new(for_role: Option<&str>, ref_: Option<&str>, data: serde_json::Value) -> NewNotification {
	NewNotification {
		kind: "system.test".into(),
		ref_: ref_.map(Into::into),
		actor: None,
		for_role: for_role.map(Into::into),
		data,
		group_key: None,
	}
}

async fn insert(a: &MetaAdapterSqlite, n: &NewNotification) -> Box<str> {
	a.upsert_notification(TN, n).await.unwrap().0.notif_id
}

fn roles(r: &[&str]) -> Vec<Box<str>> {
	r.iter().map(|s| (*s).into()).collect()
}

async fn list(a: &MetaAdapterSqlite, caller_roles: Option<Vec<Box<str>>>) -> Vec<Box<str>> {
	let opts = ListNotificationOptions { limit: Some(100), caller_roles, ..Default::default() };
	let mut ids: Vec<Box<str>> = a
		.list_notifications(TN, &opts)
		.await
		.unwrap()
		.into_iter()
		.map(|n| n.notif_id)
		.collect();
	ids.sort();
	ids
}

#[tokio::test]
async fn role_filter_by_caller_roles() {
	let (a, _t) = create_test_adapter().await;
	let mut ids = Vec::new();
	for r in [None, Some("public"), Some("moderator"), Some("leader"), Some("bogus")] {
		ids.push(insert(&a, &new(r, None, json!({}))).await);
	}
	let pick = |idx: &[usize]| {
		let mut v: Vec<Box<str>> = idx.iter().map(|i| ids[*i].clone()).collect();
		v.sort();
		v
	};
	for (caller, visible) in [
		(None, pick(&[0, 1, 2, 3, 4])),
		// no hierarchy role: nothing; a NULL row is leader-only
		(Some(roles(&[])), pick(&[])),
		(Some(roles(&["moderator"])), pick(&[1, 2])),
		(Some(roles(&["leader"])), pick(&[0, 1, 2, 3])),
	] {
		assert_eq!(list(&a, caller.clone()).await, visible, "list for {caller:?}");
		let counts = a.count_notifications(TN, caller.as_deref()).await.unwrap();
		assert_eq!(counts.unread as usize, visible.len(), "count for {caller:?}");
	}
}

#[tokio::test]
async fn count_unread_unseen_pending() {
	let (a, _t) = create_test_adapter().await;
	let action = Action {
		action_id: "a1~pending",
		typ: "CONN",
		sub_typ: None,
		issuer_tag: "bob.test",
		parent_id: None,
		root_id: None,
		audience_tag: Some("owner"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp::now(),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
	};
	a.create_action(TN, &action, None).await.unwrap();
	let status = UpdateActionDataOptions { status: Patch::Value('C'), ..Default::default() };
	a.update_action_data(TN, "a1~pending", &status).await.unwrap();

	insert(&a, &new(None, Some("a1~pending"), json!({}))).await;
	let read = insert(&a, &new(None, None, json!({}))).await;
	a.update_notification(TN, &read, Some(true), None, None).await.unwrap();

	let c = a.count_notifications(TN, None).await.unwrap();
	assert_eq!(c.unread, 1);
	assert_eq!(c.pending, 1);
	assert_eq!(c.unseen, 2);

	a.set_notification_seen(TN, Timestamp(Timestamp::now().0 + 1)).await.unwrap();
	assert_eq!(a.count_notifications(TN, None).await.unwrap().unseen, 0);

	// Archiving the request's row drops it from `pending`.
	a.archive_notifications_by_ref(TN, "a1~pending", None).await.unwrap();
	assert_eq!(a.count_notifications(TN, None).await.unwrap().pending, 0);
}

#[tokio::test]
async fn archive_by_ref_merges_patch() {
	let (a, _t) = create_test_adapter().await;
	let one = insert(&a, &new(None, Some("a1~r"), json!({ "a": 1 }))).await;
	let two = insert(&a, &new(None, Some("a1~r"), json!({}))).await;
	let other = insert(&a, &new(None, Some("a1~other"), json!({}))).await;

	let n = a
		.archive_notifications_by_ref(TN, "a1~r", Some(&json!({ "revoked": true })))
		.await;
	assert_eq!(n.unwrap(), 2);

	let archived =
		ListNotificationOptions { archived: Some(true), limit: Some(100), ..Default::default() };
	let rows = a.list_notifications(TN, &archived).await.unwrap();
	assert_eq!(rows.len(), 2);
	for r in &rows {
		assert_eq!(r.data["revoked"], true, "{r:?}");
		assert!(r.archived_at.is_some());
	}
	let first = rows.iter().find(|r| r.notif_id == one).unwrap();
	assert_eq!(first.data["a"], 1, "merge keeps the old fields");
	assert!(rows.iter().any(|r| r.notif_id == two));
	assert_eq!(list(&a, None).await, vec![other], "the unrelated row stays unarchived");

	let before: Vec<_> = rows.iter().map(|r| (r.notif_id.clone(), r.archived_at)).collect();
	a.archive_notifications_by_ref(TN, "a1~r", None).await.unwrap();
	let after: Vec<_> = a
		.list_notifications(TN, &archived)
		.await
		.unwrap()
		.into_iter()
		.map(|r| (r.notif_id, r.archived_at))
		.collect();
	assert_eq!(before, after, "a second archive keeps archived_at");
}

#[tokio::test]
async fn list_filters_by_ref() {
	let (a, _t) = create_test_adapter().await;
	let one = insert(&a, &new(None, Some("a1~r"), json!({}))).await;
	insert(&a, &new(None, Some("a1~other"), json!({}))).await;
	insert(&a, &new(None, None, json!({}))).await;
	let opts = ListNotificationOptions { ref_: Some("a1~r".into()), ..Default::default() };
	let ids: Vec<_> = a
		.list_notifications(TN, &opts)
		.await
		.unwrap()
		.into_iter()
		.map(|n| n.notif_id)
		.collect();
	assert_eq!(ids, vec![one]);
}

#[tokio::test]
async fn update_notification_role_gated() {
	let (a, _t) = create_test_adapter().await;
	let id = insert(&a, &new(Some("leader"), None, json!({}))).await;
	let r = a
		.update_notification(TN, &id, Some(true), None, Some(&roles(&["moderator"])))
		.await;
	assert!(matches!(r, Err(Error::NotFound)), "{r:?}");
	let opts = ListNotificationOptions { unread: Some(true), ..Default::default() };
	let unread = a.list_notifications(TN, &opts).await.unwrap();
	assert!(unread.iter().any(|n| n.notif_id == id), "the row stays unread");
}

/// Create action `id` and set it to `status`.
async fn action_at(a: &MetaAdapterSqlite, id: &str, status: char) {
	let action = Action {
		action_id: id,
		typ: "SUBS",
		sub_typ: None,
		issuer_tag: "bob.test",
		parent_id: None,
		root_id: None,
		audience_tag: Some("owner"),
		content: None,
		attachments: None,
		subject: None,
		created_at: Timestamp::now(),
		expires_at: None,
		visibility: None,
		flags: None,
		x: None,
		hat_tag: None,
		channel: None,
	};
	a.create_action(TN, &action, None).await.unwrap();
	let opts = UpdateActionDataOptions { status: Patch::Value(status), ..Default::default() };
	a.update_action_data(TN, id, &opts).await.unwrap();
}

/// Two pending requests keep a row each (no group key): deciding one reads only its own row.
#[tokio::test]
async fn ungrouped_pending_rows_are_read_per_ref() {
	let (a, _t) = create_test_adapter().await;
	action_at(&a, "a1~knock1", 'C').await;
	action_at(&a, "a1~knock2", 'C').await;
	let one = insert(&a, &new(None, Some("a1~knock1"), json!({}))).await;
	let two = insert(&a, &new(None, Some("a1~knock2"), json!({}))).await;
	assert_eq!(a.count_notifications(TN, None).await.unwrap().pending, 2);

	// Accepting knock 2: its action leaves 'C' and its row is read.
	let opts = UpdateActionDataOptions { status: Patch::Value('A'), ..Default::default() };
	a.update_action_data(TN, "a1~knock2", &opts).await.unwrap();
	assert_eq!(a.read_notifications_by_ref(TN, "a1~knock2").await.unwrap(), 1);
	let c = a.count_notifications(TN, None).await.unwrap();
	assert_eq!((c.pending, c.unread), (1, 1));
	let unread =
		ListNotificationOptions { unread: Some(true), limit: Some(10), ..Default::default() };
	let ids: Vec<Box<str>> = a
		.list_notifications(TN, &unread)
		.await
		.unwrap()
		.into_iter()
		.map(|n| n.notif_id)
		.collect();
	assert_eq!(ids, vec![one]);
	assert_ne!(ids[0], two);
}

#[tokio::test]
async fn list_cursor_pages_and_rejects_garbage() {
	let (a, _t) = create_test_adapter().await;
	let mut ids = Vec::new();
	for _ in 0..3 {
		ids.push(insert(&a, &new(None, None, json!({}))).await);
	}
	// Newest first; each page's cursor is its last row's seq.
	let mut cursor = None;
	let mut seen = Vec::new();
	loop {
		let opts = ListNotificationOptions { limit: Some(1), cursor, ..Default::default() };
		let page = a.list_notifications(TN, &opts).await.unwrap();
		let Some(first) = page.first() else { break };
		seen.push(first.notif_id.clone());
		cursor = Some(CursorData::int("seq", first.seq.cast_signed()));
	}
	ids.reverse();
	assert_eq!(seen, ids);

	for bad in ["garbage".to_string(), CursorData::int("share", 1)] {
		let opts = ListNotificationOptions { cursor: Some(bad), ..Default::default() };
		assert!(matches!(a.list_notifications(TN, &opts).await, Err(Error::ValidationError(_))));
	}
}

// vim: ts=4
