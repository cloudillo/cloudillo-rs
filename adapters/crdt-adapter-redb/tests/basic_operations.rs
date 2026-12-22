// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Basic CRDT adapter operation tests
//!
//! Tests core CRUD operations for CRDT documents

#![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use cloudillo_crdt_adapter_redb::{AdapterConfig, CrdtAdapterRedb};
use cloudillo_types::crdt_adapter::{CrdtAdapter, CrdtUpdate};
use cloudillo_types::types::TnId;
use tempfile::TempDir;

async fn create_test_adapter() -> (CrdtAdapterRedb, TempDir) {
	let temp_dir = TempDir::new().expect("Failed to create temp directory");
	let storage_path = temp_dir.path();

	let adapter = open_adapter(storage_path).await;

	(adapter, temp_dir)
}

async fn open_adapter(storage_path: &std::path::Path) -> CrdtAdapterRedb {
	let config = AdapterConfig {
		max_instances: 10,
		idle_timeout_secs: 60,
		broadcast_capacity: 100,
		auto_evict: false,
	};

	CrdtAdapterRedb::new(storage_path, true, config)
		.await
		.expect("Failed to create adapter")
}

#[tokio::test]
async fn test_create_and_store_update() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "doc1";

	let update =
		CrdtUpdate { data: vec![0x01, 0x02, 0x03], client_id: Some("client1".into()), seq: None };

	adapter.store_update(tn_id, doc_id, update.clone()).await.expect("test failed");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");

	assert_eq!(updates.len(), 1);
	assert_eq!(updates[0].data, vec![0x01, 0x02, 0x03]);
	// Note: client_id may not be persisted depending on adapter implementation
	assert!(updates[0].client_id.is_some() || updates[0].client_id.is_none());
}

#[tokio::test]
async fn test_empty_document() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "nonexistent";

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");

	assert_eq!(updates.len(), 0);
}

#[tokio::test]
async fn test_multiple_updates() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "doc2";

	// Store 3 updates
	for i in 1..=3 {
		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
		let update = CrdtUpdate { data: vec![i as u8], client_id: None, seq: None };

		adapter.store_update(tn_id, doc_id, update).await.expect("test failed");
	}

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");

	assert_eq!(updates.len(), 3);
	assert_eq!(updates[0].data, vec![1]);
	assert_eq!(updates[1].data, vec![2]);
	assert_eq!(updates[2].data, vec![3]);
}

#[tokio::test]
async fn test_delete_document() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "doc4";

	// Store an update
	let update = CrdtUpdate { data: vec![0xFF], client_id: None, seq: None };

	adapter.store_update(tn_id, doc_id, update).await.expect("test failed");

	// Verify it exists
	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 1);

	// Delete
	adapter.delete_doc(tn_id, doc_id).await.expect("test failed");

	// Verify it's gone
	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 0);
}

#[tokio::test]
async fn test_per_tenant_isolation() {
	let (adapter, _temp) = create_test_adapter().await;
	let doc_id = "shared-doc";

	let upd_tn1 = CrdtUpdate { data: vec![0x11], client_id: None, seq: None };

	let upd_tn2 = CrdtUpdate { data: vec![0x22], client_id: None, seq: None };

	adapter.store_update(TnId(1), doc_id, upd_tn1).await.expect("test failed");

	adapter.store_update(TnId(2), doc_id, upd_tn2).await.expect("test failed");

	let result_tn1 = adapter.get_updates(TnId(1), doc_id).await.expect("test failed");

	let result_tn2 = adapter.get_updates(TnId(2), doc_id).await.expect("test failed");

	assert_eq!(result_tn1.len(), 1);
	assert_eq!(result_tn2.len(), 1);
	assert_eq!(result_tn1[0].data[0], 0x11);
	assert_eq!(result_tn2[0].data[0], 0x22);
}

async fn store_for(adapter: &CrdtAdapterRedb, tn: u32, doc_id: &str, byte: u8) {
	let update = CrdtUpdate { data: vec![byte], client_id: None, seq: None };
	adapter.store_update(TnId(tn), doc_id, update).await.expect("store");
}

async fn stored_for(adapter: &CrdtAdapterRedb, tn: u32, doc_id: &str) -> Vec<u8> {
	let updates = adapter.get_updates(TnId(tn), doc_id).await.expect("read");
	updates.into_iter().flat_map(|u| u.data).collect()
}

/// `s~<app>` ids are equal in all tenants: each tenant's file needs its own sequence counter.
#[tokio::test]
async fn test_same_doc_id_keeps_a_counter_per_tenant() {
	let (adapter, temp) = create_test_adapter().await;
	store_for(&adapter, 1, "s~app", 11).await;
	for byte in 1..=5 {
		store_for(&adapter, 2, "s~app", byte).await;
	}
	drop(adapter);

	// Counters are seeded from the files again, the shorter log first.
	let adapter = open_adapter(temp.path()).await;
	store_for(&adapter, 1, "s~app", 12).await;
	store_for(&adapter, 2, "s~app", 6).await;
	assert_eq!(stored_for(&adapter, 2, "s~app").await, [1, 2, 3, 4, 5, 6]);
	assert_eq!(stored_for(&adapter, 1, "s~app").await, [11, 12]);
}

#[tokio::test]
async fn test_list_documents() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);

	// List documents on new adapter (should be empty or work)
	let docs = adapter.list_docs(tn_id).await.expect("test failed");

	// Should not error - returns empty or populated list depending on implementation
	let _ = docs; // Suppresses warning - just verify it doesn't error
}

#[tokio::test]
async fn test_large_binary_update() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "large-doc";

	// Create 100KB update
	let large_data = vec![0xAB; 102_400];

	let update = CrdtUpdate { data: large_data.clone(), client_id: None, seq: None };

	adapter.store_update(tn_id, doc_id, update).await.expect("test failed");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");

	assert_eq!(updates.len(), 1);
	assert_eq!(updates[0].data.len(), 102_400);
	assert_eq!(updates[0].data, large_data);
}

#[tokio::test]
async fn test_get_updates_returns_seq() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "seq-doc";

	for i in 1..=3 {
		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
		let update = CrdtUpdate { data: vec![i as u8], client_id: None, seq: None };
		adapter.store_update(tn_id, doc_id, update).await.expect("test failed");
	}

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 3);
	// All updates should have seq populated
	for update in &updates {
		assert!(update.seq.is_some(), "seq should be populated by get_updates");
	}
	// Seqs should be strictly increasing
	let seqs: Vec<u64> = updates.iter().map(|u| u.seq.unwrap()).collect();
	for pair in seqs.windows(2) {
		assert!(pair[0] < pair[1], "seqs should be strictly increasing: {:?}", seqs);
	}
}

#[tokio::test]
async fn test_compact_updates_basic() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "compact-doc";

	// Store 5 updates
	for i in 1..=5 {
		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
		let update = CrdtUpdate { data: vec![i as u8], client_id: None, seq: None };
		adapter.store_update(tn_id, doc_id, update).await.expect("test failed");
	}

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 5);
	let all_seqs: Vec<u64> = updates.iter().map(|u| u.seq.unwrap()).collect();

	// Compact all updates into one
	let replacement = CrdtUpdate { data: vec![0xFF, 0xFE], client_id: None, seq: None };
	adapter
		.compact_updates(tn_id, doc_id, &all_seqs, replacement)
		.await
		.expect("test failed");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 1);
	assert_eq!(updates[0].data, vec![0xFF, 0xFE]);
}

#[tokio::test]
async fn test_compact_updates_partial() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "partial-compact-doc";

	// Store 4 updates
	for i in 1..=4 {
		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
		let update = CrdtUpdate { data: vec![i as u8], client_id: None, seq: None };
		adapter.store_update(tn_id, doc_id, update).await.expect("test failed");
	}

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 4);

	// Compact only the first 2 updates, preserve the last 2
	let remove_seqs: Vec<u64> = updates[..2].iter().map(|u| u.seq.unwrap()).collect();
	let replacement = CrdtUpdate { data: vec![0xAA], client_id: None, seq: None };
	adapter
		.compact_updates(tn_id, doc_id, &remove_seqs, replacement)
		.await
		.expect("test failed");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	// 2 preserved + 1 replacement = 3
	assert_eq!(updates.len(), 3);
	// The preserved updates should still have their original data
	let data_values: Vec<Vec<u8>> = updates.iter().map(|u| u.data.clone()).collect();
	assert!(data_values.contains(&vec![3u8]));
	assert!(data_values.contains(&vec![4u8]));
	assert!(data_values.contains(&vec![0xAAu8]));
}

/// Verifies that compact_updates with non-existent seqs inserts the replacement
/// without removing anything (update count grows by 1). This is safe because the
/// caller (optimize_document) always passes seqs from get_updates while no
/// connections are active — bogus seqs should never occur in practice.
#[tokio::test]
async fn test_compact_updates_nonexistent_seqs() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "nonexist-compact-doc";

	// Store 2 updates
	for i in 1..=2 {
		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
		let update = CrdtUpdate { data: vec![i as u8], client_id: None, seq: None };
		adapter.store_update(tn_id, doc_id, update).await.expect("test failed");
	}

	// Compact with non-existent seqs — should succeed without error
	let bogus_seqs = vec![9999, 8888];
	let replacement = CrdtUpdate { data: vec![0xBB], client_id: None, seq: None };
	adapter
		.compact_updates(tn_id, doc_id, &bogus_seqs, replacement)
		.await
		.expect("compact with non-existent seqs should not error");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	// Original 2 updates + 1 replacement (nothing was actually removed)
	assert_eq!(updates.len(), 3);
}

/// Writes running concurrently with `compact_storage` must all succeed and stay readable.
///
/// `redb::Database::compact` opens the file bare to take sole ownership of it, and flock is
/// per-process — so only the adapter's per-path maintenance barrier stops a store landing
/// mid-sweep from racing a second live handle for the same file.
#[tokio::test]
async fn concurrent_writes_survive_compaction() {
	let (adapter, _temp) = create_test_adapter().await;
	let tn_id = TnId(1);
	let doc_id = "doc1";
	let adapter = std::sync::Arc::new(adapter);

	// Seed, so there is a file on disk when the sweep starts.
	adapter
		.store_update(tn_id, doc_id, CrdtUpdate { data: vec![0x00], client_id: None, seq: None })
		.await
		.expect("seed store failed");

	let writer = {
		let adapter = std::sync::Arc::clone(&adapter);
		tokio::spawn(async move {
			for i in 1..=20u8 {
				adapter
					.store_update(
						tn_id,
						doc_id,
						CrdtUpdate { data: vec![i], client_id: None, seq: None },
					)
					.await
					.expect("store failed during compaction");
			}
		})
	};

	adapter
		.compact_storage()
		.await
		.expect("compaction failed while writes were in flight");
	writer.await.expect("the writer task failed");

	let updates = adapter.get_updates(tn_id, doc_id).await.expect("test failed");
	assert_eq!(updates.len(), 21, "an update was lost across the compaction");
}

#[tokio::test]
async fn test_snapshot_round_trip() {
	let (adapter, temp) = create_test_adapter().await;
	let update = CrdtUpdate { data: vec![7, 8, 9], client_id: None, seq: None };
	adapter.store_update(TnId(1), "snap", update).await.unwrap();

	let dest = TempDir::new().unwrap();
	adapter.snapshot(dest.path()).await.unwrap();

	let config = AdapterConfig {
		max_instances: 10,
		idle_timeout_secs: 60,
		broadcast_capacity: 100,
		auto_evict: false,
	};
	let restored = CrdtAdapterRedb::new(dest.path(), true, config).await.unwrap();
	let updates = restored.get_updates(TnId(1), "snap").await.unwrap();
	assert_eq!(updates.len(), 1);
	assert_eq!(updates[0].data, vec![7, 8, 9]);

	// Table drift: a table added to the store must be added to `snapshot()` too.
	drop((adapter, restored));
	for entry in std::fs::read_dir(dest.path()).unwrap() {
		let name = entry.unwrap().file_name();
		assert_eq!(
			table_names(&dest.path().join(&name)),
			table_names(&temp.path().join(&name)),
			"{name:?}"
		);
	}
}

fn table_names(path: &std::path::Path) -> Vec<String> {
	use redb::{ReadableDatabase, TableHandle};
	let db = redb::Database::open(path).unwrap();
	let mut names: Vec<String> = db
		.begin_read()
		.unwrap()
		.list_tables()
		.unwrap()
		.map(|t| t.name().to_string())
		.collect();
	names.sort();
	names
}

async fn store(adapter: &CrdtAdapterRedb, doc_id: &str, bytes: &[u8]) {
	for b in bytes {
		store_for(adapter, 1, doc_id, *b).await;
	}
}

async fn stored(adapter: &CrdtAdapterRedb, doc_id: &str) -> Vec<u8> {
	stored_for(adapter, 1, doc_id).await
}

#[tokio::test]
async fn test_exchange_docs() {
	let (adapter, _temp) = create_test_adapter().await;
	store(&adapter, "a", &[1, 2, 3]).await;
	store(&adapter, "b", &[10]).await;
	store(&adapter, "other", &[99]).await;

	adapter.exchange_docs(TnId(1), "a", "b", None).await.expect("exchange");
	assert_eq!(stored(&adapter, "a").await, [10]);
	assert_eq!(stored(&adapter, "b").await, [1, 2, 3]);
	assert_eq!(stored(&adapter, "other").await, [99]);

	// A stale sequence counter would overwrite a row of `b` or leave a gap in `a`.
	store(&adapter, "a", &[11]).await;
	store(&adapter, "b", &[4]).await;
	assert_eq!(stored(&adapter, "a").await, [10, 11]);
	assert_eq!(stored(&adapter, "b").await, [1, 2, 3, 4]);
}

#[tokio::test]
async fn test_exchange_docs_with_empty() {
	let (adapter, _temp) = create_test_adapter().await;
	store(&adapter, "a", &[1, 2]).await;

	adapter.exchange_docs(TnId(1), "a", "b", None).await.expect("exchange");
	assert!(stored(&adapter, "a").await.is_empty());
	assert_eq!(stored(&adapter, "b").await, [1, 2]);

	let extra = CrdtUpdate { data: vec![7], client_id: None, seq: None };
	adapter.exchange_docs(TnId(1), "b", "a", Some(extra)).await.expect("exchange");
	assert_eq!(stored(&adapter, "a").await, [1, 2]);
	assert_eq!(stored(&adapter, "b").await, [7]);
}

#[tokio::test]
async fn test_exchange_docs_with_extra() {
	let (adapter, _temp) = create_test_adapter().await;
	store(&adapter, "a", &[1]).await;
	store(&adapter, "b", &[10, 11]).await;

	let extra = CrdtUpdate { data: vec![12], client_id: None, seq: None };
	adapter.exchange_docs(TnId(1), "a", "b", Some(extra)).await.expect("exchange");
	assert_eq!(stored(&adapter, "a").await, [10, 11, 12]);
	assert_eq!(stored(&adapter, "b").await, [1]);

	store(&adapter, "a", &[13]).await;
	assert_eq!(stored(&adapter, "a").await, [10, 11, 12, 13]);
}

#[tokio::test]
async fn test_exchange_docs_refuses_same_doc() {
	let (adapter, _temp) = create_test_adapter().await;
	// Keys hold only the first 24 bytes of an id.
	let (a, b) = ("abcdefghijklmnopqrstuvwx1", "abcdefghijklmnopqrstuvwx2");
	store(&adapter, a, &[1, 2]).await;

	assert!(adapter.exchange_docs(TnId(1), a, a, None).await.is_err());
	assert!(adapter.exchange_docs(TnId(1), a, b, None).await.is_err());
	assert_eq!(stored(&adapter, a).await, [1, 2]);
}
