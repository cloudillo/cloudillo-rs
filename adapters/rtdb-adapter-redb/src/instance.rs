// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use crate::storage;
use cloudillo_types::prelude::*;
use cloudillo_types::rtdb_adapter::{ChangeEvent, LockInfo};
use redb::{ReadableDatabase, ReadableTable};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::warn;

type IndexedFieldsMap = HashMap<Box<str>, Vec<Box<str>>>;

/// An active database instance with real-time subscription support
#[derive(Debug)]
pub struct DatabaseInstance {
	/// redb database file.
	///
	/// Swappable, because `compact_storage` and the idle sweep must release the
	/// underlying handle without destroying the instance: dropping the instance
	/// would drop `change_tx` with it — the only sender its subscribers will ever
	/// have — so every live subscriber would see `RecvError::Closed`, end its
	/// stream with no message to the client, and have no way to reattach to the
	/// new instance's channel.
	///
	/// Sync `RwLock` so the write-transaction actor (which runs on a
	/// blocking-pool thread) can read it without bouncing through async — the
	/// same reasoning as `indexed_fields` and `locks` below. `None` while
	/// the file is being compacted, after a compaction that failed to reopen it,
	/// and while the file is closed for being idle. Operations do not see it:
	/// `get_or_open_instance` reinstalls a handle first, under the read guard on
	/// the file's barrier, and handles are only cleared under the write guard.
	db: std::sync::RwLock<Option<Arc<redb::Database>>>,

	/// Broadcast channel for real-time change events
	pub(crate) change_tx: tokio::sync::broadcast::Sender<ChangeEvent>,

	/// Last access timestamp (Unix seconds)
	pub(crate) last_accessed: Arc<AtomicU64>,

	/// Cached indexed fields per collection. Sync `RwLock` so the
	/// write-transaction actor (which runs on a blocking-pool thread)
	/// can read it without bouncing through async.
	pub(crate) indexed_fields: Arc<RwLock<IndexedFieldsMap>>,

	/// In-memory locks on document paths (ephemeral, not persisted).
	/// Sync `RwLock` — same reasoning as `indexed_fields`.
	pub(crate) locks: Arc<RwLock<HashMap<Box<str>, LockInfo>>>,
}

impl DatabaseInstance {
	/// Create a new database instance
	pub fn new(
		db: Arc<redb::Database>,
		change_tx: tokio::sync::broadcast::Sender<ChangeEvent>,
	) -> Self {
		Self {
			db: RwLock::new(Some(db)),
			change_tx,
			last_accessed: Arc::new(AtomicU64::new(storage::now_timestamp())),
			indexed_fields: Arc::new(RwLock::new(HashMap::new())),
			locks: Arc::new(RwLock::new(HashMap::new())),
		}
	}

	/// The live database handle.
	///
	/// `Err` between [`Self::clear_db`] and [`Self::set_db`] (see the `db` field);
	/// `get_or_open_instance` takes it as the cue to reopen the file.
	pub(crate) fn db(&self) -> ClResult<Arc<redb::Database>> {
		let db = self.db.read().map_err(|_| Error::Internal("db rwlock poisoned".into()))?;
		db.clone().ok_or_else(|| Error::Internal("rtdb file is not open".into()))
	}

	/// Install a freshly opened handle after [`Self::clear_db`].
	pub(crate) fn set_db(&self, db: Arc<redb::Database>) {
		if let Ok(mut slot) = self.db.write() {
			*slot = Some(db);
		} else {
			warn!("db rwlock poisoned; instance left without a database handle");
		}
	}

	/// Release this instance's handle so the file can be compacted or closed. The
	/// instance itself — and with it `change_tx` and every subscriber hanging off
	/// it — survives. The caller holds the write guard on the file's barrier.
	///
	/// On `Err` the handle was **not** released and this instance still holds a
	/// live `Arc<redb::Database>` for the file. The caller must then leave
	/// that file alone, and its cached handle in place: flock is per-process, so
	/// nothing else stops a later open from producing the second live handle the
	/// whole maintenance barrier exists to prevent.
	pub(crate) fn clear_db(&self) -> ClResult<()> {
		let mut slot = self.db.write().map_err(|_| Error::Internal("db rwlock poisoned".into()))?;
		*slot = None;
		Ok(())
	}

	/// Touch the instance to update last access time
	pub fn touch(&self) {
		self.last_accessed.store(storage::now_timestamp(), Ordering::Release);
	}

	/// Get the last access timestamp
	pub fn last_accessed(&self) -> u64 {
		self.last_accessed.load(Ordering::Acquire)
	}

	/// Load indexed fields from database metadata.
	///
	/// Synchronous — must be called from a blocking context (e.g. inside
	/// `tokio::task::spawn_blocking`). redb's `begin_read` does sync file I/O.
	pub fn load_indexed_fields(&self) -> ClResult<()> {
		let db = self.db()?;
		let tx = db.begin_read().map_err(crate::error::from_redb_error)?;
		let meta_table =
			tx.open_table(storage::TABLE_METADATA).map_err(crate::error::from_redb_error)?;

		let mut indexed_fields = self
			.indexed_fields
			.write()
			.map_err(|_| Error::Internal("indexed_fields rwlock poisoned".into()))?;

		// Iterate all metadata keys looking for ".../_meta/indexes" entries.
		// Keys have formats like "posts/_meta/indexes" (per_tenant) or
		// "1/posts/_meta/indexes" (non-per_tenant), so a prefix scan won't work.
		let range = meta_table.iter().map_err(crate::error::from_redb_error)?;

		for item in range {
			let (key, value) = item.map_err(crate::error::from_redb_error)?;
			let key_str = key.value();

			if let Some(collection) = key_str.strip_suffix("/_meta/indexes") {
				// Strip numeric tenant prefix for non-per_tenant mode
				// e.g., "1/posts" -> "posts"
				let path = collection
					.split_once('/')
					.filter(|(prefix, _)| prefix.chars().all(|c| c.is_ascii_digit()))
					.map_or(collection, |(_, rest)| rest);

				if let Ok(fields) = serde_json::from_str::<Vec<String>>(value.value()) {
					indexed_fields
						.insert(path.into(), fields.into_iter().map(Into::into).collect());
				}
			}
		}

		Ok(())
	}
}

// vim: ts=4
