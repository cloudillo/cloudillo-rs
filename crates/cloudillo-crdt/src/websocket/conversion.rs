// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Document conversion: the lock on a document, its epoch, the check of the converted content and
//! the exchange of two stored contents.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::FutureExt;
use yrs::updates::decoder::Decode;
use yrs::{Any, Doc, Map, Out, ReadTxn, StateVector, Transact, Update};

use super::{
	CRDT_DOCS, DocState, IdleCleanup, is_registered, join_or_load, optimize_document, replay,
};
use crate::prelude::*;
use cloudillo_core::ydoc::read_schema;
use cloudillo_types::crdt_adapter::{CrdtAdapter, CrdtUpdate};

/// How long [`lock_doc`] waits for the other connections to go. Below the 30 s after which
/// y-websocket drops a silent connection.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(25);

/// How long a convert connection may hold its lock.
pub const CONVERT_MAX: Duration = Duration::from_mins(2);

/// The id of the next taken lock, unique in this process: nonces are the clients' and repeat.
static NEXT_LOCK_ID: AtomicU64 = AtomicU64::new(1);

/// The conversion lock of a document. While it is not `Free`, every write is refused and only
/// the holder may be connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum LockState {
	Free,
	/// Taken with this nonce, see [`lock_doc`]. `id` names this one acquisition.
	Held {
		id: u64,
		nonce: String,
	},
	/// The stored contents are being exchanged; runs to its end whatever the holder does.
	Exchanging,
	/// This state is no longer the document's; the next open loads a fresh one.
	Replaced,
}

/// The id and nonce of `lock` if it is `Held` and its drain is over, with `conns` connections
/// listed. `Held` alone starts before the drain; nobody can be listed under a lock, so at most one
/// entry left is the holder's.
fn drained(conns: usize, lock: &LockState) -> Option<(u64, &str)> {
	match lock {
		LockState::Held { id, nonce } if conns <= 1 => Some((*id, nonce)),
		_ => None,
	}
}

impl DocState {
	/// Stands in the registry for a document that is not open while its content is exchanged, so
	/// that nobody loads it meanwhile.
	fn exchanging() -> Self {
		let state = Self::new(Doc::new(), None, 0);
		state.lock.send_replace(LockState::Exchanging);
		state
	}

	pub(super) fn is_locked(&self) -> bool {
		*self.lock.borrow() != LockState::Free
	}

	/// [`drained`] for this document, now.
	fn drained_lock(&self) -> Option<(u64, String)> {
		let conns = self.conns.borrow().len();
		drained(conns, &self.lock.borrow()).map(|(id, nonce)| (id, nonce.to_owned()))
	}

	/// The id of the lock if it is `Held` with `nonce` and drained.
	fn held_by(&self, nonce: &str) -> Option<u64> {
		self.drained_lock().filter(|(_, n)| n == nonce).map(|(id, _)| id)
	}

	/// Take the lock, or change nothing. Does not wait for the other connections to go. A
	/// connection without a tag is always another person.
	pub(super) fn take_lock(
		&self,
		nonce: &str,
		holder_conn: Option<&str>,
		id_tag: Option<&str>,
		force: bool,
	) -> Result<HeldLock, LockRefused> {
		let mut refused = None;
		let id = NEXT_LOCK_ID.fetch_add(1, Ordering::Relaxed);
		self.conns.send_if_modified(|conns| {
			let others = || {
				conns.iter().any(|(id, tag)| {
					Some(id.as_str()) != holder_conn && (tag.is_none() || tag.as_deref() != id_tag)
				})
			};
			if self.is_locked() {
				refused = Some(LockRefused::Converting);
			} else if !force && others() {
				refused = Some(LockRefused::InUse);
			} else {
				self.lock.send_replace(LockState::Held { id, nonce: nonce.to_owned() });
			}
			false
		});
		match refused {
			Some(refused) => Err(refused),
			None => Ok(HeldLock {
				lock: self.lock.clone(),
				id,
				deadline: tokio::time::Instant::now() + CONVERT_MAX,
			}),
		}
	}

	/// [`Self::take_lock`], then wait, `patience` at most, until only `holder_conn` is connected.
	/// The same person's other connections are waited for too: their stores may be in flight.
	async fn lock_and_drain(
		&self,
		nonce: &str,
		holder_conn: Option<&str>,
		id_tag: Option<&str>,
		force: bool,
		patience: Duration,
	) -> Result<HeldLock, LockRefused> {
		let held = self.take_lock(nonce, holder_conn, id_tag, force)?;
		let mut conns = self.conns.subscribe();
		let alone = conns.wait_for(|c| c.keys().all(|id| Some(id.as_str()) == holder_conn));
		let drained = tokio::time::timeout(patience, alone).await.is_ok_and(|r| r.is_ok());
		if drained { Ok(held) } else { Err(LockRefused::InUse) }
	}
}

/// A taken [`DocState::lock`]; dropping it frees the lock.
pub(super) struct HeldLock {
	lock: Arc<tokio::sync::watch::Sender<LockState>>,
	/// See [`LockState::Held`].
	id: u64,
	/// When a convert connection loses it, see [`Self::expired`].
	deadline: tokio::time::Instant,
}

impl HeldLock {
	/// Free the lock if it is still `Held` with our id. Returns whether it was.
	fn release(&self) -> bool {
		self.lock.send_if_modified(|state| {
			let own = matches!(state, LockState::Held { id, .. } if *id == self.id);
			if own {
				*state = LockState::Free;
			}
			own
		})
	}

	/// Resolves once the lock was freed for being held too long; never if an exchange has
	/// started by then.
	async fn expired(&self) {
		tokio::time::sleep_until(self.deadline).await;
		if !self.release() {
			std::future::pending::<()>().await;
		}
	}
}

impl Drop for HeldLock {
	fn drop(&mut self) {
		self.release();
	}
}

/// Resolves with the close `(code, reason)` when the lock ends a connection: the holder's when
/// `held` expires, any other when the doc is locked.
pub(super) async fn lock_ended(state: &DocState, held: Option<&HeldLock>) -> (u16, &'static str) {
	if let Some(held) = held {
		held.expired().await;
		return (CLOSE_LOCK_EXPIRED, CONVERSION_TIMEOUT_REASON);
	}
	// An error means the sender is gone, which `state` rules out.
	let _ = state.lock.subscribe().wait_for(|s| *s != LockState::Free).await;
	(CLOSE_CONVERTING, CONVERTING_REASON)
}

/// Why [`lock_doc`] did not lock.
#[derive(Debug)]
pub enum LockRefused {
	/// Somebody else is connected, or a connection did not go in time.
	InUse,
	/// Another conversion holds the lock.
	Converting,
	/// The document could not be loaded.
	Load(Error),
}

impl LockRefused {
	/// The close `(code, reason)` for a convert connection.
	pub(super) fn close(&self) -> (u16, &'static str) {
		match self {
			LockRefused::InUse => (CLOSE_IN_USE, IN_USE_REASON),
			LockRefused::Converting => (CLOSE_LOCK_BUSY, CONVERTING_REASON),
			LockRefused::Load(_) => (1011, "load failed"),
		}
	}
}

impl From<LockRefused> for Error {
	fn from(refused: LockRefused) -> Self {
		match refused {
			LockRefused::InUse => Error::DocInUse,
			LockRefused::Converting => Error::DocConverting,
			LockRefused::Load(e) => e,
		}
	}
}

/// The conversion lock of a document, from [`lock_doc`]. It keeps the document registered.
/// Dropping it frees the lock unless an exchange has started, then compacts and unregisters
/// the document if nobody is connected.
pub struct DocLock {
	// Dropped in this order: the lock is free before the receivers go.
	pub(super) held: HeldLock,
	cleanup: IdleCleanup,
}

impl DocLock {
	/// The id of this lock, for [`exchange_locked`].
	pub fn id(&self) -> u64 {
		self.held.id
	}

	/// The document's epoch, see [`read_epoch`].
	pub async fn epoch(&self) -> Option<String> {
		read_epoch(&*self.cleanup.state.doc.lock().await)
	}

	/// The update that sets the content's epoch to `epoch`. Stores and changes nothing.
	///
	/// For the `extra` of [`exchange_locked`], take it from the lock of the *other* document:
	/// `extra` is appended to the content that comes from there.
	pub async fn with_epoch(&self, app: &App, epoch: &str) -> ClResult<CrdtUpdate> {
		let doc = self.cleanup.state.doc.clone().lock_owned().await;
		let epoch = epoch.to_owned();
		let data = app.worker.try_run_immed(move || epoch_update_of(&doc, &epoch)).await?;
		Ok(CrdtUpdate::with_client(data, "system"))
	}
}

/// What a convert connection asks for: `convert=<nonce>[&force=1]`.
pub struct LockRequest {
	/// Chosen by the client, checked with [`valid_nonce`]; the convert request repeats it.
	pub nonce: String,
	/// Also close other people's connections.
	pub force: bool,
}

/// Lock `doc_id` for a conversion: loads it if needed, takes the lock, which ends every other
/// connection with [`CLOSE_CONVERTING`], and waits until they are gone. A refusal for another
/// lock or for other people changes nothing.
///
/// `holder_conn` is the caller's own connection id, `None` for a caller without a socket.
/// `id_tag` is the caller's normalised `AuthCtx::holder_tag`; it only decides whether other
/// *people* are connected, which `force` overrides.
pub async fn lock_doc(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	nonce: &str,
	holder_conn: Option<&str>,
	id_tag: Option<&str>,
	force: bool,
) -> Result<DocLock, LockRefused> {
	let (state, sync_rx, awareness_rx) =
		join_or_load(app, tn_id, doc_id).await.map_err(LockRefused::Load)?;
	let cleanup = IdleCleanup {
		app: app.clone(),
		tn_id,
		doc_id: doc_id.to_owned(),
		state,
		rx: Some((sync_rx, awareness_rx)),
		entry: None,
	};
	let held = cleanup
		.state
		.lock_and_drain(nonce, holder_conn, id_tag, force, DRAIN_TIMEOUT)
		.await?;
	info!("Doc {} locked for conversion by {:?}", doc_id, id_tag);
	Ok(DocLock { held, cleanup })
}

/// The id of the lock on `doc_id` of `tn_id`, if it is locked on this node with `nonce` and
/// everybody but the holder is gone. A lock taken again has another id, for [`exchange_locked`]
/// to tell them apart.
pub async fn holds_lock(tn_id: TnId, doc_id: &str, nonce: &str) -> Option<u64> {
	CRDT_DOCS
		.read()
		.await
		.get(&(tn_id, doc_id.to_owned()))
		.and_then(|s| s.held_by(nonce))
}

// Close codes of document conversion. A contract with the frontend: do not renumber or reword.
// Clients stop on 4400-4499 and reconnect on anything else.

/// The client's copy is from before the document was replaced (see [`epoch_matches`]).
pub const CLOSE_REPLACED: u16 = 4410;
pub const REPLACED_REASON: &str = "document replaced";

/// A conversion lock was refused because somebody else is connected; `force` overrides it.
const CLOSE_IN_USE: u16 = 4423;
const IN_USE_REASON: &str = "in use";

/// A conversion lock was refused because another conversion holds it; [`CONVERTING_REASON`].
pub const CLOSE_LOCK_BUSY: u16 = 4424;

/// The holder kept its conversion lock for longer than [`CONVERT_MAX`].
const CLOSE_LOCK_EXPIRED: u16 = 4425;
const CONVERSION_TIMEOUT_REASON: &str = "conversion timed out";

/// Somebody else is converting the document; retry.
pub const CLOSE_CONVERTING: u16 = 4503;
/// Also the reason of a [`CLOSE_LOCK_BUSY`].
pub const CONVERTING_REASON: &str = "being converted";

/// The format of epochs and conversion nonces: 8-64 characters of `[A-Za-z0-9_-]`.
pub fn valid_nonce(s: &str) -> bool {
	(8..=64).contains(&s.len())
		&& s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The document's epoch: `epoch` in the root map `m`, a new one for every replaced content.
/// Anything but a [`valid_nonce`] reads as none.
pub(super) fn read_epoch(doc: &Doc) -> Option<String> {
	let txn = doc.transact();
	match txn.get_map("m").and_then(|m| m.get(&txn, "epoch")) {
		Some(Out::Any(Any::String(s))) if valid_nonce(&s) => Some(s.to_string()),
		_ => None,
	}
}

/// Whether a client may merge its state into a document with epoch `doc`. `client` is its
/// `epoch` query parameter: `new` holds no state, `none` holds state without an epoch, and
/// clients that predate epochs send nothing.
///
/// Refusing the latter (a cached bundle, or an installed app on an older `@cloudillo/crdt`) on any
/// document that has an epoch is deliberate: merging their state would bring the replaced content
/// back.
pub(super) fn epoch_matches(doc: Option<&str>, client: Option<&str>) -> bool {
	match client {
		Some("new") => true,
		Some("none") | None => doc.is_none(),
		client => doc == client,
	}
}

/// The stored epoch of a document, whether or not it is open; see [`read_epoch`].
pub async fn stored_epoch(app: &App, tn_id: TnId, doc_id: &str) -> ClResult<Option<String>> {
	let updates = app.crdt_adapter.get_updates(tn_id, doc_id).await?;
	let doc_id = doc_id.to_owned();
	app.worker.run_immed(move || read_epoch(&replay(&updates, &doc_id))).await
}

/// The update that sets `m.epoch` in the content of `doc`, made on a copy: `doc` is unchanged.
fn epoch_update_of(doc: &Doc, epoch: &str) -> ClResult<Vec<u8>> {
	let failed = |e: String| Error::Internal(format!("copying a CRDT document failed: {e}"));
	let state = doc.transact().encode_state_as_update_v1(&StateVector::default());
	let copy = Doc::new();
	let update = Update::decode_v1(&state).map_err(|e| failed(e.to_string()))?;
	copy.transact_mut().apply_update(update).map_err(|e| failed(e.to_string()))?;
	Ok(epoch_update(&copy, Some(epoch)))
}

/// Set `m.epoch` in `doc`, or remove it, and return just that change.
pub(super) fn epoch_update(doc: &Doc, epoch: Option<&str>) -> Vec<u8> {
	let map = doc.get_or_insert_map("m");
	let mut txn = doc.transact_mut();
	match epoch {
		Some(epoch) => {
			map.insert(&mut txn, "epoch", epoch);
		}
		None => {
			map.remove(&mut txn, "epoch");
		}
	}
	txn.encode_update_v1()
}

/// Check `update`, the whole converted document, against the `stored` updates of the original
/// `doc_id`. Returns its schema and epoch. CPU-bound: call it on the worker pool.
///
/// Refused with `DocConverted` if its schema is not higher than the stored one (already converted),
/// and with `ValidationError` if it is no complete document or lacks a valid schema or a new
/// epoch.
pub fn check_converted(
	stored: &[CrdtUpdate],
	update: &[u8],
	doc_id: &str,
) -> ClResult<(i64, String)> {
	let invalid = |reason: &str| Error::ValidationError(reason.to_owned());
	let update = Update::decode_v1(update)
		.map_err(|e| Error::ValidationError(format!("malformed update: {e}")))?;
	let doc = Doc::new();
	{
		let mut txn = doc.transact_mut();
		txn.apply_update(update)
			.map_err(|e| Error::ValidationError(format!("update failed to apply: {e}")))?;
		let store = txn.store();
		if store.pending_update().is_some() || store.pending_ds().is_some_and(|ds| !ds.is_empty()) {
			return Err(invalid("the update is not a complete document"));
		}
	}
	let schema = read_schema(&doc).ok_or_else(|| invalid("missing or invalid m.schema"))?;
	let epoch = read_epoch(&doc).ok_or_else(|| invalid("missing or invalid m.epoch"))?;
	let original = replay(stored, doc_id);
	if schema <= read_schema(&original).unwrap_or(0) {
		return Err(Error::DocConverted);
	}
	if read_epoch(&original).as_deref() == Some(epoch.as_str()) {
		return Err(invalid("m.epoch is not new"));
	}
	Ok((schema, epoch))
}

/// Move the locks of all `states` from `Held` with an id in `locks` to `Exchanging`, or none of
/// them. Each must be [`drained`] too. `states` are in id order, as their locks are nested.
fn start_exchange(states: &[&DocState], locks: &[u64]) -> bool {
	let Some((state, rest)) = states.split_first() else { return true };
	let mut started = false;
	state.conns.send_if_modified(|conns| {
		started = state.lock.send_if_modified(|lock| {
			let start = drained(conns.len(), lock).is_some_and(|(id, _)| locks.contains(&id))
				&& start_exchange(rest, locks);
			if start {
				*lock = LockState::Exchanging;
			}
			start
		});
		false
	});
	started
}

/// Exchange the stored contents of `doc_id` and `other_id`, then append `extra` to `doc_id`.
/// Meanwhile both are registered as locked, so whoever opens one retries. Afterwards neither is
/// registered, so the next open loads what is stored.
///
/// `doc_id` must be locked, and `other_id` too if it is open, by the very acquisitions `locks`
/// names ([`DocLock::id`], [`holds_lock`]): content made under a lock that was lost since may
/// miss edits, even if the lock was taken again with the same nonce.
///
/// Runs in its own task, so that a dropped caller cannot leave the documents registered as locked.
///
/// Only an `Error::Internal` leaves it open whether the exchange happened; compare
/// [`stored_epoch`] then. On any other error nothing was exchanged: `DocNotLocked` if a lock is not
/// held, `ServiceUnavailable` if unstored changes could not be stored first.
pub async fn exchange_locked(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	other_id: &str,
	locks: &[u64],
	extra: Option<CrdtUpdate>,
) -> ClResult<()> {
	let adapter = app.crdt_adapter.clone();
	let (doc_id, other_id, locks) = (doc_id.to_owned(), other_id.to_owned(), locks.to_vec());
	tokio::spawn(async move {
		let exchange = adapter.exchange_docs(tn_id, &doc_id, &other_id, extra);
		exchange_with(adapter.as_ref(), tn_id, &doc_id, &other_id, &locks, exchange).await
	})
	.await
	.map_err(|e| Error::Internal(format!("CRDT exchange task failed: {e}")))?
}

/// [`exchange_locked`], where polling `exchange` does the exchange in the store. No registry lock
/// is held meanwhile, so other documents open as usual.
async fn exchange_with(
	adapter: &dyn CrdtAdapter,
	tn_id: TnId,
	doc_id: &str,
	other_id: &str,
	locks: &[u64],
	exchange: impl Future<Output = ClResult<()>> + Send,
) -> ClResult<()> {
	if doc_id == other_id {
		return Err(Error::ValidationError("cannot exchange a document with itself".into()));
	}
	let mut keys = [(tn_id, doc_id.to_owned()), (tn_id, other_id.to_owned())];
	keys.sort_unstable_by(|a, b| a.1.cmp(&b.1));
	let states = {
		let docs = CRDT_DOCS.read().await;
		if !docs.contains_key(&(tn_id, doc_id.to_owned())) {
			return Err(Error::DocNotLocked);
		}
		keys.each_ref().map(|key| docs.get(key).cloned())
	};
	if !states
		.iter()
		.flatten()
		.all(|s| s.drained_lock().is_some_and(|(id, _)| locks.contains(&id)))
	{
		return Err(Error::DocNotLocked);
	}

	let registered = states.each_ref().map(|s| s.clone().unwrap_or_else(DocState::exchanging));
	// A compaction that is running ends first. With `compacting` held nothing unregisters these
	// states, and a closer that waits for it finds its state unregistered afterwards.
	let mut compacting = Vec::new();
	for state in &registered {
		compacting.push(state.compacting.lock().await);
	}
	for (key, state) in keys.iter().zip(&states) {
		let Some(state) = state else { continue };
		// Unregistered since: compacting its stale doc would delete rows stored after it.
		if !is_registered(key, state).await {
			return Err(Error::DocNotLocked);
		}
		if state.unstored.swap(false, Ordering::SeqCst)
			&& !optimize_document(adapter, tn_id, &key.1, &state.doc, true).await
		{
			state.unstored.store(true, Ordering::SeqCst);
			return Err(Error::ServiceUnavailable("could not store the document, retry".into()));
		}
	}

	let mut docs = CRDT_DOCS.write().await;
	// `other_id` may have been opened since.
	let unchanged = keys.iter().zip(&states).all(|(key, state)| {
		docs.get(key).map(|s| Arc::as_ptr(&s.doc)) == state.as_ref().map(|s| Arc::as_ptr(&s.doc))
	});
	let open: Vec<&DocState> = states.iter().flatten().collect();
	if !unchanged || !start_exchange(&open, locks) {
		return Err(Error::DocNotLocked);
	}
	// A document that is not open gets a locked stand-in: loaded from the store during the exchange,
	// it would have the old content, and its compaction would write that back.
	for (key, state) in keys.iter().zip(&registered) {
		docs.entry(key.clone()).or_insert_with(|| state.clone());
	}
	drop(docs);

	let result = std::panic::AssertUnwindSafe(exchange)
		.catch_unwind()
		.await
		.unwrap_or_else(|_| Err(Error::Internal("the exchange panicked".into())));

	// Unregistered whatever the outcome: an error may arrive after the commit. `compacting` is
	// released only after that.
	let mut docs = CRDT_DOCS.write().await;
	for (key, state) in keys.iter().zip(&registered) {
		docs.remove(key);
		state.lock.send_replace(LockState::Replaced);
	}
	drop(docs);
	match result {
		Ok(()) => {
			info!("Exchanged the contents of docs {} and {}", doc_id, other_id);
			Ok(())
		}
		Err(e) => {
			error!("Exchanging the contents of docs {} and {} failed: {}", doc_id, other_id, e);
			Err(Error::Internal(format!("CRDT exchange failed: {e}")))
		}
	}
}

#[cfg(test)]
mod tests {
	use super::super::tests::{dependent_pair, doc_state};
	use super::super::*;
	use super::*;
	use yrs::{GetString, Text};

	// Epoch //
	//*******//

	#[test]
	fn epoch_matches_follows_the_table() {
		let (a, b) = (Some("epoch-aaaa"), Some("epoch-bbbb"));
		for (doc, client, ok) in [
			(None, Some("new"), true),
			(a, Some("new"), true),
			(None, Some("none"), true),
			(a, Some("none"), false),
			(None, None, true),
			(a, None, false),
			(a, a, true),
			(a, b, false),
			(None, a, false),
			(a, Some(""), false),
			(None, Some(""), false),
		] {
			assert_eq!(epoch_matches(doc, client), ok, "doc {doc:?}, client {client:?}");
		}
	}

	#[test]
	fn read_epoch_ignores_invalid_values() {
		let read = |value: Any| {
			let doc = Doc::new();
			let map = doc.get_or_insert_map("m");
			map.insert(&mut doc.transact_mut(), "epoch", value);
			read_epoch(&doc)
		};
		let text = |s: &str| read(Any::String(s.into()));
		for valid in ["abcDEF_-", &"x".repeat(64)] {
			assert_eq!(text(valid).as_deref(), Some(valid));
		}
		for invalid in ["", "new", "none", "1234567", "has space", "ékezetes", &"x".repeat(65)] {
			assert_eq!(text(invalid), None, "{invalid}");
		}
		assert_eq!(read(Any::Bool(true)), None);
		assert_eq!(read_epoch(&Doc::new()), None);
	}

	// Conversion lock //
	//*****************//

	const NONCE: &str = "nonce-aaaa";
	const ALICE: Option<&str> = Some("alice.example.com");
	const BOB: Option<&str> = Some("bob.example.com");

	/// The nonce of the lock if it is `Held`, drained or not.
	fn held_nonce(state: &DocState) -> Option<String> {
		match &*state.lock.borrow() {
			LockState::Held { nonce, .. } => Some(nonce.clone()),
			_ => None,
		}
	}

	/// Whether `fut` is still waiting after a moment. It is dropped then.
	async fn waits(fut: impl Future) -> bool {
		tokio::time::timeout(Duration::from_millis(50), fut).await.is_err()
	}

	/// Another person and a guest refuse the lock, and the attempt changes nothing. An owner
	/// session, whose tag is the owner's, does not pass for a guest without a tag.
	#[tokio::test]
	async fn a_lock_is_refused_while_others_are_connected() {
		for other in [BOB, None] {
			let state = doc_state();
			let _own = state.register("own", ALICE);
			let _other = state.register("other", other).expect("free");
			for id_tag in [ALICE, None] {
				let r = state.take_lock(NONCE, Some("own"), id_tag, false);
				assert!(matches!(r, Err(LockRefused::InUse)), "{other:?} / {id_tag:?}");
			}
			assert!(!state.is_locked());
			assert!(waits(lock_ended(&state, None)).await, "the other connection stays open");
			assert_eq!(state.conns.borrow().len(), 2);
		}
	}

	#[tokio::test]
	async fn a_lock_ends_the_same_persons_other_connections() {
		let state = doc_state();
		let _own = state.register("own", ALICE).expect("free");
		let other = state.register("other", ALICE).expect("free");
		let (locked, ()) = tokio::join!(
			state.lock_and_drain(NONCE, Some("own"), ALICE, false, DRAIN_TIMEOUT),
			async {
				let close = lock_ended(&state, None).await;
				assert_eq!(close, (CLOSE_CONVERTING, CONVERTING_REASON));
				drop(other);
			}
		);
		let _lock = locked.expect("drained");
		assert_eq!(held_nonce(&state).as_deref(), Some(NONCE));
		assert!(state.register("late", ALICE).is_none(), "refused while held");
		assert_eq!(state.conns.borrow().keys().collect::<Vec<_>>(), ["own"]);
	}

	/// A connection that does not go in time refuses the lock and leaves the doc unlocked.
	#[tokio::test]
	async fn a_drain_that_takes_too_long_frees_the_lock() {
		let state = doc_state();
		let _other = state.register("other", ALICE).expect("free");
		let patience = Duration::from_millis(5);
		let r = state.lock_and_drain(NONCE, None, ALICE, false, patience).await;
		assert!(matches!(r, Err(LockRefused::InUse)));
		assert!(!state.is_locked());
	}

	/// A lock held for too long ends its holder's connection, but not during an exchange.
	#[tokio::test]
	async fn a_lock_expires_unless_an_exchange_has_started() {
		let state = doc_state();
		let mut held = state.take_lock(NONCE, None, ALICE, false).expect("free");
		assert!(waits(lock_ended(&state, Some(&held))).await, "before the deadline");
		held.deadline = tokio::time::Instant::now();
		let close = lock_ended(&state, Some(&held)).await;
		assert_eq!(close, (4425, "conversion timed out"));
		assert!(!state.is_locked());

		let mut held = state.take_lock(NONCE, None, ALICE, false).expect("free again");
		held.deadline = tokio::time::Instant::now();
		assert!(start_exchange(&[&state], &[held.id]));
		assert!(waits(lock_ended(&state, Some(&held))).await, "during an exchange");
		assert_eq!(*state.lock.borrow(), LockState::Exchanging);
	}

	#[test]
	fn a_release_only_acts_on_its_own_lock() {
		let state = doc_state();
		let expired = state.take_lock(NONCE, None, ALICE, false).expect("free");
		assert!(expired.release());
		let again = state.take_lock(NONCE, None, ALICE, false).expect("free");
		drop(expired);
		assert_eq!(
			held_nonce(&state).as_deref(),
			Some(NONCE),
			"a reused nonce is not the old lock's"
		);
		state.lock.send_replace(LockState::Exchanging);
		assert!(!again.release());
		drop(again);
		assert_eq!(*state.lock.borrow(), LockState::Exchanging);
	}

	#[tokio::test]
	async fn a_write_is_refused_while_locked() -> Result<(), Box<dyn std::error::Error>> {
		let (update, _) = dependent_pair()?;
		let state = doc_state();
		let doc = state.doc.lock().await;
		let lock = state.take_lock(NONCE, None, ALICE, false).expect("free");
		let refused = decode_locked(&state, &doc, &update).expect_err("locked");
		assert!(matches!(refused, Refused::Locked));
		assert!(refused.left_doc_untouched(), "does not set `unstored`");
		assert!(doc.transact().state_vector().is_empty());
		assert!(matches!(Error::from(refused), Error::ServiceUnavailable(_)));
		drop(lock);
		assert!(matches!(decode_locked(&state, &doc, &update), Ok((Applied::Changed, None))));
		Ok(())
	}

	/// The receive task is aborted while its store runs: the entry stays, and with it the lock
	/// waits, until the store is done. The same person's store counts too.
	#[tokio::test]
	async fn an_aborted_connection_stays_listed_until_its_store_is_done() {
		let state = doc_state();
		let entry = state.register("other", ALICE).expect("free");
		let (started_tx, started_rx) = tokio::sync::oneshot::channel();
		let (commit_tx, commit_rx) = tokio::sync::oneshot::channel::<()>();
		let receive = tokio::spawn(async move {
			outlive_abort(&entry, async move {
				let _ = started_tx.send(());
				let _ = commit_rx.await;
				Ok(())
			})
			.await
		});
		started_rx.await.expect("the store has started");
		receive.abort();
		assert!(receive.await.is_err_and(|e| e.is_cancelled()));

		assert!(state.conns.borrow().contains_key("other"));
		assert!(waits(state.lock_and_drain(NONCE, None, ALICE, false, DRAIN_TIMEOUT)).await);
		assert!(!state.is_locked(), "an abandoned attempt frees the lock");
		commit_tx.send(()).expect("the store is still running");
		assert!(state.lock_and_drain(NONCE, None, ALICE, false, DRAIN_TIMEOUT).await.is_ok());
	}

	#[tokio::test]
	async fn holds_lock_matches_the_nonce() {
		let (tn, id) = (TnId(1), "test-holds-lock");
		let state = doc_state();
		CRDT_DOCS.write().await.insert((tn, id.to_owned()), state.clone());
		assert!(holds_lock(tn, id, NONCE).await.is_none());
		let lock = state.take_lock(NONCE, None, ALICE, false).expect("free");
		assert_eq!(holds_lock(tn, id, NONCE).await, Some(lock.id));
		assert!(holds_lock(tn, id, "nonce-bbbb").await.is_none());
		assert!(holds_lock(TnId(2), id, NONCE).await.is_none());
		drop(lock);
		assert!(holds_lock(tn, id, NONCE).await.is_none());

		let _own = state.register("own", ALICE).expect("free");
		let other = state.register("other", ALICE).expect("free");
		let _lock = state.take_lock(NONCE, Some("own"), ALICE, false).expect("same person");
		assert!(holds_lock(tn, id, NONCE).await.is_none(), "still draining");
		drop(other);
		assert!(holds_lock(tn, id, NONCE).await.is_some());
		CRDT_DOCS.write().await.remove(&(tn, id.to_owned()));
	}

	// Exchange //
	//**********//

	type TestResult = Result<(), Box<dyn std::error::Error>>;

	const TN: TnId = TnId(990_010);
	const OLD: &str = "epoch-old";
	const NEW: &str = "epoch-new";

	async fn redb() -> Result<
		(tempfile::TempDir, cloudillo_crdt_adapter_redb::CrdtAdapterRedb),
		Box<dyn std::error::Error>,
	> {
		use cloudillo_crdt_adapter_redb::{AdapterConfig, CrdtAdapterRedb};
		let dir = tempfile::tempdir()?;
		let config = AdapterConfig { auto_evict: false, ..AdapterConfig::default() };
		let adapter = CrdtAdapterRedb::new(dir.path(), false, config).await?;
		Ok((dir, adapter))
	}

	fn schema(n: i64) -> (&'static str, Any) {
		("schema", Any::Number(yrs::any::Number::Int(n)))
	}

	fn epoch(s: &str) -> (&'static str, Any) {
		("epoch", Any::String(s.into()))
	}

	/// A whole document with `text` in the root `t` and `meta` in the root map `m`.
	fn content(text: &str, meta: &[(&str, Any)]) -> Vec<u8> {
		let doc = Doc::new();
		let t = doc.get_or_insert_text("t");
		let m = doc.get_or_insert_map("m");
		let mut txn = doc.transact_mut();
		t.insert(&mut txn, 0, text);
		for (key, value) in meta {
			m.insert(&mut txn, *key, value.clone());
		}
		txn.encode_update_v1()
	}

	/// A client's update that changes, adds or deletes `m.epoch` leaves the epoch as it was: live,
	/// after a replay of the stored rows, and for the client once it got the correction.
	#[test]
	fn epoch_is_protected() {
		for (before, after) in [(Some(OLD), Some(NEW)), (None, Some(NEW)), (Some(OLD), None)] {
			let meta: Vec<_> = before.map(epoch).into_iter().collect();
			let base = content("base", &meta);
			let (server, client) = (Doc::new(), Doc::new());
			for doc in [&server, &client] {
				let update = Update::decode_v1(&base).expect("decode");
				doc.transact_mut().apply_update(update).expect("apply");
			}
			let state = doc_state();
			let update = {
				let (t, m) = (client.get_or_insert_text("t"), client.get_or_insert_map("m"));
				let mut txn = client.transact_mut();
				t.insert(&mut txn, 0, "more ");
				match after {
					Some(epoch) => drop(m.insert(&mut txn, "epoch", epoch)),
					None => drop(m.remove(&mut txn, "epoch")),
				}
				txn.encode_update_v1()
			};

			let (applied, correction) = decode_locked(&state, &server, &update).expect("applied");
			assert_eq!(applied, Applied::Changed);
			let correction = correction.expect("a correction");
			let row = with_correction(&update, Some(&correction)).expect("merge");
			let rows = [base, row].map(|data| CrdtUpdate::with_client(data, "u"));
			let replayed = replay(&rows, "d");
			// The correction may reach a peer before the update it follows.
			let peer =
				replay(&[rows[0].clone(), CrdtUpdate::with_client(correction.clone(), "u")], "d");
			for (doc, data) in [(&peer, &update), (&client, &correction)] {
				let update = Update::decode_v1(data).expect("decode");
				doc.transact_mut().apply_update(update).expect("apply");
			}
			for (who, doc) in
				[("server", &server), ("replay", &replayed), ("peer", &peer), ("client", &client)]
			{
				assert_eq!(read_epoch(doc).as_deref(), before, "{who}: {before:?} -> {after:?}");
				let text = doc.get_or_insert_text("t").get_string(&doc.transact());
				assert_eq!(text, "more base", "{who}: {before:?} -> {after:?}");
			}

			// Other changes need none.
			let other = content("x", &[schema(3)]);
			assert!(matches!(decode_locked(&state, &server, &other), Ok((_, None))));
		}
	}

	/// An update refused for its parked blocks stays integrated in part: its epoch must not.
	#[test]
	fn epoch_is_protected_from_a_refused_update() {
		let base = content("base", &[epoch(OLD)]);
		let (server, client) = (Doc::new(), Doc::new());
		for doc in [&server, &client] {
			let update = Update::decode_v1(&base).expect("decode");
			doc.transact_mut().apply_update(update).expect("apply");
		}
		client.get_or_insert_map("m").insert(&mut client.transact_mut(), "epoch", NEW);
		let sv = server.transact().state_vector();
		let epoch_change = client.transact().encode_state_as_update_v1(&sv);
		// Another client's second insert without its first: it parks.
		let other = Doc::new();
		let t = other.get_or_insert_text("t");
		t.insert(&mut other.transact_mut(), 0, "a");
		let sv = other.transact().state_vector();
		t.insert(&mut other.transact_mut(), 1, &"b".repeat(PARKED_MAX + 1));
		let parks = other.transact().encode_state_as_update_v1(&sv);
		let update = yrs::merge_updates_v1([epoch_change, parks]).expect("merge");

		let (applied, _) = decode_locked(&doc_state(), &server, &update).expect("decoded");
		assert_eq!(applied, Applied::PendingOverflow);
		assert_eq!(read_epoch(&server).as_deref(), Some(OLD));
	}

	/// Store an old document under `a` and its conversion under `b`. The adapter's keys hold
	/// only the first 24 bytes of an id, so ids are short.
	async fn store_pair(adapter: &dyn CrdtAdapter, a: &str, b: &str) -> ClResult<()> {
		let old = content("old", &[schema(1), epoch(OLD)]);
		let new = content("new", &[schema(2), epoch(NEW)]);
		adapter.store_update(TN, a, CrdtUpdate::new(old)).await?;
		adapter.store_update(TN, b, CrdtUpdate::new(new)).await
	}

	/// The stored text and epoch, what the next open loads.
	async fn stored(adapter: &dyn CrdtAdapter, id: &str) -> ClResult<(String, Option<String>)> {
		let doc = replay(&adapter.get_updates(TN, id).await?, id);
		let text = doc.get_or_insert_text("t").get_string(&doc.transact());
		Ok((text, read_epoch(&doc)))
	}

	fn is(text: &str, epoch: &str) -> (String, Option<String>) {
		(text.to_owned(), Some(epoch.to_owned()))
	}

	async fn open(adapter: &dyn CrdtAdapter, id: &str) -> ClResult<DocState> {
		let doc = replay(&adapter.get_updates(TN, id).await?, id);
		let state = DocState::new(doc, None, 0);
		CRDT_DOCS.write().await.insert((TN, id.to_owned()), state.clone());
		Ok(state)
	}

	fn lock(state: &DocState) -> HeldLock {
		state.take_lock(NONCE, None, ALICE, false).expect("free")
	}

	async fn exchange(adapter: &dyn CrdtAdapter, a: &str, b: &str) -> ClResult<()> {
		let mut locks = Vec::new();
		for id in [a, b] {
			locks.extend(holds_lock(TN, id, NONCE).await);
		}
		exchange_with(adapter, TN, a, b, &locks, adapter.exchange_docs(TN, a, b, None)).await
	}

	/// The holder stays connected; an unstored change of the original goes with it.
	#[tokio::test]
	async fn an_exchange_swaps_the_contents_and_evicts_the_doc() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "ex-a", "ex-b").await?;
		let state = open(&adapter, "ex-a").await?;
		{
			let doc = state.doc.lock().await;
			doc.get_or_insert_text("t").insert(&mut doc.transact_mut(), 3, "!");
			state.unstored.store(true, Ordering::SeqCst);
		}
		let _own = state.register("own", ALICE).expect("free");
		let held = state.take_lock(NONCE, Some("own"), ALICE, false).expect("same person");

		exchange(&adapter, "ex-a", "ex-b").await?;
		assert_eq!(stored(&adapter, "ex-a").await?, is("new", NEW));
		assert_eq!(stored(&adapter, "ex-b").await?, is("old!", OLD));
		assert!(!doc_is_open(TN, "ex-a").await);
		drop(held);
		assert_eq!(*state.lock.borrow(), LockState::Replaced);
		assert!(state.register("late", ALICE).is_none());
		let refused = decode_locked(&state, &*state.doc.lock().await, &content("x", &[]));
		assert!(matches!(refused, Err(Refused::Locked)));
		Ok(())
	}

	/// The closer took its copy of the state before the exchange and gets to compact after it.
	#[tokio::test]
	async fn a_stale_closer_does_not_write_the_old_state_back() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "st-a", "st-b").await?;
		// A second row, so that a compaction would not be skipped.
		let more = CrdtUpdate::new(content(&"x".repeat(1000), &[]));
		adapter.store_update(TN, "st-b", more).await?;
		let rows = |updates: Vec<CrdtUpdate>| updates.into_iter().map(|u| u.data).collect();
		let converted: Vec<Vec<u8>> = rows(adapter.get_updates(TN, "st-b").await?);
		let state = open(&adapter, "st-a").await?;
		let stale = state.clone();
		let _lock = lock(&state);

		exchange(&adapter, "st-a", "st-b").await?;
		assert!(!compact_state(&adapter, &(TN, "st-a".to_owned()), &stale).await);
		let after: Vec<Vec<u8>> = rows(adapter.get_updates(TN, "st-a").await?);
		assert_eq!(after, converted);
		Ok(())
	}

	/// Another lock's id, no lock any more, not open at all.
	#[tokio::test]
	async fn an_exchange_without_the_lock_conflicts() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "nl-a", "nl-b").await?;
		let state = open(&adapter, "nl-a").await?;
		let held_lock = lock(&state);
		let swap = adapter.exchange_docs(TN, "nl-a", "nl-b", None);
		let r =
			exchange_with(&adapter, TN, "nl-a", "nl-b", &[held_lock.id + 1_000_000], swap).await;
		assert!(matches!(r, Err(Error::DocNotLocked)), "{r:?}");
		assert_eq!(held_nonce(&state).as_deref(), Some(NONCE));

		drop(held_lock);
		let r = exchange(&adapter, "nl-a", "nl-b").await;
		assert!(matches!(r, Err(Error::DocNotLocked)), "the holder has gone: {r:?}");
		assert!(!state.is_locked());

		CRDT_DOCS.write().await.remove(&(TN, "nl-a".to_owned()));
		let r = exchange(&adapter, "nl-a", "nl-b").await;
		assert!(matches!(r, Err(Error::DocNotLocked)), "not open: {r:?}");
		assert_eq!(stored(&adapter, "nl-a").await?, is("old", OLD));
		assert_eq!(stored(&adapter, "nl-b").await?, is("new", NEW));
		Ok(())
	}

	/// During the exchange no registry lock is held, and neither document can be opened, whether or
	/// not it was open before.
	#[tokio::test]
	async fn a_running_exchange_blocks_only_its_own_docs() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "rx-a", "rx-b").await?;
		let state = open(&adapter, "rx-a").await?;
		let held = lock(&state);
		let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
		let swap = async {
			let _ = go_rx.await;
			adapter.exchange_docs(TN, "rx-a", "rx-b", None).await
		};
		let locks = [held.id];
		let mut running = Box::pin(exchange_with(&adapter, TN, "rx-a", "rx-b", &locks, swap));
		assert!(waits(&mut running).await, "gated");

		open(&adapter, "rx-other").await?;
		assert!(unregister_if_idle(TN, "rx-other").await);
		let mut joined = Vec::new();
		for id in ["rx-a", "rx-b"] {
			let (state, ..) = open_doc(TN, id).await?;
			assert!(state.register("late", ALICE).is_none(), "{id}");
			assert!(matches!(
				state.take_lock(NONCE, None, ALICE, true),
				Err(LockRefused::Converting)
			));
			// A closer waits, and must not write its state back afterwards.
			let key = (TN, id.to_owned());
			assert!(waits(compact_state(&adapter, &key, &state)).await, "{id}");
			joined.push((key, state));
		}

		go_tx.send(()).expect("still running");
		running.await?;
		for (key, state) in joined {
			assert!(!doc_is_open(TN, &key.1).await, "{}", key.1);
			assert_eq!(*state.lock.borrow(), LockState::Replaced, "{}", key.1);
			assert!(!compact_state(&adapter, &key, &state).await);
		}
		assert_eq!(stored(&adapter, "rx-a").await?, is("new", NEW));
		assert_eq!(stored(&adapter, "rx-b").await?, is("old", OLD));
		Ok(())
	}

	#[tokio::test]
	async fn a_panicking_exchange_is_internal_and_evicts_both() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "pa-a", "pa-b").await?;
		let state = open(&adapter, "pa-a").await?;
		let held = lock(&state);
		let swap = async { panic!("in the exchange") };
		let r = exchange_with(&adapter, TN, "pa-a", "pa-b", &[held.id], swap).await;
		assert!(matches!(r, Err(Error::Internal(_))), "{r:?}");
		for id in ["pa-a", "pa-b"] {
			assert!(!doc_is_open(TN, id).await, "{id}");
		}
		assert_eq!(*state.lock.borrow(), LockState::Replaced);
		Ok(())
	}

	/// An exchange that waits for a running compaction checks the registry again after it: the
	/// document may have been unregistered, or the other one opened.
	#[tokio::test]
	async fn an_exchange_checks_the_registry_again_after_a_compaction() -> TestResult {
		let (_dir, adapter) = redb().await?;
		for (a, b, unregister) in [("ra-a", "ra-b", true), ("ro-a", "ro-b", false)] {
			store_pair(&adapter, a, b).await?;
			let state = open(&adapter, a).await?;
			let held = lock(&state);
			let locks = [held.id];
			let compacting = state.compacting.lock().await;
			let swap = adapter.exchange_docs(TN, a, b, None);
			let mut running = Box::pin(exchange_with(&adapter, TN, a, b, &locks, swap));
			assert!(waits(&mut running).await, "{a}: waits for the compaction");
			if unregister {
				// Nor is the stale state stored, though it has unstored changes.
				let doc = state.doc.lock().await;
				doc.get_or_insert_text("t").insert(&mut doc.transact_mut(), 3, "!");
				state.unstored.store(true, Ordering::SeqCst);
				CRDT_DOCS.write().await.remove(&(TN, a.to_owned()));
			} else {
				open(&adapter, b).await?;
			}
			drop(compacting);
			let r = running.await;
			assert!(matches!(r, Err(Error::DocNotLocked)), "{a}: {r:?}");
			assert_eq!(state.held_by(NONCE), Some(held.id), "{a}: not exchanging");
			assert_eq!(stored(&adapter, a).await?, is("old", OLD));
			assert_eq!(stored(&adapter, b).await?, is("new", NEW));
			for id in [a, b] {
				CRDT_DOCS.write().await.remove(&(TN, id.to_owned()));
			}
		}
		Ok(())
	}

	#[tokio::test]
	async fn an_open_other_doc_must_have_the_same_lock() -> TestResult {
		let (_dir, adapter) = redb().await?;
		store_pair(&adapter, "ot-a", "ot-b").await?;
		let (a, b) = (open(&adapter, "ot-a").await?, open(&adapter, "ot-b").await?);
		let lock = lock(&a);
		let stranger = LockState::Held { id: lock.id + 1_000_000, nonce: NONCE.into() };
		for other in [LockState::Free, stranger] {
			b.lock.send_replace(other.clone());
			let swap = adapter.exchange_docs(TN, "ot-a", "ot-b", None);
			let r = exchange_with(&adapter, TN, "ot-a", "ot-b", &[lock.id], swap).await;
			assert!(matches!(r, Err(Error::DocNotLocked)), "{other:?}: {r:?}");
			// Neither lock moves alone.
			assert!(!start_exchange(&[&a, &b], &[lock.id]));
			assert_eq!(a.held_by(NONCE), Some(lock.id));
			assert_eq!(*b.lock.borrow(), other);
		}
		assert_eq!(stored(&adapter, "ot-a").await?, is("old", OLD));
		for id in ["ot-a", "ot-b"] {
			assert!(CRDT_DOCS.write().await.remove(&(TN, id.to_owned())).is_some());
		}
		Ok(())
	}

	/// Were the doc unregistered and opened again, a lock would not wait for the store.
	#[tokio::test]
	async fn a_doc_stays_registered_while_a_store_runs() -> TestResult {
		let (_dir, adapter) = redb().await?;
		let state = open(&adapter, "rs-a").await?;
		let store = state.register("aborted", ALICE).expect("free");
		assert!(!unregister_if_idle(TN, "rs-a").await);
		assert!(compact_and_unregister_once(&adapter, TN, "rs-a").await, "to be retried");
		assert!(doc_is_open(TN, "rs-a").await);
		drop(store);
		assert!(unregister_if_idle(TN, "rs-a").await);
		Ok(())
	}

	#[test]
	fn check_converted_refuses_anything_but_a_complete_conversion() -> TestResult {
		let original = [CrdtUpdate::new(content("old", &[schema(1), epoch(OLD)]))];
		let check = |meta: &[(&str, Any)]| check_converted(&original, &content("new", meta), "doc");

		assert_eq!(check(&[schema(2), epoch(NEW)])?, (2, NEW.to_owned()));
		assert_eq!(check(&[schema(1000), epoch(NEW)])?, (1000, NEW.to_owned()));
		let unversioned = [CrdtUpdate::new(content("old", &[]))];
		let first = content("new", &[schema(1), epoch(NEW)]);
		assert_eq!(check_converted(&unversioned, &first, "doc")?, (1, NEW.to_owned()));

		for lower in [0, 1] {
			let r = check(&[schema(lower), epoch(NEW)]);
			assert!(matches!(r, Err(Error::DocConverted)), "schema {lower}: {r:?}");
		}
		for meta in [
			vec![schema(2)],
			vec![schema(2), epoch("short")],
			vec![schema(2), epoch(OLD)],
			vec![epoch(NEW)],
			vec![schema(1001), epoch(NEW)],
			vec![schema(-1), epoch(NEW)],
			vec![("schema", Any::String("2".into())), epoch(NEW)],
		] {
			let r = check(&meta);
			assert!(matches!(r, Err(Error::ValidationError(_))), "{meta:?}: {r:?}");
		}
		let (_, incomplete) = dependent_pair()?;
		for update in [incomplete.as_slice(), b"\xff\xff\xff"] {
			let r = check_converted(&original, update, "doc");
			assert!(matches!(r, Err(Error::ValidationError(_))), "{r:?}");
		}
		Ok(())
	}
}

// vim: ts=4
