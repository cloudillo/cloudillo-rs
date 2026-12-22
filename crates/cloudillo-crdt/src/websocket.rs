// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! WebSocket CRDT Handler - Collaborative Document Editing
//!
//! The CRDT protocol (`/ws/crdt/:doc_id`) provides real-time collaborative editing
//! using Yjs conflict-free replicated data types.
//!
//! Message Format (Binary):
//! Messages use the Yjs sync protocol format directly (lib0 encoding):
//! - MSG_SYNC (0): Sync protocol messages (SyncStep1, SyncStep2, Update)
//! - MSG_AWARENESS (1): User presence/cursor updates
//!
//! All messages are encoded/decoded using yrs::sync::Message.

use crate::prelude::*;
use axum::body::Bytes;
use axum::extract::ws::CloseFrame;
use axum::extract::ws::{Message, WebSocket};
use cloudillo_core::ydoc::replay_into;
use cloudillo_types::crdt_adapter::{CrdtAdapter, CrdtUpdate};
use futures::sink::SinkExt;
use futures::stream::SplitSink;
use futures::stream::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use yrs::block::ClientID;
use yrs::sync::awareness::AwarenessUpdateEntry;
use yrs::sync::{AwarenessUpdate, Message as YMessage, SyncMessage};
use yrs::updates::decoder::Decode;
use yrs::updates::encoder::Encode;
use yrs::{Doc, Map, ReadTxn, StateVector, Transact, Update, WriteTxn};

mod conversion;

pub use conversion::{
	CLOSE_CONVERTING, CLOSE_LOCK_BUSY, CLOSE_REPLACED, CONVERT_MAX, CONVERTING_REASON, DocLock,
	LockRefused, LockRequest, REPLACED_REASON, check_converted, exchange_locked, holds_lock,
	lock_doc, stored_epoch, valid_nonce,
};
use conversion::{LockState, epoch_matches, epoch_update, lock_ended, read_epoch};

/// Throttle interval for access/modification tracking (60 seconds)
const TRACKING_THROTTLE_SECS: u64 = 60;

/// Updates above this hold [`LARGE_UPDATES`] while decoded, applied and stored.
pub const LARGE_UPDATE_BYTES: usize = 4 * 1024 * 1024;

/// Body cap of the HTTP side channel (`POST /api/files/{id}/crdt-update`), which carries
/// updates too large for a WebSocket frame.
pub const LARGE_HTTP_MAX: usize = 32 * 1024 * 1024;

/// How long one peer may take to accept a forwarded message before it is dropped, on top of
/// the time [`PEER_MIN_RATE`] allows for the message's size.
const PEER_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Slowest accepted peer, in bytes per second, for forwarding a large broadcast.
const PEER_MIN_RATE: usize = 256 * 1024;

/// Bytes of HTTP-side-channel broadcasts one doc may have in flight (held by a ring
/// slot or a forwarder), so a stalled peer cannot pin unbounded memory.
const DOC_BROADCAST_BUDGET: usize = 64 * 1024 * 1024;

/// Cap on the parked (pending) blocks of one doc, see [`apply_reporting_change`].
const PARKED_MAX: usize = LARGE_UPDATE_BYTES;

/// Large updates read into memory, decoded, applied and stored at once.
const LARGE_APPLY_CONCURRENCY: usize = 2;

// Memory ceiling for large updates being applied: LARGE_APPLY_CONCURRENCY × LARGE_HTTP_MAX.
static LARGE_UPDATES: tokio::sync::Semaphore =
	tokio::sync::Semaphore::const_new(LARGE_APPLY_CONCURRENCY);

/// Take a [`LARGE_UPDATES`] permit, held while a spooled large update is read into memory,
/// decoded, applied and stored. Waits without bound: waiters hold disk, not memory.
pub async fn large_apply_permit() -> ClResult<tokio::sync::SemaphorePermit<'static>> {
	LARGE_UPDATES
		.acquire()
		.await
		.map_err(|_| Error::Internal("large-update semaphore closed".into()))
}

/// What an HTTP side-channel request holds its [`http_update_slot`] for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HttpSlot {
	/// An update by the user with this id tag.
	User(String),
	/// A conversion of the document with this id.
	Convert(String),
	/// One of the conversions the user with this id tag may run at a time, by index.
	ConvertBy(String, usize),
}

/// Frees its slot in [`HTTP_INFLIGHT`] on drop.
struct Queued((TnId, HttpSlot));

impl Drop for Queued {
	fn drop(&mut self) {
		HTTP_INFLIGHT.lock().remove(&self.0);
	}
}

static HTTP_INFLIGHT: std::sync::LazyLock<parking_lot::Mutex<HashSet<(TnId, HttpSlot)>>> =
	std::sync::LazyLock::new(parking_lot::Mutex::default);

/// One HTTP side-channel request per [`HttpSlot`] at a time, large or small; the slot is freed
/// when the returned guard drops. `None` if it is taken.
pub fn http_update_slot(tn_id: TnId, slot: HttpSlot) -> Option<impl Send + 'static> {
	let key = (tn_id, slot);
	HTTP_INFLIGHT.lock().insert(key.clone()).then(|| Queued(key))
}

type BroadcastRx = tokio::sync::broadcast::Receiver<(String, Bytes)>;

/// Bytes reserved against a doc's [`DocState::inflight`], released on drop.
struct Reserved {
	inflight: Arc<AtomicUsize>,
	n: usize,
}

impl Reserved {
	/// Reserve `n` bytes, or `None` if that would pass [`DOC_BROADCAST_BUDGET`].
	// `try_update` needs a newer Rust than MSRV 1.89; switch when MSRV is bumped
	#[allow(deprecated)]
	fn take(inflight: &Arc<AtomicUsize>, n: usize) -> Option<Self> {
		inflight
			.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
				cur.checked_add(n).filter(|&t| t <= DOC_BROADCAST_BUDGET)
			})
			.ok()
			.map(|_| Self { inflight: inflight.clone(), n })
	}
}

impl Drop for Reserved {
	fn drop(&mut self) {
		self.inflight.fetch_sub(self.n, Ordering::SeqCst);
	}
}

/// A broadcast payload, holding its doc's [`Reserved`] bytes until the last ring slot or
/// forwarder holding it drops.
struct Tracked {
	data: Bytes,
	_reserved: Reserved,
}

impl AsRef<[u8]> for Tracked {
	fn as_ref(&self) -> &[u8] {
		&self.data
	}
}

/// Sets the doc's `unstored` flag on drop unless disarmed: whatever left the live doc ahead
/// of the stored rows (store failure, a rejected update that integrated blocks, a cancelled
/// future between apply and store) makes the next compaction write the full state.
struct UnstoredGuard<'a>(Option<&'a AtomicBool>);

impl UnstoredGuard<'_> {
	fn disarm(mut self) {
		self.0 = None;
	}
}

impl Drop for UnstoredGuard<'_> {
	fn drop(&mut self) {
		if let Some(flag) = self.0 {
			flag.store(true, Ordering::SeqCst);
		}
	}
}

/// CRDT connection tracking
struct CrdtConnection {
	conn_id: String, // Unique connection ID (to distinguish multiple tabs from same user)
	/// Who this connection is authenticated as. `None` for an anonymous share-link
	/// visitor — there is no identity to assert on their behalf, which is what
	/// [`stamp_awareness_identity`] keys off.
	id_tag: Option<String>,
	doc_id: String,
	tn_id: TnId,
	/// Shared with every other connection on this document: broadcast channels, live doc.
	state: DocState,
	// User activity tracking state (throttled)
	last_access_update: Mutex<Option<Instant>>,
	last_modify_update: Mutex<Option<Instant>>,
	has_modified: AtomicBool,
	/// Lists this connection in [`DocState::conns`].
	entry: Arc<ConnEntry>,
}

impl CrdtConnection {
	/// The identity to log and to record file activity under. Empty for a guest.
	fn user_id(&self) -> &str {
		self.id_tag.as_deref().unwrap_or_default()
	}
}

/// Which connection owns a Yjs clientId on a document, and the highest clock seen
/// for it.
struct AwarenessOwner {
	conn_id: Box<str>,
	clock: u32,
}

/// Largest number of Yjs clientIds one connection may own on a document.
///
/// A browser tab publishes one, and a reconnecting tab briefly needs a second while the
/// old connection's [`drain_awareness_removal`] has not run yet. Anything beyond a
/// handful is a client bug or an attempt to grow this map without bound — awareness is
/// ungated by `read_only`, so a read-only share-link visitor reaches this path too.
const MAX_AWARENESS_CLIENT_IDS_PER_CONN: usize = 8;

/// Per-document map of Yjs clientId -> owning connection, plus the per-connection
/// counts that bound it.
///
/// A Yjs clientId is allocated client-side with no server-verifiable provenance, so
/// ownership is established by first publish — the protocol offers no alternative. It
/// is what lets the server tell a connection's own awareness apart from the peer states
/// it legitimately relays (see [`stamp_awareness_identity`]), and what lets the server
/// emit an awareness removal on disconnect.
///
/// Both halves are always mutated under the same lock: `claimed[c]` is the number of
/// `owners` entries whose `conn_id` is `c`, and [`drain_awareness_removal`] clears both.
///
#[derive(Default)]
struct AwarenessOwners {
	owners: HashMap<ClientID, AwarenessOwner>,
	claimed: HashMap<Box<str>, usize>,
}

type SharedAwarenessOwners = Arc<Mutex<AwarenessOwners>>;

/// The v1 encoding of a doc's pending (parked) blocks, `None` while nothing is parked.
/// Invariant: it equals the encoding of the live doc's current pending set. Only touched
/// with the doc mutex held, and only re-encoded when that set changes.
type ParkedCache = Arc<parking_lot::Mutex<Option<Vec<u8>>>>;

/// The v1 encoding of `txn`'s pending blocks, for [`ParkedCache`].
fn encode_parked<T: ReadTxn>(txn: &T) -> Option<Vec<u8>> {
	txn.store().pending_update().map(|p| p.update.encode_v1())
}

/// How long a peer may take to accept a close frame before the connection ends without it.
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Live connections and HTTP updates of a doc: id to the holder's id tag, `None` for a guest.
type ConnTable = tokio::sync::watch::Sender<HashMap<String, Option<String>>>;

/// An entry of [`DocState::conns`], removed on drop. Whatever can still store under the doc
/// holds a clone (see [`outlive_abort`]), so no entry left means no write in flight.
struct ConnEntry {
	conns: Arc<ConnTable>,
	conn_id: String,
}

impl Drop for ConnEntry {
	fn drop(&mut self) {
		self.conns.send_modify(|conns| {
			conns.remove(&self.conn_id);
		});
	}
}

/// Run `fut` in its own task that holds `entry` to its end: `store_update` commits on the
/// blocking pool, which an abort of the awaiting task does not cancel.
async fn outlive_abort<T: Send + 'static>(
	entry: &Arc<ConnEntry>,
	fut: impl Future<Output = ClResult<T>> + Send + 'static,
) -> ClResult<T> {
	let entry = entry.clone();
	tokio::spawn(async move {
		let res = fut.await;
		drop(entry);
		res
	})
	.await
	.map_err(|e| Error::Internal(format!("CRDT store task failed: {e}")))?
}

/// Per-document state: broadcast channels + live Y.Doc
#[derive(Clone)]
struct DocState {
	awareness_tx: Arc<tokio::sync::broadcast::Sender<(String, Bytes)>>,
	sync_tx: Arc<tokio::sync::broadcast::Sender<(String, Bytes)>>,
	doc: Arc<Mutex<Doc>>,
	awareness_owners: SharedAwarenessOwners,
	/// Held while a closing connection compacts the doc, so two closers never compact at once:
	/// the second waits, then compacts again. A tokio mutex releases on unwind.
	compacting: Arc<tokio::sync::Mutex<()>>,
	/// The live doc may hold changes no stored row has (see [`UnstoredGuard`]): the next
	/// compaction writes the full state even when it would not shrink anything.
	unstored: Arc<AtomicBool>,
	/// Bytes of large broadcasts in flight, bounded by [`DOC_BROADCAST_BUDGET`].
	inflight: Arc<AtomicUsize>,
	/// See [`ParkedCache`].
	parked: ParkedCache,
	/// Encoded bytes loaded plus applied since, for [`open_doc_usage`]. An estimate: it leaves
	/// out yrs' in-memory overhead.
	bytes: Arc<AtomicUsize>,
	/// Who is connected. Its internal lock also covers every decision to take `lock`, so a
	/// connection is either listed before the lock is taken or refused by it. Lock order:
	/// `conns`, then `lock`.
	conns: Arc<ConnTable>,
	lock: Arc<tokio::sync::watch::Sender<LockState>>,
}

impl DocState {
	/// `parked` is [`encode_parked`] of `doc`, `bytes` the encoded size it was loaded from.
	fn new(doc: Doc, parked: Option<Vec<u8>>, bytes: usize) -> Self {
		Self {
			awareness_tx: Arc::new(tokio::sync::broadcast::channel(256).0),
			sync_tx: Arc::new(tokio::sync::broadcast::channel(256).0),
			doc: Arc::new(Mutex::new(doc)),
			awareness_owners: Arc::new(Mutex::default()),
			compacting: Arc::new(tokio::sync::Mutex::new(())),
			unstored: Arc::new(AtomicBool::new(false)),
			inflight: Arc::new(AtomicUsize::new(0)),
			parked: Arc::new(parking_lot::Mutex::new(parked)),
			bytes: Arc::new(AtomicUsize::new(bytes)),
			conns: Arc::new(tokio::sync::watch::channel(HashMap::new()).0),
			lock: Arc::new(tokio::sync::watch::channel(LockState::Free).0),
		}
	}

	/// List a connection, or `None` if the doc is locked.
	fn register(&self, conn_id: &str, id_tag: Option<&str>) -> Option<Arc<ConnEntry>> {
		self.conns
			.send_if_modified(|conns| {
				let free = !self.is_locked();
				if free {
					conns.insert(conn_id.to_owned(), id_tag.map(str::to_owned));
				}
				free
			})
			.then(|| Arc::new(ConnEntry { conns: self.conns.clone(), conn_id: conn_id.to_owned() }))
	}

	/// No connection holds a receiver on either channel.
	fn is_idle(&self) -> bool {
		self.awareness_tx.receiver_count() == 0 && self.sync_tx.receiver_count() == 0
	}

	/// Join this doc: subscribe to both channels. Call with the registry guard held, so
	/// the close path's idle check counts the joiner before the guard drops.
	fn join(&self) -> (DocState, BroadcastRx, BroadcastRx) {
		(self.clone(), self.sync_tx.subscribe(), self.awareness_tx.subscribe())
	}
}

/// Type alias for the CRDT document registry
type CrdtDocRegistry = tokio::sync::RwLock<HashMap<(TnId, String), DocState>>;

// Global registry of CRDT documents and their connections
static CRDT_DOCS: std::sync::LazyLock<CrdtDocRegistry> =
	std::sync::LazyLock::new(|| tokio::sync::RwLock::new(HashMap::new()));

/// Join `doc_id`, loading it from the store if no connection has it open.
///
/// The write lock is held across load_or_init_doc so that only one connection ever initializes a
/// document (no duplicate initial updates). Both paths subscribe while the guard is held — see
/// [`DocState::join`].
async fn join_or_load(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
) -> ClResult<(DocState, BroadcastRx, BroadcastRx)> {
	let key = (tn_id, doc_id.to_owned());
	let joined = CRDT_DOCS.read().await.get(&key).map(DocState::join);
	if let Some(joined) = joined {
		return Ok(joined);
	}
	let mut docs = CRDT_DOCS.write().await;
	// Re-check: another connection may have inserted while we waited
	if let Some(state) = docs.get(&key) {
		return Ok(state.join());
	}
	let (live_doc, parked, bytes) = load_or_init_doc(app, tn_id, doc_id).await?;
	let state = DocState::new(live_doc, parked, bytes);
	let joined = state.join();
	docs.insert(key, state);
	Ok(joined)
}

/// Whether a joined connection may stay: the doc is not locked and its epoch matches, then it is
/// listed in [`DocState::conns`]. One with `convert` also takes the lock. `Err` is the close
/// `(code, reason)`.
#[expect(clippy::too_many_arguments, reason = "one call site, all of them per-connection")]
async fn admit(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	state: &DocState,
	conn_id: &str,
	holder_tag: Option<&str>,
	epoch: Option<&str>,
	convert: Option<&LockRequest>,
) -> Result<(Arc<ConnEntry>, Option<DocLock>), (u16, &'static str)> {
	let code = if convert.is_some() { CLOSE_LOCK_BUSY } else { CLOSE_CONVERTING };
	let locked = (code, CONVERTING_REASON);
	// Before the epoch: a state being exchanged has the old one or none, and clients stop on
	// CLOSE_REPLACED but retry on CLOSE_CONVERTING.
	if state.is_locked() {
		return Err(locked);
	}
	let doc_epoch = read_epoch(&*state.doc.lock().await);
	if !epoch_matches(doc_epoch.as_deref(), epoch) {
		return Err((CLOSE_REPLACED, REPLACED_REASON));
	}
	// It may have been locked since.
	let entry = state.register(conn_id, holder_tag).ok_or(locked)?;
	let Some(LockRequest { nonce, force }) = convert else { return Ok((entry, None)) };
	// The socket is not read meanwhile, so a holder that leaves now is noticed only after the
	// drain, within DRAIN_TIMEOUT.
	let lock = lock_doc(app, tn_id, doc_id, nonce, Some(conn_id), holder_tag, *force)
		.await
		.map_err(|refused| refused.close())?;
	Ok((entry, Some(lock)))
}

/// Handle a CRDT connection
///
/// The `read_only` parameter controls whether this connection can send updates.
/// Read-only connections can receive sync messages and awareness updates,
/// but their Update messages will be rejected.
///
/// `id_tag` is `Some` only for an authenticated connection; an anonymous share-link
/// visitor connects as `None`. That is a different question from `read_only` (a
/// signed-in reader is read-only but not anonymous), and it is what decides whose
/// identity gets stamped onto relayed awareness — see [`stamp_awareness_identity`].
///
/// `epoch` is the client's `epoch` query parameter; on a mismatch (see [`epoch_matches`]) the
/// socket is closed with [`CLOSE_REPLACED`] before anything is sent or applied.
///
/// `holder_tag` is the normalised `AuthCtx::holder_tag`, which unlike `id_tag` also names an
/// owner session. With `convert` the connection locks the document (see [`lock_doc`]) for as
/// long as it is open, [`CONVERT_MAX`] at most, and is read-only itself. The caller has checked
/// write access, the holder and the nonce.
///
/// `liveness` closes the socket when the token expires or its 60s access re-check fails
/// (see [`cloudillo_core::middleware::WsLiveness::lost`]).
#[expect(clippy::too_many_arguments, reason = "one call site, all of them per-connection")]
pub async fn handle_crdt_connection(
	mut ws: WebSocket,
	id_tag: Option<String>,
	holder_tag: Option<String>,
	doc_id: String,
	app: App,
	tn_id: TnId,
	read_only: bool,
	epoch: Option<String>,
	convert: Option<LockRequest>,
	liveness: cloudillo_core::middleware::WsLiveness,
) {
	let user_id = id_tag.as_deref().unwrap_or_default().to_owned();
	// Generate unique connection ID
	let conn_id = cloudillo_types::utils::random_id()
		.unwrap_or_else(|_| format!("conn-{}", cloudillo_core::ws_broadcast::now_timestamp()));
	info!("CRDT connection: {} / {} (tn_id={}, conn_id={})", user_id, doc_id, tn_id.0, conn_id);

	let (doc_state, sync_rx, awareness_rx) = match join_or_load(&app, tn_id, &doc_id).await {
		Ok(joined) => joined,
		Err(e) => {
			warn!("Failed to load doc {}, closing connection: {}", doc_id, e);
			return;
		}
	};

	let admitted = admit(
		&app,
		tn_id,
		&doc_id,
		&doc_state,
		&conn_id,
		holder_tag.as_deref(),
		epoch.as_deref(),
		convert.as_ref(),
	)
	.await;
	let (entry, lock) = match admitted {
		Ok(admitted) => admitted,
		Err((close_code, reason)) => {
			info!("CRDT connection refused ({}: {}): {} / {}", close_code, reason, user_id, doc_id);
			// The idle check counts these receivers.
			drop((sync_rx, awareness_rx));
			let frame = CloseFrame { code: close_code, reason: reason.into() };
			let send = ws.send(Message::Close(Some(frame)));
			let _ = tokio::time::timeout(CLOSE_SEND_TIMEOUT, send).await;
			drop(ws);
			compact_and_unregister_if_idle(app, tn_id, doc_id).await;
			return;
		}
	};
	// The holder sends its result in the convert request, never through the socket.
	let read_only = read_only || lock.is_some();

	let conn = Arc::new(CrdtConnection {
		conn_id: conn_id.clone(),
		id_tag,
		doc_id: doc_id.clone(),
		tn_id,
		state: doc_state,
		last_access_update: Mutex::new(None),
		last_modify_update: Mutex::new(None),
		has_modified: AtomicBool::new(false),
		entry,
	});

	// Record initial file access (throttled)
	record_file_access_throttled(&app, &conn).await;

	// Split WebSocket for concurrent operations
	let (ws_tx, ws_rx) = ws.split();
	let ws_tx: Arc<tokio::sync::Mutex<_>> = Arc::new(tokio::sync::Mutex::new(ws_tx));

	// Server's SyncStep1 (state vector from live doc — instant, no DB read)
	let sv = conn.state.doc.lock().await.transact().state_vector();
	let sync_step1 = YMessage::Sync(SyncMessage::SyncStep1(sv)).encode_v1();
	info!("Sending SyncStep1 to {} for doc {} ({} bytes)", user_id, doc_id, sync_step1.len());

	// Heartbeat task - sends SyncStep1, then ping frames to keep connection alive. Not sent from
	// here: a peer that does not read would keep this connection from noticing a lock. The guard is
	// taken before any other task is spawned, so SyncStep1 is the first frame.
	let first_tx = ws_tx.clone().lock_owned().await;
	let heartbeat_task = spawn_heartbeat_task(user_id, sync_step1.into(), first_tx, ws_tx.clone());

	// WebSocket receive task - handles incoming messages; `stop_tx` ends it between frames
	let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
	let mut ws_recv_task = spawn_receive_task(
		conn.clone(),
		ws_tx.clone(),
		ws_rx,
		app.clone(),
		tn_id,
		read_only,
		stop_rx,
	);

	// Sync broadcast task - forwards CRDT updates to other clients
	let mut sync_task = spawn_broadcast_task(conn.clone(), ws_tx.clone(), sync_rx, "SYNC");

	// Awareness broadcast task - forwards awareness updates to other clients
	let mut awareness_task =
		spawn_broadcast_task(conn.clone(), ws_tx.clone(), awareness_rx, "AWARENESS");

	// End on client disconnect, or when a forwarder dies (stalled or lagged peer): the
	// connection then drops its receivers, and the client reconnects and resyncs. What a
	// stalled peer pins is bounded by the send timeout and, for large updates, by
	// DOC_BROADCAST_BUDGET.
	let held = lock.as_ref().map(|l| &l.held);
	let (ended, close) = tokio::select! {
		_ = &mut ws_recv_task => (Ended::Client, None),
		_ = &mut sync_task => (Ended::Sync, None),
		_ = &mut awareness_task => (Ended::Awareness, None),
		close = liveness.lost() => (Ended::Revoked, Some(close)),
		close = lock_ended(&conn.state, held) => (Ended::Locked, Some(close)),
	};
	// The socket is the lock: free it before the slower cleanup below.
	drop(lock);
	if let Some((code, reason)) = close {
		info!("CRDT connection closed ({ended:?}, {code}: {reason}): {}", conn.user_id());
		let frame = CloseFrame { code, reason: reason.into() };
		// Bounded: a stalled peer must not hold up the drain of a conversion.
		let _ = tokio::time::timeout(CLOSE_SEND_TIMEOUT, async {
			ws_tx.lock().await.send(Message::Close(Some(frame))).await
		})
		.await;
	}
	debug!("CRDT connection ending ({:?})", ended);

	// Record final file activity before closing
	record_final_activity(&app, &conn).await;

	// Abort all other tasks to ensure cleanup
	info!("CRDT connection closing for {}, aborting tasks...", conn.user_id());
	heartbeat_task.abort();
	sync_task.abort();
	awareness_task.abort();
	if ended != Ended::Client {
		// Stop the receive loop between frames rather than abort it: an abort between storing
		// an update and broadcasting it would leave peers without a stored update. A handler
		// stuck past the timeout is aborted; a cancel before the store is covered by
		// UnstoredGuard. A lock that is draining waits for this connection, so it gets less time
		// (see `recv_patience`). An abort is harmless there: the store holds `entry` to its end
		// (see `outlive_abort`), and every peer is closed too and resyncs.
		let _ = stop_tx.send(true);
		let stuck = tokio::select! {
			_ = &mut ws_recv_task => false,
			() = recv_patience(&conn.state, ended == Ended::Locked) => true,
		};
		if stuck {
			ws_recv_task.abort();
			let _ = ws_recv_task.await;
		}
	}

	// Wait for aborted tasks to fully clean up (drop their receivers). The task that ended
	// the select is already joined; a JoinHandle must not be polled again after completion.
	// We can ignore the JoinError since we just aborted them
	for (task, finished) in [
		(heartbeat_task, false),
		(sync_task, ended == Ended::Sync),
		(awareness_task, ended == Ended::Awareness),
	] {
		if !finished {
			let _ = task.await;
		}
	}
	info!("CRDT connection closed: {} (all tasks cleaned up)", conn.user_id());

	broadcast_awareness_removal(&conn).await;

	// Every task is joined: this unlists the connection, or the store it left behind does.
	drop(conn);

	// Always log document statistics on close
	log_doc_statistics(&app, tn_id, &doc_id).await;

	compact_and_unregister_if_idle(app, tn_id, doc_id).await;
}

/// Resolves when a closing connection must stop waiting for its receive task: after
/// [`PEER_SEND_TIMEOUT`], or [`CLOSE_SEND_TIMEOUT`] after the document gets locked, which ends
/// well below [`conversion::DRAIN_TIMEOUT`]. `locked`: a lock ended the connection. Its holder may
/// see a free lock here, as its own has expired.
async fn recv_patience(state: &DocState, locked: bool) {
	let soon = async {
		if !locked {
			lock_ended(state, None).await;
		}
		tokio::time::sleep(CLOSE_SEND_TIMEOUT).await;
	};
	let _ = tokio::time::timeout(PEER_SEND_TIMEOUT, soon).await;
}

/// Which task ended a CRDT connection.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
	Client,
	Sync,
	Awareness,
	/// Token expired or the periodic access re-check failed.
	Revoked,
	/// See [`lock_ended`].
	Locked,
}

/// Wait between retries of a failed forced compaction.
const COMPACT_RETRY: Duration = Duration::from_mins(1);

/// Retries of a failed forced compaction before the doc is left loaded for good.
const COMPACT_RETRIES: u32 = 10;

/// If `doc_id` has no connection left, wait a grace period, compact it and unregister it.
/// A forced compaction that fails (the live doc is the only copy of some changes) and a store
/// that outlives its connection are retried in the background; the doc stays loaded meanwhile.
async fn compact_and_unregister_if_idle(app: App, tn_id: TnId, doc_id: String) {
	if !compact_and_unregister_once(app.crdt_adapter.as_ref(), tn_id, &doc_id).await {
		return;
	}
	// Fixed retry count; a persistent DB fault leaves the doc resident until restart
	tokio::spawn(async move {
		for _ in 0..COMPACT_RETRIES {
			tokio::time::sleep(COMPACT_RETRY).await;
			if !compact_and_unregister_once(app.crdt_adapter.as_ref(), tn_id, &doc_id).await {
				return;
			}
		}
		// Dropping it would lose the changes it alone holds.
		error!(
			"Doc {} still has unstored changes or a running store after {} compaction retries; \
			 keeping it loaded",
			doc_id, COMPACT_RETRIES
		);
	});
}

/// Whether `state` is the one registered under `key`, not a stale copy of an unregistered one.
async fn is_registered(key: &(TnId, String), state: &DocState) -> bool {
	CRDT_DOCS.read().await.get(key).is_some_and(|s| Arc::ptr_eq(&s.doc, &state.doc))
}

/// One pass of [`compact_and_unregister_if_idle`]. Returns `true` when it should be retried: a
/// forced compaction failed, or a store is still running.
async fn compact_and_unregister_once(adapter: &dyn CrdtAdapter, tn_id: TnId, doc_id: &str) -> bool {
	// We do NOT remove from the registry yet — a reconnecting client during the
	// grace period must find the existing DocState (with the live Doc), not create
	// a fresh one.
	let key = (tn_id, doc_id.to_owned());
	if !CRDT_DOCS.read().await.get(&key).is_some_and(DocState::is_idle) {
		return false;
	}
	info!("Last connection closed for doc {}, waiting before optimization...", doc_id);

	// Wait a grace period to ensure:
	// 1. No new connections are in the process of being established
	// 2. All concurrent disconnections have completed
	// 3. No pending updates are still being processed
	tokio::time::sleep(std::time::Duration::from_secs(2)).await;

	// Compact with no registry lock held; the entry stays registered, so a connection
	// joining meanwhile reuses the same live doc. `compact_updates` only deletes seqs
	// read at the start of `optimize_document`, and every row stored before that read
	// was applied to the live doc first (apply, then store), so the merged encoding
	// holds it. Rows stored later are not deleted. Joiners subscribe under the registry
	// guard, so the write-locked idle check in `unregister_if_idle` cannot miss one.
	let doc_state = CRDT_DOCS.read().await.get(&key).filter(|s| s.is_idle()).cloned();
	let Some(doc_state) = doc_state else {
		info!(
			"New connection established for doc {} during grace period, skipping optimization",
			doc_id
		);
		return false;
	};
	compact_state(adapter, &key, &doc_state).await
}

/// Compact `state`, registered under `key` when it was looked up, then unregister it. Returns
/// `true` when it should be retried, see [`compact_and_unregister_once`].
async fn compact_state(
	adapter: &dyn CrdtAdapter,
	key: &(TnId, String),
	doc_state: &DocState,
) -> bool {
	let (tn_id, doc_id) = (key.0, key.1.as_str());
	// A concurrent closer compacts first; this one then waits and compacts again.
	let _guard = doc_state.compacting.lock().await;
	if !doc_state.is_idle() {
		info!("Doc {} was rejoined, its next closer compacts it", doc_id);
		return false;
	}
	// The first closer may have unregistered this state, and a joiner loaded a fresh one: the
	// stale doc lacks rows stored since, and compacting it would delete them.
	if !is_registered(key, doc_state).await {
		debug!("Doc {} was unregistered meanwhile, skipping its stale copy", doc_id);
		return false;
	}
	// Listed but without receivers: a store that outlived its aborted connection. Were the doc
	// unregistered now, a conversion lock on its next state would not wait for that store.
	if !doc_state.conns.borrow().is_empty() {
		return true;
	}
	info!("Confirmed no active connections for doc {}, proceeding with optimization", doc_id);
	let force = doc_state.unstored.swap(false, Ordering::SeqCst);
	if !optimize_document(adapter, tn_id, doc_id, &doc_state.doc, force).await && force {
		// The live doc is the only copy of some changes: keep it for a retry or the next closer.
		doc_state.unstored.store(true, Ordering::SeqCst);
		warn!("Doc {} has unstored changes and compaction failed; keeping it loaded", doc_id);
		return true;
	}

	// Unregister only if still idle; a connection that joined compacts again on close.
	unregister_if_idle(tn_id, doc_id).await;
	false
}

/// Drop `doc_id` from the registry if no connection holds a receiver, no store is running and
/// its live state holds no unstored changes (a later forced compaction stores them first).
/// Returns whether it did. Call with the state's `compacting` held.
async fn unregister_if_idle(tn_id: TnId, doc_id: &str) -> bool {
	let key = (tn_id, doc_id.to_owned());
	let mut docs = CRDT_DOCS.write().await;
	if docs.get(&key).is_some_and(|s| {
		s.is_idle() && s.conns.borrow().is_empty() && !s.unstored.load(Ordering::SeqCst)
	}) {
		docs.remove(&key);
		true
	} else {
		false
	}
}

/// Load a Y.Doc from stored updates, or initialize a new one if the document is empty.
///
/// Called once per document when the first connection opens. The returned Doc is kept
/// in-memory in the `CRDT_DOCS` registry for the lifetime of the document's connections.
/// Also returns its [`encode_parked`] and its encoded size, for [`DocState::new`].
async fn load_or_init_doc(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
) -> ClResult<(Doc, Option<Vec<u8>>, usize)> {
	let updates = app.crdt_adapter.get_updates(tn_id, doc_id).await?;

	if updates.is_empty() {
		info!("Document {} not initialized, creating initial structure", doc_id);
		let doc = Doc::new();
		let meta = doc.get_or_insert_map("meta");
		{
			let mut txn = doc.transact_mut();
			meta.insert(&mut txn, "i", true);
		}

		// Persist the initial update
		let initial_data = doc.transact().encode_state_as_update_v1(&StateVector::default());
		let initial_bytes = initial_data.len();
		if !initial_data.is_empty() {
			let update = cloudillo_types::crdt_adapter::CrdtUpdate::with_client(
				initial_data,
				"system".to_string(),
			);
			if let Err(e) = app.crdt_adapter.store_update(tn_id, doc_id, update).await {
				warn!("Failed to store initial CRDT update for doc {}: {}", doc_id, e);
			} else {
				info!("Document {} initialized", doc_id);
			}
		}
		Ok((doc, None, initial_bytes))
	} else {
		let total_bytes: usize = updates.iter().map(|u| u.data.len()).sum();
		info!("Loading {} CRDT updates for doc {} ({} bytes)", updates.len(), doc_id, total_bytes);
		let doc_id_owned = doc_id.to_string();
		match app
			.worker
			.run_immed(move || {
				let doc = replay(&updates, &doc_id_owned);
				let parked = encode_parked(&doc.transact());
				(doc, parked)
			})
			.await
		{
			Ok((doc, parked)) => Ok((doc, parked, total_bytes)),
			Err(e) => {
				warn!("Worker pool failed loading doc {}: {}", doc_id, e);
				Err(Error::Internal(format!("Worker pool failed loading doc {}", doc_id)))
			}
		}
	}
}

/// A document from its stored updates, see [`replay_into`].
fn replay(updates: &[CrdtUpdate], doc_id: &str) -> Doc {
	replay_into(Doc::new(), updates, doc_id)
}

/// Spawn heartbeat task that sends `sync_step1` through `first_tx`, a guard of `ws_tx`, then ping
/// frames periodically
fn spawn_heartbeat_task(
	user_id: String,
	sync_step1: Bytes,
	mut first_tx: tokio::sync::OwnedMutexGuard<SplitSink<WebSocket, Message>>,
	ws_tx: Arc<tokio::sync::Mutex<SplitSink<WebSocket, Message>>>,
) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		let send = first_tx.send(Message::Binary(sync_step1));
		match tokio::time::timeout(PEER_SEND_TIMEOUT, send).await {
			Ok(Ok(())) => {}
			Ok(Err(e)) => warn!("Failed to send SyncStep1 to {}: {}", user_id, e),
			Err(_) => warn!("Failed to send SyncStep1 to {}: timeout", user_id),
		}
		drop(first_tx);

		let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
		loop {
			interval.tick().await;
			debug!("CRDT heartbeat: {}", user_id);

			let mut tx = ws_tx.lock().await;
			if tx.send(Message::Ping(vec![].into())).await.is_err() {
				debug!("Client disconnected during heartbeat");
				return;
			}
		}
	})
}

/// Spawn WebSocket receive task that handles incoming messages
fn spawn_receive_task(
	conn: Arc<CrdtConnection>,
	ws_tx: Arc<tokio::sync::Mutex<SplitSink<WebSocket, Message>>>,
	ws_rx: futures::stream::SplitStream<WebSocket>,
	app: App,
	tn_id: TnId,
	read_only: bool,
	mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		let mut ws_rx = ws_rx;
		loop {
			// Stop only while waiting for a frame, never while handling one.
			let msg = tokio::select! {
				msg = ws_rx.next() => msg,
				_ = stop.changed() => break,
			};
			let Some(msg) = msg else { break };
			match msg {
				Ok(Message::Binary(data)) => {
					// yrs messages are sent directly without our wrapper
					let close =
						handle_yrs_message(&conn, &data, &ws_tx, &app, tn_id, read_only).await;
					if let Some(frame) = close {
						let _ = ws_tx.lock().await.send(Message::Close(Some(frame))).await;
						break;
					}
				}
				Ok(Message::Close(_) | Message::Ping(_) | Message::Pong(_)) => {
					// Ignore control frames
				}
				Ok(_) => {
					warn!("Received non-binary WebSocket message");
				}
				Err(e) => {
					warn!("CRDT connection error: {}", e);
					break;
				}
			}
		}
	})
}

/// Spawn a generic broadcast task that forwards updates to other clients
/// This handles both SYNC and AWARENESS broadcasts with the same logic
fn spawn_broadcast_task(
	conn: Arc<CrdtConnection>,
	ws_tx: Arc<tokio::sync::Mutex<SplitSink<WebSocket, Message>>>,
	mut rx: BroadcastRx,
	label: &'static str,
) -> tokio::task::JoinHandle<()> {
	tokio::spawn(async move {
		debug!(
			"Connection {} (user {}) subscribed to {} broadcasts for doc {}",
			conn.conn_id,
			conn.user_id(),
			label,
			conn.doc_id
		);

		loop {
			match rx.recv().await {
				Ok((sender_conn_id, data)) => {
					debug!(
						"{} broadcast received by conn {}: from conn {} for doc {} ({} bytes)",
						label,
						conn.conn_id,
						sender_conn_id,
						conn.doc_id,
						data.len()
					);

					// Skip if this is from the current connection (already echoed)
					if sender_conn_id == conn.conn_id {
						debug!("Skipping {} echo to self for conn {}", label, conn.conn_id);
						continue;
					}

					// A large broadcast gets time for its size, so it does not drop a slow peer.
					let timeout = PEER_SEND_TIMEOUT
						+ Duration::from_secs((data.len() / PEER_MIN_RATE) as u64);
					// Forward update to this client (data is already yrs-encoded, send directly)
					let ws_msg = Message::Binary(data);

					debug!(
						"Forwarding {} update from conn {} to conn {} (user {}) for doc {}",
						label,
						sender_conn_id,
						conn.conn_id,
						conn.user_id(),
						conn.doc_id
					);

					// A peer that stops reading must not pin every later broadcast payload.
					let sent = tokio::time::timeout(timeout, async {
						ws_tx.lock().await.send(ws_msg).await
					})
					.await;
					match sent {
						Ok(Ok(())) => {
							debug!("{} update forwarded to conn {}", label, conn.conn_id);
						}
						Ok(Err(_)) => {
							debug!("Client disconnected while forwarding {} update", label);
							return;
						}
						Err(_) => {
							warn!(
								"Conn {} stalled on {} for doc {}, dropping it",
								conn.conn_id, label, conn.doc_id
							);
							return;
						}
					}
				}
				Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
					if label == "SYNC" {
						// Missed updates cannot be replayed: end the connection so the client
						// reconnects and resyncs.
						warn!(
							"Client {} lagged behind on {} updates for doc {}, dropping it",
							conn.user_id(),
							label,
							conn.doc_id
						);
						return;
					}
					debug!("Connection {} lagged on {} updates", conn.conn_id, label);
				}
				Err(tokio::sync::broadcast::error::RecvError::Closed) => {
					debug!("{} broadcast channel closed", label);
					return;
				}
			}
		}
	})
}

/// Broadcast a message and log the result
fn broadcast_message(
	tx: &Arc<tokio::sync::broadcast::Sender<(String, Bytes)>>,
	conn_id: &str,
	user_id: &str,
	doc_id: &str,
	payload: Bytes,
	label: &str,
) {
	match tx.send((conn_id.to_string(), payload)) {
		Ok(receiver_count) => {
			if label != "AWARENESS" {
				info!(
					"CRDT {} broadcast from conn {} (user {}) for doc {}: {} receivers",
					label, conn_id, user_id, doc_id, receiver_count
				);
			}
		}
		Err(_) => {
			debug!("CRDT {} broadcast failed - no receivers for doc {}", label, doc_id);
		}
	}
}

/// Send raw echo response back to the client (yrs-encoded data)
async fn send_echo_raw(
	ws_tx: &Arc<tokio::sync::Mutex<SplitSink<WebSocket, Message>>>,
	conn_id: &str,
	user_id: &str,
	doc_id: &str,
	payload: Bytes,
	label: &str,
) {
	let len = payload.len();
	let ws_msg = Message::Binary(payload);
	let mut tx = ws_tx.lock().await;

	match tx.send(ws_msg).await {
		Ok(()) => {
			debug!(
				"CRDT {} echo sent back to conn {} (user {}) for doc {} ({} bytes)",
				label, conn_id, user_id, doc_id, len
			);
		}
		Err(e) => {
			warn!("Failed to send CRDT {} echo to conn {}: {}", label, conn_id, e);
		}
	}
}

/// What applying an update did to a doc.
#[derive(Debug, PartialEq, Eq)]
enum Applied {
	/// Nothing new (e.g. a replay, or a SyncStep2 with only redundant delete-set metadata).
	Noop,
	/// Inserts or deletes were integrated, or the pending set changed.
	Changed,
	/// The parked blocks grew past [`PARKED_MAX`]: the parked set was rolled back to
	/// what it held before, so the update must be rejected. Blocks the update integrated stay
	/// in the live doc unstored; [`apply_to_doc`] sets [`DocState::unstored`], so compaction on
	/// close persists them, as after a store failure.
	PendingOverflow,
}

/// The rejection message for [`Refused::PendingOverflow`] over HTTP.
const PENDING_OVERFLOW: &str = "too many blocks waiting on dependencies";

/// Why an update was not applied; [`refusal_frame`] maps it to a close code.
#[derive(Debug)]
enum Refused {
	/// It did not decode: nothing was integrated.
	Malformed(String),
	/// yrs refused it while applying: some blocks may be integrated.
	Failed(String),
	/// See [`Applied::PendingOverflow`].
	PendingOverflow,
	/// The doc is locked for a conversion: nothing was integrated.
	Locked,
	Other(Error),
}

impl Refused {
	/// The live doc is as it was, so there is nothing unstored.
	fn left_doc_untouched(&self) -> bool {
		matches!(self, Refused::Malformed(_) | Refused::Locked)
	}
}

impl From<Error> for Refused {
	fn from(e: Error) -> Self {
		Refused::Other(e)
	}
}

impl From<Refused> for Error {
	fn from(r: Refused) -> Self {
		match r {
			Refused::Malformed(m) | Refused::Failed(m) => Error::ValidationError(m),
			Refused::PendingOverflow => Error::ValidationError(PENDING_OVERFLOW.into()),
			Refused::Locked => Error::ServiceUnavailable(CONVERTING_REASON.into()),
			Refused::Other(e) => e,
		}
	}
}

/// A v1 update carrying only `ds` (no blocks). `Update.delete_set` is crate-private in yrs.
fn delete_only_update(ds: &yrs::IdSet) -> ClResult<Update> {
	use yrs::encoding::write::Write;
	use yrs::updates::encoder::{Encoder, EncoderV1};
	let mut enc = EncoderV1::new();
	enc.write_var(0u32);
	ds.encode(&mut enc);
	Update::decode_v1(&enc.to_vec())
		.map_err(|e| Error::Internal(format!("re-encoding pending deletes: {e}")))
}

/// Apply `update` to `doc` and report whether the doc now holds anything it did not before.
///
/// Integrated inserts or deletes count, and so does a change to the pending set: an update
/// depending on another client's unarrived one is parked as pending by yrs — still new
/// data, lost on reload unless stored. If the parked blocks pass [`PARKED_MAX`], the
/// parked set is restored to what it held before and [`Applied::PendingOverflow`] reported,
/// bounding both the parked memory and the cost of [`mark`]-ing them on every later update.
///
/// `parked` is the doc's [`ParkedCache`]: it is the pre-update parked set for the rollback,
/// and is re-encoded only when the pending set changes.
// pending_ds not size-capped: deletes are range-encoded and small
fn apply_reporting_change(
	doc: &Doc,
	update: Update,
	parked: &mut Option<Vec<u8>>,
) -> Result<Applied, Refused> {
	// Block ids only, no content encoding. `IdSet` compares canonical (sorted, coalesced)
	// ranges, so equal sets compare equal however they were built.
	fn mark<T: ReadTxn>(txn: &T) -> (Option<yrs::IdSet>, Option<yrs::IdSet>) {
		let store = txn.store();
		(store.pending_update().map(|p| p.update.insertions(true)), store.pending_ds().cloned())
	}
	fn failed(e: &yrs::error::UpdateError) -> Refused {
		Refused::Failed(format!("update failed to apply: {e}"))
	}
	let mut txn = doc.transact_mut();
	let before = mark(&txn);
	if let Err(e) = txn.apply_update(update) {
		// It may have parked part of the update: keep the cache equal to the pending set.
		*parked = encode_parked(&txn);
		return Err(failed(&e));
	}
	let integrated = !txn.insert_set().is_empty() || !txn.delete_set().is_empty();
	if mark(&txn) == before {
		return Ok(if integrated { Applied::Changed } else { Applied::Noop });
	}
	let now = encode_parked(&txn);
	if now.as_ref().map_or(0, Vec::len) <= PARKED_MAX {
		*parked = now;
		return Ok(Applied::Changed);
	}
	// Drop everything parked, then re-park what was there before this update: those blocks
	// were stored and acked already. The pending set is then `parked` again.
	txn.prune_pending();
	let rollback = (|| -> Result<(), Refused> {
		if let Some(b) = parked.as_deref() {
			let prev = Update::decode_v1(b)
				.map_err(|e| Error::Internal(format!("re-decoding parked blocks: {e}")))?;
			txn.apply_update(prev).map_err(|e| failed(&e))?;
		}
		if let Some(ds) = &before.1 {
			txn.apply_update(delete_only_update(ds)?).map_err(|e| failed(&e))?;
		}
		Ok(())
	})();
	if let Err(e) = rollback {
		*parked = encode_parked(&txn);
		return Err(e);
	}
	*parked = encode_parked(&txn);
	Ok(Applied::PendingOverflow)
}

/// Store an update that changed a doc, then nudge the search index. `entry` stays listed until
/// the store is done, even if the caller is aborted.
async fn store_and_record(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	user_id: &str,
	data: Vec<u8>,
	entry: &Arc<ConnEntry>,
) -> ClResult<()> {
	let update = cloudillo_types::crdt_adapter::CrdtUpdate::with_client(data, user_id.to_owned());
	let (adapter, id) = (app.crdt_adapter.clone(), doc_id.to_owned());
	outlive_abort(entry, async move { adapter.store_update(tn_id, &id, update).await }).await?;
	// The hook only enqueues a debounced task, so an editing burst collapses into one
	// run well after the document goes quiet. Same seam `cloudillo-rtdb` uses after a
	// committed transaction.
	if let Ok(index) = app.ext::<cloudillo_core::SearchIndexFn>() {
		index(app, tn_id, doc_id);
	}
	Ok(())
}

/// Decode `data` and apply it to `doc`, which is `state.doc`, held locked by the caller.
/// Refused while the document is locked for a conversion. yrs::Update is !Send, so it is
/// decoded where it is applied.
///
/// No client may change `m.epoch`, and an applied update cannot be rolled back: if this one did,
/// the old value is set again. That correction is returned; it follows the update causally, so it
/// wins on every peer.
fn decode_locked(
	state: &DocState,
	doc: &Doc,
	data: &[u8],
) -> Result<(Applied, Option<Vec<u8>>), Refused> {
	if state.is_locked() {
		return Err(Refused::Locked);
	}
	let update = Update::decode_v1(data)
		.map_err(|e| Refused::Malformed(format!("malformed update: {e}")))?;
	let epoch = read_epoch(doc);
	let applied = apply_reporting_change(doc, update, &mut state.parked.lock());
	// Whatever the outcome: a refused update may be integrated in part, and compaction stores it.
	let correction = (read_epoch(doc) != epoch).then(|| epoch_update(doc, epoch.as_deref()));
	Ok((applied?, correction))
}

/// `data` and the correction [`decode_locked`] returned for it, as one update to store.
fn with_correction(data: &[u8], correction: Option<&[u8]>) -> Result<Vec<u8>, Refused> {
	let Some(correction) = correction else { return Ok(data.to_vec()) };
	yrs::merge_updates_v1([data, correction])
		.map_err(|e| Error::Internal(format!("merging the epoch correction: {e}")).into())
}

/// What [`decode_and_apply`] returns: the outcome, the bytes to store, the correction.
type Decoded = (Applied, Vec<u8>, Option<Vec<u8>>);

/// [`decode_locked`]. An update over [`LARGE_UPDATE_BYTES`] runs on the worker pool so it
/// does not stall the runtime. Returns the outcome, the bytes to store, and the correction to
/// broadcast, which those bytes include: one row, so no crash can separate the two.
async fn decode_and_apply(app: &App, state: &DocState, data: &[u8]) -> Result<Decoded, Refused> {
	fn run(state: &DocState, doc: &Doc, data: &[u8]) -> Result<Decoded, Refused> {
		let (applied, correction) = decode_locked(state, doc, data)?;
		Ok((applied, with_correction(data, correction.as_deref())?, correction))
	}
	if data.len() <= LARGE_UPDATE_BYTES {
		return run(state, &*state.doc.lock().await, data);
	}
	let guard = state.doc.clone().lock_owned().await;
	let state = state.clone();
	let data = data.to_vec();
	app.worker.run_immed(move || run(&state, &guard, &data)).await?
}

/// Decode, apply to the live doc, and persist an update. `entry` is the sender's.
///
/// `Ok(true)`: stored, the caller should broadcast. `Ok(false)`: a no-op. `Err`: rejected or
/// failed, already logged. Whenever the live doc may be left ahead of the stored rows,
/// `unstored` is set (see [`UnstoredGuard`] and [`Refused::left_doc_untouched`]).
#[expect(clippy::too_many_arguments, reason = "doc identity plus the update and log context")]
async fn apply_to_doc(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	state: &DocState,
	user_id: &str,
	entry: &Arc<ConnEntry>,
	update_data: &[u8],
	msg_type: &str,
) -> Result<bool, Refused> {
	let sender = &entry.conn_id;
	let guard = UnstoredGuard(Some(&state.unstored));
	// Apply to the live doc first to detect no-ops (e.g., SyncStep2 with only
	// redundant delete-set metadata).
	let (data, correction) = match decode_and_apply(app, state, update_data).await {
		Err(e) => {
			warn!("Rejecting {} from conn {} for doc {}: {:?}", msg_type, sender, doc_id, e);
			if e.left_doc_untouched() {
				guard.disarm();
			}
			return Err(e);
		}
		Ok((Applied::Noop, ..)) => {
			debug!(
				"{} is a no-op for doc {} ({} bytes) - skipping persist",
				msg_type,
				doc_id,
				update_data.len()
			);
			guard.disarm();
			return Ok(false);
		}
		Ok((Applied::PendingOverflow, ..)) => {
			warn!(
				"Rejecting {} from conn {} for doc {}: parked blocks passed {} bytes",
				msg_type, sender, doc_id, PARKED_MAX
			);
			return Err(Refused::PendingOverflow);
		}
		Ok((Applied::Changed, data, correction)) => (data, correction),
	};
	// Before the store: the live doc holds the update even if storing it fails.
	state.bytes.fetch_add(data.len(), Ordering::Relaxed);

	// Persist to DB — the live doc is already updated. On persist failure the
	// live doc is ahead of DB; the guard flags it, so compaction on close
	// persists the full merged state.
	if let Err(e) = store_and_record(app, tn_id, doc_id, user_id, data, entry).await {
		warn!("{} FAILED to store for doc {}: {} - live doc is ahead of DB", msg_type, doc_id, e);
		return Err(e.into());
	}
	guard.disarm();
	if let Some(correction) = correction {
		warn!("{} from user {} changed the epoch of doc {}, undone", msg_type, user_id, doc_id);
		// To the sender too. It may arrive before the update itself: peers park it until then.
		let payload = YMessage::Sync(SyncMessage::Update(correction)).encode_v1().into();
		broadcast_message(&state.sync_tx, "server", user_id, doc_id, payload, "SYNC");
	}

	info!(
		"{} stored for doc {} from user {} ({} bytes)",
		msg_type,
		doc_id,
		user_id,
		update_data.len()
	);
	Ok(true)
}

/// [`apply_to_doc`] for an update from a WebSocket client. `Ok(false)` also covers read-only
/// and empty updates. On `Ok(true)` the caller broadcasts, then records the modification.
async fn apply_and_store(
	app: &App,
	tn_id: TnId,
	conn: &Arc<CrdtConnection>,
	update_data: &[u8],
	read_only: bool,
	msg_type: &str,
) -> Result<bool, Refused> {
	if read_only {
		debug!(
			"Ignoring {} from read-only conn {} for doc {}",
			msg_type, conn.conn_id, conn.doc_id
		);
		return Ok(false);
	}
	if update_data.is_empty() {
		debug!("Received empty {} from conn {}", msg_type, conn.conn_id);
		return Ok(false);
	}

	// The socket caps messages below this (`get_ws_crdt`); larger ones use the HTTP side
	// channel, which spools them to disk and takes a permit only to apply them.
	if update_data.len() > LARGE_UPDATE_BYTES {
		return Err(
			Error::ValidationError("update too large for a WebSocket message".into()).into()
		);
	}

	apply_to_doc(
		app,
		tn_id,
		&conn.doc_id,
		&conn.state,
		conn.user_id(),
		&conn.entry,
		update_data,
		msg_type,
	)
	.await
}

/// The bytes peers get for an applied sync message. SyncStep2 is a handshake response, not
/// a live update, so it is re-encoded as Update; anything else is relayed as received.
fn sync_broadcast_payload(msg: &SyncMessage, raw: &Bytes) -> Bytes {
	match msg {
		SyncMessage::SyncStep2(update) => {
			YMessage::Sync(SyncMessage::Update(update.clone())).encode_v1().into()
		}
		_ => raw.clone(),
	}
}

fn not_an_update() -> Error {
	Error::ValidationError("expected a sync Update or SyncStep2".into())
}

/// Decode an HTTP side-channel body; anything but a sync message is refused.
fn parse_http_update(data: &[u8]) -> ClResult<SyncMessage> {
	match YMessage::decode_v1(data) {
		Ok(YMessage::Sync(msg)) => Ok(msg),
		_ => Err(not_an_update()),
	}
}

/// Join `doc_id` of `tn_id` if a connection has it open here, or `Conflict`. The receivers
/// keep the doc registered (not idle) while they live.
async fn open_doc(tn_id: TnId, doc_id: &str) -> ClResult<(DocState, BroadcastRx, BroadcastRx)> {
	CRDT_DOCS
		.read()
		.await
		.get(&(tn_id, doc_id.to_owned()))
		.map(DocState::join)
		.ok_or_else(|| Error::Conflict("document is not open on this node".into()))
}

/// Whether a connection has `doc_id` of `tn_id` open on this node.
pub async fn doc_is_open(tn_id: TnId, doc_id: &str) -> bool {
	CRDT_DOCS.read().await.contains_key(&(tn_id, doc_id.to_owned()))
}

/// Documents open on this node, per tenant: how many, and their approximate size in bytes
/// (see `DocState::bytes`).
pub async fn open_doc_usage() -> HashMap<TnId, (usize, u64)> {
	let mut usage: HashMap<TnId, (usize, u64)> = HashMap::new();
	for ((tn_id, _), state) in CRDT_DOCS.read().await.iter() {
		let (count, bytes) = usage.entry(*tn_id).or_default();
		*count += 1;
		*bytes += state.bytes.load(Ordering::Relaxed) as u64;
	}
	usage
}

/// Apply an update that arrived over HTTP because it is too large for a WebSocket frame,
/// and broadcast it to the doc's connections. The caller has checked write access, and
/// holds [`large_apply_permit`] for a body over [`LARGE_UPDATE_BYTES`].
///
/// The sender always has a socket open on the doc, so it is loaded; otherwise `Conflict`.
/// `Ok(false)` is a no-op. An update while the doc's HTTP broadcasts in flight would pass
/// [`DOC_BROADCAST_BUDGET`] gets `ServiceUnavailable`. A mismatching client `epoch` (see
/// [`epoch_matches`]) gets `DocReplaced`, and any update while the document is locked for a
/// conversion `ServiceUnavailable`. `id_tag` is the normalised `AuthCtx::holder_tag`.
pub async fn apply_http_update(
	app: &App,
	tn_id: TnId,
	doc_id: &str,
	id_tag: String,
	epoch: Option<&str>,
	data: Bytes,
) -> ClResult<bool> {
	let msg = parse_http_update(&data)?;
	let (update, msg_type) = match &msg {
		SyncMessage::Update(update) => (update, "Update"),
		SyncMessage::SyncStep2(update) => (update, "SyncStep2"),
		SyncMessage::SyncStep1(_) => return Err(not_an_update()),
	};
	if update.is_empty() {
		return Ok(false);
	}
	let sender = format!("http-{}", cloudillo_types::utils::random_id()?);
	// The receivers pin the doc: nothing unregisters it while the update applies.
	let (state, sync_rx, awareness_rx) = open_doc(tn_id, doc_id).await?;
	let cleanup = IdleCleanup {
		entry: state.register(&sender, Some(&id_tag)),
		app: app.clone(),
		tn_id,
		doc_id: doc_id.to_owned(),
		state,
		rx: Some((sync_rx, awareness_rx)),
	};
	let state = &cleanup.state;
	// Before the epoch, as in `admit`.
	let Some(entry) = &cleanup.entry else { return Err(Refused::Locked.into()) };
	let doc_epoch = read_epoch(&*state.doc.lock().await);
	if !epoch_matches(doc_epoch.as_deref(), epoch) {
		return Err(Error::DocReplaced);
	}
	// Reserved before applying, so concurrent requests cannot overshoot the budget together.
	// Released on any early return; a stored update moves it into the broadcast payload.
	let reserved = Reserved::take(&state.inflight, data.len())
		.ok_or_else(|| Error::ServiceUnavailable("document busy, retry".into()))?;
	let stored = apply_to_doc(app, tn_id, doc_id, state, &id_tag, entry, update, msg_type)
		.await
		.map_err(Error::from)?;
	if stored {
		// No echo: the sender gets the broadcast like every other connection, a no-op for it.
		let payload = Bytes::from_owner(Tracked {
			data: sync_broadcast_payload(&msg, &data),
			_reserved: reserved,
		});
		broadcast_message(&state.sync_tx, &sender, &id_tag, doc_id, payload, "SYNC");
		// Unthrottled, unlike the WS path (no `CrdtConnection` here): `http_update_slot` allows
		// one request in flight per user and large ones also wait for the apply permit, so
		// writes stay rare; recording right after the store also covers the final activity.
		if let Err(e) = app.meta_adapter.record_file_modification(tn_id, &id_tag, doc_id).await {
			debug!("Failed to record file modification for doc {}: {}", doc_id, e);
		}
	}
	Ok(stored)
}

/// Drops the receivers of [`apply_http_update`] or of a [`DocLock`], then, if every socket
/// closed meanwhile (their close paths saw our receivers and skipped compaction), compacts and
/// unregisters the doc, or its entry leaks. A guard, so it also runs if the request future is
/// cancelled.
struct IdleCleanup {
	app: App,
	tn_id: TnId,
	doc_id: String,
	state: DocState,
	rx: Option<(BroadcastRx, BroadcastRx)>,
	/// Of an HTTP update; `None` if the doc was locked, and for a [`DocLock`].
	entry: Option<Arc<ConnEntry>>,
}

impl Drop for IdleCleanup {
	fn drop(&mut self) {
		drop(self.rx.take());
		if self.state.is_idle() {
			let doc_id = std::mem::take(&mut self.doc_id);
			tokio::spawn(compact_and_unregister_if_idle(self.app.clone(), self.tn_id, doc_id));
		}
	}
}

/// The `read_only` parameter controls whether Update messages are accepted.
/// Read-only connections can still receive SyncStep1/2 for initial sync,
/// but their Update messages (actual edits) will be rejected. Returns the close frame to
/// end the connection with when an update is refused (see [`refusal_frame`]).
async fn handle_yrs_message(
	conn: &Arc<CrdtConnection>,
	data: &Bytes,
	ws_tx: &Arc<tokio::sync::Mutex<SplitSink<WebSocket, Message>>>,
	app: &App,
	tn_id: TnId,
	read_only: bool,
) -> Option<CloseFrame> {
	if data.is_empty() {
		warn!("Empty message from conn {}", conn.conn_id);
		return None;
	}

	// Decode using yrs
	match YMessage::decode_v1(data) {
		Ok(YMessage::Sync(sync_msg)) => {
			debug!(
				"CRDT SYNC message from conn {} (user {}) for doc {}: {:?}",
				conn.conn_id,
				conn.user_id(),
				conn.doc_id,
				match &sync_msg {
					SyncMessage::SyncStep1(_) => "SyncStep1",
					SyncMessage::SyncStep2(_) => "SyncStep2",
					SyncMessage::Update(_) => "Update",
				}
			);

			// Handle each sync message type according to the y-sync protocol.
			// Only SyncStep2 and Update messages that are successfully stored
			// should be broadcast+echoed. SyncStep1, read-only rejections, empty
			// messages, and store failures must return early to avoid broadcast.
			match &sync_msg {
				SyncMessage::SyncStep1(client_sv) => {
					// Client sent its state vector — respond with SyncStep2 (updates the
					// client is missing). Computed instantly from the live in-memory Doc.
					info!(
						"Received SyncStep1 from conn {} (user {}) for doc {} ({} bytes)",
						conn.conn_id,
						conn.user_id(),
						conn.doc_id,
						data.len()
					);
					let doc_guard = conn.state.doc.lock().await;
					let server_sv = doc_guard.transact().state_vector();
					debug!(
						"SV comparison for doc {}: server={} clients, client={} clients",
						conn.doc_id,
						server_sv.len(),
						client_sv.len()
					);
					let diff = doc_guard.transact().encode_state_as_update_v1(client_sv);
					drop(doc_guard);

					let mut tx = ws_tx.lock().await;
					let msg = YMessage::Sync(SyncMessage::SyncStep2(diff.clone()));
					match tx.send(Message::Binary(msg.encode_v1().into())).await {
						Err(e) => {
							warn!("Failed to send SyncStep2 to {}: {}", conn.user_id(), e);
						}
						Ok(()) => {
							info!(
								"Sent SyncStep2 to conn {} for doc {} ({} bytes)",
								conn.conn_id,
								conn.doc_id,
								diff.len()
							);
						}
					}
					return None;
				}
				SyncMessage::SyncStep2(update_data) => {
					// SyncStep2 from client may contain redundant data (the
					// client's full state diff). We persist it like a normal
					// update — yrs handles duplicates idempotently, and
					// compaction merges everything on close.
					info!(
						"Received SyncStep2 from conn {} (user {}) for doc {} ({} bytes)",
						conn.conn_id,
						conn.user_id(),
						conn.doc_id,
						update_data.len()
					);
					match apply_and_store(app, tn_id, conn, update_data, read_only, "SyncStep2")
						.await
					{
						Ok(true) => {}
						Ok(false) => return None,
						Err(e) => return Some(refusal_frame(&e)),
					}
				}
				SyncMessage::Update(update_data) => {
					match apply_and_store(app, tn_id, conn, update_data, read_only, "Update").await
					{
						Ok(true) => {}
						Ok(false) => return None,
						Err(e) => return Some(refusal_frame(&e)),
					}
				}
			}

			// Broadcast successfully stored updates to other clients.
			let broadcast_data = sync_broadcast_payload(&sync_msg, data);

			broadcast_message(
				&conn.state.sync_tx,
				&conn.conn_id,
				conn.user_id(),
				&conn.doc_id,
				broadcast_data.clone(),
				"SYNC",
			);
			record_file_modification_throttled(app, conn).await;

			// Echo back to sender as keepalive (y-websocket disconnects after 30s
			// without data messages; PING frames don't count as they bypass onmessage).
			// The echoed data is harmless: the client already has it and processes as no-op.
			send_echo_raw(
				ws_tx,
				&conn.conn_id,
				conn.user_id(),
				&conn.doc_id,
				broadcast_data,
				"SYNC",
			)
			.await;
		}
		Ok(YMessage::Awareness(awareness_update)) => {
			debug!(
				"CRDT AWARENESS from conn {} (user {}) for doc {} ({} bytes)",
				conn.conn_id,
				conn.user_id(),
				conn.doc_id,
				data.len()
			);

			// Never relay what the client sent. The echo gets the stamped bytes too —
			// an app whose local state disagreed with what its peers see would be a
			// second bug. `Unchanged` relays the received bytes verbatim, skipping a
			// re-serialise on the highest-frequency message this socket carries.
			//
			// The owners lock is held only for the stamp: the map is per-document and
			// awareness fires on every cursor move.
			let stamped_data = {
				let mut owners = conn.state.awareness_owners.lock().await;
				match stamp_awareness_identity(
					&awareness_update,
					conn.id_tag.as_deref(),
					&conn.conn_id,
					&mut owners,
				) {
					Stamped::Unchanged => data.clone(),
					Stamped::Rewritten(update) => YMessage::Awareness(update).encode_v1().into(),
					Stamped::Empty => {
						debug!(
							"Awareness from conn {} (user {}) for doc {} carried only relayed peer states",
							conn.conn_id,
							conn.user_id(),
							conn.doc_id
						);
						return None;
					}
					Stamped::Undecodable => {
						warn!(
							"Dropping undecodable awareness state from conn {} (user {}) for doc {}",
							conn.conn_id,
							conn.user_id(),
							conn.doc_id
						);
						return None;
					}
				}
			};

			// Broadcast to other clients
			broadcast_message(
				&conn.state.awareness_tx,
				&conn.conn_id,
				conn.user_id(),
				&conn.doc_id,
				stamped_data.clone(),
				"AWARENESS",
			);

			// Echo back to sender
			send_echo_raw(
				ws_tx,
				&conn.conn_id,
				conn.user_id(),
				&conn.doc_id,
				stamped_data,
				"AWARENESS",
			)
			.await;
		}
		Ok(other) => {
			debug!("Received non-sync/awareness message: {:?}", other);
		}
		Err(e) => {
			warn!("Failed to decode yrs message from conn {}: {}", conn.conn_id, e);
		}
	}
	None
}

/// Matched verbatim by the frontend (cloudillo `libs/crdt/src/close-policy.ts`
/// `PENDING_OVERFLOW_REASON`); do not reword.
pub const PENDING_OVERFLOW_REASON: &str = "too many pending blocks";

/// The close frame for an update [`apply_and_store`] refused. Clients should treat 1009 and
/// 1003 as fatal for that update rather than reconnect and resend it in a loop; 1013 means
/// retry later, [`CLOSE_CONVERTING`] too, 1011 a server fault. The reason carries no internal
/// detail.
fn refusal_frame(e: &Refused) -> CloseFrame {
	let (code, reason) = match e {
		Refused::PendingOverflow => (1009, PENDING_OVERFLOW_REASON),
		Refused::Locked => (CLOSE_CONVERTING, CONVERTING_REASON),
		Refused::Malformed(_) | Refused::Failed(_) => (1003, "update refused"),
		Refused::Other(Error::ServiceUnavailable(_)) => (1013, "busy, retry later"),
		Refused::Other(_) => (1011, "update failed"),
	};

	CloseFrame { code, reason: reason.into() }
}

/// Assert this connection's identity over an awareness update: drop entries belonging
/// to other connections, and rewrite `user.idTag` in this connection's own.
///
/// Awareness is relayed verbatim by design and the Yjs clientId is allocated
/// client-side, so nothing in the protocol binds a broadcast identity to the connection
/// it arrived on. Clients derive a collaborator's colour and fetch their profile picture
/// FROM the idTag (`libs/crdt/src/presence.ts`), so an unchecked `idTag` lets anyone
/// appear in everyone's roster wearing a victim's real name and avatar.
///
/// **Ownership comes first, because a client legitimately relays other peers'
/// awareness.** `y-websocket`'s `_awarenessUpdateHandler` ignores its origin argument,
/// so every state a client applies is re-broadcast over that client's own socket — a
/// second tab does exactly that for the whole roster. Stamping those with the sender's
/// tag would relabel every peer, worse than the impersonation it was meant to close. So
/// an entry whose clientId is owned by a *different* connection is dropped from the
/// relay (the owner's own updates are authoritative); only that entry, never the
/// message.
///
/// For an entry this connection owns (or has just claimed):
///
/// - `Some(tag)` (authenticated) -> `idTag` is overwritten with `tag`;
/// - `None` (anonymous share-link visitor) -> `idTag` is REMOVED. There is no identity
///   to assert on their behalf, and the shell hands such a visitor the OWNER's tag
///   client-side, so a stamp here would *be* the impersonation. `name` is left alone,
///   so a guest still shows a display name.
///
/// Overwriting rather than rejecting keeps clients that legitimately send no `idTag`
/// valid and makes the invariant total: every `idTag` on this wire was put there by us.
/// Every other field (`name`, `cursor`, `editing`, …) is app-specific and untouched.
///
/// Returns [`Stamped::Undecodable`] if any client state is unparseable or carries a
/// non-object `user` — a payload we cannot rewrite is exactly the one that must not slip
/// through unrewritten, so the caller drops the whole message.
///
/// **Decide, then commit.** The first pass only reads `owners`, buffering claims and
/// clock bumps; an `Undecodable` message reaches no peer and so must leave no ownership
/// behind either, or a client could squat clientIds with messages nobody sees and the
/// legitimate owner would go silently invisible in every roster.
///
/// Past [`MAX_AWARENESS_CLIENT_IDS_PER_CONN`], further unclaimed ids are dropped like a
/// peer-owned entry, so the connection keeps working with its legitimate clientIds.
fn stamp_awareness_identity(
	update: &AwarenessUpdate,
	id_tag: Option<&str>,
	conn_id: &str,
	owners: &mut AwarenessOwners,
) -> Stamped {
	let mut retained: Vec<(ClientID, AwarenessUpdateEntry)> = Vec::new();
	// Buffered decisions — applied only once the whole message has been accepted.
	let mut claims: Vec<(ClientID, u32)> = Vec::new();
	let mut bumps: Vec<(ClientID, u32)> = Vec::new();
	let mut dropped = false;
	let mut rewritten = false;
	let mut capped = false;
	let mut budget = MAX_AWARENESS_CLIENT_IDS_PER_CONN
		.saturating_sub(owners.claimed.get(conn_id).copied().unwrap_or(0));

	for (&client_id, entry) in &update.clients {
		match owners.owners.get(&client_id) {
			// A peer's state, relayed back to us by a client that received it.
			Some(owner) if *owner.conn_id != *conn_id => {
				dropped = true;
				continue;
			}
			// Ours already: keep the highest clock, which is what the disconnect
			// removal below has to beat for peers to accept it.
			Some(_) => bumps.push((client_id, entry.clock)),
			// Unclaimed: first publish wins, which is the only ownership signal the
			// protocol offers — up to this connection's budget.
			None => {
				if budget == 0 {
					dropped = true;
					capped = true;
					continue;
				}
				budget -= 1;
				claims.push((client_id, entry.clock));
			}
		}

		let Some(stamped) = stamp_state_json(&entry.json, id_tag) else {
			// Nothing has been committed yet, so the dropped message claims nothing.
			return Stamped::Undecodable;
		};
		match stamped {
			Some(json) => {
				rewritten = true;
				retained.push((client_id, AwarenessUpdateEntry { clock: entry.clock, json }));
			}
			None => retained.push((client_id, entry.clone())),
		}
	}

	if capped {
		warn!(
			"Conn {} already owns {} clientIds on this document; dropping further ones",
			conn_id, MAX_AWARENESS_CLIENT_IDS_PER_CONN
		);
	}

	// Commit: reached only when every entry was decodable.
	for (client_id, clock) in claims {
		owners
			.owners
			.insert(client_id, AwarenessOwner { conn_id: conn_id.into(), clock });
		*owners.claimed.entry(conn_id.into()).or_default() += 1;
	}
	for (client_id, clock) in bumps {
		if let Some(owner) = owners.owners.get_mut(&client_id) {
			owner.clock = owner.clock.max(clock);
		}
	}

	if dropped && retained.is_empty() {
		Stamped::Empty
	} else if dropped || rewritten {
		Stamped::Rewritten(AwarenessUpdate { clients: retained.into_iter().collect() })
	} else {
		Stamped::Unchanged
	}
}

/// Outcome of asserting this connection's identity over an awareness update.
enum Stamped {
	/// Nothing was dropped and nothing was rewritten: every entry is this
	/// connection's own and already carried the correct identity. Relay the bytes as
	/// received, skipping the re-serialise and re-encode.
	Unchanged,
	/// At least one state was rewritten or dropped; relay these bytes instead.
	Rewritten(AwarenessUpdate),
	/// Every entry belonged to another connection. Relay nothing — there is no
	/// message left, and the owning connections publish their own states anyway.
	Empty,
	/// A client state could not be parsed, or its `user` was not an object. Relay
	/// nothing: a payload we cannot rewrite is precisely the one that must not
	/// slip through unrewritten.
	Undecodable,
}

/// Tell the remaining peers that every clientId this connection owned is gone.
///
/// Exactly the wire form y-protocols' `removeAwarenessStates` produces — the clientId's
/// clock bumped by one, carrying a `null` state — so peers drop the departing
/// collaborator immediately instead of waiting out the client-side ~30 s awareness
/// timeout.
///
/// The entries are drained, so the clientIds are free for a reconnecting tab to claim
/// again — a browser tab keeps its `doc.clientID` across a reconnect. The `claimed`
/// count goes with them, or a tab that reconnected often enough would exhaust
/// [`MAX_AWARENESS_CLIENT_IDS_PER_CONN`] while owning nothing.
fn drain_awareness_removal(owners: &mut AwarenessOwners, conn_id: &str) -> AwarenessUpdate {
	let mut clients: HashMap<ClientID, AwarenessUpdateEntry> = HashMap::new();
	owners.owners.retain(|&client_id, owner| {
		if *owner.conn_id == *conn_id {
			// One past the highest clock we relayed, so peers accept it as newer
			// than every state they already hold for this clientId.
			clients.insert(
				client_id,
				AwarenessUpdateEntry {
					clock: owner.clock.saturating_add(1),
					json: Arc::from("null"),
				},
			);
			false
		} else {
			true
		}
	});
	owners.claimed.remove(conn_id);
	AwarenessUpdate { clients }
}

/// See [`drain_awareness_removal`] — this is the connection-facing half, splitting
/// the lock and the broadcast off the pure part so the shape of the update is
/// testable.
async fn broadcast_awareness_removal(conn: &CrdtConnection) {
	let update = {
		let mut owners = conn.state.awareness_owners.lock().await;
		drain_awareness_removal(&mut owners, &conn.conn_id)
	};

	if update.clients.is_empty() {
		return;
	}
	debug!(
		"CRDT awareness removal for conn {} on doc {}: {} client(s)",
		conn.conn_id,
		conn.doc_id,
		update.clients.len()
	);
	let bytes = YMessage::Awareness(update).encode_v1().into();
	broadcast_message(
		&conn.state.awareness_tx,
		&conn.conn_id,
		conn.user_id(),
		&conn.doc_id,
		bytes,
		"AWARENESS",
	);
}

/// One client state's JSON payload, with `user.idTag` asserted.
///
/// Three-valued, to let the caller skip the rewrite entirely: `None` is
/// undecodable, `Some(None)` is "already correct, reuse the input", and
/// `Some(Some(json))` is the rewritten payload.
#[allow(clippy::option_option)]
fn stamp_state_json(json: &Arc<str>, id_tag: Option<&str>) -> Option<Option<Arc<str>>> {
	let mut state: serde_json::Value = serde_json::from_str(json).ok()?;
	// A disconnecting client sends `null`, and an app with no presence payload sends a
	// state without `user` — neither carries an identity to assert. (`get_mut` on a
	// `Value::Null` yields `None`, so both land here.) Adding a `user` object would
	// conjure a nameless phantom into every roster.
	let Some(user) = state.get_mut("user") else { return Some(None) };
	// Present but not an object (`{"user":"alice"}`): no identity can be asserted into
	// it, so it must not be relayed — passing it through unrewritten is the evasion the
	// rewrite exists to prevent. `?` is the undecodable outcome.
	let user = user.as_object_mut()?;
	// Nothing to do when the client already sent what we would have written — the
	// overwhelmingly common case, since awareness fires on every cursor move.
	if let Some(tag) = id_tag {
		if user.get("idTag").and_then(serde_json::Value::as_str) == Some(tag) {
			return Some(None);
		}
		user.insert("idTag".to_owned(), serde_json::Value::String(tag.to_owned()));
	} else if user.contains_key("idTag") {
		user.remove("idTag");
	} else {
		return Some(None);
	}
	Some(Some(Arc::from(serde_json::to_string(&state).ok()?)))
}

/// Log document statistics (update count and total size)
async fn log_doc_statistics(app: &App, tn_id: TnId, doc_id: &str) {
	match app.crdt_adapter.get_updates(tn_id, doc_id).await {
		Ok(updates) => {
			let update_count = updates.len();
			let total_size: usize = updates.iter().map(|u| u.data.len()).sum();

			// Calculate average update size
			let avg_size = total_size.checked_div(update_count).unwrap_or(0);

			info!(
				"CRDT doc stats [{}]: {} updates, {} bytes total, {} bytes avg",
				doc_id, update_count, total_size, avg_size
			);
		}
		Err(e) => {
			warn!("Failed to get statistics for doc {}: {}", doc_id, e);
		}
	}
}

/// Optimize document by encoding the live Doc state as a single compacted update.
///
/// Uses the in-memory Doc (already has all updates applied) to produce the merged
/// state — no DB reads or doc reconstruction needed. The replacement is atomic
/// (single database transaction) — no data loss on crash.
///
/// `force` (the live doc holds unstored changes) writes the merged state even when there is
/// at most one row or it would not shrink anything; with no rows it is stored as a new one.
/// Returns whether the stored rows now hold the live doc; a skipped non-forced run counts.
async fn optimize_document(
	adapter: &dyn cloudillo_types::crdt_adapter::CrdtAdapter,
	tn_id: TnId,
	doc_id: &str,
	doc: &Arc<Mutex<Doc>>,
	force: bool,
) -> bool {
	// Get all existing updates (with seq numbers) for size comparison and seq tracking
	let updates = match adapter.get_updates(tn_id, doc_id).await {
		Ok(u) => u,
		Err(e) => {
			warn!("Failed to get updates for optimization of doc {}: {}", doc_id, e);
			return false;
		}
	};

	let updates_before = updates.len();

	// Collect seqs of all updates (we'll replace them all with the merged state)
	let all_seqs: Vec<u64> = updates.iter().filter_map(|u| u.seq).collect();
	if all_seqs.len() != updates.len() {
		warn!(
			"Doc {} has {} updates but only {} have valid seq numbers (possible key corruption)",
			doc_id,
			updates.len(),
			all_seqs.len()
		);
	}
	let size_before: usize = updates.iter().map(|u| u.data.len()).sum();

	if !force && all_seqs.len() <= 1 {
		debug!(
			"Skipping optimization for doc {} (only {} updates with seq)",
			doc_id,
			all_seqs.len()
		);
		return true;
	}

	// Encode merged state from the live Doc (instant — no reconstruction)
	let doc_guard = doc.lock().await;
	let merged_update = doc_guard.transact().encode_state_as_update_v1(&StateVector::default());
	drop(doc_guard);

	if merged_update.is_empty() {
		warn!("Merged update for doc {} is empty! Aborting optimization.", doc_id);
		return !force;
	}

	let size_after = merged_update.len();

	// Only proceed if optimization actually reduces size
	if !force && size_after >= size_before {
		info!(
			"Skipping optimization for doc {} (no size reduction: {} -> {})",
			doc_id, size_before, size_after
		);
		return true;
	}

	// Atomically replace all updates with the compacted result
	let merged_crdt_update =
		cloudillo_types::crdt_adapter::CrdtUpdate::with_client(merged_update, "system".to_string());

	let res = if all_seqs.is_empty() {
		adapter.store_update(tn_id, doc_id, merged_crdt_update).await
	} else {
		adapter.compact_updates(tn_id, doc_id, &all_seqs, merged_crdt_update).await
	};
	if let Err(e) = res {
		warn!("Failed to compact updates for doc {}: {}", doc_id, e);
		return false;
	}

	info!(
		"CRDT doc optimized [{}]: {} -> 1 updates, {} -> {} bytes (forced: {})",
		doc_id, updates_before, size_before, size_after, force
	);
	true
}

/// Record file access with throttling (max once per TRACKING_THROTTLE_SECS)
async fn record_file_access_throttled(app: &App, conn: &CrdtConnection) {
	let should_update = {
		let mut last_update = conn.last_access_update.lock().await;
		let now = Instant::now();
		let should = match *last_update {
			Some(last) => now.duration_since(last).as_secs() >= TRACKING_THROTTLE_SECS,
			None => true,
		};
		if should {
			*last_update = Some(now);
		}
		should
	};

	if should_update
		&& let Err(e) = app
			.meta_adapter
			.record_file_access(conn.tn_id, conn.user_id(), &conn.doc_id)
			.await
	{
		debug!("Failed to record file access for doc {}: {}", conn.doc_id, e);
	}
}

/// Record file modification with throttling (max once per TRACKING_THROTTLE_SECS)
async fn record_file_modification_throttled(app: &App, conn: &CrdtConnection) {
	// Mark that this session has modifications
	conn.has_modified.store(true, Ordering::Relaxed);

	let should_update = {
		let mut last_update = conn.last_modify_update.lock().await;
		let now = Instant::now();
		let should = match *last_update {
			Some(last) => now.duration_since(last).as_secs() >= TRACKING_THROTTLE_SECS,
			None => true,
		};
		if should {
			*last_update = Some(now);
		}
		should
	};

	if should_update
		&& let Err(e) = app
			.meta_adapter
			.record_file_modification(conn.tn_id, conn.user_id(), &conn.doc_id)
			.await
	{
		debug!("Failed to record file modification for doc {}: {}", conn.doc_id, e);
	}
}

/// Record final access and modification on connection close
async fn record_final_activity(app: &App, conn: &CrdtConnection) {
	// Always record final access time
	if let Err(e) = app
		.meta_adapter
		.record_file_access(conn.tn_id, conn.user_id(), &conn.doc_id)
		.await
	{
		debug!("Failed to record final file access for doc {}: {}", conn.doc_id, e);
	}

	// Record final modification if any changes were made
	if conn.has_modified.load(Ordering::Relaxed)
		&& let Err(e) = app
			.meta_adapter
			.record_file_modification(conn.tn_id, conn.user_id(), &conn.doc_id)
			.await
	{
		debug!("Failed to record final file modification for doc {}: {}", conn.doc_id, e);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use yrs::{GetString, Text};

	#[test]
	fn pending_overflow_reason_is_the_frontend_contract() {
		assert_eq!(PENDING_OVERFLOW_REASON, "too many pending blocks");
	}

	/// A fresh, empty ownership registry. Every helper below drives the real one.
	fn owners() -> AwarenessOwners {
		AwarenessOwners::default()
	}

	fn entry(clock: u32, json: &str) -> AwarenessUpdateEntry {
		AwarenessUpdateEntry { clock, json: Arc::from(json) }
	}

	fn update_of(entries: &[(u64, u32, &str)]) -> AwarenessUpdate {
		let mut clients = HashMap::new();
		for &(client_id, clock, json) in entries {
			clients.insert(ClientID::new(client_id), entry(clock, json));
		}
		AwarenessUpdate { clients }
	}

	fn update_with(json: &str) -> AwarenessUpdate {
		update_of(&[(42, 7, json)])
	}

	/// The single entry of a stamped update, as parsed JSON, for a clientId this
	/// connection is publishing for the first time. `Unchanged` maps back to the input,
	/// which is what the caller relays in that case.
	fn stamped(json: &str, id_tag: Option<&str>) -> Option<serde_json::Value> {
		let mut owners = owners();
		match stamp_awareness_identity(&update_with(json), id_tag, "conn-a", &mut owners) {
			Stamped::Unchanged => serde_json::from_str(json).ok(),
			Stamped::Rewritten(out) => {
				let entry = out.clients.get(&ClientID::new(42))?;
				serde_json::from_str(&entry.json).ok()
			}
			Stamped::Empty | Stamped::Undecodable => None,
		}
	}

	fn is_unchanged(json: &str, id_tag: Option<&str>) -> bool {
		let mut owners = owners();
		matches!(
			stamp_awareness_identity(&update_with(json), id_tag, "conn-a", &mut owners),
			Stamped::Unchanged
		)
	}

	// Split-update persistence //
	//**************************//

	/// Apply with a cache rebuilt from the doc, so the cache invariant is checked each time.
	fn apply(doc: &Doc, data: &[u8]) -> Result<Applied, Box<dyn std::error::Error>> {
		let mut parked = encode_parked(&doc.transact());
		let applied = apply_reporting_change(doc, Update::decode_v1(data)?, &mut parked)
			.map_err(|e| format!("{e:?}"))?;
		assert_eq!(parked, encode_parked(&doc.transact()), "cache matches the pending set");
		Ok(applied)
	}

	/// Client A's "hello", and client B's " world" typed after it (origin in A's item).
	pub(super) fn dependent_pair() -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
		let a = Doc::with_client_id(1);
		let text = a.get_or_insert_text("t");
		text.insert(&mut a.transact_mut(), 0, "hello");
		let update_a = a.transact().encode_state_as_update_v1(&StateVector::default());

		let b = Doc::with_client_id(2);
		b.transact_mut().apply_update(Update::decode_v1(&update_a)?)?;
		let sv_after_a = b.transact().state_vector();
		let text_b = b.get_or_insert_text("t");
		text_b.insert(&mut b.transact_mut(), 5, " world");
		let update_b = b.transact().encode_state_as_update_v1(&sv_after_a);
		Ok((update_a, update_b))
	}

	/// A delete of items the server lacks parks in `pending_ds`.
	#[test]
	fn a_delete_with_unmet_dependencies_is_stored() -> Result<(), Box<dyn std::error::Error>> {
		let a = Doc::with_client_id(1);
		let text = a.get_or_insert_text("t");
		text.insert(&mut a.transact_mut(), 0, "hello world");
		let insert = a.transact().encode_state_as_update_v1(&StateVector::default());
		let sv = a.transact().state_vector();
		text.remove_range(&mut a.transact_mut(), 5, 6);
		let delete = a.transact().encode_state_as_update_v1(&sv);

		let server = Doc::new();
		assert_eq!(apply(&server, &delete)?, Applied::Changed);
		assert!(server.transact().store().pending_ds().is_some());
		assert_eq!(apply(&server, &delete)?, Applied::Noop);
		assert_eq!(apply(&server, &insert)?, Applied::Changed);
		let t = server.get_or_insert_text("t");
		assert_eq!(t.get_string(&server.transact()), "hello");
		assert!(server.transact().store().pending_ds().is_none());
		Ok(())
	}

	#[test]
	fn an_orphan_chunk_replayed_while_pending_is_a_noop() -> Result<(), Box<dyn std::error::Error>>
	{
		let (update_a, update_b) = dependent_pair()?;
		let server = Doc::new();
		assert_eq!(apply(&server, &update_b)?, Applied::Changed);
		assert!(server.transact().store().pending_update().is_some());
		assert_eq!(apply(&server, &update_b)?, Applied::Noop);
		assert_eq!(apply(&server, &update_a)?, Applied::Changed);
		assert!(server.transact().store().pending_update().is_none());
		Ok(())
	}

	/// Client B types after client A's text, so B's item has its origin in A's.
	/// Applied B-first, B parks as pending; both must still count as a change.
	#[test]
	fn a_chunk_with_unmet_dependencies_is_stored() -> Result<(), Box<dyn std::error::Error>> {
		let (update_a, update_b) = dependent_pair()?;
		let server = Doc::new();
		assert_eq!(apply(&server, &update_b)?, Applied::Changed);
		assert_eq!(apply(&server, &update_a)?, Applied::Changed);
		let t = server.get_or_insert_text("t");
		assert_eq!(t.get_string(&server.transact()), "hello world");

		// Replaying either is now a no-op.
		assert_eq!(apply(&server, &update_a)?, Applied::Noop);
		assert_eq!(apply(&server, &update_b)?, Applied::Noop);
		Ok(())
	}

	/// A diff that only deletes text the server already holds is a change once.
	#[test]
	fn a_delete_only_update_is_stored() -> Result<(), Box<dyn std::error::Error>> {
		let a = Doc::with_client_id(1);
		let text = a.get_or_insert_text("t");
		text.insert(&mut a.transact_mut(), 0, "hello world");
		let insert = a.transact().encode_state_as_update_v1(&StateVector::default());
		let sv = a.transact().state_vector();
		text.remove_range(&mut a.transact_mut(), 5, 6);
		let delete = a.transact().encode_state_as_update_v1(&sv);

		let server = Doc::new();
		assert_eq!(apply(&server, &insert)?, Applied::Changed);
		assert_eq!(apply(&server, &delete)?, Applied::Changed);
		let t = server.get_or_insert_text("t");
		assert_eq!(t.get_string(&server.transact()), "hello");

		assert_eq!(apply(&server, &delete)?, Applied::Noop);
		Ok(())
	}

	/// Parked blocks past the cap are pruned and the update rejected.
	#[test]
	fn an_oversized_orphan_chunk_is_pruned() -> Result<(), Box<dyn std::error::Error>> {
		let a = Doc::with_client_id(1);
		a.get_or_insert_text("t").insert(&mut a.transact_mut(), 0, "hello");
		let b = Doc::with_client_id(2);
		let update_a = a.transact().encode_state_as_update_v1(&StateVector::default());
		b.transact_mut().apply_update(Update::decode_v1(&update_a)?)?;
		let sv_after_a = b.transact().state_vector();
		let big = "x".repeat(LARGE_UPDATE_BYTES + 1024);
		b.get_or_insert_text("t").insert(&mut b.transact_mut(), 5, &big);
		let update_b = b.transact().encode_state_as_update_v1(&sv_after_a);

		let server = Doc::new();
		assert_eq!(apply(&server, &update_b)?, Applied::PendingOverflow);
		assert!(server.transact().store().pending_update().is_none());
		Ok(())
	}

	/// An oversized orphan after a small one is rejected, and the small one survives.
	#[test]
	fn an_oversized_orphan_keeps_earlier_parked_chunks() -> Result<(), Box<dyn std::error::Error>> {
		let (update_a, small_b) = dependent_pair()?;
		let c = Doc::with_client_id(3);
		c.transact_mut().apply_update(Update::decode_v1(&update_a)?)?;
		let sv_after_a = c.transact().state_vector();
		let big = "x".repeat(LARGE_UPDATE_BYTES + 1024);
		c.get_or_insert_text("t").insert(&mut c.transact_mut(), 0, &big);
		let big_c = c.transact().encode_state_as_update_v1(&sv_after_a);

		let server = Doc::new();
		assert_eq!(apply(&server, &small_b)?, Applied::Changed);
		assert_eq!(apply(&server, &big_c)?, Applied::PendingOverflow);
		assert!(server.transact().store().pending_update().is_some());
		assert_eq!(apply(&server, &update_a)?, Applied::Changed);
		let t = server.get_or_insert_text("t");
		assert_eq!(t.get_string(&server.transact()), "hello world");
		Ok(())
	}

	/// An update that integrates some blocks still hits the cap on the rest.
	#[test]
	fn an_integrating_update_still_hits_the_cap() -> Result<(), Box<dyn std::error::Error>> {
		let a = Doc::with_client_id(1);
		a.get_or_insert_text("t").insert(&mut a.transact_mut(), 0, "hello");
		let update_a = a.transact().encode_state_as_update_v1(&StateVector::default());

		let b = Doc::with_client_id(2);
		b.transact_mut().apply_update(Update::decode_v1(&update_a)?)?;
		let sv_after_a = b.transact().state_vector();
		b.get_or_insert_text("u").insert(&mut b.transact_mut(), 0, "z");
		let big = "x".repeat(LARGE_UPDATE_BYTES + 1024);
		b.get_or_insert_text("t").insert(&mut b.transact_mut(), 5, &big);
		let diff = b.transact().encode_state_as_update_v1(&sv_after_a);

		let server = Doc::new();
		assert_eq!(apply(&server, &diff)?, Applied::PendingOverflow);
		let u = server.get_or_insert_text("u");
		assert_eq!(u.get_string(&server.transact()), "z");
		assert!(server.transact().store().pending_update().is_none());
		Ok(())
	}

	// Registry //
	//**********//

	pub(super) fn doc_state() -> DocState {
		DocState::new(Doc::new(), None, 0)
	}

	/// A connection that is closing for another reason must not outlast the drain of a lock taken
	/// meanwhile.
	#[tokio::test(start_paused = true)]
	async fn recv_patience_is_shorter_once_locked() {
		let start = tokio::time::Instant::now;
		let state = doc_state();
		let at = start();
		recv_patience(&state, false).await;
		assert_eq!(at.elapsed(), Duration::from_secs(30), "unlocked");

		let at = start();
		recv_patience(&state, true).await;
		assert_eq!(at.elapsed(), Duration::from_secs(5), "ended by a lock that is free again");

		let at = start();
		let lock = async {
			tokio::time::sleep(Duration::from_secs(10)).await;
			state.take_lock("zqm-nonce", None, None, false).expect("free")
		};
		let ((), _held) = tokio::join!(recv_patience(&state, false), lock);
		assert_eq!(at.elapsed(), Duration::from_secs(15), "locked after 10 s");
	}

	/// The usage is per tenant and other tests register docs in parallel, so the tenants here
	/// are this test's own.
	#[tokio::test]
	async fn open_doc_usage_counts_docs_and_bytes_per_tenant() {
		let (tn, other) = (TnId(990_001), TnId(990_002));
		let keys = [(tn, "a".to_owned()), (tn, "b".to_owned()), (other, "a".to_owned())];
		for (key, bytes) in keys.iter().zip([100, 20, 3]) {
			let state = DocState::new(Doc::new(), None, bytes);
			CRDT_DOCS.write().await.insert(key.clone(), state);
		}
		let usage = open_doc_usage().await;
		assert_eq!(usage.get(&tn), Some(&(2, 120)));
		assert_eq!(usage.get(&other), Some(&(1, 3)));
		for key in &keys {
			CRDT_DOCS.write().await.remove(key);
		}
		assert!(!open_doc_usage().await.contains_key(&tn));
	}

	/// A closer holding a copy of an unregistered state must not compact it.
	#[tokio::test]
	async fn a_stale_state_is_not_registered() {
		let key = (TnId(1), "test-stale-state".to_owned());
		let a = doc_state();
		CRDT_DOCS.write().await.insert(key.clone(), a.clone());
		assert!(is_registered(&key, &a).await);
		let b = doc_state();
		CRDT_DOCS.write().await.insert(key.clone(), b.clone());
		assert!(!is_registered(&key, &a).await);
		assert!(is_registered(&key, &b).await);
		CRDT_DOCS.write().await.remove(&key);
		assert!(!is_registered(&key, &b).await);
	}

	// Refusals //
	//**********//

	#[test]
	fn refusals_map_to_close_codes() {
		let code = |r: Refused| refusal_frame(&r).code;
		assert_eq!(code(Refused::PendingOverflow), 1009);
		assert_eq!(code(Refused::Locked), 4503);
		assert_eq!(code(Refused::Malformed("x".into())), 1003);
		assert_eq!(code(Refused::Failed("x".into())), 1003);
		assert_eq!(code(Error::ServiceUnavailable("x".into()).into()), 1013);
		assert_eq!(code(Error::Internal("x".into()).into()), 1011);
		assert_eq!(code(Error::ValidationError("x".into()).into()), 1011);
	}

	#[test]
	fn the_unstored_guard_sets_the_flag_unless_disarmed() {
		let flag = AtomicBool::new(false);
		UnstoredGuard(Some(&flag)).disarm();
		assert!(!flag.load(Ordering::SeqCst), "disarmed (malformed or stored)");
		drop(UnstoredGuard(Some(&flag)));
		assert!(flag.load(Ordering::SeqCst), "armed (failed or cancelled)");
	}

	#[test]
	fn a_malformed_update_is_refused_as_malformed() {
		let r = decode_locked(&doc_state(), &Doc::new(), b"\xff\xff\xff");
		assert!(matches!(r, Err(Refused::Malformed(_))), "{r:?}");
	}

	#[test]
	fn a_reservation_counts_while_held_and_respects_the_budget() {
		let inflight = Arc::new(AtomicUsize::new(0));
		let reserved = Reserved::take(&inflight, 100).expect("within budget");
		assert!(Reserved::take(&inflight, DOC_BROADCAST_BUDGET).is_none(), "over budget");
		assert_eq!(inflight.load(Ordering::SeqCst), 100, "a refused reservation is released");
		let payload =
			Bytes::from_owner(Tracked { data: Bytes::from(vec![0u8; 100]), _reserved: reserved });
		let copy = payload.clone();
		assert_eq!(inflight.load(Ordering::SeqCst), 100);
		drop(payload);
		assert_eq!(inflight.load(Ordering::SeqCst), 100, "a clone still holds it");
		drop(copy);
		assert_eq!(inflight.load(Ordering::SeqCst), 0);
	}

	/// A live doc with unstored changes and no stored row: forced compaction stores it, where
	/// a non-forced run would skip ("≤1 rows") and lose it on unregister.
	#[tokio::test]
	async fn forced_compaction_stores_an_unstored_doc() -> Result<(), Box<dyn std::error::Error>> {
		use cloudillo_crdt_adapter_redb::{AdapterConfig, CrdtAdapterRedb};
		use cloudillo_types::crdt_adapter::CrdtAdapter;
		let dir = tempfile::tempdir()?;
		let config = AdapterConfig { auto_evict: false, ..AdapterConfig::default() };
		let adapter = CrdtAdapterRedb::new(dir.path(), false, config).await?;
		let state = doc_state();
		state.unstored.store(true, Ordering::SeqCst);
		{
			let doc = state.doc.lock().await;
			doc.get_or_insert_text("t").insert(&mut doc.transact_mut(), 0, "unstored");
		}
		let live = state
			.doc
			.lock()
			.await
			.transact()
			.encode_state_as_update_v1(&StateVector::default());
		let (tn, id) = (TnId(1), "test-forced-compaction");

		assert!(optimize_document(&adapter, tn, id, &state.doc, false).await);
		assert!(adapter.get_updates(tn, id).await?.is_empty(), "non-forced run skips");
		assert!(optimize_document(&adapter, tn, id, &state.doc, true).await);
		let rows = adapter.get_updates(tn, id).await?;
		assert_eq!(rows.len(), 1);
		assert_eq!(rows[0].data, live);
		Ok(())
	}

	#[tokio::test]
	async fn unregister_waits_for_the_last_receiver() {
		let joined = {
			let mut docs = CRDT_DOCS.write().await;
			let state = doc_state();
			let joined = state.join();
			docs.insert((TnId(1), "test-unregister".into()), state);
			joined
		};
		assert!(!unregister_if_idle(TnId(1), "test-unregister").await);
		assert!(doc_is_open(TnId(1), "test-unregister").await);
		drop(joined);
		assert!(unregister_if_idle(TnId(1), "test-unregister").await);
		assert!(!doc_is_open(TnId(1), "test-unregister").await);
	}

	#[tokio::test]
	async fn unregister_keeps_a_doc_with_unstored_changes() {
		let unstored = {
			let mut docs = CRDT_DOCS.write().await;
			let state = doc_state();
			state.unstored.store(true, Ordering::SeqCst);
			let unstored = state.unstored.clone();
			docs.insert((TnId(1), "test-unregister-unstored".into()), state);
			unstored
		};
		assert!(!unregister_if_idle(TnId(1), "test-unregister-unstored").await);
		assert!(doc_is_open(TnId(1), "test-unregister-unstored").await);
		unstored.store(false, Ordering::SeqCst);
		assert!(unregister_if_idle(TnId(1), "test-unregister-unstored").await);
		assert!(!doc_is_open(TnId(1), "test-unregister-unstored").await);
	}

	// HTTP side channel //
	//*******************//

	#[tokio::test]
	async fn an_update_for_a_doc_not_open_here_conflicts() {
		assert!(matches!(open_doc(TnId(1), "test-not-open").await, Err(Error::Conflict(_))));
	}

	#[tokio::test]
	async fn an_update_for_another_tenants_open_doc_conflicts() {
		CRDT_DOCS.write().await.insert((TnId(1), "test-xtenant".into()), doc_state());
		assert!(matches!(open_doc(TnId(2), "test-xtenant").await, Err(Error::Conflict(_))));
		assert!(open_doc(TnId(1), "test-xtenant").await.is_ok());
		CRDT_DOCS.write().await.remove(&(TnId(1), "test-xtenant".to_owned()));
	}

	#[test]
	fn a_non_sync_body_is_refused() {
		let awareness = YMessage::Awareness(update_with("{}")).encode_v1();
		assert!(matches!(parse_http_update(&awareness), Err(Error::ValidationError(_))));
		assert!(matches!(parse_http_update(b"garbage"), Err(Error::ValidationError(_))));
	}

	// Identity stamping //
	//*******************//

	#[test]
	fn a_rewrite_preserves_the_clock() {
		// The clock is how peers order awareness states; a rewrite that reset it
		// would make every stamped state look stale or brand new.
		let mut owners = owners();
		let Stamped::Rewritten(out) = stamp_awareness_identity(
			&update_with(r#"{"user":{"name":"Alice"}}"#),
			Some("@alice.example.com"),
			"conn-a",
			&mut owners,
		) else {
			panic!("expected a rewrite");
		};
		assert_eq!(out.clients.get(&ClientID::new(42)).expect("the entry").clock, 7);
	}

	#[test]
	fn overwrites_a_forged_id_tag() {
		let state = stamped(
			r#"{"user":{"name":"Mallory","idTag":"@victim.example.com"}}"#,
			Some("@mallory.example.com"),
		);
		assert_eq!(
			state,
			Some(serde_json::json!({
				"user": { "name": "Mallory", "idTag": "@mallory.example.com" }
			}))
		);
	}

	#[test]
	fn stamps_a_state_that_sent_no_id_tag() {
		let state = stamped(r#"{"user":{"name":"Alice"}}"#, Some("@alice.example.com"));
		assert_eq!(
			state,
			Some(serde_json::json!({
				"user": { "name": "Alice", "idTag": "@alice.example.com" }
			}))
		);
	}

	#[test]
	fn strips_the_id_tag_of_a_guest_and_keeps_the_name() {
		// The tag a share-link visitor sends is the OWNER's — that is what the shell
		// hands an unauthenticated app — so relaying it would hand them the owner's
		// name and face in everyone else's roster.
		let state = stamped(r#"{"user":{"name":"Guest","idTag":"@owner.example.com"}}"#, None);
		assert_eq!(state, Some(serde_json::json!({ "user": { "name": "Guest" } })));
	}

	#[test]
	fn leaves_app_specific_fields_alone() {
		let state = stamped(
			r#"{"user":{"name":"Alice"},"cursor":{"x":1,"y":2},"presenting":true}"#,
			Some("@alice.example.com"),
		);
		assert_eq!(
			state,
			Some(serde_json::json!({
				"user": { "name": "Alice", "idTag": "@alice.example.com" },
				"cursor": { "x": 1, "y": 2 },
				"presenting": true
			}))
		);
	}

	#[test]
	fn passes_through_a_state_with_no_user_object() {
		// A disconnect (`null`) and a payload-free app state both have nothing to
		// stamp; inventing a `user` would put a nameless phantom in every roster.
		assert_eq!(stamped("null", Some("@alice.example.com")), Some(serde_json::Value::Null));
		assert_eq!(
			stamped(r#"{"cursor":{"x":1}}"#, Some("@alice.example.com")),
			Some(serde_json::json!({ "cursor": { "x": 1 } }))
		);
	}

	#[test]
	fn carries_an_already_correct_entry_through_a_later_rewrite() {
		// Client 1 already carries the right tag and client 2 forges one; both are
		// this connection's own, so both must come through the rewrite.
		let update = update_of(&[
			(1, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#),
			(2, 4, r#"{"user":{"idTag":"@victim.example.com"}}"#),
		]);
		let mut owners = owners();
		let Stamped::Rewritten(out) =
			stamp_awareness_identity(&update, Some("@alice.example.com"), "conn-a", &mut owners)
		else {
			panic!("expected a rewrite");
		};
		assert_eq!(out.clients.len(), 2);
		let first = out.clients.get(&ClientID::new(1)).expect("first entry carried over");
		assert_eq!(first.clock, 3);
		assert_eq!(&*first.json, r#"{"user":{"idTag":"@alice.example.com"}}"#);
		let second = out.clients.get(&ClientID::new(2)).expect("second entry rewritten");
		assert_eq!(second.clock, 4);
		let parsed: serde_json::Value =
			serde_json::from_str(&second.json).expect("rewritten entry is JSON");
		assert_eq!(parsed, serde_json::json!({ "user": { "idTag": "@alice.example.com" } }));
	}

	#[test]
	fn drops_an_undecodable_state() {
		// The caller relays nothing: a payload we cannot rewrite is precisely the one
		// that must not slip through unrewritten.
		let mut owners = owners();
		assert!(matches!(
			stamp_awareness_identity(
				&update_with("not json"),
				Some("@alice.example.com"),
				"conn-a",
				&mut owners
			),
			Stamped::Undecodable
		));
	}

	#[test]
	fn rejects_a_non_object_user_value() {
		// A `user` that is present but not an object cannot have an identity asserted
		// into it, so relaying it would be a hole straight through the rewrite.
		for json in [r#"{"user":"alice"}"#, r#"{"user":["a"]}"#] {
			let mut owners = owners();
			assert!(matches!(
				stamp_awareness_identity(
					&update_with(json),
					Some("@alice.example.com"),
					"conn-a",
					&mut owners
				),
				Stamped::Undecodable
			));
		}
	}

	#[test]
	fn relays_the_original_bytes_when_the_id_tag_already_matches() {
		// The common case on every cursor move: no re-serialise, no re-encode.
		assert!(is_unchanged(
			r#"{"user":{"name":"Alice","idTag":"@alice.example.com"}}"#,
			Some("@alice.example.com")
		));
	}

	#[test]
	fn a_guest_state_with_no_id_tag_is_unchanged() {
		assert!(is_unchanged(r#"{"user":{"name":"Guest"}}"#, None));
		assert!(is_unchanged("null", None));
		assert!(is_unchanged(r#"{"cursor":{"x":1}}"#, None));
	}

	// clientId ownership //
	//********************//

	#[test]
	fn claims_a_new_client_id_for_the_publishing_connection() {
		let mut owners = owners();
		let update = update_of(&[(1, 3, r#"{"user":{"name":"Alice"}}"#)]);
		let Stamped::Rewritten(out) =
			stamp_awareness_identity(&update, Some("@alice.example.com"), "conn-a", &mut owners)
		else {
			panic!("expected a rewrite");
		};
		let entry = out.clients.get(&ClientID::new(1)).expect("stamped");
		let parsed: serde_json::Value = serde_json::from_str(&entry.json).expect("JSON");
		assert_eq!(
			parsed,
			serde_json::json!({ "user": { "name": "Alice", "idTag": "@alice.example.com" } })
		);

		let owner = owners.owners.get(&ClientID::new(1)).expect("claimed");
		assert_eq!(&*owner.conn_id, "conn-a");
		assert_eq!(owner.clock, 3);
	}

	#[test]
	fn drops_a_peers_client_id_relayed_by_another_connection() {
		// The two-tab case: y-websocket re-broadcasts every awareness state a client
		// applies, so B's socket carries A's clientId. Stamping it with B's tag would
		// relabel A for everyone; the entry is dropped instead, and B's own entry in
		// the very same update still goes out stamped.
		let mut owners = owners();
		let a = update_of(&[(1, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
		assert!(matches!(
			stamp_awareness_identity(&a, Some("@alice.example.com"), "conn-a", &mut owners),
			Stamped::Unchanged
		));

		let b = update_of(&[
			(1, 4, r#"{"user":{"idTag":"@alice.example.com"}}"#),
			(2, 1, r#"{"user":{"name":"Bob"}}"#),
		]);
		let Stamped::Rewritten(out) =
			stamp_awareness_identity(&b, Some("@bob.example.com"), "conn-b", &mut owners)
		else {
			panic!("expected a rewrite");
		};
		assert_eq!(out.clients.len(), 1, "A's clientId is not relayed by B");
		let entry = out.clients.get(&ClientID::new(2)).expect("B's own entry survives");
		let parsed: serde_json::Value = serde_json::from_str(&entry.json).expect("JSON");
		assert_eq!(
			parsed,
			serde_json::json!({ "user": { "name": "Bob", "idTag": "@bob.example.com" } })
		);

		// A's ownership and clock are untouched by B's relay.
		let owner = owners.owners.get(&ClientID::new(1)).expect("still A's");
		assert_eq!(&*owner.conn_id, "conn-a");
		assert_eq!(owner.clock, 3);
	}

	#[test]
	fn relays_nothing_when_every_entry_belongs_to_someone_else() {
		// The queryAwareness reply: a second tab answers with the whole roster and
		// none of it is its own.
		let mut owners = owners();
		let a = update_of(&[
			(1, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#),
			(2, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#),
		]);
		let _ = stamp_awareness_identity(&a, Some("@alice.example.com"), "conn-a", &mut owners);

		let b = update_of(&[
			(1, 4, r#"{"user":{"idTag":"@alice.example.com"}}"#),
			(2, 4, r#"{"user":{"idTag":"@alice.example.com"}}"#),
		]);
		assert!(matches!(
			stamp_awareness_identity(&b, Some("@alice.example.com"), "conn-b", &mut owners),
			Stamped::Empty
		));
	}

	#[test]
	fn keeps_the_highest_clock_for_an_owned_client_id() {
		// The disconnect removal has to out-clock everything peers have seen, so the
		// recorded clock must be the maximum rather than the latest.
		let mut owners = owners();
		for clock in [3, 9, 5] {
			let update = update_of(&[(1, clock, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
			let _ =
				stamp_awareness_identity(&update, Some("@alice.example.com"), "c1", &mut owners);
		}
		assert_eq!(owners.owners.get(&ClientID::new(1)).expect("owned").clock, 9);
	}

	#[test]
	fn caps_the_client_ids_one_connection_can_own() {
		// Awareness is ungated by `read_only`, so without a cap a single read-only
		// share-link visitor grows this per-document map without bound.
		let mut owners = owners();
		for i in 0..MAX_AWARENESS_CLIENT_IDS_PER_CONN as u64 {
			let update = update_of(&[(i + 1, 1, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
			let _ = stamp_awareness_identity(
				&update,
				Some("@alice.example.com"),
				"conn-a",
				&mut owners,
			);
		}
		assert_eq!(owners.owners.len(), MAX_AWARENESS_CLIENT_IDS_PER_CONN);

		// One past the cap: the entry is dropped from the relay and never recorded.
		let over = update_of(&[(9999, 1, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
		assert!(matches!(
			stamp_awareness_identity(&over, Some("@alice.example.com"), "conn-a", &mut owners),
			Stamped::Empty
		));
		assert_eq!(owners.owners.len(), MAX_AWARENESS_CLIENT_IDS_PER_CONN);
		assert!(!owners.owners.contains_key(&ClientID::new(9999)));
	}

	#[test]
	fn a_different_connection_gets_its_own_budget() {
		let mut owners = owners();
		for i in 0..MAX_AWARENESS_CLIENT_IDS_PER_CONN as u64 {
			let update = update_of(&[(i + 1, 1, r#"{"user":{"name":"Alice"}}"#)]);
			let _ = stamp_awareness_identity(
				&update,
				Some("@alice.example.com"),
				"conn-a",
				&mut owners,
			);
		}
		let b = update_of(&[(500, 1, r#"{"user":{"name":"Bob"}}"#)]);
		let _ = stamp_awareness_identity(&b, Some("@bob.example.com"), "conn-b", &mut owners);
		assert_eq!(&*owners.owners.get(&ClientID::new(500)).expect("claimed").conn_id, "conn-b");
	}

	#[test]
	fn disconnecting_returns_the_whole_budget() {
		// Without clearing `claimed`, a reconnecting tab would exhaust its budget after
		// enough reconnects even though it owns nothing.
		let mut owners = owners();
		let update = update_of(&[(1, 3, r#"{"user":{"name":"Alice"}}"#)]);
		let _ =
			stamp_awareness_identity(&update, Some("@alice.example.com"), "conn-a", &mut owners);
		let _ = drain_awareness_removal(&mut owners, "conn-a");
		assert_eq!(owners.claimed.get("conn-a").copied().unwrap_or(0), 0);
	}

	#[test]
	fn an_undecodable_entry_commits_no_ownership() {
		// The message is relayed to nobody, so it must not be able to squat a clientId
		// that a legitimate peer would then be unable to publish under.
		let mut owners = owners();
		let update = update_of(&[(1, 1, r#"{"user":{"name":"Alice"}}"#), (2, 1, "not json")]);
		assert!(matches!(
			stamp_awareness_identity(&update, Some("@alice.example.com"), "conn-a", &mut owners),
			Stamped::Undecodable
		));
		assert!(owners.owners.is_empty(), "a dropped message claims nothing");

		// …and the clientId is still free for its real owner.
		let legit = update_of(&[(1, 1, r#"{"user":{"name":"Bob"}}"#)]);
		let _ = stamp_awareness_identity(&legit, Some("@bob.example.com"), "conn-b", &mut owners);
		assert_eq!(&*owners.owners.get(&ClientID::new(1)).expect("claimed").conn_id, "conn-b");
	}

	// Disconnect removal //
	//********************//

	#[test]
	fn removal_carries_a_null_state_at_the_next_clock() {
		let mut owners = owners();
		let a = update_of(&[
			(1, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#),
			(2, 8, r#"{"user":{"idTag":"@alice.example.com"}}"#),
		]);
		let _ = stamp_awareness_identity(&a, Some("@alice.example.com"), "conn-a", &mut owners);
		let b = update_of(&[(3, 1, r#"{"user":{"idTag":"@bob.example.com"}}"#)]);
		let _ = stamp_awareness_identity(&b, Some("@bob.example.com"), "conn-b", &mut owners);

		let removal = drain_awareness_removal(&mut owners, "conn-a");
		assert_eq!(removal.clients.len(), 2);
		for (client_id, expected_clock) in [(1, 4), (2, 9)] {
			let entry = removal.clients.get(&ClientID::new(client_id)).expect("removed");
			assert_eq!(entry.clock, expected_clock, "clock must beat what peers have seen");
			assert_eq!(&*entry.json, "null");
		}

		// Only this connection's clientIds are drained; Bob's stays owned.
		assert_eq!(owners.owners.len(), 1);
		assert_eq!(&*owners.owners.get(&ClientID::new(3)).expect("Bob's").conn_id, "conn-b");
	}

	#[test]
	fn a_reconnecting_tab_can_reclaim_its_client_id() {
		// Draining on disconnect is what lets the same clientId be claimed again —
		// a browser tab keeps its `doc.clientID` across a reconnect.
		let mut owners = owners();
		let update = update_of(&[(1, 3, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
		let _ =
			stamp_awareness_identity(&update, Some("@alice.example.com"), "conn-a", &mut owners);
		let _ = drain_awareness_removal(&mut owners, "conn-a");

		let again = update_of(&[(1, 4, r#"{"user":{"idTag":"@alice.example.com"}}"#)]);
		assert!(matches!(
			stamp_awareness_identity(&again, Some("@alice.example.com"), "conn-a2", &mut owners),
			Stamped::Unchanged
		));
		assert_eq!(&*owners.owners.get(&ClientID::new(1)).expect("reclaimed").conn_id, "conn-a2");
	}
}

// vim: ts=4
