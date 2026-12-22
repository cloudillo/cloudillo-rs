// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Real WebSocket upgrades over a loopback listener. The probe router (`fixture::ws_probe`)
//! judges the pre-upgrade decision for the `ws` layer; these cells pin the close codes a
//! browser actually sees, and the bus's presence stamp.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use cloudillo_core::extract::IdTag;

use cloudillo::auth_adapter::CreateApiKeyOptions;
use cloudillo::meta_adapter::{CreateFile, FileStatus};
use cloudillo::types::TnId;

use crate::fixture::{
	ALICE, CrdtFault, Fixture, call, fail_crdt_stores, find_str, gate_crdt_read, req,
	set_crdt_fault,
};
use crate::objects::{canon_folder, canon_root};
use crate::ops::bearer;
use crate::report::{Mismatch, Report};
use crate::{FIXTURE_LOCK, setup};

/// What the webserver does before the API router: the tenant from the `Host` header.
async fn host_tag(mut req: Request, next: Next) -> Response {
	let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok());
	if let Some(host) = host.and_then(|h| h.split(':').next()).map(str::to_owned) {
		req.extensions_mut().insert(IdTag(host.into()));
	}
	next.run(req).await
}

/// Serve the API router on `127.0.0.1:0` for the rest of this test's runtime.
async fn serve(fx: &Fixture) -> SocketAddr {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let app = fx.api.clone().layer(axum::middleware::from_fn(host_tag));
	let svc = app.into_make_service_with_connect_info::<SocketAddr>();
	tokio::spawn(async move { axum::serve(listener, svc).await });
	addr
}

/// Connect to `path` on `host` with `token` in `?token=`: `Ok(())` when admitted (the first
/// frame within a second is not a Close; the bus pings at once), `Err(code)` for the close code
/// the server sent.
async fn connect(addr: SocketAddr, host: &str, path: &str, token: Option<&str>) -> Result<(), u16> {
	let sep = if path.contains('?') { '&' } else { '?' };
	let q = token.map_or(String::new(), |t| format!("{sep}token={t}"));
	let mut r = format!("ws://{addr}{path}{q}").into_client_request().unwrap();
	r.headers_mut().insert(header::HOST, host.parse().unwrap());
	let (mut ws, _) = tokio_tungstenite::connect_async(r).await.unwrap();
	match tokio::time::timeout(Duration::from_secs(1), ws.next()).await {
		Ok(Some(Ok(Message::Close(Some(frame))))) => Err(frame.code.into()),
		Ok(Some(Ok(Message::Close(None)) | Err(_)) | None) => Err(0),
		Ok(Some(Ok(_))) | Err(_) => Ok(()),
	}
}

/// WS-84..92, WS-104..105 over a real upgrade; only the tenant account's bus stamps presence.
/// WS-110..129: who may not convert a document is refused the conversion lock, even with
/// `force`, and the owner stays connected.
#[tokio::test]
async fn ws_real() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let mut rep = Report::new("ws_real");
	let tok = |n: &str| {
		let s = fx.subject(n);
		(s.host.clone(), bearer(s).map(str::to_owned))
	};
	let root = canon_root(ALICE);
	let rtdb = crate::objects::file_id(ALICE, "tenant-rtdb-d-active");
	let crdt_path = format!("/ws/crdt/{root}");
	let rtdb_path = format!("/ws/rtdb/{rtdb}");
	let cells: [(&str, &str, &str, Result<(), u16>); 11] = [
		("WS-84", "owner@alice", "/ws/bus", Ok(())),
		("WS-85", "stranger@alice.test", "/ws/bus", Err(4403)),
		("WS-86", "anon@alice.test", "/ws/bus", Err(4401)),
		("WS-87", "m-moderator@club.test", "/ws/bus", Err(4403)),
		("WS-88", "g-read@alice.test", &crdt_path, Ok(())),
		("WS-89", "stranger@alice.test", &crdt_path, Err(4403)),
		("WS-90", "g-read@alice.test", &rtdb_path, Ok(())),
		("WS-91", "stranger@alice.test", &rtdb_path, Err(4403)),
		("WS-92", "owner@club", "/ws/bus", Ok(())),
		("WS-104", "anon@alice.test", "/ws/file-changes", Err(4401)),
		("WS-105", "apikey-file@alice", "/ws/file-changes", Ok(())),
	];
	for (id, name, path, want) in cells {
		rep.cell();
		let (host, token) = tok(name);
		let got = connect(addr, &host, path, token.as_deref()).await;
		if got != want {
			rep.add(Mismatch {
				op: format!("ws-real {path}"),
				rule: id,
				expected: format!("{want:?}"),
				actual: format!("{got:?}"),
				subject: name.into(),
				object: path.into(),
			});
		}
	}

	let alice = fx.tenants.alice.tn_id;
	let file = fx.app.meta_adapter.read_file(alice, &root).await.unwrap().expect("root");
	let content = file.file_id.expect("content id");
	let mut owner = crdt_open(fx, addr, "owner@alice", &root, "epoch=new").await.expect("owner");
	let write = format!("{crdt_path}?mode=write&epoch=new&convert=zqm-nonce-deny&force=1");
	let plain = format!("{crdt_path}?epoch=new&convert=zqm-nonce-deny&force=1");
	let cells = [
		("WS-110", "WS-111", "sharelink-r@alice"),
		("WS-112", "WS-113", "sharelink-w@alice"),
		("WS-114", "WS-115", "anon@alice.test"),
		("WS-116", "WS-117", "idp-ident@alice"),
		("WS-118", "WS-119", "follower@alice.test"),
		("WS-120", "WS-121", "stranger@alice.test"),
		("WS-122", "WS-123", "g-read@alice.test"),
		("WS-124", "WS-125", "apikey-file@alice"),
		("WS-126", "WS-127", "g-write-scoped-w@alice"),
		// The owner's key, scoped to a folder this document is not in.
		("WS-128", "WS-129", "device@alice"),
	];
	for (id_write, id_plain, name) in cells {
		let (host, token) = tok(name);
		for (id, path) in [(id_write, &write), (id_plain, &plain)] {
			rep.cell();
			let got = connect(addr, &host, path, token.as_deref()).await;
			if !matches!(got, Err(4401 | 4403)) {
				rep.add(Mismatch {
					op: "ws-real convert lock".into(),
					rule: id,
					expected: "Err(4401 | 4403)".into(),
					actual: format!("{got:?}"),
					subject: name.into(),
					object: path.into(),
				});
			}
			let lock = cloudillo_crdt::holds_lock(alice, &content, "zqm-nonce-deny").await;
			assert_eq!(lock, None, "{id}: {name} holds the lock");
			assert!(alive(&mut owner).await, "{id}: {name} closed the owner's connection");
		}
	}
	drop(owner);
	rep.finish();

	// A refused connection stamps no presence; the account's own does, once it closes.
	let seen = || async { fx.app.meta_adapter.read_tenant(alice).await.unwrap().last_seen_at };
	let before = seen().await;
	let (host, token) = tok("stranger@alice.test");
	let _ = connect(addr, &host, "/ws/bus", token.as_deref()).await;
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert_eq!(seen().await.map(|t| t.0), before.map(|t| t.0), "a refused bus stamped presence");
	tokio::time::sleep(Duration::from_millis(1100)).await;
	let (host, token) = tok("owner@alice");
	let got = connect(addr, &host, "/ws/bus", token.as_deref()).await;
	assert_eq!(got, Ok(()), "owner bus refused");
	let mut stamped = false;
	for _ in 0..100 {
		if seen().await.map(|t| t.0) != before.map(|t| t.0) {
			stamped = true;
			break;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert!(stamped, "the owner's bus left no presence stamp");
	docs_closed(fx).await;
}

/// Wait until every CRDT document of alice, club and trash is unregistered. The registry is a
/// static: a doc whose idle cleanup dies with this test's runtime would stay open for the next test
/// in the process.
async fn docs_closed(fx: &Fixture) {
	let tenants = [&fx.tenants.alice, &fx.tenants.club, &fx.tenants.trash].map(|t| t.tn_id);
	for _ in 0..100 {
		let usage = cloudillo_crdt::open_doc_usage().await;
		if !tenants.iter().any(|tn| usage.contains_key(tn)) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!("a document stayed open after its last connection");
}

/// Wait until the lock on `doc` with `nonce` is gone: the server notices a closed holder
/// asynchronously.
async fn lock_released(tn: TnId, doc: &str, nonce: &str) {
	for _ in 0..300 {
		if cloudillo_crdt::holds_lock(tn, doc, nonce).await.is_none() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!("the lock outlived its holder");
}

/// The ids of all stored documents of `tn`.
async fn sorted_docs(fx: &Fixture, tn: TnId) -> Vec<Box<str>> {
	let mut docs = fx.app.crdt_adapter.list_docs(tn).await.unwrap();
	docs.sort();
	docs
}

type WsStream =
	tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Open `path` on `host` with `token` in `?token=` and keep the stream.
async fn open(addr: SocketAddr, host: &str, path: &str, token: &str) -> WsStream {
	let sep = if path.contains('?') { '&' } else { '?' };
	let mut r = format!("ws://{addr}{path}{sep}token={token}").into_client_request().unwrap();
	r.headers_mut().insert(header::HOST, host.parse().unwrap());
	tokio_tungstenite::connect_async(r).await.unwrap().0
}

/// Whether `ws` gets a binary frame equal to `want` within `wait`; other frames are skipped.
async fn binary_within(ws: &mut WsStream, want: &[u8], wait: Duration) -> bool {
	let deadline = tokio::time::Instant::now() + wait;
	loop {
		match tokio::time::timeout_at(deadline, ws.next()).await {
			Ok(Some(Ok(Message::Binary(b)))) if b.as_ref() == want => return true,
			Ok(Some(Ok(_))) => {}
			Ok(Some(Err(_)) | None) | Err(_) => return false,
		}
	}
}

/// The close code `ws` gets within `wait`; other frames are skipped.
async fn close_code(ws: &mut WsStream, wait: Duration) -> Option<u16> {
	let deadline = tokio::time::Instant::now() + wait;
	loop {
		match tokio::time::timeout_at(deadline, ws.next()).await {
			Ok(Some(Ok(Message::Close(frame)))) => return frame.map(|f| f.code.into()),
			Ok(Some(Ok(_))) => {}
			Ok(Some(Err(_)) | None) | Err(_) => return None,
		}
	}
}

/// `POST /api/files/{id}/crdt-update` reaches every open socket and is stored, for a small
/// (in-memory) and a large (spooled to `tmp_dir`) body; the refusals (409 not open, 403, 411,
/// 413, 400 short or malformed, small or large with no scratch file left, 429 concurrent) and
/// a malformed update over a real socket (close 1003).
///
/// Not tested: that a refused POST writes no audit row (the `access` category is off unless a
/// setting enables it).
///
/// The forwarder's stalled-peer drop (`PEER_SEND_TIMEOUT`) and lag drop cannot be triggered
/// deterministically here: kernel socket buffers absorb the backlog before a forwarder stalls
/// or lags. The cloudillo-crdt unit tests cover the reachable negatives (overflow, registry).
#[tokio::test]
async fn crdt_http_update() {
	use yrs::sync::{Message as YMessage, SyncMessage};
	use yrs::updates::encoder::Encode;
	use yrs::{Doc, ReadTxn, StateVector, Text, Transact};

	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let file = crate::objects::file_id(ALICE, "tenant-crdt-d-active");
	let path = format!("/ws/crdt/{file}");
	let token = bearer(fx.subject("owner@alice")).unwrap().to_owned();
	let uri = format!("/api/files/{file}/crdt-update");
	let post = |tok: &str, body: Vec<u8>, len: Option<usize>| {
		let mut r = req(ALICE, Method::POST, &uri, Some(tok), body.into());
		if let Some(len) = len {
			r.headers_mut().insert(header::CONTENT_LENGTH, len.into());
		}
		r
	};

	// Nobody has the doc open yet: refused before the body is read.
	let (st, resp) = call(&fx.api, post(&token, vec![0; 8], Some(8))).await;
	assert_eq!(st, StatusCode::CONFLICT, "doc not open: {resp}");
	assert_eq!(resp["error"]["code"], "E-CORE-CONFLICT", "{resp}");

	let mut a = open(addr, ALICE, &path, &token).await;
	let mut b = open(addr, ALICE, &path, &token).await;
	// Let both connections register before posting.
	tokio::time::sleep(Duration::from_millis(300)).await;

	// The memory status counts what was loaded, then every applied update.
	let alice = fx.tenants.alice.tn_id;
	let open_usage = async || cloudillo_crdt::open_doc_usage().await.get(&alice).copied();
	let stored = fx.app.crdt_adapter.get_updates(alice, &file).await.unwrap();
	let loaded: u64 = stored.iter().map(|u| u.data.len() as u64).sum();
	assert_eq!(open_usage().await, Some((1, loaded)), "open bytes after load");

	let doc = Doc::new();
	doc.get_or_insert_text("t")
		.insert(&mut doc.transact_mut(), 0, "zqm-http-update");
	let update = doc.transact().encode_state_as_update_v1(&StateVector::default());
	let body = YMessage::Sync(SyncMessage::Update(update.clone())).encode_v1();

	let (st, resp) = call(&fx.api, post(&token, body.clone(), Some(body.len()))).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "crdt-update: {resp}");
	assert!(binary_within(&mut a, &body, Duration::from_secs(3)).await, "socket a missed it");
	assert!(binary_within(&mut b, &body, Duration::from_secs(3)).await, "socket b missed it");
	let grown = Some((1, loaded + update.len() as u64));
	assert_eq!(open_usage().await, grown, "open bytes after an update");
	let rows = fx.app.crdt_adapter.get_updates(alice, &file).await.unwrap();
	assert!(rows.iter().any(|u| u.data == update), "the update was not stored");

	// Grantees without write are refused while the doc is open, and store nothing. Both can
	// read it (WS-88, WS-07), so the refusal is 403, not 404.
	let other = Doc::new();
	other.get_or_insert_text("t").insert(&mut other.transact_mut(), 0, "zqm-denied");
	let denied = other.transact().encode_state_as_update_v1(&StateVector::default());
	let denied = YMessage::Sync(SyncMessage::Update(denied)).encode_v1();
	for name in ["g-read@alice.test", "g-comment@alice.test"] {
		let grantee = bearer(fx.subject(name)).unwrap().to_owned();
		let (st, resp) = call(&fx.api, post(&grantee, denied.clone(), Some(denied.len()))).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{name} crdt-update: {resp}");
	}
	let after = fx.app.crdt_adapter.get_updates(alice, &file).await.unwrap();
	assert_eq!(after.len(), rows.len(), "a refused update was stored");
	assert_eq!(open_usage().await, grown, "a refused update was counted");

	// A large body (over the WS cap) goes through the spooled path and reaches both sockets.
	let large = Doc::new();
	large.get_or_insert_text("t").insert(
		&mut large.transact_mut(),
		0,
		&"x".repeat(cloudillo_crdt::LARGE_UPDATE_BYTES + 1024),
	);
	let large = large.transact().encode_state_as_update_v1(&StateVector::default());
	let large_body = YMessage::Sync(SyncMessage::Update(large.clone())).encode_v1();
	let (st, resp) = call(&fx.api, post(&token, large_body.clone(), Some(large_body.len()))).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "large crdt-update: {resp}");
	let wait = Duration::from_secs(10);
	assert!(binary_within(&mut a, &large_body, wait).await, "socket a missed the large one");
	assert!(binary_within(&mut b, &large_body, wait).await, "socket b missed the large one");
	let rows = fx.app.crdt_adapter.get_updates(alice, &file).await.unwrap();
	assert!(rows.iter().any(|u| u.data == large), "the large update was not stored");

	// A large body shorter than its Content-Length: 400, and the scratch file is gone.
	let short = vec![0; cloudillo_crdt::LARGE_UPDATE_BYTES + 1];
	let short_len = short.len() + 10;
	let (st, resp) = call(&fx.api, post(&token, short, Some(short_len))).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "short large body: {resp}");
	// The guard deletes in a spawned task, so poll.
	let scratch_left = || {
		std::fs::read_dir(&fx.app.opts.tmp_dir)
			.unwrap()
			.any(|e| e.unwrap().file_name().to_string_lossy().starts_with("crdt_"))
	};
	let mut left = scratch_left();
	for _ in 0..50 {
		if !left {
			break;
		}
		tokio::time::sleep(Duration::from_millis(20)).await;
		left = scratch_left();
	}
	assert!(!left, "a crdt_ scratch file was left in tmp_dir");

	let (st, resp) = call(&fx.api, post(&token, body.clone(), None)).await;
	assert_eq!(st, StatusCode::LENGTH_REQUIRED, "no Content-Length: {resp}");

	// Over the cap: refused on the declared length (a header only), before any body is read.
	let over = cloudillo_crdt::LARGE_HTTP_MAX + 1;
	let (st, resp) = call(&fx.api, post(&token, Vec::new(), Some(over))).await;
	assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "over LARGE_HTTP_MAX: {resp}");

	// A body shorter than its Content-Length.
	let (st, resp) = call(&fx.api, post(&token, body.clone(), Some(body.len() + 10))).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "short body: {resp}");

	// A correctly sized body that is not a y-sync message.
	let garbage = b"garbage".to_vec();
	let (st, resp) = call(&fx.api, post(&token, garbage.clone(), Some(garbage.len()))).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "malformed body: {resp}");

	// One request per user in flight: hold one open on a body that never arrives.
	let (tx, rx) = futures::channel::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(1);
	let stalled = Body::from_stream(rx);
	let mut r = req(ALICE, Method::POST, &uri, Some(&token), stalled);
	r.headers_mut().insert(header::CONTENT_LENGTH, 100.into());
	let api = fx.api.clone();
	let first = tokio::spawn(async move { call(&api, r).await.0 });
	let mut second = StatusCode::OK;
	for _ in 0..50 {
		tokio::time::sleep(Duration::from_millis(20)).await;
		second = call(&fx.api, post(&token, body.clone(), Some(body.len()))).await.0;
		if second == StatusCode::TOO_MANY_REQUESTS {
			break;
		}
	}
	assert_eq!(second, StatusCode::TOO_MANY_REQUESTS, "a concurrent POST was admitted");
	drop(tx);
	assert_eq!(first.await.unwrap(), StatusCode::BAD_REQUEST, "the stalled POST");
	// The slot is free again.
	let (st, resp) = call(&fx.api, post(&token, body.clone(), Some(body.len()))).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "after the stalled POST: {resp}");

	// A malformed update over the socket closes it with 1003 (refused, do not resend).
	let bad = YMessage::Sync(SyncMessage::Update(vec![0xff; 16])).encode_v1();
	b.send(Message::Binary(bad.into())).await.unwrap();
	let code = close_code(&mut b, Duration::from_secs(3)).await;
	assert_eq!(code, Some(1003), "malformed update over the socket");
	drop((a, b));
	docs_closed(fx).await;
}

/// Open `content` on the tenant of `name` as `name` with the extra query `query`: the stream once
/// the server's first sync frame is there (a converting connection then holds the lock), or the
/// close code.
async fn crdt_open(
	fx: &Fixture,
	addr: SocketAddr,
	name: &str,
	content: &str,
	query: &str,
) -> Result<WsStream, u16> {
	let who = fx.subject(name);
	let path = format!("/ws/crdt/{content}?{query}");
	let mut ws = open(addr, &who.host, &path, bearer(who).unwrap()).await;
	// Longer than the 25 s a lock may wait for other connections to go.
	let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
	loop {
		match tokio::time::timeout_at(deadline, ws.next()).await {
			Ok(Some(Ok(Message::Binary(_)))) => return Ok(ws),
			Ok(Some(Ok(Message::Close(frame)))) => {
				return Err(frame.map_or(0, |f| f.code.into()));
			}
			Ok(Some(Ok(_))) => {}
			other => panic!("{name} on {content}?{query}: no sync and no close: {other:?}"),
		}
	}
}

/// The update of a whole document: `text`, its schema and its epoch.
fn crdt_doc(text: &str, schema: i64, epoch: Option<&str>) -> Vec<u8> {
	use yrs::{Doc, Map, ReadTxn, StateVector, Text, Transact};
	let doc = Doc::new();
	let (t, m) = (doc.get_or_insert_text("t"), doc.get_or_insert_map("m"));
	let mut txn = doc.transact_mut();
	t.insert(&mut txn, 0, text);
	m.insert(&mut txn, "schema", schema);
	if let Some(epoch) = epoch {
		m.insert(&mut txn, "epoch", epoch);
	}
	txn.encode_state_as_update_v1(&StateVector::default())
}

/// Store [`crdt_doc`] as the content of the still empty `entry` of alice: its content id.
async fn seed_doc(
	fx: &Fixture,
	entry: &str,
	text: &str,
	schema: i64,
	epoch: Option<&str>,
) -> String {
	seed_doc_of(fx, fx.tenants.alice.tn_id, entry, text, schema, epoch).await
}

async fn seed_doc_of(
	fx: &Fixture,
	tn: TnId,
	entry: &str,
	text: &str,
	schema: i64,
	epoch: Option<&str>,
) -> String {
	let file = fx.app.meta_adapter.read_file(tn, entry).await.unwrap().expect("file");
	let content = file.file_id.expect("content id").to_string();
	let data = crdt_doc(text, schema, epoch);
	let update = cloudillo::crdt_adapter::CrdtUpdate::with_client(data, "zqm");
	fx.app.crdt_adapter.store_update(tn, &content, update).await.unwrap();
	fx.app
		.meta_adapter
		.update_file_doc_schema(tn, entry, Some(schema))
		.await
		.unwrap();
	content
}

/// What is stored under `content` of alice, as the arguments of [`crdt_doc`].
async fn stored_doc(fx: &Fixture, content: &str) -> (String, i64, Option<String>) {
	stored_doc_of(fx, fx.tenants.alice.tn_id, content).await
}

async fn stored_doc_of(fx: &Fixture, tn: TnId, content: &str) -> (String, i64, Option<String>) {
	use yrs::{Doc, GetString, Transact};
	let rows = fx.app.crdt_adapter.get_updates(tn, content).await.unwrap();
	let text = {
		let doc = cloudillo_core::ydoc::replay_into(Doc::new(), &rows, content);
		doc.get_or_insert_text("t").get_string(&doc.transact())
	};
	let schema = cloudillo::file::crdt_export::read_doc_schema(&fx.app, tn, content).await;
	let epoch = cloudillo_crdt::stored_epoch(&fx.app, tn, content).await;
	(text, schema.unwrap(), epoch.unwrap())
}

/// The owner's convert request for `content`.
async fn convert(
	fx: &Fixture,
	content: &str,
	nonce: &str,
	update: &[u8],
) -> (StatusCode, serde_json::Value) {
	convert_as(fx, "owner@alice", content, nonce, update).await
}

async fn convert_as(
	fx: &Fixture,
	name: &str,
	content: &str,
	nonce: &str,
	update: &[u8],
) -> (StatusCode, serde_json::Value) {
	let uri = format!("/api/files/{content}/convert?mode=write&convert={nonce}");
	let who = fx.subject(name);
	post_bytes(fx, &who.host, &uri, bearer(who), update).await
}

/// `POST` a binary body, which these routes take only with a `Content-Length`.
async fn post_bytes(
	fx: &Fixture,
	host: &str,
	uri: &str,
	token: Option<&str>,
	body: &[u8],
) -> (StatusCode, serde_json::Value) {
	let mut r = req(host, Method::POST, uri, token, body.to_vec().into());
	r.headers_mut().insert(header::CONTENT_LENGTH, body.len().into());
	call(&fx.api, r).await
}

/// `name` locks `content` and converts it to `(text, schema, epoch)`: the kept original's entry
/// and content id.
async fn swap(
	fx: &Fixture,
	addr: SocketAddr,
	name: &str,
	content: &str,
	(text, schema, epoch): (&str, i64, &str),
) -> (String, String) {
	let nonce = format!("nonce-{epoch}");
	// `force`: the sockets of an earlier step may not be noticed as closed yet.
	let query = format!("mode=write&epoch=new&convert={nonce}&force=1");
	let holder = crdt_open(fx, addr, name, content, &query).await.expect("lock");
	let (st, b) = convert_as(fx, name, content, &nonce, &crdt_doc(text, schema, Some(epoch))).await;
	assert_eq!(st, StatusCode::OK, "{name} converts {content} to {epoch}: {b}");
	drop(holder);
	let id = |key: &str| b["data"][key].as_str().expect("id").to_owned();
	(id("id"), id("contentId"))
}

/// `POST /restore-original` of `kept_entry` by `name`, closing other connections.
async fn restore_as(fx: &Fixture, name: &str, kept_entry: &str) -> (StatusCode, serde_json::Value) {
	let uri = format!("/api/files/{kept_entry}/restore-original");
	crate::send_as(fx, name, Method::POST, uri, serde_json::json!({ "force": true })).await
}

/// `name` creates a CRDT document on their tenant and fills it: its entry and content id.
async fn new_doc(fx: &Fixture, name: &str, tn: TnId, text: &str, epoch: &str) -> (String, String) {
	let v = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": text,
	});
	let (st, b) = crate::send_as(fx, name, Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "{name} creates {text}: {st} {b}");
	let entry = find_str(&b, "id").expect("id");
	let content = seed_doc_of(fx, tn, &entry, text, 1, Some(epoch)).await;
	(entry, content)
}

/// The kept originals of alice's document `content`: their entry and content ids.
async fn kept_of(fx: &Fixture, content: &str) -> Vec<(String, String)> {
	let uri = "/api/files?kept=true&limit=100".to_owned();
	let null = serde_json::Value::Null;
	let (st, b) = crate::send_as(fx, "owner@alice", Method::GET, uri, null).await;
	assert!(st.is_success(), "kept: {st} {b}");
	let rows = b["data"].as_array().expect("rows").iter();
	let id = |r: &serde_json::Value, key: &str| r[key].as_str().expect("id").to_owned();
	rows.filter(|r| r["keptFor"] == *content)
		.map(|r| (id(r, "id"), id(r, "contentId")))
		.collect()
}

/// Whether the server still answers on `ws`.
async fn alive(ws: &mut WsStream) -> bool {
	if ws.send(Message::Ping(b"zqm"[..].to_vec().into())).await.is_err() {
		return false;
	}
	let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
	loop {
		match tokio::time::timeout_at(deadline, ws.next()).await {
			Ok(Some(Ok(Message::Pong(_)))) => return true,
			Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) | Err(_) => return false,
			Ok(Some(Ok(_))) => {}
		}
	}
}

/// Only the tenant and the owner of the file convert and restore, here on alice: a write
/// grantee is refused at every step, and nothing changes. The original of a public document is
/// private, and is not converted itself.
#[tokio::test]
async fn crdt_convert_grantee() {
	const OWNER: &str = "owner@alice";
	const WRITER: &str = "g-write@alice.test";
	const ADMIN: &str = "g-admin@alice.test";
	const STRANGER: &str = "stranger@alice.test";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let null = serde_json::Value::Null;
	let writer = crate::id_tag_of(fx, WRITER);
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-who", "zqm-epoch-w1").await;
	crate::share_to(fx, alice, ALICE, entry.clone(), writer.clone(), 'W').await;
	let (st, b) = publish(fx, OWNER, &entry).await;
	assert!(st.is_success(), "publish: {st} {b}");

	// The grantee writes, but neither locks nor closes the owner.
	let mut owner = crdt_open(fx, addr, OWNER, &doc, "epoch=new").await.expect("owner");
	let got = crdt_open(fx, addr, WRITER, &doc, "mode=write&epoch=new").await.err();
	assert_eq!(got, None, "the grantee writes the document");
	for query in ["convert=zqm-nonce-w", "convert=zqm-nonce-w&force=1"] {
		let query = format!("mode=write&epoch=new&{query}");
		let got = crdt_open(fx, addr, WRITER, &doc, &query).await.err();
		assert_eq!(got, Some(4403), "the grantee, ?{query}");
	}
	assert!(alive(&mut owner).await, "the grantee closed the owner's connection");
	drop(owner);

	// Nor does the grantee convert under the owner's lock.
	let lock = "mode=write&epoch=new&convert=zqm-nonce-o&force=1";
	let holder = crdt_open(fx, addr, OWNER, &doc, lock).await.expect("lock");
	let update = crdt_doc("hostile", 2, Some("zqm-epoch-w2"));
	let (st, b) = convert_as(fx, WRITER, &doc, "zqm-nonce-o", &update).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "convert by the grantee: {b}");
	drop(holder);
	let before = ("zqm-who".to_owned(), 1, Some("zqm-epoch-w1".to_owned()));
	assert_eq!(stored_doc(fx, &doc).await, before, "a refused convert");

	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-w3")).await;
	let row = meta.read_file(alice, &kept_entry).await.unwrap().expect("kept");
	assert_eq!(row.visibility, None, "the original of a public document");
	for (id, ok) in [(&entry, true), (&kept_entry, false), (&kept, false)] {
		let uri = format!("/api/files/{id}/metadata");
		let (st, b) = crate::send_as(fx, STRANGER, Method::GET, uri, null.clone()).await;
		assert_eq!(st.is_success(), ok, "a stranger reads {id}: {st} {b}");
	}
	let got = crdt_open(fx, addr, STRANGER, &kept, "epoch=new").await.err();
	assert_eq!(got, Some(4403), "a stranger opens the original");

	// A write share on the original too: the rule itself refuses, not the missing access.
	let state = async || {
		let file = meta.read_file(alice, &kept_entry).await.unwrap().expect("kept");
		let row = (file.file_name, file.parent_id, file.kept_for, file.kept_epoch);
		(row, stored_doc(fx, &doc).await, stored_doc(fx, &kept).await)
	};
	let before = state().await;
	let (st, b) = restore_as(fx, WRITER, &kept_entry).await;
	assert!(matches!(st.as_u16(), 403 | 404), "restore by the document's grantee: {st} {b}");
	crate::share_to(fx, alice, ALICE, kept_entry.clone(), writer, 'W').await;
	for name in [WRITER, STRANGER] {
		let (st, b) = restore_as(fx, name, &kept_entry).await;
		assert!(matches!(st.as_u16(), 403 | 404), "restore by {name}: {st} {b}");
	}
	let query = "mode=write&epoch=new&convert=zqm-nonce-k";
	let got = crdt_open(fx, addr, OWNER, &kept, query).await.err();
	assert_eq!(got, Some(4403), "locking the original");
	let (st, b) = convert(fx, &kept, "zqm-nonce-k", &update).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "converting the original: {b}");
	assert_eq!(state().await, before, "a refused request changed something");

	// Publishing it, links, shares and moves into a folder are the MG-1177..1191 rows. A manager of
	// its shares may take it out of the trash to the top level.
	let admin = crate::id_tag_of(fx, ADMIN);
	crate::share_to(fx, alice, ALICE, kept_entry.clone(), admin, 'A').await;
	let parent = async || {
		let row = meta.read_file(alice, &kept_entry).await.unwrap().expect("kept");
		row.parent_id.map(String::from)
	};
	let kept_uri = format!("/api/files/{kept_entry}");
	let (st, b) = crate::send_as(fx, OWNER, Method::DELETE, kept_uri.clone(), null.clone()).await;
	assert!(st.is_success(), "trash the original: {st} {b}");
	let uri = format!("{kept_uri}/restore");
	assert_eq!(parent().await.as_deref(), Some("__trash__"), "in the trash");
	let (st, b) = crate::send_as(fx, ADMIN, Method::POST, uri, serde_json::json!({})).await;
	assert!(st.is_success(), "{ADMIN} restores to the root: {st} {b}");
	assert_eq!(parent().await, None, "after the restore");
	docs_closed(fx).await;
}

/// The original stays in the document's folder, and the access granted there applies to it, though
/// it is Direct and has no shares of its own. A share on the document alone does not reach it.
#[tokio::test]
async fn crdt_convert_in_shared_folder() {
	const OWNER: &str = "owner@alice";
	const FOLDER_READER: &str = "g-read@alice.test";
	const DOC_WRITER: &str = "g-write@alice.test";
	const STRANGER: &str = "stranger@alice.test";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let folder = crate::owner_creates(fx, "FLDR", "zqm-shared-folder", None).await;
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-in-folder", "zqm-epoch-i1").await;
	for (id, who, perm) in [(&folder, FOLDER_READER, 'R'), (&entry, DOC_WRITER, 'W')] {
		crate::share_to(fx, alice, ALICE, id.clone(), crate::id_tag_of(fx, who), perm).await;
	}
	let into = serde_json::json!({ "parentId": folder });
	let uri = format!("/api/files/{entry}");
	let (st, b) = crate::send_as(fx, OWNER, Method::PATCH, uri, into).await;
	assert!(st.is_success(), "move the document: {st} {b}");
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-i2")).await;

	let row = fx.app.meta_adapter.read_file(alice, &kept_entry).await.unwrap().expect("kept");
	assert_eq!(row.parent_id.as_deref(), Some(folder.as_str()), "the original's folder");
	assert_eq!(row.visibility, None, "the original's own visibility");
	for (name, doc_ok, kept_ok) in
		[(FOLDER_READER, true, true), (DOC_WRITER, true, false), (STRANGER, false, false)]
	{
		for (id, ok) in [(&entry, doc_ok), (&kept_entry, kept_ok)] {
			let uri = format!("/api/files/{id}/metadata");
			let null = serde_json::Value::Null;
			let (st, b) = crate::send_as(fx, name, Method::GET, uri, null).await;
			assert_eq!(st.is_success(), ok, "{name} reads {id}: {st} {b}");
		}
	}
	let (st, b) = restore_as(fx, FOLDER_READER, &kept_entry).await;
	assert!(matches!(st.as_u16(), 403 | 404), "restore by the folder's grantee: {st} {b}");
	assert_eq!(stored_doc(fx, &doc).await.0, "converted", "a refused restore");
	assert_eq!(stored_doc(fx, &kept).await.0, "zqm-in-folder", "a refused restore");
	docs_closed(fx).await;
}

/// A restore needs the original for itself too: with a reader in it, it is refused, changes
/// nothing and gives the document's lock back. `force` closes the reader.
#[tokio::test]
async fn crdt_convert_restore_with_open_original() {
	const OWNER: &str = "owner@alice";
	const READER: &str = "g-read@alice.test";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-open", "zqm-epoch-o1").await;
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-o2")).await;
	let who = crate::id_tag_of(fx, READER);
	crate::share_to(fx, alice, ALICE, kept_entry.clone(), who, 'R').await;
	let mut reader = crdt_open(fx, addr, READER, &kept, "epoch=new").await.expect("reader");

	let state = async || {
		let mut rows = Vec::new();
		for id in [&entry, &kept_entry] {
			let f = fx.app.meta_adapter.read_file(alice, id).await.unwrap().expect("row");
			rows.push((f.file_name, f.parent_id, f.kept_for, f.kept_epoch, f.doc_schema));
		}
		(rows, stored_doc(fx, &doc).await, stored_doc(fx, &kept).await)
	};
	let before = state().await;
	let uri = format!("/api/files/{kept_entry}/restore-original");
	let (st, b) = crate::send_as(fx, OWNER, Method::POST, uri, serde_json::json!({})).await;
	assert_eq!(st, StatusCode::CONFLICT, "restore with a reader in the original: {b}");
	assert_eq!(state().await, before, "a refused restore changed something");
	assert!(alive(&mut reader).await, "a refused restore closed the reader");
	let got = crdt_open(fx, addr, OWNER, &doc, "mode=write&epoch=new").await.err();
	assert_eq!(got, None, "the document stayed locked");

	let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
	assert_eq!(st, StatusCode::OK, "forced restore: {b}");
	let code = close_code(&mut reader, Duration::from_secs(5)).await;
	assert_eq!(code, Some(4503), "the reader, forced out");
	assert_eq!(stored_doc(fx, &doc).await.0, "zqm-open", "the restored document");
	docs_closed(fx).await;
}

/// `name` makes `entry` public.
async fn publish(fx: &Fixture, name: &str, entry: &str) -> (StatusCode, serde_json::Value) {
	let public = serde_json::json!({ "visibility": "public" });
	crate::send_as(fx, name, Method::PATCH, format!("/api/files/{entry}"), public).await
}

/// In a community the owner of a document and a leader convert and restore it; a contributor and
/// a moderator, who may write it, do not.
#[tokio::test]
async fn crdt_convert_club() {
	const MEMBER: &str = "m-contributor@club.test";
	const MODERATOR: &str = "m-moderator@club.test";
	const LEADER: &str = "m-leader@club.test";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let stored = async |id: &str| stored_doc_of(fx, club, id).await;

	for (i, (creator, by, refused)) in
		[(MEMBER, MEMBER, &[MODERATOR][..]), (MEMBER, LEADER, &[MODERATOR])]
			.into_iter()
			.enumerate()
	{
		let what = format!("{creator}'s document, by {by}");
		let name = format!("zqm-club-{i}");
		let (old, new) = (format!("zqm-epoch-c{i}-old"), format!("zqm-epoch-c{i}-new"));
		let (entry, doc) = new_doc(fx, creator, club, &name, &old).await;
		for who in refused {
			let write = "mode=write&epoch=new";
			let got = crdt_open(fx, addr, who, &doc, write).await.err();
			assert_eq!(got, None, "{what}: {who} writes");
			let lock = format!("{write}&convert=zqm-nonce-c&force=1");
			let got = crdt_open(fx, addr, who, &doc, &lock).await.err();
			assert_eq!(got, Some(4403), "{what}: {who} locks");
		}
		let (kept_entry, kept) = swap(fx, addr, by, &doc, ("converted", 2, &new)).await;
		let original = (name, 1, Some(old));
		assert_eq!(stored(&kept).await, original, "{what}: the original");
		for who in refused.iter().chain(&["stranger@club.test"]) {
			let (st, b) = restore_as(fx, who, &kept_entry).await;
			assert!(matches!(st.as_u16(), 403 | 404), "{what}: {who} restores: {st} {b}");
			let (st, b) = publish(fx, who, &kept_entry).await;
			assert!(matches!(st.as_u16(), 403 | 404), "{what}: {who} publishes: {st} {b}");
		}
		let row = fx.app.meta_adapter.read_file(club, &kept_entry).await.unwrap().expect("kept");
		assert_eq!(row.visibility, None, "{what}: the original");
		assert_eq!(stored(&doc).await, ("converted".into(), 2, Some(new)), "{what}: refused");
		let (st, b) = restore_as(fx, by, &kept_entry).await;
		assert_eq!(st, StatusCode::OK, "{what}: restore: {b}");
		assert_eq!(b["data"]["id"], *entry, "{what}: {b}");
		assert_eq!(stored(&doc).await.0, original.0, "{what}: restored");
	}
	docs_closed(fx).await;
}

/// Whether the bearer `token` on `host` reads the blob `file`, by both routes alike.
async fn reads_blob(fx: &Fixture, host: &str, file: &str, token: Option<&str>) -> bool {
	let mut ok = Vec::new();
	for route in ["metadata", "descriptor"] {
		let uri = format!("/api/files/{file}/{route}");
		let r = req(host, Method::GET, &uri, token, Body::empty());
		ok.push(call(&fx.api, r).await.0.is_success());
	}
	assert_eq!(ok[0], ok[1], "metadata and descriptor of {file} differ");
	ok[0]
}

/// The access level `name` gets on the embedded file `pic` (entry id) in the listing `query`;
/// `None` if it is not listed.
async fn listed(fx: &Fixture, name: &str, query: &str, pic: &str) -> Option<String> {
	let who = fx.subject(name);
	listed_by(fx, &who.host, bearer(who), query, pic).await
}

async fn listed_by(
	fx: &Fixture,
	host: &str,
	token: Option<&str>,
	query: &str,
	pic: &str,
) -> Option<String> {
	let uri = format!("/api/files?{query}&limit=100");
	let (st, b) = call(&fx.api, req(host, Method::GET, &uri, token, Body::empty())).await;
	assert!(st.is_success(), "?{query} on {host}: {st} {b}");
	let row = b["data"].as_array().expect("rows").iter().find(|r| r["id"] == *pic)?;
	Some(row["accessLevel"].as_str().expect("accessLevel").to_owned())
}

/// `name`'s token for `file:{entry}:{level}` on their tenant.
async fn mint(fx: &Fixture, name: &str, entry: &str, level: char) -> String {
	let who = fx.subject(name);
	let uri = format!("/api/auth/access-token?scope=file:{entry}:{level}");
	let (st, b) = call(&fx.api, crate::post_q(&who.host, &uri, bearer(who))).await;
	assert!(st.is_success(), "{name} mints {level} for {entry}: {st} {b}");
	find_str(&b, "token").expect("token")
}

/// The status of a request with a JSON body by the bearer `token` on `host`.
async fn send_token(
	fx: &Fixture,
	host: &str,
	token: &str,
	(method, uri): (Method, &str),
	body: &serde_json::Value,
) -> StatusCode {
	let r = req(host, method, uri, Some(token), body.to_string().into());
	call(&fx.api, r).await.0
}

/// A file embedded in a converted document is readable through the original: beside the
/// document, while that is in the trash, and after it is gone. Then its own visibility and
/// tokens for it do not count any more. It goes with the original. Not even a write token for the
/// original writes the file, and nobody embeds anything in an original. An original whose document
/// is in the trash or gone is not restored.
#[tokio::test]
async fn crdt_convert_embedded_files() {
	const OWNER: &str = "owner@alice";
	const PIC: &str = "f1~zqm-swap-pic";
	const OTHERS: [&str; 6] = [
		"stranger@alice.test",
		"follower@alice.test",
		"g-read@alice.test",
		"anon@alice.test",
		"sharelink-r@alice",
		"idp-ident@alice",
	];
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let null = serde_json::Value::Null;
	let send = |m, uri: String| crate::send_as(fx, OWNER, m, uri, null.clone());
	let reads = async |token: &str| reads_blob(fx, ALICE, PIC, Some(token)).await;
	let live = async |entry: &str| {
		let file = meta.read_file(alice, entry).await.unwrap();
		file.is_some_and(|f| matches!(f.status, FileStatus::Active))
	};

	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-embed", "zqm-epoch-e1").await;
	let (other, _) = new_doc(fx, OWNER, alice, "zqm-embed-other", "zqm-epoch-e0").await;
	let pic =
		crate::seed_part(fx, alice, "b1~zqm-swap-pic", Some(&doc), None, "zqm-swap-pic", PIC).await;
	let (st, b) = publish(fx, OWNER, &pic).await;
	assert!(st.is_success(), "publish: {st} {b}");
	// Who lists the file, by its document alone and with its own id. The id alone lists no file
	// embedded in a document.
	let queries = [format!("rootId={doc}"), format!("rootId={doc}&contentId={pic}")];
	let listers = async || {
		let mut listers = Vec::new();
		for query in &queries {
			for name in OTHERS {
				if listed(fx, name, query, &pic).await.is_some() {
					listers.push((query.clone(), name));
				}
			}
			assert!(listed(fx, OWNER, query, &pic).await.is_some(), "the owner lists ?{query}");
		}
		listers
	};
	let listers_before = listers().await;
	for query in &queries {
		let stranger = (query.clone(), OTHERS[0]);
		assert!(listers_before.contains(&stranger), "{stranger:?}: {listers_before:?}");
	}
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-e2")).await;

	let token = mint(fx, OWNER, &kept_entry, 'R').await;
	let writer = mint(fx, OWNER, &kept_entry, 'W').await;
	let tokens = [
		("an unrelated document's token", mint(fx, OWNER, &other, 'R').await),
		("the document's token", mint(fx, OWNER, &entry, 'R').await),
		("the file's own token", mint(fx, OWNER, &pic, 'R').await),
	];
	// Who reads the file, other than through the original.
	let readers = async || {
		let mut readers = Vec::new();
		for name in OTHERS {
			if reads_blob(fx, ALICE, PIC, bearer(fx.subject(name))).await {
				readers.push(name);
			}
		}
		for (name, token) in &tokens {
			if reads(token).await {
				readers.push(name);
			}
		}
		readers
	};
	let kept_state = async || {
		let f = meta.read_file(alice, &kept_entry).await.unwrap().expect("kept");
		((f.file_name, f.parent_id, f.kept_for, f.kept_epoch), stored_doc(fx, &kept).await)
	};
	let before = kept_state().await;
	let owner = bearer(fx.subject(OWNER)).unwrap();

	// The original's tokens, `W` included, only read the file.
	let listed_level =
		async |token: &str| listed_by(fx, ALICE, Some(token), &format!("rootId={doc}"), &pic).await;
	for token in [&token, &writer] {
		assert!(reads(token).await, "through the original");
		assert_eq!(listed_level(token).await.as_deref(), Some("read"), "listed level");
	}
	let row = async || {
		let f = meta.read_file(alice, &pic).await.unwrap().expect("pic");
		(f.file_name, f.visibility, f.parent_id)
	};
	let pic_before = row().await;
	let pic_uri = format!("/api/files/{pic}");
	for patch in [
		serde_json::json!({ "fileName": "zqm-hostile" }),
		serde_json::json!({ "visibility": "direct" }),
	] {
		let st = send_token(fx, ALICE, &writer, (Method::PATCH, &pic_uri), &patch).await;
		assert!(matches!(st.as_u16(), 403 | 404), "PATCH {patch} through the original: {st}");
	}
	assert_eq!(row().await, pic_before, "a refused PATCH");

	// No upload into the original, and none into the document through it.
	let owner_token = owner.to_owned();
	for (what, token, root) in [
		("the owner, into the original", &owner_token, &kept),
		("its token, into the original", &writer, &kept),
		("the original's token, into the document", &writer, &doc),
	] {
		let part = serde_json::json!({
			"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-part",
			"rootId": root,
		});
		let st = send_token(fx, ALICE, token, (Method::POST, "/api/files"), &part).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{what}: create");
		let uri = format!("/api/uploads/default?name=zqm-part.txt&rootId={root}");
		let st = send_token(fx, ALICE, token, (Method::POST, &uri), &part).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{what}: upload");
	}

	let mut all: Vec<&str> = OTHERS.to_vec();
	all.extend(tokens.iter().map(|(name, _)| *name));
	assert_eq!(readers().await, all, "a public file beside its live document");
	assert_eq!(listers().await, listers_before, "beside its live document");
	assert!(reads(&token).await, "through the original");
	for (uri, what) in [
		(format!("/api/files/{entry}"), "with the document in the trash"),
		(format!("/api/files/{entry}?permanent=true"), "after the document's purge"),
	] {
		let (st, b) = send(Method::DELETE, uri).await;
		assert!(st.is_success(), "{what}: {st} {b}");
		assert!(live(&pic).await, "{what}");
		assert_eq!(readers().await, Vec::<&str>::new(), "{what}");
		assert_eq!(listers().await, [], "{what}: listed");
		assert!(reads(&token).await, "{what}: through the original");
		assert!(reads(owner).await, "{what}: the owner");
		let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
		assert_eq!(st, StatusCode::NOT_FOUND, "{what}: restore: {b}");
		assert_eq!(kept_state().await, before, "{what}: a refused restore changed something");
	}

	for uri in [
		format!("/api/files/{kept_entry}"),
		format!("/api/files/{kept_entry}?permanent=true"),
	] {
		assert!(live(&pic).await, "before DELETE {uri}");
		let (st, b) = send(Method::DELETE, uri).await;
		assert!(st.is_success(), "delete the original: {st} {b}");
		assert!(!reads(&token).await, "through the deleted original");
	}
	assert!(!live(&pic).await, "the file outlived the original");
	docs_closed(fx).await;
}

/// An original in the trash is not restored until it is taken out, and neither is one whose
/// document is purged while the restore waits for its locks.
#[tokio::test]
async fn crdt_convert_restore_and_trash() {
	const OWNER: &str = "owner@alice";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let send = async |m: Method, uri: String| {
		let (st, b) =
			crate::send_as(fx, OWNER, m.clone(), uri.clone(), serde_json::json!({})).await;
		assert!(st.is_success(), "{m} {uri}: {st} {b}");
	};
	let state = async |entry: &str, id: &str| {
		let f = fx.app.meta_adapter.read_file(alice, entry).await.unwrap().expect("row");
		let row = (f.file_name, f.parent_id, f.kept_for, f.kept_epoch, f.doc_schema);
		(row, stored_doc(fx, id).await)
	};

	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-rt", "zqm-epoch-z1").await;
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-z2")).await;
	send(Method::DELETE, format!("/api/files/{kept_entry}")).await;
	let before = (state(&entry, &doc).await, state(&kept_entry, &kept).await);
	assert_eq!(before.1.0.1.as_deref(), Some("__trash__"));
	let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "restore from the trash: {b}");
	let after = (state(&entry, &doc).await, state(&kept_entry, &kept).await);
	assert_eq!(after, before, "a refused restore changed something");
	send(Method::POST, format!("/api/files/{kept_entry}/restore")).await;
	let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
	assert_eq!(st, StatusCode::OK, "restore once out of the trash: {b}");
	assert_eq!(stored_doc(fx, &doc).await.0, "zqm-rt");

	// The restore has locked the document and stops loading the original.
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-rp", "zqm-epoch-z3").await;
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-z4")).await;
	let before = state(&kept_entry, &kept).await;
	let (reached, release) = gate_crdt_read(&kept);
	let uri = format!("/api/files/{kept_entry}/restore-original");
	let r = req(
		ALICE,
		Method::POST,
		&uri,
		bearer(fx.subject(OWNER)),
		serde_json::json!({ "force": true }).to_string().into(),
	);
	let api = fx.api.clone();
	let pending = tokio::spawn(async move { call(&api, r).await });
	reached.await.expect("the restore loads the original");
	send(Method::DELETE, format!("/api/files/{entry}")).await;
	send(Method::DELETE, format!("/api/files/{entry}?permanent=true")).await;
	release.send(()).expect("the restore waits");
	let (st, b) = pending.await.unwrap();
	assert_eq!(st, StatusCode::NOT_FOUND, "restore of a document purged meanwhile: {b}");
	assert_eq!(state(&kept_entry, &kept).await, before, "the original changed");
	docs_closed(fx).await;
}

/// In a community too: a follower loses an embedded file they read by its visibility once its
/// document is deleted, and so does a contributor, whose role reads the original, unless they
/// come with a token for the original, which only reads. It does not follow the document into
/// another drive.
#[tokio::test]
async fn crdt_convert_embedded_files_club() {
	const LEADER: &str = "m-leader@club.test";
	const FOLLOWER: &str = "m-follower@club.test";
	const MEMBER: &str = "m-contributor@club.test";
	const PIC: &str = "f1~zqm-swap-pic-c";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let reads = async |name: &str| {
		let who = fx.subject(name);
		reads_blob(fx, &who.host, PIC, bearer(who)).await
	};
	let (entry, doc) = new_doc(fx, LEADER, club, "zqm-embed-club", "zqm-epoch-f1").await;
	let pic =
		crate::seed_part(fx, club, "b1~zqm-swap-pic-c", Some(&doc), None, "zqm-pic-c", PIC).await;
	let connected = cloudillo::meta_adapter::UpdateFileOptions {
		visibility: cloudillo::types::Patch::Value('C'),
		..Default::default()
	};
	fx.app.meta_adapter.update_file_data(club, &pic, &connected).await.unwrap();
	let (kept_entry, _) = swap(fx, addr, LEADER, &doc, ("converted", 2, "zqm-epoch-f2")).await;
	let host = &fx.subject(MEMBER).host;
	let token = mint(fx, MEMBER, &kept_entry, 'R').await;

	assert!(reads(FOLLOWER).await, "the follower, before");
	assert!(reads(MEMBER).await, "the contributor, before");
	let by_doc = format!("rootId={doc}");
	let lists = async |name: &str| listed(fx, name, &by_doc, &pic).await;
	assert!(lists(FOLLOWER).await.is_some(), "the follower lists, before");
	assert_eq!(lists(MEMBER).await.as_deref(), Some("write"), "the contributor lists, before");
	for (uri, what) in [
		(format!("/api/files/{entry}"), "with the document in the trash"),
		(format!("/api/files/{entry}?permanent=true"), "after the document's purge"),
	] {
		let null = serde_json::Value::Null;
		let (st, b) = crate::send_as(fx, LEADER, Method::DELETE, uri, null).await;
		assert!(st.is_success(), "{what}: {st} {b}");
		assert!(!reads(FOLLOWER).await, "{what}: the follower");
		assert!(!reads(MEMBER).await, "{what}: the contributor");
		assert!(reads_blob(fx, host, PIC, Some(&token)).await, "{what}: with the token");
		assert_eq!(lists(FOLLOWER).await, None, "{what}: the follower lists");
		assert_eq!(lists(MEMBER).await, None, "{what}: the contributor lists");
		let level = listed_by(fx, host, Some(&token), &by_doc, &pic).await;
		assert_eq!(level.as_deref(), Some("read"), "{what}: listed with the token");
		// Only reads: the role's write access does not come through the original.
		let row = async || {
			let f = fx.app.meta_adapter.read_file(club, &pic).await.unwrap().expect("pic");
			(f.visibility, f.parent_id, f.file_name)
		};
		let before = row().await;
		for patch in [
			serde_json::json!({ "visibility": "public" }),
			serde_json::json!({ "parentId": null }),
			serde_json::json!({ "fileName": "zqm-hostile" }),
		] {
			let uri = format!("/api/files/{pic}");
			let st = send_token(fx, host, &token, (Method::PATCH, &uri), &patch).await;
			assert!(matches!(st.as_u16(), 403 | 404), "{what}: PATCH {patch}, token: {st}");
			let (st, b) = crate::send_as(fx, MEMBER, Method::PATCH, uri, patch.clone()).await;
			assert!(matches!(st.as_u16(), 403 | 404), "{what}: PATCH {patch}: {st} {b}");
		}
		assert_eq!(row().await, before, "{what}: a refused PATCH");
	}

	// Trashed on its own, the original does not show it any more. By entry id: a content id names
	// no trashed entry anyway.
	let reads_entry = async || reads_blob(fx, host, &pic, Some(&token)).await;
	assert!(reads_entry().await, "with the token, by entry id");
	let trashed = cloudillo::meta_adapter::UpdateFileOptions {
		parent_id: cloudillo::types::Patch::Value("__trash__".into()),
		..Default::default()
	};
	fx.app.meta_adapter.update_file_data(club, &pic, &trashed).await.unwrap();
	assert!(!reads_entry().await, "the token reads a trashed file");
	docs_closed(fx).await;
}

/// Search does not find what is embedded in a document that is in the trash or purged, though a
/// kept original keeps the embedded file itself alive. Not even for the leader, who manages it.
#[tokio::test]
async fn search_skips_files_of_a_missing_document() {
	use yrs::{Doc, Map, MapPrelim, ReadTxn, StateVector, Transact};
	const LEADER: &str = "m-leader@club.test";
	const SEARCHERS: [&str; 3] = [LEADER, "m-follower@club.test", "m-contributor@club.test"];
	const FORMAT: &str = "/api/doc-formats/zqm%2Fembedsearch";
	const WORD: &str = "zqmembedsearchword";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let null = serde_json::Value::Null;
	let send = async |name: &str, m: Method, uri: &str, v: serde_json::Value| {
		let (st, b) = crate::send_as(fx, name, m.clone(), uri.to_owned(), v).await;
		assert!(st.is_success(), "{name} {m} {uri}: {st} {b}");
		b
	};
	let format = serde_json::json!({
		"publisherIdTag": "zqm.test", "appName": "zqm", "formatVersion": 1_000_000,
		"storeType": "CRDT", "docSchema": 1, "minDocSchema": 1,
		"search": { "v": 1, "parts": [{ "kind": "p", "title": ["ti"] }] },
	});
	send("owner@club", Method::PUT, FORMAT, format).await;

	let (entry, doc) = new_doc(fx, LEADER, club, "zqm-embed-search", "zqm-epoch-h1").await;
	let v = serde_json::json!({
		"fileType": "CRDT", "contentType": "zqm/embedsearch", "fileName": "zqm-embed-part",
		"rootId": doc, "visibility": "connected",
	});
	let part = find_str(&send(LEADER, Method::POST, "/api/files", v).await, "id").expect("id");
	let row = meta.read_file(club, &part).await.unwrap().expect("part");
	assert_eq!(row.root_id.as_deref(), Some(doc.as_str()), "the part is embedded");
	let part_id = row.file_id.expect("content id");
	let data = {
		let d = Doc::new();
		let (m, p) = (d.get_or_insert_map("m"), d.get_or_insert_map("p"));
		let mut txn = d.transact_mut();
		m.insert(&mut txn, "schema", 1_i64);
		p.insert(&mut txn, "one", MapPrelim::from([("ti", WORD)]));
		txn.encode_state_as_update_v1(&StateVector::default())
	};
	let update = cloudillo::crdt_adapter::CrdtUpdate::with_client(data, "zqm");
	fx.app.crdt_adapter.store_update(club, &part_id, update).await.unwrap();
	cloudillo_search::indexer::index_document(&fx.app, club, &part_id)
		.await
		.unwrap();
	swap(fx, addr, LEADER, &doc, ("converted", 2, "zqm-epoch-h2")).await;

	let found = async |want: bool, what: &str| {
		for name in SEARCHERS {
			let b = send(name, Method::GET, &format!("/api/search?q={WORD}"), null.clone()).await;
			assert_eq!(b.to_string().contains(&*part_id), want, "{what}: {name}: {b}");
		}
	};
	let uri = format!("/api/files/{entry}");
	found(true, "beside its document").await;
	send(LEADER, Method::DELETE, &uri, null.clone()).await;
	found(false, "with the document in the trash").await;
	send(LEADER, Method::POST, &format!("{uri}/restore"), serde_json::json!({})).await;
	found(true, "with the document out of the trash").await;
	send(LEADER, Method::DELETE, &uri, null.clone()).await;
	send(LEADER, Method::DELETE, &format!("{uri}?permanent=true"), null.clone()).await;
	found(false, "after the document's purge").await;
	let row = meta.read_file(club, &part).await.unwrap().expect("part");
	assert!(matches!(row.status, FileStatus::Active), "the original keeps the part alive");

	send("owner@club", Method::DELETE, FORMAT, null.clone()).await;
	docs_closed(fx).await;
}

/// Once its document moved to another drive, taking the embedded files along, the original does
/// not show them: that drive may be closed to those who read the original.
#[tokio::test]
async fn crdt_convert_embedded_files_moved() {
	const LEADER: &str = "m-leader@club.test";
	const PIC: &str = "f1~zqm-moved-pic";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let (entry, doc) = new_doc(fx, LEADER, club, "zqm-moved", "zqm-epoch-g1").await;
	let pic =
		crate::seed_part(fx, club, "b1~zqm-moved-pic", Some(&doc), None, "zqm-moved", PIC).await;
	let (kept_entry, _) = swap(fx, addr, LEADER, &doc, ("converted", 2, "zqm-epoch-g2")).await;
	let token = mint(fx, LEADER, &kept_entry, 'R').await;
	let by_doc = format!("rootId={doc}");
	let sees = async || {
		let read = reads_blob(fx, crate::CLUB, PIC, Some(&token)).await;
		let listed = listed_by(fx, crate::CLUB, Some(&token), &by_doc, &pic).await;
		(read, listed.is_some())
	};
	assert_eq!(sees().await, (true, true), "in the same drive");
	let room = Some("@club.test~closed-w");
	meta.move_entry_subtree(club, &entry, None, room).await.unwrap();
	let row = meta.read_file(club, &pic).await.unwrap().expect("pic");
	assert_eq!(row.channel.as_deref(), room, "the file moves with its document");
	assert_eq!(sees().await, (false, false), "in another drive");
	docs_closed(fx).await;
}

/// The original gets a copy of the document's links to other files at the conversion, with their
/// expiry. What happens to those of the document later does not reach it, not even a restore.
/// Embedded files are not linked.
#[tokio::test]
async fn crdt_convert_linked_files() {
	const OWNER: &str = "owner@alice";
	const EXPIRY: Option<i64> = Some(4_102_444_800);
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-link", "zqm-epoch-l1").await;
	let part = async |key: &str, root: Option<&str>| {
		let (orig, id) = (format!("b1~zqm-link-{key}"), format!("f1~zqm-link-{key}"));
		crate::seed_part(fx, alice, &orig, root, None, &format!("zqm-link-{key}"), &id).await
	};
	// The entries `file` is linked to, sorted, each with its expiry.
	let links = async |file: &str| {
		let links = meta.list_share_entries(alice, 'F', file, None, None).await.unwrap();
		let links =
			links.into_iter().map(|l| (l.subject_id.to_string(), l.expires_at.map(|t| t.0)));
		let mut links: Vec<_> = links.collect();
		links.sort();
		links
	};
	let to = |entries: &[&String], expires: Option<i64>| {
		let mut to: Vec<_> = entries.iter().map(|e| ((*e).clone(), expires)).collect();
		to.sort();
		to
	};
	let (embedded, revoked, kept_on) =
		(part("in", Some(&doc)).await, part("a", None).await, part("b", None).await);
	let mut ids = Vec::new();
	for file in [&revoked, &kept_on] {
		let v = serde_json::json!({
			"subjectType": "file", "subjectId": entry, "permission": "read",
		});
		let uri = format!("/api/files/{file}/shares");
		let (st, b) = crate::send_as(fx, OWNER, Method::POST, uri, v).await;
		assert!(st.is_success(), "link: {st} {b}");
		ids.push(find_str(&b, "id").expect("share id"));
	}
	let uri = format!("/api/files/{revoked}/shares/{}", ids[0]);
	let expires = serde_json::json!({ "expiresAt": "2100-01-01T00:00:00Z" });
	let (st, b) = crate::send_as(fx, OWNER, Method::PATCH, uri.clone(), expires).await;
	assert!(st.is_success(), "expire: {st} {b}");
	let (kept_entry, _) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-l2")).await;
	let both = [&entry, &kept_entry];
	assert_eq!(links(&revoked).await, to(&both, EXPIRY), "after the conversion");
	assert_eq!(links(&kept_on).await, to(&both, None), "after the conversion");

	// Another expiry, then the revocation, of the link to the document.
	let expires = serde_json::json!({ "expiresAt": "2101-01-01T00:00:00Z" });
	let (st, b) = crate::send_as(fx, OWNER, Method::PATCH, uri.clone(), expires).await;
	assert!(st.is_success(), "expire: {st} {b}");
	assert!(links(&revoked).await.contains(&(kept_entry.clone(), EXPIRY)), "after the expiry");
	let null = serde_json::Value::Null;
	let (st, b) = crate::send_as(fx, OWNER, Method::DELETE, uri, null).await;
	assert!(st.is_success(), "revoke: {st} {b}");
	assert_eq!(links(&revoked).await, to(&[&kept_entry], EXPIRY), "after the revocation");

	let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
	assert_eq!(st, StatusCode::OK, "restore: {b}");
	assert_eq!(links(&revoked).await, to(&[&kept_entry], EXPIRY), "after the restore");
	assert_eq!(links(&kept_on).await, to(&both, None), "after the restore, the other file");
	assert_eq!(links(&embedded).await, [], "the embedded file");
	docs_closed(fx).await;
}

/// The original gets a link only to files the converter could share: not to one of the leader's,
/// nor to an original they hold an `Admin` share on but may not convert. The token does not
/// matter, as apps convert with one scoped to the document.
#[tokio::test]
async fn crdt_convert_links_need_share_rights() {
	const LEADER: &str = "m-leader@club.test";
	const MEMBER: &str = "m-contributor@club.test";
	const NONCE: &str = "zqm-nonce-rights";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let links = async |file: &str| -> Vec<(String, char)> {
		let links = fx.app.meta_adapter.list_share_entries(club, 'F', file, None, None).await;
		let links = links.unwrap().into_iter().filter(|l| l.subject_type == 'F');
		links.map(|l| (l.subject_id.to_string(), l.permission)).collect()
	};
	let (leaders, _) = new_doc(fx, LEADER, club, "zqm-rights-a", "zqm-epoch-ra").await;
	let (own, _) = new_doc(fx, MEMBER, club, "zqm-rights-b", "zqm-epoch-rb").await;
	let (_, third) = new_doc(fx, LEADER, club, "zqm-rights-c", "zqm-epoch-rc").await;
	let (original, _) = swap(fx, addr, LEADER, &third, ("converted", 2, "zqm-epoch-rc2")).await;
	let member = crate::id_tag_of(fx, MEMBER);
	crate::share_to(fx, club, crate::CLUB, original.clone(), member, 'A').await;
	let (entry, doc) = new_doc(fx, MEMBER, club, "zqm-rights", "zqm-epoch-rd").await;
	let mut leaders_link = String::new();
	for file in [&own, &original, &leaders] {
		let v = serde_json::json!({
			"subjectType": "file", "subjectId": entry, "permission": "write",
		});
		let uri = format!("/api/files/{file}/shares");
		let (st, r) = crate::send_as(fx, LEADER, Method::POST, uri, v).await;
		assert!(st.is_success(), "link {file}: {st} {r}");
		leaders_link = find_str(&r, "id").expect("share id");
	}

	let query = format!("mode=write&epoch=new&convert={NONCE}&force=1");
	let holder = crdt_open(fx, addr, MEMBER, &doc, &query).await.expect("lock");
	let token = mint(fx, MEMBER, &entry, 'W').await;
	let update = crdt_doc("converted", 2, Some("zqm-epoch-rd2"));
	let uri = format!("/api/files/{doc}/convert?mode=write&convert={NONCE}");
	let host = &fx.subject(MEMBER).host;
	let (st, r) = post_bytes(fx, host, &uri, Some(&token), &update).await;
	assert_eq!(st, StatusCode::OK, "convert: {r}");
	drop(holder);
	let kept = r["data"]["id"].as_str().expect("id").to_owned();

	let linked = links(&own).await;
	assert!(linked.contains(&(kept, 'R')), "the converter's own file: {linked:?}");
	assert_eq!(linked.len(), 2, "the converter's own file: {linked:?}");
	assert_eq!(links(&original).await, [(entry.clone(), 'W')], "an original they may not convert");
	assert_eq!(links(&leaders).await, [(entry, 'W')], "the leader's file");
	let uri = format!("/api/files/{leaders}/shares/{leaders_link}");
	let null = serde_json::Value::Null;
	let (st, r) = crate::send_as(fx, LEADER, Method::DELETE, uri, null).await;
	assert!(st.is_success(), "revoke: {st} {r}");
	assert_eq!(links(&leaders).await, [], "after the revocation");
	docs_closed(fx).await;
}

/// Two conversions leave two originals, and both can be restored, the oldest first. What a
/// writer does to `m.schema` does not matter, and `m.epoch` cannot be changed at all.
#[tokio::test]
async fn crdt_convert_twice() {
	use yrs::sync::{Message as YMessage, SyncMessage};
	use yrs::updates::encoder::Encode;
	use yrs::{Doc, Map, Transact};
	const OWNER: &str = "owner@alice";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let text = async |id: &str| {
		let (text, schema, _) = stored_doc(fx, id).await;
		(text, schema)
	};
	let (entry, doc) = new_doc(fx, OWNER, alice, "v1", "zqm-epoch-t1").await;
	let (first, first_id) = swap(fx, addr, OWNER, &doc, ("v2", 2, "zqm-epoch-t2")).await;
	let (second, _) = swap(fx, addr, OWNER, &doc, ("v3", 3, "zqm-epoch-t3")).await;

	let (st, b) = restore_as(fx, OWNER, &first).await;
	assert_eq!(st, StatusCode::OK, "restore v1: {b}");
	assert_eq!(text(&doc).await, ("v1".into(), 1));
	assert_eq!(text(&first_id).await, ("v3".into(), 3), "the trashed copy");
	let (st, b) = restore_as(fx, OWNER, &first).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "restore of the converted copy: {b}");
	let (st, b) = restore_as(fx, OWNER, &second).await;
	assert_eq!(st, StatusCode::OK, "restore v2: {b}");
	assert_eq!(text(&doc).await, ("v2".into(), 2));
	let row = fx.app.meta_adapter.read_file(alice, &entry).await.unwrap().expect("doc");
	assert_eq!(row.doc_schema, Some(2), "the schema comes with the content");

	let (third, _) = swap(fx, addr, OWNER, &doc, ("v3", 3, "zqm-epoch-t4")).await;
	let mut writer = crdt_open(fx, addr, OWNER, &doc, "mode=write&epoch=new").await.expect("open");
	let update = {
		let rows = fx.app.crdt_adapter.get_updates(alice, &doc).await.unwrap();
		let d = cloudillo_core::ydoc::replay_into(Doc::new(), &rows, &doc);
		let m = d.get_or_insert_map("m");
		let mut txn = d.transact_mut();
		m.insert(&mut txn, "schema", 0_i64);
		m.insert(&mut txn, "epoch", "zqm-epoch-forged");
		txn.encode_update_v1()
	};
	let update = YMessage::Sync(SyncMessage::Update(update)).encode_v1();
	writer.send(Message::Binary(update.into())).await.unwrap();
	let want = ("v3".to_owned(), 0, Some("zqm-epoch-t4".to_owned()));
	for _ in 0..50 {
		if stored_doc(fx, &doc).await == want {
			break;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert_eq!(stored_doc(fx, &doc).await, want, "after the writer's update");
	drop(writer);
	let (st, b) = restore_as(fx, OWNER, &third).await;
	assert_eq!(st, StatusCode::OK, "restore after m.schema = 0: {b}");
	assert_eq!(text(&doc).await, ("v2".into(), 2));
	docs_closed(fx).await;
}

/// A restore whose cleanup did not run is not undone by another one, even after two conversions,
/// when the document's epoch is not the one the first original was exchanged for. The first try
/// finishes the cleanup instead.
#[tokio::test]
async fn crdt_convert_repeated_restore() {
	const OWNER: &str = "owner@alice";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let (entry, doc) = new_doc(fx, OWNER, alice, "v1", "zqm-epoch-r1").await;
	let (first, first_id) = swap(fx, addr, OWNER, &doc, ("v2", 2, "zqm-epoch-r2")).await;
	swap(fx, addr, OWNER, &doc, ("v3", 3, "zqm-epoch-r3")).await;

	set_crdt_fault(CrdtFault::Unreadable);
	let (st, b) = restore_as(fx, OWNER, &first).await;
	assert_eq!(set_crdt_fault(CrdtFault::Off), CrdtFault::NoReads, "the fault was not met");
	assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "the interrupted restore: {b}");
	for run in 1..=2 {
		let (st, b) = restore_as(fx, OWNER, &first).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "restore again, {run}: {b}");
		assert_eq!(stored_doc(fx, &doc).await.0, "v1", "{run}: the document");
		assert_eq!(stored_doc(fx, &first_id).await.0, "v3", "{run}: the converted copy");
		let row =
			async |id: &str| fx.app.meta_adapter.read_file(alice, id).await.unwrap().expect("row");
		assert_eq!(row(&entry).await.parent_id, None, "{run}: the document was trashed");
		let copy = row(&first).await;
		assert_eq!(copy.parent_id.as_deref(), Some("__trash__"), "{run}: the copy's place");
		assert_eq!(copy.kept_epoch, None, "{run}: a discarded copy");
		assert_eq!(&*copy.file_name, "v1.converted", "{run}");
		let tags = copy.tags.unwrap_or_default();
		assert!(!tags.iter().any(|t| &**t == "pre-upgrade"), "{run}: still tagged: {tags:?}");
	}
	docs_closed(fx).await;
}

/// A document in the trash is neither locked nor converted, not even by its owner, nor when it
/// gets there under the lock.
#[tokio::test]
async fn crdt_convert_trashed_document() {
	const OWNER: &str = "owner@alice";
	const NONCE: &str = "zqm-nonce-trash";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let (entry, doc) = new_doc(fx, OWNER, alice, "zqm-trash", "zqm-epoch-x1").await;
	let before = sorted_docs(fx, alice).await;
	let lock = format!("mode=write&epoch=new&convert={NONCE}&force=1");
	let holder = crdt_open(fx, addr, OWNER, &doc, &lock).await.expect("lock");
	let null = serde_json::Value::Null;
	let uri = format!("/api/files/{entry}");
	let (st, b) = crate::send_as(fx, OWNER, Method::DELETE, uri, null).await;
	assert!(st.is_success(), "trash: {st} {b}");

	let update = crdt_doc("converted", 2, Some("zqm-epoch-x2"));
	let (st, b) = convert(fx, &doc, NONCE, &update).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "convert under the lock: {b}");
	drop(holder);
	let got = crdt_open(fx, addr, OWNER, &doc, &lock).await.err();
	assert_eq!(got, Some(4403), "locking a trashed document");
	let (st, b) = convert(fx, &doc, NONCE, &update).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "convert without a lock: {b}");
	assert_eq!(sorted_docs(fx, alice).await, before, "a sibling was left");
	assert_eq!(stored_doc(fx, &doc).await.0, "zqm-trash");
	docs_closed(fx).await;
}

/// A document that is moved or trashed while its stored content is read is not converted, and no
/// sibling is left.
#[tokio::test]
async fn crdt_convert_moved_meanwhile() {
	const OWNER: &str = "owner@alice";
	const NONCE: &str = "zqm-nonce-moved";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	for (what, parent, want) in [
		("moved", canon_folder(ALICE), StatusCode::CONFLICT),
		("trashed", "__trash__".into(), StatusCode::NOT_FOUND),
	] {
		let epoch = format!("zqm-epoch-{what}");
		let (entry, doc) = new_doc(fx, OWNER, alice, what, &epoch).await;
		let query = format!("mode=write&epoch=new&convert={NONCE}&force=1");
		let holder = crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock");
		let before = (sorted_docs(fx, alice).await, stored_doc(fx, &doc).await);
		let update = crdt_doc("converted", 2, Some("zqm-epoch-moved2"));
		let length = update.len();
		let (send, pending) = stalled_convert(fx, &doc, NONCE, update, length).await;
		let (reached, release) = gate_crdt_read(&doc);
		send.send(()).unwrap();
		reached.await.expect("the stored content is read");
		// No socket until the gate is open.
		let uri = format!("/api/files/{entry}");
		let (method, v) = if want == StatusCode::NOT_FOUND {
			(Method::DELETE, serde_json::Value::Null)
		} else {
			(Method::PATCH, serde_json::json!({ "parentId": parent }))
		};
		let (st, b) = crate::send_as(fx, OWNER, method, uri, v).await;
		assert!(st.is_success(), "{what}: {st} {b}");
		let row = fx.app.meta_adapter.read_file(alice, &entry).await.unwrap().expect("doc");
		assert_eq!(row.parent_id.as_deref(), Some(&*parent), "{what}");
		drop(release);
		let (st, b) = pending.await.unwrap();
		assert_eq!(st, want, "{what}: {b}");
		drop(holder);
		let after = (sorted_docs(fx, alice).await, stored_doc(fx, &doc).await);
		assert_eq!(after, before, "{what}: the stored contents");
		assert_eq!(kept_of(fx, &doc).await, [], "{what}: a sibling was left");
	}
	docs_closed(fx).await;
}

/// Restoring needs the right to convert the document too, not only its original: a leader off
/// the roster of the document's closed room is refused, whatever share they hold on it.
#[tokio::test]
async fn crdt_convert_closed_room() {
	const MEMBER: &str = "m-contributor@club.test";
	const LEADER: &str = "m-leader@club.test";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let v = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-room",
		"channel": "@club.test~closed-w",
	});
	let (st, b) = crate::send_as(fx, MEMBER, Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "create: {st} {b}");
	let entry = find_str(&b, "id").expect("id");
	let doc = seed_doc_of(fx, club, &entry, "zqm-room", 1, Some("zqm-epoch-q1")).await;
	let (kept_entry, kept) = swap(fx, addr, MEMBER, &doc, ("converted", 2, "zqm-epoch-q2")).await;
	meta.move_entry_subtree(club, &kept_entry, None, None).await.unwrap();

	let state = async || {
		let row = meta.read_file(club, &kept_entry).await.unwrap().expect("kept");
		let row = (row.file_name, row.parent_id, row.channel, row.kept_for, row.kept_epoch);
		(row, stored_doc_of(fx, club, &doc).await, stored_doc_of(fx, club, &kept).await)
	};
	let before = state().await;
	assert_eq!(before.0.2, None, "the original is in the main drive");
	for share in [None, Some('R'), Some('W')] {
		if let Some(perm) = share {
			let leader = crate::id_tag_of(fx, LEADER);
			crate::share_to(fx, club, crate::CLUB, entry.clone(), leader, perm).await;
		}
		let (st, b) = restore_as(fx, LEADER, &kept_entry).await;
		assert!(matches!(st.as_u16(), 403 | 404), "the leader with {share:?}: {st} {b}");
		assert_eq!(state().await, before, "with {share:?}: a refused restore");
	}
	let (st, b) = restore_as(fx, MEMBER, &kept_entry).await;
	assert_eq!(st, StatusCode::OK, "the owner: {b}");
	docs_closed(fx).await;
}

/// Nobody converts or restores a mirrored row, its placer included: its content lives upstream.
#[tokio::test]
async fn crdt_convert_mirrored_row() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	for (tn, placer, id) in [
		(fx.tenants.alice.tn_id, "owner@alice", "zqm-swap-ref-a"),
		(fx.tenants.club.tn_id, "m-contributor@club.test", "zqm-swap-ref-c"),
		(fx.tenants.club.tn_id, "m-leader@club.test", "zqm-swap-ref-l"),
	] {
		let entry = crate::seed_reference(fx, tn, id, "CRDT", placer).await;
		let query = "mode=write&epoch=new&convert=zqm-nonce-m";
		let got = crdt_open(fx, addr, placer, &entry, query).await.err();
		assert!(matches!(got, Some(4403 | 4404)), "{placer} locks: {got:?}");
		let update = crdt_doc("converted", 2, Some("zqm-epoch-m2"));
		let (st, b) = convert_as(fx, placer, &entry, "zqm-nonce-m", &update).await;
		assert!(matches!(st.as_u16(), 403 | 404), "{placer} converts: {st} {b}");
		let (st, b) = restore_as(fx, placer, &entry).await;
		assert!(matches!(st.as_u16(), 403 | 404), "{placer} restores: {st} {b}");
	}
	docs_closed(fx).await;
}

/// A conversion by swap and its reversal, with a second writer in the document: the lock and
/// its refusals, the exchanged contents, the epoch fence, the read-only original, `outdated`
/// and the schema counts.
///
/// The 25 s limit on waiting for other connections and the 120 s limit on the lock are too long
/// for here: unit tests in `cloudillo-crdt` cover them. `crdt_convert_exchange_failures` covers the
/// failures of the exchange itself.
#[tokio::test]
async fn crdt_convert_and_restore() {
	use yrs::sync::{Message as YMessage, SyncMessage};
	use yrs::updates::encoder::Encode;
	const CT: &str = "zqm/docswap";
	const OLD: &str = "zqm-epoch-old";
	const NEW: &str = "zqm-epoch-new";
	const NONCE: &str = "zqm-nonce-1";
	const OWNER: &str = "owner@alice";
	const WRITER: &str = "g-write@alice.test";

	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let null = serde_json::Value::Null;
	let wait = Duration::from_secs(5);
	let send = |m, uri: String, v| crate::send_as(fx, OWNER, m, uri, v);

	let format = serde_json::json!({
		"publisherIdTag": "zqm.test", "appName": "zqm", "formatVersion": 1_000_000,
		"storeType": "CRDT", "docSchema": 2, "minDocSchema": 1,
	});
	let format_uri = "/api/doc-formats/zqm%2Fdocswap";
	let (st, b) = send(Method::PUT, format_uri.into(), format).await;
	assert!(st.is_success(), "PUT format: {st} {b}");
	let v = serde_json::json!({ "fileType": "CRDT", "contentType": CT, "fileName": "zqm-swap" });
	let (st, b) = send(Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "create: {st} {b}");
	let entry = find_str(&b, "id").expect("id");
	let doc = seed_doc(fx, &entry, "original", 1, Some(OLD)).await;
	let who = crate::id_tag_of(fx, WRITER);
	crate::share_to(fx, alice, ALICE, entry.clone(), who, 'W').await;

	let outdated = async || {
		let uri = "/api/files?outdated=true&limit=100".to_owned();
		let (st, b) = send(Method::GET, uri, null.clone()).await;
		assert!(st.is_success(), "outdated: {st} {b}");
		let rows = b["data"].as_array().expect("rows").iter();
		rows.map(|r| r["id"].as_str().expect("id").to_owned()).collect::<Vec<_>>()
	};
	let counts = async || {
		let rows = meta.count_doc_schemas(alice).await.unwrap().into_iter();
		rows.filter(|r| &*r.0 == CT).map(|r| (r.1, r.2)).collect::<Vec<_>>()
	};
	assert!(outdated().await.contains(&entry), "outdated before");
	assert_eq!(counts().await, [(Some(1), 1)], "counts before");

	// The lock. A refused attempt leaves the writer connected; `force` closes them.
	let old = format!("epoch={OLD}");
	let lock = format!("mode=write&{old}&convert={NONCE}");
	let mut writer = crdt_open(fx, addr, WRITER, &doc, &old).await.expect("writer");
	let got = crdt_open(fx, addr, OWNER, &doc, &lock).await.err();
	assert_eq!(got, Some(4423), "a lock with somebody else connected");
	assert!(
		cloudillo_crdt::holds_lock(alice, &doc, NONCE).await.is_none(),
		"a refused lock is held"
	);
	let forced = format!("{lock}&force=1");
	let mut holder = crdt_open(fx, addr, OWNER, &doc, &forced).await.expect("forced lock");
	assert_eq!(close_code(&mut writer, wait).await, Some(4503), "the writer, forced out");
	assert!(cloudillo_crdt::holds_lock(alice, &doc, NONCE).await.is_some(), "the lock is not held");
	let got = crdt_open(fx, addr, WRITER, &doc, &old).await.err();
	assert_eq!(got, Some(4503), "a connection while locked");
	// The lock comes before the epoch: clients stop on 4410, but retry on 4503.
	let got = crdt_open(fx, addr, WRITER, &doc, "epoch=none").await.err();
	assert_eq!(got, Some(4503), "a connection with another epoch while locked");
	let other = format!("mode=write&{old}&convert=zqm-nonce-2&force=1");
	let got = crdt_open(fx, addr, OWNER, &doc, &other).await.err();
	assert_eq!(got, Some(4424), "a second conversion");

	// No write gets in: 503 over HTTP; the holder's own socket is read-only. The stored
	// content is checked after the convert.
	let write = YMessage::Sync(SyncMessage::Update(crdt_doc("late", 1, Some(OLD)))).encode_v1();
	let uri = format!("/api/files/{doc}/crdt-update?{old}");
	let token = bearer(fx.subject(OWNER));
	let (st, b) = post_bytes(fx, ALICE, &uri, token, &write).await;
	assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "crdt-update while locked: {b}");
	let uri = format!("/api/files/{doc}/crdt-update?epoch=none");
	let (st, b) = post_bytes(fx, ALICE, &uri, token, &write).await;
	assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "with another epoch while locked: {b}");
	holder.send(Message::Binary(write.clone().into())).await.unwrap();
	// Were it not read-only, the lock would refuse the write and close it.
	assert!(alive(&mut holder).await, "the holder's write closed its connection");

	// The convert request.
	let update = crdt_doc("converted", 2, Some(NEW));
	let (st, b) = convert(fx, &doc, "zqm-nonce-2", &update).await;
	assert_eq!(st, StatusCode::CONFLICT, "convert with another nonce: {b}");
	assert_eq!(b["error"]["code"], "E-CRDT-NOTLOCKED", "{b}");
	let (st, b) = convert(fx, &doc, NONCE, &crdt_doc("converted", 2, None)).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "convert without an epoch: {b}");
	let (st, b) = convert(fx, &doc, NONCE, &crdt_doc("converted", 1, Some(NEW))).await;
	assert_eq!(st, StatusCode::CONFLICT, "convert to the same schema: {b}");
	assert_eq!(b["error"]["code"], "E-CRDT-CONVERTED", "{b}");
	let (st, b) = convert(fx, &doc, NONCE, &update).await;
	assert_eq!(st, StatusCode::OK, "convert: {b}");
	drop(holder);
	let kept_entry = b["data"]["id"].as_str().expect("id").to_owned();
	let kept = b["data"]["contentId"].as_str().expect("contentId").to_owned();
	assert_eq!(b["data"]["keptFor"], *doc, "{b}");
	assert_eq!(b["data"]["fileName"], "zqm-swap.original", "{b}");
	assert_eq!(b["data"]["tags"], serde_json::json!(["pre-upgrade"]), "{b}");
	let converted = ("converted".to_owned(), 2, Some(NEW.to_owned()));
	assert_eq!(stored_doc(fx, &doc).await, converted, "the document");
	assert_eq!(stored_doc(fx, &kept).await, ("original".into(), 1, Some(OLD.into())), "the kept");
	let rows = outdated().await;
	assert!(!rows.contains(&entry) && !rows.contains(&kept_entry), "outdated after: {rows:?}");
	assert_eq!(counts().await, [(Some(2), 1)], "the kept original is counted");

	// Only a client with no state, or with the converted one, gets in.
	let new = format!("epoch={NEW}");
	for (query, want) in [
		("epoch=none", Some(4410)),
		("mode=write", Some(4410)),
		(old.as_str(), Some(4410)),
		("epoch=new", None),
		(new.as_str(), None),
	] {
		let got = crdt_open(fx, addr, OWNER, &doc, query).await.err();
		assert_eq!(got, want, "?{query} after the convert");
	}

	// Nor over HTTP, with the converted document open.
	let open = crdt_open(fx, addr, OWNER, &doc, &new).await.expect("open");
	let post = async |query: &str, body: &[u8]| {
		let uri = format!("/api/files/{doc}/crdt-update{query}");
		post_bytes(fx, ALICE, &uri, token, body).await
	};
	for query in [format!("?{old}"), "?epoch=none".into(), String::new()] {
		let (st, b) = post(&query, &write).await;
		assert_eq!(st, StatusCode::CONFLICT, "crdt-update{query} after the convert: {b}");
		assert_eq!(b["error"]["code"], "E-CRDT-REPLACED", "{b}");
		assert_eq!(stored_doc(fx, &doc).await, converted, "crdt-update{query}");
	}
	let same = YMessage::Sync(SyncMessage::Update(update.clone())).encode_v1();
	let (st, b) = post(&format!("?{new}"), &same).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "crdt-update with the new epoch: {b}");
	assert_eq!(stored_doc(fx, &doc).await, converted, "a no-op crdt-update");
	drop(open);

	// The kept original opens read-only and takes no write.
	assert_eq!(crdt_open(fx, addr, OWNER, &kept, &old).await.err(), None, "reading the kept");
	let got = crdt_open(fx, addr, OWNER, &kept, &format!("mode=write&{old}")).await.err();
	assert_eq!(got, Some(4403), "writing the kept original");
	let uri = format!("/api/files/{kept}/crdt-update?{old}");
	let (st, b) = send(Method::POST, uri, null.clone()).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "crdt-update of the kept original: {b}");

	// Nor through its comment database, whose id shares the CRDT store's key with it.
	let meta_id = format!("{kept}~meta");
	cloudillo::websocket::ensure_meta_file(&fx.app, alice, &meta_id, &kept)
		.await
		.unwrap_or_else(|_| panic!("ensure {meta_id}"));
	let row = meta.read_file(alice, &meta_id).await.unwrap().expect("meta row");
	let meta_entry = row.entry_id.to_string();
	for id in [&meta_id, &meta_entry] {
		for query in ["mode=write&epoch=new", "epoch=new"] {
			let got = crdt_open(fx, addr, OWNER, id, query).await.err();
			assert_eq!(got, Some(4409), "{id}?{query}: a meta database as CRDT");
		}
	}
	assert_eq!(stored_doc(fx, &kept).await, ("original".into(), 1, Some(OLD.into())), "the kept");

	// A duplicate of it is an ordinary document.
	let uri = format!("/api/files/{kept_entry}/duplicate");
	let (st, b) = send(Method::POST, uri, serde_json::json!({})).await;
	assert_eq!(st, StatusCode::CREATED, "duplicate of the kept original: {b}");
	let copy = find_str(&b, "id").expect("id");
	let row = meta.read_file(alice, &copy).await.unwrap().expect("duplicate");
	assert_eq!((row.kept_for, row.kept_epoch), (None, None));
	let tags = row.tags.unwrap_or_default();
	assert!(!tags.iter().any(|t| &**t == "pre-upgrade"), "{tags:?}");
	let copy_id = row.file_id.expect("content id");
	let got = crdt_open(fx, addr, OWNER, &copy_id, "mode=write&epoch=new").await.err();
	assert_eq!(got, None, "writing the duplicate");
	let (st, b) = send(Method::DELETE, format!("/api/files/{copy}"), null.clone()).await;
	assert!(st.is_success(), "trash the duplicate: {st} {b}");

	// While somebody converts the document again, its comment database is no way around the lock,
	// and a restore is refused, forced or not.
	let meta_id = format!("{doc}~meta");
	cloudillo::websocket::ensure_meta_file(&fx.app, alice, &meta_id, &doc)
		.await
		.unwrap_or_else(|_| panic!("ensure {meta_id}"));
	let relock = "zqm-nonce-3";
	let query = format!("mode=write&{new}&convert={relock}");
	let holder = crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock again");
	let got = crdt_open(fx, addr, OWNER, &meta_id, "mode=write&epoch=new").await.err();
	assert_eq!(got, Some(4409), "the meta database of a locked document as CRDT");
	for body in [serde_json::json!({}), serde_json::json!({ "force": true })] {
		let uri = format!("/api/files/{kept_entry}/restore-original");
		let (st, b) = send(Method::POST, uri, body.clone()).await;
		assert_eq!(st, StatusCode::CONFLICT, "restore {body} while locked: {b}");
		assert_eq!(b["error"]["code"], "E-CRDT-CONVERTING", "restore {body}: {b}");
	}
	assert!(cloudillo_crdt::holds_lock(alice, &doc, relock).await.is_some(), "the lock was lost");
	assert_eq!(stored_doc(fx, &doc).await, converted, "the locked document");
	drop(holder);
	lock_released(alice, &doc, relock).await;

	// Restore, with the writer back in the document: refused, then forced.
	let mut writer = crdt_open(fx, addr, WRITER, &doc, &new).await.expect("writer");
	let uri = format!("/api/files/{kept_entry}/restore-original");
	let (st, b) = send(Method::POST, uri.clone(), serde_json::json!({})).await;
	assert_eq!(st, StatusCode::CONFLICT, "restore of a document in use: {b}");
	assert_eq!(b["error"]["code"], "E-CRDT-INUSE", "{b}");
	let (st, b) = send(Method::POST, uri, serde_json::json!({ "force": true })).await;
	assert_eq!(st, StatusCode::OK, "restore: {b}");
	assert_eq!(b["data"]["id"], *entry, "restore answers with the document: {b}");
	assert_eq!(close_code(&mut writer, wait).await, Some(4503), "the writer, forced out");

	let (text, schema, epoch) = stored_doc(fx, &doc).await;
	assert_eq!((text.as_str(), schema), ("original", 1), "the restored document");
	let epoch = epoch.expect("a restored document has an epoch");
	assert!(epoch != OLD && epoch != NEW, "the restored epoch is not fresh: {epoch}");
	assert_eq!(stored_doc(fx, &kept).await, converted, "the trashed copy");
	let trashed = meta.read_file(alice, &kept_entry).await.unwrap().expect("trashed copy");
	assert_eq!(&*trashed.file_name, "zqm-swap.converted");
	assert_eq!((trashed.kept_for.as_deref(), trashed.kept_epoch), (Some(&*doc), None));
	assert_eq!(trashed.parent_id.as_deref(), Some("__trash__"));
	let fresh = format!("epoch={epoch}");
	for (query, want) in
		[(new.as_str(), Some(4410)), (old.as_str(), Some(4410)), (fresh.as_str(), None)]
	{
		let got = crdt_open(fx, addr, OWNER, &doc, query).await.err();
		assert_eq!(got, want, "?{query} after the restore");
	}
	assert!(outdated().await.contains(&entry), "a restored document is outdated again");
	assert_eq!(counts().await, [(Some(1), 1)], "counts after the restore");
	// An index run agrees. One that overlaps the exchange cannot be staged deterministically; the
	// permit both sides hold covers it.
	cloudillo_search::indexer::index_document(&fx.app, alice, &doc).await.unwrap();
	assert_eq!(counts().await, [(Some(1), 1)], "counts after an index run");

	let (st, b) = send(Method::DELETE, format_uri.into(), null.clone()).await;
	assert!(st.is_success(), "DELETE format: {st} {b}");
	docs_closed(fx).await;
}

/// A convert whose lock was lost and taken again is refused; a kept file that holds the converted
/// copy (a crash before the exchange) is not restored, whatever the schemas.
#[tokio::test]
async fn crdt_convert_edge_cases() {
	const OWNER: &str = "owner@alice";
	const LOST: &str = "zqm-nonce-lost";
	const COPY: &str = "zqm-epoch-copy";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let original = |text: &str| (text.to_owned(), 1, None);
	let mk = async |name: &str, schema: i64| {
		let entry = crate::owner_creates(fx, "CRDT", name, None).await;
		let content = seed_doc(fx, &entry, name, schema, None).await;
		(entry, content)
	};
	// These documents have no epoch, so `none` is let in.
	let lock = async |doc: &str, nonce: &str| {
		let query = format!("mode=write&epoch=none&convert={nonce}");
		crdt_open(fx, addr, OWNER, doc, &query).await.expect("lock")
	};
	// The holder's socket drops during the upload, and it locks again with the same nonce: others
	// may have edited meanwhile, so the pending request must not install its content.
	// A restore locks for itself, so it cannot lose its lock from here; `cloudillo-crdt` tests the
	// refusal of the exchange they share.
	let update = crdt_doc("converted", 2, Some("zqm-epoch-new"));
	let (_, slow) = mk("zqm-swap-c", 1).await;
	let docs_before = sorted_docs(fx, alice).await;
	let first = lock(&slow, LOST).await;
	let old_id = cloudillo_crdt::holds_lock(alice, &slow, LOST).await.expect("held");
	let (go, pending) = stalled_convert(fx, &slow, LOST, update.clone(), update.len()).await;
	drop(first);
	lock_released(alice, &slow, LOST).await;
	let again = lock(&slow, LOST).await;
	let new_id = cloudillo_crdt::holds_lock(alice, &slow, LOST).await.expect("held again");
	assert_ne!(new_id, old_id);
	go.send(()).expect("the request waits");
	let (st, resp) = pending.await.unwrap();
	assert_eq!(st, StatusCode::CONFLICT, "convert under a lost lock: {resp}");
	assert_eq!(resp["error"]["code"], "E-CRDT-NOTLOCKED", "{resp}");
	assert_eq!(stored_doc(fx, &slow).await, original("zqm-swap-c"), "convert under a lost lock");
	assert_eq!(kept_of(fx, &slow).await, [], "a sibling was left");
	assert_eq!(sorted_docs(fx, alice).await, docs_before, "a sibling's content was left");
	assert_eq!(cloudillo_crdt::holds_lock(alice, &slow, LOST).await, Some(new_id));
	drop(again);

	// The kept file holds the content with the very epoch it was to be exchanged for. The schemas
	// alone would pass for an original's. Restoring it only finishes the cleanup.
	let (doc_entry, doc) = mk("zqm-swap-doc", 2).await;
	let kept_file = CreateFile {
		file_id: Some("zqm-swap-kept".into()),
		content_type: "cloudillo/quillo".into(),
		file_name: "zqm-swap-kept".into(),
		file_tp: Some("CRDT".into()),
		status: Some(FileStatus::Active),
		kept_for: Some(doc.as_str().into()),
		..Default::default()
	};
	let kept_entry = meta.create_file(alice, kept_file).await.unwrap().entry_id.to_string();
	let kept = seed_doc(fx, &kept_entry, "zqm-swap-kept", 1, Some(COPY)).await;
	meta.update_file_kept_epoch(alice, &kept_entry, Some(COPY)).await.unwrap();
	let state = async || {
		let mut files = Vec::new();
		for entry in [&doc_entry, &kept_entry] {
			let f = meta.read_file(alice, entry).await.unwrap().expect("file");
			files.push((f.file_name, f.parent_id, f.kept_for, f.doc_schema));
		}
		(files, stored_doc(fx, &doc).await, stored_doc(fx, &kept).await)
	};
	let before = state().await;
	let uri = format!("/api/files/{kept_entry}/restore-original");
	let (st, resp) = crate::send_as(fx, OWNER, Method::POST, uri, serde_json::json!({})).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "restore of a converted copy: {resp}");
	let (mut files, doc_after, kept_after) = state().await;
	assert_eq!((doc_after, kept_after), (before.1, before.2), "the stored contents");
	assert_eq!(files[0], before.0[0], "the document's row");
	let (name, parent, ..) = files.remove(1);
	assert_eq!(&*name, "zqm-swap-kept.converted");
	assert_eq!(parent.as_deref(), Some("__trash__"), "the converted copy's place");
	docs_closed(fx).await;
}

/// The owner's convert request for `doc`, once the server reads its body: it then holds its
/// slots. The body, `data` announced as `length` bytes, arrives when the sender is used or
/// dropped.
async fn stalled_convert(
	fx: &Fixture,
	doc: &str,
	nonce: &str,
	data: Vec<u8>,
	length: usize,
) -> (futures::channel::oneshot::Sender<()>, tokio::task::JoinHandle<(StatusCode, serde_json::Value)>)
{
	let (polled_tx, polled) = futures::channel::oneshot::channel::<()>();
	let (end, ended) = futures::channel::oneshot::channel::<()>();
	let body = Body::from_stream(futures::stream::once(async move {
		let _ = polled_tx.send(());
		let _ = ended.await;
		Ok::<_, std::io::Error>(data)
	}));
	let uri = format!("/api/files/{doc}/convert?mode=write&convert={nonce}");
	let mut r = req(ALICE, Method::POST, &uri, bearer(fx.subject("owner@alice")), body);
	r.headers_mut().insert(header::CONTENT_LENGTH, length.into());
	let api = fx.api.clone();
	let pending = tokio::spawn(async move { call(&api, r).await });
	polled.await.expect("the body is read");
	(end, pending)
}

/// One convert per document and four per person at a time; more get 429 until one ends.
// That an upload ends after `CONVERT_MAX` is not tested: it would take 2 minutes.
#[tokio::test]
async fn crdt_convert_slots() {
	const OWNER: &str = "owner@alice";
	const NONCE: &str = "zqm-nonce-slot";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let mut docs = Vec::new();
	let mut holders = Vec::new();
	for i in 0..5 {
		let epoch = format!("zqm-epoch-s{i}");
		let (_, doc) = new_doc(fx, OWNER, alice, &format!("zqm-slot-{i}"), &epoch).await;
		let query = format!("mode=write&epoch=new&convert={NONCE}");
		holders.push(crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock"));
		docs.push(doc);
	}
	let update = crdt_doc("converted", 2, Some("zqm-epoch-slot"));

	// Announced as 100 bytes, delivered empty: a 400 once it ends.
	let stall = |doc| stalled_convert(fx, doc, NONCE, Vec::new(), 100);
	let mut stalled = vec![stall(&docs[0]).await];
	let (st, b) = convert(fx, &docs[0], NONCE, &update).await;
	assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "a second convert of a document: {b}");
	for doc in &docs[1..4] {
		stalled.push(stall(doc).await);
	}
	let (st, b) = convert(fx, &docs[4], NONCE, &update).await;
	assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "a fifth convert by one person: {b}");
	for (i, doc) in docs.iter().enumerate() {
		assert_eq!(stored_doc(fx, doc).await.0, format!("zqm-slot-{i}"), "a refused convert");
	}

	for (end, pending) in stalled {
		drop(end);
		let (st, b) = pending.await.unwrap();
		assert_eq!(st, StatusCode::BAD_REQUEST, "a stalled convert: {b}");
	}
	for doc in [&docs[4], &docs[0]] {
		let (st, b) = convert(fx, doc, NONCE, &update).await;
		assert_eq!(st, StatusCode::OK, "once the others ended: {b}");
	}
	drop(holders);
	docs_closed(fx).await;
}

/// A missing or malformed nonce locks and converts nothing.
#[tokio::test]
async fn crdt_convert_nonces() {
	const OWNER: &str = "owner@alice";
	const NONCE: &str = "zqm-nonce-good";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let (_, doc) = new_doc(fx, OWNER, alice, "zqm-nonce", "zqm-epoch-n1").await;
	let before = stored_doc(fx, &doc).await;

	let got = crdt_open(fx, addr, OWNER, &doc, "mode=write&epoch=new&convert=short")
		.await
		.err();
	assert_eq!(got, Some(4400), "locking with an invalid nonce");

	// With the document locked, so only the nonce is wrong.
	let query = format!("mode=write&epoch=new&convert={NONCE}&force=1");
	let holder = crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock");
	let update = crdt_doc("hostile", 2, Some("zqm-epoch-n2"));
	for query in ["mode=write", "mode=write&convert=short"] {
		let uri = format!("/api/files/{doc}/convert?{query}");
		let (st, b) = post_bytes(fx, ALICE, &uri, bearer(fx.subject(OWNER)), &update).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "convert?{query}: {b}");
	}
	assert_eq!(stored_doc(fx, &doc).await, before, "a refused convert");
	assert_eq!(kept_of(fx, &doc).await, [], "a sibling was left");
	drop(holder);
	docs_closed(fx).await;
}

/// A convert under changes that could not be stored: 503 while they still cannot, and nothing
/// happens; afterwards the same lock converts, and the original has them.
#[tokio::test]
async fn crdt_convert_unstored_edit() {
	use yrs::sync::{Message as YMessage, SyncMessage};
	use yrs::updates::encoder::Encode;
	const OWNER: &str = "owner@alice";
	const NONCE: &str = "zqm-nonce-unst";
	const OLD: &str = "zqm-epoch-u1";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let (_, doc) = new_doc(fx, OWNER, fx.tenants.alice.tn_id, "zqm-unst", OLD).await;
	let before = stored_doc(fx, &doc).await;
	let mut writer = crdt_open(fx, addr, OWNER, &doc, "mode=write&epoch=new").await.expect("open");

	fail_crdt_stores(Some(&doc));
	let edit = YMessage::Sync(SyncMessage::Update(crdt_doc("EDIT", 1, Some(OLD)))).encode_v1();
	writer.send(Message::Binary(edit.into())).await.unwrap();
	let code = close_code(&mut writer, Duration::from_secs(5)).await;
	assert!(code.is_some(), "an edit that was not stored");
	let query = format!("mode=write&epoch=new&convert={NONCE}&force=1");
	let holder = crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock");
	let docs_before = sorted_docs(fx, fx.tenants.alice.tn_id).await;
	let update = crdt_doc("converted", 2, Some("zqm-epoch-u2"));
	let (st, b) = convert(fx, &doc, NONCE, &update).await;
	fail_crdt_stores(None);
	assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "convert under an unstored edit: {b}");
	assert_eq!(kept_of(fx, &doc).await, [], "a sibling was left");
	let docs = sorted_docs(fx, fx.tenants.alice.tn_id).await;
	assert_eq!(docs, docs_before, "a sibling's content was left");
	assert_eq!(stored_doc(fx, &doc).await, before, "a refused convert");

	let (st, b) = convert(fx, &doc, NONCE, &update).await;
	assert_eq!(st, StatusCode::OK, "convert once stores work: {b}");
	drop(holder);
	assert_eq!(stored_doc(fx, &doc).await.0, "converted");
	let kept = b["data"]["contentId"].as_str().expect("contentId");
	let (text, ..) = stored_doc(fx, kept).await;
	assert!(text.contains("EDIT") && text.contains("zqm-unst"), "the original: {text}");
	docs_closed(fx).await;
}

/// The GC deletes the content of a purged original, and only that; an app store keeps its content.
/// On the disposable `trash` tenant, as other tests need the tombstones of the others.
#[tokio::test]
async fn crdt_convert_purged_original_is_reaped() {
	const OWNER: &str = "owner@trash";
	const STORE: &str = "s~zqm-gc-store";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let trash = fx.tenants.trash.tn_id;
	let meta = &fx.app.meta_adapter;
	let (_, doc) = new_doc(fx, OWNER, trash, "zqm-gc", "zqm-epoch-g1").await;
	let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, "zqm-epoch-g2")).await;
	let store = CreateFile {
		file_id: Some(STORE.into()),
		file_name: STORE.into(),
		file_tp: Some("CRDT".into()),
		status: Some(FileStatus::Active),
		..Default::default()
	};
	let store = meta.create_file(trash, store).await.unwrap().entry_id;
	seed_doc_of(fx, trash, &store, "store", 1, None).await;
	docs_closed(fx).await;

	for q in ["", "?permanent=true"] {
		let uri = format!("/api/files/{kept_entry}{q}");
		let null = serde_json::Value::Null;
		let (st, b) = crate::send_as(fx, OWNER, Method::DELETE, uri, null).await;
		assert!(st.is_success(), "delete{q}: {st} {b}");
	}
	meta.delete_file(trash, &store).await.unwrap();
	assert_eq!(stored_doc_of(fx, trash, &kept).await.0, "zqm-gc", "before the GC");
	meta.purge_tombstones(trash).await.unwrap();
	let later = cloudillo::types::Timestamp::from_now(60);
	let reaped = cloudillo::file::gc::reap_orphans(&fx.app, trash, later).await.unwrap();
	assert!(reaped >= 2, "reaped: {reaped}");

	let rows = async |id: &str| fx.app.crdt_adapter.get_updates(trash, id).await.unwrap().len();
	assert_eq!(rows(&kept).await, 0, "the purged original's content");
	assert_ne!(rows(STORE).await, 0, "the app store's content");
	let converted = ("converted".to_owned(), 2, Some("zqm-epoch-g2".to_owned()));
	assert_eq!(stored_doc_of(fx, trash, &doc).await, converted, "the document");
}

/// The exchange fails before or after its commit, or nothing can be read afterwards: what is
/// stored decides the answer, and the original is never lost.
#[tokio::test]
async fn crdt_convert_exchange_failures() {
	const OWNER: &str = "owner@alice";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let row = async |entry: &str| {
		let f = meta.read_file(alice, entry).await.unwrap().expect("file");
		(f.file_name, f.parent_id, f.kept_for, f.kept_epoch, f.doc_schema)
	};

	for (fault, met, want) in [
		(CrdtFault::Before, CrdtFault::Off, StatusCode::SERVICE_UNAVAILABLE),
		(CrdtFault::After, CrdtFault::Off, StatusCode::OK),
		(CrdtFault::Unreadable, CrdtFault::NoReads, StatusCode::INTERNAL_SERVER_ERROR),
	] {
		let name = format!("zqm-fail-{fault:?}");
		let (old, new) = (format!("zqm-old-{fault:?}"), format!("zqm-new-{fault:?}"));
		let original = (name.clone(), 1, Some(old.clone()));
		let converted = ("converted".to_owned(), 2, Some(new.clone()));

		// Convert.
		let (entry, doc) = new_doc(fx, OWNER, alice, &name, &old).await;
		let nonce = format!("nonce-{new}");
		let query = format!("mode=write&epoch=new&convert={nonce}");
		let holder = crdt_open(fx, addr, OWNER, &doc, &query).await.expect("lock");
		let (row_before, docs_before) = (row(&entry).await, sorted_docs(fx, alice).await);
		set_crdt_fault(fault);
		let (st, b) = convert(fx, &doc, &nonce, &crdt_doc("converted", 2, Some(&new))).await;
		assert_eq!(set_crdt_fault(CrdtFault::Off), met, "{fault:?}: the convert met the fault");
		drop(holder);
		assert_eq!(st, want, "{fault:?} convert: {b}");
		let kept = kept_of(fx, &doc).await;
		if fault == CrdtFault::Before {
			assert_eq!(kept, [], "{fault:?}: the sibling's row");
			assert_eq!(
				sorted_docs(fx, alice).await,
				docs_before,
				"{fault:?}: the sibling's content"
			);
			assert_eq!(row(&entry).await, row_before, "{fault:?}: the document's row");
			assert_eq!(stored_doc(fx, &doc).await, original, "{fault:?}: the document");
		} else {
			let [(_, kept)] = kept.as_slice() else { panic!("{fault:?}: kept: {kept:?}") };
			assert_eq!(stored_doc(fx, &doc).await, converted, "{fault:?}: the document");
			assert_eq!(stored_doc(fx, kept).await, original, "{fault:?}: the original");
		}

		// Restore, of a fresh document.
		let (old, new) = (format!("{old}-r"), format!("{new}-r"));
		let name = format!("{name}-r");
		let converted = ("converted".to_owned(), 2, Some(new.clone()));
		let (entry, doc) = new_doc(fx, OWNER, alice, &name, &old).await;
		let (kept_entry, kept) = swap(fx, addr, OWNER, &doc, ("converted", 2, &new)).await;
		let state = async || {
			let rows = (row(&entry).await, row(&kept_entry).await);
			(rows, stored_doc(fx, &doc).await, stored_doc(fx, &kept).await)
		};
		let before = state().await;
		set_crdt_fault(fault);
		let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
		assert_eq!(set_crdt_fault(CrdtFault::Off), met, "{fault:?}: the restore met the fault");
		assert_eq!(st, want, "{fault:?} restore: {b}");
		if fault == CrdtFault::Before {
			assert_eq!(state().await, before, "{fault:?}: a failed restore changed something");
			let (st, b) = restore_as(fx, OWNER, &kept_entry).await;
			assert_eq!(st, StatusCode::OK, "{fault:?}: the retry: {b}");
		}
		let (rows, live, copy) = state().await;
		assert_eq!((live.0, live.1), (name, 1), "{fault:?}: the restored document");
		assert_eq!(copy, converted, "{fault:?}: the converted copy");
		if fault == CrdtFault::Unreadable {
			// The schemas are to be read again; the rest is as it was.
			let mut want = before.0;
			(want.0.4, want.1.4) = (None, None);
			assert_eq!(rows, want, "{fault:?}: the rows after an unknown outcome");
		} else {
			// The schema is lowered before the exchange and written again after it. A crash between
			// the two cannot be simulated here.
			assert_eq!(rows.0.4, Some(1), "{fault:?}: the restored document's schema");
			assert_eq!(rows.1.1.as_deref(), Some("__trash__"), "{fault:?}: the copy's place");
			let (kept_for, kept_epoch) = (rows.1.2.as_deref(), rows.1.3.as_deref());
			assert_eq!((kept_for, kept_epoch), (Some(&*doc), None), "{fault:?}: a discarded copy");
		}
	}
	docs_closed(fx).await;
}

/// A `filesChanged` text frame within `wait`; pings and other frames are skipped.
async fn hint_within<S>(ws: &mut S, wait: Duration) -> bool
where
	S: futures::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
	let deadline = tokio::time::Instant::now() + wait;
	loop {
		match tokio::time::timeout_at(deadline, ws.next()).await {
			Ok(Some(Ok(Message::Text(t)))) if t.contains("filesChanged") => return true,
			Ok(Some(Ok(_))) => {}
			Ok(Some(Err(_)) | None) | Err(_) => return false,
		}
	}
}

/// `/ws/file-changes` hints stay inside the key's scope: a folder-scoped key's socket hears
/// nothing of a folder created at the drive root, but hears one created in its folder. A key
/// deleted via `DELETE /api/auth/current-api-key` cannot open a new socket.
///
/// The open socket's periodic revocation recheck (`KEY_RECHECK`, 5 minutes) is beyond the
/// fixture's patience; the refused reconnect is the reachable negative for it.
#[tokio::test]
async fn ws_file_changes_scope() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let addr = serve(fx).await;
	let alice = fx.tenants.alice.tn_id;
	let folder = fx.app.meta_adapter.read_file(alice, &canon_folder(ALICE)).await.unwrap();
	let folder = folder.unwrap().entry_id;
	let scopes = format!("file:{folder}:R");
	let opts = CreateApiKeyOptions {
		name: Some("zqm-ws-scope"),
		scopes: Some(&scopes),
		..Default::default()
	};
	let key = fx.app.auth_adapter.create_api_key(alice, opts).await.unwrap();
	let key = key.plaintext_key.to_string();

	let mut r = format!("ws://{addr}/ws/file-changes?token={key}")
		.into_client_request()
		.unwrap();
	r.headers_mut().insert(header::HOST, ALICE.parse().unwrap());
	let (mut ws, _) = tokio_tungstenite::connect_async(r).await.unwrap();
	// Let the handler register its slot before anything changes.
	tokio::time::sleep(Duration::from_millis(200)).await;
	let owner = bearer(fx.subject("owner@alice")).map(str::to_owned);
	let mkdir = async |name: &str, parent: Option<&str>| {
		let body = serde_json::json!({ "fileType": "FLDR", "fileName": name, "parentId": parent });
		let req = req(ALICE, Method::POST, "/api/files", owner.as_deref(), body.to_string().into());
		let (st, b) = call(&fx.api, req).await;
		find_str(&b, "id").unwrap_or_else(|| panic!("mkdir {name}: {st} {b}"))
	};

	mkdir("zqm-ws-outside", None).await;
	assert!(!hint_within(&mut ws, Duration::from_millis(700)).await, "hint outside the scope");
	mkdir("zqm-ws-inside", Some(&folder)).await;
	assert!(hint_within(&mut ws, Duration::from_secs(3)).await, "no hint inside the scope");
	// A soft delete moves the entry out of the scope: the hint names the old parent too.
	let trashed = mkdir("zqm-ws-trash", Some(&folder)).await;
	assert!(hint_within(&mut ws, Duration::from_secs(3)).await, "no hint for the new folder");
	let path = format!("/api/files/{trashed}");
	let (st, b) =
		call(&fx.api, req(ALICE, Method::DELETE, &path, owner.as_deref(), Body::empty())).await;
	assert!(st.is_success(), "trash: {st} {b}");
	assert!(
		hint_within(&mut ws, Duration::from_secs(3)).await,
		"no hint when trashed out of scope"
	);
	drop(ws);

	let del = req(ALICE, Method::DELETE, "/api/auth/current-api-key", Some(&key), Body::empty());
	let (st, b) = call(&fx.api, del).await;
	assert!(st.is_success() || st == StatusCode::NO_CONTENT, "delete self key: {st} {b}");
	// Refused at the upgrade: the key no longer authenticates (401), so no socket opens.
	let mut r = format!("ws://{addr}/ws/file-changes?token={key}")
		.into_client_request()
		.unwrap();
	r.headers_mut().insert(header::HOST, ALICE.parse().unwrap());
	let got = tokio_tungstenite::connect_async(r).await;
	assert!(got.is_err(), "a deleted key reopened /ws/file-changes");
}

// vim: ts=4
