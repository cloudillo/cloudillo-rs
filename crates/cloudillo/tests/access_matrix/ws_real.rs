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

use crate::fixture::{ALICE, Fixture, call, find_str, req};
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
	rep.finish();

	// A refused connection stamps no presence; the account's own does, once it closes.
	let alice = fx.tenants.alice.tn_id;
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
}

type WsStream =
	tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Open `path` on `host` with `token` in `?token=` and keep the stream.
async fn open(addr: SocketAddr, host: &str, path: &str, token: &str) -> WsStream {
	let mut r = format!("ws://{addr}{path}?token={token}").into_client_request().unwrap();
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
	let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
	let code = loop {
		match tokio::time::timeout_at(deadline, b.next()).await {
			Ok(Some(Ok(Message::Close(frame)))) => break frame.map(|f| u16::from(f.code)),
			Ok(Some(Ok(_))) => {}
			Ok(Some(Err(_)) | None) | Err(_) => break None,
		}
	};
	assert_eq!(code, Some(1003), "malformed update over the socket");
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
