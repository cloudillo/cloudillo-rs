// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! WebSocket Bus Handler - Direct user messaging
//!
//! The bus protocol (`/ws/bus`) provides direct user-to-user messaging.
//!
//! Frame format, shared with `/ws/rtdb`:
//! ```json
//! { "id": "msg-123", "type": "action", "data": { ... } }
//! ```
//!
//! Server-pushed `type` values: `action`, `notification`, `fileIdGenerated`
//! (`{contentId, tempId}`), `dbMaintenanceDone`, `gcDone`, `searchReindexDone`,
//! `profileResyncDone` (`{ok, refreshed, notModified, errors}`), and `ack`
//! (`{status}`) in answer to every client frame (`ping` answers `{status: "pong"}`).
//!
//! Close codes, sent by the upgrade handlers in `cloudillo::websocket` for every WS
//! endpoint (`/ws/bus`, `/ws/rtdb`, `/ws/crdt`): 4401 unauthenticated, 4403 forbidden
//! (no access, or write requested without write access), 4404 file not found. The file
//! endpoints also use 4400 (invalid store id, or on `/ws/crdt` an invalid `convert` nonce),
//! 4409 (store type mismatch, or a `~meta` database opened as CRDT) and 4500 (internal
//! error). `/ws/crdt` closes with 4410 (document replaced), 4423 / 4424 / 4425 (a conversion
//! lock: document in use, another conversion holds it, timed out) and 4503 (being converted,
//! reconnect).

use crate::prelude::*;
use axum::extract::ws::{Message, WebSocket};
use cloudillo_types::utils::random_id;
use futures::sink::SinkExt;
use futures::stream::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

/// A message in the bus protocol
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusMessage {
	/// Unique message ID
	pub id: String,

	/// Frame type (camelCase: `action`, `notification`, `ack`, ...); `type` on the wire
	#[serde(rename = "type")]
	pub cmd: String,

	/// Command data
	pub data: Value,
}

impl BusMessage {
	/// Create a new bus message
	pub fn new(cmd: impl Into<String>, data: Value) -> Self {
		Self { id: random_id().unwrap_or_default(), cmd: cmd.into(), data }
	}

	/// Create an ack response
	pub fn ack(id: String, status: &str) -> Self {
		Self { id, cmd: "ack".to_string(), data: json!({ "status": status }) }
	}

	/// Serialize to JSON and wrap in WebSocket message
	pub fn to_ws_message(&self) -> Result<Message, serde_json::Error> {
		let json = serde_json::to_string(self)?;
		Ok(Message::Text(json.into()))
	}

	/// Parse from WebSocket message
	pub fn from_ws_message(msg: &Message) -> Result<Option<Self>, Box<dyn std::error::Error>> {
		match msg {
			Message::Text(text) => {
				let parsed = serde_json::from_str::<BusMessage>(text)?;
				Ok(Some(parsed))
			}
			Message::Close(_) | Message::Ping(_) | Message::Pong(_) | Message::Binary(_) => {
				Ok(None)
			}
		}
	}
}

/// Handle a bus connection (the tenant account's, see `get_ws_bus`). `liveness` closes the
/// socket when the token expires or the session is revoked
/// (see [`crate::middleware::WsLiveness::lost`]).
pub async fn handle_bus_connection(
	ws: WebSocket,
	user_id: String,
	tn_id: TnId,
	app: crate::app::App,
	liveness: crate::middleware::WsLiveness,
) {
	let connection_id = random_id().unwrap_or_default();
	info!("Bus connection: {} (tn_id={}, conn={})", user_id, tn_id.0, &connection_id[..8]);

	// Register user for direct messaging
	let user_rx = app.broadcast.register_user(tn_id, &user_id, &connection_id).await;
	let user_rx = Arc::new(tokio::sync::Mutex::new(user_rx));

	// Split WebSocket into sender and receiver
	let (ws_tx, ws_rx) = ws.split();
	let ws_tx: Arc<tokio::sync::Mutex<_>> = Arc::new(tokio::sync::Mutex::new(ws_tx));

	// Heartbeat task - sends ping frames to keep connection alive
	let user_id_clone = user_id.clone();
	let ws_tx_heartbeat = ws_tx.clone();
	let heartbeat_task = tokio::spawn(async move {
		let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
		loop {
			interval.tick().await;
			debug!("Bus heartbeat: {}", user_id_clone);

			let mut tx = ws_tx_heartbeat.lock().await;
			if tx.send(Message::Ping(vec![].into())).await.is_err() {
				debug!("Client disconnected during heartbeat");
				return;
			}
		}
	});

	// WebSocket receive task - handles incoming messages
	let user_id_clone = user_id.clone();
	let ws_tx_clone = ws_tx.clone();
	let mut ws_recv_task = tokio::spawn(async move {
		let mut ws_rx = ws_rx;
		while let Some(msg) = ws_rx.next().await {
			match msg {
				Ok(ws_msg) => {
					let msg = match BusMessage::from_ws_message(&ws_msg) {
						Ok(Some(m)) => m,
						Ok(None) => continue,
						Err(e) => {
							warn!("Failed to parse bus message: {}", e);
							continue;
						}
					};

					// Handle command and send ack
					let response = handle_bus_command(&user_id_clone, &msg).await;
					if let Ok(ws_response) = response.to_ws_message() {
						let mut tx = ws_tx_clone.lock().await;
						if tx.send(ws_response).await.is_err() {
							warn!("Failed to send bus response");
							break;
						}
					}
				}
				Err(e) => {
					warn!("Bus connection error: {}", e);
					break;
				}
			}
		}
	});

	// Message receive task - forwards messages to WebSocket
	let ws_tx_clone = ws_tx.clone();
	let mut message_task = tokio::spawn(async move {
		let mut rx = user_rx.lock().await;
		loop {
			match rx.recv().await {
				Ok(bcast_msg) => {
					// Forward message directly to WebSocket
					let response = BusMessage::new(bcast_msg.cmd, bcast_msg.data);

					if let Ok(ws_response) = response.to_ws_message() {
						let mut tx = ws_tx_clone.lock().await;
						if tx.send(ws_response).await.is_err() {
							debug!("Client disconnected while forwarding message");
							return;
						}
					}
				}
				Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
					warn!("Bus receiver lagged, skipped {} messages", n);
				}
				Err(tokio::sync::broadcast::error::RecvError::Closed) => {
					debug!("User receiver channel closed");
					return;
				}
			}
		}
	});

	// Wait for any task to complete
	tokio::select! {
		_ = &mut ws_recv_task => {
			debug!("WebSocket receive task ended");
		}
		_ = &mut message_task => {
			debug!("Message task ended");
		}
		(code, reason) = liveness.lost() => {
			info!("Bus connection revoked ({}: {}): {}", code, reason, user_id);
			let frame = axum::extract::ws::CloseFrame { code, reason: reason.into() };
			let _ = ws_tx.lock().await.send(Message::Close(Some(frame))).await;
		}
	}

	// Cleanup
	app.broadcast.unregister_user(tn_id, &user_id, &connection_id).await;
	heartbeat_task.abort();
	ws_recv_task.abort();
	message_task.abort();

	// Presence (Contract 11): persist last_seen_at only when the tenant's last
	// ws-bus connection closes. "Online now" is read from the in-memory registry;
	// this DB value mainly survives restarts. No per-heartbeat writes.
	if !app.broadcast.is_user_online(tn_id, &user_id).await {
		let update = cloudillo_types::meta_adapter::UpdateTenantData {
			last_seen_at: cloudillo_types::types::Patch::Value(
				cloudillo_types::types::Timestamp::now(),
			),
			..Default::default()
		};
		if let Err(e) = app.meta_adapter.update_tenant(tn_id, &update).await {
			debug!("Failed to stamp last_seen_at for tn_id={}: {}", tn_id.0, e);
		}
	}

	info!("Bus connection closed: {} (conn={})", user_id, &connection_id[..8]);
}

/// Handle a bus command
async fn handle_bus_command(user_id: &str, msg: &BusMessage) -> BusMessage {
	if msg.cmd.as_str() == "ping" {
		BusMessage::ack(msg.id.clone(), "pong")
	} else {
		debug!("Bus command from {}: {}", user_id, msg.cmd);
		BusMessage::ack(msg.id.clone(), "ok")
	}
}

// vim: ts=4
