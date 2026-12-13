// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Action forwarding to connected WebSocket clients
//!
//! This module provides functionality to forward actions to users connected via WebSocket.
//! It's used for real-time notification of new actions (messages, reactions, etc.).
//!
//! # Usage
//!
//! - `forward_action`: Called after an action is created or received to notify connected users

use crate::prelude::*;
use cloudillo_core::ws_broadcast::{BroadcastMessage, DeliveryResult};
use cloudillo_types::api_enums::{ActionFlags, action_status, visibility};
use cloudillo_types::meta_adapter::{ActionView, AttachmentView};
use serde_json::json;

/// Parameters for forwarding an action
#[derive(Debug, Clone)]
pub struct ForwardActionParams<'a> {
	pub action_id: &'a str,
	pub temp_id: Option<&'a str>,
	pub issuer_tag: &'a str,
	pub audience_tag: Option<&'a str>,
	pub action_type: &'a str,
	pub sub_type: Option<&'a str>,
	pub parent_id: Option<&'a str>,
	pub content: Option<&'a serde_json::Value>,
	pub attachments: Option<&'a [AttachmentView]>,
	pub subject: Option<&'a str>,
	pub created_at: Timestamp,
	pub status: Option<&'a str>,
	pub visibility: Option<char>,
	pub flags: Option<&'a str>,
	pub x: Option<&'a serde_json::Value>,
}

/// Forward an action to WebSocket clients
///
/// This forwards actions to the audience user if present.
/// Works for both outbound (local user creates) and inbound (federation) actions.
/// Returns the number of connections reached.
pub async fn forward_action(app: &App, tn_id: TnId, params: &ForwardActionParams<'_>) -> usize {
	// Only forward if there's a specific audience
	if let Some(audience) = params.audience_tag {
		let action_msg = build_action_message(params);
		forward_to_user(app, tn_id, audience, action_msg).await
	} else {
		// No audience - nothing to forward via WebSocket
		0
	}
}

/// Forward an inbound action (received from federation) to WebSocket clients
///
/// Broadcasts to the tenant account's bus connections, see
/// `BroadcastManager::send_to_tenant`.
pub async fn forward_inbound_action(
	app: &App,
	tn_id: TnId,
	params: &ForwardActionParams<'_>,
) -> usize {
	let action_msg = build_action_message(params);
	app.broadcast.send_to_tenant(tn_id, action_msg).await
}

/// Forward a message to a specific user
async fn forward_to_user(app: &App, tn_id: TnId, user_id: &str, msg: BroadcastMessage) -> usize {
	match app.broadcast.send_to_user(tn_id, user_id, msg).await {
		DeliveryResult::Delivered(count) => {
			tracing::debug!(user_id = %user_id, connections = %count, "Action forwarded to user");
			count
		}
		DeliveryResult::UserOffline => {
			tracing::debug!(user_id = %user_id, "User offline - action not forwarded");
			0
		}
	}
}

/// Build a BroadcastMessage from a full ActionView
///
/// Used by post_store when the full ActionView is available from the database.
fn build_action_view_message(
	action_view: &ActionView,
	temp_id: Option<&str>,
	notify: Option<&str>,
) -> BroadcastMessage {
	let mut data = serde_json::to_value(action_view).unwrap_or_default();
	// Reaches other users' sockets (the audience, a community's members): the tenant's reader
	// state and the viewer's private user data (stars) stay home.
	if let Some(obj) = data.as_object_mut() {
		obj.remove("readerState");
		obj.remove("userData");
	}
	if let Some(tid) = temp_id {
		data["tempId"] = json!(tid);
	}
	// Inbound MSG: the mute/mention gate result, so the client toasts like push would.
	if let Some(n) = notify {
		data["notify"] = json!(n);
	}
	BroadcastMessage::new("action", data, "system")
}

/// Forward a full ActionView to the audience user via WebSocket
pub async fn forward_action_view(
	app: &App,
	tn_id: TnId,
	action_view: &ActionView,
	temp_id: Option<&str>,
) -> usize {
	let msg = build_action_view_message(action_view, temp_id, None);
	if let Some(ref audience) = action_view.audience {
		forward_to_user(app, tn_id, &audience.id_tag, msg).await
	} else {
		0
	}
}

/// Forward a full ActionView as an inbound action (broadcast to tenant)
pub async fn forward_inbound_action_view(
	app: &App,
	tn_id: TnId,
	action_view: &ActionView,
	temp_id: Option<&str>,
	notify: Option<&str>,
) -> usize {
	let msg = build_action_view_message(action_view, temp_id, notify);
	app.broadcast.send_to_tenant(tn_id, msg).await
}

/// Build a BroadcastMessage for an action from params
///
/// Used by process.rs and task.rs when a full ActionView is not available. Emits the same
/// field names and values as a serialized [`ActionView`] (`id`, enum words, `flags` object,
/// `extra`).
fn build_action_message(params: &ForwardActionParams<'_>) -> BroadcastMessage {
	let status = params.status.and_then(|s| s.chars().next()).map(action_status::to_word);
	let visibility = params.visibility.map_or(visibility::NONE, |v| Some(visibility::to_word(v)));
	BroadcastMessage::new(
		"action",
		json!({
			"id": params.action_id,
			"tempId": params.temp_id,
			"type": params.action_type,
			"subType": params.sub_type,
			"parentId": params.parent_id,
			"issuer": {
				"idTag": params.issuer_tag
			},
			"audience": params.audience_tag.map(|a| json!({"idTag": a})),
			"content": params.content,
			"attachments": params.attachments,
			"subject": params.subject,
			"createdAt": params.created_at.to_iso_string(),
			"status": status,
			"visibility": visibility,
			"flags": ActionFlags::from_letters(params.flags),
			"extra": params.x,
		}),
		"system",
	)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Both forward paths build through here, so neither pushes the tenant's reader state.
	#[test]
	fn test_action_view_message_drops_reader_state() {
		use cloudillo_types::meta_adapter::{ProfileRef, ProfileType, ReaderState};
		let view = ActionView {
			action_id: "a1~msg".into(),
			typ: "MSG".into(),
			sub_typ: None,
			parent_id: None,
			root_id: None,
			issuer: ProfileRef {
				id_tag: "alice.example.com".into(),
				name: "Alice".into(),
				typ: ProfileType::Person,
				profile_pic: None,
			},
			audience: None,
			content: None,
			attachments: None,
			subject: None,
			subject_profile: None,
			subject_action: None,
			created_at: Timestamp(0).into(),
			received_at: None,
			expires_at: None,
			status: Some("A".into()),
			stat: None,
			visibility: None,
			flags: None,
			reader_state: Some(ReaderState {
				kind: "A:MSG".into(),
				ref_: "a1~msg".into(),
				read_at: None,
				last_at: None,
				last_id: None,
				unread: None,
				mentioned_at: None,
				notify: Some('W'),
				notify_until: None,
				pinned: true,
				archived: false,
				ignore_all: false,
				unread_flag: false,
				created_at: Timestamp(0).into(),
				updated_at: Timestamp(0).into(),
				profile: None,
				action: None,
				last: None,
			}),
			user_data: Some(cloudillo_types::meta_adapter::ActionUserData { starred: true }),
			x: None,
			hat: None,
			channel: None,
			via: None,
			token: None,
			delivery_error: None,
		};
		assert!(serde_json::to_value(&view).is_ok_and(|v| v.get("readerState").is_some()));
		assert!(serde_json::to_value(&view).is_ok_and(|v| v.get("userData").is_some()));
		let msg = build_action_view_message(&view, Some("@1"), None);
		assert!(msg.data.get("readerState").is_none());
		assert!(msg.data.get("userData").is_none());
		assert_eq!(msg.data.get("tempId"), Some(&json!("@1")));
		assert!(msg.data.get("notify").is_none());
		let msg = build_action_view_message(&view, None, Some("mention"));
		assert_eq!(msg.data.get("notify"), Some(&json!("mention")));
	}
}

// vim: ts=4
