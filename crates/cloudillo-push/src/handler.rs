// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Push notification HTTP handlers

use axum::{
	Json,
	extract::{Path, State},
	http::StatusCode,
	response::{IntoResponse, Response},
};
use cloudillo_types::extract::JsonBody;
use serde::{Deserialize, Serialize};

use crate::prelude::*;
use cloudillo_core::abac;
use cloudillo_core::extract::{Auth, IdTag};
use cloudillo_core::ws_broadcast::notify_tenant;
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::extract::Query;
use cloudillo_types::meta_adapter::{
	ListNotificationOptions, Notification, NotificationCounts, ProfileType, PushSubscriptionData,
	PushSubscriptionKeys,
};
use cloudillo_types::types::{ApiResponse, ApiTime, Capability, CursorData, SHARED_TN, ScopeSet};

/// Request body for creating a push subscription
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubscriptionRequest {
	/// The push subscription from the browser's Push API
	pub subscription: BrowserSubscription,
}

/// Browser's PushSubscription format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSubscription {
	/// Push endpoint URL
	pub endpoint: String,
	/// Expiration time (Unix timestamp in ms, from browser)
	pub expiration_time: Option<i64>,
	/// Subscription keys
	pub keys: BrowserSubscriptionKeys,
}

/// Browser subscription keys format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSubscriptionKeys {
	/// P-256 public key (base64url encoded)
	pub p256dh: String,
	/// Auth secret (base64url encoded)
	pub auth: String,
}

/// Response for successful subscription
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionResponse {
	/// The created subscription ID
	pub id: String,
}

/// POST /api/notifications/subscriptions
///
/// Registers a push notification subscription for the authenticated user.
/// The subscription will be stored and used to send push notifications when
/// the user is offline.
pub async fn post_subscription(
	State(app): State<App>,
	Auth(auth): Auth,
	JsonBody(body): JsonBody<CreateSubscriptionRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<SubscriptionResponse>>)> {
	// Server-wide off switch (`notify.push_allowed`), above any tenant `notify.push` choice.
	if !app.settings.get_bool(SHARED_TN, "notify.push_allowed").await? {
		return Err(Error::PermissionDenied);
	}

	// The server POSTs to this URL later: https only, no private/local IP literal (SSRF).
	crate::send::check_endpoint(&body.subscription.endpoint).map_err(Error::ValidationError)?;

	tracing::info!(
		tn_id = %auth.tn_id.0,
		endpoint = %body.subscription.endpoint,
		"Registering push subscription"
	);

	// Convert browser subscription format to our storage format
	let subscription_data = PushSubscriptionData {
		endpoint: body.subscription.endpoint,
		// Browser sends expiration in milliseconds, convert to seconds if present
		expiration_time: body.subscription.expiration_time.map(|ms| ms / 1000),
		keys: PushSubscriptionKeys {
			p256dh: body.subscription.keys.p256dh,
			auth: body.subscription.keys.auth,
		},
	};

	// Store the subscription
	let id = app
		.meta_adapter
		.create_push_subscription(auth.tn_id, &subscription_data)
		.await?;

	tracing::debug!(
		tn_id = %auth.tn_id.0,
		subscription_id = %id,
		"Push subscription created"
	);

	Ok((StatusCode::CREATED, Json(ApiResponse::new(SubscriptionResponse { id: id.to_string() }))))
}

/// DELETE /api/notifications/subscriptions/{id}
///
/// Removes a push notification subscription. A scoped caller (a device key) removes only its
/// own: it must prove possession by sending the row's endpoint URL in the
/// `cloudillo-push-endpoint` header; otherwise `NotFound`, revealing nothing.
pub async fn delete_subscription(
	State(app): State<App>,
	Auth(auth): Auth,
	headers: axum::http::HeaderMap,
	axum::extract::Path(subscription_id): axum::extract::Path<u64>,
) -> ClResult<StatusCode> {
	tracing::info!(
		tn_id = %auth.tn_id.0,
		subscription_id = %subscription_id,
		"Deleting push subscription"
	);

	if auth.scope.is_some() {
		let endpoint = headers
			.get("cloudillo-push-endpoint")
			.and_then(|v| v.to_str().ok())
			.ok_or(Error::NotFound)?;
		let owns = app
			.meta_adapter
			.list_push_subscriptions(auth.tn_id)
			.await?
			.iter()
			.any(|s| s.id == subscription_id && s.subscription.endpoint == endpoint);
		if !owns {
			return Err(Error::NotFound);
		}
	}

	app.meta_adapter.delete_push_subscription(auth.tn_id, subscription_id).await?;

	Ok(StatusCode::NO_CONTENT)
}

/// Response for the VAPID public key endpoint
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VapidPublicKeyResponse {
	pub vapid_public_key: String,
}

/// GET /api/notifications/vapid-key
///
/// Returns the VAPID public key for this tenant.
/// Clients need this to subscribe to push notifications.
/// If VAPID keys don't exist yet, they will be auto-generated.
pub async fn get_vapid_public_key(
	State(app): State<App>,
	Auth(auth): Auth,
) -> ClResult<Json<ApiResponse<VapidPublicKeyResponse>>> {
	// Try to read existing VAPID public key
	let public_key = match app.auth_adapter.read_vapid_public_key(auth.tn_id).await {
		Ok(key) => key,
		Err(Error::NotFound) => {
			// VAPID key doesn't exist, create one
			tracing::info!(tn_id = %auth.tn_id.0, "Creating VAPID key on demand");
			app.auth_adapter.create_vapid_key(auth.tn_id).await?.public_key
		}
		Err(e) => return Err(e),
	};

	Ok(Json(ApiResponse::new(VapidPublicKeyResponse { vapid_public_key: public_key.into() })))
}

/// The caller's `for_role` filter, or refusal.
///
/// - The tenant account (or SADM), and on reads a key carrying `notifications:read` (minted
///   only by the owner, never via access-token; the key middleware binds it to this tenant):
///   `None`, every row.
/// - An unscoped community member (the route tier already demands `moderator`): its own roles.
///   It sees rows whose `for_role` is at or below its highest role; NULL rows are leader-only.
/// - Anyone else is refused: on a personal tenant a non-owner holding `moderator` passes the tier
///   but must not read the inbox. Mutations never accept a scoped key; malformed scope lists
///   are refused too.
async fn inbox_roles(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &AuthCtx,
	write: bool,
) -> ClResult<Option<Vec<Box<str>>>> {
	match auth.scope.as_deref() {
		None if abac::is_tenant_self(auth, tenant_id_tag) => Ok(None),
		None if app.meta_adapter.read_tenant(tn_id).await?.typ == ProfileType::Community => {
			Ok(Some(auth.roles.to_vec()))
		}
		None => abac::require_tenant_self(auth, tenant_id_tag, "notifications").map(|()| None),
		Some(s)
			if !write
				&& ScopeSet::parse(s).is_some_and(|set| set.has(Capability::NotificationsRead)) =>
		{
			Ok(None)
		}
		Some(_) => Err(Error::PermissionDenied),
	}
}

/// Response of the `since` catch-up branch of `GET /api/notifications`
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatchUpResponse {
	pub items: Vec<Notification>,
	/// Highest `seq` returned, or `since` when there are none
	pub last_seq: u64,
}

/// GET /api/notifications
///
/// The inbox, newest first (`seq DESC`), paged like `GET /api/actions`
/// (`unread`, `archived`, `kind` prefix, `cursor`, `limit`). With `since=<seq>`: the catch-up
/// path for clients that may have missed pushes — rows with `seq > since`, ascending, as
/// `{items, lastSeq}`.
pub async fn list_notifications(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Query(mut opts): Query<ListNotificationOptions>,
) -> ClResult<Response> {
	opts.caller_roles = inbox_roles(&app, tn_id, &tenant_id_tag, &auth, false).await?;

	if let Some(since) = opts.since_seq {
		opts.limit = Some(opts.limit.unwrap_or(100).clamp(1, 100));
		let items = app.meta_adapter.list_notifications(tn_id, &opts).await?;
		let last_seq = items.iter().map(|n| n.seq).max().unwrap_or(since);
		return Ok(Json(ApiResponse::new(CatchUpResponse { items, last_seq })).into_response());
	}

	let limit = opts.limit.unwrap_or(20).clamp(1, 100);
	opts.limit = Some(limit);
	let mut items = app.meta_adapter.list_notifications(tn_id, &opts).await?;
	// The adapter returns one extra row when more exist.
	let limit = limit as usize;
	let has_more = items.len() > limit;
	items.truncate(limit);
	let next_cursor = match items.last() {
		Some(last) if has_more => Some(CursorData::int("seq", last.seq.cast_signed())),
		_ => None,
	};
	Ok(Json(ApiResponse::with_next(items, next_cursor)).into_response())
}

/// GET /api/notifications/count — `{unread, unseen, pending}`
pub async fn count_notifications(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
) -> ClResult<Json<ApiResponse<NotificationCounts>>> {
	let roles = inbox_roles(&app, tn_id, &tenant_id_tag, &auth, false).await?;
	let counts = app.meta_adapter.count_notifications(tn_id, roles.as_deref()).await?;
	Ok(Json(ApiResponse::new(counts)))
}

/// Body of `PATCH /api/notifications/{id}`: `true` sets the timestamp, `false` clears it
#[derive(Debug, Deserialize)]
pub struct PatchNotificationRequest {
	pub read: Option<bool>,
	pub archived: Option<bool>,
}

/// PATCH /api/notifications/{id} — returns the updated row
pub async fn patch_notification(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Path(notif_id): Path<String>,
	JsonBody(body): JsonBody<PatchNotificationRequest>,
) -> ClResult<Json<ApiResponse<Notification>>> {
	let roles = inbox_roles(&app, tn_id, &tenant_id_tag, &auth, true).await?;
	// A row hidden from the caller does not exist for it (the adapter's role filter).
	let row = app
		.meta_adapter
		.update_notification(tn_id, &notif_id, body.read, body.archived, roles.as_deref())
		.await?;
	// Other devices of the tenant follow the change.
	notify_tenant(&app, tn_id, "notification", serde_json::to_value(&row)?).await;
	Ok(Json(ApiResponse::new(row)))
}

/// Body of `POST /api/notifications/read-all`
#[derive(Debug, Deserialize)]
pub struct ReadAllRequest {
	/// Only rows whose `kind` starts with this
	pub kind: Option<String>,
}

/// Response of `POST /api/notifications/read-all`
#[derive(Debug, Serialize)]
pub struct ReadAllResponse {
	/// Rows marked read
	pub updated: u64,
}

/// POST /api/notifications/read-all — marks every visible unread row read
pub async fn read_all_notifications(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(body): JsonBody<ReadAllRequest>,
) -> ClResult<Json<ApiResponse<ReadAllResponse>>> {
	let roles = inbox_roles(&app, tn_id, &tenant_id_tag, &auth, true).await?;
	let updated = app
		.meta_adapter
		.read_all_notifications(tn_id, body.kind.as_deref(), roles.as_deref())
		.await?;
	let mut frame = serde_json::json!({ "at": ApiTime::now() });
	if let Some(kind) = &body.kind {
		frame["kindPrefix"] = serde_json::json!(kind);
	}
	notify_tenant(&app, tn_id, "notificationsReadAll", frame).await;
	Ok(Json(ApiResponse::new(ReadAllResponse { updated })))
}

/// Body of `PUT /api/notifications/seen`
#[derive(Debug, Deserialize)]
pub struct SeenRequest {
	/// Seen watermark (default now); never moves backwards
	pub until: Option<ApiTime>,
}

/// PUT /api/notifications/seen — advances the tenant's "seen" watermark (drives `unseen`)
pub async fn put_notifications_seen(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(body): JsonBody<SeenRequest>,
) -> ClResult<StatusCode> {
	inbox_roles(&app, tn_id, &tenant_id_tag, &auth, true).await?;
	// Clamped to the previous second: `updated_at` has 1 s granularity, so a watermark at
	// `now` would hide rows still landing in this second. They stay unseen until the next call.
	let until = body
		.until
		.map_or_else(Timestamp::now, Timestamp::from)
		.min(Timestamp::now().add_seconds(-1));
	app.meta_adapter.set_notification_seen(tn_id, until).await?;
	notify_tenant(
		&app,
		tn_id,
		"notificationsSeen",
		serde_json::json!({ "until": ApiTime::from(until) }),
	)
	.await;
	Ok(StatusCode::NO_CONTENT)
}

// vim: ts=4
