// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! The [`Notifier`] implementation behind `cloudillo_core::notify::notify`: upsert the
//! row, send the WS `notification` frame, and — when the tenant has no live WS
//! session — web push and a deferred email, each gated by the category settings.

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::prelude::*;
use crate::send::{NotificationPayload, send_to_tenant};
use cloudillo_core::notify::{NewNotification, Notifier};
use cloudillo_types::meta_adapter::{ListNotificationOptions, Notification};

/// The registered notifier (`Arc<dyn Notifier>` extension, see the server's app builder).
pub struct PushNotifier;

#[async_trait]
impl Notifier for PushNotifier {
	async fn notify(&self, app: &App, tn_id: TnId, n: NewNotification) -> ClResult<()> {
		// The adapter merges a group row's `count` / `actors` (`NewNotification::group_data`).
		let (row, inserted) = app.meta_adapter.upsert_notification(tn_id, &n).await?;

		// `inserted` lets the client toast inserts only (a group upsert is an update)
		let mut data = serde_json::to_value(&row)?;
		data["inserted"] = json!(inserted);
		let delivered = send_inbox_frame(app, tn_id, "notification", data).await;
		// The session switching sign-in alerts off is usually the live one: deliver anyway.
		if delivered == 0 || &*row.kind == "security.signins.off" {
			deliver(app, tn_id, &row).await;
		}
		Ok(())
	}

	async fn revoke(&self, app: &App, tn_id: TnId, ref_: &str) -> ClResult<()> {
		let patch = json!({ "revoked": true });
		if app.meta_adapter.archive_notifications_by_ref(tn_id, ref_, Some(&patch)).await? == 0 {
			return Ok(());
		}
		let opts = ListNotificationOptions {
			archived: Some(true),
			ref_: Some(ref_.into()),
			limit: Some(100),
			..Default::default()
		};
		for row in app.meta_adapter.list_notifications(tn_id, &opts).await? {
			send_inbox_frame(app, tn_id, "notification", serde_json::to_value(&row)?).await;
		}
		Ok(())
	}
}

/// Sends an inbox WS frame with the tenant-owner `counts` to the tenant's user sockets only
/// (slot sockets such as `#file-changes` have no inbox right). Best effort: a failed count
/// read omits `counts` instead of failing the caller after its write. Returns the sockets reached.
pub(crate) async fn send_inbox_frame(
	app: &App,
	tn_id: TnId,
	kind: &'static str,
	mut data: Value,
) -> usize {
	match app.meta_adapter.count_notifications(tn_id, None).await {
		Ok(counts) => data["counts"] = json!(counts),
		Err(err) => warn!(tn_id = %tn_id, kind, %err, "inbox counts unavailable"),
	}
	cloudillo_core::ws_broadcast::notify_users(app, tn_id, kind, data).await
}

/// Offline push and email for a direct message, which has no inbox row (its unread state is
/// tracked by the conversation). Skipped while the tenant has a live session (`online_users`,
/// which ignores slot sockets such as `#file-changes`); each channel is gated by its category
/// setting. The push is tagged `MSG`; `action_id` is the email dedupe id.
pub async fn notify_message(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	actor: &str,
	conv: Option<&str>,
	snippet: &str,
	mention: bool,
) {
	if !app.broadcast.online_users(tn_id).await.is_empty() {
		return;
	}
	let kind = if mention { "msg.mention" } else { "msg" };
	let category = category_of(kind);
	let text =
		render(kind, Some(actor), Some(action_id), &json!({ "conv": conv, "snippet": snippet }));
	if channel_enabled(app, tn_id, "push", category).await {
		let payload = NotificationPayload {
			title: text.title.clone(),
			body: text.body.clone(),
			path: Some(text.path.clone()),
			image: None,
			tag: Some("MSG".to_string()),
			seq: None,
			notif_id: None,
		};
		match send_to_tenant(app, tn_id, &payload).await {
			Ok(sent) => debug!(tn_id = %tn_id, action_id, sent, "MSG push sent"),
			Err(e) => warn!(tn_id = %tn_id, action_id, error = %e, "MSG push failed"),
		}
	}
	email(app, tn_id, category, &text, action_id, "MSG", "message", Some(actor)).await;
}

/// Push and email for `row`, each if its channel is enabled for the row's category.
/// No `for_role` check: push subscriptions are leader-only, and leaders see every row.
async fn deliver(app: &App, tn_id: TnId, row: &Notification) {
	let category = category_of(&row.kind);
	let text = render_push(row);
	if channel_enabled(app, tn_id, "push", category).await {
		send_push(app, tn_id, row, &text).await;
	}
	let label = email_label(&row.kind);
	email(app, tn_id, category, &text, &row.notif_id, &row.kind, label, row.actor.as_deref()).await;
}

/// The deferred email of a notification, if its channel is enabled for `category`. The snippet is
/// the push body, or the title when the body is empty.
#[expect(clippy::too_many_arguments, reason = "the email template fields")]
async fn email(
	app: &App,
	tn_id: TnId,
	category: &str,
	text: &PushText,
	dedupe_id: &str,
	kind: &str,
	label: &str,
	by_id_tag: Option<&str>,
) {
	if !channel_enabled(app, tn_id, "email", category).await {
		return;
	}
	let snippet = if text.body.is_empty() { &text.title } else { &text.body };
	let e = NotifyEmail {
		dedupe_id,
		kind,
		label,
		by_id_tag,
		snippet,
		throttle_group: Some(throttle_group(category)),
	};
	schedule_notification_email(app, tn_id, e).await;
}

/// Settings category of a notification kind (`notify.push.<category>` /
/// `notify.email.<category>`). `security` has no toggle; sign-ins (`signins`) do.
pub(crate) fn category_of(kind: &str) -> &'static str {
	match kind {
		"action.CONN" => "connections",
		"action.FSHR" => "files",
		"action.INVT" | "action.PRINVT" | "action.SUBS" => "invites",
		"msg.mention" => "mentions",
		"msg" => "messages",
		"action.BDG" | "action.CMNT" | "action.REACT" | "action.FLLW" | "action.held" => "social",
		"security.login" => "signins",
		k if k.starts_with("security.") => "security",
		k if k.starts_with("calendar.") => "calendar",
		_ => "system",
	}
}

/// Email throttle group (`cloudillo_email` accepts `direct` / `engagement` / `social`).
fn throttle_group(category: &str) -> &'static str {
	match category {
		"social" => "social",
		"system" => "engagement",
		_ => "direct",
	}
}

/// `actionLabel` of the notification email ("You have a new …").
fn email_label(kind: &str) -> &'static str {
	match kind {
		"action.CONN" => "connection request",
		"action.FSHR" => "shared file",
		"action.INVT" | "action.PRINVT" => "invitation",
		"action.SUBS" => "join request",
		"action.BDG" => "badge",
		"action.CMNT" => "comment",
		"action.held" => "post awaiting approval",
		"action.REACT" => "reaction",
		"action.FLLW" => "follower",
		"msg.mention" => "mention",
		k if k.starts_with("security.") => "security alert",
		_ => "notification",
	}
}

/// Whether `channel` (`push` / `email`) may fire for `category`: the master switch
/// (`notify.push` default on, `notify.email` default off) and the category toggle.
/// `security` ignores every push opt-out; its email follows the master switch.
async fn channel_enabled(app: &App, tn_id: TnId, channel: &str, category: &str) -> bool {
	if category == "security" && channel == "push" {
		return true;
	}
	let master = app
		.settings
		.get_bool(tn_id, &format!("notify.{channel}"))
		.await
		.unwrap_or(channel == "push");
	master
		&& (category == "security"
			|| app
				.settings
				.get_bool(tn_id, &format!("notify.{channel}.{category}"))
				.await
				.unwrap_or(false))
}

/// Push text of a row; also the `push` snapshot stored on it.
#[derive(Debug, Clone)]
struct PushText {
	pub title: String,
	pub body: String,
	pub path: String,
	pub image: Option<String>,
}

/// English push text per kind. Reads `actor`, `ref` and these `data` fields: `snippet`,
/// `fileName`, `subject`, `subType`, `conv`, `root`, `task`, `ok`, `summary`, `percent`,
/// `method`, `start`.
fn render_push(n: &Notification) -> PushText {
	render(&n.kind, n.actor.as_deref(), n.ref_.as_deref(), &n.data)
}

/// [`render_push`] from the parts, for messages that have no row.
fn render(kind: &str, actor_tag: Option<&str>, ref_: Option<&str>, d: &Value) -> PushText {
	let s = |k: &str| d.get(k).and_then(Value::as_str);
	let actor = actor_tag.unwrap_or("Someone");
	let title = match kind {
		"action.CONN" if s("subType") == Some("DEL") => format!("{actor} disconnected"),
		"action.CONN" if s("subType") == Some("ACC") => format!("{actor} connected with you"),
		"action.CONN" => format!("Connection request from {actor}"),
		"action.FSHR" => format!("{actor} shared a file"),
		"action.INVT" => match s("subject") {
			Some(c) if c.starts_with('@') => format!("{actor} invited you to {c}"),
			_ => format!("Invitation from {actor}"),
		},
		"action.PRINVT" => format!("Invitation from {actor}"),
		"action.SUBS" => match s("subject") {
			Some(c) => format!("{actor} asked to join {c}"),
			None => format!("{actor} asked to join"),
		},
		"action.BDG" => format!("{actor} gave you a badge"),
		"action.CMNT" => format!("{actor} commented"),
		"action.held" => format!("{actor} posted on your profile"),
		"action.REACT" => format!("{actor} reacted"),
		"action.FLLW" => format!("{actor} followed you"),
		"msg" | "msg.mention" => format!("Message from {actor}"),
		"system.task" => {
			let task = match s("task") {
				Some("gc") => "Storage cleanup",
				Some("resync") => "Profile re-sync",
				Some("reindex") => "Search reindex",
				Some("maintenance") => "Database maintenance",
				_ => "Background task",
			};
			let ok = d.get("ok").and_then(Value::as_bool).unwrap_or(true);
			format!("{task} {}", if ok { "finished" } else { "failed" })
		}
		"system.quota" => match d.get("percent").and_then(Value::as_u64) {
			Some(p) => format!("Storage {p}% full"),
			None => "Storage almost full".to_string(),
		},
		"system.delivery" => "Delivery failed".to_string(),
		"security.login" => match s("ip") {
			Some(ip) => format!("New sign-in from {ip}"),
			None => "New sign-in".to_string(),
		},
		"security.passkey" => "Passkey added".to_string(),
		"security.signins.off" => "Sign-in alerts turned off".to_string(),
		"security.apikey" => "API key created".to_string(),
		"security.apikey.widen" => "API key access widened".to_string(),
		"security.apikey.expiring" => "API key expires soon".to_string(),
		"action.published" => "Scheduled post published".to_string(),
		"action.failed" => "Action failed".to_string(),
		"calendar.alarm" => s("summary").unwrap_or("Event reminder").to_string(),
		_ => match actor_tag {
			Some(a) => format!("Notification from {a}"),
			None => "Notification".to_string(),
		},
	};
	// A calendar alarm's summary is already the title; its body is the start time.
	let body = if kind == "calendar.alarm" {
		s("start")
	} else {
		s("snippet")
			.or_else(|| s("fileName"))
			.or_else(|| s("summary"))
			.or_else(|| s("method"))
	}
	.map(|b| b.chars().take(100).collect())
	.unwrap_or_default();
	let path = match kind {
		// Group conversations are keyed by the CONV id, DMs by the peer's idTag (shell
		// `isGroupId` / `useMessages.ts`).
		"msg" | "msg.mention" => format!("/~/app/messages/{}", s("conv").unwrap_or(actor)),
		"action.CMNT" | "action.REACT" => match s("root").or(ref_) {
			Some(root) => format!("/~/app/feed/{root}"),
			None => "/~/notifications".to_string(),
		},
		k if k.starts_with("security.") => "/~/settings/security".to_string(),
		"calendar.alarm" => "/~/app/calendar".to_string(),
		_ => "/~/notifications".to_string(),
	};
	PushText { title, body, path, image: None }
}

/// Web push for `row` (tag = group key or row id), then store the snapshot on the row.
async fn send_push(app: &App, tn_id: TnId, row: &Notification, text: &PushText) {
	let tag = row.group_key.as_deref().unwrap_or(&row.notif_id);
	let payload = NotificationPayload {
		title: text.title.clone(),
		body: text.body.clone(),
		path: Some(text.path.clone()),
		image: text.image.clone(),
		tag: Some(tag.to_string()),
		seq: Some(row.seq),
		notif_id: Some(row.notif_id.to_string()),
	};
	match send_to_tenant(app, tn_id, &payload).await {
		Ok(0) => {}
		Ok(sent) => {
			debug!(tn_id = %tn_id, notif_id = %row.notif_id, sent, "notification push sent");
			let mut snap = json!({ "title": text.title, "body": text.body, "path": text.path });
			if let Some(image) = &text.image {
				snap["image"] = json!(image);
			}
			if let Err(e) =
				app.meta_adapter.set_notification_push(tn_id, &row.notif_id, &snap).await
			{
				warn!(notif_id = %row.notif_id, error = %e, "storing push snapshot failed");
			}
		}
		Err(e) => warn!(notif_id = %row.notif_id, error = %e, "notification push failed"),
	}
}

/// What [`schedule_notification_email`] mails. Gating (settings, mutes) is the caller's.
struct NotifyEmail<'a> {
	/// Dedupe id of the scheduled task (`email:notify:{tn}:{id}`): action id or row id.
	pub dedupe_id: &'a str,
	/// Template `actionType`.
	pub kind: &'a str,
	/// Template `actionLabel`.
	pub label: &'a str,
	/// Template `byIdTag`; the email is skipped when it is the recipient itself.
	pub by_id_tag: Option<&'a str>,
	/// Template `snippet`.
	pub snippet: &'a str,
	/// `direct` / `engagement` / `social` (None = not throttled).
	pub throttle_group: Option<&'a str>,
}

/// Schedule a deferred offline email notification. Rather than deciding at arrival
/// whether the recipient "saw" it, the email is *deferred* by a short grace window
/// (`email.presence_suppress_minutes`) and the presence check is re-run at fire time
/// inside `EmailSenderTask::run`: if the recipient has been present at/after now by then,
/// they had the live in-app notification and the email is suppressed; otherwise it sends.
/// `NotifyGuard.present_since` is *now*, so a federated action created long before it
/// arrived is not wrongly suppressed. Notifications are never silently dropped.
///
/// For offline recipients a grouped throttle then applies: each group (`direct` /
/// `engagement` / `social`) throttles independently via its own
/// `tenants.notify_email_<group>_at` watermark. An event sends iff the group has never
/// emailed, or the user has been active since the last email, or `email.throttle_hours`
/// has elapsed. Both the check and the stamp happen at fire time, so a grace-window burst
/// yields one email per group, and a suppressed email never blocks a later one.
///
/// The recipient is always this node's own tenant, derived from the tenant row; notifying
/// a *different* tenant is forbidden (that tenant is emailed by its own node).
async fn schedule_notification_email(app: &App, tn_id: TnId, e: NotifyEmail<'_>) {
	// The tenant row also carries the presence (`last_seen_at`) and throttle watermarks.
	let tenant = match app.meta_adapter.read_tenant(tn_id).await {
		Ok(t) => t,
		Err(err) => {
			warn!(tn_id = tn_id.0, error = %err, "notification email: failed to read tenant");
			return;
		}
	};
	let recipient_id_tag: &str = tenant.id_tag.as_ref();

	// Never notify someone about their own action.
	if e.by_id_tag == Some(recipient_id_tag) {
		return;
	}

	let profile = match app.auth_adapter.read_tenant(recipient_id_tag).await {
		Ok(profile) => profile,
		Err(err) => {
			warn!(recipient = recipient_id_tag, error = %err, "notification email: failed to read auth tenant");
			return;
		}
	};
	let Some(to) = profile.email else {
		debug!(recipient = recipient_id_tag, "notification email: recipient has no email address");
		return;
	};

	let suppress_minutes = app
		.settings
		.get_int(tn_id, "email.presence_suppress_minutes")
		.await
		.unwrap_or(1);

	// Branded with the recipient's id_tag. The `link` (CTA) var is injected at fire time
	// by `EmailSenderTask::run`, so suppressed emails never pay for its TLS-cert read.
	let vars = json!({
		"idTag": recipient_id_tag,
		"actionType": e.kind,
		"actionLabel": e.label,
		"byIdTag": e.by_id_tag.unwrap_or_default(),
		"snippet": e.snippet,
	});

	let params = cloudillo_email::EmailTaskParams {
		to: to.to_string(),
		subject: None, // from template frontmatter
		template_name: "notification".to_string(),
		template_vars: vars,
		lang: None,
		custom_key: Some(format!("email:notify:{}:{}", tn_id.0, e.dedupe_id)),
		from_name_override: Some(format!("Cloudillo | {}", recipient_id_tag.to_uppercase())),
		delay_seconds: Some(suppress_minutes * 60),
		notify_guard: Some(cloudillo_email::NotifyGuard {
			recipient_id_tag: recipient_id_tag.to_string(),
			present_since: Timestamp::now(),
			throttle_group: e.throttle_group.map(str::to_string),
		}),
	};
	if let Err(err) = cloudillo_email::EmailModule::schedule_email_task_with_key(
		&app.scheduler,
		&app.settings,
		tn_id,
		params,
	)
	.await
	{
		warn!(id = %e.dedupe_id, error = %err, "Failed to schedule notification email");
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use cloudillo_types::types::ApiTime;

	fn row(kind: &str, data: Value) -> Notification {
		Notification {
			notif_id: "n1".into(),
			seq: 1,
			kind: kind.into(),
			ref_: Some("a1~ref".into()),
			actor: Some("bob.test".into()),
			for_role: None,
			data,
			group_key: None,
			push: None,
			created_at: ApiTime(0),
			updated_at: ApiTime(0),
			read_at: None,
			archived_at: None,
		}
	}

	#[test]
	fn category_of_every_arm() {
		for (kind, cat) in [
			("action.CONN", "connections"),
			("action.FSHR", "files"),
			("action.INVT", "invites"),
			("action.PRINVT", "invites"),
			("action.SUBS", "invites"),
			("msg.mention", "mentions"),
			("msg", "messages"),
			("action.BDG", "social"),
			("action.CMNT", "social"),
			("action.REACT", "social"),
			("action.FLLW", "social"),
			("action.held", "social"),
			("security.login", "signins"),
			("security.passkey", "security"),
			("security.signins.off", "security"),
			("security.apikey.widen", "security"),
			("security.apikey.expiring", "security"),
			("security.anything", "security"),
			("calendar.alarm", "calendar"),
			("system.quota", "system"),
			("action.unknown", "system"),
		] {
			assert_eq!(category_of(kind), cat, "{kind}");
		}
	}

	#[test]
	fn throttle_group_by_category() {
		assert_eq!(throttle_group("social"), "social");
		assert_eq!(throttle_group("system"), "engagement");
		for c in ["connections", "files", "invites", "mentions", "security", "signins", "calendar"]
		{
			assert_eq!(throttle_group(c), "direct", "{c}");
		}
	}

	#[test]
	fn email_label_kinds() {
		assert_eq!(email_label("action.CONN"), "connection request");
		assert_eq!(email_label("action.PRINVT"), "invitation");
		assert_eq!(email_label("action.SUBS"), "join request");
		assert_eq!(email_label("security.passkey"), "security alert");
		assert_eq!(email_label("system.task"), "notification");
	}

	#[test]
	fn render_message_without_row() {
		let t =
			render("msg", Some("bob.test"), Some("a1"), &json!({"conv": null, "snippet": "hi"}));
		assert_eq!(t.path, "/~/app/messages/bob.test");
		assert_eq!(t.title, "Message from bob.test");
		assert_eq!(t.body, "hi");
	}

	#[test]
	fn render_push_titles_bodies_paths() {
		let t = render_push(&row("action.CONN", json!({ "subType": "DEL" })));
		assert_eq!(t.title, "bob.test disconnected");
		let t = render_push(&row("action.CONN", json!({ "subType": "ACC" })));
		assert_eq!(t.title, "bob.test connected with you");
		let t = render_push(&row("action.SUBS", json!({ "subject": "@club.test" })));
		assert_eq!(t.title, "bob.test asked to join @club.test");
		let t = render_push(&row("action.SUBS", json!({})));
		assert_eq!(t.title, "bob.test asked to join");
		let t = render_push(&row("system.task", json!({ "task": "gc", "ok": false })));
		assert_eq!(t.title, "Storage cleanup failed");
		let t = render_push(&row("system.quota", json!({ "percent": 83 })));
		assert_eq!(t.title, "Storage 83% full");

		let long = "x".repeat(150);
		let t = render_push(&row("action.FSHR", json!({ "fileName": long })));
		assert_eq!(t.body.chars().count(), 100);

		let t = render_push(&row("msg.mention", json!({ "conv": "a1~conv" })));
		assert_eq!(t.path, "/~/app/messages/a1~conv");
		let t = render_push(&row("msg", json!({ "snippet": "hi" })));
		assert_eq!((&*t.title, &*t.body), ("Message from bob.test", "hi"));
		assert_eq!(t.path, "/~/app/messages/bob.test");
		let t = render_push(&row("action.CMNT", json!({ "root": "a1~root" })));
		assert_eq!(t.path, "/~/app/feed/a1~root");
		let t = render_push(&row("action.CMNT", json!({})));
		assert_eq!(t.path, "/~/app/feed/a1~ref");
	}
}

// vim: ts=4
