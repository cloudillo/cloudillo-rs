// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! The one entry point for creating inbox notifications.
//!
//! Every crate calls [`notify`]; `cloudillo-push` implements [`Notifier`] (row upsert,
//! WS `notification` frame, offline push and email) and registers it as an
//! `Arc<dyn Notifier>` extension. Lower crates never depend on `cloudillo-push`.

use std::sync::Arc;

use async_trait::async_trait;

use crate::prelude::*;

pub use cloudillo_types::meta_adapter::NewNotification;

/// Delivers a notification to a tenant. Registered as `Arc<dyn Notifier>`.
#[async_trait]
pub trait Notifier: Send + Sync {
	async fn notify(&self, app: &App, tn_id: TnId, n: NewNotification) -> ClResult<()>;

	/// Archive every row with this `ref` as `data.revoked = true` and deliver the change.
	async fn revoke(&self, app: &App, tn_id: TnId, ref_: &str) -> ClResult<()>;
}

/// Create (or group-update) a notification for `tn_id` and deliver it.
///
/// Does nothing when no notifier is registered (tests, minimal builds). Errors are logged
/// here: a notification never fails the caller's own work.
pub async fn notify(app: &App, tn_id: TnId, n: NewNotification) {
	let kind = n.kind.clone();
	if let Err(e) = try_notify(app, tn_id, n).await {
		warn!(tn_id = %tn_id, kind = %kind, error = %e, "notify failed");
	}
}

/// The registered notifier, `None` in tests and minimal builds.
fn notifier(app: &App) -> Option<&Arc<dyn Notifier>> {
	app.ext::<Arc<dyn Notifier>>().ok()
}

/// [`notify`] for callers that must not lose the notification: the notifier's error is
/// returned. `Ok(())` when no notifier is registered.
pub async fn try_notify(app: &App, tn_id: TnId, n: NewNotification) -> ClResult<()> {
	let Some(notifier) = notifier(app) else {
		debug!(tn_id = %tn_id, kind = %n.kind, "no notifier registered, notification dropped");
		return Ok(());
	};
	notifier.notify(app, tn_id, n).await
}

/// `system.task`: a background task (`maintenance`, `gc`, `resync`, `reindex`) finished,
/// grouped per task.
pub async fn notify_system_task(
	app: &App,
	tn_id: TnId,
	task: &str,
	ok: bool,
	summary: Option<String>,
) {
	let mut data = serde_json::json!({ "task": task, "ok": ok });
	if let Some(summary) = summary {
		data["summary"] = summary.into();
	}
	let group_key = Some(format!("task:{task}").into());
	notify(app, tn_id, NewNotification::system("system.task", data, group_key)).await;
}

/// The source of `ref_` was withdrawn (FSHR:DEL, CONN request withdrawn, INVT withdrawn):
/// archive its notifications with `{"revoked": true}`. Same no-notifier and error handling
/// as [`notify`].
pub async fn revoke(app: &App, tn_id: TnId, ref_: &str) {
	let Some(notifier) = notifier(app) else {
		debug!(tn_id = %tn_id, ref_ = %ref_, "no notifier registered, revoke dropped");
		return;
	};
	if let Err(e) = notifier.revoke(app, tn_id, ref_).await {
		warn!(tn_id = %tn_id, ref_ = %ref_, error = %e, "notification revoke failed");
	}
}

/// Revoke the notification of the action a keyed `<type>:DEL` just withdrew. The inbound
/// store supersedes the keyed original to status 'D' before hooks run, so that is the newest
/// non-DEL 'D' row matching the key fields (`issuer` `None` = any issuer, e.g. a community
/// withdrawing an INVT; a moderator's withdrawal must be issued as the community to clear the
/// invitee's notification). Best effort: a failed lookup revokes nothing.
pub async fn revoke_latest_action(
	app: &App,
	tn_id: TnId,
	typ: &str,
	issuer: Option<&str>,
	subject: Option<&str>,
	audience: Option<&str>,
) {
	let opts = cloudillo_types::meta_adapter::ListActionOptions {
		typ: Some(vec![typ.to_string()]),
		issuer: issuer.map(str::to_string),
		subject: subject.map(|s| vec![s.to_string()]),
		audience: audience.map(str::to_string),
		status: Some(vec!["D".to_string()]),
		exclude_sub_typ: Some(Box::new(["DEL".into()])),
		limit: Some(1),
		..Default::default()
	};
	if let Ok(rows) = app.meta_adapter.list_actions(tn_id, &opts).await
		&& let Some(orig) = rows.into_iter().next()
	{
		revoke(app, tn_id, &orig.action_id).await;
	}
}

// vim: ts=4
