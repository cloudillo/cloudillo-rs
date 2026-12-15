// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Federated history sync: pull a bounded tail of a peer's recent broadcast actions
//! when a new federation link forms (FLLW or CONN reaching Connected).
//!
//! The receiver fetches `GET /api/outbox` from the peer, then re-ingests each
//! returned token through the existing inbound-action pipeline. Action JWTs are
//! recipient-agnostic; `action_id = hash(token)` makes ingestion idempotent.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use cloudillo_core::scheduler::{RetryPolicy, Task, TaskId};
use cloudillo_types::hasher::hash;

use crate::dsl::DslEngine;
use crate::post_store::Origin;
use crate::prelude::*;
use crate::process::{process_inbound_action_token, token_supported};

/// Default age window in days when the setting is unset
const DEFAULT_SINCE_DAYS: i64 = 30;
/// Default item limit when the setting is unset
const DEFAULT_LIMIT: i64 = 10;

// Short retry window: a 403 or network error right after FLLW/CONN is usually transient. Backoffs
// of ~10s, 20s, 40s, 80s, 160s land the attempts at ~10/30/70/150/310s, so the final attempt falls
// past `HISTORY_GIVE_UP_SECS` and a peer still answering 403 then is dropped quietly.
const HISTORY_RETRY_BACKOFF: (u64, u64) = (10, 300);
const HISTORY_RETRIES: u16 = 5;
const HISTORY_GIVE_UP_SECS: i64 = 300;

#[derive(Debug, Deserialize)]
struct OutboxResponse {
	#[serde(default)]
	items: Vec<OutboxItem>,
}

/// Wire shape from the peer's `GET /api/outbox` endpoint. Same envelope shape
/// as the `/inbox` payload: `token` is the primary action and `related`
/// carries dependent tokens that the receiver pre-stores as inbound actions
/// linked to the primary. The primary's post-store hook then processes them
/// via the standard `process_related_actions` pipeline.
///
/// For audience-bridge items the primary is an APRV (by the wall owner) and
/// `related` carries the bridged 3rd-party post plus a freshly-minted STAT.
#[derive(Debug, Deserialize)]
struct OutboxItem {
	/// Optional so one malformed item is skipped (and counted) instead of failing the page.
	#[serde(default)]
	token: Option<String>,
	#[serde(default)]
	related: Vec<String>,
}

/// Wraps the outbox response in the standard ApiResponse envelope.
#[derive(Debug, Deserialize)]
struct OutboxApiResponse {
	data: OutboxResponse,
}

/// Pulls the recent broadcast tail from a freshly federated peer and ingests it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryFetchTask {
	pub tn_id: TnId,
	pub peer_id_tag: Box<str>,
	/// A 403 before this time is retried (the peer may not have recorded the link yet); after
	/// it, the peer refuses us for good and the task drops. `None` (older tasks) drops at once.
	#[serde(default)]
	pub give_up_at: Option<Timestamp>,
}

impl HistoryFetchTask {
	pub fn new(tn_id: TnId, peer_id_tag: Box<str>) -> Arc<Self> {
		let give_up_at = Some(Timestamp::from_now(HISTORY_GIVE_UP_SECS));
		Arc::new(Self { tn_id, peer_id_tag, give_up_at })
	}

	/// Whether a 403 at `now` is retried: only before `give_up_at`.
	fn retry_on_403(&self, now: Timestamp) -> bool {
		self.give_up_at.is_some_and(|t| t > now)
	}
}

/// Schedule a history backfill from a freshly federated peer.
/// Fire-and-forget: logs on enqueue failure, never breaks the calling flow.
/// The scheduler key dedups concurrent enqueues across the multiple branches
/// that may fire for one logical connection (CONN on_receive + on_accept,
/// CONN-ACC + a follow-up FLLW, etc.).
pub(crate) async fn schedule_history_sync(app: &App, tn_id: TnId, peer_id_tag: &str) {
	debug!("Scheduling history sync from {}", peer_id_tag);
	let key = format!("history_sync:{}:{}", tn_id.0, peer_id_tag);
	let task = HistoryFetchTask::new(tn_id, peer_id_tag.into());
	if let Err(e) = app
		.scheduler
		.task(task)
		.key(key)
		.with_retry(RetryPolicy::new(HISTORY_RETRY_BACKOFF, HISTORY_RETRIES))
		.now()
		.await
	{
		warn!("Failed to enqueue history sync from {}: {}", peer_id_tag, e);
	}
}

#[async_trait]
impl Task<App> for HistoryFetchTask {
	fn kind() -> &'static str {
		"action.history_sync"
	}

	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		let task: HistoryFetchTask = serde_json::from_str(ctx)?;
		Ok(Arc::new(task))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(serde_json::to_string(self)?)
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		debug!("→ HISTORY_SYNC: tenant={} peer={}", self.tn_id, self.peer_id_tag);

		let since_days = app
			.settings
			.get_int(self.tn_id, "federation.history_sync.since_days")
			.await
			.unwrap_or(DEFAULT_SINCE_DAYS)
			.max(0);
		let limit = app
			.settings
			.get_int(self.tn_id, "federation.history_sync.limit")
			.await
			.unwrap_or(DEFAULT_LIMIT)
			.max(0);

		if limit == 0 {
			debug!("history_sync: limit=0, nothing to do");
			return Ok(());
		}

		let now = Timestamp::now().0;
		let since = now.saturating_sub(since_days.saturating_mul(86400));
		let path =
			format!("/outbox?createdAfter={}&limit={}", Timestamp(since).to_iso_string(), limit);

		let response: OutboxApiResponse =
			match app.request.get(self.tn_id, &self.peer_id_tag, &path).await {
				Ok(r) => r,
				Err(Error::PermissionDenied) => {
					// Right after FLLW/CONN a 403 usually means the peer's inbox has not processed
					// our action yet (it answers 201 first): retry until `give_up_at`, then drop.
					if !self.retry_on_403(Timestamp::now()) {
						debug!(peer = %self.peer_id_tag, "history_sync: peer denied outbox");
						return Ok(());
					}
					debug!(
						peer = %self.peer_id_tag,
						"history_sync: peer denied outbox (not yet federated), will retry"
					);
					return Err(Error::ServiceUnavailable(
						"peer has not recorded the federation link yet".into(),
					));
				}
				Err(e) => return Err(e),
			};
		let items = response.data.items;

		info!("← HISTORY_SYNC: peer={} received {} items", self.peer_id_tag, items.len());

		let dsl = app.ext::<Arc<DslEngine>>()?;
		let mut skipped_unsupported = 0usize;
		for item in items {
			// Strict known-check before anything is stored: no token, an undecodable one, an
			// unknown type/subtype or `crit` name skips the item, never the page.
			let Some(token) = item.token.filter(|t| token_supported(dsl, t)) else {
				skipped_unsupported += 1;
				continue;
			};
			// Mirror the `/inbox` envelope: pre-store every related token as an
			// inbound action linked to the primary BEFORE processing the primary.
			// `process_inbound_action_token` then internally drives
			// `process_related_actions`, which pulls these pre-stored tokens and
			// runs them; only the primary's own declared subject takes the
			// `process_preapproved_action_token` path, everything else goes through
			// the full inbound check. This makes history-sync ingestion the same
			// protocol as inbox ingestion, including the audience-bridge case where
			// the primary is an APRV that approves a 3rd-party post in `related`.
			let primary_id = hash("a", token.as_bytes());
			// Same cap as `/api/inbox`, and for the same reason: every stored related
			// token costs a potential outbound key fetch, and this bundle came from a
			// peer-controlled response body. Skip the item rather than abort the sync —
			// unlike the inbox route there is no request to reject, and one hostile
			// item must not stall the rest of the tail.
			if item.related.len() > crate::handler::MAX_RELATED_TOKENS {
				warn!(
					peer_id_tag = %self.peer_id_tag,
					primary_id = %primary_id,
					count = item.related.len(),
					"history_sync: related token bundle over cap, skipping item"
				);
				continue;
			}
			for related_token in &item.related {
				let related_id = hash("a", related_token.as_bytes());
				// Same filter as `/api/inbox`: an unsupported related token is dropped, the
				// primary proceeds.
				if !token_supported(dsl, related_token) {
					debug!(related_id = %related_id, "history_sync: skipping unsupported related");
					continue;
				}
				// `create_inbound_action` is `INSERT OR IGNORE` on
				// (tn_id, action_id), so re-firing the same history sync
				// (retry, overlapping schedules) is idempotent — duplicates
				// are silently ignored, never surfaced as UNIQUE errors.
				if let Err(e) = app
					.meta_adapter
					.create_inbound_action(
						self.tn_id,
						&related_id,
						related_token,
						Some(&primary_id),
					)
					.await
				{
					warn!(
						related_id = %related_id,
						primary_id = %primary_id,
						error = %e,
						"history_sync: pre-store related failed (non-duplicate error)"
					);
				}
			}

			debug!("→ ingesting primary {}", primary_id);
			// No client address, deliberately: this is a tenant-initiated *outbound* sync we
			// asked for, not an unauthenticated inbound POST, so there is nobody to charge
			// proof of work or a rate-limit penalty to. Backfill: a replay runs no live,
			// notify or propagate effect.
			if let Err(e) = process_inbound_action_token(
				app,
				self.tn_id,
				&primary_id,
				&token,
				false,
				None,
				Origin::Backfill,
			)
			.await
			{
				warn!(
					primary_id = %primary_id,
					error = %e,
					"history_sync: primary ingest failed"
				);
			}
		}

		if skipped_unsupported > 0 {
			warn!(
				peer_id_tag = %self.peer_id_tag,
				skipped_unsupported,
				"history_sync: skipped items with a missing or unsupported token"
			);
		}

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn retry_on_403_only_before_give_up() {
		let task =
			|give_up_at| HistoryFetchTask { tn_id: TnId(1), peer_id_tag: "p".into(), give_up_at };
		let now = Timestamp::now();
		assert!(!task(None).retry_on_403(now));
		assert!(task(Some(Timestamp(now.0 + 60))).retry_on_403(now));
		assert!(!task(Some(Timestamp(now.0 - 60))).retry_on_403(now));
	}
}

// vim: ts=4
