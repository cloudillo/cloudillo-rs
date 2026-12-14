// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! `GET /api/me/summary` — one status read per node for the caller (own token or a proxy
//! token on a community node), replacing the shell's per-node list probes. Every field is
//! gated here; an absent field means "not applicable to this caller".

use axum::{Json, extract::State};
use serde::{Deserialize, Serialize, de::IntoDeserializer};

use cloudillo_core::{IdTag, channels::viewer_flags, extract::Auth};
use cloudillo_types::extract::Query;
use cloudillo_types::meta_adapter::{
	self, ListActionOptions, ListReaderStateOptions, NotificationCounts, ProfileType, ReaderState,
};
use cloudillo_types::types::{ApiResponse, ApiTime};

use crate::prelude::*;

/// Cap of every count but `notifications` (the client shows "99+").
const CAP: i64 = 99;

/// `?since=feed:<RFC 3339>[,<key>:<RFC 3339>…]`: one comma list, each item split on its
/// first `:` (the timestamp has colons of its own).
///
/// The watermark is exclusive and whole-second: store the time the feed was last viewed, not
/// `latestAt` (re-sending `latestAt` drops posts received later in that same second).
#[derive(Debug, Deserialize)]
pub struct SummaryQuery {
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	pub since: Option<Vec<String>>,
}

/// New rows of one `since` area after its watermark.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
	/// Visible matching rows, capped at [`CAP`]
	pub count: i64,
	/// Received time of the newest matching row; absent when `count` is 0
	#[serde(skip_serializing_if = "Option::is_none")]
	pub latest_at: Option<ApiTime>,
}

/// Pending CONN requests to a community node, by issuer type.
#[derive(Debug, Serialize)]
pub struct ConnRequests {
	/// From persons; moderator and up
	#[serde(skip_serializing_if = "Option::is_none")]
	pub members: Option<i64>,
	/// From communities; leader only
	#[serde(skip_serializing_if = "Option::is_none")]
	pub partners: Option<i64>,
}

/// `activity`, keyed by `since` area; only `feed` today.
#[derive(Debug, Serialize)]
pub struct ActivityMap {
	pub feed: Activity,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeSummary {
	/// Present when `since` has a `feed` item; other keys are skipped
	#[serde(skip_serializing_if = "Option::is_none")]
	pub activity: Option<ActivityMap>,
	/// Pending SUBS knocks the caller can answer; community tenants only
	#[serde(skip_serializing_if = "Option::is_none")]
	pub knocks: Option<i64>,
	/// As `GET /api/notifications/count`; the owner, or a community moderator and up
	#[serde(skip_serializing_if = "Option::is_none")]
	pub notifications: Option<NotificationCounts>,
	/// Community tenants only, moderator and up
	#[serde(skip_serializing_if = "Option::is_none")]
	pub conn_requests: Option<ConnRequests>,
	/// Conversations with anything unread, as the shell's Messages badge counts them;
	/// the tenant owner only
	#[serde(skip_serializing_if = "Option::is_none")]
	pub unread_conversations: Option<i64>,
}

/// `GET /api/me/summary` — auth only; each field enforces its own tier.
pub async fn get_me_summary(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Query(q): Query<SummaryQuery>,
) -> ClResult<Json<ApiResponse<MeSummary>>> {
	let viewer = viewer_flags(Some(&auth), &tenant_id_tag);
	let community = app.meta_adapter.read_tenant(tn_id).await?.typ == ProfileType::Community;
	let list =
		|opts| crate::handler::list_actions_for(&app, tn_id, &tenant_id_tag, Some(&auth), opts);
	let mut out = MeSummary::default();

	let feed_since = q.since.unwrap_or_default().into_iter().find(|item| item.starts_with("feed:"));
	if let Some(item) = feed_since {
		let ts = item.split_once(':').map_or("", |(_, ts)| ts);
		let since = ApiTime::deserialize(ts.into_deserializer()).map_err(
			|_: serde::de::value::Error| Error::ValidationError(format!("invalid since: {item}")),
		)?;
		// The shell's old feed probe: on a community node its own audience, on the own node the
		// merged home feed (with its hidden-community exclusion).
		let feed = || ListActionOptions {
			typ: Some(vec!["POST".into(), "REPOST".into()]),
			status: Some(vec!["A".into()]),
			audience: community.then(|| tenant_id_tag.to_string()),
			created_after: Some(since),
			exclude_own_issuer: Some(true),
			sort: Some("received".into()),
			..Default::default()
		};
		let count = cap(list(ListActionOptions { count: Some(true), ..feed() })
			.await?
			.total
			.unwrap_or(0));
		let latest_at = if count > 0 {
			let newest =
				ListActionOptions { limit: Some(1), sort_dir: Some("desc".into()), ..feed() };
			list(newest).await?.data.first().map(|a| a.received_at.unwrap_or(a.created_at))
		} else {
			None
		};
		out.activity = Some(ActivityMap { feed: Activity { count, latest_at } });
	}

	if community {
		// `list_actions` narrows `C` SUBS to the caller's moderated groups below moderator.
		let knocks = ListActionOptions {
			typ: Some(vec!["SUBS".into()]),
			status: Some(vec!["C".into()]),
			count: Some(true),
			..Default::default()
		};
		out.knocks = Some(cap(list(knocks).await?.total.unwrap_or(0)));
	}

	// `inbox_roles` admits any community member; the moderator tier is checked here.
	if viewer.is_tenant || (community && viewer.is_moderator) {
		let roles =
			cloudillo_push::handler::inbox_roles(&app, tn_id, &tenant_id_tag, &auth, false).await?;
		out.notifications =
			Some(app.meta_adapter.count_notifications(tn_id, roles.as_deref()).await?);
	}

	if community && viewer.is_moderator {
		// One 200-row page; a split beyond that undercounts, both capped at 99 anyway.
		// Read past the visibility guard: CONNs are direct (no visibility), which hides them
		// from a moderator; the tier is checked above and only counts leave.
		let conn = ListActionOptions {
			typ: Some(vec!["CONN".into()]),
			audience: Some(tenant_id_tag.to_string()),
			status: Some(vec!["C".into(), "P".into()]),
			limit: Some(200),
			..Default::default()
		};
		let rows = app.meta_adapter.list_actions(tn_id, &conn).await?;
		let partners = rows.iter().filter(|a| a.issuer.typ == ProfileType::Community).count();
		out.conn_requests = Some(ConnRequests {
			members: Some(cap(rows.len() - partners)),
			partners: viewer.is_leader.then(|| cap(partners)),
		});
	}

	if viewer.is_tenant {
		out.unread_conversations = Some(unread_conversations(&app, tn_id).await?);
	}

	Ok(Json(ApiResponse::new(out)))
}

fn cap(n: impl TryInto<i64>) -> i64 {
	n.try_into().unwrap_or(CAP).min(CAP)
}

/// `P:MSG` / `A:CONV` reader-state rows the Messages badge counts, capped at [`CAP`].
async fn unread_conversations(app: &App, tn_id: TnId) -> ClResult<i64> {
	const PAGE: u32 = 200;
	// 5-page bound; a counted SQL query if tenants exceed it
	const MAX_PAGES: usize = 5;
	let mut opts = ListReaderStateOptions {
		kinds: vec!["P:MSG".into(), "A:CONV".into()],
		limit: PAGE,
		..Default::default()
	};
	let mut n = 0;
	for _ in 0..MAX_PAGES {
		let rows = app.meta_adapter.list_reader_state(tn_id, &opts).await?;
		n += cap(rows.iter().filter(|r| counts_unread(r)).count());
		let Some(last) = rows.last().filter(|_| n < CAP && rows.len() == PAGE as usize) else {
			break;
		};
		opts.cursor = Some((
			last.last_at.unwrap_or(last.created_at).into(),
			last.kind.clone(),
			last.ref_.clone(),
		));
	}
	Ok(n.min(CAP))
}

/// The shell badge rule (`readerStateFields` + `useConversationUnread`): unread count or flag,
/// zeroed while muted (`mentions` / `none`; an expired mute already reads as `None`) unless
/// mentioned since the last read. Archived rows count.
fn counts_unread(r: &ReaderState) -> bool {
	let unread = r.unread.unwrap_or(0) > 0 || r.unread_flag;
	let muted = matches!(r.notify, Some('T' | 'M'));
	let mentioned = r.mentioned_at.is_some_and(|m| r.read_at.is_none_or(|read| m.0 > read.0));
	unread && (!muted || mentioned)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn rs(unread: i64, flag: bool, notify: Option<char>, mentioned: bool) -> ReaderState {
		ReaderState {
			kind: "P:MSG".into(),
			ref_: "bob.test".into(),
			read_at: Some(ApiTime(10)),
			last_at: None,
			last_id: None,
			unread: Some(unread),
			mentioned_at: mentioned.then_some(ApiTime(20)),
			notify,
			notify_until: None,
			pinned: false,
			archived: false,
			ignore_all: false,
			unread_flag: flag,
			created_at: ApiTime(0),
			updated_at: ApiTime(0),
			profile: None,
			action: None,
			last: None,
		}
	}

	#[test]
	fn badge_rule() {
		assert!(counts_unread(&rs(2, false, None, false)));
		assert!(counts_unread(&rs(0, true, Some('W'), false)));
		assert!(!counts_unread(&rs(0, false, None, true)));
		assert!(!counts_unread(&rs(3, false, Some('T'), false)));
		assert!(!counts_unread(&rs(3, false, Some('M'), false)));
		assert!(counts_unread(&rs(3, false, Some('M'), true)));
	}
}

// vim: ts=4
