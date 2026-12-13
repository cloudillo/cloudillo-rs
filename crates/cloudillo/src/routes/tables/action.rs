// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! `/api/actions/**`, `/api/inbox*`, `/api/outbox`, `/api/reader-state/**`.
//!
//! ## Method matrix
//!
//! | Path | GET | POST | PUT | PATCH | DELETE |
//! |---|---|---|---|---|---|
//! | `/api/actions`                        | `list_public()` ᴳ | `create()` ᶜ | | | |
//! | `/api/actions/{id}`                   | `read()` ᴬ | | | `write()` ᶜ | `write()` ᶜ |
//! | `/api/actions/{id}/publish`           | | `write()` ᶜ | | | |
//! | `/api/actions/{id}/cancel`            | | `write()` ᶜ | | | |
//! | `/api/actions/{id}/accept`            | | `moderate()` ᴱ | | | |
//! | `/api/actions/{id}/reject`            | | `moderate()` ᴱ | | | |
//! | `/api/actions/{id}/user-data`         | | | | `reader_state()` ᴱ | |
//! | `/api/actions/verify`                 | | `reader_state()` ᴱ | | | |
//! | `/api/reader-state`                   | `reader_state()` ᴱ | | | | |
//! | `/api/reader-state/{kind}/{ref}`      | | | | `reader_state()` ᴱ | |
//! | `/api/outbox`                         | `reader_state()` ᴱ | | | | |
//! | `/api/inbox`                          | | `inbox()` ᶠ | | | |
//! | `/api/inbox/sync`                     | | `inbox()` ᶠ | | | |
//!
//! ᴬ public surface (`optional_auth`) but ABAC-guarded, ᴳ public + rate-limited
//! only, ᶠ public under the `"federation"` bucket + a raised body limit,
//! ᶜ auth + ABAC, ᴱ auth only — handler self-enforces. The guard on each fn is
//! in `routes/protected.rs` / `routes/public.rs`.
//!
//! `/api/actions/{id}` spans two guards: `GET` is a public ABAC read,
//! `PATCH`/`DELETE` are protected ABAC writes. They cannot be chained.

use axum::{
	Router,
	routing::{delete, get, patch, post},
};

use crate::prelude::*;
use cloudillo_action::handler;

/// Action creation, gated by `check_perm_create("action", "create")` for
/// quota/tier checking. Collection-level — `check_perm_create` takes no `Path`.
pub(crate) fn create() -> Router<App> {
	Router::new().route("/api/actions", post(handler::post_action))
}

/// Action mutation and moderation, gated by `check_perm_action("write")`.
///
/// Every route here **must** capture the action id as `{id}` — the guard
/// reads it by name. Other captures are ignored.
pub(crate) fn write() -> Router<App> {
	Router::new()
		.route("/api/actions/{id}", delete(handler::delete_action).patch(handler::patch_action))
		.route("/api/actions/{id}/publish", post(handler::publish_draft))
		.route("/api/actions/{id}/cancel", post(handler::cancel_scheduled))
}

/// Inbox moderation — authentication only, the handlers self-enforce.
///
/// Deliberately out of [`write`]: `check_perm_action("write")` reads `ActionAttrs`, which
/// maps `owner_id_tag` to the *tenant* and carries no `access_level`, so
/// `abac::check_default_rules` admits only `leader` or the tenant account — 403'ing the
/// community moderator these endpoints exist for. Widening ABAC instead would change
/// authorization for every action in the system.
///
/// Both handlers run the complete pair before touching anything:
/// `ownership::accept_applicable` (is this resolvable in this tenant's inbox?) then
/// `ownership::accept_authority` (moderator of the tenant, or the profile it is addressed
/// to).
pub(crate) fn moderate() -> Router<App> {
	Router::new()
		.route("/api/actions/{id}/accept", post(handler::post_action_accept))
		.route("/api/actions/{id}/reject", post(handler::post_action_reject))
}

/// The reader's own state — authentication only, no ABAC guard.
///
/// - `/api/reader-state`: the reader's own follow state (read watermark, notify
///   level, pin/archive/…) on their own node; owner only — the handlers check;
/// - `/api/actions/verify`: token verification with this node's cached keys
///   (owner only — the handler checks; it spends the tenant's outbound budget);
/// - `/api/actions/{id}/user-data`, `/api/actions/user-data`: the owner's private stars,
///   kept on the reader's home node (owner only — the handler checks);
/// - `/api/outbox`: federation history sync (peer-initiated pull). Auth is
///   enforced by the `Auth` extractor; non-related peers are rejected with an
///   empty list inside the handler before any action query runs.
pub(crate) fn reader_state() -> Router<App> {
	Router::new()
		.route("/api/reader-state", get(handler::list_reader_state))
		.route("/api/reader-state/{kind}/{ref}", patch(handler::patch_reader_state))
		.route("/api/actions/verify", post(handler::post_verify_tokens))
		.route("/api/actions/user-data", get(handler::get_action_user_data))
		.route("/api/actions/{id}/user-data", patch(handler::patch_action_user_data))
		.route("/api/outbox", get(handler::get_outbox))
}

/// Action reads, gated by `check_perm_action("read")` with a guest
/// (OptionalAuth) context. Every route here must capture the action id as
/// `{id}`.
pub(crate) fn read() -> Router<App> {
	Router::new().route("/api/actions/{id}", get(handler::get_action_by_id))
}

/// Federation inbox — unauthenticated peers POST signed action tokens.
///
/// Attack surface: spam, malicious payloads, resource exhaustion. Mounted under
/// `upload_body_limit()` then the `"federation"` bucket: payloads carry signed
/// action tokens plus their related tokens, and a thread backfill can exceed the
/// 1 MiB global cap.
pub(crate) fn inbox() -> Router<App> {
	Router::new()
		.route("/api/inbox", post(handler::post_inbox))
		.route("/api/inbox/sync", post(handler::post_inbox_sync))
}

/// Unauthenticated action listing; visibility is checked inside the handler.
/// Mounted under the `"general"` rate-limit bucket.
pub(crate) fn list_public() -> Router<App> {
	Router::new().route("/api/actions", get(handler::list_actions))
}

#[cfg(test)]
mod tests {
	/// `/accept` and `/reject` must stay off the `check_perm_action("write")` tier.
	///
	/// `ActionAttrs::get` maps `owner_id_tag` to the tenant and carries no `access_level`,
	/// so `abac::check_default_rules` admits only `leader` or the tenant account — a
	/// community moderator is 403'd before `accept_authority` ever runs, and its
	/// `is_moderator` branch is dead. Moving these back into `write()` for tidiness
	/// silently kills community moderation again; the handlers self-enforce instead.
	///
	/// Source scanning because axum's `Router` does not expose its route set — the same
	/// reason `tables::tests::every_table_fn_is_registered_and_mounted` reads source.
	#[test]
	fn inbox_moderation_is_not_on_the_abac_write_tier() {
		let src = include_str!("action.rs");
		let (_, rest) = src.split_once("pub(crate) fn write()").expect("write() exists");
		let (write_body, _) = rest.split_once("\n}").expect("write() body is delimited");

		for route in ["/accept", "/reject"] {
			assert!(
				!write_body.contains(route),
				"{route} is back under check_perm_action(\"write\") — read this test's doc"
			);
		}

		// ...and they are mounted somewhere, so the check above cannot pass by deletion.
		let (_, rest) = src.split_once("pub(crate) fn moderate()").expect("moderate() exists");
		let (moderate_body, _) = rest.split_once("\n}").expect("moderate() body is delimited");
		assert!(moderate_body.contains("/accept") && moderate_body.contains("/reject"));
	}
}

// vim: ts=4
