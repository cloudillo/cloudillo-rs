// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Unified post-storage action processing
//!
//! This module provides a shared abstraction for processing actions after they are stored,
//! handling common operations like hook execution, WebSocket forwarding, subscriber fan-out,
//! and delivery scheduling for both outbound (local) and inbound (federated) actions.

use std::sync::Arc;

use cloudillo_core::scheduler::RetryPolicy;
use cloudillo_types::meta_adapter::{self, AttachmentView, ProfileStatus};

use crate::{
	delivery::ActionDeliveryTask,
	dsl::DslEngine,
	fanout::{maybe_relay_child_to_subscribers, schedule_subscriber_fanout},
	forward, helpers,
	hooks::{HookContext, HookType},
	prelude::*,
	subject_ref::{SubjectRef, parse_subject_ref},
};

/// How an inbound action reached us: pushed live (`/api/inbox`, `/api/inbox/sync`) or
/// replayed from a peer's outbox by history sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Origin {
	#[default]
	Live,
	Backfill,
}

impl Origin {
	/// Live = every side effect; Backfill = state only (no WS, no notification, no
	/// propagation of a replayed action).
	pub fn effects(self) -> Effects {
		match self {
			Self::Live => Effects::ALL,
			Self::Backfill => Effects { state: true, live: false, notify: false, propagate: false },
		}
	}
}

/// Side-effect classes a processing run may perform. Helpers take it as a required
/// argument and return early when their class is off.
#[expect(clippy::struct_excessive_bools, reason = "independent side-effect classes")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effects {
	/// DB writes, profile sync, attachment fetch, search indexing.
	pub state: bool,
	/// WebSocket forwards to the tenant's sessions.
	pub live: bool,
	/// Push and email notifications.
	pub notify: bool,
	/// Anything that emits, relays or fans out actions to other nodes.
	pub propagate: bool,
}

impl Effects {
	pub const ALL: Self = Self { state: true, live: true, notify: true, propagate: true };
}

/// Direction-specific processing context
#[derive(Debug, Clone)]
pub enum ProcessingContext {
	/// Locally created action going out
	Outbound {
		/// Temporary ID for WebSocket correlation (@a_id)
		temp_id: Option<Box<str>>,
	},
	/// Federated action received from remote
	Inbound {
		/// Client address for rate limiting and hooks
		client_address: Option<String>,
		/// Whether to process synchronously (for IDP:REG)
		is_sync: bool,
		/// True when this action arrived pre-approved (a related token under an
		/// owner-vouched APRV — `skip_permission_check`). Read by gating hooks
		/// (e.g. `subs::on_receive`) to accept a relayed copy they'd otherwise reject.
		pre_approved: bool,
		/// A fresh primary token (`process` step 2b): step 6 runs the issuer's throttled
		/// contact refresh instead of a plain `ensure_profile`.
		fresh_contact: bool,
		/// Live push or history-sync backfill; decides [`Effects`].
		origin: Origin,
	},
}

impl ProcessingContext {
	pub fn is_outbound(&self) -> bool {
		matches!(self, Self::Outbound { .. })
	}

	pub fn is_inbound(&self) -> bool {
		matches!(self, Self::Inbound { .. })
	}

	pub fn temp_id(&self) -> Option<&str> {
		match self {
			Self::Outbound { temp_id } => temp_id.as_deref(),
			Self::Inbound { .. } => None,
		}
	}

	/// Outbound and live inbound: all effects. Backfill: state only.
	pub fn effects(&self) -> Effects {
		match self {
			Self::Outbound { .. } => Effects::ALL,
			Self::Inbound { origin, .. } => origin.effects(),
		}
	}

	pub fn client_address(&self) -> Option<&str> {
		match self {
			Self::Outbound { .. } => None,
			Self::Inbound { client_address, .. } => client_address.as_deref(),
		}
	}
}

/// Result of post-store processing
pub struct PostStoreResult {
	/// Hook result value (for sync processing)
	pub hook_result: Option<serde_json::Value>,

	/// Resting status declared by the hook, or `'C'` for an unapproved inbound action of an
	/// approvable type that is not `never_held`, held for moderation (`None` = default `'A'`).
	///
	/// Propagated to the caller so the inbound pipeline can write the
	/// action's final status once, after the full post-store pipeline
	/// succeeds, instead of unconditionally activating to `'A'`.
	pub status: Option<char>,

	/// Inbound forwards are deferred to the caller (run after the authoritative
	/// status write) so the WS push — and any client refetch — sees the
	/// activated row, not the transient 'V'. `false` for outbound (forwarded
	/// inline here) and for aborted hooks (never forwarded).
	pub ws_forward_deferred: bool,

	/// Notification declared by the hook; the inbound pipeline delivers it after the
	/// resting-status write.
	pub notify: Option<cloudillo_core::notify::NewNotification>,

	/// The approval as applied: `Held` only if the row rests at `'C'` by the hold, `Approved` only
	/// if the approval took effect (the caller mints the APRV once the row rests at `'A'`), else
	/// `Active`, also when a hook declared its own status.
	pub approval: Approval,
}

struct HookExecutionResult {
	return_value: Option<serde_json::Value>,
	continue_processing: bool,
	status: Option<char>,
	notify: Option<cloudillo_core::notify::NewNotification>,
}

/// Unified post-storage action processing
///
/// This is the merge point for both outbound and inbound action flows.
/// Called AFTER:
/// - Outbound: attachments resolved, action_id generated, action finalized in DB
/// - Inbound: signature verified, permissions checked, action stored in DB
///
/// Processing steps:
/// 1. Execute hook (on_create for outbound, on_receive for inbound)
/// 2. Forward to WebSocket clients
/// 3. Fan-out to subscribers of subscribable parent chain
/// 4. Schedule delivery (with broadcast check for self-posting)
/// 5. Inbound: profile sync, push notifications
///
/// `approval` is the caller's `approve_or_hold` decision (`Active` for outbound). A held action
/// is held before step 3, so a held row is never vouched or fanned out.
pub async fn process_after_store(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::Action<Box<str>>,
	attachment_views: Option<&[AttachmentView]>,
	ctx: ProcessingContext,
	approval: Approval,
) -> ClResult<PostStoreResult> {
	let mut result = PostStoreResult {
		hook_result: None,
		status: None,
		ws_forward_deferred: false,
		notify: None,
		approval: Approval::Active,
	};
	let effects = ctx.effects();

	// 1. Execute hook (on_create for outbound, on_receive for inbound). A held action runs none:
	// its effects (counts, stats) wait for accept, which applies them (`post_action_accept`).
	let hook_exec = if approval == Approval::Held {
		HookExecutionResult {
			return_value: None,
			continue_processing: true,
			status: None,
			notify: None,
		}
	} else {
		execute_hook(app, tn_id, action, &ctx).await?
	};
	result.hook_result = hook_exec.return_value;
	// Capture the hook's resting status BEFORE the early-return check, so the
	// caller still sees it when a hook aborts further processing
	// (continue_processing == false, e.g. the CONN ignore arm).
	result.status = hook_exec.status;
	result.notify = hook_exec.notify;
	// Hold before fan-out: a held row ('C') is never vouched or fanned out. A hook resting status
	// ('D', 'C', ...) is never overridden by an approval. The decision was made before the store
	// (`approval`). Outbound always passes `Active`, so step 2's outbound forward is unaffected.
	result.approval = effective_approval(approval, result.status);
	match result.approval {
		Approval::Held => {
			// Pending moderation. Hidden from the feed (`hide_pending`) until accepted.
			result.status = Some(crate::status::CONFIRMATION);
			// The owner's (and moderators') inbox entry carrying Accept / Reject.
			if result.notify.is_none() {
				let content = action.content.as_deref().and_then(|c| serde_json::from_str(c).ok());
				result.notify = Some(cloudillo_core::notify::NewNotification {
					kind: "action.held".into(),
					ref_: Some(action.action_id.clone()),
					actor: Some(action.issuer_tag.clone()),
					for_role: Some("moderator".into()),
					data: serde_json::json!({
						"type": action.typ,
						"snippet": crate::helpers::content_snippet(content.as_ref()),
					}),
					group_key: None,
				});
			}
		}
		Approval::Approved(_) | Approval::Active => {}
	}

	if !hook_exec.continue_processing {
		return Ok(result);
	}

	// 2. Forward to WebSocket clients.
	//
	// The DB row is still 'V' (verifying) at this point — the action's resting
	// status is written once, after this pipeline, by the inbound caller
	// (process.rs). So pass the hook's declared resting status through and
	// stamp it onto the forwarded view, otherwise live WS notifications would
	// carry the transient 'V' and the client's notification filter
	// (status ∈ {C, N}) would drop them (e.g. an online invitee never sees the
	// badge). When the hook declared no status (None → default 'A'), the view
	// is forwarded as-is, matching pre-existing behavior for feed-type actions.
	// Outbound rows are already finalized here, so forward inline. Inbound rows
	// are still 'V' at this point — defer the forward to the caller, which runs
	// it after the authoritative status write (process.rs), so the pushed view
	// (and any client refetch) sees the activated row instead of the transient
	// 'V' that the shell feed would silently drop.
	if ctx.is_outbound() {
		forward_to_websocket(app, tn_id, action, attachment_views, &ctx, result.status).await;
	} else {
		result.ws_forward_deferred = true;
	}

	// 3. Fan-out to subscribers of the subscribable parent chain.
	//
	// When this is an accepted child of a `relay_children` container we own, mint
	// an owner-signed APRV vouching it; the APRV's own fan-out then federates the
	// child to every member pre-approved, so suppress the raw fan-out here. Gate on
	// the hook's resting status — a rejected child (e.g. a stranger SUBS at 'D')
	// must never be vouched.
	let accepted = result.status.is_none_or(|s| s == crate::status::ACTIVE);
	let vouched = accepted && maybe_relay_child_to_subscribers(app, tn_id, action, effects).await?;
	let fanout_recipients = if vouched || matches!(result.approval, Approval::Held) {
		Vec::new()
	} else {
		schedule_subscriber_fanout(
			app,
			tn_id,
			&action.action_id,
			action.parent_id.as_deref(),
			action.subject.as_deref(),
			&action.issuer_tag,
			effects,
		)
		.await?
	};

	// 4. Schedule delivery (with broadcast check)
	schedule_delivery(app, tn_id, action, &fanout_recipients, &ctx).await?;

	// 5. Sync involved profiles for inbound actions. Only accepted actions get here: refused or
	// blocked senders never trigger a fetch. A fresh primary token (`fresh_contact`) refreshes
	// the issuer through `refresh_on_contact` (throttled to 24h; it ensures unknown peers too).
	// Everyone else goes through `ensure_profile`, a no-op for known peers that never lifts a
	// suspension (replayed, related and bridged tokens prove nothing). Spawned to keep the
	// inbound pipeline off the remote /me round-trip.
	//
	// Why issuer, audience and an identity subject: bridged actions arrive with
	// strangers as issuer (e.g. a 3rd-party POST forwarded via a tenant's APRV —
	// the tenant is known locally but the original author isn't). Audience is
	// included for completeness when a federated action carries a non-self
	// audience not covered by CONN/FLLW hooks. An identity-typed subject
	// (`@<id_tag>`, e.g. the community an INVT invites into) is a third involved
	// profile no hook ensures; syncing it here populates the `subjectProfile`
	// LEFT JOIN so name + avatar resolve for every surface (inbox, feed,
	// onboarding) instead of rendering as "Unknown".
	if ctx.is_inbound() {
		let tenant_tag: Option<Box<str>> =
			app.meta_adapter.read_tenant(tn_id).await.ok().map(|t| t.id_tag);

		let is_tenant = |t: &str| tenant_tag.as_deref() == Some(t);
		let fresh = matches!(ctx, ProcessingContext::Inbound { fresh_contact: true, .. });
		let contact = (fresh && !is_tenant(&action.issuer_tag)).then(|| action.issuer_tag.clone());
		let mut targets: Vec<Box<str>> = Vec::new();
		if !is_tenant(&action.issuer_tag) && contact.is_none() {
			targets.push(action.issuer_tag.clone());
		}
		if let Some(aud) = action.audience_tag.as_ref()
			&& !is_tenant(aud)
			&& aud.as_ref() != action.issuer_tag.as_ref()
			&& !targets.iter().any(|t| t.as_ref() == aud.as_ref())
		{
			targets.push(aud.clone());
		}
		if let Some(subject) = action.subject.as_ref()
			&& let Some(SubjectRef::Identity(id_tag)) = parse_subject_ref(subject.as_ref())
			&& !is_tenant(id_tag)
			&& id_tag != action.issuer_tag.as_ref()
			&& !targets.iter().any(|t| t.as_ref() == id_tag)
		{
			targets.push(id_tag.into());
		}

		if contact.is_some() || !targets.is_empty() {
			let app_ref = app.clone();
			tokio::spawn(async move {
				if let Some(issuer) = contact {
					cloudillo_core::refresh_on_contact(&app_ref, tn_id, &issuer).await;
				}
				for id_tag in targets {
					if let Err(e) = cloudillo_core::ensure_profile(&app_ref, tn_id, &id_tag).await {
						debug!(id_tag = %id_tag, error = %e, "ensure_profile (inbound) failed");
					}
				}
			});
		}
	}

	Ok(result)
}

/// Execute DSL hook based on direction
async fn execute_hook(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::Action<Box<str>>,
	ctx: &ProcessingContext,
) -> ClResult<HookExecutionResult> {
	let dsl = app.ext::<Arc<DslEngine>>()?;

	let Some(resolved_type) = dsl.resolve_action_type(&action.typ, action.sub_typ.as_deref())
	else {
		return Ok(HookExecutionResult {
			return_value: None,
			continue_processing: true,
			status: None,
			notify: None,
		});
	};

	// Look up tenant's own id_tag (not the audience)
	let tenant = app.meta_adapter.read_tenant(tn_id).await?;

	// Use the separate sub_typ field if available, otherwise try to extract from combined type string
	let (action_type, subtype) = if action.sub_typ.is_some() {
		(action.typ.to_string(), action.sub_typ.as_ref().map(std::string::ToString::to_string))
	} else {
		helpers::extract_type_and_subtype(&action.typ)
	};

	let hook_type = if ctx.is_outbound() { HookType::OnCreate } else { HookType::OnReceive };

	let mut hook_context = HookContext::builder()
		.action_id(&*action.action_id)
		.action_type(&action_type)
		.subtype(subtype)
		.issuer(&*action.issuer_tag)
		.audience(action.audience_tag.as_ref().map(std::string::ToString::to_string))
		.parent(action.parent_id.as_ref().map(std::string::ToString::to_string))
		.subject(action.subject.as_ref().map(std::string::ToString::to_string))
		.content(action.content.as_ref().and_then(|s| serde_json::from_str(s).ok()))
		.attachments(
			action
				.attachments
				.as_ref()
				.map(|v| v.iter().map(std::string::ToString::to_string).collect()),
		)
		.created_at(format!("{}", action.created_at.0))
		.expires_at(action.expires_at.map(|ts| format!("{}", ts.0)))
		.tenant(tn_id, tenant.id_tag.to_string(), tenant.typ.as_str())
		.client_address(ctx.client_address().map(String::from))
		.pre_approved(matches!(ctx, ProcessingContext::Inbound { pre_approved: true, .. }))
		.effects(ctx.effects());

	hook_context = if ctx.is_outbound() { hook_context.outbound() } else { hook_context.inbound() };

	let hook_context = hook_context.build();

	// Always use execute_hook_with_result so the hook's resting `status`
	// (and return_value) propagate back — the inbound pipeline writes that
	// status once after post-store succeeds. Sync processing (IDP:REG)
	// surfaces hook errors to the caller; async processing swallows them and
	// continues (status stays None → default activation), matching prior
	// behavior.
	let is_sync = matches!(ctx, ProcessingContext::Inbound { is_sync: true, .. });
	match dsl.execute_hook_with_result(app, &resolved_type, hook_type, hook_context).await {
		Ok(result) => Ok(HookExecutionResult {
			return_value: result.return_value,
			continue_processing: result.continue_processing,
			status: result.status,
			notify: result.notify,
		}),
		Err(e) => {
			warn!(
				action_id = %action.action_id,
				action_type = %action.typ,
				hook = %hook_type.as_str(),
				error = %e,
				"DSL hook failed"
			);
			if is_sync {
				Err(e)
			} else {
				Ok(HookExecutionResult {
					return_value: None,
					continue_processing: true,
					status: None,
					notify: None,
				})
			}
		}
	}
}

/// Forward action to connected WebSocket clients
///
/// Fetches the full ActionView from the database so that WebSocket messages
/// contain all fields (createdAt, issuer name/profilePic, etc.) matching
/// the API response format.
pub(crate) async fn forward_to_websocket(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::Action<Box<str>>,
	_attachment_views: Option<&[AttachmentView]>,
	ctx: &ProcessingContext,
	resting_status: Option<char>,
) {
	debug!(
		action_id = %action.action_id,
		action_type = %action.typ,
		issuer = %action.issuer_tag,
		audience = ?action.audience_tag,
		is_outbound = %ctx.is_outbound(),
		"WS forward preparing"
	);

	// Push and email below fire only as the offline fallback of the live send, so no live
	// effect (Backfill) ends the whole forward. The notify helpers gate themselves too.
	let effects = ctx.effects();
	if !effects.live {
		return;
	}

	if !ctx.is_outbound()
		&& let Ok(us) = app.auth_adapter.read_id_tag(tn_id).await
		&& crate::helpers::rcpt_hidden(app, tn_id, &action.typ, &action.issuer_tag, &us).await
	{
		debug!(action_id = %action.action_id, "WS forward: RCPT hidden by reciprocity");
		return;
	}

	// Fetch the full ActionView so WS messages match the API response format
	let mut action_view =
		app.meta_adapter.get_action(tn_id, &action.action_id).await.ok().flatten();

	// Stamp the hook's declared resting status onto the view. The persisted
	// row is still 'V' here (the authoritative status write happens after this
	// pipeline), so without this the WS message would carry 'V' and the client
	// would not treat it as a notification. Only override when the hook
	// declared a status; otherwise leave the fetched view untouched.
	if let (Some(status), Some(view)) = (resting_status, action_view.as_mut()) {
		view.status = Some(status.to_string().into());
	}

	// The MSG gate, also deciding the offline push / email below.
	let mut gate: Option<crate::process::MsgNotify> = None;
	let result = if let Some(ref view) = action_view {
		if ctx.is_outbound() {
			forward::forward_action_view(app, tn_id, view, ctx.temp_id()).await
		} else {
			let notify = if action.typ.as_ref() == "MSG"
				&& !matches!(action.sub_typ.as_deref(), Some("DEL" | "UPD"))
			{
				let g = crate::process::msg_notify_gate(
					app,
					tn_id,
					&action.issuer_tag,
					action.parent_id.as_deref(),
					view.content.as_ref(),
				)
				.await;
				gate = Some(g);
				// A group/room mention is an inbox notification (DMs keep the MSG push below).
				if g == crate::process::MsgNotify::Mention
					&& effects.notify
					&& let Some(conv) = action.parent_id.as_deref()
				{
					let n = cloudillo_core::notify::NewNotification {
						kind: "msg.mention".into(),
						ref_: Some(action.action_id.clone()),
						actor: Some(action.issuer_tag.clone()),
						for_role: None,
						data: serde_json::json!({
							"conv": conv,
							"snippet": crate::helpers::content_snippet(view.content.as_ref()),
						}),
						group_key: Some(format!("msg:{conv}").into()),
					};
					cloudillo_core::notify::notify(app, tn_id, n).await;
				}
				Some(match g {
					crate::process::MsgNotify::Suppress => "none",
					crate::process::MsgNotify::Mention => "mention",
					crate::process::MsgNotify::Message => "message",
				})
			} else {
				None
			};
			forward::forward_inbound_action_view(app, tn_id, view, ctx.temp_id(), notify).await
		}
	} else {
		warn!(
			action_id = %action.action_id,
			"ActionView not found for WS forwarding, skipping"
		);
		return;
	};

	debug!(
		action_id = %action.action_id,
		connections = result,
		"WS forward result"
	);

	if !ctx.is_inbound() {
		return;
	}
	// Offline push and email for a stored inbound MSG: a plain message or a DM mention, past the
	// conversation mute (`process::msg_notify_gate`). `notify_message` checks presence itself
	// (the `result` connection count includes slot sockets, which are not the owner). Every other kind
	// notifies through the hook's `HookResult.notify` (`cloudillo_core::notify::notify`), and a
	// group/room mention is the `msg.mention` notification above.
	//
	// The recipient is always this node's own tenant: notifying a *different* tenant is a
	// forbidden cross-tenant operation, handled by that tenant's own node when the action
	// arrives there. Each inbound action reaches exactly one forward path (ephemeral inbound
	// actions are forwarded by `process::forward_inbound_action_to_websocket` and return before
	// persistence); the `email:notify:` custom_key and the group throttle watermark rely on that.
	let mention = match gate {
		Some(crate::process::MsgNotify::Message) => Some(false),
		Some(crate::process::MsgNotify::Mention) if action.parent_id.is_none() => Some(true),
		_ => None,
	};
	if let Some(mention) = mention
		&& effects.notify
	{
		let content = action_view.as_ref().and_then(|v| v.content.as_ref());
		cloudillo_push::notify::notify_message(
			app,
			tn_id,
			&action.action_id,
			&action.issuer_tag,
			action.parent_id.as_deref(),
			&crate::helpers::content_snippet(content),
			mention,
		)
		.await;
	}
}

/// Does the issuer host an APRV'd subject addressed to `subject_audience`? Only the host fans
/// it out: an APRV of an action addressed elsewhere (a hat endorsement) goes to its audience
/// only, which keeps the bundled action off our followers' feeds.
fn we_host(subject_audience: Option<&str>, issuer: &str) -> bool {
	subject_audience.is_none_or(|a| a == issuer)
}

/// The explicit recipients of a non-broadcast action: its hat (a hatted action goes to its hat
/// only, never straight to its audience), else its audience, plus the subject's owner when the
/// type delivers to it.
fn direct_recipients(
	issuer: &str,
	audience: Option<&str>,
	hat: Option<&str>,
	subject_owner: Option<&str>,
) -> Vec<Box<str>> {
	let mut recipients: Vec<Box<str>> = Vec::new();
	if let Some(hat) = hat {
		recipients.push(hat.into());
	} else if let Some(audience) = audience.filter(|a| *a != issuer) {
		recipients.push(audience.into());
	}
	if let Some(owner) = subject_owner
		&& owner != issuer
		&& !recipients.iter().any(|r| r.as_ref() == owner)
		// A hatted action reaches its audience only through the hat's endorsement.
		&& (hat.is_none() || audience != Some(owner))
	{
		recipients.push(owner.into());
	}
	recipients
}

/// Schedule delivery tasks based on action type and behavior flags
async fn schedule_delivery(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::Action<Box<str>>,
	_fanout_recipients: &[Box<str>],
	ctx: &ProcessingContext,
) -> ClResult<()> {
	// Only outbound actions need delivery scheduling
	// (inbound already came from remote, no need to send back)
	if ctx.is_inbound() {
		return Ok(());
	}

	let dsl = app.ext::<Arc<DslEngine>>()?;
	let behavior = dsl.definition_for(&action.typ, action.sub_typ.as_deref()).map(|d| &d.behavior);

	// Skip federation entirely for local-only action types (e.g., APKG)
	if behavior.as_ref().and_then(|b| b.local_only).unwrap_or(false) {
		debug!(
			"Action {} (type={}) is local_only, skipping delivery",
			action.action_id, action.typ
		);
		return Ok(());
	}

	// Check if this action should broadcast to followers (e.g., POST to own wall)
	let should_broadcast = behavior.as_ref().and_then(|b| b.broadcast).unwrap_or(false);

	// A hatted action goes to its hat community, which endorses it and relays it to the
	// audience; the audience and its followers would reject it directly (see `hat.rs`).
	// The subject owner's copy is the exception: it is engagement with the owner's own
	// content, admitted there without the hat.
	let hat = action.hat_tag.as_ref();

	if hat.is_none() && should_broadcast && action.audience_tag.is_none() {
		// A broadcast action on a non-broadcast parent (e.g. a STAT under a
		// member-scoped CONV) must NOT fan out to followers — subscriber fan-out
		// already reaches members, so a follower broadcast is pure leak. Only STAT
		// carries a parent_id among broadcast=true types, so this is effectively
		// STAT-scoped and safe for feed POSTs (whose comment STATs hang off a
		// broadcast=true POST).
		if let Some(parent_id) = action.parent_id.as_deref() {
			// `get_action`, not `get_action_type`: the latter returns the bare type column,
			// which cannot resolve a subtyped definition.
			let parent_broadcasts = match app.meta_adapter.get_action(tn_id, parent_id).await? {
				Some(parent) => dsl
					.definition_for(&parent.typ, parent.sub_typ.as_deref())
					.and_then(|d| d.behavior.broadcast)
					.unwrap_or(false),
				None => false,
			};
			if !parent_broadcasts {
				debug!(
					"Action {} parent {} is member-scoped (broadcast=false); skipping \
					 follower broadcast — subscriber fan-out already covers members",
					action.action_id, parent_id
				);
				return Ok(());
			}
		}

		// Self-posted broadcast action (no audience = posting to own wall)
		debug!(
			"Action {} (type={}) has broadcast=true and no audience, fanning out to followers",
			action.action_id, action.typ
		);
		return schedule_broadcast_delivery(
			app,
			tn_id,
			&action.issuer_tag,
			&action.action_id,
			None,
			action.channel.as_deref(),
		)
		.await;
	}

	// For APRV actions: check if the subject action should be broadcast to followers
	if hat.is_none()
		&& action.typ.as_ref() == "APRV"
		&& let Some(ref subject_id) = action.subject
		&& let Ok(Some(subject_action)) = app.meta_adapter.get_action(tn_id, subject_id).await
	{
		let subject_broadcast = dsl
			.definition_for(&subject_action.typ, subject_action.sub_typ.as_deref())
			.and_then(|d| d.behavior.broadcast)
			.unwrap_or(false);

		let subject_audience = subject_action.audience.as_ref().map(|a| a.id_tag.as_ref());

		if subject_broadcast && we_host(subject_audience, &action.issuer_tag) {
			debug!(
				"APRV {} subject {} has broadcast=true, fanning out to followers",
				action.action_id, subject_id
			);
			// Fan-out APRV to followers with related action (the approved POST)
			return schedule_broadcast_delivery(
				app,
				tn_id,
				&action.issuer_tag,
				&action.action_id,
				Some(subject_id.as_ref()),
				subject_action.channel.as_deref(),
			)
			.await;
		}
	}

	// Check if this action type should also deliver to subject's owner
	let deliver_to_subject_owner =
		behavior.as_ref().and_then(|b| b.deliver_to_subject_owner).unwrap_or(false);

	let mut subject_owner: Option<Box<str>> = None;
	if deliver_to_subject_owner
		&& let Some(subject_id) = action.subject.as_deref()
		&& let Some(sref) = parse_subject_ref(subject_id)
	{
		// Resolve "subject owner" tenant id_tag based on subject form.
		// - Identity: the subject IS the tenant.
		// - Action: look up the action and use its issuer.
		// - Placeholder: should already be resolved before this point.
		subject_owner = match sref {
			SubjectRef::Identity(id_tag) => Some(id_tag.into()),
			SubjectRef::Action(_) => app
				.meta_adapter
				.get_action(tn_id, subject_id)
				.await
				.ok()
				.flatten()
				.map(|sa| sa.issuer.id_tag),
			// Channel: the host tenant owns the room.
			SubjectRef::Channel { tenant, .. } => Some(tenant.into()),
			SubjectRef::Placeholder(_) => None,
		};
	}

	// Standard delivery: send to specific audience only (plus the subject's owner)
	let mut recipients = direct_recipients(
		&action.issuer_tag,
		action.audience_tag.as_deref(),
		hat.map(AsRef::as_ref),
		subject_owner.as_deref(),
	);

	// Add fanout recipients (delivery tasks were already scheduled, just log)
	// Don't add to recipients list - they're already handled by schedule_subscriber_fanout

	// Drop recipients whose local profile is Suspended/Blocked/Banned.
	// `recipients` here is the explicit audience + subject-owner set — at most
	// two entries — so per-recipient `read_profile` is cheaper than a batched
	// adapter call. Missing-profile (NotFound) is treated as "open-federation
	// default — keep the recipient." Transient lookup errors propagate as a
	// scheduling failure — same fail-closed semantics as fanout.rs /
	// schedule_broadcast_delivery, which let SQL errors abort the whole list.
	// The scheduler's retry policy reattempts on transient backend faults;
	// silently keeping the recipient would deliver moderated content.
	let before_len = recipients.len();
	let mut kept: Vec<Box<str>> = Vec::with_capacity(recipients.len());
	for recipient in recipients.drain(..) {
		let suppressed = match app.meta_adapter.read_profile(tn_id, recipient.as_ref()).await {
			Ok((_, p)) => p.status.is_some_and(ProfileStatus::restricts_access),
			// Missing local profile is the open-federation default — recipient kept.
			Err(Error::NotFound) => false,
			// Any other adapter error fails the whole scheduling call, matching the
			// SQL-filter semantics in `fanout::schedule_subscriber_fanout` and
			// `schedule_broadcast_delivery` (both let adapter errors propagate from
			// `list_actions` rather than silently delivering to suppressed recipients).
			Err(e) => return Err(e),
		};
		if !suppressed {
			kept.push(recipient);
		}
	}
	recipients = kept;
	if recipients.len() < before_len {
		debug!(
			action_id = %action.action_id,
			dropped = before_len - recipients.len(),
			"Skipped suppressed recipients"
		);
	}

	if !recipients.is_empty() {
		let recipient_preview: Vec<&str> = recipients.iter().take(3).map(AsRef::as_ref).collect();
		if recipients.len() <= 3 {
			info!("→ DELIVERY: {} → [{}]", action.action_id, recipient_preview.join(", "));
		} else {
			info!(
				"→ DELIVERY: {} → {} recipients [{}...]",
				action.action_id,
				recipients.len(),
				recipient_preview.join(", ")
			);
		}
	}

	// Check if this action type should deliver its subject along with it.
	// Identity-typed subjects (`@<id_tag>`) reference a tenant, not an
	// action — there is no related token to attach.
	let deliver_subject = behavior.as_ref().and_then(|b| b.deliver_subject).unwrap_or(false);
	let related_action_id = if deliver_subject {
		action.subject.as_deref().and_then(|s| match parse_subject_ref(s) {
			Some(SubjectRef::Action(_)) => Some(s.into()),
			// A channel, like an identity, is not an action: no related token.
			Some(
				SubjectRef::Identity(_) | SubjectRef::Placeholder(_) | SubjectRef::Channel { .. },
			)
			| None => None,
		})
	} else {
		None
	};

	let retry_policy = RetryPolicy::new((10, 43200), 50);

	for recipient_tag in recipients {
		debug!("Creating delivery task for action {} to {}", action.action_id, recipient_tag);

		let delivery_task = ActionDeliveryTask::new_with_related(
			tn_id,
			action.action_id.clone(),
			recipient_tag.clone(),
			recipient_tag.clone(),
			related_action_id.clone(),
		);

		let task_key = format!("delivery:{}:{}", action.action_id, recipient_tag);

		app.scheduler
			.task(delivery_task)
			.key(&task_key)
			.with_retry(retry_policy.clone())
			.schedule()
			.await?;
	}

	Ok(())
}

/// Schedule broadcast delivery to followers
async fn schedule_broadcast_delivery(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	action_id: &str,
	related_action_id: Option<&str>,
	channel: Option<&str>,
) -> ClResult<()> {
	// Recipient set = profiles with the directional `follower` flag, narrowed to the
	// room (the approved action's, for an APRV); see `helpers::broadcast_recipient_tags`.
	let recipients = crate::helpers::broadcast_recipient_tags(app, tn_id, id_tag, channel).await?;

	if recipients.is_empty() {
		debug!("No followers to broadcast {} to", action_id);
		return Ok(());
	}

	// Log summary
	let recipients_vec: Vec<&str> = recipients.iter().map(AsRef::as_ref).collect();
	let recipient_preview: Vec<&str> = recipients_vec.iter().take(3).copied().collect();
	if recipients.len() <= 3 {
		info!("→ BROADCAST: {} → [{}]", action_id, recipient_preview.join(", "));
	} else {
		info!(
			"→ BROADCAST: {} → {} recipients [{}...]",
			action_id,
			recipients.len(),
			recipient_preview.join(", ")
		);
	}

	let retry_policy = RetryPolicy::new((10, 43200), 50);
	let related_box: Option<Box<str>> = related_action_id.map(Into::into);

	for recipient_tag in recipients {
		debug!("Creating broadcast delivery task for action {} to {}", action_id, recipient_tag);

		let delivery_task = ActionDeliveryTask::new_with_related(
			tn_id,
			action_id.into(),
			recipient_tag.clone(),
			recipient_tag.clone(),
			related_box.clone(),
		);

		let task_key = format!("delivery:{}:{}", action_id, recipient_tag);

		app.scheduler
			.task(delivery_task)
			.key(&task_key)
			.with_retry(retry_policy.clone())
			.schedule()
			.await?;
	}

	Ok(())
}

/// How an inbound approvable action rests, decided before it is stored or synced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
	/// Rests active, mints no APRV: not approvable, not addressed to us, issued by us, a
	/// `never_held` type, or an outbound action.
	Active,
	/// Approved by `profile.auto_approve_actions` (connected issuer): activate and mint an APRV.
	/// Carries our tenant id_tag, the APRV issuer.
	Approved(Box<str>),
	/// Held for moderation at `'C'`.
	Held,
}

/// The approval that takes effect: a hook resting status (`'D'`, `'C'`, ...) is never overridden,
/// so an approval applies only when the hook declared none. A held action runs no hook.
fn effective_approval(approval: Approval, hook_status: Option<char>) -> Approval {
	if hook_status.is_some() { Approval::Active } else { approval }
}

/// Decide whether an inbound approvable action is approved or held for moderation. No side
/// effects: the caller writes the status and mints the APRV (`mint_aprv`) once the row rests.
///
/// `Held`: the type is approvable and not `never_held`, it is addressed to us by someone else,
/// and `profile.auto_approve_actions` did not approve it. `pre_approved` (vouched by an APRV)
/// skips the setting path and is never `Approved`: only we approve what lands on our wall.
/// Errors propagate: the row stays at `'V'` and the verifier retries.
pub(crate) async fn approve_or_hold(
	app: &App,
	tn_id: TnId,
	action: &meta_adapter::Action<Box<str>>,
	pre_approved: bool,
) -> ClResult<Approval> {
	let dsl = app.ext::<Arc<DslEngine>>()?;
	let Some(definition) = dsl.definition_for(&action.typ, action.sub_typ.as_deref()) else {
		return Ok(Approval::Active);
	};
	if !definition.behavior.approvable.unwrap_or(false) {
		return Ok(Approval::Active);
	}

	let our_id_tag = app.meta_adapter.read_tenant(tn_id).await?.id_tag;
	if action.audience_tag.as_deref() != Some(our_id_tag.as_ref())
		|| action.issuer_tag == our_id_tag
	{
		return Ok(Approval::Active);
	}

	let fallback = if definition.behavior.never_held == Some(true) {
		Approval::Active
	} else {
		Approval::Held
	};
	if pre_approved
		|| !app
			.settings
			.get_bool(tn_id, "profile.auto_approve_actions")
			.await
			.unwrap_or(false)
	{
		return Ok(fallback);
	}

	// Check if issuer is trusted (connected = bidirectional connection established).
	// A hatted action is vouched for by its hat community, not its member-issuer:
	// admission already required that community's endorsement to pass its role-map check.
	let trusted_tag = action.hat_tag.as_deref().unwrap_or(&action.issuer_tag);
	let connected = match app.meta_adapter.read_profile(tn_id, trusted_tag).await {
		Ok((_etag, profile)) => profile.connected.is_connected(),
		// An unknown issuer is not connected.
		Err(Error::NotFound) => false,
		Err(e) => return Err(e),
	};
	if !connected {
		debug!(issuer = %trusted_tag, "approve_or_hold: issuer not connected");
		return Ok(fallback);
	}

	info!("AUTO-APPROVE: {} from={} (trusted)", action.action_id, action.issuer_tag);
	Ok(Approval::Approved(our_id_tag))
}

/// Mint the APRV that signals our approval of `action` to its issuer. Called after the approved
/// row rests at `'A'`: APRV has no key pattern, so minting before a failure point would repeat
/// it on retry. Logged, never fails the caller.
pub(crate) async fn mint_aprv(
	app: &App,
	tn_id: TnId,
	our_id_tag: &str,
	action: &meta_adapter::Action<Box<str>>,
) {
	// APRV gets Follower visibility so it broadcasts to our followers
	let aprv_action = crate::task::CreateAction {
		typ: "APRV".into(),
		audience_tag: Some(action.issuer_tag.clone()),
		subject: Some(action.action_id.clone()),
		visibility: Some('F'),
		..Default::default()
	};
	match crate::task::create_action(app, tn_id, our_id_tag, aprv_action).await {
		Ok(_) => debug!("Auto-approve: APRV action created for {}", action.action_id),
		Err(e) => warn!(
			action_id = %action.action_id,
			error = %e,
			"Auto-approve: Failed to create APRV action"
		),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const ALICE: &str = "alice.example";
	const A: &str = "a.example";
	const B: &str = "b.example";
	const OWNER: &str = "owner.example";

	#[test]
	fn effective_approval_cases() {
		// No hook status: the decision applies.
		assert_eq!(effective_approval(Approval::Held, None), Approval::Held);
		assert_eq!(
			effective_approval(Approval::Approved(ALICE.into()), None),
			Approval::Approved(ALICE.into())
		);
		// A hook status wins over an approval: no APRV is minted.
		assert_eq!(
			effective_approval(Approval::Approved(ALICE.into()), Some('D')),
			Approval::Active
		);
	}

	fn tags(v: &[&str]) -> Vec<Box<str>> {
		v.iter().map(|t| (*t).into()).collect()
	}

	#[test]
	fn direct_recipient_cases() {
		// A hatted action goes to its hat only.
		assert_eq!(direct_recipients(ALICE, Some(B), Some(A), None), tags(&[A]));
		// ... plus a subject owner other than the audience, never the audience itself.
		assert_eq!(direct_recipients(ALICE, Some(B), Some(A), Some(OWNER)), tags(&[A, OWNER]));
		assert_eq!(direct_recipients(ALICE, Some(B), Some(A), Some(B)), tags(&[A]));
		// An unhatted action goes to its audience, and its subject owner once.
		assert_eq!(direct_recipients(ALICE, Some(B), None, None), tags(&[B]));
		assert_eq!(direct_recipients(ALICE, Some(B), None, Some(OWNER)), tags(&[B, OWNER]));
		assert_eq!(direct_recipients(ALICE, Some(B), None, Some(B)), tags(&[B]));
		// Nothing to self.
		assert!(direct_recipients(ALICE, Some(ALICE), None, None).is_empty());
		assert!(direct_recipients(ALICE, None, None, Some(ALICE)).is_empty());
	}

	#[test]
	fn we_host_cases() {
		assert!(we_host(None, A));
		assert!(we_host(Some(A), A));
		assert!(!we_host(Some(B), A));
	}
}

// vim: ts=4
