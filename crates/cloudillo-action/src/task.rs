// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// Re-export from cloudillo-types for backward compatibility
pub use cloudillo_types::action_types::{ACCESS_TOKEN_EXPIRY, CreateAction};

use cloudillo_core::scheduler::{Task, TaskId};
use cloudillo_file::descriptor;
use cloudillo_file::management::may_publish_entry;
use cloudillo_types::hasher;
use cloudillo_types::meta_adapter::{self, FileResolution};

use crate::{
	dsl::DslEngine,
	helpers,
	hooks::{HookContext, HookType},
	post_store::{self, ProcessingContext},
	prelude::*,
	process,
	subject_ref::{SubjectRef, parse_subject_ref},
};

pub async fn collect_file_deps(
	app: &App,
	tn_id: TnId,
	attachments: Option<&Vec<Box<str>>>,
) -> ClResult<Vec<TaskId>> {
	let keys: Vec<Box<str>> = attachments
		.map(|a| {
			a.iter()
				.filter(|a| a.starts_with('@'))
				.map(|a| format!("{},{}", tn_id, &a[1..]).into_boxed_str())
				.collect()
		})
		.unwrap_or_default();
	if keys.is_empty() {
		return Ok(Vec::new());
	}
	app.meta_adapter
		.list_task_ids(descriptor::FileIdGeneratorTask::kind(), &keys.into_boxed_slice())
		.await
}

/// A thread root: no parent and no action subject. Only a root takes an explicit room; a
/// reply takes its thread's.
pub(crate) fn is_root_action(parent_id: Option<&str>, subject: Option<&str>) -> bool {
	parent_id.is_none()
		&& !matches!(subject.and_then(parse_subject_ref), Some(SubjectRef::Action(_)))
}

/// Validate an explicit channel on a root action.
///
/// A local channel must exist and admit the *actor* (the issuer is always the tenant, which
/// enters everything). A channel of the audience's tenant is checked by that host on
/// inbound, so only its syntax is checked here. Any other tenant is rejected.
pub(crate) async fn check_root_channel(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	actor_id_tag: &str,
	audience_tag: Option<&str>,
	channel: &str,
) -> ClResult<()> {
	let Some(SubjectRef::Channel { tenant, name }) = parse_subject_ref(channel) else {
		return Err(Error::ValidationError("invalid channel".into()));
	};
	if tenant != id_tag {
		return if audience_tag == Some(tenant) {
			Ok(())
		} else {
			Err(Error::ValidationError("channel must belong to this tenant or the audience".into()))
		};
	}
	match app.meta_adapter.read_channel(tn_id, name).await {
		Err(Error::NotFound) => return Err(Error::ValidationError("unknown channel".into())),
		r => r?,
	};
	let roles = app
		.meta_adapter
		.read_profile_roles(tn_id, actor_id_tag)
		.await?
		.unwrap_or_default();
	let enterable = cloudillo_core::channels::enterable_channels(
		app,
		tn_id,
		id_tag,
		actor_id_tag,
		&roles,
		false,
	)
	.await?;
	if enterable.is_some_and(|set| !set.iter().any(|c| c.as_ref() == channel)) {
		return Err(Error::PermissionDenied);
	}
	Ok(())
}

/// Whether `channel` is one of `id_tag`'s own rooms.
fn is_local_channel(channel: &str, id_tag: &str) -> bool {
	matches!(parse_subject_ref(channel), Some(SubjectRef::Channel { tenant, .. }) if tenant == id_tag)
}

/// May `actor` publish content `file_id` as an action attachment? The same gate `patch_file`
/// applies to a direct visibility write (`may_publish_entry`), judged per entry, over entries that
/// hold the content here: a reference (Pin / Place / FSHR) holds no local bytes, so a local post
/// cannot attach through it. Only a BLOB attaches.
///
/// A non-BLOB is a `ValidationError`. `None` when it may not. `Some(name)` when it may: the file
/// name of the actor's own entry (an entry with no owner is the tenant's, `tenant_tag`), else the
/// content id — never a sibling's name, which may sit in a room the actor cannot enter.
pub(crate) async fn may_attach(
	app: &App,
	tn_id: TnId,
	file_id: &str,
	actor: &str,
	tenant_tag: &str,
) -> ClResult<Option<Box<str>>> {
	let mut entries = app.meta_adapter.list_content_entries(tn_id, file_id).await?;
	entries.retain(|e| e.upstream_tag.is_none());
	let Some(first) = entries.first() else { return Err(Error::NotFound) };
	if first.file_tp.as_deref() != Some("BLOB") {
		return Err(Error::ValidationError("only a BLOB can be an action attachment".into()));
	}
	let passing: Vec<_> = entries.iter().filter(|e| may_publish_entry(e, actor)).collect();
	if passing.is_empty() {
		return Ok(None);
	}
	let own = passing.iter().find(|e| e.owner_tag.as_deref().unwrap_or(tenant_tag) == actor);
	Ok(Some(own.map_or_else(|| file_id.into(), |e| e.file_name.clone())))
}

/// Field constraints + content schema of `action`, the shape that will be signed and federated.
/// Mirrors the inbound check in `process.rs`, so an action every receiving peer would reject is
/// refused here with a 4xx. Resolves the combined `"TYPE:SUBTYPE"` key first, so a subType with
/// its own definition is validated against it; a type with no definition at all falls through
/// to `validate_content`'s own `Unknown action type`. Also run on draft publish (`gate_create`).
pub(crate) fn validate_shape(dsl: &DslEngine, action: &CreateAction) -> ClResult<()> {
	let action_key = dsl
		.resolve_action_type(action.typ.as_ref(), action.sub_typ.as_deref())
		.unwrap_or_else(|| action.typ.to_string());
	dsl.validate_field_constraints(
		&action_key,
		action.content.as_ref().is_some_and(|c| !c.is_null()),
		action.audience_tag.is_some(),
		action.subject.is_some(),
		action.parent_id.is_some(),
		action.attachments.as_ref().is_some_and(|a| !a.is_empty()),
	)?;
	dsl.validate_content(&action_key, action.content.as_ref())
}

/// The outbound checks every action signed as the tenant passes on top of `gate_create`: hat,
/// relationship (`allow_unknown`), subscription, capability flags, REPOST rules. Run by
/// [`create_action_as`], and when a draft is re-gated before it is signed.
pub(crate) async fn check_outbound(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	actor_id_tag: &str,
	action: &CreateAction,
) -> ClResult<()> {
	let dsl = app.ext::<Arc<DslEngine>>()?;
	// Check if this is an ephemeral action type
	let definition = dsl.definition_for(action.typ.as_ref(), action.sub_typ.as_deref());
	let is_ephemeral = definition.is_some_and(|d| d.behavior.ephemeral.unwrap_or(false));
	let allows_hat = definition.is_some_and(|d| d.behavior.allow_hat.unwrap_or(false));

	// A hat is relayed through the hat community to the audience, so it needs an
	// audience distinct from both the hat and the issuer, and a stored action.
	if let Some(hat) = action.hat.as_deref() {
		helpers::check_identity_field("hat", hat)?;
		match action.audience_tag.as_deref() {
			None => return Err(Error::ValidationError("hat requires an audience".into())),
			Some(aud) if aud == hat => {
				return Err(Error::ValidationError("hat must differ from the audience".into()));
			}
			Some(_) if hat == id_tag => {
				return Err(Error::ValidationError("hat must differ from the issuer".into()));
			}
			// Ephemeral types never allow one: a hat needs a stored action to endorse.
			Some(_) if !allows_hat => {
				return Err(Error::ValidationError(
					"hat is not allowed for this action type".into(),
				));
			}
			Some(_) => {}
		}
	}

	if is_ephemeral {
		return Ok(());
	}

	// Get behavior flags for validation
	let behavior = dsl
		.definition_for(action.typ.as_ref(), action.sub_typ.as_deref())
		.map(|d| &d.behavior);

	// Outbound validation: allow_unknown
	// If false, we can only send to recipients we have a relationship with
	let allow_unknown = behavior.as_ref().and_then(|b| b.allow_unknown).unwrap_or(false);
	if !allow_unknown && let Some(ref audience_tag) = action.audience_tag {
		// Skip validation if audience is ourselves
		if audience_tag.as_ref() != id_tag {
			// A hatted action is relayed by the hat, so the relationship that matters is with the hat.
			let recipient = action.hat.as_deref().unwrap_or(audience_tag);
			let has_relationship = app
				.meta_adapter
				.read_profile(tn_id, recipient)
				.await
				.is_ok_and(|(_, p)| p.following || p.connected.is_connected());

			// An APRV answering the issuer of an action addressed to us (e.g. a hatted post we
			// admitted via its hat) needs no relationship with that issuer.
			let is_aprv_reply = if !has_relationship
				&& helpers::extract_type_and_subtype(&action.typ).0 == "APRV"
				&& let Some(subject_id) = action.subject.as_deref()
				&& let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, subject_id).await
			{
				is_aprv_reply_to_issuer(
					&subject.issuer.id_tag,
					subject.audience.as_ref().map(|a| a.id_tag.as_ref()),
					audience_tag,
					id_tag,
				)
			} else {
				false
			};

			if !has_relationship && !is_aprv_reply {
				return Err(Error::ValidationError(format!(
					"Cannot send {} to unknown recipient {}",
					action.typ, recipient
				)));
			}
		}
	}

	// Outbound validation: requires_subscription
	// If true, we must have an active subscription to the target action (or be the creator)
	let requires_subscription =
		behavior.as_ref().and_then(|b| b.requires_subscription).unwrap_or(false);
	if requires_subscription {
		let target_id = action.subject.as_deref().or(action.parent_id.as_deref());
		if let Some(target_id) = target_id {
			// Skip validation for @temp_id references (will be resolved later)
			if !target_id.starts_with('@') {
				// Get the target action to check if we're the creator
				let target_action = app.meta_adapter.get_action(tn_id, target_id).await?;
				if let Some(target) = target_action {
					// On a community group every member posts as the community, the CONV's
					// issuer, so the creator compare would always pass: judge the posting member.
					let who = if actor_id_tag != id_tag
						&& helpers::conv_created_by(target.x.as_ref()).is_some()
					{
						actor_id_tag
					} else {
						id_tag
					};
					if who != id_tag {
						let (t, s) = helpers::extract_type_and_subtype(&action.typ);
						let need = helpers::SubscriptionRole::required_for_action(
							&t,
							s.as_deref().or(action.sub_typ.as_deref()),
						);
						if helpers::conv_role(app.meta_adapter.as_ref(), tn_id, &target, who).await
							< need
						{
							return Err(Error::PermissionDenied);
						}
					}
					// If we're the target action's creator, we always have permission
					if target.issuer.id_tag.as_ref() != who {
						// Check for active subscription
						let subs_key = format!("SUBS:{}:{}", target_id, who);
						let subscription =
							app.meta_adapter.get_action_by_key(tn_id, &subs_key).await?;

						if subscription.is_none() {
							// Also check root action subscription if target has a root
							let root_sub = if let Some(root_id) = &target.root_id {
								let root_subs_key = format!("SUBS:{}:{}", root_id, who);
								app.meta_adapter.get_action_by_key(tn_id, &root_subs_key).await?
							} else {
								None
							};

							if root_sub.is_none() {
								return Err(Error::ValidationError(format!(
									"Cannot send {} without subscription to {}",
									action.typ, target_id
								)));
							}
						}
					}
				}
			}
		}
	}

	// Outbound validation: generic flag gating from BehaviorFlags
	{
		let (_action_type, sub_type) = helpers::extract_type_and_subtype(&action.typ);
		let is_delete = sub_type.as_deref() == Some("DEL");

		if !is_delete {
			if let Some(flag) = behavior.as_ref().and_then(|b| b.gated_by_parent_flag)
				&& let Some(ref parent_id) = action.parent_id
				&& !parent_id.starts_with('@')
				&& let Ok(Some(parent)) = app.meta_adapter.get_action(tn_id, parent_id).await
				&& !helpers::is_capability_enabled(parent.flags.as_deref(), flag)
			{
				return Err(Error::ValidationError(format!(
					"{} is disabled on the parent action",
					action.typ
				)));
			}
			if let Some(flag) = behavior.as_ref().and_then(|b| b.gated_by_subject_flag)
				&& let Some(ref subject_id) = action.subject
				&& matches!(parse_subject_ref(subject_id), Some(SubjectRef::Action(_)))
				&& let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, subject_id).await
				&& !helpers::is_capability_enabled(subject.flags.as_deref(), flag)
			{
				return Err(Error::ValidationError(format!(
					"{} is disabled on the subject action",
					action.typ
				)));
			}
		}
	}

	// REPOST rules: public-only, no self-repost, explicit audience required. A repost of a
	// repost is judged by its true original, which `create_action_as` retargets it to.
	{
		let (base_type, sub_typ_x) = helpers::extract_type_and_subtype(&action.typ);
		if base_type.as_str() == "REPOST" {
			// Explicit audience is mandatory for EVERY repost, including the
			// un-repost (REPOST:DEL). The supersede key is
			// {type}:{subject}:{issuer}:{audience}; a DEL that omitted the
			// audience would compute a non-matching key and never cancel the
			// original repost. (Boost: own idTag; wall-repost: target.)
			if action.audience_tag.is_none() {
				return Err(Error::ValidationError("REPOST requires an explicit audience".into()));
			}

			// Non-DEL creates additionally validate the subject (the true original). A DEL
			// only needs to carry the same subject+audience as the repost it
			// cancels to produce a matching supersede key — it does not need
			// (and must not require) the original to still be repostable.
			if sub_typ_x.as_deref() != Some("DEL") {
				let subject_id = action
					.subject
					.as_deref()
					.ok_or_else(|| Error::ValidationError("REPOST requires a subject".into()))?;
				let subject =
					app.meta_adapter.get_action(tn_id, subject_id).await?.ok_or(Error::NotFound)?;

				let original = if subject.typ.as_ref() == "REPOST" {
					let inner_id = subject.subject.as_deref().ok_or_else(|| {
						Error::ValidationError("Reposted repost has no subject".into())
					})?;
					app.meta_adapter.get_action(tn_id, inner_id).await?.ok_or(Error::NotFound)?
				} else {
					subject
				};

				// Single visibility gate: only public posts are repostable.
				if original.visibility != Some('P') {
					return Err(Error::ValidationError("Only public posts can be reposted".into()));
				}
				// No self-repost.
				if original.issuer.id_tag.as_ref() == id_tag {
					return Err(Error::ValidationError("Cannot repost your own post".into()));
				}
			}
		}
	}
	Ok(())
}

/// Create an action issued as `id_tag` (the tenant), acting on its own behalf.
///
/// Every system-originated path — hooks, fanout, stat emission, the DSL's `create_action`
/// operation — is the tenant acting for itself, so the actor and the issuer coincide. Only a
/// client POST separates them; that path calls [`create_action_as`].
pub async fn create_action(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	action: CreateAction,
) -> ClResult<Box<str>> {
	create_action_as(app, tn_id, id_tag, id_tag, action).await
}

/// Create an action issued as `id_tag` but *posted by* `actor_id_tag`.
///
/// On a community tenant those differ: the token is signed by the community, while publication
/// authority over an attached file belongs to the member who pinned it. See
/// [`ActionCreatorTask::actor`].
pub async fn create_action_as(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	actor_id_tag: &str,
	action: CreateAction,
) -> ClResult<Box<str>> {
	let dsl = app.ext::<Arc<DslEngine>>()?;

	// The action format constrains its identities (see `helpers::check_identity_field`).
	// Checked before the ephemeral branch so both creation paths are covered. The
	// issuer is this tenant's own id_tag and is not re-checked here.
	if let Some(audience_tag) = action.audience_tag.as_deref() {
		helpers::check_identity_field("audience", audience_tag)?;
		// A CONN (any subtype) addressed to its own issuer is no relationship.
		if audience_tag == id_tag && helpers::extract_type_and_subtype(&action.typ).0 == "CONN" {
			return Err(Error::ValidationError("CONN audience must differ from the issuer".into()));
		}
	}
	if let Some(subject) = action.subject.as_deref() {
		helpers::check_subject_field(subject)?;
	}
	// Covers the non-HTTP creation paths too (native hooks, the DSL `create_action`
	// operation, `DraftPublishTask`'s re-entry).
	helpers::check_attachment_count(action.attachments.as_deref())?;

	// An explicit channel is honoured only on a root; a reply takes its thread's room.
	let mut action = action;
	if !is_root_action(action.parent_id.as_deref(), action.subject.as_deref()) {
		action.channel = None;
	} else if let Some(channel) = action.channel.as_deref() {
		check_root_channel(
			app,
			tn_id,
			id_tag,
			actor_id_tag,
			action.audience_tag.as_deref(),
			channel,
		)
		.await?;
	}

	let behavior = dsl
		.definition_for(action.typ.as_ref(), action.sub_typ.as_deref())
		.map(|d| &d.behavior);
	check_outbound(app, tn_id, id_tag, actor_id_tag, &action).await?;
	if behavior.is_some_and(|b| b.ephemeral.unwrap_or(false)) {
		return create_ephemeral_action(app, tn_id, id_tag, action).await;
	}

	// Serialize content Value to string for storage (always JSON-encode)
	let content_str = helpers::serialize_content(action.content.as_ref());

	// Resolve visibility: explicit > parent-inherit > subject-inherit > type-default
	// > user-default > 'F'. Channel: parent > subject > explicit (roots only).
	let (visibility, channel) = helpers::inherit_context(
		app.meta_adapter.as_ref(),
		tn_id,
		action.visibility,
		action.channel.take(),
		action.parent_id.as_deref(),
		action.subject.as_deref(),
	)
	.await;

	// Type default from the action definition's BehaviorFlags (e.g. CONV → 'S')
	let visibility = visibility.or_else(|| behavior.as_ref().and_then(|b| b.default_visibility));

	// If still unresolved, use user's default setting, then fall back to 'F'
	let visibility =
		if visibility.is_some() { visibility } else { Some(default_visibility(app, tn_id).await?) };

	// Open ('O') actions are promoted to Connected for discoverability — but a
	// resolved 'S' never is; see `helpers::apply_open_flag_visibility` for why.
	let visibility = helpers::apply_open_flag_visibility(action.flags.as_deref(), visibility);

	action.visibility = visibility;
	action.channel = channel;

	// Reposts never nest: a repost of a repost is retargeted to its subject, the true original
	// (`check_outbound` judged that one), so federation bundling never recurses.
	let (base_type, sub_typ_x) = helpers::extract_type_and_subtype(&action.typ);
	if base_type == "REPOST"
		&& sub_typ_x.as_deref() != Some("DEL")
		&& let Some(subject_id) = action.subject.as_deref()
		&& let Some(subject) = app.meta_adapter.get_action(tn_id, subject_id).await?
		&& subject.typ.as_ref() == "REPOST"
	{
		action.subject = subject.subject;
	}

	// Enforce declared field constraints + content schema on the final canonicalized field set
	// (post REPOST subject-flattening / visibility resolution): the exact shape that will be
	// signed and federated. Drafts are validated too: they publish later with these fields.
	validate_shape(dsl, &action)?;

	// Resolve root_id from parent chain (auto-populated, not client-specified)
	let root_id =
		helpers::resolve_root_id(app.meta_adapter.as_ref(), tn_id, action.parent_id.as_deref())
			.await;

	// Determine if this is a draft action
	let is_draft = action.draft.unwrap_or(false) || action.publish_at.is_some();

	// For drafts with publish_at, use that as created_at; otherwise use now
	let created_at =
		if let Some(publish_at) = action.publish_at { publish_at } else { Timestamp::now() };

	// Create pending action in database with a_id (action_id is NULL at this point)
	let pending_action = meta_adapter::Action {
		action_id: "", // Empty action_id for pending actions
		issuer_tag: id_tag,
		typ: action.typ.as_ref(),
		sub_typ: action.sub_typ.as_deref(),
		parent_id: action.parent_id.as_deref(),
		root_id: root_id.as_deref(),
		audience_tag: action.audience_tag.as_deref(),
		content: content_str.as_deref(),
		attachments: action.attachments.as_ref().map(|v| v.iter().map(AsRef::as_ref).collect()),
		subject: action.subject.as_deref(),
		expires_at: action.expires_at,
		created_at,
		visibility,
		flags: action.flags.as_deref(),
		x: action.x.clone(),
		hat_tag: action.hat.as_deref(),
		via: action.via.as_deref(),
		channel: action.channel.as_deref(),
	};

	// Generate key from key_pattern for deduplication (e.g., REACT uses {type}:{parent}:{issuer})
	// Drafts don't get dedup keys - generated at publish time
	let key = if is_draft {
		None
	} else {
		dsl.definition_for(action.typ.as_ref(), action.sub_typ.as_deref())
			.and_then(|d| d.key_pattern.as_deref())
			.map(|pattern| {
				helpers::apply_key_pattern(
					pattern,
					action.typ.as_ref(),
					id_tag,
					action.audience_tag.as_deref(),
					action.parent_id.as_deref(),
					action.subject.as_deref(),
					action.content.as_ref(),
				)
			})
	};
	let action_result =
		app.meta_adapter.create_action(tn_id, &pending_action, key.as_deref()).await?;

	let a_id = match action_result {
		meta_adapter::ActionId::AId(a_id) => a_id,
		meta_adapter::ActionId::ActionId(_) | meta_adapter::ActionId::SupersededOnArrival => {
			// This shouldn't happen for new actions (newer-wins is inbound only)
			return Err(Error::Internal("Unexpected ActionId result".into()));
		}
	};

	// For drafts: set status to 'R' (draft) or 'S' (scheduled) and optionally schedule auto-publish
	if is_draft {
		use cloudillo_types::action_types::status;
		let a_id_ref = format!("@{}", a_id);

		if let Some(publish_at) = action.publish_at {
			// Scheduled draft: status 'S', schedule DraftPublishTask. Under the lock, so a PATCH
			// landing on the fresh 'S' row queues its task after this one, not before.
			let _draft = DRAFT_LOCK.lock().await;
			let update_opts = meta_adapter::UpdateActionDataOptions {
				status: Patch::Value(status::SCHEDULED),
				..Default::default()
			};
			app.meta_adapter.update_action_data(tn_id, &a_id_ref, &update_opts).await?;
			let row =
				app.meta_adapter.get_action(tn_id, &a_id_ref).await?.ok_or(Error::NotFound)?;

			let publish_task = DraftPublishTask::new(
				tn_id,
				Box::from(id_tag),
				Box::from(actor_id_tag),
				a_id,
				action.clone(),
				draft_to_create(&row),
				publish_at,
			);
			app.scheduler
				.task(publish_task)
				.key(format!("draft:{},{}", tn_id, a_id))
				.at(created_at)
				.await?;
		} else {
			// Plain draft: status 'R'
			let update_opts = meta_adapter::UpdateActionDataOptions {
				status: Patch::Value(status::DRAFT),
				..Default::default()
			};
			app.meta_adapter.update_action_data(tn_id, &a_id_ref, &update_opts).await?;
		}

		return Ok(format!("@{}", a_id).into_boxed_str());
	}

	// Collect file attachment dependencies
	let mut deps = collect_file_deps(app, tn_id, action.attachments.as_ref()).await?;

	// Collect subject dependency if it references a pending action.
	// Only `@<digits>` placeholders produce a dependency; identity refs
	// (`@<id_tag>`) and resolved action IDs do not.
	let subject_key = action.subject.as_deref().and_then(|s| match parse_subject_ref(s) {
		Some(SubjectRef::Placeholder(a_id)) => Some(format!("{},{}", tn_id, a_id).into_boxed_str()),
		Some(SubjectRef::Action(_) | SubjectRef::Identity(_) | SubjectRef::Channel { .. })
		| None => None,
	});
	if let Some(ref key) = subject_key {
		let keys = vec![key.clone()];
		deps.extend(app.meta_adapter.list_task_ids(ActionCreatorTask::kind(), &keys).await?);
	}
	debug!("Task dependencies: {:?}", deps);

	// Create ActionCreatorTask to finalize the action
	let task =
		ActionCreatorTask::new(tn_id, Box::from(id_tag), Box::from(actor_id_tag), a_id, action);
	app.scheduler
		.task(task)
		.key(format!("{},{}", tn_id, a_id))
		.depend_on(deps)
		.schedule()
		.await?;

	// Return @{a_id} placeholder
	Ok(format!("@{}", a_id).into_boxed_str())
}

/// Create an ephemeral action (forward only, no persistence)
/// Used for PRES (presence), CSIG (call signaling), and other transient actions
async fn create_ephemeral_action(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	action: CreateAction,
) -> ClResult<Box<str>> {
	use crate::forward::{self, ForwardActionParams};

	debug!(
		action_type = %action.typ,
		issuer = %id_tag,
		"Creating ephemeral action (no persistence)"
	);

	let dsl = app.ext::<Arc<DslEngine>>()?;

	// Resolve flags: explicit > default_flags from action type definition
	let flags = action.flags.clone().or_else(|| {
		dsl.definition_for(action.typ.as_ref(), action.sub_typ.as_deref())
			.map(|d| &d.behavior)
			.and_then(|b| b.default_flags.as_ref())
			.map(|f: &String| Box::from(f.as_str()))
	});

	let action_for_token = CreateAction {
		typ: action.typ.clone(),
		sub_typ: action.sub_typ.clone(),
		parent_id: action.parent_id.clone(),
		audience_tag: action.audience_tag.clone(),
		content: action.content.clone(),
		attachments: None, // Ephemeral actions shouldn't have attachments
		subject: action.subject.clone(),
		expires_at: action.expires_at,
		visibility: action.visibility,
		channel: action.channel.clone(),
		flags,
		via: action.via.clone(),
		x: None, // Ephemeral actions don't use x metadata
		..Default::default()
	};

	// Generate action token
	let action_token = app.auth_adapter.create_action_token(tn_id, action_for_token).await?;
	let action_id = hasher::hash("a", action_token.as_bytes());

	// Forward to connected WebSocket clients
	let params = ForwardActionParams {
		action_id: &action_id,
		temp_id: None,
		issuer_tag: id_tag,
		audience_tag: action.audience_tag.as_deref(),
		action_type: action.typ.as_ref(),
		sub_type: action.sub_typ.as_deref(),
		parent_id: action.parent_id.as_deref(),
		content: action.content.as_ref(),
		attachments: None,
		subject: action.subject.as_deref(),
		created_at: Timestamp::now(),
		status: None,
		visibility: action.visibility,
		flags: action.flags.as_deref(),
		x: action.x.as_ref(),
	};
	forward::forward_action(app, tn_id, &params).await;

	// Never stored, so `ActionDeliveryTask` (loads the token from the DB) can't carry it.
	// Fire-and-forget: a presence hint is worthless by the time a retry would land.
	let local_only = dsl
		.definition_for(&action.typ, action.sub_typ.as_deref())
		.and_then(|d| d.behavior.local_only)
		.unwrap_or(false);
	if !local_only {
		let recipients = determine_recipients(app, tn_id, id_tag, &action_id, &action).await?;
		crate::helpers::spawn_inbox_posts(app, tn_id, recipients, &action_token);
		// `on_create` (e.g. the PRES typing relay), with the signed token in `vars.token`.
		// Fire-and-forget, like the delivery above.
		if let Some(resolved_type) = dsl.resolve_action_type(&action.typ, action.sub_typ.as_deref())
		{
			let ctx = HookContext::builder()
				.action_id(&*action_id)
				.action_type(&*action.typ)
				.subtype(action.sub_typ.as_ref().map(ToString::to_string))
				.issuer(id_tag)
				.audience(action.audience_tag.as_ref().map(ToString::to_string))
				.parent(action.parent_id.as_ref().map(ToString::to_string))
				.subject(action.subject.as_ref().map(ToString::to_string))
				.created_at(Timestamp::now().0.to_string())
				.tenant(tn_id, id_tag, "")
				.vars(std::collections::HashMap::from([(
					"token".into(),
					action_token.to_string().into(),
				)]))
				.outbound()
				.build();
			// Boxed: a hook may create actions, which recurses into `create_action`.
			let hook = Box::pin(dsl.execute_hook(app, &resolved_type, HookType::OnCreate, ctx));
			if let Err(e) = hook.await {
				warn!(action_id = %action_id, error = %e, "ephemeral on_create failed");
			}
		}
	}

	info!(action_id = %action_id, "Ephemeral action created and forwarded");

	// Return the action_id directly (not a placeholder)
	Ok(action_id)
}

/// Action creator Task - finalizes pending actions
#[derive(Debug, Serialize, Deserialize)]
pub struct ActionCreatorTask {
	tn_id: TnId,
	/// The issuer — always the tenant. Signs the token (`issuer_tag`) and builds the `SUBS:` keys.
	id_tag: Box<str>,
	/// The profile that actually posted, which on a community tenant is a *member*, not the
	/// tenant. Only the attachment gate (`may_attach`) reads it: publication authority over a
	/// pinned attachment belongs to the member who placed it, so passing `id_tag` there refused
	/// every member-pinned attachment. `None` on a task persisted before this field existed — those
	/// fall back to `id_tag`, which is what they were built with.
	#[serde(default)]
	actor_id_tag: Option<Box<str>>,
	a_id: u64,
	action: CreateAction,
	/// Set by [`DraftPublishTask`]: a scheduled/draft publish, reported as `action.published`.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	scheduled: bool,
}

impl ActionCreatorTask {
	pub fn new(
		tn_id: TnId,
		id_tag: Box<str>,
		actor_id_tag: Box<str>,
		a_id: u64,
		action: CreateAction,
	) -> Arc<Self> {
		Arc::new(Self {
			tn_id,
			id_tag,
			actor_id_tag: Some(actor_id_tag),
			a_id,
			action,
			scheduled: false,
		})
	}

	/// The profile whose publication authority governs this action's attachments.
	fn actor(&self) -> &str {
		self.actor_id_tag.as_deref().unwrap_or(&self.id_tag)
	}
}

#[async_trait]
impl Task<App> for ActionCreatorTask {
	fn kind() -> &'static str {
		"action.create"
	}
	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		let task: ActionCreatorTask = serde_json::from_str(ctx)?;
		Ok(Arc::new(task))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(serde_json::to_string(self)?)
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		info!(
			"→ ACTION.CREATE: a_id={} type={} audience={}",
			self.a_id,
			self.action.typ,
			self.action.audience_tag.as_deref().unwrap_or("-")
		);

		// 1. Resolve file attachments
		let attachments =
			resolve_attachments(app, self.tn_id, self.action.attachments.as_ref()).await?;

		// 1b. Attaching publishes the file to the action's audience: refuse what the actor may
		// not publish. The managed entries themselves are created once the action id exists (3).
		let mut attachment_names = Vec::new();
		for file_id in attachments.iter().flatten() {
			let Some(name) =
				may_attach(app, self.tn_id, file_id, self.actor(), &self.id_tag).await?
			else {
				warn!(
					subject = %self.actor(),
					file_id = %file_id,
					"Refused action: attachment is not publishable by the actor \
					 (mirror or another owner's entry)"
				);
				return Err(Error::PermissionDenied);
			};
			attachment_names.push(name);
		}

		// 1c. Resolve subject reference (@a_id → action_id)
		let subject = resolve_subject(app, self.tn_id, self.action.subject.as_deref()).await?;

		let dsl = app.ext::<Arc<DslEngine>>()?;

		// 1d. Resolve audience from parent action if not explicitly set.
		// Enables federation for conversation messages (MSG in CONV) and similar
		// hierarchical actions where the reply should follow the parent's home.
		//
		// Skipped for actions marked `broadcast=true` (e.g. STAT): for those,
		// `audience=None` is the documented "post to own wall / fan out to
		// followers" signal. Inheriting the parent's audience here would set
		// `audience=<our id_tag>` for community-hosted parents, which makes
		// `schedule_delivery` fall through the broadcast branch and produce
		// zero recipients (issuer == audience), so the action would never
		// federate.
		let is_broadcast = dsl
			.definition_for(self.action.typ.as_ref(), self.action.sub_typ.as_deref())
			.and_then(|d| d.behavior.broadcast)
			.unwrap_or(false);
		let resolved_audience = if self.action.audience_tag.is_none() && !is_broadcast {
			helpers::resolve_parent_audience(
				app.meta_adapter.as_ref(),
				self.tn_id,
				self.action.parent_id.as_deref(),
			)
			.await
		} else {
			None
		};
		let effective_audience = self.action.audience_tag.clone().or(resolved_audience);

		// 1e. Regenerate key if subject was resolved (changed from @xxx to a1~xxx)
		let resolved_key = if subject.is_some()
			&& self.action.subject.as_ref().is_some_and(|s| s.starts_with('@'))
		{
			// Subject was a reference that got resolved - regenerate the key
			dsl.definition_for(self.action.typ.as_ref(), self.action.sub_typ.as_deref())
				.and_then(|d| d.key_pattern.as_deref())
				.map(|pattern| {
					helpers::apply_key_pattern(
						pattern,
						self.action.typ.as_ref(),
						&self.id_tag,
						effective_audience.as_deref(),
						self.action.parent_id.as_deref(),
						subject.as_deref(),
						self.action.content.as_ref(),
					)
				})
		} else {
			None
		};

		// Create a modified action with resolved audience and subject for token generation and delivery
		let action_with_resolved = CreateAction {
			audience_tag: effective_audience.clone(),
			subject: subject.clone(),
			..self.action.clone()
		};

		// 2. Generate action token and get action_id
		let (action_id, action_token) = generate_action_token(
			app,
			self.tn_id,
			&action_with_resolved,
			attachments.as_ref(),
			subject.as_deref(),
		)
		.await?;

		// 3. Each attachment gets a managed entry carrying this action's audience, before the
		// action goes live so a finalized action never lacks one. Granting it early widens
		// nothing: `may_attach` already proved the actor may publish the content. A foreign
		// room (the audience's) gates nothing here, so it is not stamped: no local subject
		// could pass it.
		// 3b then finalizes the action; a failure in either undoes the managed entries.
		let channel = self.action.channel.as_deref().filter(|c| is_local_channel(c, &self.id_tag));
		let attachments_refs: Option<Vec<&str>> =
			attachments.as_ref().map(|v| v.iter().map(AsRef::as_ref).collect());
		let stored = async {
			for (file_id, name) in attachments.iter().flatten().zip(&attachment_names) {
				app.meta_adapter
					.create_managed_entry(
						self.tn_id,
						file_id,
						name,
						Some(&action_id),
						self.action.visibility,
						channel,
					)
					.await?;
			}
			// 3b. Finalize action in database (including resolved audience)
			finalize_action(
				app,
				self.tn_id,
				self.a_id,
				&action_id,
				&action_token,
				meta_adapter::FinalizeActionOptions {
					attachments: attachments_refs.as_deref(),
					subject: subject.as_deref(),
					audience_tag: effective_audience.as_deref(),
					key: resolved_key.as_deref(),
				},
			)
			.await
		}
		.await;
		if let Err(e) = stored {
			if let Err(cleanup) =
				app.meta_adapter.delete_managed_entries(self.tn_id, &action_id).await
			{
				warn!(action_id = %action_id, "managed entry cleanup failed: {}", cleanup);
			}
			return Err(e);
		}

		// 4. Process after storage (unified: hooks, WebSocket, fanout, delivery)
		let temp_id = format!("@{}", self.a_id);

		// Build Action struct for unified processing
		let action_for_processing = meta_adapter::Action {
			action_id: action_id.clone(),
			typ: action_with_resolved.typ.clone(),
			sub_typ: action_with_resolved.sub_typ.clone(),
			issuer_tag: self.id_tag.clone(),
			parent_id: action_with_resolved.parent_id.clone(),
			root_id: helpers::resolve_root_id(
				app.meta_adapter.as_ref(),
				self.tn_id,
				action_with_resolved.parent_id.as_deref(),
			)
			.await,
			audience_tag: action_with_resolved.audience_tag.clone(),
			content: helpers::serialize_content(action_with_resolved.content.as_ref())
				.map(String::into_boxed_str),
			attachments: attachments.clone(),
			subject: subject.clone(),
			created_at: Timestamp::now(),
			expires_at: action_with_resolved.expires_at,
			visibility: action_with_resolved.visibility,
			flags: action_with_resolved.flags.clone(),
			x: action_with_resolved.x.clone(),
			hat_tag: action_with_resolved.hat.clone(),
			via: action_with_resolved.via.clone(),
			channel: action_with_resolved.channel.clone(),
		};

		// Fetch attachment views (with dimensions) for WebSocket forwarding
		let attachment_views = if attachments.is_some() {
			app.meta_adapter
				.get_action(self.tn_id, &action_id)
				.await
				.ok()
				.flatten()
				.and_then(|a| a.attachments)
		} else {
			None
		};

		post_store::process_after_store(
			app,
			self.tn_id,
			&action_for_processing,
			attachment_views.as_deref(),
			ProcessingContext::Outbound { temp_id: Some(temp_id.into()) },
			post_store::Approval::Active,
		)
		.await?;

		if self.scheduled {
			let data = serde_json::json!({ "type": self.action.typ });
			let n = cloudillo_core::notify::NewNotification {
				ref_: Some(action_id.clone()),
				..cloudillo_core::notify::NewNotification::system("action.published", data, None)
			};
			cloudillo_core::notify::notify(app, self.tn_id, n).await;
		}

		info!("← ACTION.CREATED: {} type={}", action_id, self.action.typ);
		Ok(())
	}
}

/// Resolve file attachment references to content ids (`@f_id` → file_id, an entry id → its
/// content id). The HTTP handler already rewrites to content ids; this covers the other
/// creators (drafts, hooks).
pub(crate) async fn resolve_attachments(
	app: &App,
	tn_id: TnId,
	attachments: Option<&Vec<Box<str>>>,
) -> ClResult<Option<Vec<Box<str>>>> {
	let Some(attachments) = attachments else {
		return Ok(None);
	};

	let mut resolved = Vec::with_capacity(attachments.len());
	for a in attachments {
		let id = if a.starts_with('@') {
			a.clone()
		} else {
			match app.meta_adapter.resolve_file(tn_id, a).await? {
				FileResolution::Entry(view) => view.file_id.unwrap_or_else(|| a.clone()),
				// Several entries: only a content id names them, keep it.
				FileResolution::NotFound | FileResolution::Ambiguous => a.clone(),
			}
		};
		resolved.push(match id.strip_prefix('@') {
			Some(f_id) => app.meta_adapter.get_file_id(tn_id, f_id.parse()?).await?,
			None => id,
		});
	}
	Ok(Some(resolved))
}

/// Resolve subject reference.
///
/// - `@<digits>` (in-batch placeholder) → fetches the action's `action_id`.
/// - `@<id_tag>` (identity reference) → preserved verbatim through
///   federation; the receiver sees the same string.
/// - `@<id_tag>~<name>` (channel) → preserved verbatim.
/// - bare action id (e.g. `a1~…`) → preserved verbatim.
async fn resolve_subject(
	app: &App,
	tn_id: TnId,
	subject: Option<&str>,
) -> ClResult<Option<Box<str>>> {
	let Some(subject) = subject else {
		return Ok(None);
	};

	match parse_subject_ref(subject) {
		Some(SubjectRef::Placeholder(a_id)) => {
			let action_id = app.meta_adapter.get_action_id(tn_id, a_id).await?;
			Ok(Some(action_id))
		}
		Some(SubjectRef::Identity(_) | SubjectRef::Action(_) | SubjectRef::Channel { .. }) => {
			Ok(Some(subject.into()))
		}
		None => Ok(None),
	}
}

/// Generate action token and compute action_id
async fn generate_action_token(
	app: &App,
	tn_id: TnId,
	action: &CreateAction,
	attachments: Option<&Vec<Box<str>>>,
	subject: Option<&str>,
) -> ClResult<(Box<str>, Box<str>)> {
	let dsl = app.ext::<Arc<DslEngine>>()?;

	// Resolve flags: explicit > default_flags from action type definition
	let flags = action.flags.clone().or_else(|| {
		dsl.definition_for(action.typ.as_ref(), action.sub_typ.as_deref())
			.map(|d| &d.behavior)
			.and_then(|b| b.default_flags.as_ref())
			.map(|f: &String| Box::from(f.as_str()))
	});

	let action_for_token = CreateAction {
		typ: action.typ.clone(),
		sub_typ: action.sub_typ.clone(),
		parent_id: action.parent_id.clone(),
		audience_tag: action.audience_tag.clone(),
		content: action.content.clone(),
		attachments: attachments.cloned(),
		subject: subject.map(Into::into), // Use resolved subject
		expires_at: action.expires_at,
		visibility: action.visibility,
		channel: action.channel.clone(),
		flags,
		hat: action.hat.clone(),
		via: action.via.clone(),
		x: None, // x is stored in DB but not in JWT token
		..Default::default()
	};

	// Try to create action token, if it fails due to missing key, create one and retry
	let action_token =
		match app.auth_adapter.create_action_token(tn_id, action_for_token.clone()).await {
			Ok(token) => token,
			Err(Error::DbError) => {
				// Key might be missing - create one and retry
				info!("No signing key found for tenant {}, creating one automatically", tn_id.0);
				app.auth_adapter.create_profile_key(tn_id, None).await?;
				// New signing key minted long after the profile went live →
				// the `keys` array in /api/me changed; drop the cached entry so
				// followers pick up the new key on their next poll.
				app.profile_me.invalidate(tn_id);
				app.auth_adapter.create_action_token(tn_id, action_for_token).await?
			}
			Err(e) => return Err(e),
		};
	let action_id = hasher::hash("a", action_token.as_bytes());

	Ok((action_id, action_token))
}

/// Finalize action in database and store token
async fn finalize_action(
	app: &App,
	tn_id: TnId,
	a_id: u64,
	action_id: &str,
	action_token: &str,
	options: meta_adapter::FinalizeActionOptions<'_>,
) -> ClResult<()> {
	// Token first: once `finalize_action` commits `status='A'`, a failure here would make the
	// caller's cleanup delete managed entries of an already Active action.
	app.meta_adapter.store_action_token(tn_id, action_id, action_token).await?;
	app.meta_adapter.finalize_action(tn_id, a_id, action_id, options).await?;
	// Where a locally created action first gets an `action_id` and goes Active;
	// until now the row could not be indexed at all.
	cloudillo_core::search_index_action(app, tn_id, action_id);

	Ok(())
}

/// Determine delivery recipients for federation (direct messaging only)
async fn determine_recipients(
	_app: &App,
	_tn_id: TnId,
	id_tag: &str,
	_action_id: &str,
	action: &CreateAction,
) -> ClResult<Vec<Box<str>>> {
	// Only deliver to specific audience (no broadcast to followers)
	if let Some(audience_tag) = &action.audience_tag {
		if audience_tag.as_ref() == id_tag {
			Ok(Vec::new())
		} else {
			Ok(vec![audience_tag.clone()])
		}
	} else {
		// No audience - nothing to deliver
		Ok(Vec::new())
	}
}

/// Draft publish Task - publishes a draft action at a scheduled time
#[derive(Debug, Serialize, Deserialize)]
pub struct DraftPublishTask {
	tn_id: TnId,
	/// The issuer — the tenant, as on the direct-post path.
	id_tag: Box<str>,
	/// The draft's author. Handed to [`ActionCreatorTask`] so a draft publishes with exactly the
	/// publication authority the same post would have had gone out directly. `None` on a task
	/// persisted before this field existed.
	#[serde(default)]
	actor_id_tag: Option<Box<str>>,
	a_id: u64,
	action: CreateAction,
	/// Scheduled publish time — included in serialized params so rescheduling
	/// produces different params, forcing the scheduler to replace the old task.
	scheduled_at: Timestamp,
	/// The draft row `action` was gated from (`draft_to_create`). A row that differs was edited
	/// after this task was queued, and that edit queued its own task.
	row: CreateAction,
}

/// Serializes every draft state change (PATCH, publish, cancel, scheduled publish), so a check
/// of the row's status and the write that follows see the same row.
// One global lock across all tenants; per-draft keyed locks if contention shows.
pub(crate) static DRAFT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl DraftPublishTask {
	pub fn new(
		tn_id: TnId,
		id_tag: Box<str>,
		actor_id_tag: Box<str>,
		a_id: u64,
		action: CreateAction,
		row: CreateAction,
		scheduled_at: Timestamp,
	) -> Arc<Self> {
		Arc::new(Self {
			tn_id,
			id_tag,
			actor_id_tag: Some(actor_id_tag),
			a_id,
			action,
			scheduled_at,
			row,
		})
	}
}

/// The `CreateAction` a stored draft (`R`/`S`) row publishes as.
pub(crate) fn draft_to_create(view: &meta_adapter::ActionView) -> CreateAction {
	CreateAction {
		typ: view.typ.clone(),
		sub_typ: view.sub_typ.clone(),
		parent_id: view.parent_id.clone(),
		audience_tag: view.audience.as_ref().map(|a| a.id_tag.clone()),
		content: view.content.clone(),
		attachments: view
			.attachments
			.as_ref()
			.map(|a| a.iter().map(|av| av.file_id.clone()).collect()),
		subject: view.subject.clone(),
		expires_at: view.expires_at.map(Into::into),
		visibility: view.visibility,
		flags: view.flags.clone(),
		x: view.x.clone(),
		draft: None,
		publish_at: None,
		hat: view.hat.as_ref().map(|h| h.id_tag.clone()),
		via: view.via.clone(),
		channel: view.channel.clone(),
	}
}

#[async_trait]
impl Task<App> for DraftPublishTask {
	fn kind() -> &'static str {
		"action.draft_publish"
	}
	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		let task: DraftPublishTask = serde_json::from_str(ctx)?;
		Ok(Arc::new(task))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(serde_json::to_string(self)?)
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		info!("→ DRAFT.PUBLISH: a_id={} type={}", self.a_id, self.action.typ);

		let a_id_ref = format!("@{}", self.a_id);
		let _draft = DRAFT_LOCK.lock().await;

		// Verify the action is still scheduled
		let action_view = app.meta_adapter.get_action(self.tn_id, &a_id_ref).await?;
		let Some(action_view) = action_view else {
			info!("Draft {} no longer exists, skipping publish", a_id_ref);
			return Ok(());
		};

		if action_view.status.as_deref() != Some("S") {
			info!(
				"Draft {} status is {:?}, not 'S' — skipping publish",
				a_id_ref, action_view.status
			);
			return Ok(());
		}
		if serde_json::to_value(draft_to_create(&action_view))? != serde_json::to_value(&self.row)?
		{
			info!(
				"Draft {} edited since this task was queued — its own task publishes it",
				a_id_ref
			);
			return Ok(());
		}

		// Sign the shape `gate_create` passed when this task was (re)scheduled.
		let current_action = self.action.clone();

		// Transition status from 'S' (scheduled) to 'P' (pending)
		let update_opts = meta_adapter::UpdateActionDataOptions {
			status: Patch::Value('P'),
			..Default::default()
		};
		app.meta_adapter.update_action_data(self.tn_id, &a_id_ref, &update_opts).await?;

		// Schedule ActionCreatorTask to finalize (sign JWT, deliver)
		let file_deps =
			collect_file_deps(app, self.tn_id, current_action.attachments.as_ref()).await?;
		let actor = self.actor_id_tag.clone().unwrap_or_else(|| self.id_tag.clone());
		let task = Arc::new(ActionCreatorTask {
			tn_id: self.tn_id,
			id_tag: self.id_tag.clone(),
			actor_id_tag: Some(actor),
			a_id: self.a_id,
			action: current_action,
			scheduled: true,
		});
		app.scheduler
			.task(task)
			.key(format!("{},{}", self.tn_id, self.a_id))
			.depend_on(file_deps)
			.schedule()
			.await?;

		info!("← DRAFT.PUBLISHED: a_id={}", self.a_id);
		Ok(())
	}
}

/// Action verifier generator Task
#[derive(Debug, Serialize, Deserialize)]
pub struct ActionVerifierTask {
	tn_id: TnId,
	token: Box<str>,
	/// Optional client IP address for rate limiting (stored as string for serialization)
	#[serde(default)]
	client_address: Option<Box<str>>,
}

impl ActionVerifierTask {
	pub fn new(tn_id: TnId, token: Box<str>, client_address: Option<Box<str>>) -> Arc<Self> {
		Arc::new(Self { tn_id, token, client_address })
	}

	// Pre-JSON input of rows queued before the upgrade; drop at 1.0.
	// Format: "tn_id,token" or "tn_id,token,client_address"
	fn build_legacy(ctx: &str) -> ClResult<Self> {
		let parts: Vec<&str> = ctx.splitn(3, ',').collect();
		let (Some(tn_id), Some(token)) = (parts.first(), parts.get(1)) else {
			return Err(Error::Internal("invalid ActionVerifier context format".into()));
		};
		Ok(Self {
			tn_id: TnId(tn_id.parse()?),
			token: (*token).into(),
			client_address: parts.get(2).map(|&s| s.into()),
		})
	}
}

#[async_trait]
impl Task<App> for ActionVerifierTask {
	fn kind() -> &'static str {
		"action.verify"
	}
	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		let task = if ctx.trim_start().starts_with('{') {
			serde_json::from_str::<Self>(ctx)?
		} else {
			Self::build_legacy(ctx)?
		};
		Ok(Arc::new(task))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(serde_json::to_string(self)?)
	}

	async fn run(&self, app: &App) -> ClResult<()> {
		let action_id = hasher::hash("a", self.token.as_bytes());
		debug!("Running task action.verify {}", action_id);

		process::process_inbound_action_token(
			app,
			self.tn_id,
			&action_id,
			&self.token,
			false,
			self.client_address.as_ref().map(ToString::to_string),
			crate::post_store::Origin::Live,
		)
		.await?;

		debug!("Finished task action.verify {}", action_id);
		Ok(())
	}

	async fn on_failed(&self, app: &App, attempts: u16, last_error: &str) {
		// All retries exhausted while verifying / activating this inbound action.
		// Flip the row to 'F' so it never appears in client listings (which
		// filter on status='A'). The descriptor invariant holds because the
		// action never reached 'A' on a partial sync.
		let action_id = hasher::hash("a", self.token.as_bytes());
		error!(
			"ACTIVATE: action {} failed permanently after {} attempts: {}",
			action_id, attempts, last_error
		);
		let opts = cloudillo_types::meta_adapter::UpdateActionDataOptions {
			status: cloudillo_types::types::Patch::Value('F'),
			..Default::default()
		};
		// A token that was never stored (ephemeral, or refused before storing) has no row.
		match app.meta_adapter.update_action_data(self.tn_id, &action_id, &opts).await {
			Ok(()) => cloudillo_core::search_index_action(app, self.tn_id, &action_id),
			Err(Error::NotFound) => {}
			Err(e) => {
				warn!("  failed to mark action {} as 'F' after retry exhaustion: {}", action_id, e);
			}
		}
	}
}

/// Is an APRV to `aud` a reply to the issuer of a subject that was addressed to us (`us`)?
fn is_aprv_reply_to_issuer(
	subject_issuer: &str,
	subject_audience: Option<&str>,
	aud: &str,
	us: &str,
) -> bool {
	subject_audience == Some(us) && subject_issuer == aud
}

/// The tenant's `profile.default_visibility` as a char; unset or unreadable falls back to followers.
pub(crate) async fn default_visibility(app: &App, tn_id: TnId) -> ClResult<char> {
	match app.settings.get_string(tn_id, "profile.default_visibility").await {
		Ok(word) => {
			Ok(cloudillo_types::api_enums::visibility::from_word(&word).unwrap_or_else(|| {
				warn!("tenant {tn_id}: bad profile.default_visibility {word:?}, using followers");
				'F'
			}))
		}
		Err(Error::SettingNotFound(_)) => Ok('F'),
		Err(e) => Err(e),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_action_verifier_build_legacy() {
		let ctx = "1,tok.en,10.0.0.1";
		assert_eq!(ActionVerifierTask::build(0, ctx).unwrap().kind_of(), "action.verify");

		let task = ActionVerifierTask::build_legacy(ctx).unwrap();
		assert_eq!(task.tn_id, TnId(1));
		assert_eq!(&*task.token, "tok.en");
		assert_eq!(task.client_address.as_deref(), Some("10.0.0.1"));

		let task = ActionVerifierTask::build_legacy("1,tok.en").unwrap();
		assert_eq!(task.client_address, None);
	}

	#[test]
	fn aprv_reply_needs_subject_addressed_to_us_from_recipient() {
		assert!(is_aprv_reply_to_issuer(
			"member.example",
			Some("team.example"),
			"member.example",
			"team.example"
		));
		assert!(!is_aprv_reply_to_issuer(
			"member.example",
			Some("other.example"),
			"member.example",
			"team.example"
		));
		assert!(!is_aprv_reply_to_issuer(
			"member.example",
			Some("team.example"),
			"stranger.example",
			"team.example"
		));
	}

	#[test]
	fn only_own_rooms_are_local() {
		assert!(is_local_channel("@club.example~room", "club.example"));
		assert!(!is_local_channel("@club.example~room", "alice.example"));
		assert!(!is_local_channel("club.example~room", "club.example"));
		assert!(!is_local_channel("@club.example", "club.example"));
	}

	/// The attachment gate (`may_attach`) is handed `actor()`, not the issuer. On a community
	/// tenant the issuer is the community and the actor is the member who pinned the attachment,
	/// so passing the issuer would refuse every member-pinned attachment. Both creation
	/// paths — a direct post and a published draft — must arrive at the same actor.
	#[test]
	fn both_creation_paths_name_the_same_actor() {
		let action = CreateAction { typ: "POST".into(), ..Default::default() };
		let direct = ActionCreatorTask::new(
			TnId(1),
			"club.example.com".into(),
			"alice.example.com".into(),
			7,
			action.clone(),
		);
		let draft = DraftPublishTask::new(
			TnId(1),
			"club.example.com".into(),
			"alice.example.com".into(),
			7,
			action.clone(),
			action.clone(),
			Timestamp::now(),
		);
		let from_draft = ActionCreatorTask::new(
			draft.tn_id,
			draft.id_tag.clone(),
			draft.actor_id_tag.clone().unwrap_or_else(|| draft.id_tag.clone()),
			draft.a_id,
			action,
		);
		assert_eq!(direct.actor(), "alice.example.com");
		assert_eq!(from_draft.actor(), direct.actor());
		// The issuer is untouched by all this — it is still the community.
		assert_eq!(direct.id_tag.as_ref(), "club.example.com");
	}

	/// A task persisted before `actor_id_tag` existed still deserializes, and falls back to the
	/// issuer — which is exactly what it was scheduled with.
	#[test]
	fn a_pre_existing_task_falls_back_to_the_issuer() {
		let ctx = r#"{"tn_id":1,"id_tag":"alice.example.com","a_id":3,
			"action":{"type":"POST"}}"#;
		let task: ActionCreatorTask =
			serde_json::from_str(ctx).expect("old serialized form still parses");
		assert_eq!(task.actor(), "alice.example.com");
	}

	#[test]
	fn test_create_action_struct() {
		let action = CreateAction {
			typ: "MSG".into(),
			audience_tag: Some("bob.example.com".into()),
			content: Some(serde_json::Value::String("Hello".to_string())),
			..Default::default()
		};

		assert_eq!(action.typ.as_ref(), "MSG");
		assert_eq!(action.content, Some(serde_json::Value::String("Hello".to_string())));
		assert_eq!(action.audience_tag.as_deref(), Some("bob.example.com"));
	}

	#[test]
	fn test_create_action_without_audience() {
		let action = CreateAction {
			typ: "POST".into(),
			sub_typ: Some("TEXT".into()),
			content: Some(serde_json::Value::String("Hello world".to_string())),
			flags: Some("RC".into()), // Reactions and comments allowed
			..Default::default()
		};

		assert_eq!(action.typ.as_ref(), "POST");
		assert!(action.audience_tag.is_none());
		assert_eq!(action.flags.as_deref(), Some("RC"));
	}

	#[test]
	fn test_create_path_rejects_field_constraint_violation() {
		let mut dsl = crate::dsl::DslEngine::new();
		// APRV forbids content and requires a subject (the approved action).
		dsl.load_definition_from_json(
			r#"
			{
				"type": "APRV",
				"version": "1.0",
				"description": "Owner approval relay",
				"fields": {
					"content": "forbidden",
					"subject": "required"
				},
				"behavior": {},
				"hooks": {}
			}
			"#,
		)
		.expect("definition should load");

		// Violates the content=Forbidden constraint → rejected at create.
		let bad = CreateAction {
			typ: "APRV".into(),
			subject: Some("a1~subject".into()),
			content: Some(serde_json::Value::String("nope".to_string())),
			..Default::default()
		};
		assert!(matches!(super::validate_shape(&dsl, &bad), Err(Error::ValidationError(_))));

		// Well-formed APRV: subject present, no content → accepted.
		let good = CreateAction {
			typ: "APRV".into(),
			subject: Some("a1~subject".into()),
			..Default::default()
		};
		assert!(super::validate_shape(&dsl, &good).is_ok());

		// Missing the required subject → rejected too.
		let no_subject = CreateAction { typ: "APRV".into(), ..Default::default() };
		assert!(matches!(super::validate_shape(&dsl, &no_subject), Err(Error::ValidationError(_))));
	}

	/// A media post needs no caption but needs its attachment; a text post still needs text.
	#[test]
	fn test_media_post_without_caption() {
		let mut dsl = crate::dsl::DslEngine::new();
		for def in crate::dsl::definitions::get_definitions() {
			dsl.load_definition(def);
		}
		let post = |sub: &str, attachments: Option<Vec<Box<str>>>| CreateAction {
			typ: "POST".into(),
			sub_typ: Some(sub.into()),
			content: Some(serde_json::Value::String(String::new())),
			attachments,
			..Default::default()
		};

		assert!(super::validate_shape(&dsl, &post("IMG", Some(vec!["f1~img".into()]))).is_ok());
		assert!(super::validate_shape(&dsl, &post("IMG", None)).is_err());
		assert!(super::validate_shape(&dsl, &post("TEXT", None)).is_err());
	}
}

// vim: ts=4
