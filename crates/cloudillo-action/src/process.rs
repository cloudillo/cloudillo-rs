// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use cloudillo_types::utils::decode_jwt_no_verify;
use jsonwebtoken::{self as jwt, Algorithm, Validation};
use std::net::IpAddr;

use std::sync::Arc;

use cloudillo_core::abac::VisibilityLevel;
use cloudillo_core::rate_limit::{PenaltyReason, PowPenaltyReason, RateLimitApi};
use cloudillo_core::roles::{CONTRIBUTOR_LEVEL, role_level};
use cloudillo_types::auth_adapter::{ActionToken, AuditCategory, AuditEvent};
use cloudillo_types::badges::is_badge_type;
use cloudillo_types::meta_adapter::{self, AttachmentView, ProfileStatus, ProfileType};
use cloudillo_types::roles::hat_peer;

use crate::{
	dsl::DslEngine,
	hat, helpers,
	key_cache::KeyFetchCache,
	native_hooks::ownership::owns_subject,
	post_store::{self, Effects, Origin, ProcessingContext},
	prelude::*,
	subject_ref::{SubjectRef, parse_subject_ref},
};

/// Split a stored public key `ALG:<spki-base64>` into its algorithm and SPKI part.
/// Unprefixed keys (written before the prefix existed) are ES384. SPKI base64 has no `:`.
/// An unknown algorithm is `Error::Unsupported`, not a forgery.
fn split_key_alg(key: &str) -> ClResult<(Algorithm, &str)> {
	match key.split_once(':') {
		None => Ok((Algorithm::ES384, key)),
		Some(("ES384", spki)) => Ok((Algorithm::ES384, spki)),
		Some((alg, _)) => Err(Error::Unsupported(format!(
			"key algorithm {}",
			alg.chars().take(32).collect::<String>()
		))),
	}
}

/// Verify JWT signature with a public key (`ALG:<spki>` or unprefixed ES384).
/// The JWS header `alg` must match the key's algorithm, else `Error::Unauthorized`:
/// the header is attacker-controlled, so a mismatch is a bad signature.
fn verify_jwt_signature(token: &str, public_key: &str) -> ClResult<ActionToken> {
	let (alg, spki) = split_key_alg(public_key)?;
	let header_alg = jwt::decode_header(token)?.alg;
	if header_alg != alg {
		warn!("token alg {:?} does not match key alg {:?}", header_alg, alg);
		return Err(Error::Unauthorized);
	}

	// Only EC algorithms reach here: `split_key_alg` knows ES384 alone.
	let public_key_pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----", spki);

	let mut validation = Validation::new(alg);
	validation.validate_aud = false;
	validation.set_required_spec_claims(&["iss"]);

	let mut action: ActionToken = jwt::decode(
		token,
		&jwt::DecodingKey::from_ec_pem(public_key_pem.as_bytes())
			.inspect_err(|err| error!("from_ec_pem err: {}", err))?,
		&validation,
	)?
	.claims;

	// Legacy peers may still sign the removed second-degree rung; it always meant Followers.
	action.v = helpers::legacy_visibility(action.v);

	Ok(action)
}

/// Failure-cache slot deduping the unsupported-key audit per issuer; not a valid key id.
const UNSUPPORTED_AUDIT_KEY: &str = "~unsupported-audit";

/// Audit a key or token whose algorithm we do not support (no IP penalty is applied).
///
/// One audit row per issuer per failure TTL: the key id is issuer-chosen, so keying the
/// dedupe on it would let a peer write a row per token.
async fn audit_unsupported_key(
	app: &App,
	key_cache: &KeyFetchCache,
	tn_id: TnId,
	issuer: &str,
	key_id: &str,
	e: &Error,
) {
	warn!("  unsupported key for {}:{}: {}", issuer, key_id, e);
	if key_cache.check_failure(issuer, UNSUPPORTED_AUDIT_KEY).is_some() {
		return;
	}
	key_cache.record_failure(issuer, UNSUPPORTED_AUDIT_KEY, e);
	let ev = AuditEvent {
		tn_id: Some(tn_id),
		details: Some(serde_json::json!({
			"issuer": issuer,
			"keyId": key_id,
			"error": e.to_string(),
		})),
		..AuditEvent::new(AuditCategory::Admin, "federation.key.unsupported", "fail")
	};
	cloudillo_core::audit::record(app, ev).await;
}

/// Try verifying with the SQLite-cached key.
///
/// Returns:
/// - `Some(Ok(action))` — cache hit and signature valid (caller should return this).
/// - `Some(Err(e))` — `Error::Unsupported` (unknown stored key algorithm): a `/me`
///   refetch would not help, so it propagates.
/// - `None` — fall through to HTTP fetch (cache miss, expired, DB error, **or**
///   stale-key signature failure). When the entry was present but the signature
///   failed, the cached key bytes are returned via `stale_key_out` so the caller
///   can detect refresh-with-same-key thrash.
///
/// Note: this function intentionally does **not** penalize on signature failure.
/// A cached key may be stale; penalizing here would punish honest clients for
/// our own stale data. Penalties are only applied after the HTTP-fetch path
/// confirms the bad signature against a freshly fetched key.
async fn try_cached_key_verify(
	app: &App,
	token: &str,
	issuer: &str,
	key_id: &str,
	stale_key_out: &mut Option<Box<str>>,
) -> Option<ClResult<ActionToken>> {
	match app.meta_adapter.read_profile_public_key(issuer, key_id).await {
		Ok((public_key, expires_at)) => {
			if expires_at <= Timestamp::now() {
				debug!("  cached key expired at {}, fetching fresh", expires_at);
				return None;
			}
			debug!("  using cached key (expires at {})", expires_at);
			match verify_jwt_signature(token, &public_key) {
				Ok(action) => {
					info!("← VERIFIED: type={} from={}", action.t, action.iss);
					Some(Ok(action))
				}
				Err(e @ Error::Unsupported(_)) => Some(Err(e)),
				Err(e) => {
					// Stale-cache hypothesis: cached key may have been overwritten
					// by a key rotation. Fall through to HTTP fetch for an
					// authoritative refresh. Do not penalize yet — that happens
					// only if the freshly fetched key also fails to verify.
					info!(
						"  cached_key_signature_failure for {}:{}: {} (refetching)",
						issuer, key_id, e
					);
					*stale_key_out = Some(public_key);
					None
				}
			}
		}
		Err(Error::NotFound) => {
			debug!("  no cached key, fetching from remote");
			None
		}
		Err(e) => {
			warn!("  key cache read error: {}, fetching from remote", e);
			None
		}
	}
}

/// How far in the future an inbound token's `iat` may be. Inbound rows keep `created_at = iat`,
/// which orders `x_if_newer` updates (SUBS:ROLE, CONV:UPD): a far-future one would freeze them.
const MAX_IAT_SKEW_SECS: i64 = 300;

/// Verify an action token using 3-tier caching:
/// 1. Check failure cache (in-memory) - return early if cached failure
/// 2. Check SQLite key_cache - use if valid
/// 3. HTTP fetch - cache results (success to DB, failure to memory)
///
/// If client_ip is provided and verification fails, rate limiting penalties are applied.
pub async fn verify_action_token(
	app: &App,
	tn_id: TnId,
	token: &str,
	client_ip: Option<&IpAddr>,
) -> ClResult<ActionToken> {
	let action_not_validated: ActionToken = decode_jwt_no_verify(token)?;
	let issuer = &action_not_validated.iss;
	let key_id = &action_not_validated.k;
	if action_not_validated.iat.0 > Timestamp::now().0 + MAX_IAT_SKEW_SECS {
		warn!("  rejected: iat {} is in the future", action_not_validated.iat.0);
		return Err(Error::Unauthorized);
	}

	// The action format constrains its identities (see `helpers::check_identity_field`).
	// Checked before the key fetch, so a malformed issuer cannot even trigger an
	// outbound request.
	helpers::check_identity_field("issuer", issuer).inspect_err(|e| warn!("  rejected: {e}"))?;
	if let Some(audience) = action_not_validated.aud.as_deref() {
		helpers::check_identity_field("audience", audience)
			.inspect_err(|e| warn!("  rejected: {e}"))?;
	}
	if let Some(subject) = action_not_validated.sub.as_deref() {
		helpers::check_subject_field(subject).inspect_err(|e| warn!("  rejected: {e}"))?;
	}

	// Instance federation policy (`federation.peers`), also before the key fetch: a refused
	// peer gets no outbound request and no further processing.
	cloudillo_core::federation_policy::check_peer(&app.settings, app.auth_adapter.as_ref(), issuer)
		.await?;

	info!("→ VERIFY: from={} key={}", issuer, key_id);

	let key_cache = app.ext::<Arc<KeyFetchCache>>()?;

	// 1. Check failure cache - return early if we recently failed to fetch this key
	if let Some(failure) = key_cache.check_failure(issuer, key_id) {
		debug!(
			"Key fetch for {}:{} blocked by cache (retry in {} secs)",
			issuer,
			key_id,
			failure.seconds_until_retry()
		);
		return Err(Error::ServiceUnavailable(format!(
			"Key fetch temporarily blocked (retry in {} secs)",
			failure.seconds_until_retry()
		)));
	}

	// 2. Check SQLite key cache - use if we have a cached key
	let mut stale_key: Option<Box<str>> = None;
	if let Some(result) = try_cached_key_verify(app, token, issuer, key_id, &mut stale_key).await {
		// Only a stored unknown-prefix key gets here; the fetch path never stores one.
		if let Err(e @ Error::Unsupported(_)) = &result {
			audit_unsupported_key(app, key_cache, tn_id, issuer, key_id, e).await;
		}
		return result;
	}

	// 3. HTTP fetch from remote instance
	let fetch_result: ClResult<
		cloudillo_types::types::ApiResponse<cloudillo_types::types::ProfileBase>,
	> = app.request.get_noauth(tn_id, issuer, "/me").await;

	match fetch_result {
		Ok(api_response) => {
			let key_data = api_response.data;

			// Find the key we need
			let key = key_data.keys.iter().find(|k| k.key_id.as_ref() == key_id.as_ref());

			if let Some(key) = key {
				let public_key = &key.public_key;

				// An unknown key algorithm is unsupported, not a forgery: no penalty, and
				// checked before the stale-key branch below, which penalises unverified.
				if let Err(e) = split_key_alg(public_key) {
					key_cache.record_failure(issuer, key_id, &e);
					audit_unsupported_key(app, key_cache, tn_id, issuer, key_id, &e).await;
					return Err(e);
				}

				// If we just refetched after a stale-cache failure and the bytes
				// are identical, the second verify will fail for the same reason —
				// this is a genuine bad signature, not a stale-cache artifact.
				// Penalize and return without redoing the verify.
				if let Some(ref stale) = stale_key
					&& stale.as_ref() == public_key.as_ref()
				{
					if let Some(ip) = client_ip
						&& let Err(pen_err) = app.rate_limiter.penalize(
							ip,
							PenaltyReason::TokenVerificationFailure,
							1,
						) {
						warn!("Failed to record token penalty for {}: {}", ip, pen_err);
					}
					warn!("  signature verification failed (refetched key matches stale)");
					return Err(Error::Unauthorized);
				}

				// Cache the (possibly refreshed) key in SQLite for future use,
				// honoring the owner-declared expiration from the remote profile.
				if let Err(e) = app
					.meta_adapter
					.add_profile_public_key(
						issuer,
						key_id,
						public_key,
						key.expires_at.map(Into::into),
					)
					.await
				{
					warn!("Failed to cache public key for {}:{}: {}", issuer, key_id, e);
				} else {
					debug!("Cached public key for {}:{}", issuer, key_id);
				}

				// Clear any previous failure entry
				key_cache.clear_failure(issuer, key_id);

				// Verify the signature
				match verify_jwt_signature(token, public_key) {
					Ok(action) => {
						info!("← VERIFIED: type={} from={}", action.t, action.iss);
						Ok(action)
					}
					Err(e) => {
						// Signature verification failed - penalize
						if let Some(ip) = client_ip
							&& let Err(pen_err) = app.rate_limiter.penalize(
								ip,
								PenaltyReason::TokenVerificationFailure,
								1,
							) {
							warn!("Failed to record token penalty for {}: {}", ip, pen_err);
						}
						warn!("  signature verification failed: {}", e);
						Err(e)
					}
				}
			} else {
				// Key not found in response - cache this as a failure
				let err = Error::NotFound;
				key_cache.record_failure(issuer, key_id, &err);
				Err(Error::Unauthorized)
			}
		}
		Err(e) => {
			// HTTP fetch failed - cache the failure
			warn!("Key fetch failed for {}:{}: {}", issuer, key_id, e);
			key_cache.record_failure(issuer, key_id, &e);
			Err(e)
		}
	}
}

/// How an inbound token reached us.
#[derive(Clone, Copy, Default)]
struct Via<'a> {
	/// Subject of a `deliver_subject` primary: the permission checks are skipped.
	pre_approved: bool,
	/// `(type, issuer)` of the primary it was bundled with.
	primary: Option<(&'a str, &'a str)>,
	/// Local role mapped under its hat's endorsement.
	hat_role: Option<&'a str>,
	/// The hat's own endorsement, bundled as a mirror's evidence.
	hat_evidence: Option<&'a str>,
	/// Live push or history-sync backfill; a bundle keeps its primary's origin.
	origin: Origin,
}

/// Process an inbound action token
pub async fn process_inbound_action_token(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	token: &str,
	is_sync: bool,
	client_address: Option<String>,
	origin: Origin,
) -> ClResult<Option<serde_json::Value>> {
	let result = process_inbound_action_token_inner(
		app,
		tn_id,
		action_id,
		token,
		is_sync,
		client_address.clone(),
		Via { origin, ..Via::default() },
	)
	.await?;

	// Process any related actions that came with this action
	// (only for regular inbound actions, not for pre-approved/related ones to avoid recursion).
	// Run in the background so a slow remote does not block the primary verifier.
	//
	// The caller's address rides along. Without it `verify_pow_if_conn` is a no-op and the
	// rate-limit penalties are skipped, and CONN is `allow_unknown` — so proof of work is the
	// only anti-spam gate on an unsolicited connection request. One PoW-paid primary on the
	// unauthenticated `/api/inbox` would otherwise carry `MAX_RELATED_TOKENS` more for free.
	let app_clone = app.clone();
	let action_id_clone: Box<str> = action_id.into();
	tokio::spawn(async move {
		Box::pin(process_related_actions(
			&app_clone,
			tn_id,
			&action_id_clone,
			client_address,
			origin,
		))
		.await;
	});

	Ok(result)
}

/// Process an inbound action token that is pre-approved (related action from APRV)
/// Skips permission checks since the action was already approved by the APRV issuer.
/// `primary` is the approving action's `(type, issuer)`. `hat_evidence` is the hat's own
/// endorsement bundled alongside, which a mirror needs to admit a token carrying `h`.
pub async fn process_preapproved_action_token(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	token: &str,
	primary: Option<(&str, &str)>,
	hat_evidence: Option<&str>,
	origin: Origin,
) -> ClResult<Option<serde_json::Value>> {
	process_inbound_action_token_inner(
		app,
		tn_id,
		action_id,
		token,
		false,
		None,
		Via { pre_approved: true, primary, hat_evidence, origin, ..Via::default() },
	)
	.await
}

async fn process_inbound_action_token_inner(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	token: &str,
	is_sync: bool,
	client_address: Option<String>,
	via: Via<'_>,
) -> ClResult<Option<serde_json::Value>> {
	let client_ip: Option<IpAddr> = client_address.as_ref().and_then(|addr| addr.parse().ok());

	// 1. Pre-verify PoW for CONN actions
	let action_preview: ActionToken = decode_jwt_no_verify(token)?;
	let is_conn_action = action_preview.t.starts_with("CONN");
	verify_pow_if_conn(app, is_conn_action, client_ip.as_ref(), token, &action_preview.iss)?;

	// 2. Verify action token (signature verification - always required!)
	let mut action =
		verify_and_handle_failure(app, tn_id, token, is_conn_action, client_ip.as_ref()).await?;

	// 2a. Backstop for the `/inbox` peek: an unknown type/subtype or `crit` name is refused
	// before anything is stored or the issuer's status is touched (step 2b).
	check_supported(app.ext::<Arc<DslEngine>>()?, &action)?;

	// 2b. Only a fresh primary token proves the issuer is alive now and lifts the automatic
	// "unreachable" suspension. A replayed old token doesn't, nor does a related token in someone
	// else's bundle. Runs before step 4 so `refuse_restricted_issuer` and the permission checks
	// see Active. The lift leaves `synced_at` alone. The throttled profile refresh waits for
	// post_store step 6 (`fresh_contact`), so a refused or blocked sender triggers no fetch.
	let fresh_contact = !via.pre_approved
		&& action.iat.0 >= Timestamp::now().0 - cloudillo_core::profile_status::FRESH_CONTACT_SECS;
	if fresh_contact {
		cloudillo_core::profile_status::lift_suspended(app, tn_id, &action.iss).await;
	}

	// 3. Resolve definition (try full type, then base type)
	let definition = resolve_definition(app, &action.t)?;

	// A `local_only` type never leaves its node: an inbound one is forged (APKG's
	// `{type}:{content.name}` key would also supersede our own package of that name).
	if definition.behavior.local_only.unwrap_or(false) {
		return Err(Error::PermissionDenied);
	}

	// 3b. Enforce declared field constraints + content schema on inbound actions.
	// `validate_*` returns `Error::ValidationError`; `?` propagates it to the
	// inbox/HTTP error response. Runs for normal inbound AND pre-approved related
	// tokens, so a smuggled/malformed related token is rejected too.
	{
		let dsl = app.ext::<Arc<DslEngine>>()?;
		dsl.validate_field_constraints(
			&action.t,
			action.c.as_ref().is_some_and(|c| !c.is_null()),
			action.aud.is_some(),
			action.sub.is_some(),
			action.p.is_some(),
			action.a.as_ref().is_some_and(|a| !a.is_empty()),
		)?;
		dsl.validate_content(&action.t, action.c.as_ref())?;
	}

	// 3c. Hatted actions (`h`) are admitted only under an endorsement, or relayed by the hat.
	// Checked on every side (hat, destination, mirror): only some types may carry a hat.
	let mut relay: Option<(Box<str>, Box<str>)> = None; // (our id_tag, member role)
	if action.h.is_some() {
		if !definition.behavior.allow_hat.unwrap_or(false) {
			warn!(action_id = %action_id, action_type = %action.t, "Hat not allowed for type");
			return Err(Error::PermissionDenied);
		}
		let us = app.meta_adapter.read_tenant(tn_id).await?.id_tag;
		let facts = hat_facts(app, tn_id, action_id, &action, &us, via).await?;
		match hat::admit_hatted(&action, &us, via.primary, facts) {
			hat::Admission::Store => {}
			hat::Admission::StoreUnhatted => action.h = None,
			hat::Admission::Relay => {
				let role = hat_relay_role(app, tn_id, &action).await?;
				relay = Some((us, role));
			}
			hat::Admission::Reject => {
				warn!(action_id = %action_id, issuer = %action.iss, "Unendorsed hatted action");
				return Err(Error::PermissionDenied);
			}
		}
	}

	// 4. Check permissions (skip for pre-approved related actions). A relay skips them
	// too: the member role replaces them, and the action targets content we do not host.
	if via.pre_approved || relay.is_some() {
		debug!(
			action_id = %action_id,
			action_type = %action.t,
			issuer = %action.iss,
			"Skipping permission check for pre-approved related action"
		);
		// The block holds whoever vouches for the action.
		refuse_restricted_issuer(app, tn_id, &action).await?;
	} else {
		check_inbound_permissions(app, tn_id, action_id, &action, definition, via.hat_role).await?;
	}

	// 5. Check subscription-based permissions (skip for pre-approved related actions)
	if !via.pre_approved && relay.is_none() {
		check_subscription_permissions(app, tn_id, &action, definition).await?;
	}

	// 5b. Check flag-based permissions (comments/reactions disabled)
	if !via.pre_approved && relay.is_none() {
		check_inbound_flags(app, tn_id, &action, definition).await?;
	}

	// 5c. Type-specific pre-store gates (`before_receive`): a post-store hook cannot undo the
	// row. Before the ephemeral branch, as it is an ephemeral type's only hook.
	crate::hooks::run_before_receive(
		app,
		crate::hooks::BeforeReceive {
			tn_id,
			token: token.into(),
			action: action.clone(),
			pre_approved: via.pre_approved,
			relayed: relay.is_some(),
			primary: via.primary.map(|(t, i)| (t.into(), i.into())),
			effects: via.origin.effects(),
		},
	)
	.await?;

	// Check if this is an ephemeral action (forward only, don't persist)
	let is_ephemeral = definition.behavior.ephemeral.unwrap_or(false);

	if is_ephemeral {
		// Ephemeral actions: forward to WebSocket but don't persist
		debug!(
			action_id = %action_id,
			action_type = %action.t,
			issuer = %action.iss,
			"Processing ephemeral action (forward only, no persistence)"
		);
		forward_inbound_action_to_websocket(app, tn_id, action_id, &action, via.origin.effects())
			.await;
		return Ok(None);
	}

	// 5. Resolve visibility and channel once for both store and processing
	let (visibility, inherited) = helpers::inherit_context(
		app.meta_adapter.as_ref(),
		tn_id,
		action.v,
		action.ch.clone(),
		action.p.as_deref(),
		action.sub.as_deref(),
	)
	.await;
	let channel = resolve_inbound_channel(app, tn_id, &action, inherited, via.hat_role).await?;

	let resolved_visibility = if via.pre_approved {
		visibility
	} else {
		// Type default first (e.g. RCPT → 'D', CONV → 'S'), as `task::create_action` does.
		let visibility = match visibility.or(definition.behavior.default_visibility) {
			Some(v) => v,
			None => crate::task::default_visibility(app, tn_id).await?,
		};

		match app.settings.get_string(tn_id, "profile.visibility_cap").await {
			Ok(cap_str) => Some(capped_visibility(tn_id, visibility, &cap_str)),
			Err(Error::SettingNotFound(_)) => Some(visibility),
			Err(e) => return Err(e),
		}
	};

	// 6. Store action in database
	let stored = store_inbound_action(
		app,
		&InboundActionContext {
			tn_id,
			action_id,
			token,
			action: &action,
			definition,
			is_conn_action,
			client_ip: client_ip.as_ref(),
			visibility: resolved_visibility,
			channel: channel.as_deref(),
		},
	)
	.await?;

	if !stored {
		return Ok(None);
	}
	// Storing a badge already retired the older one (`supersede_by_key`): an early return before
	// activation must not leave `/me` serving it.
	if is_badge_type(&action.t) {
		app.profile_me.invalidate(tn_id);
	}

	// 7. Process attachments (async only)
	if !is_sync && let Some(ref attachments) = action.a {
		process_inbound_action_attachments(
			app,
			tn_id,
			action_id,
			&action.iss,
			// The relaying hat syncs from the issuer: the audience has nothing until we relay.
			if relay.is_some() { None } else { action.aud.as_deref() },
			resolved_visibility,
			channel.as_deref(),
			attachments.clone(),
		)
		.await?;
	}

	// 8. Unified post-store processing (hooks, WebSocket, fanout, auto-approve)
	let (action_type, sub_type) = helpers::extract_type_and_subtype(&action.t);
	let content_str = helpers::serialize_content(action.c.as_ref()).map(String::into_boxed_str);
	let root_id =
		helpers::resolve_root_id(app.meta_adapter.as_ref(), tn_id, action.p.as_deref()).await;

	// Build owned Action for unified processing
	let action_for_processing = meta_adapter::Action {
		action_id: action_id.into(),
		typ: action_type.into_boxed_str(),
		sub_typ: sub_type.map(String::into_boxed_str),
		issuer_tag: action.iss.clone(),
		parent_id: action.p.clone(),
		root_id,
		audience_tag: action.aud.clone(),
		content: content_str,
		attachments: action.a.clone(),
		subject: action.sub.clone(),
		created_at: action.iat,
		expires_at: action.exp,
		visibility: resolved_visibility,
		flags: action.f.clone(),
		x: None,
		hat_tag: action.h.clone(),
		channel: channel.clone(),
	};

	// Convert attachments to AttachmentView (no dimensions for federated actions)
	let attachment_views: Option<Vec<AttachmentView>> = action.a.as_ref().map(|v| {
		v.iter()
			.map(|file_id| AttachmentView {
				file_id: file_id.clone(),
				dim: None,
				local_variants: None,
			})
			.collect()
	});

	let ctx = ProcessingContext::Inbound {
		client_address,
		is_sync,
		pre_approved: via.pre_approved,
		fresh_contact,
		origin: via.origin,
	};
	let result = post_store::process_after_store(
		app,
		tn_id,
		&action_for_processing,
		attachment_views.as_deref(),
		ctx.clone(),
	)
	.await?;

	// Write the action's final resting status once, after the full pipeline
	// (attachment sync + post-store) succeeded. Any failure earlier returned
	// an Err and left the row in 'V'/'P', so the verifier task can retry.
	//
	// The status is whatever the `on_receive` hook declared via
	// `HookResult.status`, defaulting to 'A' (active) when the hook had no
	// opinion. This is the single authoritative write: the hooks no longer
	// set the current action's status directly, so this no longer clobbers a
	// confirmation ('C') / rejected ('D') status the hook intended (the bug
	// where INVT invitee copies ended at 'A' instead of 'C'). The write is
	// idempotent on repeated verifier runs.
	// Endorse before the final status write: a failure leaves the row at 'V', so the
	// verifier retries. Only an accepted action is endorsed, never an aborted or rejected one.
	if let Some((us, role)) = &relay
		&& result.ws_forward_deferred
		&& result.status.is_none_or(|s| s == 'A')
	{
		hat::relay_hatted_action(app, tn_id, us, action_id, &action, role, ctx.effects()).await?;
	}

	let final_status = result.status.unwrap_or('A');
	let activate_opts = meta_adapter::UpdateActionDataOptions {
		status: cloudillo_types::types::Patch::Value(final_status),
		..Default::default()
	};
	if let Err(e) = app.meta_adapter.update_action_data(tn_id, action_id, &activate_opts).await {
		warn!("  failed to activate inbound action {}: {}", action_id, e);
		return Err(e);
	}
	// A badge is served by `/me` once at its resting status: drop a body rebuilt meanwhile.
	if is_badge_type(&action.t) {
		app.profile_me.invalidate(tn_id);
	}
	// The 'V' → 'A' transition is where a federated action becomes searchable;
	// the earlier 'P'/'V' writes never were. A relayed hatted action is not: it is addressed
	// elsewhere and readable here by the tenant only.
	if relay.is_none() {
		cloudillo_core::search_index_action(app, tn_id, action_id);
	}

	// Forward to WS clients now that the row holds its final status. Deferred
	// from process_after_store so the push (and any client refetch) never sees
	// the transient 'V' that the shell feed drops. Skipped when the hook aborted
	// processing (ws_forward_deferred == false), preserving prior behavior.
	if result.ws_forward_deferred {
		post_store::forward_to_websocket(
			app,
			tn_id,
			&action_for_processing,
			attachment_views.as_deref(),
			&ctx,
			result.status,
		)
		.await;
	}

	Ok(result.hook_result)
}

/// What the hat admission needs to know about an inbound hatted action.
async fn hat_facts(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	action: &ActionToken,
	us: &str,
	via: Via<'_>,
) -> ClResult<hat::HatFacts> {
	// A mirror verifies the hat's bundled endorsement itself, against the approving host.
	let attested = match (via.hat_evidence, via.primary) {
		(Some(evidence), Some((_, host))) if via.pre_approved => {
			match verify_action_token(app, tn_id, evidence, None).await {
				Ok(aprv) => hat::check_hat_attestation(&aprv, action, action_id, host),
				Err(e) => {
					warn!(action_id = %action_id, "Hat evidence failed to verify: {e}");
					false
				}
			}
		}
		_ => false,
	};
	let owns = if via.primary.is_none()
		&& action.aud.as_deref() != Some(us)
		&& let Some(sub) = action.sub.as_deref()
		&& let Some(subject) = app.meta_adapter.get_action(tn_id, sub).await?
	{
		owns_subject(&subject, us)
	} else {
		false
	};
	Ok(hat::HatFacts {
		pre_approved: via.pre_approved,
		endorsed: via.hat_role.is_some(),
		attested,
		owns_subject: owns,
	})
}

/// The role a member needs for us to relay their hatted action: a real, unrestricted role
/// here at contributor or above, toward a connected community. `peer_hat_roles` is advisory
/// and not consulted.
async fn hat_relay_role(app: &App, tn_id: TnId, action: &ActionToken) -> ClResult<Box<str>> {
	let aud = action.aud.as_deref().ok_or(Error::PermissionDenied)?;
	let connected_community = match app.meta_adapter.read_profile(tn_id, aud).await {
		Ok((_, p)) => {
			let (typ, usable, _) = hat_peer(&p);
			typ == ProfileType::Community && usable
		}
		Err(Error::NotFound) => false,
		Err(e) => return Err(e),
	};
	if !connected_community {
		warn!(member = %action.iss, audience = %aud, "Hat relay denied - not a connected community");
		return Err(Error::PermissionDenied);
	}
	let role = cloudillo_core::roles::active_member_role(app, tn_id, &action.iss)
		.await?
		.ok_or_else(|| {
			warn!(member = %action.iss, "Hat relay denied - not an active member");
			Error::PermissionDenied
		})?;
	if role_level(&role).is_none_or(|l| l < CONTRIBUTOR_LEVEL) {
		warn!(member = %action.iss, role = %role, "Hat relay denied - role below contributor");
		return Err(Error::PermissionDenied);
	}
	Ok(role)
}

/// Verify PoW for CONN actions before signature verification
fn verify_pow_if_conn(
	app: &App,
	is_conn_action: bool,
	client_ip: Option<&IpAddr>,
	token: &str,
	issuer: &str,
) -> ClResult<()> {
	if !is_conn_action {
		return Ok(());
	}

	if let Some(ip) = client_ip
		&& let Err(pow_err) = app.rate_limiter.verify_pow(ip, token)
	{
		debug!("CONN action from {} requires PoW: {:?}", issuer, pow_err);
		return Err(pow_err.into());
	}
	Ok(())
}

/// Verify action token, handling failures for CONN actions
async fn verify_and_handle_failure(
	app: &App,
	tn_id: TnId,
	token: &str,
	is_conn_action: bool,
	client_ip: Option<&IpAddr>,
) -> ClResult<ActionToken> {
	match verify_action_token(app, tn_id, token, client_ip).await {
		Ok(action) => Ok(action),
		Err(e) => {
			// An unsupported key algorithm is not a signature failure: no PoW penalty either.
			if is_conn_action
				&& !matches!(e, Error::Unsupported(_))
				&& let Some(ip) = client_ip
				&& let Err(pen_err) = app
					.rate_limiter
					.increment_pow_counter(ip, PowPenaltyReason::ConnSignatureFailure)
			{
				warn!("Failed to increment PoW counter for {}: {}", ip, pen_err);
			}
			Err(e)
		}
	}
}

/// The definition governing `action_type`, resolved via `DslEngine::definition_for`
/// (combined `"TYPE:SUBTYPE"` key first, then the base type).
fn resolve_definition<'a>(
	app: &'a App,
	action_type: &str,
) -> ClResult<&'a crate::dsl::types::ActionDefinition> {
	app.ext::<Arc<DslEngine>>()?
		.definition_for(action_type, None)
		.ok_or_else(|| Error::Unsupported(format!("Action type not supported: {}", action_type)))
}

/// The strict support check every inbound entry point runs before storing anything: the
/// type/subtype must be known exactly (`DslEngine::is_known`) and every `crit` name understood
/// (`DslEngine::check_crit`). `definition_for` stays lenient; this is where strictness lives.
pub(crate) fn check_supported(dsl: &DslEngine, tok: &ActionToken) -> ClResult<()> {
	let def = dsl
		.definition_for(&tok.t, None)
		.filter(|_| dsl.is_known(&tok.t))
		.ok_or_else(|| Error::Unsupported(format!("unknown action type: {}", tok.t)))?;
	dsl.check_crit(def, tok.crit.as_deref())
		.map_err(|name| Error::Unsupported(format!("unknown crit: {}", name)))
}

/// Whether a raw, unverified token decodes and passes `check_supported`. Filters related-token
/// bundles and history-sync items, where one bad token is skipped rather than failing the rest.
pub(crate) fn token_supported(dsl: &DslEngine, token: &str) -> bool {
	decode_jwt_no_verify::<ActionToken>(token).is_ok_and(|tok| check_supported(dsl, &tok).is_ok())
}

/// The issuer's local profile, if any; a blocked, banned or still-Suspended issuer is refused.
/// Step 2b lifts S only on a fresh primary token, so a stale or bundled token from an S issuer
/// (or one whose lift write failed) is refused here.
async fn refuse_restricted_issuer(
	app: &App,
	tn_id: TnId,
	action: &ActionToken,
) -> ClResult<Option<meta_adapter::Profile<Box<str>>>> {
	match app.meta_adapter.read_profile(tn_id, &action.iss).await {
		Ok((_, p)) if p.status.is_some_and(ProfileStatus::restricts_access) => {
			warn!(
				issuer = %action.iss,
				action_type = %action.t,
				status = ?p.status,
				"Inbound action refused: issuer profile is deactivated/blocked/banned"
			);
			Err(Error::PermissionDenied)
		}
		Ok((_, p)) => Ok(Some(p)),
		Err(Error::NotFound) => Ok(None),
		// Fail closed: the verifier task retries a transient error.
		Err(e) => Err(e),
	}
}

/// An action addressed to a third tenant is not ours to store: `aud` must be unset, us, or the
/// issuer. Exempt, as they legitimately name someone else: an APRV (fan-out addresses it to the
/// approved issuer), an INVT to our community or one of its rooms, anything whose subject is a
/// local action we own (REPOST / INVT copies sent to the subject's owner, a hatted engagement
/// stored unhatted), a child of an action we hold (subscriber fan-out of a thread; the
/// subscription and flag gates still apply), and a relay we hat. Pre-approved, relayed and
/// hat-endorsed deliveries never reach here.
async fn refuse_foreign_audience(app: &App, tn_id: TnId, action: &ActionToken) -> ClResult<()> {
	let Some(aud) = action.aud.as_deref() else { return Ok(()) };
	if aud == action.iss.as_ref() || helpers::extract_type_and_subtype(&action.t).0 == "APRV" {
		return Ok(());
	}
	let us = app.meta_adapter.read_tenant(tn_id).await?.id_tag;
	if aud == us.as_ref() || action.h.as_deref() == Some(us.as_ref()) {
		return Ok(());
	}
	if let Some(p) = action.p.as_deref()
		&& app.meta_adapter.get_action(tn_id, p).await?.is_some()
	{
		return Ok(());
	}
	if let Some(sub) = action.sub.as_deref() {
		let community = sub.strip_prefix('@').is_some_and(|s| {
			s == us.as_ref() || s.split_once('~').is_some_and(|(t, _)| t == us.as_ref())
		});
		if community {
			return Ok(());
		}
		if let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, sub).await
			&& owns_subject(&subject, &us)
		{
			return Ok(());
		}
	}
	warn!(
		issuer = %action.iss,
		audience = %aud,
		action_type = %action.t,
		"Inbound action names another tenant"
	);
	Err(Error::PermissionDenied)
}

/// Check permissions based on action type's allow_unknown setting
async fn check_inbound_permissions(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	action: &ActionToken,
	definition: &crate::dsl::types::ActionDefinition,
	hat_role: Option<&str>,
) -> ClResult<()> {
	// Ahead of every shortcut, the hat one included: an APRV needs authority over its subject.
	// It never widens admission; the follow / hat gates below still apply.
	if helpers::extract_type_and_subtype(&action.t).0 == "APRV" {
		check_aprv_authority(app, tn_id, action_id, action).await?;
	}

	// A restricted issuer is refused ahead of every admission shortcut (hat, `allow_unknown`).
	let issuer_profile = refuse_restricted_issuer(app, tn_id, action).await?;
	// A hatted action endorsed by its hat: the mapped `hat_role` replaces the follow/connected
	// gate, and must be contributor or above.
	if let Some(role) = hat_role {
		if role_level(role).is_none_or(|l| l < CONTRIBUTOR_LEVEL) {
			warn!(issuer = %action.iss, role = %role, "Hatted action refused: role below contributor");
			return Err(Error::PermissionDenied);
		}
		return Ok(());
	}
	// After the hat shortcut: a hat endorsement already requires the action be addressed to us.
	refuse_foreign_audience(app, tn_id, action).await?;

	debug!(
		"  profile: {} following={} connected={}",
		action.iss,
		issuer_profile.as_ref().is_some_and(|p| p.following),
		issuer_profile.as_ref().is_some_and(|p| p.connected.is_connected())
	);

	if definition.behavior.allow_unknown.unwrap_or(false) {
		return Ok(());
	}

	// `requires_connected` (e.g. PRINVT): a mutual connection; following is not enough.
	let connected_only = definition
		.permissions
		.as_ref()
		.and_then(|p| p.requires_connected)
		.unwrap_or(false);
	let allowed = issuer_profile
		.as_ref()
		.is_some_and(|p| p.connected.is_connected() || (!connected_only && p.following));

	if allowed {
		return Ok(());
	}

	// Subject-anchored acceptance rules, evaluated IN ADDITION to the follower
	// gate (any rule granting is sufficient). These are type-agnostic: they make
	// stranger-engagement on public content work without per-type branches.
	//
	// R1 — accept a REPOST of your own public content from a non-follower: a
	// subject that is a locally-owned, public action admits anyone. The owner
	// predicate (audience if set, else issuer) is the shared `owns_subject`
	// helper. A stranger's REACT never reaches here: `allow_unknown` admits it above.
	let (base_type, _sub) = helpers::extract_type_and_subtype(&action.t);
	if base_type == "REPOST"
		&& let Some(subject_id) = action.sub.as_deref()
		&& let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, subject_id).await
		&& let Ok(tenant) = app.meta_adapter.read_tenant(tn_id).await
		&& owns_subject(&subject, tenant.id_tag.as_ref())
		&& subject.visibility == Some('P')
	{
		return Ok(());
	}

	// R2 — accept a STAT for any content we already hold, regardless of who
	// issued it. The receive hook (`native_hooks::stat::on_receive`) is the sole
	// authority on whether the STAT's counters are applied: it only mirrors them
	// when the issuer is the subject's authoritative owner (audience if community-
	// hosted, else issuer) and we don't own the subject ourselves. Requiring the
	// parent to be held bounds storage to content we know about; a STAT for an
	// action we don't mirror is still rejected. A non-authoritative STAT that
	// slips through here is stored but ignored by the hook.
	if action.t.as_ref() == "STAT"
		&& let Some(target_id) = action.p.as_deref()
		&& matches!(app.meta_adapter.get_action(tn_id, target_id).await, Ok(Some(_)))
	{
		return Ok(());
	}

	// R3 — accept a vouching APRV from the owner of a relay_children container we
	// hold. The APRV's JWT is signature-verified above, so its vouch can't be
	// forged; the bundled related token is bound to APRV.subject and re-checked in
	// process_related_actions. Keyed on relay_children, so generic across types.
	if action.t.as_ref() == "APRV"
		&& let Some(parent_id) = action.p.as_deref()
		&& owns_relay_container(app, tn_id, parent_id, &action.iss).await?
	{
		return Ok(());
	}

	// Accept an APRV of an action we issued. `check_aprv_authority` above already proved the
	// issuer is the subject's audience / hat / relay owner, so this only lifts the follow gate:
	// e.g. a hatted post's audience approving it back to a member who doesn't follow that audience.
	if action.t.as_ref() == "APRV"
		&& let Some(subject_id) = action.sub.as_deref()
		&& let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, subject_id).await
		&& let Ok(tenant) = app.meta_adapter.read_tenant(tn_id).await
		&& subject.issuer.id_tag == tenant.id_tag
	{
		return Ok(());
	}

	warn!(
		issuer = %action.iss,
		action_type = %action.t,
		"Permission denied - sender not following/connected"
	);
	Err(Error::PermissionDenied)
}

/// Is `container_id` a stored `relay_children` container owned by `id_tag`?
async fn owns_relay_container(
	app: &App,
	tn_id: TnId,
	container_id: &str,
	id_tag: &str,
) -> ClResult<bool> {
	let Ok(Some(container)) = app.meta_adapter.get_action(tn_id, container_id).await else {
		return Ok(false);
	};
	Ok(app
		.ext::<Arc<DslEngine>>()?
		.definition_for(&container.typ, container.sub_typ.as_deref())
		.and_then(|d| d.behavior.relay_children)
		.unwrap_or(false)
		&& owns_subject(&container, id_tag))
}

/// An APRV has authority over its subject X only when its issuer is X's audience (direct /
/// broadcast approval), X's hat (and the hat endorsement verifies), or the owner of the
/// `relay_children` container `APRV.p` that X hangs off (roster vouch). X is the bundled
/// related token, else the stored action.
async fn check_aprv_authority(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	aprv: &ActionToken,
) -> ClResult<()> {
	let deny = |why: &str| {
		warn!(issuer = %aprv.iss, subject = ?aprv.sub, "APRV refused - {why}");
		Err(Error::PermissionDenied)
	};
	let Some(sub) = aprv.sub.as_deref() else {
		return deny("no subject");
	};
	let related = app.meta_adapter.get_related_action_tokens(tn_id, action_id).await?;
	// A bundled subject is verified here; a stored one was verified on arrival.
	let subject = if let Some((_, token)) = related.iter().find(|(id, _)| id.as_ref() == sub) {
		let Ok(claims) = verify_action_token(app, tn_id, token, None).await else {
			return deny("bundled subject unverified");
		};
		claims
	} else if let Some(view) = app.meta_adapter.get_action(tn_id, sub).await? {
		let t = match view.sub_typ {
			Some(st) => format!("{}:{}", view.typ, st).into(),
			None => view.typ,
		};
		ActionToken {
			iss: view.issuer.id_tag,
			t,
			p: view.parent_id,
			aud: view.audience.map(|p| p.id_tag),
			sub: view.subject,
			h: view.hat.map(|p| p.id_tag),
			ch: view.channel,
			..Default::default()
		}
	} else {
		return deny("subject unknown");
	};
	// The room gate skips APRVs (`resolve_inbound_channel`), so one may only claim its subject's.
	if aprv.ch.is_some() && aprv.ch != subject.ch {
		return deny("room differs from the subject's");
	}

	if subject.aud.as_deref() == Some(&*aprv.iss) {
		return Ok(());
	}
	if hat::is_hat_endorsement(aprv, &subject) {
		hat::endorsed_role(app, tn_id, aprv, &subject).await?;
		return Ok(());
	}
	if let Some(container_id) = aprv.p.as_deref()
		&& (subject.p.as_deref() == Some(container_id)
			|| subject.sub.as_deref() == Some(container_id))
		&& owns_relay_container(app, tn_id, container_id, &aprv.iss).await?
	{
		return Ok(());
	}
	deny("issuer is not the subject's audience, hat or relay container owner")
}

/// Check subscription-based permissions for actions that require active subscriptions
/// This validates that:
/// 1. The action type requires subscription (via requires_subscription flag)
/// 2. The issuer has an active SUBS to the target action (or is the target's creator)
/// 3. The issuer's subscription role permits the action
async fn check_subscription_permissions(
	app: &App,
	tn_id: TnId,
	action: &ActionToken,
	definition: &crate::dsl::types::ActionDefinition,
) -> ClResult<()> {
	// Check if this action type requires subscription
	if !definition.behavior.requires_subscription.unwrap_or(false) {
		return Ok(());
	}

	// Get the target action (subject or parent)
	let target_id = action.sub.as_deref().or(action.p.as_deref());

	let Some(target_id) = target_id else {
		// No target to validate against
		return Ok(());
	};

	// Get the target action to check the issuer
	let target_action = app.meta_adapter.get_action(tn_id, target_id).await?;

	let Some(target_action) = target_action else {
		warn!(
			action_type = %action.t,
			target_id = %target_id,
			"Subscription check: target action not found"
		);
		return Err(Error::NotFound);
	};

	// If issuer is the target action's creator, they always have permission
	if action.iss.as_ref() == target_action.issuer.id_tag.as_ref() {
		debug!(
			issuer = %action.iss,
			target_id = %target_id,
			"Subscription check: issuer is target creator, permission granted"
		);
		return Ok(());
	}

	// Check for active subscription
	let subs_key = format!("SUBS:{}:{}", target_id, action.iss);
	let subscription = app.meta_adapter.get_action_by_key(tn_id, &subs_key).await?;

	let Some(subscription) = subscription else {
		// No subscription - check if there's one for the root action
		if let Some(root_id) = &target_action.root_id {
			let root_subs_key = format!("SUBS:{}:{}", root_id, action.iss);
			let root_subscription =
				app.meta_adapter.get_action_by_key(tn_id, &root_subs_key).await?;

			let Some(root_sub) = root_subscription else {
				warn!(
					issuer = %action.iss,
					target_id = %target_id,
					action_type = %action.t,
					"Permission denied - no active subscription"
				);
				return Err(Error::PermissionDenied);
			};
			// Found root subscription: judge its role against the root, whose `createdBy`
			// maps community roles (`helpers::effective_role`)
			let Some(root) = app.meta_adapter.get_action(tn_id, root_id).await? else {
				warn!(issuer = %action.iss, root_id = %root_id, "Permission denied - root missing");
				return Err(Error::PermissionDenied);
			};
			return check_subscription_role_permission(app, tn_id, action, &root, &root_sub).await;
		}

		warn!(
			issuer = %action.iss,
			target_id = %target_id,
			action_type = %action.t,
			"Permission denied - no active subscription"
		);
		return Err(Error::PermissionDenied);
	};

	// Check role permissions
	check_subscription_role_permission(app, tn_id, action, &target_action, &subscription).await
}

/// Check if the subscription's role permits the action. The role is the effective one
/// (`helpers::effective_role`): on a community group `target` the issuer's mapped community
/// role counts too, so a lost community role refuses at the next action.
async fn check_subscription_role_permission(
	app: &App,
	tn_id: TnId,
	action: &ActionToken,
	target: &meta_adapter::ActionView,
	subscription: &meta_adapter::Action<Box<str>>,
) -> ClResult<()> {
	let user_role = helpers::effective_role(
		app.meta_adapter.as_ref(),
		tn_id,
		target,
		&action.iss,
		helpers::get_subscription_role(subscription.x.as_ref()),
	)
	.await;

	// Extract action type and subtype
	let (action_type, subtype) = helpers::extract_type_and_subtype(&action.t);
	let subtype_ref = subtype.as_deref();

	// Check role permission
	let required = helpers::SubscriptionRole::required_for_action(&action_type, subtype_ref);
	if user_role < required {
		warn!(
			issuer = %action.iss,
			action_type = %action.t,
			role = ?user_role,
			required = ?required,
			"Permission denied - insufficient role"
		);
		return Err(Error::PermissionDenied);
	}

	Ok(())
}

/// Check flag-based permissions for inbound actions using definition's gating config
async fn check_inbound_flags(
	app: &App,
	tn_id: TnId,
	action: &ActionToken,
	definition: &crate::dsl::types::ActionDefinition,
) -> ClResult<()> {
	let (_action_type, sub_type) = helpers::extract_type_and_subtype(&action.t);
	let is_delete = sub_type.as_deref() == Some("DEL");

	// DEL subtypes should not be gated (deletions must always be allowed through)
	if is_delete {
		return Ok(());
	}

	// Check parent flag gating
	if let Some(flag) = definition.behavior.gated_by_parent_flag
		&& let Some(ref parent_id) = action.p
		&& let Ok(Some(parent)) = app.meta_adapter.get_action(tn_id, parent_id).await
		&& !helpers::is_capability_enabled(parent.flags.as_deref(), flag)
	{
		warn!(
			issuer = %action.iss,
			parent_id = %parent_id,
			flag = %flag,
			"Rejecting inbound {}: capability disabled on parent",
			action.t
		);
		return Err(Error::ValidationError(format!(
			"{} is disabled on the parent action",
			action.t
		)));
	}
	// Parent not found locally — allow through (sender should have validated)

	// Check subject flag gating
	if let Some(flag) = definition.behavior.gated_by_subject_flag
		&& let Some(ref subject_id) = action.sub
		&& let Ok(Some(subject)) = app.meta_adapter.get_action(tn_id, subject_id).await
		&& !helpers::is_capability_enabled(subject.flags.as_deref(), flag)
	{
		warn!(
			issuer = %action.iss,
			subject_id = %subject_id,
			flag = %flag,
			"Rejecting inbound {}: capability disabled on subject",
			action.t
		);
		return Err(Error::ValidationError(format!(
			"{} is disabled on the subject action",
			action.t
		)));
	}
	// Subject not found locally — allow through (sender should have validated)

	Ok(())
}

/// Where an inbound action's channel puts it.
#[derive(Debug, PartialEq, Eq)]
enum InboundChannel<'a> {
	/// Open floor: no channel.
	Open,
	/// A room we host: write-checked here.
	Host { channel: &'a str, name: &'a str },
	/// Another tenant's room: stored as-is.
	Mirror(&'a str),
}

/// Classify an inbound action's channel.
///
/// `context` is the stored parent's (or action subject's) channel, `None` when no context is
/// held here (a root, or a reply into a thread we do not mirror): then the signed claim stands.
/// A held context always wins, so a reply is re-stamped to its thread's room.
#[expect(clippy::option_option, reason = "no context held vs. an open-floor context")]
fn classify_inbound_channel<'a>(
	claim: Option<&'a str>,
	context: Option<Option<&'a str>>,
	us: &str,
	aud: Option<&str>,
) -> ClResult<InboundChannel<'a>> {
	let Some(channel) = context.unwrap_or(claim) else {
		return Ok(InboundChannel::Open);
	};
	let Some(SubjectRef::Channel { tenant, name }) = parse_subject_ref(channel) else {
		return Err(Error::ValidationError("invalid channel".into()));
	};
	if tenant == us {
		Ok(InboundChannel::Host { channel, name })
	} else if aud == Some(us) {
		Err(Error::ValidationError("channel must belong to the audience".into()))
	} else {
		Ok(InboundChannel::Mirror(channel))
	}
}

/// Settle an inbound action's channel: re-stamp it to its stored context, and in a room we
/// host require it to exist and admit the issuer (the read threshold).
///
/// `inherited` is `inherit_context`'s channel. The issuer's roles are its hat's mapped role
/// when it acts under one, else its profile roles here (which carry the derived `follower`).
async fn resolve_inbound_channel(
	app: &App,
	tn_id: TnId,
	action: &ActionToken,
	inherited: Option<Box<str>>,
	hat_role: Option<&str>,
) -> ClResult<Option<Box<str>>> {
	let subject = action
		.sub
		.as_deref()
		.filter(|s| matches!(parse_subject_ref(s), Some(SubjectRef::Action(_))));
	// `inherit_context` answers `None` both for an open-floor thread and for one not held here;
	// only the latter lets the claim stand, so look again when the difference matters.
	let context = if action.p.is_none() && subject.is_none() {
		None
	} else if inherited.is_some() || action.ch.is_none() {
		Some(inherited.as_deref())
	} else {
		let mut held = false;
		for id in [action.p.as_deref(), subject].into_iter().flatten() {
			if let Ok(Some(_)) = app.meta_adapter.get_action(tn_id, id).await {
				held = true;
				break;
			}
		}
		held.then_some(None)
	};

	let us = app.meta_adapter.read_tenant(tn_id).await?.id_tag;
	match classify_inbound_channel(action.ch.as_deref(), context, &us, action.aud.as_deref())? {
		InboundChannel::Open => Ok(None),
		InboundChannel::Mirror(channel) => Ok(Some(channel.into())),
		InboundChannel::Host { channel, name } => {
			match app.meta_adapter.read_channel(tn_id, name).await {
				Err(Error::NotFound) => {
					return Err(Error::ValidationError("unknown channel".into()));
				}
				r => r?,
			};
			// An APRV's room is its subject's: the subject is gated on its own pass, and the
			// APRV's authority over it was checked in `check_inbound_permissions`.
			if helpers::extract_type_and_subtype(&action.t).0 == "APRV" {
				return Ok(Some(channel.into()));
			}
			let roles = match hat_role {
				Some(role) => vec![role.into()].into_boxed_slice(),
				None => app
					.meta_adapter
					.read_profile_roles(tn_id, &action.iss)
					.await?
					.unwrap_or_default(),
			};
			let enterable = cloudillo_core::channels::enterable_channels(
				app,
				tn_id,
				&us,
				&action.iss,
				&roles,
				action.h.is_some(),
			)
			.await?;
			if enterable.is_some_and(|set| !set.iter().any(|c| c.as_ref() == channel)) {
				warn!(issuer = %action.iss, channel = %channel, "Inbound action outside its room");
				return Err(Error::PermissionDenied);
			}
			Ok(Some(channel.into()))
		}
	}
}

/// Context for storing an inbound action
struct InboundActionContext<'a> {
	tn_id: TnId,
	action_id: &'a str,
	token: &'a str,
	action: &'a ActionToken,
	definition: &'a crate::dsl::types::ActionDefinition,
	is_conn_action: bool,
	client_ip: Option<&'a IpAddr>,
	visibility: Option<char>,
	channel: Option<&'a str>,
}

/// Store inbound action in database.
/// Returns `Ok(true)` if stored live, `Ok(false)` if duplicate or superseded on arrival.
async fn store_inbound_action(app: &App, ctx: &InboundActionContext<'_>) -> ClResult<bool> {
	let action = ctx.action;
	let (action_type, sub_type) = helpers::extract_type_and_subtype(&action.t);
	let sub_type_ref = sub_type.as_deref();

	let key = ctx.definition.key_pattern.as_deref().map(|pattern| {
		helpers::apply_key_pattern(
			pattern,
			&action_type,
			&action.iss,
			action.aud.as_deref(),
			action.p.as_deref(),
			action.sub.as_deref(),
			action.c.as_ref(),
		)
	});

	let content_str = helpers::serialize_content(action.c.as_ref());

	// Resolve root_id from parent chain (not just parent_id)
	let root_id =
		helpers::resolve_root_id(app.meta_adapter.as_ref(), ctx.tn_id, action.p.as_deref()).await;

	let inbound_action = meta_adapter::Action {
		action_id: ctx.action_id,
		typ: &action_type,
		sub_typ: sub_type_ref,
		issuer_tag: &action.iss,
		parent_id: action.p.as_deref(),
		root_id: root_id.as_deref(),
		audience_tag: action.aud.as_deref(),
		content: content_str.as_deref(),
		attachments: action.a.as_ref().map(|v| v.iter().map(AsRef::as_ref).collect()),
		subject: action.sub.as_deref(),
		created_at: action.iat,
		expires_at: action.exp,
		visibility: ctx.visibility,
		flags: action.f.as_deref(),
		x: None,
		hat_tag: action.h.as_deref(),
		channel: ctx.channel,
	};

	let live =
		match app.meta_adapter.create_action(ctx.tn_id, &inbound_action, key.as_deref()).await {
			Ok(meta_adapter::ActionId::AId(_)) => {
				// Row was created in the meta-adapter's default status ('P', shared
				// with outbound-pending). Immediately mark it 'V' (verifying) to
				// distinguish inbound rows whose attachment sync hasn't completed
				// from outbound-pending rows. 'V' is filtered from client listings
				// and the federation outbox; activation ('V' → 'A') is deferred to
				// the end of process_inbound_action_token_inner so the action only
				// goes live after attachment sync and post-store steps succeed.
				info!("← STORED: {}", ctx.action_id);
				let opts = meta_adapter::UpdateActionDataOptions {
					status: cloudillo_types::types::Patch::Value('V'),
					..Default::default()
				};
				if let Err(e) =
					app.meta_adapter.update_action_data(ctx.tn_id, ctx.action_id, &opts).await
				{
					warn!("  failed to set inbound action status to 'V': {}", e);
					return Err(e);
				}
				true
			}
			// Newer-wins: a later same-key row is live, so this one was stored retired ('D').
			// Its token is kept like any row's; the caller then skips the 'V'/'A' writes, the
			// hook and every effect (`Ok(false)`).
			Ok(meta_adapter::ActionId::SupersededOnArrival) => {
				info!("← STORED retired (a newer same-key action is live): {}", ctx.action_id);
				false
			}
			Ok(meta_adapter::ActionId::ActionId(_)) => {
				if ctx.is_conn_action
					&& let Some(ip) = ctx.client_ip
					&& let Err(pen_err) = app
						.rate_limiter
						.increment_pow_counter(ip, PowPenaltyReason::ConnDuplicatePending)
				{
					warn!("Failed to increment PoW counter for {}: {}", ip, pen_err);
				}
				// Existing row: if it's already active, nothing to do. If it's still
				// verifying (typical for a verifier-task retry whose previous run
				// failed during attachment sync), fall through and rerun the rest
				// of the pipeline so it can finally activate.
				let existing = app.meta_adapter.get_action(ctx.tn_id, ctx.action_id).await?;
				match existing.as_ref().and_then(|a| a.status.as_deref()) {
					Some("A") => {
						debug!("  duplicate inbound action {} already active", ctx.action_id);
						return Ok(false);
					}
					Some("V" | "P") | None => {
						debug!("  resuming pending inbound action {}", ctx.action_id);
					}
					Some("D") => {
						debug!(
							"  inbound action {} already superseded/deleted, skipping",
							ctx.action_id
						);
						return Ok(false);
					}
					Some(other) => {
						debug!(
							"  duplicate inbound action {} in unexpected status {}",
							ctx.action_id, other
						);
						return Ok(false);
					}
				}
				true
			}
			Err(e) => {
				warn!("  failed to store inbound action: {}", e);
				return Err(e);
			}
		};

	if let Err(e) = app
		.meta_adapter
		.create_inbound_action(ctx.tn_id, ctx.action_id, ctx.token, None)
		.await
	{
		debug!("  failed to store inbound action token: {} (may be duplicate)", e);
	}
	Ok(live)
}

#[allow(clippy::too_many_arguments)]
async fn process_inbound_action_attachments(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	issuer_tag: &str,
	audience_tag: Option<&str>,
	visibility: Option<char>,
	channel: Option<&str>,
	attachments: Vec<Box<str>>,
) -> ClResult<()> {
	use cloudillo_file::sync::{get_sync_source, is_audience, sync_file_variants};

	let tenant = app.meta_adapter.read_tenant(tn_id).await?;
	let tenant_tag: &str = tenant.id_tag.as_ref();

	let source = get_sync_source(tenant_tag, audience_tag, issuer_tag);
	let sync_all = is_audience(tenant_tag, audience_tag);

	debug!(
		issuer = %issuer_tag,
		audience = ?audience_tag,
		tenant = %tenant_tag,
		source = %source,
		sync_all = %sync_all,
		"attachment sync routing"
	);

	let mut total_synced = 0;
	let mut total_skipped = 0;

	// Atomic across attachments: the first failure aborts the whole sync. The
	// inbound action stays in status='P', and the verifier task retries with
	// exponential back-off until every attachment is fully synced.
	//
	// A managed entry widens a file's audience, so it may only sit over content the issuer
	// proved it holds: every attachment is synced from the source, which verifies the descriptor
	// hashes to the content id (local bytes are reused, never trusted by id alone). Only then
	// does this action get its managed entry, over the new or the existing content row.
	for attachment in attachments.iter().filter(|a| !a.is_empty()) {
		// Content already held here and not an inbound mirror: naming it proves nothing (the
		// descriptor alone passes the sync, which skips what is held), and a managed entry
		// would widen local content to this action's audience. Skipped, not failed: an error
		// would leave the action pending and retrying forever. A mirror is judged by its content
		// row (`preset = 'sync'`), not its entries: a sync that failed midway leaves the row with
		// no entry, and the retry must finish it. Sync content counts as a mirror until
		// `reap_orphan_files` deletes it.
		let (existed, mirror) = match app.meta_adapter.read_content(tn_id, attachment).await {
			Ok(c) => (true, c.preset.as_deref() == Some("sync")),
			Err(Error::NotFound) => (false, false),
			Err(e) => return Err(e),
		};
		if existed && !mirror {
			warn!("  refusing attachment {}: local content, not an inbound mirror", attachment);
			continue;
		}
		debug!("  syncing attachment: {} from {}", attachment, source);
		let result = sync_file_variants(
			app,
			tn_id,
			source,
			attachment,
			Some(action_id),
			None,
			true,
			visibility,
			channel,
			sync_all,
			// Mirror content another issuer brought in: this issuer must prove it has the bytes.
			existed,
		)
		.await
		.map_err(|e| {
			warn!("  failed to sync attachment {}: {}", attachment, e);
			e
		})?;
		// Idempotent: content the sync just created already has this action's managed entry.
		// This attaches mirror content that another action brought in. An inbound action carries
		// no file name: the entry goes by its content id.
		match app
			.meta_adapter
			.create_managed_entry(
				tn_id,
				attachment,
				attachment,
				Some(action_id),
				visibility,
				channel,
			)
			.await
		{
			// A descriptor with no variants creates nothing to attach.
			Ok(_) | Err(Error::NotFound) => {}
			Err(e) => return Err(e),
		}
		total_synced += result.synced_variants.len();
		total_skipped += result.skipped_variants.len();
	}

	if !attachments.is_empty() {
		info!(
			"ATTACHMENTS: {} files - synced={} skipped={}",
			attachments.len(),
			total_synced,
			total_skipped,
		);
	}

	Ok(())
}

/// Forward inbound action to connected WebSocket clients
async fn forward_inbound_action_to_websocket(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	action: &cloudillo_types::auth_adapter::ActionToken,
	effects: Effects,
) {
	use crate::forward::{self, ForwardActionParams};

	// Push and email fire only as the offline fallback of the live send.
	if !effects.live {
		return;
	}

	let (action_type, subtype) = helpers::extract_type_and_subtype(&action.t);

	// Convert file IDs to AttachmentView (no dimensions for federated actions)
	let attachments: Option<Vec<AttachmentView>> = action.a.as_ref().map(|v| {
		v.iter()
			.map(|file_id| AttachmentView {
				file_id: file_id.clone(),
				dim: None,
				local_variants: None,
			})
			.collect()
	});

	let params = ForwardActionParams {
		action_id,
		temp_id: None,
		issuer_tag: &action.iss,
		audience_tag: action.aud.as_deref(),
		action_type: &action_type,
		sub_type: subtype.as_deref(),
		parent_id: action.p.as_deref(),
		content: action.c.as_ref(),
		attachments: attachments.as_deref(),
		subject: action.sub.as_deref(),
		created_at: action.iat,
		status: None,
		visibility: action.v,
		flags: action.f.as_deref(),
		x: None,
	};

	let result = forward::forward_inbound_action(app, tn_id, &params).await;

	if result.delivered {
		debug!(
			action_id = %action_id,
			action_type = %action.t,
			connections = %result.connection_count,
			"Inbound action forwarded to WebSocket clients"
		);
	} else if result.user_offline {
		debug!(
			action_id = %action_id,
			action_type = %action.t,
			audience = ?action.aud,
			"User offline - sending push notification"
		);
		// Send push notification for offline user
		send_push_notification(
			app,
			tn_id,
			action_id,
			&action_type,
			subtype.as_deref(),
			&action.iss,
			action.p.as_deref(),
			action.c.as_ref(),
			effects,
		)
		.await;
		// Offline email notification (presence-suppressed + throttled in the
		// helper). The recipient is always this node's own tenant, derived inside
		// the helper.
		deliver_notification_email(
			app,
			tn_id,
			action_id,
			&action_type,
			subtype.as_deref(),
			&action.iss,
			action.p.as_deref(),
			action.c.as_ref(),
			effects,
		)
		.await;
	}
}

/// Schedule a deferred offline email notification for an action. Types whose
/// per-type `notify.email.<type>` toggle is off are skipped. Rather than deciding
/// at arrival whether the recipient "saw" the message, the email is *deferred* by
/// a short grace window (`email.presence_suppress_minutes`) and the presence
/// check is re-run at fire time inside `EmailSenderTask::run`: if the recipient
/// has been present at/after the action's arrival instant by then, they had the
/// live in-app notification and the email is suppressed; otherwise it sends.
/// `NotifyGuard.present_since` is set to *now* here (the synchronous inbound
/// forward path runs at node arrival time), so a federated action created long
/// before it arrived is not wrongly suppressed for a user who was online before
/// arrival but offline at fire time. Notifications are never silently dropped —
/// either the recipient demonstrably caught up, or the email fires.
///
/// For offline recipients a grouped throttle then applies: the notifiable types
/// bucket into three urgency groups (`direct` / `engagement` / `social`), each
/// throttled independently via its own `tenants.notify_email_<group>_at`
/// watermark. An event sends iff the group has never emailed, or the user has
/// been active since the last email (a fresh absence), or the
/// `email.throttle_hours` cooldown has elapsed. Both the throttle *check* and the
/// watermark *stamp* happen at fire time in `EmailSenderTask::run` (not here at
/// schedule time), so a grace-window burst of same-group actions yields one email
/// per group rather than one per action, and a deferred-then-suppressed email
/// never blocks a later genuine one. This yields one email per group at the start
/// of each absence, plus at most one more per window if the user stays away.
///
/// This is a primitive-parameter helper shared by the two *inbound* forward
/// paths (`forward_inbound_action_to_websocket` and the guarded
/// `post_store::forward_to_websocket` branch). The recipient is always this
/// node's own tenant — the helper derives it from the tenant row it loads for
/// presence/throttle, so callers pass only `tn_id`. Notifying a *different*
/// tenant is forbidden; that tenant is emailed by its own node's inbound path.
/// `issuer` is the token issuer (the action author), `parent_id` its parent (a MSG's CONV).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn deliver_notification_email(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	action_type: &str,
	subtype: Option<&str>,
	issuer: &str,
	parent_id: Option<&str>,
	content: Option<&serde_json::Value>,
	effects: Effects,
) {
	use crate::forward::{get_email_setting_key, is_email_notifiable};

	if !effects.notify {
		return;
	}

	// Admit every type with a per-type setting key; skip DEL/unknown.
	if !is_email_notifiable(action_type, subtype) {
		return;
	}

	// Master switch + per-type toggle. Both are keyed on `tn_id` only, so they run
	// before the meta `read_tenant` and the email-address resolution: on the common
	// disabled path (email notifications default off) this avoids both a meta DB
	// read and an auth-adapter round-trip on every offline inbound action.
	if !app.settings.get_bool(tn_id, "notify.email").await.unwrap_or(false) {
		return;
	}
	if !app
		.settings
		.get_bool(tn_id, get_email_setting_key(action_type))
		.await
		.unwrap_or(false)
	{
		return; // type disabled
	}

	// Thread mute: if the recipient has muted this thread (`notify = 'M'` on the
	// cached root action's reader-state row; an expired `notifyUntil` reads as
	// unset), suppress engagement emails. Best-effort — on a missing row or read
	// error, fall through and notify.
	if matches!(action_type, "CMNT" | "REACT")
		&& let Ok(Some(av)) = app.meta_adapter.get_action(tn_id, action_id).await
	{
		let root_id = av.root_id.as_deref().unwrap_or(action_id);
		if let Ok(Some(root)) = app.meta_adapter.get_action(tn_id, root_id).await
			&& root.reader_state.as_ref().and_then(|r| r.notify) == Some('M')
		{
			return;
		}
	}

	// Conversation mute (DM: peer profile row, group: local CONV row).
	if action_type == "MSG"
		&& msg_notify_gate(app, tn_id, issuer, parent_id, content).await == MsgNotify::Suppress
	{
		return;
	}

	// The recipient is always this node's own tenant. The tenant row also carries
	// the presence (`last_seen_at`) and throttle watermarks used below, so we load
	// it once here and derive the recipient id_tag from it.
	let tenant = match app.meta_adapter.read_tenant(tn_id).await {
		Ok(t) => t,
		Err(e) => {
			warn!(tn_id = tn_id.0, error = %e, "notification email: failed to read tenant");
			return;
		}
	};
	let recipient_id_tag: &str = tenant.id_tag.as_ref();

	// Never notify someone about their own action (e.g. a self-audience POST
	// published while offline).
	if recipient_id_tag == issuer {
		return;
	}

	// Recipient email address (from the auth adapter).
	let profile = match app.auth_adapter.read_tenant(recipient_id_tag).await {
		Ok(profile) => profile,
		Err(e) => {
			warn!(recipient = recipient_id_tag, error = %e, "notification email: failed to read auth tenant");
			return;
		}
	};
	let Some(to) = profile.email else {
		debug!(recipient = recipient_id_tag, "notification email: recipient has no email address");
		return;
	};
	let to = to.to_string();

	// Defer-and-recheck instead of drop. We no longer decide at arrival whether
	// the recipient "saw" the message. We always defer the email by the full grace
	// window from now and let the email task re-check presence at fire time (see
	// EmailSenderTask::run): if the recipient comes online and catches up on the
	// in-app notification within the window, the email is suppressed; if they stay
	// absent for the whole window, it sends.
	let suppress_minutes = app
		.settings
		.get_int(tn_id, "email.presence_suppress_minutes")
		.await
		.unwrap_or(1);
	let delay_seconds = suppress_minutes * 60;

	// Resolve the throttle group only to carry it into `NotifyGuard`. The throttle
	// decision itself is evaluated at fire time in `EmailSenderTask::run`, where
	// the watermark is also stamped, so a grace-window burst of same-group actions
	// yields one email rather than one per action.
	let group = crate::forward::email_throttle_group(action_type);

	let snippet = helpers::content_snippet(content);
	// A notification is about activity in the recipient's own space, so it is
	// branded with the recipient's id_tag (subject prefix + sender name), not the
	// node's base tenant.
	//
	// The `link` (CTA) var is intentionally NOT set here: it requires an
	// auth-adapter TLS-cert read and is injected at fire time by
	// `EmailSenderTask::run`, so emails suppressed by the presence/throttle gates
	// never pay for that read.
	let vars = serde_json::json!({
		"idTag": recipient_id_tag,
		"actionType": action_type,
		"actionLabel": crate::forward::notify_action_label(action_type),
		"byIdTag": issuer,
		"snippet": snippet,
	});

	// Build the fire-time guard. The throttle watermark is stamped on actual send
	// (inside EmailSenderTask::run), not here at schedule time — a deferred email
	// that gets suppressed at fire time must not block a later genuine
	// notification.
	let params = cloudillo_email::EmailTaskParams {
		to,
		subject: None, // from template frontmatter
		template_name: "notification".to_string(),
		template_vars: vars,
		lang: None,
		custom_key: Some(format!("email:notify:{}:{}", tn_id.0, action_id)),
		from_name_override: Some(format!("Cloudillo | {}", recipient_id_tag.to_uppercase())),
		delay_seconds: Some(delay_seconds),
		notify_guard: Some(cloudillo_email::NotifyGuard {
			recipient_id_tag: recipient_id_tag.to_string(),
			present_since: cloudillo_types::types::Timestamp::now(),
			throttle_group: group.map(str::to_string),
		}),
	};
	if let Err(e) = cloudillo_email::EmailModule::schedule_email_task_with_key(
		&app.scheduler,
		&app.settings,
		tn_id,
		params,
	)
	.await
	{
		warn!(action_id = %action_id, error = %e, "Failed to schedule notification email");
	}
}

/// How an inbound MSG may notify this node's tenant, per its conversation prefs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MsgNotify {
	/// Muted: no push, no email (WS live delivery still happens, tagged `notify: "none"`).
	Suppress,
	/// Notify as a plain message (`notify.push.message`).
	Message,
	/// Notify as a mention (`notify.push.mention`).
	Mention,
}

/// The mute/mention gate for an inbound MSG. The level is the reader-state `notify` of
/// the `P:MSG` row (ref = the issuer) for a DM (`parent_id` None) or of the local CONV's
/// `A:CONV` row for a group: `M` none, `T` mentions only, `W`/unset all (an expired
/// `notifyUntil` reads as unset). A mention is [`helpers::is_mention`]. Best-effort like
/// the thread mute: a read error notifies as a plain message. The tenant's own message
/// (relayed back by a group owner) is always suppressed.
pub(crate) async fn msg_notify_gate(
	app: &App,
	tn_id: TnId,
	issuer: &str,
	parent_id: Option<&str>,
	content: Option<&serde_json::Value>,
) -> MsgNotify {
	let Ok(me) = app.auth_adapter.read_id_tag(tn_id).await else {
		return MsgNotify::Message;
	};
	if issuer == me.as_ref() {
		return MsgNotify::Suppress;
	}
	let (level, conv) = if let Some(conv_id) = parent_id {
		let Ok(Some(conv)) = app.meta_adapter.get_action(tn_id, conv_id).await else {
			return MsgNotify::Message;
		};
		(conv.reader_state.as_ref().and_then(|r| r.notify), Some(conv))
	} else {
		let Ok(rs) = app.meta_adapter.get_reader_state(tn_id, "P:MSG", issuer).await else {
			return MsgNotify::Message;
		};
		(rs.and_then(|r| r.notify), None)
	};

	let mention = helpers::is_mention(app, tn_id, &me, issuer, content, conv.as_ref()).await;

	match level {
		Some('M') => MsgNotify::Suppress,
		Some('T') if !mention => MsgNotify::Suppress,
		_ if mention => MsgNotify::Mention,
		_ => MsgNotify::Message,
	}
}

/// Send push notification for an action. Shared by the ephemeral inbound path and the
/// stored inbound path (`post_store::forward_to_websocket`); `issuer`, `parent_id` and
/// `content` are the action's own. MSG goes through [`msg_notify_gate`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_push_notification(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	action_type: &str,
	subtype: Option<&str>,
	issuer: &str,
	parent_id: Option<&str>,
	content: Option<&serde_json::Value>,
	effects: Effects,
) {
	use crate::forward::{get_push_setting_key, notification_path, should_push_notify};
	use cloudillo_push::{NotificationPayload, log_notification, send_to_tenant};

	if !effects.notify {
		return;
	}

	// Check if this action type should trigger push notifications
	if !should_push_notify(action_type, subtype) {
		debug!(
			action_id = %action_id,
			action_type = %action_type,
			"Action type does not trigger push notifications"
		);
		return;
	}

	// Conversation mute decides MSG (muted events are not even logged), and a mention
	// switches to the mention toggle
	let setting_key = if action_type == "MSG" {
		match msg_notify_gate(app, tn_id, issuer, parent_id, content).await {
			MsgNotify::Suppress => {
				debug!(action_id = %action_id, "Notification suppressed by conversation mute");
				return;
			}
			MsgNotify::Mention => "notify.push.mention",
			MsgNotify::Message => get_push_setting_key(action_type),
		}
	} else {
		get_push_setting_key(action_type)
	};

	// Build notification payload
	let title = match action_type {
		"MSG" => format!("Message from {issuer}"),
		"CONN" => format!("Connection request from {issuer}"),
		"FSHR" => format!("{issuer} shared a file"),
		"CMNT" => format!("{issuer} commented"),
		_ => format!("Notification from {issuer}"),
	};

	let body = content
		.and_then(|c| c.as_str())
		.map(|s| s.chars().take(100).collect::<String>())
		.unwrap_or_default();

	let payload = NotificationPayload {
		title,
		body,
		path: Some(notification_path(action_type, action_id, issuer, parent_id)),
		image: None,
		tag: Some(action_type.to_string()),
		seq: None,
	};

	// The push toggles only stop the outbound push; the event is still logged
	let master_enabled = app.settings.get_bool(tn_id, "notify.push").await.unwrap_or(true);
	let push = master_enabled && app.settings.get_bool(tn_id, setting_key).await.unwrap_or(true);
	if !push {
		debug!(
			action_id = %action_id,
			action_type = %action_type,
			setting_key = %setting_key,
			master_enabled,
			"Push disabled, logging notification only"
		);
		log_notification(app, tn_id, &payload).await;
		return;
	}

	// Log, then send to all subscriptions for this tenant
	match send_to_tenant(app, tn_id, &payload).await {
		Ok(count) => {
			info!(
				action_id = %action_id,
				action_type = %action_type,
				tn_id = %tn_id.0,
				sent_count = %count,
				"Push notification sent"
			);
		}
		Err(e) => {
			warn!(
				action_id = %action_id,
				action_type = %action_type,
				tn_id = %tn_id.0,
				error = %e,
				"Failed to send push notification"
			);
		}
	}
}

/// The mapped local role of a hat-endorsed `subject`; the stored primary `aprv_id` must endorse it.
async fn hat_endorsement_role(
	app: &App,
	tn_id: TnId,
	aprv_id: &str,
	subject: &ActionToken,
) -> ClResult<Box<str>> {
	let token = app
		.meta_adapter
		.get_action_token(tn_id, aprv_id)
		.await?
		.ok_or(Error::NotFound)?;
	let aprv: ActionToken = decode_jwt_no_verify(&token)?;
	if !hat::is_hat_endorsement(&aprv, subject) {
		return Err(Error::PermissionDenied);
	}
	hat::endorsed_role(app, tn_id, &aprv, subject).await
}

/// Process related actions that came with any action
///
/// Related actions are stored in action_tokens with ack = main_action_id.
/// This verifies and stores them.
/// `client_address` is the address the *primary* arrived from, and every related token is
/// charged against it: a related CONN must pay proof of work exactly as a primary CONN does.
/// `None` means there is no inbound caller to charge — see `history_sync`.
async fn process_related_actions(
	app: &App,
	tn_id: TnId,
	action_id: &str,
	client_address: Option<String>,
	origin: Origin,
) {
	// Get related action tokens that were waiting for this action
	let Ok(related_tokens) = app.meta_adapter.get_related_action_tokens(tn_id, action_id).await
	else {
		return;
	};

	if related_tokens.is_empty() {
		return;
	}

	info!("Processing {} related actions for {}", related_tokens.len(), action_id);

	// Load the stored main action to enforce the primary→subject binding.
	// Fail closed if the main action can't be read back.
	let Some(main_action) = app.meta_adapter.get_action(tn_id, action_id).await.ok().flatten()
	else {
		warn!(
			"Cannot load main action {} — skipping related-token processing (fail-closed)",
			action_id
		);
		return;
	};
	// `deliver_subject` is what bundled the token; resolve it the way every other behavior
	// lookup does. Fail closed: no engine, no definition ⇒ `false`, and every bundled token
	// takes the fully-checked path.
	let deliver_subject = match app.ext::<Arc<DslEngine>>() {
		Ok(dsl) => dsl
			.definition_for(&main_action.typ, main_action.sub_typ.as_deref())
			.and_then(|d| d.behavior.deliver_subject)
			.unwrap_or(false),
		Err(_) => false,
	};
	let main_subject: Option<&str> = main_action.subject.as_deref();
	let primary = Some((&*main_action.typ, &*main_action.issuer.id_tag));

	// A hatted subject routes by who approved it. Claims are read unverified for routing
	// only: every token is signature-verified before it is used.
	let subject_claims: Option<ActionToken> = deliver_subject
		.then(|| related_tokens.iter().find(|(id, _)| Some(&**id) == main_subject))
		.flatten()
		.and_then(|(_, token)| decode_jwt_no_verify(token).ok());
	let subject_hat = subject_claims.as_ref().and_then(|c| c.h.as_deref());
	// (a) The primary is the hat's own endorsement: its map gives the role, and the subject takes
	// the fully checked path under it. `Some(None)`: the map denied it, so the subject is skipped.
	let endorsement: Option<Option<Box<str>>> = match (&subject_claims, subject_hat) {
		(Some(subject), Some(hat)) if hat == &*main_action.issuer.id_tag => Some(
			hat_endorsement_role(app, tn_id, action_id, subject)
				.await
				.inspect_err(|e| {
					warn!("Hat endorsement {} denied for its subject: {}", action_id, e);
				})
				.ok(),
		),
		_ => None,
	};
	// (b) Anyone else approved it (a host approving for its mirrors): the hat's own
	// endorsement rides along as evidence and is consumed, not processed.
	let evidence: Option<&(Box<str>, Box<str>)> = match subject_hat {
		Some(hat) if endorsement.is_none() => related_tokens.iter().find(|(_, token)| {
			decode_jwt_no_verify::<ActionToken>(token)
				.is_ok_and(|a| hat::is_hat_evidence(&a, main_subject, hat))
		}),
		_ => None,
	};
	// A hat-endorsed subject's own `deliver_subject` subject (a hatted REPOST's original)
	// rides along too. It is taken pre-approved under that subject once admitted, as it
	// would be under a REPOST primary.
	let nested = match (&subject_claims, &endorsement) {
		(Some(subject), Some(Some(_)))
			if app.ext::<Arc<DslEngine>>().is_ok_and(|dsl| {
				dsl.definition_for(&subject.t, None)
					.and_then(|d| d.behavior.deliver_subject)
					.unwrap_or(false)
			}) =>
		{
			subject
				.sub
				.as_deref()
				.and_then(|sub| related_tokens.iter().find(|(id, _)| &**id == sub))
				.map(|entry| (entry, subject))
		}
		_ => None,
	};
	let mut subject_admitted = false;

	let mut success_count = 0;
	let mut fail_count = 0;

	for (related_action_id, related_token) in &related_tokens {
		// Pre-approval is bound to the main action's declared `subject`, and only when the
		// main action's definition sets `deliver_subject` — that flag is what put the token
		// in the bundle in the first place (`post_store.rs` and `fanout.rs` set
		// `related_action_id` nowhere else).
		//
		// `process_preapproved_action_token` skips `check_inbound_permissions`,
		// `check_subscription_permissions`, `check_inbound_flags` and visibility resolution,
		// so a smuggled token (a captured public owner-APRV re-POSTed with an attacker's own
		// token in `related`) must not reach it. The checked path is what denies it — nothing
		// is gained by *dropping* the token instead, and dropping it cost real traffic:
		// `/api/outbox` (`handler::build_outbox_item`) bundles a STAT of the primary, and for
		// a primary with a subject the subject's token *and its STAT*, whatever the primary's
		// type. Under a REPOST or INVT primary those STATs are not the declared subject, so a
		// third "skip" arm silently discarded every one of them.
		if evidence.is_some_and(|(id, _)| id == related_action_id)
			|| nested.is_some_and(|((id, _), _)| id == related_action_id)
		{
			continue;
		}
		let is_subject = deliver_subject && main_subject == Some(&**related_action_id);
		let result = if let (true, Some(role)) = (is_subject, &endorsement) {
			debug!("Processing hat-endorsed related action {}", related_action_id);
			match role {
				Some(role) => process_inbound_action_token_inner(
					app,
					tn_id,
					related_action_id,
					related_token,
					false,
					client_address.clone(),
					Via { primary, hat_role: Some(role), origin, ..Via::default() },
				)
				.await
				.inspect(|_| subject_admitted = true),
				None => Err(Error::PermissionDenied),
			}
		} else if is_subject {
			debug!("Processing pre-approved related action {}", related_action_id);
			let evidence = evidence.map(|(_, token)| &**token);
			process_preapproved_action_token(
				app,
				tn_id,
				related_action_id,
				related_token,
				primary,
				evidence,
				origin,
			)
			.await
		} else {
			debug!("Processing related action {}", related_action_id);
			// The `_inner` form, not `process_inbound_action_token`: full checks, but no
			// nested related-token processing, so a self- or mutually-acking bundle
			// cannot spawn an unbounded chain of tasks.
			process_inbound_action_token_inner(
				app,
				tn_id,
				related_action_id,
				related_token,
				false,
				client_address.clone(),
				Via { primary, origin, ..Via::default() },
			)
			.await
		};

		match result {
			Ok(_) => {
				success_count += 1;
			}
			Err(e) => {
				fail_count += 1;
				warn!("Failed to process related action {}: {}", related_action_id, e);
			}
		}
	}

	if subject_admitted && let Some(((nested_id, nested_token), subject)) = nested {
		let under = Some((&*subject.t, &*subject.iss));
		match process_preapproved_action_token(
			app,
			tn_id,
			nested_id,
			nested_token,
			under,
			None,
			origin,
		)
		.await
		{
			Ok(_) => success_count += 1,
			Err(e) => {
				fail_count += 1;
				warn!("Failed to process related action {}: {}", nested_id, e);
			}
		}
	}

	if fail_count > 0 {
		info!("{} related actions processed, {} failed", success_count, fail_count);
	} else {
		debug!("{} related actions processed successfully", success_count);
	}
}

/// Apply the stored `profile.visibility_cap` word to an inbound action's visibility.
/// Fails closed: an unreadable cap word caps at connected (the most restrictive post level).
fn capped_visibility(tn_id: TnId, visibility: char, cap_word: &str) -> char {
	let cap_char =
		cloudillo_types::api_enums::visibility::from_word(cap_word).unwrap_or_else(|| {
			warn!("tenant {tn_id}: bad profile.visibility_cap {cap_word:?}, capping at connected");
			'C'
		});
	let vis_level = VisibilityLevel::from_char(Some(visibility));
	let cap_level = VisibilityLevel::from_char(Some(cap_char));
	// `to_char()` returns `None` only for `Direct`; `'D'` is the canonical storage character
	// (see migration v25 and the actions table default).
	vis_level.max(cap_level).to_char().unwrap_or('D')
}

#[cfg(test)]
mod tests {
	use super::*;

	const US: &str = "host.example";

	#[test]
	fn visibility_cap_fails_closed() {
		let tn = TnId(1);
		assert_eq!(capped_visibility(tn, 'P', "followers"), 'F');
		assert_eq!(capped_visibility(tn, 'C', "followers"), 'C');
		// Unreadable cap word → connected, never "no cap".
		assert_eq!(capped_visibility(tn, 'P', "bogus"), 'C');
		assert_eq!(capped_visibility(tn, 'P', "F"), 'C');
	}

	#[test]
	fn key_alg_prefix() {
		assert_eq!(split_key_alg("MHYw").ok(), Some((Algorithm::ES384, "MHYw")));
		assert_eq!(split_key_alg("ES384:MHYw").ok(), Some((Algorithm::ES384, "MHYw")));
		assert!(matches!(split_key_alg("ED25519:MCow"), Err(Error::Unsupported(_))));
		// A token whose header `alg` differs from the key's is a bad signature.
		let hs256 = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJhIn0.c2ln";
		assert!(matches!(verify_jwt_signature(hs256, "ES384:MHYw"), Err(Error::Unauthorized)));
	}

	#[test]
	fn inbound_channel_host_mirror_restamp() {
		let ours = "@host.example~club";
		let theirs = "@other.example~club";
		// Open floor.
		assert_eq!(classify_inbound_channel(None, None, US, None).ok(), Some(InboundChannel::Open));
		// A root's claim stands: ours is hosted, another tenant's mirrored.
		assert_eq!(
			classify_inbound_channel(Some(ours), None, US, Some(US)).ok(),
			Some(InboundChannel::Host { channel: ours, name: "club" })
		);
		assert_eq!(
			classify_inbound_channel(Some(theirs), None, US, None).ok(),
			Some(InboundChannel::Mirror(theirs))
		);
		// A held context re-stamps: the claim cannot leave an open-floor thread, nor switch rooms.
		assert_eq!(
			classify_inbound_channel(Some(ours), Some(None), US, None).ok(),
			Some(InboundChannel::Open)
		);
		assert_eq!(
			classify_inbound_channel(Some(theirs), Some(Some(ours)), US, Some(US)).ok(),
			Some(InboundChannel::Host { channel: ours, name: "club" })
		);
		// Addressed to us but naming another tenant's room; and a malformed claim.
		assert!(classify_inbound_channel(Some(theirs), None, US, Some(US)).is_err());
		assert!(classify_inbound_channel(Some("@host.example~"), None, US, None).is_err());
	}
}

// vim: ts=4
