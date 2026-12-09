// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Community profile creation handler

use axum::{Json, extract::State, http::StatusCode};
use cloudillo_types::extract::JsonBody;

use crate::prelude::*;
use cloudillo_core::{
	CreateActionFn, CreateCompleteTenantFn, bootstrap_types::CreateCompleteTenantOptions,
	extract::Auth, settings::SettingValue,
};
use cloudillo_idp::registration::{IdpRegContent, IdpRegResponse};
use cloudillo_types::{
	action_types::CreateAction,
	meta_adapter::{
		PROFILE_INVITE_REF_TYPE, ProfileConnectionStatus, ProfileType, RefData, UpdateTenantData,
		UpsertProfileFields,
	},
	types::{ApiResponse, CommunityProfileResponse, CreateCommunityRequest},
	utils::{derive_name_from_id_tag, normalize_id_tag},
};

/// Body of `POST /api/communities`: the community's `idTag` plus the shared
/// [`CreateCommunityRequest`] fields.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostCommunityBody {
	pub id_tag: String,
	#[serde(flatten)]
	pub community: CreateCommunityRequest,
}

/// POST /api/communities - Create a new community profile (`idTag` in the body)
/// The invitee id_tag a `profile.invite` ref is bound to (`target=<id_tag>` in its params).
fn invite_target(params: Option<&str>) -> Option<String> {
	#[derive(serde::Deserialize)]
	struct InviteParams {
		target: Option<String>,
	}
	params
		.and_then(|p| serde_urlencoded::from_str::<InviteParams>(p).ok())
		.and_then(|p| p.target)
}

pub async fn post_community(
	State(app): State<App>,
	Auth(auth): Auth,
	JsonBody(body): JsonBody<PostCommunityBody>,
) -> ClResult<(StatusCode, Json<ApiResponse<CommunityProfileResponse>>)> {
	// Community creation requires an invite (unless user has SADM role). The invite is
	// consumed up front, so two concurrent requests cannot both pass on one use, and re-credited
	// on any later error, even after the tenant was created: the retry resumes it.
	let is_admin = auth.roles.iter().any(|r| r.as_ref() == "SADM");
	let invite = if is_admin {
		None
	} else {
		let ref_code = body.community.invite_ref.as_deref().ok_or_else(|| {
			Error::ValidationError("Community creation requires an invite".into())
		})?;
		let (_, _, invite) = app
			.meta_adapter
			.use_ref(&cloudillo_types::hasher::ref_hash(ref_code), &[PROFILE_INVITE_REF_TYPE])
			.await?;
		Some(invite)
	};
	let res = create_community(app.clone(), auth, body, invite.as_ref()).await;
	if res.is_err()
		&& let Some(invite) = &invite
		&& let Err(e) = app.meta_adapter.release_ref(&invite.ref_id).await
	{
		warn!(
			ref_hash = %cloudillo_types::hasher::ref_log_id(&invite.ref_id),
			error = %e,
			"Failed to re-credit community invite ref"
		);
	}
	res
}

/// The body of [`post_community`] after the invite (`invite`, already consumed) is taken.
async fn create_community(
	app: App,
	auth: cloudillo_types::auth_adapter::AuthCtx,
	body: PostCommunityBody,
	invite: Option<&RefData>,
) -> ClResult<(StatusCode, Json<ApiResponse<CommunityProfileResponse>>)> {
	#[derive(serde::Serialize)]
	struct InboxRequest {
		token: String,
	}

	let PostCommunityBody { id_tag, community: req } = body;
	let id_tag_lower = id_tag.to_lowercase();
	let creator_id_tag = &auth.id_tag;
	let creator_tn_id = auth.tn_id;

	// A targeted invite (`target=` param, set by `post_invite_community`) is only for its
	// invitee. Untargeted invites (generic `POST /api/refs` ones) stay open to any holder.
	if let Some(target) = invite.and_then(|i| invite_target(i.params.as_deref()))
		&& normalize_id_tag(&target) != normalize_id_tag(creator_id_tag)
	{
		warn!(
			creator = %creator_id_tag,
			"Community invite used by someone other than its target"
		);
		return Err(Error::PermissionDenied);
	}

	info!(
		creator = %creator_id_tag,
		community = %id_tag_lower,
		typ = %req.typ,
		"Creating community profile"
	);

	// 1. Validate identity type
	if req.typ != "idp" && req.typ != "domain" {
		return Err(Error::ValidationError("Invalid identity type".into()));
	}

	// 3. Validate id_tag availability
	let providers = crate::register::get_identity_providers(&app, TnId(1)).await;
	let validation = crate::register::verify_register_data(
		&app,
		&req.typ,
		&id_tag_lower,
		req.app_domain.as_deref(),
		providers,
	)
	.await?;

	if !validation.id_tag_error.is_empty() {
		warn!(
			community = %id_tag_lower,
			error = %validation.id_tag_error,
			"Community id_tag validation failed"
		);
		return Err(Error::ValidationError(validation.id_tag_error));
	}
	// An app domain already serving another tenant ('used'), or malformed / unresolvable.
	if !validation.app_domain_error.is_empty() {
		warn!(
			community = %id_tag_lower,
			error = %validation.app_domain_error,
			"Community app domain validation failed"
		);
		return Err(Error::ValidationError(validation.app_domain_error));
	}

	// 3a. For IDP type, register with identity provider first
	let idp_api_key: Option<String> = if req.typ == "idp" {
		// Extract IDP domain from id_tag (e.g., "csapat.home.w9.hu" -> "home.w9.hu")
		let idp_domain = match id_tag_lower.find('.') {
			Some(pos) => &id_tag_lower[pos + 1..],
			None => return Err(Error::ValidationError("Invalid IDP id_tag format".into())),
		};

		// Build IDP:REG action content
		let address = if app.opts.local_address.is_empty() {
			None
		} else {
			Some(app.opts.local_address.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(","))
		};

		let creator_email: String = app
			.auth_adapter
			.read_tenant(creator_id_tag)
			.await?
			.email
			.ok_or_else(|| {
				Error::ValidationError(
					"Community creation requires the creator to have a registered email".into(),
				)
			})?
			.to_string();

		let reg_content = IdpRegContent {
			id_tag: id_tag_lower.clone(),
			email: Some(creator_email),
			owner_id_tag: Some(creator_id_tag.to_string()),
			issuer: None,
			address,
			lang: None,
		};

		// Create IDP:REG action
		let action = CreateAction {
			typ: "IDP:REG".into(),
			sub_typ: None,
			parent_id: None,
			audience_tag: Some(idp_domain.to_string().into()),
			content: Some(serde_json::to_value(&reg_content)?),
			attachments: None,
			subject: None,
			expires_at: Some(Timestamp::now().add_seconds(86400 * 30)),
			visibility: None,
			flags: None,
			x: None,
			..Default::default()
		};

		// Generate and send token to IDP
		let action_token = app.auth_adapter.create_action_token(TnId(1), action).await?;

		info!(
			community = %id_tag_lower,
			idp_domain = %idp_domain,
			"Registering community with identity provider"
		);

		let idp_response: cloudillo_types::types::ApiResponse<serde_json::Value> = app
			.request
			.post_public(
				idp_domain,
				"/inbox/sync",
				&InboxRequest { token: action_token.to_string() },
			)
			.await
			.map_err(|e| {
				warn!(error = %e, idp_domain = %idp_domain, "Failed to register community with IDP");
				Error::ValidationError("IDP registration failed".into())
			})?;

		// Parse response
		let idp_reg_result: IdpRegResponse = serde_json::from_value(idp_response.data)
			.map_err(|e| Error::Internal(format!("IDP response parsing failed: {}", e)))?;

		if !idp_reg_result.success {
			warn!(
				community = %id_tag_lower,
				message = %idp_reg_result.message,
				"IDP registration failed"
			);
			return Err(Error::ValidationError(idp_reg_result.message));
		}

		info!(
			community = %id_tag_lower,
			"Community registered with identity provider"
		);

		idp_reg_result.api_key
	} else {
		None
	};

	// 4. Create community tenant via extension function.
	// IDP-typed community → 'verify-idp' so the community context shows the
	// activation banner until the creator clicks the IDP activation email.
	// Domain-typed community → no gate (None preserves the unset legacy default).
	let display_name = req.name.clone().unwrap_or_else(|| derive_name_from_id_tag(&id_tag_lower));
	let initial_onboarding = if req.typ == "idp" { Some("verify-idp") } else { None };
	let create_tenant = app.ext::<CreateCompleteTenantFn>()?;
	let community_tn_id = create_tenant(
		&app,
		CreateCompleteTenantOptions {
			id_tag: &id_tag_lower,
			email: None,
			password: None,
			roles: None,
			display_name: Some(&display_name),
			create_acme_cert: app.opts.acme_email.is_some(),
			acme_email: app.opts.acme_email.as_deref(),
			app_domain: req.app_domain.as_deref(),
			initial_onboarding,
		},
	)
	.await?;

	info!(
		community = %id_tag_lower,
		tn_id = ?community_tn_id,
		"Community tenant created"
	);

	// 4a. Store IDP API key if we got one from registration
	if let Some(api_key) = &idp_api_key {
		info!(
			community = %id_tag_lower,
			"Storing IDP API key for community"
		);
		if let Err(e) = app.auth_adapter.update_idp_api_key(&id_tag_lower, api_key).await {
			warn!(error = %e, community = %id_tag_lower, "Failed to store IDP API key");
			// Continue - not critical for basic functionality
		}
	}

	// 5. Update tenant to Community type (and set profile_pic if provided)
	// Note: create_tenant already created a basic profile, update_tenant syncs changes
	app.meta_adapter
		.update_tenant(
			community_tn_id,
			&UpdateTenantData {
				typ: Patch::Value(ProfileType::Community),
				profile_pic: match &req.profile_pic {
					Some(pic) => Patch::Value(pic.clone()),
					None => Patch::Undefined,
				},
				..Default::default()
			},
		)
		.await?;
	// The community tenant's own profile (`type`/`profile_pic`) just changed →
	// drop its cached /api/me so federation peers see the new state immediately.
	app.profile_me.invalidate(community_tn_id);

	// 5a. Enable auto-approve for incoming posts from connected users.
	// Route through `app.settings.set` (not the raw meta adapter) so the
	// resolved-value cache is invalidated and the validator runs.
	app.settings
		.set(community_tn_id, "profile.auto_approve_actions", SettingValue::Bool(true), &auth.roles)
		.await?;

	// 5b. Auto-accept incoming connection requests so the creator's CONN below
	// gets a CONN:ACC reply without manual intervention.
	app.settings
		.set(
			community_tn_id,
			cloudillo_core::settings::CONNECTION_MODE_SETTING,
			SettingValue::String("A".into()),
			&auth.roles,
		)
		.await?;

	// 6. Create CONN: creator → community (in creator's tenant) via extension function.
	// Federation delivers it to the community's inbox; the community's connection_mode='A'
	// drives auto-accept and emits a CONN:ACC back to the creator.
	info!(
		creator = %creator_id_tag,
		community = %id_tag_lower,
		"Creating CONN action from creator to community"
	);
	let create_action = app.ext::<CreateActionFn>()?;
	create_action(
		&app,
		creator_tn_id,
		creator_id_tag,
		CreateAction {
			typ: "CONN".into(),
			audience_tag: Some(id_tag_lower.clone().into()),
			..Default::default()
		},
	)
	.await?;

	// 7. Ensure the community profile row exists in creator's tenant and is Connected.
	// The CONN on_create hook also creates this row asynchronously; race either way
	// is fine — upsert applies the desired state regardless of who got there first.
	let community_upsert = UpsertProfileFields {
		name: Patch::Value(display_name.as_str().into()),
		typ: Patch::Value(ProfileType::Community),
		profile_pic: match req.profile_pic.as_deref() {
			Some(pic) => Patch::Value(Some(pic.into())),
			None => Patch::Undefined,
		},
		connected: Patch::Value(ProfileConnectionStatus::Connected),
		following: Patch::Value(true),
		..Default::default()
	};
	app.meta_adapter
		.upsert_profile(creator_tn_id, &id_tag_lower, &community_upsert)
		.await?;
	cloudillo_core::search_index_profile(&app, creator_tn_id, &id_tag_lower);

	// 8. Get creator's profile name for the community's profile record
	let creator_name = match app.meta_adapter.get_profile_info(creator_tn_id, creator_id_tag).await
	{
		Ok(profile) => profile.name.to_string(),
		Err(_) => derive_name_from_id_tag(creator_id_tag),
	};

	// 9. Ensure creator's profile in community tenant exists and has the leader role.
	// As with step 7, federation hooks may have populated this row already; upsert
	// asserts the final state regardless of insertion order.
	let creator_upsert = UpsertProfileFields {
		name: Patch::Value(creator_name.as_str().into()),
		typ: Patch::Value(ProfileType::Person),
		roles: Patch::Value(Some(vec!["leader".to_string().into()])),
		connected: Patch::Value(ProfileConnectionStatus::Connected),
		..Default::default()
	};
	app.meta_adapter
		.upsert_profile(community_tn_id, creator_id_tag, &creator_upsert)
		.await?;
	cloudillo_core::search_index_profile(&app, community_tn_id, creator_id_tag);

	info!(
		creator = %creator_id_tag,
		community = %id_tag_lower,
		"Creator assigned leader role in community"
	);

	// 10. Return response
	let response = CommunityProfileResponse {
		id_tag: id_tag_lower,
		name: display_name,
		r#type: "community".to_string(),
		profile_pic: req.profile_pic,
		created_at: Timestamp::now().into(),
		onboarding: initial_onboarding.map(str::to_string),
	};

	Ok((StatusCode::CREATED, Json(ApiResponse::new(response))))
}

// vim: ts=4
