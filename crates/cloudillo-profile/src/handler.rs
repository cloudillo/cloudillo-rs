// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
	Json,
	body::Body,
	extract::State,
	http::{HeaderMap, StatusCode, header},
	response::Response,
};

use crate::prelude::*;
use crate::settings::{BADGES_SETTING, MAX_SHOWN_BADGES};
use cloudillo_core::IdTag;
use cloudillo_core::extract::OptionalAuth;
use cloudillo_core::profile_visibility::{RequesterTier, SectionVisibility};
use cloudillo_core::settings::{
	ALLOW_FOLLOWERS_SETTING, CONNECTION_MODE_SETTING, DEFAULT_RELATION_SETTING,
};
use cloudillo_types::badges::{badge_levels, read_badge_issuer};
use cloudillo_types::meta_adapter::{self, ProfileType};
use cloudillo_types::roles::{hat_peer, parse_hat_roles};
use cloudillo_types::types::{
	ApiResponse, AppDomainRes, BadgeView, ConnectionMode, DefaultRelation, PROTOCOL_VERSION,
	Profile, ProfileBase, PublicProfile, PublicProfileSettings,
};
use cloudillo_types::utils::normalize_id_tag;

/// Suffix appended to a section field name to mark its required visibility.
const VIS_SUFFIX: &str = ".vis";

/// Filter the tenant `x` map according to the caller's tier.
///
/// Sections are gated by `<field>.vis` markers. Sections without a marker are
/// treated as public (matches today's behaviour). Unknown marker values
/// (`SectionVisibility::parse` returns `None`) are treated as hidden — fail
/// closed.
///
/// When a section is hidden we strip:
/// - the `<field>` entry itself (if present),
/// - the `<field>.vis` marker (so anonymous callers see no hint),
/// - the `<field>` entry from the comma-separated `sections` list (dropped
///   entirely if the list becomes empty).
fn filter_sections(
	x: HashMap<Box<str>, Box<str>>,
	tier: RequesterTier,
) -> BTreeMap<String, String> {
	let mut hidden: HashSet<String> = HashSet::new();
	for (k, v) in &x {
		let Some(field) = k.strip_suffix(VIS_SUFFIX) else {
			continue;
		};
		// `RequesterTier::can_view` is the single source of truth for owner
		// short-circuits and tier comparisons; don't duplicate the logic here.
		let visible = match SectionVisibility::parse(v) {
			Some(req) => tier.can_view(req),
			None => tier.is_owner,
		};
		if !visible {
			hidden.insert(field.to_string());
		}
	}

	let mut out = BTreeMap::new();
	for (k, v) in x {
		let key = k.to_string();
		// Filter the comma-separated `sections` list before the hidden-key
		// check, so that even if a meta-marker accidentally inserted the
		// literal "sections" into `hidden`, we still produce a correctly
		// filtered list rather than dropping the entry entirely.
		if key == "sections" {
			let kept: Vec<&str> = v
				.split(',')
				.map(str::trim)
				.filter(|s| !s.is_empty() && !hidden.contains(*s))
				.collect();
			if kept.is_empty() {
				continue;
			}
			out.insert(key, kept.join(","));
			continue;
		}
		if hidden.contains(&key) {
			continue;
		}
		if let Some(field) = key.strip_suffix(VIS_SUFFIX)
			&& hidden.contains(field)
		{
			continue;
		}
		out.insert(key, v.to_string());
	}
	out
}

/// Format a hash as a strong ETag per RFC 7232 §2.3 — the surrounding quotes
/// are mandatory. Kept byte-identical to `cloudillo_dav::http::etag_header` so
/// behavior can't drift (inlined rather than taking a `cloudillo-dav` dep).
fn etag_header(etag: &str) -> String {
	format!("\"{etag}\"")
}

/// Strip the surrounding double quotes from an ETag header value per RFC 7232
/// §2.3, so comparisons are always against the opaque-tag bytes themselves.
/// Kept byte-identical to `cloudillo_dav::http::unquote_etag`.
fn unquote_etag(s: &str) -> &str {
	let t = s.trim();
	t.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(t)
}

/// Compute a stable, content-derived ETag for a serialized `ProfileBase`.
///
/// Uses SHA-256 (the platform's existing content-hash primitive, via the `sha2`
/// crate) truncated to 64 bits and base64url-encoded — the same `URL_SAFE_NO_PAD`
/// alphabet the content-addressing `Hasher` uses (`cloudillo_types::hasher`), and
/// safe to embed verbatim in an ETag value. SHA-256 has a fixed, specified output
/// identical across Rust versions, platforms, and restarts, so a follower's
/// `If-None-Match` keeps matching as long as the content is unchanged — unlike
/// `std::hash::DefaultHasher`, which is deterministic today but carries no
/// cross-version stability guarantee. Because `ProfileBase` carries `name`,
/// `type`, `profile_pic`, **and** `keys`, the digest changes on any of them —
/// including signing-key rotation — with no extra inputs.
fn compute_etag(bytes: &[u8]) -> String {
	use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
	use sha2::{Digest, Sha256};
	let digest = Sha256::digest(bytes);
	URL_SAFE_NO_PAD.encode(&digest[..8])
}

/// `GET /api/me` — terse self-profile for federation peers.
///
/// Intentionally does not consult `OptionalAuth`: peers fetch this
/// unauthenticated, so the response shape must not depend on caller identity
/// (no tier filtering, no `x` map, no `cover_pic`). Owner-rendering UI
/// clients should call `/api/me/full` to get `x` and `cover_pic` with tier
/// filtering applied. Do not add an auth extractor here — that would
/// re-introduce the leakage `ProfileBase` was added to avoid.
///
/// Serves a content-derived `ETag` from an in-memory `ProfileMeCache` so the
/// frequent follower polls answer `304 Not Modified` without a meta-adapter
/// read. The cache stores only the ETag; the `ProfileBase` body is rebuilt on
/// every `200` and re-wrapped in a fresh `ApiResponse`. The ETag is computed over the serialized `ProfileBase`, so a `304`
/// is consistent with the body a `200` would have produced.
pub async fn get_tenant_profile_base(
	State(app): State<App>,
	IdTag(id_tag): IdTag,
	headers: HeaderMap,
) -> ClResult<Response> {
	// Read before any state the ETag is built from (keys included).
	let epoch = app.profile_me.epoch();
	let auth_profile = app.auth_adapter.read_tenant(&id_tag).await?;
	let tn_id = auth_profile.tn_id;

	let if_none_match = headers
		.get(header::IF_NONE_MATCH)
		.and_then(|v| v.to_str().ok())
		.map(|s| unquote_etag(s).to_string());

	// Fast path: cached etag matches the conditional request → 304, no meta read.
	if let Some(ref inm) = if_none_match
		&& let Some(cached) = app.profile_me.get(tn_id)
		&& inm.as_str() == &*cached
	{
		// Sliding expiry: a hot tenant under constant polling stays warm instead
		// of expiring every TTL and paying a full auth + meta rebuild.
		app.profile_me.touch(tn_id);
		return not_modified(&cached);
	}

	let tenant_meta = app.meta_adapter.read_tenant(tn_id).await?;
	let (badges, badges_exp) =
		shown_badges(&app, tn_id, &auth_profile.id_tag, tenant_meta.typ).await?;
	let profile = ProfileBase {
		id_tag: auth_profile.id_tag.to_string(),
		name: tenant_meta.name.to_string(),
		r#type: tenant_meta.typ.as_str().to_string(),
		profile_pic: tenant_meta.profile_pic.map(|s| s.to_string()),
		keys: auth_profile.keys,
		badges,
		protocol_version: Some(PROTOCOL_VERSION),
	};
	let body = serde_json::to_vec(&profile)?;
	let etag = compute_etag(&body);
	// Capped at the first badge expiry, so the expired badge drops out of the body and ETag.
	app.profile_me.insert_capped(tn_id, etag.clone().into(), badges_exp, epoch);

	// Cold/expired cache but content unchanged → still 304.
	if if_none_match.as_deref() == Some(etag.as_str()) {
		return not_modified(&etag);
	}

	let response = ApiResponse::new(profile);
	let json = serde_json::to_vec(&response)?;
	Response::builder()
		.status(StatusCode::OK)
		.header(header::CONTENT_TYPE, "application/json")
		.header(header::ETAG, etag_header(&etag))
		.body(Body::from(json))
		.map_err(|e| Error::Internal(format!("failed to build 200 response: {}", e)))
}

/// Public: returns the tenant's app/web domain (the cert `domain`) so clients on
/// the API host can build links to the tenant's web UI (e.g. `/s/<refId>` share
/// links). Unauthenticated — the app domain is public. Falls back to the idTag if
/// no cert row exists yet (e.g. local/dev without ACME), so it always returns 200.
pub async fn get_tenant_app_domain(
	State(app): State<App>,
	IdTag(id_tag): IdTag,
) -> ClResult<(StatusCode, Json<ApiResponse<AppDomainRes>>)> {
	let app_domain = match app.auth_adapter.read_cert_by_id_tag(&id_tag).await {
		Ok(cert) => cert.domain.to_string(),
		Err(_) => id_tag.to_string(),
	};
	let response = ApiResponse::new(AppDomainRes { app_domain });
	Ok((StatusCode::OK, Json(response)))
}

/// The `profile.badges` keys (`None` when unset or empty) and the newest active (status N/A),
/// unexpired `BDG:STD`/`BDG:PAT` row the tenant holds per `"<issuer>:<slot>"`.
async fn active_badges(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
) -> ClResult<Option<(Vec<serde_json::Value>, HashMap<String, meta_adapter::ActionView>)>> {
	let Some(serde_json::Value::Array(keys)) =
		app.settings.get_json_opt(tn_id, BADGES_SETTING).await?
	else {
		return Ok(None);
	};
	if keys.is_empty() {
		return Ok(None);
	}
	let opts = meta_adapter::ListActionOptions {
		typ: Some(vec!["BDG".into()]),
		status: Some(vec!["A".into()]),
		audience: Some(id_tag.into()),
		include_tokens: Some(true),
		// one active row per (community, slot), so 200 covers 100 communities;
		// page through `cursor` if a tenant ever holds more.
		limit: Some(200),
		..Default::default()
	};
	let now = Timestamp::now();
	let mut active: HashMap<String, meta_adapter::ActionView> = HashMap::new();
	for a in app.meta_adapter.list_actions(tn_id, &opts).await? {
		let (Some(slot), Some(exp)) = (a.sub_typ.as_deref(), a.expires_at.map(Timestamp::from))
		else {
			continue;
		};
		if badge_levels(slot).is_none() || exp <= now {
			continue;
		}
		// Newest first: keep the first row seen per key.
		active.entry(format!("{}:{}", a.issuer.id_tag, slot)).or_insert(a);
	}
	Ok(Some((keys, active)))
}

/// The tenant's shown badges for `/api/me` and `/api/me/full`: the raw tokens of its active
/// (status N/A), unexpired `BDG:STD`/`BDG:PAT` rows whose `"<issuer>:<slot>"` key is listed in
/// `profile.badges`, in setting order, at most [`MAX_SHOWN_BADGES`] — plus the earliest `exp`
/// among them. `None` when nothing is shown, so a badge-less `/me` body is unchanged.
async fn shown_badges(
	app: &App,
	tn_id: TnId,
	id_tag: &str,
	typ: ProfileType,
) -> ClResult<(Option<Vec<String>>, Option<Timestamp>)> {
	if typ != ProfileType::Person {
		return Ok((None, None));
	}
	let Some((keys, active)) = active_badges(app, tn_id, id_tag).await? else {
		return Ok((None, None));
	};
	let mut tokens = Vec::new();
	let mut min_exp: Option<Timestamp> = None;
	for a in pick_shown(&keys, active) {
		let (Some(token), Some(exp)) = (a.token, a.expires_at.map(Timestamp::from)) else {
			continue;
		};
		if read_badge_issuer(app.meta_adapter.as_ref(), tn_id, &a.issuer.id_tag)
			.await?
			.is_none()
		{
			continue;
		}
		tokens.push(token.into());
		min_exp = Some(min_exp.map_or(exp, |m| m.min(exp)));
	}
	Ok(if tokens.is_empty() { (None, None) } else { (Some(tokens), min_exp) })
}

/// The tenant's own shown badges as [`BadgeView`]s, for its self entry in `/profiles/batch`.
/// The owner's node never syncs itself, so `profile_badges` has no rows for its own tag;
/// this reads them from the tenant's `BDG` actions instead. Rows with an off-catalog level
/// or an issuer that is not (or no longer) a badge issuer here are skipped.
async fn own_badge_views(app: &App, tn_id: TnId, id_tag: &str) -> ClResult<Vec<BadgeView>> {
	let Some((keys, active)) = active_badges(app, tn_id, id_tag).await? else {
		return Ok(Vec::new());
	};
	let mut out = Vec::new();
	for a in pick_shown(&keys, active) {
		let (Some(slot), Some(exp)) = (a.sub_typ, a.expires_at) else {
			continue;
		};
		let Some(level) = a.content.as_ref().and_then(|c| c["b"].as_str()) else {
			continue;
		};
		if !badge_levels(&slot).is_some_and(|ls| ls.contains(&level)) {
			continue;
		}
		let Some(community) =
			read_badge_issuer(app.meta_adapter.as_ref(), tn_id, &a.issuer.id_tag).await?
		else {
			continue;
		};
		out.push(BadgeView {
			community: community.into(),
			slot: slot.into(),
			level: level.into(),
			exp,
		});
	}
	Ok(out)
}

/// Owner-only badge merge for `get_profiles_batch`: the synced badges of `profiles`, plus the
/// tenant's own when it is in `tag_refs`.
pub(crate) async fn attach_owner_badges(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	tag_refs: &[&str],
	profiles: &mut Vec<PublicProfile>,
) -> ClResult<()> {
	let mut badges = app.meta_adapter.list_profile_badges_for(tn_id, tag_refs).await?;
	for p in profiles.iter_mut() {
		p.badges = badges.remove(p.id_tag.as_str()).map(|mut b| {
			b.truncate(crate::settings::MAX_SHOWN_BADGES);
			b
		});
	}
	// The tenant's own badges aren't in `profile_badges` (see `own_badge_views`).
	let own_tag = normalize_id_tag(tenant_id_tag);
	if tag_refs.contains(&own_tag.as_ref()) {
		let own = own_badge_views(app, tn_id, tenant_id_tag).await?;
		if !own.is_empty() {
			if let Some(p) = profiles.iter_mut().find(|p| p.id_tag == own_tag) {
				p.badges = Some(own);
			} else {
				let t = app.meta_adapter.read_tenant(tn_id).await?;
				profiles.push(PublicProfile {
					id_tag: own_tag.into_owned(),
					name: t.name.into(),
					r#type: t.typ.as_str().to_string(),
					profile_pic: t.profile_pic.map(Into::into),
					badges: Some(own),
				});
			}
		}
	}
	Ok(())
}

/// The values of `active` (keyed `"<issuer>:<slot>"`) listed in `keys`, in key order, at most
/// [`MAX_SHOWN_BADGES`]; unknown keys are skipped.
fn pick_shown<T>(keys: &[serde_json::Value], mut active: HashMap<String, T>) -> Vec<T> {
	keys.iter()
		.filter_map(serde_json::Value::as_str)
		.filter_map(|key| active.remove(key))
		.take(MAX_SHOWN_BADGES)
		.collect()
}

/// Build a `304 Not Modified` carrying `etag`.
fn not_modified(etag: &str) -> ClResult<Response> {
	Response::builder()
		.status(StatusCode::NOT_MODIFIED)
		.header(header::ETAG, etag_header(etag))
		.body(Body::empty())
		.map_err(|e| Error::Internal(format!("failed to build 304 response: {}", e)))
}

/// Whether connected community `p` is listed as a partner: usable, and our copy of its role
/// map for our members grants at least one role (a hat contract).
fn lists_partner(p: &meta_adapter::Profile<Box<str>>) -> bool {
	hat_peer(p).1
		&& p.peer_hat_roles
			.as_deref()
			.and_then(parse_hat_roles)
			.is_some_and(|m| !m.is_empty())
}

/// The profile settings in `/api/me/full`. Public to every caller by design: the profile UI
/// picks the connect / follow action from them. A wrongly typed stored value drops the field;
/// a storage error fails the request.
/// The connection mode as published: a community's invite-only ('I') is public policy, so it
/// stays 'I'; a person's 'I' (ignore) reads as manual, see [`ConnectionMode::public`].
fn published_connection_mode(mode: ConnectionMode, typ: ProfileType) -> ConnectionMode {
	if typ == ProfileType::Community { mode } else { mode.public() }
}

async fn public_profile_settings(
	app: &App,
	tn_id: TnId,
	typ: ProfileType,
) -> ClResult<PublicProfileSettings> {
	/// A wrongly typed setting reads as unset; every other error stands.
	fn lenient<T>(key: &str, r: ClResult<Option<T>>) -> ClResult<Option<T>> {
		match r {
			Err(Error::ValidationError(e)) => {
				warn!("setting {key} has a wrongly typed value, treated as unset: {e}");
				Ok(None)
			}
			r => r,
		}
	}

	Ok(PublicProfileSettings {
		connection_mode: lenient(
			CONNECTION_MODE_SETTING,
			app.settings.get_string_opt(tn_id, CONNECTION_MODE_SETTING).await,
		)?
		.and_then(|s| ConnectionMode::parse(&s))
		.map(|m| published_connection_mode(m, typ)),
		allow_followers: lenient(
			ALLOW_FOLLOWERS_SETTING,
			app.settings.get_bool_opt(tn_id, ALLOW_FOLLOWERS_SETTING).await,
		)?,
		default_relation: lenient(
			DEFAULT_RELATION_SETTING,
			app.settings.get_string_opt(tn_id, DEFAULT_RELATION_SETTING).await,
		)?
		.and_then(|s| DefaultRelation::parse(&s)),
	})
}

/// `GET /api/me/full` — the tier-filtered profile, plus a community's `partners` (public: only
/// contracted ones, see [`lists_partner`]).
///
/// The `ETag` is hashed over the serialized `Profile` on every request (no cache), so it
/// follows the partner list and the caller's tier with no invalidation hooks. `x` depends on
/// the tier, so both the 200 and the 304 are `Cache-Control: private`.
pub async fn get_tenant_profile(
	State(app): State<App>,
	IdTag(id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
	headers: HeaderMap,
) -> ClResult<Response> {
	let auth_profile = app.auth_adapter.read_tenant(&id_tag).await?;
	let tn_id = auth_profile.tn_id;
	let tenant_meta = app.meta_adapter.read_tenant(tn_id).await?;

	let tier = RequesterTier::from_auth(&app, tn_id, &id_tag, auth.as_ref()).await?;

	// Uncached list query on public, ban-bypassed /me/full; add a per-tn TTL cache
	// invalidated on CONN/PTNR/peer_hat_roles changes if it shows up in load
	let partners = if tenant_meta.typ == ProfileType::Community {
		Some(
			crate::partners::connected_communities(&app, tn_id)
				.await?
				.into_iter()
				.filter(lists_partner)
				.map(PublicProfile::from)
				.collect(),
		)
	} else {
		None
	};

	let x_map = filter_sections(tenant_meta.x, tier);
	let (badges, _) = shown_badges(&app, tn_id, &auth_profile.id_tag, tenant_meta.typ).await?;
	let profile = Profile {
		id_tag: auth_profile.id_tag.to_string(),
		name: tenant_meta.name.to_string(),
		r#type: tenant_meta.typ.as_str().to_string(),
		profile_pic: tenant_meta.profile_pic.map(|s| s.to_string()),
		cover_pic: tenant_meta.cover_pic.map(|s| s.to_string()),
		keys: auth_profile.keys,
		x: if x_map.is_empty() { None } else { Some(x_map) },
		partners,
		badges,
		protocol_version: Some(PROTOCOL_VERSION),
		settings: Some(public_profile_settings(&app, tn_id, tenant_meta.typ).await?),
	};

	let etag = compute_etag(&serde_json::to_vec(&profile)?);
	let if_none_match = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok());
	let mut response = if if_none_match.map(unquote_etag) == Some(etag.as_str()) {
		not_modified(&etag)?
	} else {
		let response = ApiResponse::new(profile);
		let json = serde_json::to_vec(&response)?;
		Response::builder()
			.status(StatusCode::OK)
			.header(header::CONTENT_TYPE, "application/json")
			.header(header::ETAG, etag_header(&etag))
			.body(Body::from(json))
			.map_err(|e| Error::Internal(format!("failed to build 200 response: {}", e)))?
	};
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private"));
	Ok(response)
}

#[cfg(test)]
mod tests {
	use super::*;
	use cloudillo_core::profile_visibility::CommunityRole;

	fn input() -> HashMap<Box<str>, Box<str>> {
		let mut x: HashMap<Box<str>, Box<str>> = HashMap::new();
		x.insert("links.vis".into(), "contributor".into());
		x.insert("sections".into(), "about,links".into());
		x.insert("links".into(), "{\"github\":\"x\"}".into());
		x.insert("about".into(), "hi".into());
		x
	}

	fn anon() -> RequesterTier {
		RequesterTier::anonymous()
	}

	fn auth_no_role() -> RequesterTier {
		RequesterTier { is_authenticated: true, ..RequesterTier::anonymous() }
	}

	fn auth_role(r: CommunityRole) -> RequesterTier {
		RequesterTier { is_authenticated: true, max_role: Some(r), ..RequesterTier::anonymous() }
	}

	fn owner() -> RequesterTier {
		RequesterTier { is_owner: true, ..RequesterTier::anonymous() }
	}

	#[test]
	fn invite_only_published_for_communities_only() {
		use ConnectionMode::{Ignore, Manual};
		assert_eq!(published_connection_mode(Ignore, ProfileType::Community), Ignore);
		assert_eq!(published_connection_mode(Ignore, ProfileType::Person), Manual);
		assert_eq!(published_connection_mode(Manual, ProfileType::Community), Manual);
	}

	#[test]
	fn lists_only_contracted_partners() {
		use meta_adapter::{ProfileConnectionStatus, ProfileStatus};
		let comm = |peer_hat_roles: Option<&str>| meta_adapter::Profile::<Box<str>> {
			id_tag: "peer.test".into(),
			name: "Peer".into(),
			typ: ProfileType::Community,
			profile_pic: None,
			status: None,
			synced_at: None,
			following: true,
			follower: true,
			connected: ProfileConnectionStatus::Connected,
			roles: None,
			trust: None,
			msg_state: None,
			feed_state: None,
			hidden_in_home: None,
			hat_roles: None,
			peer_hat_roles: peer_hat_roles.map(Into::into),
			hats: None,
		};
		let granting = Some("contributor:supporter");
		assert!(lists_partner(&comm(granting)));
		assert!(!lists_partner(&comm(None)));
		assert!(!lists_partner(&comm(Some(""))));
		assert!(!lists_partner(&comm(Some("bogus"))));
		let gone = meta_adapter::Profile {
			connected: ProfileConnectionStatus::Disconnected,
			..comm(granting)
		};
		assert!(!lists_partner(&gone));
		let banned =
			meta_adapter::Profile { status: Some(ProfileStatus::Banned), ..comm(granting) };
		assert!(!lists_partner(&banned));
	}

	#[test]
	fn full_etag_follows_partners() {
		let partner = |t: &str| PublicProfile {
			id_tag: t.into(),
			name: t.into(),
			r#type: "community".into(),
			profile_pic: None,
			badges: None,
		};
		let profile = |partners| Profile {
			id_tag: "club.test".into(),
			name: "Club".into(),
			r#type: "community".into(),
			profile_pic: None,
			cover_pic: None,
			keys: Vec::new(),
			x: None,
			partners,
			badges: None,
			protocol_version: None,
			settings: None,
		};
		let etag = |p: &Profile| compute_etag(&serde_json::to_vec(p).unwrap());
		let hidden = etag(&profile(None));
		let none = etag(&profile(Some(Vec::new())));
		let one = etag(&profile(Some(vec![partner("a.test")])));
		let other = etag(&profile(Some(vec![partner("b.test")])));
		assert_ne!(hidden, none);
		assert_ne!(none, one);
		assert_ne!(one, other);
		assert_eq!(one, etag(&profile(Some(vec![partner("a.test")]))));
	}

	#[test]
	fn full_etag_ignores_x_insertion_order() {
		let entries = [("about", "a"), ("bio", "b"), ("links", "c"), ("sections", "about,bio")];
		let fwd: HashMap<Box<str>, Box<str>> =
			entries.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
		let rev: HashMap<Box<str>, Box<str>> =
			entries.iter().rev().map(|(k, v)| ((*k).into(), (*v).into())).collect();
		let etag = |x| {
			let p = Profile {
				id_tag: "club.test".into(),
				name: "Club".into(),
				r#type: "community".into(),
				profile_pic: None,
				cover_pic: None,
				keys: Vec::new(),
				x: Some(filter_sections(x, anon())),
				partners: None,
				badges: None,
				protocol_version: None,
				settings: None,
			};
			compute_etag(&serde_json::to_vec(&p).unwrap())
		};
		assert_eq!(etag(fwd), etag(rev));
	}

	#[test]
	fn anonymous_loses_gated_section_and_hint() {
		let out = filter_sections(input(), anon());
		assert_eq!(out.get("about").map(String::as_str), Some("hi"));
		assert_eq!(out.get("sections").map(String::as_str), Some("about"));
		assert!(!out.contains_key("links"));
		assert!(!out.contains_key("links.vis"));
	}

	#[test]
	fn authenticated_no_role_blocked() {
		let out = filter_sections(input(), auth_no_role());
		assert!(!out.contains_key("links"));
		assert!(!out.contains_key("links.vis"));
		assert_eq!(out.get("sections").map(String::as_str), Some("about"));
	}

	#[test]
	fn contributor_sees_all_entries_unchanged() {
		let out = filter_sections(input(), auth_role(CommunityRole::Contributor));
		assert!(out.contains_key("links"));
		assert_eq!(out.get("links.vis").map(String::as_str), Some("contributor"));
		assert!(out.contains_key("about"));
		let sections = out.get("sections").map_or("", String::as_str);
		let mut parts: Vec<&str> = sections.split(',').collect();
		parts.sort_unstable();
		assert_eq!(parts, vec!["about", "links"]);
	}

	#[test]
	fn supporter_below_contributor_is_blocked() {
		let out = filter_sections(input(), auth_role(CommunityRole::Supporter));
		assert!(!out.contains_key("links"));
		assert!(!out.contains_key("links.vis"));
		assert_eq!(out.get("sections").map(String::as_str), Some("about"));
	}

	#[test]
	fn owner_sees_everything() {
		let out = filter_sections(input(), owner());
		assert!(out.contains_key("links"));
		assert!(out.contains_key("links.vis"));
		assert!(out.contains_key("about"));
	}

	#[test]
	fn unknown_vis_label_hides_for_non_owner() {
		let mut x: HashMap<Box<str>, Box<str>> = HashMap::new();
		x.insert("secrets.vis".into(), "banana".into());
		x.insert("secrets".into(), "shh".into());
		x.insert("about".into(), "hi".into());

		let out = filter_sections(x.clone(), auth_role(CommunityRole::Leader));
		assert!(!out.contains_key("secrets"));
		assert!(!out.contains_key("secrets.vis"));
		assert!(out.contains_key("about"));

		let out_owner = filter_sections(x, owner());
		assert!(out_owner.contains_key("secrets"));
		assert!(out_owner.contains_key("secrets.vis"));
	}

	#[test]
	fn vis_marker_without_section_data_is_still_stripped() {
		let mut x: HashMap<Box<str>, Box<str>> = HashMap::new();
		x.insert("links.vis".into(), "contributor".into());
		x.insert("about".into(), "hi".into());

		let out = filter_sections(x, anon());
		assert!(!out.contains_key("links.vis"));
		assert!(out.contains_key("about"));
	}

	#[test]
	fn sections_dropped_entirely_when_all_hidden() {
		let mut x: HashMap<Box<str>, Box<str>> = HashMap::new();
		x.insert("links.vis".into(), "contributor".into());
		x.insert("sections".into(), "links".into());
		x.insert("links".into(), "{}".into());

		let out = filter_sections(x, anon());
		assert!(!out.contains_key("sections"));
		assert!(!out.contains_key("links"));
		assert!(!out.contains_key("links.vis"));
	}

	#[test]
	fn sections_with_whitespace_is_trimmed() {
		let mut x: HashMap<Box<str>, Box<str>> = HashMap::new();
		x.insert("links.vis".into(), "contributor".into());
		x.insert("sections".into(), " about , links , bio ".into());
		x.insert("links".into(), "{}".into());
		x.insert("about".into(), "a".into());
		x.insert("bio".into(), "b".into());

		let out = filter_sections(x, anon());
		let sections = out.get("sections").map_or("", String::as_str);
		let parts: Vec<&str> = sections.split(',').collect();
		assert!(parts.contains(&"about"));
		assert!(parts.contains(&"bio"));
		assert!(!parts.contains(&"links"));
	}

	#[test]
	fn pick_shown_orders_and_caps() {
		let active = |n: usize| -> HashMap<String, usize> {
			(0..n).map(|i| (format!("c{i}:STD"), i)).collect()
		};
		let keys = |ks: &[&str]| -> Vec<serde_json::Value> {
			ks.iter().map(|k| serde_json::json!(k)).collect()
		};

		// Setting order, unknown keys skipped.
		assert_eq!(pick_shown(&keys(&["c2:STD", "nope:PAT", "c0:STD"]), active(5)), vec![2, 0]);

		// Capped at MAX_SHOWN_BADGES.
		let all: Vec<String> = (0..MAX_SHOWN_BADGES + 2).map(|i| format!("c{i}:STD")).collect();
		let all: Vec<&str> = all.iter().map(String::as_str).collect();
		assert_eq!(pick_shown(&keys(&all), active(MAX_SHOWN_BADGES + 2)).len(), MAX_SHOWN_BADGES);

		assert!(pick_shown(&keys(&["nope:STD"]), active(3)).is_empty());
		assert!(pick_shown(&[], active(3)).is_empty());
	}
}

// vim: ts=4
