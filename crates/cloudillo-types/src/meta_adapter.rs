// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Adapter that manages metadata. Everything including tenants, profiles, actions, file metadata, etc.

/// Special parent_id value for trashed files
pub const TRASH_PARENT_ID: &str = "__trash__";

/// Maximum parent-chain depth for bounded folder-tree traversals.
pub const MAX_PARENT_DEPTH: usize = 64;

/// Special parent_id value for system-managed files (action attachments, profile/cover
/// images, cached remote profile images). Files in this hidden per-tenant folder are
/// reaped by the file GC when no canonical column still references them.
pub const MANAGED_PARENT_ID: &str = "__managed__";

/// Special parent_id value for accepted file shares nobody has placed yet (the "Shared with
/// me" view). Only FSHR reference rows (`upstream_tag` set) live here; the generic file API
/// never creates or moves anything into it. A stored value, unlike `ROOT_PARENT_ID`.
pub const SHARED_PARENT_ID: &str = "__shared__";

/// Sentinel parent_id value representing the root (files with no parent folder).
/// API input/filter only — never appears in DB rows; root rows have
/// `parent_id = NULL` in the `files` table. Use this constant only on the API
/// surface when the request needs to disambiguate root from "no filter".
pub const ROOT_PARENT_ID: &str = "__root__";

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use std::{
	cmp::Ordering,
	collections::{HashMap, HashSet},
	fmt::Debug,
};

use crate::{prelude::*, types::ApiTime};

// Tenants, profiles
//*******************
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum ProfileType {
	#[default]
	#[serde(rename = "person")]
	Person,
	#[serde(rename = "community")]
	Community,
}

impl ProfileType {
	/// Wire-format string (the serde name).
	pub fn as_str(self) -> &'static str {
		match self {
			ProfileType::Person => "person",
			ProfileType::Community => "community",
		}
	}
}

/// Stored as one char (`profiles.status`, mapped by hand in the SQLite adapter); the serde
/// form is the REST wire word, the same as [`ProfileStatus::as_str`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProfileStatus {
	Active,
	Blocked,
	Muted,
	Suspended,
	Banned,
}

impl ProfileStatus {
	pub const ALL: [ProfileStatus; 5] = [
		ProfileStatus::Active,
		ProfileStatus::Blocked,
		ProfileStatus::Muted,
		ProfileStatus::Suspended,
		ProfileStatus::Banned,
	];

	/// Inverse of [`Self::as_str`] (query filters).
	pub fn from_word(w: &str) -> Option<Self> {
		Self::ALL.into_iter().find(|s| s.as_str() == w)
	}

	/// Lowercase wire word (the serde form).
	pub fn as_str(&self) -> &'static str {
		match self {
			ProfileStatus::Active => "active",
			ProfileStatus::Blocked => "blocked",
			ProfileStatus::Muted => "muted",
			ProfileStatus::Suspended => "suspended",
			ProfileStatus::Banned => "banned",
		}
	}

	/// Suspended, blocked or banned: the profile's actions and sessions are refused.
	pub fn restricts_access(self) -> bool {
		matches!(self, ProfileStatus::Suspended | ProfileStatus::Blocked | ProfileStatus::Banned)
	}

	/// None, Active or Muted: the profile may hold and issue badges.
	pub fn in_good_standing(status: Option<Self>) -> bool {
		matches!(status, None | Some(Self::Active | Self::Muted))
	}
}

/// Per-profile proxy-token preference for passive reads of a remote profile's content.
/// Absent (NULL) means ask the user at the time of access.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProfileTrust {
	/// Always authenticate via proxy token when accessing this profile.
	Always,
	/// Never authenticate; always access anonymously.
	Never,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum ProfileConnectionStatus {
	#[default]
	Disconnected,
	RequestPending,
	Connected,
}

impl ProfileConnectionStatus {
	pub fn is_connected(&self) -> bool {
		matches!(self, ProfileConnectionStatus::Connected)
	}
}

impl std::fmt::Display for ProfileConnectionStatus {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			ProfileConnectionStatus::Disconnected => write!(f, "disconnected"),
			ProfileConnectionStatus::RequestPending => write!(f, "pending"),
			ProfileConnectionStatus::Connected => write!(f, "connected"),
		}
	}
}

// Reference / Bookmark types
//*****************************

// The vocabulary of the `refs.type` column. Lives here because the authorization table in
// `cloudillo-ref` and the redemption allowlists in `cloudillo-auth`, `cloudillo-profile` and
// `cloudillo-idp` describe the same set and must be checkable against each other.

/// The one ref type an ordinary member may mint, list or revoke: a file share link.
pub const SHARE_FILE_REF_TYPE: &str = "share.file";
/// Grants the right to create a NEW TENANT on this server — server-scoped, so `SADM` only.
pub const REGISTER_REF_TYPE: &str = "register";
/// Buys membership of one community — the tenant's leadership legitimately hands these out.
pub const PROFILE_INVITE_REF_TYPE: &str = "profile.invite";
/// Password-reset capability against one tenant *account*.
pub const PASSWORD_REF_TYPE: &str = "password";
/// First-login capability; `POST /api/auth/password/set` accepts it exactly like `password`.
pub const WELCOME_REF_TYPE: &str = "welcome";
/// Activates an identity at the IdP — power over the tenant account, not over its membership.
pub const IDP_ACTIVATION_REF_TYPE: &str = "idp.activation";
/// Types whose code is kept sealed (`refs.sealed_code`) so an authorised viewer can copy the
/// link again; every other type stores only `ref_hash(code)`.
pub const RECOPYABLE_REF_TYPES: &[&str] =
	&[SHARE_FILE_REF_TYPE, REGISTER_REF_TYPE, PROFILE_INVITE_REF_TYPE];

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefData {
	/// `cloudillo_types::hasher::ref_hash(code)` — never the code itself
	pub ref_id: Box<str>,
	/// The unsealed code; `Some` only for [`RECOPYABLE_REF_TYPES`]. Never serialized: the caller
	/// decides who may see it.
	#[serde(skip)]
	pub code: Option<Box<str>>,
	/// id_tag of the creator; `None` for refs created before meta DB migration v72
	pub created_by: Option<Box<str>>,
	pub r#type: Box<str>,
	pub description: Option<Box<str>>,
	pub created_at: ApiTime,
	pub expires_at: Option<ApiTime>,
	/// Usage count: None = unlimited, Some(n) = n uses remaining
	pub count: Option<u32>,
	/// Resource ID for share links (e.g., file_id for share.file type)
	pub resource_id: Option<Box<str>>,
	/// Access level for share links: `'R'`=Read, `'C'`=Comment, `'W'`=Write. Never `'A'` — a link
	/// cannot delegate share management, so `cloudillo_ref::handler::parse_access_level` refuses it.
	pub access_level: Option<char>,
	/// Launch params as serialized query string (e.g., "mode=present")
	pub params: Option<Box<str>>,
}

#[derive(Default)]
pub struct ListRefsOptions {
	pub typ: Option<String>,
	pub filter: Option<String>, // 'active', 'used', 'expired', 'all'
	/// Filter by resource_id (for listing share links for a specific resource)
	pub resource_id: Option<String>,
	/// Page size; `None` = every row (internal callers that must see all of them)
	pub limit: Option<u32>,
	/// Cursor `(created_at, n)`: refs with `created_at <= created_at` in `(created_at, ref_id)`
	/// DESC order, skipping the first `n` (those at exactly `created_at` already returned)
	pub after: Option<(i64, u32)>,
}

#[derive(Default)]
pub struct CreateRefOptions {
	pub typ: String,
	pub description: Option<String>,
	pub expires_at: Option<Timestamp>,
	pub count: Option<u32>,
	/// Resource ID for share links (e.g., file_id for share.file type)
	pub resource_id: Option<String>,
	/// Access level for share links: `'R'`=Read, `'C'`=Comment, `'W'`=Write. Never `'A'` — a link
	/// cannot delegate share management, so `cloudillo_ref::handler::parse_access_level` refuses it.
	pub access_level: Option<char>,
	/// Launch params as serialized query string (e.g., "mode=present")
	pub params: Option<String>,
	/// id_tag of the creator (informational: a ref belongs to its resource, not to its creator)
	pub created_by: Option<String>,
}

/// Options for updating an existing reference via PATCH semantics.
///
/// Each field uses `Patch<T>`: `Undefined` leaves the column unchanged,
/// `Null` clears it, `Value(v)` sets it. `type`, `resource_id`, and
/// `params` are intentionally immutable post-create.
#[derive(Debug, Default)]
pub struct UpdateRefOptions {
	pub description: Patch<String>,
	/// Expiration timestamp. `Null` clears expiration (link never expires).
	pub expires_at: Patch<Timestamp>,
	/// `Null` clears the counter (unlimited uses).
	pub count: Patch<u32>,
	/// `Value('R'|'C'|'W')`.
	pub access_level: Patch<char>,
}

#[skip_serializing_none]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tenant<S: AsRef<str>> {
	#[serde(rename = "id")]
	pub tn_id: TnId,
	pub id_tag: S,
	pub name: S,
	#[serde(rename = "type")]
	pub typ: ProfileType,
	pub profile_pic: Option<S>,
	pub cover_pic: Option<S>,
	pub created_at: ApiTime,
	/// Presence: stamped when the tenant's last ws-bus connection closes.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub last_seen_at: Option<Timestamp>,
	/// Offline-throttle watermark for the 'direct' group (MSG/CONN/FSHR).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub notify_email_direct_at: Option<Timestamp>,
	/// Offline-throttle watermark for the 'engagement' group (CMNT/REACT).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub notify_email_engagement_at: Option<Timestamp>,
	/// Offline-throttle watermark for the 'social' group (FLLW/POST).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub notify_email_social_at: Option<Timestamp>,
	pub x: HashMap<S, S>,
}

/// Options for listing tenants in meta adapter
#[derive(Debug, Default)]
pub struct ListTenantsMetaOptions {
	pub limit: Option<u32>,
	pub offset: Option<u32>,
}

/// Tenant list item from meta adapter (without cover_pic and x fields)
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantListMeta {
	pub tn_id: TnId,
	pub id_tag: Box<str>,
	pub name: Box<str>,
	#[serde(rename = "type")]
	pub typ: ProfileType,
	pub profile_pic: Option<Box<str>>,
	pub created_at: ApiTime,
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateTenantData {
	#[serde(rename = "idTag", default)]
	pub id_tag: Patch<String>,
	#[serde(default)]
	pub name: Patch<String>,
	#[serde(rename = "type", default)]
	pub typ: Patch<ProfileType>,
	#[serde(rename = "profilePic", default)]
	pub profile_pic: Patch<String>,
	#[serde(rename = "coverPic", default)]
	pub cover_pic: Patch<String>,
	/// Partial merge for x JSON field: Some(value) = upsert, None = delete key
	#[serde(default)]
	pub x: Option<std::collections::HashMap<String, Option<String>>>,
	/// Presence watermark, server-set only (not deserialized from API requests).
	/// Stamped when the tenant's last ws-bus connection closes.
	#[serde(skip)]
	pub last_seen_at: Patch<Timestamp>,
	/// Offline-throttle watermarks, server-set only (stamped after an offline
	/// notification email is scheduled for the group).
	#[serde(skip)]
	pub notify_email_direct_at: Patch<Timestamp>,
	#[serde(skip)]
	pub notify_email_engagement_at: Patch<Timestamp>,
	#[serde(skip)]
	pub notify_email_social_at: Patch<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct Profile<S: AsRef<str>> {
	pub id_tag: S,
	pub name: S,
	pub typ: ProfileType,
	pub profile_pic: Option<S>,
	pub status: Option<ProfileStatus>,
	pub synced_at: Option<Timestamp>,
	pub following: bool,
	pub follower: bool,
	pub connected: ProfileConnectionStatus,
	pub roles: Option<Box<[Box<str>]>>,
	pub trust: Option<ProfileTrust>,
	/// Reader's DM state with this peer (`reader_state` row `P:MSG`, ref = id_tag).
	pub msg_state: Option<ReaderState>,
	/// Reader's feed state for this context (`reader_state` row `P:POST`, ref = id_tag).
	pub feed_state: Option<ReaderState>,
	/// Composition control for the home feed: `Some(true)` = this community is
	/// hidden from the merged home feed (shown only in its own feed); `None` =
	/// shown (the default). Only meaningful for community profiles.
	pub hidden_in_home: Option<bool>,
	/// My role map for this peer community's members (`peer_role:local_role,…`).
	/// Authoritative; `None` ⇒ no hat from this peer is honoured.
	pub hat_roles: Option<Box<str>>,
	/// The peer's role map for my members, mirrored from its `CONN:ACC`/`CONN:UPD`.
	/// Advisory only: never read by an access decision.
	pub peer_hat_roles: Option<Box<str>>,
	/// Identities the viewer has used at this peer, most recent first (`""` = as
	/// themselves). Owner-only UI preference: never federated, never read by an
	/// access decision.
	pub hats: Option<Box<[Box<str>]>>,
}

/// The reader's state about one thing they follow (`reader_state` row), keyed by
/// `(kind, ref)`: `A:<action type>` + action id, or `P:<stream type>` + profile idTag.
/// Owner-only, never federated.
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[expect(clippy::struct_excessive_bools, reason = "decoded `flags` letters")]
pub struct ReaderState {
	pub kind: Box<str>,
	#[serde(rename = "ref")]
	pub ref_: Box<str>,
	/// Read watermark, forward-only.
	pub read_at: Option<ApiTime>,
	/// Latest activity on the ref, forward-only.
	pub last_at: Option<ApiTime>,
	pub last_id: Option<Box<str>>,
	/// Recomputed count of unread items; `None` = not maintained for this kind.
	/// Excludes `unread_flag` (the client shows ≥ 1 when that is set).
	pub unread: Option<i64>,
	/// `@` badge shows while `mentioned_at > read_at`.
	pub mentioned_at: Option<ApiTime>,
	/// Stored `W` / `T` / `M`, wire `all` / `mentions` / `none` (`api_enums::notify`);
	/// `None` = the kind's default. An expired `notify_until` already reads as `None` here.
	#[serde(with = "crate::api_enums::notify::opt")]
	pub notify: Option<char>,
	pub notify_until: Option<ApiTime>,
	pub pinned: bool,
	pub archived: bool,
	pub ignore_all: bool,
	/// Manual mark-unread; cleared when `read_at` advances.
	pub unread_flag: bool,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
	/// `include_ref` embed for `P:*` rows (local profile row). The wire form is built
	/// from it by the handler.
	#[serde(skip)]
	pub profile: Option<Box<Profile<Box<str>>>>,
	/// `include_ref` embed for `A:*` rows.
	pub action: Option<Box<ActionView>>,
	/// `include_last` embed: the `last_id` action (preview line).
	pub last: Option<Box<ActionView>>,
}

/// Partial update of a [`ReaderState`] (`PATCH /api/reader-state/{kind}/{ref}`). Each
/// [`Patch`] field: absent = unchanged, `null` = reset, value = set. `read_at` is not
/// nullable (forward-only): absent = unchanged, `null` is a deserialization error.
/// Unknown fields are ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchReaderState {
	#[serde(default, deserialize_with = "api_time_some")]
	pub read_at: Option<Timestamp>,
	#[serde(default)]
	pub pinned: Patch<bool>,
	#[serde(default)]
	pub archived: Patch<bool>,
	#[serde(default)]
	pub ignore_all: Patch<bool>,
	#[serde(default)]
	pub unread_flag: Patch<bool>,
	/// `all` | `mentions` | `none` → stored `W` | `T` | `M`; `null` clears (other words → error).
	#[serde(default, deserialize_with = "crate::api_enums::notify::patch_nullable::deserialize")]
	pub notify: Patch<char>,
	#[serde(default, deserialize_with = "api_time_patch")]
	pub notify_until: Patch<Timestamp>,
}

/// A present RFC3339 time (an [`ApiTime`]); `null` fails instead of reading as `None`.
fn api_time_some<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Timestamp>, D::Error> {
	ApiTime::deserialize(d).map(|t| Some(t.into()))
}

/// A [`Patch`] of an RFC3339 time (an [`ApiTime`]).
fn api_time_patch<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Patch<Timestamp>, D::Error> {
	Patch::<ApiTime>::deserialize(d).map(|p| p.map(Into::into))
}

/// Options for [`MetaAdapter::list_reader_state`]. Sorted
/// `COALESCE(last_at, created_at) DESC, kind, ref`.
#[derive(Debug, Default)]
pub struct ListReaderStateOptions {
	/// Kinds to list; empty = every kind.
	pub kinds: Vec<Box<str>>,
	/// Max rows returned.
	pub limit: u32,
	/// Keyset: rows strictly after `(sort_ts, kind, ref)` of the previous page's last row.
	pub cursor: Option<(Timestamp, Box<str>, Box<str>)>,
	/// Fill `profile` (`P:*`) / `action` (`A:*`).
	pub include_ref: bool,
	/// Fill `last` from `last_id`.
	pub include_last: bool,
}

/// Reduced, public-safe profile projection returned by
/// [`MetaAdapter::read_profiles`]. Deliberately not [`Profile`], which carries
/// the reading tenant's private relationship state — status (including
/// Blocked/Muted/Banned), connected/following/follower, trust and the
/// feed/msg read watermarks. None of that may reach a batch caller.
#[derive(Debug, Clone)]
pub struct PublicProfileRow {
	pub id_tag: Box<str>,
	pub name: Box<str>,
	pub typ: ProfileType,
	pub profile_pic: Option<Box<str>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListProfileOptions {
	#[serde(rename = "type")]
	pub typ: Option<ProfileType>,
	pub status: Option<Box<[ProfileStatus]>>,
	pub connected: Option<ProfileConnectionStatus>,
	pub following: Option<bool>,
	pub follower: Option<bool>,
	pub q: Option<String>,
	pub id_tag: Option<String>,
	/// Leave out the profile with this id_tag (e.g. the tenant's own row).
	pub exclude_id_tag: Option<String>,
	/// Filter profiles by whether a trust preference is set.
	/// `Some(true)` returns only profiles with a non-null trust value;
	/// `Some(false)` returns only profiles with NULL trust; `None` does not filter.
	pub trust_set: Option<bool>,
	/// Filter by home-feed composition flag. Some(true) → only communities hidden
	/// from the home feed (hidden_in_home = 1); Some(false) → only shown; None → no filter.
	pub hidden_in_home: Option<bool>,
	/// Page size. Setting this (or [`Self::after_id_tag`]) switches the listing
	/// from its default name-ordered top-100 to an `id_tag`-ordered keyset page,
	/// making a full walk of a tenant's profiles possible.
	pub limit: Option<u32>,
	/// Keyset cursor: return only profiles whose `id_tag` sorts after this one.
	/// With `sort = "role"` it is the tiebreak inside [`Self::after_rank`].
	pub after_id_tag: Option<String>,
	/// Sort order: `None` (the default above) or `"role"` (role rank, then `id_tag`)
	pub sort: Option<String>,
	/// Sort direction: 'asc' or 'desc' (default: desc for role)
	pub sort_dir: Option<String>,
	/// Only profiles whose role rank (index into `ROLE_HIERARCHY`; a follower or connection
	/// without stored roles ranks as `follower`) is at least this.
	pub min_role: Option<usize>,
	/// Role keyset cursor: the last row's role rank, paired with [`Self::after_id_tag`].
	pub after_rank: Option<i64>,
}

/// Profile data returned from adapter queries
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileData {
	pub id_tag: Box<str>,
	pub name: Box<str>,
	#[serde(rename = "type")]
	pub r#type: Box<str>, // "person" or "community"
	pub profile_pic: Option<Box<str>>,
	/// Federation lifecycle: "active" | "trusted" | "suspended" | "blocked" | "muted" | "banned"
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub status: Option<Box<str>>,
	pub created_at: ApiTime,
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateProfileData {
	// Profile content fields
	#[serde(default)]
	pub name: Patch<Box<str>>,
	#[serde(default, rename = "profilePic")]
	pub profile_pic: Patch<Option<Box<str>>>,
	#[serde(default)]
	pub roles: Patch<Option<Vec<Box<str>>>>,

	// Status and moderation
	#[serde(default)]
	pub status: Patch<ProfileStatus>,

	// Relationship fields
	#[serde(default)]
	pub synced: Patch<bool>,
	#[serde(default)]
	pub trust: Patch<ProfileTrust>,
	/// Composition control: `Value(true)` hides this community from the home
	/// feed (column → 1), `Null`/`Value(false)` clears it (column → NULL = shown).
	#[serde(default)]
	pub hidden_in_home: Patch<bool>,
	/// Inter-community role maps (see `Profile::hat_roles` / `peer_hat_roles`).
	#[serde(default)]
	pub hat_roles: Patch<Option<Box<str>>>,
	#[serde(default)]
	pub peer_hat_roles: Patch<Option<Box<str>>>,
	/// See `Profile::hats`. `Null` clears the list.
	#[serde(default)]
	pub hats: Patch<Vec<Box<str>>>,

	// Sync metadata
	#[serde(default)]
	pub etag: Patch<Box<str>>,
}

/// Outcome of an `upsert_profile` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertResult {
	/// The profile row did not exist and was inserted.
	Created,
	/// The profile row existed and was updated.
	Updated,
}

/// Fields for `MetaAdapter::upsert_profile`.
///
/// All fields are `Patch` and apply to both INSERT and UPDATE:
/// * `Patch::Value(v)` / `Patch::Null` → set the column on both branches.
/// * `Patch::Undefined` → leave the column at its current value on UPDATE,
///   and use the column default (NULL or `""` for `name`) on INSERT.
///
/// **Note on the INSERT branch:** `Patch::Null` and `Patch::Undefined`
/// collapse to the same column default for most fields — the INSERT can't
/// distinguish "user explicitly set to NULL" from "user didn't touch this
/// field." This is fine semantically (both mean "no value here"), but
/// differs from UPDATE, which preserves the existing value on `Undefined`.
///
/// **Stub-row idiom:** `upsert_profile` creates a row with `type = NULL`
/// when `typ` is `Patch::Undefined`. These stub rows are filtered out of
/// `list_profiles` (which requires `type IS NOT NULL`), but `read_profile` /
/// `get_info` will return `Error::NotFound` for them. This is intentional:
/// relationship hooks (FOLLOW, FSHR) create stubs first and federation sync
/// populates `type` later. Callers performing read-then-write should not
/// rely on `read_profile` finding a freshly-inserted stub.
#[derive(Default)]
pub struct UpsertProfileFields {
	pub name: Patch<Box<str>>,
	pub typ: Patch<ProfileType>,
	pub profile_pic: Patch<Option<Box<str>>>,
	pub roles: Patch<Option<Vec<Box<str>>>>,
	pub status: Patch<ProfileStatus>,
	pub synced: Patch<bool>,
	pub following: Patch<bool>,
	pub follower: Patch<bool>,
	pub connected: Patch<ProfileConnectionStatus>,
	pub trust: Patch<ProfileTrust>,
	/// Composition: `Value(true)` → column 1 (hidden from home); `Null` → column
	/// NULL (shown). Callers normalize a `false` request to `Null` so the column
	/// stays in the NULL/1 encoding.
	pub hidden_in_home: Patch<bool>,
	pub hat_roles: Patch<Option<Box<str>>>,
	pub peer_hat_roles: Patch<Option<Box<str>>>,
	pub hats: Patch<Vec<Box<str>>>,
	pub etag: Patch<Box<str>>,
}

impl UpsertProfileFields {
	/// Whether this upsert touches a column the full-text index reads, and so
	/// needs a `search_index_profile` call afterwards. Only `name` qualifies, so
	/// relationship-only upserts (a CONN accept, an FLLW, a sync watermark) —
	/// which dominate the call sites — cost nothing.
	pub fn affects_search_index(&self) -> bool {
		!matches!(self.name, Patch::Undefined)
	}

	/// Build an `UpsertProfileFields` from an existing `UpdateProfileData`.
	///
	/// `typ` is left `Undefined` — callers that know the profile type should
	/// set it explicitly.
	pub fn from_update(update: UpdateProfileData) -> Self {
		Self {
			name: update.name,
			typ: Patch::Undefined,
			profile_pic: update.profile_pic,
			roles: update.roles,
			status: update.status,
			synced: update.synced,
			// `following`, `follower`, and `connected` are set only by the
			// FLLW/CONN native hooks, never via the client-facing update DTO;
			// leave them untouched here.
			following: Patch::Undefined,
			follower: Patch::Undefined,
			connected: Patch::Undefined,
			trust: update.trust,
			hidden_in_home: update.hidden_in_home,
			hat_roles: update.hat_roles,
			peer_hat_roles: update.peer_hat_roles,
			hats: update.hats,
			etag: update.etag,
		}
	}
}

// Actions
//*********

/// Additional action data (cached counts/stats)
#[derive(Debug, Clone)]
pub struct ActionData {
	pub subject: Option<Box<str>>,
	pub reactions: Option<Box<str>>,
	/// Total comment count (active child CMNT rows). Federated as STAT `c`.
	pub comments: Option<i64>,
	/// Last-comment timestamp (epoch seconds = created_at of the newest active
	/// child comment). Federated as STAT `ct`; drives the unread comment dot.
	pub comments_ts: Option<Timestamp>,
	/// Highest `created_at` of any STAT mirror update applied to this row
	/// on the non-authoritative side. Used to reject reordered inbound
	/// STATs. Always `None` on the authoritative node (REACT/CMNT write
	/// the counters there; STAT `on_receive` never touches the row — see
	/// the counter-update exclusivity invariant in
	/// `cloudillo_action::native_hooks::ownership`).
	pub stat_at: Option<Timestamp>,
}

/// Options for updating action metadata
#[derive(Debug, Clone, Default)]
pub struct UpdateActionDataOptions {
	pub subject: Patch<String>,
	pub reactions: Patch<String>,
	/// Total comment count, federated as STAT `c`.
	pub comments: Patch<u32>,
	/// Last-comment timestamp (epoch seconds), federated as STAT `ct`.
	pub comments_ts: Patch<Timestamp>,
	pub reposts: Patch<u32>,
	/// Watermark for inbound STAT mirror updates — see [`ActionData::stat_at`].
	pub stat_at: Patch<Timestamp>,
	pub status: Patch<char>,
	pub visibility: Patch<char>,
	pub x: Patch<serde_json::Value>, // Extensible metadata (x.role for SUBS, etc.)
	pub content: Patch<String>,
	pub attachments: Patch<String>, // Comma-separated list of attachment IDs
	pub flags: Patch<String>,
	pub sub_typ: Patch<String>,
	/// Dual-purpose for actions in status `R` (draft) or `S` (scheduled): the
	/// `actions.created_at` column holds the target publish instant, not the
	/// row's actual creation time. PATCH /actions, `publish_draft`, and
	/// `task::handle_create_action` all rely on this overload. For any other
	/// status, leave this `Patch::Undefined` — overwriting `created_at` on a
	/// finalized (`A`) action would corrupt the timeline.
	pub created_at: Patch<Timestamp>,
	/// Absolute room (`@tenant~name`); drafts only — the PATCH handler validates it.
	pub channel: Patch<String>,
}

impl UpdateActionDataOptions {
	/// Whether this patch touches a column the full-text index reads, and so
	/// needs a `search_index_action` call afterwards. The hottest writes on this
	/// table — `reactions`, `comments`, `reposts`, `stat_at` bumps from
	/// REACT/CMNT/STAT hooks — set none of these and cost nothing.
	pub fn affects_search_index(&self) -> bool {
		!matches!(
			(&self.content, &self.status, &self.visibility, &self.sub_typ),
			(Patch::Undefined, Patch::Undefined, Patch::Undefined, Patch::Undefined)
		)
	}
}

/// Options for finalizing an action (resolved fields from ActionCreatorTask)
#[derive(Debug, Clone, Default)]
pub struct FinalizeActionOptions<'a> {
	pub attachments: Option<&'a [&'a str]>,
	pub subject: Option<&'a str>,
	pub audience_tag: Option<&'a str>,
	pub key: Option<&'a str>,
}

/// The one comma-list query deserializer: `a, b,,c` → `["a","b","c"]`; empty → `None`.
pub fn deserialize_split<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
	D: serde::Deserializer<'de>,
{
	let s = String::deserialize(deserializer)?;
	let values: Vec<String> =
		s.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect();
	if values.is_empty() { Ok(None) } else { Ok(Some(values)) }
}

/// Whether an `include=a,b` expansion list (parsed by [`deserialize_split`]) names `word`.
/// Unknown words are ignored.
pub fn includes(include: Option<&[String]>, word: &str) -> bool {
	include.is_some_and(|list| list.iter().any(|w| w == word))
}

/// Query-string time filter: RFC 3339 only (the `ApiTime` wire form); empty = no filter.
fn deserialize_query_time<'de, D>(deserializer: D) -> Result<Option<ApiTime>, D::Error>
where
	D: serde::Deserializer<'de>,
{
	let s = String::deserialize(deserializer)?;
	let s = s.trim();
	if s.is_empty() {
		return Ok(None);
	}
	chrono::DateTime::parse_from_rfc3339(s)
		.map(|dt| Some(ApiTime(dt.timestamp())))
		.map_err(|_| serde::de::Error::custom("expected an RFC 3339 timestamp"))
}

/// Audience filter axis: classify actions by the **type of the effective wall
/// owner** (`coalesce(audience, issuer_tag)` joined to `profiles.type`).
/// `Personal` matches `pa.type='P'` (with NULL→Personal fallback for unknown
/// remote profiles). `Community` matches `pa.type='C'`.
/// Combines with `audience` (specific community) as AND.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AudienceType {
	Personal,
	Community,
}

/// Field to group an action count by. Mapped to a fixed column server-side
/// (never interpolated from caller input) to keep the query injection-safe.
#[derive(Debug, Clone, Copy)]
pub enum ActionCountGroupBy {
	SubType,
}

/// Action statuses a listing may return: active, confirmation-pending, draft, scheduled,
/// pending. An allowlist, so an unknown or future status ('D' deleted, 'X' rejected, 'V'
/// inbound-verifying, 'F' failed, or anything newer) stays hidden. The default when `status`
/// is unset, and the filter applied to an explicit one.
pub const VISIBLE_ACTION_STATUSES: &[&str] = &["A", "C", "R", "S", "P"];

/// Which tags `GET /api/tags` lists (`source=`): file tags (default) or post hashtags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TagSource {
	#[default]
	Files,
	Posts,
}

/// Options for listing actions
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListActionOptions {
	/// Maximum number of items to return (default: 20)
	pub limit: Option<u32>,
	/// Cursor for pagination (opaque base64-encoded string)
	pub cursor: Option<String>,
	/// Sort order: 'created' (default, created_at) or 'received' (received_at,
	/// the home feed's ingestion-order sort). Also selects the column used by the
	/// keyset cursor and the created_after/created_before range filters.
	pub sort: Option<String>,
	/// Sort direction: 'asc' or 'desc' (default: desc)
	#[serde(rename = "sortDir")]
	pub sort_dir: Option<String>,
	#[serde(default, rename = "type", deserialize_with = "deserialize_split")]
	pub typ: Option<Vec<String>>,
	/// Sub-type include filter (wire `subType`, comma list). The token `none` matches rows
	/// without a sub-type (text posts); OR-ed with the named sub-types.
	#[serde(default, rename = "subType", deserialize_with = "deserialize_split")]
	pub sub_typ: Option<Vec<String>>,
	/// HTTP boolean flag on the viewer's stars (`action_user_data`): `true` = only starred,
	/// `false` = only unstarred. No viewer → `true` gives no rows, `false` no filter.
	pub starred: Option<bool>,
	/// Status words (`api_enums::action_status`), converted to the stored chars.
	#[serde(default, deserialize_with = "crate::api_enums::action_status::list::deserialize")]
	pub status: Option<Vec<String>>,
	/// Exact, case-sensitive match on a POST/REPOST hashtag (`action_tags`); the value comes
	/// from `GET /api/tags?source=posts`.
	pub tag: Option<String>,
	/// Free-text search (wire `q`).
	#[serde(rename = "q")]
	pub search: Option<String>,
	/// Visibility words (`api_enums::visibility`, `direct` excluded), converted to chars.
	#[serde(default, deserialize_with = "crate::api_enums::visibility::list::deserialize")]
	pub visibility: Option<Vec<String>>,
	#[serde(rename = "issuerIdTag")]
	pub issuer: Option<String>,
	#[serde(rename = "audienceIdTag")]
	pub audience: Option<String>,
	#[serde(rename = "audienceType")]
	pub audience_type: Option<AudienceType>,
	#[serde(rename = "involvedIdTag")]
	pub involved: Option<String>,
	/// The authenticated user's id_tag (set by handler, not from query params)
	#[serde(skip)]
	pub viewer_id_tag: Option<String>,
	#[serde(rename = "actionId")]
	pub action_id: Option<String>,
	#[serde(rename = "parentId")]
	pub parent_id: Option<String>,
	#[serde(rename = "rootId")]
	pub root_id: Option<String>,
	/// A conversation's rows: its children, the actions naming it (and a kick naming one of
	/// its members' SUBS), and itself. Keeps superseded ('D') SUBS/INVT as history.
	pub container: Option<String>,
	#[serde(default, deserialize_with = "deserialize_split")]
	pub subject: Option<Vec<String>>,
	#[serde(default, deserialize_with = "deserialize_query_time")]
	pub created_after: Option<ApiTime>,
	#[serde(default, deserialize_with = "deserialize_query_time")]
	pub created_before: Option<ApiTime>,
	/// HTTP boolean flag: when true, return only actions that carry attachments
	/// (the Messages "Media & files" tab).
	pub attachments: Option<bool>,
	/// HTTP boolean flag: when true, return only rows the viewer is subscribed
	/// to: its `reader_state` row (`A:<type>`) has `notify` W or T, not expired.
	pub subscribed: Option<bool>,
	/// Expansions, `include=tokens,subject` (sets `include_tokens` / `include_subject` via
	/// [`ListActionOptions::apply_include`], which the list handler calls).
	#[serde(default, deserialize_with = "deserialize_split")]
	pub include: Option<Vec<String>>,
	/// When true, the list path populates each `ActionView.token` with the raw
	/// signed JWS from `action_tokens`. Opt-in so normal feed payloads stay lean.
	#[serde(skip)]
	pub include_tokens: Option<bool>,
	/// When true, hydrate each row's `subject_action` (the referenced action with
	/// its full `stat`) for any row whose `subject` is a real action id (not an
	/// `@`-prefixed placeholder). Opt-in — unread-dot count probes omit it to stay
	/// lean; feed/banner/conversation-list paths set it to get the subject's
	/// commentCount/lastCommentAt and `readerState` in one round-trip.
	#[serde(skip)]
	pub include_subject: Option<bool>,
	/// Exclude actions whose issuer's profile has any of these statuses.
	/// LEFT JOIN profiles ON (tn_id, id_tag=issuer.id_tag) — missing-profile
	/// rows are NOT excluded (open-federation default).
	#[serde(skip)]
	pub exclude_issuer_profile_status: Option<Box<[ProfileStatus]>>,
	/// Exclude action rows whose `sub_type` is in this set. Used by relationship
	/// fan-out queries to drop tombstone rows (e.g. FLLW:DEL / SUBS:DEL), which
	/// rest at status 'A' but represent a severed relationship. NULL sub_type
	/// (the active join/follow row) is always kept.
	#[serde(skip)]
	pub exclude_sub_typ: Option<Box<[Box<str>]>>,
	/// Exclude actions whose *effective audience* (coalesce(audience, issuer_tag))
	/// is in this set. Server-set, not from query params. Used by the home feed
	/// to drop posts addressed to communities the reader opted out of home
	/// (`profiles.hidden_in_home = 1`).
	#[serde(skip)]
	pub exclude_audiences: Option<Box<[String]>>,
	/// Exclude actions whose `hat_tag` equals this id_tag. Server-set: `list_actions`
	/// passes the tenant's own id_tag to hide actions it merely relayed as a hat
	/// community (`hat_tag == us`) from the home feed and from everyone but the tenant.
	#[serde(skip)]
	pub exclude_hat_tag: Option<String>,
	/// Channels (absolute `@tenant~name`) the reader can enter. Server-set. `None` = no
	/// filter (the tenant itself); `Some(empty)` = open floor only.
	#[serde(skip)]
	pub enterable_channels: Option<Vec<Box<str>>>,
	/// Hide pending moderation (`C`) rows except the viewer's own
	/// (`issuer_tag = viewer_id_tag`). Server-set.
	#[serde(skip)]
	pub hide_pending: bool,
	/// Channels the tenant muted from its unfiltered home feed. Server-set.
	#[serde(skip)]
	pub muted_channels: Option<Vec<Box<str>>>,
	/// Only this issuer's RCPT rows are listed (read-receipt reciprocity). Server-set.
	#[serde(skip)]
	pub rcpt_issuer: Option<Box<str>>,
	/// Feed filter: only actions in this channel (absolute `@tenant~name`).
	pub channel: Option<String>,
	/// When true, exclude actions issued by the requesting tenant (issuer == viewer).
	/// Requires an authenticated request (viewer_id_tag set by the handler).
	#[serde(rename = "excludeOwnIssuer")]
	pub exclude_own_issuer: Option<bool>,
	/// When true, `GET /actions` returns only a `COUNT(*)` of matching rows (as the
	/// top-level `total`) instead of the row list. The count applies
	/// `visibility_guard` below, so it's a post-visibility count.
	pub count: Option<bool>,
	/// Visibility guard for both the list and count paths. NEVER deserialized from
	/// the client — set only by the `/actions` handler. Reuses `Patch<String>`:
	/// `Undefined` → no guard (tenant see-all, internal callers);
	/// `Null` → guest, only Public ('P') rows; `Value(id_tag)` → viewer, full ABAC
	/// translation for `id_tag`.
	///
	/// `#[serde(skip)]` is load-bearing: it keeps the field out of client
	/// deserialization so a client cannot forge a see-all (`Undefined`) count.
	/// `Patch` defaults to `Undefined`, so existing `..Default::default()` sites
	/// keep the "no guard" behavior.
	#[serde(skip)]
	pub visibility_guard: Patch<String>,
	/// The guarded viewer's relation to the tenant (`abac::subject_relation_to_tenant`),
	/// read by `visibility_guard = Value(_)` for the follower / connected arms. Server-set.
	#[serde(skip)]
	pub viewer_relation: ProfileRelation,
}

impl ListActionOptions {
	/// Turn the wire `include=` list into the expansion flags.
	pub fn apply_include(&mut self) {
		let include = self.include.as_deref();
		self.include_tokens = Some(includes(include, "tokens"));
		self.include_subject = Some(includes(include, "subject"));
	}
}

/// The one embedded profile shape (`issuer`, `audience`, `owner`, `upstream`, …).
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRef {
	pub id_tag: Box<str>,
	pub name: Box<str>,
	#[serde(rename = "type")]
	pub typ: ProfileType,
	pub profile_pic: Option<Box<str>>,
}

#[derive(Default)]
pub struct Action<S: AsRef<str>> {
	pub action_id: S,
	pub typ: S,
	pub sub_typ: Option<S>,
	pub issuer_tag: S,
	pub parent_id: Option<S>,
	pub root_id: Option<S>,
	pub audience_tag: Option<S>,
	pub content: Option<S>,
	pub attachments: Option<Vec<S>>,
	pub subject: Option<S>,
	pub created_at: Timestamp,
	pub expires_at: Option<Timestamp>,
	pub visibility: Option<char>, // None: Direct, P: Public, V: Verified, F: Follower, C: Connected
	pub flags: Option<S>,         // Action flags: R/r (reactions), C/c (comments), O/o (open)
	pub x: Option<serde_json::Value>, // Extensible metadata (x.role for SUBS, etc.)
	/// Community whose hat the issuer wore (the signed `h` claim).
	pub hat_tag: Option<S>,
	/// `"api"` when the action was posted through an access key (the signed `via` claim).
	pub via: Option<S>,
	/// Absolute channel (`@tenant~name`); `None` = open floor.
	pub channel: Option<S>,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
pub struct AttachmentView {
	/// Content id (`f1~…`).
	#[serde(rename = "contentId")]
	pub file_id: Box<str>,
	pub dim: Option<(u32, u32)>,
	#[serde(rename = "localVariants")]
	pub local_variants: Option<Vec<Box<str>>>,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionView {
	#[serde(rename = "id")]
	pub action_id: Box<str>,
	#[serde(rename = "type")]
	pub typ: Box<str>,
	#[serde(rename = "subType")]
	pub sub_typ: Option<Box<str>>,
	pub parent_id: Option<Box<str>>,
	pub root_id: Option<Box<str>>,
	pub issuer: ProfileRef,
	pub audience: Option<ProfileRef>,
	pub content: Option<serde_json::Value>,
	pub attachments: Option<Vec<AttachmentView>>,
	pub subject: Option<Box<str>>,
	pub subject_profile: Option<ProfileRef>,
	/// Community whose hat the issuer wore (`actions.hat_tag`), resolved like `issuer`.
	pub hat: Option<ProfileRef>,
	/// `"api"` when the action was posted through an access key (the signed `via` claim).
	pub via: Option<Box<str>>,
	/// Absolute channel (`@tenant~name`); `None` = open floor.
	pub channel: Option<Box<str>>,
	/// Hydrated original action referenced by `subject` (e.g. the post a REPOST
	/// shares). Populated by the listing path for REPOST rows so the client can
	/// render the embedded original card without a second fetch. Boxed to keep
	/// the recursive type sized.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub subject_action: Option<Box<ActionView>>,
	pub created_at: ApiTime,
	/// LOCAL ingestion time (when this action was inserted on this node), emitted
	/// as `receivedAt`. Drives the home feed's arrival-order sort and its unread
	/// watermark so late-federated posts (old `created_at`, recent arrival)
	/// surface correctly. Optional: NULL on relationship/system rows inserted via
	/// paths that don't stamp it. See `meta-adapter-sqlite` migration 36.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub received_at: Option<ApiTime>,
	pub expires_at: Option<ApiTime>,
	#[serde(with = "crate::api_enums::action_status::opt_text")]
	pub status: Option<Box<str>>,
	pub stat: Option<serde_json::Value>,
	/// Stored char; wire word, `direct` for NULL (`api_enums::visibility`).
	#[serialize_always]
	#[serde(with = "crate::api_enums::visibility::opt")]
	pub visibility: Option<char>,
	/// Stored letters R/r C/c O/o; wire [`crate::api_enums::ActionFlags`] object.
	#[serialize_always]
	#[serde(with = "crate::api_enums::flags::opt")]
	pub flags: Option<Box<str>>,
	/// Reader's own state for this action (`reader_state` row `A:<type>`).
	#[serde(rename = "readerState", skip_serializing_if = "Option::is_none")]
	pub reader_state: Option<ReaderState>,
	/// The tenant owner's private data (`action_user_data`); `None` unless the viewer is the
	/// tenant owner.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub user_data: Option<ActionUserData>,
	/// Extensible metadata (stored / signed as `x`; `x.role` for SUBS, etc.)
	#[serde(rename = "extra")]
	pub x: Option<serde_json::Value>,
	/// Raw signed JWS for this action, populated only when the list query sets
	/// `include=tokens`. Lets clients verify action signatures locally.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub token: Option<Box<str>>,
	/// Sender-side terminal delivery failure (`actions.delivery_error`), emitted as
	/// `deliveryError`. Today only `"unsupported"`: a directed delivery refused with
	/// 422 `E-FED-UNSUPPORTED`.
	pub delivery_error: Option<Box<str>>,
}

// Files
//*******
#[derive(Debug)]
pub enum FileId<S: AsRef<str>> {
	FileId(S),
	FId(u64),
}

/// Result of [`MetaAdapter::create_file`]: the new entry plus the content it points at.
#[derive(Debug)]
pub struct CreatedFile {
	pub entry_id: Box<str>,
	pub file_id: FileId<Box<str>>,
}

/// Result of [`MetaAdapter::read_content`]: a content row's state.
#[derive(Debug)]
pub struct ContentInfo {
	pub f_id: u64,
	pub preset: Option<Box<str>>,
	/// Whether any entry (any status) points at the content.
	pub has_entries: bool,
}

/// One row of an entry's content history ([`MetaAdapter::list_entry_versions`]).
#[derive(Debug, Clone)]
pub struct EntryVersion {
	/// Content id (`files.file_id`): a history row's earlier content, or the entry's current
	/// content when `current`.
	pub file_id: Box<str>,
	/// When it stopped being current; `None` for the current row.
	pub replaced_at: Option<Timestamp>,
	/// id_tag of the caller who replaced it (`None` for the current row).
	pub replaced_by: Option<Box<str>>,
	/// `orig` variant size in bytes.
	pub size: Option<u64>,
	/// id_tag of the caller who saved this content (`None`: unknown, e.g. older rows).
	pub saved_by: Option<Box<str>>,
	/// Name of the access key it was saved through (`None`: none or unknown).
	pub saved_via: Option<Box<str>>,
	/// When this content was saved (`None`: unknown).
	pub saved_at: Option<Timestamp>,
	/// Version name; named content is exempt from every history cap.
	pub name: Option<Box<str>>,
	pub named_by: Option<Box<str>>,
	pub named_at: Option<Timestamp>,
	/// The entry's current content (only listed with `include_current`).
	pub current: bool,
}

/// One row of the change feed ([`MetaAdapter::list_entry_changes`]).
#[derive(Debug, Clone)]
pub struct EntryChange {
	pub view: FileView,
	pub e_id: u64,
	pub updated_at: Timestamp,
	/// Same as `view.status`; tombstones ('D') are included.
	pub status: FileStatus,
}

/// Result of [`MetaAdapter::list_entry_changes`].
#[derive(Debug, Clone)]
pub struct EntryChanges {
	pub rows: Vec<EntryChange>,
	/// When the tenant's tombstones were last hard-purged; a cursor older than this is stale.
	pub purged_at: Option<Timestamp>,
}

/// Result of [`MetaAdapter::resolve_file`].
#[derive(Debug)]
pub enum FileResolution {
	NotFound,
	Entry(Box<FileView>),
	/// A content id naming several entries; resolve it against a caller context instead.
	Ambiguous,
}

pub enum ActionId<S: AsRef<str>> {
	ActionId(S),
	AId(u64),
	/// Inbound only: a live row with the same key is newer, so the incoming action was
	/// stored already retired ('D'). No hook, effect or status write may follow.
	SupersededOnArrival,
}

/// File status enum
/// Note: Mutability is determined by the file type (BLOB=immutable, CRDT/RTDB=mutable)
/// Stored as one char (mapped by hand in the SQLite adapter); serde = REST wire word, the same
/// table as `api_enums::file_status`.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FileStatus {
	Active,
	Pending,
	Deleted,
}

/// User-specific file metadata (access tracking, pinned/starred status)
#[skip_serializing_none]
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileUserData {
	#[serde(default)]
	pub accessed_at: Option<ApiTime>,
	#[serde(default)]
	pub modified_at: Option<ApiTime>,
	#[serde(default)]
	pub pinned: bool,
	#[serde(default)]
	pub starred: bool,
	/// Cached source-reported access level for cross-context (hand-pinned)
	/// rows. Written by `POST /files/{id}/refresh` and FSHR on_accept on the
	/// receiver side. Cross-context list responses prefer this over the
	/// FSHR-fallback path in `get_access_level`. `None` means the row has
	/// never been refreshed (frontend renders no badge).
	#[serde(default)]
	pub access_level: Option<crate::types::AccessLevel>,
}

/// The tenant owner's private per-action state (stars), keyed `(tn_id, action_id)`; never
/// federated.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionUserData {
	#[serde(default)]
	pub starred: bool,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileView {
	/// Placement id (`entries.entry_id`), wire `id`. Every placement method takes this id.
	#[serde(default, rename = "id")]
	pub entry_id: Box<str>,
	/// Content id (`files.file_id`). Several entries may share it (BLOB only).
	/// `None` for a local folder (no `files` row); a reference folder carries its upstream id.
	/// Wire `contentId`.
	#[serde(default, rename = "contentId")]
	#[serialize_always]
	pub file_id: Option<Box<str>>,
	#[serde(default)]
	pub parent_id: Option<Box<str>>, // Parent folder entry_id (None = root)
	#[serde(default)]
	pub root_id: Option<Box<str>>, // Document tree root file_id (None = standalone)
	/// Where the canonical copy lives — `None` when the file originates here.
	#[serde(default)]
	pub upstream: Option<ProfileRef>,
	/// Raw `entries.upstream_tag`, per placement — `None` for an entry that originates here.
	/// One BLOB content can carry local and mirrored entries side by side.
	///
	/// Not part of the API surface: `upstream` above carries the resolved profile.
	/// Consumers that must agree with the stored column rather than the resolved
	/// profile — the publish and attach checks — need the raw value.
	#[serde(skip)]
	pub upstream_tag: Option<Box<str>>,
	/// The profile with owner authority — `None` falls back to the tenant.
	#[serde(default)]
	pub owner: Option<ProfileRef>,
	/// Raw `entries.owner_tag` column — `None` when the tenant owns the row.
	///
	/// Not part of the API surface: `owner` above carries the resolved profile, whose NULL
	/// fallback is the tenant. Consumers that must tell "the tenant owns this" from "nobody
	/// placed this locally" — `cloudillo_file::management::patch_file` — need the raw value.
	#[serde(skip)]
	pub owner_tag: Option<Box<str>>,
	/// Raw `entries.action_id` — set on an action-managed attachment entry, which lives and dies
	/// with its action. Not part of the API surface.
	#[serde(skip)]
	pub action_id: Option<Box<str>>,
	#[serde(default)]
	pub preset: Option<Box<str>>,
	#[serde(default)]
	pub content_type: Option<Box<str>>,
	pub file_name: Box<str>,
	#[serde(default, rename = "fileType")]
	pub file_tp: Option<Box<str>>, // 'BLOB', 'CRDT', 'RTDB', 'FLDR'
	/// Schema the document is stored in (`m.schema`). `None` for non-CRDT files, and for a
	/// document whose schema was not read yet.
	#[serde(default)]
	pub doc_schema: Option<i64>,
	/// Set on the original a document conversion kept: the content id of the converted document.
	/// It is created with Direct visibility and without the document's own shares; access
	/// inherited from its folder or embedding document still applies. Only those who may convert
	/// can publish it, link to it, share it to a file or a link, or move it into a folder or
	/// another drive. It is read-only for everybody, and also shows the files embedded in that
	/// document (`root_id` = this id), read-only and only in its own drive. They go with the last
	/// file of the group: the document and all files kept for it.
	///
	/// A restore leaves it set on the converted copy, which stays read-only: see `kept_epoch`.
	#[serde(default)]
	pub kept_for: Option<Box<str>>,
	/// Set with `kept_for` on an original that can be restored: the epoch of the converted content
	/// it was exchanged for, and during a restore that of the content it is exchanged for. A kept
	/// file whose stored content has this very epoch holds a converted copy, not the original.
	/// `None` beside a `kept_for`: the discarded converted copy of a finished restore.
	#[serde(skip)]
	pub kept_epoch: Option<Box<str>>,
	/// Bytes of the current `orig` content; `None` for folders, references, CRDT/RTDB and pending
	/// uploads.
	#[serde(default)]
	pub size: Option<u64>,
	pub created_at: ApiTime,
	#[serde(default)]
	pub accessed_at: Option<ApiTime>, // Global: when anyone last accessed
	#[serde(default)]
	pub modified_at: Option<ApiTime>, // Global: when anyone last modified
	pub status: FileStatus,
	#[serde(default)]
	pub tags: Option<Vec<Box<str>>>,
	/// Stored char (None: Direct, P: Public, V: Verified, F: Follower,
	/// C: Connected); wire word via `api_enums::visibility`, `direct` for NULL.
	#[serialize_always]
	#[serde(default, with = "crate::api_enums::visibility::opt")]
	pub visibility: Option<char>,
	/// Absolute channel (`@tenant~name`); `None` = open floor.
	#[serde(default)]
	pub channel: Option<Box<str>>,
	/// LEGACY: read-only flag from pre-managed-folder schema. New writes route
	/// system-managed files into `parent_id = MANAGED_PARENT_ID` instead; the
	/// `hidden` column is preserved only so existing rows from earlier DB
	/// versions still list-filter correctly until they are migrated.
	#[serde(default)]
	pub hidden: bool,
	#[serde(default)]
	pub access_level: Option<crate::types::AccessLevel>, // User's access level to this file (R/W)
	#[serde(default)]
	pub user_data: Option<FileUserData>, // User-specific data (only when authenticated)
	/// Extensible metadata (e.g., {"dim": [width, height]} for images)
	#[serde(default, rename = "extra")]
	pub x: Option<serde_json::Value>,
	/// Immediate parent folder name. Populated only when listing requests
	/// `include=parent`; `None` for root, trash, managed-parent, or when not
	/// requested. Serialized as `parentName` and omitted when `None`.
	#[serde(default)]
	pub parent_name: Option<Box<str>>,
	/// Full path from root → immediate parent (not including the file itself).
	/// Populated only when listing requests `include=path` (typically a
	/// single-file fetch). Serialized as `path` and omitted when `None`.
	#[serde(default)]
	pub path: Option<Vec<PathSegment>>,
	/// Tombstone: when set, the source of this cross-context row has issued
	/// an authoritative permanent signal (deleted or revoked). Written by
	/// `POST /api/files/{id}/refresh`; the frontend calls that endpoint
	/// when it detects an inconsistency (broken thumbnail, 404 on blob,
	/// stale access). Transient network failures do NOT set this — they
	/// surface via the response wrapper's `refreshStatus` field instead.
	#[serde(default)]
	pub broken_at: Option<ApiTime>,
	/// Tombstone reason, set together with `broken_at`. See
	/// [`BrokenReason`] for the closed set of values.
	#[serde(default)]
	pub broken_reason: Option<BrokenReason>,
}

impl FileView {
	/// Search-index / ABAC key: content id, or `entry_id` for a folder.
	pub fn index_id(&self) -> &str {
		self.file_id.as_deref().unwrap_or(&self.entry_id)
	}

	/// Keyset cursor positioned after this row in a file list sorted by `sort`.
	pub fn list_cursor(&self, sort: &str, folders_first: bool) -> crate::types::CursorData {
		let ud = self.user_data.as_ref();
		let v = match sort {
			"recent" => ud.and_then(|ud| ud.accessed_at).unwrap_or(self.created_at).0.into(),
			"modified" => ud.and_then(|ud| ud.modified_at).unwrap_or(self.created_at).0.into(),
			"name" => serde_json::Value::String(self.file_name.to_string()),
			"size" => self.size.and_then(|s| i64::try_from(s).ok()).unwrap_or(-1).into(),
			_ => self.created_at.0.into(),
		};
		let mut cursor = crate::types::CursorData::new(sort, v, &self.entry_id);
		cursor.folder = folders_first.then(|| self.file_tp.as_deref() == Some("FLDR"));
		cursor
	}
}

/// Reason a cross-context file row is tombstoned. Written by the refresh
/// endpoint based on the source's response. Tombstones are sticky, so this
/// is reserved for permanent / authoritative source signals — transient
/// network failures DO NOT mutate the row (the handler surfaces them
/// out-of-band via `refreshStatus` in the response wrapper).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokenReason {
	/// Source returned 404 / 410: the row is gone upstream.
	Deleted,
	/// Source returned 403: the caller's grant on the source has been revoked.
	Revoked,
}

impl BrokenReason {
	pub fn as_str(&self) -> &'static str {
		match self {
			Self::Deleted => "deleted",
			Self::Revoked => "revoked",
		}
	}
}

/// Single hop in a file's folder ancestry chain.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathSegment {
	/// Folder `entry_id`.
	pub id: Box<str>,
	pub name: Box<str>,
}

#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
pub struct FileVariant<S: AsRef<str> + Debug> {
	#[serde(rename = "variantId")]
	pub variant_id: S,
	pub variant: S,
	pub format: S,
	pub size: u64,
	pub resolution: (u32, u32),
	pub available: bool,
	/// Blob stored in the shared `TnId(0)` store instead of this tenant's store.
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub global: bool,
	/// Duration in seconds (for video/audio)
	pub duration: Option<f64>,
	/// Bitrate in kbps (for video/audio)
	pub bitrate: Option<u32>,
	/// Page count (for documents like PDF)
	#[serde(rename = "pageCount")]
	pub page_count: Option<u32>,
}

// `global` is a storage location, not part of content identity, so it is
// deliberately excluded from PartialEq/Ord.
impl<S: AsRef<str> + Debug> PartialEq for FileVariant<S> {
	fn eq(&self, other: &Self) -> bool {
		self.variant_id.as_ref() == other.variant_id.as_ref()
			&& self.variant.as_ref() == other.variant.as_ref()
			&& self.format.as_ref() == other.format.as_ref()
			&& self.size == other.size
			&& self.resolution == other.resolution
			&& self.available == other.available
			&& self.duration == other.duration
			&& self.bitrate == other.bitrate
			&& self.page_count == other.page_count
	}
}

impl<S: AsRef<str> + Debug> Eq for FileVariant<S> {}

impl<S: AsRef<str> + Debug + Ord> PartialOrd for FileVariant<S> {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

impl<S: AsRef<str> + Debug + Ord> Ord for FileVariant<S> {
	fn cmp(&self, other: &Self) -> Ordering {
		self.size
			.cmp(&other.size)
			.then_with(|| self.resolution.0.cmp(&other.resolution.0))
			.then_with(|| self.resolution.1.cmp(&other.resolution.1))
			.then_with(|| self.variant.as_ref().cmp(other.variant.as_ref()))
	}
}

/// Reader of share sets in a non-tenant `access=` listing (`ListFileOptions::share_set_reader`).
#[derive(Debug, Clone)]
pub struct ShareSetReader {
	pub id_tag: String,
	/// Rooms the caller may enter; `None` = every room (no gate). A snapshot of
	/// `enterable_channels`: the folder-share handoff clears that, but this gate still applies.
	pub rooms: Option<Vec<Box<str>>>,
}

/// Options for listing files
///
/// By default (when `status` is `None`), deleted files (status 'D') are excluded.
/// To include deleted files, explicitly set `status` to `FileStatus::Deleted`.
///
/// After deserializing from a query, call [`Self::apply_include`]; it resolves the
/// `status=` word into `status` / `status_unknown`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub struct ListFileOptions {
	/// Maximum number of items to return (default: 30)
	pub limit: Option<u32>,
	/// Cursor for pagination (opaque base64-encoded string)
	pub cursor: Option<String>,
	/// Content-id filter (wire `contentId`).
	#[serde(default, rename = "contentId", deserialize_with = "deserialize_split")]
	pub file_id: Option<Vec<String>>,
	#[serde(rename = "parentId")]
	pub parent_id: Option<String>, // Filter by parent folder (None = root, "__trash__" = trash)
	/// Exclude files whose immediate parent is this folder. Used by the
	/// frontend "more matches exist outside this folder" probe so it can ask
	/// a single global question without re-finding the in-folder matches.
	#[serde(rename = "notParentId")]
	pub not_parent_id: Option<String>,
	#[serde(rename = "rootId")]
	pub root_id: Option<String>, // Filter by document tree root
	pub preset: Option<String>,
	pub variant: Option<String>,
	/// Wire `status=` word, resolved into `status` / `status_unknown` by
	/// [`ListFileOptions::apply_include`].
	#[serde(default, rename = "status")]
	pub status_word: Option<String>,
	/// File status filter. If None, excludes deleted files by default.
	#[serde(skip)]
	pub status: Option<FileStatus>,
	/// The wire `status=` word is unknown (e.g. from a newer client): the list matches
	/// nothing (fail closed), never a 400.
	#[serde(skip)]
	pub status_unknown: bool,
	#[serde(default, rename = "type", deserialize_with = "deserialize_split")]
	pub file_type: Option<Vec<String>>,
	/// Filter by content type pattern (e.g., "image/*", "video/*")
	#[serde(default, rename = "contentType", deserialize_with = "deserialize_split")]
	pub content_type: Option<Vec<String>>,
	/// Include folders (file_tp='FLDR') even when a content_type/file_type filter
	/// is set, so folder navigation keeps working in type-filtered pickers.
	/// Wire `include=folders`, set by [`ListFileOptions::apply_include`].
	#[serde(skip)]
	pub include_folders: bool,
	/// Substring search in file name (wire `q`)
	#[serde(rename = "q")]
	pub file_name: Option<String>,
	/// Filter by owner id_tag
	#[serde(rename = "ownerIdTag")]
	pub owner_id_tag: Option<String>,
	/// Exclude files by this owner id_tag
	#[serde(rename = "notOwnerIdTag")]
	pub not_owner_id_tag: Option<String>,
	/// Restrict to entries that originate on the active tenant (`entries.upstream_tag` IS NULL),
	/// excluding remote/federated cached copies. Unlike `owner_id_tag` (which keys off
	/// COALESCE(owner_tag, upstream_tag, tenant) — *author attribution*, not authority),
	/// this keys purely off provenance — the right test for "can be embedded".
	#[serde(default, rename = "localOnly")]
	pub local_only: bool,
	/// Filter by pinned status (user-specific)
	pub pinned: Option<bool>,
	/// Filter by starred status (user-specific)
	pub starred: Option<bool>,
	/// `true`: only CRDT documents stored below the current schema of their format, per
	/// `outdated_formats`. A document whose schema was not read yet is left out: unknown is
	/// not old. Kept originals (`FileView::kept_for`) are left out too. Absent or `false` = no
	/// filter.
	pub outdated: Option<bool>,
	/// `true`: only the originals kept by document conversions, without the discarded copies of
	/// finished restores (`FileView::kept_for` and `FileView::kept_epoch` set).
	/// Absent or `false` = no filter.
	pub kept: Option<bool>,
	/// `(content_type, doc_schema)` of every format that declares a current schema. Read only
	/// when `outdated` is `true`; empty then means no rows. Set by handler.
	#[serde(skip)]
	pub outdated_formats: Vec<(Box<str>, i64)>,
	/// Sort order: 'recent' (accessed_at), 'modified' (modified_at), 'name', 'created', 'size'
	/// (content bytes; folders and live docs count as -1)
	pub sort: Option<String>,
	/// Sort direction: 'asc' or 'desc' (default: desc for dates and size, asc for name)
	#[serde(rename = "sortDir")]
	pub sort_dir: Option<String>,
	/// Folders ahead of files, then `sort` within each group (keyset: `CursorData::folder`).
	#[serde(default, rename = "foldersFirst")]
	pub folders_first: bool,
	/// List every descendant of `parent_id` (up to `MAX_PARENT_DEPTH` hops) instead of its
	/// direct children. With no `parent_id` or the root, the whole drive (`channel` still
	/// applies). Ignored for the trash and managed sentinels.
	#[serde(default)]
	pub recursive: bool,
	/// Exact tags, ANDed: a file must carry every one.
	#[serde(default, deserialize_with = "deserialize_split")]
	pub tags: Option<Vec<String>>,
	/// Exposure filter, ORed: `private|audience|network|people|link|public`.
	#[serde(default, deserialize_with = "deserialize_split")]
	pub access: Option<Vec<String>>,
	/// Only entries the calling user opened (`file_user_data.accessed_at`) at or after this
	/// (wire `openedAfter`).
	#[serde(default, rename = "openedAfter", deserialize_with = "deserialize_query_time")]
	pub opened_since: Option<ApiTime>,
	/// Entry modified (`COALESCE(files.modified_at, entries.updated_at)`) at or after this.
	#[serde(default, deserialize_with = "deserialize_query_time")]
	pub modified_after: Option<ApiTime>,
	/// Entry modified strictly before this.
	#[serde(default, deserialize_with = "deserialize_query_time")]
	pub modified_before: Option<ApiTime>,
	/// User id_tag for user-specific data (set by handler, not from query)
	#[serde(skip)]
	pub user_id_tag: Option<String>,
	/// Scope entry id: returns that entry and entries whose root_id is it.
	/// Overrides the normal root_id IS NULL constraint. Set by handler for scoped tokens.
	#[serde(skip)]
	pub scope_entry_id: Option<String>,
	/// Allowed visibility levels for SQL-level filtering (correct pagination).
	/// None = no filter (owner sees all including NULL/Direct).
	/// Set by handler based on subject's access level via `SubjectAccessLevel::visible_levels()`.
	#[serde(skip)]
	pub visible_levels: Option<Vec<char>>,
	/// Drive filter for a root listing (`parentId=__root__`): absent = every drive, `""` = the
	/// main drive (`channel IS NULL`), `@tenant~name` = that room. Ignored below the root.
	#[serde(default)]
	pub channel: Option<String>,
	/// Channels the reader may enter; rows in other rooms are absent. `None` = no filter.
	/// Set by handler via `cloudillo_core::channels::enterable_channels`.
	#[serde(skip)]
	pub enterable_channels: Option<Vec<Box<str>>>,
	/// Caller holds a community role: local entries (`upstream_tag` NULL) pass the
	/// `visible_levels` filter. The channel gate still applies. Set by handler.
	#[serde(skip)]
	pub role_grant: bool,
	/// Caller id_tag whose direct or inherited (ancestor folder) share entries admit a row
	/// past both `visible_levels` and the channel gate. Set by handler; never for scoped tokens.
	#[serde(skip)]
	pub share_subject: Option<String>,
	/// Caller id_tag whose own pending uploads (`status = 'P'`) are listed. Pending rows
	/// are otherwise absent from every listing except `sweep_all`. Set by handler for
	/// non-anonymous callers only.
	#[serde(skip)]
	pub pending_viewer: Option<String>,
	/// Narrows the exposure filter for a non-tenant caller to rows whose share set they may read
	/// (set by the handler, never from the query).
	#[serde(skip)]
	pub share_set_reader: Option<ShareSetReader>,
	/// Include files that belong to a document tree (`root_id IS NOT NULL`) as
	/// well as standalone ones. Server-only: set by maintenance sweeps, never by
	/// a request. The default listing hides tree children because a file browser
	/// shows containers, not their parts.
	#[serde(skip)]
	pub include_tree_children: bool,
	/// Drop the browse-listing exclusions: trashed, managed, hidden and
	/// soft-deleted (`status = 'D'`) files are all returned. Server-only: set by
	/// maintenance sweeps that must see every row in order to *remove* stale
	/// derived state.
	#[serde(skip)]
	pub sweep_all: bool,
	/// When true, populate `FileView.parent_name` with the immediate parent
	/// folder's name (one level). Resolved via a shared LRU cache; on cache
	/// misses, one SQL round-trip per distinct missing parent on the page.
	#[serde(skip)]
	pub with_parent: bool,
	/// When true, populate `FileView.path` with the full root→parent chain.
	/// Typically used together with `file_id` to fetch a single file's location.
	#[serde(skip)]
	pub with_path: bool,
	/// Expansions, `include=parent,path,folders` (sets `with_parent` / `with_path` /
	/// `include_folders` via [`ListFileOptions::apply_include`], which the list handler calls).
	#[serde(default, deserialize_with = "deserialize_split")]
	pub include: Option<Vec<String>>,
}

impl ListFileOptions {
	/// Turn the wire `include=` list into the expansion flags, and resolve the wire
	/// `status=` word (empty = no filter; unknown sets `status_unknown`).
	pub fn apply_include(&mut self) {
		use serde::de::IntoDeserializer;
		if let Some(w) = self.status_word.as_deref().map(str::trim).filter(|w| !w.is_empty()) {
			let de = IntoDeserializer::<serde::de::value::Error>::into_deserializer(w);
			self.status = FileStatus::deserialize(de).ok();
			self.status_unknown = self.status.is_none();
		}
		let include = self.include.as_deref();
		self.with_parent = includes(include, "parent");
		self.with_path = includes(include, "path");
		self.include_folders = includes(include, "folders");
	}
}

#[derive(Debug, Clone, Default)]
pub struct CreateFile {
	pub orig_variant_id: Option<Box<str>>,
	pub file_id: Option<Box<str>>,
	pub parent_id: Option<Box<str>>, // Parent folder entry_id (None = root)
	pub root_id: Option<Box<str>>,   // Document tree root file_id (None = standalone)
	/// The new entry's origin. Set, the entry is a reference (Pin / Place / FSHR): it names
	/// `file_id` upstream, holds no local bytes and never links a local `files` row.
	pub upstream_tag: Option<Box<str>>,
	pub owner_tag: Option<Box<str>>, // The profile with owner authority; NULL ⇒ the tenant
	/// Who saved the new content (uploads only; None: unknown, e.g. a copy or a share-link
	/// holder). Set ⇒ content_saved_by/at are stamped.
	pub saved_by: Option<Box<str>>,
	/// Access key name the content was saved through; recorded only with `saved_by` (also in
	/// `create_pending_replace`, where it travels to finalize).
	pub saved_via: Option<Box<str>>,
	pub preset: Option<Box<str>>,
	pub content_type: Box<str>,
	pub file_name: Box<str>,
	pub file_tp: Option<Box<str>>, // 'BLOB', 'CRDT', 'RTDB', 'FLDR' - defaults to 'BLOB'
	pub created_at: Option<Timestamp>,
	pub tags: Option<Vec<Box<str>>>,
	pub x: Option<serde_json::Value>,
	pub visibility: Option<char>, // None: Direct (default), P: Public, V: Verified, F: Follower, C: Connected
	/// Absolute channel (`@tenant~name`); `None` = open floor.
	pub channel: Option<Box<str>>,
	/// Managed attachment entry: the action that owns it (removed with that action).
	pub action_id: Option<Box<str>>,
	/// LEGACY: do not set on new rows. System-managed files should be created
	/// with `parent_id = MANAGED_PARENT_ID` so the file GC can reap them.
	pub hidden: bool,
	pub status: Option<FileStatus>, // None defaults to Pending, can set to Active for shared files
	/// Content id of the document this file is the kept original of (`FileView::kept_for`).
	/// Applies only when the content row is new.
	pub kept_for: Option<Box<str>>,
}

/// Options for updating file metadata
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateFileOptions {
	#[serde(default, rename = "fileName")]
	pub file_name: Patch<String>,
	#[serde(default, rename = "parentId")]
	pub parent_id: Patch<String>, // Move file to different folder (null = root)
	/// Visibility word; `null` / `"direct"` clears to NULL.
	#[serde(default, deserialize_with = "crate::api_enums::visibility::patch::deserialize")]
	pub visibility: Patch<char>,
	#[serde(default, deserialize_with = "crate::api_enums::file_status::patch::deserialize")]
	pub status: Patch<char>,
	/// LEGACY: writes to the `hidden` column. Prefer moving files into the
	/// managed folder via `parent_id = MANAGED_PARENT_ID`.
	#[serde(default)]
	pub hidden: Patch<bool>,
	// Fields below (content_type, file_tp, tags, x, broken) are set only by the cross-context
	// refresh handler; not exposed as PATCH fields. `content_type`, `file_tp` and `x` write a
	// reference's `ref_*` columns and nothing else.
	#[serde(default, rename = "contentType", skip_deserializing)]
	pub content_type: Patch<String>,
	#[serde(default, rename = "fileType", skip_deserializing)]
	pub file_tp: Patch<String>,
	#[serde(default, skip_deserializing)]
	pub tags: Patch<Vec<String>>,
	#[serde(default, skip_deserializing)]
	pub x: Patch<serde_json::Value>,
	/// Paired tombstone field. `Patch::Value(reason)` sets `broken_reason` and
	/// stamps `broken_at = unixepoch()`. `Patch::Null` clears both. `Undefined`
	/// touches neither.
	#[serde(default, skip_deserializing)]
	pub broken: Patch<BrokenReason>,
	/// Absolute channel (`@tenant~name`). Server-set only: stamped on attachments by
	/// their channel action, never via PATCH.
	#[serde(default, skip_deserializing)]
	pub channel: Patch<String>,
}

impl UpdateFileOptions {
	/// Whether this patch touches a column the full-text index reads, and so
	/// needs a `search_index_file` call afterwards.
	///
	/// `parent_id` and `hidden` are here not as indexed text but because they
	/// decide whether the file has an index row at all: moving into
	/// [`TRASH_PARENT_ID`] or hiding it must drop it from `search_docs`
	/// (`objects::is_indexable` gates on `!file.hidden`). `file_tp`, `x`
	/// and `broken` are deliberately absent: none of them reaches `search_docs`.
	pub fn affects_search_index(&self) -> bool {
		!matches!(
			(
				&self.file_name,
				&self.visibility,
				&self.status,
				&self.content_type,
				&self.tags,
				&self.parent_id,
				&self.hidden,
				&self.channel,
			),
			(
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined,
				Patch::Undefined
			)
		)
	}
}

/// Content [`MetaAdapter::reap_orphan_files`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapedFile {
	pub file_id: Box<str>,
	/// `BLOB`, `CRDT` or `RTDB`
	pub file_tp: Option<Box<str>>,
}

/// What [`MetaAdapter::delete_file`] removed.
#[derive(Debug, Clone, Default)]
pub struct DeleteFileResult {
	/// Every entry id tombstoned, root first, then its document tree, so the caller can evict
	/// each from its folder cache and search index.
	pub entry_ids: Vec<Box<str>>,
	/// How many entries were actually tombstoned.
	pub files_deleted: u64,
	pub refs_removed: u64,
	pub share_entries_removed: u64,
}

// Share Entries
//**************

#[serde_with::serde_as]
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareEntry {
	/// i64 in Rust (cursor, path param), a string on the wire.
	#[serde_as(as = "serde_with::DisplayFromStr")]
	pub id: i64,
	#[serde(with = "crate::api_enums::share_resource")]
	pub resource_type: char,
	pub resource_id: Box<str>,
	#[serde(with = "crate::api_enums::share_subject")]
	pub subject_type: char,
	pub subject_id: Box<str>,
	#[serde(with = "crate::api_enums::share_permission")]
	pub permission: char,
	pub expires_at: Option<ApiTime>,
	#[serde(rename = "creatorIdTag")]
	pub created_by: Box<str>,
	pub created_at: ApiTime,
	// Enrichment fields (populated by JOINs in list_by_resource)
	pub subject_file_name: Option<Box<str>>,
	pub subject_content_type: Option<Box<str>>,
	#[serde(rename = "subjectFileType")]
	pub subject_file_tp: Option<Box<str>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareEntry {
	#[serde(with = "crate::api_enums::share_subject")]
	pub subject_type: char,
	pub subject_id: String,
	#[serde(with = "crate::api_enums::share_permission")]
	pub permission: char,
	pub expires_at: Option<Timestamp>,
}

/// Options for updating an existing share entry via PATCH semantics.
///
/// Each field uses `Patch<T>`: `Undefined` leaves the column unchanged,
/// `Null` clears it, `Value(v)` sets it. `resource_type`, `resource_id`,
/// `subject_type`, `subject_id`, `created_by`, and `created_at` are
/// intentionally immutable post-create.
#[derive(Debug, Default)]
pub struct UpdateShareEntryOptions {
	/// `Value('R'|'C'|'W'|'A')`. `Null` is rejected at the handler
	/// boundary — to revoke access, DELETE the share entry instead.
	pub permission: Patch<char>,
	/// Expiration timestamp. `Null` clears expiration (share never expires).
	pub expires_at: Patch<Timestamp>,
}

// Push Subscriptions
//********************

/// Web Push subscription data (RFC 8030)
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSubscriptionData {
	/// Push endpoint URL
	pub endpoint: String,
	/// Expiration time (Unix timestamp, if provided by browser)
	#[serde(rename = "expirationTime")]
	pub expiration_time: Option<i64>,
	/// Subscription keys (p256dh and auth)
	pub keys: PushSubscriptionKeys,
}

/// Subscription keys for Web Push encryption
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSubscriptionKeys {
	/// P-256 public key for encryption (base64url encoded)
	pub p256dh: String,
	/// Authentication secret (base64url encoded)
	pub auth: String,
}

/// Full push subscription record stored in database
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushSubscription {
	/// Unique subscription ID
	pub id: u64,
	/// The subscription data (endpoint, keys, etc.)
	pub subscription: PushSubscriptionData,
	/// When this subscription was created
	pub created_at: ApiTime,
}

// Notifications
//***************

/// One inbox notification (`notifications` table). The recipient is the tenant. In a community,
/// `for_role` is the minimum role that sees the row; NULL means leaders only. Read state is
/// shared per tenant.
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
	#[serde(rename = "id")]
	pub notif_id: Box<str>,
	/// Per-tenant, monotonic. Assigned on insert, bumped on a group upsert, never on a
	/// read / archive / seen change.
	pub seq: u64,
	/// Dotted kind, e.g. `action.FSHR`, `msg.mention`, `system.quota`.
	pub kind: Box<str>,
	/// Action id / file id / event uid.
	#[serde(rename = "ref")]
	pub ref_: Option<Box<str>>,
	/// idTag of who caused it.
	pub actor: Option<Box<str>>,
	pub for_role: Option<Box<str>>,
	/// Render snapshot.
	pub data: serde_json::Value,
	pub group_key: Option<Box<str>>,
	/// `{title, body, path, image?}` snapshot, written when a push was sent.
	pub push: Option<serde_json::Value>,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
	pub read_at: Option<ApiTime>,
	pub archived_at: Option<ApiTime>,
}

/// Input of [`MetaAdapter::upsert_notification`]. The push snapshot is set afterwards with
/// [`MetaAdapter::set_notification_push`].
#[derive(Debug, Clone)]
pub struct NewNotification {
	pub kind: Box<str>,
	pub ref_: Option<Box<str>>,
	pub actor: Option<Box<str>>,
	pub for_role: Option<Box<str>>,
	/// With `group_key` set, the adapter stores [`NewNotification::group_data`] instead.
	pub data: serde_json::Value,
	/// Folds unread rows with the same key into one. Never set on a row whose `ref` awaits a
	/// decision (status C): the group keeps only the first `ref`.
	pub group_key: Option<Box<str>>,
}

impl NewNotification {
	/// A system notification: no `ref`, no actor, `for_role` NULL: visible to the tenant and
	/// (in a community) its leaders.
	pub fn system(
		kind: impl Into<Box<str>>,
		data: serde_json::Value,
		group_key: Option<Box<str>>,
	) -> Self {
		Self { kind: kind.into(), ref_: None, actor: None, for_role: None, data, group_key }
	}

	/// `data` stored for a grouped row, given the unread group row's current `data` (`None`
	/// on insert): `self.data` plus `count` (old `count`, 1 if unset, + 1; or 1 on insert)
	/// and `actors` (this actor first, then the old ones, deduped, at most 3). Adapters call
	/// it inside the upsert transaction so concurrent group updates cannot lose a count.
	pub fn group_data(&self, old: Option<&serde_json::Value>) -> serde_json::Value {
		use serde_json::Value;
		let mut data = self.data.clone();
		let Some(obj) = data.as_object_mut() else {
			return data;
		};
		let count = old.map_or(1, |o| o.get("count").and_then(Value::as_u64).unwrap_or(1) + 1);
		let mut actors: Vec<Value> = self.actor.iter().map(|a| Value::from(a.as_ref())).collect();
		if let Some(old_actors) = old.and_then(|o| o.get("actors")).and_then(Value::as_array) {
			for a in old_actors {
				if actors.len() >= 3 {
					break;
				}
				if !actors.contains(a) {
					actors.push(a.clone());
				}
			}
		}
		obj.insert("count".into(), count.into());
		obj.insert("actors".into(), Value::Array(actors));
		data
	}
}

/// Options for [`MetaAdapter::list_notifications`] (query of `GET /api/notifications`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListNotificationOptions {
	/// `true`: only unread rows; `false`: only read rows; unset: both.
	pub unread: Option<bool>,
	/// `true`: only archived rows; `false` / unset: only unarchived rows.
	pub archived: Option<bool>,
	/// `kind` prefix, e.g. `action.` (wire `kind`).
	#[serde(rename = "kind")]
	pub kind_prefix: Option<String>,
	/// Opaque page cursor (`types::CursorData`, the previous page's `next`). The inbox is
	/// ordered `seq DESC`; the cursor carries the last row's `seq`.
	pub cursor: Option<String>,
	/// Page size (default 20). The adapter returns up to `limit + 1` rows so the handler can
	/// tell whether more exist.
	pub limit: Option<u32>,
	/// Android catch-up (wire `since`): rows with `seq > since`, ordered `seq ASC`, at most
	/// `limit`. Ignores `unread`, `archived` and `cursor`.
	#[serde(rename = "since")]
	pub since_seq: Option<u64>,
	/// Caller's roles (set by the handler). `None` = no role filter (personal-tenant owner);
	/// `Some(roles)` = rows whose `for_role` (NULL counts as `leader`) is at or below the
	/// caller's highest role level (`roles::role_level`); none for a caller without a role.
	#[serde(skip)]
	pub caller_roles: Option<Vec<Box<str>>>,
	/// Only rows with this `ref` (internal use: revoke).
	#[serde(skip)]
	pub ref_: Option<String>,
}

/// Result of [`MetaAdapter::count_notifications`] (`GET /api/notifications/count`).
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct NotificationCounts {
	/// Unread, unarchived rows.
	pub unread: u32,
	/// Unarchived rows with `updated_at` past the seen watermark (`reader_state`
	/// `kind = 'N:inbox'`, `ref = ''`, `read_at`).
	pub unseen: u32,
	/// Unarchived rows whose `ref` action is at status `C` (read rows included).
	pub pending: u32,
}

// Tasks
//*******
pub struct Task {
	pub task_id: u64,
	pub tn_id: TnId,
	pub kind: Box<str>,
	pub status: char,
	pub created_at: Timestamp,
	pub next_at: Option<Timestamp>,
	pub input: Box<str>,
	pub output: Box<str>,
	pub deps: Box<[u64]>,
	pub retry: Option<Box<str>>,
	pub cron: Option<Box<str>>,
}

#[derive(Debug, Default)]
pub struct TaskPatch {
	pub input: Patch<String>,
	pub next_at: Patch<Timestamp>,
	pub deps: Patch<Vec<u64>>,
	pub retry: Patch<String>,
	pub cron: Patch<String>,
}

#[derive(Debug, Default)]
pub struct ListTaskOptions {}

// Installed Apps
//***************

/// Data for installing an app
#[derive(Debug)]
pub struct InstallApp {
	pub app_name: Box<str>,
	pub publisher_tag: Box<str>,
	pub version: Box<str>,
	pub action_id: Box<str>,
	pub file_id: Box<str>,
	pub blob_id: Box<str>,
	pub capabilities: Option<Vec<Box<str>>>,
}

/// Installed app record
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
	pub app_name: Box<str>,
	pub publisher_tag: Box<str>,
	pub version: Box<str>,
	pub action_id: Box<str>,
	pub file_id: Box<str>,
	pub blob_id: Box<str>,
	#[serde(with = "crate::api_enums::app_status::text")]
	pub status: Box<str>,
	pub capabilities: Option<Vec<Box<str>>>,
	pub auto_update: bool,
	/// Runs on the shared `cl-o.<idTag>` origin instead of a CSP-sandboxed opaque one.
	pub trusted: bool,
	pub installed_at: ApiTime,
}

/// Standing of a container's content as an installed app (`MetaAdapter::installed_app_trust`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTrust {
	NotApp,
	Untrusted,
	Trusted,
}

// Full-text search
//******************

/// `part_kind` of a file's per-entry part: `part_id` = the entry id, the entry's own name and
/// tags, no body. Gated on that entry alone, so one placement's name never shows for another.
pub const ENTRY_PART_KIND: &str = "entry";

/// One indexable unit of an object.
///
/// A whole object (a file, an action, a profile) has a single part with
/// `part_id = ""`. A deep-indexed document emits one `'D'` part per sub-unit, keyed by
/// the app's deep-link key (e.g. a notillo page id); a static file emits one `'F'` part
/// per addressable piece — a site container's pages, a PDF's pages. Which of the two a
/// part is follows from its object's `obj_tp`, not from anything here.
#[derive(Debug, Default)]
pub struct SearchPart<'a> {
	/// Deep-link key; `""` for whole-object rows.
	pub part_id: &'a str,
	/// Rule kind that produced this part (the RTDB collection name).
	pub part_kind: Option<&'a str>,
	/// Parent part id, for tree display of results.
	pub parent_part: Option<&'a str>,
	/// Finest-grained anchor inside the part (e.g. a notillo block id).
	pub anchor_id: Option<&'a str>,
	pub title: Option<&'a str>,
	pub body: Option<&'a str>,
	/// Space-separated tag list.
	pub tags: Option<&'a str>,
}

/// The object a set of [`SearchPart`]s belongs to. The ACL columns are
/// denormalised mirrors of the source row so the search query can pre-filter
/// in SQL.
#[derive(Debug, Default)]
pub struct SearchObject<'a> {
	/// `'F'` file, `'D'` deep document part, `'A'` action, `'P'` profile.
	pub obj_tp: char,
	/// file_id / action_id / id_tag; for `'D'` the container file_id.
	pub obj_id: &'a str,
	pub content_type: Option<&'a str>,
	/// Where the object comes from: `p.id_tag` for a profile, `a.issuer_tag` for an action.
	/// Always `None` for a file or document part: provenance is per entry, so search reads it
	/// live from the admitted entry. Not an owner — `FileView::owner` is a different profile.
	pub upstream_tag: Option<&'a str>,
	pub root_id: Option<&'a str>,
	pub created_at: Option<Timestamp>,
	/// Which of the two FTS indexes these rows belong to. `false` (the default)
	/// keeps the plain-text extract alongside an external-content index; `true`
	/// stores no text at all and indexes the body into a contentless one —
	/// matching and ranking unchanged, but no result snippets.
	///
	/// Decided per tenant from `search.store_text`, not per write: flipping it
	/// moves an object's rows between two physically separate indexes, so it only
	/// takes effect through a full reindex.
	pub fts_cl: bool,
}

/// Bounds a [`SearchOptions`] is clamped to at both ends — the handler clamps what
/// a caller asked for, the adapter re-clamps what it was handed — so a programmatic
/// caller cannot widen them either. Deep offsets in a relevance-ordered FTS scan get
/// expensive fast.
pub const SEARCH_MAX_LIMIT: u32 = 100;
pub const SEARCH_MAX_OFFSET: u32 = 1000;

/// Bounds on the two list-valued filters, clamped at both ends the same way:
/// ~33k `contentType` values overrun SQLite's 32766 bound-variable limit into a
/// 500, and a long `tags` list builds an arbitrarily deep FTS5 `MATCH` expression.
pub const SEARCH_MAX_TAGS: usize = 16;
pub const SEARCH_MAX_CONTENT_TYPES: usize = 16;

/// One live `file:` root of a delegated token, as search needs it.
#[derive(Debug, Clone)]
pub struct SearchRoot {
	/// The entry the root is bound to: its rows bypass the visibility filter.
	pub entry_id: Box<str>,
	/// Its content id (`FileView::index_id`): a tree child's own `'F'` row stays a hit.
	pub content_id: Box<str>,
	/// A folder root also grants every entry below it.
	pub folder: bool,
}

/// A delegated token's grants, the search mirror of `file_access::scope_resolve`. A row is a
/// hit when one live entry it stands for is covered by a root (named or below a folder root;
/// the deep `'D'` parts of a covered document too), or sits in a
/// listed drive **and** passes the ordinary (unscoped) gate. Empty = matches nothing.
#[derive(Debug, Clone, Default)]
pub struct SearchScope {
	/// Live file roots (share links included).
	pub roots: Vec<SearchRoot>,
	/// Drive entries: absolute channels (`@tenant~name`), `None` = the main drive.
	pub drives: Vec<Option<Box<str>>>,
	/// A `*` drive entry: every drive.
	pub all_drives: bool,
}

/// Search query options. The fields below the marker are server-derived and are
/// never deserialized from the wire.
#[derive(Debug, Default)]
pub struct SearchOptions {
	/// Raw user query text — the adapter sanitizes it into FTS5 syntax.
	pub q: String,
	pub obj_tp: Option<Vec<char>>,
	/// Restrict to one container document (its own row plus its parts).
	pub file_id: Option<String>,
	pub content_type: Option<Vec<String>>,
	/// AND-combined tag filter, applied inside the FTS match rather than after
	/// it — filtering the top-`limit` rows afterwards would silently drop a
	/// document that matches both the text and the tag but ranks below the cut.
	pub tags: Option<Vec<String>>,
	/// Conversation scope: a CONV id matches its MSG children, a peer idTag the
	/// top-level DMs with that peer. MSG:UPD/MSG:DEL rows never match. Actions only.
	pub conv: Option<String>,
	pub limit: u32,
	pub offset: u32,

	// --- server-only ---
	/// Visibility levels the caller may see. `None` means "everything",
	/// including Direct (tenant owner).
	pub visible_levels: Option<Vec<char>>,
	/// Channels the caller may enter; hits in other rooms are absent. `None` = no filter.
	pub enterable_channels: Option<Vec<Box<str>>>,
	pub viewer_id_tag: Option<String>,
	/// Delegated token: only its grants are visible ([`SearchScope`]). `None` = unscoped.
	pub scope: Option<SearchScope>,
	/// Same as [`ListFileOptions::role_grant`], on `'F'`/`'D'` rows.
	pub role_grant: bool,
	/// Same as [`ListFileOptions::share_subject`]: a shared file's row and its `'D'` parts.
	pub share_subject: Option<String>,
	/// The viewer's relation to the tenant, for the `'A'` rows' follower / connected arms.
	pub viewer_relation: ProfileRelation,
	/// Leader bypass: `'A'` rows skip the visibility predicate, as `GET /api/actions/{id}` does.
	pub actions_unguarded: bool,
	/// Query the contentless index instead of the external-content one. Must
	/// match the tenant's `search.store_text` setting, since a tenant's rows live
	/// in exactly one of the two. Hits from the contentless index carry no
	/// `snippet`.
	pub fts_cl: bool,
}

/// A highlighted range inside a snippet.
///
/// **Offsets are UTF-16 code units**, counted from the start of the snippet —
/// the client's unit, not Rust's: the frontend slices with
/// `String.prototype.slice`, so byte offsets or code-point counts would misplace
/// every highlight in a snippet containing an astral-plane character, and only
/// there. See `Highlight` in `libs/react/src/components/Highlight/Highlight.tsx`.
///
/// Ranges are ascending, non-overlapping, and half-open (`start..end`).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SearchMatch {
	pub start: u32,
	pub end: u32,
}

/// A single search index row plus its FTS ranking data.
#[derive(Debug)]
pub struct SearchRow {
	pub s_id: i64,
	pub obj_tp: char,
	pub obj_id: Box<str>,
	pub part_id: Box<str>,
	pub part_kind: Option<Box<str>>,
	pub parent_part: Option<Box<str>>,
	pub anchor_id: Option<Box<str>>,
	pub title: Option<Box<str>>,
	pub tags: Option<Box<str>>,
	pub content_type: Option<Box<str>>,
	/// A file or document part: the admitted entry's origin (read live, like `title`).
	pub upstream_tag: Option<Box<str>>,
	pub root_id: Option<Box<str>>,
	pub updated_at: Timestamp,
	/// Server-built excerpt as **plain text** — no markup of any kind.
	///
	/// The text is document content, so any in-band delimiter is ambiguous with a
	/// document containing that delimiter literally — an `<mark>` scheme deletes
	/// the literal string from the excerpt and lets it widen the highlight over
	/// unmatched text. `snippet_matches` carries the highlight out of band
	/// instead, which no document content can forge.
	///
	/// An adapter implementing this trait **must** honour that: the value is
	/// handed to the client unmodified.
	pub snippet: Option<Box<str>>,
	/// Ranges within `snippet` to emphasise, ascending and non-overlapping.
	/// `None` when there is no snippet or nothing matched inside it.
	pub snippet_matches: Option<Box<[SearchMatch]>>,
	/// Raw `bm25()` value: negative, more negative = more relevant.
	pub score: f64,
}

/// What [`MetaAdapter::reclaim_space`] found, and whether it acted on it.
///
/// `page_size * page_count` is the file's size in bytes and
/// `page_size * freelist_count` the dead space inside it, both measured *after*
/// the rewrite when `vacuumed` is true and before it otherwise: the report is
/// quoted by the log line and the admin notification, so it describes the
/// database as it stands when the call returns. An all-zero report with
/// `vacuumed: false` is the trait default, meaning the adapter does not reclaim
/// space at all.
#[derive(Debug, Clone, Copy, Default)]
pub struct SpaceReport {
	pub page_size: i64,
	pub page_count: i64,
	pub freelist_count: i64,
	/// Whether the free-page ratio cleared the caller's threshold and a full
	/// rewrite actually ran.
	pub vacuumed: bool,
}

/// Highest valid document schema number. Anything outside `0..=DOC_SCHEMA_MAX`
/// is not a schema. Mirrors `MAX_SCHEMA` in the frontend's `doc-schema.ts`.
pub const DOC_SCHEMA_MAX: i64 = 1000;

// The error text of `check_doc_schema_range` spells out the number.
const _: () = assert!(DOC_SCHEMA_MAX == 1000);

/// The one rule for a format's `docSchema` / `minDocSchema`: a CRDT format states both,
/// with `0 <= min <= doc <= DOC_SCHEMA_MAX`; any other format states neither, because only
/// Yjs documents carry `m.schema`.
pub fn check_doc_schema_range(
	store_tp: Option<&str>,
	doc_schema: Option<i64>,
	min_doc_schema: Option<i64>,
) -> Result<(), &'static str> {
	match (store_tp, doc_schema, min_doc_schema) {
		(Some("CRDT"), Some(max), Some(min)) if 0 <= min && min <= max && max <= DOC_SCHEMA_MAX => {
			Ok(())
		}
		(Some("CRDT"), Some(_), Some(_)) => {
			Err("docSchema and minDocSchema must satisfy 0 <= minDocSchema <= docSchema <= 1000")
		}
		(Some("CRDT"), ..) => Err("A CRDT format requires docSchema and minDocSchema"),
		(_, None, None) => Ok(()),
		_ => Err("Only a CRDT format may have docSchema or minDocSchema"),
	}
}

/// Document format manifest — how an app declares what it indexes.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocFormat {
	pub content_type: Box<str>,
	#[serde(rename = "publisherIdTag")]
	pub publisher_tag: Box<str>,
	pub app_name: Box<str>,
	/// Encoded document format version, `MMMmmmppp` (three decimal digits per
	/// component of `major.minor.patch`). `None` on rows written before the
	/// integer encoding existed, which the handler reads as "no ordering known".
	#[serde(skip_serializing_if = "Option::is_none")]
	pub format_version: Option<i64>,
	/// `'RTDB'` | `'CRDT'` | `'BLOB'`
	#[serde(rename = "storeType", skip_serializing_if = "Option::is_none")]
	pub store_tp: Option<Box<str>>,
	/// Deep-link query param name, e.g. `"nav"`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub nav_param: Option<Box<str>>,
	/// The FTS index manifest.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub search: Option<serde_json::Value>,
	/// Highest document schema (`m.schema`) the app writes. Unrelated to
	/// `format_version`, which versions the search-index contract.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub doc_schema: Option<i64>,
	/// Oldest document schema the app can still migrate from. Both are set on CRDT
	/// formats and absent on others, see [`check_doc_schema_range`]; a row written
	/// before the columns existed has neither.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub min_doc_schema: Option<i64>,
	#[serde(rename = "extra", skip_serializing_if = "Option::is_none")]
	pub x: Option<serde_json::Value>,
	pub updated_at: ApiTime,
}

/// Writable subset of [`DocFormat`].
#[derive(Debug)]
pub struct UpsertDocFormat<'a> {
	pub content_type: &'a str,
	pub publisher_tag: &'a str,
	pub app_name: &'a str,
	pub format_version: Option<i64>,
	pub store_tp: Option<&'a str>,
	pub nav_param: Option<&'a str>,
	pub search: Option<&'a serde_json::Value>,
	pub doc_schema: Option<i64>,
	pub min_doc_schema: Option<i64>,
	pub x: Option<&'a serde_json::Value>,
}

// Site builder
//**************

/// A tenant's site. A **per-tenant singleton**: `tn_id` is the whole key, which is
/// also why [`SiteDoc`] carries no site reference.
///
/// There is deliberately no host field. A tenant's site host is always its app
/// domain, which `build_domains_for_tenant` derives, so a stored copy would drift.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Site {
	/// `'A'` active (served) | `'D'` disabled (configured but dark).
	pub status: Box<str>,
	/// The owner's explicit main navigation. **Empty means derive** — the site falls
	/// back to the nav read from the root container's manifest. A non-empty list takes
	/// over wholesale; the two are never merged.
	///
	/// Navigation is not routing: a target may name a path no document serves, omit one
	/// that is served, or be an external URL.
	pub nav: Vec<SiteNavItem>,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
}

/// One top-level entry in the site's explicit main navigation.
///
/// `target` is a **site-absolute** path (`/blog/hello`) or an absolute external URL,
/// never a document or page reference: a path survives the document behind it being
/// unpublished — the link 404s, which is legible — and needs no resolution at serve time.
///
/// Nesting is one level, and structural rather than checked: [`SiteNavChild`] has no
/// `children` of its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteNavItem {
	pub label: Box<str>,
	pub target: Box<str>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub children: Vec<SiteNavChild>,
}

/// A second-level navigation entry. See [`SiteNavItem`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteNavChild {
	pub label: Box<str>,
	pub target: Box<str>,
}

/// Writable subset of [`Site`], as a **patch**: an `Undefined` field is left alone.
///
/// `status` is deliberately absent. It is the serving kill switch and nothing on this
/// path writes it, so carrying it would mean every nav edit reads it back out of the
/// database to write the same value in again — which is exactly how a concurrent edit
/// clobbers it. A future `status` writer gets its own single-column statement: a kill
/// switch a nav edit can overwrite is not a kill switch.
#[derive(Debug)]
pub struct UpsertSite<'a> {
	/// `Undefined` creates the record if it is missing and leaves `nav` alone;
	/// `Null` and an empty list both store SQL NULL, the "derive it" state;
	/// `Value` stores the list.
	pub nav: Patch<&'a [SiteNavItem]>,
}

/// One document's participation in the site — one row per document.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteDoc {
	/// The Notillo document.
	pub doc_file_id: Box<str>,
	/// The path the owner configured, `/` for the root document and `/blog` for a mount.
	/// Unique within the tenant. What the settings page writes, not necessarily what is
	/// served — see [`Self::published_mount_path`].
	pub mount_path: Box<str>,
	/// The path the currently served container was built for. `None` while the
	/// document has never published. Serving and the site cache read *this*, so
	/// editing `mount_path` cannot break the live site: the move lands at the
	/// document's next publish, which copies one into the other.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub published_mount_path: Option<Box<str>>,
	/// The container currently served. `None` between "add to site" and the first
	/// publish — a row may exist before any container does.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub published_file_id: Option<Box<str>>,
	/// The one generation kept for rollback. `None` before the second publish.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub previous_file_id: Option<Box<str>>,
	/// The path [`Self::previous_file_id`] was built for, so a rollback restores the
	/// prefix along with the container — a document repathed between two publishes would
	/// otherwise come back serving links baked for the other. `None` when there is no
	/// previous generation, or the row predates this column.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub previous_mount_path: Option<Box<str>>,
	/// When the served generation was published. `None` on a row that has none.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub published_at: Option<ApiTime>,
}

/// One mount row as the settings page writes it — the binding alone, with no
/// container in sight. The argument of [`MetaAdapter::upsert_site_mount`].
#[derive(Debug)]
pub struct UpsertSiteMount<'a> {
	pub doc_file_id: &'a str,
	/// Already normalized by the handler; this is a stored key.
	pub mount_path: &'a str,
}

/// One publish of a document into the site — the argument of
/// [`MetaAdapter::publish_site_doc`].
#[derive(Debug)]
pub struct PublishSiteDoc<'a> {
	pub doc_file_id: &'a str,
	pub mount_path: &'a str,
	/// The freshly built container. The row's current `published_file_id` is
	/// demoted to `previous_file_id` as this one takes its place.
	pub published_file_id: &'a str,
}

// Contacts / Address Books (CardDAV + JSON REST)
//*************************************************

/// Address book collection metadata
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressBook {
	pub ab_id: u64,
	pub name: Box<str>,
	pub description: Option<Box<str>>,
	/// Collection tag — changes on any contact mutation within this book (used by CardDAV sync)
	pub ctag: Box<str>,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
}

#[derive(Debug, Default)]
pub struct UpdateAddressBookData {
	pub name: Patch<String>,
	pub description: Patch<String>,
}

/// Indexed projection of a contact — lives in DB columns, parallel to the stored vCard blob.
/// Used both for REST API responses (via the handler layer's JSON conversion) and for
/// CardDAV `addressbook-query` REPORT text-match filtering.
#[derive(Debug, Clone, Default)]
pub struct ContactExtracted {
	pub fn_name: Option<Box<str>>,
	pub given_name: Option<Box<str>>,
	pub family_name: Option<Box<str>>,
	pub email: Option<Box<str>>,
	pub emails: Option<Box<str>>,
	pub tel: Option<Box<str>>,
	pub tels: Option<Box<str>>,
	pub org: Option<Box<str>>,
	pub title: Option<Box<str>>,
	pub note: Option<Box<str>>,
	pub photo_uri: Option<Box<str>>,
	pub profile_id_tag: Option<Box<str>>,
}

/// Full contact row including the authoritative stored vCard blob.
#[derive(Debug, Clone)]
pub struct Contact {
	pub c_id: u64,
	pub ab_id: u64,
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub vcard: Box<str>,
	pub extracted: ContactExtracted,
	pub created_at: Timestamp,
	pub updated_at: Timestamp,
}

/// Contact summary without the vCard blob — for list endpoints (REST + CardDAV REPORTs that
/// don't need the full body).
#[derive(Debug, Clone)]
pub struct ContactView {
	pub c_id: u64,
	pub ab_id: u64,
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub extracted: ContactExtracted,
	pub created_at: Timestamp,
	pub updated_at: Timestamp,
}

/// One entry in a CardDAV `sync-collection` REPORT response. Tombstones (`deleted: true`)
/// let clients drop stale cards.
#[derive(Debug, Clone)]
pub struct ContactSyncEntry {
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub deleted: bool,
	pub updated_at: Timestamp,
}

#[derive(Debug, Default)]
pub struct ListContactOptions {
	/// Free-text query — matches against fn_name, emails, tels (SQL LIKE).
	pub q: Option<String>,
	/// Opaque cursor for pagination.
	pub cursor: Option<String>,
	/// Page size.
	pub limit: Option<u32>,
}

// Channels
//***************************************************

/// A named room inside a tenant. `name` is bare (the tenant is `tn_id`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Channel {
	pub name: Box<str>,
	pub title: Option<Box<str>>,
	pub descr: Option<Box<str>>,
	/// Stored char; wire word, `direct` for `None` (a secret room; `api_enums::visibility`).
	#[serde(with = "crate::api_enums::visibility::opt")]
	pub visibility: Option<char>,
	/// Bare `ROLE_HIERARCHY` name; `None` = `public`.
	pub min_role: Option<Box<str>>,
	/// Closed rooms additionally require a roster row.
	pub closed: bool,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
}

/// Partial channel update. The name is the key and never changes.
#[derive(Debug, Default)]
pub struct UpdateChannelData {
	pub title: Patch<String>,
	pub descr: Patch<String>,
	pub visibility: Patch<char>,
	pub min_role: Patch<String>,
	pub closed: Patch<bool>,
}

/// A synced partnership: `partner` is a connected community peer of the membership `community`.
#[derive(Debug, Clone, Serialize)]
pub struct PartnerEdge {
	pub community: Box<str>,
	pub partner: Box<str>,
}

/// One badge of a viewed person profile, synced from its `GET /api/me` `badges` tokens.
#[derive(Debug, Clone)]
pub struct ProfileBadgeRow {
	pub community: Box<str>,
	/// `None`: index row for an issuer this tenant does not trust (token never verified); it
	/// exists so joining that community can resync.
	pub verified: Option<VerifiedBadge>,
}

/// The verified fields of a [`ProfileBadgeRow`].
#[derive(Debug, Clone)]
pub struct VerifiedBadge {
	/// `"STD"` / `"PAT"`.
	pub slot: Box<str>,
	pub level: Box<str>,
	pub exp: Timestamp,
}

// Calendars / Calendar Objects (CalDAV + JSON REST)
//***************************************************

/// Calendar collection metadata. Parallels `AddressBook`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Calendar {
	pub cal_id: u64,
	pub name: Box<str>,
	pub description: Option<Box<str>>,
	/// CSS `#RRGGBB` hex for client colouring (CalendarServer `calendar-color` ext).
	pub color: Option<Box<str>>,
	/// Default VTIMEZONE blob, surfaced via CalDAV `calendar-timezone`.
	pub timezone: Option<Box<str>>,
	/// Comma-separated component set (`VEVENT,VTODO`) — powers `supported-calendar-component-set`.
	pub components: Box<str>,
	/// Collection tag — bumps on any calendar-object mutation (used by CalDAV sync).
	pub ctag: Box<str>,
	pub created_at: ApiTime,
	pub updated_at: ApiTime,
}

#[derive(Debug, Default)]
pub struct CreateCalendarData {
	pub name: String,
	pub description: Option<String>,
	pub color: Option<String>,
	pub timezone: Option<String>,
	/// If `None`, defaults to `VEVENT,VTODO`.
	pub components: Option<String>,
}

#[derive(Debug, Default)]
pub struct UpdateCalendarData {
	pub name: Patch<String>,
	pub description: Patch<String>,
	pub color: Patch<String>,
	pub timezone: Patch<String>,
	pub components: Patch<String>,
}

/// Indexed projection of a calendar object — lives in DB columns alongside the authoritative
/// iCalendar blob. Enables `calendar-query` time-range filtering and REST search.
#[derive(Debug, Clone, Default)]
pub struct CalendarObjectExtracted {
	/// `VEVENT` | `VTODO` (first primary component in the VCALENDAR; overrides share it).
	pub component: Box<str>,
	pub summary: Option<Box<str>>,
	pub location: Option<Box<str>>,
	pub description: Option<Box<str>>,
	/// Master DTSTART as unix seconds (UTC). `None` for floating/undated VTODO.
	pub dtstart: Option<Timestamp>,
	/// DTEND for VEVENT, DUE for VTODO, as unix seconds (UTC). `None` for open-ended.
	pub dtend: Option<Timestamp>,
	/// True when DTSTART is `VALUE=DATE`.
	pub all_day: bool,
	/// `STATUS` value (CONFIRMED / TENTATIVE / CANCELLED / NEEDS-ACTION / COMPLETED / IN-PROCESS).
	pub status: Option<Box<str>>,
	/// `PRIORITY` 0..9 (primarily VTODO).
	pub priority: Option<u8>,
	pub organizer: Option<Box<str>>,
	/// Raw RRULE string — presence signals recurrence; expansion is client-side.
	pub rrule: Option<Box<str>>,
	/// `EXDATE` exclusions on the master as unix seconds; empty for override rows.
	pub exdate: Vec<Timestamp>,
	/// `RECURRENCE-ID` as unix seconds for override instances; `None` for the master row.
	pub recurrence_id: Option<Timestamp>,
	pub sequence: i64,
}

/// Borrowed write payload for calendar-object upserts. Groups the four fields that always
/// travel together (authoritative blob + its derived etag + indexed projection) so trait
/// methods writing multiple objects in one tx don't accumulate parallel-scalar parameter
/// lists.
#[derive(Debug, Clone, Copy)]
pub struct CalendarObjectWrite<'a> {
	pub uid: &'a str,
	pub ical: &'a str,
	pub etag: &'a str,
	pub extracted: &'a CalendarObjectExtracted,
}

/// Full calendar object row including the authoritative stored VCALENDAR blob.
#[derive(Debug, Clone)]
pub struct CalendarObject {
	pub co_id: u64,
	pub cal_id: u64,
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub ical: Box<str>,
	pub extracted: CalendarObjectExtracted,
	pub created_at: Timestamp,
	pub updated_at: Timestamp,
}

/// Calendar object summary without the iCalendar blob — for list endpoints.
#[derive(Debug, Clone)]
pub struct CalendarObjectView {
	pub co_id: u64,
	pub cal_id: u64,
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub extracted: CalendarObjectExtracted,
	pub created_at: Timestamp,
	pub updated_at: Timestamp,
}

/// One entry in a CalDAV `sync-collection` REPORT response. Tombstones (`deleted: true`) let
/// clients drop stale objects.
#[derive(Debug, Clone)]
pub struct CalendarObjectSyncEntry {
	pub uid: Box<str>,
	pub etag: Box<str>,
	pub deleted: bool,
	pub updated_at: Timestamp,
}

#[derive(Debug, Default)]
pub struct ListCalendarObjectOptions {
	/// Restrict to a component (`VEVENT` or `VTODO`); `None` lists both.
	pub component: Option<String>,
	/// Free-text query matched against summary / location / description.
	pub q: Option<String>,
	/// Time-range start (inclusive, unix seconds).
	pub start: Option<Timestamp>,
	/// Time-range end (exclusive, unix seconds).
	pub end: Option<Timestamp>,
	pub cursor: Option<String>,
	pub limit: Option<u32>,
	/// Include recurrence-exception rows (`RECURRENCE-ID IS NOT NULL`) in the result set.
	/// Default `false` preserves CalDAV/legacy semantics where list endpoints return masters only.
	pub include_exceptions: bool,
}

/// One tenant-local view of a peer relationship. The two follow flags are
/// *directional* and are not interchangeable — see `native_hooks/fllw.rs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfileRelation {
	/// This tenant follows the target.
	pub following: bool,
	/// The target follows this tenant. **This** is what the visibility rules mean
	/// by "follower".
	pub follower: bool,
	/// Mutually connected (symmetric, so direction-free).
	pub connected: bool,
}

#[async_trait]
pub trait MetaAdapter: Debug + Send + Sync {
	// Tenant management
	//*******************

	/// Reads a tenant profile
	async fn read_tenant(&self, tn_id: TnId) -> ClResult<Tenant<Box<str>>>;

	/// Creates a new tenant
	async fn create_tenant(&self, tn_id: TnId, id_tag: &str) -> ClResult<TnId>;

	/// Updates a tenant
	async fn update_tenant(&self, tn_id: TnId, tenant: &UpdateTenantData) -> ClResult<()>;

	/// Deletes a tenant
	async fn delete_tenant(&self, tn_id: TnId) -> ClResult<()>;

	/// Lists all tenants (for admin use)
	async fn list_tenants(&self, opts: &ListTenantsMetaOptions) -> ClResult<Vec<TenantListMeta>>;

	/// Lists all profiles matching a set of options
	async fn list_profiles(
		&self,
		tn_id: TnId,
		opts: &ListProfileOptions,
	) -> ClResult<Vec<Profile<Box<str>>>>;

	/// Counts the profiles [`Self::list_profiles`] would match, ignoring `limit`, `sort` and
	/// the keyset fields.
	async fn count_profiles(&self, tn_id: TnId, opts: &ListProfileOptions) -> ClResult<i64>;

	/// List the id_tags of every profile that follows this tenant (i.e. should
	/// receive its broadcasts). This is the broadcast/Announce recipient set:
	/// profiles with `follower = true`, excluding Suspended/Blocked/Banned issuers.
	/// Unbounded (no LIMIT) — unlike `list_profiles`.
	async fn list_follower_tags(&self, tn_id: TnId) -> ClResult<Vec<Box<str>>>;

	/// `list_follower_tags` with each follower's effective roles (a follower with no
	/// stored role reads as `["follower"]`). Channel fanout intersects on these.
	async fn list_follower_roles(&self, tn_id: TnId) -> ClResult<Vec<(Box<str>, Box<[Box<str>]>)>>;

	/// Get relationships between the current tenant and multiple target profiles.
	/// Mind the direction of the two follow flags — `following` is "this tenant
	/// follows the target", `follower` is "the target follows this tenant".
	///
	/// Unlike [`Self::read_profile`] this has no `type IS NOT NULL` filter, so it
	/// also sees never-synced relationship *stubs* — rows carrying a real
	/// `follower` flag written by `native_hooks/fllw.rs` after a failed profile
	/// sync. Access decisions must use this, not `read_profile`.
	///
	/// Keys are the id_tags in `target_id_tags`, **verbatim** — an implementation
	/// that canonicalises id_tags for storage (id_tags are case-insensitive DNS
	/// names) still keys the result by what the caller passed in, so a mixed-case
	/// needle can be looked back up. Targets with no mirrored profile are absent.
	async fn get_relationships(
		&self,
		tn_id: TnId,
		target_id_tags: &[&str],
	) -> ClResult<HashMap<String, ProfileRelation>>;

	/// Reads a profile
	///
	/// Returns an `(etag, Profile)` tuple.
	async fn read_profile(
		&self,
		tn_id: TnId,
		id_tag: &str,
	) -> ClResult<(Box<str>, Profile<Box<str>>)>;

	/// Batch sibling of [`Self::read_profile`], reduced to the public projection.
	///
	/// Unknown / not-mirrored id_tags are omitted from the result rather than
	/// reported, and order is unspecified — callers key by `id_tag`. A row whose
	/// `type` is NULL or unrecognised is likewise omitted: it is a never-synced
	/// relationship stub with no name and no picture, so it has nothing to
	/// contribute to this projection.
	///
	/// Implementations MUST chunk internally: callers are not required to cap
	/// `id_tags`, and no caller-side cap is part of this contract.
	async fn read_profiles(&self, tn_id: TnId, id_tags: &[&str])
	-> ClResult<Vec<PublicProfileRow>>;

	/// Read profile roles for access token generation. A role-less, non-suppressed follower
	/// reads as `["follower"]` (derived, never stored); stored roles always win.
	async fn read_profile_roles(
		&self,
		tn_id: TnId,
		id_tag: &str,
	) -> ClResult<Option<Box<[Box<str>]>>>;

	/// Insert a profile row if missing, otherwise update it.
	///
	/// Returns `UpsertResult::Created` if the row was inserted, or
	/// `UpsertResult::Updated` if an existing row was updated. Never returns
	/// `Error::Conflict` or `Error::NotFound` — the operation is idempotent
	/// with respect to row existence.
	async fn upsert_profile(
		&self,
		tn_id: TnId,
		id_tag: &str,
		fields: &UpsertProfileFields,
	) -> ClResult<UpsertResult>;

	/// Reads the public key of a profile
	///
	/// Returns a `(public key, expiration)` tuple.
	async fn read_profile_public_key(
		&self,
		id_tag: &str,
		key_id: &str,
	) -> ClResult<(Box<str>, Timestamp)>;
	/// Cache a federated profile public key.
	///
	/// `expires_at` is the owner-declared key expiration from the remote profile.
	/// `None` means the owner did not declare an expiration; the implementation
	/// may store it as NULL (treated as "never expires" by `read_profile_public_key`).
	async fn add_profile_public_key(
		&self,
		id_tag: &str,
		key_id: &str,
		public_key: &str,
		expires_at: Option<Timestamp>,
	) -> ClResult<()>;
	/// Remove a cached profile public key (no-op if absent).
	async fn delete_profile_public_key(&self, id_tag: &str, key_id: &str) -> ClResult<()>;
	/// List stale profiles that need refreshing
	///
	/// Returns only profiles in a relationship with the tenant (`following`,
	/// `follower`, `connected`, or a pending connection) whose `synced_at` is NULL or
	/// older than `max_age_secs`, and whose `coalesce(synced_at, created_at)` is no
	/// older than `disable_after_secs` (stale but not yet abandoned; a never-synced
	/// stub is abandoned once its row is that old). Other profiles are refreshed on
	/// contact, not by the batch. `Suspended` rows are included, ordered last: a
	/// successful refresh is how an unreachable profile recovers.
	/// Returns `Vec<(tn_id, id_tag, etag)>` tuples for conditional refresh requests.
	async fn list_stale_profiles(
		&self,
		max_age_secs: i64,
		disable_after_secs: i64,
		limit: u32,
	) -> ClResult<Vec<(TnId, Box<str>, Option<Box<str>>)>>;
	/// Up to `limit` relationship profiles of the tenant, never-synced stubs included, except
	/// the tenant's own row. Least recently synced first (never-synced rows lead).
	async fn list_related_profile_tags(&self, tn_id: TnId, limit: u32) -> ClResult<Vec<Box<str>>>;
	/// Delete up to `limit` idle unknown profile rows of `tn_id` (opt-in expiry).
	///
	/// Deletes a row only if it has no relationship (`following`, `follower`,
	/// `connected` unset), no local decision (`status` NULL / Active / Suspended and
	/// `perm`, `trust`, `roles`, `hat_roles`, `hats`, `hidden_in_home` NULL, and no
	/// `P:MSG` / `P:POST` reader state), is not the tenant's own profile, is not referenced
	/// by stored data (action issuer / audience / hat, entry owner / upstream, user share
	/// subject, partner edge), and `coalesce(synced_at, created_at)` is older than
	/// `idle_secs`. Also removes the rows' badges; their search docs are reaped afterwards by
	/// `search::reap_orphans`. Returns the number of profiles deleted.
	async fn delete_expired_unknown_profiles(
		&self,
		tn_id: TnId,
		idle_secs: i64,
		limit: u32,
	) -> ClResult<u64>;

	// Action management
	//*******************
	async fn get_action_id(&self, tn_id: TnId, a_id: u64) -> ClResult<Box<str>>;
	/// List actions matching `opts`. Applies `opts.visibility_guard` like `count_actions`.
	async fn list_actions(
		&self,
		tn_id: TnId,
		opts: &ListActionOptions,
	) -> ClResult<Vec<ActionView>>;

	/// Count actions matching `opts`, grouped by `group_by`. Returns
	/// `(group_value, count)` pairs (group value NULL-able). Used to derive
	/// per-reaction-type counts without baking reaction semantics into the adapter.
	async fn count_actions_grouped(
		&self,
		tn_id: TnId,
		opts: &ListActionOptions,
		group_by: ActionCountGroupBy,
	) -> ClResult<Vec<(Option<String>, i64)>>;

	/// Count actions matching `opts` (same filters as `list_actions`), no
	/// limit/sort/cursor. Backs the `count=true` flag on `GET /actions`. When
	/// `opts.visibility_guard` is set (`Null` guest / `Value` viewer) the count is
	/// post-visibility, applying the same ABAC translation of `can_view_item` that
	/// `list_actions` applies. `Undefined` (default) counts every matching row.
	async fn count_actions(&self, tn_id: TnId, opts: &ListActionOptions) -> ClResult<i64>;

	// Reader state (`reader_state`): `P:*` refs are idTags and are normalized.
	/// One row, no embeds. `None` when absent.
	async fn get_reader_state(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
	) -> ClResult<Option<ReaderState>>;

	/// One page of rows, embeds per `opts.include_ref` (a missing local ref → embed absent).
	async fn list_reader_state(
		&self,
		tn_id: TnId,
		opts: &ListReaderStateOptions,
	) -> ClResult<Vec<ReaderState>>;

	/// Apply `patch` (`insert`: upsert; else update-only, an absent row is a no-op).
	/// `read_at` only moves forward. When it strictly advances, `U` is cleared (unless
	/// the patch sets `unread_flag` itself) and `unread` is recomputed. A `read_at` at or past
	/// now is clamped to `now - 1`. Returns the stored `read_at` when it advanced, else `None`.
	/// `notify` other than W/T/M → `ValidationError`.
	async fn patch_reader_state(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		patch: &PatchReaderState,
		insert: bool,
	) -> ClResult<Option<Timestamp>>;

	/// Stamp `last_at`/`last_id`, never backwards. `insert`: create a missing row;
	/// otherwise an absent row is a no-op.
	async fn stamp_reader_activity(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		last_id: &str,
		last_at: Timestamp,
		insert: bool,
	) -> ClResult<()>;

	/// Recompute the stored `unread` by COUNT (`P:MSG`, `A:CONV`, other `A:*`); no-op
	/// for kinds without a count (`P:POST`) and for an absent row.
	async fn recompute_reader_unread(&self, tn_id: TnId, kind: &str, ref_: &str) -> ClResult<()>;

	/// Stamp `mentioned_at`, never backwards. Update-only.
	async fn stamp_reader_mention(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		at: Timestamp,
	) -> ClResult<()>;

	async fn delete_reader_state(&self, tn_id: TnId, kind: &str, ref_: &str) -> ClResult<()>;

	/// `A:<type>` of a local action row; `None` when the action is unknown.
	async fn action_reader_kind(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<String>>;

	/// Auto-subscribe at Tracking: upsert the `A:<type>` row with `notify='T'` when it is
	/// NULL or expired (never overrides a live W/M; clears `notify_until`). A NULL the user set
	/// through `patch_reader_state` (`notify: null`) is kept. No-op when no local action row exists.
	async fn auto_track_action(&self, tn_id: TnId, action_id: &str) -> ClResult<()>;

	async fn create_action(
		&self,
		tn_id: TnId,
		action: &Action<&str>,
		key: Option<&str>,
	) -> ClResult<ActionId<Box<str>>>;

	async fn finalize_action(
		&self,
		tn_id: TnId,
		a_id: u64,
		action_id: &str,
		options: FinalizeActionOptions<'_>,
	) -> ClResult<()>;

	async fn create_inbound_action(
		&self,
		tn_id: TnId,
		action_id: &str,
		token: &str,
		ack_token: Option<&str>,
	) -> ClResult<()>;

	/// Get action data (subject, reaction count, comment count)
	async fn get_action_data(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<ActionData>>;

	/// Get action by key
	async fn get_action_by_key(
		&self,
		tn_id: TnId,
		action_key: &str,
	) -> ClResult<Option<Action<Box<str>>>>;

	/// Store action token for federation (called when action is created)
	async fn store_action_token(&self, tn_id: TnId, action_id: &str, token: &str) -> ClResult<()>;

	/// Delete the stored action token (no-op when absent)
	async fn delete_action_token(&self, tn_id: TnId, action_id: &str) -> ClResult<()>;

	/// Get action token for federation
	async fn get_action_token(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<Box<str>>>;

	/// Mark the sender's own action with a terminal delivery error (e.g. `"unsupported"`)
	async fn set_action_delivery_error(
		&self,
		tn_id: TnId,
		action_id: &str,
		error: &str,
	) -> ClResult<()>;

	/// Update action data (subject, reactions, comments, status)
	async fn update_action_data(
		&self,
		tn_id: TnId,
		action_id: &str,
		opts: &UpdateActionDataOptions,
	) -> ClResult<()>;

	/// Get related action tokens by APRV action_id
	/// Returns list of (action_id, token) pairs for actions that have ack = aprv_action_id
	async fn get_related_action_tokens(
		&self,
		tn_id: TnId,
		aprv_action_id: &str,
	) -> ClResult<Vec<(Box<str>, Box<str>)>>;

	/// Delete related-action tokens (`ack IS NOT NULL`) older than `before`.
	///
	/// `/api/inbox` is unauthenticated and stores a bundle's related tokens *before* the main
	/// token is verified, so a failed verification orphans them permanently. Nothing else ever
	/// deletes from this table. Returns the number of rows removed, deleted in batches so a
	/// large backlog does not hold the write connection for one long statement.
	///
	/// **Deliberately cross-tenant** (as is `prune_notifications`). It takes no `TnId` because
	/// `AuthCleanupTask` runs it daily with no tenant in hand; every other DELETE in the
	/// adapters is tenant-scoped and adding a `tn_id` predicate here would be wrong, not
	/// safer. Not reachable from any request path.
	async fn cleanup_orphaned_action_tokens(&self, before: Timestamp) -> ClResult<u64>;

	// File management
	//*****************
	async fn get_file_id(&self, tn_id: TnId, f_id: u64) -> ClResult<Box<str>>;
	async fn list_files(&self, tn_id: TnId, opts: &ListFileOptions) -> ClResult<Vec<FileView>>;
	async fn list_file_variants(
		&self,
		tn_id: TnId,
		file_id: FileId<&str>,
	) -> ClResult<Vec<FileVariant<Box<str>>>>;
	/// List locally available variant names for a file (only those marked available)
	async fn list_available_variants(&self, tn_id: TnId, file_id: &str) -> ClResult<Vec<Box<str>>>;
	/// List every `variant_id` whose blob is expected to be present in the
	/// given tenant's blob store. For `TnId(0)` returns the union of all
	/// `global=1` variant rows across tenants; for other tenants returns only
	/// the variants whose `global=0` (i.e., stored locally, not in shared).
	async fn list_referenced_variant_ids(&self, tn_id: TnId) -> ClResult<Vec<Box<str>>>;
	/// Targeted recheck for the blob GC: is there *currently* a `file_variants`
	/// row that expects this blob to live in `tn_id`'s blob store? For
	/// `TnId(0)` matches any `global=1` row; for other tenants matches a
	/// `tn_id`-scoped `global=0` row. Used to close the race between the
	/// referenced-set snapshot and the actual `delete_blob` call.
	async fn is_variant_referenced(&self, tn_id: TnId, variant_id: &str) -> ClResult<bool>;
	/// Bytes the tenant holds in its own blob store: the sizes of its distinct `global=0`
	/// variant blobs (each blob counted once however many files share it). Checked against
	/// `limits.max_storage_gb`. `global=1` blobs live in the shared store and are not counted.
	async fn get_storage_usage(&self, tn_id: TnId) -> ClResult<u64>;
	/// Entry ids of the tenant's trash roots (`parent_id = TRASH_PARENT_ID`, live status) whose
	/// `updated_at` is strictly before `before`. Used by the trash-retention purge.
	async fn list_trashed_entries(&self, tn_id: TnId, before: Timestamp)
	-> ClResult<Vec<Box<str>>>;
	async fn read_file_variant(
		&self,
		tn_id: TnId,
		variant_id: &str,
	) -> ClResult<FileVariant<Box<str>>>;
	/// Look up the file_id for a given variant_id
	async fn read_file_id_by_variant(&self, tn_id: TnId, variant_id: &str) -> ClResult<Box<str>>;
	/// `(blob_id, entry_id)` of every live entry in `parent_id`'s subtree (the folder itself
	/// or any folder below it; trashed subtrees fall out) whose `orig` variant is one of
	/// `blob_ids`. A blob placed several times yields one pair per entry.
	/// `enterable_channels` (`Some`) keeps only entries outside a room or in one of the listed
	/// rooms; `None` applies no channel gate.
	async fn find_files_by_orig_blob(
		&self,
		tn_id: TnId,
		parent_id: &str,
		blob_ids: &[&str],
		enterable_channels: Option<&[Box<str>]>,
	) -> ClResult<Vec<(Box<str>, Box<str>)>>;
	/// The content row named `file_id`. `NotFound` when absent.
	async fn read_content(&self, tn_id: TnId, file_id: &str) -> ClResult<ContentInfo>;
	/// Create a verified sync mirror's content row (`preset = 'sync'`) with **no entry**, or
	/// return the existing row's `f_id`. The caller adds the entry once the variants are synced
	/// and [`Self::finalize_file`] ran, so nobody holds an id to a half-synced mirror.
	async fn create_sync_content(
		&self,
		tn_id: TnId,
		file_id: &str,
		root_id: Option<&str>,
		content_type: &str,
		x: Option<serde_json::Value>,
	) -> ClResult<u64>;
	/// Always inserts a new entry. `file_id` is `FileId(..)` for a dedup hit (the entry points at
	/// the existing content) or a folder (its `entry_id`), `FId(f_id)` for a new pending file.
	async fn create_file(&self, tn_id: TnId, opts: CreateFile) -> ClResult<CreatedFile>;
	/// `f_id` is a content `files.f_id`.
	async fn create_file_variant<'a>(
		&'a self,
		tn_id: TnId,
		f_id: u64,
		opts: FileVariant<&'a str>,
	) -> ClResult<&'a str>;

	/// Finalize a pending file: sets `file_id` and flips its entry's status from 'P' to 'A'
	/// atomically. `f_id` is the **content** `files.f_id` (the `FId` from [`create_file`]).
	/// If a `files` row with `file_id` already exists (of any origin — each entry keeps its own
	/// `upstream_tag`), the entry is repointed to it, the pending row's variants move over where
	/// the existing content lacks an available one, and the pending `files` row stays as a
	/// `merged_into` redirect.
	///
	/// Content made by [`Self::create_pending_replace`] is swapped into its entry in the same
	/// transaction (the merged-into content when deduped): the old content goes to history when
	/// the entry still points at the expected content. Otherwise (another replace won, or the
	/// entry was trashed) the new content goes into the same entry's history, leaving its
	/// current content alone; a tombstoned entry keeps nothing. No new entry is ever created.
	async fn finalize_file(&self, tn_id: TnId, f_id: u64, file_id: &str) -> ClResult<()>;

	/// `(e_id, f_id)` of entries whose `parent_id` (an **entry** id, e.g. the sentinel
	/// [`MANAGED_PARENT_ID`]) matches and whose `created_at` is strictly before `before`.
	/// `f_id` is the entry's **content** `files.f_id` whose references keep it: `None` for
	/// folders and for an action-owned entry, which is listed only once its action is gone or
	/// deleted. Used by the file GC:
	/// it skips candidates whose `f_id` is in [`list_referenced_managed_fids`] and
	/// hard-deletes the rest by `e_id`.
	async fn list_files_by_parent(
		&self,
		tn_id: TnId,
		parent_id: &str,
		before: Timestamp,
	) -> ClResult<Vec<(u64, Option<u64>)>>;

	/// **Content** `files.f_id`s of files with an entry in the managed folder that are
	/// still referenced by at least one canonical column. The file GC keeps any
	/// candidate whose content `f_id` is in this set (never compare with an `e_id`).
	///
	/// Returning numeric `f_id`s (instead of string `file_id`s) keeps the
	/// reference set small — it is naturally scoped to managed-folder rows by
	/// the join, so even tenants with millions of references hold only the
	/// distinct managed-file count in memory.
	///
	/// Current sources:
	/// - `actions.attachments` (CSV-split, every action not deleted (`status = 'D'`);
	///   drafts count). Both raw `file_id` tokens and `@<f_id>` draft-time
	///   placeholders resolve via the `files` table — the latter must not be
	///   dropped, or files attached to drafts that finalized after the draft
	///   was saved would be reaped.
	/// - `tenants.profile_pic`, `tenants.cover_pic` (this tenant).
	/// - `profiles.profile_pic` (cached remote profile images, this tenant).
	/// - `site_docs.published_file_id` and `site_docs.previous_file_id` — the live
	///   and rollback generations of every published site container. Missing this
	///   source is total, silent site loss: a served container is hard-deleted one
	///   safety window after publish and the blob sweep takes its blob.
	///
	/// MUST be updated when a new column names a file in the managed folder.
	/// Missing a source here will cause the GC to reap files that are still
	/// referenced elsewhere.
	async fn list_referenced_managed_fids(&self, tn_id: TnId) -> ClResult<HashSet<u64>>;

	/// Hard-delete an entry (`e_id` is an **entry** id) and its `file_user_data` inside a single
	/// transaction. Intended for the file GC. Content is never deleted here: content left with no
	/// entry goes with [`Self::reap_orphan_files`].
	///
	/// Returns the search object the entry belonged to (its content id; a folder's entry id),
	/// for the caller to reindex. `None` when absent.
	async fn hard_delete_file(&self, tn_id: TnId, e_id: u64) -> ClResult<Option<Box<str>>>;

	/// Delete content (`files` rows and their `file_variants`) no entry, `entry_versions` row or
	/// `pending_replaces` row references and last touched before `before`, plus dedup redirects
	/// pointing at it. Returns the reaped content. The blob sweep reclaims the bytes of a BLOB; the
	/// content of a document is the caller's to delete.
	async fn reap_orphan_files(&self, tn_id: TnId, before: Timestamp) -> ClResult<Vec<ReapedFile>>;

	/// Hard-delete every tombstoned (`status = 'D'`) entry, as [`Self::hard_delete_file`] does, in
	/// one transaction. Content they leave unreferenced goes with [`Self::reap_orphan_files`].
	/// Returns the number purged.
	async fn purge_tombstones(&self, tn_id: TnId) -> ClResult<u64>;

	/// Entries (any status, managed excluded) with `updated_at >= since`, ordered by
	/// `(updated_at, e_id)`, at most `limit`. `after` (an entry id) is the keyset tie-break: rows
	/// at exactly `since` with `e_id` at or below its `e_id` are skipped; an unknown `after` is
	/// ignored. `purged_at` is the tenant's last tombstone purge.
	///
	/// Not gap-free: `updated_at` is stamped before the write commits. A fresh feed request
	/// rewinds 10s to catch writes that commit late; a write committed more than 10s after it
	/// was stamped can still be missed.
	async fn list_entry_changes(
		&self,
		tn_id: TnId,
		since: Timestamp,
		after: Option<&str>,
		limit: u32,
	) -> ClResult<EntryChanges>;

	/// A new entry over existing content `file_id` (BLOB), placed from `opts`'s placement fields.
	/// No content row is written. `NotFound` for unknown content. Returns the entry id.
	async fn create_entry_for_content(
		&self,
		tn_id: TnId,
		file_id: &str,
		opts: CreateFile,
	) -> ClResult<Box<str>>;

	/// Start replacing BLOB entry `entry_id`'s content: create new content (no entry, `file_id`
	/// unset, `preset` / `content_type` / `x` / `root_id` from `content`) and its
	/// `pending_replaces` row, swapped in by [`Self::finalize_file`]. `max_history_size` (bytes)
	/// caps the old content kept as a version. `PreconditionFailed` when the entry's current
	/// content id is not `expected_file_id`, `NotFound` for an unknown, trashed or deleted entry
	/// or one without content, `ValidationError` for a non-BLOB entry. Returns the new content `f_id`.
	/// `replaced_by` is `None` for a share-link / via-embed caller (no holder identity).
	async fn create_pending_replace(
		&self,
		tn_id: TnId,
		entry_id: &str,
		expected_file_id: &str,
		content: CreateFile,
		replaced_by: Option<&str>,
		max_history_size: u64,
	) -> ClResult<u64>;

	/// Content `f_id`'s `(root_id, replaced_by)` (replace content from
	/// [`Self::create_pending_replace`]). `replaced_by` is `None` once finalized: the pending row
	/// is consumed. `None` only when no `files` row exists.
	async fn read_pending_replace(
		&self,
		tn_id: TnId,
		f_id: u64,
	) -> ClResult<Option<(Option<Box<str>>, Option<Box<str>>)>>;

	/// Entry `entry_id`'s content history, newest first. Empty for an unknown or non-live
	/// (trashed) entry.
	/// `include_current` prepends the current content (`current = true`) for a live entry.
	async fn list_entry_versions(
		&self,
		tn_id: TnId,
		entry_id: &str,
		include_current: bool,
	) -> ClResult<Vec<EntryVersion>>;

	/// Whether content `file_id` is in live entry `entry_id`'s history (not its current
	/// content).
	async fn has_entry_version(&self, tn_id: TnId, entry_id: &str, file_id: &str)
	-> ClResult<bool>;

	/// Name (`Some`) or unname (`None`) content `file_id` of live entry `entry_id`; naming
	/// overwrites any previous name. `NotFound` unless `file_id` is the entry's current content
	/// or in its history. `ValidationError` when naming a so far unnamed version would exceed
	/// the per-entry cap on names (renaming and unnaming always work).
	async fn set_entry_version_name(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
		name: Option<&str>,
		named_by: Option<&str>,
	) -> ClResult<()>;

	/// Drop content `file_id` from live entry `entry_id`'s history; the content goes with
	/// [`Self::reap_orphan_files`]. `Conflict` for the current content or a named version,
	/// `NotFound` when `file_id` is neither current nor in the history.
	async fn delete_entry_version(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
	) -> ClResult<()>;

	/// Point entry `entry_id` back at `file_id` from its history (dropping that history row);
	/// the current content always goes to history (no size cap), so a restore can be undone.
	/// `PreconditionFailed` when `expected_file_id` is given and not the current content id,
	/// `NotFound` when the entry or the version is unknown, or the entry is trashed or deleted.
	async fn restore_entry_version(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
		expected_file_id: Option<&str>,
		replaced_by: Option<&str>,
	) -> ClResult<()>;

	/// Drop history rows beyond each entry's newest `keep_count`, and any replaced before
	/// `older_than`. Named rows are never dropped and do not take a `keep_count` slot.
	/// Returns the number dropped; their content goes with
	/// [`Self::reap_orphan_files`].
	async fn prune_entry_versions(
		&self,
		tn_id: TnId,
		keep_count: u32,
		older_than: Timestamp,
	) -> ClResult<u64>;

	/// Drop `pending_replaces` rows created before `before` (processing never finished), so
	/// their content becomes an orphan. Returns the number dropped.
	async fn purge_stale_pending_replaces(&self, tn_id: TnId, before: Timestamp) -> ClResult<u64>;

	/// Add a managed attachment entry (`parent_id` = [`MANAGED_PARENT_ID`]) for content
	/// `file_id`, named `file_name`, owned by `action_id` (`None`: a profile pic mirror, kept by
	/// the GC's other sources) and carrying its audience. Idempotent per `(file_id, action_id)`;
	/// returns the entry id. The entry goes when the action is deleted or
	/// superseded (`delete_action`, key dedup). The entry originates here (`upstream_tag` NULL):
	/// callers create it only over content this node holds verified bytes of. `NotFound` for
	/// unknown or non-BLOB content.
	async fn create_managed_entry(
		&self,
		tn_id: TnId,
		file_id: &str,
		file_name: &str,
		action_id: Option<&str>,
		visibility: Option<char>,
		channel: Option<&str>,
	) -> ClResult<Box<str>>;

	/// Hard-delete `action_id`'s managed attachment entries — the undo of
	/// [`Self::create_managed_entry`] when the action never got finalized.
	async fn delete_managed_entries(&self, tn_id: TnId, action_id: &str) -> ClResult<()>;

	/// Set the visibility of every managed attachment entry of `action_id` to `visibility`
	/// (`None` = owner-only). Entries follow their action: owner-only while it is held for
	/// moderation, its audience once accepted. Only that action's managed entries are touched.
	async fn set_managed_entries_visibility(
		&self,
		tn_id: TnId,
		action_id: &str,
		visibility: Option<char>,
	) -> ClResult<()>;

	// Task scheduler
	//****************
	async fn list_tasks(&self, opts: ListTaskOptions) -> ClResult<Vec<Task>>;
	async fn list_task_ids(&self, kind: &str, keys: &[Box<str>]) -> ClResult<Vec<u64>>;
	async fn create_task(
		&self,
		kind: &'static str,
		key: Option<&str>,
		input: &str,
		deps: &[u64],
	) -> ClResult<u64>;
	async fn update_task_finished(&self, task_id: u64, output: &str) -> ClResult<()>;
	async fn update_task_error(
		&self,
		task_id: u64,
		output: &str,
		next_at: Option<Timestamp>,
	) -> ClResult<()>;

	/// Find a pending task by its key
	async fn find_task_by_key(&self, key: &str) -> ClResult<Option<Task>>;

	/// Update task fields with partial updates
	async fn update_task(&self, task_id: u64, patch: &TaskPatch) -> ClResult<()>;

	/// Find deps that have completed (status != 'P')
	async fn find_completed_deps(&self, deps: &[u64]) -> ClResult<Vec<u64>>;

	// Phase 1: Profile Management
	//****************************
	/// Get a single profile by id_tag
	async fn get_profile_info(&self, tn_id: TnId, id_tag: &str) -> ClResult<ProfileData>;

	// Phase 2: Action Management
	//***************************
	/// Get a single action by action_id
	async fn get_action(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<ActionView>> {
		self.get_action_for_viewer(tn_id, action_id, None).await
	}

	/// [`get_action`](Self::get_action) with `user_data` filled for `viewer_id_tag` (the
	/// caller's own stars); `None` leaves it unset.
	async fn get_action_for_viewer(
		&self,
		tn_id: TnId,
		action_id: &str,
		viewer_id_tag: Option<&str>,
	) -> ClResult<Option<ActionView>>;

	/// Lightweight probe: the action's `type` column only (no joins/hydration).
	async fn get_action_type(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<Box<str>>>;

	/// Delete an action (soft delete with cleanup)
	/// Soft-deletes a published action (hard-deletes an `@a_id` draft). Its managed attachment
	/// entries are hard-deleted in the same transaction.
	async fn delete_action(&self, tn_id: TnId, action_id: &str) -> ClResult<()>;

	// Phase 2: File Management Enhancements
	//**************************************
	/// Delete `file_id` and its document-tree children (tombstoned as `status = 'D'`; the file GC
	/// purges them with [`Self::purge_tombstones`]), cascading everything that would otherwise outlive
	/// them: [`SHARE_FILE_REF_TYPE`] refs naming any of the ids, and `share_entries` where any of
	/// the ids is either the resource or the subject.
	///
	/// The files embedded in a document stay while a file kept for it (`FileView::kept_for`)
	/// exists, the trash included: they go with the last file of that group.
	///
	/// One transaction, because file ids are content-addressed: re-uploading identical content
	/// resurrects the row, and a half-run cascade would resurrect stale grants with it. Not soft
	/// delete — that moves the file to the trash folder and keeps links and grants working.
	///
	/// `file_id` is resolved like [`read_file`] (entry id, single-entry content id, or
	/// `@{f_id}`); the cascade runs on entries and the result reports the resolved content ids.
	async fn delete_file(&self, tn_id: TnId, file_id: &str) -> ClResult<DeleteFileResult>;

	// Settings Management
	//*********************
	/// List all settings for a tenant, optionally filtered by prefix
	async fn list_settings(
		&self,
		tn_id: TnId,
		prefix: Option<&[String]>,
	) -> ClResult<std::collections::HashMap<String, serde_json::Value>>;

	/// Every tn_id holding a row for setting `name`
	async fn list_setting_tn_ids(&self, name: &str) -> ClResult<Vec<TnId>>;

	/// Read a single setting by name
	async fn read_setting(&self, tn_id: TnId, name: &str) -> ClResult<Option<serde_json::Value>>;

	/// Update or delete a setting (None = delete)
	async fn update_setting(
		&self,
		tn_id: TnId,
		name: &str,
		value: Option<serde_json::Value>,
	) -> ClResult<()>;

	// Profile Settings Management
	//****************************
	// Per-profile preferences on this tenant. Unlike the tenant `settings` above, each row is
	// owned by the profile it names — the members of a community tenant store their own
	// settings here. Keyed `(tn_id, id_tag, name)`.

	/// List all settings of one profile, optionally filtered by prefix
	async fn list_profile_settings(
		&self,
		tn_id: TnId,
		id_tag: &str,
		prefix: Option<&[String]>,
	) -> ClResult<std::collections::HashMap<String, serde_json::Value>>;

	/// Read a single profile setting by name
	async fn read_profile_setting(
		&self,
		tn_id: TnId,
		id_tag: &str,
		name: &str,
	) -> ClResult<Option<serde_json::Value>>;

	/// Update or delete a profile setting (None = delete)
	async fn update_profile_setting(
		&self,
		tn_id: TnId,
		id_tag: &str,
		name: &str,
		value: Option<serde_json::Value>,
	) -> ClResult<()>;

	// Reference / Bookmark Management
	//********************************
	// Every `ref_id` parameter is `hasher::ref_hash(code)`; only `create_ref` sees the code.
	// Returned `RefData` carries the unsealed `code` for `RECOPYABLE_REF_TYPES` only.

	/// List all references for a tenant
	async fn list_refs(&self, tn_id: TnId, opts: &ListRefsOptions) -> ClResult<Vec<RefData>>;

	/// Get a specific reference by its hash
	async fn get_ref(&self, tn_id: TnId, ref_id: &str) -> ClResult<Option<RefData>>;

	/// Create a new reference: stores `ref_hash(code)` as `ref_id`, seals `code` for
	/// `RECOPYABLE_REF_TYPES`, records `opts.created_by`
	async fn create_ref(
		&self,
		tn_id: TnId,
		code: &str,
		opts: &CreateRefOptions,
	) -> ClResult<RefData>;

	/// Delete a reference
	async fn delete_ref(&self, tn_id: TnId, ref_id: &str) -> ClResult<()>;

	/// Update fields of an existing reference. Returns the updated row.
	async fn update_ref(
		&self,
		tn_id: TnId,
		ref_id: &str,
		opts: &UpdateRefOptions,
	) -> ClResult<RefData>;

	/// Use/consume a reference - validates type, expiration, counter, decrements counter
	/// Returns (TnId, id_tag, RefData) of the tenant that owns this ref
	async fn use_ref(
		&self,
		ref_id: &str,
		expected_types: &[&str],
	) -> ClResult<(TnId, Box<str>, RefData)>;

	/// Give back one use taken by `use_ref` (atomic `count + 1`; unlimited refs stay unlimited).
	/// For callers that consumed a ref up front and then failed before committing.
	async fn release_ref(&self, ref_id: &str) -> ClResult<()>;

	/// Validate a reference without consuming it - checks type, expiration, counter
	/// Returns (TnId, id_tag, RefData) of the tenant that owns this ref if valid
	async fn validate_ref(
		&self,
		ref_id: &str,
		expected_types: &[&str],
	) -> ClResult<(TnId, Box<str>, RefData)>;

	// Tag Management
	//***************
	/// List all tags for a tenant
	///
	/// # Arguments
	/// * `tn_id` - Tenant ID
	/// * `prefix` - Optional prefix filter
	/// * `with_counts` - If true, include file counts per tag
	/// * `limit` - Optional limit on number of tags returned
	async fn list_tags(
		&self,
		tn_id: TnId,
		prefix: Option<&str>,
		with_counts: bool,
		limit: Option<u32>,
	) -> ClResult<Vec<TagInfo>>;

	/// List post hashtags (`action_tags`); counts = distinct posts. Guarded by `viewer`'s
	/// action-listing fields (`status`, `viewer_id_tag`, `visibility_guard`,
	/// `viewer_relation`, `enterable_channels`, `hide_pending`, `exclude_hat_tag`).
	async fn list_post_tags(
		&self,
		tn_id: TnId,
		prefix: Option<&str>,
		with_counts: bool,
		limit: Option<u32>,
		viewer: &ListActionOptions,
	) -> ClResult<Vec<TagInfo>>;

	/// Add a tag to an entry (`file_id` resolved like [`read_file`]; tags live on the entry)
	async fn add_tag(&self, tn_id: TnId, file_id: &str, tag: &str) -> ClResult<Vec<String>>;

	/// Remove a tag from an entry (`file_id` resolved like [`read_file`])
	async fn remove_tag(&self, tn_id: TnId, file_id: &str, tag: &str) -> ClResult<Vec<String>>;

	// File Management Enhancements
	//****************************
	/// Update entry placement (name, parent, visibility, channel, status). `file_id` is
	/// resolved like [`read_file`]; only that one entry changes, never its siblings.
	async fn update_file_data(
		&self,
		tn_id: TnId,
		file_id: &str,
		opts: &UpdateFileOptions,
	) -> ClResult<()>;

	/// Record the schema a CRDT document is stored in (`FileView::doc_schema`). Leaves
	/// `modified_at` alone. `file_id` is resolved like [`read_file`]; an unknown id is a no-op.
	async fn update_file_doc_schema(
		&self,
		tn_id: TnId,
		file_id: &str,
		doc_schema: Option<i64>,
	) -> ClResult<()>;

	/// Set `FileView::kept_epoch` of a kept file; a no-op on any other. `None` turns a kept
	/// original into a discarded copy, which cannot be restored. Leaves `modified_at` alone.
	/// `file_id` is resolved like [`read_file`]; an unknown id is a no-op.
	async fn update_file_kept_epoch(
		&self,
		tn_id: TnId,
		file_id: &str,
		epoch: Option<&str>,
	) -> ClResult<()>;

	/// Whether a file kept for the document `doc_id` (`FileView::kept_for`, a content id) still
	/// has an entry that is not a tombstone. The trash counts.
	async fn has_kept_files(&self, tn_id: TnId, doc_id: &str) -> ClResult<bool>;

	/// Live CRDT documents of the tenant per content type and stored schema, as
	/// `(content_type, doc_schema, count)`; `None` = schema not read yet. Trash and kept
	/// originals are excluded.
	async fn count_doc_schemas(&self, tn_id: TnId) -> ClResult<Vec<(Box<str>, Option<i64>, i64)>>;

	/// Move an entry to `parent_id` (`None` = root) and stamp `channel` on it and its whole
	/// subtree (child folders and document-tree parts), in one transaction. `entry_id` is
	/// resolved like [`read_file`].
	async fn move_entry_subtree(
		&self,
		tn_id: TnId,
		entry_id: &str,
		parent_id: Option<&str>,
		channel: Option<&str>,
	) -> ClResult<()>;

	/// Whether every entry in `entry_id`'s folder subtree (itself included) has the raw
	/// `owner_tag` `owner_tag`.
	async fn subtree_owned_by(
		&self,
		tn_id: TnId,
		entry_id: &str,
		owner_tag: &str,
	) -> ClResult<bool>;

	/// Resolve `file_id` to one entry joined with its content, in this fixed order (ids are not
	/// distinguishable by format):
	/// 1. `entries.entry_id`;
	/// 2. else a content id: `files.file_id` of a linked entry, or a reference's `ref_file_id`
	///    (live entries only for a BLOB and for a reference);
	/// 3. else `@<f_id>`, a **content** `files.f_id`, resolving to that file's single entry.
	///
	/// A content id with several candidate entries is [`FileResolution::Ambiguous`].
	async fn resolve_file(&self, tn_id: TnId, file_id: &str) -> ClResult<FileResolution>;

	/// [`Self::resolve_file`] for HTTP callers: `Ambiguous` maps to `Error::Conflict` (409).
	/// Every other method that takes a `file_id: &str` placement id resolves it the same way.
	async fn read_file(&self, tn_id: TnId, file_id: &str) -> ClResult<Option<FileView>>;

	/// Like [`read_file`] but also populates `user_data` (pinned, starred,
	/// per-user timestamps, cached cross-context `access_level`) for the
	/// given user.
	async fn read_file_with_user_data(
		&self,
		tn_id: TnId,
		file_id: &str,
		id_tag: &str,
	) -> ClResult<Option<FileView>>;

	// File User Data (per-user file activity tracking)
	//**************************************************

	/// `file_user_data` is keyed by entry (`e_id`); the `file_id` params below are resolved
	/// like [`read_file`].
	///
	/// Record file access for a user (upserts record, updates accessed_at timestamp)
	async fn record_file_access(&self, tn_id: TnId, id_tag: &str, file_id: &str) -> ClResult<()>;

	/// Record file modification for a user (upserts record, updates modified_at timestamp)
	async fn record_file_modification(
		&self,
		tn_id: TnId,
		id_tag: &str,
		file_id: &str,
	) -> ClResult<()>;

	/// Update file user data (pinned/starred status, cached access_level).
	///
	/// All three fields share the same three-state `Patch` encoding:
	/// `Patch::Undefined` leaves the column untouched, `Patch::Null` clears it
	/// (writes NULL — `pinned`/`starred` read back as `false`),
	/// `Patch::Value(v)` sets it (`access_level` ch ∈ {'R', 'C', 'W', 'A'} — the
	/// [`crate::types::AccessLevel::to_perm_char`] vocabulary, `'A'` included).
	/// Used by the `POST /files/{id}/refresh` handler (and FSHR on_accept on
	/// the receiver side) to cache the source-reported cross-context access level.
	async fn update_file_user_data(
		&self,
		tn_id: TnId,
		id_tag: &str,
		file_id: &str,
		pinned: crate::types::Patch<bool>,
		starred: crate::types::Patch<bool>,
		access_level: crate::types::Patch<char>,
	) -> ClResult<FileUserData>;

	/// Update the tenant owner's private action state (star). Kept only on the owner's home
	/// node; the action need not be stored here. `Patch::Value(true)` stars (stamps
	/// `starred_at`); `Value(false)`/`Null` clears; `Undefined` returns the current state.
	async fn update_action_user_data(
		&self,
		tn_id: TnId,
		action_id: &str,
		starred: crate::types::Patch<bool>,
	) -> ClResult<ActionUserData>;

	/// The tenant owner's data for each of `action_ids` that has any; the rest are absent.
	async fn get_action_user_data(
		&self,
		tn_id: TnId,
		action_ids: &[&str],
	) -> ClResult<std::collections::HashMap<Box<str>, ActionUserData>>;

	// Push Subscription Management
	//*****************************

	/// List all push subscriptions for a tenant (user)
	///
	/// Returns all active push subscriptions for this tenant.
	/// Each tenant represents a user, so this returns all their device subscriptions.
	async fn list_push_subscriptions(&self, tn_id: TnId) -> ClResult<Vec<PushSubscription>>;

	/// Create a new push subscription
	///
	/// Stores a Web Push subscription for a tenant. The subscription contains
	/// the endpoint URL and encryption keys needed to send push notifications.
	/// Returns the generated subscription ID.
	async fn create_push_subscription(
		&self,
		tn_id: TnId,
		subscription: &PushSubscriptionData,
	) -> ClResult<u64>;

	/// Delete a push subscription by ID
	///
	/// Removes a push subscription. Called when a subscription becomes invalid
	/// (e.g., 410 Gone response from push service) or when user unsubscribes.
	async fn delete_push_subscription(&self, tn_id: TnId, subscription_id: u64) -> ClResult<()>;

	// Notifications
	//***************
	// `roles`: `None` = no `for_role` filter, `Some` = as `ListNotificationOptions::caller_roles`.

	/// Insert a notification, or — when `n.group_key` is set and an unread, unarchived row
	/// with the same `(tn_id, group_key)` exists — update that row: `updated_at = now`, bump
	/// `seq`, replace `actor`, and merge `data` per [`NewNotification::group_data`] in the same
	/// transaction (grouped inserts also store `group_data(None)`). Returns the row and `true`
	/// if it was inserted.
	async fn upsert_notification(
		&self,
		tn_id: TnId,
		n: &NewNotification,
	) -> ClResult<(Notification, bool)>;

	/// Inbox page or Android catch-up, per `opts`.
	async fn list_notifications(
		&self,
		tn_id: TnId,
		opts: &ListNotificationOptions,
	) -> ClResult<Vec<Notification>>;

	/// `Some(true)` sets `read_at` / `archived_at` to now (if unset), `Some(false)` clears it.
	/// Never bumps `seq`. Returns the updated row; `Error::NotFound` if absent or hidden from
	/// `roles`.
	async fn update_notification(
		&self,
		tn_id: TnId,
		notif_id: &str,
		read: Option<bool>,
		archived: Option<bool>,
		roles: Option<&[Box<str>]>,
	) -> ClResult<Notification>;

	/// Set `read_at` on every unread row visible to `roles` (optionally under a `kind`
	/// prefix). Returns the number of rows changed.
	async fn read_all_notifications(
		&self,
		tn_id: TnId,
		kind_prefix: Option<&str>,
		roles: Option<&[Box<str>]>,
	) -> ClResult<u64>;

	/// Store the push snapshot `{title, body, path, image?}` on a row.
	async fn set_notification_push(
		&self,
		tn_id: TnId,
		notif_id: &str,
		push: &serde_json::Value,
	) -> ClResult<()>;

	/// Badge counts for the rows visible to `roles`.
	async fn count_notifications(
		&self,
		tn_id: TnId,
		roles: Option<&[Box<str>]>,
	) -> ClResult<NotificationCounts>;

	/// Archive every row with this `ref` and merge `data_patch` (JSON merge-patch) into its
	/// `data` (revocation). Returns the number of rows changed.
	async fn archive_notifications_by_ref(
		&self,
		tn_id: TnId,
		ref_: &str,
		data_patch: Option<&serde_json::Value>,
	) -> ClResult<u64>;

	/// Set `read_at` on unread rows with this `ref` (action accepted / rejected). Returns
	/// the number of rows changed.
	async fn read_notifications_by_ref(&self, tn_id: TnId, ref_: &str) -> ClResult<u64>;

	/// Upsert the seen watermark: `reader_state` row `kind = 'N:inbox'`, `ref = ''`,
	/// `read_at = until`.
	async fn set_notification_seen(&self, tn_id: TnId, until: Timestamp) -> ClResult<()>;

	/// Delete read-or-archived rows last updated before `read_before` and unread rows last
	/// updated before `unread_before`, never a row whose `ref` action is at status `C`.
	/// Cross-tenant like `cleanup_orphaned_action_tokens`; run only by the nightly
	/// maintenance task. Returns the number of rows deleted.
	async fn prune_notifications(
		&self,
		read_before: Timestamp,
		unread_before: Timestamp,
	) -> ClResult<u64>;

	// Share Entry Management
	//***********************
	// For `resource_type` / `subject_type` 'F' the id is an **entry** id (`entries.entry_id`).

	/// Create a share entry (idempotent on unique constraint)
	async fn create_share_entry(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		created_by: &str,
		entry: &CreateShareEntry,
	) -> ClResult<ShareEntry>;

	/// Delete a share entry by ID
	async fn delete_share_entry(&self, tn_id: TnId, id: i64) -> ClResult<()>;

	/// Update fields of an existing share entry using PATCH semantics.
	/// The update only applies if the row also matches `(resource_type, resource_id)`,
	/// which both prevents cross-resource targeting and removes the need for a
	/// caller-side pre-read. Returns the updated row via SQL `RETURNING`, or
	/// `Error::NotFound` if no row matched.
	async fn update_share_entry(
		&self,
		tn_id: TnId,
		id: i64,
		resource_type: char,
		resource_id: &str,
		opts: &UpdateShareEntryOptions,
	) -> ClResult<ShareEntry>;

	/// List share entries for a resource, newest (`id` DESC) first.
	/// `limit: None` = every row; `after_id` = keyset cursor (only entries with `id < after_id`).
	async fn list_share_entries(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		limit: Option<u32>,
		after_id: Option<i64>,
	) -> ClResult<Vec<ShareEntry>>;

	/// List share entries by subject (reverse lookup), paged like [`Self::list_share_entries`].
	/// If `subject_type` is None, matches all subject types.
	async fn list_share_entries_by_subject(
		&self,
		tn_id: TnId,
		subject_type: Option<char>,
		subject_id: &str,
		limit: Option<u32>,
		after_id: Option<i64>,
	) -> ClResult<Vec<ShareEntry>>;

	/// Check if a subject has share access to a resource
	/// Returns the permission char if access exists, None otherwise
	async fn check_share_access(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		subject_type: char,
		subject_id: &str,
	) -> ClResult<Option<char>>;

	/// Every live entry (`Active`, not trashed) placing content `file_id` (`files.file_id`, a
	/// reference's `ref_file_id`, or `@<f_id>`), managed included, ordered by `e_id`. An `@<f_id>`
	/// also yields its pending entries. Empty for an unknown id or an entry id.
	async fn list_content_entries(&self, tn_id: TnId, file_id: &str) -> ClResult<Vec<FileView>>;

	/// The direct `'U'` shares `id_tag` holds on the active entries of content `file_id`, highest
	/// permission first: `(entry_id, permission)`. One query, for the access union over entries.
	async fn check_content_share_access(
		&self,
		tn_id: TnId,
		file_id: &str,
		id_tag: &str,
	) -> ClResult<Vec<(Box<str>, char)>>;

	/// Read a single share entry by ID (for delete validation)
	async fn read_share_entry(&self, tn_id: TnId, id: i64) -> ClResult<Option<ShareEntry>>;

	// Installed App Management
	//*************************

	/// Install an app package
	async fn install_app(&self, tn_id: TnId, install: &InstallApp) -> ClResult<()>;

	/// Uninstall an app by name and publisher
	async fn uninstall_app(&self, tn_id: TnId, app_name: &str, publisher_tag: &str)
	-> ClResult<()>;

	/// List installed apps, optionally filtered by search term
	async fn list_installed_apps(
		&self,
		tn_id: TnId,
		search: Option<&str>,
	) -> ClResult<Vec<InstalledApp>>;

	/// Standing of `file_id` as the package of an app this tenant has actually installed.
	///
	/// The signal `cloudillo_file::apkg::get_container_content` gates script-capable
	/// HTML on. The `apkg` **preset** is not one: it is a client-chosen URL segment gated
	/// only by the collection-level `check_perm_create`, so anyone who may upload may claim
	/// it. An installed row is written by `install_app` from an `APKG` action's attachment,
	/// which is the curation the preset only implied.
	///
	/// `status = 'A'` only: an inactive row is not an app the tenant is running.
	async fn installed_app_trust(&self, tn_id: TnId, file_id: &str) -> ClResult<AppTrust>;

	// Full-text search
	//******************

	/// Replace every index row of one object atomically: delete the existing
	/// `(obj_tp, obj_id)` rows, then insert `parts`. An empty `parts` slice is
	/// equivalent to [`MetaAdapter::delete_search_object`].
	async fn replace_search_object(
		&self,
		tn_id: TnId,
		obj: &SearchObject<'_>,
		parts: &[SearchPart<'_>],
	) -> ClResult<()>;

	/// Replace the index rows of `(obj_tp, obj_id)` from the source row's own ACL.
	///
	/// `obj_tp` selects the source table — `'F'` files, `'P'` profiles, `'A'`
	/// actions — and the adapter derives `content_type`, `upstream_tag` (profiles and
	/// actions only), `visibility`, `root_id` and `created_at` from that row, so the index and its
	/// source can never disagree about who may see it. Only `title`, `body`, `tags`
	/// and the part addressing come from the caller.
	///
	/// `parts` is the object's **whole** index content and replaces every row it has, in
	/// one transaction. At most one part carries an empty `part_id` — the whole-object row,
	/// whose `part_kind` is derived and whose `parent_part`/`anchor_id` are rejected rather
	/// than dropped silently — followed by any number with a non-empty one. A part absent
	/// from `parts` is deleted, which makes "no longer published" a real operation.
	///
	/// Only `'F'` may carry non-empty `part_id`s: a static file's addressable pieces — a
	/// site container's published pages, a PDF's pages — indexed on write, as against the
	/// `'D'` rows a live document's rules engine produces through
	/// [`MetaAdapter::replace_search_object`]. One indexer pass produces both a file's
	/// global metadata and its parts, so they arrive as one slice rather than from two
	/// writers that could disagree about whether the object exists.
	///
	/// An empty `parts` deletes every row of the object, and so does a non-empty one whose
	/// source row has meanwhile vanished. For `'F'` the call also refreshes the ACL columns
	/// of the file's deep `'D'` rows, and drops them when the file is gone.
	///
	/// `fts_cl` selects the index route as [`SearchObject::fts_cl`] does; flipping
	/// it for an existing object only takes effect through a full reindex.
	async fn replace_search_row(
		&self,
		tn_id: TnId,
		obj_tp: char,
		obj_id: &str,
		parts: &[SearchPart<'_>],
		fts_cl: bool,
	) -> ClResult<()>;

	/// The object's stored text, if any of `part_ids` is present on it.
	///
	/// `Some((matched_part_id, body))` — which stamp matched, and what the whole-object
	/// row (`part_id = ''`) holds; `body` is `None` when that row stores no text, which
	/// is a real answer, not a miss (the contentless `fts_cl` route stores every body as
	/// NULL). `None` means no stamp matched at all.
	///
	/// One statement for both questions: `cloudillo_search::objects::pdf_body` asks
	/// "has this exact extraction already run, and what did it produce" once per PDF per
	/// index run, and probing then re-reading would be two round trips for one answer.
	async fn read_search_cached_body(
		&self,
		tn_id: TnId,
		obj_tp: char,
		obj_id: &str,
		part_ids: &[&str],
	) -> ClResult<Option<(String, Option<String>)>>;

	/// Remove every index row of one object.
	async fn delete_search_object(&self, tn_id: TnId, obj_tp: char, obj_id: &str) -> ClResult<()>;

	/// Drop the **deep** `'D'` index rows of one content type — used when a
	/// format manifest's index rules change and the parts they produced must be
	/// rebuilt.
	///
	/// The whole-object `'F'` rows are server-owned — a file name and a tag list —
	/// and outlive any manifest, so they are left in place: dropping them would
	/// make every such file unfindable by name until the next weekly sweep.
	async fn delete_deep_search_by_content_type(
		&self,
		tn_id: TnId,
		content_type: &str,
	) -> ClResult<()>;

	/// Delete the whole-object index rows of one tenant whose source row is gone.
	///
	/// Not a rebuild: what an object contributes is decided in Rust and written
	/// through [`MetaAdapter::replace_search_row`], so all SQL can catch is a
	/// source row hard-deleted without its index row going with it. Deep `'D'`
	/// rows are not touched.
	async fn reap_search_orphans(&self, tn_id: TnId) -> ClResult<()>;

	/// Merge the search indexes' segments. `full` runs the exhaustive pass, worth
	/// its cost only after a bulk rebuild. Defaults to a no-op: an adapter whose
	/// index needs no compaction — or has none — implements nothing.
	///
	/// Both indexes are database-wide, not per tenant, so this takes no `TnId`
	/// and must be called once per sweep rather than once per tenant.
	async fn optimize_search_index(&self, full: bool) -> ClResult<()> {
		let _ = full;
		Ok(())
	}

	/// Checkpoint, analyse, and — only if at least `min_free_pct` percent of
	/// pages are free — rewrite the database to give the space back to the
	/// filesystem.
	///
	/// The gate exists because the rewrite holds the single write connection for
	/// its whole duration. Defaults to reclaiming nothing and reporting an
	/// all-zero [`SpaceReport`].
	async fn reclaim_space(&self, min_free_pct: i64) -> ClResult<SpaceReport> {
		let _ = min_free_pct;
		Ok(SpaceReport::default())
	}

	/// Run a full-text query. Results are relevance-ordered, so pagination is
	/// `limit`/`offset` rather than the keyset cursor used elsewhere.
	async fn search(&self, tn_id: TnId, opts: &SearchOptions) -> ClResult<Vec<SearchRow>>;

	/// How many rows [`MetaAdapter::search`] would match for the same `opts`,
	/// ignoring `limit` and `offset` — a relevance ordering gives pagination no
	/// other has-more signal to anchor on.
	///
	/// Counted with the same SQL filters as `search`, and therefore *before* the
	/// handler's ABAC post-filter: for a scoped token it is an upper bound.
	async fn count_search(&self, tn_id: TnId, opts: &SearchOptions) -> ClResult<i64>;

	// Per-tenant subsystem state
	//****************************

	/// Read one opaque per-tenant value written by a subsystem.
	///
	/// Distinct from `read_setting`: a setting is user-facing, registered,
	/// validated and shown in the admin UI; this is a subsystem's own bookkeeping
	/// (a watermark, a schema revision) that no operator should see or change.
	async fn read_tenant_data(&self, tn_id: TnId, name: &str) -> ClResult<Option<Box<str>>>;

	/// Write, or with `value = None` delete, one such value.
	async fn write_tenant_data(&self, tn_id: TnId, name: &str, value: Option<&str>)
	-> ClResult<()>;

	// Document format manifests
	//**************************

	/// Read the manifest claiming `content_type`, if any.
	async fn read_doc_format(&self, tn_id: TnId, content_type: &str)
	-> ClResult<Option<DocFormat>>;

	/// List every active manifest of this tenant.
	async fn list_doc_formats(&self, tn_id: TnId) -> ClResult<Vec<DocFormat>>;

	/// Create or update a manifest. Callers must enforce the claim rule first.
	async fn upsert_doc_format(&self, tn_id: TnId, fmt: &UpsertDocFormat<'_>) -> ClResult<()>;

	/// Remove a manifest.
	async fn delete_doc_format(&self, tn_id: TnId, content_type: &str) -> ClResult<()>;

	// Site builder
	//**************

	/// Read the tenant's site record; `None` when no site has been configured.
	async fn read_site(&self, tn_id: TnId) -> ClResult<Option<Site>>;

	/// Create the tenant's site record if it is missing and apply `site` to it.
	/// A patch, not a full assignment — see [`UpsertSite`].
	async fn upsert_site(&self, tn_id: TnId, site: &UpsertSite<'_>) -> ClResult<()>;

	/// Read one document's site binding.
	async fn read_site_doc(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<Option<SiteDoc>>;

	/// Read the binding serving `mount_path`. `UNIQUE (tn_id, mount_path)` is what
	/// makes "at most one" true here rather than "whichever row comes back first".
	async fn read_site_doc_by_mount(
		&self,
		tn_id: TnId,
		mount_path: &str,
	) -> ClResult<Option<SiteDoc>>;

	/// Read the binding whose **published** container is currently served at
	/// `mount_path`.
	///
	/// Distinct from [`Self::read_site_doc_by_mount`], which reads the *configured* path:
	/// repathing a published document leaves `published_mount_path` where it was, so the
	/// two columns can differ and only this one answers "what is served here now".
	///
	/// No unique index backs this column — a duplicate is exactly what the publish endpoint
	/// uses this call to refuse — so the adapter returns the lowest `doc_file_id` of a
	/// duplicate set, making the answer deterministic.
	async fn read_site_doc_by_published_mount(
		&self,
		tn_id: TnId,
		mount_path: &str,
	) -> ClResult<Option<SiteDoc>>;

	/// Every document participating in this tenant's site, ordered by mount path.
	async fn list_site_docs(&self, tn_id: TnId) -> ClResult<Vec<SiteDoc>>;

	/// Bind a document at its mount path and make the given container the one
	/// served, demoting the row's current `published_file_id` to
	/// `previous_file_id` in the same statement — read-modify-write in a handler
	/// would race two concurrent publishes of the same document.
	///
	/// The displaced `previous_file_id` loses its last reference here, which is
	/// what makes retention free: the file GC reaps it on its next sweep.
	async fn publish_site_doc(&self, tn_id: TnId, publish: &PublishSiteDoc<'_>) -> ClResult<()>;

	/// Swap the row's two generation columns, putting `previous_file_id` back in
	/// service and demoting the container that was live. `Ok(false)` means there
	/// was nothing to roll back — no row, or a row that has only ever been
	/// published once.
	///
	/// One statement for the same reason [`Self::publish_site_doc`] is: a
	/// read-modify-write would let a concurrent publish and rollback read the same pair and
	/// lose a generation. The swap is symmetric, so it is its own inverse.
	///
	/// Neither container is unreferenced afterwards, so nothing becomes reapable.
	async fn rollback_site_doc(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<bool>;

	/// Create or repath one document's mount row without touching either
	/// generation column. This is the settings page's write, and it is what makes
	/// a row exist before the document has ever published.
	async fn upsert_site_mount(&self, tn_id: TnId, mount: &UpsertSiteMount<'_>) -> ClResult<()>;

	/// Remove a document from the site entirely. `Ok(false)` when there was no
	/// such row.
	///
	/// Unconditional: a published row goes too, and its two generations lose their last
	/// reference exactly as a displaced generation does on publish — `GcTask` reaps them.
	/// Refusing would leave a published document permanently unremovable, since nothing in
	/// the site API unpublishes one.
	async fn delete_site_mount(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<bool>;

	// Address book / contact management
	//***********************************

	/// Create a new address book collection.
	async fn create_address_book(
		&self,
		tn_id: TnId,
		name: &str,
		description: Option<&str>,
	) -> ClResult<AddressBook>;

	/// List all address books for a tenant.
	async fn list_address_books(&self, tn_id: TnId) -> ClResult<Vec<AddressBook>>;

	/// Read a single address book by id.
	async fn get_address_book(&self, tn_id: TnId, ab_id: u64) -> ClResult<Option<AddressBook>>;

	/// Look up an address book by its name (for CardDAV path routing).
	async fn get_address_book_by_name(
		&self,
		tn_id: TnId,
		name: &str,
	) -> ClResult<Option<AddressBook>>;

	/// Patch an address book's metadata.
	async fn update_address_book(
		&self,
		tn_id: TnId,
		ab_id: u64,
		patch: &UpdateAddressBookData,
	) -> ClResult<()>;

	/// Delete an address book (and all its contacts).
	async fn delete_address_book(&self, tn_id: TnId, ab_id: u64) -> ClResult<()>;

	/// List + search contacts. When `ab_id` is `Some`, scopes to that book (cursor
	/// is c_id-ordered). When `None`, queries across all books sorted by name.
	async fn list_contacts(
		&self,
		tn_id: TnId,
		ab_id: Option<u64>,
		opts: &ListContactOptions,
	) -> ClResult<Vec<ContactView>>;

	/// Read a single contact (including vCard blob) by UID.
	async fn get_contact(&self, tn_id: TnId, ab_id: u64, uid: &str) -> ClResult<Option<Contact>>;

	/// Insert or update a contact (keyed by UID). Also bumps the address book's ctag.
	/// Returns the new etag.
	async fn upsert_contact(
		&self,
		tn_id: TnId,
		ab_id: u64,
		uid: &str,
		vcard: &str,
		etag: &str,
		extracted: &ContactExtracted,
	) -> ClResult<Box<str>>;

	/// Soft-delete a contact (sets `deleted_at`), leaving a tombstone row for CardDAV sync.
	/// Also bumps the address book's ctag.
	async fn delete_contact(&self, tn_id: TnId, ab_id: u64, uid: &str) -> ClResult<()>;

	/// Fetch multiple contacts by UID — for CardDAV `addressbook-multiget` REPORT.
	async fn get_contacts_by_uids(
		&self,
		tn_id: TnId,
		ab_id: u64,
		uids: &[&str],
	) -> ClResult<Vec<Contact>>;

	/// Return live + tombstone entries for CardDAV `sync-collection` REPORT.
	/// `since` is the sync token's timestamp; `None` means full sync.
	/// `limit` caps the number of rows returned; callers supply their own hard ceiling
	/// to keep responses bounded. `None` means no client-supplied limit — callers should
	/// still pass their server-side ceiling.
	async fn list_contacts_since(
		&self,
		tn_id: TnId,
		ab_id: u64,
		since: Option<Timestamp>,
		limit: Option<u32>,
	) -> ClResult<Vec<ContactSyncEntry>>;

	// Calendar / calendar-object management (CalDAV + JSON REST)
	//************************************************************

	/// Create a new calendar collection.
	async fn create_calendar(&self, tn_id: TnId, input: &CreateCalendarData) -> ClResult<Calendar>;

	/// List all calendars for a tenant.
	async fn list_calendars(&self, tn_id: TnId) -> ClResult<Vec<Calendar>>;

	/// Read a single calendar by id.
	async fn get_calendar(&self, tn_id: TnId, cal_id: u64) -> ClResult<Option<Calendar>>;

	/// Look up a calendar by its name (for CalDAV path routing).
	async fn get_calendar_by_name(&self, tn_id: TnId, name: &str) -> ClResult<Option<Calendar>>;

	/// Patch a calendar's metadata.
	async fn update_calendar(
		&self,
		tn_id: TnId,
		cal_id: u64,
		patch: &UpdateCalendarData,
	) -> ClResult<()>;

	/// Delete a calendar (and all its objects).
	async fn delete_calendar(&self, tn_id: TnId, cal_id: u64) -> ClResult<()>;

	/// List + search calendar objects within a calendar. Excludes soft-deleted rows.
	async fn list_calendar_objects(
		&self,
		tn_id: TnId,
		cal_id: u64,
		opts: &ListCalendarObjectOptions,
	) -> ClResult<Vec<CalendarObjectView>>;

	/// Read a single calendar object (including iCalendar blob) by UID.
	/// Returns the master row; recurrence-override rows live under the same UID but distinct
	/// `recurrence_id` and are not merged here.
	async fn get_calendar_object(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
	) -> ClResult<Option<CalendarObject>>;

	/// Read a single recurrence-override row keyed by `(uid, recurrence_id)`.
	async fn get_calendar_object_override(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Timestamp,
	) -> ClResult<Option<CalendarObject>>;

	/// List all non-deleted recurrence-override rows for a given master UID.
	async fn list_calendar_object_overrides(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
	) -> ClResult<Vec<CalendarObject>>;

	/// Soft-delete a single recurrence-override row (leaves the master untouched).
	async fn delete_calendar_object_override(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Timestamp,
	) -> ClResult<()>;

	/// Insert or update a calendar object (keyed by UID). Also bumps the calendar's ctag.
	/// Returns the new etag. The `extracted.recurrence_id` selects which row is written — the
	/// master row has `None`, recurrence overrides carry their own timestamp.
	async fn upsert_calendar_object(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		ical: &str,
		etag: &str,
		extracted: &CalendarObjectExtracted,
	) -> ClResult<Box<str>>;

	/// Soft-delete a calendar object by UID (sets `deleted_at` on all rows sharing that UID),
	/// leaving tombstones for CalDAV sync. Also bumps the calendar's ctag.
	async fn delete_calendar_object(&self, tn_id: TnId, cal_id: u64, uid: &str) -> ClResult<()>;

	/// Atomically split a recurring series at `split_at`:
	///   1. Upsert the existing master (typically with a truncated RRULE) using the
	///      caller-supplied ical / etag / extracted projection.
	///   2. Soft-delete every override row whose `recurrence_id >= split_at`.
	///   3. Insert the tail as a new master under its own UID.
	///   4. Bump the calendar's ctag once for the whole fork.
	///
	/// The whole operation runs in a single transaction; on any error the caller sees the
	/// original series unchanged. Returns the stored etags of the master and the tail,
	/// in that order.
	async fn split_calendar_object_series(
		&self,
		tn_id: TnId,
		cal_id: u64,
		master: CalendarObjectWrite<'_>,
		tail: CalendarObjectWrite<'_>,
		split_at: Timestamp,
	) -> ClResult<(Box<str>, Box<str>)>;

	/// Fetch multiple calendar objects by UID — for CalDAV `calendar-multiget` REPORT.
	async fn get_calendar_objects_by_uids(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uids: &[&str],
	) -> ClResult<Vec<CalendarObject>>;

	/// Return live + tombstone entries for CalDAV `sync-collection` REPORT.
	/// `since` is the sync token's timestamp; `None` means full sync.
	async fn list_calendar_objects_since(
		&self,
		tn_id: TnId,
		cal_id: u64,
		since: Option<Timestamp>,
		limit: Option<u32>,
	) -> ClResult<Vec<CalendarObjectSyncEntry>>;

	/// Return calendar objects overlapping a time range — for CalDAV `calendar-query` REPORT.
	/// Semantics are deliberately loose (superset): any object whose master `dtstart` is ≤ `end`
	/// AND (`rrule` is set OR `dtend` is ≥ `start` OR `dtend IS NULL`) is returned. Clients
	/// expand recurrence locally. A `None` component lists both VEVENT and VTODO.
	async fn query_calendar_objects_in_range(
		&self,
		tn_id: TnId,
		cal_id: u64,
		component: Option<&str>,
		start: Option<Timestamp>,
		end: Option<Timestamp>,
	) -> ClResult<Vec<CalendarObject>>;

	/// Store the next VALARM fire time of one calendar object row — the master when
	/// `recurrence_id` is `None`, else that override. `None` is stored as `0`: evaluated, nothing
	/// pending (NULL means never evaluated, which is what the backfill picks up).
	async fn set_calendar_next_alarm(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Option<Timestamp>,
		next_alarm_at: Option<Timestamp>,
	) -> ClResult<()>;

	/// `set_calendar_next_alarm`, but only while the stored value is still `expected`
	/// (`None` = stored 0). Returns whether the row was updated.
	async fn replace_calendar_next_alarm(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Option<Timestamp>,
		expected: Option<Timestamp>,
		next_alarm_at: Option<Timestamp>,
	) -> ClResult<bool>;

	/// Cross-tenant: up to `limit` live rows with a pending alarm at or before `before`, earliest
	/// first. Returns `Vec<(tn_id, cal_id, uid, recurrence_id, next_alarm_at)>`, the last being
	/// the stored value (for `replace_calendar_next_alarm`).
	async fn list_due_calendar_alarms(
		&self,
		before: Timestamp,
		limit: u32,
	) -> ClResult<Vec<(TnId, u64, Box<str>, Option<Timestamp>, Timestamp)>>;

	/// Cross-tenant: up to `limit` live VEVENT rows whose blob has a VALARM but whose
	/// `next_alarm_at` was never evaluated (NULL). Returns `Vec<(tn_id, cal_id, uid, recurrence_id)>`.
	async fn list_calendar_objects_needing_alarm_backfill(
		&self,
		limit: u32,
	) -> ClResult<Vec<(TnId, u64, Box<str>, Option<Timestamp>)>>;

	// Channel management
	//*******************

	/// List all channels of a tenant.
	async fn list_channels(&self, tn_id: TnId) -> ClResult<Vec<Channel>>;

	/// Read one channel by bare name. `Error::NotFound` if absent.
	async fn read_channel(&self, tn_id: TnId, name: &str) -> ClResult<Channel>;

	/// Create a channel. `created_at` / `updated_at` are stamped by the DB.
	async fn create_channel(&self, tn_id: TnId, channel: &Channel) -> ClResult<()>;

	/// Update a channel's mutable fields. `Error::NotFound` if absent.
	async fn update_channel(
		&self,
		tn_id: TnId,
		name: &str,
		data: &UpdateChannelData,
	) -> ClResult<()>;

	/// Delete a channel and its roster rows. Entity `channel` columns stay stamped.
	async fn delete_channel(&self, tn_id: TnId, name: &str) -> ClResult<()>;

	/// Live entries in drive `channel` (absolute): root entries and their folder subtrees,
	/// excluding trash and managed entries.
	async fn count_channel_entries(&self, tn_id: TnId, channel: &str) -> ClResult<u32>;

	/// Roster of a channel (id_tags).
	async fn list_channel_members(&self, tn_id: TnId, name: &str) -> ClResult<Vec<Box<str>>>;

	/// Add a roster row (idempotent).
	async fn add_channel_member(&self, tn_id: TnId, name: &str, id_tag: &str) -> ClResult<()>;

	/// Remove a roster row (no-op if absent).
	async fn remove_channel_member(&self, tn_id: TnId, name: &str, id_tag: &str) -> ClResult<()>;

	/// Bare names of the channels `id_tag` is rostered in.
	async fn list_member_channels(&self, tn_id: TnId, id_tag: &str) -> ClResult<Vec<Box<str>>>;

	// Partner edges
	//**************

	/// Replace all edges of `community` with `partners`, in one transaction.
	async fn replace_partner_edges(
		&self,
		tn_id: TnId,
		community: &str,
		partners: &[Box<str>],
	) -> ClResult<()>;

	/// Insert one edge; a no-op if it exists.
	async fn upsert_partner_edge(
		&self,
		tn_id: TnId,
		community: &str,
		partner: &str,
	) -> ClResult<()>;

	/// Delete one edge; a no-op if absent.
	async fn delete_partner_edge(
		&self,
		tn_id: TnId,
		community: &str,
		partner: &str,
	) -> ClResult<()>;

	/// Delete every edge of `community`.
	async fn delete_partner_edges_of(&self, tn_id: TnId, community: &str) -> ClResult<()>;

	/// Delete the edges of every community not in `communities` (ex-memberships).
	async fn delete_partner_edges_except(
		&self,
		tn_id: TnId,
		communities: &[Box<str>],
	) -> ClResult<()>;

	/// All edges of a tenant.
	async fn list_partner_edges(&self, tn_id: TnId) -> ClResult<Vec<PartnerEdge>>;

	// Profile badges
	//****************

	/// Replace all badge rows of profile `id_tag` with `rows` (their index is the display
	/// order), in one transaction. Rows must be unique per `(community, slot)`.
	async fn replace_profile_badges(
		&self,
		tn_id: TnId,
		id_tag: &str,
		rows: &[ProfileBadgeRow],
	) -> ClResult<()>;

	/// The profiles holding any badge row (verified or index) from `community`.
	async fn list_profile_badge_holders(
		&self,
		tn_id: TnId,
		community: &str,
	) -> ClResult<Vec<Box<str>>>;

	/// Displayable badges of `id_tags`, keyed by id_tag: verified rows, unexpired, from a
	/// community profile this tenant is connected to or follows (status none/Active/Muted),
	/// in display order. Profiles with none are absent.
	async fn list_profile_badges_for(
		&self,
		tn_id: TnId,
		id_tags: &[&str],
	) -> ClResult<HashMap<Box<str>, Vec<crate::types::BadgeView>>>;

	/// Write a consistent online copy of this store into the existing directory `dest`.
	/// Writes `meta.db` (SQLite `VACUUM INTO`).
	async fn snapshot(&self, dest: &std::path::Path) -> ClResult<crate::snapshot::SnapshotPart>;

	/// Upper estimate of the memory this store's page caches use, in bytes.
	///
	/// Defaults to `None`, for a backend that cannot tell.
	fn page_cache_estimate(&self) -> Option<u64> {
		None
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_doc_schema_range_rule() {
		for (store_tp, doc, min, ok) in [
			(Some("CRDT"), Some(2), Some(1), true),
			(Some("CRDT"), Some(0), Some(0), true),
			(Some("CRDT"), Some(1000), Some(1000), true),
			(Some("CRDT"), None, None, false),
			(Some("CRDT"), Some(2), None, false),
			(Some("CRDT"), None, Some(1), false),
			(Some("CRDT"), Some(1), Some(2), false),
			(Some("CRDT"), Some(2), Some(-1), false),
			(Some("CRDT"), Some(-1), Some(-1), false),
			(Some("CRDT"), Some(1001), Some(0), false),
			(Some("RTDB"), None, None, true),
			(Some("RTDB"), Some(2), Some(1), false),
			(Some("RTDB"), None, Some(1), false),
			(None, None, None, true),
			(None, Some(2), Some(1), false),
		] {
			let res = check_doc_schema_range(store_tp, doc, min);
			assert_eq!(res.is_ok(), ok, "{store_tp:?} {doc:?} {min:?}: {res:?}");
		}
	}

	#[test]
	fn patch_reader_state_tolerant() {
		let p: PatchReaderState =
			serde_json::from_str(r#"{"pinned":true,"futureField":1}"#).expect("tolerant");
		assert_eq!(p.pinned, Patch::Value(true));
		assert!(serde_json::from_str::<PatchReaderState>(r#"{"readAt":null}"#).is_err());
	}

	#[test]
	fn test_list_file_options_tolerant() {
		let mut opts: ListFileOptions =
			serde_urlencoded::from_str("status=archived&futureParam=1").expect("tolerant");
		opts.apply_include();
		assert!(opts.status.is_none());
		assert!(opts.status_unknown);
		assert!(!opts.sweep_all);
		let mut opts: ListFileOptions = serde_urlencoded::from_str("status=deleted").expect("ok");
		opts.apply_include();
		assert!(matches!(opts.status, Some(FileStatus::Deleted)));
		assert!(!opts.status_unknown);
	}

	#[test]
	fn test_affects_search_index_hidden() {
		let opts = UpdateFileOptions { hidden: Patch::Value(true), ..Default::default() };
		assert!(opts.affects_search_index());

		let opts = UpdateFileOptions::default();
		assert!(!opts.affects_search_index());
	}

	#[test]
	fn test_deserialize_list_action_options_with_multiple_statuses() {
		let query = "status=confirmation,rejected&type=POST,REPLY";
		let opts: ListActionOptions =
			serde_urlencoded::from_str(query).expect("should deserialize");

		assert!(opts.status.is_some());
		let statuses = opts.status.expect("status should be Some");
		assert_eq!(statuses.len(), 2);
		assert_eq!(statuses[0].as_str(), "C");
		assert_eq!(statuses[1].as_str(), "X");

		assert!(opts.typ.is_some());
		let types = opts.typ.expect("type should be Some");
		assert_eq!(types.len(), 2);
		assert_eq!(types[0].as_str(), "POST");
		assert_eq!(types[1].as_str(), "REPLY");
	}

	#[test]
	fn test_deserialize_list_action_options_without_status() {
		let query = "issuerIdTag=alice";
		let opts: ListActionOptions =
			serde_urlencoded::from_str(query).expect("should deserialize");

		assert!(opts.status.is_none());
		assert!(opts.typ.is_none());
		assert_eq!(opts.issuer.as_deref(), Some("alice"));
	}

	#[test]
	fn test_deserialize_list_action_options_single_status() {
		let query = "status=confirmation";
		let opts: ListActionOptions =
			serde_urlencoded::from_str(query).expect("should deserialize");

		assert!(opts.status.is_some());
		let statuses = opts.status.expect("status should be Some");
		assert_eq!(statuses.len(), 1);
		assert_eq!(statuses[0].as_str(), "C");
	}

	#[test]
	fn test_deserialize_list_action_options_audience_type() {
		let opts: ListActionOptions = serde_urlencoded::from_str("audienceType=personal")
			.expect("should deserialize personal");
		assert!(matches!(opts.audience_type, Some(AudienceType::Personal)));

		let opts: ListActionOptions = serde_urlencoded::from_str("audienceType=community")
			.expect("should deserialize community");
		assert!(matches!(opts.audience_type, Some(AudienceType::Community)));

		let opts: ListActionOptions =
			serde_urlencoded::from_str("issuerIdTag=alice").expect("should deserialize");
		assert!(opts.audience_type.is_none());

		let res: Result<ListActionOptions, _> = serde_urlencoded::from_str("audienceType=garbage");
		assert!(res.is_err(), "garbage audienceType should error");
	}

	#[test]
	fn test_deserialize_list_action_options_multi_visibility() {
		let opts: ListActionOptions = serde_urlencoded::from_str("visibility=followers,connected")
			.expect("should deserialize");
		let v = opts.visibility.expect("visibility should be Some");
		assert_eq!(v.len(), 2);
		assert_eq!(v[0].as_str(), "F");
		assert_eq!(v[1].as_str(), "C");

		let opts: ListActionOptions =
			serde_urlencoded::from_str("visibility=public").expect("should deserialize");
		let v = opts.visibility.expect("visibility should be Some");
		assert_eq!(v.len(), 1);
		assert_eq!(v[0].as_str(), "P");

		let opts: ListActionOptions =
			serde_urlencoded::from_str("issuerIdTag=alice").expect("should deserialize");
		assert!(opts.visibility.is_none());
	}

	#[test]
	fn test_deserialize_list_action_options_visibility_rejects_direct_and_letters() {
		// `direct` (NULL) is no filter value; the old letter codes are no words.
		for q in ["visibility=direct,followers", "visibility=D,F", "visibility=P", "status=C"] {
			let res: Result<ListActionOptions, _> = serde_urlencoded::from_str(q);
			assert!(res.is_err(), "{q} should be refused");
		}
	}

	#[test]
	fn test_deserialize_list_file_options_new_filters() {
		let opts: ListFileOptions = serde_urlencoded::from_str(
			"recursive=true&tags=a,%20b&access=people,link&openedAfter=2023-11-14T22:13:20Z\
			 &modifiedAfter=2024-01-01T00:00:00Z&modifiedBefore=2027-01-15T08:00:00Z&include=parent,path,folders",
		)
		.expect("should deserialize");
		assert!(opts.recursive);
		assert_eq!(opts.tags, Some(vec!["a".to_string(), "b".to_string()]));
		assert_eq!(opts.access, Some(vec!["people".to_string(), "link".to_string()]));
		assert_eq!(opts.opened_since.map(|t| t.0), Some(1_700_000_000));
		assert_eq!(opts.modified_after.map(|t| t.0), Some(1_704_067_200));
		assert_eq!(opts.modified_before.map(|t| t.0), Some(1_800_000_000));
		let mut opts = opts;
		opts.apply_include();
		assert!(opts.with_parent && opts.with_path && opts.include_folders);

		let res: Result<ListFileOptions, _> = serde_urlencoded::from_str("openedAfter=yesterday");
		assert!(res.is_err(), "garbage openedAfter should error");
		let res: Result<ListFileOptions, _> = serde_urlencoded::from_str("openedAfter=1700000000");
		assert!(res.is_err(), "unix seconds are refused");

		let opts: ListFileOptions =
			serde_urlencoded::from_str("openedAfter=&modifiedAfter=2024-01-01T02:00:00%2B02:00")
				.expect("should deserialize");
		assert!(opts.opened_since.is_none(), "empty openedAfter is no filter");
		assert_eq!(opts.modified_after.map(|t| t.0), Some(1_704_067_200));
		let opts: ListFileOptions =
			serde_urlencoded::from_str("openedAfter=%202023-11-14T22:13:20Z%20")
				.expect("should deserialize");
		assert_eq!(opts.opened_since.map(|t| t.0), Some(1_700_000_000));
	}

	#[test]
	fn test_broken_reason_as_str_matches_serde() {
		for reason in [BrokenReason::Deleted, BrokenReason::Revoked] {
			let via_serde = serde_json::to_value(reason)
				.expect("serialize")
				.as_str()
				.expect("string variant")
				.to_string();
			assert_eq!(reason.as_str(), via_serde, "as_str diverged from serde for {:?}", reason);
		}
	}
}

// vim: ts=4
