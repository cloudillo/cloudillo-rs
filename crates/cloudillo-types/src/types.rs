// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Common types used throughout the Cloudillo platform.

use crate::abac::AttrSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_with::skip_serializing_none;
use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

// TnId //
//******//
//pub type TnId = u32;
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TnId(pub u32);

impl std::fmt::Display for TnId {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}", self.0)
	}
}

/// Tenant 0: the node itself rather than any one of its tenants. Two roles, one id.
///
/// As a **blob store** it holds one copy for the whole node of a Public or Verified
/// federated attachment, rather than one per tenant. `cloudillo_file::sync` writes there
/// when `file.shared_blob_store_enabled`, and records it on the per-tenant
/// `file_variants` row as `global = true`; `blob_adapter::BlobRef::variant` is what reads
/// that column back and routes to the right store.
///
/// As a **scope** it is what node-wide settings and vars are read and written against —
/// `SettingScope::Global` resolves here, and a tenant row of the same key overrides it.
pub const SHARED_TN: TnId = TnId(0);

/// Federation protocol version this node speaks, advertised as `protocolVersion` in `/api/me`
/// and `/api/me/full`. Bump on a breaking federation change.
pub const PROTOCOL_VERSION: u32 = 1;

// Timestamp //
//***********//
//pub type Timestamp = u32;
#[derive(Clone, Copy, Debug, Default)]
pub struct Timestamp(pub i64);

impl Timestamp {
	pub fn now() -> Timestamp {
		let res = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
		Timestamp(res.as_secs().cast_signed())
	}

	pub fn from_now(delta: i64) -> Timestamp {
		let res = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
		Timestamp(res.as_secs().cast_signed() + delta)
	}

	/// Add seconds to this timestamp
	pub fn add_seconds(&self, seconds: i64) -> Timestamp {
		Timestamp(self.0 + seconds)
	}

	/// Format as ISO 8601 string (e.g. "2024-01-15T12:00:00Z")
	pub fn to_iso_string(&self) -> String {
		use chrono::{DateTime, SecondsFormat};
		DateTime::from_timestamp(self.0, 0)
			.unwrap_or_default()
			.to_rfc3339_opts(SecondsFormat::Secs, true)
	}
}

impl std::fmt::Display for Timestamp {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}", self.0)
	}
}

impl std::cmp::PartialEq for Timestamp {
	fn eq(&self, other: &Self) -> bool {
		self.0 == other.0
	}
}

impl std::cmp::PartialOrd for Timestamp {
	fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
		Some(self.cmp(other))
	}
}

impl std::cmp::Eq for Timestamp {}

impl std::cmp::Ord for Timestamp {
	fn cmp(&self, other: &Self) -> std::cmp::Ordering {
		self.0.cmp(&other.0)
	}
}

impl Serialize for Timestamp {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::Serializer,
	{
		serializer.serialize_i64(self.0)
	}
}

impl<'de> Deserialize<'de> for Timestamp {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: serde::Deserializer<'de>,
	{
		use serde::de::{Error, Visitor};

		struct TimestampVisitor;

		impl Visitor<'_> for TimestampVisitor {
			type Value = Timestamp;

			fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
				write!(f, "an integer timestamp or ISO 8601 string")
			}

			fn visit_i64<E: Error>(self, v: i64) -> Result<Self::Value, E> {
				Ok(Timestamp(v))
			}

			fn visit_u64<E: Error>(self, v: u64) -> Result<Self::Value, E> {
				Ok(Timestamp(v.cast_signed()))
			}

			fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
				use chrono::DateTime;
				DateTime::parse_from_rfc3339(v)
					.map(|dt| Timestamp(dt.timestamp()))
					.map_err(|_| E::custom("invalid ISO 8601 timestamp"))
			}
		}

		deserializer.deserialize_any(TimestampVisitor)
	}
}

// ApiTime //
//*********//
/// A point in time as the REST/WS surface carries it: (de)serializes **only** as an RFC3339
/// string (UTC, second precision on output; `Z` or any offset accepted on input). Integers are
/// rejected. Internally Unix seconds, like [`Timestamp`], which stays the type for storage,
/// scheduler payloads and JWT claims.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiTime(pub i64);

impl ApiTime {
	pub fn now() -> ApiTime {
		Timestamp::now().into()
	}

	/// Format as RFC3339 UTC (e.g. "2024-01-15T12:00:00Z"), same as the wire form
	pub fn to_iso_string(&self) -> String {
		Timestamp(self.0).to_iso_string()
	}
}

impl From<Timestamp> for ApiTime {
	fn from(ts: Timestamp) -> Self {
		ApiTime(ts.0)
	}
}

impl From<ApiTime> for Timestamp {
	fn from(t: ApiTime) -> Self {
		Timestamp(t.0)
	}
}

impl std::fmt::Display for ApiTime {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(&self.to_iso_string())
	}
}

impl Serialize for ApiTime {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(&self.to_iso_string())
	}
}

impl<'de> Deserialize<'de> for ApiTime {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		use serde::de::{Error, Visitor};

		struct ApiTimeVisitor;

		impl Visitor<'_> for ApiTimeVisitor {
			type Value = ApiTime;

			fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
				write!(f, "an RFC3339 timestamp string")
			}

			fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
				chrono::DateTime::parse_from_rfc3339(v)
					.map(|dt| ApiTime(dt.timestamp()))
					.map_err(|_| E::custom("invalid RFC3339 timestamp"))
			}
		}

		deserializer.deserialize_str(ApiTimeVisitor)
	}
}

// Patch<T> - For PATCH semantics //
//**********************************//
/// Represents a field in a PATCH request with three states:
/// - `Undefined`: Field not present in JSON - don't change existing value
/// - `Null`: Field present with null value - set to NULL in database
/// - `Value(T)`: Field present with value - update to this value
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Patch<T> {
	/// Field not present in request - no change
	#[default]
	Undefined,
	/// Field present with null value - delete/set to NULL
	Null,
	/// Field present with value - update to this value
	Value(T),
}

impl<T> Patch<T> {
	/// Returns true if this is `Undefined`
	pub fn is_undefined(&self) -> bool {
		matches!(self, Patch::Undefined)
	}

	/// Returns true if this is `Null`
	pub fn is_null(&self) -> bool {
		matches!(self, Patch::Null)
	}

	/// Returns true if this is `Value(_)`
	pub fn is_value(&self) -> bool {
		matches!(self, Patch::Value(_))
	}

	/// Returns the value if `Value`, otherwise None
	pub fn value(&self) -> Option<&T> {
		match self {
			Patch::Value(v) => Some(v),
			_ => None,
		}
	}

	/// Converts to Option: Undefined -> None, Null -> Some(None), Value(v) -> Some(Some(v))
	pub fn as_option(&self) -> Option<Option<&T>> {
		match self {
			Patch::Undefined => None,
			Patch::Null => Some(None),
			Patch::Value(v) => Some(Some(v)),
		}
	}

	/// Maps a `Patch<T>` to `Patch<U>` by applying a function to the contained value
	pub fn map<U, F>(self, f: F) -> Patch<U>
	where
		F: FnOnce(T) -> U,
	{
		match self {
			Patch::Undefined => Patch::Undefined,
			Patch::Null => Patch::Null,
			Patch::Value(v) => Patch::Value(f(v)),
		}
	}
}

impl<T> Serialize for Patch<T>
where
	T: Serialize,
{
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: Serializer,
	{
		match self {
			Patch::Undefined | Patch::Null => serializer.serialize_none(),
			Patch::Value(v) => v.serialize(serializer),
		}
	}
}

impl<'de, T> Deserialize<'de> for Patch<T>
where
	T: Deserialize<'de>,
{
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		Option::<T>::deserialize(deserializer).map(|opt| match opt {
			None => Patch::Null,
			Some(v) => Patch::Value(v),
		})
	}
}

// Phase 1: Authentication & Profile Types
//******************************************

/// Registration type and verification request
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterVerifyCheckRequest {
	#[serde(rename = "type")]
	pub typ: String, // "idp" or "domain"
	pub id_tag: String,
	pub app_domain: Option<String>,
	pub token: Option<String>, // Optional: Required for unauthenticated requests
}

/// Registration request with account creation
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
	#[serde(rename = "type")]
	pub typ: String, // "idp" or "domain"
	pub id_tag: String,
	pub app_domain: Option<String>,
	pub email: String,
	pub token: String,
	pub lang: Option<String>,
}

/// Decodes an optional map keeping only its string values, so one unexpected value type from a
/// peer drops that entry instead of failing the whole profile.
fn string_values_only<'de, D: Deserializer<'de>>(
	d: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
	let map = Option::<BTreeMap<String, serde_json::Value>>::deserialize(d)?;
	Ok(map.map(|m| {
		m.into_iter()
			.filter_map(|(k, v)| match v {
				serde_json::Value::String(s) => Some((k, s)),
				_ => None,
			})
			.collect()
	}))
}

/// Public profile wire type for federated profile exchange
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
	pub id_tag: String,
	pub name: String,
	#[serde(rename = "type")]
	pub r#type: String,
	pub profile_pic: Option<String>,
	pub cover_pic: Option<String>,
	pub keys: Vec<crate::auth_adapter::AuthKey>,
	/// Extensible metadata (profile sections, tab config, etc.). Ordered, so the `/me/full`
	/// ETag hashed over it is stable. Read tolerantly: non-string values are dropped.
	#[serde(default, rename = "extra", deserialize_with = "string_values_only")]
	pub x: Option<BTreeMap<String, String>>,
	/// A community's partner communities: connected peers holding a hat contract for our
	/// members. `None` = not a community; `Some([])` = no contracted partners.
	pub partners: Option<Vec<PublicProfile>>,
	/// Raw signed `BDG` tokens of the badges the owner chose to show (`profile.badges` order,
	/// unexpired, max 10). `None` = none shown.
	pub badges: Option<Vec<String>>,
	/// [`PROTOCOL_VERSION`] of the serving node; `None` from a node predating it.
	pub protocol_version: Option<u32>,
	/// Owner's public relationship settings; `None` from a node predating them.
	pub settings: Option<PublicProfileSettings>,
}

/// Public subset of the profile owner's settings.
///
/// Set only by `/api/me/full` (`get_tenant_profile`); `None` on other `Profile` producers
/// and from older peers.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicProfileSettings {
	/// `profile.connection_mode`
	#[serde(default, deserialize_with = "unknown_as_none")]
	pub connection_mode: Option<ConnectionMode>,
	/// `profile.allow_followers`
	#[serde(default, deserialize_with = "unknown_as_none")]
	pub allow_followers: Option<bool>,
	/// `profile.default_relation`; `None` = connect
	#[serde(default, deserialize_with = "unknown_as_none")]
	pub default_relation: Option<DefaultRelation>,
}

/// Decodes a value this node does not know (a newer peer's) as `None`.
fn unknown_as_none<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
	D: Deserializer<'de>,
	T: serde::de::DeserializeOwned,
{
	let v = Option::<serde_json::Value>::deserialize(d)?;
	Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

/// `profile.connection_mode`: how incoming connection requests are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum ConnectionMode {
	#[serde(rename = "M")]
	Manual,
	#[serde(rename = "A")]
	AutoAccept,
	#[serde(rename = "I")]
	Ignore,
}

impl ConnectionMode {
	/// The stored setting value, by its serde name; `None` for anything unknown.
	pub fn parse(s: &str) -> Option<Self> {
		parse_by_serde_name(s)
	}

	/// As shown publicly: ignore reads as manual, so a requester cannot tell they are ignored.
	pub fn public(self) -> Self {
		if self == Self::Ignore { Self::Manual } else { self }
	}
}

/// A unit enum variant by its serde name: one table for the wire, storage and validators.
fn parse_by_serde_name<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
	T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(s)).ok()
}

/// `profile.default_relation`: the relation a profile offers first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultRelation {
	Connect,
	Follow,
}

impl DefaultRelation {
	/// The stored setting value, by its serde name; `None` for anything unknown.
	pub fn parse(s: &str) -> Option<Self> {
		parse_by_serde_name(s)
	}
}

/// Reduced, deliberately public projection returned by `GET /api/profiles/batch` and as
/// `/api/me/full` `partners`.
///
/// **Every field but `badges` is already obtainable without authentication** at that
/// profile's own node, from `GET /api/me` — this is exactly that response minus `keys`.
/// That equivalence is what admits the batch route to the scope-agnostic tier whose rule is
/// on `cloudillo_core::middleware::require_auth_public_data`.
///
/// `badges` is the one exception: which of the profile's badges *this* node verified and
/// can display reveals the reading tenant's own community memberships, so the batch
/// handler fills it only for the tenant account itself (`abac::is_tenant_self`) and
/// every other caller gets the field omitted. It is always `None` on `/me/full` `partners`.
///
/// It is **not** [`ProfileView`], which leaks the reading tenant's private
/// relationship state (`status` including Blocked/Muted/Banned, `connected`,
/// `following`, `follower`, `trust`, and the `msgState`/`feedState` reader
/// state), and **not** [`ProfileBase`], which carries `keys`.
#[skip_serializing_none]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicProfile {
	pub id_tag: String,
	pub name: String,
	#[serde(rename = "type")]
	pub r#type: String,
	pub profile_pic: Option<String>,
	/// Owner-only (see above): the verified, unexpired badges of this profile from
	/// communities the reading tenant is connected to or follows, in the profile's order.
	pub badges: Option<Vec<BadgeView>>,
}

/// One displayable badge in [`PublicProfile::badges`].
///
/// Serialized as `{ community: { idTag, name, type, profilePic }, slot, level, exp }`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BadgeView {
	/// The issuing community; its own `badges` is always `None` (omitted).
	pub community: PublicProfile,
	/// `"STD"` or `"PAT"` (`crate::badges`).
	pub slot: String,
	/// A level of that slot's catalog, e.g. `"verified"`.
	pub level: String,
	/// Expiry, RFC3339 UTC on the wire.
	pub exp: ApiTime,
}

impl From<crate::meta_adapter::Profile<Box<str>>> for PublicProfile {
	fn from(p: crate::meta_adapter::Profile<Box<str>>) -> Self {
		crate::meta_adapter::PublicProfileRow {
			id_tag: p.id_tag,
			name: p.name,
			typ: p.typ,
			profile_pic: p.profile_pic,
		}
		.into()
	}
}

impl From<crate::meta_adapter::PublicProfileRow> for PublicProfile {
	fn from(p: crate::meta_adapter::PublicProfileRow) -> Self {
		Self {
			id_tag: p.id_tag.to_string(),
			name: p.name.to_string(),
			r#type: p.typ.as_str().to_string(),
			profile_pic: p.profile_pic.map(|s| s.to_string()),
			badges: None,
		}
	}
}

/// Terse self-profile shape returned by `/api/me`.
///
/// Used for server-to-server federation sync (base profile fields + signing
/// keys). Deliberately omits the `x` extension map that `Profile` carries —
/// peers don't need tier-filtered UI metadata.
#[serde_with::skip_serializing_none]
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileBase {
	pub id_tag: String,
	pub name: String,
	#[serde(rename = "type")]
	pub r#type: String,
	pub profile_pic: Option<String>,
	pub keys: Vec<crate::auth_adapter::AuthKey>,
	/// Same as [`Profile::badges`].
	pub badges: Option<Vec<String>>,
	/// [`PROTOCOL_VERSION`] of the serving node; `None` from a node predating it.
	pub protocol_version: Option<u32>,
}

/// Public app/web domain of a tenant (the cert `domain`). Used by clients on the
/// API host (`cl-o.<idTag>`) to build links to the tenant's web UI (share links).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppDomainRes {
	pub app_domain: String,
}

/// Profile patch for PATCH /me endpoint
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilePatch {
	#[serde(default)]
	pub name: Patch<String>,
	/// Extensible metadata fields (partial merge: existing keys preserved, null deletes)
	#[serde(default, rename = "extra")]
	pub x: Option<HashMap<String, Option<String>>>,
}

/// Admin profile patch for PATCH /admin/profile/:idTag endpoint
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminProfilePatch {
	// Basic profile fields
	#[serde(default)]
	pub name: Patch<String>,

	// Administrative fields
	#[serde(default)]
	pub roles: Patch<Option<Vec<String>>>,
	#[serde(default)]
	pub status: Patch<crate::meta_adapter::ProfileStatus>,
	/// Hat role map for a peer community (`peer_role:local_role,…`), leader-only
	#[serde(default)]
	pub hat_roles: Patch<Option<String>>,
}

/// A profile as the reading tenant sees it (lists, `GET /profiles/{idTag}`, profile PATCH).
/// Owner-tier fields are filtered per caller by the handlers.
#[skip_serializing_none]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileView {
	pub id_tag: String,
	pub name: String,
	#[serde(rename = "type")]
	pub r#type: Option<String>,
	pub profile_pic: Option<String>, // file_id
	pub status: Option<crate::meta_adapter::ProfileStatus>,
	pub connected: Option<bool>,
	pub following: Option<bool>,
	pub follower: Option<bool>,
	/// Per-profile trust preference controlling proxy-token use on passive reads.
	/// `"always"` = always authenticate, `"never"` = never, absent = ask.
	pub trust: Option<crate::meta_adapter::ProfileTrust>,
	pub roles: Option<Vec<String>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub created_at: Option<ApiTime>,
	/// Reader's DM state with this peer (`reader_state` row `P:MSG`). Owner-only.
	/// Serialize-only: `ReaderState` is not `Deserialize`.
	#[serde(skip_deserializing)]
	pub msg_state: Option<crate::meta_adapter::ReaderState>,
	/// Reader's feed state for this context (`reader_state` row `P:POST`). Owner-only.
	#[serde(skip_deserializing)]
	pub feed_state: Option<crate::meta_adapter::ReaderState>,
	/// Composition control for the home feed (community profiles): `Some(true)` =
	/// hidden from the merged home feed. Absent/`None` = shown (the default).
	pub hidden_in_home: Option<bool>,
	/// Hat role map we grant this peer community (`peer_role:local_role,…`), leader-only
	pub hat_roles: Option<String>,
	/// Hat role map this peer community grants us, leader-only
	pub peer_hat_roles: Option<String>,
	/// Hat communities I wear toward this peer, in remembered order (`""` = as myself).
	/// The tenant account's own UI preference: served to the tenant itself only.
	pub hats: Option<Vec<String>>,
	/// Extensible metadata (profile sections, tab config, etc.)
	#[serde(rename = "extra")]
	pub x: Option<HashMap<String, String>>,
}

/// Request body for community profile creation
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCommunityRequest {
	#[serde(rename = "type")]
	pub typ: String, // "idp" or "domain" - identity type
	pub name: Option<String>,
	pub profile_pic: Option<String>,
	pub app_domain: Option<String>, // For domain type
	pub invite_ref: Option<String>, // Invite ref code for community creation
}

/// Response for community profile creation
#[skip_serializing_none]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityProfileResponse {
	pub id_tag: String,
	pub name: String,
	#[serde(rename = "type")]
	pub r#type: String,
	pub profile_pic: Option<String>,
	pub created_at: ApiTime,
	/// Initial value of the new community tenant's `ui.onboarding` setting.
	/// `Some("verify-idp")` for an IDP-typed community whose IDP identity is
	/// still pending; `None` for domain-typed (or already-active) communities.
	/// The frontend uses this to decide whether to mark the community as
	/// pending in the sidebar and show the activation banner.
	pub onboarding: Option<String>,
}

// Phase 2: Action Management & File Integration
//***********************************************

/// Tag information with optional usage count
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TagInfo {
	pub tag: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub count: Option<u32>,
}

// Phase 1: API Response Envelope & Error Types
//***********************************************

/// Cursor data structure (encoded as base64 JSON in API)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorData {
	/// Sort field: "created", "modified", "recent", "name", "size"
	pub s: String,
	/// Sort value: i64 for dates and size, string for name
	pub v: serde_json::Value,
	/// Last item's external ID (file_id or action_id)
	pub id: String,
	/// With `foldersFirst`: whether the last item was a folder; absent = no folder split.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub folder: Option<bool>,
}

impl CursorData {
	/// Create a new cursor from sort field, value, and item ID
	pub fn new(sort_field: &str, sort_value: serde_json::Value, item_id: &str) -> Self {
		Self { s: sort_field.to_string(), v: sort_value, id: item_id.to_string(), folder: None }
	}

	/// Encode cursor to base64 string
	pub fn encode(&self) -> String {
		use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
		let json = serde_json::to_string(self).unwrap_or_default();
		URL_SAFE_NO_PAD.encode(json.as_bytes())
	}

	/// Decode cursor from base64 string
	pub fn decode(cursor: &str) -> Option<Self> {
		use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
		let bytes = URL_SAFE_NO_PAD.decode(cursor).ok()?;
		let json = String::from_utf8(bytes).ok()?;
		serde_json::from_str(&json).ok()
	}

	/// Sort value as i64: timestamp or size
	pub fn int_value(&self) -> Option<i64> {
		self.v.as_i64()
	}

	/// Get sort value as string (for name field)
	pub fn string_value(&self) -> Option<&str> {
		self.v.as_str()
	}

	/// Encoded single-integer cursor `{s:<sort>, v:<n>, id:""}` (offset or i64 keyset)
	pub fn int(sort: &str, n: i64) -> String {
		Self::new(sort, n.into(), "").encode()
	}

	/// Keyset int from an optional `?cursor=` made by [`CursorData::int`] with the same
	/// `sort`; absent = `None`, foreign/garbled = 400.
	pub fn parse_int(cursor: Option<&str>, sort: &str) -> crate::error::ClResult<Option<i64>> {
		cursor
			.map(|c| {
				Self::decode(c)
					.filter(|c| c.s == sort)
					.and_then(|c| c.int_value())
					.ok_or_else(|| crate::error::Error::ValidationError("invalid cursor".into()))
			})
			.transpose()
	}

	/// Encoded cursor for lists with no keyset: `{s:"offset", v:<n>, id:""}`
	pub fn offset(n: u32) -> String {
		Self::int("offset", n.into())
	}

	/// Offset from an optional `?cursor=` made by [`CursorData::offset`]; absent = 0,
	/// foreign/garbled = 400.
	pub fn parse_offset(cursor: Option<&str>) -> crate::error::ClResult<u32> {
		Self::parse_int(cursor, "offset")?.map_or(Ok(0), |n| {
			u32::try_from(n)
				.map_err(|_| crate::error::Error::ValidationError("invalid cursor".into()))
		})
	}
}

/// 202 body for an endpoint that scheduled a task.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAccepted {
	/// Scheduler task id, so the run can be found in `tasks` and in the logs.
	pub task_id: u64,
}

/// Success response envelope: `{ "data": …, "next"?: "<cursor>", "total"?: <int> }`
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiResponse<T> {
	pub data: T,
	/// Opaque cursor for the next page; absent on the last page and on non-list responses
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub next: Option<String>,
	/// Exact total row count, only where it is exact and cheap
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub total: Option<i64>,
}

impl<T> ApiResponse<T> {
	/// Create a response carrying only `data`
	pub fn new(data: T) -> Self {
		Self { data, next: None, total: None }
	}

	/// Create a list page; `next` is `None` on the last page
	pub fn with_next(data: T, next: Option<String>) -> Self {
		Self { data, next, total: None }
	}

	/// Attach an exact total row count
	pub fn with_total(mut self, total: i64) -> Self {
		self.total = Some(total);
		self
	}

	/// Count-only response: empty default `data` plus `total` (backs `count=true`)
	pub fn count_only(total: i64) -> Self
	where
		T: Default,
	{
		Self { data: T::default(), next: None, total: Some(total) }
	}
}

/// Error response format
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
	pub error: ErrorDetails,
}

/// Error details with structured code and message
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorDetails {
	pub code: String,
	pub message: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub details: Option<serde_json::Value>,
}

impl ErrorResponse {
	/// Create a new error response with code and message
	pub fn new(code: String, message: String) -> Self {
		Self { error: ErrorDetails { code, message, details: None } }
	}

	/// Add additional details to error
	pub fn with_details(mut self, details: serde_json::Value) -> Self {
		self.error.details = Some(details);
		self
	}
}

// ABAC Permission System Types
//*****************************

/// Access level enum for files
///
/// The variant order IS the ordering (None < Read < Comment < Write < Admin), so `Ord` lets
/// callers cap one level by another — e.g. a share manager may not grant more than they hold.
#[derive(
	Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
	None,
	Read,
	Comment,
	Write,
	Admin,
}

impl AccessLevel {
	pub fn as_str(&self) -> &'static str {
		match self {
			Self::None => "none",
			Self::Read => "read",
			Self::Comment => "comment",
			Self::Write => "write",
			Self::Admin => "admin",
		}
	}

	/// Parse the wire/attribute name produced by [`AccessLevel::as_str`], for call sites that
	/// receive a level as an untyped string (the ABAC object attribute bag). Unknown names yield
	/// `None` so a caller denies rather than guessing.
	pub fn from_str_name(s: &str) -> Option<Self> {
		match s {
			"none" => Some(Self::None),
			"read" => Some(Self::Read),
			"comment" => Some(Self::Comment),
			"write" => Some(Self::Write),
			"admin" => Some(Self::Admin),
			_ => Option::None,
		}
	}

	/// Convert a permission char ('R', 'C', 'W', 'A') to an access level.
	///
	/// The single converter for the `permission CHAR(1)` vocabulary used by `share_entries`,
	/// `file_user_data.access_level` and ref rows. `'A'` is a *distinct* level, not a synonym for
	/// write: it additionally confers share management. Unknown chars fall back to `Read` —
	/// fail-safe for a corrupt row, which the adapter logs.
	pub fn from_perm_char(c: char) -> Self {
		match c {
			'A' => Self::Admin,
			'W' => Self::Write,
			'C' => Self::Comment,
			_ => Self::Read,
		}
	}

	/// A share link's level: never admin (a link does not delegate share management), so a
	/// legacy `'A'` row reads as write.
	pub fn from_link_char(c: char) -> Self {
		Self::from_perm_char(c).min(Self::Write)
	}

	/// Map an access level back to its single-char wire form.
	///
	/// Injective inverse of [`AccessLevel::from_perm_char`]. `None` has no char — the caller
	/// should clear the stored value rather than write a stale `'R'`.
	pub fn to_perm_char(self) -> Option<char> {
		match self {
			Self::None => Option::None,
			Self::Read => Some('R'),
			Self::Comment => Some('C'),
			Self::Write => Some('W'),
			Self::Admin => Some('A'),
		}
	}

	/// Map an access level to the char used inside a *token scope* (`file:{id}:{R|C|W}`).
	///
	/// Deliberately lossy at the top: `Admin` caps to `'W'`. `share_access` refuses every scoped
	/// caller, so admin inside a scope would be unusable, and emitting it risks a parser elsewhere
	/// reading it as authority.
	///
	/// `None` has no char, mirroring [`AccessLevel::to_perm_char`]: a scope is a grant, so "no
	/// access" must not silently become a read scope. Callers already hold `>= Read`, making the
	/// `None` arm a compile-time reminder rather than a live path.
	pub fn to_scope_char(self) -> Option<char> {
		match self {
			Self::Admin | Self::Write => Some('W'),
			Self::Comment => Some('C'),
			Self::Read => Some('R'),
			Self::None => Option::None,
		}
	}

	/// May read the resource.
	pub fn can_read(self) -> bool {
		self >= Self::Read
	}

	/// May comment on the resource.
	pub fn can_comment(self) -> bool {
		self >= Self::Comment
	}

	/// May modify the resource. True for `Admin` too — use ordering, never `== Write`.
	pub fn can_write(self) -> bool {
		self >= Self::Write
	}

	/// May manage the resource's share set (grant, revoke, mint share links).
	pub fn can_manage_shares(self) -> bool {
		self == Self::Admin
	}
}

/// Token scope for scoped access tokens (e.g., share links)
///
/// Format in JWT: "file:{file_id}:{R|C|W}[:{ref_id}]"
/// This enum provides type-safe parsing instead of manual string splitting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenScope {
	/// File-scoped access with specific access level. `ref_id` names the share-link ref the
	/// token was minted from; the middleware refuses the token once that ref is gone.
	File { file_id: String, access: AccessLevel, ref_id: Option<String> },
	/// APKG publish scope — restricts to package upload and APKG action creation
	ApkgPublish,
	/// Remote-context file scope (`rfile:{id_tag}:{file_id}:{R|W}`), valid only on API keys.
	/// Grants nothing locally except `POST /api/auth/proxy-token`, which brokers a
	/// `file:{file_id}:{R|W}` token from context `id_tag`.
	RemoteFile { id_tag: String, file_id: String, access: AccessLevel },
	/// Drive scope (`file:__root__|~{name}|*:{R|W}`). Narrows the subject's normal access to
	/// the scoped drive(s), capped at `access`; never grants on its own.
	Drive { drive: DriveTarget, access: AccessLevel },
}

/// The drive(s) a [`TokenScope::Drive`] selects. String form via `Display`: `__root__`,
/// `~{name}`, `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveTarget {
	/// The tenant's main drive (entries with `channel IS NULL`).
	Main,
	/// One room of the tenant, by bare name (entries with `channel == "@{tenant}~{name}"`).
	Room(String),
	/// Every drive the subject can currently enter.
	All,
}

impl DriveTarget {
	/// Whether `id` is shaped like a drive target (`__root__`, `*`, or a leading `~`).
	/// Entry and content ids never are, so such an id must parse as a drive or not at all.
	pub fn is_drive_target(id: &str) -> bool {
		id == "__root__" || id == "*" || id.starts_with('~')
	}

	/// Parse a drive target; `None` for anything else, including an invalid room name.
	pub fn parse(id: &str) -> Option<Self> {
		match id {
			"__root__" => Some(Self::Main),
			"*" => Some(Self::All),
			_ => {
				let name = id.strip_prefix('~')?;
				crate::validation::validate_channel_name(name).then(|| Self::Room(name.into()))
			}
		}
	}

	/// Whether an entry with `channel` (absolute form, `None` = main drive) of tenant
	/// `tenant_id_tag` is in this target. `All` is true for every drive: the room gate of the
	/// unscoped evaluation that a drive scope always runs is what limits it to enterable rooms.
	pub fn matches(&self, channel: Option<&str>, tenant_id_tag: &str) -> bool {
		match self {
			Self::Main => channel.is_none(),
			Self::Room(name) => channel.is_some_and(|c| {
				c.strip_prefix('@')
					.and_then(|c| c.strip_prefix(tenant_id_tag))
					.and_then(|c| c.strip_prefix('~'))
					== Some(name.as_str())
			}),
			Self::All => true,
		}
	}

	/// The `channel` value of this drive's entries for tenant `tenant_id_tag`: `Some(None)` for
	/// the main drive, `Some(Some(abs))` for a room ([`absolute_channel`]), `None` for `All`.
	pub fn channel(&self, tenant_id_tag: &str) -> Option<Option<Box<str>>> {
		match self {
			Self::Main => Some(None),
			Self::Room(name) => Some(Some(absolute_channel(tenant_id_tag, name))),
			Self::All => None,
		}
	}
}

impl std::fmt::Display for DriveTarget {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Main => f.write_str("__root__"),
			Self::Room(name) => write!(f, "~{name}"),
			Self::All => f.write_str("*"),
		}
	}
}

impl TokenScope {
	/// Parse a scope string into a typed TokenScope
	///
	/// Supported formats:
	/// - "file:{file_id}:R" -> File scope with Read access
	/// - "file:{file_id}:C" -> File scope with Comment access
	/// - "file:{file_id}:W" -> File scope with Write access
	/// - "file:{file_id}:R:{ref_id}" -> minted from share-link ref `ref_id`
	/// - "rfile:{id_tag}:{file_id}:{R|W}" -> RemoteFile scope bound to context `id_tag`;
	///   `file_id` may also be a drive target
	/// - "file:{__root__|~name|*}:{R|W}" -> Drive scope (no `C`, no `ref_id`)
	pub fn parse(s: &str) -> Option<Self> {
		if s == "apkg:publish" {
			return Some(Self::ApkgPublish);
		}
		let parts: Vec<&str> = s.split(':').collect();
		if let ["rfile", id_tag, file_id, level] = parts[..] {
			let access = match level {
				"R" => AccessLevel::Read,
				"W" => AccessLevel::Write,
				_ => return None,
			};
			if file_id.is_empty() || !crate::validation::validate_id_tag(id_tag) {
				return None;
			}
			if DriveTarget::is_drive_target(file_id) {
				DriveTarget::parse(file_id)?;
			}
			return Some(Self::RemoteFile {
				id_tag: id_tag.to_string(),
				file_id: file_id.to_string(),
				access,
			});
		}
		if let ["file", id, level] = parts[..]
			&& DriveTarget::is_drive_target(id)
		{
			let access = match level {
				"R" => AccessLevel::Read,
				"W" => AccessLevel::Write,
				_ => return None,
			};
			return Some(Self::Drive { drive: DriveTarget::parse(id)?, access });
		}
		if matches!(parts.len(), 3 | 4) && parts[0] == "file" {
			// A drive-shaped id with a `ref_id` (or any other leftover form) is not a file id.
			if DriveTarget::is_drive_target(parts[1]) {
				return None;
			}
			// Exhaustive on purpose: an unrecognized level char (including `'A'`, which
			// `to_scope_char` never emits) makes the whole scope unparseable, which callers treat
			// as "deny". A `Read` fallback would silently *widen* a malformed scope.
			let access = match parts[2] {
				"R" => AccessLevel::Read,
				"C" => AccessLevel::Comment,
				"W" => AccessLevel::Write,
				_ => return None,
			};
			let ref_id = match parts.get(3) {
				Some(&"") => return None,
				r => r.map(|r| (*r).to_string()),
			};
			return Some(Self::File { file_id: parts[1].to_string(), access, ref_id });
		}
		None
	}

	/// The entry this scope grants access under and the level granted: a file scope's target.
	/// `None` for `apkg:publish`, `rfile:` (a remote entry is never a local grant) and drive
	/// scopes (they narrow; every `File`-only path fails closed on them).
	pub fn file_grant(&self) -> Option<(&str, AccessLevel)> {
		match self {
			Self::File { file_id, access, .. } => Some((file_id, *access)),
			Self::ApkgPublish | Self::RemoteFile { .. } | Self::Drive { .. } => None,
		}
	}
}

/// A route capability an API key can carry next to (or instead of) a delegated `TokenScope`.
/// Capabilities never grant file access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
	CardDavRead,
	CardDavWrite,
	CalDavRead,
	CalDavWrite,
	NotificationsRead,
	NotificationsPush,
}

impl Capability {
	/// Parse one capability entry (exact match, no trimming). `None` for anything unknown.
	pub fn parse(s: &str) -> Option<Self> {
		match s {
			"carddav:read" => Some(Self::CardDavRead),
			"carddav:write" => Some(Self::CardDavWrite),
			"caldav:read" => Some(Self::CalDavRead),
			"caldav:write" => Some(Self::CalDavWrite),
			"notifications:read" => Some(Self::NotificationsRead),
			"notifications:push" => Some(Self::NotificationsPush),
			_ => None,
		}
	}

	/// The scope-string form of this capability; `parse(c.as_str()) == Some(c)`.
	pub fn as_str(self) -> &'static str {
		match self {
			Self::CardDavRead => "carddav:read",
			Self::CardDavWrite => "carddav:write",
			Self::CalDavRead => "caldav:read",
			Self::CalDavWrite => "caldav:write",
			Self::NotificationsRead => "notifications:read",
			Self::NotificationsPush => "notifications:push",
		}
	}
}

/// Absolute channel form `@<tenant>~<name>`, as stored on entity `channel` columns.
pub fn absolute_channel(tenant_id_tag: &str, name: &str) -> Box<str> {
	format!("@{tenant_id_tag}~{name}").into()
}

/// The room of a `messages:post:~{room}` scope entry, unvalidated; `None` for any other entry.
pub fn parse_post_channel(entry: &str) -> Option<&str> {
	entry.strip_prefix("messages:post:~")
}

/// A parsed scope list: up to [`ScopeSet::MAX_DELEGATED`] delegated `TokenScope`s, up to
/// [`ScopeSet::MAX_POST_CHANNELS`] `messages:post:~{room}` rooms, plus any number of
/// capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSet {
	/// The delegated entries (`file:…`, `apkg:publish`, `rfile:…`) in list order. File roots
	/// and drives may mix; `apkg:publish`, `rfile:` and a share-link `file:…:{ref}` are always
	/// the only entry. No target appears twice.
	pub delegated: Vec<TokenScope>,
	/// Capability entries in list order; duplicates are kept.
	pub caps: Vec<Capability>,
	/// Bare room names from `messages:post:~{room}` entries, in list order, no duplicates.
	/// They may mix with file roots and drives, never with a solo delegated entry.
	pub post_channels: Vec<String>,
}

impl ScopeSet {
	/// Most delegated entries a list may hold.
	pub const MAX_DELEGATED: usize = 10;
	/// Most `messages:post:~{room}` entries a list may hold.
	pub const MAX_POST_CHANNELS: usize = 10;

	/// None = malformed: empty string, blank entry, unknown entry, more than
	/// [`Self::MAX_DELEGATED`] delegated entries, the same target twice, or an `apkg:publish`,
	/// `rfile:` or share-link entry next to another delegated or post-channel entry, an invalid
	/// or repeated post room, or more than [`Self::MAX_POST_CHANNELS`] post rooms.
	/// Entries split on ',' and are trimmed, so `", "` separators are tolerated.
	/// Callers must treat `None` as "grants nothing", never as unscoped.
	pub fn parse(s: &str) -> Option<Self> {
		let mut set = Self { delegated: Vec::new(), caps: Vec::new(), post_channels: Vec::new() };
		for entry in s.split(',').map(str::trim) {
			if entry.is_empty() {
				return None;
			}
			if let Some(ts) = TokenScope::parse(entry) {
				if set.delegated.iter().any(|d| same_target(d, &ts)) {
					return None;
				}
				set.delegated.push(ts);
			} else if let Some(room) = parse_post_channel(entry) {
				if !crate::validation::validate_channel_name(room)
					|| set.post_channels.iter().any(|r| r == room)
				{
					return None;
				}
				set.post_channels.push(room.to_owned());
			} else {
				set.caps.push(Capability::parse(entry)?);
			}
		}
		let solo = |ts: &TokenScope| {
			matches!(
				ts,
				TokenScope::ApkgPublish
					| TokenScope::RemoteFile { .. }
					| TokenScope::File { ref_id: Some(_), .. }
			)
		};
		if set.delegated.len() > Self::MAX_DELEGATED
			|| set.post_channels.len() > Self::MAX_POST_CHANNELS
			|| ((set.delegated.len() > 1 || !set.post_channels.is_empty())
				&& set.delegated.iter().any(solo))
		{
			return None;
		}
		Some(set)
	}

	/// Whether the list carries capability `c`.
	pub fn has(&self, c: Capability) -> bool {
		self.caps.contains(&c)
	}

	/// The delegated entry when there is exactly one; `None` for zero or several.
	pub fn single(&self) -> Option<&TokenScope> {
		match self.delegated.as_slice() {
			[ts] => Some(ts),
			_ => None,
		}
	}

	/// Every file-root entry (`file:{id}:{R|W}`, share links included) with its level.
	pub fn file_roots(&self) -> impl Iterator<Item = (&str, AccessLevel)> {
		self.delegated.iter().filter_map(TokenScope::file_grant)
	}

	/// Every drive entry (`file:__root__|~{room}|*:{R|W}`) with its level.
	pub fn drives(&self) -> impl Iterator<Item = (&DriveTarget, AccessLevel)> {
		self.delegated.iter().filter_map(|ts| match ts {
			TokenScope::Drive { drive, access } => Some((drive, *access)),
			_ => None,
		})
	}

	/// Whether the list holds any drive entry.
	pub fn has_drives(&self) -> bool {
		self.drives().next().is_some()
	}
}

/// Whether two delegated entries name the same target, whatever their levels.
pub fn same_target(a: &TokenScope, b: &TokenScope) -> bool {
	match (a, b) {
		(TokenScope::File { file_id: x, .. }, TokenScope::File { file_id: y, .. }) => x == y,
		(TokenScope::Drive { drive: x, .. }, TokenScope::Drive { drive: y, .. }) => x == y,
		(TokenScope::ApkgPublish, TokenScope::ApkgPublish) => true,
		(
			TokenScope::RemoteFile { id_tag: t1, file_id: f1, .. },
			TokenScope::RemoteFile { id_tag: t2, file_id: f2, .. },
		) => t1 == t2 && f1 == f2,
		_ => false,
	}
}

/// Shorthand for the many sites that only want the file grant: the delegated entry of a valid
/// list **when it is the only one**. `None` for a malformed list, a capability-only list and a
/// multi-entry list alike, so a caller not taught about several entries fails closed.
pub fn delegated_scope(s: &str) -> Option<TokenScope> {
	ScopeSet::parse(s)?.single().cloned()
}

/// `scope` without a share link's trailing `:{ref_id}`, for logging: logs must not print the ref.
pub fn scope_for_log(scope: &str) -> &str {
	if !scope.starts_with("file:") {
		return scope;
	}
	scope
		.match_indices(':')
		.nth(2)
		.and_then(|(i, _)| scope.get(..i))
		.unwrap_or(scope)
}

/// Profile attributes for ABAC
#[derive(Debug, Clone)]
pub struct ProfileAttrs {
	pub id_tag: Box<str>,
	pub profile_type: Box<str>,
	pub tenant_id_tag: Box<str>,
	pub roles: Vec<Box<str>>,
	pub status: Box<str>,
	pub is_follower: bool,
	pub connected: bool,
	pub visibility: Box<str>,
}

impl AttrSet for ProfileAttrs {
	fn get(&self, key: &str) -> Option<&str> {
		match key {
			"id_tag" => Some(&self.id_tag),
			"profile_type" => Some(&self.profile_type),
			"tenant_id_tag" | "owner_id_tag" => Some(&self.tenant_id_tag),
			"status" => Some(&self.status),
			"is_follower" => Some(if self.is_follower { "true" } else { "false" }),
			"connected" => Some(if self.connected { "true" } else { "false" }),
			"visibility" => Some(&self.visibility),
			_ => None,
		}
	}

	fn get_list(&self, key: &str) -> Option<Vec<&str>> {
		match key {
			"roles" => Some(self.roles.iter().map(AsRef::as_ref).collect()),
			_ => None,
		}
	}
}

/// Action attributes for ABAC
#[derive(Debug, Clone)]
pub struct ActionAttrs {
	pub typ: Box<str>,
	pub sub_typ: Option<Box<str>>,
	/// The tenant/instance where this action is stored (NOT the creator - see issuer_id_tag)
	pub tenant_id_tag: Box<str>,
	/// The original creator/sender of the action
	pub issuer_id_tag: Box<str>,
	pub parent_id: Option<Box<str>>,
	pub root_id: Option<Box<str>>,
	pub audience_tag: Vec<Box<str>>,
	pub tags: Vec<Box<str>>,
	pub visibility: Box<str>,
	/// Whether the subject follows the action issuer
	pub is_follower: bool,
	/// Whether the subject is connected (mutual) with the action issuer
	pub connected: bool,
}

impl AttrSet for ActionAttrs {
	fn get(&self, key: &str) -> Option<&str> {
		match key {
			"type" => Some(&self.typ),
			"sub_type" => self.sub_typ.as_deref(),
			// Support both old and new names for backward compat with ABAC rules
			"tenant_id_tag" | "owner_id_tag" => Some(&self.tenant_id_tag),
			"issuer_id_tag" => Some(&self.issuer_id_tag),
			"parent_id" => self.parent_id.as_deref(),
			"root_id" => self.root_id.as_deref(),
			"visibility" => Some(&self.visibility),
			"is_follower" => Some(if self.is_follower { "true" } else { "false" }),
			"connected" => Some(if self.connected { "true" } else { "false" }),
			_ => None,
		}
	}

	fn get_list(&self, key: &str) -> Option<Vec<&str>> {
		match key {
			"audience_tag" => Some(self.audience_tag.iter().map(AsRef::as_ref).collect()),
			"tags" => Some(self.tags.iter().map(AsRef::as_ref).collect()),
			_ => None,
		}
	}
}

/// File attributes for ABAC
#[derive(Debug, Clone)]
pub struct FileAttrs {
	pub file_id: Box<str>,
	pub owner_id_tag: Box<str>,
	/// The upstream (canonical source) tenant of a mirrored row. `None` means the row
	/// originates on this tenant, i.e. `owner_id_tag` is real content ownership rather than
	/// mere local record authority.
	pub upstream_id_tag: Option<Box<str>>,
	pub mime_type: Box<str>,
	pub tags: Vec<Box<str>>,
	pub visibility: Box<str>,
	pub access_level: AccessLevel,
	/// Whether the subject follows the file owner
	pub is_follower: bool,
	/// Whether the subject is connected (mutual) with the file owner
	pub connected: bool,
}

impl AttrSet for FileAttrs {
	fn get(&self, key: &str) -> Option<&str> {
		match key {
			"file_id" => Some(&self.file_id),
			"owner_id_tag" => Some(&self.owner_id_tag),
			"upstream_id_tag" => self.upstream_id_tag.as_deref(),
			"mime_type" => Some(&self.mime_type),
			"visibility" => Some(&self.visibility),
			"access_level" => Some(self.access_level.as_str()),
			"is_follower" => Some(if self.is_follower { "true" } else { "false" }),
			"connected" => Some(if self.connected { "true" } else { "false" }),
			_ => None,
		}
	}

	fn get_list(&self, key: &str) -> Option<Vec<&str>> {
		match key {
			"tags" => Some(self.tags.iter().map(AsRef::as_ref).collect()),
			_ => None,
		}
	}
}

/// Subject attributes for ABAC (CREATE operations)
///
/// Used to evaluate collection-level permissions for operations
/// that don't yet have a specific object (like file upload, post creation).
#[derive(Debug, Clone)]
pub struct SubjectAttrs {
	pub id_tag: Box<str>,
	pub roles: Vec<Box<str>>,
	pub tier: Box<str>,                  // "free", "standard", "premium"
	pub quota_remaining_bytes: Box<str>, // in bytes, as string for ABAC
	pub rate_limit_remaining: Box<str>,  // per hour, as string for ABAC
	pub banned: bool,
	pub email_verified: bool,
}

impl AttrSet for SubjectAttrs {
	fn get(&self, key: &str) -> Option<&str> {
		match key {
			"id_tag" => Some(&self.id_tag),
			"tier" => Some(&self.tier),
			"quota_remaining" | "quota_remaining_bytes" => Some(&self.quota_remaining_bytes),
			"rate_limit_remaining" => Some(&self.rate_limit_remaining),
			"banned" => Some(if self.banned { "true" } else { "false" }),
			"email_verified" => Some(if self.email_verified { "true" } else { "false" }),
			_ => None,
		}
	}

	fn get_list(&self, key: &str) -> Option<Vec<&str>> {
		match key {
			"roles" => Some(self.roles.iter().map(AsRef::as_ref).collect()),
			_ => None,
		}
	}
}

#[cfg(test)]
mod access_level_tests {
	use super::{
		AccessLevel, Capability, DriveTarget, ScopeSet, TokenScope, delegated_scope, scope_for_log,
	};

	#[test]
	fn drive_scope_parse_and_round_trip() {
		for (s, drive, access) in [
			("file:__root__:R", DriveTarget::Main, AccessLevel::Read),
			("file:__root__:W", DriveTarget::Main, AccessLevel::Write),
			("file:~close-friends:R", DriveTarget::Room("close-friends".into()), AccessLevel::Read),
			("file:~board:W", DriveTarget::Room("board".into()), AccessLevel::Write),
			("file:*:R", DriveTarget::All, AccessLevel::Read),
			("file:*:W", DriveTarget::All, AccessLevel::Write),
		] {
			let parsed = TokenScope::parse(s);
			assert_eq!(parsed, Some(TokenScope::Drive { drive: drive.clone(), access }), "{s}");
			assert_eq!(parsed.as_ref().and_then(TokenScope::file_grant), None, "{s}");
			let lvl = access.to_scope_char().unwrap_or('?');
			assert_eq!(format!("file:{drive}:{lvl}"), s);
		}
		for bad in [
			"file:~Bad:W",
			"file:~-x:W",
			"file:~x:C",
			"file:__root__:W:ref",
			"file:~:W",
			"file:*:C",
			"file:__root__:A",
			"file:~x:R:ref",
			"file:~a~b:W",
		] {
			assert_eq!(TokenScope::parse(bad), None, "{bad}");
		}
		// A `~` inside an entry id is not a room.
		assert!(matches!(TokenScope::parse("file:f1~abc:W"), Some(TokenScope::File { .. })));
	}

	#[test]
	fn drive_target_matches_channel() {
		let room = DriveTarget::Room("board".into());
		assert!(DriveTarget::Main.matches(None, "club.test"));
		assert!(!DriveTarget::Main.matches(Some("@club.test~board"), "club.test"));
		assert!(room.matches(Some("@club.test~board"), "club.test"));
		assert!(!room.matches(None, "club.test"));
		assert!(!room.matches(Some("@club.test~boards"), "club.test"));
		assert!(!room.matches(Some("@other.test~board"), "club.test"));
		assert!(!room.matches(Some("club.test~board"), "club.test"));
		assert!(DriveTarget::All.matches(None, "club.test"));
		assert!(DriveTarget::All.matches(Some("@club.test~board"), "club.test"));
	}

	#[test]
	fn scope_for_log_drops_share_link_ref() {
		assert_eq!(scope_for_log("file:F:R:ref"), "file:F:R");
		assert_eq!(scope_for_log("file:F:R"), "file:F:R");
		assert_eq!(scope_for_log("apkg:publish"), "apkg:publish");
		assert_eq!(scope_for_log("carddav:read,caldav:read"), "carddav:read,caldav:read");
	}

	#[test]
	fn perm_char_keeps_admin_distinct() {
		assert_eq!(AccessLevel::from_perm_char('A'), AccessLevel::Admin);
		assert_eq!(AccessLevel::from_perm_char('W'), AccessLevel::Write);
		assert_eq!(AccessLevel::from_perm_char('C'), AccessLevel::Comment);
		assert_eq!(AccessLevel::from_perm_char('R'), AccessLevel::Read);
		// Corrupt rows fail safe to the weakest level.
		assert_eq!(AccessLevel::from_perm_char('?'), AccessLevel::Read);
	}

	#[test]
	fn to_perm_char_is_the_injective_inverse() {
		for level in
			[AccessLevel::Read, AccessLevel::Comment, AccessLevel::Write, AccessLevel::Admin]
		{
			let c = level.to_perm_char().expect("every level above None has a char");
			assert_eq!(AccessLevel::from_perm_char(c), level);
		}
		// `None` has no char — the caller clears the stored value instead.
		assert_eq!(AccessLevel::None.to_perm_char(), None);
	}

	#[test]
	fn str_name_round_trips_every_variant() {
		// The ABAC attribute bag carries the level as an untyped string, so this round trip is the
		// only thing keeping that gate's ordering in step with this enum.
		for level in [
			AccessLevel::None,
			AccessLevel::Read,
			AccessLevel::Comment,
			AccessLevel::Write,
			AccessLevel::Admin,
		] {
			assert_eq!(AccessLevel::from_str_name(level.as_str()), Some(level));
		}
		// Unknown names yield `None`, distinct from `Some(AccessLevel::None)` — a recognized
		// "no access" — so the caller denies rather than guessing.
		assert_eq!(AccessLevel::from_str_name("bogus"), None);
		assert_eq!(AccessLevel::from_str_name(""), None);
		// Case-sensitive: `as_str` only ever emits lowercase.
		assert_eq!(AccessLevel::from_str_name("Write"), None);
	}

	#[test]
	fn scope_char_caps_admin_at_write() {
		assert_eq!(AccessLevel::Admin.to_scope_char(), Some('W'));
		assert_eq!(AccessLevel::Write.to_scope_char(), Some('W'));
		assert_eq!(AccessLevel::Comment.to_scope_char(), Some('C'));
		assert_eq!(AccessLevel::Read.to_scope_char(), Some('R'));
		// "No access" is not a read scope: it has no char at all, so a caller cannot accidentally
		// mint `file:{id}:R` out of a denial.
		assert_eq!(AccessLevel::None.to_scope_char(), None);
	}

	#[test]
	fn predicates_follow_the_ordering() {
		assert!(AccessLevel::Admin.can_read());
		assert!(AccessLevel::Admin.can_comment());
		assert!(AccessLevel::Admin.can_write());
		assert!(AccessLevel::Admin.can_manage_shares());

		assert!(AccessLevel::Write.can_write());
		assert!(!AccessLevel::Write.can_manage_shares());
		assert!(!AccessLevel::Comment.can_write());
		assert!(AccessLevel::Comment.can_comment());
		assert!(!AccessLevel::Read.can_comment());
		assert!(AccessLevel::Read.can_read());
		assert!(!AccessLevel::None.can_read());
	}

	#[test]
	fn scope_parse_rejects_an_admin_level_char() {
		// `'A'` must not parse: callers treat an unparseable scope as deny, whereas a fallback
		// would widen it into a valid Read scope.
		assert_eq!(TokenScope::parse("file:f1~abc:A"), None);
		assert_eq!(TokenScope::parse("file:f1~abc:X"), None);
		assert_eq!(
			TokenScope::parse("file:f1~abc:W"),
			Some(TokenScope::File {
				file_id: "f1~abc".to_string(),
				access: AccessLevel::Write,
				ref_id: None
			})
		);
		assert_eq!(
			TokenScope::parse("file:f1~abc:R"),
			Some(TokenScope::File {
				file_id: "f1~abc".to_string(),
				access: AccessLevel::Read,
				ref_id: None
			})
		);
		assert_eq!(
			TokenScope::parse("file:f1~abc:C:zqref"),
			Some(TokenScope::File {
				file_id: "f1~abc".to_string(),
				access: AccessLevel::Comment,
				ref_id: Some("zqref".into())
			})
		);
		assert_eq!(TokenScope::parse("file:f1~abc:C:"), None);
		assert_eq!(TokenScope::parse("file:f1~abc:C:r:x"), None);
	}

	#[test]
	fn remote_file_scope_parse_and_file_grant() {
		let rfile = TokenScope::parse("rfile:bob.example:f1~x:W");
		assert_eq!(
			rfile,
			Some(TokenScope::RemoteFile {
				id_tag: "bob.example".to_string(),
				file_id: "f1~x".to_string(),
				access: AccessLevel::Write,
			})
		);
		assert_eq!(rfile.as_ref().and_then(TokenScope::file_grant), None);
		for target in ["__root__", "~board", "*"] {
			assert_eq!(
				TokenScope::parse(&format!("rfile:bob.example:{target}:R")),
				Some(TokenScope::RemoteFile {
					id_tag: "bob.example".to_string(),
					file_id: target.to_string(),
					access: AccessLevel::Read,
				}),
				"{target}"
			);
		}
		for bad in [
			"rfile::f1~x:W",
			"rfile:Bob.example:f1~x:W",
			"rfile:bob.example:f1~x:C",
			"rfile:bob.example:f1~x",
			"rfile:bob.example:f1~x:W:extra",
			"rfile:bob.example::R",
			"rfile:bob.example:~Bad:W",
			"rfile:bob.example:~:R",
			"device:abc",
		] {
			assert_eq!(TokenScope::parse(bad), None, "{bad}");
		}
		let file = TokenScope::parse("file:f1~abc:R");
		assert_eq!(
			file.as_ref().and_then(TokenScope::file_grant),
			Some(("f1~abc", AccessLevel::Read))
		);
		assert_eq!(
			TokenScope::parse("apkg:publish").as_ref().and_then(TokenScope::file_grant),
			None
		);
	}

	#[test]
	fn scope_set_parses_mixed_lists() {
		assert_eq!(
			ScopeSet::parse("file:abc:W,notifications:read,notifications:push"),
			Some(ScopeSet {
				delegated: vec![TokenScope::File {
					file_id: "abc".to_string(),
					access: AccessLevel::Write,
					ref_id: None
				}],
				caps: vec![Capability::NotificationsRead, Capability::NotificationsPush],
				post_channels: vec![],
			})
		);
		assert_eq!(
			ScopeSet::parse("carddav:read, caldav:read"),
			Some(ScopeSet {
				delegated: vec![],
				caps: vec![Capability::CardDavRead, Capability::CalDavRead],
				post_channels: vec![],
			})
		);
		assert_eq!(
			ScopeSet::parse("file:f1~a:R"),
			Some(ScopeSet {
				delegated: vec![TokenScope::File {
					file_id: "f1~a".to_string(),
					access: AccessLevel::Read,
					ref_id: None
				}],
				caps: vec![],
				post_channels: vec![],
			})
		);
		// Post channels: alone, or next to file roots, drives and capabilities.
		assert_eq!(
			ScopeSet::parse("messages:post:~general"),
			Some(ScopeSet {
				delegated: vec![],
				caps: vec![],
				post_channels: vec!["general".to_string()],
			})
		);
		let set = ScopeSet::parse(
			"file:a:R,messages:post:~general,file:~ops:W,messages:post:~fin-2,notifications:read",
		);
		assert_eq!(set.as_ref().map(|s| s.delegated.len()), Some(2));
		assert_eq!(set.as_ref().map(|s| s.caps.len()), Some(1));
		assert_eq!(
			set.as_ref().map(|s| s.post_channels.clone()),
			Some(vec!["general".to_string(), "fin-2".to_string()])
		);
		// Post entries do not count against the delegated cap, and ten rooms is allowed.
		let ten_posts = (0..10).map(|i| format!("messages:post:~r{i}")).collect::<Vec<_>>();
		assert!(ScopeSet::parse(&ten_posts.join(",")).is_some());
		let ten_files = (0..10).map(|i| format!("file:f{i}:R")).collect::<Vec<_>>().join(",");
		assert!(ScopeSet::parse(&format!("{ten_files},messages:post:~general")).is_some());
		// Several file roots and drives mix, each with its own level.
		let set = ScopeSet::parse("file:a:W,file:f1~b:R,file:__root__:R,file:~ops:W,file:*:R");
		assert_eq!(set.as_ref().map(|s| s.delegated.len()), Some(5));
		assert_eq!(
			set.as_ref().map(|s| s.file_roots().collect::<Vec<_>>()),
			Some(vec![("a", AccessLevel::Write), ("f1~b", AccessLevel::Read)])
		);
		assert_eq!(
			set.as_ref().map(|s| s.drives().collect::<Vec<_>>()),
			Some(vec![
				(&DriveTarget::Main, AccessLevel::Read),
				(&DriveTarget::Room("ops".into()), AccessLevel::Write),
				(&DriveTarget::All, AccessLevel::Read),
			])
		);
		assert_eq!(set.as_ref().and_then(ScopeSet::single), None);
		// Duplicate capabilities are tolerated.
		assert!(ScopeSet::parse("caldav:read,caldav:read").is_some());
	}

	#[test]
	fn scope_set_rejects_malformed_lists() {
		for bad in ["file:a:W,bogus", "", ",", "file:a:W,", " "] {
			assert_eq!(ScopeSet::parse(bad), None, "{bad:?}");
		}
		// The same target twice, whatever the levels.
		for bad in [
			"file:a:W,file:a:R",
			"file:a:R,file:a:R",
			"file:*:W,file:*:R",
			"file:~x:R,file:~x:W",
		] {
			assert_eq!(ScopeSet::parse(bad), None, "{bad:?}");
		}
		// apkg:publish, rfile: and share-link entries must stand alone.
		for bad in [
			"apkg:publish,file:a:R",
			"file:__root__:W,apkg:publish",
			"rfile:club.example:f1:R,file:a:R",
			"rfile:club.example:f1:R,rfile:club.example:f2:R",
			"file:a:R:ref1,file:b:R",
			"file:__root__:R,file:a:R:ref1",
		] {
			assert_eq!(ScopeSet::parse(bad), None, "{bad:?}");
		}
		// More than ten delegated entries.
		let eleven = (0..11).map(|i| format!("file:f{i}:R")).collect::<Vec<_>>().join(",");
		assert_eq!(ScopeSet::parse(&eleven), None);
		// Post channels: invalid or repeated rooms, more than ten, or next to a solo entry.
		for bad in [
			"messages:post:~",
			"messages:post:general",
			"messages:post:~General",
			"messages:post:~-x",
			"messages:post:~a~b",
			"messages:post:~a,b",
			"messages:post:~*",
			"messages:post",
			"messages:post:~x,messages:post:~x",
			"apkg:publish,messages:post:~x",
			"messages:post:~x,rfile:club.example:f1:R",
			"messages:post:~x,file:a:R:ref1",
		] {
			assert_eq!(ScopeSet::parse(bad), None, "{bad:?}");
		}
		let eleven = (0..11).map(|i| format!("messages:post:~r{i}")).collect::<Vec<_>>().join(",");
		assert_eq!(ScopeSet::parse(&eleven), None);
	}

	#[test]
	fn scope_set_has_and_delegated_scope() {
		let set = ScopeSet::parse("file:abc:W,notifications:read");
		assert!(set.as_ref().is_some_and(|s| s.has(Capability::NotificationsRead)));
		assert!(set.as_ref().is_some_and(|s| !s.has(Capability::CardDavRead)));
		assert_eq!(delegated_scope("carddav:read,caldav:write"), None);
		assert_eq!(delegated_scope("file:a:W,bogus"), None);
		assert_eq!(delegated_scope("file:a:W,file:b:R"), None);
		assert_eq!(delegated_scope("file:a:W,file:__root__:R"), None);
		assert_eq!(delegated_scope("messages:post:~general"), None);
		assert_eq!(
			delegated_scope("file:abc:W, carddav:read"),
			Some(TokenScope::File {
				file_id: "abc".to_string(),
				access: AccessLevel::Write,
				ref_id: None
			})
		);
		for c in [
			Capability::CardDavRead,
			Capability::CardDavWrite,
			Capability::CalDavRead,
			Capability::CalDavWrite,
			Capability::NotificationsRead,
			Capability::NotificationsPush,
		] {
			assert_eq!(Capability::parse(c.as_str()), Some(c));
		}
	}
}

/// What a storage-file compaction gave back.
///
/// `bytes_before`/`bytes_after` are summed over every file the adapter rewrote;
/// `files` is how many it touched. All zero means the adapter does not support
/// compaction, which is the trait's default.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompactReport {
	pub files: usize,
	pub bytes_before: u64,
	pub bytes_after: u64,
}

/// Memory limits for the document stores' database files.
#[derive(Debug, Clone, Copy)]
pub struct CacheLimits {
	/// Page cache limit of one open database file, in bytes.
	pub db_file_bytes: usize,
	/// Seconds without use after which a database file is closed.
	pub idle_secs: u64,
}

impl Default for CacheLimits {
	fn default() -> Self {
		Self { db_file_bytes: 32 * 1024 * 1024, idle_secs: 3600 }
	}
}

/// Page cache held by one open database file.
#[derive(Debug, Clone, Copy)]
pub struct CacheUsage {
	/// Owner of the file; `None` for a file shared by all tenants.
	pub tn_id: Option<TnId>,
	pub bytes: u64,
}

/// The tenant a `tn_<id>.db` file belongs to; `None` for a file shared by all tenants.
pub fn tenant_of_db_file(path: &std::path::Path) -> Option<TnId> {
	path.file_stem()?.to_str()?.strip_prefix("tn_")?.parse().ok().map(TnId)
}

/// SQLite's default page-cache limit per connection (`cache_size` -2000), which the SQLite
/// adapters' connect options do not override.
pub const SQLITE_PAGE_CACHE_BYTES: u64 = 2_048_000;

#[cfg(test)]
mod api_time_tests {
	use super::{ApiTime, Timestamp};
	use serde_json::json;

	#[test]
	fn serializes_as_rfc3339_utc() {
		let v = serde_json::to_value(ApiTime(1_705_320_000)).ok();
		assert_eq!(v, Some(json!("2024-01-15T12:00:00Z")));
	}

	#[test]
	fn round_trips() {
		let t = ApiTime(1_705_320_000);
		let back: Option<ApiTime> =
			serde_json::to_string(&t).ok().and_then(|s| serde_json::from_str(&s).ok());
		assert_eq!(back, Some(t));
	}

	#[test]
	fn accepts_offsets_and_normalizes_to_utc() {
		let t: Option<ApiTime> = serde_json::from_value(json!("2024-01-15T14:00:00+02:00")).ok();
		assert_eq!(t, Some(ApiTime(1_705_320_000)));
	}

	#[test]
	fn rejects_integers_and_garbage() {
		assert!(serde_json::from_value::<ApiTime>(json!(1_705_320_000)).is_err());
		assert!(serde_json::from_value::<ApiTime>(json!("yesterday")).is_err());
	}

	#[test]
	fn option_null_and_timestamp_conversion() {
		let none: Option<Option<ApiTime>> = serde_json::from_value(json!(null)).ok();
		assert_eq!(none, Some(None));
		assert_eq!(serde_json::to_value(None::<ApiTime>).ok(), Some(json!(null)));
		assert_eq!(Timestamp::from(ApiTime::from(Timestamp(42))), Timestamp(42));
	}
}

#[cfg(test)]
mod cursor_tests {
	use super::CursorData;

	#[test]
	fn parse_offset_and_int() {
		assert_eq!(CursorData::parse_offset(None).ok(), Some(0));
		assert_eq!(CursorData::parse_offset(Some(&CursorData::offset(7))).ok(), Some(7));
		assert_eq!(CursorData::parse_int(None, "audit").ok(), Some(None));
		let c = CursorData::int("audit", 42);
		assert_eq!(CursorData::parse_int(Some(&c), "audit").ok(), Some(Some(42)));
		assert!(CursorData::parse_int(Some(&c), "share").is_err());
		assert!(CursorData::parse_offset(Some(&c)).is_err());
		assert!(CursorData::parse_offset(Some(&CursorData::int("offset", -1))).is_err());
		assert!(CursorData::parse_offset(Some("garbage!")).is_err());
	}
}

#[cfg(test)]
mod api_response_tests {
	use super::ApiResponse;
	use serde_json::json;

	#[test]
	fn envelope_carries_only_data_next_total() {
		let plain = serde_json::to_value(ApiResponse::new(1)).ok();
		assert_eq!(plain, Some(json!({ "data": 1 })));
		let page = ApiResponse::with_next(vec![1], Some("c".into())).with_total(5);
		assert_eq!(
			serde_json::to_value(page).ok(),
			Some(json!({ "data": [1], "next": "c", "total": 5 }))
		);
		let last = serde_json::to_value(ApiResponse::with_next(vec![1], None)).ok();
		assert_eq!(last, Some(json!({ "data": [1] })));
	}
}

#[cfg(test)]
mod public_settings_tests {
	use super::{ConnectionMode, DefaultRelation, PublicProfileSettings};

	#[test]
	fn unknown_peer_settings_still_decode() -> Result<(), serde_json::Error> {
		let s: PublicProfileSettings = serde_json::from_str(
			r#"{"connectionMode":"Z","defaultRelation":"wave","allowFollowers":"yes"}"#,
		)?;
		assert_eq!(s.connection_mode, None);
		assert_eq!(s.default_relation, None);
		assert_eq!(s.allow_followers, None);
		let s: PublicProfileSettings = serde_json::from_str(
			r#"{"connectionMode":"A","defaultRelation":"follow","allowFollowers":false}"#,
		)?;
		assert_eq!(s.connection_mode, Some(ConnectionMode::AutoAccept));
		assert_eq!(s.default_relation, Some(DefaultRelation::Follow));
		assert_eq!(s.allow_followers, Some(false));
		Ok(())
	}

	#[test]
	fn parse_follows_the_serde_names() {
		assert_eq!(ConnectionMode::parse("I"), Some(ConnectionMode::Ignore));
		assert_eq!(ConnectionMode::parse("Manual"), None);
		assert_eq!(DefaultRelation::parse("connect"), Some(DefaultRelation::Connect));
		assert_eq!(DefaultRelation::parse("Follow"), None);
	}

	#[test]
	fn ignore_is_shown_as_manual() {
		assert_eq!(ConnectionMode::Ignore.public(), ConnectionMode::Manual);
		assert_eq!(ConnectionMode::AutoAccept.public(), ConnectionMode::AutoAccept);
		assert_eq!(ConnectionMode::Manual.public(), ConnectionMode::Manual);
	}
}

// vim: ts=4
