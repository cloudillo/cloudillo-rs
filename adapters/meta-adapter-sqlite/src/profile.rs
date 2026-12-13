// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Profile management and caching

use std::collections::HashMap;
use std::fmt::Write;

use sqlx::{Row, SqlitePool};

use crate::utils::{Db, begin_write, collect_res, inspect, map_res, push_patch};
use cloudillo_types::meta_adapter::{
	ListProfileOptions, Profile, ProfileBadgeRow, ProfileConnectionStatus, ProfileData,
	ProfileRelation, ProfileStatus, ProfileTrust, ProfileType, PublicProfileRow,
	UpsertProfileFields, UpsertResult,
};
use cloudillo_types::roles::ROLE_HIERARCHY;
use cloudillo_types::types::{BadgeView, PublicProfile};
use cloudillo_types::utils::{normalize_id_tag, parse_roles};
use cloudillo_types::{prelude::*, types::ApiTime};

/// A profile in a relationship with the tenant. NULL when all columns are NULL — wrap in
/// `coalesce(.., 0)` before negating.
macro_rules! related_sql {
	() => {
		"(following = 1 OR follower = 1 OR connected = 1 OR connected = 'R')"
	};
}

/// Parse the `status` CHAR(1) column into a `ProfileStatus` value.
fn parse_status(row: &sqlx::sqlite::SqliteRow) -> Result<Option<ProfileStatus>, sqlx::Error> {
	let raw: Option<String> = row.try_get("status")?;
	Ok(match raw.as_deref() {
		Some("A") => Some(ProfileStatus::Active),
		Some("B") => Some(ProfileStatus::Blocked),
		Some("M") => Some(ProfileStatus::Muted),
		Some("S") => Some(ProfileStatus::Suspended),
		Some("X") => Some(ProfileStatus::Banned),
		Some(other) => {
			warn!("Unknown profile status code: {:?}", other);
			None
		}
		None => None,
	})
}

/// Parse connected column value to ProfileConnectionStatus
/// Handles both TEXT ("0", "R", "1") and INTEGER (0, 1) values from SQLite
fn parse_connected(row: &sqlx::sqlite::SqliteRow) -> ProfileConnectionStatus {
	// Try as String first (for "0", "R", "1" values)
	if let Ok(val) = row.try_get::<Option<String>, _>("connected") {
		return match val.as_deref() {
			Some("1") => ProfileConnectionStatus::Connected,
			Some("R") => ProfileConnectionStatus::RequestPending,
			_ => ProfileConnectionStatus::Disconnected,
		};
	}
	// Fall back to integer (for legacy 0/1 values)
	if let Ok(val) = row.try_get::<Option<i64>, _>("connected") {
		return match val {
			Some(1) => ProfileConnectionStatus::Connected,
			_ => ProfileConnectionStatus::Disconnected,
		};
	}
	// Default to disconnected if nothing works
	ProfileConnectionStatus::Disconnected
}

/// Database value for connected column - can be integer (0, 1) or text ('R')
enum ConnectedDbValue {
	Int(i64),
	Text(&'static str),
}

impl<'q> sqlx::Encode<'q, sqlx::Sqlite> for ConnectedDbValue {
	fn encode_by_ref(
		&self,
		buf: &mut <sqlx::Sqlite as sqlx::Database>::ArgumentBuffer,
	) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
		match self {
			ConnectedDbValue::Int(i) => {
				<i64 as sqlx::Encode<'q, sqlx::Sqlite>>::encode_by_ref(i, buf)
			}
			ConnectedDbValue::Text(s) => {
				<&str as sqlx::Encode<'q, sqlx::Sqlite>>::encode_by_ref(s, buf)
			}
		}
	}
}

impl sqlx::Type<sqlx::Sqlite> for ConnectedDbValue {
	fn type_info() -> <sqlx::Sqlite as sqlx::Database>::TypeInfo {
		<i64 as sqlx::Type<sqlx::Sqlite>>::type_info()
	}

	fn compatible(ty: &<sqlx::Sqlite as sqlx::Database>::TypeInfo) -> bool {
		<i64 as sqlx::Type<sqlx::Sqlite>>::compatible(ty)
			|| <&str as sqlx::Type<sqlx::Sqlite>>::compatible(ty)
	}
}

/// Convert ProfileConnectionStatus to database value
fn connected_to_db(status: ProfileConnectionStatus) -> ConnectedDbValue {
	match status {
		ProfileConnectionStatus::Disconnected => ConnectedDbValue::Int(0),
		ProfileConnectionStatus::RequestPending => ConnectedDbValue::Text("R"),
		ProfileConnectionStatus::Connected => ConnectedDbValue::Int(1),
	}
}

/// Parse the `trust` CHAR(1) column into a `ProfileTrust` value.
/// Unknown characters and NULL map to `None` (default "ask" behavior).
fn parse_trust(row: &sqlx::sqlite::SqliteRow) -> Result<Option<ProfileTrust>, sqlx::Error> {
	let raw: Option<String> = row.try_get("trust")?;
	Ok(match raw.as_deref() {
		Some("A") => Some(ProfileTrust::Always),
		Some("N") => Some(ProfileTrust::Never),
		_ => None,
	})
}

/// `hats` is stored as a JSON array so `""` (as yourself) round-trips unambiguously.
/// An unparseable value reads as no list: it is a UI preference, not access state.
fn parse_hats(row: &sqlx::sqlite::SqliteRow) -> Result<Option<Box<[Box<str>]>>, sqlx::Error> {
	Ok(row
		.try_get::<Option<String>, _>("hats")?
		.and_then(|s| serde_json::from_str::<Vec<Box<str>>>(&s).ok())
		.map(Vec::into_boxed_slice))
}

/// Convert a `ProfileTrust` to its CHAR(1) database representation.
fn trust_to_db(trust: ProfileTrust) -> &'static str {
	match trust {
		ProfileTrust::Always => "A",
		ProfileTrust::Never => "N",
	}
}

/// Role rank of a profile row as SQL: its highest stored role's index in `ROLE_HIERARCHY`,
/// else `follower` for a follower or connection (as `effective_roles` and the shell's
/// `clearsFloor`), else 0. `roles` holds the comma-separated highest roles.
fn role_rank_sql() -> &'static str {
	static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
	SQL.get_or_init(|| {
		let mut sql = String::from("(CASE");
		for (rank, role) in ROLE_HIERARCHY.iter().enumerate().skip(1).rev() {
			let _ = write!(
				sql,
				" WHEN instr(','||replace(coalesce(roles,''),' ','')||',', ',{role},')>0 THEN {rank}"
			);
		}
		// `connected=1` matches both the TEXT '1' and the legacy INTEGER 1.
		sql += " WHEN follower=1 OR connected=1 THEN 1 ELSE 0 END)";
		sql
	})
}

/// The `WHERE` clause shared by [`list`] and [`count`].
fn push_profile_filters(
	query: &mut sqlx::QueryBuilder<sqlx::Sqlite>,
	tn_id: TnId,
	opts: &ListProfileOptions,
) {
	query.push(" WHERE type IS NOT NULL AND profiles.tn_id=").push_bind(tn_id.0);

	if let Some(typ) = opts.typ {
		let type_char = match typ {
			ProfileType::Person => "P",
			ProfileType::Community => "C",
		};
		query.push(" AND type=").push_bind(type_char);
	}

	if let Some(status) = &opts.status {
		// Active is stored as NULL in the `status` column. If the caller asked
		// for Active, legacy NULL rows must match too.
		let include_null = status.iter().any(|s| matches!(s, ProfileStatus::Active));
		if include_null {
			query.push(" AND (status IS NULL OR status IN (");
		} else {
			query.push(" AND status IN (");
		}
		for (i, s) in status.iter().enumerate() {
			if i > 0 {
				query.push(", ");
			}
			let status_char = match s {
				ProfileStatus::Active => "A",
				ProfileStatus::Blocked => "B",
				ProfileStatus::Muted => "M",
				ProfileStatus::Suspended => "S",
				ProfileStatus::Banned => "X",
			};
			query.push_bind(status_char);
		}
		if include_null {
			query.push("))");
		} else {
			query.push(")");
		}
	}

	if let Some(connected) = opts.connected {
		match connected {
			ProfileConnectionStatus::Disconnected => {
				query.push(" AND (connected IS NULL OR connected=0)");
			}
			ProfileConnectionStatus::RequestPending => {
				query.push(" AND connected='R'");
			}
			ProfileConnectionStatus::Connected => {
				query.push(" AND connected=1");
			}
		}
	}

	if let Some(following) = opts.following {
		query.push(" AND following=").push_bind(following);
	}

	if let Some(follower) = opts.follower {
		if follower {
			query.push(" AND follower=1");
		} else {
			query.push(" AND (follower IS NULL OR follower=0)");
		}
	}

	if let Some(q) = &opts.q {
		let escaped_q = crate::utils::escape_like(q);
		query
			.push(" AND (name LIKE ")
			.push_bind(format!("%{}%", escaped_q))
			.push(" ESCAPE '\\' OR id_tag LIKE ")
			.push_bind(format!("%{}%", escaped_q))
			.push(" ESCAPE '\\')");
	}

	if let Some(id_tag) = &opts.id_tag {
		query.push(" AND id_tag=").push_bind(normalize_id_tag(id_tag).into_owned());
	}

	if let Some(id_tag) = &opts.exclude_id_tag {
		query.push(" AND id_tag!=").push_bind(normalize_id_tag(id_tag).into_owned());
	}

	if let Some(trust_set) = opts.trust_set {
		if trust_set {
			query.push(" AND trust IS NOT NULL");
		} else {
			query.push(" AND trust IS NULL");
		}
	}

	if let Some(hidden) = opts.hidden_in_home {
		if hidden {
			query.push(" AND hidden_in_home=1");
		} else {
			query.push(" AND (hidden_in_home IS NULL OR hidden_in_home=0)");
		}
	}

	if let Some(min) = opts.min_role {
		query.push(format!(" AND {}>={min}", role_rank_sql()));
	}
}

/// Count profiles matching the filters of `opts` (no paging, no sort)
pub(crate) async fn count(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &ListProfileOptions,
) -> ClResult<i64> {
	let mut query = sqlx::QueryBuilder::new("SELECT COUNT(*) FROM profiles");
	push_profile_filters(&mut query, tn_id, opts);
	let row = query.build().fetch_one(db).await.db()?;
	row.try_get(0).db()
}

/// List profiles with filtering options
pub(crate) async fn list(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &ListProfileOptions,
) -> ClResult<Vec<Profile<Box<str>>>> {
	let mut query = sqlx::QueryBuilder::new(concat!(
		"SELECT id_tag, name, type, profile_pic, status, synced_at, following, follower, connected, roles, trust, hidden_in_home, hat_roles, peer_hat_roles, hats, ",
		crate::reader_state::rs_cols!("rm"),
		", ",
		crate::reader_state::rs_cols!("rp"),
		" FROM profiles LEFT JOIN reader_state rm ON rm.tn_id=profiles.tn_id AND rm.kind='P:MSG' AND rm.ref=profiles.id_tag LEFT JOIN reader_state rp ON rp.tn_id=profiles.tn_id AND rp.kind='P:POST' AND rp.ref=profiles.id_tag",
	));
	push_profile_filters(&mut query, tn_id, opts);

	match opts.sort.as_deref() {
		None => {
			// Default is the name-ordered top-100 every UI listing expects. `limit`/`after_id_tag`
			// switch to an `id_tag` keyset — the only order stable enough to walk a whole tenant
			// while it is being written to.
			if let (None, None) = (opts.limit, &opts.after_id_tag) {
				query.push(" ORDER BY name LIMIT 100");
			} else {
				if let Some(after) = &opts.after_id_tag {
					query.push(" AND id_tag > ").push_bind(normalize_id_tag(after).into_owned());
				}
				query
					.push(" ORDER BY id_tag LIMIT ")
					.push_bind(i64::from(opts.limit.unwrap_or(100).clamp(1, 1000)));
			}
		}
		Some("role") => {
			let rank = role_rank_sql();
			let desc = match opts.sort_dir.as_deref() {
				None | Some("desc") => true,
				Some("asc") => false,
				Some(d) => return Err(Error::ValidationError(format!("unknown sortDir `{d}`"))),
			};
			if let (Some(after_rank), Some(after)) = (opts.after_rank, &opts.after_id_tag) {
				let after = normalize_id_tag(after).into_owned();
				query
					.push(format!(" AND ({rank} {} ", if desc { '<' } else { '>' }))
					.push_bind(after_rank)
					.push(format!(" OR ({rank}="))
					.push_bind(after_rank)
					.push(" AND id_tag>")
					.push_bind(after)
					.push("))");
			}
			query
				.push(format!(
					" ORDER BY {rank} {}, id_tag ASC LIMIT ",
					if desc { "DESC" } else { "ASC" }
				))
				.push_bind(i64::from(opts.limit.unwrap_or(100).clamp(1, 1000)));
		}
		Some(s) => return Err(Error::ValidationError(format!("unknown sort `{s}`"))),
	}

	let res = query.build().fetch_all(db).await.db()?;

	collect_res(res.iter().map(|row| {
		let type_str: Option<&str> = row.try_get("type")?;
		let typ = match type_str {
			Some("P") => ProfileType::Person,
			Some("C") => ProfileType::Community,
			_ => return Err(sqlx::Error::RowNotFound),
		};

		Ok(Profile {
			id_tag: row.try_get("id_tag")?,
			name: row.try_get("name")?,
			typ,
			profile_pic: row.try_get("profile_pic")?,
			status: parse_status(row)?,
			synced_at: row.try_get::<Option<i64>, _>("synced_at")?.map(Timestamp),
			following: row.try_get("following")?,
			follower: row.try_get::<Option<bool>, _>("follower")?.unwrap_or(false),
			connected: parse_connected(row),
			roles: row.try_get::<Option<String>, _>("roles")?.map(|s| {
				s.split(',').map(|r| Box::from(r.trim())).collect::<Vec<_>>().into_boxed_slice()
			}),
			trust: parse_trust(row)?,
			msg_state: crate::reader_state::parse_row(row, "rm")?,
			feed_state: crate::reader_state::parse_row(row, "rp")?,
			hidden_in_home: row.try_get::<Option<i64>, _>("hidden_in_home")?.map(|v| v != 0),
			hat_roles: row.try_get("hat_roles")?,
			peer_hat_roles: row.try_get("peer_hat_roles")?,
			hats: parse_hats(row)?,
		})
	}))
}

/// Get relationships for multiple target profiles in a single query
///
/// Returns a HashMap of target_id_tag -> `ProfileRelation`, keyed by the
/// id_tags the caller passed in, verbatim — not by the canonical form the rows
/// are stored under.
pub(crate) async fn get_relationships(
	db: &SqlitePool,
	tn_id: TnId,
	target_id_tags: &[&str],
) -> ClResult<HashMap<String, ProfileRelation>> {
	if target_id_tags.is_empty() {
		return Ok(HashMap::new());
	}

	// Build query with IN clause for batch lookup
	let mut query = sqlx::QueryBuilder::new(
		"SELECT id_tag, following, follower, connected FROM profiles WHERE tn_id=",
	);
	query.push_bind(tn_id.0);
	query.push(" AND id_tag");
	push_id_tag_in(&mut query, target_id_tags);

	let rows = query.build().fetch_all(db).await.db()?;

	let mut by_canonical = HashMap::with_capacity(rows.len());
	for row in rows {
		let id_tag: String = row.try_get("id_tag").db()?;
		// Both columns are nullable. Migration 34 backfills `follower = 1` for existing
		// followers but writes no `0` for everyone else, and `following` is never backfilled
		// at all — so NULLs survive in both on any upgraded database. Decode them the way
		// `list`/`read` above already do: a `try_get::<bool, _>` on a NULL errors out the
		// whole call, and `abac::subject_relation_to_tenant` swallows that into "no
		// relationship", silently hiding every relationship-gated row.
		let following: bool = row.try_get::<Option<bool>, _>("following").db()?.unwrap_or(false);
		let follower: bool = row.try_get::<Option<bool>, _>("follower").db()?.unwrap_or(false);
		let connected = parse_connected(&row).is_connected();
		by_canonical.insert(id_tag, ProfileRelation { following, follower, connected });
	}

	// Rows come back under the canonical id_tag; callers key by the string they
	// passed in, so map back before returning.
	let mut result = HashMap::with_capacity(target_id_tags.len());
	for original in target_id_tags {
		if let Some(&rel) = by_canonical.get(normalize_id_tag(original).as_ref()) {
			result.insert((*original).to_string(), rel);
		}
	}

	Ok(result)
}

/// Read a single profile by id_tag
pub(crate) async fn read(
	db: &SqlitePool,
	tn_id: TnId,
	id_tag: &str,
) -> ClResult<(Box<str>, Profile<Box<str>>)> {
	let id_tag = normalize_id_tag(id_tag);
	let res = sqlx::query(
		concat!(
			"SELECT id_tag, type, name, profile_pic, status, synced_at, perm, following, follower, connected, roles, trust, hidden_in_home, hat_roles, peer_hat_roles, hats, etag, ",
			crate::reader_state::rs_cols!("rm"),
			", ",
			crate::reader_state::rs_cols!("rp"),
			" FROM profiles LEFT JOIN reader_state rm ON rm.tn_id=profiles.tn_id AND rm.kind='P:MSG' AND rm.ref=profiles.id_tag LEFT JOIN reader_state rp ON rp.tn_id=profiles.tn_id AND rp.kind='P:POST' AND rp.ref=profiles.id_tag",
			" WHERE profiles.tn_id=? AND profiles.id_tag=?",
		),
	)
	.bind(tn_id.0)
	.bind(id_tag.as_ref())
	.fetch_one(db)
	.await;

	map_res(res, |row| {
		let id_tag = row.try_get("id_tag")?;
		let type_str: Option<&str> = row.try_get("type")?;
		let typ = match type_str {
			Some("P") => ProfileType::Person,
			Some("C") => ProfileType::Community,
			_ => return Err(sqlx::Error::RowNotFound),
		};
		let etag = row.try_get("etag")?;
		let profile = Profile {
			id_tag,
			typ,
			name: row.try_get("name")?,
			profile_pic: row.try_get("profile_pic")?,
			status: parse_status(&row)?,
			synced_at: row.try_get::<Option<i64>, _>("synced_at")?.map(Timestamp),
			following: row.try_get("following")?,
			follower: row.try_get::<Option<bool>, _>("follower")?.unwrap_or(false),
			connected: parse_connected(&row),
			roles: row.try_get::<Option<String>, _>("roles")?.map(|s| {
				s.split(',').map(|r| Box::from(r.trim())).collect::<Vec<_>>().into_boxed_slice()
			}),
			trust: parse_trust(&row)?,
			msg_state: crate::reader_state::parse_row(&row, "rm")?,
			feed_state: crate::reader_state::parse_row(&row, "rp")?,
			hidden_in_home: row.try_get::<Option<i64>, _>("hidden_in_home")?.map(|v| v != 0),
			hat_roles: row.try_get("hat_roles")?,
			peer_hat_roles: row.try_get("peer_hat_roles")?,
			hats: parse_hats(&row)?,
		};
		Ok((etag, profile))
	})
}

/// Push ` IN (?, …)` binding the normalized `id_tags`.
fn push_id_tag_in(query: &mut sqlx::QueryBuilder<sqlx::Sqlite>, id_tags: &[&str]) {
	query.push(" IN (");
	let mut list = query.separated(", ");
	for id_tag in id_tags {
		list.push_bind(normalize_id_tag(id_tag).into_owned());
	}
	query.push(")");
}

/// Chunk size for the `IN (…)` batch. Well under SQLite's 999 bound-variable limit with
/// room for `tn_id`, and it bounds the number of distinct SQL texts this function can
/// push through sqlx's per-connection statement cache. Callers need not pre-chunk.
const READ_MANY_CHUNK: usize = 64;

/// Batch sibling of [`read`], reduced to the public projection and chunked.
///
/// Rows the tenant has not mirrored are simply absent — the caller cannot distinguish
/// "no such profile" from "not mirrored here". A row whose `type` is NULL or
/// unrecognised is dropped the same way: those are the never-synced relationship stubs
/// the FLLW/CONN native hooks insert, which have neither a name nor a picture to
/// project. Result order is unspecified; callers key by `id_tag`.
pub(crate) async fn read_many(
	db: &SqlitePool,
	tn_id: TnId,
	id_tags: &[&str],
) -> ClResult<Vec<PublicProfileRow>> {
	if id_tags.is_empty() {
		return Ok(Vec::new());
	}

	let mut profiles = Vec::with_capacity(id_tags.len());
	for chunk in id_tags.chunks(READ_MANY_CHUNK) {
		let mut query = sqlx::QueryBuilder::new(
			"SELECT id_tag, name, type, profile_pic FROM profiles WHERE tn_id=",
		);
		query.push_bind(tn_id.0);
		query.push(" AND id_tag");
		push_id_tag_in(&mut query, chunk);

		let rows = query.build().fetch_all(db).await.db()?;

		for row in rows {
			let type_str: Option<&str> = row.try_get("type").db()?;
			let typ = match type_str {
				Some("P") => ProfileType::Person,
				Some("C") => ProfileType::Community,
				// Never-synced stub — skip it rather than fail the batch.
				_ => continue,
			};
			profiles.push(PublicProfileRow {
				id_tag: row.try_get("id_tag").db()?,
				name: row.try_get("name").db()?,
				typ,
				profile_pic: row.try_get("profile_pic").db()?,
			});
		}
	}

	Ok(profiles)
}

/// Replace every `profile_badges` row of `id_tag`; `ord` is the index in `rows`.
pub(crate) async fn replace_badges(
	db: &SqlitePool,
	tn_id: TnId,
	id_tag: &str,
	rows: &[ProfileBadgeRow],
) -> ClResult<()> {
	let id_tag = normalize_id_tag(id_tag);
	let mut tx = begin_write(db).await?;
	sqlx::query("DELETE FROM profile_badges WHERE tn_id = ? AND id_tag = ?")
		.bind(tn_id.0)
		.bind(id_tag.as_ref())
		.execute(&mut *tx)
		.await
		.db()?;
	for (ord, row) in rows.iter().enumerate() {
		sqlx::query(
			"INSERT INTO profile_badges (tn_id, id_tag, community, slot, level, exp, ord) \
			VALUES (?, ?, ?, ?, ?, ?, ?)",
		)
		.bind(tn_id.0)
		.bind(id_tag.as_ref())
		.bind(normalize_id_tag(&row.community).as_ref())
		// `''` marks an unverified index row in storage only.
		.bind(row.verified.as_ref().map_or("", |v| &v.slot))
		.bind(row.verified.as_ref().map(|v| v.level.as_ref()))
		.bind(row.verified.as_ref().map(|v| v.exp.0))
		.bind(i64::try_from(ord).unwrap_or(i64::MAX))
		.execute(&mut *tx)
		.await
		.db()?;
	}
	tx.commit().await.db()?;
	Ok(())
}

/// The id_tags holding any `profile_badges` row (verified or index) from `community`.
pub(crate) async fn list_badge_holders(
	db: &SqlitePool,
	tn_id: TnId,
	community: &str,
) -> ClResult<Vec<Box<str>>> {
	let rows =
		sqlx::query("SELECT DISTINCT id_tag FROM profile_badges WHERE tn_id = ? AND community = ?")
			.bind(tn_id.0)
			.bind(normalize_id_tag(community).as_ref())
			.fetch_all(db)
			.await
			.db()?;
	rows.iter().map(|r| r.try_get::<Box<str>, _>("id_tag").db()).collect()
}

/// Displayable badges of `id_tags` (chunked like [`read_many`]): verified (`slot != ''`),
/// unexpired, and issued by a community profile this tenant is connected to or follows,
/// whose `status` is in good standing: mirrors `cloudillo_types::badges::is_badge_issuer` and
/// `ProfileStatus::in_good_standing`.
/// Its name and picture come from the same join. Ordered by `ord`.
pub(crate) async fn list_badges_for(
	db: &SqlitePool,
	tn_id: TnId,
	id_tags: &[&str],
) -> ClResult<HashMap<Box<str>, Vec<BadgeView>>> {
	let mut out: HashMap<Box<str>, Vec<BadgeView>> = HashMap::new();
	let now = Timestamp::now().0;
	for chunk in id_tags.chunks(READ_MANY_CHUNK) {
		// Pinned to is_badge_issuer by access_matrix profile_badges_adapter_filters.
		let mut query = sqlx::QueryBuilder::new(
			"SELECT b.id_tag, b.slot, b.level, b.exp, c.id_tag AS c_id_tag, c.name, c.profile_pic \
			FROM profile_badges b \
			JOIN profiles c ON c.tn_id = b.tn_id AND c.id_tag = b.community \
			WHERE c.type = 'C' AND (c.connected = 1 OR c.following = 1) \
			AND (c.status IS NULL OR c.status IN ('A', 'M')) \
			AND b.slot != '' AND b.level IS NOT NULL AND b.exp > ",
		);
		query.push_bind(now);
		query.push(" AND b.tn_id = ");
		query.push_bind(tn_id.0);
		query.push(" AND b.id_tag");
		push_id_tag_in(&mut query, chunk);
		query.push(" ORDER BY b.id_tag, b.ord");

		for row in query.build().fetch_all(db).await.db()? {
			let community = PublicProfile::from(PublicProfileRow {
				id_tag: row.try_get("c_id_tag").db()?,
				name: row.try_get("name").db()?,
				typ: ProfileType::Community,
				profile_pic: row.try_get("profile_pic").db()?,
			});
			let id_tag: Box<str> = row.try_get("id_tag").db()?;
			out.entry(id_tag).or_default().push(BadgeView {
				community,
				slot: row.try_get("slot").db()?,
				level: row.try_get("level").db()?,
				exp: ApiTime(row.try_get("exp").db()?),
			});
		}
	}
	Ok(out)
}

/// List the id_tags of every profile that follows this tenant (broadcast set).
pub(crate) async fn list_follower_tags(db: &SqlitePool, tn_id: TnId) -> ClResult<Vec<Box<str>>> {
	// active = status NULL; exclude Suspended/Blocked/Banned ('S','B','X');
	// Muted ('M') is kept
	let rows = sqlx::query(
		"SELECT id_tag FROM profiles \
		 WHERE tn_id=? AND follower=1 \
		   AND (status IS NULL OR status NOT IN ('S','B','X'))",
	)
	.bind(tn_id.0)
	.fetch_all(db)
	.await
	.db()?;
	collect_res(rows.iter().map(|row| row.try_get::<Box<str>, _>("id_tag")))
}

/// Every follower with its effective roles (same WHERE as `list_follower_tags`).
pub(crate) async fn list_follower_roles(
	db: &SqlitePool,
	tn_id: TnId,
) -> ClResult<Vec<(Box<str>, Box<[Box<str>]>)>> {
	let rows = sqlx::query(
		"SELECT id_tag, roles, status FROM profiles \
		 WHERE tn_id=? AND follower=1 \
		   AND (status IS NULL OR status NOT IN ('S','B','X'))",
	)
	.bind(tn_id.0)
	.fetch_all(db)
	.await
	.db()?;
	collect_res(rows.iter().map(|row| {
		let id_tag: Box<str> = row.try_get("id_tag")?;
		let roles: Option<String> = row.try_get("roles")?;
		let status: Option<String> = row.try_get("status")?;
		let roles = effective_roles(roles.as_deref(), true, status.as_deref()).unwrap_or_default();
		Ok((id_tag, roles))
	}))
}

/// Roles a profile holds for access purposes. A Suspended/Blocked/Banned profile holds none.
/// Otherwise stored roles win; a profile with none that follows the tenant reads as
/// `["follower"]` (same status filter as `list_follower_tags`). The `follower` rung is
/// derived, never stored.
pub(crate) fn effective_roles(
	roles: Option<&str>,
	follower: bool,
	status: Option<&str>,
) -> Option<Box<[Box<str>]>> {
	if matches!(status, Some("S" | "B" | "X")) {
		return None;
	}
	if let Some(roles) = roles.map(parse_roles).filter(|r| !r.is_empty()) {
		return Some(roles);
	}
	follower.then(|| Box::from([Box::from("follower")]))
}

/// Read profile roles for access token generation (includes the derived `follower`)
pub(crate) async fn read_roles(
	db: &SqlitePool,
	tn_id: TnId,
	id_tag: &str,
) -> ClResult<Option<Box<[Box<str>]>>> {
	let id_tag = normalize_id_tag(id_tag);
	let res =
		sqlx::query("SELECT roles, follower, status FROM profiles WHERE tn_id=? AND id_tag=?")
			.bind(tn_id.0)
			.bind(id_tag.as_ref())
			.fetch_one(db)
			.await;

	map_res(res, |row| {
		let roles: Option<String> = row.try_get("roles")?;
		let follower: bool = row.try_get::<Option<bool>, _>("follower")?.unwrap_or(false);
		let status: Option<String> = row.try_get("status")?;
		Ok(effective_roles(roles.as_deref(), follower, status.as_deref()))
	})
}

/// Insert a profile row if missing, otherwise update it.
pub(crate) async fn upsert(
	db: &SqlitePool,
	tn_id: TnId,
	id_tag: &str,
	fields: &UpsertProfileFields,
) -> ClResult<UpsertResult> {
	let id_tag = normalize_id_tag(id_tag);
	let mut tx = begin_write(db).await?;

	// Resolve INSERT values from Patch. Note: `Patch::Null` and
	// `Patch::Undefined` collapse to the same column default here — the
	// INSERT branch can't distinguish "explicitly cleared" from "untouched."
	// Both mean "no value yet"; UPDATE keeps them distinct (Undefined leaves
	// the column alone, Null sets it to NULL). See `UpsertProfileFields` docs.
	let insert_name: &str = match &fields.name {
		Patch::Value(v) => v.as_ref(),
		Patch::Null | Patch::Undefined => "",
	};
	let insert_type: Option<&str> = match &fields.typ {
		Patch::Value(ProfileType::Person) => Some("P"),
		Patch::Value(ProfileType::Community) => Some("C"),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_profile_pic: Option<&str> = match &fields.profile_pic {
		Patch::Value(opt) => opt.as_ref().map(AsRef::as_ref),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_roles: Option<String> = match &fields.roles {
		Patch::Value(opt) => opt
			.as_ref()
			.map(|roles| roles.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(",")),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_status: Option<&str> = match &fields.status {
		Patch::Value(s) => Some(match s {
			ProfileStatus::Active => "A",
			ProfileStatus::Blocked => "B",
			ProfileStatus::Muted => "M",
			ProfileStatus::Suspended => "S",
			ProfileStatus::Banned => "X",
		}),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_following: bool = match &fields.following {
		Patch::Value(b) => *b,
		Patch::Null | Patch::Undefined => false,
	};
	let insert_follower: bool = match &fields.follower {
		Patch::Value(b) => *b,
		Patch::Null | Patch::Undefined => false,
	};
	let insert_connected: Option<ConnectedDbValue> = match &fields.connected {
		Patch::Value(s) => Some(connected_to_db(*s)),
		Patch::Undefined => Some(ConnectedDbValue::Int(0)),
		Patch::Null => None,
	};
	let insert_trust: Option<&str> = match &fields.trust {
		Patch::Value(t) => Some(trust_to_db(*t)),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_etag: Option<&str> = match &fields.etag {
		Patch::Value(v) => Some(v.as_ref()),
		Patch::Null | Patch::Undefined => None,
	};
	let insert_hat_roles: Option<&str> = match &fields.hat_roles {
		Patch::Value(Some(v)) => Some(v.as_ref()),
		Patch::Value(None) | Patch::Null | Patch::Undefined => None,
	};
	let insert_peer_hat_roles: Option<&str> = match &fields.peer_hat_roles {
		Patch::Value(Some(v)) => Some(v.as_ref()),
		Patch::Value(None) | Patch::Null | Patch::Undefined => None,
	};
	let insert_hats: Option<String> = match &fields.hats {
		Patch::Value(v) => Some(serde_json::to_string(v)?),
		Patch::Null | Patch::Undefined => None,
	};
	let synced_at_now = matches!(&fields.synced, Patch::Value(true));

	let insert_sql = if synced_at_now {
		"INSERT INTO profiles (tn_id, id_tag, name, type, profile_pic, status, following, follower, connected, roles, trust, synced_at, etag, hat_roles, peer_hat_roles, hats, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch(), ?, ?, ?, ?, unixepoch())
		 ON CONFLICT(tn_id, id_tag) DO NOTHING"
	} else {
		"INSERT INTO profiles (tn_id, id_tag, name, type, profile_pic, status, following, follower, connected, roles, trust, etag, hat_roles, peer_hat_roles, hats, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, unixepoch())
		 ON CONFLICT(tn_id, id_tag) DO NOTHING"
	};

	let res = sqlx::query(insert_sql)
		.bind(tn_id.0)
		.bind(id_tag.as_ref())
		.bind(insert_name)
		.bind(insert_type)
		.bind(insert_profile_pic)
		.bind(insert_status)
		.bind(insert_following)
		.bind(insert_follower)
		.bind(insert_connected)
		.bind(insert_roles)
		.bind(insert_trust)
		.bind(insert_etag)
		.bind(insert_hat_roles)
		.bind(insert_peer_hat_roles)
		.bind(insert_hats)
		.execute(&mut *tx)
		.await
		.db()?;

	if res.rows_affected() > 0 {
		tx.commit().await.db()?;
		return Ok(UpsertResult::Created);
	}

	// Row already exists — update only the Patch::Value/Null fields.
	let mut query = sqlx::QueryBuilder::new("UPDATE profiles SET ");
	let mut has_updates = false;

	has_updates = push_patch!(query, has_updates, "name", &fields.name, |v| v.as_ref());
	has_updates = push_patch!(query, has_updates, "type", &fields.typ, |v| match v {
		ProfileType::Person => "P",
		ProfileType::Community => "C",
	});
	has_updates = push_patch!(query, has_updates, "profile_pic", &fields.profile_pic, |v| {
		v.as_ref().map(AsRef::as_ref)
	});
	has_updates = push_patch!(query, has_updates, "roles", &fields.roles, |v| {
		v.as_ref()
			.map(|roles| roles.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(","))
	});
	has_updates = push_patch!(query, has_updates, "status", &fields.status, |v| match v {
		ProfileStatus::Active => "A",
		ProfileStatus::Blocked => "B",
		ProfileStatus::Muted => "M",
		ProfileStatus::Suspended => "S",
		ProfileStatus::Banned => "X",
	});
	has_updates = push_patch!(
		query,
		has_updates,
		"synced_at",
		&fields.synced,
		expr | v | { if *v { Some("unixepoch()") } else { None } }
	);
	has_updates = push_patch!(query, has_updates, "following", &fields.following);
	has_updates = push_patch!(query, has_updates, "follower", &fields.follower);
	has_updates = push_patch!(query, has_updates, "connected", &fields.connected, |v| match v {
		ProfileConnectionStatus::Disconnected => ConnectedDbValue::Int(0),
		ProfileConnectionStatus::RequestPending => ConnectedDbValue::Text("R"),
		ProfileConnectionStatus::Connected => ConnectedDbValue::Int(1),
	});
	has_updates = push_patch!(query, has_updates, "trust", &fields.trust, |v| trust_to_db(*v));
	// NULL/1 encoding: callers normalize a `false` request to `Patch::Null`
	// (→ column NULL = shown), so a `Value` here is always `true` → store 1.
	has_updates = push_patch!(query, has_updates, "hidden_in_home", &fields.hidden_in_home, |v| {
		i64::from(*v)
	});
	has_updates = push_patch!(query, has_updates, "hat_roles", &fields.hat_roles, |v| {
		v.as_ref().map(AsRef::as_ref)
	});
	has_updates = push_patch!(query, has_updates, "peer_hat_roles", &fields.peer_hat_roles, |v| {
		v.as_ref().map(AsRef::as_ref)
	});
	has_updates =
		push_patch!(query, has_updates, "hats", &fields.hats, |v| serde_json::to_string(v)?);
	has_updates = push_patch!(query, has_updates, "etag", &fields.etag, |v| v.as_ref());

	if has_updates {
		query
			.push(" WHERE tn_id=")
			.push_bind(tn_id.0)
			.push(" AND id_tag=")
			.push_bind(id_tag.clone().into_owned());

		query.build().execute(&mut *tx).await.db()?;
	}

	tx.commit().await.db()?;
	Ok(UpsertResult::Updated)
}

/// Read a public key from the cache
/// Returns (public_key, expiration). NULL expiration is treated as "never expires".
pub(crate) async fn read_public_key(
	db: &SqlitePool,
	id_tag: &str,
	key_id: &str,
) -> ClResult<(Box<str>, Timestamp)> {
	let id_tag = normalize_id_tag(id_tag);
	let res = sqlx::query("SELECT public_key, expire FROM key_cache WHERE id_tag=? AND key_id=?")
		.bind(id_tag.as_ref())
		.bind(key_id)
		.fetch_one(db)
		.await;

	map_res(res, |row| {
		let public_key = row.try_get("public_key")?;
		// NULL expire means "never expires" - use far-future timestamp
		let expire: Option<i64> = row.try_get("expire")?;
		let expire = Timestamp(expire.unwrap_or(i64::MAX));
		Ok((public_key, expire))
	})
}

/// Add a public key to the cache (upserts if key already exists).
///
/// `expires_at` is the owner-declared expiration from the remote profile.
/// `None` is stored as NULL `expire` and treated as "never expires" by
/// `read_public_key` — but still gets refreshed on signature failure via the
/// stale-key fall-through in `verify_action_token`.
pub(crate) async fn add_public_key(
	db: &SqlitePool,
	id_tag: &str,
	key_id: &str,
	public_key: &str,
	expires_at: Option<Timestamp>,
) -> ClResult<()> {
	sqlx::query(
		"INSERT OR REPLACE INTO key_cache (id_tag, key_id, public_key, expire) \
		 VALUES (?, ?, ?, ?)",
	)
	.bind(normalize_id_tag(id_tag).as_ref())
	.bind(key_id)
	.bind(public_key)
	.bind(expires_at.map(|t| t.0))
	.execute(db)
	.await
	.db()?;
	Ok(())
}

/// Evict a cached public key (on local revocation, so it stops verifying here at once).
pub(crate) async fn delete_public_key(db: &SqlitePool, id_tag: &str, key_id: &str) -> ClResult<()> {
	sqlx::query("DELETE FROM key_cache WHERE id_tag=? AND key_id=?")
		.bind(normalize_id_tag(id_tag).as_ref())
		.bind(key_id)
		.execute(db)
		.await
		.db()?;
	Ok(())
}

/// List stale profiles that need refreshing
///
/// Returns profiles that are:
/// - in a relationship with the tenant — `following = 1 OR follower = 1 OR
///   connected = 1 OR connected = 'R'`; other ("unknown") profiles are refreshed
///   only when they make contact, never by the batch, AND
/// - stale — `synced_at` NULL (never-synced stub) or older than `max_age_secs`, AND
/// - within the give-up window — `coalesce(synced_at, created_at)` no older than
///   `disable_after_secs`, so a never-synced stub stops being retried once its row
///   is older than the window. Such a stub that gains a relationship later is still
///   fetched: the FLLW / CONN hooks' `ensure_profile` syncs an existing never-synced row.
///
/// `Suspended` rows (DB code `'S'`) are included, as a successful refresh is how
/// they recover `S → A`, but ordered last (`status = 'S'` is NULL for `Active`,
/// which sorts first) so they only take leftover slots. Past the
/// `disable_after_secs` cutoff the batch gives up; such a peer still recovers via
/// a verified token exchange or fresh inbound action (lifted by `lift_suspended` in
/// `cloudillo_core::profile_status`, then re-fetched by `cloudillo_core::refresh_on_contact`
/// at most once per 24h) or `POST /api/profiles/{id_tag}/refresh`.
pub(crate) async fn list_stale_profiles(
	db: &SqlitePool,
	max_age_secs: i64,
	disable_after_secs: i64,
	limit: u32,
) -> ClResult<Vec<(TnId, Box<str>, Option<Box<str>>)>> {
	let rows = sqlx::query(concat!(
		"SELECT tn_id, id_tag, etag FROM profiles WHERE ",
		related_sql!(),
		" AND coalesce(synced_at, 0) < unixepoch() - ?1
		  AND coalesce(synced_at, created_at) >= unixepoch() - ?2
		ORDER BY status = 'S', synced_at
		LIMIT ?3",
	))
	.bind(max_age_secs)
	.bind(disable_after_secs)
	.bind(limit)
	.fetch_all(db)
	.await
	.db()?;

	let mut results = Vec::with_capacity(rows.len());
	for row in rows {
		let tn_id_val: i64 = row.try_get("tn_id").db()?;
		let id_tag: Box<str> = row.try_get("id_tag").db()?;
		let etag: Option<Box<str>> = row.try_get("etag").db()?;

		results.push((TnId(u32::try_from(tn_id_val).map_err(|_| Error::DbError)?), id_tag, etag));
	}

	Ok(results)
}

/// Up to `limit` relationship profiles of the tenant, never-synced stubs included, except the
/// tenant's own row. Least recently synced first: SQLite sorts NULL `synced_at` first.
pub(crate) async fn list_related_profile_tags(
	db: &SqlitePool,
	tn_id: TnId,
	limit: u32,
) -> ClResult<Vec<Box<str>>> {
	sqlx::query_scalar(concat!(
		"SELECT id_tag FROM profiles WHERE tn_id = ?1 AND ",
		related_sql!(),
		" AND id_tag NOT IN (SELECT id_tag FROM tenants WHERE tn_id = ?1)",
		" ORDER BY synced_at, id_tag LIMIT ?2",
	))
	.bind(tn_id.0)
	.bind(limit)
	.fetch_all(db)
	.await
	.db()
}

/// Delete idle "unknown" profile rows of one tenant (opt-in expiry).
///
/// A row is deleted when it has no relationship (`following`, `follower`,
/// `connected` all unset), no local decision (`status` NULL / `'A'` / `'S'` and
/// `perm`, `trust`, `roles`, `hat_roles`, `hats`, `hidden_in_home` all NULL, and no
/// `reader_state` `P:MSG` / `P:POST` row — conversation state is a local decision),
/// is not the tenant's own profile, is not referenced by stored data (action issuer,
/// audience or hat; entry `owner_tag` / `upstream_tag`; a user share subject; either
/// side of a partner edge), and `coalesce(synced_at, created_at)` is older than
/// `idle_secs`. A mirrored profile picture needs no handling: file GC counts
/// `profiles.profile_pic` as a reference, so it is collected once the row is gone. At most
/// `limit` rows per call. The rows' `profile_badges` go in the same transaction; their search
/// docs are reaped afterwards by `search::reap_orphans` (a reap failure is logged: the
/// profiles are already gone). Returns the number of profiles deleted.
pub(crate) async fn delete_expired_unknown_profiles(
	db: &SqlitePool,
	tn_id: TnId,
	idle_secs: i64,
	limit: u32,
) -> ClResult<u64> {
	let mut tx = begin_write(db).await?;
	// The reference exclusion is uncorrelated, so SQLite builds it once per call. Its
	// `IS NOT NULL` filters matter: a NULL inside `NOT IN` makes the test NULL for every row.
	let id_tags: Vec<Box<str>> = sqlx::query_scalar(concat!(
		"SELECT id_tag FROM profiles
		WHERE tn_id = ?1
		  AND NOT coalesce(",
		related_sql!(),
		", 0)
		  AND (status IS NULL OR status IN ('A', 'S'))
		  AND perm IS NULL AND trust IS NULL AND roles IS NULL
		  AND hat_roles IS NULL AND hats IS NULL AND hidden_in_home IS NULL
		  AND id_tag NOT IN (SELECT id_tag FROM tenants WHERE tn_id = ?1)
		  AND NOT EXISTS (SELECT 1 FROM reader_state rs WHERE rs.tn_id = ?1
		    AND rs.kind IN ('P:MSG', 'P:POST') AND rs.ref = profiles.id_tag)
		  AND id_tag NOT IN (
		    SELECT issuer_tag FROM actions WHERE tn_id = ?1
		    UNION SELECT audience FROM actions WHERE tn_id = ?1 AND audience IS NOT NULL
		    UNION SELECT hat_tag FROM actions WHERE tn_id = ?1 AND hat_tag IS NOT NULL
		    UNION SELECT owner_tag FROM entries WHERE tn_id = ?1 AND owner_tag IS NOT NULL
		    UNION SELECT upstream_tag FROM entries WHERE tn_id = ?1 AND upstream_tag IS NOT NULL
		    UNION SELECT subject_id FROM share_entries WHERE tn_id = ?1 AND subject_type = 'U'
		    UNION SELECT community FROM partner_edge WHERE tn_id = ?1
		    UNION SELECT partner FROM partner_edge WHERE tn_id = ?1)
		  AND coalesce(synced_at, created_at) < unixepoch() - ?2
		LIMIT ?3",
	))
	.bind(tn_id.0)
	.bind(idle_secs)
	.bind(limit)
	.fetch_all(&mut *tx)
	.await
	.db()?;

	for id_tag in &id_tags {
		sqlx::query("DELETE FROM profile_badges WHERE tn_id = ? AND id_tag = ?")
			.bind(tn_id.0)
			.bind(id_tag.as_ref())
			.execute(&mut *tx)
			.await
			.db()?;
		sqlx::query("DELETE FROM profiles WHERE tn_id = ? AND id_tag = ?")
			.bind(tn_id.0)
			.bind(id_tag.as_ref())
			.execute(&mut *tx)
			.await
			.db()?;
	}
	tx.commit().await.db()?;

	let count = id_tags.len() as u64;
	if count > 0
		&& let Err(e) = crate::search::reap_orphans(db, tn_id).await
	{
		warn!(tn_id = %tn_id, error = %e, "profile expiry: search reap failed");
	}
	Ok(count)
}

/// Get profile info
pub(crate) async fn get_info(db: &SqlitePool, tn_id: TnId, id_tag: &str) -> ClResult<ProfileData> {
	let row = sqlx::query(
		"SELECT id_tag, name, type, profile_pic, status, created_at
		 FROM profiles WHERE tn_id = ? AND id_tag = ?",
	)
	.bind(tn_id.0)
	.bind(normalize_id_tag(id_tag).as_ref())
	.fetch_one(db)
	.await
	.inspect_err(inspect)
	.map_err(|e| match e {
		sqlx::Error::RowNotFound => Error::NotFound,
		_ => Error::DbError,
	})?;

	let typ: Option<String> = row.try_get("type").db()?;
	let typ = typ.ok_or(Error::NotFound)?;
	let created_at: i64 = row.get("created_at");
	let status = parse_status(&row).db()?.map(|s| s.as_str().into());

	Ok(ProfileData {
		id_tag: row.get("id_tag"),
		name: row.get("name"),
		r#type: typ.into(),
		profile_pic: row.get("profile_pic"),
		status,
		created_at: ApiTime(created_at),
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use sqlx::sqlite;

	// Single-connection write pool over a temp DB file, mirroring
	// `MetaAdapterSqlite::new`. Runs the full schema (init_db → CURRENT_DB_VERSION).
	async fn test_pool(dir: &std::path::Path) -> SqlitePool {
		let opts = sqlite::SqliteConnectOptions::new()
			.filename(dir.join("meta.db"))
			.create_if_missing(true)
			.journal_mode(sqlite::SqliteJournalMode::Wal);
		let db = sqlite::SqlitePoolOptions::new()
			.max_connections(1)
			.connect_with(opts)
			.await
			.expect("connect test pool");
		crate::schema::init_db(&db).await.expect("init schema");
		db
	}

	// Insert a minimal profile row. `status` is the raw CHAR(1) code (None = NULL = active).
	async fn insert_profile(
		db: &SqlitePool,
		tn_id: TnId,
		id_tag: &str,
		typ: &str,
		status: Option<&str>,
	) {
		sqlx::query(
			"INSERT INTO profiles (tn_id, id_tag, name, type, status) VALUES (?, ?, ?, ?, ?)",
		)
		.bind(tn_id.0)
		.bind(id_tag)
		.bind(id_tag)
		.bind(typ)
		.bind(status)
		.execute(db)
		.await
		.expect("insert profile");
	}

	// Insert one active (status 'A') action issued by `issuer`.
	async fn insert_action(
		db: &SqlitePool,
		tn_id: TnId,
		action_id: &str,
		typ: &str,
		sub_type: Option<&str>,
		issuer: &str,
	) {
		sqlx::query(
			"INSERT INTO actions (tn_id, action_id, type, sub_type, issuer_tag, status, created_at)
			 VALUES (?, ?, ?, ?, ?, 'A', unixepoch())",
		)
		.bind(tn_id.0)
		.bind(action_id)
		.bind(typ)
		.bind(sub_type)
		.bind(issuer)
		.execute(db)
		.await
		.expect("insert action");
	}

	// Read the raw `follower` flag for a profile (NULL → false).
	async fn read_follower(db: &SqlitePool, tn_id: TnId, id_tag: &str) -> bool {
		sqlx::query_scalar::<_, Option<bool>>(
			"SELECT follower FROM profiles WHERE tn_id=? AND id_tag=?",
		)
		.bind(tn_id.0)
		.bind(id_tag)
		.fetch_one(db)
		.await
		.expect("read follower")
		.unwrap_or(false)
	}

	// `list_follower_tags` returns only follower=1 profiles and drops
	// Suspended/Blocked/Banned issuers; active (NULL) and Muted are kept.
	#[tokio::test]
	async fn list_follower_tags_excludes_suppressed() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		// follower=1 rows with varying status.
		for (tag, status) in [
			("active.example", None),
			("muted.example", Some("M")),
			("suspended.example", Some("S")),
			("blocked.example", Some("B")),
			("banned.example", Some("X")),
		] {
			insert_profile(&db, tn_id, tag, "P", status).await;
			sqlx::query("UPDATE profiles SET follower=1 WHERE tn_id=? AND id_tag=?")
				.bind(tn_id.0)
				.bind(tag)
				.execute(&db)
				.await
				.expect("set follower");
		}
		// A non-follower row must never appear.
		insert_profile(&db, tn_id, "nonfollower.example", "P", None).await;

		let mut tags = list_follower_tags(&db, tn_id).await.expect("list_follower_tags");
		tags.sort();
		assert_eq!(
			tags,
			vec![Box::from("active.example"), Box::from("muted.example")],
			"only active + muted followers are returned"
		);
	}

	// `list_follower_roles` keeps `list_follower_tags`' filter and derives `follower`
	// for a follower with no stored roles.
	#[tokio::test]
	async fn list_follower_roles_derives_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		for (tag, status, roles) in [
			("plain.example", None, None),
			("leader.example", None, Some("leader")),
			("banned.example", Some("X"), Some("leader")),
		] {
			insert_profile(&db, tn_id, tag, "P", status).await;
			sqlx::query("UPDATE profiles SET follower=1, roles=? WHERE tn_id=? AND id_tag=?")
				.bind(roles)
				.bind(tn_id.0)
				.bind(tag)
				.execute(&db)
				.await
				.expect("set follower");
		}
		insert_profile(&db, tn_id, "nonfollower.example", "P", None).await;

		let mut rows = list_follower_roles(&db, tn_id).await.expect("list_follower_roles");
		rows.sort();
		let roles = |r: &[&str]| r.iter().map(|&s| Box::from(s)).collect::<Box<[Box<str>]>>();
		assert_eq!(
			rows,
			vec![
				(Box::from("leader.example"), roles(&["leader"])),
				(Box::from("plain.example"), roles(&["follower"])),
			]
		);
	}

	// `role_rank_sql` (the `sort=role` / `role=` SQL) and `profile_role_rank` (the handler's
	// cursor value) must rank every row alike, or keyset pages skip or repeat rows.
	#[tokio::test]
	async fn role_rank_sql_matches_profile_role_rank() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		let mut rows: Vec<(String, Option<String>, bool, Option<&str>)> = vec![
			("none.example".into(), None, false, None),
			("multi.example".into(), Some("supporter,moderator".into()), false, None),
			("spaced.example".into(), Some("follower , contributor".into()), false, None),
			("unknown.example".into(), Some("SADM".into()), false, None),
			("follower.example".into(), None, true, None),
			("connected.example".into(), None, false, Some("1")),
			("pending.example".into(), None, false, Some("R")),
		];
		for role in ROLE_HIERARCHY {
			rows.push((format!("{role}.role.example"), Some((*role).into()), false, None));
		}
		for (tag, roles, follower, connected) in &rows {
			insert_profile(&db, tn_id, tag, "P", None).await;
			sqlx::query(
				"UPDATE profiles SET roles=?, follower=?, connected=? WHERE tn_id=? AND id_tag=?",
			)
			.bind(roles)
			.bind(follower)
			.bind(connected)
			.bind(tn_id.0)
			.bind(tag)
			.execute(&db)
			.await
			.expect("set profile");
		}
		// Legacy INTEGER 1 in `connected`.
		insert_profile(&db, tn_id, "int-connected.example", "P", None).await;
		sqlx::query("UPDATE profiles SET connected=1 WHERE tn_id=? AND id_tag=?")
			.bind(tn_id.0)
			.bind("int-connected.example")
			.execute(&db)
			.await
			.expect("set int connected");

		let sql_ranks: HashMap<String, i64> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
			"SELECT id_tag, {} FROM profiles",
			role_rank_sql()
		)))
		.fetch_all(&db)
		.await
		.expect("sql ranks")
		.into_iter()
		.collect();
		let listed = list(&db, tn_id, &ListProfileOptions::default()).await.expect("list");
		assert_eq!(listed.len(), rows.len() + 1);
		for p in &listed {
			assert_eq!(
				sql_ranks.get(&*p.id_tag).copied(),
				Some(cloudillo_types::roles::profile_role_rank(p)),
				"{}",
				p.id_tag
			);
		}
	}

	#[test]
	fn effective_roles_derives_follower() {
		let roles = |r: Option<Box<[Box<str>]>>| {
			r.map(|r| r.iter().map(ToString::to_string).collect::<Vec<_>>())
		};
		assert_eq!(roles(effective_roles(Some("leader"), true, None)), Some(vec!["leader".into()]));
		assert_eq!(roles(effective_roles(None, true, None)), Some(vec!["follower".into()]));
		assert_eq!(
			roles(effective_roles(Some(""), true, Some("M"))),
			Some(vec!["follower".into()])
		);
		assert_eq!(roles(effective_roles(None, true, Some("S"))), None);
		for st in ["S", "B", "X"] {
			assert_eq!(roles(effective_roles(Some("leader"), false, Some(st))), None);
		}
		assert_eq!(roles(effective_roles(None, false, None)), None);
	}

	#[tokio::test]
	async fn read_roles_returns_derived_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);
		insert_profile(&db, tn_id, "fan.example", "P", None).await;
		sqlx::query("UPDATE profiles SET follower=1 WHERE tn_id=? AND id_tag=?")
			.bind(tn_id.0)
			.bind("fan.example")
			.execute(&db)
			.await
			.expect("set follower");

		let roles = read_roles(&db, tn_id, "fan.example").await.expect("read_roles");
		assert_eq!(roles.as_deref(), Some(&[Box::from("follower")][..]));
	}

	// The v34 migration backfills `follower` from existing relationship actions:
	// FLLW (any issuer type) and person-issued CONN set it; community-issued CONN
	// and FLLW:DEL tombstones do not.
	#[tokio::test]
	async fn migration_v34_backfills_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		// Roll the schema back to v33 so re-running init_db replays the v34
		// migration (ADD COLUMN follower + backfill) against the rows below.
		// The v35 partial index references `follower`, so drop it before the
		// column (SQLite rejects dropping a column an index depends on).
		sqlx::query("DROP INDEX IF EXISTS idx_profiles_follower")
			.execute(&db)
			.await
			.expect("drop follower index");
		sqlx::query("ALTER TABLE profiles DROP COLUMN follower")
			.execute(&db)
			.await
			.expect("drop follower column");
		sqlx::query("UPDATE vars SET value='33' WHERE key='db_version'")
			.execute(&db)
			.await
			.expect("reset db_version");

		// person who CONN'd us → follower (person-CONN implies follow).
		insert_profile(&db, tn_id, "p_conn.example", "P", None).await;
		insert_action(&db, tn_id, "a1~conn-p", "CONN", None, "p_conn.example").await;
		// community we CONN'd to → NOT follower (community-CONN never implies follow).
		insert_profile(&db, tn_id, "c_conn.example", "C", None).await;
		insert_action(&db, tn_id, "a1~conn-c", "CONN", None, "c_conn.example").await;
		// person who FLLW'd us → follower.
		insert_profile(&db, tn_id, "p_fllw.example", "P", None).await;
		insert_action(&db, tn_id, "a1~fllw-p", "FLLW", None, "p_fllw.example").await;
		// community that FLLW'd us → follower (explicit FLLW regardless of type).
		insert_profile(&db, tn_id, "c_fllw.example", "C", None).await;
		insert_action(&db, tn_id, "a1~fllw-c", "FLLW", None, "c_fllw.example").await;
		// person whose only FLLW is a :DEL tombstone → NOT follower.
		insert_profile(&db, tn_id, "p_unfllw.example", "P", None).await;
		insert_action(&db, tn_id, "a1~fllw-del", "FLLW", Some("DEL"), "p_unfllw.example").await;
		// person with no relationship action → NOT follower.
		insert_profile(&db, tn_id, "p_none.example", "P", None).await;

		// Replay the migration.
		crate::schema::init_db(&db).await.expect("re-run migration");

		assert!(read_follower(&db, tn_id, "p_conn.example").await, "person-CONN ⇒ follower");
		assert!(
			!read_follower(&db, tn_id, "c_conn.example").await,
			"community-CONN ⇒ not follower"
		);
		assert!(read_follower(&db, tn_id, "p_fllw.example").await, "person-FLLW ⇒ follower");
		assert!(read_follower(&db, tn_id, "c_fllw.example").await, "community-FLLW ⇒ follower");
		assert!(!read_follower(&db, tn_id, "p_unfllw.example").await, "FLLW:DEL ⇒ not follower");
		assert!(!read_follower(&db, tn_id, "p_none.example").await, "no action ⇒ not follower");
	}

	// M4 — a CONN accept is purely additive for the `follower` flag.
	// `conn_follower_patch` (native_hooks/mod.rs) returns `Patch::Undefined` for
	// an unknown/unsynced issuer and `Patch::Value(true)` for a known person,
	// never `Value(false)`. This proves the upsert layer honours that contract:
	// an existing follower=1 survives an Undefined write (no clobber of a flag an
	// FLLW already set), a Value(true) write keeps it, an Undefined write never
	// flips a non-follower to 1, and clearing now happens only via FLLW:DEL
	// (Patch::Null still clears at this upsert layer).
	#[tokio::test]
	async fn conn_accept_follower_update_is_additive() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let tn_id = TnId(1);

		// Existing follower, as established by an earlier FLLW.
		insert_profile(&db, tn_id, "peer.example", "P", None).await;
		sqlx::query("UPDATE profiles SET follower=1 WHERE tn_id=? AND id_tag=?")
			.bind(tn_id.0)
			.bind("peer.example")
			.execute(&db)
			.await
			.expect("set follower");

		// Unknown-type CONN accept (conn_follower_patch → Undefined): must NOT
		// clobber the flag an FLLW already set.
		upsert(
			&db,
			tn_id,
			"peer.example",
			&UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				follower: Patch::Undefined,
				..Default::default()
			},
		)
		.await
		.expect("upsert undefined");
		assert!(read_follower(&db, tn_id, "peer.example").await, "Undefined keeps follower=1");

		// Known-person CONN accept (conn_follower_patch → Value(true)): keeps it set.
		upsert(
			&db,
			tn_id,
			"peer.example",
			&UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				follower: Patch::Value(true),
				..Default::default()
			},
		)
		.await
		.expect("upsert value true");
		assert!(read_follower(&db, tn_id, "peer.example").await, "Value(true) keeps follower=1");

		// A non-follower row: an Undefined CONN accept never flips it to 1.
		insert_profile(&db, tn_id, "stranger.example", "P", None).await;
		upsert(
			&db,
			tn_id,
			"stranger.example",
			&UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				follower: Patch::Undefined,
				..Default::default()
			},
		)
		.await
		.expect("upsert stranger");
		assert!(
			!read_follower(&db, tn_id, "stranger.example").await,
			"Undefined never sets follower=1"
		);

		// The clearing sites (CONN:DEL / FLLW:DEL) DO drop the flag.
		upsert(
			&db,
			tn_id,
			"peer.example",
			&UpsertProfileFields { follower: Patch::Null, ..Default::default() },
		)
		.await
		.expect("upsert null");
		assert!(!read_follower(&db, tn_id, "peer.example").await, "Null clears follower");
	}

	// M1 — accepting a community invitation flips the invitee's row in the
	// community tenant to Connected + contributor AND sets `follower` in the same
	// atomic upsert (via conn_follower_patch on the already-synced person
	// invitee), so the member receives community broadcasts without waiting for
	// the separately federated CONN to round-trip.
	#[tokio::test]
	async fn community_invite_accept_sets_follower() {
		let dir = tempfile::tempdir().expect("tempdir");
		let db = test_pool(dir.path()).await;
		let community_tn_id = TnId(7);

		// Invitee was synced into the community tenant during the invite, so its
		// type is known (Person) → conn_follower_patch returns Value(true).
		insert_profile(&db, community_tn_id, "member.example", "P", None).await;

		upsert(
			&db,
			community_tn_id,
			"member.example",
			&UpsertProfileFields {
				connected: Patch::Value(ProfileConnectionStatus::Connected),
				follower: Patch::Value(true),
				roles: Patch::Value(Some(vec!["contributor".into()])),
				..Default::default()
			},
		)
		.await
		.expect("invitee upsert");

		assert!(
			read_follower(&db, community_tn_id, "member.example").await,
			"community invite accept sets follower without the federated CONN"
		);
	}
}
