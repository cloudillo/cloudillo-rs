// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Full-text search index operations.
//!
//! # Two indexes, one route per tenant
//!
//! `search_docs` is the row store; each row is indexed by exactly one of two FTS5
//! virtual tables, selected by its `fts_cl` column:
//!
//! - **`fts_cl = 0`** — `search_fts`, an FTS5 *external-content* table over
//!   `search_docs`, maintained by the `search_docs_ai/ad/au` triggers in
//!   [`crate::schema`]. The plain-text extract stays in `search_docs.body`, which
//!   is what makes `snippet()` possible. **Never write `search_fts` directly** —
//!   the triggers are the only supported write path, and bypassing them silently
//!   desynchronises the index.
//! - **`fts_cl = 1`** — `search_fts_cl`, *contentless*. `search_docs.body` is NULL
//!   and the triggers skip the row, so this module is its only writer.
//!
//! Both tables declare the same three columns in the same order with the same
//! tokenizer, so matching, `bm25()` and the `tags:"…"` column filters behave
//! identically; only `snippet` differs, coming back `None` on the contentless
//! route.
//!
//! The snippet leaves this module as **plain text**: FTS5 delimits with two
//! control characters (`MARK_OPEN`/`MARK_CLOSE`), `split_snippet` turns those
//! into UTF-16 code-unit ranges carried beside the text. No markup crosses the
//! boundary, so a document containing the delimiter literally cannot forge or
//! widen a highlight.
//!
//! Every path that removes `search_docs` rows must clear the `search_fts_cl`
//! entries of the `fts_cl = 1` ones *by hand* first. A contentless table cannot be
//! rebuilt from its content, so a missed cleanup leaks tokens nothing can ever
//! reap; `INSERT INTO search_fts_cl(search_fts_cl) VALUES('integrity-check')`
//! surfaces it.

use cloudillo_types::{
	hasher::Hasher,
	meta_adapter::{
		ENTRY_PART_KIND, MAX_PARENT_DEPTH, SEARCH_MAX_CONTENT_TYPES, SEARCH_MAX_LIMIT,
		SEARCH_MAX_OFFSET, SEARCH_MAX_TAGS, SearchMatch, SearchObject, SearchOptions, SearchPart,
		SearchRow, SearchScope, VISIBLE_ACTION_STATUSES,
	},
	prelude::*,
};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, Transaction};

use crate::file::{LIVE_ENTRY, NOT_MANAGED};
use crate::utils::{Db, begin_write, escape_fts_query, push_channel_in};

/// Rows per multi-row INSERT. Each row binds 18 variables — the 19th column,
/// `updated_at`, is a `unixepoch()` literal — so 500 rows is 9000, comfortably
/// under SQLite's default 32766 variable limit.
const INSERT_CHUNK: usize = 500;

/// The digest of everything one object contributes to the index.
///
/// Compared against the stored `obj_hash` to skip a re-index that would write
/// byte-identical rows.
///
/// `fts_cl` is part of the input on purpose: it decides *which* of the two FTS
/// tables the rows live in, so a reindex following a `search.store_text` flip must
/// not short-circuit on identical text.
fn object_hash(obj: &SearchObject<'_>, parts: &[SearchPart<'_>]) -> String {
	let mut h = Hasher::new();
	let mut field = |s: Option<&str>| {
		// Length-prefixed, with a distinct marker for absent-vs-empty, so
		// `("ab", "")` and `("a", "b")` cannot hash alike.
		match s {
			Some(s) => {
				h.update(b"s");
				h.update(&(s.len() as u64).to_le_bytes());
				h.update(s.as_bytes());
			}
			None => h.update(b"n"),
		}
	};
	field(Some(&obj.obj_tp.to_string()));
	field(Some(obj.obj_id));
	field(obj.content_type);
	field(obj.upstream_tag);
	field(obj.root_id);
	field(obj.created_at.map(|ts| ts.0.to_string()).as_deref());
	field(Some(if obj.fts_cl { "1" } else { "0" }));
	for part in parts {
		field(Some(part.part_id));
		field(part.part_kind);
		field(part.parent_part);
		field(part.anchor_id);
		field(part.title);
		field(part.body);
		field(part.tags);
	}
	h.finalize("")
}

/// Which of a `(obj_tp, obj_id)` group's two row spaces a statement addresses.
///
/// A whole-object row (`part_id = ''`) and the object's part rows share an `obj_id`, so
/// every lookup and delete has to say which space it means, or it reads a hash that
/// mixes the two and deletes rows it does not own.
#[derive(Clone, Copy)]
enum RowScope {
	/// Every row of the object, whatever its `part_id`. The `'D'` document path,
	/// where one caller owns the whole group.
	All,
	/// The single `part_id = ''` row.
	Whole,
	/// The `part_id <> ''` rows.
	Parts,
}

impl RowScope {
	/// Appended to a `WHERE tn_id=? AND obj_tp=? AND obj_id=?` predicate. The
	/// return is `&'static str` so the compiler enforces that it is an internal
	/// constant, never caller input.
	fn sql(self) -> &'static str {
		match self {
			Self::All => "",
			Self::Whole => " AND part_id = ''",
			Self::Parts => " AND part_id <> ''",
		}
	}
}

/// The `s_id`s and index route of an object's existing rows.
struct ExistingRows {
	/// `s_id`s of rows that live in `search_fts_cl` and need an explicit delete.
	contentless: Vec<i64>,
	/// How many rows are mirrored into `search_fts` instead.
	external: usize,
	/// `obj_hash` of the first row, if every row carries the same one.
	hash: Option<String>,
}

impl ExistingRows {
	/// Whether any existing row is in the other index from the one `fts_cl` asks
	/// for. No rows at all is not a difference.
	fn mode_differs_from(&self, fts_cl: bool) -> bool {
		if fts_cl { self.external > 0 } else { !self.contentless.is_empty() }
	}

	/// No rows at all in the scope that was queried.
	fn is_empty(&self) -> bool {
		self.contentless.is_empty() && self.external == 0
	}
}

/// Look up what an object already has indexed: which rows need a manual
/// `search_fts_cl` delete, and what the last write hashed to.
///
/// Served by `idx_search_docs_key` — the predicate is that UNIQUE index's left
/// prefix, `scope` narrowing it along the index's own fourth column. One query
/// rather than two because the short-circuit check and the contentless cleanup
/// want the same rows.
async fn existing_rows(
	tx: &mut Transaction<'_, Sqlite>,
	tn_id: TnId,
	obj_tp: char,
	obj_id: &str,
	scope: RowScope,
) -> ClResult<ExistingRows> {
	let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
		"SELECT s_id, fts_cl, obj_hash FROM search_docs \
		 WHERE tn_id=? AND obj_tp=? AND obj_id=?{}",
		scope.sql()
	)))
	.bind(tn_id.0)
	.bind(obj_tp.to_string())
	.bind(obj_id)
	.fetch_all(&mut **tx)
	.await
	.db()?;

	let contentless: Vec<i64> = rows
		.iter()
		.filter(|r| r.get::<i64, _>("fts_cl") != 0)
		.map(|r| r.get::<i64, _>("s_id"))
		.collect();
	let external = rows.len() - contentless.len();
	// A partially-written object (a hash on some rows only) must not
	// short-circuit, so the hash is taken only when every row agrees on it.
	let mut hashes = rows.iter().map(|r| r.get::<Option<String>, _>("obj_hash"));
	let hash = match hashes.next().flatten() {
		Some(first) if hashes.all(|h| h.as_deref() == Some(first.as_str())) => Some(first),
		_ => None,
	};
	Ok(ExistingRows { contentless, external, hash })
}

/// Drop rows from the contentless index.
///
/// A plain `DELETE ... WHERE rowid IN (…)`, not the FTS5 `'delete'` command:
/// `contentless_delete=1` trades that command (which needs the original column
/// values, and a contentless table has none) for ordinary `DELETE`/`UPDATE`
/// keyed on the rowid alone. FTS5 rejects `'delete'` on such a table outright.
async fn delete_contentless(tx: &mut Transaction<'_, Sqlite>, s_ids: &[i64]) -> ClResult<()> {
	for chunk in s_ids.chunks(INSERT_CHUNK) {
		let mut query = QueryBuilder::<Sqlite>::new("DELETE FROM search_fts_cl WHERE rowid IN (");
		let mut sep = query.separated(", ");
		for s_id in chunk {
			sep.push_bind(*s_id);
		}
		sep.push_unseparated(")");
		query.build().execute(&mut **tx).await.db()?;
	}
	Ok(())
}

/// Collect the `s_id`s of the `fts_cl = 1` rows a `DELETE ... WHERE <pred>`
/// would remove, and clear them from `search_fts_cl`.
///
/// `where_sql` is `&'static str` so the compiler enforces that it is an internal
/// constant, never caller input. Call this immediately *before* the matching
/// `DELETE`, in the same transaction.
async fn purge_contentless_where(
	tx: &mut Transaction<'_, Sqlite>,
	where_sql: &'static str,
	binds: &[&str],
	tn_id: TnId,
) -> ClResult<()> {
	let mut query = sqlx::query(sqlx::AssertSqlSafe(format!(
		"SELECT s_id FROM search_docs WHERE fts_cl <> 0 AND {where_sql}"
	)))
	.bind(tn_id.0);
	for bind in binds {
		query = query.bind(*bind);
	}
	let s_ids: Vec<i64> = query
		.fetch_all(&mut **tx)
		.await
		.db()?
		.iter()
		.map(|r| r.get::<i64, _>("s_id"))
		.collect();
	delete_contentless(tx, &s_ids).await
}

/// Clear a whole tenant's `search_fts_cl` entries, for the cascading tenant
/// delete in [`crate::tenant`].
///
/// The `search_docs_ad` trigger covers the `fts_cl = 0` rows of that delete, but
/// nothing covers the contentless ones — hence this, called from inside the purge
/// transaction, before the `search_docs` rows go.
pub(crate) async fn purge_tenant_contentless(
	tx: &mut Transaction<'_, Sqlite>,
	tn_id: TnId,
) -> ClResult<()> {
	purge_contentless_where(tx, "tn_id = ?", &[], tn_id).await
}

/// Replace every index row of one object in a single transaction.
pub async fn replace_object(
	db: &SqlitePool,
	tn_id: TnId,
	obj: &SearchObject<'_>,
	parts: &[SearchPart<'_>],
) -> ClResult<()> {
	let mut tx = begin_write(db).await?;

	let existing = existing_rows(&mut tx, tn_id, obj.obj_tp, obj.obj_id, RowScope::All).await?;
	let hash = object_hash(obj, parts);
	// Nothing an index row carries has moved, so the delete/re-insert — and the
	// FTS churn it would cause — is pure waste. An RTDB commit touching no
	// indexed field lands here. The ACL columns a `'D'` row denormalises (`root_id`,
	// `content_type`) come from immutable content and were set when the rows went in;
	// placement is gated live on `entries`. Nothing was written, so dropping `tx`
	// uncommitted is fine.
	if !parts.is_empty() && existing.hash.as_deref() == Some(hash.as_str()) {
		return Ok(());
	}

	delete_contentless(&mut tx, &existing.contentless).await?;
	// The `search_docs_ad` trigger cleans `search_fts` for the `fts_cl = 0` rows.
	sqlx::query("DELETE FROM search_docs WHERE tn_id=? AND obj_tp=? AND obj_id=?")
		.bind(tn_id.0)
		.bind(obj.obj_tp.to_string())
		.bind(obj.obj_id)
		.execute(&mut *tx)
		.await
		.db()?;

	let created_at = obj.created_at.map(|ts| ts.0);
	let mut next_s_id = if parts.is_empty() { 0 } else { alloc_s_ids(&mut tx).await? };

	for chunk in parts.chunks(INSERT_CHUNK) {
		let base = next_s_id;
		// Precomputed rather than stripped inside the `push_values` closure below,
		// where a per-row `Cow` would not outlive the bind it feeds.
		let bodies: Vec<Option<std::borrow::Cow<str>>> =
			chunk.iter().map(|part| strip_marks(part.body)).collect();
		let mut query = QueryBuilder::<Sqlite>::new(
			"INSERT INTO search_docs \
			 (s_id, tn_id, obj_tp, obj_id, part_id, part_kind, parent_part, anchor_id, \
			  title, body, tags, content_type, upstream_tag, root_id, \
			  created_at, updated_at, fts_cl, obj_hash) ",
		);
		// `try_from` cannot fail — `i` is bounded by `INSERT_CHUNK` — but the
		// fallback is cheap.
		query.push_values(chunk.iter().enumerate(), |mut row, (i, part)| {
			row.push_bind(base + i64::try_from(i).unwrap_or(0))
				.push_bind(tn_id.0)
				.push_bind(obj.obj_tp.to_string())
				.push_bind(obj.obj_id)
				.push_bind(part.part_id)
				.push_bind(part.part_kind)
				.push_bind(part.parent_part)
				.push_bind(part.anchor_id)
				.push_bind(part.title)
				// The whole point of the contentless route: the text is indexed
				// but never stored.
				.push_bind(if obj.fts_cl {
					None
				} else {
					bodies.get(i).and_then(|b| b.as_deref())
				})
				.push_bind(part.tags)
				.push_bind(obj.content_type)
				.push_bind(obj.upstream_tag)
				.push_bind(obj.root_id)
				.push_bind(created_at)
				.push("unixepoch()")
				.push_bind(i64::from(obj.fts_cl))
				.push_bind(hash.as_str());
		});
		query.build().execute(&mut *tx).await.db()?;

		if obj.fts_cl {
			// `tn_id` is a real FTS column here, not metadata: the query builder
			// pushes a `tn_id:<n>` clause into the MATCH expression so FTS5 narrows
			// to one tenant before ranking.
			let mut fts = QueryBuilder::<Sqlite>::new(
				"INSERT INTO search_fts_cl(rowid, title, body, tags, tn_id) ",
			);
			fts.push_values(chunk.iter().enumerate(), |mut row, (i, part)| {
				row.push_bind(base + i64::try_from(i).unwrap_or(0))
					.push_bind(part.title)
					.push_bind(bodies.get(i).and_then(|b| b.as_deref()))
					.push_bind(part.tags)
					.push_bind(tn_id.0);
			});
			fts.build().execute(&mut *tx).await.db()?;
		}

		next_s_id = base + i64::try_from(chunk.len()).unwrap_or(0);
	}

	// The rows just inserted carry the ACL columns the caller passed in. Correct
	// them from `files` inside the same transaction, before any reader sees them.
	if obj.obj_tp == OBJ_DOC {
		refresh_file_acl(&mut tx, tn_id, obj.obj_id).await?;
	}

	tx.commit().await.db()?;
	Ok(())
}

/// The first `s_id` a batch of inserts may claim.
///
/// The contentless index is keyed by rowid and has to be written by the same
/// statement batch that writes `search_docs`, so the ids cannot be left to
/// AUTOINCREMENT and read back. Two facts make handing them out safe:
///
/// - the write pool is `max_connections(1)` (see `crate::MetaAdapterSqlite::new`),
///   so no other writer can allocate between this read and the inserts, and
/// - `search_docs.s_id` is `INTEGER PRIMARY KEY AUTOINCREMENT`, and SQLite
///   advances `sqlite_sequence` itself when an explicit rowid above the current
///   high-water mark is inserted, so the next automatic id still cannot collide.
///
/// `sqlite_sequence` rather than `max(s_id)` because the sequence never goes
/// backwards when rows are deleted; `max(s_id)` is the fallback for a table that
/// has not been written yet and therefore has no sequence row.
async fn alloc_s_ids(tx: &mut Transaction<'_, Sqlite>) -> ClResult<i64> {
	let base: i64 = sqlx::query_scalar(
		"SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'search_docs'), \
		 (SELECT coalesce(max(s_id), 0) FROM search_docs))",
	)
	.fetch_one(&mut **tx)
	.await
	.db()?;
	Ok(base + 1)
}

/// Remove every index row of one object.
pub async fn delete_object(
	db: &SqlitePool,
	tn_id: TnId,
	obj_tp: char,
	obj_id: &str,
) -> ClResult<()> {
	let mut tx = begin_write(db).await?;
	purge_contentless_where(
		&mut tx,
		"tn_id=? AND obj_tp=? AND obj_id=?",
		&[&obj_tp.to_string(), obj_id],
		tn_id,
	)
	.await?;
	sqlx::query("DELETE FROM search_docs WHERE tn_id=? AND obj_tp=? AND obj_id=?")
		.bind(tn_id.0)
		.bind(obj_tp.to_string())
		.bind(obj_id)
		.execute(&mut *tx)
		.await
		.db()?;
	tx.commit().await.db()?;
	Ok(())
}

/// Remove the deep `'D'` index rows of one content type (after its manifest
/// changed).
///
/// Scoped to `'D'` because that is all a manifest produced. Files carry their own
/// content type too, so an unscoped delete would also take the `'F'` rows — which
/// are server-owned, outlive any manifest, and are not rebuilt by the
/// content-type sweep that follows.
pub async fn delete_deep_by_content_type(
	db: &SqlitePool,
	tn_id: TnId,
	content_type: &str,
) -> ClResult<()> {
	let mut tx = begin_write(db).await?;
	purge_contentless_where(
		&mut tx,
		"tn_id=? AND content_type=? AND obj_tp='D'",
		&[content_type],
		tn_id,
	)
	.await?;
	sqlx::query("DELETE FROM search_docs WHERE tn_id=? AND content_type=? AND obj_tp='D'")
		.bind(tn_id.0)
		.bind(content_type)
		.execute(&mut *tx)
		.await
		.db()?;
	tx.commit().await.db()?;
	Ok(())
}

// Whole-object index rows.
//
// What text a file, a profile or an action contributes is decided in Rust
// (`cloudillo-search`'s `objects` module), because for actions it comes from a
// manifest in the Action DSL and no SQL statement can read that.
//
// The ACL columns stay in SQL: `replace_row` derives `content_type`, `upstream_tag`
// (NULL for a file: provenance is per entry, read live at query time),
// `root_id` and `created_at` from the source row in the same
// statement that writes the index row, so the index cannot disagree with its
// source about who may see a hit — which is what `search()`'s visibility
// prefilter relies on. Only `title`, `body` and `tags` are bound from the caller.
//
// A file's *parts* — a site container's pages, a PDF's pages — take the same
// guarantee by a second statement rather than the same one, because a chunked
// `VALUES` insert cannot join: see `replace_parts`, `refresh_file_acl` and
// `fill_part_created_at`.

/// Which of `part_ids` this object carries, and the text on its whole-object row.
///
/// See [`cloudillo_types::meta_adapter::MetaAdapter::read_search_cached_body`] for the
/// contract. `(tn_id, obj_tp, obj_id, part_id)` is the table's unique key, so both the
/// scan and the correlated subquery are `idx_search_docs_key` lookups; at most one row
/// comes back, because the caller writes at most one of these stamps.
pub async fn read_cached_body(
	dbr: &SqlitePool,
	tn_id: TnId,
	obj_tp: char,
	obj_id: &str,
	part_ids: &[&str],
) -> ClResult<Option<(String, Option<String>)>> {
	if part_ids.is_empty() {
		return Ok(None);
	}
	let mut query =
		QueryBuilder::<Sqlite>::new("SELECT part_id, (SELECT body FROM search_docs WHERE tn_id=");
	query.push_bind(tn_id.0);
	query.push(" AND obj_tp=");
	query.push_bind(obj_tp.to_string());
	query.push(" AND obj_id=");
	query.push_bind(obj_id);
	query.push(" AND part_id='') FROM search_docs WHERE tn_id=");
	query.push_bind(tn_id.0);
	query.push(" AND obj_tp=");
	query.push_bind(obj_tp.to_string());
	query.push(" AND obj_id=");
	query.push_bind(obj_id);
	query.push(" AND part_id IN (");
	let mut sep = query.separated(", ");
	for part_id in part_ids {
		sep.push_bind(*part_id);
	}
	sep.push_unseparated(")");

	let row: Option<(String, Option<String>)> =
		query.build_query_as().fetch_optional(dbr).await.db()?;
	Ok(row)
}

/// Replace every index row of `(obj_tp, obj_id)` from one slice.
///
/// See [`cloudillo_types::meta_adapter::MetaAdapter::replace_search_row`] for
/// the contract. The slice leads with the whole-object part (empty `part_id`,
/// at most one) and continues with the object's addressable parts, which
/// [`replace_parts`] writes in the same transaction; an empty slice deletes the
/// object from the index.
pub async fn replace_row(
	db: &SqlitePool,
	tn_id: TnId,
	obj_tp: char,
	obj_id: &str,
	parts: &[SearchPart<'_>],
	fts_cl: bool,
) -> ClResult<()> {
	let Some(source) = SourceRow::of(obj_tp) else {
		return Err(Error::ValidationError(format!("unknown search object type '{obj_tp}'")));
	};
	// The slice is the object's whole content: the whole-object part first, then its
	// addressable parts. Splitting on position keeps `part_rows` contiguous, so nothing
	// here allocates.
	let (whole, part_rows) = match parts.split_first() {
		Some((first, rest)) if first.part_id.is_empty() => (Some(first), rest),
		_ => (None, parts),
	};
	// The whole-object row is one row, so a second empty `part_id` anywhere means
	// the caller meant something this cannot express.
	if part_rows.iter().any(|part| part.part_id.is_empty()) {
		return Err(Error::ValidationError(
			"replace_search_row: the whole-object part (empty part_id) must be the first of the \
			 slice, and there is at most one"
				.into(),
		));
	}
	if !part_rows.is_empty() && obj_tp != OBJ_FILE {
		return Err(Error::ValidationError(format!(
			"replace_search_row: only '{OBJ_FILE}' objects carry parts, not '{obj_tp}'"
		)));
	}
	// `idx_search_docs_key` is UNIQUE on (tn_id, obj_tp, obj_id, part_id), so a repeated
	// `part_id` cannot be written — `replace_parts` inserts with no `ON CONFLICT` because
	// the pre-allocated `s_id`s the contentless index is keyed on cannot survive an
	// upsert. Naming the collision here beats a constraint violation three statements away.
	let mut seen = std::collections::HashSet::with_capacity(part_rows.len());
	if let Some(duplicate) = part_rows.iter().map(|part| part.part_id).find(|id| !seen.insert(*id))
	{
		return Err(Error::ValidationError(format!(
			"replace_search_row: duplicate part_id {duplicate:?} — one part addresses one row"
		)));
	}
	// `SEARCH_COLS` has no `parent_part` or `anchor_id` column on the whole-object
	// row, so rather than silently dropping either, reject them.
	if let Some(part) = whole
		&& (part.parent_part.is_some() || part.anchor_id.is_some())
	{
		return Err(Error::ValidationError(
			"replace_search_row writes whole-object rows: parent_part/anchor_id must be unset"
				.into(),
		));
	}

	let mut tx = begin_write(db).await?;

	let existing = existing_rows(&mut tx, tn_id, obj_tp, obj_id, RowScope::Whole).await?;

	// Whether the source row is still there. `false` falls through to the delete
	// below, which is what keeps this method's postcondition — the index agrees
	// with the source — true either way, and it is also what stops a part row
	// being written with no ACL to derive.
	let mut alive = false;
	if let Some(part) = whole {
		// Same short-circuit as `replace_object`: identical text and index route
		// mean the upsert would rewrite the row for nothing, and every rewrite is
		// an FTS delete plus re-insert.
		//
		// The ACL columns are deliberately *not* in the hash — they come from the
		// source row in the same statement — so the short-circuit only skips the
		// upsert; it must still establish that the source row is there and fall
		// through to the `'F'` ACL refresh below, the only thing that keeps a
		// re-shared file's deep parts in step with its visibility.
		//
		// Hash what this path actually writes: `SourceRow::upsert` hard-codes
		// `part_id = ''`, takes `part_kind` from the source row, and `SEARCH_COLS`
		// has no `parent_part`/`anchor_id`. Hashing the caller's values for them
		// would bust the short-circuit on a change that cannot be persisted.
		let hashed = SearchPart {
			part_id: "",
			part_kind: None,
			parent_part: None,
			anchor_id: None,
			..*part
		};
		let obj = SearchObject { obj_tp, obj_id, fts_cl, ..Default::default() };
		let hash = object_hash(&obj, std::slice::from_ref(&hashed));
		if existing.hash.as_deref() == Some(hash.as_str()) {
			alive = sqlx::query(sqlx::AssertSqlSafe(source.exists()))
				.bind(tn_id.0)
				.bind(obj_id)
				.fetch_optional(&mut *tx)
				.await
				.db()?
				.is_some();
		} else {
			// An upsert cannot move a row between the two indexes: the AU trigger
			// is guarded on `old.fts_cl = 0 AND new.fts_cl = 0`, so an in-place
			// mode flip would strand the old entry in whichever index it came
			// from. Delete first and let the insert arm run instead. (A hash match
			// cannot hide this case — `fts_cl` is part of the hash.)
			//
			// Scoped to `part_id = ''`: an `'F'` object's part rows are another
			// writer's, and a mode flip on the file row must not take them out.
			if existing.mode_differs_from(fts_cl) {
				delete_contentless(&mut tx, &existing.contentless).await?;
				sqlx::query(
					"DELETE FROM search_docs \
					 WHERE tn_id=? AND obj_tp=? AND obj_id=? AND part_id = ''",
				)
				.bind(tn_id.0)
				.bind(obj_tp.to_string())
				.bind(obj_id)
				.execute(&mut *tx)
				.await
				.db()?;
			}

			// `RETURNING s_id` covers both arms of the upsert, so the contentless
			// write below has the rowid whether the row was new or replaced. No
			// row back means the source row was deleted between the caller's read
			// and now.
			let body = strip_marks(part.body);
			let s_id: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(source.upsert()))
				.bind(tn_id.0)
				.bind(obj_tp.to_string())
				.bind(obj_id)
				.bind(part.title)
				.bind(if fts_cl { None } else { body.as_deref() })
				.bind(part.tags)
				.bind(i64::from(fts_cl))
				.bind(hash.as_str())
				.bind(tn_id.0)
				.bind(obj_id)
				.fetch_optional(&mut *tx)
				.await
				.db()?;
			alive = s_id.is_some();

			if let Some(s_id) = s_id
				&& fts_cl
			{
				// The upsert's DO UPDATE arm reuses the same rowid, so an entry
				// from the previous write may still be there.
				delete_contentless(&mut tx, &[s_id]).await?;
				sqlx::query(
					"INSERT INTO search_fts_cl(rowid, title, body, tags, tn_id) \
					VALUES (?,?,?,?,?)",
				)
				.bind(s_id)
				.bind(part.title)
				.bind(body.as_deref())
				.bind(part.tags)
				.bind(tn_id.0)
				.execute(&mut *tx)
				.await
				.db()?;
			}
		}
	} else if !part_rows.is_empty() {
		// Parts with no whole-object part: the object keeps addressable content but no
		// metadata row, so that row goes and the parts stand. Nothing emits this today, but
		// the slice can express it, so it must mean something.
		alive = sqlx::query(sqlx::AssertSqlSafe(source.exists()))
			.bind(tn_id.0)
			.bind(obj_id)
			.fetch_optional(&mut *tx)
			.await
			.db()?
			.is_some();
		if alive {
			delete_contentless(&mut tx, &existing.contentless).await?;
			sqlx::query(
				"DELETE FROM search_docs WHERE tn_id=? AND obj_tp=? AND obj_id=? AND part_id = ''",
			)
			.bind(tn_id.0)
			.bind(obj_tp.to_string())
			.bind(obj_id)
			.execute(&mut *tx)
			.await
			.db()?;
		}
	}

	if !alive {
		// A file's parts go with it — deep `'D'` document pages and its own `'F'` part rows
		// alike — hence a delete deliberately unscoped by `part_id`: a soft-deleted document
		// must stop being searchable at once, not at the next sweep.
		let types: &[char] = if obj_tp == OBJ_FILE { &[OBJ_FILE, OBJ_DOC] } else { &[obj_tp] };
		for tp in types {
			purge_contentless_where(
				&mut tx,
				"tn_id = ? AND obj_tp = ? AND obj_id = ?",
				&[&tp.to_string(), obj_id],
				tn_id,
			)
			.await?;
			sqlx::query("DELETE FROM search_docs WHERE tn_id = ? AND obj_tp = ? AND obj_id = ?")
				.bind(tn_id.0)
				.bind(tp.to_string())
				.bind(obj_id)
				.execute(&mut *tx)
				.await
				.db()?;
		}
	} else if obj_tp == OBJ_FILE {
		replace_parts(&mut tx, tn_id, obj_id, part_rows, fts_cl).await?;
	}

	if obj_tp == OBJ_FILE {
		refresh_file_acl(&mut tx, tn_id, obj_id).await?;
	}

	tx.commit().await.db()?;
	Ok(())
}

/// Replace the whole part-row set of one `'F'` object, inside [`replace_row`]'s
/// transaction.
///
/// The whole-object row (`part_id = ''`) is written by the caller from the same slice, so
/// both halves of a file's index content land in one transaction and cannot disagree
/// about whether the object exists. A part missing from `parts` is deleted, which makes
/// "no longer published" a real operation.
///
/// The caller has already established that the source file row is there, so no row can be
/// written with no ACL to derive.
///
/// The four ACL columns go in NULL: a chunked `VALUES` insert cannot join `files`, so the
/// derivation [`SourceRow`] does inline takes separate statements here. [`replace_row`]
/// runs [`refresh_file_acl`] for the three content columns it owns immediately after this
/// returns, and [`fill_part_created_at`] stamps `created_at` — both inside this transaction,
/// before any reader sees the rows.
async fn replace_parts(
	tx: &mut Transaction<'_, Sqlite>,
	tn_id: TnId,
	obj_id: &str,
	parts: &[SearchPart<'_>],
	fts_cl: bool,
) -> ClResult<()> {
	let existing = existing_rows(tx, tn_id, OBJ_FILE, obj_id, RowScope::Parts).await?;
	// Nothing stored and nothing to store, which is every ordinary file. Without this the
	// delete and the `created_at` stamp below are two statements for no change, on every
	// file of every reindex sweep.
	if parts.is_empty() && existing.is_empty() {
		return Ok(());
	}
	// The same short-circuit as `replace_object`: the ACL columns are out of the hash
	// because they come from `files`, so a hash match means the *text* is unchanged and the
	// rows already carry their (immutable) content columns.
	let obj = SearchObject { obj_tp: OBJ_FILE, obj_id, fts_cl, ..Default::default() };
	let hash = object_hash(&obj, parts);
	if !parts.is_empty() && existing.hash.as_deref() == Some(hash.as_str()) {
		return Ok(());
	}

	delete_contentless(tx, &existing.contentless).await?;
	// The `search_docs_ad` trigger cleans `search_fts` for the `fts_cl = 0` rows.
	sqlx::query(
		"DELETE FROM search_docs \
		 WHERE tn_id=? AND obj_tp=? AND obj_id=? AND part_id <> ''",
	)
	.bind(tn_id.0)
	.bind(OBJ_FILE.to_string())
	.bind(obj_id)
	.execute(&mut **tx)
	.await
	.db()?;

	{
		let mut next_s_id = if parts.is_empty() { 0 } else { alloc_s_ids(tx).await? };

		for chunk in parts.chunks(INSERT_CHUNK) {
			let base = next_s_id;
			// Precomputed rather than stripped inside the `push_values` closure
			// below, where a per-row `Cow` would not outlive the bind it feeds.
			let bodies: Vec<Option<std::borrow::Cow<str>>> =
				chunk.iter().map(|part| strip_marks(part.body)).collect();
			let mut query = QueryBuilder::<Sqlite>::new(
				"INSERT INTO search_docs \
				 (s_id, tn_id, obj_tp, obj_id, part_id, part_kind, parent_part, anchor_id, \
				  title, body, tags, content_type, upstream_tag, root_id, \
				  created_at, updated_at, fts_cl, obj_hash) ",
			);
			// `try_from` cannot fail — `i` is bounded by `INSERT_CHUNK` — but the
			// fallback is cheap.
			query.push_values(chunk.iter().enumerate(), |mut row, (i, part)| {
				row.push_bind(base + i64::try_from(i).unwrap_or(0))
					.push_bind(tn_id.0)
					.push_bind(OBJ_FILE.to_string())
					.push_bind(obj_id)
					.push_bind(part.part_id)
					.push_bind(part.part_kind)
					.push_bind(part.parent_part)
					.push_bind(part.anchor_id)
					.push_bind(part.title)
					// The whole point of the contentless route: the text is indexed
					// but never stored.
					.push_bind(if fts_cl {
						None
					} else {
						bodies.get(i).and_then(|b| b.as_deref())
					})
					.push_bind(part.tags)
					// content_type, upstream_tag, root_id, created_at: `refresh_file_acl`
					// fills content_type and root_id from `files`, `fill_part_created_at`
					// the last, both inside this transaction. upstream_tag stays NULL: a
					// file's provenance is per entry, read live by `search`.
					.push("NULL")
					.push("NULL")
					.push("NULL")
					.push("NULL")
					.push("unixepoch()")
					.push_bind(i64::from(fts_cl))
					.push_bind(hash.as_str());
			});
			query.build().execute(&mut **tx).await.db()?;

			if fts_cl {
				// `tn_id` is a real FTS column here, not metadata: the query builder
				// pushes a `tn_id:<n>` clause into the MATCH expression so FTS5 narrows
				// to one tenant before ranking.
				let mut fts = QueryBuilder::<Sqlite>::new(
					"INSERT INTO search_fts_cl(rowid, title, body, tags, tn_id) ",
				);
				fts.push_values(chunk.iter().enumerate(), |mut row, (i, part)| {
					row.push_bind(base + i64::try_from(i).unwrap_or(0))
						.push_bind(part.title)
						.push_bind(bodies.get(i).and_then(|b| b.as_deref()))
						.push_bind(part.tags)
						.push_bind(tn_id.0);
				});
				fts.build().execute(&mut **tx).await.db()?;
			}

			next_s_id = base + i64::try_from(chunk.len()).unwrap_or(0);
		}
	}

	// Only stamps rows this function just wrote; with no parts there are none.
	if !parts.is_empty() {
		fill_part_created_at(tx, tn_id, obj_id).await?;
	}
	Ok(())
}

/// Stamp `created_at` onto an `'F'` object's freshly inserted part rows — the earliest
/// placement of the content (`created_at` lives on `entries`).
///
/// The three content ACL columns are [`refresh_file_acl`]'s — it already covers `'F'` part rows,
/// so deriving them here too would be the same `root_id` CASE expression written twice.
/// `created_at` is the one column that statement deliberately leaves alone, and a row
/// inserted by [`replace_parts`] goes in with it NULL, so this fills it and nothing else.
async fn fill_part_created_at(
	tx: &mut Transaction<'_, Sqlite>,
	tn_id: TnId,
	file_id: &str,
) -> ClResult<()> {
	sqlx::query(
		"UPDATE search_docs SET created_at = (SELECT MIN(e.created_at) \
		   FROM files f JOIN entries e ON e.f_id = f.f_id \
		   WHERE f.tn_id = search_docs.tn_id AND f.file_id = search_docs.obj_id) \
		 WHERE search_docs.tn_id = ? AND search_docs.obj_tp = 'F' \
		   AND search_docs.obj_id = ? AND search_docs.part_id <> '' \
		   AND search_docs.created_at IS NULL",
	)
	.bind(tn_id.0)
	.bind(file_id)
	.execute(&mut **tx)
	.await
	.db()?;
	Ok(())
}

/// Derive from `files` the two content columns `search_docs` denormalises out of it
/// (`root_id`, `content_type`), for the file's own `'F'` row, its `'F'` part rows *and* its
/// deep `'D'` parts — the `WHERE` carries no `part_id` filter, so this statement is the sole
/// owner of those columns for every row of the file.
///
/// Placement (`visibility`, `channel`, `upstream_tag`) is not denormalised: one content can sit
/// in several entries, so [`search`] gates file rows on the live `entries` instead (see
/// `push_gated_entries`). Content is never rewritten after creation, so the columns only need
/// filling, not tracking: rows inserted by [`replace_parts`] and [`replace_object`] go in with
/// them NULL or caller-supplied, and this corrects them inside the inserting transaction.
///
/// `root_id` is type-aware. A `'D'` part inherits its container's tree root so a
/// file-scoped share token can prefilter deep rows in SQL, and a standalone
/// document (`files.root_id IS NULL`) is its own root.
///
/// The trailing `IS NOT` guard (null-safe inequality) makes the statement a no-op
/// when no column moved: every touched row fires the `search_docs_au` trigger, an FTS5
/// `'delete'` plus a re-insert.
async fn refresh_file_acl(
	tx: &mut Transaction<'_, Sqlite>,
	tn_id: TnId,
	file_id: &str,
) -> ClResult<()> {
	sqlx::query(
		"UPDATE search_docs SET root_id = CASE WHEN search_docs.obj_tp = 'D' \
		                  THEN COALESCE(f.root_id, f.file_id) ELSE f.root_id END, \
		   content_type = f.content_type \
		 FROM files f \
		 WHERE f.tn_id = search_docs.tn_id AND f.file_id = search_docs.obj_id \
		   AND search_docs.tn_id = ? AND search_docs.obj_tp IN ('F','D') \
		   AND search_docs.obj_id = ? \
		   AND (search_docs.root_id IS NOT (CASE WHEN search_docs.obj_tp = 'D' \
		          THEN COALESCE(f.root_id, f.file_id) ELSE f.root_id END) \
		     OR search_docs.content_type IS NOT f.content_type)",
	)
	.bind(tn_id.0)
	.bind(file_id)
	.execute(&mut **tx)
	.await
	.db()?;
	Ok(())
}

/// `obj_tp` of a whole file row. The one type whose deep `'D'` parts travel
/// with it.
const OBJ_FILE: char = 'F';

/// `obj_tp` of one deep part of a document. Its `obj_id` is the container
/// `file_id`, so it shares the file's ACL columns — see the refresh statement in
/// [`replace_row`].
const OBJ_DOC: char = 'D';

/// Where one `obj_tp`'s ACL columns come from.
///
/// The halves are matched to [`crate::schema::SEARCH_COLS`] by position alone, so
/// they must be written in that column order: `part_kind`, then `content_type,
/// upstream_tag, root_id, created_at, updated_at`, sourced
/// `FROM <table> WHERE tn_id = ? AND <id> = ?`.
struct SourceRow {
	part_kind: &'static str,
	acl_cols: &'static str,
	from_where: std::borrow::Cow<'static, str>,
}

impl SourceRow {
	fn of(obj_tp: char) -> Option<Self> {
		Some(match obj_tp {
			OBJ_FILE => Self {
				part_kind: "NULL",
				// Keyed by content `file_id` (a folder: its `entry_id`; a reference: its
				// `ref_file_id`). Any entry serves the ACL columns (the index holds no placement
				// columns): live and non-managed first (`file::LIVE_ENTRY`, `NOT_MANAGED`), then
				// lowest e_id. Search picks the admitted entry at query time.
				// `WHERE true` keeps the trailing `ON CONFLICT` from parsing as a join's `ON`.
				acl_cols: "COALESCE(f.content_type, e.ref_content_type), NULL, f.root_id, \
				           e.created_at, unixepoch()",
				from_where: format!(
					"FROM (SELECT ? AS tn, ? AS id) k \
					 JOIN entries e ON e.e_id = COALESCE(\
					   (SELECT e.e_id FROM entries e LEFT JOIN files f1 \
					    ON f1.f_id = e.f_id WHERE e.tn_id = k.tn \
					    AND (f1.file_id = k.id OR e.ref_file_id = k.id) \
					    ORDER BY NOT ({LIVE_ENTRY} AND {NOT_MANAGED}), e.e_id \
					    LIMIT 1), \
					   (SELECT e2.e_id FROM entries e2 \
					    WHERE e2.tn_id = k.tn AND e2.entry_id = k.id AND e2.f_id IS NULL \
					    AND e2.ref_file_id IS NULL)) \
					 LEFT JOIN files f ON f.f_id = e.f_id WHERE true"
				)
				.into(),
			},
			'P' => Self {
				part_kind: "NULL",
				acl_cols: "NULL, p.id_tag, NULL, p.created_at, unixepoch()",
				from_where: "FROM profiles p WHERE p.tn_id = ? AND p.id_tag = ?".into(),
			},
			'A' => Self {
				part_kind: "a.type",
				acl_cols: "NULL, a.issuer_tag, a.root_id, a.created_at, unixepoch()",
				from_where: "FROM actions a WHERE a.tn_id = ? AND a.action_id = ?".into(),
			},
			_ => return None,
		})
	}

	/// The upsert statement, in [`crate::schema::SEARCH_COLS`] order. Binds:
	/// `tn_id, obj_tp, obj_id, title, body, tags, fts_cl, obj_hash, tn_id, obj_id`.
	///
	/// `RETURNING s_id` is what the contentless write needs, and it also answers
	/// "did the source row still exist" — the `SELECT` yields nothing when it
	/// does not, so no row comes back.
	fn upsert(&self) -> String {
		format!(
			"INSERT INTO search_docs {} SELECT ?, ?, ?, '', {}, ?, ?, ?, {}, ?, ? {} {} \
			 RETURNING s_id",
			crate::schema::SEARCH_COLS,
			self.part_kind,
			self.acl_cols,
			self.from_where,
			crate::schema::SEARCH_UPSERT,
		)
	}

	/// Existence probe over the same source row. Binds: `tn_id, obj_id`.
	///
	/// Used when the index row is already up to date, where the upsert would be
	/// pure FTS churn but its answer — is the source still there — is still needed.
	fn exists(&self) -> String {
		format!("SELECT 1 {}", self.from_where)
	}
}

/// Delete the whole-object index rows whose source row is gone.
///
/// This is all a sweep has left to do. Whether an object qualifies for an index
/// row is a Rust decision made per object — a non-qualifying one is written as
/// `part = None` and deleted on the live path — so the only divergence SQL can
/// still detect is a source row that vanished without its index row being dropped
/// (a hard delete on a path that forgot to notify).
///
/// Deep `'D'` rows are reaped by exactly the same test as `'F'` rows: a `'D'`
/// row's `obj_id` *is* its container `file_id`, so a missing `files` row means
/// the whole document is gone and every part with it. Without this, any hard
/// delete that forgets to notify the index leaves the document's page bodies
/// searchable forever — the reindex sweep cannot reach them either, because it
/// iterates `list_files`. What this sweep still cannot decide is which *parts*
/// of a living document should exist; that stays `cloudillo-search`'s job.
pub async fn reap_orphans(db: &SqlitePool, tn_id: TnId) -> ClResult<()> {
	// The predicate half of each reap, shared by the contentless purge and the
	// DELETE so the two can never disagree about which rows go.
	let preds = [
		"tn_id = ? AND obj_tp = 'F' \
		 AND NOT EXISTS (SELECT 1 FROM files f \
		   WHERE f.tn_id = search_docs.tn_id AND f.file_id = search_docs.obj_id) \
		 AND NOT EXISTS (SELECT 1 FROM entries e \
		   WHERE e.tn_id = search_docs.tn_id AND (e.ref_file_id = search_docs.obj_id \
		     OR (e.entry_id = search_docs.obj_id AND e.f_id IS NULL)))",
		"tn_id = ? AND obj_tp = 'P' \
		 AND NOT EXISTS (SELECT 1 FROM profiles p \
		   WHERE p.tn_id = search_docs.tn_id AND p.id_tag = search_docs.obj_id)",
		"tn_id = ? AND obj_tp = 'A' \
		 AND NOT EXISTS (SELECT 1 FROM actions a \
		   WHERE a.tn_id = search_docs.tn_id AND a.action_id = search_docs.obj_id)",
		"tn_id = ? AND obj_tp = 'D' \
		 AND NOT EXISTS (SELECT 1 FROM files f \
		   WHERE f.tn_id = search_docs.tn_id AND f.file_id = search_docs.obj_id)",
		// An entry part whose entry is gone (a GC hard delete names no content to reindex).
		"tn_id = ? AND obj_tp = 'F' AND part_kind = 'entry' \
		 AND NOT EXISTS (SELECT 1 FROM entries e \
		   WHERE e.tn_id = search_docs.tn_id AND e.entry_id = search_docs.part_id)",
	];
	let mut tx = begin_write(db).await?;
	for pred in preds {
		purge_contentless_where(&mut tx, pred, &[], tn_id).await?;
		sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM search_docs WHERE {pred}")))
			.bind(tn_id.0)
			.execute(&mut *tx)
			.await
			.db()?;
	}
	tx.commit().await.db()?;
	Ok(())
}

/// Build one FTS5 column-scoped clause per tag.
///
/// Kept separate from [`escape_fts_query`], which strips `:` and `"` because free
/// user text must never reach the FTS5 parser as syntax. These clauses *are*
/// syntax, built from a validated list rather than from a typed query.
///
/// Each tag is quoted so a multi-word tag is a phrase rather than two loose terms
/// AND-ed against the whole document. Matching is exact-token — no `*` suffix — so
/// `doc` does not match `docs`. A tag containing `"` is **rejected**: FTS5 phrase
/// syntax has no escape for it, and dropping the clause instead would silently
/// widen the query to an unfiltered text search whose `total` still looks right.
/// Empty and whitespace-only tags are skipped — they carry no filter to lose.
///
/// Residual ambiguity: `tags` stores tags space-separated, so a two-word tag
/// phrase can also match two adjacent single-word tags. Inherent to the storage
/// format, not to this filter.
///
/// The handler rejects an over-cap list outright; the `take` is the adapter's own
/// re-clamp, sitting *after* the empty filter so a list of blanks cannot push the
/// real tags past the cap.
fn tag_clauses(tags: &[String]) -> ClResult<Vec<String>> {
	tags.iter()
		.map(|t| t.trim())
		.filter(|t| !t.is_empty())
		.take(SEARCH_MAX_TAGS)
		.map(|t| {
			if t.contains('"') {
				return Err(Error::ValidationError("Invalid tag".into()));
			}
			Ok(format!("tags:\"{t}\""))
		})
		.collect()
}

/// Run a full-text query.
///
/// `bm25()` is negative and ascending-relevant, so `ORDER BY score` is right
/// and the sign is flipped only at the API boundary. Column weights bias
/// title > tags > body.
///
/// `q` may be empty when `tags` is supplied — a tag-only filter is a valid
/// query, and it is what makes tag browsing servable. A request with neither is
/// still rejected rather than matching everything.
pub async fn search(
	db: &SqlitePool,
	tn_id: TnId,
	opts: &SearchOptions,
) -> ClResult<Vec<SearchRow>> {
	// `snippet()` needs the stored text the contentless route deliberately does
	// not keep, so that route returns no excerpt at all. Everything else — column
	// weights, ranking, filters — is the same expression against the other table.
	//
	// Four weights for four columns. `tn_id` is weighted 0.0: it exists so the
	// MATCH expression can narrow to one tenant before ranking, and a tenant id
	// matching itself must not move a row up the list.
	let t = fts_table(opts);
	// A file's display name, tags and origin are those of the first entry the caller's context
	// admits; a deep `'D'` part takes its container's origin the same way.
	let mut query = QueryBuilder::<Sqlite>::new(
		"SELECT d.s_id, d.obj_tp, d.obj_id, d.part_id, d.part_kind, d.parent_part, d.anchor_id, \
		 CASE WHEN d.obj_tp='F' THEN (",
	);
	push_gated_entries(&mut query, "e.file_name", tn_id, opts);
	query.push(") ELSE d.title END AS title, CASE WHEN d.obj_tp='F' THEN (");
	push_gated_entries(&mut query, "replace(e.tags, ',', ' ')", tn_id, opts);
	query.push(") ELSE d.tags END AS tags, CASE WHEN d.obj_tp IN ('F','D') THEN (");
	push_gated_entries(&mut query, "e.upstream_tag", tn_id, opts);
	query.push(format!(
		") ELSE d.upstream_tag END AS upstream_tag, \
		 d.content_type, d.root_id, d.updated_at, \
		 {snippet} AS snippet, \
		 bm25({t}, 10.0, 1.0, 5.0, 0.0) AS score \
		 FROM ",
		snippet = if opts.fts_cl {
			"NULL".to_string()
		} else {
			format!("snippet({t}, 1, char(2), char(3), '…', 24)")
		},
	));
	push_search_filters(&mut query, tn_id, opts)?;

	// `s_id` breaks score ties, so offset pages neither skip nor repeat equal-scored hits.
	query
		.push(" ORDER BY score, d.s_id LIMIT ")
		.push_bind(i64::from(opts.limit.clamp(1, SEARCH_MAX_LIMIT)));
	query.push(" OFFSET ").push_bind(i64::from(opts.offset.min(SEARCH_MAX_OFFSET)));

	let rows = query.build().fetch_all(db).await.db()?;

	// A row whose `obj_tp` will not decode is corrupt index data — `obj_tp` is
	// `char(1) NOT NULL` but SQLite enforces neither the length nor a CHECK, so
	// `''` is storable. Skip it rather than defaulting: the one type a default
	// could name, `'F'`, is exactly the type the handler then runs
	// `check_scope_allows_file` against, so a corrupt row would come back looking
	// like a plausible file hit. The page can then be one row shorter than
	// `count_search` reports.
	Ok(rows
		.into_iter()
		.filter_map(|row| {
			let Some(obj_tp) = first_char(row.get::<String, _>("obj_tp").as_str()) else {
				warn!(
					"search: skipping corrupt search_docs row (tn_id={}, s_id={}): empty obj_tp",
					tn_id.0,
					row.get::<i64, _>("s_id")
				);
				return None;
			};
			let (snippet, snippet_matches) =
				match row.get::<Option<String>, _>("snippet").filter(|s| !s.is_empty()) {
					Some(raw) => {
						let (text, matches) = split_snippet(&raw);
						// An all-delimiter excerpt carries no text; absent beats an
						// empty string the client has to special-case.
						let text = (!text.is_empty()).then(|| text.into());
						let matches =
							(text.is_some() && !matches.is_empty()).then(|| matches.into());
						(text, matches)
					}
					None => (None, None),
				};
			Some(SearchRow {
				s_id: row.get("s_id"),
				obj_tp,
				obj_id: row.get::<String, _>("obj_id").into(),
				part_id: row.get::<String, _>("part_id").into(),
				part_kind: row.get::<Option<String>, _>("part_kind").map(Into::into),
				parent_part: row.get::<Option<String>, _>("parent_part").map(Into::into),
				anchor_id: row.get::<Option<String>, _>("anchor_id").map(Into::into),
				title: row.get::<Option<String>, _>("title").map(Into::into),
				tags: row.get::<Option<String>, _>("tags").map(Into::into),
				content_type: row.get::<Option<String>, _>("content_type").map(Into::into),
				upstream_tag: row.get::<Option<String>, _>("upstream_tag").map(Into::into),
				root_id: row.get::<Option<String>, _>("root_id").map(Into::into),
				updated_at: Timestamp(row.get::<Option<i64>, _>("updated_at").unwrap_or(0)),
				snippet,
				snippet_matches,
				score: row.get("score"),
			})
		})
		.collect())
}

/// How far [`count`] counts before it stops. Saturating here costs the caller
/// nothing: `offset` is clamped to `SEARCH_MAX_OFFSET` and `limit` to
/// `SEARCH_MAX_LIMIT`, so no page beyond this cap is reachable and no reachable
/// page's has-more signal can change. What it buys is a bound on the work: an
/// unbounded `COUNT(*)` walks the tenant's whole match set, correlated
/// `EXISTS (SELECT 1 FROM actions a …)` and all, on an authenticated route any
/// federated stranger holding a Host-bound token can call in a loop.
const COUNT_CAP: i64 = (SEARCH_MAX_OFFSET + SEARCH_MAX_LIMIT) as i64;

/// Count what [`search`] would match, over the same filters and with no
/// `ORDER BY`/`OFFSET`.
///
/// Exists because a relevance ordering gives pagination nothing to anchor on:
/// without a count the caller cannot tell a last page from a full one.
///
/// The result **saturates at [`COUNT_CAP`]**: a corpus with more matches than
/// that reports exactly the cap, not the true total. Every page a caller can ask
/// for lies below it, so the has-more signal stays exact where it matters.
pub async fn count(db: &SqlitePool, tn_id: TnId, opts: &SearchOptions) -> ClResult<i64> {
	let mut query = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) AS n FROM (SELECT 1 FROM ");
	push_search_filters(&mut query, tn_id, opts)?;
	query.push(" LIMIT ").push_bind(COUNT_CAP).push(")");

	let row = query.build().fetch_one(db).await.db()?;
	Ok(row.get("n"))
}

/// Push `(?, ?, …)` bound to [`VISIBLE_ACTION_STATUSES`].
fn push_visible_statuses(query: &mut QueryBuilder<Sqlite>) {
	query.push("(");
	let mut sep = query.separated(", ");
	for status in VISIBLE_ACTION_STATUSES {
		sep.push_bind(*status);
	}
	sep.push_unseparated(")");
}

/// Push the `FROM … WHERE …` shared by [`search`] and [`count`], so the two can
/// never disagree about which rows a query matches.
///
/// Starts at the FTS join and ends after the visibility block; the caller has
/// already pushed its own select list and `FROM `, and adds any ordering and
/// paging afterwards.
fn push_search_filters(
	query: &mut QueryBuilder<Sqlite>,
	tn_id: TnId,
	opts: &SearchOptions,
) -> ClResult<()> {
	// Text and tags share one match expression. Applying the tag filter after the
	// query would filter rows that already survived the `limit` cut — a document
	// matching both the text and the tag but ranking below it would vanish
	// silently.
	let mut clauses: Vec<String> = Vec::new();
	if let Some(text) = escape_fts_query(&opts.q) {
		clauses.push(text);
	}
	if let Some(tags) = opts.tags.as_deref() {
		clauses.extend(tag_clauses(tags)?);
	}
	if clauses.is_empty() {
		return Err(Error::ValidationError("Empty search query".into()));
	}
	// Pushed *after* the emptiness check, so a query with neither text nor tags
	// still errors instead of silently matching everything this tenant owns.
	//
	// Without it FTS5 evaluates the match across the whole node's corpus and only
	// then does `d.tn_id` below cut it down, so one tenant's query cost scales
	// with every other tenant's data. `tn_id.0` is an integer we format
	// ourselves — never user input — so there is nothing to escape, and
	// `unicode61` tokenizes it as the single token it looks like. The `tn_id:`
	// column filter is what keeps *this* clause from matching a bare number in a
	// body; the converse — the user's own terms matching the synthetic `tn_id`
	// column — is handled by the `{title body tags}` filter `escape_fts_query`
	// wraps them in.
	clauses.push(format!("tn_id:{}", tn_id.0));
	let match_expr = clauses.join(" AND ");

	let t = fts_table(opts);
	query.push(format!("{t} JOIN search_docs d ON d.s_id = {t}.rowid WHERE {t} MATCH "));
	query.push_bind(match_expr);
	// Kept alongside the `tn_id:` match clause above: cheap, and this is the
	// authoritative isolation guarantee — the FTS clause is only a prefilter.
	query.push(" AND d.tn_id=").push_bind(tn_id.0);

	// `Some(empty)` is "match nothing", not "no filter": the handler hands it over
	// when every name in a caller's `?type=` was unknown to this build. Reading it
	// as "no filter" would widen `?type=quantum` into a search over every object
	// type — and `count` would agree, so the caller would see a plausible `total`
	// for a query it never wrote.
	if let Some(tps) = &opts.obj_tp {
		if tps.is_empty() {
			query.push(" AND 1=0");
		} else {
			query.push(" AND d.obj_tp IN (");
			let mut sep = query.separated(", ");
			for tp in tps {
				sep.push_bind(tp.to_string());
			}
			sep.push_unseparated(")");
		}
	}

	// Document children (`'F'` rows inside a tree) are never search hits; their
	// container's row and `'D'` parts stand for them — except a scope root's own child row,
	// which is the one thing a token scoped to it can find.
	query.push(" AND NOT (d.obj_tp='F' AND d.root_id IS NOT NULL");
	if let Some(scope) = opts.scope.as_ref().filter(|s| !s.roots.is_empty()) {
		query.push(" AND d.obj_id NOT IN (");
		let mut sep = query.separated(", ");
		for root in &scope.roots {
			sep.push_bind(root.content_id.to_string());
		}
		sep.push_unseparated(")");
	}
	query.push(")");

	// The deep parts of a file embedded in a document go with that document: hidden from everybody
	// while it is trashed or purged, like `file_access::in_trash` does for reads. A file kept for
	// the document may still keep the embedded file itself alive. `status<>'D'`, not `LIVE_ENTRY`:
	// `in_trash` counts a pending root as there. A root below a trashed *folder* still passes:
	// search looks at no file's ancestors, see `push_gated_entries`.
	query.push(
		" AND (d.obj_tp<>'D' OR d.root_id IS NULL OR d.root_id=d.obj_id OR EXISTS (\
		 SELECT 1 FROM entries e WHERE e.tn_id=d.tn_id \
		 AND e.status<>'D' AND e.parent_id IS NOT '__trash__' \
		 AND (e.f_id=(SELECT f.f_id FROM files f WHERE f.tn_id=d.tn_id AND f.file_id=d.root_id) \
		 OR (e.f_id IS NULL AND e.ref_file_id IS NULL AND e.entry_id=d.root_id))))",
	);

	// A delegated token: only rows its grants cover ([`push_gated_entries`] applies the scope
	// per entry), plus the deep parts of a covered document.
	if let Some(scope) = &opts.scope {
		query.push(" AND (EXISTS (");
		push_gated_entries(query, "1", tn_id, opts);
		query.push(")");
		push_scope_doc_parts(query, tn_id, scope);
		query.push(")");
	}

	// An explicit `fileId` filter: the container file's own row, plus every row in its
	// document tree.
	if let Some(file_id) = opts.file_id.as_deref() {
		query
			.push(" AND (d.obj_id=")
			.push_bind(file_id)
			.push(" OR d.root_id=")
			.push_bind(file_id)
			.push(")");
	}

	// Conversation scope: the MSG rows of one CONV, or the top-level DMs between the tenant
	// and one peer (never a DM between two others that the tenant merely holds).
	// Edit/delete rows (`MSG:UPD`, `MSG:DEL`) are excluded; the edited target is indexed itself.
	if let Some(conv) = opts.conv.as_deref() {
		const ME: &str = "(SELECT t.id_tag FROM tenants t WHERE t.tn_id=d.tn_id)";
		query
			.push(
				" AND d.obj_tp='A' AND EXISTS (SELECT 1 FROM actions cv WHERE cv.tn_id=d.tn_id \
				 AND cv.action_id=d.obj_id AND cv.type='MSG' \
				 AND coalesce(cv.sub_type,'') NOT IN ('UPD','DEL') AND (cv.parent_id=",
			)
			.push_bind(conv)
			.push(" OR (cv.parent_id IS NULL AND ((cv.issuer_tag=")
			.push_bind(conv)
			.push(format!(" AND cv.audience={ME}) OR (cv.audience="))
			.push_bind(conv)
			.push(format!(" AND cv.issuer_tag={ME})))))"));
	}

	// `take` re-clamps what the handler already rejected past its cap: unbounded,
	// ~33k values overrun SQLite's 32766 bound-variable limit and the request
	// comes back a 500.
	if let Some(cts) = &opts.content_type
		&& !cts.is_empty()
	{
		query.push(" AND d.content_type IN (");
		let mut sep = query.separated(", ");
		for ct in cts.iter().take(SEARCH_MAX_CONTENT_TYPES) {
			sep.push_bind(ct.as_str());
		}
		sep.push_unseparated(")");
	}

	// Visibility prefilter. `None` = owner/tenant, sees everything including
	// Direct (NULL visibility).
	//
	// For `'F'` and `'D'` rows this is *authoritative*, not a pagination
	// optimization: no handler-side ABAC pass runs behind it, so any row admitted
	// here (and by the scope narrowing above) is a row returned.
	//
	// Each object type gets the filter its own list endpoint applies:
	//
	// - `'P'` profiles — none beyond requiring an *identified* caller.
	// - `'F'` files and `'D'` deep parts — the level predicate, correct because
	//   the tenant owns both.
	// - `'A'` actions — the predicate shared with `GET /api/actions`, keyed on the
	//   *reader's* relation to the tenant (`opts.viewer_relation`), as a single GET
	//   is. A leader skips it (`opts.actions_unguarded`). It reads the live
	//   `actions` row through an indexed point lookup rather than the denormalised
	//   mirror, so an action's index row cannot go stale with respect to its own ACL.
	let viewer = opts.viewer_id_tag.as_deref().filter(|v| !v.is_empty() && *v != "guest");
	if opts.visible_levels.is_some() {
		query.push(" AND (");
		// Profiles are tenant-scoped and findable by any *identified* caller, as
		// `GET /api/profiles` already allows — but not by an anonymous one. This
		// filter is the authoritative gate; do not make the invariant depend on a
		// caller in another crate stripping `'P'` from `obj_tp`.
		if viewer.is_some() {
			query.push("d.obj_tp='P' OR ");
		}
		// Visibility and the channel gate are tested together, on the content's representative
		// entry: a private placement is never found through a public sibling.
		query.push("(d.obj_tp IN ('F','D') AND (EXISTS (");
		push_gated_entries(query, "1", tn_id, opts);
		query.push(")");
		push_file_grants(query, tn_id, opts);
		query.push("))");

		// The status test mirrors `push_action_filters`' default: only `VISIBLE_ACTION_STATUSES`
		// ('D' deleted, 'V' inbound-verifying, 'F' failed and any unknown status stay out).
		// Without it a retracted or key-superseded action stays a search hit while
		// `GET /api/actions` already hides it — the raw-SQL dedup paths in `action.rs` set the
		// status without notifying the index, so nothing else would correct it before the
		// weekly full reindex. Drafts and scheduled rows are the issuer's alone, as in
		// `push_action_filters`.
		query.push(
			" OR (d.obj_tp='A' AND EXISTS (SELECT 1 FROM actions a \
			 WHERE a.tn_id=d.tn_id AND a.action_id=d.obj_id \
			 AND coalesce(a.status, 'A') IN ",
		);
		push_visible_statuses(query);
		query.push(" AND ");
		crate::action::push_draft_guard(query, "a", viewer);
		if !opts.actions_unguarded {
			query.push(" AND ");
			crate::action::push_action_visibility_predicate(
				query,
				"a",
				viewer.map(|v| (v, opts.viewer_relation)),
			);
		}
		query.push("))");

		query.push(")");
	} else {
		// Unfiltered caller: no visibility predicate, but status and draft rules still hold.
		query.push(
			" AND (d.obj_tp<>'A' OR EXISTS (SELECT 1 FROM actions a \
			 WHERE a.tn_id=d.tn_id AND a.action_id=d.obj_id \
			 AND coalesce(a.status, 'A') IN ",
		);
		push_visible_statuses(query);
		query.push(" AND ");
		crate::action::push_draft_guard(query, "a", viewer);
		query.push("))");
	}

	// Channel gate. File rows are gated on their live entries' rooms — already done above,
	// together with visibility, when `visible_levels` is set; actions are gated on the live
	// `actions` row, as their visibility is above. The share grant is exempt: the room never
	// gates a deliberate handoff.
	if let Some(enterable) = &opts.enterable_channels {
		query.push(" AND (d.obj_tp='P' OR (d.obj_tp IN ('F','D') AND (");
		if opts.visible_levels.is_some() {
			query.push("1=1");
		} else {
			query.push("EXISTS (");
			push_gated_entries(query, "1", tn_id, opts);
			query.push(")");
			push_file_grants(query, tn_id, opts);
		}
		query.push(
			")) OR (d.obj_tp='A' AND EXISTS (SELECT 1 FROM actions a \
			 WHERE a.tn_id=d.tn_id AND a.action_id=d.obj_id AND ",
		);
		push_channel_in(query, "a.channel", enterable);
		query.push(")))");
	}

	Ok(())
}

/// ` OR <shared>`: rows `opts.share_subject` holds a share on (directly or via an ancestor
/// folder) — the file's own `'F'` row and its `'D'` parts. Nothing without a subject.
///
/// Shares name entries; index rows are keyed by content `file_id` (folders: `entry_id`), so the
/// shared entries are mapped to the content they place.
fn push_share_arm(query: &mut QueryBuilder<Sqlite>, tn_id: TnId, opts: &SearchOptions) {
	let Some(subject) = opts.share_subject.as_deref() else { return };
	query
		.push(
			" OR ((CASE d.obj_tp WHEN 'D' THEN d.root_id ELSE d.obj_id END) IN \
			 (SELECT COALESCE(sf.file_id, se.entry_id) FROM entries se \
			 LEFT JOIN files sf ON sf.f_id=se.f_id WHERE se.tn_id=",
		)
		.push_bind(tn_id.0)
		.push(" AND se.entry_id IN ");
	crate::file::push_shared_file_ids(query, tn_id, subject);
	// The content's body rows, but of its entry rows only the shared placement's own: a
	// sibling's name and tags never ride on a share of another entry.
	query.push(format!(") AND (d.part_kind IS NOT '{ENTRY_PART_KIND}' OR d.part_id IN "));
	crate::file::push_shared_file_ids(query, tn_id, subject);
	query.push("))");
}

/// `SELECT <cols> FROM entries e WHERE …`: the first (lowest `e_id`) live, non-managed entry
/// ([`crate::file::LIVE_ENTRY`], [`crate::file::NOT_MANAGED`] — managed entries are never
/// searchable) that row `d` stands for and the caller's context admits.
///
/// An entry part (`part_kind = ENTRY_PART_KIND`) stands for its own entry alone (`part_id`), so
/// its title and tags are only ever that entry's. Every other `'F'` row and the deep `'D'` rows
/// carry the content's body and stand for the entries that hold it here: content rows match by
/// `files.file_id`, folder rows by `entry_id`. A reference holds no bytes here, so it never
/// admits a body row — only its own entry part.
///
/// Admitted: its `visible_levels` (or the role grant on a local entry) together with the
/// channel gate, or a share the caller holds on that entry, or the delegated scope's entry.
/// Every test runs on the one entry, so a hit's name always comes from an admitted placement,
/// never from a sibling.
///
/// A file inside a trashed *folder* (its own parent is not the trash) still passes;
/// `file_access` walks ancestors, this gate does not. Walk the parent chain if that leaks.
fn push_gated_entries(
	query: &mut QueryBuilder<Sqlite>,
	cols: &str,
	tn_id: TnId,
	opts: &SearchOptions,
) {
	query.push(format!(
		"SELECT {cols} FROM entries e WHERE e.tn_id=d.tn_id AND {LIVE_ENTRY} AND {NOT_MANAGED} \
		 AND (CASE WHEN d.part_kind IS '{ENTRY_PART_KIND}' THEN e.entry_id=d.part_id \
		 ELSE (e.f_id=(SELECT f.f_id FROM files f WHERE f.tn_id=d.tn_id AND f.file_id=d.obj_id) \
		 OR (e.f_id IS NULL AND e.ref_file_id IS NULL AND e.entry_id=d.obj_id)) END) AND "
	));
	let gate = |query: &mut QueryBuilder<Sqlite>| {
		crate::file::push_entry_gate(
			query,
			tn_id,
			opts.visible_levels.as_deref(),
			opts.role_grant,
			opts.enterable_channels.as_deref(),
			opts.share_subject.as_deref(),
		);
	};
	match &opts.scope {
		None => {
			gate(query);
			query.push(")");
		}
		// `(root-covered OR (gate AND in a listed drive))`: a root is the grant itself, a drive
		// only narrows the ordinary gate. A root names entries: never a sibling placement.
		Some(scope) => {
			query.push("(");
			push_root_covered(query, tn_id, scope);
			if scope.all_drives || !scope.drives.is_empty() {
				query.push(" OR (");
				// `push_entry_gate` leaves its outer paren open; `) AND` closes it.
				gate(query);
				query.push(") AND ");
				push_scope_drives(query, scope);
				query.push(")");
			}
			query.push(")");
		}
	}
	query.push(" ORDER BY e.e_id LIMIT 1");
}

/// `(…)`: entry `e` is covered by a file root of `scope`, as `file_access::scope_match` ranks
/// it — the root itself or an entry below a folder root. `1=0` without roots. Roots are live
/// (the handler binds them through `live_root`). Search ignores `'F'` links (narrower, so safe).
fn push_root_covered(query: &mut QueryBuilder<Sqlite>, tn_id: TnId, scope: &SearchScope) {
	if scope.roots.is_empty() {
		query.push("1=0");
		return;
	}
	let push_ids = |query: &mut QueryBuilder<Sqlite>, folders_only: bool| {
		query.push("(");
		let mut sep = query.separated(", ");
		for root in scope.roots.iter().filter(|r| r.folder || !folders_only) {
			sep.push_bind(root.entry_id.to_string());
		}
		sep.push_unseparated(")");
	};
	query.push("(e.entry_id IN ");
	push_ids(query, false);
	if scope.roots.iter().any(|r| r.folder) {
		// Every entry below a folder root, at most `MAX_PARENT_DEPTH` hops — the walk
		// `nearest_folder_root` makes upward.
		query
			.push(
				" OR e.entry_id IN (WITH RECURSIVE sdsc(id, depth) AS (SELECT c.entry_id, 1 \
				 FROM entries c WHERE c.tn_id=",
			)
			.push_bind(tn_id.0)
			.push(" AND c.parent_id IN ");
		push_ids(query, true);
		query
			.push(" UNION SELECT c.entry_id, sdsc.depth + 1 FROM sdsc JOIN entries c ON c.tn_id=")
			.push_bind(tn_id.0)
			.push(" AND c.parent_id=sdsc.id WHERE sdsc.depth < ")
			.push_bind(i64::try_from(MAX_PARENT_DEPTH).unwrap_or(i64::MAX))
			.push(") SELECT id FROM sdsc)");
	}
	// Cross-document `'F'` link targets are deliberately not covered: `scope_resolve` admits
	// them, but a scoped listing never shows them (outside the scope's tree): search stays no wider.
	query.push(")");
}

/// `(…)`: entry `e` is in a drive `scope` lists.
fn push_scope_drives(query: &mut QueryBuilder<Sqlite>, scope: &SearchScope) {
	if scope.all_drives {
		query.push("1=1");
		return;
	}
	query.push("(");
	let mut sep = query.separated(" OR ");
	for drive in &scope.drives {
		match drive {
			None => {
				sep.push("e.channel IS NULL");
			}
			Some(channel) => {
				sep.push("e.channel=").push_bind_unseparated(channel.to_string());
			}
		}
	}
	sep.push_unseparated(")");
}

/// ` OR …`: the deep `'D'` parts of every document a live, root-covered entry places are
/// visible whatever their own placements say, because the grant *is* the permission to read
/// them. Child `'F'` rows of the tree never get here: tree children are excluded outright.
fn push_scope_doc_parts(query: &mut QueryBuilder<Sqlite>, tn_id: TnId, scope: &SearchScope) {
	if scope.roots.is_empty() {
		return;
	}
	query
		.push(
			" OR (d.obj_tp='D' AND d.root_id IN (SELECT COALESCE(f.file_id, e.entry_id) \
			 FROM entries e LEFT JOIN files f ON f.f_id=e.f_id WHERE e.tn_id=",
		)
		.push_bind(tn_id.0)
		.push(format!(" AND {LIVE_ENTRY} AND "));
	push_root_covered(query, tn_id, scope);
	query.push("))");
}

/// ` OR …` arms that admit a file row past the entry gate: a delegated token's document parts
/// ([`push_scope_doc_parts`]; its entries already pass [`push_gated_entries`]), then the share
/// arm.
fn push_file_grants(query: &mut QueryBuilder<Sqlite>, tn_id: TnId, opts: &SearchOptions) {
	if let Some(scope) = &opts.scope {
		push_scope_doc_parts(query, tn_id, scope);
	}
	push_share_arm(query, tn_id, opts);
}

/// Which FTS table a tenant's rows are in. A selected name rather than two copies
/// of the query builder: both tables declare the same three columns in the same
/// order with the same tokenizer, so every clause is valid against either.
fn fts_table(opts: &SearchOptions) -> &'static str {
	if opts.fts_cl { "search_fts_cl" } else { "search_fts" }
}

fn first_char(s: &str) -> Option<char> {
	s.chars().next()
}

/// Snippet delimiters, as asked of FTS5 and as they come back out of it.
///
/// Control characters rather than `<mark>`: the excerpt is cut out of document
/// content, so any delimiter prose can also contain is unfixably ambiguous.
/// [`strip_marks`] removes U+0002/U+0003 from every body on its way into the
/// index, making the pairing here exact rather than merely unlikely.
const MARK_OPEN: char = '\u{2}';
const MARK_CLOSE: char = '\u{3}';

/// Split a raw FTS5 snippet into plain text and the ranges to emphasise.
///
/// Offsets are **UTF-16 code units** because the client slices with
/// `String.prototype.slice` — see [`SearchMatch`]. An emoji therefore counts as
/// 2, not the 1 char or 4 bytes Rust would give.
fn split_snippet(raw: &str) -> (String, Vec<SearchMatch>) {
	let mut text = String::with_capacity(raw.len());
	let mut matches = Vec::new();
	let mut at: u32 = 0;
	let mut open: Option<u32> = None;

	for ch in raw.chars() {
		match ch {
			// FTS5 emits the delimiters in pairs, so a second open cannot
			// happen; were it to, keeping the earlier start would widen the
			// highlight over unmatched text. Prefer the narrower one.
			MARK_OPEN => open = Some(at),
			MARK_CLOSE => {
				if let Some(start) = open.take()
					&& start < at
				{
					matches.push(SearchMatch { start, end: at });
				}
			}
			_ => {
				text.push(ch);
				// `snippet()` is capped at 24 tokens, so this cannot realistically
				// approach u32::MAX; saturating beats wrapping into a bogus range.
				at = at.saturating_add(if ch.len_utf16() == 2 { 2 } else { 1 });
			}
		}
	}

	// An unclosed open is dropped with the loop — `open` is never read again.
	(text, matches)
}

/// Remove the snippet sentinels from text on its way into the index.
///
/// Without this, a document body containing U+0002 would come back out of
/// `snippet()` and be read as a highlight, emphasising a range the query never
/// matched.
fn strip_marks(text: Option<&str>) -> Option<std::borrow::Cow<'_, str>> {
	text.map(|t| {
		if t.contains(MARK_OPEN) || t.contains(MARK_CLOSE) {
			std::borrow::Cow::Owned(t.replace([MARK_OPEN, MARK_CLOSE], ""))
		} else {
			std::borrow::Cow::Borrowed(t)
		}
	})
}

#[cfg(test)]
mod tests {
	#![allow(clippy::expect_used, clippy::panic)]

	use super::{MARK_CLOSE, MARK_OPEN, split_snippet, strip_marks};

	/// An emoji is two UTF-16 code units, one `char` and four bytes, so each
	/// candidate unit gives a different answer here — only the client's is right.
	#[test]
	fn split_snippet_counts_utf16_units() {
		let raw = format!("😀 {MARK_OPEN}hit{MARK_CLOSE}");
		let (text, matches) = split_snippet(&raw);
		assert_eq!(text, "😀 hit");
		let m = matches.first().expect("a range");
		assert_eq!(m.start, 3, "emoji is 2 UTF-16 units, not 1 char and not 4 bytes");
		assert_eq!(m.end, 6);
	}

	#[test]
	fn split_snippet_keeps_a_literal_mark_tag() {
		let raw = format!("a <mark> and {MARK_OPEN}needle{MARK_CLOSE}");
		let (text, matches) = split_snippet(&raw);
		assert_eq!(text, "a <mark> and needle");
		assert_eq!(matches.len(), 1);
		let m = matches[0];
		assert_eq!(&text[m.start as usize..m.end as usize], "needle");
	}

	#[test]
	fn split_snippet_reports_every_range_in_order() {
		let raw = format!("{MARK_OPEN}one{MARK_CLOSE} two {MARK_OPEN}three{MARK_CLOSE}");
		let (text, matches) = split_snippet(&raw);
		assert_eq!(text, "one two three");
		assert_eq!(matches.len(), 2);
		assert!(matches[0].end <= matches[1].start, "ranges must be ascending and disjoint");
		assert_eq!(&text[..matches[0].end as usize], "one");
		assert_eq!(&text[matches[1].start as usize..matches[1].end as usize], "three");
	}

	/// A stray delimiter cannot produce a range: an unclosed open is dropped with
	/// the loop and a close with nothing open has no start to pair with.
	#[test]
	fn split_snippet_drops_unpaired_delimiters() {
		let (text, matches) = split_snippet(&format!("{MARK_OPEN}dangling"));
		assert_eq!(text, "dangling");
		assert!(matches.is_empty());

		let (text, matches) = split_snippet(&format!("stray{MARK_CLOSE}"));
		assert_eq!(text, "stray");
		assert!(matches.is_empty());
	}

	#[test]
	fn strip_marks_borrows_clean_text_and_removes_sentinels() {
		assert!(strip_marks(None).is_none());
		assert_eq!(strip_marks(Some("clean")).as_deref(), Some("clean"));
		let dirty = format!("a{MARK_OPEN}b{MARK_CLOSE}c");
		assert_eq!(strip_marks(Some(&dirty)).as_deref(), Some("abc"));
	}
}

// vim: ts=4
