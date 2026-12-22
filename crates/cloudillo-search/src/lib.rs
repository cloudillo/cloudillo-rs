// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Full-text search for Cloudillo.
//!
//! # Where the index lives, and why
//!
//! Everything searchable — files, deep document parts, actions, profiles —
//! lands in one `search_docs` table in the meta SQLite database, mirrored into
//! an FTS5 virtual table. One table means one query surface and one ABAC
//! predicate shape; FTS5 supplies `bm25()` ranking and `snippet()` for free;
//! and RTDB, CRDT and blob content can all funnel through the same
//! `serde_json::Value` → text extractor.
//!
//! # Rule-driven indexing
//!
//! No indexing-specific Rust is needed to index new content. What text an object
//! carries is *declared* next to the thing it describes, in one extraction
//! language ([`rules`], [`extract`]) shared by both sources of rules:
//!
//! - **Documents** — an app registers a *document-format manifest* ([`format`])
//!   naming which RTDB/CRDT collections and fields carry text and what the
//!   deep-link key is. [`indexer`] applies it to an exported document, so a hit
//!   points at a subpage rather than at the whole file.
//! - **Actions** — an action type's DSL definition carries a `search` block.
//!   [`objects`] applies it. A type without one is not indexed; that absence is
//!   the whole allowlist.
//!
//! Files and profiles keep a fixed mapping in [`objects`] rather than a
//! manifest: their schema is server-owned and not app-extensible, so there is
//! nothing for an app to declare.
//!
//! # Who writes which rows
//!
//! Every row is written from Rust, on the scheduler, after a debounce:
//! [`objects`] owns the whole-object `'F'`/`'P'`/`'A'` rows and [`indexer`] the
//! deep `'D'` parts. Neither decides who may see a hit: the meta adapter derives
//! every row's ACL columns from its source table in SQL, in the same transaction
//! as the write, overwriting whatever this crate passed in. The ACL values this
//! crate supplies are advisory — SQL is the authority, so a visibility flip
//! landing mid-debounce cannot be undone by the stale value that run carries.
//!
//! # Module map
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`rules`] | Manifest JSON → validated `IndexRules` / `ActionSearchRules` |
//! | [`extract`] | `serde_json::Value` → plain text |
//! | [`prune`] | Deleting manifest-named nodes from a document before extraction |
//! | [`objects`] | File / profile / action → its one index row; the debounced per-object task |
//! | [`indexer`] | Stored document → deep index rows and `files.doc_schema`; the debounced per-document task |
//! | [`reindex`] | Bulk sweeps: startup backfill, weekly cron, rules-changed |
//! | [`format`] | `/api/doc-formats` handlers and the public `/api/doc-schemas` |
//! | [`admin`] | `POST /api/search/reindex` |
//! | [`handler`] | `GET /api/search` |

pub mod admin;
pub mod extract;
pub mod format;
pub mod handler;
pub mod indexer;
pub mod objects;
mod prelude;
pub mod prune;
pub mod reindex;
pub mod rules;
pub mod settings;

pub use settings::register_settings;

use cloudillo_core::app::App;
use cloudillo_types::{error::ClResult, types::TnId};

/// Revision of this build's extraction semantics.
///
/// Bump it by hand whenever what the extractor produces changes — a new extract
/// mode applied to an existing manifest, a changed file/profile mapping, a new
/// `search` block on an action type. A tenant whose stored revision differs gets
/// one full sweep on the next startup and then stops re-extracting; see
/// [`reindex`].
///
/// The same sweep fills `files.doc_schema` ([`indexer::index_document`]), so a change
/// in how that is read needs a bump too, and a migration that clears `files.doc_schema`:
/// a sweep skips an unsearchable document already at its format's current schema.
pub const INDEX_REV: u32 = 7;

/// Serialises document materialisation across the whole process.
///
/// Materialising a document is memory-unbounded: `export_all` hands back the
/// whole document set owned, before any of `indexer::build_parts`' budgets
/// apply. One at a time is affordable; several at once puts the node out of
/// memory. The [`reindex`] sweep is already sequential — this bounds the
/// scheduler-run `IndexDocumentTask`s, which run concurrently.
///
/// Held across the export → prune → `build_parts` span only, never across the
/// `replace_search_object` that follows. The only database writes made under it are
/// updates of `files.doc_schema`, so that overlapping runs of one document cannot store
/// an older schema over a newer one: one row by an index run, two by a conversion or a
/// restore (`set_exchanged_schemas` in `crates/cloudillo/src/convert.rs`).
pub static MATERIALIZE_PERMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Whether this tenant keeps the extracted plain text alongside its index.
///
/// `true` (the default) routes its rows to the external-content `search_fts`,
/// where `snippet()` works; `false` routes them to the contentless
/// `search_fts_cl`, which indexes the same text but stores none of it.
///
/// Read on every index run and every query — cheap, since the settings service
/// caches. A read failure falls back to the default: a tenant whose setting
/// cannot be read is better indexed the ordinary way than not at all.
///
/// A flip migrates nothing by itself. Objects move as they are re-indexed, and
/// the whole tenant on the next `reindex`, which [`reindex::index_stamp`] makes
/// stale as soon as this value changes.
pub async fn store_text(app: &App, tn_id: TnId) -> bool {
	app.settings.get_bool(tn_id, "search.store_text").await.unwrap_or(true)
}

/// Default for `search.index_document_chars`, and the fallback when the stored value
/// cannot be read. The same budget every other body in the index gets — see
/// [`crate::objects::MAX_BODY_CHARS`], which this tracks deliberately.
#[allow(clippy::cast_possible_wrap, reason = "a compile-time constant well under i64::MAX")]
pub const DEFAULT_DOCUMENT_CHARS: i64 = crate::objects::MAX_BODY_CHARS as i64;
/// Lower bound of `search.index_document_chars`, shared between the clamp in
/// [`index_document_chars`] and the setting's validator so the two cannot drift.
///
/// Zero is the off switch: `objects::pdf_body` extracts nothing and writes no stamp,
/// which is also what makes the next sweep drop the bodies already stored — an
/// operator with no `pdftotext`, or who simply does not want document text in the
/// index, has a lever that is not "uninstall poppler".
pub const MIN_DOCUMENT_CHARS: i64 = 0;
/// Upper bound of `search.index_document_chars`.
///
/// A document body is the one deliberate exception to [`crate::objects::MAX_BODY_CHARS`],
/// because a PDF really is a whole document rather than one page fragment — but the
/// exception is bounded: 200_000 chars is ~400 pages of prose, stored twice (the
/// `search_docs.body` extract plus the FTS5 entry), and there is no per-tenant total the
/// way [`crate::objects::MAX_SITE_BODY_CHARS`] bounds one container. Raising the setting
/// towards this ceiling is admin-only for that reason — the disk and the re-extraction CPU
/// are the node's, not the tenant's. See [`MIN_DOCUMENT_CHARS`].
pub const MAX_DOCUMENT_CHARS: i64 = 200_000;

/// Characters of extracted text indexed per document attachment.
///
/// Shared by every document extractor, not just PDF. Read on every index run, like
/// [`store_text`], and falls back to [`DEFAULT_DOCUMENT_CHARS`] when it cannot be
/// read. The clamp is belt and braces against a stored value that predates the
/// validator.
pub async fn index_document_chars(app: &App, tn_id: TnId) -> usize {
	let chars = app
		.settings
		.get_int(tn_id, "search.index_document_chars")
		.await
		.unwrap_or(DEFAULT_DOCUMENT_CHARS)
		.clamp(MIN_DOCUMENT_CHARS, MAX_DOCUMENT_CHARS);
	// The clamp leaves a positive value no larger than `MAX_DOCUMENT_CHARS`, so this
	// is infallible; `try_from` is only the cast-lint-clean spelling of `as usize`.
	usize::try_from(chars).unwrap_or(usize::MAX)
}

/// Register the search subsystem's scheduler tasks.
///
/// Must run during app initialization, before the scheduler loads persisted
/// tasks — an unregistered task kind cannot be rebuilt from its stored row.
pub fn init(app: &App) -> ClResult<()> {
	// Probed here rather than on the first PDF: `available()` shells out once per process
	// and caches, and `init` is the one place where a blocking spawn costs nothing. Logged
	// because "documents are indexed by name only" is otherwise an invisible node state.
	if cloudillo_extract::pdf::available() {
		tracing::debug!("search: pdftotext is available; document text will be indexed");
	} else {
		tracing::info!(
			"search: pdftotext is not installed; PDFs will be indexed by name and tags only"
		);
	}
	app.scheduler.register::<indexer::IndexDocumentTask>()?;
	app.scheduler.register::<objects::IndexObjectTask>()?;
	app.scheduler.register::<reindex::ReindexTask>()?;
	Ok(())
}

/// Schedule the recurring index maintenance.
///
/// Separate from [`init`] because it writes to the task store, so it belongs
/// with the other `schedule_recurring` calls rather than with registration.
///
/// Two sweeps, not one with `run_on_startup`, because they answer different
/// questions and a single task cannot tell which of its triggers fired. The
/// weekly one always rebuilds — it is the safety net for a write path that
/// forgot to ask for an index update. The startup one rebuilds only a tenant
/// whose stored [`INDEX_REV`] is behind this build, so an ordinary restart costs
/// one reaping DELETE per tenant instead of re-extracting everything.
pub async fn schedule_recurring(app: &App) -> ClResult<()> {
	// Two tries, not the default ten: the retry unit is a re-sweep of every file,
	// profile and action of *every tenant on the node*, and only an aborted sweep
	// gets this far (a per-object failure still completes the run). A retry storm
	// costs more than a skipped run, and the next weekly sweep is the safety net.
	let retry = || cloudillo_core::scheduler::RetryPolicy::new((60, 3600), 2);

	app.scheduler
		.task(std::sync::Arc::new(reindex::ReindexTask { scope: reindex::ReindexScope::All }))
		.key("search.reindex:all")
		// Sunday 03:30, when a full-index rebuild is least likely to compete
		// with interactive traffic.
		.weekly_at(0, 3, 30)
		.with_retry(retry())
		.schedule()
		.await?;

	// Delayed rather than immediate: startup is already the busiest moment a
	// node has, and nothing is lost by letting it settle first.
	app.scheduler
		.task(std::sync::Arc::new(reindex::ReindexTask { scope: reindex::ReindexScope::Startup }))
		.key("search.reindex:startup")
		.with_retry(retry())
		.after(30)
		.await?;
	Ok(())
}

// vim: ts=4
