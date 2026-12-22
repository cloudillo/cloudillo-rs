// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Conversion of a CRDT document to a new layout by swap, and its reversal.
//!
//! The converted content takes the place of the original under the document's id. The original
//! moves to a new read-only sibling file, `<name>.original`, whose `kept_for` names the document
//! and whose `kept_epoch` is the epoch of the converted content. A restore exchanges the two again
//! and clears `kept_epoch`: the sibling is then a discarded copy, `<name>.converted`, still
//! read-only.
//!
//! The original is created with Direct visibility and without the document's own shares; access
//! inherited from its folder or embedding document still applies.
//!
//! The document and all files whose `kept_for` names it are one group and share the files embedded
//! in the document (those with its content id as `root_id`). A kept file shows them read-only, and
//! they are deleted with the last file of the group. Files the document only links are not
//! embedded: the original gets a copy of those links once, at the conversion, as far as the
//! converter may grant them.
//!
//! Only those [`file_access::require_can_convert`] names may convert or restore.

use axum::{
	Extension, Json,
	body::Body,
	extract::{ConnectInfo, Path, State},
	http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use std::net::SocketAddr;
use tokio::sync::SemaphorePermit;

use crate::crdt::{self, HttpSlot};
use crate::file::{
	management::{self, PRE_UPGRADE_TAG},
	notify_files_changed,
	perm::ResolvedEntry,
	share::create_entry_audited,
};
use crate::prelude::*;
use crate::websocket::{AccessQuery, WsKind, load_update_body, read_update_body, ws_file_access};
use cloudillo_core::extract::{Auth, IdTag};
use cloudillo_core::share_access::{ShareStanding, share_standing_for_actor};
use cloudillo_core::{OptionalAuth, file_access, search_index_document, search_index_file};
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::crdt_adapter::CrdtUpdate;
use cloudillo_types::extract::{JsonBody, Query};
use cloudillo_types::meta_adapter::{CreateFile, CreateShareEntry, FileStatus, FileView};
use cloudillo_types::types::{AccessLevel, ApiResponse};
use cloudillo_types::utils::{normalize_id_tag, random_id};

/// How many converts one person may run at a time. "Upgrade all" in the client runs two.
const CONVERTS_PER_USER: usize = 4;

/// `POST /api/files/{id}/convert?mode=write&convert=<nonce>`: replace the document with its
/// converted form, the body (a raw Yjs v1 update of the whole document). The caller's socket
/// must hold the conversion lock with the same nonce. Answers with the kept original.
///
/// The request belongs to the lock held when it arrives. A client that lost that lock, even if
/// it took it again with the same nonce, gets 409 and must convert again from the current
/// content: others may have edited it meanwhile.
///
/// Errors: 400 for an invalid update or nonce, 401, 403, 404 (also for a document in the trash),
/// 409 if the lock is not held or the upload outlasts it (`E-CRDT-NOTLOCKED`), the document is
/// already converted (`E-CRDT-CONVERTED`) or it was moved meanwhile (`E-CORE-CONFLICT`),
/// 411 / 413 as `crdt-update`, 429 while another convert of this document or
/// [`CONVERTS_PER_USER`] others by the same person run, 503 if nothing was exchanged, 500 if the
/// outcome is unknown.
#[allow(clippy::result_large_err)] // axum early-return `Response`, error path only
#[expect(clippy::too_many_arguments, reason = "axum extractors")]
pub async fn post_convert(
	Path(id): Path<String>,
	Query(query): Query<AccessQuery>,
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(auth): OptionalAuth,
	ConnectInfo(addr): ConnectInfo<SocketAddr>,
	headers: HeaderMap,
	body: Body,
) -> axum::response::Result<Json<ApiResponse<FileView>>> {
	let auth = auth.filter(AuthCtx::names_holder).ok_or(Error::Unauthorized)?;
	let by = Converter { tn_id, tenant_id_tag, auth, id, query, addr };
	let (_, doc_id) = convertible(&app, &by).await?;
	let nonce = by
		.query
		.convert
		.clone()
		.filter(|nonce| crdt::valid_nonce(nonce))
		.ok_or_else(|| Error::ValidationError("missing or invalid convert nonce".into()))?;
	// Before the slot and the body, so only a lock holder can take one.
	let lock = crdt::holds_lock(tn_id, &doc_id, &nonce).await.ok_or(Error::DocNotLocked)?;
	// Per document, not per user: "Upgrade all" converts several at once.
	let slot = crdt::http_update_slot(tn_id, HttpSlot::Convert(doc_id.clone()))
		.ok_or(StatusCode::TOO_MANY_REQUESTS)?;
	let tag = normalize_id_tag(&by.auth.id_tag).into_owned();
	let user_slot = (0..CONVERTS_PER_USER)
		.find_map(|n| crdt::http_update_slot(tn_id, HttpSlot::ConvertBy(tag.clone(), n)))
		.ok_or(StatusCode::TOO_MANY_REQUESTS)?;
	// The lock was taken before this request, so by then it has expired.
	let body = tokio::time::timeout(crdt::CONVERT_MAX, read_update_body(&app, &headers, body))
		.await
		.map_err(|_| Error::DocNotLocked)??;
	let (data, permit) = load_update_body(body).await?;
	// The upload may have taken long: go by what holds now.
	let (doc, doc_id) = convertible(&app, &by).await?;

	let stored = app.crdt_adapter.get_updates(tn_id, &doc_id).await?;
	let (update, checked_id) = (data.clone(), doc_id.clone());
	let (schema, epoch) = app
		.worker
		.try_run_immed(move || crdt::check_converted(&stored, &update, &checked_id))
		.await?;

	// Its own task: a client disconnect must not stop it half way.
	let kept = tokio::spawn(async move {
		let _held = (slot, user_slot);
		let converted = Converted { data: data.into(), schema, epoch, permit };
		convert(&app, &by, &doc, &doc_id, lock, converted).await
	})
	.await
	.map_err(|e| Error::Internal(format!("convert task failed: {e}")))??;
	Ok(Json(ApiResponse::new(kept)))
}

/// Who asks for a convert, and of which document: `id` and `query` as they came.
struct Converter {
	tn_id: TnId,
	tenant_id_tag: Box<str>,
	auth: AuthCtx,
	id: String,
	query: AccessQuery,
	addr: SocketAddr,
}

/// The CRDT document `by.id` names and its content id, if `by.auth` may convert it now:
/// `ws_file_access`, then [`check_convertible`].
async fn convertible(app: &App, by: &Converter) -> ClResult<(FileView, String)> {
	let Converter { tn_id, tenant_id_tag, auth, id, query, .. } = by;
	let (level, doc_id, doc) =
		ws_file_access(app, *tn_id, tenant_id_tag, Some(auth), id, query, WsKind::Crdt).await?;
	check_convertible(app, *tn_id, tenant_id_tag, auth, level, &doc).await?;
	Ok((doc, doc_id))
}

/// Whether `auth`, whose [`ws_file_access`] to `doc` is `level`, may convert it: write access,
/// which limits a scoped token to its file and leaves out kept originals, and
/// [`file_access::require_can_convert`]. A document in the trash is `NotFound` even for its owner.
pub(crate) async fn check_convertible(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &AuthCtx,
	level: AccessLevel,
	doc: &FileView,
) -> ClResult<()> {
	if !level.can_write() {
		return Err(Error::PermissionDenied);
	}
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	file_access::require_can_convert(app, tn_id, doc, &ctx).await?;
	if file_access::in_trash(app, tn_id, doc).await? {
		return Err(Error::NotFound);
	}
	if doc.file_tp.as_deref() != Some("CRDT") {
		return Err(Error::ValidationError("not a CRDT document".into()));
	}
	Ok(())
}

/// A checked converted document.
struct Converted {
	data: Vec<u8>,
	schema: i64,
	epoch: String,
	/// Held for a large update until the exchange is over.
	permit: Option<SemaphorePermit<'static>>,
}

/// Store `converted` as a new sibling of `doc`, then exchange the two contents. The sibling's row
/// exists before its content, so a crash leaves no content without a row, and it can be restored
/// before the exchange, so the original is reachable at every moment.
async fn convert(
	app: &App,
	by: &Converter,
	doc: &FileView,
	doc_id: &str,
	lock: u64,
	converted: Converted,
) -> ClResult<FileView> {
	let (tn_id, id_tag) = (by.tn_id, &*by.auth.id_tag);
	let Converted { data, schema, epoch, permit } = converted;
	let kept_id = random_id()?;
	let created = app
		.meta_adapter
		.create_file(
			tn_id,
			CreateFile {
				orig_variant_id: Some(kept_id.as_str().into()),
				file_id: Some(kept_id.as_str().into()),
				parent_id: doc.parent_id.clone(),
				root_id: doc.root_id.clone(),
				owner_tag: doc.owner_tag.clone(),
				preset: doc.preset.clone(),
				content_type: doc.content_type.clone().unwrap_or_else(|| "application/json".into()),
				file_name: format!("{}.original", doc.file_name).into(),
				file_tp: doc.file_tp.clone(),
				tags: Some(vec![PRE_UPGRADE_TAG.into()]),
				x: doc.x.clone(),
				// Direct, whatever the document is, and without its own shares: see the module docs.
				visibility: None,
				channel: doc.channel.clone(),
				hidden: doc.hidden,
				status: Some(FileStatus::Active),
				kept_for: Some(doc_id.into()),
				..Default::default()
			},
		)
		.await?;
	let kept_entry = created.entry_id;
	let filled = async {
		let update = CrdtUpdate::with_client(data, "system");
		app.crdt_adapter.store_update(tn_id, &kept_id, update).await?;
		// Not before the content is stored: a restore would exchange an empty document in.
		app.meta_adapter
			.update_file_kept_epoch(tn_id, &kept_entry, Some(&epoch))
			.await?;
		copy_links(app, by, &doc.entry_id, &kept_entry).await
	};
	// No exchange was started, so the sibling holds only the copy.
	if let Err(e) = filled.await {
		discard_sibling(app, tn_id, &kept_id).await;
		return Err(e);
	}
	// Set again after the exchange; this one covers a crash or an unknown outcome.
	set_schema(app, tn_id, &kept_entry, doc.doc_schema).await;

	// Reading and checking the contents may have taken long: go by what holds now.
	// A move or purge within the few milliseconds before the exchange still gets through.
	// Closing that needs both to take the document's lock.
	if let Err(e) = still_convertible(app, by, doc).await {
		discard_sibling(app, tn_id, &kept_id).await;
		return Err(e);
	}
	if let Err(e) = crdt::exchange_locked(app, tn_id, doc_id, &kept_id, &[lock], None).await {
		if !matches!(e, Error::Internal(_)) {
			discard_sibling(app, tn_id, &kept_id).await;
			return Err(e);
		}
		// It may have failed after the commit: what is stored decides.
		let doc_epoch = crdt::stored_epoch(app, tn_id, doc_id).await;
		let kept_epoch = crdt::stored_epoch(app, tn_id, &kept_id).await;
		match (doc_epoch, kept_epoch) {
			(Ok(Some(stored)), _) if stored == epoch => {
				warn!("Converting doc {} succeeded despite an error: {}", doc_id, e);
			}
			(Ok(_), Ok(Some(copy))) if copy == epoch => {
				discard_sibling(app, tn_id, &kept_id).await;
				return Err(not_exchanged());
			}
			(doc_epoch, kept_epoch) => {
				error!(
					"Converting doc {} to schema {}: outcome unknown ({}), kept file {} left alone; \
					 stored epochs: {:?}, {:?}",
					doc_id, schema, e, kept_id, doc_epoch, kept_epoch
				);
				return Err(Error::Internal("the outcome of the conversion is unknown".into()));
			}
		}
	}
	// Others wait for it, and the index permit below may take long.
	drop(permit);

	let schemas = [(&*doc.entry_id, Some(schema)), (&*kept_entry, doc.doc_schema)];
	set_exchanged_schemas(app, tn_id, schemas).await;
	for (entry_id, content_id) in [(&doc.entry_id, doc_id), (&kept_entry, kept_id.as_str())] {
		search_index_file(app, tn_id, entry_id);
		search_index_document(app, tn_id, content_id);
	}
	notify_files_changed(app, tn_id, &[&doc.entry_id, &kept_entry]).await;
	info!("User {} converted doc {} to schema {}, original: {}", id_tag, doc_id, schema, kept_id);
	management::read_updated(app, tn_id, &kept_entry, id_tag).await
}

/// [`convertible`] once more, and `Conflict` if the document is not where it was as `doc`: the
/// sibling was created there.
async fn still_convertible(app: &App, by: &Converter, doc: &FileView) -> ClResult<()> {
	let (now, _) = convertible(app, by).await?;
	let place = |f: &FileView| {
		(f.entry_id.clone(), f.parent_id.clone(), f.root_id.clone(), f.channel.clone())
	};
	if place(&now) == place(doc) {
		Ok(())
	} else {
		Err(Error::Conflict("the document was moved, retry".into()))
	}
}

/// Give `kept_entry` a read link to every file the document `doc_entry` links itself, with the
/// same expiry, leaving out expired links and files the converter could not share. A one-time
/// copy: later changes to the document's links do not reach it. Embedded files need no link.
async fn copy_links(app: &App, by: &Converter, doc_entry: &str, kept_entry: &str) -> ClResult<()> {
	let (tn_id, id_tag) = (by.tn_id, &*by.auth.id_tag);
	let links = app
		.meta_adapter
		.list_share_entries_by_subject(tn_id, Some('F'), doc_entry, None, None)
		.await?;
	for link in links {
		let file_id = &*link.resource_id;
		if link.resource_type != 'F' || file_id == kept_entry {
			continue;
		}
		match may_link(app, by, file_id).await {
			Ok(true) => {}
			Ok(false) | Err(Error::NotFound | Error::PermissionDenied | Error::Conflict(_)) => {
				info!("Converting {}: {} may not share linked file {}", doc_entry, id_tag, file_id);
				continue;
			}
			Err(e) => return Err(e),
		}
		let input = CreateShareEntry {
			subject_type: 'F',
			subject_id: kept_entry.to_owned(),
			permission: 'R',
			expires_at: link.expires_at.map(Into::into),
		};
		create_entry_audited(app, tn_id, file_id, id_tag, &by.addr, &input).await?;
	}
	Ok(())
}

/// Whether the converter could link `file_id` to another file, as `POST /api/files/{id}/shares`
/// decides it. By the holder, not the token: apps convert with a `file:X:W` token, and share
/// management refuses every scoped one.
async fn may_link(app: &App, by: &Converter, file_id: &str) -> ClResult<bool> {
	let Converter { tn_id, tenant_id_tag, auth, .. } = by;
	let authority =
		share_standing_for_actor(app, *tn_id, file_id, &auth.id_tag, tenant_id_tag).await?;
	if authority.standing < ShareStanding::Manager {
		return Ok(false);
	}
	let file = &authority.access.file_view;
	file_access::require_can_expose(app, *tn_id, file, auth, tenant_id_tag).await?;
	Ok(true)
}

/// The answer to a failed exchange that provably changed nothing.
fn not_exchanged() -> Error {
	Error::ServiceUnavailable("could not exchange the documents, retry".into())
}

/// Remove the sibling of a convert that did not happen. Call only when the original is proven
/// to be still under the document's own id.
async fn discard_sibling(app: &App, tn_id: TnId, kept_id: &str) {
	// The row first: with an epoch but no content it would be restored as an empty document.
	match management::purge_entry(app, tn_id, kept_id).await {
		Ok(_) | Err(Error::NotFound) => {
			logged("delete the converted copy", app.crdt_adapter.delete_doc(tn_id, kept_id).await);
		}
		Err(e) => warn!("Failed to delete the sibling {} of a failed convert: {}", kept_id, e),
	}
}

async fn set_schema(app: &App, tn_id: TnId, entry_id: &str, schema: Option<i64>) {
	let done = app.meta_adapter.update_file_doc_schema(tn_id, entry_id, schema).await;
	logged("update the document schema", done);
}

/// Set the schemas of two files whose contents a convert or a restore exchanged, `(entry id,
/// schema)`; `None` makes the next index run read it. Index runs read and store a schema under
/// the same permit: one that read the old content has stored before this, and any later one reads
/// the new content.
async fn set_exchanged_schemas(app: &App, tn_id: TnId, files: [(&str, Option<i64>); 2]) {
	let permit = cloudillo_search::MATERIALIZE_PERMIT.acquire().await;
	if let Err(e) = &permit {
		warn!("Document conversion: setting schemas without the index permit: {}", e);
	}
	for (entry_id, schema) in files {
		set_schema(app, tn_id, entry_id, schema).await;
	}
}

/// Metadata that follows a finished exchange must not fail the request.
fn logged<T>(what: &str, result: ClResult<T>) {
	if let Err(e) = result {
		warn!("Document conversion: failed to {}: {}", what, e);
	}
}

/// Body of [`post_restore_original`].
#[derive(Debug, Deserialize)]
pub struct RestoreOriginalRequest {
	/// Also close other people's connections.
	#[serde(default)]
	pub force: bool,
}

/// `POST /api/files/{id}/restore-original`: undo a conversion. `{id}` is the kept original; the
/// converted content goes to the trash as `<name>.converted`. Answers with the document.
///
/// Needs an unscoped caller with write access to both files who may convert them (see
/// [`file_access::require_can_convert`]). Errors: 400 if the file is no kept original (any more);
/// one that holds the converted copy, left by an interrupted convert or restore, also goes to the
/// trash then. 403, 404 if either file is in the trash or gone, 409 if either is in use
/// (`E-CRDT-INUSE`, retry with `force`) or being converted (`E-CRDT-CONVERTING`), 503 if nothing
/// was exchanged, 500 if the outcome is unknown.
pub async fn post_restore_original(
	State(app): State<App>,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Extension(ResolvedEntry(kept)): Extension<ResolvedEntry>,
	JsonBody(req): JsonBody<RestoreOriginalRequest>,
) -> ClResult<Json<ApiResponse<FileView>>> {
	if auth.scope.is_some() {
		return Err(Error::PermissionDenied);
	}
	// Before any lock, so a refused caller closes nobody's connection.
	let ids = restorable(&app, &auth, &tenant_id_tag, &kept).await?;

	// Its own task: a client disconnect must not stop it half way.
	let restored = tokio::spawn(async move {
		let Restorable { doc_id, kept_id, .. } = ids;
		restore(&app, &auth, &tenant_id_tag, &doc_id, &kept.entry_id, &kept_id, req.force).await
	})
	.await
	.map_err(|e| Error::Internal(format!("restore task failed: {e}")))??;
	Ok(Json(ApiResponse::new(restored)))
}

/// What [`restorable`] resolved: the document and the content ids of both files.
struct Restorable {
	doc: FileView,
	doc_id: Box<str>,
	kept_id: Box<str>,
}

/// The document `kept` is the original of, if `auth` may restore it now; see
/// [`post_restore_original`] for the errors. Nothing in the trash is restored.
async fn restorable(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	kept: &FileView,
) -> ClResult<Restorable> {
	let tn_id = auth.tn_id;
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	file_access::require_can_convert(app, tn_id, kept, &ctx).await?;
	// Before the trash: a discarded copy there is no original.
	let (Some(doc_id), Some(_), Some(kept_id)) =
		(kept.kept_for.clone(), &kept.kept_epoch, kept.file_id.clone())
	else {
		return Err(not_an_original());
	};
	if !matches!(kept.status, FileStatus::Active) || file_access::in_trash(app, tn_id, kept).await?
	{
		return Err(Error::NotFound);
	}
	let access = file_access::check_file_access(app, tn_id, &doc_id, &ctx, None).await?;
	let doc = access.file_view;
	if doc.upstream_tag.is_some() || file_access::in_trash(app, tn_id, &doc).await? {
		return Err(Error::NotFound);
	}
	if !access.access_level.can_write() {
		return Err(Error::PermissionDenied);
	}
	file_access::require_can_convert(app, tn_id, &doc, &ctx).await?;
	Ok(Restorable { doc, doc_id, kept_id })
}

fn not_an_original() -> Error {
	Error::ValidationError("not an original".into())
}

/// Exchange the contents of the document `doc_id` and its original (`kept_entry`, content
/// `kept_id`) back, then trash the latter.
async fn restore(
	app: &App,
	auth: &AuthCtx,
	tenant_id_tag: &str,
	doc_id: &str,
	kept_entry: &str,
	kept_id: &str,
	force: bool,
) -> ClResult<FileView> {
	let tn_id = auth.tn_id;
	let nonce = random_id()?;
	let holder_tag = auth.holder_tag().map(normalize_id_tag);
	let tag = holder_tag.as_deref();
	let doc_lock = crdt::lock_doc(app, tn_id, doc_id, &nonce, None, tag, force).await?;
	let kept_lock = crdt::lock_doc(app, tn_id, kept_id, &nonce, None, tag, force).await?;
	// A new epoch: caches from before the convert would match the original's own again. Made before
	// the checks below, so that nothing slow lies between them and the exchange.
	let epoch = random_id()?;
	let extra = kept_lock.with_epoch(app, &epoch).await?;

	// Read again under the locks: another restore may have finished since.
	let kept = app.meta_adapter.read_file(tn_id, kept_entry).await?.ok_or(Error::NotFound)?;
	if kept.kept_for.as_deref() != Some(doc_id) || kept.kept_epoch.is_none() {
		return Err(not_an_original());
	}
	// Only the content tells: the kept file holds the converted copy after a crash before the
	// convert's exchange, or after a restore whose cleanup did not run. A kept file takes no
	// writes, so nobody can influence its epoch.
	if kept.kept_epoch == kept_lock.epoch().await.map(Into::into) {
		// Finish that cleanup. A convert still running would hold the document's lock.
		let name = kept.file_name.strip_suffix(".original").unwrap_or(&kept.file_name);
		discard_copy(app, tn_id, &kept, format!("{name}.converted")).await;
		search_index_document(app, tn_id, doc_id);
		return Err(not_an_original());
	}
	let Some(old_epoch) = doc_lock.epoch().await else {
		return Err(Error::Internal(format!("converted doc {doc_id} has no epoch")));
	};
	// Waiting for the locks may have taken long: go by what holds now.
	// A purge within the few milliseconds before the exchange still gets through, and the
	// original lands under the id of a purged document. Closing that needs purge to take the
	// document's lock.
	let Restorable { doc, .. } = restorable(app, auth, tenant_id_tag, &kept).await?;
	// Lowered before the exchange: if this stops half way, a schema that is too low is read again
	// by the next index run, but one that is too high counts as settled. No index permit here, as
	// waiting for it would widen the gap between the checks above and the exchange.
	set_schema(app, tn_id, &doc.entry_id, kept.doc_schema).await;
	// For every way out on which nothing was exchanged.
	let reset_schema = || set_schema(app, tn_id, &doc.entry_id, doc.doc_schema);
	// The document may have been converted again since. The epoch of what the kept file is about to
	// receive makes the check above refuse a second restore, whether or not the cleanup below runs.
	let noted = app
		.meta_adapter
		.update_file_kept_epoch(tn_id, &kept.entry_id, Some(&old_epoch))
		.await;
	if let Err(e) = noted {
		reset_schema().await;
		return Err(e);
	}

	let locks = [doc_lock.id(), kept_lock.id()];
	if let Err(e) = crdt::exchange_locked(app, tn_id, doc_id, kept_id, &locks, Some(extra)).await {
		if !matches!(e, Error::Internal(_)) {
			reset_schema().await;
			return Err(e);
		}
		// It may have failed after the commit: what is stored decides.
		match crdt::stored_epoch(app, tn_id, doc_id).await {
			Ok(Some(stored)) if stored == epoch => {
				warn!("Restoring doc {} succeeded despite an error: {}", doc_id, e);
			}
			Ok(Some(stored)) if stored == old_epoch => {
				reset_schema().await;
				return Err(not_exchanged());
			}
			stored => {
				error!(
					"Restoring doc {} from {}: outcome unknown ({}), stored epoch: {:?}",
					doc_id, kept_id, e, stored
				);
				let unread = [(&*doc.entry_id, None), (&*kept.entry_id, None)];
				set_exchanged_schemas(app, tn_id, unread).await;
				search_index_document(app, tn_id, doc_id);
				search_index_document(app, tn_id, kept_id);
				return Err(Error::Internal("the outcome of the restore is unknown".into()));
			}
		}
	}

	// The document's again: an index run may have written since.
	let schemas = [(&*doc.entry_id, kept.doc_schema), (&*kept.entry_id, doc.doc_schema)];
	set_exchanged_schemas(app, tn_id, schemas).await;
	discard_copy(app, tn_id, &kept, format!("{}.converted", doc.file_name)).await;
	search_index_file(app, tn_id, &doc.entry_id);
	search_index_document(app, tn_id, doc_id);
	notify_files_changed(app, tn_id, &[&doc.entry_id]).await;
	info!("User {} restored the original of doc {} from {}", auth.id_tag, doc_id, kept_id);
	management::read_updated(app, tn_id, &doc.entry_id, &auth.id_tag).await
}

/// Make `kept`, which holds the converted copy, a discarded copy named `name` in the trash: still
/// read-only, still showing the embedded files.
async fn discard_copy(app: &App, tn_id: TnId, kept: &FileView, name: String) {
	let meta = &app.meta_adapter;
	let discarded = meta.update_file_kept_epoch(tn_id, &kept.entry_id, None).await;
	logged("clear kept_epoch", discarded);
	logged("untag", meta.remove_tag(tn_id, &kept.entry_id, PRE_UPGRADE_TAG).await);
	let trashed = management::move_to_trash(app, tn_id, kept, Patch::Value(name)).await;
	logged("trash the converted copy", trashed);
}

// vim: ts=4
