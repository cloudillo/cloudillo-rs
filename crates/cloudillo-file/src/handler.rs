// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use axum::{
	Json,
	body::{Body, to_bytes},
	extract::{self, Extension, State},
	http::{HeaderMap, StatusCode, header},
	response,
};
use cloudillo_types::extract::{JsonBody, Query};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{fmt::Debug, net::SocketAddr, path::Path, pin::Pin};

use crate::prelude::*;
use crate::{
	audio::AudioExtractorTask,
	container::MAX_CONTAINER_BYTES,
	descriptor::{self, FileIdGeneratorTask},
	ffmpeg, filter, image,
	image::ImageResizerTask,
	pdf,
	perm::{ResolvedEntry, ResolvedLevel},
	preset::{self, get_audio_tier, get_image_tier, get_video_tier},
	scratch::{self, TempFileGuard},
	site_html, store, svg,
	variant::{self, VariantClass},
	video::VideoTranscoderTask,
};
use cloudillo_core::abac::{self, relationship_level};
use cloudillo_core::dir_cache::{DirCache, DirEntry};
use cloudillo_core::extract::{Auth, IdTag, OptionalAuth};
use cloudillo_core::file_access;
use cloudillo_types::auth_adapter::{AuditCategory, AuthCtx};
use cloudillo_types::blob_adapter;
use cloudillo_types::hasher;
use cloudillo_types::meta_adapter;
use cloudillo_types::meta_adapter::{
	MANAGED_PARENT_ID, ROOT_PARENT_ID, SHARED_PARENT_ID, ShareSetReader, TRASH_PARENT_ID,
};
use cloudillo_types::types::{self, AccessLevel, ApiResponse};
use cloudillo_types::utils;

// Utility functions //
//*******************//
pub fn format_from_content_type(content_type: &str) -> Option<&str> {
	Some(match content_type {
		// Image
		"image/jpeg" => "jpeg",
		"image/png" => "png",
		"image/webp" => "webp",
		"image/avif" => "avif",
		"image/gif" => "gif",
		"image/svg+xml" => "svg",
		// Video
		"video/mp4" | "video/quicktime" => "mp4",
		"video/webm" => "webm",
		"video/x-matroska" => "mkv",
		"video/x-msvideo" => "avi",
		// Audio
		"audio/mpeg" => "mp3",
		"audio/wav" => "wav",
		"audio/ogg" => "ogg",
		"audio/opus" => "opus",
		"audio/flac" => "flac",
		"audio/aac" => "aac",
		"audio/webm" => "weba",
		// Document
		"application/pdf" => "pdf",
		_ => None?,
	})
}

/// `to_bytes` with the size cap reported like the streamed path: a length-limit breach is
/// 400 `E-CORE-INVALID`, any other body error keeps the `From<axum::Error>` mapping.
async fn read_capped(body: Body, max: usize) -> ClResult<axum::body::Bytes> {
	to_bytes(body, max).await.map_err(|e| {
		let mut src: Option<&(dyn std::error::Error + 'static)> = Some(&e);
		while let Some(err) = src {
			if err.is::<http_body_util::LengthLimitError>() {
				return Error::ValidationError("upload exceeds maximum file size".into());
			}
			src = err.source();
		}
		Error::from(e)
	})
}

/// Refuse an upload of `size` bytes that would take usage past the storage quota. Zero bytes
/// (content already stored) always pass, even over quota.
fn check_quota(tn_id: TnId, used: u64, size: u64, quota_bytes: u64) -> ClResult<()> {
	if size > 0 && used.saturating_add(size) > quota_bytes {
		warn!(tn_id = tn_id.0, used, size, quota_bytes, "upload refused - storage quota");
		return Err(Error::QuotaExceeded);
	}
	Ok(())
}

/// Quota warning level (95 or 80) reached at `used` of `quota_bytes`, with the percent.
fn quota_level(used: u64, quota_bytes: u64) -> Option<(u64, u64)> {
	let percent = used.saturating_mul(100).checked_div(quota_bytes)?;
	let level = if percent >= 95 {
		95
	} else if percent >= 80 {
		80
	} else {
		return None;
	};
	Some((level, percent))
}

/// `system.quota` when usage has crossed 80% / 95% above the highest level any kept `quota`
/// row carries (`data.level`, read or not, archived or not). Best effort: errors only skip
/// the warning.
// No re-arm until the row is pruned by retention; a usage drop and re-climb inside retention
// warns once.
async fn notify_quota(app: &App, tn_id: TnId, quota_bytes: u64) {
	let Ok(used) = app.meta_adapter.get_storage_usage(tn_id).await else { return };
	let Some((level, percent)) = quota_level(used, quota_bytes) else { return };
	let mut notified = 0;
	for archived in [false, true] {
		let opts = meta_adapter::ListNotificationOptions {
			archived: Some(archived),
			kind_prefix: Some("system.quota".into()),
			limit: Some(1),
			..Default::default()
		};
		let Ok(rows) = app.meta_adapter.list_notifications(tn_id, &opts).await else { return };
		let row_level = rows.first().and_then(|r| r.data["level"].as_u64()).unwrap_or(0);
		notified = notified.max(row_level);
	}
	if level <= notified {
		return;
	}
	let data = json!({ "percent": percent, "used": used, "quota": quota_bytes, "level": level });
	let n =
		cloudillo_core::notify::NewNotification::system("system.quota", data, Some("quota".into()));
	cloudillo_core::notify::notify(app, tn_id, n).await;
}

/// Stream request body directly to a temp file (for large uploads).
/// Hashes bytes inline so callers receive both the size and the orig blob id
/// without re-reading the file from disk. Aborts and removes the partial file
/// when the streamed bytes exceed `max_size_bytes`.
async fn stream_body_to_file(
	body: Body,
	path: &Path,
	max_size_bytes: u64,
) -> ClResult<(u64, Box<str>)> {
	use futures::StreamExt;

	let stream = body
		.into_data_stream()
		.map(|c| c.map_err(|e| Error::Internal(format!("body read error: {}", e))));
	let mut hasher = hasher::Hasher::new();
	let total_size =
		crate::scratch::write_capped(path, stream, max_size_bytes, |c| hasher.update(c))
			.await?
			.ok_or_else(|| Error::ValidationError("upload exceeds maximum file size".into()))?;

	Ok((total_size, hasher.finalize("b").into_boxed_str()))
}

pub fn content_type_from_format(format: &str) -> &'static str {
	match format {
		// Image
		"jpeg" => "image/jpeg",
		"png" => "image/png",
		"webp" => "image/webp",
		"avif" => "image/avif",
		"gif" => "image/gif",
		"svg" => "image/svg+xml",
		// Video
		"mp4" => "video/mp4",
		"webm" => "video/webm",
		"mkv" => "video/x-matroska",
		"avi" => "video/x-msvideo",
		// Audio
		"mp3" => "audio/mpeg",
		"wav" => "audio/wav",
		// "opus": Ogg/Opus audio transcodes (`aud.*`)
		"ogg" | "opus" => "audio/ogg",
		"flac" => "audio/flac",
		"aac" => "audio/aac",
		"weba" => "audio/webm",
		// Document
		"pdf" => "application/pdf",
		_ => "application/octet-stream",
	}
}

/// The uploaded Content-Type to serve instead of the format's: only for an `orig` variant whose
/// format has no type ("bin"), since only `orig` holds the uploaded bytes. Reduced to one
/// lowercase RFC 7230 `type/subtype` (blocks header injection); `None` when invalid or absent.
fn stored_content_type(variant: &str, format: &str, stored: Option<&str>) -> Option<String> {
	if variant != "orig" || content_type_from_format(format) != "application/octet-stream" {
		return None;
	}
	let is_token = |s: &str| {
		!s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
	};
	stored
		.map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
		.filter(|s| {
			s.split_once('/')
				.is_some_and(|(t, st)| t != "multipart" && is_token(t) && is_token(st))
		})
}

/// CSP for content that must never run as a document on the API origin: `sandbox` gives it an
/// opaque origin, and nothing loads but inline styles and data: images.
const SANDBOX_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:";

/// Parse a single HTTP `Range` header value against a known `total` size.
///
/// Supports `bytes=start-end`, `bytes=start-` (to end) and `bytes=-suffix`
/// (last N bytes). Returns:
/// - `None` — no/again-unparseable-but-ignorable header (serve the full body);
///   multi-range (comma-separated) requests also fall here and are served full.
/// - `Some(Err(()))` — syntactically valid but unsatisfiable (caller → 416).
/// - `Some(Ok((start, end)))` — satisfiable, `end` inclusive and clamped to
///   `total - 1`.
fn parse_range(value: &str, total: u64) -> Option<Result<(u64, u64), ()>> {
	let spec = value.trim().strip_prefix("bytes=")?.trim();
	// Multi-range is not supported; serve the full body instead.
	if spec.contains(',') {
		return None;
	}
	let (start_s, end_s) = spec.split_once('-')?;
	let (start_s, end_s) = (start_s.trim(), end_s.trim());

	if start_s.is_empty() {
		// Suffix range: last `suffix` bytes.
		let suffix: u64 = end_s.parse().ok()?;
		if suffix == 0 || total == 0 {
			return Some(Err(()));
		}
		let start = total.saturating_sub(suffix);
		return Some(Ok((start, total - 1)));
	}

	let start: u64 = start_s.parse().ok()?;
	let end: u64 = if end_s.is_empty() {
		total.saturating_sub(1)
	} else {
		let e: u64 = end_s.parse().ok()?;
		e.min(total.saturating_sub(1))
	};

	if total == 0 || start >= total || start > end {
		return Some(Err(()));
	}
	Some(Ok((start, end)))
}

/// Shared 416/range-stream/full-stream decision used by both variant-serving
/// handlers, so the branching lives in exactly one place.
async fn respond_variant(
	app: &App,
	blob: blob_adapter::BlobRef<'_>,
	variant: &meta_adapter::FileVariant<impl AsRef<str> + Debug>,
	descriptor: Option<&str>,
	stored_type: Option<&str>,
	range: Option<Result<(u64, u64), ()>>,
	disable_cache: bool,
) -> ClResult<response::Response<axum::body::Body>> {
	match range {
		Some(Err(())) => Ok(range_not_satisfiable(variant.size)),
		Some(Ok((start, end))) => {
			let stream =
				app.blob_adapter.read_ref_range_stream(blob, start, end - start + 1).await?;
			serve_file(descriptor, variant, stored_type, stream, disable_cache, Some((start, end)))
		}
		None => {
			let stream = app.blob_adapter.read_ref_stream(blob).await?;
			serve_file(descriptor, variant, stored_type, stream, disable_cache, None)
		}
	}
}

fn serve_file<S: AsRef<str> + Debug>(
	descriptor: Option<&str>,
	variant: &meta_adapter::FileVariant<S>,
	stored_type: Option<&str>,
	stream: Pin<Box<dyn Stream<Item = Result<axum::body::Bytes, std::io::Error>> + Send>>,
	disable_cache: bool,
	range: Option<(u64, u64)>,
) -> ClResult<response::Response<axum::body::Body>> {
	let stored =
		stored_content_type(variant.variant.as_ref(), variant.format.as_ref(), stored_type);
	let content_type = stored
		.as_deref()
		.unwrap_or_else(|| content_type_from_format(variant.format.as_ref()));
	// A stored type the server has a format for (pdf, svg, images…) gets that format's headers,
	// so "application/pdf; x=y" renders like a normal PDF instead of breaking under sandbox
	let sandbox_stored = stored.as_deref().is_some_and(|ct| format_from_content_type(ct).is_none());

	let mut response = axum::response::Response::builder()
		.header(axum::http::header::CONTENT_TYPE, content_type)
		.header(axum::http::header::ACCEPT_RANGES, "bytes");

	response = if let Some((start, end)) = range {
		response
			.status(StatusCode::PARTIAL_CONTENT)
			.header(axum::http::header::CONTENT_LENGTH, end - start + 1)
			.header(
				axum::http::header::CONTENT_RANGE,
				format!("bytes {start}-{end}/{}", variant.size),
			)
	} else {
		response.header(axum::http::header::CONTENT_LENGTH, variant.size)
	};

	if disable_cache {
		response = response.header(axum::http::header::CACHE_CONTROL, "no-store, no-cache");
	} else if stored.is_some() {
		// The served type comes from the file entry, not the blob: a refresh can change it
		// (`UpdateFileOptions::content_type`), so revalidate instead of caching immutably.
		response = response.header(axum::http::header::CACHE_CONTROL, "private, no-cache");
	} else {
		// Content-addressed files never change - use immutable caching
		response = response
			.header(axum::http::header::CACHE_CONTROL, "public, max-age=31536000, immutable");
	}

	response = response.header("Cloudillo-Variant-Id", variant.variant_id.as_ref());
	if let Some(descriptor) = descriptor {
		response = response.header("Cloudillo-Descriptor", descriptor);
	}

	// CSP for SVG files: no scripts, and `sandbox` gives an SVG opened top-level an opaque
	// origin, so it is never a document on the API origin trusted apps run on.
	// Not for PDFs: Chrome won't render a sandboxed one.
	if content_type == "image/svg+xml" {
		response = response
			.header("Content-Security-Policy", SANDBOX_CSP)
			.header("X-Content-Type-Options", "nosniff");
	} else if sandbox_stored {
		// An uploaded type may be text/html etc.: never a document on the API origin, and
		// downloaded rather than rendered when opened top-level (the viewer uses fetch).
		response = response
			.header("Content-Security-Policy", SANDBOX_CSP)
			.header("X-Content-Type-Options", "nosniff")
			.header(axum::http::header::CONTENT_DISPOSITION, "attachment");
	}

	Ok(response.body(axum::body::Body::from_stream(stream))?)
}

/// The access key a content write came through, as recorded in `saved_via`: the key's name, or
/// `key #<id>` when it has none. `None` without a key.
pub(crate) fn saved_via(auth: &AuthCtx) -> Option<Box<str>> {
	auth.api_key.as_ref().map(|key| match key.name.as_deref() {
		Some(name) if !name.is_empty() => name.into(),
		_ => format!("key #{}", key.key_id).into(),
	})
}

/// Sentinel parents that have no real folder row backing them. `ROOT_PARENT_ID`
/// is intentionally NOT listed here: root rows store `parent_id = NULL` in the
/// DB, so a `Some("__root__")` value never appears on a `FileView` from the
/// adapter.
pub(crate) fn is_terminal_parent(parent_id: &str) -> bool {
	parent_id == TRASH_PARENT_ID || parent_id == MANAGED_PARENT_ID || parent_id == SHARED_PARENT_ID
}

/// Best-effort folder resolve for breadcrumb/parent-name enrichment: a read
/// error is logged and treated as "missing" so a transient fault degrades the
/// breadcrumb instead of failing the listing. Authorization paths use the
/// checked `file_access::resolve_dir_entry` directly.
async fn resolve_dir_entry_best_effort(
	app: &App,
	cache: &DirCache,
	tn_id: TnId,
	file_id: &str,
) -> Option<DirEntry> {
	match file_access::resolve_dir_entry(&app.meta_adapter, cache, tn_id, file_id).await {
		Ok(entry) => entry,
		Err(e) => {
			warn!("dir_cache resolve failed for tn_id={} file_id={}: {}", tn_id, file_id, e);
			None
		}
	}
}

/// Populate `parent_name` on each file in `files` when `with_parent` is true.
/// Resolves names via `DirCache`; misses fall back to one `read_file` per
/// distinct missing parent_id on the page.
async fn populate_parent_names(
	app: &App,
	cache: &DirCache,
	tn_id: TnId,
	files: &mut [meta_adapter::FileView],
	share_root: Option<&str>,
) {
	use std::collections::HashMap;

	let mut missing: Vec<Box<str>> = Vec::new();
	for f in files.iter() {
		if let Some(pid) = f.parent_id.as_deref()
			&& !is_terminal_parent(pid)
			&& cache.get(tn_id, pid).is_none()
			&& !missing.iter().any(|m| m.as_ref() == pid)
		{
			missing.push(Box::from(pid));
		}
	}

	let mut resolved: HashMap<Box<str>, Box<str>> = HashMap::new();
	for pid in &missing {
		if let Some(entry) = resolve_dir_entry_best_effort(app, cache, tn_id, pid).await {
			resolved.insert(pid.clone(), entry.name.clone());
		}
	}

	for f in files.iter_mut() {
		if Some(f.entry_id.as_ref()) == share_root {
			continue; // do not disclose the share root's own parent
		}
		let Some(pid) = f.parent_id.as_deref() else { continue };
		if is_terminal_parent(pid) {
			continue;
		}
		if let Some(name) = resolved.get(pid) {
			f.parent_name = Some(name.clone());
		} else if let Some(entry) = cache.get(tn_id, pid) {
			f.parent_name = Some(entry.name);
		}
	}
}

/// Walk the parent chain iteratively (cap depth at `MAX_PARENT_DEPTH`) and
/// produce a root→parent ordered path. The file itself is not included.
///
/// `stop_at`, when set, bounds the breadcrumb at a folder-share root: once the
/// walk reaches that folder it pushes that segment (its name is already known
/// to the guest) and stops, so ancestor folder names above the shared root are
/// never disclosed to a share-link holder.
pub(crate) async fn build_path(
	app: &App,
	cache: &DirCache,
	tn_id: TnId,
	start_parent_id: Option<&str>,
	stop_at: Option<&str>,
) -> Vec<meta_adapter::PathSegment> {
	let mut acc: Vec<meta_adapter::PathSegment> = Vec::new();
	let mut current: Option<Box<str>> = start_parent_id.map(Box::from);

	for _ in 0..file_access::MAX_PARENT_DEPTH {
		let Some(cur) = current.take() else { break };
		if is_terminal_parent(&cur) {
			break;
		}
		let Some(entry) = resolve_dir_entry_best_effort(app, cache, tn_id, &cur).await else {
			break;
		};
		acc.push(meta_adapter::PathSegment { id: cur.clone(), name: entry.name.clone() });
		// Folder-share breadcrumb bound: stop at the share root rather than
		// ascending into ancestors the guest has no grant on.
		if Some(cur.as_ref()) == stop_at {
			break;
		}
		current = entry.parent_id;
	}

	acc.reverse();
	acc
}

/// A trashed folder, or any folder below one, takes no new children (lifecycle ruling, FC-18).
pub(crate) async fn reject_trashed_parent(
	app: &App,
	tn_id: TnId,
	parent_id: Option<&str>,
) -> ClResult<()> {
	let Some(parent_id) = parent_id.filter(|p| !is_terminal_parent(p) && *p != ROOT_PARENT_ID)
	else {
		return Ok(());
	};
	let Some(parent) = app.meta_adapter.read_file(tn_id, parent_id).await? else {
		return Ok(());
	};
	if file_access::in_trash(app, tn_id, &parent).await? {
		Err(Error::PermissionDenied)
	} else {
		Ok(())
	}
}

/// GET /api/files
pub async fn get_file_list(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(maybe_auth): OptionalAuth,
	Query(mut opts): Query<meta_adapter::ListFileOptions>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<meta_adapter::FileView>>>)> {
	// Guard: with_path is intended for single-file fetches. Reject misuse on
	// wide listings to keep iterative walks bounded.
	const MAX_BULK_WITHPATH_LIMIT: usize = 5;

	// Default 30, hard max 200; the adapter reads `opts.limit` and fetches one extra row.
	opts.limit = Some(opts.limit.unwrap_or(30).clamp(1, 200));
	opts.apply_include();
	// An unknown status word matches nothing (fail closed).
	if opts.status_unknown {
		return Ok((StatusCode::OK, Json(ApiResponse::with_next(Vec::new(), None))));
	}
	if opts.with_path
		&& opts.file_id.is_none()
		&& opts.limit.unwrap_or(30) as usize > MAX_BULK_WITHPATH_LIMIT
	{
		return Err(Error::ValidationError(format!(
			"include=path requires contentId or limit<={}",
			MAX_BULK_WITHPATH_LIMIT
		)));
	}

	// Tombstones are server-internal (`sweep_all`); no caller lists them.
	if matches!(opts.status, Some(meta_adapter::FileStatus::Deleted)) {
		return Err(Error::ValidationError("status=D is not listable".into()));
	}

	// Set user_id_tag for user-specific data (pinned, starred, sorting by recent/modified)
	let (subject_id_tag, is_authenticated, subject_roles, scope) = match &maybe_auth {
		Some(auth) => {
			opts.user_id_tag = Some(auth.id_tag.to_string());
			(auth.id_tag.as_ref(), true, &auth.roles[..], auth.scope.as_deref())
		}
		None => ("", false, &[][..], None),
	};

	// Scoped tokens. The listing goes one of two ways:
	//   - drive mode — the key has a drive entry and the request is no browse inside one of its
	//     folder roots: the subject's own listing, narrowed. Everything below runs unscoped (room
	//     gate, share subject, visible levels, never the scoped handoff), then the drive filter
	//     (any drive entry). A key of file roots and drives lists its drives this way: a top-level,
	//     by-id or trash listing reaches a root only through a drive holding it.
	//   - root mode — otherwise: the listing is pushed into the DB query, bounded to the roots.
	//     A document root (`file:<doc>:*`, single entry) constrains it to that tree via
	//     `scope_entry_id` (matches the entry or its `root_id`). Folder roots grant their subtrees:
	//       - `parentId` inside a folder root → browse: `scope_entry_id` stays unset so the
	//         `parent_id` predicate returns the folder's direct children; outside every root →
	//         empty.
	//       - by-id lookup (`fileId`) → keep only the ids that are a folder root, inside one, or a
	//         document root; drop the rest rather than failing the whole request (folder metadata
	//         and the breadcrumb ancestor walk).
	//       - neither: a single root lists its own row (its tree for a document); several roots
	//         list their live roots' own rows, by id, without parent names or paths.
	// Shared folder/path resolution reuses the DirCache. Hoisted here so the scope-subtree checks
	// below and the later with_parent/with_path enrichment share the same memoized parent-chain
	// hops.
	let dir_cache = app.ext::<DirCache>()?.clone();
	let set = scope.and_then(types::ScopeSet::parse);
	let multi = set.as_ref().is_some_and(|set| set.delegated.len() > 1);
	// Every file root bound to its entry. An unknown id, or a BLOB content id (bound to no
	// entry), is dropped: it matches nothing.
	let has_roots = set.iter().flat_map(types::ScopeSet::file_roots).next().is_some();
	let roots = match &set {
		Some(set) => file_access::resolved_roots(&app.meta_adapter, tn_id, set).await,
		None => Vec::new(),
	};
	let is_folder = |r: &meta_adapter::FileView| r.file_tp.as_deref() == Some("FLDR");
	let browse_root = match opts.parent_id.as_deref() {
		Some(parent_id) => file_access::nearest_folder_root(
			&app.meta_adapter,
			&dir_cache,
			tn_id,
			&roots,
			parent_id,
			true,
		)
		.await?
		.cloned(),
		None => None,
	};
	let drives = set.as_ref().filter(|set| browse_root.is_none() && set.has_drives());
	let drive_mode = drives.is_some();

	let unscoped_auth = drives.and(maybe_auth.as_ref()).map(file_access::unscoped_auth);
	let gate_auth = if drive_mode { unscoped_auth.as_ref() } else { maybe_auth.as_ref() };
	let scope = if drive_mode { None } else { scope };
	let empty = || Ok((StatusCode::OK, Json(ApiResponse::with_next(Vec::new(), None))));
	if let Some(set) = drives {
		match opts.parent_id.as_deref() {
			Some(ROOT_PARENT_ID) | None if opts.file_id.is_none() => {
				// A root or whole-drive listing names a scoped drive. With `*` the room gate
				// decides; one specific drive goes into the query; between several the client may
				// name one, else the backstop below filters.
				let mut channels: Vec<String> = Vec::new();
				let mut all = false;
				for (drive, _) in set.drives() {
					match drive.channel(&tenant_id_tag) {
						Some(channel) => channels.push(channel.map(Into::into).unwrap_or_default()),
						None => all = true,
					}
				}
				if !all {
					match &opts.channel {
						Some(given) if channels.contains(given) => {}
						Some(_) => return empty(),
						None if channels.len() == 1 => opts.channel = channels.pop(),
						None => {}
					}
					// The adapter applies `channel` to a parentless listing only when recursive;
					// without a parent both select the same rows.
					opts.recursive |= opts.parent_id.is_none();
				}
			}
			// Trash, managed and by-id: the backstop filter after the query.
			Some(TRASH_PARENT_ID | MANAGED_PARENT_ID | SHARED_PARENT_ID) | None => {}
			Some(folder) => {
				let in_drive = match app.meta_adapter.read_file(tn_id, folder).await {
					Err(Error::Conflict(_)) => false,
					r => r?.is_some_and(|f| {
						file_access::drive_level(set, f.channel.as_deref(), &tenant_id_tag)
							.is_some()
					}),
				};
				if !in_drive {
					return empty();
				}
			}
		}
	}

	let mut folder_scope_level: Option<types::AccessLevel> = None;
	// For folder-root requests, the breadcrumb walk is bounded at this folder so ancestor names
	// above the root are not disclosed.
	let mut folder_scope_root: Option<String> = None;
	// A several-root by-id or top-level listing: the scope is the read grant on every row, like
	// `scope_entry_id` (each row's level is still its own entry's).
	let mut scope_handoff = false;
	if !drive_mode && has_roots {
		if roots.is_empty() {
			// Not one root resolves: nothing is in scope.
			return empty();
		} else if let [(root, _)] = roots.as_slice()
			&& !is_folder(root)
		{
			// A single document root: the listing is its tree.
			opts.scope_entry_id = Some(root.entry_id.to_string());
		} else if opts.parent_id.is_some() {
			// Browse: only within a folder root's subtree.
			let Some((root, access)) = browse_root else { return empty() };
			folder_scope_root = Some(root.entry_id.to_string());
			folder_scope_level = Some(access);
		} else if let Some(ids) = opts.file_id.as_deref().filter(|ids| !ids.is_empty()) {
			// By-id lookup (one or more): a mixed batch still returns the rows the roots cover.
			let mut kept_ids: Vec<String> = Vec::with_capacity(ids.len());
			// The root every kept id is in, while they share one (`None` once they differ).
			let mut bound: Option<Option<&(meta_adapter::FileView, AccessLevel)>> = None;
			for id in ids {
				let folder = file_access::nearest_folder_root(
					&app.meta_adapter,
					&dir_cache,
					tn_id,
					&roots,
					id,
					true,
				)
				.await?;
				let root = match folder {
					Some(root) => Some(root),
					None => roots.iter().find(|(r, _)| !is_folder(r) && *r.entry_id == **id),
				};
				if let Some(root) = root {
					kept_ids.push(id.clone());
					bound = match bound {
						None => Some(Some(root)),
						Some(Some(b)) if b.0.entry_id == root.0.entry_id => Some(Some(b)),
						Some(_) => Some(None),
					};
				}
			}
			let Some(bound) = bound else { return empty() };
			if let Some((root, access)) = bound {
				folder_scope_root = Some(root.entry_id.to_string());
				folder_scope_level = Some(*access);
			} else {
				// Ids under different roots: no single breadcrumb bound, so no parent names or
				// paths at all.
				opts.with_parent = false;
				opts.with_path = false;
				scope_handoff = true;
			}
			opts.file_id = Some(kept_ids);
		} else if let [(root, _)] = roots.as_slice() {
			// A single folder root, no parentId / fileId: its own row, like a document root.
			folder_scope_root = Some(root.entry_id.to_string());
			opts.scope_entry_id = Some(root.entry_id.to_string());
		} else {
			// Several roots, no parentId / fileId: the live roots' own rows.
			let mut ids: Vec<String> = Vec::new();
			if let Some(set) = &set {
				let live = file_access::live_roots(&app, tn_id, set).await?;
				ids = live.into_iter().map(|(root, _)| root.entry_id.into()).collect();
			}
			if ids.is_empty() {
				return empty();
			}
			opts.file_id = Some(ids);
			opts.with_parent = false;
			opts.with_path = false;
			scope_handoff = true;
		}
	}

	// Push visibility filtering into SQL for correct pagination
	// `follower` ("they follow us"), not `following` ("we follow them") — the
	// visibility ladder means the former.
	let rel = abac::subject_relation_to_tenant(&app, tn_id, subject_id_tag).await?;
	let is_real_auth = is_authenticated && !subject_id_tag.is_empty() && subject_id_tag != "guest";
	// The owner's own `file:` app token (it carries `sub`) keeps tenant level; scope only narrows.
	let is_tenant = gate_auth.is_some_and(|a| {
		abac::is_tenant_self(a, &tenant_id_tag)
			|| (a.scope.is_some() && !a.anonymous && a.id_tag.as_ref() == tenant_id_tag.as_ref())
	});

	let access_level = relationship_level(is_tenant, rel.connected, rel.follower, is_real_auth);
	opts.visible_levels = access_level.visible_levels().map(<[char]>::to_vec);
	// Identity grants (roles, shares) never reach a scoped token: scope = guest + grant.
	if scope.is_none() && is_real_auth {
		opts.role_grant = file_access::role_access_level(subject_roles) > AccessLevel::None;
		opts.share_subject = Some(subject_id_tag.to_owned());
	}
	// Pending uploads are listed to their real owner only. A scoped token that carries a `sub`
	// still names that person; a share-link token's id_tag is the tenant's.
	if is_real_auth && maybe_auth.as_ref().is_some_and(AuthCtx::names_holder) {
		opts.pending_viewer = Some(subject_id_tag.to_owned());
	}

	// Exposure is the share set, which only writers may list (`share_access::is_share_reader`).
	if opts.access.as_ref().is_some_and(|a| !a.is_empty())
		&& !(scope.is_none()
			&& is_real_auth
			&& (is_tenant || file_access::role_access_level(subject_roles).can_write()))
	{
		return Err(Error::PermissionDenied);
	}
	// A share-link token carries the tenant's id_tag and would read the owner's `accessed_at`.
	if opts.opened_since.is_some()
		&& !(is_real_auth && maybe_auth.as_ref().is_some_and(AuthCtx::names_holder))
	{
		return Err(Error::PermissionDenied);
	}

	// Channel gate: files in rooms the reader cannot enter are absent (None = the tenant itself).
	opts.enterable_channels = cloudillo_core::channels::reader_enterable_channels(
		&app,
		tn_id,
		&tenant_id_tag,
		gate_auth,
		subject_id_tag,
		subject_roles,
	)
	.await?;
	// Exposure is the share set: a non-tenant lists only rows whose set they may read, in SQL so
	// the page and the `next` cursor never see the others.
	if !is_tenant && opts.access.as_ref().is_some_and(|a| !a.is_empty()) {
		opts.share_set_reader = Some(ShareSetReader {
			id_tag: subject_id_tag.into(),
			rooms: opts.enterable_channels.clone(),
		});
	}

	// Share access: bypass visibility filter when the user has a share entry
	// on the queried folder (parentId). Per-file share checks are handled
	// individually by get_access_level in compute_file_access_levels.
	// A verified folder-share browse seeds the floor access for every child and
	// bypasses visibility filtering (the share itself is the grant).
	let mut inherited_share: Option<types::AccessLevel> = folder_scope_level;
	if inherited_share.is_none()
		&& !is_tenant
		&& is_real_auth
		&& let Some(ref parent_id) = opts.parent_id
		&& parent_id != ROOT_PARENT_ID
		&& !is_terminal_parent(parent_id)
	{
		inherited_share =
			file_access::check_share_for_file(&app, tn_id, parent_id, subject_id_tag).await;
	}
	// A scope-tree listing is confined to that tree by `scope_entry_id`, and the scope is the
	// read grant there, so it bypasses visibility the same way.
	if inherited_share.is_some() || opts.scope_entry_id.is_some() || scope_handoff {
		opts.visible_levels = None;
		// The room never gates a deliberate handoff. A recursive listing reaches below the
		// share root, so there only the browsed folder's own room is let through.
		// Without a parentId the listing is the scope tree, which is the handoff itself.
		// Drive mode is no handoff: it keeps the subject's own room gate.
		if !drive_mode && (!opts.recursive || opts.parent_id.is_none()) {
			opts.enterable_channels = None;
		} else if !drive_mode
			&& let Some(channels) = opts.enterable_channels.as_mut()
			&& let Some(parent_id) = opts.parent_id.as_deref()
		{
			// An id naming several entries has no single room to let through.
			let parent = match app.meta_adapter.read_file(tn_id, parent_id).await {
				Err(Error::Conflict(_)) => None,
				r => r?,
			};
			if let Some(channel) = parent.and_then(|f| f.channel) {
				channels.push(channel);
			}
		}
	}

	// A recursive listing mixes folders, so each row names its parent (like non-browse views).
	// The trash/managed/shared sentinels ignore `recursive` (the adapter lists their direct rows).
	if opts.recursive && !opts.parent_id.as_deref().is_some_and(is_terminal_parent) {
		opts.with_parent = true;
	}

	let limit = opts.limit.unwrap_or(30) as usize; // clamped to 1..=200 at the top
	let sort_field = opts.sort.as_deref().unwrap_or("created");

	if opts.outdated == Some(true) {
		opts.outdated_formats = cloudillo_core::doc_format::resolve_list(&app, tn_id)
			.await?
			.into_iter()
			.filter_map(|(fmt, _)| fmt.doc_schema.map(|schema| (fmt.content_type, schema)))
			.collect();
	}

	let files = app.meta_adapter.list_files(tn_id, &opts).await?;

	// Compute access_level (Read/Write) for each file
	// (visibility is already filtered at SQL level via visible_levels)
	let access_ctx = file_access::FileAccessCtx::from_auth(maybe_auth.as_ref(), &tenant_id_tag);
	// A recursive listing under a user share reaches subfolders with grants of their own, so each
	// row resolves its closest grant instead of taking the browsed folder's. A link is one level.
	// Under several entries a row's own level is its most specific entry's (nested roots may
	// lower it), so a root's level is no floor.
	let floor = if (multi && !drive_mode) || (opts.recursive && folder_scope_level.is_none()) {
		None
	} else {
		inherited_share
	};
	let mut filtered =
		filter::compute_file_access_levels(&app, tn_id, &access_ctx, floor, files).await?;

	// Check if there are more results (we fetched limit+1)
	let has_more = filtered.len() > limit;
	if has_more {
		filtered.truncate(limit);
	}

	// Optional enrichment: parent folder name (one level) and full path chain.
	// Both are resolved via the shared DirCache extension.
	if opts.with_parent || opts.with_path {
		if opts.with_parent {
			populate_parent_names(
				&app,
				&dir_cache,
				tn_id,
				&mut filtered,
				folder_scope_root.as_deref(),
			)
			.await;
		}
		if opts.with_path {
			for f in &mut filtered {
				// The shared-folder row itself must not disclose any ancestor above
				// the share root, so start the walk from nothing for that row.
				let start = if Some(f.entry_id.as_ref()) == folder_scope_root.as_deref() {
					None
				} else {
					f.parent_id.as_deref()
				};
				let segs =
					build_path(&app, &dir_cache, tn_id, start, folder_scope_root.as_deref()).await;
				f.path = Some(segs);
			}
		}
	}

	// Build next cursor from last item
	let next_cursor = if has_more && !filtered.is_empty() {
		let last = filtered.last().ok_or(Error::Internal("no last item".into()))?;
		Some(last.list_cursor(sort_field, opts.folders_first).encode())
	} else {
		None
	};

	// Trashed rows, however reached (trash view or `?fileId`): only those the caller may
	// manage (lifecycle ruling). Files embedded in a document follow it, as in a direct read: with
	// the document trashed or gone, only who manages them or holds a token scoped to a file kept
	// for it sees them.
	// Up to a few lookups per embedded row, capped by the page size of 200; cache by
	// `root_id` if it shows up.
	// ponytail: filtered after the SQL page, so a trash page can come back short or empty; the
	// cursor above is built from the unfiltered page, so clients must page on the presence of
	// `next`, not on an empty page. An owner filter in SQL would drop Admin-level grantees' rows.
	// A recursive listing has no access floor, so a row below a subfolder whose own grant has
	// lapsed can resolve to `None`; it is dropped here, same short-page caveat.
	// Drive-mode backstop for what the SQL drive filter cannot express (trash, managed, by-id,
	// a root listing over several drives): only rows in a scoped drive (any entry). Same
	// short-page caveat; push a channel set into the adapter if that matters.
	let mut kept = Vec::with_capacity(filtered.len());
	for mut f in filtered {
		if drives.is_some_and(|set| {
			file_access::drive_level(set, f.channel.as_deref(), &tenant_id_tag).is_none()
		}) {
			continue;
		}
		if opts.recursive && f.access_level == Some(AccessLevel::None) {
			continue;
		}
		if f.parent_id.as_deref() == Some(TRASH_PARENT_ID) || f.root_id.is_some() {
			let checked = file_access::check_lifecycle(
				&app,
				tn_id,
				&f,
				&file_access::FileRef::from_view(&f, &tenant_id_tag),
				&access_ctx,
				f.access_level.unwrap_or(AccessLevel::None),
			)
			.await;
			match checked {
				Ok(level) => f.access_level = Some(level),
				Err(Error::NotFound) => continue,
				Err(e) => return Err(e),
			}
		}
		kept.push(f);
	}
	let filtered = kept;

	let response = ApiResponse::with_next(filtered, next_cursor);

	Ok((StatusCode::OK, Json(response)))
}

/// The content `entry` holds locally. A reference (Pin / Place / FSHR) holds no local bytes and
/// is never served — its content loads from the upstream — even if this node happens to hold
/// content under the same id: the reference's placer never proved possession of it.
fn local_content(entry: &meta_adapter::FileView) -> ClResult<&str> {
	if entry.upstream_tag.is_some() {
		return Err(Error::NotFound);
	}
	entry.file_id.as_deref().ok_or(Error::NotFound)
}

/// GET /api/variants/{variantId}
pub async fn get_file_variant(
	State(app): State<App>,
	tn_id: TnId,
	extract::Path(variant_id): extract::Path<String>,
	Extension(ResolvedEntry(entry)): Extension<ResolvedEntry>,
	headers: HeaderMap,
) -> ClResult<impl response::IntoResponse> {
	local_content(&entry)?;
	let variant = app.meta_adapter.read_file_variant(tn_id, &variant_id).await?;
	info!("variant: {:?}", variant);

	let range = headers
		.get(header::RANGE)
		.and_then(|v| v.to_str().ok())
		.and_then(|v| parse_range(v, variant.size));

	let blob = blob_adapter::BlobRef::variant(tn_id, &variant);
	// No stored type: a blob may belong to several files, so no one entry's type applies.
	respond_variant(&app, blob, &variant, None, None, range, app.opts.disable_cache).await
}

/// Build a `416 Range Not Satisfiable` response carrying the resource size in
/// `Content-Range: bytes */{total}` and no body.
fn range_not_satisfiable(total: u64) -> response::Response<axum::body::Body> {
	axum::response::Response::builder()
		.status(StatusCode::RANGE_NOT_SATISFIABLE)
		.header(axum::http::header::ACCEPT_RANGES, "bytes")
		.header(axum::http::header::CONTENT_RANGE, format!("bytes */{total}"))
		.body(axum::body::Body::empty())
		.unwrap_or_else(|_| {
			let mut resp = response::Response::new(axum::body::Body::empty());
			*resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
			resp
		})
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetFileVariantSelector {
	pub variant: Option<String>,
	pub min_x: Option<u32>,
	pub min_y: Option<u32>,
	pub min_res: Option<u32>, // min resolution in kpx
	/// Comma list of extras; `descriptor` adds the `Cloudillo-Descriptor` header.
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	pub include: Option<Vec<String>>,
}

pub async fn get_file_variant_file_id(
	State(app): State<App>,
	extract::ConnectInfo(addr): extract::ConnectInfo<SocketAddr>,
	OptionalAuth(maybe_auth): OptionalAuth,
	tn_id: TnId,
	Query(selector): Query<GetFileVariantSelector>,
	Extension(ResolvedEntry(entry)): Extension<ResolvedEntry>,
	headers: HeaderMap,
) -> ClResult<impl response::IntoResponse> {
	let file_id = local_content(&entry)?;
	let mut variants = app
		.meta_adapter
		.list_file_variants(tn_id, meta_adapter::FileId::FileId(file_id))
		.await?;
	variants.sort();
	debug!("variants: {:?}", variants);

	let variant = descriptor::get_best_file_variant(&variants, &selector)?;

	let range = headers
		.get(header::RANGE)
		.and_then(|v| v.to_str().ok())
		.and_then(|v| parse_range(v, variant.size));

	// `Cloudillo-Descriptor` is opt-in (`?include=descriptor`), on 200 and 206 alike; the
	// descriptor is also at GET /api/files/{id}/descriptor.
	let wants_descriptor = meta_adapter::includes(selector.include.as_deref(), "descriptor");
	let descriptor = wants_descriptor
		.then(|| descriptor::get_file_descriptor(&variants, entry.root_id.as_deref()));

	// One row per open, not per media seek: the full fetch and the initial `bytes=0-` range
	// (what <video>/<audio> send first) are recorded; seeks past byte 0 and 416s are not. An
	// anonymous share-link token carries the owner's id_tag, so it is recorded with no actor.
	let is_open = match range {
		None => true,
		Some(Ok((start, _))) => start == 0,
		Some(Err(())) => false,
	};
	if is_open {
		let actor = maybe_auth.as_ref().filter(|a| !a.anonymous).map(|a| &*a.id_tag);
		crate::share::record_audit(
			&app,
			AuditCategory::Access,
			"access.file.read",
			tn_id,
			actor,
			&addr,
			json!({ "fileId": file_id, "entryId": entry.entry_id, "variant": variant.variant }),
		)
		.await;
	}

	let blob = blob_adapter::BlobRef::variant(tn_id, variant);
	respond_variant(
		&app,
		blob,
		variant,
		descriptor.as_deref(),
		entry.content_type.as_deref(),
		range,
		app.opts.disable_cache,
	)
	.await
}

pub async fn get_file_descriptor(
	State(app): State<App>,
	tn_id: TnId,
	Extension(ResolvedEntry(entry)): Extension<ResolvedEntry>,
) -> ClResult<(StatusCode, Json<ApiResponse<String>>)> {
	let file_id = local_content(&entry)?;
	let mut variants = app
		.meta_adapter
		.list_file_variants(tn_id, meta_adapter::FileId::FileId(file_id))
		.await?;
	variants.sort();

	let descriptor = descriptor::get_file_descriptor(&variants, entry.root_id.as_deref());

	let response = ApiResponse::new(descriptor);

	Ok((StatusCode::OK, Json(response)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostFileQuery {
	parent_id: Option<String>,
	root_id: Option<String>,
	created_at: Option<types::ApiTime>,
	#[serde(default, deserialize_with = "meta_adapter::deserialize_split")]
	tags: Option<Vec<String>>,
	/// File name of an upload (`POST /api/uploads/{preset}?name=…`). Required there.
	name: Option<String>,
	/// Visibility word (`api_enums::visibility`): public, verified, followers,
	/// connected, subscribed; direct = omitted
	#[serde(default, with = "cloudillo_types::api_enums::visibility::opt")]
	visibility: Option<char>,
	/// Absolute channel (`@tenant~name`) the file is uploaded into.
	channel: Option<String>,
	/// `as=managed` routes the new file into the hidden per-tenant managed folder
	/// (parent_id = `__managed__`). Used for system-managed uploads (action
	/// attachments, profile/cover images) so the file GC can reap unreferenced
	/// files without touching user-library files. Any client-supplied `parentId`
	/// is ignored when this is set.
	#[serde(rename = "as")]
	as_kind: Option<String>,
}

/// Resolve the effective parent_id from a request's `as` and `parentId` fields.
///
/// `as=managed` always wins and routes the file into the managed folder.
/// Otherwise, the explicit `parentId` is honored — except a client cannot plant
/// a file directly into `__managed__` or `__trash__` without the matching
/// `as=managed` hint, since those would be silently GC'd or hidden in trash, nor into
/// `__shared__`, which holds only accepted FSHR references.
fn resolve_managed_parent(
	as_kind: Option<&str>,
	parent_id: Option<&str>,
) -> ClResult<Option<String>> {
	if matches!(as_kind, Some("managed")) {
		return Ok(Some(MANAGED_PARENT_ID.to_string()));
	}
	if let Some(p) = parent_id
		&& (p == MANAGED_PARENT_ID || p == TRASH_PARENT_ID)
	{
		return Err(Error::ValidationError(format!(
			"parentId '{}' is reserved and requires as=managed",
			p
		)));
	}
	if parent_id == Some(SHARED_PARENT_ID) {
		return Err(Error::ValidationError(format!(
			"parentId '{}' is reserved for accepted shares",
			SHARED_PARENT_ID
		)));
	}
	Ok(parent_id.map(str::to_owned))
}

impl PostFileQuery {
	fn effective_parent_id(&self) -> ClResult<Option<String>> {
		resolve_managed_parent(self.as_kind.as_deref(), self.parent_id.as_deref())
	}
}

#[derive(Deserialize)]
pub struct PostFileRequest {
	#[serde(rename = "fileType")]
	file_tp: String, // Required parameter
	#[serde(rename = "contentType")]
	content_type: Option<String>, // Optional, defaults to application/json
	#[serde(rename = "fileName")]
	file_name: Option<String>,
	#[serde(rename = "parentId")]
	parent_id: Option<String>,
	/// Document tree root file_id (makes this a child in a document tree)
	#[serde(rename = "rootId")]
	root_id: Option<String>,
	#[serde(rename = "createdAt")]
	created_at: Option<types::ApiTime>,
	tags: Option<String>,
	/// Visibility word (`api_enums::visibility`): public, verified, followers,
	/// connected, subscribed; direct = omitted
	#[serde(default, with = "cloudillo_types::api_enums::visibility::opt")]
	visibility: Option<char>,
	/// Absolute channel (`@tenant~name`) the file is created in.
	channel: Option<String>,
	/// `as: "managed"` routes the new file into the hidden per-tenant managed folder.
	/// Mirrors the `?as=managed` query param on the blob upload endpoint.
	#[serde(rename = "as")]
	as_kind: Option<String>,
	/// Hand cross-context creation: fileId from the source context to reference.
	/// When present, the new row in the destination tenant points to a file owned
	/// by another tenant; together with `source_id_tag`.
	#[serde(rename = "sourceFileId")]
	source_file_id: Option<String>,
	/// Hand cross-context creation: owner idTag of the source content.
	#[serde(rename = "sourceIdTag")]
	source_id_tag: Option<String>,
}

impl PostFileRequest {
	fn effective_parent_id(&self) -> ClResult<Option<String>> {
		resolve_managed_parent(self.as_kind.as_deref(), self.parent_id.as_deref())
	}
}

async fn handle_post_image(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	_content_type: &str,
	bytes: &[u8],
	preset: &preset::FilePreset,
) -> ClResult<serde_json::Value> {
	let result = image::generate_image_variants(app, tn_id, f_id, bytes, preset).await?;

	let mut data = json!({
		"fileId": format!("@{}", f_id),
		"dim": [result.dim.0, result.dim.1]
	});
	if let Some(thumb_id) = result.thumbnail_variant_id {
		data["thumbnailVariantId"] = serde_json::Value::String(thumb_id);
	}
	Ok(data)
}

/// Handle SVG upload - sanitize, rasterize thumbnail, and store
async fn handle_post_svg(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	bytes: &[u8],
	orig_variant_id: &str,
	preset: &preset::FilePreset,
) -> ClResult<serde_json::Value> {
	// 1. Sanitize SVG
	let sanitized = svg::sanitize_svg(bytes)?;
	info!("SVG sanitized: {} -> {} bytes", bytes.len(), sanitized.len());

	// 2. Parse dimensions from sanitized SVG
	let (orig_width, orig_height) = svg::parse_svg_dimensions(&sanitized)?;
	info!("SVG dimensions: {}x{}", orig_width, orig_height);

	// 3. Read format settings for thumbnail
	let thumbnail_format_str = app
		.settings
		.get_string(tn_id, "file.thumbnail_format")
		.await
		.unwrap_or_else(|_| "webp".to_string());
	let thumbnail_format: image::ImageFormat =
		thumbnail_format_str.parse().unwrap_or(image::ImageFormat::Webp);

	// 4. Store sanitized SVG as vis.sd (SVG scales infinitely, no need for separate "orig")
	// Note: We use vis.sd because:
	// - Apps typically request vis.sd first, then fall back to vis.hd/orig
	// - SVG is vector-based, any variant serves as highest quality
	// - Database PRIMARY KEY (f_id, variant_id, tn_id) prevents two variants with same blob
	let sd_variant_id = if preset.store_original {
		store::create_blob_buf(app, tn_id, &sanitized, blob_adapter::CreateBlobOptions::default())
			.await?
	} else {
		hasher::hash("b", &sanitized)
	};

	// Create vis.sd variant with sanitized SVG
	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: sd_variant_id.as_ref(),
				variant: "vis.sd",
				format: "svg",
				resolution: (orig_width, orig_height),
				size: sanitized.len() as u64,
				available: preset.store_original,
				global: false,
				duration: None,
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	// 6. Determine thumbnail variant
	let thumbnail_variant = preset.thumbnail_variant.as_deref().unwrap_or("vis.tn");
	let thumbnail_tier = preset::get_image_tier(thumbnail_variant);
	let tn_format = thumbnail_tier.and_then(|t| t.format).unwrap_or(thumbnail_format);
	let tn_max_dim = thumbnail_tier.map_or(256, |t| t.max_dim);

	// 7. Rasterize SVG for thumbnail (synchronous)
	let resized_tn = svg::rasterize_svg_sync(&sanitized, tn_format, (tn_max_dim, tn_max_dim))?;

	let thumbnail_variant_id = store::create_blob_buf(
		app,
		tn_id,
		&resized_tn.bytes,
		blob_adapter::CreateBlobOptions::default(),
	)
	.await?;

	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: thumbnail_variant_id.as_ref(),
				variant: thumbnail_variant,
				format: tn_format.as_ref(),
				resolution: (resized_tn.width, resized_tn.height),
				size: resized_tn.bytes.len() as u64,
				available: true,
				global: false,
				duration: None,
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	info!(
		"SVG thumbnail created: {}x{} ({} bytes)",
		resized_tn.width,
		resized_tn.height,
		resized_tn.bytes.len()
	);

	// Record an `orig` variant keyed by the ORIGINAL bytes hash so identical
	// re-uploads dedup at create_file (same path as raster/video).
	//
	// When `store_original` is set we persist the original (unsanitized) bytes as
	// a blob and mark the variant `available: true`. Serving the original is safe:
	// `serve_file` gives EVERY image/svg+xml response, whatever the variant, CSP `sandbox;
	// default-src 'none'; …` and `nosniff`, so an original SVG cannot execute scripts.
	// When `store_original` is false the row is `available: false` (dedup key only, no blob).
	//
	// Collision guard: when sanitization is byte-stable (`sanitized == bytes`),
	// `orig_variant_id` equals `sd_variant_id` and the PRIMARY KEY
	// (f_id, variant_id, tn_id) cannot hold two variant rows for one blob. In that
	// case we skip the `orig` insert — the `vis.sd` row (stored when
	// `store_original`) already preserves the original bytes. This leaves a
	// residual dedup gap for byte-identical sanitizations (rare: the sanitizer
	// normally re-serializes and changes the bytes).
	if orig_variant_id == sd_variant_id.as_ref() {
		debug!(
			"SVG original is byte-identical to vis.sd ({}); skipping orig variant insert",
			orig_variant_id
		);
	} else {
		if preset.store_original {
			let stored_orig_id = store::create_blob_buf(
				app,
				tn_id,
				bytes,
				blob_adapter::CreateBlobOptions::default(),
			)
			.await?;
			debug_assert_eq!(stored_orig_id.as_ref(), orig_variant_id);
		}

		app.meta_adapter
			.create_file_variant(
				tn_id,
				f_id,
				meta_adapter::FileVariant {
					variant_id: orig_variant_id,
					variant: "orig",
					format: "svg",
					resolution: (orig_width, orig_height),
					size: bytes.len() as u64,
					available: preset.store_original,
					global: false,
					duration: None,
					bitrate: None,
					page_count: None,
				},
			)
			.await?;
	}

	// 8. Schedule FileIdGeneratorTask (no additional variant tasks needed)
	app.scheduler
		.task(FileIdGeneratorTask::new(tn_id, f_id))
		.key(format!("{},{}", tn_id, f_id))
		.schedule()
		.await?;

	Ok(json!({
		"fileId": format!("@{}", f_id),
		"thumbnailVariantId": thumbnail_variant_id,
		"dim": [orig_width, orig_height]
	}))
}

/// Handle video upload - assumes body has already been streamed to `temp_path`
/// and probed; always records the orig variant row so re-uploads dedup at
/// `create_file` next time around.
#[expect(clippy::too_many_arguments, reason = "video pipeline carries pre-computed inputs")]
async fn handle_post_video_stream(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	content_type: &str,
	temp_path: &Path,
	resolution: (u32, u32),
	duration: f64,
	orig_blob_id: &str,
	blob_stored: bool,
	total_size: u64,
	preset: &preset::FilePreset,
) -> ClResult<serde_json::Value> {
	info!("Video info: duration={:.2}s, resolution={}x{}", duration, resolution.0, resolution.1);

	// Read max_generate_variant setting
	let max_quality_str = app
		.settings
		.get_string(tn_id, "file.max_generate_variant")
		.await
		.unwrap_or_else(|_| "hd".to_string());
	let max_quality =
		variant::parse_quality(&max_quality_str).unwrap_or(variant::VariantQuality::High);

	// Always record the orig variant row so future re-uploads of identical
	// content hit the dedup path in create_file. `available` reflects whether
	// the blob bytes exist on disk for this tenant.
	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: orig_blob_id,
				variant: "orig",
				format: format_from_content_type(content_type).unwrap_or("mp4"),
				resolution,
				size: total_size,
				available: blob_stored,
				global: false,
				duration: Some(duration),
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	// 4. Extract thumbnail synchronously (like images)
	// `.jpg`: ffmpeg picks the encoder from the extension.
	let frame_path = scratch::scratch_path(&app.opts.tmp_dir, "frame", ".jpg")?;

	// Calculate smart seek time (10% of duration, min 3s for long videos)
	let seek_time = if duration > 10.0 {
		(duration * 0.1).max(3.0).min(duration - 1.0)
	} else if duration > 1.0 {
		duration / 2.0
	} else {
		0.0
	};

	// Extract frame using FFmpeg, on the worker pool rather than the request task
	let (src, dst) = (temp_path.to_path_buf(), frame_path.clone());
	app.worker
		.try_run(move || ffmpeg::FFmpeg::extract_frame(&src, &dst, seek_time))
		.await
		.map_err(|e| Error::Internal(format!("thumbnail extraction failed: {}", e)))?;

	// Read frame and resize to thumbnail (keep frame file for other vis.* variants)
	let frame_bytes = tokio::fs::read(&frame_path).await?;

	let thumbnail_result =
		image::resize_image(app.clone(), frame_bytes, image::ImageFormat::Webp, (256, 256))
			.await
			.map_err(|e| Error::Internal(format!("thumbnail resize failed: {}", e)))?;

	// Store thumbnail blob
	let thumbnail_variant_id = store::create_blob_buf(
		app,
		tn_id,
		&thumbnail_result.bytes,
		blob_adapter::CreateBlobOptions::default(),
	)
	.await?;

	// Create thumbnail variant record
	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: &thumbnail_variant_id,
				variant: "vis.tn",
				format: "webp",
				resolution: (thumbnail_result.width, thumbnail_result.height),
				size: thumbnail_result.bytes.len() as u64,
				available: true,
				global: false,
				duration: None,
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	info!(
		"Video thumbnail extracted: {}x{} ({} bytes)",
		thumbnail_result.width,
		thumbnail_result.height,
		thumbnail_result.bytes.len()
	);

	// 5. Create tasks based on preset (async)
	let mut task_ids = Vec::new();

	// 5a. Create visual variants from extracted frame (sized frames approach)
	for variant_name in &preset.image_variants {
		if variant_name == "vis.tn" {
			continue; // Already created thumbnail synchronously
		}
		// Skip variants exceeding max_generate_variant setting
		if let Some(parsed) = variant::Variant::parse(variant_name)
			&& parsed.quality > max_quality
		{
			continue;
		}
		if let Some(tier) = get_image_tier(variant_name) {
			let task = ImageResizerTask::new(
				tn_id,
				f_id,
				frame_path.clone(),
				variant_name.clone(),
				image::ImageFormat::Webp,
				(tier.max_dim, tier.max_dim),
			);
			task_ids.push(app.scheduler.add(task).await?);
		}
	}

	// 5b. Create video transcode tasks
	for variant_name in &preset.video_variants {
		// Skip variants exceeding max_generate_variant setting
		if let Some(parsed) = variant::Variant::parse(variant_name)
			&& parsed.quality > max_quality
		{
			continue;
		}
		if let Some(tier) = get_video_tier(variant_name) {
			let task = VideoTranscoderTask::new(
				tn_id,
				f_id,
				temp_path.to_owned(),
				variant_name.as_str(),
				tier.max_dim,
				tier.bitrate,
			);
			task_ids.push(app.scheduler.add(task).await?);
		}
	}

	// 6. Optionally extract audio
	if preset.extract_audio {
		for variant_name in &preset.audio_variants {
			// Skip variants exceeding max_generate_variant setting
			if let Some(parsed) = variant::Variant::parse(variant_name)
				&& parsed.quality > max_quality
			{
				continue;
			}
			if let Some(tier) = get_audio_tier(variant_name) {
				let task = AudioExtractorTask::new(
					tn_id,
					f_id,
					temp_path.to_owned(),
					variant_name.as_str(),
					tier.bitrate,
				);
				task_ids.push(app.scheduler.add(task).await?);
			}
		}
	}

	// 7. Create FileIdGeneratorTask depending on transcode tasks
	let mut builder = app
		.scheduler
		.task(FileIdGeneratorTask::new(tn_id, f_id))
		.key(format!("{},{}", tn_id, f_id));
	if !task_ids.is_empty() {
		builder = builder.depend_on(task_ids);
	}
	builder.schedule().await?;

	Ok(json!({
		"fileId": format!("@{}", f_id),
		"duration": duration,
		"resolution": [resolution.0, resolution.1],
		"thumbnailVariantId": thumbnail_variant_id
	}))
}

/// Handle audio upload - assumes body has already been streamed to `temp_path`
/// and probed; always records the orig variant row.
#[expect(clippy::too_many_arguments, reason = "audio pipeline carries pre-computed inputs")]
async fn handle_post_audio_stream(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	content_type: &str,
	temp_path: &Path,
	duration: f64,
	orig_blob_id: &str,
	blob_stored: bool,
	total_size: u64,
	preset: &preset::FilePreset,
) -> ClResult<serde_json::Value> {
	info!("Audio info: duration={:.2}s", duration);

	// Read max_generate_variant setting
	let max_quality_str = app
		.settings
		.get_string(tn_id, "file.max_generate_variant")
		.await
		.unwrap_or_else(|_| "hd".to_string());
	let max_quality =
		variant::parse_quality(&max_quality_str).unwrap_or(variant::VariantQuality::High);

	// Always record the orig variant row.
	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: orig_blob_id,
				variant: "orig",
				format: format_from_content_type(content_type).unwrap_or("mp3"),
				resolution: (0, 0),
				size: total_size,
				available: blob_stored,
				global: false,
				duration: Some(duration),
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	// 4. Create AudioExtractorTask for each variant
	let mut task_ids = Vec::new();
	for variant_name in &preset.audio_variants {
		// Skip variants exceeding max_generate_variant setting
		if let Some(parsed) = variant::Variant::parse(variant_name)
			&& parsed.quality > max_quality
		{
			continue;
		}
		if let Some(tier) = get_audio_tier(variant_name) {
			let task = AudioExtractorTask::new(
				tn_id,
				f_id,
				temp_path.to_owned(),
				variant_name.as_str(),
				tier.bitrate,
			);
			task_ids.push(app.scheduler.add(task).await?);
		}
	}

	// 5. Create FileIdGeneratorTask
	let mut builder = app
		.scheduler
		.task(FileIdGeneratorTask::new(tn_id, f_id))
		.key(format!("{},{}", tn_id, f_id));
	if !task_ids.is_empty() {
		builder = builder.depend_on(task_ids);
	}
	builder.schedule().await?;

	Ok(json!({
		"fileId": format!("@{}", f_id),
		"duration": duration
	}))
}

/// Handle PDF upload - in-memory processing (PDFs are typically smaller)
async fn handle_post_pdf(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	bytes: &[u8],
) -> ClResult<serde_json::Value> {
	// 1. Store original blob
	let orig_blob_id =
		store::create_blob_buf(app, tn_id, bytes, blob_adapter::CreateBlobOptions::default())
			.await?;

	// 2. Write to temp file for thumbnail generation
	// Guarded before the write, so every exit removes it.
	let temp = TempFileGuard::scratch(&app.opts.tmp_dir, "pdf", "")?;
	tokio::fs::write(temp.path(), bytes).await?;

	// 3. Generate thumbnail synchronously (so vis.tn is available immediately)
	let pdf_result =
		pdf::generate_pdf_thumbnail_variant(app, tn_id, f_id, temp.path(), 256).await?;
	drop(temp);

	// 4. Create doc.orig variant with page count (now known from PDF info)
	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: &orig_blob_id,
				variant: "orig",
				format: "pdf",
				resolution: (0, 0),
				size: bytes.len() as u64,
				available: true,
				global: false,
				duration: None,
				bitrate: None,
				page_count: Some(pdf_result.page_count),
			},
		)
		.await?;

	// 5. Create FileIdGeneratorTask (no dependencies needed)
	app.scheduler
		.task(FileIdGeneratorTask::new(tn_id, f_id))
		.key(format!("{},{}", tn_id, f_id))
		.schedule()
		.await?;

	Ok(json!({
		"fileId": format!("@{}", f_id),
		"thumbnailVariantId": pdf_result.variant_id
	}))
}

/// Handle raw file upload - assumes body has already been streamed to `temp_path`
/// with hash known; stores blob bytes (no re-hash) and records orig variant.
async fn handle_post_raw_stream(
	app: &App,
	tn_id: types::TnId,
	f_id: u64,
	content_type: &str,
	temp_path: &Path,
	orig_blob_id: &str,
	total_size: u64,
) -> ClResult<serde_json::Value> {
	// Persist blob bytes from the temp file (hash already in scope).
	app.blob_adapter
		.create_blob_from_path(
			tn_id,
			orig_blob_id,
			temp_path,
			&blob_adapter::CreateBlobOptions::default(),
		)
		.await?;

	// Determine format from content-type or use generic extension
	let format = format_from_content_type(content_type).unwrap_or("bin");

	app.meta_adapter
		.create_file_variant(
			tn_id,
			f_id,
			meta_adapter::FileVariant {
				variant_id: orig_blob_id,
				variant: "orig",
				format,
				resolution: (0, 0),
				size: total_size,
				available: true,
				global: false,
				duration: None,
				bitrate: None,
				page_count: None,
			},
		)
		.await?;

	// Clean up temp file
	let _ = tokio::fs::remove_file(temp_path).await;

	// Create FileIdGeneratorTask (no variants, just the original)
	app.scheduler
		.task(FileIdGeneratorTask::new(tn_id, f_id))
		.key(format!("{},{}", tn_id, f_id))
		.schedule()
		.await?;

	Ok(json!({"fileId": format!("@{}", f_id)}))
}

/// POST /api/files - File creation for non-blob types (CRDT, RTDB, etc.)
/// Accepts JSON body with metadata:
/// {
///   "fileType": "CRDT" | "RTDB" | etc.,
///   "createdAt": optional timestamp,
///   "tags": optional comma-separated tags
/// }
/// Validate an upload-time channel: a channel of this tenant that the uploader can enter.
pub(crate) async fn resolve_upload_channel(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	channel: Option<&str>,
) -> ClResult<Option<Box<str>>> {
	let Some(channel) = channel else {
		return Ok(None);
	};
	let name = channel
		.strip_prefix('@')
		.and_then(|c| c.strip_prefix(tenant_id_tag))
		.and_then(|c| c.strip_prefix('~'))
		.filter(|n| cloudillo_types::validation::validate_channel_name(n))
		.ok_or_else(|| Error::ValidationError("channel must be a channel of this tenant".into()))?;
	match app.meta_adapter.read_channel(tn_id, name).await {
		Err(Error::NotFound) => return Err(Error::ValidationError("unknown channel".into())),
		r => r?,
	};
	let enterable = cloudillo_core::channels::enterable_channels(
		app,
		tn_id,
		tenant_id_tag,
		&auth.id_tag,
		&auth.roles,
		auth.hat.is_some(),
	)
	.await?;
	if enterable.is_some_and(|set| !set.iter().any(|c| c.as_ref() == channel)) {
		return Err(Error::PermissionDenied);
	}
	Ok(Some(channel.into()))
}

/// The drive a new child lands in. Under a real parent folder it is that folder's channel:
/// the caller needs Write on the folder, an explicit differing `channel` is a 400, and the
/// inherited room must pass [`resolve_upload_channel`] (a folder-scoped token is a deliberate
/// handoff the room does not gate). At the root it is the explicit `channel`, validated the same
/// way, or the main drive. A caller whose key has a drive entry gets no handoff, and the landing
/// drive must be scoped — except under a real parent when the key also has file roots: the
/// parent's own Write check (a W root it is in, or a W drive) already vouched for it.
pub(crate) async fn resolve_child_channel(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	parent_id: Option<&str>,
	channel: Option<&str>,
) -> ClResult<Option<Box<str>>> {
	let set = auth.scope.as_deref().and_then(types::ScopeSet::parse);
	let channel =
		resolve_child_channel_in(app, tn_id, tenant_id_tag, auth, parent_id, channel).await?;
	let real_parent = parent_id.is_some_and(|p| !is_terminal_parent(p) && p != ROOT_PARENT_ID);
	match set {
		Some(set)
			if set.has_drives()
				&& !(real_parent && set.file_roots().next().is_some())
				// At a drive root nothing vouched for the landing drive: it must be writable.
				// Under a real parent `resolve_placement` already checked W on the parent.
				&& !file_access::drive_level(&set, channel.as_deref(), tenant_id_tag)
					.is_some_and(|l| real_parent || l.can_write()) =>
		{
			Err(Error::PermissionDenied)
		}
		_ => Ok(channel),
	}
}

/// [`resolve_child_channel`] before its drive-scope check.
async fn resolve_child_channel_in(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	parent_id: Option<&str>,
	channel: Option<&str>,
) -> ClResult<Option<Box<str>>> {
	let Some(parent_id) = parent_id.filter(|p| !is_terminal_parent(p) && *p != ROOT_PARENT_ID)
	else {
		return resolve_upload_channel(app, tn_id, tenant_id_tag, auth, channel).await;
	};
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	let parent =
		file_access::resolve_placement(app, tn_id, parent_id, &ctx, AccessLevel::Write).await?;
	if !parent.access_level.can_write() {
		return Err(Error::PermissionDenied);
	}
	let inherited = parent.file_view.channel;
	if channel.is_some_and(|c| inherited.as_deref() != Some(c)) {
		return Err(Error::ValidationError("channel must match the parent folder's drive".into()));
	}
	if auth.scope.is_some() && !file_access::has_drive_entry(auth.scope.as_deref()) {
		return Ok(inherited);
	}
	resolve_upload_channel(app, tn_id, tenant_id_tag, auth, inherited.as_deref()).await
}

/// A new document-tree part under `root_id`: the root must be a top-level file the caller may
/// write. Returns the root entry's drive, which the part joins — tree scopes reach only parts in
/// the root's drive. Missing and unreadable answer the same 404; readable but not writable is 403,
/// and so is a file kept by a conversion, even for its owner.
async fn check_tree_root(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &cloudillo_types::auth_adapter::AuthCtx,
	root_id: &str,
) -> ClResult<Option<Box<str>>> {
	let ctx = file_access::FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	let root = file_access::check_file_access(app, tn_id, root_id, &ctx, None).await.map_err(
		|e| match e {
			file_access::FileAccessError::AccessDenied => Error::NotFound,
			e => Error::from(e),
		},
	)?;
	if !root.access_level.can_write() || root.file_view.kept_for.is_some() {
		return Err(Error::PermissionDenied);
	}
	if root.file_view.root_id.is_some() {
		return Err(Error::ValidationError(
			"root_id must reference a top-level file (not a file that itself has a root_id)".into(),
		));
	}
	// The tree is keyed by content id, which a reference does not hold here.
	if root.file_view.upstream_tag.is_some() {
		return Err(Error::ValidationError("root_id must reference local content".into()));
	}
	Ok(root.file_view.channel)
}

pub async fn post_file(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	JsonBody(req): JsonBody<PostFileRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::FileView>>)> {
	info!("POST /api/files - Creating file with fileType={}", req.file_tp);

	// Scope check first: cross-context placements have no `root_id`, so a
	// scoped token (share link, scope `file:<id>:W`) cannot create them — and a
	// scoped token creating a normal new file is bounded to the scoped root or,
	// for folder share links, to the scoped folder's subtree.
	let dir_cache = app.ext::<DirCache>()?;
	file_access::check_scope_allows_create_in(
		&app.meta_adapter,
		dir_cache,
		tn_id,
		&tenant_id_tag,
		auth.scope.as_deref(),
		req.effective_parent_id()?.as_deref(),
		req.root_id.as_deref(),
	)
	.await?;
	reject_trashed_parent(&app, tn_id, req.effective_parent_id()?.as_deref()).await?;
	let channel = resolve_child_channel(
		&app,
		tn_id,
		&tenant_id_tag,
		&auth,
		req.effective_parent_id()?.as_deref(),
		req.channel.as_deref(),
	)
	.await?;

	// Cross-context creation (Hand verbs: Pin / Place) routes through a dedicated
	// branch before the normal new-blob path. Triggered by the presence of
	// `sourceFileId` + `sourceIdTag`.
	if let (Some(source_file_id), Some(source_id_tag)) =
		(req.source_file_id.as_deref(), req.source_id_tag.as_deref())
	{
		return post_file_cross_context(
			app,
			tn_id,
			auth,
			&req,
			source_file_id,
			source_id_tag,
			&tenant_id_tag,
			channel,
		)
		.await;
	}

	// Generate file_id
	let file_id = utils::random_id()?;

	let channel = match req.root_id.as_deref() {
		Some(root_id) => check_tree_root(&app, tn_id, &tenant_id_tag, &auth, root_id).await?,
		None => channel,
	};

	// Default visibility to 'C' (Connected) for community tenants
	let tenant_meta = app.meta_adapter.read_tenant(tn_id).await?;
	let visibility = match req.visibility {
		Some(v) => Some(v),
		None if matches!(tenant_meta.typ, meta_adapter::ProfileType::Community) => Some('C'),
		None => None,
	};

	let content_type = req.content_type.clone().unwrap_or_else(|| "application/json".to_string());
	let created = app
		.meta_adapter
		.create_file(
			tn_id,
			meta_adapter::CreateFile {
				preset: Some("standard".into()),
				orig_variant_id: Some(file_id.clone().into()),
				file_id: Some(file_id.clone().into()),
				parent_id: req.effective_parent_id()?.map(Into::into),
				root_id: req.root_id.map(Into::into),
				owner_tag: Some(auth.id_tag.clone()),
				saved_by: auth.holder_tag().map(Into::into),
				saved_via: saved_via(&auth),
				content_type: content_type.into(),
				file_name: req.file_name.clone().unwrap_or_else(|| "file".into()).into(),
				file_tp: Some(req.file_tp.clone().into()),
				created_at: req.created_at.map(Into::into),
				tags: req.tags.as_ref().map(|s| s.split(',').map(Into::into).collect()),
				visibility,
				channel,
				status: Some(meta_adapter::FileStatus::Active),
				..Default::default()
			},
		)
		.await?;

	info!("Created file metadata for fileType={} by {}", req.file_tp, auth.id_tag);
	cloudillo_core::search_index_file(&app, tn_id, &file_id);
	if req.file_tp == "FLDR" {
		crate::notify_files_changed(&app, tn_id, &[&created.entry_id]).await;
	}

	let view = read_created(&app, tn_id, &created.entry_id, &auth.id_tag).await?;
	Ok((StatusCode::CREATED, Json(ApiResponse::new(view))))
}

/// Fetch a `FileView` for `source_file_id` from the peer that owns `source_id_tag`,
/// translating peer errors into the typed cross-context error codes. The proxy-token
/// exchange already gates access: 403 → caller has no share grant on the source,
/// 404/410 → source row gone or never existed, network/parse → source unreachable.
async fn fetch_source_file_view(
	app: &App,
	tn_id: types::TnId,
	source_id_tag: &str,
	source_file_id: &str,
) -> ClResult<meta_adapter::FileView> {
	let envelope: types::ApiResponse<meta_adapter::FileView> = app
		.request
		.get(tn_id, source_id_tag, &format!("/files/{}/metadata", source_file_id))
		.await
		.map_err(|e| match e {
			Error::NotFound | Error::Gone => Error::FileSourceNotFound,
			Error::PermissionDenied => Error::FileSourceForbidden,
			// Peer-side 4xx/429/5xx (see `Request::status_error`) are the source's problem.
			Error::NetworkError(_) | Error::ServiceUnavailable(_) | Error::ValidationError(_) => {
				Error::FileSourceUnreachable
			}
			Error::Parse => Error::Internal("source returned malformed metadata".into()),
			other => other,
		})?;
	Ok(envelope.data)
}

/// Combine source-supplied tags with caller-supplied tags into the initial tag
/// set for a cross-context placement. Caller tags layer on top of source tags
/// (intent: "also tag it locally with these") and duplicates are skipped.
fn merge_cross_context_tags(
	source_tags: Option<&[Box<str>]>,
	req_tags: Option<&str>,
) -> Option<Vec<Box<str>>> {
	let source: Option<Vec<Box<str>>> = source_tags.map(|t| {
		t.iter()
			.map(|s| s.as_ref().trim())
			.filter(|s| !s.is_empty())
			.map(Box::<str>::from)
			.collect()
	});
	let extra: Option<Vec<Box<str>>> = req_tags.map(|s| {
		s.split(',')
			.map(str::trim)
			.filter(|s| !s.is_empty())
			.map(Box::<str>::from)
			.collect()
	});
	match (source, extra) {
		(None, None) => None,
		(Some(t), None) | (None, Some(t)) => (!t.is_empty()).then_some(t),
		(Some(mut a), Some(b)) => {
			for tag in b {
				if !a.iter().any(|existing| existing.as_ref() == tag.as_ref()) {
					a.push(tag);
				}
			}
			(!a.is_empty()).then_some(a)
		}
	}
}

/// Resolve the initial visibility for a cross-context placement. `override_`
/// (from the request body) wins; otherwise community tenants default to `'C'`
/// (Connected) and personal tenants to NULL (Direct, kept out of directory
/// listings).
async fn default_cross_context_visibility(
	app: &App,
	tn_id: types::TnId,
	override_: Option<char>,
) -> ClResult<Option<char>> {
	if let Some(v) = override_ {
		return Ok(Some(v));
	}
	let dest_tenant = app.meta_adapter.read_tenant(tn_id).await?;
	Ok(matches!(dest_tenant.typ, meta_adapter::ProfileType::Community).then_some('C'))
}

/// Cross-context file creation (Hand: Pin / Place verbs).
///
/// Step 2 of the Hand flow; FSHR creation on the source is a prior, separate
/// frontend call. Creates a new row in the destination tenant (`tn_id`) that
/// references content owned by another tenant (`source_id_tag`). The
/// destination row's `upstream_tag` is the canonical source, never the
/// caller and never the destination.
///
/// Source file metadata is fetched via the inter-node HTTP API; this handler
/// never touches the source tenant's adapters.
#[expect(clippy::too_many_arguments, reason = "file processing requires multiple parameters")]
async fn post_file_cross_context(
	app: App,
	tn_id: types::TnId,
	auth: cloudillo_types::auth_adapter::AuthCtx,
	req: &PostFileRequest,
	source_file_id: &str,
	source_id_tag: &str,
	tenant_id_tag: &str,
	channel: Option<Box<str>>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::FileView>>)> {
	// The tenant's own content is never a reference: it would shadow local bytes.
	if utils::normalize_id_tag(source_id_tag) == utils::normalize_id_tag(tenant_id_tag) {
		return Err(Error::PermissionDenied);
	}
	info!(
		"POST /api/files cross-context: source={}@{} -> dest tn_id={}",
		source_file_id, source_id_tag, tn_id.0
	);

	// (Reminder: in Cloudillo each user is a separate tenant, so a tenant-
	// scoped proxy token authenticates the calling user.)
	let source_view = fetch_source_file_view(&app, tn_id, source_id_tag, source_file_id).await?;

	// Cycle reject: source must be owned by source_id_tag itself, not be a
	// cross-tenant placement of yet another tenant's file.
	//
	// WIRE COMPATIBILITY — blind against a pre-rename peer. `FileView`'s JSON keys changed
	// meaning: the old `owner` (the upstream node) is now `upstream`, and the old `creator`
	// (the local record owner) is now `owner`. A peer on the old build therefore sends the
	// upstream node under `owner`, `upstream` deserialises to `None`, and this check passes —
	// so a pin of a pin is accepted during a mixed-version window.
	//
	// A serde `alias` cannot fix this: `owner` is a live key with a *different* meaning on
	// both sides, and aliasing `creator` onto `owner` makes an old peer's payload (which
	// carries both) fail outright with a duplicate-field error. A real shim needs an
	// unambiguous version tell on the wire — an always-serialized `upstream` (present as
	// `null`), or an explicit format marker — read by a custom `Deserialize`.
	// Required before any node ships to a network running the old build.
	let source_upstream =
		source_view.upstream.as_ref().map_or(source_id_tag, |o| o.id_tag.as_ref());
	if source_upstream != source_id_tag {
		return Err(Error::FileCycleRejected);
	}
	// The source's id must not name local content, nor a reference from another upstream.
	super::management::check_reference_subject(&app, tn_id, source_file_id, source_id_tag).await?;

	// Idempotency is per reference `(ref_file_id, upstream_tag)`: a reference never links local
	// content, so local entries of the same id play no part. `list_content_entries` yields live
	// entries only; every entry with an upstream is a reference.
	let parent_id_resolved = req.effective_parent_id()?;
	let entries = app.meta_adapter.list_content_entries(tn_id, source_file_id).await?;
	if let Some(existing) = entries.iter().find(|e| {
		e.upstream_tag.as_deref() == Some(source_id_tag)
			&& e.parent_id.as_deref() != Some(MANAGED_PARENT_ID)
	}) {
		// Same upstream, different parent: already placed in this context. The frontend
		// offers "go to existing location", so a 409 with the existing parent is sufficient.
		if existing.parent_id.as_deref() != parent_id_resolved.as_deref() {
			info!(file_id = %source_file_id, parent = ?existing.parent_id, "already placed");
			return Err(Error::FileAlreadyPlaced {
				existing_parent_id: existing.parent_id.as_deref().map(str::to_owned),
			});
		}
		info!("Idempotent cross-context create: returning existing row");
		let view = app
			.meta_adapter
			.read_file_with_user_data(tn_id, &existing.entry_id, &auth.id_tag)
			.await?
			.ok_or_else(|| Error::Internal("idempotent row vanished".into()))?;
		return Ok((StatusCode::OK, Json(ApiResponse::new(view))));
	}

	let visibility = default_cross_context_visibility(&app, tn_id, req.visibility).await?;

	let content_type: Box<str> = source_view
		.content_type
		.clone()
		.unwrap_or_else(|| "application/octet-stream".into());

	// Initial row state must match what the first `refresh_file` would write,
	// so the visible state doesn't flip between Pin/Place and the very next
	// refresh. Copy `tags`, `preset`, `x` from the source view; request-
	// supplied tags layer on top of source tags rather than replacing them.
	let combined_tags = merge_cross_context_tags(source_view.tags.as_deref(), req.tags.as_deref());

	let created = app
		.meta_adapter
		.create_file(
			tn_id,
			cloudillo_types::meta_adapter::CreateFile {
				file_id: Some(source_file_id.into()),
				upstream_tag: Some(source_id_tag.into()),
				owner_tag: Some(auth.id_tag.clone()),
				content_type,
				file_name: source_view.file_name.clone(),
				file_tp: source_view.file_tp.clone(),
				parent_id: parent_id_resolved.map(Into::into),
				channel,
				preset: source_view.preset.clone(),
				tags: combined_tags,
				x: source_view.x.clone(),
				status: Some(cloudillo_types::meta_adapter::FileStatus::Active),
				visibility,
				..Default::default()
			},
		)
		.await?;
	let entry_id = created.entry_id;
	cloudillo_core::search_index_file(&app, tn_id, &entry_id);

	// Seed the caller's cached access_level so the response carries the eye
	// badge without a follow-up `/refresh` round-trip. Mirrors what FSHR
	// on_accept does on the recipient side and what `refresh_file` writes on
	// subsequent reconciliations.
	let access_patch: Patch<char> = match source_view.access_level {
		Some(lv) => match lv.to_perm_char() {
			Some(ch) => Patch::Value(ch),
			None => Patch::Null,
		},
		None => Patch::Undefined,
	};
	if !access_patch.is_undefined() {
		// Best-effort: a failure here just means the eye badge will appear
		// on the next list/refresh rather than this response.
		if let Err(e) = app
			.meta_adapter
			.update_file_user_data(
				tn_id,
				&auth.id_tag,
				&entry_id,
				Patch::Undefined,
				Patch::Undefined,
				access_patch,
			)
			.await
		{
			tracing::warn!("cross-context create: failed to seed cached access_level: {}", e);
		}
	}

	let view = read_created(&app, tn_id, &entry_id, &auth.id_tag).await?;
	Ok((StatusCode::CREATED, Json(ApiResponse::new(view))))
}

/// Wrapper around `FileView` that adds a non-sticky `refreshStatus` hint for
/// transient outcomes (e.g. network failure). The hint lives only in the
/// response — it is never persisted — so it disappears on the next successful
/// refresh. `view` flattens onto the wire, so callers that ignore the hint
/// see exactly the same shape as `GET /files/{id}/metadata`.
#[derive(Debug, Serialize)]
pub struct RefreshResponse {
	#[serde(flatten)]
	view: meta_adapter::FileView,
	#[serde(rename = "refreshStatus", skip_serializing_if = "Option::is_none")]
	refresh_status: Option<&'static str>,
}

/// POST /api/files/{id}/refresh
///
/// Reconciles a cross-context file row with its source. Frontend calls this
/// when it detects an inconsistency (broken thumbnail, 404 on blob, stale
/// access). The response body wraps the destination `FileView` (same shape as
/// `GET /files/{id}/metadata`) plus an optional `refreshStatus` hint for
/// transient outcomes.
///
/// Outcomes:
/// - 200 + cleared tombstone → source responded; if caller is the row's
///   owner we sync `file_name` / `content_type` / `file_tp` / `tags` / `x`
///   onto the reference entry and clear any prior `broken_*`. Non-owners get a
///   per-user-only refresh (shared row state is left untouched). The cached
///   `access_level` is written only when the caller is the tenant: the source
///   is queried as the tenant, so its level is the tenant's.
/// - 200 + `broken_reason = 'deleted'` → source returned 404/410. Owner-only.
/// - 200 + `broken_reason = 'revoked'` → source returned 403. Owner-only;
///   the tenant's cached `access_level` is cleared, the shared tombstone is
///   left alone for non-owners.
/// - 200 + `refreshStatus = "unreachable"` → transient network/parse failure.
///   No row mutation: the response returns whatever was already on disk.
///   The hint is non-sticky, so a successful retry simply omits the field.
///
/// Atomicity: the handler issues up to three independent adapter writes
/// (`update_file_data`, `update_file_user_data`, then a read). Each write is
/// individually idempotent — replaying the same refresh is safe. A failure
/// between writes therefore leaves the row in a consistent point along the
/// (file_data updated? → user_data updated?) trajectory, which the next
/// refresh resolves. This is deliberate: avoiding a transaction here keeps
/// the adapter trait surface narrow.
pub async fn refresh_file(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	extract::Path(file_id): extract::Path<String>,
) -> ClResult<(StatusCode, Json<ApiResponse<RefreshResponse>>)> {
	// Anonymous callers (guest, or a delegated / share-link token) never refresh, whatever
	// their read level: it triggers an upstream fetch and writes per-user state.
	if auth.scope.is_some() || auth.id_tag.is_empty() || auth.id_tag.as_ref() == "guest" {
		return Err(Error::PermissionDenied);
	}

	// Caller must have read access to the destination row. We don't have a
	// cheap-and-direct ABAC check at the handler layer, so reuse
	// `check_file_access` (the same gate that
	// `GET /metadata` uses for authed callers).
	let ctx = file_access::FileAccessCtx::from_auth(Some(&auth), &tenant_id_tag);
	let existing = file_access::check_file_access(&app, tn_id, &file_id, &ctx, None)
		.await
		.map_err(Error::from)?
		.file_view;
	// Refresh addresses one placement: a content id may name a local entry and a reference at
	// once, so only the entry id is unambiguous.
	if *existing.entry_id != *file_id {
		return Err(Error::ValidationError("refresh requires the entry id".into()));
	}
	let entry_id = existing.entry_id.clone();

	// Refresh only makes sense for references (Pin / Place / FSHR) — entries that originate here,
	// verified mirrors included, have no upstream to fetch. Every entry with a set `upstream_tag`
	// is a reference; the owner may be a local member, so the owner is the wrong test. The
	// upstream knows the content id (`existing.file_id` = `ref_file_id`), never our entry id.
	let upstream_tag = match existing.upstream.as_ref() {
		Some(o) => o.id_tag.as_ref(),
		None => {
			return Err(Error::ValidationError(
				"refresh is only valid for cross-context (hand-pinned) files".into(),
			));
		}
	};

	// Only the row's owner may write shared row state (file_name,
	// content_type, tags, x, broken_*). Non-owners with read access
	// cannot toggle the tombstone or overwrite shared fields for everyone.
	//
	// The **raw** column, not the resolved `owner`: on an FSHR-accepted row `owner_tag` is NULL
	// and `FileView::owner` falls back to the tenant, which on a personal tenant is the recipient
	// themselves. Same rule, same reason, as `management::may_publish`.
	let is_owner = existing.owner_tag.as_deref() == Some(auth.id_tag.as_ref());

	let content_id = existing.file_id.as_deref().ok_or(Error::NotFound)?;
	let fetch: Result<types::ApiResponse<meta_adapter::FileView>, Error> = app
		.request
		.get(tn_id, upstream_tag, &format!("/files/{content_id}/metadata"))
		.await;

	let mut refresh_status: Option<&'static str> = None;

	let access_level_update: Patch<char> = match fetch {
		Ok(envelope) => {
			let source = envelope.data;
			let source_access_level = source.access_level;
			if is_owner {
				// Refresh is reconciliation, not authoritative replacement: a
				// source omitting a field means "no information, preserve
				// local" (Patch::Undefined). A source that wants to clear a
				// field must send explicit null (handled via Patch::Null
				// where serde maps to Option). For tags, an empty list is the
				// source's way to clear; that maps to Patch::Null.
				let opts = meta_adapter::UpdateFileOptions {
					file_name: Patch::Value(source.file_name.to_string()),
					content_type: match source.content_type.as_deref() {
						Some(c) => Patch::Value(c.to_string()),
						None => Patch::Undefined,
					},
					file_tp: match source.file_tp.as_deref() {
						Some(s) => Patch::Value(s.to_string()),
						None => Patch::Undefined,
					},
					tags: match source.tags.as_deref() {
						Some(t) => {
							let cleaned: Vec<String> = t
								.iter()
								.map(|s| s.as_ref().trim().to_string())
								.filter(|s| !s.is_empty())
								.collect();
							if cleaned.is_empty() { Patch::Null } else { Patch::Value(cleaned) }
						}
						None => Patch::Undefined,
					},
					x: match &source.x {
						Some(v) => Patch::Value(v.clone()),
						None => Patch::Undefined,
					},
					broken: Patch::Null,
					..Default::default()
				};
				// Writes this reference's own `ref_*` fields; no local content row is touched.
				app.meta_adapter.update_file_data(tn_id, &entry_id, &opts).await?;
				crate::management::invalidate_dir_cache(&app, tn_id, &entry_id);
				// `file_name`, `content_type` and `tags` all reach the index.
				cloudillo_core::search_index_file(&app, tn_id, &entry_id);
			}
			// Source server populated access_level → cache it; otherwise preserve
			// whatever we already had (older peer servers may omit the field).
			match source_access_level {
				Some(lv) => match lv.to_perm_char() {
					Some(ch) => Patch::Value(ch),
					None => Patch::Null, // source says "no access" — clear cache
				},
				None => Patch::Undefined,
			}
		}
		Err(Error::NotFound | Error::Gone) => {
			if is_owner {
				let opts = meta_adapter::UpdateFileOptions {
					broken: Patch::Value(meta_adapter::BrokenReason::Deleted),
					..Default::default()
				};
				app.meta_adapter.update_file_data(tn_id, &entry_id, &opts).await?;
			}
			Patch::Null // file gone — clear cached badge for this user
		}
		Err(Error::PermissionDenied) => {
			if is_owner {
				let opts = meta_adapter::UpdateFileOptions {
					broken: Patch::Value(meta_adapter::BrokenReason::Revoked),
					..Default::default()
				};
				app.meta_adapter.update_file_data(tn_id, &entry_id, &opts).await?;
			}
			Patch::Null // caller's grant revoked — clear their cached badge
		}
		// `ServiceUnavailable` / `ValidationError` are the peer's 429/503 and 400/413.
		Err(
			Error::NetworkError(_)
			| Error::Timeout
			| Error::ServiceUnavailable(_)
			| Error::ValidationError(_),
		) => {
			// Transient: don't mutate the row at all. A single hiccup on the
			// source server must not flip the tombstone — that's a sticky
			// signal reserved for authoritative source responses. Surface the
			// failure to the UI via `refreshStatus` so it can show a
			// non-sticky banner that disappears on success.
			refresh_status = Some("unreachable");
			Patch::Undefined
		}
		Err(Error::Parse) => {
			// Malformed peer response is a permanent bug on the source side,
			// not a transient condition. Bubble it up as an internal error
			// rather than the tombstone-clear / unreachable banner UX.
			return Err(Error::Internal("source returned malformed metadata".into()));
		}
		Err(other) => return Err(other),
	};

	// Persist the source-reported access_level decision (skipped on transient
	// failure via Patch::Undefined). Subsequent list responses read this back
	// via the file_user_data JOIN, so the eye badge survives reloads instead
	// of being recomputed from stale FSHR actions.
	//
	// The upstream fetch runs as the tenant, so the level it reports is the tenant's standing.
	// Cache it only for the tenant itself; on a community a member's row must not inherit it.
	let is_tenant = ctx.user_id_tag == ctx.tenant_id_tag;
	if is_tenant && !access_level_update.is_undefined() {
		app.meta_adapter
			.update_file_user_data(
				tn_id,
				&auth.id_tag,
				&entry_id,
				Patch::Undefined, // pinned
				Patch::Undefined, // starred
				access_level_update,
			)
			.await?;
	}

	let mut view = app
		.meta_adapter
		.read_file_with_user_data(tn_id, &entry_id, &auth.id_tag)
		.await?
		.ok_or(Error::NotFound)?;
	// Mirror the persisted user_data.access_level onto the top-level field so the
	// immediate response matches what subsequent list calls will return.
	view.access_level = view.user_data.as_ref().and_then(|u| u.access_level);
	let body = RefreshResponse { view, refresh_status };
	Ok((StatusCode::OK, Json(ApiResponse::new(body))))
}

/// Blob upload response: the entry's `FileView` (its `fileId` is the pending `@<f_id>` until
/// the content id is computed; image dimensions are in `x.dim`) plus the upload-only
/// `thumbnailVariantId`. `existed` marks a dedup hit (200, no new entry).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadResponse {
	#[serde(flatten)]
	pub file: meta_adapter::FileView,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub thumbnail_variant_id: Option<String>,
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub existed: bool,
}

/// Most blob ids one `POST /api/files/{id}/blob-check` may ask about.
const BLOB_CHECK_MAX_IDS: usize = 500;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobCheckRequest {
	blob_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobCheckHit {
	blob_id: Box<str>,
	/// Entry id of the matching file (`FileView.id`).
	id: Box<str>,
}

#[derive(Serialize)]
pub struct BlobCheckResponse {
	known: Vec<BlobCheckHit>,
}

/// `POST /api/files/{id}/blob-check`: which of `blobIds` already exist (as an `orig` variant)
/// somewhere in folder `id`'s subtree, so a client skips re-uploading them.
///
/// Scoped callers (device key, folder share link) are bounded to their scope like an
/// upload; unscoped ones must be the tenant itself, so visitors cannot probe for hashes.
pub async fn post_blob_check(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	extract::Path(parent_id): extract::Path<String>,
	JsonBody(req): JsonBody<BlobCheckRequest>,
) -> ClResult<Json<ApiResponse<BlobCheckResponse>>> {
	if req.blob_ids.len() > BLOB_CHECK_MAX_IDS {
		return Err(Error::InvalidField {
			field: "blobIds",
			message: format!("at most {BLOB_CHECK_MAX_IDS} ids per request"),
		});
	}
	// A drive entry narrows the unscoped rule: the subject must be the tenant itself.
	let drive = file_access::has_drive_entry(auth.scope.as_deref());
	if drive {
		abac::require_tenant_self(
			&file_access::unscoped_auth(&auth),
			&tenant_id_tag,
			"blob-check",
		)?;
	} else if auth.scope.is_none() {
		abac::require_tenant_self(&auth, &tenant_id_tag, "blob-check")?;
	}
	let dir_cache = app.ext::<DirCache>()?;
	file_access::check_scope_allows_create_in(
		&app.meta_adapter,
		dir_cache,
		tn_id,
		&tenant_id_tag,
		auth.scope.as_deref(),
		Some(&parent_id),
		None,
	)
	.await?;

	// Channel gate like a recursive scoped listing: rooms the caller may enter, plus the
	// browsed folder's own room. The tenant itself (unscoped or drive-scoped) is never gated.
	let rooms = if auth.scope.is_some() && !drive {
		let rooms = cloudillo_core::channels::reader_enterable_channels(
			&app,
			tn_id,
			&tenant_id_tag,
			Some(&auth),
			&auth.id_tag,
			&auth.roles,
		)
		.await?;
		match rooms {
			Some(mut rooms) => {
				// An id naming several entries has no single room to let through.
				let parent = match app.meta_adapter.read_file(tn_id, &parent_id).await {
					Err(Error::Conflict(_)) => None,
					r => r?,
				};
				if let Some(channel) = parent.and_then(|f| f.channel) {
					rooms.push(channel);
				}
				Some(rooms)
			}
			None => None,
		}
	} else {
		None
	};

	let ids: Vec<&str> = req.blob_ids.iter().map(String::as_str).collect();
	let known = app
		.meta_adapter
		.find_files_by_orig_blob(tn_id, &parent_id, &ids, rooms.as_deref())
		.await?
		.into_iter()
		.map(|(blob_id, id)| BlobCheckHit { blob_id, id })
		.collect();
	Ok(Json(ApiResponse::new(BlobCheckResponse { known })))
}

/// Default and hard max page size of `GET /api/file-changes`.
const CHANGES_DEFAULT_LIMIT: u32 = 500;
const CHANGES_MAX_LIMIT: u32 = 1000;
/// How far a fresh `GET /api/file-changes` (no `after`) reads back before `since`. `updated_at`
/// is stamped before the write commits, so a row can land behind a cursor already handed out;
/// re-reading a recent window catches writes that commit late. One committed more than this
/// after it was stamped can still be missed.
// 10s rewind window; per-tenant change_seq column if late commits ever exceed it
const CHANGES_REWIND_SECS: i64 = 10;

#[derive(Deserialize)]
pub struct FileChangesQuery {
	/// A folder entry id, `__root__` (the main drive) or `~{room}` (that room's drive).
	root: String,
	/// Unix seconds, inclusive.
	since: i64,
	/// Entry id of the previous page's last row (`next`): the keyset tie-break at `since`.
	after: Option<String>,
	limit: Option<u32>,
}

/// A changed entry inside the root that the caller may read, in its current state.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileChangeRow {
	#[serde(flatten)]
	view: meta_adapter::FileView,
	updated_at: types::Timestamp,
}

/// An entry the caller may read that left its view of the root: moved out, another drive,
/// trashed or tombstoned. Carries nothing but its id and change time. Entries the caller cannot
/// read get no marker at all.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileChangeGone {
	id: Box<str>,
	updated_at: types::Timestamp,
	gone: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum FileChange {
	Row(Box<FileChangeRow>),
	Gone(FileChangeGone),
}

#[derive(Serialize)]
pub struct FileChangesResponse {
	changes: Vec<FileChange>,
	/// The last returned row's `updatedAt` (the request's `since` when none came back).
	cursor: types::Timestamp,
	/// The last returned row's id when more rows follow; page on with `since=cursor&after=next`.
	next: Option<Box<str>>,
}

/// What a change feed is bounded to.
enum ChangesRoot {
	/// A folder (entry id): its subtree, the folder's own row included.
	Folder(Box<str>),
	/// The main drive: rows with no channel.
	MainDrive,
	/// A room's drive (absolute channel `@tenant~name`).
	Room(Box<str>),
}

/// `GET /api/file-changes?root=&since=[&after=][&limit=]`: entries changed since `since`
/// (inclusive), in `(updatedAt, id)` order. A row inside `root` the caller may read comes in
/// full, plus `updatedAt`. A row outside it, trashed or tombstoned comes as
/// `{ id, updatedAt, gone: true }` only when the caller may read that entry itself; every other
/// row is left out. So an entry moved somewhere the caller cannot read leaves a stale row on the
/// client until it re-lists — accepted, the feed never names entries the caller cannot see.
/// `410` when a purged tombstone is newer than `since` (it missed a deletion): the client must
/// re-list.
///
/// A fresh request (no `after`) re-reads [`CHANGES_REWIND_SECS`] before `since`, so rows may
/// repeat; clients dedupe by id.
///
/// Real callers only: guests, share links and via-embed tokens, and credentials naming the
/// tenant without being it are refused. A scoped caller (`file:` API key) may follow only its
/// scope root folder or a folder inside it, at level ≥ R; `__root__` and rooms are refused to it. A
/// drive-scoped caller follows a scoped drive (`__root__` / `~name`) or a folder inside one;
/// `*` is never a feed root.
pub async fn get_file_changes(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Query(q): Query<FileChangesQuery>,
) -> ClResult<Json<ApiResponse<FileChangesResponse>>> {
	let scope = auth.scope.as_deref();
	// Drive entries narrow the unscoped subject: its gates run on the unscoped form.
	let drives = scope.and_then(types::ScopeSet::parse).filter(types::ScopeSet::has_drives);
	let unscoped = drives.as_ref().map(|_| file_access::unscoped_auth(&auth));
	let gate_auth = unscoped.as_ref().unwrap_or(&auth);
	// Share links and via-embed tokens name no holder: refused. A folder key is confined to its
	// own folder below; an unscoped credential naming the tenant without being it (`idp_` key)
	// is refused here.
	if auth.id_tag.is_empty()
		|| auth.id_tag.as_ref() == "guest"
		|| !gate_auth.names_holder()
		|| (gate_auth.scope.is_none()
			&& abac::names_tenant_without_being_it(gate_auth, &tenant_id_tag))
	{
		return Err(Error::PermissionDenied);
	}
	if q.root == "*" {
		return Err(Error::ValidationError("root must be one drive or folder".into()));
	}
	if let Some(set) = &drives {
		let drive_root = if q.root == ROOT_PARENT_ID {
			Some(None)
		} else {
			q.root
				.strip_prefix('~')
				.map(|name| Some(cloudillo_core::channels::absolute_channel(&tenant_id_tag, name)))
		};
		if drive_root
			.is_some_and(|c| file_access::drive_level(set, c.as_deref(), &tenant_id_tag).is_none())
		{
			return Err(Error::PermissionDenied);
		}
	}
	let ctx = file_access::FileAccessCtx::from_auth(Some(&auth), &tenant_id_tag);

	// A folder-scoped caller follows only its own folder: the scope root or a folder inside it.
	let root = if scope.is_some()
		&& drives.is_none()
		&& (q.root == ROOT_PARENT_ID || q.root.starts_with('~'))
	{
		return Err(Error::PermissionDenied);
	} else if q.root == ROOT_PARENT_ID {
		ChangesRoot::MainDrive
	} else if let Some(name) = q.root.strip_prefix('~') {
		if !cloudillo_types::validation::validate_channel_name(name) {
			return Err(Error::ValidationError("invalid room name".into()));
		}
		app.meta_adapter.read_channel(tn_id, name).await?;
		let channel = cloudillo_core::channels::absolute_channel(&tenant_id_tag, name);
		let rooms = cloudillo_core::channels::reader_enterable_channels(
			&app,
			tn_id,
			&tenant_id_tag,
			Some(gate_auth),
			&auth.id_tag,
			&auth.roles,
		)
		.await?;
		if rooms.is_some_and(|rooms| !rooms.contains(&channel)) {
			return Err(Error::PermissionDenied);
		}
		ChangesRoot::Room(channel)
	} else {
		let root = file_access::check_file_access(&app, tn_id, &q.root, &ctx, None)
			.await
			.map_err(Error::from)?;
		file_access::require_entry_id(&root.file_view, &q.root)?;
		if !root.access_level.can_read() {
			return Err(Error::PermissionDenied);
		}
		// Not just any folder the scope rung reaches (an `'F'` share link): inside a file root,
		// or in a scoped drive (any drive entry).
		if let Some(scope) = scope
			&& !drives.as_ref().is_some_and(|set| {
				file_access::drive_level(set, root.file_view.channel.as_deref(), &tenant_id_tag)
					.is_some()
			}) && !file_access::within_scope_folder(&app, tn_id, scope, &root.file_view.entry_id)
			.await?
		{
			return Err(Error::PermissionDenied);
		}
		if root.file_view.file_tp.as_deref() != Some("FLDR") {
			return Err(Error::ValidationError("root must be a folder".into()));
		}
		ChangesRoot::Folder(root.file_view.entry_id)
	};

	let limit = q.limit.unwrap_or(CHANGES_DEFAULT_LIMIT).clamp(1, CHANGES_MAX_LIMIT);
	let since = types::Timestamp(q.since);
	// A continuation page keeps the exact keyset so paging always advances: rewinding every
	// page would loop forever on a 10s window holding more than `limit` rows.
	let query_since = if q.after.is_some() {
		since
	} else {
		types::Timestamp(q.since.saturating_sub(CHANGES_REWIND_SECS))
	};
	let page = app
		.meta_adapter
		.list_entry_changes(tn_id, query_since, q.after.as_deref(), limit + 1)
		.await?;
	// `since` is inclusive and the client may not have seen every row of that second's tie
	// group, so an equal cursor may have missed a tombstone purged at that second.
	// may cost a spurious re-list when a live row shares the purge second
	if page.purged_at.is_some_and(|purged_at| since <= purged_at) {
		return Err(Error::Gone);
	}
	let mut rows = page.rows;
	let next = if rows.len() > limit as usize {
		rows.truncate(limit as usize);
		rows.last().map(|r| r.view.entry_id.clone())
	} else {
		None
	};
	let cursor = rows.last().map_or(since, |r| r.updated_at);

	let dir_cache = app.ext::<DirCache>()?;
	let mut changes = Vec::with_capacity(rows.len());
	// a parent-chain walk and an access check per row (1000 rows max, folders
	// memoized in DirCache); batch them if the feed shows up in profiles.
	for row in rows {
		let id = row.view.entry_id.clone();
		let updated_at = row.updated_at;
		match visible_change(&app, tn_id, dir_cache, &root, &ctx, row.view).await? {
			Visible::Row(view) => {
				changes.push(FileChange::Row(Box::new(FileChangeRow { view: *view, updated_at })));
			}
			Visible::Gone => {
				changes.push(FileChange::Gone(FileChangeGone { id, updated_at, gone: true }));
			}
			Visible::Skip => {}
		}
	}
	Ok(Json(ApiResponse::new(FileChangesResponse { changes, cursor, next })))
}

/// How one changed row reaches a change-feed caller.
enum Visible {
	Row(Box<meta_adapter::FileView>),
	Gone,
	Skip,
}

/// `view` as the caller sees it inside `root` ([`Visible::Row`]: the single-entry gate
/// `GET /api/files/{id}` applies, [`file_access::admitted`]). A row outside the root, trashed or
/// tombstoned is [`Visible::Gone`] only when the caller may read the entry itself
/// ([`file_access::readable_ignoring_lifecycle`]); anything else is [`Visible::Skip`], so the
/// feed never names entries the caller cannot see.
async fn visible_change(
	app: &App,
	tn_id: TnId,
	dir_cache: &DirCache,
	root: &ChangesRoot,
	ctx: &file_access::FileAccessCtx<'_>,
	view: meta_adapter::FileView,
) -> ClResult<Visible> {
	let gone_or_skip = async |view: &meta_adapter::FileView| {
		if file_access::readable_ignoring_lifecycle(app, tn_id, view, ctx).await {
			Visible::Gone
		} else {
			Visible::Skip
		}
	};
	if view.parent_id.as_deref() == Some(TRASH_PARENT_ID)
		|| matches!(view.status, meta_adapter::FileStatus::Deleted)
	{
		return Ok(gone_or_skip(&view).await);
	}
	let inside = match root {
		ChangesRoot::Folder(root_id) => {
			// A document-tree part stands behind its root (as in `file_access::in_trash`). A
			// trashed ancestor ends the walk at `__trash__`, so trashed rows are outside.
			let probe = view.root_id.as_deref().unwrap_or(&view.entry_id);
			probe == root_id.as_ref()
				|| match file_access::is_descendant_of(
					&app.meta_adapter,
					dir_cache,
					tn_id,
					probe,
					root_id,
				)
				.await
				{
					Ok(inside) => inside,
					// A content id naming several entries has no single place.
					Err(Error::Conflict(_)) => false,
					Err(e) => return Err(e),
				}
		}
		ChangesRoot::MainDrive => {
			view.channel.is_none() && !file_access::in_trash(app, tn_id, &view).await?
		}
		ChangesRoot::Room(channel) => {
			view.channel.as_deref() == Some(channel.as_ref())
				&& !file_access::in_trash(app, tn_id, &view).await?
		}
	};
	if !inside {
		return Ok(gone_or_skip(&view).await);
	}
	match file_access::admitted(app, tn_id, vec![view], ctx, None).await {
		Ok(mut admitted) => Ok(admitted.pop().filter(|(_, level)| level.can_read()).map_or(
			Visible::Skip,
			|(mut view, level)| {
				view.access_level = Some(level);
				Visible::Row(Box::new(view))
			},
		)),
		// Inside the root but hidden by the lifecycle gate (pending, trashed ancestor).
		Err(Error::NotFound) => Ok(Visible::Skip),
		Err(e) => Err(e),
	}
}

async fn build_dedup_response(
	app: &App,
	tn_id: types::TnId,
	id_tag: &str,
	entry_id: &str,
) -> ClResult<(StatusCode, Json<ApiResponse<UploadResponse>>)> {
	info!("Dedup hit: entry_id={}", entry_id);
	app.meta_adapter.record_file_access(tn_id, id_tag, entry_id).await?;

	let file = app.meta_adapter.read_file(tn_id, entry_id).await?.ok_or(Error::NotFound)?;
	let response = UploadResponse { file, thumbnail_variant_id: None, existed: true };
	Ok((StatusCode::OK, Json(ApiResponse::new(response))))
}

/// The body of a `201 Created` for a new entry: the freshly written row, re-read with the
/// caller's user data.
pub(crate) async fn read_created(
	app: &App,
	tn_id: TnId,
	entry_id: &str,
	id_tag: &str,
) -> ClResult<meta_adapter::FileView> {
	app.meta_adapter
		.read_file_with_user_data(tn_id, entry_id, id_tag)
		.await?
		.ok_or_else(|| Error::Internal("freshly created row missing".into()))
}

/// The entry a `PUT /api/files/{id}/content` upload replaces the content of.
struct PendingReplace<'a> {
	entry_id: &'a str,
	expected_file_id: &'a str,
	/// `None` when the caller is not its `id_tag` (share link, via-embed: `!names_holder()`)
	replaced_by: Option<&'a str>,
	/// Bytes; a larger old content is not kept in history.
	max_history_size: u64,
}

/// Attach an upload's content: `(entry_id, Some(f_id))` for new content, `None` on a dedup hit.
/// Without `replace` this creates the entry; with it, pending content for that entry (never a
/// dedup hit: finalize merges identical content later).
async fn attach_upload(
	app: &App,
	tn_id: TnId,
	replace: Option<&PendingReplace<'_>>,
	opts: meta_adapter::CreateFile,
) -> ClResult<(Box<str>, Option<u64>)> {
	if let Some(r) = replace {
		let f_id = app
			.meta_adapter
			.create_pending_replace(
				tn_id,
				r.entry_id,
				r.expected_file_id,
				opts,
				r.replaced_by,
				r.max_history_size,
			)
			.await?;
		return Ok((r.entry_id.into(), Some(f_id)));
	}
	let created = app.meta_adapter.create_file(tn_id, opts).await?;
	let f_id = match created.file_id {
		meta_adapter::FileId::FId(f_id) => Some(f_id),
		meta_adapter::FileId::FileId(_) => None,
	};
	Ok((created.entry_id, f_id))
}

#[expect(clippy::too_many_arguments, reason = "file processing requires multiple parameters")]
pub async fn post_file_blob(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	extract::Path(preset_name): extract::Path<String>,
	Query(query): Query<PostFileQuery>,
	header: axum::http::HeaderMap,
	body: Body,
) -> ClResult<(StatusCode, Json<ApiResponse<UploadResponse>>)> {
	let file_name = match query.name.as_deref().map(str::trim) {
		Some(name) if !name.is_empty() => name.to_owned(),
		_ => {
			return Err(Error::InvalidField {
				field: "name",
				message: "name query parameter is required".into(),
			});
		}
	};

	// Scope check: scoped tokens can only create children under the scoped root,
	// or — for folder share links — anywhere within the scoped folder's subtree.
	let dir_cache = app.ext::<DirCache>()?;
	file_access::check_scope_allows_create_in(
		&app.meta_adapter,
		dir_cache,
		tn_id,
		&tenant_id_tag,
		auth.scope.as_deref(),
		query.effective_parent_id()?.as_deref(),
		query.root_id.as_deref(),
	)
	.await?;
	reject_trashed_parent(&app, tn_id, query.effective_parent_id()?.as_deref()).await?;

	info!(
		"post_file_blob: preset={}, root_id={:?}, parent_id={:?}",
		preset_name, query.root_id, query.parent_id
	);

	let channel = resolve_child_channel(
		&app,
		tn_id,
		&tenant_id_tag,
		&auth,
		query.effective_parent_id()?.as_deref(),
		query.channel.as_deref(),
	)
	.await?;

	// Default visibility to 'C' (Connected) for community tenants
	let tenant_meta = app.meta_adapter.read_tenant(tn_id).await?;
	let visibility = match query.visibility {
		Some(v) => Some(v),
		None if matches!(tenant_meta.typ, meta_adapter::ProfileType::Community) => Some('C'),
		None => None,
	};

	let channel = match query.root_id.as_deref() {
		Some(root_id) => check_tree_root(&app, tn_id, &tenant_id_tag, &auth, root_id).await?,
		None => channel,
	};

	// Resolve purpose preset or profile; unknown names are a 400
	let preset = preset::resolve(&app, tn_id, &preset_name).await?;

	let base = meta_adapter::CreateFile {
		preset: Some(preset_name.into()),
		owner_tag: Some(auth.id_tag.clone()),
		saved_by: auth.holder_tag().map(Into::into),
		saved_via: saved_via(&auth),
		file_name: file_name.into(),
		file_tp: Some("BLOB".into()),
		created_at: query.created_at.map(Into::into),
		tags: query.tags.as_ref().map(|t| t.iter().map(|s| s.as_str().into()).collect()),
		root_id: query.root_id.clone().map(Into::into),
		parent_id: query.effective_parent_id()?.map(Into::into),
		visibility,
		channel,
		..Default::default()
	};
	let (entry_id, created) =
		store_blob_upload(&app, tn_id, preset, &header, body, base, None).await?;
	let Some((_, data)) = created else {
		return build_dedup_response(&app, tn_id, &auth.id_tag, &entry_id).await;
	};
	let thumbnail_variant_id =
		data.get("thumbnailVariantId").and_then(|v| v.as_str()).map(Into::into);
	let file = read_created(&app, tn_id, &entry_id, &auth.id_tag).await?;
	let response = UploadResponse { file, thumbnail_variant_id, existed: false };
	Ok((StatusCode::CREATED, Json(ApiResponse::new(response))))
}

/// The shared body of a blob upload (`post_file_blob`, `put_file_content`): media class
/// against `preset`, size caps, quota, then the per-class handler for the attached content.
///
/// `base` carries everything but the content fields; `base.preset` is the stored profile name
/// (`site` turns on container validation). Returns the entry id and `Some((f_id, handler
/// data))` for new content, `None` on a dedup hit.
async fn store_blob_upload(
	app: &App,
	tn_id: TnId,
	mut preset: preset::FilePreset,
	headers: &HeaderMap,
	body: Body,
	mut base: meta_adapter::CreateFile,
	replace: Option<&PendingReplace<'_>>,
) -> ClResult<(Box<str>, Option<(u64, serde_json::Value)>)> {
	// Max file size constants (in MiB, using binary units)
	const BYTES_PER_MIB: usize = 1_048_576; // 1024 * 1024
	const DEFAULT_MAX_SIZE_MIB: i64 = 50;
	const DEFAULT_MAX_STREAMING_SIZE_MIB: i64 = 100;

	let content_type = headers
		.get(header::CONTENT_TYPE)
		.and_then(|v| v.to_str().ok())
		.unwrap_or("application/octet-stream");
	base.content_type = content_type.into();
	let is_site = base.preset.as_deref() == Some("site");

	// Map content-type to media class
	let media_class = VariantClass::from_content_type(content_type);

	// Validate against preset's allowed classes
	let media_class = match media_class {
		Some(class) if preset.allowed_media_classes.contains(&class) => class,
		Some(class) => {
			return Err(Error::ValidationError(format!(
				"preset '{}' does not allow {} uploads",
				preset.name, class
			)));
		}
		None if preset.allowed_media_classes.contains(&VariantClass::Raw) => VariantClass::Raw,
		None => return Err(Error::ValidationError("unsupported media type".into())),
	};

	// Documents and raw files have no generated variants to fall back on
	if matches!(media_class, VariantClass::Document | VariantClass::Raw) {
		preset.store_original = true;
	}

	info!("Media class: {:?} (content_type={})", media_class, content_type);

	let max_size_mib = app
		.settings
		.get_int(tn_id, "file.max_file_size_mb")
		.await
		.unwrap_or(DEFAULT_MAX_SIZE_MIB)
		.max(1); // Ensure at least 1 MiB

	let max_size_bytes = usize::try_from(max_size_mib).unwrap_or(50) * BYTES_PER_MIB;

	let max_streaming_mib = app
		.settings
		.get_int(tn_id, "file.max_streaming_file_size_mb")
		.await
		.unwrap_or(DEFAULT_MAX_STREAMING_SIZE_MIB)
		.max(1);
	let max_streaming_bytes =
		u64::try_from(max_streaming_mib).unwrap_or(100) * BYTES_PER_MIB as u64;

	// Storage quota (`limits.max_storage_gb`, GiB) over the tenant's own blob store. This
	// pre-check on the declared Content-Length (0 when chunked) is advisory; each arm below
	// re-checks with the real size once the body is read, which is authoritative.
	// Derived variants are not counted ahead, so usage can overshoot by their size;
	// reserve an estimate per preset if that ever matters.
	let max_storage_gb = app.settings.get_int(tn_id, "limits.max_storage_gb").await.unwrap_or(100);
	let quota_bytes = u64::try_from(max_storage_gb).unwrap_or(0).saturating_mul(1 << 30);
	let incoming = headers
		.get(header::CONTENT_LENGTH)
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.parse::<u64>().ok())
		.unwrap_or(0);
	let used = app.meta_adapter.get_storage_usage(tn_id).await?;
	check_quota(tn_id, used, incoming, quota_bytes)?;

	// Route to handler - some need bytes (in-memory), some need streaming Body.
	// A dedup hit returns the existing entry; a streamed arm's TempFileGuard drops the temp file.
	let (entry_id, f_id, data) = match media_class {
		// In-memory processing (small files)
		VariantClass::Visual => {
			let bytes = read_capped(body, max_size_bytes).await?;
			let orig_variant_id = hasher::hash("b", &bytes);
			let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
			let stored = app.meta_adapter.is_variant_referenced(tn_id, &orig_variant_id).await?;
			check_quota(tn_id, used, if stored { 0 } else { len }, quota_bytes)?;
			info!("Content id: {} ({} bytes)", orig_variant_id, bytes.len());

			// Detect if this is an SVG (check content-type or content itself)
			let is_svg = content_type == "image/svg+xml"
				|| (content_type == "application/octet-stream" && svg::is_svg(&bytes));

			// Get dimensions - SVG uses different parsing
			let dim = if is_svg {
				svg::parse_svg_dimensions(&bytes)?
			} else {
				image::get_image_dimensions(&bytes).await?
			};
			info!("Image dimensions: {}/{} (SVG: {})", dim.0, dim.1, is_svg);

			let opts = meta_adapter::CreateFile {
				orig_variant_id: Some(orig_variant_id.clone()),
				content_type: if is_svg { "image/svg+xml".into() } else { content_type.into() },
				x: Some(json!({ "dim": dim })),
				..base
			};
			let (entry_id, f_id) = attach_upload(app, tn_id, replace, opts).await?;
			let Some(f_id) = f_id else {
				return Ok((entry_id, None));
			};
			// Route to SVG or raster image handler
			let data = if is_svg {
				handle_post_svg(app, tn_id, f_id, &bytes, &orig_variant_id, &preset).await?
			} else {
				handle_post_image(app, tn_id, f_id, content_type, &bytes, &preset).await?
			};
			(entry_id, f_id, data)
		}

		VariantClass::Document => {
			let bytes = read_capped(body, max_size_bytes).await?;
			let orig_variant_id = hasher::hash("b", &bytes);
			let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
			let stored = app.meta_adapter.is_variant_referenced(tn_id, &orig_variant_id).await?;
			check_quota(tn_id, used, if stored { 0 } else { len }, quota_bytes)?;
			info!("Content id: {} ({} bytes)", orig_variant_id, bytes.len());

			let opts = meta_adapter::CreateFile { orig_variant_id: Some(orig_variant_id), ..base };
			let (entry_id, f_id) = attach_upload(app, tn_id, replace, opts).await?;
			let Some(f_id) = f_id else {
				return Ok((entry_id, None));
			};
			(entry_id, f_id, handle_post_pdf(app, tn_id, f_id, &bytes).await?)
		}

		// Streaming to disk (large files) - stream first so we know the orig
		// blob hash, then call create_file with `orig_variant_id` set so the
		// existing dedup branch in the meta adapter catches re-uploads.
		VariantClass::Video => {
			// Guarded before the write, so a failed stream leaves nothing behind.
			let mut temp_guard = TempFileGuard::scratch(&app.opts.tmp_dir, "upload_pending", "")?;
			let temp_path = temp_guard.path().to_path_buf();
			let (total_size, orig_blob_id) =
				stream_body_to_file(body, &temp_path, max_streaming_bytes).await?;
			let stored = app.meta_adapter.is_variant_referenced(tn_id, &orig_blob_id).await?;
			check_quota(tn_id, used, if stored { 0 } else { total_size }, quota_bytes)?;
			info!(
				"Video upload streamed to {:?}, size: {} bytes, content id: {}",
				temp_path, total_size, orig_blob_id
			);

			let probe_path = temp_path.clone();
			let media_info = app
				.worker
				.try_run(move || ffmpeg::FFmpeg::probe(&probe_path))
				.await
				// Not rewrapped: a tool refusal (503) or timeout keeps its own status.
				.inspect_err(|e| warn!("ffprobe failed: {}", e))?;
			let resolution = media_info.video_resolution().unwrap_or((0, 0));
			let duration = media_info.duration;

			let blob_stored =
				app.settings.get_bool(tn_id, "file.store_original_vid").await.unwrap_or(false);
			if blob_stored {
				app.blob_adapter
					.create_blob_from_path(
						tn_id,
						&orig_blob_id,
						&temp_path,
						&blob_adapter::CreateBlobOptions::default(),
					)
					.await?;
			}

			let opts =
				meta_adapter::CreateFile { orig_variant_id: Some(orig_blob_id.clone()), ..base };
			let (entry_id, f_id) = attach_upload(app, tn_id, replace, opts).await?;
			let Some(f_id) = f_id else {
				return Ok((entry_id, None));
			};
			// Renamed so an operator reading `ls` sees which file this is.
			let final_temp_path =
				scratch::scratch_path(&app.opts.tmp_dir, &format!("upload_{f_id}"), "")?;
			tokio::fs::rename(&temp_path, &final_temp_path).await?;
			temp_guard.replace(final_temp_path.clone());
			let data = handle_post_video_stream(
				app,
				tn_id,
				f_id,
				content_type,
				&final_temp_path,
				resolution,
				duration,
				&orig_blob_id,
				blob_stored,
				total_size,
				&preset,
			)
			.await?;
			// Transcode tasks consume the temp file; keep it past this request.
			temp_guard.keep();
			(entry_id, f_id, data)
		}

		VariantClass::Audio => {
			// Guarded before the write, so a failed stream leaves nothing behind.
			let mut temp_guard = TempFileGuard::scratch(&app.opts.tmp_dir, "upload_pending", "")?;
			let temp_path = temp_guard.path().to_path_buf();
			let (total_size, orig_blob_id) =
				stream_body_to_file(body, &temp_path, max_streaming_bytes).await?;
			let stored = app.meta_adapter.is_variant_referenced(tn_id, &orig_blob_id).await?;
			check_quota(tn_id, used, if stored { 0 } else { total_size }, quota_bytes)?;
			info!(
				"Audio upload streamed to {:?}, size: {} bytes, content id: {}",
				temp_path, total_size, orig_blob_id
			);

			let probe_path = temp_path.clone();
			let media_info = app
				.worker
				.try_run(move || ffmpeg::FFmpeg::probe(&probe_path))
				.await
				// Not rewrapped: a tool refusal (503) or timeout keeps its own status.
				.inspect_err(|e| warn!("ffprobe failed: {}", e))?;
			let duration = media_info.duration;

			let blob_stored =
				app.settings.get_bool(tn_id, "file.store_original_aud").await.unwrap_or(false);
			if blob_stored {
				app.blob_adapter
					.create_blob_from_path(
						tn_id,
						&orig_blob_id,
						&temp_path,
						&blob_adapter::CreateBlobOptions::default(),
					)
					.await?;
			}

			let opts =
				meta_adapter::CreateFile { orig_variant_id: Some(orig_blob_id.clone()), ..base };
			let (entry_id, f_id) = attach_upload(app, tn_id, replace, opts).await?;
			let Some(f_id) = f_id else {
				return Ok((entry_id, None));
			};
			// Renamed so an operator reading `ls` sees which file this is.
			let final_temp_path =
				scratch::scratch_path(&app.opts.tmp_dir, &format!("upload_{f_id}"), "")?;
			tokio::fs::rename(&temp_path, &final_temp_path).await?;
			temp_guard.replace(final_temp_path.clone());
			let data = handle_post_audio_stream(
				app,
				tn_id,
				f_id,
				content_type,
				&final_temp_path,
				duration,
				&orig_blob_id,
				blob_stored,
				total_size,
				&preset,
			)
			.await?;
			// Audio extractor task consumes the temp file; keep it past this request.
			temp_guard.keep();
			(entry_id, f_id, data)
		}

		VariantClass::Raw => {
			// Guarded before the write, so a failed stream leaves nothing behind.
			let mut temp_guard = TempFileGuard::scratch(&app.opts.tmp_dir, "upload_pending", "")?;
			let temp_path = temp_guard.path().to_path_buf();
			let (total_size, orig_blob_id) =
				stream_body_to_file(body, &temp_path, max_streaming_bytes).await?;
			let stored = app.meta_adapter.is_variant_referenced(tn_id, &orig_blob_id).await?;
			check_quota(tn_id, used, if stored { 0 } else { total_size }, quota_bytes)?;
			info!(
				"Raw upload streamed to {:?}, size: {} bytes, content id: {}",
				temp_path, total_size, orig_blob_id
			);

			// A published site's fragments are served from the tenant's own app
			// domain, under a CSP carrying `script-src 'unsafe-inline'` — so the
			// allowlist is applied here, once, before the bytes reach blob storage.
			// The guard above already owns the temp file, so a rejection cleans up.
			if is_site {
				// The upload half of the bound `open_container` enforces on the read half.
				// `max_streaming_bytes` comes from the tenant-settable
				// `file.max_streaming_file_size_mb`, so without this a tenant can raise it
				// past this ceiling and store a container that validates now and is
				// permanently unopenable later, with no message naming the size.
				if total_size > MAX_CONTAINER_BYTES {
					return Err(Error::ValidationError(
						"container exceeds the maximum readable size".into(),
					));
				}
				// Read on the worker thread, not here: the whole container is held in
				// memory to be parsed, and concurrent site uploads multiply that — it
				// belongs on the bounded pool rather than on the request task.
				let path = temp_path.clone();
				let variant_id = orig_blob_id.clone();
				app.worker
					.run_slow(move || {
						let data = std::fs::read(&path)?;
						site_html::validate_site_container(&data, &variant_id)
					})
					.await
					.map_err(|e| {
						Error::Internal(format!(
							"Worker pool failed validating the site container: {e}"
						))
					})??;
			}

			let opts =
				meta_adapter::CreateFile { orig_variant_id: Some(orig_blob_id.clone()), ..base };
			let (entry_id, f_id) = attach_upload(app, tn_id, replace, opts).await?;
			let Some(f_id) = f_id else {
				return Ok((entry_id, None));
			};
			// Renamed so an operator reading `ls` sees which file this is.
			let final_temp_path =
				scratch::scratch_path(&app.opts.tmp_dir, &format!("upload_{f_id}"), "")?;
			tokio::fs::rename(&temp_path, &final_temp_path).await?;
			temp_guard.replace(final_temp_path.clone());
			let data = handle_post_raw_stream(
				app,
				tn_id,
				f_id,
				content_type,
				&final_temp_path,
				&orig_blob_id,
				total_size,
			)
			.await?;
			// handle_post_raw_stream removed the temp file on success.
			temp_guard.keep();
			(entry_id, f_id, data)
		}
	};
	notify_quota(app, tn_id, quota_bytes).await;
	Ok((entry_id, Some((f_id, data))))
}

#[derive(Deserialize)]
pub struct PutFileContentQuery {
	/// Profile override; without it the current content's profile is reused.
	preset: Option<String>,
}

/// `PUT /api/files/{id}/content` answer: the new content is pending until processing
/// finalizes it and swaps it into the entry.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReplaceResponse {
	pub entry_id: Box<str>,
	/// `@<f_id>` of the pending content.
	pub pending_file_id: String,
}

/// `PUT /api/files/{id}/content`: replace a BLOB entry's content (raw body, `Content-Type`).
///
/// Requires write on the entry (the guard resolved it) and `If-Match: "<current contentId>"`.
/// The swap happens asynchronously at finalize; a replace that lost a race lands in the
/// entry's version history instead (adapter `apply_pending_replace`).
#[expect(clippy::too_many_arguments, reason = "axum extractors")]
pub async fn put_file_content(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	Auth(auth): Auth,
	Extension(ResolvedEntry(file)): Extension<ResolvedEntry>,
	Query(query): Query<PutFileContentQuery>,
	headers: HeaderMap,
	body: Body,
) -> ClResult<(StatusCode, Json<ApiResponse<PendingReplaceResponse>>)> {
	// A scoped caller: strictly inside its `W` folder root, or the root itself when a BLOB.
	let op = file_access::LifecycleOp::Replace;
	file_access::scope_allows_lifecycle(
		&app,
		tn_id,
		&tenant_id_tag,
		auth.scope.as_deref(),
		&file,
		op,
	)
	.await?;
	if file.file_tp.as_deref() != Some("BLOB") {
		return Err(Error::ValidationError("only BLOB content can be replaced".into()));
	}
	let if_match = headers.get(header::IF_MATCH).ok_or(Error::PreconditionRequired)?;
	// `*` takes the current content; the adapter still needs a concrete id to check against.
	let expected = match crate::version::if_match_id(if_match)? {
		// Early refusal; the adapter re-checks inside its transaction.
		Some(id) if file.file_id.as_deref() != Some(id) => return Err(Error::PreconditionFailed),
		Some(id) => id,
		None => file.file_id.as_deref().ok_or(Error::PreconditionFailed)?,
	};

	let preset = match query.preset.as_deref() {
		Some(name) => preset::resolve(&app, tn_id, name).await?,
		None => preset::resolve_stored(&app, tn_id, file.preset.as_deref()).await,
	};
	let max_mb = app.settings.get_int(tn_id, crate::settings::VERSION_MAX_SIZE_MB).await?;
	let max_history_size = u64::try_from(max_mb).unwrap_or(0).saturating_mul(1 << 20);

	let base = meta_adapter::CreateFile {
		preset: Some(preset.name.clone().into()),
		file_tp: Some("BLOB".into()),
		root_id: file.root_id.clone(),
		// Reaches `pending_replaces.saved_via`; finalize stamps it with `replaced_by`.
		saved_via: saved_via(&auth),
		..Default::default()
	};
	let replace = PendingReplace {
		entry_id: &file.entry_id,
		expected_file_id: expected,
		replaced_by: auth.holder_tag(),
		max_history_size,
	};
	let (entry_id, created) =
		store_blob_upload(&app, tn_id, preset, &headers, body, base, Some(&replace)).await?;
	let Some((f_id, _)) = created else {
		return Err(Error::Internal("pending replace attached no content".into()));
	};
	let response = PendingReplaceResponse { entry_id, pending_file_id: format!("@{f_id}") };
	Ok((StatusCode::ACCEPTED, Json(ApiResponse::new(response))))
}

/// GET /api/files/{id}/metadata
pub async fn get_file_metadata(
	OptionalAuth(maybe_auth): OptionalAuth,
	Extension(ResolvedEntry(mut file)): Extension<ResolvedEntry>,
	Extension(ResolvedLevel(level)): Extension<ResolvedLevel>,
) -> ClResult<(StatusCode, Json<ApiResponse<meta_adapter::FileView>>)> {
	// Always report the caller's effective level: clients read it for the eye badge, and a peer's
	// `POST /files/{id}/refresh` caches it. The guard resolved both, `?action=` grant included.
	// Defence in depth for anonymous callers: never expose Direct-visibility
	// metadata (owner tag, tags, x-extras) without auth. Authed callers are
	// already gated by the route-level `check_perm_file("read")` ABAC middleware.
	if maybe_auth.is_none() && file.visibility.is_none() {
		return Err(Error::NotFound);
	}
	// Map AccessLevel::None → None so we don't lie about a non-grant.
	file.access_level = match level {
		AccessLevel::None => None,
		other => Some(other),
	};
	Ok((StatusCode::OK, Json(ApiResponse::new(file))))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn stored_content_type_only_trusts_stored_for_bin_orig() {
		let ct = stored_content_type;
		assert_eq!(
			ct("orig", "bin", Some("text/markdown; charset=UTF-8")).as_deref(),
			Some("text/markdown")
		);
		assert_eq!(ct("orig", "png", Some("text/html")), None);
		assert_eq!(ct("aud.md", "opus", Some("audio/mpeg")), None);
		assert_eq!(ct("vis.tn", "bin", Some("text/markdown")), None);
		assert_eq!(ct("orig", "bin", Some("text/html\r\nX: y")), None);
		assert_eq!(ct("orig", "bin", None), None);
		assert_eq!(ct("orig", "bin", Some("multipart/x-mixed-replace")), None);
		assert_eq!(format_from_content_type("audio/opus"), Some("opus"));
	}

	#[test]
	fn serve_file_sandboxes_unknown_stored_types() -> ClResult<()> {
		let serve = |format: &str, stored: &str, range| {
			let variant = meta_adapter::FileVariant {
				variant_id: "b1~x",
				variant: "orig",
				format,
				size: 10,
				resolution: (0, 0),
				available: true,
				global: false,
				duration: None,
				bitrate: None,
				page_count: None,
			};
			serve_file(
				None,
				&variant,
				Some(stored),
				Box::pin(futures::stream::empty()),
				false,
				range,
			)
		};
		let hdr = |res: &response::Response<axum::body::Body>, name: &str| {
			res.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
		};

		for range in [None, Some((0, 4))] {
			let res = serve("bin", "text/html", range)?;
			assert_eq!(hdr(&res, "content-type").as_deref(), Some("text/html"));
			let csp = hdr(&res, "content-security-policy").unwrap_or_default();
			assert!(csp.starts_with("sandbox; default-src 'none'"), "{csp}");
			assert_eq!(hdr(&res, "x-content-type-options").as_deref(), Some("nosniff"));
			assert_eq!(hdr(&res, "content-disposition").as_deref(), Some("attachment"));
			assert_eq!(hdr(&res, "cache-control").as_deref(), Some("private, no-cache"));
			if range.is_some() {
				assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
			}
		}

		let res = serve("bin", "application/pdf; x=y", None)?;
		assert_eq!(hdr(&res, "content-type").as_deref(), Some("application/pdf"));
		assert_eq!(hdr(&res, "content-security-policy"), None);

		let res = serve("bin", "image/svg+xml", None)?;
		let csp = hdr(&res, "content-security-policy").unwrap_or_default();
		assert!(csp.starts_with("sandbox; default-src 'none'"), "{csp}");

		let res = serve("png", "text/html", None)?;
		assert_eq!(hdr(&res, "content-type").as_deref(), Some("image/png"));
		assert_eq!(hdr(&res, "content-security-policy"), None);
		Ok(())
	}

	#[test]
	fn quota_level_thresholds() {
		assert_eq!(quota_level(79, 100), None);
		assert_eq!(quota_level(80, 100), Some((80, 80)));
		assert_eq!(quota_level(96, 100), Some((95, 96)));
		assert_eq!(quota_level(5, 0), None);
	}

	#[tokio::test]
	async fn oversize_in_memory_upload_is_a_validation_error() {
		let max = 16;
		let res = read_capped(Body::from(vec![0u8; max + 1]), max).await;
		assert!(matches!(res, Err(Error::ValidationError(_))), "got {res:?}");
		let ok = read_capped(Body::from(vec![0u8; max]), max).await;
		assert!(matches!(ok, Ok(b) if b.len() == max));
	}

	#[test]
	fn post_file_takes_file_type_not_file_tp() -> Result<(), serde_json::Error> {
		assert!(serde_json::from_str::<PostFileRequest>(r#"{"fileTp":"CRDT"}"#).is_err());
		let req: PostFileRequest = serde_json::from_str(r#"{"fileType":"CRDT"}"#)?;
		assert_eq!(req.file_tp, "CRDT");
		Ok(())
	}
}

// vim: ts=4
