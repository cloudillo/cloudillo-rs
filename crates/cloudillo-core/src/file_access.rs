// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! File access level helpers
//!
//! Provides functions to determine user access levels to files based on:
//! - Scoped tokens (file:{file_id}:{R|C|W} grants Read/Comment/Write access)
//! - Ownership (the owner of a locally originating row has Admin access — write, plus share
//!   management)
//! - FSHR action grants, but only from the row's upstream source (ADMIN subtype = Admin,
//!   WRITE = Write, COMMENT = Comment, else Read)

use std::sync::Arc;

use crate::abac;
use crate::dir_cache::{DirCache, DirEntry};
use crate::prelude::*;
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::meta_adapter;
use cloudillo_types::meta_adapter::FileView;
use cloudillo_types::types::{AccessLevel, DriveTarget, ScopeSet, TokenScope};

pub use cloudillo_types::meta_adapter::MAX_PARENT_DEPTH;

/// Result of checking file access
pub struct FileAccessResult {
	pub file_view: FileView,
	pub access_level: AccessLevel,
	pub read_only: bool,
}

/// Error type for file access checks
pub enum FileAccessError {
	NotFound,
	AccessDenied,
	InternalError(String),
}

impl From<FileAccessError> for Error {
	fn from(e: FileAccessError) -> Self {
		match e {
			FileAccessError::NotFound => Error::NotFound,
			FileAccessError::AccessDenied => Error::PermissionDenied,
			FileAccessError::InternalError(m) => Error::Internal(m),
		}
	}
}

/// Whether `scope` is a valid list holding at least one drive entry
/// (`file:__root__|~name|*:{R|W}`): a key that narrows its holder rather than only granting.
/// False for no scope, a malformed list and a list of file roots only.
pub fn has_drive_entry(scope: Option<&str>) -> bool {
	scope.and_then(ScopeSet::parse).is_some_and(|set| set.has_drives())
}

/// The drive entry of `set` holding an entry in `channel` (absolute form, `None` = main drive)
/// of tenant `tenant_id_tag`. A specific drive (`__root__`, `~room`) beats `*`; at most one of
/// each can match, since a list never names the same target twice.
fn drive_match<'s>(
	set: &'s ScopeSet,
	channel: Option<&str>,
	tenant_id_tag: &str,
) -> Option<(&'s DriveTarget, AccessLevel)> {
	set.drives()
		.filter(|(drive, _)| drive.matches(channel, tenant_id_tag))
		.min_by_key(|(drive, _)| matches!(drive, DriveTarget::All))
}

/// The level cap the drive entries of `set` put on an entry in `channel`; `None` when no drive
/// entry holds that drive. See [`drive_match`] for the precedence.
pub fn drive_level(
	set: &ScopeSet,
	channel: Option<&str>,
	tenant_id_tag: &str,
) -> Option<AccessLevel> {
	drive_match(set, channel, tenant_id_tag).map(|(_, level)| level)
}

/// What a scope list decides for one entry: its most specific matching entry
/// ([`scope_resolve`]).
// Short-lived, returned once per request; boxing would change the contract for no gain.
#[allow(clippy::large_enum_variant)]
pub enum ScopeMatch {
	/// A file root covers the entry and grants `level`.
	Root { root: FileView, level: AccessLevel },
	/// No file root does, but a drive entry holds the entry's drive: the holder's own unscoped
	/// access, capped at `level`.
	Drive { drive: DriveTarget, level: AccessLevel },
	/// Outside every entry.
	None,
}

/// `auth` with its scope cleared, for a drive-scoped caller's unscoped evaluation (room gate,
/// tenant-self, impostor checks). Same id_tag, same roles: no role is ever added.
pub fn unscoped_auth(auth: &AuthCtx) -> AuthCtx {
	AuthCtx { scope: None, ..auth.clone() }
}

/// Context describing the subject requesting file access
#[derive(Clone, Copy)]
pub struct FileAccessCtx<'a> {
	pub user_id_tag: &'a str,
	pub tenant_id_tag: &'a str,
	pub user_roles: &'a [Box<str>],
	/// The subject wears a hat (`AuthCtx.hat.is_some()`), which bypasses closed-room rosters.
	pub hatted: bool,
	/// Delegated token scope (`AuthCtx.scope`). A scoped caller is scope grant + guest: the
	/// identity rungs are never evaluated for it, whatever `user_id_tag` holds (the holder's
	/// `sub`, or the tenant's own for an anonymous share-link token).
	pub scope: Option<&'a str>,
	/// [`AuthCtx::names_holder`]; false when unauthenticated.
	pub names_holder: bool,
}

impl<'a> FileAccessCtx<'a> {
	/// The subject of `auth` (`None` = unauthenticated: no identity, roles, hat or scope).
	pub fn from_auth(auth: Option<&'a AuthCtx>, tenant_id_tag: &'a str) -> Self {
		match auth {
			Some(a) => Self {
				user_id_tag: &a.id_tag,
				tenant_id_tag,
				user_roles: &a.roles,
				hatted: a.hat.is_some(),
				scope: a.scope.as_deref(),
				names_holder: a.names_holder(),
			},
			None => Self {
				user_id_tag: "",
				tenant_id_tag,
				user_roles: &[],
				hatted: false,
				scope: None,
				names_holder: false,
			},
		}
	}

	/// The subject the visibility ladder sees: a scoped caller is a guest there (scope =
	/// guest + grant), so its identity, roles and hat are stripped.
	/// The same subject with the scope cleared: how a drive scope is evaluated. A drive scope
	/// narrows the subject's own unscoped access (drive filter + level cap), never grants.
	pub fn unscoped(&self) -> Self {
		Self { scope: None, ..*self }
	}

	fn visibility_subject(&self) -> Self {
		if self.scope.is_some() {
			Self { user_id_tag: "", user_roles: &[], hatted: false, scope: None, ..*self }
		} else {
			*self
		}
	}
}

/// The object side of a file access check: which row, plus its two ownership facts.
///
/// Kept apart from [`FileAccessCtx`], which describes the *subject*: mixing the two would let a
/// caller hand in an upstream that does not belong to the row it is asking about.
#[derive(Clone, Copy)]
pub struct FileRef<'a> {
	/// Authority. A NULL `entries.owner_tag` resolves to the tenant.
	pub owner_id_tag: &'a str,
	/// Provenance, not authority. `None` means the row originates here, which is what gates the
	/// owner shortcut and role access below. Never falls back to the tenant.
	pub upstream_id_tag: Option<&'a str>,
	/// Content id: FSHR keys, attachments, document trees. `None` for a local folder.
	pub file_id: Option<&'a str>,
	/// Placement id: share entries and share-link scopes name this.
	pub entry_id: &'a str,
	/// Absolute channel (`@tenant~name`); `None` = open floor. Gates only the ambient rungs.
	pub channel: Option<&'a str>,
	/// Document-tree root; a scope for the root grants its children.
	pub root_id: Option<&'a str>,
	/// `entries.visibility`, read by the final visibility rung.
	pub visibility: Option<char>,
	/// `files.file_tp`. A `BLOB` is the only kind with several entries, so a content-keyed grant
	/// on one is capped at Read and never reaches a placement write.
	pub file_tp: Option<&'a str>,
}

impl<'a> FileRef<'a> {
	/// Resolve both ownership facts off a loaded row, so callers cannot forget the upstream and
	/// hand a mirrored row role access. An absent *or empty* profile counts as absent.
	///
	/// The NULL-owner fallback to the tenant rests on an invariant worth naming: **every locally
	/// originating row a profile creates carries a non-NULL `owner_tag`.** Every user-facing
	/// creation path stamps `auth.id_tag` — `file::handler`'s upload and cross-context-post sites,
	/// `file::management::duplicate_file`, `profile::media`. The three sites that leave it NULL
	/// create tenant infrastructure with no member creator to lose anything: `file::sync`'s variant
	/// cache (profile pics and inbound action attachments; user uploads never reach it), and
	/// `websocket`'s `s~{app_id}` store and `{file_id}~meta` rows. So the fallback never demotes a
	/// real creator — in particular not in `share_access::is_share_manager`, which reads ownership
	/// straight off the resulting `AccessLevel`.
	pub fn from_view(view: &'a FileView, tenant_id_tag: &'a str) -> Self {
		let tag = |p: Option<&'a meta_adapter::ProfileRef>| {
			p.map(|p| p.id_tag.as_ref()).filter(|s| !s.is_empty())
		};
		Self {
			owner_id_tag: tag(view.owner.as_ref()).unwrap_or(tenant_id_tag),
			upstream_id_tag: tag(view.upstream.as_ref()),
			file_id: view.file_id.as_deref(),
			entry_id: &view.entry_id,
			channel: view.channel.as_deref(),
			root_id: view.root_id.as_deref(),
			visibility: view.visibility,
			file_tp: view.file_tp.as_deref(),
		}
	}
}

/// Resolve one `(tn, file_id)` → `DirEntry` through the folder cache, falling back
/// to a single `read_file` on a miss. The row is cached **only when it is a folder**
/// (`is_folder`), keeping the cache small and folder-only; non-folder rows (e.g. the
/// leaf that starts a descendant walk) are returned but never inserted.
///
/// Propagates read errors as `Err` so request-path callers can surface a genuine
/// fault as 5xx instead of mistaking it for "missing / not a descendant".
pub async fn resolve_dir_entry(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	file_id: &str,
) -> ClResult<Option<DirEntry>> {
	if let Some(entry) = cache.get(tn_id, file_id) {
		return Ok(Some(entry)); // cached ⇒ folder
	}
	match meta.read_file(tn_id, file_id).await? {
		Some(view) => {
			let is_folder = view.file_tp.as_deref() == Some("FLDR");
			let entry = DirEntry {
				parent_id: view.parent_id.clone(),
				name: view.file_name.clone(),
				is_folder,
			};
			if is_folder {
				cache.put(tn_id, file_id, entry.clone());
			}
			Ok(Some(entry))
		}
		None => Ok(None),
	}
}

/// Walk the parent chain of a file to find an inherited share entry.
///
/// Checks each ancestor's share_access for the given user. Returns the first
/// (closest ancestor) match's access level, or None if no ancestor is shared.
/// Bounded to `MAX_PARENT_DEPTH` levels to prevent runaway traversal.
///
/// This is one of the single, cache-backed parent-chain walkers: every hop goes
/// through `resolve_dir_entry`, memoizing folder rows in the shared `DirCache`.
pub async fn walk_parent_chain_for_share(
	app: &App,
	tn_id: TnId,
	file_id: &str,
	user_id_tag: &str,
) -> Option<AccessLevel> {
	// DirCache is a required process-wide extension registered at app build (see
	// crates/cloudillo/src/app.rs); a missing cache means misconfiguration, so log
	// rather than silently dropping inherited-share access.
	let Ok(cache) = app.ext::<DirCache>() else {
		warn!("DirCache extension missing; skipping inherited-share parent walk");
		return None;
	};
	let mut current_id = file_id.to_string();
	for _ in 0..MAX_PARENT_DEPTH {
		// Best-effort: a read error ends the walk (treated as no inherited share).
		let Ok(Some(entry)) = resolve_dir_entry(&app.meta_adapter, cache, tn_id, &current_id).await
		else {
			break;
		};
		let Some(parent_id) = entry.parent_id else { break };
		if let Ok(Some(perm)) = app
			.meta_adapter
			.check_share_access(tn_id, 'F', &parent_id, 'U', user_id_tag)
			.await
		{
			return Some(AccessLevel::from_perm_char(perm));
		}
		current_id = parent_id.to_string();
	}
	None
}

/// Return true if `ancestor_id` is an ancestor folder of `file_id`.
///
/// Walks the `parent_id` chain upward from `file_id`, bounded to
/// `MAX_PARENT_DEPTH` levels to prevent runaway traversal. Used to extend
/// file-scope tokens (folder share links) to every descendant of a shared
/// folder. The file itself is not considered its own descendant — callers
/// handle the direct match separately.
///
/// Propagates read errors as `Err` so callers on request paths can surface a
/// genuine fault as 5xx instead of silently treating it as "not a descendant".
///
/// This is one of the single, cache-backed parent-chain walkers: every hop goes
/// through `resolve_dir_entry`, memoizing folder rows in the shared `DirCache`.
pub async fn is_descendant_of(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	file_id: &str,
	ancestor_id: &str,
) -> ClResult<bool> {
	let mut current_id = file_id.to_string();
	for _ in 0..MAX_PARENT_DEPTH {
		let Some(entry) = resolve_dir_entry(meta, cache, tn_id, &current_id).await? else {
			break;
		};
		let Some(parent_id) = entry.parent_id else { break };
		if parent_id.as_ref() == ancestor_id {
			return Ok(true);
		}
		current_id = parent_id.to_string();
	}
	Ok(false)
}

/// Return true if the scoped target file is a folder (`file_tp == "FLDR"`).
///
/// Used to gate the folder-subtree extension of a file-scope token: only a
/// scope whose target is an actual folder grants access across its `parent_id`
/// descendants. Answered straight from the folder cache via `resolve_dir_entry`:
/// returns `Ok(true)` only for an existing `FLDR` row, `Ok(false)` for a missing
/// or non-folder row, and `Err` for a genuine read fault so request-path callers
/// that can return 5xx surface the fault instead of masking it as "not a folder".
pub async fn scope_target_is_folder(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	scope_file_id: &str,
) -> ClResult<bool> {
	Ok(resolve_dir_entry(meta, cache, tn_id, scope_file_id)
		.await?
		.is_some_and(|e| e.is_folder))
}

/// Check if a user has share access to a file — either a direct share entry
/// on the file itself or an inherited share from an ancestor folder.
pub async fn check_share_for_file(
	app: &App,
	tn_id: TnId,
	file_id: &str,
	user_id_tag: &str,
) -> Option<AccessLevel> {
	if let Ok(Some(perm)) =
		app.meta_adapter.check_share_access(tn_id, 'F', file_id, 'U', user_id_tag).await
	{
		return Some(AccessLevel::from_perm_char(perm));
	}
	walk_parent_chain_for_share(app, tn_id, file_id, user_id_tag).await
}

/// Access level granted purely by community-role membership on a *locally originating*
/// file. Only roles from `crate::roles::ROLE_HIERARCHY` count.
///
/// Membership is matched explicitly rather than by testing "the role slice is
/// non-empty": a `[""]` slice reads as "has a role" and would hand every
/// federated stranger Read access. Second defence behind `roles::parse_roles`,
/// which drops empty segments.
///
/// `public` and `follower` grant nothing: every role-less follower reads back as `follower`
/// (derived in the meta adapter), and this tier ignores visibility, so counting it would
/// hand every follower Read on every local file, Direct ones included.
pub fn role_access_level(user_roles: &[Box<str>]) -> AccessLevel {
	// A leader resolves to `Admin`, not `Write`: leadership over a local file *is* the right
	// to manage its share set, so `access_level` alone answers "may manage shares".
	if crate::roles::is_leader(user_roles) {
		return AccessLevel::Admin;
	}
	if user_roles.iter().any(|r| matches!(r.as_ref(), "moderator" | "contributor")) {
		return AccessLevel::Write;
	}
	// Not `public` / `follower`: see the doc comment (derived follower rung).
	if user_roles.iter().any(|r| r.as_ref() == "supporter") {
		return AccessLevel::Read;
	}
	AccessLevel::None
}

/// The one lifecycle gate: delete, restore and trash visibility (trash view, trashed
/// metadata/content). `level` is the subject's [`get_access_level`] for `file`.
///
/// Record authority (the owner, i.e. the placer of a mirrored row) always passes. On a mirrored
/// row nothing else does — the remote owner and the community leader included. On a local row,
/// Admin level or the community `moderator` role pass too; Write grantees may edit, not delete.
/// The room caps the role: a moderator outside the file's room does not pass on that.
/// A scoped caller follows the entry [`scope_resolve`] matches for `file`. A file root: level
/// `W`, the root a live folder and `file` strictly inside it (never the root); the handlers then
/// apply [`scope_allows_lifecycle`]. A drive entry narrows instead: level `W` and the unscoped
/// rule for the same subject (its level recomputed unscoped, since `level` arrives capped).
/// Fails closed on a lookup error.
pub async fn can_manage_lifecycle(
	app: &App,
	tn_id: TnId,
	file: &FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	level: AccessLevel,
) -> bool {
	let Some(scope) = ctx.scope else {
		return manages_lifecycle_unscoped(app, tn_id, file, ctx, level).await;
	};
	let Some(set) = ScopeSet::parse(scope) else { return false };
	match scope_resolve(app, tn_id, ctx.tenant_id_tag, &set, file).await {
		Ok(ScopeMatch::Root { root, level }) => {
			level.can_write()
				&& matches!(in_folder(app, tn_id, &root, file.entry_id, false).await, Ok(true))
		}
		Ok(ScopeMatch::Drive { level, .. }) if level.can_write() => {
			let ctx = ctx.unscoped();
			let level = get_access_level(app, tn_id, *file, &ctx, None).await;
			manages_lifecycle_unscoped(app, tn_id, file, &ctx, level).await
		}
		_ => false,
	}
}

/// The unscoped half of [`can_manage_lifecycle`].
async fn manages_lifecycle_unscoped(
	app: &App,
	tn_id: TnId,
	file: &FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	level: AccessLevel,
) -> bool {
	if file.owner_id_tag == ctx.user_id_tag {
		return true;
	}
	file.upstream_id_tag.is_none()
		&& (level == AccessLevel::Admin
			|| (crate::roles::is_moderator(ctx.user_roles)
				&& channel_admits(app, tn_id, file.channel, ctx).await))
}

/// `PermissionDenied` unless the caller may convert the document `file` to a new layout, or
/// restore its original: the tenant itself, the owner of the file, or a community leader who can
/// enter its room. Moderators, contributors and share grantees, `Admin` ones included, may not,
/// and nobody on a mirrored row.
///
/// Decides by the holder and ignores the scope, since apps convert with a `file:X:W` token. The
/// caller also checks write access, which limits such a token to its file. The kept original is
/// then created outside that scope; acceptable, as the holder could create it anyway.
pub async fn require_can_convert(
	app: &App,
	tn_id: TnId,
	file: &FileView,
	ctx: &FileAccessCtx<'_>,
) -> ClResult<()> {
	let file = FileRef::from_view(file, ctx.tenant_id_tag);
	let allowed = ctx.names_holder
		&& file.upstream_id_tag.is_none()
		&& (ctx.user_id_tag == ctx.tenant_id_tag
			|| ctx.user_id_tag == file.owner_id_tag
			|| (crate::roles::is_leader(ctx.user_roles)
				&& channel_admits(app, tn_id, file.channel, ctx).await));
	if allowed { Ok(()) } else { Err(Error::PermissionDenied) }
}

/// The gate for showing `file` to more people: publishing it, linking to it, sharing it to a file
/// or a link, editing such a link or share, or moving it into a folder or another drive. Only the
/// original of a converted document (`FileView::kept_for`) is restricted, to those who may
/// convert it.
///
/// Accepted: access inherited from the original's folder or embedding document still applies, and
/// shares to a user stay open to every share manager.
pub async fn require_can_expose(
	app: &App,
	tn_id: TnId,
	file: &FileView,
	auth: &AuthCtx,
	tenant_id_tag: &str,
) -> ClResult<()> {
	if file.kept_for.is_none() {
		return Ok(());
	}
	let ctx = FileAccessCtx::from_auth(Some(auth), tenant_id_tag);
	require_can_convert(app, tn_id, file, &ctx).await
}

/// Whether `view` sits in the trash: trashed itself, a document-tree child of a trashed root, or
/// a descendant of a trashed folder. Soft delete moves only the root row, so the ancestors decide.
/// A child whose document is gone, and which only a file kept for that document
/// (`FileView::kept_for`) still keeps alive, counts as trashed too.
///
/// `root_id` is a content id, and the same BLOB can be placed several times, so it may name
/// several live entries. Then the child is in the trash only if all of them in its own drive are.
///
/// Knows no caller: who may read such a child through a kept file is up to [`check_lifecycle`].
pub async fn in_trash(app: &App, tn_id: TnId, view: &FileView) -> ClResult<bool> {
	if view.parent_id.as_deref() == Some(meta_adapter::TRASH_PARENT_ID) {
		return Ok(true);
	}
	let Some(root_id) = view.root_id.as_deref() else {
		return placed_in_trash(app, tn_id, view).await;
	};
	// A tree child stands behind its root; the root's own ancestry decides from there.
	let root = match app.meta_adapter.read_file(tn_id, root_id).await {
		Err(Error::Conflict(_)) => {
			let mut roots = app.meta_adapter.list_content_entries(tn_id, root_id).await?;
			roots.retain(|root| root.channel == view.channel);
			for root in &roots {
				if !placed_in_trash(app, tn_id, root).await? {
					return Ok(false);
				}
			}
			return Ok(!roots.is_empty());
		}
		root => root?,
	};
	match root {
		Some(root) if !matches!(root.status, meta_adapter::FileStatus::Deleted) => {
			placed_in_trash(app, tn_id, &root).await
		}
		_ => app.meta_adapter.has_kept_files(tn_id, root_id).await,
	}
}

/// Whether `view` is trashed itself or a descendant of a trashed folder, by `parent_id` alone.
async fn placed_in_trash(app: &App, tn_id: TnId, view: &FileView) -> ClResult<bool> {
	use meta_adapter::TRASH_PARENT_ID;
	let Some(parent_id) = view.parent_id.as_deref() else { return Ok(false) };
	if parent_id == TRASH_PARENT_ID {
		return Ok(true);
	}
	let cache = app.ext::<DirCache>()?;
	is_descendant_of(&app.meta_adapter, cache, tn_id, parent_id, TRASH_PARENT_ID).await
}

/// The lifecycle gate every file read and write passes: a tombstone exists for nobody, a trashed
/// row (see [`in_trash`]) only for those who [`can_manage_lifecycle`]. A file embedded in a trashed
/// or missing document exists also for a token scoped to a live file kept for that document
/// ([`kept_root`]), unless it was trashed itself; an unscoped role or share does not reach it. A
/// pending upload exists only for its real owner ([`FileAccessCtx::names_holder`]: a share-link
/// token's `id_tag` is the tenant's, so it never owns one). Everything else is `NotFound`.
///
/// Returns the caller's level on the row: `level`, at most `Read` through a kept file.
pub async fn check_lifecycle(
	app: &App,
	tn_id: TnId,
	view: &FileView,
	file: &FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	level: AccessLevel,
) -> ClResult<AccessLevel> {
	use meta_adapter::FileStatus;
	if matches!(view.status, FileStatus::Deleted) {
		return Err(Error::NotFound);
	}
	if matches!(view.status, FileStatus::Pending)
		&& (!ctx.names_holder || file.owner_id_tag != ctx.user_id_tag)
	{
		return Err(Error::NotFound);
	}
	if can_manage_lifecycle(app, tn_id, file, ctx, level).await {
		return Ok(level);
	}
	if !in_trash(app, tn_id, view).await? {
		return Ok(level);
	}
	if view.parent_id.as_deref() != Some(meta_adapter::TRASH_PARENT_ID)
		&& view.root_id.is_some()
		&& let Some(set) = ctx.scope.and_then(ScopeSet::parse)
		&& kept_root(&live_roots(app, tn_id, &set).await?, file).is_some()
	{
		return Ok(level.min(AccessLevel::Read));
	}
	Err(Error::NotFound)
}

/// Whether a resolved root is live: active and not in the trash.
async fn is_live(app: &App, tn_id: TnId, root: &FileView) -> ClResult<bool> {
	Ok(matches!(root.status, meta_adapter::FileStatus::Active)
		&& !in_trash(app, tn_id, root).await?)
}

/// The live entry a `file:{file_id}` root is bound to. `None` for an unresolvable target, or one
/// that is not active or sits in the trash — trashing the root cuts its scopes off.
pub async fn live_root(app: &App, tn_id: TnId, file_id: &str) -> ClResult<Option<FileView>> {
	let Some(root) = resolve_scope_entry(&app.meta_adapter, tn_id, file_id).await else {
		return Ok(None);
	};
	Ok(is_live(app, tn_id, &root).await?.then_some(root))
}

/// Every file root of `set` ([`ScopeSet::file_roots`]) that is live ([`live_root`]), with its
/// level, in list order.
pub async fn live_roots(
	app: &App,
	tn_id: TnId,
	set: &ScopeSet,
) -> ClResult<Vec<(FileView, AccessLevel)>> {
	let mut roots = Vec::new();
	for (root, level) in resolved_roots(&app.meta_adapter, tn_id, set).await {
		if is_live(app, tn_id, &root).await? {
			roots.push((root, level));
		}
	}
	Ok(roots)
}

/// Every file root of `set` that resolves, live or not, with its level. The meta-only checks
/// ([`check_scope_allows_file`], [`check_scope_allows_create_in`]) bind roots this way.
pub async fn resolved_roots(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	tn_id: TnId,
	set: &ScopeSet,
) -> Vec<(FileView, AccessLevel)> {
	let mut roots = Vec::new();
	for (file_id, level) in set.file_roots() {
		if let Some(root) = resolve_scope_entry(meta, tn_id, file_id).await {
			roots.push((root, level));
		}
	}
	roots
}

/// The root that names `file` itself, else the root whose document tree `file` is a child of
/// (depth-1: `root_id` always points to a top-level file), else the [`kept_root`] of that
/// document, at most at `Read`. In this order, so a token for a document and its original has the
/// document's level. A tree reaches only its root's own drive — another drive's placement of a
/// tree part is not under it.
fn naming_root<'r>(
	roots: &'r [(FileView, AccessLevel)],
	file: &FileRef<'_>,
) -> Option<(&'r FileView, AccessLevel)> {
	let named = roots.iter().find(|(r, _)| *r.entry_id == *file.entry_id).or_else(|| {
		roots.iter().find(|(r, _)| {
			file.root_id.is_some_and(|id| Some(id) == r.file_id.as_deref())
				&& file.channel == r.channel.as_deref()
		})
	});
	match named {
		Some((root, level)) => Some((root, *level)),
		None => kept_root(roots, file).map(|(root, level)| (root, level.min(AccessLevel::Read))),
	}
}

/// The root kept for the document `file` is embedded in (`FileView::kept_for`), in `file`'s drive.
fn kept_root<'r>(
	roots: &'r [(FileView, AccessLevel)],
	file: &FileRef<'_>,
) -> Option<(&'r FileView, AccessLevel)> {
	let root_id = file.root_id?;
	roots
		.iter()
		.find(|(r, _)| {
			r.kept_for.as_deref() == Some(root_id) && file.channel == r.channel.as_deref()
		})
		.map(|(root, level)| (root, *level))
}

/// The first `pick` hit walking up `id`'s parent chain (`id` itself first when `or_self`): with a
/// picker that matches folder roots, the deepest root holding `id`. Bounded by
/// `MAX_PARENT_DEPTH`; read errors propagate.
pub async fn nearest_up<'r, T: 'r>(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	id: &str,
	or_self: bool,
	pick: impl Fn(&str) -> Option<&'r T>,
) -> ClResult<Option<&'r T>> {
	if or_self && let Some(hit) = pick(id) {
		return Ok(Some(hit));
	}
	let mut current_id = id.to_string();
	for _ in 0..MAX_PARENT_DEPTH {
		let Some(entry) = resolve_dir_entry(meta, cache, tn_id, &current_id).await? else {
			break;
		};
		let Some(parent_id) = entry.parent_id else { break };
		if let Some(hit) = pick(&parent_id) {
			return Ok(Some(hit));
		}
		current_id = parent_id.to_string();
	}
	Ok(None)
}

/// The deepest folder root holding `id` ([`nearest_up`]), `id` itself included when `or_self`.
/// Non-folder roots never hold a subtree.
pub async fn nearest_folder_root<'r>(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	roots: &'r [(FileView, AccessLevel)],
	id: &str,
	or_self: bool,
) -> ClResult<Option<&'r (FileView, AccessLevel)>> {
	let is_folder = |r: &FileView| r.file_tp.as_deref() == Some("FLDR");
	if !roots.iter().any(|(r, _)| is_folder(r)) {
		return Ok(None);
	}
	nearest_up(meta, cache, tn_id, id, or_self, |id| {
		roots.iter().find(|(r, _)| *r.entry_id == *id && is_folder(r))
	})
	.await
}

/// The most specific entry of `set` for `file`, over the live file roots ([`live_root`]).
///
/// 1. A file root: one that names `file` itself or whose document tree it is in, read-only through
///    a file kept for the document ([`naming_root`]); else the higher of a root linking `file` by
///    an `'F'` share entry, capped at the link (the best link among several), and the folder
///    holding `file` — the deepest, i.e. the first met walking up from `file`
///    ([`nearest_folder_root`]). A tie goes to the folder.
/// 2. Otherwise the drive entry holding `file`'s drive, a specific drive before `*`.
pub async fn scope_resolve(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	set: &ScopeSet,
	file: &FileRef<'_>,
) -> ClResult<ScopeMatch> {
	let roots = live_roots(app, tn_id, set).await?;
	let cache = app.ext::<DirCache>()?;
	scope_match(&app.meta_adapter, cache, tn_id, tenant_id_tag, set, &roots, file).await
}

/// [`scope_resolve`] over already bound `roots` (each a file root of `set` with its level). The
/// meta-only core, so it can be exercised without an `App`.
pub async fn scope_match(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	tenant_id_tag: &str,
	set: &ScopeSet,
	roots: &[(FileView, AccessLevel)],
	file: &FileRef<'_>,
) -> ClResult<ScopeMatch> {
	let matched = |(root, level): &(FileView, AccessLevel)| ScopeMatch::Root {
		root: root.clone(),
		level: *level,
	};
	if let Some((root, level)) = naming_root(roots, file) {
		return Ok(ScopeMatch::Root { root: root.clone(), level });
	}
	// Cross-document link: an `'F'` share entry with resource = target (`entry_id`) and
	// subject = the scoped container — the order `share::post_share` writes. A lookup error is
	// no link.
	let mut linked: Option<(&FileView, AccessLevel)> = None;
	for (root, level) in roots {
		if let Ok(Some(perm)) =
			meta.check_share_access(tn_id, 'F', file.entry_id, 'F', &root.entry_id).await
		{
			let level = (*level).min(AccessLevel::from_perm_char(perm));
			if linked.is_none_or(|(_, best)| level > best) {
				linked = Some((root, level));
			}
		}
	}
	// A link and the folder holding `file` both apply: take the higher level. A tie goes to the
	// folder, since lifecycle checks need a folder root.
	let folder = nearest_folder_root(meta, cache, tn_id, roots, file.entry_id, false).await?;
	match (linked, folder) {
		(Some((root, level)), Some(f)) if level > f.1 => {
			return Ok(ScopeMatch::Root { root: root.clone(), level });
		}
		(_, Some(f)) => return Ok(matched(f)),
		(Some((root, level)), None) => {
			return Ok(ScopeMatch::Root { root: root.clone(), level });
		}
		(None, None) => {}
	}
	Ok(match drive_match(set, file.channel, tenant_id_tag) {
		Some((drive, level)) => ScopeMatch::Drive { drive: drive.clone(), level },
		None => ScopeMatch::None,
	})
}

/// Whether `id` is a descendant of the folder `root`, or `root` itself when `or_root`. Always
/// false when `root` is not a folder: a document scope's `root_id` tree is no folder subtree.
async fn in_folder(
	app: &App,
	tn_id: TnId,
	root: &FileView,
	id: &str,
	or_root: bool,
) -> ClResult<bool> {
	if root.file_tp.as_deref() != Some("FLDR") {
		return Ok(false);
	}
	if *root.entry_id == *id {
		return Ok(or_root);
	}
	is_descendant_of(&app.meta_adapter, app.ext::<DirCache>()?, tn_id, id, &root.entry_id).await
}

/// Whether `id` is a live folder some `file:` root of `scope` (any level) is bound to, or inside
/// one. False for document roots, every non-`file:` entry and a malformed list.
pub async fn within_scope_folder(app: &App, tn_id: TnId, scope: &str, id: &str) -> ClResult<bool> {
	let Some(set) = ScopeSet::parse(scope) else { return Ok(false) };
	for (file_id, _) in set.file_roots() {
		if let Some(root) = live_root(app, tn_id, file_id).await?
			&& in_folder(app, tn_id, &root, id, true).await?
		{
			return Ok(true);
		}
	}
	Ok(false)
}

/// A lifecycle verb, as [`scope_allows_lifecycle`] rules on it.
#[derive(Debug, Clone)]
pub enum LifecycleOp {
	Rename,
	/// `new_parent` `None` = the drive root, always outside a scope.
	Move {
		new_parent: Option<String>,
	},
	Trash,
	RestoreFromTrash {
		parent: Option<String>,
	},
	Purge,
	Replace,
	Versions,
	/// Restore-as-copy into `parent`.
	CopyInto {
		parent: Option<String>,
	},
	Share,
}

/// The lifecycle rule for a scoped caller on `target`. `scope == None` → `Ok(())`: unscoped
/// callers go through the role checks. With a scope, the entry [`scope_resolve`] matches for
/// `target` decides, at level `W`. Purge and share management are refused for every scope.
/// `PermissionDenied` otherwise.
///
/// A file root: a live folder with `target` strictly inside it (never the root). Replace also
/// passes on the root itself when the root is a BLOB — the only verb a document scope gets.
///
/// A drive entry: `target` is in that drive (every entry is strictly inside a drive root). The
/// unscoped lifecycle checks still run beside it — narrowing.
///
/// Move, restore and restore-as-copy also need the destination parent to resolve to an entry
/// allowing `W` ([`destination_writable`]). From a root, a destination drive root (`None`) is
/// refused; from a drive it is allowed, and a destination parent outside the target's own drive
/// is `FileCrossRoom` (a cross-drive root move is refused by the move itself).
pub async fn scope_allows_lifecycle(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	scope: Option<&str>,
	target: &FileView,
	op: LifecycleOp,
) -> ClResult<()> {
	let Some(scope) = scope else { return Ok(()) };
	if matches!(op, LifecycleOp::Purge | LifecycleOp::Share) {
		return Err(Error::PermissionDenied);
	}
	let Some(set) = ScopeSet::parse(scope) else { return Err(Error::PermissionDenied) };
	let destination = match &op {
		LifecycleOp::Move { new_parent: parent }
		| LifecycleOp::RestoreFromTrash { parent }
		| LifecycleOp::CopyInto { parent } => Some(parent.as_deref()),
		_ => None,
	};
	let file = FileRef::from_view(target, tenant_id_tag);
	let allowed = match scope_resolve(app, tn_id, tenant_id_tag, &set, &file).await? {
		ScopeMatch::Drive { level, .. } => {
			if !level.can_write() {
				return Err(Error::PermissionDenied);
			}
			let Some(Some(parent)) = destination else { return Ok(()) };
			match app.meta_adapter.read_file(tn_id, parent).await? {
				Some(p) if p.channel == target.channel => {
					destination_writable(app, tn_id, tenant_id_tag, &set, &p).await?
				}
				// Another drive is a cross-drive move, refused as such (the client maps it to
				// `EXDEV`).
				_ => return Err(Error::FileCrossRoom),
			}
		}
		ScopeMatch::Root { root, level } if level.can_write() => {
			let inside = in_folder(app, tn_id, &root, &target.entry_id, false).await?;
			match (&op, destination) {
				(LifecycleOp::Replace, _) => {
					inside
						|| (root.entry_id == target.entry_id
							&& root.file_tp.as_deref() == Some("BLOB"))
				}
				(_, Some(Some(parent))) if inside => {
					match app.meta_adapter.read_file(tn_id, parent).await? {
						Some(p) => {
							destination_writable(app, tn_id, tenant_id_tag, &set, &p).await?
						}
						None => false,
					}
				}
				(_, Some(_)) => false,
				(_, None) => inside,
			}
		}
		ScopeMatch::Root { .. } | ScopeMatch::None => false,
	};
	if allowed { Ok(()) } else { Err(Error::PermissionDenied) }
}

/// Whether `parent`, the destination of a move, restore or restore-as-copy, resolves to an entry
/// allowing `W`: a file root it is (a folder) or sits inside, or a drive entry.
async fn destination_writable(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	set: &ScopeSet,
	parent: &FileView,
) -> ClResult<bool> {
	let file = FileRef::from_view(parent, tenant_id_tag);
	Ok(match scope_resolve(app, tn_id, tenant_id_tag, set, &file).await? {
		ScopeMatch::Root { root, level } => {
			level.can_write() && in_folder(app, tn_id, &root, &parent.entry_id, true).await?
		}
		ScopeMatch::Drive { level, .. } => level.can_write(),
		ScopeMatch::None => false,
	})
}

/// Whether a file in `channel` is within the subject's ambient reach: open floor always is,
/// a room only when the subject can enter it. Fails closed on a lookup error.
pub async fn channel_admits(
	app: &App,
	tn_id: TnId,
	channel: Option<&str>,
	ctx: &FileAccessCtx<'_>,
) -> bool {
	let Some(channel) = channel else { return true };
	match crate::channels::enterable_channels(
		app,
		tn_id,
		ctx.tenant_id_tag,
		ctx.user_id_tag,
		ctx.user_roles,
		ctx.hatted,
	)
	.await
	{
		Ok(set) => channel_in(channel, set.as_deref()),
		Err(e) => {
			warn!("enterable_channels failed, denying ambient file access: {}", e);
			false
		}
	}
}

/// The room caps roles: inside a room the caller cannot enter, `auth` with its roles dropped
/// (no leader override, share ceiling or moderator lifecycle). A share grant and record
/// ownership are not roles, so they still count; the tenant always enters.
pub async fn room_capped(
	app: &App,
	tn_id: TnId,
	tenant_id_tag: &str,
	auth: &AuthCtx,
	channel: Option<&str>,
) -> AuthCtx {
	let mut capped = auth.clone();
	if channel.is_some()
		&& !auth.roles.is_empty()
		&& !channel_admits(
			app,
			tn_id,
			channel,
			&FileAccessCtx::from_auth(Some(auth), tenant_id_tag),
		)
		.await
	{
		capped.roles = Box::default();
	}
	capped
}

/// `None` = the tenant itself, unrestricted.
fn channel_in(channel: &str, enterable: Option<&[Box<str>]>) -> bool {
	enterable.is_none_or(|set| set.iter().any(|c| c.as_ref() == channel))
}

/// Resolve the grant an `FSHR:{file_id}:{audience}` action row carries: `ADMIN` → Admin, `WRITE` →
/// Write, `COMMENT` → Comment, `DEL` → None (a revocation is not a grant), anything else → Read.
///
/// An FSHR is a *claim by its issuer* that they granted access, so only the node the row is
/// mirrored from — the entry's own `upstream_tag` — can make it credibly. Testing the *owner* instead would be
/// worse than useless on a community tenant: an FSHR-accepted row leaves `owner_tag` NULL, so the
/// owner resolves to the recipient tenant and any member could forge a grant on their own row. A
/// row with no upstream originates here, so no FSHR on it is credible from anyone — its live grant
/// path is the `share_entries` row, resolved earlier.
///
/// Without the issuer test the row is a self-service grant: `POST /api/actions` is gated only by
/// the `contributor` role, the action DSL's `key_pattern` builds the key straight from the
/// client's `subject` and `aud`, and hooks run *after* the row is stored with no rollback, so
/// `fshr::on_create` rejecting the write leaves the row behind. Federated peers can post such a
/// token to the inbox just as easily.
///
/// Both live paths survive the test: on the recipient's node `fshr::on_accept` creates an entry
/// with `upstream_tag = issuer`, and on the owner's node the grantee's access resolves earlier, from
/// the `share_entries` row.
fn fshr_grant_level(
	typ: &str,
	sub_typ: Option<&str>,
	issuer_tag: &str,
	upstream_id_tag: Option<&str>,
	file_id: &str,
) -> AccessLevel {
	if typ != "FSHR" {
		return AccessLevel::None;
	}
	// Covers both mismatch and a NULL upstream: a locally originating row can carry no credible
	// FSHR at all.
	if upstream_id_tag != Some(issuer_tag) {
		warn!(
			file_id = %file_id,
			issuer = %issuer_tag,
			upstream = ?upstream_id_tag,
			sub_typ = ?sub_typ,
			"Ignoring FSHR grant: issuer is not the file's upstream source"
		);
		return AccessLevel::None;
	}
	match sub_typ {
		Some("ADMIN") => AccessLevel::Admin,
		Some("WRITE") => AccessLevel::Write,
		Some("COMMENT") => AccessLevel::Comment,
		// A `DEL` shares the key `FSHR:{subject}:{audience}`, so it replaces the row it revokes —
		// without this arm the catch-all reads it back as Read and revocation leaves read access.
		Some("DEL") => AccessLevel::None,
		_ => AccessLevel::Read,
	}
}

/// Get access level for a subject on a file — the one level function.
///
/// Scoped caller (`ctx.scope` set): the entry [`scope_resolve`] matches decides — a file root
/// grants its level, a drive entry caps the caller's own unscoped ladder; outside every entry
/// the identity rungs are skipped (and a key with a drive entry gets nothing at all). Unscoped
/// caller, first match wins:
/// 1. Ownership — the owner of a locally originating row has Admin access
/// 2. Direct `share_entries` grant on this file, then the caller-supplied `inherited_share`, then a
///    parent-chain walk for a folder-inherited grant
/// 3. Role-based access — any locally originating row (`upstream_id_tag` is `None`): leader →
///    Admin, moderator/contributor → Write, supporter → Read. `role_access_level` ignores
///    `visibility`, so this deliberately reaches a peer member's own upload too.
/// 4. FSHR action issued by the row's upstream source — ADMIN → Admin, WRITE → Write, COMMENT → Comment,
///    DEL → None (a revocation is not a grant), other sub-types → Read (see [`fshr_grant_level`])
/// 5. Placer read on a mirrored row with no FSHR at all — a Pin/Place copy stays readable by the
///    profile that placed it. Read only, and last, so a revoked FSHR does not reach it.
///
/// Both end in the visibility rung (see [`visibility_level`]): at most Read, scoped callers scored
/// as guest, so a scope never yields less than the anonymous view.
///
/// Beside it, opt-in per request: [`action_attachment_level`] when the caller names an action.
pub async fn get_access_level(
	app: &App,
	tn_id: TnId,
	file: FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	inherited_share: Option<AccessLevel>,
) -> AccessLevel {
	access_level(app, tn_id, file, ctx, inherited_share, false).await
}

/// [`get_access_level`]; `skip_direct` when the caller already looked up the direct share (the
/// union's one query) and passes its hit, if any, as `inherited_share`.
async fn access_level(
	app: &App,
	tn_id: TnId,
	file: FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	inherited_share: Option<AccessLevel>,
	skip_direct: bool,
) -> AccessLevel {
	let Some(scope) = ctx.scope else {
		let level = identity_level(app, tn_id, file, ctx, inherited_share, skip_direct).await;
		if level != AccessLevel::None {
			return level;
		}
		return visibility_level(app, tn_id, &file, ctx).await;
	};
	// A malformed list grants nothing; a lookup error fails closed.
	let set = ScopeSet::parse(scope);
	let matched = match &set {
		Some(set) => scope_resolve(app, tn_id, ctx.tenant_id_tag, set, &file)
			.await
			.unwrap_or(ScopeMatch::None),
		None => ScopeMatch::None,
	};
	match matched {
		// A file root grants its level.
		ScopeMatch::Root { level, .. } if level != AccessLevel::None => return level,
		// A drive entry narrows: the subject's own unscoped ladder, capped at the entry's level.
		ScopeMatch::Drive { level: cap, .. } => {
			let ctx = ctx.unscoped();
			let level = identity_level(app, tn_id, file, &ctx, inherited_share, skip_direct).await;
			let level = if level == AccessLevel::None {
				visibility_level(app, tn_id, &file, &ctx).await
			} else {
				level
			};
			return level.min(cap);
		}
		ScopeMatch::Root { .. } | ScopeMatch::None => {}
	}
	// Outside every entry. A key with a drive entry is its holder narrowed: nothing, no
	// visibility fall-through. Any other scope falls to the visibility rung as a guest.
	if set.is_some_and(|set| set.has_drives()) {
		return AccessLevel::None;
	}
	visibility_level(app, tn_id, &file, ctx).await
}

/// `Read` when `action_id` is an active action here, issued by the file's owner, addressed to
/// the caller and attaching the file: the action named its audience. An unscoped caller only,
/// on a row that originates here. One point lookup, made only when the caller names the action
/// (`?action=`, sent by the audience's attachment sync).
pub async fn action_attachment_level(
	app: &App,
	tn_id: TnId,
	file: &FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	action_id: &str,
) -> AccessLevel {
	// Unscoped: share links carry the tenant id_tag. Local row: a mirror's
	// access belongs to its upstream.
	if ctx.scope.is_some()
		|| file.upstream_id_tag.is_some()
		|| ctx.user_id_tag.is_empty()
		|| ctx.user_id_tag == "guest"
	{
		return AccessLevel::None;
	}
	let view = match app.meta_adapter.get_action(tn_id, action_id).await {
		Ok(Some(view)) => view,
		Ok(None) => return AccessLevel::None,
		Err(e) => {
			warn!(action_id, error = %e, "action attachment lookup failed");
			return AccessLevel::None;
		}
	};
	// Issuer = owner: a remote's action stored here cannot grant our file by attaching it.
	// Audience = caller: a third party who knows the action id gains nothing.
	let grants = view.status.as_deref() == Some("A")
		&& &*view.issuer.id_tag == file.owner_id_tag
		&& view.audience.as_ref().map(|p| &*p.id_tag) == Some(ctx.user_id_tag)
		&& view.attachments.iter().flatten().any(|a| file.file_id == Some(&*a.file_id));
	if grants { AccessLevel::Read } else { AccessLevel::None }
}

/// Rungs 1–5 of [`get_access_level`], for an unscoped caller.
async fn identity_level(
	app: &App,
	tn_id: TnId,
	file: FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
	inherited_share: Option<AccessLevel>,
	skip_direct: bool,
) -> AccessLevel {
	let FileRef { file_id, entry_id, owner_id_tag, upstream_id_tag, channel, .. } = file;
	// FSHR keys name the content id, or a folder's entry id.
	let file_id = file_id.unwrap_or(entry_id);
	// The owner is the file's admin: write plus share management. Callers must test
	// `can_write()`/`can_manage_shares()` rather than `== AccessLevel::Write`.
	//
	// Locally originating rows only: owner authority over a mirrored *record* is not authority over
	// its content. A mirror's access resolves from its share entries and from the FSHR grant below —
	// otherwise the FSHR recipient on a personal tenant (owner = tenant = caller) would stop here and
	// never see the level the sharer actually sent, and the placer of a Pin/Place row would gain
	// share management over someone else's file.
	//
	// `abac::PermissionChecker::has_permission`'s ownership branch is deliberately *not* gated
	// this way: there `owner_id_tag` means authority over the local record (rename, move, hide,
	// delete, tag), which the placer keeps. Content and shares are decided here and in
	// `crate::share_access`.
	if upstream_id_tag.is_none() && ctx.user_id_tag == owner_id_tag {
		return AccessLevel::Admin;
	}

	// Direct share on this specific file
	if !skip_direct
		&& let Ok(Some(perm)) = app
			.meta_adapter
			.check_share_access(tn_id, 'F', entry_id, 'U', ctx.user_id_tag)
			.await
	{
		return AccessLevel::from_perm_char(perm);
	}
	// Inherited share from parent folder (already resolved by caller)
	if let Some(level) = inherited_share {
		return level;
	}
	// No known inheritance — walk the parent chain
	if let Some(level) = walk_parent_chain_for_share(app, tn_id, entry_id, ctx.user_id_tag).await {
		return level;
	}

	// Role-based access. A mirrored entry (Pin/Place copy, FSHR-accepted share) names its source in
	// its own `upstream_tag` and its access is that node's business — roles held here say nothing
	// about it. Provenance is per entry: a local entry of the same BLOB content still qualifies.
	//
	// ponytail: on a row that originates here, ANY role reaches it — including a peer member's own
	// Direct-visibility upload on a community tenant, since `role_access_level` ignores
	// `visibility`. Deliberate for now: contributors need to be able to write freely. Narrow it by
	// reintroducing an owner/visibility gate here (leaders exempt, as they were) when the community
	// model calls for it.
	let role_level = if upstream_id_tag.is_none() {
		role_access_level(ctx.user_roles)
	} else {
		AccessLevel::None
	};
	// The room governs ambient reach: a role grants nothing inside a room it cannot enter.
	if role_level != AccessLevel::None && channel_admits(app, tn_id, channel, ctx).await {
		return role_level;
	}

	// FSHR action keyed `FSHR:{file_id}:{audience}`: the content id, which for a folder is its
	// entry id. The grant reaches only placements the context admits — the room gates it like the
	// role rung — and `fshr_grant_level` only honours the content's own upstream.
	//
	// `get_action_by_key` skips only deleted or rejected rows, so a pending ('C') FSHR resolves
	// here too. Moot in practice: the local file row only exists once `on_accept` ran.
	let found = app
		.meta_adapter
		.get_action_by_key(tn_id, &format!("FSHR:{}:{}", file_id, ctx.user_id_tag))
		.await;
	match found {
		Ok(Some(action)) => {
			if !channel_admits(app, tn_id, channel, ctx).await {
				return AccessLevel::None;
			}
			let level = fshr_grant_level(
				&action.typ,
				action.sub_typ.as_ref().map(AsRef::as_ref),
				&action.issuer_tag,
				upstream_id_tag,
				file_id,
			);
			// The key names content, and a BLOB's content may back several entries: the grant
			// never reaches a placement write on one.
			if file.file_tp == Some("BLOB") { level.min(AccessLevel::Read) } else { level }
		}
		// No FSHR row at all — a Pin/Place copy. Its placer keeps *read* over their own pin:
		// owner standing is withheld (that is the first rung, and it is what keeps a revoked FSHR
		// recipient out), but on a personal tenant a Pin lands at Direct visibility with no share
		// of any kind, so every other rung comes up empty. This rung must stay *after* the FSHR
		// lookup: on such a tenant an FSHR-accepted row also leaves `owner_tag` NULL and so
		// resolves to the caller, and running it earlier would cap a WRITE share at Read and hand
		// a `DEL`-revoked one its access back. Read only — content authority and share management
		// stay with the upstream node.
		Ok(None) if upstream_id_tag.is_some() && ctx.user_id_tag == owner_id_tag => {
			AccessLevel::Read
		}
		Ok(None) | Err(_) => AccessLevel::None,
	}
}

/// What an id names, in `resolve_file`'s lookup order.
enum IdTarget {
	/// An entry id, or a non-BLOB content id naming a single entry.
	Entry(Box<FileView>),
	/// A BLOB content id, possibly shared by several entries.
	Content(Box<str>),
}

/// Classify `id`. `None` when it names nothing.
async fn classify_id(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	tn_id: TnId,
	id: &str,
) -> ClResult<Option<IdTarget>> {
	Ok(match meta.resolve_file(tn_id, id).await? {
		meta_adapter::FileResolution::Entry(v)
			if *v.entry_id == *id || v.file_tp.as_deref() != Some("BLOB") =>
		{
			Some(IdTarget::Entry(v))
		}
		meta_adapter::FileResolution::Entry(v) => v.file_id.map(IdTarget::Content),
		// Several entries: a BLOB, or local content beside references to it.
		meta_adapter::FileResolution::Ambiguous => Some(IdTarget::Content(id.into())),
		// A deduped pending `@<f_id>`: `resolve` stays raw, the content listing follows
		// `merged_into` to the survivor.
		meta_adapter::FileResolution::NotFound if id.starts_with('@') => {
			Some(IdTarget::Content(id.into()))
		}
		meta_adapter::FileResolution::NotFound => None,
	})
}

/// The entry a `file:{id}` scope is bound to. A BLOB content id binds no entry, so it grants
/// nothing: scopes are minted on the granting entry id (see the access-token handler).
pub async fn resolve_scope_entry(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	tn_id: TnId,
	scope_id: &str,
) -> Option<FileView> {
	match classify_id(meta, tn_id, scope_id).await {
		Ok(Some(IdTarget::Entry(v))) => Some(*v),
		Ok(Some(IdTarget::Content(_)) | None) | Err(_) => None,
	}
}

/// The entries an access check on `id` weighs: the entry `id` names, or every entry of the
/// content it names, managed ones included.
pub async fn access_entries(app: &App, tn_id: TnId, id: &str) -> ClResult<Vec<FileView>> {
	match classify_id(&app.meta_adapter, tn_id, id).await? {
		Some(IdTarget::Entry(v)) => Ok(vec![*v]),
		Some(IdTarget::Content(c)) => app.meta_adapter.list_content_entries(tn_id, &c).await,
		None => Ok(Vec::new()),
	}
}

/// The entries of `entries` the caller's context admits, each with its level, in input order.
/// An entry the lifecycle gate hides ([`check_lifecycle`]: trashed, pending, tombstone) drops out;
/// direct shares come from one query over the active entries.
///
/// One entry: it alone, at its level — `AccessLevel::None` too, so ABAC can still weigh record
/// ownership. Several: only the entries that grant something. `PermissionDenied` when entries pass
/// the lifecycle gate but none grants; `NotFound` when none passes.
pub async fn admitted(
	app: &App,
	tn_id: TnId,
	mut entries: Vec<FileView>,
	ctx: &FileAccessCtx<'_>,
	via_action: Option<&str>,
) -> ClResult<Vec<(FileView, AccessLevel)>> {
	if entries.len() <= 1 {
		let view = entries.pop().ok_or(Error::NotFound)?;
		let level = entry_level(app, tn_id, &view, ctx, via_action, None, false).await;
		let file = FileRef::from_view(&view, ctx.tenant_id_tag);
		let level = check_lifecycle(app, tn_id, &view, &file, ctx, level).await?;
		return Ok(vec![(view, level)]);
	}
	// A key with a drive entry looks its direct shares up like the unscoped subject it narrows
	// (only its drive-matched entries read them; root-matched ones never run the identity rungs).
	let share_scope = if has_drive_entry(ctx.scope) { None } else { ctx.scope };
	let direct = match (share_scope, entries.first().and_then(|e| e.file_id.as_deref())) {
		(None, Some(content_id)) if !ctx.user_id_tag.is_empty() => {
			app.meta_adapter
				.check_content_share_access(tn_id, content_id, ctx.user_id_tag)
				.await?
		}
		_ => Vec::new(),
	};
	let mut out = Vec::new();
	let mut visible = false;
	for view in entries {
		let inherited = direct
			.iter()
			.find(|(eid, _)| *eid == view.entry_id)
			.map(|(_, perm)| AccessLevel::from_perm_char(*perm));
		let level = entry_level(app, tn_id, &view, ctx, via_action, inherited, true).await;
		let file = FileRef::from_view(&view, ctx.tenant_id_tag);
		let checked = check_lifecycle(app, tn_id, &view, &file, ctx, level);
		let level = match checked.await {
			Ok(level) => level,
			Err(Error::NotFound) => continue,
			Err(e) => return Err(e),
		};
		visible = true;
		if level != AccessLevel::None {
			out.push((view, level));
		}
	}
	match out.is_empty() {
		false => Ok(out),
		true if visible => Err(Error::PermissionDenied),
		true => Err(Error::NotFound),
	}
}

/// The read resolver: of the entries the context [`admitted`], the one granting the highest level
/// (on a tie a local entry over a reference, which holds no bytes here, then lowest `e_id`). The
/// returned view is that admitted entry, so no sibling's metadata reaches the caller.
pub async fn union_access(
	app: &App,
	tn_id: TnId,
	entries: Vec<FileView>,
	ctx: &FileAccessCtx<'_>,
	via_action: Option<&str>,
) -> ClResult<(FileView, AccessLevel)> {
	let mut best: Option<(FileView, AccessLevel)> = None;
	for (view, level) in admitted(app, tn_id, entries, ctx, via_action).await? {
		if best.as_ref().is_none_or(|(b_view, b)| {
			level > *b
				|| (level == *b && b_view.upstream_tag.is_some() && view.upstream_tag.is_none())
		}) {
			best = Some((view, level));
		}
	}
	best.ok_or(Error::NotFound)
}

/// Exactly one of `candidates`, or `Conflict` when the id names several ("use the entry id").
/// Empty is `PermissionDenied`.
pub fn single_placement<T>(mut candidates: Vec<(FileView, T)>) -> ClResult<(FileView, T)> {
	// A content id never targets an action-managed entry while a user entry qualifies: managed
	// entries live and die with their action.
	if candidates.iter().any(|(v, _)| v.action_id.is_none()) {
		candidates.retain(|(v, _)| v.action_id.is_none());
	}
	match candidates.len() {
		0 => Err(Error::PermissionDenied),
		1 => candidates.pop().ok_or(Error::PermissionDenied),
		_ => Err(Error::Conflict("file id names several entries; use the entry id".into())),
	}
}

/// A mutation addresses a placement by its own entry id. `id` having resolved to `view`
/// through a content or variant id is refused as `NotFound`.
pub fn require_entry_id(view: &FileView, id: &str) -> ClResult<()> {
	if *view.entry_id == *id { Ok(()) } else { Err(Error::NotFound) }
}

/// Like [`require_entry_id`], but the placement's content id also passes (the client sends it
/// for cross-owner files; an ambiguous one was already refused by [`single_placement`]). A
/// variant id is still `NotFound`.
pub fn require_entry_or_content_id(view: &FileView, id: &str) -> ClResult<()> {
	if *view.entry_id == *id || view.file_id.as_deref() == Some(id) {
		Ok(())
	} else {
		Err(Error::NotFound)
	}
}

/// One entry's level, with the opt-in [`action_attachment_level`] when the caller names an action.
async fn entry_level(
	app: &App,
	tn_id: TnId,
	view: &FileView,
	ctx: &FileAccessCtx<'_>,
	via_action: Option<&str>,
	inherited_share: Option<AccessLevel>,
	skip_direct: bool,
) -> AccessLevel {
	let file = FileRef::from_view(view, ctx.tenant_id_tag);
	let level = access_level(app, tn_id, file, ctx, inherited_share, skip_direct).await;
	match via_action {
		Some(action_id) if !level.can_read() => {
			action_attachment_level(app, tn_id, &file, ctx, action_id).await
		}
		_ => level,
	}
}

/// Whether the caller may read `view` itself — access rungs and room, ignoring where it sits and
/// its lifecycle (trashed, tombstoned). Only for deciding who learns that an entry left a view.
pub async fn readable_ignoring_lifecycle(
	app: &App,
	tn_id: TnId,
	view: &FileView,
	ctx: &FileAccessCtx<'_>,
) -> bool {
	entry_level(app, tn_id, view, ctx, None, None, false).await.can_read()
}

/// The visibility rung: `Read` when the file's `visibility` admits the caller and its channel is
/// within their ambient reach, else `None`. A scoped caller is scored as an anonymous guest — its
/// `user_id_tag` is the tenant's own and must not be scored against the tenant's relationships.
/// Fails closed on a relation lookup error.
async fn visibility_level(
	app: &App,
	tn_id: TnId,
	file: &FileRef<'_>,
	ctx: &FileAccessCtx<'_>,
) -> AccessLevel {
	let ctx = &ctx.visibility_subject();
	let is_real_auth = !ctx.user_id_tag.is_empty() && ctx.user_id_tag != "guest";
	// Only 'F'/'C' need the profile row; 'V' is settled by authentication alone.
	let rel = if is_real_auth
		&& abac::visibility_needs_relation(abac::VisibilityLevel::from_char(file.visibility))
	{
		match abac::subject_relation_to_tenant(app, tn_id, ctx.user_id_tag).await {
			Ok(rel) => rel,
			Err(e) => {
				warn!("subject_relation_to_tenant failed, denying visibility read: {}", e);
				return AccessLevel::None;
			}
		}
	} else {
		meta_adapter::ProfileRelation::default()
	};
	// The room governs ambient reach, visibility included.
	if visibility_grants_read(file.visibility, is_real_auth, rel)
		&& channel_admits(app, tn_id, file.channel, ctx).await
	{
		AccessLevel::Read
	} else {
		AccessLevel::None
	}
}

/// Whether the file's own `visibility` alone grants a caller `Read` — the decision of
/// [`get_access_level`]'s final rung, which has already replaced a scoped caller by a guest
/// (`is_real_auth = false`, default `rel`). `'P'` grants anyone.
///
/// Provenance is deliberately NOT a gate. A cross-context placement's `visibility` is
/// authored locally by the placing member — a community Pin lands at `'C'` — so refusing
/// mirrored rows here hid every pin from the members it was placed for, while `file::list`
/// and `search` showed it. What a mirror withholds is *owner* standing, and that happens
/// upstream of this function: `get_access_level` resolves ownership, roles and FSHR first,
/// so `is_owner` is provably `false` below and `Direct` (a revoked FSHR share) still grants
/// nothing.
///
/// `rel` is the subject's relationship *to the tenant*, loaded by the caller (see
/// [`abac::subject_relation_to_tenant`]) — `follower` is "they follow us".
pub fn visibility_grants_read(
	visibility: Option<char>,
	is_real_auth: bool,
	rel: meta_adapter::ProfileRelation,
) -> bool {
	abac::relationship_level(false, rel.connected, rel.follower, is_real_auth)
		.can_access(abac::VisibilityLevel::from_char(visibility))
}

/// Check file access and return file view with access level
///
/// This is the main helper for WebSocket handlers. It:
/// 1. Loads the entries `file_id` names ([`access_entries`]: one entry, or every entry of a
///    content id)
/// 2. Takes the union over them ([`union_access`]: scope, identity and visibility rungs per
///    entry; `ctx.scope` carries the delegated scope)
/// 3. Caps it by the `'F'` share entry when opened `?via=` an embedding (unscoped callers only)
/// 4. Returns combined result (`file_view` = the granting entry) or error
pub async fn check_file_access(
	app: &App,
	tn_id: TnId,
	file_id: &str,
	ctx: &FileAccessCtx<'_>,
	via: Option<&str>,
) -> Result<FileAccessResult, FileAccessError> {
	let entries = access_entries(app, tn_id, file_id)
		.await
		.map_err(|e| FileAccessError::InternalError(e.to_string()))?;
	access_result(app, tn_id, entries, ctx, via).await
}

/// The placement resolver: of the entries of `id` the context [`admitted`], those granting at
/// least `needed`. Exactly one → it; none → `PermissionDenied`; several → `Conflict` (409, "use
/// the entry id"). An entry id resolves to itself, then is access-checked.
pub async fn resolve_placement(
	app: &App,
	tn_id: TnId,
	id: &str,
	ctx: &FileAccessCtx<'_>,
	needed: AccessLevel,
) -> ClResult<FileAccessResult> {
	let entries = access_entries(app, tn_id, id).await?;
	let mut candidates = admitted(app, tn_id, entries, ctx, None).await?;
	candidates.retain(|(_, level)| *level != AccessLevel::None && *level >= needed);
	let (file_view, access_level) = single_placement(candidates)?;
	Ok(FileAccessResult { file_view, access_level, read_only: !access_level.can_write() })
}

async fn access_result(
	app: &App,
	tn_id: TnId,
	entries: Vec<FileView>,
	ctx: &FileAccessCtx<'_>,
	via: Option<&str>,
) -> Result<FileAccessResult, FileAccessError> {
	let (file_view, mut access_level) = match union_access(app, tn_id, entries, ctx, None).await {
		Ok(r) => r,
		Err(Error::NotFound) => return Err(FileAccessError::NotFound),
		Err(Error::PermissionDenied) => return Err(FileAccessError::AccessDenied),
		Err(e) => return Err(FileAccessError::InternalError(e.to_string())),
	};

	// Cap access by file-to-file share entry when opened via embedding
	// (resource = target, subject = the embedding container)
	// A key with a drive entry is the unscoped subject narrowed: the cap applies to it too.
	if let Some(via_file_id) = via
		&& (ctx.scope.is_none() || has_drive_entry(ctx.scope))
		&& access_level != AccessLevel::None
	{
		// The embedding container is named by any file id — a deduplicated content id names
		// several placements. Share entries hold entry ids: weigh every placement the caller
		// reaches, and take the best link. None (or a lookup failure) means no embedding: deny.
		let vias = access_entries(app, tn_id, via_file_id).await.unwrap_or_default();
		let reachable = admitted(app, tn_id, vias, ctx, None).await.unwrap_or_default();
		let mut link: Option<AccessLevel> = None;
		for (v, _) in &reachable {
			if let Ok(Some(perm)) = app
				.meta_adapter
				.check_share_access(tn_id, 'F', &file_view.entry_id, 'F', &v.entry_id)
				.await
			{
				let perm = AccessLevel::from_perm_char(perm);
				link = Some(link.map_or(perm, |l| l.max(perm)));
			}
		}
		access_level = link.map_or(AccessLevel::None, |p| access_level.min(p));
	}

	if access_level == AccessLevel::None {
		return Err(FileAccessError::AccessDenied);
	}

	let read_only = !access_level.can_write();

	Ok(FileAccessResult { file_view, access_level, read_only })
}

/// Result of checking whether a file is allowed by scope
pub enum ScopeCheck {
	/// No scope restriction — fall through to normal access checks
	NoScope,
	/// File is within scope with this access level
	Allowed(AccessLevel),
	/// File is outside scope — deny access
	Denied,
}

/// Check if a file operation is allowed by scope.
///
/// Returns `ScopeCheck::NoScope` when there is no scope restriction,
/// `ScopeCheck::Allowed(level)` when the file is within scope,
/// or `ScopeCheck::Denied` when the file is outside scope.
///
/// Each `file:` root names an entry; it is resolved like `read_file` and matched against
/// `file`'s `entry_id`, or against its `root_id` by the root's content `file_id` or `kept_for`
/// ([`naming_root`]; no folder subtree, no links). Otherwise [`drive_level`]: any entry in a
/// listed drive (the caller's access check narrowed it). `apkg:` and `rfile:` grant nothing here.
pub async fn check_scope_allows_file(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	tn_id: TnId,
	tenant_id_tag: &str,
	scope: Option<&str>,
	file: &FileView,
) -> ScopeCheck {
	let Some(scope_str) = scope else { return ScopeCheck::NoScope };
	// A malformed or capability-only scope carries no file grant: deny (least privilege)
	let Some(set) = ScopeSet::parse(scope_str) else { return ScopeCheck::Denied };
	let roots = resolved_roots(meta, tn_id, &set).await;
	if let Some((_, level)) = naming_root(&roots, &FileRef::from_view(file, tenant_id_tag)) {
		return ScopeCheck::Allowed(level);
	}
	match drive_level(&set, file.channel.as_deref(), tenant_id_tag) {
		Some(level) => ScopeCheck::Allowed(level),
		None => ScopeCheck::Denied,
	}
}

/// Check if a scoped token allows file creation, honoring folder subtrees.
///
/// Like the simple document-tree scope check (Write scope where
/// `root_id == scope_file_id`), but also permits creation when the new file's
/// parent is the scoped folder itself or a descendant of it. This is the path
/// used by folder share links with editor (Write) access, letting guests upload
/// directly into the shared folder (or any subfolder).
///
/// The most specific entry of the list decides, and must be at level `W`:
/// - a file root whose content `file_id` is `root_id` (document-tree rule);
/// - else the deepest folder root that is `parent_id` or holds it (folder-subtree rule; only
///   folder roots, so a document/file root can't authorize creation across its `parent_id`
///   siblings) — a nested root lowers or raises the drive level inside it;
/// - else the drive entry holding the parent's drive ([`drive_level`]);
/// - at a drive root (no parent), any drive entry at `W` — a coarse pre-check only: the landing
///   drive's own level (must be `W`) is enforced by the handler's `resolve_child_channel`.
///
/// `rfile:` has no local grant. Returns `Ok(())` if allowed, `Err(Error::PermissionDenied)` if
/// denied.
pub async fn check_scope_allows_create_in(
	meta: &Arc<dyn meta_adapter::MetaAdapter>,
	cache: &DirCache,
	tn_id: TnId,
	tenant_id_tag: &str,
	scope: Option<&str>,
	parent_id: Option<&str>,
	root_id: Option<&str>,
) -> Result<(), Error> {
	let Some(scope_str) = scope else { return Ok(()) };
	// A malformed or capability-only scope carries no file grant: deny (least privilege)
	let Some(set) = ScopeSet::parse(scope_str) else {
		return Err(Error::PermissionDenied);
	};
	// Middleware already restricts `apkg:publish` (always the only entry) to /api/files/apkg/
	if set.single() == Some(&TokenScope::ApkgPublish) {
		return Ok(());
	}
	let writes = |level: AccessLevel| {
		if level.can_write() { Ok(()) } else { Err(Error::PermissionDenied) }
	};
	// The roots name entries; `root_id` names content.
	let roots = resolved_roots(meta, tn_id, &set).await;
	if let Some((_, level)) = roots
		.iter()
		.find(|(r, _)| root_id.is_some_and(|id| Some(id) == r.file_id.as_deref()))
	{
		return writes(*level);
	}
	let Some(parent) = parent_id.filter(|p| *p != meta_adapter::ROOT_PARENT_ID) else {
		return if set.drives().any(|(_, level)| level.can_write()) {
			Ok(())
		} else {
			Err(Error::PermissionDenied)
		};
	};
	if let Some((_, level)) = nearest_folder_root(meta, cache, tn_id, &roots, parent, true).await? {
		return writes(*level);
	}
	match meta.read_file(tn_id, parent).await? {
		Some(p) => writes(
			drive_level(&set, p.channel.as_deref(), tenant_id_tag).unwrap_or(AccessLevel::None),
		),
		None => Err(Error::PermissionDenied),
	}
}

/// The scope char a token mint may stamp for a caller who asked for `requested` and
/// actually holds `held`: never more than they hold, and never share-management
/// authority — [`AccessLevel::to_scope_char`] caps `Admin` at `'W'`. `None` when nothing
/// may be granted.
///
/// Shared by both minting paths in `cloudillo_auth::handler::get_access_token` so a cap
/// can never be tightened on one and forgotten on the other.
pub fn scope_char_within(requested: AccessLevel, held: AccessLevel) -> Option<char> {
	requested.min(held).to_scope_char()
}

/// Returns true when a scoped token is itself sufficient authorization for a
/// collection-level operation, letting the middleware skip the role/quota path.
///
/// A file share link with Write access authorizes file *creation* only; the
/// file handlers (`check_scope_allows_create_in`) then enforce the scope's
/// subtree boundary. It must NOT authorize action/app creation, trash emptying,
/// or any other collection operation.
pub fn scope_grants_collection_op(scope: Option<&str>, resource_type: &str, action: &str) -> bool {
	let Some(scope) = scope else { return false };
	// Any file root at `W`. `Write` is the top of the scope vocabulary —
	// `AccessLevel::to_scope_char` caps `Admin` at `'W'` and `TokenScope::parse` (behind
	// `ScopeSet::parse`) refuses any other char, so `Admin` is unreachable here.
	ScopeSet::parse(scope)
		.is_some_and(|set| set.file_roots().any(|(_, level)| level == AccessLevel::Write))
		&& resource_type == "file"
		&& action == "create"
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn visibility_subject_strips_a_scoped_caller_to_a_guest() {
		let roles: [Box<str>; 1] = ["leader".into()];
		let scoped = FileAccessCtx {
			user_id_tag: "alice",
			tenant_id_tag: "club",
			user_roles: &roles,
			hatted: true,
			scope: Some("file:f1~x:R"),
			names_holder: true,
		};
		let g = scoped.visibility_subject();
		assert_eq!(
			(g.user_id_tag, g.tenant_id_tag, g.user_roles.len(), g.hatted, g.scope),
			("", "club", 0, false, None)
		);

		let plain = FileAccessCtx { scope: None, ..scoped };
		let p = plain.visibility_subject();
		assert_eq!(
			(p.user_id_tag, p.tenant_id_tag, p.user_roles.len(), p.hatted, p.scope),
			("alice", "club", 1, true, None)
		);
	}

	#[tokio::test]
	#[allow(clippy::unwrap_used)]
	async fn folder_scope_bounds_create_to_its_root_subtree() {
		use cloudillo_meta_adapter_sqlite::MetaAdapterSqlite;
		use cloudillo_types::meta_adapter::{CreateFile, FileStatus, MetaAdapter as _};

		let temp = tempfile::TempDir::new().unwrap();
		let pool = Arc::new(cloudillo_types::worker::WorkerPool::new(1, 1, 1));
		let adapter = MetaAdapterSqlite::new(
			pool,
			temp.path(),
			std::sync::Arc::new(cloudillo_types::secret_box::SecretBox::disabled()),
		)
		.await
		.unwrap();
		let tn_id = TnId(1);
		adapter.create_tenant(tn_id, "owner").await.ok();
		for (id, parent) in [("PB", None), ("PB1", Some("PB")), ("OTHER", None)] {
			let opts = CreateFile {
				file_id: Some(id.into()),
				parent_id: parent.map(Into::into),
				content_type: "application/x-folder".into(),
				file_name: id.into(),
				file_tp: Some("FLDR".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			};
			adapter.create_file(tn_id, opts).await.unwrap();
		}
		let meta: Arc<dyn meta_adapter::MetaAdapter> = Arc::new(adapter);
		let cache = DirCache::new(64);

		for (scope, parent, allowed) in [
			("file:PB:W", Some("PB"), true),
			("file:PB:W", Some("PB1"), true),
			("file:PB:W", Some("OTHER"), false),
			("file:PB:W", None, false),
			("file:PB1:W", Some("PB"), false),
			("file:MISSING:W", Some("PB"), false),
			("file:PB:R", Some("PB"), false),
			("rfile:bob.example:PB:W", Some("PB"), false),
			("device:PB", Some("PB"), false),
		] {
			let r = check_scope_allows_create_in(
				&meta,
				&cache,
				tn_id,
				"owner",
				Some(scope),
				parent,
				None,
			)
			.await;
			assert_eq!(r.is_ok(), allowed, "{scope} into {parent:?}");
		}
	}

	#[test]
	fn folder_write_scope_grants_file_create() {
		assert!(scope_grants_collection_op(Some("file:f1~abc:W"), "file", "create"));
		assert!(!scope_grants_collection_op(Some("rfile:bob.example:f1~abc:W"), "file", "create"));
		// Several entries: any file root at `W`; a drive entry never counts.
		assert!(scope_grants_collection_op(
			Some("file:__root__:R,file:f1~abc:R,file:f2~abc:W"),
			"file",
			"create"
		));
		assert!(!scope_grants_collection_op(
			Some("file:__root__:W,file:f1~abc:R"),
			"file",
			"create"
		));
	}

	#[test]
	fn write_scope_denies_non_file_create_ops() {
		assert!(!scope_grants_collection_op(Some("file:f1~abc:W"), "action", "create"));
		assert!(!scope_grants_collection_op(Some("file:f1~abc:W"), "file", "delete"));
	}

	#[test]
	fn read_scope_denies_file_create() {
		assert!(!scope_grants_collection_op(Some("file:f1~abc:R"), "file", "create"));
	}

	#[test]
	fn no_scope_denies_file_create() {
		assert!(!scope_grants_collection_op(None, "file", "create"));
	}

	#[test]
	fn unparseable_scope_denies_file_create() {
		assert!(!scope_grants_collection_op(Some("not-a-valid-scope"), "file", "create"));
	}

	#[test]
	fn role_access_level_requires_a_known_role() {
		// The federated-stranger case.
		assert_eq!(role_access_level(&[]), AccessLevel::None);
		// A single empty role string is not a role.
		assert_eq!(role_access_level(&["".into()]), AccessLevel::None);
		assert_eq!(role_access_level(&["SADM".into()]), AccessLevel::None);
	}

	#[test]
	fn role_access_level_maps_community_roles() {
		// A derived follower (expanded to public+follower) gets no file access.
		assert_eq!(role_access_level(&["public".into()]), AccessLevel::None);
		assert_eq!(role_access_level(&["follower".into()]), AccessLevel::None);
		assert_eq!(role_access_level(&["public".into(), "follower".into()]), AccessLevel::None);
		assert_eq!(role_access_level(&["supporter".into()]), AccessLevel::Read);
		assert_eq!(role_access_level(&["contributor".into()]), AccessLevel::Write);
		assert_eq!(role_access_level(&["moderator".into()]), AccessLevel::Write);
		// Leadership over a local file carries share management, hence Admin not Write.
		assert_eq!(role_access_level(&["leader".into()]), AccessLevel::Admin);
		// The highest role in a mixed set wins.
		assert_eq!(
			role_access_level(&["public".into(), "follower".into(), "leader".into()]),
			AccessLevel::Admin
		);
		assert_eq!(role_access_level(&["public".into(), "contributor".into()]), AccessLevel::Write);
	}

	#[test]
	fn channel_gate_only_admits_enterable_rooms() {
		let set: &[Box<str>] = &["@t.example~open".into()];
		assert!(channel_in("@t.example~open", Some(set)));
		assert!(!channel_in("@t.example~closed", Some(set)));
		assert!(!channel_in("@t.example~open", Some(&[])));
		// The tenant itself is unrestricted.
		assert!(channel_in("@t.example~closed", None));
	}

	/// The node an FSHR-accepted entry is mirrored from — `entries.upstream_tag`, not its owner.
	const UPSTREAM: &str = "alice.example.com";
	const ATTACKER: &str = "mallory.example.com";

	#[test]
	fn fshr_from_a_non_upstream_grants_nothing() {
		// The action row is stored before `fshr::on_create` runs and a hook denial does not roll it
		// back, so any contributor — or any followed peer posting to the inbox — can self-address
		// an FSHR naming someone else's file. Every sub-type must be inert, `ADMIN` above all: it
		// would otherwise read back as share-manager standing with an admin grant ceiling.
		for sub_typ in [Some("ADMIN"), Some("WRITE"), Some("COMMENT"), Some("READ"), None] {
			assert_eq!(
				fshr_grant_level("FSHR", sub_typ, ATTACKER, Some(UPSTREAM), "f1~doc"),
				AccessLevel::None,
				"{sub_typ:?} from a non-upstream issuer must grant nothing"
			);
		}
	}

	#[test]
	fn fshr_from_the_upstream_grants_its_sub_type() {
		// The live path: on the recipient's node `fshr::on_accept` writes `upstream_tag = issuer`, so
		// the grant resolves exactly as the sender sent it. It stays live because `get_access_level`'s
		// owner shortcut is gated on `upstream_id_tag.is_none()` — without that gate the recipient
		// tenant would return `Admin` at step 1 and never reach here.
		for (sub_typ, level) in [
			(Some("ADMIN"), AccessLevel::Admin),
			(Some("WRITE"), AccessLevel::Write),
			(Some("COMMENT"), AccessLevel::Comment),
			(Some("READ"), AccessLevel::Read),
			(None, AccessLevel::Read),
		] {
			assert_eq!(
				fshr_grant_level("FSHR", sub_typ, UPSTREAM, Some(UPSTREAM), "f1~doc"),
				level
			);
		}
	}

	#[test]
	fn a_del_from_the_upstream_revokes_rather_than_granting_read() {
		// `delete_share` drops the `share_entries` row and emits an FSHR `DEL`, which — same key —
		// overwrites the grant. Falling through to the catch-all would hand the read back.
		assert_eq!(
			fshr_grant_level("FSHR", Some("DEL"), UPSTREAM, Some(UPSTREAM), "f1~doc"),
			AccessLevel::None
		);
	}

	#[test]
	fn fshr_on_a_locally_originating_row_grants_nothing() {
		// `upstream_tag` NULL means the row originates here: nobody is in a position to have granted
		// access to it from elsewhere, so no FSHR on it is credible — not even from the owner, whose
		// own access already resolved at step 1.
		for issuer in [UPSTREAM, ATTACKER] {
			for sub_typ in [Some("ADMIN"), Some("WRITE"), Some("COMMENT"), Some("READ"), None] {
				assert_eq!(
					fshr_grant_level("FSHR", sub_typ, issuer, None, "f1~doc"),
					AccessLevel::None,
					"{sub_typ:?} on a local row must grant nothing"
				);
			}
		}
	}

	#[test]
	fn only_fshr_rows_grant_anything() {
		// The key is `FSHR:{file}:{audience}`, but `get_action_by_key` does not filter on type.
		assert_eq!(
			fshr_grant_level("CONN", Some("ADMIN"), UPSTREAM, Some(UPSTREAM), "f1~doc"),
			AccessLevel::None
		);
	}

	fn entry(entry_id: &str, action_id: Option<&str>) -> (FileView, ()) {
		let json = serde_json::json!({
			"id": entry_id, "contentId": "f1~c", "fileName": "x", "createdAt": "1970-01-01T00:00:00Z", "status": "active",
		});
		let Ok(mut view) = serde_json::from_value::<FileView>(json) else {
			unreachable!("file view");
		};
		view.action_id = action_id.map(Into::into);
		(view, ())
	}

	/// PMG-04: a content id skips managed entries while a user entry qualifies; managed only →
	/// one is picked, several are a `Conflict`.
	#[test]
	fn single_placement_skips_managed_entries() {
		let picked = single_placement(vec![entry("m1", Some("a1~x")), entry("u1", None)]);
		assert!(matches!(picked, Ok((v, ())) if &*v.entry_id == "u1"));

		let picked = single_placement(vec![entry("m1", Some("a1~x"))]);
		assert!(matches!(picked, Ok((v, ())) if &*v.entry_id == "m1"));

		let picked = single_placement(vec![entry("m1", Some("a1~x")), entry("m2", Some("a1~y"))]);
		assert!(matches!(picked, Err(Error::Conflict(_))));

		let picked = single_placement(vec![entry("u1", None), entry("u2", None)]);
		assert!(matches!(picked, Err(Error::Conflict(_))));
	}
}

// vim: ts=4
