// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Matrix objects, seeded by direct adapter writes: the level-layer set (every Active Blob file
//! shape × visibility, every Active action shape × visibility × issuer) plus the objects the
//! curated rows name.
//!
//! Each object carries the facts the oracle needs as plain data (owner, upstream, parent,
//! root, shares, refs) — the oracle never reads production code.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use cloudillo::App;
use cloudillo::action_types::CreateAction;
use cloudillo::auth_adapter::{ActionToken, CreateApiKeyOptions};
use cloudillo::blob_adapter::CreateBlobOptions;
use cloudillo::meta_adapter::{
	Action, ActionId, CreateFile, CreateRefOptions, CreateShareEntry, FileId, FileStatus,
	FileVariant, FinalizeActionOptions, InstallApp, SHARE_FILE_REF_TYPE, TRASH_PARENT_ID,
	UpdateActionDataOptions,
};
use cloudillo::types::{Patch, Timestamp, TnId};
use cloudillo_core::channels::absolute_channel;
use serde_json::json;

use crate::fixture::{CHANNELS, CLUB, RemoteId, Remotes, Tenant, Tenants, sign};

/// Visibility axis: `P V F C S` and Direct (`None`).
pub const VIS: [Option<char>; 6] = [Some('P'), Some('V'), Some('F'), Some('C'), Some('S'), None];

/// Committed minimal app package (one `index.html` entry).
const APKG: &[u8] = include_bytes!("fixtures/app.apkg");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileShape {
	/// `owner_tag` NULL: the tenant owns it.
	TenantOwned,
	/// Community only: `owner_tag` = `m_contributor`.
	MemberOwned,
	/// `upstream_tag` = `connected`, plus an `FSHR:{file}:{tenant}` WRITE row issued by it.
	MirroredFshr,
	/// `upstream_tag` = `connected`, no FSHR row (Pin/Place copy; placer = the tenant).
	MirroredPlacer,
	/// `FLDR`; carries a `U` WRITE share for `g_folder`.
	Folder,
	/// Child of the tenant's canonical folder (Direct, active) — inherits `g_folder`'s share.
	FolderChild,
	/// `root_id` = the tenant's canonical doc root.
	DocChild,
	/// Target of an `F→F` share (`subject_id` = canonical doc root, permission `R`).
	LinkTarget,
	/// `preset = apkg`; installed via `install_app` when active.
	Apkg,
	/// CRDT kept for the canonical doc root, with a `kept_epoch`: an original that can be
	/// restored. Shared like `TenantOwned`.
	Kept,
	/// The same without a `kept_epoch`: the converted copy a restore leaves.
	Discarded,
	/// A converted document that was purged (one per tenant, Direct, tombstoned).
	GoneRoot,
	/// Active original kept for the `GoneRoot`.
	KeptOfGone,
	/// BLOB embedded in the `GoneRoot` (`root_id`), outliving it through `KeptOfGone`. Shared like
	/// `TenantOwned`, so each share level meets a missing document.
	OrphanChild,
	/// A converted document in the trash (one per tenant, Direct).
	TrashedRoot,
	/// Active original kept for the `TrashedRoot`.
	KeptOfTrashed,
	/// BLOB embedded in the `TrashedRoot`; shared like `OrphanChild`.
	ChildOfTrashed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
	Blob,
	Crdt,
	Rtdb,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileLife {
	Active,
	/// Active row moved under `TRASH_PARENT_ID`.
	Trashed,
	/// `status = 'P'`.
	Pending,
	/// Finalized, then purged by the adapter's tombstone delete (`status = 'D'`).
	Tombstoned,
}

#[derive(Clone, Debug)]
pub struct FileSpec {
	pub name: String,
	pub tn: &'static str,
	pub vis: Option<char>,
	pub shape: FileShape,
	pub kind: FileKind,
	pub life: FileLife,
	/// Bare room name; seeded as `@{tn}~{name}`.
	pub channel: Option<&'static str>,
}

/// A seeded share entry on a file.
#[derive(Clone, Debug)]
pub struct Share {
	/// `'U'` (user) or `'F'` (file link).
	pub subject_type: char,
	pub subject_id: String,
	pub perm: char,
	pub expired: bool,
}

/// A seeded share-link ref.
#[derive(Clone, Debug)]
pub struct ShareRef {
	pub ref_id: String,
	pub access: char,
}

#[derive(Clone, Debug)]
pub struct FileObj {
	pub spec: FileSpec,
	pub tn_id: TnId,
	pub file_id: String,
	/// The seeded entry's id (empty until seeded).
	pub entry_id: String,
	pub parent_id: Option<String>,
	pub root_id: Option<String>,
	/// Content id of the document this file is kept for; set = read-only.
	pub kept_for: Option<String>,
	/// Lifecycle of the document `root_id` names (`None` = not embedded).
	pub root_life: Option<FileLife>,
	/// Content ids of the active files kept for that document in this file's drive.
	pub root_kept: Vec<String>,
	pub owner_tag: Option<String>,
	pub upstream_tag: Option<String>,
	/// `(issuer, audience, sub_typ)` of the seeded FSHR row.
	pub fshr: Option<(String, String, &'static str)>,
	/// Share entries on this file (not inherited ones).
	pub shares: Vec<Share>,
	pub refs: Vec<ShareRef>,
	/// Id of the seeded `'F'` share entry.
	pub link_share: Option<i64>,
	/// Blob variant id (Blob/Apkg kinds).
	pub blob_id: Option<String>,
	/// `(app_name, publisher_tag)` when installed.
	pub installed: Option<(String, String)>,
}

impl FileObj {
	/// The id a per-file route names: the content id, except for a trashed or pending row,
	/// which only its own entry id reaches.
	pub fn path_id(&self) -> &str {
		match self.spec.life {
			FileLife::Trashed | FileLife::Pending => &self.entry_id,
			FileLife::Active | FileLife::Tombstoned => &self.file_id,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionShape {
	/// Subscribable `CONV`; `subscriber` holds a `SUBS` row on every one.
	Container,
	/// Plain `POST`.
	Post,
	/// `MSG` under the tenant-issued active container of the same visibility.
	Child,
	/// club only: `POST` by `hatted` wearing `peer`'s hat (`h`), endorsed by a peer `APRV`.
	HatRelayed,
	/// club only: `m_contributor`'s `POST` to `peer` wearing club's own hat — one club relayed.
	HatRelay,
	/// `POST` at Direct with `audience = direct`.
	DirectAudience,
	/// `INVT` at Direct with `audience = direct` and `subject` = the tenant's active Direct
	/// container, which `subscriber` holds a `SUBS` row on.
	OnContainer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issuer {
	/// Signed by the tenant's own profile key.
	Tenant,
	/// alice: `connected`; club: `m_contributor`; HatRelayed: `hatted`.
	Remote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionLife {
	Active,
	/// Status `D` (soft-deleted).
	Deleted,
	/// Status `C` (pending confirmation).
	Pending,
	/// `@` draft, status `R`: no `action_id`, no token.
	Draft,
	/// `@` draft, status `S`, `created_at` = publish time (+1 day).
	Scheduled,
	/// Status `X` (rejected): curated only, not in the generated `lives`.
	Rejected,
}

impl ActionLife {
	pub fn status(self) -> char {
		match self {
			Self::Active => 'A',
			Self::Deleted => 'D',
			Self::Pending => 'C',
			Self::Draft => 'R',
			Self::Scheduled => 'S',
			Self::Rejected => 'X',
		}
	}

	pub fn is_draft(self) -> bool {
		matches!(self, Self::Draft | Self::Scheduled)
	}
}

#[derive(Clone, Debug)]
pub struct ActionSpec {
	pub name: String,
	pub tn: &'static str,
	pub typ: ActionShape,
	pub vis: Option<char>,
	pub issuer: Issuer,
	pub life: ActionLife,
	/// `audience = tenant` (curated accept/reject objects).
	pub to_tenant: bool,
	/// Bare room name; seeded as `@{tn}~{name}` on the row and the token.
	pub channel: Option<&'static str>,
}

#[derive(Debug)]
pub struct ActionObj {
	pub spec: ActionSpec,
	pub tn_id: TnId,
	/// `a1~…` (hash of the token); empty for drafts — address those via [`ActionObj::key`].
	pub action_id: String,
	/// Draft row id.
	pub a_id: AtomicU64,
	/// `CONV` / `POST` / `MSG` / `INVT`.
	pub typ: &'static str,
	pub issuer_tag: String,
	pub audience_tag: Option<String>,
	/// Container `action_id` (Child); also stored as `root_id`.
	pub parent_id: Option<String>,
	/// Container `action_id` the row names as `subject` (OnContainer).
	pub subject: Option<String>,
	pub hat_tag: Option<String>,
	/// Absolute `@{tn}~{name}` of `spec.channel`.
	pub channel: Option<Box<str>>,
	pub content: serde_json::Value,
	/// The stored signed token (`None` for drafts).
	pub token: Option<String>,
	/// `action_id` of `peer`'s endorsing `APRV` (HatRelayed).
	pub aprv_id: Option<String>,
	/// `action_id` of `subscriber`'s `SUBS` row (Container).
	pub subs_id: Option<String>,
}

impl ActionObj {
	/// The id the adapter and routes accept: `action_id`, or `@{a_id}` for drafts.
	pub fn key(&self) -> String {
		if self.action_id.is_empty() {
			format!("@{}", self.a_id.load(Ordering::Relaxed))
		} else {
			self.action_id.clone()
		}
	}
}

pub enum Obj {
	File(FileObj),
	Action(ActionObj),
}

/// API keys minted on alice (`.plaintext_key`).
pub struct ApiKeys {
	pub unscoped: String,
	/// `file:{alice doc root}:R`.
	pub file_read: String,
	pub dav: String,
	/// Unscoped, `expires_at` in the past.
	pub expired: String,
	/// `carddav:read` only.
	pub carddav_r: String,
	/// `carddav:read,carddav:write,caldav:read,caldav:write` (key 7).
	pub dav_rw: String,
	/// club's own unscoped key (key 6).
	pub club: String,
	/// A native client's key without the log: `file:{alice canonical folder entry}:W,
	/// notifications:push` (key 8), and that scope string.
	pub device: String,
	pub device_scope: String,
	/// The full native-client key, `file:{folder}:W,notifications:read,notifications:push`
	/// (key 9), and that scope string.
	pub device_notif: String,
	pub device_notif_scope: String,
	/// `rfile:peer.test:f1~zqm-remote:W` (key 10): bound to a folder on another context, and
	/// that scope string.
	pub rfile: String,
	pub rfile_scope: String,
	/// Drive scopes (keys 11..13): `file:__root__:W` (the main drive), `file:~close-friends:W`
	/// (one room), `file:*:R` (every drive alice can enter).
	pub drive_main: String,
	pub drive_room: String,
	pub drive_all: String,
	/// club member keys of `m-leader.test` (keys 14, 15): `file:*:W`, and
	/// `file:{club canonical folder entry}:R` with that scope string.
	pub member_all: String,
	pub member_folder: String,
	pub member_folder_scope: String,
	/// Multi-root keys (keys 16, 17 on alice; 18 on club), each with its scope string.
	/// `multi`: `file:{canonical folder entry}:W,file:{folder-blob-p-active entry}:R`, two
	/// disjoint roots. `mixed`: `file:__root__:W,file:{canonical folder entry}:R`, the main drive
	/// with a read-only root inside it. `member_multi`: club member key of `m-leader.test`,
	/// `file:{club canonical folder entry}:R,file:{club folder-blob-p-active entry}:W`.
	pub multi: String,
	pub multi_scope: String,
	pub mixed: String,
	pub mixed_scope: String,
	pub member_multi: String,
	pub member_multi_scope: String,
	/// Community-owned club keys (19..21, `kind = community`, created by `m-leader.test`), acting
	/// as club itself: `file:{club canonical folder entry}:W` with that scope string,
	/// `file:__root__:R`, and one with no scope at all (refused at use).
	pub community_folder: String,
	pub community_folder_scope: String,
	pub community_drive: String,
	pub community_unscoped: String,
	/// Post-only club keys named `zqmatrix-post` ([`POST_SCOPE`]): a member key of
	/// `m-leader.test` (22) and a community key created by `m-leader.test` (23).
	pub member_post: String,
	pub community_post: String,
}

/// Scope of keys 22, 23: post messages into club's `~open-contrib` only.
pub const POST_SCOPE: &str = "messages:post:~open-contrib";

/// Scope strings of keys 11..13 ([`ApiKeys::drive_main`] and on).
pub const DRIVE_MAIN_SCOPE: &str = "file:__root__:W";
pub const DRIVE_ROOM_SCOPE: &str = "file:~close-friends:W";
pub const DRIVE_ALL_SCOPE: &str = "file:*:R";

/// Non-level files the curated rows use (both tenants); `tenant-crdt-d-active` is also the
/// canonical doc root; `linktarget-crdt-d-active` is the `via-embed` scope target.
const CURATED_FILES: [&str; 14] = [
	"linktarget-crdt-d-active",
	"mirroredfshr-crdt-p-active",
	"tenant-blob-p-trashed",
	"tenant-blob-p-pending",
	"tenant-blob-p-tombstoned",
	"folderchild-blob-p-pending",
	"memberowned-blob-p-pending",
	"docchild-blob-d-pending",
	"folder-blob-p-trashed",
	"apkg-blob-p-trashed",
	"tenant-crdt-p-active",
	"tenant-crdt-d-active",
	"tenant-rtdb-d-active",
	"docchild-crdt-d-active",
];

fn meaningful(is_club: bool, s: &FileSpec) -> bool {
	if s.shape == FileShape::MemberOwned && !is_club {
		return false;
	}
	// The groups of converted documents: Direct and public only, the full axis adds nothing.
	let p_or_direct = matches!(s.vis, Some('P') | None);
	match s.shape {
		FileShape::Kept
		| FileShape::Discarded
		| FileShape::KeptOfGone
		| FileShape::KeptOfTrashed => {
			return s.kind == FileKind::Crdt && s.life == FileLife::Active && p_or_direct;
		}
		FileShape::OrphanChild | FileShape::ChildOfTrashed => {
			return s.kind == FileKind::Blob && s.life == FileLife::Active && p_or_direct;
		}
		// One document per tenant: its group names it by id.
		FileShape::GoneRoot | FileShape::TrashedRoot => {
			let id = file_id(s.tn, &s.name);
			return id == gone_root(s.tn) || id == trashed_root(s.tn);
		}
		_ => {}
	}
	(s.kind == FileKind::Blob && s.life == FileLife::Active)
		|| CURATED_FILES.contains(&s.name.as_str())
}

/// Dedicated `cur-*` object of one (mutating) curated row.
fn is_curated(name: &str) -> bool {
	name.starts_with("cur-")
}

/// Level-layer object: Active Blob or kept file / Active action, not a dedicated `cur-*` object.
pub fn is_level(o: &Obj) -> bool {
	match o {
		Obj::File(f) => {
			(f.spec.kind == FileKind::Blob || f.kept_for.is_some())
				&& f.spec.life == FileLife::Active
				&& !is_curated(&f.spec.name)
		}
		Obj::Action(a) => a.spec.life == ActionLife::Active && !is_curated(&a.spec.name),
	}
}

fn vis_name(v: Option<char>) -> char {
	v.map_or('d', |c| c.to_ascii_lowercase())
}

pub fn file_id(tn: &str, name: &str) -> String {
	// base64url-safe characters only (blob path validation).
	format!("f1~zqm-{}-{name}", tn.trim_end_matches(".test"))
}

/// The tenant's canonical folder (Direct, active) — parent of every `FolderChild`.
pub fn canon_folder(tn: &str) -> String {
	file_id(tn, "folder-blob-d-active")
}

/// The tenant's canonical doc root (tenant-owned CRDT, Direct, active).
pub fn canon_root(tn: &str) -> String {
	file_id(tn, "tenant-crdt-d-active")
}

/// The tenant's purged document, which `KeptOfGone` and `OrphanChild` outlive.
pub fn gone_root(tn: &str) -> String {
	file_id(tn, "goneroot-crdt-d-tombstoned")
}

/// The tenant's trashed document, of `KeptOfTrashed` and `ChildOfTrashed`.
pub fn trashed_root(tn: &str) -> String {
	file_id(tn, "trashedroot-crdt-d-trashed")
}

fn specs(t: &Tenants) -> Vec<(FileSpec, TnId)> {
	use FileShape::*;
	// Folder and TenantOwned first: FolderChild / DocChild / LinkTarget point at them.
	let shapes = [
		Folder,
		TenantOwned,
		MemberOwned,
		MirroredFshr,
		MirroredPlacer,
		FolderChild,
		DocChild,
		LinkTarget,
		Apkg,
		Kept,
		Discarded,
		GoneRoot,
		KeptOfGone,
		OrphanChild,
		TrashedRoot,
		KeptOfTrashed,
		ChildOfTrashed,
	];
	let mut out = Vec::new();
	for (tn, is_club) in [(&t.alice, false), (&t.club, true)] {
		for shape in shapes {
			for kind in [FileKind::Blob, FileKind::Crdt, FileKind::Rtdb] {
				for vis in VIS {
					for life in [
						FileLife::Active,
						FileLife::Trashed,
						FileLife::Pending,
						FileLife::Tombstoned,
					] {
						let name = format!("{shape:?}-{kind:?}-{}-{life:?}", vis_name(vis))
							.to_ascii_lowercase()
							.replace("tenantowned", "tenant");
						let s =
							FileSpec { name, tn: tn.id_tag, vis, shape, kind, life, channel: None };
						if meaningful(is_club, &s) {
							out.push((s, tn.tn_id));
						}
					}
				}
			}
		}
	}
	// Dedicated objects of mutating curated rows.
	let cur = |name: &str, tn: &Tenant, shape, vis, life| {
		let s = FileSpec {
			name: name.into(),
			tn: tn.id_tag,
			vis,
			shape,
			kind: FileKind::Blob,
			life,
			channel: None,
		};
		(s, tn.tn_id)
	};
	// Room-stamped `cur-chan-{room}-{file|crdt}`: tenant-owned, public, so only the room gates.
	for (tn, room, ..) in CHANNELS {
		let tn = if tn == CLUB { &t.club } else { &t.alice };
		for (suffix, kind) in [("file", FileKind::Blob), ("crdt", FileKind::Crdt)] {
			let s = FileSpec {
				name: format!("cur-chan-{room}-{suffix}"),
				tn: tn.id_tag,
				vis: Some('P'),
				shape: FileShape::TenantOwned,
				kind,
				life: FileLife::Active,
				channel: Some(room),
			};
			out.push((s, tn.tn_id));
		}
	}
	out.extend([
		cur("cur-del-owner", &t.alice, TenantOwned, None, FileLife::Active),
		cur("cur-del-gadmin", &t.alice, TenantOwned, None, FileLife::Active),
		cur("cur-del-leader", &t.club, TenantOwned, None, FileLife::Active),
		cur("cur-del-moderator", &t.club, TenantOwned, None, FileLife::Active),
		cur("cur-del-member", &t.club, MemberOwned, None, FileLife::Active),
		cur("cur-restore-owner", &t.alice, TenantOwned, Some('P'), FileLife::Trashed),
		cur("cur-tag-gwrite", &t.alice, TenantOwned, None, FileLife::Active),
		cur("cur-mirror-del-placer", &t.alice, MirroredPlacer, Some('P'), FileLife::Active),
		cur("cur-mirror-del-remote", &t.alice, MirroredPlacer, Some('P'), FileLife::Active),
		cur("cur-mirror-del-leader", &t.club, MirroredPlacer, Some('P'), FileLife::Active),
		// `DELETE /api/trash` purges a whole tenant's trash: its cells run on `trash` only.
		cur("cur-emptytrash-owner", &t.trash, TenantOwned, Some('P'), FileLife::Trashed),
		cur("cur-emptytrash-mod", &t.trash, TenantOwned, Some('P'), FileLife::Trashed),
		cur("cur-linktarget-expired", &t.alice, LinkTarget, None, FileLife::Active),
		cur("cur-linktarget-w", &t.alice, LinkTarget, None, FileLife::Active),
	]);
	// In the closed room, shared `R` to a leader and a moderator who are off its roster.
	let (mut s, tn_id) = cur("cur-room-shared", &t.club, TenantOwned, Some('P'), FileLife::Active);
	s.channel = Some("closed-w");
	out.push((s, tn_id));
	// Kept originals for the rows that show one to more people (`curated::EXPOSE`), one per caller
	// allowed to move it. `plan_file` gives them their owner, parent, shares and ref by name.
	for (name, tn, life, channel) in [
		("cur-kept-main", &t.alice, FileLife::Active, None),
		("cur-kept-main", &t.club, FileLife::Active, None),
		("cur-kept-infolder", &t.alice, FileLife::Active, None),
		("cur-kept-member", &t.club, FileLife::Active, None),
		("cur-kept-member-t", &t.club, FileLife::Active, None),
		("cur-kept-open", &t.club, FileLife::Active, Some("open-contrib")),
		("cur-kept-closed", &t.club, FileLife::Active, Some("closed-w")),
		("cur-kept-trash", &t.alice, FileLife::Trashed, None),
		("cur-kept-trash", &t.club, FileLife::Trashed, None),
		("cur-kept-member-trash", &t.club, FileLife::Trashed, None),
	] {
		let (mut s, tn_id) = cur(name, tn, Kept, None, life);
		s.kind = FileKind::Crdt;
		s.channel = channel;
		out.push((s, tn_id));
	}
	// Where they are moved to: both grantees may write it.
	out.push(cur("cur-folder-kept", &t.alice, Folder, None, FileLife::Active));
	out
}

/// Seed every meaningful file object plus shares, refs, the FSHR rows and the installed apkg.
pub async fn seed_files(app: &App, t: &Tenants, r: &Remotes) -> Vec<Obj> {
	let mut files: Vec<_> =
		specs(t).into_iter().map(|(spec, tn_id)| plan_file(spec, tn_id, r)).collect();
	link_groups(&mut files);
	for obj in &mut files {
		obj.entry_id = seed_file(app, obj).await;
		obj.link_share = seed_extras(app, obj, &obj.entry_id).await;
	}
	// Purged last: a document takes its embedded files along unless a file is kept for it by then.
	for obj in files.iter().filter(|f| f.spec.life == FileLife::Tombstoned) {
		app.meta_adapter.delete_file(obj.tn_id, &obj.file_id).await.unwrap();
	}
	files.into_iter().map(Obj::File).collect()
}

/// Fill `root_life` and `root_kept` of every embedded file from the planned objects.
fn link_groups(files: &mut [FileObj]) {
	for i in 0..files.len() {
		let f = &files[i];
		let Some(root_id) = &f.root_id else { continue };
		let same_tn = || files.iter().filter(|o| o.tn_id == f.tn_id);
		let life = same_tn().find(|o| o.file_id == *root_id).map(|o| o.spec.life);
		let kept = same_tn()
			.filter(|o| o.kept_for.as_ref() == Some(root_id))
			.filter(|o| o.spec.life == FileLife::Active && o.spec.channel == f.spec.channel)
			.map(|o| o.file_id.clone())
			.collect();
		assert!(life.is_some(), "{} is embedded in a file nobody seeds", f.file_id);
		files[i].root_life = life;
		files[i].root_kept = kept;
	}
}

/// Seed the API keys on alice (and club's key 6).
pub async fn seed_api_keys(app: &App, t: &Tenants) -> ApiKeys {
	let tn = t.alice.tn_id;
	let root = canon_root(t.alice.id_tag);
	let file_scope = format!("file:{root}:R");
	let mut keys = Vec::new();
	let past = Some(Timestamp::from_now(-60));
	for (name, scopes, expires_at) in [
		("zqmatrix-unscoped", None, None),
		("zqmatrix-file", Some(file_scope.as_str()), None),
		("zqmatrix-dav", Some("carddav:read,caldav:read"), None),
		("zqmatrix-expired", None, past),
		("zqmatrix-carddav-r", Some("carddav:read"), None),
	] {
		let k = app
			.auth_adapter
			.create_api_key(
				tn,
				CreateApiKeyOptions { name: Some(name), scopes, expires_at, ..Default::default() },
			)
			.await
			.unwrap();
		if name == "zqmatrix-unscoped" {
			assert_eq!(k.info.key_id, 1, "curated rows name alice's key as /api/auth/api-keys/1");
		}
		keys.push(k.plaintext_key.to_string());
	}
	let [unscoped, file_read, dav, expired, carddav_r] = <[String; 5]>::try_from(keys).unwrap();
	// club's own key, for the leader-on-its-own-keys rows.
	let opts = CreateApiKeyOptions { name: Some("zqmatrix-club"), ..Default::default() };
	let club = app.auth_adapter.create_api_key(t.club.tn_id, opts).await.unwrap();
	assert_eq!(club.info.key_id, 6, "curated rows name club's key as /api/auth/api-keys/6");
	let scopes = Some("carddav:read,carddav:write,caldav:read,caldav:write");
	let opts = CreateApiKeyOptions { name: Some("zqmatrix-dav-rw"), scopes, ..Default::default() };
	let dav_rw = app.auth_adapter.create_api_key(tn, opts).await.unwrap();
	assert_eq!(dav_rw.info.key_id, 7, "alice's read-write DAV key is key 7");
	let (club, dav_rw) = (club.plaintext_key.to_string(), dav_rw.plaintext_key.to_string());
	// A native client's device key, rooted at alice's canonical folder (by its entry id).
	let folder = app.meta_adapter.read_file(tn, &canon_folder(t.alice.id_tag)).await.unwrap();
	let folder_root = folder.unwrap().entry_id;
	let device_scope = format!("file:{folder_root}:W,notifications:push");
	let opts = CreateApiKeyOptions {
		name: Some("zqmatrix-device"),
		scopes: Some(&device_scope),
		..Default::default()
	};
	let device = app.auth_adapter.create_api_key(tn, opts).await.unwrap();
	assert_eq!(device.info.key_id, 8, "alice's device key is key 8");
	let device = device.plaintext_key.to_string();
	// The same root plus `notifications:read`: the scope a native client is minted with.
	let device_notif_scope = format!("file:{folder_root}:W,notifications:read,notifications:push");
	let opts = CreateApiKeyOptions {
		name: Some("zqmatrix-device-notif"),
		scopes: Some(&device_notif_scope),
		..Default::default()
	};
	let device_notif = app.auth_adapter.create_api_key(tn, opts).await.unwrap();
	assert_eq!(device_notif.info.key_id, 9, "alice's device+notifications key is key 9");
	let device_notif = device_notif.plaintext_key.to_string();
	// Bound to another context: locally it reaches only `POST /api/auth/proxy-token`. Seeded
	// through the adapter, so `check_file_key_root` (HTTP mint only) does not run.
	let rfile_scope = "rfile:peer.test:f1~zqm-remote:W".to_owned();
	let opts = CreateApiKeyOptions {
		name: Some("zqmatrix-rfile"),
		scopes: Some(&rfile_scope),
		..Default::default()
	};
	let rfile = app.auth_adapter.create_api_key(tn, opts).await.unwrap();
	assert_eq!(rfile.info.key_id, 10, "alice's remote-folder key is key 10");
	let rfile = rfile.plaintext_key.to_string();
	// Drive scopes narrow alice's own (full) access to the named drive(s). Seeded through the
	// adapter like key 10; the HTTP mint (`check_file_key_root`) is driven in
	// `management_flows::drive_scoped_keys_and_tokens`.
	let mut drive = Vec::new();
	for (id, name, scope) in [
		(11, "zqmatrix-drive-main", DRIVE_MAIN_SCOPE),
		(12, "zqmatrix-drive-room", DRIVE_ROOM_SCOPE),
		(13, "zqmatrix-drive-all", DRIVE_ALL_SCOPE),
	] {
		let opts =
			CreateApiKeyOptions { name: Some(name), scopes: Some(scope), ..Default::default() };
		let k = app.auth_adapter.create_api_key(tn, opts).await.unwrap();
		assert_eq!(k.info.key_id, id, "alice's {name} key is key {id}");
		drive.push(k.plaintext_key.to_string());
	}
	let [drive_main, drive_room, drive_all] = <[String; 3]>::try_from(drive).unwrap();
	// Member-bound keys on club, acting as `m-leader.test` (the HTTP mint is in
	// `management_flows::member_api_keys`).
	let club_folder = app.meta_adapter.read_file(t.club.tn_id, &canon_folder(t.club.id_tag)).await;
	let member_folder_scope = format!("file:{}:R", club_folder.unwrap().unwrap().entry_id);
	let mut member = Vec::new();
	for (id, scope) in [(14, "file:*:W"), (15, member_folder_scope.as_str())] {
		let opts = CreateApiKeyOptions {
			name: Some("zqmatrix-member"),
			scopes: Some(scope),
			sub: Some("m-leader.test"),
			..Default::default()
		};
		let k = app.auth_adapter.create_api_key(t.club.tn_id, opts).await.unwrap();
		assert_eq!(k.info.key_id, id, "club's member key is key {id}");
		member.push(k.plaintext_key.to_string());
	}
	let [member_all, member_folder] = <[String; 2]>::try_from(member).unwrap();
	// Multi-entry keys (most specific entry wins), seeded through the adapter like keys 11..13.
	let entry = |tn: TnId, tag: &'static str, name: &'static str| {
		let id = file_id(tag, name);
		let meta = app.meta_adapter.clone();
		async move { meta.read_file(tn, &id).await.unwrap().unwrap().entry_id }
	};
	let alice_p = entry(tn, t.alice.id_tag, "folder-blob-p-active").await;
	let club_canon = entry(t.club.tn_id, t.club.id_tag, "folder-blob-d-active").await;
	let club_p = entry(t.club.tn_id, t.club.id_tag, "folder-blob-p-active").await;
	let multi_scope = format!("file:{folder_root}:W,file:{alice_p}:R");
	let mixed_scope = format!("file:__root__:W,file:{folder_root}:R");
	let member_multi_scope = format!("file:{club_canon}:R,file:{club_p}:W");
	let mut multi = Vec::new();
	for (id, ktn, scope, sub) in [
		(16, tn, &multi_scope, None),
		(17, tn, &mixed_scope, None),
		(18, t.club.tn_id, &member_multi_scope, Some("m-leader.test")),
	] {
		let opts = CreateApiKeyOptions {
			name: Some("zqmatrix-multi"),
			scopes: Some(scope.as_str()),
			sub,
			..Default::default()
		};
		let k = app.auth_adapter.create_api_key(ktn, opts).await.unwrap();
		assert_eq!(k.info.key_id, id, "multi-entry key is key {id}");
		multi.push(k.plaintext_key.to_string());
	}
	let [multi, mixed, member_multi] = <[String; 3]>::try_from(multi).unwrap();
	// Community-owned keys (19..21), minted by m-leader. Key 21 has no scope, which only an
	// adapter seed can produce (the HTTP mint refuses it): `resolve_api_key` must refuse it.
	// The HTTP mint is in `management_flows::community_api_keys`.
	let community_folder_scope = format!("file:{club_canon}:W");
	let mut community = Vec::new();
	for (id, scopes) in [
		(19, Some(community_folder_scope.as_str())),
		(20, Some("file:__root__:R")),
		(21, None),
	] {
		let opts = CreateApiKeyOptions {
			name: Some("zqmatrix-community"),
			scopes,
			expires_at: Some(Timestamp::from_now(30 * 86400)),
			kind: Some(cloudillo::auth_adapter::API_KEY_KIND_COMMUNITY),
			created_by: Some("m-leader.test"),
			..Default::default()
		};
		let k = app.auth_adapter.create_api_key(t.club.tn_id, opts).await.unwrap();
		assert_eq!(k.info.key_id, id, "club's community key is key {id}");
		community.push(k.plaintext_key.to_string());
	}
	let [community_folder, community_drive, community_unscoped] =
		<[String; 3]>::try_from(community).unwrap();
	// Post-only keys (22, 23). Adapter seeding skips the mint-time leader-reach check; the HTTP
	// mint is in `management_flows::member_api_keys`.
	let mut post = Vec::new();
	for (id, sub, kind, created_by, expires_at) in [
		(22, Some("m-leader.test"), None, None, None),
		(
			23,
			None,
			Some(cloudillo::auth_adapter::API_KEY_KIND_COMMUNITY),
			Some("m-leader.test"),
			Some(Timestamp::from_now(30 * 86400)),
		),
	] {
		let opts = CreateApiKeyOptions {
			name: Some("zqmatrix-post"),
			scopes: Some(POST_SCOPE),
			expires_at,
			sub,
			kind,
			created_by,
			..Default::default()
		};
		let k = app.auth_adapter.create_api_key(t.club.tn_id, opts).await.unwrap();
		assert_eq!(k.info.key_id, id, "club's post key is key {id}");
		post.push(k.plaintext_key.to_string());
	}
	let [member_post, community_post] = <[String; 2]>::try_from(post).unwrap();
	ApiKeys {
		unscoped,
		file_read,
		dav,
		expired,
		carddav_r,
		dav_rw,
		club,
		device,
		device_scope,
		device_notif,
		device_notif_scope,
		rfile,
		rfile_scope,
		drive_main,
		drive_room,
		drive_all,
		member_all,
		member_folder,
		member_folder_scope,
		multi,
		multi_scope,
		mixed,
		mixed_scope,
		member_multi,
		member_multi_scope,
		community_folder,
		community_folder_scope,
		community_drive,
		community_unscoped,
		member_post,
		community_post,
	}
}

/// The one proxy site, which the admin rows aim at (`/api/admin/proxy-sites/1`).
pub async fn seed_proxy_site(app: &App) {
	let config = cloudillo::auth_adapter::ProxySiteConfig::default();
	let data = cloudillo::auth_adapter::CreateProxySiteData {
		domain: "zqm-proxy.test",
		backend_url: "http://127.0.0.1:9",
		proxy_type: "basic",
		config: &config,
		created_by: None,
	};
	let site = app.auth_adapter.create_proxy_site(&data).await.unwrap();
	assert_eq!(site.site_id, 1, "curated rows name the proxy site as 1");
}

/// Recurrence id of the exception [`seed_pim`] puts on `zqm-ev1`; a macro so curated
/// `const` URIs can `concat!` it.
macro_rules! pim_rid {
	() => {
		"2026-01-02T10:00:00Z"
	};
}
pub(crate) use pim_rid;
pub const PIM_RID: &str = pim_rid!();

/// Seed PIM rows through the API as each tenant's owner, asserting the ids curated rows name:
/// address books alice `zqm-ab` 1 (contact `zqm-c1`), club `zqm-ab` 2 (`zqm-c1club`), alice
/// `zqm-ab2` 3 (empty); calendars alice `zqm-cal` 1 (daily `zqm-ev1` with an exception at
/// [`PIM_RID`]), club 2 (`zqm-ev1club`), alice `zqm-cal2` 3 (empty).
pub async fn seed_pim(api: &axum::Router, subjects: &[crate::subjects::Subject]) {
	use crate::subjects::Subject;
	use axum::body::Body;
	use axum::http::Method;
	let send = |method: Method, owner: &Subject, uri: String, body: serde_json::Value| {
		let host = owner.host.clone();
		let body = Body::from(body.to_string());
		let r = crate::fixture::req(&host, method, &uri, crate::ops::bearer(owner), body);
		async move {
			let (status, body) = crate::fixture::call(api, r).await;
			assert!(status.is_success(), "seed {uri} on {host}: {status} {body}");
			body
		}
	};
	let owner = |name: &str| subjects.iter().find(|s| s.name == name).unwrap();
	let (alice, club) = (owner("owner@alice"), owner("owner@club"));
	for (owner, name, ab_id, uid) in [
		(alice, "zqm-ab", 1, Some("zqm-c1")),
		(club, "zqm-ab", 2, Some("zqm-c1club")),
		(alice, "zqm-ab2", 3, None),
	] {
		let b =
			send(Method::POST, owner, "/api/address-books".into(), json!({ "name": name })).await;
		assert_eq!(b["data"]["id"], ab_id.to_string(), "address book {name} on {}", owner.host);
		if let Some(uid) = uid {
			let uri = format!("/api/address-books/{ab_id}/contacts");
			send(Method::POST, owner, uri, json!({ "uid": uid, "fn": "Zqm" })).await;
		}
	}
	let event = |rrule: Option<&str>| {
		json!({ "summary": "zqm", "dtstart": "2026-01-01T10:00:00Z",
			"dtend": "2026-01-01T11:00:00Z", "rrule": rrule })
	};
	for (owner, name, cal_id, uid) in [
		(alice, "zqm-cal", 1, Some("zqm-ev1")),
		(club, "zqm-cal", 2, Some("zqm-ev1club")),
		(alice, "zqm-cal2", 3, None),
	] {
		let b = send(Method::POST, owner, "/api/calendars".into(), json!({ "name": name })).await;
		assert_eq!(b["data"]["id"], cal_id.to_string(), "calendar {name} on {}", owner.host);
		if let Some(uid) = uid {
			let uri = format!("/api/calendars/{cal_id}/objects");
			let body = json!({ "uid": uid, "event": event(Some("FREQ=DAILY;COUNT=5")) });
			send(Method::POST, owner, uri, body).await;
		}
	}
	let uri = format!("/api/calendars/1/objects/zqm-ev1/exceptions/{PIM_RID}");
	// The first PUT creates the exception, the second replaces it: both answer 200.
	for step in ["create", "replace"] {
		let body = Body::from(json!({ "event": event(None) }).to_string());
		let r =
			crate::fixture::req(&alice.host, Method::PUT, &uri, crate::ops::bearer(alice), body);
		let (status, body) = crate::fixture::call(api, r).await;
		assert_eq!(status, axum::http::StatusCode::OK, "exception {step}: {body}");
	}
}

/// Derive every fact of a file object from its spec (pure).
fn plan_file(spec: FileSpec, tn_id: TnId, r: &Remotes) -> FileObj {
	use FileShape::*;
	let tn = spec.tn;
	let id = file_id(tn, &spec.name);
	let upstream = r.connected.id_tag.clone();
	let cur_kept = spec.name.starts_with("cur-kept-");
	let owner_tag = (spec.shape == MemberOwned || spec.name.starts_with("cur-kept-member"))
		.then(|| r.m_contributor.id_tag.clone());
	let upstream_tag = matches!(spec.shape, MirroredFshr | MirroredPlacer).then_some(upstream);
	let fshr =
		(spec.shape == MirroredFshr).then(|| (r.connected.id_tag.clone(), tn.to_string(), "WRITE"));
	let parent_id = match (spec.life, spec.shape) {
		(FileLife::Trashed, _) => Some(TRASH_PARENT_ID.to_string()),
		(_, FolderChild) => Some(canon_folder(tn)),
		_ if spec.name == "cur-kept-infolder" => Some(canon_folder(tn)),
		_ => None,
	};
	let root_id = match spec.shape {
		DocChild => Some(canon_root(tn)),
		OrphanChild => Some(gone_root(tn)),
		ChildOfTrashed => Some(trashed_root(tn)),
		_ => None,
	};
	let kept_for = match spec.shape {
		Kept | Discarded => Some(canon_root(tn)),
		KeptOfGone => Some(gone_root(tn)),
		KeptOfTrashed => Some(trashed_root(tn)),
		_ => None,
	};

	let u = |id: &crate::fixture::RemoteId, perm, expired| Share {
		subject_type: 'U',
		subject_id: id.id_tag.clone(),
		perm,
		expired,
	};
	let mut shares = match spec.shape {
		_ if spec.name == "cur-room-shared" => {
			vec![
				u(&r.m_leader, 'R', false),
				u(&r.m_moderator, 'R', false),
				u(&r.g_write, 'W', false),
			]
		}
		TenantOwned | MemberOwned | Kept | Discarded | OrphanChild | ChildOfTrashed => vec![
			u(&r.g_read, 'R', false),
			u(&r.g_comment, 'C', false),
			u(&r.g_write, 'W', false),
			u(&r.g_admin, 'A', false),
			u(&r.g_expired, 'W', true),
		],
		Folder if spec.name == "cur-folder-kept" => {
			vec![u(&r.g_write, 'W', false), u(&r.g_admin, 'W', false)]
		}
		Folder => vec![u(&r.g_folder, 'W', false)],
		LinkTarget => {
			// `cur-linktarget-expired`: the same link, lapsed; `cur-linktarget-w`: a `W` link.
			let expired = spec.name == "cur-linktarget-expired";
			let perm = if spec.name == "cur-linktarget-w" { 'W' } else { 'R' };
			vec![Share { subject_type: 'F', subject_id: canon_root(tn), perm, expired }]
		}
		_ => Vec::new(),
	};
	if cur_kept {
		// A lapsed link, for the rows that revive it.
		shares.push(Share {
			subject_type: 'F',
			subject_id: file_id(tn, "tenant-rtdb-d-active"),
			perm: 'R',
			expired: true,
		});
	}
	if spec.name == "cur-kept-closed" {
		// A leader off the room's roster who manages the file's shares: only the rule on kept
		// files refuses.
		shares.push(u(&r.m_leader, 'A', false));
	}
	// Share-link refs on the canonical doc root only (R/C/W + the bypass-seeded 'A').
	// Plus `zqref-{tn}-del` and `zqref-{tn}-patch` (R), which curated rows revoke and edit.
	let refs = if id == canon_root(tn) {
		let short = tn.trim_end_matches(".test");
		let mut refs: Vec<_> = ['R', 'C', 'W', 'A']
			.into_iter()
			.map(|access| ShareRef {
				ref_id: format!("zqref-{short}-{}", access.to_ascii_lowercase()),
				access,
			})
			.collect();
		refs.push(ShareRef { ref_id: format!("zqref-{short}-del"), access: 'R' });
		refs.push(ShareRef { ref_id: format!("zqref-{short}-patch"), access: 'R' });
		refs
	} else if id == canon_folder(tn) {
		let short = tn.trim_end_matches(".test");
		vec![ShareRef { ref_id: format!("zqref-{short}-folder"), access: 'R' }]
	} else if cur_kept {
		let short = tn.trim_end_matches(".test");
		// The first is the one `{ref}` names; the second mints `keptlink-w@alice`.
		let mut refs =
			vec![ShareRef { ref_id: format!("zqref-{short}-{}", spec.name), access: 'R' }];
		if spec.name == "cur-kept-main" {
			refs.push(ShareRef { ref_id: format!("zqref-{short}-kept-w"), access: 'W' });
		}
		refs
	} else {
		Vec::new()
	};
	// A reference (upstream set) holds no bytes here.
	let blob_id = (spec.kind == FileKind::Blob && spec.shape != Folder && upstream_tag.is_none())
		.then(|| cloudillo::hasher::hash("b1", blob_data(&spec, &id).as_slice()).to_string());
	let installed = (spec.shape == Apkg && spec.life == FileLife::Active)
		.then(|| (format!("zqmatrix-{}", spec.name), tn.to_string()));

	FileObj {
		spec,
		tn_id,
		file_id: id,
		entry_id: String::new(),
		parent_id,
		root_id,
		kept_for,
		root_life: None,
		root_kept: Vec::new(),
		owner_tag,
		upstream_tag,
		fshr,
		shares,
		refs,
		link_share: None,
		blob_id,
		installed,
	}
}

fn blob_data(spec: &FileSpec, file_id: &str) -> Vec<u8> {
	if spec.shape == FileShape::Apkg {
		APKG.to_vec()
	} else {
		format!("zqmatrix {file_id}").into_bytes()
	}
}

/// Write the file row (and its blob variant) and return its `entry_id`. Idempotent only on a
/// missing row.
async fn seed_file(app: &App, o: &FileObj) -> String {
	let s = &o.spec;
	let (file_tp, content_type) = match (s.shape, s.kind) {
		(FileShape::Folder, _) => ("FLDR", "cloudillo/folder"),
		(FileShape::Apkg, _) => ("BLOB", "application/zip"),
		(_, FileKind::Blob) => ("BLOB", "text/plain"),
		(_, FileKind::Crdt) => ("CRDT", "cloudillo/quillo"),
		(_, FileKind::Rtdb) => ("RTDB", "cloudillo/rtdb"),
	};
	// Always created pending: variants can only be attached to a pending row.
	let created = app
		.meta_adapter
		.create_file(
			o.tn_id,
			CreateFile {
				file_id: Some(o.file_id.clone().into()),
				parent_id: o.parent_id.clone().map(Into::into),
				root_id: o.root_id.clone().map(Into::into),
				upstream_tag: o.upstream_tag.clone().map(Into::into),
				owner_tag: o.owner_tag.clone().map(Into::into),
				preset: (s.shape == FileShape::Apkg).then(|| "apkg".into()),
				content_type: content_type.into(),
				file_name: format!("zqmatrix {}", s.name).into(),
				file_tp: Some(file_tp.into()),
				visibility: s.vis,
				channel: s.channel.map(|c| absolute_channel(s.tn, c)),
				// A folder or a reference has nothing to finalize; it starts in its final state.
				status: Some(
					if (s.shape == FileShape::Folder || o.upstream_tag.is_some())
						&& s.life != FileLife::Pending
					{
						FileStatus::Active
					} else {
						FileStatus::Pending
					},
				),
				kept_for: o.kept_for.clone().map(Into::into),
				..Default::default()
			},
		)
		.await
		.unwrap();
	// Without an epoch, a kept file is a discarded copy.
	if o.kept_for.is_some() && s.shape != FileShape::Discarded {
		app.meta_adapter
			.update_file_kept_epoch(o.tn_id, &created.entry_id, Some("zqm-epoch"))
			.await
			.unwrap();
	}
	// A folder is an entry without content, a reference (upstream set) one whose content lives
	// upstream: nothing to attach or finalize.
	if s.shape == FileShape::Folder || o.upstream_tag.is_some() {
		return created.entry_id.into();
	}
	let FileId::FId(f_id) = created.file_id else { panic!("file {} already existed", o.file_id) };

	if let Some(blob_id) = &o.blob_id {
		let data = blob_data(s, &o.file_id);
		app.blob_adapter
			.create_blob_buf(o.tn_id, blob_id, &data, &CreateBlobOptions {})
			.await
			.unwrap();
		app.meta_adapter
			.create_file_variant(
				o.tn_id,
				f_id,
				FileVariant {
					variant_id: blob_id.as_str(),
					variant: "orig",
					format: if s.shape == FileShape::Apkg { "zip" } else { "txt" },
					size: data.len() as u64,
					resolution: (0, 0),
					available: true,
					global: false,
					duration: None,
					bitrate: None,
					page_count: None,
				},
			)
			.await
			.unwrap();
	}
	if s.life != FileLife::Pending {
		app.meta_adapter.finalize_file(o.tn_id, f_id, &o.file_id).await.unwrap();
	}
	created.entry_id.into()
}

/// Shares, refs, the FSHR row and the app install — everything beside the file row.
/// Share entries and `share.file` refs name the entry, not the content. Returns
/// [`FileObj::link_share`].
async fn seed_extras(app: &App, o: &FileObj, entry_id: &str) -> Option<i64> {
	let meta = &app.meta_adapter;
	let now = Timestamp::now();
	let mut link_share = None;
	for sh in &o.shares {
		let expires_at = sh.expired.then(|| Timestamp(now.0 - 3600));
		let subject_id = if sh.subject_type == 'F' {
			meta.read_file(o.tn_id, &sh.subject_id).await.unwrap().unwrap().entry_id.into()
		} else {
			sh.subject_id.clone()
		};
		let entry = meta
			.create_share_entry(
				o.tn_id,
				'F',
				entry_id,
				o.spec.tn,
				&CreateShareEntry {
					subject_type: sh.subject_type,
					subject_id,
					permission: sh.perm,
					expires_at,
				},
			)
			.await
			.unwrap();
		if sh.subject_type == 'F' {
			link_share = Some(entry.id);
		}
	}
	// The adapter does not validate `access_level`; only the ref route refuses 'A' — so the
	// 'A' ref is seeded by calling the adapter directly, like the others.
	for rf in &o.refs {
		meta.create_ref(
			o.tn_id,
			&rf.ref_id,
			&CreateRefOptions {
				typ: SHARE_FILE_REF_TYPE.into(),
				description: Some("zqmatrix".into()),
				expires_at: None,
				count: None,
				resource_id: Some(entry_id.to_owned()),
				access_level: Some(rf.access),
				params: None,
				created_by: None,
			},
		)
		.await
		.unwrap();
	}
	if let Some((issuer, audience, sub_typ)) = &o.fshr {
		// Only `typ`/`sub_typ`/`issuer_tag` are read by `fshr_grant_level`; the key is the lookup.
		let action_id = format!("a1~zqm-fshr-{}", o.file_id.trim_start_matches("f1~zqm-"));
		let key = format!("FSHR:{}:{audience}", o.file_id);
		meta.create_action(
			o.tn_id,
			&Action {
				action_id: action_id.as_str(),
				typ: "FSHR",
				sub_typ: Some(sub_typ),
				issuer_tag: issuer.as_str(),
				parent_id: None,
				root_id: None,
				audience_tag: Some(audience.as_str()),
				content: None,
				attachments: None,
				subject: Some(o.file_id.as_str()),
				created_at: now,
				expires_at: None,
				visibility: None,
				flags: None,
				x: None,
				hat_tag: None,
				channel: None,
				via: None,
			},
			Some(&key),
		)
		.await
		.unwrap();
	}
	if let (Some((app_name, publisher)), Some(blob_id)) = (&o.installed, &o.blob_id) {
		meta.install_app(
			o.tn_id,
			&InstallApp {
				app_name: app_name.as_str().into(),
				publisher_tag: publisher.as_str().into(),
				version: "1.0.0".into(),
				action_id: format!("a1~zqm-apkg-{}", o.file_id.trim_start_matches("f1~zqm-"))
					.into(),
				file_id: o.file_id.as_str().into(),
				blob_id: blob_id.as_str().into(),
				capabilities: None,
			},
		)
		.await
		.unwrap();
	}
	link_share
}

// Actions
//*********

fn action_meaningful(is_club: bool, s: &ActionSpec) -> bool {
	if s.typ == ActionShape::HatRelayed && !(is_club && s.issuer == Issuer::Remote) {
		return false;
	}
	if matches!(s.typ, ActionShape::DirectAudience | ActionShape::OnContainer) && s.vis.is_some() {
		return false;
	}
	if s.life.is_draft() && s.issuer != Issuer::Tenant {
		return false;
	}
	// Non-active lives the curated rows use: every `post-{p,d}-*`, `container-p-tenant-deleted`.
	s.life == ActionLife::Active
		|| (s.typ == ActionShape::Post && matches!(s.vis, Some('P') | None))
		|| (s.name == "container-p-tenant-deleted")
}

fn action_specs(t: &Tenants) -> Vec<(ActionSpec, TnId)> {
	use ActionLife::*;
	use ActionShape::*;
	// Container first: every Child points at an active tenant-issued container.
	let shapes = [Container, Post, Child, HatRelayed, DirectAudience, OnContainer];
	let lives = [Active, Deleted, Pending, Draft, Scheduled];
	let mut out = Vec::new();
	for (tn, is_club) in [(&t.alice, false), (&t.club, true)] {
		for typ in shapes {
			for vis in VIS {
				for issuer in [Issuer::Tenant, Issuer::Remote] {
					for life in lives {
						let name = format!("{typ:?}-{}-{issuer:?}-{life:?}", vis_name(vis))
							.to_ascii_lowercase();
						let s = ActionSpec {
							name,
							tn: tn.id_tag,
							typ,
							vis,
							issuer,
							life,
							to_tenant: false,
							channel: None,
						};
						if action_meaningful(is_club, &s) {
							out.push((s, tn.tn_id));
						}
					}
				}
			}
		}
	}
	// Dedicated public `POST`s of mutating curated rows.
	let cur = |name: &str, tn: &Tenant, issuer, life, to_tenant| {
		let s = ActionSpec {
			name: name.into(),
			tn: tn.id_tag,
			typ: Post,
			vis: Some('P'),
			issuer,
			life,
			to_tenant,
			channel: None,
		};
		(s, tn.tn_id)
	};
	let (a, c) = (&t.alice, &t.club);
	out.extend([
		cur("cur-draft-patch", a, Issuer::Tenant, Draft, false),
		cur("cur-draft-publish", a, Issuer::Tenant, Draft, false),
		cur("cur-draft-publish-at", a, Issuer::Tenant, Draft, false),
		cur("cur-sched-cancel", a, Issuer::Tenant, Scheduled, false),
		cur("cur-draft-delete", a, Issuer::Tenant, Draft, false),
		cur("cur-del-action-owner", a, Issuer::Remote, Active, false),
		cur("cur-del-action-leader", c, Issuer::Remote, Active, false),
		cur("cur-accept-mod", c, Issuer::Remote, Pending, true),
		cur("cur-reject-owner", c, Issuer::Remote, Pending, true),
		cur("cur-reject-mod", c, Issuer::Remote, Pending, true),
		cur("cur-aprv-target", c, Issuer::Remote, Pending, true),
		cur("cur-accept-alice", a, Issuer::Remote, Pending, true),
		cur("cur-reject-alice", a, Issuer::Remote, Pending, true),
		cur("cur-rejected-alice", a, Issuer::Remote, Rejected, true),
	]);
	let (mut s, tn_id) = cur("cur-hatrelay-own", c, Issuer::Remote, Active, false);
	s.typ = HatRelay;
	out.push((s, tn_id));
	// Room-stamped `cur-chan-{room}-post`: tenant-issued root, public.
	for (tn, room, ..) in CHANNELS {
		let tn = if tn == CLUB { c } else { a };
		let (mut s, tn_id) =
			cur(&format!("cur-chan-{room}-post"), tn, Issuer::Tenant, Active, false);
		s.channel = Some(room);
		out.push((s, tn_id));
	}
	out
}

/// Seed every meaningful action object, its `APRV` endorsement and `SUBS` row.
pub async fn seed_actions(app: &App, t: &Tenants, r: &Remotes) -> Vec<Obj> {
	let mut containers: HashMap<(TnId, Option<char>), String> = HashMap::new();
	let mut objs = Vec::new();
	for (spec, tn_id) in action_specs(t) {
		let container = || containers[&(tn_id, spec.vis)].clone();
		let parent_id = (spec.typ == ActionShape::Child).then(container);
		let subject = (spec.typ == ActionShape::OnContainer).then(container);
		let o = seed_action(app, spec, tn_id, parent_id, subject, r).await;
		if o.spec.typ == ActionShape::Container
			&& o.spec.issuer == Issuer::Tenant
			&& o.spec.life == ActionLife::Active
		{
			containers.insert((tn_id, o.spec.vis), o.action_id.clone());
		}
		objs.push(Obj::Action(o));
	}
	objs
}

/// Index every seeded file and (non-draft) action directly — the scheduler is not running.
pub async fn index_all(app: &App, objs: &[Obj]) {
	for o in objs {
		match o {
			Obj::File(f) => {
				cloudillo_search::objects::index_file(app, f.tn_id, &f.file_id).await.unwrap();
			}
			Obj::Action(a) if !a.action_id.is_empty() => {
				cloudillo_search::objects::index_action(app, a.tn_id, &a.action_id)
					.await
					.unwrap();
			}
			Obj::Action(_) => {}
		}
	}
}

fn remote_issuer<'a>(s: &ActionSpec, r: &'a Remotes) -> Option<&'a RemoteId> {
	match (s.issuer, s.typ) {
		(Issuer::Tenant, _) => None,
		(_, ActionShape::HatRelayed) => Some(&r.hatted),
		_ if s.tn == CLUB => Some(&r.m_contributor),
		_ => Some(&r.connected),
	}
}

async fn seed_action(
	app: &App,
	spec: ActionSpec,
	tn_id: TnId,
	parent_id: Option<String>,
	subject: Option<String>,
	r: &Remotes,
) -> ActionObj {
	use ActionShape::*;
	let remote = remote_issuer(&spec, r);
	let typ = match spec.typ {
		Container => "CONV",
		Child => "MSG",
		OnContainer => "INVT",
		_ => "POST",
	};
	let text = format!("zqmatrix {}", spec.name);
	let content = if typ == "CONV" { json!({ "name": text }) } else { json!(text) };
	let audience_tag = match spec.typ {
		DirectAudience | OnContainer => Some(r.direct.id_tag.clone()),
		HatRelayed => Some(spec.tn.to_string()),
		HatRelay => Some(r.peer.id_tag.clone()),
		_ if spec.to_tenant => Some(spec.tn.to_string()),
		_ => None,
	};
	let mut o = ActionObj {
		issuer_tag: remote.map_or_else(|| spec.tn.to_string(), |x| x.id_tag.clone()),
		hat_tag: match spec.typ {
			HatRelayed => Some(r.peer.id_tag.clone()),
			HatRelay => Some(spec.tn.to_string()),
			_ => None,
		},
		channel: spec.channel.map(|c| absolute_channel(spec.tn, c)),
		spec,
		tn_id,
		action_id: String::new(),
		a_id: AtomicU64::new(0),
		typ,
		audience_tag,
		parent_id,
		subject,
		content,
		token: None,
		aprv_id: None,
		subs_id: None,
	};
	if o.spec.life.is_draft() {
		seed_draft(app, &o).await;
		return o;
	}

	let token = match remote {
		None => app
			.auth_adapter
			.create_action_token(
				tn_id,
				CreateAction {
					typ: typ.into(),
					parent_id: o.parent_id.as_deref().map(Into::into),
					audience_tag: o.audience_tag.as_deref().map(Into::into),
					subject: o.subject.as_deref().map(Into::into),
					content: Some(o.content.clone()),
					visibility: o.spec.vis,
					channel: o.channel.clone(),
					..Default::default()
				},
			)
			.await
			.unwrap()
			.to_string(),
		Some(rm) => sign(
			rm,
			&ActionToken {
				t: typ.into(),
				c: Some(o.content.clone()),
				p: o.parent_id.as_deref().map(Into::into),
				aud: o.audience_tag.as_deref().map(Into::into),
				sub: o.subject.as_deref().map(Into::into),
				v: o.spec.vis,
				h: o.hat_tag.as_deref().map(Into::into),
				ch: o.channel.clone(),
				..token_base(rm)
			},
		),
	};
	o.action_id = cloudillo::hasher::hash("a", token.as_bytes()).to_string();
	o.token = Some(token);
	insert_obj(app, &o).await;

	if o.spec.typ == HatRelayed {
		// `peer` endorses the post to club (shape per `check_hat_aprv` / `check_hat_attestation`).
		let aprv = sign(
			&r.peer,
			&ActionToken {
				t: "APRV".into(),
				c: Some(json!({ "r": "contributor" })),
				aud: Some(o.spec.tn.into()),
				sub: Some(o.action_id.as_str().into()),
				..token_base(&r.peer)
			},
		);
		let aprv_id = cloudillo::hasher::hash("a", aprv.as_bytes()).to_string();
		let row = Action {
			typ: "APRV",
			issuer_tag: r.peer.id_tag.as_str(),
			audience_tag: Some(o.spec.tn),
			content: Some(r#"{"r":"contributor"}"#),
			subject: Some(o.action_id.as_str()),
			created_at: Timestamp::now(),
			..Default::default()
		};
		insert_signed(app, tn_id, &row, &aprv_id, &aprv, None, 'A').await;
		o.aprv_id = Some(aprv_id);
	}
	if o.spec.typ == Container {
		// `subscriber` subscribes to every container (its `S` visibility gate).
		let subs = sign(
			&r.subscriber,
			&ActionToken {
				t: "SUBS".into(),
				aud: Some(o.issuer_tag.as_str().into()),
				sub: Some(o.action_id.as_str().into()),
				..token_base(&r.subscriber)
			},
		);
		let subs_id = cloudillo::hasher::hash("a", subs.as_bytes()).to_string();
		let key = format!("SUBS:{}:{}", o.action_id, r.subscriber.id_tag);
		let row = Action {
			typ: "SUBS",
			issuer_tag: r.subscriber.id_tag.as_str(),
			audience_tag: Some(o.issuer_tag.as_str()),
			subject: Some(o.action_id.as_str()),
			created_at: Timestamp::now(),
			..Default::default()
		};
		insert_signed(app, tn_id, &row, &subs_id, &subs, Some(&key), 'A').await;
		o.subs_id = Some(subs_id);
	}
	o
}

fn token_base(r: &RemoteId) -> ActionToken {
	ActionToken {
		iss: r.id_tag.as_str().into(),
		k: r.key_id.as_str().into(),
		iat: Timestamp::now(),
		..Default::default()
	}
}

/// The canonical row of an action object; `action_id` is set on finalize.
fn obj_row<'a>(o: &'a ActionObj, content: &'a str) -> Action<&'a str> {
	Action {
		typ: o.typ,
		issuer_tag: o.issuer_tag.as_str(),
		parent_id: o.parent_id.as_deref(),
		root_id: o.parent_id.as_deref(),
		audience_tag: o.audience_tag.as_deref(),
		content: Some(content),
		subject: o.subject.as_deref(),
		created_at: Timestamp::now(),
		visibility: o.spec.vis,
		hat_tag: o.hat_tag.as_deref(),
		channel: o.channel.as_deref(),
		..Default::default()
	}
}

async fn insert_obj(app: &App, o: &ActionObj) {
	let content = serde_json::to_string(&o.content).unwrap();
	let token = o.token.as_deref().unwrap_or_default();
	let row = obj_row(o, &content);
	insert_signed(app, o.tn_id, &row, &o.action_id, token, None, o.spec.life.status()).await;
}

/// Production sequence (`task.rs` `finalize_action`): create (`P`, no id) → finalize (`A`,
/// id) → store token; then patch the lifecycle status. Also the recreate path.
async fn insert_signed(
	app: &App,
	tn_id: TnId,
	row: &Action<&str>,
	action_id: &str,
	token: &str,
	key: Option<&str>,
	status: char,
) {
	let meta = &app.meta_adapter;
	let ActionId::AId(a_id) = meta.create_action(tn_id, row, key).await.unwrap() else {
		panic!("action {action_id} already existed")
	};
	meta.finalize_action(tn_id, a_id, action_id, FinalizeActionOptions::default())
		.await
		.unwrap();
	meta.store_action_token(tn_id, action_id, token).await.unwrap();
	if status != 'A' {
		let opts = UpdateActionDataOptions { status: Patch::Value(status), ..Default::default() };
		meta.update_action_data(tn_id, action_id, &opts).await.unwrap();
	}
}

/// `@` draft: row without `action_id` or token, status `R`/`S`. Stores the new `a_id` on `o`.
async fn seed_draft(app: &App, o: &ActionObj) {
	let content = serde_json::to_string(&o.content).unwrap();
	let row = obj_row(o, &content);
	let ActionId::AId(a_id) = app.meta_adapter.create_action(o.tn_id, &row, None).await.unwrap()
	else {
		panic!("draft {} already existed", o.spec.name)
	};
	o.a_id.store(a_id, Ordering::Relaxed);
	let created_at = if o.spec.life == ActionLife::Scheduled {
		Patch::Value(Timestamp(Timestamp::now().0 + 86400))
	} else {
		Patch::Undefined
	};
	let opts = UpdateActionDataOptions {
		status: Patch::Value(o.spec.life.status()),
		created_at,
		..Default::default()
	};
	app.meta_adapter.update_action_data(o.tn_id, &o.key(), &opts).await.unwrap();
}

// vim: ts=4
