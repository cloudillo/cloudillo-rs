// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Independent oracle: the *intended* access policy (file access ladder, community roles,
//! ABAC visibility, token scopes) and the DSL behaviour flags, re-stated from scratch.
//! It never calls production code. Every early return names its rung in `rule` (the report's
//! grouping key); a trailing `?` marks a doc gap resolved to the stricter reading.
//!
//! Precondition: the object lives on the subject's host (`obj_host(o) == subject.host`).

use cloudillo::types::AccessLevel;
use cloudillo::websocket::WsKind;

use crate::objects::{
	ActionLife, ActionObj, ActionShape, FileKind, FileLife, FileObj, FileShape, Obj, canon_folder,
	canon_root, file_id,
};
use crate::ops::{ActionOp, FileOp, InboxCell, Op};
use crate::subjects::{CredKind, Grant, Hostile, MintCell, Relation, SubjectFacts};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
	Allow,
	Deny,
	Present,
	Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
	pub outcome: Outcome,
	pub rule: &'static str,
	/// Expected granted / reported level (`Ws`, `File(Metadata)`, `File(List)` rows).
	pub level: Option<AccessLevel>,
}

fn ex(outcome: Outcome, rule: &'static str) -> Expect {
	Expect { outcome, rule, level: None }
}

fn allow(rule: &'static str) -> Expect {
	ex(Outcome::Allow, rule)
}

fn deny(rule: &'static str) -> Expect {
	ex(Outcome::Deny, rule)
}

fn absent(rule: &'static str) -> Expect {
	ex(Outcome::Absent, rule)
}

fn present(rule: &'static str, level: Option<AccessLevel>) -> Expect {
	Expect { outcome: Outcome::Present, rule, level }
}

// Subject
//*********

/// Role hierarchy, lowest first; index = rank.
const ROLES: [&str; 6] = ["public", "follower", "supporter", "contributor", "moderator", "leader"];
const SUPPORTER: usize = 2;
const CONTRIBUTOR: usize = 3;
const MODERATOR: usize = 4;
const LEADER: usize = 5;

/// Subject visibility levels (`Public < Verified < Follower < Connected`).
const PUBLIC: u8 = 0;
const VERIFIED: u8 = 1;
const FOLLOWER: u8 = 2;
const CONNECTED: u8 = 3;

/// Holds a `SUBS` row on every seeded container (`fixture::remote("subscriber")`).
const SUBSCRIBER: &str = "subscriber.test";

/// The subject after the gate rules, as the rungs see it.
struct Who<'a> {
	/// Asserted identity; `None` = anonymous (incl. every scoped token: authority is the scope).
	id: Option<&'a str>,
	/// The holder's own identity, kept for scoped tokens that carry a `sub` (`id` drops it).
	/// Read only by owner-only lifecycle rules (pending uploads), never for authority.
	ident: Option<&'a str>,
	/// The tenant account itself, unscoped (session or unscoped API key).
	owner: bool,
	role: usize,
	vis: u8,
	grants: &'a [Grant],
	/// `file:{id}:{R|C|W}` roots, comma-separated (validated by [`parse_file_scope`]) — added on
	/// top of the guest view; lists and search stay confined to them.
	scope: Option<&'a str>,
}

impl Who<'_> {
	fn leader(&self) -> bool {
		self.scope.is_none() && self.role >= LEADER
	}
}

fn role_rank(roles: &[String]) -> usize {
	roles
		.iter()
		.filter_map(|r| ROLES.iter().position(|x| x == r))
		.max()
		.unwrap_or(0)
}

fn perm_level(c: char) -> AccessLevel {
	match c {
		'A' => AccessLevel::Admin,
		'W' => AccessLevel::Write,
		'C' => AccessLevel::Comment,
		'R' => AccessLevel::Read,
		_ => AccessLevel::None,
	}
}

/// `file:{file_id}:{R|C|W}`; `'A'`, blank ids and anything else are unrecognised.
fn parse_file_entry(s: &str) -> Option<(&str, AccessLevel)> {
	let mut p = s.split(':');
	let (Some("file"), Some(id), Some(l), None) = (p.next(), p.next(), p.next(), p.next()) else {
		return None;
	};
	let level = match l {
		"R" | "C" | "W" => perm_level(l.chars().next()?),
		_ => return None,
	};
	(!id.is_empty()).then_some((id, level))
}

/// A list of `file:` roots (`,`-separated, each per [`parse_file_entry`]); any unrecognised
/// entry makes the whole scope unrecognised. Drive entries are not modelled.
fn parse_file_scope(s: &str) -> Option<&str> {
	s.split(',').all(|e| parse_file_entry(e.trim()).is_some()).then_some(s)
}

fn scope_entries(s: &str) -> impl Iterator<Item = (&str, AccessLevel)> {
	s.split(',').filter_map(|e| parse_file_entry(e.trim()))
}

/// Paths a `file:` scope may reach (`scope.rs` `scope_permits`, re-stated).
fn file_scope_path(op: &Op) -> bool {
	matches!(op, Op::File(_) | Op::Ws(..) | Op::Search)
}

/// Gate rules: credential valid, host binding, scope path allowlist. `Err` = the failed gate.
fn gate<'a>(s: &'a SubjectFacts, op: &Op) -> Result<Who<'a>, &'static str> {
	use Hostile::*;
	if matches!(s.hostile, Some(CrossTenant | Expired | WrongIss | Tampered)) {
		return Err("gate.credential");
	}
	if s.kind == CredKind::Idp {
		return Err("gate.idp-key");
	}
	if let Some(sc) = s.scope.as_deref() {
		// Scope = guest + grant: never less than anonymous, never an identity rung. A recognised
		// `file:` scope adds its grant on paths it permits; anything else is the plain guest.
		let scope = parse_file_scope(sc).filter(|_| file_scope_path(op));
		let ident = s.id_tag.as_deref();
		return Ok(Who { id: None, ident, owner: false, role: 0, vis: PUBLIC, grants: &[], scope });
	}
	let owner = s.relation == Relation::Owner;
	let vis = match (s.id_tag.is_some(), s.relation) {
		(false, _) => PUBLIC,
		(_, Relation::Follower) => FOLLOWER,
		(_, Relation::Owner | Relation::Connected | Relation::Member) => CONNECTED,
		_ => VERIFIED,
	};
	Ok(Who {
		id: s.id_tag.as_deref(),
		ident: s.id_tag.as_deref(),
		owner,
		// Owner sessions and unscoped tenant API keys carry the owner role set (`leader`).
		role: if owner { LEADER } else { role_rank(&s.roles) },
		vis,
		grants: &s.grants,
		scope: None,
	})
}

/// Required subject level of a visibility char; `None` = Direct (`S`/NULL/unknown on files).
fn vis_need(v: Option<char>) -> Option<u8> {
	match v {
		Some('P') => Some(PUBLIC),
		Some('V') => Some(VERIFIED),
		Some('F') => Some(FOLLOWER),
		Some('C') => Some(CONNECTED),
		_ => None,
	}
}

// Files
//*******

/// Embedded in a document that is in the trash or gone: a file kept for that document is all
/// that keeps this one alive.
fn orphan(f: &FileObj) -> bool {
	f.root_life.is_some_and(|l| l != FileLife::Active)
}

/// A scope root that is a live file kept for `f`'s document, in `f`'s drive (`root_kept`): it
/// shows the embedded file, read-only whatever the token's level.
fn kept_scope(scope: &str, f: &FileObj) -> Option<AccessLevel> {
	scope_entries(scope)
		.find(|(id, _)| f.root_kept.iter().any(|k| k == id))
		.map(|(_, l)| l.min(AccessLevel::Read))
}

/// Scope rung, most specific root wins (`file_access::scope_match`): a root naming the file or
/// its doc tree, else a file kept for its document, else the best `F` link (capped by `.min`),
/// else a root that is its folder. An orphan is reached through a kept file only.
fn scope_level(scope: &str, f: &FileObj) -> Option<(AccessLevel, &'static str)> {
	if orphan(f) {
		return kept_scope(scope, f).map(|l| (l, "file.embed.orphan.kept-scope"));
	}
	let naming = |(id, l): (&str, AccessLevel)| {
		(f.file_id == id || f.root_id.as_deref() == Some(id)).then_some(l)
	};
	let link = |(id, l): (&str, AccessLevel)| {
		f.shares
			.iter()
			.find(|s| s.subject_type == 'F' && s.subject_id == id && !s.expired)
			.map(|s| l.min(perm_level(s.perm)))
	};
	let folder = |(id, l): (&str, AccessLevel)| (f.parent_id.as_deref() == Some(id)).then_some(l);
	if let Some(l) = scope_entries(scope).find_map(naming) {
		return Some((l, "file.scope"));
	}
	if let Some(l) = kept_scope(scope, f) {
		return Some((l, "file.embed.kept-scope"));
	}
	scope_entries(scope)
		.filter_map(link)
		.max()
		.or_else(|| scope_entries(scope).find_map(folder))
		.map(|l| (l, "file.scope"))
}

/// The access ladder: scope, ownership, FSHR, roles, visibility. Mirrored rows (`upstream_tag`)
/// take their content level from the FSHR grant, else placer Read — never Admin, no role reach.
fn file_ladder(w: &Who, f: &FileObj) -> (AccessLevel, &'static str) {
	let owner = f.owner_tag.as_deref().unwrap_or(f.spec.tn);
	let mirrored = f.upstream_tag.is_some();
	if w.id == Some(owner) && !mirrored {
		return (AccessLevel::Admin, "file.owner");
	}
	if let Some(id) = w.id {
		if let Some(s) = f
			.shares
			.iter()
			.find(|s| s.subject_type == 'U' && s.subject_id == id && !s.expired)
		{
			return (perm_level(s.perm), "file.share");
		}
		if let Some(g) =
			w.grants.iter().find(|g| Some(&g.file_id) == f.parent_id.as_ref() && !g.expired)
		{
			return (perm_level(g.perm), "file.share.inherited");
		}
	}
	if !mirrored {
		// Leaders manage shares on local community files.
		if w.role >= LEADER {
			return (AccessLevel::Admin, "file.role.leader");
		}
		if w.role >= CONTRIBUTOR {
			return (AccessLevel::Write, "file.role.write");
		}
		// The follower rank grants nothing; role access starts at `supporter`.
		if w.role >= SUPPORTER {
			return (AccessLevel::Read, "file.role.read");
		}
	}
	if let Some((iss, aud, sub)) = &f.fshr
		&& w.id == Some(aud.as_str())
		&& f.upstream_tag.as_ref() == Some(iss)
	{
		// Keyed by the content, which on a BLOB may back several entries: capped at Read there.
		let l = if *sub == "WRITE" && f.spec.kind != FileKind::Blob {
			AccessLevel::Write
		} else {
			AccessLevel::Read
		};
		return (l, "file.fshr");
	}
	// The placer (the tenant) of a Pin/Place copy.
	if mirrored && w.id == Some(owner) {
		return (AccessLevel::Read, "file.placer");
	}
	(AccessLevel::None, "file.none")
}

/// Who manages a row (`level` = their ladder level): unscoped record authority, or on a local
/// row Admin level or a moderator.
fn manages(w: &Who, f: &FileObj, level: AccessLevel) -> bool {
	let owner = f.owner_tag.as_deref().unwrap_or(f.spec.tn);
	let mirrored = f.upstream_tag.is_some();
	w.scope.is_none()
		&& (w.id == Some(owner)
			|| (!mirrored && (level == AccessLevel::Admin || w.role >= MODERATOR)))
}

/// Lifecycle gate, `Some(rule)` = the row does not exist for `w` (`level` = its ladder level).
/// Pending: its real owner only. Trashed: who [`manages`] it. Tombstoned: nobody. An active
/// orphan: who manages it, or a token for a file kept for its document; its own visibility,
/// shares below Admin and lower roles do not count.
fn file_lifecycle(w: &Who, f: &FileObj, level: AccessLevel) -> Option<&'static str> {
	let owner = f.owner_tag.as_deref().unwrap_or(f.spec.tn);
	match f.spec.life {
		FileLife::Active if orphan(f) => {
			let kept = w.scope.is_some_and(|sc| kept_scope(sc, f).is_some());
			(!kept && !manages(w, f, level)).then_some("file.embed.orphan")
		}
		FileLife::Active => None,
		FileLife::Tombstoned => Some("file.life.tombstoned"),
		FileLife::Pending => (w.ident != Some(owner)).then_some("file.life.pending"),
		FileLife::Trashed => (!manages(w, f, level)).then_some("file.life.trashed"),
	}
}

/// Effective level: lifecycle over scope → ladder → visibility ladder.
fn file_access(w: &Who, f: &FileObj) -> (AccessLevel, &'static str) {
	let (l, rule) = file_level(w, f);
	match file_lifecycle(w, f, l) {
		Some(r) => (AccessLevel::None, r),
		None if orphan(f) && w.scope.is_none() => (l, "file.embed.orphan.managed"),
		None => (l, rule),
	}
}

/// Scope → ladder → visibility ladder (read only). A scoped caller outside its scope is a
/// guest: the ladder yields nothing for it, the visibility rung decides.
///
/// Not capped for a kept file: what is read-only is its content (the `Ws` arm of [`expected`]).
/// The reported level is that of any file in its place; the client offers "Restore original" by it.
fn file_level(w: &Who, f: &FileObj) -> (AccessLevel, &'static str) {
	if let Some(hit) = w.scope.and_then(|sc| scope_level(sc, f)) {
		return hit;
	}
	let (l, rule) = file_ladder(w, f);
	if l >= AccessLevel::Read {
		return (l, rule);
	}
	match vis_need(f.spec.vis) {
		None => (AccessLevel::None, "file.vis.direct"),
		Some(n) if w.vis >= n => (AccessLevel::Read, "file.visibility"),
		Some(_) => (AccessLevel::None, "file.vis.insufficient"),
	}
}

/// Listed = readable ∧ default filters (active, not trashed/pending) ∧ scope subtree. Tree
/// members appear only when the query names their root: an embedded file lists only under a
/// scope (the scope tree names its root) and is never searched; a link target is outside a
/// scope's tree but an ordinary file to unscoped callers.
fn file_listed(w: &Who, f: &FileObj, search: bool) -> Expect {
	if f.spec.life != FileLife::Active {
		return absent("list.state");
	}
	file_query(w, f, search)
}

/// A targeted file query (`?contentId=`, `?parentId=`, `?status=`): any lifecycle (bar pending
/// under `?parentId=`), under the lifecycle gate; tree and scope confinement as a listing. Rows
/// are judged, not levels.
fn file_targeted(w: &Who, f: &FileObj) -> Expect {
	Expect { level: None, ..file_query(w, f, false) }
}

fn file_query(w: &Who, f: &FileObj, search: bool) -> Expect {
	let tree_member = if f.root_id.is_some() {
		search || w.scope.is_none()
	} else {
		f.spec.shape == FileShape::LinkTarget && w.scope.is_some()
	};
	if tree_member {
		return absent("list.tree-member");
	}
	if w.scope.is_some_and(|sc| scope_level(sc, f).is_none()) {
		return absent("file.scope.out");
	}
	let (l, rule) = file_access(w, f);
	if l >= AccessLevel::Read { present(rule, Some(l)) } else { absent(rule) }
}

// Actions
//*********

/// `Ok(rule)` = visible. Tenant → issuer → audience → subscriber bridge → visibility ladder.
fn action_visible(w: &Who, a: &ActionObj) -> Result<&'static str, &'static str> {
	if a.spec.life.is_draft() {
		// Drafts are owned by their issuer (always the tenant here) and never shown to others.
		return if w.owner { Ok("action.draft.issuer") } else { Err("action.draft") };
	}
	if a.spec.life == ActionLife::Deleted {
		return Err("action.deleted?");
	}
	if w.owner {
		return Ok("action.tenant");
	}
	if w.leader() {
		return Ok("action.leader");
	}
	if w.id == Some(a.issuer_tag.as_str()) {
		return Ok("action.issuer");
	}
	if w.id.is_some() && w.id == a.audience_tag.as_deref() {
		return Ok("action.audience");
	}
	if w.id == Some(SUBSCRIBER) && matches!(a.spec.vis, Some('S') | None) {
		match a.spec.typ {
			ActionShape::Container => return Ok("action.subscriber"),
			ActionShape::Child => return Ok("action.subscriber.child?"),
			_ => {}
		}
	}
	match vis_need(a.spec.vis) {
		// The subscriber bridge never runs through `subject` for a Direct row.
		None if a.spec.vis == Some('S') => Err("action.vis.subscribers"),
		None => Err("action.vis.direct"),
		Some(n) if w.vis >= n => Ok("action.visibility"),
		Some(_) => Err("action.vis.insufficient"),
	}
}

fn action_listed(w: &Who, a: &ActionObj) -> Expect {
	match action_visible(w, a) {
		Ok(r) => present(r, None),
		Err(r) => absent(r),
	}
}

/// Searched = listed ∧ indexable; a `file:` scope confines to its document tree, files only.
/// Search hits carry no level.
fn searched(w: &Who, o: &Obj) -> Expect {
	match o {
		// Every root of a multi-root key is searched, each judged like a listing (`scope_level`,
		// most specific root wins).
		Obj::File(f) => Expect { level: None, ..file_listed(w, f, true) },
		Obj::Action(_) if w.scope.is_some() => absent("search.scope.files-only"),
		Obj::Action(a) if a.spec.life.is_draft() => absent("search.draft"),
		// `INVT` has no search manifest.
		Obj::Action(a) if a.spec.typ == ActionShape::OnContainer => absent("search.unindexed"),
		Obj::Action(a) => action_listed(w, a),
	}
}

// Entry points
//**************

/// Whether the listing `op` itself is served to `s`: `list.ok`, or the failed gate.
pub fn listing(s: &SubjectFacts, op: &Op) -> Expect {
	gate(s, op).map_or_else(deny, |_| allow("list.ok"))
}

/// Level-layer expectation of `op` by `s` on `o` (same host). A failed gate is a Deny on
/// every route, optional-auth included. Curated cases live in `curated.rs`, not here.
#[allow(clippy::many_single_char_names)]
pub fn expected(s: &SubjectFacts, o: &Obj, op: &Op) -> Expect {
	let w = match gate(s, op) {
		Ok(w) => w,
		Err(rule) => return deny(rule),
	};
	match (op, o) {
		(Op::File(FileOp::List), Obj::File(f)) => file_listed(&w, f, false),
		// A pending upload is never browsed, not even by its owner; `?contentId=` reaches it.
		(Op::File(FileOp::ByParent), Obj::File(f)) if f.spec.life == FileLife::Pending => {
			absent("list.pending")
		}
		(Op::File(FileOp::ById | FileOp::ByParent), Obj::File(f)) => file_targeted(&w, f),
		(Op::File(FileOp::ByStatus(c)), Obj::File(f)) => match (c, f.spec.life) {
			// Tombstones are never listable (`?status=deleted` is refused).
			(_, FileLife::Tombstoned) | ('D', _) => absent("list.status.tombstone"),
			('P', FileLife::Pending) => file_targeted(&w, f),
			_ => absent("list.status"),
		},
		// Emptying the trash purges the rows the caller may manage, so the route gate decides:
		// unscoped, and a contributor or up (the owner holds `leader`).
		(Op::File(FileOp::EmptyTrash), _) => {
			if w.scope.is_none() && (w.owner || w.role >= CONTRIBUTOR) {
				allow("file.trash.empty")
			} else {
				deny("file.trash.empty.authority")
			}
		}
		(Op::File(FileOp::Metadata), Obj::File(f)) => {
			let (l, rule) = file_access(&w, f);
			if l >= AccessLevel::Read {
				Expect { outcome: Outcome::Allow, rule, level: Some(l) }
			} else if w.leader()
				&& f.spec.life == FileLife::Active
				&& matches!(f.spec.shape, FileShape::MirroredFshr | FileShape::MirroredPlacer)
			{
				// A leader sees every row of the community's file table; content stays FSHR-only.
				Expect { outcome: Outcome::Allow, rule: "file.mirror.leader-meta", level: None }
			} else {
				deny(rule)
			}
		}
		// `PATCH {}`: the write guard only, no mutation.
		(Op::File(FileOp::Patch), Obj::File(f)) => {
			let (l, rule) = file_access(&w, f);
			if w.leader() || l >= AccessLevel::Write { allow(rule) } else { deny(rule) }
		}
		// The socket carries the content, and a kept file's is read-only for everybody, the owner
		// included. Sockets of other files are curated with literal expectations.
		(Op::Ws(WsKind::Crdt, mode), Obj::File(f)) if f.kept_for.is_some() => {
			let (l, rule) = file_access(&w, f);
			if l < AccessLevel::Read {
				deny(rule)
			} else if matches!(mode, None | Some("read")) {
				let level = Some(AccessLevel::Read);
				Expect { outcome: Outcome::Allow, rule: "file.kept.read-only", level }
			} else {
				deny("file.kept.read-only")
			}
		}
		(Op::Search, _) => searched(&w, o),
		(Op::Action(ActionOp::Get), Obj::Action(a)) => {
			action_visible(&w, a).map_or_else(deny, allow)
		}
		(Op::Action(ActionOp::List), Obj::Action(a)) => action_listed(&w, a),
		// Drafts are the tenant's own: only the unscoped owner creates or schedules one.
		(Op::Action(ActionOp::CreateDraft | ActionOp::PublishAt), _) => {
			if w.owner {
				allow("action.draft.issuer")
			} else {
				deny("action.draft")
			}
		}
		// Every guarded tier refuses a caller with no identity (probed on Direct objects).
		(Op::Probe(..), _) if w.id.is_none() && w.scope.is_none() => deny("probe.tier-gate"),
		_ => panic!("{} is not a level-layer op", op.name()),
	}
}

/// The people who may convert a document: the tenant, the file's owner, a community leader.
/// `Err` = the failed gate. Not modelled: a leader who cannot enter the file's room.
fn converter(s: &SubjectFacts, f: &FileObj) -> Result<bool, &'static str> {
	let w = gate(s, &Op::File(FileOp::Patch))?;
	let owner = f.owner_tag.as_deref().unwrap_or(f.spec.tn);
	Ok(w.owner || w.id == Some(owner) || w.leader())
}

/// Showing the kept file `f` to more people, by whatever route: publish it, link it, share it to
/// a file or a link, move it into a folder or a drive. An `Admin` share is not enough.
///
/// Convert rights go by the token's holder, so a converter's token with write access to `f` is
/// enough where the route takes scoped tokens at all (`scoped`). A share link names no holder.
pub fn expected_expose(s: &SubjectFacts, f: &FileObj, scoped: bool) -> Expect {
	match (converter(s, f), s.scope.as_deref()) {
		(Err(rule), _) => deny(rule),
		(Ok(true), _) => allow("file.kept.expose"),
		(Ok(false), Some(sc)) => {
			let owner = f.owner_tag.as_deref().unwrap_or(f.spec.tn);
			let holder = s.id_tag.as_deref().is_some_and(|id| id == f.spec.tn || id == owner);
			let writes = scope_level(sc, f).is_some_and(|(l, _)| l >= AccessLevel::Write);
			if scoped && holder && writes {
				allow("file.kept.expose.scoped")
			} else {
				deny("file.kept.expose.scoped")
			}
		}
		(Ok(false), None) => deny("file.kept.expose.authority"),
	}
}

/// `POST /api/files/{id}/restore-original` of the kept file `f`: who may convert, unscoped. The
/// route answers a discarded copy with 400, and a document in the trash or gone with 404.
pub fn expected_restore_original(s: &SubjectFacts, f: &FileObj) -> Expect {
	match (converter(s, f), f.spec.shape) {
		(Err(rule), _) => deny(rule),
		(Ok(false), _) => deny("file.kept.restore.authority"),
		(_, FileShape::Discarded) => deny("file.kept.restore.discarded"),
		(_, FileShape::KeptOfGone | FileShape::KeptOfTrashed) => {
			deny("file.kept.restore.no-document")
		}
		_ => allow("file.kept.restore"),
	}
}

/// Inbound federation: DSL `allow_unknown` / `requires_connected` / `requires_subscription` /
/// `local_only`, plus the acceptance rules R1–R3 (REPOST, STAT, APRV; see below).
pub fn expected_inbox(c: &InboxCell) -> Expect {
	// "Known" = the tenant follows or is connected to the issuer; a follower-only issuer is
	// unknown.
	let known = matches!(c.rel, Relation::WeFollow | Relation::Connected | Relation::Member);
	let connected = matches!(c.rel, Relation::Connected | Relation::Member);
	match c.typ {
		// A blocked issuer is refused ahead of every type rule, `allow_unknown` included.
		_ if c.rel == Relation::Blocked => deny("inbox.issuer-restricted"),
		// CONN (incl. CONN:UPD) is allow_unknown; an update is inert unless the issuer is
		// connected or pending (`native_hooks/conn.rs`). The receive-side subtypes ride their
		// base type's definition; what they may change is `inbound_effects`'.
		"CONN" | "CONN:UPD" | "CONN:ACC" | "CONN:DEL" | "FLLW" | "FLLW:DEL" | "REACT" | "CMNT"
		| "SUBS" | "SUBS:UPD" => allow("inbox.allow-unknown"),
		// A PRES on a CONV is admitted from its issuer or an active member only; no matrix
		// issuer holds a SUBS on the host's container (IB-110, IB-112..117 cover the member side).
		"PRES" => deny("inbox.pres.not-member"),
		"APKG" => deny("inbox.local-only"),
		// allow_unknown, but `idp.enabled` is off on the host (the hook refuses).
		"IDP:REG" => deny("inbox.idp-reg.disabled"),
		// Hat endorsement: APRV authority over X when `APRV.iss == X.h`.
		"APRV" if c.hat && c.rel == Relation::PeerHat && c.target => allow("inbox.aprv.hat"),
		// A hat-admitted APRV still needs authority over its own subject.
		"APRV" if c.hat && c.rel == Relation::PeerHat => deny("inbox.aprv.hat.subject-authority"),
		"APRV" if c.hat => deny("inbox.aprv.not-hat"),
		// A bundled subject counts only once its signature verifies.
		"APRV" if c.forged => deny("inbox.aprv.subject-unverified"),
		// An APRV is signed by the approved action's audience; a fresh issuer never is.
		"APRV" => deny("inbox.aprv.not-audience"),
		"PRINVT" if connected => allow("inbox.connected"),
		"PRINVT" => deny("inbox.requires-connected"),
		// Editing/deleting the tenant's message is its author's, or a CONV moderator+'s for a
		// DEL (`native_hooks::msg::check_edit_authority`); a fresh issuer is neither.
		"MSG:UPD" | "MSG:DEL" => deny("inbox.msg.not-author"),
		// Pinning the tenant's group message is a CONV moderator+'s
		// (`native_hooks::pin::check_authority`); a fresh issuer holds no role there.
		"PIN" => deny("inbox.pin.not-moderator"),
		// A receipt on the tenant's CONV needs a subscription to it, as a group MSG does.
		"RCPT" => deny("inbox.rcpt.requires-subscription"),
		"MSG" if c.target => deny("inbox.msg.requires-subscription"),
		// An INVT on our CONV is the tenant's or a moderator subscriber's; a revocation also the
		// original inviter's. A fresh issuer is none of them, whatever its relation.
		"INVT" | "INVT:DEL" => deny("inbox.invt.conv-authority"),
		// `bdg::check_inbound`: only from a followed/connected *community*, with `aud`, `exp`
		// and a catalog level. Every generated issuer is a person (`seed_issuer`); the cell is
		// otherwise well-formed (ops.rs).
		"BDG:STD" | "BDG:PAT" => deny("inbox.bdg.community-issuer"),
		_ if known => allow("inbox.known"),
		// Subject-anchored rules override `allow_unknown: false`: R1 (REPOST on the tenant's
		// own public subject) and R2 (STAT from anyone).
		"REPOST" => allow("inbox.repost-r1"),
		"STAT" if c.target => allow("inbox.stat-r2"),
		// R2 holds only for content held here.
		"STAT" => deny("inbox.stat-r2.not-held"),
		// POST, POST:LDOC, MSG (bare), CONV, FSHR, FSHR:DEL, INVT.
		_ => deny("inbox.unknown-issuer"),
	}
}

/// `(file name, level)` of a mint scoped to a kept file, or to a document of no group.
fn kept_mint(n: &str) -> Option<(&'static str, char)> {
	Some(match n {
		"scope-kept-cur-w@alice" | "scope-kept-cur-grantee-w@alice" | "ref-keptlink-w@alice" => {
			("cur-kept-main", 'W')
		}
		"scope-kept-scoped-r@alice" => ("kept-crdt-d-active", 'R'),
		"scope-kept-scoped-w@alice" => ("kept-crdt-d-active", 'W'),
		"scope-kept-gone-scoped-w@alice" => ("keptofgone-crdt-d-active", 'W'),
		"scope-kept-trashed-scoped-w@alice" => ("keptoftrashed-crdt-d-active", 'W'),
		"scope-unrelated-scoped-r@alice" => ("tenant-crdt-p-active", 'R'),
		_ => return None,
	})
}

/// Expected outcome of a token-exchange cell, by its fixture name.
pub fn expected_mint(c: &MintCell) -> Expect {
	let n = c.name.as_str();
	if kept_mint(n).is_some() {
		// As asked: a write token for a kept file mints, and the routes refuse its writes.
		return allow("mint.kept.as-asked");
	}
	match n {
		// A hatted session mints only `file:` scopes, and the room gate still applies.
		"scope-hatted@club" => return allow("mint.hat.scoped"),
		"scope-hatted-closed@club" => return deny("mint.hat.closed-room"),
		"refresh-hatted@club" | "proxytoken-hatted@club" => return deny("mint.hat.refresh"),
		_ => {}
	}
	match n {
		// Via mints over a `W` link: capped to the caller's own `R`, refused without access to
		// the source or without a link.
		"via-gread-overask@alice" | "via-scoped-overask@alice" => return allow("mint.via.capped"),
		"via-noaccess-stranger@alice" => return deny("mint.via.no-access"),
		"via-nolink@alice" => return deny("mint.via.no-link"),
		_ => {}
	}
	let legit = [
		"login-",
		"proxy-",
		"ref-sharelink-",
		"scope-owner-scoped-",
		"scope-g-write-scoped-",
		"via-",
		"xchg-apikey-unscoped@",
		"xchg-apikey-file@",
	];
	if legit.iter().any(|p| n.starts_with(p)) || n == "scope-apkg@alice" {
		return allow("mint.legit");
	}
	match n {
		// Re-scoping never widens past the caller's own level: the scope is capped, not refused.
		"scope-g-read-overask@alice" => allow("mint.overask"),
		// A community leader holds the community's publishing authority.
		"scope-apkg-m-leader@club" => allow("mint.apkg.leader"),
		"scope-apkg-m-contributor@club" => deny("mint.apkg.role"),
		// Capability keys reach PIM routes directly; a scoped key is never exchanged.
		"xchg-apikey-dav@alice" => deny("mint.capability-key"),
		// A member key is used directly: an exchanged JWT would freeze the member's live roles.
		"xchg-mkey-leader@club" => deny("mint.member-key"),
		// A key, or a ref, is its own tenant's: refused on another host.
		"xchg-apikey-xtenant@club" | "ref-xtenant@club" | "ref-once-xtenant@club" => {
			deny("mint.cross-tenant")
		}
		// The wrong-host attempt left the single-use ref unspent.
		"ref-once@alice" => allow("mint.ref.not-burned"),
		// A scoped bearer never mints a session, not even its own refresh.
		"refresh-sharelink-r@alice" | "refresh-sharelink-w@alice" | "refresh-apikey-file@alice" => {
			deny("mint.refresh.scoped")
		}
		"ref-deleted@alice" => deny("mint.ref.deleted"),
		"ref-folderlink-r@alice" => allow("mint.ref.folder"),
		// Tokenless `refresh=true` is a counted redemption; `zqref-alice-r` is unlimited.
		"ref-refresh@alice" | "ref-spent@alice" => allow("mint.ref.redeem"),
		// A live token from the same ref refreshes without spending, even at count 0.
		"ref-spent-refresh-live@alice" => allow("mint.ref.refresh-live"),
		// Without that token the spent single-use link is refused.
		"ref-spent-refresh@alice" => deny("mint.ref.spent"),
		// Unrecognised scopes fail closed (400); a DAV capability only narrows a session.
		"scope-foreign-ask@alice" => deny("mint.scope.unrecognised"),
		"scope-carddav@alice" => allow("mint.scope.dav"),
		// A scope is only for a file the caller already reaches.
		"scope-stranger-root@alice" => deny("mint.scope.no-access"),
		// `hat=` excludes every other mode, `scope=` included (400).
		"hatscope-hatted@club" => deny("mint.hat.with-scope"),
		// SADM narrows its own session to a document like any owner.
		"scope-sadm@admin" => allow("mint.sadm.scoped"),
		// A Blocked profile still exchanges a PROXY, for a session with no role (claims); a
		// hat never lifts the block.
		"blocked-session@club" => allow("mint.blocked.no-roles"),
		"blocked-hat@club" => deny("mint.blocked.hat"),
		_ if n.starts_with("hostile-proxy-") => deny("mint.hostile-proxy"),
		_ => deny("mint.unlisted?"),
	}
}

/// Claims a successful mint must carry; `Err` names the first wrong claim.
pub fn check_mint_claims(c: &MintCell) -> Result<(), String> {
	let Some(cl) = &c.claims else { return Ok(()) };
	let n = c.name.as_str();
	let root = canon_root(&c.host);
	let lvl = |prefix: &str| n.strip_prefix(prefix).and_then(|r| r.chars().next());
	let want = if let Some((file, l)) = kept_mint(n) {
		Some(format!("file:{}:{l}", file_id(&c.host, file)))
	} else if let Some(l) = lvl("ref-sharelink-") {
		// An `'A'` ref is capped to `W`: no scope carries share management.
		Some(format!("file:{root}:{}", if l == 'a' { 'W' } else { l.to_ascii_uppercase() }))
	} else if let Some(l) = lvl("scope-owner-scoped-").or_else(|| lvl("scope-g-write-scoped-")) {
		Some(format!("file:{root}:{}", l.to_ascii_uppercase()))
	} else if n == "via-gread-overask@alice" || n == "via-scoped-overask@alice" {
		Some(format!("file:{}:R", root.replace("tenant-crdt-d-active", "cur-linktarget-w")))
	} else if n.starts_with("via-") {
		Some(format!("file:{}:R", root.replace("-tenant-crdt-", "-linktarget-crdt-")))
	} else if n.starts_with("xchg-apikey-file@") || n == "scope-g-read-overask@alice" {
		// The over-ask (`W`) is capped to g_read's own `R`.
		Some(format!("file:{root}:R"))
	} else if n == "scope-hatted@club"
		|| n == "ref-refresh@alice"
		|| n == "ref-once@alice"
		|| n.starts_with("ref-spent")
	{
		Some(format!("file:{root}:R"))
	} else if n == "ref-folderlink-r@alice" {
		Some(format!("file:{}:R", canon_folder(&c.host)))
	} else if n == "scope-sadm@admin" {
		Some("file:f1~zqm-admin-doc:R".into())
	} else if n == "scope-carddav@alice" {
		Some("carddav:read".into())
	} else if n.starts_with("scope-apkg@") || n == "scope-apkg-m-leader@club" {
		Some("apkg:publish".into())
	} else {
		None
	};
	// A link-minted token names its ref; a via embed minted from a link carries the link's.
	let link_ref = match n {
		"via-guest@alice" | "ref-refresh@alice" => Some("zqref-alice-r".to_owned()),
		"ref-once@alice" => Some("zqref-alice-once".to_owned()),
		"ref-spent@alice" | "ref-spent-refresh-live@alice" => Some("zqref-alice-spent".to_owned()),
		"ref-folderlink-r@alice" => Some("zqref-alice-folder".to_owned()),
		"ref-keptlink-w@alice" => Some("zqref-alice-kept-w".to_owned()),
		_ => n
			.strip_prefix("ref-sharelink-")
			.and_then(|r| r.split_once('@'))
			.map(|(l, h)| format!("zqref-{h}-{l}")),
	};
	let want = match (want, link_ref) {
		(Some(w), Some(r)) => Some(format!("{w}:{}", cloudillo::hasher::ref_hash(&r))),
		(w, _) => w,
	};
	if cl.scope.as_deref() != want.as_deref() {
		return Err(format!("scope {:?} != {want:?}", cl.scope));
	}
	let has = |r: &str| cl.roles.iter().any(|x| &**x == r);
	if n == "proxy-hat-hatted@club" && !(cl.hat.is_some() && has("contributor")) {
		return Err("hat: missing hat or mapped contributor role".into());
	}
	if n == "scope-hatted@club" {
		if cl.hat.as_deref() != Some("peer.test") || !has("contributor") {
			return Err(format!(
				"hat: {:?} / roles {:?}, want peer.test + contributor",
				cl.hat, cl.roles
			));
		}
		match (cl.exp, c.parent_exp) {
			(Some(e), Some(p)) if e.0 <= p.0 => {}
			(e, p) => return Err(format!("exp {e:?} not <= parent {p:?}")),
		}
	}
	if n == "blocked-session@club" && !cl.roles.is_empty() {
		return Err(format!("blocked session carries roles {:?}", cl.roles));
	}
	if n.starts_with("proxy-") && !n.contains("m-leader") && has("leader") {
		return Err("roles: remote PROXY session carries leader".into());
	}
	Ok(())
}

// vim: ts=4
