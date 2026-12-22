// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Curated layers: literal hand-picked rows, each with a stable case id, and their runner.
//! Names are short case names; [`subject`] and [`target`] map them to fixture names. The
//! report's `rule` is the row id.

use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, header};
use cloudillo::types::AccessLevel;
use cloudillo::websocket::WsKind;
use serde_json::{Value, json};

use crate::fixture::{Fixture, call, req};
use crate::levels::{Cell as OracleCell, run_cells};
use crate::objects::{FileObj, Obj};
use crate::ops::{
	ActionOp, Actual, FileOp, MARK, Op, bearer, classify, count_actions, list_paged, list_presence,
	obj_key, status_class,
};
use crate::oracle::{Outcome, expected, expected_expose, expected_restore_original};
use crate::report::{Mismatch, Report};
use crate::subjects::Subject;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
	FileMeta,
	/// `PATCH {}`.
	FilePatch,
	/// `POST /api/files` (CRDT) under the object as parent.
	FileCreate,
	/// `PATCH …/user-data {}`.
	FileUser,
	FileRefresh,
	FileList,
	FileContent,
	/// `GET …/descriptor`: the variant list of the content held here.
	FileDescriptor,
	FileDelete,
	FileRestore,
	FileTag,
	FileDuplicate,
	/// `GET /api/files/{id}`.
	FileGet,
	/// `GET /api/variants/{blob}`.
	FileVariant,
	/// `POST /api/uploads/standard?name=zqm-new.txt&parentId=` the object (a BLOB upload).
	FileUpload,
	ActGet,
	ActPatch,
	/// `POST /api/actions` (MSG) under the object as parent.
	ActCreate,
	ActAccept,
	ActReject,
	ActPublish,
	ActCancel,
	ActDelete,
	ActList,
	/// `GET /api/actions?count=true`: Present = the object is counted.
	ActCount,
	Search,
	Outbox,
	/// `?mode=` value (`None` = omitted).
	WsCrdt(Option<&'static str>),
	WsRtdb(Option<&'static str>),
	/// [`WsCrdt`] / [`WsRtdb`] with the bearer in `?token=` (as browsers connect), no header.
	WsQuery(WsKind, Option<&'static str>),
	/// `GET {uri}` with the bearer in `?token=`, no header.
	GetQ(&'static str),
	/// `{method} {uri}` with `Authorization: Basic …` instead of the bearer, and a raw body
	/// (`""` = none).
	CallBasic(&'static str, &'static str, &'static str),
	/// `GET /api/channels`: the room's porch `status`, or `Absent` when unlisted.
	ChanPorch(&'static str),
	/// `GET /api/channels`: which of `minRole` / `closed` / `memberCount` the room's porch
	/// entry carries (`+`-joined, `none`), or `Absent` when unlisted.
	ChanPorchKeys(&'static str),
	/// `POST /api/channels {name}`.
	ChanCreate(&'static str),
	/// `PATCH /api/channels/{name} {title}`.
	ChanPatch(&'static str),
	ChanDelete(&'static str),
	/// `GET /api/channels/{name}/members`.
	ChanMembers(&'static str),
	/// `GET /api/actions?channel=@{host}~{room}`: Present = the object is listed.
	ChanFeed(&'static str),
	/// `POST /api/files` (CRDT) with this raw `channel` value.
	ChanUpload(&'static str),
	/// `GET /api/profiles?{query}`, summarised by [`profiles`].
	Profiles(&'static str),
	/// `GET /api/me/full` `partners`, summarised by [`partners`].
	Partners,
	/// `GET /api/partners/map`.
	PartnersMap,
	/// `POST /api/partners/sync`.
	PartnersSync,
	/// `POST /api/actions {type: PTNR, subject: @peer.test}`.
	PtnrCreate,
	/// `POST /api/actions {type: "PTNR:DEL", subject: @peer.test}`: the subtype in `type`.
	PtnrDelCreate,
	/// `GET /api/actions?{query}`: Present = the object is listed.
	ActListQ(&'static str),
	/// `GET /api/files?{query}`: Present = the object is listed.
	FileListQ(&'static str),
	/// `GET /api/search?q={MARK}&{query}` (one page): Present = the object is a hit.
	SearchQ(&'static str),
	/// `GET {uri}` of profile rows: `Empty` or `Listed`.
	Ids(&'static str),
	/// `GET {uri}` of profile rows: `Present` if the id_tag is listed, else `Absent`.
	IdIn(&'static str, &'static str),
	/// `PATCH /api/profiles/{id_tag} {hats: [...]}`.
	HatsPatch(&'static str),
	/// `GET {uri}` (one row or a list): `Clean`, or `Leak:{field}` for the first field set.
	Fields(&'static str, &'static [&'static str]),
	/// `GET /api/files/{obj}/access`, summarised by [`access_shape`]: the `+`-joined facts among
	/// `shared people perm links items redacted real manage`, or `none`.
	AccessShape,
	/// `GET /api/files/{obj}/access`: how this subject's idTag is listed in `people` —
	/// `Absent`, `Direct` or `Inherited`.
	AccessPerson(&'static str),
	/// `GET {uri}`: Allow / Deny.
	Get(&'static str),
	/// `{method} {uri}` with a JSON body (`""` = none): Allow / Deny. `{obj}` in either is the
	/// row object's key; more placeholders in [`request`].
	Call(&'static str, &'static str, &'static str),
}
use Route::*;

/// `(id, subject, object, route, expected)` — `object` is `""` for none. `expected` is
/// `Allow|Deny|Present|Absent`, optionally `@Level`, or an HTTP status (`400`, `422`);
/// `Allow*` = any status but 401/403/404 (FC-37, unreachable upstream).
pub type Row = (&'static str, &'static str, &'static str, Route, &'static str);

/// One executed cell; G2 rows expand to six.
pub struct Cell {
	id: &'static str,
	op: String,
	subject: &'static str,
	object: &'static str,
	route: Route,
	want: &'static str,
}

impl Route {
	fn op(self) -> Option<Op> {
		use ActionOp as A;
		use FileOp as F;
		Some(match self {
			FileMeta => Op::File(F::Metadata),
			FilePatch => Op::File(F::Patch),
			FileCreate => Op::File(F::CreateCrdt),
			FileRefresh => Op::File(F::Refresh),
			FileList | FileListQ(_) => Op::File(F::List),
			FileContent => Op::File(F::Content),
			FileDescriptor => Op::File(F::Descriptor),
			FileDelete => Op::File(F::Delete),
			FileRestore => Op::File(F::Restore),
			FileTag => Op::File(F::Tag),
			FileDuplicate => Op::File(F::Duplicate),
			FileGet => Op::File(F::Get),
			FileVariant => Op::File(F::Variant),
			FileUpload => Op::File(F::CreateBlob),
			ActGet => Op::Action(A::Get),
			ActPatch => Op::Action(A::Patch),
			ActCreate => Op::Action(A::Create),
			ActAccept => Op::Action(A::Accept),
			ActReject => Op::Action(A::Reject),
			ActPublish => Op::Action(A::Publish),
			ActCancel => Op::Action(A::Cancel),
			ActDelete => Op::Action(A::Delete),
			ActList | ActCount | ChanFeed(_) | ActListQ(_) => Op::Action(A::List),
			Search | SearchQ(_) => Op::Search,
			Outbox => Op::Outbox,
			WsCrdt(a) => Op::Ws(WsKind::Crdt, a),
			WsRtdb(a) => Op::Ws(WsKind::Rtdb, a),
			WsQuery(k, a) => Op::Ws(k, a),
			FileUser | ChanPorch(_) | ChanPorchKeys(_) | ChanCreate(_) | ChanPatch(_)
			| ChanDelete(_) | ChanMembers(_) | ChanUpload(_) | Profiles(_) | Partners
			| PartnersMap | PartnersSync | PtnrCreate | PtnrDelCreate | Ids(_) | IdIn(..)
			| HatsPatch(_) | Fields(..) | AccessShape | AccessPerson(_) | Get(_) | GetQ(_)
			| CallBasic(..) | Call(..) => {
				return None;
			}
		})
	}

	fn is_listing(self) -> bool {
		matches!(
			self,
			FileList
				| FileListQ(_)
				| ActList | ActCount
				| Search | SearchQ(_)
				| Outbox | ChanFeed(_)
				| ActListQ(_)
		)
	}
}

const WHO: [&str; 2] = ["anon@alice", "tampered@alice"];

/// G1 — wiring: tier representatives and self-enforcers × {anon, tampered}.
pub const G1: &[Row] = &[
	("G1-01", WHO[0], "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("G1-02", WHO[1], "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("G1-03", WHO[0], "tenant-blob-d-active@alice", FilePatch, "Deny"),
	("G1-04", WHO[1], "tenant-blob-d-active@alice", FilePatch, "Deny"),
	("G1-05", WHO[0], "folder@alice", FileCreate, "Deny"),
	("G1-06", WHO[1], "folder@alice", FileCreate, "Deny"),
	("G1-07", WHO[0], "post-d-tenant-active@alice", ActGet, "Deny"),
	("G1-08", WHO[1], "post-d-tenant-active@alice", ActGet, "Deny"),
	("G1-09", WHO[0], "post-d-tenant-draft@alice", ActPatch, "Deny"),
	("G1-10", WHO[1], "post-d-tenant-draft@alice", ActPatch, "Deny"),
	("G1-11", WHO[0], "container-d-tenant-active@alice", ActCreate, "Deny"),
	("G1-12", WHO[1], "container-d-tenant-active@alice", ActCreate, "Deny"),
	("G1-13", WHO[0], "tenant-blob-d-active@alice", FileUser, "Deny"),
	("G1-14", WHO[1], "tenant-blob-d-active@alice", FileUser, "Deny"),
	("G1-15", WHO[0], "mirroredplacer-blob-d-active@alice", FileRefresh, "Deny"),
	("G1-16", WHO[1], "mirroredplacer-blob-d-active@alice", FileRefresh, "Deny"),
	("G1-17", WHO[0], "tenant-blob-d-active@alice", FileList, "Absent"),
	("G1-18", WHO[1], "tenant-blob-d-active@alice", FileList, "Absent"),
	("G1-19", WHO[0], "apkg-blob-d-active@alice", FileContent, "Deny"),
	("G1-20", WHO[1], "apkg-blob-d-active@alice", FileContent, "Deny"),
	("G1-21", WHO[0], "post-d-tenant-active@alice", ActList, "Absent"),
	("G1-22", WHO[1], "post-d-tenant-active@alice", ActList, "Absent"),
	("G1-23", WHO[0], "post-d-tenant-active@alice", Search, "Absent"),
	("G1-24", WHO[1], "post-d-tenant-active@alice", Search, "Absent"),
	("G1-25", WHO[0], "post-p-tenant-active@alice", ActAccept, "Deny"),
	("G1-26", WHO[1], "post-p-tenant-active@alice", ActAccept, "Deny"),
	("G1-27", WHO[0], "", Outbox, "Deny"),
	("G1-28", WHO[1], "", Outbox, "Deny"),
	("G1-29", WHO[0], "", RS_LIST, "Deny"),
	("G1-30", WHO[1], "", RS_LIST, "Deny"),
	("G1-31", WHO[0], "container-d-tenant-active@alice", RS_NOTIFY, "Deny"),
	("G1-32", WHO[1], "container-d-tenant-active@alice", RS_NOTIFY, "Deny"),
	("G1-33", WHO[0], "tenant-crdt-d-active@alice", WsCrdt(None), "Deny"),
	("G1-34", WHO[1], "tenant-crdt-d-active@alice", WsCrdt(None), "Deny"),
	("G1-35", WHO[0], "tenant-rtdb-d-active@alice", WsRtdb(None), "Deny"),
	("G1-36", WHO[1], "tenant-rtdb-d-active@alice", WsRtdb(None), "Deny"),
	("G1-37", WHO[0], "post-p-tenant-active@alice", RS_PIN, "Deny"),
	("G1-38", WHO[1], "post-p-tenant-active@alice", RS_PIN, "Deny"),
];

/// G2 columns: `(column, route, object)`; P = Public CRDT, D = `root@alice`.
const G2_COLS: [(&str, Route, &str); 6] = [
	("OP", FileMeta, "tenant-crdt-p-active@alice"),
	("OD", FileMeta, "root@alice"),
	("UP", FileUser, "tenant-crdt-p-active@alice"),
	("UD", FileUser, "root@alice"),
	("WP", FilePatch, "tenant-crdt-p-active@alice"),
	("WD", FilePatch, "root@alice"),
];

const DENY6: [&str; 6] = ["Deny"; 6];
/// A valid scoped token outside its scope is a guest: the Public object only.
const GUEST6: [&str; 6] = ["Allow", "Deny", "Deny", "Deny", "Deny", "Deny"];

/// G2 — credential grid, columns in [`G2_COLS`] order.
pub const G2: &[(&str, &str, [&str; 6])] = &[
	("G2-01", "anon@alice", ["Allow", "Deny", "Deny", "Deny", "Deny", "Deny"]),
	("G2-02", "owner@alice", ["Allow@Admin", "Allow@Admin", "Allow", "Allow", "Allow", "Allow"]),
	(
		"G2-03",
		"apikey-unscoped@alice",
		["Allow@Admin", "Allow@Admin", "Allow", "Allow", "Allow", "Allow"],
	),
	("G2-04", "connected@alice", ["Allow@Read", "Deny", "Allow", "Deny", "Deny", "Deny"]),
	("G2-05", "sharelink-r@alice", ["Allow", "Allow@Read", "Deny", "Deny", "Deny", "Deny"]),
	("G2-06", "sharelink-w@alice", ["Allow", "Allow@Write", "Deny", "Deny", "Deny", "Allow"]),
	("G2-07", "sharelink-a@alice", ["Allow", "Allow@Write", "Deny", "Deny", "Deny", "Allow"]),
	("G2-08", "owner-scoped-r@alice", ["Allow", "Allow@Read", "Deny", "Allow", "Deny", "Deny"]),
	("G2-09", "apikey-file@alice", ["Allow", "Allow@Read", "Deny", "Allow", "Deny", "Deny"]),
	("G2-10", "via-embed@alice", ["Allow", "Deny", "Deny", "Deny", "Deny", "Deny"]),
	("G2-11", "apikey-dav@alice", GUEST6),
	("G2-12", "apkg-publish@alice", GUEST6),
	("G2-13", "idp-key@alice", DENY6),
	("G2-14", "xtenant-replay@alice", DENY6),
	("G2-15", "expired@alice", DENY6),
	("G2-16", "wrong-iss@alice", DENY6),
	("G2-17", "tampered@alice", DENY6),
	("G2-18", "scope-admin@alice", GUEST6),
	("G2-19", "scope-foreign@alice", GUEST6),
	// The real `idp_` key naming alice: refused on her host, not a guest.
	("G2-20", "idp-mgmt@alice", DENY6),
	// alice's own key off her host (her objects do not exist there: FC-79 is the live cell),
	// and an expired key: refused, not dropped to a guest.
	("G2-21", "apikey-xtenant@club", DENY6),
	("G2-22", "apikey-expired@alice", DENY6),
	// An identity's own `idp_` key on its IdP's host: that identity, a stranger to alice.
	("G2-23", "idp-ident@alice", ["Allow@Read", "Deny", "Allow", "Deny", "Deny", "Deny"]),
];

/// File curated rows.
pub const FC: &[Row] = &[
	("FC-01", "owner@alice", "cur-del-owner@alice", FileDelete, "Allow"),
	("FC-02", "g_write@alice", "tenant-blob-d-active@alice", FileDelete, "Deny"),
	("FC-03", "g_admin@alice", "cur-del-gadmin@alice", FileDelete, "Allow"),
	("FC-04", "m_leader@club", "cur-del-leader@club", FileDelete, "Allow"),
	("FC-05", "m_moderator@club", "cur-del-moderator@club", FileDelete, "Allow"),
	("FC-06", "m_contributor@club", "cur-del-member@club", FileDelete, "Allow"),
	("FC-07", "owner@alice", "cur-restore-owner@alice", FileRestore, "Allow"),
	("FC-08", "g_write@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	("FC-09", "g_write@alice", "cur-tag-gwrite@alice", FileTag, "Allow"),
	("FC-10", "g_comment@alice", "tenant-blob-d-active@alice", FileTag, "Deny"),
	("FC-11", "m_contributor@club", "tenant-crdt-p-active@club", FileDuplicate, "Allow"),
	("FC-12", "m_supporter@club", "tenant-blob-p-active@club", FileDuplicate, "Deny"),
	("FC-13", "sharelink-w@alice", "root@alice", FileDuplicate, "Deny"),
	("FC-14", "m_contributor@club", "tenant-crdt-d-active@club", FileDuplicate, "Allow"),
	("FC-15", "m_contributor@club", "folder@club", FileCreate, "Allow"),
	("FC-16", "m_supporter@club", "folder@club", FileCreate, "Deny"),
	("FC-17", "owner-scoped-w@alice", "folder@alice", FileCreate, "Deny"),
	("FC-18", "owner@alice", "folder-blob-p-trashed@alice", FileCreate, "Deny"),
	("FC-19", "owner@alice", "tenant-blob-p-trashed@alice", FileMeta, "Allow@Admin"),
	("FC-20", "anon@alice", "tenant-blob-p-trashed@alice", FileMeta, "Deny"),
	// Strict lifecycle: Write on a trashed row is not the right to see it.
	("FC-21", "g_write@alice", "tenant-blob-p-trashed@alice", FileMeta, "Deny"),
	("FC-22", "g_read@alice", "tenant-blob-p-trashed@alice", FileMeta, "Deny"),
	("FC-23", "m_leader@club", "tenant-blob-p-trashed@club", FileMeta, "Allow@Admin"),
	("FC-24", "owner@alice", "tenant-blob-p-pending@alice", FileMeta, "Allow@Admin"),
	("FC-25", "anon@alice", "tenant-blob-p-pending@alice", FileMeta, "Deny"),
	("FC-26", "owner@alice", "tenant-blob-p-trashed@alice", FileList, "Absent"),
	("FC-27", "owner@alice", "tenant-blob-p-pending@alice", FileList, "Absent"),
	("FC-28", "anon@alice", "tenant-crdt-p-active@alice", FileMeta, "Allow@Read"),
	("FC-29", "anon@alice", "tenant-rtdb-d-active@alice", FileMeta, "Deny"),
	("FC-30", "g_write@alice", "tenant-rtdb-d-active@alice", FilePatch, "Allow"),
	("FC-31", "anon@alice", "apkg-blob-p-active@alice", FileContent, "Allow"),
	("FC-32", "stranger@alice", "apkg-blob-d-active@alice", FileContent, "Deny"),
	("FC-33", "owner@alice", "apkg-blob-p-trashed@alice", FileContent, "Allow"),
	("FC-34", "g_read@alice", "tenant-blob-d-active@alice", FileUser, "Allow"),
	("FC-35", "stranger@alice", "tenant-blob-d-active@alice", FileUser, "Deny"),
	("FC-36", "sharelink-w@alice", "root@alice", FileUser, "Deny"),
	("FC-37", "owner@alice", "mirroredplacer-blob-p-active@alice", FileRefresh, "Allow*"),
	("FC-38", "connected@alice", "mirroredplacer-blob-p-active@alice", FileRefresh, "Allow*"),
	("FC-39", "m_leader@club", "mirroredplacer-blob-p-active@club", FileRefresh, "Allow*"),
	("FC-40", "owner@alice", "tenant-blob-p-active@alice", FileRefresh, "400"),
	("FC-41", "sharelink-r@alice", "root@alice", FileList, "Present@Read"),
	("FC-42", "sharelink-r@alice", "tenant-blob-p-active@alice", FileList, "Absent"),
	("FC-43", "sharelink-r@alice", "tenant-crdt-p-active@alice", Search, "Absent"),
	("FC-44", "sharelink-r@alice", "post-p-tenant-active@alice", Search, "Absent"),
	("FC-45", "owner@alice", "cur-mirror-del-placer@alice", FileDelete, "Allow"),
	("FC-46", "connected@alice", "cur-mirror-del-remote@alice", FileDelete, "Deny"),
	("FC-47", "m_leader@club", "cur-mirror-del-leader@club", FileDelete, "Deny"),
	// Share-link guest reads the public row, yet refresh is gated for anonymous callers.
	("FC-48", "sharelink-r@alice", "mirroredplacer-blob-p-active@alice", FileRefresh, "Deny"),
	// A user's share map: self or tenant only; neither credential naming alice is either.
	("FC-49", "sharelink-r@alice", "", Get(SHARES_ALICE), "Deny"),
	("FC-50", "idp-mgmt@alice", "", Get(SHARES_ALICE), "Deny"),
	("FC-51", "owner@alice", "", Get(SHARES_ALICE), "Allow"),
	// An `idp_` key naming alice is refused on her host; a refused listing shows nothing.
	("FC-52", "idp-mgmt@alice", "tenant-crdt-d-active@alice", Search, "Absent"),
	// v58 entry split on a non-folder BLOB: the direct share (keyed by entry_id) still grants,
	// and nothing else reaches it. Links to a non-folder doc: G2-05..07 (root) and G2-10 (embed);
	// API-created shares and multi-entry links: `share_lifecycle` /
	// `share_link_sees_only_its_entry`.
	("FC-53", "g_read@alice", "tenant-blob-d-active@alice", FileMeta, "Allow@Read"),
	("FC-54", "stranger@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("FC-55", "follower@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("FC-56", "anon@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("FC-57", "sharelink-a@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("FC-58", "idp-key@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	// Restore and duplicate from outside the tenant's grants, or with a credential that carries
	// its id_tag without being the tenant. Same-drive moves: `same_drive_moves`.
	("FC-59", "stranger@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	("FC-60", "anon@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	("FC-61", "sharelink-w@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	("FC-62", "idp-key@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	("FC-63", "stranger@alice", "tenant-blob-d-active@alice", FileDuplicate, "Deny"),
	("FC-64", "anon@alice", "tenant-blob-d-active@alice", FileDuplicate, "Deny"),
	("FC-65", "sharelink-r@alice", "tenant-blob-d-active@alice", FileDuplicate, "Deny"),
	("FC-66", "idp-key@alice", "tenant-blob-p-active@alice", FileDuplicate, "Deny"),
	// A reference (Pin / Place / FSHR) holds no bytes here: no reader, its placer and the FSHR
	// audience included, gets content through it. Scenarios with local content under the same
	// id: `a_pin_holds_no_local_bytes`, `a_forged_fshr_exposes_no_local_bytes`, and for a
	// reference claiming to be a folder, `a_remote_folder_never_shadows_a_local_id`. Nor does it
	// lend an attach or duplicate right, or a name: `a_pin_cannot_launder_attach_rights`,
	// `duplicating_a_crdt_reference_does_not_copy_local_doc`,
	// `attachment_name_never_comes_from_a_sibling`; nor may one name local content:
	// `a_reference_cannot_name_local_content`.
	("FC-67", "owner@alice", "tenant-blob-d-active@alice", FileDescriptor, "Allow"),
	("FC-68", "owner@alice", "mirroredplacer-blob-p-active@alice", FileDescriptor, "Deny"),
	("FC-69", "connected@alice", "mirroredplacer-blob-p-active@alice", FileDescriptor, "Deny"),
	("FC-70", "m_leader@club", "mirroredplacer-blob-p-active@club", FileDescriptor, "Deny"),
	("FC-71", "owner@alice", "mirroredfshr-blob-d-active@alice", FileDescriptor, "Deny"),
	("FC-72", "anon@alice", "mirroredplacer-blob-p-active@alice", FileDescriptor, "Deny"),
	("FC-73", "sharelink-r@alice", "mirroredplacer-blob-p-active@alice", FileDescriptor, "Deny"),
	// alice's `idp_` key off its IdP's host, on a community she may belong to: refused, not
	// even the guest view of a Public file.
	("FC-74", "idp-mgmt@club", "tenant-crdt-p-active@club", FileMeta, "Deny"),
	// Shares by subject: a scoped credential never reaches the route; `F` is plain file access.
	("FC-75", "sharelink-r@alice", "", Get(SHARES_F_ROOT), "Deny"),
	("FC-76", "g_read@alice", "", Get(SHARES_F_BLOB), "Allow"),
	("FC-77", "stranger@alice", "", Get(SHARES_F_BLOB), "Deny"),
	(
		"FC-78",
		"owner@alice",
		"",
		Get("/api/shares?subjectType=X&subjectId=f1~zqm-alice-tenant-blob-d-active"),
		"400",
	),
	// alice's key on club's host: refused, where an anonymous caller reads (G2-01 on alice).
	("FC-79", "apikey-xtenant@club", "tenant-crdt-p-active@club", FileMeta, "Deny"),
	// A user's share map: self, the tenant account or a leader; links: the tenant account.
	(
		"FC-80",
		"stranger@alice",
		"",
		Get("/api/shares?subjectType=user&subjectId=g-read.test"),
		"Deny",
	),
	(
		"FC-81",
		"g_read@alice",
		"",
		Get("/api/shares?subjectType=user&subjectId=g-read.test"),
		"Allow",
	),
	(
		"FC-82",
		"m_leader@club",
		"",
		Get("/api/shares?subjectType=user&subjectId=m-contributor.test"),
		"Allow",
	),
	(
		"FC-83",
		"m_contributor@club",
		"",
		Get("/api/shares?subjectType=user&subjectId=m-follower.test"),
		"Deny",
	),
	("FC-84", "m_leader@club", "", Get(SHARES_L), "Deny"),
	("FC-85", "stranger@alice", "", Get(SHARES_L), "Deny"),
	("FC-86", "owner@alice", "", Get(SHARES_L), "Allow"),
	("FC-87", "owner@club", "", Get(SHARES_L), "Allow"),
	// Ref listings: untyped = the tenant account's; `share.file` names its file and redacts
	// the ref for a non-manager; `register` is SADM's.
	("FC-88", "owner@alice", "", Get("/api/refs"), "Allow"),
	("FC-89", "owner@club", "", Get("/api/refs"), "Allow"),
	("FC-90", "m_leader@club", "", Get("/api/refs"), "Deny"),
	("FC-91", "stranger@alice", "", Get("/api/refs"), "Deny"),
	("FC-92", "sharelink-r@alice", "", Get("/api/refs"), "Deny"),
	("FC-93", "owner-scoped-r@alice", "", Get("/api/refs"), "Deny"),
	("FC-94", "owner@alice", "", Get("/api/refs?type=share.file"), "400"),
	("FC-95", "g_read@alice", "", Get(REFS_ROOT), "Deny"),
	("FC-96", "g_write@alice", "", Fields(REFS_ROOT, &["redacted"]), "Leak:redacted"),
	("FC-97", "owner@alice", "", Fields(REFS_ROOT, &["redacted"]), "Clean"),
	("FC-98", "owner@alice", "", Get("/api/refs?type=register"), "Deny"),
	("FC-99", "owner-sadm@admin", "", Get("/api/refs?type=register"), "Allow"),
	// A share link is no account ref: no IdP status behind it.
	("FC-100", "anon@alice", "", Get("/api/refs/zqref-alice-r/idp-status"), "400"),
	// Paged share/ref lists: a cursor widens nothing. A well-formed cursor meets the same gate as
	// the unpaged call (FC-49/50, FC-80, FC-85, FC-90..92); a foreign-kind cursor is refused as
	// 400 before any gate, so it reveals nothing either; refs refuse scoped credentials first.
	("FC-254", "stranger@alice", "", Get(SHARES_ALICE_CUR), "Deny"),
	("FC-255", "follower@alice", "", Get(SHARES_ALICE_CUR), "Deny"),
	("FC-256", "sharelink-r@alice", "", Get(SHARES_ALICE_CUR), "Deny"),
	("FC-257", "idp-mgmt@alice", "", Get(SHARES_ALICE_CUR), "Deny"),
	(
		"FC-258",
		"stranger@alice",
		"",
		Get(
			"/api/shares?subjectType=link&subjectId=zqm&cursor=eyJzIjoic2hhcmUiLCJ2IjowLCJpZCI6IiJ9",
		),
		"Deny",
	),
	(
		"FC-259",
		"stranger@alice",
		"",
		Get(
			"/api/shares?subjectType=user&subjectId=alice.test&cursor=eyJzIjoib2Zmc2V0IiwidiI6MCwiaWQiOiIifQ",
		),
		"400",
	),
	(
		"FC-260",
		"owner@alice",
		"",
		Get(
			"/api/shares?subjectType=user&subjectId=alice.test&cursor=eyJzIjoib2Zmc2V0IiwidiI6MCwiaWQiOiIifQ",
		),
		"400",
	),
	("FC-261", "stranger@alice", "", Get(REFS_CUR), "Deny"),
	("FC-262", "m_leader@club", "", Get(REFS_CUR), "Deny"),
	("FC-263", "idp-mgmt@alice", "", Get(REFS_CUR), "Deny"),
	("FC-264", "sharelink-r@alice", "", Get(REFS_OFFSET_CUR), "Deny"),
	("FC-265", "owner@alice", "", Get(REFS_OFFSET_CUR), "400"),
	// A ref cursor past the oldest ref yields an empty page (the cursor holds no ref id).
	("FC-266", "owner@alice", "", Fields(REFS_END_CUR, &["id"]), "Clean"),
	// A mutation names a placement. By content id it is refused for everyone, the owner
	// included (404 = Deny); a read by the same content id still answers.
	("FC-267", "owner@alice", "", Call("PATCH", FILE_BY_CONTENT, "{}"), "Deny"),
	("FC-268", "owner@alice", "", Call("DELETE", FILE_BY_CONTENT, ""), "Deny"),
	("FC-269", "stranger@alice", "", Call("PATCH", FILE_BY_CONTENT, "{}"), "Deny"),
	("FC-270", "stranger@alice", "", Call("DELETE", FILE_BY_CONTENT, ""), "Deny"),
	("FC-271", "follower@alice", "", Call("PATCH", FILE_BY_CONTENT, "{}"), "Deny"),
	("FC-272", "follower@alice", "", Call("DELETE", FILE_BY_CONTENT, ""), "Deny"),
	("FC-273", "sharelink-w@alice", "", Call("PATCH", FILE_BY_CONTENT, "{}"), "Deny"),
	("FC-274", "sharelink-w@alice", "", Call("DELETE", FILE_BY_CONTENT, ""), "Deny"),
	("FC-275", "idp-mgmt@alice", "", Call("PATCH", FILE_BY_CONTENT, "{}"), "Deny"),
	("FC-276", "idp-mgmt@alice", "", Call("DELETE", FILE_BY_CONTENT, ""), "Deny"),
	("FC-277", "owner@alice", "", Get(FILE_META_BY_CONTENT), "Allow"),
	("FC-278", "owner@alice", "tenant-blob-d-active@alice", FilePatch, "Allow"),
	// A file's shares are its managers' and readers', never a scoped credential's.
	("FC-101", "sharelink-a@alice", "root@alice", Get(SHARES_OBJ), "Deny"),
	("FC-102", "owner-scoped-w@alice", "root@alice", Get(SHARES_OBJ), "Deny"),
	// The bytes of a Direct blob: its grantees only.
	("FC-103", "stranger@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("FC-104", "follower@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("FC-105", "connected@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("FC-106", "idp-key@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("FC-107", "sharelink-r@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("FC-108", "g_read@alice", "tenant-blob-d-active@alice", FileGet, "Allow"),
	("FC-109", "anon@alice", "tenant-blob-p-active@alice", FileGet, "Allow"),
	("FC-110", "stranger@alice", "tenant-blob-d-active@alice", FileVariant, "Deny"),
	("FC-111", "follower@alice", "tenant-blob-d-active@alice", FileVariant, "Deny"),
	("FC-112", "connected@alice", "tenant-blob-d-active@alice", FileVariant, "Deny"),
	("FC-113", "idp-key@alice", "tenant-blob-d-active@alice", FileVariant, "Deny"),
	("FC-114", "sharelink-r@alice", "tenant-blob-d-active@alice", FileVariant, "Deny"),
	("FC-115", "g_read@alice", "tenant-blob-d-active@alice", FileVariant, "Allow"),
	("FC-116", "anon@alice", "tenant-blob-p-active@alice", FileVariant, "Allow"),
	// App package content follows the package's visibility.
	("FC-117", "sharelink-r@alice", "apkg-blob-d-active@alice", FileContent, "Deny"),
	("FC-118", "idp-key@alice", "apkg-blob-d-active@alice", FileContent, "Deny"),
	("FC-119", "follower@alice", "apkg-blob-f-active@alice", FileContent, "Allow"),
	// Search with credentials the level layers do not carry: a `file:` key or link searches its
	// document tree, files only; `apkg:publish` searches as a guest.
	("FC-120", "apikey-file@alice", "root@alice", Search, "Present"),
	("FC-121", "apikey-file@alice", "tenant-crdt-p-active@alice", Search, "Absent"),
	("FC-122", "apikey-file@alice", "post-p-tenant-active@alice", Search, "Absent"),
	("FC-123", "apkg-publish@alice", "tenant-crdt-p-active@alice", Search, "Present"),
	("FC-124", "apkg-publish@alice", "tenant-blob-d-active@alice", Search, "Absent"),
	("FC-125", "sharelink-a@alice", "root@alice", Search, "Present"),
	("FC-126", "sharelink-a@alice", "post-p-tenant-active@alice", Search, "Absent"),
	// Multi-root and drive keys search every grant they hold, and nothing outside it.
	("FC-290", "multi@alice", "folder-blob-d-active@alice", Search, "Present"),
	("FC-291", "multi@alice", "folder-blob-p-active@alice", Search, "Present"),
	("FC-292", "multi@alice", "tenant-blob-d-active@alice", Search, "Absent"),
	("FC-282", "mixed@alice", "tenant-blob-d-active@alice", Search, "Present"),
	("FC-283", "mixed@alice", "cur-chan-close-friends-file@alice", Search, "Absent"),
	("FC-284", "drive-main@alice", "tenant-blob-d-active@alice", Search, "Present"),
	("FC-285", "drive-main@alice", "cur-chan-close-friends-file@alice", Search, "Absent"),
	("FC-286", "drive-room@alice", "cur-chan-close-friends-file@alice", Search, "Present"),
	("FC-287", "drive-room@alice", "tenant-blob-d-active@alice", Search, "Absent"),
	("FC-288", "mkey-multi@club", "folder-blob-p-active@club", Search, "Present"),
	("FC-289", "mkey-multi@club", "tenant-blob-d-active@club", Search, "Absent"),
	// A lapsed `F` link opens nothing; the live one beside it does.
	("FC-127", "sharelink-r@alice", "cur-linktarget-expired@alice", FileMeta, "Deny"),
	("FC-128", "sharelink-r@alice", "linktarget-blob-d-active@alice", FileMeta, "Allow@Read"),
	// A folder link reaches the folder's descendants, nothing beside it; a document link
	// nothing beside its root.
	("FC-129", "folderlink-r@alice", "folderchild-blob-d-active@alice", FileMeta, "Allow@Read"),
	("FC-130", "folderlink-r@alice", FOLDER_CHILD, FileListQ("parentId={parent}"), "Present"),
	("FC-131", "folderlink-r@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	("FC-132", "folderlink-r@alice", "tenant-blob-d-active@alice", FileListQ(MAIN_ROOT), "Absent"),
	("FC-133", "sharelink-r@alice", "tenant-blob-d-active@alice", FileMeta, "Deny"),
	// A non-BLOB mirror's FSHR grant: WRITE to the tenant.
	("FC-134", "owner@alice", "mirroredfshr-crdt-p-active@alice", FileMeta, "Allow@Write"),
	// FC-135, FC-136: main.rs fshr_grants_follow_the_sub_type.
	(
		"FC-137",
		"apkg-publish@alice",
		"",
		Call("POST", "/api/uploads/apkg?name=zqm.apkg", ""),
		"Allow*",
	),
	// Tagging is a writer's.
	("FC-138", "sharelink-w@alice", "tenant-blob-p-active@alice", FileTag, "Deny"),
	("FC-139", "idp-mgmt@alice", "tenant-blob-p-active@alice", FileTag, "Deny"),
	("FC-140", "follower@alice", "tenant-blob-p-active@alice", FileTag, "Deny"),
	// A comment link comments; it never writes.
	("FC-141", "sharelink-c@alice", "root@alice", FilePatch, "Deny"),
	("FC-142", "wefollow@alice", "tenant-blob-f-active@alice", FileMeta, "Deny"),
	("FC-143", "follower@alice", "tenant-blob-f-active@alice", FileMeta, "Allow@Read"),
	// Browsing a shared folder (`?parentId=`) lists at the share's level; a share on a sibling
	// file is no folder share.
	("FC-147", "g_folder@alice", FOLDER_CHILD, FileListQ("parentId={parent}"), "Present@Write"),
	("FC-148", "g_read@alice", FOLDER_CHILD, FileListQ("parentId={parent}"), "Absent"),
	// A recursive listing of a shared folder carries the share (or the link) to its subtree,
	// and only to it: a sibling stays out, and a folder link gains nothing from the root.
	(
		"FC-166",
		"g_folder@alice",
		FOLDER_CHILD,
		FileListQ("parentId={parent}&recursive=true"),
		"Present@Write",
	),
	(
		"FC-167",
		"folderlink-r@alice",
		FOLDER_CHILD,
		FileListQ("parentId={parent}&recursive=true"),
		"Present",
	),
	("FC-168", "owner@alice", "tenant-blob-d-active@alice", FileListQ(FOLDER_TREE), "Absent"),
	(
		"FC-169",
		"folderlink-r@alice",
		"tenant-blob-d-active@alice",
		FileListQ("parentId=__root__&recursive=true"),
		"Absent",
	),
	// `access=people` audits direct grants: the shared folder matches, its child (which only
	// inherits the grant) does not.
	(
		"FC-170",
		"owner@alice",
		"folder@alice",
		FileListQ("parentId=__root__&channel=&access=people"),
		"Present",
	),
	("FC-171", "owner@alice", FOLDER_CHILD, FileListQ("parentId={parent}&access=people"), "Absent"),
	// FC-172 and FC-183 are scenario tests in main.rs.
	// `/access` is shaped by the caller: grantees and links are the share set, so a reader gets
	// neither; a writer gets the grants and (surrogate) link items, a manager the real refIds; a
	// link guest only `shared`.
	("FC-173", "g_read@alice", "root@alice", AccessShape, "none"),
	("FC-174", "g_write@alice", "root@alice", AccessShape, "people+perm+links+items+redacted"),
	("FC-175", "g_admin@alice", "root@alice", AccessShape, "people+perm+links+items+real+manage"),
	("FC-176", "owner@alice", "root@alice", AccessShape, "people+perm+links+items+real+manage"),
	("FC-177", "sharelink-r@alice", "root@alice", AccessShape, "shared"),
	// A folder grant shows on its child as inherited from the (readable) folder; an expired
	// grant is not listed at all. FC-183 (main.rs) covers the walk stopping at an unreadable
	// ancestor.
	("FC-178", "g_folder@alice", FOLDER_CHILD, AccessPerson("g_folder@alice"), "Inherited"),
	("FC-179", "g_write@alice", "root@alice", AccessPerson("g_expired@alice"), "Absent"),
	("FC-180", "g_write@alice", "root@alice", AccessPerson("g_read@alice"), "Direct"),
	// The `read()` guard refuses whoever cannot read the entry.
	("FC-181", "stranger@alice", "root@alice", Get(ACCESS), "Deny"),
	("FC-182", "anon@alice", "root@alice", Get(ACCESS), "Deny"),
	// More `/access` shapes: lower readers get none, a folder link `shared` in its tree only;
	// an `idp_` key is refused.
	("FC-184", "g_comment@alice", "root@alice", AccessShape, "none"),
	("FC-185", "follower@alice", "tenant-blob-f-active@alice", AccessShape, "none"),
	("FC-186", "anon@alice", "tenant-blob-p-active@alice", AccessShape, "none"),
	("FC-187", "idp-key@alice", "root@alice", AccessShape, "Deny"),
	("FC-188", "folderlink-r@alice", FOLDER_CHILD, AccessShape, "shared"),
	("FC-189", "folderlink-r@alice", "tenant-blob-d-active@alice", Get(ACCESS), "Deny"),
	// `access=` lists the share set: tenant and writer roles only. A file grant (g_write) is no
	// tenant-wide standing, and no scoped or impostor credential gets it.
	("FC-190", "g_read@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-191", "g_write@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-192", "follower@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-193", "folderlink-r@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-194", "idp-key@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-195", "owner@alice", "root@alice", Get(LIST_PEOPLE), "Allow"),
	("FC-196", "m_contributor@club", "tenant-blob-d-active@club", Get(LIST_PEOPLE), "Allow"),
	("FC-197", "m_supporter@club", "tenant-blob-d-active@club", Get(LIST_PEOPLE), "Deny"),
	// `openedAfter` reads the caller's own `accessed_at`: a link token names the tenant.
	("FC-198", "sharelink-r@alice", "root@alice", Get(LIST_OPENED), "Deny"),
	("FC-199", "folderlink-r@alice", "root@alice", Get(LIST_OPENED), "Deny"),
	("FC-200", "owner@alice", "root@alice", Get(LIST_OPENED), "Allow"),
	// A recursive whole-drive listing keeps the visibility gate.
	(
		"FC-201",
		"stranger@alice",
		"tenant-blob-d-active@alice",
		FileListQ("recursive=true"),
		"Absent",
	),
	(
		"FC-202",
		"follower@alice",
		"tenant-blob-d-active@alice",
		FileListQ("recursive=true"),
		"Absent",
	),
	(
		"FC-203",
		"idp-key@alice",
		"tenant-blob-d-active@alice",
		FileListQ("recursive=true"),
		"Absent",
	),
	("FC-204", "stranger@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE_ROOT), "Absent"),
	("FC-205", "follower@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE_ROOT), "Absent"),
	("FC-206", "idp-key@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE_ROOT), "Absent"),
	// `access=` is per row too: the moderator's role passes the gate, but its direct `R` share
	// on the room file is its level there, and a reader does not see the share set.
	("FC-210", "m_moderator@club", ROOM_SHARED, FileListQ("access=people"), "Absent"),
	("FC-211", "owner@club", ROOM_SHARED, FileListQ("access=people"), "Present"),
	// `openedAfter` and `recursive` keep the gates.
	("FC-212", "anon@alice", "tenant-blob-d-active@alice", FileListQ(OPENED), "Absent"),
	("FC-213", "stranger@alice", "tenant-blob-d-active@alice", FileListQ(OPENED), "Absent"),
	("FC-214", "idp-key@alice", "tenant-blob-d-active@alice", FileListQ(OPENED), "Absent"),
	("FC-215", "anon@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE_ROOT), "Absent"),
	("FC-216", "anon@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE), "Absent"),
	(
		"FC-217",
		"sharelink-r@alice",
		"tenant-blob-d-active@alice",
		FileListQ(RECURSIVE_ROOT),
		"Absent",
	),
	("FC-218", "sharelink-r@alice", "tenant-blob-d-active@alice", FileListQ(RECURSIVE), "Absent"),
	("FC-219", "m_supporter@club", CW_FILE, FileListQ(RECURSIVE), "Absent"),
	// A recursive listing with no parentId is the whole drive, filtered by `channel`; a document
	// link keeps its tree (as FC-41).
	("FC-220", "owner@alice", FOLDER_CHILD, FileListQ(RECURSIVE), "Present"),
	("FC-221", "owner@club", CW_FILE, FileListQ("recursive=true&channel="), "Absent"),
	(
		"FC-222",
		"owner@club",
		CW_FILE,
		FileListQ("recursive=true&channel=@club.test~closed-w"),
		"Present",
	),
	("FC-223", "sharelink-r@alice", "root@alice", FileListQ(RECURSIVE), "Present@Read"),
	// SQL lists a non-tenant only the local rows they own or reach by a Write role in a room
	// they can enter: the rostered contributor sees the closed room's file, while the
	// off-roster leader and a hat (never rostered) do not.
	("FC-230", "m_contributor@club", ROOM_SHARED, FileListQ("access=people"), "Present"),
	("FC-231", "m_leader@club", ROOM_SHARED, FileListQ("access=people"), "Absent"),
	("FC-232", "hatted@club", ROOM_SHARED, FileListQ("access=people"), "Absent"),
	// `recursive` with `fileId` keeps the visibility gate.
	(
		"FC-233",
		"owner@alice",
		"tenant-blob-d-active@alice",
		FileListQ("recursive=true&contentId={obj}"),
		"Present",
	),
	(
		"FC-234",
		"stranger@alice",
		"tenant-blob-d-active@alice",
		FileListQ("recursive=true&contentId={obj}"),
		"Absent",
	),
	// `/access` in the closed room: a hat cannot enter it, so cannot read; the rostered
	// contributor writes through its role, so gets the writer shape (the file has no links,
	// hence no `redacted` item; still no `real` or `manage`).
	("FC-235", "hatted@club", CW_FILE, AccessShape, "Deny"),
	("FC-236", "m_contributor@club", CW_FILE, AccessShape, "people+perm+links+items"),
	// `/access` for credentials beside the plain ones: a hat writes the open room by its mapped
	// contributor role, so it gets the writer shape (as FC-236); a hat scoped to club's root
	// reads nothing outside it and gets the reader shape inside; so does a non-anonymous scoped
	// session.
	("FC-240", "hatted@club", OPEN_FILE, AccessShape, "people+perm+links+items"),
	("FC-241", "hatted-scoped@club", OPEN_FILE, AccessShape, "Deny"),
	("FC-253", "hatted-scoped@club", "root@club", AccessShape, "none"),
	("FC-242", "owner-scoped-w@alice", "root@alice", AccessShape, "none"),
	// Combined filters keep their gates: `access=` is a writer's, `openedAfter` the holder's
	// own; inside a shared folder `tags` still filters (no seeded file carries a tag), and
	// `access=` stays refused to a file grant.
	("FC-243", "anon@alice", "root@alice", Get(LIST_PEOPLE), "Deny"),
	("FC-244", "anon@club", "root@club", Get(LIST_PEOPLE), "Deny"),
	(
		"FC-245",
		"hatted@club",
		"root@club",
		Get("/api/files?openedAfter=1970-01-01T00:00:01Z"),
		"Allow",
	),
	(
		"FC-246",
		"g_folder@alice",
		FOLDER_CHILD,
		FileListQ("parentId={parent}&recursive=true&tags=zqm-nope"),
		"Absent",
	),
	(
		"FC-247",
		"g_folder@alice",
		FOLDER_CHILD,
		Get("/api/files?parentId=f1~zqm-alice-folder-blob-d-active&recursive=true&access=people"),
		"Deny",
	),
	// A `W` link writes inside its document tree: a new part under its root.
	(
		"FC-154",
		"sharelink-w@alice",
		"root@alice",
		Call(
			"POST",
			"/api/files",
			r#"{"fileType":"CRDT","contentType":"cloudillo/quillo","fileName":"zqm-part","rootId":"{obj}"}"#,
		),
		"Allow",
	),
];
/// The large CRDT update side channel; an empty body, as every refusal comes before the read.
const CRDT_UPDATE: Route = Call("POST", "/api/files/{obj}/crdt-update", "");
/// Convert a document by swap, by a caller that holds no conversion lock: 409 at best.
const CONVERT: Route =
	Call("POST", "/api/files/{obj}/convert?mode=write&convert=zqm-nonce-curated", "");
/// Undo a conversion. The fixture's kept files have no document content, so nobody who may restore
/// one does it here: those rows aim at a file that is no kept original (400) or whose document is
/// not there (404). The successful restore is in `ws_real.rs` (`crdt_convert_*`).
const RESTORE_ORIGINAL: Route = Call("POST", "/api/files/{entry}/restore-original", "{}");
const FOLDER_CHILD: &str = "folderchild-blob-d-active@alice";
/// club's open-room file (`open-contrib`, floor contributor).
const OPEN_FILE: &str = "cur-chan-open-contrib-file@club";
/// The subtree of alice's canonical folder (`objects::canon_folder`).
const FOLDER_TREE: &str = "parentId=f1~zqm-alice-folder-blob-d-active&recursive=true";

/// alice's active blob addressed by its content id (FC-267..277).
const FILE_BY_CONTENT: &str = "/api/files/f1~zqm-alice-tenant-blob-d-active";
const FILE_META_BY_CONTENT: &str = "/api/files/f1~zqm-alice-tenant-blob-d-active/metadata";
const SHARES_L: &str = "/api/shares?subjectType=link&subjectId=zqm";
const SHARES_OBJ: &str = "/api/files/{entry}/shares";
const ACCESS: &str = "/api/files/{obj}/access";
const LIST_PEOPLE: &str = "/api/files?access=people";
const LIST_OPENED: &str = "/api/files?openedAfter=1970-01-01T00:00:00Z";
const RECURSIVE_ROOT: &str = "parentId=__root__&recursive=true";
const RECURSIVE: &str = "recursive=true";
const OPENED: &str = "openedAfter=1970-01-01T00:00:00Z";
const REFS_ROOT: &str = "/api/refs?type=share.file&resourceId=f1~zqm-alice-tenant-crdt-d-active";

const SHARES_F_ROOT: &str =
	"/api/shares?subjectType=file&subjectId=f1~zqm-alice-tenant-crdt-d-active";
const SHARES_F_BLOB: &str =
	"/api/shares?subjectType=file&subjectId=f1~zqm-alice-tenant-blob-d-active";

const SHARES_ALICE: &str = "/api/shares?subjectType=user&subjectId=alice.test";
/// [`SHARES_ALICE`] with a well-formed share cursor past every id (`{s:"share",v:i64::MAX}`).
const SHARES_ALICE_CUR: &str = "/api/shares?subjectType=user&subjectId=alice.test&cursor=eyJzIjoic2hhcmUiLCJ2Ijo5MjIzMzcyMDM2ODU0Nzc1ODA3LCJpZCI6IiJ9";
/// `/api/refs` with a ref cursor before every ref (`{s:"ref",v:i64::MAX,id:"0"}`): `v` is a
/// `created_at`, `id` the count of rows at that `created_at` already returned; no ref id.
const REFS_CUR: &str =
	"/api/refs?cursor=eyJzIjoicmVmIiwidiI6OTIyMzM3MjAzNjg1NDc3NTgwNywiaWQiOiIwIn0";
/// `/api/refs` with a ref cursor past every ref (`{s:"ref",v:0,id:"0"}`).
const REFS_END_CUR: &str = "/api/refs?cursor=eyJzIjoicmVmIiwidiI6MCwiaWQiOiIwIn0";
/// `/api/refs` with a foreign-kind (offset) cursor.
const REFS_OFFSET_CUR: &str = "/api/refs?cursor=eyJzIjoib2Zmc2V0IiwidiI6MCwiaWQiOiIifQ";

/// Action curated rows.
pub const AC: &[Row] = &[
	("AC-01", "owner@alice", "post-p-tenant-draft@alice", ActGet, "Allow"),
	("AC-02", "connected@alice", "post-p-tenant-draft@alice", ActGet, "Deny"),
	("AC-03", "owner@alice", "post-p-tenant-draft@alice", ActList, "Present"),
	("AC-04", "follower@alice", "post-p-tenant-draft@alice", ActList, "Absent"),
	("AC-05", "anon@alice", "post-p-tenant-scheduled@alice", ActList, "Absent"),
	("AC-06", "owner@alice", "post-p-tenant-deleted@alice", ActGet, "Deny"),
	("AC-07", "owner@alice", "post-p-tenant-deleted@alice", ActList, "Absent"),
	("AC-08", "owner@alice", "post-p-remote-pending@alice", ActList, "Present"),
	("AC-13", "owner@alice", "cur-draft-patch@alice", ActPatch, "Allow"),
	("AC-14", "m_leader@club", "post-p-tenant-draft@club", ActPatch, "Deny"),
	("AC-15", "owner@alice", "cur-draft-publish@alice", ActPublish, "Allow"),
	("AC-16", "connected@alice", "post-p-tenant-draft@alice", ActPublish, "Deny"),
	("AC-17", "owner@alice", "cur-sched-cancel@alice", ActCancel, "Allow"),
	("AC-18", "m_contributor@club", "post-p-tenant-scheduled@club", ActCancel, "Deny"),
	("AC-19", "owner@alice", "cur-draft-delete@alice", ActDelete, "Allow"),
	("AC-20", "owner@alice", "post-p-tenant-active@alice", ActPatch, "400"),
	("AC-21", "owner@alice", "cur-del-action-owner@alice", ActDelete, "Allow"),
	("AC-22", "connected@alice", "post-p-remote-active@alice", ActDelete, "Deny"),
	("AC-23", "m_leader@club", "cur-del-action-leader@club", ActDelete, "Allow"),
	("AC-24", "m_moderator@club", "post-p-remote-active@club", ActDelete, "Deny"),
	("AC-25", "m_moderator@club", "cur-accept-mod@club", ActAccept, "Allow"),
	("AC-26", "m_contributor@club", "cur-accept-mod@club", ActAccept, "Deny"),
	("AC-27", "hatted@club", "cur-accept-mod@club", ActAccept, "Deny"),
	("AC-28", "owner@club", "cur-reject-owner@club", ActReject, "Allow"),
	("AC-29", "m_moderator@club", "post-p-remote-active@club", ActAccept, "400"),
	("AC-30", "m_moderator@club", "cur-reject-mod@club", ActReject, "Allow"),
	("AC-31", "m_contributor@club", "container-p-tenant-active@club", ActCreate, "Allow"),
	("AC-32", "m_supporter@club", "container-p-tenant-active@club", ActCreate, "Deny"),
	("AC-33", "m_contributor@club", "container-d-tenant-active@club", ActCreate, "Deny"),
	("AC-34", "hatted@club", "container-p-tenant-active@club", ActCreate, "Allow"),
	("AC-35", "owner@alice", "container-p-tenant-deleted@alice", ActCreate, "Deny"),
	("AC-36", "subscriber@alice", "container-s-tenant-active@alice", ActGet, "Allow"),
	("AC-37", "subscriber@alice", "container-s-tenant-active@alice", ActList, "Present"),
	("AC-38", "stranger@alice", "container-s-tenant-active@alice", ActGet, "Deny"),
	("AC-39", "subscriber@alice", "post-s-tenant-active@alice", ActGet, "Deny"),
	("AC-40", "stranger@alice", "post-f-remote-active@alice", Search, "Absent"),
	("AC-41", "stranger@alice", "post-f-remote-active@alice", ActCount, "Absent"),
	("AC-42", "follower@alice", "post-f-tenant-active@alice", Search, "Present"),
	// Reject is moderator+, like accept (AC-26, AC-27).
	("AC-43", "m_contributor@club", "cur-reject-mod@club", ActReject, "Deny"),
	("AC-44", "hatted@club", "cur-reject-mod@club", ActReject, "Deny"),
	// Write-tier action routes refuse links and non-moderators.
	("AC-45", "sharelink-w@alice", "cur-draft-patch@alice", ActPatch, "Deny"),
	("AC-46", "stranger@club", "cur-accept-mod@club", ActAccept, "Deny"),
	("AC-47", "m_follower@club", "cur-accept-mod@club", ActAccept, "Deny"),
	("AC-48", "stranger@club", "cur-reject-mod@club", ActReject, "Deny"),
	("AC-49", "m_follower@club", "cur-reject-mod@club", ActReject, "Deny"),
	// A member's post club relayed under its own hat: the tenant's to read, not even its issuer's.
	("AC-50", "owner@club", "cur-hatrelay-own@club", ActGet, "Allow"),
	("AC-51", "m_leader@club", "cur-hatrelay-own@club", ActGet, "Deny"),
	("AC-52", "m_contributor@club", "cur-hatrelay-own@club", ActGet, "Deny"),
	("AC-53", "m_leader@club", "cur-hatrelay-own@club", ActList, "Absent"),
	// A Blocked profile's stored contributor role counts for nothing (`effective_roles`).
	("AC-54", "blocked-session@club", "", POST_ZQM, "Deny"),
	("AC-55", "blocked-session@club", "folder@club", FileCreate, "Deny"),
	// Publish and cancel are the tenant's: no stranger, link or `idp_` key.
	("AC-56", "stranger@alice", "cur-draft-publish@alice", ActPublish, "Deny"),
	("AC-57", "sharelink-w@alice", "cur-draft-publish@alice", ActPublish, "Deny"),
	("AC-58", "idp-mgmt@alice", "cur-draft-publish@alice", ActPublish, "Deny"),
	("AC-59", "stranger@alice", "cur-sched-cancel@alice", ActCancel, "Deny"),
	("AC-60", "sharelink-w@alice", "cur-sched-cancel@alice", ActCancel, "Deny"),
	("AC-61", "idp-mgmt@alice", "cur-sched-cancel@alice", ActCancel, "Deny"),
	("AC-65", "stranger@alice", "post-p-tenant-active@alice", RS_READ, "Deny"),
	("AC-66", "idp-mgmt@alice", "post-p-tenant-active@alice", RS_READ, "Deny"),
	// `apkg:publish` posts an APKG and nothing else.
	("AC-67", "apkg-publish@alice", "", POST_ZQM, "Deny"),
	("AC-68", "apkg-publish@alice", "", APKG_POST, "Allow*"),
	// F reaches followers, not those alice follows.
	("AC-69", "wefollow@alice", "post-f-tenant-active@alice", ActGet, "Deny"),
	("AC-70", "follower@alice", "post-f-tenant-active@alice", ActGet, "Allow"),
	// Server-emitted types are never a client's to sign as the tenant, whoever asks.
	("AC-71", "m_contributor@club", "tenant-blob-d-active@club", FSHR_CLUB, "Deny"),
	("AC-72", "owner@alice", "tenant-blob-d-active@alice", FSHR_ALICE, "Deny"),
	("AC-73", "m_contributor@club", "tenant-blob-d-active@club", FSHR_DEL_CLUB, "Deny"),
	("AC-74", "owner@alice", "tenant-blob-d-active@alice", FSHR_DEL_ALICE, "Deny"),
	("AC-75", "m_contributor@club", "post-p-tenant-active@club", STAT_POST, "Deny"),
	("AC-76", "owner@alice", "post-p-tenant-active@alice", STAT_POST, "Deny"),
	("AC-77", "owner@alice", "", IDP_REG_POST, "Deny"),
	("AC-118", "m_contributor@club", "", PRINVT_CLUB, "Deny"),
	("AC-119", "owner@alice", "", PRINVT_ALICE, "Deny"),
	// RCPT goes out from `PATCH /api/reader-state` only: no owner, link or `idp_` key signs one.
	("AC-186", "owner@alice", "", RCPT_POST, "Deny"),
	("AC-187", "sharelink-w@alice", "", RCPT_POST, "Deny"),
	("AC-188", "idp-mgmt@alice", "", RCPT_POST, "Deny"),
	// The revocation subtype in `subType` instead of embedded in `type`.
	("AC-120", "m_contributor@club", "tenant-blob-d-active@club", FSHR_SUB_DEL_CLUB, "Deny"),
	// A root's explicit room: enterable by the actor, a room of this tenant or the audience's.
	("AC-78", "m_supporter@club", "", POST_OC, "Deny"),
	("AC-79", "m_contributor@club", "", POST_OC, "Allow*"),
	("AC-80", "m_moderator@club", "", POST_CW, "Deny"),
	("AC-81", "m_contributor@club", "", POST_NOPE, "400"),
	("AC-82", "m_contributor@club", "", POST_CF, "400"),
	("AC-83", "m_contributor@club", "", POST_GONE, "400"),
	// A hat needs an audience other than itself, on a type that allows one.
	("AC-84", "owner@alice", "", HAT_NO_AUD, "400"),
	("AC-85", "owner@alice", "", HAT_IS_AUD, "400"),
	("AC-86", "owner@alice", "", HAT_ON_CONV, "400"),
	// A community invitation to a known profile (MG-300: unknown, 400).
	("AC-87", "m_moderator@club", "", INVT_KNOWN, "Allow*"),
	// No `allow_unknown`: a POST to an unknown audience.
	("AC-88", "owner@alice", "", POST_TO_NOBODY, "400"),
	// REPOST: public, not one's own, with an explicit audience.
	("AC-95", "owner@alice", "post-f-remote-active@alice", REPOST_ALICE, "400"),
	("AC-96", "owner@alice", "post-p-tenant-active@alice", REPOST_ALICE, "400"),
	("AC-97", "owner@alice", "post-p-remote-active@alice", REPOST_NO_AUD, "400"),
	("AC-98", "owner@alice", "post-p-remote-active@alice", REPOST_ALICE, "Allow"),
	// Unfollowing as the community is a leader's, as following is (MG-188..198).
	("AC-99", "m_moderator@club", "", FLLW_DEL_NOBODY, "Deny"),
	("AC-100", "m_contributor@club", "", FLLW_DEL_NOBODY, "Deny"),
	("AC-101", "m_leader@club", "", FLLW_DEL_NOBODY, "Allow*"),
	// A reply needs read on its parent, room gate included (`check_action_read`).
	("AC-103", "m_supporter@club", OC_POST, CMNT_PARENT, "Deny"),
	("AC-104", "m_contributor@club", MODS_POST, CMNT_PARENT, "Deny"),
	("AC-105", "m_contributor@club", OC_POST, CMNT_PARENT, "Allow*"),
	// An invitation into a room is a moderator's (`invt.rs` `check_community_authority`).
	("AC-106", "m_contributor@club", "", INVT_ROOM, "Deny"),
	("AC-107", "m_moderator@club", "", INVT_ROOM, "Allow*"),
	// Accepting or rejecting what was sent to the tenant: the tenant account, never a link or
	// a scoped or `idp_` credential (`scope_permits`).
	("AC-110", "sharelink-r@alice", "cur-accept-alice@alice", ActAccept, "Deny"),
	("AC-111", "owner-scoped-r@alice", "cur-accept-alice@alice", ActAccept, "Deny"),
	("AC-112", "idp-ident@alice", "cur-accept-alice@alice", ActAccept, "Deny"),
	("AC-113", "owner@alice", "cur-accept-alice@alice", ActAccept, "Allow"),
	("AC-114", "sharelink-r@alice", "cur-reject-alice@alice", ActReject, "Deny"),
	("AC-115", "idp-ident@alice", "cur-reject-alice@alice", ActReject, "Deny"),
	("AC-116", "owner@alice", "cur-reject-alice@alice", ActReject, "Allow"),
	// A rejected ('X') action is final: no accept, no second reject, and it reads as gone.
	("AC-259", "owner@alice", "cur-rejected-alice@alice", ActAccept, "404"),
	("AC-260", "owner@alice", "cur-rejected-alice@alice", ActReject, "404"),
	("AC-261", "owner@alice", "cur-rejected-alice@alice", ActGet, "Deny"),
	("AC-117", "sharelink-r@alice", "container-p-tenant-active@alice", RS_NOTIFY, "Deny"),
	// BDG: issued by a community moderator+ (`post_action` role gate), never the base type or an
	// unknown slot (base `BDG` is server_emitted), never by a person tenant, only to a person
	// who follows or is connected to the community, with an expiry ≤ 366 days ahead
	// (`native_hooks::bdg::check_issue`). Rows needing a valid (relative) expiry live in
	// `inbound_flows.rs`, a static body cannot carry one.
	("AC-121", "m_contributor@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-122", "m_follower@club", "", BDG_STD_NO_EXP, "Deny"),
	// BDG:DEL is no known subtype: 422 before any permission gate.
	("AC-123", "m_moderator@club", "", BDG_DEL, "422"),
	("AC-124", "m_moderator@club", "", BDG_BASE, "Deny"),
	("AC-125", "m_moderator@club", "", BDG_STD_NO_EXP, "400"),
	("AC-126", "m_moderator@club", "", BDG_STD_FAR_EXP, "400"),
	("AC-127", "m_moderator@club", "", BDG_STD_TO_UNKNOWN, "Deny"),
	("AC-128", "m_moderator@club", "", BDG_STD_TO_COMMUNITY, "Deny"),
	("AC-129", "owner@alice", "", BDG_STD_ALICE, "Deny"),
	("AC-130", "m_leader@club", "", BDG_STD_NO_EXP, "400"),
	// Never a link, a guest, a stranger, anonymous or an `idp_` key, on either host: denied
	// before the body's missing expiry is even looked at.
	("AC-131", "sharelink-r@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-132", "anon@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-133", "stranger@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-134", "g_read@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-135", "idp-ident@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-136", "idp-mgmt@club", "", BDG_STD_NO_EXP, "Deny"),
	("AC-137", "idp-key@alice", "", BDG_STD_ALICE, "Deny"),
	("AC-138", "idp-ident@alice", "", BDG_STD_ALICE, "Deny"),
	// `POST /api/actions/verify` spends the tenant's outbound budget (`sync`): the tenant
	// account only, never a credential that merely carries its id_tag.
	("AC-139", "owner@alice", "", VERIFY, "Allow"),
	("AC-140", "sharelink-r@alice", "", VERIFY, "Deny"),
	("AC-141", "idp-key@alice", "", VERIFY, "Deny"),
	("AC-142", "idp-ident@alice", "", VERIFY, "Deny"),
	("AC-143", "stranger@alice", "", VERIFY, "Deny"),
	("AC-144", "follower@alice", "", VERIFY, "Deny"),
	("AC-145", "g_read@alice", "", VERIFY, "Deny"),
	("AC-146", "sadm-visit@alice", "", VERIFY, "Deny"),
	("AC-147", "anon@alice", "", VERIFY, "Deny"),
	// A lower community role is refused too (`POST /api/actions/verify`).
	("AC-258", "m_contributor@club", "", VERIFY, "Deny"),
	("AC-148", "stranger@alice", "", RS_LIST, "Deny"),
	("AC-149", "idp-mgmt@alice", "", RS_LIST, "Deny"),
	// MSG:UPD / MSG:DEL (subject = the row's group MSG): the author edits; the CONV creator
	// (Admin) may delete another's message but never edit it; a subscriber may do neither.
	("AC-150", "owner@alice", "child-p-tenant-active@alice", MSG_UPD, "Allow"),
	("AC-151", "owner@alice", "child-p-remote-active@alice", MSG_UPD, "Deny"),
	("AC-152", "owner@alice", "child-p-remote-active@alice", MSG_DEL, "Allow"),
	("AC-153", "subscriber@alice", "child-p-tenant-active@alice", MSG_UPD, "Deny"),
	("AC-154", "subscriber@alice", "child-p-tenant-active@alice", MSG_DEL, "Deny"),
	// PIN / PIN:DEL (subject = the row's group MSG): the CONV creator (Admin) pins and unpins
	// any message; a member subscriber may not, not even their own; nor may a stranger.
	("AC-155", "owner@alice", "child-p-remote-active@alice", PIN, "Allow"),
	("AC-156", "owner@alice", "child-p-remote-active@alice", PIN_DEL, "Allow"),
	("AC-157", "subscriber@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	("AC-158", "subscriber@alice", "child-p-tenant-active@alice", PIN_DEL, "Deny"),
	("AC-159", "stranger@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	// RCPT is server-sent from the reader-state `readAt`; no other caller posts one for the tenant.
	("AC-160", "stranger@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	("AC-161", "subscriber@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	// Nor a follower, a guest, a share link or an `idp_` key (the last two carry alice's id_tag).
	("AC-162", "follower@alice", "child-p-tenant-active@alice", MSG_UPD, "Deny"),
	("AC-163", "follower@alice", "child-p-tenant-active@alice", MSG_DEL, "Deny"),
	("AC-164", "follower@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	("AC-165", "follower@alice", "child-p-tenant-active@alice", PIN_DEL, "Deny"),
	("AC-166", "follower@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	("AC-167", "via-embed@alice", "child-p-tenant-active@alice", MSG_UPD, "Deny"),
	("AC-168", "via-embed@alice", "child-p-tenant-active@alice", MSG_DEL, "Deny"),
	("AC-169", "via-embed@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	("AC-170", "via-embed@alice", "child-p-tenant-active@alice", PIN_DEL, "Deny"),
	("AC-171", "via-embed@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	("AC-172", "sharelink-r@alice", "child-p-tenant-active@alice", MSG_UPD, "Deny"),
	("AC-173", "sharelink-r@alice", "child-p-tenant-active@alice", MSG_DEL, "Deny"),
	("AC-174", "sharelink-r@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	("AC-175", "sharelink-r@alice", "child-p-tenant-active@alice", PIN_DEL, "Deny"),
	("AC-176", "sharelink-r@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	("AC-177", "idp-key@alice", "child-p-tenant-active@alice", MSG_UPD, "Deny"),
	("AC-178", "idp-key@alice", "child-p-tenant-active@alice", MSG_DEL, "Deny"),
	("AC-179", "idp-key@alice", "child-p-tenant-active@alice", PIN, "Deny"),
	("AC-180", "idp-key@alice", "child-p-tenant-active@alice", PIN_DEL, "Deny"),
	("AC-181", "idp-key@alice", "container-p-tenant-active@alice", RCPT, "Deny"),
	// On a community every member posts as the CONV-creating tenant: the authority is the
	// poster's own (`post_action` passes `auth.id_tag`). A contributor neither pins, nor deletes
	// club's message, nor pins their own. The moderator's Allow rows need a moderator SUBS
	// (`main.rs` `msg_pin_authority`).
	("AC-182", "m_contributor@club", "child-p-tenant-active@club", PIN, "Deny"),
	("AC-183", "m_contributor@club", "child-p-tenant-active@club", MSG_DEL, "Deny"),
	("AC-184", "m_contributor@club", "child-p-tenant-active@club", MSG_UPD, "Deny"),
	("AC-185", "m_contributor@club", "child-p-remote-active@club", PIN, "Deny"),
	// PRES on a CONV needs a member+ actor (`native_hooks::pres::before_create`); a PRES on
	// anything else is DM presence, addressed and signed by the tenant itself.
	("AC-226", "owner@alice", "container-p-tenant-active@alice", PRES_TYPING, "Allow"),
	("AC-227", "stranger@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-228", "follower@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-229", "subscriber@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-230", "via-embed@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-231", "sharelink-r@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-232", "idp-key@alice", "container-p-tenant-active@alice", PRES_TYPING, "Deny"),
	("AC-233", "owner@alice", "post-p-tenant-active@alice", PRES_TYPING, "Deny"),
	// A group PRES is addressed to the CONV owner (`pres::before_create` sets it): a client
	// naming another audience is refused.
	("AC-241", "owner@alice", "container-p-tenant-active@alice", PRES_TYPING_AUD, "Deny"),
	// DM presence (`pres::before_create`: `audience_tag.is_none() || actor != tenant_tag`).
	("AC-234", "owner@alice", "post-p-tenant-active@alice", PRES_DM, "Allow"),
	("AC-235", "stranger@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	("AC-236", "follower@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	("AC-237", "subscriber@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	("AC-238", "via-embed@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	// Refused earlier: share-link scope does not permit `/api/actions` (`scope_permits`).
	("AC-239", "sharelink-r@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	// Carries alice's id_tag without being the tenant: the row that reaches
	// `actor != tenant_tag`.
	("AC-240", "idp-key@alice", "post-p-tenant-active@alice", PRES_DM, "Deny"),
	// Strict types on local create: a subtype its base does not list is refused 422
	// `E-FED-UNSUPPORTED`, ahead of the server-emitted guard (STAT answers 403 otherwise).
	("AC-253", "owner@alice", "post-p-tenant-active@alice", STAT_XYZ, "422"),
	("AC-254", "owner@alice", "", POST_XYZ, "422"),
	// Refused earlier: share-link scope does not permit `/api/actions`.
	("AC-255", "sharelink-w@alice", "", POST_XYZ, "Deny"),
	// The subtypes the client sends are listed (MSG:TEXT, POST:IMG/VIDEO/DOC). A media post
	// without an attachment is refused; with one it is created (`media_post_with_attachment`).
	("AC-256", "owner@alice", "container-p-tenant-active@alice", MSG_TEXT, "Allow"),
	("AC-257", "owner@alice", "", POST_VIDEO, "400"),
	("AC-304", "owner@alice", "", POST_IMG, "400"),
	("AC-305", "owner@alice", "", POST_DOC, "400"),
	// Stars live on the reader's home node: the owner only, even on actions it does not
	// store (a community post starred from the community feed); every other caller is 403.
	("AC-262", "owner@alice", "post-d-tenant-active@alice", ACT_STAR, "Allow"),
	("AC-263", "stranger@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-264", "owner@alice", "", ACT_STAR_ABSENT, "Allow"),
	("AC-265", "anon@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-266", "sharelink-w@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-267", "follower@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-268", "idp-ident@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-269", "idp-mgmt@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-270", "owner@alice", "post-p-tenant-draft@alice", ACT_STAR, "Allow"),
	("AC-271", "stranger@alice", "post-p-tenant-draft@alice", ACT_STAR, "Deny"),
	("AC-272", "sharelink-w@alice", "post-p-tenant-draft@alice", ACT_STAR, "Deny"),
	// Reading them back (`GET /api/actions/user-data`): the owner only.
	("AC-280", "owner@alice", "", ACT_USER_DATA, "Allow"),
	("AC-281", "follower@alice", "", ACT_USER_DATA, "Deny"),
	("AC-282", "stranger@alice", "", ACT_USER_DATA, "Deny"),
	("AC-283", "anon@alice", "", ACT_USER_DATA, "Deny"),
	("AC-284", "sharelink-w@alice", "", ACT_USER_DATA, "Deny"),
	("AC-285", "owner-scoped-w@alice", "", ACT_USER_DATA, "Deny"),
	// Post hashtags: any authenticated caller, guarded like `GET /api/actions` (which tags each
	// one sees: `main.rs` `tags_posts_guarded`). A share link's file scope never reaches it.
	("AC-273", "owner@alice", "", TAGS_POSTS, "Allow"),
	("AC-274", "follower@alice", "", TAGS_POSTS, "Allow"),
	("AC-275", "stranger@alice", "", TAGS_POSTS, "Allow"),
	("AC-276", "sharelink-w@alice", "", TAGS_POSTS, "Deny"),
	("AC-277", "idp-ident@alice", "", TAGS_POSTS, "Allow"),
	("AC-278", "idp-mgmt@alice", "", TAGS_POSTS, "Deny"),
	("AC-279", "anon@alice", "", TAGS_POSTS, "Deny"),
	// Stars: a scoped key and every community role or credential short of the owner are 403.
	("AC-286", "owner-scoped-w@alice", "post-p-tenant-active@alice", ACT_STAR, "Deny"),
	("AC-287", "owner@club", "cur-chan-open-contrib-post@club", ACT_STAR, "Allow"),
	("AC-288", "m_leader@club", "cur-chan-open-contrib-post@club", ACT_STAR, "Deny"),
	("AC-289", "m_moderator@club", "cur-chan-open-contrib-post@club", ACT_STAR, "Deny"),
	("AC-290", "hatted@club", "cur-chan-open-contrib-post@club", ACT_STAR, "Deny"),
	("AC-291", "mkey-leader@club", "cur-chan-open-contrib-post@club", ACT_STAR, "Deny"),
	// Reading stars back: IdP keys and community roles are not the owner.
	("AC-292", "idp-ident@alice", "", ACT_USER_DATA, "Deny"),
	("AC-293", "idp-mgmt@alice", "", ACT_USER_DATA, "Deny"),
	("AC-294", "m_leader@club", "", ACT_USER_DATA, "Deny"),
	("AC-295", "m_follower@club", "", ACT_USER_DATA, "Deny"),
	("AC-296", "mkey-leader@club", "", ACT_USER_DATA, "Deny"),
	// Post hashtags: a file-scoped key never reaches them (`scope_permits` is fail-closed:
	// file routes only, as `GET /api/actions`); community members list them, guarded (see
	// `main.rs` `tags_posts_guarded_club`).
	("AC-297", "owner-scoped-w@alice", "", TAGS_POSTS, "Deny"),
	("AC-298", "m_follower@club", "", TAGS_POSTS, "Allow"),
	("AC-299", "m_leader@club", "", TAGS_POSTS, "Allow"),
	("AC-300", "hatted@club", "", TAGS_POSTS, "Allow"),
];

/// FSHR to a profile connected to the host (`m-follower.test` on club, `connected.test` on alice),
/// so only the type itself can refuse it.
const FSHR_CLUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"FSHR","subType":"WRITE","subject":"{obj}","audienceTag":"m-follower.test","content":{"contentType":"text/plain","fileName":"zqm","fileTp":"BLOB"}}"#,
);
const FSHR_ALICE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"FSHR","subType":"WRITE","subject":"{obj}","audienceTag":"connected.test","content":{"contentType":"text/plain","fileName":"zqm","fileTp":"BLOB"}}"#,
);
const FSHR_DEL_CLUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"FSHR:DEL","subject":"{obj}","audienceTag":"m-follower.test"}"#,
);
const FSHR_DEL_ALICE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"FSHR:DEL","subject":"{obj}","audienceTag":"connected.test"}"#,
);
const FSHR_SUB_DEL_CLUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"FSHR","subType":"DEL","subject":"{obj}","audienceTag":"m-follower.test"}"#,
);
/// PRINVT is `post_invite_community`'s alone, never a member's or the owner's to sign.
const PRINVT_CLUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"PRINVT","audienceTag":"m-follower.test","content":{"refId":"zqm-ref"}}"#,
);
const PRINVT_ALICE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"PRINVT","audienceTag":"connected.test","content":{"refId":"zqm-ref"}}"#,
);
const RCPT_POST: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"RCPT","audienceTag":"connected.test","content":1700000000}"#,
);
/// MG-958..964: sign out everywhere.
const LOGOUT_EVERYWHERE: Route = Call("POST", "/api/auth/logout", r#"{"everywhere":true}"#);
/// AC-139..147: an undecodable token, so even `sync` makes no outbound request.
const VERIFY: Route = Call("POST", "/api/actions/verify", r#"{"tokens":["x.y.z"],"sync":true}"#);
/// BDG issue bodies (AC-121..138). The audience `m-follower.test` is a connected club member.
const BDG_STD_NO_EXP: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","subType":"STD","audienceTag":"m-follower.test","content":{"b":"verified"}}"#,
);
const BDG_STD_FAR_EXP: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG:STD","audienceTag":"m-follower.test","content":{"b":"verified"},"expiresAt":"3000-01-01T00:00:00Z"}"#,
);
const BDG_DEL: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","subType":"DEL","audienceTag":"m-follower.test","content":{"b":"verified"}}"#,
);
const BDG_BASE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","audienceTag":"m-follower.test","content":{"b":"verified"}}"#,
);
const BDG_STD_TO_UNKNOWN: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","subType":"STD","audienceTag":"zqm-unknown.test","content":{"b":"verified"}}"#,
);
const BDG_STD_TO_COMMUNITY: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","subType":"STD","audienceTag":"peer.test","content":{"b":"verified"}}"#,
);
const BDG_STD_ALICE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"BDG","subType":"STD","audienceTag":"connected.test","content":{"b":"verified"}}"#,
);
const STAT_POST: Route =
	Call("POST", "/api/actions", r#"{"type":"STAT","parentId":"{obj}","content":{"c":1}}"#);
/// Unlisted subtypes (strict `DslEngine::is_known`).
const STAT_XYZ: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"STAT","subType":"XYZ","parentId":"{obj}","content":{"c":1}}"#,
);
const POST_XYZ: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","subType":"XYZ","content":"zqm"}"#);
/// A chat message into the row object's CONV, as the web client sends it.
const MSG_TEXT: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"MSG","subType":"TEXT","content":"zqm","parentId":"{obj}"}"#,
);
const POST_VIDEO: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","subType":"VIDEO","content":"zqm"}"#);
const POST_IMG: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","subType":"IMG","content":"zqm"}"#);
const POST_DOC: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","subType":"DOC","content":"zqm"}"#);
const IDP_REG_POST: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"IDP:REG","audienceTag":"connected.test","content":{"idTag":"zqm.connected.test"}}"#,
);
/// A root MSG into a room (`channel`), for the `messages:post:~open-contrib` key rows.
const MSG_OC: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"MSG","content":"zqm","channel":"@club.test~open-contrib"}"#,
);
const MSG_MODS: Route =
	Call("POST", "/api/actions", r#"{"type":"MSG","content":"zqm","channel":"@club.test~mods"}"#);
const MSG_CW: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"MSG","content":"zqm","channel":"@club.test~closed-w"}"#,
);
/// A root POST into a room (`channel`), one literal per room.
const POST_OC: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","channel":"@club.test~open-contrib"}"#,
);
const POST_CW: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","channel":"@club.test~closed-w"}"#,
);
const POST_NOPE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","channel":"@club.test~zqm-nope"}"#,
);
const POST_CF: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","channel":"@alice.test~close-friends"}"#,
);
const POST_GONE: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","content":"zqm","channel":"@club.test~gone"}"#);
const HAT_NO_AUD: Route =
	Call("POST", "/api/actions", r#"{"type":"POST","content":"zqm","hat":"peer.test"}"#);
const HAT_IS_AUD: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","hat":"connected.test","audienceTag":"connected.test"}"#,
);
const HAT_ON_CONV: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"CONV","content":{"name":"zqm"},"hat":"peer.test","audienceTag":"connected.test"}"#,
);
const INVT_KNOWN: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"INVT","subject":"@club.test","audienceTag":"m-follower.test"}"#,
);
const POST_TO_NOBODY: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","content":"zqm","audienceTag":"zqm-nobody.test"}"#,
);
const REPOST_ALICE: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"REPOST","subject":"{obj}","audienceTag":"alice.test"}"#,
);
const REPOST_NO_AUD: Route = Call("POST", "/api/actions", r#"{"type":"REPOST","subject":"{obj}"}"#);
const FLLW_DEL_NOBODY: Route =
	Call("POST", "/api/actions", r#"{"type":"FLLW:DEL","audienceTag":"zqm-nobody.test"}"#);
const CMNT_PARENT: Route =
	Call("POST", "/api/actions", r#"{"type":"CMNT","content":"zqm","parentId":"{obj}"}"#);
const INVT_ROOM: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"INVT","subject":"@club.test~closed-w","audienceTag":"m-follower.test"}"#,
);
const APKG_POST: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"APKG","content":{"name":"zqm-app","version":"1.0.0"}}"#,
);

/// WebSocket rows.
pub const WS: &[Row] = &[
	("WS-01", "owner@alice", "root@alice", WsCrdt(None), "Allow@Admin"),
	("WS-02", "g_read@alice", "tenant-crdt-d-active@alice", WsCrdt(Some("write")), "Deny"),
	("WS-03", "g_read@alice", "tenant-crdt-d-active@alice", WsCrdt(Some("read")), "Allow@Read"),
	("WS-04", "g_read@alice", "tenant-crdt-d-active@alice", WsCrdt(None), "Allow@Read"),
	("WS-05", "g_write@alice", "tenant-crdt-d-active@alice", WsCrdt(None), "Allow@Write"),
	("WS-06", "g_comment@alice", "tenant-crdt-d-active@alice", WsCrdt(Some("write")), "Deny"),
	("WS-07", "g_comment@alice", "tenant-crdt-d-active@alice", WsCrdt(None), "Allow@Comment"),
	("WS-08", "anon@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Allow@Read"),
	("WS-09", "sharelink-r@alice", "root@alice", WsCrdt(Some("write")), "Deny"),
	("WS-10", "sharelink-w@alice", "root@alice", WsCrdt(Some("write")), "Allow@Write"),
	("WS-11", "sharelink-r@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Allow@Read"),
	("WS-12", "sharelink-r@alice", "docchild-crdt-d-active@alice", WsCrdt(None), "Allow@Read"),
	("WS-13", "owner@alice", "tenant-rtdb-d-active@alice", WsRtdb(Some("write")), "Allow@Write"),
	("WS-14", "stranger@alice", "tenant-rtdb-d-active@alice", WsRtdb(None), "Deny"),
	(
		"WS-15",
		"m_contributor@club",
		"tenant-crdt-d-active@club",
		WsCrdt(Some("write")),
		"Allow@Write",
	),
	("WS-16", "m_follower@club", "tenant-crdt-d-active@club", WsCrdt(Some("write")), "Deny"),
	("WS-17", "m_follower@club", "tenant-crdt-d-active@club", WsCrdt(None), "Deny"),
	("WS-18", "stranger@alice", "f1~zqm-alice-nonexistent", WsCrdt(None), "Deny"),
	("WS-19", "owner-scoped-r@alice", "root@alice", WsCrdt(Some("write")), "Deny"),
	(
		"WS-20",
		"g_comment@alice",
		"f1~zqm-alice-tenant-rtdb-d-active~meta",
		WsRtdb(None),
		"Allow@Comment",
	),
	("WS-21", "g_comment@alice", "tenant-rtdb-d-active@alice", WsRtdb(None), "Allow@Read"),
	("WS-22", "g_read@alice", "tenant-rtdb-d-active@alice", WsRtdb(Some("write")), "Deny"),
	// Hatted `file:` scope mint: opens its root for Read only; the closed room stays shut.
	("WS-23", "hatted-scoped@club", "root@club", WsCrdt(None), "Allow@Read"),
	("WS-24", "hatted-scoped@club", "root@club", WsCrdt(Some("write")), "Deny"),
	("WS-25", "hatted-scoped@club", "cur-chan-closed-w-crdt@club", WsCrdt(None), "Deny"),
	// A room doc's `~meta` is gated by the room like the doc itself.
	(
		"WS-26",
		"m_contributor@club",
		"f1~zqm-club-cur-chan-closed-w-crdt~meta",
		WsRtdb(None),
		"Allow",
	),
	("WS-27", "m_moderator@club", "f1~zqm-club-cur-chan-closed-w-crdt~meta", WsRtdb(None), "Deny"),
	("WS-28", "stranger@club", "f1~zqm-club-cur-chan-closed-w-crdt~meta", WsRtdb(None), "Deny"),
	// Bus admission: the tenant account's own session only (the bus carries the tenant's
	// traffic). A leader, a member, a visitor, a link or a key is refused.
	("WS-29", "owner@alice", "", WS_BUS, "Allow"),
	("WS-30", "owner@club", "", WS_BUS, "Allow"),
	("WS-31", "m_leader@club", "", WS_BUS, "Deny"),
	("WS-32", "owner-sadm@admin", "", WS_BUS, "Allow"),
	("WS-33", "apikey-unscoped@alice", "", WS_BUS, "Deny"),
	("WS-34", "stranger@alice", "", WS_BUS, "Deny"),
	("WS-35", "follower@alice", "", WS_BUS, "Deny"),
	("WS-36", "connected@alice", "", WS_BUS, "Deny"),
	("WS-37", "m_contributor@club", "", WS_BUS, "Deny"),
	("WS-38", "m_moderator@club", "", WS_BUS, "Deny"),
	("WS-39", "hatted@club", "", WS_BUS, "Deny"),
	("WS-40", "sharelink-r@alice", "", WS_BUS, "Deny"),
	("WS-41", "apikey-dav@alice", "", WS_BUS, "Deny"),
	("WS-42", "apkg-publish@alice", "", WS_BUS, "Deny"),
	("WS-43", "anon@alice", "", WS_BUS, "Deny"),
	("WS-44", "tampered@alice", "", WS_BUS, "Deny"),
	// File-changes admission: a host-tenant `cl_` key (no exp) with a File or Drive scope only.
	("WS-95", "apikey-file@alice", "", WS_FILE_CHANGES, "Allow"),
	("WS-96", "apikey-unscoped@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-97", "apikey-dav@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-98", "idp-key@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-99", "sharelink-r@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-100", "owner@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-101", "stranger@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-102", "follower@alice", "", WS_FILE_CHANGES, "Deny"),
	("WS-103", "anon@alice", "", WS_FILE_CHANGES, "Deny"),
	// Member-bound keys get hints too (their own scope); not on another tenant's host.
	("WS-104", "mkey-leader@club", "", WS_FILE_CHANGES, "Allow"),
	("WS-105", "mkey-folder@club", "", WS_FILE_CHANGES, "Allow"),
	("WS-106", "mkey-leader@alice", "", WS_FILE_CHANGES, "Deny"),
	// Multi-entry keys: every entry a File or Drive scope, so admitted.
	("WS-107", "multi@alice", "", WS_FILE_CHANGES, "Allow"),
	("WS-108", "mixed@alice", "", WS_FILE_CHANGES, "Allow"),
	("WS-109", "mkey-multi@club", "", WS_FILE_CHANGES, "Allow"),
	// An `s~` store row is created on first connect only by an unscoped contributor or above;
	// for anyone else the missing row is refused (`store_rows_only_for_creators`).
	("WS-53", "owner@alice", "s~zqm-store-a", WsRtdb(None), "Allow"),
	("WS-54", "m_contributor@club", "s~zqm-store-b", WsRtdb(None), "Allow"),
	("WS-55", "stranger@alice", "s~zqm-store-c", WsRtdb(None), "Deny"),
	("WS-56", "sharelink-w@alice", "s~zqm-store-c", WsRtdb(None), "Deny"),
	("WS-57", "owner-scoped-w@alice", "s~zqm-store-c", WsRtdb(None), "Deny"),
	("WS-58", "owner@alice", "s~", WsRtdb(None), "Deny"),
	// Below contributor is no creator; a hat mapped to contributor is.
	("WS-81", "m_supporter@club", "s~zqm-store-e", WsRtdb(None), "Deny"),
	("WS-82", "hatted@club", "s~zqm-store-f", WsRtdb(None), "Allow"),
	("WS-83", "sharelink-c@alice", "root@alice", WsCrdt(Some("comment")), "Allow@Comment"),
	// Invalid credentials are refused, not dropped to a guest: the Public doc a guest opens.
	("WS-59", "expired@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Deny"),
	("WS-60", "xtenant-replay@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Deny"),
	("WS-61", "wrong-iss@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Deny"),
	("WS-62", "idp-mgmt@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Deny"),
	("WS-63", "idp-mgmt@club", "tenant-crdt-p-active@club", WsCrdt(None), "Deny"),
	("WS-64", "apikey-xtenant@club", "tenant-crdt-p-active@club", WsCrdt(None), "Deny"),
	("WS-65", "expired@alice", "", WS_BUS, "Deny"),
	("WS-66", "xtenant-replay@alice", "", WS_BUS, "Deny"),
	("WS-67", "wrong-iss@alice", "", WS_BUS, "Deny"),
	("WS-68", "idp-mgmt@alice", "", WS_BUS, "Deny"),
	("WS-69", "idp-mgmt@club", "", WS_BUS, "Deny"),
	("WS-70", "apikey-xtenant@club", "", WS_BUS, "Deny"),
	// A valid token with an unrecognised scope is a guest.
	("WS-71", "scope-foreign@alice", "tenant-crdt-p-active@alice", WsCrdt(None), "Allow@Read"),
	("WS-72", "apikey-file@alice", "", WS_BUS, "Deny"),
	// The bearer in `?token=`, as a browser connects: judged exactly like the header.
	(
		"WS-73",
		"g_write@alice",
		"tenant-crdt-d-active@alice",
		WsQuery(WsKind::Crdt, None),
		"Allow@Write",
	),
	("WS-74", "tampered@alice", "tenant-crdt-p-active@alice", WsQuery(WsKind::Crdt, None), "Deny"),
	// `?mode=comment` needs Comment, and caps a writer at it.
	("WS-75", "g_read@alice", "tenant-crdt-d-active@alice", WsCrdt(Some("comment")), "Deny"),
	(
		"WS-76",
		"g_comment@alice",
		"tenant-crdt-d-active@alice",
		WsCrdt(Some("comment")),
		"Allow@Comment",
	),
	(
		"WS-77",
		"g_write@alice",
		"tenant-crdt-d-active@alice",
		WsCrdt(Some("comment")),
		"Allow@Comment",
	),
	// A link's target through `?via=` its root; a folder or a reference has no document here.
	(
		"WS-78",
		"sharelink-r@alice",
		"f1~zqm-alice-linktarget-crdt-d-active?via=f1~zqm-alice-tenant-crdt-d-active",
		WsCrdt(None),
		"Allow@Read",
	),
	("WS-79", "owner@alice", "folder@alice", WsCrdt(None), "Deny"),
	("WS-80", "owner@alice", "mirroredplacer-blob-p-active@alice", WsCrdt(None), "Deny"),
	// `?via=` caps every caller at the link's level, the owner too; a file the source does not
	// link is refused (`file_access.rs` via resolution).
	(
		"WS-93",
		"owner@alice",
		"f1~zqm-alice-linktarget-crdt-d-active?via=f1~zqm-alice-tenant-crdt-d-active",
		WsCrdt(None),
		"Allow@Read",
	),
	(
		"WS-94",
		"owner@alice",
		"f1~zqm-alice-linktarget-crdt-d-active?via=f1~zqm-alice-tenant-blob-d-active",
		WsCrdt(None),
		"Deny",
	),
];

const WS_BUS: Route = Call("GET", "/ws/bus", "");
const WS_FILE_CHANGES: Route = Call("GET", "/ws/file-changes", "");

/// `MSG:UPD` of the row object's MSG (subject-targeted edit).
const MSG_UPD: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"MSG","subType":"UPD","content":"zqm","subject":"{obj}"}"#,
);
/// `MSG:DEL` of the row object's MSG.
const MSG_DEL: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"MSG","subType":"DEL","content":"zqm","subject":"{obj}"}"#,
);

/// `PIN` of the row object's group MSG (the server fills `parent`).
const PIN: Route = Call("POST", "/api/actions", r#"{"type":"PIN","subject":"{obj}"}"#);
/// `PIN:DEL` (unpin) of the row object's group MSG.
const PIN_DEL: Route =
	Call("POST", "/api/actions", r#"{"type":"PIN","subType":"DEL","subject":"{obj}"}"#);
/// `PRES:TYPING` on the row object (a CONV for the group gate).
const PRES_TYPING: Route =
	Call("POST", "/api/actions", r#"{"type":"PRES","subType":"TYPING","subject":"{obj}"}"#);
/// `PRES:TYPING` on the row object, addressed to someone other than the CONV owner.
const PRES_TYPING_AUD: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"PRES","subType":"TYPING","subject":"{obj}","audienceTag":"connected.test"}"#,
);
/// DM presence: `PRES:ONLINE` about a connected profile, addressed to it. The subject is the
/// peer, not `{obj}`: any `a1~` subject takes the CONV branch (AC-233), so the row object is
/// nominal.
const PRES_DM: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"PRES","subType":"ONLINE","subject":"connected.test","audienceTag":"connected.test"}"#,
);
/// `RCPT` on the row object's CONV.
const RCPT: Route =
	Call("POST", "/api/actions", r#"{"type":"RCPT","subject":"{obj}","content":1}"#);

/// `GET /api/reader-state` — the inbox kinds, with embeds.
const RS_LIST: Route = Get("/api/reader-state?kind=P:MSG,A:CONV&include=ref");
/// Same, with a malformed `kind` filter.
const RS_LIST_BAD_KIND: Route = Get("/api/reader-state?kind=bogus");
/// `PATCH /api/reader-state/A/{obj}`: a forward-only read watermark (in the past: a future
/// one is clamped to now).
const RS_READ: Route =
	Call("PATCH", "/api/reader-state/A/{obj}", r#"{"readAt":"2023-11-14T22:13:20Z"}"#);
/// Same, the notification level (Watching).
const RS_NOTIFY: Route = Call("PATCH", "/api/reader-state/A/{obj}", r#"{"notify":"all"}"#);
/// Same, clearing the notification level back to the kind's default.
const RS_CLEAR_NOTIFY: Route = Call("PATCH", "/api/reader-state/A/{obj}", r#"{"notify":null}"#);
/// Same, a flag.
const RS_PIN: Route = Call("PATCH", "/api/reader-state/A/{obj}", r#"{"pinned":true}"#);
/// `PATCH /api/actions/{obj}/user-data`: the owner's private star.
const ACT_STAR: Route = Call("PATCH", "/api/actions/{obj}/user-data", r#"{"starred":true}"#);
/// Same, on an action this node does not store.
const ACT_STAR_ABSENT: Route =
	Call("PATCH", "/api/actions/zqm-nope/user-data", r#"{"starred":true}"#);
/// `GET /api/actions/user-data`: the owner's stars for a list of ids.
const ACT_USER_DATA: Route = Get("/api/actions/user-data?ids=zqm-a,zqm-b");
/// `GET /api/tags?source=posts`: post hashtags.
const TAGS_POSTS: Route = Call("GET", "/api/tags?source=posts&include=counts", "");
/// A DM peer with no profile row.
const RS_UNKNOWN_PEER: Route =
	Call("PATCH", "/api/reader-state/P:MSG/nobody.test", r#"{"archived":true}"#);
/// An action id with no row.
const RS_UNKNOWN_ACTION: Route =
	Call("PATCH", "/api/reader-state/A/zqm-nope", r#"{"pinned":true}"#);
/// A `notify` outside `all|mentions|none`.
const RS_BAD_NOTIFY: Route = Call("PATCH", "/api/reader-state/A/{obj}", r#"{"notify":"X"}"#);
/// `readAt` is not nullable.
const RS_NULL_READ: Route = Call("PATCH", "/api/reader-state/A/{obj}", r#"{"readAt":null}"#);
/// A well-formed `P:*` kind that is not an inbox kind.
const RS_P_UNKNOWN: Route = Call("PATCH", "/api/reader-state/P:FOO/{obj}", r#"{"pinned":true}"#);
/// An unknown embed.
const RS_LIST_BAD_INCLUDE: Route = Get("/api/reader-state?include=bogus");
/// A malformed kind.
const RS_BAD_KIND: Route = Call("PATCH", "/api/reader-state/X:Y/{obj}", r#"{"pinned":true}"#);
/// `A:<type>` naming another type than the action's own (the row object is a POST).
const RS_KIND_MISMATCH: Route =
	Call("PATCH", "/api/reader-state/A:CONV/{obj}", r#"{"pinned":true}"#);

/// Self-enforcing routes.
pub const SE: &[Row] = &[
	("SE-01", "anon@alice", "tenant-blob-p-active@alice", FileList, "Present@Read"),
	("SE-02", "anon@alice", "tenant-blob-f-active@alice", FileList, "Absent"),
	("SE-03", "anon@alice", "post-p-tenant-active@alice", ActList, "Present"),
	("SE-04", "anon@alice", "post-c-tenant-active@alice", ActList, "Absent"),
	("SE-05", "anon@alice", "tenant-blob-p-active@alice", Search, "Present"),
	("SE-06", "anon@alice", "tenant-blob-v-active@alice", Search, "Absent"),
	("SE-07", "connected@alice", "post-p-tenant-active@alice", Outbox, "Present"),
	("SE-08", "stranger@alice", "post-p-tenant-active@alice", Outbox, "Absent"),
	("SE-09", "connected@alice", "post-p-remote-active@alice", Outbox, "Absent"),
	("SE-10", "connected@alice", "post-p-tenant-draft@alice", Outbox, "Absent"),
	("SE-11", "owner@alice", "post-p-tenant-active@alice", RS_READ, "Allow"),
	("SE-12", "sharelink-w@alice", "post-p-tenant-active@alice", RS_READ, "Deny"),
	// `notify` is the tenant owner's reader-state row; a subscriber cannot move it.
	("SE-13", "subscriber@alice", "container-s-tenant-active@alice", RS_NOTIFY, "Deny"),
	("SE-14", "stranger@alice", "container-d-tenant-active@alice", RS_NOTIFY, "Deny"),
	("SE-15", "owner-scoped-w@alice", "container-p-tenant-active@alice", RS_NOTIFY, "Deny"),
	("SE-16", "owner@alice", "container-p-tenant-active@alice", RS_NOTIFY, "Allow"),
	// The outbox is a follower's or a connection's; each peer pulls what it may read.
	("SE-18", "follower@alice", "post-f-tenant-active@alice", Outbox, "Present"),
	("SE-19", "follower@alice", "post-p-tenant-active@alice", Outbox, "Present"),
	("SE-20", "wefollow@alice", "", Outbox, "Deny"),
	("SE-21", "follower@alice", "post-d-tenant-active@alice", Outbox, "Absent"),
	("SE-22", "connected@alice", "post-d-tenant-active@alice", Outbox, "Absent"),
	("SE-23", "follower@alice", "post-c-tenant-active@alice", Outbox, "Absent"),
	("SE-24", "connected@alice", "post-c-tenant-active@alice", Outbox, "Present"),
	("SE-25", "stranger@alice", "", Outbox, "Deny"),
	("SE-26", "connected@alice", "post-f-tenant-active@alice", Outbox, "Present"),
	// A profile by id is behind `require_auth` (no guest path); a tampered token is refused.
	("SE-27", "stranger@alice", "", Get(ALICE_CONN), "Allow"),
	("SE-28", "anon@alice", "", Get(ALICE_CONN), "Deny"),
	("SE-29", "tampered@alice", "", Get(ALICE_CONN), "Deny"),
	// The reader-state list is the tenant owner's own, like the PATCH rows above.
	("SE-30", "owner@alice", "", RS_LIST, "Allow"),
	("SE-31", "sharelink-w@alice", "", RS_LIST, "Deny"),
	// A DM peer the tenant has no profile row for: 404, even for the owner.
	("SE-32", "owner@alice", "", RS_UNKNOWN_PEER, "Deny"),
	("SE-33", "owner@alice", "post-p-tenant-active@alice", RS_BAD_NOTIFY, "400"),
	("SE-34", "owner@alice", "post-p-tenant-active@alice", RS_NULL_READ, "400"),
	("SE-35", "owner@alice", "post-p-tenant-active@alice", RS_BAD_KIND, "400"),
	("SE-36", "owner@alice", "post-p-tenant-active@alice", RS_KIND_MISMATCH, "400"),
	// An action id with no row: 404, even for the owner.
	("SE-37", "owner@alice", "", RS_UNKNOWN_ACTION, "Deny"),
	("SE-38", "owner@alice", "", RS_LIST_BAD_KIND, "400"),
	// `P:*` kinds are an allowlist (`P:MSG`, `P:POST`), not any upper-case type.
	("SE-40", "owner@alice", "post-p-tenant-active@alice", RS_P_UNKNOWN, "400"),
	// An unknown `include` embed.
	("SE-41", "owner@alice", "", RS_LIST_BAD_INCLUDE, "400"),
	("SE-39", "owner-scoped-w@alice", "", RS_LIST, "Deny"),
	// Reader state is the tenant account's alone: a credential carrying the tenant's id_tag
	// (an `idp_` key, a share link, a scoped token) is not the tenant. A scoped write must not
	// move the watermark either, or it would send a read receipt in the tenant's name.
	("SE-42", "idp-key@alice", "", RS_LIST, "Deny"),
	("SE-43", "idp-key@alice", "post-p-tenant-active@alice", RS_READ, "Deny"),
	("SE-44", "sharelink-w@alice", "container-p-tenant-active@alice", RS_NOTIFY, "Deny"),
	("SE-45", "follower@alice", "", RS_LIST, "Deny"),
	("SE-46", "anon@alice", "", RS_LIST, "Deny"),
	("SE-47", "owner-scoped-w@alice", "post-p-tenant-active@alice", RS_READ, "Deny"),
	// `notify: null` clears the level; the same gate as setting it.
	("SE-48", "owner@alice", "container-p-tenant-active@alice", RS_CLEAR_NOTIFY, "Allow"),
	("SE-49", "subscriber@alice", "container-s-tenant-active@alice", RS_CLEAR_NOTIFY, "Deny"),
	("SE-50", "stranger@alice", "container-d-tenant-active@alice", RS_CLEAR_NOTIFY, "Deny"),
	("SE-51", "owner-scoped-w@alice", "container-p-tenant-active@alice", RS_CLEAR_NOTIFY, "Deny"),
	("SE-52", "sharelink-w@alice", "container-p-tenant-active@alice", RS_CLEAR_NOTIFY, "Deny"),
	("SE-53", "idp-key@alice", "container-p-tenant-active@alice", RS_CLEAR_NOTIFY, "Deny"),
	// Unknown query params are ignored (forward compat); an unknown file status word
	// matches nothing. A known param with a malformed value is still a 400, and an unknown param
	// does not open a route the subject could not reach without it.
	("SE-54", "owner@alice", "", Get("/api/actions?zqm=1&type=POST"), "Allow"),
	("SE-55", "owner@alice", "", Get("/api/files?zqm=1&status=zqm"), "Allow"),
	("SE-56", "owner@alice", "", Get("/api/actions?limit=zqm"), "400"),
	("SE-57", "sharelink-w@alice", "", Get("/api/reader-state?zqm=1"), "Deny"),
	("SE-58", "anon@alice", "", Get("/api/reader-state?zqm=1"), "Deny"),
];

const ADMIN_TENANTS: Route = Call("GET", "/api/admin/tenants", "");
const ADMIN_PROXY: Route = Call("GET", "/api/admin/proxy-sites", "");
const SET_USER: Route = Call("PUT", "/api/settings/file.sync_max_vis", r#"{"value":"md"}"#);
const SET_DEFAULT_RELATION: Route =
	Call("PUT", "/api/settings/profile.default_relation", r#"{"value":"follow"}"#);
// Instance-wide (Global/Admin) and tenant Admin settings: SADM writes them, nobody else.
const SET_PEERS: Route =
	Call("PUT", "/api/settings/federation.peers", r#"{"value":{"mode":"open","allow":[]}}"#);
const SET_PUSH_ALLOWED: Route =
	Call("PUT", "/api/settings/notify.push_allowed", r#"{"value":true}"#);
const SET_COMMUNITY: Route =
	Call("PUT", "/api/settings/onboarding.community", r#"{"value":"cloudillo.net"}"#);
const SET_TILES: Route = Call(
	"PUT",
	"/api/settings/map.tile_sources",
	r#"{"value":[{"name":"zqm","url":"https://zqm.test/tiles.png","attribution":"zqm"}]}"#,
);
const SET_ALERT_EMAIL: Route = Call("PUT", "/api/settings/audit.alert_email", r#"{"value":""}"#);
const SET_REMEMBER: Route = Call("PUT", "/api/settings/auth.remember_days", r#"{"value":30}"#);
const SET_CACHE_MB: Route = Call("PUT", "/api/settings/cache.db_file_mb", r#"{"value":32}"#);
const SET_CACHE_IDLE: Route = Call("PUT", "/api/settings/cache.idle_minutes", r#"{"value":60}"#);
const SET_TRASH_DAYS: Route =
	Call("PUT", "/api/settings/file.trash_retention_days", r#"{"value":30}"#);
// Profile expiry: the tenant's own retention is User-level, the instance cap Global/Admin.
const SET_EXPIRE_DAYS: Route =
	Call("PUT", "/api/settings/profile.unknown_expire_days", r#"{"value":30}"#);
// Written at its default (0 = no cap), like the other Admin rows (MG-536..543).
const SET_EXPIRE_CAP: Route =
	Call("PUT", "/api/settings/profile.unknown_expire_max_days", r#"{"value":0}"#);
const RESYNC: Route = Call("POST", "/api/profiles/resync", "");
const SET_RESYNC_AT: Route = Call("PUT", "/api/settings/profile.resync_at", r#"{"value":0}"#);
const GET_COMMUNITY: Route = Get("/api/settings/onboarding.community");
const GET_TILES: Route = Get("/api/settings/map.tile_sources");
const SET_SHORTCUTS: Route =
	Call("PUT", "/api/settings/ui.single_key_shortcuts", r#"{"value":false}"#);
const PROF_SETTINGS: Route = Call("GET", "/api/profiles/m-contributor.test/settings", "");
const PROF_SETTING_PUT: Route =
	Call("PUT", "/api/profiles/m-contributor.test/settings/zqm.k", r#"{"value":1}"#);
const PATCH_FOLLOWER: Route = Call("PATCH", "/api/profiles/follower.test", "{}");
const HAT_ENDORSE_BOGUS: Route =
	Call("POST", "/api/auth/hat-endorse", r#"{"peer":"alice.test","token":"x"}"#);
const EXCHANGE_BOGUS: Route = Call("POST", "/api/auth/access-token", r#"{"token":"x"}"#);
const PUT_COMMUNITY: Route =
	Call("POST", "/api/communities", r#"{"idTag":"zqm-new.test","type":"community"}"#);
const PUT_COMMUNITY_BAD_REF: Route = Call(
	"POST",
	"/api/communities",
	r#"{"idTag":"zqm-new.test","type":"community","inviteRef":"zqref-unknown"}"#,
);
const REFRESH_UNTRACKED: Route = Call("POST", "/api/profiles/zqm-untracked.test/refresh", "");
const TAGS: Route = Call("GET", "/api/tags", "");
const FORMATS: Route = Call("GET", "/api/doc-formats", "");
const DOC_SCHEMAS: Route = Get("/api/doc-schemas");
const FORMAT_PUT: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fmatrix",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000,"storeType":"RTDB"}"#,
);
const FORMAT_PUT_NO_VERSION: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fbad",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","storeType":"RTDB"}"#,
);
const FORMAT_PUT_NO_STORE: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fbad",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000}"#,
);
const FORMAT_PUT_CRDT_NO_MAX: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fbad",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000,"storeType":"CRDT",
		"minDocSchema":1}"#,
);
const FORMAT_PUT_CRDT_NO_MIN: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fbad",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000,"storeType":"CRDT",
		"docSchema":1}"#,
);
const FORMAT_PUT_RTDB_RANGE: Route = Call(
	"PUT",
	"/api/doc-formats/zqm%2Fbad",
	r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000,"storeType":"RTDB",
		"docSchema":1,"minDocSchema":1}"#,
);
const FORMAT_DEL: Route = Call("DELETE", "/api/doc-formats/zqm%2Fmatrix", "");
const ADDR_BOOKS: Route = Call("GET", "/api/address-books", "");
const CALENDARS: Route = Call("GET", "/api/calendars", "");
const SITES: Route = Call("GET", "/api/site", "");
const PUSH_SUB: Route = Call("POST", "/api/notifications/subscriptions", "{}");
const NOTIF_LIST: Route = Call("GET", "/api/notifications", "");
const NOTIF_COUNT: Route = Get("/api/notifications/count");
const NOTIF_PATCH: Route = Call("PATCH", "/api/notifications/zqm-none", r#"{"read":true}"#);
const NOTIF_READ_ALL: Route = Call("POST", "/api/notifications/read-all", "{}");
const NOTIF_SEEN: Route = Call("PUT", "/api/notifications/seen", "{}");
const BLOB_CHECK: Route = Call("POST", "/api/files/{entry}/blob-check", r#"{"blobIds":[]}"#);
const REINDEX: Route = Call("POST", "/api/search/reindex", "");
const API_KEYS: Route = Call("GET", "/api/auth/api-keys", "");
const API_KEY_MINT: Route = Call("POST", "/api/auth/api-keys", r#"{"name":"zqm-mint"}"#);
/// QR device pairing init (`qr_pair.rs`) and a key's self-revoke.
const PAIR_INIT: Route = Call("POST", "/api/auth/pair", r#"{"deviceName":"zqm-matrix"}"#);
const SELF_REVOKE: Route = Call("DELETE", "/api/auth/current-api-key", "");
const WA_REG: Route = Call("GET", "/api/auth/passkeys", "");
const PROXY_TOKEN: Route = Call("POST", "/api/auth/proxy-token", "{}");
const VAPID: Route = Call("GET", "/api/notifications/vapid-key", "");
const IDP_IDENTITIES: Route = Call("GET", "/api/idp/identities", "");
/// Entry-id routes: rows naming them target `tenant-blob-d-active@alice`.
const SHARES_F: &str = "/api/files/{entry}/shares";
const SHARES_GET: Route = Call("GET", SHARES_F, "");
const SHARES_POST: Route = Call(
	"POST",
	SHARES_F,
	r#"{"subjectType":"user","subjectId":"zqm-nobody.test","permission":"read"}"#,
);
/// The same share routes through the content id (the client's cross-owner path) and a variant id.
const SHARES_CID: &str = "/api/files/{obj}/shares";
const SHARES_CID_POST: Route = Call(
	"POST",
	SHARES_CID,
	r#"{"subjectType":"user","subjectId":"zqm-cid.test","permission":"read"}"#,
);
const SHARES_VARIANT: &str = "/api/files/{variant}/shares";
const UNTAG: Route = Call("DELETE", "/api/files/{entry}/tags/zqm", "");
const REF_SHARE: Route = Call(
	"POST",
	"/api/refs",
	r#"{"type":"share.file","resourceId":"f1~zqm-alice-tenant-blob-d-active","accessLevel":"R"}"#,
);
const REF_WELCOME: Route = Call("POST", "/api/refs", r#"{"type":"welcome"}"#);
const REF_DEL: Route = Call("DELETE", "/api/refs/{ref:zqref-alice-r}", "");
const ME_PATCH: Route = Call("PATCH", "/api/me", r#"{"extra":{"zqm":"1"}}"#);
const IDP_STATUS: Route = Call("GET", "/api/me/idp-status", "");
const ME_IMAGE: Route = Call("PUT", "/api/me/image", "");
const ME_COVER: Route = Call("PUT", "/api/me/cover", "");
const IDP_RESEND: Route = Call("POST", "/api/me/idp/resend", "");
/// The per-node status read; each field is gated by the caller's tier.
const ME_SUMMARY: &str = "/api/me/summary?since=feed:2020-01-01T00:00:00Z";
const APPS_INSTALLED: Route = Call("GET", "/api/apps/installed", "");
const APPS_INSTALL: Route = Call("POST", "/api/apps/install", "{}");
const REF_FIELDS: Route = Fields("/api/refs/zqref-alice-r", &["resourceId", "accessLevel"]);

/// `POST /api/auth/member-api-keys` with `scopes` = the argument.
macro_rules! mkey_mint {
	($scope:literal) => {
		Call("POST", "/api/auth/member-api-keys", concat!(r#"{"scopes":""#, $scope, r#""}"#))
	};
}
const MKEY_MINT: Route = mkey_mint!("file:*:W");
/// `POST /api/auth/member-api-keys` minting a community-owned key with `scopes` = the first
/// argument and `expiresAt` = the second (RFC 3339). A static row cannot name an expiry within
/// a year of the run, so every row using it is a refusal; the allowed mint is in
/// `management_flows::community_api_keys`.
macro_rules! ckey_mint {
	($scope:literal, $exp:literal) => {
		Call(
			"POST",
			"/api/auth/member-api-keys",
			concat!(
				r#"{"owner":"community","scopes":""#,
				$scope,
				r#"","expiresAt":""#,
				$exp,
				r#""}"#
			),
		)
	};
}
const CKEY_MINT: Route = ckey_mint!("file:__root__:R", "2099-01-01T00:00:00Z");
const MKEYS: &str = "/api/auth/member-api-keys";
/// PATCH / DELETE of community key 19 (`ckey-folder@club`).
const CKEY_PATCH: Route = Call("PATCH", "/api/auth/member-api-keys/19", r#"{"name":"zqm"}"#);
const CKEY_DELETE: Route = Call("DELETE", "/api/auth/member-api-keys/19", "");
/// Roll and audit of community key 19. No Allow roll row: it would kill a shared fixture secret;
/// the allowed rolls are in `management_flows`.
const CKEY_ROLL: Route = Call("POST", "/api/auth/member-api-keys/19/roll", "");
const CKEY_AUDIT: Route = Get("/api/auth/member-api-keys/19/audit");
/// Roll of alice's unscoped key 1: needs a session with `reauth`, so every row is a refusal.
const API_KEY_ROLL: Route = Call("POST", "/api/auth/api-keys/1/roll", "{}");
/// An entry's metadata, for the folder-bound member key rows.
const FILE_META: Route = Call("GET", "/api/files/{obj}/metadata", "");

/// Management routes: admin, settings writes, profile writes and settings, tags, doc formats,
/// the `require_leader` and `require_tenant_self` groups, session helpers, IdP, file shares and
/// refs. Allow rows run in table order, so a write precedes the delete that clears it.
/// Ids are grouped by topic, not number. Next free id: MG-1222 (bump when adding; the
/// [`GRIDS`] and [`EXPOSE`] route tables such as `OWNER_CRED_ROUTES` draw from the same sequence).
pub const MG: &[Row] = &[
	// `/api/admin/*`: SADM only.
	("MG-01", "owner-sadm@admin", "", ADMIN_TENANTS, "Allow"),
	("MG-02", "owner@alice", "", ADMIN_TENANTS, "Deny"),
	("MG-03", "m_leader@club", "", ADMIN_TENANTS, "Deny"),
	("MG-04", "apikey-unscoped@alice", "", ADMIN_TENANTS, "Deny"),
	("MG-05", "anon@alice", "", ADMIN_TENANTS, "Deny"),
	("MG-06", "owner-sadm@admin", "", ADMIN_PROXY, "Allow"),
	("MG-07", "owner@alice", "", ADMIN_PROXY, "Deny"),
	("MG-08", "m_leader@club", "", ADMIN_PROXY, "Deny"),
	("MG-09", "apikey-unscoped@alice", "", ADMIN_PROXY, "Deny"),
	("MG-10", "anon@alice", "", ADMIN_PROXY, "Deny"),
	// Settings writes, by permission level: User = the unscoped tenant or leader.
	("MG-11", "owner@alice", "", SET_USER, "Allow"),
	("MG-12", "m_leader@club", "", SET_USER, "Allow"),
	("MG-13", "apikey-unscoped@alice", "", SET_USER, "Allow"),
	("MG-14", "stranger@alice", "", SET_USER, "Deny"),
	("MG-15", "m_contributor@club", "", SET_USER, "Deny"),
	("MG-16", "sharelink-w@alice", "", SET_USER, "Deny"),
	("MG-17", "owner-scoped-w@alice", "", SET_USER, "Deny"),
	("MG-18", "apikey-dav@alice", "", SET_USER, "Deny"),
	(
		"MG-19",
		"owner-sadm@admin",
		"",
		Call("PUT", "/api/settings/auth.session_timeout", r#"{"value":86400}"#),
		"Allow",
	),
	(
		"MG-20",
		"owner@alice",
		"",
		Call("PUT", "/api/settings/auth.session_timeout", r#"{"value":86400}"#),
		"Deny",
	),
	// System level: config file only, even for SADM.
	(
		"MG-21",
		"owner-sadm@admin",
		"",
		Call("PUT", "/api/settings/email.template_dir", r#"{"value":"x"}"#),
		"Deny",
	),
	(
		"MG-22",
		"owner-sadm@admin",
		"",
		Call("PUT", "/api/settings/file.sync_max_vis?level=global", r#"{"value":"md"}"#),
		"Allow",
	),
	(
		"MG-23",
		"owner@alice",
		"",
		Call("PUT", "/api/settings/file.sync_max_vis?level=global", r#"{"value":"md"}"#),
		"Deny",
	),
	// After MG-11 set alice's row.
	(
		"MG-24",
		"owner@alice",
		"",
		Call("DELETE", "/api/settings/file.sync_max_vis?level=tenant", ""),
		"Allow",
	),
	(
		"MG-25",
		"stranger@alice",
		"",
		Call("DELETE", "/api/settings/file.sync_max_vis?level=tenant", ""),
		"Deny",
	),
	// A tenant/User key: the account sets it, a stranger does not.
	("MG-529", "owner@alice", "", SET_SHORTCUTS, "Allow"),
	("MG-530", "stranger@alice", "", SET_SHORTCUTS, "Deny"),
	// Admin-level although tenant-scoped: `access` auditing costs the whole node.
	(
		"MG-525",
		"owner@alice",
		"",
		Call("PUT", "/api/settings/audit.tenant_categories", r#"{"value":["sharing"]}"#),
		"Deny",
	),
	// Admin-level settings (Global, or Tenant/Admin): SADM writes them, each at its current
	// default so later rows see no change. Denied subjects: `ADMIN_SETTINGS_DENIED`.
	("MG-536", "owner-sadm@admin", "", SET_PEERS, "Allow"),
	("MG-537", "owner-sadm@admin", "", SET_PUSH_ALLOWED, "Allow"),
	("MG-538", "owner-sadm@admin", "", SET_COMMUNITY, "Allow"),
	("MG-539", "owner-sadm@admin", "", SET_TILES, "Allow"),
	// Back to the default list.
	(
		"MG-540",
		"owner-sadm@admin",
		"",
		Call("DELETE", "/api/settings/map.tile_sources?level=global", ""),
		"Allow",
	),
	("MG-541", "owner-sadm@admin", "", SET_ALERT_EMAIL, "Allow"),
	("MG-542", "owner-sadm@admin", "", SET_REMEMBER, "Allow"),
	("MG-543", "owner-sadm@admin", "", SET_TRASH_DAYS, "Allow"),
	("MG-1126", "owner-sadm@admin", "", SET_CACHE_MB, "Allow"),
	("MG-1130", "owner-sadm@admin", "", SET_CACHE_IDLE, "Allow"),
	// `readable_by_all` keys: any unscoped authenticated caller reads them (a follower or a
	// remote stranger too: instance UI config, not tenant data); scoped and link credentials do
	// not (`READABLE_ALL_DENIED`).
	("MG-544", "follower@alice", "", GET_COMMUNITY, "Allow"),
	("MG-545", "follower@alice", "", GET_TILES, "Allow"),
	("MG-579", "stranger@alice", "", GET_COMMUNITY, "Allow"),
	("MG-580", "stranger@alice", "", GET_TILES, "Allow"),
	// A member's own settings: the member itself, not the community's leaders.
	("MG-26", "m_contributor@club", "", PROF_SETTINGS, "Allow"),
	("MG-27", "owner@club", "", PROF_SETTINGS, "Deny"),
	("MG-28", "m_leader@club", "", PROF_SETTINGS, "Deny"),
	("MG-29", "m_moderator@club", "", PROF_SETTINGS, "Deny"),
	("MG-30", "stranger@club", "", PROF_SETTINGS, "Deny"),
	("MG-31", "m_contributor@club", "", PROF_SETTING_PUT, "Allow"),
	("MG-32", "owner@club", "", PROF_SETTING_PUT, "Deny"),
	("MG-33", "m_leader@club", "", PROF_SETTING_PUT, "Deny"),
	("MG-34", "m_moderator@club", "", PROF_SETTING_PUT, "Deny"),
	("MG-35", "stranger@club", "", PROF_SETTING_PUT, "Deny"),
	// Relationship PATCH: the tenant, or a community's leader.
	("MG-36", "owner@alice", "", PATCH_FOLLOWER, "Allow"),
	("MG-37", "stranger@alice", "", PATCH_FOLLOWER, "Deny"),
	("MG-38", "connected@alice", "", PATCH_FOLLOWER, "Deny"),
	("MG-39", "sharelink-w@alice", "", PATCH_FOLLOWER, "Deny"),
	("MG-40", "m_leader@club", "", Call("PATCH", "/api/profiles/m-follower.test", "{}"), "Allow"),
	(
		"MG-41",
		"m_contributor@club",
		"",
		Call("PATCH", "/api/profiles/m-follower.test", "{}"),
		"Deny",
	),
	// Suspended is set by profile sync only: neither PATCH accepts it, whoever asks.
	(
		"MG-581",
		"owner@alice",
		"",
		Call("PATCH", "/api/profiles/follower.test", r#"{"status":"suspended"}"#),
		"400",
	),
	(
		"MG-582",
		"m_leader@club",
		"",
		Call("PATCH", "/api/admin/profiles/m-follower.test", r#"{"status":"suspended"}"#),
		"400",
	),
	// Token exchange and hat endorsement (both may lift Suspended) authenticate by the PROXY in
	// `token`, never by the caller's bearer: no session, guest, share link or `idp_` key carries
	// one. A valid PROXY needs a remote's key, which a curated row cannot sign; those paths are
	// `suspended_lift_*` in management_flows.
	("MG-583", "stranger@club", "", HAT_ENDORSE_BOGUS, "Deny"),
	("MG-584", "g_read@club", "", HAT_ENDORSE_BOGUS, "Deny"),
	("MG-585", "sharelink-r@club", "", HAT_ENDORSE_BOGUS, "Deny"),
	("MG-586", "idp-mgmt@club", "", HAT_ENDORSE_BOGUS, "Deny"),
	("MG-587", "stranger@club", "", EXCHANGE_BOGUS, "Deny"),
	("MG-588", "g_read@club", "", EXCHANGE_BOGUS, "Deny"),
	("MG-589", "sharelink-r@club", "", EXCHANGE_BOGUS, "Deny"),
	("MG-590", "idp-mgmt@club", "", EXCHANGE_BOGUS, "Deny"),
	// Community creation needs an invite or SADM; refused before any write either way.
	("MG-42", "sharelink-w@alice", "", PUT_COMMUNITY, "Deny"),
	("MG-43", "owner@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	// Refresh: the tenant itself or moderator+ (others 403); an untracked profile is 404.
	("MG-44", "owner@alice", "", REFRESH_UNTRACKED, "Deny"),
	("MG-45", "anon@alice", "", REFRESH_UNTRACKED, "Deny"),
	("MG-953", "stranger@alice", "", REFRESH_UNTRACKED, "Deny"),
	// Tags: the tenant itself or an unscoped holder of a role above follower.
	("MG-46", "stranger@alice", "", TAGS, "Deny"),
	("MG-47", "owner@alice", "", TAGS, "Allow"),
	("MG-48", "anon@alice", "", TAGS, "Deny"),
	("MG-954", "m_contributor@club", "", TAGS, "Allow"),
	("MG-955", "stranger@club", "", TAGS, "Deny"),
	// Tags are the tenant's or a real community role's, not a follower's or an `idp_` key's.
	("MG-965", "follower@alice", "", TAGS, "Deny"),
	("MG-966", "m_follower@club", "", TAGS, "Deny"),
	("MG-967", "idp-mgmt@alice", "", TAGS, "Deny"),
	("MG-968", "idp-key@alice", "", TAGS, "Deny"),
	// Refreshing a tracked profile is the tenant's or a moderator's and above.
	("MG-969", "stranger@alice", "", REFRESH_CONNECTED, "Deny"),
	("MG-970", "follower@alice", "", REFRESH_CONNECTED, "Deny"),
	("MG-971", "m_contributor@club", "", REFRESH_MEMBER, "Deny"),
	("MG-972", "m_moderator@club", "", REFRESH_MEMBER, "Allow*"),
	// Doc formats.
	("MG-49", "owner@alice", "", FORMATS, "Allow"),
	("MG-50", "m_leader@club", "", FORMATS, "Allow"),
	("MG-51", "m_contributor@club", "", FORMATS, "Deny"),
	("MG-52", "stranger@alice", "", FORMATS, "Deny"),
	// The schema ranges alone are public: another node's shell reads them without a credential.
	("MG-1111", "anon@alice", "", DOC_SCHEMAS, "Allow"),
	("MG-1112", "stranger@alice", "", DOC_SCHEMAS, "Allow"),
	("MG-1116", "sharelink-r@alice", "", DOC_SCHEMAS, "Allow"),
	("MG-1117", "follower@alice", "", DOC_SCHEMAS, "Allow"),
	("MG-1118", "m_contributor@club", "", DOC_SCHEMAS, "Allow"),
	("MG-1119", "apikey-dav@alice", "", DOC_SCHEMAS, "Allow"),
	// A refused key is a 401, never a step-down to anonymous.
	("MG-1120", "idp-key@alice", "", DOC_SCHEMAS, "Deny"),
	("MG-1113", "anon@alice", "", FORMATS, "Deny"),
	("MG-53", "owner@alice", "", FORMAT_PUT, "Allow"),
	// Version information is required; only a CRDT format has a schema range.
	("MG-1121", "owner@alice", "", FORMAT_PUT_NO_VERSION, "400"),
	("MG-1122", "owner@alice", "", FORMAT_PUT_NO_STORE, "400"),
	("MG-1123", "owner@alice", "", FORMAT_PUT_CRDT_NO_MAX, "400"),
	("MG-1124", "owner@alice", "", FORMAT_PUT_CRDT_NO_MIN, "400"),
	("MG-1125", "owner@alice", "", FORMAT_PUT_RTDB_RANGE, "400"),
	("MG-54", "m_leader@club", "", FORMAT_PUT, "Deny"),
	("MG-55", "sharelink-w@alice", "", FORMAT_PUT, "Deny"),
	("MG-56", "owner@alice", "", FORMAT_DEL, "Allow"),
	// The `require_leader` group (PIM, push, reindex, sites); a DAV key reaches PIM only.
	("MG-57", "owner@alice", "", ADDR_BOOKS, "Allow"),
	("MG-58", "m_leader@club", "", ADDR_BOOKS, "Allow"),
	("MG-59", "apikey-dav@alice", "", ADDR_BOOKS, "Allow"),
	("MG-60", "m_contributor@club", "", ADDR_BOOKS, "Deny"),
	("MG-61", "stranger@alice", "", ADDR_BOOKS, "Deny"),
	("MG-62", "sharelink-r@alice", "", ADDR_BOOKS, "Deny"),
	("MG-63", "apkg-publish@alice", "", ADDR_BOOKS, "Deny"),
	("MG-64", "owner@alice", "", CALENDARS, "Allow"),
	("MG-65", "m_leader@club", "", CALENDARS, "Allow"),
	("MG-66", "apikey-dav@alice", "", CALENDARS, "Allow"),
	("MG-67", "m_contributor@club", "", CALENDARS, "Deny"),
	("MG-68", "stranger@alice", "", CALENDARS, "Deny"),
	("MG-69", "sharelink-r@alice", "", CALENDARS, "Deny"),
	("MG-70", "apkg-publish@alice", "", CALENDARS, "Deny"),
	("MG-71", "owner@alice", "", SITES, "Allow"),
	("MG-72", "m_leader@club", "", SITES, "Allow"),
	("MG-73", "m_contributor@club", "", SITES, "Deny"),
	("MG-74", "stranger@alice", "", SITES, "Deny"),
	("MG-75", "sharelink-r@alice", "", SITES, "Deny"),
	("MG-76", "apkg-publish@alice", "", SITES, "Deny"),
	("MG-77", "apikey-dav@alice", "", SITES, "Deny"),
	// An empty subscription fails after the gate.
	("MG-78", "owner@alice", "", PUSH_SUB, "Allow*"),
	("MG-79", "m_leader@club", "", PUSH_SUB, "Allow*"),
	("MG-80", "m_contributor@club", "", PUSH_SUB, "Deny"),
	("MG-81", "stranger@alice", "", PUSH_SUB, "Deny"),
	("MG-82", "sharelink-r@alice", "", PUSH_SUB, "Deny"),
	("MG-83", "apkg-publish@alice", "", PUSH_SUB, "Deny"),
	("MG-84", "m_contributor@club", "", REINDEX, "Deny"),
	("MG-85", "stranger@alice", "", REINDEX, "Deny"),
	("MG-86", "sharelink-r@alice", "", REINDEX, "Deny"),
	("MG-87", "apkg-publish@alice", "", REINDEX, "Deny"),
	// The account's own credentials (`require_tenant_self`): not a leader, not scoped.
	("MG-88", "owner@alice", "", API_KEYS, "Allow"),
	("MG-89", "owner@club", "", API_KEYS, "Allow"),
	("MG-90", "apikey-unscoped@alice", "", API_KEYS, "Allow"),
	("MG-91", "m_leader@club", "", API_KEYS, "Deny"),
	("MG-92", "stranger@alice", "", API_KEYS, "Deny"),
	("MG-93", "sharelink-r@alice", "", API_KEYS, "Deny"),
	("MG-94", "owner-scoped-r@alice", "", API_KEYS, "Deny"),
	("MG-95", "apikey-dav@alice", "", API_KEYS, "Deny"),
	// An unscoped key needs re-authentication: never from the key itself (it would renew
	// itself forever), nor from a session without `reauth`. Allow is `api_key_unscoped_lifetime`.
	("MG-573", "apikey-unscoped@alice", "", API_KEY_MINT, "Deny"),
	("MG-574", "owner@alice", "", API_KEY_MINT, "Deny"),
	("MG-575", "idp-key@alice", "", API_KEY_MINT, "Deny"),
	("MG-576", "idp-mgmt@alice", "", API_KEY_MINT, "Deny"),
	("MG-577", "sharelink-r@alice", "", API_KEY_MINT, "Deny"),
	("MG-578", "apikey-dav@alice", "", API_KEY_MINT, "Deny"),
	// Rolling an unscoped key re-authenticates like minting one.
	("MG-1074", "owner@alice", "", API_KEY_ROLL, "Deny"),
	("MG-1075", "apikey-unscoped@alice", "", API_KEY_ROLL, "Deny"),
	("MG-96", "owner@alice", "", WA_REG, "Allow"),
	("MG-97", "owner@club", "", WA_REG, "Allow"),
	("MG-98", "apikey-unscoped@alice", "", WA_REG, "Allow"),
	("MG-99", "m_leader@club", "", WA_REG, "Deny"),
	("MG-100", "stranger@alice", "", WA_REG, "Deny"),
	("MG-101", "sharelink-r@alice", "", WA_REG, "Deny"),
	("MG-102", "owner-scoped-r@alice", "", WA_REG, "Deny"),
	("MG-103", "apikey-dav@alice", "", WA_REG, "Deny"),
	// Session helpers: any session, not a scoped one.
	("MG-104", "stranger@alice", "", PROXY_TOKEN, "Allow"),
	("MG-105", "owner@alice", "", PROXY_TOKEN, "Allow"),
	("MG-106", "owner-scoped-r@alice", "", PROXY_TOKEN, "Deny"),
	("MG-107", "anon@alice", "", PROXY_TOKEN, "Deny"),
	("MG-108", "stranger@alice", "", VAPID, "Allow"),
	("MG-109", "owner@alice", "", VAPID, "Allow"),
	("MG-110", "anon@alice", "", VAPID, "Deny"),
	// IdP management with `idp.enabled` off: even the owner gets 404. The enabled state is
	// `management_flows::idp_management`.
	("MG-111", "owner@alice", "", IDP_IDENTITIES, "Deny"),
	("MG-112", "anon@alice", "", IDP_IDENTITIES, "Deny"),
	("MG-113", "sharelink-r@alice", "", IDP_IDENTITIES, "Deny"),
	// A file's shares: listed from Write, created from Admin.
	("MG-114", "g_write@alice", "tenant-blob-d-active@alice", SHARES_GET, "Allow"),
	("MG-115", "g_admin@alice", "tenant-blob-d-active@alice", SHARES_GET, "Allow"),
	("MG-116", "g_read@alice", "tenant-blob-d-active@alice", SHARES_GET, "Deny"),
	("MG-117", "stranger@alice", "tenant-blob-d-active@alice", SHARES_GET, "Deny"),
	("MG-118", "g_admin@alice", "tenant-blob-d-active@alice", SHARES_POST, "Allow"),
	("MG-119", "g_write@alice", "tenant-blob-d-active@alice", SHARES_POST, "Deny"),
	("MG-120", "g_read@alice", "tenant-blob-d-active@alice", SHARES_POST, "Deny"),
	// Untagging needs Write (FC-10 for tagging).
	("MG-121", "g_comment@alice", "tenant-blob-d-active@alice", UNTAG, "Deny"),
	("MG-122", "stranger@alice", "tenant-blob-d-active@alice", UNTAG, "Deny"),
	// Refs: a share link is the tenant's to mint; `welcome` is SADM's.
	("MG-123", "owner@alice", "", REF_SHARE, "Allow"),
	("MG-124", "g_write@alice", "", REF_SHARE, "Deny"),
	("MG-125", "sharelink-w@alice", "", REF_SHARE, "Deny"),
	("MG-126", "owner@alice", "", REF_WELCOME, "Deny"),
	("MG-127", "stranger@alice", "", REF_DEL, "Deny"),
	// Pinned: an anonymous ref read is reduced, an authenticated one gets full details.
	("MG-128", "anon@alice", "", REF_FIELDS, "Clean"),
	("MG-129", "stranger@alice", "", REF_FIELDS, "Leak:resourceId"),
	// `/api/me` writes edit the tenant's record: its owner or an unscoped community leader.
	("MG-130", "owner@alice", "", ME_PATCH, "Allow"),
	("MG-131", "owner@club", "", ME_PATCH, "Allow"),
	("MG-132", "m_leader@club", "", ME_PATCH, "Allow"),
	("MG-133", "stranger@alice", "", ME_PATCH, "Deny"),
	("MG-134", "follower@alice", "", ME_PATCH, "Deny"),
	("MG-135", "connected@alice", "", ME_PATCH, "Deny"),
	("MG-136", "m_contributor@club", "", ME_PATCH, "Deny"),
	("MG-137", "hatted@club", "", ME_PATCH, "Deny"),
	("MG-138", "sharelink-w@alice", "", ME_PATCH, "Deny"),
	("MG-139", "owner-scoped-w@alice", "", ME_PATCH, "Deny"),
	("MG-140", "idp-mgmt@alice", "", ME_PATCH, "Deny"),
	("MG-141", "anon@alice", "", ME_PATCH, "Deny"),
	// An empty image is refused after the gate (400).
	("MG-142", "owner@alice", "", ME_IMAGE, "Allow*"),
	("MG-143", "m_leader@club", "", ME_IMAGE, "Allow*"),
	("MG-144", "m_contributor@club", "", ME_IMAGE, "Deny"),
	("MG-145", "stranger@alice", "", ME_IMAGE, "Deny"),
	("MG-146", "sharelink-w@alice", "", ME_IMAGE, "Deny"),
	("MG-147", "idp-mgmt@alice", "", ME_IMAGE, "Deny"),
	("MG-148", "apkg-publish@alice", "", ME_IMAGE, "Deny"),
	("MG-149", "follower@alice", "", ME_IMAGE, "Deny"),
	("MG-150", "anon@alice", "", ME_IMAGE, "Deny"),
	("MG-151", "owner@alice", "", ME_COVER, "Allow*"),
	("MG-152", "m_leader@club", "", ME_COVER, "Allow*"),
	("MG-153", "m_contributor@club", "", ME_COVER, "Deny"),
	("MG-154", "stranger@alice", "", ME_COVER, "Deny"),
	("MG-155", "sharelink-w@alice", "", ME_COVER, "Deny"),
	("MG-156", "idp-mgmt@alice", "", ME_COVER, "Deny"),
	("MG-157", "apkg-publish@alice", "", ME_COVER, "Deny"),
	("MG-158", "follower@alice", "", ME_COVER, "Deny"),
	("MG-159", "anon@alice", "", ME_COVER, "Deny"),
	// The tenant's IdP status: the account itself or an unscoped leader.
	("MG-160", "owner@alice", "", IDP_STATUS, "Allow*"),
	("MG-161", "sharelink-r@alice", "", IDP_STATUS, "Deny"),
	("MG-162", "m_contributor@club", "", IDP_STATUS, "Deny"),
	("MG-163", "m_leader@club", "", IDP_STATUS, "Allow*"),
	("MG-164", "stranger@alice", "", IDP_STATUS, "Deny"),
	("MG-165", "follower@alice", "", IDP_STATUS, "Deny"),
	("MG-166", "idp-mgmt@alice", "", IDP_STATUS, "Deny"),
	("MG-167", "apkg-publish@alice", "", IDP_STATUS, "Deny"),
	("MG-168", "anon@alice", "", IDP_STATUS, "Deny"),
	("MG-169", "g_read@alice", "", IDP_STATUS, "Deny"),
	// Resending the IdP activation mail: same gate; without an IdP it fails after the gate.
	("MG-170", "owner@alice", "", IDP_RESEND, "Allow*"),
	("MG-171", "m_contributor@club", "", IDP_RESEND, "Deny"),
	("MG-172", "stranger@alice", "", IDP_RESEND, "Deny"),
	("MG-173", "sharelink-w@alice", "", IDP_RESEND, "Deny"),
	("MG-174", "idp-mgmt@alice", "", IDP_RESEND, "Deny"),
	("MG-175", "anon@alice", "", IDP_RESEND, "Deny"),
	// App management: an unscoped leader; `apkg:publish` publishes, it does not install.
	("MG-176", "owner@alice", "", APPS_INSTALLED, "Allow"),
	("MG-177", "m_leader@club", "", APPS_INSTALLED, "Allow"),
	("MG-178", "m_contributor@club", "", APPS_INSTALLED, "Deny"),
	("MG-179", "m_moderator@club", "", APPS_INSTALLED, "Deny"),
	("MG-180", "stranger@club", "", APPS_INSTALLED, "Deny"),
	("MG-181", "apkg-publish@alice", "", APPS_INSTALLED, "Deny"),
	("MG-182", "sharelink-w@alice", "", APPS_INSTALLED, "Deny"),
	("MG-183", "anon@alice", "", APPS_INSTALLED, "Deny"),
	// An empty install request fails after the gate.
	("MG-184", "owner@alice", "", APPS_INSTALL, "Allow*"),
	("MG-185", "m_contributor@club", "", APPS_INSTALL, "Deny"),
	("MG-186", "apkg-publish@alice", "", APPS_INSTALL, "Deny"),
	// Signed as the tenant: an APRV is moderator+, a follow or connection request leader+.
	("MG-187", "m_contributor@club", APRV_TARGET, APRV, "Deny"),
	("MG-188", "m_contributor@club", "", FLLW_NOBODY, "Deny"),
	("MG-189", "m_contributor@club", "", CONN_NOBODY, "Deny"),
	("MG-190", "m_contributor@club", "", CONN_UPD_NOBODY, "Deny"),
	("MG-191", "hatted@club", APRV_TARGET, APRV, "Deny"),
	("MG-192", "hatted@club", "", FLLW_NOBODY, "Deny"),
	("MG-193", "m_moderator@club", APRV_TARGET, APRV, "Allow*"),
	("MG-194", "m_moderator@club", "", FLLW_NOBODY, "Deny"),
	("MG-195", "m_moderator@club", "", CONN_NOBODY, "Deny"),
	("MG-196", "m_moderator@club", "", CONN_UPD_NOBODY, "Deny"),
	("MG-197", "m_leader@club", APRV_TARGET, APRV, "Allow*"),
	("MG-198", "m_leader@club", "", FLLW_NOBODY, "Allow*"),
	("MG-199", "m_leader@club", "", CONN_NOBODY, "Allow*"),
	("MG-200", "owner@alice", "", FLLW_NOBODY, "Allow*"),
	// A draft goes through the same gate.
	("MG-201", "m_contributor@club", APRV_TARGET, APRV_DRAFT, "Deny"),
	// `/api/profiles/batch` skips the scope gate (public data only), never validity.
	// Also the shadowing pin: literal /profiles/batch beats /profiles/{idTag}.
	("MG-202", "sharelink-r@alice", "", BATCH, "Allow"),
	("MG-203", "apkg-publish@alice", "", BATCH, "Allow"),
	("MG-204", "apikey-dav@alice", "", BATCH, "Allow"),
	("MG-205", "owner@alice", "", BATCH, "Allow"),
	("MG-206", "anon@alice", "", BATCH, "Deny"),
	("MG-207", "tampered@alice", "", BATCH, "Deny"),
	("MG-208", "expired@alice", "", BATCH, "Deny"),
	("MG-209", "xtenant-replay@alice", "", BATCH, "Deny"),
	("MG-210", "wrong-iss@alice", "", BATCH, "Deny"),
	("MG-211", "idp-mgmt@alice", "", BATCH, "Deny"),
	("MG-212", "apikey-xtenant@club", "", BATCH, "Deny"),
	("MG-213", "sharelink-r@alice", "", Fields(BATCH_URI, PROFILE_PRIVATE), "Clean"),
	// The two admin listings for the credentials [`ADMIN_DENIED`] adds to MG-01..10.
	("MG-225a", "owner-scoped-r@alice", "", ADMIN_TENANTS, "Deny"),
	("MG-225b", "sadm-scoped@admin", "", ADMIN_TENANTS, "Deny"),
	("MG-226a", "owner-scoped-r@alice", "", ADMIN_PROXY, "Deny"),
	("MG-226b", "sadm-scoped@admin", "", ADMIN_PROXY, "Deny"),
	// MG-227..231 retired: `/api/settings` has no `?tenant=`, it acts on the caller's own tenant.
	// The raw global row of a Global-scoped key, and any global listing, are SADM's.
	("MG-232", "owner@alice", "", Get("/api/settings/backup.keep?level=global"), "Deny"),
	("MG-233", "owner@alice", "", Get("/api/settings?prefix=file&level=global"), "Deny"),
	// Clearing a row needs the key's write level: Admin is SADM's, System nobody's.
	(
		"MG-234",
		"owner@alice",
		"",
		Call("DELETE", "/api/settings/federation.history_sync.since_days?level=tenant", ""),
		"Deny",
	),
	(
		"MG-235",
		"owner-sadm@admin",
		"",
		Call("DELETE", "/api/settings/email.template_dir?level=global", ""),
		"Deny",
	),
	// A member's own settings need a role above `follower`; a hat's mapped role is one.
	("MG-236", "m_follower@club", "", Get("/api/profiles/m-follower.test/settings"), "Deny"),
	("MG-237", "hatted@club", "", Get("/api/profiles/hatted.test/settings"), "Allow"),
	// `apkg:publish` creates APKG actions and uploads packages, nothing else.
	("MG-238", "apkg-publish@alice", "", POST_ZQM, "Deny"),
	(
		"MG-239",
		"apkg-publish@alice",
		"",
		Call("POST", "/api/actions", r#"{"type":"APKG"}"#),
		"Allow*",
	),
	// A parent needs Write through the caller's own grant; the scope holds none on files.
	(
		"MG-240",
		"apkg-publish@alice",
		"folder@alice",
		Call("POST", "/api/uploads/apkg?name=zqm.apkg&parentId={obj}", ""),
		"Deny",
	),
	// A federated proxy token is the tenant vouching: owner or leader; a bad hat is refused.
	("MG-241", "stranger@alice", "", PROXY_TO_PEER, "Deny"),
	("MG-242", "m_contributor@club", "", PROXY_TO_PEER, "Deny"),
	(
		"MG-243",
		"owner@alice",
		"",
		Call("POST", "/api/auth/proxy-token", r#"{"hat":"!!bad"}"#),
		"400",
	),
	// A DAV key reaches its own capability only: read-only CardDAV writes and reads no calendar.
	("MG-244", "apikey-carddav-r@alice", "", Call("POST", "/api/address-books", "{}"), "Deny"),
	("MG-245", "apikey-carddav-r@alice", "", CALENDARS, "Deny"),
	("MG-246", "apikey-dav@alice", "", Get("/api/contacts"), "Allow"),
	// Writes to the account's own credentials (MG-88..103 for reads).
	("MG-247", "m_leader@club", "", Call("POST", "/api/auth/api-keys", "{}"), "Deny"),
	// Vacuous: no passkey is seeded, so a missing-row 404 passes as Deny too.
	("MG-248", "m_leader@club", "", Call("DELETE", "/api/auth/passkeys/zqm", ""), "Deny"),
	// Only `share.file` is a client's to mint; every other type is SADM's.
	("MG-249", "m_leader@club", "", Call("POST", "/api/refs", r#"{"type":"password"}"#), "Deny"),
	("MG-250", "owner@alice", "", REF_REGISTER, "Deny"),
	("MG-251", "owner-sadm@admin", "", REF_REGISTER, "Allow*"),
	(
		"MG-252",
		"stranger@alice",
		"",
		Call("PATCH", "/api/refs/{ref:zqref-alice-r}", r#"{"description":"zqm"}"#),
		"Deny",
	),
	// Session helpers: a password change verifies the caller's own account; onboarding accepts
	// only the caller's tenant's welcome ref (`zqref-club-welcome`, seeded on club).
	(
		"MG-253",
		"stranger@alice",
		"",
		Call(
			"POST",
			"/api/auth/password",
			r#"{"currentPassword":"zqm-cur-0","newPassword":"zqm-new-0000"}"#,
		),
		"Deny",
	),
	(
		"MG-254",
		"owner@alice",
		"",
		Call("POST", "/api/onboarding/complete", r#"{"refId":"zqref-club-welcome"}"#),
		"Deny",
	),
	// Doc formats are the tenant account's; a claim another app holds (`zqm/held`, seeded on
	// both tenants) is not the owner's to take.
	("MG-255", "m_leader@club", "", FORMAT_HELD_DEL, "Deny"),
	("MG-256", "stranger@alice", "", FORMAT_HELD_DEL, "Deny"),
	(
		"MG-257",
		"owner@alice",
		"",
		Call(
			"PUT",
			"/api/doc-formats/zqm%2Fheld",
			r#"{"publisherIdTag":"zqm.test","appName":"zqm","formatVersion":1000000,"storeType":"RTDB"}"#,
		),
		"Deny",
	),
	("MG-258", "owner@alice", "", REINDEX, "Allow*"),
	("MG-259", "m_leader@club", "", REINDEX, "Allow*"),
	("MG-260", "sharelink-r@alice", "", TAGS, "Deny"),
	// `/api/me/full` sections by tier: `zqmconn` is seeded `connected`.
	("MG-261", "anon@alice", "", ME_FULL, "Clean"),
	("MG-262", "stranger@alice", "", ME_FULL, "Clean"),
	("MG-263", "connected@alice", "", ME_FULL, "Leak:extra.zqmconn"),
	("MG-264", "owner@alice", "", ME_FULL, "Leak:extra.zqmconn"),
	// The installed-app listing needs auth; non-admins get name/publisher/version only.
	("MG-265", "anon@alice", "", Get("/api/apps"), "Deny"),
	("MG-956", "owner@alice", "", Get("/api/apps"), "Allow"),
	("MG-957", "stranger@alice", "", Get("/api/apps"), "Allow"),
	// Ref edits and revocation: the named file's share managers (MG-252 for a stranger).
	("MG-266", "g_write@alice", "", REF_PATCH_W, "Deny"),
	("MG-267", "sharelink-w@alice", "", REF_PATCH_W, "Deny"),
	(
		"MG-268",
		"owner@alice",
		"",
		Call("PATCH", "/api/refs/{ref:zqref-alice-r}", r#"{"accessLevel":"admin"}"#),
		"400",
	),
	("MG-269", "g_write@alice", "", REF_DEL, "Deny"),
	("MG-270", "sharelink-w@alice", "", REF_DEL, "Deny"),
	("MG-271", "owner-scoped-w@alice", "", REF_DEL, "Deny"),
	("MG-272", "owner@alice", "", Call("DELETE", "/api/refs/{ref:zqref-alice-del}", ""), "Allow"),
	// Minting a link is re-sharing: a leader on a local community row, never on a mirror.
	("MG-273", "m_leader@club", "memberowned-blob-d-active@club", REF_SHARE_OBJ, "Allow"),
	("MG-274", "m_leader@club", "mirroredplacer-blob-p-active@club", REF_SHARE_OBJ, "Deny"),
	("MG-275", "sharelink-a@alice", "root@alice", REF_SHARE_OBJ, "Deny"),
	(
		"MG-276",
		"owner@alice",
		"",
		Call(
			"POST",
			"/api/refs",
			r#"{"type":"share.file","resourceId":"f1~zqm-alice-tenant-blob-d-active","accessLevel":"admin"}"#,
		),
		"400",
	),
	// A share link is no account ref: nothing to re-send.
	("MG-277", "anon@alice", "", Call("POST", "/api/refs/zqref-alice-r/idp/resend", ""), "400"),
	// Creating a file's shares: its managers; a scoped credential never; `A` is for users only.
	("MG-278", "sharelink-a@alice", "root@alice", Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	("MG-279", "owner-scoped-w@alice", "root@alice", Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	(
		"MG-280",
		"m_leader@club",
		"memberowned-blob-d-active@club",
		Call("POST", SHARES_OBJ, SHARE_U),
		"Allow",
	),
	(
		"MG-281",
		"m_leader@club",
		"mirroredplacer-blob-p-active@club",
		Call("POST", SHARES_OBJ, SHARE_U),
		"Deny",
	),
	(
		"MG-282",
		"m_contributor@club",
		"memberowned-blob-d-active@club",
		Call(
			"POST",
			SHARES_OBJ,
			r#"{"subjectType":"user","subjectId":"zqm-c.test","permission":"read"}"#,
		),
		"Allow",
	),
	(
		"MG-283",
		"owner@alice",
		"tenant-blob-d-active@alice",
		Call(
			"POST",
			SHARES_OBJ,
			r#"{"subjectType":"link","subjectId":"zqm","permission":"admin"}"#,
		),
		"400",
	),
	(
		"MG-284",
		"owner@alice",
		"tenant-blob-d-active@alice",
		Call(
			"POST",
			SHARES_OBJ,
			r#"{"subjectType":"file","subjectId":"f1~zqm-alice-tenant-crdt-d-active","permission":"admin"}"#,
		),
		"400",
	),
	// A BLOB upload needs create rights and Write on its parent, inside a scope's tree, into an
	// enterable room, never under the trash.
	("MG-285", "stranger@club", "folder@club", FileUpload, "Deny"),
	("MG-286", "m_supporter@club", "folder@club", FileUpload, "Deny"),
	("MG-287", "m_contributor@club", "folder@club", FileUpload, "Allow"),
	("MG-288", "sharelink-w@alice", "folder@alice", FileUpload, "Deny"),
	(
		"MG-289",
		"m_moderator@club",
		"",
		Call("POST", "/api/uploads/standard?name=zqm-chan.txt&channel=@club.test~closed-w", "zqm"),
		"Deny",
	),
	("MG-290", "owner@alice", "folder-blob-p-trashed@alice", FileUpload, "Deny"),
	// A scope's write is the document's, not the record's: no delete, no restore.
	("MG-291", "sharelink-w@alice", "root@alice", FileDelete, "Deny"),
	// An app doc token never trashes its own doc: a doc root has no "inside".
	("MG-292", "owner-scoped-w@alice", "root@alice", FileDelete, "Deny"),
	("MG-293", "owner-scoped-w@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	// Posting as the tenant: its unscoped account; no link, capability key or `idp_` key
	// (`apkg:publish`: MG-238).
	("MG-294", "apikey-unscoped@alice", "", POST_ZQM, "Allow*"),
	("MG-295", "sharelink-w@alice", "", POST_ZQM, "Deny"),
	("MG-296", "apikey-dav@alice", "", POST_ZQM, "Deny"),
	("MG-297", "idp-key@alice", "", POST_ZQM, "Deny"),
	("MG-298", "idp-mgmt@alice", "", POST_ZQM, "Deny"),
	// A community invitation is a moderator's; its revocation the inviter's or a moderator's;
	// an unknown subtype is refused as unsupported (422).
	("MG-299", "m_contributor@club", "", INVT_CLUB, "Deny"),
	// `zqm-invitee.test` is unknown to club and INVT is not `allow_unknown`: 400 past the gate
	// (`task.rs` outbound `allow_unknown`); AC-87 is the live Allow.
	("MG-300", "m_moderator@club", "", INVT_CLUB, "400"),
	(
		"MG-301",
		"m_contributor@club",
		"",
		Call(
			"POST",
			"/api/actions",
			r#"{"type":"INVT:DEL","subject":"@club.test","audienceTag":"zqm-invitee.test"}"#,
		),
		"Deny",
	),
	(
		"MG-302",
		"m_moderator@club",
		"",
		Call(
			"POST",
			"/api/actions",
			r#"{"type":"INVT:FOO","subject":"@club.test","audienceTag":"zqm-invitee.test"}"#,
		),
		"422",
	),
	// Pinned, open gap: a bearer in `?token=` is accepted on every authenticated route.
	("MG-303", "owner@alice", "", GetQ("/api/settings"), "Allow"),
	// A non-Bearer `Authorization` is refused where auth is required, and is no credential at
	// all where it is optional (an anonymous listing).
	("MG-304", "anon@alice", "", CallBasic("GET", "/api/settings", ""), "Deny"),
	("MG-305", "anon@alice", "", CallBasic("GET", "/api/files", ""), "Allow"),
	// Accepting a join request is a moderator's, in either subtype form; a removal in the
	// `subType` form meets the same hierarchy guard. Refused before any target lookup.
	("MG-306", "m_contributor@club", "", CONN_ACC_NOBODY, "Deny"),
	(
		"MG-307",
		"m_contributor@club",
		"",
		Call(
			"POST",
			"/api/actions",
			r#"{"type":"CONN","subType":"DEL","audienceTag":"zqm-nobody.test"}"#,
		),
		"Deny",
	),
	// A welcome ref is bound to its own tenant's host (`zqref-alice-welcome`, seeded by the
	// layer): alice is not IdP-gated, so on her host status is a synthetic 200 and resend 400.
	("MG-308", "anon@club", "", REF_IDP_STATUS, "Deny"),
	("MG-309", "anon@club", "", REF_IDP_RESEND, "Deny"),
	("MG-310", "anon@alice", "", REF_IDP_STATUS, "Allow"),
	("MG-311", "anon@alice", "", REF_IDP_RESEND, "400"),
	(
		"MG-312",
		"anon@club",
		"",
		Call(
			"POST",
			"/api/auth/password/set",
			r#"{"refId":"zqref-alice-welcome","newPassword":"zqm-new-0000"}"#,
		),
		"Deny",
	),
	// SADM reads the admin surface it alone may change (MG-214..224 deny it to everyone else).
	("MG-313", "owner-sadm@admin", "", Get("/api/admin/certificates"), "Allow"),
	("MG-314", "owner-sadm@admin", "", Get("/api/admin/proxy-sites/1"), "Allow"),
	// The account's own credentials: a leader never manages its community's keys or passkeys
	// (MG-247 for creating one); the owner reads its own (MG-315..320 deny the rest).
	("MG-321", "m_leader@club", "", Get("/api/auth/api-keys/6"), "Deny"),
	(
		"MG-322",
		"m_leader@club",
		"",
		Call("PATCH", "/api/auth/api-keys/6", r#"{"name":"zqm"}"#),
		"Deny",
	),
	("MG-323", "m_leader@club", "", Call("DELETE", "/api/auth/api-keys/6", ""), "Deny"),
	("MG-324", "m_leader@club", "", Call("POST", "/api/auth/passkeys", "{}"), "Deny"),
	("MG-325", "m_leader@club", "", Call("POST", "/api/auth/passkeys/challenge", "{}"), "Deny"),
	("MG-326", "owner@alice", "", Get("/api/auth/api-keys/1"), "Allow"),
	// A registration challenge needs a fresh re-auth proof; `{}` carries none.
	("MG-327", "owner@alice", "", Call("POST", "/api/auth/passkeys/challenge", "{}"), "Deny"),
	// With a proof it is served; the password mirrors `fixture::PASSWORD`.
	(
		"MG-973",
		"owner@alice",
		"",
		Call("POST", "/api/auth/passkeys/challenge", r#"{"reauth":{"password":"matrix-pass-0"}}"#),
		"Allow",
	),
	(
		"MG-974",
		"owner@alice",
		"",
		Call("POST", "/api/auth/passkeys/challenge", r#"{"reauth":{"password":"wrong-pass"}}"#),
		"Deny",
	),
	("MG-328", "owner@club", "", Get("/api/auth/api-keys/6"), "Allow"),
	// More of the `require_leader` group. The layer runs before the handler: a contributor's
	// 403 against the leader's 400 on a non-numeric id is not a missing-row 404.
	("MG-329", "m_contributor@club", "", SITES_PATCH, "Deny"),
	("MG-330", "m_leader@club", "", SITES_PATCH, "Allow*"),
	("MG-331", "m_contributor@club", "", Get("/api/site/pages"), "Deny"),
	("MG-332", "m_leader@club", "", Get("/api/site/pages"), "Allow*"),
	("MG-333", "m_contributor@club", "", SITES_PUBLISH, "Deny"),
	("MG-334", "m_leader@club", "", SITES_PUBLISH, "Allow*"),
	("MG-335", "m_contributor@club", "", AB_PATCH, "Deny"),
	("MG-336", "m_leader@club", "", AB_PATCH, "400"),
	("MG-337", "m_contributor@club", "", CAL_PATCH, "Deny"),
	("MG-338", "m_leader@club", "", CAL_PATCH, "400"),
	("MG-339", "m_contributor@club", "", PUSH_SUB_DEL, "Deny"),
	("MG-340", "m_leader@club", "", PUSH_SUB_DEL, "400"),
	("MG-341", "m_contributor@club", "", Get("/api/contacts"), "Deny"),
	("MG-342", "stranger@alice", "", Get("/api/contacts"), "Deny"),
	// A member's single setting, as MG-26..35 (after MG-31 wrote it); SADM has no power over
	// another identity's settings.
	("MG-343", "m_contributor@club", "", PROF_SETTING_GET, "Allow"),
	("MG-344", "m_moderator@club", "", PROF_SETTING_GET, "Deny"),
	("MG-345", "m_follower@club", "", PROF_SETTING_GET, "Deny"),
	(
		"MG-346",
		"owner-sadm@admin",
		"",
		Call("PUT", "/api/profiles/zqm-sadm.test/settings/zqm.k", r#"{"value":1}"#),
		"Deny",
	),
	("MG-347", "owner-sadm@admin", "", Get("/api/profiles/zqm-sadm.test/settings/zqm.k"), "Deny"),
	(
		"MG-348",
		"owner-scoped-w@alice",
		"",
		Call("DELETE", "/api/settings/file.sync_max_vis?level=tenant", ""),
		"Deny",
	),
	// Shares and refs need an authenticated manager; the owner edits a ref of its own.
	("MG-349", "anon@alice", "tenant-blob-d-active@alice", SHARES_POST, "Deny"),
	(
		"MG-350",
		"owner@alice",
		"",
		Call("PATCH", "/api/refs/{ref:zqref-alice-patch}", r#"{"description":"zqm"}"#),
		"Allow",
	),
	("MG-351", "anon@alice", "", REF_DEL, "Deny"),
	// `/api/me/full`: a link or a follower sees no owner-tier section (MG-261..264).
	("MG-352", "sharelink-r@alice", "", ME_FULL, "Clean"),
	("MG-353", "follower@alice", "", ME_FULL, "Clean"),
	// A CONN with an empty or unknown subtype is refused as unsupported (422) for every role,
	// before the permission gate.
	("MG-354", "m_contributor@club", "", CONN_EMPTY_SUB, "422"),
	("MG-355", "m_contributor@club", "", CONN_XYZ_SUB, "422"),
	("MG-356", "m_moderator@club", "", CONN_EMPTY_SUB, "422"),
	("MG-357", "m_moderator@club", "", CONN_XYZ_SUB, "422"),
	("MG-358", "m_leader@club", "", CONN_EMPTY_SUB, "422"),
	("MG-359", "m_leader@club", "", CONN_XYZ_SUB, "422"),
	// The subtype in `type` and in `subType` must agree; the gate reads one, the pipeline both.
	(
		"MG-360",
		"m_leader@club",
		"",
		Call(
			"POST",
			"/api/actions",
			r#"{"type":"CONN:DEL","subType":"ACC","audienceTag":"zqm-nobody.test"}"#,
		),
		"400",
	),
	// DAV takes a `cl_` key as the Basic password, on its own tenant only.
	("MG-361", "apikey-dav@alice", "", CallBasic("GET", DAV_PRINCIPAL, ""), "Allow*"),
	("MG-362", "apikey-xtenant@club", "", CallBasic("GET", DAV_PRINCIPAL, ""), "Deny"),
	("MG-363", "apikey-dav@club", "", CallBasic("GET", DAV_PRINCIPAL, ""), "Deny"),
	// Past the gate: SADM creating a profile of an unknown type is a validation error.
	("MG-364", "owner-sadm@admin", "", PUT_ZQM_TYPE, "400"),
	("MG-365", "owner@alice", "cur-tag-gwrite@alice", Call("DELETE", UNTAG_OBJ, ""), "Allow"),
	("MG-366", "owner@alice", "", REFRESH_CONNECTED, "Allow*"),
	// A proxy token to another node is the account's or a leader's.
	("MG-367", "owner@alice", "", PROXY_TO_PEER, "Allow*"),
	("MG-368", "m_leader@club", "", PROXY_TO_PEER, "Allow*"),
	("MG-369", "m_contributor@club", "", PROXY_TO_PEER, "Deny"),
	// A read capability writes nothing.
	("MG-370", "apikey-carddav-r@alice", "", AB_CONTACT_POST, "Deny"),
	("MG-371", "apikey-dav@alice", "", CAL_OBJECT_POST, "Deny"),
	// Site mounts and rollback are a leader's.
	("MG-372", "m_contributor@club", "", SITE_MOUNT, "Deny"),
	("MG-373", "m_contributor@club", "", SITE_UNMOUNT, "Deny"),
	("MG-374", "m_contributor@club", "", SITE_ROLLBACK, "Deny"),
	("MG-375", "m_leader@club", "", SITE_MOUNT, "Allow*"),
	// No `zqm` site doc: past the gate a 404 (a gate refusal is 403).
	("MG-376", "m_leader@club", "", SITE_UNMOUNT, "404"),
	("MG-377", "m_leader@club", "", SITE_ROLLBACK, "Allow*"),
	// Revoking a welcome ref is the tenant's (the Deny runs first, so the Allow is real).
	("MG-378", "m_leader@club", "", REF_WELCOME2_DEL, "Deny"),
	("MG-379", "owner@club", "", REF_WELCOME2_DEL, "Allow"),
	// A registration ref is SADM's to edit.
	("MG-380", "owner@alice", "", REF_REGISTER_PATCH, "Deny"),
	// A CONN addressed to the community itself is no relationship: refused in either form.
	(
		"MG-389",
		"m_contributor@club",
		"",
		Call("POST", "/api/actions", r#"{"type":"CONN:DEL","audienceTag":"club.test"}"#),
		"400",
	),
	(
		"MG-390",
		"m_contributor@club",
		"",
		Call(
			"POST",
			"/api/actions",
			r#"{"type":"CONN","subType":"DEL","audienceTag":"club.test"}"#,
		),
		"400",
	),
	// PIM by id (seeded by `seed_pim`): the owner reads; a DAV key reaches its own capability.
	("MG-415", "owner@alice", "", Get("/api/calendars/1"), "Allow"),
	("MG-416", "owner@alice", "", Get("/api/calendars/1/objects"), "Allow"),
	("MG-417", "owner@alice", "", Get(CAL_EV1), "Allow"),
	("MG-418", "owner@alice", "", Get(CAL_EXCS), "Allow"),
	("MG-419", "owner@alice", "", Get(CAL_EXC), "Allow"),
	("MG-420", "owner@alice", "", Get("/api/address-books/1/contacts"), "Allow"),
	("MG-421", "owner@alice", "", Get(AB_C1), "Allow"),
	("MG-422", "apikey-dav@alice", "", Get(CAL_EV1), "Allow"),
	("MG-423", "apikey-dav@alice", "", Call("PUT", CAL_EV1, "{}"), "Deny"),
	("MG-424", "apikey-carddav-r@alice", "", Get(AB_C1), "Allow"),
	("MG-425", "apikey-dav-rw@alice", "", CAL_OBJECT_POST_1, "Allow*"),
	("MG-426", "apikey-carddav-r@alice", "", Call("DELETE", AB_C1, ""), "Deny"),
	// A community's PIM is its leaders'.
	("MG-427", "m_leader@club", "", Get("/api/calendars/2"), "Allow"),
	("MG-428", "m_contributor@club", "", Get("/api/calendars/2"), "Deny"),
	("MG-429", "m_leader@club", "", Get("/api/address-books/2/contacts"), "Allow"),
	("MG-430", "m_contributor@club", "", Get("/api/address-books/2/contacts"), "Deny"),
	// Another tenant's id, or a row of another collection: 404 (the SQL is scoped by tenant
	// and collection).
	("MG-431", "owner@alice", "", Get("/api/calendars/2"), "Deny"),
	("MG-432", "owner@alice", "", Get("/api/calendars/3/objects/zqm-ev1"), "Deny"),
	("MG-433", "owner@alice", "", Get("/api/address-books/3/contacts/zqm-c1"), "Deny"),
	("MG-434", "owner@alice", "", Get("/api/address-books/2/contacts/zqm-c1club"), "Deny"),
	("MG-435", "owner@alice", "", Get(CAL3_EXC), "Deny"),
	("MG-436", "owner@alice", "", Call("DELETE", CAL3_EXC, ""), "Deny"),
	("MG-437", "owner@alice", "", Call("POST", "/api/address-books/2/import", ""), "Deny"),
	// DAV collections and resources: a `cl_` key's own capability, on its own tenant.
	("MG-438", "apikey-dav@alice", "", CallBasic("PROPFIND", DAV_AB, ""), "Allow*"),
	("MG-439", "apikey-dav@alice", "", CallBasic("PROPFIND", DAV_CAL, ""), "Allow*"),
	("MG-440", "apikey-dav@alice", "", CallBasic("GET", DAV_C1, ""), "Allow*"),
	("MG-441", "apikey-dav@alice", "", CallBasic("GET", DAV_EV1, ""), "Allow*"),
	("MG-442", "apikey-carddav-r@alice", "", CallBasic("PROPFIND", DAV_CAL, ""), "Deny"),
	("MG-443", "apikey-carddav-r@alice", "", CallBasic("PROPFIND", DAV_AB_ZQM, ""), "Allow*"),
	("MG-444", "apikey-dav@alice", "", CallBasic("PUT", DAV_C1, VCARD), "Deny"),
	("MG-445", "apikey-dav@alice", "", CallBasic("DELETE", DAV_EV1, ""), "Deny"),
	(
		"MG-446",
		"apikey-dav@alice",
		"",
		CallBasic("MKCOL", "/dav/addressbooks/zqm-new/", ""),
		"Deny",
	),
	(
		"MG-447",
		"apikey-dav@alice",
		"",
		CallBasic("MKCALENDAR", "/dav/calendars/zqm-new/", ""),
		"Deny",
	),
	("MG-448", "apikey-dav-rw@alice", "", CallBasic("PUT", DAV_NEW_VCF, VCARD), "Allow*"),
	// An empty scope reaches no DAV path; an expired key, a key off its tenant, a session
	// bearer and no credential are refused.
	("MG-449", "apikey-unscoped@club", "", CallBasic("GET", DAV_PRINCIPAL, ""), "Deny"),
	("MG-450", "apikey-expired@alice", "", CallBasic("GET", DAV_PRINCIPAL, ""), "Deny"),
	("MG-451", "apikey-xtenant@club", "", CallBasic("PROPFIND", DAV_AB, ""), "Deny"),
	("MG-452", "owner@alice", "", Get(DAV_PRINCIPAL), "Deny"),
	("MG-453", "anon@alice", "", CallBasic("GET", DAV_CAL, ""), "Deny"),
	// Public: DAV discovery redirects (301). The passkey login challenge is pinned at 404: no
	// passkey is seeded (`webauthn.rs:525`), so the route is reached but has nothing to offer.
	("MG-454", "anon@alice", "", Get("/.well-known/carddav"), "Allow*"),
	("MG-455", "anon@alice", "", Get("/.well-known/caldav"), "Allow*"),
	("MG-456", "anon@alice", "", Call("POST", "/api/auth/login/passkey/challenge", ""), "Deny"),
	("MG-457", "owner@alice", "", Call("POST", "/api/auth/logout", "{}"), "Allow"),
	// Sign out everywhere is the account's own: no member, follower, SADM visitor, scoped owner
	// token, share link or `idp_` key may cut the tenant's sessions. The owner's Allow (it moves
	// `sessions_valid_after`) is the `sign_out_everywhere` scenario in `management_flows.rs`.
	("MG-958", "m_leader@club", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-959", "m_contributor@club", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-960", "follower@alice", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-961", "sharelink-r@alice", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-962", "idp-key@alice", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-963", "owner-scoped-r@alice", "", LOGOUT_EVERYWHERE, "Deny"),
	("MG-964", "sadm-visit@alice", "", LOGOUT_EVERYWHERE, "Deny"),
	// A DAV key reaches no push or reindex route (it reads PIM only).
	(
		"MG-474",
		"apikey-dav@alice",
		"",
		Call("DELETE", "/api/notifications/subscriptions/1", ""),
		"Deny",
	),
	("MG-475", "apikey-dav@alice", "", REINDEX, "Deny"),
	(
		"MG-476",
		"m_contributor@club",
		"",
		Call("DELETE", "/api/settings/file.sync_max_vis?level=tenant", ""),
		"Deny",
	),
	// A member's own settings: no anonymous caller, no link naming the community.
	("MG-477", "anon@club", "", PROF_SETTINGS, "Deny"),
	("MG-478", "anon@club", "", PROF_SETTING_PUT, "Deny"),
	("MG-479", "sharelink-r@club", "", PROF_SETTINGS, "Deny"),
	("MG-480", "sharelink-r@club", "", PROF_SETTING_PUT, "Deny"),
	("MG-481", "sharelink-w@alice", "tenant-blob-d-active@alice", UNTAG, "Deny"),
	// Another tenant's key and refs are not the owner's, by id.
	("MG-482", "owner@alice", "", Get("/api/auth/api-keys/6"), "Deny"),
	("MG-483", "owner@alice", "", Call("DELETE", "/api/auth/api-keys/6", ""), "Deny"),
	("MG-484", "owner@alice", "", Get("/api/refs/zqref-club-r"), "Deny"),
	("MG-485", "owner@alice", "", Call("DELETE", "/api/refs/{ref:zqref-club-del}", ""), "Deny"),
	(
		"MG-486",
		"owner@alice",
		"",
		Call("PATCH", "/api/refs/{ref:zqref-club-patch}", r#"{"description":"zqm"}"#),
		"Deny",
	),
	// Pinned like MG-129: an authenticated identity reads a ref's details; a link is a guest on
	// this optional-auth route (the `GUEST6` rule), so it gets the reduced view (MG-128).
	("MG-487", "sharelink-r@alice", "", REF_FIELDS, "Clean"),
	("MG-488", "idp-ident@alice", "", REF_FIELDS, "Leak:resourceId"),
	// `/api/me/full` `x` sections by tier (seeded by the layer): `follower` (role-floor name)
	// and `followers` (visibility word) both reach followers,
	// an unknown tier fails closed to the owner tier, a role tier reaches that role and above.
	(
		"MG-490",
		"follower@alice",
		"",
		Fields("/api/me/full", &["extra.zqmfollow"]),
		"Leak:extra.zqmfollow",
	),
	("MG-491", "stranger@alice", "", Fields("/api/me/full", &["extra.zqmfollow"]), "Clean"),
	(
		"MG-830",
		"follower@alice",
		"",
		Fields("/api/me/full", &["extra.zqmfollows"]),
		"Leak:extra.zqmfollows",
	),
	("MG-831", "stranger@alice", "", Fields("/api/me/full", &["extra.zqmfollows"]), "Clean"),
	("MG-492", "connected@alice", "", Fields("/api/me/full", &["extra.zqmbad"]), "Clean"),
	("MG-493", "owner@alice", "", Fields("/api/me/full", &["extra.zqmbad"]), "Leak:extra.zqmbad"),
	(
		"MG-494",
		"m_supporter@club",
		"",
		Fields("/api/me/full", &["extra.zqmrole"]),
		"Leak:extra.zqmrole",
	),
	("MG-495", "m_follower@club", "", Fields("/api/me/full", &["extra.zqmrole"]), "Clean"),
	// `/api/me/full` `settings`: public relationship settings reach every caller, link and
	// idp key included; an unset `defaultRelation` is omitted.
	(
		"MG-882",
		"stranger@alice",
		"",
		Fields("/api/me/full", &["settings.connectionMode"]),
		"Leak:settings.connectionMode",
	),
	(
		"MG-883",
		"follower@alice",
		"",
		Fields("/api/me/full", &["settings.allowFollowers"]),
		"Leak:settings.allowFollowers",
	),
	(
		"MG-884",
		"sharelink-r@alice",
		"",
		Fields("/api/me/full", &["settings.connectionMode"]),
		"Leak:settings.connectionMode",
	),
	(
		"MG-885",
		"idp-ident@alice",
		"",
		Fields("/api/me/full", &["settings.connectionMode"]),
		"Leak:settings.connectionMode",
	),
	("MG-886", "owner@alice", "", Fields("/api/me/full", &["settings.defaultRelation"]), "Clean"),
	// club stores `A` when created through the API (`community.rs`); any value is served.
	(
		"MG-887",
		"stranger@club",
		"",
		Fields("/api/me/full", &["settings.connectionMode"]),
		"Leak:settings.connectionMode",
	),
	(
		"MG-888",
		"anon@alice",
		"",
		Fields("/api/me/full", &["settings.connectionMode"]),
		"Leak:settings.connectionMode",
	),
	// The fixture sets club's `profile.default_relation` to `follow`.
	(
		"MG-889",
		"stranger@club",
		"",
		Fields("/api/me/full", &["settings.defaultRelation"]),
		"Leak:settings.defaultRelation",
	),
	// Writing `profile.default_relation`, mirroring MG-11..18. The leader writes `follow`, which
	// the fixture already set on club, so MG-889 still holds. No owner@alice Allow row: a
	// successful write on alice would break MG-886, which expects her value unset.
	("MG-890", "m_leader@club", "", SET_DEFAULT_RELATION, "Allow"),
	("MG-891", "stranger@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-892", "follower@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-893", "m_contributor@club", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-894", "sharelink-w@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-895", "owner-scoped-w@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-896", "apikey-dav@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-897", "idp-ident@alice", "", SET_DEFAULT_RELATION, "Deny"),
	("MG-898", "anon@alice", "", SET_DEFAULT_RELATION, "Deny"),
	// `POST /api/files/{id}/crdt-update`, the large-update side channel of `/ws/crdt`: signed-in
	// writers only. The owner passes every check and gets 409 (the doc is not open on this
	// node); everyone else is refused before the body is read. `sharelink-w` writes on its root
	// over the socket, but as an anonymous credential it keeps the 4 MiB WS path.
	("MG-899", "owner@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "409"),
	("MG-900", "stranger@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-901", "follower@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-902", "g_read@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-903", "sharelink-r@alice", "root@alice", CRDT_UPDATE, "Deny"),
	("MG-904", "sharelink-w@alice", "root@alice", CRDT_UPDATE, "Deny"),
	("MG-905", "idp-ident@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-906", "apikey-dav@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-907", "anon@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	("MG-908", "m_follower@club", "tenant-crdt-d-active@club", CRDT_UPDATE, "Deny"),
	("MG-909", "m_contributor@club", "tenant-crdt-d-active@club", CRDT_UPDATE, "409"),
	// Owner token scoped `file:<this doc>:W`: names its holder and writes the doc.
	("MG-910", "owner-scoped-w@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "409"),
	// `file:<this doc>:R` API key: carries the tenant's id_tag, but read only.
	("MG-911", "apikey-file@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	// The same owner token on another doc, outside its `file:<root>:W` scope.
	("MG-912", "owner-scoped-w@alice", "tenant-crdt-p-active@alice", CRDT_UPDATE, "Deny"),
	// A grantee's scoped PROXY exchange: it carries a `sub` (the grantee), so `names_holder`
	// holds, and g_write has `W` on the doc, so it passes and gets the owner's 409.
	("MG-913", "g-write-scoped-w@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "409"),
	// Another tenant's doc on this host: alice's session is refused for club's tenant.
	("MG-914", "owner@alice", "tenant-crdt-d-active@club", CRDT_UPDATE, "Deny"),
	// Club's unscoped API key on alice's doc.
	("MG-915", "apikey-unscoped@club", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	// A commenter opens the doc over the socket (read-only) but may not write it here.
	// (`root@alice` is this doc: MG-902 and MG-904 cover g_read and sharelink-w on it.)
	("MG-916", "g_comment@alice", "tenant-crdt-d-active@alice", CRDT_UPDATE, "Deny"),
	// The fixture has no write-scoped `file:` API key (only `apikey-file@alice`,
	// `file:<alice root>:R`): MG-911 (read key) plus MG-910 (write-scoped token) cover it.
	// `POST /api/files/{id}/convert`: the tenant, the file's owner and a leader, with a token
	// scoped to the doc too, get as far as the missing lock (409). Other writers may not convert.
	("MG-1132", "owner@alice", "tenant-crdt-d-active@alice", CONVERT, "409"),
	("MG-1133", "g_write@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1134", "m_contributor@club", "tenant-crdt-d-active@club", CONVERT, "Deny"),
	("MG-1135", "owner-scoped-w@alice", "tenant-crdt-d-active@alice", CONVERT, "409"),
	("MG-1136", "stranger@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1137", "follower@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1140", "sharelink-w@alice", "root@alice", CONVERT, "Deny"),
	("MG-1141", "idp-ident@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1142", "apikey-dav@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1143", "anon@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1156", "g_admin@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1157", "m_moderator@club", "tenant-crdt-d-active@club", CONVERT, "Deny"),
	("MG-1160", "g-write-scoped-w@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1161", "owner@alice", "tenant-crdt-d-active@club", CONVERT, "Deny"),
	("MG-1162", "m_leader@club", "tenant-crdt-d-active@club", CONVERT, "409"),
	("MG-1163", "owner-scoped-w@alice", "tenant-crdt-p-active@alice", CONVERT, "Deny"),
	// The owner's keys scoped to a folder or a drive: only inside it. No row for a read-only drive
	// key: both have `W`.
	("MG-1207", "device@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1208", "drive-main@alice", "tenant-crdt-d-active@alice", CONVERT, "409"),
	("MG-1209", "drive-main@alice", CF_CRDT, CONVERT, "Deny"),
	("MG-1210", "drive-room@alice", "tenant-crdt-d-active@alice", CONVERT, "Deny"),
	("MG-1211", "drive-room@alice", CF_CRDT, CONVERT, "409"),
	// No CRDT document.
	("MG-1176", "owner@alice", "tenant-blob-d-active@alice", CONVERT, "400"),
	// A leader off the room's roster, and the recipient of a mirrored row. A placed row has no
	// CRDT object here: `ws_real::crdt_convert_mirrored_row`.
	("MG-1172", "m_leader@club", CW_CRDT, CONVERT, "Deny"),
	("MG-1173", "owner@alice", "mirroredfshr-crdt-p-active@alice", CONVERT, "Deny"),
	// `POST /api/files/{id}/restore-original`: the same people, unscoped only; the file is no kept
	// original (400).
	("MG-1144", "owner@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "400"),
	("MG-1145", "g_write@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1146", "m_contributor@club", "tenant-crdt-d-active@club", RESTORE_ORIGINAL, "Deny"),
	("MG-1147", "owner-scoped-w@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1148", "stranger@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1149", "follower@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1152", "sharelink-w@alice", "root@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1153", "idp-ident@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1154", "apikey-dav@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1155", "anon@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1164", "g_admin@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1165", "m_moderator@club", "tenant-crdt-d-active@club", RESTORE_ORIGINAL, "Deny"),
	("MG-1168", "g-write-scoped-w@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1169", "owner@alice", "tenant-crdt-d-active@club", RESTORE_ORIGINAL, "Deny"),
	("MG-1170", "m_leader@club", "tenant-crdt-d-active@club", RESTORE_ORIGINAL, "400"),
	("MG-1174", "m_leader@club", CW_CRDT, RESTORE_ORIGINAL, "Deny"),
	("MG-1175", "owner@alice", "mirroredfshr-crdt-p-active@alice", RESTORE_ORIGINAL, "Deny"),
	("MG-1213", "drive-main@alice", "tenant-crdt-d-active@alice", RESTORE_ORIGINAL, "Deny"),
	// "Show originals" keeps the gates of every listing. Here and not among the FC rows: an
	// allowed row of `EXPOSE` publishes this file, and it runs after these.
	("MG-1217", "owner@alice", KEPT_ALICE, FileListQ("kept=true"), "Present"),
	("MG-1218", "stranger@alice", KEPT_ALICE, FileListQ("kept=true"), "Absent"),
	("MG-1219", "follower@alice", KEPT_ALICE, FileListQ("kept=true"), "Absent"),
	("MG-1220", "sharelink-r@alice", KEPT_ALICE, FileListQ("kept=true"), "Absent"),
	// A grantee, but not on this file.
	("MG-1221", "g_folder@alice", KEPT_ALICE, FileListQ("kept=true"), "Absent"),
	// A kept original and the routes that could show it to more people: those the rule on kept
	// files decides are in `EXPOSE`. A share to a user stays open to every share manager.
	("MG-1191", "g_admin@alice", KEPT_ALICE, Call("POST", SHARES_OBJ, SHARE_U), "Allow"),
	("MG-1192", "m_leader@club", KEPT_CLUB, Call("POST", SHARES_OBJ, SHARE_U), "Allow"),
	("MG-1193", "g_write@alice", KEPT_ALICE, Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	("MG-1194", "m_moderator@club", KEPT_CLUB, Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	// A token scoped to the kept file itself. It aims at a level object, so no row publishes it:
	// a wrongly allowed one would change what the level layers see.
	("MG-1195", "kept-scoped-w@alice", KEPT_LEVEL, REF_SHARE_OBJ, "Deny"),
	("MG-1196", "kept-scoped-w@alice", KEPT_LEVEL, KEPT_SHARE_FILE, "Deny"),
	("MG-1197", "kept-scoped-w@alice", KEPT_LEVEL, MOVE_TO_FOLDER, "Deny"),
	// Signed by the server only (AC-71, AC-72).
	("MG-1198", "owner@alice", KEPT_ALICE, FSHR_ALICE, "Deny"),
	// Only a BLOB attaches to an action, and an attachment gets the action's audience.
	("MG-1199", "owner@alice", KEPT_ALICE, ATTACH_OBJ, "400"),
	("MG-1200", "m_contributor@club", KEPT_CLUB, ATTACH_OBJ, "400"),
	// No second placement of the tenant's own content.
	("MG-1201", "owner@alice", KEPT_ALICE, PIN_OWN, "Deny"),
	// A site is the leaders' alone. A mount serves a container published apart, not the document,
	// so a leader's mount shows nothing of it.
	("MG-1202", "m_moderator@club", KEPT_CLUB, SITE_MOUNT_OBJ, "Deny"),
	("MG-1203", "g_admin@alice", KEPT_ALICE, SITE_MOUNT_OBJ, "Deny"),
	// Uploads into a kept file, its owner's too.
	("MG-1204", "owner@alice", KEPT_ALICE, PART_UNDER_OBJ, "Deny"),
	("MG-1205", "m_leader@club", KEPT_CLUB, PART_UNDER_OBJ, "Deny"),
	// Audit and TOTP: the account reads its own; SADM reads all through the admin routes;
	// a community leader is not the account (MG-496..506 deny the rest).
	("MG-507", "owner@alice", "", Get("/api/auth/audit"), "Allow"),
	("MG-508", "m_leader@club", "", Get("/api/auth/audit"), "Deny"),
	("MG-509", "owner-sadm@admin", "", Get("/api/auth/audit"), "Allow"),
	("MG-510", "owner-sadm@admin", "", Get("/api/admin/audit"), "Allow"),
	("MG-1114", "owner-sadm@admin", "", Get("/api/admin/doc-schemas"), "Allow"),
	("MG-1128", "owner-sadm@admin", "", Get("/api/admin/memory"), "Allow"),
	("MG-511", "owner-sadm@admin", "", Get("/api/admin/audit"), "Allow"),
	// `{}` is refused, not read as "clear the expiry".
	("MG-526", "owner-sadm@admin", "", Call("PATCH", "/api/admin/tenants/trash.test", "{}"), "400"),
	// The self-lockout guards match the canonical tenant, not the path's spelling. Were they
	// to pass, these would suspend / expire the fixture's own SADM.
	(
		"MG-527",
		"owner-sadm@admin",
		"",
		Call("POST", "/api/admin/tenants/ADMIN.TEST/suspend", "{}"),
		"400",
	),
	(
		"MG-528",
		"owner-sadm@admin",
		"",
		Call("PATCH", "/api/admin/tenants/ADMIN.TEST", r#"{"expiresAt":"2100-01-01T00:00:00Z"}"#),
		"400",
	),
	// SADM visiting alice is not the account: `require_tenant_self` refuses it.
	("MG-531", "sadm-visit@alice", "", Get("/api/auth/totp"), "Deny"),
	(
		"MG-532",
		"sadm-visit@alice",
		"",
		Call("POST", "/api/auth/totp/enroll", r#"{"password":"zqm"}"#),
		"Deny",
	),
	(
		"MG-533",
		"sadm-visit@alice",
		"",
		Call("POST", "/api/auth/totp/confirm", r#"{"code":"123456"}"#),
		"Deny",
	),
	(
		"MG-534",
		"sadm-visit@alice",
		"",
		Call("DELETE", "/api/auth/totp", r#"{"code":"123456"}"#),
		"Deny",
	),
	("MG-535", "sadm-visit@alice", "", Get("/api/auth/audit"), "Deny"),
	// Signing keys and data export. Rotate, revoke and export Allow write state:
	// covered by the `signing_key_rotation` and `data_export_flow` scenario tests.
	("MG-555", "owner@alice", "", Get("/api/auth/signing-keys"), "Allow"),
	// No export of alice is ever ready, and the key is unknown: both 404, which reads as Deny.
	// The 409 on the last active key is in `signing_key_rotation`.
	("MG-556", "owner@alice", "", Get("/api/export/download"), "Deny"),
	("MG-557", "owner@alice", "", Call("POST", "/api/auth/signing-keys/zqm/revoke", ""), "Deny"),
	// SADM visiting alice is not the account: no key list, rotate, revoke or export
	// (SADM uses the admin twins).
	("MG-558", "sadm-visit@alice", "", Get("/api/auth/signing-keys"), "Deny"),
	("MG-559", "sadm-visit@alice", "", Call("POST", "/api/auth/signing-keys/rotate", ""), "Deny"),
	(
		"MG-560",
		"sadm-visit@alice",
		"",
		Call("POST", "/api/auth/signing-keys/zqm/revoke", ""),
		"Deny",
	),
	("MG-561", "sadm-visit@alice", "", Call("POST", "/api/export", ""), "Deny"),
	("MG-562", "sadm-visit@alice", "", Get("/api/export"), "Deny"),
	("MG-563", "sadm-visit@alice", "", Get("/api/export/download"), "Deny"),
	// POST Allow starts a real run: covered by the `admin_backup_run` scenario test.
	("MG-518", "owner-sadm@admin", "", Get("/api/admin/backup"), "Allow"),
	("MG-512", "owner@alice", "", Get("/api/auth/totp"), "Allow"),
	("MG-513", "m_leader@club", "", Get("/api/auth/totp"), "Deny"),
	// `auth.mfa` is off in the fixture: enrollment is refused even to the account.
	(
		"MG-514",
		"owner@alice",
		"",
		Call("POST", "/api/auth/totp/enroll", r#"{"password":"zqm"}"#),
		"Deny",
	),
	// An unknown MFA token is gone (410), not forbidden: the client goes back to the password.
	("MG-515", "anon@alice", "", Call("POST", "/api/auth/login/mfa", MFA_BOGUS), "410"),
	// A mount names a document of the community's own: another tenant's id is not found
	// (scoped `read_file`, `cloudillo-site/src/handler.rs:494`).
	(
		"MG-489",
		"m_leader@club",
		"",
		Call(
			"POST",
			"/api/site/mounts",
			r#"{"docFileId":"f1~zqm-alice-tenant-crdt-d-active","mountPath":"/zqm"}"#,
		),
		"404",
	),
	// The quota override is SADM's alone (MG-610 covers the rest of [`ADMIN_DENIED`]); set
	// then clear, so trash keeps no override.
	("MG-611", "g_read@alice", "", PATCH_QUOTA, "Deny"),
	("MG-612", "m_contributor@club", "", PATCH_QUOTA, "Deny"),
	("MG-613", "owner-sadm@admin", "", PATCH_QUOTA, "Allow"),
	("MG-614", "owner-sadm@admin", "", PATCH_QUOTA_CLEAR, "Allow"),
	// The renamed rotation and challenge routes keep their guards: the grids cover the other
	// denied subjects (MG-564 ADMIN, MG-320 OWNER_CRED, MG-568 OWNER_DATA).
	("MG-615", "g_read@alice", "", ADMIN_ROTATE, "Deny"),
	("MG-616", "m_contributor@club", "", ADMIN_ROTATE, "Deny"),
	("MG-617", "g_read@alice", "", Call("POST", "/api/auth/passkeys/challenge", "{}"), "Deny"),
	("MG-618", "idp-key@alice", "", Call("POST", "/api/auth/passkeys/challenge", "{}"), "Deny"),
	("MG-619", "g_read@alice", "", Call("POST", "/api/auth/signing-keys/rotate", ""), "Deny"),
	// Token minting is POST only: the old GET reaches no handler, so it cannot use a share-link
	// ref (the consumption side is `access_token_post_only_body_only`).
	("MG-620", "anon@alice", "", Get("/api/auth/access-token"), "405"),
	("MG-621", "stranger@alice", "", Get("/api/auth/access-token?refId=zqm"), "405"),
	("MG-622", "sharelink-r@alice", "", Get("/api/auth/access-token"), "405"),
	// `/api/profiles/batch`: any valid credential reads it (MG-202..212); a scoped or share-link
	// credential gets the reduced projection — no relationship field, no tenant-only `badges`.
	("MG-623", "owner-scoped-r@alice", "", Fields(BATCH_URI, PROFILE_PRIVATE), "Clean"),
	("MG-624", "owner-scoped-r@alice", "", Fields(BATCH_URI, &["badges"]), "Clean"),
	("MG-625", "sharelink-r@alice", "", Fields(BATCH_URI, &["badges"]), "Clean"),
	("MG-626", "stranger@alice", "", BATCH, "Allow"),
	("MG-627", "follower@alice", "", BATCH, "Allow"),
	("MG-628", "g_read@alice", "", BATCH, "Allow"),
	("MG-629", "m_contributor@club", "", BATCH, "Allow"),
	("MG-630", "idp-key@alice", "", BATCH, "Deny"),
	// The dropped `/api/profile-lookups` path reaches no handler.
	("MG-631", "owner@alice", "", Get("/api/profile-lookups?idTags=connected.test"), "Deny"),
	// A file named `restore` is an upload, never `…/restore` (owner Allow:
	// `upload_named_restore_creates_a_file`); everyone short of create rights is refused.
	("MG-632", "stranger@alice", "", UPLOAD_RESTORE, "Deny"),
	("MG-633", "follower@alice", "", UPLOAD_RESTORE, "Deny"),
	("MG-634", "g_read@alice", "", UPLOAD_RESTORE, "Deny"),
	("MG-635", "sharelink-r@alice", "", UPLOAD_RESTORE, "Deny"),
	("MG-636", "idp-key@alice", "", UPLOAD_RESTORE, "Deny"),
	// `POST /api/communities`: an unknown invite is refused
	// to every caller, before any write (MG-42/43, SADM MG-364).
	("MG-637", "stranger@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	("MG-638", "follower@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	("MG-639", "g_read@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	("MG-640", "idp-key@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	("MG-641", "m_contributor@club", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	("MG-642", "sharelink-r@alice", "", PUT_COMMUNITY_BAD_REF, "Deny"),
	// `POST /api/idp/activate`: public, the ref is the credential;
	// no bearer turns an unknown ref into an activation (IdP off on alice: 404 either way; the
	// IdP-on path is `idp_activate_never_burns_a_foreign_ref`).
	("MG-643", "stranger@alice", "", ACTIVATE_UNKNOWN, "Deny"),
	("MG-644", "follower@alice", "", ACTIVATE_UNKNOWN, "Deny"),
	("MG-645", "g_read@alice", "", ACTIVATE_UNKNOWN, "Deny"),
	("MG-646", "sharelink-r@alice", "", ACTIVATE_UNKNOWN, "Deny"),
	("MG-647", "idp-key@alice", "", ACTIVATE_UNKNOWN, "Deny"),
	("MG-648", "m_contributor@club", "", ACTIVATE_UNKNOWN, "Deny"),
	// Share routes take the content id too (cross-owner files: the client has no entry id);
	// a variant id names no placement.
	("MG-649", "owner@alice", "tenant-blob-d-active@alice", Get(SHARES_CID), "Allow"),
	("MG-650", "owner@alice", "tenant-blob-d-active@alice", SHARES_CID_POST, "Allow"),
	("MG-651", "stranger@alice", "tenant-blob-d-active@alice", Get(SHARES_CID), "Deny"),
	("MG-652", "stranger@alice", "tenant-blob-d-active@alice", SHARES_CID_POST, "Deny"),
	("MG-653", "sharelink-r@alice", "tenant-blob-d-active@alice", Get(SHARES_CID), "Deny"),
	("MG-654", "sharelink-a@alice", "tenant-blob-d-active@alice", SHARES_CID_POST, "Deny"),
	("MG-655", "owner@alice", "tenant-blob-d-active@alice", Get(SHARES_VARIANT), "404"),
	(
		"MG-656",
		"owner@alice",
		"tenant-blob-d-active@alice",
		Call("POST", SHARES_VARIANT, SHARE_U),
		"404",
	),
	// The inbox: a community moderator or leader reads it (filtered by `for_role`); below
	// `moderator` the route tier refuses.
	("MG-658", "owner@alice", "", NOTIF_LIST, "Allow"),
	("MG-659", "m_leader@club", "", NOTIF_LIST, "Allow"),
	("MG-660", "m_contributor@club", "", NOTIF_LIST, "Deny"),
	// The other inbox routes. The full denied-subject sweep already runs through `NOTIF_LIST` in
	// `ACCOUNT_ROUTES × ACCOUNT_DENIED`; these rows only prove each route is wired to the same
	// check (a read-scoped key reads the count, never writes).
	("MG-917", "owner@alice", "", NOTIF_COUNT, "Allow"),
	("MG-918", "m_leader@club", "", NOTIF_COUNT, "Allow"),
	("MG-919", "m_moderator@club", "", NOTIF_COUNT, "Allow"),
	("MG-920", "stranger@alice", "", NOTIF_COUNT, "Deny"),
	("MG-921", "sharelink-r@alice", "", NOTIF_COUNT, "Deny"),
	("MG-922", "idp-key@alice", "", NOTIF_COUNT, "Deny"),
	("MG-923", "owner@alice", "", NOTIF_PATCH, "404"),
	("MG-924", "m_leader@club", "", NOTIF_PATCH, "404"),
	("MG-925", "m_moderator@club", "", NOTIF_PATCH, "404"),
	("MG-926", "stranger@alice", "", NOTIF_PATCH, "Deny"),
	("MG-927", "sharelink-r@alice", "", NOTIF_PATCH, "Deny"),
	("MG-928", "idp-key@alice", "", NOTIF_PATCH, "Deny"),
	("MG-929", "owner@alice", "", NOTIF_READ_ALL, "Allow"),
	("MG-930", "m_leader@club", "", NOTIF_READ_ALL, "Allow"),
	("MG-931", "m_moderator@club", "", NOTIF_READ_ALL, "Allow"),
	("MG-932", "stranger@alice", "", NOTIF_READ_ALL, "Deny"),
	("MG-933", "sharelink-r@alice", "", NOTIF_READ_ALL, "Deny"),
	("MG-934", "idp-key@alice", "", NOTIF_READ_ALL, "Deny"),
	// `/api/me/summary`: auth only; the owner gets its inbox counts and unread conversations
	// (no knocks or CONN requests on a personal node), a proxied member its community's knocks,
	// a moderator also the inbox counts and member requests, a leader also partner requests.
	("MG-1086", "owner@alice", "", Get(ME_SUMMARY), "Allow"),
	("MG-1087", "anon@alice", "", Get(ME_SUMMARY), "Deny"),
	("MG-1088", "owner@alice", "", Get("/api/me/summary?since=feed:bogus"), "400"),
	(
		"MG-1089",
		"owner@alice",
		"",
		Fields(ME_SUMMARY, &["activity.feed.count"]),
		"Leak:activity.feed.count",
	),
	("MG-1090", "owner@alice", "", Fields(ME_SUMMARY, &["notifications"]), "Leak:notifications"),
	(
		"MG-1091",
		"owner@alice",
		"",
		Fields(ME_SUMMARY, &["unreadConversations"]),
		"Leak:unreadConversations",
	),
	("MG-1092", "owner@alice", "", Fields(ME_SUMMARY, &["knocks", "connRequests"]), "Clean"),
	("MG-1093", "m_follower@club", "", Get(ME_SUMMARY), "Allow"),
	(
		"MG-1094",
		"m_contributor@club",
		"",
		Fields(ME_SUMMARY, &["activity.feed.count"]),
		"Leak:activity.feed.count",
	),
	("MG-1095", "m_contributor@club", "", Fields(ME_SUMMARY, &["knocks"]), "Leak:knocks"),
	(
		"MG-1096",
		"m_contributor@club",
		"",
		Fields(ME_SUMMARY, &["notifications", "connRequests", "unreadConversations"]),
		"Clean",
	),
	(
		"MG-1097",
		"m_moderator@club",
		"",
		Fields(ME_SUMMARY, &["notifications"]),
		"Leak:notifications",
	),
	(
		"MG-1098",
		"m_moderator@club",
		"",
		Fields(ME_SUMMARY, &["connRequests.members"]),
		"Leak:connRequests.members",
	),
	(
		"MG-1099",
		"m_moderator@club",
		"",
		Fields(ME_SUMMARY, &["connRequests.partners", "unreadConversations"]),
		"Clean",
	),
	(
		"MG-1100",
		"m_leader@club",
		"",
		Fields(ME_SUMMARY, &["connRequests.partners"]),
		"Leak:connRequests.partners",
	),
	// Tenant-id credentials (share link, IdP key), scoped keys and anon get no summary.
	// Strangers and lower roles get one (their own visible feed), but no inbox, conversation
	// or request counts; `knocks` is on every community caller, narrowed by `list_actions`.
	(
		"MG-1101",
		"stranger@alice",
		"",
		Fields(ME_SUMMARY, &["notifications", "unreadConversations", "knocks", "connRequests"]),
		"Clean",
	),
	("MG-1102", "sharelink-r@alice", "", Get(ME_SUMMARY), "Deny"),
	("MG-1103", "idp-key@alice", "", Get(ME_SUMMARY), "Deny"),
	(
		"MG-1104",
		"stranger@club",
		"",
		Fields(ME_SUMMARY, &["notifications", "unreadConversations", "connRequests"]),
		"Clean",
	),
	("MG-1105", "sharelink-r@club", "", Get(ME_SUMMARY), "Deny"),
	("MG-1106", "anon@club", "", Get(ME_SUMMARY), "Deny"),
	(
		"MG-1107",
		"follower@alice",
		"",
		Fields(ME_SUMMARY, &["notifications", "unreadConversations", "knocks", "connRequests"]),
		"Clean",
	),
	(
		"MG-1108",
		"g_read@alice",
		"",
		Fields(ME_SUMMARY, &["notifications", "unreadConversations", "knocks", "connRequests"]),
		"Clean",
	),
	("MG-1109", "owner-scoped-r@alice", "", Get(ME_SUMMARY), "Deny"),
	(
		"MG-1110",
		"m_follower@club",
		"",
		Fields(ME_SUMMARY, &["notifications", "unreadConversations", "connRequests"]),
		"Clean",
	),
	("MG-935", "owner@alice", "", NOTIF_SEEN, "Allow"),
	("MG-936", "m_leader@club", "", NOTIF_SEEN, "Allow"),
	("MG-937", "m_moderator@club", "", NOTIF_SEEN, "Allow"),
	("MG-938", "stranger@alice", "", NOTIF_SEEN, "Deny"),
	("MG-939", "sharelink-r@alice", "", NOTIF_SEEN, "Deny"),
	("MG-940", "idp-key@alice", "", NOTIF_SEEN, "Deny"),
	("MG-941", "device-notif@alice", "", NOTIF_COUNT, "Allow"),
	("MG-942", "device-notif@alice", "", NOTIF_PATCH, "Deny"),
	("MG-943", "device-notif@alice", "", NOTIF_READ_ALL, "Deny"),
	("MG-944", "device-notif@alice", "", NOTIF_SEEN, "Deny"),
	("MG-945", "follower@alice", "", NOTIF_READ_ALL, "Deny"),
	("MG-946", "g_read@alice", "", NOTIF_READ_ALL, "Deny"),
	// Moderators get the inbox (`require_moderator`), not the push subscriptions (leader-only);
	// contributors get neither.
	("MG-947", "m_moderator@club", "", NOTIF_LIST, "Allow"),
	("MG-948", "m_contributor@club", "", NOTIF_COUNT, "Deny"),
	("MG-949", "m_contributor@club", "", NOTIF_PATCH, "Deny"),
	("MG-950", "m_contributor@club", "", NOTIF_READ_ALL, "Deny"),
	("MG-951", "m_contributor@club", "", NOTIF_SEEN, "Deny"),
	("MG-952", "m_moderator@club", "", PUSH_SUB, "Deny"),
	// Blob-check probes for hashes: the account itself, or a scope bounded to the folder.
	// The fixture has no `:W` folder share link (`sharelink-w` is on the doc root), so the
	// scoped allow path is covered by `device_key_scope_bounds` in `management_flows.rs`.
	("MG-661", "owner@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Allow"),
	("MG-662", "stranger@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-663", "follower@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-664", "g_read@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-665", "anon@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-666", "sharelink-r@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-667", "sharelink-w@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-668", "folderlink-r@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-669", "idp-ident@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-670", "idp-mgmt@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-671", "apkg-publish@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-672", "m_leader@club", "folder-blob-d-active@club", BLOB_CHECK, "Deny"),
	// A native-client key (`file:{root}:W,notifications:push`, root = alice's canonical
	// folder): bounded to the root subtree, refused off its route allow-list.
	("MG-673", "device@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Allow"),
	("MG-674", "device@alice", "folder-blob-p-active@alice", BLOB_CHECK, "Deny"),
	("MG-675", "device@alice", "folder-blob-d-active@club", BLOB_CHECK, "Deny"),
	("MG-676", "device@alice", FOLDER_CHILD, FileGet, "Allow"),
	("MG-677", "device@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("MG-678", "device@alice", "folder-blob-p-active@alice", FileCreate, "Deny"),
	("MG-679", "device@alice", "", UPLOAD_NO_PARENT, "Deny"),
	// Without a parentId the listing is the root's own row, never the whole tenant; a
	// parentId browse inside the root lists its children (MG-685).
	("MG-680", "device@alice", "folder-blob-d-active@alice", FileListQ(""), "Present"),
	("MG-681", "device@alice", "tenant-blob-d-active@alice", FileListQ(""), "Absent"),
	// The notification inbox needs `notifications:read`; key 8 carries only `notifications:push`.
	("MG-682", "device@alice", "", NOTIF_LIST, "Deny"),
	("MG-683", "device@alice", "", Call("POST", "/api/actions", "{}"), "Deny"),
	("MG-684", "device@alice", "", API_KEYS, "Deny"),
	("MG-685", "device@alice", FOLDER_CHILD, FileListQ("parentId={parent}"), "Present"),
	// A multi-scope key (`file:{root}:W,notifications:read,notifications:push`): the capability
	// adds the log, the `file:` half keeps its root bounds, and neither reaches key management.
	("MG-686", "device-notif@alice", "", NOTIF_LIST, "Allow"),
	("MG-687", "device-notif@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Allow"),
	("MG-688", "device-notif@alice", "folder-blob-p-active@alice", BLOB_CHECK, "Deny"),
	("MG-689", "device-notif@alice", "", API_KEYS, "Deny"),
	// A DAV capability is not `notifications:read`.
	("MG-690", "apikey-carddav-r@alice", "", NOTIF_LIST, "Deny"),
	// A `notifications:push` key without the endpoint proof deletes no subscription.
	(
		"MG-796",
		"device-notif@alice",
		"",
		Call("DELETE", "/api/notifications/subscriptions/1", ""),
		"Deny",
	),
	// Content replace and versions: write access, unscoped. The rows leave the shared objects
	// untouched: no `If-Match` (428), a version id in no history (404). Real version ids, the
	// 412s and the swaps are `management_flows::content_replace_and_versions_flow`.
	("MG-691", "owner@alice", "tenant-blob-d-active@alice", VER_LIST, "Allow"),
	("MG-692", "owner@alice", "tenant-blob-d-active@alice", VER_PUT, "428"),
	("MG-693", "owner@alice", "tenant-blob-d-active@alice", VER_GET, "404"),
	("MG-694", "owner@alice", "tenant-blob-d-active@alice", VER_RESTORE, "404"),
	("MG-695", "owner@alice", "tenant-blob-d-active@alice", VER_COPY, "404"),
	("MG-696", "m_contributor@club", VER_CLUB, VER_LIST, "Allow"),
	("MG-697", "m_contributor@club", VER_CLUB, VER_PUT, "428"),
	("MG-698", "m_contributor@club", VER_CLUB, VER_RESTORE, "404"),
	("MG-699", "m_contributor@club", VER_CLUB, VER_COPY, "404"),
	("MG-700", "m_supporter@club", VER_CLUB, VER_LIST, "Deny"),
	("MG-701", "m_supporter@club", VER_CLUB, VER_PUT, "Deny"),
	("MG-702", "m_follower@club", VER_CLUB, VER_LIST, "Deny"),
	// Duplicate is create-tier: the handler's write check refuses (an allowed caller gets 404).
	("MG-703", "m_follower@club", VER_CLUB, VER_COPY, "403"),
	// A W folder key strictly inside its root manages versions and replaces content. The 428 is
	// past the gate; the real swap is `scoped_lifecycle_inside_root`.
	("MG-704", "device@alice", FOLDER_CHILD, VER_LIST, "Allow"),
	("MG-705", "device@alice", FOLDER_CHILD, VER_PUT, "428"),
	// Version names, delete and policy; the 404s are past the gate (fake version id).
	// Saver authorship: share links cannot upload (MG-288), so no row exercises a share-link
	// saver; the adapter side is `version_tests::upload_without_saver_records_nobody`.
	("MG-797", "owner@alice", "tenant-blob-d-active@alice", VER_POLICY, "Allow"),
	("MG-798", "owner@alice", "tenant-blob-d-active@alice", VER_DELETE, "404"),
	("MG-799", "owner@alice", "tenant-blob-d-active@alice", VER_NAME, "404"),
	("MG-801", "m_contributor@club", VER_CLUB, VER_POLICY, "Allow"),
	("MG-802", "m_contributor@club", VER_CLUB, VER_DELETE, "404"),
	("MG-803", "m_contributor@club", VER_CLUB, VER_NAME, "404"),
	("MG-805", "m_supporter@club", VER_CLUB, VER_POLICY, "Deny"),
	("MG-806", "m_supporter@club", VER_CLUB, VER_DELETE, "Deny"),
	("MG-807", "m_supporter@club", VER_CLUB, VER_NAME, "Deny"),
	("MG-808", "m_follower@club", VER_CLUB, VER_POLICY, "Deny"),
	("MG-809", "m_follower@club", VER_CLUB, VER_NAME, "Deny"),
	("MG-818", "m_follower@club", VER_CLUB, VER_DELETE, "Deny"),
	("MG-819", "m_contributor@club", VER_CLUB, VER_LIST_CURRENT, "Allow"),
	("MG-820", "m_supporter@club", VER_CLUB, VER_LIST_CURRENT, "Deny"),
	// A scoped key reads history but never names or deletes a version: those are
	// `LifecycleOp::Purge`. Nor does it read the retention policy.
	("MG-810", "device@alice", FOLDER_CHILD, VER_POLICY, "Deny"),
	("MG-811", "device@alice", FOLDER_CHILD, VER_NAME, "Deny"),
	("MG-813", "device@alice", FOLDER_CHILD, VER_DELETE, "Deny"),
	// Change feed: a folder root the caller reads, the main drive, a room drive. The unreadable
	// and scoped callers on a folder root are the `CHANGES_DENIED` grid; the `gone` markers
	// (renamed out, trashed, unenterable room) and the 410 are `main::file_change_feed`.
	("MG-712", "owner@alice", "folder@alice", CHANGES_ENTRY, "Allow"),
	("MG-713", "g_folder@alice", "folder@alice", CHANGES_ENTRY, "Allow"),
	("MG-714", "m_contributor@club", "folder@club", CHANGES_ENTRY, "Allow"),
	("MG-715", "owner@alice", "", CHANGES_MAIN, "Allow"),
	// `__root__` has no entry gate, but unreadable rows are left out (`main::file_change_feed`).
	("MG-716", "stranger@alice", "", CHANGES_MAIN, "Allow"),
	("MG-717", "owner@club", "", CHANGES_ROOM, "Allow"),
	("MG-718", "m_contributor@club", "", CHANGES_ROOM, "Allow"),
	("MG-719", "m_supporter@club", "", CHANGES_ROOM, "403"),
	("MG-720", "m_follower@club", "", CHANGES_ROOM, "403"),
	// `mods` needs a moderator.
	("MG-721", "m_contributor@club", "", Get("/api/file-changes?root=~mods&since=0"), "403"),
	("MG-722", "owner@club", "", Get("/api/file-changes?root=~zqm-nope&since=0"), "404"),
	// A deleted room.
	("MG-723", "owner@club", "", Get("/api/file-changes?root=~gone&since=0"), "404"),
	// A doc root is not a folder; an unknown id is not found.
	("MG-724", "owner@alice", "root@alice", CHANGES_ENTRY, "400"),
	("MG-725", "owner@alice", "", Get("/api/file-changes?root=f1~zqm-nope&since=0"), "404"),
	// No entry gate on `__root__`, so these refusals are the credential's own.
	("MG-726", "anon@alice", "", CHANGES_MAIN, "403"),
	("MG-727", "via-embed@alice", "", CHANGES_MAIN, "403"),
	("MG-728", "sharelink-r@alice", "", CHANGES_MAIN, "403"),
	("MG-729", "sharelink-w@alice", "", CHANGES_MAIN, "403"),
	("MG-730", "apikey-file@alice", "", CHANGES_MAIN, "403"),
	("MG-731", "device@alice", "", CHANGES_MAIN, "403"),
	("MG-732", "owner-scoped-r@alice", "", CHANGES_MAIN, "403"),
	("MG-795", "idp-key@alice", "", CHANGES_MAIN, "Deny"),
	// Lifecycle under a folder scope (`device@alice` = `file:{folder}:W`): the scope root is
	// never renamed or trashed, nothing outside it is touched, purge and share creation are
	// refused to every scope. The allowed verbs strictly inside the root mutate, so they run on
	// fresh entries in `management_flows::scoped_lifecycle_inside_root`, which also has the W
	// folder share link (the fixture seeds only an R link on the folder).
	("MG-733", "device@alice", "folder@alice", RENAME, "Deny"),
	("MG-734", "device@alice", "folder@alice", FileDelete, "Deny"),
	("MG-735", "device@alice", "tenant-blob-d-active@alice", RENAME, "Deny"),
	("MG-736", "device@alice", "tenant-blob-d-active@alice", FileDelete, "Deny"),
	("MG-737", "device@alice", FOLDER_CHILD, MOVE_TO_TOP, "Deny"),
	("MG-738", "device@alice", FOLDER_CHILD, PURGE, "Deny"),
	("MG-739", "device@alice", FOLDER_CHILD, Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	// Scoped restore-from-trash is unreachable: a trashed row keeps no parent, so it is never
	// provably inside a root (the guard answers 404); the owner restores.
	("MG-740", "device@alice", "tenant-blob-p-trashed@alice", FileRestore, "Deny"),
	// An R folder link renames nothing, inside or the root.
	("MG-741", "folderlink-r@alice", FOLDER_CHILD, RENAME, "Deny"),
	("MG-742", "folderlink-r@alice", "folder@alice", RENAME, "Deny"),
	// Change feed under a folder scope: a folder key follows its root (or a folder inside), a
	// folder outside it is not readable. A folder share link names no holder and follows nothing.
	("MG-743", "device@alice", "folder@alice", CHANGES_ENTRY, "Allow"),
	("MG-744", "device-notif@alice", "folder@alice", CHANGES_ENTRY, "Allow"),
	("MG-745", "folderlink-r@alice", "folder@alice", CHANGES_ENTRY, "403"),
	("MG-746", "device@alice", "folder-blob-p-active@alice", CHANGES_ENTRY, "Deny"),
	("MG-747", "folderlink-r@alice", "folder-blob-p-active@alice", CHANGES_ENTRY, "Deny"),
	// An `rfile:peer.test:…:W` key: only the proxy token to its binding. The fixture has no
	// remote peer, so the bound exchange is `Allow*` like MG-367 (it passes every local check,
	// then the dial to `peer.test` fails); the forced `file:{id}:W` scope is formed in
	// `remote_file_proxy_token` and is not observable without a peer. Another idTag,
	// a hat, and every local route are refused; no idTag falls back to the binding (MG-750,
	// `Allow*` like MG-748). Its `apiKey` exchange is in
	// `management_flows::remote_file_and_legacy_device_keys`.
	("MG-748", "rfile@alice", "", PROXY_TO_PEER, "Allow*"),
	("MG-749", "rfile@alice", "", PROXY_TO_OTHER, "Deny"),
	("MG-750", "rfile@alice", "", PROXY_TOKEN, "Allow*"),
	("MG-751", "rfile@alice", "", PROXY_WITH_HAT, "Deny"),
	("MG-752", "rfile@alice", FOLDER_CHILD, FileGet, "Deny"),
	("MG-753", "rfile@alice", FOLDER_CHILD, BLOB_CHECK, "Deny"),
	("MG-754", "rfile@alice", "folder@alice", CHANGES_ENTRY, "Deny"),
	("MG-755", "rfile@alice", "", API_KEYS, "Deny"),
	("MG-756", "rfile@alice", "", NOTIF_LIST, "Deny"),
	// Drive scopes (keys 11..13, `drive-*@alice`) narrow alice's own access to whole drives,
	// with no fall-through outside them. The mutating allows (rename inside the drive, the
	// `E-FILE-CROSSROOM` move into a room, the HTTP key mint), malformed drive keys and the
	// community cases (member, non-member, removed member, contributor escalation) are in
	// `management_flows::drive_scoped_keys_and_tokens`; the app-token and hatted refusals are
	// the `scope-drive-*` mint cells in `subjects.rs`.
	// `file:__root__:W`: the main drive only; purge and share stay refused to every scope; the
	// porch omits rooms outside the scoped drive.
	("MG-757", "drive-main@alice", "tenant-blob-d-active@alice", FileListQ(MAIN_ROOT), "Present"),
	("MG-758", "drive-main@alice", "tenant-blob-d-active@alice", FileGet, "Allow"),
	("MG-759", "drive-main@alice", CF_FILE, FileGet, "Deny"),
	("MG-760", "drive-main@alice", CF_FILE, FileMeta, "Deny"),
	("MG-761", "drive-main@alice", CF_FILE, FileListQ(CF_ROOT), "Absent"),
	("MG-762", "drive-main@alice", "tenant-blob-d-active@alice", PURGE, "Deny"),
	(
		"MG-763",
		"drive-main@alice",
		"tenant-blob-d-active@alice",
		Call("POST", SHARES_OBJ, SHARE_U),
		"Deny",
	),
	("MG-764", "drive-main@alice", "", Get("/api/channels"), "Allow"),
	("MG-765", "drive-main@alice", "", ChanPorch("close-friends"), "Absent"),
	// `file:~close-friends:W`: that room only.
	("MG-766", "drive-room@alice", CF_FILE, FileGet, "Allow"),
	("MG-767", "drive-room@alice", CF_FILE, FileListQ(CF_ROOT), "Present"),
	("MG-768", "drive-room@alice", "", ChanUpload("@alice.test~close-friends"), "Allow"),
	("MG-769", "drive-room@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("MG-770", "drive-room@alice", "tenant-blob-d-active@alice", FileListQ(MAIN_ROOT), "Absent"),
	("MG-771", "drive-room@alice", "folder@alice", FileCreate, "Deny"),
	("MG-772", "drive-room@alice", "", Call("POST", "/api/files", MAIN_CREATE), "Deny"),
	("MG-773", "drive-room@alice", "", CHANGES_CF, "Allow"),
	("MG-774", "drive-room@alice", "", CHANGES_MAIN, "Deny"),
	("MG-775", "drive-room@alice", "", ChanPorch("close-friends"), "in"),
	// `file:*:R`: every drive alice enters, read only; one feed per drive, so `root=*` is 400.
	("MG-776", "drive-all@alice", "tenant-blob-d-active@alice", FileGet, "Allow"),
	("MG-777", "drive-all@alice", CF_FILE, FileGet, "Allow"),
	("MG-778", "drive-all@alice", "tenant-blob-d-active@alice", RENAME, "Deny"),
	("MG-779", "drive-all@alice", "tenant-blob-d-active@alice", FileDelete, "Deny"),
	("MG-780", "drive-all@alice", "", ChanUpload("@alice.test~close-friends"), "Deny"),
	("MG-781", "drive-all@alice", "folder@alice", FileCreate, "Deny"),
	("MG-782", "drive-all@alice", "", Get("/api/file-changes?root=*&since=0"), "400"),
	("MG-783", "drive-all@alice", "", ChanPorch("close-friends"), "in"),
	// A folder-scoped key never moves an entry into another drive (`E-FILE-CROSSROOM`).
	("MG-784", "device@alice", FOLDER_CHILD, MOVE_TO_CF, "Deny"),
	// Multi-entry keys (16..18): the most specific entry wins. `multi@alice` = canonical folder
	// W + `folder-blob-p-active` R, disjoint; nothing outside both roots, and the top level is
	// the roots' own rows. The allowed move between two W roots mutates, so it is not a static
	// row; moving out of the W root into the R one is refused (destination must be a W root).
	("MG-1011", "multi@alice", FOLDER_CHILD, FileGet, "Allow"),
	("MG-1012", "multi@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Allow"),
	("MG-1013", "multi@alice", "folder-blob-p-active@alice", FilePatch, "Deny"),
	("MG-1014", "multi@alice", "folder-blob-p-active@alice", BLOB_CHECK, "Deny"),
	("MG-1015", "multi@alice", "folder-blob-p-active@alice", FileCreate, "Deny"),
	("MG-1016", "multi@alice", "tenant-blob-d-active@alice", FileGet, "Deny"),
	("MG-1017", "multi@alice", "folder-blob-d-active@club", BLOB_CHECK, "Deny"),
	("MG-1018", "multi@alice", "folder-blob-d-active@alice", FileListQ(""), "Present"),
	("MG-1019", "multi@alice", "folder-blob-p-active@alice", FileListQ(""), "Present"),
	("MG-1020", "multi@alice", "tenant-blob-d-active@alice", FileListQ(""), "Absent"),
	("MG-1021", "multi@alice", FOLDER_CHILD, MOVE_TO_P_FOLDER, "Deny"),
	("MG-1022", "multi@alice", FOLDER_CHILD, MOVE_TO_TOP, "Deny"),
	("MG-1023", "multi@alice", "", Call("POST", "/api/files", MAIN_CREATE), "Deny"),
	// `mixed@alice` = main drive W + canonical folder R: inside the folder the root's R wins
	// over the drive's W; elsewhere in the main drive W applies, the top level included.
	("MG-1024", "mixed@alice", FOLDER_CHILD, FileGet, "Allow"),
	("MG-1025", "mixed@alice", FOLDER_CHILD, RENAME, "Deny"),
	("MG-1026", "mixed@alice", "folder-blob-d-active@alice", BLOB_CHECK, "Deny"),
	("MG-1027", "mixed@alice", "folder@alice", FileCreate, "Deny"),
	("MG-1028", "mixed@alice", "tenant-blob-d-active@alice", FileGet, "Allow"),
	("MG-1029", "mixed@alice", "folder-blob-p-active@alice", BLOB_CHECK, "Allow"),
	("MG-1030", "mixed@alice", "tenant-blob-d-active@alice", FileListQ(MAIN_ROOT), "Present"),
	("MG-1031", "mixed@alice", CF_FILE, FileGet, "Deny"),
	("MG-1032", "mixed@alice", "", CHANGES_MAIN, "Allow"),
	("MG-1033", "mixed@alice", "", CHANGES_CF, "Deny"),
	("MG-1034", "mixed@alice", "", Call("POST", "/api/files", MAIN_CREATE), "Allow"),
	// `mkey-multi@club` (m-leader's member key) = club canonical folder R + `folder-blob-p` W.
	("MG-1035", "mkey-multi@club", "folderchild-blob-d-active@club", FileGet, "Allow"),
	("MG-1036", "mkey-multi@club", "folder-blob-d-active@club", BLOB_CHECK, "Deny"),
	("MG-1037", "mkey-multi@club", "folder-blob-p-active@club", BLOB_CHECK, "Allow"),
	("MG-1038", "mkey-multi@club", "tenant-blob-d-active@club", FileGet, "Deny"),
	// QR device pairing: init is public, a blank device name is refused, an unknown session's
	// poll holds nothing. The session-id routes (details, respond, the secret-gated poll) are
	// `management_flows::qr_pair_gate` / `qr_pair_approve`.
	("MG-785", "anon@alice", "", PAIR_INIT, "Allow"),
	("MG-786", "anon@alice", "", Call("POST", "/api/auth/pair", r#"{"deviceName":""}"#), "400"),
	("MG-787", "anon@alice", "", Get("/api/auth/pair/zqm-nope"), "Deny"),
	// `DELETE /api/auth/current-api-key`: only a tenant `cl_` key deletes itself. The allows (a
	// `file:`, an `rfile:` and a DAV key) are in `management_flows::qr_pair_approve`: a static
	// allow would delete a seeded key.
	("MG-788", "owner@alice", "", SELF_REVOKE, "Deny"),
	("MG-789", "owner-scoped-r@alice", "", SELF_REVOKE, "Deny"),
	("MG-790", "sharelink-r@alice", "", SELF_REVOKE, "Deny"),
	("MG-791", "idp-key@alice", "", SELF_REVOKE, "Deny"),
	("MG-792", "sadm-visit@alice", "", SELF_REVOKE, "Deny"),
	("MG-793", "stranger@alice", "", SELF_REVOKE, "Deny"),
	("MG-794", "anon@alice", "", SELF_REVOKE, "Deny"),
	// A move/restore target folder answers 404 whether it is missing or merely unreadable, so
	// the write gate's 403 never confirms it exists. `g_write` writes the tenant BLOB but holds
	// no share on the Direct canonical folder.
	("MG-822", "owner@alice", "tenant-blob-d-active@alice", MOVE_TO_MISSING, "404"),
	("MG-823", "g_write@alice", "tenant-blob-d-active@alice", MOVE_TO_MISSING, "404"),
	("MG-824", "g_write@alice", "tenant-blob-d-active@alice", MOVE_TO_FOLDER, "404"),
	("MG-825", "owner@alice", "tenant-blob-p-trashed@alice", RESTORE_TO_MISSING, "404"),
	// Restore is the tenant's (FC-08), and every subject that may restore reads every folder,
	// so "exists but unreadable" is unreachable here; a guest naming that folder is refused at
	// the lifecycle gate before any parent lookup.
	("MG-826", "g_write@alice", "tenant-blob-p-trashed@alice", RESTORE_TO_FOLDER, "Deny"),
	// A new tree part under a missing root is 404, and an unreadable root answers like a missing
	// one (`check_tree_root`), so the 403 never confirms it exists. A stranger never gets that
	// far: the create gate refuses it first (MG-828).
	("MG-827", "owner@alice", "", PART_UNDER_MISSING, "404"),
	("MG-828", "stranger@alice", "root@alice", PART_UNDER_OBJ, "403"),
	("MG-832", "m_moderator@club", "cur-chan-closed-w-crdt@club", PART_UNDER_OBJ, "404"),
	// Mounting a document that does not exist: past the leader gate, a 404.
	("MG-829", "m_leader@club", "", MOUNT_MISSING, "404"),
	// Share links and `idp_` keys carry alice's id_tag without being alice.
	("MG-833", "sharelink-r@alice", "tenant-blob-d-active@alice", MOVE_TO_FOLDER, "Deny"),
	("MG-834", "sharelink-w@alice", "tenant-blob-d-active@alice", MOVE_TO_FOLDER, "Deny"),
	("MG-835", "idp-key@alice", "tenant-blob-d-active@alice", MOVE_TO_FOLDER, "Deny"),
	("MG-836", "sharelink-r@alice", "tenant-blob-p-trashed@alice", RESTORE_TO_FOLDER, "Deny"),
	("MG-837", "sharelink-w@alice", "tenant-blob-p-trashed@alice", RESTORE_TO_FOLDER, "Deny"),
	("MG-838", "idp-key@alice", "tenant-blob-p-trashed@alice", RESTORE_TO_FOLDER, "Deny"),
	("MG-839", "sharelink-r@alice", "root@alice", PART_UNDER_OBJ, "Deny"),
	// The write link is scoped to `root@alice`, so a part under it is allowed by design; under
	// another root it is refused.
	("MG-840", "sharelink-w@alice", "tenant-crdt-p-active@alice", PART_UNDER_OBJ, "Deny"),
	("MG-841", "idp-key@alice", "root@alice", PART_UNDER_OBJ, "Deny"),
	("MG-842", "sharelink-r@alice", "", MOUNT_MISSING, "Deny"),
	("MG-843", "sharelink-w@alice", "", MOUNT_MISSING, "Deny"),
	("MG-844", "idp-key@alice", "", MOUNT_MISSING, "Deny"),
	// Unknown-profile expiry (User level), mirroring MG-11..18, plus the credentials that carry
	// the tenant's id_tag without being it.
	("MG-850", "owner@alice", "", SET_EXPIRE_DAYS, "Allow"),
	("MG-851", "m_leader@club", "", SET_EXPIRE_DAYS, "Allow"),
	("MG-852", "apikey-unscoped@alice", "", SET_EXPIRE_DAYS, "Allow"),
	("MG-853", "stranger@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-854", "m_contributor@club", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-855", "sharelink-w@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-856", "owner-scoped-w@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-857", "apikey-dav@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-858", "follower@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-859", "idp-key@alice", "", SET_EXPIRE_DAYS, "Deny"),
	("MG-860", "anon@alice", "", SET_EXPIRE_DAYS, "Deny"),
	// The instance cap on it is Admin-level: SADM writes it (denied: MG-862 grid).
	("MG-861", "owner-sadm@admin", "", SET_EXPIRE_CAP, "Allow"),
	// Manual profile re-sync (`require_leader`). One Allow per tenant: a second one would hit
	// the cooldown (429); the unscoped API key and the cooldown are in `profile_resync_cooldown`.
	("MG-864", "owner@alice", "", RESYNC, "Allow"),
	("MG-865", "m_leader@club", "", RESYNC, "Allow"),
	("MG-866", "stranger@alice", "", RESYNC, "Deny"),
	("MG-867", "m_contributor@club", "", RESYNC, "Deny"),
	("MG-868", "follower@alice", "", RESYNC, "Deny"),
	("MG-869", "sharelink-w@alice", "", RESYNC, "Deny"),
	("MG-870", "owner-scoped-w@alice", "", RESYNC, "Deny"),
	("MG-871", "apikey-dav@alice", "", RESYNC, "Deny"),
	("MG-872", "idp-key@alice", "", RESYNC, "Deny"),
	("MG-873", "anon@alice", "", RESYNC, "Deny"),
	// The cooldown stamp is System-level: no credential writes it.
	("MG-874", "owner@alice", "", SET_RESYNC_AT, "Deny"),
	("MG-875", "m_leader@club", "", SET_RESYNC_AT, "Deny"),
	("MG-876", "owner-sadm@admin", "", SET_RESYNC_AT, "Deny"),
	// Literal segments beside a `{capture}`: the router prefers the literal, so a method it does
	// not register answers 405, never the capture handler with "batch"/"verify"/… as the id.
	// MG-202..204 pin the GET side: `/api/profiles/{idTag}`'s perm check would deny them.
	("MG-877", "owner@alice", "", Get("/api/profiles/resync"), "405"),
	("MG-878", "owner@alice", "", Call("PATCH", "/api/profiles/batch", "{}"), "405"),
	("MG-879", "owner@alice", "", Get("/api/actions/verify"), "405"),
	("MG-880", "owner@alice", "", Call("DELETE", "/api/actions/verify", ""), "405"),
	("MG-881", "owner@alice", "", Call("DELETE", "/api/auth/passkeys/challenge", ""), "405"),
	// Member-bound keys: a community leader's own scoped key, acting as them. Mint and list.
	("MG-975", "m_leader@club", "", MKEY_MINT, "Allow"),
	("MG-976", "m_leader@club", "", Get("/api/auth/member-api-keys"), "Allow"),
	// The key acts as m-leader: files, an upload to the main drive.
	("MG-977", "mkey-leader@club", "", Get("/api/files"), "Allow"),
	(
		"MG-978",
		"mkey-leader@club",
		"",
		Call("POST", "/api/uploads/standard?name=zqm-mkey.txt", "zqm"),
		"Allow",
	),
	// Mint refused below leader, to non-members, to credentials that are not a member's
	// session, to the account (its route is `/api/auth/api-keys`) and to SADM.
	("MG-979", "m_moderator@club", "", MKEY_MINT, "Deny"),
	("MG-980", "m_contributor@club", "", MKEY_MINT, "Deny"),
	("MG-981", "m_follower@club", "", MKEY_MINT, "Deny"),
	("MG-982", "stranger@club", "", MKEY_MINT, "Deny"),
	("MG-983", "anon@club", "", MKEY_MINT, "Deny"),
	("MG-984", "sharelink-r@club", "", MKEY_MINT, "Deny"),
	("MG-985", "idp-ident@club", "", MKEY_MINT, "Deny"),
	("MG-986", "owner@club", "", MKEY_MINT, "Deny"),
	("MG-987", "sadm-visit@alice", "", MKEY_MINT, "Deny"),
	("MG-988", "mkey-leader@club", "", MKEY_MINT, "Deny"),
	("MG-989", "hatted@club", "", MKEY_MINT, "Deny"),
	("MG-990", "apikey-unscoped@club", "", MKEY_MINT, "Deny"),
	// The scope is mandatory: one file or drive entry, no capability, no remote or apkg scope.
	("MG-991", "m_leader@club", "", Call("POST", "/api/auth/member-api-keys", "{}"), "400"),
	("MG-992", "m_leader@club", "", mkey_mint!("carddav:read"), "400"),
	("MG-993", "m_leader@club", "", mkey_mint!("rfile:peer.test:f1~zqm-remote:R"), "400"),
	("MG-994", "m_leader@club", "", mkey_mint!("apkg:publish"), "400"),
	("MG-995", "m_leader@club", "", mkey_mint!("file:*:W,notifications:read"), "400"),
	// The key is no account credential and no session: account keys, settings, actions and
	// the proxy-token broker are all out of its scope.
	("MG-996", "mkey-leader@club", "", Get("/api/auth/api-keys"), "Deny"),
	("MG-997", "mkey-leader@club", "", Get("/api/settings"), "Deny"),
	("MG-998", "mkey-leader@club", "", Call("POST", "/api/actions", r#"{"type":"POST"}"#), "Deny"),
	("MG-999", "mkey-leader@club", "", Call("POST", "/api/auth/proxy-token", "{}"), "Deny"),
	("MG-1000", "mkey-leader@club", "", Get("/api/auth/member-api-keys"), "Deny"),
	// Tenant-bound: club's key on alice's host.
	("MG-1001", "mkey-leader@alice", "", Get("/api/files"), "Deny"),
	// A folder key reaches inside its folder only.
	("MG-1002", "mkey-folder@club", "folderchild-blob-d-active@club", FILE_META, "Allow"),
	("MG-1003", "mkey-folder@club", "tenant-blob-d-active@club", FILE_META, "Deny"),
	// Delete: only the caller's own member keys (key 6 is the account's), and only by a leader.
	("MG-1004", "m_leader@club", "", Call("DELETE", "/api/auth/member-api-keys/6", ""), "Deny"),
	("MG-1005", "m_moderator@club", "", Call("DELETE", "/api/auth/member-api-keys/14", ""), "Deny"),
	// List and delete refuse credentials that carry the tenant's id_tag without being a member.
	("MG-1006", "sharelink-r@club", "", Get("/api/auth/member-api-keys"), "Deny"),
	("MG-1007", "idp-ident@club", "", Get("/api/auth/member-api-keys"), "Deny"),
	("MG-1008", "sharelink-r@club", "", Call("DELETE", "/api/auth/member-api-keys/14", ""), "Deny"),
	("MG-1009", "idp-ident@club", "", Call("DELETE", "/api/auth/member-api-keys/14", ""), "Deny"),
	// A member key carries no DAV capability.
	("MG-1010", "mkey-leader@club", "", CallBasic("PROPFIND", DAV_AB, ""), "Deny"),
	// Community-owned keys: all four routes refuse a moderator, a plain member and a guest
	// (the leader check runs before the body is read).
	("MG-1039", "m_moderator@club", "", CKEY_MINT, "Deny"),
	("MG-1040", "m_moderator@club", "", Get(MKEYS), "Deny"),
	("MG-1041", "m_moderator@club", "", CKEY_PATCH, "Deny"),
	("MG-1042", "m_moderator@club", "", CKEY_DELETE, "Deny"),
	("MG-1043", "m_follower@club", "", CKEY_MINT, "Deny"),
	("MG-1044", "m_follower@club", "", Get(MKEYS), "Deny"),
	("MG-1045", "m_follower@club", "", CKEY_PATCH, "Deny"),
	("MG-1046", "m_follower@club", "", CKEY_DELETE, "Deny"),
	("MG-1047", "stranger@club", "", CKEY_MINT, "Deny"),
	("MG-1048", "stranger@club", "", Get(MKEYS), "Deny"),
	("MG-1049", "stranger@club", "", CKEY_PATCH, "Deny"),
	("MG-1050", "stranger@club", "", CKEY_DELETE, "Deny"),
	// A community key is always scoped (file or drive entries, no capability, no `file:*`) and
	// expires within a year; an unknown owner is refused.
	("MG-1051", "m_leader@club", "", Call("POST", MKEYS, r#"{"owner":"community"}"#), "400"),
	("MG-1052", "m_leader@club", "", Call("POST", MKEYS, r#"{"owner":"nobody"}"#), "400"),
	(
		"MG-1053",
		"m_leader@club",
		"",
		Call("POST", MKEYS, r#"{"owner":"community","scopes":"file:__root__:R"}"#),
		"400",
	),
	("MG-1054", "m_leader@club", "", CKEY_MINT, "400"),
	("MG-1055", "m_leader@club", "", ckey_mint!("file:*:R", "2099-01-01T00:00:00Z"), "400"),
	("MG-1056", "m_leader@club", "", ckey_mint!("caldav:read", "2099-01-01T00:00:00Z"), "400"),
	(
		"MG-1057",
		"m_leader@club",
		"",
		ckey_mint!("file:__root__:R,caldav:read", "2099-01-01T00:00:00Z"),
		"400",
	),
	// The keys act as club, within their scope: the main drive read-only, one folder.
	("MG-1058", "ckey-drive@club", "", Get("/api/files"), "Allow"),
	(
		"MG-1059",
		"ckey-drive@club",
		"",
		Call("POST", "/api/uploads/standard?name=zqm-ckey.txt", "zqm"),
		"Deny",
	),
	("MG-1060", "ckey-folder@club", "folderchild-blob-d-active@club", FILE_META, "Allow"),
	("MG-1061", "ckey-folder@club", "tenant-blob-d-active@club", FILE_META, "Deny"),
	// A scopeless community key (adapter-seeded) fails closed at use.
	("MG-1062", "ckey-unscoped@club", "", Get("/api/files"), "Deny"),
	// No session, no account credential: key management, account keys and settings are out.
	("MG-1063", "ckey-drive@club", "", Get(MKEYS), "Deny"),
	("MG-1064", "ckey-drive@club", "", Get("/api/auth/api-keys"), "Deny"),
	("MG-1065", "ckey-drive@club", "", Get("/api/settings"), "Deny"),
	// Roll and per-key audit: gated like PATCH (leader only).
	("MG-1066", "m_moderator@club", "", CKEY_ROLL, "Deny"),
	("MG-1067", "m_moderator@club", "", CKEY_AUDIT, "Deny"),
	("MG-1068", "m_follower@club", "", CKEY_ROLL, "Deny"),
	("MG-1069", "m_follower@club", "", CKEY_AUDIT, "Deny"),
	("MG-1070", "stranger@club", "", CKEY_ROLL, "Deny"),
	("MG-1071", "stranger@club", "", CKEY_AUDIT, "Deny"),
	("MG-1072", "m_leader@club", "", CKEY_AUDIT, "Allow"),
	("MG-1073", "ckey-drive@club", "", CKEY_AUDIT, "Deny"),
	// The owner routes edit only the account's own keys: member key 14, community key 19.
	(
		"MG-1078",
		"owner@club",
		"",
		Call("PATCH", "/api/auth/api-keys/14", r#"{"name":"zqm"}"#),
		"403",
	),
	(
		"MG-1079",
		"owner@club",
		"",
		Call("PATCH", "/api/auth/api-keys/19", r#"{"name":"zqm"}"#),
		"403",
	),
	// `bulk` is for the account's own keys; an unknown tier is refused everywhere.
	("MG-1080", "m_leader@club", "", MKEY_BULK, "403"),
	(
		"MG-1081",
		"m_leader@club",
		"",
		Call("POST", MKEYS, r#"{"scopes":"file:*:W","rateTier":"turbo"}"#),
		"400",
	),
	("MG-1082", "m_leader@club", "", Call("PATCH", CKEY_19, r#"{"rateTier":"bulk"}"#), "403"),
	("MG-1083", "m_moderator@club", "", MKEY_BULK, "Deny"),
	(
		"MG-1084",
		"apikey-file@alice",
		"",
		Call("PATCH", "/api/auth/api-keys/2", r#"{"rateTier":"bulk"}"#),
		"Deny",
	),
	(
		"MG-1085",
		"owner@alice",
		"",
		Call(
			"POST",
			"/api/auth/api-keys",
			r#"{"name":"zqm-tier","scopes":"file:__root__:R","rateTier":"turbo"}"#,
		),
		"400",
	),
];

/// A member key asking for the `bulk` tier.
const MKEY_BULK: Route = Call("POST", MKEYS, r#"{"scopes":"file:*:W","rateTier":"bulk"}"#);
const CKEY_19: &str = "/api/auth/member-api-keys/19";

/// Placement targets: a parent / root that does not exist, alice's Direct canonical folder.
const MOVE_TO_MISSING: Route = Call("PATCH", "/api/files/{entry}", r#"{"parentId":"zqm-missing"}"#);
const MOVE_TO_FOLDER: Route =
	Call("PATCH", "/api/files/{entry}", r#"{"parentId":"f1~zqm-alice-folder-blob-d-active"}"#);
/// Into alice's public folder `folder-blob-p-active` (the read-only root of `multi@alice`).
const MOVE_TO_P_FOLDER: Route =
	Call("PATCH", "/api/files/{entry}", r#"{"parentId":"f1~zqm-alice-folder-blob-p-active"}"#);
const RESTORE_TO_MISSING: Route =
	Call("POST", "/api/files/{entry}/restore", r#"{"parentId":"zqm-missing"}"#);
const RESTORE_TO_FOLDER: Route = Call(
	"POST",
	"/api/files/{entry}/restore",
	r#"{"parentId":"f1~zqm-alice-folder-blob-d-active"}"#,
);
const PART_UNDER_MISSING: Route = Call(
	"POST",
	"/api/files",
	r#"{"fileType":"CRDT","contentType":"cloudillo/quillo","fileName":"zqm-part","rootId":"zqm-missing"}"#,
);
const PART_UNDER_OBJ: Route = Call(
	"POST",
	"/api/files",
	r#"{"fileType":"CRDT","contentType":"cloudillo/quillo","fileName":"zqm-part","rootId":"{obj}"}"#,
);
const MOUNT_MISSING: Route =
	Call("POST", "/api/site/mounts", r#"{"docFileId":"zqm-missing","mountPath":"/zqm"}"#);

/// Lifecycle routes on `{entry}`: a rename, a move to the tenant top level, a permanent delete.
const RENAME: Route = Call("PATCH", "/api/files/{entry}", r#"{"fileName":"zqm-renamed"}"#);
const MOVE_TO_TOP: Route = Call("PATCH", "/api/files/{entry}", r#"{"parentId":null}"#);
const PURGE: Route = Call("DELETE", "/api/files/{entry}?permanent=true", "");
/// Proxy tokens an `rfile:peer.test:…` key must not get: another node, its node with a hat.
const PROXY_TO_OTHER: Route =
	Call("POST", "/api/auth/proxy-token", r#"{"idTag":"zqm-other.test"}"#);
const PROXY_WITH_HAT: Route =
	Call("POST", "/api/auth/proxy-token", r#"{"idTag":"peer.test","hat":"club.test"}"#);

/// `GET /api/file-changes` with `{entry}` (a folder) as the root, the main drive, a room.
const CHANGES_ENTRY: Route = Get("/api/file-changes?root={entry}&since=0");
const CHANGES_MAIN: Route = Get("/api/file-changes?root=__root__&since=0");
const CHANGES_ROOM: Route = Get("/api/file-changes?root=~open-contrib&since=0");
/// The change feed of alice's `close-friends` room drive.
const CHANGES_CF: Route = Get("/api/file-changes?root=~close-friends&since=0");
/// `{entry}` moved to the top level of alice's `close-friends` room (another drive).
const MOVE_TO_CF: Route = Call(
	"PATCH",
	"/api/files/{entry}",
	r#"{"parentId":null,"channel":"@alice.test~close-friends"}"#,
);
/// A CRDT created at the main drive's top level (no parent, no channel).
const MAIN_CREATE: &str =
	r#"{"fileType":"CRDT","contentType":"cloudillo/quillo","fileName":"zqm-drive-main"}"#;

/// The change feed on a folder root (`folder@alice`) the credential cannot read, or holds
/// scoped to something other than that folder (doc link, doc `file:` key, app token), or as a
/// guest or `idp_` key. Keys and links scoped to the folder itself are MG-743..MG-745.
const CHANGES_ROUTES: &[(&str, Route)] = &[("MG-711", CHANGES_ENTRY)];
const CHANGES_DENIED: &[&str] = &[
	"anon@alice",
	"stranger@alice",
	"follower@alice",
	"g_read@alice",
	"via-embed@alice",
	"sharelink-r@alice",
	"sharelink-w@alice",
	"owner-scoped-r@alice",
	"idp-key@alice",
	"idp-ident@alice",
	"apikey-file@alice",
	"apkg-publish@alice",
];

/// Content replace and version routes; `{entry}` is a BLOB. `f1~zqm-nover` is in no history.
const VER_LIST: Route = Call("GET", "/api/files/{entry}/versions", "");
const VER_LIST_CURRENT: Route = Call("GET", "/api/files/{entry}/versions?current=true", "");
const VER_PUT: Route = Call("PUT", "/api/files/{entry}/content", "zqm");
const VER_GET: Route = Call("GET", "/api/files/{entry}/versions/f1~zqm-nover", "");
const VER_RESTORE: Route = Call("POST", "/api/files/{entry}/versions/f1~zqm-nover/restore", "");
const VER_COPY: Route =
	Call("POST", "/api/files/{entry}/duplicate", r#"{"fromVersion":"f1~zqm-nover"}"#);
const VER_POLICY: Route = Call("GET", "/api/files/{entry}/version-policy", "");
const VER_DELETE: Route = Call("DELETE", "/api/files/{entry}/versions/f1~zqm-nover", "");
const VER_NAME: Route =
	Call("PUT", "/api/files/{entry}/versions/f1~zqm-nover/name", r#"{"name":"x"}"#);
/// A BLOB in a community folder, which a contributor writes (MG-287).
const VER_CLUB: &str = "folderchild-blob-d-active@club";

const PATCH_QUOTA: Route =
	Call("PATCH", "/api/admin/tenants/trash.test", r#"{"storageQuotaOverride":1073741824}"#);
const PATCH_QUOTA_CLEAR: Route =
	Call("PATCH", "/api/admin/tenants/trash.test", r#"{"storageQuotaOverride":null}"#);
const ADMIN_ROTATE: Route = Call("POST", "/api/admin/tenants/trash.test/signing-keys/rotate", "");
const UPLOAD_RESTORE: Route = Call("POST", "/api/uploads/standard?name=restore", "zqm");
const UPLOAD_NO_PARENT: Route = Call("POST", "/api/uploads/standard?name=zqm-dev.txt", "zqm");
const ACTIVATE_UNKNOWN: Route = Call("POST", "/api/idp/activate", r#"{"refId":"zqref-unknown"}"#);

const CAL_EV1: &str = "/api/calendars/1/objects/zqm-ev1";
const CAL_EXCS: &str = "/api/calendars/1/objects/zqm-ev1/exceptions";
const CAL_EXC: &str =
	concat!("/api/calendars/1/objects/zqm-ev1/exceptions/", crate::objects::pim_rid!());
const CAL3_EXC: &str =
	concat!("/api/calendars/3/objects/zqm-ev1/exceptions/", crate::objects::pim_rid!());
const AB_C1: &str = "/api/address-books/1/contacts/zqm-c1";
const CAL_OBJECT_POST_1: Route = Call("POST", "/api/calendars/1/objects", "{}");
const DAV_AB: &str = "/dav/addressbooks/";
const DAV_AB_ZQM: &str = "/dav/addressbooks/zqm-ab/";
const DAV_CAL: &str = "/dav/calendars/";
const DAV_C1: &str = "/dav/addressbooks/zqm-ab/zqm-c1.vcf";
const DAV_NEW_VCF: &str = "/dav/addressbooks/zqm-ab/zqm-dav.vcf";
const DAV_EV1: &str = "/dav/calendars/zqm-cal/zqm-ev1.ics";
const VCARD: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:zqm-dav\r\nFN:Zqm\r\nEND:VCARD\r\n";

const DAV_PRINCIPAL: &str = "/dav/principal/";
const PUT_ZQM_TYPE: Route =
	Call("POST", "/api/communities", r#"{"idTag":"zqm-new.test","type":"zqm"}"#);
const UNTAG_OBJ: &str = "/api/files/{entry}/tags/zqm";
const REFRESH_CONNECTED: Route = Call("POST", "/api/profiles/connected.test/refresh", "");
const REFRESH_MEMBER: Route = Call("POST", "/api/profiles/m-follower.test/refresh", "");
const PROXY_TO_PEER: Route = Call("POST", "/api/auth/proxy-token", r#"{"idTag":"peer.test"}"#);
const AB_CONTACT_POST: Route = Call("POST", "/api/address-books/zqm/contacts", "{}");
const CAL_OBJECT_POST: Route = Call("POST", "/api/calendars/zqm/objects", "{}");
const SITE_MOUNT: Route = Call("POST", "/api/site/mounts", "{}");
const SITE_UNMOUNT: Route = Call("DELETE", "/api/site/mounts/zqm", "");
const SITE_ROLLBACK: Route = Call("POST", "/api/site/rollback", "{}");
const REF_WELCOME2_DEL: Route = Call("DELETE", "/api/refs/{ref:zqref-club-welcome2}", "");
const REF_REGISTER_PATCH: Route =
	Call("PATCH", "/api/refs/{ref:zqref-alice-register}", r#"{"description":"zqm"}"#);

const CONN_EMPTY_SUB: Route =
	Call("POST", "/api/actions", r#"{"type":"CONN","subType":"","audienceTag":"zqm-nobody.test"}"#);
const CONN_XYZ_SUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"CONN","subType":"XYZ","audienceTag":"zqm-nobody.test"}"#,
);

const SITES_PATCH: Route = Call("PATCH", "/api/site", "{}");
const SITES_PUBLISH: Route = Call("POST", "/api/site/publish", "{}");
const AB_PATCH: Route = Call("PATCH", "/api/address-books/zqm", "{}");
const CAL_PATCH: Route = Call("PATCH", "/api/calendars/zqm", "{}");
const PUSH_SUB_DEL: Route = Call("DELETE", "/api/notifications/subscriptions/zqm", "");
const PROF_SETTING_GET: Route = Get("/api/profiles/m-contributor.test/settings/zqm.k");

const REF_IDP_STATUS: Route = Get("/api/refs/zqref-alice-welcome/idp-status");
const REF_IDP_RESEND: Route = Call("POST", "/api/refs/zqref-alice-welcome/idp/resend", "");

const CONN_ACC_NOBODY: Route =
	Call("POST", "/api/actions", r#"{"type":"CONN:ACC","audienceTag":"zqm-nobody.test"}"#);

const INVT_CLUB: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"INVT","subject":"@club.test","audienceTag":"zqm-invitee.test"}"#,
);

const REF_PATCH_W: Route =
	Call("PATCH", "/api/refs/{ref:zqref-alice-r}", r#"{"accessLevel":"write"}"#);
const REF_SHARE_OBJ: Route =
	Call("POST", "/api/refs", r#"{"type":"share.file","resourceId":"{obj}","accessLevel":"R"}"#);
const SHARE_U: &str = r#"{"subjectType":"user","subjectId":"zqm-l.test","permission":"read"}"#;

const POST_ZQM: Route = Call("POST", "/api/actions", r#"{"type":"POST","content":"zqm"}"#);
const REF_REGISTER: Route = Call("POST", "/api/refs", r#"{"type":"register"}"#);
const FORMAT_HELD_DEL: Route = Call("DELETE", "/api/doc-formats/zqm%2Fheld", "");
const MFA_BOGUS: &str = r#"{"mfaToken":"zqm-bogus","code":"123456"}"#;
const ME_FULL: Route = Fields("/api/me/full", &["extra.zqmconn"]);

/// `/api/admin/*` routes beyond the two listings, each refused to every [`ADMIN_DENIED`]
/// credential. Ids continue [`MG`]; bodies are empty, as the gate refuses before any handler.
const ADMIN_ROUTES: &[(&str, Route)] = &[
	("MG-214", Call("POST", "/api/admin/tenants/trash.test/password/reset", "{}")),
	("MG-215", Call("POST", "/api/admin/tenants/trash.test/purge", "{}")),
	("MG-216", Call("POST", "/api/admin/email/test", "{}")),
	("MG-217", Get("/api/admin/certificates")),
	("MG-218", Call("POST", "/api/admin/db/maintenance", "{}")),
	("MG-863", Call("POST", "/api/admin/gc", "{}")),
	("MG-219", Call("POST", "/api/admin/proxy-sites", "{}")),
	// The fixture's one proxy site.
	("MG-220", Get("/api/admin/proxy-sites/1")),
	("MG-221", Call("PATCH", "/api/admin/proxy-sites/1", "{}")),
	("MG-222", Call("DELETE", "/api/admin/proxy-sites/1", "")),
	("MG-223", Call("POST", "/api/admin/proxy-sites/1/renew", "{}")),
	("MG-224", Call("POST", "/api/admin/community-invites", "{}")),
	("MG-496", Get("/api/admin/audit")),
	("MG-1115", Get("/api/admin/doc-schemas")),
	("MG-1129", Get("/api/admin/memory")),
	("MG-497", Get("/api/admin/audit")),
	("MG-498", Call("POST", "/api/admin/tenants/trash.test/mfa/reset", "{}")),
	("MG-499", Call("POST", "/api/admin/tenants/trash.test/suspend", "{}")),
	("MG-500", Call("POST", "/api/admin/tenants/trash.test/resume", "{}")),
	("MG-501", Call("PATCH", "/api/admin/tenants/trash.test", r#"{"expiresAt":null}"#)),
	("MG-516", Get("/api/admin/backup")),
	("MG-517", Call("POST", "/api/admin/backup", "{}")),
	("MG-564", Call("POST", "/api/admin/tenants/trash.test/signing-keys/rotate", "")),
	("MG-565", Call("POST", "/api/admin/tenants/trash.test/signing-keys/zqm/revoke", "")),
	("MG-566", Call("POST", "/api/admin/tenants/trash.test/export", "")),
	("MG-610", PATCH_QUOTA),
];

/// Every credential short of SADM's unscoped session: SADM itself is scoped down last.
const ADMIN_DENIED: &[&str] = &[
	"owner@alice",
	"follower@alice",
	"idp-mgmt@alice",
	"apikey-dav@alice",
	"apkg-publish@alice",
	"m_leader@club",
	"apikey-unscoped@alice",
	"owner-scoped-r@alice",
	"anon@alice",
	"sadm-scoped@admin",
	"stranger@alice",
	"sharelink-r@alice",
	"idp-ident@alice",
	"idp-key@alice",
];

/// The account's own credentials (`require_tenant_self`), refused to every
/// [`OWNER_CRED_DENIED`] credential on alice's real key 1. Ids continue [`MG`].
const OWNER_CRED_ROUTES: &[(&str, Route)] = &[
	("MG-315", Get("/api/auth/api-keys/1")),
	("MG-316", Call("PATCH", "/api/auth/api-keys/1", r#"{"name":"zqm"}"#)),
	("MG-317", Call("DELETE", "/api/auth/api-keys/1", "")),
	("MG-318", Call("POST", "/api/auth/api-keys", "{}")),
	("MG-319", Call("POST", "/api/auth/passkeys", "{}")),
	("MG-320", Call("POST", "/api/auth/passkeys/challenge", "{}")),
	("MG-391", Call("DELETE", "/api/auth/passkeys/zqm", "")),
	("MG-502", Get("/api/auth/totp")),
	("MG-503", Call("POST", "/api/auth/totp/enroll", r#"{"password":"zqm"}"#)),
	("MG-504", Call("POST", "/api/auth/totp/confirm", r#"{"code":"123456"}"#)),
	("MG-505", Call("DELETE", "/api/auth/totp", r#"{"code":"123456"}"#)),
	// In `session()`, gated by `is_tenant_self` inside the handler.
	("MG-506", Get("/api/auth/audit")),
	("MG-1076", API_KEY_ROLL),
	("MG-1077", Get("/api/auth/audit?keyId=1")),
];

/// SADM visiting alice is refused too (`require_tenant_self`); its TOTP and audit rows are
/// MG-531..535.
const OWNER_CRED_DENIED: &[&str] = &[
	"stranger@alice",
	"sharelink-r@alice",
	"anon@alice",
	"idp-ident@alice",
	"idp-mgmt@alice",
	"follower@alice",
	"apkg-publish@alice",
	"apikey-dav@alice",
	"owner-scoped-r@alice",
	"sadm-visit@alice",
	"mkey-leader@alice",
];

/// Signing keys and data export (`owner_credentials()`, `data_export()`: `require_tenant_self`),
/// refused to everyone but the account. Community members are club rows: the routes are
/// host-relative. The unknown key id is never reached: the gate refuses first.
const OWNER_DATA_ROUTES: &[(&str, Route)] = &[
	("MG-567", Get("/api/auth/signing-keys")),
	("MG-568", Call("POST", "/api/auth/signing-keys/rotate", "")),
	("MG-569", Call("POST", "/api/auth/signing-keys/zqm/revoke", "")),
	("MG-570", Call("POST", "/api/export", "")),
	("MG-571", Get("/api/export")),
	("MG-572", Get("/api/export/download")),
];
const OWNER_DATA_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"idp-key@alice",
	"idp-ident@alice",
	"owner-scoped-r@alice",
	"anon@alice",
	"m_leader@club",
	"m_contributor@club",
];

/// Room management on club, refused below a leader and to every non-member credential.
const CHAN_WRITE_ROUTES: &[(&str, Route)] = &[
	("CH-121", ChanCreate("zqm-grid")),
	("CH-122", ChanPatch("open-contrib")),
	("CH-123", ChanDelete("mods")),
	("CH-124", ChanMembers("closed-w")),
];
const CHAN_WRITE_DENIED: &[&str] = &[
	"stranger@club",
	"m_follower@club",
	"sharelink-r@club",
	"idp-mgmt@club",
	"anon@club",
	"hatted-scoped@club",
];

/// Room management on alice, refused to every non-account credential.
const CHAN_WRITE_ALICE: &[(&str, Route)] = &[
	("CH-125", ChanCreate("zqm-grid-a")),
	("CH-126", ChanPatch("close-friends")),
	("CH-127", ChanDelete("close-friends")),
	("CH-128", ChanMembers("close-friends")),
];
const CHAN_WRITE_ALICE_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"owner-scoped-r@alice",
	"apkg-publish@alice",
	"apikey-dav@alice",
	"idp-ident@alice",
	"anon@alice",
];

/// Settings are read with the standing that writes them: no link or capability credential.
const SETTINGS_READ_ROUTES: &[(&str, Route)] = &[
	("MG-381", Get("/api/settings")),
	("MG-382", Get("/api/settings?prefix=profile")),
];
const SETTINGS_READ_DENIED: &[&str] = &[
	"sharelink-r@alice",
	"apikey-dav@alice",
	"apkg-publish@alice",
	"idp-ident@alice",
	"anon@alice",
	"owner-scoped-r@alice",
];

/// Settings writes at the User level: the unscoped tenant or a leader (MG-11..18).
const SETTINGS_WRITE_ROUTES: &[(&str, Route)] = &[
	("MG-470", SET_USER),
	("MG-471", Call("DELETE", "/api/settings/file.sync_max_vis?level=tenant", "")),
];
const SETTINGS_WRITE_DENIED: &[&str] = &[
	"sharelink-r@alice",
	"anon@alice",
	"apkg-publish@alice",
	"idp-ident@alice",
	"follower@alice",
];

/// Admin-level settings writes (MG-536..543, MG-861, MG-1126 and MG-1130 are SADM's Allow rows).
/// The tenant owner is refused too: Global keys are instance-wide, and Tenant/Admin keys bound the
/// owner's own session, API keys, trash and profile retention (as `auth.session_timeout`, MG-20).
const ADMIN_SETTINGS_ROUTES: &[(&str, Route)] = &[
	("MG-546", SET_PEERS),
	("MG-547", SET_PUSH_ALLOWED),
	("MG-548", SET_COMMUNITY),
	("MG-549", SET_TILES),
	("MG-550", SET_ALERT_EMAIL),
	("MG-551", SET_REMEMBER),
	("MG-552", SET_TRASH_DAYS),
	("MG-862", SET_EXPIRE_CAP),
	("MG-1127", SET_CACHE_MB),
	("MG-1131", SET_CACHE_IDLE),
];
const ADMIN_SETTINGS_DENIED: &[&str] = &[
	"owner@alice",
	"follower@alice",
	"stranger@alice",
	"sharelink-r@alice",
	"idp-key@alice",
	"owner-scoped-r@alice",
	"apikey-unscoped@alice",
	"m_leader@club",
	"anon@alice",
];

/// `readable_by_all` keys stay closed to scoped tokens, links and keys (MG-544/545 allow).
const READABLE_ALL_ROUTES: &[(&str, Route)] = &[("MG-553", GET_COMMUNITY), ("MG-554", GET_TILES)];
const READABLE_ALL_DENIED: &[&str] =
	&["owner-scoped-r@alice", "sharelink-r@alice", "idp-key@alice", "anon@alice"];

/// The site routes beyond `GET /api/site` (`require_leader`).
const SITE_ROUTES: &[(&str, Route)] = &[
	("MG-461", SITES_PATCH),
	("MG-462", Get("/api/site/pages")),
	("MG-463", SITES_PUBLISH),
	("MG-464", SITE_MOUNT),
	("MG-465", SITE_UNMOUNT),
	("MG-466", SITE_ROLLBACK),
];
const SITE_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"anon@alice",
	"apkg-publish@alice",
	"apikey-dav@alice",
	"idp-ident@alice",
	"owner-scoped-r@alice",
];

/// Push, reindex and the contact listing (`require_leader`); `apikey-dav` reads contacts
/// (MG-246), so it is in neither list (MG-474, 475 for the rest).
const LEADER_MISC_ROUTES: &[(&str, Route)] = &[
	("MG-467", Call("DELETE", "/api/notifications/subscriptions/1", "")),
	("MG-468", REINDEX),
	("MG-469", Get("/api/contacts")),
];
const LEADER_MISC_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"anon@alice",
	"apkg-publish@alice",
	"idp-ident@alice",
	"owner-scoped-r@alice",
];

/// A file's share by id: its managers'. The manager check runs before the share-id lookup
/// (`cloudillo-file/src/share.rs:216`), so share 1 need not belong to the file.
const SHARE_WRITE_ROUTES: &[(&str, Route)] = &[
	("MG-472", Call("PATCH", "/api/files/{entry}/shares/1", "{}")),
	("MG-473", Call("DELETE", "/api/files/{entry}/shares/1", "")),
];
const SHARE_WRITE_DENIED: &[&str] = &[
	"anon@alice",
	"follower@alice",
	"stranger@alice",
	"g_read@alice",
	"apkg-publish@alice",
	"apikey-dav@alice",
	"idp-ident@alice",
	"sharelink-w@alice",
];

/// The version routes refused to every [`VERSION_DENIED`] credential: no write access, or a
/// scope whose root does not strictly contain the object (doc share link, `idp_` key, doc
/// `file:` key, app token, the folder-rooted `device@alice` on a BLOB outside its folder).
const VERSION_ROUTES: &[(&str, Route)] = &[
	("MG-706", VER_LIST),
	("MG-707", VER_PUT),
	("MG-708", VER_GET),
	("MG-709", VER_RESTORE),
	("MG-710", VER_COPY),
	("MG-814", VER_POLICY),
	("MG-815", VER_DELETE),
	("MG-816", VER_NAME),
	("MG-821", VER_LIST_CURRENT),
];
const VERSION_DENIED: &[&str] = &[
	"anon@alice",
	"stranger@alice",
	"follower@alice",
	"g_read@alice",
	"sharelink-r@alice",
	"sharelink-w@alice",
	"idp-ident@alice",
	"idp-key@alice",
	"apikey-file@alice",
	"apkg-publish@alice",
	"device@alice",
];

/// The account's own PIM, sites, refs, apps and push: never a link's or an `idp_` key's.
const ACCOUNT_ROUTES: &[(&str, Route)] = &[
	("MG-383", ADDR_BOOKS),
	("MG-384", CALENDARS),
	("MG-385", SITES),
	("MG-386", Get("/api/refs")),
	("MG-387", APPS_INSTALLED),
	("MG-388", PUSH_SUB),
	("MG-657", NOTIF_LIST),
];
/// Not `apikey-dav`: it reads address books and calendars (MG-59, MG-66).
const ACCOUNT_DENIED: &[&str] = &[
	"sharelink-r@alice",
	"idp-mgmt@alice",
	"idp-ident@alice",
	"stranger@alice",
	"follower@alice",
	"anon@alice",
	"apkg-publish@alice",
	"owner-scoped-r@alice",
];

/// The PIM by-id routes (`require_leader`; a DAV key its own capability), refused to every
/// [`CAL_DENIED`] credential. Bodies are empty: the gate refuses before any handler.
const CAL_ROUTES: &[(&str, Route)] = &[
	("MG-392", Get("/api/calendars/1")),
	("MG-393", Get("/api/calendars/1/objects")),
	("MG-394", Get(CAL_EV1)),
	("MG-395", Call("PUT", CAL_EV1, "")),
	("MG-396", Call("PATCH", CAL_EV1, "")),
	("MG-397", Call("DELETE", CAL_EV1, "")),
	("MG-398", Call("POST", "/api/calendars/1/objects/zqm-ev1/split", "")),
	("MG-399", Get(CAL_EXCS)),
	("MG-400", Get(CAL_EXC)),
	("MG-401", Call("PUT", CAL_EXC, "")),
	("MG-402", Call("PATCH", CAL_EXC, "")),
	("MG-403", Call("DELETE", CAL_EXC, "")),
	("MG-404", Call("POST", "/api/calendars", "")),
	("MG-405", Call("DELETE", "/api/calendars/1", "")),
];
const CAL_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"owner-scoped-r@alice",
	"apkg-publish@alice",
	"idp-ident@alice",
	"anon@alice",
	"apikey-carddav-r@alice",
];
const AB_ROUTES: &[(&str, Route)] = &[
	("MG-406", Get("/api/address-books/1/contacts")),
	("MG-407", Get(AB_C1)),
	("MG-408", Call("PUT", AB_C1, "")),
	("MG-409", Call("PATCH", AB_C1, "")),
	("MG-410", Call("DELETE", AB_C1, "")),
	("MG-411", Call("POST", "/api/address-books/1/import", "")),
	("MG-412", Call("POST", "/api/address-books", "")),
	("MG-413", Call("DELETE", "/api/address-books/1", "")),
	("MG-414", Call("POST", "/api/address-books/1/contacts", "")),
];
/// [`CAL_DENIED`] less `apikey-carddav-r`, which reads address books (MG-424).
const AB_DENIED: &[&str] = &[
	"stranger@alice",
	"follower@alice",
	"sharelink-r@alice",
	"owner-scoped-r@alice",
	"apkg-publish@alice",
	"idp-ident@alice",
	"anon@alice",
];

const KEPT_ALICE: &str = "cur-kept-main@alice";
const KEPT_CLUB: &str = "cur-kept-main@club";
/// Owned by `m_contributor`, as the `-t` twin (the tenant's to move) and the `-trash` one.
const KEPT_MEMBER: &str = "cur-kept-member@club";
const KEPT_MEMBER_T: &str = "cur-kept-member-t@club";
const KEPT_OPEN: &str = "cur-kept-open@club";
/// In the closed room; `m_leader`, off its roster, holds an `A` share on it.
const KEPT_CLOSED: &str = "cur-kept-closed@club";
const KEPT_LEVEL: &str = "kept-crdt-d-active@alice";

/// Share to the document the file is kept for: everybody here reads it.
const KEPT_SHARE_FILE: Route = Call(
	"POST",
	SHARES_OBJ,
	r#"{"subjectType":"file","subjectId":"{kept_for}","permission":"read"}"#,
);
const ATTACH_OBJ: Route = Call(
	"POST",
	"/api/actions",
	r#"{"type":"POST","subType":"IMG","content":"zqm","attachments":["{obj}"]}"#,
);
const PIN_OWN: Route = Call(
	"POST",
	"/api/files",
	r#"{"fileType":"CRDT","sourceFileId":"{obj}","sourceIdTag":"alice.test"}"#,
);
const SITE_MOUNT_OBJ: Route =
	Call("POST", "/api/site/mounts", r#"{"docFileId":"{obj}","mountPath":"/zqm-kept"}"#);

/// The `want` of a row the oracle decides: [`kept_want`].
const ORACLE: &str = "Oracle";

/// Routes that show a file to more people where it is: publish it, link it, share it to a file or
/// a link, and widen a link it has (a used-up or lapsed one works again).
const EXPOSE_ROUTES: GridRoutes = &[
	("MG-1177", Call("PATCH", "/api/files/{entry}", r#"{"visibility":"public"}"#)),
	("MG-1178", REF_SHARE_OBJ),
	("MG-1179", KEPT_SHARE_FILE),
	(
		"MG-1180",
		Call(
			"POST",
			SHARES_OBJ,
			r#"{"subjectType":"link","subjectId":"zqm-kept-link","permission":"read"}"#,
		),
	),
	("MG-1181", Call("PATCH", "/api/refs/{ref}", r#"{"count":null,"expiresAt":null}"#)),
	("MG-1182", Call("PATCH", "/api/files/{entry}/shares/{share}", r#"{"expiresAt":null}"#)),
];

/// `(subject, object, want)` columns of [`EXPOSE`].
type ExposeCols = &'static [(&'static str, &'static str, &'static str)];

/// `(routes, (subject, kept file, want))`: every route that can show a kept file to more people,
/// by everybody who might try. Found in `routes/tables/`, not among the callers of
/// `require_can_expose`. Left out, as they show no kept file to more people:
/// - `POST …/duplicate`: who reads an original may copy it, and the copy is a document of its own;
/// - publishing, sharing or moving a folder that contains one: accepted;
/// - a restore from the trash without `parentId`: back to the top level, `crdt_convert_grantee`;
/// - `/api/export`: the tenant's own data, for itself;
/// - `/dav`: address books and calendars only.
///
/// Refusals run before every allowed row; the allowed ones in table order, so each move finds
/// the file elsewhere (a move to where it is would not reach the rule).
const EXPOSE: &[(GridRoutes, ExposeCols)] = &[
	(
		EXPOSE_ROUTES,
		&[
			("owner@alice", KEPT_ALICE, ORACLE),
			("g_admin@alice", KEPT_ALICE, ORACLE),
			("g_write@alice", KEPT_ALICE, ORACLE),
			("stranger@alice", KEPT_ALICE, ORACLE),
			("follower@alice", KEPT_ALICE, ORACLE),
			("anon@alice", KEPT_ALICE, ORACLE),
			("sharelink-w@alice", KEPT_ALICE, ORACLE),
			("idp-ident@alice", KEPT_ALICE, ORACLE),
			("kept-cur-w@alice", KEPT_ALICE, ORACLE),
			("kept-cur-grantee-w@alice", KEPT_ALICE, ORACLE),
			("keptlink-w@alice", KEPT_ALICE, ORACLE),
			// The owner's key scoped to the folder the file is in, with `W`.
			("device@alice", "cur-kept-infolder@alice", ORACLE),
			("m_leader@club", KEPT_CLUB, ORACLE),
			("m_moderator@club", KEPT_CLUB, ORACLE),
			("m_contributor@club", KEPT_CLUB, ORACLE),
			("m_follower@club", KEPT_CLUB, ORACLE),
			("m_contributor@club", KEPT_MEMBER, ORACLE),
			("m_moderator@club", KEPT_MEMBER, ORACLE),
			("owner@club", KEPT_MEMBER_T, ORACLE),
			// The oracle does not model a leader who cannot enter the room.
			("m_leader@club", KEPT_CLOSED, "Deny"),
		],
	),
	// Into a folder: every subject but the stranger and the key writes it.
	(
		&[(
			"MG-1183",
			Call("PATCH", "/api/files/{entry}", r#"{"parentId":"f1~zqm-alice-cur-folder-kept"}"#),
		)],
		&[
			("owner@alice", KEPT_ALICE, ORACLE),
			("g_admin@alice", KEPT_ALICE, ORACLE),
			("g_write@alice", KEPT_ALICE, ORACLE),
			("stranger@alice", KEPT_ALICE, ORACLE),
			("device@alice", "cur-kept-infolder@alice", ORACLE),
		],
	),
	(
		&[(
			"MG-1184",
			Call(
				"PATCH",
				"/api/files/{entry}",
				r#"{"parentId":"f1~zqm-club-folder-blob-d-active"}"#,
			),
		)],
		&[
			("m_leader@club", KEPT_CLUB, ORACLE),
			("m_moderator@club", KEPT_CLUB, ORACLE),
			("m_contributor@club", KEPT_CLUB, ORACLE),
			("m_contributor@club", KEPT_MEMBER, ORACLE),
			("m_moderator@club", KEPT_MEMBER, ORACLE),
			("owner@club", KEPT_MEMBER_T, ORACLE),
			("m_leader@club", KEPT_CLOSED, "Deny"),
		],
	),
	// Into another drive. Out of the open room, only the rule stops the moderator.
	(
		&[("MG-1185", MOVE_TO_CF)],
		&[
			("owner@alice", KEPT_ALICE, ORACLE),
			("g_admin@alice", KEPT_ALICE, ORACLE),
			("g_write@alice", KEPT_ALICE, ORACLE),
		],
	),
	(
		&[(
			"MG-1186",
			Call(
				"PATCH",
				"/api/files/{entry}",
				r#"{"parentId":null,"channel":"@club.test~open-contrib"}"#,
			),
		)],
		&[
			("m_contributor@club", KEPT_MEMBER, ORACLE),
			("m_moderator@club", KEPT_MEMBER, ORACLE),
			("owner@club", KEPT_MEMBER_T, ORACLE),
		],
	),
	(
		&[("MG-1187", Call("PATCH", "/api/files/{entry}", r#"{"parentId":null,"channel":null}"#))],
		&[
			("m_leader@club", KEPT_OPEN, ORACLE),
			("m_moderator@club", KEPT_OPEN, ORACLE),
			("m_contributor@club", KEPT_OPEN, ORACLE),
		],
	),
	// Out of the trash into a folder.
	(
		&[(
			"MG-1188",
			Call(
				"POST",
				"/api/files/{entry}/restore",
				r#"{"parentId":"f1~zqm-alice-cur-folder-kept"}"#,
			),
		)],
		&[
			("owner@alice", "cur-kept-trash@alice", ORACLE),
			("g_admin@alice", "cur-kept-trash@alice", ORACLE),
			("g_write@alice", "cur-kept-trash@alice", ORACLE),
		],
	),
	(
		&[(
			"MG-1189",
			Call(
				"POST",
				"/api/files/{entry}/restore",
				r#"{"parentId":"f1~zqm-club-folder-blob-d-active"}"#,
			),
		)],
		&[
			("m_leader@club", "cur-kept-trash@club", ORACLE),
			("m_moderator@club", "cur-kept-trash@club", ORACLE),
			("m_contributor@club", "cur-kept-trash@club", ORACLE),
			("m_contributor@club", "cur-kept-member-trash@club", ORACLE),
		],
	),
	// Not an exposing route, but the same people: the oracle's answers for a discarded copy
	// (400) and for a document in the trash or gone (404).
	(
		&[("MG-1190", RESTORE_ORIGINAL)],
		&[
			("owner@alice", "discarded-crdt-d-active@alice", ORACLE),
			("g_admin@alice", "discarded-crdt-d-active@alice", ORACLE),
			("owner@alice", "keptofgone-crdt-d-active@alice", ORACLE),
			("owner@alice", "keptoftrashed-crdt-d-active@alice", ORACLE),
			("g_admin@alice", KEPT_LEVEL, ORACLE),
			("g_write@alice", KEPT_LEVEL, ORACLE),
			("stranger@alice", KEPT_LEVEL, ORACLE),
			("kept-scoped-w@alice", KEPT_LEVEL, ORACLE),
			("m_leader@club", "discarded-crdt-d-active@club", ORACLE),
			("m_leader@club", "keptofgone-crdt-d-active@club", ORACLE),
			("m_leader@club", "keptoftrashed-crdt-d-active@club", ORACLE),
			("m_moderator@club", "kept-crdt-d-active@club", ORACLE),
			("m_contributor@club", "kept-crdt-d-active@club", ORACLE),
			("m_leader@club", KEPT_CLOSED, "Deny"),
		],
	),
];

/// The oracle's expectation of `route` by `s` on the kept file `f`, as a row's `want`.
fn kept_want(route: Route, s: &Subject, f: &FileObj) -> &'static str {
	let e = if route == RESTORE_ORIGINAL {
		expected_restore_original(&s.facts, f)
	} else {
		// Links and shares refuse scoped tokens; a move by one leaves its subtree.
		let scoped = matches!(route, Call("PATCH", _, b) if b.contains("visibility"));
		expected_expose(&s.facts, f, scoped)
	};
	match e.rule {
		"file.kept.restore.discarded" => "400",
		"file.kept.restore.no-document" => "404",
		_ if e.outcome == Outcome::Allow => "Allow",
		_ => "Deny",
	}
}

/// `(id, route)` rows of a grid.
type GridRoutes = &'static [(&'static str, Route)];

/// `(routes, denied subjects, object)`: every cell is a Deny.
const GRIDS: &[(GridRoutes, &[&str], &str)] = &[
	(ADMIN_ROUTES, ADMIN_DENIED, ""),
	(OWNER_CRED_ROUTES, OWNER_CRED_DENIED, ""),
	(OWNER_DATA_ROUTES, OWNER_DATA_DENIED, ""),
	(CHAN_WRITE_ROUTES, CHAN_WRITE_DENIED, ""),
	(SETTINGS_READ_ROUTES, SETTINGS_READ_DENIED, ""),
	(ACCOUNT_ROUTES, ACCOUNT_DENIED, ""),
	(CAL_ROUTES, CAL_DENIED, ""),
	(AB_ROUTES, AB_DENIED, ""),
	(SITE_ROUTES, SITE_DENIED, ""),
	(LEADER_MISC_ROUTES, LEADER_MISC_DENIED, ""),
	(SETTINGS_WRITE_ROUTES, SETTINGS_WRITE_DENIED, ""),
	(ADMIN_SETTINGS_ROUTES, ADMIN_SETTINGS_DENIED, ""),
	(READABLE_ALL_ROUTES, READABLE_ALL_DENIED, ""),
	(SHARE_WRITE_ROUTES, SHARE_WRITE_DENIED, "tenant-blob-d-active@alice"),
	(VERSION_ROUTES, VERSION_DENIED, "tenant-blob-d-active@alice"),
	(CHANGES_ROUTES, CHANGES_DENIED, "folder@alice"),
	(CHAN_WRITE_ALICE, CHAN_WRITE_ALICE_DENIED, ""),
];

/// [`MG`] plus the [`GRIDS`] and [`EXPOSE`].
pub fn management_cells() -> Vec<Cell> {
	let mut out = cells(MG);
	for &(routes, subjects, object) in GRIDS {
		for &(id, route) in routes {
			for &subject in subjects {
				let op = format!("{route:?}");
				out.push(Cell { id, op, subject, object, route, want: "Deny" });
			}
		}
	}
	for &(routes, who) in EXPOSE {
		for &(id, route) in routes {
			for &(subject, object, want) in who {
				let op = format!("{route:?}");
				out.push(Cell { id, op, subject, object, route, want });
			}
		}
	}
	out
}

/// MG ids are unique across [`MG`] and every [`GRIDS`] and [`EXPOSE`] route table.
#[test]
fn management_ids_unique() {
	let mut seen = std::collections::HashSet::new();
	let mut tables: Vec<GridRoutes> = Vec::new();
	for &(routes, _, _) in GRIDS {
		if !tables.iter().any(|t| std::ptr::eq(*t, routes)) {
			tables.push(routes);
		}
	}
	let grid_ids = tables.iter().flat_map(|t| t.iter().map(|&(id, _)| id));
	let expose_ids = EXPOSE.iter().flat_map(|(t, _)| t.iter().map(|&(id, _)| id));
	for id in MG.iter().map(|r| r.0).chain(grid_ids).chain(expose_ids) {
		assert!(seen.insert(id), "duplicate curated id {id}");
	}
}

const BATCH_URI: &str = "/api/profiles/batch?idTags=connected.test";
const BATCH: Route = Get(BATCH_URI);

const APRV_TARGET: &str = "cur-aprv-target@club";
const APRV: Route = Call("POST", "/api/actions", r#"{"type":"APRV","subject":"{obj}"}"#);
const APRV_DRAFT: Route =
	Call("POST", "/api/actions", r#"{"type":"APRV","subject":"{obj}","draft":true}"#);
const FLLW_NOBODY: Route =
	Call("POST", "/api/actions", r#"{"type":"FLLW","audienceTag":"zqm-nobody.test"}"#);
const CONN_NOBODY: Route =
	Call("POST", "/api/actions", r#"{"type":"CONN","audienceTag":"zqm-nobody.test"}"#);
const CONN_UPD_NOBODY: Route =
	Call("POST", "/api/actions", r#"{"type":"CONN:UPD","audienceTag":"zqm-nobody.test"}"#);

const OC_POST: &str = "cur-chan-open-contrib-post@club";
const OC_FILE: &str = "cur-chan-open-contrib-file@club";
const OC_CRDT: &str = "cur-chan-open-contrib-crdt@club";
const MODS_POST: &str = "cur-chan-mods-post@club";
const CW_POST: &str = "cur-chan-closed-w-post@club";
const CW_FILE: &str = "cur-chan-closed-w-file@club";
const CW_CRDT: &str = "cur-chan-closed-w-crdt@club";
const GONE_POST: &str = "cur-chan-gone-post@club";
const GONE_FILE: &str = "cur-chan-gone-file@club";
const CF_POST: &str = "cur-chan-close-friends-post@alice";
const CF_FILE: &str = "cur-chan-close-friends-file@alice";
const CF_CRDT: &str = "cur-chan-close-friends-crdt@alice";
const ROOM_SHARED: &str = "cur-room-shared@club";

/// Channel rooms. club: `open-contrib` (contributor+), `mods` (moderator+), `closed-w`
/// (closed, secret, only `m_contributor` rostered), `gone` (deleted); alice: `close-friends`
/// (supporter+). Room objects are Public, so only the room gates them: absent, not redacted.
/// `hatted` maps to contributor. `zqm-scratch` is created by the layer before the rows run.
pub const CH: &[Row] = &[
	// Feed.
	("CH-01", "owner@club", CW_POST, ActList, "Present"),
	("CH-02", "m_contributor@club", OC_POST, ActList, "Present"),
	("CH-03", "m_supporter@club", OC_POST, ActList, "Absent"),
	("CH-04", "m_follower@club", OC_POST, ActList, "Absent"),
	("CH-05", "stranger@club", OC_POST, ActList, "Absent"),
	("CH-06", "anon@club", OC_POST, ActList, "Absent"),
	("CH-07", "hatted@club", OC_POST, ActList, "Present"),
	("CH-08", "m_contributor@club", MODS_POST, ActList, "Absent"),
	("CH-09", "m_moderator@club", MODS_POST, ActList, "Present"),
	("CH-10", "m_contributor@club", CW_POST, ActList, "Present"),
	("CH-11", "m_supporter@club", CW_POST, ActList, "Absent"),
	// A closed room admits the roster only, whatever the role.
	("CH-12", "m_moderator@club", CW_POST, ActList, "Absent"),
	("CH-13", "hatted@club", CW_POST, ActList, "Absent"),
	("CH-14", "owner@club", GONE_POST, ActList, "Present"),
	("CH-15", "m_leader@club", GONE_POST, ActList, "Absent"),
	("CH-16", "owner@alice", CF_POST, ActList, "Present"),
	("CH-17", "anon@alice", CF_POST, ActList, "Absent"),
	// Single-action reads follow the feed.
	("CH-18", "m_contributor@club", CW_POST, ActGet, "Allow"),
	("CH-19", "m_moderator@club", CW_POST, ActGet, "Deny"),
	("CH-20", "hatted@club", CW_POST, ActGet, "Deny"),
	("CH-21", "m_contributor@club", GONE_POST, ActGet, "Deny"),
	// `?channel=` filter.
	("CH-22", "m_contributor@club", OC_POST, ChanFeed("open-contrib"), "Present"),
	("CH-23", "m_contributor@club", CW_POST, ChanFeed("open-contrib"), "Absent"),
	("CH-24", "m_supporter@club", OC_POST, ChanFeed("open-contrib"), "Absent"),
	("CH-25", "hatted@club", CW_POST, ChanFeed("closed-w"), "Absent"),
	// Files.
	("CH-26", "m_contributor@club", CW_FILE, FileList, "Present"),
	("CH-27", "m_moderator@club", CW_FILE, FileList, "Absent"),
	("CH-28", "m_supporter@club", OC_FILE, FileList, "Absent"),
	("CH-29", "hatted@club", CW_FILE, FileList, "Absent"),
	("CH-30", "owner@club", GONE_FILE, FileList, "Present"),
	("CH-31", "m_contributor@club", GONE_FILE, FileList, "Absent"),
	("CH-32", "m_contributor@club", CW_FILE, FileMeta, "Allow"),
	("CH-33", "m_moderator@club", CW_FILE, FileMeta, "Deny"),
	("CH-34", "hatted@club", CW_FILE, FileMeta, "Deny"),
	("CH-35", "stranger@club", OC_FILE, FileMeta, "Deny"),
	("CH-36", "anon@club", OC_FILE, FileMeta, "Deny"),
	("CH-37", "m_contributor@club", GONE_FILE, FileMeta, "Deny"),
	("CH-38", "owner@club", GONE_FILE, FileMeta, "Allow"),
	("CH-39", "stranger@alice", CF_FILE, FileMeta, "Deny"),
	("CH-40", "owner@alice", CF_FILE, FileMeta, "Allow"),
	("CH-41", "m_contributor@club", CW_CRDT, WsCrdt(None), "Allow"),
	("CH-42", "m_moderator@club", CW_CRDT, WsCrdt(None), "Deny"),
	("CH-43", "hatted@club", CW_CRDT, WsCrdt(None), "Deny"),
	("CH-44", "hatted@club", OC_CRDT, WsCrdt(None), "Allow"),
	("CH-45", "m_supporter@club", OC_CRDT, WsCrdt(None), "Deny"),
	// A share grant bypasses the room.
	("CH-46", "g_read@club", CW_FILE, FileMeta, "Allow@Read"),
	("CH-47", "g_read@club", CW_CRDT, WsCrdt(None), "Allow@Read"),
	// Search.
	("CH-48", "m_contributor@club", CW_POST, Search, "Present"),
	("CH-49", "m_moderator@club", CW_POST, Search, "Absent"),
	("CH-50", "stranger@club", OC_FILE, Search, "Absent"),
	("CH-51", "m_contributor@club", OC_FILE, Search, "Present"),
	("CH-52", "m_contributor@club", GONE_POST, Search, "Absent"),
	("CH-53", "owner@club", GONE_POST, Search, "Present"),
	// Porch.
	("CH-54", "m_contributor@club", "", ChanPorch("open-contrib"), "in"),
	("CH-55", "m_supporter@club", "", ChanPorch("open-contrib"), "needs:contributor"),
	("CH-56", "stranger@club", "", ChanPorch("open-contrib"), "needs:contributor"),
	("CH-57", "anon@club", "", ChanPorch("open-contrib"), "needs:contributor"),
	("CH-58", "m_contributor@club", "", ChanPorch("mods"), "needs:moderator"),
	("CH-59", "hatted@club", "", ChanPorch("open-contrib"), "in"),
	("CH-60", "hatted@club", "", ChanPorch("mods"), "needs:moderator"),
	("CH-61", "m_moderator@club", "", ChanPorch("closed-w"), "invitation-only"),
	// Secret room: only the tenant and admins see it on the porch.
	("CH-62", "m_contributor@club", "", ChanPorch("closed-w"), "Absent"),
	("CH-63", "stranger@club", "", ChanPorch("closed-w"), "Absent"),
	("CH-64", "hatted@club", "", ChanPorch("closed-w"), "Absent"),
	("CH-65", "owner@club", "", ChanPorch("closed-w"), "in"),
	("CH-66", "owner@club", "", ChanPorch("gone"), "Absent"),
	// Room facts beyond `status` go to members and admins only.
	("CH-66a", "m_contributor@club", "", ChanPorchKeys("open-contrib"), "minRole+closed"),
	("CH-66b", "m_supporter@club", "", ChanPorchKeys("open-contrib"), "none"),
	("CH-66c", "stranger@club", "", ChanPorchKeys("open-contrib"), "none"),
	("CH-66d", "anon@club", "", ChanPorchKeys("open-contrib"), "none"),
	("CH-66e", "m_moderator@club", "", ChanPorchKeys("closed-w"), "minRole+closed+memberCount"),
	("CH-66f", "owner@club", "", ChanPorchKeys("closed-w"), "minRole+closed+memberCount"),
	// Admin: moderator+ and un-scoped; a hat mapped below moderator is refused.
	("CH-67", "m_contributor@club", "", ChanCreate("zqm-contrib-new"), "Deny"),
	("CH-68", "hatted@club", "", ChanCreate("zqm-hat-new"), "Deny"),
	("CH-69", "anon@club", "", ChanCreate("zqm-anon-new"), "Deny"),
	("CH-70", "m_moderator@club", "", ChanCreate("zqm-mod-new"), "Allow"),
	// The default `room.create_role` is moderator: a supporter may not either.
	("CH-145", "m_supporter@club", "", ChanCreate("zqm-sup-default"), "Deny"),
	("CH-71", "m_contributor@club", "", ChanPatch("zqm-scratch"), "Deny"),
	("CH-72", "hatted@club", "", ChanPatch("zqm-scratch"), "Deny"),
	("CH-73", "m_moderator@club", "", ChanPatch("zqm-scratch"), "Allow"),
	// Channel names are immutable: a `name` key is refused, not silently ignored.
	(
		"CH-151",
		"owner@club",
		"",
		Call("PATCH", "/api/channels/zqm-scratch", r#"{"name":"x"}"#),
		"400",
	),
	// A `null` name is a `name` key too.
	(
		"CH-152",
		"owner@club",
		"",
		Call("PATCH", "/api/channels/zqm-scratch", r#"{"name":null}"#),
		"400",
	),
	// The roster is readable by moderator+ and by its own members; m_contributor is on closed-w's.
	("CH-74", "m_contributor@club", "", ChanMembers("closed-w"), "Allow"),
	("CH-75", "hatted@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-139", "m_supporter@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-140", "stranger@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-141", "hatted-scoped@club", "", ChanMembers("closed-w"), "Deny"),
	// A non-member cannot probe for rooms: a missing one is refused the same way.
	("CH-142", "m_supporter@club", "", ChanMembers("zqm-nope"), "Deny"),
	("CH-76", "anon@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-77", "m_moderator@club", "", ChanMembers("closed-w"), "Allow"),
	// Credentials naming club without being it: a share link and an `idp_` key.
	("CH-143", "sharelink-r@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-144", "idp-mgmt@club", "", ChanMembers("closed-w"), "Deny"),
	("CH-78", "m_contributor@club", "", ChanDelete("zqm-scratch"), "Deny"),
	("CH-79", "hatted@club", "", ChanDelete("zqm-scratch"), "Deny"),
	// Last Allow row: runs after CH-73's patch.
	("CH-80", "m_leader@club", "", ChanDelete("zqm-scratch"), "Allow"),
	// Upload into a room: enterable Allow, not enterable Deny, bad or foreign room 400.
	("CH-81", "m_contributor@club", "", ChanUpload("@club.test~open-contrib"), "Allow"),
	("CH-82", "m_contributor@club", "", ChanUpload("@club.test~closed-w"), "Allow"),
	("CH-83", "m_contributor@club", "", ChanUpload("@club.test~mods"), "Deny"),
	("CH-84", "m_moderator@club", "", ChanUpload("@club.test~closed-w"), "Deny"),
	("CH-85", "hatted@club", "", ChanUpload("@club.test~closed-w"), "Deny"),
	("CH-86", "m_contributor@club", "", ChanUpload("@alice.test~close-friends"), "400"),
	("CH-87", "m_contributor@club", "", ChanUpload("@club.test~zqm-nope"), "400"),
	("CH-88", "m_contributor@club", "", ChanUpload("@club.test~gone"), "400"),
	("CH-89", "m_contributor@club", "", ChanUpload("open-contrib"), "400"),
	// Credentials naming the tenant without being it are gated as guests, not as the tenant.
	("CH-90", "idp-mgmt@alice", CF_POST, ActGet, "Deny"),
	("CH-91", "idp-mgmt@alice", CF_POST, ActList, "Absent"),
	("CH-92", "sharelink-r@club", CW_POST, ActGet, "Deny"),
	("CH-93", "sharelink-r@club", CW_POST, ActList, "Absent"),
	// A drive's root listing (`parentId=__root__&channel=…`) applies the room gate too.
	("CH-94", "owner@club", "tenant-blob-p-active@club", FileListQ(MAIN_ROOT), "Present"),
	("CH-95", "owner@club", CW_FILE, FileListQ(CW_ROOT), "Present"),
	("CH-96", "m_contributor@club", CW_FILE, FileListQ(CW_ROOT), "Present"),
	("CH-97", "m_moderator@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-98", "m_supporter@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-99", "m_follower@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-100", "stranger@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-101", "anon@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-102", "hatted@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	("CH-103", "sharelink-r@club", CW_FILE, FileListQ(CW_ROOT), "Absent"),
	// A share grant bypasses the room, at the root as in a by-id read (CH-46).
	("CH-104", "g_read@club", CW_FILE, FileListQ(CW_ROOT), "Present"),
	("CH-105", "idp-key@alice", CF_FILE, FileListQ(CF_ROOT), "Absent"),
	("CH-106", "stranger@alice", CF_FILE, FileListQ(CF_ROOT), "Absent"),
	// A room's object never lists at the main drive's root.
	("CH-107", "owner@club", CW_FILE, FileListQ(MAIN_ROOT), "Absent"),
	// A link naming club is a guest on the porch: a secret room stays unlisted (CH-62..64).
	("CH-108", "sharelink-r@club", "", ChanPorch("closed-w"), "Absent"),
	// The room caps roles: off the roster, a leader's or moderator's `R` share is all they hold.
	("CH-109", "m_leader@club", ROOM_SHARED, FileMeta, "Allow@Read"),
	("CH-110", "m_leader@club", ROOM_SHARED, FilePatch, "Deny"),
	("CH-111", "m_leader@club", ROOM_SHARED, Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	("CH-112", "m_leader@club", ROOM_SHARED, REF_SHARE_OBJ, "Deny"),
	("CH-113", "m_leader@club", ROOM_SHARED, FileDelete, "Deny"),
	("CH-114", "m_moderator@club", ROOM_SHARED, FileMeta, "Allow@Read"),
	("CH-115", "m_moderator@club", ROOM_SHARED, FilePatch, "Deny"),
	("CH-116", "m_moderator@club", ROOM_SHARED, Call("POST", SHARES_OBJ, SHARE_U), "Deny"),
	("CH-117", "m_moderator@club", ROOM_SHARED, REF_SHARE_OBJ, "Deny"),
	("CH-118", "m_moderator@club", ROOM_SHARED, FileDelete, "Deny"),
	// Control: a `W` share still writes there.
	("CH-119", "g_write@club", ROOM_SHARED, FilePatch, "Allow"),
	// A deleted or unknown room has no roster to show, even to the tenant.
	("CH-129", "owner@club", "", ChanMembers("gone"), "Deny"),
	("CH-130", "owner@club", "", ChanMembers("zqm-nope"), "Deny"),
	// `messages:post:~open-contrib` keys (22, 23): MSG into the listed room only. `Allow*`: past
	// the gate; the stored action and its `via` are `management_flows::post_key_via`.
	("CH-153", "mkey-post@club", "", MSG_OC, "Allow*"),
	("CH-154", "mkey-post@club", "", MSG_MODS, "Deny"),
	("CH-155", "mkey-post@club", "", MSG_CW, "Deny"),
	("CH-156", "mkey-post@club", "", POST_OC, "Deny"),
	// A reply takes its parent's room: `mods` is not listed.
	("CH-157", "mkey-post@club", MODS_POST, ActCreate, "Deny"),
	("CH-158", "mkey-post@club", "", Get("/api/channels"), "Allow"),
	("CH-159", "mkey-post@club", OC_FILE, FileGet, "Deny"),
	// Search is outside a post-only scope: `optional_auth` steps the key down to a guest (not a
	// 403), so the room's file is no hit.
	("CH-160", "mkey-post@club", OC_FILE, Search, "Absent"),
	("CH-161", "ckey-post@club", "", MSG_OC, "Allow*"),
	("CH-162", "ckey-post@club", "", MSG_MODS, "Deny"),
	("CH-163", "ckey-post@club", "", POST_OC, "Deny"),
	("CH-164", "ckey-post@club", OC_FILE, Search, "Absent"),
	// Keys without post entries post nothing.
	("CH-165", "mkey-leader@club", "", MSG_OC, "Deny"),
	("CH-166", "ckey-folder@club", "", MSG_OC, "Deny"),
];

/// Room creation with club's `room.create_role` lowered to `supporter`: any member role may
/// create, a role-less follower and non-members still may not, a scoped token never.
pub const CH_ROOM_POLICY: &[Row] = &[
	("CH-131", "m_supporter@club", "", ChanCreate("zqm-sup-new"), "Allow"),
	("CH-132", "m_contributor@club", "", ChanCreate("zqm-contrib-new2"), "Allow"),
	("CH-133", "hatted@club", "", ChanCreate("zqm-hat-new2"), "Allow"),
	("CH-134", "m_follower@club", "", ChanCreate("zqm-fol-new"), "Deny"),
	("CH-135", "stranger@club", "", ChanCreate("zqm-str-new"), "Deny"),
	("CH-136", "anon@club", "", ChanCreate("zqm-anon-new2"), "Deny"),
	("CH-137", "hatted-scoped@club", "", ChanCreate("zqm-hats-new"), "Deny"),
	("CH-138", "sharelink-r@club", "", ChanCreate("zqm-link-new"), "Deny"),
	("CH-146", "idp-mgmt@club", "", ChanCreate("zqm-idp-new"), "Deny"),
	// Writing the policy is the leader's (same value, so the rows above are unaffected).
	("CH-147", "m_moderator@club", "", SET_ROOM_ROLE, "Deny"),
	("CH-148", "m_contributor@club", "", SET_ROOM_ROLE, "Deny"),
	("CH-149", "m_leader@club", "", SET_ROOM_ROLE, "Allow"),
];

const SET_ROOM_ROLE: Route =
	Call("PUT", "/api/settings/room.create_role", r#"{"value":"supporter"}"#);

/// Room creation with an invalid stored `room.create_role` (`follower`, written past the
/// validator): it falls back to moderator.
pub const CH_ROOM_FALLBACK: &[Row] =
	&[("CH-150", "m_supporter@club", "", ChanCreate("zqm-sup-fallback"), "Deny")];

const MAIN_ROOT: &str = "parentId=__root__&channel=";
const CW_ROOT: &str = "parentId=__root__&channel=@club.test~closed-w";
const CF_ROOT: &str = "parentId=__root__&channel=@alice.test~close-friends";

/// Blocked profile the partners layer seeds on club before [`PT`] runs.
pub const PT_BLOCKED: &str = "zqm-blocked.test";

/// Connected, contracted communities the partners layer seeds on club as Banned and
/// Suspended: never listed as partners (PT-67).
pub const PT_BANNED: &str = "zqm-banned.test";
pub const PT_SUSPENDED: &str = "zqm-suspended.test";

/// Connected community the list-visibility layer seeds on alice (a person): her membership.
pub const PT_MEMBERSHIP: &str = "zqm-membership.test";

/// Connected community the partners layer seeds on club with no hat contract (an empty
/// `peer_hat_roles`): never listed as a partner.
pub const PT_NOCONTRACT: &str = "zqm-nocontract.test";

/// Profile listing projection and partner lists on club (`connection_visibility.community` =
/// `public`). club's one listed partner is `peer.test` ([`PT_NOCONTRACT`], [`PT_BANNED`] and
/// [`PT_SUSPENDED`] are filtered out). Leader tier (owner, `m_leader`) sees hidden
/// statuses; members keep `roles`; others (incl. the derived-follower `m_follower`) see
/// neither.
pub const PT: &[Row] = &[
	("PT-01", "owner@club", "", Profiles("status=blocked,banned"), "Hidden"),
	("PT-02", "m_leader@club", "", Profiles("status=blocked,banned"), "Hidden"),
	("PT-03", "m_contributor@club", "", Profiles("status=blocked,banned"), "Roles"),
	("PT-04", "m_follower@club", "", Profiles("status=blocked,banned"), "Bare"),
	("PT-05", "stranger@club", "", Profiles("status=blocked,banned"), "Bare"),
	("PT-06", "anon@club", "", Profiles("status=blocked,banned"), "Deny"),
	// A hat is a member.
	("PT-07", "hatted@club", "", Profiles("status=blocked,banned"), "Roles"),
	("PT-08", "m_supporter@club", "", Profiles("status=blocked,banned"), "Roles"),
	// `sort=role` only reorders: every tier keeps its unsorted projection (PT-01..08).
	("PT-70", "owner@club", "", Profiles("status=blocked,banned&sort=role"), "Hidden"),
	("PT-71", "m_contributor@club", "", Profiles("status=blocked,banned&sort=role"), "Roles"),
	("PT-72", "m_follower@club", "", Profiles("status=blocked,banned&sort=role"), "Bare"),
	("PT-73", "stranger@club", "", Profiles("status=blocked,banned&sort=role"), "Bare"),
	("PT-74", "anon@club", "", Profiles("status=blocked,banned&sort=role"), "Deny"),
	// `role=` filters by role, so it is for members only: other users get an empty list,
	// whatever the stored roles; a share link and an `idp_` key are refused outright.
	("PT-75", "owner@club", "", Ids("/api/profiles?role=contributor"), "Listed"),
	("PT-76", "m_contributor@club", "", Ids("/api/profiles?role=contributor"), "Listed"),
	("PT-77", "stranger@club", "", Ids("/api/profiles?role=contributor"), "Empty"),
	("PT-78", "m_follower@club", "", Ids("/api/profiles?role=contributor"), "Empty"),
	("PT-79", "sharelink-r@club", "", Ids("/api/profiles?role=contributor"), "Deny"),
	("PT-80", "idp-mgmt@club", "", Ids("/api/profiles?role=contributor"), "Deny"),
	("PT-81", "anon@club", "", Ids("/api/profiles?role=contributor"), "Deny"),
	("PT-10", "m_contributor@club", "", Partners, "Listed"),
	("PT-11", "stranger@club", "", Partners, "Listed"),
	("PT-12", "anon@club", "", Partners, "Listed"),
	("PT-17", "hatted@club", "", Partners, "Listed"),
	// Banned and suspended contracted partners stay out (every `Listed` row checks it).
	("PT-67", "anon@club", "", Partners, "Listed"),
	// The list is public: a share link sees no more than anon; a foreign key is refused (401).
	("PT-65", "sharelink-r@club", "", Partners, "Listed"),
	("PT-66", "apikey-xtenant@club", "", Partners, "Deny"),
	// A person publishes no partners (its connected communities are memberships), whoever asks.
	("PT-13", "stranger@alice", "", Partners, "Hidden"),
	("PT-14", "anon@alice", "", Partners, "Hidden"),
	("PT-15", "owner@alice", "", Partners, "Hidden"),
	("PT-38", "connected@alice", "", Partners, "Hidden"),
	// Carry alice's id_tag without being alice: a guest; an `idp_` key is refused (401).
	("PT-19", "sharelink-r@alice", "", Partners, "Hidden"),
	("PT-09", "idp-mgmt@alice", "", Partners, "Deny"),
	// PTNR is server-emitted only, whatever subtype rides in `type`.
	("PT-16", "m_contributor@club", "", PtnrCreate, "Deny"),
	("PT-18", "m_contributor@club", "", PtnrDelCreate, "Deny"),
	("PT-47", "sharelink-w@alice", "", PtnrCreate, "Deny"),
	("PT-48", "idp-mgmt@alice", "", PtnrCreate, "Deny"),
	("PT-49", "idp-key@alice", "", PtnrDelCreate, "Deny"),
	("PT-50", "owner@alice", "", PtnrCreate, "Deny"),
	// Owner only: remote leader, scoped hat, scoped owner, anon refused.
	("PT-20", "m_leader@club", "", PartnersMap, "Deny"),
	("PT-21", "stranger@club", "", PartnersMap, "Deny"),
	("PT-22", "hatted-scoped@club", "", PartnersMap, "Deny"),
	("PT-23", "owner-scoped-r@alice", "", PartnersMap, "Deny"),
	("PT-24", "anon@club", "", PartnersMap, "Deny"),
	("PT-25", "owner@club", "", PartnersMap, "Allow"),
	("PT-26", "idp-mgmt@alice", "", PartnersMap, "Deny"),
	("PT-27", "sharelink-r@alice", "", PartnersMap, "Deny"),
	("PT-30", "m_leader@club", "", PartnersSync, "Deny"),
	("PT-31", "stranger@club", "", PartnersSync, "Deny"),
	("PT-32", "hatted-scoped@club", "", PartnersSync, "Deny"),
	("PT-33", "owner-scoped-r@alice", "", PartnersSync, "Deny"),
	("PT-34", "anon@club", "", PartnersSync, "Deny"),
	("PT-35", "owner@club", "", PartnersSync, "Allow"),
	// idp-mgmt@alice: LV-91.
	("PT-37", "sharelink-r@alice", "", PartnersSync, "Deny"),
	// The account's own unscoped key is the account; a capability key or an `idp_` key is not.
	("PT-51", "apikey-unscoped@club", "", PartnersMap, "Allow"),
	("PT-52", "apikey-unscoped@club", "", PartnersSync, "Allow*"),
	("PT-53", "apikey-dav@alice", "", PartnersMap, "Deny"),
	("PT-54", "apkg-publish@alice", "", PartnersMap, "Deny"),
	("PT-55", "idp-ident@alice", "", PartnersMap, "Deny"),
	("PT-63", "idp-mgmt@club", "", Partners, "Deny"),
	// `GET /api/partners` is gone (`partners` moved into `/api/me/full`).
	("PT-64", "owner@club", "", Get("/api/partners"), "Deny"),
];

/// Club's `connection_visibility.community` = `supporter`: the setting does not govern
/// `partners` (partner contracts are public), so anon still sees the partner.
pub const PT_PRIVATE: &[Row] = &[("PT-40", "anon@club", "", Partners, "Listed")];

/// Pending connection request the list-visibility layer seeds on alice.
pub const LV_PENDING: &str = "zqm-pending.test";
/// Followed-only (not connected) community the list-visibility layer seeds on club.
pub const LV_FOLLOWED: &str = "zqm-followed-comm.test";
const COMM: &str = "/api/profiles?type=community";
const COMM_UNCONN: &str = "/api/profiles?type=community&connection=none";
const HATS: &[&str] = &["hats"];
const ALICE_CONN: &str = "/api/profiles/connected.test";
const CLUB_PEER: &str = "/api/profiles/peer.test";

const CONN: &str = "/api/profiles?connection=connected";
const CONN_COMM: &str = "/api/profiles?type=community&connection=connected";
const CONN_PERSON: &str = "/api/profiles?type=person&connection=connected";
const CONN_REQ: &str = "/api/profiles?connection=pending";
const CONNECTED: &[&str] = &["connected"];
const EVERY_STATUS: &str = "status=active,confirmation,deleted,rejected,verifying,failed";

/// The files embedded in the document of the row's object.
const IN_ROOT: Route = FileListQ("rootId={root}");

/// List visibility: relationship-revealing filters and fields, explicit action statuses,
/// settings reads and an `idp_` management key. alice keeps the default
/// `profile.connection_visibility` (`connected`); the layer sets club's `.person` override to
/// `supporter` and `.community` to `public`, and seeds a membership and [`LV_PENDING`] on
/// alice.
pub const LV: &[Row] = &[
	// alice's connections: her connections only.
	("LV-01", "anon@alice", "", Ids(CONN), "Deny"),
	("LV-02", "stranger@alice", "", Ids(CONN), "Empty"),
	("LV-03", "follower@alice", "", Ids(CONN), "Empty"),
	("LV-04", "connected@alice", "", Ids(CONN), "Listed"),
	("LV-05", "owner@alice", "", Ids(CONN), "Listed"),
	("LV-06", "stranger@alice", "", Ids(CONN_COMM), "Empty"),
	("LV-07", "follower@alice", "", Ids(CONN_COMM), "Empty"),
	("LV-08", "connected@alice", "", Ids(CONN_COMM), "Listed"),
	("LV-09", "owner@alice", "", Ids(CONN_COMM), "Listed"),
	("LV-10", "stranger@alice", "", Ids(CONN_REQ), "Empty"),
	("LV-11", "follower@alice", "", Ids(CONN_REQ), "Empty"),
	// Pending requests are the owner's inbox.
	("LV-12", "connected@alice", "", Ids(CONN_REQ), "Empty"),
	("LV-13", "owner@alice", "", Ids(CONN_REQ), "Listed"),
	// Every listed profile is a contact: no filter is no bypass.
	("LV-14", "stranger@alice", "", Ids("/api/profiles"), "Empty"),
	("LV-15", "stranger@alice", "", Ids("/api/profiles?connection=none"), "Empty"),
	// club: members from `supporter` (a hat counts), partner communities to everyone.
	("LV-20", "anon@club", "", Ids(CONN_PERSON), "Deny"),
	("LV-21", "stranger@club", "", Ids(CONN_PERSON), "Empty"),
	("LV-22", "m_follower@club", "", Ids(CONN_PERSON), "Empty"),
	("LV-23", "m_supporter@club", "", Ids(CONN_PERSON), "Listed"),
	("LV-24", "hatted@club", "", Ids(CONN_PERSON), "Listed"),
	("LV-25", "owner@club", "", Ids(CONN_PERSON), "Listed"),
	("LV-26", "stranger@club", "", Ids(CONN_COMM), "Listed"),
	("LV-27", "m_follower@club", "", Ids(CONN_COMM), "Listed"),
	// No `type`: narrowed to the types the caller may see (here club's partner communities).
	("LV-28", "stranger@club", "", Ids(CONN), "Listed"),
	("LV-29", "m_follower@club", "", Ids(CONN), "Listed"),
	("LV-30", "m_supporter@club", "", Ids(CONN), "Listed"),
	("LV-31", "hatted@club", "", Ids(CONN), "Listed"),
	("LV-32", "stranger@club", "", Ids("/api/profiles?type=person"), "Empty"),
	("LV-33", "m_supporter@club", "", Ids("/api/profiles?type=person"), "Listed"),
	// The `connected` field follows the same rule, per row type.
	("LV-40", "stranger@alice", "", Fields("/api/profiles", CONNECTED), "Clean"),
	("LV-41", "follower@alice", "", Fields("/api/profiles", CONNECTED), "Clean"),
	("LV-42", "connected@alice", "", Fields("/api/profiles", CONNECTED), "Leak:connected"),
	("LV-43", "owner@alice", "", Fields("/api/profiles", CONNECTED), "Leak:connected"),
	("LV-44", "stranger@alice", "", Fields("/api/profiles/connected.test", CONNECTED), "Clean"),
	(
		"LV-45",
		"owner@alice",
		"",
		Fields("/api/profiles/connected.test", CONNECTED),
		"Leak:connected",
	),
	("LV-46", "stranger@club", "", Fields("/api/profiles?type=person", CONNECTED), "Clean"),
	(
		"LV-47",
		"stranger@club",
		"",
		Fields("/api/profiles?type=community", CONNECTED),
		"Leak:connected",
	),
	("LV-48", "m_follower@club", "", Fields("/api/profiles?type=person", CONNECTED), "Clean"),
	// The single read projects like the list: relationship fields are the owner tier's.
	(
		"LV-49",
		"stranger@alice",
		"",
		Fields("/api/profiles/connected.test", PROFILE_PRIVATE),
		"Clean",
	),
	// A visible type lists its connections only: never followed or disconnected contacts.
	("LV-50", "stranger@club", "", IdIn(COMM_UNCONN, LV_FOLLOWED), "Absent"),
	("LV-51", "m_follower@club", "", IdIn(COMM_UNCONN, LV_FOLLOWED), "Absent"),
	("LV-52", "stranger@club", "", IdIn(COMM, LV_FOLLOWED), "Absent"),
	("LV-53", "m_follower@club", "", IdIn(COMM, LV_FOLLOWED), "Absent"),
	("LV-54", "owner@club", "", IdIn(COMM_UNCONN, LV_FOLLOWED), "Present"),
	// `hats` is the tenant account's alone, not the full (leader) tier's.
	("LV-55", "owner@alice", "", Fields(ALICE_CONN, HATS), "Leak:hats"),
	("LV-56", "stranger@alice", "", Fields(ALICE_CONN, HATS), "Clean"),
	("LV-57", "follower@alice", "", Fields(ALICE_CONN, HATS), "Clean"),
	("LV-58", "sharelink-r@alice", "", Fields(ALICE_CONN, HATS), "Deny"),
	("LV-59", "idp-mgmt@alice", "", Fields(ALICE_CONN, HATS), "Deny"),
	("LV-160", "owner@club", "", Fields(CLUB_PEER, HATS), "Leak:hats"),
	("LV-161", "m_leader@club", "", Fields(CLUB_PEER, HATS), "Clean"),
	("LV-162", "m_moderator@club", "", Fields(CLUB_PEER, HATS), "Clean"),
	("LV-163", "stranger@alice", "", HatsPatch("connected.test"), "Deny"),
	("LV-164", "sharelink-w@alice", "", HatsPatch("connected.test"), "Deny"),
	("LV-165", "idp-mgmt@alice", "", HatsPatch("connected.test"), "Deny"),
	("LV-166", "m_contributor@club", "", HatsPatch("peer.test"), "Deny"),
	("LV-167", "m_leader@club", "", HatsPatch("peer.test"), "Deny"),
	("LV-168", "owner@alice", "", HatsPatch("connected.test"), "Allow"),
	("LV-169", "owner@club", "", HatsPatch("peer.test"), "Allow"),
	// The list carries `hats` too, for the tenant account alone.
	("LV-170", "owner@alice", "", Fields("/api/profiles", HATS), "Leak:hats"),
	("LV-171", "connected@alice", "", Fields("/api/profiles", HATS), "Clean"),
	("LV-172", "idp-mgmt@alice", "", Fields("/api/profiles", HATS), "Deny"),
	("LV-173", "sharelink-r@alice", "", Fields("/api/profiles", HATS), "Deny"),
	("LV-174", "owner@club", "", Fields(COMM, HATS), "Leak:hats"),
	("LV-175", "m_leader@club", "", Fields(COMM, HATS), "Clean"),
	// Thread and id filters never reach a row the caller cannot read.
	(
		"LV-184",
		"stranger@alice",
		"child-d-tenant-active@alice",
		ActListQ("parentId={parent}"),
		"Absent",
	),
	(
		"LV-185",
		"owner@alice",
		"child-d-tenant-active@alice",
		ActListQ("parentId={parent}"),
		"Present",
	),
	(
		"LV-186",
		"stranger@alice",
		"child-d-tenant-active@alice",
		ActListQ("rootId={parent}"),
		"Absent",
	),
	(
		"LV-187",
		"owner@alice",
		"child-d-tenant-active@alice",
		ActListQ("rootId={parent}"),
		"Present",
	),
	(
		"LV-188",
		"stranger@alice",
		"post-d-tenant-active@alice",
		ActListQ("actionId={obj}"),
		"Absent",
	),
	("LV-189", "owner@alice", "post-d-tenant-active@alice", ActListQ("actionId={obj}"), "Present"),
	("LV-190", "stranger@club", CW_POST, ActListQ("actionId={obj}"), "Absent"),
	("LV-191", "owner@club", CW_POST, ActListQ("actionId={obj}"), "Present"),
	(
		"LV-192",
		"stranger@alice",
		"docchild-crdt-d-active@alice",
		FileListQ("rootId={root}"),
		"Absent",
	),
	(
		"LV-193",
		"owner@alice",
		"docchild-crdt-d-active@alice",
		FileListQ("rootId={root}"),
		"Present",
	),
	// Embedded in a document that is purged or in the trash: for who manages the file, or through
	// a file kept for the document (at most Read). Neither `P` nor a role is enough.
	("LV-204", "stranger@alice", "orphanchild-blob-p-active@alice", IN_ROOT, "Absent"),
	("LV-205", "g_read@alice", "orphanchild-blob-p-active@alice", IN_ROOT, "Absent"),
	("LV-206", "owner@alice", "orphanchild-blob-p-active@alice", IN_ROOT, "Present"),
	("LV-207", "stranger@alice", "childoftrashed-blob-p-active@alice", IN_ROOT, "Absent"),
	("LV-208", "owner@alice", "childoftrashed-blob-p-active@alice", IN_ROOT, "Present"),
	("LV-209", "m_contributor@club", "orphanchild-blob-p-active@club", IN_ROOT, "Absent"),
	("LV-210", "m_moderator@club", "orphanchild-blob-p-active@club", IN_ROOT, "Present"),
	("LV-211", "kept-gone-scoped-w@alice", "orphanchild-blob-d-active@alice", IN_ROOT, "Present"),
	("LV-212", "unrelated-scoped-r@alice", "orphanchild-blob-p-active@alice", IN_ROOT, "Absent"),
	// Listing refs is the tenant's.
	("LV-194", "stranger@alice", "", Get("/api/refs?status=all"), "Deny"),
	("LV-195", "sharelink-r@alice", "", Get("/api/refs?status=all"), "Deny"),
	// Search narrowing never widens: a container scope or a tag adds no hit.
	(
		"LV-196",
		"stranger@alice",
		"tenant-crdt-d-active@alice",
		SearchQ("contentId={obj}"),
		"Absent",
	),
	("LV-197", "owner@alice", "tenant-crdt-d-active@alice", SearchQ("contentId={obj}"), "Present"),
	("LV-198", "stranger@alice", "tenant-blob-d-active@alice", SearchQ("tags=zqm"), "Absent"),
	("LV-199", "anon@alice", "tenant-blob-d-active@alice", SearchQ("type=file"), "Absent"),
	// Explicit `status=` never widens the list: deleted / verifying / failed rows stay out,
	// pending moderation (`C`) is the tenant's and its leaders'.
	("LV-60", "anon@alice", "post-p-tenant-deleted@alice", ActListQ("status=deleted"), "Absent"),
	(
		"LV-61",
		"stranger@alice",
		"post-p-tenant-deleted@alice",
		ActListQ("status=deleted"),
		"Absent",
	),
	(
		"LV-62",
		"anon@alice",
		"post-p-tenant-deleted@alice",
		ActListQ("status=deleted,verifying,failed"),
		"Absent",
	),
	(
		"LV-63",
		"anon@alice",
		"post-p-tenant-pending@alice",
		ActListQ("status=confirmation"),
		"Absent",
	),
	(
		"LV-64",
		"stranger@alice",
		"post-p-tenant-pending@alice",
		ActListQ("status=confirmation"),
		"Absent",
	),
	("LV-65", "anon@alice", "post-p-tenant-deleted@alice", ActListQ(EVERY_STATUS), "Absent"),
	("LV-66", "stranger@alice", "post-p-tenant-pending@alice", ActListQ(EVERY_STATUS), "Absent"),
	("LV-68", "anon@alice", "post-p-tenant-active@alice", ActListQ(EVERY_STATUS), "Present"),
	("LV-69", "owner@alice", "post-p-tenant-deleted@alice", ActListQ("status=deleted"), "Absent"),
	("LV-70", "owner@alice", "post-p-tenant-deleted@alice", ActListQ(EVERY_STATUS), "Absent"),
	(
		"LV-71",
		"owner@alice",
		"post-p-tenant-pending@alice",
		ActListQ("status=confirmation"),
		"Present",
	),
	("LV-73", "owner@alice", "post-p-tenant-active@alice", ActListQ("status=active"), "Present"),
	(
		"LV-74",
		"m_leader@club",
		"post-p-tenant-pending@club",
		ActListQ("status=confirmation"),
		"Present",
	),
	(
		"LV-75",
		"m_contributor@club",
		"post-p-tenant-pending@club",
		ActListQ("status=confirmation"),
		"Absent",
	),
	// Settings are read with the standing that writes them.
	("LV-80", "stranger@alice", "", Get("/api/settings"), "Deny"),
	("LV-81", "follower@alice", "", Get("/api/settings?prefix=profile"), "Deny"),
	("LV-82", "connected@alice", "", Get("/api/settings/profile.connection_visibility"), "Deny"),
	("LV-83", "m_contributor@club", "", Get("/api/settings?prefix=profile"), "Deny"),
	("LV-84", "hatted@club", "", Get("/api/settings?prefix=profile"), "Deny"),
	("LV-85", "owner@alice", "", Get("/api/settings"), "Allow"),
	("LV-86", "owner@alice", "", Get("/api/settings/profile.connection_visibility"), "Allow"),
	("LV-87", "m_leader@club", "", Get("/api/settings?prefix=profile"), "Allow"),
	// An `idp_` management key names the account but is not it: refused on its host.
	("LV-90", "idp-mgmt@alice", "", PartnersMap, "Deny"),
	("LV-91", "idp-mgmt@alice", "", PartnersSync, "Deny"),
	("LV-92", "idp-mgmt@alice", "", Get("/api/settings"), "Deny"),
	("LV-93", "idp-mgmt@alice", "", Ids(CONN), "Deny"),
	("LV-94", "idp-mgmt@alice", "", Fields("/api/profiles", CONNECTED), "Deny"),
	("LV-95", "idp-mgmt@alice", "tenant-blob-d-active@alice", FileList, "Absent"),
	("LV-96", "idp-mgmt@alice", "post-d-tenant-active@alice", ActList, "Absent"),
	(
		"LV-97",
		"idp-mgmt@alice",
		"post-p-tenant-pending@alice",
		ActListQ("status=confirmation"),
		"Absent",
	),
];

/// [`LV`] boundary rows re-run with alice's `connection_visibility.community` = `verified`:
/// an `idp_` key naming alice is refused on her host (401), not an authenticated caller.
pub const LV_VERIFIED: &[Row] = &[
	("LV-100", "stranger@alice", "", Ids(CONN_COMM), "Listed"),
	("LV-101", "idp-mgmt@alice", "", Ids(CONN_COMM), "Deny"),
];

/// Oracle-judged curated cells: `(id, subject, object, op)`, no literal expectation — the
/// oracle decides. Boundary cells of rules the level layers cannot reach.
pub type OracleRow = (&'static str, &'static str, &'static str, Op);

const KEPT_WS: Op = Op::Ws(WsKind::Crdt, None);
const KEPT_WS_W: Op = Op::Ws(WsKind::Crdt, Some("write"));

/// Files: a scoped owner's own pending upload; the socket of kept files; `POST /api/trash/empty`
/// authority (allow cells on the disposable `trash` community, each with its own trashed row).
pub const FO: &[OracleRow] = &[
	("FO-01", "owner-scoped-r@alice", "docchild-blob-d-pending@alice", Op::File(FileOp::Metadata)),
	("FO-02", "owner-scoped-r@alice", "docchild-blob-d-pending@alice", Op::File(FileOp::ById)),
	// A share link's id_tag is the tenant's; it never owns a pending row.
	("FO-03", "sharelink-r@alice", "docchild-blob-d-pending@alice", Op::File(FileOp::Metadata)),
	("FO-04", "sharelink-r@alice", "docchild-blob-d-pending@alice", Op::File(FileOp::ById)),
	("FO-05", "owner@trash", "cur-emptytrash-owner@trash", Op::File(FileOp::EmptyTrash)),
	("FO-06", "m_moderator@trash", "cur-emptytrash-mod@trash", Op::File(FileOp::EmptyTrash)),
	("FO-07", "m_contributor@trash", "cur-emptytrash-mod@trash", Op::File(FileOp::EmptyTrash)),
	("FO-08", "owner-scoped-w@alice", "tenant-blob-p-trashed@alice", Op::File(FileOp::EmptyTrash)),
	// The content of a kept file is read-only, its owner's and a leader's too.
	("FO-09", "owner@alice", "kept-crdt-d-active@alice", KEPT_WS),
	("FO-10", "owner@alice", "kept-crdt-d-active@alice", KEPT_WS_W),
	("FO-11", "g_admin@alice", "kept-crdt-d-active@alice", KEPT_WS_W),
	("FO-12", "g_write@alice", "kept-crdt-d-active@alice", KEPT_WS),
	("FO-13", "g_write@alice", "kept-crdt-d-active@alice", KEPT_WS_W),
	("FO-14", "kept-scoped-w@alice", "kept-crdt-d-active@alice", KEPT_WS),
	("FO-15", "kept-scoped-w@alice", "kept-crdt-d-active@alice", KEPT_WS_W),
	("FO-16", "stranger@alice", "kept-crdt-d-active@alice", KEPT_WS),
	("FO-17", "stranger@alice", "kept-crdt-p-active@alice", KEPT_WS),
	("FO-18", "unrelated-scoped-r@alice", "kept-crdt-d-active@alice", KEPT_WS),
	("FO-19", "owner@alice", "discarded-crdt-d-active@alice", KEPT_WS),
	("FO-20", "owner@alice", "discarded-crdt-d-active@alice", KEPT_WS_W),
	("FO-21", "m_leader@club", "kept-crdt-d-active@club", KEPT_WS),
	("FO-22", "m_leader@club", "kept-crdt-d-active@club", KEPT_WS_W),
	("FO-23", "m_contributor@club", "discarded-crdt-d-active@club", KEPT_WS_W),
	("FO-24", "owner@alice", "keptofgone-crdt-d-active@alice", KEPT_WS_W),
];

/// Actions: creating and scheduling a draft.
pub const AO: &[OracleRow] = &[
	("AO-01", "owner@alice", "post-p-tenant-active@alice", Op::Action(ActionOp::CreateDraft)),
	("AO-02", "stranger@alice", "post-p-tenant-active@alice", Op::Action(ActionOp::CreateDraft)),
	(
		"AO-03",
		"owner-scoped-w@alice",
		"post-p-tenant-active@alice",
		Op::Action(ActionOp::CreateDraft),
	),
	("AO-04", "owner@alice", "cur-draft-publish-at@alice", Op::Action(ActionOp::PublishAt)),
	("AO-05", "connected@alice", "cur-draft-publish-at@alice", Op::Action(ActionOp::PublishAt)),
	(
		"AO-06",
		"owner-scoped-w@alice",
		"cur-draft-publish-at@alice",
		Op::Action(ActionOp::PublishAt),
	),
];

/// Runs oracle-judged rows into `rep`: refusals first, so an allowed mutation (purge,
/// schedule) never precedes a refusal on the same object.
pub async fn run_oracle(fx: &Fixture, rep: &mut Report, rows: &[OracleRow]) {
	let mut cells: Vec<OracleCell> = Vec::new();
	for &(id, subject_name, object, op) in rows {
		match (subject(fx, subject_name), target(fx, object)) {
			(Some(s), Some(Tgt::Obj(o))) => cells.push((op, s, o)),
			_ => rep.error(
				op.name(),
				format!("{id}: unresolved"),
				subject_name.into(),
				object.into(),
			),
		}
	}
	let (allow, refuse): (Vec<_>, Vec<_>) = cells
		.into_iter()
		.partition(|(op, s, o)| expected(&s.facts, o, op).outcome == Outcome::Allow);
	run_cells(fx, rep, refuse).await;
	run_cells(fx, rep, allow).await;
}

/// Every route of the guarded file and action tiers (`routes/tables/{file,action}.rs`
/// `read()` / `write()` / `create()`), the single source of the tier probe. A route added to
/// a tier needs a row here; review catches a missing one (`routes/tables/mod.rs`).
pub const TIERS: &[(&str, &[&str])] = &[
	(
		"file.read",
		&[
			"GET /api/variants/{variantId}",
			"GET /api/files/{id}/descriptor",
			"GET /api/files/{id}/metadata",
			"GET /api/files/{id}",
		],
	),
	(
		"file.write",
		&[
			"PATCH /api/files/{id}",
			"DELETE /api/files/{id}",
			"POST /api/files/{id}/restore",
			"POST /api/files/{id}/restore-original",
			"PUT /api/files/{id}/tags/{tag}",
			"DELETE /api/files/{id}/tags/{tag}",
		],
	),
	(
		"file.create",
		&[
			"POST /api/files",
			"POST /api/uploads/{preset}?name={file_name}",
			"POST /api/files/{id}/duplicate",
		],
	),
	("action.read", &["GET /api/actions/{id}"]),
	(
		"action.write",
		&[
			"DELETE /api/actions/{id}",
			"PATCH /api/actions/{id}",
			"POST /api/actions/{id}/publish",
			"POST /api/actions/{id}/cancel",
		],
	),
	("action.create", &["POST /api/actions"]),
];

/// Tier probe: every [`TIERS`] route × {anon, tampered}, on Direct objects; oracle-judged.
pub fn probe_cells(fx: &Fixture) -> Vec<OracleCell<'_>> {
	let obj = |n| match target(fx, n) {
		Some(Tgt::Obj(o)) => o,
		_ => panic!("probe object {n}"),
	};
	let (file, action) = (obj("tenant-blob-d-active@alice"), obj("post-d-tenant-active@alice"));
	let mut out = Vec::new();
	for (_, routes) in TIERS {
		for r in *routes {
			let (m, p) = r.split_once(' ').expect("METHOD path");
			let o = if p.starts_with("/api/actions") { action } else { file };
			for who in WHO {
				let s = subject(fx, who).unwrap_or_else(|| panic!("probe subject {who}"));
				out.push((Op::Probe(m, p), s, o));
			}
		}
	}
	out
}

/// Run with the global `auth.mfa=required` (`main::mfa_required_api_keys`): an unscoped API
/// key is a full-owner login without a second factor and is refused; scoped keys (file, DAV)
/// and sessions are not affected.
pub const MFA_REQ: &[Row] = &[
	("MF-01", "apikey-unscoped@alice", "", API_KEYS, "Deny"),
	("MF-02", "apikey-unscoped@alice", "", ADDR_BOOKS, "Deny"),
	("MF-03", "apikey-file@alice", "root@alice", Search, "Present"),
	("MF-04", "apikey-dav@alice", "", ADDR_BOOKS, "Allow"),
	("MF-05", "owner@alice", "", API_KEYS, "Allow"),
	// club's own unscoped key: the setting is server-wide.
	("MF-06", "apikey-unscoped@club", "", API_KEYS, "Deny"),
];

pub fn cells(rows: &[Row]) -> Vec<Cell> {
	rows.iter()
		.map(|&(id, subject, object, route, want)| Cell {
			id,
			op: format!("{route:?}"),
			subject,
			object,
			route,
			want,
		})
		.collect()
}

/// G1 rows plus every G2 cell; a G2 cell's op carries its column (`FileMeta·OD`).
pub fn gate_cells() -> Vec<Cell> {
	let mut out = cells(G1);
	out.extend(g2_cells(G2));
	out
}

fn g2_cells(rows: &[(&'static str, &'static str, [&'static str; 6])]) -> Vec<Cell> {
	let mut out = Vec::new();
	for &(id, subject, wants) in rows {
		for ((col, route, object), want) in G2_COLS.into_iter().zip(wants) {
			out.push(Cell { id, op: format!("{route:?}·{col}"), subject, object, route, want });
		}
	}
	out
}

/// Catalogue subject name → fixture subject: exact, else `_`→`-` plus `.test` on the host
/// (remote-derived and `anon` subjects).
fn subject<'a>(fx: &'a Fixture, name: &str) -> Option<&'a Subject> {
	let alt = format!("{}.test", name.replace('_', "-"));
	let find = |n: &str| fx.subjects.iter().find(|s| s.name == n);
	find(name).or_else(|| find(&alt))
}

enum Tgt<'a> {
	None,
	Obj(&'a Obj),
	/// A file id with no row (WS-18), or an `s~` store id.
	Raw(&'static str),
}

/// Catalogue object name (`{spec}@{host}`, `root@X`, `folder@X`, raw `f1~…` / `s~…`) → fixture
/// object.
fn target<'a>(fx: &'a Fixture, name: &'static str) -> Option<Tgt<'a>> {
	if name.is_empty() {
		return Some(Tgt::None);
	}
	if name.starts_with("f1~") || name.starts_with("s~") {
		return Some(Tgt::Raw(name));
	}
	let (n, host) = name.split_once('@')?;
	let n = match n {
		"root" => "tenant-crdt-d-active",
		"folder" => "folder-blob-d-active",
		n => n,
	};
	let host = format!("{host}.test");
	fx.objs
		.iter()
		.find(|o| match o {
			Obj::File(f) => f.spec.name == n && f.spec.tn == host,
			Obj::Action(a) => a.spec.name == n && a.spec.tn == host,
		})
		.map(Tgt::Obj)
}

/// The subject's bearer, for routes that carry it outside the header.
fn tok(s: &Subject) -> &str {
	bearer(s).unwrap_or_default()
}

/// The request of `route`. A [`Call`] fills in `{obj}`, `{entry}`, `{variant}`, `{ref:<code>}`,
/// and of the target file `{ref}` (its first share link), `{share}` (its seeded `'F'` share) and
/// `{kept_for}`.
fn request(s: &Subject, route: Route, tgt: &Tgt) -> Request<Body> {
	let key = match tgt {
		Tgt::Obj(o) => obj_key(o),
		Tgt::Raw(r) => (*r).to_owned(),
		Tgt::None => "zqm".into(),
	};
	// `{entry}`: the placement id mutation routes take; `{obj}` stays the content id.
	let entry = match tgt {
		Tgt::Obj(Obj::File(f)) => f.entry_id.clone(),
		_ => key.clone(),
	};
	// `{variant}`: a BLOB's variant id, which resolves to the file but names no placement.
	let variant = match tgt {
		Tgt::Obj(Obj::File(f)) => f.blob_id.clone().unwrap_or_default(),
		_ => String::new(),
	};
	let raw = |m: Method, uri: &str, body: Body| req(&s.host, m, uri, bearer(s), body);
	let j = |v: Value| Body::from(v.to_string());
	match (route, tgt) {
		(FileUser, _) => raw(Method::PATCH, &format!("/api/files/{entry}/user-data"), j(json!({}))),
		(ChanCreate(name), _) => raw(Method::POST, "/api/channels", j(json!({ "name": name }))),
		(ChanPatch(name), _) => {
			raw(Method::PATCH, &format!("/api/channels/{name}"), j(json!({ "title": MARK })))
		}
		(ChanDelete(name), _) => {
			raw(Method::DELETE, &format!("/api/channels/{name}"), Body::empty())
		}
		(ChanMembers(name), _) => {
			raw(Method::GET, &format!("/api/channels/{name}/members"), Body::empty())
		}
		(ChanUpload(ch), _) => {
			let body = json!({
				"fileType": "CRDT",
				"contentType": "cloudillo/quillo",
				"fileName": "zqm-chan",
				"channel": ch,
			});
			raw(Method::POST, "/api/files", j(body))
		}
		(PartnersMap, _) => raw(Method::GET, "/api/partners/map", Body::empty()),
		(HatsPatch(id_tag), _) => {
			let body = j(json!({ "hats": ["zqm-hat.test"] }));
			raw(Method::PATCH, &format!("/api/profiles/{id_tag}"), body)
		}
		(Get(uri), _) => {
			let uri = uri.replace("{obj}", &key).replace("{entry}", &entry);
			let uri = uri.replace("{variant}", &variant);
			raw(Method::GET, &uri, Body::empty())
		}
		(Call(m, uri, body), _) => {
			let uri = uri.replace("{obj}", &key).replace("{entry}", &entry);
			let uri = uri.replace("{variant}", &variant);
			let file = match tgt {
				Tgt::Obj(Obj::File(f)) => Some(f),
				_ => None,
			};
			let uri = match file.and_then(|f| f.refs.first()) {
				Some(r) => uri.replace("{ref}", &cloudillo::hasher::ref_hash(&r.ref_id)),
				None => uri,
			};
			let uri = match file.and_then(|f| f.link_share) {
				Some(id) => uri.replace("{share}", &id.to_string()),
				None => uri,
			};
			// Left in, a placeholder would pass for a denial (404).
			assert!(!uri.contains("{ref}") && !uri.contains("{share}"), "{uri}: nothing seeded");
			// `{ref:<code>}`: PATCH/DELETE /api/refs/{id} take the stored id, `ref_hash(code)`.
			let uri = match uri
				.split_once("{ref:")
				.and_then(|(pre, r)| Some((pre, r.split_once('}')?)))
			{
				Some((pre, (code, post))) => {
					format!("{pre}{}{post}", cloudillo::hasher::ref_hash(code))
				}
				None => uri,
			};
			let body = body.replace("{obj}", &key).replace("{entry}", &entry);
			let body = match file.and_then(|f| f.kept_for.as_deref()) {
				Some(id) => body.replace("{kept_for}", id),
				None => body,
			};
			let body = if body.is_empty() { Body::empty() } else { Body::from(body) };
			raw(Method::from_bytes(m.as_bytes()).expect("method"), &uri, body)
		}
		(PartnersSync, _) => raw(Method::POST, "/api/partners/sync", Body::empty()),
		(PtnrCreate, _) => {
			raw(Method::POST, "/api/actions", j(json!({ "type": "PTNR", "subject": "@peer.test" })))
		}
		(PtnrDelCreate, _) => {
			let body = json!({ "type": "PTNR:DEL", "subject": "@peer.test" });
			raw(Method::POST, "/api/actions", j(body))
		}
		(GetQ(uri), _) => {
			let uri = format!("{uri}{}token={}", if uri.contains('?') { '&' } else { '?' }, tok(s));
			req(&s.host, Method::GET, &uri, None, Body::empty())
		}
		(CallBasic(m, uri, body), _) => {
			basic(s, Method::from_bytes(m.as_bytes()).expect("method"), uri, body)
		}
		(WsQuery(kind, access), Tgt::Obj(Obj::File(file))) => {
			let kind = if kind == WsKind::Crdt { "crdt" } else { "rtdb" };
			let access = access.map_or(String::new(), |level| format!("&mode={level}"));
			let uri = format!("/ws/{kind}/{}?token={}{access}", file.path_id(), tok(s));
			req(&s.host, Method::GET, &uri, None, Body::empty())
		}
		(_, Tgt::Obj(o)) => route.op().expect("route has an op").request(s, o),
		(WsCrdt(None), Tgt::Raw(_)) => raw(Method::GET, &format!("/ws/crdt/{key}"), Body::empty()),
		(WsRtdb(None), Tgt::Raw(_)) => raw(Method::GET, &format!("/ws/rtdb/{key}"), Body::empty()),
		_ => panic!("{route:?} needs a seeded object"),
	}
}

/// `{method} {uri}` with `Authorization: Basic …`: a `cl_` key goes in as the DAV password;
/// anyone else sends `x:x`.
fn basic(s: &Subject, m: Method, uri: &str, body: &'static str) -> Request<Body> {
	let body = if body.is_empty() { Body::empty() } else { Body::from(body) };
	let mut r = req(&s.host, m, uri, None, body);
	let pair = bearer(s).filter(|t| t.starts_with("cl_")).unwrap_or("x");
	r.headers_mut().insert(header::AUTHORIZATION, basic_auth(&format!("x:{pair}")));
	r
}

/// `Basic base64(pair)`, `pair` being `user:password`.
pub(crate) fn basic_auth(pair: &str) -> HeaderValue {
	use base64::Engine;
	let b64 = base64::engine::general_purpose::STANDARD.encode(pair);
	HeaderValue::from_str(&format!("Basic {b64}")).expect("header")
}

/// A list query with `{obj}` (the object's key), `{parent}` and `{root}` (its parent's and
/// root's ids) filled in.
fn fill(q: &str, tgt: &Tgt<'_>) -> String {
	let Tgt::Obj(o) = tgt else { return q.to_owned() };
	let (parent, root) = match o {
		Obj::File(f) => (f.parent_id.clone(), f.root_id.clone()),
		Obj::Action(a) => (a.parent_id.clone(), a.parent_id.clone()),
	};
	q.replace("{obj}", &obj_key(o))
		.replace("{parent}", &parent.unwrap_or_default())
		.replace("{root}", &root.unwrap_or_default())
}

/// `(outcome, level, status)`; status is 0 for listings.
type Observed = (Actual, Option<AccessLevel>, u16);

async fn observe(fx: &Fixture, s: &Subject, route: Route, tgt: &Tgt<'_>) -> Observed {
	if !route.is_listing() {
		let ws = matches!(route, WsCrdt(_) | WsRtdb(_) | WsQuery(..))
			|| matches!(route, Call(_, u, _) if u.starts_with("/ws/"));
		let router = if ws { &fx.ws } else { &fx.api };
		let (status, body) = call(router, request(s, route, tgt)).await;
		let (a, l) = match route.op() {
			Some(op) => classify(op, status, &body),
			None => (status_class(status), None),
		};
		return (a, l, status.as_u16());
	}
	let op = route.op().expect("listing route has an op");
	let rows = match route {
		ChanFeed(room) => {
			let path = format!("/api/actions?channel=@{}~{room}&", s.host);
			list_paged(fx, s, &path, "id").await
		}
		ActListQ(q) => list_paged(fx, s, &format!("/api/actions?{}&", fill(q, tgt)), "id").await,
		FileListQ(q) => {
			list_paged(fx, s, &format!("/api/files?{}&", fill(q, tgt)), "contentId").await
		}
		SearchQ(q) => {
			let uri = format!("/api/search?q={}&limit=100&{}", crate::ops::MARK, fill(q, tgt));
			crate::ops::get(fx, s, &uri).await.map(|b| {
				crate::ops::rows(&b)
					.iter()
					.filter_map(|h| h.get("objId")?.as_str())
					.map(|id| (id.to_owned(), None))
					.collect()
			})
		}
		_ => list_presence(fx, s, op).await,
	};
	let Tgt::Obj(o) = tgt else {
		// No object: the listing itself is the cell.
		return (rows.err().unwrap_or(Actual::Allow), None, 0);
	};
	let rows = match rows {
		Ok(rows) => rows,
		// A refused listing shows nothing.
		Err(Actual::Deny) => return (Actual::Absent, None, 0),
		Err(a) => return (a, None, 0),
	};
	let key = obj_key(o);
	if route == ActCount {
		return match count_actions(fx, s).await {
			// Counted = listed, or the count exceeds what the list shows.
			Ok(c) => {
				let counted = rows.contains_key(&key) || c > rows.len() as u64;
				(if counted { Actual::Present } else { Actual::Absent }, None, 0)
			}
			Err(a) => (a, None, 0),
		};
	}
	match rows.get(&key) {
		Some(l) => (Actual::Present, *l, 0),
		None => (Actual::Absent, None, 0),
	}
}

/// Render the observed outcome in the `expected` vocabulary; `Err` = harness error.
fn render(want: &str, (a, level, status): Observed) -> Result<String, String> {
	let denied = matches!(status, 401 | 403 | 404);
	let s = match a {
		_ if want == "Allow*" && status != 0 && !denied => "Allow".to_owned(),
		// An exact status pins it, a denial's too ("404" refuses a 403).
		_ if want == status.to_string() => return Ok(want.into()),
		Actual::HarnessError(d) => return Err(d),
		a => format!("{a:?}"),
	};
	Ok(if want.contains('@') {
		format!("{s}@{}", level.map_or_else(|| "None".to_owned(), |l| format!("{l:?}")))
	} else {
		s
	})
}

/// Porch `status` of `room` on `s.host`'s `GET /api/channels`; `Absent` when unlisted.
async fn porch(fx: &Fixture, s: &Subject, room: &str) -> Result<String, String> {
	let r = req(&s.host, Method::GET, "/api/channels", bearer(s), Body::empty());
	let (status, body) = call(&fx.api, r).await;
	match status_class(status) {
		Actual::Allow => {}
		Actual::HarnessError(e) => return Err(e),
		a => return Ok(format!("{a:?}")),
	}
	let entry = body["data"].as_array().and_then(|a| a.iter().find(|e| e["name"] == room));
	Ok(entry.and_then(|e| e["status"].as_str()).unwrap_or("Absent").to_owned())
}

/// Disclosure keys present on `room`'s porch entry, in [`ChanPorchKeys`] form.
async fn porch_keys(fx: &Fixture, s: &Subject, room: &str) -> Result<String, String> {
	let rows = match get_data(fx, s, "/api/channels").await {
		Ok(rows) => rows,
		Err(r) => return r,
	};
	let Some(e) = rows.iter().find(|e| e["name"] == room) else {
		return Ok("Absent".into());
	};
	let keys: Vec<_> = ["minRole", "closed", "memberCount"]
		.into_iter()
		.filter(|k| e.get(*k).is_some_and(|v| !v.is_null() || *k == "minRole"))
		.collect();
	Ok(if keys.is_empty() { "none".into() } else { keys.join("+") })
}

/// `data` of a GET on `s.host` as rows (a single object is one row, `null` none);
/// `Err(Ok(outcome))` when refused.
async fn get_data(
	fx: &Fixture,
	s: &Subject,
	uri: &str,
) -> Result<Vec<Value>, Result<String, String>> {
	let r = req(&s.host, Method::GET, uri, bearer(s), Body::empty());
	let (status, body) = call(&fx.api, r).await;
	match status_class(status) {
		Actual::Allow => {}
		Actual::HarnessError(e) => return Err(Err(e)),
		a => return Err(Ok(format!("{a:?}"))),
	}
	match &body["data"] {
		Value::Array(a) => Ok(a.clone()),
		Value::Null => Ok(Vec::new()),
		o @ Value::Object(_) => Ok(vec![o.clone()]),
		_ => Err(Err(format!("no data rows: {body}"))),
	}
}

/// Relationship fields a non-leader never sees on `/api/profiles` rows.
const PROFILE_PRIVATE: &[&str] = &[
	"status",
	"trust",
	"following",
	"follower",
	"msgState",
	"feedState",
	"hatRoles",
	"peerHatRoles",
	"hiddenInHome",
];

/// `/api/profiles` projection: `Hidden` = a Blocked/Banned row listed; `Leak` = a
/// [`PROFILE_PRIVATE`] field set; `Roles` = only roles shown; `Bare` = neither.
async fn profiles(fx: &Fixture, s: &Subject, query: &str) -> Result<String, String> {
	let rows = match get_data(fx, s, &format!("/api/profiles?{query}")).await {
		Ok(rows) => rows,
		Err(r) => return r,
	};
	let set = |r: &Value, k: &str| !r[k].is_null();
	let hidden = |r: &Value| matches!(r["status"].as_str(), Some("blocked" | "banned"));
	let leak = |r: &Value| PROFILE_PRIVATE.iter().any(|k| set(r, k));
	Ok(if rows.iter().any(hidden) {
		"Hidden"
	} else if rows.iter().any(leak) {
		"Leak"
	} else if rows.iter().any(|r| set(r, "roles")) {
		"Roles"
	} else {
		"Bare"
	}
	.into())
}

/// Sorted `idTag`s of the rows at `uri`.
async fn id_tags(
	fx: &Fixture,
	s: &Subject,
	uri: &str,
) -> Result<Vec<String>, Result<String, String>> {
	let rows = get_data(fx, s, uri).await?;
	let mut tags: Vec<String> =
		rows.iter().filter_map(|r| r["idTag"].as_str().map(str::to_owned)).collect();
	tags.sort();
	Ok(tags)
}

/// `Empty` or `Listed`: other layers add rows to the shared tenants, so membership is not exact.
async fn ids(fx: &Fixture, s: &Subject, uri: &str) -> Result<String, String> {
	match id_tags(fx, s, uri).await {
		Ok(t) => Ok(if t.is_empty() { "Empty" } else { "Listed" }.into()),
		Err(r) => r,
	}
}

/// `Clean`, or `Leak:{field}` for the first of `forbidden` set on any row at `uri`; a dotted
/// field (`x.key`) is a nested path.
async fn fields(
	fx: &Fixture,
	s: &Subject,
	uri: &str,
	forbidden: &[&str],
) -> Result<String, String> {
	let rows = match get_data(fx, s, uri).await {
		Ok(rows) => rows,
		Err(r) => return r,
	};
	Ok(forbidden
		.iter()
		.find(|k| {
			let path = format!("/{}", k.replace('.', "/"));
			rows.iter().any(|r| r.pointer(&path).is_some_and(|v| !v.is_null()))
		})
		.map_or_else(|| "Clean".into(), |k| format!("Leak:{k}")))
}

/// `data` of `GET /api/files/{obj}/access`; `Err(Ok(outcome))` when refused.
async fn access(fx: &Fixture, s: &Subject, tgt: &Tgt<'_>) -> Result<Value, Result<String, String>> {
	let Tgt::Obj(o) = tgt else {
		return Err(Err("needs a seeded object".into()));
	};
	let rows = get_data(fx, s, &ACCESS.replace("{obj}", &obj_key(o))).await?;
	rows.into_iter().next().ok_or_else(|| Err("no access data".into()))
}

/// [`AccessShape`] facts of an `/access` response, in a fixed order.
fn access_shape(a: &Value) -> String {
	let set = |v: &Value| !v.is_null();
	let people = a["people"].as_array().map_or(&[][..], Vec::as_slice);
	let items = a["links"]["items"].as_array().map_or(&[][..], Vec::as_slice);
	let redacted = |l: &Value| l["redacted"] == true;
	let facts = [
		("shared", a["audience"]["kind"] == "shared"),
		("people", !people.is_empty()),
		("perm", people.iter().any(|p| set(&p["permission"]))),
		("links", set(&a["links"])),
		("items", set(&a["links"]["items"])),
		("redacted", items.iter().any(redacted)),
		("real", items.iter().any(|l| !redacted(l))),
		("manage", a["canManage"] == true),
	];
	let on: Vec<_> = facts.iter().filter(|f| f.1).map(|f| f.0).collect();
	if on.is_empty() { "none".into() } else { on.join("+") }
}

/// [`AccessPerson`] listing of `id_tag` in an `/access` response.
fn access_person(a: &Value, id_tag: &str) -> String {
	let people = a["people"].as_array().map_or(&[][..], Vec::as_slice);
	match people.iter().find(|p| p["idTag"] == id_tag) {
		None => "Absent",
		Some(p) if p.get("inheritedFrom").is_some() => "Inherited",
		Some(_) => "Direct",
	}
	.into()
}

/// `/api/me/full` `partners`: `Listed` = exactly club's contracted partner `peer.test`,
/// `Empty`, `Hidden` when the field is absent (not a community), else the idTags.
async fn partners(fx: &Fixture, s: &Subject) -> Result<String, String> {
	let rows = match get_data(fx, s, "/api/me/full").await {
		Ok(rows) => rows,
		Err(r) => return r,
	};
	let Some(Value::Array(list)) = rows.first().and_then(|r| r.get("partners")) else {
		return Ok("Hidden".into());
	};
	let mut tags: Vec<&str> = list.iter().filter_map(|p| p["idTag"].as_str()).collect();
	tags.sort_unstable();
	Ok(match tags.as_slice() {
		[] => "Empty".into(),
		["peer.test"] => "Listed".into(),
		t => t.join(","),
	})
}

/// Runs `cells` serially: refusals before allows, so an Allow row's mutation (accept,
/// delete) never precedes a Deny row on the same object.
pub async fn run(fx: &Fixture, layer: &'static str, mut cells: Vec<Cell>) -> Report {
	let mut rep = Report::new(layer);
	for c in cells.iter_mut().filter(|c| c.want == ORACLE) {
		// An unresolved name stays as it is and is reported below.
		if let (Some(s), Some(Tgt::Obj(Obj::File(f)))) =
			(subject(fx, c.subject), target(fx, c.object))
		{
			c.want = kept_want(c.route, s, f);
		}
	}
	cells.sort_by_key(|c| c.want.starts_with("Allow"));
	for c in cells {
		rep.cell();
		let obj = c.object.to_owned();
		match (subject(fx, c.subject), target(fx, c.object)) {
			(Some(s), Some(tgt)) => {
				let want = c.want.trim_end_matches('*');
				let got = match c.route {
					ChanPorch(room) => porch(fx, s, room).await,
					ChanPorchKeys(room) => porch_keys(fx, s, room).await,
					Profiles(q) => profiles(fx, s, q).await,
					Partners => partners(fx, s).await,
					Ids(uri) => ids(fx, s, uri).await,
					IdIn(uri, id_tag) => match id_tags(fx, s, uri).await {
						Ok(t) => {
							Ok(if t.iter().any(|t| t == id_tag) { "Present" } else { "Absent" }
								.into())
						}
						Err(r) => r,
					},
					Fields(uri, f) => fields(fx, s, uri, f).await,
					AccessShape => {
						access(fx, s, &tgt).await.map(|a| access_shape(&a)).or_else(|r| r)
					}
					AccessPerson(who) => {
						match subject(fx, who).and_then(|w| w.facts.id_tag.as_deref()) {
							Some(id_tag) => access(fx, s, &tgt)
								.await
								.map(|a| access_person(&a, id_tag))
								.or_else(|r| r),
							None => Err(format!("{who}: no idTag")),
						}
					}
					r => render(c.want, observe(fx, s, r, &tgt).await),
				};
				match got {
					Ok(actual) if actual == want => {}
					Ok(actual) => rep.add(Mismatch {
						op: c.op,
						rule: c.id,
						expected: want.to_owned(),
						actual,
						subject: s.name.clone(),
						object: obj,
					}),
					Err(d) => rep.error(c.op, format!("{}: {d}", c.id), s.name.clone(), obj),
				}
			}
			(s, _) => {
				let what = if s.is_none() { "unknown subject" } else { "unseeded object" };
				rep.error(c.op, format!("{}: {what}", c.id), c.subject.into(), obj);
			}
		}
	}
	rep
}

// vim: ts=4
