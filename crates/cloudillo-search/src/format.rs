// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! `/api/doc-formats` — which app indexes a document type, and how.
//!
//! # The claim rule
//!
//! `(tn_id, content_type)` is a primary key, so exactly one app may *index* a
//! document type per tenant. Other apps may still open documents of that type;
//! this is only about who owns the index rules. An upsert succeeds when there
//! is no active row, when the caller is the same `(publisher_tag, app_name)`
//! that already holds it, or when the caller is site admin. Anything else is a
//! [`Error::PermissionDenied`] naming the incumbent.
//!
//! Reads are gated too, one step looser: the listing is owner / community leader
//! ([`require_format_reader`]), not any authenticated caller. The
//! full manifest set names every app a tenant runs and everything each of them
//! indexes, which is the same enumeration [`check_claim`] refuses to put in its
//! 403 body.
//!
//! # Two tiers
//!
//! A `doc_formats` row is not the only source. The apps this build bundles ship
//! their manifests inside `dist`, and
//! [`cloudillo_core::bundled_apps::BundledAppRegistry`] loads them once at
//! startup as an in-memory global default — no rows written, nothing duplicated
//! per tenant. `cloudillo_core::doc_format::resolve` is the choke point every
//! reader goes through: **tenant row first, bundled entry as the fallback**.
//!
//! Only the row is a *claim*. [`check_claim`] is deliberately fed the tenant row
//! alone, so a tenant installing a different app for a content type this build
//! bundles is allowed — its row then wins on every read, and `DELETE` reverts to
//! the bundled default. There is no way to turn a bundled format off, only to
//! override it.
//!
//! # The public slice
//!
//! [`get_doc_schemas`] (`GET /api/doc-schemas`) is the one unauthenticated route here:
//! a shell on another node needs the schema ceiling to open a document hosted here. It
//! exposes the two schema numbers per content type and nothing else of the manifest.
//!
//! # Why apps cannot call this directly
//!
//! Apps run in sandboxed iframes with opaque origins and only ever hold
//! *file-scoped* tokens. [`cloudillo_core::scope::scope_permits`] whitelists
//! `/api/search` for `TokenScope::File` and nothing else here, so this route is
//! unreachable with an app's own credential. Registration goes app → shell →
//! backend, and the shell attests the app's identity from its own window
//! tracker rather than from the message body. A rogue app therefore cannot
//! claim a content type it does not own on either side of the boundary.
//!
//! # The version gate
//!
//! `format_version` is a *document format* version, not an app version: it
//! describes the search-index contract an app declares for one content type.
//! `major.minor` is the contract, `patch` the app's counter for compatible
//! tweaks, and the wire carries the integer encoding `MMMmmmppp` — three decimal
//! digits per component, so `2.1` patch `42` is `2_001_042` and one `<`
//! comparison orders two registrations.
//!
//! Ordering exists because a registering client does so from every device its
//! user owns, on every app start. Under last-writer-wins an older build
//! overwrites a newer one, and since a changed `search` payload drops and
//! rebuilds the whole content type's index, two devices on different versions
//! bounce a full tenant reindex between them indefinitely. [`gate`] ignores a
//! registration older than the stored one.
//!
//! Bundled apps do not register at all — their versions are compared inside the
//! bundle, not on the wire — so the gate covers installed (packaged) apps. A
//! registration must state its version, its store type and, for a CRDT format, its
//! schema range; one that does not is a `400`.
//!
//! An ignored registration answers `200` with the *stored* row, not `409`. The
//! shell memoises a success like any other, so a stale device goes quiet after
//! one call; a `409` would make every tab of that build retry forever.
//!
//! Orthogonal to [`crate::rules::SUPPORTED_VERSION`], which is the
//! platform-owned schema version of the rules DSL itself.

use std::collections::BTreeMap;

use axum::{
	Json,
	extract::{Path, State},
	http::{HeaderName, StatusCode, header},
};
use cloudillo_core::{
	abac, doc_format,
	extract::{Auth, IdTag},
};
use cloudillo_types::extract::JsonBody;
use cloudillo_types::{
	auth_adapter::AuthCtx,
	meta_adapter::{DocFormat, UpsertDocFormat, check_doc_schema_range},
	types::ApiResponse,
};
use serde::{Deserialize, Serialize};

use crate::prelude::*;

/// Body of `PUT /api/doc-formats/{content_type}`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutDocFormat {
	#[serde(rename = "publisherIdTag")]
	pub publisher_tag: String,
	pub app_name: String,
	/// Encoded document format version, `MMMmmmppp` — three decimal digits for each
	/// of `major.minor.patch`, so `2.1` patch `42` is `2_001_042`. Registrations are
	/// ordered by it; see the module docs.
	pub format_version: i64,
	/// `"RTDB"` | `"CRDT"` | `"BLOB"`.
	#[serde(rename = "storeType")]
	pub store_tp: String,
	/// Deep-link query param name, e.g. `"nav"`.
	pub nav_param: Option<String>,
	pub search: Option<serde_json::Value>,
	/// Highest document schema the app writes. Required for CRDT, refused otherwise;
	/// see [`check_doc_schema_range`].
	pub doc_schema: Option<i64>,
	/// Oldest document schema the app can migrate from. Same rule as `doc_schema`.
	pub min_doc_schema: Option<i64>,
	#[serde(rename = "extra")]
	pub x: Option<serde_json::Value>,
}

/// One entry of the listing: a resolved format plus which tier it came from.
///
/// `source` is not a column — [`DocFormat`] is an adapter type describing a
/// `doc_formats` row, and a bundled entry has no row. It is a property of the
/// *resolution*, so it is attached here rather than pushed down into the adapter.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocFormatEntry {
	#[serde(flatten)]
	format: DocFormat,
	/// `"tenant"` — a row this tenant owns, which an admin may delete to revert.
	/// `"bundled"` — this build's default, with no row behind it.
	source: &'static str,
}

/// `GET /api/doc-formats` — every format in effect for this tenant.
///
/// The tenant's own rows, plus each bundled default no row overrides. A node with
/// an empty `doc_formats` table still lists everything its bundle handles — the
/// normal state, since bundled apps do not register at runtime.
pub async fn list_doc_formats(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<DocFormatEntry>>>)> {
	require_format_reader(&auth, &tenant_id_tag)?;
	let formats = doc_format::resolve_list(&app, tn_id)
		.await?
		.into_iter()
		.map(|(format, source)| DocFormatEntry { format, source: source.as_str() })
		.collect();
	Ok((StatusCode::OK, Json(ApiResponse::new(formats))))
}

/// The schema range of one content type, as `GET /api/doc-schemas` exposes it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocSchemaRange {
	doc_schema: i64,
	min_doc_schema: i64,
}

/// `GET /api/doc-schemas` — content type → schema range, for every format in
/// effect that declares one. Unauthenticated: expose nothing else here.
pub async fn get_doc_schemas(
	State(app): State<App>,
	tn_id: TnId,
) -> ClResult<(
	StatusCode,
	[(HeaderName, &'static str); 1],
	Json<ApiResponse<BTreeMap<Box<str>, DocSchemaRange>>>,
)> {
	let schemas = schema_ranges(
		doc_format::resolve_list(&app, tn_id)
			.await?
			.into_iter()
			.map(|(format, _)| format),
	);
	// The public router still adds its default `Expires: 0`, which `max-age` overrides.
	let headers = [(header::CACHE_CONTROL, "public, max-age=300")];
	Ok((StatusCode::OK, headers, Json(ApiResponse::new(schemas))))
}

fn schema_ranges(formats: impl Iterator<Item = DocFormat>) -> BTreeMap<Box<str>, DocSchemaRange> {
	formats
		.filter_map(|f| {
			let range =
				DocSchemaRange { doc_schema: f.doc_schema?, min_doc_schema: f.min_doc_schema? };
			Some((f.content_type, range))
		})
		.collect()
}

/// `PUT /api/doc-formats/{content_type}` — register or update a manifest.
pub async fn put_doc_format(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Path(content_type): Path<String>,
	JsonBody(body): JsonBody<PutDocFormat>,
) -> ClResult<(StatusCode, Json<ApiResponse<Option<DocFormat>>>)> {
	require_tenant_admin(&auth, &tenant_id_tag)?;
	if content_type.is_empty() || content_type.len() > 128 {
		return Err(Error::ValidationError("Invalid content type".into()));
	}
	validate_format_version(body.format_version)?;
	if !matches!(body.store_tp.as_str(), "RTDB" | "CRDT" | "BLOB") {
		return Err(Error::ValidationError("Invalid storeType".into()));
	}
	check_doc_schema_range(Some(&body.store_tp), body.doc_schema, body.min_doc_schema)
		.map_err(|e| Error::ValidationError(e.into()))?;
	// Reject bad rules at registration rather than discovering them on every
	// index run, when there is no caller left to tell.
	if let Some(search) = &body.search {
		crate::rules::IndexRules::parse(search)?;
	}

	let existing = app.meta_adapter.read_doc_format(tn_id, &content_type).await?;

	// A registration that restates what this build already bundles writes nothing.
	// Without this, a client registering a bundled app would leave a row duplicating
	// data the process already holds in memory, permanently shadowing the bundled tier.
	if existing.is_none()
		&& let Some(bundled) = app.bundled_apps.get(&content_type)
		&& same_as_bundled(bundled, &body)
	{
		debug!(content_type, "Doc format registration matches the bundled default; ignoring");
		return Ok((StatusCode::OK, Json(ApiResponse::new(Some(bundled.clone())))));
	}

	// `existing` is the tenant row alone, deliberately — a bundled entry is *not*
	// passed in. A bundled manifest is a default, not a claim, so a tenant
	// installing a different app for a content type this build happens to bundle
	// must succeed. Resolving the incumbent through `doc_format::resolve` here
	// would look natural and would break exactly that case.
	check_claim(&auth, &content_type, existing.as_ref(), &body)?;

	match gate(existing.as_ref(), &body) {
		GateDecision::Unchanged => {
			return Ok((StatusCode::OK, Json(ApiResponse::new(existing))));
		}
		GateDecision::Stale => {
			// 200 with the stored row rather than a 409 — see the module docs.
			warn!(
				content_type,
				stored = ?existing.as_ref().and_then(|e| e.format_version),
				submitted = body.format_version,
				app = %format!("{}/{}", body.publisher_tag, body.app_name),
				"Ignored a doc format registration older than the stored one"
			);
			return Ok((StatusCode::OK, Json(ApiResponse::new(existing))));
		}
		GateDecision::WriteSameVersion => {
			warn!(
				content_type,
				format_version = body.format_version,
				app = %format!("{}/{}", body.publisher_tag, body.app_name),
				"Doc format rules changed without a formatVersion bump — two builds \
				 sharing a version will re-index this content type against each other"
			);
		}
		GateDecision::Write => {}
	}

	// Compared as `Option<&Value>` on both sides: comparing `Option<Option<Value>>`
	// would read a first-ever registration with no `search` as a change and
	// schedule a content-type sweep for a format that indexes nothing.
	let rules_changed = existing.as_ref().and_then(|e| e.search.as_ref()) != body.search.as_ref();

	app.meta_adapter
		.upsert_doc_format(
			tn_id,
			&UpsertDocFormat {
				content_type: &content_type,
				publisher_tag: &body.publisher_tag,
				app_name: &body.app_name,
				format_version: Some(body.format_version),
				store_tp: Some(&body.store_tp),
				nav_param: body.nav_param.as_deref(),
				search: body.search.as_ref(),
				doc_schema: body.doc_schema,
				min_doc_schema: body.min_doc_schema,
				x: body.x.as_ref(),
			},
		)
		.await?;

	// Before anything downstream resolves this content type again — the sweep
	// scheduled below indexes through `doc_format::resolve` — or the new rules and
	// nav param would not take effect until restart.
	doc_format::invalidate(&app, tn_id, &content_type);

	// Rules changed ⇒ every already-indexed document of this type is stale, so the
	// rows go and the sweep rebuilds them.
	//
	// The sweep is scheduled *first*, and a scheduling failure aborts with `?`
	// before anything is dropped: a sweep over rows still in place is a no-op
	// rebuild, whereas rows dropped with no sweep persisted stay unfindable until
	// the weekly `All` cron.
	//
	// Only the deep `'D'` rows go, which is all the manifest produced. The files'
	// own `'F'` rows are server-owned and the content-type sweep does not rebuild
	// them.
	if rules_changed {
		crate::reindex::schedule_content_type(&app, tn_id, &content_type).await?;
		app.meta_adapter
			.delete_deep_search_by_content_type(tn_id, &content_type)
			.await?;
	}

	let stored = app.meta_adapter.read_doc_format(tn_id, &content_type).await?;
	Ok((StatusCode::OK, Json(ApiResponse::new(stored))))
}

/// `DELETE /api/doc-formats/{content_type}` — drop the tenant's row.
///
/// With a bundled entry behind it this is a *revert*, not a removal: the format
/// resolves back to what the build ships. A content type the bundle also declares
/// therefore cannot be turned off, only overridden — see
/// [`cloudillo_core::bundled_apps`].
pub async fn delete_doc_format(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Path(content_type): Path<String>,
) -> ClResult<StatusCode> {
	require_tenant_admin(&auth, &tenant_id_tag)?;
	if app.meta_adapter.read_doc_format(tn_id, &content_type).await?.is_none() {
		// Already at the bundled default: nothing to drop, and nothing wrong
		// either. Only a content type neither tier knows is a 404.
		if app.bundled_apps.get(&content_type).is_some() {
			return Ok(StatusCode::NO_CONTENT);
		}
		return Err(Error::NotFound);
	}

	app.meta_adapter.delete_doc_format(tn_id, &content_type).await?;
	// Same as the PUT path: the entry now resolves to the bundled tier (or to
	// nothing), and the sweep below reads through `doc_format::resolve`.
	doc_format::invalidate(&app, tn_id, &content_type);
	// Dropping an override changes the effective rules exactly as a PUT does, so
	// what was indexed is stale. Scheduled before the delete, and propagating on
	// failure, for the reason spelled out in `put_doc_format`.
	crate::reindex::schedule_content_type(&app, tn_id, &content_type).await?;
	// Deep parts only: the rules that built them are gone, but the files
	// themselves are still there and must stay findable by name.
	app.meta_adapter
		.delete_deep_search_by_content_type(tn_id, &content_type)
		.await?;

	Ok(StatusCode::NO_CONTENT)
}

/// Registering or dropping a document format is a tenant-administrative act.
///
/// Apps never reach this route at all (`scope_permits` denies it to file
/// scopes), so the caller is always the shell acting with an unscoped session
/// credential. Requiring the tenant owner is what stops a federated
/// visitor, who also reaches this tenant's Host context with a valid token, from
/// claiming or deleting a content type on a node that is not theirs.
///
/// Intended consequence: a user browsing a *remote* node is not that node's
/// tenant owner, so the shell's `format:register.req` proxy gets a 403 there. A
/// document's index lives on its owner's node. The shell memoises the 403 for
/// the session, so the app degrades to file-level hits without retry storms.
fn require_tenant_admin(auth: &AuthCtx, tenant_id_tag: &str) -> ClResult<()> {
	if abac::is_tenant_self(auth, tenant_id_tag) {
		return Ok(());
	}
	Err(Error::PermissionDenied)
}

/// Owner or community leader. Looser than [`require_tenant_admin`] —
/// reading which formats a tenant registered is a leader-level operation, whereas
/// claiming one is the owner's alone — but strictly tighter than "any
/// authenticated caller", which would let a federated visitor enumerate the
/// tenant's apps and their full index manifests: exactly what [`check_claim`]
/// withholds from its bare 403.
///
/// Checked in the handler rather than by a route-level `require_leader` layer:
/// `GET`, `PUT` and `DELETE` share one router (`doc_formats()`), and the writes
/// need the stricter owner-only [`require_tenant_admin`] gate.
fn require_format_reader(auth: &AuthCtx, tenant_id_tag: &str) -> ClResult<()> {
	if abac::is_tenant_self(auth, tenant_id_tag) || abac::is_unscoped_leader(auth) {
		return Ok(());
	}
	Err(Error::PermissionDenied)
}

/// Enforce the claim rule described in the module docs.
///
/// Applied *in addition* to [`require_tenant_admin`] on the upsert path: the
/// tenant owner has the authority to register formats, but not to silently steal
/// a claim another app already holds.
fn check_claim(
	auth: &AuthCtx,
	content_type: &str,
	existing: Option<&DocFormat>,
	body: &PutDocFormat,
) -> ClResult<()> {
	if abac::is_admin(auth) {
		return Ok(());
	}
	let Some(existing) = existing else { return Ok(()) };
	if claimed_by(existing, &body.publisher_tag, &body.app_name) {
		return Ok(());
	}
	// The incumbent's identity is logged rather than returned: the response is a
	// bare 403 so a probing app cannot enumerate which apps a tenant runs.
	warn!(
		content_type,
		claimant = %format!("{}/{}", existing.publisher_tag, existing.app_name),
		challenger = %format!("{}/{}", body.publisher_tag, body.app_name),
		"Rejected doc format claim by a different app"
	);
	Err(Error::PermissionDenied)
}

fn claimed_by(existing: &DocFormat, publisher_tag: &str, app_name: &str) -> bool {
	&*existing.publisher_tag == publisher_tag && &*existing.app_name == app_name
}

/// Whether a registration would write a row saying exactly what the bundle
/// already says.
///
/// Everything a `doc_formats` row carries except `x` — which the bundle has no
/// way to express, so a body naming one is a genuine difference and must write.
/// `updated_at` is not compared: it is when the row (or the manifest file) was
/// last touched, not part of what either declares.
fn same_as_bundled(bundled: &DocFormat, body: &PutDocFormat) -> bool {
	*bundled.publisher_tag == body.publisher_tag
		&& *bundled.app_name == body.app_name
		&& bundled.format_version == Some(body.format_version)
		&& bundled.store_tp.as_deref() == Some(body.store_tp.as_str())
		&& bundled.nav_param.as_deref() == body.nav_param.as_deref()
		&& bundled.search.as_ref() == body.search.as_ref()
		&& bundled.doc_schema == body.doc_schema
		&& bundled.min_doc_schema == body.min_doc_schema
		&& body.x.is_none()
}

/// Every field a registration can change, compared. `format_version` is not
/// here — the only caller has already established the two are equal.
///
/// [`gate`] returning [`GateDecision::Unchanged`] means "the stored row already
/// says exactly this", so it has to mean *every* field, not just `search`: an app
/// that edits `nav_param` or `store_tp` without bumping its version would
/// otherwise get a 200 and no write, and every deep link would keep using the
/// stale param.
fn same_content(existing: &DocFormat, body: &PutDocFormat) -> bool {
	*existing.publisher_tag == body.publisher_tag
		&& *existing.app_name == body.app_name
		&& existing.store_tp.as_deref() == Some(body.store_tp.as_str())
		&& existing.nav_param.as_deref() == body.nav_param.as_deref()
		&& existing.search.as_ref() == body.search.as_ref()
		&& existing.doc_schema == body.doc_schema
		&& existing.min_doc_schema == body.min_doc_schema
		&& existing.x.as_ref() == body.x.as_ref()
}

/// Largest encodable format version, `999.999.999`.
const FORMAT_VERSION_MAX: i64 = 999_999_999;

/// Reject a version that cannot have come from the documented encoding.
fn validate_format_version(format_version: i64) -> ClResult<()> {
	if (0..=FORMAT_VERSION_MAX).contains(&format_version) {
		Ok(())
	} else {
		Err(Error::ValidationError("Invalid formatVersion".into()))
	}
}

/// What the version gate decided about one registration.
#[derive(Debug, PartialEq, Eq)]
enum GateDecision {
	/// Persist it.
	Write,
	/// Persist it, but the caller reused a version for different rules.
	WriteSameVersion,
	/// The stored row already says exactly this. 200, nothing written.
	Unchanged,
	/// Older than what is stored. 200 with the stored row, nothing written.
	Stale,
}

/// Decide whether a registration should touch the database.
///
/// Pure, so every branch is unit-testable. See the module docs for why
/// registrations have to be ordered at all.
fn gate(existing: Option<&DocFormat>, body: &PutDocFormat) -> GateDecision {
	// Nothing to order against.
	let Some(existing) = existing else { return GateDecision::Write };

	// A NULL stored version predates the integer encoding. It carries no ordering, so it
	// must never block a write — otherwise a migrated row would be frozen forever.
	let Some(stored) = existing.format_version else { return GateDecision::Write };

	if body.format_version < stored {
		return GateDecision::Stale;
	}
	if body.format_version > stored {
		return GateDecision::Write;
	}

	// Equal. The common case by far is every open tab of one build re-registering
	// identical rules, which must not write.
	if same_content(existing, body) {
		return GateDecision::Unchanged;
	}
	// A row from before the range columns (migration v79) is being completed, not changed.
	if existing.doc_schema.is_none() {
		let completed = DocFormat {
			doc_schema: body.doc_schema,
			min_doc_schema: body.min_doc_schema,
			..existing.clone()
		};
		if same_content(&completed, body) {
			return GateDecision::Write;
		}
	}
	GateDecision::WriteSameVersion
}

#[cfg(test)]
mod tests {
	use super::*;

	fn auth(id_tag: &str, roles: &[&str]) -> AuthCtx {
		AuthCtx::subject(TnId(1), id_tag, roles.iter().map(|r| (*r).into()).collect())
	}

	/// The whole read/write matrix for these two routes, in one table.
	///
	/// Both halves matter and neither implies the other: a valid `AuthCtx` is not
	/// enough to *write* — a stranger reaching this tenant's Host context must not
	/// be able to claim or drop a content type — and the listing they would *read*
	/// names every app the tenant runs and everything each of them indexes, which
	/// is exactly the enumeration `check_claim` refuses to put in its 403 body.
	#[test]
	fn reading_formats_is_one_step_looser_than_writing_them() {
		// (who, may read, may write)
		let cases = [
			("the tenant owner", auth("alice.example", &["leader"]), true, true),
			// Names the account but holds no roles: defence in depth.
			("a role-less tenant credential", auth("alice.example", &[]), false, false),
			// SADM has no power inside another tenant.
			("a site admin", auth("root.example", &["SADM"]), false, false),
			("a community leader", auth("bob.example", &["leader"]), true, false),
			// A member below leader is still a visitor as far as this route goes.
			("a contributor", auth("carol.example", &["contributor"]), false, false),
			("a federated visitor", auth("mallory.example", &[]), false, false),
		];
		for (who, ctx, may_read, may_write) in cases {
			let read = require_format_reader(&ctx, "alice.example");
			let write = require_tenant_admin(&ctx, "alice.example");
			assert_eq!(read.is_ok(), may_read, "{who} read: {read:?}");
			assert_eq!(write.is_ok(), may_write, "{who} write: {write:?}");
			// The denial has to be a 403, not some other error standing in for one.
			if !may_read {
				assert!(matches!(read, Err(Error::PermissionDenied)), "{who}: {read:?}");
			}
			if !may_write {
				assert!(matches!(write, Err(Error::PermissionDenied)), "{who}: {write:?}");
			}
		}
	}

	fn rules(title: &str) -> serde_json::Value {
		serde_json::json!({ "v": 1, "parts": [{ "kind": "p", "title": [title] }] })
	}

	/// A stored row, as `read_doc_format` would return it.
	fn stored(format_version: Option<i64>, search: Option<serde_json::Value>) -> DocFormat {
		DocFormat {
			content_type: "cloudillo/notillo".into(),
			publisher_tag: "cloudillo.org".into(),
			app_name: "notillo".into(),
			format_version,
			store_tp: Some("RTDB".into()),
			nav_param: Some("nav".into()),
			search,
			doc_schema: None,
			min_doc_schema: None,
			x: None,
			updated_at: Timestamp(0).into(),
		}
	}

	/// An incoming registration.
	fn put(format_version: i64, search: Option<serde_json::Value>) -> PutDocFormat {
		PutDocFormat {
			publisher_tag: "cloudillo.org".into(),
			app_name: "notillo".into(),
			format_version,
			store_tp: "RTDB".into(),
			nav_param: Some("nav".into()),
			search,
			doc_schema: None,
			min_doc_schema: None,
			x: None,
		}
	}

	/// Every ordering branch of [`gate`], as one table: `(why, stored row,
	/// submitted body, decision)`. The `why` is what a failure prints, so a broken
	/// branch still names itself.
	#[test]
	fn the_write_gate_orders_registrations_by_version() {
		use GateDecision::{Stale, Unchanged, Write, WriteSameVersion};

		let (v0, v1) = (1_000_000, 1_001_000);
		let ti = || Some(rules("ti"));
		let tj = || Some(rules("tj"));
		let cases: Vec<(&str, Option<DocFormat>, PutDocFormat, GateDecision)> = vec![
			("a first registration has nothing to order against", None, put(v0, ti()), Write),
			// Rows migrated off the old TEXT `version` column land here. Treating
			// NULL as an ordering would freeze them forever.
			(
				"a NULL stored version carries no ordering",
				Some(stored(None, ti())),
				put(v0, ti()),
				Write,
			),
			(
				"an older registration is ignored",
				Some(stored(Some(v1), ti())),
				put(v0, ti()),
				Stale,
			),
			("a newer registration writes", Some(stored(Some(v0), ti())), put(v1, tj()), Write),
			// Every open tab of one build takes this path on startup.
			(
				"the same version restating the same rules writes nothing",
				Some(stored(Some(v0), ti())),
				put(v0, ti()),
				Unchanged,
			),
			// A developer editing rules without bumping. It still writes — refusing
			// would break that loop — but it is the one path that can still bounce.
			(
				"the same version with different rules still writes",
				Some(stored(Some(v0), ti())),
				put(v0, tj()),
				WriteSameVersion,
			),
		];
		for (why, existing, body, expected) in cases {
			assert_eq!(gate(existing.as_ref(), &body), expected, "{why}");
		}
	}

	#[test]
	fn the_same_version_with_a_changed_non_rule_field_still_writes() {
		// `Unchanged` claims the stored row already says exactly this, so every
		// field a registration can change has to be compared — not just `search`.
		// An app editing `nav_param` without bumping its version would otherwise
		// leave every deep link built from the stale param.
		let v = 1_000_000;
		let existing = stored(Some(v), Some(rules("ti")));

		let nav = PutDocFormat { nav_param: Some("page".into()), ..put(v, Some(rules("ti"))) };
		assert_eq!(gate(Some(&existing), &nav), GateDecision::WriteSameVersion);

		let store = PutDocFormat { store_tp: "CRDT".into(), ..put(v, Some(rules("ti"))) };
		assert_eq!(gate(Some(&existing), &store), GateDecision::WriteSameVersion);

		let x = PutDocFormat {
			x: Some(serde_json::json!({ "icon": "note" })),
			..put(v, Some(rules("ti")))
		};
		assert_eq!(gate(Some(&existing), &x), GateDecision::WriteSameVersion);

		let app = PutDocFormat { app_name: "notillo2".into(), ..put(v, Some(rules("ti"))) };
		assert_eq!(gate(Some(&existing), &app), GateDecision::WriteSameVersion);
	}

	#[test]
	fn a_registration_restating_the_bundled_default_writes_nothing() {
		// Otherwise the redundant row would permanently shadow the bundled tier.
		let bundled = stored(Some(1_000_000), Some(rules("ti")));
		assert!(same_as_bundled(&bundled, &put(1_000_000, Some(rules("ti")))));
	}

	#[test]
	fn anything_the_bundle_does_not_already_say_still_writes() {
		let bundled = stored(Some(1_000_000), Some(rules("ti")));

		// Different rules, or a different version of them.
		assert!(!same_as_bundled(&bundled, &put(1_000_000, Some(rules("tj")))));
		assert!(!same_as_bundled(&bundled, &put(1_001_000, Some(rules("ti")))));

		// A different app entirely — the override case, which must reach the write.
		let mut other_app = put(1_000_000, Some(rules("ti")));
		other_app.app_name = "otherillo".into();
		assert!(!same_as_bundled(&bundled, &other_app));

		// `x` has no bundled counterpart, so a body carrying one always differs.
		let mut with_x = put(1_000_000, Some(rules("ti")));
		with_x.x = Some(serde_json::json!({ "k": 1 }));
		assert!(!same_as_bundled(&bundled, &with_x));

		// A field the bundle states and the body does not.
		let mut no_nav = put(1_000_000, Some(rules("ti")));
		no_nav.nav_param = None;
		assert!(!same_as_bundled(&bundled, &no_nav));
	}

	#[test]
	fn any_schema_range_difference_is_a_change() {
		let v = 1_000_000;
		let mut format = stored(Some(v), Some(rules("ti")));
		format.doc_schema = Some(2);
		format.min_doc_schema = Some(1);
		let body = |doc_schema, min_doc_schema| PutDocFormat {
			doc_schema,
			min_doc_schema,
			..put(v, Some(rules("ti")))
		};

		let same = body(Some(2), Some(1));
		assert!(same_as_bundled(&format, &same));
		assert_eq!(gate(Some(&format), &same), GateDecision::Unchanged);
		for changed in [body(Some(3), Some(1)), body(Some(2), Some(2)), body(None, None)] {
			assert!(!same_as_bundled(&format, &changed));
			assert_eq!(gate(Some(&format), &changed), GateDecision::WriteSameVersion);
		}
	}

	#[test]
	fn a_row_that_only_gains_its_schema_range_is_completed() {
		let v = 1_000_000;
		let existing = stored(Some(v), Some(rules("ti")));
		let body = |title| PutDocFormat {
			doc_schema: Some(2),
			min_doc_schema: Some(1),
			..put(v, Some(rules(title)))
		};
		assert_eq!(gate(Some(&existing), &body("ti")), GateDecision::Write);
		assert_eq!(gate(Some(&existing), &body("tj")), GateDecision::WriteSameVersion);
	}

	#[test]
	fn the_public_map_carries_the_schema_range_and_nothing_else() {
		let mut with_range = stored(Some(1_000_000), Some(rules("ti")));
		with_range.doc_schema = Some(2);
		with_range.min_doc_schema = Some(1);
		let mut without = stored(Some(1_000_000), None);
		without.content_type = "cloudillo/other".into();

		let map = schema_ranges([with_range, without].into_iter());

		assert_eq!(
			serde_json::to_value(map).expect("serialize"),
			serde_json::json!({ "cloudillo/notillo": { "docSchema": 2, "minDocSchema": 1 } })
		);
	}

	#[test]
	fn a_bundled_entry_does_not_block_a_tenants_own_claim() {
		// A bundled manifest is a default, not a claim. `check_claim` is fed the
		// tenant row only (`None` here, since the content type resolves through the
		// bundle), so a tenant installing a different app for a content type this
		// build bundles is allowed — and its row then wins on every read.
		let owner = auth("alice.example", &[]);
		let mut challenger = put(1_000_000, Some(rules("tj")));
		challenger.publisher_tag = "other.example".into();
		challenger.app_name = "otherillo".into();

		assert!(check_claim(&owner, "cloudillo/notillo", None, &challenger).is_ok());
	}

	#[test]
	fn the_encoding_bounds_are_accepted_and_anything_outside_them_is_not() {
		assert!(validate_format_version(0).is_ok());
		assert!(validate_format_version(999_999_999).is_ok());
		assert!(matches!(validate_format_version(-1), Err(Error::ValidationError(_))));
		assert!(matches!(validate_format_version(1_000_000_000), Err(Error::ValidationError(_))));
	}
}

// vim: ts=4
