// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! HTTP handlers for app package management
//!
//! - Discovery: list/search available apps
//! - Installation: install/uninstall apps
//! - Container content: serve files from within zip packages

use axum::{
	Json,
	body::Body,
	extract::{Path, State},
	http::{StatusCode, header},
	response::Response,
};
use cloudillo_types::extract::{JsonBody, Query};
use serde::{Deserialize, Serialize};

use cloudillo_types::worker::Priority;

use crate::prelude::*;
use cloudillo_core::abac::{self, Environment, VisibilityLevel};
use cloudillo_core::extract::{Auth, IdTag, OptionalAuth};
use cloudillo_core::file_access;
use cloudillo_types::auth_adapter::AuthCtx;
use cloudillo_types::meta_adapter::{self, AppTrust};
use cloudillo_types::types::{ApiResponse, FileAttrs};

// ============================================================================
// Container Content API — serve files from within zip packages
// ============================================================================

/// Serve a file from within a container (zip package)
///
/// `GET /api/files/{file_id}/content/{*path}`
///
/// Looks up the file_id in blob storage, parses the zip central directory
/// (cached after first access), and serves the requested file with gzip
/// content encoding for deflated entries.
pub async fn get_container_content(
	State(app): State<App>,
	tn_id: TnId,
	IdTag(tenant_id_tag): IdTag,
	OptionalAuth(maybe_auth): OptionalAuth,
	headers: axum::http::HeaderMap,
	Path((file_id, path)): Path<(String, String)>,
) -> Result<Response, Error> {
	// Sanitize path to prevent directory traversal
	if path.contains("..") || path.starts_with('/') {
		return Err(Error::NotFound);
	}

	let (auth_ctx, subject_id_tag) = if let Some(auth_ctx) = maybe_auth {
		let id_tag = auth_ctx.id_tag.clone();
		(auth_ctx, id_tag)
	} else {
		(AuthCtx::guest(tn_id), "".into())
	};

	// A published package's content id also names its action-managed entries: resolve over all
	// of them (lifecycle-gated) and take the one granting most.
	let ctx = file_access::FileAccessCtx::from_auth(Some(&auth_ctx), &tenant_id_tag);
	let entries = file_access::access_entries(&app, tn_id, &file_id).await?;
	let (file, access_level) = file_access::union_access(&app, tn_id, entries, &ctx, None).await?;

	// `site` joins `apkg` here so a published site container is readable through the same
	// route: the `OptionalAuth` path below is what lets an unauthenticated reader fetch out
	// of a `visibility = Public` container, and duplicating it would duplicate an
	// authorization check.
	if !matches!(file.preset.as_deref(), Some("apkg" | "site")) {
		return Err(Error::NotFound);
	}

	// ABAC permission check for file read access
	{
		let file_ref = file_access::FileRef::from_view(&file, &tenant_id_tag);

		// Owned before the borrow of the row ends, so `FileAttrs` can take it.
		let owner_id_tag: Box<str> = file_ref.owner_id_tag.into();

		let vis_level = VisibilityLevel::from_char(file.visibility);
		let visibility: Box<str> = vis_level.as_str().into();

		// Only the Follower/Connected rungs consult these, and ABAC's read
		// branch returns on `access_level.can_read()` before reaching them at all — so on
		// the app/site asset path this query almost never changes the answer. Same guard
		// `file_access::check_file_access` applies.
		let rel = if !access_level.can_read() && abac::visibility_needs_relation(vis_level) {
			abac::subject_relation_to_tenant(&app, tn_id, &subject_id_tag).await?
		} else {
			meta_adapter::ProfileRelation::default()
		};

		let attrs = FileAttrs {
			file_id: file.index_id().into(),
			owner_id_tag,
			upstream_id_tag: file.upstream_tag.clone(),
			mime_type: file
				.content_type
				.clone()
				.unwrap_or_else(|| "application/octet-stream".into()),
			tags: file.tags.clone().unwrap_or_default(),
			visibility,
			access_level,
			// The helper answers the anonymous context above without a query.
			is_follower: rel.follower,
			connected: rel.connected,
		};

		let environment = Environment::new();
		let checker = app.permission_checker.read().await;
		if !checker.has_permission(&auth_ctx, "file:read", &attrs, &environment) {
			return Err(Error::PermissionDenied);
		}
	}

	// How much an entry out of this container may do on `cl-o.<idTag>` — the origin holding
	// every session on this tenant. See `container_csp` for the three answers.
	//
	// The **preset** answers nothing here. `apkg` is an ordinary preset taken straight from
	// the upload path and gated only by the collection-level `check_perm_create`, so anyone
	// who may upload may claim it — and where more than one principal may upload (a
	// community, a share-write scope) that is stored XSS against the session origin. So the
	// question asked is the one the database can answer: is this the package of an app
	// `install_app` wrote from an `APKG` action's attachment, and is that app trusted.
	// Bundled apps hold trusted standing without a container, served from `dist/` by
	// `cloudillo::routes::static_files::api_asset_handler`.
	//
	// Deliberately below the permission check: it is a read-pool query on every container
	// entry fetch, and a request about to be refused must not pay it.
	let content_id = file.file_id.as_deref().ok_or(Error::NotFound)?;
	let trust = if file.preset.as_deref() == Some("apkg") {
		app.meta_adapter.installed_app_trust(tn_id, content_id).await?
	} else {
		AppTrust::NotApp
	};

	// The index lookup and the entry's range read live behind `crate::Container`, which
	// `cloudillo-site` reads its fragments through too. Resolves once per request.
	// The path may name the entry; the container is the content.
	let container = crate::open_container(&app, tn_id, content_id, Priority::High).await?;
	let Some(info) = container.entry(&path) else {
		return Err(Error::NotFound);
	};
	let content_type = info.content_type;

	// Shared with `cloudillo_site::serve`: a substring test here would read the
	// explicit refusal `gzip;q=0` as support.
	let client_accepts_gzip = crate::accepts_gzip(&headers);

	// `read_gzip` passes the stored deflate stream through in a gzip envelope, nearly
	// free; `None` for a stored entry, which falls back to the plain bytes.
	let (body_bytes, content_encoding) = if client_accepts_gzip {
		match container.read_gzip(&app, info).await? {
			Some(gzip_data) => (gzip_data, Some("gzip")),
			None => (container.read_bytes(&app, info, Priority::High).await?, None),
		}
	} else {
		(container.read_bytes(&app, info, Priority::High).await?, None)
	};

	let mut builder = Response::builder()
		.status(StatusCode::OK)
		.header(header::CONTENT_TYPE, content_type)
		.header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
		// The body is chosen from `Accept-Encoding`, so a shared cache must not
		// hand a gzip body to a client that never offered gzip.
		.header(header::VARY, "Accept-Encoding")
		.header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");

	if let Some(csp) = container_csp(trust) {
		builder = builder.header(header::CONTENT_SECURITY_POLICY, csp);
	}
	if trust == AppTrust::Trusted {
		// Severs the opener handle an untrusted app gets from `window.open` on a trusted page.
		builder = builder.header("cross-origin-opener-policy", "same-origin");
	}

	if let Some(encoding) = content_encoding {
		builder = builder.header(header::CONTENT_ENCODING, encoding);
	}

	builder
		.body(Body::from(body_bytes))
		.map_err(|e| Error::Internal(format!("Failed to build response: {e}")))
}

/// The sandbox an untrusted app (installed, or bundled and flagged `untrusted`) runs under.
/// MUST match `APP_SANDBOX` in `cloudillo/libs/core/src/iframe-sandbox.ts`; never add
/// `allow-same-origin`, which would hand the entry the shared `cl-o.<idTag>` origin back.
pub const UNTRUSTED_APP_CSP: &str =
	"sandbox allow-scripts allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox";

/// The `Content-Security-Policy` for an entry out of a container:
///
/// - `NotApp` — bare `sandbox`: opaque origin, no scripts, so an uploaded entry never reaches
///   the session origin.
/// - `Untrusted` — `UNTRUSTED_APP_CSP`: scripts run, but always in an opaque origin, even
///   when a popup escapes the shell's iframe sandbox or the URL is opened top-level.
/// - `Trusted` — none: runs on the shared API origin by design (and may register a service
///   worker for offline use).
fn container_csp(trust: AppTrust) -> Option<&'static str> {
	match trust {
		AppTrust::NotApp => Some("sandbox"),
		AppTrust::Untrusted => Some(UNTRUSTED_APP_CSP),
		AppTrust::Trusted => None,
	}
}

#[cfg(test)]
mod tests {
	use super::{AppTrust, UNTRUSTED_APP_CSP, container_csp};

	#[test]
	fn csp_per_trust_level() {
		assert_eq!(container_csp(AppTrust::NotApp), Some("sandbox"));
		assert_eq!(container_csp(AppTrust::Untrusted), Some(UNTRUSTED_APP_CSP));
		assert_eq!(container_csp(AppTrust::Trusted), None);
	}

	/// Copy of `APP_SANDBOX` in `cloudillo/libs/core/src/iframe-sandbox.ts`; update both together.
	const APP_SANDBOX: &str =
		"allow-scripts allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox";

	#[test]
	fn untrusted_csp_matches_fe_sandbox() {
		let tokens = UNTRUSTED_APP_CSP.strip_prefix("sandbox ");
		assert_eq!(tokens, Some(APP_SANDBOX));
		assert!(!UNTRUSTED_APP_CSP.contains("allow-same-origin"));
	}
}

// ============================================================================
// App Discovery API
// ============================================================================

/// Query parameters for app listing
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListAppsQuery {
	/// Free-text filter (matches name, description, tags)
	pub q: Option<String>,
}

/// App info response
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
	pub name: Box<str>,
	#[serde(rename = "publisherIdTag")]
	pub publisher_tag: Box<str>,
	pub version: Box<str>,
	/// Admin-level callers only (with `file_id` and `capabilities`).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub action_id: Option<Box<str>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub file_id: Option<Box<str>>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub capabilities: Option<Vec<Box<str>>>,
}

/// List/search available apps
///
/// `GET /api/apps` — authenticated callers; the tenant itself and unscoped leaders also get
/// `actionId`, `fileId` and `capabilities`, everyone else only name, publisher and version.
pub async fn list_apps(
	State(app): State<App>,
	tn_id: TnId,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Query(opts): Query<ListAppsQuery>,
) -> ClResult<Json<ApiResponse<Vec<AppInfo>>>> {
	let admin = abac::is_tenant_self(&auth, &tenant_id_tag) || abac::is_unscoped_leader(&auth);
	let apps = app.meta_adapter.list_installed_apps(tn_id, opts.q.as_deref()).await?;

	let result: Vec<AppInfo> = apps
		.into_iter()
		.map(|a| AppInfo {
			name: a.app_name,
			publisher_tag: a.publisher_tag,
			version: a.version,
			action_id: admin.then_some(a.action_id),
			file_id: admin.then_some(a.file_id),
			capabilities: if admin { a.capabilities } else { None },
		})
		.collect();

	Ok(Json(ApiResponse::new(result)))
}

// ============================================================================
// App Installation API
// ============================================================================

/// Install request body
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallAppRequest {
	/// Action ID of the APKG action to install
	pub action_id: String,
}

/// Install an app from an APKG action
///
/// `POST /api/apps/install`
pub async fn install_app(
	State(app): State<App>,
	tn_id: TnId,
	Auth(_auth): Auth,
	JsonBody(req): JsonBody<InstallAppRequest>,
) -> ClResult<(StatusCode, Json<ApiResponse<InstalledAppInfo>>)> {
	// Look up the APKG action
	let action = app
		.meta_adapter
		.get_action(tn_id, &req.action_id)
		.await?
		.ok_or(Error::NotFound)?;

	if action.typ.as_ref() != "APKG" {
		return Err(Error::ValidationError("Not an APKG action".into()));
	}

	// Get content metadata
	let content = action
		.content
		.as_ref()
		.ok_or_else(|| Error::ValidationError("APKG action missing content".into()))?;

	let app_name = content
		.get("name")
		.and_then(|v| v.as_str())
		.ok_or_else(|| Error::ValidationError("APKG missing name".into()))?;
	let version = content
		.get("version")
		.and_then(|v| v.as_str())
		.ok_or_else(|| Error::ValidationError("APKG missing version".into()))?;

	// No shell capabilities exist yet, so any declared requirement is unmet.
	if content
		.get("requires")
		.and_then(|r| r.get("shell"))
		.and_then(|v| v.as_array())
		.is_some_and(|a| !a.is_empty())
	{
		return Err(Error::ValidationError(
			"APKG requires shell capabilities; this node supports no capabilities yet".into(),
		));
	}

	// Get attachment file_id
	let file_id = action
		.attachments
		.as_ref()
		.and_then(|atts| atts.first())
		.map(|a| &a.file_id)
		.ok_or_else(|| Error::ValidationError("APKG action has no attachment".into()))?;

	// Get blob_id from file variant
	let variants = app
		.meta_adapter
		.list_file_variants(tn_id, meta_adapter::FileId::FileId(file_id))
		.await?;

	let orig_variant =
		variants.iter().find(|v| v.variant.as_ref() == "orig").ok_or(Error::NotFound)?;

	let blob_id = &orig_variant.variant_id;

	// Parse capabilities from content
	let capabilities: Option<Vec<Box<str>>> = content
		.get("capabilities")
		.and_then(|v| v.as_array())
		.map(|arr| arr.iter().filter_map(|v| v.as_str().map(Into::into)).collect());

	let issuer_tag = action.issuer.id_tag.clone();

	// Install
	let install = meta_adapter::InstallApp {
		app_name: app_name.into(),
		publisher_tag: issuer_tag.clone(),
		version: version.into(),
		action_id: req.action_id.clone().into(),
		file_id: file_id.clone(),
		blob_id: blob_id.clone(),
		capabilities: capabilities.clone(),
	};

	app.meta_adapter.install_app(tn_id, &install).await?;

	Ok((
		StatusCode::CREATED,
		Json(ApiResponse::new(InstalledAppInfo {
			app_name: app_name.into(),
			publisher_tag: issuer_tag,
			version: version.into(),
			action_id: req.action_id.into(),
			file_id: file_id.clone(),
			status: "A".into(),
			capabilities,
			auto_update: false,
		})),
	))
}

/// Installed app info response
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppInfo {
	pub app_name: Box<str>,
	#[serde(rename = "publisherIdTag")]
	pub publisher_tag: Box<str>,
	pub version: Box<str>,
	pub action_id: Box<str>,
	pub file_id: Box<str>,
	#[serde(with = "cloudillo_types::api_enums::app_status::text")]
	pub status: Box<str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub capabilities: Option<Vec<Box<str>>>,
	pub auto_update: bool,
}

/// List installed apps
///
/// `GET /api/apps/installed`
pub async fn list_installed_apps(
	State(app): State<App>,
	tn_id: TnId,
	Auth(_auth): Auth,
) -> ClResult<Json<ApiResponse<Vec<InstalledAppInfo>>>> {
	let apps = app.meta_adapter.list_installed_apps(tn_id, None).await?;

	let result: Vec<InstalledAppInfo> = apps
		.into_iter()
		.map(|a| InstalledAppInfo {
			app_name: a.app_name,
			publisher_tag: a.publisher_tag,
			version: a.version,
			action_id: a.action_id,
			file_id: a.file_id,
			status: a.status,
			capabilities: a.capabilities,
			auto_update: a.auto_update,
		})
		.collect();

	Ok(Json(ApiResponse::new(result)))
}

/// Uninstall an app
///
/// `DELETE /api/apps/@{publisher}/{name}`
pub async fn uninstall_app(
	State(app): State<App>,
	tn_id: TnId,
	Auth(_auth): Auth,
	Path((publisher, name)): Path<(String, String)>,
) -> ClResult<StatusCode> {
	app.meta_adapter.uninstall_app(tn_id, &name, &publisher).await?;

	Ok(StatusCode::NO_CONTENT)
}

// vim: ts=4
