// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Core infrastructure for the Cloudillo platform.
//!
//! This crate contains shared infrastructure modules that are used by the server
//! crate and potentially by future feature crates. Extracting these into a separate
//! crate enables better build parallelism and clearer module boundaries.

pub mod abac;
pub mod acme;
pub mod alert;
pub mod app;
pub mod audit;
pub mod backup;
pub mod bootstrap_types;
pub mod bundled_apps;
pub mod cache_limits;
pub mod channels;
pub mod core_settings;
pub mod create_perm;
pub mod dir_cache;
pub mod dns;
pub mod doc_format;
pub mod extensions;
pub mod extract;
pub mod federation_policy;
pub mod file_access;
pub mod log;
pub mod maintenance;
pub mod middleware;
pub mod notify;
pub mod prelude;
pub mod profile_keys;
pub mod profile_me_cache;
pub mod profile_status;
pub mod profile_visibility;
pub mod proxy_token_cache;
pub mod rate_limit;
pub mod request;
pub mod roles;
pub mod scheduler;
pub mod scope;
pub mod settings;
pub mod share_access;
pub mod ws_broadcast;
pub mod ws_bus;
pub mod ydoc;

use std::net::IpAddr;
use std::pin::Pin;

// Re-export commonly used types
pub use app::{App, AppBuilderOpts, AppState, ServerMode};
pub use dir_cache::{DirCache, DirEntry};
pub use extract::{Auth, IdTag, OptionalAuth};
pub use middleware::{PermissionCheckFactory, PermissionCheckInput, PermissionCheckOutput};
pub use profile_me_cache::ProfileMeCache;
pub use profile_visibility::{CommunityRole, RequesterTier, SectionVisibility};
pub use proxy_token_cache::ProxyTokenCache;
pub use ws_broadcast::BroadcastManager;

/// Type-erased function for verifying action tokens.
/// Registered as an extension by the server's action module.
/// Used by auth module for the token exchange flow.
pub type ActionVerifyFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			&'a str,
			Option<&'a IpAddr>,
		) -> Pin<
			Box<
				dyn Future<
						Output = cloudillo_types::error::ClResult<
							cloudillo_types::auth_adapter::ActionToken,
						>,
					> + Send
					+ 'a,
			>,
		> + Send
		+ Sync,
>;

/// Type-erased function for creating a complete tenant (bootstrap).
/// Registered as an extension by the server's bootstrap module.
/// Used by profile crate for registration and community creation.
pub type CreateCompleteTenantFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			bootstrap_types::CreateCompleteTenantOptions<'a>,
		) -> Pin<
			Box<
				dyn Future<Output = cloudillo_types::error::ClResult<cloudillo_types::types::TnId>>
					+ Send
					+ 'a,
			>,
		> + Send
		+ Sync,
>;

/// Type-erased function for creating an action.
/// Registered as an extension by the server's action module.
/// Used by profile crate for community CONN creation.
pub type CreateActionFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			&'a str,
			cloudillo_types::action_types::CreateAction,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<Box<str>>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Type-erased hook asking for a document to be (re)indexed for full-text search.
/// Registered as an extension by the server's app module (delegates to
/// `cloudillo_search::indexer::schedule`).
///
/// Exists so storage crates can notify the search subsystem without depending on it:
/// `cloudillo-rtdb` calling `cloudillo-search` directly would be a dependency cycle,
/// since search reads documents back through the adapters.
///
/// Synchronous and infallible on purpose — the hook only enqueues a debounced task,
/// so a write path must never await or fail on it.
pub type SearchIndexFn = Box<dyn Fn(&app::App, cloudillo_types::types::TnId, &str) + Send + Sync>;

/// Type-erased hook asking for one **whole object** — a file, a profile, an action —
/// to be re-indexed. The counterpart of [`SearchIndexFn`], which covers the deep parts
/// of a document.
///
/// `obj_tp` is the `search_docs` object type: `'F'`, `'P'` or `'A'`. Same contract as
/// [`SearchIndexFn`]. Call it through [`search_index_object`] rather than looking the
/// extension up by hand.
pub type SearchObjectFn =
	Box<dyn Fn(&app::App, cloudillo_types::types::TnId, char, &str) + Send + Sync>;

/// Ask for one object's whole-object index row to be rebuilt. Prefer the three typed
/// wrappers below.
///
/// Call this right after a write that changes a column the index reads — a file's
/// `file_name`, `tags`, `status`, `visibility`, `upstream_tag`, `root_id` or
/// `content_type`; a profile's `name` or `id_tag`; an action's `content`, `type`,
/// `sub_type`, `status`, `visibility` or `root_id`. Writes that only bump timestamps
/// or counters need nothing.
///
/// A no-op when the search subsystem is not wired in, so a feature crate can call it
/// unconditionally.
pub fn search_index_object(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
	obj_tp: char,
	obj_id: &str,
) {
	if let Ok(f) = app.ext::<SearchObjectFn>() {
		f(app, tn_id, obj_tp, obj_id);
	}
}

/// [`search_index_object`] for a file.
pub fn search_index_file(app: &app::App, tn_id: cloudillo_types::types::TnId, file_id: &str) {
	search_index_object(app, tn_id, 'F', file_id);
}

/// Ask for one document's deep `'D'` index rows to be rebuilt; a no-op when the search
/// subsystem is not wired in. The counterpart of [`search_index_file`], which covers
/// the file's own row.
pub fn search_index_document(app: &app::App, tn_id: cloudillo_types::types::TnId, file_id: &str) {
	if let Ok(f) = app.ext::<SearchIndexFn>() {
		f(app, tn_id, file_id);
	}
}

/// [`search_index_object`] for a profile.
pub fn search_index_profile(app: &app::App, tn_id: cloudillo_types::types::TnId, id_tag: &str) {
	search_index_object(app, tn_id, 'P', id_tag);
}

/// [`search_index_object`] for an action.
pub fn search_index_action(app: &app::App, tn_id: cloudillo_types::types::TnId, action_id: &str) {
	search_index_object(app, tn_id, 'A', action_id);
}

/// Type-erased lookup of an action type's search manifest, resolved through the DSL
/// engine (`TYPE:SUB` first, then `TYPE`). Registered by the server's app module.
///
/// Exists for the same reason as [`SearchIndexFn`]: `cloudillo-search` must not depend
/// on `cloudillo-action`. The manifest crosses as opaque JSON, so only
/// `cloudillo-search` ever parses it.
///
/// Returns `None` when the type has no definition at all; otherwise the **resolved**
/// definition key and that definition's manifest, itself `None` for a type that is not
/// indexed. The key comes back separately so the caller can cache parsed rules under
/// it — a resolved key is one of the process's fixed definition names, whereas the
/// `(type, subType)` pair a federated action carries is not bounded by anything.
pub type ActionSearchRulesFn =
	Box<dyn Fn(&str, Option<&str>) -> Option<(Box<str>, Option<serde_json::Value>)> + Send + Sync>;

/// Parameters passed to a `ScheduleEmailFn` invocation. Mirrors
/// `cloudillo_email::EmailTaskParams` but lives in core so the ACME renewal
/// task (and other core-side tasks) can schedule emails without a cyclic
/// dependency on the email crate.
pub struct ScheduleEmailParams {
	pub to: String,
	pub template_name: String,
	pub template_vars: serde_json::Value,
	pub lang: Option<String>,
	pub custom_key: Option<String>,
	pub from_name_override: Option<String>,
}

/// Type-erased function for scheduling a templated email via the scheduler.
/// Registered as an extension by the server's app module (delegates to
/// `cloudillo_email::EmailModule::schedule_email_task`).
pub type ScheduleEmailFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			ScheduleEmailParams,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<()>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Type-erased function invoked once the very first ACME certificate for a
/// tenant has been successfully issued. Registered by the profile crate so
/// it can flush deferred work (e.g. queueing a welcome email that requires
/// HTTPS to be usable). Called from `acme::handle_renewal_success` only when
/// the renewal row's pre-renewal `expires_at` was `None`.
///
/// **Implementations MUST be idempotent.** The hook may fire multiple times
/// for the same `tn_id`: the bootstrap path (`bootstrap.rs`) and the
/// early-retry task (`acme.rs::AcmeEarlyRetryTask`) can both observe the
/// first successful issuance after a process restart, both with
/// `is_first_issuance: true`. Implementations must dedupe — e.g. by using a
/// scheduler dedup key or a marker setting cleared after first run.
pub type OnFirstCertIssuedFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			&'a str,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<()>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Type-erased function for ensuring a remote profile exists locally.
/// Registered as an extension by the server's app module.
/// Used by action hooks for profile sync.
pub type EnsureProfileFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			&'a str,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<bool>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Syncs `id_tag`'s profile through [`EnsureProfileFn`]; a missing extension is an error.
pub async fn ensure_profile(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
	id_tag: &str,
) -> cloudillo_types::error::ClResult<()> {
	let f = app.ext::<EnsureProfileFn>()?;
	f(app, tn_id, id_tag).await?;
	Ok(())
}

/// Type-erased `cloudillo_profile::sync::refresh_on_contact`: refreshes a remote profile that
/// just made verified contact, at most once per 24h. Registered as an extension by the server's
/// app module.
///
/// A newtype, not an alias: extensions are keyed by `TypeId`, and the bare boxed `Fn` has the
/// same type as [`OnFirstCertIssuedFn`], so one registration would overwrite the other.
#[allow(clippy::type_complexity)]
pub struct ContactProfileFn(
	pub  Box<
		dyn for<'a> Fn(
				&'a app::App,
				cloudillo_types::types::TnId,
				&'a str,
			) -> Pin<
				Box<dyn Future<Output = cloudillo_types::error::ClResult<()>> + Send + 'a>,
			> + Send
			+ Sync,
	>,
);

/// Refreshes `id_tag`'s profile through [`ContactProfileFn`]; a missing extension or a failed
/// refresh is logged at debug level, never returned. Callers spawn it (fire-and-forget).
pub async fn refresh_on_contact(app: &app::App, tn_id: cloudillo_types::types::TnId, id_tag: &str) {
	match app.ext::<ContactProfileFn>() {
		Ok(f) => {
			if let Err(e) = (f.0)(app, tn_id, id_tag).await {
				tracing::debug!(id_tag = %id_tag, error = %e, "contact profile refresh failed");
			}
		}
		Err(e) => tracing::debug!(error = %e, "contact profile refresh unavailable"),
	}
}

/// Type-erased `cloudillo_profile::sync::schedule_badge_resync`: schedules a refetch of every
/// profile holding a badge from a community this tenant just connected to or followed (a
/// no-op unless the tenant is a person; the task itself skips a profile that, once synced,
/// is no community). Registered as an extension by the server's app module; used by the
/// CONN/INVT/FLLW action hooks.
pub type BadgeResyncFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
			&'a str,
		) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>
		+ Send
		+ Sync,
>;

/// Schedules a badge resync for `community` through [`BadgeResyncFn`]. Fire-and-forget: a
/// missing extension is logged.
pub async fn schedule_badge_resync(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
	community: &str,
) {
	// Callers run this after the standing write, so a `/me` rebuild sees the new issuer.
	app.profile_me.invalidate(tn_id);
	match app.ext::<BadgeResyncFn>() {
		Ok(f) => f(app, tn_id, community).await,
		Err(e) => tracing::warn!(%community, "badge resync unavailable: {}", e),
	}
}

/// Fetches `id_tag`'s profile through [`ensure_profile`] (failures are logged), then reads
/// the local row.
pub async fn fetch_profile(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
	id_tag: &str,
) -> cloudillo_types::error::ClResult<(Box<str>, cloudillo_types::meta_adapter::Profile<Box<str>>)>
{
	if let Err(e) = ensure_profile(app, tn_id, id_tag).await {
		tracing::debug!(%id_tag, "ensure_profile failed: {}", e);
	}
	app.meta_adapter.read_profile(tn_id, id_tag).await
}

/// Type-erased hook asking for one tenant's cached **owner profile** to be refreshed.
/// Delegates to `cloudillo_site::cache::refresh_tenant_profile`, which patches the two
/// columns a profile write can change rather than rebuilding the entry — the rebuild
/// re-opens every mounted container.
///
/// The site cache holds each site's mount table **and its owner's profile**, so it goes
/// stale on two unrelated writes. The publish path calls the refresh directly; the
/// profile writers live in `cloudillo-profile`, which must not depend on
/// `cloudillo-site` — this hook is how they reach it.
///
/// Push-triggered, never polled, and scoped to one tenant: a profile write must not cost
/// a read per tenant on the instance. The entries are dropped and re-inserted under one
/// write lock, so no reader observes a half-updated tenant.
pub type SiteCacheUpdateFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<()>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Refresh one tenant's site cache records; a no-op when the site subsystem is
/// not wired in, so a feature crate can call it unconditionally.
///
/// A failure here leaves the previous records in place — stale, not empty — so
/// callers log it and carry on rather than failing the write that triggered it.
pub async fn update_site_cache(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
) -> cloudillo_types::error::ClResult<()> {
	match app.ext::<SiteCacheUpdateFn>() {
		Ok(f) => f(app, tn_id).await,
		Err(_) => Ok(()),
	}
}

/// Type-erased hook asking for one tenant's site cache entry to be **rebuilt**.
/// Delegates to `cloudillo_site::cache::refresh_tenant`.
///
/// Distinct from [`SiteCacheUpdateFn`] on purpose: that one patches the two columns a
/// profile write can change. A status or domain change moves the entry's *key* and its
/// very existence — a suspended tenant has no entry, a new app domain re-keys it onto
/// another host — and neither is something a column patch can express.
pub type SiteCacheReloadFn = Box<
	dyn for<'a> Fn(
			&'a app::App,
			cloudillo_types::types::TnId,
		) -> Pin<
			Box<dyn Future<Output = cloudillo_types::error::ClResult<()>> + Send + 'a>,
		> + Send
		+ Sync,
>;

/// Rebuild one tenant's site cache entry; a no-op when the site subsystem is not wired
/// in, so a feature crate can call it unconditionally.
///
/// Callers log a failure and carry on: a stale entry is bad, but failing an
/// already-committed status write because a cache would not rebuild is worse.
pub async fn reload_site_cache_for_tenant(
	app: &app::App,
	tn_id: cloudillo_types::types::TnId,
) -> cloudillo_types::error::ClResult<()> {
	match app.ext::<SiteCacheReloadFn>() {
		Ok(f) => f(app, tn_id).await,
		Err(_) => Ok(()),
	}
}

pub fn register_settings(
	registry: &mut settings::SettingsRegistry,
) -> cloudillo_types::error::ClResult<()> {
	core_settings::register_settings(registry)?;
	audit::register_settings(registry)?;
	backup::register_settings(registry)
}

// vim: ts=4
