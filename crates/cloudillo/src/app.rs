// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! App builder - constructs and runs the Cloudillo application

use std::{path::PathBuf, pin::Pin, sync::Arc};

use crate::auth_adapter::AuthAdapter;
use crate::blob_adapter::BlobAdapter;
use crate::crdt_adapter::CrdtAdapter;
use crate::identity_provider_adapter::IdentityProviderAdapter;
use crate::meta_adapter::MetaAdapter;
use crate::prelude::*;
use crate::rtdb_adapter::RtdbAdapter;
use crate::settings::SettingsRegistry;
use crate::settings::service::SettingsService;
use crate::{bootstrap, file, proxy, routes, webserver};
use cloudillo_action::KeyFetchCache;
use cloudillo_action::dsl::DslEngine;
use cloudillo_action::hooks::HookRegistry;
pub use cloudillo_core::app::{Adapters, App, AppBuilderOpts, AppState, ServerMode, VERSION};
/// For the server binary's offline `cloudillo restore`.
pub use cloudillo_core::backup::{Manifest, PARTS as BACKUP_PARTS, copy_verified, verify_snapshot};
use cloudillo_core::extensions::Extensions;
use cloudillo_core::{abac, rate_limit::RateLimitManager, request, scheduler};
pub use cloudillo_types::secret_box::SecretBox;
use cloudillo_types::types::SHARED_TN;
use cloudillo_types::worker;

/// Type alias for async initialization callbacks
type InitCallback =
	Box<dyn FnOnce(App) -> Pin<Box<dyn Future<Output = ClResult<()>> + Send>> + Send>;

pub struct AppBuilder {
	opts: AppBuilderOpts,
	worker: Option<Arc<worker::WorkerPool>>,
	adapters: Adapters,
	on_init: Vec<InitCallback>,
	backup_dir: PathBuf,
	secret_box: Arc<SecretBox>,
}

impl AppBuilder {
	pub fn new() -> Self {
		use tracing_subscriber::layer::SubscriberExt;
		use tracing_subscriber::util::SubscriberInitExt;

		let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
			// Defensive: `try_new` returns Err on syntactically invalid input,
			// but `EnvFilter::new("info")` is hard-coded valid so this fallback
			// is just a belt-and-braces guard for the lint suite that forbids
			// panics.
			tracing_subscriber::EnvFilter::try_new(
				"info,h2=warn,hyper=warn,tower=warn,axum=warn,reqwest=warn",
			)
			.unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
		});
		let fmt_layer = tracing_subscriber::fmt::layer()
			.event_format(cloudillo_core::log::CloudilloFormat::new());
		// `try_init`: a subscriber installed earlier (e.g. by a test) wins.
		let _ = tracing_subscriber::registry()
			.with(filter)
			.with(cloudillo_core::log::RequestSpanLayer)
			.with(fmt_layer)
			.try_init();
		AppBuilder {
			opts: AppBuilderOpts {
				mode: ServerMode::Standalone,
				proxy_protocol: Vec::new(),
				listen: "127.0.0.1:443".into(),
				listen_http: Some("127.0.0.1:80".into()),
				base_id_tag: None,
				base_app_domain: None,
				base_password: None,
				dist_dir: PathBuf::from("./dist").into(),
				shell_version: cloudillo_core::app::VERSION.into(),
				tmp_dir: PathBuf::from("./data/tmp").into(),
				acme_email: None,
				local_address: Box::new([]),
				disable_cache: false,
				enable_dnssec: false,
			},
			worker: None,
			adapters: Adapters {
				auth_adapter: None,
				meta_adapter: None,
				blob_adapter: None,
				crdt_adapter: None,
				rtdb_adapter: None,
				idp_adapter: None,
			},
			on_init: Vec::new(),
			backup_dir: PathBuf::from("./backup"),
			secret_box: Arc::new(SecretBox::disabled()),
		}
	}

	// Opts
	pub fn mode(&mut self, mode: ServerMode) -> &mut Self {
		self.opts.mode = mode;
		self
	}
	pub fn proxy_protocol(&mut self, proxy_protocol: Vec<ipnet::IpNet>) -> &mut Self {
		self.opts.proxy_protocol = proxy_protocol;
		self
	}
	pub fn listen(&mut self, listen: impl Into<Box<str>>) -> &mut Self {
		self.opts.listen = listen.into();
		self
	}
	pub fn listen_http(&mut self, listen_http: impl Into<Box<str>>) -> &mut Self {
		self.opts.listen_http = Some(listen_http.into());
		self
	}
	pub fn base_id_tag(&mut self, base_id_tag: impl Into<Box<str>>) -> &mut Self {
		self.opts.base_id_tag = Some(base_id_tag.into());
		self
	}
	pub fn base_app_domain(&mut self, base_app_domain: impl Into<Box<str>>) -> &mut Self {
		self.opts.base_app_domain = Some(base_app_domain.into());
		self
	}
	pub fn base_password(&mut self, base_password: impl Into<Box<str>>) -> &mut Self {
		self.opts.base_password = Some(base_password.into());
		self
	}
	pub fn dist_dir(&mut self, dist_dir: impl Into<Box<std::path::Path>>) -> &mut Self {
		self.opts.dist_dir = dist_dir.into();
		self
	}
	/// Override the version the site wrapper composes `/assets-<version>/…` from.
	/// Only needed when the served `dist/` is not this build's own shell.
	pub fn shell_version(&mut self, shell_version: impl Into<Box<str>>) -> &mut Self {
		self.opts.shell_version = shell_version.into();
		self
	}
	/// Must be a dedicated directory: the file GC removes every stale regular file in it.
	pub fn tmp_dir(&mut self, tmp_dir: impl Into<Box<std::path::Path>>) -> &mut Self {
		self.opts.tmp_dir = tmp_dir.into();
		self
	}
	/// Where online backups go; best on a separate volume.
	pub fn backup_dir(&mut self, backup_dir: impl Into<PathBuf>) -> &mut Self {
		self.backup_dir = backup_dir.into();
		self
	}
	pub fn acme_email(&mut self, acme_email: impl Into<Box<str>>) -> &mut Self {
		self.opts.acme_email = Some(acme_email.into());
		self
	}
	pub fn local_address(
		&mut self,
		local_address: impl IntoIterator<Item = impl Into<Box<str>>>,
	) -> &mut Self {
		self.opts.local_address = local_address.into_iter().map(Into::into).collect();
		self
	}
	pub fn disable_cache(&mut self, disable: bool) -> &mut Self {
		self.opts.disable_cache = disable;
		self
	}
	pub fn enable_dnssec(&mut self, enable: bool) -> &mut Self {
		self.opts.enable_dnssec = enable;
		self
	}
	pub fn worker(&mut self, worker: Arc<worker::WorkerPool>) -> &mut Self {
		self.worker = Some(worker);
		self
	}

	// Adapters
	pub fn auth_adapter(&mut self, auth_adapter: Arc<dyn AuthAdapter>) -> &mut Self {
		self.adapters.auth_adapter = Some(auth_adapter);
		self
	}
	pub fn meta_adapter(&mut self, meta_adapter: Arc<dyn MetaAdapter>) -> &mut Self {
		self.adapters.meta_adapter = Some(meta_adapter);
		self
	}
	pub fn blob_adapter(&mut self, blob_adapter: Arc<dyn BlobAdapter>) -> &mut Self {
		self.adapters.blob_adapter = Some(blob_adapter);
		self
	}
	pub fn crdt_adapter(&mut self, crdt_adapter: Arc<dyn CrdtAdapter>) -> &mut Self {
		self.adapters.crdt_adapter = Some(crdt_adapter);
		self
	}
	pub fn rtdb_adapter(&mut self, rtdb_adapter: Arc<dyn RtdbAdapter>) -> &mut Self {
		self.adapters.rtdb_adapter = Some(rtdb_adapter);
		self
	}
	pub fn idp_adapter(&mut self, idp_adapter: Arc<dyn IdentityProviderAdapter>) -> &mut Self {
		self.adapters.idp_adapter = Some(idp_adapter);
		self
	}
	/// Encryption at rest for secret settings (default: disabled, plaintext as before)
	pub fn secret_box(&mut self, secret_box: Arc<SecretBox>) -> &mut Self {
		self.secret_box = secret_box;
		self
	}

	/// Register an async initialization callback that runs after App is created
	/// but before the scheduler starts. Use this to register and schedule tasks.
	pub fn on_init<F, Fut>(&mut self, f: F) -> &mut Self
	where
		F: FnOnce(App) -> Fut + Send + 'static,
		Fut: Future<Output = ClResult<()>> + Send + 'static,
	{
		self.on_init.push(Box::new(move |app| Box::pin(f(app))));
		self
	}

	/// Construct and wire the app without starting the scheduler, listeners or bootstrap.
	///
	/// Returns `(app, api_router, app_router, http_router)` as `routes::init` builds them.
	pub async fn build(self) -> ClResult<(App, axum::Router, axum::Router, axum::Router)> {
		// The process start time, as the memory status reports it.
		std::sync::LazyLock::force(&crate::memory::STARTED_AT);

		// Validate that all local addresses are the same type
		if let Err(e) =
			cloudillo_types::address::validate_address_type_consistency(&self.opts.local_address)
		{
			error!("FATAL: Invalid local_address configuration: {}", e);
			return Err(e);
		}

		// Guarded: `build` may run more than once per process (tests).
		if rustls::crypto::CryptoProvider::get_default().is_none() {
			let _ = rustls::crypto::CryptoProvider::install_default(
				rustls::crypto::aws_lc_rs::default_provider(),
			);
		}
		let Some(auth_adapter) = self.adapters.auth_adapter else {
			error!("FATAL: No auth adapter configured");
			return Err(Error::Internal("No auth adapter configured".to_string()));
		};
		let Some(meta_adapter) = self.adapters.meta_adapter else {
			error!("FATAL: No meta adapter configured");
			return Err(Error::Internal("No meta adapter configured".to_string()));
		};
		let task_store: Arc<dyn scheduler::TaskStore<App>> =
			scheduler::MetaAdapterTaskStore::new(meta_adapter.clone());
		// Initialize settings registry and service
		let mut settings_registry = SettingsRegistry::new();

		// Register settings from all modules
		cloudillo_core::register_settings(&mut settings_registry)?;
		cloudillo_auth::register_settings(&mut settings_registry)?;
		cloudillo_action::register_settings(&mut settings_registry)?;
		cloudillo_file::register_settings(&mut settings_registry)?;
		cloudillo_email::register_settings(&mut settings_registry)?;
		cloudillo_idp::register_settings(&mut settings_registry)?;
		cloudillo_push::register_settings(&mut settings_registry)?;
		cloudillo_profile::register_settings(&mut settings_registry)?;
		cloudillo_search::register_settings(&mut settings_registry)?;

		info!("Registered {} settings", settings_registry.len());

		// Freeze the registry
		let frozen_registry = Arc::new(settings_registry.freeze());

		// Create settings service
		let settings_service = Arc::new(SettingsService::new(
			frozen_registry.clone(),
			meta_adapter.clone(),
			1000, // LRU cache size
			self.secret_box.clone(),
		));

		// Refuse a missing/wrong SECRET_KEY, then encrypt plaintext secret settings in place
		settings_service.init_secrets().await?;

		// Validate required settings are configured
		settings_service.validate_required_settings().await?;
		info!("Settings subsystem initialized and validated");

		// Initialize email module
		let email_module = Arc::new(crate::email::EmailModule::new(settings_service.clone())?);

		// Initialize DSL engine with built-in action type definitions
		info!("Initializing DSL engine with built-in action type definitions");
		let dsl_engine = {
			let mut engine = DslEngine::new();
			let definitions = cloudillo_action::dsl::definitions::get_definitions();
			for def in definitions {
				engine.load_definition(def);
			}
			let stats = engine.stats();
			info!(
				"DSL engine initialized: {} definitions, {} on_create, {} on_receive, {} on_accept, {} on_reject hooks",
				stats.total_definitions,
				stats.hook_counts.on_create,
				stats.hook_counts.on_receive,
				stats.hook_counts.on_accept,
				stats.hook_counts.on_reject,
			);
			Arc::new(engine)
		};

		// Initialize key fetch failure cache
		let key_cache_size: usize = settings_service
			.get_int(SHARED_TN, "federation.key_failure_cache_size")
			.await
			.unwrap_or(100)
			.try_into()
			.unwrap_or(100);
		let key_fetch_cache = Arc::new(KeyFetchCache::new(key_cache_size));
		info!("Key fetch failure cache initialized (capacity: {})", key_cache_size);

		let Some(worker) = self.worker else {
			error!("FATAL: No worker pool defined");
			return Err(Error::Internal("No worker pool defined".to_string()));
		};
		let Some(blob_adapter) = self.adapters.blob_adapter else {
			error!("FATAL: No blob adapter configured");
			return Err(Error::Internal("No blob adapter configured".to_string()));
		};
		let Some(crdt_adapter) = self.adapters.crdt_adapter else {
			error!("FATAL: No CRDT adapter configured");
			return Err(Error::Internal("No CRDT adapter configured".to_string()));
		};
		let Some(rtdb_adapter) = self.adapters.rtdb_adapter else {
			error!("FATAL: No RTDB adapter configured");
			return Err(Error::Internal("No RTDB adapter configured".to_string()));
		};

		// A `search` block reaches the index through `load_definition`, which does
		// not validate. Parsing every one here means a malformed manifest is a
		// startup failure with a name attached, rather than a per-action warning
		// that only shows up once someone searches and comes up empty.
		for (typ, def) in dsl_engine.definitions() {
			let Some(search) = &def.search else { continue };
			cloudillo_search::rules::ActionSearchRules::parse(search).map_err(|e| {
				error!("FATAL: invalid search manifest on action definition '{typ}': {e}");
				Error::Internal(format!("invalid search manifest on action type '{typ}'"))
			})?;
		}

		// The strict known-check refuses an unlisted subtype on arrival, so a subtype a
		// native hook handles must have its own definition or a base `subtypes` entry.
		for t in cloudillo_action::dsl::engine::HOOK_HANDLED_TYPES {
			if !dsl_engine.is_known(t) {
				error!("FATAL: hook-handled action type '{t}' is neither defined nor listed");
				return Err(Error::Internal(format!(
					"hook-handled action type '{t}' is not known"
				)));
			}
		}

		// Build extensions map for feature-specific state
		let mut extensions = Extensions::new();
		let dsl_for_search = dsl_engine.clone();
		extensions.insert(dsl_engine);
		extensions.insert::<Arc<tokio::sync::RwLock<HookRegistry>>>(Arc::new(
			tokio::sync::RwLock::new(HookRegistry::new()),
		));
		extensions.insert(key_fetch_cache);
		extensions.insert(email_module);
		extensions.insert(proxy::new_proxy_cache());
		extensions.insert(crate::auth::new_qr_login_store());
		extensions.insert(crate::auth::new_pair_store());
		extensions.insert(crate::auth::new_mfa_store());
		extensions.insert(crate::auth::new_login_fails());
		extensions.insert(cloudillo_file::new_container_cache());
		extensions.insert(cloudillo_core::dir_cache::new_dir_cache());
		extensions.insert(cloudillo_site::cache::new_site_cache());

		// Register action token verifier for use by auth module
		let action_verify_fn: cloudillo_core::ActionVerifyFn = Box::new(|app, tn_id, token, ip| {
			Box::pin(cloudillo_action::verify_action_token(app, tn_id, token, ip))
		});
		extensions.insert(action_verify_fn);

		// Register create_complete_tenant for profile crate
		let create_tenant_fn: cloudillo_core::CreateCompleteTenantFn =
			Box::new(|app, opts| Box::pin(crate::bootstrap::create_complete_tenant(app, opts)));
		extensions.insert(create_tenant_fn);

		// Register create_action for profile crate
		let create_action_fn: cloudillo_core::CreateActionFn =
			Box::new(|app, tn_id, id_tag, action| {
				Box::pin(cloudillo_action::task::create_action(app, tn_id, id_tag, action))
			});
		extensions.insert(create_action_fn);

		// Register ensure_profile for action hooks
		let ensure_profile_fn: cloudillo_core::EnsureProfileFn = Box::new(|app, tn_id, id_tag| {
			Box::pin(cloudillo_profile::sync::ensure_profile(app, tn_id, id_tag))
		});
		extensions.insert(ensure_profile_fn);

		// Register the on-contact profile refresh (inbound issuer, token exchange principal)
		let contact_profile_fn =
			cloudillo_core::ContactProfileFn(Box::new(|app, tn_id, id_tag| {
				Box::pin(cloudillo_profile::sync::refresh_on_contact(app, tn_id, id_tag))
			}));
		extensions.insert(contact_profile_fn);

		// Register badge resync scheduling for action hooks (joining/following a community)
		let badge_resync_fn: cloudillo_core::BadgeResyncFn = Box::new(|app, tn_id, community| {
			Box::pin(cloudillo_profile::sync::schedule_badge_resync(app, tn_id, community))
		});
		extensions.insert(badge_resync_fn);

		// So the profile crate can invalidate the cached owner name and picture without
		// depending on cloudillo-site. The narrow refresh: a profile write changes those
		// two columns and nothing a container contributes, so `refresh_tenant` would
		// re-open every mounted container inline on an avatar upload for no change.
		let site_cache_update_fn: cloudillo_core::SiteCacheUpdateFn = Box::new(|app, tn_id| {
			Box::pin(cloudillo_site::cache::refresh_tenant_profile(app, tn_id))
		});
		extensions.insert(site_cache_update_fn);

		// The wide counterpart, for writers that change a tenant's status or app domain:
		// both move the entry's key and whether it exists at all, so the entry has to be
		// rebuilt rather than patched.
		let site_cache_reload_fn: cloudillo_core::SiteCacheReloadFn =
			Box::new(|app, tn_id| Box::pin(cloudillo_site::cache::refresh_tenant(app, tn_id)));
		extensions.insert(site_cache_reload_fn);

		// Register the search reindex hook so cloudillo-rtdb can notify the
		// search subsystem after a commit without depending on it.
		let search_index_fn: cloudillo_core::SearchIndexFn = Box::new(|app, tn_id, file_id| {
			cloudillo_search::indexer::schedule(app, tn_id, file_id);
		});
		extensions.insert(search_index_fn);

		// Same, for whole objects: the feature crates ask for a file, profile or
		// action to be re-indexed after they write it.
		let search_object_fn: cloudillo_core::SearchObjectFn =
			Box::new(|app, tn_id, obj_tp, obj_id| {
				cloudillo_search::objects::schedule_object(app, tn_id, obj_tp, obj_id);
			});
		extensions.insert(search_object_fn);

		// Which actions are indexed, and what text comes out of them, is declared
		// per type in the DSL. This is how `cloudillo-search` reaches those
		// declarations without depending on `cloudillo-action`.
		let action_search_rules_fn: cloudillo_core::ActionSearchRulesFn =
			Box::new(move |typ, sub_typ| {
				let key = dsl_for_search.resolve_action_type(typ, sub_typ)?;
				let def = dsl_for_search.definition_for(&key, None)?;
				Some((key.into(), def.search.clone()))
			});
		extensions.insert(action_search_rules_fn);
		// Where those parsed manifests are memoised. Per-`App` rather than a
		// process static — see `ActionRulesCache`'s docs.
		extensions.insert(cloudillo_search::objects::new_action_rules_cache());
		// Same shape, for the `doc_formats` resolution — see `DocFormatCache`.
		extensions.insert(cloudillo_core::doc_format::new_doc_format_cache());
		extensions.insert(cloudillo_core::backup::BackupState::new(self.backup_dir.clone()));

		// Register schedule_email for core-side tasks (e.g. ACME renewal)
		let schedule_email_fn: cloudillo_core::ScheduleEmailFn = Box::new(|app, tn_id, params| {
			Box::pin(async move {
				cloudillo_email::EmailModule::schedule_email_task(
					&app.scheduler,
					&app.settings,
					tn_id,
					cloudillo_email::EmailTaskParams {
						to: params.to,
						subject: None,
						template_name: params.template_name,
						template_vars: params.template_vars,
						lang: params.lang,
						custom_key: params.custom_key,
						from_name_override: params.from_name_override,
						delay_seconds: None,
						notify_guard: None,
					},
				)
				.await
			})
		});
		extensions.insert(schedule_email_fn);

		// The notification service behind `cloudillo_core::notify::notify`
		extensions.insert::<Arc<dyn cloudillo_core::notify::Notifier>>(Arc::new(
			cloudillo_push::notify::PushNotifier,
		));

		// Register on_first_cert_issued so deferred welcome emails fire once ACME
		// produces the tenant's first certificate.
		let on_first_cert_issued_fn: cloudillo_core::OnFirstCertIssuedFn =
			Box::new(|app, tn_id, id_tag| {
				Box::pin(cloudillo_profile::welcome_hook::flush_deferred_welcome_email(
					app, tn_id, id_tag,
				))
			});
		extensions.insert(on_first_cert_issued_fn);

		let proxy_tokens = Arc::new(cloudillo_core::ProxyTokenCache::new());
		let profile_me = Arc::new(cloudillo_core::ProfileMeCache::new());

		// The doc formats this build ships, read out of the frontend bundle. Unlike
		// the action manifests above, a bad one here is not fatal: `dist_dir` is
		// externally supplied and often absent in dev, and a stale dist must not
		// brick the node. The validator is passed in because the rules DSL lives in
		// `cloudillo-search`, which depends on `cloudillo-core` — validating inside
		// the loader would be a dependency cycle.
		let bundled_apps = Arc::new(cloudillo_core::bundled_apps::BundledAppRegistry::load(
			&self.opts.dist_dir,
			|search| {
				cloudillo_search::rules::IndexRules::parse(search)
					.map(|_| ())
					.map_err(|e| e.to_string())
			},
		));

		let app: App = Arc::new(AppState {
			scheduler: scheduler::Scheduler::new(task_store.clone()),
			worker,
			request: request::Request::new(
				auth_adapter.clone(),
				proxy_tokens.clone(),
				settings_service.clone(),
				self.opts.enable_dnssec,
			)?,
			proxy_tokens,
			profile_me,
			acme_challenge_map: std::sync::RwLock::new(std::collections::HashMap::new()),
			certs: std::sync::RwLock::new(std::collections::HashMap::new()),
			opts: {
				let mut opts = self.opts;
				// Proxy mode: the reverse proxy owns certificates, so no ACME anywhere.
				// Every cert-issuing path and `acme::init` are keyed on `acme_email`.
				if matches!(opts.mode, ServerMode::Proxy) {
					opts.acme_email = None;
				}
				opts
			},
			broadcast: cloudillo_core::BroadcastManager::new(),
			permission_checker: Arc::new(tokio::sync::RwLock::new(abac::PermissionChecker::new())),
			bundled_apps,

			auth_adapter,
			meta_adapter,
			blob_adapter,
			crdt_adapter,
			rtdb_adapter,
			idp_adapter: self.adapters.idp_adapter.clone(),

			// Settings
			settings: settings_service,
			settings_registry: frozen_registry,

			// Rate limiter
			rate_limiter: Arc::new(RateLimitManager::default()),

			// Extensions
			extensions,
		});
		tokio::fs::create_dir_all(&app.opts.tmp_dir).await.map_err(|e| {
			error!("FATAL: Cannot create tmp dir: {}", e);
			Error::Internal(format!("Cannot create tmp dir: {}", e))
		})?;

		// Init modules
		cloudillo_core::cache_limits::apply(&app).await;
		cloudillo_action::init(&app)?;
		file::init(&app)?;
		cloudillo_profile::init(&app)?;
		crate::auth::init(&app)?;
		crate::email::init(&app)?;
		cloudillo_search::init(&app)?;
		cloudillo_core::maintenance::init(&app)?;
		cloudillo_calendar::task::init(&app)?;
		cloudillo_core::audit::init(&app)?;
		cloudillo_core::backup::init(&app)?;
		// Bans go to the audit trail. Weak ref: the limiter lives inside `app`.
		let weak_app = Arc::downgrade(&app);
		app.rate_limiter.set_ban_hook(Box::new(move |ip, reason| {
			let Some(app) = weak_app.upgrade() else { return };
			let mut ev = cloudillo_types::auth_adapter::AuditEvent::new(
				cloudillo_types::auth_adapter::AuditCategory::Auth,
				"security.ban",
				"success",
			);
			ev.ip = Some(ip.to_string().into());
			ev.details = Some(serde_json::json!({ "reason": reason }));
			tokio::spawn(async move { cloudillo_core::audit::record(&app, ev).await });
		}));
		cloudillo_core::acme::register_tasks(&app)?;
		let (api_router, app_router, http_router) = routes::init(app.clone());

		// Register native hooks for core action types
		cloudillo_action::native_hooks::register_native_hooks(&app).await?;

		// Run custom init callbacks
		for callback in self.on_init {
			callback(app.clone()).await?;
		}

		Ok((app, api_router, app_router, http_router))
	}

	pub async fn run(self) -> ClResult<()> {
		info!("     ______");
		info!("    /  __  \\ ___        ____ _                 _ _ _ _");
		info!("  _|  (  )  V _ \\__    / ___| | ___  _   _  __| (_) | | ___");
		info!(" / __  ‾‾___ (_) _ \\  | |   | |/ _ \\| | | |/ _` | | | |/ _ \\");
		info!("| (__)  /   \\   (_) | | |___| | (_) | |_| | (_| | | | | (_) |");
		info!(" \\------\\___/------/   \\____|_|\\___/ \\__,_|\\__,_|_|_|_|\\___/");
		info!("V{}", VERSION);
		info!("");

		let (app, api_router, app_router, http_router) = self.build().await?;

		// Schedule recurring file-subsystem jobs (blob GC). Needs scheduler
		// registration done above and settings service available.
		file::schedule_recurring(&app).await?;

		// Weekly search reindex, plus the startup pass that rebuilds any tenant
		// whose index predates this build's extraction rules.
		cloudillo_search::schedule_recurring(&app).await?;

		// Nightly FTS merge + WAL checkpoint + conditional VACUUM of meta.db.
		cloudillo_core::maintenance::schedule(&app).await?;
		cloudillo_calendar::task::schedule(&app).await?;

		// Nightly purge of audit events older than `audit.retention_days`.
		cloudillo_core::audit::schedule(&app).await?;

		// Daily online backup at `backup.time`, if set.
		cloudillo_core::backup::schedule(&app).await?;

		// Start scheduler
		app.scheduler.start(app.clone());

		// Start periodic scheduler health check (every 30 seconds)
		{
			let scheduler = app.scheduler.clone();
			tokio::spawn(async move {
				loop {
					tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
					match scheduler.health_check().await {
						Ok(health) => {
							debug!(
								"Scheduler health: waiting={}, scheduled={}, running={}, dependents={}",
								health.waiting, health.scheduled, health.running, health.dependents
							);
							if !health.stuck_tasks.is_empty() {
								error!(
									"SCHEDULER: {} stuck tasks detected: {:?}",
									health.stuck_tasks.len(),
									health.stuck_tasks
								);
							}
							if !health.tasks_with_missing_deps.is_empty() {
								error!(
									"SCHEDULER: {} tasks with missing dependencies: {:?}",
									health.tasks_with_missing_deps.len(),
									health.tasks_with_missing_deps
								);
							}
						}
						Err(e) => {
							warn!("Scheduler health check failed: {}", e);
						}
					}
				}
			});
		}

		// Pre-populate TLS cert cache to avoid blocking I/O during TLS handshakes
		match app.auth_adapter.list_all_certs().await {
			Ok(certs) => {
				let loaded = webserver::prepopulate_cert_cache(&app, &certs);
				info!("Pre-populated TLS cert cache with {} certificates", loaded);
			}
			Err(e) => {
				warn!("Failed to pre-populate TLS cert cache: {}", e);
			}
		}

		// Ahead of everything else, and ahead of the HTTPS listener in particular:
		// it answers nothing but `/.well-known/acme-challenge/{token}`, which is
		// the HTTP-01 responder `bootstrap` needs to be reachable while it asks
		// for a first certificate.
		// Not in proxy mode: the proxy terminates TLS and answers ACME itself.
		let http_server = if let Some(listen_http) = app
			.opts
			.listen_http
			.as_ref()
			.filter(|_| !matches!(app.opts.mode, ServerMode::Proxy))
		{
			let http_listener = tokio::net::TcpListener::bind(listen_http.as_ref()).await?;
			let http = tokio::spawn(async move { axum::serve(http_listener, http_router).await });
			info!("Listening on HTTP {}", listen_http);
			Some(http)
		} else {
			None
		};

		// Run bootstrapper synchronously - fail if bootstrap fails
		bootstrap::bootstrap(app.clone(), &app.opts).await.map_err(|e| {
			error!("FATAL: Bootstrap failed: {}", e);
			e
		})?;

		// Load proxy site cache from database
		match proxy::reload_proxy_cache(&app).await {
			Ok(()) => {}
			Err(e) => {
				warn!("Failed to load proxy site cache: {}", e);
			}
		}

		// Same for published sites: the cache is push-triggered, so this is the
		// only thing that populates it before the first publish of this run.
		match cloudillo_site::cache::reload_site_cache(&app).await {
			Ok(()) => {}
			Err(e) => {
				warn!("Failed to load site cache: {}", e);
			}
		}

		// Only now. Both caches above are read by the request path and neither is polled,
		// so a request arriving before they are populated is answered wrongly rather than
		// slowly: `GET /` on a published site would match the shell's SPA fallback and
		// return `200` with the placeholder home page — which a crawler in that window
		// indexes as the site's home. `bootstrap` stays ahead of both because it creates
		// the tenant rows they read.
		//
		// A cache load failure stays non-fatal: the node comes up with an empty site cache
		// and the next publish fills it.
		let https_server =
			webserver::create_server(app.clone(), &app.opts.listen, api_router, app_router).await?;

		if let Some(http_server) = http_server {
			let _ = tokio::try_join!(https_server, http_server)?;
		} else {
			let _ = https_server.await?;
		}

		Ok(())
	}
}

impl Default for AppBuilder {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(test)]
mod tests {
	/// `AppBuilder::run` parses every action definition's `search` block and
	/// refuses to boot on a bad one, so a mistyped key in a bundled definition is
	/// a startup failure. Checking the bundled set here makes that a test failure
	/// instead — and keeps it checked as the field-rule DSL grows.
	///
	/// It lives in this crate because `cloudillo-search` deliberately does not
	/// depend on `cloudillo-action`; this is the only place both are in scope.
	#[test]
	fn every_bundled_action_definition_parses_as_search_rules() {
		for def in cloudillo_action::dsl::definitions::get_definitions() {
			let Some(search) = &def.search else { continue };
			if let Err(e) = cloudillo_search::rules::ActionSearchRules::parse(search) {
				panic!("action definition '{}' has an invalid search manifest: {e}", def.r#type);
			}
		}
	}
}
// vim: ts=4
