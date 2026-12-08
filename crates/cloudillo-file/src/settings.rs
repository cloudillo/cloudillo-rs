// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! File storage settings registration

use crate::prelude::*;
use cloudillo_core::settings::types::{
	PermissionLevel, SettingDefinition, SettingScope, SettingValue, SettingsRegistry,
};

pub(crate) const VERSION_MAX_SIZE_MB: &str = "file.version_max_size_mb";
pub(crate) const VERSION_KEEP_COUNT: &str = "file.version_keep_count";
pub(crate) const VERSION_KEEP_DAYS: &str = "file.version_keep_days";

/// Register all file and storage settings
pub fn register_settings(registry: &mut SettingsRegistry) -> ClResult<()> {
	// Max file size
	registry.register(
		SettingDefinition::builder("file.max_file_size_mb")
			.description("Maximum file upload size in megabytes")
			.default(SettingValue::Int(100))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Max streaming (video/audio/raw) upload size
	registry.register(
		SettingDefinition::builder("file.max_streaming_file_size_mb")
			.description("Maximum streaming upload size in megabytes (video/audio/raw)")
			.default(SettingValue::Int(100))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Maximum size variant to generate
	registry.register(
		SettingDefinition::builder("file.max_generate_variant")
			.description(
				"Maximum size variant to generate: tn, sd (720), md (1280), hd (1920), or xd (3840)",
			)
			.default(SettingValue::String("hd".into()))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Maximum size variant to download for caching
	registry.register(
		SettingDefinition::builder("file.max_cache_variant")
			.description("Maximum size variant to download when caching attachments: tn, sd (720), md (1280), hd (1920), or xd (3840)")
			.default(SettingValue::String("md".into()))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?
	)?;

	// Per-class sync settings for action attachments
	registry.register(
		SettingDefinition::builder("file.sync_max_vis")
			.description("Maximum visual variant to sync: tn, sd, md, hd, xd")
			.default(SettingValue::String("md".into()))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.build()?,
	)?;

	registry.register(
		SettingDefinition::builder("file.sync_max_vid")
			.description("Maximum video variant to sync: tn, sd, md, hd, xd")
			.default(SettingValue::String("sd".into()))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.build()?,
	)?;

	registry.register(
		SettingDefinition::builder("file.sync_max_aud")
			.description("Maximum audio variant to sync: sd, md, hd")
			.default(SettingValue::String("md".into()))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.build()?,
	)?;

	registry.register(
		SettingDefinition::builder("file.sync_variant_timeout_secs")
			.description("Maximum seconds to spend streaming a single attachment variant before aborting (the task will retry)")
			.default(SettingValue::Int(300))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Tenant upload profiles: name -> { orig, vis, vid, aud, thumb, extractAudio }
	registry.register(
		SettingDefinition::builder("file.profiles")
			.description("Upload profile overrides and custom profiles (name -> per-class levels)")
			.default(SettingValue::Json(serde_json::json!({})))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.validator(|v| match v {
				SettingValue::Json(j) => crate::preset::validate_profiles(j),
				_ => Err(Error::ValidationError("file.profiles must be a JSON object".into())),
			})
			.build()?,
	)?;

	// Image format for thumbnails
	registry.register(
		SettingDefinition::builder("file.thumbnail_format")
			.description("Image format for thumbnails: avif, webp, jpeg, or png")
			.default(SettingValue::String("webp".into()))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Image format for larger variants
	registry.register(
		SettingDefinition::builder("file.image_format")
			.description(
				"Image format for larger variants (sd, md, hd, xd): avif, webp, jpeg, or png",
			)
			.default(SettingValue::String("webp".into()))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// Shared blob store master switch
	registry.register(
		SettingDefinition::builder("file.shared_blob_store_enabled")
			.description("Use the shared TnId(0) blob store for Public/Verified federated attachments (deduplicates across tenants)")
			.default(SettingValue::Bool(true))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;

	// File + blob GC (single task; per-tenant: tmp cleanup → managed-file sweep → blob sweep)
	registry.register(
		SettingDefinition::builder("file.gc_cron")
			.description(
				"Cron expression for the GC schedule (5-field: 'minute hour day month weekday')",
			)
			.default(SettingValue::String("0 4 * * *".into()))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.validator(cloudillo_core::core_settings::cron_validator)
			.build()?,
	)?;
	registry.register(
		SettingDefinition::builder("file.gc_safety_window_secs")
			.description("Minimum age (seconds) before an unreferenced managed file row or orphan blob becomes eligible for GC — protects against sync-in-progress and wiring-up races")
			.default(SettingValue::Int(3600))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.build()?,
	)?;
	registry.register(
		SettingDefinition::builder("file.gc_scratch_window_secs")
			.description("Minimum age (seconds) before a scratch file under the temp directory is removed by GC — must outlast the deepest queue of transcode/variant tasks that still need their input")
			.default(SettingValue::Int(crate::gc::DEFAULT_SCRATCH_WINDOW_SECS))
			.scope(SettingScope::Global)
			.permission(PermissionLevel::Admin)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= crate::gc::MIN_SCRATCH_WINDOW_SECS => Ok(()),
				_ => Err(Error::ValidationError(format!(
					"Scratch GC window must be at least {} seconds",
					crate::gc::MIN_SCRATCH_WINDOW_SECS
				))),
			})
			.build()?,
	)?;

	// Storage quota
	registry.register(
		SettingDefinition::builder("limits.max_storage_gb")
			.description("Maximum storage quota in gigabytes")
			.default(SettingValue::Int(100))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::Admin)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= 0 => Ok(()),
				_ => Err(Error::ValidationError("Storage quota must be >= 0 GB".into())),
			})
			.build()?,
	)?;

	// Trash retention (purged daily by `trash_purge::TrashPurgeTask`)
	registry.register(
		SettingDefinition::builder("file.trash_retention_days")
			.description("Days before trashed files are permanently deleted (0 = never)")
			.default(SettingValue::Int(30))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::Admin)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= 0 => Ok(()),
				_ => Err(Error::ValidationError("Trash retention must be >= 0 days".into())),
			})
			.build()?,
	)?;

	// Version history of replaced file content (pruned by the file GC, `gc.rs`)
	registry.register(
		SettingDefinition::builder(VERSION_MAX_SIZE_MB)
			.description(
				"Largest file (MiB) whose previous content is kept as a version on replace",
			)
			.default(SettingValue::Int(20))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= 0 => Ok(()),
				_ => Err(Error::ValidationError("Version max size must be >= 0 MiB".into())),
			})
			.build()?,
	)?;

	registry.register(
		SettingDefinition::builder(VERSION_KEEP_COUNT)
			.description("Versions kept per file (newest first; 0 = keep none)")
			.default(SettingValue::Int(10))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= 0 => Ok(()),
				_ => Err(Error::ValidationError("Version keep count must be >= 0".into())),
			})
			.build()?,
	)?;

	registry.register(
		SettingDefinition::builder(VERSION_KEEP_DAYS)
			.description("Days a version is kept (0 = no age limit)")
			.default(SettingValue::Int(30))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.validator(|v| match v {
				SettingValue::Int(i) if *i >= 0 => Ok(()),
				_ => Err(Error::ValidationError("Version keep days must be >= 0".into())),
			})
			.build()?,
	)?;

	// Auto-accept of incoming file shares (FSHR `on_receive`): connections | manual | all
	registry.register(
		SettingDefinition::builder("file.share_accept")
			.description(
				"Auto-accept incoming file shares: connections, manual or all. \
				 'connections' accepts shares from active connections; on a community only \
				 from connected members holding moderator or higher",
			)
			.default(SettingValue::String("manual".into()))
			.scope(SettingScope::Tenant)
			.permission(PermissionLevel::User)
			.validator(|v| match v {
				SettingValue::String(s)
					if matches!(s.as_str(), "connections" | "manual" | "all") =>
				{
					Ok(())
				}
				_ => Err(Error::ValidationError(
					"file.share_accept must be one of: connections, manual, all".into(),
				)),
			})
			.build()?,
	)?;

	Ok(())
}

// vim: ts=4
