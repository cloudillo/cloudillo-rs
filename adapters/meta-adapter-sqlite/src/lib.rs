// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

use std::{path::Path, sync::Arc};

/// SQL subquery yielding the canonical `f_id` for the `@<f_id>` bound at its `?`: a pending
/// upload deduped by `file::finalize_file` redirects through `files.merged_into`. `$tn` names
/// the outer tenant column.
macro_rules! canon_f_id {
	($tn:literal) => {
		concat!("(SELECT COALESCE(merged_into, f_id) FROM files WHERE tn_id=", $tn, " AND f_id=?)")
	};
}

mod action;
mod action_user_data;
mod calendar;
mod channel;
mod contact;
mod doc_format;
mod file;
mod file_user_data;
mod installed_app;
mod maintenance;
mod notification;
mod partner;
mod profile;
mod push;
mod reader_state;
mod reference;
mod schema;
mod search;
mod setting;
mod share;
mod site;
mod tag;
mod task;
mod tenant;
mod utils;
use async_trait::async_trait;
use sqlx::{
	Row,
	sqlite::{self, SqlitePool},
};
use tokio::fs;

use cloudillo_types::{
	meta_adapter::{
		Action, ActionData, ActionId, ActionUserData, ActionView, AddressBook, AppTrust, Calendar,
		CalendarObject, CalendarObjectExtracted, CalendarObjectSyncEntry, CalendarObjectView,
		CalendarObjectWrite, Channel, Contact, ContactExtracted, ContactSyncEntry, ContactView,
		ContentInfo, CreateCalendarData, CreateFile, CreateRefOptions, CreateShareEntry,
		CreatedFile, DeleteFileResult, DocFormat, EntryVersion, FileId, FileResolution,
		FileUserData, FileVariant, FileView, FinalizeActionOptions, InstallApp, InstalledApp,
		ListActionOptions, ListCalendarObjectOptions, ListContactOptions, ListFileOptions,
		ListNotificationOptions, ListProfileOptions, ListReaderStateOptions, ListRefsOptions,
		ListTaskOptions, ListTenantsMetaOptions, MetaAdapter, NewNotification, Notification,
		NotificationCounts, PartnerEdge, PatchReaderState, Profile, ProfileBadgeRow, ProfileData,
		ProfileRelation, PublicProfileRow, PublishSiteDoc, PushSubscription, PushSubscriptionData,
		ReaderState, ReapedFile, RefData, SearchObject, SearchOptions, SearchPart, SearchRow,
		ShareEntry, Site, SiteDoc, SpaceReport, Task, TaskPatch, Tenant, TenantListMeta,
		UpdateActionDataOptions, UpdateAddressBookData, UpdateCalendarData, UpdateChannelData,
		UpdateFileOptions, UpdateRefOptions, UpdateShareEntryOptions, UpdateTenantData,
		UpsertDocFormat, UpsertProfileFields, UpsertResult, UpsertSite,
	},
	prelude::*,
	secret_box::SecretBox,
	snapshot::SnapshotPart,
	types::SQLITE_PAGE_CACHE_BYTES,
	worker::WorkerPool,
};

use crate::utils::Db;

#[derive(Debug)]
pub struct MetaAdapterSqlite {
	db: SqlitePool,
	dbr: SqlitePool,
	#[allow(dead_code)]
	worker: Arc<WorkerPool>,
	/// Seals `refs.sealed_code` (disabled box: plaintext, `ALLOW_PLAINTEXT_SECRETS=1` only)
	secret_box: Arc<SecretBox>,
}

impl MetaAdapterSqlite {
	pub async fn new(
		worker: Arc<WorkerPool>,
		path: impl AsRef<Path>,
		secret_box: Arc<SecretBox>,
	) -> ClResult<Self> {
		let db_path = path.as_ref().join("meta.db");
		fs::create_dir_all(&path)
			.await
			.map_err(|_| Error::Internal("Cannot create meta-adapter dir".into()))?;
		let opts = sqlite::SqliteConnectOptions::new()
			.filename(&db_path)
			.create_if_missing(true)
			.journal_mode(sqlite::SqliteJournalMode::Wal)
			.busy_timeout(std::time::Duration::from_secs(30))
			.pragma("temp_store", "MEMORY");

		let db = sqlite::SqlitePoolOptions::new()
			.max_connections(1)
			.connect_with(opts.clone())
			.await
			.inspect_err(|err| println!("DbError: {:#?}", err))
			.or(Err(Error::DbError))?;
		let dbr = sqlite::SqlitePoolOptions::new()
			.max_connections(5)
			.connect_with(opts.read_only(true))
			.await
			.inspect_err(|err| println!("DbError: {:#?}", err))
			.or(Err(Error::DbError))?;

		schema::init_db(&db)
			.await
			.inspect_err(|err| println!("DbError: {:#?}", err))
			.or(Err(Error::DbError))?;
		// Before any read: an enabled box refuses to decrypt a still-plaintext code
		reference::seal_codes(&db, &secret_box).await?;

		// Debug PRAGMA compiler_options
		let res = sqlx::query("PRAGMA compile_options")
			.fetch_all(&db)
			.await
			.inspect_err(|err| println!("DbError: {:#?}", err))
			.or(Err(Error::DbError))?;
		//let max_attached = res.iter().map(|row| row.get::<&str, _>(0)).filter(|s| s.starts_with("MAX_ATTACHED=")).collect::<Vec<_>>().iter().split("=").last()?;
		let max_attached = res
			.iter()
			.map(|row| row.get::<&str, _>(0))
			.rfind(|s| s.starts_with("MAX_ATTACHED="))
			.unwrap_or("")
			.split('=')
			.next_back();
		println!("MAX_ATTACHED: {:?}", max_attached);
		//println!("PRAGMA compile_options: {:#?}", res.iter().map(|row| row.get::<&str, _>(0)).filter(|s| s.starts_with("MAX_ATTACHED=")).collect::<Vec<_>>());

		Ok(Self { db, dbr, worker, secret_box })
	}
}

#[async_trait]
impl MetaAdapter for MetaAdapterSqlite {
	// Tenant management
	//*******************
	async fn read_tenant(&self, tn_id: TnId) -> ClResult<Tenant<Box<str>>> {
		tenant::read(&self.dbr, tn_id).await
	}

	async fn create_tenant(&self, tn_id: TnId, id_tag: &str) -> ClResult<TnId> {
		tenant::create(&self.db, tn_id, id_tag).await
	}

	async fn update_tenant(&self, tn_id: TnId, tenant: &UpdateTenantData) -> ClResult<()> {
		tenant::update(&self.db, tn_id, tenant).await
	}
	async fn delete_tenant(&self, tn_id: TnId) -> ClResult<()> {
		tenant::delete(&self.db, tn_id).await
	}

	async fn list_tenants(&self, opts: &ListTenantsMetaOptions) -> ClResult<Vec<TenantListMeta>> {
		tenant::list(&self.dbr, opts).await
	}

	async fn list_profiles(
		&self,
		tn_id: TnId,
		opts: &ListProfileOptions,
	) -> ClResult<Vec<Profile<Box<str>>>> {
		profile::list(&self.dbr, tn_id, opts).await
	}

	async fn count_profiles(&self, tn_id: TnId, opts: &ListProfileOptions) -> ClResult<i64> {
		profile::count(&self.dbr, tn_id, opts).await
	}

	async fn list_follower_tags(&self, tn_id: TnId) -> ClResult<Vec<Box<str>>> {
		profile::list_follower_tags(&self.dbr, tn_id).await
	}

	async fn list_follower_roles(&self, tn_id: TnId) -> ClResult<Vec<(Box<str>, Box<[Box<str>]>)>> {
		profile::list_follower_roles(&self.dbr, tn_id).await
	}

	async fn get_relationships(
		&self,
		tn_id: TnId,
		target_id_tags: &[&str],
	) -> ClResult<std::collections::HashMap<String, ProfileRelation>> {
		profile::get_relationships(&self.dbr, tn_id, target_id_tags).await
	}

	async fn read_profile(
		&self,
		tn_id: TnId,
		id_tag: &str,
	) -> ClResult<(Box<str>, Profile<Box<str>>)> {
		profile::read(&self.dbr, tn_id, id_tag).await
	}

	async fn read_profiles(
		&self,
		tn_id: TnId,
		id_tags: &[&str],
	) -> ClResult<Vec<PublicProfileRow>> {
		profile::read_many(&self.dbr, tn_id, id_tags).await
	}

	async fn read_profile_roles(
		&self,
		tn_id: TnId,
		id_tag: &str,
	) -> ClResult<Option<Box<[Box<str>]>>> {
		profile::read_roles(&self.dbr, tn_id, id_tag).await
	}

	async fn upsert_profile(
		&self,
		tn_id: TnId,
		id_tag: &str,
		fields: &UpsertProfileFields,
	) -> ClResult<UpsertResult> {
		profile::upsert(&self.db, tn_id, id_tag, fields).await
	}

	async fn read_profile_public_key(
		&self,
		id_tag: &str,
		key_id: &str,
	) -> ClResult<(Box<str>, Timestamp)> {
		profile::read_public_key(&self.dbr, id_tag, key_id).await
	}

	async fn add_profile_public_key(
		&self,
		id_tag: &str,
		key_id: &str,
		public_key: &str,
		expires_at: Option<Timestamp>,
	) -> ClResult<()> {
		profile::add_public_key(&self.db, id_tag, key_id, public_key, expires_at).await
	}

	async fn delete_profile_public_key(&self, id_tag: &str, key_id: &str) -> ClResult<()> {
		profile::delete_public_key(&self.db, id_tag, key_id).await
	}

	async fn list_stale_profiles(
		&self,
		max_age_secs: i64,
		disable_after_secs: i64,
		limit: u32,
	) -> ClResult<Vec<(TnId, Box<str>, Option<Box<str>>)>> {
		profile::list_stale_profiles(&self.dbr, max_age_secs, disable_after_secs, limit).await
	}

	async fn list_related_profile_tags(&self, tn_id: TnId, limit: u32) -> ClResult<Vec<Box<str>>> {
		profile::list_related_profile_tags(&self.dbr, tn_id, limit).await
	}

	async fn delete_expired_unknown_profiles(
		&self,
		tn_id: TnId,
		idle_secs: i64,
		limit: u32,
	) -> ClResult<u64> {
		profile::delete_expired_unknown_profiles(&self.db, tn_id, idle_secs, limit).await
	}

	// Action management
	//*******************
	async fn list_actions(
		&self,
		tn_id: TnId,
		opts: &ListActionOptions,
	) -> ClResult<Vec<ActionView>> {
		action::list(&self.dbr, tn_id, opts).await
	}

	async fn count_actions_grouped(
		&self,
		tn_id: TnId,
		opts: &ListActionOptions,
		group_by: cloudillo_types::meta_adapter::ActionCountGroupBy,
	) -> ClResult<Vec<(Option<String>, i64)>> {
		action::count_grouped(&self.dbr, tn_id, opts, group_by).await
	}

	async fn count_actions(&self, tn_id: TnId, opts: &ListActionOptions) -> ClResult<i64> {
		action::count(&self.dbr, tn_id, opts).await
	}

	async fn get_reader_state(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
	) -> ClResult<Option<ReaderState>> {
		reader_state::get(&self.dbr, tn_id, kind, ref_).await
	}

	async fn list_reader_state(
		&self,
		tn_id: TnId,
		opts: &ListReaderStateOptions,
	) -> ClResult<Vec<ReaderState>> {
		reader_state::list(&self.dbr, tn_id, opts).await
	}

	async fn patch_reader_state(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		patch: &PatchReaderState,
		insert: bool,
	) -> ClResult<Option<Timestamp>> {
		reader_state::patch(&self.db, tn_id, kind, ref_, patch, insert).await
	}

	async fn stamp_reader_activity(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		last_id: &str,
		last_at: Timestamp,
		insert: bool,
	) -> ClResult<()> {
		reader_state::stamp_activity(&self.db, tn_id, kind, ref_, last_id, last_at, insert).await
	}

	async fn recompute_reader_unread(&self, tn_id: TnId, kind: &str, ref_: &str) -> ClResult<()> {
		reader_state::recompute_unread(&self.db, tn_id, kind, ref_).await
	}

	async fn stamp_reader_mention(
		&self,
		tn_id: TnId,
		kind: &str,
		ref_: &str,
		at: Timestamp,
	) -> ClResult<()> {
		reader_state::stamp_mention(&self.db, tn_id, kind, ref_, at).await
	}

	async fn delete_reader_state(&self, tn_id: TnId, kind: &str, ref_: &str) -> ClResult<()> {
		reader_state::delete(&self.db, tn_id, kind, ref_).await
	}

	async fn action_reader_kind(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<String>> {
		reader_state::action_kind(&self.dbr, tn_id, action_id).await
	}

	async fn auto_track_action(&self, tn_id: TnId, action_id: &str) -> ClResult<()> {
		reader_state::auto_track(&self.db, tn_id, action_id).await
	}

	async fn get_action_id(&self, tn_id: TnId, a_id: u64) -> ClResult<Box<str>> {
		action::get_id(&self.dbr, tn_id, a_id).await
	}

	async fn create_action(
		&self,
		tn_id: TnId,
		action: &Action<&str>,
		key: Option<&str>,
	) -> ClResult<ActionId<Box<str>>> {
		action::create(&self.db, tn_id, action, key).await
	}

	async fn finalize_action(
		&self,
		tn_id: TnId,
		a_id: u64,
		action_id: &str,
		options: FinalizeActionOptions<'_>,
	) -> ClResult<()> {
		action::finalize(&self.db, tn_id, a_id, action_id, options).await
	}

	async fn create_inbound_action(
		&self,
		tn_id: TnId,
		action_id: &str,
		token: &str,
		ack_token: Option<&str>,
	) -> ClResult<()> {
		action::create_inbound(&self.db, tn_id, action_id, token, ack_token).await
	}

	async fn get_action_data(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<ActionData>> {
		action::get_data(&self.dbr, tn_id, action_id).await
	}

	async fn get_action_by_key(
		&self,
		tn_id: TnId,
		action_key: &str,
	) -> ClResult<Option<Action<Box<str>>>> {
		action::get_by_key(&self.dbr, tn_id, action_key).await
	}

	async fn store_action_token(&self, tn_id: TnId, action_id: &str, token: &str) -> ClResult<()> {
		action::store_token(&self.db, tn_id, action_id, token).await
	}

	async fn delete_action_token(&self, tn_id: TnId, action_id: &str) -> ClResult<()> {
		action::delete_token(&self.db, tn_id, action_id).await
	}

	async fn set_action_delivery_error(
		&self,
		tn_id: TnId,
		action_id: &str,
		error: &str,
	) -> ClResult<()> {
		action::set_delivery_error(&self.db, tn_id, action_id, error).await
	}

	async fn get_action_token(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<Box<str>>> {
		action::get_token(&self.dbr, tn_id, action_id).await
	}

	async fn update_action_data(
		&self,
		tn_id: TnId,
		action_id: &str,
		opts: &UpdateActionDataOptions,
	) -> ClResult<()> {
		action::update_data(&self.db, tn_id, action_id, opts).await
	}

	async fn get_related_action_tokens(
		&self,
		tn_id: TnId,
		aprv_action_id: &str,
	) -> ClResult<Vec<(Box<str>, Box<str>)>> {
		action::get_related_tokens(&self.dbr, tn_id, aprv_action_id).await
	}

	async fn cleanup_orphaned_action_tokens(&self, before: Timestamp) -> ClResult<u64> {
		action::cleanup_orphaned_tokens(&self.db, before).await
	}

	// File management
	//*****************
	async fn get_file_id(&self, tn_id: TnId, f_id: u64) -> ClResult<Box<str>> {
		file::get_id(&self.dbr, tn_id, f_id).await
	}

	async fn list_files(&self, tn_id: TnId, opts: &ListFileOptions) -> ClResult<Vec<FileView>> {
		file::list(&self.dbr, tn_id, opts).await
	}

	async fn list_file_variants(
		&self,
		tn_id: TnId,
		file_id: FileId<&str>,
	) -> ClResult<Vec<FileVariant<Box<str>>>> {
		file::list_variants(&self.dbr, tn_id, file_id).await
	}

	async fn list_available_variants(&self, tn_id: TnId, file_id: &str) -> ClResult<Vec<Box<str>>> {
		file::list_available_variants(&self.dbr, tn_id, file_id).await
	}

	async fn list_referenced_variant_ids(&self, tn_id: TnId) -> ClResult<Vec<Box<str>>> {
		file::list_referenced_variant_ids(&self.dbr, tn_id).await
	}

	async fn is_variant_referenced(&self, tn_id: TnId, variant_id: &str) -> ClResult<bool> {
		file::is_variant_referenced(&self.dbr, tn_id, variant_id).await
	}

	async fn get_storage_usage(&self, tn_id: TnId) -> ClResult<u64> {
		file::get_storage_usage(&self.dbr, tn_id).await
	}

	async fn list_trashed_entries(
		&self,
		tn_id: TnId,
		before: Timestamp,
	) -> ClResult<Vec<Box<str>>> {
		file::list_trashed_entries(&self.dbr, tn_id, before).await
	}

	async fn read_file_variant(
		&self,
		tn_id: TnId,
		variant_id: &str,
	) -> ClResult<FileVariant<Box<str>>> {
		file::read_variant(&self.dbr, tn_id, variant_id).await
	}

	async fn read_file_id_by_variant(&self, tn_id: TnId, variant_id: &str) -> ClResult<Box<str>> {
		file::read_file_id_by_variant(&self.dbr, tn_id, variant_id).await
	}

	async fn find_files_by_orig_blob(
		&self,
		tn_id: TnId,
		parent_id: &str,
		blob_ids: &[&str],
		enterable_channels: Option<&[Box<str>]>,
	) -> ClResult<Vec<(Box<str>, Box<str>)>> {
		file::find_files_by_orig_blob(&self.dbr, tn_id, parent_id, blob_ids, enterable_channels)
			.await
	}

	async fn read_content(&self, tn_id: TnId, file_id: &str) -> ClResult<ContentInfo> {
		file::read_content(&self.dbr, tn_id, file_id).await
	}

	async fn create_sync_content(
		&self,
		tn_id: TnId,
		file_id: &str,
		root_id: Option<&str>,
		content_type: &str,
		x: Option<serde_json::Value>,
	) -> ClResult<u64> {
		file::create_sync_content(&self.db, tn_id, file_id, root_id, content_type, x).await
	}

	async fn create_file(&self, tn_id: TnId, opts: CreateFile) -> ClResult<CreatedFile> {
		file::create(&self.db, tn_id, opts).await
	}

	async fn create_file_variant<'a>(
		&'a self,
		tn_id: TnId,
		f_id: u64,
		opts: FileVariant<&'a str>,
	) -> ClResult<&'a str> {
		file::create_variant(&self.db, tn_id, f_id, opts).await
	}

	async fn finalize_file(&self, tn_id: TnId, f_id: u64, file_id: &str) -> ClResult<()> {
		file::finalize_file(&self.db, tn_id, f_id, file_id).await
	}

	async fn list_files_by_parent(
		&self,
		tn_id: TnId,
		parent_id: &str,
		before: Timestamp,
	) -> ClResult<Vec<(u64, Option<u64>)>> {
		file::list_files_by_parent(&self.dbr, tn_id, parent_id, before).await
	}

	async fn list_referenced_managed_fids(
		&self,
		tn_id: TnId,
	) -> ClResult<std::collections::HashSet<u64>> {
		file::list_referenced_managed_fids(&self.dbr, tn_id).await
	}

	async fn hard_delete_file(&self, tn_id: TnId, e_id: u64) -> ClResult<Option<Box<str>>> {
		file::hard_delete_file(&self.db, tn_id, e_id).await
	}

	async fn reap_orphan_files(&self, tn_id: TnId, before: Timestamp) -> ClResult<Vec<ReapedFile>> {
		file::reap_orphan_files(&self.db, tn_id, before).await
	}

	async fn purge_tombstones(&self, tn_id: TnId) -> ClResult<u64> {
		file::purge_tombstones(&self.db, tn_id).await
	}

	async fn list_entry_changes(
		&self,
		tn_id: TnId,
		since: Timestamp,
		after: Option<&str>,
		limit: u32,
	) -> ClResult<cloudillo_types::meta_adapter::EntryChanges> {
		file::list_entry_changes(&self.dbr, tn_id, since, after, limit).await
	}

	async fn create_pending_replace(
		&self,
		tn_id: TnId,
		entry_id: &str,
		expected_file_id: &str,
		content: CreateFile,
		replaced_by: Option<&str>,
		max_history_size: u64,
	) -> ClResult<u64> {
		file::create_pending_replace(
			&self.db,
			tn_id,
			entry_id,
			expected_file_id,
			content,
			replaced_by,
			max_history_size,
		)
		.await
	}

	async fn read_pending_replace(
		&self,
		tn_id: TnId,
		f_id: u64,
	) -> ClResult<Option<(Option<Box<str>>, Option<Box<str>>)>> {
		file::read_pending_replace(&self.dbr, tn_id, f_id).await
	}

	async fn list_entry_versions(
		&self,
		tn_id: TnId,
		entry_id: &str,
		include_current: bool,
	) -> ClResult<Vec<EntryVersion>> {
		file::list_entry_versions(&self.dbr, tn_id, entry_id, include_current).await
	}

	async fn has_entry_version(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
	) -> ClResult<bool> {
		file::has_entry_version(&self.dbr, tn_id, entry_id, file_id).await
	}

	async fn set_entry_version_name(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
		name: Option<&str>,
		named_by: Option<&str>,
	) -> ClResult<()> {
		file::set_entry_version_name(&self.db, tn_id, entry_id, file_id, name, named_by).await
	}

	async fn delete_entry_version(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
	) -> ClResult<()> {
		file::delete_entry_version(&self.db, tn_id, entry_id, file_id).await
	}

	async fn restore_entry_version(
		&self,
		tn_id: TnId,
		entry_id: &str,
		file_id: &str,
		expected_file_id: Option<&str>,
		replaced_by: Option<&str>,
	) -> ClResult<()> {
		file::restore_entry_version(
			&self.db,
			tn_id,
			entry_id,
			file_id,
			expected_file_id,
			replaced_by,
		)
		.await
	}

	async fn prune_entry_versions(
		&self,
		tn_id: TnId,
		keep_count: u32,
		older_than: Timestamp,
	) -> ClResult<u64> {
		file::prune_entry_versions(&self.db, tn_id, keep_count, older_than).await
	}

	async fn purge_stale_pending_replaces(&self, tn_id: TnId, before: Timestamp) -> ClResult<u64> {
		file::purge_stale_pending_replaces(&self.db, tn_id, before).await
	}

	async fn create_entry_for_content(
		&self,
		tn_id: TnId,
		file_id: &str,
		opts: CreateFile,
	) -> ClResult<Box<str>> {
		file::create_entry_for_content(&self.db, tn_id, file_id, opts).await
	}

	async fn create_managed_entry(
		&self,
		tn_id: TnId,
		file_id: &str,
		file_name: &str,
		action_id: Option<&str>,
		visibility: Option<char>,
		channel: Option<&str>,
	) -> ClResult<Box<str>> {
		file::create_managed_entry(
			&self.db, tn_id, file_id, file_name, action_id, visibility, channel,
		)
		.await
	}

	async fn delete_managed_entries(&self, tn_id: TnId, action_id: &str) -> ClResult<()> {
		file::delete_managed_entries(&self.db, tn_id, action_id).await
	}

	async fn set_managed_entries_visibility(
		&self,
		tn_id: TnId,
		action_id: &str,
		visibility: Option<char>,
	) -> ClResult<()> {
		file::set_managed_entries_visibility(&self.db, tn_id, action_id, visibility).await
	}

	// Task scheduler
	//****************
	async fn list_tasks(&self, opts: ListTaskOptions) -> ClResult<Vec<Task>> {
		task::list(&self.dbr, &opts).await
	}

	async fn list_task_ids(&self, kind: &str, keys: &[Box<str>]) -> ClResult<Vec<u64>> {
		task::list_ids(&self.dbr, kind, keys).await
	}

	async fn create_task(
		&self,
		kind: &'static str,
		key: Option<&str>,
		input: &str,
		deps: &[u64],
	) -> ClResult<u64> {
		task::create(&self.db, kind, key, input, deps).await
	}

	async fn update_task_finished(&self, task_id: u64, output: &str) -> ClResult<()> {
		task::mark_finished(&self.db, task_id, output).await
	}

	async fn update_task_error(
		&self,
		task_id: u64,
		output: &str,
		next_at: Option<Timestamp>,
	) -> ClResult<()> {
		task::mark_error(&self.db, task_id, output, next_at).await
	}

	async fn find_task_by_key(&self, key: &str) -> ClResult<Option<Task>> {
		task::find_by_key(&self.dbr, key).await
	}

	async fn update_task(&self, task_id: u64, patch: &TaskPatch) -> ClResult<()> {
		task::update(&self.db, task_id, patch).await
	}

	async fn find_completed_deps(&self, deps: &[u64]) -> ClResult<Vec<u64>> {
		task::find_completed(&self.dbr, deps).await
	}

	// Phase 1: Profile Management
	async fn get_profile_info(&self, tn_id: TnId, id_tag: &str) -> ClResult<ProfileData> {
		profile::get_info(&self.dbr, tn_id, id_tag).await
	}

	// Phase 2: Action Management
	//***************************

	async fn get_action_for_viewer(
		&self,
		tn_id: TnId,
		action_id: &str,
		viewer_id_tag: Option<&str>,
	) -> ClResult<Option<ActionView>> {
		action::get(&self.dbr, tn_id, action_id, viewer_id_tag, true).await
	}

	async fn get_action_type(&self, tn_id: TnId, action_id: &str) -> ClResult<Option<Box<str>>> {
		action::get_type(&self.dbr, tn_id, action_id).await
	}

	async fn delete_action(&self, tn_id: TnId, action_id: &str) -> ClResult<()> {
		// Resolve the `A:<type>` reader-state kind before the row goes away.
		let kind = reader_state::action_kind(&self.db, tn_id, action_id).await?;
		action::delete(&self.db, tn_id, action_id).await?;
		if let Some(kind) = kind {
			reader_state::delete(&self.db, tn_id, &kind, action_id).await?;
		}
		Ok(())
	}

	// Phase 2: File Management Enhancements
	//**************************************

	async fn delete_file(&self, tn_id: TnId, file_id: &str) -> ClResult<DeleteFileResult> {
		file::delete(&self.db, tn_id, file_id).await
	}

	// Settings Management
	//*********************

	async fn list_settings(
		&self,
		tn_id: TnId,
		prefix: Option<&[String]>,
	) -> ClResult<std::collections::HashMap<String, serde_json::Value>> {
		setting::list(&self.dbr, tn_id, prefix).await
	}

	async fn read_setting(&self, tn_id: TnId, name: &str) -> ClResult<Option<serde_json::Value>> {
		setting::read(&self.dbr, tn_id, name).await
	}

	async fn list_setting_tn_ids(&self, name: &str) -> ClResult<Vec<TnId>> {
		setting::list_tn_ids(&self.dbr, name).await
	}

	async fn update_setting(
		&self,
		tn_id: TnId,
		name: &str,
		value: Option<serde_json::Value>,
	) -> ClResult<()> {
		setting::update(&self.db, tn_id, name, value).await
	}

	// Profile Settings Management
	//****************************

	async fn list_profile_settings(
		&self,
		tn_id: TnId,
		id_tag: &str,
		prefix: Option<&[String]>,
	) -> ClResult<std::collections::HashMap<String, serde_json::Value>> {
		setting::list_profile(&self.dbr, tn_id, id_tag, prefix).await
	}

	async fn read_profile_setting(
		&self,
		tn_id: TnId,
		id_tag: &str,
		name: &str,
	) -> ClResult<Option<serde_json::Value>> {
		setting::read_profile(&self.dbr, tn_id, id_tag, name).await
	}

	async fn update_profile_setting(
		&self,
		tn_id: TnId,
		id_tag: &str,
		name: &str,
		value: Option<serde_json::Value>,
	) -> ClResult<()> {
		setting::update_profile(&self.db, tn_id, id_tag, name, value).await
	}

	// Reference / Bookmark Management
	//********************************

	async fn list_refs(&self, tn_id: TnId, opts: &ListRefsOptions) -> ClResult<Vec<RefData>> {
		reference::list(&self.dbr, &self.secret_box, tn_id, opts).await
	}

	async fn get_ref(&self, tn_id: TnId, ref_id: &str) -> ClResult<Option<RefData>> {
		reference::get(&self.dbr, &self.secret_box, tn_id, ref_id).await
	}

	async fn create_ref(
		&self,
		tn_id: TnId,
		code: &str,
		opts: &CreateRefOptions,
	) -> ClResult<RefData> {
		reference::create(&self.db, &self.secret_box, tn_id, code, opts).await
	}

	async fn delete_ref(&self, tn_id: TnId, ref_id: &str) -> ClResult<()> {
		reference::delete(&self.db, tn_id, ref_id).await
	}

	async fn update_ref(
		&self,
		tn_id: TnId,
		ref_id: &str,
		opts: &UpdateRefOptions,
	) -> ClResult<RefData> {
		reference::update(&self.db, &self.secret_box, tn_id, ref_id, opts).await
	}

	async fn use_ref(
		&self,
		ref_id: &str,
		expected_types: &[&str],
	) -> ClResult<(TnId, Box<str>, RefData)> {
		reference::use_ref(&self.db, &self.secret_box, ref_id, expected_types).await
	}

	async fn release_ref(&self, ref_id: &str) -> ClResult<()> {
		reference::release_ref(&self.db, ref_id).await
	}

	async fn validate_ref(
		&self,
		ref_id: &str,
		expected_types: &[&str],
	) -> ClResult<(TnId, Box<str>, RefData)> {
		reference::validate_ref(&self.dbr, &self.secret_box, ref_id, expected_types).await
	}

	// Tag Management
	//***************

	async fn list_tags(
		&self,
		tn_id: TnId,
		prefix: Option<&str>,
		with_counts: bool,
		limit: Option<u32>,
	) -> ClResult<Vec<TagInfo>> {
		tag::list(&self.dbr, tn_id, prefix, with_counts, limit).await
	}

	async fn list_post_tags(
		&self,
		tn_id: TnId,
		prefix: Option<&str>,
		with_counts: bool,
		limit: Option<u32>,
		viewer: &ListActionOptions,
	) -> ClResult<Vec<TagInfo>> {
		tag::list_posts(&self.dbr, tn_id, prefix, with_counts, limit, viewer).await
	}

	async fn add_tag(&self, tn_id: TnId, file_id: &str, tag: &str) -> ClResult<Vec<String>> {
		tag::add(&self.db, tn_id, file_id, tag).await
	}

	async fn remove_tag(&self, tn_id: TnId, file_id: &str, tag: &str) -> ClResult<Vec<String>> {
		tag::remove(&self.db, tn_id, file_id, tag).await
	}

	// File Management Enhancements
	//****************************

	async fn update_file_data(
		&self,
		tn_id: TnId,
		file_id: &str,
		opts: &UpdateFileOptions,
	) -> ClResult<()> {
		file::update_data(&self.db, tn_id, file_id, opts).await
	}

	async fn update_file_doc_schema(
		&self,
		tn_id: TnId,
		file_id: &str,
		doc_schema: Option<i64>,
	) -> ClResult<()> {
		file::update_doc_schema(&self.db, tn_id, file_id, doc_schema).await
	}

	async fn update_file_kept_epoch(
		&self,
		tn_id: TnId,
		file_id: &str,
		epoch: Option<&str>,
	) -> ClResult<()> {
		file::update_kept_epoch(&self.db, tn_id, file_id, epoch).await
	}

	async fn has_kept_files(&self, tn_id: TnId, doc_id: &str) -> ClResult<bool> {
		file::has_kept_files(&self.dbr, tn_id, doc_id).await
	}

	async fn count_doc_schemas(&self, tn_id: TnId) -> ClResult<Vec<(Box<str>, Option<i64>, i64)>> {
		file::count_doc_schemas(&self.dbr, tn_id).await
	}

	async fn move_entry_subtree(
		&self,
		tn_id: TnId,
		entry_id: &str,
		parent_id: Option<&str>,
		channel: Option<&str>,
	) -> ClResult<()> {
		file::move_entry_subtree(&self.db, tn_id, entry_id, parent_id, channel).await
	}

	async fn subtree_owned_by(
		&self,
		tn_id: TnId,
		entry_id: &str,
		owner_tag: &str,
	) -> ClResult<bool> {
		file::subtree_owned_by(&self.dbr, tn_id, entry_id, owner_tag).await
	}

	async fn resolve_file(&self, tn_id: TnId, file_id: &str) -> ClResult<FileResolution> {
		file::resolve_file(&self.dbr, tn_id, file_id).await
	}

	async fn read_file(&self, tn_id: TnId, file_id: &str) -> ClResult<Option<FileView>> {
		file::read(&self.dbr, tn_id, file_id).await
	}

	async fn read_file_with_user_data(
		&self,
		tn_id: TnId,
		file_id: &str,
		id_tag: &str,
	) -> ClResult<Option<FileView>> {
		file::read_with_user_data(&self.dbr, tn_id, file_id, id_tag).await
	}

	// File User Data (per-user file activity tracking)
	//**************************************************

	async fn record_file_access(&self, tn_id: TnId, id_tag: &str, file_id: &str) -> ClResult<()> {
		file_user_data::record_access(&self.db, tn_id, id_tag, file_id).await
	}

	async fn record_file_modification(
		&self,
		tn_id: TnId,
		id_tag: &str,
		file_id: &str,
	) -> ClResult<()> {
		file_user_data::record_modification(&self.db, tn_id, id_tag, file_id).await
	}

	async fn update_file_user_data(
		&self,
		tn_id: TnId,
		id_tag: &str,
		file_id: &str,
		pinned: cloudillo_types::types::Patch<bool>,
		starred: cloudillo_types::types::Patch<bool>,
		access_level: cloudillo_types::types::Patch<char>,
	) -> ClResult<FileUserData> {
		file_user_data::update(&self.db, tn_id, id_tag, file_id, pinned, starred, access_level)
			.await
	}

	async fn update_action_user_data(
		&self,
		tn_id: TnId,
		action_id: &str,
		starred: cloudillo_types::types::Patch<bool>,
	) -> ClResult<ActionUserData> {
		action_user_data::update(&self.db, tn_id, action_id, starred).await
	}

	async fn get_action_user_data(
		&self,
		tn_id: TnId,
		action_ids: &[&str],
	) -> ClResult<std::collections::HashMap<Box<str>, ActionUserData>> {
		action_user_data::get_many(&self.dbr, tn_id, action_ids).await
	}

	// Push Subscription Management
	//*****************************

	async fn list_push_subscriptions(&self, tn_id: TnId) -> ClResult<Vec<PushSubscription>> {
		push::list(&self.dbr, tn_id).await
	}

	async fn create_push_subscription(
		&self,
		tn_id: TnId,
		subscription: &PushSubscriptionData,
	) -> ClResult<u64> {
		push::create(&self.db, tn_id, subscription).await
	}

	async fn delete_push_subscription(&self, tn_id: TnId, subscription_id: u64) -> ClResult<()> {
		push::delete(&self.db, tn_id, subscription_id).await
	}

	// Notifications
	//***************

	async fn upsert_notification(
		&self,
		tn_id: TnId,
		n: &NewNotification,
	) -> ClResult<(Notification, bool)> {
		notification::upsert(&self.db, tn_id, n).await
	}

	async fn list_notifications(
		&self,
		tn_id: TnId,
		opts: &ListNotificationOptions,
	) -> ClResult<Vec<Notification>> {
		notification::list(&self.dbr, tn_id, opts).await
	}

	async fn update_notification(
		&self,
		tn_id: TnId,
		notif_id: &str,
		read: Option<bool>,
		archived: Option<bool>,
		roles: Option<&[Box<str>]>,
	) -> ClResult<Notification> {
		notification::update(&self.db, tn_id, notif_id, read, archived, roles).await
	}

	async fn read_all_notifications(
		&self,
		tn_id: TnId,
		kind_prefix: Option<&str>,
		roles: Option<&[Box<str>]>,
	) -> ClResult<u64> {
		notification::read_all(&self.db, tn_id, kind_prefix, roles).await
	}

	async fn set_notification_push(
		&self,
		tn_id: TnId,
		notif_id: &str,
		push: &serde_json::Value,
	) -> ClResult<()> {
		notification::set_push(&self.db, tn_id, notif_id, push).await
	}

	async fn count_notifications(
		&self,
		tn_id: TnId,
		roles: Option<&[Box<str>]>,
	) -> ClResult<NotificationCounts> {
		notification::count(&self.dbr, tn_id, roles).await
	}

	async fn archive_notifications_by_ref(
		&self,
		tn_id: TnId,
		ref_: &str,
		data_patch: Option<&serde_json::Value>,
	) -> ClResult<u64> {
		notification::archive_by_ref(&self.db, tn_id, ref_, data_patch).await
	}

	async fn read_notifications_by_ref(&self, tn_id: TnId, ref_: &str) -> ClResult<u64> {
		notification::read_by_ref(&self.db, tn_id, ref_).await
	}

	async fn set_notification_seen(&self, tn_id: TnId, until: Timestamp) -> ClResult<()> {
		notification::set_seen(&self.db, tn_id, until).await
	}

	async fn prune_notifications(
		&self,
		read_before: Timestamp,
		unread_before: Timestamp,
	) -> ClResult<u64> {
		notification::prune(&self.db, read_before, unread_before).await
	}

	// Share Entry Management
	//***********************

	async fn create_share_entry(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		created_by: &str,
		entry: &CreateShareEntry,
	) -> ClResult<ShareEntry> {
		share::create(&self.db, tn_id, resource_type, resource_id, created_by, entry).await
	}

	async fn delete_share_entry(&self, tn_id: TnId, id: i64) -> ClResult<()> {
		share::delete(&self.db, tn_id, id).await
	}

	async fn update_share_entry(
		&self,
		tn_id: TnId,
		id: i64,
		resource_type: char,
		resource_id: &str,
		opts: &UpdateShareEntryOptions,
	) -> ClResult<ShareEntry> {
		share::update(&self.db, tn_id, id, resource_type, resource_id, opts).await
	}

	async fn list_share_entries(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		limit: Option<u32>,
		after_id: Option<i64>,
	) -> ClResult<Vec<ShareEntry>> {
		share::list_by_resource(&self.dbr, tn_id, resource_type, resource_id, limit, after_id).await
	}

	async fn list_share_entries_by_subject(
		&self,
		tn_id: TnId,
		subject_type: Option<char>,
		subject_id: &str,
		limit: Option<u32>,
		after_id: Option<i64>,
	) -> ClResult<Vec<ShareEntry>> {
		share::list_by_subject(&self.dbr, tn_id, subject_type, subject_id, limit, after_id).await
	}

	async fn check_share_access(
		&self,
		tn_id: TnId,
		resource_type: char,
		resource_id: &str,
		subject_type: char,
		subject_id: &str,
	) -> ClResult<Option<char>> {
		share::check_access(&self.dbr, tn_id, resource_type, resource_id, subject_type, subject_id)
			.await
	}

	async fn list_content_entries(&self, tn_id: TnId, file_id: &str) -> ClResult<Vec<FileView>> {
		file::list_content_entries(&self.dbr, tn_id, file_id).await
	}

	async fn check_content_share_access(
		&self,
		tn_id: TnId,
		file_id: &str,
		id_tag: &str,
	) -> ClResult<Vec<(Box<str>, char)>> {
		file::check_content_share_access(&self.dbr, tn_id, file_id, id_tag).await
	}

	async fn read_share_entry(&self, tn_id: TnId, id: i64) -> ClResult<Option<ShareEntry>> {
		share::read(&self.dbr, tn_id, id).await
	}

	// Installed App Management
	//*************************

	async fn install_app(&self, tn_id: TnId, install: &InstallApp) -> ClResult<()> {
		installed_app::install(&self.db, tn_id, install).await
	}

	async fn uninstall_app(
		&self,
		tn_id: TnId,
		app_name: &str,
		publisher_tag: &str,
	) -> ClResult<()> {
		installed_app::uninstall(&self.db, tn_id, app_name, publisher_tag).await
	}

	async fn list_installed_apps(
		&self,
		tn_id: TnId,
		search: Option<&str>,
	) -> ClResult<Vec<InstalledApp>> {
		installed_app::list(&self.dbr, tn_id, search).await
	}

	async fn installed_app_trust(&self, tn_id: TnId, file_id: &str) -> ClResult<AppTrust> {
		installed_app::installed_app_trust(&self.dbr, tn_id, file_id).await
	}

	// Full-text search
	//******************

	async fn replace_search_object(
		&self,
		tn_id: TnId,
		obj: &SearchObject<'_>,
		parts: &[SearchPart<'_>],
	) -> ClResult<()> {
		if parts.is_empty() {
			return search::delete_object(&self.db, tn_id, obj.obj_tp, obj.obj_id).await;
		}
		search::replace_object(&self.db, tn_id, obj, parts).await
	}

	async fn replace_search_row(
		&self,
		tn_id: TnId,
		obj_tp: char,
		obj_id: &str,
		parts: &[SearchPart<'_>],
		fts_cl: bool,
	) -> ClResult<()> {
		search::replace_row(&self.db, tn_id, obj_tp, obj_id, parts, fts_cl).await
	}

	async fn read_search_cached_body(
		&self,
		tn_id: TnId,
		obj_tp: char,
		obj_id: &str,
		part_ids: &[&str],
	) -> ClResult<Option<(String, Option<String>)>> {
		search::read_cached_body(&self.dbr, tn_id, obj_tp, obj_id, part_ids).await
	}

	async fn delete_search_object(&self, tn_id: TnId, obj_tp: char, obj_id: &str) -> ClResult<()> {
		search::delete_object(&self.db, tn_id, obj_tp, obj_id).await
	}

	async fn delete_deep_search_by_content_type(
		&self,
		tn_id: TnId,
		content_type: &str,
	) -> ClResult<()> {
		search::delete_deep_by_content_type(&self.db, tn_id, content_type).await
	}

	async fn reap_search_orphans(&self, tn_id: TnId) -> ClResult<()> {
		search::reap_orphans(&self.db, tn_id).await
	}

	async fn optimize_search_index(&self, full: bool) -> ClResult<()> {
		maintenance::optimize_search_index(&self.db, full).await
	}

	async fn reclaim_space(&self, min_free_pct: i64) -> ClResult<SpaceReport> {
		maintenance::reclaim_space(&self.db, min_free_pct).await
	}

	// On the read-only pool: `VACUUM INTO` only reads the source, and the single writer
	// connection stays free.
	// Keep in sync with auth-adapter-sqlite snapshot()
	async fn snapshot(&self, dest: &Path) -> ClResult<SnapshotPart> {
		let file = dest.join("meta.db");
		let target = file
			.to_str()
			.ok_or_else(|| Error::Internal("non-UTF-8 snapshot path".into()))?
			.to_owned();
		sqlx::query("VACUUM INTO ?").bind(target).execute(&self.dbr).await.db()?;
		let bytes = fs::metadata(&file).await?.len();
		Ok(SnapshotPart { files: vec!["meta.db".into()], bytes })
	}

	async fn search(&self, tn_id: TnId, opts: &SearchOptions) -> ClResult<Vec<SearchRow>> {
		search::search(&self.dbr, tn_id, opts).await
	}

	async fn count_search(&self, tn_id: TnId, opts: &SearchOptions) -> ClResult<i64> {
		search::count(&self.dbr, tn_id, opts).await
	}

	async fn read_tenant_data(&self, tn_id: TnId, name: &str) -> ClResult<Option<Box<str>>> {
		tenant::read_data(&self.dbr, tn_id, name).await
	}

	async fn write_tenant_data(
		&self,
		tn_id: TnId,
		name: &str,
		value: Option<&str>,
	) -> ClResult<()> {
		tenant::write_data(&self.db, tn_id, name, value).await
	}

	// Document format manifests
	//**************************

	async fn read_doc_format(
		&self,
		tn_id: TnId,
		content_type: &str,
	) -> ClResult<Option<DocFormat>> {
		doc_format::read(&self.dbr, tn_id, content_type).await
	}

	async fn list_doc_formats(&self, tn_id: TnId) -> ClResult<Vec<DocFormat>> {
		doc_format::list(&self.dbr, tn_id).await
	}

	async fn upsert_doc_format(&self, tn_id: TnId, fmt: &UpsertDocFormat<'_>) -> ClResult<()> {
		doc_format::upsert(&self.db, tn_id, fmt).await
	}

	async fn delete_doc_format(&self, tn_id: TnId, content_type: &str) -> ClResult<()> {
		doc_format::delete(&self.db, tn_id, content_type).await
	}

	// Site builder
	//**************

	async fn read_site(&self, tn_id: TnId) -> ClResult<Option<Site>> {
		site::read(&self.dbr, tn_id).await
	}

	async fn upsert_site(&self, tn_id: TnId, data: &UpsertSite<'_>) -> ClResult<()> {
		site::upsert(&self.db, tn_id, data).await
	}

	async fn read_site_doc(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<Option<SiteDoc>> {
		site::read_doc(&self.dbr, tn_id, doc_file_id).await
	}

	async fn read_site_doc_by_mount(
		&self,
		tn_id: TnId,
		mount_path: &str,
	) -> ClResult<Option<SiteDoc>> {
		site::read_doc_by_mount(&self.dbr, tn_id, mount_path).await
	}

	async fn read_site_doc_by_published_mount(
		&self,
		tn_id: TnId,
		mount_path: &str,
	) -> ClResult<Option<SiteDoc>> {
		site::read_doc_by_published_mount(&self.dbr, tn_id, mount_path).await
	}

	async fn list_site_docs(&self, tn_id: TnId) -> ClResult<Vec<SiteDoc>> {
		site::list_docs(&self.dbr, tn_id).await
	}

	async fn publish_site_doc(&self, tn_id: TnId, publish: &PublishSiteDoc<'_>) -> ClResult<()> {
		site::publish_doc(&self.db, tn_id, publish).await
	}

	async fn rollback_site_doc(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<bool> {
		site::rollback_doc(&self.db, tn_id, doc_file_id).await
	}

	async fn upsert_site_mount(
		&self,
		tn_id: TnId,
		mount: &cloudillo_types::meta_adapter::UpsertSiteMount<'_>,
	) -> ClResult<()> {
		site::upsert_mount(&self.db, tn_id, mount).await
	}

	async fn delete_site_mount(&self, tn_id: TnId, doc_file_id: &str) -> ClResult<bool> {
		site::delete_mount(&self.db, tn_id, doc_file_id).await
	}

	// Address book / contact management
	//***********************************

	async fn create_address_book(
		&self,
		tn_id: TnId,
		name: &str,
		description: Option<&str>,
	) -> ClResult<AddressBook> {
		contact::create_address_book(&self.db, tn_id, name, description).await
	}

	async fn list_address_books(&self, tn_id: TnId) -> ClResult<Vec<AddressBook>> {
		contact::list_address_books(&self.dbr, tn_id).await
	}

	async fn get_address_book(&self, tn_id: TnId, ab_id: u64) -> ClResult<Option<AddressBook>> {
		contact::get_address_book(&self.dbr, tn_id, ab_id).await
	}

	async fn get_address_book_by_name(
		&self,
		tn_id: TnId,
		name: &str,
	) -> ClResult<Option<AddressBook>> {
		contact::get_address_book_by_name(&self.dbr, tn_id, name).await
	}

	async fn update_address_book(
		&self,
		tn_id: TnId,
		ab_id: u64,
		patch: &UpdateAddressBookData,
	) -> ClResult<()> {
		contact::update_address_book(&self.db, tn_id, ab_id, patch).await
	}

	async fn delete_address_book(&self, tn_id: TnId, ab_id: u64) -> ClResult<()> {
		contact::delete_address_book(&self.db, tn_id, ab_id).await
	}

	async fn list_contacts(
		&self,
		tn_id: TnId,
		ab_id: Option<u64>,
		opts: &ListContactOptions,
	) -> ClResult<Vec<ContactView>> {
		contact::list_contacts(&self.dbr, tn_id, ab_id, opts).await
	}

	async fn get_contact(&self, tn_id: TnId, ab_id: u64, uid: &str) -> ClResult<Option<Contact>> {
		contact::get_contact(&self.dbr, tn_id, ab_id, uid).await
	}

	async fn upsert_contact(
		&self,
		tn_id: TnId,
		ab_id: u64,
		uid: &str,
		vcard: &str,
		etag: &str,
		extracted: &ContactExtracted,
	) -> ClResult<Box<str>> {
		contact::upsert_contact(&self.db, tn_id, ab_id, uid, vcard, etag, extracted).await
	}

	async fn delete_contact(&self, tn_id: TnId, ab_id: u64, uid: &str) -> ClResult<()> {
		contact::delete_contact(&self.db, tn_id, ab_id, uid).await
	}

	async fn get_contacts_by_uids(
		&self,
		tn_id: TnId,
		ab_id: u64,
		uids: &[&str],
	) -> ClResult<Vec<Contact>> {
		contact::get_contacts_by_uids(&self.dbr, tn_id, ab_id, uids).await
	}

	async fn list_contacts_since(
		&self,
		tn_id: TnId,
		ab_id: u64,
		since: Option<Timestamp>,
		limit: Option<u32>,
	) -> ClResult<Vec<ContactSyncEntry>> {
		contact::list_contacts_since(&self.dbr, tn_id, ab_id, since, limit).await
	}

	// Channel management
	//*******************

	async fn list_channels(&self, tn_id: TnId) -> ClResult<Vec<Channel>> {
		channel::list_channels(&self.dbr, tn_id).await
	}

	async fn read_channel(&self, tn_id: TnId, name: &str) -> ClResult<Channel> {
		channel::read_channel(&self.dbr, tn_id, name).await
	}

	async fn create_channel(&self, tn_id: TnId, input: &Channel) -> ClResult<()> {
		channel::create_channel(&self.db, tn_id, input).await
	}

	async fn update_channel(
		&self,
		tn_id: TnId,
		name: &str,
		data: &UpdateChannelData,
	) -> ClResult<()> {
		channel::update_channel(&self.db, tn_id, name, data).await
	}

	async fn delete_channel(&self, tn_id: TnId, name: &str) -> ClResult<()> {
		channel::delete_channel(&self.db, tn_id, name).await
	}

	async fn count_channel_entries(&self, tn_id: TnId, channel: &str) -> ClResult<u32> {
		file::count_channel_entries(&self.dbr, tn_id, channel).await
	}

	async fn list_channel_members(&self, tn_id: TnId, name: &str) -> ClResult<Vec<Box<str>>> {
		channel::list_channel_members(&self.dbr, tn_id, name).await
	}

	async fn add_channel_member(&self, tn_id: TnId, name: &str, id_tag: &str) -> ClResult<()> {
		channel::add_channel_member(&self.db, tn_id, name, id_tag).await
	}

	async fn remove_channel_member(&self, tn_id: TnId, name: &str, id_tag: &str) -> ClResult<()> {
		channel::remove_channel_member(&self.db, tn_id, name, id_tag).await
	}

	async fn list_member_channels(&self, tn_id: TnId, id_tag: &str) -> ClResult<Vec<Box<str>>> {
		channel::list_member_channels(&self.dbr, tn_id, id_tag).await
	}

	// Partner edges
	//**************

	async fn replace_partner_edges(
		&self,
		tn_id: TnId,
		community: &str,
		partners: &[Box<str>],
	) -> ClResult<()> {
		partner::replace_partner_edges(&self.db, tn_id, community, partners).await
	}

	async fn upsert_partner_edge(
		&self,
		tn_id: TnId,
		community: &str,
		partner: &str,
	) -> ClResult<()> {
		partner::upsert_partner_edge(&self.db, tn_id, community, partner).await
	}

	async fn delete_partner_edge(
		&self,
		tn_id: TnId,
		community: &str,
		partner: &str,
	) -> ClResult<()> {
		partner::delete_partner_edge(&self.db, tn_id, community, partner).await
	}

	async fn delete_partner_edges_of(&self, tn_id: TnId, community: &str) -> ClResult<()> {
		partner::delete_partner_edges_of(&self.db, tn_id, community).await
	}

	async fn delete_partner_edges_except(
		&self,
		tn_id: TnId,
		communities: &[Box<str>],
	) -> ClResult<()> {
		partner::delete_partner_edges_except(&self.db, tn_id, communities).await
	}

	async fn list_partner_edges(&self, tn_id: TnId) -> ClResult<Vec<PartnerEdge>> {
		partner::list_partner_edges(&self.dbr, tn_id).await
	}

	// Profile badges
	//****************

	async fn replace_profile_badges(
		&self,
		tn_id: TnId,
		id_tag: &str,
		rows: &[ProfileBadgeRow],
	) -> ClResult<()> {
		profile::replace_badges(&self.db, tn_id, id_tag, rows).await
	}

	async fn list_profile_badge_holders(
		&self,
		tn_id: TnId,
		community: &str,
	) -> ClResult<Vec<Box<str>>> {
		profile::list_badge_holders(&self.dbr, tn_id, community).await
	}

	async fn list_profile_badges_for(
		&self,
		tn_id: TnId,
		id_tags: &[&str],
	) -> ClResult<std::collections::HashMap<Box<str>, Vec<cloudillo_types::types::BadgeView>>> {
		profile::list_badges_for(&self.dbr, tn_id, id_tags).await
	}

	// Calendar / calendar-object management
	//***************************************

	async fn create_calendar(&self, tn_id: TnId, input: &CreateCalendarData) -> ClResult<Calendar> {
		calendar::create_calendar(&self.db, tn_id, input).await
	}

	async fn list_calendars(&self, tn_id: TnId) -> ClResult<Vec<Calendar>> {
		calendar::list_calendars(&self.dbr, tn_id).await
	}

	async fn get_calendar(&self, tn_id: TnId, cal_id: u64) -> ClResult<Option<Calendar>> {
		calendar::get_calendar(&self.dbr, tn_id, cal_id).await
	}

	async fn get_calendar_by_name(&self, tn_id: TnId, name: &str) -> ClResult<Option<Calendar>> {
		calendar::get_calendar_by_name(&self.dbr, tn_id, name).await
	}

	async fn update_calendar(
		&self,
		tn_id: TnId,
		cal_id: u64,
		patch: &UpdateCalendarData,
	) -> ClResult<()> {
		calendar::update_calendar(&self.db, tn_id, cal_id, patch).await
	}

	async fn delete_calendar(&self, tn_id: TnId, cal_id: u64) -> ClResult<()> {
		calendar::delete_calendar(&self.db, tn_id, cal_id).await
	}

	async fn list_calendar_objects(
		&self,
		tn_id: TnId,
		cal_id: u64,
		opts: &ListCalendarObjectOptions,
	) -> ClResult<Vec<CalendarObjectView>> {
		calendar::list_calendar_objects(&self.dbr, tn_id, cal_id, opts).await
	}

	async fn get_calendar_object(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
	) -> ClResult<Option<CalendarObject>> {
		calendar::get_calendar_object(&self.dbr, tn_id, cal_id, uid).await
	}

	async fn get_calendar_object_override(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Timestamp,
	) -> ClResult<Option<CalendarObject>> {
		calendar::get_calendar_object_override(&self.dbr, tn_id, cal_id, uid, recurrence_id).await
	}

	async fn list_calendar_object_overrides(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
	) -> ClResult<Vec<CalendarObject>> {
		calendar::list_calendar_object_overrides(&self.dbr, tn_id, cal_id, uid).await
	}

	async fn delete_calendar_object_override(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Timestamp,
	) -> ClResult<()> {
		calendar::delete_calendar_object_override(&self.db, tn_id, cal_id, uid, recurrence_id).await
	}

	async fn upsert_calendar_object(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		ical: &str,
		etag: &str,
		extracted: &CalendarObjectExtracted,
	) -> ClResult<Box<str>> {
		calendar::upsert_calendar_object(&self.db, tn_id, cal_id, uid, ical, etag, extracted).await
	}

	async fn delete_calendar_object(&self, tn_id: TnId, cal_id: u64, uid: &str) -> ClResult<()> {
		calendar::delete_calendar_object(&self.db, tn_id, cal_id, uid).await
	}

	async fn split_calendar_object_series(
		&self,
		tn_id: TnId,
		cal_id: u64,
		master: CalendarObjectWrite<'_>,
		tail: CalendarObjectWrite<'_>,
		split_at: Timestamp,
	) -> ClResult<(Box<str>, Box<str>)> {
		calendar::split_calendar_object_series(&self.db, tn_id, cal_id, master, tail, split_at)
			.await
	}

	async fn get_calendar_objects_by_uids(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uids: &[&str],
	) -> ClResult<Vec<CalendarObject>> {
		calendar::get_calendar_objects_by_uids(&self.dbr, tn_id, cal_id, uids).await
	}

	async fn list_calendar_objects_since(
		&self,
		tn_id: TnId,
		cal_id: u64,
		since: Option<Timestamp>,
		limit: Option<u32>,
	) -> ClResult<Vec<CalendarObjectSyncEntry>> {
		calendar::list_calendar_objects_since(&self.dbr, tn_id, cal_id, since, limit).await
	}

	async fn query_calendar_objects_in_range(
		&self,
		tn_id: TnId,
		cal_id: u64,
		component: Option<&str>,
		start: Option<Timestamp>,
		end: Option<Timestamp>,
	) -> ClResult<Vec<CalendarObject>> {
		calendar::query_calendar_objects_in_range(&self.dbr, tn_id, cal_id, component, start, end)
			.await
	}

	async fn set_calendar_next_alarm(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Option<Timestamp>,
		next_alarm_at: Option<Timestamp>,
	) -> ClResult<()> {
		calendar::set_calendar_next_alarm(
			&self.db,
			tn_id,
			cal_id,
			uid,
			recurrence_id,
			next_alarm_at,
		)
		.await
	}

	async fn replace_calendar_next_alarm(
		&self,
		tn_id: TnId,
		cal_id: u64,
		uid: &str,
		recurrence_id: Option<Timestamp>,
		expected: Option<Timestamp>,
		next_alarm_at: Option<Timestamp>,
	) -> ClResult<bool> {
		calendar::replace_calendar_next_alarm(
			&self.db,
			tn_id,
			cal_id,
			uid,
			recurrence_id,
			expected,
			next_alarm_at,
		)
		.await
	}

	async fn list_due_calendar_alarms(
		&self,
		before: Timestamp,
		limit: u32,
	) -> ClResult<Vec<(TnId, u64, Box<str>, Option<Timestamp>, Timestamp)>> {
		calendar::list_due_calendar_alarms(&self.dbr, before, limit).await
	}

	async fn list_calendar_objects_needing_alarm_backfill(
		&self,
		limit: u32,
	) -> ClResult<Vec<(TnId, u64, Box<str>, Option<Timestamp>)>> {
		calendar::list_calendar_objects_needing_alarm_backfill(&self.dbr, limit).await
	}

	fn page_cache_estimate(&self) -> Option<u64> {
		Some(u64::from(self.db.size() + self.dbr.size()) * SQLITE_PAGE_CACHE_BYTES)
	}
}
