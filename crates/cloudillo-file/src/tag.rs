// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! File tag management handlers

use axum::{
	Extension, Json,
	extract::{Path, State},
};
use cloudillo_types::extract::Query;
use serde::Deserialize;

use crate::perm::ResolvedEntry;
use crate::prelude::*;
use cloudillo_core::abac;
use cloudillo_core::extract::{Auth, IdTag};
use cloudillo_core::roles::{FOLLOWER_LEVEL, highest_role_level};
use cloudillo_types::meta_adapter::FileView;
use cloudillo_types::types::ApiResponse;

use crate::management::read_updated;

const TAG_FORBIDDEN_CHARS: &[char] = &[' ', ',', '#', '\t', '\n'];

/// GET /api/tags - List all tags for the tenant
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTagsQuery {
	pub prefix: Option<String>,
	/// Expansions, comma-separated: `include=counts`.
	#[serde(default, deserialize_with = "cloudillo_types::meta_adapter::deserialize_split")]
	pub include: Option<Vec<String>>,
	pub limit: Option<u32>,
}

pub async fn list_tags(
	State(app): State<App>,
	Auth(auth): Auth,
	IdTag(tenant_id_tag): IdTag,
	Query(q): Query<ListTagsQuery>,
) -> ClResult<Json<ApiResponse<Vec<TagInfo>>>> {
	// The tenant itself or an unscoped holder of a real community role (above follower).
	// TODO: per-tag visibility — today every tag name/count is listed to those callers.
	let allowed = abac::is_tenant_self(&auth, &tenant_id_tag)
		|| (auth.scope.is_none() && highest_role_level(&auth.roles) > FOLLOWER_LEVEL);
	if !allowed {
		return Err(Error::PermissionDenied);
	}
	let with_counts = cloudillo_types::meta_adapter::includes(q.include.as_deref(), "counts");
	let tags = app
		.meta_adapter
		.list_tags(auth.tn_id, q.prefix.as_deref(), with_counts, q.limit)
		.await?;

	Ok(Json(ApiResponse::new(tags)))
}

/// PUT /api/files/{id}/tags/{tag} - Add a tag to a file; answers with the updated file
pub async fn put_file_tag(
	State(app): State<App>,
	Auth(auth): Auth,
	Path((_, tag)): Path<(String, String)>,
	Extension(ResolvedEntry(file)): Extension<ResolvedEntry>,
) -> ClResult<Json<ApiResponse<FileView>>> {
	// Validate tag - no forbidden characters
	if tag.chars().any(|c| TAG_FORBIDDEN_CHARS.contains(&c)) {
		return Err(Error::ValidationError("tag contains forbidden characters".into()));
	}

	let entry_id: String = file.entry_id.into();
	app.meta_adapter.add_tag(auth.tn_id, &entry_id, &tag).await?;
	cloudillo_core::search_index_file(&app, auth.tn_id, &entry_id);

	info!("User {} added tag {} to file {}", auth.id_tag, tag, entry_id);

	Ok(Json(ApiResponse::new(read_updated(&app, auth.tn_id, &entry_id, &auth.id_tag).await?)))
}

/// DELETE /api/files/{id}/tags/{tag} - Remove a tag from a file; answers with the updated file
pub async fn delete_file_tag(
	State(app): State<App>,
	Auth(auth): Auth,
	Path((_, tag)): Path<(String, String)>,
	Extension(ResolvedEntry(file)): Extension<ResolvedEntry>,
) -> ClResult<Json<ApiResponse<FileView>>> {
	let entry_id: String = file.entry_id.into();
	app.meta_adapter.remove_tag(auth.tn_id, &entry_id, &tag).await?;
	cloudillo_core::search_index_file(&app, auth.tn_id, &entry_id);

	info!("User {} removed tag {} from file {}", auth.id_tag, tag, entry_id);

	Ok(Json(ApiResponse::new(read_updated(&app, auth.tn_id, &entry_id, &auth.id_tag).await?)))
}

// vim: ts=4
