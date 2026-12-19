// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Admin document-schema counts: which CRDT document schemas are still stored on this node.

use std::collections::BTreeMap;

use axum::{Json, extract::State, http::StatusCode};
use cloudillo_types::meta_adapter::ListTenantsMetaOptions;
use cloudillo_types::types::ApiResponse;
use serde::Serialize;
use serde_with::skip_serializing_none;

use crate::prelude::*;

#[skip_serializing_none]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocSchemaCount {
	pub content_type: Box<str>,
	/// Stored schema; 0 also covers documents whose schema was not read yet.
	pub doc_schema: i64,
	pub count: i64,
	/// How many of `count` were not read yet. Absent when none.
	pub unread_count: Option<i64>,
	/// Schema range of the bundled app; tenant overrides are ignored.
	pub current_doc_schema: Option<i64>,
	pub min_doc_schema: Option<i64>,
}

/// GET /api/admin/doc-schemas — CRDT document counts per content type and schema, all tenants
#[axum::debug_handler]
pub async fn get_doc_schema_counts(
	State(app): State<App>,
) -> ClResult<(StatusCode, Json<ApiResponse<Vec<DocSchemaCount>>>)> {
	// `(count, unread)`, ordered by content type, then schema: the order of the response.
	let mut counts: BTreeMap<(Box<str>, i64), (i64, i64)> = BTreeMap::new();
	// A failing tenant fails the request: a silently partial total would mislead the admin.
	for tenant in app.meta_adapter.list_tenants(&ListTenantsMetaOptions::default()).await? {
		for (content_type, doc_schema, count) in
			app.meta_adapter.count_doc_schemas(tenant.tn_id).await?
		{
			let row = counts.entry((content_type, doc_schema.unwrap_or(0))).or_default();
			row.0 += count;
			if doc_schema.is_none() {
				row.1 += count;
			}
		}
	}

	let rows = counts
		.into_iter()
		.map(|((content_type, doc_schema), (count, unread))| {
			let format = app.bundled_apps.get(&content_type);
			DocSchemaCount {
				doc_schema,
				count,
				unread_count: (unread > 0).then_some(unread),
				current_doc_schema: format.and_then(|f| f.doc_schema),
				min_doc_schema: format.and_then(|f| f.min_doc_schema),
				content_type,
			}
		})
		.collect();
	Ok((StatusCode::OK, Json(ApiResponse::new(rows))))
}

// vim: ts=4
