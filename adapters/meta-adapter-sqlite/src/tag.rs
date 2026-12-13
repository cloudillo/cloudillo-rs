// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! File tagging system
//!
//! Manages tags associated with files for organization and categorization.

use std::collections::HashMap;

use sqlx::{Row, SqlitePool};

use crate::utils::Db;
use cloudillo_types::meta_adapter::ListActionOptions;
use cloudillo_types::prelude::*;

/// List all tags with optional prefix filtering and counts
///
/// When `with_counts` is true, counts are calculated by iterating through all files
/// and counting occurrences of each tag in the comma-separated tags column.
pub(crate) async fn list(
	db: &SqlitePool,
	tn_id: TnId,
	prefix: Option<&str>,
	with_counts: bool,
	limit: Option<u32>,
) -> ClResult<Vec<TagInfo>> {
	if with_counts {
		// Get all files with tags to count occurrences
		let rows = sqlx::query(
			"SELECT tags FROM entries WHERE tn_id = ? AND tags IS NOT NULL AND tags != ''",
		)
		.bind(tn_id.0)
		.fetch_all(db)
		.await
		.db()?;

		// Count tag occurrences
		let mut tag_counts: HashMap<String, u32> = HashMap::new();
		for row in &rows {
			let tags_str: String = row.get("tags");
			for tag in tags_str.split(',') {
				let tag = tag.trim();
				if !tag.is_empty() {
					// Apply prefix filter if specified
					if let Some(p) = prefix
						&& !tag.starts_with(p)
					{
						continue;
					}
					*tag_counts.entry(tag.to_string()).or_insert(0) += 1;
				}
			}
		}

		// Convert to Vec and sort by count (descending), then by tag name
		let mut tags: Vec<TagInfo> = tag_counts
			.into_iter()
			.map(|(tag, count)| TagInfo { tag, count: Some(count) })
			.collect();

		tags.sort_by(|a, b| {
			b.count.unwrap_or(0).cmp(&a.count.unwrap_or(0)).then_with(|| a.tag.cmp(&b.tag))
		});

		// Apply limit
		if let Some(lim) = limit {
			tags.truncate(lim as usize);
		}

		Ok(tags)
	} else {
		// Original behavior: just return tag names without counts
		let rows = if let Some(p) = prefix {
			let escaped_p = crate::utils::escape_like(p);
			sqlx::query(
				"SELECT DISTINCT tag FROM tags WHERE tn_id = ? AND tag LIKE ? ESCAPE '\\' ORDER BY tag",
			)
			.bind(tn_id.0)
			.bind(format!("{}%", escaped_p))
			.fetch_all(db)
			.await
			.db()?
		} else {
			sqlx::query("SELECT DISTINCT tag FROM tags WHERE tn_id = ? ORDER BY tag")
				.bind(tn_id.0)
				.fetch_all(db)
				.await
				.db()?
		};

		let mut tags: Vec<TagInfo> = rows
			.iter()
			.map(|row| {
				let tag: String = row.get("tag");
				TagInfo { tag, count: None }
			})
			.collect();

		// Apply limit
		if let Some(lim) = limit {
			tags.truncate(lim as usize);
		}

		Ok(tags)
	}
}

/// List post hashtags (`action_tags`) over the POSTs/REPOSTs `viewer` may list: the same status,
/// draft, channel and visibility guards as `GET /api/actions` (`action::push_guarded_where`),
/// so no count or name leaks from a post the viewer cannot see. Counts = distinct posts.
pub(crate) async fn list_posts(
	db: &SqlitePool,
	tn_id: TnId,
	prefix: Option<&str>,
	with_counts: bool,
	limit: Option<u32>,
	viewer: &ListActionOptions,
) -> ClResult<Vec<TagInfo>> {
	let query = sqlx::QueryBuilder::new(
		"SELECT t.tag, COUNT(DISTINCT a.a_id) AS cnt FROM actions a \
		 JOIN action_tags t ON t.tn_id = a.tn_id AND t.a_id = a.a_id",
	);
	let mut query = crate::action::push_guarded_where(query, tn_id, viewer);
	query.push(" AND a.type IN ('POST','REPOST')");
	if let Some(p) = prefix {
		query
			.push(" AND t.tag LIKE ")
			.push_bind(format!("{}%", crate::utils::escape_like(p)))
			.push(" ESCAPE '\\'");
	}
	query.push(if with_counts {
		" GROUP BY t.tag ORDER BY cnt DESC, t.tag"
	} else {
		" GROUP BY t.tag ORDER BY t.tag"
	});
	if let Some(lim) = limit {
		query.push(" LIMIT ").push_bind(i64::from(lim));
	}
	let rows = query.build().fetch_all(db).await.db()?;
	rows.iter()
		.map(|row| {
			let count: i64 = row.try_get("cnt").db()?;
			Ok(TagInfo {
				tag: row.try_get("tag").db()?,
				count: with_counts.then(|| u32::try_from(count).unwrap_or(u32::MAX)),
			})
		})
		.collect()
}

/// Add a tag to a file
pub(crate) async fn add(
	db: &SqlitePool,
	tn_id: TnId,
	file_id: &str,
	tag: &str,
) -> ClResult<Vec<String>> {
	// Tags live on the entry; resolve the id like read_file
	let Some(e_id) = crate::file::resolve_entry(db, tn_id, file_id).await? else {
		return Err(Error::NotFound);
	};
	let row = sqlx::query("SELECT tags FROM entries WHERE e_id = ?")
		.bind(e_id)
		.fetch_optional(db)
		.await
		.db()?;

	let Some(row) = row else {
		return Err(Error::NotFound);
	};

	let tags_str: Option<String> = row.get("tags");
	let mut tags: Vec<String> = tags_str
		.map(|s| s.split(',').map(ToString::to_string).collect())
		.unwrap_or_default();

	// Add tag if not already present
	if !tags.contains(&tag.to_string()) {
		tags.push(tag.to_string());
	}

	// Update file tags
	let tags_str = tags.join(",");
	sqlx::query("UPDATE entries SET tags = ? WHERE e_id = ?")
		.bind(&tags_str)
		.bind(e_id)
		.execute(db)
		.await
		.db()?;

	// Ensure tag exists in global tags table
	sqlx::query("INSERT OR IGNORE INTO tags (tn_id, tag) VALUES (?, ?)")
		.bind(tn_id.0)
		.bind(tag)
		.execute(db)
		.await
		.db()?;

	Ok(tags)
}

/// Remove a tag from a file
pub(crate) async fn remove(
	db: &SqlitePool,
	tn_id: TnId,
	file_id: &str,
	tag: &str,
) -> ClResult<Vec<String>> {
	// Tags live on the entry; resolve the id like read_file
	let Some(e_id) = crate::file::resolve_entry(db, tn_id, file_id).await? else {
		return Err(Error::NotFound);
	};
	let row = sqlx::query("SELECT tags FROM entries WHERE e_id = ?")
		.bind(e_id)
		.fetch_optional(db)
		.await
		.db()?;

	let Some(row) = row else {
		return Err(Error::NotFound);
	};

	let tags_str: Option<String> = row.get("tags");
	let mut tags: Vec<String> = tags_str
		.map(|s| s.split(',').map(ToString::to_string).collect())
		.unwrap_or_default();

	// Remove tag
	tags.retain(|t| t != tag);

	// Update file tags (or set to NULL if empty)
	if tags.is_empty() {
		sqlx::query("UPDATE entries SET tags = NULL WHERE e_id = ?")
			.bind(e_id)
			.execute(db)
			.await
			.db()?;
	} else {
		let tags_str = tags.join(",");
		sqlx::query("UPDATE entries SET tags = ? WHERE e_id = ?")
			.bind(&tags_str)
			.bind(e_id)
			.execute(db)
			.await
			.db()?;
	}

	Ok(tags)
}
