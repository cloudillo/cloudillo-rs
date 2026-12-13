// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! The tenant owner's private action state (stars), keyed `(tn_id, action_id)`

use std::collections::HashMap;

use sqlx::SqlitePool;

use crate::utils::Db;
use cloudillo_types::meta_adapter::ActionUserData;
use cloudillo_types::prelude::*;

/// Set or clear the owner's star on an action. `Value(true)` stars and stamps `starred_at`;
/// `Value(false)`/`Null` delete the row; `Undefined` changes nothing. The action need not be
/// stored here: listings pick the star up once a copy arrives. A write to `@<a_id>` needs a
/// stored unpublished row (a draft); anything else is `NotFound`, since no listing reads it.
pub(crate) async fn update(
	db: &SqlitePool,
	tn_id: TnId,
	action_id: &str,
	starred: Patch<bool>,
) -> ClResult<ActionUserData> {
	let draft_a_id = match action_id.strip_prefix('@') {
		Some(a_id) => Some(a_id.parse::<i64>().map_err(|_| Error::NotFound)?),
		None => None,
	};
	match starred {
		Patch::Undefined => {
			let starred: Option<Option<i64>> = sqlx::query_scalar(
				"SELECT starred FROM action_user_data WHERE tn_id = ? AND action_id = ?",
			)
			.bind(tn_id.0)
			.bind(action_id)
			.fetch_optional(db)
			.await
			.db()?;
			Ok(ActionUserData { starred: starred.flatten().unwrap_or(0) != 0 })
		}
		Patch::Value(true) => {
			// One statement, so the draft check and the insert cannot race a publish.
			let guard = if draft_a_id.is_some() {
				"WHERE EXISTS (SELECT 1 FROM actions WHERE tn_id = ?1 AND a_id = ?3 \
				 AND action_id IS NULL)"
			} else {
				"WHERE 1"
			};
			let sql = format!(
				"INSERT INTO action_user_data (tn_id, action_id, starred, starred_at) \
				 SELECT ?1, ?2, 1, unixepoch() {guard} \
				 ON CONFLICT (tn_id, action_id) DO UPDATE SET \
				 starred = 1, starred_at = excluded.starred_at"
			);
			let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(tn_id.0).bind(action_id);
			if let Some(a_id) = draft_a_id {
				query = query.bind(a_id);
			}
			let res = query.execute(db).await.db()?;
			if res.rows_affected() == 0 {
				return Err(Error::NotFound);
			}
			Ok(ActionUserData { starred: true })
		}
		Patch::Value(false) | Patch::Null => {
			if let Some(a_id) = draft_a_id {
				let draft: bool = sqlx::query_scalar(
					"SELECT EXISTS (SELECT 1 FROM actions WHERE tn_id = ? AND a_id = ? \
					 AND action_id IS NULL)",
				)
				.bind(tn_id.0)
				.bind(a_id)
				.fetch_one(db)
				.await
				.db()?;
				if !draft {
					return Err(Error::NotFound);
				}
			}
			sqlx::query("DELETE FROM action_user_data WHERE tn_id = ? AND action_id = ?")
				.bind(tn_id.0)
				.bind(action_id)
				.execute(db)
				.await
				.db()?;
			Ok(ActionUserData { starred: false })
		}
	}
}

/// The owner's data for each of `action_ids` that has a row; ids without one are absent.
pub(crate) async fn get_many(
	db: &SqlitePool,
	tn_id: TnId,
	action_ids: &[&str],
) -> ClResult<HashMap<Box<str>, ActionUserData>> {
	if action_ids.is_empty() {
		return Ok(HashMap::new());
	}
	let mut query =
		sqlx::QueryBuilder::new("SELECT action_id, starred FROM action_user_data WHERE tn_id = ");
	query.push_bind(tn_id.0);
	query.push(" AND action_id IN ");
	query = crate::utils::push_in(query, action_ids);
	let rows: Vec<(String, Option<i64>)> = query.build_query_as().fetch_all(db).await.db()?;
	Ok(rows
		.into_iter()
		.map(|(id, starred)| (id.into(), ActionUserData { starred: starred == Some(1) }))
		.collect())
}
