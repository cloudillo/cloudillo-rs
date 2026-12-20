// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Hands the `cache.*` settings to the document store adapters.
//!
//! The adapters are built before the settings service exists, so the limits reach them
//! here: once at startup and again after every change.

use cloudillo_types::types::{CacheLimits, SHARED_TN};

use crate::prelude::*;

/// Held from read to store. Two settings changed at once would otherwise let the request
/// that read first store its stale half last.
static APPLY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Read the cache settings and set them on both adapters.
pub async fn apply(app: &App) {
	let _guard = APPLY.lock().await;
	let limits = read(app).await.unwrap_or_else(|e| {
		warn!("Cannot read the cache settings, using the default limits: {}", e);
		CacheLimits::default()
	});
	app.crdt_adapter.set_cache_limits(limits);
	app.rtdb_adapter.set_cache_limits(limits);
}

async fn read(app: &App) -> ClResult<CacheLimits> {
	let mb = app.settings.get_int(SHARED_TN, "cache.db_file_mb").await?;
	let minutes = app.settings.get_int(SHARED_TN, "cache.idle_minutes").await?;
	to_limits(mb, minutes)
}

fn to_limits(mb: i64, minutes: i64) -> ClResult<CacheLimits> {
	let out_of_range = || Error::ValidationError("cache setting out of range".into());
	let mb = usize::try_from(mb).map_err(|_| out_of_range())?;
	let minutes = u64::try_from(minutes).map_err(|_| out_of_range())?;
	Ok(CacheLimits {
		db_file_bytes: mb.checked_mul(1024 * 1024).ok_or_else(out_of_range)?,
		idle_secs: minutes.checked_mul(60).ok_or_else(out_of_range)?,
	})
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn converts_megabytes_and_minutes() {
		assert!(matches!(
			to_limits(8, 10),
			Ok(CacheLimits { db_file_bytes: 8_388_608, idle_secs: 600 })
		));
		assert!(to_limits(-1, 10).is_err());
		assert!(to_limits(8, i64::MAX).is_err());
	}
}

// vim: ts=4
