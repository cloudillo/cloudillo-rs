// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Server memory status: how much is left, and what Cloudillo is using it for.
//!
//! A figure that could not be read is absent from the response, never 0.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::{Arc, LazyLock};

use axum::{Json, extract::State, http::StatusCode};
use cloudillo_action::KeyFetchCache;
use cloudillo_core::DirCache;
use cloudillo_file::ContainerCache;
use cloudillo_types::meta_adapter::{ListTenantsMetaOptions, TenantListMeta};
use cloudillo_types::types::{ApiResponse, ApiTime, CacheUsage};
use serde::Serialize;

use crate::prelude::*;

/// When this process started; `AppBuilder::build()` forces it.
pub(crate) static STARTED_AT: LazyLock<Timestamp> = LazyLock::new(Timestamp::now);

/// Estimated bytes per entry of the small in-memory caches.
const SMALL_ENTRY_BYTES: usize = 512;
/// Estimated bytes per cached zip directory entry (see `ContainerCache`).
const ZIP_ENTRY_BYTES: usize = 100;
const TOP_ACCOUNTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CapacityKind {
	Machine,
	Container,
}

/// The memory limit that binds first, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Capacity {
	pub kind: CapacityKind,
	pub bytes: u64,
	pub available: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
	Ok,
	Low,
	Critical,
}

#[derive(Debug, Serialize)]
pub struct DocCache {
	pub bytes: u64,
	/// Open database files.
	pub files: usize,
}

#[derive(Debug, Serialize)]
pub struct OpenDocs {
	pub bytes: u64,
	pub count: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopAccount {
	pub id_tag: Box<str>,
	pub name: Box<str>,
	pub cache_bytes: u64,
	pub open_docs: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryStatus {
	pub started_at: ApiTime,
	/// Resident memory of this process, in bytes.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub total: Option<u64>,
	/// Highest `total` since the process started.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub peak: Option<u64>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub capacity: Option<Capacity>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub status: Option<Status>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub doc_cache: Option<DocCache>,
	pub open_docs: OpenDocs,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub main_db: Option<u64>,
	pub small_caches: u64,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub top_accounts: Option<Vec<TopAccount>>,
}

/// Value in bytes of a `Key:   123 kB` line, as in `/proc/self/status` and `/proc/meminfo`.
fn parse_kb(text: &str, key: &str) -> Option<u64> {
	let value = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))?;
	value.split_whitespace().next()?.parse::<u64>().ok()?.checked_mul(1024)
}

fn parse_machine(meminfo: &str) -> Option<Capacity> {
	Some(Capacity {
		kind: CapacityKind::Machine,
		bytes: parse_kb(meminfo, "MemTotal")?,
		available: parse_kb(meminfo, "MemAvailable")?,
	})
}

/// Path of the process's v2 cgroup, from `/proc/self/cgroup`.
fn parse_cgroup_path(text: &str) -> Option<&str> {
	text.lines().find_map(|l| l.strip_prefix("0::"))
}

/// `None` when there is no limit (`memory.max` is `max`) or a file does not parse.
fn parse_container(max: &str, current: &str, stat: &str) -> Option<Capacity> {
	let bytes = max.trim().parse::<u64>().ok()?;
	let current = current.trim().parse::<u64>().ok()?;
	let read = |key: &str| {
		let value = stat.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))?;
		value.trim().parse::<u64>().ok()
	};
	// Memory the kernel can reclaim does not count as used: page cache and reclaimable slab,
	// matching what `MemAvailable` credits for the machine.
	let reclaimable = read("inactive_file")? + read("active_file")? + read("slab_reclaimable")?;
	let available = bytes.saturating_sub(current.saturating_sub(reclaimable));
	Some(Capacity { kind: CapacityKind::Container, bytes, available })
}

/// The one with the lower available share: a container with room can sit on a full machine.
fn tighter(machine: Option<Capacity>, container: Option<Capacity>) -> Option<Capacity> {
	let (Some(m), Some(c)) = (machine, container) else {
		return machine.or(container);
	};
	let container_share = u128::from(c.available) * u128::from(m.bytes);
	let machine_share = u128::from(m.available) * u128::from(c.bytes);
	Some(if container_share < machine_share { c } else { m })
}

/// More than 20% available is `Ok`, 10% to 20% is `Low`, under 10% is `Critical`.
fn status_of(capacity: Capacity) -> Status {
	let (available, bytes) = (u128::from(capacity.available), u128::from(capacity.bytes));
	if available * 5 > bytes {
		Status::Ok
	} else if available * 10 >= bytes {
		Status::Low
	} else {
		Status::Critical
	}
}

/// The accounts using the most, by cache plus open-document bytes. Usage of a tenant missing
/// from `tenants` is left out: there is no name to show for it.
fn top_accounts(
	usage: &[CacheUsage],
	open: &HashMap<TnId, (usize, u64)>,
	tenants: Vec<TenantListMeta>,
) -> Vec<TopAccount> {
	let mut cache: HashMap<TnId, u64> = HashMap::new();
	for u in usage {
		if let Some(tn_id) = u.tn_id {
			*cache.entry(tn_id).or_default() += u.bytes;
		}
	}
	let mut accounts: Vec<(u64, TopAccount)> = tenants
		.into_iter()
		.filter_map(|t| {
			let cache_bytes = cache.get(&t.tn_id).copied().unwrap_or(0);
			let (open_docs, open_bytes) = open.get(&t.tn_id).copied().unwrap_or((0, 0));
			(cache_bytes > 0 || open_docs > 0).then(|| {
				let account = TopAccount { id_tag: t.id_tag, name: t.name, cache_bytes, open_docs };
				(cache_bytes + open_bytes, account)
			})
		})
		.collect();
	accounts.sort_by_key(|(bytes, _)| Reverse(*bytes));
	accounts.truncate(TOP_ACCOUNTS);
	accounts.into_iter().map(|(_, account)| account).collect()
}

/// A missing file is expected (not Linux, no cgroup v2, root cgroup), so it is not logged.
async fn read_file(path: &str) -> Option<String> {
	match tokio::fs::read_to_string(path).await {
		Ok(text) => Some(text),
		Err(e) if e.kind() == ErrorKind::NotFound => None,
		Err(e) => {
			warn!("Memory status: cannot read {}: {}", path, e);
			None
		}
	}
}

// cgroup v2 and the process's own group only. A v1 host, or a limit set on a parent
// group, falls back to the machine's figures; walk up the path if that matters.
async fn read_container() -> Option<Capacity> {
	let cgroup = read_file("/proc/self/cgroup").await?;
	let dir = format!("/sys/fs/cgroup{}", parse_cgroup_path(&cgroup)?.trim_end_matches('/'));
	let max = read_file(&format!("{dir}/memory.max")).await?;
	let current = read_file(&format!("{dir}/memory.current")).await?;
	let stat = read_file(&format!("{dir}/memory.stat")).await?;
	parse_container(&max, &current, &stat)
}

/// Every open document database file; `None` if either adapter fails, as a partial sum would
/// mislead.
async fn read_cache_usage(app: &App) -> Option<Vec<CacheUsage>> {
	let usage = async {
		let mut usage = app.crdt_adapter.cache_usage().await?;
		usage.extend(app.rtdb_adapter.cache_usage().await?);
		ClResult::Ok(usage)
	};
	usage
		.await
		.inspect_err(|e| warn!("Memory status: cannot read database cache usage: {}", e))
		.ok()
}

fn small_caches(app: &App) -> u64 {
	// The extensions are registered in `AppBuilder::build()`, so the lookups do not fail.
	let entries = app.proxy_tokens.len()
		+ app.profile_me.len()
		+ app.ext::<DirCache>().map_or(0, DirCache::len)
		+ app.ext::<Arc<KeyFetchCache>>().map_or(0, |c| c.len());
	let zip_entries = app.ext::<Arc<ContainerCache>>().map_or(0, |c| c.entry_count());
	(entries * SMALL_ENTRY_BYTES + zip_entries * ZIP_ENTRY_BYTES) as u64
}

/// GET /api/admin/memory — memory left on the server, and what Cloudillo uses, all tenants
#[axum::debug_handler]
pub async fn get_memory_status(
	State(app): State<App>,
) -> ClResult<(StatusCode, Json<ApiResponse<MemoryStatus>>)> {
	let process = read_file("/proc/self/status").await.unwrap_or_default();
	let meminfo = read_file("/proc/meminfo").await.unwrap_or_default();
	let capacity = tighter(parse_machine(&meminfo), read_container().await);

	let usage = read_cache_usage(&app).await;
	let open = cloudillo_crdt::open_doc_usage().await;
	let tenants = app
		.meta_adapter
		.list_tenants(&ListTenantsMetaOptions::default())
		.await
		.inspect_err(|e| warn!("Memory status: cannot list tenants: {}", e))
		.ok();

	let status = MemoryStatus {
		started_at: ApiTime::from(*STARTED_AT),
		total: parse_kb(&process, "VmRSS"),
		peak: parse_kb(&process, "VmHWM"),
		capacity,
		status: capacity.map(status_of),
		doc_cache: usage
			.as_ref()
			.map(|u| DocCache { bytes: u.iter().map(|f| f.bytes).sum(), files: u.len() }),
		open_docs: OpenDocs {
			bytes: open.values().map(|(_, bytes)| bytes).sum(),
			count: open.values().map(|(count, _)| count).sum(),
		},
		// Both or nothing: a partial sum would mislead.
		main_db: app
			.auth_adapter
			.page_cache_estimate()
			.zip(app.meta_adapter.page_cache_estimate())
			.map(|(auth, meta)| auth + meta),
		small_caches: small_caches(&app),
		top_accounts: usage.zip(tenants).map(|(u, t)| top_accounts(&u, &open, t)),
	};
	Ok((StatusCode::OK, Json(ApiResponse::new(status))))
}

#[cfg(test)]
mod tests {
	use super::*;
	use cloudillo_types::meta_adapter::ProfileType;

	fn machine(bytes: u64, available: u64) -> Capacity {
		Capacity { kind: CapacityKind::Machine, bytes, available }
	}

	fn container(bytes: u64, available: u64) -> Capacity {
		Capacity { kind: CapacityKind::Container, bytes, available }
	}

	#[test]
	fn parses_proc_files() {
		let status = "Name:\tcloudillo\nVmHWM:\t    2048 kB\nVmRSS:\t    1024 kB\n";
		assert_eq!(parse_kb(status, "VmRSS"), Some(1024 * 1024));
		assert_eq!(parse_kb(status, "VmHWM"), Some(2048 * 1024));
		assert_eq!(parse_kb(status, "VmSwap"), None);
		assert_eq!(parse_kb("VmRSS:\tjunk kB\n", "VmRSS"), None);

		let meminfo = "MemTotal:       100 kB\nMemFree:         10 kB\nMemAvailable:    40 kB\n";
		assert_eq!(parse_machine(meminfo), Some(machine(100 * 1024, 40 * 1024)));
		assert_eq!(parse_machine(""), None);
	}

	#[test]
	fn parses_cgroup_files() {
		assert_eq!(parse_cgroup_path("1:cpu:/x\n0::/a.service\n"), Some("/a.service"));
		assert_eq!(parse_cgroup_path("0::/\n"), Some("/"));
		assert_eq!(parse_cgroup_path("4:memory:/docker/x\n"), None);

		let stat = "anon 500\ninactive_file 200\nactive_file 50\nslab_reclaimable 30\n";
		assert_eq!(parse_container("1000\n", "700\n", stat), Some(container(1000, 580)));
		// Over the limit for a moment: floored at 0.
		assert_eq!(parse_container("1000\n", "1300\n", stat), Some(container(1000, 0)));
		assert_eq!(parse_container("max\n", "700\n", stat), None);
	}

	#[test]
	fn capacity_is_the_tighter_limit() {
		let (m, c) = (machine(1000, 500), container(100, 20));
		assert_eq!(tighter(Some(m), Some(c)), Some(c));
		// A container with room on a full machine.
		let full = machine(1000, 50);
		assert_eq!(tighter(Some(full), Some(c)), Some(full));
		assert_eq!(tighter(Some(m), None), Some(m));
		assert_eq!(tighter(None, None), None);
	}

	#[test]
	fn status_boundaries() {
		assert_eq!(status_of(machine(1000, 201)), Status::Ok);
		assert_eq!(status_of(machine(1000, 200)), Status::Low);
		assert_eq!(status_of(machine(1000, 100)), Status::Low);
		assert_eq!(status_of(machine(1000, 99)), Status::Critical);
	}

	#[test]
	fn top_accounts_merges_sorts_and_cuts() {
		let tenants = (1..=8)
			.map(|id| TenantListMeta {
				tn_id: TnId(id),
				id_tag: format!("t{id}").into(),
				name: format!("T{id}").into(),
				typ: ProfileType::Person,
				profile_pic: None,
				created_at: ApiTime(0),
			})
			.collect();
		// Tenants 1-6 have a cache; 1 has a second file, 7 only an open document, 8 nothing.
		let mut usage: Vec<CacheUsage> = (1..=6)
			.map(|id| CacheUsage { tn_id: Some(TnId(id)), bytes: u64::from(id) })
			.collect();
		usage.push(CacheUsage { tn_id: Some(TnId(1)), bytes: 100 });
		// Neither a shared file nor an unknown tenant can be named.
		usage.push(CacheUsage { tn_id: None, bytes: 9000 });
		usage.push(CacheUsage { tn_id: Some(TnId(99)), bytes: 9000 });
		let open = HashMap::from([(TnId(7), (2, 500))]);

		let top = top_accounts(&usage, &open, tenants);
		let ids: Vec<&str> = top.iter().map(|a| &*a.id_tag).collect();
		assert_eq!(ids, ["t7", "t1", "t6", "t5", "t4"]);
		assert_eq!(top.first().map(|a| (a.cache_bytes, a.open_docs)), Some((0, 2)));
		assert_eq!(top.get(1).map(|a| (a.cache_bytes, a.open_docs)), Some((101, 0)));
	}
}

// vim: ts=4
