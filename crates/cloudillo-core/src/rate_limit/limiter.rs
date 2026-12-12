// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Rate Limit Manager
//!
//! Core rate limiting implementation using the governor crate's GCRA algorithm.
//! Supports hierarchical address levels with dual-tier (short + long term) limits.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use lru::LruCache;
use parking_lot::RwLock;
use std::num::NonZeroUsize;
use tracing::{debug, warn};

use super::api::{
	BanEntry, PenaltyReason, PowPenaltyReason, RateLimitApi, RateLimitStatus, RateLimiterStats,
};
use super::config::{EndpointCategoryConfig, PowConfig, RateLimitConfig, RateLimitTierConfig};
use super::error::{PowError, RateLimitError};
use super::extractors::AddressKey;
use super::pow::PowCounterStore;
use crate::prelude::*;
use cloudillo_types::auth_adapter::RateTier;

/// Type alias for a keyed rate limiter
type KeyedLimiter<K> = RateLimiter<K, DashMapStateStore<K>, DefaultClock>;

/// Holds both short-term and long-term limiters for an address level (or, for the
/// identity bucket, keyed by `id_tag`)
struct TierLimiters<K: Clone + Hash + Eq = AddressKey> {
	short_term: Arc<KeyedLimiter<K>>,
	long_term: Arc<KeyedLimiter<K>>,
	/// Short-term burst, advertised in `RateLimit-Policy`
	burst: u32,
}

impl<K: Clone + Hash + Eq> TierLimiters<K> {
	// SAFETY: 1 is non-zero
	const ONE: NonZeroU32 = match NonZeroU32::new(1) {
		Some(v) => v,
		None => unreachable!(),
	};

	fn new(config: &RateLimitTierConfig) -> Self {
		// Short-term: per-second with burst
		let short_quota =
			Quota::per_second(config.short_term_rps).allow_burst(config.short_term_burst);
		let short_term = Arc::new(RateLimiter::keyed(short_quota));

		// Long-term: per-hour with burst
		// Convert RPH to nanosecond period using integer math:
		// period_nanos = 3_600_000_000_000 / rph
		let period_nanos = 3_600_000_000_000_u64 / u64::from(config.long_term_rph.get());
		let long_quota = Quota::with_period(Duration::from_nanos(period_nanos))
			.unwrap_or_else(|| Quota::per_second(Self::ONE))
			.allow_burst(config.long_term_burst);
		let long_term = Arc::new(RateLimiter::keyed(long_quota));

		Self { short_term, long_term, burst: config.short_term_burst.get() }
	}

	/// Check if both short and long term limits allow the request
	fn check(&self, key: &K) -> Result<(), Duration> {
		// Check short-term first
		if let Err(not_until) = self.short_term.check_key(key) {
			return Err(not_until.wait_time_from(DefaultClock::default().now()));
		}

		// Check long-term
		if let Err(not_until) = self.long_term.check_key(key) {
			return Err(not_until.wait_time_from(DefaultClock::default().now()));
		}

		Ok(())
	}

	/// Drop keys whose buckets have refilled (indistinguishable from a fresh key).
	fn retain_recent(&self) {
		for l in [&self.short_term, &self.long_term] {
			l.retain_recent();
			l.shrink_to_fit();
		}
	}
}

/// Per-category rate limiters (one for each hierarchical level)
struct CategoryLimiters {
	ipv4_individual: TierLimiters,
	ipv4_network: TierLimiters,
	ipv6_subnet: TierLimiters,
	ipv6_provider: TierLimiters,
}

impl CategoryLimiters {
	fn new(config: &EndpointCategoryConfig) -> Self {
		Self {
			ipv4_individual: TierLimiters::new(&config.ipv4_individual),
			ipv4_network: TierLimiters::new(&config.ipv4_network),
			ipv6_subnet: TierLimiters::new(&config.ipv6_subnet),
			ipv6_provider: TierLimiters::new(&config.ipv6_provider),
		}
	}

	/// Check all applicable limits for an address
	fn check(&self, addr: &IpAddr) -> Result<(), RateLimitError> {
		let keys = AddressKey::extract_all(addr);

		for key in keys {
			let limiter = self.get_limiter_for_key(&key);
			if let Err(wait_time) = limiter.check(&key) {
				return Err(RateLimitError::RateLimited {
					level: key.level_name(),
					retry_after: wait_time,
					policy: None,
				});
			}
		}

		Ok(())
	}

	fn get_limiter_for_key(&self, key: &AddressKey) -> &TierLimiters {
		match key {
			AddressKey::Ipv4Individual(_) => &self.ipv4_individual,
			AddressKey::Ipv4Network(_) => &self.ipv4_network,
			AddressKey::Ipv6Subnet(_) => &self.ipv6_subnet,
			AddressKey::Ipv6Provider(_) => &self.ipv6_provider,
		}
	}
}

/// Penalty tracking for an address
#[derive(Debug, Clone, Default)]
struct PenaltyEntry {
	count: u32,
	last_penalty: Option<Instant>,
	reason: Option<PenaltyReason>,
}

/// Called after every ban with the banned address and the reason (`Debug` form).
pub type BanHook = Box<dyn Fn(IpAddr, &str) + Send + Sync>;

/// Main rate limit manager
pub struct RateLimitManager {
	/// Optional observer of bans (the audit trail); set once at startup
	ban_hook: OnceLock<BanHook>,
	/// Per-category limiters
	categories: HashMap<String, CategoryLimiters>,
	/// Per authenticated identity, keyed by `id_tag`. Pruned with the per-IP maps by
	/// [`RateLimitManager::retain_recent`].
	// pruned only by the daily auth cleanup task; a flood of minted identities grows
	// the map until then. Prune more often if that shows up.
	identity: TierLimiters<Box<str>>,
	/// Per API key id, one map per [`RateTier`]. Pruned with the identity bucket.
	api_key_normal: TierLimiters<i64>,
	api_key_bulk: TierLimiters<i64>,
	/// Global ban list
	bans: RwLock<LruCache<AddressKey, BanEntry>>,
	/// Penalty tracking per address
	penalties: RwLock<LruCache<AddressKey, PenaltyEntry>>,
	/// Proof-of-work counter store
	pow_store: PowCounterStore,
	/// Statistics
	total_limited: AtomicU64,
	total_bans: AtomicU64,
}

impl RateLimitManager {
	// SAFETY: These are non-zero constants
	const TEN_THOUSAND: NonZeroUsize = match NonZeroUsize::new(10_000) {
		Some(v) => v,
		None => unreachable!(),
	};
	const TWENTY_THOUSAND: NonZeroUsize = match NonZeroUsize::new(20_000) {
		Some(v) => v,
		None => unreachable!(),
	};

	/// Create a new rate limit manager
	pub fn new(config: &RateLimitConfig) -> Self {
		let mut categories = HashMap::new();

		// Initialize category limiters
		categories.insert("auth".to_string(), CategoryLimiters::new(&config.auth));
		categories.insert("authed".to_string(), CategoryLimiters::new(&config.authed));
		categories.insert("dav".to_string(), CategoryLimiters::new(&config.dav));
		categories.insert("federation".to_string(), CategoryLimiters::new(&config.federation));
		categories.insert("general".to_string(), CategoryLimiters::new(&config.general));
		categories.insert("qr_poll".to_string(), CategoryLimiters::new(&config.qr_poll));
		categories.insert("search".to_string(), CategoryLimiters::new(&config.search));
		categories.insert("websocket".to_string(), CategoryLimiters::new(&config.websocket));

		let ban_cap = NonZeroUsize::new(config.max_tracked_ips / 10).unwrap_or(Self::TEN_THOUSAND);
		let penalty_cap =
			NonZeroUsize::new(config.max_tracked_ips / 5).unwrap_or(Self::TWENTY_THOUSAND);

		Self {
			ban_hook: OnceLock::new(),
			categories,
			identity: TierLimiters::new(&config.identity),
			api_key_normal: TierLimiters::new(&config.api_key_normal),
			api_key_bulk: TierLimiters::new(&config.api_key_bulk),
			bans: RwLock::new(LruCache::new(ban_cap)),
			penalties: RwLock::new(LruCache::new(penalty_cap)),
			pow_store: PowCounterStore::new(PowConfig::default()),
			total_limited: AtomicU64::new(0),
			total_bans: AtomicU64::new(0),
		}
	}

	/// Drop refilled keys from every governor map (per-IP tiers and the identity bucket).
	pub fn retain_recent(&self) {
		for c in self.categories.values() {
			for t in [&c.ipv4_individual, &c.ipv4_network, &c.ipv6_subnet, &c.ipv6_provider] {
				t.retain_recent();
			}
		}
		self.identity.retain_recent();
		self.api_key_normal.retain_recent();
		self.api_key_bulk.retain_recent();
	}

	/// Create with custom PoW config
	pub fn with_pow_config(config: &RateLimitConfig, pow_config: PowConfig) -> Self {
		let mut manager = Self::new(config);
		manager.pow_store = PowCounterStore::new(pow_config);
		manager
	}

	/// Check if a request should be rate limited
	pub fn check(&self, addr: &IpAddr, category: &str) -> Result<(), RateLimitError> {
		// Check ban list first
		if let Some(ban) = self.check_ban(addr) {
			return Err(RateLimitError::Banned { remaining: ban.remaining_duration() });
		}

		// Check rate limits
		let cat_limiters = self
			.categories
			.get(category)
			.ok_or_else(|| RateLimitError::UnknownCategory(category.to_string()))?;

		if let Err(e) = cat_limiters.check(addr) {
			self.total_limited.fetch_add(1, Ordering::Relaxed);
			return Err(e);
		}

		Ok(())
	}

	/// Check rate limits for a request WITHOUT consulting the global ban list.
	///
	/// Behaves exactly like [`Self::check`] minus the ban gate. Used by routes
	/// that must remain reachable from a banned IP (e.g. the password-recovery
	/// flow) while still being subject to the normal per-category rate limit.
	pub fn check_skip_ban(&self, addr: &IpAddr, category: &str) -> Result<(), RateLimitError> {
		let cat_limiters = self
			.categories
			.get(category)
			.ok_or_else(|| RateLimitError::UnknownCategory(category.to_string()))?;

		if let Err(e) = cat_limiters.check(addr) {
			self.total_limited.fetch_add(1, Ordering::Relaxed);
			return Err(e);
		}

		Ok(())
	}

	/// Check the per-identity bucket for an authenticated, non-anonymous caller.
	///
	/// Keyed by `id_tag` alone, so one person gets one bucket on this node however
	/// many tenants they visit. No ban gate: bans are per address.
	pub fn check_identity(&self, id_tag: &str) -> Result<(), RateLimitError> {
		if let Err(retry_after) = self.identity.check(&Box::from(id_tag)) {
			self.total_limited.fetch_add(1, Ordering::Relaxed);
			return Err(RateLimitError::RateLimited {
				level: "identity",
				retry_after,
				policy: None,
			});
		}
		Ok(())
	}

	/// Check the per-key bucket of an API-key caller at its tier. Replaces the per-IP
	/// `authed` and the identity buckets for key traffic; the IP ban is checked
	/// separately ([`Self::check_ban_only`]). A 429 carries the tier's burst as
	/// `RateLimit-Policy`.
	pub fn check_api_key(&self, key_id: i64, tier: RateTier) -> Result<(), RateLimitError> {
		let limiters = match tier {
			RateTier::Normal => &self.api_key_normal,
			RateTier::Bulk => &self.api_key_bulk,
		};
		if let Err(retry_after) = limiters.check(&key_id) {
			self.total_limited.fetch_add(1, Ordering::Relaxed);
			return Err(RateLimitError::RateLimited {
				level: "api_key",
				retry_after,
				policy: Some(limiters.burst),
			});
		}
		Ok(())
	}

	/// The global ban gate alone, without any rate bucket.
	pub fn check_ban_only(&self, addr: &IpAddr) -> Result<(), RateLimitError> {
		match self.check_ban(addr) {
			Some(ban) => Err(RateLimitError::Banned { remaining: ban.remaining_duration() }),
			None => Ok(()),
		}
	}

	/// Check if address is banned
	fn check_ban(&self, addr: &IpAddr) -> Option<BanEntry> {
		let keys = AddressKey::extract_all(addr);
		let mut bans = self.bans.write();

		for key in keys {
			if let Some(ban) = bans.get(&key) {
				if ban.is_expired() {
					bans.pop(&key);
				} else {
					return Some(ban.clone());
				}
			}
		}

		None
	}

	/// Record a penalty for an address
	fn record_penalty(&self, addr: &IpAddr, reason: PenaltyReason, amount: u32) {
		let key = AddressKey::from_ip_individual(addr);
		let mut penalties = self.penalties.write();

		let entry = penalties.get_or_insert_mut(key.clone(), PenaltyEntry::default);
		entry.count = entry.count.saturating_add(amount);
		entry.last_penalty = Some(Instant::now());
		entry.reason = Some(reason);

		// Check for auto-ban
		if entry.count >= reason.failures_to_ban() {
			drop(penalties);
			if let Err(e) = self.ban(addr, reason.ban_duration(), reason) {
				warn!("Failed to auto-ban address: {}", e);
			}
		}
	}
}

impl RateLimitManager {
	/// Install the ban observer. Only the first call takes effect.
	pub fn set_ban_hook(&self, hook: BanHook) {
		if self.ban_hook.set(hook).is_err() {
			warn!("Rate limiter ban hook already set; ignoring");
		}
	}
}

impl Default for RateLimitManager {
	fn default() -> Self {
		Self::new(&RateLimitConfig::default())
	}
}

impl RateLimitApi for RateLimitManager {
	fn get_status(
		&self,
		addr: &IpAddr,
		category: &str,
	) -> ClResult<Vec<(AddressKey, RateLimitStatus)>> {
		let _cat_limiters = self.categories.get(category).ok_or(Error::NotFound)?;

		let keys = AddressKey::extract_all(addr);
		let bans = self.bans.read();

		let statuses = keys
			.into_iter()
			.map(|key| {
				let is_banned = bans.peek(&key).is_some_and(|b| !b.is_expired());
				let ban_expires = bans.peek(&key).and_then(|b| {
					if b.is_expired() {
						None
					} else {
						Some(
							b.expires_at
								.unwrap_or_else(|| Instant::now() + Duration::from_hours(24 * 365)),
						)
					}
				});

				let status = RateLimitStatus {
					is_limited: false, // Would need to check governor state
					remaining: None,
					reset_at: None,
					quota: 0,
					is_banned,
					ban_expires_at: ban_expires,
				};

				(key, status)
			})
			.collect();

		Ok(statuses)
	}

	fn penalize(&self, addr: &IpAddr, reason: PenaltyReason, amount: u32) -> ClResult<()> {
		debug!("Penalizing {:?} for {:?} (amount: {})", addr, reason, amount);
		self.record_penalty(addr, reason, amount);
		Ok(())
	}

	fn grant(&self, addr: &IpAddr, amount: u32) -> ClResult<()> {
		let key = AddressKey::from_ip_individual(addr);
		let mut penalties = self.penalties.write();

		if let Some(entry) = penalties.get_mut(&key) {
			entry.count = entry.count.saturating_sub(amount);
			if entry.count == 0 {
				penalties.pop(&key);
			}
		}

		Ok(())
	}

	fn reset(&self, addr: &IpAddr) -> ClResult<()> {
		let keys = AddressKey::extract_all(addr);

		// Clear penalties
		let mut penalties = self.penalties.write();
		for key in &keys {
			penalties.pop(key);
		}
		drop(penalties);

		// Clear bans
		let mut bans = self.bans.write();
		for key in &keys {
			bans.pop(key);
		}

		// Clear PoW counters
		self.pow_store.decrement(addr, u32::MAX);

		Ok(())
	}

	fn ban(&self, addr: &IpAddr, duration: Duration, reason: PenaltyReason) -> ClResult<()> {
		let keys = AddressKey::extract_all(addr);
		let now = Instant::now();
		let expires_at = Some(now + duration);

		let mut bans = self.bans.write();
		for key in keys {
			let entry = BanEntry { key: key.clone(), reason, created_at: now, expires_at };
			bans.put(key, entry);
		}

		drop(bans);
		self.total_bans.fetch_add(1, Ordering::Relaxed);
		debug!("Banned {:?} for {:?} due to {:?}", addr, duration, reason);
		if let Some(hook) = self.ban_hook.get() {
			hook(*addr, &format!("{:?}", reason));
		}

		Ok(())
	}

	fn unban(&self, addr: &IpAddr) -> ClResult<()> {
		let keys = AddressKey::extract_all(addr);
		let mut bans = self.bans.write();

		for key in keys {
			bans.pop(&key);
		}

		Ok(())
	}

	fn is_banned(&self, addr: &IpAddr) -> bool {
		self.check_ban(addr).is_some()
	}

	fn list_bans(&self) -> Vec<BanEntry> {
		self.bans
			.read()
			.iter()
			.filter(|(_, b)| !b.is_expired())
			.map(|(_, b)| b.clone())
			.collect()
	}

	fn stats(&self) -> RateLimiterStats {
		// Count tracked addresses across all categories
		let tracked = self
			.categories
			.values()
			.map(|c| {
				c.ipv4_individual.short_term.len()
					+ c.ipv4_network.short_term.len()
					+ c.ipv6_subnet.short_term.len()
					+ c.ipv6_provider.short_term.len()
			})
			.sum();

		RateLimiterStats {
			tracked_addresses: tracked,
			active_bans: self.bans.read().len(),
			total_requests_limited: self.total_limited.load(Ordering::Relaxed),
			total_bans_issued: self.total_bans.load(Ordering::Relaxed),
			pow_individual_entries: self.pow_store.individual_count(),
			pow_network_entries: self.pow_store.network_count(),
		}
	}

	fn get_pow_requirement(&self, addr: &IpAddr) -> u32 {
		self.pow_store.get_requirement(addr)
	}

	fn increment_pow_counter(&self, addr: &IpAddr, reason: PowPenaltyReason) -> ClResult<()> {
		self.pow_store.increment(addr, reason);
		Ok(())
	}

	fn decrement_pow_counter(&self, addr: &IpAddr, amount: u32) -> ClResult<()> {
		self.pow_store.decrement(addr, amount);
		Ok(())
	}

	fn verify_pow(&self, addr: &IpAddr, token: &str) -> Result<(), PowError> {
		self.pow_store.verify(addr, token)
	}
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
	use super::*;
	use std::net::Ipv4Addr;

	#[test]
	fn test_rate_limit_manager_creation() {
		let manager = RateLimitManager::default();
		assert!(manager.categories.contains_key("auth"));
		assert!(manager.categories.contains_key("federation"));
		assert!(manager.categories.contains_key("general"));
		// A `RateLimitLayer` naming a missing bucket 500s every request; `/api/search`
		// names this one.
		assert!(manager.categories.contains_key("search"));
		// `/api/auth/login/qr/{sessionId}` names this one.
		assert!(manager.categories.contains_key("qr_poll"));
		assert!(manager.categories.contains_key("websocket"));
		// `RateLimitLayer::per_identity` names this one for authenticated requests.
		assert!(manager.categories.contains_key("authed"));
	}

	#[test]
	fn test_identity_bucket_is_per_id_tag() {
		let config = RateLimitConfig {
			identity: RateLimitTierConfig::new(1, 2, 1000, 100),
			..RateLimitConfig::default()
		};
		let manager = RateLimitManager::new(&config);

		assert!(manager.check_identity("alice.example").is_ok());
		assert!(manager.check_identity("alice.example").is_ok());
		let err = manager.check_identity("alice.example").unwrap_err();
		assert!(matches!(err, RateLimitError::RateLimited { level: "identity", .. }));
		// Another identity has its own bucket
		assert!(manager.check_identity("bob.example").is_ok());
	}

	#[test]
	fn test_api_key_buckets_are_per_key() {
		let config = RateLimitConfig {
			api_key_normal: RateLimitTierConfig::new(1, 2, 1000, 100),
			..RateLimitConfig::default()
		};
		let manager = RateLimitManager::new(&config);

		assert!(manager.check_api_key(7, RateTier::Normal).is_ok());
		assert!(manager.check_api_key(7, RateTier::Normal).is_ok());
		let err = manager.check_api_key(7, RateTier::Normal).unwrap_err();
		assert!(matches!(
			err,
			RateLimitError::RateLimited { level: "api_key", policy: Some(2), .. }
		));
		// Another key has its own bucket
		assert!(manager.check_api_key(8, RateTier::Normal).is_ok());
		// ...and key traffic never drains the identity bucket
		assert!(manager.check_identity("alice.example").is_ok());
	}

	#[test]
	fn test_api_key_bulk_allows_more_than_normal() {
		let config = RateLimitConfig {
			api_key_normal: RateLimitTierConfig::new(1, 2, 1000, 100),
			api_key_bulk: RateLimitTierConfig::new(1, 5, 1000, 100),
			..RateLimitConfig::default()
		};
		let manager = RateLimitManager::new(&config);
		let passed = |tier| (0..10).take_while(|_| manager.check_api_key(1, tier).is_ok()).count();
		let normal = passed(RateTier::Normal);
		// Same key id at the other tier: the tiers are separate maps
		let bulk = passed(RateTier::Bulk);
		assert_eq!((normal, bulk), (2, 5));
	}

	#[test]
	fn test_rate_limit_check() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		// First few requests should pass
		for _ in 0..5 {
			assert!(manager.check(&ip, "general").is_ok());
		}
	}

	#[test]
	fn test_unknown_category() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		let result = manager.check(&ip, "nonexistent");
		assert!(matches!(result, Err(RateLimitError::UnknownCategory(_))));
	}

	#[test]
	fn test_ban_functionality() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		assert!(!manager.is_banned(&ip));

		manager.ban(&ip, Duration::from_mins(1), PenaltyReason::AuthFailure).unwrap();
		assert!(manager.is_banned(&ip));

		let result = manager.check(&ip, "general");
		assert!(matches!(result, Err(RateLimitError::Banned { .. })));

		manager.unban(&ip).unwrap();
		assert!(!manager.is_banned(&ip));
	}

	#[test]
	fn ban_hook_sees_every_ban() {
		let manager = RateLimitManager::default();
		let seen = Arc::new(parking_lot::Mutex::new(Vec::<(IpAddr, String)>::new()));
		let sink = seen.clone();
		manager.set_ban_hook(Box::new(move |ip, reason| sink.lock().push((ip, reason.into()))));
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 101));

		manager.ban(&ip, Duration::from_mins(1), PenaltyReason::AuthFailure).unwrap();
		assert_eq!(*seen.lock(), vec![(ip, "AuthFailure".to_string())]);
	}

	#[test]
	fn test_penalty_auto_ban() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		// AuthFailure requires 20 failures for auto-ban
		for _ in 0..19 {
			manager.penalize(&ip, PenaltyReason::AuthFailure, 1).unwrap();
			assert!(!manager.is_banned(&ip));
		}

		// 20th failure should trigger auto-ban
		manager.penalize(&ip, PenaltyReason::AuthFailure, 1).unwrap();
		assert!(manager.is_banned(&ip));
	}

	#[test]
	fn test_pow_integration() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		// Initially no PoW required
		assert_eq!(manager.get_pow_requirement(&ip), 0);
		assert!(manager.verify_pow(&ip, "any_token").is_ok());

		// Increment counter
		manager
			.increment_pow_counter(&ip, PowPenaltyReason::ConnSignatureFailure)
			.unwrap();
		assert_eq!(manager.get_pow_requirement(&ip), 1);

		// Now need PoW
		assert!(manager.verify_pow(&ip, "any_token").is_err());
		assert!(manager.verify_pow(&ip, "any_tokenA").is_ok());
	}

	#[test]
	fn test_stats() {
		let manager = RateLimitManager::default();
		let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

		let stats = manager.stats();
		assert_eq!(stats.active_bans, 0);
		assert_eq!(stats.total_bans_issued, 0);

		manager.ban(&ip, Duration::from_mins(1), PenaltyReason::AuthFailure).unwrap();

		let stats = manager.stats();
		assert!(stats.active_bans > 0);
		assert_eq!(stats.total_bans_issued, 1);
	}
}

// vim: ts=4
