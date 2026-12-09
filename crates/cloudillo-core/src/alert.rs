// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! E-mail security alerts. [`crate::audit::record`] hands every stored event to [`notify`];
//! the alerted ones are mailed to `audit.alert_email` (Global, empty = off) through
//! [`crate::ScheduleEmailFn`] with the `security_alert` template.
//!
//! Alerted: `security.ban`; `auth.login` failures once one actor reaches
//! [`LOGIN_FAIL_THRESHOLD`] within [`WINDOW`] (fed by [`login_failed`] for every failure, not
//! from the gated audit rows); `admin.tenant.mfa_reset`, `admin.tenant.suspend`,
//! `admin.tenant.purge`; `admin.settings.change` of a global setting (`tn_id` None);
//! `admin.backup` `fail`. At most one mail per (event, tenant, setting key or actor) per
//! [`WINDOW`]; failed logins throttle per tenant, whichever actor tripped them. A change of
//! `audit.alert_email` is mailed to the previous address too, and is never throttled.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::prelude::*;
use crate::{ScheduleEmailFn, ScheduleEmailParams};
use cloudillo_types::auth_adapter::{AuditCategory, AuditEvent};
use cloudillo_types::types::SHARED_TN;

/// Failed-login counting window and per-key mail throttle.
const WINDOW: Duration = Duration::from_mins(15);
const LOGIN_FAIL_THRESHOLD: u64 = 5;
/// Cap on (tenant, actor) failure windows held at once.
const MAX_TRACKED_ACTORS: usize = 10_000;
pub const ALERT_EMAIL_SETTING: &str = "audit.alert_email";

fn alerted(ev: &AuditEvent) -> bool {
	match &*ev.event {
		"security.ban"
		| "admin.tenant.mfa_reset"
		| "admin.tenant.suspend"
		| "admin.tenant.purge" => true,
		"admin.settings.change" => ev.tn_id.is_none(),
		"admin.backup" => &*ev.outcome == "fail",
		_ => false,
	}
}

// In-process counters, reset on restart and not shared across nodes; persist them
// in the auth db if alerts must survive restarts.
struct AlertState {
	/// Per (tenant, actor): failures in the window.
	fails: WindowCounter,
	/// Per throttle key (see [`throttle_key`]): when the last mail was queued.
	last_sent: HashMap<String, Instant>,
}

/// Event, tenant and the settings key (or else the actor), so distinct settings each alert.
/// Failed logins: tenant only, so a spray over many usernames mails once. `None` (a change
/// of the alert address, carrying `prevAlertEmail`) is never throttled.
fn throttle_key(ev: &AuditEvent) -> Option<String> {
	let detail = |k| ev.details.as_ref().and_then(|d| d.get(k)).and_then(serde_json::Value::as_str);
	if detail("prevAlertEmail").is_some() {
		return None;
	}
	let tn = ev.tn_id.map(|t| t.0);
	if &*ev.event == "auth.login" {
		return Some(format!("auth.login.fail:{tn:?}"));
	}
	let subject = detail("key").or(ev.actor.as_deref()).unwrap_or_default();
	Some(format!("{}:{tn:?}:{subject}", ev.event))
}

impl Default for AlertState {
	fn default() -> Self {
		Self { fails: WindowCounter::new(WINDOW), last_sent: HashMap::new() }
	}
}

impl AlertState {
	/// Whether `ev` should be mailed now (alerted, and its throttle key not sent recently).
	fn decide(&mut self, ev: &AuditEvent, now: Instant) -> bool {
		alerted(ev) && self.unthrottled(ev, now)
	}

	/// Count one failed login; `Some(failures)` once the actor reaches the threshold and the
	/// alert is not throttled.
	fn login_failed(&mut self, ev: &AuditEvent, now: Instant) -> Option<u64> {
		let key =
			format!("{:?}:{}", ev.tn_id.map(|t| t.0), ev.actor.as_deref().unwrap_or_default());
		// With no limit, `Err` only means the tracker is full: a spray that size is itself
		// alert-worthy, and `unthrottled` caps the mails.
		let count = match self.fails.hit_at(&key, usize::MAX, now) {
			Ok(n) => n as u64,
			Err(_) => LOGIN_FAIL_THRESHOLD,
		};
		if count < LOGIN_FAIL_THRESHOLD {
			return None;
		}
		self.fails.clear(&key);
		self.unthrottled(ev, now).then_some(count)
	}

	/// Undo the throttle mark of `ev` after its mail failed to queue, so the next one sends.
	fn release(&mut self, ev: &AuditEvent) {
		if let Some(key) = throttle_key(ev) {
			self.last_sent.remove(&key);
		}
	}

	fn unthrottled(&mut self, ev: &AuditEvent, now: Instant) -> bool {
		self.last_sent.retain(|_, t| now.duration_since(*t) < WINDOW);
		let Some(key) = throttle_key(ev) else {
			return true;
		};
		if self.last_sent.contains_key(&key) {
			return false;
		}
		self.last_sent.insert(key, now);
		true
	}
}

static STATE: LazyLock<Mutex<AlertState>> = LazyLock::new(Mutex::default);

/// Queue a security alert for `ev` if it is one. Runs in a spawned task; never fails the caller.
pub(crate) fn notify(app: &App, ev: &AuditEvent) {
	if !alerted(ev) {
		return;
	}
	spawn_send(app, ev.clone(), false);
}

/// Count a failed login for `actor`, whether or not its audit row was written (the auth layer
/// collapses failure rows per minute). Alerts once the actor reaches the threshold.
pub fn login_failed(app: &App, tn_id: Option<TnId>, actor: &str, ip: &str) {
	let ev = AuditEvent {
		tn_id,
		actor: Some(actor.into()),
		ip: Some(ip.into()),
		..AuditEvent::new(AuditCategory::Auth, "auth.login", "fail")
	};
	spawn_send(app, ev, true);
}

/// `login` routes `ev` through the failed-login counter instead of [`AlertState::decide`].
fn spawn_send(app: &App, ev: AuditEvent, login: bool) {
	let app = app.clone();
	tokio::spawn(async move {
		if let Err(e) = send(&app, &ev, login).await {
			warn!(error = %e, event = &*ev.event, "security alert: failed to queue e-mail");
		}
	});
}

/// The configured address plus, for a change of the address itself, the previous one
/// (`details.prevAlertEmail`). Trimmed, empty dropped, deduplicated.
fn recipients(current: &str, ev: &AuditEvent) -> Vec<String> {
	let prev = ev
		.details
		.as_ref()
		.and_then(|d| d.get("prevAlertEmail"))
		.and_then(serde_json::Value::as_str);
	let mut out: Vec<String> = Vec::new();
	for to in std::iter::once(current).chain(prev).map(str::trim) {
		if !to.is_empty() && !out.iter().any(|o| o == to) {
			out.push(to.to_string());
		}
	}
	out
}

async fn send(app: &App, ev: &AuditEvent, login: bool) -> ClResult<()> {
	let current = app
		.settings
		.get_string_opt(SHARED_TN, ALERT_EMAIL_SETTING)
		.await?
		.unwrap_or_default();
	let to = recipients(&current, ev);
	if to.is_empty() {
		return Ok(());
	}
	let schedule_email = app.ext::<ScheduleEmailFn>()?;
	let failures = {
		let mut state = STATE.lock();
		if login {
			let Some(n) = state.login_failed(ev, Instant::now()) else {
				return Ok(());
			};
			n
		} else {
			if !state.decide(ev, Instant::now()) {
				return Ok(());
			}
			0
		}
	};
	let base_id_tag = app.opts.base_id_tag.as_ref().map_or("cloudillo", AsRef::as_ref);
	let template_vars = serde_json::json!({
		"event": &*ev.event,
		"outcome": &*ev.outcome,
		"category": ev.category.as_str(),
		"tnId": ev.tn_id.map(|t| t.0),
		"actor": ev.actor.as_deref(),
		"ip": ev.ip.as_deref(),
		"time": ev.ts.to_iso_string(),
		"failures": (failures > 0).then_some(failures),
		"details": ev.details.as_ref().map(serde_json::Value::to_string),
		"base_id_tag": base_id_tag,
		"instance_name": "Cloudillo",
	});
	for (i, to) in to.into_iter().enumerate() {
		let params = ScheduleEmailParams {
			custom_key: Some(format!("security-alert:{}:{}:{}", ev.event, ev.ts.0, to)),
			to,
			template_name: "security_alert".to_string(),
			template_vars: template_vars.clone(),
			lang: None,
			from_name_override: Some(format!("Cloudillo | {}", base_id_tag.to_uppercase())),
		};
		if let Err(e) = schedule_email(app, SHARED_TN, params).await {
			// Release the throttle only if nothing was queued: a retry after a partial send
			// would mail the earlier recipients again.
			if i == 0 {
				STATE.lock().release(ev);
			}
			return Err(e);
		}
	}
	Ok(())
}

/// Keyed sliding-window counter for per-account limits (TOTP lock, reset quota, failed-login
/// alerts). In-process: reset on restart and not shared across nodes (accepted). At most
/// [`MAX_TRACKED_ACTORS`] keys; a new key past the cap is refused (`Err`), not tracked, so a
/// spray cannot evict a victim's window. Callers fail closed at the cap: the TOTP lock and the
/// reset quota refuse (reaching it takes 10 000 accounts or IPs), failed-login alerts fire.
pub struct WindowCounter {
	window: Duration,
	hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl WindowCounter {
	pub fn new(window: Duration) -> Self {
		Self { window, hits: Mutex::new(HashMap::new()) }
	}

	/// Check and count in one step: `Err(wait until a slot frees)` when `key` already has
	/// `limit` hits in the window, else count one hit and return the hits now in the window.
	pub fn hit(&self, key: &str, limit: usize) -> Result<usize, Duration> {
		self.hit_at(key, limit, Instant::now())
	}

	/// Refund the latest hit of `key` (a reserved attempt that turned out fine).
	pub fn unhit(&self, key: &str) {
		let mut hits = self.hits.lock();
		if let Some(q) = hits.get_mut(key) {
			q.pop_back();
			if q.is_empty() {
				hits.remove(key);
			}
		}
	}

	/// Forget every hit of `key`.
	pub(crate) fn clear(&self, key: &str) {
		self.hits.lock().remove(key);
	}

	#[cfg(test)]
	fn len(&self) -> usize {
		self.hits.lock().len()
	}

	pub(crate) fn hit_at(&self, key: &str, limit: usize, now: Instant) -> Result<usize, Duration> {
		let mut hits = self.hits.lock();
		hits.retain(|_, q| {
			while q.front().is_some_and(|t| now.duration_since(*t) >= self.window) {
				q.pop_front();
			}
			!q.is_empty()
		});
		if let Some(q) = hits.get(key)
			&& q.len() >= limit
		{
			// The hit whose expiry brings the count back under `limit`
			let idx = q.len() - limit;
			let wait = q.get(idx).map(|t| self.window.saturating_sub(now.duration_since(*t)));
			return Err(wait.unwrap_or(self.window));
		}
		if hits.len() >= MAX_TRACKED_ACTORS && !hits.contains_key(key) {
			return Err(self.window);
		}
		let q = hits.entry(key.to_string()).or_default();
		q.push_back(now);
		Ok(q.len())
	}
}

/// Client IP and ref id of a sent password-reset code.
type LastReset = (std::net::IpAddr, Box<str>);

/// Per tenant: the last password-reset code sent.
static LAST_RESET: LazyLock<Mutex<HashMap<u32, LastReset>>> = LazyLock::new(Mutex::default);

/// Record `ref_id` as `tn_id`'s latest reset code, requested from `ip`. Returns the previous
/// code's ref id only when it was requested from the same IP (the caller invalidates it);
/// `None` on a different IP or no entry (first request, or after a restart).
pub fn swap_last_reset(tn_id: TnId, ip: std::net::IpAddr, ref_id: &str) -> Option<Box<str>> {
	let prev = LAST_RESET.lock().insert(tn_id.0, (ip, ref_id.into()));
	prev.and_then(|(prev_ip, prev_ref)| (prev_ip == ip).then_some(prev_ref))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn window_counter_slides() {
		let c = WindowCounter::new(Duration::from_mins(1));
		let t0 = Instant::now();
		assert_eq!(c.hit_at("a", 2, t0), Ok(1));
		assert_eq!(c.hit_at("a", 2, t0 + Duration::from_secs(30)), Ok(2));
		// Full: refused, the first hit frees a slot 60 s after it
		assert_eq!(c.hit_at("a", 2, t0 + Duration::from_secs(40)), Err(Duration::from_secs(20)));
		assert_eq!(c.hit_at("b", 2, t0 + Duration::from_secs(40)), Ok(1));
		// The first hit slid out, the second is still in
		assert_eq!(c.hit_at("a", 2, t0 + Duration::from_mins(1)), Ok(2));
		assert_eq!(c.hit_at("a", 2, t0 + Duration::from_secs(200)), Ok(1));
	}

	#[test]
	fn window_counter_refuses_at_limit_and_unhit_frees() {
		let c = WindowCounter::new(Duration::from_mins(1));
		let t0 = Instant::now();
		for n in 1..=3 {
			assert_eq!(c.hit_at("a", 3, t0), Ok(n));
		}
		assert!(c.hit_at("a", 3, t0).is_err());
		c.unhit("a");
		assert_eq!(c.hit_at("a", 3, t0), Ok(3));
		// Refunding every hit drops the key
		for _ in 0..3 {
			c.unhit("a");
		}
		assert_eq!(c.len(), 0);
		c.unhit("missing");
	}

	#[test]
	fn last_reset_same_ip_only() {
		let ip1: std::net::IpAddr = [10, 0, 0, 1].into();
		let ip2: std::net::IpAddr = [10, 0, 0, 2].into();
		let tn = TnId(990_001);
		assert_eq!(swap_last_reset(tn, ip1, "r1"), None);
		assert_eq!(swap_last_reset(tn, ip1, "r2").as_deref(), Some("r1"));
		assert_eq!(swap_last_reset(tn, ip2, "r3"), None);
		assert_eq!(swap_last_reset(tn, ip2, "r4").as_deref(), Some("r3"));
	}

	fn fail(actor: &str) -> AuditEvent {
		AuditEvent {
			tn_id: Some(TnId(1)),
			actor: Some(actor.into()),
			..AuditEvent::new(AuditCategory::Auth, "auth.login", "fail")
		}
	}

	fn setting(key: &str, prev: Option<&str>) -> AuditEvent {
		AuditEvent {
			details: Some(serde_json::json!({ "key": key, "prevAlertEmail": prev })),
			..AuditEvent::new(AuditCategory::Admin, "admin.settings.change", "success")
		}
	}

	#[test]
	fn alert_rules() {
		let mut s = AlertState::default();
		let t0 = Instant::now();
		// Four failures stay quiet; the fifth alerts with the count.
		for _ in 0..4 {
			assert_eq!(s.login_failed(&fail("bob"), t0), None);
		}
		assert_eq!(s.login_failed(&fail("bob"), t0), Some(5));
		// The next five are throttled; after the window they alert again.
		for _ in 0..5 {
			assert_eq!(s.login_failed(&fail("bob"), t0), None);
		}
		for _ in 0..4 {
			assert_eq!(s.login_failed(&fail("bob"), t0 + WINDOW), None);
		}
		assert_eq!(s.login_failed(&fail("bob"), t0 + WINDOW), Some(5));

		// Failures older than the window drop out; other actors count separately.
		let mut s = AlertState::default();
		for _ in 0..3 {
			assert_eq!(s.login_failed(&fail("a"), t0), None);
		}
		assert_eq!(s.login_failed(&fail("b"), t0 + WINDOW), None);
		assert_eq!(s.login_failed(&fail("a"), t0 + WINDOW), None);

		// Event set.
		let ev = |event: &str, outcome: &str, tn: Option<TnId>| AuditEvent {
			tn_id: tn,
			..AuditEvent::new(AuditCategory::Admin, event, outcome)
		};
		let mut s = AlertState::default();
		assert!(!s.decide(&ev("admin.settings.change", "success", Some(TnId(1))), t0));
		assert!(s.decide(&ev("admin.settings.change", "success", None), t0));
		assert!(!s.decide(&ev("admin.settings.change", "success", None), t0));
		assert!(!s.decide(&ev("admin.backup", "success", None), t0));
		assert!(s.decide(&ev("admin.backup", "fail", None), t0));
		assert!(!s.decide(&ev("admin.tenant.resume", "success", None), t0));
		for e in [
			"security.ban",
			"admin.tenant.mfa_reset",
			"admin.tenant.suspend",
			"admin.tenant.purge",
		] {
			assert!(s.decide(&ev(e, "success", None), t0), "{e}");
		}
		// Login failures alert only through the counter.
		assert!(!s.decide(&fail("bob"), t0));

		// Settings changes throttle per key.
		let mut s = AlertState::default();
		assert!(s.decide(&setting("a.x", None), t0));
		assert!(s.decide(&setting("a.y", None), t0));
		assert!(!s.decide(&setting("a.x", None), t0));
		// Throttle entries expire with the window.
		assert_eq!(s.last_sent.len(), 2);
		assert!(s.decide(&setting("a.z", None), t0 + WINDOW));
		assert_eq!(s.last_sent.len(), 1);

		// Alert-address changes always send, even back to back.
		let mut s = AlertState::default();
		assert!(s.decide(&setting(ALERT_EMAIL_SETTING, Some("old@x")), t0));
		assert!(s.decide(&setting(ALERT_EMAIL_SETTING, Some("older@x")), t0));

		// A spray over many usernames mails once per tenant.
		let mut s = AlertState::default();
		let mut sent = 0;
		for i in 0..20 {
			for _ in 0..5 {
				sent += usize::from(s.login_failed(&fail(&format!("u{i}")), t0).is_some());
			}
		}
		assert_eq!(sent, 1);
		let other = AuditEvent { tn_id: Some(TnId(2)), ..fail("u0") };
		for _ in 0..4 {
			assert_eq!(s.login_failed(&other, t0), None);
		}
		assert_eq!(s.login_failed(&other, t0), Some(5));

		// Tracked actors are capped: a spray cannot evict a victim's count, and a new actor
		// past the cap alerts at once.
		let mut s = AlertState::default();
		for _ in 0..4 {
			assert_eq!(s.login_failed(&fail("victim"), t0), None);
		}
		for i in 1..MAX_TRACKED_ACTORS {
			assert_eq!(s.login_failed(&fail(&format!("u{i}")), t0), None);
		}
		let t1 = t0 + Duration::from_secs(1);
		assert_eq!(s.fails.len(), MAX_TRACKED_ACTORS);
		assert_eq!(s.login_failed(&fail("late"), t1), Some(LOGIN_FAIL_THRESHOLD));
		assert_eq!(s.fails.len(), MAX_TRACKED_ACTORS);
		let victim = format!("{:?}:victim", Some(1));
		assert_eq!(s.fails.hit_at(&victim, usize::MAX, t1), Ok(5));
	}

	#[test]
	fn release_reopens_the_throttle() {
		let mut s = AlertState::default();
		let t0 = Instant::now();
		let ev = setting("a.x", None);
		assert!(s.decide(&ev, t0));
		s.release(&ev);
		assert!(s.decide(&ev, t0), "a failed send must not suppress the next alert");
	}

	#[test]
	fn alert_recipients() {
		let ev = setting(ALERT_EMAIL_SETTING, Some("old@x"));
		assert_eq!(recipients("new@x", &ev), ["new@x", "old@x"]);
		assert_eq!(recipients("", &ev), ["old@x"]);
		assert_eq!(recipients(" old@x ", &ev), ["old@x"]);
		assert!(recipients("", &setting("a.x", None)).is_empty());
	}
}

// vim: ts=4
