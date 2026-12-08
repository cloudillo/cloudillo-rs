// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! VALARM firing: arm `next_alarm_at` on write, and a one-minute sweeper that turns due
//! alarms into `calendar.alarm` notifications.
//!
//! Rows are keyed by `(tn_id, cal_id, uid, recurrence_id)`: the master (`None`) and each
//! separately stored override row carry their own next alarm.

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use cloudillo_core::notify::{NewNotification, try_notify};
use cloudillo_core::prelude::*;
use cloudillo_core::scheduler::{Task, TaskId};
use cloudillo_types::meta_adapter::CalendarObject;

use crate::alarm::{AlarmScan, scan_alarms};

const CRON: &str = "* * * * *";
const DUE_BATCH: u32 = 200;
const BACKFILL_BATCH: u32 = 200;
/// Alarms older than this are re-armed without notifying (e.g. after downtime).
const MAX_OVERDUE_SECS: i64 = 3600;
/// A row whose firing failed (a failed notify, or `fire_one` erroring before its re-arm) is
/// retried this much later (still fires while within `MAX_OVERDUE_SECS`), so it stops heading
/// the due batch.
const RETRY_SECS: i64 = 300;
/// Cap on `location` / `description` in the notification data (as `content_snippet`).
const SNIPPET_CHARS: usize = 200;

/// A row and how to scan it: see [`scan_alarms`].
struct Loaded {
	row: CalendarObject,
	exclude: Vec<Timestamp>,
}

impl Loaded {
	/// Hands the row back for the caller's own use.
	fn scan(self, window_start: Timestamp, now: Timestamp) -> (CalendarObject, AlarmScan) {
		let s = scan_alarms(&self.row.ical, window_start, now, &self.exclude);
		(self.row, s)
	}
}

/// Load the row plus the recurrence ids to exclude from its expansion: the separately
/// stored overrides for a master, nothing for an override row.
///
/// The override rows fire themselves; a master never fires its in-blob copies of them. `exclude`
/// holds index recurrence ids, which read TZID times as naive UTC; the scan matches them on both
/// the instant and the naive wall time.
async fn load(
	app: &App,
	tn_id: TnId,
	cal_id: u64,
	uid: &str,
	recurrence_id: Option<Timestamp>,
) -> ClResult<Option<Loaded>> {
	let meta = &app.meta_adapter;
	if let Some(rid) = recurrence_id {
		return Ok(meta
			.get_calendar_object_override(tn_id, cal_id, uid, rid)
			.await?
			.map(|row| Loaded { row, exclude: vec![] }));
	}
	let Some(row) = meta.get_calendar_object(tn_id, cal_id, uid).await? else {
		return Ok(None);
	};
	let overrides = meta.list_calendar_object_overrides(tn_id, cal_id, uid).await?;
	let exclude = overrides.iter().filter_map(|o| o.extracted.recurrence_id).collect();
	Ok(Some(Loaded { row, exclude }))
}

async fn try_arm(
	app: &App,
	tn_id: TnId,
	cal_id: u64,
	uid: &str,
	recurrence_id: Option<Timestamp>,
	after: Timestamp,
) -> ClResult<()> {
	let next = match load(app, tn_id, cal_id, uid, recurrence_id).await? {
		// Serves the CalDAV PUT and the backfill: the interactive queue.
		Some(l) => app.worker.run(move || l.scan(after, after).1.next).await?,
		None => None,
	};
	app.meta_adapter
		.set_calendar_next_alarm(tn_id, cal_id, uid, recurrence_id, next)
		.await
}

/// Recompute and store the next alarm strictly after now. Logs instead of failing: a write must
/// not fail because its alarm could not be armed.
// An edit landing between an alarm falling due and the next sweep (up to a minute) drops that
// alarm; keep a due one in place if that gap matters.
pub(crate) async fn arm(
	app: &App,
	tn_id: TnId,
	cal_id: u64,
	uid: &str,
	recurrence_id: Option<Timestamp>,
) {
	if let Err(e) = try_arm(app, tn_id, cal_id, uid, recurrence_id, Timestamp::now()).await {
		warn!(tn_id = %tn_id, cal_id, uid, error = %e, "calendar alarm arm failed");
	}
}

/// Fire the due alarm of one row (if within `MAX_OVERDUE_SECS`) and re-arm it. `stored` is the
/// row's `next_alarm_at` as the due query read it: every write is conditional on it, so a
/// concurrent `arm()` is never overwritten.
async fn fire_one(
	app: &App,
	tn_id: TnId,
	cal_id: u64,
	uid: &str,
	recurrence_id: Option<Timestamp>,
	stored: Timestamp,
	now: Timestamp,
) -> ClResult<()> {
	let meta = &app.meta_adapter;
	let Some(loaded) = load(app, tn_id, cal_id, uid, recurrence_id).await? else {
		meta.replace_calendar_next_alarm(tn_id, cal_id, uid, recurrence_id, Some(stored), None)
			.await?;
		return Ok(());
	};
	// The stored value can be a horizon marker or a retry time rather than the alarm's own fire
	// time, so scan the whole window and fire only the latest alarm in it: earlier ones were fired
	// by previous sweeps (or are collapsed into this one).
	let window_start = now.add_seconds(-MAX_OVERDUE_SECS - 1);
	// Sweep only: the batch queue.
	let (row, scan) = app.worker.run_slow(move || loaded.scan(window_start, now)).await?;

	let notification = scan.due.map(|start| {
		let x = &row.extracted;
		let mut data = serde_json::json!({
			"summary": x.summary.as_deref().unwrap_or(""),
			"start": start.to_iso_string(),
			"calId": cal_id,
			"uid": uid,
		});
		if let Some(l) = &x.location {
			data["location"] = l.chars().take(SNIPPET_CHARS).collect::<String>().into();
		}
		if let Some(d) = &x.description {
			data["description"] = d.chars().take(SNIPPET_CHARS).collect::<String>().into();
		}
		NewNotification {
			kind: "calendar.alarm".into(),
			ref_: Some(format!("cal:{uid}").into()),
			actor: None,
			for_role: None,
			data,
			group_key: None,
		}
	});
	// Re-arm first: a re-arm failing after a delivered notification would repeat it.
	if !meta
		.replace_calendar_next_alarm(tn_id, cal_id, uid, recurrence_id, Some(stored), scan.next)
		.await?
	{
		// A concurrent edit re-armed the row; its arm() already decided on it.
		return Ok(());
	}
	if let Some(n) = notification
		&& let Err(e) = try_notify(app, tn_id, n).await
	{
		// Retry RETRY_SECS out (still fires while within MAX_OVERDUE_SECS), unless the next
		// alarm comes sooner.
		warn!(tn_id = %tn_id, cal_id, uid, error = %e, "calendar alarm notify failed");
		let retry = now.add_seconds(RETRY_SECS);
		let next = Some(scan.next.map_or(retry, |n| n.min(retry)));
		meta.replace_calendar_next_alarm(tn_id, cal_id, uid, recurrence_id, scan.next, next)
			.await?;
	}
	Ok(())
}

/// One-minute sweep: backfill a batch of never-evaluated rows, then fire due alarms.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CalendarAlarmSweep;

#[async_trait]
impl Task<App> for CalendarAlarmSweep {
	fn kind() -> &'static str {
		"calendar.alarm_sweep"
	}
	fn kind_of(&self) -> &'static str {
		Self::kind()
	}

	fn build(_id: TaskId, _ctx: &str) -> ClResult<Arc<dyn Task<App>>> {
		Ok(Arc::new(Self))
	}

	fn serialize(&self) -> ClResult<String> {
		Ok(String::new())
	}

	// No retry policy: the next tick is a minute away. A failing row warns and backs off.
	async fn run(&self, app: &App) -> ClResult<()> {
		let now = Timestamp::now();
		for (tn_id, cal_id, uid, rid) in app
			.meta_adapter
			.list_calendar_objects_needing_alarm_backfill(BACKFILL_BATCH)
			.await?
		{
			if let Err(e) = try_arm(app, tn_id, cal_id, &uid, rid, now).await {
				warn!(tn_id = %tn_id, cal_id, uid = %uid, error = %e, "calendar alarm backfill failed");
				// Store 0 so the row leaves the backfill set; the next write re-arms it.
				if let Err(e) =
					app.meta_adapter.set_calendar_next_alarm(tn_id, cal_id, &uid, rid, None).await
				{
					warn!(tn_id = %tn_id, cal_id, uid = %uid, error = %e, "calendar alarm unset failed");
				}
			}
		}
		for (tn_id, cal_id, uid, rid, stored) in
			app.meta_adapter.list_due_calendar_alarms(now, DUE_BATCH).await?
		{
			if let Err(e) = fire_one(app, tn_id, cal_id, &uid, rid, stored, now).await {
				warn!(tn_id = %tn_id, cal_id, uid = %uid, error = %e, "calendar alarm fire failed");
				// Back off so failing rows cannot fill every batch. A no-op if fire_one already
				// moved the row.
				// A row that fails every time (e.g. a worker panic on a crafted blob) retries
				// every RETRY_SECS forever, one batch slot per retry instead of one per minute.
				// Park it with `None` after N failures if that shows up.
				let retry = Some(now.add_seconds(RETRY_SECS));
				if let Err(e) = app
					.meta_adapter
					.replace_calendar_next_alarm(tn_id, cal_id, &uid, rid, Some(stored), retry)
					.await
				{
					warn!(tn_id = %tn_id, cal_id, uid = %uid, error = %e, "calendar alarm backoff failed");
				}
			}
		}
		Ok(())
	}
}

/// Register the sweeper task kind. Must run before the scheduler loads persisted tasks.
pub fn init(app: &App) -> ClResult<()> {
	app.scheduler.register::<CalendarAlarmSweep>()?;
	Ok(())
}

/// Schedule the one-minute sweep.
pub async fn schedule(app: &App) -> ClResult<()> {
	let task: Arc<dyn Task<App>> = Arc::new(CalendarAlarmSweep);
	app.scheduler
		.task(task)
		.key("calendar.alarm_sweep")
		.cron(CRON)
		.run_on_startup()
		.schedule()
		.await?;
	Ok(())
}

// vim: ts=4
