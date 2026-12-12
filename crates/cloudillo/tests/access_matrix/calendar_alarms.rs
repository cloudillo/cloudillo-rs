// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! The VALARM sweeper (`cloudillo_calendar::task::CalendarAlarmSweep`) against the full app:
//! objects are stored through CalDAV PUT (which arms them), then the sweep is run by hand (the
//! fixture runs no scheduler). The due time is forced with `set_calendar_next_alarm`.
//!
//! Not driven here: the `RETRY_SECS` back-off needs `fire_one` to fail, which the fixture cannot
//! provoke; for the same reason the re-arm-before-notify order is only covered by
//! `due_alarm_fires_once` staying green.

use axum::body::Body;
use axum::http::{Method, StatusCode};

use cloudillo::meta_adapter::{CreateCalendarData, ListNotificationOptions};
use cloudillo::types::{Timestamp, TnId};
use cloudillo_core::scheduler::Task;

use crate::fixture::{ALICE, Fixture, call, req};
use crate::{FIXTURE_LOCK, setup};

/// `YYYYMMDDTHHMMSSZ` of `ts`.
fn dt(ts: Timestamp) -> String {
	ts.to_iso_string().replace(['-', ':'], "")
}

fn vevent(extra: &str, start: Timestamp) -> String {
	format!(
		"BEGIN:VEVENT\r\nUID:{{uid}}\r\n{extra}DTSTART:{}\r\nSUMMARY:zqm alarm\r\n\
		 BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n",
		dt(start)
	)
}

fn vcalendar(uid: &str, events: &[String]) -> String {
	let body: String = events.concat();
	format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//zqm//EN\r\n{body}END:VCALENDAR\r\n")
		.replace("{uid}", uid)
}

struct Cal {
	tn: TnId,
	id: u64,
	name: String,
	key: String,
}

async fn calendar(fx: &Fixture, name: &str) -> Cal {
	use cloudillo::auth_adapter::CreateApiKeyOptions;
	let tn = fx.tenants.alice.tn_id;
	let input = CreateCalendarData {
		name: name.into(),
		description: None,
		color: None,
		timezone: None,
		components: None,
	};
	let cal = fx.app.meta_adapter.create_calendar(tn, &input).await.unwrap();
	let opts = CreateApiKeyOptions {
		name: Some(name),
		scopes: Some("caldav:read,caldav:write"),
		..Default::default()
	};
	let key = fx.app.auth_adapter.create_api_key(tn, opts).await.unwrap().plaintext_key;
	Cal { tn, id: cal.cal_id, name: name.into(), key: key.to_string() }
}

/// CalDAV PUT of `ical` as `{uid}.ics`, creating it.
async fn put(fx: &Fixture, cal: &Cal, uid: &str, ical: String) {
	put_expect(fx, cal, uid, ical, StatusCode::CREATED).await;
}

/// CalDAV PUT of `ical` as `{uid}.ics`, answered with `want`.
async fn put_expect(fx: &Fixture, cal: &Cal, uid: &str, ical: String, want: StatusCode) {
	let uri = format!("/dav/calendars/{}/{uid}.ics", cal.name);
	let mut r = req(ALICE, Method::PUT, &uri, None, Body::from(ical));
	let basic = crate::curated::basic_auth(&format!("{ALICE}:{}", cal.key));
	r.headers_mut().insert(axum::http::header::AUTHORIZATION, basic);
	let (st, b) = call(&fx.api, r).await;
	assert_eq!(st, want, "CalDAV PUT {uri}: {b}");
}

async fn sweep(fx: &Fixture) {
	cloudillo::calendar::task::CalendarAlarmSweep.run(&fx.app).await.unwrap();
}

/// Alarm notifications for `uid`, read or not.
async fn alarms(fx: &Fixture, tn: TnId, uid: &str) -> usize {
	let opts = ListNotificationOptions {
		kind_prefix: Some("calendar.".into()),
		ref_: Some(format!("cal:{uid}")),
		limit: Some(100),
		..Default::default()
	};
	fx.app.meta_adapter.list_notifications(tn, &opts).await.unwrap().len()
}

/// Whether row `(uid, rid)` has a pending alarm at or before `before`.
async fn due_by(
	fx: &Fixture,
	cal: &Cal,
	uid: &str,
	rid: Option<Timestamp>,
	before: Timestamp,
) -> bool {
	let due = fx.app.meta_adapter.list_due_calendar_alarms(before, 10_000).await.unwrap();
	due.iter()
		.any(|(tn, c, u, r, _)| *tn == cal.tn && *c == cal.id && &**u == uid && *r == rid)
}

async fn force_due(fx: &Fixture, cal: &Cal, uid: &str, rid: Option<Timestamp>, at: Timestamp) {
	fx.app
		.meta_adapter
		.set_calendar_next_alarm(cal.tn, cal.id, uid, rid, Some(at))
		.await
		.unwrap();
}

/// A due alarm fires once and re-arms on the next occurrence; a second sweep adds nothing.
#[tokio::test]
async fn due_alarm_fires_once() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-due").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-due";
	// Starts in 10 minutes: its -15 min alarm went off 5 minutes ago.
	put(fx, &cal, uid, vcalendar(uid, &[vevent("RRULE:FREQ=DAILY\r\n", now.add_seconds(600))]))
		.await;
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 1, "the due alarm did not fire once");
	let now = Timestamp::now();
	assert!(!due_by(fx, &cal, uid, None, now).await, "not re-armed past now");
	assert!(due_by(fx, &cal, uid, None, now.add_seconds(2 * 86_400)).await, "not re-armed");

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 1, "a second sweep fired again");
}

/// A long DESCRIPTION is cut to `SNIPPET_CHARS` (200) in the notification data.
#[tokio::test]
async fn alarm_description_is_capped() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-long").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-long";
	let extra = format!("DESCRIPTION:{}\r\n", "x".repeat(1000));
	put(fx, &cal, uid, vcalendar(uid, &[vevent(&extra, now.add_seconds(600))])).await;
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;

	sweep(fx).await;
	let opts = ListNotificationOptions {
		kind_prefix: Some("calendar.".into()),
		ref_: Some(format!("cal:{uid}")),
		limit: Some(100),
		..Default::default()
	};
	let rows = fx.app.meta_adapter.list_notifications(cal.tn, &opts).await.unwrap();
	assert_eq!(rows.len(), 1, "the due alarm did not fire once");
	let desc = rows[0].data["description"].as_str().unwrap();
	assert!(!desc.is_empty() && desc.chars().count() <= 200, "description len {}", desc.len());
}

/// An alarm overdue by more than `MAX_OVERDUE_SECS` (an hour) is re-armed without notifying.
#[tokio::test]
async fn long_overdue_alarm_rearms_silently() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-overdue").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-overdue";
	// Its alarm went off two hours ago.
	let start = now.add_seconds(-2 * 3600 + 900);
	put(fx, &cal, uid, vcalendar(uid, &[vevent("RRULE:FREQ=DAILY\r\n", start)])).await;
	force_due(fx, &cal, uid, None, now.add_seconds(-2 * 3600)).await;

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 0, "a two-hour-old alarm notified");
	let now = Timestamp::now();
	assert!(!due_by(fx, &cal, uid, None, now).await, "still due");
	assert!(due_by(fx, &cal, uid, None, now.add_seconds(2 * 86_400)).await, "not re-armed");
}

/// A row stored without arming (never evaluated) is armed by the next sweep.
#[tokio::test]
async fn sweep_backfills_unarmed_rows() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-backfill").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-backfill";
	let ical = vcalendar(uid, &[vevent("", now.add_seconds(86_400))]);
	let (extracted, _, _) = cloudillo::calendar::ical::parse(&ical).expect("ical");
	let etag = cloudillo::calendar::ical::etag_of(&ical);
	fx.app
		.meta_adapter
		.upsert_calendar_object(cal.tn, cal.id, uid, &ical, &etag, &extracted)
		.await
		.unwrap();
	let later = now.add_seconds(2 * 86_400);
	assert!(!due_by(fx, &cal, uid, None, later).await, "armed before the sweep");

	sweep(fx).await;
	assert!(due_by(fx, &cal, uid, None, later).await, "the sweep did not arm the row");
}

/// An edited occurrence (an override PUT in the master's blob, also stored as its own row) fires
/// once: by its override row, not again by the master's in-blob copy.
#[tokio::test]
async fn edited_occurrence_fires_once() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-edited").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-edited";
	// Today's occurrence starts in 10 minutes (its alarm went off 5 minutes ago) and is edited.
	let occ = now.add_seconds(600);
	let master = vevent("RRULE:FREQ=DAILY\r\n", occ.add_seconds(-86_400));
	let edited = vevent(&format!("RECURRENCE-ID:{}\r\n", dt(occ)), occ);
	put(fx, &cal, uid, vcalendar(uid, &[master, edited])).await;
	let overrides = fx
		.app
		.meta_adapter
		.list_calendar_object_overrides(cal.tn, cal.id, uid)
		.await
		.unwrap();
	assert_eq!(overrides.len(), 1, "the override row was not stored");
	let rid = overrides[0].extracted.recurrence_id;
	assert!(rid.is_some(), "the override row has no recurrence id");
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;
	force_due(fx, &cal, uid, rid, now.add_seconds(-300)).await;

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 1, "the edited occurrence fired twice (or never)");
}

/// A CalDAV override with a TZID DTSTART keeps it in its own row, so its alarm fires on the local
/// time, not shifted by the UTC offset.
#[tokio::test]
async fn edited_occurrence_tzid_fires_on_local_time() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-tzid").await;
	let uid = "zqm-alarm-tzid";
	let ics = format!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//zqm//EN\r\n\
		 BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART;TZID=Europe/Budapest:20270601T090000\r\n\
		 RRULE:FREQ=WEEKLY\r\nSUMMARY:zqm tz\r\nEND:VEVENT\r\n\
		 BEGIN:VEVENT\r\nUID:{uid}\r\nRECURRENCE-ID;TZID=Europe/Budapest:20270608T090000\r\n\
		 DTSTART;TZID=Europe/Budapest:20270608T100000\r\nSUMMARY:zqm tz moved\r\n\
		 BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n\
		 END:VEVENT\r\nEND:VCALENDAR\r\n"
	);
	put(fx, &cal, uid, ics).await;
	let overrides = fx
		.app
		.meta_adapter
		.list_calendar_object_overrides(cal.tn, cal.id, uid)
		.await
		.unwrap();
	assert_eq!(overrides.len(), 1, "the override row was not stored");
	assert!(overrides[0].ical.contains("TZID=Europe/Budapest"), "the override lost its TZID");
	let rid = overrides[0].extracted.recurrence_id;
	// 10:00 CEST = 08:00Z; its -15 min alarm is 2027-06-08T07:45:00Z.
	let instant = Timestamp(1_812_440_700);
	assert!(!due_by(fx, &cal, uid, rid, instant.add_seconds(-1)).await, "armed too early");
	assert!(due_by(fx, &cal, uid, rid, instant).await, "not armed at the local time");
}

/// A REST exception on a TZID master (its recurrence id indexed as naive wall time) is fired by
/// the exception row only, not again by the master's expansion.
#[tokio::test]
async fn rest_exception_on_tzid_master_fires_once() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-tzrest").await;
	let uid = "zqm-alarm-tzrest";
	let now = Timestamp::now();
	// Asia/Tokyo is UTC+9 without DST, so the wall time is the instant plus nine hours.
	let occ = now.add_seconds(600);
	let wall = |t: Timestamp| dt(t.add_seconds(9 * 3600)).trim_end_matches('Z').to_string();
	let master = format!(
		"BEGIN:VEVENT\r\nUID:{{uid}}\r\nDTSTART;TZID=Asia/Tokyo:{}\r\nRRULE:FREQ=DAILY\r\n\
		 SUMMARY:zqm alarm\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\n\
		 END:VALARM\r\nEND:VEVENT\r\n",
		wall(occ.add_seconds(-86_400))
	);
	put(fx, &cal, uid, vcalendar(uid, &[master])).await;

	// The exception's path id: the occurrence's wall time written as UTC (the naive index form).
	let rid = occ.add_seconds(9 * 3600).to_iso_string();
	let uri = format!("/api/calendars/{}/objects/{uid}/exceptions/{rid}", cal.id);
	let body = serde_json::json!({ "event": {
		"summary": "zqm moved",
		"dtstart": occ.to_iso_string(),
		"alarms": [{ "action": "DISPLAY", "trigger": "-PT15M" }],
	}});
	let owner = fx.subject("owner@alice");
	let r = req(ALICE, Method::PUT, &uri, crate::ops::bearer(owner), Body::from(body.to_string()));
	let (st, b) = call(&fx.api, r).await;
	assert_eq!(st, StatusCode::OK, "exception PUT: {b}");
	let overrides = fx
		.app
		.meta_adapter
		.list_calendar_object_overrides(cal.tn, cal.id, uid)
		.await
		.unwrap();
	assert_eq!(overrides.len(), 1, "the exception row was not stored");
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;
	force_due(fx, &cal, uid, overrides[0].extracted.recurrence_id, now.add_seconds(-300)).await;

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 1, "the excepted occurrence fired twice");
}

/// `start` of every alarm notification for `uid`.
async fn alarm_starts(fx: &Fixture, tn: TnId, uid: &str) -> Vec<String> {
	let opts = ListNotificationOptions {
		kind_prefix: Some("calendar.".into()),
		ref_: Some(format!("cal:{uid}")),
		limit: Some(100),
		..Default::default()
	};
	let rows = fx.app.meta_adapter.list_notifications(tn, &opts).await.unwrap();
	rows.iter()
		.filter_map(|n| n.data["start"].as_str().map(str::to_owned))
		.collect()
}

/// A daily master with its occurrence in 10 minutes (alarm 5 minutes ago), plus an override
/// moving each of the first `n` occurrences from there one hour later.
fn master_with_overrides(uid: &str, occ: Timestamp, n: i64) -> String {
	let mut events = vec![vevent("RRULE:FREQ=DAILY\r\n", occ.add_seconds(-86_400))];
	for d in 0..n {
		let o = occ.add_seconds(d * 86_400);
		events.push(vevent(&format!("RECURRENCE-ID:{}\r\n", dt(o)), o.add_seconds(3600)));
	}
	vcalendar(uid, &events)
}

/// A CalDAV re-PUT that drops an override deletes its row: the original occurrence fires once.
#[tokio::test]
async fn caldav_reput_drops_stale_override() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-reput").await;
	let uid = "zqm-alarm-reput";
	let now = Timestamp::now();
	let occ = now.add_seconds(600);
	put(fx, &cal, uid, master_with_overrides(uid, occ, 1)).await;
	let overrides = || fx.app.meta_adapter.list_calendar_object_overrides(cal.tn, cal.id, uid);
	assert_eq!(overrides().await.unwrap().len(), 1, "the override row was not stored");

	put_expect(fx, &cal, uid, master_with_overrides(uid, occ, 0), StatusCode::NO_CONTENT).await;
	assert!(overrides().await.unwrap().is_empty(), "the dropped override row survived");
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;
	sweep(fx).await;
	assert_eq!(alarm_starts(fx, cal.tn, uid).await, vec![occ.to_iso_string()], "fired");
}

/// Deleting a CalDAV-created exception over REST restores the master's original occurrence: it
/// fires once, at the original time — with a second override left in place and without one.
#[tokio::test]
async fn deleted_exception_falls_back_to_master() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = fx.subject("owner@alice");
	for n in [2, 1] {
		let name = format!("zqm-alarm-delexc-{n}");
		let cal = calendar(fx, &name).await;
		let uid = name.as_str();
		let now = Timestamp::now();
		let occ = now.add_seconds(600);
		put(fx, &cal, uid, master_with_overrides(uid, occ, n)).await;
		let rows = fx
			.app
			.meta_adapter
			.list_calendar_object_overrides(cal.tn, cal.id, uid)
			.await
			.unwrap();
		assert_eq!(rows.len(), usize::try_from(n).unwrap(), "{n}: override rows");

		let rid = occ.to_iso_string();
		let uri = format!("/api/calendars/{}/objects/{uid}/exceptions/{rid}", cal.id);
		let r = req(ALICE, Method::DELETE, &uri, crate::ops::bearer(owner), Body::empty());
		let (st, b) = call(&fx.api, r).await;
		assert_eq!(st, StatusCode::NO_CONTENT, "{n}: exception DELETE: {b}");
		force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;
		sweep(fx).await;
		assert_eq!(alarm_starts(fx, cal.tn, uid).await, vec![rid], "{n}: fired");
	}
}

/// A write always arms strictly after now: an edit after the alarm became due but before the
/// sweep re-arms the next occurrence, so a stale due alarm cannot fire again (accepted cost: the
/// due alarm in that gap is dropped).
#[tokio::test]
async fn edit_before_sweep_rearms_after_now() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let cal = calendar(fx, "zqm-alarm-edit").await;
	let now = Timestamp::now();
	let uid = "zqm-alarm-edit";
	let start = now.add_seconds(600);
	put(fx, &cal, uid, vcalendar(uid, &[vevent("RRULE:FREQ=DAILY\r\n", start)])).await;
	force_due(fx, &cal, uid, None, now.add_seconds(-300)).await;

	let edited = vcalendar(uid, &[vevent("RRULE:FREQ=DAILY\r\n", start)])
		.replace("SUMMARY:zqm alarm", "SUMMARY:zqm alarm edited");
	put_expect(fx, &cal, uid, edited, StatusCode::NO_CONTENT).await;
	assert!(!due_by(fx, &cal, uid, None, Timestamp::now()).await, "the edit kept a due alarm");

	sweep(fx).await;
	assert_eq!(alarms(fx, cal.tn, uid).await, 0, "a stale due alarm fired after the edit");
}

// vim: ts=4
