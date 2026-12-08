// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Next VALARM fire time of a stored VEVENT blob — feeds `calendar_objects.next_alarm_at`.
//!
//! Recurrences expand with the `rrule` crate in the DTSTART's own `TZID` zone (resolved through
//! chrono-tz), so a weekly 09:00 Europe/Budapest event stays at 09:00 local across DST. Floating
//! times, unknown TZIDs and DATE values are read as UTC, matching the index projection in
//! `ical.rs`. VTODO alarms are out of scope.
//!
//! `parse_dt` and `parse_duration` here are separate from `ical.rs::parse_dt` and `parse_iso` on
//! purpose: these are TZID-aware. A change to the accepted DATE or DATE-TIME forms in one must be
//! mirrored in the other.

use std::collections::HashSet;

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone};
use cloudillo_dav::content_line::{get_param, parse_line, unfold};
use cloudillo_types::types::Timestamp;
use rrule::{Frequency, RRule, RRuleSet, Tz, Unvalidated};

/// Alarms further out than this are not armed. When one exists beyond it (or the expansion is
/// cut short), `next` is this horizon itself: a recheck marker that re-arms the real alarm then.
const LOOKAHEAD_SECS: i64 = 400 * 86_400;
// Expansion walks from DTSTART. Occurrences whose alarms all end before the window are skipped
// without counting; this caps the rest. SECONDLY/MINUTELY rules are not expanded (see
// `scan_master`), so with HOURLY as the finest the cap covers ~11 years past the window and
// `MAX_WALK` ~114 years from DTSTART. Seek-based expansion if either is ever hit.
const MAX_OCCURRENCES: usize = 100_000;
/// Total occurrences walked from DTSTART, skipped ones included.
const MAX_WALK: usize = 1_000_000;
/// EXDATE + RDATE values kept per VEVENT; the rest are ignored.
const MAX_DATE_LIST: usize = 10_000;
/// Longest TRIGGER / DURATION accepted (10 years). Keeps timestamp + offset sums far from overflow.
const MAX_DURATION_SECS: i64 = 315_360_000;

enum Trigger {
	/// Offset in seconds from the occurrence start, or from its end with `RELATED=END`.
	Relative { secs: i64, from_end: bool },
	/// `VALUE=DATE-TIME`: fires once, at this unix time.
	Absolute(i64),
}

#[derive(Default)]
struct Event {
	dtstart: Option<DateTime<Tz>>,
	all_day: bool,
	dtend: Option<DateTime<Tz>>,
	duration: Option<i64>,
	rrule: Option<String>,
	rdates: Vec<DateTime<Tz>>,
	exdates: Vec<i64>,
	/// `EXDATE;VALUE=DATE`: whole days, in the DTSTART zone.
	exdays: Vec<NaiveDate>,
	recurrence_id: Option<i64>,
	alarms: Vec<Trigger>,
}

impl Event {
	fn dur(&self, start_ts: i64) -> i64 {
		match (self.dtend, self.duration) {
			(Some(end), _) => end.timestamp() - start_ts,
			(None, Some(d)) => d,
			_ if self.all_day => 86_400,
			_ => 0,
		}
	}

	fn relative(&self, dur: i64) -> impl Iterator<Item = i64> + '_ {
		self.alarms.iter().filter_map(move |t| match t {
			Trigger::Relative { secs, from_end } => Some(secs + if *from_end { dur } else { 0 }),
			Trigger::Absolute(_) => None,
		})
	}

	fn date_list_full(&self) -> bool {
		self.exdates.len() + self.exdays.len() + self.rdates.len() >= MAX_DATE_LIST
	}

	fn absolute(&self) -> impl Iterator<Item = i64> + '_ {
		self.alarms.iter().filter_map(|t| match t {
			Trigger::Absolute(at) => Some(*at),
			Trigger::Relative { .. } => None,
		})
	}
}

/// Result of [`scan_alarms`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AlarmScan {
	/// Occurrence start of the latest alarm firing in `(window_start, now]`.
	pub due: Option<Timestamp>,
	/// Earliest alarm firing in `(now, now + 400 days]`, or the horizon as a recheck marker.
	pub next: Option<Timestamp>,
}

struct Acc {
	window_start: i64,
	now: i64,
	horizon: i64,
	/// `(fire, occurrence_start)`
	due: Option<(i64, i64)>,
	next: Option<i64>,
	/// An alarm lies past the horizon, or the expansion stopped before covering it.
	beyond: bool,
}

impl Acc {
	fn consider(&mut self, fire: i64, occ: i64) {
		if fire > self.window_start && fire <= self.now {
			if self.due.is_none_or(|(f, _)| fire > f) {
				self.due = Some((fire, occ));
			}
		} else if fire > self.now && fire <= self.horizon {
			if self.next.is_none_or(|n| fire < n) {
				self.next = Some(fire);
			}
		} else if fire > self.horizon {
			self.beyond = true;
		}
	}

	/// One occurrence of `ev` starting at `occ`: its relative triggers.
	fn occurrence(&mut self, ev: &Event, dur: i64, occ: i64) {
		for off in ev.relative(dur) {
			self.consider(occ + off, occ);
		}
	}
}

/// Alarms of `raw_ical` in one pass: the latest one due in `(window_start, now]` and the next
/// one after `now`.
///
/// The master VEVENT (no RECURRENCE-ID) is expanded with its RDATEs, skipping its EXDATEs and
/// `exclude` (the override rows stored separately, which fire themselves). Override VEVENTs in
/// the same blob are ignored: CalDAV PUT stores each as its own row, so once that row is deleted
/// the master's original occurrence fires again. A blob holding only an override is one
/// occurrence.
///
/// CPU-bound (RRULE expansion): call it on the worker pool.
pub fn scan_alarms(
	raw_ical: &str,
	window_start: Timestamp,
	now: Timestamp,
	exclude: &[Timestamp],
) -> AlarmScan {
	let events = parse_events(raw_ical);
	let master = events.iter().find(|e| e.recurrence_id.is_none());
	let mut acc = Acc {
		window_start: window_start.0,
		now: now.0,
		horizon: now.0 + LOOKAHEAD_SECS,
		due: None,
		next: None,
		beyond: false,
	};

	if let Some(ev) = master.or(events.first()) {
		scan_master(ev, exclude, &mut acc);
	}

	AlarmScan {
		due: acc.due.map(|(_, occ)| Timestamp(occ)),
		next: acc.next.or(acc.beyond.then_some(acc.horizon)).map(Timestamp),
	}
}

fn scan_master(ev: &Event, exclude: &[Timestamp], acc: &mut Acc) {
	let Some(start) = ev.dtstart else { return };
	let start_ts = start.timestamp();
	for at in ev.absolute() {
		acc.consider(at, start_ts);
	}
	let dur = ev.dur(start_ts);
	// How far before its occurrence start an alarm can fire — bounds the expansion below.
	let Some(lead) = ev.relative(dur).map(|o| -o).max().map(|l| l.max(0)) else { return };
	// The latest an alarm can fire after its occurrence start: skips occurrences before the window.
	let trail = ev.relative(dur).max().unwrap_or(0);

	let exclude: HashSet<i64> = exclude.iter().map(|t| t.0).collect();
	let exdates: HashSet<i64> = ev.exdates.iter().copied().collect();
	let exdays: HashSet<NaiveDate> = ev.exdays.iter().copied().collect();
	let tz = start.timezone();

	// Overrides carry no recurrence of their own; an unparseable RRULE degrades to DTSTART only.
	// Sub-hourly reminders unsupported: a SECONDLY/MINUTELY rule also degrades to DTSTART only,
	// since the walk from DTSTART would hit `MAX_WALK` within two years. Seek-based expansion if
	// they are ever needed.
	let is_master = ev.recurrence_id.is_none();
	let set = ev
		.rrule
		.as_deref()
		.filter(|_| is_master)
		.and_then(|r| normalize_until(r, tz).parse::<RRule<Unvalidated>>().ok())
		.filter(|r| !matches!(r.get_freq(), Frequency::Secondly | Frequency::Minutely))
		.and_then(|r| r.build(start).ok())
		.unwrap_or_else(|| RRuleSet::new(start))
		.set_rdates(if is_master { ev.rdates.clone() } else { vec![] })
		.limit();
	// DTSTART is always the first instance (RFC 5545), even when the rule would not produce it.
	let occurrences = std::iter::once(start).chain(&set);

	let mut counted = 0;
	for (walked, occ_dt) in occurrences.enumerate() {
		let occ = occ_dt.timestamp();
		// Every due alarm fires before `next` (or the horizon), so this never cuts one off.
		if walked >= MAX_WALK
			|| counted >= MAX_OCCURRENCES
			|| occ - lead > acc.next.unwrap_or(acc.horizon)
		{
			acc.beyond = true;
			break;
		}
		// All its alarms fire at or before `window_start`: nothing to consider.
		if occ + trail <= acc.window_start {
			continue;
		}
		counted += 1;
		// Stored override rows index their RECURRENCE-ID as naive wall time read as UTC (see
		// `parse_dt`), so `exclude` is matched on that form too.
		// A false match needs an occurrence whose wall time equals another occurrence's instant
		// (an HOURLY rule spaced exactly one UTC offset apart); harmless otherwise.
		let idx = occ_dt.naive_local().and_utc().timestamp();
		if exdates.contains(&occ)
			|| exclude.contains(&occ)
			|| exclude.contains(&idx)
			|| exdays.contains(&occ_dt.with_timezone(&tz).date_naive())
		{
			continue;
		}
		acc.occurrence(ev, dur, occ);
	}
}

/// Collect every VEVENT with the fields alarm computation needs. VTODO is skipped.
fn parse_events(raw_ical: &str) -> Vec<Event> {
	let mut events = Vec::new();
	let mut cur: Option<Event> = None;
	// `Some` inside a VALARM, holding its TRIGGER once seen.
	let mut alarm: Option<Option<Trigger>> = None;

	for line in unfold(raw_ical) {
		let Some(l) = parse_line(&line, false) else { continue };
		let v = l.value.trim();
		let Some(ev) = cur.as_mut() else {
			if l.name == "BEGIN" && v.eq_ignore_ascii_case("VEVENT") {
				cur = Some(Event::default());
			}
			continue;
		};
		match l.name.as_str() {
			"BEGIN" if v.eq_ignore_ascii_case("VALARM") => alarm = Some(None),
			"END" if v.eq_ignore_ascii_case("VALARM") => ev.alarms.extend(alarm.take().flatten()),
			"END" if v.eq_ignore_ascii_case("VEVENT") => events.extend(cur.take()),
			name => {
				if let Some(trigger) = alarm.as_mut() {
					if name == "TRIGGER" {
						*trigger = parse_trigger(v, &l.params);
					}
					continue;
				}
				let tz = zone(get_param(&l.params, "TZID"));
				match name {
					"DTSTART" => {
						ev.all_day = v.len() == 8;
						ev.dtstart = parse_dt(v, tz);
					}
					"DTEND" => ev.dtend = parse_dt(v, tz),
					"DURATION" => ev.duration = parse_duration(v),
					"RRULE" => ev.rrule = Some(v.to_string()),
					"EXDATE" => {
						for d in v.split(',').map(str::trim) {
							if ev.date_list_full() {
								break;
							}
							if d.len() == 8 {
								ev.exdays.extend(NaiveDate::parse_from_str(d, "%Y%m%d").ok());
							} else {
								ev.exdates.extend(parse_dt(d, tz).map(|d| d.timestamp()));
							}
						}
					}
					"RDATE" => {
						for d in v.split(',').map(str::trim) {
							if ev.date_list_full() {
								break;
							}
							// PERIOD values: the start counts.
							let d = d.split_once('/').map_or(d, |(start, _)| start);
							ev.rdates.extend(parse_dt(d, tz));
						}
					}
					"RECURRENCE-ID" => ev.recurrence_id = parse_dt(v, tz).map(|d| d.timestamp()),
					_ => {}
				}
			}
		}
	}
	events
}

fn parse_trigger(value: &str, params: &[(String, String)]) -> Option<Trigger> {
	if get_param(params, "VALUE").is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME")) {
		return parse_dt(value, Tz::UTC).map(|d| Trigger::Absolute(d.timestamp()));
	}
	let from_end = get_param(params, "RELATED").is_some_and(|r| r.eq_ignore_ascii_case("END"));
	parse_duration(value).map(|secs| Trigger::Relative { secs, from_end })
}

// Unknown TZIDs (Windows names, VTIMEZONE-only ids) read as UTC; map them if a client sends them.
fn zone(tzid: Option<&str>) -> Tz {
	tzid.and_then(|id| id.parse::<chrono_tz::Tz>().ok()).map_or(Tz::UTC, Tz::Tz)
}

/// DATE (`YYYYMMDD`) or DATE-TIME (`YYYYMMDDTHHMMSS[Z]`); local values are read in `tz`.
///
/// TZID-aware, unlike `ical.rs::parse_dt` (the index projection), which reads TZID times as naive
/// UTC: the two disagree on TZID values, so `scan_master` matches index timestamps (`exclude`)
/// against both an occurrence's instant and its naive wall time.
fn parse_dt(value: &str, tz: Tz) -> Option<DateTime<Tz>> {
	let v = value.trim();
	if v.len() == 8 {
		let naive = NaiveDate::parse_from_str(v, "%Y%m%d").ok()?.and_hms_opt(0, 0, 0)?;
		return Some(local(tz, naive));
	}
	let naive = NaiveDateTime::parse_from_str(v.get(..15)?, "%Y%m%dT%H%M%S").ok()?;
	Some(if v.ends_with('Z') { Tz::UTC.from_utc_datetime(&naive) } else { local(tz, naive) })
}

fn local(tz: Tz, naive: NaiveDateTime) -> DateTime<Tz> {
	// A wall-clock time inside a DST gap does not exist. RFC 5545 reads it with the offset from
	// before the gap, which for a 1-hour gap is the hour after; keeping `tz` keeps the series in
	// local time. UTC only if that fails too.
	tz.from_local_datetime(&naive)
		.earliest()
		.or_else(|| tz.from_local_datetime(&(naive + chrono::Duration::hours(1))).earliest())
		.unwrap_or_else(|| tz.from_utc_datetime(&naive))
}

/// RFC 5545 dur-value (`-PT15M`, `P1D`, `-P1DT2H`, `P2W`) in seconds.
fn parse_duration(value: &str) -> Option<i64> {
	let v = value.trim();
	let (neg, v) = v
		.strip_prefix('-')
		.map_or((false, v.strip_prefix('+').unwrap_or(v)), |r| (true, r));
	let mut total: i64 = 0;
	let mut num = String::new();
	for c in v.strip_prefix('P')?.chars() {
		match c {
			'0'..='9' => num.push(c),
			'T' => {}
			_ => {
				let unit = match c {
					'W' => 604_800,
					'D' => 86_400,
					'H' => 3_600,
					'M' => 60,
					'S' => 1,
					_ => return None,
				};
				let n: i64 = num.parse().ok()?;
				num.clear();
				total = total.saturating_add(n.saturating_mul(unit));
			}
		}
	}
	if !num.is_empty() || total > MAX_DURATION_SECS {
		return None;
	}
	Some(if neg { -total } else { total })
}

/// rrule reads a `Z`-less UNTIL in the server's local zone and then rejects it against a zoned
/// DTSTART; RFC 5545 wants UNTIL in UTC there anyway, so rewrite it as UTC. A DATE UNTIL covers
/// its whole day: read as 23:59:59 in `tz`.
fn normalize_until(rrule: &str, tz: Tz) -> String {
	let until = |v: &str| {
		if v.len() == 8 {
			let naive = NaiveDate::parse_from_str(v, "%Y%m%d").ok()?.and_hms_opt(23, 59, 59)?;
			return Some(local(tz, naive));
		}
		parse_dt(v, tz)
	};
	rrule
		.split(';')
		.map(|part| match part.split_once('=') {
			Some((k, v)) if k.eq_ignore_ascii_case("UNTIL") && !v.ends_with('Z') => until(v)
				.map_or_else(
					|| part.to_string(),
					|d| format!("UNTIL={}", d.naive_utc().format("%Y%m%dT%H%M%SZ")),
				),
			_ => part.to_string(),
		})
		.collect::<Vec<_>>()
		.join(";")
}

#[cfg(test)]
mod tests {
	use super::*;

	fn ts(utc: &str) -> Timestamp {
		Timestamp(parse_dt(utc, Tz::UTC).unwrap().timestamp())
	}

	fn ical(event_lines: &str, trigger_line: &str) -> String {
		format!(
			"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e1\r\n{event_lines}\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\n{trigger_line}\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
		)
	}

	fn fire(raw: &str, after: &str) -> Option<Timestamp> {
		scan_alarms(raw, ts(after), ts(after), &[]).next
	}

	#[test]
	fn old_hourly_rule_still_arms() {
		let raw = ical("DTSTART:20100601T100000Z\r\nRRULE:FREQ=HOURLY", "TRIGGER:-PT5M");
		assert_eq!(fire(&raw, "20260601T000000Z"), Some(ts("20260601T005500Z")));
	}

	#[test]
	fn date_until_includes_last_day() {
		let raw =
			ical("DTSTART:20260601T100000Z\r\nRRULE:FREQ=DAILY;UNTIL=20260603", "TRIGGER:-PT15M");
		assert_eq!(fire(&raw, "20260602T094500Z"), Some(ts("20260603T094500Z")));
	}

	#[test]
	fn dst_gap_dtstart_keeps_zone() {
		let raw = ical(
			"DTSTART;TZID=Europe/Budapest:20260329T023000\r\nRRULE:FREQ=WEEKLY",
			"TRIGGER:-PT15M",
		);
		// The gap time reads as 03:30 CEST, and the series repeats at 03:30 local (01:30Z), not
		// at 02:30 UTC. Not back at the original 02:30 wall time, since rrule expands from the
		// shifted DTSTART; inject BYHOUR/BYMINUTE if that matters.
		assert_eq!(fire(&raw, "20260330T000000Z"), Some(ts("20260405T011500Z")));
	}

	#[test]
	fn huge_duration_rejected() {
		assert_eq!(parse_duration("P99999999999W"), None);
		let raw = ical("DTSTART:20260601T100000Z", "TRIGGER:P99999999999W");
		let scan = scan_alarms(&raw, ts("20260501T000000Z"), ts("20260501T000000Z"), &[]);
		assert_eq!(scan, AlarmScan::default());
	}

	#[test]
	fn single_event_minus_15m() {
		let raw = ical("DTSTART:20260601T100000Z\r\nDTEND:20260601T110000Z", "TRIGGER:-PT15M");
		assert_eq!(fire(&raw, "20260501T000000Z"), Some(ts("20260601T094500Z")));
		// Strictly after: once fired, nothing is left.
		assert_eq!(fire(&raw, "20260601T094500Z"), None);
	}

	#[test]
	fn weekly_picks_next_after_fired() {
		let raw = ical("DTSTART:20260601T100000Z\r\nRRULE:FREQ=WEEKLY", "TRIGGER:-PT15M");
		assert_eq!(fire(&raw, "20260601T094500Z"), Some(ts("20260608T094500Z")));
	}

	#[test]
	fn exdate_skipped() {
		let raw = ical(
			"DTSTART:20260601T100000Z\r\nRRULE:FREQ=WEEKLY\r\nEXDATE:20260608T100000Z",
			"TRIGGER:-PT15M",
		);
		assert_eq!(fire(&raw, "20260601T094500Z"), Some(ts("20260615T094500Z")));
		// Separately stored overrides are excluded the same way.
		let after = ts("20260601T094500Z");
		let next = scan_alarms(&raw, after, after, &[ts("20260615T100000Z")]).next;
		assert_eq!(next, Some(ts("20260622T094500Z")));
	}

	#[test]
	fn tzid_master_excludes_naive_override_id() {
		let raw = ical(
			"DTSTART;TZID=Europe/Budapest:20260601T090000\r\nRRULE:FREQ=WEEKLY",
			"TRIGGER:-PT15M",
		);
		let after = ts("20260601T080000Z");
		// The index form of a TZID RECURRENCE-ID: wall time read as UTC.
		let next = scan_alarms(&raw, after, after, &[ts("20260608T090000Z")]).next;
		assert_eq!(next, Some(ts("20260615T064500Z")));
	}

	#[test]
	fn tzid_master_excludes_instant_override_id() {
		let raw = ical(
			"DTSTART;TZID=Europe/Budapest:20260601T090000\r\nRRULE:FREQ=WEEKLY",
			"TRIGGER:-PT15M",
		);
		let after = ts("20260601T080000Z");
		let next = scan_alarms(&raw, after, after, &[ts("20260608T070000Z")]).next;
		assert_eq!(next, Some(ts("20260615T064500Z")));
	}

	#[test]
	fn split_override_fires_on_local_time() {
		let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
			BEGIN:VTIMEZONE\r\nTZID:Europe/Budapest\r\nEND:VTIMEZONE\r\n\
			BEGIN:VEVENT\r\nUID:e1\r\nDTSTART;TZID=Europe/Budapest:20260601T090000\r\n\
			RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n\
			BEGIN:VEVENT\r\nUID:e1\r\nRECURRENCE-ID;TZID=Europe/Budapest:20260608T090000\r\n\
			DTSTART;TZID=Europe/Budapest:20260608T090000\r\nBEGIN:VALARM\r\n\
			ACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		let parts = crate::ical::split_overrides(ics);
		assert_eq!(parts.len(), 1);
		// 09:00 CEST = 07:00Z.
		assert_eq!(fire(&parts[0], "20260601T000000Z"), Some(ts("20260608T064500Z")));
	}

	#[test]
	fn exdate_value_date_skips_the_day() {
		let raw = ical(
			"DTSTART;TZID=Europe/Budapest:20260601T090000\r\nRRULE:FREQ=WEEKLY\r\n\
			 EXDATE;VALUE=DATE:20260608",
			"TRIGGER:-PT15M",
		);
		// 09:00 CEST = 07:00Z; the 8th is skipped.
		assert_eq!(fire(&raw, "20260601T080000Z"), Some(ts("20260615T064500Z")));
	}

	#[test]
	fn related_end() {
		let raw =
			ical("DTSTART:20260601T100000Z\r\nDTEND:20260601T120000Z", "TRIGGER;RELATED=END:-PT5M");
		assert_eq!(fire(&raw, "20260501T000000Z"), Some(ts("20260601T115500Z")));
	}

	#[test]
	fn absolute_trigger() {
		let raw = ical(
			"DTSTART:20260601T100000Z\r\nRRULE:FREQ=DAILY",
			"TRIGGER;VALUE=DATE-TIME:20260530T080000Z",
		);
		assert_eq!(fire(&raw, "20260501T000000Z"), Some(ts("20260530T080000Z")));
		assert_eq!(fire(&raw, "20260530T080000Z"), None);
	}

	#[test]
	fn due_is_latest_in_window() {
		let raw = ical("DTSTART:20260601T100000Z\r\nRRULE:FREQ=HOURLY;COUNT=3", "TRIGGER:-PT5M");
		// Fires 09:55, 10:55, 11:55.
		let scan = scan_alarms(&raw, ts("20260601T095000Z"), ts("20260601T113000Z"), &[]);
		assert_eq!(
			scan,
			AlarmScan { due: Some(ts("20260601T110000Z")), next: Some(ts("20260601T115500Z")) }
		);
	}

	#[test]
	fn alarm_older_than_window_not_due() {
		let raw = ical("DTSTART:20260601T100000Z\r\nRRULE:FREQ=WEEKLY", "TRIGGER:-PT15M");
		let scan = scan_alarms(&raw, ts("20260601T100000Z"), ts("20260601T103000Z"), &[]);
		assert_eq!(scan, AlarmScan { due: None, next: Some(ts("20260608T094500Z")) });
	}

	#[test]
	fn beyond_lookahead_arms_recheck_marker() {
		let raw = ical("DTSTART:20270801T100000Z", "TRIGGER:-PT15M");
		let now = ts("20260601T000000Z");
		assert_eq!(scan_alarms(&raw, now, now, &[]).next, Some(now.add_seconds(LOOKAHEAD_SECS)));
	}

	#[test]
	fn in_blob_override_falls_back_to_master() {
		let raw = "BEGIN:VCALENDAR\r\n\
			BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260601T100000Z\r\nRRULE:FREQ=WEEKLY\r\n\
			BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n\
			BEGIN:VEVENT\r\nUID:e1\r\nRECURRENCE-ID:20260608T100000Z\r\n\
			DTSTART:20260608T120000Z\r\n\
			BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\nEND:VEVENT\r\n\
			END:VCALENDAR\r\n";
		// No override row excludes it: the master's original 06-08 occurrence fires.
		assert_eq!(fire(raw, "20260601T094500Z"), Some(ts("20260608T094500Z")));
		// With the override stored as its own row, the master skips that occurrence ...
		let after = ts("20260601T094500Z");
		let next = scan_alarms(raw, after, after, &[ts("20260608T100000Z")]).next;
		assert_eq!(next, Some(ts("20260615T094500Z")));
		// ... and the row fires its own alarm.
		let parts = crate::ical::split_overrides(raw);
		assert_eq!(fire(&parts[0], "20260601T094500Z"), Some(ts("20260608T115000Z")));
	}

	#[test]
	fn rdate_adds_an_occurrence() {
		let raw = ical("DTSTART:20260601T100000Z\r\nRDATE:20260608T100000Z", "TRIGGER:-PT15M");
		assert_eq!(fire(&raw, "20260601T094500Z"), Some(ts("20260608T094500Z")));
		let raw = ical(
			"DTSTART:20260601T100000Z\r\nRDATE;VALUE=PERIOD:20260608T100000Z/PT1H",
			"TRIGGER:-PT15M",
		);
		assert_eq!(fire(&raw, "20260601T094500Z"), Some(ts("20260608T094500Z")));
	}

	#[test]
	fn minutely_rule_is_not_expanded() {
		// An old DTSTART would walk ~10M occurrences to reach now; only DTSTART counts instead.
		let raw = ical("DTSTART:20060601T100000Z\r\nRRULE:FREQ=MINUTELY", "TRIGGER:-PT5M");
		let started = std::time::Instant::now();
		assert_eq!(fire(&raw, "20060601T000000Z"), Some(ts("20060601T095500Z")));
		assert_eq!(fire(&raw, "20260601T000000Z"), None);
		assert!(started.elapsed() < std::time::Duration::from_secs(1));
	}

	#[test]
	fn dst_crossing_tzid_weekly_keeps_local_time() {
		let raw = ical(
			"DTSTART;TZID=Europe/Budapest:20260320T090000\r\nRRULE:FREQ=WEEKLY",
			"TRIGGER:-PT15M",
		);
		// 09:00 CET = 08:00Z before the 2026-03-29 switch ...
		assert_eq!(fire(&raw, "20260321T000000Z"), Some(ts("20260327T074500Z")));
		// ... 09:00 CEST = 07:00Z after it.
		assert_eq!(fire(&raw, "20260328T000000Z"), Some(ts("20260403T064500Z")));
	}
}

// vim: ts=4
