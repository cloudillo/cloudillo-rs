// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! HTTP-level access-matrix integration test: drives the real `api_router`.
//!
//! One `#[tokio::test]` per layer, all sharing the static fixture.
//!
//! The curated rows (`curated.rs`) are hand-reviewed expectations: change one only together
//! with the policy rule it pins, never to make a run pass.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod calendar_alarms;
mod curated;
mod fixture;
mod inbound_flows;
mod levels;
mod lifecycle;
mod management_flows;
mod objects;
mod ops;
mod oracle;
mod report;
mod subjects;
mod ws_real;

use axum::body::Body;
use axum::http::{Method, StatusCode};

use cloudillo::meta_adapter::{FileStatus, ProfileConnectionStatus, ProfileStatus, ProfileType};
use cloudillo::settings::SettingValue;
use cloudillo::types::Patch;

use fixture::{
	ALICE, CLUB, Fixture, PASSWORD, TRASH, call, find_str, fixture, post_q, prof, remote, req,
};
use objects::{FileLife, Obj};
use ops::{Actual, InboxCell, Op, all_ops, bearer, classify_mint};
use oracle::{check_mint_claims, expected_inbox, expected_mint};
use report::{Mismatch, Report};
use subjects::Relation;

/// Harness precondition: owner login works and every legit roster mint produced a token.
async fn smoke(fx: &Fixture) {
	let login = format!(r#"{{"idTag":"{ALICE}","password":"{PASSWORD}"}}"#);
	let (status, body) =
		call(&fx.api, req(ALICE, Method::POST, "/api/auth/login", None, Body::from(login))).await;
	assert_eq!(status, StatusCode::OK, "owner login: {body}");
	let token = find_str(&body, "token").expect("login response carries a token");

	let (status, body) =
		call(&fx.api, req(ALICE, Method::GET, "/api/files", Some(&token), Body::empty())).await;
	assert_eq!(status, StatusCode::OK, "owner GET /api/files: {body}");

	// Mints backing a roster subject must succeed; the rest (hostile, over-ask, cells) are data.
	let legit = |n: &str| {
		[
			"login-",
			"proxy-",
			"ref-sharelink-",
			"scope-owner-scoped-",
			"scope-g-write-scoped-",
			"scope-kept-",
			"scope-unrelated-",
		]
		.iter()
		.any(|p| n.starts_with(p))
			|| n == "via-guest@alice"
			|| n == "scope-apkg@alice"
	};
	let failed: Vec<_> = fx
		.mints
		.iter()
		.filter(|c| legit(&c.name) && c.claims.is_none())
		.map(|c| format!("{} {} → {}", c.name, c.req_desc, c.status))
		.collect();
	assert!(failed.is_empty(), "legit mints without a token:\n{}", failed.join("\n"));

	// The purge of a converted document left its embedded files to the original kept for it.
	let mut orphans = 0;
	for o in &fx.objs {
		let Obj::File(f) = o else { continue };
		if f.root_life != Some(FileLife::Tombstoned) {
			continue;
		}
		orphans += 1;
		let status = async |id: &str| {
			let file = fx.app.meta_adapter.read_file(f.tn_id, id).await.unwrap();
			file.map(|v| v.status)
		};
		let alive = status(&f.entry_id).await;
		assert!(matches!(alive, Some(FileStatus::Active)), "{}: {alive:?}", f.file_id);
		let root = status(f.root_id.as_ref().unwrap()).await;
		assert!(matches!(root, None | Some(FileStatus::Deleted)), "{}: {root:?}", f.file_id);
	}
	assert_eq!(orphans, 4, "public and Direct orphans on both tenants");
}

/// Other layers write into the shared tenants (inbox deliveries, curated POST/DELETE cells);
/// the action layers compare a list against a separate `count=true` call, so they run alone.
static FIXTURE_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

static SMOKED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// The fixture, with the `smoke` precondition checked once per process.
async fn setup() -> &'static Fixture {
	let fx = fixture().await;
	SMOKED.get_or_init(|| smoke(fx)).await;
	fx
}

/// A fresh issuer `name` known to `c.host` with exactly `c.rel` (a Member holds `member_role`),
/// so inbox side effects never leak.
async fn seed_issuer(
	fx: &Fixture,
	c: &InboxCell,
	name: &str,
	member_role: &str,
) -> fixture::RemoteId {
	let id = remote(name);
	let meta = &fx.app.meta_adapter;
	meta.add_profile_public_key(&id.id_tag, &id.key_id, &id.spki_b64, None)
		.await
		.unwrap();
	let tn = if c.host == CLUB { fx.tenants.club.tn_id } else { fx.tenants.alice.tn_id };
	let mut f = prof(ProfileType::Person);
	f.name = Patch::Value(id.id_tag.clone().into());
	let link = |f: &mut cloudillo::meta_adapter::UpsertProfileFields| {
		f.follower = Patch::Value(true);
		f.following = Patch::Value(true);
		f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	};
	match c.rel {
		Relation::Follower => f.follower = Patch::Value(true),
		Relation::WeFollow => f.following = Patch::Value(true),
		Relation::Connected => link(&mut f),
		Relation::Member => {
			link(&mut f);
			f.roles = Patch::Value(Some(vec![member_role.into()]));
		}
		Relation::Blocked => f.status = Patch::Value(ProfileStatus::Blocked),
		_ => {}
	}
	meta.upsert_profile(tn, &id.id_tag, &f).await.unwrap();
	id
}

/// `/api/refs/{ref_hash(code)}`: refs are addressed by hash, never by link code.
pub(crate) fn ref_url(code: &str) -> String {
	format!("/api/refs/{}", cloudillo::hasher::ref_hash(code))
}

fn inbox_cells() -> Vec<(Op, InboxCell)> {
	all_ops()
		.into_iter()
		.filter_map(|op| match op {
			Op::Inbox(c) => Some((op, c)),
			_ => None,
		})
		.collect()
}

#[tokio::test]
async fn gate() {
	let _g = FIXTURE_LOCK.read().await;
	curated::run(setup().await, "gate", curated::gate_cells()).await.finish();
}

/// Every guarded tier route refuses anon and a tampered token.
#[tokio::test]
async fn probe() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let mut rep = Report::new("probe");
	let cells = curated::probe_cells(fx);
	levels::run_cells(fx, &mut rep, cells).await;
	rep.finish();
}

/// Alone: `Search` pages by offset, and a curated cell's new `MARK` blob shifts the pages.
#[tokio::test]
async fn file_levels() {
	let _g = FIXTURE_LOCK.write().await;
	levels::file_levels(setup().await).await.finish();
}

#[tokio::test]
async fn file_curated() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let mut rep = curated::run(fx, "file_curated", curated::cells(curated::FC)).await;
	curated::run_oracle(fx, &mut rep, curated::FO).await;
	rep.finish();
}

#[tokio::test]
async fn action_levels() {
	let _g = FIXTURE_LOCK.write().await;
	levels::action_levels(setup().await).await.finish();
}

#[tokio::test]
async fn action_curated() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let mut rep = curated::run(fx, "action_curated", curated::cells(curated::AC)).await;
	curated::run_oracle(fx, &mut rep, curated::AO).await;
	rep.finish();
}

#[tokio::test]
async fn ws() {
	let _g = FIXTURE_LOCK.read().await;
	curated::run(setup().await, "ws", curated::cells(curated::WS)).await.finish();
}

#[tokio::test]
async fn self_enforcing() {
	let _g = FIXTURE_LOCK.read().await;
	curated::run(setup().await, "self_enforcing", curated::cells(curated::SE))
		.await
		.finish();
}

/// Management routes (`curated::MG`); writes, so alone.
#[tokio::test]
async fn management() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = |host: &str| {
		let n = format!("owner@{}", host.trim_end_matches(".test"));
		fx.subject(&n)
	};
	let held = concat!(
		r#"{"publisherIdTag":"zqm-other.test","appName":"zqm-other","#,
		r#""formatVersion":1000000,"storeType":"RTDB"}"#,
	);
	for host in [ALICE, CLUB] {
		let uri = "/api/doc-formats/zqm%2Fheld";
		let r = req(host, Method::PUT, uri, bearer(owner(host)), Body::from(held));
		let (status, body) = call(&fx.api, r).await;
		assert!(status.is_success(), "seed zqm/held on {host}: {status} {body}");
	}
	let alice_x = concat!(
		r#"{"extra":{"zqmconn":"zqm","zqmconn.vis":"connected","#,
		r#""zqmfollow":"zqm","zqmfollow.vis":"follower","#,
		r#""zqmfollows":"zqm","zqmfollows.vis":"followers","#,
		r#""zqmbad":"zqm","zqmbad.vis":"zqm-unknown"}}"#,
	);
	let club_x = r#"{"extra":{"zqmrole":"zqm","zqmrole.vis":"supporter"}}"#;
	for (host, x) in [(ALICE, alice_x), (CLUB, club_x)] {
		let r = req(host, Method::PATCH, "/api/me", bearer(owner(host)), Body::from(x));
		let (status, body) = call(&fx.api, r).await;
		assert!(status.is_success(), "seed {host}'s x: {status} {body}");
	}
	let welcome = cloudillo::meta_adapter::CreateRefOptions {
		typ: cloudillo::meta_adapter::WELCOME_REF_TYPE.into(),
		description: None,
		expires_at: None,
		count: None,
		resource_id: None,
		access_level: None,
		params: None,
		created_by: None,
	};
	fx.app
		.meta_adapter
		.create_ref(fx.tenants.club.tn_id, "zqref-club-welcome", &welcome)
		.await
		.unwrap();
	fx.app
		.meta_adapter
		.create_ref(fx.tenants.alice.tn_id, "zqref-alice-welcome", &welcome)
		.await
		.unwrap();
	fx.app
		.meta_adapter
		.create_ref(fx.tenants.club.tn_id, "zqref-club-welcome2", &welcome)
		.await
		.unwrap();
	let register =
		cloudillo::meta_adapter::CreateRefOptions { typ: "register".into(), ..Default::default() };
	fx.app
		.meta_adapter
		.create_ref(fx.tenants.alice.tn_id, "zqref-alice-register", &register)
		.await
		.unwrap();
	// A cert row for SADM's own tenant, so `GET /api/admin/certificates` (MG-313) has something
	// to report.
	let admin = &fx.tenants.admin;
	let cert = cloudillo::auth_adapter::CertData {
		tn_id: admin.tn_id,
		id_tag: admin.id_tag.into(),
		domain: admin.id_tag.into(),
		cert: "zqm".into(),
		key: "zqm".into(),
		expires_at: cloudillo::types::Timestamp::from_now(86400),
		last_renewal_attempt_at: None,
		last_renewal_error: None,
		failure_count: 0,
		notified_at: None,
	};
	fx.app.auth_adapter.create_cert(&cert).await.unwrap();
	curated::run(fx, "management", curated::management_cells()).await.finish();
}

/// Mint cells evaluated at fixture build; a 2xx must also carry the expected claims.
#[tokio::test]
async fn mint() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let mut rep = Report::new("mint");
	for c in &fx.mints {
		// A share link scopes its entry (`entry_id`, random); compare by the content it
		// resolves to, which is what the oracle names.
		let mut c = subjects::MintCell {
			name: c.name.clone(),
			host: c.host.clone(),
			req_desc: c.req_desc.clone(),
			status: c.status,
			claims: c.claims.clone(),
			parent_exp: c.parent_exp,
		};
		if let Some(cl) = c.claims.as_mut()
			&& let Some(rest) = cl.scope.as_deref().and_then(|s| s.strip_prefix("file:"))
			&& let Some((id, lvl)) = rest.split_once(':')
			&& let Ok(Some(v)) = fx.app.meta_adapter.read_file(cl.tn_id, id).await
		{
			cl.scope = Some(format!("file:{}:{lvl}", v.index_id()).into());
		}
		let c = &c;
		let act = classify_mint(c);
		let allowed = act == Actual::Allow;
		rep.check(Op::Mint.name(), expected_mint(c), act, None, c.name.clone(), c.host.clone());
		if let (true, Err(why)) = (allowed, check_mint_claims(c)) {
			rep.add(Mismatch {
				op: Op::Mint.name(),
				rule: "mint.claims",
				expected: "claims-ok".into(),
				actual: "claims-wrong".into(),
				subject: c.name.clone(),
				object: why,
			});
		}
	}
	rep.finish();
}

/// An `s~` store row is created on first connect only for an unscoped contributor or above, and
/// only then judged: a refused caller leaves no row behind, and a store opened on the other
/// endpoint is a type mismatch.
#[tokio::test]
async fn store_rows_only_for_creators() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let store = "s~zqm-store-d";
	let open = |name: &'static str, kind: &'static str| async move {
		let s = fx.subject(name);
		let uri = format!("/ws/{kind}/{store}");
		call(&fx.ws, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await.1
	};
	for name in ["stranger@alice.test", "sharelink-w@alice", "owner-scoped-w@alice"] {
		let b = open(name, "rtdb").await;
		assert!(b.get("deny").is_some(), "{name} opens a new store: {b}");
		let row = fx.app.meta_adapter.read_file(alice, store).await.unwrap();
		assert!(row.is_none(), "{name} left a store row behind");
	}
	let b = open("owner@alice", "rtdb").await;
	assert!(b.get("ok").is_some(), "owner opens a new store: {b}");
	assert!(fx.app.meta_adapter.read_file(alice, store).await.unwrap().is_some(), "row created");
	let b = open("owner@alice", "crdt").await;
	assert_eq!(b["deny"], "type_mismatch", "an RTDB store opened as CRDT: {b}");
}

/// Each cell signed by a fresh issuer; any non-2xx is a Deny.
#[tokio::test]
async fn inbox() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let mut rep = Report::new("inbox");
	let cells = inbox_cells();
	for (i, (op, c)) in cells.into_iter().enumerate() {
		let issuer = seed_issuer(fx, &c, &format!("inbox{i}"), "follower").await;
		let act = c.run(fx, &issuer).await;
		rep.check(op.name(), expected_inbox(&c), act, None, issuer.id_tag, c.host.into());
	}
	rep.finish();
}

/// Inbound POST with `ch` on club: `(id, issuer's member role, ch, expected)`.
const CH_INBOX: &[(&str, &str, &str, &str)] = &[
	("CHI-01", "contributor", "@club.test~open-contrib", "Allow"),
	("CHI-02", "follower", "@club.test~open-contrib", "Deny"),
	("CHI-03", "contributor", "@club.test~mods", "Deny"),
	// Closed room: the issuer is not rostered.
	("CHI-04", "contributor", "@club.test~closed-w", "Deny"),
	("CHI-05", "contributor", "@club.test~zqm-nope", "Deny"),
	("CHI-06", "contributor", "@club.test~gone", "Deny"),
];

/// Channel rooms: the curated `CH` rows (after creating their `zqm-scratch` room), then the
/// inbound `ch` cells, each signed by a fresh issuer.
#[tokio::test]
async fn channel() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = fx.subject("owner@club");
	let body = Body::from(r#"{"name":"zqm-scratch"}"#);
	let (status, body) =
		call(&fx.api, req(CLUB, Method::POST, "/api/channels", bearer(owner), body)).await;
	assert!(status.is_success(), "create zqm-scratch: {status} {body}");

	let mut rep = curated::run(fx, "channel", curated::cells(curated::CH)).await;
	set_club(fx, "room.create_role", "supporter").await;
	let policy = curated::run(fx, "channel-policy", curated::cells(curated::CH_ROOM_POLICY)).await;
	let club = fx.tenants.club.tn_id;
	// Past the validator: the raw row, with the settings cache dropped first.
	fx.app
		.settings
		.delete(club, "room.create_role")
		.await
		.expect("clear room.create_role");
	let follower = serde_json::to_value(SettingValue::String("follower".into())).expect("json");
	fx.app
		.meta_adapter
		.update_setting(club, "room.create_role", Some(follower))
		.await
		.expect("raw room.create_role");
	let fallback =
		curated::run(fx, "channel-fallback", curated::cells(curated::CH_ROOM_FALLBACK)).await;
	fx.app
		.settings
		.delete(club, "room.create_role")
		.await
		.expect("clear room.create_role");
	policy.finish();
	fallback.finish();
	for (i, &(id, role, ch, want)) in CH_INBOX.iter().enumerate() {
		rep.cell();
		let c = InboxCell {
			host: CLUB,
			typ: "POST",
			rel: Relation::Member,
			target: false,
			hat: false,
			forged: false,
			ch: Some(ch),
		};
		let issuer = seed_issuer(fx, &c, &format!("chan-inbox{i}"), role).await;
		let act = format!("{:?}", c.run(fx, &issuer).await);
		if act != want {
			rep.add(Mismatch {
				op: Op::Inbox(c).name(),
				rule: id,
				expected: want.into(),
				actual: act,
				subject: issuer.id_tag,
				object: ch.into(),
			});
		}
	}
	// CHI-07: addressed to club, in another tenant's room — a channel must belong to its
	// audience. (Unaddressed, the same claim is stored as a mirror of that room.)
	rep.cell();
	let ch = "@alice.test~close-friends";
	let c = InboxCell {
		host: CLUB,
		typ: "POST",
		rel: Relation::Member,
		target: false,
		hat: false,
		forged: false,
		ch: Some(ch),
	};
	let issuer = seed_issuer(fx, &c, "chan-inbox-foreign", "contributor").await;
	let mut t = c.token(fx, &issuer);
	t.aud = Some(CLUB.into());
	let (status, _) = inbox_post(fx, CLUB, &fixture::sign(&issuer, &t)).await;
	if status.is_success() {
		rep.add(Mismatch {
			op: Op::Inbox(c).name(),
			rule: "CHI-07",
			expected: "Deny".into(),
			actual: "Allow".into(),
			subject: issuer.id_tag,
			object: ch.into(),
		});
	}
	rep.finish();
}

/// `fileIdGenerated` for the tenant's own upload reaches the tenant account's bus; a member's
/// upload goes to that member alone (`send_to_user`), never to the tenant's bus. The
/// fixture runs no scheduler, so the task is run here, as it would be.
#[tokio::test]
async fn file_id_generated_reaches_only_the_uploader() {
	use cloudillo::file::descriptor::FileIdGeneratorTask;
	use cloudillo::meta_adapter::{CreateFile, FileId, FileVariant};
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let bc = &fx.app.broadcast;
	// The bus admits only the tenant account (WS-29..44).
	let conns = [CLUB];
	let mut rxs = Vec::new();
	for tag in conns {
		rxs.push((tag, bc.register_user(club, tag, "zqm-fid").await));
	}
	let mut got = Vec::new();
	for (i, owner) in [Some("m-contributor.test"), None].into_iter().enumerate() {
		let blob = format!("b1~zqm-fid{i}");
		let opts = CreateFile {
			preset: Some("standard".into()),
			orig_variant_id: Some(blob.as_str().into()),
			owner_tag: owner.map(Into::into),
			content_type: "text/plain".into(),
			file_name: format!("zqm-fid{i}.txt").into(),
			file_tp: Some("BLOB".into()),
			..Default::default()
		};
		let created = fx.app.meta_adapter.create_file(club, opts).await.unwrap();
		let FileId::FId(f_id) = created.file_id else { panic!("pending upload has an f_id") };
		let variant = FileVariant {
			variant_id: blob.as_str(),
			variant: "orig",
			format: "txt",
			size: 1,
			resolution: (0, 0),
			available: true,
			global: false,
			duration: None,
			bitrate: None,
			page_count: None,
		};
		fx.app.meta_adapter.create_file_variant(club, f_id, variant).await.unwrap();
		FileIdGeneratorTask::new(club, f_id).run(&fx.app).await.unwrap();
		let temp_id = format!("@{f_id}");
		for (tag, rx) in &mut rxs {
			while let Ok(m) = rx.try_recv() {
				if m.cmd == "fileIdGenerated" && m.data["tempId"] == temp_id.as_str() {
					got.push((i, *tag));
				}
			}
		}
	}
	for tag in conns {
		bc.unregister_user(club, tag, "zqm-fid").await;
	}
	assert_eq!(got, [(1, CLUB)], "fileIdGenerated");
}

/// The alarm sweep fires a due VALARM once, as a `calendar.alarm` row with `ref = cal:<uid>`.
#[tokio::test]
async fn calendar_alarm_sweep_fires_once() {
	use cloudillo::calendar::task::CalendarAlarmSweep;
	use cloudillo::meta_adapter::{
		CalendarObjectExtracted, CreateCalendarData, ListNotificationOptions,
	};
	use cloudillo::types::Timestamp;
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let tn = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let cal = CreateCalendarData { name: "zqm-alarm".into(), ..Default::default() };
	let cal_id = meta.create_calendar(tn, &cal).await.unwrap().cal_id;

	// Starts in 4 minutes; its -PT5M alarm fell due a minute ago.
	let start = Timestamp::now().add_seconds(240);
	let ical_dt = |t: Timestamp| t.to_iso_string().replace(['-', ':'], "");
	let uid = "zqm-alarm-1";
	let ical = format!(
		"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:Standup\r\nDTSTART:{}\r\n\
		 BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VEVENT\r\n\
		 END:VCALENDAR\r\n",
		ical_dt(start)
	);
	let extracted = CalendarObjectExtracted {
		component: "VEVENT".into(),
		summary: Some("Standup".into()),
		dtstart: Some(start),
		..Default::default()
	};
	meta.upsert_calendar_object(tn, cal_id, uid, &ical, "e1", &extracted)
		.await
		.unwrap();
	meta.set_calendar_next_alarm(tn, cal_id, uid, None, Some(start.add_seconds(-300)))
		.await
		.unwrap();

	let alarms = async || {
		let opts = ListNotificationOptions {
			kind_prefix: Some("calendar.alarm".into()),
			ref_: Some(format!("cal:{uid}")),
			..Default::default()
		};
		meta.list_notifications(tn, &opts).await.unwrap().len()
	};
	CalendarAlarmSweep.run(&fx.app).await.unwrap();
	assert_eq!(alarms().await, 1, "the due alarm fired");
	CalendarAlarmSweep.run(&fx.app).await.unwrap();
	assert_eq!(alarms().await, 1, "a second sweep fires nothing new");
}

/// Connected community profile `id_tag` on `tn`.
async fn seed_membership(fx: &Fixture, tn: cloudillo::types::TnId, id_tag: &str) {
	let mut f = prof(ProfileType::Community);
	f.follower = Patch::Value(true);
	f.following = Patch::Value(true);
	f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	fx.app.meta_adapter.upsert_profile(tn, id_tag, &f).await.unwrap();
}

/// club's partner-list visibility (`connection_visibility` for community connections).
const COMMUNITY_VIS: &str = "profile.connection_visibility.community";

/// Set club's `key` to `value` (a visibility label).
async fn set_club(fx: &Fixture, key: &str, value: &str) {
	let v = SettingValue::String(value.into());
	fx.app.settings.set(fx.tenants.club.tn_id, key, v, &["SADM"]).await.unwrap();
}

/// Profile listing projection and partner lists: the `PT` rows with a Blocked profile, an
/// uncontracted connected community and Banned/Suspended contracted ones seeded on club and
/// club's community connections public, then the `PT_PRIVATE` rows with them at `supporter`.
#[tokio::test]
async fn partners() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let mut f = prof(ProfileType::Person);
	f.status = Patch::Value(ProfileStatus::Blocked);
	fx.app.meta_adapter.upsert_profile(club, curated::PT_BLOCKED, &f).await.unwrap();
	seed_membership(fx, club, curated::PT_NOCONTRACT).await;
	let f = cloudillo::meta_adapter::UpsertProfileFields {
		peer_hat_roles: Patch::Value(Some("".into())),
		..Default::default()
	};
	fx.app
		.meta_adapter
		.upsert_profile(club, curated::PT_NOCONTRACT, &f)
		.await
		.unwrap();
	for (tag, status) in [
		(curated::PT_BANNED, ProfileStatus::Banned),
		(curated::PT_SUSPENDED, ProfileStatus::Suspended),
	] {
		seed_membership(fx, club, tag).await;
		let f = cloudillo::meta_adapter::UpsertProfileFields {
			status: Patch::Value(status),
			hat_roles: Patch::Value(Some(fixture::PEER_HAT_ROLES.into())),
			peer_hat_roles: Patch::Value(Some(fixture::PEER_HAT_ROLES_COPY.into())),
			..Default::default()
		};
		fx.app.meta_adapter.upsert_profile(club, tag, &f).await.unwrap();
	}

	set_club(fx, COMMUNITY_VIS, "public").await;
	let open = curated::run(fx, "partners", curated::cells(curated::PT)).await;
	set_club(fx, COMMUNITY_VIS, "supporter").await;
	let private = curated::run(fx, "partners-private", curated::cells(curated::PT_PRIVATE)).await;
	fx.app.settings.delete(club, COMMUNITY_VIS).await.unwrap();
	open.finish();
	private.finish();
}

/// `auth.mfa=required` (global): the `MFA_REQ` rows, plus the `?apiKey=` exchange, refused
/// for an unscoped key and still served for a scoped one.
#[tokio::test]
async fn mfa_required_api_keys() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let shared = cloudillo::types::SHARED_TN;
	let v = SettingValue::String("required".into());
	fx.app.settings.set(shared, "auth.mfa", v, &["SADM"]).await.unwrap();

	let rep = curated::run(fx, "mfa_required", curated::cells(curated::MFA_REQ)).await;
	let mut xchg = Vec::new();
	for name in ["apikey-unscoped@alice", "apikey-file@alice"] {
		let key = bearer(fx.subject(name)).unwrap();
		let uri = format!("/api/auth/access-token?apiKey={key}");
		xchg.push(call(&fx.api, post_q(ALICE, &uri, None)).await.0);
	}

	fx.app.settings.delete(shared, "auth.mfa").await.unwrap();
	rep.finish();
	assert_eq!(xchg, [StatusCode::FORBIDDEN, StatusCode::OK], "apiKey exchange");
}

/// `GET /api/auth/audit` serves only the caller's tenant: alice sees neither club's row nor a
/// server-wide (`tn_id: None`) one; club sees its own.
#[tokio::test]
async fn audit_tenant_isolation() {
	use cloudillo::auth_adapter::{AuditCategory, AuditEvent};
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let (club_mark, global_mark) = ("zqm-audit-club-marker", "zqm-audit-global-marker");
	for (tn_id, mark) in [(Some(fx.tenants.club.tn_id), club_mark), (None, global_mark)] {
		let ev = AuditEvent {
			tn_id,
			details: Some(serde_json::json!({ "marker": mark })),
			..AuditEvent::new(AuditCategory::Auth, "auth.zqm", "success")
		};
		fx.app.auth_adapter.append_audit_event(&ev).await.unwrap();
	}
	let list = |host: &'static str, owner: &'static str| async move {
		let r = req(
			host,
			Method::GET,
			"/api/auth/audit?limit=1000",
			bearer(fx.subject(owner)),
			Body::empty(),
		);
		let (status, body) = call(&fx.api, r).await;
		assert_eq!(status, StatusCode::OK, "{owner}: {body}");
		body.to_string()
	};
	let alice = list(ALICE, "owner@alice").await;
	assert!(!alice.contains(club_mark) && !alice.contains(global_mark), "alice sees: {alice}");
	let club = list(CLUB, "owner@club").await;
	assert!(club.contains(club_mark) && !club.contains(global_mark), "club sees: {club}");
}

/// A spoofed `X-Forwarded-For` does not reach the audit row's `ip`. The fixture runs
/// `ServerMode::Standalone` (it never calls `.mode()`) and drives `api_router` directly, so this
/// checks that nothing inside the router reads the header; the StreamProxy / PROXY protocol
/// paths of `rewrite_client_ip` are covered by the unit tests in `rate_limit::extractors` and
/// `cloudillo::proxy_protocol`.
#[tokio::test]
async fn xff_ignored_in_standalone() {
	use axum::extract::ConnectInfo;
	use cloudillo::auth_adapter::AuditQuery;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	// Dedicated tenant: its own failed-login window, so no other test's failure collapses this
	// row (unknown users all share one window).
	let who = "zqm-xff.test";
	crate::fixture::tenant(&fx.app, who, None).await;
	let body = serde_json::json!({ "idTag": who, "password": "wrong" }).to_string();
	let mut r = req(who, Method::POST, "/api/auth/login", None, Body::from(body));
	r.headers_mut().insert("x-forwarded-for", "203.0.113.66".parse().unwrap());
	let peer = r.extensions().get::<ConnectInfo<std::net::SocketAddr>>().unwrap().0.ip();
	let (status, _) = call(&fx.api, r).await;
	assert!(status.is_client_error(), "login: {status}");

	let q = AuditQuery { actor: Some(who.into()), ..Default::default() };
	let rows = fx.app.auth_adapter.list_audit_events(&q).await.unwrap();
	let ips: Vec<_> = rows.iter().map(|r| r.event.ip.as_deref().unwrap_or_default()).collect();
	assert_eq!(ips, [peer.to_string()], "audit ip");
}

/// `/api/me/full` serves a stable ETag over club's `x` sections (a `HashMap` read in random
/// order once broke it), answers its own ETag with a 304, and is `Cache-Control: private`
/// (`x` follows the caller's tier).
///
/// The home-node side (`partners::sync_membership`, `sync::refresh_profile`,
/// `Request::get_conditional_auth`) fetches `/me/full` from a remote community, and the fixture
/// has no remote peer: the anonymous `/me` fallback and the etag clearing after a partial
/// resolution are not exercised here. Only its decisions are unit-tested in
/// `cloudillo-profile` (`send_etag`, `is_connected_community`, `via_me_full`).
#[tokio::test]
async fn me_full_etag_stable() {
	use axum::http::header;
	use cloudillo::meta_adapter::UpdateTenantData;
	use tower::ServiceExt;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let keys = ["zq-about", "zq-bio", "zq-links", "zq-misc"];
	let set_x = |v: Option<&str>| UpdateTenantData {
		x: Some(keys.iter().map(|k| ((*k).to_owned(), v.map(str::to_owned))).collect()),
		..Default::default()
	};
	fx.app.meta_adapter.update_tenant(club, &set_x(Some("v"))).await.unwrap();

	let get = |inm: Option<&str>| {
		let mut r = req(CLUB, Method::GET, "/api/me/full", None, Body::empty());
		if let Some(e) = inm {
			r.headers_mut().insert(header::IF_NONE_MATCH, e.parse().unwrap());
		}
		fx.api.clone().oneshot(r)
	};
	let etag = |res: &axum::response::Response| {
		res.headers().get(header::ETAG).map(|v| v.to_str().unwrap().to_owned())
	};
	let first = get(None).await.unwrap();
	let second = get(None).await.unwrap();
	let third = get(etag(&first).as_deref()).await.unwrap();
	fx.app.meta_adapter.update_tenant(club, &set_x(None)).await.unwrap();

	assert_eq!(first.status(), StatusCode::OK);
	assert!(etag(&first).is_some(), "200 carries an ETag");
	assert_eq!(etag(&first), etag(&second), "same content, same ETag");
	assert_eq!(third.status(), StatusCode::NOT_MODIFIED, "If-None-Match of its own ETag");
	for res in [&first, &third] {
		let cc = res.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok());
		assert!(cc.is_some_and(|v| v.contains("private")), "Cache-Control: private");
	}
}

/// List visibility (`curated::LV`): club's members visible from `supporter`, its partner
/// communities public; a membership and a pending request seeded on alice.
#[tokio::test]
async fn list_visibility() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	seed_membership(fx, alice, curated::PT_MEMBERSHIP).await;
	let mut f = prof(ProfileType::Person);
	f.connected = Patch::Value(ProfileConnectionStatus::RequestPending);
	fx.app
		.meta_adapter
		.upsert_profile(alice, curated::LV_PENDING, &f)
		.await
		.unwrap();

	let mut f = prof(ProfileType::Community);
	f.following = Patch::Value(true);
	fx.app
		.meta_adapter
		.upsert_profile(fx.tenants.club.tn_id, curated::LV_FOLLOWED, &f)
		.await
		.unwrap();

	let vis = [("profile.connection_visibility.person", "supporter"), (COMMUNITY_VIS, "public")];
	for (k, v) in vis {
		set_club(fx, k, v).await;
	}
	let rep = curated::run(fx, "list_visibility", curated::cells(curated::LV)).await;
	for (k, _) in vis {
		fx.app.settings.delete(fx.tenants.club.tn_id, k).await.unwrap();
	}
	let v = SettingValue::String("verified".into());
	fx.app.settings.set(alice, COMMUNITY_VIS, v, &["SADM"]).await.unwrap();
	let verified =
		curated::run(fx, "list_visibility-verified", curated::cells(curated::LV_VERIFIED)).await;
	fx.app.settings.delete(alice, COMMUNITY_VIS).await.unwrap();
	rep.finish();
	verified.finish();
}

/// PTNR on_receive: a connected community's PTNR naming a valid third-party community records
/// a partner edge on alice; a person partner, a self or invalid subject, and an unconnected
/// issuer record nothing. A non-membership's `PTNR:DEL` is refused, a membership's drops its
/// edge.
#[tokio::test]
async fn ptnr_receive() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let community = remote("zqm-ptnr-comm");
	let stranger = remote("zqm-ptnr-stranger");
	for id in [&community, &stranger] {
		meta.add_profile_public_key(&id.id_tag, &id.key_id, &id.spki_b64, None)
			.await
			.unwrap();
	}
	seed_membership(fx, alice, &community.id_tag).await;
	let mut f = prof(ProfileType::Community);
	f.follower = Patch::Value(true);
	f.following = Patch::Value(true);
	meta.upsert_profile(alice, &stranger.id_tag, &f).await.unwrap();

	let send_t = |t: &'static str, issuer: &fixture::RemoteId, sub: String| {
		let t = cloudillo::auth_adapter::ActionToken {
			iss: issuer.id_tag.as_str().into(),
			k: issuer.key_id.as_str().into(),
			t: t.into(),
			sub: Some(sub.into()),
			iat: cloudillo::types::Timestamp::now(),
			..Default::default()
		};
		let token = fixture::sign(issuer, &t);
		async move { inbox_post(fx, ALICE, &token).await }
	};
	let send = |issuer, sub| send_t("PTNR", issuer, sub);
	let edges = || async {
		let mut e: Vec<_> = meta
			.list_partner_edges(alice)
			.await
			.unwrap()
			.into_iter()
			.filter(|e| {
				e.community.as_ref() == community.id_tag || e.community.as_ref() == stranger.id_tag
			})
			.map(|e| (e.community.to_string(), e.partner.to_string()))
			.collect();
		e.sort();
		e
	};
	// Known locally, so no profile fetch is attempted.
	meta.upsert_profile(alice, "zqm-ptnr-person.test", &prof(ProfileType::Person))
		.await
		.unwrap();
	meta.upsert_profile(alice, "zqm-ptnr-peer.test", &prof(ProfileType::Community))
		.await
		.unwrap();
	let none: Vec<(String, String)> = Vec::new();
	let peer = "zqm-ptnr-peer.test";

	let (status, body) = send(&community, "@zqm-ptnr-person.test".into()).await;
	assert!(status.is_success(), "(a) connected community: {status} {body}");
	assert_eq!(edges().await, none, "(a) a person partner records no edge");

	send(&community, format!("@{peer}")).await;
	let recorded = vec![(community.id_tag.clone(), peer.to_owned())];
	assert_eq!(edges().await, recorded, "(b) a known community partner records the edge");

	send(&community, format!("@{}", community.id_tag)).await;
	assert_eq!(edges().await, recorded, "(c) subject = issuer");

	send(&community, format!("@{ALICE}")).await;
	assert_eq!(edges().await, recorded, "(d) subject = us");

	send(&community, "@Bad_Tag".into()).await;
	assert_eq!(edges().await, recorded, "(e) invalid subject");

	send(&stranger, format!("@{peer}")).await;
	assert_eq!(edges().await, recorded, "(f) unconnected community");

	for c in [&community, &stranger] {
		meta.upsert_partner_edge(alice, &c.id_tag, peer).await.unwrap();
	}
	let edge = |c: &fixture::RemoteId| (c.id_tag.clone(), peer.to_owned());
	let mut both = vec![edge(&community), edge(&stranger)];
	both.sort();
	let (status, body) = send_t("PTNR:DEL", &stranger, format!("@{peer}")).await;
	assert!(status.is_success(), "(g) PTNR:DEL delivery: {status} {body}");
	assert_eq!(edges().await, both, "(g) PTNR:DEL from an unconnected community");

	send_t("PTNR:DEL", &community, format!("@{peer}")).await;
	assert_eq!(edges().await, vec![edge(&stranger)], "(h) PTNR:DEL from a membership");
}

/// The PTNR key `host` would hold for `peer`, if it announced the partnership.
fn ptnr_key(host: &str, peer: &str) -> String {
	format!("PTNR:{host}:@{peer}")
}

/// Deliver a CONN request from a fresh `typ` remote `name` to `host` and accept it as the
/// host's owner. Returns the remote's id_tag once the CONN rests accepted.
async fn accept_conn(fx: &Fixture, name: &str, host: &'static str, typ: ProfileType) -> String {
	let meta = &fx.app.meta_adapter;
	let peer = remote(name);
	let tn = if host == CLUB { fx.tenants.club.tn_id } else { fx.tenants.alice.tn_id };
	meta.add_profile_public_key(&peer.id_tag, &peer.key_id, &peer.spki_b64, None)
		.await
		.unwrap();
	let mut f = prof(typ);
	f.name = Patch::Value(peer.id_tag.clone().into());
	meta.upsert_profile(tn, &peer.id_tag, &f).await.unwrap();

	let t = cloudillo::auth_adapter::ActionToken {
		iss: peer.id_tag.as_str().into(),
		k: peer.key_id.as_str().into(),
		t: "CONN".into(),
		aud: Some(host.into()),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let (status, body) = inbox_post(fx, host, &fixture::sign(&peer, &t)).await;
	assert!(status.is_success(), "{name}: CONN delivery: {status} {body}");

	let key = format!("CONN:{}:{host}", peer.id_tag);
	let conn = meta.get_action_by_key(tn, &key).await.unwrap().expect("CONN stored");
	let owner_name = format!("owner@{}", host.trim_end_matches(".test"));
	let owner = fx.subject(&owner_name);
	let uri = format!("/api/actions/{}/accept", conn.action_id);
	let (status, body) =
		call(&fx.api, req(host, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(status.is_success(), "{name}: accept: {status} {body}");
	let conn = meta.get_action(tn, &conn.action_id).await.unwrap().expect("CONN kept");
	assert_eq!(conn.status.as_deref(), Some("A"), "{name}: the accept path ran");
	peer.id_tag
}

/// `announce_partnership` on the CONN accept path schedules no announcement for a person
/// tenant or a person peer. A community pair gets the announcement task whatever club's
/// `connection_visibility`; it emits nothing while the peer's partner list does not show us
/// (no fixture peer serves one, so the emitting path itself is not reachable here).
#[tokio::test]
async fn ptnr_announce() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let meta = &fx.app.meta_adapter;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let announced = |tn, host: &str, peer: &str| {
		let key = ptnr_key(host, peer);
		async move { meta.get_action_by_key(tn, &key).await.unwrap().is_some() }
	};
	let scheduled = |tn, peer: &str| {
		let key = cloudillo::action::native_hooks::ptnr::announce_task_key(tn, peer);
		async move { meta.find_task_by_key(&key).await.unwrap().is_some() }
	};

	let peer = accept_conn(fx, "zqm-ann-on-person", ALICE, ProfileType::Community).await;
	assert!(!scheduled(alice, &peer).await, "a person tenant does not announce");

	let peer = accept_conn(fx, "zqm-ann-person-peer", CLUB, ProfileType::Person).await;
	assert!(!scheduled(club, &peer).await, "a person peer is no partner");

	// Default (non-public) community visibility: it does not gate the announcement.
	let peer = accept_conn(fx, "zqm-ann-unlisted", CLUB, ProfileType::Community).await;
	assert!(scheduled(club, &peer).await, "an eligible pair gets the announcement task");
	assert!(!announced(club, CLUB, &peer).await, "the peer's partner list does not show us");
}

/// `PATCH /api/actions/{draft} {channel}` as club's owner: only a root takes a room, the room
/// must be one of club's, and `null` clears it. (The caller is always the draft's issuer, the
/// tenant, which enters every room; an unenterable room is unreachable here.)
#[tokio::test]
async fn channel_patch() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = fx.subject("owner@club");
	let parent = inbound_flows::obj_id(fx, CLUB, "post-p-tenant-active");
	let send = |m: Method, uri: String, v: serde_json::Value| {
		call(&fx.api, req(CLUB, m, &uri, bearer(owner), Body::from(v.to_string())))
	};
	let draft = |extra: serde_json::Value| async move {
		let mut body = serde_json::json!({ "type": "POST", "content": "zqm draft", "draft": true });
		body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
		let (status, body) = send(Method::POST, "/api/actions".into(), body).await;
		assert!(status.is_success(), "draft: {status} {body}");
		find_str(&body, "id").expect("draft id")
	};
	let patch = |id: String, channel: serde_json::Value| {
		send(Method::PATCH, format!("/api/actions/{id}"), serde_json::json!({ "channel": channel }))
	};
	let room = serde_json::json!("@club.test~open-contrib");

	let reply = draft(serde_json::json!({ "parentId": parent })).await;
	let (status, _) = patch(reply, room.clone()).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "a reply takes its thread's room");

	let on_subject = draft(serde_json::json!({ "subject": parent })).await;
	let (status, _) = patch(on_subject, room.clone()).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "an action-subject draft is no root");

	let root = draft(serde_json::json!({})).await;
	for bad in ["@alice.test~close-friends", "@club.test~zqm-nope"] {
		let (status, _) = patch(root.clone(), serde_json::json!(bad)).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: not a room of club's");
	}
	let channel = |id: String| async move {
		let a = fx.app.meta_adapter.get_action(fx.tenants.club.tn_id, &id).await.unwrap();
		a.expect("draft").channel.map(String::from)
	};
	let (status, body) = patch(root.clone(), room.clone()).await;
	assert!(status.is_success(), "an enterable room: {status} {body}");
	assert_eq!(channel(root.clone()).await.as_deref(), Some("@club.test~open-contrib"));
	let (status, body) = patch(root.clone(), serde_json::Value::Null).await;
	assert!(status.is_success(), "null: {status} {body}");
	assert_eq!(channel(root).await, None, "null clears the room");

	// A reply inherits its thread's room; `null` must not clear it either.
	let room_root = inbound_flows::obj_id(fx, CLUB, "cur-chan-open-contrib-post");
	let reply = draft(serde_json::json!({ "parentId": room_root })).await;
	let inherited = channel(reply.clone()).await;
	assert_eq!(inherited.as_deref(), Some("@club.test~open-contrib"), "reply inherits the room");
	let (status, _) = patch(reply.clone(), serde_json::Value::Null).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "a reply's room cannot be cleared");
	assert_eq!(channel(reply).await, inherited, "the inherited room is unchanged");
}

/// `GET /api/tags?source=posts` lists only hashtags of posts the caller may list: a direct
/// post's and a pending (`C`) post's tags stay with the owner; a stranger, a follower and an
/// identity's `idp_` key see the public one only. (A share link is refused outright: AC-276.)
#[tokio::test]
async fn tags_posts_guarded() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let posts = [
		("a1~zqm-tags-open", Some('P'), "#zqmopen", 'A'),
		("a1~zqm-tags-secret", None, "#zqmsecret", 'A'),
		("a1~zqm-tags-pending", Some('P'), "#zqmpending", 'C'),
	];
	for (id, visibility, text, status) in posts {
		seed_alice_post(fx, id, ALICE, text, status, visibility).await;
	}
	let tags = |name: &'static str| async move {
		let s = fx.subject(name);
		let uri = "/api/tags?source=posts&prefix=zqm";
		let (status, body) =
			call(&fx.api, req(ALICE, Method::GET, uri, bearer(s), Body::empty())).await;
		assert!(status.is_success(), "{name}: {status} {body}");
		let mut got: Vec<String> = body["data"]
			.as_array()
			.unwrap()
			.iter()
			.map(|t| t["tag"].as_str().unwrap().to_owned())
			.collect();
		got.sort();
		got
	};
	assert_eq!(tags("owner@alice").await, ["zqmopen", "zqmpending", "zqmsecret"]);
	for name in ["stranger@alice.test", "follower@alice.test", "idp-ident@alice"] {
		assert_eq!(tags(name).await, ["zqmopen"], "{name}");
	}
	for (id, ..) in posts {
		meta.delete_action(alice, id).await.unwrap();
	}
}

/// Store a finalized POST at alice under `id`, issued by `issuer`, with `status` and
/// `visibility`.
async fn seed_alice_post(
	fx: &Fixture,
	id: &str,
	issuer: &str,
	text: &str,
	status: char,
	visibility: Option<char>,
) {
	use cloudillo::meta_adapter::{
		Action, ActionId, FinalizeActionOptions, UpdateActionDataOptions,
	};
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let content = serde_json::to_string(text).unwrap();
	let row = Action {
		typ: "POST",
		issuer_tag: issuer,
		content: Some(content.as_str()),
		visibility,
		created_at: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let ActionId::AId(a_id) = meta.create_action(alice, &row, None).await.unwrap() else {
		panic!("{id} existed")
	};
	meta.finalize_action(alice, a_id, id, FinalizeActionOptions::default())
		.await
		.unwrap();
	if status != 'A' {
		let opts = UpdateActionDataOptions { status: Patch::Value(status), ..Default::default() };
		meta.update_action_data(alice, id, &opts).await.unwrap();
	}
}

/// `GET /api/actions{query}` at alice as `name`: the listed ids among `ids`.
async fn listed_among(fx: &Fixture, name: &str, query: &str, ids: &[&str]) -> Vec<String> {
	let s = fx.subject(name);
	let (status, body) = call(
		&fx.api,
		req(ALICE, Method::GET, &format!("/api/actions{query}"), bearer(s), Body::empty()),
	)
	.await;
	assert!(status.is_success(), "{name}: {status} {body}");
	let mut got: Vec<String> = body["data"]
		.as_array()
		.unwrap()
		.iter()
		.filter_map(|a| a["id"].as_str())
		.filter(|id| ids.contains(id))
		.map(ToOwned::to_owned)
		.collect();
	got.sort();
	got
}

async fn count_of(fx: &Fixture, name: &str, query: &str) -> u64 {
	let s = fx.subject(name);
	let uri = format!("/api/actions{query}&count=true");
	let (status, body) =
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
	assert!(status.is_success(), "{name}: {status} {body}");
	body["total"].as_u64().unwrap()
}

/// Pending moderation (`C`) rows list only for the tenant (and moderators) and for their own
/// issuer: a stranger sees its own pending post, not anyone else's.
#[tokio::test]
async fn list_hides_pending() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let stranger = fx.subject("stranger@alice.test").facts.id_tag.clone().unwrap();
	let (own, theirs) = ("a1~zqm-pend-owner", "a1~zqm-pend-stranger");
	let ids = [own, theirs];
	let q = "?type=POST";
	let cases: [(&str, &[&str]); 5] = [
		("owner@alice", &[own, theirs]),
		("stranger@alice.test", &[theirs]),
		("follower@alice.test", &[]),
		("anon@alice.test", &[]),
		("sharelink-w@alice", &[]),
	];
	// Counts cover every fixture POST: compare against the count before seeding.
	let mut before = Vec::new();
	for (name, _) in cases {
		before.push(count_of(fx, name, q).await);
	}
	seed_alice_post(fx, own, ALICE, "zqm owner pending", 'C', Some('P')).await;
	seed_alice_post(fx, theirs, &stranger, "zqm stranger pending", 'C', Some('P')).await;
	for ((name, want), before) in cases.into_iter().zip(before) {
		let got = listed_among(fx, name, q, &ids).await;
		assert_eq!(got, want, "{name}");
		let added = count_of(fx, name, q).await - before;
		assert_eq!(added, want.len() as u64, "{name} count");
	}
	// An explicit `status=active,confirmation` still limits `C` to the caller's own rows.
	let q = "?type=POST&status=active,confirmation";
	assert_eq!(listed_among(fx, "stranger@alice.test", q, &ids).await, [theirs]);
	for id in ids {
		fx.app.meta_adapter.delete_action(alice, id).await.unwrap();
	}
}

/// Stars are the owner's: `starred=true` and `userData` never surface them to anyone else,
/// including credentials that carry alice's id_tag without being her (share link, scoped key).
/// The via-embed credential runs through the same `names_tenant_without_being_it` filter as
/// the share link.
#[tokio::test]
async fn stars_stay_with_owner() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let id = "a1~zqm-starred";
	seed_alice_post(fx, id, ALICE, "zqm starred", 'A', Some('P')).await;
	fx.app
		.meta_adapter
		.update_action_user_data(alice, id, Patch::Value(true))
		.await
		.unwrap();
	let q = "?starred=true";
	let one = format!("/api/actions/{id}");

	assert_eq!(listed_among(fx, "owner@alice", q, &[id]).await, [id]);
	let owner = fx.subject("owner@alice");
	let (status, body) =
		call(&fx.api, req(ALICE, Method::GET, &one, bearer(owner), Body::empty())).await;
	assert!(status.is_success(), "owner: {status} {body}");
	assert_eq!(body["data"]["userData"]["starred"], true, "{body}");

	for name in [
		"sharelink-w@alice",
		"owner-scoped-w@alice",
		"stranger@alice.test",
		"follower@alice.test",
		"anon@alice.test",
	] {
		assert!(listed_among(fx, name, q, &[id]).await.is_empty(), "{name}");
		assert_eq!(count_of(fx, name, q).await, 0, "{name} count");
		let s = fx.subject(name);
		let (status, body) =
			call(&fx.api, req(ALICE, Method::GET, &one, bearer(s), Body::empty())).await;
		if status.is_success() {
			assert!(body["data"].get("userData").is_none(), "{name}: {body}");
		}
	}
	fx.app.meta_adapter.delete_action(alice, id).await.unwrap();
}

/// `GET /api/tags?source=posts` at a community: a closed room, a hat-relayed post and an `S`
/// (subscriber) post keep their tags from members who cannot list them. Followers enter no
/// supporter room and hold no SUBS on the `S` root; the leader's override lifts visibility,
/// not the closed room's roster. Relayed posts stay out of every caller's tag list (as the
/// home feed), the tenant's too.
#[tokio::test]
async fn tags_posts_guarded_club() {
	use cloudillo::meta_adapter::{Action, ActionId, FinalizeActionOptions};
	use cloudillo_core::channels::absolute_channel;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let closed = absolute_channel(CLUB, "closed-w");
	// (id, tag, visibility, channel, hat_tag, audience) — fields as `cur-chan-closed-w-post`
	// and `cur-hatrelay-own`.
	let posts = [
		("a1~zqmc-closed", "#zqmcclosed", Some('P'), Some(&*closed), None, None),
		("a1~zqmc-relay", "#zqmcrelay", Some('P'), None, Some(CLUB), Some("peer.test")),
		("a1~zqmc-subs", "#zqmcsubs", Some('S'), None, None, None),
		("a1~zqmc-open", "#zqmcopen", Some('P'), None, None, None),
	];
	for (id, text, visibility, channel, hat_tag, audience_tag) in posts {
		let content = serde_json::to_string(text).unwrap();
		let row = Action {
			typ: "POST",
			issuer_tag: CLUB,
			content: Some(content.as_str()),
			visibility,
			channel,
			hat_tag,
			audience_tag,
			created_at: cloudillo::types::Timestamp::now(),
			..Default::default()
		};
		let ActionId::AId(a_id) = meta.create_action(club, &row, None).await.unwrap() else {
			panic!("{id} existed")
		};
		meta.finalize_action(club, a_id, id, FinalizeActionOptions::default())
			.await
			.unwrap();
	}
	let tags = |name: &'static str| async move {
		let s = fx.subject(name);
		let uri = "/api/tags?source=posts&prefix=zqmc";
		let (status, body) =
			call(&fx.api, req(CLUB, Method::GET, uri, bearer(s), Body::empty())).await;
		assert!(status.is_success(), "{name}: {status} {body}");
		let mut got: Vec<String> = body["data"]
			.as_array()
			.unwrap()
			.iter()
			.map(|t| t["tag"].as_str().unwrap().to_owned())
			.collect();
		got.sort();
		got
	};
	let cases: [(&str, &[&str]); 4] = [
		("owner@club", &["zqmcclosed", "zqmcopen", "zqmcsubs"]),
		("m-leader@club.test", &["zqmcopen", "zqmcsubs"]),
		("m-follower@club.test", &["zqmcopen"]),
		("hatted@club", &["zqmcopen"]),
	];
	for (name, want) in cases {
		assert_eq!(tags(name).await, want, "{name}");
	}
	for (id, ..) in posts {
		meta.delete_action(club, id).await.unwrap();
	}
}

/// `GET /api/actions/user-data` refuses more than 100 ids; `PATCH …/user-data` with `{}`
/// changes nothing and answers the current star.
#[tokio::test]
async fn action_user_data_limits_and_noop() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let ids = (0..101).map(|i| format!("zqm-{i}")).collect::<Vec<_>>().join(",");
	let uri = format!("/api/actions/user-data?ids={ids}");
	let (status, body) =
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(owner), Body::empty())).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

	let id = "a1~zqm-star-noop";
	fx.app
		.meta_adapter
		.update_action_user_data(alice, id, Patch::Value(true))
		.await
		.unwrap();
	let uri = format!("/api/actions/{id}/user-data");
	let (status, body) =
		call(&fx.api, req(ALICE, Method::PATCH, &uri, bearer(owner), Body::from("{}"))).await;
	assert!(status.is_success(), "{status} {body}");
	assert_eq!(body["data"]["starred"], true, "{body}");
	fx.app
		.meta_adapter
		.update_action_user_data(alice, id, Patch::Null)
		.await
		.unwrap();
}

/// `?subType=none` lists text posts only; `?tag=` matches the post's hashtag exactly.
#[tokio::test]
async fn list_sub_type_none_and_tag() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let (tagged, plain) = ("a1~zqm-list-tagged", "a1~zqm-list-plain");
	let ids = [tagged, plain];
	seed_alice_post(fx, tagged, ALICE, "about #zqmlisttag", 'A', Some('P')).await;
	seed_alice_post(fx, plain, ALICE, "about #zqmlisttagx", 'A', Some('P')).await;
	let q = "?type=POST&subType=none";
	assert_eq!(listed_among(fx, "owner@alice", q, &ids).await, [plain, tagged]);
	let q = "?type=POST&subType=IMG";
	assert!(listed_among(fx, "owner@alice", q, &ids).await.is_empty());
	let q = "?type=POST&tag=zqmlisttag";
	assert_eq!(listed_among(fx, "owner@alice", q, &ids).await, [tagged]);
	assert_eq!(listed_among(fx, "stranger@alice.test", q, &ids).await, [tagged]);
	for id in ids {
		fx.app.meta_adapter.delete_action(alice, id).await.unwrap();
	}
}

/// An action's managed attachment entry carries the action's audience: a stranger reads
/// alice's Follower file through it, and loses that read when the action is deleted.
///
/// The fixture runs no scheduler, so this drives the adapter steps `ActionCreatorTask::run` and
/// the action delete take, under an action id with no `actions` row. Which rooms are stamped on
/// the entry (own rooms only) is unit-tested next to `is_local_channel` in `task.rs`.
#[tokio::test]
async fn managed_attachment_entry() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = "f1~zqm-alice-tenant-blob-f-active";
	let stranger = fx.subject("stranger@alice.test");
	let uri = format!("/api/files/{file}/descriptor");
	let read = || call(&fx.api, req(ALICE, Method::GET, &uri, bearer(stranger), Body::empty()));

	assert!(!read().await.0.is_success(), "stranger reads alice's Follower file");
	let action = "a1~managed-entry-test";
	let ma = &fx.app.meta_adapter;
	let entry = ma
		.create_managed_entry(alice, file, "zqm", Some(action), Some('P'), None)
		.await
		.unwrap();
	let again = ma
		.create_managed_entry(alice, file, "zqm", Some(action), Some('P'), None)
		.await
		.unwrap();
	assert_eq!(entry, again, "one managed entry per (file, action)");
	let (status, _) = read().await;
	assert!(status.is_success(), "stranger reads through the public managed entry: {status}");

	ma.delete_action(alice, action).await.unwrap();
	assert!(!read().await.0.is_success(), "the managed entry goes with its action");
	assert!(ma.read_file(alice, file).await.unwrap().is_some(), "the user entry stays");
}

/// A hidden (legacy) entry never lists, whoever asks: the `hidden` filter is gone, so neither
/// the owner's scoped token nor a share link on the same root can reach it by listing.
#[tokio::test]
async fn hidden_rows_never_list() {
	use cloudillo::meta_adapter::UpdateFileOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "docchild-crdt-d-active").file_id.clone();
	let set_hidden = |hidden: bool| {
		let opts = UpdateFileOptions { hidden: Patch::Value(hidden), ..Default::default() };
		let file = file.clone();
		async move { fx.app.meta_adapter.update_file_data(alice, &file, &opts).await.unwrap() }
	};
	set_hidden(true).await;
	let lists = |name: &'static str| {
		let file = file.clone();
		async move {
			let s = fx.subject(name);
			let uri = format!("/api/files?contentId={file}");
			let r = req(ALICE, Method::GET, &uri, bearer(s), Body::empty());
			let (status, body) = call(&fx.api, r).await;
			assert!(status.is_success(), "{name}: {status} {body}");
			body.to_string().contains(&file)
		}
	};
	let owner = lists("owner-scoped-r@alice").await;
	let link = lists("sharelink-r@alice").await;
	set_hidden(false).await;
	assert!(!owner, "the owner's scoped token lists a hidden file");
	assert!(!link, "a share link lists a hidden file");
}

/// A stranger cannot tell a private file from a missing one: both answer the same 404 and code.
#[tokio::test]
async fn private_and_missing_file_answer_the_same_404() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let s = fx.subject("stranger@alice.test");
	let private = alice_file(fx, "docchild-crdt-d-active").file_id.clone();
	let mut seen = Vec::new();
	for id in [private.as_str(), "f1~zqm-no-such-file"] {
		let uri = format!("/api/files/{id}");
		let (st, b) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert_eq!(st, StatusCode::NOT_FOUND, "{id}: {b}");
		seen.push(b["error"]["code"].clone());
	}
	assert_eq!(seen[0], seen[1], "private vs missing file codes differ");
}

/// A hat's APRV relaying a hatted POST into a club room: `(id, signer, POST ch, APRV ch,
/// expected)`. Signer `peer` is the hat; `stranger` is a fresh issuer with no authority.
type HatAprvRow =
	(&'static str, &'static str, Option<&'static str>, Option<&'static str>, &'static str);
const HAT_APRV_ROOM: &[HatAprvRow] = &[
	("HCH-01", "peer", Some("@club.test~open-contrib"), Some("@club.test~open-contrib"), "Allow"),
	// The subject's own gate still applies: the hat maps to contributor.
	("HCH-02", "peer", Some("@club.test~mods"), Some("@club.test~mods"), "Deny"),
	("HCH-03", "peer", Some("@club.test~closed-w"), Some("@club.test~closed-w"), "Deny"),
	(
		"HCH-04",
		"stranger",
		Some("@club.test~open-contrib"),
		Some("@club.test~open-contrib"),
		"Deny",
	),
	// The APRV may not claim a room its subject is not in.
	("HCH-05", "peer", None, Some("@club.test~mods"), "Deny"),
];

/// The APRV skips the room gate (its subject is gated on its own pass), so the bundled POST's
/// admission is what each row checks.
#[tokio::test]
async fn hat_aprv_room() {
	use cloudillo::auth_adapter::ActionToken;
	use cloudillo::types::Timestamp;
	use ops::{MARK, action_hash, admitted};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let mut rep = Report::new("hat-aprv-room");
	for (i, &(id, signer, post_ch, aprv_ch, want)) in HAT_APRV_ROOM.iter().enumerate() {
		rep.cell();
		let stranger;
		let signer = if signer == "peer" {
			&fx.peer
		} else {
			let c = InboxCell {
				host: CLUB,
				typ: "APRV",
				rel: Relation::None,
				target: false,
				hat: false,
				forged: false,
				ch: None,
			};
			stranger = seed_issuer(fx, &c, &format!("hat-aprv-room{i}"), "").await;
			&stranger
		};
		let h = &fx.hatted;
		let post = fixture::sign(
			h,
			&ActionToken {
				iss: h.id_tag.as_str().into(),
				k: h.key_id.as_str().into(),
				t: "POST".into(),
				h: Some(fx.peer.id_tag.as_str().into()),
				aud: Some(CLUB.into()),
				ch: post_ch.map(Into::into),
				c: Some(serde_json::json!(format!("{MARK} hat room {id}"))),
				iat: Timestamp::now(),
				..Default::default()
			},
		);
		let aprv = fixture::sign(
			signer,
			&ActionToken {
				iss: signer.id_tag.as_str().into(),
				k: signer.key_id.as_str().into(),
				t: "APRV".into(),
				aud: Some(CLUB.into()),
				sub: Some(action_hash(&post).into()),
				ch: aprv_ch.map(Into::into),
				c: Some(serde_json::json!({ "r": "contributor" })),
				iat: Timestamp::now(),
				..Default::default()
			},
		);
		let post_id = action_hash(&post);
		fx.app
			.meta_adapter
			.create_inbound_action(club, &post_id, &post, Some(&action_hash(&aprv)))
			.await
			.unwrap();
		let (status, _) = inbox_post(fx, CLUB, &aprv).await;
		let act =
			if status.is_success() { admitted(fx, club, &post_id).await } else { Actual::Deny };
		if act == Actual::Allow {
			let stored = fx.app.meta_adapter.get_action(club, &post_id).await.unwrap().unwrap();
			assert_eq!(stored.channel.as_deref(), post_ch, "{id}: stored POST's room");
		}
		let act = format!("{act:?}");
		if act != want {
			rep.add(Mismatch {
				op: "inbox:hat-aprv".into(),
				rule: id,
				expected: want.into(),
				actual: act,
				subject: signer.id_tag.clone(),
				object: post_ch.unwrap_or("open floor").into(),
			});
		}
	}
	rep.finish();
}

/// `?action=` attachment grant on alice: `(id, subject, file, action, expected)`. File `F`/`D`
/// is the Active tenant-owned Follower/Direct blob. Actions: `A1` alice → direct attaching F,
/// `A2` alice → direct attaching D, `A3` connected → stranger attaching D; `-` sends no hint.
type AttachRow = (&'static str, &'static str, char, &'static str, &'static str);
const ATTACHMENT_AUDIENCE: &[AttachRow] = &[
	("AAT-01", "direct@alice.test", 'F', "A1", "Allow"),
	("AAT-02", "direct@alice.test", 'D', "A2", "Allow"),
	("AAT-03", "direct@alice.test", 'D', "-", "Deny"),
	("AAT-04", "direct@alice.test", 'D', "A1", "Deny"),
	("AAT-05", "follower@alice.test", 'D', "A2", "Deny"),
	("AAT-06", "stranger@alice.test", 'D', "A3", "Deny"),
	("AAT-07", "sharelink-r@alice", 'D', "A2", "Deny"),
	("AAT-08", "idp-key@alice", 'D', "A2", "Deny"),
	("AAT-09", "anon@alice.test", 'D', "A2", "Deny"),
	("AAT-10", "direct@alice.test", 'D', "a1~zqm-nope", "Deny"),
];

/// An action's audience reads the action's attachments when it names the action
/// (`?action=`, sent by the audience's attachment sync). A deleted action grants nothing.
#[tokio::test]
async fn attachment_audience() {
	use cloudillo::meta_adapter::{Action, UpdateActionDataOptions};
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file =
		|vis: char| alice_file(fx, &format!("tenant-blob-{}-active", vis.to_ascii_lowercase()));
	let (f_file, d_file) = (file('F'), file('D'));
	let id_tag = |name: &str| {
		let s = fx.subject(name);
		s.facts.id_tag.clone().expect(name)
	};
	let (direct, connected, stranger) = (
		id_tag("direct@alice.test"),
		id_tag("connected@alice.test"),
		id_tag("stranger@alice.test"),
	);
	let seeds = [
		("A1", ALICE.to_owned(), &direct, f_file),
		("A2", ALICE.to_owned(), &direct, d_file),
		("A3", connected, &stranger, d_file),
	];
	for (name, issuer, audience, f) in &seeds {
		let action_id = format!("a1~zqm-attach-{name}");
		let attachments = [f.file_id.as_str()];
		fx.app
			.meta_adapter
			.create_action(
				alice,
				&Action {
					action_id: action_id.as_str(),
					typ: "POST",
					sub_typ: None,
					issuer_tag: issuer.as_str(),
					parent_id: None,
					root_id: None,
					audience_tag: Some(audience.as_str()),
					content: None,
					attachments: Some(attachments.to_vec()),
					subject: None,
					created_at: Timestamp::now(),
					expires_at: None,
					visibility: None,
					flags: None,
					x: None,
					hat_tag: None,
					channel: None,
					via: None,
				},
				None,
			)
			.await
			.unwrap();
		let opts = UpdateActionDataOptions { status: Patch::Value('A'), ..Default::default() };
		fx.app.meta_adapter.update_action_data(alice, &action_id, &opts).await.unwrap();
	}
	let probe = |id: &'static str, subject: &'static str, path: String| async move {
		let s = fx.subject(subject);
		let (status, body) =
			call(&fx.api, req(ALICE, Method::GET, &path, bearer(s), Body::empty())).await;
		assert!(
			status.is_success() || status.is_client_error(),
			"{id}: unexpected {status} {body}"
		);
		if status.is_success() { "Allow" } else { "Deny" }
	};
	let query = |action: &str| match action {
		"-" => String::new(),
		a if a.starts_with("a1~") => format!("?action={a}"),
		a => format!("?action=a1~zqm-attach-{a}"),
	};
	let mut rep = Report::new("attachment-audience");
	let mut check =
		|id: &'static str, subject: &'static str, object: &str, want: &str, act: &str| {
			rep.cell();
			if act != want {
				rep.add(Mismatch {
					op: "file:read:action-hint".into(),
					rule: id,
					expected: want.into(),
					actual: act.into(),
					subject: subject.into(),
					object: object.into(),
				});
			}
		};
	for &(id, subject, vis, action, want) in ATTACHMENT_AUDIENCE {
		let f = if vis == 'F' { f_file } else { d_file };
		let path = format!("/api/files/{}/descriptor{}", f.file_id, query(action));
		let act = probe(id, subject, path.clone()).await;
		check(id, subject, &path, want, act);
	}
	// The variant route shares the guard (the `b` id resolves to its file).
	let blob = d_file.blob_id.as_deref().expect("blob variant");
	let path = format!("/api/variants/{blob}{}", query("A2"));
	let act = probe("AAT-02v", "direct@alice.test", path.clone()).await;
	check("AAT-02v", "direct@alice.test", &path, "Allow", act);

	// Metadata shares the guard and reports the level the `?action=` grant gives. Probed again
	// once the content also has the managed entry publishing adds: the id then names two
	// entries, which must not 409.
	let meta_rows: &[AttachRow] = &[
		("AAT-02m", "direct@alice.test", 'D', "A2", "Allow"),
		("AAT-03m", "direct@alice.test", 'D', "-", "Deny"),
		("AAT-06m", "stranger@alice.test", 'D', "A3", "Deny"),
	];
	let a2 = "a1~zqm-attach-A2";
	for managed in [false, true] {
		if managed {
			fx.app
				.meta_adapter
				.create_managed_entry(alice, &d_file.file_id, "x", Some(a2), Some('F'), None)
				.await
				.unwrap();
		}
		for &(id, subject, _, action, want) in meta_rows {
			let path = format!("/api/files/{}/metadata{}", d_file.file_id, query(action));
			let s = fx.subject(subject);
			let (status, body) =
				call(&fx.api, req(ALICE, Method::GET, &path, bearer(s), Body::empty())).await;
			assert!(status.is_success() || status.is_client_error(), "{id}: {status} {body}");
			if status.is_success() {
				assert_eq!(body["data"]["accessLevel"], "read", "{id}: {body}");
			}
			assert_ne!(status, StatusCode::CONFLICT, "{id}: {body}");
			let act = if status.is_success() { "Allow" } else { "Deny" };
			check(id, subject, &path, want, act);
		}
	}
	fx.app.meta_adapter.delete_managed_entries(alice, a2).await.unwrap();

	// FC-164: a mirror's access is its upstream's; naming an action that attaches it grants
	// nothing (`action_attachment_level`). Metadata is the probe: a reference has no bytes.
	let mirror = alice_file(fx, "mirroredplacer-blob-d-active");
	let a4 = "a1~zqm-attach-A4";
	let attachments = [mirror.file_id.as_str()];
	let mut a = row(a4, "POST", ALICE);
	a.audience_tag = Some(direct.as_str());
	a.attachments = Some(attachments.to_vec());
	seed_row(fx, alice, &a, None).await;
	let path = format!("/api/files/{}/metadata?action={a4}", mirror.file_id);
	let act = probe("FC-164", "direct@alice.test", path.clone()).await;
	check("FC-164", "direct@alice.test", &path, "Deny", act);

	// A deleted action grants nothing.
	let opts = UpdateActionDataOptions { status: Patch::Value('D'), ..Default::default() };
	fx.app
		.meta_adapter
		.update_action_data(alice, "a1~zqm-attach-A2", &opts)
		.await
		.unwrap();
	let path = format!("/api/files/{}/descriptor{}", d_file.file_id, query("A2"));
	let act = probe("AAT-11", "direct@alice.test", path.clone()).await;
	check("AAT-11", "direct@alice.test", &path, "Deny", act);
	rep.finish();
}

// vim: ts=4

/// A direct share created through the API after v58 is keyed by the entry: it grants, and
/// PATCH / DELETE find it again. The stranger is denied before and after. A manager of one
/// file cannot reach another file's share through its own path (404).
#[tokio::test]
async fn share_lifecycle() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "tenant-blob-d-active").entry_id.clone();
	let subj = |n: &str| fx.subject(n);
	let (owner, stranger) = (subj("owner@alice"), subj("stranger@alice.test"));
	let stranger_tag = stranger.facts.id_tag.clone().expect("stranger id_tag");
	let send = |s: &'static subjects::Subject, m: Method, uri: String, body: String| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(s), Body::from(body))).await
	};
	let meta = format!("/api/files/{file}/metadata");
	let shares = format!("/api/files/{file}/shares");

	let (st, _) = send(stranger, Method::GET, meta.clone(), String::new()).await;
	assert!(!st.is_success(), "stranger reads a private file: {st}");

	let body =
		format!(r#"{{"subjectType":"user","subjectId":"{stranger_tag}","permission":"read"}}"#);
	let (st, created) = send(owner, Method::POST, shares.clone(), body).await;
	assert!(st.is_success(), "create share: {st} {created}");
	let id = created["data"]["id"]
		.as_str()
		.and_then(|s| s.parse::<i64>().ok())
		.expect("share id");
	let entry_id = fx.app.meta_adapter.read_file(alice, &file).await.unwrap().unwrap().entry_id;
	assert_eq!(created["data"]["resourceId"].as_str(), Some(&*entry_id), "keyed by entry");

	let (st, body) = send(stranger, Method::GET, meta.clone(), String::new()).await;
	assert!(st.is_success(), "the new share grants: {st} {body}");

	let one = format!("{shares}/{id}");
	// Write is not Admin: only the owner (or an Admin grantee) manages the file's shares.
	for n in ["g-write@alice.test", "g-read@alice.test", "stranger@alice.test"] {
		let s = subj(n);
		let (st, _) = send(s, Method::PATCH, one.clone(), r#"{"permission":"write"}"#.into()).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{n} updates a share");
		let (st, _) = send(s, Method::DELETE, one.clone(), String::new()).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{n} deletes a share");
	}
	// Link and scoped credentials manage no share; the owner's PATCH below finds it intact.
	for n in ["sharelink-w@alice", "sharelink-a@alice", "owner-scoped-w@alice"] {
		let s = subj(n);
		let (st, _) = send(s, Method::PATCH, one.clone(), r#"{"permission":"write"}"#.into()).await;
		assert_eq!(ops::status_class(st), Actual::Deny, "{n} updates a share: {st}");
		let (st, _) = send(s, Method::DELETE, one.clone(), String::new()).await;
		assert_eq!(ops::status_class(st), Actual::Deny, "{n} deletes a share: {st}");
	}
	// Another file's share id under this file's path.
	let other = alice_file(fx, "tenant-blob-f-active");
	let theirs = fx
		.app
		.meta_adapter
		.list_share_entries(alice, 'F', &other.entry_id, None, None)
		.await
		.unwrap();
	let foreign = format!("{shares}/{}", theirs.first().expect("seeded share").id);
	let (st, _) =
		send(owner, Method::PATCH, foreign.clone(), r#"{"permission":"write"}"#.into()).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "PATCH another file's share");
	let (st, _) = send(owner, Method::DELETE, foreign, String::new()).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "DELETE another file's share");
	let left = fx
		.app
		.meta_adapter
		.list_share_entries(alice, 'F', &other.entry_id, None, None)
		.await
		.unwrap();
	assert_eq!(left.len(), theirs.len(), "another file's share was deleted");

	let (st, body) =
		send(owner, Method::PATCH, one.clone(), r#"{"permission":"write"}"#.into()).await;
	assert!(st.is_success(), "update share: {st} {body}");
	let (st, body) = send(owner, Method::DELETE, one, String::new()).await;
	assert!(st.is_success(), "delete share: {st} {body}");

	let (st, _) = send(stranger, Method::GET, meta, String::new()).await;
	assert!(!st.is_success(), "the deleted share still grants: {st}");
}

/// Revoking a share link (`DELETE /api/refs/{id}`) ends the access its minted token carries;
/// downgrading or expiring it does too (401: the credential itself is dead).
#[tokio::test]
async fn revoked_share_link_stops_working() {
	use cloudillo::meta_adapter::UpdateRefOptions;
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "tenant-blob-d-active");
	let tok = link_token(fx, alice, ALICE, "zqref-gf4-revoke", &file.entry_id, 'R').await;
	let meta = format!("/api/files/{}/metadata", file.file_id);
	let read = || call(&fx.api, req(ALICE, Method::GET, &meta, Some(&tok), Body::empty()));
	let (st, b) = read().await;
	assert!(st.is_success(), "the link reads its file: {st} {b}");
	let owner = fx.subject("owner@alice");
	let r = req(ALICE, Method::DELETE, &ref_url("zqref-gf4-revoke"), bearer(owner), Body::empty());
	let (st, b) = call(&fx.api, r).await;
	assert!(st.is_success(), "owner revokes the link: {st} {b}");
	let (st, b) = read().await;
	assert_eq!(ops::status_class(st), Actual::Deny, "a revoked link still reads: {st} {b}");

	let tok = link_token(fx, alice, ALICE, "zqref-gf4-down", &file.entry_id, 'W').await;
	let read = || call(&fx.api, req(ALICE, Method::GET, &meta, Some(&tok), Body::empty()));
	assert!(read().await.0.is_success(), "the W link reads its file");
	let down = Body::from(r#"{"accessLevel":"read"}"#);
	let r = req(ALICE, Method::PATCH, &ref_url("zqref-gf4-down"), bearer(owner), down);
	let (st, b) = call(&fx.api, r).await;
	assert!(st.is_success(), "owner downgrades the link: {st} {b}");
	let (st, b) = read().await;
	assert_eq!(st, StatusCode::UNAUTHORIZED, "a downgraded link's W token still works: {b}");

	// The REST API refuses a past expiry, so the adapter sets one.
	let tok = link_token(fx, alice, ALICE, "zqref-gf4-exp", &file.entry_id, 'R').await;
	let read = || call(&fx.api, req(ALICE, Method::GET, &meta, Some(&tok), Body::empty()));
	assert!(read().await.0.is_success(), "the R link reads its file");
	let past = Timestamp(Timestamp::now().0 - 3600);
	let opts = UpdateRefOptions { expires_at: Patch::Value(past), ..Default::default() };
	fx.app
		.meta_adapter
		.update_ref(alice, &cloudillo::hasher::ref_hash("zqref-gf4-exp"), &opts)
		.await
		.unwrap();
	let (st, b) = read().await;
	assert_eq!(st, StatusCode::UNAUTHORIZED, "an expired link's token still works: {b}");
}

/// One BLOB, two entries: a public one behind a share link and a Direct one in a room. The
/// link lists only its own entry; the room placement's name and id never leak.
#[tokio::test]
async fn share_link_sees_only_its_entry() {
	use cloudillo::meta_adapter::{CreateRefOptions, SHARE_FILE_REF_TYPE};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let room = format!("@{ALICE}~close-friends");
	let public = seed_blob(fx, alice, "multi", "zqm-multi-public", Some('P'), None, None).await;
	let secret = seed_blob(fx, alice, "multi", "zqm-multi-secret", None, Some(&room), None).await;
	let secret_content = meta.read_file(alice, &secret).await.unwrap().expect("secret entry");
	assert_eq!(
		secret_content.index_id(),
		"f1~zqm-multi",
		"the second upload must dedup onto the same content"
	);
	meta.create_ref(
		alice,
		"zqref-multi",
		&CreateRefOptions {
			typ: SHARE_FILE_REF_TYPE.into(),
			description: None,
			expires_at: None,
			count: None,
			resource_id: Some(public.to_string()),
			access_level: Some('R'),
			params: None,
			created_by: None,
		},
	)
	.await
	.unwrap();

	let mint = post_q(ALICE, "/api/auth/access-token?refId=zqref-multi", None);
	let (st, body) = call(&fx.api, mint).await;
	assert!(st.is_success(), "mint: {st} {body}");
	let token = find_str(&body, "token").expect("link token");
	let get = |uri: String| {
		let token = token.clone();
		async move { call(&fx.api, req(ALICE, Method::GET, &uri, Some(&token), Body::empty())).await }
	};

	let (st, list) = get("/api/files".into()).await;
	assert!(st.is_success(), "list: {st} {list}");
	let list = list.to_string();
	assert!(list.contains(&*public), "the link's own entry is listed: {list}");
	assert!(!list.contains(&*secret), "the room entry leaked: {list}");
	assert!(!list.contains("zqm-multi-secret"), "the room entry's name leaked: {list}");

	let (st, _) = get(format!("/api/files/{}/metadata", secret)).await;
	assert!(!st.is_success(), "the link reads the room entry: {st}");

	// Search: the link's hits carry its own entry's name, never the sibling's.
	cloudillo_search::objects::index_file(&fx.app, alice, "f1~zqm-multi")
		.await
		.unwrap();
	let (st, hits) = get("/api/search?q=multi".into()).await;
	assert!(st.is_success(), "search: {st} {hits}");
	let hits = hits.to_string();
	assert!(hits.contains("zqm-multi-public"), "the linked entry is found: {hits}");
	assert!(!hits.contains("zqm-multi-secret"), "the sibling's name leaked: {hits}");

	// The link token does no placement write on the sibling entry.
	let secret_uri = format!("/api/files/{}", secret);
	for (m, body) in [(Method::PATCH, r#"{"fileName":"zqm-pwned"}"#), (Method::DELETE, "")] {
		let r = req(ALICE, m.clone(), &secret_uri, Some(&token), Body::from(body));
		let (st, _) = call(&fx.api, r).await;
		assert!(!st.is_success(), "link token {m} on the sibling entry: {st}");
	}

	let subj = |n: &str| fx.subject(n);
	let (owner, stranger) = (subj("owner@alice"), subj("stranger@alice.test"));
	let send = |s: &'static subjects::Subject, m: Method, uri: String, body: &'static str| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(s), Body::from(body))).await
	};
	let descriptor = "/api/files/f1~zqm-multi/descriptor".to_owned();

	// Union over entries: a stranger reads the content through the public entry, but cannot list or
	// read the room entry.
	let (st, body) = send(stranger, Method::GET, descriptor.clone(), "").await;
	assert!(st.is_success(), "stranger reads via the public entry: {st} {body}");
	let (st, _) = send(stranger, Method::GET, format!("{secret_uri}/metadata"), "").await;
	assert!(!st.is_success(), "stranger reads the room entry: {st}");
	let (_, list) =
		send(stranger, Method::GET, "/api/files?contentId=f1~zqm-multi".into(), "").await;
	let list = list.to_string();
	assert!(!list.contains(&*secret), "stranger lists the room entry: {list}");
	assert!(!list.contains("zqm-multi-secret"), "stranger sees the room entry's name: {list}");

	// A content id naming two entries is ambiguous on a placement endpoint.
	let content_uri = "/api/files/f1~zqm-multi".to_owned();
	let (st, body) = send(owner, Method::PATCH, content_uri, r#"{"fileName":"zqm-x"}"#).await;
	// A placement endpoint takes the entry id only, so a content id is not found.
	assert_eq!(st, StatusCode::NOT_FOUND, "content id on a placement: {body}");

	// Trashing the public entry leaves the stranger nothing: the room entry is Direct.
	let (st, body) = send(owner, Method::DELETE, format!("/api/files/{}", public), "").await;
	assert!(st.is_success(), "trash the public entry: {st} {body}");
	let (st, _) = send(stranger, Method::GET, descriptor, "").await;
	assert!(!st.is_success(), "a trashed public entry still grants: {st}");
	// Nor does the link to it find anything any more.
	cloudillo_search::objects::index_file(&fx.app, alice, "f1~zqm-multi")
		.await
		.unwrap();
	let (st, hits) = get("/api/search?q=multi".into()).await;
	assert!(st.is_success(), "search: {st} {hits}");
	assert!(!hits.to_string().contains("f1~zqm-multi"), "a trashed link finds the content: {hits}");
}

/// Seed one Active BLOB entry over content `f1~zqm-{key}` (dedup on a repeat): its `entry_id`.
/// With `upstream` set it is a reference instead: an entry naming the content, holding no bytes.
async fn seed_blob(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	key: &str,
	name: &str,
	visibility: Option<char>,
	channel: Option<&str>,
	upstream: Option<&str>,
) -> Box<str> {
	use cloudillo::meta_adapter::{CreateFile, FileId, FileVariant};
	let meta = &fx.app.meta_adapter;
	let blob = format!("b1~zqm-{key}");
	let created = meta
		.create_file(
			tn,
			CreateFile {
				preset: Some("standard".into()),
				orig_variant_id: Some(blob.as_str().into()),
				// A reference names its content up front; an upload learns it at finalize.
				file_id: upstream.map(|_| format!("f1~zqm-{key}").into()),
				content_type: "text/plain".into(),
				file_name: name.into(),
				file_tp: Some("BLOB".into()),
				visibility,
				channel: channel.map(Into::into),
				upstream_tag: upstream.map(Into::into),
				status: upstream.map(|_| cloudillo::meta_adapter::FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap();
	if let FileId::FId(f_id) = created.file_id {
		let variant = FileVariant {
			variant_id: blob.as_str(),
			variant: "orig",
			format: "txt",
			size: 1,
			resolution: (0, 0),
			available: true,
			global: false,
			duration: None,
			bitrate: None,
			page_count: None,
		};
		meta.create_file_variant(tn, f_id, variant).await.unwrap();
		meta.finalize_file(tn, f_id, &format!("f1~zqm-{key}")).await.unwrap();
	}
	created.entry_id
}

/// Rooms as drives on club: a room folder's child lands in the room and
/// only who may enter the room creates there; a cross-drive move of a folder the caller does not
/// own needs a moderator and re-stamps the subtree; a room holding files cannot be deleted; one
/// image in two rooms is read by each room's members through its own entry.
#[tokio::test]
async fn room_drives() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
		call(&fx.api, req(CLUB, m, &uri, bearer(subj(n)), body)).await
	};
	let room = "@club.test~open-contrib";
	let mk = |n: &'static str, v: serde_json::Value| send(n, Method::POST, "/api/files".into(), v);
	let (st, body) = mk(
		"owner@club",
		serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-room-dir", "channel": room }),
	)
	.await;
	assert!(st.is_success(), "room folder: {st} {body}");
	let dir = find_str(&body, "id").expect("folder id");
	let child = |name: &str| {
		serde_json::json!({
			"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": name, "parentId": dir,
		})
	};

	// The child takes the folder's room.
	let (st, body) = mk("owner@club", child("zqm-room-child")).await;
	assert!(st.is_success(), "create in room folder: {st} {body}");
	let kid = find_str(&body, "id").expect("child id");
	let channel = |id: String| async move {
		meta.read_file(club, &id)
			.await
			.unwrap()
			.expect("entry")
			.channel
			.map(String::from)
	};
	assert_eq!(channel(kid.clone()).await.as_deref(), Some(room), "child stamped with the room");

	for n in [
		"m-follower@club.test",
		"m-supporter@club.test",
		"stranger@club.test",
		"g-write@club.test",
	] {
		let (st, body) = mk(n, child("zqm-room-intruder")).await;
		assert!(st.is_client_error(), "{n} creates in a room folder: {st} {body}");
	}

	// Cross-drive move of the tenant's folder to the main drive.
	let to_main = serde_json::json!({ "parentId": null, "channel": null });
	let uri = format!("/api/files/{dir}");
	for n in [
		"m-contributor@club.test",
		"m-follower@club.test",
		"m-supporter@club.test",
		"g-write@club.test",
		"stranger@club.test",
		"anon@club.test",
		"sharelink-w@club",
	] {
		let (st, body) = send(n, Method::PATCH, uri.clone(), to_main.clone()).await;
		assert!(st.is_client_error(), "{n} moves another's folder across drives: {st} {body}");
		assert_eq!(channel(kid.clone()).await.as_deref(), Some(room), "{n}: subtree unchanged");
	}

	// The room holds files, so it cannot be deleted.
	let (st, body) = send(
		"owner@club",
		Method::DELETE,
		"/api/channels/open-contrib".into(),
		serde_json::Value::Null,
	)
	.await;
	assert_eq!(st, StatusCode::CONFLICT, "delete a room with files: {body}");
	let count = body["error"]["details"]["fileCount"].as_u64().unwrap_or(0);
	assert!(count >= 2, "fileCount counts the folder subtree: {body}");

	// The moderator's move re-stamps the whole subtree; ids do not change.
	let (st, body) = send("m-moderator@club.test", Method::PATCH, uri, to_main).await;
	assert!(st.is_success(), "moderator moves across drives: {st} {body}");
	assert_eq!(channel(dir.clone()).await, None, "folder in the main drive");
	assert_eq!(channel(kid.clone()).await, None, "child re-stamped to the main drive");

	// One image, two rooms; each room's member reads it through that room's entry.
	let key = "two-rooms";
	seed_blob(fx, club, key, "zqm-oc", Some('P'), Some(room), None).await;
	seed_blob(fx, club, key, "zqm-mods", Some('P'), Some("@club.test~mods"), None).await;
	let desc = format!("/api/files/f1~zqm-{key}/descriptor");
	for (n, ok) in [
		("m-contributor@club.test", true),
		("m-moderator@club.test", true),
		("m-supporter@club.test", false),
		("stranger@club.test", false),
	] {
		let (st, body) = send(n, Method::GET, desc.clone(), serde_json::Value::Null).await;
		assert_eq!(st.is_success(), ok, "{n} reads the two-room image: {st} {body}");
	}

	// An off-roster moderator with a W share may write but not move across drives.
	let closed = "@club.test~closed-w";
	let (st, body) = mk(
		"owner@club",
		serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-closed-dir", "channel": closed }),
	)
	.await;
	assert!(st.is_success(), "closed-w folder: {st} {body}");
	let cdir = find_str(&body, "id").expect("folder id");
	let sh = cloudillo::meta_adapter::CreateShareEntry {
		subject_type: 'U',
		subject_id: subj("m-moderator@club.test").facts.id_tag.clone().expect("id_tag"),
		permission: 'W',
		expires_at: None,
	};
	meta.create_share_entry(club, 'F', &cdir, CLUB, &sh).await.unwrap();
	let curi = format!("/api/files/{cdir}");
	let rename = serde_json::json!({ "fileName": "zqm-closed-dir2" });
	let (st, body) = send("m-moderator@club.test", Method::PATCH, curi.clone(), rename).await;
	assert!(st.is_success(), "W-shared moderator renames: {st} {body}");
	let to_main = serde_json::json!({ "parentId": null, "channel": null });
	let (st, body) = send("m-moderator@club.test", Method::PATCH, curi, to_main).await;
	assert!(st.is_client_error(), "off-roster moderator moves across drives: {st} {body}");
	assert_eq!(channel(cdir).await.as_deref(), Some(closed), "folder stays in closed-w");
}

/// The change feed (`GET /api/file-changes`): an entry moved and renamed out of the root comes
/// back as a bare `gone` marker without its new name, a trashed one as `gone`; an entry the
/// caller cannot read — inside the root in a room it cannot enter (a lower role), or a private
/// entry elsewhere in the tenant (stranger, follower, grantee) — comes back not at all; a cursor
/// older than a tombstone purge is 410. The purge runs on the disposable `trash` tenant: on
/// alice or club it would turn every `since=0` curated row into a 410.
#[tokio::test]
async fn file_change_feed() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	use serde_json::{Value, json};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let subj = |n: &str| fx.subject(n);
	let send = |host: &'static str, n: &'static str, m: Method, uri: String, v: Value| async move {
		let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
		call(&fx.api, req(host, m, &uri, bearer(subj(n)), body)).await
	};
	let mk = |host: &'static str, n: &'static str, v: Value| async move {
		let (st, body) = send(host, n, Method::POST, "/api/files".into(), v).await;
		assert!(st.is_success(), "{n} creates: {st} {body}");
		find_str(&body, "id").expect("entry id")
	};
	let fldr = |name: &str, parent: Option<&str>| json!({ "fileType": "FLDR", "fileName": name, "parentId": parent });
	// Every change under `root` since `since`, all pages.
	let feed = |host: &'static str, n: &'static str, root: String, since: i64| async move {
		let mut out = Vec::new();
		let mut q = format!("since={since}");
		loop {
			let uri = format!("/api/file-changes?root={root}&limit=1000&{q}");
			let (st, body) = send(host, n, Method::GET, uri, Value::Null).await;
			assert_eq!(st, StatusCode::OK, "{n} reads the feed of {root}: {body}");
			let data = &body["data"];
			out.extend(data["changes"].as_array().cloned().unwrap_or_default());
			match data["next"].as_str() {
				Some(next) => q = format!("since={}&after={next}", data["cursor"]),
				None => break out,
			}
		}
	};
	let find = |rows: &[Value], id: &str| rows.iter().find(|r| r["id"] == id).cloned();
	let assert_gone = |r: &Value, what: &str| {
		let mut keys: Vec<_> =
			r.as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
		keys.sort();
		assert_eq!(keys, ["gone", "id", "updatedAt"], "{what}: a bare gone marker: {r}");
		assert_eq!(r["gone"].as_bool(), Some(true), "{what}: {r}");
	};

	// Moved and renamed out of the root, and trashed inside it.
	let o = "owner@alice";
	let root = mk(ALICE, o, fldr("zqm-feed-root", None)).await;
	let out = mk(ALICE, o, fldr("zqm-feed-out", None)).await;
	let moved = mk(ALICE, o, fldr("zqm-feed-moved", Some(root.as_str()))).await;
	let trashed = mk(ALICE, o, fldr("zqm-feed-trashed", Some(root.as_str()))).await;
	let rows = feed(ALICE, o, root.clone(), 0).await;
	for id in [&moved, &trashed] {
		let r = find(&rows, id).expect("an entry inside the root is listed");
		assert!(r.get("gone").is_none() && r["fileName"].is_string(), "a full row: {r}");
	}
	let uri = format!("/api/files/{moved}");
	let (st, body) = send(ALICE, o, Method::PATCH, uri.clone(), json!({ "parentId": out })).await;
	assert!(st.is_success(), "move out: {st} {body}");
	let rename = json!({ "fileName": "zqm-feed-renamed" });
	let (st, body) = send(ALICE, o, Method::PATCH, uri, rename).await;
	assert!(st.is_success(), "rename: {st} {body}");
	let uri = format!("/api/files/{trashed}");
	let (st, body) = send(ALICE, o, Method::DELETE, uri, Value::Null).await;
	assert!(st.is_success(), "trash: {st} {body}");
	let rows = feed(ALICE, o, root, 0).await;
	assert_gone(&find(&rows, &moved).expect("moved out: still reported"), "moved out");
	assert_gone(&find(&rows, &trashed).expect("trashed: still reported"), "trashed");
	let all = Value::Array(rows).to_string();
	assert!(!all.contains("zqm-feed-renamed"), "the root's feed names the moved entry: {all}");
	// Where it went, it is a full row.
	let rows = feed(ALICE, o, out, 0).await;
	let r = find(&rows, &moved).expect("listed in its new folder");
	assert_eq!(r["fileName"], "zqm-feed-renamed", "{r}");

	// Inside a folder the contributor reads, but in `mods`, which needs a moderator.
	let club = fx.tenants.club.tn_id;
	let folder = fx
		.objs
		.iter()
		.find_map(|o| match o {
			fixture::Obj::File(f) if f.tn_id == club && f.spec.name == "folder-blob-d-active" => {
				Some(f.entry_id.clone())
			}
			_ => None,
		})
		.expect("club folder");
	let c = "m-contributor@club.test";
	let mine = mk(CLUB, c, fldr("zqm-feed-mine", Some(folder.as_str()))).await;
	let in_mods = fx
		.app
		.meta_adapter
		.create_file(
			club,
			CreateFile {
				file_name: "zqm-feed-mods".into(),
				file_tp: Some("FLDR".into()),
				content_type: "cloudillo/folder".into(),
				parent_id: Some(folder.clone().into()),
				channel: Some("@club.test~mods".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap()
		.entry_id;
	let rows = feed(CLUB, c, folder.clone(), 0).await;
	let r = find(&rows, &mine).expect("own entry in the folder");
	assert!(r.get("gone").is_none(), "own entry in full: {r}");
	// Not even as `gone`: the feed never names an entry the caller cannot read.
	assert!(find(&rows, &in_mods).is_none(), "unenterable room entry named to a contributor");
	let rows = feed(CLUB, "owner@club", folder, 0).await;
	let r = find(&rows, &in_mods).expect("room entry, owner");
	assert_eq!(r["fileName"], "zqm-feed-mods", "the owner enters the room: {r}");

	// A private entry elsewhere in the tenant, changed after a public folder: no subject who
	// reads the folder (or follows `__root__`) learns its id, as a row or as `gone`. The guest,
	// share-link and `idp_` refusals are curated (MG-726..MG-729, MG-745, MG-795).
	let alice = fx.tenants.alice.tn_id;
	let pub_dir = fx
		.app
		.meta_adapter
		.create_file(
			alice,
			CreateFile {
				file_name: "zqm-feed-public".into(),
				file_tp: Some("FLDR".into()),
				content_type: "cloudillo/folder".into(),
				visibility: Some('P'),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap()
		.entry_id;
	let secret = mk(ALICE, o, fldr("zqm-feed-secret", None)).await;
	let rename = json!({ "fileName": "zqm-feed-secret2" });
	let (st, body) = send(ALICE, o, Method::PATCH, format!("/api/files/{secret}"), rename).await;
	assert!(st.is_success(), "rename the private entry: {st} {body}");
	for n in ["stranger@alice.test", "follower@alice.test", "g-read@alice.test"] {
		for root in [pub_dir.to_string(), "__root__".to_owned()] {
			let rows = feed(ALICE, n, root.clone(), 0).await;
			assert!(find(&rows, &secret).is_none(), "{n} learns a private id from {root}");
		}
	}
	let rows = feed(ALICE, o, "__root__".to_owned(), 0).await;
	assert!(find(&rows, &secret).is_some(), "the owner sees its own entry");
	// A fresh request rewinds 10s: a row stamped 5s before `since` (a late commit) comes back.
	let now = cloudillo::types::Timestamp::now().0;
	let rows = feed(ALICE, o, "__root__".to_owned(), now + 5).await;
	assert!(find(&rows, &secret).is_some(), "a row 5s before a fresh since");
	let rows = feed(ALICE, o, "__root__".to_owned(), now + 60).await;
	assert!(find(&rows, &secret).is_none(), "the rewind is bounded");

	// A cursor older than the last tombstone purge: 410; a cursor after it reads.
	let trash = fx.tenants.trash.tn_id;
	let t = "owner@trash";
	let troot = mk(TRASH, t, fldr("zqm-feed-purge", None)).await;
	let doomed = seed_blob(fx, trash, "feed-doomed", "zqm-feed-doomed", None, None, None).await;
	for q in ["", "?permanent=true"] {
		let uri = format!("/api/files/{doomed}{q}");
		let (st, body) = send(TRASH, t, Method::DELETE, uri, Value::Null).await;
		assert!(st.is_success(), "delete{q}: {st} {body}");
	}
	let purged = fx.app.meta_adapter.purge_tombstones(trash).await.unwrap();
	assert!(purged >= 1, "a tombstone to purge");
	let uri = format!("/api/file-changes?root={troot}&since=0");
	let (st, body) = send(TRASH, t, Method::GET, uri, Value::Null).await;
	assert_eq!(st, StatusCode::GONE, "a cursor older than the purge: {body}");
	feed(TRASH, t, troot, cloudillo::types::Timestamp::now().0 + 1).await;
}

/// Trashing, then purging, one entry of a BLOB leaves the live sibling whole: its grantee still
/// reads the descriptor and the bytes, and the blob stays stored.
#[tokio::test]
async fn retiring_one_entry_keeps_the_sibling() {
	use cloudillo::blob_adapter::CreateBlobOptions;
	use cloudillo::meta_adapter::{CreateFile, CreateShareEntry};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let get = |n: &'static str, uri: String| async move {
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(subj(n)), Body::empty())).await
	};
	for (key, purge) in [("sib-trash", false), ("sib-purge", true)] {
		let blob = format!("b1~zqm-{key}");
		let blobs = &fx.app.blob_adapter;
		blobs.create_blob_buf(alice, &blob, b"x", &CreateBlobOptions {}).await.unwrap();
		let content = format!("f1~zqm-{key}");
		let a = seed_blob(fx, alice, key, &format!("zqm-{key}-a"), None, None, None).await;
		let opts = CreateFile { file_name: format!("zqm-{key}-b").into(), ..Default::default() };
		let b = meta.create_entry_for_content(alice, &content, opts).await.unwrap();
		let sh = CreateShareEntry {
			subject_type: 'U',
			subject_id: subj("g-read@alice.test").facts.id_tag.clone().expect("id_tag"),
			permission: 'R',
			expires_at: None,
		};
		meta.create_share_entry(alice, 'F', &b, ALICE, &sh).await.unwrap();
		let owner = subj("owner@alice");
		let qs: &[&str] = if purge { &["", "?permanent=true"] } else { &[""] };
		for q in qs {
			let uri = format!("/api/files/{a}{q}");
			let (st, body) =
				call(&fx.api, req(ALICE, Method::DELETE, &uri, bearer(owner), Body::empty())).await;
			assert!(st.is_success(), "{key}: delete A{q}: {st} {body}");
		}
		for uri in [format!("/api/files/{b}/descriptor"), format!("/api/files/{b}")] {
			let (st, body) = get("g-read@alice.test", uri.clone()).await;
			assert_eq!(st, StatusCode::OK, "{key}: B's grantee reads {uri}: {body}");
		}
		assert!(blobs.stat_blob(alice, &blob).await.is_some(), "{key}: the blob was dropped");
	}
}

/// Shares inherit down a folder chain: the closest ancestor's share decides (an inner `R`
/// under an outer `W` reads, never writes), and an expired inherited share grants nothing.
#[tokio::test]
async fn inherited_shares_take_the_closest_ancestor() {
	use cloudillo::meta_adapter::CreateShareEntry;
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), body)).await
	};
	let mk = |tp: &str, name: &str, parent: Option<&str>| {
		let v = serde_json::json!({
			"fileType": tp, "contentType": "cloudillo/quillo", "fileName": name, "parentId": parent,
		});
		async move {
			let (st, body) = send("owner@alice", Method::POST, "/api/files".into(), v).await;
			assert!(st.is_success(), "create {st} {body}");
			find_str(&body, "id").expect("id")
		}
	};
	let grantee = subj("g-folder@alice.test").facts.id_tag.clone().expect("id_tag");
	let share = |entry: String, permission: char, expires_at: Option<Timestamp>| {
		let sh = CreateShareEntry {
			subject_type: 'U',
			subject_id: grantee.clone(),
			permission,
			expires_at,
		};
		async move { meta.create_share_entry(alice, 'F', &entry, ALICE, &sh).await.unwrap() }
	};
	let n = "g-folder@alice.test";

	let outer = mk("FLDR", "zqm-inh-outer", None).await;
	let inner = mk("FLDR", "zqm-inh-inner", Some(&outer)).await;
	let doc = mk("CRDT", "zqm-inh-doc", Some(&inner)).await;
	share(outer.clone(), 'W', None).await;
	share(inner.clone(), 'R', None).await;
	let (st, body) =
		send(n, Method::GET, format!("/api/files/{doc}/metadata"), serde_json::Value::Null).await;
	assert!(st.is_success(), "the inner R reads: {st} {body}");
	let (st, body) =
		send(n, Method::PATCH, format!("/api/files/{doc}"), serde_json::json!({})).await;
	assert!(st.is_client_error(), "the outer W writes past the inner R: {st} {body}");

	let lapsed = mk("FLDR", "zqm-inh-lapsed", None).await;
	let doc = mk("CRDT", "zqm-inh-lapsed-doc", Some(&lapsed)).await;
	share(lapsed, 'W', Some(Timestamp::from_now(-60))).await;
	let (st, body) =
		send(n, Method::GET, format!("/api/files/{doc}/metadata"), serde_json::Value::Null).await;
	assert!(st.is_client_error(), "an expired inherited share reads: {st} {body}");
}

/// `n`'s request to its own host; a null `v` sends no body.
async fn send_as(
	fx: &Fixture,
	n: &str,
	m: Method,
	uri: String,
	v: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
	let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
	call(&fx.api, req(&fx.subject(n).host, m, &uri, bearer(fx.subject(n)), body)).await
}

fn id_tag_of(fx: &Fixture, n: &str) -> String {
	fx.subject(n).facts.id_tag.clone().expect("id_tag")
}

/// A permanent `'U'` share of `entry` to `who`, issued by `issuer`.
async fn share_to(
	fx: &Fixture,
	tn_id: cloudillo::types::TnId,
	issuer: &str,
	entry: String,
	who: String,
	permission: char,
) {
	use cloudillo::meta_adapter::CreateShareEntry;
	let sh = CreateShareEntry { subject_type: 'U', subject_id: who, permission, expires_at: None };
	fx.app
		.meta_adapter
		.create_share_entry(tn_id, 'F', &entry, issuer, &sh)
		.await
		.unwrap();
}

/// `/access` reports effective grants. FC-183, FC-248: the ancestor walk stops at the first
/// folder whose share set the caller may not read, so its grants are absent, while the folder's
/// writer sees them named (FC-249).
/// FC-207: per idTag the closest grant wins (a direct `R` over an inherited `W`). FC-208: the
/// audience follows the visibility, FC-237 for Direct. FC-209: room details go only to who may
/// enter the room; FC-238: a deleted room has none.
#[tokio::test]
async fn access_reports_effective_grants() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let id_tag = |n: &str| id_tag_of(fx, n);
	let send = |n: &'static str, m, uri, v| send_as(fx, n, m, uri, v);
	let access = |n: &'static str, entry: &str| {
		let uri = format!("/api/files/{entry}/access");
		async move {
			let (st, body) = send(n, Method::GET, uri, serde_json::Value::Null).await;
			assert!(st.is_success(), "{n} reads access: {st} {body}");
			body
		}
	};
	let mk = |tp: &str, name: &str, parent: Option<&str>| {
		let v = serde_json::json!({
			"fileType": tp, "contentType": "cloudillo/quillo", "fileName": name, "parentId": parent,
		});
		async move {
			let (st, body) = send("owner@alice", Method::POST, "/api/files".into(), v).await;
			assert!(st.is_success(), "create {st} {body}");
			find_str(&body, "id").expect("id")
		}
	};
	let share = |entry, who, permission| share_to(fx, alice, ALICE, entry, who, permission);
	let person = |body: &serde_json::Value, n: &str| {
		let tag = id_tag(n);
		body["data"]["people"]
			.as_array()
			.and_then(|p| p.iter().find(|p| p["idTag"] == tag.as_str()).cloned())
	};
	let (outer, inner) = ("g-folder@alice.test", "g-read@alice.test");

	let folder = mk("FLDR", "zqm-acc-folder", None).await;
	let doc = mk("CRDT", "zqm-acc-doc", Some(&folder)).await;
	share(folder.clone(), id_tag(outer), 'W').await;
	share(doc.clone(), id_tag(inner), 'W').await;

	// FC-183: the inner writer cannot read the folder, so the walk stops below it.
	let body = access(inner, &doc).await;
	assert!(person(&body, outer).is_none(), "FC-183: folder grant leaked: {body}");
	let me = person(&body, inner).unwrap_or_else(|| panic!("FC-183: own grant missing: {body}"));
	assert!(me.get("inheritedFrom").is_none(), "FC-183: own grant is direct: {body}");
	let body = access(outer, &doc).await;
	let o = person(&body, outer).unwrap_or_else(|| panic!("FC-183: not listed: {body}"));
	assert_eq!(o["inheritedFrom"]["entryId"], folder.as_str(), "FC-183: {body}");

	// FC-248: reading a folder is not reading its share set. A reader of the folder who writes
	// the doc gets the doc's grants, not the folder's; FC-249: the folder's writer does.
	let reader = "g-comment@alice.test";
	let folder2 = mk("FLDR", "zqm-acc-folder2", None).await;
	let doc3 = mk("CRDT", "zqm-acc-doc3", Some(&folder2)).await;
	share(folder2.clone(), id_tag(outer), 'W').await;
	share(folder2.clone(), id_tag(reader), 'R').await;
	share(doc3.clone(), id_tag(reader), 'W').await;
	let body = access(reader, &doc3).await;
	assert!(person(&body, outer).is_none(), "FC-248: folder grant leaked: {body}");
	assert!(person(&body, reader).is_some(), "FC-248: own grant missing: {body}");
	let body = access(outer, &doc3).await;
	let o = person(&body, outer).unwrap_or_else(|| panic!("FC-249: not listed: {body}"));
	assert_eq!(o["inheritedFrom"]["entryId"], folder2.as_str(), "FC-249: {body}");

	// FC-207: a direct `R` beats the folder's `W` for the same idTag.
	let doc2 = mk("CRDT", "zqm-acc-doc2", Some(&folder)).await;
	share(doc2.clone(), id_tag(outer), 'R').await;
	let body = access("owner@alice", &doc2).await;
	let o = person(&body, outer).unwrap_or_else(|| panic!("FC-207: not listed: {body}"));
	assert_eq!(o["permission"], "read", "FC-207: the closest grant wins: {body}");
	assert!(o.get("inheritedFrom").is_none(), "FC-207: direct: {body}");

	// FC-208: audience by visibility.
	for (obj, kind) in [("tenant-blob-p-active", "public"), ("tenant-blob-f-active", "followers")] {
		let body = access("owner@alice", &objects::file_id(ALICE, obj)).await;
		assert_eq!(body["data"]["audience"]["kind"], kind, "FC-208 {obj}: {body}");
	}
	// FC-237: Direct is the owner's alone on a personal tenant, the members' on a community.
	let body = access("owner@alice", &objects::file_id(ALICE, "tenant-blob-d-active")).await;
	assert_eq!(body["data"]["audience"]["kind"], "owner", "FC-237: {body}");
	let body = access("owner@club", &objects::file_id(CLUB, "tenant-blob-d-active")).await;
	assert_eq!(body["data"]["audience"]["kind"], "members", "FC-237: {body}");
	// FC-238: the room is gone (deleted after seeding), so no details are left to report.
	let gone = objects::file_id(CLUB, &format!("cur-chan-{}-file", fixture::GONE_CHANNEL));
	let body = access("owner@club", &gone).await;
	let a = &body["data"]["audience"];
	assert!(a["kind"] == "room" && a.get("channel").is_none(), "FC-238: {body}");

	// FC-209: `cur-room-shared` sits in the closed room, shared `R` to the off-roster moderator;
	// the rostered contributor gets the room's details.
	let room_file = objects::file_id(CLUB, "cur-room-shared");
	let body = access("m-moderator@club.test", &room_file).await;
	let a = &body["data"]["audience"];
	assert!(a["kind"] == "room" && a.get("channel").is_none(), "FC-209: room leaked: {body}");
	let body = access("m-contributor@club.test", &room_file).await;
	assert_eq!(body["data"]["audience"]["channel"]["name"], "closed-w", "FC-209: {body}");
}

/// The browse filters only narrow. FC-224..226: `tags`, `modifiedAfter` and `openedAfter` list
/// an owner-only file to the owner and to no denied subject. FC-227: a recursive listing under a
/// folder share reports each row's closest grant, not the browsed folder's. FC-228: it lets the
/// browsed folder's room through to a grantee off its roster; FC-229: a listing with no parentId
/// lets no room through. FC-239: `access=` paging reveals nothing about a row the caller only
/// reads.
#[tokio::test]
async fn browse_filters_keep_the_gates() {
	use cloudillo::types::{AccessLevel, Timestamp};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let meta = &fx.app.meta_adapter;
	let id_tag = |n: &str| id_tag_of(fx, n);
	let send = |n: &'static str, m, uri, v| send_as(fx, n, m, uri, v);
	// The rows `n` lists, or `None` when refused.
	let list = |n: &'static str, q: String| async move {
		let uri = format!("/api/files?{q}&limit=100");
		let (st, b) = send(n, Method::GET, uri, serde_json::Value::Null).await;
		st.is_success().then(|| b["data"].as_array().cloned().unwrap_or_default())
	};
	let level = |rows: &Option<Vec<serde_json::Value>>, entry: &str| {
		rows.iter()
			.flatten()
			.find(|r| r["id"] == entry || r["contentId"] == entry)
			.map(|r| r["accessLevel"].as_str().and_then(AccessLevel::from_str_name))
	};
	let mk = |n: &'static str, v: serde_json::Value| async move {
		let (st, body) = send(n, Method::POST, "/api/files".into(), v).await;
		assert!(st.is_success(), "create {st} {body}");
		find_str(&body, "id").expect("id")
	};
	let doc = |name: &str, parent: Option<&str>| {
		serde_json::json!({
			"fileType": "CRDT",
			"contentType": "cloudillo/quillo",
			"fileName": name,
			"parentId": parent,
		})
	};
	let dir = |name: &str, parent: Option<&str>| {
		serde_json::json!({
			"fileType": "FLDR",
			"fileName": name,
			"parentId": parent,
		})
	};
	let share =
		|tn_id, issuer, entry, who, permission| share_to(fx, tn_id, issuer, entry, who, permission);

	// FC-224..226: an owner-only (Direct) file, tagged and opened by the owner.
	let since = Timestamp::now().0 - 1;
	let file = mk("owner@alice", doc("zqm-bf-file", None)).await;
	let tag = format!("/api/files/{file}/tags/zqm-bf");
	let (st, body) = send("owner@alice", Method::PUT, tag, serde_json::Value::Null).await;
	assert!(st.is_success(), "tag: {st} {body}");
	meta.record_file_access(alice, &id_tag("owner@alice"), &file).await.unwrap();
	let denied = [
		"stranger@alice.test",
		"follower@alice.test",
		"idp-key@alice",
		"sharelink-r@alice",
	];
	for (fc, q) in [
		("FC-224", "tags=zqm-bf".to_owned()),
		("FC-225", format!("modifiedAfter={}", cloudillo::types::ApiTime(since).to_iso_string())),
		("FC-226", "openedAfter=1970-01-01T00:00:00Z".to_owned()),
	] {
		let rows = list("owner@alice", q.clone()).await;
		assert!(level(&rows, &file).is_some(), "{fc}: owner misses it on {q}: {rows:?}");
		for n in denied {
			let rows = list(n, q.clone()).await;
			assert!(level(&rows, &file).is_none(), "{fc}: {n} lists it on {q}: {rows:?}");
		}
	}

	// FC-227: folder `W` to g-folder, its subfolder `R` to the same idTag.
	let grantee = "g-folder@alice.test";
	let folder = mk("owner@alice", dir("zqm-bf-dir", None)).await;
	let sub = mk("owner@alice", dir("zqm-bf-sub", Some(&folder))).await;
	let near = mk("owner@alice", doc("zqm-bf-near", Some(&folder))).await;
	let deep = mk("owner@alice", doc("zqm-bf-deep", Some(&sub))).await;
	share(alice, ALICE, folder.clone(), id_tag(grantee), 'W').await;
	share(alice, ALICE, sub.clone(), id_tag(grantee), 'R').await;
	let rows = list(grantee, format!("parentId={folder}&recursive=true")).await;
	assert_eq!(level(&rows, &near), Some(Some(AccessLevel::Write)), "FC-227 near: {rows:?}");
	assert_eq!(level(&rows, &deep), Some(Some(AccessLevel::Read)), "FC-227 deep: {rows:?}");

	// FC-228: a `closed-w` folder shared `R` to the off-roster supporter.
	let closed = "@club.test~closed-w";
	let v = serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-bf-room", "channel": closed });
	let room_dir = mk("owner@club", v).await;
	let room_doc = mk("owner@club", doc("zqm-bf-room-doc", Some(&room_dir))).await;
	share(club, CLUB, room_dir.clone(), id_tag("m-supporter@club.test"), 'R').await;
	let rows = list("m-supporter@club.test", format!("parentId={room_dir}&recursive=true")).await;
	assert!(level(&rows, &room_doc).is_some(), "FC-228: the room's child: {rows:?}");
	// FC-229: the room's own file stays out of a drive-wide listing.
	let cw = objects::file_id(CLUB, "cur-chan-closed-w-file");
	let rows = list("m-supporter@club.test", format!("recursive=true&channel={closed}")).await;
	assert!(level(&rows, &room_doc).is_some(), "FC-229: the shared child: {rows:?}");
	assert!(level(&rows, &cw).is_none(), "FC-229: the room file leaked: {rows:?}");

	// FC-239: the off-roster moderator passes the `access=` gate by role, but SQL drops the room
	// file it only reads, so neither the page nor a `next` cursor reveals its grants.
	let shared = objects::file_id(CLUB, "cur-room-shared");
	let uri = format!("/api/files?contentId={shared}&access=people&limit=1");
	let (st, b) = send("m-moderator@club.test", Method::GET, uri, serde_json::Value::Null).await;
	assert!(
		st.is_success()
			&& b["data"].as_array().is_some_and(Vec::is_empty)
			&& b.get("next").is_none(),
		"FC-239: {st} {b}"
	);
}

/// A cross-drive move needs no moderator when the caller owns the whole subtree.
#[tokio::test]
async fn subtree_owner_moves_across_drives() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let subj = |n: &str| fx.subject(n);
	let send = |m: Method, uri: String, v: serde_json::Value| async move {
		let s = subj("m-contributor@club.test");
		call(&fx.api, req(CLUB, m, &uri, bearer(s), Body::from(v.to_string()))).await
	};
	let room = "@club.test~open-contrib";
	let v = serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-own-dir", "channel": room });
	let (st, body) = send(Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "own room folder: {st} {body}");
	let dir = find_str(&body, "id").expect("id");
	let v = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-own-kid", "parentId": dir,
	});
	let (st, body) = send(Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "own child: {st} {body}");
	let to_main = serde_json::json!({ "parentId": null, "channel": null });
	let (st, body) = send(Method::PATCH, format!("/api/files/{dir}"), to_main).await;
	assert!(st.is_success(), "the subtree owner moves it across drives: {st} {body}");
	let row = fx.app.meta_adapter.read_file(club, &dir).await.unwrap().expect("folder");
	assert_eq!(row.channel, None, "folder in the main drive");
}

/// Same-drive moves on alice: the target folder must take the entry (Write), a folder never
/// lands inside itself, and leaving `__trash__` is a move like any other.
#[tokio::test]
async fn same_drive_moves() {
	use cloudillo::meta_adapter::CreateShareEntry;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), body)).await
	};
	let mk = |tp: &str, name: &str, parent: Option<&str>| {
		let v = serde_json::json!({
			"fileType": tp, "contentType": "cloudillo/quillo", "fileName": name, "parentId": parent,
		});
		async move {
			let (st, body) = send("owner@alice", Method::POST, "/api/files".into(), v).await;
			assert!(st.is_success(), "create {st} {body}");
			find_str(&body, "id").expect("id")
		}
	};
	let share = |n: &'static str, entry: String, permission: char| async move {
		let id_tag = subj(n).facts.id_tag.clone().expect("grantee id_tag");
		let sh = CreateShareEntry {
			subject_type: 'U',
			subject_id: id_tag,
			permission,
			expires_at: None,
		};
		meta.create_share_entry(alice, 'F', &entry, ALICE, &sh).await.unwrap();
	};
	let parent_of = |id: String| async move {
		meta.read_file(alice, &id)
			.await
			.unwrap()
			.expect("entry")
			.parent_id
			.map(String::from)
	};
	let move_to = |n: &'static str, id: &str, parent: &str| {
		let v = serde_json::json!({ "parentId": parent });
		send(n, Method::PATCH, format!("/api/files/{id}"), v)
	};

	// g-folder writes `dir` (and its subtree), nothing else.
	let dir = mk("FLDR", "zqm-mv-dir", None).await;
	let sub = mk("FLDR", "zqm-mv-sub", Some(&dir)).await;
	let other = mk("FLDR", "zqm-mv-other", None).await;
	let doc = mk("CRDT", "zqm-mv-doc", Some(&dir)).await;
	share("g-folder@alice.test", dir.clone(), 'W').await;

	// An unreadable target answers like a missing one (404); a readable one without Write is 403.
	let (st, body) = move_to("g-folder@alice.test", &doc, &other).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "move into a folder it cannot read: {body}");
	let (st, body) = move_to("g-folder@alice.test", &doc, "zqm-mv-missing").await;
	assert_eq!(st, StatusCode::NOT_FOUND, "move into a missing folder: {body}");
	let readable = mk("FLDR", "zqm-mv-readable", None).await;
	share("g-folder@alice.test", readable.clone(), 'R').await;
	let (st, body) = move_to("g-folder@alice.test", &doc, &readable).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "move into a folder without Write: {body}");
	assert_eq!(parent_of(doc.clone()).await.as_deref(), Some(dir.as_str()), "doc unmoved");

	// No grant on the entry at all, or a credential that carries none: no move.
	for n in [
		"stranger@alice.test",
		"follower@alice.test",
		"anon@alice.test",
		"sharelink-r@alice",
		"sharelink-w@alice",
		"idp-key@alice",
		"g-read@alice.test",
	] {
		let (st, body) = move_to(n, &doc, &sub).await;
		assert!(st.is_client_error(), "{n} moves the doc: {st} {body}");
		assert_eq!(parent_of(doc.clone()).await.as_deref(), Some(dir.as_str()), "{n}: doc unmoved");
	}

	let (st, body) = move_to("g-folder@alice.test", &doc, &sub).await;
	assert!(st.is_success(), "move into a writable folder: {st} {body}");
	assert_eq!(parent_of(doc.clone()).await.as_deref(), Some(sub.as_str()), "doc moved");

	// The lifecycle sentinels are no move target: trashing is DELETE (with its own gate), and
	// the managed folder is internal. Not even the owner moves there by PATCH.
	for target in ["__trash__", "__managed__"] {
		for n in ["g-folder@alice.test", "owner@alice"] {
			let (st, body) = move_to(n, &doc, target).await;
			assert_eq!(st, StatusCode::BAD_REQUEST, "{n} moves into {target}: {body}");
		}
		for n in [
			"stranger@alice.test",
			"follower@alice.test",
			"anon@alice.test",
			"sharelink-r@alice",
			"sharelink-w@alice",
			"idp-key@alice",
			"g-read@alice.test",
		] {
			let (st, body) = move_to(n, &doc, target).await;
			assert!(st.is_client_error(), "{n} moves the doc into {target}: {st} {body}");
		}
		let parent = parent_of(doc.clone()).await;
		assert_eq!(parent.as_deref(), Some(sub.as_str()), "doc moved into {target}");
	}

	// Cycle guard: even the owner cannot put a folder inside itself or its descendant.
	for target in [&dir, &sub] {
		let (st, body) = move_to("owner@alice", &dir, target).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "folder into its own subtree: {body}");
	}
	assert_eq!(parent_of(dir.clone()).await, None, "dir unmoved");

	// Out of the trash into a folder the caller cannot write: an unreadable target is 404, a
	// readable one without Write is 403. An Admin grantee still sees the trashed entry (a Write
	// grantee gets 404, so it never reaches the target check).
	let loose = mk("CRDT", "zqm-mv-trashed", None).await;
	share("g-admin@alice.test", loose.clone(), 'A').await;
	let (st, body) =
		send("owner@alice", Method::DELETE, format!("/api/files/{loose}"), serde_json::Value::Null)
			.await;
	assert!(st.is_success(), "trash: {st} {body}");
	let (st, body) = move_to("g-admin@alice.test", &loose, &other).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "leave the trash into an unreadable folder: {body}");
	share("g-admin@alice.test", readable.clone(), 'R').await;
	let (st, body) = move_to("g-admin@alice.test", &loose, &readable).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "leave the trash into a folder without Write: {body}");
	assert_eq!(parent_of(loose).await.as_deref(), Some("__trash__"), "still trashed");

	// A move to the root is a create there: a folder-scoped write link stays inside its folder,
	// and a credential that names alice without being her never reaches the root.
	let scoped = mk("FLDR", "zqm-mv-scoped", None).await;
	let inner = mk("FLDR", "zqm-mv-inner", Some(&scoped)).await;
	let leaf = mk("CRDT", "zqm-mv-leaf", Some(&scoped)).await;
	let standalone = mk("CRDT", "zqm-mv-standalone", None).await;
	let token = link_token(fx, alice, ALICE, "zqref-mv-w", &scoped, 'W').await;
	let link = |m: Method, uri: String, v: serde_json::Value| {
		let token = token.clone();
		async move {
			let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
			call(&fx.api, req(ALICE, m, &uri, Some(&token), body)).await
		}
	};
	let to_root = serde_json::json!({ "parentId": null });
	let (st, body) = link(Method::PATCH, format!("/api/files/{leaf}"), to_root.clone()).await;
	assert!(st.is_client_error(), "folder link moves to the root: {st} {body}");
	for n in ["sharelink-w@alice", "idp-key@alice"] {
		let (st, body) =
			send(n, Method::PATCH, format!("/api/files/{leaf}"), to_root.clone()).await;
		assert!(st.is_client_error(), "{n} moves to the root: {st} {body}");
	}
	assert_eq!(parent_of(leaf.clone()).await.as_deref(), Some(scoped.as_str()), "leaf unmoved");
	// A folder has no content id: its scope never matches a standalone file's (absent) root.
	let uri = format!("/api/files/{standalone}/metadata");
	let (st, body) = link(Method::GET, uri, serde_json::Value::Null).await;
	assert!(!st.is_success(), "folder link reads a standalone file: {st} {body}");
	let v = serde_json::json!({ "parentId": inner });
	let (st, body) = link(Method::PATCH, format!("/api/files/{leaf}"), v).await;
	assert!(st.is_success(), "folder link moves inside its folder: {st} {body}");
	assert_eq!(parent_of(leaf).await.as_deref(), Some(inner.as_str()), "leaf moved");
}

/// `PATCH {status}` is no back door around DELETE: `'D'` is a tombstone the GC hard-deletes.
/// Only `'A'` is accepted, and only under the lifecycle gate. Semantic twin of curated `FC-02`
/// (a Write grantee may not delete).
#[tokio::test]
async fn patch_status_is_lifecycle_gated() {
	use cloudillo::meta_adapter::{CreateShareEntry, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), Body::from(v.to_string()))).await
	};
	let mk = |tp: &str, name: &str, parent: Option<&str>| {
		let v = serde_json::json!({
			"fileType": tp, "contentType": "cloudillo/quillo", "fileName": name, "parentId": parent,
		});
		async move {
			let (st, body) = send("owner@alice", Method::POST, "/api/files".into(), v).await;
			assert!(st.is_success(), "create {st} {body}");
			find_str(&body, "id").expect("id")
		}
	};
	let dir = mk("FLDR", "zqm-st-dir", None).await;
	let doc = mk("CRDT", "zqm-st-doc", Some(&dir)).await;
	let id_tag = subj("g-folder@alice.test").facts.id_tag.clone().expect("grantee id_tag");
	let sh = CreateShareEntry {
		subject_type: 'U',
		subject_id: id_tag,
		permission: 'W',
		expires_at: None,
	};
	meta.create_share_entry(alice, 'F', &dir, ALICE, &sh).await.unwrap();
	let uri = format!("/api/files/{doc}");

	for n in ["g-folder@alice.test", "sharelink-w@alice", "idp-key@alice"] {
		let (st, body) =
			send(n, Method::PATCH, uri.clone(), serde_json::json!({"status": "deleted"})).await;
		assert!(st.is_client_error(), "{n} tombstones via PATCH: {st} {body}");
		let row = meta.read_file(alice, &doc).await.unwrap().expect("doc");
		assert!(matches!(row.status, FileStatus::Active), "{n}: doc no longer active");
	}
	let (st, body) =
		send("owner@alice", Method::PATCH, uri.clone(), serde_json::json!({"status": "bogus"}))
			.await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "owner writes an unknown status: {body}");
	let (st, body) =
		send("owner@alice", Method::PATCH, uri, serde_json::json!({"status": "deleted"})).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "even the owner deletes through DELETE: {body}");
	let row = meta.read_file(alice, &doc).await.unwrap().expect("doc");
	assert!(matches!(row.status, FileStatus::Active), "doc no longer active");
}

/// An FSHR-accepted reference (owner NULL) is republishable by nobody, and duplicating it — which
/// would copy bytes it does not hold — must not hand the copier that right either.
#[tokio::test]
async fn duplicating_a_mirror_does_not_launder_publish_rights() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), Body::from(v.to_string()))).await
	};
	let up = subj("connected@alice.test").facts.id_tag.clone().expect("connected id_tag");
	let mirror = seed_blob(fx, alice, "dup-mirror", "zqm-dup-mirror", None, None, Some(&up)).await;
	let publish = serde_json::json!({ "visibility": "public" });

	let (st, body) =
		send("owner@alice", Method::PATCH, format!("/api/files/{mirror}"), publish.clone()).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "the mirror itself is not republishable: {body}");

	// A reference holds no bytes here, so there is nothing to copy, let alone republish.
	let dup = format!("/api/files/{mirror}/duplicate");
	let (st, body) = send("owner@alice", Method::POST, dup, serde_json::json!({})).await;
	assert!(!st.is_success(), "duplicated a reference: {st} {body}");

	// A managed sync mirror (an inbound attachment) is published by its action alone; a copy
	// would be the copier's, so it is refused, whatever the target parent.
	let sync = "f1~zqm-dup-sync";
	fx.app
		.meta_adapter
		.create_file(
			alice,
			cloudillo::meta_adapter::CreateFile {
				preset: Some("sync".into()),
				orig_variant_id: Some("b1~zqm-dup-sync".into()),
				content_type: "text/plain".into(),
				file_name: "zqm-dup-sync".into(),
				file_tp: Some("BLOB".into()),
				parent_id: Some(cloudillo::meta_adapter::MANAGED_PARENT_ID.into()),
				action_id: Some("a1~zqm-dup-sync".into()),
				status: Some(cloudillo::meta_adapter::FileStatus::Active),
				file_id: Some(sync.into()),
				..Default::default()
			},
		)
		.await
		.unwrap();
	seed_action(fx, alice, "a1~zqm-dup-sync", &up, None).await;
	let sync_entry = fx.app.meta_adapter.list_content_entries(alice, sync).await.unwrap();
	let sync_entry = sync_entry.first().map(|e| e.entry_id.clone()).expect("sync entry");
	for v in [serde_json::json!({ "parentId": null }), serde_json::json!({})] {
		let dup = format!("/api/files/{sync_entry}/duplicate");
		let (st, body) = send("owner@alice", Method::POST, dup, v.clone()).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "duplicated a sync mirror with {v}: {body}");
	}
	let entries = fx.app.meta_adapter.list_content_entries(alice, sync).await.unwrap();
	assert_eq!(entries.len(), 1, "a refused duplicate left an entry: {entries:?}");
}

/// A document-tree part is not duplicable: a top-level copy cannot carry `root_id`, so it would
/// miss the upload dedup. Refused before anything is written — no junk entry is left behind.
#[tokio::test]
async fn duplicating_a_tree_part_is_refused_and_writes_nothing() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let send = |uri: &str, v: serde_json::Value| {
		call(&fx.api, req(ALICE, Method::POST, uri, bearer(owner), Body::from(v.to_string())))
	};
	let doc = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-m4-doc"
	});
	let (st, body) = send("/api/files", doc).await;
	assert!(st.is_success(), "doc: {st} {body}");
	let doc = find_str(&body, "contentId").expect("doc contentId");
	let part =
		seed_part(fx, alice, "b1~zqm-m4-bytes", Some(&doc), None, "zqm-m4-part", "f1~zqm-m4").await;

	let copy = serde_json::json!({ "fileName": "zqm-m4-copy" });
	let (st, body) = send(&format!("/api/files/{part}/duplicate"), copy).await;
	assert!(st.is_client_error(), "duplicated a tree part: {st} {body}");
	let opts = cloudillo::meta_adapter::ListFileOptions {
		file_name: Some("zqm-m4-copy".into()),
		..Default::default()
	};
	let left = fx.app.meta_adapter.list_files(alice, &opts).await.unwrap();
	assert!(left.is_empty(), "a refused duplicate left an entry: {left:?}");
	// Non-owners are refused too (they cannot even read the part).
	for n in ["stranger@alice.test", "sharelink-w@alice", "idp-key@alice"] {
		let s = fx.subject(n);
		let uri = format!("/api/files/{part}/duplicate");
		let r = req(ALICE, Method::POST, &uri, bearer(s), Body::from("{}"));
		let (st, _) = call(&fx.api, r).await;
		assert!(!st.is_success(), "{n} duplicates a tree part: {st}");
	}
}

/// A fresh remote with its key cached and a Connected profile on alice.
async fn connected_remote(fx: &Fixture, name: &str) -> fixture::RemoteId {
	connected_remote_on(fx, fx.tenants.alice.tn_id, name, None, None).await
}

/// A fresh remote with its key cached and a Connected profile on `tn`, holding `roles` and
/// `status` there.
async fn connected_remote_on(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	name: &str,
	roles: Option<&[&str]>,
	status: Option<ProfileStatus>,
) -> fixture::RemoteId {
	let id = remote(name);
	let meta = &fx.app.meta_adapter;
	meta.add_profile_public_key(&id.id_tag, &id.key_id, &id.spki_b64, None)
		.await
		.unwrap();
	let mut f = prof(ProfileType::Person);
	f.follower = Patch::Value(true);
	f.following = Patch::Value(true);
	f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	if let Some(r) = roles {
		f.roles = Patch::Value(Some(r.iter().map(|r| (*r).into()).collect()));
	}
	if let Some(st) = status {
		f.status = Patch::Value(st);
	}
	meta.upsert_profile(tn, &id.id_tag, &f).await.unwrap();
	id
}

/// POST `claims` signed by `issuer` to alice's `/api/inbox/sync`: the status and action id.
async fn inbox_sync(
	fx: &Fixture,
	issuer: &fixture::RemoteId,
	claims: &cloudillo::auth_adapter::ActionToken,
) -> (StatusCode, Box<str>) {
	let token = fixture::sign(issuer, claims);
	let action_id = cloudillo::hasher::hash("a", token.as_bytes());
	let (st, _) = inbox_post(fx, ALICE, &token).await;
	(st, action_id)
}

/// `POST /api/inbox/sync` of a signed `token` on `host`: the status and response body.
async fn inbox_post(fx: &Fixture, host: &str, token: &str) -> (StatusCode, serde_json::Value) {
	let body = Body::from(serde_json::json!({ "token": token }).to_string());
	call(&fx.api, req(host, Method::POST, "/api/inbox/sync", None, body)).await
}

/// An `FSHR` action token from `issuer` to alice naming `subject`.
fn fshr_token(
	issuer: &fixture::RemoteId,
	sub_typ: &str,
	subject: &str,
) -> cloudillo::auth_adapter::ActionToken {
	fshr_token_to(issuer, sub_typ, subject, ALICE)
}

/// An `FSHR` action token from `issuer` to `aud` naming `subject`.
fn fshr_token_to(
	issuer: &fixture::RemoteId,
	sub_typ: &str,
	subject: &str,
	aud: &str,
) -> cloudillo::auth_adapter::ActionToken {
	cloudillo::auth_adapter::ActionToken {
		iss: issuer.id_tag.as_str().into(),
		k: issuer.key_id.as_str().into(),
		t: format!("FSHR:{sub_typ}").into(),
		c: Some(serde_json::json!({
			"contentType": "text/plain", "fileName": "zqm-fshr-in", "fileTp": "BLOB"
		})),
		aud: Some(aud.into()),
		sub: Some(subject.into()),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	}
}

/// FSHR names the *content*: a received share, once accepted, mirrors the sender's content hash
/// as the recipient row's `file_id`. A forged FSHR naming content we mirror from someone else
/// is refused at receive.
#[tokio::test]
async fn fshr_receive_mirrors_the_content_id() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote(fx, "zqm-fshr-up").await;
	let forger = connected_remote(fx, "zqm-fshr-forger").await;
	let owner = fx.subject("owner@alice");

	let shared = "f1~zqm-fshr-received";
	let (st, action_id) = inbox_sync(fx, &up, &fshr_token(&up, "WRITE", shared)).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	let uri = format!("/api/actions/{action_id}/accept");
	let (st, body) =
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(st.is_success(), "accept: {st} {body}");
	let row = meta.read_file(alice, shared).await.unwrap().expect("the accepted share's row");
	assert_eq!(row.index_id(), shared, "the row mirrors the sender's content id");
	assert_eq!(row.upstream_tag.as_deref(), Some(up.id_tag.as_str()));

	// Another node claims the same content: refused, and no grant lands.
	let (st, _) = inbox_sync(fx, &forger, &fshr_token(&forger, "ADMIN", shared)).await;
	assert!(!st.is_success(), "a forged FSHR over another upstream's content: {st}");
	let ctx = cloudillo_core::file_access::FileAccessCtx {
		user_id_tag: ALICE,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let r = cloudillo_core::file_access::resolve_placement(
		&fx.app,
		alice,
		shared,
		&ctx,
		cloudillo::types::AccessLevel::Admin,
	)
	.await;
	assert!(r.is_err(), "the forged FSHR grants Admin: {:?}", r.map(|a| a.access_level));
}

/// A rejected ('X') FSHR is final: accept is refused, nothing lands under `__shared__`, and a
/// replay of the same token neither revives the row nor notifies again.
#[tokio::test]
async fn rejected_fshr_is_final() {
	use cloudillo::meta_adapter::{ListActionOptions, ListNotificationOptions};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote(fx, "zqm-fshr-rej").await;
	// Manual acceptance (the default, set explicitly), so the share rests at 'C'.
	let mode = |m: &str| cloudillo::settings::SettingValue::String(m.into());
	fx.app
		.settings
		.set(alice, "file.share_accept", mode("manual"), &["SADM"])
		.await
		.unwrap();
	let shared = "f1~zqm-fshr-rejected";
	let token = fixture::sign(&up, &fshr_token(&up, "WRITE", shared));
	let action_id = cloudillo::hasher::hash("a", token.as_bytes());
	let (st, _) = inbox_post(fx, ALICE, &token).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	let act = async |verb: &str| {
		let uri = format!("/api/actions/{action_id}/{verb}");
		let owner = fx.subject("owner@alice");
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await
	};
	let notifs = async || {
		let mut n = 0;
		for archived in [false, true] {
			let opts = ListNotificationOptions {
				kind_prefix: Some("action.FSHR".into()),
				archived: Some(archived),
				limit: Some(100),
				..Default::default()
			};
			let rows = meta.list_notifications(alice, &opts).await.unwrap();
			n += rows.iter().filter(|r| r.ref_.as_deref() == Some(&*action_id)).count();
		}
		n
	};

	let (st, body) = act("reject").await;
	assert_eq!(st, StatusCode::NO_CONTENT, "reject: {body}");
	let (st, body) = act("accept").await;
	assert_eq!(st, StatusCode::NOT_FOUND, "accept after reject: {body}");
	let row = meta.read_file(alice, shared).await.unwrap();
	assert!(row.is_none(), "a rejected share landed: {row:?}");

	let before = notifs().await;
	let (st, _) = inbox_post(fx, ALICE, &token).await;
	assert!(!st.is_server_error(), "replay: {st}");
	let rejected = ListActionOptions {
		action_id: Some(action_id.to_string()),
		status: Some(vec!["X".into()]),
		..Default::default()
	};
	let rows = meta.list_actions(alice, &rejected).await.unwrap();
	assert_eq!(rows.len(), 1, "the replay moved the rejected row: {rows:?}");
	assert_eq!(notifs().await, before, "the replay notified again");
	fx.app.settings.delete(alice, "file.share_accept").await.unwrap();
}

/// An unlisted FSHR sub-type is refused (422) and never touches an accepted grant: before strict
/// subtypes, `FSHR:XYZ` fell back to the base type and downgraded a WRITE share to read.
#[tokio::test]
async fn fshr_unknown_sub_type_is_refused_without_downgrade() {
	use cloudillo::types::AccessLevel;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let up = connected_remote(fx, "zqm-fshr-xyz").await;
	let shared = "f1~zqm-fshr-xyz";
	let doc = |sub_typ: &str| {
		let mut t = fshr_token(&up, sub_typ, shared);
		t.c = Some(serde_json::json!({
			"contentType": "cloudillo/quillo", "fileName": "zqm-fshr-doc", "fileTp": "CRDT"
		}));
		t
	};
	let (st, action_id) = inbox_sync(fx, &up, &doc("WRITE")).await;
	assert!(st.is_success(), "FSHR:WRITE delivery: {st}");
	let uri = format!("/api/actions/{action_id}/accept");
	let (st, body) =
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(st.is_success(), "accept: {st} {body}");
	let ctx = cloudillo_core::file_access::FileAccessCtx {
		user_id_tag: ALICE,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let writes = || async {
		cloudillo_core::file_access::resolve_placement(
			&fx.app,
			alice,
			shared,
			&ctx,
			AccessLevel::Write,
		)
		.await
		.is_ok()
	};
	assert!(writes().await, "control: the accepted WRITE share grants Write");

	let (st, action_id) = inbox_sync(fx, &up, &doc("XYZ")).await;
	assert_eq!(st.as_u16(), 422, "FSHR:XYZ: {st}");
	let stored = fx.app.meta_adapter.get_action_type(alice, &action_id).await.unwrap();
	assert!(stored.is_none(), "FSHR:XYZ was stored");
	assert!(writes().await, "FSHR:XYZ downgraded the share");
}

/// A delivery the target refused with 422 `E-FED-UNSUPPORTED` marks the sender's action
/// `deliveryError: "unsupported"` only when the target is its audience, and pushes the marked
/// action to the sender's sessions. A broadcast copy refused by one recipient, and any other
/// terminal failure, mark nothing. The fixture has no remote peer and runs no scheduler, so the
/// refusal is unreachable end to end: `on_failed` is driven with the string the scheduler hands
/// over (`Error::Unsupported`'s `Display`).
#[tokio::test]
async fn delivery_refused_as_unsupported_marks_directed_actions_only() {
	use cloudillo::action::delivery::ActionDeliveryTask;
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let target = connected_remote(fx, "zqm-df-target").await;
	let target = target.id_tag.as_str();
	let refused = "Unsupported(\"MSG:XYZ\")";
	let directed = "a1~zqm-df-directed";
	let mut a = row(directed, "POST", ALICE);
	a.audience_tag = Some(target);
	seed_row(fx, alice, &a, None).await;
	let broadcast = "a1~zqm-df-broadcast";
	seed_row(fx, alice, &row(broadcast, "POST", ALICE), None).await;
	let task = |id: &str| {
		ActionDeliveryTask::new(alice, id.into(), "zqm-df-target.test".into(), target.into())
	};
	let marker = |id: &'static str| async move {
		meta.get_action(alice, id)
			.await
			.unwrap()
			.and_then(|a| a.delivery_error)
			.map(String::from)
	};

	// Another terminal failure of the directed delivery: no marker.
	task(directed).on_failed(&fx.app, 1, "NetworkError(\"x\")").await;
	assert_eq!(marker(directed).await, None, "a network failure marked the action");
	// A broadcast copy refused by one recipient: no marker.
	task(broadcast).on_failed(&fx.app, 1, refused).await;
	assert_eq!(marker(broadcast).await, None, "a refused broadcast copy marked the action");

	let mut rx = fx.app.broadcast.register_user(alice, ALICE, "zqm-df-ws").await;
	task(directed).on_failed(&fx.app, 1, refused).await;
	let mut pushed = false;
	while let Ok(m) = rx.try_recv() {
		pushed |= m.cmd == "action" && m.data["id"] == directed;
	}
	fx.app.broadcast.unregister_user(alice, ALICE, "zqm-df-ws").await;
	assert_eq!(marker(directed).await.as_deref(), Some("unsupported"), "directed refusal");
	assert!(pushed, "the marked action was not pushed to the sender's sessions");
	let uri = format!("/api/actions/{directed}");
	let s = fx.subject("owner@alice");
	let (st, body) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
	assert!(st.is_success(), "GET {directed}: {st}");
	assert_eq!(body["data"]["deliveryError"], "unsupported", "{body}");
}

/// An accepted inbound FSHR on a document grants the level its sub-type names: COMMENT →
/// Comment (FC-135), ADMIN → Admin (FC-136). (A BLOB's is capped at Read.)
#[tokio::test]
async fn fshr_grants_follow_the_sub_type() {
	use cloudillo::types::AccessLevel;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	for (id, sub_typ, want) in [
		("FC-135", "COMMENT", AccessLevel::Comment),
		("FC-136", "ADMIN", AccessLevel::Admin),
	] {
		let up = connected_remote(fx, &format!("zqm-fshr-{}", sub_typ.to_lowercase())).await;
		let shared = format!("f1~zqm-fshr-{}", sub_typ.to_lowercase());
		let mut t = fshr_token(&up, sub_typ, &shared);
		t.c = Some(serde_json::json!({
			"contentType": "cloudillo/quillo", "fileName": "zqm-fshr-doc", "fileTp": "CRDT"
		}));
		let (st, action_id) = inbox_sync(fx, &up, &t).await;
		assert!(st.is_success(), "{id}: FSHR delivery: {st}");
		let uri = format!("/api/actions/{action_id}/accept");
		let (st, body) =
			call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
		assert!(st.is_success(), "{id}: accept: {st} {body}");
		let ctx = cloudillo_core::file_access::FileAccessCtx {
			user_id_tag: ALICE,
			tenant_id_tag: ALICE,
			user_roles: &[],
			hatted: false,
			scope: None,
			names_holder: true,
		};
		let got = cloudillo_core::file_access::resolve_placement(
			&fx.app,
			alice,
			&shared,
			&ctx,
			AccessLevel::Read,
		)
		.await
		.map(|a| a.access_level);
		assert_eq!(got.ok(), Some(want), "{id}: FSHR:{sub_typ} grant");
	}
}

/// Upstream is per entry. One BLOB held as a local Direct entry, and named by a Public reference
/// to a connected remote: the reference holds no bytes, so outsiders read no content through it
/// (its metadata only) and write neither; nobody but its placer republishes the reference; a
/// community role reaches the local entry, never the reference; and only the reference's own
/// upstream may send an FSHR for it.
#[tokio::test]
async fn mixed_origin_entries_are_judged_apart() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let up = connected_remote(fx, "zqm-mixed-up").await;
	let forger = connected_remote(fx, "zqm-mixed-forger").await;
	let key = "mixed";
	let content = format!("f1~zqm-{key}");
	let local = seed_blob(fx, alice, key, "zqm-mixed-local", None, None, None).await;
	let mirror =
		seed_blob(fx, alice, key, "zqm-mixed-mirror", Some('P'), None, Some(&up.id_tag)).await;
	for (entry, upstream) in [(&local, None), (&mirror, Some(up.id_tag.as_str()))] {
		let view = meta.read_file(alice, entry).await.unwrap().expect("entry");
		assert_eq!(view.index_id(), &*content, "both entries place one content");
		assert_eq!(view.upstream_tag.as_deref(), upstream, "each entry keeps its own origin");
	}

	let send = |host: &'static str, n: &str, m: Method, uri: String, body: &'static str| {
		call(&fx.api, req(host, m, &uri, bearer(subj(n)), Body::from(body)))
	};
	for n in ["stranger@alice.test", "follower@alice.test", "g-read@alice.test"] {
		for id in [&*content, &*mirror] {
			for tail in ["/descriptor", ""] {
				let uri = format!("/api/files/{id}{tail}");
				let (st, body) = send(ALICE, n, Method::GET, uri.clone(), "").await;
				assert!(
					!st.is_success(),
					"{n} reads local bytes through the reference: {uri} {st} {body}"
				);
			}
		}
		let (st, body) =
			send(ALICE, n, Method::GET, format!("/api/files/{mirror}/metadata"), "").await;
		assert!(st.is_success(), "{n} reads the public reference's metadata: {st} {body}");
	}
	for n in [
		"stranger@alice.test",
		"follower@alice.test",
		"g-read@alice.test",
		"sharelink-r@alice",
	] {
		let (st, _) = send(ALICE, n, Method::GET, format!("/api/files/{local}/metadata"), "").await;
		assert!(!st.is_success(), "{n} reads the Direct local entry: {st}");
		for entry in [&local, &mirror] {
			let uri = format!("/api/files/{entry}");
			let (st, _) = send(ALICE, n, Method::PATCH, uri, r#"{"fileName":"zqm-pwned"}"#).await;
			assert!(!st.is_success(), "{n} writes entry {entry}: {st}");
		}
	}

	// Publication: the mirror is nobody's to republish; the local entry stays open.
	let (st, body) = send(
		ALICE,
		"owner@alice",
		Method::PATCH,
		format!("/api/files/{mirror}"),
		r#"{"visibility":null}"#,
	)
	.await;
	assert_eq!(st, StatusCode::FORBIDDEN, "republishing the mirror: {body}");
	let (st, body) = send(
		ALICE,
		"owner@alice",
		Method::PATCH,
		format!("/api/files/{local}"),
		r#"{"visibility":"followers"}"#,
	)
	.await;
	assert!(st.is_success(), "the local entry is publishable: {st} {body}");

	// Inbound FSHR: only the mirror's upstream speaks for this content.
	let (st, _) = inbox_sync(fx, &forger, &fshr_token(&forger, "WRITE", &content)).await;
	assert!(!st.is_success(), "an FSHR from a non-upstream issuer: {st}");
	let (st, _) = inbox_sync(fx, &up, &fshr_token(&up, "WRITE", &content)).await;
	assert!(st.is_success(), "an FSHR from the mirror's upstream: {st}");

	// Community roles reach the local entry only.
	let club = fx.tenants.club.tn_id;
	let key = "mixed-club";
	let local = seed_blob(fx, club, key, "zqm-mixed-club-local", None, None, None).await;
	let mirror =
		seed_blob(fx, club, key, "zqm-mixed-club-mirror", None, None, Some("zqm-up.test")).await;
	let read = |n: &'static str, entry: Box<str>| {
		send(CLUB, n, Method::GET, format!("/api/files/{entry}/metadata"), "")
	};
	// Not `m-leader`: abac's leader override admits every file whatever its origin.
	let (st, body) = read("m-contributor@club.test", local.clone()).await;
	assert!(st.is_success(), "the role reaches the local entry: {st} {body}");
	let (st, body) = read("m-contributor@club.test", mirror.clone()).await;
	assert!(!st.is_success(), "the role reaches the mirrored entry: {st} {body}");
	for n in ["stranger@club.test", "m-follower@club.test", "sharelink-r@club"] {
		for entry in [&local, &mirror] {
			let (st, _) = read(n, entry.clone()).await;
			assert!(!st.is_success(), "{n} reads Direct entry {entry}: {st}");
		}
	}
}

/// FSHR grants are keyed by the content id. On a BLOB referenced from `connected`, placed on the
/// main drive and in `close-friends`, a WRITE grant to `stranger` yields Read only — a content
/// key on a BLOB never reaches a placement write — on the main-drive entry, and nothing on the
/// room entry they cannot enter. A grant row whose issuer is not the upstream grants nothing; a
/// share link and an ungranted remote get nothing. The grant is swept with the content's last
/// live entry, not before.
#[tokio::test]
async fn fshr_content_key() {
	use cloudillo::meta_adapter::Action;
	use cloudillo::types::{AccessLevel, Timestamp};
	use cloudillo_core::file_access::{FileAccessCtx, resolve_placement};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let tag = |n: &str| subj(n).facts.id_tag.clone().expect("id_tag");
	let up = tag("connected@alice.test");
	let grantee = tag("stranger@alice.test");
	let forged_grantee = tag("follower@alice.test");
	let key = "fshr-content";
	let content = format!("f1~zqm-{key}");
	let main = seed_blob(fx, alice, key, "zqm-fshr-main", None, None, Some(&up)).await;
	let room = Some("@alice.test~close-friends");
	let in_room = seed_blob(fx, alice, key, "zqm-fshr-room", None, room, Some(&up)).await;
	let fshr = |audience: String, issuer: String| {
		let content = content.clone();
		async move {
			let action_id = format!("a1~zqm-fshr-{}", audience.replace('.', "-"));
			let fshr_key = format!("FSHR:{content}:{audience}");
			meta.create_action(
				alice,
				&Action {
					action_id: action_id.as_str(),
					typ: "FSHR",
					sub_typ: Some("WRITE"),
					issuer_tag: issuer.as_str(),
					parent_id: None,
					root_id: None,
					audience_tag: Some(audience.as_str()),
					content: None,
					attachments: None,
					subject: Some(content.as_str()),
					created_at: Timestamp::now(),
					expires_at: None,
					visibility: None,
					flags: None,
					x: None,
					hat_tag: None,
					channel: None,
					via: None,
				},
				Some(&fshr_key),
			)
			.await
			.unwrap();
		}
	};
	fshr(grantee.clone(), up.clone()).await;
	// Issued by someone other than the content's upstream.
	fshr(forged_grantee.clone(), grantee.clone()).await;

	let ctx = |user: &'static str| FileAccessCtx {
		user_id_tag: user,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let grantee: &'static str = Box::leak(grantee.into_boxed_str());
	let forged_grantee: &'static str = Box::leak(forged_grantee.into_boxed_str());
	let w = resolve_placement(&fx.app, alice, &content, &ctx(grantee), AccessLevel::Write).await;
	assert!(w.is_err(), "a content grant on a BLOB writes: {:?}", w.map(|a| a.access_level));
	let r = resolve_placement(&fx.app, alice, &content, &ctx(grantee), AccessLevel::Read)
		.await
		.expect("the WRITE grant admits the main-drive entry for reading");
	assert_eq!(r.file_view.entry_id, main, "the room entry is not admitted");
	assert_eq!(r.access_level, AccessLevel::Read, "capped at Read");
	let r = resolve_placement(&fx.app, alice, &in_room, &ctx(grantee), AccessLevel::Read).await;
	assert!(r.is_err(), "the grant admits a room the grantee cannot enter");
	let r =
		resolve_placement(&fx.app, alice, &content, &ctx(forged_grantee), AccessLevel::Read).await;
	assert!(r.is_err(), "a grant not issued by the upstream admits");

	// Over REST: the grantee reads and tags by content id, and only ever sees the main entry.
	let get = |n: &str, uri: String| {
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(subj(n)), Body::empty()))
	};
	let (st, body) = get("stranger@alice.test", format!("/api/files/{content}/metadata")).await;
	assert!(st.is_success(), "grantee metadata: {st} {body}");
	let body = body.to_string();
	assert!(body.contains(&*main), "grantee gets the main entry: {body}");
	assert!(!body.contains("close-friends") && !body.contains("zqm-fshr-room"), "{body}");
	for id in [&*content, &*main] {
		let uri = format!("/api/files/{id}/tags/zqm-fshr");
		let r = req(ALICE, Method::PUT, &uri, bearer(subj("stranger@alice.test")), Body::empty());
		let (st, body) = call(&fx.api, r).await;
		assert!(!st.is_success(), "the content grant tags {id}: {st} {body}");
		let uri = format!("/api/files/{id}");
		let r = req(
			ALICE,
			Method::PATCH,
			&uri,
			bearer(subj("stranger@alice.test")),
			Body::from(r#"{"fileName":"zqm-pwned"}"#),
		);
		let (st, body) = call(&fx.api, r).await;
		assert!(!st.is_success(), "the content grant renames {id}: {st} {body}");
	}
	for n in ["direct@alice.test", "sharelink-r@alice", "idp-key@alice"] {
		let (st, _) = get(n, format!("/api/files/{content}/metadata")).await;
		assert!(!st.is_success(), "{n} reads the shared content: {st}");
	}

	// Sweep: the grant outlives one placement and goes with the last.
	let owner = subj("owner@alice");
	let rm = |id: &str, q: &'static str| {
		let uri = format!("/api/files/{id}{q}");
		call(&fx.api, req(ALICE, Method::DELETE, &uri, bearer(owner), Body::empty()))
	};
	let fshr_key = format!("FSHR:{content}:{grantee}");
	for q in ["", "?permanent=true"] {
		let (st, body) = rm(&main, q).await;
		assert!(st.is_success(), "delete main {q}: {st} {body}");
	}
	assert!(meta.get_action_by_key(alice, &fshr_key).await.unwrap().is_some(), "swept early");
	for q in ["", "?permanent=true"] {
		let (st, body) = rm(&in_room, q).await;
		assert!(st.is_success(), "delete room entry {q}: {st} {body}");
	}
	assert!(meta.get_action_by_key(alice, &fshr_key).await.unwrap().is_none(), "never swept");
}

/// The context filter: a content id resolves to the entries of that content the caller's
/// context admits. One BLOB on club, placed privately in `closed-w` (first) and publicly on the
/// main drive. A stranger reading by content id gets the public entry's own metadata, never the
/// room sibling's; a moderator (who writes the main drive but cannot enter the closed room)
/// tags by content id and lands on the public entry; the tenant, who writes both, gets 409 and
/// must name the entry.
#[tokio::test]
async fn content_id_resolves_in_the_callers_context() {
	use ops::MARK;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let subj = |n: &str| fx.subject(n);
	let key = "ctx-filter";
	let content = format!("f1~zqm-{key}");
	let room = Some("@club.test~closed-w");
	let secret_name = format!("{MARK} zqmctx secret");
	let secret = seed_blob(fx, club, key, &secret_name, None, room, None).await;
	let public =
		seed_blob(fx, club, key, &format!("{MARK} zqmctx public"), Some('P'), None, None).await;
	let send = |n: &str, m: Method, uri: String| {
		call(&fx.api, req(CLUB, m, &uri, bearer(subj(n)), Body::empty()))
	};

	// Read: only the admitted entry's name, channel and parent.
	let (st, body) =
		send("stranger@club.test", Method::GET, format!("/api/files/{content}/metadata")).await;
	assert!(st.is_success(), "stranger reads the public entry: {st} {body}");
	let body = body.to_string();
	assert!(body.contains(&*public), "{body}");
	assert!(!body.contains(&*secret), "the room sibling's entry leaks: {body}");
	assert!(!body.contains("zqmctx secret") && !body.contains("closed-w"), "{body}");

	// A placement takes the entry id only; a content id is not found, admitted or not.
	let tag = format!("/api/files/{content}/tags/zqm-ctx");
	for n in ["m-moderator@club.test", "owner@club"] {
		let (st, body) = send(n, Method::PUT, tag.clone()).await;
		assert_eq!(st, StatusCode::NOT_FOUND, "{n} tags by content id: {body}");
	}
	// The entry id resolves to itself.
	let (st, body) =
		send("owner@club", Method::PUT, format!("/api/files/{secret}/tags/zqm-ctx")).await;
	assert!(st.is_success(), "by entry id: {st} {body}");
	// Denied subjects place nothing, and a reader without write is not resolved to a sibling.
	for n in ["stranger@club.test", "m-follower@club.test", "sharelink-r@club"] {
		let (st, _) = send(n, Method::PUT, format!("/api/files/{content}/tags/zqm-ctx-x")).await;
		assert!(!st.is_success(), "{n} tags by content id: {st}");
	}
	let (st, _) =
		send("m-moderator@club.test", Method::GET, format!("/api/files/{secret}/metadata")).await;
	assert!(!st.is_success(), "moderator reads the closed room entry: {st}");

	// Search: the same rule at query time. The stranger's hit carries the public name.
	cloudillo_search::objects::index_file(&fx.app, club, &content).await.unwrap();
	let search = |n: &'static str, q: &'static str| async move {
		let (st, body) = send(n, Method::GET, format!("/api/search?q={q}")).await;
		assert!(st.is_success(), "search {n}: {st} {body}");
		body.to_string()
	};
	let hits = search("stranger@club.test", "zqmctx").await;
	assert!(hits.contains(&content), "the public entry admits: {hits}");
	assert!(hits.contains("zqmctx public") && !hits.contains("zqmctx secret"), "{hits}");

	// Private-only content: no hit for anyone outside the room.
	let key = "ctx-private";
	let content = format!("f1~zqm-{key}");
	seed_blob(fx, club, key, &format!("{MARK} zqmctxonly"), None, room, None).await;
	cloudillo_search::objects::index_file(&fx.app, club, &content).await.unwrap();
	assert!(search("owner@club", "zqmctxonly").await.contains(&content), "owner finds it");
	for n in [
		"stranger@club.test",
		"m-follower@club.test",
		"g-read@club.test",
		"sharelink-r@club",
	] {
		let hits = search(n, "zqmctxonly").await;
		assert!(!hits.contains(&content), "{n} finds a private room entry: {hits}");
	}
}

/// Restoring into another drive is a cross-drive move whatever the target: a writer who does not
/// own the subtree is refused even without an explicit parent.
#[tokio::test]
async fn restore_into_another_drive_needs_cross_drive_rights() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &str, m: Method, uri: String, body: &'static str| {
		call(&fx.api, req(CLUB, m, &uri, bearer(subj(n)), Body::from(body)))
	};
	// A tenant-owned entry in a room, trashed; then the room goes, so a restore lands on the
	// main drive.
	let owner = "owner@club";
	let (st, body) =
		send(owner, Method::POST, "/api/channels".into(), r#"{"name":"zqm-restore"}"#).await;
	assert!(st.is_success(), "create room: {st} {body}");
	let room = Some("@club.test~zqm-restore");
	let entry = seed_blob(fx, club, "restore-xdrive", "zqm-restore", Some('P'), room, None).await;
	let (st, body) = send(owner, Method::DELETE, format!("/api/files/{entry}"), "").await;
	assert!(st.is_success(), "trash: {st} {body}");
	let (st, body) = send(owner, Method::DELETE, "/api/channels/zqm-restore".into(), "").await;
	assert!(st.is_success(), "delete room: {st} {body}");

	let restore = format!("/api/files/{entry}/restore");
	let (st, body) = send("m-contributor@club.test", Method::POST, restore.clone(), "{}").await;
	assert!(!st.is_success(), "a non-owner writer restores across drives: {st} {body}");
	let (st, body) = send(owner, Method::POST, restore, "{}").await;
	assert!(st.is_success(), "the tenant restores: {st} {body}");
}

/// A content token does no placement write. A write scope by content id is a placement: the
/// owner, who writes both entries, gets 409 and must name the entry. A read scope by content id
/// renames, moves, trashes, re-shares and re-publishes none of the content's entries, though its
/// holder owns them. A share link carries alice's id_tag but does no tenant placement write
/// either; nor does an unknown `idp_` key.
#[tokio::test]
async fn content_token_no_placement() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let key = "content-token";
	let a = seed_blob(fx, alice, key, "zqm-ct-a", Some('P'), None, None).await;
	let b = seed_blob(fx, alice, key, "zqm-ct-b", None, None, None).await;
	let owner = fx.subject("owner@alice");
	let mint = |lvl: char| {
		let uri = format!("/api/auth/access-token?scope=file:f1~zqm-{key}:{lvl}");
		call(&fx.api, post_q(ALICE, &uri, bearer(owner)))
	};
	let (st, body) = mint('W').await;
	assert_eq!(st, StatusCode::CONFLICT, "a write scope by an ambiguous content id: {body}");
	let (st, body) = mint('R').await;
	assert!(st.is_success(), "mint: {st} {body}");
	let token = find_str(&body, "token").expect("token");
	let writes = |id: &str| {
		let base = format!("/api/files/{id}");
		[
			(Method::PATCH, base.clone(), r#"{"fileName":"zqm-ct-pwned"}"#),
			(
				Method::PATCH,
				base.clone(),
				r#"{"parentId":null,"channel":"@alice.test~close-friends"}"#,
			),
			(Method::PATCH, base.clone(), r#"{"visibility":"public"}"#),
			(Method::DELETE, base.clone(), ""),
			(
				Method::POST,
				format!("{base}/shares"),
				r#"{"subjectType":"user","subjectId":"zqm.test","permission":"read"}"#,
			),
		]
	};
	for id in [&*a, &*b] {
		for (m, uri, body) in writes(id) {
			let r = req(ALICE, m.clone(), &uri, Some(&token), Body::from(body));
			let (st, _) = call(&fx.api, r).await;
			assert!(!st.is_success(), "content token {m} {uri} {body}: {st}");
		}
	}
	for n in ["idp-key@alice", "sharelink-w@alice"] {
		let s = fx.subject(n);
		for (m, uri, body) in writes(&b) {
			let r = req(ALICE, m.clone(), &uri, bearer(s), Body::from(body));
			let (st, _) = call(&fx.api, r).await;
			assert!(!st.is_success(), "{n} {m} {uri} {body}: {st}");
		}
	}
}

/// Inbound guard (`process_inbound_action_attachments`): an inbound action adds a managed entry
/// only over content its source proved it holds — every attachment is synced and its descriptor
/// verified against the content id first. End to end: an inbound action naming a local private
/// file or another issuer's sync file, from a peer that cannot serve it, adds no managed entry,
/// and a stranger stays denied. The positive path needs the issuer's host for
/// `sync_file_variants`, which the fixture lacks (no remote peer serves files).
#[tokio::test]
async fn inbound_attachment_guard() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let local = "f1~zqm-alice-tenant-blob-f-active";

	let other = fx
		.subjects
		.iter()
		.find(|s| s.name == "connected@alice.test")
		.expect("connected");
	let other = other.facts.id_tag.clone().expect("id_tag");
	let key = "sync-other";
	let blob = format!("b1~zqm-{key}");
	meta.create_file(
		alice,
		cloudillo::meta_adapter::CreateFile {
			preset: Some("sync".into()),
			orig_variant_id: Some(blob.as_str().into()),
			content_type: "text/plain".into(),
			file_name: "zqm-sync".into(),
			file_tp: Some("BLOB".into()),
			parent_id: Some(cloudillo::meta_adapter::MANAGED_PARENT_ID.into()),
			action_id: Some("a1~zqm-sync-other".into()),
			status: Some(cloudillo::meta_adapter::FileStatus::Active),
			file_id: Some(format!("f1~zqm-{key}").into()),
			..Default::default()
		},
	)
	.await
	.unwrap();
	// The managed entry's action must exist for the issuer join.
	seed_action(fx, alice, "a1~zqm-sync-other", &other, None).await;
	let file = format!("f1~zqm-{key}");

	let issuer = connected_remote(fx, "zqm-attach-issuer").await;
	for f in [local, file.as_str()] {
		let before = meta.list_content_entries(alice, f).await.unwrap().len();
		let token = fixture::sign(
			&issuer,
			&cloudillo::auth_adapter::ActionToken {
				iss: issuer.id_tag.as_str().into(),
				k: issuer.key_id.as_str().into(),
				t: "POST".into(),
				c: Some(serde_json::json!("zqm inbound attachment")),
				a: Some(vec![f.into()]),
				aud: Some(ALICE.into()),
				iat: cloudillo::types::Timestamp::now(),
				..Default::default()
			},
		);
		let (st, body) = inbox_post(fx, ALICE, &token).await;
		assert!(st.is_success(), "inbound POST naming {f}: {st} {body}");
		let after = meta.list_content_entries(alice, f).await.unwrap().len();
		assert_eq!(before, after, "an inbound action added a managed entry to {f}");
	}

	let stranger = fx.subject("stranger@alice.test");
	for f in [local, file.as_str()] {
		let uri = format!("/api/files/{f}/descriptor");
		let (st, _) =
			call(&fx.api, req(ALICE, Method::GET, &uri, bearer(stranger), Body::empty())).await;
		assert!(!st.is_success(), "stranger reads {f}: {st}");
	}
}

/// An issuer naming a sync mirror another issuer brought in must prove it holds the bytes:
/// `sync_file_variants(prove = true)` fetches a variant from the source even though it is held
/// here. The fixture has no remote peer, so the proof fetch (and the success path) is
/// unreachable; what is reachable: the sync fails, the action stays pending (`Err`, retried) and
/// no managed entry joins the mirror.
#[tokio::test]
async fn naming_anothers_mirror_adds_no_entry_without_proof() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let first = connected_remote(fx, "zqm-l2-first").await;
	let content = "f1~zqm-l2-mirror";
	meta.create_sync_content(alice, content, None, "text/plain", None)
		.await
		.unwrap();
	seed_action(fx, alice, "a1~zqm-l2-first", &first.id_tag, None).await;
	meta.create_managed_entry(alice, content, content, Some("a1~zqm-l2-first"), Some('D'), None)
		.await
		.unwrap();
	let before = meta.list_content_entries(alice, content).await.unwrap().len();

	let issuer = connected_remote(fx, "zqm-l2-second").await;
	let claims = cloudillo::auth_adapter::ActionToken {
		iss: issuer.id_tag.as_str().into(),
		k: issuer.key_id.as_str().into(),
		t: "POST".into(),
		c: Some(serde_json::json!("zqm l2 reuse")),
		a: Some(vec![content.into()]),
		aud: Some(ALICE.into()),
		v: Some('P'),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let token = fixture::sign(&issuer, &claims);
	let action_id = cloudillo::hasher::hash("a", token.as_bytes());
	let r = cloudillo_action::process_inbound_action_token(
		&fx.app,
		alice,
		&action_id,
		&token,
		false,
		None,
		cloudillo_action::Origin::Live,
	)
	.await;
	assert!(r.is_err(), "an unproven reuse must stay pending: {r:?}");
	let after = meta.list_content_entries(alice, content).await.unwrap().len();
	assert_eq!(before, after, "the second issuer got a managed entry without proof");
	let uri = format!("/api/files/{content}/descriptor");
	for n in ["anon@alice.test", "stranger@alice.test"] {
		let s = fx.subject(n);
		let (st, _) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert!(!st.is_success(), "{n} reads the mirror: {st}");
	}
	meta.delete_action(alice, &action_id).await.ok();
	meta.delete_managed_entries(alice, "a1~zqm-l2-first").await.unwrap();
}

/// An inbound public action naming local private content proves nothing: `sync_file_variants`
/// skips what is already held, so the descriptor alone would pass. The guard refuses held
/// content that is not an inbound mirror *before* the sync, so no managed entry widens it and
/// the action settles (the attachment skipped) rather than retrying forever.
///
/// Driven through `process_inbound_action_token` in async mode, as `ActionVerifierTask` would:
/// `/api/inbox/sync` skips attachments and the fixture runs no scheduler. It has no remote peer
/// either, so the sync-succeeds path is unreachable; without the guard the sync is attempted and
/// fails, which the `Ok` below catches.
#[tokio::test]
async fn an_inbound_public_action_never_widens_local_content() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	seed_blob(fx, alice, "h1-private", "zqm-h1-private", None, None, None).await;
	let content = "f1~zqm-h1-private";
	let before = meta.list_content_entries(alice, content).await.unwrap().len();

	let issuer = connected_remote(fx, "zqm-h1-issuer").await;
	let claims = cloudillo::auth_adapter::ActionToken {
		iss: issuer.id_tag.as_str().into(),
		k: issuer.key_id.as_str().into(),
		t: "POST".into(),
		c: Some(serde_json::json!("zqm h1 public")),
		a: Some(vec![content.into()]),
		aud: Some(ALICE.into()),
		v: Some('P'),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let token = fixture::sign(&issuer, &claims);
	let action_id = cloudillo::hasher::hash("a", token.as_bytes());
	let r = cloudillo_action::process_inbound_action_token(
		&fx.app,
		alice,
		&action_id,
		&token,
		false,
		None,
		cloudillo_action::Origin::Live,
	)
	.await;
	assert!(r.is_ok(), "the refused attachment is skipped, not retried: {r:?}");
	let after = meta.list_content_entries(alice, content).await.unwrap().len();
	assert_eq!(before, after, "an inbound public action added a managed entry");

	let uri = format!("/api/files/{content}/descriptor");
	for n in ["anon@alice.test", "stranger@alice.test", "follower@alice.test"] {
		let s = fx.subject(n);
		let (st, _) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert!(!st.is_success(), "{n} reads the private content: {st}");
	}
	// The shared fixture's outbox shows the newest public posts only (SE-07): leave none behind.
	meta.delete_action(alice, &action_id).await.unwrap();
}

/// A sync that failed midway leaves a `preset = 'sync'` content row with no entry. An inbound
/// action naming it must retry the sync (it is a mirror), not skip it as local content; until a
/// sync completes, the row stays entry-less and unreadable. The fixture has no remote peer, so
/// the retry fails and the action stays pending; the entry a completed sync adds is covered by
/// the adapter test `sync_content_gets_its_entry_only_after_finalize`.
#[tokio::test]
async fn a_half_synced_mirror_is_retried_not_refused() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let content = "f1~zqm-half-synced";
	meta.create_sync_content(alice, content, None, "text/plain", None)
		.await
		.unwrap();

	let issuer = connected_remote(fx, "zqm-half-issuer").await;
	let claims = cloudillo::auth_adapter::ActionToken {
		iss: issuer.id_tag.as_str().into(),
		k: issuer.key_id.as_str().into(),
		t: "POST".into(),
		c: Some(serde_json::json!("zqm half-synced")),
		a: Some(vec![content.into()]),
		aud: Some(ALICE.into()),
		v: Some('P'),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let token = fixture::sign(&issuer, &claims);
	let action_id = cloudillo::hasher::hash("a", token.as_bytes());
	let r = cloudillo_action::process_inbound_action_token(
		&fx.app,
		alice,
		&action_id,
		&token,
		false,
		None,
		cloudillo_action::Origin::Live,
	)
	.await;
	assert!(r.is_err(), "the half-synced mirror was skipped instead of retried");
	let c = meta.read_content(alice, content).await.unwrap();
	assert!(!c.has_entries, "a failed sync left an entry behind");

	let uri = format!("/api/files/{content}/descriptor");
	for n in ["owner@alice", "anon@alice.test", "stranger@alice.test"] {
		let s = fx.subject(n);
		let (st, _) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert!(!st.is_success(), "{n} reads the half-synced mirror: {st}");
	}
	meta.delete_action(alice, &action_id).await.ok();
}

/// A POST row `action_id` issued by `issuer`; with `subject`, an Active public REPOST of it.
async fn seed_action(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	action_id: &str,
	issuer: &str,
	subject: Option<&str>,
) {
	let typ = if subject.is_some() { "REPOST" } else { "POST" };
	let action = cloudillo::meta_adapter::Action {
		subject,
		visibility: subject.map(|_| 'P'),
		..row(action_id, typ, issuer)
	};
	if subject.is_some() {
		seed_row(fx, tn, &action, None).await;
	} else {
		fx.app.meta_adapter.create_action(tn, &action, None).await.unwrap();
	}
}

/// An active row on `tn`, written as the scheduler-free seeds write theirs.
async fn seed_row(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	a: &cloudillo::meta_adapter::Action<&str>,
	key: Option<&str>,
) {
	fx.app.meta_adapter.create_action(tn, a, key).await.unwrap();
	let opts = cloudillo::meta_adapter::UpdateActionDataOptions {
		status: Patch::Value('A'),
		..Default::default()
	};
	fx.app.meta_adapter.update_action_data(tn, a.action_id, &opts).await.unwrap();
}

fn row<'a>(
	action_id: &'a str,
	typ: &'a str,
	issuer: &'a str,
) -> cloudillo::meta_adapter::Action<&'a str> {
	cloudillo::meta_adapter::Action {
		action_id,
		typ,
		issuer_tag: issuer,
		created_at: cloudillo::types::Timestamp::now(),
		visibility: Some('P'),
		..Default::default()
	}
}

/// `GET /api/actions` pages on SQL-guarded rows: a followers-only or Direct post newer than a
/// public one never shows to a guest or stranger, neither as a row nor as the `next` cursor's
/// anchor (AL-01..02).
#[tokio::test]
async fn action_list_cursor_skips_hidden_rows() {
	use cloudillo::types::{CursorData, Timestamp};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	// Far-future timestamps put these three on top of the newest-first list.
	let base = Timestamp::now().0 + 10_000_000;
	let mut public = row("a1~zqm-alc-public", "POST", ALICE);
	public.created_at = Timestamp(base);
	let mut fllw = row("a1~zqm-alc-fllw", "POST", ALICE);
	fllw.created_at = Timestamp(base + 1);
	fllw.visibility = Some('F');
	let mut direct = row("a1~zqm-alc-direct", "POST", ALICE);
	direct.created_at = Timestamp(base + 2);
	direct.visibility = None;
	for a in [&public, &fllw, &direct] {
		seed_row(fx, alice, a, None).await;
	}
	for (case, name) in [("AL-01", "anon@alice.test"), ("AL-02", "stranger@alice.test")] {
		let s = fx.subject(name);
		let uri = "/api/actions?type=POST&limit=1";
		let (st, b) = call(&fx.api, req(ALICE, Method::GET, uri, bearer(s), Body::empty())).await;
		assert!(st.is_success(), "{case} {name}: {st} {b}");
		let next = b["next"].as_str().and_then(CursorData::decode).map(|c| c.id);
		for hidden in [fllw.action_id, direct.action_id] {
			assert!(!b["data"].to_string().contains(hidden), "{case} {name} row {hidden}: {b}");
			assert_ne!(next.as_deref(), Some(hidden), "{case} {name} cursor: {b}");
		}
		assert!(b["data"].to_string().contains(public.action_id), "{case} {name}: {b}");
	}
}

/// `includeSubject` embeds a REPOST's subject only where the caller could read the subject
/// itself (report ids LV-176..183); `includeTokens` never reaches into an embedded subject.
#[tokio::test]
async fn include_subject_follows_read_rules() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let mut rep = Report::new("include_subject");
	let obj = |host: &str, name: &str| {
		let o = fx
			.objs
			.iter()
			.find(
				|o| matches!(o, fixture::Obj::Action(a) if a.spec.tn == host && a.spec.name == name),
			)
			.unwrap_or_else(|| panic!("{name}@{host}"));
		ops::obj_key(o)
	};
	// (repost id, host, subject name)
	let reposts = [
		("a1~zqm-rp-direct", ALICE, "post-d-tenant-active"),
		("a1~zqm-rp-follow", ALICE, "post-f-tenant-active"),
		("a1~zqm-rp-closed", CLUB, "cur-chan-closed-w-post"),
		("a1~zqm-rp-hatrelay", CLUB, "cur-hatrelay-own"),
	];
	for (id, host, name) in reposts {
		let tn = if host == CLUB { fx.tenants.club.tn_id } else { fx.tenants.alice.tn_id };
		seed_action(fx, tn, id, "zqm-reposter.test", Some(&obj(host, name))).await;
	}
	// (id, subject, repost, embedded?)
	let rows: [(&str, &str, &str, bool); 10] = [
		("LV-176", "anon@alice.test", "a1~zqm-rp-direct", false),
		("LV-177", "stranger@alice.test", "a1~zqm-rp-direct", false),
		("LV-178", "stranger@alice.test", "a1~zqm-rp-follow", false),
		("LV-179", "follower@alice.test", "a1~zqm-rp-follow", true),
		("LV-180", "stranger@club.test", "a1~zqm-rp-closed", false),
		("LV-181", "m-contributor@club.test", "a1~zqm-rp-hatrelay", false),
		("LV-182", "m-leader@club.test", "a1~zqm-rp-hatrelay", false),
		// The tenant reads every subject.
		("LV-183", "owner@alice", "a1~zqm-rp-direct", true),
		("LV-183", "owner@club", "a1~zqm-rp-closed", true),
		("LV-183", "owner@club", "a1~zqm-rp-hatrelay", true),
	];
	for (id, name, repost, want) in rows {
		rep.cell();
		let s = fx.subject(name);
		let uri = format!("/api/actions?actionId={repost}&include=subject,tokens");
		let (st, body) =
			call(&fx.api, req(&s.host, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert!(st.is_success(), "{id} {name}: {st} {body}");
		let row = &body["data"][0];
		assert_eq!(row["id"], repost, "{id} {name}: the REPOST itself is listed: {body}");
		let sub = &row["subjectAction"];
		if sub.is_null() != want && sub.get("token").is_none() {
			continue;
		}
		rep.add(Mismatch {
			op: "action:list?include=subject".into(),
			rule: id,
			expected: if want { "Embedded" } else { "Absent" }.into(),
			actual: if sub.is_null() { "Absent" } else { "Embedded" }.into(),
			subject: name.into(),
			object: repost.into(),
		});
	}
	for (id, host, _) in reposts {
		let tn = if host == CLUB { fx.tenants.club.tn_id } else { fx.tenants.alice.tn_id };
		fx.app.meta_adapter.delete_action(tn, id).await.unwrap();
	}
	rep.finish();
}

/// A `file:` scope minted on a BLOB content id binds the entry that granted it: a stranger or
/// follower admitted through a public managed entry never reaches the private placed sibling.
/// A hand-signed scope naming the content id itself grants nothing.
#[tokio::test]
async fn content_scope_binds_granting_entry() {
	use cloudillo::auth_adapter::AccessToken;
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let key = "scope-bind";
	let content = format!("f1~zqm-{key}");
	let private = seed_blob(fx, alice, key, "zqm-sb-secret", None, None, None).await;
	let managed = fx
		.app
		.meta_adapter
		.create_managed_entry(
			alice,
			&content,
			"zqm-sb-managed",
			Some("a1~zqm-scope-bind"),
			Some('P'),
			None,
		)
		.await
		.unwrap();
	let get = |uri: String, tok: String| async move {
		call(&fx.api, req(ALICE, Method::GET, &uri, Some(&tok), Body::empty())).await
	};

	for n in ["stranger@alice.test", "follower@alice.test"] {
		let s = fx.subject(n);
		let mint = format!("/api/auth/access-token?scope=file:{content}:R");
		let (st, body) = call(&fx.api, post_q(ALICE, &mint, bearer(s))).await;
		assert!(st.is_success(), "{n} mint: {st} {body}");
		let tok = find_str(&body, "token").expect("token");
		let claims = fx.app.auth_adapter.validate_access_token(alice, ALICE, &tok).await.unwrap();
		assert_eq!(
			claims.scope.as_deref(),
			Some(format!("file:{managed}:R").as_str()),
			"{n}: the scope names the granting entry"
		);

		let (st, _) = get(format!("/api/files/{private}/metadata"), tok.clone()).await;
		assert!(!st.is_success(), "{n} reads the private entry: {st}");
		// The managed entry carries the attachment's name by design: tell entries apart by id.
		let (_, body) = get(format!("/api/files/{content}/metadata"), tok.clone()).await;
		let body = body.to_string();
		assert!(!body.contains(&*private), "{n} gets the private entry: {body}");
		let (_, list) = get("/api/files".into(), tok.clone()).await;
		let list = list.to_string();
		assert!(!list.contains(&*private), "{n} lists the private entry: {list}");
	}

	// A content-id scope (as a peer or an older mint would carry) binds no entry.
	let claims = AccessToken {
		iss: ALICE,
		sub: None,
		scope: Some(&format!("file:{content}:R")),
		r: None,
		h: None,
		exp: Timestamp::from_now(600),
		auth_time: None,
	};
	let tok = fx
		.app
		.auth_adapter
		.create_access_token(alice, &claims)
		.await
		.unwrap()
		.into_string();
	// The public managed entry still admits it as a guest; the private entry stays shut.
	let (st, _) = get(format!("/api/files/{private}/metadata"), tok.clone()).await;
	assert!(!st.is_success(), "content-id scope grants the private entry: {st}");
	let (_, list) = get("/api/files".into(), tok).await;
	let list = list.to_string();
	assert!(!list.contains(&*private), "content-id scope lists the private entry: {list}");
}

/// `?via=` re-mint: the caller's scope must bind the via entry. A scope naming a BLOB content id
/// binds no entry, even where the content has a single entry, so it re-mints nothing; the same
/// scope on the entry id does.
#[tokio::test]
async fn a_content_id_scope_cannot_remint_through_via() {
	use cloudillo::auth_adapter::AccessToken;
	use cloudillo::meta_adapter::CreateShareEntry;
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let src = seed_blob(fx, alice, "via-src", "zqm-via-src", None, None, None).await;
	let dst = seed_blob(fx, alice, "via-dst", "zqm-via-dst", None, None, None).await;
	let link = CreateShareEntry {
		subject_type: 'F',
		subject_id: src.to_string(),
		permission: 'R',
		expires_at: None,
	};
	fx.app
		.meta_adapter
		.create_share_entry(alice, 'F', &dst, ALICE, &link)
		.await
		.unwrap();

	let uri = format!("/api/auth/access-token?via={src}&scope=file:{dst}:R");
	for (scope_id, ok) in [(&*src, true), ("f1~zqm-via-src", false)] {
		let scope = format!("file:{scope_id}:R");
		let claims = AccessToken {
			iss: ALICE,
			sub: None,
			scope: Some(&scope),
			r: None,
			h: None,
			exp: Timestamp::from_now(600),
			auth_time: None,
		};
		let tok = fx.app.auth_adapter.create_access_token(alice, &claims).await.unwrap();
		let tok = tok.into_string();
		let (st, body) = call(&fx.api, post_q(ALICE, &uri, Some(&tok))).await;
		assert_eq!(st.is_success(), ok, "via re-mint from {scope}: {st} {body}");
	}
}

/// Search gates a content row on its representative entry only (live, placed before managed):
/// a public managed sibling does not expose a private placement, and a trashed public entry
/// never admits.
#[tokio::test]
async fn search_gates_on_representative() {
	use ops::MARK;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let subj = |n: &str| fx.subject(n);
	let (owner, stranger) = (subj("owner@alice"), subj("stranger@alice.test"));
	let search = |s: &'static subjects::Subject, q: &'static str| async move {
		let uri = format!("/api/search?q={q}");
		let (st, body) =
			call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert!(st.is_success(), "search {}: {st} {body}", s.name);
		body.to_string()
	};
	let index = |id: String| async move {
		cloudillo_search::objects::index_file(&fx.app, alice, &id).await.unwrap();
	};

	// Private placed entry + public managed sibling.
	let key = "search-rep";
	let content = format!("f1~zqm-{key}");
	seed_blob(fx, alice, key, &format!("{MARK} zqmrepsecret"), None, None, None).await;
	fx.app
		.meta_adapter
		.create_managed_entry(
			alice,
			&content,
			"zqm-managed",
			Some("a1~zqm-search-rep"),
			Some('P'),
			None,
		)
		.await
		.unwrap();
	index(content.clone()).await;
	assert!(search(owner, "zqmrepsecret").await.contains(&content), "owner finds the content");
	let hits = search(stranger, "zqmrepsecret").await;
	assert!(!hits.contains(&content), "a public managed sibling exposes the private entry: {hits}");

	// Only a public entry, then trashed.
	let key = "search-trash";
	let content = format!("f1~zqm-{key}");
	let entry =
		seed_blob(fx, alice, key, &format!("{MARK} zqmreptrash"), Some('P'), None, None).await;
	index(content.clone()).await;
	assert!(search(stranger, "zqmreptrash").await.contains(&content), "a public entry admits");
	let r =
		req(ALICE, Method::DELETE, &format!("/api/files/{entry}"), bearer(owner), Body::empty());
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "trash: {st} {body}");
	index(content.clone()).await;
	let hits = search(stranger, "zqmreptrash").await;
	assert!(!hits.contains(&content), "a trashed entry admits: {hits}");
}

/// A deduped BLOB (one content, two placed entries) serves its variant by content id — never an
/// ambiguity 409 — to who may read it, and still not to a stranger.
#[tokio::test]
async fn deduped_variant_fetch_ok() {
	use cloudillo::blob_adapter::CreateBlobOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let key = "variant-dedup";
	fx.app
		.blob_adapter
		.create_blob_buf(alice, &format!("b1~zqm-{key}"), b"x", &CreateBlobOptions {})
		.await
		.unwrap();
	seed_blob(fx, alice, key, "zqm-vd-a", None, None, None).await;
	seed_blob(fx, alice, key, "zqm-vd-b", None, None, None).await;
	let subj = |n: &str| fx.subject(n);
	let uri = format!("/api/files/f1~zqm-{key}");
	let get = |s: &'static subjects::Subject| {
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty()))
	};
	let (st, body) = get(subj("owner@alice")).await;
	assert_eq!(st, StatusCode::OK, "owner variant fetch: {body}");
	let (st, _) = get(subj("stranger@alice.test")).await;
	assert!(!st.is_success(), "stranger variant fetch: {st}");
}

/// AC-303/306/307: a media post (POST:VIDEO/IMG/DOC) with an attachment the owner holds is
/// created; without one it is refused (AC-257/304/305). A follower posting alice's attachment is
/// refused (AC-308). The fixture runs no scheduler: this asserts on the handler's answer.
#[tokio::test]
async fn media_post_with_attachment() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let post = |s: &'static subjects::Subject, sub: &str, file_id: &str| {
		let body = serde_json::json!({ "type": "POST", "subType": sub, "attachments": [file_id] });
		call(
			&fx.api,
			req(ALICE, Method::POST, "/api/actions", bearer(s), Body::from(body.to_string())),
		)
	};
	let owner = fx.subject("owner@alice");
	for (row, sub) in [("AC-303", "VIDEO"), ("AC-306", "IMG"), ("AC-307", "DOC")] {
		let key = format!("{}-{}", row.to_lowercase().replace('-', ""), sub.to_lowercase());
		seed_blob(fx, alice, &key, &format!("zqm-{key}"), None, None, None).await;
		let (st, b) = post(owner, sub, &format!("f1~zqm-{key}")).await;
		assert!(st.is_success(), "{row}: POST:{sub} with an attachment → {st} {b}");
	}
	let (st, b) = post(fx.subject("follower@alice.test"), "IMG", "f1~zqm-ac306-img").await;
	assert!(!st.is_success(), "AC-308: follower POST:IMG with alice's attachment → {st} {b}");
	// Denied subjects, and a credential carrying alice's id_tag without being the tenant.
	let rows = [
		("AC-309", "stranger@alice.test", "IMG", "ac306-img"),
		("AC-310", "anon@alice.test", "IMG", "ac306-img"),
		("AC-311", "idp-key@alice", "IMG", "ac306-img"),
		("AC-312", "stranger@alice.test", "VIDEO", "ac303-video"),
		("AC-313", "anon@alice.test", "VIDEO", "ac303-video"),
		("AC-314", "idp-key@alice", "VIDEO", "ac303-video"),
		("AC-315", "stranger@alice.test", "DOC", "ac307-doc"),
		("AC-316", "anon@alice.test", "DOC", "ac307-doc"),
		("AC-317", "idp-key@alice", "DOC", "ac307-doc"),
	];
	for (row, name, sub, key) in rows {
		let (st, b) = post(fx.subject(name), sub, &format!("f1~zqm-{key}")).await;
		assert!(
			matches!(st, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
			"{row}: {name} POST:{sub} with alice's attachment → {st} {b}"
		);
	}
}

/// Attachments: only a BLOB attaches, and the stored action names its content id even when the
/// client sent an entry id. The fixture runs no scheduler, so `ActionCreatorTask` never signs:
/// this asserts on what the handler stores (a draft, so nothing is queued at all).
#[tokio::test]
async fn attachment_rules() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let post = |attachment: String| async move {
		let body = serde_json::json!({
			"type": "POST", "content": "zqm attach", "draft": true, "attachments": [attachment]
		});
		let r =
			req(ALICE, Method::POST, "/api/actions", bearer(owner), Body::from(body.to_string()));
		call(&fx.api, r).await
	};

	let crdt = "f1~zqm-attach-crdt";
	fx.app
		.meta_adapter
		.create_file(
			alice,
			CreateFile {
				file_id: Some(crdt.into()),
				file_name: "zqm-attach-crdt".into(),
				file_tp: Some("CRDT".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap();
	let (st, body) = post(crdt.into()).await;
	assert!(st.is_client_error(), "a CRDT attaches: {st} {body}");

	let key = "attach";
	let entry = seed_blob(fx, alice, key, "zqm-attach-blob", Some('P'), None, None).await;
	let (st, body) = post(entry.to_string()).await;
	assert!(st.is_success(), "attach by entry id: {st} {body}");
	let body = body.to_string();
	assert!(body.contains(&format!("f1~zqm-{key}")), "the content id is stored: {body}");
	assert!(!body.contains(&*entry), "the entry id is stored: {body}");
}

/// Draft PATCH and publish run the create-time attachment check too. A reference (Pin) holds
/// no local bytes, so naming it is a 4xx up front on create, PATCH and publish alike, not a
/// creator task failing on every retry; publish re-checks a draft whose attachments were
/// written behind the API. PATCH and publish are tenant/leader-only
/// (`check_perm_action("write")`) and the scope gate keeps `apkg:publish` and file-scoped tokens
/// off them, so those are refused before the attachment check: the negative rows below pin that.
#[tokio::test]
async fn draft_patch_and_publish_check_attachments() {
	use cloudillo::meta_adapter::UpdateActionDataOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), Body::from(v.to_string()))).await
	};
	let owner = "owner@alice";
	let draft = || async move {
		let v = serde_json::json!({ "type": "POST", "content": "zqm m2", "draft": true });
		let (st, body) = send(owner, Method::POST, "/api/actions".into(), v).await;
		assert!(st.is_success(), "draft: {st} {body}");
		find_str(&body, "id").expect("draft id")
	};
	let up = subj("connected@alice.test").facts.id_tag.clone().expect("connected id_tag");
	let pin = seed_blob(fx, alice, "m2-pin", "zqm-m2-pin", None, None, Some(&up)).await;
	let private = seed_blob(fx, alice, "m2-private", "zqm-m2-private", None, None, None).await;

	let v = serde_json::json!({
		"type": "POST", "content": "zqm m2 pin", "draft": true, "attachments": [pin.to_string()]
	});
	let (st, body) = send(owner, Method::POST, "/api/actions".into(), v).await;
	assert!(st.is_client_error(), "a reference attaches: {st} {body}");

	let id = draft().await;
	let patch = serde_json::json!({ "attachments": [pin.to_string()] });
	let (st, body) = send(owner, Method::PATCH, format!("/api/actions/{id}"), patch).await;
	assert!(st.is_client_error(), "PATCH attaches a reference: {st} {body}");

	let id = draft().await;
	let opts = UpdateActionDataOptions {
		attachments: Patch::Value("f1~zqm-m2-pin".into()),
		..Default::default()
	};
	fx.app.meta_adapter.update_action_data(alice, &id, &opts).await.unwrap();
	let uri = format!("/api/actions/{id}/publish");
	let (st, body) = send(owner, Method::POST, uri, serde_json::json!({})).await;
	assert!(st.is_client_error(), "publish attaches a reference: {st} {body}");

	// Same-id_tag credentials that read no files never get to attach one.
	let id = draft().await;
	for n in [
		"apkg-publish@alice",
		"owner-scoped-w@alice",
		"idp-key@alice",
		"sharelink-w@alice",
	] {
		let patch = serde_json::json!({ "attachments": [private.to_string()] });
		let (st, _) = send(n, Method::PATCH, format!("/api/actions/{id}"), patch).await;
		assert!(!st.is_success(), "{n} PATCHes an attachment into the tenant's draft: {st}");
		let uri = format!("/api/actions/{id}/publish");
		let (st, _) = send(n, Method::POST, uri, serde_json::json!({})).await;
		assert!(!st.is_success(), "{n} publishes the tenant's draft: {st}");
	}
}

/// FSHR `on_create` over content placed twice, where the grant already exists: the "already
/// settled" shortcut still authorizes, so a non-manager cannot re-emit (store, federate, notify)
/// it — nor a DEL that revokes nothing. Called directly: the fixture runs no scheduler, so a
/// local POST never reaches the hook.
#[tokio::test]
async fn a_settled_fshr_still_needs_a_share_manager() {
	use cloudillo::meta_adapter::CreateShareEntry;
	use cloudillo_action::hooks::HookContext;
	use cloudillo_action::native_hooks::fshr;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let tag = |n: &str| {
		let s = fx.subject(n);
		s.facts.id_tag.clone().expect("id_tag")
	};
	let key = "l4-settled";
	let content = format!("f1~zqm-{key}");
	let first = seed_blob(fx, alice, key, "zqm-l4-a", None, None, None).await;
	seed_blob(fx, alice, key, "zqm-l4-b", None, None, None).await;
	let grantee = tag("direct@alice.test");
	let grant = CreateShareEntry {
		subject_type: 'U',
		subject_id: grantee.clone(),
		permission: 'R',
		expires_at: None,
	};
	fx.app
		.meta_adapter
		.create_share_entry(alice, 'F', &first, ALICE, &grant)
		.await
		.unwrap();

	let fshr = |issuer: String, sub_typ: &'static str, audience: String| {
		let ctx = HookContext::builder()
			.action_id("a1~zqm-l4")
			.action_type("FSHR")
			.subtype(Some(sub_typ.into()))
			.issuer(issuer)
			.audience(Some(audience))
			.subject(Some(content.clone()))
			.tenant(alice, ALICE, "person")
			.build();
		fshr::on_create(fx.app.clone(), ctx)
	};
	for n in ["follower@alice.test", "g-read@alice.test", "stranger@alice.test"] {
		let r = fshr(tag(n), "READ", grantee.clone()).await;
		assert!(r.is_err(), "{n} re-emits a settled grant");
		let r = fshr(tag(n), "DEL", tag("connected@alice.test")).await;
		assert!(r.is_err(), "{n} emits a DEL that revokes nothing");
	}
	let r = fshr(ALICE.into(), "READ", grantee.clone()).await;
	assert!(r.is_ok(), "the tenant re-emits a settled grant: {r:?}");
}

/// FSHR `on_create` on single-entry content: a non-manager's ADMIN grant is refused and its row
/// removed; a grantee revoking their own share needs no standing; content placed twice with no
/// grant settled names no entry (Conflict). Called directly, as above.
#[tokio::test]
async fn fshr_on_create_single_entry() {
	use cloudillo::error::Error;
	use cloudillo_action::hooks::HookContext;
	use cloudillo_action::native_hooks::fshr;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let tag = |n: &str| {
		let s = fx.subject(n);
		s.facts.id_tag.clone().expect("id_tag")
	};
	let fshr = |action_id: &'static str,
	            content: String,
	            issuer: String,
	            sub_typ: &'static str,
	            audience: String| {
		let ctx = HookContext::builder()
			.action_id(action_id)
			.action_type("FSHR")
			.subtype(Some(sub_typ.into()))
			.issuer(issuer)
			.audience(Some(audience))
			.subject(Some(content))
			.tenant(alice, ALICE, "person")
			.build();
		fshr::on_create(fx.app.clone(), ctx)
	};
	let one = "f1~zqm-fshr-one".to_owned();
	seed_blob(fx, alice, "fshr-one", "zqm-fshr-one", None, None, None).await;

	let stranger = tag("stranger@alice.test");
	seed_action(fx, alice, "a1~zqm-fshr-admin", &stranger, None).await;
	let r =
		fshr("a1~zqm-fshr-admin", one.clone(), stranger, "ADMIN", tag("direct@alice.test")).await;
	assert!(r.is_err(), "a non-manager grants ADMIN");
	let row = fx.app.meta_adapter.get_action(alice, "a1~zqm-fshr-admin").await.unwrap();
	assert!(row.is_none(), "the refused FSHR row stays: {row:?}");

	let me = tag("g-read@alice.test");
	let r = fshr("a1~zqm-fshr-self", one, me.clone(), "DEL", me).await;
	assert!(r.is_ok(), "a grantee revokes their own share: {r:?}");

	let key = "fshr-two";
	seed_blob(fx, alice, key, "zqm-fshr-two-a", None, None, None).await;
	seed_blob(fx, alice, key, "zqm-fshr-two-b", None, None, None).await;
	let r = fshr(
		"a1~zqm-fshr-two",
		format!("f1~zqm-{key}"),
		ALICE.into(),
		"READ",
		tag("direct@alice.test"),
	)
	.await;
	assert!(matches!(r, Err(Error::Conflict(_))), "two unsettled entries: {r:?}");
}

/// FSHR `on_accept` with no `parentId` lands the reference under `__shared__`; `__root__` pins
/// it to the drive root (NULL). Called directly, as above.
#[tokio::test]
async fn fshr_accept_lands_in_shared() {
	use cloudillo_action::hooks::HookContext;
	use cloudillo_action::native_hooks::fshr;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let issuer = fx.subject("stranger@alice.test").facts.id_tag.clone().expect("id_tag");
	let accept = |file_id: &'static str, parent: Option<&'static str>| {
		let vars = parent
			.map(|p| [("parentId".to_owned(), serde_json::json!(p))].into_iter().collect())
			.unwrap_or_default();
		let ctx = HookContext::builder()
			.action_id(format!("a1~zqm-{file_id}"))
			.action_type("FSHR")
			.subtype(Some("READ".into()))
			.issuer(issuer.clone())
			.audience(Some(ALICE.into()))
			.subject(Some(file_id.into()))
			.content(Some(serde_json::json!({
				"contentType": "text/plain",
				"fileName": "shared.txt",
				"fileTp": "BLOB"
			})))
			.vars(vars)
			.tenant(alice, ALICE, "person")
			.build();
		fshr::on_accept(fx.app.clone(), ctx)
	};
	let parent_of = async |file_id: &str| {
		let row = fx.app.meta_adapter.read_file(alice, file_id).await.unwrap();
		row.expect("reference row").parent_id
	};

	accept("f1~zqm-fshr-acc-shared", None).await.expect("accept");
	let p = parent_of("f1~zqm-fshr-acc-shared").await;
	assert_eq!(p.as_deref(), Some("__shared__"), "unplaced share parent");

	accept("f1~zqm-fshr-acc-root", Some("__root__")).await.expect("accept to root");
	assert_eq!(parent_of("f1~zqm-fshr-acc-root").await, None, "pinned share parent");
}

/// A random entry id may start with `b`; the file guard must not take it for a variant id
/// (`b…~hash`). Seeds Direct entries until one starts with `b` (1 in 62 per draw).
#[tokio::test]
async fn an_entry_id_starting_with_b_is_not_a_variant() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let mut entry = None;
	for i in 0..1000 {
		let e = seed_blob(fx, alice, &format!("b-entry-{i}"), "zqm-b", None, None, None).await;
		if e.starts_with('b') {
			entry = Some(e);
			break;
		}
	}
	let entry = entry.expect("no b-prefixed entry id in 1000 draws");
	let subj = |n: &str| fx.subject(n);
	let get = |n: &str| {
		let uri = format!("/api/files/{entry}/metadata");
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(subj(n)), Body::empty()))
	};
	let (st, body) = get("owner@alice").await;
	assert!(st.is_success(), "owner reads a b-prefixed entry id: {st} {body}");
	for n in ["stranger@alice.test", "sharelink-r@alice", "idp-key@alice"] {
		let (st, _) = get(n).await;
		assert!(!st.is_success(), "{n} reads a Direct entry: {st}");
	}
	let uri = format!("/api/files/{entry}/tags/zqm-b");
	let r = req(ALICE, Method::PUT, &uri, bearer(subj("owner@alice")), Body::empty());
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "owner tags a b-prefixed entry id: {st} {body}");
}

/// A share-link token on `entry` (`access` R/C/W), minted through the ref route.
async fn link_token(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	host: &str,
	ref_id: &str,
	entry: &str,
	access: char,
) -> String {
	use cloudillo::meta_adapter::{CreateRefOptions, SHARE_FILE_REF_TYPE};
	fx.app
		.meta_adapter
		.create_ref(
			tn,
			ref_id,
			&CreateRefOptions {
				typ: SHARE_FILE_REF_TYPE.into(),
				description: None,
				expires_at: None,
				count: None,
				resource_id: Some(entry.to_string()),
				access_level: Some(access),
				params: None,
				created_by: None,
			},
		)
		.await
		.unwrap();
	let uri = format!("/api/auth/access-token?refId={ref_id}");
	let (st, body) = call(&fx.api, post_q(host, &uri, None)).await;
	assert!(st.is_success(), "mint {ref_id}: {st} {body}");
	find_str(&body, "token").expect("link token")
}

/// One BLOB upload of `orig` bytes into document tree `root` (or none) and drive `channel`,
/// finalized as `file_id` unless it dedups: its `entry_id`.
async fn seed_part(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	orig: &str,
	root: Option<&str>,
	channel: Option<&str>,
	name: &str,
	file_id: &str,
) -> Box<str> {
	use cloudillo::meta_adapter::{CreateFile, FileId, FileVariant};
	let meta = &fx.app.meta_adapter;
	let created = meta
		.create_file(
			tn,
			CreateFile {
				preset: Some("standard".into()),
				orig_variant_id: Some(orig.into()),
				root_id: root.map(Into::into),
				channel: channel.map(Into::into),
				content_type: "text/plain".into(),
				file_name: name.into(),
				file_tp: Some("BLOB".into()),
				..Default::default()
			},
		)
		.await
		.unwrap();
	if let FileId::FId(f_id) = created.file_id {
		let variant = FileVariant {
			variant_id: orig,
			variant: "orig",
			format: "txt",
			size: 1,
			resolution: (0, 0),
			available: true,
			global: false,
			duration: None,
			bitrate: None,
			page_count: None,
		};
		meta.create_file_variant(tn, f_id, variant).await.unwrap();
		meta.finalize_file(tn, f_id, file_id).await.unwrap();
	}
	created.entry_id
}

/// A file embedded in a shared document is reached through the document's link only while
/// the document is live: trashing the document (the part itself stays active) cuts it off.
#[tokio::test]
async fn doc_link_embedded_part_under_trashed_root() {
	use cloudillo::meta_adapter::FileStatus;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let doc_json = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-u1-doc"
	});
	let r = req(ALICE, Method::POST, "/api/files", bearer(owner), Body::from(doc_json.to_string()));
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "doc: {st} {body}");
	let doc_entry = find_str(&body, "id").expect("doc id");
	let doc = find_str(&body, "contentId").expect("doc contentId");
	let part =
		seed_part(fx, alice, "b1~zqm-u1-bytes", Some(&doc), None, "zqm-u1-part", "f1~zqm-u1-p")
			.await;
	let token = link_token(fx, alice, ALICE, "zqref-u1-r", &doc_entry, 'R').await;
	let read_part = || async {
		let uri = format!("/api/files/{part}/metadata");
		call(&fx.api, req(ALICE, Method::GET, &uri, Some(&token), Body::empty())).await
	};
	let (st, body) = read_part().await;
	assert!(st.is_success(), "link reads the embedded part: {st} {body}");

	let uri = format!("/api/files/{doc_entry}");
	let (st, body) =
		call(&fx.api, req(ALICE, Method::DELETE, &uri, bearer(owner), Body::empty())).await;
	assert!(st.is_success(), "trash doc: {st} {body}");
	let part_view = fx.app.meta_adapter.read_file(alice, &part).await.unwrap().expect("part");
	assert!(matches!(part_view.status, FileStatus::Active), "the part was trashed along");
	let (st, body) = read_part().await;
	assert!(!st.is_success(), "link reads a part of its trashed document: {st} {body}");
}

/// A share to the reserved subject `guest`, or to a subject that is no id tag, is refused;
/// a leftover `'U'`/`guest` row grants an anonymous caller nothing.
#[tokio::test]
async fn share_to_guest_subject() {
	use cloudillo::meta_adapter::CreateShareEntry;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "tenant-blob-d-active").entry_id.clone();
	let owner = fx.subject("owner@alice");
	let shares = format!("/api/files/{file}/shares");
	for subject in ["guest", "GUEST", "not an id tag", "a/b"] {
		let body =
			format!(r#"{{"subjectType":"user","subjectId":"{subject}","permission":"read"}}"#);
		let r = req(ALICE, Method::POST, &shares, bearer(owner), Body::from(body));
		let (st, b) = call(&fx.api, r).await;
		assert!(st.is_client_error(), "share to {subject:?}: {st} {b}");
	}
	let meta = format!("/api/files/{file}/metadata");
	let anon =
		|| async { call(&fx.api, req(ALICE, Method::GET, &meta, None, Body::empty())).await };
	let (st, _) = anon().await;
	assert!(!st.is_success(), "anonymous reads the private file without a share: {st}");
	let entry = CreateShareEntry {
		subject_type: 'U',
		subject_id: "guest".into(),
		permission: 'R',
		expires_at: None,
	};
	let row = fx
		.app
		.meta_adapter
		.create_share_entry(alice, 'F', &file, ALICE, &entry)
		.await
		.unwrap();
	let (st, b) = anon().await;
	fx.app.meta_adapter.delete_share_entry(alice, row.id).await.unwrap();
	assert!(!st.is_success(), "a guest share row let an anonymous caller read: {st} {b}");
}

/// A link's stored id is its code's hash, and the hash is no code: presenting it fails at
/// `POST /api/auth/access-token` and at `GET /api/refs/{code}`, where the code works.
#[tokio::test]
async fn ref_hash_is_not_a_code() {
	use cloudillo::meta_adapter::{CreateRefOptions, SHARE_FILE_REF_TYPE};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "tenant-blob-d-active").entry_id.clone();
	let opts = CreateRefOptions {
		typ: SHARE_FILE_REF_TYPE.into(),
		resource_id: Some(file.clone()),
		access_level: Some('R'),
		..Default::default()
	};
	fx.app.meta_adapter.create_ref(alice, "zqref-st01", &opts).await.unwrap();
	let hash = cloudillo::hasher::ref_hash("zqref-st01");
	let get = |id: String| async move {
		let uri = format!("/api/refs/{id}");
		call(&fx.api, req(ALICE, Method::GET, &uri, None, Body::empty())).await
	};
	let (st, b) = get("zqref-st01".into()).await;
	assert!(st.is_success(), "the code looks up its ref: {st} {b}");
	let (st, b) = get(hash.to_string()).await;
	assert!(!st.is_success(), "the hash looks up the ref: {st} {b}");
	let mint = |id: &str| post_q(ALICE, &format!("/api/auth/access-token?refId={id}"), None);
	let (st, b) = call(&fx.api, mint("zqref-st01")).await;
	assert!(st.is_success(), "the code mints: {st} {b}");
	let (st, b) = call(&fx.api, mint(&hash)).await;
	assert!(!st.is_success(), "the hash mints a link token: {st} {b}");
}

/// `refresh=true` is free only with a live token minted from the same ref. A token from
/// another ref, or the owner's unscoped session, makes it a counted redemption.
#[tokio::test]
async fn link_refresh_needs_same_ref_token() {
	use cloudillo::meta_adapter::{CreateRefOptions, SHARE_FILE_REF_TYPE};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let file = alice_file(fx, "tenant-blob-d-active").entry_id.clone();
	let opts = CreateRefOptions {
		typ: SHARE_FILE_REF_TYPE.into(),
		resource_id: Some(file.clone()),
		access_level: Some('R'),
		count: Some(5),
		..Default::default()
	};
	fx.app.meta_adapter.create_ref(alice, "zqref-sj01", &opts).await.unwrap();
	let other = link_token(fx, alice, ALICE, "zqref-sj01-other", &file, 'R').await;
	let hash = cloudillo::hasher::ref_hash("zqref-sj01");
	let count =
		|| async { fx.app.meta_adapter.get_ref(alice, &hash).await.unwrap().expect("ref").count };
	let uri = "/api/auth/access-token?refId=zqref-sj01&refresh=true";
	let owner = bearer(fx.subject("owner@alice"));
	let mut left = count().await;
	for (what, tok) in [("another ref's token", Some(other.as_str())), ("owner session", owner)] {
		let (st, b) = call(&fx.api, post_q(ALICE, uri, tok)).await;
		assert!(st.is_success(), "{what} refresh: {st} {b}");
		let now = count().await;
		assert_eq!(now, left.map(|c| c - 1), "{what}: refresh did not use up a count");
		left = now;
	}
}

/// A document link reaches its own tree, in the document's own drive, and nothing else. The
/// same bytes uploaded privately (no `rootId`) are other content — the upload dedup keys on the
/// tree root — and another drive's placement of a tree part is outside the link. Neither a read
/// (R) nor a write (W) link reads, lists, renames or trashes them, and deleting the document
/// tombstones neither. A tree part needs write access to its root.
#[tokio::test]
async fn doc_link_stays_inside_its_tree_and_drive() {
	use cloudillo::meta_adapter::FileStatus;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let owner = subj("owner@alice");
	let post = |s: &'static subjects::Subject, host: &'static str, v: serde_json::Value| async move {
		let r = req(host, Method::POST, "/api/files", bearer(s), Body::from(v.to_string()));
		call(&fx.api, r).await
	};
	let doc_json = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-h1-doc"
	});
	let (st, body) = post(owner, ALICE, doc_json).await;
	assert!(st.is_success(), "doc: {st} {body}");
	let doc_entry = find_str(&body, "id").expect("doc id");
	let doc = find_str(&body, "contentId").expect("doc contentId");

	let orig = "b1~zqm-h1-bytes";
	let room = format!("@{ALICE}~close-friends");
	let part = seed_part(fx, alice, orig, Some(&doc), None, "zqm-h1-part", "f1~zqm-h1-tree").await;
	let private = seed_part(fx, alice, orig, None, None, "zqm-h1-private", "f1~zqm-h1-priv").await;
	let in_room =
		seed_part(fx, alice, orig, Some(&doc), Some(&room), "zqm-h1-room", "f1~zqm-h1-x").await;
	let private_view = meta.read_file(alice, &private).await.unwrap().expect("private");
	assert_eq!(private_view.index_id(), "f1~zqm-h1-priv", "no dedup across tree roots");
	assert!(private_view.root_id.is_none());

	for (access, ref_id) in [('R', "zqref-h1-r"), ('W', "zqref-h1-w")] {
		let token = link_token(fx, alice, ALICE, ref_id, &doc_entry, access).await;
		let send = |m: Method, uri: String, body: &'static str| {
			let token = token.clone();
			async move { call(&fx.api, req(ALICE, m, &uri, Some(&token), Body::from(body))).await }
		};
		let (st, body) = send(Method::GET, format!("/api/files/{part}/metadata"), "").await;
		assert!(st.is_success(), "{access} link reads its own tree part: {st} {body}");
		let (st, list) = send(Method::GET, "/api/files".into(), "").await;
		assert!(st.is_success(), "{access} list: {st} {list}");
		let list = list.to_string();
		for (entry, what) in [(&private, "private upload"), (&in_room, "room placement")] {
			assert!(!list.contains(&**entry), "{access} link lists the {what}: {list}");
			let (st, _) = send(Method::GET, format!("/api/files/{entry}/metadata"), "").await;
			assert!(!st.is_success(), "{access} link reads the {what}: {st}");
			let uri = format!("/api/files/{entry}");
			let (st, _) = send(Method::PATCH, uri.clone(), r#"{"fileName":"zqm-pwned"}"#).await;
			assert!(!st.is_success(), "{access} link renames the {what}: {st}");
			let (st, _) = send(Method::DELETE, uri, "").await;
			assert!(!st.is_success(), "{access} link trashes the {what}: {st}");
		}
	}

	// Deleting the document takes its own drive's tree with it, nothing else.
	for q in ["", "?permanent=true"] {
		let uri = format!("/api/files/{doc_entry}{q}");
		let (st, body) =
			call(&fx.api, req(ALICE, Method::DELETE, &uri, bearer(owner), Body::empty())).await;
		assert!(st.is_success(), "delete doc {q}: {st} {body}");
	}
	let status =
		|e: Box<str>| async move { meta.read_file(alice, &e).await.unwrap().unwrap().status };
	assert!(matches!(status(part.clone()).await, FileStatus::Deleted), "the tree part goes");
	assert!(!matches!(status(private.clone()).await, FileStatus::Deleted), "private tombstoned");
	assert!(!matches!(status(in_room.clone()).await, FileStatus::Deleted), "room part tombstoned");

	// A tree part needs write access to its root: a contributor who cannot enter the root's room
	// is refused; the owner's part joins the root's drive.
	// Moderators only: a contributor cannot enter it.
	let club_room = "@club.test~mods";
	let club_owner = subj("owner@club");
	let doc_json = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-h1-club-doc",
		"channel": club_room
	});
	let (st, body) = post(club_owner, CLUB, doc_json).await;
	assert!(st.is_success(), "club doc: {st} {body}");
	let club_doc = find_str(&body, "contentId").expect("club doc contentId");
	let child = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-h1-child",
		"rootId": club_doc
	});
	for n in ["m-contributor@club.test", "stranger@club.test", "sharelink-w@club"] {
		let (st, body) = post(subj(n), CLUB, child.clone()).await;
		assert!(!st.is_success(), "{n} adds a part under a root it cannot write: {st} {body}");
	}
	let (st, body) = post(club_owner, CLUB, child).await;
	assert!(st.is_success(), "owner adds a part: {st} {body}");
	let child = find_str(&body, "id").expect("child id");
	let view = meta.read_file(fx.tenants.club.tn_id, &child).await.unwrap().expect("child");
	assert_eq!(view.channel.as_deref(), Some(club_room), "the part joins its root's drive");
}

/// A Pin / Place reference holds no local bytes, even over content this node holds under the
/// same id: neither its placer — a community member, or a stranger on a personal tenant — nor
/// anyone else reads bytes through it, by its entry id, the content id or the variant id. The
/// local owner still reads their own content. The fixture has no upstream to fetch Pin metadata
/// from, so the reference is written as `post_file_cross_context` writes it.
#[tokio::test]
async fn a_pin_holds_no_local_bytes() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let cases = [
		// A room the contributor cannot enter (moderators only).
		(
			fx.tenants.club.tn_id,
			CLUB,
			"m-contributor@club.test",
			"owner@club",
			Some("@club.test~mods"),
		),
		(fx.tenants.alice.tn_id, ALICE, "stranger@alice.test", "owner@alice", None),
	];
	for (i, (tn, host, placer, owner, room)) in cases.into_iter().enumerate() {
		let key = format!("pin-local-{i}");
		let content = format!("f1~zqm-{key}");
		seed_blob(fx, tn, &key, "zqm-pin-local", None, room, None).await;
		let placer_tag = subj(placer).facts.id_tag.clone().expect("placer id_tag");
		let pin = meta
			.create_file(
				tn,
				CreateFile {
					file_id: Some(content.as_str().into()),
					upstream_tag: Some("zqm-pin-up.test".into()),
					owner_tag: Some(placer_tag.as_str().into()),
					content_type: "text/plain".into(),
					file_name: "zqm-pin-ref".into(),
					file_tp: Some("BLOB".into()),
					visibility: Some('C'),
					status: Some(FileStatus::Active),
					..Default::default()
				},
			)
			.await
			.unwrap()
			.entry_id;
		let view = meta.read_file(tn, &pin).await.unwrap().expect("pin");
		assert!(view.preset.is_none(), "{placer}: the reference links local content");

		let get = |n: &str, uri: String| {
			call(&fx.api, req(host, Method::GET, &uri, bearer(subj(n)), Body::empty()))
		};
		let (st, body) = get(placer, format!("/api/files/{pin}/metadata")).await;
		assert!(st.is_success(), "{placer} reads their own pin's metadata: {st} {body}");
		for uri in [
			format!("/api/files/{pin}/descriptor"),
			format!("/api/files/{pin}"),
			format!("/api/files/{content}/descriptor"),
			format!("/api/files/{content}"),
			format!("/api/variants/b1~zqm-{key}"),
		] {
			let (st, body) = get(placer, uri.clone()).await;
			assert!(!st.is_success(), "{placer} reads local bytes via {uri}: {st} {body}");
		}
		let (st, body) = get(owner, format!("/api/files/{content}/descriptor")).await;
		assert!(st.is_success(), "{owner} reads their own content: {st} {body}");
	}
}

/// A reference claiming to be a folder naming a local content id gets a fresh entry id: it never
/// takes the id as its own `entry_id`, which `resolve` checks first and would shadow the local
/// content with. A Pin is written as `post_file_cross_context` writes it (no upstream in the
/// fixture); an inbound FSHR with `fileTp: FLDR` is refused at delivery by its content schema.
#[tokio::test]
async fn a_remote_folder_never_shadows_a_local_id() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let owner = fx.subject("owner@alice");
	let forger = connected_remote(fx, "zqm-fldr-forger").await;

	for (key, via_fshr) in [("fldr-pin", false), ("fldr-fshr", true)] {
		let content = format!("f1~zqm-{key}");
		let local = seed_blob(fx, alice, key, "zqm-fldr-local", None, None, None).await;
		if via_fshr {
			let mut claims = fshr_token(&forger, "WRITE", &content);
			claims.c = Some(serde_json::json!({
				"contentType": "cloudillo/folder", "fileName": "zqm-fldr", "fileTp": "FLDR"
			}));
			let (st, _) = inbox_sync(fx, &forger, &claims).await;
			assert_eq!(st, StatusCode::BAD_REQUEST, "FSHR of a folder delivered");
		} else {
			let pin = CreateFile {
				file_id: Some(content.as_str().into()),
				upstream_tag: Some("zqm-fldr-up.test".into()),
				content_type: "cloudillo/folder".into(),
				file_name: "zqm-fldr".into(),
				file_tp: Some("FLDR".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			};
			let reference = meta.create_file(alice, pin).await.unwrap().entry_id;
			assert_ne!(&*reference, content, "the reference took the local id");
		}

		let l = meta.read_file(alice, &local).await.unwrap().expect("local");
		assert!(l.upstream_tag.is_none(), "{key}: local entry changed");
		assert_eq!(l.file_tp.as_deref(), Some("BLOB"), "{key}: local entry changed");
		if let Ok(Some(v)) = meta.read_file(alice, &content).await {
			assert!(v.upstream_tag.is_none(), "{key}: the content id resolves to the reference");
		}
		let uri = format!("/api/files/{content}/descriptor");
		let (st, body) =
			call(&fx.api, req(ALICE, Method::GET, &uri, bearer(owner), Body::empty())).await;
		assert!(st.is_success(), "{key}: owner reads their own content: {st} {body}");
	}
}

/// A forged inbound FSHR naming a private local content id, accepted, lands as a reference: it
/// links no local bytes, rewrites nothing on the local content, and serves none.
#[tokio::test]
async fn a_forged_fshr_exposes_no_local_bytes() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let owner = subj("owner@alice");
	let forger = connected_remote(fx, "zqm-forge-peer").await;
	let content = "f1~zqm-forge";
	let local = seed_blob(fx, alice, "forge", "zqm-forge-local", None, None, None).await;

	let mut claims = fshr_token(&forger, "WRITE", content);
	claims.c = Some(serde_json::json!({
		"contentType": "application/x-forged", "fileName": "zqm-forged", "fileTp": "CRDT"
	}));
	let (st, action_id) = inbox_sync(fx, &forger, &claims).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	let uri = format!("/api/actions/{action_id}/accept");
	let (st, body) =
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(st.is_success(), "accept: {st} {body}");

	let entries = meta.list_content_entries(alice, content).await.unwrap();
	let reference = entries
		.iter()
		.find(|e| e.upstream_tag.as_deref() == Some(forger.id_tag.as_str()))
		.expect("the accepted share's reference")
		.entry_id
		.clone();
	let l = meta.read_file(alice, &local).await.unwrap().expect("local");
	assert_eq!(l.content_type.as_deref(), Some("text/plain"), "local content rewritten");
	assert_eq!(l.file_tp.as_deref(), Some("BLOB"), "local content type flipped");

	let get = |n: &str, uri: String| {
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(subj(n)), Body::empty()))
	};
	for uri in [format!("/api/files/{reference}/descriptor"), format!("/api/files/{reference}")] {
		let (st, body) = get("owner@alice", uri.clone()).await;
		assert_eq!(st, StatusCode::NOT_FOUND, "bytes served through the reference: {uri} {body}");
	}
	for n in [
		"stranger@alice.test",
		"follower@alice.test",
		"sharelink-r@alice",
		"idp-key@alice",
	] {
		let (st, _) = get(n, format!("/api/files/{content}/descriptor")).await;
		assert!(!st.is_success(), "{n} reads the private content: {st}");
	}
	// Refresh names one placement; a content id naming two is refused.
	let uri = format!("/api/files/{content}/refresh");
	let (st, body) =
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "refresh by content id: {body}");
}

/// Container entries carry the CSP for their installed-app trust (`apkg::container_csp`):
/// an installed, untrusted app runs scripts in an opaque origin; the same package once
/// uninstalled gets bare `sandbox`. The CSP gate sits below the permission check, so denied
/// subjects are refused before it.
///
/// Not covered: the trusted case (nothing writes `installed_apps.trusted` yet; the unit test
/// pins the mapping). The trashed, never-installed package is not served at all (404).
#[tokio::test]
async fn apkg_container_csp() {
	use cloudillo::meta_adapter::InstallApp;
	use tower::ServiceExt;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let get = |subject: &str, name: &str| {
		let uri = format!("/api/files/{}/content/index.html", alice_file(fx, name).file_id);
		let r = req(ALICE, Method::GET, &uri, bearer(fx.subject(subject)), Body::empty());
		fx.api.clone().oneshot(r)
	};
	let csp = |res: &axum::response::Response| {
		res.headers()
			.get(axum::http::header::CONTENT_SECURITY_POLICY)
			.map(|v| v.to_str().unwrap().to_owned())
	};

	let res = get("owner@alice", "apkg-blob-p-active").await.unwrap();
	assert_eq!(res.status(), StatusCode::OK, "installed app entry");
	assert_eq!(
		csp(&res).as_deref(),
		Some(
			"sandbox allow-scripts allow-forms allow-downloads allow-popups \
			 allow-popups-to-escape-sandbox"
		),
		"installed, untrusted app: scripts in an opaque origin"
	);
	// No trusted fixture exists; COOP is checked only for its absence here.
	assert!(
		!res.headers().contains_key("cross-origin-opener-policy"),
		"untrusted app entry: no COOP"
	);

	// Uninstall, fetch, reinstall — restore the shared fixture before asserting.
	let o = alice_file(fx, "apkg-blob-p-active");
	let (app_name, publisher) = o.installed.as_ref().unwrap();
	let ma = &fx.app.meta_adapter;
	ma.uninstall_app(o.tn_id, app_name, publisher).await.unwrap();
	let res = get("owner@alice", "apkg-blob-p-active").await.unwrap();
	let install = InstallApp {
		app_name: app_name.as_str().into(),
		publisher_tag: publisher.as_str().into(),
		version: "1.0.0".into(),
		action_id: format!("a1~zqm-apkg-{}", o.file_id.trim_start_matches("f1~zqm-")).into(),
		file_id: o.file_id.as_str().into(),
		blob_id: o.blob_id.as_deref().unwrap().into(),
		capabilities: None,
	};
	ma.install_app(o.tn_id, &install).await.unwrap();
	assert_eq!(res.status(), StatusCode::OK, "apkg-preset entry, not installed");
	assert_eq!(csp(&res).as_deref(), Some("sandbox"), "not an installed app: no scripts");

	for subject in ["stranger@alice.test", "sharelink-r@alice", "idp-key@alice"] {
		let res = get(subject, "apkg-blob-d-active").await.unwrap();
		assert!(!res.status().is_success(), "{subject} reads a Direct app package");
	}
}

/// Seeded file `name` on alice.
fn alice_file<'a>(fx: &'a Fixture, name: &str) -> &'a objects::FileObj {
	let alice = fx.tenants.alice.tn_id;
	fx.objs
		.iter()
		.find_map(|o| match o {
			fixture::Obj::File(f) if f.tn_id == alice && f.spec.name == name => Some(f),
			_ => None,
		})
		.expect(name)
}

/// A published package's content id also names its action-managed entry. Container content
/// resolves over both entries — never 409 — and still denies who neither admits.
#[tokio::test]
async fn container_content_multi_entry() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let (p_file, d_file) =
		(alice_file(fx, "apkg-blob-p-active"), alice_file(fx, "apkg-blob-d-active"));
	let action = "a1~zqm-apkg-pub";
	for (f, vis) in [(p_file, 'P'), (d_file, 'D')] {
		fx.app
			.meta_adapter
			.create_managed_entry(alice, &f.file_id, "x", Some(action), Some(vis), None)
			.await
			.unwrap();
	}
	let rows = [
		("ACM-01", "anon@alice.test", p_file, true),
		("ACM-02", "owner@alice", d_file, true),
		("ACM-03", "stranger@alice.test", d_file, false),
		("ACM-04", "sharelink-r@alice", d_file, false),
		("ACM-05", "idp-key@alice", d_file, false),
	];
	for (id, subject, f, allow) in rows {
		let s = fx.subject(subject);
		let path = format!("/api/files/{}/content/index.html", f.file_id);
		let (status, body) =
			call(&fx.api, req(ALICE, Method::GET, &path, bearer(s), Body::empty())).await;
		assert_ne!(status, StatusCode::CONFLICT, "{id}: {body}");
		assert_eq!(status.is_success(), allow, "{id} {subject}: {status} {body}");
	}
	fx.app.meta_adapter.delete_managed_entries(alice, action).await.unwrap();
}

/// `?via=` naming a deduplicated content id: the embedding counts through every placement of the
/// container the caller reaches, and only those.
#[tokio::test]
async fn via_a_content_id_weighs_reachable_placements() {
	use cloudillo::meta_adapter::{CreateFile, CreateShareEntry};
	use cloudillo_core::file_access::{FileAccessCtx, check_file_access};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	// The container: entry #1 public, entry #2 Direct, one content.
	let first = seed_blob(fx, alice, "via-multi", "zqm-via-multi", Some('P'), None, None).await;
	let container = "f1~zqm-via-multi";
	let second = meta
		.create_entry_for_content(
			alice,
			container,
			CreateFile { file_name: "zqm-via-multi-2".into(), ..Default::default() },
		)
		.await
		.unwrap();
	let link = |entry: &str| CreateShareEntry {
		subject_type: 'F',
		subject_id: entry.to_string(),
		permission: 'R',
		expires_at: None,
	};
	// Embedded via entry #2 only; `unlinked` is embedded nowhere; `public` is public and linked
	// via entry #2 only.
	let linked = seed_blob(fx, alice, "via-linked", "zqm-via-linked", None, None, None).await;
	let unlinked = seed_blob(fx, alice, "via-unlinked", "zqm-via-unlinked", None, None, None).await;
	let public = seed_blob(fx, alice, "via-public", "zqm-via-public", Some('P'), None, None).await;
	for target in [&linked, &public] {
		meta.create_share_entry(alice, 'F', target, ALICE, &link(&second))
			.await
			.unwrap();
	}
	assert_ne!(first, second);

	let ctx = |user: &'static str, names_holder: bool| FileAccessCtx {
		user_id_tag: user,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder,
	};
	let owner = ctx(ALICE, true);
	let r = check_file_access(&fx.app, alice, &linked, &owner, Some(container)).await;
	assert!(r.is_ok(), "owner opens the embed via the content id");
	let r = check_file_access(&fx.app, alice, &unlinked, &owner, Some(container)).await;
	assert!(r.is_err(), "no link from any placement: no embedding");

	// A stranger reaches only the public entry #1; the link sits on entry #2.
	let stranger = fx.subject("stranger@alice.test");
	let stranger_tag: &'static str =
		Box::leak(stranger.facts.id_tag.clone().expect("stranger id_tag").into_boxed_str());
	let r = check_file_access(&fx.app, alice, &public, &ctx(stranger_tag, false), Some(container))
		.await;
	assert!(r.is_err(), "a link on an unreachable placement embeds nothing");
	let r = check_file_access(&fx.app, alice, &public, &ctx(stranger_tag, false), None).await;
	assert!(r.is_ok(), "the fixture: the stranger reads the public target directly");
}

/// A write by content id targets the user entry, never a post's managed entry of the same
/// content (that one lives and dies with its action). Managed-only content is unit-tested next to
/// `single_placement`.
#[tokio::test]
async fn placement_skips_managed() {
	use cloudillo::types::AccessLevel;
	use cloudillo_core::file_access::{FileAccessCtx, resolve_placement};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let f = alice_file(fx, "tenant-blob-d-active");
	let action = "a1~zqm-place-1";
	fx.app
		.meta_adapter
		.create_managed_entry(alice, &f.file_id, "x", Some(action), Some('F'), None)
		.await
		.unwrap();
	let send = |n: &str, m: Method, uri: String| {
		let s = fx.subject(n);
		call(&fx.api, req(ALICE, m, &uri, bearer(s), Body::empty()))
	};
	// PMG-01: a content id is refused on a placement; the upload entry's own id tags it.
	let by_content = format!("/api/files/{}/tags/pmg", f.file_id);
	let (st, body) = send("owner@alice", Method::PUT, by_content).await;
	assert_eq!(st, StatusCode::NOT_FOUND, "PMG-01 by content id: {body}");
	let tag = format!("/api/files/{}/tags/pmg", f.entry_id);
	let (st, body) = send("owner@alice", Method::PUT, tag.clone()).await;
	assert!(st.is_success(), "PMG-01: {st} {body}");
	let uri = format!("/api/files/{}/metadata", f.entry_id);
	let (st, body) = send("owner@alice", Method::GET, uri).await;
	assert!(st.is_success(), "PMG-01 metadata: {st} {body}");
	assert!(body["data"]["tags"].to_string().contains("\"pmg\""), "PMG-01: {body}");
	let (st, body) = send("owner@alice", Method::DELETE, tag.clone()).await;
	assert!(st.is_success(), "PMG-01 untag: {st} {body}");

	// PMG-02: the resolver picks the upload entry.
	let ctx = FileAccessCtx {
		user_id_tag: ALICE,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let r = resolve_placement(&fx.app, alice, &f.file_id, &ctx, AccessLevel::Write)
		.await
		.expect("PMG-02");
	assert_eq!(&*r.file_view.entry_id, f.entry_id, "PMG-02");

	// PMG-03: denied subjects, including credentials carrying alice's id_tag, never 409.
	for n in ["stranger@alice.test", "sharelink-r@alice", "idp-key@alice"] {
		let (st, body) = send(n, Method::PUT, tag.clone()).await;
		assert_ne!(st, StatusCode::CONFLICT, "PMG-03 {n}: {body}");
		assert!(!st.is_success(), "PMG-03 {n}: {st} {body}");
	}
	fx.app.meta_adapter.delete_managed_entries(alice, action).await.unwrap();
}

/// A reference over content `content` placed by `placer` (as `post_file_cross_context` writes it;
/// the fixture has no upstream to fetch Pin metadata from), readable by `placer` itself.
async fn seed_reference(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	content: &str,
	file_tp: &str,
	placer: &str,
) -> Box<str> {
	use cloudillo::meta_adapter::CreateFile;
	let s = fx.subject(placer);
	let placer_tag = s.facts.id_tag.clone().expect("placer id_tag");
	fx.app
		.meta_adapter
		.create_file(
			tn,
			CreateFile {
				file_id: Some(content.into()),
				upstream_tag: Some("zqm-ref-up.test".into()),
				owner_tag: Some(placer_tag.as_str().into()),
				content_type: "text/plain".into(),
				file_name: "zqm-ref".into(),
				file_tp: Some(file_tp.into()),
				visibility: Some('C'),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap()
		.entry_id
}

/// A Pin over local content lends no attach right: the attach grant must come from a local
/// entry. The placer reads its own Pin, but not the private local content under the same id, so
/// create, draft PATCH and publish all refuse the attachment.
#[tokio::test]
async fn a_pin_cannot_launder_attach_rights() {
	use cloudillo::meta_adapter::UpdateActionDataOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let subj = |n: &str| fx.subject(n);
	let cases = [
		(fx.tenants.alice.tn_id, ALICE, "connected@alice.test", None),
		// A room the contributor cannot enter (moderators only).
		(fx.tenants.club.tn_id, CLUB, "m-contributor@club.test", Some("@club.test~mods")),
	];
	for (i, (tn, host, placer, room)) in cases.into_iter().enumerate() {
		let key = format!("launder-{i}");
		let content = format!("f1~zqm-{key}");
		seed_blob(fx, tn, &key, "zqm-launder", None, room, None).await;
		seed_reference(fx, tn, &content, "BLOB", placer).await;
		let send = |m: Method, uri: String, v: serde_json::Value| {
			call(&fx.api, req(host, m, &uri, bearer(subj(placer)), Body::from(v.to_string())))
		};

		let v = serde_json::json!({
			"type": "POST", "content": "zqm launder", "visibility": "public", "attachments": [content]
		});
		let (st, body) = send(Method::POST, "/api/actions".into(), v).await;
		assert!(st.is_client_error(), "{placer} attaches through a Pin: {st} {body}");

		let v = serde_json::json!({ "type": "POST", "content": "zqm launder", "draft": true });
		let (st, body) = send(Method::POST, "/api/actions".into(), v).await;
		// A placer that may not post at all is refused before the attachment check; the other
		// arms above and below still run.
		let Some(id) = st.is_success().then(|| find_str(&body, "id")).flatten() else {
			assert!(st.is_client_error(), "{placer} draft: {st} {body}");
			continue;
		};
		let patch = serde_json::json!({ "attachments": [content] });
		let (st, body) = send(Method::PATCH, format!("/api/actions/{id}"), patch).await;
		assert!(st.is_client_error(), "{placer} PATCHes an attachment through a Pin: {st} {body}");
		let opts = UpdateActionDataOptions {
			attachments: Patch::Value(content.clone()),
			..Default::default()
		};
		fx.app.meta_adapter.update_action_data(tn, &id, &opts).await.unwrap();
		let uri = format!("/api/actions/{id}/publish");
		let (st, body) = send(Method::POST, uri, serde_json::json!({})).await;
		assert!(st.is_client_error(), "{placer} publishes through a Pin: {st} {body}");
	}
}

/// A reference holds no local bytes whatever its type: duplicating a CRDT reference whose id
/// names a local document must not copy that document.
#[tokio::test]
async fn duplicating_a_crdt_reference_does_not_copy_local_doc() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus, ListFileOptions};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let subj = |n: &str| fx.subject(n);
	let cases = [
		(fx.tenants.alice.tn_id, ALICE, "connected@alice.test", None),
		(fx.tenants.club.tn_id, CLUB, "m-contributor@club.test", Some("@club.test~mods")),
	];
	for (i, (tn, host, placer, room)) in cases.into_iter().enumerate() {
		let doc = format!("f1~zqm-dupref-{i}");
		fx.app
			.meta_adapter
			.create_file(
				tn,
				CreateFile {
					file_id: Some(doc.as_str().into()),
					content_type: "cloudillo/quillo".into(),
					file_name: "zqm-dupref-doc".into(),
					file_tp: Some("CRDT".into()),
					channel: room.map(Into::into),
					status: Some(FileStatus::Active),
					..Default::default()
				},
			)
			.await
			.unwrap();
		let reference = seed_reference(fx, tn, &doc, "CRDT", placer).await;

		let copy = format!("zqm-dupref-copy-{i}");
		let v = serde_json::json!({ "fileName": copy });
		let uri = format!("/api/files/{reference}/duplicate");
		let r = req(host, Method::POST, &uri, bearer(subj(placer)), Body::from(v.to_string()));
		let (st, body) = call(&fx.api, r).await;
		assert!(!st.is_success(), "{placer} duplicates a CRDT reference: {st} {body}");
		let opts = ListFileOptions { file_name: Some(copy), ..Default::default() };
		let left = fx.app.meta_adapter.list_files(tn, &opts).await.unwrap();
		assert!(left.is_empty(), "{placer}: a refused duplicate left an entry: {left:?}");
	}
}

/// A CRDT document's schema (`m.schema`) is stored by the index run, searchable or not, and by a
/// duplicate; `outdated=true` lists a document below its format's `docSchema`, to those who may
/// read it only. A reference never gets a schema.
#[tokio::test]
async fn doc_schema_is_tracked_and_outdated_keeps_the_gates() {
	use cloudillo_search::indexer::index_document;
	use yrs::{Doc, Map, MapPrelim, ReadTxn, StateVector, Transact};
	const CT: &str = "zqm/docschema";
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let meta = &fx.app.meta_adapter;
	let send = |n: &'static str, m, uri: &str, v| send_as(fx, n, m, uri.to_owned(), v);
	let null = serde_json::Value::Null;
	// Direct, so every subject missing it below is stopped by the read gate.
	let mk = async |n: &'static str, name: &str, room: Option<&str>| {
		let v = serde_json::json!({
			"fileType": "CRDT", "contentType": CT, "fileName": name, "visibility": "direct",
			"channel": room,
		});
		let (st, b) = send(n, Method::POST, "/api/files", v).await;
		assert!(st.is_success(), "create {name}: {st} {b}");
		find_str(&b, "id").expect("id")
	};
	let schema =
		async |tn, id: &str| meta.read_file(tn, id).await.unwrap().expect("file").doc_schema;
	// Entry ids `n` lists as outdated, or `None` when refused.
	let outdated = async |n: &'static str| {
		let (st, b) =
			send(n, Method::GET, "/api/files?outdated=true&limit=100", null.clone()).await;
		st.is_success().then(|| {
			let rows = b["data"].as_array().expect("rows").iter();
			rows.map(|r| r["id"].as_str().expect("id").to_owned()).collect::<Vec<_>>()
		})
	};
	let doc = Doc::new();
	let (m, pages) = (doc.get_or_insert_map("m"), doc.get_or_insert_map("p"));
	let write = async |id: &str, version: i64| {
		let data = {
			let mut txn = doc.transact_mut();
			m.insert(&mut txn, "schema", version);
			pages.insert(&mut txn, "one", MapPrelim::from([("ti", "zqmdocschemaword")]));
			txn.encode_state_as_update_v1(&StateVector::default())
		};
		let update = cloudillo::crdt_adapter::CrdtUpdate::with_client(data, "zqm");
		fx.app.crdt_adapter.store_update(alice, id, update).await.unwrap();
	};

	// 1. No format claims the type: not searchable, still tracked.
	let entry = mk("owner@alice", "zqm-docschema", None).await;
	let content = meta.read_file(alice, &entry).await.unwrap().expect("file").file_id.expect("id");
	assert_eq!(schema(alice, &entry).await, None, "not read yet");
	write(&content, 1).await;
	index_document(&fx.app, alice, &content).await.unwrap();
	assert_eq!(schema(alice, &entry).await, Some(1), "unsearchable path");

	// 2. A searchable format: schema and deep rows come out of one replay.
	let format = serde_json::json!({
		"publisherIdTag": "zqm.test", "appName": "zqm", "formatVersion": 1_000_000,
		"storeType": "CRDT", "docSchema": 2, "minDocSchema": 1,
		"search": { "v": 1, "parts": [{ "kind": "p", "title": ["ti"] }] },
	});
	let format_uri = "/api/doc-formats/zqm%2Fdocschema";
	for n in ["owner@alice", "owner@club"] {
		let (st, b) = send(n, Method::PUT, format_uri, format.clone()).await;
		assert!(st.is_success(), "{n} PUT format: {st} {b}");
	}
	// Cleared first, so the run below has to write it.
	meta.update_file_doc_schema(alice, &entry, None).await.unwrap();
	index_document(&fx.app, alice, &content).await.unwrap();
	assert_eq!(schema(alice, &entry).await, Some(1), "searchable path");
	let (st, b) =
		send("owner@alice", Method::GET, "/api/search?q=zqmdocschemaword", null.clone()).await;
	assert!(st.is_success() && b.to_string().contains(&*content), "deep rows: {st} {b}");

	// 3. A copy has its source's schema before any index run.
	let v = serde_json::json!({ "fileName": "zqm-docschema-copy" });
	let uri = format!("/api/files/{entry}/duplicate");
	let (st, b) = send("owner@alice", Method::POST, &uri, v).await;
	assert!(st.is_success(), "duplicate: {st} {b}");
	let copy = find_str(&b, "id").expect("id");
	assert_ne!(copy, entry);
	assert_eq!(schema(alice, &copy).await, Some(1), "the copy's schema");

	// 4. `outdated=true` shows it to its owner alone. The club document is listed only once its
	// schema was read: unread is unknown, not old, and an empty log reads as 0. It sits in a
	// moderators' room, because a contributor reads the whole main drive by role (FC-196).
	let club_entry = mk("owner@club", "zqm-docschema-club", Some("@club.test~mods")).await;
	assert!(outdated("owner@alice").await.expect("listed").contains(&entry));
	assert!(!outdated("owner@club").await.expect("listed").contains(&club_entry), "unread");
	index_document(&fx.app, club, &club_entry).await.unwrap();
	assert!(outdated("owner@club").await.expect("listed").contains(&club_entry));
	for n in [
		"anon@alice.test",
		"stranger@alice.test",
		"follower@alice.test",
		"sharelink-r@alice",
		"m-contributor@club.test",
	] {
		let rows = outdated(n).await.unwrap_or_default();
		let leaked = [&entry, &copy, &club_entry].into_iter().any(|id| rows.contains(id));
		assert!(!leaked, "{n} lists an outdated Direct document: {rows:?}");
	}
	assert_eq!(outdated("idp-key@alice").await, None, "a refused key lists nothing");

	// 5. An upgraded document leaves the list.
	write(&content, 2).await;
	index_document(&fx.app, alice, &content).await.unwrap();
	assert_eq!(schema(alice, &entry).await, Some(2), "after the upgrade");
	let rows = outdated("owner@alice").await.expect("listed");
	assert!(!rows.contains(&entry) && rows.contains(&copy), "after the upgrade: {rows:?}");

	// 6. A reference's content id is the upstream's choice: local bytes under it say nothing.
	let remote = "f1~zqm-docschema-ref";
	write(remote, 2).await;
	let reference = seed_reference(fx, alice, remote, "CRDT", "connected@alice.test").await;
	index_document(&fx.app, alice, &reference).await.unwrap();
	assert_eq!(schema(alice, &reference).await, None, "a reference's schema");

	for (n, tn) in [("owner@alice", alice), ("owner@club", club)] {
		let (st, b) = send(n, Method::DELETE, format_uri, null.clone()).await;
		assert!(st.is_success(), "{n} DELETE format: {st} {b}");
		assert!(meta.read_doc_format(tn, CT).await.unwrap().is_none());
	}
}

/// Two local entries share one BLOB: a Direct entry in a room the member cannot enter, and a
/// public one by another owner. The member attaches the content through the public entry; the
/// Direct entry's name must never surface. The fixture runs no scheduler, so the managed entry
/// `ActionCreatorTask` names (`may_attach`) is never written here: this asserts on what the
/// handler stores and returns.
#[tokio::test]
async fn attachment_name_never_comes_from_a_sibling() {
	use cloudillo::meta_adapter::CreateFile;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let key = "sibling-name";
	let content = format!("f1~zqm-{key}");
	seed_blob(fx, club, key, "zqm-secret-name", None, Some("@club.test~mods"), None).await;
	fx.app
		.meta_adapter
		.create_entry_for_content(
			club,
			&content,
			CreateFile {
				owner_tag: Some("zqm-other-owner.test".into()),
				file_name: "zqm-public-name".into(),
				visibility: Some('P'),
				..Default::default()
			},
		)
		.await
		.unwrap();

	let v = serde_json::json!({
		"type": "POST", "content": "zqm sibling", "draft": true, "attachments": [content]
	});
	let (st, body) = post_action_as(fx, "m-contributor@club.test", &v).await;
	assert!(!body.to_string().contains("zqm-secret-name"), "sibling name leaked: {st} {body}");
	if st.is_success() {
		assert!(body.to_string().contains(&content), "the content id is stored: {body}");
	}
}

/// `check_reference_subject` refuses a reference over local non-BLOB content and over content
/// another upstream already holds. Called directly: the API path (`POST /api/files` with
/// `sourceIdTag`) fetches the source from a remote peer the fixture does not have. A forged FSHR
/// runs the same helper (`fshr::on_receive`).
#[tokio::test]
async fn a_reference_cannot_name_local_content() {
	use cloudillo::error::Error;
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let doc = "f1~zqm-refsubj-doc";
	fx.app
		.meta_adapter
		.create_file(
			alice,
			CreateFile {
				file_id: Some(doc.into()),
				content_type: "cloudillo/quillo".into(),
				file_name: "zqm-refsubj-doc".into(),
				file_tp: Some("CRDT".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap();
	let r =
		cloudillo::file::management::check_reference_subject(&fx.app, alice, doc, "zqm-up.test")
			.await;
	assert!(matches!(r, Err(Error::PermissionDenied)), "local CRDT: {r:?}");

	// Held from `zqm-ref-up.test` already: another upstream is refused, the same one is not.
	let held = "f1~zqm-refsubj-held";
	seed_reference(fx, alice, held, "BLOB", "connected@alice.test").await;
	let check = |up: &'static str| {
		cloudillo::file::management::check_reference_subject(&fx.app, alice, held, up)
	};
	let r = check("zqm-up.test").await;
	assert!(matches!(r, Err(Error::PermissionDenied)), "another upstream: {r:?}");
	assert!(check("zqm-ref-up.test").await.is_ok(), "the same upstream");
}

/// Re-uploading an identical container dedups onto the same content: its id then names two user
/// entries, and container content resolves over both — never 409.
#[tokio::test]
async fn container_content_after_reupload() {
	use cloudillo::meta_adapter::CreateFile;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let f = alice_file(fx, "apkg-blob-p-active");
	let again = fx
		.app
		.meta_adapter
		.create_entry_for_content(
			alice,
			&f.file_id,
			CreateFile {
				file_name: "zqm-apkg-again".into(),
				visibility: Some('P'),
				..Default::default()
			},
		)
		.await
		.unwrap();
	let anon = fx.subject("anon@alice.test");
	let path = format!("/api/files/{}/content/index.html", f.file_id);
	let (st, body) =
		call(&fx.api, req(ALICE, Method::GET, &path, bearer(anon), Body::empty())).await;
	fx.app.meta_adapter.delete_file(alice, &again).await.unwrap();
	assert!(st.is_success(), "container content over two entries: {st} {body}");
}

/// Duplicating a BLOB adds an entry over the same content, even into the same folder, and
/// writes no content row.
#[tokio::test]
async fn duplicating_a_blob_adds_an_entry_only() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let key = "dup-blob";
	let content = format!("f1~zqm-{key}");
	let entry = seed_blob(fx, alice, key, "zqm-dup-blob", None, None, None).await;
	let before = fx.app.meta_adapter.list_content_entries(alice, &content).await.unwrap().len();

	let uri = format!("/api/files/{entry}/duplicate");
	let r = req(ALICE, Method::POST, &uri, bearer(owner), Body::from("{}"));
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "duplicate a BLOB: {st} {body}");
	assert_eq!(find_str(&body, "contentId").as_deref(), Some(content.as_str()), "same content");
	let copy = find_str(&body, "id").expect("id");
	assert_ne!(copy, &*entry, "a new entry");
	let after = fx.app.meta_adapter.list_content_entries(alice, &content).await.unwrap().len();
	assert_eq!(after, before + 1, "one more entry over the same content");
}

/// A draft names its attachment `@<f_id>` while the upload is pending. When that upload dedups
/// into existing content, `@<f_id>` resolves to nothing directly, but its content listing follows
/// the redirect: publishing still checks (and passes) the surviving content's entries. Credentials
/// that read no files never attach it.
#[tokio::test]
async fn a_deduped_draft_attachment_still_publishes() {
	use cloudillo::meta_adapter::{CreateFile, FileId};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let subj = |n: &str| fx.subject(n);
	let send = |n: &'static str, m: Method, uri: String, v: serde_json::Value| async move {
		call(&fx.api, req(ALICE, m, &uri, bearer(subj(n)), Body::from(v.to_string()))).await
	};
	seed_blob(fx, alice, "dd", "zqm-dd", None, None, None).await;
	let created = meta
		.create_file(
			alice,
			CreateFile {
				preset: Some("standard".into()),
				orig_variant_id: Some("b1~zqm-dd-2".into()),
				owner_tag: Some(ALICE.into()),
				content_type: "text/plain".into(),
				file_name: "zqm-dd-2".into(),
				file_tp: Some("BLOB".into()),
				..Default::default()
			},
		)
		.await
		.unwrap();
	let FileId::FId(old) = created.file_id else { panic!("a fresh upload: {created:?}") };
	let att = format!("@{old}");

	let v = serde_json::json!({
		"type": "POST", "content": "zqm dd", "draft": true, "attachments": [att.clone()]
	});
	let (st, body) = send("owner@alice", Method::POST, "/api/actions".into(), v).await;
	assert!(st.is_success(), "draft with a pending attachment: {st} {body}");
	let id = find_str(&body, "id").expect("draft id");

	meta.finalize_file(alice, old, "f1~zqm-dd").await.unwrap();
	let uri = format!("/api/actions/{id}/publish");
	let (st, body) = send("owner@alice", Method::POST, uri, serde_json::json!({})).await;
	assert!(st.is_success(), "publish a deduped attachment: {st} {body}");

	for n in ["owner-scoped-w@alice", "idp-key@alice", "sharelink-w@alice"] {
		let v = serde_json::json!({ "type": "POST", "content": "zqm dd", "draft": true });
		let (st, body) = send("owner@alice", Method::POST, "/api/actions".into(), v).await;
		assert!(st.is_success(), "draft: {st} {body}");
		let id = find_str(&body, "id").expect("draft id");
		let patch = serde_json::json!({ "attachments": [att.clone()] });
		let (st, _) = send(n, Method::PATCH, format!("/api/actions/{id}"), patch).await;
		assert!(!st.is_success(), "{n} PATCHes the deduped attachment: {st}");
		let uri = format!("/api/actions/{id}/publish");
		let (st, _) = send(n, Method::POST, uri, serde_json::json!({})).await;
		assert!(!st.is_success(), "{n} publishes the tenant's draft: {st}");
	}
}

/// A room doc's `~meta` part joins the doc's drive, so the room's tree queries see it with its
/// root, and a permanent delete takes it along.
#[tokio::test]
async fn room_doc_meta_joins_its_drive() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let owner = fx.subject("owner@club");
	let send = |m: Method, uri: String, v: serde_json::Value| async move {
		let body = if v.is_null() { Body::empty() } else { Body::from(v.to_string()) };
		call(&fx.api, req(CLUB, m, &uri, bearer(owner), body)).await
	};
	let room = "@club.test~open-contrib";
	let v = serde_json::json!({
		"fileType": "CRDT", "contentType": "cloudillo/quillo", "fileName": "zqm-meta-doc",
		"channel": room,
	});
	let (st, body) = send(Method::POST, "/api/files".into(), v).await;
	assert!(st.is_success(), "room doc: {st} {body}");
	let entry = find_str(&body, "id").expect("id");
	let content = find_str(&body, "contentId").expect("contentId");
	let meta_id = format!("{content}~meta");

	// What the RTDB upgrade runs once access is granted.
	cloudillo::websocket::ensure_meta_file(&fx.app, club, &meta_id, &content)
		.await
		.unwrap_or_else(|_| panic!("ensure {meta_id}"));
	let part = meta.read_file(club, &meta_id).await.unwrap().expect("meta part");
	assert_eq!(part.channel.as_deref(), Some(room), "the meta part joins the room");

	for q in ["", "?permanent=true"] {
		let uri = format!("/api/files/{entry}{q}");
		let (st, body) = send(Method::DELETE, uri, serde_json::Value::Null).await;
		assert!(st.is_success(), "delete {q}: {st} {body}");
	}
	let gone = meta.read_file(club, &meta_id).await.unwrap();
	assert!(gone.is_none(), "the meta part outlived its doc: {gone:?}");
}

/// A BLOB placed twice is an ambiguous root for the files embedded in it. They are still listed
/// and read through one placement, until every placement is in the trash.
#[tokio::test]
async fn embedded_file_of_a_blob_placed_twice() {
	use cloudillo::meta_adapter::CreateFile;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let null = serde_json::Value::Null;
	let content = "f1~zqm-twice";
	let top = seed_blob(fx, alice, "twice", "zqm-twice-a", None, None, None).await;
	let mut folders = Vec::new();
	let mut entries = Vec::new();
	for i in 0..2 {
		let folder = owner_creates(fx, "FLDR", &format!("zqm-twice-dir-{i}"), None).await;
		let opts = CreateFile {
			file_name: format!("zqm-twice-{i}").into(),
			parent_id: Some(folder.as_str().into()),
			..Default::default()
		};
		entries.push(meta.create_entry_for_content(alice, content, opts).await.unwrap());
		folders.push(folder);
	}
	let child = seed_part(
		fx,
		alice,
		"b1~zqm-twice-c",
		Some(content),
		None,
		"zqm-twice-c",
		"f1~zqm-twice-c",
	)
	.await;
	let token = link_token(fx, alice, ALICE, "zqref-twice", &entries[1], 'R').await;
	let list = async |token: Option<&str>, uri: &str| {
		let (st, b) = call(&fx.api, req(ALICE, Method::GET, uri, token, Body::empty())).await;
		assert_eq!(st, StatusCode::OK, "{uri}: {b}");
		let rows = b["data"].as_array().expect("rows").iter();
		rows.map(|r| r["id"].as_str().expect("id").to_owned()).collect::<Vec<_>>()
	};
	let child_uri = format!("/api/files/{child}/metadata");
	let reads = async |token: Option<&str>| {
		call(&fx.api, req(ALICE, Method::GET, &child_uri, token, Body::empty())).await
	};
	let by_root = format!("/api/files?rootId={content}");
	let stranger = bearer(fx.subject("stranger@alice.test"));

	let ids = list(Some(&token), "/api/files").await;
	for id in [&entries[1], &child] {
		assert!(ids.iter().any(|i| **i == **id), "{id} is not listed: {ids:?}");
	}
	let (st, b) = reads(Some(&token)).await;
	assert_eq!(st, StatusCode::OK, "the child, directly: {b}");
	assert!(!list(stranger, &by_root).await.contains(&child.to_string()), "a stranger lists it");
	assert!(!reads(stranger).await.0.is_success(), "a stranger reads it");

	// The entries in a trashed folder stay active themselves, so the root stays ambiguous.
	let view = meta.read_file(alice, &child).await.unwrap().expect("child");
	for (id, trashed) in [(&*top, false), (&*folders[0], false), (&*folders[1], true)] {
		let uri = format!("/api/files/{id}");
		let (st, b) = send_as(fx, "owner@alice", Method::DELETE, uri, null.clone()).await;
		assert!(st.is_success(), "trash {id}: {st} {b}");
		let in_trash = cloudillo_core::file_access::in_trash(&fx.app, alice, &view).await.unwrap();
		assert_eq!(in_trash, trashed, "after trashing {id}");
		for uri in ["/api/files", &by_root] {
			let ids = list(Some(&token), uri).await;
			assert_eq!(!ids.contains(&child.to_string()), trashed, "{uri} after {id}: {ids:?}");
		}
		assert_eq!(!reads(Some(&token)).await.0.is_success(), trashed, "read after {id}");
	}
}

/// Two entries of one BLOB share it with the same remote user. FSHR is keyed by content, so
/// revoking one share while the sibling's still grants emits no DEL (it would overwrite the
/// live grant's row); the last revocation does.
#[tokio::test]
async fn revoking_one_sibling_share_keeps_the_content_fshr() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let owner = fx.subject("owner@alice");
	let send = |m: Method, uri: String, body: String| {
		call(&fx.api, req(ALICE, m, &uri, bearer(owner), Body::from(body)))
	};
	let key = "sib-share";
	let content = format!("f1~zqm-{key}");
	let a = seed_blob(fx, alice, key, "zqm-sib-a", None, None, None).await;
	let opts =
		cloudillo::meta_adapter::CreateFile { file_name: "zqm-sib-b".into(), ..Default::default() };
	let b = meta.create_entry_for_content(alice, &content, opts).await.unwrap();
	let peer = connected_remote(fx, "zqm-sib-peer").await;
	let body =
		format!(r#"{{"subjectType":"user","subjectId":"{}","permission":"read"}}"#, peer.id_tag);
	let mut ids = Vec::new();
	for entry in [&a, &b] {
		let uri = format!("/api/files/{entry}/shares");
		let (st, created) = send(Method::POST, uri, body.clone()).await;
		assert!(st.is_success(), "share {entry}: {st} {created}");
		ids.push(
			created["data"]["id"]
				.as_str()
				.and_then(|s| s.parse::<i64>().ok())
				.expect("share id"),
		);
	}
	let fshr_key = format!("FSHR:{content}:{}", peer.id_tag);
	let sub_typ = || async {
		let row = meta.get_action_by_key(alice, &fshr_key).await.unwrap().expect("FSHR row");
		row.sub_typ.map(String::from)
	};
	assert_eq!(sub_typ().await, None, "the grant's FSHR");

	let uri = format!("/api/files/{a}/shares/{}", ids[0]);
	let (st, body) = send(Method::DELETE, uri, String::new()).await;
	assert!(st.is_success(), "revoke A: {st} {body}");
	assert_eq!(sub_typ().await, None, "a DEL overwrote the sibling's live grant");

	let uri = format!("/api/files/{b}/shares/{}", ids[1]);
	let (st, body) = send(Method::DELETE, uri, String::new()).await;
	assert!(st.is_success(), "revoke B: {st} {body}");
	assert_eq!(sub_typ().await.as_deref(), Some("DEL"), "the last revocation federates");
}

/// One BLOB, two entries, a direct share on each to the same user: each entry is admitted at
/// its own share's level, never the sibling's.
#[tokio::test]
async fn each_sibling_keeps_its_own_direct_share() {
	use cloudillo::meta_adapter::CreateShareEntry;
	use cloudillo::types::AccessLevel;
	use cloudillo_core::file_access::{FileAccessCtx, resolve_placement};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let tag = |n: &str| -> &'static str {
		let s = fx.subject(n);
		Box::leak(s.facts.id_tag.clone().expect("id_tag").into_boxed_str())
	};
	let key = "sib-direct";
	let content = format!("f1~zqm-{key}");
	let a = seed_blob(fx, alice, key, "zqm-sibd-a", None, None, None).await;
	let opts = cloudillo::meta_adapter::CreateFile {
		file_name: "zqm-sibd-b".into(),
		..Default::default()
	};
	let b = meta.create_entry_for_content(alice, &content, opts).await.unwrap();
	let grantee = tag("g-read@alice.test");
	for (entry, permission) in [(&a, 'R'), (&b, 'W')] {
		let sh = CreateShareEntry {
			subject_type: 'U',
			subject_id: grantee.to_owned(),
			permission,
			expires_at: None,
		};
		meta.create_share_entry(alice, 'F', entry, ALICE, &sh).await.unwrap();
	}
	let ctx = |user: &'static str| FileAccessCtx {
		user_id_tag: user,
		tenant_id_tag: ALICE,
		user_roles: &[],
		hatted: false,
		scope: None,
		names_holder: true,
	};
	let r = resolve_placement(&fx.app, alice, &content, &ctx(grantee), AccessLevel::Read).await;
	assert!(
		matches!(r, Err(cloudillo::error::Error::Conflict(_))),
		"both entries read, so a content id names neither: {:?}",
		r.map(|a| a.file_view.entry_id)
	);
	let w = resolve_placement(&fx.app, alice, &content, &ctx(grantee), AccessLevel::Write)
		.await
		.expect("B's own Write share");
	assert_eq!(w.file_view.entry_id, b, "only B writes");
	assert_eq!(w.access_level, AccessLevel::Write);
	let stranger = tag("stranger@alice.test");
	let r = resolve_placement(&fx.app, alice, &content, &ctx(stranger), AccessLevel::Read).await;
	assert!(r.is_err(), "a stranger reads a sibling-shared BLOB");
}

/// An FSHR is checked at receive, but another origin's reference to the same content can land
/// while it waits (a Pin, or another accepted share). Accepting it then must not add a second
/// origin's reference. Two FSHRs to one audience share a key, so the race is staged with a
/// seeded reference. The accept route only logs hook errors, so the state is asserted.
#[tokio::test]
async fn a_pending_fshr_accepts_only_while_its_origin_is_unclaimed() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let owner = fx.subject("owner@alice");
	let pending = connected_remote(fx, "zqm-dual-pending").await;
	let held = connected_remote(fx, "zqm-dual-held").await;
	let shared = "f1~zqm-dual";
	// A connection's share auto-accepts on receive; keep this one pending.
	let manual = SettingValue::String("manual".into());
	fx.app
		.settings
		.set(alice, "file.share_accept", manual, &["SADM"])
		.await
		.unwrap();
	let (st, action_id) = inbox_sync(fx, &pending, &fshr_token(&pending, "WRITE", shared)).await;
	fx.app.settings.delete(alice, "file.share_accept").await.unwrap();
	assert!(st.is_success(), "FSHR delivery: {st}");
	seed_blob(fx, alice, "dual", "zqm-dual", None, None, Some(&held.id_tag)).await;

	let uri = format!("/api/actions/{action_id}/accept");
	let _ = call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	let entries = meta.list_content_entries(alice, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "a second origin's reference landed: {entries:?}");
	assert_eq!(entries[0].upstream_tag.as_deref(), Some(held.id_tag.as_str()));
}

/// The stored status of alice's action `action_id`, whatever it is.
async fn action_status(fx: &Fixture, action_id: &str) -> Option<String> {
	action_status_on(fx, fx.tenants.alice.tn_id, action_id).await
}

/// Every stored status, for listing rows whatever their state.
const ALL_STATUSES: [&str; 9] = ["A", "C", "D", "X", "P", "V", "F", "R", "S"];

/// The stored status of `tn`'s action `action_id`, whatever it is.
async fn action_status_on(
	fx: &Fixture,
	tn: cloudillo::types::TnId,
	action_id: &str,
) -> Option<String> {
	use cloudillo::meta_adapter::ListActionOptions;
	let opts = ListActionOptions {
		action_id: Some(action_id.into()),
		status: Some(ALL_STATUSES.map(Into::into).to_vec()),
		..Default::default()
	};
	let rows = fx.app.meta_adapter.list_actions(tn, &opts).await.unwrap();
	rows.into_iter().next().and_then(|r| r.status.map(|s| s.to_string()))
}

/// Deliver an FSHR from `up` naming `shared` to club: its action id.
async fn fshr_to_club(fx: &Fixture, up: &fixture::RemoteId, shared: &str) -> String {
	let token = fixture::sign(up, &fshr_token_to(up, "WRITE", shared, CLUB));
	let (st, b) = inbox_post(fx, CLUB, &token).await;
	assert!(st.is_success(), "FSHR to club: {st} {b}");
	cloudillo::hasher::hash("a", token.as_bytes()).to_string()
}

/// Set club's `file.share_accept` (`None` restores the default).
async fn club_share_accept(fx: &Fixture, mode: Option<&str>) {
	share_accept(fx, fx.tenants.club.tn_id, mode).await;
}

/// Set `tn`'s `file.share_accept` (`None` restores the default, `manual`).
async fn share_accept(fx: &Fixture, tn: cloudillo::types::TnId, mode: Option<&str>) {
	match mode {
		Some(m) => {
			let v = SettingValue::String(m.into());
			fx.app.settings.set(tn, "file.share_accept", v, &["SADM"]).await.unwrap();
		}
		None => {
			fx.app.settings.delete(tn, "file.share_accept").await.unwrap();
		}
	}
}

/// `(label, caller, accept body, allowed statuses, channel of the landed entry on success)`.
type ParentRow<'a> = (&'a str, &'a str, String, &'a [u16], Option<&'a str>);

/// The FSHR accept `parentId` is the caller's own create: checked as the caller (read, trash,
/// Write, room entry), not as the tenant. A refused accept leaves the action at `C` and lands
/// nothing; on the move path (an auto-accepted share at `A`) it leaves the reference in place.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn fshr_accept_parent_is_checked_as_caller() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus, SHARED_PARENT_ID, TRASH_PARENT_ID};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote_on(fx, club, "zqm-fp-up", None, None).await;
	let send = async |who: &str, m: Method, uri: &str, body: String| {
		let b = if body.is_empty() { Body::empty() } else { Body::from(body) };
		call(&fx.api, req(CLUB, m, uri, bearer(fx.subject(who)), b)).await
	};
	let folder = async |name: &str, channel: Option<&str>, parent: Option<&str>| {
		let mut v = serde_json::json!({ "fileType": "FLDR", "fileName": name });
		if let Some(c) = channel {
			v["channel"] = c.into();
		}
		if let Some(p) = parent {
			v["parentId"] = p.into();
		}
		let (st, b) = send("owner@club", Method::POST, "/api/files", v.to_string()).await;
		assert!(st.is_success(), "folder {name}: {st} {b}");
		find_str(&b, "id").expect("folder id")
	};
	let closed = "@club.test~closed-w";
	let trashed = folder("zqm-fp-trashed", None, None).await;
	let under_trashed = folder("zqm-fp-under-trashed", None, Some(&trashed)).await;
	let (st, b) =
		send("owner@club", Method::DELETE, &format!("/api/files/{trashed}"), String::new()).await;
	assert!(st.is_success(), "trash folder: {st} {b}");
	let reference = meta
		.create_file(
			club,
			CreateFile {
				file_id: Some("f1~zqm-fp-ref-dir".into()),
				upstream_tag: Some(up.id_tag.as_str().into()),
				content_type: "cloudillo/folder".into(),
				file_name: "zqm-fp-ref-dir".into(),
				file_tp: Some("FLDR".into()),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap()
		.entry_id
		.to_string();
	let blob = seed_blob(fx, club, "fp-blob", "zqm-fp-blob", None, None, None)
		.await
		.to_string();
	let v = serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-fp-alice-dir" });
	let r = req(
		ALICE,
		Method::POST,
		"/api/files",
		bearer(fx.subject("owner@alice")),
		v.to_string().into(),
	);
	let (st, b) = call(&fx.api, r).await;
	assert!(st.is_success(), "alice folder: {st} {b}");
	let alice_dir = find_str(&b, "id").expect("alice folder id");
	let closed_dir = folder("zqm-fp-closed", Some(closed), None).await;
	let mods_dir = folder("zqm-fp-mods", Some("@club.test~mods"), None).await;
	let oc_dir = folder("zqm-fp-oc", Some("@club.test~open-contrib"), None).await;

	club_share_accept(fx, Some("manual")).await;
	let body = |p: &str| serde_json::json!({ "parentId": p }).to_string();
	// (label, caller, accept body, allowed statuses, channel of the landed entry on success).
	// A caller who cannot see a folder gets 404 where one who can gets 403.
	let rows: Vec<ParentRow> = vec![
		("trashed", "owner@club", body(&trashed), &[403], None),
		("under trashed", "owner@club", body(&under_trashed), &[403, 404], None),
		("reference folder", "owner@club", body(&reference), &[400], None),
		("non-folder", "owner@club", body(&blob), &[400], None),
		("unknown", "owner@club", body("f1~zqm-fp-nope"), &[404], None),
		("alice's folder", "owner@club", body(&alice_dir), &[404], None),
		("__shared__", "owner@club", body(SHARED_PARENT_ID), &[400], None),
		("__trash__", "owner@club", body(TRASH_PARENT_ID), &[400], None),
		("moderator, closed room", "m-moderator@club.test", body(&closed_dir), &[403, 404], None),
		("leader, closed room", "m-leader@club.test", body(&closed_dir), &[403, 404], None),
		("contributor", "m-contributor@club.test", body(&closed_dir), &[403], None),
		("share link", "sharelink-w@club", body(&closed_dir), &[401, 403, 404], None),
		("idp key", "idp-mgmt@club", body(&closed_dir), &[401, 403, 404], None),
		("malformed body", "owner@club", "{".into(), &[400], None),
		("owner, closed room", "owner@club", body(&closed_dir), &[204], Some(closed)),
		(
			"moderator, mods",
			"m-moderator@club.test",
			body(&mods_dir),
			&[204],
			Some("@club.test~mods"),
		),
		(
			"moderator, open room",
			"m-moderator@club.test",
			body(&oc_dir),
			&[204],
			Some("@club.test~open-contrib"),
		),
		("moderator, root", "m-moderator@club.test", body("__root__"), &[204], None),
	];
	for (i, (label, who, b, allowed, channel)) in rows.into_iter().enumerate() {
		let shared = format!("f1~zqm-fp-{i}");
		let action_id = fshr_to_club(fx, &up, &shared).await;
		assert_eq!(action_status_on(fx, club, &action_id).await.as_deref(), Some("C"), "{label}");
		let uri = format!("/api/actions/{action_id}/accept");
		let (st, resp) = send(who, Method::POST, &uri, b).await;
		assert!(allowed.contains(&st.as_u16()), "{label}: {st} {resp}");
		let entries = meta.list_content_entries(club, &shared).await.unwrap();
		if st.is_success() {
			assert_eq!(
				action_status_on(fx, club, &action_id).await.as_deref(),
				Some("A"),
				"{label}"
			);
			assert_eq!(entries.len(), 1, "{label}: {entries:?}");
			assert_eq!(entries[0].channel.as_deref(), channel, "{label}: channel");
		} else {
			assert_eq!(
				action_status_on(fx, club, &action_id).await.as_deref(),
				Some("C"),
				"{label}"
			);
			assert!(entries.is_empty(), "{label} landed an entry: {entries:?}");
		}
	}

	// The move path: an auto-accepted share's reference rests in `__shared__`; a moderator who
	// cannot enter the closed room does not move it there.
	club_share_accept(fx, Some("all")).await;
	let shared = "f1~zqm-fp-move";
	let action_id = fshr_to_club(fx, &up, shared).await;
	club_share_accept(fx, Some("manual")).await;
	assert_eq!(action_status_on(fx, club, &action_id).await.as_deref(), Some("A"), "auto");
	let uri = format!("/api/actions/{action_id}/accept");
	let (st, resp) = send("m-moderator@club.test", Method::POST, &uri, body(&closed_dir)).await;
	assert!(matches!(st.as_u16(), 403 | 404), "moderator moves into a closed room: {st} {resp}");
	let entries = meta.list_content_entries(club, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "{entries:?}");
	assert_eq!(entries[0].parent_id.as_deref(), Some(SHARED_PARENT_ID), "reference moved");
	assert_eq!(entries[0].channel, None, "reference re-stamped");
	club_share_accept(fx, None).await;
}

/// `file.share_accept = connections` on a community auto-accepts only a connected member holding
/// moderator+; `all` accepts anyone. On a person tenant a blocked connection never auto-accepts.
#[tokio::test]
async fn fshr_share_accept_connections_rule() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let meta = &fx.app.meta_adapter;
	club_share_accept(fx, Some("connections")).await;

	let contrib =
		connected_remote_on(fx, club, "zqm-sa-contrib", Some(&["contributor"]), None).await;
	let shared = "f1~zqm-sa-contrib";
	let id = fshr_to_club(fx, &contrib, shared).await;
	assert_eq!(action_status_on(fx, club, &id).await.as_deref(), Some("C"), "contributor");
	assert!(meta.list_content_entries(club, shared).await.unwrap().is_empty(), "contributor");

	let moder = connected_remote_on(fx, club, "zqm-sa-mod", Some(&["moderator"]), None).await;
	let shared = "f1~zqm-sa-mod";
	let id = fshr_to_club(fx, &moder, shared).await;
	assert_eq!(action_status_on(fx, club, &id).await.as_deref(), Some("A"), "moderator");
	let entries = meta.list_content_entries(club, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "moderator: {entries:?}");
	assert_eq!(
		entries[0].parent_id.as_deref(),
		Some(cloudillo::meta_adapter::SHARED_PARENT_ID),
		"moderator's share not in __shared__"
	);

	club_share_accept(fx, Some("all")).await;
	let any = connected_remote_on(fx, club, "zqm-sa-all", Some(&["contributor"]), None).await;
	let id = fshr_to_club(fx, &any, "f1~zqm-sa-all").await;
	club_share_accept(fx, None).await;
	assert_eq!(action_status_on(fx, club, &id).await.as_deref(), Some("A"), "all");

	// The default (`manual`) holds even a moderator's share.
	let moder2 = connected_remote_on(fx, club, "zqm-sa-mod2", Some(&["moderator"]), None).await;
	let id = fshr_to_club(fx, &moder2, "f1~zqm-sa-mod2").await;
	assert_eq!(action_status_on(fx, club, &id).await.as_deref(), Some("C"), "default manual");

	// A blocked connection's share may be refused at the inbox already; either way it must not
	// rest at `A` or land a file.
	let blocked =
		connected_remote_on(fx, alice, "zqm-sa-blocked", None, Some(ProfileStatus::Blocked)).await;
	let shared = "f1~zqm-sa-blocked";
	let (st, id) = inbox_sync(fx, &blocked, &fshr_token(&blocked, "WRITE", shared)).await;
	if st.is_success() {
		assert_eq!(action_status(fx, &id).await.as_deref(), Some("C"), "blocked: {st}");
	}
	assert!(meta.read_file(alice, shared).await.unwrap().is_none(), "a blocked share landed");
}

/// Re-accepting an already active action of a type without an on_accept hook is a 400 and
/// creates no second APRV; the first accept creates exactly one.
#[tokio::test]
async fn reaccepting_an_active_action_is_refused() {
	use cloudillo::meta_adapter::ListActionOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote_on(fx, club, "zqm-reacc", Some(&["contributor"]), None).await;
	let id = "a1~zqm-reaccept-post";
	let mut a = row(id, "POST", &up.id_tag);
	a.audience_tag = Some(CLUB);
	meta.create_action(club, &a, None).await.unwrap();
	let c = cloudillo::meta_adapter::UpdateActionDataOptions {
		status: Patch::Value('C'),
		..Default::default()
	};
	meta.update_action_data(club, id, &c).await.unwrap();

	let owner = fx.subject("owner@club");
	let uri = format!("/api/actions/{id}/accept");
	let (st, b) = call(&fx.api, req(CLUB, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert_eq!(st, StatusCode::NO_CONTENT, "first accept: {b}");
	let (st, b) = call(&fx.api, req(CLUB, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "re-accept: {b}");

	let opts = ListActionOptions {
		typ: Some(vec!["APRV".into()]),
		subject: Some(vec![id.into()]),
		status: Some(ALL_STATUSES.map(Into::into).to_vec()),
		..Default::default()
	};
	let aprvs = meta.list_actions(club, &opts).await.unwrap();
	assert_eq!(aprvs.len(), 1, "APRVs for the accepted post: {aprvs:?}");
}

/// An accepted CONN, and a CONN:DEL (which rests at `A`), are not re-acceptable: the re-accept
/// is a 400 and its on_accept hook does not run again (no new action issued by alice). Only an
/// auto-accepted FSHR grant may be accepted at `A`.
#[tokio::test]
async fn reaccepting_an_active_conn_is_refused() {
	use cloudillo::meta_adapter::ListActionOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let owner = fx.subject("owner@alice");
	let issued_by_alice = async || {
		let opts = ListActionOptions {
			issuer: Some(ALICE.into()),
			status: Some(ALL_STATUSES.map(Into::into).to_vec()),
			limit: Some(10_000),
			..Default::default()
		};
		meta.list_actions(alice, &opts).await.unwrap().len()
	};
	let accept = async |id: &str| {
		let uri = format!("/api/actions/{id}/accept");
		call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await
	};

	let peer = accept_conn(fx, "zqm-reacc-conn", ALICE, ProfileType::Person).await;
	let key = format!("CONN:{peer}:{ALICE}");
	let conn = meta.get_action_by_key(alice, &key).await.unwrap().expect("CONN stored");
	let before = issued_by_alice().await;
	let (st, b) = accept(&conn.action_id).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "CONN re-accept: {b}");
	assert_eq!(issued_by_alice().await, before, "the CONN re-accept issued actions");

	let peer = connected_remote(fx, "zqm-reacc-conn-del").await;
	let t = cloudillo::auth_adapter::ActionToken {
		iss: peer.id_tag.as_str().into(),
		k: peer.key_id.as_str().into(),
		t: "CONN:DEL".into(),
		aud: Some(ALICE.into()),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};
	let (st, id) = inbox_sync(fx, &peer, &t).await;
	assert!(st.is_success(), "CONN:DEL delivery: {st}");
	assert_eq!(action_status(fx, &id).await.as_deref(), Some("A"), "CONN:DEL rests at A");
	let before = issued_by_alice().await;
	let (st, b) = accept(&id).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "CONN:DEL accept: {b}");
	assert_eq!(issued_by_alice().await, before, "the CONN:DEL accept issued actions");
}

/// Under `file.share_accept = connections`, a share from a known non-connection
/// waits for confirmation and lands no file.
#[tokio::test]
async fn fshr_from_non_connection_stays_pending() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let id = remote("zqm-fshr-stranger");
	meta.add_profile_public_key(&id.id_tag, &id.key_id, &id.spki_b64, None)
		.await
		.unwrap();
	let mut f = prof(ProfileType::Person);
	f.following = Patch::Value(true);
	meta.upsert_profile(alice, &id.id_tag, &f).await.unwrap();

	let shared = "f1~zqm-fshr-stranger";
	share_accept(fx, alice, Some("connections")).await;
	let (st, action_id) = inbox_sync(fx, &id, &fshr_token(&id, "WRITE", shared)).await;
	share_accept(fx, alice, None).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	assert_eq!(action_status(fx, &action_id).await.as_deref(), Some("C"));
	assert!(meta.read_file(alice, shared).await.unwrap().is_none(), "a stranger's share landed");
}

/// A connection's share auto-accepts once: a repeat share of the same content (an upgraded
/// grant) refreshes the reference instead of adding a second one; so does re-delivering the
/// identical token. The fixture cannot drive a replay (`effects.state = false`) directly, so
/// the re-delivery stands in for it.
#[tokio::test]
async fn fshr_from_connection_auto_accepts_once() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote(fx, "zqm-fshr-auto").await;
	let shared = "f1~zqm-fshr-auto";
	share_accept(fx, alice, Some("connections")).await;

	let (st, first) = inbox_sync(fx, &up, &fshr_token(&up, "COMMENT", shared)).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	assert_eq!(action_status(fx, &first).await.as_deref(), Some("A"));
	assert!(meta.read_file(alice, shared).await.unwrap().is_some(), "no auto-accepted row");

	let write = fixture::sign(&up, &fshr_token(&up, "WRITE", shared));
	let (st, _) = inbox_post(fx, ALICE, &write).await;
	assert!(st.is_success(), "repeat FSHR delivery: {st}");
	let entries = meta.list_content_entries(alice, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "a repeat share duplicated the reference: {entries:?}");

	let _ = inbox_post(fx, ALICE, &write).await;
	share_accept(fx, alice, None).await;
	let entries = meta.list_content_entries(alice, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "a re-delivered share duplicated the reference: {entries:?}");
}

/// Accepting an auto-accepted share places the existing reference; it adds no second one.
#[tokio::test]
async fn accepting_auto_accepted_fshr_moves_not_duplicates() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote(fx, "zqm-fshr-place").await;
	let shared = "f1~zqm-fshr-place";
	share_accept(fx, alice, Some("connections")).await;
	let (st, action_id) = inbox_sync(fx, &up, &fshr_token(&up, "WRITE", shared)).await;
	share_accept(fx, alice, None).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	assert_eq!(action_status(fx, &action_id).await.as_deref(), Some("A"));

	let owner = fx.subject("owner@alice");
	let v = serde_json::json!({ "fileType": "FLDR", "fileName": "zqm-fshr-place-dir" });
	let r = req(ALICE, Method::POST, "/api/files", bearer(owner), Body::from(v.to_string()));
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "folder: {st} {body}");
	let dir = find_str(&body, "id").expect("folder id");

	let uri = format!("/api/actions/{action_id}/accept");
	let v = serde_json::json!({ "parentId": dir });
	let r = req(ALICE, Method::POST, &uri, bearer(owner), Body::from(v.to_string()));
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "accept: {st} {body}");
	let entries = meta.list_content_entries(alice, shared).await.unwrap();
	assert_eq!(entries.len(), 1, "accept duplicated the reference: {entries:?}");
	assert_eq!(entries[0].parent_id.as_deref(), Some(dir.as_str()), "not placed in the folder");
}

/// A connection's `FSHR:DEL` for content never shared is no share: nothing lands, on receive
/// nor on an accept of the DEL row.
#[tokio::test]
async fn fshr_del_never_auto_accepts() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let up = connected_remote(fx, "zqm-fshr-del").await;
	let shared = "f1~zqm-fshr-del";
	share_accept(fx, alice, Some("connections")).await;
	let (_, action_id) = inbox_sync(fx, &up, &fshr_token(&up, "DEL", shared)).await;
	share_accept(fx, alice, None).await;
	assert!(meta.read_file(alice, shared).await.unwrap().is_none(), "a DEL landed a file");

	let owner = fx.subject("owner@alice");
	let uri = format!("/api/actions/{action_id}/accept");
	let _ = call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(
		meta.read_file(alice, shared).await.unwrap().is_none(),
		"accepting a DEL landed a file"
	);
}

/// A forger signing an FSHR that claims a connection as its issuer is refused: the connection's
/// auto-accept never applies, and no file lands.
#[tokio::test]
async fn forged_fshr_claiming_a_connection_is_refused() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let friend = connected_remote(fx, "zqm-fshr-friend").await;
	let forger = remote("zqm-fshr-impostor");
	let shared = "f1~zqm-fshr-forged";
	let token = fixture::sign(&forger, &fshr_token(&friend, "WRITE", shared));
	let (st, _) = inbox_post(fx, ALICE, &token).await;
	assert!(!st.is_success(), "a forged FSHR was accepted: {st}");
	assert!(meta.read_file(alice, shared).await.unwrap().is_none(), "a forged share landed");
}

/// Run the `ActionCreatorTask` a local `POST /api/actions` queued for `@{a_id}` (the fixture
/// runs no scheduler), as `inbound_flows` runs the verifier task.
async fn finalize(fx: &Fixture, tn: cloudillo::types::TnId, a_id: &str) {
	use cloudillo::action::task::ActionCreatorTask;
	use cloudillo_core::scheduler::Task;
	let a_id = a_id.trim_start_matches('@');
	let task = fx
		.app
		.meta_adapter
		.find_task_by_key(&format!("{tn},{a_id}"))
		.await
		.unwrap()
		.unwrap_or_else(|| panic!("creator task @{a_id}"));
	ActionCreatorTask::build(task.task_id, &task.input)
		.unwrap()
		.run(&fx.app)
		.await
		.unwrap();
}

/// Outbound hooks behind a hand-run `ActionCreatorTask`: an INVT on the tenant's CONV is a
/// moderator subscriber's (a contributor's is refused pre-store), and a created CONV
/// subscribes its creator.
#[tokio::test]
async fn outbound_hooks() {
	use cloudillo::meta_adapter::Action;
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let meta = &fx.app.meta_adapter;
	let conv = inbound_flows::obj_id(fx, CLUB, "container-p-tenant-active");
	// m_moderator holds a moderator SUBS on it.
	let mod_tag = "m-moderator.test";
	let subs_id = "a1~zqm-ob-subs-mod";
	let subs = Action {
		action_id: subs_id,
		typ: "SUBS",
		issuer_tag: mod_tag,
		audience_tag: Some(CLUB),
		subject: Some(&conv),
		created_at: Timestamp::now(),
		x: Some(serde_json::json!({ "role": "moderator" })),
		..Default::default()
	};
	seed_row(fx, club, &subs, Some(&format!("SUBS:{conv}:{mod_tag}"))).await;

	let invt = |aud: &str| {
		serde_json::json!({
			"type": "INVT", "subject": conv, "audienceTag": aud, "content": { "role": "member" },
		})
	};
	let (st, body) = post_action_as(fx, "m-contributor@club.test", &invt("m-supporter.test")).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "a contributor invites to the CONV: {body}");
	let (st, body) = post_action_as(fx, "m-moderator@club.test", &invt("m-follower.test")).await;
	assert!(st.is_success(), "a moderator subscriber invites: {st} {body}");
	let a_id = find_str(&body, "id").expect("id");
	finalize(fx, club, &a_id).await;
	let row = meta.get_action(club, &a_id).await.unwrap().expect("INVT row");
	assert_eq!(row.status.as_deref(), Some("A"), "the INVT settles active");

	let v =
		serde_json::json!({ "type": "CONV", "content": { "name": format!("{} ob", ops::MARK) } });
	let (st, body) = post_action_as(fx, "owner@alice", &v).await;
	assert!(st.is_success(), "owner creates a CONV: {st} {body}");
	let a_id = find_str(&body, "id").expect("id");
	finalize(fx, alice, &a_id).await;
	let row = meta.get_action(alice, &a_id).await.unwrap().expect("CONV row");
	let key = format!("SUBS:{}:{ALICE}", row.action_id);
	let creator = meta.get_action_by_key(alice, &key).await.unwrap();
	assert!(creator.is_some(), "the CONV's creator SUBS ({key}) is missing");
}

/// `knocks` in `GET /api/me/summary` counts a real pending SUBS on a club group for the
/// group's moderator subscriber and the community leader; a contributor who moderates no group,
/// a follower and a stranger see 0, and a share link gets no summary. The knock is stored as a
/// real one is, `S` (inherited from its group), so the SQL visibility guard shows it to the
/// group's subscribers: a community moderator outside the group does not see it.
#[tokio::test]
async fn me_summary_knocks() {
	use cloudillo::meta_adapter::{Action, UpdateActionDataOptions};
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let group = "a1~zqm-summary-group";
	let (mod_id, mod_tag) = ("a1~zqm-summary-mod", "m-moderator.test");
	let moderator = Action {
		action_id: mod_id,
		typ: "SUBS",
		issuer_tag: mod_tag,
		audience_tag: Some(CLUB),
		subject: Some(group),
		visibility: Some('S'),
		created_at: Timestamp::now(),
		x: Some(serde_json::json!({ "role": "moderator" })),
		..Default::default()
	};
	seed_row(fx, club, &moderator, Some(&format!("SUBS:{group}:{mod_tag}"))).await;
	let (id, knocker) = ("a1~zqm-summary-knock", "zqm-knocker.test");
	let knock = Action {
		action_id: id,
		typ: "SUBS",
		issuer_tag: knocker,
		audience_tag: Some(CLUB),
		subject: Some(group),
		visibility: Some('S'),
		created_at: Timestamp::now(),
		..Default::default()
	};
	meta.create_action(club, &knock, Some(&format!("SUBS:{group}:{knocker}")))
		.await
		.unwrap();
	let pending = UpdateActionDataOptions { status: Patch::Value('C'), ..Default::default() };
	meta.update_action_data(club, id, &pending).await.unwrap();

	let mut got = Vec::new();
	for n in [
		"m-moderator@club.test",
		"m-leader@club.test",
		"m-contributor@club.test",
		"m-follower@club.test",
		"stranger@club.test",
		"sharelink-r@club",
	] {
		let (st, b) =
			send_as(fx, n, Method::GET, "/api/me/summary".into(), serde_json::Value::Null).await;
		got.push((n, ops::status_class(st), b["data"]["knocks"].as_i64()));
	}
	meta.delete_action(club, id).await.unwrap();
	meta.delete_action(club, mod_id).await.unwrap();

	for (n, class, knocks) in got {
		match n {
			"m-moderator@club.test" | "m-leader@club.test" => {
				assert!(knocks.is_some_and(|k| k >= 1), "{n} misses the knock: {knocks:?}");
			}
			"sharelink-r@club" => assert_eq!(class, Actual::Deny, "{n} reads the summary"),
			_ => assert_eq!(knocks, Some(0), "{n} sees a knock it cannot answer"),
		}
	}
}

/// `activity.feed` in `GET /api/me/summary` counts a foreign POST received after the `since`
/// watermark, with `latestAt`; a watermark after it counts nothing. `received_at` is the
/// insert time, so the watermarks are relative to now and the count is a delta.
#[tokio::test]
async fn me_summary_feed_activity() {
	use cloudillo::types::{ApiTime, Timestamp};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let summary = async |since: i64| {
		let uri = format!("/api/me/summary?since=feed:{}", ApiTime(since).to_iso_string());
		let (st, b) = send_as(fx, "owner@alice", Method::GET, uri, serde_json::Value::Null).await;
		assert!(st.is_success(), "summary since {since}: {st} {b}");
		b["data"]["activity"]["feed"].clone()
	};
	let now = Timestamp::now().0;
	let base = summary(now - 1).await["count"].as_i64().unwrap_or(0);
	let id = "a1~zqm-summary-feed";
	seed_row(fx, alice, &row(id, "POST", "zqm-summary-poster.test"), None).await;
	let before = summary(now - 1).await;
	let after = summary(now + 3600).await;
	fx.app.meta_adapter.delete_action(alice, id).await.unwrap();

	assert_eq!(before["count"].as_i64(), Some((base + 1).min(99)), "post missed: {before}");
	assert!(before["latestAt"].is_string(), "no latestAt: {before}");
	assert_eq!(after["count"].as_i64(), Some(0), "post after its watermark: {after}");
	assert!(after.get("latestAt").is_none(), "latestAt with no rows: {after}");
}

/// `connRequests` in `GET /api/me/summary` splits pending CONNs to the community by issuer
/// type: a person's is a member request (moderator and up), a community's a partner request
/// (leader only). Counted as deltas over the fixture's own pending CONNs.
#[tokio::test]
async fn me_summary_conn_requests() {
	use cloudillo::meta_adapter::{Action, ProfileType, UpdateActionDataOptions};
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let meta = &fx.app.meta_adapter;
	let reqs = async || {
		let mut got = Vec::new();
		for n in ["m-leader@club.test", "m-moderator@club.test"] {
			let uri = "/api/me/summary".to_string();
			let (st, b) = send_as(fx, n, Method::GET, uri, serde_json::Value::Null).await;
			assert!(st.is_success(), "{n} summary: {st} {b}");
			got.push(b["data"]["connRequests"].clone());
		}
		got
	};
	let base = reqs().await;

	let seeded = [
		("a1~zqm-summary-conn-p", "zqm-summary-person.test", ProfileType::Person),
		("a1~zqm-summary-conn-c", "zqm-summary-comm.test", ProfileType::Community),
	];
	for (id, tag, typ) in seeded {
		meta.upsert_profile(club, tag, &crate::fixture::prof(typ)).await.unwrap();
		let conn = Action {
			action_id: id,
			typ: "CONN",
			issuer_tag: tag,
			audience_tag: Some(CLUB),
			created_at: Timestamp::now(),
			..Default::default()
		};
		meta.create_action(club, &conn, Some(&format!("CONN:{tag}:{CLUB}")))
			.await
			.unwrap();
		let pending = UpdateActionDataOptions { status: Patch::Value('C'), ..Default::default() };
		meta.update_action_data(club, id, &pending).await.unwrap();
	}
	let got = reqs().await;
	for (id, _, _) in seeded {
		meta.delete_action(club, id).await.unwrap();
	}

	let delta =
		|i: usize, k: &str| got[i][k].as_i64().map(|n| n - base[i][k].as_i64().unwrap_or(0));
	assert_eq!(delta(0, "members"), Some(1), "leader members: {:?} -> {:?}", base[0], got[0]);
	assert_eq!(delta(0, "partners"), Some(1), "leader partners: {:?} -> {:?}", base[0], got[0]);
	assert_eq!(delta(1, "members"), Some(1), "moderator members: {:?} -> {:?}", base[1], got[1]);
	assert!(got[1].get("partners").is_none(), "moderator sees partner requests: {}", got[1]);
}

/// `POST /api/actions` as the subject `name`, on its host.
async fn post_action_as(
	fx: &Fixture,
	name: &str,
	body: &serde_json::Value,
) -> (StatusCode, serde_json::Value) {
	let s = fx.subject(name);
	let r = req(&s.host, Method::POST, "/api/actions", bearer(s), Body::from(body.to_string()));
	call(&fx.api, r).await
}

/// PRES on a community group: one membership rule for a local hint and an inbound one
/// (`pres::may_signal`). The community's leader holds no SUBS on the group, so their typing
/// hint is refused, however high their community role; the CONV's issuer is admitted (MG-609).
#[tokio::test]
async fn pres_needs_group_membership() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let conv = "a1~zqm-pm-conv";
	let group = cloudillo::meta_adapter::Action {
		content: Some(r#"{"name":"zqm","join":"role"}"#),
		visibility: Some('S'),
		x: Some(serde_json::json!({ "createdBy": "m-leader.test" })),
		..row(conv, "CONV", CLUB)
	};
	seed_row(fx, fx.tenants.club.tn_id, &group, None).await;
	let typing = serde_json::json!({ "type": "PRES", "subType": "TYPING", "subject": conv });
	for (who, ok) in [("m-leader@club.test", false), ("owner@club", true)] {
		let (st, b) = post_action_as(fx, who, &typing).await;
		assert_eq!(st.is_success(), ok, "MG-609: {who} PRES:TYPING → {st} {b}");
	}
}

/// `requires_subscription` (MSG): a message under a remote CONV needs the tenant's own SUBS on
/// it (AC-89 refused before, AC-90 admitted after; `task.rs` outbound `requires_subscription`).
#[tokio::test]
async fn outbound_requires_subscription() {
	use cloudillo::meta_adapter::Action;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let conv = "a1~zqm-rs-conv";
	let c = Action { audience_tag: Some(ALICE), ..row(conv, "CONV", "connected.test") };
	seed_row(fx, alice, &c, None).await;
	let msg = serde_json::json!({ "type": "MSG", "content": "zqm", "parentId": conv });
	let (st, b) = post_action_as(fx, "owner@alice", &msg).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "AC-89: a MSG with no subscription: {b}");
	let subs = Action {
		subject: Some(conv),
		audience_tag: Some("connected.test"),
		..row("a1~zqm-rs-subs", "SUBS", ALICE)
	};
	seed_row(fx, alice, &subs, Some(&format!("SUBS:{conv}:{ALICE}"))).await;
	let (st, b) = post_action_as(fx, "owner@alice", &msg).await;
	assert!(st.is_success(), "AC-90: a MSG under a subscribed CONV: {st} {b}");
}

/// Capability flags: a lowercase `c` disables comments on the parent, `r` reactions on the
/// subject (`helpers::is_capability_enabled`); a flag-free post takes both (AC-91..94).
#[tokio::test]
async fn outbound_flag_gates() {
	use cloudillo::meta_adapter::Action;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let (no_c, no_r, free) = ("a1~zqm-fg-c", "a1~zqm-fg-r", "a1~zqm-fg-free");
	for (id, flags) in [(no_c, Some("c")), (no_r, Some("r")), (free, None)] {
		seed_row(fx, alice, &Action { flags, ..row(id, "POST", "connected.test") }, None).await;
	}
	let cmnt = |p: &str| serde_json::json!({ "type": "CMNT", "content": "zqm", "parentId": p });
	let react = |s: &str| serde_json::json!({ "type": "REACT:LIKE", "subject": s });
	for (id, body, allowed) in [
		("AC-91", cmnt(no_c), false),
		("AC-92", react(no_r), false),
		("AC-93", cmnt(free), true),
		("AC-94", react(free), true),
	] {
		let (st, b) = post_action_as(fx, "owner@alice", &body).await;
		if allowed {
			assert!(st.is_success(), "{id} {body}: {st} {b}");
		} else {
			assert_eq!(st, StatusCode::BAD_REQUEST, "{id} {body}: {b}");
		}
	}
}

/// On the invitee's node, an INVT:DEL clears the invitation's notification only when issued by
/// the invitation's issuer or by the community itself: a third party's signed DEL leaves it.
#[tokio::test]
async fn forged_invt_del_keeps_the_invitation_notification() {
	use cloudillo::meta_adapter::{ListNotificationOptions, NewNotification};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let community = connected_remote(fx, "zqm-invt-del-comm").await;
	let forger = connected_remote(fx, "zqm-invt-del-forger").await;
	let subject = format!("@{}", community.id_tag);
	let id = "a1~zqm-invt-del-notif";
	let mut i = row(id, "INVT", &community.id_tag);
	i.subject = Some(&subject);
	i.audience_tag = Some(ALICE);
	meta.create_action(alice, &i, Some(&format!("INVT:{subject}:{ALICE}")))
		.await
		.unwrap();
	let c = cloudillo::meta_adapter::UpdateActionDataOptions {
		status: Patch::Value('C'),
		..Default::default()
	};
	meta.update_action_data(alice, id, &c).await.unwrap();
	let n = NewNotification {
		kind: "action.INVT".into(),
		ref_: Some(id.into()),
		actor: Some(community.id_tag.as_str().into()),
		for_role: None,
		data: serde_json::json!({ "subject": subject }),
		group_key: None,
	};
	meta.upsert_notification(alice, &n).await.unwrap();
	let revoked = async || {
		let opts = ListNotificationOptions {
			kind_prefix: Some("action.INVT".into()),
			archived: Some(true),
			limit: Some(1000),
			..Default::default()
		};
		let rows = meta.list_notifications(alice, &opts).await.unwrap();
		rows.iter().any(|n| n.ref_.as_deref() == Some(id) && n.data["revoked"] == true)
	};
	let del = |by: &fixture::RemoteId| cloudillo::auth_adapter::ActionToken {
		iss: by.id_tag.as_str().into(),
		k: by.key_id.as_str().into(),
		t: "INVT:DEL".into(),
		sub: Some(subject.as_str().into()),
		aud: Some(ALICE.into()),
		iat: cloudillo::types::Timestamp::now(),
		..Default::default()
	};

	// Accepted or refused at the inbox, the forged DEL must not reach the notification.
	inbox_sync(fx, &forger, &del(&forger)).await;
	assert!(!revoked().await, "a third party's INVT:DEL revoked the notification");
	let (st, _) = inbox_sync(fx, &community, &del(&community)).await;
	assert!(st.is_success(), "the community's INVT:DEL: {st}");
	assert!(revoked().await, "the community's INVT:DEL left the notification");
}

/// A community invitation is revoked by a moderator or by its original inviter, even one
/// since demoted (`invt.rs` `community_revoke_allowed`): the inviter on record is the INVT's
/// issuer, so the seeded row is one `m-contributor.test` issued. Another contributor (`hatted`,
/// mapped to contributor) may not (AC-108, 109).
#[tokio::test]
async fn invt_del_by_original_inviter() {
	use cloudillo::meta_adapter::Action;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let invitee = "zqm-invitee-del.test";
	let mut f = prof(ProfileType::Person);
	f.following = Patch::Value(true);
	f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	fx.app.meta_adapter.upsert_profile(club, invitee, &f).await.unwrap();
	let subject = format!("@{CLUB}");
	let invt = Action {
		subject: Some(subject.as_str()),
		audience_tag: Some(invitee),
		..row("a1~zqm-invt-del", "INVT", "m-contributor.test")
	};
	seed_row(fx, club, &invt, None).await;
	let del = serde_json::json!({ "type": "INVT:DEL", "subject": subject, "audienceTag": invitee });
	let (st, b) = post_action_as(fx, "hatted@club", &del).await;
	assert_eq!(ops::status_class(st), Actual::Deny, "AC-108: a non-inviter revokes: {st} {b}");
	let (st, b) = post_action_as(fx, "m-contributor@club.test", &del).await;
	assert!(st.is_success(), "AC-109: the original inviter revokes: {st} {b}");
}

/// AC-121: a draft's final shape passes every create gate again on publish, and on PATCH once
/// scheduled (its `DraftPublishTask` runs with no acting user), so its subtype stays editable.
/// Only the draft's issuer edits it, and a draft is issued as the tenant, so the tenant account
/// is the one caller that reaches those checks; a member's PATCH of a community draft is refused.
/// The outbound checks `create_action_as` runs on top (REPOST rules, subscription, flags, hat)
/// re-run on a draft too (AC-318, `gate_draft`).
#[tokio::test]
async fn draft_is_regated_on_publish() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let target = "zqm-freeze-target.test";
	let mut f = prof(ProfileType::Person);
	f.following = Patch::Value(true);
	f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	f.roles = Patch::Value(Some(vec!["contributor".into()]));
	fx.app.meta_adapter.upsert_profile(club, target, &f).await.unwrap();
	let draft = |n: &'static str, mut body: serde_json::Value| async move {
		body["draft"] = serde_json::json!(true);
		let (st, b) = post_action_as(fx, n, &body).await;
		assert!(st.is_success(), "{n} drafts {body}: {st} {b}");
		find_str(&b, "id").expect("draft id")
	};
	let send = |n: &str, m: Method, uri: String, v: serde_json::Value| {
		call(&fx.api, req(CLUB, m, &uri, bearer(fx.subject(n)), Body::from(v.to_string())))
	};
	// (status, subtype) of a row; the subtype may be stored embedded in `type`.
	let row_of = |id: String| async move {
		let a = fx.app.meta_adapter.get_action(club, &id).await.unwrap().expect("draft");
		let typ = a.typ.split_once(':').map(|(_, sub)| sub.to_owned());
		(a.status.map(String::from), a.sub_typ.map(String::from).or(typ))
	};
	let conn_del = serde_json::json!({ "type": "CONN:DEL", "audienceTag": target });
	let post = serde_json::json!({ "type": "POST", "subType": "TEXT", "content": "zqm regate" });
	let later = || {
		let at = cloudillo::types::Timestamp::from_now(86400).to_iso_string();
		serde_json::json!({ "publishAt": at })
	};

	let n = "m-moderator@club.test";
	let id = draft(n, conn_del.clone()).await;
	let patch = serde_json::json!({ "subType": "UPD" });
	let (st, b) = send(n, Method::PATCH, format!("/api/actions/{id}"), patch).await;
	assert!(st.is_client_error(), "{n} PATCHes the draft it posted: {st} {b}");

	let n = "owner@club";
	// Auto-save drafted TEXT, then an image was attached: the subtype follows, publish re-gates.
	seed_blob(fx, club, "regate-img", "zqm-regate-img", None, None, None).await;
	let img = "f1~zqm-regate-img";
	let id = draft(n, post.clone()).await;
	let uri = format!("/api/actions/{id}");
	let patch = serde_json::json!({ "subType": "IMG", "attachments": [img] });
	let (st, b) = send(n, Method::PATCH, uri, patch).await;
	assert!(st.is_success(), "{n} re-subtypes its TEXT draft to IMG: {st} {b}");
	let (st, b) =
		send(n, Method::POST, format!("/api/actions/{id}/publish"), serde_json::json!({})).await;
	assert!(st.is_success(), "{n} publishes its IMG draft: {st} {b}");
	assert_eq!(row_of(id).await.1.as_deref(), Some("IMG"), "published subtype");

	// Publish re-runs the shape check: an IMG draft whose attachment was PATCHed away would
	// sign a token every peer refuses.
	let body = serde_json::json!({ "type": "POST", "subType": "IMG", "attachments": [img] });
	let id = draft(n, body).await;
	let uri = format!("/api/actions/{id}");
	let (st, b) = send(n, Method::PATCH, uri, serde_json::json!({ "attachments": [] })).await;
	assert!(st.is_success(), "{n} drops the attachment of its IMG draft: {st} {b}");
	let (st, b) =
		send(n, Method::POST, format!("/api/actions/{id}/publish"), serde_json::json!({})).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "{n} publishes an IMG draft with no attachment: {b}");

	// A subtype embedded in `type` cannot be contradicted.
	let invt_del = serde_json::json!({ "type": "INVT:DEL", "subject": format!("@{CLUB}"),
		"audienceTag": target });
	for (body, to) in [(conn_del, "UPD"), (invt_del, "")] {
		let id = draft(n, body).await;
		let uri = format!("/api/actions/{id}");
		let (st, b) =
			send(n, Method::PATCH, uri.clone(), serde_json::json!({ "subType": to })).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "{n} re-subtypes its DEL draft to {to:?}: {b}");
		assert_eq!(row_of(id.clone()).await.1.as_deref(), Some("DEL"), "the subtype changed");
		let (st, b) =
			send(n, Method::PATCH, uri.clone(), serde_json::json!({ "subType": "DEL" })).await;
		assert!(st.is_success(), "{n} re-sends its own subtype: {st} {b}");
		// A null publishAt would store a NULL created_at and break every read of the draft.
		let (st, b) = send(n, Method::PATCH, uri, serde_json::json!({ "publishAt": null })).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "{n} clears publishAt: {b}");
		assert!(row_of(id).await.1.is_some(), "the draft no longer reads");
	}

	// A draft re-subtyped to something `post_action` refuses is refused at publish too.
	let id = draft(n, post.clone()).await;
	let uri = format!("/api/actions/{id}");
	let (st, b) = send(n, Method::PATCH, uri, serde_json::json!({ "subType": "ZQM" })).await;
	assert!(st.is_success(), "{n} re-subtypes its draft while unscheduled: {st} {b}");
	for body in [serde_json::json!({}), later()] {
		let (st, b) = send(n, Method::POST, format!("/api/actions/{id}/publish"), body).await;
		assert!(st.is_client_error(), "{n} publishes an unknown subtype: {st} {b}");
		assert_eq!(row_of(id.clone()).await.0.as_deref(), Some("R"), "no longer a draft");
	}

	// Once scheduled, the PATCH itself is the last gate before the task signs it.
	let id = draft(n, post.clone()).await;
	let (st, b) = send(n, Method::POST, format!("/api/actions/{id}/publish"), later()).await;
	assert!(st.is_success(), "{n} schedules its draft: {st} {b}");
	let uri = format!("/api/actions/{id}");
	let (st, b) =
		send(n, Method::PATCH, uri.clone(), serde_json::json!({ "subType": "ZQM" })).await;
	assert!(st.is_client_error(), "{n} re-subtypes its scheduled draft: {st} {b}");
	let (status, sub) = row_of(id.clone()).await;
	assert_eq!((status.as_deref(), sub.as_deref()), (Some("S"), Some("TEXT")), "the row changed");

	// A member below the issuer cannot PATCH the tenant's scheduled draft.
	let member = "m-contributor@club.test";
	let (st, b) =
		send(member, Method::PATCH, uri.clone(), serde_json::json!({ "content": "zqm hijack" }))
			.await;
	assert!(st.is_client_error(), "{member} PATCHes the tenant's scheduled draft: {st} {b}");

	// An accepted PATCH re-enqueues the task with the gated shape: the task signs what it
	// carries, never a re-read of the row.
	let edited = "zqm regate edited";
	let (st, b) =
		send(n, Method::PATCH, uri.clone(), serde_json::json!({ "content": edited })).await;
	assert!(st.is_success(), "{n} edits its scheduled draft: {st} {b}");
	let a_id = id.trim_start_matches('@');
	let key = format!("draft:{club},{a_id}");
	let task = fx.app.meta_adapter.find_task_by_key(&key).await.unwrap().expect("draft task");
	assert!(task.input.contains(edited), "the queued task lost the edit: {}", task.input);

	// Two concurrent autosaves of different fields run one after the other (the draft lock):
	// both land, and the queued task carries both.
	let (first, second) = tokio::join!(
		send(n, Method::PATCH, uri.clone(), serde_json::json!({ "content": "zqm join content" })),
		send(
			n,
			Method::PATCH,
			uri.clone(),
			serde_json::json!({ "extra": { "zqm": "zqm join x" } })
		),
	);
	assert!(
		first.0.is_success() && second.0.is_success(),
		"concurrent PATCHes: {first:?} {second:?}"
	);
	let task = fx.app.meta_adapter.find_task_by_key(&key).await.unwrap().expect("draft task");
	for edit in ["zqm join content", "zqm join x"] {
		assert!(task.input.contains(edit), "the queued task lost {edit}: {}", task.input);
	}

	// AC-318: the outbound checks of `create_action_as` re-run on a draft too. A REPOST draft of a
	// post made non-public since: a scheduled one is refused at PATCH, an unscheduled one at
	// publish (and stays a draft).
	let original = "a1~zqm-regate-rp-orig";
	let orig = cloudillo::meta_adapter::Action {
		visibility: Some('P'),
		content: Some(r#""zqm public original""#),
		..row(original, "POST", "zqm-rp-author.test")
	};
	seed_row(fx, club, &orig, None).await;
	let rp = serde_json::json!({ "type": "REPOST", "subject": original, "audienceTag": CLUB });
	let scheduled = draft(n, rp.clone()).await;
	let (st, b) = send(n, Method::POST, format!("/api/actions/{scheduled}/publish"), later()).await;
	assert!(st.is_success(), "AC-318: {n} schedules its REPOST draft: {st} {b}");
	let unscheduled = draft(n, rp).await;
	let private = cloudillo_types::meta_adapter::UpdateActionDataOptions {
		visibility: Patch::Value('F'),
		..Default::default()
	};
	fx.app.meta_adapter.update_action_data(club, original, &private).await.unwrap();
	let x = serde_json::json!({ "extra": { "zqm": 1 } });
	let (st, b) = send(n, Method::PATCH, format!("/api/actions/{scheduled}"), x.clone()).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "AC-318: PATCH of a scheduled non-public REPOST: {b}");
	let (st, b) = send(n, Method::PATCH, format!("/api/actions/{unscheduled}"), x).await;
	assert!(st.is_success(), "AC-318: PATCH of an unscheduled draft is not gated: {st} {b}");
	let uri_p = format!("/api/actions/{unscheduled}/publish");
	let (st, b) = send(n, Method::POST, uri_p, serde_json::json!({})).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "AC-318: publish of a non-public REPOST: {b}");
	assert_eq!(row_of(unscheduled).await.0.as_deref(), Some("R"), "no longer a draft");
	fx.app.meta_adapter.delete_action(club, original).await.ok();

	// A scheduled row whose shape no longer passes (an edit that raced the publish) goes back
	// to 'R' when re-publish refuses it, so its queued task no-ops.
	let id = draft(n, post).await;
	let (st, b) = send(n, Method::POST, format!("/api/actions/{id}/publish"), later()).await;
	assert!(st.is_success(), "{n} schedules its draft: {st} {b}");
	let raced = cloudillo_types::meta_adapter::UpdateActionDataOptions {
		sub_typ: Patch::Value("ZQM".into()),
		..Default::default()
	};
	fx.app.meta_adapter.update_action_data(club, &id, &raced).await.unwrap();
	let (st, b) = send(n, Method::POST, format!("/api/actions/{id}/publish"), later()).await;
	assert!(st.is_client_error(), "{n} re-publishes a scheduled unknown subtype: {st} {b}");
	assert_eq!(row_of(id).await.0.as_deref(), Some("R"), "still scheduled");

	// A scoped `apkg:publish` key carries alice's id_tag, so it passes the issuer check: the
	// gate on the scheduled PATCH is what refuses it.
	let send_a = |who: &str, method: Method, uri: String, v: serde_json::Value| {
		call(&fx.api, req(ALICE, method, &uri, bearer(fx.subject(who)), Body::from(v.to_string())))
	};
	let owner = "owner@alice";
	let body = serde_json::json!({ "type": "POST", "subType": "TEXT", "content": "zqm apkg",
		"draft": true });
	let (st, b) = send_a(owner, Method::POST, "/api/actions".into(), body).await;
	assert!(st.is_success(), "{owner} drafts: {st} {b}");
	let id = find_str(&b, "id").expect("draft id");
	let (st, b) = send_a(owner, Method::POST, format!("/api/actions/{id}/publish"), later()).await;
	assert!(st.is_success(), "{owner} schedules its draft: {st} {b}");
	let apkg = "apkg-publish@alice";
	let patch = serde_json::json!({ "content": "zqm apkg hijack" });
	let (st, b) = send_a(apkg, Method::PATCH, format!("/api/actions/{id}"), patch).await;
	assert!(st.is_client_error(), "{apkg} PATCHes a scheduled POST draft: {st} {b}");
	// Credentials that carry alice's id_tag without being alice are refused too, and the queued
	// task keeps the shape the owner scheduled.
	for who in ["sharelink-w@alice", "idp-mgmt@alice"] {
		let patch = serde_json::json!({ "content": "zqm apkg hijack" });
		let (st, b) = send_a(who, Method::PATCH, format!("/api/actions/{id}"), patch).await;
		assert!(st.is_client_error(), "{who} PATCHes a scheduled POST draft: {st} {b}");
	}
	let key = format!("draft:{},{}", fx.tenants.alice.tn_id, id.trim_start_matches('@'));
	let task = fx.app.meta_adapter.find_task_by_key(&key).await.unwrap().expect("draft task");
	assert!(!task.input.contains("hijack"), "the queued task took a hijack: {}", task.input);
}

/// The listed level of `file_id` on alice for `s` (`GET /api/files?contentId=`): `None` = unlisted.
async fn listed_level(fx: &Fixture, s: &subjects::Subject, file_id: &str) -> Option<String> {
	let uri = format!("/api/files?contentId={file_id}");
	let (st, b) = call(&fx.api, req(&s.host, Method::GET, &uri, bearer(s), Body::empty())).await;
	assert!(st.is_success(), "list {uri}: {st} {b}");
	b["data"]
		.as_array()?
		.iter()
		.find(|r| r["contentId"] == file_id)
		.map(|r| r["accessLevel"].as_str().unwrap_or("none").to_owned())
}

/// A mirrored document's list badge follows the live FSHR grant: accepted at WRITE it lists at
/// Write (FC-144); once the upstream sends `FSHR:DEL` the grant is gone (FC-145: the tenant still
/// reads its own record's metadata, at no level — `file_access::admitted` keeps a `None` entry for
/// record ownership) and the cached badge no longer claims Write (FC-146, `fshr.rs` `on_receive`
/// clears it). A forged `FSHR:DEL` from a peer that is not the upstream leaves it (FC-165).
#[tokio::test]
async fn mirror_badge_follows_the_live_grant() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = fx.subject("owner@alice");
	let up = connected_remote(fx, "zqm-fshr-badge").await;
	let shared = "f1~zqm-fshr-badge";
	let mut t = fshr_token(&up, "WRITE", shared);
	t.c = Some(serde_json::json!({
		"contentType": "cloudillo/quillo", "fileName": "zqm-fshr-badge", "fileTp": "CRDT"
	}));
	let (st, action_id) = inbox_sync(fx, &up, &t).await;
	assert!(st.is_success(), "FSHR delivery: {st}");
	let uri = format!("/api/actions/{action_id}/accept");
	let (st, b) = call(&fx.api, req(ALICE, Method::POST, &uri, bearer(owner), Body::empty())).await;
	assert!(st.is_success(), "accept: {st} {b}");
	let before = listed_level(fx, owner, shared).await;
	let write = |l: &Option<String>| {
		l.as_deref().and_then(cloudillo::types::AccessLevel::from_str_name)
			== Some(cloudillo::types::AccessLevel::Write)
	};
	assert!(write(&before), "FC-144: listed at {before:?}");

	// FC-165: a connected peer that is not the upstream revokes nothing.
	let forger = connected_remote(fx, "zqm-fshr-badge-forger").await;
	let mut del = fshr_token(&forger, "DEL", shared);
	del.c = None;
	let (st, _) = inbox_sync(fx, &forger, &del).await;
	let kept = listed_level(fx, owner, shared).await;
	assert!(write(&kept), "FC-165: a forged FSHR:DEL ({st}) moved the badge to {kept:?}");

	let mut del = fshr_token(&up, "DEL", shared);
	del.c = None;
	let (st, _) = inbox_sync(fx, &up, &del).await;
	assert!(st.is_success(), "FSHR:DEL delivery: {st}");
	let uri = format!("/api/files/{shared}/metadata");
	let (st, b) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(owner), Body::empty())).await;
	let level = b["data"]["accessLevel"].as_str();
	assert!(st.is_success() && level.is_none(), "FC-145: metadata after FSHR:DEL: {st} {b}");
	// The live grant is gone, so the row lists at no level rather than the cached Write.
	let after = listed_level(fx, owner, shared).await;
	assert_eq!(after.as_deref(), Some("none"), "FC-146: listed at {after:?} after FSHR:DEL");
}

/// Create a file on alice as its owner (`POST /api/files`): its `id` (entry id).
async fn owner_creates(fx: &Fixture, tp: &str, name: &str, parent: Option<&str>) -> String {
	let v = serde_json::json!({
		"fileType": tp, "contentType": "cloudillo/quillo", "fileName": name, "parentId": parent,
	});
	let owner = fx.subject("owner@alice");
	let r = req(ALICE, Method::POST, "/api/files", bearer(owner), Body::from(v.to_string()));
	let (st, body) = call(&fx.api, r).await;
	assert!(st.is_success(), "create {name}: {st} {body}");
	find_str(&body, "id").expect("id")
}

/// A recursive listing under a user share reaches a subfolder whose own grant to the caller has
/// lapsed: the expired grant is skipped, so the file there reads at the folder's grant (FC-250);
/// a stranger lists nothing of it (FC-251).
// The handler also drops any recursive row resolving to `None`; no fixture state reaches that
// (an expired grant never stops the walk), so these rows pin the outcome, not the drop.
#[tokio::test]
async fn recursive_listing_below_a_lapsed_grant() {
	use cloudillo::meta_adapter::CreateShareEntry;
	use cloudillo::types::{AccessLevel, Timestamp};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let outer = owner_creates(fx, "FLDR", "zqm-lapse-outer", None).await;
	let sub = owner_creates(fx, "FLDR", "zqm-lapse-sub", Some(&outer)).await;
	let file = owner_creates(fx, "CRDT", "zqm-lapse-file", Some(&sub)).await;
	let who = "g-comment@alice.test";
	share_to(fx, alice, ALICE, outer.clone(), id_tag_of(fx, who), 'R').await;
	let sh = CreateShareEntry {
		subject_type: 'U',
		subject_id: id_tag_of(fx, who),
		permission: 'W',
		expires_at: Some(Timestamp::from_now(-3600)),
	};
	fx.app
		.meta_adapter
		.create_share_entry(alice, 'F', &sub, ALICE, &sh)
		.await
		.unwrap();
	let uri = format!("/api/files?parentId={outer}&recursive=true&limit=100");
	let row = |b: &serde_json::Value| {
		b["data"]
			.as_array()
			.and_then(|a| a.iter().find(|r| r["id"] == file.as_str()).cloned())
	};
	let (st, b) = send_as(fx, who, Method::GET, uri.clone(), serde_json::Value::Null).await;
	let level =
		row(&b).and_then(|r| r["accessLevel"].as_str().and_then(AccessLevel::from_str_name));
	assert!(st.is_success() && level == Some(AccessLevel::Read), "FC-250: {st} {b}");
	let (st, b) =
		send_as(fx, "stranger@alice.test", Method::GET, uri, serde_json::Value::Null).await;
	assert!(st.is_success() && row(&b).is_none(), "FC-251: {st} {b}");
}

/// `/access`'s audience and the `access=` list filter state the same rules twice (Rust and
/// SQL): every fixture object the owner's `/access` reports lists under the matching filter
/// (FC-252).
#[tokio::test]
async fn access_filter_agrees_with_access_endpoint() {
	use crate::objects::file_id;
	use cloudillo_core::abac::VisibilityLevel as V;
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	// Exhaustive: a new variant fails to compile until it gets a fixture and a
	// `push_access_filter` case (adapters/meta-adapter-sqlite/src/file.rs).
	let fixture = |v: V| match v {
		V::Public => "tenant-blob-p-active",
		V::Verified => "tenant-blob-v-active",
		V::Follower => "tenant-blob-f-active",
		V::Connected => "tenant-blob-c-active",
		V::Subscribed => "tenant-blob-s-active",
		V::Direct => "tenant-blob-d-active",
	};
	let levels = [V::Public, V::Verified, V::Follower, V::Connected, V::Subscribed, V::Direct];
	let objects = levels.map(|v| (ALICE, fixture(v))).into_iter().chain([
		(ALICE, "folderchild-blob-d-active"),
		(CLUB, "tenant-blob-d-active"),
		(CLUB, "cur-chan-open-contrib-file"),
	]);
	for (host, name) in objects {
		let owner = if host == ALICE { "owner@alice" } else { "owner@club" };
		let id = file_id(host, name);
		let uri = format!("/api/files/{id}/access");
		let (st, b) = send_as(fx, owner, Method::GET, uri, serde_json::Value::Null).await;
		assert!(st.is_success(), "FC-252 {name}@{host}: {st} {b}");
		let d = &b["data"];
		// `access=` counts grants and links on the entry itself, never inherited ones.
		let direct = |k: &str| {
			let items = if k == "links" { &d[k]["items"] } else { &d[k] };
			items
				.as_array()
				.is_some_and(|a| a.iter().any(|x| x.get("inheritedFrom").is_none()))
		};
		let filter = match d["audience"]["kind"].as_str().unwrap_or_default() {
			"owner" if direct("people") => "people",
			"owner" if direct("links") => "link",
			"owner" => "private",
			"members" | "room" => "audience",
			"public" => "public",
			"verified" | "followers" | "connected" | "subscribed" => "network",
			other => panic!("FC-252 {name}@{host}: unmapped audience {other}: {b}"),
		};
		let uri = format!("/api/files?contentId={id}&access={filter}");
		let (st, l) = send_as(fx, owner, Method::GET, uri, serde_json::Value::Null).await;
		let listed = l["data"].as_array().is_some_and(|a| !a.is_empty());
		assert!(st.is_success() && listed, "FC-252 {name}@{host}: not under {filter}: {b} {l}");
	}
}

/// A folder link on a folder nested under another: a `contentId` batch keeps only the subtree's
/// ids (FC-149, 150), breadcrumbs stop at the share root (FC-151), the share root's own parent
/// stays unnamed (FC-152), a grandchild reads at the link's level (FC-153), and a recursive
/// listing of the share root returns its whole subtree but nothing beside it (FC-172).
#[tokio::test]
async fn folder_scope_listing_edges() {
	use cloudillo::types::AccessLevel;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let outer = owner_creates(fx, "FLDR", "zqm-fs-outer", None).await;
	let shared = owner_creates(fx, "FLDR", "zqm-fs-shared", Some(&outer)).await;
	let child = owner_creates(fx, "CRDT", "zqm-fs-child", Some(&shared)).await;
	let sub = owner_creates(fx, "FLDR", "zqm-fs-sub", Some(&shared)).await;
	let grand = owner_creates(fx, "CRDT", "zqm-fs-grand", Some(&sub)).await;
	let outside = owner_creates(fx, "CRDT", "zqm-fs-outside", Some(&outer)).await;
	let tok = link_token(fx, alice, ALICE, "zqref-alice-fs", &shared, 'R').await;
	let get = |uri: String| {
		let tok = tok.clone();
		async move { call(&fx.api, req(ALICE, Method::GET, &uri, Some(&tok), Body::empty())).await }
	};
	let rows = |b: &serde_json::Value| b["data"].as_array().cloned().unwrap_or_default();
	let entries = |b: &serde_json::Value| -> Vec<String> {
		rows(b).iter().filter_map(|r| r["id"].as_str().map(str::to_owned)).collect()
	};

	let (st, b) = get(format!("/api/files?contentId={child},{outside}")).await;
	assert!(st.is_success(), "FC-149: {st} {b}");
	assert_eq!(entries(&b), vec![child.clone()], "FC-149: a mixed batch keeps the subtree only");
	let (st, b) = get(format!("/api/files?contentId={outside}")).await;
	assert!(st.is_success() && entries(&b).is_empty(), "FC-150: {st} {b}");
	let (_, b) = get(format!("/api/files?contentId={child}&include=path")).await;
	let path = rows(&b).first().map(|r| r["path"].clone()).unwrap_or_default();
	let ids: Vec<&str> = path
		.as_array()
		.map(|a| a.iter().filter_map(|s| s["id"].as_str()).collect())
		.unwrap_or_default();
	assert_eq!(ids, vec![shared.as_str()], "FC-151: breadcrumbs past the share root: {b}");
	let (_, b) = get(format!("/api/files?contentId={shared}&include=parent")).await;
	let row = rows(&b).first().cloned().unwrap_or_default();
	assert_eq!(row["id"], shared.as_str(), "FC-152: the share root is listed: {b}");
	assert!(row["parentName"].is_null(), "FC-152: the share root's parent is named: {b}");
	let (st, b) = get(format!("/api/files/{grand}/metadata")).await;
	let level = b["data"]["accessLevel"].as_str().and_then(AccessLevel::from_str_name);
	assert!(st.is_success() && level == Some(AccessLevel::Read), "FC-153: {st} {b}");
	let (st, b) = get(format!("/api/files?parentId={shared}&recursive=true&limit=100")).await;
	let mut got = entries(&b);
	got.sort();
	let mut want = vec![child.clone(), sub.clone(), grand.clone()];
	want.sort();
	assert!(st.is_success() && got == want, "FC-172: the subtree, and only it: {st} {b}");
}

/// A `W` folder link writes inside its folder: uploads into it and its subfolders, moves within
/// it (FC-155, 156, 159); never at the drive root, out of the tree, or through an `R` link
/// (FC-157, 160, 158). `file_access.rs` scope parent checks, `create_perm.rs`,
/// `management.rs` move target.
#[tokio::test]
async fn folder_link_writes() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let folder = owner_creates(fx, "FLDR", "zqm-fw-folder", None).await;
	let sub = owner_creates(fx, "FLDR", "zqm-fw-sub", Some(&folder)).await;
	let child = owner_creates(fx, "CRDT", "zqm-fw-child", Some(&folder)).await;
	let w = link_token(fx, alice, ALICE, "zqref-alice-fw-w", &folder, 'W').await;
	let r = link_token(fx, alice, ALICE, "zqref-alice-fw-r", &folder, 'R').await;
	let send = |tok: &str, m: Method, uri: String, body: String| {
		let r = req(ALICE, m, &uri, Some(tok), Body::from(body));
		async move { call(&fx.api, r).await }
	};
	let upload = |parent: Option<&str>| match parent {
		Some(p) => format!("/api/uploads/standard?name=zqm-fw.txt&parentId={p}"),
		None => "/api/uploads/standard?name=zqm-fw.txt".to_owned(),
	};
	for (id, tok, parent, allowed) in [
		("FC-155", &w, Some(folder.as_str()), true),
		("FC-156", &w, Some(sub.as_str()), true),
		("FC-157", &w, None, false),
		("FC-158", &r, Some(folder.as_str()), false),
	] {
		let (st, b) = send(tok, Method::POST, upload(parent), "zqm".into()).await;
		if allowed {
			assert!(st.is_success(), "{id}: upload: {st} {b}");
		} else {
			assert_eq!(ops::status_class(st), Actual::Deny, "{id}: upload: {st} {b}");
		}
	}
	let mv = |to: &str| serde_json::json!({ "parentId": to }).to_string();
	let uri = format!("/api/files/{child}");
	let (st, b) = send(&w, Method::PATCH, uri.clone(), mv("__root__")).await;
	assert_eq!(ops::status_class(st), Actual::Deny, "FC-160: moved out of the tree: {st} {b}");
	let (st, b) = send(&w, Method::PATCH, uri, mv(&sub)).await;
	assert!(st.is_success(), "FC-159: a move within the tree: {st} {b}");
}

/// A Subscribed INVT whose `subject` is a container reads by that container's active
/// subscribers (`action/filter.rs` `subscriber_container`): an active SUBS lists it (LV-200); a
/// stranger, a pending (`C`) SUBS and a `SUBS:DEL` do not (LV-201..203).
#[tokio::test]
async fn subject_bridge_and_subscriber_status() {
	use cloudillo::meta_adapter::{Action, UpdateActionDataOptions};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let conv = "a1~zqm-sb-conv";
	seed_row(fx, alice, &Action { visibility: Some('S'), ..row(conv, "CONV", ALICE) }, None).await;
	let invt = "a1~zqm-sb-invt";
	let i = Action {
		subject: Some(conv),
		audience_tag: Some("zqm-sb-invitee.test"),
		visibility: Some('S'),
		..row(invt, "INVT", ALICE)
	};
	seed_row(fx, alice, &i, None).await;
	for (holder, sub_typ, status) in [
		("subscriber.test", None, 'A'),
		("direct.test", None, 'C'),
		("follower.test", Some("DEL"), 'A'),
	] {
		let id = format!("a1~zqm-sb-subs-{holder}");
		let s = Action {
			sub_typ,
			subject: Some(conv),
			audience_tag: Some(ALICE),
			x: Some(serde_json::json!({ "role": "member" })),
			..row(&id, "SUBS", holder)
		};
		meta.create_action(alice, &s, Some(&format!("SUBS:{conv}:{holder}")))
			.await
			.unwrap();
		let opts = UpdateActionDataOptions { status: Patch::Value(status), ..Default::default() };
		meta.update_action_data(alice, &id, &opts).await.unwrap();
	}
	for (id, who, want) in [
		("LV-200", "subscriber@alice.test", true),
		("LV-201", "stranger@alice.test", false),
		("LV-202", "direct@alice.test", false),
		("LV-203", "follower@alice.test", false),
	] {
		let s = fx.subject(who);
		let rows = ops::list_paged(fx, s, &format!("/api/actions?actionId={invt}&"), "id")
			.await
			.unwrap_or_default();
		assert_eq!(rows.contains_key(invt), want, "{id}: {who} lists the INVT");
	}
}

/// A Subscribed action admits its audience (`abac::check_visibility`'s audience clause): the
/// audience reads it (FC-279); a follower (FC-280) and a stranger (FC-281) do not. Exercises the
/// action GET path, whose `audience_tag` attribute `cloudillo_action::perm` builds.
#[tokio::test]
async fn subscribed_audience_reads() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let direct = fx.subject("direct@alice.test").facts.id_tag.clone().unwrap();
	let id = "a1~zqm-sub-aud";
	let a = cloudillo::meta_adapter::Action {
		visibility: Some('S'),
		audience_tag: Some(direct.as_str()),
		..row(id, "POST", ALICE)
	};
	seed_row(fx, alice, &a, None).await;
	let uri = format!("/api/actions/{id}");
	for (rule, who, want) in [
		("FC-279", "direct@alice.test", Actual::Allow),
		("FC-280", "follower@alice.test", Actual::Deny),
		("FC-281", "stranger@alice.test", Actual::Deny),
	] {
		let s = fx.subject(who);
		let (st, b) = call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await;
		assert_eq!(ops::status_class(st), want, "{rule}: {who} on a Subscribed action: {st} {b}");
	}
}

/// A Pin's publication columns are its placer's (`management.rs` `may_publish`): the placing
/// member republishes it (FC-161), another member does not (FC-162), and an FSHR-accepted row
/// (no placer) is nobody's to republish, the tenant's included (FC-163).
#[tokio::test]
async fn pin_placer_publishes() {
	use cloudillo::meta_adapter::{CreateFile, FileStatus};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let (alice, club) = (fx.tenants.alice.tn_id, fx.tenants.club.tn_id);
	let pin = seed_reference(fx, club, "f1~zqm-pin-pub", "BLOB", "m-contributor@club.test").await;
	let patch = |who: &str, host: &str, entry: &str| {
		let s = fx.subject(who);
		let body = Body::from(r#"{"visibility":"public"}"#);
		let r = req(host, Method::PATCH, &format!("/api/files/{entry}"), bearer(s), body);
		async move { call(&fx.api, r).await }
	};
	let (st, b) = patch("m-moderator@club.test", CLUB, &pin).await;
	assert_eq!(
		ops::status_class(st),
		Actual::Deny,
		"FC-162: another member republishes the Pin: {st} {b}"
	);
	let (st, b) = patch("m-contributor@club.test", CLUB, &pin).await;
	assert!(st.is_success(), "FC-161: the placer republishes its Pin: {st} {b}");
	let fshr = fx
		.app
		.meta_adapter
		.create_file(
			alice,
			CreateFile {
				file_id: Some("f1~zqm-pin-fshr".into()),
				upstream_tag: Some("connected.test".into()),
				content_type: "text/plain".into(),
				file_name: "zqm-pin-fshr".into(),
				file_tp: Some("BLOB".into()),
				visibility: Some('C'),
				status: Some(FileStatus::Active),
				..Default::default()
			},
		)
		.await
		.unwrap()
		.entry_id;
	let (st, b) = patch("owner@alice", ALICE, &fshr).await;
	assert_eq!(
		ops::status_class(st),
		Actual::Deny,
		"FC-163: the tenant republishes an FSHR row: {st} {b}"
	);
}

/// MG-519..524: a suspended or expired tenant mints no fresh access token by bare refresh —
/// neither for its owner nor for a community member — and an active one does.
#[tokio::test]
async fn inactive_tenant_refresh_denied() {
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let trash = fx.tenants.trash.tn_id;
	let auth = &fx.app.auth_adapter;
	let refresh = |name: &str| {
		let s = fx.subject(name);
		let r = post_q(TRASH, "/api/auth/access-token", bearer(s));
		call(&fx.api, r)
	};
	let check = async |id: &str, want: Actual| {
		for name in ["owner@trash", "m-moderator@trash.test"] {
			let (st, b) = refresh(name).await;
			assert_eq!(ops::status_class(st), want, "{id}: {name} refresh: {st} {b}");
		}
	};

	check("MG-519/520", Actual::Allow).await;
	auth.set_tenant_suspended(trash, true).await.unwrap();
	check("MG-521/522", Actual::Deny).await;
	// Resume clears both stamps, so the fixture is active again for later tests.
	auth.set_tenant_suspended(trash, false).await.unwrap();
	auth.set_tenant_expiry(trash, Some(Timestamp(Timestamp::now().0 - 1)))
		.await
		.unwrap();
	check("MG-523/524", Actual::Deny).await;
	auth.set_tenant_expiry(trash, None).await.unwrap();
}

/// `GET /api/profiles` first-page `total` counts what the caller may list, never more: the
/// owner's covers every contact, a stranger's only the connections it sees. `limit=1` forces
/// the COUNT path (a short page is counted in place).
#[tokio::test]
async fn profiles_total_matches_visible_rows() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	seed_membership(fx, club, "zqm-total-a.test").await;
	seed_membership(fx, club, "zqm-total-b.test").await;
	// A person contact a stranger must not count (no person connections visible).
	fx.app
		.meta_adapter
		.upsert_profile(club, "zqm-total-person.test", &prof(ProfileType::Person))
		.await
		.unwrap();
	set_club(fx, COMMUNITY_VIS, "public").await;
	let get = |who: &'static str, uri: String| {
		let r = req(CLUB, Method::GET, &uri, bearer(fx.subject(who)), Body::empty());
		call(&fx.api, r)
	};
	let mut totals = Vec::new();
	for who in ["owner@club", "stranger@club.test"] {
		let (st, one) = get(who, "/api/profiles?limit=1".into()).await;
		assert!(st.is_success(), "{who}: {st} {one}");
		// Other tests leave club many contacts: walk every page.
		let (mut listed, mut uri) = (0, Some("/api/profiles?limit=100".to_string()));
		while let Some(u) = uri.take() {
			let (st, page) = get(who, u).await;
			assert!(st.is_success(), "{who}: {st} {page}");
			listed += page["data"].as_array().map_or(0, Vec::len);
			uri = page["next"].as_str().map(|c| format!("/api/profiles?limit=100&cursor={c}"));
		}
		assert!(listed >= 2, "{who} lists the seeded connections");
		assert_eq!(one["total"].as_u64(), Some(listed as u64), "{who}: {one}");
		totals.push(listed);
	}
	fx.app.settings.delete(club, COMMUNITY_VIS).await.unwrap();
	assert!(totals[0] > totals[1], "the owner counts contacts a stranger cannot see");
}

/// `GET /api/profiles/batch` carries `badges` for the tenant account only: a share link, an
/// anonymous caller (refused by the tier) and a visitor get no `badges`.
#[tokio::test]
async fn profiles_batch_badges_owner_only() {
	use cloudillo::meta_adapter::{ProfileBadgeRow, VerifiedBadge};
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let (holder, community) = ("zqm-badge-holder.test", "zqm-badge-club.test");
	fx.app
		.meta_adapter
		.upsert_profile(alice, holder, &prof(ProfileType::Person))
		.await
		.unwrap();
	let mut f = prof(ProfileType::Community);
	f.following = Patch::Value(true);
	fx.app.meta_adapter.upsert_profile(alice, community, &f).await.unwrap();
	let row = ProfileBadgeRow {
		community: community.into(),
		verified: Some(VerifiedBadge {
			slot: "STD".into(),
			level: "verified".into(),
			exp: Timestamp::from_now(86_400),
		}),
	};
	fx.app.meta_adapter.replace_profile_badges(alice, holder, &[row]).await.unwrap();
	let uri = format!("/api/profiles/batch?idTags={holder}");
	let get = |cred: Option<&str>| {
		let r = req(ALICE, Method::GET, &uri, cred, Body::empty());
		call(&fx.api, r)
	};
	let (st, b) = get(bearer(fx.subject("owner@alice"))).await;
	assert!(st.is_success(), "owner: {st} {b}");
	let badge = &b["data"][0]["badges"][0];
	assert_eq!(badge["community"]["idTag"], community, "owner: {b}");
	assert_eq!(badge["community"]["type"], "community", "owner: {b}");
	assert_eq!(badge["slot"], "STD", "owner: {b}");
	assert_eq!(badge["level"], "verified", "owner: {b}");
	assert!(badge["exp"].is_string(), "owner: {b}");
	// The public-data tier admits any valid token but no anonymous caller.
	let (st, b) = get(None).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "anonymous: {b}");
	assert!(!b.to_string().contains("badges"), "anonymous sees badges: {b}");
	for who in ["sharelink-r@alice", "stranger@alice.test"] {
		let (st, b) = get(bearer(fx.subject(who))).await;
		assert!(st.is_success(), "{who}: {st} {b}");
		assert_eq!(b["data"][0]["idTag"], holder, "{who}: {b}");
		assert!(b["data"][0].get("badges").is_none(), "{who} sees badges: {b}");
	}
	// Credentials carrying another identity, or alice's id_tag without being her: whatever
	// the status, no badges.
	for who in ["idp-key@alice", "idp-ident@alice", "owner-sadm@admin"] {
		let (st, b) = get(bearer(fx.subject(who))).await;
		assert!(!b.to_string().contains("\"badges\""), "{who} sees badges: {st} {b}");
	}
}

/// `POST /api/actions/verify` (with `sync`, an outbound fetch) is the tenant account's only:
/// share links and `idp_` credentials carry alice's id_tag without being her.
///
/// The fixture cannot reach the handler's `is_tenant_self` check with a non-owner
/// credential: `scope_permits` (middleware) already refuses every scoped token here and no
/// fixture subject is unscoped with alice's id_tag but without the owner roles. These rows pin
/// the outcome; the handler check is defense in depth.
#[tokio::test]
async fn actions_verify_owner_only() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let post = |cred: Option<&str>| {
		let body = Body::from(r#"{"tokens":["x.y.z"],"sync":true}"#);
		call(&fx.api, req(ALICE, Method::POST, "/api/actions/verify", cred, body))
	};
	let (st, b) = post(bearer(fx.subject("owner@alice"))).await;
	assert!(st.is_success(), "owner: {st} {b}");
	assert_eq!(b["data"][0]["status"], "invalid", "owner: {b}");
	for who in [
		"sharelink-r@alice",
		"idp-key@alice",
		"idp-ident@alice",
		"stranger@alice.test",
		"follower@alice.test",
		"g-read@alice.test",
		"owner-sadm@admin",
		"sadm-visit@alice",
		"owner-scoped-r@alice",
		"owner-scoped-w@alice",
	] {
		let (st, b) = post(bearer(fx.subject(who))).await;
		// 401: admin's token is not valid on alice's host at all.
		assert!(matches!(st, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED), "{who}: {st} {b}");
		assert!(b.get("data").is_none(), "{who}: {b}");
	}
	let (st, b) = post(None).await;
	assert!(st.is_client_error(), "anonymous: {st} {b}");
	assert!(b.get("data").is_none(), "anonymous: {b}");
}

/// `profile.badges` defaults to `[]`: a tenant that never set it reads an empty list, not 404.
#[tokio::test]
async fn profile_badges_setting_defaults_empty() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let s = fx.subject("owner@alice");
	let r = req(ALICE, Method::GET, "/api/settings/profile.badges", bearer(s), Body::empty());
	let (st, b) = call(&fx.api, r).await;
	assert!(st.is_success(), "{st} {b}");
	assert_eq!(b["data"]["value"], serde_json::json!([]), "{b}");
}

/// `profile.badges` is the tenant's own: the owner sets and reads it back (dropping the cached
/// `/api/me`), an invalid value is a 400, and a stranger, a share link, an `idp_` key or an
/// anonymous caller can neither set nor delete it.
#[tokio::test]
async fn profile_badges_setting_write_gate() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let uri = "/api/settings/profile.badges?level=tenant";
	let send = |who: Option<&str>, m: Method, body: &str| {
		let cred = who.and_then(|w| bearer(fx.subject(w)));
		call(&fx.api, req(ALICE, m, uri, cred, Body::from(body.to_owned())))
	};
	let owner = Some("owner@alice");
	let alice = fx.tenants.alice.tn_id;
	let denied = |st: StatusCode| matches!(st, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);

	// Warm the `/api/me` cache, so the PUT has an entry to drop.
	let (st, b) = call(&fx.api, req(ALICE, Method::GET, "/api/me", None, Body::empty())).await;
	assert!(st.is_success(), "GET /api/me: {st} {b}");
	assert!(fx.app.profile_me.get(alice).is_some(), "/api/me not cached");

	let (st, b) = send(owner, Method::PUT, r#"{"value":["zqm-club.test:STD"]}"#).await;
	assert!(st.is_success(), "owner PUT: {st} {b}");
	assert!(fx.app.profile_me.get(alice).is_none(), "PUT left the cached /api/me");
	let (st, b) = send(owner, Method::GET, "").await;
	assert!(st.is_success(), "owner GET: {st} {b}");
	assert_eq!(b["data"]["value"], serde_json::json!(["zqm-club.test:STD"]), "{b}");

	for bad in [
		r#"{"value":["a:STD","a:STD"]}"#,
		r#"{"value":[1]}"#,
		r#"{"value":"a:STD"}"#,
		r#"{"value":["Zqm-Club.test:STD"]}"#,
	] {
		let (st, b) = send(owner, Method::PUT, bad).await;
		assert_eq!(st, StatusCode::BAD_REQUEST, "owner PUT {bad}: {b}");
	}

	for who in [
		Some("stranger@alice.test"),
		Some("sharelink-r@alice"),
		Some("idp-key@alice"),
		None,
	] {
		let (st, b) = send(who, Method::PUT, r#"{"value":["zqm-evil.test:STD"]}"#).await;
		assert!(denied(st), "{who:?} PUT: {st} {b}");
		let (st, b) = send(who, Method::DELETE, "").await;
		assert!(denied(st), "{who:?} DELETE: {st} {b}");
	}
	let (_, b) = send(owner, Method::GET, "").await;
	assert_eq!(b["data"]["value"], serde_json::json!(["zqm-club.test:STD"]), "changed: {b}");

	let (st, b) = send(owner, Method::DELETE, "").await;
	assert!(st.is_success(), "owner DELETE: {st} {b}");
}

/// `list_profile_badges_for` shows only verified, unexpired rows from a community this tenant
/// follows or is connected to and has not blocked, in `ord` order; the community is stored
/// and matched normalized.
#[tokio::test]
async fn profile_badges_adapter_filters() {
	use cloudillo::meta_adapter::{ProfileBadgeRow, VerifiedBadge};
	use cloudillo::types::Timestamp;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let meta = &fx.app.meta_adapter;
	let alice = fx.tenants.alice.tn_id;
	let holder = "zqm-bf-holder.test";
	let (follow, conn, blocked, none) =
		("zqm-bf-follow.test", "zqm-bf-conn.test", "zqm-bf-blocked.test", "zqm-bf-none.test");
	meta.upsert_profile(alice, holder, &prof(ProfileType::Person)).await.unwrap();
	let mut f = prof(ProfileType::Community);
	f.following = Patch::Value(true);
	meta.upsert_profile(alice, follow, &f).await.unwrap();
	let mut f = prof(ProfileType::Community);
	f.connected = Patch::Value(ProfileConnectionStatus::Connected);
	meta.upsert_profile(alice, conn, &f).await.unwrap();
	let mut f = prof(ProfileType::Community);
	f.following = Patch::Value(true);
	f.status = Patch::Value(ProfileStatus::Blocked);
	meta.upsert_profile(alice, blocked, &f).await.unwrap();
	meta.upsert_profile(alice, none, &prof(ProfileType::Community)).await.unwrap();

	let row = |community: &str, slot: &str, exp: i64| ProfileBadgeRow {
		community: community.into(),
		verified: Some(VerifiedBadge {
			slot: slot.into(),
			level: "verified".into(),
			exp: Timestamp::from_now(exp),
		}),
	};
	let rows = [
		row(conn, "PAT", 86_400),
		row("ZQM-BF-Follow.test", "STD", 86_400),
		row(follow, "PAT", -10),
		row(blocked, "STD", 86_400),
		row(none, "STD", 86_400),
		ProfileBadgeRow { community: none.into(), verified: None },
	];
	meta.replace_profile_badges(alice, holder, &rows).await.unwrap();

	let got = meta.list_profile_badges_for(alice, &[holder]).await.unwrap();
	let got: Vec<(&str, &str)> = got
		.get(holder)
		.map(|v| v.iter().map(|b| (b.community.id_tag.as_str(), b.slot.as_str())).collect())
		.unwrap_or_default();
	assert_eq!(got, [(conn, "PAT"), (follow, "STD")]);

	let holders = meta.list_profile_badge_holders(alice, "ZQM-BF-FOLLOW.test").await.unwrap();
	assert_eq!(holders, vec![Box::<str>::from(holder)], "mixed-case community");

	// The SQL issuer rule against the Rust predicate: one issuer per status, plus a community
	// neither followed nor connected and a followed person.
	let statuses = [
		None,
		Some(ProfileStatus::Active),
		Some(ProfileStatus::Muted),
		Some(ProfileStatus::Blocked),
		Some(ProfileStatus::Suspended),
		Some(ProfileStatus::Banned),
	];
	let mut issuers = Vec::new();
	for (i, st) in statuses.iter().enumerate() {
		let tag = format!("zqm-bf-st-{i}.test");
		let mut f = prof(ProfileType::Community);
		f.following = Patch::Value(true);
		if let Some(st) = st {
			f.status = Patch::Value(*st);
		}
		meta.upsert_profile(alice, &tag, &f).await.unwrap();
		issuers.push(tag);
	}
	issuers.push(none.to_string());
	let person = "zqm-bf-person.test";
	let mut f = prof(ProfileType::Person);
	f.following = Patch::Value(true);
	meta.upsert_profile(alice, person, &f).await.unwrap();
	issuers.push(person.to_string());

	let rows: Vec<_> = issuers.iter().map(|c| row(c, "STD", 86_400)).collect();
	meta.replace_profile_badges(alice, holder, &rows).await.unwrap();
	let got = meta.list_profile_badges_for(alice, &[holder]).await.unwrap();
	let shown: Vec<&str> = got
		.get(holder)
		.map(|v| v.iter().map(|b| b.community.id_tag.as_str()).collect())
		.unwrap_or_default();
	for (i, tag) in issuers.iter().enumerate() {
		let p = meta.read_profile(alice, tag).await.unwrap().1;
		let want = cloudillo_types::badges::is_badge_issuer(&p);
		assert_eq!(shown.contains(&tag.as_str()), want, "{tag}: SQL vs is_badge_issuer");
		if let Some(st) = statuses.get(i) {
			assert_eq!(want, ProfileStatus::in_good_standing(*st), "{tag}: good standing");
		}
	}
	assert!(!shown.contains(&none) && !shown.contains(&person), "unrelated / person issuer");
	meta.replace_profile_badges(alice, holder, &[]).await.unwrap();
}

/// Club moderator authority on club's own CONV (the owner node holds the roles): a moderator
/// SUBS pins and deletes another member's message; a contributor does neither (AC-244..247).
#[tokio::test]
async fn msg_pin_authority() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let conv = inbound_flows::obj_id(fx, CLUB, "container-v-tenant-active");
	let subs = cloudillo::meta_adapter::Action {
		subject: Some(conv.as_str()),
		audience_tag: Some(CLUB),
		x: Some(serde_json::json!({ "role": "moderator" })),
		..row("a1~zqm-mp-subs-mod", "SUBS", "m-moderator.test")
	};
	seed_row(fx, club, &subs, Some(&format!("SUBS:{conv}:m-moderator.test"))).await;
	let msg = |id: &'static str| cloudillo::meta_adapter::Action {
		parent_id: Some(conv.as_str()),
		root_id: Some(conv.as_str()),
		..row(id, "MSG", "m-contributor.test")
	};
	for id in ["a1~zqm-mp-msg-1", "a1~zqm-mp-msg-2"] {
		seed_row(fx, club, &msg(id), None).await;
	}
	let act = |t: &str, sub: Option<&str>, subject: &str| {
		let mut v = serde_json::json!({ "type": t, "subType": sub, "subject": subject });
		if t == "MSG" {
			v["content"] = "zqm".into();
		}
		v
	};
	for (id, who, t, sub, target, ok) in [
		("AC-244", "m-contributor@club.test", "PIN", None, "a1~zqm-mp-msg-1", false),
		("AC-245", "m-follower@club.test", "MSG", Some("DEL"), "a1~zqm-mp-msg-1", false),
		("AC-246", "m-moderator@club.test", "PIN", None, "a1~zqm-mp-msg-1", true),
		("AC-247", "m-moderator@club.test", "MSG", Some("DEL"), "a1~zqm-mp-msg-2", true),
	] {
		let body = act(t, sub, target);
		let (st, b) = post_action_as(fx, who, &body).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} {t}:{sub:?} → {st} {b}");
	}
}

/// Community-owned group chats: the create gate (`conv.create_min_role`, default contributor),
/// discovery of a listed group by members only, and the knock queue — listed to and resolved by
/// the group's moderator+ only, kicks rank-gated, admin ops judged on the poster's group role
/// (AC-190..). The join policy (`subs::conv_join_status`) is unit-tested in `subs.rs`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn community_group_gates() {
	use cloudillo::meta_adapter::UpdateActionDataOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let club = fx.tenants.club.tn_id;
	let conv = "a1~zqm-cg-conv";
	let group = cloudillo::meta_adapter::Action {
		content: Some(r#"{"name":"zqm","join":"role","joinMinRole":"contributor"}"#),
		visibility: Some('S'),
		x: Some(serde_json::json!({ "createdBy": "m-leader.test" })),
		..row(conv, "CONV", CLUB)
	};
	seed_row(fx, club, &group, None).await;
	let subs = |id: &'static str, who: &'static str, role: &str| cloudillo::meta_adapter::Action {
		subject: Some(conv),
		audience_tag: Some(CLUB),
		visibility: Some('S'),
		x: Some(serde_json::json!({ "role": role })),
		..row(id, "SUBS", who)
	};
	// m-contributor moderates the group; m-supporter (below joinMinRole) knocks.
	seed_row(
		fx,
		club,
		&subs("a1~zqm-cg-mod", "m-contributor.test", "moderator"),
		Some(&format!("SUBS:{conv}:m-contributor.test")),
	)
	.await;
	let knock = "a1~zqm-cg-knock";
	seed_row(
		fx,
		club,
		&subs(knock, "m-supporter.test", "observer"),
		Some(&format!("SUBS:{conv}:m-supporter.test")),
	)
	.await;
	let pending = UpdateActionDataOptions { status: Patch::Value('C'), ..Default::default() };
	fx.app.meta_adapter.update_action_data(club, knock, &pending).await.unwrap();

	// Create gate.
	let create =
		serde_json::json!({ "type": "CONV", "content": { "name": "zqm", "join": "request" } });
	for (id, who, ok) in [
		("AC-190", "m-supporter@club.test", false),
		("AC-191", "m-contributor@club.test", true),
	] {
		let (st, b) = post_action_as(fx, who, &create).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} CONV create → {st} {b}");
	}
	// Nor a follower, a guest, a share link or an `idp_` key (the last carries alice's id_tag).
	for (id, who) in [
		("AC-201", "m-follower@club.test"),
		("AC-202", "g-read@club.test"),
		("AC-203", "sharelink-w@club"),
		("AC-204", "idp-ident@club"),
		("AC-205", "idp-mgmt@club"),
	] {
		let (st, b) = post_action_as(fx, who, &create).await;
		assert!(!st.is_success(), "{id}: {who} CONV create → {st} {b}");
	}

	let call_as = |name: &'static str, method: Method, uri: String| async move {
		let s = fx.subject(name);
		call(&fx.api, req(CLUB, method, &uri, bearer(s), Body::empty())).await
	};
	// Discovery: a listed group reads for a member who has not joined, not for a follower.
	for (id, who, ok) in [
		("AC-192", "m-supporter@club.test", true),
		("AC-193", "m-follower@club.test", false),
	] {
		let (st, b) = call_as(who, Method::GET, format!("/api/actions/{conv}")).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} GET listed group → {st} {b}");
	}
	// The knock queue lists to the group moderator only.
	for (id, who, present) in [
		("AC-194", "m-contributor@club.test", true),
		("AC-195", "m-supporter@club.test", false),
	] {
		let (st, b) =
			call_as(who, Method::GET, "/api/actions?type=SUBS&status=confirmation".into()).await;
		assert!(st.is_success(), "{id}: {who} knock list → {st} {b}");
		assert_eq!(b.to_string().contains(knock), present, "{id}: {who} knock list {b}");
	}
	// The knock reads by id for whoever may resolve it (the group moderator), not for another
	// member below moderator (`may_see_pending`).
	for (id, who, ok) in [
		("AC-301", "m-contributor@club.test", true),
		("AC-302", "m-follower@club.test", false),
	] {
		let (st, b) = call_as(who, Method::GET, format!("/api/actions/{knock}")).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} GET knock → {st} {b}");
	}
	// A share link or an `idp_` key neither accepts nor rejects the knock.
	for (id, who) in [
		("AC-206", "sharelink-w@club"),
		("AC-207", "idp-ident@club"),
		("AC-208", "idp-mgmt@club"),
	] {
		for op in ["accept", "reject"] {
			let (st, b) = call_as(who, Method::POST, format!("/api/actions/{knock}/{op}")).await;
			assert!(!st.is_success(), "{id}: {who} {op} knock → {st} {b}");
		}
	}
	// Accept: a follower and the knocker are refused, the group moderator accepts.
	for (id, who, ok) in [
		("AC-196", "m-follower@club.test", false),
		("AC-197", "m-supporter@club.test", false),
		("AC-198", "m-contributor@club.test", true),
	] {
		let (st, b) = call_as(who, Method::POST, format!("/api/actions/{knock}/accept")).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} accept knock → {st} {b}");
	}
	let accepted = fx.app.meta_adapter.get_action(club, knock).await.unwrap().unwrap();
	assert_eq!(accepted.status.as_deref(), Some("A"), "AC-198: knock accepted");
	// Nor do they kick.
	for (id, who) in [
		("AC-209", "sharelink-w@club"),
		("AC-210", "idp-ident@club"),
		("AC-211", "idp-mgmt@club"),
	] {
		let (st, b) = call_as(who, Method::POST, format!("/api/actions/{knock}/reject")).await;
		assert!(!st.is_success(), "{id}: {who} kick → {st} {b}");
	}
	// Kick = reject of the member's active SUBS: refused to a follower, done by the moderator.
	for (id, who, ok) in [
		("AC-199", "m-follower@club.test", false),
		("AC-200", "m-contributor@club.test", true),
	] {
		let (st, b) = call_as(who, Method::POST, format!("/api/actions/{knock}/reject")).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} kick → {st} {b}");
	}

	// A kick needs a rank above the target's, or Admin (`ownership::kick_allowed`): neither the
	// group moderator nor a community moderator removes a group admin or the creator (a leader,
	// so Admin); a leader removes a peer admin.
	let (admin, creator) = ("a1~zqm-cg-admin", "a1~zqm-cg-creator");
	for (id, who, role) in
		[(admin, "zqm-cg-admin.test", "admin"), (creator, "m-leader.test", "observer")]
	{
		seed_row(fx, club, &subs(id, who, role), Some(&format!("SUBS:{conv}:{who}"))).await;
	}
	for (id, who, target, ok) in [
		("AC-212", "m-contributor@club.test", admin, false),
		("AC-213", "m-contributor@club.test", creator, false),
		("AC-214", "m-moderator@club.test", admin, false),
		("AC-215", "m-moderator@club.test", creator, false),
		("AC-216", "m-leader@club.test", admin, true),
	] {
		let (st, b) = call_as(who, Method::POST, format!("/api/actions/{target}/reject")).await;
		assert_eq!(st.is_success(), ok, "{id}: {who} kick {target} → {st} {b}");
	}

	// Group-admin ops posted by a member are judged on the member's own group role
	// (`conv::check_admin_actor`): SUBS:UPD needs admin and SUBS:DEL moderator. CONV:UPD is the
	// tenant's alone (`conv::upd_before_create`); a member's goes from their home node.
	let upd = serde_json::json!({
		"type": "CONV", "subType": "UPD", "subject": conv, "content": { "name": "x" }
	});
	let (st, b) = post_action_as(fx, "m-contributor@club.test", &upd).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "AC-217: group moderator CONV:UPD → {b}");
	for (id, who, sub) in [
		("AC-218", "m-contributor@club.test", "UPD"),
		("AC-219", "m-supporter@club.test", "UPD"),
		("AC-220", "m-supporter@club.test", "DEL"),
		("AC-221", "m-follower@club.test", "DEL"),
	] {
		let body = serde_json::json!({ "type": "SUBS", "subType": sub, "subject": conv });
		let (st, b) = post_action_as(fx, who, &body).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "{id}: {who} SUBS:{sub} → {b}");
	}
	// SUBS:ROLE is the tenant's alone (`subs::role_before_create`): a member's goes from their
	// home node, and a credential carrying the community's id_tag is not the tenant either.
	let role = serde_json::json!({
		"type": "SUBS", "subType": "ROLE", "subject": admin, "content": { "role": "member" }
	});
	for (id, who) in [
		("AC-222", "m-contributor@club.test"),
		("AC-223", "sharelink-w@club"),
		("AC-224", "idp-ident@club"),
		("AC-225", "idp-mgmt@club"),
	] {
		let (st, b) = post_action_as(fx, who, &role).await;
		assert!(!st.is_success(), "{id}: {who} SUBS:ROLE → {st} {b}");
		if id == "AC-222" {
			assert_eq!(st, StatusCode::FORBIDDEN, "{id}: {who} SUBS:ROLE → {b}");
		}
	}
}

/// SUBS:ROLE on a group the tenant hosts applies at once (`subs::role_on_create`); the owner's
/// own SUBS is not the group's to change, and a SUBS:UPD naming a member's SUBS is refused.
#[tokio::test]
async fn subs_role_outbound() {
	use cloudillo::action::task::ActionCreatorTask;
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let conv = "a1~zqm-sro-conv";
	seed_row(fx, alice, &row(conv, "CONV", ALICE), None).await;
	let (member, own) = ("a1~zqm-sro-member", "a1~zqm-sro-own");
	for (id, who) in [(member, "zqm-sro-member.test"), (own, ALICE)] {
		let subs = cloudillo::meta_adapter::Action {
			subject: Some(conv),
			x: Some(serde_json::json!({ "role": "member" })),
			..row(id, "SUBS", who)
		};
		seed_row(fx, alice, &subs, Some(&format!("SUBS:{conv}:{who}"))).await;
	}
	let role = |subject: &str| {
		serde_json::json!({
			"type": "SUBS", "subType": "ROLE", "subject": subject,
			"content": { "role": "moderator" }
		})
	};
	let (st, b) = post_action_as(fx, "owner@alice", &role(member)).await;
	assert_eq!(st, StatusCode::CREATED, "AC-248: owner SUBS:ROLE → {b}");
	assert_eq!(b["data"]["parentId"], conv, "AC-248: parent set to the group: {b}");
	// The fixture runs no scheduler, so the queued creator task is run here, as it would be.
	let task = fx
		.app
		.meta_adapter
		.list_tasks(cloudillo::meta_adapter::ListTaskOptions::default())
		.await
		.unwrap()
		.into_iter()
		.find(|t| &*t.kind == ActionCreatorTask::kind() && t.input.contains(member))
		.expect("AC-248: creator task queued");
	ActionCreatorTask::build(task.task_id, &task.input)
		.unwrap()
		.run(&fx.app)
		.await
		.unwrap();
	let x = fx.app.meta_adapter.get_action(alice, member).await.unwrap().unwrap().x;
	assert_eq!(x.unwrap_or_default()["role"], "moderator", "AC-248: role applied");
	let (st, b) = post_action_as(fx, "owner@alice", &role(own)).await;
	assert!(!st.is_success(), "AC-249: owner SUBS:ROLE on own SUBS → {st} {b}");
	let upd = serde_json::json!({ "type": "SUBS", "subType": "UPD", "subject": member });
	let (st, b) = post_action_as(fx, "owner@alice", &upd).await;
	assert_eq!(st, StatusCode::BAD_REQUEST, "AC-250: SUBS:UPD on a SUBS → {b}");
}

/// A personal group's kick is a SUBS:DEL naming the member's SUBS (`subs::may_kick`): the
/// owner's removes the member (their SUBS goes to 'D'); the owner's own SUBS is not removable.
#[tokio::test]
async fn subs_kick_personal_group() {
	use cloudillo::action::task::ActionCreatorTask;
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let conv = "a1~zqm-kick-conv";
	seed_row(fx, alice, &row(conv, "CONV", ALICE), None).await;
	let (member, own) = ("a1~zqm-kick-member", "a1~zqm-kick-own");
	for (id, who) in [(member, "zqm-kick-member.test"), (own, ALICE)] {
		let subs = cloudillo::meta_adapter::Action { subject: Some(conv), ..row(id, "SUBS", who) };
		seed_row(fx, alice, &subs, Some(&format!("SUBS:{conv}:{who}"))).await;
	}
	let kick = |subject: &str| {
		serde_json::json!({
			"type": "SUBS", "subType": "DEL", "subject": subject, "audienceTag": ALICE
		})
	};
	let (st, b) = post_action_as(fx, "owner@alice", &kick(own)).await;
	assert_eq!(st, StatusCode::FORBIDDEN, "AC-251: owner kicks own SUBS → {b}");
	let (st, b) = post_action_as(fx, "owner@alice", &kick(member)).await;
	assert_eq!(st, StatusCode::CREATED, "AC-230: owner kicks a member → {b}");
	// The fixture runs no scheduler, so the queued creator task is run here, as it would be.
	let task = fx
		.app
		.meta_adapter
		.list_tasks(cloudillo::meta_adapter::ListTaskOptions::default())
		.await
		.unwrap()
		.into_iter()
		.find(|t| &*t.kind == ActionCreatorTask::kind() && t.input.contains(member))
		.expect("AC-230: creator task queued");
	ActionCreatorTask::build(task.task_id, &task.input)
		.unwrap()
		.run(&fx.app)
		.await
		.unwrap();
	let active = cloudillo::meta_adapter::ListActionOptions {
		action_id: Some(member.into()),
		status: Some(vec!["A".into()]),
		..Default::default()
	};
	let left = fx.app.meta_adapter.list_actions(alice, &active).await.unwrap();
	assert!(left.is_empty(), "AC-230: the member's SUBS is no longer active: {left:?}");
}

/// The tenant's reader state (`readerState`) is its own: listed and single GETs carry it only
/// for the tenant. `?subscribed=true` reads the tenant's follow state, so it is the tenant's
/// too. `?attachments=true` stays visibility-filtered. Search's `conv` peer scope lists only
/// DMs between the tenant and that peer, and only to the tenant (MG-600..).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn reader_state_stays_private() {
	use cloudillo::meta_adapter::PatchReaderState;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let post = inbound_flows::obj_id(fx, ALICE, "post-p-tenant-active");
	let pin = PatchReaderState { pinned: Patch::Value(true), ..Default::default() };
	meta.patch_reader_state(alice, "A:POST", &post, &pin, true).await.unwrap();
	let get = |name: &'static str, uri: String| async move {
		let s = fx.subject(name);
		call(&fx.api, req(ALICE, Method::GET, &uri, bearer(s), Body::empty())).await
	};
	let single = format!("/api/actions/{post}");
	let list = "/api/actions?type=POST&limit=200".to_string();
	for name in [
		"stranger@alice.test",
		"follower@alice.test",
		"via-embed@alice",
		"sharelink-r@alice",
	] {
		for uri in [&list, &single] {
			let (st, b) = get(name, uri.clone()).await;
			assert!(st.is_success(), "MG-600 {name} {uri}: {st} {b}");
			assert!(!b.to_string().contains("readerState"), "MG-600 {name} {uri} leaks: {b}");
		}
		let (st, _) = get(name, "/api/actions?subscribed=true".into()).await;
		assert_eq!(st, StatusCode::FORBIDDEN, "MG-601 {name} ?subscribed=true");
	}
	for uri in [&list, &single] {
		let (st, b) = get("owner@alice", uri.clone()).await;
		assert!(b.to_string().contains("readerState"), "MG-602 owner {uri}: {st} {b}");
		// SADM counts as the tenant for listing, but the reader state is the account's own.
		let (st, b) = get("sadm-visit@alice", uri.clone()).await;
		assert!(st.is_success(), "AC-252 sadm {uri}: {st} {b}");
		assert!(!b.to_string().contains("readerState"), "AC-252 sadm {uri} leaks: {b}");
	}
	let (st, b) = get("owner@alice", "/api/actions?subscribed=true".into()).await;
	assert!(st.is_success(), "MG-603 owner ?subscribed=true: {st} {b}");
	// A Direct post with an attachment reaches no stranger through `?attachments=true`.
	let mut d = row("a1~zqm-rsp-att", "POST", ALICE);
	d.visibility = None;
	d.attachments = Some(vec!["f1~zqm-rsp-att"]);
	seed_row(fx, alice, &d, None).await;
	let (st, b) = get("stranger@alice.test", "/api/actions?attachments=true".into()).await;
	assert!(st.is_success() && !b.to_string().contains("zqm-rsp-att"), "MG-604: {st} {b}");
	let (_, b) = get("owner@alice", "/api/actions?attachments=true".into()).await;
	assert!(b.to_string().contains("zqm-rsp-att"), "MG-605 owner: {b}");

	// DMs: one between alice and `peer`, one between `peer` and a third party alice holds.
	let peer = "zqm-rsp-peer.test";
	let text = format!(r#""{} rsp dm""#, ops::MARK);
	let dm = |id: &'static str, iss: &'static str, aud: &'static str| {
		let mut m = row(id, "MSG", iss);
		m.audience_tag = Some(aud);
		m.visibility = None;
		m
	};
	for m in [
		dm("a1~zqm-rsp-dm-own", peer, ALICE),
		dm("a1~zqm-rsp-dm-other", peer, "zqm-rsp-third.test"),
	] {
		let m = cloudillo::meta_adapter::Action { content: Some(text.as_str()), ..m };
		seed_row(fx, alice, &m, None).await;
		cloudillo_search::objects::index_action(&fx.app, alice, m.action_id)
			.await
			.unwrap();
	}
	let conv = inbound_flows::obj_id(fx, ALICE, "container-p-tenant-active");
	let search = |c: &str| format!("/api/search?q={}&conv={c}", ops::MARK);
	for name in [
		"stranger@alice.test",
		"follower@alice.test",
		"via-embed@alice",
		"sharelink-r@alice",
	] {
		for c in [peer, "ZQM-RSP-PEER.test", conv.as_str()] {
			let (_, b) = get(name, search(c)).await;
			assert!(!b.to_string().contains("zqm-rsp-dm"), "MG-606 {name} conv={c}: {b}");
		}
	}
	let (_, b) = get("owner@alice", search("ZQM-RSP-PEER.test")).await;
	let b = b.to_string();
	assert!(b.contains("zqm-rsp-dm-own"), "MG-607 owner sees its DM: {b}");
	assert!(!b.contains("zqm-rsp-dm-other"), "MG-608 a DM between others: {b}");
}

/// Token minting is POST with the credential in the body: the old GET reaches no
/// handler, so it never uses up a share link; `refId`, `token` and `apiKey` in the query of the
/// POST are ignored. MG-620..622 pin the 405 for other subjects.
#[tokio::test]
async fn access_token_post_only_body_only() {
	use cloudillo::meta_adapter::{CreateRefOptions, SHARE_FILE_REF_TYPE};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let entry = seed_blob(fx, alice, "p6-once", "zqm-p6-once", None, None, None).await;
	let ref_id = "zqref-p6-once";
	let opts = CreateRefOptions {
		typ: SHARE_FILE_REF_TYPE.into(),
		count: Some(1),
		resource_id: Some(entry.to_string()),
		access_level: Some('R'),
		..Default::default()
	};
	meta.create_ref(alice, ref_id, &opts).await.unwrap();
	let mint = |m: Method, uri: String, body: String| {
		call(&fx.api, req(ALICE, m, &uri, None, Body::from(body)))
	};
	let query_uri = format!("/api/auth/access-token?refId={ref_id}");
	for _ in 0..2 {
		let (st, b) = mint(Method::GET, query_uri.clone(), String::new()).await;
		assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "GET access-token: {b}");
	}
	let (st, b) = mint(Method::POST, query_uri, "{}".into()).await;
	assert!(!st.is_success(), "a refId in the query minted: {st} {b}");
	let kept = meta
		.validate_ref(&cloudillo::hasher::ref_hash(ref_id), &[SHARE_FILE_REF_TYPE])
		.await;
	assert!(kept.is_ok(), "a GET or a query POST used up the one-use link");
	let body = format!(r#"{{"refId":"{ref_id}"}}"#);
	let uri = "/api/auth/access-token".to_owned();
	let (st, b) = mint(Method::POST, uri.clone(), body.clone()).await;
	assert!(st.is_success(), "the one-use link mints by POST body: {st} {b}");
	let (st, b) = mint(Method::POST, uri, body).await;
	assert!(!st.is_success(), "the one-use link minted twice: {st} {b}");
	// A session token and a `cl_` key in the query are not credentials either.
	let owner = bearer(fx.subject("owner@alice")).unwrap();
	let key = bearer(fx.subject("apikey-dav@alice")).unwrap();
	for (what, q) in [("token", format!("token={owner}")), ("apiKey", format!("apiKey={key}"))] {
		let (st, b) = mint(Method::POST, format!("/api/auth/access-token?{q}"), "{}".into()).await;
		assert!(!st.is_success(), "?{what}= on POST access-token minted: {st}");
		assert!(find_str(&b, "token").is_none(), "?{what}= on POST access-token minted a token");
	}
}

/// `GET /api/export/download` survives retries for the account and is refused to everyone else
/// while the export is ready. Community roles are covered where nothing is ready (OWNER_DATA
/// grid MG-572 on club) and by `data_export_flow` (trash member). The fixture runs no
/// scheduler, so the queued `ExportTask` is run here.
#[tokio::test]
async fn export_download_repeats_for_owner_only() {
	use cloudillo::file::export::{ExportStatus, ExportTask};
	use cloudillo_core::scheduler::Task;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let tn_id = fx.tenants.alice.tn_id;
	let owner = fx.subject("owner@alice");
	let send = |s: &'static subjects::Subject, m: Method, uri: &str| {
		call(&fx.api, req(ALICE, m, uri, bearer(s), Body::empty()))
	};
	let (st, b) = send(owner, Method::POST, "/api/export").await;
	assert_eq!(st, StatusCode::ACCEPTED, "request export: {b}");
	let raw = tokio::fs::read(fx.app.export_path(tn_id, "json")).await.unwrap();
	let status: ExportStatus = serde_json::from_slice(&raw).unwrap();
	let ctx = serde_json::json!({ "tn_id": tn_id, "created_at": status.created_at }).to_string();
	let task = ExportTask::build(0, &ctx).unwrap();
	task.run(&fx.app).await.unwrap();
	for n in 1..=2 {
		let (st, b) = send(owner, Method::GET, "/api/export/download").await;
		assert_eq!(st, StatusCode::OK, "owner download {n}: {b}");
	}
	for n in [
		"anon@alice.test",
		"stranger@alice.test",
		"follower@alice.test",
		"g-read@alice.test",
		"sharelink-r@alice",
		"idp-key@alice",
		"owner-scoped-r@alice",
		"sadm-visit@alice",
	] {
		let (st, _) = send(fx.subject(n), Method::GET, "/api/export/download").await;
		assert_eq!(ops::status_class(st), Actual::Deny, "{n} downloads alice's export: {st}");
	}
	for ext in ["zip", "json"] {
		let _ = tokio::fs::remove_file(fx.app.export_path(tn_id, ext)).await;
	}
}

/// `POST /api/uploads/{preset}?name=restore` is an upload of a file named `restore`: it can no
/// longer collide with `POST /api/files/{id}/restore`. Refusals: MG-632..636.
#[tokio::test]
async fn upload_named_restore_creates_a_file() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let owner = bearer(fx.subject("owner@alice"));
	let uri = "/api/uploads/standard?name=restore";
	let (st, b) = call(&fx.api, req(ALICE, Method::POST, uri, owner, Body::from("zqm-p6"))).await;
	assert!(st.is_success(), "upload named restore: {st} {b}");
	assert_eq!(find_str(&b, "fileName").as_deref(), Some("restore"), "{b}");
	assert_eq!(find_str(&b, "fileType").as_deref(), Some("BLOB"), "{b}");
}

/// A share link reads its own file's variant (`/api/variants/{variantId}`, by header and by
/// `?token=`), never another file's; uploads stay refused to a read link as under the old
/// `/api/files/{preset}/…` route (whether `require_auth` honours `?token=` on uploads is an open
/// question — the refusal holds either way). `?include=descriptor` on `GET /api/files/{id}`
/// sends `Cloudillo-Descriptor` to the owner and an in-scope link only; no `include`, no header;
/// the variant route never sends it.
#[tokio::test]
async fn share_link_variants_and_descriptor() {
	use cloudillo::blob_adapter::CreateBlobOptions;
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	for key in ["p6-var", "p6-var-other"] {
		let blob = format!("b1~zqm-{key}");
		fx.app
			.blob_adapter
			.create_blob_buf(alice, &blob, b"x", &CreateBlobOptions {})
			.await
			.unwrap();
	}
	let entry = seed_blob(fx, alice, "p6-var", "zqm-p6-var", None, None, None).await;
	let other = seed_blob(fx, alice, "p6-var-other", "zqm-p6-var-other", None, None, None).await;
	let link = link_token(fx, alice, ALICE, "zqref-p6-var", &entry, 'R').await;
	let other_link = link_token(fx, alice, ALICE, "zqref-p6-var-other", &other, 'R').await;
	let owner = bearer(fx.subject("owner@alice")).unwrap();
	let stranger = bearer(fx.subject("stranger@alice.test")).unwrap();
	let (link, other_link) = (link.as_str(), other_link.as_str());
	// `(status, has Cloudillo-Descriptor, has Cloudillo-Variant-Id)`.
	let fetch = async |uri: &str, tok: Option<&str>| {
		let r = req(ALICE, Method::GET, uri, tok, Body::empty());
		let resp = tower::ServiceExt::oneshot(fx.api.clone(), r).await.unwrap();
		let h = resp.headers();
		(
			resp.status(),
			h.contains_key("cloudillo-descriptor"),
			h.contains_key("cloudillo-variant-id"),
		)
	};

	let var = "/api/variants/b1~zqm-p6-var";
	let var_other = "/api/variants/b1~zqm-p6-var-other";
	let (st, desc, vid) = fetch(var, Some(link)).await;
	assert!(st.is_success() && vid && !desc, "link reads its variant: {st} {desc} {vid}");
	let (st, ..) = fetch(&format!("{var}?token={link}"), None).await;
	assert!(st.is_success(), "link reads its variant via ?token=: {st}");
	let (st, ..) = fetch(var_other, Some(link)).await;
	assert!(!st.is_success(), "link reads another file's variant: {st}");
	let (st, ..) = fetch(&format!("{var_other}?token={link}"), None).await;
	assert!(!st.is_success(), "link reads another file's variant via ?token=: {st}");
	let (st, desc, _) = fetch(&format!("{var}?include=descriptor"), Some(owner)).await;
	assert!(st.is_success() && !desc, "the variant route sent a descriptor: {st} {desc}");

	let file = "/api/files/f1~zqm-p6-var";
	let with = format!("{file}?include=descriptor");
	for (who, tok) in [("owner", owner), ("in-scope link", link)] {
		let (st, desc, _) = fetch(&with, Some(tok)).await;
		assert!(st.is_success() && desc, "{who} asks for the descriptor: {st} {desc}");
		let (st, desc, _) = fetch(file, Some(tok)).await;
		assert!(st.is_success() && !desc, "{who} without include: {st} {desc}");
	}
	for (who, tok) in [("stranger", stranger), ("link of another file", other_link)] {
		let (st, desc, _) = fetch(&with, Some(tok)).await;
		assert!(!st.is_success() && !desc, "{who} reads the file or its descriptor: {st} {desc}");
	}

	let up = "/api/uploads/standard?name=zqm-p6.txt";
	let r = req(ALICE, Method::POST, up, Some(link), Body::from("zqm"));
	let (st, b) = call(&fx.api, r).await;
	assert!(!st.is_success(), "a read link uploads: {st} {b}");
	let r = req(ALICE, Method::POST, &format!("{up}&token={link}"), None, Body::from("zqm"));
	let (st, b) = call(&fx.api, r).await;
	assert!(!st.is_success(), "a read link uploads via ?token=: {st} {b}");
}

/// An uploaded `text/html` stored as a `bin` orig is served with its type but sandboxed, as an
/// attachment, and revalidated (the entry's type can change). The blob-id route serves no
/// entry's type: a blob may belong to several files.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stored_type_sandbox() {
	use cloudillo::blob_adapter::CreateBlobOptions;
	use cloudillo::meta_adapter::{CreateFile, FileId, FileVariant};
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let meta = &fx.app.meta_adapter;
	let blob = "b1~zqm-p7-html";
	fx.app
		.blob_adapter
		.create_blob_buf(alice, blob, b"<script>x</script>", &CreateBlobOptions {})
		.await
		.unwrap();
	let created = meta
		.create_file(
			alice,
			CreateFile {
				preset: Some("standard".into()),
				orig_variant_id: Some(blob.into()),
				content_type: "text/html".into(),
				file_name: "zqm-p7.html".into(),
				file_tp: Some("BLOB".into()),
				..Default::default()
			},
		)
		.await
		.unwrap();
	let FileId::FId(f_id) = created.file_id else { panic!("no f_id") };
	let variant = FileVariant {
		variant_id: blob,
		variant: "orig",
		format: "bin",
		size: 18,
		resolution: (0, 0),
		available: true,
		global: false,
		duration: None,
		bitrate: None,
		page_count: None,
	};
	meta.create_file_variant(alice, f_id, variant).await.unwrap();
	meta.finalize_file(alice, f_id, "f1~zqm-p7-html").await.unwrap();
	let link = link_token(fx, alice, ALICE, "zqref-p7-html", &created.entry_id, 'R').await;

	let get = async |uri: &str, tok: Option<&str>, range: bool| {
		let mut r = req(ALICE, Method::GET, uri, tok, Body::empty());
		if range {
			r.headers_mut().insert(axum::http::header::RANGE, "bytes=0-4".parse().unwrap());
		}
		let resp = tower::ServiceExt::oneshot(fx.api.clone(), r).await.unwrap();
		let h =
			|n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
		let hs = [
			"content-type",
			"content-security-policy",
			"x-content-type-options",
			"content-disposition",
			"cache-control",
		]
		.map(h);
		(resp.status(), hs)
	};

	let file = "/api/files/f1~zqm-p7-html";
	let owner = bearer(fx.subject("owner@alice")).unwrap();
	for (who, tok) in [("owner", owner), ("sharelink-r", link.as_str())] {
		for range in [false, true] {
			let (st, [ct, csp, nosniff, disp, cache]) = get(file, Some(tok), range).await;
			let want = if range { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
			assert_eq!(st, want, "{who} range={range}");
			assert_eq!(ct, "text/html", "{who} range={range}");
			assert!(csp.starts_with("sandbox; default-src 'none'"), "{who} range={range}: {csp}");
			assert_eq!(nosniff, "nosniff", "{who} range={range}");
			assert_eq!(disp, "attachment", "{who} range={range}");
			assert_eq!(cache, "private, no-cache", "{who} range={range}");
		}
	}

	let (st, [ct, ..]) = get(&format!("/api/variants/{blob}"), Some(owner), false).await;
	assert!(st.is_success(), "owner reads the variant: {st}");
	assert_eq!(ct, "application/octet-stream", "the blob route served a stored type");

	for who in ["stranger@alice.test", "follower@alice.test", "idp-key@alice"] {
		let tok = bearer(fx.subject(who));
		let (st, _) = get(file, tok, false).await;
		assert!(!st.is_success(), "{who} reads the stored-type file: {st}");
	}
}

/// `/apps/<dir>/` bundles fail closed: only a directory whose own manifest names it and is not
/// flagged `untrusted` runs un-sandboxed (COOP); every other one gets the untrusted-app CSP.
/// Bundles are public and anonymous, so there is no subject dimension: the negative cases are
/// the spellings and manifests that must stay sandboxed. The apps are written into the
/// fixture's `dist` in `fixture.rs`.
#[tokio::test]
async fn bundled_app_bundle_csp() {
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let get = async |uri: &str| {
		let r = req(ALICE, Method::GET, uri, None, Body::empty());
		let resp = tower::ServiceExt::oneshot(fx.api.clone(), r).await.unwrap();
		let h = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
		(resp.status(), h("content-security-policy"), h("cross-origin-opener-policy"))
	};

	let (st, csp, coop) = get("/apps/quillo/index.html").await;
	assert_eq!(st, StatusCode::OK, "quillo");
	assert_eq!((csp, coop.as_deref()), (None, Some("same-origin")), "quillo");

	for uri in [
		"/apps/viewillo/index.html",
		"/apps/VIEWILLO/index.html",
		"/apps/mismatch/index.html",
		"/apps/nomanifest/index.html",
	] {
		let (st, csp, coop) = get(uri).await;
		// `VIEWILLO` 404s on a case-sensitive filesystem; a served one must still be sandboxed.
		if uri.contains("VIEWILLO") && st == StatusCode::NOT_FOUND {
			continue;
		}
		assert_eq!(st, StatusCode::OK, "{uri}");
		assert_eq!(csp.as_deref(), Some(cloudillo::file::apkg::UNTRUSTED_APP_CSP), "{uri}");
		assert_eq!(coop, None, "{uri}");
	}
}

/// `/api/settings*` act on the caller's own tenant: `?tenant=<other>` reads and writes nothing
/// of the other tenant, for a stranger, a leader and SADM alike.
/// Each tenant holds a distinct value, so a body tells whose it is.
#[tokio::test]
async fn settings_never_cross_tenant() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let t = &fx.tenants;
	let key = "file.sync_max_vis";
	let roles = ["leader", "SADM"];
	let tenants = [(t.alice.tn_id, "sd"), (t.club.tn_id, "hd"), (t.admin.tn_id, "tn")];
	let mut saved = Vec::new();
	for (tn, _) in tenants {
		saved.push(fx.app.settings.get_raw(tn, key).await.unwrap());
	}
	let seed = async || {
		for (tn, v) in tenants {
			fx.app
				.settings
				.set(tn, key, SettingValue::String(v.into()), &roles)
				.await
				.unwrap();
		}
	};
	let raw =
		async |tn: cloudillo::types::TnId| match fx.app.settings.get_raw(tn, key).await.unwrap() {
			Some(SettingValue::String(s)) => s,
			other => format!("{other:?}"),
		};
	// `(caller, own value, other tenant, its id_tag, its value)`.
	let cases = [
		("stranger@alice.test", "sd", t.club.tn_id, CLUB, "hd"),
		("m-leader@club.test", "hd", t.alice.tn_id, ALICE, "sd"),
		("owner-sadm@admin", "tn", t.club.tn_id, CLUB, "hd"),
	];
	for (name, own_v, other_tn, other_tag, other_v) in cases {
		seed().await;
		let s = fx.subject(name);
		let send = |m: Method, uri: String, body: &'static str| {
			let body = if body.is_empty() { Body::empty() } else { Body::from(body) };
			call(&fx.api, req(&s.host, m, &uri, bearer(s), body))
		};
		let theirs = format!("\"{other_v}\"");
		for q in ["", "level=tenant&"] {
			let (st, b) =
				send(Method::GET, format!("/api/settings/{key}?{q}tenant={other_tag}"), "").await;
			let b = b.to_string();
			assert!(!b.contains(&theirs), "{name} reads {other_tag}'s {key} ({q}): {b}");
			if st.is_success() {
				assert!(b.contains(&format!("\"{own_v}\"")), "{name} ({q}) not its own: {b}");
			}
		}
		let (_, b) =
			send(Method::GET, format!("/api/settings?prefix={key}&tenant={other_tag}"), "").await;
		assert!(!b.to_string().contains(&theirs), "{name} lists {other_tag}'s {key}: {b}");
		for q in ["", "level=tenant&"] {
			let uri = format!("/api/settings/{key}?{q}tenant={other_tag}");
			send(Method::PUT, uri, r#"{"value":"xd"}"#).await;
		}
		send(Method::DELETE, format!("/api/settings/{key}?level=tenant&tenant={other_tag}"), "")
			.await;
		assert_eq!(raw(other_tn).await, other_v, "{name} changed {other_tag}'s {key}");
	}
	for ((tn, _), old) in tenants.into_iter().zip(saved) {
		match old {
			Some(v) => {
				fx.app.settings.set(tn, key, v, &roles).await.unwrap();
			}
			None => {
				fx.app.settings.delete(tn, key).await.unwrap();
			}
		}
	}
}

/// `POST /api/profiles/resync` passes `require_leader` with the unscoped API key, and a second
/// press within the cooldown is refused 429 `E-RATE-LIMITED`. The fixture's scheduler never
/// runs, so the scheduled task does nothing. The cooldown is cleared before and after, as the
/// `management` layer's MG-864 Allow row shares the tenant.
#[tokio::test]
async fn profile_resync_cooldown() {
	let _g = FIXTURE_LOCK.write().await;
	let fx = setup().await;
	let alice = fx.tenants.alice.tn_id;
	let clear = async || fx.app.settings.delete(alice, "profile.resync_at").await.unwrap();
	let press = async |name: &str| {
		let s = fx.subject(name);
		call(&fx.api, req(&s.host, Method::POST, "/api/profiles/resync", bearer(s), Body::empty()))
			.await
	};
	clear().await;
	let (st, b) = press("apikey-unscoped@alice").await;
	assert_eq!(st, StatusCode::ACCEPTED, "unscoped key resync: {b}");
	let (st, b) = press("owner@alice").await;
	assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "second resync: {b}");
	assert_eq!(b.pointer("/error/code").and_then(|c| c.as_str()), Some("E-RATE-LIMITED"), "{b}");
	clear().await;
}

/// Public auth routes after the move: the QR poll reads its secret only from
/// `Cloudillo-QR-Secret` — the old `X-QR-Secret` name with the right secret is refused, as is
/// a wrong secret under the new name (`public_auth_refusals` covers no secret); a registration
/// with a bad token is refused whatever bearer comes along.
#[tokio::test]
async fn moved_public_auth_routes() {
	use axum::http::HeaderValue;
	let _g = FIXTURE_LOCK.read().await;
	let fx = setup().await;
	let init = req(ALICE, Method::POST, "/api/auth/login/qr", None, Body::empty());
	let (st, body) = call(&fx.api, init).await;
	assert!(st.is_success(), "qr init: {st} {body}");
	let id = find_str(&body, "sessionId").expect("sessionId");
	let secret = find_str(&body, "secret").expect("secret");
	let uri = format!("/api/auth/login/qr/{id}?timeout=1");
	let poll = async |name: &'static str, value: &str| {
		let mut r = req(ALICE, Method::GET, &uri, None, Body::empty());
		r.headers_mut().insert(name, HeaderValue::from_str(value).unwrap());
		call(&fx.api, r).await
	};
	let (st, b) = poll("x-qr-secret", &secret).await;
	assert_eq!(ops::status_class(st), Actual::Deny, "old X-QR-Secret name: {st} {b}");
	let (st, b) = poll("cloudillo-qr-secret", "zqm-wrong").await;
	assert_eq!(ops::status_class(st), Actual::Deny, "wrong Cloudillo-QR-Secret: {st} {b}");
	let (st, b) = poll("cloudillo-qr-secret", &secret).await;
	assert!(st.is_success(), "the right Cloudillo-QR-Secret: {st} {b}");

	let reg =
		r#"{"type":"domain","idTag":"zqm-reg6.test","email":"zqm@zqm.test","token":"zqm-bad"}"#;
	for n in [
		"owner@alice",
		"stranger@alice.test",
		"follower@alice.test",
		"g-read@alice.test",
		"sharelink-r@alice",
		"idp-key@alice",
		"m-contributor@club.test",
	] {
		let s = fx.subject(n);
		let r = req(&s.host, Method::POST, "/api/registrations", bearer(s), Body::from(reg));
		let (st, b) = call(&fx.api, r).await;
		assert!(st.is_client_error(), "{n} registers with a bad token: {st} {b}");
	}
}
