// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Source-scanning enforcement of the API rules. Each test reads the workspace sources as text
//! (non-test code only, whole-line comments dropped) and fails with every offending
//! `path:line`. An allowlist entry names the exact item and why it is exempt.
//!
//! "No side effects on GET" is a review-checklist item, not a test.

#![allow(
	clippy::unwrap_used,
	clippy::expect_used,
	clippy::panic,
	clippy::many_single_char_names,
	clippy::cast_possible_truncation,
	clippy::cast_possible_wrap
)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
	Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
	let Ok(entries) = fs::read_dir(dir) else { return };
	for entry in entries.flatten() {
		let path = entry.path();
		if path.is_dir() {
			walk(&path, out);
		} else if path.extension().is_some_and(|e| e == "rs") {
			out.push(path);
		}
	}
}

/// `(workspace-relative path, non-test code lines)` for every `.rs` under `crates/*/src` and
/// `adapters/*/src`. Whole-line comments and every `#[cfg(test)]` item (the attribute through
/// the item's closing brace, or a one-line item ending in `;`) become empty lines, so line
/// numbers stay true.
fn sources() -> Vec<(String, Vec<String>)> {
	let root = workspace();
	let mut files = Vec::new();
	for group in ["crates", "adapters"] {
		let Ok(entries) = fs::read_dir(root.join(group)) else { continue };
		for entry in entries.flatten() {
			walk(&entry.path().join("src"), &mut files);
		}
	}
	files.sort();
	let mut out = Vec::new();
	for path in files {
		let src = fs::read_to_string(&path).unwrap();
		let rel = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
		let mut lines = Vec::new();
		// `Some(depth)` while skipping a test item; depth 0 = its body has not opened yet.
		let mut skip: Option<i32> = None;
		for line in src.lines() {
			let t = line.trim_start();
			if let Some(depth) = skip.as_mut() {
				lines.push(String::new());
				let opens = line.matches('{').count() as i32;
				if *depth == 0 && opens == 0 {
					if t.trim_end().ends_with(';') {
						skip = None;
					}
					continue;
				}
				*depth += opens - line.matches('}').count() as i32;
				if *depth <= 0 {
					skip = None;
				}
				continue;
			}
			if t.trim_end() == "#[cfg(test)]" {
				skip = Some(0);
				lines.push(String::new());
				continue;
			}
			lines.push(if t.starts_with("//") { String::new() } else { line.to_owned() });
		}
		out.push((rel, lines));
	}
	out
}

fn fail(rule: &str, hits: &[String]) {
	assert!(hits.is_empty(), "{rule}:\n  {}", hits.join("\n  "));
}

/// Files whose serde items may reach the REST wire, outside `cloudillo-types` (whose items
/// [`rest_items`] adds one by one, when a REST signature names them): a file with an axum
/// `Json`/`Query` extractor or response, or any `src/types.rs` (view/request types kept apart
/// from their handlers). Not every `crates/*/src` file: that pulled in 30+ scheduler payloads,
/// DSL config and ffmpeg probe structs, none REST.
fn in_rest_scope(rel: &str, lines: &[String]) -> bool {
	rel.starts_with("crates/")
		&& !rel.starts_with("crates/cloudillo-types/")
		&& (rel.ends_with("/src/types.rs")
			|| lines.iter().any(|l| l.contains("Json<") || l.contains("Query<")))
}

/// Fail on an ALLOW entry that names no `async fn` / `struct` / `enum` in its file, or several.
fn check_allow(rule: &str, keyword: &[&str], allow: &[(&str, &str)]) {
	let src = sources();
	let mut stale = Vec::new();
	for (file, name) in allow {
		let n = src
			.iter()
			.filter(|(rel, _)| rel == file)
			.flat_map(|(_, lines)| lines)
			.filter(|l| {
				keyword.iter().any(|k| {
					l.match_indices(&format!("{k} {name}")).any(|(at, m)| {
						!l[at + m.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
					})
				})
			})
			.count();
		if n != 1 {
			stale.push(format!("{file} {name}: {n} matches"));
		}
	}
	fail(&format!("{rule}: stale or ambiguous ALLOW entry"), &stale);
}

/// Index just past the item body that opens on `lines[from]`: where brace depth returns to 0.
fn body_end(lines: &[String], from: usize) -> usize {
	let mut depth = 0i32;
	for (j, l) in lines.iter().enumerate().skip(from) {
		depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
		if depth <= 0 && j > from {
			return j + 1;
		}
	}
	lines.len()
}

/// Rule 1: a JSON handler returns `ApiResponse<T>` — every `Json<…>` in an `async fn` return
/// type wraps `ApiResponse`, and a handler returning `Response` / `impl IntoResponse` builds no
/// `Json(` on a line without `ApiResponse`. Binary, CSV, DAV, ACME, `.well-known`,
/// export-download and apkg handlers return no `Json` at all, so they need no entry here.
#[test]
fn json_handlers_return_api_response() {
	/// `(file, fn)` — why it may return a bare `Json`.
	const ALLOW: &[(&str, &str)] = &[
		// `/.well-known/cloudillo/id-tag`: a federation discovery document, not REST.
		("crates/cloudillo-auth/src/handler.rs", "get_id_tag"),
		// Helper, not a handler: every caller unpacks it and re-wraps it in `ApiResponse`.
		("crates/cloudillo-auth/src/handler.rs", "return_login"),
		// Builds `ApiResponse` itself, then returns it as a `Value` (two response shapes).
		("crates/cloudillo-ref/src/handler.rs", "get_ref"),
	];
	check_allow("json_handlers_return_api_response", &["async fn"], ALLOW);
	let mut hits = Vec::new();
	for (rel, lines) in sources() {
		for (i, line) in lines.iter().enumerate() {
			let Some((_, rest)) = line.split_once("async fn ") else { continue };
			let name: String =
				rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
			if ALLOW.contains(&(rel.as_str(), name.as_str())) {
				continue;
			}
			// The signature runs to the first line that opens the body at paren depth 0.
			let mut sig = String::new();
			let mut depth = 0i32;
			let mut open = i;
			for (j, l) in lines.iter().enumerate().skip(i) {
				sig.push_str(l);
				sig.push(' ');
				depth += l.matches('(').count() as i32 - l.matches(')').count() as i32;
				if depth <= 0 && (l.trim_end().ends_with('{') || l.trim_end().ends_with(';')) {
					open = j;
					break;
				}
			}
			let Some((_, ret)) = sig.rsplit_once(") -> ") else { continue };
			let bare = ret
				.match_indices("Json<")
				.any(|(at, m)| !ret[at + m.len()..].trim_start().starts_with("ApiResponse"));
			if bare {
				hits.push(format!("{rel}:{} {name}", i + 1));
				continue;
			}
			let ret = ret.trim_end().trim_end_matches('{').trim_end();
			let opaque = ["impl IntoResponse", "Response"]
				.iter()
				.any(|r| ret == *r || ret == format!("ClResult<{r}>"));
			if opaque && sig.trim_end().ends_with('{') {
				let end = body_end(&lines, open);
				if let Some(j) = (open..end)
					.find(|&j| lines[j].contains("Json(") && !lines[j].contains("ApiResponse"))
				{
					hits.push(format!("{rel}:{} {name}", j + 1));
				}
			}
		}
	}
	fail("JSON handler returning a bare Json<…> instead of Json<ApiResponse<…>>", &hits);
}

/// One `#[derive(..Serialize|Deserialize..)]` item in a handler file.
struct SerdeItem {
	line: usize,
	name: String,
	is_enum: bool,
	/// Every attribute line of the item, joined.
	attrs: String,
	/// `(line, field or variant line, preceding attribute lines)`.
	members: Vec<(usize, String, String)>,
}

fn serde_items(lines: &[String]) -> Vec<SerdeItem> {
	let mut items = Vec::new();
	let mut i = 0;
	while i < lines.len() {
		let t = lines[i].trim();
		if !(t.starts_with("#[derive(") && (t.contains("Serialize") || t.contains("Deserialize"))) {
			i += 1;
			continue;
		}
		// Attributes stacked above the derive, then everything down to the declaration.
		let mut attrs = String::new();
		let mut k = i;
		while k > 0 && lines[k - 1].trim().starts_with("#[") {
			k -= 1;
			attrs.push_str(&lines[k]);
		}
		let mut j = i;
		let decl = loop {
			let Some(l) = lines.get(j) else { break None };
			let d = l.trim().trim_start_matches("pub(crate) ").trim_start_matches("pub ");
			if d.starts_with("struct ") || d.starts_with("enum ") {
				break Some(d.to_owned());
			}
			attrs.push_str(l);
			j += 1;
		};
		let Some(decl) = decl else { break };
		let is_enum = decl.starts_with("enum ");
		let name: String = decl
			.split_whitespace()
			.nth(1)
			.unwrap_or_default()
			.chars()
			.take_while(|c| c.is_alphanumeric() || *c == '_')
			.collect();
		let mut members = Vec::new();
		let mut depth = decl.matches('{').count() as i32 - decl.matches('}').count() as i32;
		let mut pending = String::new();
		j += 1;
		while depth > 0 && j < lines.len() {
			let l = &lines[j];
			// Only direct members (depth 1), not fields of a struct-like enum variant.
			if depth == 1 {
				let t = l.trim();
				let in_attr = pending.matches('[').count() > pending.matches(']').count();
				if t.starts_with("#[") || in_attr {
					pending.push_str(t);
				} else if !t.is_empty() {
					members.push((j + 1, t.to_owned(), std::mem::take(&mut pending)));
				}
			}
			depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
			j += 1;
		}
		items.push(SerdeItem { line: i + 1, name, is_enum, attrs, members });
		i = j.max(i + 1);
	}
	items
}

/// `(name, type)` of a struct field line; `None` for anything else.
fn field(line: &str) -> Option<(&str, &str)> {
	let t = line.trim_start_matches("pub(crate) ").trim_start_matches("pub ");
	let (name, ty) = t.split_once(':')?;
	(!name.is_empty()
		&& name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
	.then_some((name, ty))
}

/// Attribute text with the spaces taken out, so `rename_all = "x"` and `rename_all="x"` match.
fn squash(s: &str) -> String {
	s.replace(' ', "")
}

/// Whether `ty` names `word` as a whole identifier (`Option<char>` yes, `Timestamped` no).
fn has_word(ty: &str, word: &str) -> bool {
	let ident = |c: char| c.is_alphanumeric() || c == '_';
	ty.match_indices(word)
		.any(|(at, m)| !ty[..at].ends_with(ident) && !ty[at + m.len()..].starts_with(ident))
}

/// The capitalised identifiers in `s` — the type names it mentions.
fn type_names(s: &str) -> impl Iterator<Item = &str> {
	s.split(|c: char| !c.is_alphanumeric() && c != '_')
		.filter(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// Every serde item that may reach the REST wire, with the field names serde never fills from
/// it. In scope: each item of an [`in_rest_scope`] file, and each `cloudillo-types` item named
/// in a REST signature anywhere in the workspace (`JsonBody<T>`, `Query<T>`, `ApiResponse<T>`,
/// `ApiResponse::new(T …)`) or, transitively, in a member type of an item already in scope
/// (nested views, and `#[serde(flatten)]` storage structs such as `CreateAction`). The `Vec`
/// is the fields serde never fills from the item: those an outer struct declares beside its
/// `#[serde(flatten)]` of it, since serde hands those keys to the outer field. It is the
/// intersection over every member that names the item, and any non-flatten use contributes
/// nothing, so a field is exempt only when every reference flattens it beside that field.
fn rest_items() -> Vec<(String, SerdeItem, Vec<String>)> {
	rest_items_from(sources())
}

fn rest_items_from(src: Vec<(String, Vec<String>)>) -> Vec<(String, SerdeItem, Vec<String>)> {
	let mut names: HashSet<String> = HashSet::new();
	for line in src.iter().flat_map(|(_, lines)| lines) {
		for marker in ["JsonBody<", "Query<", "ApiResponse<", "ApiResponse::new("] {
			for (at, m) in line.match_indices(marker) {
				let rest = &line[at + m.len()..];
				let mut depth = 1;
				let end = rest
					.find(|c: char| {
						depth += match c {
							'<' | '(' => 1,
							'>' | ')' => -1,
							_ => 0,
						};
						depth == 0
					})
					.unwrap_or(rest.len());
				names.extend(type_names(&rest[..end]).map(str::to_owned));
			}
		}
	}
	let in_types = |rel: &str| rel.starts_with("crates/cloudillo-types/");
	let files: Vec<(String, bool, Vec<SerdeItem>)> = src
		.into_iter()
		.map(|(rel, lines)| {
			let scoped = in_rest_scope(&rel, &lines);
			(rel, scoped, serde_items(&lines))
		})
		.collect();
	let mut shadowed: HashMap<String, Vec<String>> = HashMap::new();
	loop {
		let before = names.len();
		let mut found = Vec::new();
		for (rel, scoped, items) in &files {
			for item in items {
				if !(*scoped || (in_types(rel) && names.contains(&item.name))) {
					continue;
				}
				let own: Vec<String> = item
					.members
					.iter()
					.filter_map(|(_, m, _)| field(m))
					.map(|(n, _)| n.to_owned())
					.collect();
				for (_, m, pre) in &item.members {
					let ty = field(m).map_or(m.as_str(), |(_, ty)| ty);
					let flat = squash(pre).contains("flatten");
					for name in type_names(ty) {
						// Intersection over every use: a non-flatten use hides nothing.
						let new: &[String] = if flat { &own } else { &[] };
						shadowed
							.entry(name.to_owned())
							.and_modify(|e| e.retain(|f| new.contains(f)))
							.or_insert_with(|| new.to_vec());
						found.push(name.to_owned());
					}
				}
			}
		}
		names.extend(found);
		if names.len() == before {
			break;
		}
	}
	let mut out = Vec::new();
	for (rel, scoped, items) in files {
		for item in items {
			if scoped || (in_types(&rel) && names.contains(&item.name)) {
				let hidden = shadowed.get(&item.name).cloned().unwrap_or_default();
				out.push((rel.clone(), item, hidden));
			}
		}
	}
	out
}

/// [`rest_items_from`] on a fixture: transitive closure into `cloudillo-types`, and the
/// flatten-shadowing intersection.
#[test]
fn rest_items_closure_and_shadowing() {
	let file = |rel: &str, src: &str| (rel.to_owned(), src.lines().map(str::to_owned).collect());
	let types = "#[derive(Deserialize)]
struct Inner {
	a: u32,
	b: u32,
	n: Nested,
}
#[derive(Deserialize)]
struct Nested {
	c: u32,
}
#[derive(Deserialize)]
struct Unused {
	d: u32,
}";
	let outer = "fn h(_: Json<Outer>) {}
#[derive(Deserialize)]
struct Outer {
	a: u32,
	#[serde(flatten)]
	inner: Inner,
}";
	let hidden = |src: Vec<(String, Vec<String>)>| -> HashMap<String, Vec<String>> {
		rest_items_from(src).into_iter().map(|(_, item, h)| (item.name, h)).collect()
	};
	let got = hidden(vec![
		file("crates/x/src/h.rs", outer),
		file("crates/cloudillo-types/src/x.rs", types),
	]);
	assert!(got.contains_key("Nested"), "closure misses Nested: {got:?}");
	assert!(!got.contains_key("Unused"), "Unused pulled in: {got:?}");
	let inner = &got["Inner"];
	assert!(inner.contains(&"a".to_owned()) && !inner.contains(&"b".to_owned()), "{inner:?}");

	// A second, non-flatten reference to Inner exposes every field again.
	let plain = "fn g(_: Json<Plain>) {}
#[derive(Deserialize)]
struct Plain {
	inner: Inner,
}";
	let got = hidden(vec![
		file("crates/x/src/h.rs", outer),
		file("crates/y/src/g.rs", plain),
		file("crates/cloudillo-types/src/x.rs", types),
	]);
	assert!(got["Inner"].is_empty(), "{:?}", got["Inner"]);
}

/// `(name, type)` of a struct member that is on the wire: not `#[serde(skip)]`, and not
/// shadowed by an outer struct's field (see [`rest_items`]).
fn wire_field<'a>(m: &'a str, pre: &str, shadowed: &[String]) -> Option<(&'a str, &'a str)> {
	let skip = squash(pre)
		.split(|c: char| !c.is_alphanumeric() && c != '_')
		.any(|w| w == "skip");
	field(m).filter(|(name, _)| !skip && !shadowed.iter().any(|s| s == name))
}

/// Rule 2: wire keys are camelCase. A REST serde struct whose multi-word field is neither
/// under `rename_all = "camelCase"` nor individually `rename`d fails, and so does an enum
/// with a multi-word variant and no `rename_all`/`untagged`. Single-word items are exempt: the
/// attribute would be a no-op there, and the test catches the item once it gains a second word.
#[test]
fn handler_serde_items_are_camel_case() {
	/// `(file, item)` — not a REST view: scheduler payloads and JWT claims, never on the API.
	/// (vCard types live outside handler files.)
	const ALLOW: &[(&str, &str)] = &[
		("crates/cloudillo-profile/src/media.rs", "TenantImageType"),
		("crates/cloudillo-profile/src/media.rs", "TenantImageUpdaterTask"),
		("crates/cloudillo-profile/src/register.rs", "PendingWelcomeEmail"),
		("crates/cloudillo-profile/src/partners.rs", "PartnerSyncTask"),
		("crates/cloudillo-auth/src/webauthn.rs", "RegChallengeToken"),
		("crates/cloudillo-auth/src/webauthn.rs", "LoginChallengeToken"),
		("crates/cloudillo-file/src/export.rs", "ExportTask"),
	];
	check_allow("handler_serde_items_are_camel_case", &["struct", "enum"], ALLOW);
	// An explicit per-member `rename = "…"` (not `rename_all`).
	let renamed = |pre: &str| squash(pre).contains("rename=\"");
	let mut hits = Vec::new();
	for (rel, item, _) in rest_items() {
		if ALLOW.contains(&(rel.as_str(), item.name.as_str())) {
			continue;
		}
		let attrs = squash(&item.attrs);
		let bad = if item.is_enum {
			// `lowercase` yields one-word wire words; anything else but camelCase does not.
			!attrs.contains("rename_all=\"camelCase\"")
				&& !attrs.contains("rename_all=\"lowercase\"")
				&& !attrs.contains("untagged")
				&& item.members.iter().any(|(_, m, pre)| {
					let v: String = m.chars().take_while(char::is_ascii_alphanumeric).collect();
					v.chars().filter(char::is_ascii_uppercase).count() > 1 && !renamed(pre)
				})
		} else {
			!attrs.contains("rename_all=\"camelCase\"")
				&& item.members.iter().any(|(_, m, pre)| {
					field(m).is_some_and(|(n, _)| n.trim_matches('_').contains('_'))
						&& !renamed(pre)
				})
		};
		if bad {
			hits.push(format!("{rel}:{} {}", item.line, item.name));
		}
	}
	fail("serde item with snake_case/PascalCase wire keys (add rename_all = \"camelCase\")", &hits);
}

/// Rule 3: no bare `Timestamp` field in a REST view or request struct — the wire carries
/// `ApiTime` (RFC 3339). `Timestamp` stays the type for storage, scheduler payloads and JWTs.
#[test]
fn rest_structs_use_api_time() {
	/// `(file, item)` — not on the REST wire: scheduler payloads, JWT claims, DB rows.
	/// The change feed is the exception: its cursor is unix seconds so clients can overlap
	/// (`since = last - 10s`) and dedupe on `updatedAt` as integers.
	const ALLOW: &[(&str, &str)] = &[
		("crates/cloudillo-file/src/handler.rs", "FileChangeRow"),
		("crates/cloudillo-file/src/handler.rs", "FileChangeGone"),
		("crates/cloudillo-file/src/handler.rs", "FileChangesResponse"),
	];
	check_allow("rest_structs_use_api_time", &["struct"], ALLOW);
	let mut hits = Vec::new();
	for (rel, item, shadowed) in rest_items() {
		if item.is_enum || ALLOW.contains(&(rel.as_str(), item.name.as_str())) {
			continue;
		}
		for (line, m, pre) in &item.members {
			let Some((name, ty)) = wire_field(m, pre, &shadowed) else { continue };
			if has_word(ty, "Timestamp") {
				hits.push(format!("{rel}:{line} {}.{name}", item.name));
			}
		}
	}
	fail("bare Timestamp in a REST struct (use ApiTime)", &hits);
}

// Rule 5 (no literal segment beside a capture) is retired: the router prefers the literal.

/// Rule 6: no letter code on the wire. A `char` field of a REST struct (bare, or inside
/// `Option` / `Patch` / `Vec`) goes through a word module of `cloudillo_types::api_enums`
/// (`with = "…::api_enums::visibility::opt"`, `deserialize_with = "…::patch::deserialize"`).
#[test]
fn rest_char_fields_use_api_enums() {
	/// `(file, item)` — why its `char` fields may stay letters on the wire.
	const ALLOW: &[(&str, &str)] = &[];
	check_allow("rest_char_fields_use_api_enums", &["struct"], ALLOW);
	let mut hits = Vec::new();
	for (rel, item, shadowed) in rest_items() {
		if item.is_enum || ALLOW.contains(&(rel.as_str(), item.name.as_str())) {
			continue;
		}
		for (line, m, pre) in &item.members {
			let Some((name, ty)) = wire_field(m, pre, &shadowed) else { continue };
			if has_word(ty, "char") && !pre.contains("api_enums::") {
				hits.push(format!("{rel}:{line} {}.{name}", item.name));
			}
		}
	}
	fail(
		"letter-code char field in a REST struct (use a cloudillo_types::api_enums module)",
		&hits,
	);
}

/// Rule 7: a time-named REST field (`*_at`, `ts`) is `ApiTime`, not a string or an integer.
/// Rule 3 catches a bare `Timestamp` whatever the field is called; this one catches the
/// `String` / `str` / `i64` / `u64` times that bypass `ApiTime` parsing and formatting.
#[test]
fn rest_time_fields_are_api_time() {
	/// `(file, item)` — why its time-named field is not an instant.
	const ALLOW: &[(&str, &str)] = &[
		// `splitAt` is an iCalendar RECURRENCE-ID (a DATE, or a floating / TZID local time).
		("crates/cloudillo-calendar/src/types.rs", "SplitSeriesRequest"),
	];
	check_allow("rest_time_fields_are_api_time", &["struct"], ALLOW);
	let mut hits = Vec::new();
	for (rel, item, shadowed) in rest_items() {
		if item.is_enum || ALLOW.contains(&(rel.as_str(), item.name.as_str())) {
			continue;
		}
		for (line, m, pre) in &item.members {
			let Some((name, ty)) = wire_field(m, pre, &shadowed) else { continue };
			let timed = name.ends_with("_at") || name == "ts";
			if timed && ["String", "str", "i64", "u64"].iter().any(|w| has_word(ty, w)) {
				hits.push(format!("{rel}:{line} {}.{name}", item.name));
			}
		}
	}
	fail("string or integer time in a REST struct (use ApiTime)", &hits);
}

/// The name of the fn a line declares: `fn <ident>` after optional `pub`, `pub(crate)`,
/// `async`, `const` or `unsafe` tokens. Comments are not headers.
fn fn_header(line: &str) -> Option<&str> {
	let mut rest = line.trim_start();
	if rest.starts_with("//") {
		return None;
	}
	while let Some(r) = ["pub(crate) ", "pub ", "async ", "const ", "unsafe "]
		.iter()
		.find_map(|p| rest.strip_prefix(p))
	{
		rest = r.trim_start();
	}
	let rest = rest.strip_prefix("fn ")?;
	let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(rest.len());
	(end > 0).then(|| &rest[..end])
}

/// Rule 8: no `Debug` output on the wire. A `format!` with `{:?}` in a REST file couples the
/// response to Rust variant names (`Tenant`, `User`); use serde words or an `as_str()`.
#[test]
fn rest_values_not_debug_formatted() {
	/// `(file, fn)` — why it may format with `Debug`.
	const ALLOW: &[(&str, &str)] = &[];
	check_allow("rest_values_not_debug_formatted", &["fn"], ALLOW);
	let mut hits = Vec::new();
	for (rel, lines) in sources() {
		if !in_rest_scope(&rel, &lines) {
			continue;
		}
		let mut func = String::new();
		// Paren depth inside a `format!(` call that spans lines; 0 = outside one.
		let mut depth = 0i32;
		for (i, line) in lines.iter().enumerate() {
			if let Some(name) = fn_header(line) {
				func = name.to_owned();
			}
			let start = if depth > 0 { Some(0) } else { line.find("format!(") };
			let mut in_format = depth > 0;
			if let Some(at) = start {
				in_format = true;
				for c in line[at..].chars() {
					depth += match c {
						'(' => 1,
						')' => -1,
						_ => 0,
					};
				}
				depth = depth.max(0);
			}
			let debug = line.contains(":?}") || line.contains(":#?}");
			if debug && in_format && !ALLOW.contains(&(rel.as_str(), func.as_str())) {
				hits.push(format!("{rel}:{} {func}", i + 1));
			}
		}
	}
	fail("format!(\"{:?}\") in a REST file (emit a serde word or an as_str())", &hits);
}

/// Rule 4: `cloudillo-types/src/error.rs` is the only source of error codes — no `"E-` string
/// literal anywhere else in non-test code.
#[test]
fn error_codes_only_in_registry() {
	/// `(file, literal prefix)` — strings that start with `"E-` but are not codes.
	const ALLOW: &[(&str, &str)] = &[("crates/cloudillo-core/src/audit.rs", "\"E-mail")];
	let mut hits = Vec::new();
	for (rel, lines) in sources() {
		if rel == "crates/cloudillo-types/src/error.rs" {
			continue;
		}
		for (i, line) in lines.iter().enumerate() {
			let bad = line.match_indices("\"E-").any(|(at, _)| {
				!ALLOW.iter().any(|(f, lit)| *f == rel && line[at..].starts_with(lit))
			});
			if bad {
				hits.push(format!("{rel}:{} {}", i + 1, line.trim()));
			}
		}
	}
	fail("\"E-… literal outside error.rs (use cloudillo_types::error::codes)", &hits);
}

/// REST handlers take `Query` / JSON bodies through the cloudillo wrappers, which map
/// rejections to the structured error codes. Only `extract.rs` may name the axum ones.
#[test]
fn rest_extractors_use_cloudillo_wrappers() {
	/// Whether a `use axum…;` statement imports `Query` or `Json` from `axum::extract`.
	fn imports_raw(stmt: &str) -> bool {
		stmt.match_indices("extract::").any(|(at, m)| {
			let rest = &stmt[at + m.len()..];
			let names = match rest.strip_prefix('{') {
				Some(inner) => {
					let mut depth = 1;
					let end = inner
						.char_indices()
						.find(|&(_, c)| {
							depth += match c {
								'{' => 1,
								'}' => -1,
								_ => 0,
							};
							depth == 0
						})
						.map_or(inner.len(), |(i, _)| i);
					&inner[..end]
				}
				None => rest,
			};
			names
				.split(|c: char| !c.is_alphanumeric() && c != '_')
				.any(|w| w == "Query" || w == "Json")
		})
	}
	let mut hits = Vec::new();
	for (rel, lines) in sources() {
		if rel == "crates/cloudillo-types/src/extract.rs" {
			continue;
		}
		for (i, line) in lines.iter().enumerate() {
			let path =
				line.contains("axum::extract::Query") || line.contains("axum::extract::Json");
			let import = line.trim_start().starts_with("use axum") && {
				let end = lines[i..]
					.iter()
					.position(|l| l.contains(';'))
					.map_or(lines.len(), |p| i + p + 1);
				imports_raw(&lines[i..end].join(" "))
			};
			if path || import {
				hits.push(format!("{rel}:{} {}", i + 1, line.trim()));
			}
		}
	}
	fail("raw axum Query/Json extractor (use cloudillo_types::extract::{Query, JsonBody})", &hits);
}

// A ref code is a bearer credential, so it must never reach a log. Tracing macros
// (`trace!` … `error!`) must not name a credential field ([`SECRET_FIELDS`]: the ref id, a
// code, a token, an invite ref) — as a field (`<field> = %x` / `= ?x`), an argument (`x.<field>`
// counts, a method call `.<field>()` does not), or an inline `{<field>}` capture. False positives
// go in [`SECRET_LOG_ALLOW`]. Log `cloudillo_types::hasher::ref_log_id(&hash)` instead;
// arguments wrapped in `ref_log_id(..)` are allowed. `ref_surrogate(..)` is not: logs keep the
// one `ref_log_id` form per ref.

/// Split so this file never contains the pattern it hunts for.
const REF_FIELD: &str = concat!("ref", "_id");
/// Identifiers a tracing macro must not name.
const SECRET_FIELDS: [&str; 4] = [REF_FIELD, "code", "token", "invite_ref"];
/// `(file, trimmed line text)` of a tracing macro that names a [`SECRET_FIELDS`] word
/// without logging a secret.
const SECRET_LOG_ALLOW: &[(&str, &str)] = &[
	// The HTTP-01 challenge token is public: the CA fetches it over plain HTTP.
	("crates/cloudillo-core/src/acme.rs", r#"debug!("ACME challenge {} {}", identifier, token);"#),
	// WebSocket close codes.
	(
		"crates/cloudillo-core/src/ws_bus.rs",
		r#"info!("Bus connection revoked ({}: {}): {}", code, reason, user_id);"#,
	),
	(
		"crates/cloudillo-crdt/src/websocket.rs",
		r#"info!("CRDT connection closed ({ended:?}, {code}: {reason}): {}", conn.user_id());"#,
	),
	(
		"crates/cloudillo-rtdb/src/websocket.rs",
		r#"info!("RTDB connection revoked ({}: {}): {}", code, reason, user_id);"#,
	),
	// Stored enum codes.
	(
		"crates/cloudillo-types/src/api_enums.rs",
		r#"tracing::warn!(code = %c, "unknown stored enum code");"#,
	),
	(
		"crates/cloudillo-types/src/api_enums.rs",
		r#"tracing::warn!(code = %code, "malformed stored enum code");"#,
	),
];

/// Whether `code` names `word` as an identifier that is not a method call (`.word()`).
fn names_field(code: &str, word: &str) -> bool {
	let ident = |c: char| c.is_alphanumeric() || c == '_';
	code.match_indices(word).any(|(at, m)| {
		let after = code[at + m.len()..].trim_start();
		!code[..at].ends_with(ident) && !after.starts_with(ident) && !after.starts_with('(')
	})
}

/// Split a macro body (from just after `(` up to its matching `)`) into code with string
/// literals removed and the literals themselves. Returns `None` if the body never closes.
fn split_body(chars: &[char], mut i: usize) -> Option<(String, Vec<String>)> {
	let is_ident = |c: char| c.is_alphanumeric() || c == '_';
	let mut code = String::new();
	let mut strings = Vec::new();
	let mut depth = 1;
	while i < chars.len() {
		let c = chars[i];
		match c {
			'"' => {
				let mut s = String::new();
				i += 1;
				while i < chars.len() && chars[i] != '"' {
					if chars[i] == '\\' {
						i += 1;
					}
					if let Some(&ch) = chars.get(i) {
						s.push(ch);
					}
					i += 1;
				}
				strings.push(s);
				code.push(' ');
			}
			'r' if matches!(chars.get(i + 1), Some('"' | '#')) && !code.ends_with(is_ident) => {
				let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
				let open = i + 1 + hashes;
				if chars.get(open) != Some(&'"') {
					code.push(c);
					i += 1;
					continue;
				}
				let close: String =
					std::iter::once('"').chain("#".repeat(hashes).chars()).collect();
				let rest: String = chars[open + 1..].iter().collect();
				let end = rest.find(&close)?;
				strings.push(rest[..end].to_owned());
				code.push(' ');
				i = open + 1 + rest[..end].chars().count() + close.chars().count() - 1;
			}
			'\'' if chars.get(i + 1) == Some(&'\\') || chars.get(i + 2) == Some(&'\'') => {
				// Char literal: skip to its closing quote.
				i += 2;
				while i < chars.len() && chars[i] != '\'' {
					i += 1;
				}
				code.push(' ');
			}
			'(' | '[' | '{' => {
				depth += 1;
				code.push(c);
			}
			')' | ']' | '}' => {
				depth -= 1;
				if depth == 0 {
					return Some((code, strings));
				}
				code.push(c);
			}
			_ => code.push(c),
		}
		i += 1;
	}
	None
}

/// `code` with every `ref_log_id(...)` call removed.
fn drop_log_id_calls(code: &str) -> String {
	let mut out = String::new();
	let mut rest = code;
	while let Some(at) = rest.find("ref_log_id(") {
		out.push_str(&rest[..at]);
		let after = &rest[at + "ref_log_id(".len()..];
		let mut depth = 1;
		let mut end = after.len();
		for (j, c) in after.char_indices() {
			match c {
				'(' => depth += 1,
				')' => {
					depth -= 1;
					if depth == 0 {
						end = j + 1;
						break;
					}
				}
				_ => {}
			}
		}
		rest = &after[end..];
	}
	out.push_str(rest);
	out
}

#[test]
fn tracing_macros_never_log_ref_codes() {
	let is_ident = |c: char| c.is_alphanumeric() || c == '_';
	let mut hits = Vec::new();
	let mut used_allow = vec![false; SECRET_LOG_ALLOW.len()];
	for (rel, lines) in sources() {
		let text = lines.join("\n");
		let chars: Vec<char> = text.chars().collect();
		for name in ["trace", "debug", "info", "warn", "error"] {
			let pat = format!("{name}!(");
			for (at, _) in text.match_indices(&pat) {
				if text[..at].ends_with(is_ident) {
					continue;
				}
				let start = text[..at + pat.len()].chars().count();
				let Some((code, strings)) = split_body(&chars, start) else { continue };
				let code = drop_log_id_calls(&code);
				let leaks = code.contains("ref_surrogate(")
					|| SECRET_FIELDS.iter().any(|f| {
						let capture = format!("{{{f}");
						names_field(&code, f)
							|| strings.iter().any(|s| {
								s.match_indices(&capture).any(|(i, m)| {
									matches!(s[i + m.len()..].chars().next(), Some('}' | ':'))
								})
							})
					});
				if leaks {
					let line = text[..at].matches('\n').count() + 1;
					let src = lines.get(line - 1).map_or("", |l| l.trim());
					let allowed = SECRET_LOG_ALLOW.iter().position(|(f, l)| *f == rel && *l == src);
					match allowed {
						Some(i) => used_allow[i] = true,
						None => hits.push(format!("{rel}:{line}: {src}")),
					}
				}
			}
		}
	}
	fail("tracing macro logs a credential; wrap a stored ref hash in ref_log_id(&..)", &hits);
	let stale: Vec<String> = SECRET_LOG_ALLOW
		.iter()
		.zip(used_allow)
		.filter(|(_, used)| !used)
		.map(|((f, l), _)| format!("{f}: {l}"))
		.collect();
	fail("stale SECRET_LOG_ALLOW entry", &stale);
}

/// External processes start only through `run_tool` (empty env, null stdin, prlimit, process
/// group kill at a deadline, capped output).
#[test]
fn processes_only_through_run_tool() {
	let mut hits = Vec::new();
	for (rel, lines) in sources() {
		if rel == "crates/cloudillo-types/src/run_tool.rs" {
			continue;
		}
		for (i, l) in lines.iter().enumerate() {
			if l.contains("Command::new") {
				hits.push(format!("{rel}:{}", i + 1));
			}
		}
	}
	fail("Command::new outside run_tool.rs; use cloudillo_types::run_tool", &hits);
}

// vim: ts=4
