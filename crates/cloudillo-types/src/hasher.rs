// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Hasher format for content-addressing. Capable of handling multiple versions and object variants.

use base64::Engine;
use sha2::{Digest, Sha256};

pub enum Hasher {
	V1(Sha256),
}

impl Default for Hasher {
	fn default() -> Self {
		Self::new()
	}
}

impl Hasher {
	pub fn new() -> Self {
		Self::V1(Sha256::new())
	}

	pub fn new_v1() -> Self {
		Self::V1(Sha256::new())
	}

	pub fn update(&mut self, data: &[u8]) {
		match self {
			Self::V1(hasher) => hasher.update(data),
		}
	}

	pub fn finalize(self, prefix: &str) -> String {
		match self {
			//Self::V2(hasher) => "2.".to_string() + &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
			Self::V1(hasher) => {
				prefix.to_string()
					+ "1~" + &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
			}
		}
	}
}

pub fn hash_v1(prefix: &str, data: &[u8]) -> Box<str> {
	let mut hasher = Hasher::new();
	hasher.update(data);
	let result = hasher.finalize(prefix);

	result.into()
}

pub fn hash(prefix: &str, data: &[u8]) -> Box<str> {
	hash_v1(prefix, data)
}

/// Stable stand-in for a share-link's stored [`ref_hash`] shown to someone who may not use it: a
/// hash of that hash, not reversible to it. For API responses only; logs use [`ref_log_id`], so
/// one ref has one log form.
pub fn ref_surrogate(ref_id: &str) -> Box<str> {
	hash("r", ref_id.as_bytes())
}

/// Stored form of a ref code: lowercase hex SHA-256. `refs.ref_id` and the `subject_id` of `'L'`
/// share entries hold this, never the code itself. Persisted as a key (meta DB migration v72),
/// so the format must never change.
pub fn ref_hash(code: &str) -> Box<str> {
	use std::fmt::Write;

	Sha256::digest(code.as_bytes())
		.iter()
		.fold(String::with_capacity(64), |mut s, b| {
			let _ = write!(s, "{b:02x}");
			s
		})
		.into()
}

/// Log form of a ref: the first 8 chars of the stored `ref_hash`. 32 bits of the key is enough
/// to tell refs apart in logs and cannot be redeemed.
pub fn ref_log_id(ref_id: &str) -> &str {
	ref_id.get(..8).unwrap_or(ref_id)
}

/// Splits a content id `{letters}{digits}~{hash}` (e.g. `b1~abc`) into `(prefix, version, hash)`.
/// `None` when `s` is not shaped like a content id. The version is not checked here: only
/// version 1 can be verified, so callers treat any other version as unsupported.
pub fn parse_content_id(s: &str) -> Option<(&str, u32, &str)> {
	let (head, hash) = s.split_once('~')?;
	let digits_at = head.find(|c: char| c.is_ascii_digit())?;
	let (prefix, version) = head.split_at(digits_at);
	if prefix.is_empty()
		|| hash.is_empty()
		|| !prefix.bytes().all(|b| b.is_ascii_alphabetic())
		|| !version.bytes().all(|b| b.is_ascii_digit())
	{
		return None;
	}
	Some((prefix, version.parse().ok()?, hash))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn content_id_parsing() {
		assert_eq!(parse_content_id("b1~abc"), Some(("b", 1, "abc")));
		assert_eq!(parse_content_id("ab12~x-y_z"), Some(("ab", 12, "x-y_z")));
		assert_eq!(parse_content_id(&hash("f", b"x")).map(|(p, v, _)| (p, v)), Some(("f", 1)));
		for bad in ["b~abc", "1~abc", "b1~", "b1abc", "b1x~abc", "", "~"] {
			assert_eq!(parse_content_id(bad), None, "{bad}");
		}
	}

	#[test]
	fn ref_hash_is_sha256_hex() {
		assert_eq!(
			&*ref_hash("abc"),
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		);
	}
}

// vim: ts=4
