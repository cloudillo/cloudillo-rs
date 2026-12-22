// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Reading stored Yjs documents, shared by the CRDT and the file crate.

use yrs::updates::decoder::Decode;
use yrs::{Any, Doc, Map, Out, ReadTxn, Transact, Update, any::Number};

use crate::prelude::*;
use cloudillo_types::crdt_adapter::CrdtUpdate;
use cloudillo_types::meta_adapter::DOC_SCHEMA_MAX;

/// Apply the stored `updates` to the empty `doc`. One that fails is logged and skipped.
pub fn replay_into(doc: Doc, updates: &[CrdtUpdate], doc_id: &str) -> Doc {
	let mut txn = doc.transact_mut();
	for (idx, stored) in updates.iter().enumerate() {
		match Update::decode_v1(&stored.data) {
			Ok(update) => {
				if let Err(e) = txn.apply_update(update) {
					warn!("Update #{} for doc {} failed to apply: {}", idx, doc_id, e);
				}
			}
			Err(e) => warn!("Update #{} for doc {} failed to decode: {}", idx, doc_id, e),
		}
	}
	drop(txn);
	doc
}

/// The document's schema: `schema` in the root map `m`, `None` if missing or invalid. Mirrors
/// `isValidSchema` in the frontend's `doc-schema.ts`.
pub fn read_schema(doc: &Doc) -> Option<i64> {
	let txn = doc.transact();
	let schema = match txn.get_map("m").and_then(|m| m.get(&txn, "schema")) {
		Some(Out::Any(Any::Number(Number::Int(i)))) => i,
		// JS numbers may arrive as floats; `try_i64` turns the integral ones into `Int`.
		Some(Out::Any(Any::Number(Number::Float(f)))) => match Number::try_i64(f) {
			Number::Int(i) => i,
			Number::Float(_) => return None,
		},
		_ => return None,
	};
	(0..=DOC_SCHEMA_MAX).contains(&schema).then_some(schema)
}

// vim: ts=4
