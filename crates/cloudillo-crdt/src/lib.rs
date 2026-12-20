// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

mod prelude;
pub mod websocket;

pub use websocket::{
	LARGE_HTTP_MAX, LARGE_UPDATE_BYTES, apply_http_update, doc_is_open, handle_crdt_connection,
	http_update_slot, large_apply_permit, open_doc_usage,
};

// vim: ts=4
