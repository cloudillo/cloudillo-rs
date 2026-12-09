// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Internal service functions for ref management

use crate::prelude::*;
use cloudillo_types::hasher::{ref_hash, ref_log_id};
use cloudillo_types::meta_adapter::CreateRefOptions;
use cloudillo_types::utils;

/// Parameters for creating a ref internally
#[derive(Default)]
pub struct CreateRefInternalParams<'a> {
	/// The id_tag for constructing the URL
	pub id_tag: &'a str,
	/// Type of reference (e.g., "welcome", "email-verify")
	pub typ: &'a str,
	/// Optional human-readable description
	pub description: Option<&'a str>,
	/// Optional expiration timestamp
	pub expires_at: Option<Timestamp>,
	/// URL path prefix (e.g., "/onboarding/welcome")
	pub path_prefix: &'a str,
	/// Query parameter to carry the ref code in, instead of a trailing path segment:
	/// `Some("invite")` yields `{path_prefix}?invite={code}`.
	pub query_param: Option<&'a str>,
	/// Optional resource identifier to store with the ref
	pub resource_id: Option<&'a str>,
	/// Number of uses allowed (default: 1)
	pub count: Option<u32>,
	/// Launch params as serialized query string (e.g., "mode=present")
	pub params: Option<&'a str>,
	/// id_tag of the account minting the ref (informational, shown in the share dialog)
	pub created_by: Option<&'a str>,
}

/// Internal API function to create a ref programmatically
///
/// This is a helper function for internal use (not an HTTP endpoint).
/// It creates a ref with the given parameters and returns the code and full URL.
/// The code is the bearer credential; the stored `ref_id` is `ref_hash(code)` and is never
/// returned from here.
///
/// # Arguments
/// * `app` - Application state
/// * `tn_id` - Tenant ID
/// * `params` - Parameters for creating the reference
///
/// # Returns
/// * `code` - The generated reference code (what goes into links)
/// * `url` - The complete URL for the reference
pub async fn create_ref_internal(
	app: &App,
	tn_id: TnId,
	params: CreateRefInternalParams<'_>,
) -> ClResult<(String, String)> {
	// The code is the credential; the adapter stores only its hash (plus a sealed copy for
	// re-copyable types).
	let code = utils::random_id()?;

	// Create ref options
	let ref_opts = CreateRefOptions {
		typ: params.typ.to_string(),
		description: params.description.map(ToString::to_string),
		expires_at: params.expires_at,
		count: Some(params.count.unwrap_or(1)),
		resource_id: params.resource_id.map(ToString::to_string),
		params: params.params.map(ToString::to_string),
		created_by: params.created_by.map(ToString::to_string),
		..Default::default()
	};

	// Store the reference in database
	app.meta_adapter.create_ref(tn_id, &code, &ref_opts).await.map_err(|e| {
		warn!(
			error = %e,
			tn_id = ?tn_id,
			ref_hash = %ref_log_id(&ref_hash(&code)),
			typ = %params.typ,
			"Failed to create reference"
		);
		e
	})?;

	// Construct the full URL
	let url = match params.query_param {
		Some(name) => {
			format!("https://{}{}?{}={}", params.id_tag, params.path_prefix, name, code)
		}
		None => format!("https://{}{}/{}", params.id_tag, params.path_prefix, code),
	};

	info!(
		tn_id = ?tn_id,
		ref_hash = %ref_log_id(&ref_hash(&code)),
		typ = %params.typ,
		"Created reference successfully"
	);

	Ok((code, url))
}

// vim: ts=4
