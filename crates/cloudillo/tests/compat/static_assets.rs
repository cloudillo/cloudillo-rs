// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! br-only dist assets reach a client without br decoded, through both handlers that serve
//! `dist/`: `api_asset_handler` on the API domain and `static_fallback_handler` on the app
//! domain, with each handler's own headers kept on the decoded answer.

use axum::Router;
use axum::http::{Method, StatusCode, header};
use tower::ServiceExt;

use crate::server::{self, ALICE};

/// `b"hello"` as one uncompressed brotli meta-block.
const HELLO_BR: &[u8] = include_bytes!("../fixtures/hello.br");

fn write(dist: &std::path::Path, rel: &str, bytes: &[u8]) {
	let path = dist.join(rel);
	std::fs::create_dir_all(path.parent().unwrap()).unwrap();
	std::fs::write(path, bytes).unwrap();
}

/// No `Accept-Encoding`. The app router needs nothing beyond `server::req`'s `IdTag` and
/// `ConnectInfo` to reach its fallback.
async fn fetch(
	router: &Router,
	method: Method,
	uri: &str,
) -> (axum::http::response::Parts, Vec<u8>) {
	let mut req = server::req(ALICE, method, uri, None, axum::body::Body::empty());
	req.headers_mut().remove(header::CONTENT_TYPE);
	let (parts, body) = router.clone().oneshot(req).await.unwrap().into_parts();
	(parts, axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec())
}

#[tokio::test]
async fn br_only_assets_are_decoded_through_the_api_asset_handler() {
	let s = server::server().await;
	let dist = &s.app.opts.dist_dir;
	write(dist, "fonts/x.woff2.br", HELLO_BR);
	write(dist, "apps/x/index.html.br", HELLO_BR);

	let (parts, body) = fetch(&s.api, Method::GET, "/fonts/x.woff2").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert_eq!(body, b"hello");
	assert_eq!(parts.headers[header::CONTENT_TYPE], "font/woff2");
	assert_eq!(parts.headers[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
	assert_eq!(parts.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
	assert_eq!(parts.headers["cross-origin-opener-policy"], "same-origin");
	assert!(parts.headers.get(header::CONTENT_ENCODING).is_none());

	let (parts, body) = fetch(&s.api, Method::HEAD, "/fonts/x.woff2").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert!(parts.headers.get(header::CONTENT_LENGTH).is_none());
	assert!(body.is_empty());

	let (parts, body) = fetch(&s.api, Method::GET, "/apps/x/index.html").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert_eq!(body, b"hello");
	assert_eq!(parts.headers[header::CONTENT_TYPE], "text/html");
	assert_eq!(parts.headers[header::CACHE_CONTROL], "no-cache, must-revalidate");
	// No manifest in the registry vouches for `x`.
	assert_eq!(
		parts.headers[header::CONTENT_SECURITY_POLICY],
		cloudillo::file::apkg::UNTRUSTED_APP_CSP
	);
	assert!(parts.headers.get(header::CONTENT_ENCODING).is_none());
}

#[tokio::test]
async fn br_only_assets_are_decoded_through_the_app_domain_fallback() {
	let s = server::server().await;
	let dist = &s.app.opts.dist_dir;
	// `assets-*` is one of `APP_DOMAIN_ASSET_ROOTS`.
	write(dist, "assets-1/a.js.br", HELLO_BR);
	write(dist, "fonts/x.woff2.br", HELLO_BR);
	write(dist, "index.html", b"<p>shell</p>");

	let (parts, body) = fetch(&s.app_router, Method::GET, "/assets-1/a.js").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert_eq!(body, b"hello");
	assert_eq!(parts.headers[header::CONTENT_TYPE], "text/javascript");
	assert_eq!(parts.headers[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
	assert!(parts.headers.get(header::CONTENT_ENCODING).is_none());

	let (parts, body) = fetch(&s.app_router, Method::GET, "/fonts/x.woff2").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert_eq!(body, b"hello");
	assert_eq!(parts.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
	assert!(parts.headers.get(header::CONTENT_ENCODING).is_none());

	let (parts, body) = fetch(&s.app_router, Method::HEAD, "/assets-1/a.js").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert!(parts.headers.get(header::CONTENT_LENGTH).is_none());
	assert!(body.is_empty());

	// A miss under an asset root stays a 404, never the shell.
	let (parts, body) = fetch(&s.app_router, Method::GET, "/assets-1/missing.js").await;
	assert_eq!(parts.status, StatusCode::NOT_FOUND);
	assert_ne!(body, b"<p>shell</p>");

	// A shell route still gets the SPA fallback.
	let (parts, body) = fetch(&s.app_router, Method::GET, "/~/app/feed").await;
	assert_eq!(parts.status, StatusCode::OK);
	assert_eq!(body, b"<p>shell</p>");
}
