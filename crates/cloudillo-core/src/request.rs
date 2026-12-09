// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Request client implementation

use futures::TryStreamExt;
use hickory_resolver::{TokioResolver, proto::dnssec::Proof};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::http::StatusCode;
use hyper::{Method, body::Body, body::Bytes};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector, connect::dns::Name};
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncRead;
use tokio::time::timeout;

/// Default HTTP request timeout (10 seconds)
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Cap on a collected response body; blobs go through `get_stream`, not `collect_body`.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

use crate::federation_policy::check_peer;
use crate::prelude::*;
use crate::settings::service::SettingsService;
use cloudillo_types::action_types::CreateAction;
use cloudillo_types::auth_adapter::AuthAdapter;
use cloudillo_types::validation::{id_tag_to_ascii, validate_id_tag};

/// Resolver of the federation client: hickory, built from the system configuration
/// (`/etc/resolv.conf`). With `ENABLE_DNSSEC` it validates DNSSEC: bogus answers are
/// refused, unsigned (insecure) zones still resolve. Addresses [`is_filtered_ip`] refuses are
/// dropped (SSRF guard) unless `ALLOW_PRIVATE_FEDERATION=1`; a name left with none fails to resolve.
#[derive(Clone)]
pub struct DnssecResolver(TokioResolver);

/// `ALLOW_PRIVATE_FEDERATION=1` (exactly): dev/test escape hatch that lifts the
/// [`is_filtered_ip`] filter for federation and Web Push.
pub fn allow_private_federation() -> bool {
	std::env::var("ALLOW_PRIVATE_FEDERATION").as_deref() == Ok("1")
}

/// Whether an outbound connection to `ip` must be refused: private, loopback, link-local,
/// CGNAT (100.64/10), "this network" (0/8), benchmarking (198.18/15), IETF (192.0.0/24),
/// reserved (240/4, broadcast included), multicast; on IPv6 also ULA (fc00::/7), site-local
/// (fec0::/10), the deprecated IPv4-compatible `::/96`, and NAT64 (64:ff9b::/96) or 6to4
/// (2002::/16) addresses whose embedded IPv4 is filtered. IPv4-mapped addresses are unwrapped.
pub fn is_filtered_ip(ip: IpAddr) -> bool {
	match ip.to_canonical() {
		IpAddr::V4(v4) => {
			let [a, b, c, _] = v4.octets();
			v4.is_private()
				|| v4.is_loopback()
				|| v4.is_link_local()
				|| v4.is_multicast()
				|| is_cgnat(v4)
				|| a == 0 || a >= 240
				|| (a == 198 && (b & 0xfe) == 18)
				|| (a == 192 && b == 0 && c == 0)
		}
		IpAddr::V6(v6) => {
			let seg = v6.segments();
			let o = v6.octets();
			let embedded = |i: usize| Ipv4Addr::new(o[i], o[i + 1], o[i + 2], o[i + 3]);
			v6.is_multicast()
				|| v6.is_unique_local()
				|| v6.is_unicast_link_local()
				|| (seg[0] & 0xffc0) == 0xfec0
				// `::/96`: unspecified, loopback and IPv4-compatible
				|| seg[..6].iter().all(|s| *s == 0)
				|| (seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && is_filtered_ip(embedded(12).into()))
				|| (seg[0] == 0x2002 && is_filtered_ip(embedded(2).into()))
		}
	}
}

/// 100.64.0.0/10 (RFC 6598 shared address space)
fn is_cgnat(ip: Ipv4Addr) -> bool {
	let [a, b, ..] = ip.octets();
	a == 100 && (b & 0xc0) == 64
}

/// HTTP connector resolving through [`DnssecResolver`] (address filter included), accepting
/// https URIs so a TLS layer (`HttpsConnectorBuilder::wrap_connector`) can wrap it.
pub fn filtered_http_connector(dnssec: bool) -> ClResult<HttpConnector<DnssecResolver>> {
	let mut http = HttpConnector::new_with_resolver(DnssecResolver(build_dnssec_resolver(dnssec)?));
	// The TLS wrapper's `https_only()` enforces the scheme; the inner connector must accept https.
	http.enforce_http(false);
	Ok(http)
}

fn build_dnssec_resolver(validate: bool) -> ClResult<TokioResolver> {
	let mut builder = TokioResolver::builder_tokio()
		.map_err(|e| Error::ConfigError(format!("system DNS config: {e}")))?;
	builder.options_mut().validate = validate;
	builder
		.build()
		.map_err(|e| Error::ConfigError(format!("DNSSEC resolver build: {e}")))
}

impl tower::Service<Name> for DnssecResolver {
	type Response = std::vec::IntoIter<SocketAddr>;
	type Error = std::io::Error;
	type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

	fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		Poll::Ready(Ok(()))
	}

	fn call(&mut self, name: Name) -> Self::Future {
		let resolver = self.0.clone();
		Box::pin(async move {
			let lookup = resolver.lookup_ip(name.as_str()).await.map_err(std::io::Error::other)?;
			// The validator annotates rather than drops: refuse the whole answer on any bogus record.
			if any_bogus(lookup.as_lookup().answers().iter().map(|r| r.proof)) {
				return Err(std::io::Error::other(format!(
					"DNSSEC validation failed for {}",
					name.as_str()
				)));
			}
			let allow_private = allow_private_federation();
			// Port 0: `HttpConnector` sets the URI's port on every address.
			let addrs: Vec<_> = lookup
				.iter()
				.filter(|ip| allow_private || !is_filtered_ip(*ip))
				.map(|ip| SocketAddr::new(ip, 0))
				.collect();
			if addrs.is_empty() {
				return Err(std::io::Error::other(format!(
					"{} resolves only to refused (private/local) addresses",
					name.as_str()
				)));
			}
			Ok(addrs.into_iter())
		})
	}
}

/// Whether any record of an answer failed DNSSEC validation
fn any_bogus(proofs: impl IntoIterator<Item = Proof>) -> bool {
	proofs.into_iter().any(|p| p.is_bogus())
}

fn to_boxed<B>(body: B) -> BoxBody<Bytes, Error>
where
	B: Body<Data = Bytes> + Send + Sync + 'static,
	B::Error: Send + 'static,
{
	body.map_err(|_err| Error::NetworkError("body stream error".into())).boxed()
}

#[derive(Deserialize)]
struct TokenData {
	token: Box<str>,
}

#[derive(Deserialize)]
struct TokenRes {
	data: TokenData,
}

/// Result of a conditional GET request
#[derive(Debug)]
pub enum ConditionalResult<T> {
	/// 200 OK - new data with new etag
	Modified { data: T, etag: Option<Box<str>> },
	/// 304 Not Modified - etag unchanged
	NotModified,
}

impl<T> ConditionalResult<T> {
	pub fn map<U>(self, f: impl FnOnce(T) -> U) -> ConditionalResult<U> {
		match self {
			Self::Modified { data, etag } => ConditionalResult::Modified { data: f(data), etag },
			Self::NotModified => ConditionalResult::NotModified,
		}
	}
}

#[derive(Clone)]
pub struct Request {
	pub auth_adapter: Arc<dyn AuthAdapter>,
	client: Client<HttpsConnector<HttpConnector<DnssecResolver>>, BoxBody<Bytes, Error>>,
	proxy_tokens: Arc<crate::ProxyTokenCache>,
	/// Source of the `federation.peers` policy checked by [`Self::peer_host`].
	settings: Arc<SettingsService>,
}

// Manual: `SettingsService` is not `Debug`.
impl std::fmt::Debug for Request {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Request")
			.field("auth_adapter", &self.auth_adapter)
			.finish_non_exhaustive()
	}
}

impl Request {
	pub fn new(
		auth_adapter: Arc<dyn AuthAdapter>,
		proxy_tokens: Arc<crate::ProxyTokenCache>,
		settings: Arc<SettingsService>,
		dnssec: bool,
	) -> ClResult<Self> {
		if dnssec {
			info!("DNSSEC validation enabled for federation requests");
		} else {
			info!(
				"DNSSEC validation disabled for federation requests (set ENABLE_DNSSEC to enable)"
			);
		}
		let http = filtered_http_connector(dnssec)?;
		let client = HttpsConnectorBuilder::new()
			.with_native_roots()
			.map_err(|_| Error::ConfigError("no native root CA certificates found".into()))?
			.https_only()
			.enable_http1()
			.wrap_connector(http);

		Ok(Request {
			auth_adapter,
			client: Client::builder(TokioExecutor::new()).build(client),
			proxy_tokens,
			settings,
		})
	}

	/// Execute an HTTP request with timeout wrapper
	async fn timed_request(
		&self,
		req: hyper::Request<BoxBody<Bytes, Error>>,
	) -> ClResult<hyper::Response<hyper::body::Incoming>> {
		timeout(REQUEST_TIMEOUT, self.client.request(req))
			.await
			.map_err(|_| Error::Timeout)?
			.map_err(Error::from)
	}

	/// Validate an `id_tag` and return its A-label for URL construction.
	///
	/// `id_tag` ultimately originates from attacker-controllable action-token
	/// `iss`/`aud` fields, so without this guard a crafted value could inject a
	/// path, query, fragment, userinfo or port into the request target (SSRF /
	/// request smuggling). [`validate_id_tag`] forbids `/`, `@`, `:`, whitespace,
	/// `_` and uppercase, leaving only a canonical DNS-style name; the A-label
	/// returned here is pure LDH ASCII by construction.
	///
	/// Stored id_tags are UTS #46 U-labels, so an IDN identity must be punycoded
	/// before it goes on the wire — DNS and TLS only speak the A-label.
	fn host_for(id_tag: &str) -> ClResult<Cow<'_, str>> {
		if !validate_id_tag(id_tag) {
			return Err(Error::ValidationError(format!(
				"invalid id_tag for federation request: {id_tag}"
			)));
		}
		id_tag_to_ascii(id_tag)
	}

	/// [`Self::host_for`] plus the `federation.peers` policy: every outbound federation URL is
	/// built through here, so a peer the instance policy refuses is never contacted.
	async fn peer_host<'a>(&self, id_tag: &'a str) -> ClResult<Cow<'a, str>> {
		let host = Self::host_for(id_tag)?;
		check_peer(&self.settings, self.auth_adapter.as_ref(), id_tag).await?;
		Ok(host)
	}

	/// Collect response body with timeout, capped at [`MAX_RESPONSE_BYTES`]
	async fn collect_body(body: hyper::body::Incoming) -> ClResult<Bytes> {
		timeout(REQUEST_TIMEOUT, http_body_util::Limited::new(body, MAX_RESPONSE_BYTES).collect())
			.await
			.map_err(|_| Error::Timeout)?
			.map_err(|_| Error::NetworkError("body collection error".into()))
			.map(http_body_util::Collected::to_bytes)
	}

	// NOTE: Despite the name, this returns the **HS256 access token** the
	// remote signs back, NOT the PROXY action token (the PROXY token is a
	// short-lived bearer for the access-token endpoint only). Most callers
	// should go through `get_or_mint_proxy_token` to benefit from caching
	// and the 401-retry path.
	pub async fn create_proxy_token(&self, tn_id: TnId, id_tag: &str) -> ClResult<Box<str>> {
		self.mint_proxy_token(tn_id, id_tag, None).await
	}

	/// Like `create_proxy_token`, but asks the remote to cap the token at `scope` (a body field
	/// next to `token`; the remote runs it through its own `validated_scope`). Never cached:
	/// `proxy_tokens` is keyed by `(tn_id, id_tag)` and holds unscoped tokens only.
	pub async fn create_scoped_proxy_token(
		&self,
		tn_id: TnId,
		id_tag: &str,
		scope: &str,
	) -> ClResult<Box<str>> {
		self.mint_proxy_token(tn_id, id_tag, Some(scope)).await
	}

	async fn mint_proxy_token(
		&self,
		tn_id: TnId,
		id_tag: &str,
		scope: Option<&str>,
	) -> ClResult<Box<str>> {
		let auth_token = self
			.auth_adapter
			.create_action_token(
				tn_id,
				CreateAction {
					typ: "PROXY".into(),
					audience_tag: Some(id_tag.into()),
					expires_at: Some(Timestamp::from_now(60)), // 1 min
					..Default::default()
				},
			)
			.await?;
		// `post` keeps the status contract: only 401/403 is a denial, 429/5xx stay retryable.
		let body = match scope {
			Some(scope) => serde_json::json!({ "token": auth_token, "scope": scope }),
			None => serde_json::json!({ "token": auth_token }),
		};
		let parsed: TokenRes = self.post(tn_id, id_tag, "/auth/access-token", &body).await?;
		Ok(parsed.data.token)
	}

	/// Returns a cached access token, minting one via `create_proxy_token`
	/// and inserting on miss. Callers that hit 401/403 should call
	/// `self.proxy_tokens.invalidate(tn_id, id_tag)` and retry once.
	async fn get_or_mint_proxy_token(&self, tn_id: TnId, id_tag: &str) -> ClResult<Box<str>> {
		if let Some(token) = self.proxy_tokens.get(tn_id, id_tag) {
			return Ok(token);
		}
		let token = self.create_proxy_token(tn_id, id_tag).await?;
		self.proxy_tokens.insert(tn_id, id_tag, token.clone());
		Ok(token)
	}

	/// A body-less GET to `uri`, with a bearer `token` and an `If-None-Match` `etag` when given.
	fn get_request(
		uri: &str,
		token: Option<&str>,
		etag: Option<&str>,
	) -> ClResult<hyper::Request<BoxBody<Bytes, Error>>> {
		let mut req = hyper::Request::builder().method(Method::GET).uri(uri);
		if let Some(token) = token {
			req = req.header("Authorization", format!("Bearer {}", token));
		}
		if let Some(etag) = etag {
			req = req.header("If-None-Match", etag);
		}
		Ok(req.body(to_boxed(Empty::new()))?)
	}

	/// Send `build(token)` with the tenant's cached proxy token; on 401/403 invalidate it and
	/// retry once with a fresh one. The last response is returned whatever its status.
	async fn send_authed(
		&self,
		tn_id: TnId,
		id_tag: &str,
		build: impl Fn(&str) -> ClResult<hyper::Request<BoxBody<Bytes, Error>>>,
	) -> ClResult<hyper::Response<hyper::body::Incoming>> {
		let mut attempt = 0u8;
		loop {
			let token = self.get_or_mint_proxy_token(tn_id, id_tag).await?;
			let res = self.timed_request(build(&token)?).await?;
			if matches!(res.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
				&& attempt == 0
			{
				debug!(id_tag = %id_tag, "auth rejected, refreshing cached token and retrying");
				self.proxy_tokens.invalidate(tn_id, id_tag);
				attempt += 1;
				continue;
			}
			return Ok(res);
		}
	}

	pub async fn get_bin(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		auth: bool,
	) -> ClResult<Bytes> {
		let uri = format!("https://cl-o.{}/api{}", self.peer_host(id_tag).await?, path);
		let res = if auth {
			self.send_authed(tn_id, id_tag, |t| Self::get_request(&uri, Some(t), None))
				.await?
		} else {
			self.timed_request(Self::get_request(&uri, None, None)?).await?
		};
		debug!(status = %res.status(), "federated GET response");
		match res.status() {
			StatusCode::OK => Self::collect_body(res.into_body()).await,
			code => Err(Self::status_error(code, None)),
		}
	}

	//pub async fn get_stream(&self, id_tag: &str, path: &str) -> ClResult<BodyDataStream<hyper::body::Incoming>> {
	//pub async fn get_stream(&self, id_tag: &str, path: &str) -> ClResult<BodyDataStream<ClResult<Bytes>>> {
	//pub async fn get_stream(&self, id_tag: &str, path: &str) -> ClResult<impl Stream<Item = ClResult<Bytes>>> {
	//pub async fn get_stream(&self, id_tag: &str, path: &str) -> ClResult<TokioIo<BodyDataStream<hyper::body::Incoming>>> {
	//pub async fn get_stream(&self, id_tag: &str, path: &str) -> ClResult<StreamReader<BodyDataStream<hyper::body::Incoming>, Bytes>> {
	pub async fn get_stream(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		auth: bool,
	) -> ClResult<impl AsyncRead + Send + Unpin + use<>> {
		let uri = format!("https://cl-o.{}/api{}", self.peer_host(id_tag).await?, path);
		let res = if auth {
			self.send_authed(tn_id, id_tag, |t| Self::get_request(&uri, Some(t), None))
				.await?
		} else {
			self.timed_request(Self::get_request(&uri, None, None)?).await?
		};
		match res.status() {
			StatusCode::OK => {
				let stream = res.into_body().into_data_stream().map_err(std::io::Error::other);
				Ok(tokio_util::io::StreamReader::new(stream))
			}
			code => Err(Self::status_error(code, None)),
		}
	}

	pub async fn get<Res>(&self, tn_id: TnId, id_tag: &str, path: &str) -> ClResult<Res>
	where
		Res: DeserializeOwned,
	{
		let res = self.get_bin(tn_id, id_tag, path, true).await?;
		let parsed: Res = serde_json::from_slice(&res)?;
		Ok(parsed)
	}

	pub async fn get_noauth<Res>(&self, tn_id: TnId, id_tag: &str, path: &str) -> ClResult<Res>
	where
		Res: DeserializeOwned,
	{
		let res = self.get_bin(tn_id, id_tag, path, false).await?;
		let parsed: Res = serde_json::from_slice(&res)?;
		Ok(parsed)
	}

	/// Make a public GET request without authentication or tenant context
	pub async fn get_public<Res>(&self, id_tag: &str, path: &str) -> ClResult<Res>
	where
		Res: DeserializeOwned,
	{
		let host = self.peer_host(id_tag).await?;
		let req = hyper::Request::builder()
			.method(Method::GET)
			.uri(format!("https://cl-o.{}/api{}", host, path))
			.body(to_boxed(Empty::new()))?;
		let res = self.timed_request(req).await?;
		match res.status() {
			StatusCode::OK => {
				let bytes = Self::collect_body(res.into_body()).await?;
				let parsed: Res = serde_json::from_slice(&bytes)?;
				Ok(parsed)
			}
			code => Err(Self::status_error(code, None)),
		}
	}

	/// Make a conditional GET request with If-None-Match header for etag support
	///
	/// Returns `ConditionalResult::NotModified` if server returns 304,
	/// or `ConditionalResult::Modified` with data and new etag if content changed.
	pub async fn get_conditional<Res>(
		&self,
		id_tag: &str,
		path: &str,
		etag: Option<&str>,
	) -> ClResult<ConditionalResult<Res>>
	where
		Res: DeserializeOwned,
	{
		let uri = format!("https://cl-o.{}/api{}", self.peer_host(id_tag).await?, path);
		let req = Self::get_request(&uri, None, etag)?;
		Self::conditional_result(self.timed_request(req).await?).await
	}

	/// [`Self::get_conditional`] with the tenant's proxy token, retried once on 401/403 with a
	/// fresh token (like [`Self::get_bin`]).
	pub async fn get_conditional_auth<Res>(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		etag: Option<&str>,
	) -> ClResult<ConditionalResult<Res>>
	where
		Res: DeserializeOwned,
	{
		let uri = format!("https://cl-o.{}/api{}", self.peer_host(id_tag).await?, path);
		let res = self
			.send_authed(tn_id, id_tag, |t| Self::get_request(&uri, Some(t), etag))
			.await?;
		Self::conditional_result(res).await
	}

	/// Map a conditional GET response: 304 → `NotModified`, 200 → body + `ETag`.
	async fn conditional_result<Res>(
		res: hyper::Response<hyper::body::Incoming>,
	) -> ClResult<ConditionalResult<Res>>
	where
		Res: DeserializeOwned,
	{
		match res.status() {
			StatusCode::NOT_MODIFIED => Ok(ConditionalResult::NotModified),
			StatusCode::OK => {
				// Extract ETag from response headers
				let new_etag = res
					.headers()
					.get("etag")
					.and_then(|v| v.to_str().ok())
					.map(|s| s.trim_matches('"').into());

				let bytes = Self::collect_body(res.into_body()).await?;
				let parsed: Res = serde_json::from_slice(&bytes)?;
				Ok(ConditionalResult::Modified { data: parsed, etag: new_etag })
			}
			code => Err(Self::status_error(code, None)),
		}
	}

	/// Make a public POST request without authentication or tenant context
	pub async fn post_public<Req, Res>(&self, id_tag: &str, path: &str, data: &Req) -> ClResult<Res>
	where
		Req: Serialize,
		Res: DeserializeOwned,
	{
		let host = self.peer_host(id_tag).await?;
		let json_data = serde_json::to_vec(data)?;
		let req = hyper::Request::builder()
			.method(Method::POST)
			.uri(format!("https://cl-o.{}/api{}", host, path))
			.header("Content-Type", "application/json")
			.body(to_boxed(Full::from(json_data)))?;
		let res = self.timed_request(req).await?;
		match res.status() {
			StatusCode::OK | StatusCode::CREATED => {
				let bytes = Self::collect_body(res.into_body()).await?;
				let parsed: Res = serde_json::from_slice(&bytes)?;
				Ok(parsed)
			}
			StatusCode::UNPROCESSABLE_ENTITY => Err(Error::ValidationError(
				"IDP registration failed - validation error".to_string(),
			)),
			code => Err(Self::status_error(code, None)),
		}
	}

	/// Unauthenticated POST to a remote tenant.
	///
	/// Callers (e.g. IDP registration/resend, action federation inbox) authenticate
	/// via signed tokens carried in the request body, not via an `Authorization`
	/// header — `tn_id` is therefore unused at the transport layer.
	pub async fn post_bin(
		&self,
		_tn_id: TnId,
		id_tag: &str,
		path: &str,
		data: Bytes,
	) -> ClResult<Bytes> {
		let host = self.peer_host(id_tag).await?;
		let req = hyper::Request::builder()
			.method(Method::POST)
			.uri(format!("https://cl-o.{}/api{}", host, path))
			.header("Content-Type", "application/json")
			.body(to_boxed(Full::from(data)))?;
		let res = self.timed_request(req).await?;
		debug!(status = %res.status(), "federated POST response");
		if res.status().is_success() {
			return Self::collect_body(res.into_body()).await;
		}
		Err(Self::error_for_status(res).await)
	}

	/// The federation status contract for a non-2xx response. 4xx is terminal (400/413/422 →
	/// `ValidationError`, 422 `E-FED-UNSUPPORTED` → `Unsupported`, 401/403 → `PermissionDenied`,
	/// 410 → `Gone`, incl. `E-REF-EXPIRED`/`E-REF-USED`); 429/503 → `ServiceUnavailable` and
	/// every other status → `NetworkError`, both retryable. 404 stays `NotFound` (retryable,
	/// see `Error::is_retryable`). 405/501 are `NetworkError` (retryable): on federation paths
	/// they come from proxies, not version skew; a missing route on an older peer is 404.
	// `Retry-After` is ignored, the scheduler has no hook for it; add one if peers
	// start throttling hard.
	async fn error_for_status(res: hyper::Response<hyper::body::Incoming>) -> Error {
		let status = res.status();
		let code = if status == StatusCode::UNPROCESSABLE_ENTITY {
			let body = Self::collect_body(res.into_body()).await.unwrap_or_default();
			serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| {
				v.pointer("/error/code").and_then(serde_json::Value::as_str).map(str::to_owned)
			})
		} else {
			None
		};
		Self::status_error(status, code.as_deref())
	}

	/// Federation status contract: see `error_for_status`. Every non-2xx of every `Request`
	/// method goes through here, so callers branch on one mapping for all peers and paths.
	fn status_error(status: StatusCode, err_code: Option<&str>) -> Error {
		match status {
			StatusCode::NOT_FOUND => Error::NotFound,
			StatusCode::GONE => Error::Gone,
			StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Error::PermissionDenied,
			StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
				Error::ServiceUnavailable(format!("peer returned HTTP {}", status))
			}
			StatusCode::UNPROCESSABLE_ENTITY
				if err_code == Some(cloudillo_types::error::codes::FED_UNSUPPORTED) =>
			{
				Error::Unsupported("peer does not support this action".into())
			}
			StatusCode::UNPROCESSABLE_ENTITY
			| StatusCode::BAD_REQUEST
			| StatusCode::PAYLOAD_TOO_LARGE => {
				Error::ValidationError(format!("peer returned HTTP {}", status))
			}
			code => Error::NetworkError(format!("unexpected HTTP status: {}", code)),
		}
	}

	pub async fn post<Res>(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		data: &impl Serialize,
	) -> ClResult<Res>
	where
		Res: DeserializeOwned,
	{
		let res = self.post_bin(tn_id, id_tag, path, serde_json::to_vec(data)?.into()).await?;
		let parsed: Res = serde_json::from_slice(&res)?;
		Ok(parsed)
	}

	/// Authenticated JSON POST to a remote tenant. Mirrors [`Self::get_bin`]:
	/// attaches a cached proxy token in the `Authorization` header and retries
	/// once on 401/403 after invalidating the cached token. Branches on
	/// response status so callers see a typed `Error` per [`Self::error_for_status`]
	/// instead of a downstream JSON-deserialization failure when the upstream
	/// returns an error envelope.
	///
	/// Hard-codes `Content-Type: application/json`; for binary authed POSTs
	/// add a separate helper that takes an explicit content-type parameter.
	pub async fn post_json_authed(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		data: Bytes,
	) -> ClResult<Bytes> {
		let uri = format!("https://cl-o.{}/api{}", self.peer_host(id_tag).await?, path);
		let res = self
			.send_authed(tn_id, id_tag, |token| {
				Ok(hyper::Request::builder()
					.method(Method::POST)
					.uri(&uri)
					.header("Content-Type", "application/json")
					.header("Authorization", format!("Bearer {}", token))
					.body(to_boxed(Full::from(data.clone())))?)
			})
			.await?;
		debug!(status = %res.status(), "federated POST response");
		// Any 2xx: the wire shape is the caller's. A `204` yields empty bytes, which
		// `post_authed` surfaces as a JSON parse error.
		if res.status().is_success() {
			return Self::collect_body(res.into_body()).await;
		}
		Err(Self::error_for_status(res).await)
	}

	/// Typed JSON wrapper around [`Self::post_json_authed`].
	pub async fn post_authed<Res>(
		&self,
		tn_id: TnId,
		id_tag: &str,
		path: &str,
		data: &impl Serialize,
	) -> ClResult<Res>
	where
		Res: DeserializeOwned,
	{
		let res = self
			.post_json_authed(tn_id, id_tag, path, serde_json::to_vec(data)?.into())
			.await?;
		let parsed: Res = serde_json::from_slice(&res)?;
		Ok(parsed)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn status_error_contract() {
		use cloudillo_types::error::codes::FED_UNSUPPORTED;
		let err = |s: u16, c| Request::status_error(StatusCode::from_u16(s).unwrap_or_default(), c);
		for s in [405, 501] {
			let e = err(s, None);
			assert!(matches!(e, Error::NetworkError(_)) && e.is_retryable(), "{}", s);
		}
		let e = err(422, Some(FED_UNSUPPORTED));
		assert!(matches!(e, Error::Unsupported(_)) && !e.is_retryable());
		assert!(matches!(err(422, None), Error::ValidationError(_)));
		assert!(matches!(err(503, None), Error::ServiceUnavailable(_)));
		assert!(matches!(err(429, None), Error::ServiceUnavailable(_)));
		assert!(matches!(err(410, None), Error::Gone));
		assert!(matches!(err(403, None), Error::PermissionDenied));
		assert!(matches!(err(404, None), Error::NotFound));
		assert!(matches!(err(400, None), Error::ValidationError(_)));
		assert!(matches!(err(413, None), Error::ValidationError(_)));
		assert!(matches!(err(401, None), Error::PermissionDenied));
	}

	#[test]
	fn bogus_record_rejects_answer() {
		assert!(!any_bogus([Proof::Secure, Proof::Insecure]));
		assert!(any_bogus([Proof::Secure, Proof::Bogus]));
		assert!(!any_bogus([]));
	}

	#[test]
	fn filtered_ip_ranges() {
		let ip = |s: &str| s.parse::<IpAddr>().unwrap();
		for bad in [
			"10.0.0.1",
			"172.16.5.5",
			"192.168.1.1",
			"127.0.0.1",
			"169.254.169.254",
			"100.64.0.1",
			"100.127.255.255",
			"0.0.0.0",
			"255.255.255.255",
			"::1",
			"::",
			"fe80::1",
			"fc00::1",
			"fd12:3456::1",
			"::ffff:10.0.0.1",
			"::ffff:127.0.0.1",
			"0.1.2.3",
			"198.18.0.1",
			"198.19.255.255",
			"240.0.0.1",
			"192.0.0.8",
			"fec0::1",
			"::10.0.0.1",
			"::8.8.8.8",
			"64:ff9b::10.0.0.1",
			"64:ff9b::7f00:1",
			"2002:a00:1::1",
			"2002:7f00:1::",
		] {
			assert!(is_filtered_ip(ip(bad)), "expected refuse for {bad}");
		}
		for good in [
			"8.8.8.8",
			"100.63.255.255",
			"100.128.0.1",
			"2001:4860:4860::8888",
			"::ffff:1.1.1.1",
			"198.20.0.1",
			"192.0.1.1",
			"64:ff9b::808:808",
			"2002:808:808::1",
		] {
			assert!(!is_filtered_ip(ip(good)), "expected allow for {good}");
		}
	}

	/// Network test: a signed zone must not come back bogus through the system's upstream
	/// (a stub that strips RRSIGs, e.g. Docker's 127.0.0.11, would make it so).
	/// `cargo test -p cloudillo-core -- --ignored dnssec`
	#[tokio::test]
	#[ignore = "needs network access"]
	async fn dnssec_signed_zone_not_bogus() {
		let resolver = build_dnssec_resolver(true).unwrap();
		for name in ["isc.org.", "cloudflare.com."] {
			let lookup = resolver.lookup_ip(name).await.unwrap();
			let proofs: Vec<_> = lookup.as_lookup().answers().iter().map(|r| r.proof).collect();
			eprintln!("{name}: {proofs:?}");
			assert!(!proofs.is_empty(), "{name}: no answers");
			assert!(proofs.iter().all(|p| !p.is_bogus()), "{name}: bogus answer");
		}
	}

	#[test]
	fn host_for_accepts_valid() {
		assert_eq!(Request::host_for("alice").unwrap(), "alice");
		assert_eq!(Request::host_for("home.w9.hu").unwrap(), "home.w9.hu");
		assert_eq!(Request::host_for("user-name-123").unwrap(), "user-name-123");
	}

	#[test]
	fn host_for_punycodes_idn() {
		// Storage holds the U-label; the wire needs the A-label.
		assert_eq!(Request::host_for("münchen.example.com").unwrap(), "xn--mnchen-3ya.example.com");
	}

	#[test]
	fn host_for_rejects_url_injection() {
		// Each of these would corrupt the `https://cl-o.{id_tag}/api...` target
		// if it were allowed through.
		for bad in [
			"alice/../../etc",
			"alice/admin",
			"alice@evil.com",
			"alice:8080",
			"alice evil",
			"alice?x=1",
			"alice#frag",
			"alice_123",
			"Alice.Example.com",
			"",
		] {
			let err = Request::host_for(bad);
			assert!(matches!(err, Err(Error::ValidationError(_))), "expected reject for {bad:?}");
		}
	}
}

// vim: ts=4
