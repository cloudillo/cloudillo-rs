// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Rate Limiting Middleware
//!
//! Tower middleware layer for applying rate limits to Axum routes.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::response::IntoResponse;
use futures::future::BoxFuture;
use hyper::Request;
use tower::{Layer, Service};

use super::extractors::extract_client_ip;
use super::limiter::RateLimitManager;
use crate::app::ServerMode;
use crate::extract::Auth;

/// Rate limit middleware layer
#[derive(Clone)]
pub struct RateLimitLayer {
	manager: Arc<RateLimitManager>,
	category: &'static str,
	mode: ServerMode,
	skip_ban: bool,
	per_identity: bool,
}

impl RateLimitLayer {
	/// Create a new rate limit layer
	pub fn new(manager: Arc<RateLimitManager>, category: &'static str, mode: ServerMode) -> Self {
		Self { manager, category, mode, skip_ban: false, per_identity: false }
	}

	/// Create a layer keyed by the authenticated identity (`id_tag`). Must sit *inside*
	/// `require_auth`, which inserts the `Auth` it reads. Authenticated requests also pass
	/// the IP ban and the per-IP `authed` bucket, so made-up federated identities cannot
	/// each get a fresh bucket. Anonymous credentials (share-link tokens, whose `id_tag`
	/// names the tenant, not the holder) and requests without `Auth` fall back to the
	/// per-IP `general` bucket.
	pub fn per_identity(manager: Arc<RateLimitManager>, mode: ServerMode) -> Self {
		Self { manager, category: "general", mode, skip_ban: false, per_identity: true }
	}

	/// Create a rate limit layer that bypasses the global ban list.
	///
	/// The per-category rate limit (429) still applies; only the hard ban (403)
	/// is skipped. Used by routes that must stay reachable from a banned IP,
	/// such as the password-recovery flow.
	pub fn new_skip_ban(
		manager: Arc<RateLimitManager>,
		category: &'static str,
		mode: ServerMode,
	) -> Self {
		Self { manager, category, mode, skip_ban: true, per_identity: false }
	}
}

impl<S> Layer<S> for RateLimitLayer {
	type Service = RateLimitService<S>;

	fn layer(&self, inner: S) -> Self::Service {
		RateLimitService {
			inner,
			manager: self.manager.clone(),
			category: self.category,
			mode: self.mode,
			skip_ban: self.skip_ban,
			per_identity: self.per_identity,
		}
	}
}

/// Rate limit middleware service
#[derive(Clone)]
pub struct RateLimitService<S> {
	inner: S,
	manager: Arc<RateLimitManager>,
	category: &'static str,
	mode: ServerMode,
	skip_ban: bool,
	per_identity: bool,
}

impl<S> Service<Request<Body>> for RateLimitService<S>
where
	S: Service<Request<Body>, Response = axum::response::Response> + Clone + Send + 'static,
	S::Future: Send + 'static,
{
	type Response = S::Response;
	type Error = S::Error;
	type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

	fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
		self.inner.poll_ready(cx)
	}

	fn call(&mut self, req: Request<Body>) -> Self::Future {
		let manager = self.manager.clone();
		let category = self.category;
		let mode = self.mode;
		let skip_ban = self.skip_ban;
		let per_identity = self.per_identity;
		let mut inner = self.inner.clone();

		Box::pin(async move {
			if per_identity
				&& let Some(Auth(auth)) = req.extensions().get::<Auth>()
				&& !auth.anonymous
			{
				// API-key callers: only the IP ban and the key's own bucket, so a bulk
				// integration behind one IP is not capped by `authed` or the identity.
				// No aggregate bucket per `sub`: the per-leader member-key cap
				// (`MAX_MEMBER_KEYS`) bounds the total.
				if let Some(key) = &auth.api_key {
					if let Some(ip) = extract_client_ip(&req, &mode)
						&& let Err(error) = manager.check_ban_only(&ip)
					{
						return Ok(error.into_response());
					}
					if let Err(error) = manager.check_api_key(key.key_id, key.tier) {
						return Ok(error.into_response());
					}
					return inner.call(req).await;
				}
				if let Some(ip) = extract_client_ip(&req, &mode)
					&& let Err(error) = manager.check(&ip, "authed")
				{
					return Ok(error.into_response());
				}
				if let Err(error) = manager.check_identity(&auth.id_tag) {
					return Ok(error.into_response());
				}
				return inner.call(req).await;
			}

			// Extract client IP
			let client_ip = extract_client_ip(&req, &mode);

			if let Some(ip) = client_ip {
				// Check rate limit
				let result = if skip_ban {
					manager.check_skip_ban(&ip, category)
				} else {
					manager.check(&ip, category)
				};
				if let Err(error) = result {
					// Rate limited - return error response
					return Ok(error.into_response());
				}
			}

			// Not rate limited - proceed with request
			inner.call(req).await
		})
	}
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
	use std::convert::Infallible;
	use std::net::{IpAddr, Ipv4Addr, SocketAddr};
	use std::time::Duration;

	use axum::extract::ConnectInfo;
	use axum::response::Response;
	use cloudillo_types::auth_adapter::{ApiKeyRef, AuthCtx, RateTier};
	use cloudillo_types::types::TnId;
	use tower::ServiceExt;

	use super::super::config::{EndpointCategoryConfig, RateLimitConfig, RateLimitTierConfig};
	use super::super::{PenaltyReason, RateLimitApi};
	use super::*;

	const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

	async fn send(manager: &Arc<RateLimitManager>, id_tag: &str) -> u16 {
		send_as(manager, id_tag, None).await.status().as_u16()
	}

	async fn send_as(
		manager: &Arc<RateLimitManager>,
		id_tag: &str,
		api_key: Option<ApiKeyRef>,
	) -> Response {
		let layer = RateLimitLayer::per_identity(manager.clone(), ServerMode::Standalone);
		let ok = tower::service_fn(|_| async { Ok::<_, Infallible>(Response::new(Body::empty())) });
		let mut req = Request::new(Body::empty());
		req.extensions_mut().insert(ConnectInfo(SocketAddr::new(IP, 443)));
		let mut auth = AuthCtx::guest(TnId(1));
		auth.id_tag = id_tag.into();
		auth.anonymous = false;
		auth.api_key = api_key;
		req.extensions_mut().insert(Auth(auth));
		layer.layer(ok).oneshot(req).await.unwrap()
	}

	fn key(key_id: i64) -> ApiKeyRef {
		ApiKeyRef { key_id, name: None, tier: RateTier::Normal }
	}

	#[tokio::test]
	async fn api_key_uses_its_own_bucket_and_sends_policy() {
		let config = RateLimitConfig {
			identity: RateLimitTierConfig::new(1, 1, 1000, 100),
			api_key_normal: RateLimitTierConfig::new(1, 3, 1000, 100),
			..RateLimitConfig::default()
		};
		let manager = Arc::new(RateLimitManager::new(&config));
		// The identity bucket (burst 1) is not consulted for key traffic
		for _ in 0..3 {
			assert_eq!(
				send_as(&manager, "alice.example", Some(key(1))).await.status().as_u16(),
				200
			);
		}
		let res = send_as(&manager, "alice.example", Some(key(1))).await;
		assert_eq!(res.status().as_u16(), 429);
		assert!(res.headers().contains_key("Retry-After"));
		assert_eq!(res.headers().get("RateLimit-Policy").unwrap(), "3;w=1");
		// Another key of the same identity still passes
		assert_eq!(send_as(&manager, "alice.example", Some(key(2))).await.status().as_u16(), 200);
	}

	#[tokio::test]
	async fn api_key_from_banned_ip_is_refused() {
		let manager = Arc::new(RateLimitManager::default());
		manager.ban(&IP, Duration::from_mins(1), PenaltyReason::AuthFailure).unwrap();
		assert_eq!(send_as(&manager, "alice.example", Some(key(1))).await.status().as_u16(), 403);
	}

	#[tokio::test]
	async fn authed_request_from_banned_ip_is_refused() {
		let manager = Arc::new(RateLimitManager::default());
		assert_eq!(send(&manager, "alice.example").await, 200);
		manager.ban(&IP, Duration::from_mins(1), PenaltyReason::AuthFailure).unwrap();
		assert_eq!(send(&manager, "alice.example").await, 403);
	}

	#[tokio::test]
	async fn rotating_identities_hit_the_per_ip_ceiling() {
		let tier = RateLimitTierConfig::new(1, 3, 1000, 100);
		let wide = RateLimitTierConfig::new(100, 100, 1000, 100);
		let config = RateLimitConfig {
			authed: EndpointCategoryConfig {
				name: "authed",
				ipv4_individual: tier.clone(),
				ipv4_network: wide.clone(),
				ipv6_subnet: tier,
				ipv6_provider: wide,
			},
			..RateLimitConfig::default()
		};
		let manager = Arc::new(RateLimitManager::new(&config));
		for n in 0..3 {
			assert_eq!(send(&manager, &format!("u{n}.example")).await, 200);
		}
		assert_eq!(send(&manager, "u3.example").await, 429);
	}
}

// vim: ts=4
