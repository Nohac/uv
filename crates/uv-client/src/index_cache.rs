use std::env;

use http::Extensions;
use http::header::RANGE;
use reqwest::{Client, Method, Request, Response};
use reqwest_middleware::{Middleware, Next};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use url::Url;
use uv_redacted::DisplaySafeUrl;
use uv_static::EnvVars;

/// A middleware that resolves index and artifact requests through an external pull-through
/// cache.
///
/// The cache is intentionally kept out of uv's own cache and validation paths: it receives the
/// request uv would have sent, including any credentials uv has already attached for the target
/// index, performs the fetch on uv's behalf, and returns a URL for the cached artifact or
/// metadata for uv to fetch and validate normally.
///
/// Because the request forwarded to the cache carries the caller's credentials (so private
/// indexes can be fetched on their behalf), the cache is a trusted party, akin to a corporate
/// registry mirror. `UV_INDEX_CACHE_URL` should only be pointed at a cache the caller trusts with
/// those credentials.
#[derive(Debug, Clone)]
pub(crate) struct IndexCacheMiddleware {
    client: Client,
    resolve_url: Url,
}

impl IndexCacheMiddleware {
    pub(crate) fn from_env() -> Option<Self> {
        let value = env::var(EnvVars::UV_INDEX_CACHE_URL).ok()?;
        let resolve_url = Url::parse(&value)
            .and_then(|url| url.join("v1/resolve"))
            .inspect_err(|e| {
                warn!(
                    "failed to parse url for {}: {value}: {e}",
                    EnvVars::UV_INDEX_CACHE_URL
                );
            })
            .ok()?;

        Some(Self {
            client: Client::new(),
            resolve_url,
        })
    }

    fn should_resolve(&self, request: &Request) -> bool {
        // Only idempotent requests are safe to hand to the cache; anything else (e.g. `POST` to
        // an upload endpoint) must go straight to its original destination.
        matches!(*request.method(), Method::GET | Method::HEAD)
            // The cache only knows how to fetch plain HTTP(S) resources.
            && matches!(request.url().scheme(), "http" | "https")
            // Requests already addressed to the cache itself (e.g. the resolve call below, or a
            // prior resolution's follow-up fetch) must not be resolved again, or every request
            // would loop back through the cache forever.
            && !same_origin(request.url(), &self.resolve_url)
    }

    async fn resolve(&self, request: &Request) -> reqwest_middleware::Result<Option<Url>> {
        if !self.should_resolve(request) {
            return Ok(None);
        }

        // `request` at this point already has the caller's real credentials attached by the
        // auth middleware upstream in the stack (see the trust-boundary note in the type docs),
        // and we forward them as-is: the cache needs them to perform the fetch on our behalf
        // against private indexes.
        let request = ResolveRequest::from_request(request);
        let response = self
            .client
            .post(self.resolve_url.clone())
            .json(&request)
            .send()
            .await
            .map_err(reqwest_middleware::Error::middleware)?
            .error_for_status()
            .map_err(reqwest_middleware::Error::middleware)?
            .json::<ResolveResponse>()
            .await
            .map_err(reqwest_middleware::Error::middleware)?;

        let url = Url::parse(&response.url).map_err(|e| {
            reqwest_middleware::Error::Middleware(anyhow::anyhow!(
                "Index cache returned an invalid URL for `{}`: {e}",
                DisplaySafeUrl::from_url(request.url)
            ))
        })?;

        Ok(Some(url))
    }
}

#[async_trait::async_trait]
impl Middleware for IndexCacheMiddleware {
    async fn handle(
        &self,
        mut request: Request,
        extensions: &mut Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        if let Some(url) = self.resolve(&request).await? {
            debug!(
                "Resolved index cache request from `{}` to `{}`",
                DisplaySafeUrl::from_url(request.url().clone()),
                DisplaySafeUrl::from_url(url.clone())
            );
            *request.url_mut() = url;
            // The resolved URL points at the cache's own storage, a different trust and auth
            // context than the original index. Rather than stripping the original headers we
            // know to be unsafe to forward (which requires enumerating every credential header
            // uv might ever attach, and silently misses new ones), start from nothing and copy
            // over only what the fetch from the cache actually needs.
            *request.headers_mut() = resolved_request_headers(request.headers());
        }

        next.run(request, extensions).await
    }
}

#[derive(Debug, Serialize)]
struct ResolveRequest {
    method: String,
    url: Url,
    headers: Vec<Header>,
}

impl ResolveRequest {
    fn from_request(request: &Request) -> Self {
        Self {
            method: request.method().to_string(),
            url: request.url().clone(),
            headers: request
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    Some(Header {
                        name: name.as_str().to_string(),
                        value: value.to_str().ok()?.to_string(),
                    })
                })
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ResolveResponse {
    url: String,
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

/// Builds the header set for a fetch from the cache's resolved URL, given the headers of the
/// original request.
///
/// The resolved URL is a different origin with its own auth model (the cache's own storage, or
/// potentially a pre-signed URL), so none of the original request's headers are inherently valid
/// there. `Range` is the one exception, since it's needed to support partial reads of cached
/// artifacts (e.g. for streaming zip metadata).
fn resolved_request_headers(headers: &http::HeaderMap) -> http::HeaderMap {
    let mut resolved = http::HeaderMap::new();
    if let Some(range) = headers.get(RANGE) {
        resolved.insert(RANGE, range.clone());
    }
    resolved
}
