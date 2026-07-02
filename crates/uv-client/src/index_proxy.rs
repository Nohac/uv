use std::env;

use anyhow::Context;
use http::Extensions;
use http::header::{AUTHORIZATION, COOKIE, HOST, PROXY_AUTHORIZATION};
use reqwest::{Client, Method, Request, Response};
use reqwest_middleware::{Middleware, Next};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use url::Url;
use uv_redacted::DisplaySafeUrl;
use uv_static::EnvVars;

/// A middleware that resolves index and artifact requests through an external proxy.
///
/// The proxy is intentionally kept out of uv's cache and validation paths: it receives the request
/// uv would have sent, returns a URL for the cached artifact or metadata, and uv performs the final
/// request normally.
#[derive(Debug, Clone)]
pub(crate) struct IndexProxyMiddleware {
    client: Client,
    resolve_url: Url,
}

impl IndexProxyMiddleware {
    pub(crate) fn from_env() -> Option<Self> {
        let value = env::var(EnvVars::UV_INDEX_PROXY_URL).ok()?;
        let resolve_url = Url::parse(&value)
            .and_then(|url| url.join("v1/resolve"))
            .inspect_err(|e| {
                warn!(
                    "failed to parse url for {}: {value}: {e}",
                    EnvVars::UV_INDEX_PROXY_URL
                )
            })
            .ok()?;

        Some(Self {
            client: Client::new(),
            resolve_url,
        })
    }

    fn should_proxy(&self, request: &Request) -> bool {
        matches!(*request.method(), Method::GET | Method::HEAD)
            && matches!(request.url().scheme(), "http" | "https")
            && !same_origin(request.url(), &self.resolve_url)
    }

    async fn resolve(&self, request: &Request) -> reqwest_middleware::Result<Option<Url>> {
        if !self.should_proxy(request) {
            return Ok(None);
        }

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

        let url = Url::parse(&response.url).with_context(|| {
            format!(
                "Index proxy returned an invalid URL for `{}`",
                DisplaySafeUrl::from_url(request.url)
            )
        })?;

        Ok(Some(url))
    }
}

#[async_trait::async_trait]
impl Middleware for IndexProxyMiddleware {
    async fn handle(
        &self,
        mut request: Request,
        extensions: &mut Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        if let Some(url) = self.resolve(&request).await? {
            debug!(
                "Resolved index proxy request from `{}` to `{}`",
                DisplaySafeUrl::from_url(request.url().clone()),
                DisplaySafeUrl::from_url(url.clone())
            );
            *request.url_mut() = url;
            strip_origin_credentials(request.headers_mut());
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

fn strip_origin_credentials(headers: &mut http::HeaderMap) {
    headers.remove(AUTHORIZATION);
    headers.remove(COOKIE);
    headers.remove(PROXY_AUTHORIZATION);
    headers.remove(HOST);
}
