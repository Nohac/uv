use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clap::Parser;
use http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    HOST, LAST_MODIFIED, RANGE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tracing::{debug, error, info};
use url::Url;

#[derive(Debug, Parser)]
struct Args {
    /// Address to bind the proxy server to.
    #[arg(long, default_value = "127.0.0.1:38480")]
    bind: SocketAddr,

    /// Directory used to store cached response bodies.
    #[arg(long)]
    cache_dir: PathBuf,
}

#[derive(Clone)]
struct State {
    cache_dir: Arc<PathBuf>,
    client: reqwest::Client,
    base_url: Url,
}

#[derive(Debug, Deserialize)]
struct ResolveRequest {
    method: String,
    url: Url,
    headers: Vec<Header>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Debug, Serialize)]
struct ResolveResponse {
    url: Url,
}

#[derive(Debug, Deserialize, Serialize)]
struct CacheMetadata {
    status: u16,
    #[serde(default)]
    headers: Vec<Header>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    fs_err::tokio::create_dir_all(&args.cache_dir)
        .await
        .with_context(|| {
            format!(
                "Failed to create cache directory `{}`",
                args.cache_dir.display()
            )
        })?;

    let listener = TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("Failed to bind to `{}`", args.bind))?;
    let local_addr = listener.local_addr()?;
    let base_url = Url::parse(&format!("http://{local_addr}/"))?;
    let state = State {
        cache_dir: Arc::new(args.cache_dir),
        client: reqwest::Client::new(),
        base_url,
    };

    info!("Serving index proxy at http://{local_addr}");

    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let state = state.clone();

        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle(request, state).await) }
            });

            if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                error!("Connection failed: {err}");
            }
        });
    }
}

async fn handle(request: Request<Incoming>, state: State) -> Response<BoxBody<Bytes, Infallible>> {
    match route(request, state).await {
        Ok(response) => response,
        Err(err) => {
            error!("{err:#}");
            response(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
        }
    }
}

async fn route(
    request: Request<Incoming>,
    state: State,
) -> Result<Response<BoxBody<Bytes, Infallible>>> {
    match (request.method(), request.uri().path()) {
        (&Method::POST, "/v1/resolve") => resolve(request, state).await,
        (method, path)
            if matches!(*method, Method::GET | Method::HEAD) && path.starts_with("/cache/") =>
        {
            serve_cache(request, state).await
        }
        _ => Ok(response(StatusCode::NOT_FOUND, "not found")),
    }
}

async fn resolve(
    request: Request<Incoming>,
    state: State,
) -> Result<Response<BoxBody<Bytes, Infallible>>> {
    let body = request.into_body().collect().await?.to_bytes();
    let request: ResolveRequest =
        serde_json::from_slice(&body).context("Failed to parse resolve request")?;
    let method = Method::from_bytes(request.method.as_bytes()).context("Invalid request method")?;
    if !matches!(method, Method::GET | Method::HEAD) {
        bail!("Unsupported method for index proxy: {}", request.method);
    }

    let key = cache_key(&request);
    let cache_path = state.cache_dir.join(&key);
    let metadata_path = cache_metadata_path(&cache_path);

    if !cache_path.is_file() || !metadata_path.is_file() {
        fetch_to_cache(&state, &request, &cache_path).await?;
    } else {
        debug!("Cache hit for {}", request.url);
    }

    let url = state.base_url.join(&format!("cache/{key}"))?;
    let body = serde_json::to_vec(&ResolveResponse { url })?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full(body))?)
}

async fn fetch_to_cache(state: &State, request: &ResolveRequest, cache_path: &Path) -> Result<()> {
    debug!(
        "Fetching {} (authorization: {})",
        request.url,
        request
            .headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case(AUTHORIZATION.as_str()))
    );

    let mut builder = state.client.get(request.url.clone());
    for header in &request.headers {
        if header.name.eq_ignore_ascii_case(HOST.as_str())
            || header.name.eq_ignore_ascii_case(RANGE.as_str())
        {
            continue;
        }
        builder = builder.header(&header.name, &header.value);
    }

    let response = builder
        .send()
        .await
        .with_context(|| format!("Failed to fetch `{}`", request.url))?;
    let status = response.status();
    let headers = cached_headers(response.headers());
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("Failed to read `{}`", request.url))?;

    let metadata = serde_json::to_vec(&CacheMetadata {
        status: status.as_u16(),
        headers,
    })?;
    let metadata_path = cache_metadata_path(cache_path);
    let temporary_metadata_path =
        metadata_path.with_extension(format!("tmp-{}", std::process::id()));
    fs_err::tokio::write(&temporary_metadata_path, metadata)
        .await
        .with_context(|| format!("Failed to write `{}`", temporary_metadata_path.display()))?;

    let temporary_path = cache_path.with_extension(format!("tmp-{}", std::process::id()));
    fs_err::tokio::write(&temporary_path, bytes)
        .await
        .with_context(|| format!("Failed to write `{}`", temporary_path.display()))?;
    fs_err::tokio::rename(&temporary_path, cache_path)
        .await
        .with_context(|| format!("Failed to move `{}` into place", cache_path.display()))?;
    fs_err::tokio::rename(&temporary_metadata_path, &metadata_path)
        .await
        .with_context(|| format!("Failed to move `{}` into place", metadata_path.display()))?;

    Ok(())
}

async fn serve_cache(
    request: Request<Incoming>,
    state: State,
) -> Result<Response<BoxBody<Bytes, Infallible>>> {
    let key = request
        .uri()
        .path()
        .strip_prefix("/cache/")
        .context("Missing cache key")?;
    let path = state.cache_dir.join(key);
    if !path.is_file() {
        return Ok(response(StatusCode::NOT_FOUND, "not found"));
    }

    let metadata = fs_err::tokio::read(cache_metadata_path(&path))
        .await
        .with_context(|| format!("Failed to read metadata for `{}`", path.display()))?;
    let metadata: CacheMetadata =
        serde_json::from_slice(&metadata).context("Failed to parse cache metadata")?;
    let status = StatusCode::from_u16(metadata.status).context("Invalid cached status code")?;

    let bytes = fs_err::tokio::read(&path)
        .await
        .with_context(|| format!("Failed to read `{}`", path.display()))?;

    if status != StatusCode::OK {
        let body = if *request.method() == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(bytes)
        };
        let builder = cached_response_builder(Response::builder().status(status), &metadata)
            .header(CONTENT_LENGTH, body.len());
        return Ok(builder.body(full(body))?);
    }

    let range = request
        .headers()
        .get(RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|range| parse_range(range, bytes.len()));

    let mut builder =
        cached_response_builder(Response::builder(), &metadata).header(ACCEPT_RANGES, "bytes");

    if let Some((start, end)) = range {
        let content_range = format!("bytes {start}-{end}/{}", bytes.len());
        let body = if *request.method() == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&bytes[start..=end])
        };
        builder = builder
            .status(StatusCode::PARTIAL_CONTENT)
            .header(CONTENT_RANGE, content_range)
            .header(CONTENT_LENGTH, end - start + 1);
        Ok(builder.body(full(body))?)
    } else {
        let content_length = bytes.len();
        let body = if *request.method() == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(bytes)
        };
        builder = builder
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, content_length);
        Ok(builder.body(full(body))?)
    }
}

fn cache_key(request: &ResolveRequest) -> String {
    let mut hash = Sha256::new();
    hash.update(request.url.as_str().as_bytes());
    hash.update(b"\0accept\0");
    if let Some(accept) = header_value(request, "accept") {
        hash.update(accept.as_bytes());
    }
    hash.update(b"\0authorization\0");
    hash.update(
        header_value(request, AUTHORIZATION.as_str())
            .is_some()
            .to_string()
            .as_bytes(),
    );
    hex::encode(hash.finalize())
}

fn header_value<'a>(request: &'a ResolveRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

fn cache_metadata_path(cache_path: &Path) -> PathBuf {
    cache_path.with_extension("metadata.json")
}

fn cached_headers(headers: &reqwest::header::HeaderMap) -> Vec<Header> {
    [
        CONTENT_TYPE,
        CACHE_CONTROL,
        ETAG,
        LAST_MODIFIED,
        http::header::HeaderName::from_static("x-pypi-last-serial"),
    ]
    .into_iter()
    .filter_map(|name| {
        Some(Header {
            name: name.as_str().to_string(),
            value: headers.get(name)?.to_str().ok()?.to_string(),
        })
    })
    .collect()
}

fn cached_response_builder(
    mut builder: http::response::Builder,
    metadata: &CacheMetadata,
) -> http::response::Builder {
    for header in &metadata.headers {
        builder = builder.header(&header.name, &header.value);
    }
    builder
}

fn parse_range(range: &str, length: usize) -> Option<(usize, usize)> {
    let range = range.strip_prefix("bytes=")?;
    let (start, end) = range.split_once('-')?;
    let start = start.parse::<usize>().ok()?;
    let end = if end.is_empty() {
        length.checked_sub(1)?
    } else {
        end.parse::<usize>().ok()?
    };

    if start > end || end >= length {
        None
    } else {
        Some((start, end))
    }
}

fn response(status: StatusCode, body: impl Into<Bytes>) -> Response<BoxBody<Bytes, Infallible>> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    response
}

fn full(body: impl Into<Bytes>) -> BoxBody<Bytes, Infallible> {
    Full::new(body.into()).boxed()
}
