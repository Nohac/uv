use std::env;
use std::fmt::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use petgraph::Graph;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tracing::debug;
use uv_cache::{Cache, Error as CacheError};
use uv_cli::RemoteCoordinatorArgs;
use uv_client::{BaseClientBuilder, RegistryClientBuilder};
use uv_configuration::{BuildOptions, Concurrency, Constraints, IndexStrategy};
use uv_dispatch::BuildDispatch;
use uv_distribution::DistributionDatabase;
use uv_distribution_filename::WheelFilename;
use uv_distribution_types::{
    BuiltDist, ConfigSettings, DependencyMetadata, DirectUrlBuiltDist, DirectUrlSourceDist,
    DirectorySourceDist, Dist, Edge, ExtraBuildRequires, ExtraBuildVariables, File,
    GitDirectorySourceDist, GitPathBuiltDist, GitPathSourceDist, Identifier, Index, IndexLocations,
    IndexUrl, Node, PackageConfigSettings, PathBuiltDist, PathSourceDist, RegistryBuiltDist,
    RegistryBuiltWheel, RegistrySourceDist, Resolution, ResolvedDist, SourceDist,
};
use uv_git_types::GitUrl;
use uv_install_wheel::LinkMode;
use uv_installer::Preparer;
use uv_normalize::PackageName;
use uv_pep440::Version;
use uv_pep508::VerbatimUrl;
use uv_preview::Preview;
use uv_pypi_types::HashDigests;
use uv_python::{EnvironmentPreference, PythonEnvironment, PythonPreference, PythonRequest};
use uv_redacted::DisplaySafeUrl;
use uv_resolver::FlatIndex;
use uv_static::EnvVars;
use uv_types::{BuildIsolation, HashStrategy, InFlight, SourceTreeEditablePolicy};
use uv_workspace::WorkspaceCache;

use crate::commands::ExitStatus;
use crate::printer::Printer;
use crate::settings::ResolverInstallerSettings;

const CACHE_SCHEMA_VERSION: &str = "remote-cache-poc-1";
const CLIENT_CACHE_DIR: &str = "cache";

#[derive(Debug, Serialize, Deserialize)]
struct PrepareRequest {
    env_key: String,
    distributions: Vec<RemoteResolvedDist>,
    indexes: Vec<Index>,
    flat_indexes: Vec<Index>,
    index_strategy: IndexStrategy,
    uv_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteResolvedDist {
    dist: RemoteDist,
    version: Option<Version>,
    hashes: HashDigests,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum RemoteDist {
    RegistryBuilt {
        wheels: Vec<RemoteRegistryBuiltWheel>,
        best_wheel_index: usize,
        sdist: Option<Box<RemoteRegistrySource>>,
    },
    DirectUrlBuilt {
        filename: WheelFilename,
        location: DisplaySafeUrl,
        url: String,
    },
    PathBuilt {
        filename: WheelFilename,
        install_path: PathBuf,
        url: String,
    },
    GitPathBuilt {
        filename: WheelFilename,
        git: DisplaySafeUrl,
        install_path: PathBuf,
        url: String,
    },
    RegistrySource(RemoteRegistrySource),
    DirectUrlSource {
        name: PackageName,
        location: DisplaySafeUrl,
        subdirectory: Option<PathBuf>,
        ext: uv_distribution_filename::SourceDistExtension,
        url: String,
    },
    GitDirectorySource {
        name: PackageName,
        git: DisplaySafeUrl,
        subdirectory: Option<PathBuf>,
        url: String,
    },
    GitPathSource {
        name: PackageName,
        git: DisplaySafeUrl,
        install_path: PathBuf,
        ext: uv_distribution_filename::SourceDistExtension,
        url: String,
    },
    PathSource {
        name: PackageName,
        version: Option<Version>,
        install_path: PathBuf,
        ext: uv_distribution_filename::SourceDistExtension,
        url: String,
    },
    DirectorySource {
        name: PackageName,
        install_path: PathBuf,
        editable: Option<bool>,
        r#virtual: Option<bool>,
        url: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteRegistryBuiltWheel {
    filename: WheelFilename,
    file: File,
    index: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteRegistrySource {
    name: PackageName,
    version: Version,
    file: File,
    ext: uv_distribution_filename::SourceDistExtension,
    index: String,
    wheels: Vec<RemoteRegistryBuiltWheel>,
}

#[derive(Debug, Serialize)]
struct CoordinatorResponse<'a> {
    status: &'a str,
    env_key: &'a str,
}

#[derive(Debug, Serialize)]
struct RefreshRequest {
    env_key: String,
}

#[derive(Debug, Serialize)]
struct ErrorResponse<'a> {
    error: &'a str,
}

pub(crate) fn is_enabled() -> bool {
    env::var_os(EnvVars::UV_REMOTE_CACHE_SERVER).is_some_and(|value| !value.is_empty())
}

pub(crate) fn enforce_link_mode(settings: &mut ResolverInstallerSettings) {
    if is_enabled() {
        settings.resolver.link_mode = LinkMode::Symlink;
    }
}

pub(crate) async fn init_client_cache(cache: Cache) -> Result<Cache, CacheError> {
    if is_enabled() {
        let lock_root = remote_cache_lock_root(cache.root());
        cache.with_lock_root(lock_root).init_read_only()
    } else {
        cache.init().await
    }
}

fn remote_cache_lock_root(cache_root: &Path) -> PathBuf {
    let mut digest = Sha256::new();
    let cache_root = std::path::absolute(cache_root).unwrap_or_else(|_| cache_root.to_path_buf());
    digest.update(cache_root.to_string_lossy().as_bytes());
    std::env::temp_dir()
        .join("uv-remote-cache-locks")
        .join(to_hex(&digest.finalize()))
}

pub(crate) struct SyncCacheLayout {
    server_cache: Cache,
    client_cache: Cache,
}

impl SyncCacheLayout {
    pub(crate) async fn from_server_cache(
        server_cache: &Cache,
        client_cache_dir: &Path,
    ) -> Result<Self> {
        if is_enabled() {
            fs_err::tokio::create_dir_all(client_cache_dir).await?;
            let client_cache = Cache::from_path(client_cache_dir).init().await?;
            Ok(Self {
                server_cache: server_cache.clone(),
                client_cache,
            })
        } else {
            Ok(Self {
                server_cache: server_cache.clone(),
                client_cache: server_cache.clone(),
            })
        }
    }

    pub(crate) fn server_cache(&self) -> &Cache {
        &self.server_cache
    }

    pub(crate) fn client_cache(&self) -> &Cache {
        &self.client_cache
    }
}

pub(crate) fn venv_client_cache_dir(venv: &Path) -> PathBuf {
    venv.join(CLIENT_CACHE_DIR)
}

pub(crate) async fn prepare_resolution(
    resolution: &Resolution,
    index_locations: &IndexLocations,
    index_strategy: IndexStrategy,
) -> Result<()> {
    let server = match server_url() {
        Some(server) => server,
        None => return Ok(()),
    };

    let request = PrepareRequest::from_resolution(resolution, index_locations, index_strategy)?;
    post_json(&server, "/prepare", &request).await?;
    Ok(())
}

pub(crate) async fn refresh_project(project_dir: &std::path::Path) -> Result<()> {
    let server = match server_url() {
        Some(server) => server,
        None => return Ok(()),
    };

    let request = RefreshRequest {
        env_key: project_dir.to_string_lossy().into_owned(),
    };
    post_json(&server, "/refresh", &request).await?;
    Ok(())
}

pub(crate) async fn remote_coordinator(
    args: RemoteCoordinatorArgs,
    cache: Cache,
    client_builder: BaseClientBuilder<'_>,
    concurrency: Concurrency,
    python_preference: PythonPreference,
    printer: Printer,
    preview: Preview,
) -> Result<ExitStatus> {
    let cache = cache.init().await?;
    let bind: SocketAddr = args
        .bind
        .parse()
        .with_context(|| format!("Invalid bind address `{}`", args.bind))?;
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("Failed to bind remote cache coordinator to `{bind}`"))?;

    writeln!(
        printer.stderr(),
        "Remote cache coordinator listening on http://{bind}"
    )?;

    loop {
        let (stream, _) = listener.accept().await?;
        let context = CoordinatorContext {
            cache: cache.clone(),
            client_builder: client_builder.clone(),
            concurrency: concurrency.clone(),
            python_preference,
            preview,
        };
        let service = service_fn(move |request| {
            let context = context.clone();
            async move { Ok::<_, std::convert::Infallible>(handle_request(request, context).await) }
        });
        let stream = TokioIo::new(stream);
        if let Err(err) = Http1Builder::new().serve_connection(stream, service).await {
            debug!("Remote cache coordinator connection failed: {err}");
        }
    }
}

#[derive(Clone)]
struct CoordinatorContext<'a> {
    cache: Cache,
    client_builder: BaseClientBuilder<'a>,
    concurrency: Concurrency,
    python_preference: PythonPreference,
    preview: Preview,
}

impl PrepareRequest {
    fn from_resolution(
        resolution: &Resolution,
        index_locations: &IndexLocations,
        index_strategy: IndexStrategy,
    ) -> Result<Self> {
        let mut distributions = Vec::with_capacity(resolution.len());
        for dist in resolution.distributions() {
            let ResolvedDist::Installable { dist, version } = dist else {
                continue;
            };
            if is_local_filesystem_dist(dist) {
                continue;
            }
            let hashes = resolution
                .hashes()
                .find(|(candidate, _)| candidate.distribution_id() == dist.distribution_id())
                .map(|(_, hashes)| HashDigests::from(hashes))
                .unwrap_or_else(HashDigests::empty);
            distributions.push(RemoteResolvedDist {
                dist: RemoteDist::from_dist(dist)?,
                version: version.clone(),
                hashes,
            });
        }

        let mut digest = Sha256::new();
        digest.update(serde_json::to_vec(&distributions)?);
        digest.update(uv_version::version().as_bytes());
        digest.update(CACHE_SCHEMA_VERSION.as_bytes());

        Ok(Self {
            env_key: to_hex(&digest.finalize()),
            distributions,
            indexes: index_locations.indexes().cloned().collect(),
            flat_indexes: index_locations.flat_indexes().cloned().collect(),
            index_strategy,
            uv_version: uv_version::version().to_string(),
        })
    }
}

impl RemoteDist {
    fn from_dist(dist: &Dist) -> Result<Self> {
        Ok(match dist {
            Dist::Built(BuiltDist::Registry(registry)) => Self::RegistryBuilt {
                wheels: registry
                    .wheels
                    .iter()
                    .map(RemoteRegistryBuiltWheel::from)
                    .collect(),
                best_wheel_index: registry.best_wheel_index,
                sdist: registry
                    .sdist
                    .as_ref()
                    .map(RemoteRegistrySource::from)
                    .map(Box::new),
            },
            Dist::Built(BuiltDist::DirectUrl(dist)) => Self::DirectUrlBuilt {
                filename: dist.filename.clone(),
                location: (*dist.location).clone(),
                url: serialize_url(&dist.url),
            },
            Dist::Built(BuiltDist::Path(dist)) => Self::PathBuilt {
                filename: dist.filename.clone(),
                install_path: dist.install_path.to_path_buf(),
                url: serialize_url(&dist.url),
            },
            Dist::Built(BuiltDist::GitPath(dist)) => Self::GitPathBuilt {
                filename: dist.filename.clone(),
                git: DisplaySafeUrl::from((*dist.git).clone()),
                install_path: dist.install_path.clone(),
                url: serialize_url(&dist.url),
            },
            Dist::Source(SourceDist::Registry(dist)) => {
                Self::RegistrySource(RemoteRegistrySource::from(dist))
            }
            Dist::Source(SourceDist::DirectUrl(dist)) => Self::DirectUrlSource {
                name: dist.name.clone(),
                location: (*dist.location).clone(),
                subdirectory: dist.subdirectory.as_ref().map(|path| path.to_path_buf()),
                ext: dist.ext,
                url: serialize_url(&dist.url),
            },
            Dist::Source(SourceDist::GitDirectory(dist)) => Self::GitDirectorySource {
                name: dist.name.clone(),
                git: DisplaySafeUrl::from((*dist.git).clone()),
                subdirectory: dist.subdirectory.as_ref().map(|path| path.to_path_buf()),
                url: serialize_url(&dist.url),
            },
            Dist::Source(SourceDist::GitPath(dist)) => Self::GitPathSource {
                name: dist.name.clone(),
                git: DisplaySafeUrl::from((*dist.git).clone()),
                install_path: dist.install_path.clone(),
                ext: dist.ext,
                url: serialize_url(&dist.url),
            },
            Dist::Source(SourceDist::Path(dist)) => Self::PathSource {
                name: dist.name.clone(),
                version: dist.version.clone(),
                install_path: dist.install_path.to_path_buf(),
                ext: dist.ext,
                url: serialize_url(&dist.url),
            },
            Dist::Source(SourceDist::Directory(dist)) => Self::DirectorySource {
                name: dist.name.clone(),
                install_path: dist.install_path.to_path_buf(),
                editable: dist.editable,
                r#virtual: dist.r#virtual,
                url: serialize_url(&dist.url),
            },
        })
    }

    fn into_dist(self) -> Result<Dist> {
        Ok(match self {
            Self::RegistryBuilt {
                wheels,
                best_wheel_index,
                sdist,
            } => Dist::Built(BuiltDist::Registry(RegistryBuiltDist {
                wheels: wheels
                    .into_iter()
                    .map(RemoteRegistryBuiltWheel::into_inner)
                    .collect::<Result<_>>()?,
                best_wheel_index,
                sdist: sdist.map(|sdist| sdist.into_inner()).transpose()?,
            })),
            Self::DirectUrlBuilt {
                filename,
                location,
                url,
            } => Dist::Built(BuiltDist::DirectUrl(DirectUrlBuiltDist {
                filename,
                location: Box::new(location),
                url: deserialize_url(&url)?,
            })),
            Self::PathBuilt {
                filename,
                install_path,
                url,
            } => Dist::Built(BuiltDist::Path(PathBuiltDist {
                filename,
                install_path: install_path.into_boxed_path(),
                url: deserialize_url(&url)?,
            })),
            Self::GitPathBuilt {
                filename,
                git,
                install_path,
                url,
            } => Dist::Built(BuiltDist::GitPath(GitPathBuiltDist {
                filename,
                git: Box::new(GitUrl::try_from(git)?),
                install_path,
                url: deserialize_url(&url)?,
            })),
            Self::RegistrySource(source) => {
                Dist::Source(SourceDist::Registry(source.into_inner()?))
            }
            Self::DirectUrlSource {
                name,
                location,
                subdirectory,
                ext,
                url,
            } => Dist::Source(SourceDist::DirectUrl(DirectUrlSourceDist {
                name,
                location: Box::new(location),
                subdirectory: subdirectory.map(PathBuf::into_boxed_path),
                ext,
                url: deserialize_url(&url)?,
            })),
            Self::GitDirectorySource {
                name,
                git,
                subdirectory,
                url,
            } => Dist::Source(SourceDist::GitDirectory(GitDirectorySourceDist {
                name,
                git: Box::new(GitUrl::try_from(git)?),
                subdirectory: subdirectory.map(PathBuf::into_boxed_path),
                url: deserialize_url(&url)?,
            })),
            Self::GitPathSource {
                name,
                git,
                install_path,
                ext,
                url,
            } => Dist::Source(SourceDist::GitPath(GitPathSourceDist {
                name,
                git: Box::new(GitUrl::try_from(git)?),
                install_path,
                ext,
                url: deserialize_url(&url)?,
            })),
            Self::PathSource {
                name,
                version,
                install_path,
                ext,
                url,
            } => Dist::Source(SourceDist::Path(PathSourceDist {
                name,
                version,
                install_path: install_path.into_boxed_path(),
                ext,
                url: deserialize_url(&url)?,
            })),
            Self::DirectorySource {
                name,
                install_path,
                editable,
                r#virtual,
                url,
            } => Dist::Source(SourceDist::Directory(DirectorySourceDist {
                name,
                install_path: install_path.into_boxed_path(),
                editable,
                r#virtual,
                url: deserialize_url(&url)?,
            })),
        })
    }
}

impl From<&RegistryBuiltWheel> for RemoteRegistryBuiltWheel {
    fn from(value: &RegistryBuiltWheel) -> Self {
        Self {
            filename: value.filename.clone(),
            file: (*value.file).clone(),
            index: value.index.url().to_string(),
        }
    }
}

impl RemoteRegistryBuiltWheel {
    fn into_inner(self) -> Result<RegistryBuiltWheel> {
        Ok(RegistryBuiltWheel {
            filename: self.filename,
            file: Box::new(self.file),
            index: IndexUrl::parse(&self.index, None)?,
        })
    }
}

impl From<&RegistrySourceDist> for RemoteRegistrySource {
    fn from(value: &RegistrySourceDist) -> Self {
        Self {
            name: value.name.clone(),
            version: value.version.clone(),
            file: (*value.file).clone(),
            ext: value.ext,
            index: value.index.url().to_string(),
            wheels: value
                .wheels
                .iter()
                .map(RemoteRegistryBuiltWheel::from)
                .collect(),
        }
    }
}

impl RemoteRegistrySource {
    fn into_inner(self) -> Result<RegistrySourceDist> {
        Ok(RegistrySourceDist {
            name: self.name,
            version: self.version,
            file: Box::new(self.file),
            ext: self.ext,
            index: IndexUrl::parse(&self.index, None)?,
            wheels: self
                .wheels
                .into_iter()
                .map(RemoteRegistryBuiltWheel::into_inner)
                .collect::<Result<_>>()?,
        })
    }
}

async fn post_json<T>(server: &str, path: &str, request: &T) -> Result<()>
where
    T: Serialize + ?Sized,
{
    let url = format!("{}{}", server.trim_end_matches('/'), path);
    let response = reqwest::Client::new()
        .post(&url)
        .json(request)
        .send()
        .await
        .with_context(|| format!("Failed to contact remote cache coordinator at `{url}`"))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(anyhow!(
            "Remote cache coordinator request to `{url}` failed with {status}: {body}"
        ));
    }

    Ok(())
}

async fn handle_request(
    request: Request<Incoming>,
    context: CoordinatorContext<'_>,
) -> Response<Full<Bytes>> {
    let result = match (request.method(), request.uri().path()) {
        (&Method::POST, "/prepare") => handle_prepare(request, &context).await,
        (&Method::POST, "/refresh" | "/cleanup") => json_response(
            StatusCode::OK,
            &CoordinatorResponse {
                status: "ready",
                env_key: "",
            },
        ),
        _ => json_response(StatusCode::NOT_FOUND, &ErrorResponse { error: "not found" }),
    };

    match result {
        Ok(response) => response,
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ErrorResponse {
                error: &format_error_chain(&err),
            },
        )
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"internal error")))),
    }
}

async fn handle_prepare(
    request: Request<Incoming>,
    context: &CoordinatorContext<'_>,
) -> Result<Response<Full<Bytes>>> {
    let body = request.into_body().collect().await?.to_bytes();
    let request: PrepareRequest = serde_json::from_slice(&body)?;
    prepare_manifest(&request, context).await?;
    json_response(
        StatusCode::OK,
        &CoordinatorResponse {
            status: "ready",
            env_key: &request.env_key,
        },
    )
}

async fn prepare_manifest(
    request: &PrepareRequest,
    context: &CoordinatorContext<'_>,
) -> Result<()> {
    let (resolution, distributions) = request.to_resolution()?;

    let environment = PythonEnvironment::find(
        &PythonRequest::default(),
        EnvironmentPreference::Any,
        context.python_preference,
        &context.cache,
    )
    .or_else(|_| {
        PythonEnvironment::find(
            &PythonRequest::default(),
            EnvironmentPreference::Any,
            PythonPreference::default(),
            &context.cache,
        )
    })?;
    let tags = environment.interpreter().tags()?;
    let index_locations =
        IndexLocations::new(request.indexes.clone(), request.flat_indexes.clone(), false);
    let client = RegistryClientBuilder::new(context.client_builder.clone(), context.cache.clone())
        .index_locations(index_locations.clone())
        .index_strategy(request.index_strategy)
        .markers(environment.interpreter().markers())
        .platform(environment.interpreter().platform())
        .build()?;
    let constraints = Constraints::default();
    let flat_index = FlatIndex::default();
    let dependency_metadata = DependencyMetadata::default();
    let config_settings = ConfigSettings::default();
    let config_settings_package = PackageConfigSettings::default();
    let build_isolation = BuildIsolation::Isolated;
    let extra_build_requires = ExtraBuildRequires::default();
    let extra_build_variables = ExtraBuildVariables::default();
    let build_options = BuildOptions::default();
    let hasher =
        HashStrategy::from_resolution(&resolution, uv_configuration::HashCheckingMode::Verify)?;
    let workspace_cache = WorkspaceCache::default();

    let build_dispatch = BuildDispatch::new(
        &client,
        &context.cache,
        &constraints,
        environment.interpreter(),
        &index_locations,
        &flat_index,
        &dependency_metadata,
        uv_dispatch::SharedState::default(),
        request.index_strategy,
        &config_settings,
        &config_settings_package,
        build_isolation,
        &extra_build_requires,
        &extra_build_variables,
        LinkMode::Symlink,
        &build_options,
        &hasher,
        uv_resolver::ExcludeNewer::default(),
        uv_configuration::NoSources::default(),
        SourceTreeEditablePolicy::Project,
        workspace_cache,
        context.concurrency.clone(),
        context.preview,
    );

    let preparer = Preparer::new(
        &context.cache,
        tags,
        &hasher,
        &build_options,
        DistributionDatabase::new(
            &client,
            &build_dispatch,
            context.concurrency.downloads_semaphore.clone(),
        ),
    );
    let in_flight = InFlight::default();
    preparer
        .prepare(distributions, &in_flight, &resolution)
        .await?;
    Ok(())
}

impl PrepareRequest {
    fn to_resolution(&self) -> Result<(Resolution, Vec<Arc<Dist>>)> {
        let mut graph = Graph::new();
        let root = graph.add_node(Node::Root);
        let mut distributions = Vec::with_capacity(self.distributions.len());
        for remote in &self.distributions {
            let dist = remote.dist.clone().into_dist()?;
            let version = remote.version.clone().or_else(|| dist.version().cloned());
            let dist = Arc::new(dist);
            let node = graph.add_node(Node::Dist {
                dist: ResolvedDist::Installable {
                    dist: dist.clone(),
                    version,
                },
                hashes: remote.hashes.clone(),
                install: true,
            });
            graph.add_edge(root, node, Edge::Prod);
            distributions.push(dist);
        }
        Ok((Resolution::new(graph), distributions))
    }
}

fn json_response<T>(status: StatusCode, body: &T) -> Result<Response<Full<Bytes>>>
where
    T: Serialize + ?Sized,
{
    let body = serde_json::to_string(body)?;
    let response = Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))?;
    Ok(response)
}

fn server_url() -> Option<String> {
    env::var(EnvVars::UV_REMOTE_CACHE_SERVER)
        .ok()
        .filter(|value| !value.is_empty())
}

fn is_local_filesystem_dist(dist: &Dist) -> bool {
    matches!(
        dist,
        Dist::Built(BuiltDist::Path(_))
            | Dist::Source(SourceDist::Path(_) | SourceDist::Directory(_))
    )
}

fn format_error_chain(err: &anyhow::Error) -> String {
    let mut message = String::new();
    for (index, cause) in err.chain().enumerate() {
        if index > 0 {
            message.push_str("\nCaused by: ");
        }
        message.push_str(&cause.to_string());
    }
    message
}

fn serialize_url(url: &VerbatimUrl) -> String {
    url.raw().as_str().to_string()
}

fn deserialize_url(url: &str) -> Result<VerbatimUrl> {
    Ok(VerbatimUrl::from_url(DisplaySafeUrl::parse(url)?))
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0xf) as usize] as char);
    }
    output
}
