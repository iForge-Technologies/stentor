//! Stentor server composition, builder API (`plan.md` §6.12), and HTTP/WS router.

pub mod account_lifecycle;
pub mod admin;
pub mod auth;
pub mod backup;
pub mod bus_postgres;
pub mod calls;
pub mod e2ee;
pub mod error;
pub mod gateway;
pub mod groups;
pub mod hub;
pub mod media;
pub mod messaging;
pub mod observability;
pub mod plugins;
pub mod privacy;
pub mod push;
pub mod push_providers;
pub mod ratelimit;
pub mod s3_blob;
pub mod sfu;
pub mod static_ui;
pub mod turn;
pub mod webhooks;

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, head, post, put},
};
use metrics_exporter_prometheus::PrometheusHandle;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use stentor_core::{
    Clock, OsRngSource, RngSource, StentorConfig, SystemClock, push::CallWakeNotifier,
};
use stentor_storage::{SqliteStorage, Storage};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing::info;
use zeroize::Zeroizing;

pub use error::{Result, ServerError};
use hub::ConnectionHub;
use ratelimit::IpRateLimiter;

/// Shared runtime state cloned cheaply across HTTP/WS handlers.
#[derive(Clone)]
pub struct AppState {
    /// Loaded server configuration.
    pub config: Arc<StentorConfig>,
    /// Persistent storage backend.
    pub storage: Arc<dyn Storage>,
    /// In-process active connection hub & wake bus.
    pub hub: ConnectionHub,
    /// Per-IP transient rate limiter.
    pub limiter: IpRateLimiter,
    /// Per-group MLS commit rate limiter.
    pub group_commit_limiter: groups::GroupCommitLimiter,
    /// Sharded encrypted blob storage adapter (Phase 5).
    pub blob_store: Arc<dyn media::BlobStore>,
    /// Short-lived opaque capability token store for blobs (Phase 5).
    pub blob_caps: media::BlobCapStore,
    /// Bounded active 1:1 call signaling session registry (Phase 6).
    pub call_registry: calls::CallRegistry,
    /// Single-node SFU room manager for group calls & screen sharing (Phase 7).
    pub sfu: Arc<sfu::SfuRoomManager>,
    /// Shared HMAC secret for ephemeral TURN REST credentials (Phase 6).
    pub turn_secret: Arc<Zeroizing<Vec<u8>>>,
    /// Content-free call wake/cancel push port (Phase 6).
    pub wake_notifier: Arc<dyn CallWakeNotifier>,
    /// Content-free push notification dispatcher (Phase 9).
    pub push_dispatcher: Arc<push::PushDispatcher>,
    /// Optional HMAC-SHA256 message franking key when `privacy.franking_enabled = true` (Phase 10).
    pub franking_key: Option<Arc<privacy::FrankingKey>>,
    /// Injectable clock.
    pub clock: Arc<dyn Clock>,
    /// Injectable CSPRNG.
    pub rng: Arc<dyn RngSource>,
    /// Prometheus metrics scrape handle.
    pub metrics: PrometheusHandle,
    /// Cooperative shutdown token.
    pub shutdown: CancellationToken,
}

/// Composable server instance matching the builder API in `plan.md` §6.12.
pub struct Stentor {
    state: AppState,
}

/// Running server handle returned by [`Stentor::spawn`].
pub struct StentorHandle {
    /// Bound local socket address (useful when binding `127.0.0.1:0` in tests).
    pub addr: SocketAddr,
    /// Cooperative shutdown trigger.
    pub shutdown: CancellationToken,
    /// Server state handle for test inspection/invite seeding.
    pub state: AppState,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl StentorHandle {
    /// Trigger graceful shutdown and wait for the listener task to exit.
    pub async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

/// Builder for composing a [`Stentor`] server.
#[derive(Default)]
pub struct StentorBuilder {
    config: Option<StentorConfig>,
    storage: Option<Arc<dyn Storage>>,
    blob_store: Option<Arc<dyn media::BlobStore>>,
    wake_notifier: Option<Arc<dyn CallWakeNotifier>>,
    clock: Option<Arc<dyn Clock>>,
    rng: Option<Arc<dyn RngSource>>,
}

impl StentorBuilder {
    /// Load configuration from a TOML file plus `STENTOR__` env overrides.
    pub fn config_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.config = Some(StentorConfig::load(Some(path.as_ref()))?);
        Ok(self)
    }

    /// Supply an already-loaded [`StentorConfig`].
    #[must_use]
    pub fn config(mut self, config: StentorConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Supply a custom [`Storage`] backend (default: [`SqliteStorage`] from config).
    #[must_use]
    pub fn storage(mut self, storage: impl Storage + 'static) -> Self {
        self.storage = Some(Arc::new(storage));
        self
    }

    /// Supply a custom [`media::BlobStore`] backend (default: [`media::DiskBlobStore`] from config).
    #[must_use]
    pub fn blob_store(mut self, blob_store: impl media::BlobStore + 'static) -> Self {
        self.blob_store = Some(Arc::new(blob_store));
        self
    }

    /// Supply a custom [`CallWakeNotifier`] for content-free call ring/cancel wakes.
    #[must_use]
    pub fn wake_notifier(mut self, notifier: impl CallWakeNotifier + 'static) -> Self {
        self.wake_notifier = Some(Arc::new(notifier));
        self
    }

    /// Supply a custom [`Clock`] implementation.
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Supply a custom [`RngSource`] implementation.
    #[must_use]
    pub fn rng(mut self, rng: impl RngSource + 'static) -> Self {
        self.rng = Some(Arc::new(rng));
        self
    }

    /// Build the [`Stentor`] server instance.
    pub async fn build(self) -> Result<Stentor> {
        let config = match self.config {
            Some(c) => {
                c.validate()?;
                c
            }
            None => StentorConfig::load(None)?,
        };

        let shutdown = CancellationToken::new();
        let storage: Arc<dyn Storage> = match self.storage {
            Some(s) => s,
            None => match config.storage.backend {
                stentor_core::config::StorageBackend::Sqlite => {
                    let sqlite =
                        SqliteStorage::connect(&config.storage.url, config.storage.max_connections)
                            .await?;
                    if config.storage.wal_checkpoint_interval_secs > 0 {
                        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                        let sd = shutdown.clone();
                        tokio::spawn(async move {
                            sd.cancelled().await;
                            let _ = stop_tx.send(true);
                        });
                        let _ = sqlite.clone().spawn_wal_checkpoint_loop(
                            config.storage.wal_checkpoint_interval_secs,
                            stop_rx,
                        );
                    }
                    Arc::new(sqlite)
                }
                stentor_core::config::StorageBackend::Postgres => {
                    #[cfg(feature = "postgres")]
                    {
                        Arc::new(
                            stentor_storage::PostgresStorage::connect_with_options(
                                &config.storage.url,
                                config.storage.max_connections,
                                config.storage.postgres_min_connections,
                                std::time::Duration::from_secs(
                                    config.storage.postgres_acquire_timeout_secs,
                                ),
                            )
                            .await?,
                        )
                    }
                    #[cfg(not(feature = "postgres"))]
                    {
                        return Err(ServerError::BadRequest(
                            "storage.backend = 'postgres' requires building stentor with --features postgres".into(),
                        ));
                    }
                }
            },
        };

        let metrics = observability::init_metrics()?;
        let limiter = IpRateLimiter::new(
            config.gateway.rate_limit_per_sec,
            config.gateway.rate_limit_burst,
        );
        let group_commit_limiter = groups::GroupCommitLimiter::new(5, 15);
        let blob_store: Arc<dyn media::BlobStore> = match self.blob_store {
            Some(b) => b,
            None if config.blobs.backend == "s3" => Arc::new(
                s3_blob::S3ProtocolBlobStore::from_blobs_config(&config.blobs)
                    .map_err(|e| ServerError::BadRequest(format!("invalid S3 blob config: {e}")))?,
            ),
            None => Arc::new(
                media::DiskBlobStore::new(&config.blobs.path, config.blobs.fsync)
                    .with_fsync_per_chunk(config.blobs.fsync_per_chunk),
            ),
        };

        let rng = self.rng.unwrap_or_else(|| Arc::new(OsRngSource));
        let franking_key = if config.privacy.franking_enabled {
            let fk = match &config.privacy.franking_key_hex {
                Some(hex_str) => privacy::FrankingKey::from_hex(hex_str)
                    .map_err(|e| ServerError::BadRequest(format!("invalid franking key: {e}")))?,
                None => privacy::FrankingKey::generate(rng.as_ref())
                    .map_err(|e| ServerError::BadRequest(format!("franking keygen failed: {e}")))?,
            };
            Some(Arc::new(fk))
        } else {
            None
        };
        let turn_secret_bytes = match &config.calls.turn_shared_secret {
            Some(s) => s.as_bytes().to_vec(),
            None => {
                let mut buf = vec![0u8; 32];
                rng.fill_bytes(&mut buf)?;
                buf
            }
        };
        let clock: Arc<dyn Clock> = self.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let config_arc = Arc::new(config);
        let push_dispatcher = Arc::new(push::PushDispatcher::from_config(
            Arc::new(config_arc.push.clone()),
            storage.clone(),
            clock.clone(),
        ));
        let wake_notifier: Arc<dyn CallWakeNotifier> = self
            .wake_notifier
            .unwrap_or_else(|| push_dispatcher.clone());

        let sfu = Arc::new(sfu::SfuRoomManager::new(config_arc.sfu.clone()));
        let state = AppState {
            config: config_arc,
            storage,
            hub: ConnectionHub::new(),
            limiter,
            group_commit_limiter,
            blob_store,
            blob_caps: media::BlobCapStore::new(),
            call_registry: calls::CallRegistry::default(),
            sfu,
            turn_secret: Arc::new(Zeroizing::new(turn_secret_bytes)),
            wake_notifier,
            push_dispatcher,
            franking_key,
            clock,
            rng,
            metrics,
            shutdown,
        };

        Ok(Stentor { state })
    }
}

impl Stentor {
    /// Start building a new Stentor server.
    #[must_use]
    pub fn builder() -> StentorBuilder {
        StentorBuilder::default()
    }

    /// Return a clone of the internal [`AppState`].
    #[must_use]
    pub fn state(&self) -> AppState {
        self.state.clone()
    }

    /// Build the Axum [`Router`] for all Phase 0–2 endpoints.
    pub fn router(&self) -> Router {
        build_router(self.state.clone())
    }

    /// Spawn the server on the configured listener and return a [`StentorHandle`].
    pub async fn spawn(self) -> Result<StentorHandle> {
        let listener = TcpListener::bind(&self.state.config.server.listen).await?;
        let addr = listener.local_addr()?;
        let shutdown = self.state.shutdown.clone();
        let state = self.state.clone();
        let router = build_router(state.clone());

        if state.config.calls.turn_enabled {
            let turn_handle = turn::TurnServer::spawn(
                &state.config.calls,
                state.turn_secret.as_slice().to_vec(),
                state.clock.clone(),
                shutdown.clone(),
            )
            .await?;
            let turn_shutdown = shutdown.clone();
            tokio::spawn(async move {
                turn_shutdown.cancelled().await;
                turn_handle.stop().await;
            });
        }

        if state.config.sfu.enabled {
            match sfu::spawn_udp_listener(
                &state.config.sfu,
                state.sfu.clone(),
                state.clock.clone(),
                shutdown.clone(),
            )
            .await
            {
                Ok(sfu_handle) => {
                    let sfu_shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        sfu_shutdown.cancelled().await;
                        sfu_handle.stop().await;
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        listen = %state.config.sfu.listen_udp,
                        "SFU UDP listener failed to bind; continuing without UDP media loop"
                    );
                }
            }
        }

        info!(%addr, storage = state.storage.backend_name(), "stentor server listening");

        let shutdown_sig = shutdown.clone();
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                shutdown_sig.cancelled().await;
            })
            .await
        });

        Ok(StentorHandle {
            addr,
            shutdown,
            state,
            task,
        })
    }

    /// Bind and serve until Ctrl+C.
    pub async fn serve(self) -> Result<()> {
        let handle = self.spawn().await?;
        let shutdown = handle.shutdown.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            info!("received shutdown signal");
            shutdown.cancel();
        });
        let _ = handle.task.await;
        Ok(())
    }
}

fn build_router(state: AppState) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/auth/register", post(auth::register_handler))
        .route("/v1/auth/login", post(auth::login_handler))
        .route("/v1/auth/devices/rotate", post(auth::rotate_token_handler))
        .route("/v1/auth/devices", get(auth::list_devices_handler))
        .route("/v1/auth/devices/{id}", delete(auth::revoke_device_handler))
        .route("/v1/auth/totp/setup", post(auth::totp_setup_handler))
        .route("/v1/accounts/{username}", get(auth::lookup_account_handler))
        .route("/v1/keys/packages", post(e2ee::upload_key_packages_handler))
        .route(
            "/v1/keys/packages/count",
            get(e2ee::count_key_packages_handler),
        )
        .route(
            "/v1/keys/packages/{account_id}",
            get(e2ee::claim_key_packages_handler),
        )
        .route(
            "/v1/keys/device-cert",
            post(e2ee::upload_device_cert_handler),
        )
        .route(
            "/v1/keys/devices/{account_id}",
            get(e2ee::list_device_certs_handler),
        )
        .route(
            "/v1/keys/recovery",
            put(e2ee::put_recovery_blob_handler).get(e2ee::get_recovery_blob_handler),
        )
        .route(
            "/v1/groups/{group_id}/commit",
            post(e2ee::submit_group_commit_handler),
        )
        .route(
            "/v1/groups/{group_id}/commits",
            get(e2ee::fetch_group_commits_handler),
        )
        .route(
            "/v1/groups/{group_id}/group-info",
            get(e2ee::get_group_info_handler),
        )
        .route(
            "/v1/groups/{group_id}/ratchet-tree",
            put(groups::put_ratchet_tree_handler).get(groups::get_ratchet_tree_handler),
        )
        .route(
            "/v1/groups/{group_id}/invites",
            post(groups::create_group_invite_handler),
        )
        .route(
            "/v1/groups/invites/{token}/join",
            post(groups::join_group_via_invite_handler),
        )
        .route(
            "/v1/groups/{group_id}/join-requests",
            get(groups::list_join_requests_handler),
        )
        .route(
            "/v1/groups/{group_id}/join-requests/{req_id}/approve",
            post(groups::approve_join_request_handler),
        )
        .route("/v1/blobs", post(media::create_blob_handler))
        .route(
            "/v1/blobs/{id}",
            head(media::head_blob_handler)
                .patch(media::patch_blob_chunk_handler)
                .get(media::get_blob_handler)
                .layer(axum::extract::DefaultBodyLimit::max(
                    state.config.blobs.chunk_max_bytes.saturating_add(1024),
                )),
        )
        .route(
            "/v1/blobs/{id}/finalize",
            post(media::finalize_blob_handler),
        )
        .route("/v1/blobs/{id}/refs", post(media::add_blob_ref_handler))
        .route(
            "/v1/blobs/{id}/refs/{ref_id}",
            delete(media::remove_blob_ref_handler),
        )
        .route("/v1/blobs/{id}/cap", post(media::mint_blob_cap_handler))
        .route(
            "/v1/calls/turn-credentials",
            post(calls::turn_credentials_handler),
        )
        .route(
            "/v1/push/tokens",
            post(push::register_push_token_handler).delete(push::delete_push_token_handler),
        )
        .nest("/v1/admin", admin::admin_router())
        .nest("/v1/account", account_lifecycle::account_lifecycle_router())
        .route("/v1/ws", get(gateway::ws_handler));

    if state.config.observability.metrics_enabled {
        app = app.route("/metrics", get(metrics_handler));
    }

    app.fallback(static_ui::static_ui_fallback)
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(state): State<AppState>) -> Response {
    match state.storage.ping().await {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "storage": state.storage.backend_name(),
                "connections": state.hub.active_count(),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "error", "detail": e.to_string() })),
        )
            .into_response(),
    }
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state.metrics.render(),
    )
        .into_response()
}
