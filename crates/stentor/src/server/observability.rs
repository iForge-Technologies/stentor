//! Tracing and Prometheus metrics setup (Phase 0 observability baseline).

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::sync::{Mutex, OnceLock};
use stentor_core::config::{LogFormat, ObservabilityConfig};
use tracing_subscriber::{EnvFilter, fmt};

use crate::server::error::{Result, ServerError};

static PROM_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
static PROM_INIT_LOCK: Mutex<()> = Mutex::new(());

/// Initialize global tracing subscriber once (idempotent across tests).
pub fn init_tracing(cfg: &ObservabilityConfig) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log_filter));
    match cfg.log_format {
        LogFormat::Json => {
            let _ = fmt().json().with_env_filter(filter).try_init();
        }
        LogFormat::Pretty => {
            let _ = fmt().with_env_filter(filter).try_init();
        }
    }
}

/// Install (or reuse) the Prometheus metrics recorder and return its render handle.
///
/// Serialized so parallel integration tests in the same process never race installing
/// the global `metrics` recorder.
pub fn init_metrics() -> Result<PrometheusHandle> {
    if let Some(handle) = PROM_HANDLE.get() {
        return Ok(handle.clone());
    }
    let _guard = PROM_INIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(handle) = PROM_HANDLE.get() {
        return Ok(handle.clone());
    }
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .map_err(|e| ServerError::Observability(e.to_string()))?;
    let _ = PROM_HANDLE.set(handle.clone());
    Ok(handle)
}
