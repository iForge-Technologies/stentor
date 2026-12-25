//! Stentor Tauri v2 desktop shell library.
//!
//! Wraps the compiled `@stentor/reference-web` frontend (`../../reference-web/dist`)
//! with:
//! - Single-instance lock focusing the existing window on secondary launch.
//! - System tray icon with Show / Hide / Quit actions and hide-to-tray on close
//!   so the persistent WebSocket remains connected while the window is hidden.
//! - Window bounds/state persistence via `tauri-plugin-window-state` plus
//!   validated JSON helpers in [`window_bounds`].
//! - Native OS notifications ([`notifications::show_decrypted_notification`])
//!   strictly triggered after client-side E2EE decryption.
//! - A pluggable [`secret_store::SecretStore`] keychain adapter hook.
//!
//! # Honest delivery limit
//!
//! Fully quitting the desktop process stops the WebSocket connection. Because
//! no background OS daemon is installed, a **closed** desktop app cannot wake
//! to receive incoming messages or calls. Hide-to-tray keeps the process alive.

#![forbid(unsafe_code)]

pub mod notifications;
pub mod secret_store;
pub mod tray;
pub mod window_bounds;

use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tauri::{Manager, WindowEvent};

use crate::secret_store::StentorKeychainAdapter;

/// Managed desktop lifecycle and secure-storage state (no global mutable statics).
pub struct AppLifecycleState {
    allow_quit: AtomicBool,
    secret_store: StentorKeychainAdapter,
}

impl AppLifecycleState {
    /// Create a new lifecycle state wrapping the given [`StentorKeychainAdapter`].
    #[must_use]
    pub fn new(secret_store: StentorKeychainAdapter) -> Self {
        Self {
            allow_quit: AtomicBool::new(false),
            secret_store,
        }
    }

    /// Mark that the user explicitly requested process termination (e.g., via tray Quit).
    pub fn request_quit(&self) {
        self.allow_quit.store(true, Ordering::SeqCst);
    }

    /// Whether explicit process termination has been requested.
    #[must_use]
    pub fn is_quit_requested(&self) -> bool {
        self.allow_quit.load(Ordering::SeqCst)
    }

    /// Borrow the active keychain / secret store adapter.
    #[must_use]
    pub fn secret_store(&self) -> &StentorKeychainAdapter {
        &self.secret_store
    }
}

/// Pure policy helper deciding whether a window close button hides to tray instead of exiting.
#[must_use]
pub const fn should_hide_on_close(allow_quit: bool) -> bool {
    !allow_quit
}

/// Capability report returned to the web frontend over Tauri IPC.
#[derive(Debug, Clone, Serialize)]
pub struct DesktopCapabilities {
    /// Shell version string from `Cargo.toml`.
    pub shell_version: &'static str,
    /// Active secret-store backend identifier.
    pub secret_store_backend: &'static str,
    /// Always `true`: notifications are accepted only after client-side E2EE decryption.
    pub notifications_require_client_decryption: bool,
    /// Always `false`: no OS daemon wakes a fully quit desktop app.
    pub closed_app_wake_supported: bool,
    /// Always `false`: auto-updater is disabled until an operator provisions real keys/endpoints.
    pub updater_enabled: bool,
}

/// Static commands exposed by the crate root.
mod commands {
    use tauri::State;

    use crate::{AppLifecycleState, DesktopCapabilities};

    /// Return static and runtime desktop capability metadata to the webview.
    #[tauri::command]
    pub(crate) fn get_desktop_capabilities(
        state: State<'_, AppLifecycleState>,
    ) -> DesktopCapabilities {
        DesktopCapabilities {
            shell_version: env!("CARGO_PKG_VERSION"),
            secret_store_backend: state.secret_store().backend_name(),
            notifications_require_client_decryption: true,
            closed_app_wake_supported: false,
            updater_enabled: false,
        }
    }
}

/// Build and run the Tauri v2 desktop application.
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            let secret_dir = data_dir.join("secrets");
            let adapter = StentorKeychainAdapter::file_fallback(secret_dir)?;
            app.manage(AppLifecycleState::new(adapter));
            tray::setup_tray(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let allow_quit = window
                    .app_handle()
                    .try_state::<AppLifecycleState>()
                    .is_some_and(|state| state.is_quit_requested());
                if should_hide_on_close(allow_quit) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_desktop_capabilities,
            notifications::show_decrypted_notification,
            secret_store::secret_store_get,
            secret_store::secret_store_set,
            secret_store::secret_store_delete,
        ]);

    if let Err(err) = builder.run(tauri::generate_context!()) {
        tracing::error!(error = %err, "stentor desktop shell exited with error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::MemorySecretStore;
    use std::sync::Arc;

    #[test]
    fn close_hides_to_tray_until_quit_is_requested() {
        let store = StentorKeychainAdapter::with_backend(Arc::new(MemorySecretStore::new()));
        let state = AppLifecycleState::new(store);
        assert!(!state.is_quit_requested());
        assert!(should_hide_on_close(state.is_quit_requested()));

        state.request_quit();
        assert!(state.is_quit_requested());
        assert!(!should_hide_on_close(state.is_quit_requested()));
    }
}
