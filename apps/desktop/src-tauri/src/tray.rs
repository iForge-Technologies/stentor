//! System tray icon setup and Show / Hide / Quit menu actions.

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::AppLifecycleState;

/// Stable tray icon identifier matching `tauri.conf.json`.
pub const TRAY_ID: &str = "stentor-tray";
/// Menu item identifier for restoring the main window.
pub const MENU_SHOW_ID: &str = "tray-show";
/// Menu item identifier for hiding the main window to the tray.
pub const MENU_HIDE_ID: &str = "tray-hide";
/// Menu item identifier for exiting the process completely.
pub const MENU_QUIT_ID: &str = "tray-quit";
/// Label of the main desktop window.
pub const MAIN_WINDOW_LABEL: &str = "main";

/// Parsed tray menu action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// Restore and focus the main window.
    Show,
    /// Hide the main window while keeping the persistent WebSocket alive.
    Hide,
    /// Fully quit the application (after which no messages wake the app).
    Quit,
}

/// Map a tray menu item ID to a typed [`TrayAction`].
#[must_use]
pub fn classify_menu_event(id: &str) -> Option<TrayAction> {
    match id {
        MENU_SHOW_ID => Some(TrayAction::Show),
        MENU_HIDE_ID => Some(TrayAction::Hide),
        MENU_QUIT_ID => Some(TrayAction::Quit),
        _ => None,
    }
}

/// Restore, unminimize, and focus the main window.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Hide the main window to keep the persistent WebSocket connection alive in the tray.
pub fn hide_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.hide();
    }
}

/// Construct the system tray icon, context menu, and click handlers.
pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, MENU_SHOW_ID, "Show Stentor", true, None::<&str>)?;
    let hide_item = MenuItem::with_id(app, MENU_HIDE_ID, "Hide to Tray", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT_ID, "Quit Stentor", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &hide_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("Stentor — End-to-End Encrypted Messenger")
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| {
            let Some(action) = classify_menu_event(event.id().as_ref()) else {
                return;
            };
            match action {
                TrayAction::Show => show_main_window(app_handle),
                TrayAction::Hide => hide_main_window(app_handle),
                TrayAction::Quit => {
                    if let Some(state) = app_handle.try_state::<AppLifecycleState>() {
                        state.request_quit();
                    }
                    app_handle.exit(0);
                }
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _tray = builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_known_tray_menu_ids() {
        assert_eq!(classify_menu_event(MENU_SHOW_ID), Some(TrayAction::Show));
        assert_eq!(classify_menu_event(MENU_HIDE_ID), Some(TrayAction::Hide));
        assert_eq!(classify_menu_event(MENU_QUIT_ID), Some(TrayAction::Quit));
        assert_eq!(classify_menu_event("unknown"), None);
    }
}
