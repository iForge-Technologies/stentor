//! Window bounds validation and JSON persistence helpers.
//!
//! Runtime window state restoration is provided by `tauri-plugin-window-state`.
//! This module supplies validated defaults and pure helpers for clamping and
//! serializing bounds safely.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default window width in logical pixels (matches `tauri.conf.json`).
pub const DEFAULT_WIDTH: u32 = 1280;
/// Default window height in logical pixels (matches `tauri.conf.json`).
pub const DEFAULT_HEIGHT: u32 = 820;
/// Minimum permitted window width in logical pixels (matches `tauri.conf.json`).
pub const MIN_WIDTH: u32 = 760;
/// Minimum permitted window height in logical pixels (matches `tauri.conf.json`).
pub const MIN_HEIGHT: u32 = 540;
/// Upper safety clamp for persisted window dimensions.
pub const MAX_DIMENSION: u32 = 8192;

/// Serializable main-window geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowBounds {
    /// Horizontal window origin in virtual desktop pixels.
    pub x: i32,
    /// Vertical window origin in virtual desktop pixels.
    pub y: i32,
    /// Inner width in logical pixels.
    pub width: u32,
    /// Inner height in logical pixels.
    pub height: u32,
    /// Whether the window was maximized when saved.
    #[serde(default)]
    pub maximized: bool,
}

impl Default for WindowBounds {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            maximized: false,
        }
    }
}

/// Errors encountered while reading or writing persisted window bounds.
#[derive(Debug, Error)]
pub enum WindowBoundsError {
    /// Filesystem failure.
    #[error("window bounds I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid JSON payload.
    #[error("window bounds JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Clamp persisted dimensions into `[MIN_*, MAX_DIMENSION]` and sanitize extreme coordinates.
#[must_use]
pub fn clamp_bounds(bounds: WindowBounds) -> WindowBounds {
    WindowBounds {
        x: bounds.x.clamp(-16_384, 16_384),
        y: bounds.y.clamp(-16_384, 16_384),
        width: bounds.width.clamp(MIN_WIDTH, MAX_DIMENSION),
        height: bounds.height.clamp(MIN_HEIGHT, MAX_DIMENSION),
        maximized: bounds.maximized,
    }
}

/// Persist clamped window bounds atomically as JSON.
pub fn save_bounds(path: &Path, bounds: WindowBounds) -> Result<(), WindowBoundsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let clamped = clamp_bounds(bounds);
    let data = serde_json::to_vec_pretty(&clamped)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Load and clamp persisted window bounds, falling back to [`WindowBounds::default`] if missing.
pub fn load_bounds(path: &Path) -> Result<WindowBounds, WindowBoundsError> {
    match fs::read(path) {
        Ok(bytes) => {
            let parsed: WindowBounds = serde_json::from_slice(&bytes)?;
            Ok(clamp_bounds(parsed))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(WindowBounds::default()),
        Err(err) => Err(WindowBoundsError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn clamps_out_of_range_dimensions() {
        let raw = WindowBounds {
            x: -999_999,
            y: 999_999,
            width: 100,
            height: 50_000,
            maximized: true,
        };
        assert_eq!(
            clamp_bounds(raw),
            WindowBounds {
                x: -16_384,
                y: 16_384,
                width: MIN_WIDTH,
                height: MAX_DIMENSION,
                maximized: true,
            }
        );
    }

    #[test]
    fn persists_and_reloads_bounds() {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("stentor_bounds_{}_{}", std::process::id(), id));
        let path = dir.join("window-bounds.json");

        assert_eq!(
            load_bounds(&path).ok(),
            Some(WindowBounds::default()),
            "missing file returns default bounds"
        );

        let custom = WindowBounds {
            x: 120,
            y: 80,
            width: 1440,
            height: 900,
            maximized: false,
        };
        assert!(save_bounds(&path, custom).is_ok());
        assert_eq!(load_bounds(&path).ok(), Some(custom));

        let _ = fs::remove_dir_all(&dir);
    }
}
