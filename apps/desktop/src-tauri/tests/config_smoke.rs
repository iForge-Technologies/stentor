//! Smoke and validation tests for Tauri v2 config, CSP, icons, and capabilities.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn src_tauri_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: &PathBuf) -> Value {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {path:?}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON in {path:?}: {e}"))
}

#[test]
fn tauri_config_parses_and_resolves_frontend_dist() {
    let dir = src_tauri_dir();
    let cfg = read_json(&dir.join("tauri.conf.json"));

    assert_eq!(cfg["productName"], "Stentor");
    assert_eq!(cfg["identifier"], "app.stentor.desktop");

    let frontend_dist = cfg["build"]["frontendDist"]
        .as_str()
        .unwrap_or_else(|| panic!("build.frontendDist missing"));
    assert_eq!(frontend_dist, "../../reference-web/dist");

    let resolved = dir.join(frontend_dist);
    assert!(
        resolved.is_dir(),
        "expected frontendDist directory to exist at {resolved:?}"
    );
    assert!(
        resolved.join("index.html").is_file(),
        "expected index.html inside {resolved:?}"
    );

    let win = &cfg["app"]["windows"][0];
    assert_eq!(win["label"], "main");
    assert_eq!(win["width"], 1280);
    assert_eq!(win["height"], 820);
    assert_eq!(win["minWidth"], 760);
    assert_eq!(win["minHeight"], 540);
}

#[test]
fn tauri_config_csp_enforces_security_invariants() {
    let cfg = read_json(&src_tauri_dir().join("tauri.conf.json"));
    let csp = cfg["app"]["security"]["csp"]
        .as_str()
        .unwrap_or_else(|| panic!("app.security.csp missing"));

    for required in [
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "connect-src 'self' ws: wss: http: https: ipc: http://ipc.localhost",
        "media-src 'self' blob: data:",
        "img-src 'self' blob: data:",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'none'",
    ] {
        assert!(
            csp.contains(required),
            "CSP missing required directive `{required}`: {csp}"
        );
    }
}

#[test]
fn tauri_config_icons_exist_and_have_valid_headers() {
    let dir = src_tauri_dir();
    let cfg = read_json(&dir.join("tauri.conf.json"));

    let tray_icon = cfg["app"]["trayIcon"]["iconPath"]
        .as_str()
        .unwrap_or_else(|| panic!("app.trayIcon.iconPath missing"));
    assert!(dir.join(tray_icon).is_file(), "tray icon missing");

    let icons = cfg["bundle"]["icon"]
        .as_array()
        .unwrap_or_else(|| panic!("bundle.icon must be an array"));
    assert!(!icons.is_empty());

    const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
    const ICO_MAGIC: &[u8] = &[0x00, 0x00, 0x01, 0x00];

    for entry in icons {
        let rel = entry
            .as_str()
            .unwrap_or_else(|| panic!("bundle.icon entry must be string"));
        let path = dir.join(rel);
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path:?}: {e}"));
        if rel.ends_with(".png") {
            assert!(
                bytes.starts_with(PNG_MAGIC),
                "{path:?} does not have valid PNG header"
            );
        } else if rel.ends_with(".ico") {
            assert!(
                bytes.starts_with(ICO_MAGIC),
                "{path:?} does not have valid ICO header"
            );
        }
    }
}

#[test]
fn tauri_config_updater_is_disabled_with_no_fake_secrets() {
    let cfg = read_json(&src_tauri_dir().join("tauri.conf.json"));
    let updater = &cfg["plugins"]["updater"];
    assert_eq!(updater["active"], false);
    assert_eq!(updater["pubkey"], "");
    assert_eq!(updater["endpoints"].as_array().map(Vec::len), Some(0));
}

#[test]
fn capabilities_are_least_privilege() {
    let cap = read_json(&src_tauri_dir().join("capabilities/default.json"));
    assert_eq!(cap["identifier"], "default");
    assert_eq!(cap["windows"], serde_json::json!(["main"]));

    let perms: Vec<&str> = cap["permissions"]
        .as_array()
        .unwrap_or_else(|| panic!("permissions must be array"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        perms,
        vec![
            "core:default",
            "notification:default",
            "window-state:default"
        ]
    );
}

#[test]
fn desktop_package_json_defines_expected_scripts() {
    let desktop_root = src_tauri_dir()
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("expected parent dir"));
    let pkg = read_json(&desktop_root.join("package.json"));
    assert_eq!(pkg["name"], "@stentor/desktop");
    for script in [
        "build:web",
        "dev",
        "build",
        "check",
        "clippy",
        "test",
        "config:check",
    ] {
        assert!(
            pkg["scripts"][script].is_string(),
            "missing package.json script `{script}`"
        );
    }
}
