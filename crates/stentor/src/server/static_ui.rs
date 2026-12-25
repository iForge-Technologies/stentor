//! Static asset & SPA fallback handler for serving the built reference PWA.
//!
//! When `apps/reference-web/dist` (or `STENTOR_STATIC_UI_DIR`) exists on disk,
//! `stentor serve` serves the compiled web app directly with:
//! - `Content-Type: application/wasm` for `.wasm` modules
//! - `Cache-Control: public, max-age=31536000, immutable` for hashed `/assets/*`
//! - `Cache-Control: no-cache` for `index.html`, `media-sw.js`, `manifest.webmanifest`, and `offline.html`
//! - `X-Content-Type-Options: nosniff` on every response
//! - SPA fallback to `index.html` for client routes (never for `/v1/*`, `/healthz`, `/readyz`, `/metrics`)
//!
//! When the UI bundle has not been built yet, requests cleanly return a JSON 404.

use axum::{
    Json,
    body::Body,
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use std::path::{Component, Path, PathBuf};

const ENV_STATIC_UI_DIR: &str = "STENTOR_STATIC_UI_DIR";
const DEFAULT_STATIC_UI_DIR: &str = "apps/reference-web/dist";

/// Resolve the configured static UI directory (`STENTOR_STATIC_UI_DIR` or default).
#[must_use]
pub fn default_static_ui_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var(ENV_STATIC_UI_DIR) {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_STATIC_UI_DIR)
}

/// Axum fallback handler serving files from `default_static_ui_dir()`.
pub async fn static_ui_fallback(method: Method, uri: Uri) -> Response {
    serve_static_ui(&default_static_ui_dir(), &method, uri.path()).await
}

/// Serve a static asset or SPA fallback from `dist_dir` for the given HTTP method and path.
pub async fn serve_static_ui(dist_dir: &Path, method: &Method, raw_path: &str) -> Response {
    if is_reserved_api_path(raw_path) {
        return json_not_found("route not found");
    }

    if *method != Method::GET && *method != Method::HEAD {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    let Ok(canonical_root) = tokio::fs::canonicalize(dist_dir).await else {
        return json_not_found("web ui not built (run npm run build in apps/reference-web)");
    };

    let rel_path = match sanitize_request_path(raw_path) {
        Some(p) => p,
        None => return json_error(StatusCode::BAD_REQUEST, "invalid path"),
    };

    let is_head = *method == Method::HEAD;

    // 1. Try direct file match (skipping directories).
    if !rel_path.as_os_str().is_empty() {
        let candidate = canonical_root.join(&rel_path);
        if let Ok(canonical_file) = tokio::fs::canonicalize(&candidate).await
            && canonical_file.starts_with(&canonical_root)
            && let Ok(meta) = tokio::fs::metadata(&canonical_file).await
            && meta.is_file()
        {
            let cache_control = cache_control_for_path(raw_path);
            return build_file_response(&canonical_file, cache_control, is_head).await;
        }

        // Do not SPA-fallback missing hashed asset or file-with-extension requests.
        if looks_like_asset_request(raw_path) {
            return json_not_found("asset not found");
        }
    }

    // 2. SPA fallback to `index.html`.
    let index_candidate = canonical_root.join("index.html");
    if let Ok(canonical_index) = tokio::fs::canonicalize(&index_candidate).await
        && canonical_index.starts_with(&canonical_root)
        && let Ok(meta) = tokio::fs::metadata(&canonical_index).await
        && meta.is_file()
    {
        return build_file_response(&canonical_index, "no-cache", is_head).await;
    }

    json_not_found("web ui index.html not found")
}

fn is_reserved_api_path(path: &str) -> bool {
    path == "/v1"
        || path.starts_with("/v1/")
        || path == "/healthz"
        || path == "/readyz"
        || path == "/metrics"
        || path.starts_with("/__stentor_media__/")
}

fn looks_like_asset_request(path: &str) -> bool {
    if path.starts_with("/assets/") {
        return true;
    }
    let last_segment = path.rsplit('/').next().unwrap_or("");
    last_segment.contains('.')
}

fn sanitize_request_path(raw_path: &str) -> Option<PathBuf> {
    if raw_path.contains('\0') || raw_path.contains('\\') {
        return None;
    }
    let trimmed = raw_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(PathBuf::new());
    }
    let mut out = PathBuf::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn content_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs" | "cjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("txt") => "text/plain; charset=utf-8",
        Some("map") => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn cache_control_for_path(raw_path: &str) -> &'static str {
    if raw_path.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else if raw_path == "/"
        || raw_path.ends_with(".html")
        || raw_path == "/media-sw.js"
        || raw_path == "/manifest.webmanifest"
    {
        "no-cache"
    } else {
        "public, max-age=3600"
    }
}

async fn build_file_response(
    file_path: &Path,
    cache_control: &'static str,
    is_head: bool,
) -> Response {
    let bytes = match tokio::fs::read(file_path).await {
        Ok(b) => b,
        Err(_) => return json_not_found("file unreadable"),
    };

    let content_type = content_type_for_path(file_path);
    let len = bytes.len();
    let body = if is_head {
        Body::empty()
    } else {
        Body::from(bytes)
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if let Ok(len_val) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }
    resp
}

fn json_not_found(message: &'static str) -> Response {
    json_error(StatusCode::NOT_FOUND, message)
}

fn json_error(status: StatusCode, message: &'static str) -> Response {
    let mut resp = (status, Json(serde_json::json!({ "error": message }))).into_response();
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn seed_dist() -> TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("assets")).expect("mkdir assets");
        std::fs::write(
            dir.path().join("index.html"),
            "<!doctype html><title>Stentor</title>",
        )
        .expect("write index");
        std::fs::write(
            dir.path().join("assets").join("app-abc123.js"),
            "console.log('ok');",
        )
        .expect("write js");
        std::fs::write(
            dir.path().join("assets").join("engine.wasm"),
            b"\0asm\x01\0\0\0",
        )
        .expect("write wasm");
        std::fs::write(dir.path().join("media-sw.js"), "// sw").expect("write sw");
        std::fs::write(
            dir.path().join("manifest.webmanifest"),
            r#"{"name":"Stentor"}"#,
        )
        .expect("write manifest");
        dir
    }

    #[tokio::test]
    async fn serves_wasm_with_exact_mime_nosniff_and_immutable_cache() {
        let dist = seed_dist();
        let resp = serve_static_ui(dist.path(), &Method::GET, "/assets/engine.wasm").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/wasm")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable")
        );
    }

    #[tokio::test]
    async fn spa_fallback_serves_index_html_with_no_cache_and_nosniff() {
        let dist = seed_dist();
        let resp = serve_static_ui(dist.path(), &Method::GET, "/chats/room-42").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    #[tokio::test]
    async fn reserved_api_routes_never_fallback_to_spa() {
        let dist = seed_dist();
        for path in [
            "/v1/unknown",
            "/healthz",
            "/readyz",
            "/metrics",
            "/__stentor_media__/abc",
        ] {
            let resp = serve_static_ui(dist.path(), &Method::GET, path).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path={path}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/json")
            );
            assert_eq!(
                resp.headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
        }
    }

    #[tokio::test]
    async fn missing_asset_returns_404_instead_of_index_html() {
        let dist = seed_dist();
        let resp = serve_static_ui(dist.path(), &Method::GET, "/assets/missing.js").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn traversal_paths_are_rejected() {
        let dist = seed_dist();
        let resp = serve_static_ui(dist.path(), &Method::GET, "/../secret.txt").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn missing_dist_dir_returns_clean_json_404() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let absent = tmp.path().join("does-not-exist");
        let resp = serve_static_ui(&absent, &Method::GET, "/").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    #[tokio::test]
    async fn sw_and_manifest_use_no_cache_and_proper_mime() {
        let dist = seed_dist();
        let sw = serve_static_ui(dist.path(), &Method::GET, "/media-sw.js").await;
        assert_eq!(sw.status(), StatusCode::OK);
        assert_eq!(
            sw.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );

        let manifest = serve_static_ui(dist.path(), &Method::GET, "/manifest.webmanifest").await;
        assert_eq!(manifest.status(), StatusCode::OK);
        assert_eq!(
            manifest
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/manifest+json; charset=utf-8")
        );
        assert_eq!(
            manifest
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
    }
}
