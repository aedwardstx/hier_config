//! Shared HTTP, JSON, and synthetic-repository test helpers for `hier_config_server` integration tests.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use hier_config_server::{AppState, AuthConfig, SnapshotRegistry, build_router};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;

pub(crate) fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

pub(crate) fn make_state(auth: AuthConfig, enable_mcp: bool) -> Arc<AppState> {
    let root = workspace_root();
    let registry = Arc::new(SnapshotRegistry::new(
        Some(root.join("examples")),
        Some(root.join("testdata/scenarios/native")),
    ));
    Arc::new(AppState::new(registry, auth, enable_mcp))
}

pub(crate) fn router_for(registry: SnapshotRegistry, enable_mcp: bool) -> Router {
    build_router(Arc::new(AppState::new(
        Arc::new(registry),
        AuthConfig::default(),
        enable_mcp,
    )))
}

pub(crate) async fn body_text(resp: Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

pub(crate) async fn body_json(resp: Response) -> Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

pub(crate) async fn get_with_headers(
    app: &Router,
    uri: &str,
    headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder().uri(uri);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).expect("req"))
        .await
        .expect("resp")
}

pub(crate) async fn get_resp(app: &Router, uri: &str) -> Response {
    get_with_headers(app, uri, &[]).await
}

pub(crate) async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = get_resp(app, uri).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

pub(crate) async fn get_ok_json(app: &Router, uri: &str) -> Value {
    let (status, val) = get_json(app, uri).await;
    assert_eq!(status, StatusCode::OK);
    val
}

pub(crate) async fn post_json_resp(app: &Router, uri: &str, payload: &Value) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(payload).expect("json")))
                .expect("req"),
        )
        .await
        .expect("resp")
}

pub(crate) async fn post_json(app: &Router, uri: &str, payload: &Value) -> (StatusCode, Value) {
    let resp = post_json_resp(app, uri, payload).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

pub(crate) async fn post_ok_json(app: &Router, uri: &str, payload: &Value) -> Value {
    let (status, val) = post_json(app, uri, payload).await;
    assert_eq!(status, StatusCode::OK);
    val
}

pub(crate) fn write_synthetic_devices(
    repo_root: &Path,
    count: usize,
    mut make_dev: impl FnMut(usize) -> (String, String),
) {
    std::fs::create_dir_all(repo_root).expect("mkdir repo");
    for i in 0..count {
        let (name, cfg) = make_dev(i);
        let ddir = repo_root.join(&name);
        std::fs::create_dir_all(&ddir).expect("mkdir dev");
        std::fs::write(ddir.join("running-config"), cfg).expect("write cfg");
    }
}

/// Materializes a deterministic, read-only synthetic repository fixture under
/// `<workspace>/target/test-fixtures/v1/<fixture_key>/<repo_dir_name>` once.
///
/// Uses a process-local mutex to avoid macOS APFS directory vnode lock contention
/// during cold creation and atomic staging + rename for cross-process safety.
/// Every test still constructs its own fresh `SnapshotRegistry`/`AppState` and
/// loads the directory from disk.
pub(crate) fn cached_readonly_fixture_dir(
    fixture_key: &str,
    repo_dir_name: &str,
    populate: impl FnOnce(&Path),
) -> PathBuf {
    static BUILD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    let root = workspace_root()
        .join("target")
        .join("test-fixtures")
        .join("v1");
    let key_dir = root.join(fixture_key);
    let sentinel = key_dir.join(".ready");
    let target = key_dir.join(repo_dir_name);
    if sentinel.is_file() && target.is_dir() {
        return target;
    }

    let _guard = BUILD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if sentinel.is_file() && target.is_dir() {
        return target;
    }

    std::fs::create_dir_all(&root).expect("mkdir test-fixtures root");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let staging = root.join(format!(
        ".staging_{fixture_key}_{}_{nanos}",
        std::process::id()
    ));
    let staging_repo = staging.join(repo_dir_name);
    std::fs::create_dir_all(&staging_repo).expect("mkdir staging repo");
    populate(&staging_repo);
    std::fs::write(staging.join(".ready"), b"ok").expect("write fixture sentinel");

    if std::fs::rename(&staging, &key_dir).is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        assert!(
            sentinel.is_file() && target.is_dir(),
            "concurrent fixture build failed to materialize {}",
            target.display()
        );
    }
    target
}
