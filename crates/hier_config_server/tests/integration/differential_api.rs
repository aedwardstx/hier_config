//! Reference-snapshot questions plus fork and delete snapshot lifecycle.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hier_config_runtime::{Principal, ServerError};
use hier_config_server::{
    AppState, ApplicationService, AuthConfig, ForkSnapshotRequest, QuestionRequest,
    SnapshotRegistry, build_router,
};
use serde_json::json;
use tower::ServiceExt as _;

use crate::common::{post_json, post_ok_json};

fn write_acl_snapshot(dir: &Path, permit: bool) {
    let action = if permit { "permit" } else { "deny" };
    let cfg = format!(
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip access-group EDGE in\n!\ninterface GigabitEthernet0/1\n ip address 198.51.100.1 255.255.255.0\n!\nip access-list extended EDGE\n {action} ip any any\n!\n"
    );
    std::fs::write(dir.join("r1.cfg"), cfg).expect("write cfg");
}

struct Fixture {
    _root: tempfile::TempDir,
    registry: Arc<SnapshotRegistry>,
    svc: ApplicationService,
    principal: Principal,
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path().join("base");
    let cand = root.path().join("cand");
    std::fs::create_dir_all(&base).expect("mkdir base");
    std::fs::create_dir_all(&cand).expect("mkdir cand");
    write_acl_snapshot(&base, false);
    write_acl_snapshot(&cand, true);
    let registry = Arc::new(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![root.path().to_path_buf()]),
    );
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);
    for (dir, id) in [(&base, "base"), (&cand, "cand")] {
        svc.load_directory(
            &principal,
            dir.to_str().expect("utf8"),
            Some(id.to_string()),
            None,
        )
        .expect("load");
    }
    Fixture {
        _root: root,
        registry,
        svc,
        principal,
    }
}

fn reach_request(reference: Option<&str>) -> QuestionRequest {
    QuestionRequest {
        question: "reachability".to_string(),
        params: json!({
            "start_node": "r1",
            "start_interface": "GigabitEthernet0/0",
            "dst_ip": "198.51.100.10",
        }),
        reference: reference.map(str::to_string),
        ..QuestionRequest::default()
    }
}

#[test]
fn question_with_reference_returns_differential_table() {
    let fx = fixture();
    let resp = fx
        .svc
        .run_question(&fx.principal, "cand", &reach_request(Some("base")))
        .expect("differential question");
    assert_eq!(resp.question, "differential_reachability");
    assert_eq!(resp.reference.as_deref(), Some("base"));
    assert!(resp.row_count > 0, "ACL change must alter reachability");

    let same = fx
        .svc
        .run_question(&fx.principal, "base", &reach_request(Some("base")))
        .expect("self diff");
    assert_eq!(same.row_count, 0);

    let missing = fx
        .svc
        .run_question(&fx.principal, "cand", &reach_request(Some("nope")));
    assert!(matches!(missing, Err(ServerError::NotFound(_))));
}

#[test]
fn fork_and_delete_snapshot_lifecycle() {
    let fx = fixture();
    let spec = serde_json::from_value(json!({ "deactivate_nodes": ["r1"] })).expect("spec");
    let summary = fx
        .svc
        .fork_snapshot(
            &fx.principal,
            "base",
            &ForkSnapshotRequest {
                id: Some("base-without-r1".to_string()),
                spec,
            },
        )
        .expect("fork");
    assert_eq!(summary.id, "base-without-r1");
    assert_eq!(summary.stats.total_devices, 0);
    assert!(fx.registry.get("base").is_ok(), "base must survive fork");

    let auto = fx
        .svc
        .fork_snapshot(&fx.principal, "base", &ForkSnapshotRequest::default())
        .expect("auto-id fork");
    assert!(auto.id.starts_with("fork:base:"), "got {}", auto.id);

    fx.svc
        .delete_snapshot(&fx.principal, "base-without-r1")
        .expect("delete");
    assert!(fx.registry.get("base-without-r1").is_err());
    assert!(matches!(
        fx.svc.delete_snapshot(&fx.principal, "base-without-r1"),
        Err(ServerError::NotFound(_))
    ));
    assert!(matches!(
        fx.svc
            .delete_snapshot(&Principal::local_default(true), "base"),
        Err(ServerError::Forbidden(_))
    ));
}

#[test]
fn fork_rejects_add_files_outside_allowed_roots() {
    let fx = fixture();
    let outside = tempfile::tempdir().expect("tempdir");
    let spec = serde_json::from_value(json!({ "add_files": outside.path() })).expect("spec");
    let err = fx.svc.fork_snapshot(
        &fx.principal,
        "base",
        &ForkSnapshotRequest { id: None, spec },
    );
    assert!(
        matches!(err, Err(ServerError::PathSandboxViolation(_))),
        "{err:?}"
    );
}

#[tokio::test]
async fn http_and_mcp_expose_reference_fork_and_delete() {
    let fx = fixture();
    let app = build_router(Arc::new(AppState::new(
        Arc::clone(&fx.registry),
        AuthConfig::default(),
        true,
    )));

    let diff = post_ok_json(
        &app,
        "/api/v1/snapshots/cand/questions",
        &json!({
            "question": "reachability",
            "reference": "base",
            "params": {
                "start_node": "r1",
                "start_interface": "GigabitEthernet0/0",
                "dst_ip": "198.51.100.10"
            }
        }),
    )
    .await;
    assert_eq!(diff["question"], "differential_reachability");
    assert_eq!(diff["reference"], "base");

    let forked = post_ok_json(
        &app,
        "/api/v1/snapshots/base/fork",
        &json!({ "id": "what-if", "spec": { "deactivate_nodes": ["r1"] } }),
    )
    .await;
    assert_eq!(forked["id"], "what-if");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/snapshots/what-if")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("delete response");
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    for (name, arguments) in [
        (
            "fork_snapshot",
            json!({ "snapshot_id": "base", "new_snapshot_id": "mcp-fork",
                    "spec": { "deactivate_nodes": ["r1"] } }),
        ),
        (
            "query_topology_and_ribs",
            json!({ "snapshot_id": "cand", "question": "node_properties", "reference": "mcp-fork" }),
        ),
        ("delete_snapshot", json!({ "snapshot_id": "mcp-fork" })),
    ] {
        let (st, rpc) = post_json(
            &app,
            "/mcp",
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rpc["result"]["isError"], false, "{name}: {rpc}");
    }
    assert!(fx.registry.get("mcp-fork").is_err());
}
