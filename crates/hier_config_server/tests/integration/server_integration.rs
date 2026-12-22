//! Integration tests for `hier_config_server` using `tower::ServiceExt::oneshot`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use crate::common::{
    body_json, body_text, cached_readonly_fixture_dir, get_ok_json, get_resp, get_with_headers,
    make_state, post_json_resp, post_ok_json, router_for, workspace_root,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use hier_config_runtime::Capability;
use hier_config_server::{
    AppState, AuthConfig, AuthMode, SnapshotRegistry, build_router, hash_bearer_token,
    validate_bind_addr,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn shared_synthetic_1500_repo() -> PathBuf {
    static SHARED_1500: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SHARED_1500
        .get_or_init(|| {
            cached_readonly_fixture_dir("server_fleet_1500", "fleet_1500", |repo_dir| {
                for i in 0..1_500_usize {
                    let site = if i == 1_499 {
                        "snowflake99".to_string()
                    } else {
                        format!("site{:02}", i % 50)
                    };
                    let role = if i % 3 == 0 { "rtr" } else { "sw" };
                    let name = format!("{site}-{role}-{i:04}");
                    std::fs::write(
                        repo_dir.join(format!("{name}.cfg")),
                        format!(
                            "hostname {name}\n!\ninterface Loopback0\n ip address 10.1.{}.{}/32\n!\ninterface Ethernet1\n ip address 10.2.{}.{}/31\n!\n",
                            (i / 250) + 1,
                            i % 250,
                            (i / 120) + 1,
                            (i % 120) * 2
                        ),
                    )
                    .expect("write cfg");
                }
            })
        })
        .clone()
}

fn sorted_devices(summary: &Value) -> Vec<String> {
    let mut devices: Vec<String> = summary["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    devices.sort();
    devices
}

#[test]
fn loopback_bind_guard_rejects_non_loopback_without_auth() {
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

    let default_auth = AuthConfig::default();
    assert!(validate_bind_addr(loopback, &default_auth).is_ok());
    assert!(validate_bind_addr(non_loopback, &default_auth).is_err());

    let insecure = AuthConfig {
        allow_insecure_bind: true,
        ..AuthConfig::default()
    };
    assert!(validate_bind_addr(non_loopback, &insecure).is_ok());

    let proxy = AuthConfig {
        mode: AuthMode::ProxyHeaders {
            user_header: "X-Forwarded-User".to_string(),
            groups_header: "X-Forwarded-Groups".to_string(),
            admin_groups: vec![],
            mutate_groups: vec![],
        },
        ..AuthConfig::default()
    };
    assert!(validate_bind_addr(non_loopback, &proxy).is_ok());
}

#[tokio::test]
async fn auth_modes_proxy_headers_and_bearer_token_enforce_capabilities() {
    // 1. Proxy headers mode
    let proxy_app = build_router(make_state(
        AuthConfig {
            mode: AuthMode::ProxyHeaders {
                user_header: "X-Forwarded-User".to_string(),
                groups_header: "X-Forwarded-Groups".to_string(),
                admin_groups: vec!["admins".to_string()],
                mutate_groups: vec!["netops".to_string()],
            },
            ..AuthConfig::default()
        },
        false,
    ));

    assert_eq!(
        get_resp(&proxy_app, "/api/v1/snapshots").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_headers(
            &proxy_app,
            "/api/v1/snapshots",
            &[
                ("X-Forwarded-User", "alice"),
                ("X-Forwarded-Groups", "viewers")
            ],
        )
        .await
        .status(),
        StatusCode::OK
    );

    // 2. Bearer token mode
    let tokens = BTreeMap::from([(
        hash_bearer_token("secret-ro-token"),
        ("ci-reader".to_string(), Capability::ReadOnly),
    )]);
    let bearer_app = build_router(make_state(
        AuthConfig {
            mode: AuthMode::BearerToken { tokens },
            ..AuthConfig::default()
        },
        false,
    ));

    assert_eq!(
        get_with_headers(
            &bearer_app,
            "/api/v1/snapshots",
            &[(header::AUTHORIZATION.as_str(), "Bearer wrong-token")],
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_with_headers(
            &bearer_app,
            "/api/v1/snapshots",
            &[(header::AUTHORIZATION.as_str(), "Bearer secret-ro-token")],
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn path_traversal_is_rejected_by_dataset_loader() {
    let app = build_router(make_state(AuthConfig::default(), false));
    let resp = post_json_resp(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "example:../../etc" }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn loads_real_examples_and_declarative_scenarios_with_secret_redaction_and_presets() {
    let app = build_router(make_state(AuthConfig::default(), true));

    // Discover catalog from real repo examples/ and testdata/scenarios/native/
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let entries = catalog.as_array().expect("catalog array");
    for expected in [
        "example:01_multivendor_change_impact",
        "example:02_l2_stp_firewall_and_vip_lb",
        "scenario:bgp_session_mcdc",
    ] {
        assert!(
            entries.iter().any(|e| e["id"] == expected),
            "expected {expected} in catalog"
        );
    }

    // Load mixed CLI + NeutralConfig JSON example (02_l2_stp_firewall_and_vip_lb)
    let ex_summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "example:02_l2_stp_firewall_and_vip_lb" }),
    )
    .await;
    let ex_devices = ex_summary["devices"].as_array().expect("devices");
    for dev in ["sw1", "fw1", "lb1"] {
        assert!(ex_devices.iter().any(|d| d == dev));
    }

    // Load declarative JSON scenario (bgp_session_mcdc) which contains MD5 passwords + preset checks
    let sc_summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;
    assert!(
        !sc_summary["preset_queries"]
            .as_array()
            .expect("presets")
            .is_empty(),
        "scenario checks should populate preset_queries"
    );

    // Verify SecretValue redaction on wan-edge-1 (contains bgp-md5-key-a and bgp-md5-key-b)
    let dev_resp = get_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/devices/wan-edge-1",
    )
    .await;
    assert_eq!(dev_resp.status(), StatusCode::OK);
    let dev_text = body_text(dev_resp).await;
    assert!(
        !dev_text.contains("bgp-md5-key-a"),
        "raw BGP MD5 secret leaked in device model response!"
    );
    assert!(
        !dev_text.contains("bgp-md5-key-b"),
        "raw BGP MD5 secret leaked in device model response!"
    );
    assert!(
        dev_text.contains("<REDACTED>"),
        "expected <REDACTED> placeholder in device model response"
    );

    // Run OpenAPI 3.1 check
    let oas = get_ok_json(&app, "/api/v1/openapi.json").await;
    assert!(
        oas["openapi"]
            .as_str()
            .is_some_and(|v| v.starts_with("3.1"))
    );

    // Run SARIF v2.1.0 audit check
    let audit_suite = json!({
        "assertions": [{ "name": "no_forwarding_loops", "type": "no_forwarding_loops" }]
    });
    let sarif = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/audit?format=sarif",
        &audit_suite,
    )
    .await;
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"].as_array().is_some_and(|r| !r.is_empty()));

    // End-to-end StagedNetwork what-if stage + diff + remediation + delete
    let stage_resp = post_json_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/stages",
        &json!({
            "cli_patches": {
                "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n"
            }
        }),
    )
    .await;
    assert_eq!(stage_resp.status(), StatusCode::CREATED);
    let stage_created = body_json(stage_resp).await;
    let stage_id = stage_created["stage_id"].as_str().expect("stage_id");

    assert_eq!(
        get_resp(
            &app,
            &format!("/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/diff"),
        )
        .await
        .status(),
        StatusCode::OK
    );

    let rem_json = get_ok_json(
        &app,
        &format!("/api/v1/snapshots/scenario:bgp_session_mcdc/stages/{stage_id}/remediation"),
    )
    .await;
    assert_eq!(rem_json["devices"].as_array().expect("devices").len(), 1);

    // MCP Streamable HTTP test
    let mcp_json = post_ok_json(
        &app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "render_topology_diagram",
                "arguments": {
                    "snapshot_id": "scenario:bgp_session_mcdc",
                    "lens": "l3_routing",
                    "format": "mermaid"
                }
            }
        }),
    )
    .await;
    assert!(
        mcp_json["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("graph LR"))
    );
}

#[tokio::test]
async fn read_only_mode_blocks_mutating_rest_and_mcp_write_tools() {
    let app = build_router(make_state(
        AuthConfig {
            read_only: true,
            ..AuthConfig::default()
        },
        true,
    ));

    // Load a scenario first (read-only catalog load is permitted)
    let _ = post_json_resp(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;

    // REST mutation blocked with 403
    let stage_resp = post_json_resp(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/stages",
        &json!({
            "cli_patches": { "wan-edge-1": "interface GigabitEthernet0/0\n  shutdown\n" }
        }),
    )
    .await;
    assert_eq!(stage_resp.status(), StatusCode::FORBIDDEN);

    // MCP tools/list omits write tools
    let list_json = post_ok_json(
        &app,
        "/mcp",
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let tools = list_json["result"]["tools"].as_array().expect("tools");
    assert!(
        !tools
            .iter()
            .any(|t| t["name"] == "propose_and_verify_change" || t["name"] == "create_whatif_stage"),
        "write tools must be hidden under --read-only"
    );
}

#[tokio::test]
async fn loads_f5_tmsh_and_every_native_scenario_platform_cleanly() {
    let app = build_router(make_state(AuthConfig::default(), false));

    // Load a multi-vendor scenario containing F5_TMSH, A10_ACOS, NOKIA_SROS, FRR, LINUX
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:sros_linux_frr_f5_a10_w4_mcdc" }),
    )
    .await;
    assert!(
        !summary["devices"].as_array().expect("devices").is_empty(),
        "F5_TMSH scenario must load devices cleanly"
    );

    // Verify EVERY single testdata/scenarios/native/*.json loads with zero unsupported platform errors
    let scenarios_dir = workspace_root().join("testdata/scenarios/native");
    let entries = hier_config_runtime::discover_scenarios(&scenarios_dir).expect("discover");
    assert_ne!(entries.len(), 0);
    for entry in &entries {
        let stem = entry.id.strip_prefix("scenario:").expect("scenario prefix");
        let res = hier_config_runtime::load_scenario_by_stem(&scenarios_dir, stem);
        assert!(
            res.is_ok(),
            "scenario '{}' failed to load: {:?}",
            entry.id,
            res.err()
        );
    }
}

#[tokio::test]
async fn loads_generic_config_directory_and_enforces_sandbox_and_repo_discovery() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_a = tmp.path().join("site_alpha");
    std::fs::create_dir_all(&snap_a).expect("mkdir");
    std::fs::write(
        snap_a.join("r1.cfg"),
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.10.1.1 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r1");
    std::fs::write(
        snap_a.join("r2.conf"),
        "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.10.1.2 255.255.255.252\n no shutdown\n!\n",
    )
    .expect("write r2");
    // Hidden and binary files must be skipped cleanly
    std::fs::write(snap_a.join(".hidden"), "ignored").expect("write hidden");
    std::fs::write(snap_a.join("binary.dat"), [0u8, 1, 2, 3, 0, 255]).expect("write bin");

    let app = router_for(
        SnapshotRegistry::new(None, None)
            .with_repos_dirs(vec![tmp.path().to_path_buf()])
            .with_allowed_roots(vec![tmp.path().to_path_buf()]),
        true,
    );

    // 1. Single Giant Scenario Mode exposes the entire --repos-dir as ONE repo:<dir_name> entry
    let repo_dir_name = tmp
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .expect("tmp dir name");
    let expected_repo_id = format!("repo:{repo_dir_name}");
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let repo_entries: Vec<&Value> = catalog
        .as_array()
        .expect("array")
        .iter()
        .filter(|e| e["id"].as_str().is_some_and(|id| id.starts_with("repo:")))
        .collect();
    assert_eq!(
        repo_entries.len(),
        1,
        "expected exactly ONE giant repo entry, got: {catalog}"
    );
    assert_eq!(repo_entries[0]["id"], expected_repo_id);
    assert_eq!(repo_entries[0]["kind"], "snapshot_dir");

    // 2. Load via POST /api/v1/datasets/load-directory
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_a.to_string_lossy(), "name": "Alpha Site" }),
    )
    .await;
    assert_eq!(summary["name"], "Alpha Site");
    assert_eq!(summary["kind"], "snapshot_dir");
    let devs = summary["devices"].as_array().expect("devices");
    assert!(devs.iter().any(|d| d == "r1"));
    assert!(devs.iter().any(|d| d == "r2"));

    // 3. Path traversal / outside allowlist rejected with 403 FORBIDDEN
    for bad_path in ["../etc", "/tmp"] {
        assert_eq!(
            post_json_resp(
                &app,
                "/api/v1/datasets/load-directory",
                &json!({ "path": bad_path }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn runs_resolve_filter_specifier_and_reachability_with_node_glob() {
    let app = build_router(make_state(AuthConfig::default(), false));
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;

    // 1. resolve_filter_specifier must execute without unsupported question error
    let spec_json = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/questions",
        &json!({ "question": "resolve_filter_specifier", "params": { "filters": "/.*/" } }),
    )
    .await;
    assert_eq!(spec_json["question"], "resolve_filter_specifier");

    // 2. reachability with node glob (`wan-edge-*`) must expand and return matching flows
    let reach_json = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/questions",
        &json!({ "question": "reachability", "nodes": ["wan-edge-*"] }),
    )
    .await;
    assert_eq!(reach_json["question"], "reachability");
    assert!(
        reach_json["row_count"].as_u64().unwrap_or(0) > 0,
        "reachability with node glob 'wan-edge-*' must return matching flows: {reach_json}"
    );
}

#[tokio::test]
async fn assertions_and_relationships_sort_failures_and_problems_first() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("problem_net");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");

    // r1 and r2 have an active L3 link, a shutdown interface, and an incompatible BGP AS mismatch,
    // plus an undefined ACL reference on r1 so both /assertions and /relationships have failures/problems!
    std::fs::write(
        snap_dir.join("r1.cfg"),
        concat!(
            "hostname r1\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n",
            " ip access-group MISSING_ACL in\n no shutdown\n!\n",
            "interface GigabitEthernet0/1\n ip address 10.0.99.1 255.255.255.252\n shutdown\n!\n",
            "router bgp 65001\n neighbor 10.0.12.2 remote-as 65999\n!\n",
        ),
    )
    .expect("write r1");
    std::fs::write(
        snap_dir.join("r2.cfg"),
        concat!(
            "hostname r2\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\n!\n",
            "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n!\n",
        ),
    )
    .expect("write r2");

    let app = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
        false,
    );
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_dir.to_string_lossy(), "id": "dir:problem_net" }),
    )
    .await;

    // 1. GET /api/v1/snapshots/dir:problem_net/assertions -> failing assertions MUST come first
    let assert_json = get_ok_json(&app, "/api/v1/snapshots/dir:problem_net/assertions").await;
    assert_eq!(assert_json["passed"], false);
    assert!(
        assert_json["failed_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least 1 failing assertion: {assert_json}"
    );
    assert!(
        assert_json["passed_count"].as_u64().unwrap_or(0) >= 1,
        "expected at least 1 passing assertion so sorting is verified: {assert_json}"
    );
    let items = assert_json["assertions"].as_array().expect("assertions");
    assert_ne!(items.len(), 0);
    let mut seen_pass = false;
    for item in items {
        if item["passed"].as_bool().expect("passed bool") {
            seen_pass = true;
        } else {
            assert!(
                !seen_pass,
                "failing assertion '{}' appeared after a passing assertion: {assert_json}",
                item["name"]
            );
        }
    }

    // 2. POST /api/v1/snapshots/dir:problem_net/assertions/run with custom audit suite
    let run_json = post_ok_json(
        &app,
        "/api/v1/snapshots/dir:problem_net/assertions/run",
        &json!({
            "suite": {
                "assertions": [{ "name": "custom_no_loops", "type": "no_forwarding_loops" }]
            }
        }),
    )
    .await;
    assert!(
        run_json["assertions"]
            .as_array()
            .expect("assertions")
            .iter()
            .any(|a| a["name"] == "custom_no_loops" && a["category"] == "routing")
    );

    // 3. GET /api/v1/snapshots/dir:problem_net/relationships -> problem/down links MUST come first
    let rel_json = get_ok_json(&app, "/api/v1/snapshots/dir:problem_net/relationships").await;
    assert!(rel_json["problem_count"].as_u64().unwrap_or(0) >= 1);
    let rels = rel_json["relationships"].as_array().expect("relationships");
    assert_ne!(rels.len(), 0);
    let mut seen_healthy = false;
    for r in rels {
        if r["is_problem"].as_bool().expect("is_problem bool") {
            assert!(
                !seen_healthy,
                "problem relationship '{}' appeared after a healthy relationship: {rel_json}",
                r["id"]
            );
            assert!(
                r["problem_reason"].as_str().is_some_and(|s| !s.is_empty()),
                "problem relationship must include problem_reason"
            );
        } else {
            seen_healthy = true;
        }
    }
}

#[tokio::test]
async fn repo_dir_loads_nested_configs_as_single_giant_snapshot_and_skips_interface_status_yaml() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_root = tmp.path().join("fleet_snapshots");

    // Nested per-device `<device>/running-config` layout (like network-backups/snapshots)
    let dev1_dir = repo_root.join("edge-rtr-01");
    let dev2_dir = repo_root.join("edge-rtr-02");
    let site_a = repo_root.join("site_a");
    let site_b = repo_root.join("site_b");
    let git_dir = repo_root.join(".git");
    for d in [&dev1_dir, &dev2_dir, &site_a, &site_b, &git_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let pyyaml_fact = concat!(
        "- duplex: !!python/object/apply:network_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
        "  - full\n",
        "- !!python/object:network_facts.collectors.interface_status.model.PhyCapabilities\n",
        "  __dict__:\n",
        "    - !!python/object/apply:network_facts.collectors.interface_status.model.InterfacePhyDuplex\n",
    );
    let files: &[(PathBuf, &str)] = &[
        (
            dev1_dir.join("running-config"),
            "hostname edge-rtr-01\n!\ninterface GigabitEthernet0/0\n ip address 10.100.1.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            dev2_dir.join("running-config"),
            "hostname edge-rtr-02\n!\ninterface GigabitEthernet0/0\n ip address 10.100.1.2 255.255.255.252\n no shutdown\n!\n",
        ),
        (dev1_dir.join("interface_status"), pyyaml_fact),
        (dev2_dir.join("custom_collector_dump"), pyyaml_fact),
        (
            site_a.join("spine1.cfg"),
            "hostname site-a-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            site_b.join("spine1.cfg"),
            "hostname site-b-spine1\n!\ninterface Ethernet1\n ip address 10.200.1.2 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            site_b.join("leaf1.conf"),
            "hostname leaf1\n!\ninterface GigabitEthernet0/1\n ip address 10.200.2.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (repo_root.join("README.md"), "# Snapshots\n"),
        (repo_root.join("inventory.yml"), "---\nhosts:\n  - r1\n"),
        (site_a.join("facts.xml"), "<?xml version=\"1.0\"?><root/>"),
        (site_b.join("status.json"), r#"{"status": "healthy"}"#),
        (
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        ),
    ];
    for (p, content) in files {
        std::fs::write(p, content).expect("write fixture");
    }

    let app = router_for(
        SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root]),
        false,
    );

    // 1. GET /api/v1/datasets exposes ONE single giant snapshot `repo:fleet_snapshots`
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let entries = catalog.as_array().expect("catalog array");
    assert_eq!(
        entries.len(),
        1,
        "expected exactly ONE giant repo snapshot in catalog, got: {catalog}"
    );
    assert_eq!(entries[0]["id"], "repo:fleet_snapshots");
    assert_eq!(entries[0]["kind"], "snapshot_dir");

    // 2. POST /api/v1/datasets/load loads ALL 5 valid devices into ONE lazy snapshot
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:fleet_snapshots" }),
    )
    .await;
    assert_eq!(
        sorted_devices(&summary),
        vec![
            "edge-rtr-01",
            "edge-rtr-02",
            "leaf1",
            "site_a/spine1",
            "site_b/spine1",
        ],
        "unexpected device list: {summary}"
    );
    assert_eq!(summary["stats"]["total_devices"], 5);
    assert_eq!(summary["stats"]["hydrated_devices"], 0);

    // 3. GET /api/v1/snapshots/repo:fleet_snapshots/graph succeeds cleanly with zero parse errors
    let graph_json = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_snapshots/graph").await;
    assert!(
        graph_json["nodes"].as_array().is_some_and(|n| n.len() >= 5),
        "expected visual graph to contain all 5 devices: {graph_json}"
    );
}

#[tokio::test]
async fn corrupt_unparseable_stray_file_does_not_abort_snapshot_load() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("resilient_repo");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");

    let corrupt_cfg = "section_alpha\n  leaf_one\nsection_alpha\n  leaf_two\n";
    assert!(
        hier_config_core::Tree::from_str(hier_config_core::Platform::Generic, corrupt_cfg).is_err(),
        "test fixture must genuinely fail Tree::from_str"
    );
    for (name, body) in [
        (
            "r1.cfg",
            "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.1 255.255.255.252\n no shutdown\n!\n",
        ),
        (
            "r2.cfg",
            "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.50.0.2 255.255.255.252\n no shutdown\n!\n",
        ),
        ("corrupt.cfg", corrupt_cfg),
        ("broken.json", r#"{"system": "not-an-object"}"#),
        ("layer1_topology.json", "{ invalid json"),
    ] {
        std::fs::write(snap_dir.join(name), body).expect("write fixture");
    }

    let app = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
        false,
    );
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_dir.to_string_lossy(), "id": "dir:resilient_repo" }),
    )
    .await;
    assert_eq!(
        sorted_devices(&summary),
        vec!["r1", "r2"],
        "corrupt/broken files must be skipped gracefully: {summary}"
    );

    assert_eq!(
        get_resp(&app, "/api/v1/snapshots/dir:resilient_repo/graph")
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scale_1000_device_repo_loads_graphs_caches_and_coi_drills_down_sub_second() {
    // Generate 1,000 nested `<device>/running-config` files across 50 sites + stray PyYAML noise
    let total_devices = 1_000_usize;
    let repo_root = cached_readonly_fixture_dir("server_scale_1000", "scale_1000_repo", |root| {
        let roles = ["rtr", "sw", "fw", "lb"];
        for i in 0..total_devices {
            let dev_name = format!("site{:02}-{}-{i:04}", i % 50, roles[i % 4]);
            let dev_dir = root.join(&dev_name);
            std::fs::create_dir_all(&dev_dir).expect("mkdir dev");
            let (octet2, octet3) = ((i / 250) + 1, i % 250);
            let cfg = format!(
                "hostname {dev_name}\n!\ninterface GigabitEthernet0/0\n ip address 10.{octet2}.{octet3}.1 255.255.255.252\n no shutdown\n!\nrouter bgp 65001\n neighbor 10.{octet2}.{octet3}.2 password super-secret-md5-{i}\n!\n"
            );
            std::fs::write(dev_dir.join("running-config"), cfg).expect("write cfg");
            if i % 25 == 0 {
                std::fs::write(
                    dev_dir.join("interface_status"),
                    "- duplex: !!python/object/apply:network_facts.InterfacePhyDuplex\n  - full\n",
                )
                .expect("write pyyaml fact");
            }
        }
    });

    let app = router_for(
        SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_root]),
        false,
    );

    // 1. Load 1,000-device repo with zero-parse parallel 4 KB discovery (0 hydrated!)
    let t_load = std::time::Instant::now();
    let summary = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:scale_1000_repo" }),
    )
    .await;
    let load_elapsed = t_load.elapsed();
    assert_eq!(summary["stats"]["total_devices"], total_devices);
    assert_eq!(
        summary["stats"]["hydrated_devices"], 0,
        "large repo load must keep 0 devices hydrated"
    );
    assert!(
        load_elapsed < std::time::Duration::from_secs(5),
        "1000-device parallel load exceeded bound: {load_elapsed:?}"
    );

    // 2. First GET /graph returns auto-folded bounded overview with 0 devices hydrated
    let t_graph1 = std::time::Instant::now();
    let g1_json = get_ok_json(&app, "/api/v1/snapshots/repo:scale_1000_repo/graph").await;
    let graph1_elapsed = t_graph1.elapsed();
    assert_eq!(g1_json["auto_folded"], true);
    assert_eq!(g1_json["stats"]["total_devices"], total_devices);
    let visible_nodes = g1_json["nodes"].as_array().expect("nodes").len();
    let visible_edges = g1_json["edges"].as_array().expect("edges").len();
    assert!(
        visible_nodes <= 100 && visible_nodes > 0,
        "expected bounded 1..=100 folded cohort nodes, got {visible_nodes}"
    );
    assert!(visible_edges <= 300);
    assert!(
        graph1_elapsed < std::time::Duration::from_secs(1),
        "auto-folded overview graph exceeded bound: {graph1_elapsed:?}"
    );

    // 3. Second GET /graph hits cache (< 50 ms even in debug mode)
    let t_graph2 = std::time::Instant::now();
    let g2_resp = get_resp(&app, "/api/v1/snapshots/repo:scale_1000_repo/graph").await;
    let graph2_elapsed = t_graph2.elapsed();
    assert_eq!(g2_resp.status(), StatusCode::OK);
    assert!(
        graph2_elapsed < std::time::Duration::from_millis(100),
        "cached graph hit took too long: {graph2_elapsed:?}"
    );

    // 4. Scoped CoI drill-down hydrates ONLY the focused neighborhood (<< 1,000 devices)
    assert_eq!(
        get_resp(
            &app,
            "/api/v1/snapshots/repo:scale_1000_repo/graph?coi=site00-rtr-0000&coi_hops=2",
        )
        .await
        .status(),
        StatusCode::OK
    );

    let stats_json = get_ok_json(&app, "/api/v1/snapshots/repo:scale_1000_repo/stats").await;
    let hydrated_after_coi = stats_json["hydrated_devices"].as_u64().unwrap_or(9999);
    assert!(
        hydrated_after_coi > 0 && hydrated_after_coi < 100,
        "CoI drill-down must hydrate only a bounded neighborhood, got {hydrated_after_coi}"
    );

    // 5. Paginated device search returns matching subset fast
    let dev_search = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:scale_1000_repo/devices?q=site05&limit=10",
    )
    .await;
    let found = dev_search.as_array().expect("devices array");
    assert_eq!(found.len(), 10);
    assert!(
        found
            .iter()
            .all(|v| v.as_str().unwrap_or("").contains("site05"))
    );

    // 6. Single-device model hydrates ONLY that device and preserves SecretValue redaction
    let model_resp = get_resp(
        &app,
        "/api/v1/snapshots/repo:scale_1000_repo/devices/site01-sw-0001",
    )
    .await;
    assert_eq!(model_resp.status(), StatusCode::OK);
    let model_text = body_text(model_resp).await;
    assert!(!model_text.contains("super-secret-md5-1"));
    assert!(model_text.contains("<REDACTED>"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn scale_1500_device_repo_health_assertions_relationships_and_questions_stay_sub_second_and_lazy()
 {
    let repo_dir = shared_synthetic_1500_repo();

    let registry = Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    let loaded = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:fleet_1500" }),
    )
    .await;
    assert_eq!(loaded["stats"]["total_devices"], 1_500);
    assert_eq!(loaded["stats"]["hydrated_devices"], 0);

    // 1. /health stays sub-second with 0 devices hydrated + caches subsequent calls
    let t_health = std::time::Instant::now();
    let health = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/health").await;
    let health_elapsed = t_health.elapsed();
    assert!(
        health_elapsed < std::time::Duration::from_secs(1),
        "/health on 1,500-device repo took too long: {health_elapsed:?}"
    );
    assert_eq!(health["symmetry"]["mode"], "lazy_overview");
    assert_eq!(health["symmetry"]["total_devices"], 1_500);
    assert_eq!(health["symmetry"]["hydrated_devices"], 0);
    assert!(
        health["symmetry"]["cohorts"]
            .as_array()
            .expect("cohorts")
            .len()
            >= 50
    );
    assert!(
        !health["symmetry"]["snowflakes"]
            .as_array()
            .expect("snowflakes")
            .is_empty(),
        "expected singleton snowflake99 outlier"
    );

    let t_health_cached = std::time::Instant::now();
    let _ = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/health").await;
    assert!(
        t_health_cached.elapsed() < std::time::Duration::from_millis(100),
        "cached /health should return in < 100 ms"
    );

    // 2. /assertions stays sub-second with 0 devices hydrated + caches subsequent calls
    let t_assert = std::time::Instant::now();
    let assertions = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/assertions").await;
    let assert_elapsed = t_assert.elapsed();
    assert!(
        assert_elapsed < std::time::Duration::from_secs(1),
        "/assertions on 1,500-device repo took too long: {assert_elapsed:?}"
    );
    assert!(assertions["total"].as_u64().unwrap_or(0) >= 8);

    // 3. Unscoped /relationships returns fast with 0 devices hydrated
    let t_rel = std::time::Instant::now();
    let rels = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/relationships").await;
    let rel_elapsed = t_rel.elapsed();
    assert!(
        rel_elapsed < std::time::Duration::from_secs(1),
        "unscoped /relationships took too long: {rel_elapsed:?}"
    );
    assert_eq!(rels["total"], 0);

    // 4. Unscoped inventory question answers lazily (0 hydrated); unscoped dataplane question streams connected batches without polluting hydrated_lazy
    let t_inv = std::time::Instant::now();
    let inv = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/questions",
        &json!({ "question": "node_properties", "nodes": [] }),
    )
    .await;
    assert!(
        t_inv.elapsed() < std::time::Duration::from_secs(1),
        "lazy node_properties took too long"
    );
    assert_eq!(inv["row_count"], 1_500);
    assert_eq!(inv["stats"]["hydrated_devices"], 0);

    let unscoped_routes = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/questions",
        &json!({ "question": "routes", "nodes": [], "params": { "limit": 100 } }),
    )
    .await;
    assert!(
        unscoped_routes["row_count"].as_u64().unwrap_or(0) >= 100,
        "unscoped routes should stream connected-component batches instead of refusing: {unscoped_routes}"
    );

    let stats_before_scope = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/stats").await;
    assert_eq!(stats_before_scope["hydrated_devices"], 0);

    // 5. Scoped question hydrates ONLY the single targeted device
    let t_scoped_q = std::time::Instant::now();
    let scoped_q = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/questions",
        &json!({ "question": "interface_properties", "nodes": ["site00-rtr-0000"] }),
    )
    .await;
    assert!(
        t_scoped_q.elapsed() < std::time::Duration::from_secs(2),
        "scoped interface_properties took too long"
    );
    assert!(scoped_q["row_count"].as_u64().unwrap_or(0) >= 2);
    assert_eq!(scoped_q["stats"]["hydrated_devices"], 1);

    // 6. Scoped assertions run hydrates ONLY the targeted device
    let t_scoped_assert = std::time::Instant::now();
    let scoped_assert = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/assertions/run",
        &json!({ "nodes": ["site00-rtr-0000"] }),
    )
    .await;
    assert!(
        t_scoped_assert.elapsed() < std::time::Duration::from_secs(2),
        "scoped assertions/run took too long"
    );
    assert!(scoped_assert["total"].as_u64().unwrap_or(0) >= 8);

    // 7. Scoped /relationships?q=... hydrates ONLY bounded neighborhood (<= 60 devices)
    let t_scoped_rel = std::time::Instant::now();
    let _ = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/relationships?q=site00-rtr-0000&limit=50",
    )
    .await;
    assert!(
        t_scoped_rel.elapsed() < std::time::Duration::from_secs(2),
        "scoped /relationships took too long"
    );
    let stats_after = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/stats").await;
    assert!(
        stats_after["hydrated_devices"].as_u64().unwrap_or(9999) <= 60,
        "scoped calls must never hydrate the full 1,500-device fleet: {stats_after}"
    );
}

#[tokio::test]
async fn perf_regression_1500_device_relationships_and_load_within_budget() {
    let repo_dir = shared_synthetic_1500_repo();

    let registry = Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir]));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        false,
    )));

    // Warm catalog discovery caches the parallel-scanned repo file list.
    let t_cat = std::time::Instant::now();
    let catalog = get_ok_json(&app, "/api/v1/datasets").await;
    let cat_ms = t_cat.elapsed().as_millis();
    assert!(
        catalog.as_array().is_some_and(|a| !a.is_empty()),
        "expected discovered repo dataset"
    );

    // Warm catalog hit must be instant (< 20 ms).
    let t_cat_warm = std::time::Instant::now();
    let _ = get_ok_json(&app, "/api/v1/datasets").await;
    let cat_warm_ms = t_cat_warm.elapsed().as_millis();
    assert!(
        cat_warm_ms < 50,
        "warm GET /api/v1/datasets took {cat_warm_ms}ms (budget < 50ms)"
    );

    // Loading 1,500-device repo reuses cached scan + parallel 4 KB sniff.
    let t_load = std::time::Instant::now();
    let loaded = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:fleet_1500" }),
    )
    .await;
    let load_ms = t_load.elapsed().as_millis();
    assert_eq!(loaded["stats"]["total_devices"], 1_500);
    assert_eq!(loaded["stats"]["hydrated_devices"], 0);
    assert!(
        load_ms < 1_500,
        "POST /api/v1/datasets/load on 1,500-device repo took {load_ms}ms (catalog {cat_ms}ms, budget < 1500ms)"
    );

    // Cold scoped /relationships?q=... hydrates <= 16 devices and stays fast (< 300ms).
    let t_rel_cold = std::time::Instant::now();
    let rel_cold = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/relationships?q=site00-rtr-0000&limit=50",
    )
    .await;
    let rel_cold_ms = t_rel_cold.elapsed().as_millis();
    assert!(
        rel_cold_ms < 300,
        "cold scoped GET /relationships took {rel_cold_ms}ms (budget < 300ms)"
    );
    let stats_after = get_ok_json(&app, "/api/v1/snapshots/repo:fleet_1500/stats").await;
    assert!(
        stats_after["hydrated_devices"].as_u64().unwrap_or(9999) <= 16,
        "scoped relationships must hydrate <= 16 devices: {stats_after}"
    );

    // Warm scoped /relationships?q=... hits cache in < 50ms (even with different limit).
    let t_rel_warm = std::time::Instant::now();
    let rel_warm = get_ok_json(
        &app,
        "/api/v1/snapshots/repo:fleet_1500/relationships?q=site00-rtr-0000&limit=10",
    )
    .await;
    let rel_warm_ms = t_rel_warm.elapsed().as_millis();
    assert_eq!(rel_warm["total"], rel_cold["total"]);
    assert!(
        rel_warm_ms < 50,
        "warm scoped GET /relationships took {rel_warm_ms}ms (budget < 50ms)"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn neutral_query_wildcards_filters_distinct_nodes_and_secret_redaction() {
    let dir =
        std::env::temp_dir().join(format!("hier_config_neutral_query_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let cfg_ar1 = r"hostname ar-01
ntp server 192.0.2.123
ntp server 192.0.2.124
snmp-server community SUPER_SECRET_COMM_XYZ ro
!
interface Ethernet1
   mtu 9216
   ip address 10.0.0.1/31
!
interface Ethernet2
   mtu 1500
   ip address 10.0.0.3/31
!
router bgp 65001
   neighbor 10.0.0.0 remote-as 65000
";

    let cfg_ar2 = r"hostname ar-02
ntp server 192.0.2.123
ntp server 10.99.99.99
snmp-server community ANOTHER_SECRET_COMM_999 ro
!
interface Ethernet1
   mtu 9000
   ip address 10.0.1.1/31
!
router bgp 65002
   neighbor 10.0.1.0 remote-as 65000
";

    let cfg_sw1 = r"hostname sw-01
ntp server 192.0.2.124
!
interface Ethernet1
   mtu 1500
!
";

    std::fs::write(dir.join("ar-01.cfg"), cfg_ar1).expect("write ar-01");
    std::fs::write(dir.join("ar-02.cfg"), cfg_ar2).expect("write ar-02");
    std::fs::write(dir.join("sw-01.cfg"), cfg_sw1).expect("write sw-01");

    let registry = SnapshotRegistry::new(None, None).with_allowed_roots(vec![dir.clone()]);
    let ds = hier_config_runtime::load_config_dir("nq_fleet", &dir, Some("NQ Fleet".to_string()))
        .expect("load");
    registry.insert(ds);
    let app = router_for(registry, false);

    // 1. Map wildcard `*` + regex value_filter `^9\d{3}$` + concrete resolved paths
    let jumbo = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "interfaces.*.mtu",
                "value_filter": "^9\\d{3}$"
            }
        }),
    )
    .await;
    assert_eq!(jumbo["row_count"], 2);
    let cols: Vec<&str> = jumbo["table"]["columns"]
        .as_array()
        .expect("columns")
        .iter()
        .map(|c| c["name"].as_str().expect("col name"))
        .collect();
    assert_eq!(cols, vec!["Node", "Path", "Value"]);
    let rows = jumbo["table"]["rows"].as_array().expect("rows");
    assert_eq!(rows[0]["values"]["Node"], "ar-01");
    assert_eq!(rows[0]["values"]["Path"], "interfaces.Ethernet1.mtu");
    assert_eq!(rows[0]["values"]["Value"], "9216");
    assert_eq!(rows[1]["values"]["Node"], "ar-02");
    assert_eq!(rows[1]["values"]["Path"], "interfaces.Ethernet1.mtu");
    assert_eq!(rows[1]["values"]["Value"], "9000");

    // 2. Array wildcard `[*]` + distinct aggregation sorted descending by DeviceCount then ascending by Value
    let ntp_distinct = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    let dcols: Vec<&str> = ntp_distinct["table"]["columns"]
        .as_array()
        .expect("columns")
        .iter()
        .map(|c| c["name"].as_str().expect("col name"))
        .collect();
    assert_eq!(
        dcols,
        vec!["Value", "DeviceCount", "MatchCount", "SampleNodes"]
    );
    let drows = ntp_distinct["table"]["rows"].as_array().expect("rows");
    assert_eq!(drows.len(), 3);
    assert_eq!(drows[0]["values"]["Value"], "192.0.2.123");
    assert_eq!(drows[0]["values"]["DeviceCount"], 2);
    assert_eq!(drows[0]["values"]["MatchCount"], 2);
    assert_eq!(drows[0]["values"]["SampleNodes"], "ar-01, ar-02");
    assert_eq!(drows[1]["values"]["Value"], "192.0.2.124");
    assert_eq!(drows[1]["values"]["DeviceCount"], 2);
    assert_eq!(drows[2]["values"]["Value"], "10.99.99.99");
    assert_eq!(drows[2]["values"]["DeviceCount"], 1);

    // 3. Exact value_filter + numeric array index `[0]` + nodes glob scoping (`ar-*`)
    let ntp_idx0 = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "nodes": ["ar-*"],
            "params": {
                "path": "management.time_and_naming.ntp_servers[0].address",
                "value_filter": "192.0.2.123"
            }
        }),
    )
    .await;
    assert_eq!(ntp_idx0["row_count"], 2);
    assert_eq!(
        ntp_idx0["table"]["rows"][0]["values"]["Path"],
        "management.time_and_naming.ntp_servers[0].address"
    );

    // 4. `[*]` works over BTreeMap objects (`routing.bgp_processes[*].neighbors[*].remote_as`)
    let bgp_remote = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "routing.bgp_processes[*].neighbors[*].remote_as",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(bgp_remote["row_count"], 1);
    assert_eq!(bgp_remote["table"]["rows"][0]["values"]["Value"], "65000");
    assert_eq!(bgp_remote["table"]["rows"][0]["values"]["DeviceCount"], 2);

    // 5. Secret redaction: SecretValue fields MUST return `<REDACTED>` and never expose raw secrets
    let snmp_sec = post_ok_json(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.observability.snmp.communities[*].community"
            }
        }),
    )
    .await;
    let snmp_text = snmp_sec.to_string();
    assert!(!snmp_text.contains("SUPER_SECRET_COMM_XYZ"));
    assert!(!snmp_text.contains("ANOTHER_SECRET_COMM_999"));
    assert_eq!(snmp_sec["row_count"], 2);
    assert_eq!(
        snmp_sec["table"]["rows"][0]["values"]["Value"],
        "<REDACTED>"
    );

    // 6. Missing path returns 400 BadRequest
    let bad = post_json_resp(
        &app,
        "/api/v1/snapshots/nq_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {}
        }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn neutral_query_large_lazy_fleet_safety() {
    let dir = std::env::temp_dir().join(format!("hier_config_nq_lazy_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let repo = dir.join("lazy_fleet");
    std::fs::create_dir_all(&repo).expect("mkdir");

    for i in 0..140usize {
        let prefix = if i < 5 { "ar" } else { "sw" };
        let name = format!("{prefix}-{i:03}");
        let cfg = format!("hostname {name}\nntp server 192.0.2.123\n");
        std::fs::write(repo.join(format!("{name}.cfg")), cfg).expect("write");
    }

    let registry = SnapshotRegistry::new(None, None)
        .with_repos_dirs(vec![repo.clone()])
        .with_allowed_roots(vec![dir.clone()]);
    let app = router_for(registry, false);

    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:lazy_fleet" }),
    )
    .await;

    // Unscoped neutral_query streams all 140 lazy devices in memory-bounded 64-device ephemeral
    // batches without hydrating the full fleet into the lazy cache.
    let unscoped_distinct = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(unscoped_distinct["row_count"], 1);
    assert_eq!(
        unscoped_distinct["table"]["rows"][0]["values"]["Value"],
        "192.0.2.123"
    );
    assert_eq!(
        unscoped_distinct["table"]["rows"][0]["values"]["DeviceCount"],
        140
    );
    assert_eq!(
        unscoped_distinct["stats"]["hydrated_devices"]
            .as_u64()
            .unwrap_or(999),
        0,
        "streaming unscoped neutral_query must not pin hydrated devices in cache: {}",
        unscoped_distinct["stats"]
    );

    // Unscoped non-distinct neutral_query also streams across all 140 lazy devices.
    let unscoped_flat = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address"
            }
        }),
    )
    .await;
    assert_eq!(unscoped_flat["row_count"], 140);
    assert_eq!(
        unscoped_flat["stats"]["hydrated_devices"]
            .as_u64()
            .unwrap_or(999),
        0
    );

    // Scoped with nodes glob hydrates only matched devices in parallel
    let scoped = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "nodes": ["ar-*"],
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true
            }
        }),
    )
    .await;
    assert_eq!(scoped["row_count"], 1);
    assert_eq!(scoped["table"]["rows"][0]["values"]["DeviceCount"], 5);
    assert!(
        scoped["stats"]["hydrated_devices"].as_u64().unwrap_or(999) <= 5,
        "must only hydrate matched ar-* devices: {}",
        scoped["stats"]
    );

    // Explicit max_devices allows bounded unscoped fleet sampling
    let bounded = post_ok_json(
        &app,
        "/api/v1/snapshots/repo:lazy_fleet/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "management.time_and_naming.ntp_servers[*].address",
                "distinct": true,
                "max_devices": 8
            }
        }),
    )
    .await;
    assert_eq!(bounded["row_count"], 1);
    assert_eq!(bounded["table"]["rows"][0]["values"]["DeviceCount"], 8);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn perf_regression_350_device_multi_vlan_bgp_cohort_expand_and_warm_group_by_switch() {
    use hier_config_runtime::Principal;
    use hier_config_server::ApplicationService;
    use hier_config_viz::{GraphOptions, GroupBy, Lens};

    let repo_dir = cached_readonly_fixture_dir("server_cohort_350", "cohort_350", |repo_dir| {
        // 350 multi-VLAN + BGP + MLAG `ar-*` devices + 10 unrelated `dc-*` devices.
        for i in 0..350_usize {
            let pair = i / 2;
            let side = i % 2;
            let name = format!("ar-sw-{pair:03}-{side}");
            let peer_oct3 = (pair / 60) + 1;
            let peer_oct4 = (pair % 60) * 4 + 1;
            let local_ip = peer_oct4 + side;
            let peer_ip = peer_oct4 + (1 - side);
            let asn = 65000 + (pair % 10);
            let cfg = format!(
                "hostname {name}\n!\n\
                 vlan 10,20,30,40,50,60,70,80,90,100\n!\n\
                 interface Loopback0\n ip address 10.255.{}.{}/32\n!\n\
                 interface Ethernet1\n no switchport\n ip address 10.100.{peer_oct3}.{local_ip}/30\n!\n\
                 interface Vlan10\n ip address 10.10.{}.{}/24\n!\n\
                 mlag configuration\n domain-id MLAG-{pair:03}\n local-interface Vlan4094\n peer-address 169.254.0.{}\n!\n\
                 router bgp {asn}\n router-id 10.255.{}.{}\n neighbor 10.100.{peer_oct3}.{peer_ip} remote-as {asn}\n!\n",
                (i / 250) + 1,
                (i % 250) + 1,
                (pair % 200) + 1,
                side + 1,
                2 - side,
                (i / 250) + 1,
                (i % 250) + 1,
            );
            std::fs::write(repo_dir.join(format!("{name}.cfg")), cfg).expect("write ar cfg");
        }
        for i in 0..10_usize {
            let name = format!("dc-leaf-{i:02}");
            std::fs::write(
                repo_dir.join(format!("{name}.cfg")),
                format!(
                    "hostname {name}\n!\ninterface Loopback0\n ip address 10.200.0.{}/32\n!\n",
                    i + 1
                ),
            )
            .expect("write dc cfg");
        }
    });

    let registry =
        Arc::new(SnapshotRegistry::new(None, None).with_allowed_roots(vec![repo_dir.clone()]));
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    let summary = svc
        .load_directory(
            &principal,
            repo_dir.to_str().expect("utf8 path"),
            Some("cohort_350".to_string()),
            None,
        )
        .expect("load_directory");
    assert_eq!(summary.stats.total_devices, 360);
    assert_eq!(summary.stats.hydrated_devices, 0);

    // Cold expand of 350-device `ar-` cohort under L3 Routing lens.
    let cold_opts = GraphOptions {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        cohort_regex: Some("(ar-).*".to_string()),
        expand_cohort: Some("regex:ar-".to_string()),
        fold_symmetry: true,
        ..GraphOptions::default()
    };
    let t_cold = std::time::Instant::now();
    let cold_graph = svc
        .get_graph(&principal, "cohort_350", &cold_opts)
        .expect("cold expand 350-device cohort");
    let cold_ms = t_cold.elapsed().as_millis();
    assert_eq!(cold_graph.stats.total_devices, 360);
    assert!(
        cold_graph.nodes.len() >= 350,
        "expected >= 350 visible nodes in expanded cohort, got {}",
        cold_graph.nodes.len()
    );
    assert!(
        cold_graph.edges.iter().any(|e| e.protocol == "bgp"),
        "expected synthesized BGP session edges in L3 routing lens"
    );
    let stats_after_cold = svc
        .lazy_stats(&principal, "cohort_350")
        .expect("lazy_stats");
    assert_eq!(
        stats_after_cold.hydrated_devices, 350,
        "350-device cohort must retain all 350 devices with 0 thrashing under default 256 MiB budget"
    );
    let loaded_ds = registry.get("cohort_350").expect("cohort_350 loaded");
    let full_cold_stats = loaded_ds.lazy_stats();
    assert!(
        full_cold_stats.hydrated_cache_bytes <= full_cold_stats.hydrated_cache_max_bytes,
        "hydrated cache bytes {} must stay within budget {}",
        full_cold_stats.hydrated_cache_bytes,
        full_cold_stats.hydrated_cache_max_bytes
    );
    assert_eq!(
        full_cold_stats.cache_evictions, 0,
        "350-device cohort must experience 0 cache evictions under default 256 MiB budget"
    );
    assert_eq!(
        loaded_ds.cached_summary_count(),
        350,
        "only the 350 ar-* cohort members should be parsed/summarized (dc-* untouched)"
    );
    let cold_budget_ms: u128 = if cfg!(debug_assertions) {
        15_000
    } else {
        5_000
    };
    assert!(
        cold_ms < cold_budget_ms,
        "cold 350-device cohort expand took {cold_ms}ms (budget < {cold_budget_ms}ms)"
    );

    // Warm Group By switches inside the expanded 350-device cohort must reuse the cached
    // scoped (NetworkSnapshot, SynthesizedTopology) without re-hydrating and finish fast.
    let warm_budget_ms: u128 = if cfg!(debug_assertions) { 1_000 } else { 200 };
    for gb in [
        GroupBy::MlagVpc,
        GroupBy::BgpAsn,
        GroupBy::L2Domain,
        GroupBy::Vrf,
    ] {
        let warm_opts = GraphOptions {
            group_by: gb,
            ..cold_opts.clone()
        };
        let t_warm = std::time::Instant::now();
        let warm_graph = svc
            .get_graph(&principal, "cohort_350", &warm_opts)
            .expect("warm group_by switch");
        let warm_ms = t_warm.elapsed().as_millis();
        assert_eq!(warm_graph.group_by, gb);
        assert!(warm_graph.nodes.len() >= 350);
        assert!(
            warm_ms < warm_budget_ms,
            "warm Group By switch ({}) on 350-device cohort took {warm_ms}ms (budget < {warm_budget_ms}ms)",
            gb.as_str()
        );
    }

    let stats_after_warm = svc
        .lazy_stats(&principal, "cohort_350")
        .expect("lazy_stats");
    assert_eq!(
        stats_after_warm.hydrated_devices, stats_after_cold.hydrated_devices,
        "warm Group By switches must not hydrate additional devices"
    );
    assert_eq!(
        loaded_ds.cached_summary_count(),
        350,
        "warm Group By switches must not touch dc-* devices"
    );
}

#[tokio::test]
async fn graph_endpoint_supports_layout_mode_compact_and_sub_50ms_warm_300_device_swaps() {
    let dir = cached_readonly_fixture_dir("server_campus_300", "campus_300", |dir| {
        for i in 0..300_usize {
            let pod = i / 20;
            let name = format!("ar-pod{pod:02}-sw-{i:03}");
            let oct2 = (i / 60) + 1;
            let oct3 = (i % 60) + 1;
            let cfg = format!(
                "hostname {name}\n\
                 interface Loopback0\n\
                   ip address 10.250.{oct2}.{oct3} 255.255.255.255\n\
                 interface Vlan100\n\
                   ip address 10.{pod}.0.{} 255.255.255.0\n\
                 router bgp 650{pod:02}\n\
                   bgp router-id 10.250.{oct2}.{oct3}\n",
                (i % 20) + 1
            );
            std::fs::write(dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
        }
    });

    let ds =
        hier_config_runtime::load_config_dir("campus_300", &dir, Some("campus_300".to_string()))
            .expect("load 300-device repo");
    let registry = SnapshotRegistry::new(None, None);
    registry.insert(ds);
    let app = router_for(registry, false);

    // 1. Cold request with node_regex=^ar- & compact=true auto-selects organic_clustered (> 30 nodes)
    let resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&compact=true",
        &[],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["layout_mode"].as_str(), Some("organic_clustered"));
    assert!(
        body["clusters"].as_array().is_some_and(|a| !a.is_empty()),
        "organic_clustered graph must emit spatial clusters with convex hulls"
    );
    assert!(
        body["nodes"].as_array().is_some_and(|a| a.len() >= 300),
        "all 300 devices (+ incident shared segments) must be present"
    );

    // 2. Warm cached /graph request must complete in < 50ms
    let t_warm = std::time::Instant::now();
    let warm_resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&compact=true",
        &[],
    )
    .await;
    let warm_ms = t_warm.elapsed().as_millis();
    assert_eq!(warm_resp.status(), StatusCode::OK);
    let warm_body = body_json(warm_resp).await;
    assert_eq!(warm_body["layout_mode"].as_str(), Some("organic_clustered"));
    let warm_budget: u128 = if cfg!(debug_assertions) { 150 } else { 50 };
    assert!(
        warm_ms < warm_budget,
        "warm 300-device /graph?compact=true took {warm_ms}ms (budget < {warm_budget}ms)"
    );

    // 3. Explicit layout=radial_hub_spoke override works cleanly
    let rad_resp = get_with_headers(
        &app,
        "/api/v1/snapshots/campus_300/graph?lens=l3_routing&node_regex=%5Ear-&layout=radial_hub_spoke&compact=true",
        &[],
    )
    .await;
    assert_eq!(rad_resp.status(), StatusCode::OK);
    let rad_body = body_json(rad_resp).await;
    assert_eq!(rad_body["layout_mode"].as_str(), Some("radial_hub_spoke"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn memory_budget_lru_caps_weak_dataplane_ring_stripping_and_diagnostics_endpoints() {
    use hier_config_runtime::{MAX_HYDRATED_DEVICES_CACHE_ENTRIES, Principal};
    use hier_config_server::{
        ApplicationService, MAX_DEVICE_MODEL_CACHE_ENTRIES, MAX_GRAPH_CACHE_ENTRIES,
        MAX_RELATIONSHIPS_CACHE_ENTRIES, MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES,
    };
    use hier_config_viz::{GraphOptions, Lens};

    let dir = cached_readonly_fixture_dir("server_mem_budget_1500", "fleet_1500", |dir| {
        // Create a 1,500-device synthetic repo with unmodeled residual lines to verify Ring 2/3 stripping.
        for i in 0..1_500_usize {
            let pod = i / 50;
            let name = format!("ar-pod{pod:02}-leaf-{i:04}");
            let oct2 = (i / 250) + 1;
            let oct3 = (i % 250) + 1;
            let cfg = format!(
                "hostname {name}\n\
                 interface Loopback0\n\
                   ip address 10.250.{oct2}.{oct3} 255.255.255.255\n\
                 interface Ethernet1\n\
                   no switchport\n\
                   ip address 10.{pod}.{}.1 255.255.255.252\n\
                 router bgp 650{pod:02}\n\
                   bgp router-id 10.250.{oct2}.{oct3}\n\
                 vendor-proprietary-unmodeled-knob value-{i}\n",
                (i % 50) + 1
            );
            std::fs::write(dir.join(format!("{name}.cfg")), cfg).expect("write cfg");
        }
    });

    let ds =
        hier_config_runtime::load_config_dir("fleet_1500", &dir, Some("fleet_1500".to_string()))
            .expect("load 1500-device lazy repo");
    assert_eq!(ds.device_count(), 1_500);

    // 1. Verify Weak<Dataplane> releases immediately when callers drop their Arc<Dataplane>.
    let small_tmp = tempfile::tempdir().expect("tempdir small_dp");
    let small_dir = small_tmp.path().join("_small_dp_check");
    std::fs::create_dir_all(&small_dir).expect("mkdir small");
    std::fs::write(
        small_dir.join("r1.cfg"),
        "hostname r1\ninterface Loopback0\n ip address 10.0.0.1 255.255.255.255\n",
    )
    .expect("write r1");
    let small_ds =
        hier_config_runtime::load_config_dir("small_dp", &small_dir, Some("small_dp".to_string()))
            .expect("load small_dp");
    assert!(!small_ds.has_live_dataplane());
    {
        let dp1 = small_ds.dataplane().expect("synthesize dataplane");
        assert!(small_ds.has_live_dataplane());
        let dp2 = small_ds.dataplane().expect("reuse live weak dataplane");
        assert!(Arc::ptr_eq(&dp1, &dp2));
        drop(dp2);
        assert!(small_ds.has_live_dataplane());
        drop(dp1);
    }
    assert!(
        !small_ds.has_live_dataplane(),
        "Weak<Dataplane> must release immediately once active callers drop Arc<Dataplane>"
    );

    // 2. Verify build_scoped_snapshot_for_topology strips Ring 2/3 & provenance while
    //    preserving Ring 1 NeutralConfig and DeviceGraphSummary, and keeps hydrated_lazy <= 64.
    let pod0_names: Vec<String> = (0..100_usize)
        .map(|i| format!("ar-pod{:02}-leaf-{i:04}", i / 50))
        .collect();
    let topo_snap = ds
        .build_scoped_snapshot_for_topology(&pod0_names)
        .expect("build_scoped_snapshot_for_topology");
    assert_eq!(topo_snap.devices().len(), 100);
    for name in &pod0_names {
        let dev = topo_snap.device(name).expect("device in topo snap");
        assert!(
            dev.vendor_ext.is_none(),
            "topology snapshot must not clone Ring 2 VendorExtension"
        );
        assert!(
            dev.residual.is_empty(),
            "topology snapshot must not clone Ring 3 ResidualConfig AST"
        );
        assert!(
            dev.provenance.is_none(),
            "topology snapshot must not clone CLI provenance"
        );
        assert!(
            !dev.neutral.interfaces.is_empty(),
            "topology snapshot must preserve Ring 1 NeutralConfig interfaces"
        );
    }
    let ds_stats = ds.lazy_stats();
    assert_eq!(
        ds.hydrated_device_cache_len(),
        100,
        "100 hydrated devices must fit without thrashing under default 256 MiB byte budget"
    );
    assert!(
        ds_stats.hydrated_cache_bytes <= ds_stats.hydrated_cache_max_bytes,
        "hydrated cache bytes {} must stay within budget {}",
        ds_stats.hydrated_cache_bytes,
        ds_stats.hydrated_cache_max_bytes
    );
    assert_eq!(
        ds.cached_summary_count(),
        100,
        "lightweight DeviceGraphSummary must be retained for all 100 parsed devices"
    );

    // 2b. Verify tight byte-budget S3-FIFO eviction on the same 100 devices.
    let tight_budget = 64 * 1024;
    let tight_ds = hier_config_runtime::load_config_dir_with_budget(
        "fleet_1500_tight",
        &dir,
        Some("fleet_1500_tight".to_string()),
        None,
        tight_budget,
    )
    .expect("load tight budget fleet");
    let _ = tight_ds
        .build_scoped_snapshot_for_topology(&pod0_names)
        .expect("hydrate batch under tight budget");
    let tight_stats = tight_ds.lazy_stats();
    assert!(
        tight_stats.hydrated_cache_bytes <= tight_budget,
        "tight byte budget {} exceeded: {}",
        tight_budget,
        tight_stats.hydrated_cache_bytes
    );
    assert!(
        tight_stats.cache_evictions > 0,
        "expected S3-FIFO evictions under tight 64 KiB byte budget"
    );

    // 3. Register dataset in SnapshotRegistry and hammer all heavy caches past their LRU caps.
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(ds);
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    // 3a. Device model cache (> 16 unique devices -> strictly <= 16)
    for i in 0..24_usize {
        let dev_name = format!("ar-pod00-leaf-{i:04}");
        let _ = svc
            .get_device_model(&principal, "fleet_1500", &dev_name)
            .expect("get_device_model");
    }

    // 3b. Relationships cache (> 16 unique scope queries -> strictly <= 16)
    for i in 0..20_usize {
        let q = format!("ar-pod00-leaf-{i:04}");
        let _ = svc
            .get_relationships_scoped(&principal, "fleet_1500", Some(&q))
            .expect("get_relationships_scoped");
    }

    // 3c. Graph cache (> 24 unique keys) & scoped_topology_cache (> 4 unique scopes)
    for pod in 0..14_usize {
        for lens in [Lens::L3Routing, Lens::L1Interfaces] {
            let opts = GraphOptions {
                lens,
                node_regex: Some(format!("^ar-pod{pod:02}-leaf-")),
                ..GraphOptions::default()
            };
            let _ = svc
                .get_graph(&principal, "fleet_1500", &opts)
                .expect("get_graph pod slice");
        }
    }

    let mem_diag = registry.memory_diagnostics();
    let counts = mem_diag.caches;
    assert!(
        counts.hydrated_cache_bytes <= mem_diag.limits.hydrated_cache_max_bytes,
        "hydrated_cache_bytes {} exceeded budget {}",
        counts.hydrated_cache_bytes,
        mem_diag.limits.hydrated_cache_max_bytes
    );
    assert!(
        counts.hydrated_devices > 0 && counts.hydrated_devices < 1500,
        "expected scoped hydration on 1500-device fleet, got {}",
        counts.hydrated_devices
    );
    assert_eq!(counts.device_model_cache, MAX_DEVICE_MODEL_CACHE_ENTRIES);
    assert_eq!(counts.relationships_cache, MAX_RELATIONSHIPS_CACHE_ENTRIES);
    assert_eq!(counts.graph_cache, MAX_GRAPH_CACHE_ENTRIES);
    assert_eq!(
        counts.scoped_topology_cache,
        MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES
    );

    // 4. Verify GET /api/v1/diagnostics/memory and POST /api/v1/diagnostics/trim-caches
    //    (including under --read-only mode).
    let state = Arc::new(AppState::new(
        Arc::clone(&registry),
        AuthConfig {
            read_only: true,
            ..AuthConfig::default()
        },
        false,
    ));
    let app = build_router(state);

    let mem_resp = get_with_headers(&app, "/api/v1/diagnostics/memory", &[]).await;
    assert_eq!(mem_resp.status(), StatusCode::OK);
    let mem_body = body_json(mem_resp).await;
    assert!(mem_body["pid"].as_u64().unwrap_or(0) > 0);
    if let Some(rss) = mem_body["rss_bytes"].as_u64() {
        assert!(rss > 0, "expected positive process RSS bytes when readable");
        assert!(
            mem_body["rss_mib"].as_f64().is_some_and(|v| v > 0.0),
            "expected positive rss_mib when rss_bytes is present"
        );
    } else if cfg!(target_os = "linux") {
        panic!("expected non-zero process RSS bytes via /proc/self on Linux");
    }
    assert_eq!(mem_body["caches"]["snapshots"].as_u64(), Some(1));
    assert!(mem_body["caches"]["hydrated_devices"].as_u64().unwrap_or(0) > 0);
    assert!(
        mem_body["caches"]["hydrated_cache_bytes"]
            .as_u64()
            .unwrap_or(u64::MAX)
            <= mem_body["limits"]["hydrated_cache_max_bytes"]
                .as_u64()
                .unwrap_or(0)
    );
    assert_eq!(
        mem_body["caches"]["graph_cache"].as_u64(),
        Some(MAX_GRAPH_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["scoped_topology_cache"].as_u64(),
        Some(MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["device_model_cache"].as_u64(),
        Some(MAX_DEVICE_MODEL_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["caches"]["relationships_cache"].as_u64(),
        Some(MAX_RELATIONSHIPS_CACHE_ENTRIES as u64)
    );
    assert_eq!(
        mem_body["limits"]["hydrated_devices_per_dataset"].as_u64(),
        Some(MAX_HYDRATED_DEVICES_CACHE_ENTRIES as u64)
    );
    assert_eq!(mem_body["limits"]["assertions_cache"].as_u64(), Some(8));
    assert_eq!(mem_body["limits"]["fleet_health_cache"].as_u64(), Some(8));

    let trim_req = Request::builder()
        .method("POST")
        .uri("/api/v1/diagnostics/trim-caches")
        .body(Body::empty())
        .expect("trim request");
    let trim_resp = app.clone().oneshot(trim_req).await.expect("trim response");
    assert_eq!(trim_resp.status(), StatusCode::OK);
    let trim_body = body_json(trim_resp).await;
    assert!(trim_body["dropped_entries"].as_u64().unwrap_or(0) >= 100);
    assert_eq!(trim_body["after"]["snapshots"].as_u64(), Some(1));
    assert_eq!(trim_body["after"]["hydrated_devices"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["graph_cache"].as_u64(), Some(0));
    assert_eq!(
        trim_body["after"]["scoped_topology_cache"].as_u64(),
        Some(0)
    );
    assert_eq!(trim_body["after"]["device_model_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["relationships_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["assertions_cache"].as_u64(), Some(0));
    assert_eq!(trim_body["after"]["fleet_health_cache"].as_u64(), Some(0));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn device_model_rest_and_mcp_include_authoritative_structure_usage() {
    let dir = std::env::temp_dir().join(format!("hc_srv_struct_usage_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfgs_dir = dir.join("configs");
    std::fs::create_dir_all(&cfgs_dir).expect("create configs dir");
    std::fs::write(
        cfgs_dir.join("leaf-01.cfg"),
        "\
hostname leaf-01
ip community-list regexp unused_comm permit 64700:100
ip prefix-list USED_PFX seq 10 permit 10.0.0.0/24
route-map RM_IN permit 10
 match ip address prefix-list USED_PFX
router bgp 65001
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 route-map RM_IN in
",
    )
    .expect("write leaf-01.cfg");

    let app = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![dir.clone()]),
        true,
    );
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load-directory",
        &json!({ "path": cfgs_dir.to_string_lossy(), "id": "usage_snap" }),
    )
    .await;

    // 1. REST GET /api/v1/snapshots/{id}/devices/{node}
    let body = get_ok_json(&app, "/api/v1/snapshots/usage_snap/devices/leaf-01").await;
    let usage = &body["structure_usage"];
    assert_eq!(usage["unused_count"].as_u64(), Some(1));
    assert_eq!(usage["unused"]["community_list"], json!(["unused_comm"]));
    assert!(
        usage["referenced_by"]["prefix_list:USED_PFX"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "expected reverse reference for USED_PFX: {usage}"
    );

    // 2. MCP tools/call get_device_model
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "get_device_model",
            "arguments": {
                "snapshot_id": "usage_snap",
                "device": "leaf-01"
            }
        }
    });
    let mcp_resp = post_ok_json(&app, "/mcp", &mcp_req).await;
    assert_eq!(mcp_resp["result"]["isError"], json!(false));
    let mcp_text = mcp_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("mcp text");
    let mcp_payload: Value = serde_json::from_str(mcp_text).expect("parse mcp device model json");
    assert_eq!(
        mcp_payload["structure_usage"]["unused_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        mcp_payload["structure_usage"]["unused"]["community_list"],
        json!(["unused_comm"])
    );

    // 3. neutral_query on dormant_structures[*].name works on full-mode hydrated snapshots too
    let nq_body = post_ok_json(
        &app,
        "/api/v1/snapshots/usage_snap/questions",
        &json!({
            "question": "neutral_query",
            "params": {
                "path": "dormant_structures[*].name",
                "distinct": true
            }
        }),
    )
    .await;
    let nq_rows = nq_body["table"]["rows"].as_array().expect("nq rows");
    assert!(
        nq_rows
            .iter()
            .any(|r| r["values"]["Value"] == json!("unused_comm")),
        "expected dormant_structures[*].name to return unused_comm: {nq_body}"
    );

    // 4. Streaming full-fleet scans (fleet-health & assertions) complete cleanly via job API
    for kind in ["fleet-health", "assertions"] {
        let start = post_ok_json(
            &app,
            &format!("/api/v1/snapshots/usage_snap/scans/{kind}"),
            &json!({}),
        )
        .await;
        let job_id = start["job_id"].as_str().expect("job_id").to_string();
        let mut final_job = start;
        for _ in 0..40 {
            if final_job["status"].as_str() != Some("running") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            final_job = get_ok_json(
                &app,
                &format!("/api/v1/snapshots/usage_snap/scans/{job_id}"),
            )
            .await;
        }
        assert_eq!(
            final_job["status"].as_str(),
            Some("completed"),
            "scan {kind} did not complete: {final_job}"
        );
        assert_eq!(final_job["processed"].as_u64(), Some(1));
        assert_eq!(final_job["total"].as_u64(), Some(1));
        if kind == "fleet-health" {
            assert!(final_job["fleet_health"].is_object());
        } else {
            assert!(final_job["assertions"]["assertions"].is_array());
        }
    }

    // 5. Declarative ServerConfigFile + attached assertion suites (GET /suites + POST /run suite_id)
    let suites_dir = dir.join("assertions");
    std::fs::create_dir_all(&suites_dir).expect("create assertions dir");
    std::fs::write(
        suites_dir.join("policy_hygiene.json"),
        serde_json::to_string_pretty(&json!({
            "name": "Policy Hygiene",
            "description": "Checks unused community lists and prefix lists",
            "assertions": [
                {
                    "name": "no_unused_community_lists",
                    "type": "question",
                    "category": "hygiene",
                    "severity": "medium",
                    "question": "unused_structures",
                    "params": { "structure_kinds": ["community_list"] },
                    "expect_max_rows": 0
                },
                {
                    "name": "has_bgp_process",
                    "type": "neutral_query",
                    "category": "routing",
                    "severity": "high",
                    "path": "routing.bgp_processes[*].local_as",
                    "expect_min_rows": 1
                }
            ]
        }))
        .expect("serialize suite"),
    )
    .expect("write policy_hygiene.json");
    let cfg_path = dir.join("server.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&json!({
            "sources": [{
                "id": "usage_snap",
                "kind": "config_dir",
                "path": "./configs",
                "assertions_dirs": ["./assertions"]
            }]
        }))
        .expect("serialize server.json"),
    )
    .expect("write server.json");
    let loaded_cfg =
        hier_config_runtime::ServerConfigFile::from_file(&cfg_path).expect("load server.json");
    assert_eq!(loaded_cfg.sources.len(), 1);
    let catalog = Arc::new(hier_config_runtime::AssertionSuiteCatalog::new());
    catalog.add_for_source(
        "usage_snap".to_string(),
        loaded_cfg.sources[0].assertions.clone(),
        loaded_cfg.sources[0].assertions_dirs.clone(),
    );
    let listed = catalog.list_for_snapshot("usage_snap");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rule_count, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn canonicalize_category_and_tags_maps_legacy_and_audit_types() {
    let (cat_rib, tags_rib) = hier_config_runtime::canonicalize_category_and_tags(
        Some("rib_convergence"),
        "bgp_rib",
        &["enterprise".to_string()],
    );
    assert_eq!(cat_rib, "routing");
    assert!(tags_rib.contains(&"enterprise".to_string()));
    assert!(tags_rib.contains(&"bgp_peering".to_string()));

    let (cat_sp, tags_sp) =
        hier_config_runtime::canonicalize_category_and_tags(Some("sp_l3vpn"), "routes", &[]);
    assert_eq!(cat_sp, "fabric_overlay");
    assert!(tags_sp.contains(&"service_provider".to_string()));
    assert!(tags_sp.contains(&"mpls_sr_srv6".to_string()));

    let (cat_zt, tags_zt) = hier_config_runtime::canonicalize_category_and_tags(
        None,
        "network_cannot_reach",
        &["zero_trust".to_string()],
    );
    assert_eq!(cat_zt, "security");
    assert!(tags_zt.contains(&"zero_trust".to_string()));
}

#[tokio::test]
async fn builtin_and_custom_assertions_normalize_pillars_and_tags() {
    let app = build_router(make_state(AuthConfig::default(), true));
    let _ = post_ok_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:bgp_session_mcdc" }),
    )
    .await;
    let custom_resp = post_ok_json(
        &app,
        "/api/v1/snapshots/scenario:bgp_session_mcdc/assertions/run",
        &json!({
            "suite": {
                "assertions": [
                    {
                        "name": "custom_tagged_no_loops",
                        "type": "no_forwarding_loops",
                        "category": "routing",
                        "severity": "high",
                        "tags": ["service_provider", "route_leak_rpki"]
                    },
                    {
                        "name": "custom_inferred_shadow_check",
                        "type": "no_shadowed_acls"
                    }
                ]
            }
        }),
    )
    .await;
    let builtin_and_custom = custom_resp["assertions"].as_array().expect("assertions");
    let find_by_name = |n: &str| {
        builtin_and_custom
            .iter()
            .find(|a| a["name"] == n)
            .unwrap_or_else(|| panic!("missing assertion {n} in {builtin_and_custom:?}"))
    };

    let res_item = find_by_name("resiliency_posture");
    assert_eq!(res_item["category"], "resiliency");
    let res_tags: Vec<&str> = res_item["tags"]
        .as_array()
        .expect("resiliency tags")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected_tag in [
        "spof_blast_radius",
        "ha_mlag_fhrp",
        "bfd_recovery_slo",
        "enterprise",
        "service_provider",
        "hyperscaler",
    ] {
        assert!(res_tags.contains(&expected_tag));
    }

    let cp_item = find_by_name("control_plane_security");
    assert_eq!(cp_item["category"], "security");
    assert_eq!(
        find_by_name("bgp_session_compatibility")["category"],
        "routing"
    );
    assert_eq!(
        find_by_name("ospf_session_compatibility")["category"],
        "routing"
    );
    assert_eq!(
        find_by_name("isis_session_compatibility")["category"],
        "routing"
    );
    assert_eq!(
        find_by_name("multipath_consistency")["category"],
        "fabric_overlay"
    );
    assert_eq!(
        find_by_name("zero_shadowed_acl_lines")["category"],
        "security"
    );
    assert_eq!(find_by_name("management_posture")["category"], "hygiene");
    assert_eq!(
        find_by_name("zero_undefined_references")["category"],
        "hygiene"
    );
    assert_eq!(
        find_by_name("custom_tagged_no_loops")["category"],
        "routing"
    );
    assert_eq!(
        find_by_name("custom_inferred_shadow_check")["category"],
        "security"
    );
}

struct SharedTriDomain {
    app: axum::Router,
    id: String,
    _keep_dp: Arc<hier_config_dataplane::Dataplane>,
}

fn acquire_shared_tri_domain() -> Arc<SharedTriDomain> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    static SLOT: OnceLock<(Mutex<Option<Arc<SharedTriDomain>>>, AtomicUsize)> = OnceLock::new();
    let (mutex, remaining) = SLOT.get_or_init(|| (Mutex::new(None), AtomicUsize::new(2)));
    let mut guard = mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let shared = if let Some(existing) = guard.as_ref() {
        Arc::clone(existing)
    } else {
        let tri_path = workspace_root()
            .join("testdata/scenarios/behavioral/tri_domain_reference_network.json");
        let tri_ds = hier_config_runtime::load_scenario_file(&tri_path)
            .expect("load tri_domain_reference_network.json");
        let keep_dp = tri_ds.dataplane().expect("converge tri_domain dataplane");
        let tri_id = tri_ds.id.clone();
        let tri_reg = SnapshotRegistry::new(None, None);
        tri_reg.insert(tri_ds);
        let tri_app = router_for(tri_reg, false);
        let built = Arc::new(SharedTriDomain {
            app: tri_app,
            id: tri_id,
            _keep_dp: keep_dp,
        });
        *guard = Some(Arc::clone(&built));
        built
    };
    if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
        *guard = None;
    }
    shared
}

#[tokio::test]
async fn tri_domain_reference_network_populates_all_seven_pillars_and_personas_cleanly() {
    use std::collections::BTreeSet;

    let shared = acquire_shared_tri_domain();
    let tri_app = &shared.app;
    let tri_id = &shared.id;

    let tri_resp = get_ok_json(
        tri_app,
        &format!(
            "/api/v1/snapshots/{}/assertions",
            tri_id.replace('/', "%2F")
        ),
    )
    .await;
    assert_eq!(
        tri_resp["failed_count"], 0,
        "tri_domain_reference_network must have 0 failing assertions: {tri_resp}"
    );
    assert_eq!(tri_resp["passed"], true);

    let tri_items = tri_resp["assertions"].as_array().expect("tri assertions");
    let canonical_set: BTreeSet<&str> = hier_config_runtime::CANONICAL_ASSERTION_PILLARS
        .iter()
        .map(|&(s, _)| s)
        .collect();
    let mut observed_pillars: BTreeSet<String> = BTreeSet::new();
    let mut observed_tags: BTreeSet<String> = BTreeSet::new();
    for item in tri_items {
        let cat = item["category"].as_str().expect("category str");
        assert!(
            canonical_set.contains(cat),
            "every assertion category must be one of the 7 canonical pillars, got {cat:?} on {item}"
        );
        observed_pillars.insert(cat.to_string());
        if let Some(arr) = item["tags"].as_array() {
            for t in arr.iter().filter_map(Value::as_str) {
                observed_tags.insert(t.to_string());
            }
        }
    }
    for &(pillar, _) in hier_config_runtime::CANONICAL_ASSERTION_PILLARS {
        assert!(
            observed_pillars.contains(pillar),
            "missing canonical pillar {pillar:?} on tri_domain_reference_network (got {observed_pillars:?})"
        );
    }
    for &(persona, _) in hier_config_runtime::CANONICAL_PERSONA_TAGS {
        assert!(
            observed_tags.contains(persona),
            "missing persona tag {persona:?} on tri_domain_reference_network (got {observed_tags:?})"
        );
    }

    // Verify scenario assertions expose structured rule definitions & observed witness rows
    for check_id in ["ACL-BDD-005", "ACL-BDD-007"] {
        let item = tri_items
            .iter()
            .find(|a| a["name"] == check_id)
            .unwrap_or_else(|| panic!("missing {check_id} assertion"));
        assert_eq!(item["passed"], true, "{check_id} should pass: {item}");
        let rule = &item["rule"];
        assert_eq!(rule["kind"], "scenario_check", "{check_id}: {rule}");
        assert_eq!(
            rule["question"], "test_filters_checked",
            "{check_id}: {rule}"
        );
        assert!(
            rule["target_nodes"]
                .as_array()
                .is_some_and(|n| n.iter().any(|v| v == "ent-dist-1")),
            "{check_id} should target ent-dist-1: {rule}"
        );
        assert_eq!(
            rule["params"]["filters"][0], "COPP_DIST_V4",
            "{check_id}: {rule}"
        );
        assert!(
            rule["expect"].is_object(),
            "{check_id} should expose expect predicate: {rule}"
        );
        assert!(
            rule["sample_rows"]
                .as_array()
                .is_some_and(|r| !r.is_empty()),
            "{check_id} should expose sample_rows witness: {rule}"
        );
        assert!(
            rule["total_rows"].as_u64().unwrap_or(0) >= 1,
            "{check_id} should expose total_rows >= 1: {rule}"
        );
    }
}

#[tokio::test]
async fn destination_reachability_respects_src_nodes_and_session_compat_reads_status() {
    let shared = acquire_shared_tri_domain();
    let tri_app = &shared.app;
    let tri_id = shared.id.replace('/', "%2F");

    // SEC-VRF-ISO-003: src_nodes + start_vrf scopes DestinationReachabilityQuestion to GUEST host only (0 rows)
    let guest_iso = post_ok_json(
        tri_app,
        &format!("/api/v1/snapshots/{tri_id}/questions"),
        &json!({
            "question": "destination_reachability",
            "params": {
                "src_nodes": ["ent-guest-host-1"],
                "start_vrf": "GUEST",
                "dst_ip": "2001:db8:10:50::/64",
                "expect_compliant": true
            }
        }),
    )
    .await;
    assert_eq!(
        guest_iso["row_count"], 0,
        "destination_reachability scoped to GUEST src_nodes must return 0 rows: {guest_iso}"
    );

    // Unscoped destination_reachability finds reachable devices inside PCI_CDE (> 0 rows)
    let unscoped = post_ok_json(
        tri_app,
        &format!("/api/v1/snapshots/{tri_id}/questions"),
        &json!({
            "question": "destination_reachability",
            "params": {
                "dst_ip": "2001:db8:10:50::/64"
            }
        }),
    )
    .await;
    assert!(
        unscoped["row_count"].as_u64().unwrap_or(0) > 0,
        "unscoped destination_reachability must find PCI_CDE local reachability: {unscoped}"
    );

    // Healthy BGP + OSPF snapshot passes bgp_session_compatibility & ospf_session_compatibility via "status" column
    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_dir = tmp.path().join("healthy_bgp_ospf");
    std::fs::create_dir_all(&snap_dir).expect("mkdir");
    std::fs::write(
        snap_dir.join("r1.cfg"),
        concat!(
            "hostname r1\n!\n",
            "interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n ip ospf 1 area 0\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n ip ospf 1 area 0\n no shutdown\n!\n",
            "router ospf 1\n passive-interface Loopback0\n!\n",
            "router bgp 65001\n neighbor 10.0.12.2 remote-as 65002\n!\n",
        ),
    )
    .expect("write r1");
    std::fs::write(
        snap_dir.join("r2.cfg"),
        concat!(
            "hostname r2\n!\n",
            "interface Loopback0\n ip address 10.255.0.2 255.255.255.255\n ip ospf 1 area 0\n!\n",
            "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n ip ospf 1 area 0\n no shutdown\n!\n",
            "router ospf 1\n passive-interface Loopback0\n!\n",
            "router bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n!\n",
        ),
    )
    .expect("write r2");

    let app2 = router_for(
        SnapshotRegistry::new(None, None).with_allowed_roots(vec![tmp.path().to_path_buf()]),
        false,
    );
    let _ = post_ok_json(
        &app2,
        "/api/v1/datasets/load-directory",
        &json!({ "path": snap_dir.to_string_lossy(), "id": "dir:healthy_bgp_ospf" }),
    )
    .await;
    let healthy_asserts =
        get_ok_json(&app2, "/api/v1/snapshots/dir:healthy_bgp_ospf/assertions").await;
    let items = healthy_asserts["assertions"].as_array().expect("items");
    let bgp_compat = items
        .iter()
        .find(|a| a["name"] == "bgp_session_compatibility")
        .expect("bgp_session_compatibility");
    assert_eq!(bgp_compat["passed"], true, "{bgp_compat}");
    let ospf_compat = items
        .iter()
        .find(|a| a["name"] == "ospf_session_compatibility")
        .expect("ospf_session_compatibility");
    assert_eq!(ospf_compat["passed"], true, "{ospf_compat}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn lazy_config_dir_and_batfish_configs_support_staging_what_if_trace_policy_path_and_audit() {
    use hier_config_runtime::{
        Principal, ReachabilityAnalyzeRequest, ReachabilityWhatIfDto, analyze_reachability,
        load_config_dir, load_snapshot_dir,
    };
    use hier_config_server::{ApplicationService, CreateStageRequest, TraceRequest};
    use hier_config_viz::GraphOptions;

    let tmp = tempfile::tempdir().expect("tempdir");
    let flat_dir = tmp.path().join("flat_repo");
    let batfish_root = tmp.path().join("batfish_repo");
    let batfish_cfgs = batfish_root.join("configs");
    std::fs::create_dir_all(&flat_dir).expect("mkdir flat");
    std::fs::create_dir_all(&batfish_cfgs).expect("mkdir batfish/configs");

    let r1_cfg = concat!(
        "hostname dc1-r1\n!\n",
        "interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n!\n",
        "interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n no shutdown\n!\n",
        "ip route 10.255.0.2 255.255.255.255 10.0.12.2\n!\n",
    );
    let r2_cfg = concat!(
        "hostname dc2-r2\n!\n",
        "interface Loopback0\n ip address 10.255.0.2 255.255.255.255\n!\n",
        "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n no shutdown\n!\n",
        "ip route 10.255.0.1 255.255.255.255 10.0.12.1\n!\n",
    );

    for target_dir in [&flat_dir, &batfish_cfgs] {
        std::fs::write(target_dir.join("dc1-r1.cfg"), r1_cfg).expect("write r1");
        std::fs::write(target_dir.join("dc2-r2.cfg"), r2_cfg).expect("write r2");
        for i in 0..124usize {
            let site = format!("br{:02}", i / 4);
            let name = format!("{site}-sw-{i:03}");
            let octet2 = 10 + (i / 200);
            let octet3 = (i % 200) + 1;
            let cfg = format!(
                "hostname {name}\n!\ninterface Loopback0\n ip address 172.{octet2}.{octet3}.1 255.255.255.255\n!\n"
            );
            std::fs::write(target_dir.join(format!("{name}.cfg")), cfg).expect("write filler");
        }
    }

    let flat_ds = load_config_dir("lazy_flat", &flat_dir, Some("lazy_flat".to_string()))
        .expect("load flat config dir");
    assert_eq!(flat_ds.device_count(), 126);
    assert!(
        flat_ds.is_large_lazy_fleet(),
        "flat --config-dir with 126 devices must be a large lazy fleet"
    );
    assert_eq!(
        flat_ds.lazy_stats().hydrated_devices,
        0,
        "flat --config-dir must load with 0 upfront parses"
    );

    let bf_ds = load_snapshot_dir("lazy_batfish", &batfish_root).expect("load batfish dir");
    assert_eq!(bf_ds.device_count(), 126);
    assert!(
        bf_ds.is_large_lazy_fleet(),
        "Batfish <dir>/configs/ with 126 devices must be a large lazy fleet"
    );
    assert_eq!(
        bf_ds.lazy_stats().hydrated_devices,
        0,
        "Batfish <dir>/configs/ must load with 0 upfront parses"
    );

    let registry = Arc::new(SnapshotRegistry::new(None, None));
    registry.insert(flat_ds);
    registry.insert(bf_ds);
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    // 1. Folded overview graph on lazy fleet must include real inter-cohort edges with 0 hydrated devices.
    let overview = svc
        .get_graph(&principal, "lazy_flat", &GraphOptions::default())
        .expect("folded overview graph");
    assert!(
        !overview.edges.is_empty(),
        "folded overview graph must include inter-cohort skeleton edges between dc1 and dc2"
    );
    assert_eq!(
        svc.lazy_stats(&principal, "lazy_flat")
            .expect("stats")
            .hydrated_devices,
        0,
        "folded overview graph must hydrate 0 devices"
    );

    // 2. Verify trace_flow, policy_path, run_audit_suite, create_stage (cli_patches, full_configs,
    //    neutral_overrides), stage_diff_reachability, and what-if reachability on BOTH layouts.
    for snap_id in ["lazy_flat", "lazy_batfish"] {
        let trace_req = TraceRequest {
            start_node: "dc1-r1".to_string(),
            start_interface: None,
            start_vrf: None,
            src_ip: "10.255.0.1".to_string(),
            dst_ip: "10.255.0.2".to_string(),
            protocol: "icmp".to_string(),
            dst_port: 0,
        };
        let trace_out = svc
            .trace_flow(&principal, snap_id, &trace_req)
            .unwrap_or_else(|e| panic!("trace_flow failed on {snap_id}: {e}"));
        assert!(trace_out.accepted, "expected accepted trace on {snap_id}");

        let pp = svc
            .policy_path(&principal, snap_id, &trace_req)
            .unwrap_or_else(|e| panic!("policy_path failed on {snap_id}: {e}"));
        assert!(
            !pp.forward_paths.is_empty(),
            "expected forward policy path on {snap_id}"
        );

        let audit_json = hier_config_questions::NetworkAuditSuite::new()
            .assert_network_can_reach(
                "r1-to-r2",
                hier_config_questions::EndpointSelector::device("dc1-r1"),
                hier_config_questions::EndpointSelector::device("dc2-r2"),
                None,
                false,
            )
            .to_json()
            .expect("audit suite json");
        let audit_resp = svc
            .run_audit_suite(&principal, snap_id, &audit_json)
            .unwrap_or_else(|e| panic!("run_audit_suite failed on {snap_id}: {e}"));
        assert!(audit_resp.passed, "expected passing audit on {snap_id}");

        // Stage via cli_patches
        let mut cli_patches = BTreeMap::new();
        cli_patches.insert(
            "dc1-r1".to_string(),
            "interface GigabitEthernet0/0\n shutdown\n".to_string(),
        );
        let stage_cli = svc
            .create_stage(
                &principal,
                snap_id,
                &CreateStageRequest {
                    cli_patches,
                    full_configs: BTreeMap::new(),
                    neutral_overrides: BTreeMap::new(),
                },
            )
            .unwrap_or_else(|e| panic!("create_stage(cli_patches) failed on {snap_id}: {e}"));

        let diff = svc
            .stage_diff_reachability(&principal, snap_id, &stage_cli.stage_id)
            .unwrap_or_else(|e| panic!("stage_diff_reachability failed on {snap_id}: {e}"));
        assert_eq!(diff.stage_id, stage_cli.stage_id);

        // What-if reachability referencing stage_id must stay cone-scoped (not preload all 126 devices!)
        let wi_req = ReachabilityAnalyzeRequest {
            src: "dc1-r1".to_string(),
            dst: "10.255.0.2".to_string(),
            protocol: Some("icmp".to_string()),
            what_if: Some(ReachabilityWhatIfDto {
                stage_id: Some(stage_cli.stage_id),
                ..ReachabilityWhatIfDto::default()
            }),
            ..ReachabilityAnalyzeRequest::default()
        };
        let ds = registry.get(snap_id).expect("ds");
        let wi_resp = analyze_reachability(registry.as_ref(), &ds, snap_id, &wi_req)
            .unwrap_or_else(|e| panic!("what_if reachability failed on {snap_id}: {e}"));
        assert!(wi_resp.what_if_diff.is_some());
        let hydrated_after_wi = ds.lazy_stats().hydrated_devices;
        assert!(
            hydrated_after_wi < 30,
            "what_if on {snap_id} hydrated {hydrated_after_wi} devices; must stay cone-scoped!"
        );

        // Stage via full_configs
        let mut full_configs = BTreeMap::new();
        full_configs.insert("dc2-r2".to_string(), r2_cfg.to_string());
        let _stage_full = svc
            .create_stage(
                &principal,
                snap_id,
                &CreateStageRequest {
                    cli_patches: BTreeMap::new(),
                    full_configs,
                    neutral_overrides: BTreeMap::new(),
                },
            )
            .unwrap_or_else(|e| panic!("create_stage(full_configs) failed on {snap_id}: {e}"));

        // Stage via neutral_overrides
        let mut neutral_overrides = BTreeMap::new();
        neutral_overrides.insert(
            "dc2-r2".to_string(),
            serde_json::to_value(hier_config_ir::NeutralConfig::default()).expect("neutral json"),
        );
        let _stage_neutral = svc
            .create_stage(
                &principal,
                snap_id,
                &CreateStageRequest {
                    cli_patches: BTreeMap::new(),
                    full_configs: BTreeMap::new(),
                    neutral_overrides,
                },
            )
            .unwrap_or_else(|e| panic!("create_stage(neutral_overrides) failed on {snap_id}: {e}"));
    }
}

#[tokio::test]
async fn registry_assertions_and_fleet_health_caches_are_bounded_to_8_entries() {
    use hier_config_runtime::Principal;
    use hier_config_server::ApplicationService;
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let svc = ApplicationService::new(Arc::clone(&registry));
    let principal = Principal::local_default(false);

    for i in 0..10usize {
        let dir = tmp.path().join(format!("snap_{i}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("r1.cfg"),
            "hostname r1\ninterface Loopback0\n ip address 10.0.0.1 255.255.255.255\n",
        )
        .expect("write");
        let id = format!("bounded_snap_{i}");
        let ds = hier_config_runtime::load_config_dir(&id, &dir, None).expect("load");
        registry.insert(ds);
        let _ = svc
            .evaluate_assertions(&principal, &id, None)
            .expect("assertions");
        let _ = svc.fleet_health(&principal, &id).expect("fleet_health");
    }

    let counts = registry.cache_counts();
    assert!(
        counts.assertions_cache <= 8,
        "assertions_cache {} must be bounded to <= 8",
        counts.assertions_cache
    );
    assert!(
        counts.fleet_health_cache <= 8,
        "fleet_health_cache {} must be bounded to <= 8",
        counts.fleet_health_cache
    );
}

fn minesweeper_test_router() -> (tempfile::TempDir, axum::Router) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = r"hostname r-ms
ip prefix-list PL_A seq 10 permit 192.0.2.0/24
ip prefix-list PL_B seq 10 permit 198.51.100.0/24
ip as-path access-list 10 permit ^65100_
route-map RM_SEARCH permit 10
  match ip address prefix-list PL_A
  match as-path 10
  set local-preference 200
  set metric 50
  set tag 77
  set origin igp
  set ip next-hop 203.0.113.1
route-map RM_SEARCH permit 20
  match ip address prefix-list PL_B
  set local-preference 150
  set metric 10
  set tag 88
route-map RM_EQUIV permit 10
  match ip address prefix-list PL_A
  match as-path 10
  set local-preference 200
  set metric 50
  set tag 77
  set origin igp
  set ip next-hop 203.0.113.1
route-map RM_EQUIV permit 20
  match ip address prefix-list PL_B
  set local-preference 150
  set metric 10
  set tag 99
router bgp 65001
  bgp router-id 192.0.2.1
";
    std::fs::write(tmp.path().join("r-ms.cfg"), cfg).expect("write cfg");
    let ds = hier_config_runtime::load_config_dir("ms_snap", tmp.path(), None).expect("load");
    let registry = SnapshotRegistry::new(None, None);
    registry.insert(ds);
    (tmp, router_for(registry, false))
}

#[tokio::test]
async fn rest_search_route_policies_honors_full_constraints_and_eval_options() {
    let (_tmp, app) = minesweeper_test_router();

    // 1. Prefix + AS-path regex + length + prefix + LP/MED/tag/origins/next_hop_prefixes + eval_options
    let search_res = post_ok_json(
        &app,
        "/api/v1/snapshots/ms_snap/questions",
        &json!({
            "question": "search_route_policies",
            "params": {
                "nodes": ["r-ms"],
                "policies": ["RM_SEARCH"],
                "action": "permit",
                "input_constraints": {
                    "prefixes": ["192.0.2.0/24"],
                    "local_preference": [100, 120],
                    "med": {"start": 0, "end": 20},
                    "tag": [0, 10],
                    "origins": ["igp"],
                    "as_path_regex": "^65100_",
                    "as_path_length": [2, 3],
                    "as_path_prefix": [65100],
                    "next_hop_prefixes": ["203.0.113.0/24"]
                },
                "output_constraints": {
                    "local_preference": [200, 200],
                    "med": [50, 50],
                    "tag": [77, 77],
                    "next_hop_prefixes": ["203.0.113.1/32"]
                },
                "eval_options": {
                    "vendor_semantics": "read_intermediate",
                    "session_context": {
                        "local_as": 65001,
                        "remote_as": 65100,
                        "direction": "in"
                    }
                }
            }
        }),
    )
    .await;
    let rows = search_res["table"]["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "expected 1 matching witness, got: {rows:?}");
    let in_route = &rows[0]["values"]["Input_Route"];
    assert_eq!(in_route["prefix"].as_str(), Some("192.0.2.0/24"));
    let as_path = in_route["as_path"].as_array().expect("as_path");
    assert_eq!(as_path.first().and_then(Value::as_u64), Some(65100));
    assert!((2..=3).contains(&as_path.len()));

    // 2. Prefix filter must actually restrict search: 203.0.113.0/24 is NOT permitted by RM_SEARCH.
    let unsat_res = post_ok_json(
        &app,
        "/api/v1/snapshots/ms_snap/questions",
        &json!({
            "question": "search_route_policies",
            "params": {
                "nodes": ["r-ms"],
                "policies": ["RM_SEARCH"],
                "action": "permit",
                "input_constraints": {
                    "prefixes": ["203.0.113.0/24"]
                }
            }
        }),
    )
    .await;
    assert_eq!(
        unsat_res["table"]["rows"].as_array().expect("rows").len(),
        0,
        "203.0.113.0/24 should not be permitted when prefixes constraint is honored"
    );
}

#[tokio::test]
async fn rest_compare_route_policies_honors_constraints_and_eval_options() {
    let (_tmp, app) = minesweeper_test_router();

    // compare_route_policies restricted to 192.0.2.0/24 proves equivalence (0 rows),
    // whereas restricted to 198.51.100.0/24 finds tag divergence (88 vs 99 -> 1 row).
    let cmp_equiv = post_ok_json(
        &app,
        "/api/v1/snapshots/ms_snap/questions",
        &json!({
            "question": "compare_route_policies",
            "params": {
                "nodes": ["r-ms"],
                "policy_a": "RM_SEARCH",
                "policy_b": "RM_EQUIV",
                "input_constraints": {
                    "prefixes": ["192.0.2.0/24"]
                },
                "eval_options": {
                    "vendor_semantics": "read_intermediate"
                }
            }
        }),
    )
    .await;
    assert_eq!(
        cmp_equiv["table"]["rows"].as_array().expect("rows").len(),
        0,
        "RM_SEARCH and RM_EQUIV are identical on 192.0.2.0/24"
    );

    let cmp_diff = post_ok_json(
        &app,
        "/api/v1/snapshots/ms_snap/questions",
        &json!({
            "question": "compare_route_policies",
            "params": {
                "nodes": ["r-ms"],
                "policy_a": "RM_SEARCH",
                "policy_b": "RM_EQUIV",
                "input_constraints": {
                    "prefixes": ["198.51.100.0/24"]
                }
            }
        }),
    )
    .await;
    assert_eq!(
        cmp_diff["table"]["rows"].as_array().expect("rows").len(),
        1,
        "RM_SEARCH and RM_EQUIV diverge on 198.51.100.0/24 (tag 88 vs 99)"
    );
}
