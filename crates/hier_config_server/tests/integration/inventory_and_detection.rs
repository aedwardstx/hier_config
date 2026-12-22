//! End-to-end integration tests for unified platform detection, best-fit
//! trial-load fallback, user/sidecar `inventory.json` precedence, CLI
//! `--build-inventory`, and `/api/v1/snapshots/{id}/inventory` REST routes.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use clap::Parser;
use hier_config_core::Platform;
use hier_config_runtime::{
    DeviceInventory, InventoryBuildResponse, InventoryDeviceEntry, InventoryRule,
    load_config_dir_with_inventory,
};
use hier_config_server::{AuthConfig, ServerCli, SnapshotRegistry, build_router};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

const SYNTH_EOS_CFG: &str = r"! Command: show running-config
! device: synth-leaf-01 (DCS-7280SR3-48YC8, EOS-4.34.9M)
!
hostname synth-leaf-01
vrf instance PROD
ip routing vrf PROD
interface Vlan100
   vrf PROD
   ip address virtual 10.100.0.1/24
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 100 vni 10100
";

const SYNTH_PROCURVE_CFG: &str = r#"Running configuration:
; hpStack_WC Configuration Editor; Created on release #WC.16.11.0013
hostname "synth-mdf-sw01"
trunk 1/45,2/45 trk1 trunk
interface 1/1
   name "UPLINK"
   exit
vlan 10
   name "DATA"
   untagged 1/1
   tagged Trk1
   ip address 192.0.2.30 255.255.255.0
   exit
spanning-tree
spanning-tree mode rapid-pvst
"#;

const SYNTH_STRIPPED_PROCURVE_CFG: &str = r#"hostname "synth-stripped-sw02"
interface 1/1
   disable
   name "PORT_ONE"
   exit
interface 1/2
   name "PORT_TWO"
   exit
vlan 20
   name "VOICE"
   untagged 1/1-1/2
   ip address 192.0.2.40 255.255.255.0
   exit
spanning-tree
spanning-tree mode rapid-pvst
"#;

#[test]
fn detects_eos_and_procurve_and_rescues_stripped_configs() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("leaf-01.cfg"), SYNTH_EOS_CFG).expect("write eos");
    fs::write(dir.path().join("sw-01.cfg"), SYNTH_PROCURVE_CFG).expect("write procurve");
    fs::write(dir.path().join("sw-02.cfg"), SYNTH_STRIPPED_PROCURVE_CFG).expect("write stripped");

    let ds = load_config_dir_with_inventory("test-detect", dir.path(), None, None).expect("load");
    assert_eq!(ds.lazy_files["leaf-01"].platform, Platform::AristaEos);
    assert_eq!(ds.lazy_files["sw-01"].platform, Platform::HpProcurve);
    assert_eq!(ds.lazy_files["sw-02"].platform, Platform::HpProcurve);

    // Hydrating all 3 devices succeeds with zero residuals on the HP ProCurve switches.
    let sw1 = ds.hydrate_single_device("sw-01").expect("hydrate sw-01");
    assert!(sw1.residual.is_empty());
    let sw2 = ds.hydrate_single_device("sw-02").expect("hydrate sw-02");
    assert!(sw2.residual.is_empty());
    let leaf1 = ds
        .hydrate_single_device("leaf-01")
        .expect("hydrate leaf-01");
    assert_eq!(
        leaf1.neutral.system.hostname.as_deref(),
        Some("synth-leaf-01")
    );
}

#[test]
fn inventory_sidecar_and_cli_override_precedence_and_build_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("leaf-01.cfg"), SYNTH_EOS_CFG).expect("write eos");
    fs::write(dir.path().join("sw-01.cfg"), SYNTH_PROCURVE_CFG).expect("write procurve");

    // 1. Write a sidecar inventory.json inside the config directory.
    let sidecar = DeviceInventory {
        schema_version: 1,
        default_platform: None,
        devices: BTreeMap::from([(
            "sw-01".to_string(),
            InventoryDeviceEntry {
                platform: "HP_PROCURVE".to_string(),
                site: Some("site-sidecar".to_string()),
                role: Some("mdf-switch".to_string()),
                confidence: Some("user".to_string()),
                residual_ratio: None,
                reason: None,
            },
        )]),
        rules: vec![InventoryRule {
            pattern: "leaf-*".to_string(),
            platform: "ARISTA_EOS".to_string(),
            site: Some("dc-east".to_string()),
            role: Some("leaf".to_string()),
        }],
    };
    sidecar
        .write_to_file(&dir.path().join("inventory.json"))
        .expect("write sidecar");

    // Sidecar is auto-discovered and NOT loaded as a device file.
    let ds_sidecar =
        load_config_dir_with_inventory("sidecar-test", dir.path(), None, None).expect("load");
    assert_eq!(ds_sidecar.lazy_files.len(), 2);
    assert!(!ds_sidecar.lazy_files.contains_key("inventory"));
    assert_eq!(ds_sidecar.lazy_files["sw-01"].site, "site-sidecar");
    assert_eq!(ds_sidecar.lazy_files["sw-01"].role, "mdf-switch");
    assert!(ds_sidecar.lazy_files["sw-01"].inventory_pinned);
    assert_eq!(ds_sidecar.lazy_files["leaf-01"].site, "dc-east");
    assert_eq!(ds_sidecar.lazy_files["leaf-01"].role, "leaf");

    // 2. Explicit user inventory takes highest precedence over sidecar.
    let user_inv = DeviceInventory {
        schema_version: 1,
        default_platform: None,
        devices: BTreeMap::from([(
            "sw-01".to_string(),
            InventoryDeviceEntry {
                platform: "HP_PROCURVE".to_string(),
                site: Some("site-cli-override".to_string()),
                role: Some("access-stack".to_string()),
                confidence: Some("user".to_string()),
                residual_ratio: None,
                reason: None,
            },
        )]),
        rules: Vec::new(),
    };
    let ds_override =
        load_config_dir_with_inventory("override-test", dir.path(), None, Some(&user_inv))
            .expect("load override");
    assert_eq!(ds_override.lazy_files["sw-01"].site, "site-cli-override");
    assert_eq!(ds_override.lazy_files["sw-01"].role, "access-stack");
    // Unmentioned device still falls back to sidecar rule.
    assert_eq!(ds_override.lazy_files["leaf-01"].site, "dc-east");

    // 3. CLI `--build-inventory` scans directory in parallel and writes valid JSON.
    let out_inv_path = dir.path().join("built_inventory.json");
    let cli = ServerCli::try_parse_from([
        "hier-config-server",
        "--config-dir",
        dir.path().to_str().expect("utf8 path"),
        "--build-inventory",
        out_inv_path.to_str().expect("utf8 out"),
    ])
    .expect("parse cli");
    let built = cli
        .run_build_inventory(&out_inv_path)
        .expect("run_build_inventory");
    assert_eq!(built.total_devices, 2);
    assert_eq!(built.inventory.devices["leaf-01"].platform, "ARISTA_EOS");
    assert_eq!(built.inventory.devices["sw-01"].platform, "HP_PROCURVE");

    let reloaded = DeviceInventory::from_file(&out_inv_path).expect("reload built");
    assert_eq!(reloaded.devices.len(), 2);
}

#[tokio::test]
async fn inventory_rest_endpoints_get_and_build_sidecar() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("leaf-01.cfg"), SYNTH_EOS_CFG).expect("write eos");
    fs::write(dir.path().join("sw-01.cfg"), SYNTH_PROCURVE_CFG).expect("write procurve");

    let registry = Arc::new(SnapshotRegistry::new(None, None));
    let ds = load_config_dir_with_inventory("snap-inv", dir.path(), None, None).expect("load");
    registry.insert(ds);
    let state = Arc::new(hier_config_server::AppState::new(
        registry,
        AuthConfig::default(),
        false,
    ));
    let app = build_router(state);

    // GET /api/v1/snapshots/snap-inv/inventory
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshots/snap-inv/inventory")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let inv: DeviceInventory = serde_json::from_slice(&body).expect("json");
    assert_eq!(inv.devices["leaf-01"].platform, "ARISTA_EOS");
    assert_eq!(inv.devices["sw-01"].platform, "HP_PROCURVE");

    // POST /api/v1/snapshots/snap-inv/inventory/build with write_sidecar: true
    let build_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/snapshots/snap-inv/inventory/build")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"write_sidecar": true}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(build_resp.status(), StatusCode::OK);
    let build_body = build_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let built: InventoryBuildResponse = serde_json::from_slice(&build_body).expect("json");
    assert_eq!(built.total_devices, 2);
    assert!(built.written_path.is_some());
    assert!(dir.path().join("inventory.json").is_file());
}

#[tokio::test]
async fn post_snapshot_reload_evicts_only_modified_device_and_cli_flags_parse() {
    use clap::Parser;
    use hier_config_server::cli::ServerCli;
    use hier_config_server::service::ReloadSnapshotResponse;

    let dir = tempfile::TempDir::new().expect("tempdir");
    let cache_dir = tempfile::TempDir::new().expect("cache_dir");
    fs::write(dir.path().join("leaf-01.cfg"), SYNTH_EOS_CFG).expect("write eos");
    fs::write(dir.path().join("sw-01.cfg"), SYNTH_PROCURVE_CFG).expect("write procurve");

    // Verify --index-cache-dir and --hydrated-cache-mb CLI flags wire into AppState.
    let cli = ServerCli::try_parse_from([
        "hier-config-server",
        "--config-dir",
        dir.path().to_str().expect("utf8"),
        "--index-cache-dir",
        cache_dir.path().to_str().expect("utf8"),
        "--hydrated-cache-mb",
        "128",
    ])
    .expect("parse cli");
    let state = cli.build_app_state().expect("build state");
    assert_eq!(state.registry.index_cache_dir(), Some(cache_dir.path()));
    assert_eq!(
        state
            .registry
            .memory_diagnostics()
            .limits
            .hydrated_cache_max_bytes,
        256 * 1024 * 1024 // dataset stats report default unless overridden, registry holds 128 MiB
    );
    let snap_id = state.registry.list_loaded()[0].id.clone();
    let app = build_router(state);

    // Modify one file on disk and trigger POST /api/v1/snapshots/{id}/reload
    fs::write(
        dir.path().join("leaf-01.cfg"),
        format!("{SYNTH_EOS_CFG}\n! reload-marker\n"),
    )
    .expect("rewrite eos");

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/snapshots/{snap_id}/reload"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let reloaded: ReloadSnapshotResponse = serde_json::from_slice(&body).expect("json");
    assert_eq!(reloaded.snapshot_id, snap_id);
    assert_eq!(reloaded.modified, 1);
    assert_eq!(reloaded.unchanged, 1);
    assert_eq!(reloaded.added, 0);
    assert_eq!(reloaded.removed, 0);
    assert!(reloaded.revision >= 2);
}
