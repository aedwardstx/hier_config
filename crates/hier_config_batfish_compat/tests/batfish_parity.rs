//! End-to-end offline Batfish parity tests and snapshot loader security tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hier_config_batfish_compat::{
    BatfishRefTestRunner, BatfishSnapshotLoader, CanonicalSpec, CanonicalSpecBundle, CaseStatus,
    ParityReport, SnapshotLoadConfig, SnapshotLoadError, detect_platform,
};
use hier_config_core::Platform;
use serde_json::{Map, Value, json};

fn testdata_batfish_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("batfish")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hier_config_batfish_compat_{prefix}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn offline_smoke_testrigs_pass_all_eleven_questions() {
    let root = testdata_batfish_root();
    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_testrigs_root(&root)
        .expect("run all smoke testrigs");

    let failures: Vec<String> = report
        .cases
        .iter()
        .filter(|case| case.status != CaseStatus::Passed)
        .map(|case| format!("{} ({:?}): {:?}", case.case_id, case.status, case.detail))
        .collect();
    assert!(
        failures.is_empty(),
        "non-passing cases:\n{}",
        failures.join("\n")
    );

    assert!(report.is_clean());
    assert_eq!(report.summary.failed, 0);
    assert_eq!(report.summary.skipped_unmodeled, 0);
    assert_eq!(report.summary.passed, 11);
    assert_eq!(report.summary.total, 11);

    assert_eq!(report.by_testrig["static_l3_ios_eos_junos"].passed, 4);
    assert_eq!(report.by_testrig["acl_shadowing_ios"].passed, 3);
    assert_eq!(report.by_testrig["vlan_lag_vrf"].passed, 4);

    let json_text = report.to_json().expect("serialize parity report");
    let roundtrip: ParityReport =
        serde_json::from_str(&json_text).expect("deserialize parity report");
    assert_eq!(roundtrip, report);
}

#[test]
fn individual_testrig_loading_and_platform_detection() {
    let root = testdata_batfish_root();
    let loader = BatfishSnapshotLoader::new();

    let l3 = loader
        .load(&root.join("static_l3_ios_eos_junos"))
        .expect("load static_l3_ios_eos_junos");
    assert_eq!(l3.device_platforms.get("r1-ios"), Some(&Platform::CiscoIos));
    assert_eq!(
        l3.device_platforms.get("r2-eos"),
        Some(&Platform::AristaEos)
    );
    assert_eq!(
        l3.device_platforms.get("r3-junos"),
        Some(&Platform::JuniperJunos)
    );
    assert_eq!(l3.snapshot.hosts().len(), 2);
    assert!(l3.snapshot.raw_layer1().is_some());
    assert!(l3.files_loaded >= 6);
    assert!(l3.bytes_loaded > 0);

    let runner = BatfishRefTestRunner::new();
    let single_report = runner
        .run_testrig(&root.join("acl_shadowing_ios"))
        .expect("run single testrig");
    assert_eq!(single_report.summary.passed, 3);
    assert_eq!(single_report.summary.failed, 0);
}

fn sample_spec_bundle() -> CanonicalSpecBundle {
    let mut routes_params = Map::new();
    routes_params.insert("nodes".to_string(), json!("r2-ios"));
    routes_params.insert("vrfs".to_string(), json!("BLUE"));
    routes_params.insert("protocols".to_string(), json!("connected,static"));

    let mut expected_route = Map::new();
    expected_route.insert("Node".to_string(), json!("r2-ios"));
    expected_route.insert("VRF".to_string(), json!("BLUE"));
    expected_route.insert("Network".to_string(), json!("192.0.2.0/24"));
    expected_route.insert("Protocol".to_string(), json!("connected"));
    expected_route.insert("Next_Hop_IP".to_string(), json!("AUTO/NONE(-1l)"));
    expected_route.insert(
        "Next_Hop_Interface".to_string(),
        json!("GigabitEthernet0/0"),
    );

    let mut expected_static = Map::new();
    expected_static.insert("Node".to_string(), json!("r2-ios"));
    expected_static.insert("VRF".to_string(), json!("BLUE"));
    expected_static.insert("Network".to_string(), json!("203.0.113.10/32"));
    expected_static.insert("Protocol".to_string(), json!("static"));
    expected_static.insert("Next_Hop_IP".to_string(), json!("192.0.2.3"));
    expected_static.insert("Next_Hop_Interface".to_string(), json!("dynamic"));

    let mut bad_route = expected_route.clone();
    bad_route.insert("Network".to_string(), json!("198.51.100.0/24"));

    CanonicalSpecBundle {
        schema_version: 1,
        spec_count: 5,
        supported_count: 4,
        unsupported_count: 1,
        specs: vec![
            CanonicalSpec {
                spec_id: "vlan_lag_vrf/routes_pass".to_string(),
                source_kind: "declarative_ref".to_string(),
                source_path: "vlan_lag_vrf/questions/routes_vrf_blue.json".to_string(),
                testrig: Some("vlan_lag_vrf".to_string()),
                question_kind: "routes".to_string(),
                raw_question_class: "org.batfish.question.routes.RoutesQuestion".to_string(),
                description: "Passing routes spec".to_string(),
                differential: false,
                parameters: routes_params.clone(),
                expected_rows: vec![expected_route, expected_static],
                assertions: Vec::new(),
            },
            CanonicalSpec {
                spec_id: "vlan_lag_vrf/routes_fail".to_string(),
                source_kind: "declarative_ref".to_string(),
                source_path: "vlan_lag_vrf/questions/routes_vrf_blue.json".to_string(),
                testrig: Some("vlan_lag_vrf".to_string()),
                question_kind: "routes".to_string(),
                raw_question_class: "org.batfish.question.routes.RoutesQuestion".to_string(),
                description: "Intentionally failing routes spec".to_string(),
                differential: false,
                parameters: routes_params,
                expected_rows: vec![bad_route],
                assertions: Vec::new(),
            },
            CanonicalSpec {
                spec_id: "vlan_lag_vrf/bgp_unmodeled".to_string(),
                source_kind: "declarative_ref".to_string(),
                source_path: "vlan_lag_vrf/questions/bgp.json".to_string(),
                testrig: Some("vlan_lag_vrf".to_string()),
                question_kind: "bgp_session_compatibility".to_string(),
                raw_question_class:
                    "org.batfish.question.bgpsessioncompatibility.BgpSessionCompatibilityQuestion"
                        .to_string(),
                description: "Unmodeled BGP question".to_string(),
                differential: false,
                parameters: Map::new(),
                expected_rows: Vec::new(),
                assertions: Vec::new(),
            },
            CanonicalSpec {
                spec_id: "vlan_lag_vrf/diff_unmodeled".to_string(),
                source_kind: "declarative_ref".to_string(),
                source_path: "vlan_lag_vrf/questions/diff.json".to_string(),
                testrig: Some("vlan_lag_vrf".to_string()),
                question_kind: "reachability".to_string(),
                raw_question_class: "org.batfish.question.reachability.ReachabilityQuestion"
                    .to_string(),
                description: "Differential reachability skipped".to_string(),
                differential: true,
                parameters: Map::new(),
                expected_rows: Vec::new(),
                assertions: Vec::new(),
            },
            CanonicalSpec {
                spec_id: "junit/no_testrig".to_string(),
                source_kind: "junit".to_string(),
                source_path: "SomeTest.java".to_string(),
                testrig: None,
                question_kind: "routes".to_string(),
                raw_question_class: "RoutesQuestion".to_string(),
                description: "Spec without testrig".to_string(),
                differential: false,
                parameters: Map::new(),
                expected_rows: Vec::new(),
                assertions: Vec::new(),
            },
        ],
    }
}

#[test]
fn canonical_spec_bundle_execution_and_classification() {
    let root = testdata_batfish_root();
    let bundle = sample_spec_bundle();

    let tmp_dir = make_temp_dir("spec_bundle");
    let bundle_path = tmp_dir.join("specs.json");
    fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&bundle).expect("serialize bundle"),
    )
    .expect("write bundle");

    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_spec_bundle(&bundle_path, &root)
        .expect("run spec bundle");

    assert_eq!(report.summary.total, 5);
    assert_eq!(report.summary.passed, 1);
    assert_eq!(report.summary.failed, 1);
    assert_eq!(report.summary.skipped_unmodeled, 3);
    assert!(!report.is_clean());

    fs::remove_dir_all(&tmp_dir).ok();
}

#[test]
fn security_rejects_parent_dir_traversal() {
    let tmp_dir = make_temp_dir("path_traversal");
    let canonical_root = fs::canonicalize(&tmp_dir).expect("canonicalize root");
    let loader = BatfishSnapshotLoader::new();

    let err = loader
        .confine_path(&canonical_root, Path::new("configs/../../etc/passwd"))
        .expect_err("must reject parent dir traversal");
    assert!(matches!(err, SnapshotLoadError::PathTraversal { .. }));
    assert!(err.to_string().contains("path traversal rejected"));

    fs::remove_dir_all(&tmp_dir).ok();
}

#[cfg(unix)]
#[test]
fn security_rejects_symlink_escape_outside_snapshot_root() {
    use std::os::unix::fs::symlink;

    let tmp_dir = make_temp_dir("symlink_escape");
    let snapshot_dir = tmp_dir.join("snapshot");
    let configs_dir = snapshot_dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("create configs dir");

    let outside_secret = tmp_dir.join("outside_secret.cfg");
    fs::write(&outside_secret, "hostname secret\n").expect("write outside file");

    symlink(&outside_secret, configs_dir.join("escape.cfg")).expect("create escape symlink");

    let loader = BatfishSnapshotLoader::new();
    let err = loader
        .load(&snapshot_dir)
        .expect_err("must reject symlink escaping snapshot root");
    assert!(matches!(err, SnapshotLoadError::PathTraversal { .. }));

    fs::remove_dir_all(&tmp_dir).ok();
}

#[cfg(unix)]
#[test]
fn security_rejects_dangling_symlink_inside_configs() {
    use std::os::unix::fs::symlink;

    let tmp_dir = make_temp_dir("dangling_symlink");
    let snapshot_dir = tmp_dir.join("snapshot");
    let configs_dir = snapshot_dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("create configs dir");

    symlink(
        tmp_dir.join("does_not_exist.cfg"),
        configs_dir.join("broken.cfg"),
    )
    .expect("create dangling symlink");

    let loader = BatfishSnapshotLoader::new();
    let err = loader
        .load(&snapshot_dir)
        .expect_err("must reject dangling symlink");
    assert!(matches!(err, SnapshotLoadError::PathTraversal { .. }));

    fs::remove_dir_all(&tmp_dir).ok();
}

#[test]
fn security_enforces_file_count_and_byte_budgets() {
    let root = testdata_batfish_root().join("static_l3_ios_eos_junos");

    let file_limited =
        BatfishSnapshotLoader::with_config(SnapshotLoadConfig::new().with_max_files(2));
    assert_eq!(file_limited.config().max_files, 2);
    let file_err = file_limited
        .load(&root)
        .expect_err("must enforce max_files limit");
    assert!(matches!(
        file_err,
        SnapshotLoadError::FileLimitExceeded {
            limit: 2,
            attempted: 3
        }
    ));
    assert!(file_err.to_string().contains("file limit exceeded"));

    let byte_limited =
        BatfishSnapshotLoader::with_config(SnapshotLoadConfig::new().with_max_total_bytes(64));
    assert_eq!(byte_limited.config().max_total_bytes, 64);
    let byte_err = byte_limited
        .load(&root)
        .expect_err("must enforce max_total_bytes limit");
    assert!(matches!(
        byte_err,
        SnapshotLoadError::ByteBudgetExceeded { limit: 64, .. }
    ));
    assert!(byte_err.to_string().contains("byte budget exceeded"));
}

#[test]
fn detect_platform_covers_rancid_headers_and_heuristics() {
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: cisco\nhostname r1\n", None),
        Platform::CiscoIos
    );
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: arista\nhostname r2\n", None),
        Platform::AristaEos
    );
    assert_eq!(
        detect_platform(
            "# RANCID-CONTENT-TYPE: juniper\nset system host-name r3\n",
            None
        ),
        Platform::JuniperJunos
    );
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: cisco-nx\n", None),
        Platform::CiscoNxos
    );
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: ios-xr\n", None),
        Platform::CiscoXr
    );
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: fortios\n", None),
        Platform::FortinetFortios
    );
    assert_eq!(
        detect_platform("! RANCID-CONTENT-TYPE: vyos\n", None),
        Platform::Vyos
    );
    assert_eq!(
        detect_platform("set system host-name edge1\n", None),
        Platform::JuniperJunos
    );
    assert_eq!(
        detect_platform("vrf instance BLUE\n", None),
        Platform::AristaEos
    );
    assert_eq!(
        detect_platform("hostname r4\n", Some("core-junos.cfg")),
        Platform::JuniperJunos
    );
    assert_eq!(
        detect_platform("hostname r5\n", Some("leaf-eos.cfg")),
        Platform::AristaEos
    );
    assert_eq!(
        detect_platform("hostname r6\n", Some("border-nxos.cfg")),
        Platform::CiscoNxos
    );
    assert_eq!(
        detect_platform("hostname r7\n", Some("pe-iosxr.cfg")),
        Platform::CiscoXr
    );
    assert_eq!(
        detect_platform("hostname default\n", None),
        Platform::CiscoIos
    );
}

#[test]
fn loader_rejects_invalid_root_and_malformed_host_json() {
    let loader = BatfishSnapshotLoader::new();
    let missing_err = loader
        .load(Path::new("/nonexistent/batfish/snapshot/path"))
        .expect_err("missing dir must fail");
    assert!(matches!(
        missing_err,
        SnapshotLoadError::InvalidSnapshotRoot { .. }
    ));

    let tmp_dir = make_temp_dir("bad_host");
    let hosts_dir = tmp_dir.join("hosts");
    fs::create_dir_all(&hosts_dir).expect("create hosts dir");
    fs::write(
        hosts_dir.join("bad.json"),
        json!({
            "hostname": "badhost",
            "hostInterfaces": {
                "eth0": {
                    "name": "eth0",
                    "prefix": "not-a-prefix",
                    "gateway": "192.0.2.1"
                }
            }
        })
        .to_string(),
    )
    .expect("write bad host");

    let host_err = loader.load(&tmp_dir).expect_err("invalid prefix must fail");
    assert!(matches!(
        host_err,
        SnapshotLoadError::InvalidHostConfig { .. }
    ));

    // Also test a file passed as snapshot root.
    let file_path = tmp_dir.join("not_a_dir.txt");
    fs::write(&file_path, "hello").expect("write file");
    let file_root_err = loader.load(&file_path).expect_err("file root must fail");
    assert!(matches!(
        file_root_err,
        SnapshotLoadError::InvalidSnapshotRoot { .. }
    ));

    // Verify undefined_references and unused_structures execution path via spec bundle.
    let mut ref_params = Map::new();
    ref_params.insert("nodes".to_string(), Value::String(".*".to_string()));
    let runner = BatfishRefTestRunner::with_load_config(SnapshotLoadConfig::new());
    let _ = runner.loader();
    let bundle = CanonicalSpecBundle {
        schema_version: 1,
        spec_count: 1,
        supported_count: 1,
        unsupported_count: 0,
        specs: vec![CanonicalSpec {
            spec_id: "acl_shadowing_ios/undefined_refs".to_string(),
            source_kind: "declarative_ref".to_string(),
            source_path: "acl_shadowing_ios/questions/undef.json".to_string(),
            testrig: Some("acl_shadowing_ios".to_string()),
            question_kind: "undefined_references".to_string(),
            raw_question_class:
                "org.batfish.question.undefinedreferences.UndefinedReferencesQuestion".to_string(),
            description: "Zero undefined references".to_string(),
            differential: false,
            parameters: ref_params,
            expected_rows: Vec::new(),
            assertions: Vec::new(),
        }],
    };
    let report = runner
        .run_spec_bundle_parsed(&bundle, &testdata_batfish_root())
        .expect("run undefined_references spec");
    assert_eq!(report.summary.passed, 1);

    fs::remove_dir_all(&tmp_dir).ok();
}
