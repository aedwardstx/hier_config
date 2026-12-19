//! End-to-end offline Batfish parity tests and snapshot loader security tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hier_config_batfish_compat::{
    BatfishRefTestRunner, BatfishSnapshotCache, BatfishSnapshotLoader, CanonicalSpec,
    CanonicalSpecBundle, CaseStatus, ParityReport, SnapshotLoadConfig, SnapshotLoadError,
    detect_platform,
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

fn json_map(val: Value) -> Map<String, Value> {
    match val {
        Value::Object(m) => m,
        _ => panic!("expected json object"),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_spec(
    spec_id: &str,
    source_kind: &str,
    source_path: &str,
    testrig: Option<&str>,
    question_kind: &str,
    raw_question_class: &str,
    description: &str,
    differential: bool,
    parameters: Map<String, Value>,
    expected_rows: Vec<Map<String, Value>>,
) -> CanonicalSpec {
    CanonicalSpec {
        spec_id: spec_id.to_string(),
        source_kind: source_kind.to_string(),
        source_path: source_path.to_string(),
        testrig: testrig.map(str::to_string),
        question_kind: question_kind.to_string(),
        raw_question_class: raw_question_class.to_string(),
        description: description.to_string(),
        differential,
        parameters,
        expected_rows,
        assertions: Vec::new(),
    }
}

fn sample_spec_bundle() -> CanonicalSpecBundle {
    let routes_params = json_map(json!({
        "nodes": "r2-ios", "vrfs": "BLUE", "protocols": "connected,static"
    }));
    let expected_route = json_map(json!({
        "Node": "r2-ios", "VRF": "BLUE", "Network": "192.0.2.0/24",
        "Protocol": "connected", "Next_Hop_IP": "AUTO/NONE(-1l)",
        "Next_Hop_Interface": "GigabitEthernet0/0"
    }));
    let expected_static = json_map(json!({
        "Node": "r2-ios", "VRF": "BLUE", "Network": "203.0.113.10/32",
        "Protocol": "static", "Next_Hop_IP": "192.0.2.3",
        "Next_Hop_Interface": "dynamic"
    }));
    let mut bad_route = expected_route.clone();
    bad_route.insert("Network".to_string(), json!("198.51.100.0/24"));

    let rc = "org.batfish.question.routes.RoutesQuestion";
    CanonicalSpecBundle {
        schema_version: 1,
        spec_count: 5,
        supported_count: 4,
        unsupported_count: 1,
        specs: vec![
            make_spec(
                "vlan_lag_vrf/routes_pass",
                "declarative_ref",
                "vlan_lag_vrf/questions/routes_vrf_blue.json",
                Some("vlan_lag_vrf"),
                "routes",
                rc,
                "Passing routes spec",
                false,
                routes_params.clone(),
                vec![expected_route, expected_static],
            ),
            make_spec(
                "vlan_lag_vrf/routes_fail",
                "declarative_ref",
                "vlan_lag_vrf/questions/routes_vrf_blue.json",
                Some("vlan_lag_vrf"),
                "routes",
                rc,
                "Intentionally failing routes spec",
                false,
                routes_params,
                vec![bad_route],
            ),
            make_spec(
                "vlan_lag_vrf/bgp_unmodeled",
                "declarative_ref",
                "vlan_lag_vrf/questions/bgp.json",
                Some("vlan_lag_vrf"),
                "bgp_session_compatibility",
                "org.batfish.question.bgpsessioncompatibility.BgpSessionCompatibilityQuestion",
                "Unmodeled BGP question",
                false,
                Map::new(),
                Vec::new(),
            ),
            make_spec(
                "vlan_lag_vrf/diff_unmodeled",
                "declarative_ref",
                "vlan_lag_vrf/questions/diff.json",
                Some("vlan_lag_vrf"),
                "reachability",
                "org.batfish.question.reachability.ReachabilityQuestion",
                "Differential reachability skipped",
                true,
                Map::new(),
                Vec::new(),
            ),
            make_spec(
                "junit/no_testrig",
                "junit",
                "SomeTest.java",
                None,
                "routes",
                "RoutesQuestion",
                "Spec without testrig",
                false,
                Map::new(),
                Vec::new(),
            ),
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
    assert_eq!(report.summary.passed, 2);
    assert_eq!(report.summary.failed, 1);
    assert_eq!(report.summary.skipped_unmodeled, 2);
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
fn assert_symlink_rejected(prefix: &str, target_rel: &str, link_name: &str, create_target: bool) {
    use std::os::unix::fs::symlink;

    let tmp_dir = make_temp_dir(prefix);
    let snapshot_dir = tmp_dir.join("snapshot");
    let configs_dir = snapshot_dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("create configs dir");
    let target = tmp_dir.join(target_rel);
    if create_target {
        fs::write(&target, "hostname secret\n").expect("write outside file");
    }
    symlink(&target, configs_dir.join(link_name)).expect("create symlink");
    let err = BatfishSnapshotLoader::new()
        .load(&snapshot_dir)
        .expect_err("must reject symlink");
    assert!(matches!(err, SnapshotLoadError::PathTraversal { .. }));
    fs::remove_dir_all(&tmp_dir).ok();
}

#[cfg(unix)]
#[test]
fn security_rejects_symlink_escape_outside_snapshot_root() {
    assert_symlink_rejected("symlink_escape", "outside_secret.cfg", "escape.cfg", true);
}

#[cfg(unix)]
#[test]
fn security_rejects_dangling_symlink_inside_configs() {
    assert_symlink_rejected(
        "dangling_symlink",
        "does_not_exist.cfg",
        "broken.cfg",
        false,
    );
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
    for (text, filename, expected) in [
        (
            "! RANCID-CONTENT-TYPE: cisco\nhostname r1\n",
            None,
            Platform::CiscoIos,
        ),
        (
            "! RANCID-CONTENT-TYPE: arista\nhostname r2\n",
            None,
            Platform::AristaEos,
        ),
        (
            "# RANCID-CONTENT-TYPE: juniper\nset system host-name r3\n",
            None,
            Platform::JuniperJunos,
        ),
        (
            "! RANCID-CONTENT-TYPE: cisco-nx\n",
            None,
            Platform::CiscoNxos,
        ),
        ("! RANCID-CONTENT-TYPE: ios-xr\n", None, Platform::CiscoXr),
        (
            "! RANCID-CONTENT-TYPE: fortios\n",
            None,
            Platform::FortinetFortios,
        ),
        ("! RANCID-CONTENT-TYPE: vyos\n", None, Platform::Vyos),
        ("set system host-name edge1\n", None, Platform::JuniperJunos),
        ("vrf instance BLUE\n", None, Platform::AristaEos),
        (
            "hostname r4\n",
            Some("core-junos.cfg"),
            Platform::JuniperJunos,
        ),
        ("hostname r5\n", Some("leaf-eos.cfg"), Platform::AristaEos),
        (
            "hostname r6\n",
            Some("border-nxos.cfg"),
            Platform::CiscoNxos,
        ),
        ("hostname r7\n", Some("pe-iosxr.cfg"), Platform::CiscoXr),
        ("hostname default\n", None, Platform::CiscoIos),
    ] {
        assert_eq!(detect_platform(text, filename), expected);
    }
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
    let runner = BatfishRefTestRunner::with_load_config(SnapshotLoadConfig::new());
    let _ = runner.loader();
    let bundle = CanonicalSpecBundle {
        schema_version: 1,
        spec_count: 1,
        supported_count: 1,
        unsupported_count: 0,
        specs: vec![make_spec(
            "acl_shadowing_ios/undefined_refs",
            "declarative_ref",
            "acl_shadowing_ios/questions/undef.json",
            Some("acl_shadowing_ios"),
            "undefined_references",
            "org.batfish.question.undefinedreferences.UndefinedReferencesQuestion",
            "Zero undefined references",
            false,
            json_map(json!({"nodes": ".*"})),
            Vec::new(),
        )],
    };
    let report = runner
        .run_spec_bundle_parsed(&bundle, &testdata_batfish_root())
        .expect("run undefined_references spec");
    assert_eq!(report.summary.passed, 1);

    fs::remove_dir_all(&tmp_dir).ok();
}

#[test]
#[allow(clippy::too_many_lines)]
fn host_iptables_and_commands_file_runner_end_to_end() {
    let tmp_dir = make_temp_dir("commands_runner");
    let snap_dir = tmp_dir.join("networks/mini");
    for sub in [
        "networks/mini/configs",
        "networks/mini/hosts",
        "networks/mini/iptables",
        "tests/mini",
    ] {
        fs::create_dir_all(tmp_dir.join(sub)).expect("mkdir");
    }
    let files: &[(&str, &str)] = &[
        (
            "networks/mini/configs/r1.cfg",
            "hostname r1\ninterface GigabitEthernet0/0\n ip address 203.0.113.1 255.255.255.252\ninterface GigabitEthernet1/0\n ip address 192.0.2.1 255.255.255.0\n ip access-group HOST_IN in\nrouter bgp 65001\n bgp router-id 203.0.113.1\n neighbor peers peer-group\n neighbor peers remote-as 65002\n neighbor 203.0.113.2 peer-group peers\n address-family ipv4\n  network 192.0.2.0 mask 255.255.255.0\n  neighbor 203.0.113.2 activate\n exit-address-family\nip access-list extended HOST_IN\n deny ip any any\n permit icmp any any\n",
        ),
        (
            "networks/mini/configs/r2.cfg",
            "hostname r2\ninterface GigabitEthernet0/0\n ip address 203.0.113.2 255.255.255.252\ninterface GigabitEthernet1/0\n ip address 198.51.100.1 255.255.255.0\nrouter bgp 65002\n bgp router-id 203.0.113.2\n neighbor 203.0.113.1 remote-as 65001\n network 198.51.100.0 mask 255.255.255.0\n",
        ),
        (
            "networks/mini/hosts/host1.json",
            r#"{"hostname":"host1","iptablesFile":"iptables/host1.iptables","hostInterfaces":{"eth0":{"name":"eth0","prefix":"192.0.2.10/24","gateway":"192.0.2.1"}}}"#,
        ),
        (
            "networks/mini/iptables/host1.iptables",
            "*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
        ),
        (
            "tests/mini/flr.ref",
            r#"[{"rows":[{"Sources":["r1: HOST_IN"],"Reason":"BLOCKING_LINES"}]}]"#,
        ),
        (
            "tests/mini/bgp.ref",
            r#"[{"rows":[{"Node":{"name":"r1"},"Remote_Node":{"name":"r2"},"Remote_IP":{"value":"203.0.113.2"},"Established_Status":"ESTABLISHED"}]}]"#,
        ),
        (
            "tests/mini/tf.ref",
            r#"[{"rows":[{"Node":{"name":"host1"},"Filter_Name":"filter::INPUT","Action":"DENY"},{"Node":{"name":"host1"},"Filter_Name":"filter::OUTPUT","Action":"PERMIT"},{"Node":{"name":"host1"},"Filter_Name":"filter::FORWARD","Action":"PERMIT"}]}]"#,
        ),
        (
            "tests/mini/tr.ref",
            r#"[{"rows":[{"Traces":[{"disposition":"DENIED_IN","hops":[{"node":{"name":"r2"}},{"node":{"name":"r1"}},{"node":{"name":"host1"}}]}]}]}]"#,
        ),
        (
            "tests/mini/commands",
            "# mini commands script\nadd-batfish-option haltonparseerror\ntest -compareall tests/mini/init.ref init-snapshot networks/mini mini\ntest tests/mini/flr.ref get filterLineReachability\ntest tests/mini/bgp.ref get bgpsessionstatus nodes=\"r1.*\", remoteNodes=\"r2.*\"\ntest tests/mini/tf.ref get testFilters headers={\"dstIps\": \"198.51.100.1\"}, nodes=\"host.*\", filters=\"filter.*\"\ntest tests/mini/tr.ref get traceroute startLocation=\"@enter(r2)\", headers={\"dstIps\": \"host1\"}\ntest tests/mini/err.ref -error get error\n",
        ),
    ];
    for &(rel, content) in files {
        fs::write(tmp_dir.join(rel), content).expect("write fixture");
    }

    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_commands_file(&tmp_dir.join("tests/mini/commands"), &tmp_dir)
        .expect("run commands file");

    assert!(
        report.is_clean(),
        "expected clean commands report, got: {:?}",
        report.cases
    );
    assert_eq!(report.summary.passed, 4);
    assert_eq!(report.summary.skipped_unmodeled, 1);

    let mut cache = BatfishSnapshotCache::new();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    let first = cache
        .get_or_load(runner.loader(), &snap_dir)
        .expect("load cached");
    assert!(!cache.is_empty());
    assert_eq!(cache.len(), 1);
    let second = cache
        .get_or_load(runner.loader(), &snap_dir)
        .expect("cache hit");
    assert!(std::sync::Arc::ptr_eq(&first, &second));
    let cached_report = runner
        .run_commands_file_with_cache(&tmp_dir.join("tests/mini/commands"), &tmp_dir, &mut cache)
        .expect("run commands file with cache");
    assert_eq!(cached_report, report);

    fs::remove_dir_all(&tmp_dir).ok();
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_basic_example_parity() {
    let Some(corpus_root) = crate::common::find_corpus_with_subdir(None) else {
        eprintln!(
            "skipping upstream_batfish_basic_example_parity: .cache/batfish-corpus not found"
        );
        return;
    };

    let commands_path = corpus_root.join("tests/basic/commands");
    assert!(
        commands_path.is_file(),
        "missing upstream commands file at {}",
        commands_path.display()
    );

    let runner = BatfishRefTestRunner::new();
    let report = runner
        .run_commands_file(&commands_path, &corpus_root)
        .expect("run upstream tests/basic/commands");

    eprintln!(
        "Upstream tests/basic/commands ParityReport:\n{}",
        report.to_json().expect("serialize report")
    );

    let by_id: std::collections::BTreeMap<&str, &hier_config_batfish_compat::CaseResult> = report
        .cases
        .iter()
        .map(|c| (c.case_id.as_str(), c))
        .collect();

    for required in [
        "filterLineReachability",
        "bgpSessionStatus",
        "testfilters",
        "traceroute-1-2",
        "traceroute-2-1",
        "routes",
    ] {
        let case = by_id
            .get(required)
            .unwrap_or_else(|| panic!("missing required case '{required}' in commands report"));
        assert_eq!(
            case.status,
            CaseStatus::Passed,
            "upstream case '{required}' did not pass: {:?}",
            case.detail
        );
    }
}
