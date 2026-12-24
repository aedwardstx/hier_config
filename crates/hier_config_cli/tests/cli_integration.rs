//! End-to-end integration tests invoking the compiled `hier-config` binary via
//! `std::process::Command`.

#![forbid(unsafe_code)]
#![allow(clippy::assert_is_empty)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_hier-config");

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("execute hier-config binary")
}

fn run_cli_env(args: &[&str], env_key: &str, env_val: &str) -> Output {
    Command::new(BIN)
        .args(args)
        .env(env_key, env_val)
        .output()
        .expect("execute hier-config binary with env")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_two_router_snapshot(dir: &Path) {
    let configs = dir.join("configs");
    fs::create_dir_all(&configs).expect("create configs dir");

    let r1 = "\
hostname r1
interface Loopback0
  ip address 10.0.0.1 255.255.255.255
interface GigabitEthernet0/0
  ip address 10.1.12.1 255.255.255.252
  no shutdown
ip route 10.0.0.2 255.255.255.255 10.1.12.2
";
    let r2 = "\
hostname r2
interface Loopback0
  ip address 10.0.0.2 255.255.255.255
interface GigabitEthernet0/0
  ip address 10.1.12.2 255.255.255.252
  no shutdown
ip route 10.0.0.1 255.255.255.255 10.1.12.1
";
    fs::write(configs.join("r1.cfg"), r1).expect("write r1");
    fs::write(configs.join("r2.cfg"), r2).expect("write r2");
}

#[test]
fn platforms_lists_core_and_extended_codecs() {
    let (out, table_out) = std::thread::scope(|s| {
        let h_json = s.spawn(|| run_cli(&["platforms", "--output", "json"]));
        let h_tbl = s.spawn(|| run_cli(&["platforms", "--output", "table"]));
        (h_json.join().expect("json"), h_tbl.join().expect("table"))
    });
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_str(&out));
    let json: Value = serde_json::from_str(&stdout_str(&out)).expect("valid json");
    let rows = json["rows"].as_array().expect("rows array");
    assert!(rows.len() >= 14, "expected at least 14 core platforms");

    let names: Vec<&str> = rows
        .iter()
        .filter_map(|r| r["values"]["platform"].as_str())
        .collect();
    assert!(names.contains(&"cisco_ios"));
    assert!(names.contains(&"arista_eos"));
    assert!(names.contains(&"juniper_junos"));

    assert_eq!(table_out.status.code(), Some(0));
    let text = stdout_str(&table_out);
    assert!(text.contains('┌'));
    assert!(text.contains("cisco_ios"));
}

#[test]
fn remediate_check_rollback_and_formats() {
    let tmp = TempDir::new().expect("tempdir");
    let running = tmp.path().join("running.cfg");
    let intended = tmp.path().join("intended.cfg");

    fs::write(
        &running,
        "hostname edge1\ninterface GigabitEthernet0/1\n  shutdown\n",
    )
    .expect("write running");
    fs::write(
        &intended,
        "hostname edge1\ninterface GigabitEthernet0/1\n  no shutdown\n",
    )
    .expect("write intended");

    let running_s = running.to_str().unwrap();
    let intended_s = intended.to_str().unwrap();

    let (drift, clean, rollback, xml, json_out) = std::thread::scope(|s| {
        let h_drift = s.spawn(|| {
            run_cli(&[
                "remediate",
                "--platform",
                "cisco_ios",
                running_s,
                intended_s,
                "--check",
            ])
        });
        let h_clean = s.spawn(|| {
            run_cli(&[
                "remediate",
                "--platform",
                "cisco_ios",
                running_s,
                running_s,
                "--check",
            ])
        });
        let h_rollback = s.spawn(|| {
            run_cli(&[
                "remediate",
                "--platform",
                "cisco_ios",
                running_s,
                intended_s,
                "--rollback",
            ])
        });
        let h_xml = s.spawn(|| {
            run_cli(&[
                "remediate",
                "--platform",
                "cisco_ios",
                running_s,
                intended_s,
                "--format",
                "netconf-xml",
            ])
        });
        let h_json = s.spawn(|| {
            run_cli(&[
                "remediate",
                "--platform",
                "cisco_ios",
                running_s,
                intended_s,
                "--format",
                "json",
            ])
        });
        (
            h_drift.join().expect("drift"),
            h_clean.join().expect("clean"),
            h_rollback.join().expect("rollback"),
            h_xml.join().expect("xml"),
            h_json.join().expect("json"),
        )
    });

    // Drift detected -> exit code 2 under --check.
    assert_eq!(drift.status.code(), Some(2));
    assert!(stdout_str(&drift).contains("no shutdown"));

    // Zero drift -> exit code 0 under --check.
    assert_eq!(clean.status.code(), Some(0));

    // Rollback reverses the change.
    assert_eq!(rollback.status.code(), Some(0));
    assert!(stdout_str(&rollback).contains("shutdown"));

    // NETCONF XML format.
    assert_eq!(xml.status.code(), Some(0));
    assert!(stdout_str(&xml).contains("urn:ietf:params:xml:ns:netconf:base:1.0"));

    // JSON format.
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_str(&stdout_str(&json_out)).expect("valid json");
    assert_eq!(parsed["drift"], Value::Bool(true));
}

#[test]
fn future_parse_and_view_commands() {
    let tmp = TempDir::new().expect("tempdir");
    let running = tmp.path().join("running.cfg");
    let rem = tmp.path().join("rem.cfg");

    fs::write(
        &running,
        "hostname core1\ninterface GigabitEthernet0/1\n  description old\n",
    )
    .expect("write running");
    fs::write(&rem, "interface GigabitEthernet0/1\n  description uplink\n").expect("write rem");

    let running_s = running.to_str().unwrap();
    let rem_s = rem.to_str().unwrap();

    let (fut, parsed, view) = std::thread::scope(|s| {
        let h_fut = s.spawn(|| {
            run_cli(&[
                "future",
                "-p",
                "cisco_ios",
                running_s,
                rem_s,
                "--verify-idempotent",
            ])
        });
        let h_parsed =
            s.spawn(|| run_cli(&["parse", "-p", "cisco_ios", running_s, "--to", "json"]));
        let h_view = s.spawn(|| {
            run_cli(&[
                "view",
                "-p",
                "cisco_ios",
                running_s,
                "--section",
                "summary",
                "--output",
                "json",
            ])
        });
        (
            h_fut.join().expect("future"),
            h_parsed.join().expect("parse"),
            h_view.join().expect("view"),
        )
    });

    assert_eq!(fut.status.code(), Some(0), "stderr: {}", stderr_str(&fut));
    assert!(stdout_str(&fut).contains("description uplink"));

    assert_eq!(parsed.status.code(), Some(0));
    let json: Value = serde_json::from_str(&stdout_str(&parsed)).expect("json");
    assert_eq!(json["platform"], "cisco_ios");

    assert_eq!(view.status.code(), Some(0), "stderr: {}", stderr_str(&view));
    let view_json: Value = serde_json::from_str(&stdout_str(&view)).expect("json");
    assert_eq!(view_json["rows"][0]["values"]["hostname"], "core1");
}

#[test]
fn credential_redact_encrypt_decrypt_and_scan_secrets() {
    let tmp = TempDir::new().expect("tempdir");
    let raw_cfg = tmp.path().join("raw.cfg");
    let redacted_cfg = tmp.path().join("redacted.cfg");
    let enc_cfg = tmp.path().join("enc.cfg");

    fs::write(
        &raw_cfg,
        "hostname fw1\nsnmp-server community SuperSecretRO RO\nusername admin secret 0 MyPlainPass\n",
    )
    .expect("write raw");

    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let raw_s = raw_cfg.to_str().unwrap();
    let redacted_s = redacted_cfg.to_str().unwrap();
    let enc_s = enc_cfg.to_str().unwrap();

    // Run the 3 independent credential chains concurrently:
    // 1. scan-secrets --verify-clean
    // 2. redact -> scan-secrets --check-deployable
    // 3. encrypt -> decrypt
    let (dirty, (red, not_deployable), (enc, dec)) = std::thread::scope(|s| {
        let h_dirty = s.spawn(|| {
            run_cli(&[
                "scan-secrets",
                raw_s,
                "-p",
                "cisco_ios",
                "--verify-clean",
                "--output",
                "json",
            ])
        });
        let h_red_chain = s.spawn(|| {
            let red = run_cli_env(
                &[
                    "redact",
                    raw_s,
                    "-o",
                    redacted_s,
                    "-p",
                    "cisco_ios",
                    "--mode",
                    "hmac",
                    "--key-env",
                    "TEST_HCFG_KEY",
                    "--verify-clean",
                ],
                "TEST_HCFG_KEY",
                key,
            );
            let not_deployable = run_cli(&[
                "scan-secrets",
                redacted_s,
                "-p",
                "cisco_ios",
                "--check-deployable",
                "--output",
                "json",
            ]);
            (red, not_deployable)
        });
        let h_enc_chain = s.spawn(|| {
            let enc = run_cli_env(
                &[
                    "encrypt",
                    raw_s,
                    "-o",
                    enc_s,
                    "-p",
                    "cisco_ios",
                    "--key-env",
                    "TEST_HCFG_KEY",
                ],
                "TEST_HCFG_KEY",
                key,
            );
            let dec = run_cli_env(
                &["decrypt", enc_s, "--key-env", "TEST_HCFG_KEY"],
                "TEST_HCFG_KEY",
                key,
            );
            (enc, dec)
        });
        (
            h_dirty.join().expect("dirty"),
            h_red_chain.join().expect("redact chain"),
            h_enc_chain.join().expect("encrypt chain"),
        )
    });

    assert_eq!(dirty.status.code(), Some(2));
    let dirty_json: Value = serde_json::from_str(&stdout_str(&dirty)).expect("json");
    assert_eq!(dirty_json["rows"][0]["values"]["clean"], Value::Bool(false));

    assert_eq!(red.status.code(), Some(0), "stderr: {}", stderr_str(&red));
    let redacted_text = fs::read_to_string(&redacted_cfg).expect("read redacted");
    assert!(redacted_text.contains("$HC_HMAC$"));
    assert!(!redacted_text.contains("SuperSecretRO"));

    assert_eq!(not_deployable.status.code(), Some(2));

    assert_eq!(enc.status.code(), Some(0), "stderr: {}", stderr_str(&enc));
    let enc_text = fs::read_to_string(&enc_cfg).expect("read enc");
    assert!(enc_text.contains("$HC_ENC$"));

    assert_eq!(dec.status.code(), Some(0), "stderr: {}", stderr_str(&dec));
    assert!(stdout_str(&dec).contains("SuperSecretRO"));
}

#[test]
fn model_lower_render_diff_translate_schema_and_validate() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_a = tmp.path().join("a.cfg");
    let cfg_b = tmp.path().join("b.cfg");
    let lowered_json = tmp.path().join("a.device.json");

    fs::write(
        &cfg_a,
        "hostname edge-a\ninterface GigabitEthernet0/1\n  ip address 10.0.0.1 255.255.255.0\n",
    )
    .expect("write a");
    fs::write(
        &cfg_b,
        "hostname edge-b\ninterface GigabitEthernet0/1\n  ip address 10.0.0.2 255.255.255.0\n",
    )
    .expect("write b");

    let a_s = cfg_a.to_str().unwrap();
    let b_s = cfg_b.to_str().unwrap();
    let low_s = lowered_json.to_str().unwrap();

    let ((low, val, ren), diff, trans, schema) = std::thread::scope(|s| {
        let h_lower_chain = s.spawn(|| {
            let low = run_cli(&["model", "lower", "-p", "cisco_ios", a_s, "-o", low_s]);
            let (val, ren) = std::thread::scope(|inner| {
                let h_val =
                    inner.spawn(|| run_cli(&["model", "validate", low_s, "--output", "json"]));
                let h_ren = inner.spawn(|| {
                    run_cli(&[
                        "model",
                        "render",
                        "-p",
                        "cisco_ios",
                        low_s,
                        "--mode",
                        "strict",
                    ])
                });
                (h_val.join().expect("val"), h_ren.join().expect("ren"))
            });
            (low, val, ren)
        });
        let h_diff = s.spawn(|| {
            run_cli(&[
                "model",
                "diff",
                a_s,
                b_s,
                "-p",
                "cisco_ios",
                "--check",
                "--output",
                "json",
            ])
        });
        let h_trans = s.spawn(|| {
            run_cli(&[
                "model",
                "translate",
                a_s,
                "--from",
                "cisco_ios",
                "--to",
                "arista_eos",
            ])
        });
        let h_schema = s.spawn(|| run_cli(&["model", "schema"]));
        (
            h_lower_chain.join().expect("lower chain"),
            h_diff.join().expect("diff"),
            h_trans.join().expect("trans"),
            h_schema.join().expect("schema"),
        )
    });

    assert_eq!(low.status.code(), Some(0), "stderr: {}", stderr_str(&low));
    assert_eq!(val.status.code(), Some(0), "stderr: {}", stderr_str(&val));
    assert_eq!(ren.status.code(), Some(0), "stderr: {}", stderr_str(&ren));
    assert!(stdout_str(&ren).contains("hostname edge-a"));

    assert_eq!(diff.status.code(), Some(2));

    assert_eq!(
        trans.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&trans)
    );
    assert!(stdout_str(&trans).contains("hostname edge-a"));

    assert_eq!(schema.status.code(), Some(0));
    let schema_json: Value = serde_json::from_str(&stdout_str(&schema)).expect("schema json");
    assert!(schema_json.get("$schema").is_some());
}

#[test]
fn residuals_single_file_and_fleet_with_epistemic_gate() {
    let tmp = TempDir::new().expect("tempdir");
    let clean_cfg = tmp.path().join("clean.cfg");
    fs::write(
        &clean_cfg,
        "hostname clean1\ninterface GigabitEthernet0/1\n  ip address 10.0.0.1 255.255.255.0\n",
    )
    .expect("write clean");

    let ok = run_cli(&[
        "residuals",
        clean_cfg.to_str().unwrap(),
        "-p",
        "cisco_ios",
        "--show-lines",
        "--require-proven",
        "--output",
        "json",
    ]);
    assert_eq!(ok.status.code(), Some(0), "stderr: {}", stderr_str(&ok));

    // Fleet directory mode with --by-platform --top 5.
    let snap = tmp.path().join("snap");
    write_two_router_snapshot(&snap);
    let fleet = run_cli(&[
        "residuals",
        snap.to_str().unwrap(),
        "--by-platform",
        "--top",
        "5",
        "--output",
        "json",
    ]);
    assert_eq!(
        fleet.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&fleet)
    );
}

#[test]
fn trace_reach_and_topology_on_live_snapshot() {
    let tmp = TempDir::new().expect("tempdir");
    write_two_router_snapshot(tmp.path());

    let snap_s = tmp.path().to_str().unwrap();
    let (tr, reach, topo) = std::thread::scope(|s| {
        let h_tr = s.spawn(|| {
            run_cli(&[
                "trace", "-s", snap_s, "--src", "r1", "--dst", "10.0.0.2", "--proto", "icmp",
                "--output", "json",
            ])
        });
        let h_reach = s.spawn(|| {
            run_cli(&[
                "reach",
                "-s",
                snap_s,
                "--src",
                "r1",
                "--dst",
                "10.0.0.2/32",
                "--output",
                "json",
            ])
        });
        let h_topo = s.spawn(|| run_cli(&["topology", "-s", snap_s, "--format", "mermaid"]));
        (
            h_tr.join().expect("trace"),
            h_reach.join().expect("reach"),
            h_topo.join().expect("topo"),
        )
    });

    assert_eq!(tr.status.code(), Some(0), "stderr: {}", stderr_str(&tr));
    let tr_json: Value = serde_json::from_str(&stdout_str(&tr)).expect("trace json");
    assert!(!tr_json["rows"].as_array().expect("rows").is_empty());

    assert_eq!(
        reach.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&reach)
    );

    assert_eq!(topo.status.code(), Some(0), "stderr: {}", stderr_str(&topo));
    let mermaid = stdout_str(&topo);
    assert!(mermaid.starts_with("graph LR"));
    assert!(mermaid.contains("r1"));
    assert!(mermaid.contains("r2"));
}

#[test]
fn query_catalog_and_post_processing_on_live_snapshot() {
    let tmp = TempDir::new().expect("tempdir");
    write_two_router_snapshot(tmp.path());

    let snap_s = tmp.path().to_str().unwrap();
    let (list, csv, md) = std::thread::scope(|s| {
        let h_list = s.spawn(|| run_cli(&["query", "--list", "--output", "json"]));
        let h_csv = s.spawn(|| {
            run_cli(&[
                "q",
                "node_properties",
                "-s",
                snap_s,
                "--where",
                "node == r1",
                "--select",
                "node",
                "--output",
                "csv",
            ])
        });
        let h_md = s.spawn(|| {
            run_cli(&[
                "query",
                "node_properties",
                "-s",
                snap_s,
                "--limit",
                "1",
                "--output",
                "markdown",
            ])
        });
        (
            h_list.join().expect("list"),
            h_csv.join().expect("csv"),
            h_md.join().expect("md"),
        )
    });

    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_str(&stdout_str(&list)).expect("list json");
    let qnames: Vec<&str> = list_json["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["values"]["question"].as_str())
        .collect();
    assert!(qnames.contains(&"dhcp_relay_reachability"));
    assert!(qnames.contains(&"device_service_reachability"));
    assert!(qnames.contains(&"inferred_arp_nd"));

    assert_eq!(csv.status.code(), Some(0), "stderr: {}", stderr_str(&csv));
    let csv_text = stdout_str(&csv);
    assert!(csv_text.contains("node"));
    assert!(csv_text.contains("r1"));
    assert!(!csv_text.contains("r2"));

    assert_eq!(md.status.code(), Some(0));
    assert!(stdout_str(&md).contains("| --- |"));
}

#[test]
fn audit_pass_and_fail_with_sarif_and_junit() {
    let tmp = TempDir::new().expect("tempdir");
    write_two_router_snapshot(tmp.path());

    // Passing policy: no forwarding loops.
    let pass_policy = tmp.path().join("pass.json");
    fs::write(
        &pass_policy,
        r#"{"assertions":[{"name":"no_loops","type":"no_forwarding_loops"}]}"#,
    )
    .expect("write pass policy");

    // Failing policy: require BGP session between r1 and r2 (none configured) -> exit code 2.
    let fail_policy = tmp.path().join("fail.json");
    fs::write(
        &fail_policy,
        r#"{"assertions":[{"name":"bgp_r1_r2","type":"bgp_adjacency","device_a":"r1","device_b":"r2"}]}"#,
    )
    .expect("write fail policy");

    let snap_str = tmp.path().to_str().unwrap();
    let pass_str = pass_policy.to_str().unwrap();
    let fail_str = fail_policy.to_str().unwrap();

    let (ok, sarif, junit) = std::thread::scope(|s| {
        let h_ok = s.spawn(|| {
            run_cli(&[
                "audit", "-s", snap_str, "--policy", pass_str, "--output", "json",
            ])
        });
        let h_sarif = s.spawn(|| {
            run_cli(&[
                "audit", "-s", snap_str, "--policy", fail_str, "--output", "sarif",
            ])
        });
        let h_junit = s.spawn(|| {
            run_cli(&[
                "audit", "-s", snap_str, "--policy", fail_str, "--output", "junit",
            ])
        });
        (
            h_ok.join().expect("ok thread"),
            h_sarif.join().expect("sarif thread"),
            h_junit.join().expect("junit thread"),
        )
    });

    assert_eq!(ok.status.code(), Some(0), "stderr: {}", stderr_str(&ok));

    assert_eq!(sarif.status.code(), Some(2));
    let sarif_json: Value = serde_json::from_str(&stdout_str(&sarif)).expect("sarif json");
    assert_eq!(sarif_json["version"], "2.1.0");
    assert_eq!(
        sarif_json["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        1
    );

    assert_eq!(junit.status.code(), Some(2));
    let junit_xml = stdout_str(&junit);
    assert!(junit_xml.contains("<testsuite"));
    assert!(junit_xml.contains("<failure"));
}

#[test]
fn completions_generates_scripts_for_all_shells() {
    let cases = [
        ("bash", "complete -F _hcfg_completions"),
        ("zsh", "#compdef hcfg"),
        ("fish", "complete -c hcfg -n '__fish_use_subcommand'"),
        ("elvish", "set edit:completion:arg-completer[hcfg]"),
        (
            "powershell",
            "Register-ArgumentCompleter -Native -CommandName 'hcfg'",
        ),
    ];

    let (outputs, custom, bad) = std::thread::scope(|s| {
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = cases
            .iter()
            .map(|&(shell, marker)| {
                s.spawn(move || (shell, marker, run_cli(&["completions", shell])))
            })
            .collect();
        let h_custom = s.spawn(|| run_cli(&["completions", "zsh", "--bin", "hier-config"]));
        let h_bad = s.spawn(|| run_cli(&["completions", "tcsh"]));
        let outs: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("shell"))
            .collect();
        (
            outs,
            h_custom.join().expect("custom"),
            h_bad.join().expect("bad"),
        )
    });

    for (shell, marker, out) in outputs {
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell={shell} stderr: {}",
            stderr_str(&out)
        );
        let script = stdout_str(&out);
        assert!(
            script.contains(marker),
            "shell={shell} missing marker '{marker}' in:\n{script}"
        );
        assert!(
            script.contains("remediate"),
            "shell={shell} missing remediate"
        );
        assert!(
            script.contains("scenario"),
            "shell={shell} missing scenario"
        );
        assert!(script.contains("serve"), "shell={shell} missing serve");
        assert!(script.contains("mcp"), "shell={shell} missing mcp");
    }

    // Custom --bin hier-config
    assert_eq!(custom.status.code(), Some(0));
    let custom_script = stdout_str(&custom);
    assert!(custom_script.contains("#compdef hier-config"));
    assert!(custom_script.contains("compdef _hier_config hier-config"));

    // Unknown shell -> exit code 1.
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn residuals_agent_bundle_single_file_and_fleet() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = tmp.path().join("edge01.cfg");
    fs::write(
        &cfg,
        "\
hostname customer-secret-edge01
interface GigabitEthernet0/0
  ip address 192.0.2.1 255.255.255.252
  no shutdown
custom-unmodeled-routing-feature 10.20.30.40 peer 10.20.30.41
",
    )
    .expect("write cfg");

    // Single-file --agent-bundle
    let single = run_cli(&[
        "residuals",
        cfg.to_str().unwrap(),
        "--platform",
        "cisco_ios",
        "--agent-bundle",
        "--top",
        "10",
    ]);
    assert_eq!(
        single.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&single)
    );
    let single_json: Value = serde_json::from_str(&stdout_str(&single)).expect("bundle json");
    assert_eq!(single_json["schema_version"], 1);
    assert_eq!(single_json["privacy_audit"]["passed"], true);
    assert!(
        !stdout_str(&single).contains("customer-secret-edge01"),
        "customer hostname must never leak into agent bundle"
    );

    // Fleet snapshot --agent-bundle
    let fleet_dir = tmp.path().join("fleet");
    write_two_router_snapshot(&fleet_dir);
    let fleet = run_cli(&[
        "residuals",
        fleet_dir.to_str().unwrap(),
        "--agent-bundle",
        "--top",
        "5",
    ]);
    assert_eq!(
        fleet.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&fleet)
    );
    let fleet_json: Value = serde_json::from_str(&stdout_str(&fleet)).expect("fleet bundle json");
    assert_eq!(fleet_json["schema_version"], 1);
    assert_eq!(fleet_json["privacy_audit"]["passed"], true);
}

#[test]
fn scenario_runner_with_verify_lazy_parity_and_failure_exit_code() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scenario_path = manifest_dir.join("../../testdata/scenarios/native/bgp_session_mcdc.json");

    // Failing scenario -> exit code 2.
    let tmp = TempDir::new().expect("tempdir");
    let failing = tmp.path().join("failing_scenario.json");
    fs::write(
        &failing,
        r#"{
  "schema_version": 1,
  "name": "failing_test_scenario",
  "devices": [
    {
      "name": "r1",
      "platform": "CISCO_IOS",
      "config": "hostname r1\ninterface Loopback0\n  ip address 10.0.0.1 255.255.255.255\n"
    }
  ],
  "checks": [
    {
      "id": "expect_impossible_row_count",
      "question": "node_properties",
      "params": {},
      "expect": { "row_count": 99 }
    }
  ]
}"#,
    )
    .expect("write failing scenario");

    let ok_s = scenario_path.to_str().unwrap();
    let fail_s = failing.to_str().unwrap();
    let (ok, fail, missing) = std::thread::scope(|s| {
        let h_ok =
            s.spawn(|| run_cli(&["scenario", ok_s, "--verify-lazy-parity", "--output", "json"]));
        let h_fail = s.spawn(|| {
            run_cli(&[
                "scenario",
                fail_s,
                "--verify-lazy-parity",
                "--output",
                "json",
            ])
        });
        let h_missing = s.spawn(|| run_cli(&["scenario", "/nonexistent/path/scenario.json"]));
        (
            h_ok.join().expect("ok"),
            h_fail.join().expect("fail"),
            h_missing.join().expect("missing"),
        )
    });

    assert_eq!(ok.status.code(), Some(0), "stderr: {}", stderr_str(&ok));
    let json: Value = serde_json::from_str(&stdout_str(&ok)).expect("scenario json");
    let rows = json["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["values"]["status"], "PASS");
    assert_eq!(rows[0]["values"]["lazy_parity"], "PASS");
    assert_eq!(rows[0]["values"]["checks_failed"], 0);

    assert_eq!(fail.status.code(), Some(2), "stderr: {}", stderr_str(&fail));
    let fail_json: Value = serde_json::from_str(&stdout_str(&fail)).expect("fail scenario json");
    assert_eq!(fail_json["rows"][0]["values"]["status"], "FAIL");
    assert_eq!(fail_json["rows"][0]["values"]["lazy_parity"], "PASS");
    assert_eq!(fail_json["rows"][0]["values"]["checks_failed"], 1);

    assert_eq!(missing.status.code(), Some(1));
}

#[test]
fn serve_argument_parsing_wiring_and_bind_validation() {
    use clap::Parser as _;
    use hier_config_cli::cli::{Cli, Command as CliCommand};

    let serve_help = run_cli(&["serve", "--help"]);
    assert_eq!(serve_help.status.code(), Some(0));
    let serve_help_text = stdout_str(&serve_help);
    assert!(serve_help_text.contains("--listen"));
    assert!(serve_help_text.contains("--config"));
    assert!(serve_help_text.contains("--enable-mcp"));

    let tmp = TempDir::new().expect("tempdir");
    write_two_router_snapshot(tmp.path());
    let snap_str = tmp.path().to_str().unwrap();

    let parsed_serve = Cli::try_parse_from([
        "hcfg",
        "serve",
        "--listen",
        "127.0.0.1:9091",
        "--snapshot",
        snap_str,
        "--read-only",
        "--enable-mcp",
    ])
    .expect("parse serve args");
    match parsed_serve.command {
        CliCommand::Serve(args) => {
            let server_cli = args.to_server_cli();
            assert_eq!(server_cli.bind.to_string(), "127.0.0.1:9091");
            assert!(server_cli.read_only);
            assert!(server_cli.enable_mcp);
            let state = server_cli.build_app_state().expect("build serve AppState");
            assert!(state.auth.read_only);
            assert!(state.enable_mcp);
        }
        other => panic!("expected Command::Serve, got {other:?}"),
    }

    // Refuses insecure non-loopback bind without --allow-insecure-bind (exit code 1).
    let insecure = run_cli(&["serve", "--listen", "0.0.0.0:8080"]);
    assert_eq!(insecure.status.code(), Some(1));
}

#[test]
fn mcp_help_and_stdio_initialize_handshake() {
    use std::io::Write as _;
    use std::process::Stdio;

    let mcp_help = run_cli(&["mcp", "--help"]);
    assert_eq!(mcp_help.status.code(), Some(0));
    let mcp_help_text = stdout_str(&mcp_help);
    assert!(mcp_help_text.contains("--snapshot"));
    assert!(mcp_help_text.contains("--read-only"));

    let tmp = TempDir::new().expect("tempdir");
    write_two_router_snapshot(tmp.path());
    let snap_str = tmp.path().to_str().unwrap();

    let mut child = Command::new(BIN)
        .args(["mcp", "--snapshot", snap_str, "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hier-config mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"cli-test","version":"1.0"}}}}}}"#
        )
        .expect("write initialize request");
    }

    let output = child.wait_with_output().expect("wait for mcp exit");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&output)
    );
    let stdout = stdout_str(&output);
    let resp: Value = serde_json::from_str(stdout.trim()).expect("valid JSON-RPC response");
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert!(resp["result"]["serverInfo"].is_object());
}

#[test]
fn index_build_verify_inspect_and_demand_driven_cli_stats() {
    let tmp = TempDir::new().expect("tempdir");
    let snap = tmp.path().join("snap");
    let cfgs = snap.join("configs");
    fs::create_dir_all(&cfgs).expect("mkdir configs");

    // Two isolated sites so scoped audit/diff skips unrelated devices.
    fs::write(
        cfgs.join("r1.cfg"),
        "hostname r1\ninterface Ethernet1\n ip address 10.0.0.1 255.255.255.252\n",
    )
    .expect("r1");
    fs::write(
        cfgs.join("r2.cfg"),
        "hostname r2\ninterface Ethernet1\n ip address 10.0.0.2 255.255.255.252\n",
    )
    .expect("r2");
    fs::write(
        cfgs.join("iso1.cfg"),
        "hostname iso1\ninterface Ethernet1\n ip address 192.168.100.1 255.255.255.252\n",
    )
    .expect("iso1");
    fs::write(
        cfgs.join("iso2.cfg"),
        "hostname iso2\ninterface Ethernet1\n ip address 192.168.200.1 255.255.255.252\n",
    )
    .expect("iso2");

    let snap_s = snap.to_str().unwrap();

    // 1. index build
    let built = run_cli(&["index", "build", snap_s, "--json"]);
    assert_eq!(
        built.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&built)
    );
    let built_json: Value = serde_json::from_str(&stdout_str(&built)).expect("build json");
    assert_eq!(built_json["devices"], 4);
    assert!(cfgs.join(".hier_index").is_file());

    // 2. index verify (--verify-hashes)
    let verified = run_cli(&["index", "verify", snap_s, "--verify-hashes", "--json"]);
    assert_eq!(
        verified.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&verified)
    );
    let ver_json: Value = serde_json::from_str(&stdout_str(&verified)).expect("verify json");
    assert_eq!(ver_json["valid"], true);
    assert_eq!(ver_json["devices"], 4);

    // 3. index inspect
    let inspected = run_cli(&["index", "inspect", snap_s, "--json"]);
    assert_eq!(
        inspected.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&inspected)
    );
    let insp_json: Value = serde_json::from_str(&stdout_str(&inspected)).expect("inspect json");
    assert_eq!(insp_json["magic"], "HCIDX001");
    assert_eq!(insp_json["devices"], 4);

    // 4. Demand-driven scoped audit skips unrelated devices (skipped > 0)
    let policy_path = tmp.path().join("policy.json");
    let suite = hier_config_questions::NetworkAuditSuite::new().with_assertion(
        "r1-r2-l3",
        hier_config_questions::NetworkAssertion::L3Adjacency {
            device_a: "r1".to_string(),
            device_b: "r2".to_string(),
        },
    );
    fs::write(&policy_path, serde_json::to_string(&suite).expect("json")).expect("policy");
    let audit = run_cli(&[
        "audit",
        "-s",
        snap_s,
        "--policy",
        policy_path.to_str().unwrap(),
        "--stats",
        "--output",
        "json",
    ]);
    assert_eq!(
        audit.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&audit)
    );
    let audit_err = stderr_str(&audit);
    assert!(
        audit_err.contains("skipped=2"),
        "expected demand-driven audit to skip 2 unrelated devices, got: {audit_err}"
    );

    // 5. Modify one file -> index verify detects staleness with exit code 2
    fs::write(
        cfgs.join("r1.cfg"),
        "hostname r1\ninterface Ethernet1\n ip address 10.0.0.1 255.255.255.252\n description edited\n",
    )
    .expect("edit r1");
    let stale = run_cli(&["index", "verify", snap_s, "--verify-hashes", "--json"]);
    assert_eq!(
        stale.status.code(),
        Some(2),
        "stderr: {}",
        stderr_str(&stale)
    );
}

#[test]
fn query_differential_fork_and_count_assertions() {
    let tmp = TempDir::new().expect("tempdir");
    let ref_dir = tmp.path().join("ref");
    let cand_dir = tmp.path().join("cand");
    write_two_router_snapshot(&ref_dir);
    write_two_router_snapshot(&cand_dir);

    // Add a new static route in candidate so differential `routes` detects a diff.
    let cand_r1 = cand_dir.join("configs/r1.cfg");
    let mut r1_text = fs::read_to_string(&cand_r1).expect("read r1");
    r1_text.push_str("ip route 203.0.113.0 255.255.255.0 10.1.12.2\n");
    fs::write(&cand_r1, r1_text).expect("write cand r1");

    let ref_s = ref_dir.to_str().unwrap();
    let cand_s = cand_dir.to_str().unwrap();

    // Identical reference vs reference -> exit 0, zero diff rows.
    let same = run_cli(&[
        "query",
        "routes",
        "-s",
        ref_s,
        "--reference",
        ref_s,
        "--output",
        "json",
    ]);
    assert_eq!(same.status.code(), Some(0), "stderr: {}", stderr_str(&same));
    let same_json: Value = serde_json::from_str(&stdout_str(&same)).expect("same json");
    assert_eq!(same_json["rows"].as_array().expect("rows").len(), 0);

    // Candidate vs reference -> exit 2 on detected diff.
    let diff = run_cli(&[
        "query",
        "routes",
        "-s",
        cand_s,
        "--reference",
        ref_s,
        "--output",
        "json",
    ]);
    assert_eq!(diff.status.code(), Some(2), "stderr: {}", stderr_str(&diff));
    let diff_json: Value = serde_json::from_str(&stdout_str(&diff)).expect("diff json");
    assert_eq!(diff_json["rows"].as_array().expect("rows").len(), 1);

    // --exclude-one-table-keys filters out the added route -> exit 0.
    let excl = run_cli(&[
        "query",
        "routes",
        "-s",
        cand_s,
        "--reference",
        ref_s,
        "--exclude-one-table-keys",
        "--output",
        "json",
    ]);
    assert_eq!(excl.status.code(), Some(0), "stderr: {}", stderr_str(&excl));

    // --fork inline JSON (deactivate r2) -> exit 2 on diff.
    let forked = run_cli(&[
        "query",
        "node_properties",
        "-s",
        ref_s,
        "--fork",
        r#"{"deactivate_nodes":["r2"]}"#,
        "--output",
        "json",
    ]);
    assert_eq!(
        forked.status.code(),
        Some(2),
        "stderr: {}",
        stderr_str(&forked)
    );

    // --assert-num-results 2 matches two routers (exit 0); --assert-zero-results fails (exit 2).
    let num_ok = run_cli(&[
        "query",
        "node_properties",
        "-s",
        ref_s,
        "--assert-num-results",
        "2",
    ]);
    assert_eq!(
        num_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&num_ok)
    );
    let zero_fail = run_cli(&[
        "query",
        "node_properties",
        "-s",
        ref_s,
        "--assert-zero-results",
    ]);
    assert_eq!(zero_fail.status.code(), Some(2));
}

#[test]
fn audit_differential_and_soft_severity_outputs() {
    let tmp = TempDir::new().expect("tempdir");
    let ref_dir = tmp.path().join("ref");
    let cand_dir = tmp.path().join("cand");
    write_two_router_snapshot(&ref_dir);
    write_two_router_snapshot(&cand_dir);

    let cand_r1 = cand_dir.join("configs/r1.cfg");
    let mut r1_text = fs::read_to_string(&cand_r1).expect("read r1");
    r1_text.push_str("ip route 203.0.113.0 255.255.255.0 10.1.12.2\n");
    fs::write(&cand_r1, r1_text).expect("write cand r1");

    // Soft-severity failing assertion -> exit 0, JUnit has no <failure>, SARIF has warning.
    let soft_policy = tmp.path().join("soft_policy.json");
    fs::write(
        &soft_policy,
        r#"{
  "assertions": [
    {
      "name": "soft-missing-route",
      "severity": "soft",
      "category": "routing",
      "type": "has_route",
      "node": "r1",
      "vrf": null,
      "prefix": "203.0.113.0/24"
    }
  ]
}"#,
    )
    .expect("write soft policy");

    // Differential RouteStability policy (max_changes: 0).
    let diff_policy = tmp.path().join("diff_policy.json");
    fs::write(
        &diff_policy,
        r#"{
  "assertions": [
    {
      "name": "zero-route-churn",
      "type": "route_stability",
      "nodes": ["r1"],
      "vrfs": [],
      "max_changes": 0
    }
  ]
}"#,
    )
    .expect("write diff policy");

    let ref_s = ref_dir.to_str().unwrap();
    let cand_s = cand_dir.to_str().unwrap();
    let soft_s = soft_policy.to_str().unwrap();
    let diff_s = diff_policy.to_str().unwrap();

    let soft_sarif = run_cli(&[
        "audit", "-s", ref_s, "--policy", soft_s, "--output", "sarif",
    ]);
    assert_eq!(
        soft_sarif.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&soft_sarif)
    );
    let sarif_json: Value = serde_json::from_str(&stdout_str(&soft_sarif)).expect("sarif json");
    assert_eq!(sarif_json["runs"][0]["results"][0]["level"], "warning");

    let soft_junit = run_cli(&[
        "audit", "-s", ref_s, "--policy", soft_s, "--output", "junit",
    ]);
    assert_eq!(soft_junit.status.code(), Some(0));
    let junit_xml = stdout_str(&soft_junit);
    assert!(!junit_xml.contains("<failure"));
    assert!(junit_xml.contains("WARN (soft)"));

    let diff_pass = run_cli(&[
        "audit",
        "-s",
        ref_s,
        "--reference",
        ref_s,
        "--policy",
        diff_s,
    ]);
    assert_eq!(
        diff_pass.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&diff_pass)
    );

    let diff_fail = run_cli(&[
        "audit",
        "-s",
        cand_s,
        "--reference",
        ref_s,
        "--policy",
        diff_s,
    ]);
    assert_eq!(
        diff_fail.status.code(),
        Some(2),
        "stderr: {}",
        stderr_str(&diff_fail)
    );
}
