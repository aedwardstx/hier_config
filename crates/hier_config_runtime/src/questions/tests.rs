use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_dataplane::Dataplane;
use hier_config_questions::{
    FileParseStatusQuestion, NodePropertiesQuestion, ViConversionStatusQuestion,
};
use hier_config_questions_core::{
    AnswerColumnType, AnswerTable, AnswerValue, FleetUnknownsSummaryQuestion, IpVersion,
};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use super::inferred_tables::{
    build_evpn_esi_df_table, build_inferred_arp_nd_table, build_multicast_mfib_table,
    build_vrf_leaks_table, row_str_opt,
};
use super::lazy::lazy_inventory_answer_table;
use super::params::parse_header_constraint;
use super::{SUPPORTED_QUESTIONS, dispatch_question};

use crate::datasets::load_snapshot_dir;

#[test]
fn supported_questions_is_sorted_and_includes_service_reachability() {
    assert!(
        SUPPORTED_QUESTIONS.windows(2).all(|w| w[0] < w[1]),
        "SUPPORTED_QUESTIONS must stay strictly sorted for binary_search"
    );
    assert!(
        SUPPORTED_QUESTIONS
            .binary_search(&"dhcp_relay_reachability")
            .is_ok()
    );
    assert!(
        SUPPORTED_QUESTIONS
            .binary_search(&"device_service_reachability")
            .is_ok()
    );
}

#[test]
fn dispatch_dhcp_relay_and_device_service_reachability() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    let access_cfg = "\
hostname access1
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface Vlan10
 ip address 10.1.10.1 255.255.255.0
 ip helper-address 10.50.0.10
!
interface GigabitEthernet0/0
 ip address 10.50.0.1 255.255.255.0
!
ntp source Loopback0
ntp server 10.50.0.10
logging source-interface Loopback0
logging host 10.50.0.10
ip name-server 10.50.0.10
!
end
";
    let server_cfg = "\
hostname dhcp1
!
interface GigabitEthernet0/0
 ip address 10.50.0.10 255.255.255.0
!
ip route 10.1.10.0 255.255.255.0 10.50.0.1
ip route 10.255.0.1 255.255.255.255 10.50.0.1
!
end
";
    std::fs::write(cfg_dir.join("access1.cfg"), access_cfg).expect("write access1");
    std::fs::write(cfg_dir.join("dhcp1.cfg"), server_cfg).expect("write dhcp1");

    let ds = load_snapshot_dir("dhcp-mgmt-test", dir.path()).expect("load snapshot");

    let dhcp_tbl = dispatch_question(&ds, "dhcp_relay_reachability", &[], &Value::Null)
        .expect("dispatch dhcp_relay_reachability");
    assert_eq!(dhcp_tbl.len(), 1);
    let row = &dhcp_tbl.rows()[0];
    assert_eq!(
        row.get("node"),
        Some(&AnswerValue::String("access1".to_string()))
    );
    assert_eq!(
        row.get("giaddr"),
        Some(&AnswerValue::String("10.1.10.1".to_string()))
    );
    assert_eq!(
        row.get("dhcp_server"),
        Some(&AnswerValue::String("10.50.0.10".to_string()))
    );
    assert_eq!(row.get("reachable"), Some(&AnswerValue::Bool(true)));

    let svc_tbl = dispatch_question(&ds, "device_service_reachability", &[], &Value::Null)
        .expect("dispatch device_service_reachability");
    assert_eq!(svc_tbl.len(), 3);
    for r in svc_tbl.rows() {
        assert_eq!(
            r.get("reachable"),
            Some(&AnswerValue::Bool(true)),
            "row should be reachable: {r:?}"
        );
    }

    let ntp_only = dispatch_question(
        &ds,
        "device_service_reachability",
        &[],
        &serde_json::json!({ "services": ["ntp"] }),
    )
    .expect("dispatch filtered device_service_reachability");
    assert_eq!(ntp_only.len(), 1);
    assert_eq!(
        ntp_only.rows()[0].get("service"),
        Some(&AnswerValue::String("ntp".to_string()))
    );
}

#[test]
fn dispatch_segmentation_questions_and_assertion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
    std::fs::write(
        cfg_dir.join("store-rtr.cfg"),
        "hostname store-rtr\ninterface GigabitEthernet0/0\n ip address 10.10.50.1 255.255.255.0\n no shutdown\ninterface GigabitEthernet0/1\n ip address 10.10.10.1 255.255.255.0\n no shutdown\n",
    )
    .expect("write cfg");
    let ds = load_snapshot_dir("segmentation-test", dir.path()).expect("load snapshot");
    let params = serde_json::json!({
        "as_of": "2026-06-01",
        "policy": {
            "zones": [
                {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
                {"id": "CORP", "selectors": ["prefix=10.10.10.0/24"]}
            ]
        }
    });
    let col = |t: &AnswerTable, c: &str| -> BTreeSet<String> {
        t.rows()
            .iter()
            .filter_map(|r| match r.get(c) {
                Some(AnswerValue::String(s)) => Some(s.clone()),
                _ => None,
            })
            .collect()
    };
    let audit = dispatch_question(&ds, "segmentation_audit", &[], &params).expect("audit");
    assert!(col(&audit, "check").contains("pci_inbound_contagion"));
    let proofs = dispatch_question(&ds, "segmentation_proofs", &[], &params).expect("proofs");
    assert!(col(&proofs, "status").contains("leak"));
    let scope = dispatch_question(&ds, "pci_scope", &[], &params).expect("scope");
    assert!(col(&scope, "tier").contains("connected_to"));
    let cands = dispatch_question(&ds, "scope_reduction", &[], &params).expect("candidates");
    assert_eq!(col(&cands, "zone"), BTreeSet::from(["CORP".to_string()]));
    let pack = dispatch_question(&ds, "segmentation_prune_pack", &[], &params).expect("pack");
    assert!(pack.is_empty());

    let mut assertion = params;
    assertion["kind"] = Value::from("segmentation_compliant");
    let res = dispatch_question(&ds, "assertions", &[], &assertion).expect("assertion");
    assert_eq!(res.rows()[0].get("passed"), Some(&AnswerValue::Bool(false)));

    let err = dispatch_question(&ds, "segmentation_audit", &[], &Value::Null)
        .expect_err("missing policy");
    assert!(err.to_string().contains("policy"), "{err}");
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn dispatch_crypto_posture_and_assertion_clean() {
    assert!(
        SUPPORTED_QUESTIONS.binary_search(&"crypto_posture").is_ok(),
        "crypto_posture must be registered in sorted SUPPORTED_QUESTIONS"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");

    let weak_cfg = "\
hostname weak-gw
!
ip ssh version 1
!
snmp-server community public RW
!
crypto isakmp policy 10
 encr 3des
 hash md5
 group 2
!
line vty 0 4
 transport input telnet ssh
!
end
";
    let clean_cfg = "\
hostname clean-gw
!
ip ssh version 2
!
line vty 0 4
 transport input ssh
!
end
";
    std::fs::write(cfg_dir.join("weak-gw.cfg"), weak_cfg).expect("write weak-gw");
    std::fs::write(cfg_dir.join("clean-gw.cfg"), clean_cfg).expect("write clean-gw");

    let ds = load_snapshot_dir("crypto-hygiene-test", dir.path()).expect("load snapshot");

    let full_tbl = dispatch_question(&ds, "crypto_posture", &[], &Value::Null)
        .expect("dispatch crypto_posture");
    assert!(!full_tbl.is_empty());
    let kinds: BTreeSet<&str> = full_tbl
        .rows()
        .iter()
        .filter_map(|r| match r.get("finding_kind") {
            Some(AnswerValue::String(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(kinds.contains("ikev1_enabled"));
    assert!(kinds.contains("weak_vpn_cipher"));
    assert!(kinds.contains("weak_vpn_hash"));
    assert!(kinds.contains("weak_dh_group"));
    assert!(kinds.contains("ssh_v1_enabled"));
    assert!(kinds.contains("cleartext_management_protocol"));
    assert!(kinds.contains("weak_snmp_version"));

    // Filter by min_severity = critical and profiles = PCI-DSS-4.0
    let crit_tbl = dispatch_question(
        &ds,
        "crypto_posture",
        &[],
        &serde_json::json!({
            "profiles": ["PCI-DSS-4.0"],
            "min_severity": "critical",
            "cert_expiry_warning_days": 30,
            "reference_epoch_secs": 1_780_000_000
        }),
    )
    .expect("dispatch filtered crypto_posture");
    assert!(!crit_tbl.is_empty());
    assert!(
        crit_tbl
            .rows()
            .iter()
            .all(|r| { r.get("severity") == Some(&AnswerValue::String("critical".to_string())) })
    );

    // Dispatch crypto_posture with include_remediation=true
    let with_rem_tbl = dispatch_question(
        &ds,
        "crypto_posture",
        &[],
        &serde_json::json!({ "include_remediation": true }),
    )
    .expect("dispatch crypto_posture with include_remediation");
    assert!(!with_rem_tbl.is_empty());
    assert!(with_rem_tbl.rows().iter().all(|r| {
        matches!(
            r.get("remediation_commands"),
            Some(AnswerValue::List(cmds)) if !cmds.is_empty()
        ) && matches!(
            r.get("rollback_commands"),
            Some(AnswerValue::List(cmds)) if !cmds.is_empty()
        )
    }));

    // Dispatch standalone crypto_remediation_plan question
    assert!(
        SUPPORTED_QUESTIONS
            .binary_search(&"crypto_remediation_plan")
            .is_ok(),
        "crypto_remediation_plan must be registered in sorted SUPPORTED_QUESTIONS"
    );
    let plan_tbl = dispatch_question(&ds, "crypto_remediation_plan", &[], &Value::Null)
        .expect("dispatch crypto_remediation_plan");
    assert!(!plan_tbl.is_empty());
    assert!(plan_tbl.rows().iter().all(|r| {
        matches!(
            r.get("stages"),
            Some(AnswerValue::List(s)) if !s.is_empty()
        ) && matches!(
            r.get("rollback_stages"),
            Some(AnswerValue::List(rb)) if !rb.is_empty()
        )
    }));

    // Assertion fails on weak-gw and passes on clean-gw
    let fail_assert = dispatch_question(
        &ds,
        "assertions",
        &[],
        &serde_json::json!({ "kind": "crypto_posture_clean", "nodes": ["weak-gw"] }),
    )
    .expect("dispatch failing crypto_posture_clean assertion");
    assert_eq!(
        fail_assert.rows()[0].get("passed"),
        Some(&AnswerValue::Bool(false))
    );

    let pass_assert = dispatch_question(
        &ds,
        "assertions",
        &[],
        &serde_json::json!({ "kind": "crypto_posture_clean", "nodes": ["clean-gw"] }),
    )
    .expect("dispatch passing crypto_posture_clean assertion");
    assert_eq!(
        pass_assert.rows()[0].get("passed"),
        Some(&AnswerValue::Bool(true))
    );
}

#[cfg(test)]
mod inferred_tables_tests {
    use super::*;
    use std::net::Ipv4Addr;

    use hier_config_ir::{
        DeviceConfig, Ipv4Prefix, NeutralConfig, NeutralInterface, ResidualConfig, StaticArpEntry,
    };

    #[test]
    fn supported_questions_includes_inferred_tables() {
        for slug in [
            "evpn_esi_df",
            "inferred_arp_nd",
            "multicast_mfib",
            "vrf_leaks",
            "vxlan_underlay_reachability",
            "vxlan_vni_properties",
        ] {
            assert!(
                SUPPORTED_QUESTIONS.contains(&slug),
                "missing '{slug}' from SUPPORTED_QUESTIONS"
            );
        }
    }

    #[test]
    fn inferred_arp_nd_synthesizes_static_arp_and_l3_neighbors() {
        let mut r1 = NeutralConfig::new();
        let mut r1_eth1 = NeutralInterface::new("Ethernet1")
            .with_ipv4_address(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 12, 1), 24).expect("prefix"));
        r1_eth1.l3_mut().local_proxy_arp = true;
        r1_eth1.l3_mut().static_arp_entries.push(StaticArpEntry {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 99)),
            mac: Some("00:11:22:33:44:55".to_string()),
            l2_interface: None,
        });
        r1.interfaces.insert("Ethernet1".to_string(), r1_eth1);

        let mut r2 = NeutralConfig::new();
        let r2_eth1 = NeutralInterface::new("Ethernet1")
            .with_ipv4_address(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 12, 2), 24).expect("prefix"));
        r2.interfaces.insert("Ethernet1".to_string(), r2_eth1);

        let snap = NetworkSnapshot::new()
            .with_device("r1", DeviceConfig::new(r1, ResidualConfig::default()))
            .with_device("r2", DeviceConfig::new(r2, ResidualConfig::default()));

        let dp = Dataplane::from_snapshot(&snap);
        let table = build_inferred_arp_nd_table(&dp, &["r1".to_string()], &[]);
        assert!(
            table.rows().len() >= 2,
            "expected static_arp + inferred_l3_neighbor rows, got {}",
            table.rows().len()
        );
        let sources: Vec<&str> = table
            .rows()
            .iter()
            .map(|r| row_str_opt(r, "source"))
            .collect();
        assert!(sources.contains(&"static_arp"));
        assert!(sources.contains(&"inferred_l3_neighbor"));

        // Also ensure MFIB, VRF leaks, and EVPN ESI DF return well-formed tables when empty.
        assert_eq!(
            build_multicast_mfib_table(&dp, &["r1".to_string()], &[])
                .rows()
                .len(),
            0
        );
        assert_eq!(
            build_vrf_leaks_table(&dp, &["r1".to_string()], &[])
                .rows()
                .len(),
            0
        );
        assert_eq!(
            build_evpn_esi_df_table(&dp, &["r1".to_string()])
                .rows()
                .len(),
            0
        );
    }

    #[test]
    fn is_secret_key_covers_expanded_credential_and_token_fields() {
        for secret in [
            "secret",
            "password",
            "psk",
            "passphrase",
            "private_key",
            "pre_shared_key",
            "community",
            "snmp_community",
            "auth_key",
            "key_string",
            "md5",
            "hash",
            "token",
            "encrypted",
            "bgp_auth_key",
            "api_token",
            "password_hash",
            "tacacs_key_string",
            "ospf_md5",
            "ro_community",
            "value_encrypted",
        ] {
            assert!(
                crate::neutral_query::is_secret_key(secret),
                "expected is_secret_key({secret:?}) == true"
            );
        }
        for safe in [
            "hostname",
            "address",
            "interface",
            "vrf",
            "description",
            "as_number",
        ] {
            assert!(
                !crate::neutral_query::is_secret_key(safe),
                "expected is_secret_key({safe:?}) == false"
            );
        }
    }

    #[test]
    fn lazy_inventory_answer_table_matches_hydrated_schemas_1_to_1() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_dir = dir.path().join("configs");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
        std::fs::write(
            cfg_dir.join("r1.cfg"),
            "hostname r1\n!\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n!\nend\n",
        )
        .expect("write r1.cfg");

        let ds = load_snapshot_dir("lazy-schema", dir.path()).expect("load");
        let snap = ds.snapshot().expect("snapshot");

        let cases: [(&str, AnswerTable); 4] = [
            (
                "node_properties",
                NodePropertiesQuestion::new().execute(&snap),
            ),
            (
                "file_parse_status",
                FileParseStatusQuestion::new().execute(&snap),
            ),
            (
                "vi_conversion_status",
                ViConversionStatusQuestion::new().execute(&snap),
            ),
            (
                "fleet_unknowns_summary",
                FleetUnknownsSummaryQuestion::new().execute(&snap),
            ),
        ];
        for (q, hydrated) in cases {
            let lazy = lazy_inventory_answer_table(&ds, q)
                .unwrap_or_else(|| panic!("expected lazy_inventory_answer_table for '{q}'"));
            let hyd_cols: Vec<(&str, AnswerColumnType)> = hydrated
                .columns()
                .iter()
                .map(|c| (c.name.as_str(), c.column_type))
                .collect();
            let lazy_cols: Vec<(&str, AnswerColumnType)> = lazy
                .columns()
                .iter()
                .map(|c| (c.name.as_str(), c.column_type))
                .collect();
            assert_eq!(
                lazy_cols, hyd_cols,
                "lazy_inventory_answer_table schema mismatch for '{q}'"
            );
        }
    }

    #[test]
    fn parse_header_constraint_wires_dscps_ttl_range_and_tracked() {
        let p = serde_json::json!({
            "ip_version": "ipv4",
            "dscps": [46, "af41", "cs6"],
            "ttl_range": [1, 64],
            "tracked": true
        });
        let hc = parse_header_constraint(&p);
        assert_eq!(hc.ip_version, Some(IpVersion::V4));
        assert_eq!(hc.dscps, vec![46, 34, 48]);
        assert_eq!(hc.ttl_range, Some((1, 64)));
        assert_eq!(hc.tracked, Some(true));

        let p2 = serde_json::json!({
            "dscp": "ef",
            "ttl_range": { "min": 254, "max": 255 },
            "tracked": "false"
        });
        let hc2 = parse_header_constraint(&p2);
        assert_eq!(hc2.dscps, vec![46]);
        assert_eq!(hc2.ttl_range, Some((254, 255)));
        assert_eq!(hc2.tracked, Some(false));

        let p3 = serde_json::json!({
            "ttl_range": "10-20"
        });
        assert_eq!(parse_header_constraint(&p3).ttl_range, Some((10, 20)));

        let p4 = serde_json::json!({
            "ttl": 64
        });
        assert_eq!(parse_header_constraint(&p4).ttl_range, Some((64, 64)));
    }

    #[test]
    fn supported_questions_catalog_matches_dispatch_exhaustively() {
        use crate::error::ServerError;

        let mut seen = BTreeSet::new();
        for window in SUPPORTED_QUESTIONS.windows(2) {
            assert!(
                window[0] < window[1],
                "SUPPORTED_QUESTIONS must be strictly sorted and deduplicated: '{}' vs '{}'",
                window[0],
                window[1]
            );
        }
        for &q in SUPPORTED_QUESTIONS {
            assert!(
                seen.insert(q),
                "duplicate question '{q}' in SUPPORTED_QUESTIONS"
            );
        }

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("r1.cfg"),
            "hostname r1\ninterface Loopback0\n ip address 10.0.0.1 255.255.255.255\n!\n",
        )
        .expect("write cfg");
        let ds = crate::datasets::load_config_dir("catalog_test", dir.path(), None)
            .expect("load_config_dir");

        for &q in SUPPORTED_QUESTIONS {
            match dispatch_question(&ds, q, &[], &Value::Null) {
                Ok(_) => {}
                Err(ServerError::BadRequest(msg)) => {
                    assert!(
                        !msg.contains("unsupported question"),
                        "question '{q}' is in SUPPORTED_QUESTIONS but fell through dispatch_question: {msg}"
                    );
                }
                Err(other) => {
                    panic!("unexpected error dispatching catalog question '{q}': {other}");
                }
            }
        }

        let err = dispatch_question(&ds, "__nonexistent_question_slug__", &[], &Value::Null)
            .expect_err("unknown question slug must fail");
        assert!(
            matches!(err, ServerError::BadRequest(ref msg) if msg.contains("unsupported question")),
            "expected BadRequest('unsupported question'), got: {err:?}"
        );
    }
}

fn write_mtu_snapshot(dir: &std::path::Path, mtu: u32) {
    let cfg_dir = dir.join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
    let cfg = format!(
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n mtu {mtu}\n!\n"
    );
    std::fs::write(cfg_dir.join("r1.cfg"), cfg).expect("write cfg");
}

#[test]
fn differential_dispatch_reports_changed_rows_and_applies_exclusions() {
    use hier_config_questions_core::TableDiffOptions;

    let ref_dir = tempfile::tempdir().expect("tempdir");
    let cand_dir = tempfile::tempdir().expect("tempdir");
    write_mtu_snapshot(ref_dir.path(), 1500);
    write_mtu_snapshot(cand_dir.path(), 9000);
    let reference = load_snapshot_dir("ref", ref_dir.path()).expect("load ref");
    let candidate = load_snapshot_dir("cand", cand_dir.path()).expect("load cand");
    let opts = TableDiffOptions::default();

    let diff = super::dispatch_question_differential(
        &reference,
        &candidate,
        "interface_properties",
        &[],
        &Value::Null,
        &opts,
    )
    .expect("diff");
    assert!(!diff.is_empty(), "mtu change must surface");
    assert!(diff.columns().iter().any(|c| c.name == "key_presence"));

    let same = super::dispatch_question_differential(
        &reference,
        &reference,
        "interface_properties",
        &[],
        &Value::Null,
        &opts,
    )
    .expect("self diff");
    assert!(same.is_empty(), "identical snapshots must produce no rows");

    let params = serde_json::json!({"exclusions": [{"key_presence": "both"}]});
    let excluded = super::dispatch_question_differential(
        &reference,
        &candidate,
        "interface_properties",
        &[],
        &params,
        &opts,
    )
    .expect("excluded");
    assert!(excluded.is_empty());

    let bad = serde_json::json!({"exclusions": "nope"});
    assert!(super::parse_exclusions(&bad).is_err());
}

fn write_acl_snapshot(dir: &std::path::Path, permit: bool) {
    let cfg_dir = dir.join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
    let action = if permit { "permit" } else { "deny" };
    let cfg = format!(
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.1.0.1 255.255.255.0\n ip access-group EDGE in\n!\ninterface GigabitEthernet0/1\n ip address 10.2.0.1 255.255.255.0\n!\nip access-list extended EDGE\n {action} ip any any\n!\n"
    );
    std::fs::write(cfg_dir.join("r1.cfg"), cfg).expect("write cfg");
}

#[test]
fn differential_reachability_and_traceroute_use_bespoke_handlers() {
    use hier_config_questions_core::TableDiffOptions;

    let ref_dir = tempfile::tempdir().expect("tempdir");
    let cand_dir = tempfile::tempdir().expect("tempdir");
    write_acl_snapshot(ref_dir.path(), false);
    write_acl_snapshot(cand_dir.path(), true);
    let reference = load_snapshot_dir("ref", ref_dir.path()).expect("load ref");
    let candidate = load_snapshot_dir("cand", cand_dir.path()).expect("load cand");
    let opts = TableDiffOptions::default();
    let params = serde_json::json!({
        "start_node": "r1",
        "start_interface": "GigabitEthernet0/0",
        "dst_ip": "10.2.0.10",
        "dst_ips": "10.2.0.10/32",
    });

    let reach = super::dispatch_question_differential(
        &reference,
        &candidate,
        "reachability",
        &[],
        &params,
        &opts,
    )
    .expect("reachability diff");
    assert_eq!(reach.question(), "differential_reachability");
    assert!(reach.columns().iter().any(|c| c.name == "candidate_traces"));
    assert!(!reach.is_empty(), "ACL change must change reachability");

    let unfiltered = serde_json::json!({
        "start_node": "r1",
        "start_interface": "GigabitEthernet0/0",
        "dst_ips": "10.2.0.10/32",
        "ignore_filters": true,
    });
    let none = super::dispatch_question_differential(
        &reference,
        &candidate,
        "reachability",
        &[],
        &unfiltered,
        &opts,
    )
    .expect("ignore filters diff");
    assert!(
        none.is_empty(),
        "ignoring filters removes the only difference"
    );

    let trace = super::dispatch_question_differential(
        &reference,
        &candidate,
        "traceroute",
        &[],
        &params,
        &opts,
    )
    .expect("traceroute diff");
    assert_eq!(trace.question(), "differential_traceroute");
    assert_eq!(trace.len(), 1);
    let row = &trace.rows()[0];
    assert!(row.get("first_divergence_hop").is_some());
    assert!(row.get("reference_traces").is_some());

    let same = super::dispatch_question_differential(
        &reference,
        &reference,
        "traceroute",
        &[],
        &params,
        &opts,
    )
    .expect("self traceroute");
    assert!(same.is_empty(), "identical traces produce no rows");
}

fn write_policy_snapshot(dir: &std::path::Path, action: &str) {
    let cfg_dir = dir.join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir configs");
    let cfg = format!(
        "hostname r1\n!\nip prefix-list CUST seq 5 permit 198.51.100.0/24\n!\nroute-map IMPORT {action} 10\n match ip address prefix-list CUST\n!\nroute-map IMPORT deny 20\n!\nrouter bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.2 route-map IMPORT in\n!\n"
    );
    std::fs::write(cfg_dir.join("r1.cfg"), cfg).expect("write cfg");
}

fn load_pair(
    write: impl Fn(&std::path::Path, bool),
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    crate::datasets::LoadedDataset,
    crate::datasets::LoadedDataset,
) {
    let ref_dir = tempfile::tempdir().expect("tempdir");
    let cand_dir = tempfile::tempdir().expect("tempdir");
    write(ref_dir.path(), false);
    write(cand_dir.path(), true);
    let reference = load_snapshot_dir("ref", ref_dir.path()).expect("load ref");
    let candidate = load_snapshot_dir("cand", cand_dir.path()).expect("load cand");
    (ref_dir, cand_dir, reference, candidate)
}

#[test]
fn differential_filter_questions_compare_acls_across_snapshots() {
    use hier_config_questions_core::TableDiffOptions;

    let (_r, _c, reference, candidate) = load_pair(write_acl_snapshot);
    let opts = TableDiffOptions::default();
    let run = |q: &str, params: &Value, other: &crate::datasets::LoadedDataset| {
        super::dispatch_question_differential(&reference, other, q, &[], params, &opts)
            .unwrap_or_else(|e| panic!("{q}: {e}"))
    };
    let none = serde_json::json!({});

    let compare = run("compare_filters", &none, &candidate);
    assert_eq!(compare.question(), "compare_filters");
    assert!(!compare.is_empty(), "deny→permit must be a filter change");
    assert!(run("compare_filters", &none, &reference).is_empty());

    let search = run("search_filters", &none, &candidate);
    assert_eq!(search.question(), "search_filters");
    assert!(!search.is_empty());
    let change = search.rows()[0].get("change").expect("change column");
    assert_eq!(change, &AnswerValue::String("increased".into()));
    assert!(run("search_filters", &none, &reference).is_empty());

    let flow = serde_json::json!({"src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"});
    let test = run("test_filters", &flow, &candidate);
    assert!(
        !test.is_empty(),
        "test_filters goes through the generic diff"
    );
    assert!(run("test_filters", &flow, &reference).is_empty());
}

#[test]
fn differential_route_policy_questions_compare_across_snapshots() {
    use hier_config_questions_core::TableDiffOptions;

    let (_r, _c, reference, candidate) = load_pair(|dir, changed| {
        write_policy_snapshot(dir, if changed { "deny" } else { "permit" });
    });
    let opts = TableDiffOptions::default();
    let run = |q: &str, params: &Value, other: &crate::datasets::LoadedDataset| {
        super::dispatch_question_differential(&reference, other, q, &[], params, &opts)
            .unwrap_or_else(|e| panic!("{q}: {e}"))
    };

    let policy = serde_json::json!({"policy_a": "IMPORT"});
    let diff = run("compare_route_policies", &policy, &candidate);
    assert_eq!(diff.len(), 1, "one witness for the flipped clause");
    assert!(run("compare_route_policies", &policy, &reference).is_empty());

    let missing = serde_json::json!({"policy_a": "IMPORT", "policy_b": "ABSENT"});
    assert!(run("compare_route_policies", &missing, &candidate).is_empty());

    let tested = serde_json::json!({"policies": ["IMPORT"], "prefix": "198.51.100.0/24"});
    let test = run("test_route_policies", &tested, &candidate);
    assert!(
        !test.is_empty(),
        "test_route_policies goes through the generic diff"
    );
    assert!(run("test_route_policies", &tested, &reference).is_empty());

    let group = serde_json::json!({"peer_group_a": "NONE", "direction": "in"});
    assert!(run("compare_peer_group_policies", &group, &candidate).is_empty());
}

#[test]
fn forked_dataset_changes_reachability_and_restores_on_refork() {
    use hier_config_questions_core::TableDiffOptions;
    use hier_config_topology::{NodeInterface, SnapshotFork};

    let dir = tempfile::tempdir().expect("tempdir");
    write_acl_snapshot(dir.path(), true);
    let base = load_snapshot_dir("base", dir.path()).expect("load base");
    let opts = TableDiffOptions::default();
    let params = serde_json::json!({
        "start_node": "r1",
        "start_interface": "GigabitEthernet0/0",
        "dst_ip": "10.2.0.10",
        "dst_ips": "10.2.0.10/32",
    });

    let down = SnapshotFork {
        deactivate_interfaces: [NodeInterface::new("r1", "Gi0/1")].into(),
        ..SnapshotFork::default()
    };
    let fork = base.fork("down", &down).expect("fork");
    assert_eq!(fork.device_names(), vec!["r1".to_string()]);
    let snap = fork.snapshot().expect("fork snapshot");
    let iface = snap
        .device("r1")
        .and_then(|d| d.neutral.interfaces.get("GigabitEthernet0/1"))
        .expect("interface kept");
    assert!(!iface.is_enabled());
    fork.trim_caches();
    assert!(Arc::ptr_eq(&snap, &fork.snapshot().expect("survives trim")));

    let reach =
        super::dispatch_question_differential(&base, &fork, "reachability", &[], &params, &opts)
            .expect("reachability diff");
    assert!(
        !reach.is_empty(),
        "deactivated egress must change reachability"
    );

    let restore = SnapshotFork {
        restore_interfaces: [NodeInterface::new("r1", "GigabitEthernet0/1")].into(),
        ..SnapshotFork::default()
    };
    let restored = fork.fork("restored", &restore).expect("refork");
    let same = super::dispatch_question_differential(
        &base,
        &restored,
        "reachability",
        &[],
        &params,
        &opts,
    )
    .expect("restored diff");
    assert!(same.is_empty(), "restore must undo the deactivation");

    let gone = SnapshotFork {
        deactivate_nodes: ["R1".to_string()].into(),
        ..SnapshotFork::default()
    };
    assert_eq!(
        base.fork("gone", &gone).expect("node fork").device_names(),
        Vec::<String>::new()
    );
    let bad = SnapshotFork {
        restore_nodes: ["r1".to_string()].into(),
        ..SnapshotFork::default()
    };
    assert!(base.fork("bad", &bad).is_err());
}

#[test]
fn forked_dataset_merges_add_files() {
    use hier_config_topology::SnapshotFork;

    let base_dir = tempfile::tempdir().expect("tempdir");
    write_acl_snapshot(base_dir.path(), true);
    let add_dir = tempfile::tempdir().expect("tempdir");
    let cfg_dir = add_dir.path().join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir");
    std::fs::write(
        cfg_dir.join("r2.cfg"),
        "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.2.0.2 255.255.255.0\n!\n",
    )
    .expect("write");
    let base = load_snapshot_dir("base", base_dir.path()).expect("load base");
    let spec = SnapshotFork {
        add_files: Some(add_dir.path().to_path_buf()),
        ..SnapshotFork::default()
    };
    let fork = base.fork("added", &spec).expect("fork");
    assert_eq!(
        fork.device_names(),
        vec!["r1".to_string(), "r2".to_string()]
    );
    let clash = SnapshotFork {
        add_files: Some(base_dir.path().to_path_buf()),
        ..SnapshotFork::default()
    };
    assert!(base.fork("clash", &clash).is_err());
}
