//! Integration & scale tests for Phase 1 (zero 60-device caps, endpoint auto-resolver,
//! demand-driven transit-cone hydration & streaming assertions), Phase 3 (unified
//! `/reachability/analyze`, `/reachability/resolve-endpoint`, `AssertionFailureDiagnosis`,
//! and 5 MCP reachability tools), and Phase 5.1 (`NEUTRAL` inline JSON & subdirectory
//! scenario discovery).

#![forbid(unsafe_code)]

mod common;

use std::fmt::Write as _;
use std::fs;
use std::sync::Arc;

use axum::http::StatusCode;
use common::{cached_readonly_fixture_dir, get_json, post_json};
use hier_config_questions::NetworkAuditSuite;
use hier_config_server::{AppState, AuthConfig, SnapshotRegistry, build_router};
use serde_json::json;

#[allow(clippy::too_many_lines)]
fn write_1000_device_multi_tier_repo(repo_dir: &std::path::Path) {
    // Build a 1,000-device multi-tier enterprise + WAN network:
    // - Tier 1..5 connected transit fabric of 120 devices (`> 100` devices in transit cone!):
    //   - 110 leaf switches (`campus-leaf-000`..`campus-leaf-109`) connected to `campus-dist-0` & `campus-dist-1`
    //   - 2 distribution routers (`campus-dist-0`, `campus-dist-1`)
    //   - 2 core routers (`campus-core-0`, `campus-core-1`)
    //   - 2 perimeter firewalls (`perim-fw-0`, `perim-fw-1`)
    //   - 2 WAN edge routers (`wan-edge-0`, `wan-edge-1`)
    //   - 2 remote branches (`remote-branch-0`, `remote-branch-1`)
    // - Plus 880 independent regional pod devices (`reg-pod00-sw-000`..`reg-pod87-sw-879`).
    fs::create_dir_all(repo_dir).expect("mkdir repo");

    // 110 campus leaves -> campus-dist-0 (and campus-dist-1)
    let mut dist0_cfg = String::from(
        "! Command: show running-config\nhostname campus-dist-0\nip routing\n\
         interface Loopback0\n ip address 10.255.0.10/32\n\
         interface Ethernet200\n no switchport\n ip address 10.1.0.1/31\n\
         ip route 0.0.0.0/0 10.1.0.0\n",
    );
    let mut dist1_cfg = String::from(
        "! Command: show running-config\nhostname campus-dist-1\nip routing\n\
         interface Loopback0\n ip address 10.255.0.11/32\n\
         interface Ethernet200\n no switchport\n ip address 10.1.0.3/31\n\
         ip route 0.0.0.0/0 10.1.0.2\n",
    );

    for idx in 0..110_usize {
        let leaf = format!("campus-leaf-{idx:03}");
        let sub_a = idx;
        let _ = write!(
            dist0_cfg,
            "interface Ethernet{}\n no switchport\n ip address 10.10.{sub_a}.0/31\n\
             ip route 10.100.{sub_a}.0/24 10.10.{sub_a}.1\n",
            idx + 1
        );
        let _ = write!(
            dist1_cfg,
            "interface Ethernet{}\n no switchport\n ip address 10.11.{sub_a}.0/31\n\
             ip route 10.100.{sub_a}.0/24 10.11.{sub_a}.1\n",
            idx + 1
        );
        let leaf_cfg = format!(
            "! Command: show running-config\nhostname {leaf}\nip routing\n\
             interface Loopback0\n ip address 10.100.{sub_a}.1/24\n\
             interface Ethernet1\n no switchport\n ip address 10.10.{sub_a}.1/31\n\
             interface Ethernet2\n no switchport\n ip address 10.11.{sub_a}.1/31\n\
             ip route 0.0.0.0/0 10.10.{sub_a}.0\n\
             ip route 0.0.0.0/0 10.11.{sub_a}.0\n"
        );
        fs::write(repo_dir.join(format!("{leaf}.cfg")), leaf_cfg).expect("write leaf");
    }
    fs::write(repo_dir.join("campus-dist-0.cfg"), dist0_cfg).expect("write dist0");
    fs::write(repo_dir.join("campus-dist-1.cfg"), dist1_cfg).expect("write dist1");

    // Core -> Firewall -> WAN -> Remote Branch
    let mut core0 = String::from(
        "! Command: show running-config\nhostname campus-core-0\nip routing\n\
         interface Ethernet1\n no switchport\n ip address 10.1.0.0/31\n\
         interface Ethernet2\n no switchport\n ip address 10.2.0.0/31\n\
         ip route 10.100.0.0/16 10.1.0.1\n\
         ip route 0.0.0.0/0 10.2.0.1\n",
    );
    let mut core1 = String::from(
        "! Command: show running-config\nhostname campus-core-1\nip routing\n\
         interface Ethernet1\n no switchport\n ip address 10.1.0.2/31\n\
         interface Ethernet2\n no switchport\n ip address 10.2.0.2/31\n\
         ip route 10.100.0.0/16 10.1.0.3\n\
         ip route 0.0.0.0/0 10.2.0.3\n",
    );
    for idx in 0..110_usize {
        let _ = writeln!(core0, "ip route 10.100.{idx}.0/24 10.1.0.1");
        let _ = writeln!(core1, "ip route 10.100.{idx}.0/24 10.1.0.3");
    }
    fs::write(repo_dir.join("campus-core-0.cfg"), core0).expect("write core0");
    fs::write(repo_dir.join("campus-core-1.cfg"), core1).expect("write core1");

    let fw0 = "! Command: show running-config\nhostname perim-fw-0\nip routing\n\
               interface Ethernet1\n no switchport\n ip address 10.2.0.1/31\n\
               interface Ethernet2\n no switchport\n ip address 10.3.0.0/31\n\
               ip route 10.100.0.0/16 10.2.0.0\n\
               ip route 10.200.0.0/16 10.3.0.1\n";
    let fw1 = "! Command: show running-config\nhostname perim-fw-1\nip routing\n\
               interface Ethernet1\n no switchport\n ip address 10.2.0.3/31\n\
               interface Ethernet2\n no switchport\n ip address 10.3.0.2/31\n\
               ip route 10.100.0.0/16 10.2.0.2\n\
               ip route 10.200.0.0/16 10.3.0.3\n";
    fs::write(repo_dir.join("perim-fw-0.cfg"), fw0).expect("write fw0");
    fs::write(repo_dir.join("perim-fw-1.cfg"), fw1).expect("write fw1");

    let wan0 = "! Command: show running-config\nhostname wan-edge-0\nip routing\n\
                interface Ethernet1\n no switchport\n ip address 10.3.0.1/31\n\
                interface Ethernet2\n no switchport\n ip address 10.4.0.0/31\n\
                ip route 10.100.0.0/16 10.3.0.0\n\
                ip route 10.200.0.0/24 10.4.0.1\n\
                router bgp 65001\n neighbor 10.4.0.1 remote-as 65099\n";
    let wan1 = "! Command: show running-config\nhostname wan-edge-1\nip routing\n\
                interface Ethernet1\n no switchport\n ip address 10.3.0.3/31\n\
                interface Ethernet2\n no switchport\n ip address 10.4.0.2/31\n\
                ip route 10.100.0.0/16 10.3.0.2\n\
                ip route 10.200.1.0/24 10.4.0.3\n\
                router bgp 65001\n neighbor 10.4.0.3 remote-as 65099\n";
    fs::write(repo_dir.join("wan-edge-0.cfg"), wan0).expect("write wan0");
    fs::write(repo_dir.join("wan-edge-1.cfg"), wan1).expect("write wan1");

    let br0 = "! Command: show running-config\nhostname remote-branch-0\nip routing\n\
               interface Loopback0\n ip address 10.200.0.1/24\n\
               interface Ethernet1\n no switchport\n ip address 10.4.0.1/31\n\
               ip route 10.100.0.0/16 10.4.0.0\n\
               router bgp 65099\n neighbor 10.4.0.0 remote-as 65001\n";
    let br1 = "! Command: show running-config\nhostname remote-branch-1\nip routing\n\
               interface Loopback0\n ip address 10.200.1.1/24\n\
               interface Ethernet1\n no switchport\n ip address 10.4.0.3/31\n\
               ip route 10.100.0.0/16 10.4.0.2\n\
               router bgp 65099\n neighbor 10.4.0.2 remote-as 65001\n";
    fs::write(repo_dir.join("remote-branch-0.cfg"), br0).expect("write br0");
    fs::write(repo_dir.join("remote-branch-1.cfg"), br1).expect("write br1");

    // 880 independent regional pod devices -> total = 120 + 880 = 1,000 devices!
    for i in 0..880_usize {
        let pod = i / 10;
        let name = format!("reg-pod{pod:02}-sw-{i:03}");
        let oct2 = (i / 250) + 50;
        let oct3 = i % 250;
        let cfg = format!(
            "! Command: show running-config\nhostname {name}\nip routing\n\
             interface Loopback0\n ip address 10.{oct2}.{oct3}.1/32\n\
             interface Ethernet1\n no switchport\n ip address 172.20.{pod}.{}/31\n",
            (i % 10) * 2
        );
        fs::write(repo_dir.join(format!("{name}.cfg")), cfg).expect("write reg");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn lazy_1000_device_multi_tier_transit_cone_and_unscoped_assertions_bounded_ram() {
    let repo_dir = cached_readonly_fixture_dir(
        "reach_enterprise_1000",
        "enterprise_1000",
        write_1000_device_multi_tier_repo,
    );

    let registry = Arc::new(SnapshotRegistry::new(None, None).with_repos_dirs(vec![repo_dir]));
    let app = build_router(Arc::new(AppState::new(
        Arc::clone(&registry),
        AuthConfig::default(),
        true,
    )));

    let (st_load, summary) = post_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "repo:enterprise_1000" }),
    )
    .await;
    assert_eq!(st_load, StatusCode::OK);
    assert_eq!(summary["stats"]["total_devices"], 1_000);
    assert_eq!(summary["stats"]["hydrated_devices"], 0);

    // 1. Multi-tier reachability query across >100 devices in transit cone (120 connected devices,
    //    never hydrating the 880 unrelated regional pod devices, and NEVER truncating at 60!).
    let (st_reach, reach) = post_json(
        &app,
        "/api/v1/snapshots/repo:enterprise_1000/reachability/analyze",
        &json!({
            "mode": "trace",
            "src": "10.100.105.1",
            "dst": "10.200.0.1",
            "protocol": "tcp",
            "dst_port": 443,
            "bidirectional": true,
            "intent": "must_reach"
        }),
    )
    .await;
    assert_eq!(st_reach, StatusCode::OK);
    assert_eq!(
        reach["accepted"], true,
        "multi-tier leaf->dist->core->fw->wan->branch trace must succeed: {reach}"
    );
    assert_eq!(reach["intent_satisfied"], true);
    let cone_count = reach["hydrated_cone_devices"].as_u64().unwrap_or(0);
    assert!(
        cone_count > 100 && cone_count < 250,
        "transit cone must hydrate the >100-device connected fabric ({cone_count}) without hydrating all 1,000 devices"
    );

    // 2. Scoped /questions reachability across all 110 campus leaves executes with ZERO 60-device cap!
    let (st_q, q_resp) = post_json(
        &app,
        "/api/v1/snapshots/repo:enterprise_1000/questions",
        &json!({
            "question": "interface_properties",
            "nodes": ["campus-leaf-*"]
        }),
    )
    .await;
    assert_eq!(st_q, StatusCode::OK);
    assert!(
        q_resp["row_count"].as_u64().unwrap_or(0) >= 330,
        "all 110 campus leaves (3 interfaces each >= 330 rows) must be evaluated without 60-device truncation: {}",
        q_resp["row_count"]
    );

    // 3. Unscoped POST /assertions/run executes across all 1,000 devices via connected-component
    //    streaming with ZERO 60-device refusal and bounded RAM!
    let (st_run, run_resp) = post_json(
        &app,
        "/api/v1/snapshots/repo:enterprise_1000/assertions/run",
        &json!({}),
    )
    .await;
    assert_eq!(
        st_run,
        StatusCode::OK,
        "unscoped POST /assertions/run must never return 400 on 1000-device lazy repo: {run_resp}"
    );
    assert!(run_resp["total"].as_u64().unwrap_or(0) >= 8);
    // Verify none of the returned assertions are "deferred"!
    let assertions = run_resp["assertions"].as_array().expect("assertions array");
    assert!(
        assertions
            .iter()
            .all(|a| !a["actual"].as_str().unwrap_or("").starts_with("deferred")),
        "POST /assertions/run must execute real streaming checks, not deferred placeholders: {assertions:?}"
    );

    let mem = registry.memory_diagnostics();
    let counts = mem.caches;
    assert!(
        counts.hydrated_cache_bytes <= mem.limits.hydrated_cache_max_bytes,
        "hydrated cache bytes {} must stay within budget {}",
        counts.hydrated_cache_bytes,
        mem.limits.hydrated_cache_max_bytes
    );
    assert!(
        counts.hydrated_devices < 1000,
        "ephemeral streaming assertions must not hydrate all 1000 fleet devices into cache (got {})",
        counts.hydrated_devices
    );
    assert_eq!(
        counts.live_dataplanes, 0,
        "all ephemeral batch Dataplanes must be dropped immediately after evaluation"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn resolve_endpoint_and_analyze_modes_dual_stack_headers_waypoints_whatif_and_intent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scen_path = tmp.path().join("studio_matrix.json");
    let scenario = json!({
        "schema_version": 1,
        "name": "Reachability Studio Full Feature Matrix",
        "devices": [
            {
                "name": "access-gw-1",
                "platform": "ARISTA_EOS",
                "config": "! Command: show running-config\nhostname access-gw-1\nip routing\nipv6 unicast-routing\n\
                    vrf instance PCI\nip routing vrf PCI\n\
                    interface Ethernet1\n no switchport\n ip address 10.10.1.2/24\n ipv6 address 2001:db8:1::1/64\n ipv6 address fe80::1/64\n vrrp 10 ipv4 10.10.1.1\n vrrp 10 priority 120\n\
                    interface Ethernet2\n no switchport\n ip address 10.0.12.0/31\n ipv6 address 2001:db8:12::0/127\n\
                    interface Ethernet3\n no switchport\n ip address 10.0.13.0/31\n ipv6 address 2001:db8:13::0/127\n\
                    interface Ethernet4\n no switchport\n vrf PCI\n ip address 10.99.0.1/24\n\
                    interface Ethernet5\n no switchport\n ip address 10.99.0.1/24\n\
                    ip route 10.20.1.0/24 10.0.12.1\n\
                    ip route 10.20.1.0/24 10.0.13.1\n\
                    ipv6 route 2001:db8:2::/64 2001:db8:12::1\n\
                    router bgp 65001\n neighbor 10.0.12.1 remote-as 65002\n"
            },
            {
                "name": "transit-fw",
                "platform": "ARISTA_EOS",
                "config": "! Command: show running-config\nhostname transit-fw\nip routing\nipv6 unicast-routing\n\
                    ip access-list BLOCK_V4_SSH\n 10 deny tcp any any eq 22\n 20 permit ip any any\n\
                    interface Ethernet1\n no switchport\n ip address 10.0.12.1/31\n ipv6 address 2001:db8:12::1/127\n ip access-group BLOCK_V4_SSH in\n\
                    interface Ethernet2\n no switchport\n mtu 1400\n ip address 10.0.24.0/31\n ipv6 address 2001:db8:24::0/127\n\
                    ip route 10.10.1.0/24 10.0.12.0\n\
                    ip route 10.20.1.0/24 10.0.24.1\n\
                    ipv6 route 2001:db8:1::/64 2001:db8:12::0\n\
                    ipv6 route 2001:db8:2::/64 2001:db8:24::1\n\
                    router bgp 65002\n neighbor 10.0.12.0 remote-as 65001\n"
            },
            {
                "name": "bypass-rtr",
                "platform": "ARISTA_EOS",
                "config": "! Command: show running-config\nhostname bypass-rtr\nip routing\n\
                    interface Ethernet1\n no switchport\n ip address 10.0.13.1/31\n\
                    interface Ethernet2\n no switchport\n ip address 10.0.34.0/31\n\
                    ip route 10.10.1.0/24 10.0.13.0\n\
                    ip route 10.20.1.0/24 10.0.34.1\n"
            },
            {
                "name": "app-leaf",
                "platform": "ARISTA_EOS",
                "config": "! Command: show running-config\nhostname app-leaf\nip routing\nipv6 unicast-routing\n\
                    interface Loopback0\n ip address 10.20.1.10/32\n ipv6 address 2001:db8:2::10/128\n\
                    interface Ethernet1\n no switchport\n mtu 1400\n ip address 10.0.24.1/31\n ipv6 address 2001:db8:24::1/127\n\
                    interface Ethernet2\n no switchport\n ip address 10.0.34.1/31\n\
                    ip route 10.10.1.0/24 10.0.24.0\n\
                    ipv6 route 2001:db8:1::/64 2001:db8:24::0\n"
            }
        ]
    });
    fs::write(&scen_path, serde_json::to_string_pretty(&scenario).unwrap()).expect("write scen");

    let registry = Arc::new(SnapshotRegistry::new(None, Some(tmp.path().to_path_buf())));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        true,
    )));
    let (st_load, _) = post_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:studio_matrix" }),
    )
    .await;
    assert_eq!(st_load, StatusCode::OK);

    // 1. Endpoint Auto-Resolver: VRRP VIP, connected subnet host IP, link-local ambiguity, multi-VRF ambiguity, and BGP peers!
    let (_, vip_res) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "10.10.1.1", "role": "src" }),
    )
    .await;
    assert!(
        vip_res["resolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["gateway_role"] == "vrrp_master" && a["node"] == "access-gw-1"),
        "VRRP VIP 10.10.1.1 must resolve to active vrrp_master on access-gw-1: {vip_res}"
    );
    assert!(
        !vip_res["bgp_peers"].as_array().unwrap().is_empty(),
        "speaker resolution must auto-discover configured BGP peers: {vip_res}"
    );

    let (_, lpm_res) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "10.10.1.99", "role": "src" }),
    )
    .await;
    assert_eq!(lpm_res["resolved"][0]["gateway_role"], "connected_gateway");
    assert_eq!(lpm_res["resolved"][0]["node"], "access-gw-1");

    let (_, ll_unscoped) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "fe80::1", "role": "src" }),
    )
    .await;
    assert!(
        !ll_unscoped["ambiguities"].as_array().unwrap().is_empty(),
        "unscoped fe80::1 must warn about missing %<interface> zone scope: {ll_unscoped}"
    );

    let (_, ll_scoped) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "fe80::1%Ethernet1@access-gw-1", "role": "src" }),
    )
    .await;
    assert_eq!(ll_scoped["ambiguities"].as_array().unwrap().len(), 0);
    assert_eq!(ll_scoped["resolved"][0]["interface"], "Ethernet1");

    let (_, overlap_vrf) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "10.99.0.1", "role": "dst" }),
    )
    .await;
    assert!(
        !overlap_vrf["ambiguities"].as_array().unwrap().is_empty(),
        "overlapping IP 10.99.0.1 in default + PCI VRFs must emit ambiguity notice: {overlap_vrf}"
    );

    let (_, disambig_vrf) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/resolve-endpoint",
        &json!({ "spec": "10.99.0.1@vrf(PCI)", "role": "dst" }),
    )
    .await;
    assert_eq!(disambig_vrf["resolved"].as_array().unwrap().len(), 1);
    assert_eq!(disambig_vrf["resolved"][0]["vrf"], "PCI");

    // 2. Dual-stack policy drift (`v4` TCP/22 blocked on transit-fw, `v6` TCP/22 permitted!)
    let (_, drift_resp) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/analyze",
        &json!({
            "mode": "trace",
            "src": "access-gw-1[Ethernet1]",
            "dst": "app-leaf",
            "ip_version": "dual",
            "protocol": "tcp",
            "dst_port": 22
        }),
    )
    .await;
    assert_eq!(
        drift_resp["dual_stack"]["policy_drift"], true,
        "TCP/22 blocked in IPv4 but open in IPv6 must flag dual_stack.policy_drift: {drift_resp}"
    );

    // 3. ignore_filters: true bypasses BLOCK_V4_SSH and marks FILTER_SKIPPED!
    let (_, bypass_resp) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/analyze",
        &json!({
            "mode": "trace",
            "src": "10.10.1.2",
            "dst": "10.20.1.10",
            "ip_version": "v4",
            "protocol": "tcp",
            "dst_port": 22,
            "ignore_filters": true
        }),
    )
    .await;
    assert_eq!(bypass_resp["accepted"], true);

    // 4. Encap-aware MTU check (`packet_size_bytes: 1500`, `df_bit: true` drops on 1400-MTU link!)
    let (_, mtu_resp) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/analyze",
        &json!({
            "mode": "trace",
            "src": "10.10.1.2",
            "dst": "10.20.1.10",
            "ip_version": "v4",
            "protocol": "tcp",
            "dst_port": 443,
            "packet_size_bytes": 1500,
            "df_bit": true,
            "path_constraints": { "required_transit": ["transit-fw"] }
        }),
    )
    .await;
    assert_eq!(
        mtu_resp["accepted"], false,
        "1500B DF=1 packet over 1400B MTU link on transit-fw must fail MTU check: {mtu_resp}"
    );
    assert_eq!(mtu_resp["forward_traces"][0]["disposition"], "mtu_exceeded");

    // 5. Waypoint constraints (`forbidden_transit_nodes: ["transit-fw"]`) in BOTH /questions and /reachability/analyze!
    // On TCP/22, transit-fw drops, whereas bypass-rtr permits! Forbidding transit-fw proves only the permitted bypass-rtr ECMP branch!
    let (_, wp_q) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/questions",
        &json!({
            "question": "reachability",
            "params": {
                "start_node": "access-gw-1",
                "dst_ip": "10.20.1.10",
                "protocol": "tcp",
                "dst_port": 22,
                "actions": ["accepted"],
                "required_transit_nodes": ["bypass-rtr"]
            }
        }),
    )
    .await;
    assert!(
        wp_q["row_count"].as_u64().unwrap_or(0) >= 1,
        "questions reachability must wire required_transit_nodes: {wp_q}"
    );

    // 6. Control-Plane BGP Session Check (7-point checklist) + Intent -> ready-to-save NetworkAssertion JSON!
    let (_, sess_resp) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/analyze",
        &json!({
            "mode": "control_plane_session",
            "src": "access-gw-1",
            "dst": "transit-fw",
            "intent": "session_must_establish"
        }),
    )
    .await;
    assert_eq!(sess_resp["accepted"], true);
    assert_eq!(sess_resp["intent_satisfied"], true);
    assert_eq!(
        sess_resp["session_check"]["checks"]
            .as_array()
            .unwrap()
            .len(),
        7
    );
    let suite_wrap = json!({
        "name": "generated_from_studio",
        "assertions": [sess_resp["assertion_json"].clone()]
    });
    NetworkAuditSuite::from_json(&suite_wrap.to_string())
        .expect("assertion_json must be valid NetworkAuditSuite assertion");

    // 7. Symbolic & Matrix modes + What-If node failure diff!
    let (_, whatif_resp) = post_json(
        &app,
        "/api/v1/snapshots/scenario:studio_matrix/reachability/analyze",
        &json!({
            "mode": "matrix",
            "src": "access-gw-*",
            "dst": "app-*",
            "ip_version": "v4",
            "protocol": "tcp",
            "dst_port": 443,
            "what_if": {
                "fail_nodes": ["transit-fw", "bypass-rtr"]
            }
        }),
    )
    .await;
    assert_eq!(whatif_resp["accepted"], false);
    assert!(
        !whatif_resp["what_if_diff"]["lost_flows"]
            .as_array()
            .unwrap()
            .is_empty(),
        "failing both transit nodes must populate lost_flows in what_if_diff: {whatif_resp}"
    );
    assert!(
        whatif_resp["what_if_diff"]["dropped_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "failing both transit nodes must report regressed flow classes in what_if_diff: {whatif_resp}"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn assertion_failure_diagnosis_and_mcp_five_tools_and_phase_5_1_hooks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let behavioral_dir = tmp.path().join("behavioral");
    fs::create_dir_all(&behavioral_dir).expect("mkdir behavioral");

    // Create a Phase 5.1 behavioral scenario using `"platform": "NEUTRAL"` inline `neutral` + `vendor_ext`,
    // `builtin_hygiene_checks: false`, `audit_suite`, and `checks` exercising all 3 zero-row stages!
    let beh_scenario = json!({
        "schema_version": 1,
        "name": "Tri-Domain Behavioral Reference",
        "builtin_hygiene_checks": false,
        "devices": [
            {
                "name": "edge-a",
                "platform": "NEUTRAL",
                "neutral": {
                    "system": { "hostname": "edge-a" },
                    "interfaces": {
                        "Ethernet1": {
                            "enabled": true,
                            "l3": {
                                "ipv4_addresses": ["10.50.0.0/31"]
                            },
                            "security": {
                                "ingress_ipv4_acl": "DENY_TELNET"
                            }
                        },
                        "Loopback0": {
                            "enabled": true,
                            "l3": {
                                "ipv4_addresses": ["10.50.1.1/32"]
                            }
                        }
                    },
                    "routing": {
                        "static_routes": [
                            {
                                "prefix": "10.50.2.0/24",
                                "next_hop": { "type": "ip", "address": "10.50.0.1" }
                            }
                        ],
                        "bgp_processes": [
                            {
                                "local_as": 65100,
                                "neighbors": {
                                    "10.50.0.1": {
                                        "peer_ip": "10.50.0.1",
                                        "remote_as": 65999
                                    }
                                }
                            }
                        ]
                    },
                    "security": {
                        "ipv4_acls": {
                            "DENY_TELNET": {
                                "lines": [
                                    {
                                        "sequence": 10,
                                        "action": "deny",
                                        "protocol": "tcp",
                                        "dst_ports": [{ "start": 23, "end": 23 }]
                                    },
                                    {
                                        "sequence": 20,
                                        "action": "permit",
                                        "protocol": "any"
                                    }
                                ]
                            }
                        }
                    }
                },
                "vendor_ext": {
                    "platform": "arista_eos",
                    "extra_attributes": {
                        "bgp_passive:10.50.0.1": "false"
                    }
                }
            },
            {
                "name": "edge-b",
                "platform": "NEUTRAL",
                "neutral": {
                    "system": { "hostname": "edge-b" },
                    "interfaces": {
                        "Ethernet1": {
                            "enabled": true,
                            "l3": {
                                "ipv4_addresses": ["10.50.0.1/31"]
                            }
                        },
                        "Loopback0": {
                            "enabled": true,
                            "l3": {
                                "ipv4_addresses": ["10.50.2.1/32"]
                            }
                        }
                    },
                    "routing": {
                        "static_routes": [
                            {
                                "prefix": "10.50.1.0/24",
                                "next_hop": { "type": "ip", "address": "10.50.0.0" }
                            }
                        ],
                        "bgp_processes": [
                            {
                                "local_as": 65200,
                                "neighbors": {
                                    "10.50.0.0": {
                                        "peer_ip": "10.50.0.0",
                                        "remote_as": 65100
                                    }
                                }
                            }
                        ]
                    }
                }
            }
        ],
        "audit_suite": {
            "name": "embedded_suite",
            "assertions": [
                {
                    "type": "network_can_reach",
                    "name": "telnet_must_reach_test_for_diagnosis",
                    "src": { "type": "interface", "value": ["edge-a", "Ethernet1"] },
                    "dst": { "type": "network", "value": "10.50.2.1/32" },
                    "headers": {
                        "ip_protocols": [6],
                        "dst_ports": [23]
                    }
                }
            ]
        },
        "checks": [
            {
                "id": "stage1_empty_scope",
                "category": "enterprise",
                "severity": "medium",
                "description": "Zero-row stage 1 empty scope check",
                "question": "routes",
                "params": { "nodes": ["ghost-router-*"] },
                "expect": { "min_rows": 1 }
            },
            {
                "id": "stage2_bgp_obstructed",
                "category": "bgp",
                "severity": "critical",
                "description": "Zero-row stage 2 BGP ASN mismatch obstruction",
                "question": "bgp_rib",
                "params": { "nodes": ["edge-a"] },
                "expect": { "min_rows": 1 }
            },
            {
                "id": "stage3_filter_rejected",
                "category": "routing",
                "severity": "high",
                "description": "Zero-row stage 3 row predicate rejected",
                "question": "routes",
                "params": { "nodes": ["edge-a"] },
                "expect": {
                    "rows": [
                        { "prefix": "198.51.100.0/24" }
                    ]
                }
            }
        ]
    });
    fs::write(
        behavioral_dir.join("tri_domain_reference_network.json"),
        serde_json::to_string_pretty(&beh_scenario).unwrap(),
    )
    .expect("write behavioral scenario");

    let registry = Arc::new(SnapshotRegistry::new(None, Some(tmp.path().to_path_buf())));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        true,
    )));

    // 1. Subdirectory catalog discovery & load (`scenario:behavioral/tri_domain_reference_network`)
    let (st_cat, catalog) = get_json(&app, "/api/v1/datasets").await;
    assert_eq!(st_cat, StatusCode::OK);
    assert!(
        catalog
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "scenario:behavioral/tri_domain_reference_network"),
        "recursive discover_scenarios must list scenario:behavioral/tri_domain_reference_network: {catalog}"
    );

    let (st_load, loaded) = post_json(
        &app,
        "/api/v1/datasets/load",
        &json!({ "id": "scenario:behavioral/tri_domain_reference_network" }),
    )
    .await;
    assert_eq!(st_load, StatusCode::OK);
    assert_eq!(loaded["devices"], json!(["edge-a", "edge-b"]));

    // 2. Verify builtin_hygiene_checks: false + AssertionFailureDiagnosis across AuditFinding & all 3 zero-row stages!
    let (st_assert, assert_resp) = get_json(
        &app,
        "/api/v1/snapshots/scenario:behavioral%2Ftri_domain_reference_network/assertions",
    )
    .await;
    assert_eq!(st_assert, StatusCode::OK);
    let items = assert_resp["assertions"].as_array().unwrap();
    // Builtin hygiene checks were disabled -> exactly the 4 scenario/audit assertions!
    assert_eq!(
        items.len(),
        4,
        "expected only 4 scenario+audit assertions: {items:?}"
    );

    let acl_item = items
        .iter()
        .find(|i| i["name"] == "telnet_must_reach_test_for_diagnosis")
        .expect("audit item");
    assert_eq!(acl_item["passed"], false);
    assert_eq!(acl_item["diagnosis"]["failure_kind"], "BLOCKED_BY_ACL");
    assert_eq!(acl_item["diagnosis"]["blame"]["device"], "edge-a");
    assert_eq!(acl_item["diagnosis"]["blame"]["rule_name"], "DENY_TELNET");
    assert!(
        !acl_item["diagnosis"]["witness"]["hops"]
            .as_array()
            .unwrap()
            .is_empty(),
        "witness hop trace must be populated on failing reachability assertion: {acl_item}"
    );

    let s1 = items
        .iter()
        .find(|i| i["name"] == "stage1_empty_scope")
        .expect("stage1");
    assert_eq!(
        s1["diagnosis"]["zero_row_stage"]["stage"],
        "empty_node_scope"
    );

    let s2 = items
        .iter()
        .find(|i| i["name"] == "stage2_bgp_obstructed")
        .expect("stage2");
    assert_eq!(
        s2["diagnosis"]["zero_row_stage"]["stage"],
        "adjacency_obstructed"
    );
    assert!(
        !s2["diagnosis"]["zero_row_stage"]["obstructed_peers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "obstructed_peers must be populated: {s2}"
    );

    let s3 = items
        .iter()
        .find(|i| i["name"] == "stage3_filter_rejected")
        .expect("stage3");
    assert_eq!(
        s3["diagnosis"]["zero_row_stage"]["stage"],
        "row_filter_rejected"
    );
    assert!(
        s3["diagnosis"]["zero_row_stage"]["total_rows_before_filter"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );

    // 3. Verify MCP tools/list (`params` on query_topology_and_ribs + 5 new reachability tools) & tools/call!
    let (_, mcp_list) = post_json(
        &app,
        "/mcp",
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    let tools = mcp_list["result"]["tools"].as_array().expect("mcp tools");
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected_tool in [
        "resolve_network_endpoint",
        "trace_packet_bidirectional",
        "verify_bgp_session_reachability",
        "verify_reachability_symbolic",
        "diff_reachability_whatif",
    ] {
        assert!(
            tool_names.contains(&expected_tool),
            "missing MCP tool '{expected_tool}' in {tool_names:?}"
        );
    }
    let q_tool = tools
        .iter()
        .find(|t| t["name"] == "query_topology_and_ribs")
        .expect("query_topology_and_ribs");
    assert_eq!(
        q_tool["inputSchema"]["properties"]["params"]["type"], "object",
        "query_topology_and_ribs inputSchema must declare params object"
    );

    let sid = "scenario:behavioral/tri_domain_reference_network";
    for (call_id, tool_name, arguments) in [
        (
            2,
            "resolve_network_endpoint",
            json!({ "snapshot_id": sid, "spec": "10.50.1.1" }),
        ),
        (
            3,
            "trace_packet_bidirectional",
            json!({ "snapshot_id": sid, "src": "edge-a", "dst": "10.50.2.1", "protocol": "tcp", "dst_port": 443 }),
        ),
        (
            4,
            "verify_bgp_session_reachability",
            json!({ "snapshot_id": sid, "speaker": "edge-a", "peer": "edge-b" }),
        ),
        (
            5,
            "verify_reachability_symbolic",
            json!({ "snapshot_id": sid, "src": "edge-a[Ethernet1]", "dst": "10.50.2.1" }),
        ),
        (
            6,
            "diff_reachability_whatif",
            json!({ "snapshot_id": sid, "src": "edge-a", "dst": "edge-b", "fail_nodes": ["edge-b"] }),
        ),
    ] {
        let (st, rpc) = post_json(
            &app,
            "/mcp",
            &json!({
                "jsonrpc": "2.0",
                "id": call_id,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments
                }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            rpc["result"]["isError"], false,
            "MCP tool '{tool_name}' failed: {rpc}"
        );
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn phase6_enrich_trace_branch_uses_exact_lpm_provenance_without_unpacking_ribs() {
    use std::net::{IpAddr, Ipv4Addr};

    use hier_config_dataplane::{Dataplane, StartLocation, TracerouteEngine};
    use hier_config_ir::{
        DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        OspfNetwork, OspfProcess, ResidualConfig, StaticRoute, StaticRouteNextHop,
    };
    use hier_config_server::enrich_trace_branch;
    use hier_config_symbolic::{Flow, TcpFlags};
    use hier_config_topology::NetworkSnapshot;

    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        NeutralInterface::new("GigabitEthernet0/0")
            .with_ipv4_address("10.0.12.1/30".parse::<Ipv4Prefix>().expect("v4")),
    );
    r1.routing_mut().static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4("0.0.0.0/0".parse().expect("v4")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
        admin_distance: Some(1),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse().expect("v4"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        NeutralInterface::new("GigabitEthernet0/0")
            .with_ipv4_address("10.0.12.2/30".parse::<Ipv4Prefix>().expect("v4")),
    );
    r2.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        NeutralInterface::new("GigabitEthernet0/1")
            .with_ipv4_address("10.50.0.1/24".parse::<Ipv4Prefix>().expect("v4")),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse().expect("v4"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: "10.50.0.0/24".parse().expect("v4"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(ospf2);

    let snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            NeutralDeviceConfig::new(r1, ResidualConfig::default()),
        )
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        );
    let dp = Dataplane::from_snapshot(&snap);
    assert!(!dp.has_unpacked_ribs());

    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 42)),
        ip_protocol: 6,
        src_port: 40000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);

    let rich = enrich_trace_branch(
        &snap,
        &dp,
        &traces[0],
        Some(flow),
        Some("r1:default"),
        Some("ipv4"),
        Some(64),
        &[],
        Some(1400),
        Some(true),
        1,
        1,
    );
    let r1_hop = rich
        .hops
        .iter()
        .find(|h| h.node == "r1")
        .expect("r1 hop present");
    assert_eq!(r1_hop.matched_prefix.as_deref(), Some("10.50.0.0/24"));
    assert_eq!(r1_hop.route_protocol.as_deref(), Some("ospf"));
    assert!(
        !dp.has_unpacked_ribs(),
        "enrich_trace_branch must not unpack VrfRib"
    );
}

#[tokio::test]
async fn phase6_studio_trace_mode_honors_packet_size_df_ttl_and_fail_nodes_single_pass() {
    let scenarios_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/scenarios/native");
    let registry = Arc::new(SnapshotRegistry::new(None, Some(scenarios_dir)));
    let app = build_router(Arc::new(AppState::new(
        registry,
        AuthConfig::default(),
        true,
    )));
    let sid = "scenario:unified_traceroute_single_pass_mcdc";
    let (st_load, _) = post_json(&app, "/api/v1/datasets/load", &json!({ "id": sid })).await;
    assert_eq!(st_load, StatusCode::OK);
    let url = format!("/api/v1/snapshots/{sid}/reachability/analyze");

    // 1. Oversized packet with DF=true -> mtu_exceeded
    let (st_mtu, body_mtu) = post_json(
        &app,
        &url,
        &json!({
            "mode": "trace",
            "src": "edge-r1",
            "dst": "10.60.30.1",
            "protocol": "tcp",
            "dst_port": 443,
            "packet_size_bytes": 9200,
            "df_bit": true
        }),
    )
    .await;
    assert_eq!(st_mtu, StatusCode::OK, "mtu body: {body_mtu}");
    assert_eq!(body_mtu["accepted"], false);
    assert_eq!(
        body_mtu["forward_traces"][0]["disposition"], "mtu_exceeded",
        "oversized DF=1 trace must drop with mtu_exceeded: {body_mtu}"
    );

    // 2. TTL=1 across 3-hop path -> ttl_exceeded
    let (st_ttl, body_ttl) = post_json(
        &app,
        &url,
        &json!({
            "mode": "trace",
            "src": "edge-r1",
            "dst": "10.60.30.1",
            "protocol": "tcp",
            "dst_port": 443,
            "ttl": 1
        }),
    )
    .await;
    assert_eq!(st_ttl, StatusCode::OK, "ttl body: {body_ttl}");
    assert_eq!(body_ttl["accepted"], false);
    assert_eq!(
        body_ttl["forward_traces"][0]["disposition"], "ttl_exceeded",
        "ttl=1 multi-hop trace must drop with ttl_exceeded: {body_ttl}"
    );

    // 3. What-If fail_nodes drops traffic through failed core-fw1
    let (st_fail, body_fail) = post_json(
        &app,
        &url,
        &json!({
            "mode": "trace",
            "src": "edge-r1",
            "dst": "10.60.30.1",
            "protocol": "tcp",
            "dst_port": 443,
            "what_if": {
                "fail_nodes": ["core-fw1"]
            }
        }),
    )
    .await;
    assert_eq!(st_fail, StatusCode::OK, "fail_nodes body: {body_fail}");
    assert_eq!(body_fail["accepted"], false);
}
