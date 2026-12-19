//! Integration and dual-entrypoint parity tests for [`LazySnapshot`].

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, StartLocation};
use hier_config_ir::{DEFAULT_VRF, LoweringMode};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DefinedStructuresQuestion, DetectLoopsQuestion,
    FilterLineReachabilityQuestion, HeaderConstraint, InterfacePropertiesQuestion,
    Layer3EdgesQuestion, LazySnapshot, NatRulesQuestion, OspfSessionCompatibilityQuestion,
    PolicyPathQuestion, RoutesQuestion, StpTopologyQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UnusedStructuresQuestion,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{TempDirGuard, parse_ios, svec, tcp_flow_str};

fn site_a_flow(src_port: u16) -> hier_config_dataplane::Flow {
    tcp_flow_str("10.10.1.1", "10.10.2.10", src_port, 443)
}

fn load_scenario_pair(
    scenario_path: &std::path::Path,
    decoy: Option<(&str, &str)>,
) -> Option<(serde_json::Value, NetworkSnapshot, LazySnapshot)> {
    let raw = fs::read_to_string(scenario_path).expect("read declarative scenario");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("parse scenario json");
    let devices_arr = json.get("devices").and_then(|v| v.as_array())?;
    if devices_arr.is_empty() {
        return None;
    }
    let mut lazy_map: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();
    let mut eager_devs = Vec::new();
    for dev_val in devices_arr {
        let name = dev_val.get("name").and_then(|n| n.as_str())?;
        let cfg_text = dev_val.get("config").and_then(|c| c.as_str())?;
        let platform = dev_val
            .get("platform")
            .and_then(|p| p.as_str())
            .and_then(parse_builtin_platform)?;
        let tree = Tree::from_str(platform, cfg_text).ok()?;
        let lowered = lower_tree(&tree).ok()?;
        lazy_map.insert(name.to_string(), (Some(platform), cfg_text.to_string()));
        eager_devs.push((name.to_string(), lowered));
    }
    let l1_edges: Vec<_> = json
        .get("layer1_edges")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some(hier_config_topology::Layer1Edge::new(
                hier_config_topology::NodeInterface::new(
                    e.get("node1")?.as_str()?,
                    e.get("iface1")?.as_str()?,
                ),
                hier_config_topology::NodeInterface::new(
                    e.get("node2")?.as_str()?,
                    e.get("iface2")?.as_str()?,
                ),
            ))
        })
        .collect();
    let mut eager_snap = NetworkSnapshot::new();
    eager_snap.insert_devices(eager_devs);
    if let Some((dname, dcfg)) = decoy {
        lazy_map.insert(
            dname.to_string(),
            (Some(Platform::CiscoIos), dcfg.to_string()),
        );
    }
    let mut lazy = LazySnapshot::from_map(lazy_map);
    if !l1_edges.is_empty() {
        let l1 = hier_config_topology::Layer1Topology::from_edges(l1_edges);
        eager_snap = eager_snap.with_layer1(l1.clone());
        lazy = lazy.with_layer1_topology(l1);
    }
    Some((json, eager_snap, lazy))
}

fn two_site_configs() -> BTreeMap<String, String> {
    let mut cfgs = BTreeMap::new();

    // Site A: r1-a <-> r2-a (10.10.0.0/30) and fw-a with shadowed ACL + unused ACL
    cfgs.insert(
        "r1-a".to_string(),
        "\
hostname r1-a
interface Loopback0
 ip address 10.10.1.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.252
 no shutdown
router bgp 65001
 neighbor 10.10.0.2 remote-as 65002
 network 10.10.1.0 mask 255.255.255.0
"
        .to_string(),
    );
    cfgs.insert(
        "r2-a".to_string(),
        "\
hostname r2-a
interface Loopback0
 ip address 10.10.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.10.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.2.1 255.255.255.0
 no shutdown
router bgp 65002
 neighbor 10.10.0.1 remote-as 65001
 network 10.10.2.0 mask 255.255.255.0
"
        .to_string(),
    );
    cfgs.insert(
        "fw-a".to_string(),
        "\
hostname fw-a
ip access-list extended EDGE_IN
 permit ip any any
 deny tcp any any eq 23
ip access-list extended UNUSED_ACL
 permit ip 10.99.0.0 0.0.0.255 any
interface GigabitEthernet0/0
 ip address 10.10.2.2 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
"
        .to_string(),
    );

    // Site B (completely isolated IP space 10.20.x.x): must stay unread during Site A queries!
    cfgs.insert(
        "r1-b".to_string(),
        "\
hostname r1-b
interface GigabitEthernet0/0
 ip address 10.20.0.1 255.255.255.252
 no shutdown
router bgp 65101
 neighbor 10.20.0.2 remote-as 65102
"
        .to_string(),
    );
    cfgs.insert(
        "r2-b".to_string(),
        "\
hostname r2-b
interface GigabitEthernet0/0
 ip address 10.20.0.2 255.255.255.252
 no shutdown
router bgp 65102
 neighbor 10.20.0.1 remote-as 65101
"
        .to_string(),
    );
    cfgs.insert(
        "fw-b".to_string(),
        "\
hostname fw-b
ip access-list extended SITE_B_IN
 permit ip any any
 deny tcp any any eq 22
interface GigabitEthernet0/0
 ip address 10.20.2.2 255.255.255.0
 ip access-group SITE_B_IN in
 no shutdown
"
        .to_string(),
    );

    cfgs
}

fn build_eager_snapshot(cfgs: &BTreeMap<String, String>) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(
        cfgs.iter()
            .map(|(name, raw)| (name.clone(), parse_ios(raw))),
    );
    snap
}

#[test]
fn from_dir_hydrates_lazily_across_all_four_tiers_with_eager_parity() {
    let cfgs = two_site_configs();
    let tmp = TempDirGuard::new("four_tiers");
    for (name, body) in &cfgs {
        fs::write(tmp.path.join("configs").join(format!("{name}.cfg")), body).expect("write cfg");
    }

    let eager = build_eager_snapshot(&cfgs);
    let eager_dp = Dataplane::from_snapshot(&eager);

    let mut lazy = LazySnapshot::from_dir(&tmp.path)
        .expect("from_dir")
        .with_lowering_mode(LoweringMode::ActiveOnly);

    // Init reads zero files and performs zero parsing.
    let s0 = lazy.stats();
    assert_eq!(s0.total_devices, 6);
    assert_eq!(s0.hydrated_devices, 0);
    assert_eq!(s0.blobs_read, 0);
    assert_eq!(s0.dataplane_builds, 0);

    // Tier 0: node-local filter_line_reachability on fw-a reads ONLY 1 file, 0 dataplane.
    let lazy_flr = lazy
        .filter_line_reachability(&["fw-a".to_string()])
        .expect("lazy flr");
    let eager_flr = FilterLineReachabilityQuestion::new()
        .with_nodes(vec!["fw-a".to_string()])
        .execute(&eager)
        .expect("eager flr");
    assert_eq!(lazy_flr.rows(), eager_flr.rows());
    let s1 = lazy.stats();
    assert_eq!(s1.hydrated_devices, 1);
    assert_eq!(s1.blobs_read, 1);
    assert_eq!(s1.dataplane_builds, 0);
    assert_eq!(s1.tier0_queries, 1);

    // Tier 0 dormant upgrade: unused_structures on fw-a rehydrates ONLY fw-a to Full.
    let lazy_unused = lazy
        .unused_structures(&["fw-a".to_string()])
        .expect("lazy unused");
    let eager_unused = UnusedStructuresQuestion::new()
        .with_nodes(vec!["fw-a".to_string()])
        .execute(&eager);
    assert_eq!(lazy_unused.rows(), eager_unused.rows());
    let s2 = lazy.stats();
    assert_eq!(s2.hydrated_devices, 1);
    assert_eq!(s2.full_rehydrations, 1);
    assert_eq!(s2.tier0_queries, 2);

    // Tier 1: bgp_session_compatibility on r1-a hydrates only Site A peers, NOT Site B.
    let lazy_bgp = lazy
        .bgp_session_compatibility(&["r1-a".to_string()])
        .expect("lazy bgp");
    let eager_bgp = BgpSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1-a".to_string()])
        .execute(&eager_dp);
    assert_eq!(lazy_bgp.rows(), eager_bgp.rows());
    let s3 = lazy.stats();
    assert_eq!(s3.hydrated_devices, 3, "Site B devices must remain unread");
    assert_eq!(s3.tier1_queries, 1);

    // Tier 2: traceroute + policy_path within Site A keeps Site B completely unread.
    let flow = site_a_flow(50_000);
    let lazy_trace = lazy.traceroute("r1-a", flow).expect("lazy traceroute");
    let eager_trace = TracerouteQuestion::new(StartLocation::node_vrf("r1-a", DEFAULT_VRF), flow)
        .execute(&eager_dp);
    assert_eq!(lazy_trace.rows(), eager_trace.rows());

    let lazy_pp = lazy.policy_path("r1-a", flow).expect("lazy policy_path");
    let eager_pp = PolicyPathQuestion::new(StartLocation::node_vrf("r1-a", DEFAULT_VRF), flow)
        .execute(&eager_dp);
    assert_eq!(lazy_pp.forward_paths.len(), eager_pp.forward_paths.len());
    let s4 = lazy.stats();
    assert_eq!(s4.hydrated_devices, 3, "Site B must still remain unread");
    assert_eq!(s4.tier2_queries, 2);

    // Tier 3: fleet-wide routes hydrates ONLY the 3 remaining Site B devices (no re-parse!).
    let lazy_routes = lazy.routes(&[]).expect("lazy routes");
    let eager_routes = RoutesQuestion::new().execute(&eager_dp);
    assert_eq!(lazy_routes.rows(), eager_routes.rows());
    let s5 = lazy.stats();
    assert_eq!(s5.hydrated_devices, 6);
    assert_eq!(
        s5.blobs_read, 7,
        "6 unique devices + 1 ActiveOnly->Full upgrade on fw-a"
    );
    assert_eq!(s5.tier3_queries, 1);
}

#[test]
fn from_files_and_dual_entrypoint_parity_on_defined_and_l3_edges() {
    let cfgs = two_site_configs();
    let tmp = TempDirGuard::new("from_files");
    let mut paths = Vec::new();
    for (name, body) in &cfgs {
        let p = tmp.path.join("configs").join(format!("{name}.cfg"));
        fs::write(&p, body).expect("write cfg");
        paths.push(p);
    }

    let eager = build_eager_snapshot(&cfgs);
    let mut lazy = LazySnapshot::from_files(&paths).expect("from_files");
    assert_eq!(lazy.device_names().len(), 6);
    assert_eq!(lazy.stats().blobs_read, 0);

    let lazy_def = lazy
        .defined_structures(&["fw-b".to_string()])
        .expect("lazy defined");
    let eager_def = DefinedStructuresQuestion::new()
        .with_nodes(vec!["fw-b".to_string()])
        .execute(&eager);
    assert_eq!(lazy_def.rows(), eager_def.rows());
    assert_eq!(lazy.stats().hydrated_devices, 1);

    let lazy_l3 = lazy.layer3_edges(&["r1-b".to_string()]).expect("lazy l3");
    let eager_l3 = Layer3EdgesQuestion::new()
        .with_nodes(vec!["r1-b".to_string()])
        .execute(&eager);
    assert_eq!(lazy_l3.rows(), eager_l3.rows());
    assert_eq!(lazy.stats().hydrated_devices, 3);
}

fn collect_scenario_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_scenario_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name != "manifest.json" && !name.ends_with(".override.json") {
                out.push(path);
            }
        }
    }
}

fn parse_builtin_platform(raw: &str) -> Option<Platform> {
    match raw.to_ascii_uppercase().as_str() {
        "ARISTA_EOS" | "EOS" => Some(Platform::AristaEos),
        "ARUBA_AOSCX" | "AOSCX" => Some(Platform::ArubaAoscx),
        "CISCO_IOS" | "IOS" | "IOSXE" | "CISCO_IOSXE" => Some(Platform::CiscoIos),
        "CISCO_NXOS" | "NXOS" => Some(Platform::CiscoNxos),
        "CISCO_XR" | "IOSXR" | "CISCO_IOSXR" => Some(Platform::CiscoXr),
        "FORTINET_FORTIOS" | "FORTIOS" => Some(Platform::FortinetFortios),
        "GENERIC" => Some(Platform::Generic),
        "HP_COMWARE5" | "COMWARE5" => Some(Platform::HpComware5),
        "HP_PROCURVE" | "PROCURVE" => Some(Platform::HpProcurve),
        "HUAWEI_VRP" | "VRP" => Some(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" | "JUNOS" => Some(Platform::JuniperJunos),
        "NOKIA_SRL" | "SRL" => Some(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" | "FASTIRON" => Some(Platform::RuckusFastiron),
        "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

fn verify_one_scenario_eager_vs_lazy(scenario_path: &std::path::Path) -> bool {
    const DECOY_NAME: &str = "__lazy_decoy_unrelated__";
    const DECOY_CFG: &str = "hostname __lazy_decoy_unrelated__\ninterface GigabitEthernet0/0\n ip address 198.18.250.1 255.255.255.252\n no shutdown\n";
    let Some((_, eager_snap, mut lazy)) =
        load_scenario_pair(scenario_path, Some((DECOY_NAME, DECOY_CFG)))
    else {
        return false;
    };
    let eager_dp = Dataplane::from_snapshot(&eager_snap);

    assert_eq!(lazy.stats().blobs_read, 0);
    assert!(!lazy.is_hydrated(DECOY_NAME));

    // Tier 0 parity on first real device: must hydrate ONLY 1 device, skip dataplane,
    // and never touch the injected decoy device.
    let first_dev = lazy
        .device_names()
        .into_iter()
        .find(|n| n != DECOY_NAME)
        .expect("at least one scenario device");
    let lazy_flr = lazy
        .filter_line_reachability(&[first_dev.clone()])
        .expect("lazy flr");
    let eager_flr = FilterLineReachabilityQuestion::new()
        .with_nodes(vec![first_dev.clone()])
        .execute(&eager_snap)
        .expect("eager flr");
    assert_eq!(
        lazy_flr.rows(),
        eager_flr.rows(),
        "FLR mismatch on {}",
        scenario_path.display()
    );
    assert_eq!(lazy.stats().hydrated_devices, 1);
    assert_eq!(lazy.stats().dataplane_builds, 0);
    assert!(!lazy.is_hydrated(DECOY_NAME));

    let lazy_def = lazy
        .defined_structures(&[first_dev.clone()])
        .expect("lazy defined");
    let eager_def = DefinedStructuresQuestion::new()
        .with_nodes(vec![first_dev.clone()])
        .execute(&eager_snap);
    assert_eq!(lazy_def.rows(), eager_def.rows());

    let lazy_unused = lazy
        .unused_structures(&[first_dev.clone()])
        .expect("lazy unused");
    let eager_unused = UnusedStructuresQuestion::new()
        .with_nodes(vec![first_dev.clone()])
        .execute(&eager_snap);
    assert_eq!(lazy_unused.rows(), eager_unused.rows());
    assert_eq!(lazy.stats().hydrated_devices, 1);
    assert!(!lazy.is_hydrated(DECOY_NAME));

    // Tier 1 parity on Layer 3 edges for first device: decoy must STILL stay unhydrated!
    let lazy_l3 = lazy
        .layer3_edges(&[first_dev.clone()])
        .expect("lazy l3_edges");
    let eager_l3 = Layer3EdgesQuestion::new()
        .with_nodes(vec![first_dev])
        .execute(&eager_snap);
    assert_eq!(
        lazy_l3.rows(),
        eager_l3.rows(),
        "L3 edges mismatch on {}",
        scenario_path.display()
    );
    assert!(
        !lazy.is_hydrated(DECOY_NAME),
        "Tier 1 over-hydrated unrelated decoy device on {}",
        scenario_path.display()
    );

    // Tier 3 parity on routes (scoped to real scenario devices so decoy's route is excluded)
    // and zero duplicate parses across all devices.
    let real_nodes: Vec<String> = eager_snap.devices().keys().cloned().collect();
    let lazy_routes = lazy.routes(&real_nodes).expect("lazy routes");
    let eager_routes = RoutesQuestion::new()
        .with_nodes(real_nodes)
        .execute(&eager_dp);
    assert_eq!(
        lazy_routes.rows(),
        eager_routes.rows(),
        "routes mismatch on {}",
        scenario_path.display()
    );
    assert_eq!(
        lazy.stats().blobs_read,
        eager_snap.devices().len() + 1,
        "each device (+ decoy on Tier 3) must be parsed at most once on {}",
        scenario_path.display()
    );

    true
}

#[test]
fn dual_entrypoint_parity_across_all_declarative_scenarios() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scenarios_root = manifest_dir.join("../../testdata/scenarios");
    let mut files = Vec::new();
    collect_scenario_files(&scenarios_root, &mut files);
    assert!(
        files.len() >= 40,
        "expected >= 40 declarative JSON scenarios, found {}",
        files.len()
    );

    let mut verified_count = 0usize;
    for path in &files {
        if verify_one_scenario_eager_vs_lazy(path) {
            verified_count += 1;
        }
    }
    assert!(
        verified_count >= 35,
        "expected >= 35 built-in platform scenarios verified under Eager == LazySnapshot, got {verified_count}"
    );
}

// -------------------------------------------------------------------------
// Part 2 Idea #1: Poison Canary File (Proves Unrelated Files Are Never Parsed)
// -------------------------------------------------------------------------

#[test]
fn poison_canary_proves_unrelated_files_never_parsed() {
    let cfgs = two_site_configs();
    let tmp = TempDirGuard::new("poison_canary");
    for (name, body) in &cfgs {
        if name.ends_with("-a") {
            fs::write(tmp.path.join("configs").join(format!("{name}.cfg")), body)
                .expect("write site a cfg");
        }
    }
    // Syntactically corrupt duplicate-child IOS config in an isolated subnet.
    // Tree::from_str strictly rejects duplicate sibling sections with DuplicateChild!
    let poison = "\
hostname canary-poison
interface GigabitEthernet0/0
 ip address 10.99.99.1 255.255.255.252
interface GigabitEthernet0/0
 ip address 10.99.99.1 255.255.255.252
";
    fs::write(tmp.path.join("configs").join("canary-poison.cfg"), poison)
        .expect("write poison canary");

    let mut lazy = LazySnapshot::from_dir(&tmp.path).expect("from_dir");
    assert_eq!(lazy.device_names().len(), 4);

    // Tier 0, Tier 1, and Tier 2 on Site A MUST succeed without ever parsing canary-poison.cfg.
    let fw_a = svec(&["fw-a"]);
    let r1_a = svec(&["r1-a"]);
    let _ = lazy
        .filter_line_reachability(&fw_a)
        .expect("tier 0 must ignore poison canary");
    let _ = lazy
        .unused_structures(&fw_a)
        .expect("tier 0 unused must ignore poison canary");
    let _ = lazy
        .bgp_session_compatibility(&r1_a)
        .expect("tier 1 bgp must ignore poison canary");
    let _ = lazy
        .layer3_edges(&r1_a)
        .expect("tier 1 l3 must ignore poison canary");
    let flow = site_a_flow(49_152);
    let _ = lazy
        .traceroute("r1-a", flow)
        .expect("tier 2 traceroute must ignore poison canary");
    let _ = lazy
        .policy_path("r1-a", flow)
        .expect("tier 2 policy_path must ignore poison canary");
    let _ = lazy
        .reachability(Some("r1-a"), HeaderConstraint::ipv4())
        .expect("tier 2 reachability must ignore poison canary");
    assert_eq!(lazy.stats().hydrated_devices, 3);

    // Prove the canary is genuinely lethal when Tier 3 materializes everything.
    let err = lazy
        .materialize()
        .expect_err("materialize must trip the poison canary");
    assert!(
        err.to_string().contains("canary-poison"),
        "expected canary-poison parse error, got: {err}"
    );
}

// -------------------------------------------------------------------------
// Part 2 Idea #2: Query-Order Permutation & ActiveOnly -> Full Upgrade Parity
// -------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum PermQuery {
    Flr,
    Unused,
    Defined,
    BgpCompat,
    L3Edges,
    Traceroute,
    Routes,
}

fn run_perm_query(lazy: &mut LazySnapshot, q: PermQuery) -> Vec<hier_config_questions::AnswerRow> {
    let flow = site_a_flow(50_000);
    let (fw_a, r1_a) = (svec(&["fw-a"]), svec(&["r1-a"]));
    let tbl = match q {
        PermQuery::Flr => lazy.filter_line_reachability(&fw_a).expect("flr"),
        PermQuery::Unused => lazy.unused_structures(&fw_a).expect("unused"),
        PermQuery::Defined => lazy.defined_structures(&fw_a).expect("defined"),
        PermQuery::BgpCompat => lazy.bgp_session_compatibility(&r1_a).expect("bgp"),
        PermQuery::L3Edges => lazy.layer3_edges(&r1_a).expect("l3"),
        PermQuery::Traceroute => lazy.traceroute("r1-a", flow).expect("trace"),
        PermQuery::Routes => lazy.routes(&[]).expect("routes"),
    };
    tbl.rows().to_vec()
}

#[test]
fn query_order_permutations_and_lowering_modes_match_eager() {
    let cfgs = two_site_configs();
    let eager = build_eager_snapshot(&cfgs);
    let eager_dp = Dataplane::from_snapshot(&eager);
    let flow = site_a_flow(50_000);
    let (fw_a, r1_a) = (svec(&["fw-a"]), svec(&["r1-a"]));

    let eager_answers: Vec<(PermQuery, Vec<hier_config_questions::AnswerRow>)> = vec![
        (
            PermQuery::Flr,
            FilterLineReachabilityQuestion::new()
                .with_nodes(fw_a.clone())
                .execute(&eager)
                .expect("eager flr")
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::Unused,
            UnusedStructuresQuestion::new()
                .with_nodes(fw_a.clone())
                .execute(&eager)
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::Defined,
            DefinedStructuresQuestion::new()
                .with_nodes(fw_a)
                .execute(&eager)
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::BgpCompat,
            BgpSessionCompatibilityQuestion::new()
                .with_nodes(r1_a.clone())
                .execute(&eager_dp)
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::L3Edges,
            Layer3EdgesQuestion::new()
                .with_nodes(r1_a)
                .execute(&eager)
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::Traceroute,
            TracerouteQuestion::new(StartLocation::node_vrf("r1-a", DEFAULT_VRF), flow)
                .execute(&eager_dp)
                .rows()
                .to_vec(),
        ),
        (
            PermQuery::Routes,
            RoutesQuestion::new().execute(&eager_dp).rows().to_vec(),
        ),
    ];

    let permutations: [&[usize]; 4] = [
        &[0, 1, 2, 3, 4, 5, 6],
        &[6, 5, 4, 3, 2, 1, 0],
        &[5, 0, 3, 1, 6, 2, 4],
        &[1, 5, 0, 4, 2, 3, 6],
    ];

    for mode in [LoweringMode::ActiveOnly, LoweringMode::Full] {
        for perm in permutations {
            let map = cfgs
                .iter()
                .map(|(k, v)| (k.clone(), (Some(Platform::CiscoIos), v.clone())))
                .collect();
            let mut lazy = LazySnapshot::from_map(map).with_lowering_mode(mode);
            for &idx in perm {
                let (q, expected) = &eager_answers[idx];
                let got = run_perm_query(&mut lazy, *q);
                assert_eq!(
                    &got, expected,
                    "permutation mismatch for mode={mode:?} idx={idx}"
                );
            }
        }
    }
}

// -------------------------------------------------------------------------
// Part 2 Idea #3: Adversarial Tier 2 Topologies (IPv6-Only & DNAT VIP)
// -------------------------------------------------------------------------

#[test]
fn adversarial_ipv6_only_and_dnat_vip_tier2_match_eager_without_touching_canary() {
    let mut cfgs = BTreeMap::new();

    // IPv6-only transit pair (no layer1_topology.json, zero IPv4 addresses!)
    cfgs.insert(
        "v6-r1".to_string(),
        "\
hostname v6-r1
ipv6 unicast-routing
interface GigabitEthernet0/0
 ipv6 address 2001:db8:12::1/64
 no shutdown
ipv6 route 2001:db8:2::/64 2001:db8:12::2
"
        .to_string(),
    );
    cfgs.insert(
        "v6-r2".to_string(),
        "\
hostname v6-r2
ipv6 unicast-routing
interface GigabitEthernet0/0
 ipv6 address 2001:db8:12::2/64
 no shutdown
interface GigabitEthernet0/1
 ipv6 address 2001:db8:2::1/64
 no shutdown
"
        .to_string(),
    );

    // DNAT VIP chain (public VIP 198.51.100.10 -> internal 10.50.2.10)
    cfgs.insert(
        "nat-edge".to_string(),
        "\
hostname nat-edge
interface GigabitEthernet0/0
 ip address 10.50.1.1 255.255.255.252
 no shutdown
ip route 198.51.100.0 255.255.255.0 10.50.1.2
"
        .to_string(),
    );
    cfgs.insert(
        "nat-fw".to_string(),
        "\
hostname nat-fw
interface GigabitEthernet0/0
 ip address 10.50.1.2 255.255.255.252
 ip nat outside
 no shutdown
interface GigabitEthernet0/1
 ip address 10.50.2.1 255.255.255.0
 ip nat inside
 no shutdown
ip nat inside source static 10.50.2.10 198.51.100.10
"
        .to_string(),
    );

    let eager = build_eager_snapshot(&cfgs);
    let eager_dp = Dataplane::from_snapshot(&eager);

    let mut lazy_map: BTreeMap<String, (Option<Platform>, String)> = cfgs
        .into_iter()
        .map(|(k, v)| (k, (Some(Platform::CiscoIos), v)))
        .collect();
    // Inject isolated poison canary!
    lazy_map.insert(
        "canary-poison".to_string(),
        (
            Some(Platform::CiscoIos),
            "hostname canary-poison\ninterface Lo0\n ip address 10.99.99.1 255.255.255.255\ninterface Lo0\n ip address 10.99.99.1 255.255.255.255\n".to_string(),
        ),
    );

    let mut lazy = LazySnapshot::from_map(lazy_map);

    // 1) IPv6-only Tier 2 traceroute
    let v6_flow = tcp_flow_str("2001:db8:12::1", "2001:db8:2::10", 50_000, 443);
    let lazy_v6 = lazy.traceroute("v6-r1", v6_flow).expect("lazy v6 trace");
    let eager_v6 = TracerouteQuestion::new(StartLocation::node_vrf("v6-r1", DEFAULT_VRF), v6_flow)
        .execute(&eager_dp);
    assert_eq!(lazy_v6.rows(), eager_v6.rows());
    assert_eq!(
        lazy.stats().hydrated_devices,
        2,
        "only v6-r1 and v6-r2 hydrated"
    );

    // 2) DNAT VIP Tier 2 traceroute + policy_path
    let vip_flow = tcp_flow_str("10.50.1.1", "198.51.100.10", 49_152, 443);
    let lazy_vip = lazy
        .traceroute("nat-edge", vip_flow)
        .expect("lazy vip trace");
    let eager_vip =
        TracerouteQuestion::new(StartLocation::node_vrf("nat-edge", DEFAULT_VRF), vip_flow)
            .execute(&eager_dp);
    assert_eq!(lazy_vip.rows(), eager_vip.rows());

    let lazy_pp = lazy
        .policy_path("nat-edge", vip_flow)
        .expect("lazy vip policy_path");
    let eager_pp =
        PolicyPathQuestion::new(StartLocation::node_vrf("nat-edge", DEFAULT_VRF), vip_flow)
            .execute(&eager_dp);
    assert_eq!(lazy_pp.forward_paths.len(), eager_pp.forward_paths.len());
    assert_eq!(
        lazy.stats().hydrated_devices,
        4,
        "canary-poison must remain completely untouched"
    );
}

// -------------------------------------------------------------------------
// Part 2 Idea #4: Check-Level Scenario Replay (Actual Scenario `checks[]`)
// -------------------------------------------------------------------------

fn extract_str_list(params: &serde_json::Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn replay_scenario_checks_eager_vs_lazy(scenario_path: &std::path::Path) -> usize {
    let Some((json, eager_snap, mut lazy)) = load_scenario_pair(scenario_path, None) else {
        return 0;
    };
    let Some(checks_arr) = json.get("checks").and_then(|v| v.as_array()) else {
        return 0;
    };
    if checks_arr.is_empty() {
        return 0;
    }
    let eager_dp = Dataplane::from_snapshot(&eager_snap);

    let mut replayed = 0usize;
    for check in checks_arr {
        let Some(q_name) = check.get("question").and_then(|v| v.as_str()) else {
            continue;
        };
        let params = check
            .get("params")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let nodes = extract_str_list(&params, "nodes");

        macro_rules! parity {
            ($q:expr, $lazy_tbl:expr, $exec:expr) => {{
                let mut eq = $q;
                if !nodes.is_empty() {
                    eq = eq.with_nodes(nodes.clone());
                }
                Some(($lazy_tbl.expect(q_name), ($exec)(eq)))
            }};
        }
        let pair: Option<(
            hier_config_questions::AnswerTable,
            hier_config_questions::AnswerTable,
        )> = match q_name {
            "filter_line_reachability" => parity!(
                FilterLineReachabilityQuestion::new(),
                lazy.filter_line_reachability(&nodes),
                |q: FilterLineReachabilityQuestion| q.execute(&eager_snap).expect("eager flr")
            ),
            "defined_structures" => parity!(
                DefinedStructuresQuestion::new(),
                lazy.defined_structures(&nodes),
                |q: DefinedStructuresQuestion| q.execute(&eager_snap)
            ),
            "unused_structures" => parity!(
                UnusedStructuresQuestion::new(),
                lazy.unused_structures(&nodes),
                |q: UnusedStructuresQuestion| q.execute(&eager_snap)
            ),
            "undefined_references" => parity!(
                UndefinedReferencesQuestion::new(),
                lazy.undefined_references(&nodes),
                |q: UndefinedReferencesQuestion| q.execute(&eager_snap)
            ),
            "nat_rules" => parity!(
                NatRulesQuestion::new(),
                lazy.nat_rules(&nodes),
                |q: NatRulesQuestion| q.execute(&eager_snap)
            ),
            "interface_properties" => parity!(
                InterfacePropertiesQuestion::new(),
                lazy.interface_properties(&nodes),
                |q: InterfacePropertiesQuestion| q.execute(&eager_snap)
            ),
            "layer3_edges" => parity!(
                Layer3EdgesQuestion::new(),
                lazy.layer3_edges(&nodes),
                |q: Layer3EdgesQuestion| q.execute(&eager_snap)
            ),
            "stp_topology" => parity!(
                StpTopologyQuestion::new(),
                lazy.stp_topology(&nodes),
                |q: StpTopologyQuestion| q.execute(&eager_snap)
            ),
            "bgp_session_compatibility" => parity!(
                BgpSessionCompatibilityQuestion::new(),
                lazy.bgp_session_compatibility(&nodes),
                |q: BgpSessionCompatibilityQuestion| q.execute(&eager_dp)
            ),
            "ospf_session_compatibility" => parity!(
                OspfSessionCompatibilityQuestion::new(),
                lazy.ospf_session_compatibility(&nodes),
                |q: OspfSessionCompatibilityQuestion| q.execute(&eager_dp)
            ),
            "routes" => parity!(
                RoutesQuestion::new(),
                lazy.routes(&nodes),
                |q: RoutesQuestion| q.execute(&eager_dp)
            ),
            "detect_loops" => Some((
                lazy.detect_loops().expect("lazy loops"),
                DetectLoopsQuestion::new()
                    .execute(&eager_dp)
                    .expect("eager loops"),
            )),
            _ => None,
        };

        if let Some((lazy_tbl, eager_tbl)) = pair {
            assert_eq!(
                lazy_tbl.rows(),
                eager_tbl.rows(),
                "check-level parity mismatch for question={q_name} in {}",
                scenario_path.display()
            );
            replayed += 1;
        }
    }

    replayed
}

#[test]
fn full_check_level_parity_across_declarative_scenarios() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scenarios_root = manifest_dir.join("../../testdata/scenarios");
    let mut files = Vec::new();
    collect_scenario_files(&scenarios_root, &mut files);

    let mut total_checks_replayed = 0usize;
    for path in &files {
        total_checks_replayed += replay_scenario_checks_eager_vs_lazy(path);
    }
    assert!(
        total_checks_replayed >= 100,
        "expected >= 100 scenario checks replayed under Eager == LazySnapshot, got {total_checks_replayed}"
    );
}

#[test]
fn multi_site_decoy_scenario_keeps_unrelated_ipv4_and_ipv6_sites_unhydrated() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir
        .join("../../testdata/scenarios/native/lazy_isolation_and_decoy_sites_mcdc.json");
    let (_, eager, mut lazy) = load_scenario_pair(&path, None).expect("load decoy scenario");
    let eager_dp = Dataplane::from_snapshot(&eager);

    // Tier 0 on alpha-fw
    let _ = lazy
        .filter_line_reachability(&svec(&["alpha-fw"]))
        .expect("tier 0");
    assert!(lazy.is_hydrated("alpha-fw"));
    for n in ["alpha-r1", "beta-r1", "beta-sw1", "gamma-r1"] {
        assert!(!lazy.is_hydrated(n));
    }

    // Tier 1 + Tier 2 on site-alpha
    let _ = lazy
        .bgp_session_compatibility(&svec(&["alpha-r1"]))
        .expect("tier 1");
    let flow = tcp_flow_str("10.110.1.1", "10.110.2.10", 50_000, 443);
    let lazy_trace = lazy.traceroute("alpha-r1", flow).expect("tier 2");
    let eager_trace =
        TracerouteQuestion::new(StartLocation::node_vrf("alpha-r1", DEFAULT_VRF), flow)
            .execute(&eager_dp);
    assert_eq!(lazy_trace.rows(), eager_trace.rows());

    // Site-beta (IPv4) and site-gamma (IPv6) must NEVER have been hydrated!
    for n in ["alpha-r1", "alpha-r2", "alpha-fw"] {
        assert!(lazy.is_hydrated(n));
    }
    for n in ["beta-r1", "beta-sw1", "gamma-r1"] {
        assert!(!lazy.is_hydrated(n));
    }
    assert_eq!(lazy.stats().hydrated_devices, 3);
}
