//! Integration and dual-entrypoint parity tests for [`LazySnapshot`].

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, Flow, StartLocation, TcpFlags};
use hier_config_ir::{DEFAULT_VRF, LoweringMode};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DefinedStructuresQuestion, FilterLineReachabilityQuestion,
    Layer3EdgesQuestion, LazySnapshot, PolicyPathQuestion, RoutesQuestion, TracerouteQuestion,
    UnusedStructuresQuestion,
};
use hier_config_topology::NetworkSnapshot;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hier_config_lazy_{prefix}_{}_{id}",
            std::process::id()
        ));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(path.join("configs")).expect("create temp configs dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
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
    let devices: Vec<_> = cfgs
        .iter()
        .map(|(name, raw)| {
            let tree = Tree::from_str(Platform::CiscoIos, raw).expect("parse ios");
            let dev = lower_tree(&tree).expect("lower ios");
            (name.clone(), dev)
        })
        .collect();
    snap.insert_devices(devices);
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
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 2, 10)),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let lazy_trace = lazy.traceroute("r1-a", flow).expect("lazy traceroute");
    let eager_trace = TracerouteQuestion::new(
        StartLocation::NodeVrf {
            node: "r1-a".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        flow,
    )
    .execute(&eager_dp);
    assert_eq!(lazy_trace.rows(), eager_trace.rows());

    let lazy_pp = lazy.policy_path("r1-a", flow).expect("lazy policy_path");
    let eager_pp = PolicyPathQuestion::new(
        StartLocation::NodeVrf {
            node: "r1-a".to_string(),
            vrf: DEFAULT_VRF.to_string(),
        },
        flow,
    )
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
    let raw = fs::read_to_string(scenario_path).expect("read declarative scenario");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("parse scenario json");
    let Some(devices_arr) = json.get("devices").and_then(|v| v.as_array()) else {
        return false;
    };
    if devices_arr.is_empty() {
        return false;
    }

    let mut lazy_map: BTreeMap<String, (Option<Platform>, String)> = BTreeMap::new();
    let mut eager_devs = Vec::new();

    for dev_val in devices_arr {
        let Some(name) = dev_val.get("name").and_then(|n| n.as_str()) else {
            return false;
        };
        let Some(cfg_text) = dev_val.get("config").and_then(|c| c.as_str()) else {
            return false;
        };
        let Some(platform) = dev_val
            .get("platform")
            .and_then(|p| p.as_str())
            .and_then(parse_builtin_platform)
        else {
            return false;
        };
        let Ok(tree) = Tree::from_str(platform, cfg_text) else {
            return false;
        };
        let Ok(lowered) = lower_tree(&tree) else {
            return false;
        };
        lazy_map.insert(name.to_string(), (Some(platform), cfg_text.to_string()));
        eager_devs.push((name.to_string(), lowered));
    }

    // Build optional Layer1Topology from scenario `layer1_edges` so both modes match.
    let mut l1_edges = Vec::new();
    if let Some(edges_arr) = json.get("layer1_edges").and_then(|v| v.as_array()) {
        for edge in edges_arr {
            if let (Some(n1), Some(i1), Some(n2), Some(i2)) = (
                edge.get("node1").and_then(|v| v.as_str()),
                edge.get("iface1").and_then(|v| v.as_str()),
                edge.get("node2").and_then(|v| v.as_str()),
                edge.get("iface2").and_then(|v| v.as_str()),
            ) {
                l1_edges.push(hier_config_topology::Layer1Edge::new(
                    hier_config_topology::NodeInterface::new(n1, i1),
                    hier_config_topology::NodeInterface::new(n2, i2),
                ));
            }
        }
    }

    let mut eager_snap = NetworkSnapshot::new();
    eager_snap.insert_devices(eager_devs);
    let mut lazy = LazySnapshot::from_map(lazy_map);
    if !l1_edges.is_empty() {
        let l1 = hier_config_topology::Layer1Topology::from_edges(l1_edges);
        eager_snap = eager_snap.with_layer1(l1.clone());
        lazy = lazy.with_layer1_topology(l1);
    }
    let eager_dp = Dataplane::from_snapshot(&eager_snap);

    assert_eq!(lazy.stats().blobs_read, 0);

    // Tier 0 parity on first device: must hydrate ONLY 1 device and skip dataplane.
    let first_dev = lazy.device_names()[0].clone();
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

    // Tier 1 parity on Layer 3 edges for first device.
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

    // Tier 3 parity on routes + zero duplicate parses across all devices.
    let lazy_routes = lazy.routes(&[]).expect("lazy routes");
    let eager_routes = RoutesQuestion::new().execute(&eager_dp);
    assert_eq!(
        lazy_routes.rows(),
        eager_routes.rows(),
        "routes mismatch on {}",
        scenario_path.display()
    );
    assert_eq!(
        lazy.stats().blobs_read,
        eager_snap.devices().len(),
        "each device must be parsed at most once on {}",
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
