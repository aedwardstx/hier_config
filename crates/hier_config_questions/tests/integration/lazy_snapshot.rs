//! Integration and dual-entrypoint parity tests for [`LazySnapshot`].

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, StartLocation};
use hier_config_ir::{DEFAULT_VRF, LoweringMode};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DefinedStructuresQuestion, DetectLoopsQuestion,
    Layer3EdgesQuestion, LazySnapshot, NatRulesQuestion, OspfSessionCompatibilityQuestion,
    PolicyPathQuestion, StpTopologyQuestion,
};
use hier_config_questions_core::{
    FilterLineReachabilityQuestion, HeaderConstraint, InterfacePropertiesQuestion, RoutesQuestion,
    TracerouteQuestion, UndefinedReferencesQuestion, UnusedStructuresQuestion,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{TempDirGuard, parse_ios, svec, tcp_flow_str};

fn site_a_flow(src_port: u16) -> hier_config_symbolic::Flow {
    tcp_flow_str("10.10.1.1", "10.10.2.10", src_port, 443)
}

struct SharedScenario {
    json: serde_json::Value,
    eager_snap: NetworkSnapshot,
    eager_dp: Dataplane,
    lazy_map: BTreeMap<String, (Option<Platform>, String)>,
    l1: Option<hier_config_topology::Layer1Topology>,
}

struct SharedScenarioSlot {
    state: Mutex<Option<Arc<SharedScenario>>>,
    remaining: AtomicUsize,
}

impl SharedScenarioSlot {
    const fn new(uses: usize) -> Self {
        Self {
            state: Mutex::new(None),
            remaining: AtomicUsize::new(uses),
        }
    }

    fn acquire(&self, path: &std::path::Path) -> Option<Arc<SharedScenario>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let item = if let Some(existing) = guard.as_ref() {
            Some(Arc::clone(existing))
        } else {
            let built = build_shared_scenario(path).map(Arc::new);
            if let Some(ref arc) = built {
                *guard = Some(Arc::clone(arc));
            }
            built
        };
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            *guard = None;
        }
        item
    }
}

fn shared_scenario_slots() -> &'static Vec<(PathBuf, SharedScenarioSlot)> {
    static SLOTS: OnceLock<Vec<(PathBuf, SharedScenarioSlot)>> = OnceLock::new();
    SLOTS.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let scenarios_root = manifest_dir.join("../../testdata/scenarios");
        let mut files = Vec::new();
        collect_scenario_files(&scenarios_root, &mut files);
        files
            .into_iter()
            .map(|p| (p, SharedScenarioSlot::new(2)))
            .collect()
    })
}

fn build_shared_scenario(scenario_path: &std::path::Path) -> Option<SharedScenario> {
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
    let l1 = if l1_edges.is_empty() {
        None
    } else {
        let topo = hier_config_topology::Layer1Topology::from_edges(l1_edges);
        eager_snap = eager_snap.with_layer1(topo.clone());
        Some(topo)
    };
    let eager_dp = Dataplane::from_snapshot_lazy(&eager_snap);
    Some(SharedScenario {
        json,
        eager_snap,
        eager_dp,
        lazy_map,
        l1,
    })
}

fn make_lazy_from_shared(shared: &SharedScenario, decoy: Option<(&str, &str)>) -> LazySnapshot {
    let mut lazy_map = shared.lazy_map.clone();
    if let Some((dname, dcfg)) = decoy {
        lazy_map.insert(
            dname.to_string(),
            (Some(Platform::CiscoIos), dcfg.to_string()),
        );
    }
    let mut lazy = LazySnapshot::from_map(lazy_map);
    if let Some(l1) = &shared.l1 {
        lazy = lazy.with_layer1_topology(l1.clone());
    }
    lazy
}

fn load_scenario_pair(
    scenario_path: &std::path::Path,
    decoy: Option<(&str, &str)>,
) -> Option<(serde_json::Value, NetworkSnapshot, LazySnapshot)> {
    let shared = build_shared_scenario(scenario_path)?;
    let lazy = make_lazy_from_shared(&shared, decoy);
    Some((shared.json, shared.eager_snap, lazy))
}

fn two_site_configs() -> BTreeMap<String, String> {
    [
        (
            "r1-a",
            "hostname r1-a\ninterface Loopback0\n ip address 10.10.1.1 255.255.255.255\ninterface GigabitEthernet0/0\n ip address 10.10.0.1 255.255.255.252\n no shutdown\nrouter bgp 65001\n neighbor 10.10.0.2 remote-as 65002\n network 10.10.1.0 mask 255.255.255.0\n",
        ),
        (
            "r2-a",
            "hostname r2-a\ninterface Loopback0\n ip address 10.10.2.1 255.255.255.255\ninterface GigabitEthernet0/0\n ip address 10.10.0.2 255.255.255.252\n no shutdown\ninterface GigabitEthernet0/1\n ip address 10.10.2.1 255.255.255.0\n no shutdown\nrouter bgp 65002\n neighbor 10.10.0.1 remote-as 65001\n network 10.10.2.0 mask 255.255.255.0\n",
        ),
        (
            "fw-a",
            "hostname fw-a\nip access-list extended EDGE_IN\n permit ip any any\n deny tcp any any eq 23\nip access-list extended UNUSED_ACL\n permit ip 10.99.0.0 0.0.0.255 any\ninterface GigabitEthernet0/0\n ip address 10.10.2.2 255.255.255.0\n ip access-group EDGE_IN in\n no shutdown\n",
        ),
        (
            "r1-b",
            "hostname r1-b\ninterface GigabitEthernet0/0\n ip address 10.20.0.1 255.255.255.252\n no shutdown\nrouter bgp 65101\n neighbor 10.20.0.2 remote-as 65102\n",
        ),
        (
            "r2-b",
            "hostname r2-b\ninterface GigabitEthernet0/0\n ip address 10.20.0.2 255.255.255.252\n no shutdown\nrouter bgp 65102\n neighbor 10.20.0.1 remote-as 65101\n",
        ),
        (
            "fw-b",
            "hostname fw-b\nip access-list extended SITE_B_IN\n permit ip any any\n deny tcp any any eq 22\ninterface GigabitEthernet0/0\n ip address 10.20.2.2 255.255.255.0\n ip access-group SITE_B_IN in\n no shutdown\n",
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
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
    let eager_policy = PolicyPathQuestion::new(StartLocation::node_vrf("r1-a", DEFAULT_VRF), flow)
        .execute(&eager_dp);
    assert_eq!(
        lazy_pp.forward_paths.len(),
        eager_policy.forward_paths.len()
    );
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
        "IOSXE" | "CISCO_IOSXE" => Some(Platform::CiscoIos),
        "CISCO_IOSXR" => Some(Platform::CiscoXr),
        "AOSCX" => Some(Platform::ArubaAoscx),
        "FORTIOS" => Some(Platform::FortinetFortios),
        "COMWARE5" => Some(Platform::HpComware5),
        "PROCURVE" => Some(Platform::HpProcurve),
        "VRP" => Some(Platform::HuaweiVrp),
        "SRL" => Some(Platform::NokiaSrl),
        "FASTIRON" => Some(Platform::RuckusFastiron),
        _ => raw.parse().ok(),
    }
}

fn verify_one_scenario_eager_vs_lazy(
    scenario_path: &std::path::Path,
    slot: &SharedScenarioSlot,
) -> bool {
    const DECOY_NAME: &str = "__lazy_decoy_unrelated__";
    const DECOY_CFG: &str = "hostname __lazy_decoy_unrelated__\ninterface GigabitEthernet0/0\n ip address 198.18.250.1 255.255.255.252\n no shutdown\n";
    let Some(shared) = slot.acquire(scenario_path) else {
        return false;
    };
    let eager_snap = &shared.eager_snap;
    let eager_dp = &shared.eager_dp;
    let mut lazy = make_lazy_from_shared(&shared, Some((DECOY_NAME, DECOY_CFG)));

    assert_eq!(lazy.stats().blobs_read, 0);
    assert!(!lazy.is_hydrated(DECOY_NAME));

    // Tier 0 parity on first real device: must hydrate ONLY 1 device, skip dataplane,
    // and never touch the injected decoy device.
    let first_dev = lazy
        .device_names()
        .into_iter()
        .find(|n| n != DECOY_NAME)
        .expect("at least one scenario device");
    let first = [first_dev.clone()];
    let lazy_flr = lazy.filter_line_reachability(&first).expect("lazy flr");
    let eager_flr = FilterLineReachabilityQuestion::new()
        .with_nodes(vec![first_dev.clone()])
        .execute(eager_snap)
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

    assert_eq!(
        lazy.defined_structures(&first)
            .expect("lazy defined")
            .rows(),
        DefinedStructuresQuestion::new()
            .with_nodes(vec![first_dev.clone()])
            .execute(eager_snap)
            .rows()
    );
    assert_eq!(
        lazy.unused_structures(&first).expect("lazy unused").rows(),
        UnusedStructuresQuestion::new()
            .with_nodes(vec![first_dev.clone()])
            .execute(eager_snap)
            .rows()
    );
    assert_eq!(lazy.stats().hydrated_devices, 1);
    assert!(!lazy.is_hydrated(DECOY_NAME));

    // Tier 1 parity on Layer 3 edges for first device: decoy must STILL stay unhydrated!
    assert_eq!(
        lazy.layer3_edges(&first).expect("lazy l3_edges").rows(),
        Layer3EdgesQuestion::new()
            .with_nodes(vec![first_dev])
            .execute(eager_snap)
            .rows(),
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
        .execute(eager_dp);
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
    let slots = shared_scenario_slots();
    assert!(
        slots.len() >= 40,
        "expected >= 40 declarative JSON scenarios, found {}",
        slots.len()
    );

    let next_idx = AtomicUsize::new(0);
    let verified_count = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(8)
        .min(slots.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= slots.len() {
                        break;
                    }
                    let (ref path, ref slot) = slots[idx];
                    if verify_one_scenario_eager_vs_lazy(path, slot) {
                        verified_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let verified_count = verified_count.load(Ordering::Relaxed);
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
    // Pin canary-poison to CISCO_IOS via inventory.json so best-fit platform rescue
    // does not reclassify the deliberately corrupt IOS duplicate-child config as NX-OS.
    fs::write(
        tmp.path.join("inventory.json"),
        r#"{"schema_version": 1, "devices": {"canary-poison": {"platform": "CISCO_IOS"}}}"#,
    )
    .expect("write inventory.json");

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

fn run_perm_query(
    lazy: &mut LazySnapshot,
    q: PermQuery,
) -> Vec<hier_config_questions_core::AnswerRow> {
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

    let eager_answers: Vec<(PermQuery, Vec<hier_config_questions_core::AnswerRow>)> = vec![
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
    let cfgs: BTreeMap<String, String> = [
        (
            "v6-r1",
            "hostname v6-r1\nipv6 unicast-routing\ninterface GigabitEthernet0/0\n ipv6 address 2001:db8:12::1/64\n no shutdown\nipv6 route 2001:db8:2::/64 2001:db8:12::2\n",
        ),
        (
            "v6-r2",
            "hostname v6-r2\nipv6 unicast-routing\ninterface GigabitEthernet0/0\n ipv6 address 2001:db8:12::2/64\n no shutdown\ninterface GigabitEthernet0/1\n ipv6 address 2001:db8:2::1/64\n no shutdown\n",
        ),
        (
            "nat-edge",
            "hostname nat-edge\ninterface GigabitEthernet0/0\n ip address 10.50.1.1 255.255.255.252\n no shutdown\nip route 198.51.100.0 255.255.255.0 10.50.1.2\n",
        ),
        (
            "nat-fw",
            "hostname nat-fw\ninterface GigabitEthernet0/0\n ip address 10.50.1.2 255.255.255.252\n ip nat outside\n no shutdown\ninterface GigabitEthernet0/1\n ip address 10.50.2.1 255.255.255.0\n ip nat inside\n no shutdown\nip nat inside source static 10.50.2.10 198.51.100.10\n",
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();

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
    let eager_policy =
        PolicyPathQuestion::new(StartLocation::node_vrf("nat-edge", DEFAULT_VRF), vip_flow)
            .execute(&eager_dp);
    assert_eq!(
        lazy_pp.forward_paths.len(),
        eager_policy.forward_paths.len()
    );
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
        .map_or_else(Vec::new, |arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
}

fn replay_scenario_checks_eager_vs_lazy(
    scenario_path: &std::path::Path,
    slot: &SharedScenarioSlot,
) -> usize {
    let Some(shared) = slot.acquire(scenario_path) else {
        return 0;
    };
    let Some(checks_arr) = shared.json.get("checks").and_then(|v| v.as_array()) else {
        return 0;
    };
    if checks_arr.is_empty() {
        return 0;
    }
    let eager_snap = &shared.eager_snap;
    let eager_dp = &shared.eager_dp;
    let mut lazy = make_lazy_from_shared(&shared, None);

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

        macro_rules! parity_ok {
            ($q_ty:ident, $method:ident, $target:expr) => {{
                let mut eq = $q_ty::new();
                if !nodes.is_empty() {
                    eq = eq.with_nodes(nodes.clone());
                }
                Some((lazy.$method(&nodes).expect(q_name), eq.execute($target)))
            }};
        }
        let pair: Option<(
            hier_config_questions_core::AnswerTable,
            hier_config_questions_core::AnswerTable,
        )> = match q_name {
            "filter_line_reachability" => {
                let mut eq = FilterLineReachabilityQuestion::new();
                if !nodes.is_empty() {
                    eq = eq.with_nodes(nodes.clone());
                }
                Some((
                    lazy.filter_line_reachability(&nodes).expect(q_name),
                    eq.execute(eager_snap).expect("eager flr"),
                ))
            }
            "defined_structures" => {
                parity_ok!(DefinedStructuresQuestion, defined_structures, eager_snap)
            }
            "unused_structures" => {
                parity_ok!(UnusedStructuresQuestion, unused_structures, eager_snap)
            }
            "undefined_references" => parity_ok!(
                UndefinedReferencesQuestion,
                undefined_references,
                eager_snap
            ),
            "nat_rules" => parity_ok!(NatRulesQuestion, nat_rules, eager_snap),
            "interface_properties" => parity_ok!(
                InterfacePropertiesQuestion,
                interface_properties,
                eager_snap
            ),
            "layer3_edges" => parity_ok!(Layer3EdgesQuestion, layer3_edges, eager_snap),
            "stp_topology" => parity_ok!(StpTopologyQuestion, stp_topology, eager_snap),
            "bgp_session_compatibility" => parity_ok!(
                BgpSessionCompatibilityQuestion,
                bgp_session_compatibility,
                eager_dp
            ),
            "ospf_session_compatibility" => parity_ok!(
                OspfSessionCompatibilityQuestion,
                ospf_session_compatibility,
                eager_dp
            ),
            "routes" => parity_ok!(RoutesQuestion, routes, eager_dp),
            "detect_loops" => Some((
                lazy.detect_loops().expect("lazy loops"),
                DetectLoopsQuestion::new()
                    .execute(eager_dp)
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
    let slots = shared_scenario_slots();
    let next_idx = AtomicUsize::new(0);
    let total_checks_replayed = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(8)
        .min(slots.len().max(1));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= slots.len() {
                        break;
                    }
                    let (ref path, ref slot) = slots[idx];
                    let count = replay_scenario_checks_eager_vs_lazy(path, slot);
                    total_checks_replayed.fetch_add(count, Ordering::Relaxed);
                }
            });
        }
    });
    let total_checks_replayed = total_checks_replayed.load(Ordering::Relaxed);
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

// -------------------------------------------------------------------------
// Phase 4: Unified Discovery, Sound Transit Cones, &self Concurrency, CoW FIB Reuse
// -------------------------------------------------------------------------

#[test]
fn phase4_from_dir_discovers_nested_layouts_inventory_junos_standalone_and_json() {
    let tmp = TempDirGuard::new("phase4_discovery");
    // Remove auto-created empty `configs` subdir so root is a nested multi-site repo
    let _ = fs::remove_dir_all(tmp.path.join("configs"));

    // 1. Nested <site>/<dev>/running-config (Cisco IOS)
    fs::create_dir_all(tmp.path.join("dc1/r1")).expect("mkdir dc1/r1");
    fs::write(
        tmp.path.join("dc1/r1/running-config"),
        "hostname r1\ninterface Loopback0\n ip address 10.1.1.1 255.255.255.255\n no shutdown\n",
    )
    .expect("write r1");

    // 2. Curly-brace Junos config under nested <site>/<dev>.cfg (needs preprocess_config_text)
    fs::create_dir_all(tmp.path.join("dc1")).expect("mkdir dc1");
    fs::write(
        tmp.path.join("dc1/junos1.cfg"),
        "system {\n    host-name junos1;\n}\ninterfaces {\n    lo0 {\n        unit 0 {\n            family inet {\n                address 10.1.2.1/32;\n            }\n        }\n    }\n}\n",
    )
    .expect("write junos1");

    // 3. Standalone Cisco ASA firewall config (zero upfront AST)
    fs::create_dir_all(tmp.path.join("edge")).expect("mkdir edge");
    fs::write(
        tmp.path.join("edge/asa1.cfg"),
        "ASA Version 9.16(1)\nhostname asa1\ninterface GigabitEthernet0/0\n nameif outside\n security-level 0\n ip address 192.0.2.1 255.255.255.0\n no shutdown\n",
    )
    .expect("write asa1");

    // 4. Structured OpenConfig JSON (zero upfront AST)
    fs::write(
        tmp.path.join("edge/oc1.json"),
        r#"{
            "openconfig-interfaces:interfaces": {
                "interface": [
                    {
                        "name": "Ethernet1",
                        "config": { "name": "Ethernet1", "enabled": true },
                        "subinterfaces": {
                            "subinterface": [
                                {
                                    "index": 0,
                                    "openconfig-if-ip:ipv4": {
                                        "addresses": {
                                            "address": [
                                                { "ip": "10.90.0.1", "config": { "ip": "10.90.0.1", "prefix-length": 24 } }
                                            ]
                                        }
                                    }
                                }
                            ]
                        }
                    }
                ]
            }
        }"#,
    )
    .expect("write oc1.json");

    // 5. Metadata sidecars that MUST be skipped (not registered as devices)
    fs::write(
        tmp.path.join("inventory.json"),
        r#"{"schema_version": 1, "devices": {"r1": {"platform": "CISCO_IOS", "site": "dc1", "role": "router"}}}"#,
    )
    .expect("write inventory.json");
    fs::write(tmp.path.join("topology.json"), r#"{"edges": []}"#).expect("write topology.json");

    let lazy = LazySnapshot::from_dir(&tmp.path).expect("from_dir nested");
    let names = lazy.device_names();
    assert!(names.contains(&"r1".to_string()), "names={names:?}");
    assert!(names.contains(&"junos1".to_string()), "names={names:?}");
    assert!(names.contains(&"asa1".to_string()), "names={names:?}");
    assert!(names.contains(&"oc1".to_string()), "names={names:?}");
    assert!(
        !names.contains(&"inventory".to_string()),
        "inventory.json must be skipped"
    );
    assert!(
        !names.contains(&"topology".to_string()),
        "topology.json must be skipped"
    );

    // Zero upfront AST parses!
    assert_eq!(lazy.stats().blobs_read, 0);
    assert_eq!(lazy.stats().hydrated_devices, 0);

    // Hydrate each device via &self hydrate_single_device and verify parsed interfaces
    let r1 = lazy.hydrate_single_device("r1").expect("hydrate r1");
    assert!(r1.neutral.interfaces.contains_key("Loopback0"));

    let junos1 = lazy
        .hydrate_single_device("junos1")
        .expect("hydrate junos1");
    assert!(
        !junos1.neutral.interfaces.is_empty(),
        "curly-brace Junos config must be preprocessed and lowered"
    );

    let asa1 = lazy.hydrate_single_device("asa1").expect("hydrate asa1");
    assert!(
        !asa1.neutral.interfaces.is_empty(),
        "standalone ASA config must hydrate lazily"
    );

    let oc1 = lazy.hydrate_single_device("oc1").expect("hydrate oc1");
    assert!(
        !oc1.neutral.interfaces.is_empty(),
        "OpenConfig JSON must hydrate lazily"
    );

    // Second access hits cache with Arc::ptr_eq and zero extra blobs_read
    let r1_again = lazy.hydrate_single_device("r1").expect("cache hit r1");
    assert!(Arc::ptr_eq(&r1, &r1_again));
    assert_eq!(lazy.stats().blobs_read, 4);
}

#[test]
fn phase4_shared_ntp_and_acl_tokens_do_not_collapse_isolated_sites() {
    // Site A and Site B share NTP server 192.0.2.100 and ACL 10.0.0.0/8,
    // which used to collapse them into one giant component under LazyIpIndex!
    let alpha_r1 = "\
hostname a-r1
ntp server 192.0.2.100
logging host 192.0.2.101
ip access-list extended CORP_FILTER
 permit ip 10.0.0.0 0.255.255.255 any
interface Loopback0
 ip address 10.10.1.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.252
 no shutdown
router bgp 65001
 neighbor 10.10.0.2 remote-as 65002
 network 10.10.1.0 mask 255.255.255.0
";
    let alpha_r2 = "\
hostname a-r2
ntp server 192.0.2.100
interface GigabitEthernet0/0
 ip address 10.10.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.2.1 255.255.255.0
 no shutdown
router bgp 65002
 neighbor 10.10.0.1 remote-as 65001
 network 10.10.2.0 mask 255.255.255.0
";
    let beta_r1 = "\
hostname b-r1
ntp server 192.0.2.100
logging host 192.0.2.101
ip access-list extended CORP_FILTER
 permit ip 10.0.0.0 0.255.255.255 any
interface Loopback0
 ip address 10.20.1.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.20.0.1 255.255.255.252
 no shutdown
";
    let map: BTreeMap<String, (Option<Platform>, String)> = [
        (
            "a-r1".to_string(),
            (Some(Platform::CiscoIos), alpha_r1.to_string()),
        ),
        (
            "a-r2".to_string(),
            (Some(Platform::CiscoIos), alpha_r2.to_string()),
        ),
        (
            "b-r1".to_string(),
            (Some(Platform::CiscoIos), beta_r1.to_string()),
        ),
    ]
    .into_iter()
    .collect();

    let lazy = LazySnapshot::from_map(map.clone());
    let flow = tcp_flow_str("10.10.1.1", "10.10.2.10", 50_000, 443);
    let lazy_trace = lazy.traceroute_shared("a-r1", flow).expect("lazy trace");

    // Verify lazy == eager parity
    let eager = lazy.materialize_shared().expect("eager");
    let eager_dp = Dataplane::from_snapshot(&eager);
    let eager_trace = TracerouteQuestion::new(StartLocation::node_vrf("a-r1", DEFAULT_VRF), flow)
        .execute(&eager_dp);
    assert_eq!(lazy_trace.rows(), eager_trace.rows());

    // Now test fresh lazy snapshot: b-r1 MUST NOT be hydrated when tracing Site A!
    let lazy_isolated = LazySnapshot::from_map(map);
    let _ = lazy_isolated
        .traceroute_shared("a-r1", flow)
        .expect("lazy trace");
    assert!(lazy_isolated.is_hydrated("a-r1"));
    assert!(lazy_isolated.is_hydrated("a-r2"));
    assert!(
        !lazy_isolated.is_hydrated("b-r1"),
        "shared NTP/logging/ACL 10.0.0.0/8 must NOT pull isolated Site B into Site A's cone"
    );
}

#[test]
fn phase4_concurrent_shared_hydration_and_cow_fork_o1_fib_reuse() {
    let cfgs = two_site_configs();
    let map: BTreeMap<String, (Option<Platform>, String)> = cfgs
        .iter()
        .map(|(k, v)| (k.clone(), (Some(Platform::CiscoIos), v.clone())))
        .collect();
    let lazy = Arc::new(LazySnapshot::from_map(map).with_cache_budget_bytes(64 * 1024 * 1024));
    let flow = site_a_flow(50_000);

    // 1. Concurrent &self hydration across 4 threads must parse each Site A device at most once.
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let snap = Arc::clone(&lazy);
                s.spawn(move || {
                    let dev = snap.hydrate_single_device("r1-a").expect("hydrate r1-a");
                    let tbl = snap.traceroute_shared("r1-a", flow).expect("trace");
                    (dev, tbl)
                })
            })
            .collect();
        let mut results = Vec::new();
        for h in handles {
            results.push(h.join().expect("thread join"));
        }
        for pair in results.windows(2) {
            assert!(Arc::ptr_eq(&pair[0].0, &pair[1].0));
            assert_eq!(pair[0].1.rows(), pair[1].1.rows());
        }
    });
    assert_eq!(lazy.stats().hydrated_devices, 3);
    assert_eq!(lazy.stats().blobs_read, 3);
    assert!(lazy.stats().hydrated_cache_bytes > 0);
    assert!(lazy.stats().hydrated_cache_bytes <= 64 * 1024 * 1024);

    // 2. CoW fork_with_overrides with ACL-only edit on fw-a:
    //    - Must share unchanged skeleton/sources without re-parsing r1-a or r2-a
    //    - Must reuse base Dataplane FIBs in O(1) via Dataplane::fork_with_snapshot!
    let base_skel = lazy.skeleton().expect("base skeleton");
    let modified_fw_a = "\
hostname fw-a
ip access-list extended EDGE_IN
 deny tcp any any eq 443
 permit ip any any
interface GigabitEthernet0/0
 ip address 10.10.2.2 255.255.255.0
 ip access-group EDGE_IN in
 no shutdown
";
    let mut overrides = BTreeMap::new();
    overrides.insert(
        "fw-a".to_string(),
        (Some(Platform::CiscoIos), modified_fw_a.to_string()),
    );
    let cand = lazy.fork_with_overrides(overrides);
    let cand_skel = cand.skeleton().expect("cand skeleton");
    // ACL-only edit did not change routing skeleton -> Arc::ptr_eq!
    assert!(
        Arc::ptr_eq(&base_skel, &cand_skel),
        "ACL-only override must reuse unchanged base FleetRoutingSkeleton via Arc"
    );

    // Unchanged devices r1-a and r2-a are already hydrated via shared SegmentedWeightCache!
    assert!(cand.is_hydrated("r1-a"));
    assert!(cand.is_hydrated("r2-a"));
    assert!(!cand.is_hydrated("fw-a"));

    let diff_table = lazy
        .differential_reachability_shared(&cand, &svec(&["fw-a"]), HeaderConstraint::ipv4())
        .expect("differential reachability");
    // Only fw-a was parsed in cand; Site B remained completely unread!
    assert_eq!(cand.stats().blobs_read, 1);
    assert!(!cand.is_hydrated("r1-b"));
    assert!(
        lazy.stats().fib_reuses >= 1,
        "ACL-only differential_reachability must reuse base FIB in O(1) via fork_with_snapshot"
    );
    assert_eq!(
        cand.stats().dataplane_builds,
        0,
        "O(1) FIB reuse must not trigger a full candidate dataplane build"
    );
    let _ = diff_table;
}

#[test]
fn phase4_evpn_out_of_path_rr_and_vrf_leak_cone_matches_eager() {
    // EVPN VTEPs leaf1 & leaf2 peer BGP EVPN only via out-of-path rr1, while
    // underlay traffic traverses spine1. decoy1 is an isolated site.
    let leaf1 = "\
hostname leaf1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface Ethernet1
 ip address 10.0.1.1 255.255.255.252
 no shutdown
interface Vlan10
 ip address 10.10.10.1 255.255.255.0
 no shutdown
interface Vxlan1
 vxlan source-interface Loopback0
 vxlan vlan 10 vni 10010
router bgp 65001
 neighbor 10.0.1.2 remote-as 65000
 neighbor 10.255.0.100 remote-as 65000
 network 10.255.0.1/32
";
    let spine1 = "\
hostname spine1
interface Loopback0
 ip address 10.255.0.10 255.255.255.255
interface Ethernet1
 ip address 10.0.1.2 255.255.255.252
 no shutdown
interface Ethernet2
 ip address 10.0.2.2 255.255.255.252
 no shutdown
interface Ethernet3
 ip address 10.0.100.1 255.255.255.252
 no shutdown
router bgp 65000
 neighbor 10.0.1.1 remote-as 65001
 neighbor 10.0.2.1 remote-as 65002
 neighbor 10.0.100.2 remote-as 65000
";
    let leaf2 = "\
hostname leaf2
interface Loopback0
 ip address 10.255.0.2 255.255.255.255
interface Ethernet1
 ip address 10.0.2.1 255.255.255.252
 no shutdown
interface Vlan10
 ip address 10.10.20.1 255.255.255.0
 no shutdown
interface Vxlan1
 vxlan source-interface Loopback0
 vxlan vlan 10 vni 10010
router bgp 65002
 neighbor 10.0.2.2 remote-as 65000
 neighbor 10.255.0.100 remote-as 65000
 network 10.255.0.2/32
";
    let rr1 = "\
hostname rr1
interface Loopback0
 ip address 10.255.0.100 255.255.255.255
interface Ethernet1
 ip address 10.0.100.2 255.255.255.252
 no shutdown
router bgp 65000
 neighbor 10.0.100.1 remote-as 65000
 neighbor 10.255.0.1 remote-as 65001
 neighbor 10.255.0.2 remote-as 65002
 network 10.255.0.100/32
";
    let decoy1 = "\
hostname decoy1
interface Ethernet1
 ip address 198.51.100.1 255.255.255.252
 no shutdown
";
    let map: BTreeMap<String, (Option<Platform>, String)> = [
        ("leaf1".into(), (Some(Platform::AristaEos), leaf1.into())),
        ("spine1".into(), (Some(Platform::AristaEos), spine1.into())),
        ("leaf2".into(), (Some(Platform::AristaEos), leaf2.into())),
        ("rr1".into(), (Some(Platform::AristaEos), rr1.into())),
        ("decoy1".into(), (Some(Platform::AristaEos), decoy1.into())),
    ]
    .into_iter()
    .collect();

    let lazy = LazySnapshot::from_map(map.clone());
    let flow = tcp_flow_str("10.10.10.1", "10.255.0.2", 40_000, 443);
    let lazy_trace = lazy
        .traceroute_shared("leaf1", flow)
        .expect("lazy evpn trace");
    assert!(
        lazy.is_hydrated("spine1"),
        "underlay spine1 must be hydrated"
    );
    assert!(
        !lazy.is_hydrated("decoy1"),
        "unrelated decoy1 must remain unhydrated"
    );

    let eager_snap = LazySnapshot::from_map(map)
        .materialize_shared()
        .expect("eager");
    let eager_dp = Dataplane::from_snapshot(&eager_snap);
    let eager_trace = TracerouteQuestion::new(StartLocation::node_vrf("leaf1", DEFAULT_VRF), flow)
        .execute(&eager_dp);
    assert_eq!(lazy_trace.rows(), eager_trace.rows());
}

#[test]
fn phase4_dnat_fhrp_mlag_l2_reload_and_demand_batch_planner() {
    use hier_config_questions::Network;
    use hier_config_questions_core::QuestionDemand;

    let tmp = TempDirGuard::new("phase4_reload_and_batch");
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.50.0.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.50.1.2 255.255.255.0
 standby 10 ip 10.50.1.1
 no shutdown
ip route 0.0.0.0 0.0.0.0 10.50.0.2
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.50.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.50.2.1 255.255.255.0
 no shutdown
ip route 10.50.1.0 255.255.255.0 10.50.0.1
";
    let sw_fhrp_peer = "\
hostname r1-peer
interface GigabitEthernet0/1
 ip address 10.50.1.3 255.255.255.0
 standby 10 ip 10.50.1.1
 no shutdown
";
    let decoy = "\
hostname decoy-oob
interface GigabitEthernet0/0
 ip address 198.18.99.1 255.255.255.252
 no shutdown
";
    fs::write(tmp.path.join("configs/r1.cfg"), r1_cfg).expect("write r1");
    fs::write(tmp.path.join("configs/r2.cfg"), r2_cfg).expect("write r2");
    fs::write(tmp.path.join("configs/r1-peer.cfg"), sw_fhrp_peer).expect("write r1-peer");
    fs::write(tmp.path.join("configs/decoy-oob.cfg"), decoy).expect("write decoy");

    let lazy = LazySnapshot::from_dir(&tmp.path).expect("from_dir");
    // 1. Symbolic reachability honors headers.dst_prefixes & includes FHRP peer while skipping decoy
    let hdr = HeaderConstraint::ipv4().with_dst_ipv4(
        hier_config_symbolic::Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 50, 2, 0), 24)
            .expect("v4 pfx"),
    );
    let lazy_reach = lazy
        .reachability_shared(Some("r1"), hdr.clone())
        .expect("lazy reachability");
    assert!(lazy.is_hydrated("r1"));
    assert!(lazy.is_hydrated("r2"));
    assert!(
        lazy.is_hydrated("r1-peer"),
        "FHRP sibling must be included in cone"
    );
    assert!(!lazy.is_hydrated("decoy-oob"), "decoy must stay unhydrated");

    let eager_snap = LazySnapshot::from_dir(&tmp.path)
        .expect("from_dir eager")
        .materialize_shared()
        .expect("materialize");
    let eager_dp = Dataplane::from_snapshot(&eager_snap);
    let eager_reach = hier_config_questions_core::ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_headers(hdr)
        .execute(&eager_dp)
        .expect("eager reachability");
    assert_eq!(lazy_reach.rows(), eager_reach.rows());

    // 2. DemandBatchPlanner merges overlapping cones
    let demands = vec![
        QuestionDemand::FlowEndpoints {
            start_node: Some("r1".to_string()),
            src_ip: Some("10.50.1.2".parse().expect("ip")),
            dst_ip: Some("10.50.2.1".parse().expect("ip")),
        },
        QuestionDemand::FlowEndpoints {
            start_node: Some("r2".to_string()),
            src_ip: Some("10.50.2.1".parse().expect("ip")),
            dst_ip: Some("10.50.1.2".parse().expect("ip")),
        },
    ];
    let batches = lazy
        .plan_demand_batches(&demands, 64)
        .expect("plan batches");
    assert_eq!(
        batches.len(),
        1,
        "identical/overlapping cones must coalesce into 1 batch"
    );
    assert_eq!(batches[0].demand_indices, vec![0, 1]);

    // 3. reload() invalidates only modified files while preserving unchanged cached devices
    let r2_before = lazy.hydrate_single_device("r2").expect("r2 before");
    let updated_r1 = format!("{r1_cfg}!\n! updated comment\n");
    fs::write(tmp.path.join("configs/r1.cfg"), updated_r1).expect("rewrite r1");
    let report = lazy.reload().expect("reload");
    assert_eq!(report.modified, 1);
    assert_eq!(report.unchanged, 3);
    assert!(!lazy.is_hydrated("r1"), "modified r1 must be invalidated");
    assert!(lazy.is_hydrated("r2"), "unchanged r2 must stay cached");
    let r2_after = lazy.hydrate_single_device("r2").expect("r2 after");
    assert!(Arc::ptr_eq(&r2_before, &r2_after));
    assert_eq!(lazy.stats().incremental_reload_files, 1);

    // 4. StagedNetwork::diff_reachability uses O(1) FIB reuse on ACL-only edit
    let net = Network::open(&tmp.path).expect("Network::open");
    let acl_edit = "\
hostname r2
ip access-list extended BLOCK_TELNET
 deny tcp any any eq 23
 permit ip any any
interface GigabitEthernet0/0
 ip address 10.50.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.50.2.1 255.255.255.0
 ip access-group BLOCK_TELNET out
 no shutdown
ip route 10.50.1.0 255.255.255.0 10.50.0.1
";
    let staged = net.stage([("r2", acl_edit)]).expect("stage");
    let diff = staged
        .diff_reachability(HeaderConstraint::ipv4())
        .expect("diff_reachability");
    assert!(
        staged.baseline().stats().fib_reuses >= 1,
        "StagedNetwork ACL-only diff must reuse FIB in O(1)"
    );
    assert_eq!(staged.candidate().stats().dataplane_builds, 0);
    assert!(!staged.candidate().is_hydrated("decoy-oob"));
    let _ = diff;
}
