//! Deterministic, CI-safe scale & memory-invariant regression tests.
//!
//! Guards the steady-state memory and zero-unpack invariants established by:
//! - Rec #3 (`SharedRibCache` masked base sharing: `<= 8.0` B/route),
//! - Rec #6 (`SharedFibCache` `RelativeVrfFib` deduplication across homogeneous leaves),
//! - Zero-unpack `RoutesQuestion` & `BgpSessionCompatibilityQuestion` execution, and
//! - Multi-vendor Enterprise BGP + `FortiOS` stateful zone firewall + IOS-XE ACL scale.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, FlowDisposition, StartLocation};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, RoutePolicyAction};
use hier_config_minesweeper::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DetectLoopsQuestion, MultipathConsistencyQuestion,
    SearchRoutePoliciesQuestion,
};
use hier_config_questions_core::{
    FilterLineReachabilityQuestion, HeaderConstraint, ReachabilityQuestion, RoutesQuestion,
    TestFiltersQuestion,
};
use hier_config_symbolic::{Ipv6Prefix as HsIpv6Prefix, PortRange};

use crate::common::{TempDirGuard as TempSnapshotDir, hs_v4, svec, tcp_flow_str};

fn detect_platform_from_text(text: &str) -> Platform {
    for line in text.lines().take(5) {
        let lower = line.trim().to_ascii_lowercase();
        if lower.contains("rancid-content-type: arista") {
            return Platform::AristaEos;
        }
        if lower.contains("rancid-content-type: fortios") || lower == "config system global" {
            return Platform::FortinetFortios;
        }
        if lower.contains("rancid-content-type: cisco-nx")
            || lower.starts_with("!command: show running-config")
            || lower.starts_with("feature ")
        {
            return Platform::CiscoNxos;
        }
        if lower.contains("rancid-content-type: cisco-xr") {
            return Platform::CiscoXr;
        }
        if lower.contains("rancid-content-type: juniper") {
            return Platform::JuniperJunos;
        }
    }
    Platform::CiscoIos
}

fn load_snapshot(dir: &Path) -> hier_config_topology::NetworkSnapshot {
    let configs_dir = dir.join("configs");
    let mut entries: Vec<PathBuf> = fs::read_dir(&configs_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", configs_dir.display()))
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file())
        .collect();
    entries.sort();

    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(entries.len().max(1));
    let chunk_size = entries.len().div_ceil(workers);
    let devices: Vec<(String, hier_config_ir::NeutralDeviceConfig)> = std::thread::scope(|scope| {
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = entries
            .chunks(chunk_size)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|path| {
                            let name = path
                                .file_stem()
                                .and_then(|stem| stem.to_str())
                                .unwrap_or("device")
                                .to_string();
                            let raw = fs::read_to_string(path).unwrap_or_else(|err| {
                                panic!("failed to read {}: {err}", path.display())
                            });
                            let platform = detect_platform_from_text(&raw);
                            let tree = Tree::from_str(platform, &raw).unwrap_or_else(|err| {
                                panic!("failed to parse {}: {err}", path.display())
                            });
                            let dev = lower_tree(&tree).unwrap_or_else(|err| {
                                panic!("failed to lower {}: {err}", path.display())
                            });
                            (name, dev)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("load_snapshot worker"))
            .collect()
    });

    let mut snap = hier_config_topology::NetworkSnapshot::new();
    snap.insert_devices(devices);
    snap
}

fn write_cfg(configs_dir: &Path, filename: &str, body: &str) {
    fs::write(configs_dir.join(filename), body)
        .unwrap_or_else(|err| panic!("failed to write {filename}: {err}"));
}

const fn p2p_octets(base_octet: usize, idx: usize) -> (usize, usize) {
    (base_octet + (idx / 64), (idx % 64) * 4)
}

fn write_clos_spines(configs_dir: &Path, n_spines: usize, n_leaves: usize, dual_stack: bool) {
    for s in 1..=n_spines {
        let mut cfg = String::with_capacity(4096);
        let v6_hdr = if dual_stack {
            "ipv6 unicast-routing\n"
        } else {
            ""
        };
        let v6_lo = if dual_stack {
            format!("  ipv6 address 2001:db8:ff::{s:x}/128\n  ipv6 ospf 1 area 0.0.0.0\n")
        } else {
            String::new()
        };
        let _ = write!(
            cfg,
            "!RANCID-CONTENT-TYPE: arista\nhostname spine-{s:02}\nip routing\n{v6_hdr}\
             interface Loopback0\n  ip address 10.255.0.{s}/32\n{v6_lo}"
        );

        let mut ospf_nets = vec![format!("10.255.0.{s}/32")];
        let mut bgp_nbrs: Vec<(String, usize)> = Vec::new();
        let mut eth = 1usize;

        for leaf in (s..=n_leaves).step_by(n_spines) {
            let (b, c) = p2p_octets(100, leaf);
            let _ = write!(
                cfg,
                "interface Ethernet{eth}\n  no switchport\n  ip address 10.{b}.{c}.1/30\n"
            );
            if dual_stack {
                let _ = writeln!(cfg, "  ipv6 address 2001:db8:{b:x}:{c:x}::1/64");
                if leaf == n_leaves {
                    let _ = writeln!(cfg, "  ipv6 ospf 1 area 0.0.0.0");
                }
            }
            let _ = writeln!(cfg, "  no shutdown");
            ospf_nets.push(format!("10.{b}.{c}.0/30"));
            bgp_nbrs.push((format!("10.{b}.{c}.2"), 65_100 + leaf));
            eth += 1;
        }

        let prev = if s == 1 { n_spines } else { s - 1 };
        for (idx, oct, host, v6_host) in [(eth, s, 1, 1), (eth + 1, prev, 2, 2)] {
            let _ = write!(
                cfg,
                "interface Ethernet{idx}\n  no switchport\n  ip address 10.250.{oct}.{host}/30\n"
            );
            if dual_stack {
                let _ = write!(
                    cfg,
                    "  ipv6 address 2001:db8:fa:{oct:x}::{v6_host}/64\n  ipv6 ospf 1 area 0.0.0.0\n"
                );
            }
            let _ = writeln!(cfg, "  no shutdown");
            ospf_nets.push(format!("10.250.{oct}.0/30"));
        }

        let _ = write!(cfg, "router ospf 1\n  router-id 10.255.0.{s}\n");
        for net in &ospf_nets {
            let _ = writeln!(cfg, "  network {net} area 0.0.0.0");
        }
        if dual_stack {
            let _ = write!(cfg, "ipv6 router ospf 1\n  router-id 10.255.0.{s}\n");
        }
        let _ = write!(
            cfg,
            "router bgp 65000\n  router-id 10.255.0.{s}\n  maximum-paths 4\n  network 10.255.0.{s}/32\n"
        );
        for (peer_ip, remote_as) in &bgp_nbrs {
            let _ = writeln!(cfg, "  neighbor {peer_ip} remote-as {remote_as}");
        }
        let _ = writeln!(cfg, "end");
        write_cfg(configs_dir, &format!("spine-{s:02}.cfg"), &cfg);
    }
}

fn write_clos_leaves(configs_dir: &Path, n_leaves: usize, n_nxos_leaves: usize) {
    for l in 1..=n_leaves {
        let (b, c) = p2p_octets(100, l);
        let asn = 65_100 + l;
        if l <= n_nxos_leaves {
            let cfg = format!(
                "!Command: show running-config\nhostname nx-leaf-{l:03}\nfeature ospf\nfeature bgp\n\
                 ip access-list LEAF_IN\n  10 permit tcp 10.0.0.0/8 any eq 443\n  20 permit tcp 10.0.0.0/8 any eq 80\n  30 permit ip 10.0.0.0/8 any\n  40 permit ip 172.16.0.0/12 any\n  50 deny ip any any\n\
                 interface loopback0\n  ip address 10.254.0.{l}/32\n  ip router ospf 1 area 0.0.0.0\n\
                 interface Ethernet1/1\n  no switchport\n  ip address 10.{b}.{c}.2/30\n  ip access-group LEAF_IN in\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n\
                 interface Ethernet1/2\n  no switchport\n  ip address 172.16.{l}.1/24\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n\
                 interface Ethernet1/3\n  no switchport\n  ip address 172.18.{l}.1/24\n  ip router ospf 1 area 0.0.0.0\n  no shutdown\n\
                 ip route 172.20.{l}.0/28 172.16.{l}.254\nip route 172.20.{l}.16/28 172.16.{l}.254\n\
                 router ospf 1\n  router-id 10.254.0.{l}\nrouter bgp {asn}\n  router-id 10.254.0.{l}\n  address-family ipv4 unicast\n    network 172.16.{l}.0/24\n  neighbor 10.{b}.{c}.1\n    remote-as 65000\n    address-family ipv4 unicast\n"
            );
            write_cfg(configs_dir, &format!("nx-leaf-{l:03}.cfg"), &cfg);
        } else {
            let cfg = format!(
                "hostname ios-leaf-{l:03}\nip access-list extended LEAF_IN\n permit tcp 10.0.0.0 0.255.255.255 any eq 443\n permit tcp 10.0.0.0 0.255.255.255 any eq 80\n permit ip 10.0.0.0 0.255.255.255 any\n permit ip 172.16.0.0 0.15.255.255 any\n deny ip any any\n\
                 interface Loopback0\n ip address 10.254.0.{l} 255.255.255.255\n\
                 interface GigabitEthernet0/0\n ip address 10.{b}.{c}.2 255.255.255.252\n ip access-group LEAF_IN in\n no shutdown\n\
                 interface GigabitEthernet0/1\n ip address 172.16.{l}.1 255.255.255.0\n no shutdown\n\
                 interface GigabitEthernet0/2\n ip address 172.18.{l}.1 255.255.255.0\n no shutdown\n\
                 ip route 172.20.{l}.0 255.255.255.240 172.16.{l}.254\nip route 172.20.{l}.16 255.255.255.240 172.16.{l}.254\n\
                 router ospf 1\n router-id 10.254.0.{l}\n network 10.254.0.{l} 0.0.0.0 area 0\n network 10.{b}.{c}.0 0.0.0.3 area 0\n network 172.16.{l}.0 0.0.0.255 area 0\n network 172.18.{l}.0 0.0.0.255 area 0\n\
                 router bgp {asn}\n bgp router-id 10.254.0.{l}\n network 172.16.{l}.0 mask 255.255.255.0\n neighbor 10.{b}.{c}.1 remote-as 65000\nend\n"
            );
            write_cfg(configs_dir, &format!("ios-leaf-{l:03}.cfg"), &cfg);
        }
    }
}

fn build_clos_100_snapshot(configs_dir: &Path) {
    write_clos_spines(configs_dir, 4, 96, false);
    write_clos_leaves(configs_dir, 96, 48);
}

fn write_ent_cores(configs_dir: &Path, n_cores: usize, n_fws: usize, n_branches: usize) {
    for core_idx in 1..=n_cores {
        let mut cfg = format!(
            "!RANCID-CONTENT-TYPE: arista\nhostname ent-core-{core_idx:02}\nip routing\n\
             ip prefix-list PL_ENT_CORP seq 10 permit 10.0.0.0/8 le 24\n\
             ip prefix-list PL_ENT_CORP seq 20 permit 172.16.0.0/12 le 24\n\
             ip prefix-list PL_ENT_DENY seq 10 permit 192.0.2.0/24\n\
             route-map RM_ENT deny 10\n  match ip address prefix-list PL_ENT_DENY\n\
             route-map RM_ENT permit 20\n  match ip address prefix-list PL_ENT_CORP\n  set local-preference 200\n  set community 65000:100\n\
             route-map RM_ENT permit 30\n  set local-preference 150\n\
             interface Loopback0\n  ip address 10.255.0.{core_idx}/32\n"
        );
        let mut ospf_nets = vec![format!("10.255.0.{core_idx}/32")];
        let mut bgp_nbrs: Vec<(String, usize)> = Vec::new();
        let mut eth = 1usize;

        for (base, count, as_base, add_ospf) in
            [(100, n_fws, 65_200, false), (140, n_branches, 65_600, true)]
        {
            for idx in (core_idx..=count).step_by(n_cores) {
                let (b, c) = p2p_octets(base, idx);
                let _ = write!(
                    cfg,
                    "interface Ethernet{eth}\n  no switchport\n  ip address 10.{b}.{c}.1/30\n  no shutdown\n"
                );
                if add_ospf {
                    ospf_nets.push(format!("10.{b}.{c}.0/30"));
                }
                bgp_nbrs.push((format!("10.{b}.{c}.2"), as_base + idx));
                eth += 1;
            }
        }

        let prev = if core_idx == 1 { n_cores } else { core_idx - 1 };
        let next = (core_idx % n_cores) + 1;
        let _ = write!(
            cfg,
            "interface Ethernet{eth}\n  no switchport\n  ip address 10.250.{core_idx}.1/30\n  no shutdown\n\
             interface Ethernet{}\n  no switchport\n  ip address 10.250.{prev}.2/30\n  no shutdown\n\
             router ospf 1\n  router-id 10.255.0.{core_idx}\n",
            eth + 1
        );
        ospf_nets.push(format!("10.250.{core_idx}.0/30"));
        ospf_nets.push(format!("10.250.{prev}.0/30"));
        for net in &ospf_nets {
            let _ = writeln!(cfg, "  network {net} area 0.0.0.0");
        }
        let _ = write!(
            cfg,
            "router bgp {}\n  router-id 10.255.0.{core_idx}\n  network 10.255.0.{core_idx}/32\n  \
             neighbor 10.250.{core_idx}.2 remote-as {}\n  neighbor 10.250.{prev}.1 remote-as {}\n",
            65_000 + core_idx,
            65_000 + next,
            65_000 + prev
        );
        for (peer_ip, remote_as) in &bgp_nbrs {
            let _ = write!(
                cfg,
                "  neighbor {peer_ip} remote-as {remote_as}\n  neighbor {peer_ip} route-map RM_ENT out\n"
            );
        }
        let _ = writeln!(cfg, "end");
        write_cfg(configs_dir, &format!("ent-core-{core_idx:02}.cfg"), &cfg);
    }
}

fn write_ent_firewalls(configs_dir: &Path, n_cores: usize, n_fws: usize, fw_rules: usize) {
    for fw in 1..=n_fws {
        let core_idx = ((fw - 1) % n_cores) + 1;
        let (b, c) = p2p_octets(100, fw);
        let mut cfg = format!(
            "#RANCID-CONTENT-TYPE: fortios\n#config-version=FGT60F-7.2.5\n\
             config system global\n    set hostname \"ent-fw-{fw:03}\"\nend\n\
             config system interface\n    edit \"port1\"\n        set ip 10.{b}.{c}.2 255.255.255.252\n    next\n    edit \"port2\"\n        set ip 172.16.{fw}.1 255.255.255.0\n    next\nend\n\
             config system zone\n    edit \"WAN_ZONE\"\n        set interface \"port1\"\n    next\n    edit \"LAN_ZONE\"\n        set interface \"port2\"\n    next\nend\n\
             config firewall address\n    edit \"NET_CORP\"\n        set subnet 10.0.0.0 255.0.0.0\n    next\n    edit \"NET_BRANCHES\"\n        set subnet 172.16.0.0 255.240.0.0\n    next\n    edit \"NET_SITE_LAN\"\n        set subnet 172.16.{fw}.0 255.255.255.0\n    next\nend\n\
             config firewall addrgrp\n    edit \"GRP_TRUSTED\"\n        set member \"NET_CORP\" \"NET_BRANCHES\"\n    next\nend\n\
             config firewall policy\n"
        );
        for r in 1..=fw_rules {
            let src = if r % 2 == 0 {
                "GRP_TRUSTED"
            } else {
                "NET_CORP"
            };
            let dst = if r == fw_rules {
                "NET_SITE_LAN"
            } else {
                "NET_BRANCHES"
            };
            let act = if r % 5 == 0 { "deny" } else { "accept" };
            let _ = write!(
                cfg,
                "    edit {r}\n        set srcintf \"WAN_ZONE\"\n        set dstintf \"LAN_ZONE\"\n        set srcaddr \"{src}\"\n        set dstaddr \"{dst}\"\n        set action {act}\n        set service \"HTTPS\"\n    next\n"
            );
        }
        let _ = write!(
            cfg,
            "end\nconfig router bgp\n    set as {}\n    set router-id 172.16.{fw}.1\n    \
             config neighbor\n        edit \"10.{b}.{c}.1\"\n            set remote-as {}\n        next\n    end\n    \
             config network\n        edit 1\n            set prefix 172.16.{fw}.0 255.255.255.0\n        next\n    end\nend\n",
            65_200 + fw,
            65_000 + core_idx
        );
        write_cfg(configs_dir, &format!("ent-fw-{fw:03}.cfg"), &cfg);
    }
}

fn write_ent_branches(configs_dir: &Path, n_cores: usize, n_branches: usize, acl_lines: usize) {
    for br in 1..=n_branches {
        let core_idx = ((br - 1) % n_cores) + 1;
        let (b, c) = p2p_octets(140, br);
        let mut cfg = format!("hostname ent-br-{br:03}\nip access-list extended ACL_BRANCH_IN\n");
        for rule_i in 0..(acl_lines - 4) {
            let port = 1000 + (rule_i % 500);
            let src_oct = 1 + ((rule_i + br) % 200);
            let action = if rule_i % 7 == 0 { "deny" } else { "permit" };
            let _ = writeln!(
                cfg,
                " {action} tcp 10.{src_oct}.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq {port}"
            );
        }
        let _ = write!(
            cfg,
            " permit tcp 10.0.0.0 0.255.255.255 172.16.0.0 0.15.255.255 eq 443\n \
             permit tcp 10.1.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq 443\n \
             permit ip 10.0.0.0 0.255.255.255 any\n deny ip any any\n\
             interface Loopback0\n ip address 10.253.0.{br} 255.255.255.255\n\
             interface GigabitEthernet0/0\n ip address 10.{b}.{c}.2 255.255.255.252\n ip access-group ACL_BRANCH_IN in\n no shutdown\n\
             interface GigabitEthernet0/1\n ip address 172.24.{br}.1 255.255.255.0\n no shutdown\n\
             router ospf 1\n router-id 10.253.0.{br}\n network 10.{b}.{c}.0 0.0.0.3 area 0\n network 172.24.{br}.0 0.0.0.255 area 0\n\
             router bgp {}\n bgp router-id 10.253.0.{br}\n network 172.24.{br}.0 mask 255.255.255.0\n neighbor 10.{b}.{c}.1 remote-as {}\nend\n",
            65_600 + br,
            65_000 + core_idx
        );
        write_cfg(configs_dir, &format!("ent-br-{br:03}.cfg"), &cfg);
    }
}

fn build_enterprise_60_snapshot(configs_dir: &Path) {
    write_ent_cores(configs_dir, 4, 28, 28);
    write_ent_firewalls(configs_dir, 4, 28, 50);
    write_ent_branches(configs_dir, 4, 28, 100);
}

#[test]
fn clos_200_memory_sharing_and_zero_unpack_invariants() {
    let tmp = TempSnapshotDir::new("clos100");
    build_clos_100_snapshot(&tmp.configs_dir());

    let snapshot = load_snapshot(tmp.path());
    assert_eq!(snapshot.devices().len(), 100);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(
        dp.report().converged,
        "100-device Clos dataplane did not converge: {:?}",
        dp.report()
    );

    let mem = dp.memory_stats();
    assert!(
        mem.total_rib_routes > 10_000,
        "expected > 10,000 installed RIB routes, got {}",
        mem.total_rib_routes
    );

    // Rec #3 (`SharedRibCache` masked base sharing): <= 8.0 B/route.
    #[allow(clippy::cast_precision_loss)]
    let bytes_per_route =
        (mem.packed_route_bytes + mem.arena_bytes) as f64 / mem.total_rib_routes as f64;
    assert!(
        bytes_per_route <= 8.0,
        "Rec #3 regression: steady route memory is {bytes_per_route:.2} B/route \
         (packed={} B, arena={} B, routes={}), expected <= 8.0 B/route",
        mem.packed_route_bytes,
        mem.arena_bytes,
        mem.total_rib_routes
    );

    // Rec #6 (`SharedFibCache`): 96 leaves share <= 8 RelativeVrfFib tries (<= 12 total with 4 spines).
    let unique_fibs = dp.unique_shared_fib_count();
    assert!(
        unique_fibs <= 12,
        "Rec #6 regression: expected <= 12 unique shared FIB tries across 100 devices, got {unique_fibs}"
    );

    // Zero-unpack `RoutesQuestion` invariant + O(1) random-access `row_at`.
    let routes_table = RoutesQuestion::new().execute(&dp);
    assert!(
        !dp.has_unpacked_ribs(),
        "RoutesQuestion unexpectedly unpacked dataplane RIBs"
    );
    assert_eq!(routes_table.len(), mem.total_rib_routes);
    assert!(routes_table.row_at(0).is_some());
    assert!(routes_table.row_at(routes_table.len() - 1).is_some());
    assert!(
        !dp.has_unpacked_ribs(),
        "RoutesQuestion::row_at unexpectedly unpacked dataplane RIBs"
    );

    // Zero-unpack `BgpSessionCompatibilityQuestion` invariant.
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !bgp_compat.is_empty(),
        "expected non-empty BGP session compatibility table"
    );
    assert!(
        !dp.has_unpacked_ribs(),
        "BgpSessionCompatibilityQuestion unexpectedly unpacked dataplane RIBs"
    );

    // Loop-free and multipath-consistent forwarding plane.
    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .expect("detectLoops should succeed");
    assert_eq!(loops.len(), 0, "expected 0 forwarding loops in Clos fabric");

    let mp = MultipathConsistencyQuestion::new()
        .with_max_bdd_nodes(4_000_000)
        .execute(&dp)
        .expect("multipathConsistency should succeed");
    assert_eq!(
        mp.len(),
        0,
        "expected 0 multipath inconsistencies in Clos fabric"
    );
}

fn assert_enterprise_questions(snapshot: &hier_config_topology::NetworkSnapshot, dp: &Dataplane) {
    // FilterLineReachabilityQuestion detects shadowed lines on branches & firewalls.
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_max_bdd_nodes(4_000_000)
        .execute(snapshot)
        .expect("filterLineReachability should succeed");
    assert!(
        !shadowed.is_empty(),
        "expected shadowed ACL/firewall policy lines to be detected"
    );

    // TestFiltersQuestion evaluates HTTPS flow across snapshot filters.
    let tf = TestFiltersQuestion::new(tcp_flow_str("172.24.1.10", "172.16.1.10", 50_000, 443))
        .execute(snapshot);
    assert!(!tf.is_empty(), "expected non-empty testFilters output");

    // ReachabilityQuestion through a FortiOS stateful zone firewall (WAN_ZONE -> LAN_ZONE).
    let headers = HeaderConstraint::any()
        .with_src_ipv4(hs_v4(172, 24, 1, 0, 24))
        .with_dst_ipv4(hs_v4(172, 16, 1, 0, 24))
        .with_ip_protocol(6)
        .with_dst_port(PortRange::single(443));
    let reach = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ent-br-001", DEFAULT_VRF))
        .with_headers(headers)
        .with_actions(vec![
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::Accepted,
        ])
        .execute(dp)
        .expect("reachability through stateful firewall should succeed");
    assert!(
        !reach.is_empty(),
        "expected HTTPS traffic from ent-br-001 to reach ent-fw-001 LAN through WAN_ZONE->LAN_ZONE"
    );

    // SearchRoutePoliciesQuestion on Arista core outbound `RM_ENT`.
    let pfx: IpPrefix = "10.1.0.0/16".parse().expect("valid prefix");
    let srp = SearchRoutePoliciesQuestion::new(
        BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(pfx)),
        RoutePolicyAction::Permit,
    )
    .with_nodes(svec(&["ent-core-01"]))
    .with_policies(svec(&["RM_ENT"]))
    .execute(snapshot);
    assert!(
        !srp.is_empty(),
        "expected RM_ENT on ent-core-01 to permit 10.1.0.0/16"
    );

    // DetectLoopsQuestion: 0 loops.
    let loops = DetectLoopsQuestion::new()
        .execute(dp)
        .expect("detectLoops should succeed");
    assert_eq!(
        loops.len(),
        0,
        "expected 0 forwarding loops in Enterprise topology"
    );
}

#[test]
fn enterprise_bgp_stateful_firewalls_scale_invariants() {
    let tmp = TempSnapshotDir::new("ent60");
    build_enterprise_60_snapshot(&tmp.configs_dir());

    let snapshot = load_snapshot(tmp.path());
    assert_eq!(snapshot.devices().len(), 60);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(
        dp.report().converged,
        "60-device Enterprise dataplane did not converge: {:?}",
        dp.report()
    );

    // Verify BGP session compatibility covers all 60 devices.
    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    let mut bgp_nodes = BTreeSet::new();
    for row in &bgp_compat {
        if let Some(node) = row.get("node").and_then(|v| v.as_str()) {
            bgp_nodes.insert(node.to_owned());
        }
    }
    assert_eq!(
        bgp_nodes.len(),
        60,
        "expected BGP sessions on all 60 enterprise devices, saw {}",
        bgp_nodes.len()
    );

    // RoutesQuestion + compact memory_stats().
    let mem = dp.memory_stats();
    assert!(
        mem.total_rib_routes > 1_000,
        "expected > 1,000 RIB routes across 60 enterprise devices, got {}",
        mem.total_rib_routes
    );
    let routes_table = RoutesQuestion::new().execute(&dp);
    assert_eq!(routes_table.len(), mem.total_rib_routes);
    assert!(!dp.has_unpacked_ribs());

    #[allow(clippy::cast_precision_loss)]
    let bytes_per_route =
        (mem.packed_route_bytes + mem.arena_bytes) as f64 / mem.total_rib_routes as f64;
    assert!(
        bytes_per_route <= 64.0,
        "expected compact enterprise route memory <= 64.0 B/route, got {bytes_per_route:.2} B/route"
    );
    assert!(
        mem.packed_route_bytes <= 256 * 1024,
        "expected compact packed enterprise RIB <= 256 KiB, got {} B",
        mem.packed_route_bytes
    );

    assert_enterprise_questions(&snapshot, &dp);
}

fn build_dual_stack_clos_100_snapshot(configs_dir: &Path) {
    let n_leaves = 96usize;
    write_clos_spines(configs_dir, 4, n_leaves, true);

    for l in 1..=n_leaves {
        let (b, c) = p2p_octets(100, l);
        let ospf_if = if l == n_leaves {
            " ipv6 ospf 1 area 0\n"
        } else {
            ""
        };
        let v6_def = if l == 1 {
            format!("ipv6 route ::/0 2001:db8:{b:x}:{c:x}::1\n")
        } else {
            String::new()
        };
        let v6_rtr = if l == n_leaves {
            format!("ipv6 router ospf 1\n router-id 10.254.0.{l}\n")
        } else {
            String::new()
        };
        let cfg = format!(
            "hostname ds-leaf-{l:03}\nipv6 unicast-routing\n\
             interface Loopback0\n ip address 10.254.0.{l} 255.255.255.255\n ipv6 address 2001:db8:fe:{l:x}::1/128\n\
             interface GigabitEthernet0/0\n ip address 10.{b}.{c}.2 255.255.255.252\n ipv6 address 2001:db8:{b:x}:{c:x}::2/64\n{ospf_if} no shutdown\n\
             interface GigabitEthernet0/1\n ip address 172.16.{l}.1 255.255.255.0\n ipv6 address 2001:db8:b:{l:x}::1/64\n{ospf_if} no shutdown\n\
             {v6_def}ip route 172.20.{l}.0 255.255.255.0 172.16.{l}.254\nip route 172.20.{l}.0 255.255.255.192 172.16.{l}.254\n\
             ip route 172.20.{l}.128 255.255.255.240 172.16.{l}.254\nip route 172.20.{l}.200 255.255.255.255 172.16.{l}.254\n\
             ipv6 route 2001:db8:{:x}::/48 2001:db8:b:{l:x}::fe\nipv6 route 2001:db8:201:{l:x}::/56 2001:db8:b:{l:x}::fe\n\
             ipv6 route 2001:db8:200:{l:x}::/64 2001:db8:b:{l:x}::fe\nipv6 route 2001:db8:200:{l:x}::100/128 2001:db8:b:{l:x}::fe\n\
             {v6_rtr}router ospf 1\n router-id 10.254.0.{l}\n network 10.254.0.{l} 0.0.0.0 area 0\n network 10.{b}.{c}.0 0.0.0.3 area 0\n network 172.16.{l}.0 0.0.0.255 area 0\n\
             router bgp {}\n bgp router-id 10.254.0.{l}\n network 172.16.{l}.0 mask 255.255.255.0\n neighbor 10.{b}.{c}.1 remote-as 65000\nend\n",
            0x2100 + l,
            65_100 + l
        );
        write_cfg(configs_dir, &format!("ds-leaf-{l:03}.cfg"), &cfg);
    }
}

#[test]
fn dual_stack_clos_100_fib_sharing_loop_pruning_and_v6_reachability_invariants() {
    let tmp = TempSnapshotDir::new("ds_clos100");
    build_dual_stack_clos_100_snapshot(&tmp.configs_dir());

    let snapshot = load_snapshot(tmp.path());
    assert_eq!(snapshot.devices().len(), 100);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(
        dp.report().converged,
        "100-device dual-stack Clos dataplane did not converge: {:?}",
        dp.report()
    );

    // Guard 1: Per-device static-only IPv6 routes MUST NOT defeat SharedFibCache deduplication
    // of the shared IPv4 PrefixTrie across homogeneous leaves (would jump to ~100 if regressed).
    let unique_fibs = dp.unique_shared_fib_count();
    assert!(
        unique_fibs <= 16,
        "Dual-stack SharedFibCache regression: expected <= 16 unique shared FIB tries across \
         100 dual-stack devices, got {unique_fibs}"
    );

    // Guard 2: Steady-state route RAM remains <= 12.0 B/route at 100 dual-stack devices
    // (16-byte IPv6 prefixes in RouteArena amortize further at 200+ devices; unpacked RIB is >200 B/route).
    let mem = dp.memory_stats();
    #[allow(clippy::cast_precision_loss)]
    let bytes_per_route =
        (mem.packed_route_bytes + mem.arena_bytes) as f64 / mem.total_rib_routes as f64;
    assert!(
        bytes_per_route <= 12.0,
        "Dual-stack steady route memory regression: {bytes_per_route:.2} B/route > 12.0 B/route"
    );

    // Guard 3: Dual-stack OSPFv2/IGP edge filtering & ECMP symmetry — 0 bogus multipath rows.
    let mp = MultipathConsistencyQuestion::new()
        .with_max_bdd_nodes(500_000)
        .execute(&dp)
        .expect("dual-stack multipathConsistency should succeed");
    assert_eq!(
        mp.len(),
        0,
        "Dual-stack multipathConsistency regression: expected 0 rows, got {}",
        mp.len()
    );

    // Guard 4: IPv6 atomic-interval loop pruning keeps DetectLoopsQuestion well under 50k BDD nodes.
    let loops = DetectLoopsQuestion::new()
        .with_max_bdd_nodes(50_000)
        .execute(&dp)
        .expect("dual-stack detectLoops should stay under 50k BDD nodes via IPv6 pruning");
    assert_eq!(loops.len(), 0, "expected 0 loops in dual-stack Clos fabric");

    // Guard 5: End-to-end IPv6 traceroute + egress-subnet-scoped symbolic reachability_v6
    // stays well under 50k BDD nodes (would exceed budget if all fleet /128 IPs were encoded).
    let start = StartLocation::node_vrf("ds-leaf-001", DEFAULT_VRF);
    let flow_v6 = tcp_flow_str("2001:db8:b:1::1", "2001:db8:b:60::10", 50_000, 443);
    let traces_v6 = dp.traceroute(&start, flow_v6);
    assert!(
        traces_v6
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeliveredToSubnet),
        "expected IPv6 traceroute ds-leaf-001 -> ds-leaf-096 LAN to succeed, got {traces_v6:?}"
    );

    let src_v6 = HsIpv6Prefix::new("2001:db8:b:1::".parse::<Ipv6Addr>().expect("v6"), 64)
        .expect("src v6 pfx");
    let dst_v6 = HsIpv6Prefix::new("2001:db8:b:60::".parse::<Ipv6Addr>().expect("v6"), 64)
        .expect("dst v6 pfx");
    let reach_v6 = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv6(src_v6)
                .with_dst_ipv6(dst_v6)
                .with_ip_protocol(6)
                .with_dst_port(PortRange::single(443)),
        )
        .with_actions(vec![
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::Accepted,
        ])
        .with_max_bdd_nodes(50_000)
        .execute(&dp)
        .expect("dual-stack reachability_v6 should stay under 50k BDD nodes");
    assert!(
        !reach_v6.is_empty(),
        "expected symbolic IPv6 reachability ds-leaf-001 -> ds-leaf-096 LAN"
    );
}

#[test]
fn compact_ir_and_dataplane_struct_size_budgets() {
    for (name, actual, budget) in [
        ("VlanSet", size_of::<hier_config_ir::VlanSet>(), 16),
        (
            "InterfaceConfig",
            size_of::<hier_config_ir::InterfaceConfig>(),
            128,
        ),
        (
            "NeutralConfig",
            size_of::<hier_config_ir::NeutralConfig>(),
            256,
        ),
        (
            "DeviceConfig",
            size_of::<hier_config_ir::DeviceConfig>(),
            336,
        ),
        (
            "PackedRibEntry",
            size_of::<hier_config_route_arena::PackedRibEntry>(),
            16,
        ),
        (
            "PackedBgpEntry",
            size_of::<hier_config_route_arena::PackedBgpEntry>(),
            24,
        ),
    ] {
        assert!(
            actual <= budget,
            "{name} regressed to {actual} B (budget <= {budget} B)"
        );
    }
}
