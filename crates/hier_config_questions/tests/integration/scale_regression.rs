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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, PortRange, PrefixSpaceConstraint, StartLocation, TcpFlags,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, RoutePolicyAction};
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, DetectLoopsQuestion, FilterLineReachabilityQuestion,
    HeaderConstraint, MultipathConsistencyQuestion, ReachabilityQuestion, RoutesQuestion,
    SearchRoutePoliciesQuestion, TestFiltersQuestion,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempSnapshotDir {
    root: PathBuf,
}

impl TempSnapshotDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hier_config_{prefix}_{}_{id}", std::process::id()));
        if root.exists() {
            let _ = fs::remove_dir_all(&root);
        }
        fs::create_dir_all(root.join("configs")).expect("create temp snapshot configs dir");
        Self { root }
    }

    fn configs_dir(&self) -> PathBuf {
        self.root.join("configs")
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempSnapshotDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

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
    let devices: Vec<(String, hier_config_ir::NeutralDeviceConfig)> = std::thread::scope(|s| {
        let handles: Vec<_> = entries
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|path| {
                            let name = path
                                .file_stem()
                                .and_then(|s| s.to_str())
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

fn write_clos_spines(configs_dir: &Path, n_spines: usize, n_leaves: usize) {
    for spine_idx in 1..=n_spines {
        let mut cfg = String::with_capacity(4096);
        let _ = writeln!(cfg, "!RANCID-CONTENT-TYPE: arista");
        let _ = writeln!(cfg, "hostname spine-{spine_idx:02}");
        let _ = writeln!(cfg, "ip routing");
        let _ = writeln!(cfg, "interface Loopback0");
        let _ = writeln!(cfg, "  ip address 10.255.0.{spine_idx}/32");

        let mut ospf_nets = vec![format!("10.255.0.{spine_idx}/32")];
        let mut bgp_nbrs: Vec<(String, usize)> = Vec::new();
        let mut eth_idx = 1usize;

        for leaf_idx in (spine_idx..=n_leaves).step_by(n_spines) {
            let (oct_b, oct_c) = p2p_octets(100, leaf_idx);
            let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 10.{oct_b}.{oct_c}.1/30");
            let _ = writeln!(cfg, "  no shutdown");
            ospf_nets.push(format!("10.{oct_b}.{oct_c}.0/30"));
            bgp_nbrs.push((format!("10.{oct_b}.{oct_c}.2"), 65_100 + leaf_idx));
            eth_idx += 1;
        }

        let prev_spine = if spine_idx == 1 {
            n_spines
        } else {
            spine_idx - 1
        };
        let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{spine_idx}.1/30");
        let _ = writeln!(cfg, "  no shutdown");
        let _ = writeln!(cfg, "interface Ethernet{}", eth_idx + 1);
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{prev_spine}.2/30");
        let _ = writeln!(cfg, "  no shutdown");
        ospf_nets.push(format!("10.250.{spine_idx}.0/30"));
        ospf_nets.push(format!("10.250.{prev_spine}.0/30"));

        let _ = writeln!(cfg, "router ospf 1");
        let _ = writeln!(cfg, "  router-id 10.255.0.{spine_idx}");
        for net in &ospf_nets {
            let _ = writeln!(cfg, "  network {net} area 0.0.0.0");
        }

        let _ = writeln!(cfg, "router bgp 65000");
        let _ = writeln!(cfg, "  router-id 10.255.0.{spine_idx}");
        let _ = writeln!(cfg, "  maximum-paths 4");
        let _ = writeln!(cfg, "  network 10.255.0.{spine_idx}/32");
        for (peer_ip, remote_as) in &bgp_nbrs {
            let _ = writeln!(cfg, "  neighbor {peer_ip} remote-as {remote_as}");
        }
        let _ = writeln!(cfg, "end");

        write_cfg(configs_dir, &format!("spine-{spine_idx:02}.cfg"), &cfg);
    }
}

fn write_clos_leaves(configs_dir: &Path, n_leaves: usize, n_nxos_leaves: usize) {
    for leaf_idx in 1..=n_leaves {
        let (oct_b, oct_c) = p2p_octets(100, leaf_idx);
        let mut cfg = String::with_capacity(2048);

        if leaf_idx <= n_nxos_leaves {
            let _ = writeln!(cfg, "!Command: show running-config");
            let _ = writeln!(cfg, "hostname nx-leaf-{leaf_idx:03}");
            let _ = writeln!(cfg, "feature ospf");
            let _ = writeln!(cfg, "feature bgp");
            let _ = writeln!(cfg, "ip access-list LEAF_IN");
            let _ = writeln!(cfg, "  10 permit tcp 10.0.0.0/8 any eq 443");
            let _ = writeln!(cfg, "  20 permit tcp 10.0.0.0/8 any eq 80");
            let _ = writeln!(cfg, "  30 permit ip 10.0.0.0/8 any");
            let _ = writeln!(cfg, "  40 permit ip 172.16.0.0/12 any");
            let _ = writeln!(cfg, "  50 deny ip any any");
            let _ = writeln!(cfg, "interface loopback0");
            let _ = writeln!(cfg, "  ip address 10.254.0.{leaf_idx}/32");
            let _ = writeln!(cfg, "  ip router ospf 1 area 0.0.0.0");
            let _ = writeln!(cfg, "interface Ethernet1/1");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 10.{oct_b}.{oct_c}.2/30");
            let _ = writeln!(cfg, "  ip access-group LEAF_IN in");
            let _ = writeln!(cfg, "  ip router ospf 1 area 0.0.0.0");
            let _ = writeln!(cfg, "  no shutdown");
            let _ = writeln!(cfg, "interface Ethernet1/2");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 172.16.{leaf_idx}.1/24");
            let _ = writeln!(cfg, "  ip router ospf 1 area 0.0.0.0");
            let _ = writeln!(cfg, "  no shutdown");
            let _ = writeln!(cfg, "interface Ethernet1/3");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 172.17.{leaf_idx}.1/24");
            let _ = writeln!(cfg, "  ip router ospf 1 area 0.0.0.0");
            let _ = writeln!(cfg, "  no shutdown");
            let _ = writeln!(cfg, "ip route 172.20.{leaf_idx}.0/28 172.16.{leaf_idx}.254");
            let _ = writeln!(
                cfg,
                "ip route 172.20.{leaf_idx}.16/28 172.16.{leaf_idx}.254"
            );
            let _ = writeln!(cfg, "router ospf 1");
            let _ = writeln!(cfg, "  router-id 10.254.0.{leaf_idx}");
            let _ = writeln!(cfg, "router bgp {}", 65_100 + leaf_idx);
            let _ = writeln!(cfg, "  router-id 10.254.0.{leaf_idx}");
            let _ = writeln!(cfg, "  address-family ipv4 unicast");
            let _ = writeln!(cfg, "    network 172.16.{leaf_idx}.0/24");
            let _ = writeln!(cfg, "  neighbor 10.{oct_b}.{oct_c}.1");
            let _ = writeln!(cfg, "    remote-as 65000");
            let _ = writeln!(cfg, "    address-family ipv4 unicast");
            write_cfg(configs_dir, &format!("nx-leaf-{leaf_idx:03}.cfg"), &cfg);
        } else {
            let _ = writeln!(cfg, "hostname ios-leaf-{leaf_idx:03}");
            let _ = writeln!(cfg, "ip access-list extended LEAF_IN");
            let _ = writeln!(cfg, " permit tcp 10.0.0.0 0.255.255.255 any eq 443");
            let _ = writeln!(cfg, " permit tcp 10.0.0.0 0.255.255.255 any eq 80");
            let _ = writeln!(cfg, " permit ip 10.0.0.0 0.255.255.255 any");
            let _ = writeln!(cfg, " permit ip 172.16.0.0 0.15.255.255 any");
            let _ = writeln!(cfg, " deny ip any any");
            let _ = writeln!(cfg, "interface Loopback0");
            let _ = writeln!(cfg, " ip address 10.254.0.{leaf_idx} 255.255.255.255");
            let _ = writeln!(cfg, "interface GigabitEthernet0/0");
            let _ = writeln!(cfg, " ip address 10.{oct_b}.{oct_c}.2 255.255.255.252");
            let _ = writeln!(cfg, " ip access-group LEAF_IN in");
            let _ = writeln!(cfg, " no shutdown");
            let _ = writeln!(cfg, "interface GigabitEthernet0/1");
            let _ = writeln!(cfg, " ip address 172.16.{leaf_idx}.1 255.255.255.0");
            let _ = writeln!(cfg, " no shutdown");
            let _ = writeln!(cfg, "interface GigabitEthernet0/2");
            let _ = writeln!(cfg, " ip address 172.17.{leaf_idx}.1 255.255.255.0");
            let _ = writeln!(cfg, " no shutdown");
            let _ = writeln!(
                cfg,
                "ip route 172.20.{leaf_idx}.0 255.255.255.240 172.16.{leaf_idx}.254"
            );
            let _ = writeln!(
                cfg,
                "ip route 172.20.{leaf_idx}.16 255.255.255.240 172.16.{leaf_idx}.254"
            );
            let _ = writeln!(cfg, "router ospf 1");
            let _ = writeln!(cfg, " router-id 10.254.0.{leaf_idx}");
            let _ = writeln!(cfg, " network 10.254.0.{leaf_idx} 0.0.0.0 area 0");
            let _ = writeln!(cfg, " network 10.{oct_b}.{oct_c}.0 0.0.0.3 area 0");
            let _ = writeln!(cfg, " network 172.16.{leaf_idx}.0 0.0.0.255 area 0");
            let _ = writeln!(cfg, " network 172.17.{leaf_idx}.0 0.0.0.255 area 0");
            let _ = writeln!(cfg, "router bgp {}", 65_100 + leaf_idx);
            let _ = writeln!(cfg, " bgp router-id 10.254.0.{leaf_idx}");
            let _ = writeln!(cfg, " network 172.16.{leaf_idx}.0 mask 255.255.255.0");
            let _ = writeln!(cfg, " neighbor 10.{oct_b}.{oct_c}.1 remote-as 65000");
            let _ = writeln!(cfg, "end");
            write_cfg(configs_dir, &format!("ios-leaf-{leaf_idx:03}.cfg"), &cfg);
        }
    }
}

fn build_clos_100_snapshot(configs_dir: &Path) {
    write_clos_spines(configs_dir, 4, 96);
    write_clos_leaves(configs_dir, 96, 48);
}

fn write_ent_cores(configs_dir: &Path, n_cores: usize, n_fws: usize, n_branches: usize) {
    for core_idx in 1..=n_cores {
        let mut cfg = String::with_capacity(4096);
        let _ = writeln!(cfg, "!RANCID-CONTENT-TYPE: arista");
        let _ = writeln!(cfg, "hostname ent-core-{core_idx:02}");
        let _ = writeln!(cfg, "ip routing");
        let _ = writeln!(
            cfg,
            "ip prefix-list PL_ENT_CORP seq 10 permit 10.0.0.0/8 le 24"
        );
        let _ = writeln!(
            cfg,
            "ip prefix-list PL_ENT_CORP seq 20 permit 172.16.0.0/12 le 24"
        );
        let _ = writeln!(cfg, "ip prefix-list PL_ENT_DENY seq 10 permit 192.0.2.0/24");
        let _ = writeln!(cfg, "route-map RM_ENT deny 10");
        let _ = writeln!(cfg, "  match ip address prefix-list PL_ENT_DENY");
        let _ = writeln!(cfg, "route-map RM_ENT permit 20");
        let _ = writeln!(cfg, "  match ip address prefix-list PL_ENT_CORP");
        let _ = writeln!(cfg, "  set local-preference 200");
        let _ = writeln!(cfg, "  set community 65000:100");
        let _ = writeln!(cfg, "route-map RM_ENT permit 30");
        let _ = writeln!(cfg, "  set local-preference 150");
        let _ = writeln!(cfg, "interface Loopback0");
        let _ = writeln!(cfg, "  ip address 10.255.0.{core_idx}/32");

        let mut ospf_nets = vec![format!("10.255.0.{core_idx}/32")];
        let mut bgp_nbrs: Vec<(String, usize)> = Vec::new();
        let mut eth_idx = 1usize;

        for fw_idx in (core_idx..=n_fws).step_by(n_cores) {
            let (oct_b, oct_c) = p2p_octets(100, fw_idx);
            let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 10.{oct_b}.{oct_c}.1/30");
            let _ = writeln!(cfg, "  no shutdown");
            bgp_nbrs.push((format!("10.{oct_b}.{oct_c}.2"), 65_200 + fw_idx));
            eth_idx += 1;
        }

        for br_idx in (core_idx..=n_branches).step_by(n_cores) {
            let (oct_b, oct_c) = p2p_octets(140, br_idx);
            let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 10.{oct_b}.{oct_c}.1/30");
            let _ = writeln!(cfg, "  no shutdown");
            ospf_nets.push(format!("10.{oct_b}.{oct_c}.0/30"));
            bgp_nbrs.push((format!("10.{oct_b}.{oct_c}.2"), 65_600 + br_idx));
            eth_idx += 1;
        }

        let prev_core = if core_idx == 1 { n_cores } else { core_idx - 1 };
        let next_core = (core_idx % n_cores) + 1;
        let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{core_idx}.1/30");
        let _ = writeln!(cfg, "  no shutdown");
        let _ = writeln!(cfg, "interface Ethernet{}", eth_idx + 1);
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{prev_core}.2/30");
        let _ = writeln!(cfg, "  no shutdown");
        ospf_nets.push(format!("10.250.{core_idx}.0/30"));
        ospf_nets.push(format!("10.250.{prev_core}.0/30"));

        let _ = writeln!(cfg, "router ospf 1");
        let _ = writeln!(cfg, "  router-id 10.255.0.{core_idx}");
        for net in &ospf_nets {
            let _ = writeln!(cfg, "  network {net} area 0.0.0.0");
        }

        let _ = writeln!(cfg, "router bgp {}", 65_000 + core_idx);
        let _ = writeln!(cfg, "  router-id 10.255.0.{core_idx}");
        let _ = writeln!(cfg, "  network 10.255.0.{core_idx}/32");
        let _ = writeln!(
            cfg,
            "  neighbor 10.250.{core_idx}.2 remote-as {}",
            65_000 + next_core
        );
        let _ = writeln!(
            cfg,
            "  neighbor 10.250.{prev_core}.1 remote-as {}",
            65_000 + prev_core
        );
        for (peer_ip, remote_as) in &bgp_nbrs {
            let _ = writeln!(cfg, "  neighbor {peer_ip} remote-as {remote_as}");
            let _ = writeln!(cfg, "  neighbor {peer_ip} route-map RM_ENT out");
        }
        let _ = writeln!(cfg, "end");

        write_cfg(configs_dir, &format!("ent-core-{core_idx:02}.cfg"), &cfg);
    }
}

fn write_ent_firewalls(configs_dir: &Path, n_cores: usize, n_fws: usize, fw_rules: usize) {
    for fw_idx in 1..=n_fws {
        let core_idx = ((fw_idx - 1) % n_cores) + 1;
        let (oct_b, oct_c) = p2p_octets(100, fw_idx);
        let mut cfg = String::with_capacity(6144);

        let _ = writeln!(cfg, "#RANCID-CONTENT-TYPE: fortios");
        let _ = writeln!(cfg, "#config-version=FGT60F-7.2.5");
        let _ = writeln!(cfg, "config system global");
        let _ = writeln!(cfg, "    set hostname \"ent-fw-{fw_idx:03}\"");
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config system interface");
        let _ = writeln!(cfg, "    edit \"port1\"");
        let _ = writeln!(cfg, "        set ip 10.{oct_b}.{oct_c}.2 255.255.255.252");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "    edit \"port2\"");
        let _ = writeln!(cfg, "        set ip 172.16.{fw_idx}.1 255.255.255.0");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config system zone");
        let _ = writeln!(cfg, "    edit \"WAN_ZONE\"");
        let _ = writeln!(cfg, "        set interface \"port1\"");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "    edit \"LAN_ZONE\"");
        let _ = writeln!(cfg, "        set interface \"port2\"");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config firewall address");
        let _ = writeln!(cfg, "    edit \"NET_CORP\"");
        let _ = writeln!(cfg, "        set subnet 10.0.0.0 255.0.0.0");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "    edit \"NET_BRANCHES\"");
        let _ = writeln!(cfg, "        set subnet 172.16.0.0 255.240.0.0");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "    edit \"NET_SITE_LAN\"");
        let _ = writeln!(cfg, "        set subnet 172.16.{fw_idx}.0 255.255.255.0");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config firewall addrgrp");
        let _ = writeln!(cfg, "    edit \"GRP_TRUSTED\"");
        let _ = writeln!(cfg, "        set member \"NET_CORP\" \"NET_BRANCHES\"");
        let _ = writeln!(cfg, "    next");
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config firewall policy");
        for r_idx in 1..=fw_rules {
            let src_addr = if r_idx % 2 == 0 {
                "GRP_TRUSTED"
            } else {
                "NET_CORP"
            };
            let dst_addr = if r_idx == fw_rules {
                "NET_SITE_LAN"
            } else {
                "NET_BRANCHES"
            };
            let action = if r_idx % 5 == 0 { "deny" } else { "accept" };
            let _ = writeln!(cfg, "    edit {r_idx}");
            let _ = writeln!(cfg, "        set srcintf \"WAN_ZONE\"");
            let _ = writeln!(cfg, "        set dstintf \"LAN_ZONE\"");
            let _ = writeln!(cfg, "        set srcaddr \"{src_addr}\"");
            let _ = writeln!(cfg, "        set dstaddr \"{dst_addr}\"");
            let _ = writeln!(cfg, "        set action {action}");
            let _ = writeln!(cfg, "        set service \"HTTPS\"");
            let _ = writeln!(cfg, "    next");
        }
        let _ = writeln!(cfg, "end");
        let _ = writeln!(cfg, "config router bgp");
        let _ = writeln!(cfg, "    set as {}", 65_200 + fw_idx);
        let _ = writeln!(cfg, "    set router-id 172.16.{fw_idx}.1");
        let _ = writeln!(cfg, "    config neighbor");
        let _ = writeln!(cfg, "        edit \"10.{oct_b}.{oct_c}.1\"");
        let _ = writeln!(cfg, "            set remote-as {}", 65_000 + core_idx);
        let _ = writeln!(cfg, "        next");
        let _ = writeln!(cfg, "    end");
        let _ = writeln!(cfg, "    config network");
        let _ = writeln!(cfg, "        edit 1");
        let _ = writeln!(
            cfg,
            "            set prefix 172.16.{fw_idx}.0 255.255.255.0"
        );
        let _ = writeln!(cfg, "        next");
        let _ = writeln!(cfg, "    end");
        let _ = writeln!(cfg, "end");

        write_cfg(configs_dir, &format!("ent-fw-{fw_idx:03}.cfg"), &cfg);
    }
}

fn write_ent_branches(configs_dir: &Path, n_cores: usize, n_branches: usize, acl_lines: usize) {
    for br_idx in 1..=n_branches {
        let core_idx = ((br_idx - 1) % n_cores) + 1;
        let (oct_b, oct_c) = p2p_octets(140, br_idx);
        let mut cfg = String::with_capacity(8192);

        let _ = writeln!(cfg, "hostname ent-br-{br_idx:03}");
        let _ = writeln!(cfg, "ip access-list extended ACL_BRANCH_IN");
        for rule_i in 0..(acl_lines - 4) {
            let port = 1000 + (rule_i % 500);
            let src_oct = 1 + ((rule_i + br_idx) % 200);
            let action = if rule_i % 7 == 0 { "deny" } else { "permit" };
            let _ = writeln!(
                cfg,
                " {action} tcp 10.{src_oct}.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq {port}"
            );
        }
        // Tail rules: line 98 is intentionally shadowed by line 97.
        let _ = writeln!(
            cfg,
            " permit tcp 10.0.0.0 0.255.255.255 172.16.0.0 0.15.255.255 eq 443"
        );
        let _ = writeln!(
            cfg,
            " permit tcp 10.1.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq 443"
        );
        let _ = writeln!(cfg, " permit ip 10.0.0.0 0.255.255.255 any");
        let _ = writeln!(cfg, " deny ip any any");

        let _ = writeln!(cfg, "interface Loopback0");
        let _ = writeln!(cfg, " ip address 10.253.0.{br_idx} 255.255.255.255");
        let _ = writeln!(cfg, "interface GigabitEthernet0/0");
        let _ = writeln!(cfg, " ip address 10.{oct_b}.{oct_c}.2 255.255.255.252");
        let _ = writeln!(cfg, " ip access-group ACL_BRANCH_IN in");
        let _ = writeln!(cfg, " no shutdown");
        let _ = writeln!(cfg, "interface GigabitEthernet0/1");
        let _ = writeln!(cfg, " ip address 172.24.{br_idx}.1 255.255.255.0");
        let _ = writeln!(cfg, " no shutdown");
        let _ = writeln!(cfg, "router ospf 1");
        let _ = writeln!(cfg, " router-id 10.253.0.{br_idx}");
        let _ = writeln!(cfg, " network 10.{oct_b}.{oct_c}.0 0.0.0.3 area 0");
        let _ = writeln!(cfg, " network 172.24.{br_idx}.0 0.0.0.255 area 0");
        let _ = writeln!(cfg, "router bgp {}", 65_600 + br_idx);
        let _ = writeln!(cfg, " bgp router-id 10.253.0.{br_idx}");
        let _ = writeln!(cfg, " network 172.24.{br_idx}.0 mask 255.255.255.0");
        let _ = writeln!(
            cfg,
            " neighbor 10.{oct_b}.{oct_c}.1 remote-as {}",
            65_000 + core_idx
        );
        let _ = writeln!(cfg, "end");

        write_cfg(configs_dir, &format!("ent-br-{br_idx:03}.cfg"), &cfg);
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
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 24, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 1, 10)),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let tf = TestFiltersQuestion::new(flow).execute(snapshot);
    assert!(!tf.is_empty(), "expected non-empty testFilters output");

    // ReachabilityQuestion through a FortiOS stateful zone firewall (WAN_ZONE -> LAN_ZONE).
    let src_pfx = HsIpv4Prefix::new(Ipv4Addr::new(172, 24, 1, 0), 24).expect("valid src prefix");
    let dst_pfx = HsIpv4Prefix::new(Ipv4Addr::new(172, 16, 1, 0), 24).expect("valid dst prefix");
    let headers = HeaderConstraint::any()
        .with_src_ipv4(src_pfx)
        .with_dst_ipv4(dst_pfx)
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
    .with_nodes(vec!["ent-core-01".to_owned()])
    .with_policies(vec!["RM_ENT".to_owned()])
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
    let n_spines = 4usize;
    let n_leaves = 96usize;

    for spine_idx in 1..=n_spines {
        let mut cfg = String::with_capacity(4096);
        let _ = writeln!(cfg, "!RANCID-CONTENT-TYPE: arista");
        let _ = writeln!(cfg, "hostname spine-{spine_idx:02}");
        let _ = writeln!(cfg, "ip routing");
        let _ = writeln!(cfg, "ipv6 unicast-routing");
        let _ = writeln!(cfg, "interface Loopback0");
        let _ = writeln!(cfg, "  ip address 10.255.0.{spine_idx}/32");
        let _ = writeln!(cfg, "  ipv6 address 2001:db8:ff::{spine_idx:x}/128");
        let _ = writeln!(cfg, "  ipv6 ospf 1 area 0.0.0.0");

        let mut ospf_nets = vec![format!("10.255.0.{spine_idx}/32")];
        let mut bgp_nbrs: Vec<(String, usize)> = Vec::new();
        let mut eth_idx = 1usize;

        for leaf_idx in (spine_idx..=n_leaves).step_by(n_spines) {
            let (oct_b, oct_c) = p2p_octets(100, leaf_idx);
            let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
            let _ = writeln!(cfg, "  no switchport");
            let _ = writeln!(cfg, "  ip address 10.{oct_b}.{oct_c}.1/30");
            let _ = writeln!(cfg, "  ipv6 address 2001:db8:{oct_b:x}:{oct_c:x}::1/64");
            if leaf_idx == n_leaves {
                let _ = writeln!(cfg, "  ipv6 ospf 1 area 0.0.0.0");
            }
            let _ = writeln!(cfg, "  no shutdown");
            ospf_nets.push(format!("10.{oct_b}.{oct_c}.0/30"));
            bgp_nbrs.push((format!("10.{oct_b}.{oct_c}.2"), 65_100 + leaf_idx));
            eth_idx += 1;
        }

        let prev_spine = if spine_idx == 1 {
            n_spines
        } else {
            spine_idx - 1
        };
        let _ = writeln!(cfg, "interface Ethernet{eth_idx}");
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{spine_idx}.1/30");
        let _ = writeln!(cfg, "  ipv6 address 2001:db8:fa:{spine_idx:x}::1/64");
        let _ = writeln!(cfg, "  ipv6 ospf 1 area 0.0.0.0");
        let _ = writeln!(cfg, "  no shutdown");
        let _ = writeln!(cfg, "interface Ethernet{}", eth_idx + 1);
        let _ = writeln!(cfg, "  no switchport");
        let _ = writeln!(cfg, "  ip address 10.250.{prev_spine}.2/30");
        let _ = writeln!(cfg, "  ipv6 address 2001:db8:fa:{prev_spine:x}::2/64");
        let _ = writeln!(cfg, "  ipv6 ospf 1 area 0.0.0.0");
        let _ = writeln!(cfg, "  no shutdown");
        ospf_nets.push(format!("10.250.{spine_idx}.0/30"));
        ospf_nets.push(format!("10.250.{prev_spine}.0/30"));

        let _ = writeln!(cfg, "router ospf 1");
        let _ = writeln!(cfg, "  router-id 10.255.0.{spine_idx}");
        for net in &ospf_nets {
            let _ = writeln!(cfg, "  network {net} area 0.0.0.0");
        }
        let _ = writeln!(cfg, "ipv6 router ospf 1");
        let _ = writeln!(cfg, "  router-id 10.255.0.{spine_idx}");
        let _ = writeln!(cfg, "router bgp 65000");
        let _ = writeln!(cfg, "  router-id 10.255.0.{spine_idx}");
        let _ = writeln!(cfg, "  maximum-paths 4");
        let _ = writeln!(cfg, "  network 10.255.0.{spine_idx}/32");
        for (peer_ip, remote_as) in &bgp_nbrs {
            let _ = writeln!(cfg, "  neighbor {peer_ip} remote-as {remote_as}");
        }
        let _ = writeln!(cfg, "end");
        write_cfg(configs_dir, &format!("spine-{spine_idx:02}.cfg"), &cfg);
    }

    for leaf_idx in 1..=n_leaves {
        let (oct_b, oct_c) = p2p_octets(100, leaf_idx);
        let mut cfg = String::with_capacity(2048);
        let _ = writeln!(cfg, "hostname ds-leaf-{leaf_idx:03}");
        let _ = writeln!(cfg, "ipv6 unicast-routing");
        let _ = writeln!(cfg, "interface Loopback0");
        let _ = writeln!(cfg, " ip address 10.254.0.{leaf_idx} 255.255.255.255");
        let _ = writeln!(cfg, " ipv6 address 2001:db8:fe:{leaf_idx:x}::1/128");
        let _ = writeln!(cfg, "interface GigabitEthernet0/0");
        let _ = writeln!(cfg, " ip address 10.{oct_b}.{oct_c}.2 255.255.255.252");
        let _ = writeln!(cfg, " ipv6 address 2001:db8:{oct_b:x}:{oct_c:x}::2/64");
        if leaf_idx == n_leaves {
            let _ = writeln!(cfg, " ipv6 ospf 1 area 0");
        }
        let _ = writeln!(cfg, " no shutdown");
        let _ = writeln!(cfg, "interface GigabitEthernet0/1");
        let _ = writeln!(cfg, " ip address 172.16.{leaf_idx}.1 255.255.255.0");
        let _ = writeln!(cfg, " ipv6 address 2001:db8:b:{leaf_idx:x}::1/64");
        if leaf_idx == n_leaves {
            let _ = writeln!(cfg, " ipv6 ospf 1 area 0");
        }
        let _ = writeln!(cfg, " no shutdown");
        if leaf_idx == 1 {
            let _ = writeln!(cfg, "ipv6 route ::/0 2001:db8:{oct_b:x}:{oct_c:x}::1");
        }
        let _ = writeln!(
            cfg,
            "ip route 172.20.{leaf_idx}.0 255.255.255.0 172.16.{leaf_idx}.254"
        );
        let _ = writeln!(
            cfg,
            "ip route 172.20.{leaf_idx}.0 255.255.255.192 172.16.{leaf_idx}.254"
        );
        let _ = writeln!(
            cfg,
            "ip route 172.20.{leaf_idx}.128 255.255.255.240 172.16.{leaf_idx}.254"
        );
        let _ = writeln!(
            cfg,
            "ip route 172.20.{leaf_idx}.200 255.255.255.255 172.16.{leaf_idx}.254"
        );
        let _ = writeln!(
            cfg,
            "ipv6 route 2001:db8:{:x}::/48 2001:db8:b:{leaf_idx:x}::fe",
            0x2100 + leaf_idx
        );
        let _ = writeln!(
            cfg,
            "ipv6 route 2001:db8:201:{leaf_idx:x}::/56 2001:db8:b:{leaf_idx:x}::fe"
        );
        let _ = writeln!(
            cfg,
            "ipv6 route 2001:db8:200:{leaf_idx:x}::/64 2001:db8:b:{leaf_idx:x}::fe"
        );
        let _ = writeln!(
            cfg,
            "ipv6 route 2001:db8:200:{leaf_idx:x}::100/128 2001:db8:b:{leaf_idx:x}::fe"
        );
        if leaf_idx == n_leaves {
            let _ = writeln!(cfg, "ipv6 router ospf 1");
            let _ = writeln!(cfg, " router-id 10.254.0.{leaf_idx}");
        }
        let _ = writeln!(cfg, "router ospf 1");
        let _ = writeln!(cfg, " router-id 10.254.0.{leaf_idx}");
        let _ = writeln!(cfg, " network 10.254.0.{leaf_idx} 0.0.0.0 area 0");
        let _ = writeln!(cfg, " network 10.{oct_b}.{oct_c}.0 0.0.0.3 area 0");
        let _ = writeln!(cfg, " network 172.16.{leaf_idx}.0 0.0.0.255 area 0");
        let _ = writeln!(cfg, "router bgp {}", 65_100 + leaf_idx);
        let _ = writeln!(cfg, " bgp router-id 10.254.0.{leaf_idx}");
        let _ = writeln!(cfg, " network 172.16.{leaf_idx}.0 mask 255.255.255.0");
        let _ = writeln!(cfg, " neighbor 10.{oct_b}.{oct_c}.1 remote-as 65000");
        let _ = writeln!(cfg, "end");
        write_cfg(configs_dir, &format!("ds-leaf-{leaf_idx:03}.cfg"), &cfg);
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
    let flow_v6 = Flow {
        src_ip: IpAddr::V6("2001:db8:b:1::1".parse::<Ipv6Addr>().expect("src v6")),
        dst_ip: IpAddr::V6("2001:db8:b:60::10".parse::<Ipv6Addr>().expect("dst v6")),
        ip_protocol: 6,
        src_port: 50_000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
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
    let vlan_set_bytes = size_of::<hier_config_ir::VlanSet>();
    assert!(
        vlan_set_bytes <= 16,
        "VlanSet regressed to {vlan_set_bytes} B (budget <= 16 B)"
    );

    let iface_bytes = size_of::<hier_config_ir::InterfaceConfig>();
    assert!(
        iface_bytes <= 128,
        "InterfaceConfig regressed to {iface_bytes} B (budget <= 128 B)"
    );

    let neutral_bytes = size_of::<hier_config_ir::NeutralConfig>();
    assert!(
        neutral_bytes <= 256,
        "NeutralConfig regressed to {neutral_bytes} B (budget <= 256 B)"
    );

    let device_bytes = size_of::<hier_config_ir::DeviceConfig>();
    assert!(
        device_bytes <= 336,
        "DeviceConfig regressed to {device_bytes} B (budget <= 336 B)"
    );

    let rib_entry_bytes = size_of::<hier_config_dataplane::PackedRibEntry>();
    assert!(
        rib_entry_bytes <= 16,
        "PackedRibEntry regressed to {rib_entry_bytes} B (budget <= 16 B)"
    );

    let bgp_entry_bytes = size_of::<hier_config_dataplane::PackedBgpEntry>();
    assert!(
        bgp_entry_bytes <= 24,
        "PackedBgpEntry regressed to {bgp_entry_bytes} B (budget <= 24 B)"
    );
}
