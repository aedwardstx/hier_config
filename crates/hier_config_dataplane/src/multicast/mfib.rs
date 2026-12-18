#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::type_complexity,
    clippy::collapsible_if
)]
//! Per-VRF Multicast Forwarding Information Base (`MFIB`) synthesis for both
//! `(*,G)` Shared Tree (`RPT`) and `(S,G)` Shortest-Path Tree (`SPT`), including
//! L2 IGMP/MLD snooping port pruning, PIM-SSM, PIM Register tunnels, MVPN PMSI
//! endpoints, and EVPN Type-6 SMET selective VTEPs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::multicast::rp_msdp::resolve_rp_for_group;
use crate::multicast::rpf::{MbgpRoute, RpfOutcome, find_l3_peer_on_iface, resolve_rpf};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Multicast forwarding phase for deterministic pre- and post-switchover analysis.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MulticastPhase {
    /// Pre-switchover Shared Tree (`(*,G)` RPT / `I-PMSI`).
    SharedTree,
    /// Post-switchover Shortest-Path Tree (`(S,G)` SPT / `S-PMSI`).
    #[default]
    ShortestPathTree,
    /// Evaluate both phases.
    Both,
}

impl MulticastPhase {
    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedTree => "rpt",
            Self::ShortestPathTree => "spt",
            Self::Both => "both",
        }
    }
}

/// Expected incoming source (`IIF`) of an `MFIB` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncomingSource {
    /// Directly connected local multicast source on `iface`.
    LocalSource {
        /// Ingress interface.
        iface: String,
    },
    /// Upstream PIM neighbor over `iface`.
    Interface {
        /// Incoming interface.
        iface: String,
        /// Upstream neighbor node name.
        upstream_node: Option<String>,
    },
    /// PIM Register tunnel received at the RP from the First-Hop DR.
    PimRegisterTunnel {
        /// First-hop DR node name.
        dr_node: String,
    },
    /// BGP NG-MVPN / Draft-Rosen provider PMSI tunnel on an egress PE.
    MvpnPmsi {
        /// Provider tunnel kind (`mldp_p2mp`, `rsvp_te_p2mp`, `sr_tree_sid`, `bier`, `ingress_replication`, `gre_mdt`).
        tunnel_kind: String,
        /// Ingress PE node name.
        ingress_pe: String,
    },
    /// EVPN VXLAN selective multicast tunnel (`Type-6 SMET`).
    EvpnVxlan {
        /// VXLAN VNI.
        vni: u32,
        /// Ingress VTEP node name.
        ingress_vtep: String,
    },
    /// RPF resolution failed (`IIF` unknown or lacks PIM).
    RpfFailed {
        /// Diagnostic reason.
        reason: String,
    },
}

/// Outgoing replication target (`OIF`) of an `MFIB` entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutgoingTarget {
    /// Forward out L3 PIM interface toward `next_node`.
    Interface {
        /// Outgoing interface name.
        iface: String,
        /// Downstream peer node name.
        next_node: Option<String>,
    },
    /// Deliver to locally attached IGMP/MLD receiver on `iface`.
    LocalReceiver {
        /// Receiver-facing interface name.
        iface: String,
    },
    /// L2 IGMP/MLD snooping pruned member ports on `vlan`.
    L2SnoopingPorts {
        /// VLAN ID.
        vlan: u16,
        /// Pruned L2 member ports (plus mrouter ports).
        ports: Vec<String>,
    },
    /// Replicate into an MVPN provider PMSI tunnel toward egress PEs.
    MvpnPmsi {
        /// Provider tunnel kind.
        tunnel_kind: String,
        /// Target egress PE node names.
        egress_pes: Vec<String>,
        /// Human-readable encapsulation stack description (e.g. `MPLS[mLDP:24001]`, `BIER[sd=0,bsl=256]`).
        encap_stack: String,
    },
    /// Replicate to selective EVPN VXLAN VTEPs (`Type-6 SMET`).
    EvpnSmetVteps {
        /// VXLAN VNI.
        vni: u32,
        /// Target VTEP node names.
        vteps: Vec<String>,
    },
}

/// Single converged `MFIB` entry for `(*,G)` or `(S,G)` in a `(node, vrf)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfibEntry {
    /// Device name.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Source IP (`None` for `(*,G)` shared tree, `Some(S)` for `(S,G)` source tree).
    pub source: Option<IpAddr>,
    /// Multicast group IP.
    pub group: IpAddr,
    /// Forwarding phase (`SharedTree` or `ShortestPathTree`).
    pub phase: MulticastPhase,
    /// Incoming interface / tunnel (`IIF`).
    pub iif: IncomingSource,
    /// Outgoing interface / receiver / tunnel list (`OIF`s).
    pub oifs: Vec<OutgoingTarget>,
    /// Elected RP address for ASM groups (`None` for SSM).
    pub rp_addr: Option<IpAddr>,
    /// Whether `group` falls in the VRF's SSM range (`232.0.0.0/8` / `ff30::/12`).
    pub is_ssm: bool,
    /// Whether RPF validation succeeded on this entry.
    pub rpf_ok: bool,
}

/// Returns `true` if `group` is inside the VRF's configured SSM range.
#[must_use]
pub fn is_group_in_ssm_range(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    vrf: &str,
    group: IpAddr,
) -> bool {
    let Some(vcfg) = dev_cfg
        .model
        .multicast
        .as_deref()
        .and_then(|m| m.vrfs.get(vrf))
    else {
        return false;
    };
    match group {
        IpAddr::V4(v4) => vcfg.effective_ssm_ranges_v4().iter().any(|p| {
            let plen = p.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - u32::from(plen));
                (u32::from(v4) & mask) == (u32::from(p.addr()) & mask)
            }
        }),
        IpAddr::V6(v6) => vcfg.effective_ssm_ranges_v6().iter().any(|p| {
            let plen = p.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - u32::from(plen));
                (u128::from(v6) & mask) == (u128::from(p.addr()) & mask)
            }
        }),
    }
}

/// Synthesizes converged per-`(node, vrf)` `MFIB` entries by walking PIM joins
/// upstream from every IGMP/MLD receiver toward the RP (`(*,G)`) and active
/// sources (`(S,G)`), plus L2 IGMP snooping port pruning.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn synthesize_mfibs(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    bsr_by_vrf: &BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
) -> BTreeMap<(String, String), Vec<MfibEntry>> {
    // Key: (node, vrf, source, group, phase) -> (iif, oifs, rp_addr, is_ssm, rpf_ok)
    type EntryKey = (String, String, Option<IpAddr>, IpAddr, MulticastPhase);
    let mut table: BTreeMap<EntryKey, MfibEntry> = BTreeMap::new();

    // Collect all known active sources per VRF so ASM receivers can also build (S,G) SPTs.
    let mut vrf_sources: BTreeMap<(String, IpAddr), BTreeSet<IpAddr>> = BTreeMap::new();
    for dev_cfg in snapshot.devices().values() {
        let Some(mcast) = dev_cfg.model.multicast.as_deref() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            for src in &vcfg.active_sources {
                vrf_sources
                    .entry((vrf_name.clone(), src.group))
                    .or_default()
                    .insert(src.source);
            }
        }
    }

    // Walk every local receiver join (static_joins + igmp_join_groups) upstream.
    for (rx_node, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.model.multicast.as_deref() else {
            continue;
        };
        for (if_name, icfg) in &mcast.interfaces {
            let vrf_name = dev_cfg
                .model
                .interfaces
                .get(if_name)
                .and_then(|i| i.vrf.as_deref())
                .unwrap_or(DEFAULT_VRF)
                .to_string();

            // Determine L2 snooping pruned ports if this interface is a VLAN SVI.
            let snoop_vlan: Option<u16> = if_name
                .strip_prefix("Vlan")
                .or_else(|| if_name.strip_prefix("vlan"))
                .and_then(|s| s.parse::<u16>().ok());

            for join in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                let is_ssm = is_group_in_ssm_range(dev_cfg, &vrf_name, join.group);
                let (bsr_cands, bsr_mask) = bsr_by_vrf
                    .get(&vrf_name)
                    .map_or((&[][..], 30u8), |(c, m)| (c.as_slice(), *m));
                let rp_info = if is_ssm {
                    None
                } else {
                    resolve_rp_for_group(
                        snapshot, rx_node, &vrf_name, join.group, bsr_cands, bsr_mask,
                    )
                };
                let rp_addr = rp_info.map(|(ip, _, _)| ip);

                let local_target = if let Some(vid) = snoop_vlan {
                    if let Some(snoop) = mcast.igmp_snooping_vlans.get(&vid) {
                        if snoop.enabled {
                            let mut ports: Vec<String> = snoop
                                .static_member_ports
                                .get(&join.group)
                                .into_iter()
                                .flatten()
                                .chain(snoop.static_mrouter_ifaces.iter())
                                .cloned()
                                .collect();
                            ports.sort();
                            ports.dedup();
                            if ports.is_empty() {
                                OutgoingTarget::LocalReceiver {
                                    iface: if_name.clone(),
                                }
                            } else {
                                OutgoingTarget::L2SnoopingPorts { vlan: vid, ports }
                            }
                        } else {
                            OutgoingTarget::LocalReceiver {
                                iface: if_name.clone(),
                            }
                        }
                    } else {
                        OutgoingTarget::LocalReceiver {
                            iface: if_name.clone(),
                        }
                    }
                } else {
                    OutgoingTarget::LocalReceiver {
                        iface: if_name.clone(),
                    }
                };

                // (A) Build (*,G) Shared Tree (RPT) toward RP when ASM and RP is known.
                if let Some(rp_ip) = rp_addr {
                    walk_pim_join_upstream(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mbgp_ribs,
                        rx_node,
                        &vrf_name,
                        None,
                        join.group,
                        rp_ip,
                        MulticastPhase::SharedTree,
                        Some(rp_ip),
                        false,
                        local_target.clone(),
                        &mut table,
                    );
                }

                // (B) Build (S,G) Shortest-Path Tree (SPT) for explicit SSM source or known active sources.
                let mut sources_to_join: BTreeSet<IpAddr> = BTreeSet::new();
                if let Some(s) = join.source {
                    sources_to_join.insert(s);
                }
                if let Some(active) = vrf_sources.get(&(vrf_name.clone(), join.group)) {
                    for &s in active {
                        sources_to_join.insert(s);
                    }
                }
                for src_ip in sources_to_join {
                    walk_pim_join_upstream(
                        snapshot,
                        topology,
                        packed_ribs,
                        route_arena,
                        mbgp_ribs,
                        rx_node,
                        &vrf_name,
                        Some(src_ip),
                        join.group,
                        src_ip,
                        MulticastPhase::ShortestPathTree,
                        rp_addr,
                        is_ssm,
                        local_target.clone(),
                        &mut table,
                    );
                }
            }
        }
    }

    let mut out: BTreeMap<(String, String), Vec<MfibEntry>> = BTreeMap::new();
    for entry in table.into_values() {
        out.entry((entry.node.clone(), entry.vrf.clone()))
            .or_default()
            .push(entry);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn walk_pim_join_upstream(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    start_node: &str,
    vrf: &str,
    source: Option<IpAddr>,
    group: IpAddr,
    rpf_target: IpAddr,
    phase: MulticastPhase,
    rp_addr: Option<IpAddr>,
    is_ssm: bool,
    initial_oif: OutgoingTarget,
    table: &mut BTreeMap<(String, String, Option<IpAddr>, IpAddr, MulticastPhase), MfibEntry>,
) {
    let mut cur_node = start_node.to_string();
    let mut cur_oif = initial_oif;
    let mut visited: BTreeSet<String> = BTreeSet::new();

    for _hop in 0..32 {
        if !visited.insert(cur_node.clone()) {
            break;
        }
        let rpf = resolve_rpf(
            snapshot,
            topology,
            packed_ribs,
            route_arena,
            mbgp_ribs,
            &cur_node,
            vrf,
            rpf_target,
            Some(group),
        );
        let (iif, rpf_ok, next_upstream) = match &rpf {
            RpfOutcome::DirectlyConnected { incoming_iface } => (
                IncomingSource::LocalSource {
                    iface: incoming_iface.clone(),
                },
                true,
                None,
            ),
            RpfOutcome::Resolved {
                incoming_iface,
                upstream_node,
                ..
            } => (
                IncomingSource::Interface {
                    iface: incoming_iface.clone(),
                    upstream_node: upstream_node.clone(),
                },
                true,
                upstream_node.clone().map(|u| (u, incoming_iface.clone())),
            ),
            RpfOutcome::InterfaceNoPim { incoming_iface, .. } => (
                IncomingSource::RpfFailed {
                    reason: format!("no PIM enabled on RPF interface {incoming_iface}"),
                },
                false,
                None,
            ),
            RpfOutcome::NoRoute => (
                IncomingSource::RpfFailed {
                    reason: format!("no RPF route to {rpf_target}"),
                },
                false,
                None,
            ),
        };

        let key = (cur_node.clone(), vrf.to_string(), source, group, phase);
        let entry = table.entry(key).or_insert_with(|| MfibEntry {
            node: cur_node.clone(),
            vrf: vrf.to_string(),
            source,
            group,
            phase,
            iif: iif.clone(),
            oifs: Vec::new(),
            rp_addr,
            is_ssm,
            rpf_ok,
        });
        if !entry.oifs.contains(&cur_oif) {
            entry.oifs.push(cur_oif.clone());
        }

        let Some((up_node, local_in_iface)) = next_upstream else {
            break;
        };
        // Find the outgoing interface on `up_node` facing `cur_node`.
        let up_out_iface = find_l3_peer_on_iface(&cur_node, &local_in_iface, topology)
            .into_iter()
            .find(|(n, _)| n == &up_node)
            .map(|(_, remote_if)| remote_if);
        let Some(out_iface) = up_out_iface else {
            break;
        };
        cur_oif = OutgoingTarget::Interface {
            iface: out_iface,
            next_node: Some(cur_node.clone()),
        };
        cur_node = up_node;
    }
}
