#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::type_complexity,
    clippy::collapsible_if
)]
//! Per-VRF Multicast Forwarding Information Base (`MFIB`) synthesis for both
//! `(*,G)` Shared Tree (`RPT`) and `(S,G)` Shortest-Path Tree (`SPT`), including
//! L2 IGMP/MLD snooping port pruning, PIM-SSM + `IgmpSsmMap`, PIM Register tunnels,
//! PIM-Bidir DF election, PIM-DM, DR/Assert tie-breaking, `SptThreshold` policies,
//! MVPN PMSI endpoints, and EVPN Type-6 SMET selective VTEPs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, IpPrefix, PimMode, SptThreshold};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use super::{
    acl_eval_group, bsr_slice, find_iface_for_ip_in_vrf, iface_primary_ip_by_af, ip_in_prefix,
    parse_svi_vlan_id, prefix_len, remote_iface_to_peer, walk_rpf_to_rp_owner,
};
use crate::multicast::rp_msdp::{MsdpSaEntry, resolve_rp_for_group};
use crate::multicast::rpf::{MbgpRoute, RpfOutcome, find_l3_peer_on_iface, resolve_rpf};
use crate::rib::VrfRib;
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
    /// EVPN VXLAN selective multicast tunnel (`Type-6 SMET` / `OISM`).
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
    /// Unicast PIM-SM Register encapsulation from First-Hop DR to elected RP (`RFC 7761 §4.4`).
    PimRegister {
        /// Elected RP device name.
        rp_node: String,
        /// Elected RP IP address.
        rp_addr: IpAddr,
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
    /// Whether `group` falls in the VRF's SSM range (`232.0.0.0/8` / `ff30::/12` / `ssm_policy_acl`).
    pub is_ssm: bool,
    /// Whether RPF validation succeeded on this entry.
    pub rpf_ok: bool,
}

fn acl_permits_ip(model: &hier_config_ir::NeutralConfig, acl_name: &str, ip: IpAddr) -> bool {
    acl_eval_group(model, acl_name, ip).is_some_and(|(permitted, _)| permitted)
}

/// Returns `true` if `group` is inside the VRF's configured SSM range (`232/8`, `ff30::/12`,
/// explicit `ssm_ranges_v4/v6`, or `ssm_policy_acl`).
#[must_use]
pub fn is_group_in_ssm_range(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    vrf: &str,
    group: IpAddr,
) -> bool {
    let Some(vcfg) = dev_cfg.neutral.multicast().and_then(|m| m.vrfs.get(vrf)) else {
        return false;
    };
    if let Some(acl) = &vcfg.ssm_policy_acl {
        if let Some((permitted, _)) = acl_eval_group(&dev_cfg.neutral, acl, group) {
            return permitted;
        }
    }
    match group {
        IpAddr::V4(_) => vcfg
            .effective_ssm_ranges_v4()
            .iter()
            .any(|p| ip_in_prefix(group, IpPrefix::V4(*p))),
        IpAddr::V6(_) => vcfg
            .effective_ssm_ranges_v6()
            .iter()
            .any(|p| ip_in_prefix(group, IpPrefix::V6(*p))),
    }
}

/// Evaluates `SptThreshold` policy on `(dev_cfg, vrf)` for `(group, rate_kbps)`.
#[must_use]
pub fn should_switch_to_spt(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    vrf: &str,
    group: IpAddr,
    rate_kbps: Option<u64>,
) -> bool {
    let Some(vcfg) = dev_cfg.neutral.multicast().and_then(|m| m.vrfs.get(vrf)) else {
        return true;
    };
    match &vcfg.spt_switchover {
        SptThreshold::Immediate => true,
        SptThreshold::Infinity => false,
        SptThreshold::InfinityAcl(acl) => !acl_permits_ip(&dev_cfg.neutral, acl, group),
        SptThreshold::RateKbps(thresh) => rate_kbps.unwrap_or(u64::MAX) >= *thresh,
    }
}

/// Elects the PIM Designated Router (`DR`, `RFC 7761 §4.3.2`) on the shared L3 link
/// attached to `(node, iface)`: highest `dr_priority`, tie-broken by highest interface IP.
#[must_use]
pub fn elect_pim_dr(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    node: &str,
    iface: &str,
    is_v6: bool,
) -> Option<String> {
    let mut candidates = vec![(node.to_string(), iface.to_string())];
    candidates.extend(find_l3_peer_on_iface(node, iface, topology));

    candidates
        .into_iter()
        .filter_map(|(cand_node, cand_if)| {
            let dcfg = snapshot.devices().get(&cand_node)?;
            let icfg = dcfg.neutral.multicast()?.interfaces.get(&cand_if)?;
            let mode = if is_v6 {
                icfg.pim_v6_mode
            } else {
                icfg.pim_mode
            };
            mode.is_some_and(PimMode::forms_adjacency).then(|| {
                let ip = iface_primary_ip_by_af(dcfg, &cand_if, is_v6);
                (icfg.dr_priority, ip, cand_node)
            })
        })
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
        .map(|(_, _, winner)| winner)
}

fn best_unicast_ad_metric_to_ip(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    node: &str,
    vrf: &str,
    target_ip: IpAddr,
) -> Option<(u8, u32)> {
    let dev_cfg = snapshot.devices().get(node)?;
    if find_iface_for_ip_in_vrf(dev_cfg, vrf, target_ip).is_some() {
        return Some((0, 0));
    }
    let rib: VrfRib = packed_ribs.get(node)?.get(vrf)?.to_vrf_rib(route_arena);
    let best_pfx = rib
        .routes()
        .keys()
        .copied()
        .filter(|pfx| ip_in_prefix(target_ip, *pfx))
        .max_by_key(|pfx| prefix_len(*pfx))?;
    let r = rib.routes().get(&best_pfx)?.first()?;
    Some((r.admin_distance, r.metric))
}

/// Elects the PIM Assert Winner (`RFC 7761 §4.6.1`) or Bidirectional PIM Designated
/// Forwarder (`DF`, `RFC 5015 §3.5`) among candidate `(node, lan_iface)` routers on a
/// shared LAN toward `target_ip`: lowest `(admin_distance, metric)` wins, tie-broken by
/// highest LAN interface IP address!
#[must_use]
pub fn elect_pim_assert_or_bidir_df(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    vrf: &str,
    target_ip: IpAddr,
    lan_routers: &[(String, String)],
) -> Option<String> {
    let is_v6 = target_ip.is_ipv6();
    lan_routers
        .iter()
        .filter_map(|(r_node, r_if)| {
            let (ad, metric) = best_unicast_ad_metric_to_ip(
                snapshot,
                packed_ribs,
                route_arena,
                r_node,
                vrf,
                target_ip,
            )?;
            let ip = snapshot
                .devices()
                .get(r_node)
                .and_then(|d| iface_primary_ip_by_af(d, r_if, is_v6));
            Some(((ad, metric, std::cmp::Reverse(ip)), r_node.clone()))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, winner)| winner)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn find_rp_owner_node(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    start_node: &str,
    vrf: &str,
    rp_ip: IpAddr,
) -> Option<String> {
    walk_rpf_to_rp_owner(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mbgp_ribs,
        start_node,
        vrf,
        rp_ip,
        true,
    )
}

type MfibKey = (String, String, Option<IpAddr>, IpAddr, MulticastPhase);

struct MfibCtx<'a> {
    snapshot: &'a NetworkSnapshot,
    topology: &'a SynthesizedTopology,
    packed_ribs: &'a BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &'a RouteArena,
    mbgp_ribs: &'a BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
}

fn upsert_oif(table: &mut BTreeMap<MfibKey, MfibEntry>, template: MfibEntry, oif: OutgoingTarget) {
    let key = (
        template.node.clone(),
        template.vrf.clone(),
        template.source,
        template.group,
        template.phase,
    );
    let entry = table.entry(key).or_insert(template);
    if !entry.oifs.contains(&oif) {
        entry.oifs.push(oif);
    }
}

#[allow(clippy::too_many_arguments)]
fn mfib_template(
    node: &str,
    vrf: &str,
    source: Option<IpAddr>,
    group: IpAddr,
    phase: MulticastPhase,
    iif: IncomingSource,
    rp_addr: Option<IpAddr>,
    is_ssm: bool,
    rpf_ok: bool,
) -> MfibEntry {
    MfibEntry {
        node: node.to_string(),
        vrf: vrf.to_string(),
        source,
        group,
        phase,
        iif,
        oifs: Vec::new(),
        rp_addr,
        is_ssm,
        rpf_ok,
    }
}

impl MfibCtx<'_> {
    fn rpf(&self, node: &str, vrf: &str, target: IpAddr, group: Option<IpAddr>) -> RpfOutcome {
        resolve_rpf(
            self.snapshot,
            self.topology,
            self.packed_ribs,
            self.route_arena,
            self.mbgp_ribs,
            node,
            vrf,
            target,
            group,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stitch_pim_register(
        &self,
        fhr_node: &str,
        vrf: &str,
        source: IpAddr,
        group: IpAddr,
        rp_ip: IpAddr,
        phase: MulticastPhase,
        table: &mut BTreeMap<MfibKey, MfibEntry>,
    ) {
        let Some(rp_node) = find_rp_owner_node(
            self.snapshot,
            self.topology,
            self.packed_ribs,
            self.route_arena,
            self.mbgp_ribs,
            fhr_node,
            vrf,
            rp_ip,
        ) else {
            return;
        };
        if rp_node == fhr_node {
            return;
        }
        upsert_oif(
            table,
            mfib_template(
                fhr_node,
                vrf,
                Some(source),
                group,
                phase,
                IncomingSource::LocalSource {
                    iface: "local_source".to_string(),
                },
                Some(rp_ip),
                false,
                true,
            ),
            OutgoingTarget::PimRegister {
                rp_node: rp_node.clone(),
                rp_addr: rp_ip,
            },
        );
        let rp_key = (rp_node, vrf.to_string(), None, group, phase);
        if let Some(rp_entry) = table.get_mut(&rp_key) {
            if matches!(rp_entry.iif, IncomingSource::LocalSource { .. }) {
                rp_entry.iif = IncomingSource::PimRegisterTunnel {
                    dr_node: fhr_node.to_string(),
                };
            }
        }
    }

    fn walk_bidir_source_to_rpa(
        &self,
        fhr_node: &str,
        vrf: &str,
        group: IpAddr,
        rp_ip: IpAddr,
        table: &mut BTreeMap<MfibKey, MfibEntry>,
    ) {
        let mut cur_node = fhr_node.to_string();
        let mut visited = BTreeSet::new();
        for _ in 0..16 {
            if !visited.insert(cur_node.clone()) {
                break;
            }
            let RpfOutcome::Resolved {
                incoming_iface,
                upstream_node: Some(up_node),
                ..
            } = self.rpf(&cur_node, vrf, rp_ip, Some(group))
            else {
                break;
            };
            let oif = OutgoingTarget::Interface {
                iface: incoming_iface,
                next_node: Some(up_node.clone()),
            };
            for ph in [MulticastPhase::SharedTree, MulticastPhase::ShortestPathTree] {
                upsert_oif(
                    table,
                    mfib_template(
                        &cur_node,
                        vrf,
                        None,
                        group,
                        ph,
                        IncomingSource::LocalSource {
                            iface: "bidir_df".to_string(),
                        },
                        Some(rp_ip),
                        false,
                        true,
                    ),
                    oif.clone(),
                );
            }
            cur_node = up_node;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_join(
        &self,
        start_node: &str,
        vrf: &str,
        source: Option<IpAddr>,
        group: IpAddr,
        rpf_target: IpAddr,
        phase: MulticastPhase,
        rp_addr: Option<IpAddr>,
        is_ssm: bool,
        initial_oif: OutgoingTarget,
        table: &mut BTreeMap<MfibKey, MfibEntry>,
    ) {
        let mut cur_node = start_node.to_string();
        let mut cur_oif = initial_oif;
        let mut visited: BTreeSet<String> = BTreeSet::new();

        for _hop in 0..32 {
            if !visited.insert(cur_node.clone()) {
                break;
            }
            let rpf = self.rpf(&cur_node, vrf, rpf_target, Some(group));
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
            upsert_oif(
                table,
                mfib_template(
                    &cur_node, vrf, source, group, phase, iif, rp_addr, is_ssm, rpf_ok,
                ),
                cur_oif.clone(),
            );
            let Some((up_node, local_in_iface)) = next_upstream else {
                break;
            };
            let Some(out_iface) =
                remote_iface_to_peer(&cur_node, &local_in_iface, &up_node, self.topology)
            else {
                break;
            };
            cur_oif = OutgoingTarget::Interface {
                iface: out_iface,
                next_node: Some(cur_node.clone()),
            };
            cur_node = up_node;
        }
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
    synthesize_mfibs_with_sa(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mbgp_ribs,
        bsr_by_vrf,
        &BTreeMap::new(),
    )
}

/// Synthesizes converged per-`(node, vrf)` `MFIB` entries incorporating MSDP /
/// Anycast-RP `Source-Active` (`SA`) state.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn synthesize_mfibs_with_sa(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    bsr_by_vrf: &BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
    msdp_sa_caches: &BTreeMap<(String, String), Vec<MsdpSaEntry>>,
) -> BTreeMap<(String, String), Vec<MfibEntry>> {
    let ctx = MfibCtx {
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mbgp_ribs,
    };
    let mut table: BTreeMap<MfibKey, MfibEntry> = BTreeMap::new();

    // Collect known active sources `(source, rate_kbps, fhr_node)` per `(vrf, group)`.
    let mut vrf_sources: BTreeMap<(String, IpAddr), Vec<(IpAddr, Option<u64>, String)>> =
        BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (vrf_name, vcfg) in &mcast.vrfs {
            for src in &vcfg.active_sources {
                vrf_sources
                    .entry((vrf_name.clone(), src.group))
                    .or_default()
                    .push((src.source, src.rate_kbps, dev_name.clone()));
            }
        }
    }
    for ((node_name, vrf_name), sas) in msdp_sa_caches {
        for sa in sas {
            if !sa.peer_rpf_accepted {
                continue;
            }
            let list = vrf_sources.entry((vrf_name.clone(), sa.group)).or_default();
            if !list.iter().any(|(s, _, _)| *s == sa.source) {
                list.push((sa.source, None, node_name.clone()));
            }
        }
    }

    // Walk every local receiver join (static_joins + igmp_join_groups) upstream.
    for (rx_node, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        for (if_name, icfg) in &mcast.interfaces {
            let vrf_name = dev_cfg
                .neutral
                .interfaces
                .get(if_name)
                .and_then(|i| i.vrf())
                .unwrap_or(DEFAULT_VRF)
                .to_string();

            let snoop_vlan = parse_svi_vlan_id(if_name);

            for join in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                let is_v6 = join.group.is_ipv6();
                let iface_pim_mode = if is_v6 {
                    icfg.pim_v6_mode
                } else {
                    icfg.pim_mode
                };

                // IGMPv1/v2 and MLDv1 cannot signal native source-specific INCLUDE (S,G) joins.
                if join.source.is_some()
                    && ((!is_v6 && matches!(icfg.igmp_version, Some(1 | 2)))
                        || (is_v6 && icfg.mld_version == Some(1)))
                {
                    continue;
                }

                // Resolve static IGMP/MLD SSM-map translations when (*,G) is joined.
                let ssm_mapped_sources: Vec<IpAddr> = if join.source.is_none() {
                    icfg.ssm_maps
                        .iter()
                        .filter(|sm| acl_permits_ip(&dev_cfg.neutral, &sm.group_acl, join.group))
                        .map(|sm| sm.source_ip)
                        .collect()
                } else {
                    Vec::new()
                };

                let is_ssm = is_group_in_ssm_range(dev_cfg, &vrf_name, join.group)
                    || iface_pim_mode == Some(PimMode::SsmOnly)
                    || !ssm_mapped_sources.is_empty();

                // RFC 4607: unmapped (*,G) in SSM range is invalid and must NOT use RP.
                if is_ssm && join.source.is_none() && ssm_mapped_sources.is_empty() {
                    continue;
                }

                let (bsr_cands, bsr_mask) = bsr_slice(bsr_by_vrf, &vrf_name);
                let rp_info = if is_ssm || iface_pim_mode == Some(PimMode::Dense) {
                    None
                } else {
                    resolve_rp_for_group(
                        snapshot, rx_node, &vrf_name, join.group, bsr_cands, bsr_mask,
                    )
                };
                let rp_addr = rp_info.map(|(ip, _, _)| ip);
                let is_bidir =
                    rp_info.is_some_and(|(_, _, b)| b) || iface_pim_mode == Some(PimMode::Bidir);

                let Some(local_target) =
                    compute_local_oif_target(dev_cfg, mcast, if_name, snoop_vlan, join.group)
                else {
                    continue;
                };

                // (A) Build (*,G) Shared Tree (RPT) toward RP when ASM and RP is known.
                if let Some(rp_ip) = rp_addr {
                    ctx.walk_join(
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
                    if is_bidir {
                        ctx.walk_join(
                            rx_node,
                            &vrf_name,
                            None,
                            join.group,
                            rp_ip,
                            MulticastPhase::ShortestPathTree,
                            Some(rp_ip),
                            false,
                            local_target,
                            &mut table,
                        );
                        if let Some(active_list) = vrf_sources.get(&(vrf_name.clone(), join.group))
                        {
                            for (_, _, fhr_node) in active_list {
                                ctx.walk_bidir_source_to_rpa(
                                    fhr_node, &vrf_name, join.group, rp_ip, &mut table,
                                );
                            }
                        }
                        continue;
                    }
                }

                // (B) Build (S,G) Shortest-Path Tree (SPT) for explicit SSM, SSM-mapped, or active ASM sources.
                let mut sources_to_join: Vec<(IpAddr, Option<u64>)> = Vec::new();
                if let Some(s) = join.source {
                    sources_to_join.push((s, None));
                }
                for s in ssm_mapped_sources {
                    if !sources_to_join.iter().any(|(ip, _)| *ip == s) {
                        sources_to_join.push((s, None));
                    }
                }
                if !is_ssm {
                    if let Some(active) = vrf_sources.get(&(vrf_name.clone(), join.group)) {
                        for &(s, rate, ref fhr_node) in active {
                            if let Some(rp_ip) = rp_addr {
                                ctx.stitch_pim_register(
                                    fhr_node,
                                    &vrf_name,
                                    s,
                                    join.group,
                                    rp_ip,
                                    MulticastPhase::SharedTree,
                                    &mut table,
                                );
                            }
                            if should_switch_to_spt(dev_cfg, &vrf_name, join.group, rate) {
                                if !sources_to_join.iter().any(|(ip, _)| *ip == s) {
                                    sources_to_join.push((s, rate));
                                }
                            } else if let Some(rp_ip) = rp_addr {
                                ctx.walk_join(
                                    rx_node,
                                    &vrf_name,
                                    None,
                                    join.group,
                                    rp_ip,
                                    MulticastPhase::ShortestPathTree,
                                    Some(rp_ip),
                                    false,
                                    local_target.clone(),
                                    &mut table,
                                );
                                ctx.stitch_pim_register(
                                    fhr_node,
                                    &vrf_name,
                                    s,
                                    join.group,
                                    rp_ip,
                                    MulticastPhase::ShortestPathTree,
                                    &mut table,
                                );
                            }
                        }
                    }
                }

                for (src_ip, _rate) in sources_to_join {
                    ctx.walk_join(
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

fn compute_local_oif_target(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    mcast: &hier_config_ir::MulticastConfig,
    if_name: &str,
    snoop_vlan: Option<u16>,
    group: IpAddr,
) -> Option<OutgoingTarget> {
    let local = || OutgoingTarget::LocalReceiver {
        iface: if_name.to_string(),
    };
    let Some(vid) = snoop_vlan else {
        return Some(local());
    };
    let Some(snoop) = mcast.igmp_snooping_vlans.get(&vid).filter(|s| s.enabled) else {
        return Some(local());
    };
    let mut ports: Vec<String> = if let Some(member_set) = snoop.static_member_ports.get(&group) {
        member_set
            .iter()
            .chain(snoop.static_mrouter_ifaces.iter())
            .cloned()
            .collect()
    } else if !snoop.flood_unknown_multicast {
        if snoop.static_mrouter_ifaces.is_empty() {
            return None;
        }
        snoop.static_mrouter_ifaces.iter().cloned().collect()
    } else {
        dev_cfg
            .neutral
            .interfaces
            .iter()
            .filter(|(_, iface)| {
                iface.is_enabled()
                    && iface.l2.as_ref().is_some_and(|l2| {
                        l2.access_vlan == Some(vid) || l2.allowed_vlans.contains(&vid)
                    })
            })
            .map(|(n, _)| n.clone())
            .chain(snoop.static_mrouter_ifaces.iter().cloned())
            .collect()
    };
    ports.sort();
    ports.dedup();
    if ports.is_empty() {
        Some(local())
    } else {
        Some(OutgoingTarget::L2SnoopingPorts { vlan: vid, ports })
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_pim_join_upstream(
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
    table: &mut BTreeMap<MfibKey, MfibEntry>,
) {
    let ctx = MfibCtx {
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mbgp_ribs,
    };
    ctx.walk_join(
        start_node,
        vrf,
        source,
        group,
        rpf_target,
        phase,
        rp_addr,
        is_ssm,
        initial_oif,
        table,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use crate::multicast::test_helpers::{
        acl_v4, active_src, join, node, p4, snap, static_route, static_rp, v4,
    };
    use hier_config_ir::{AclAction, IgmpSnoopingVlanConfig, IgmpSsmMap, StaticRouteNextHop};

    #[test]
    fn ssm_map_spt_threshold_infinity_and_dr_assert_elections() {
        let mut r1 = node(
            "r1",
            &[
                ("Ethernet0", p4(10, 0, 12, 1, 30)),
                ("Loopback0", p4(10, 255, 0, 1, 32)),
            ],
        );
        let m1 = r1.multicast_mut();
        m1.default_vrf_mut().enabled = true;
        m1.default_vrf_mut().ssm_enabled = true;
        m1.default_vrf_mut().active_sources.push(active_src(
            v4(10, 255, 0, 1),
            v4(239, 50, 1, 1),
            Some("Loopback0"),
            Some(100),
        ));
        m1.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        m1.interface_mut("Ethernet0").dr_priority = 50;

        let mut r2 = node(
            "r2",
            &[
                ("Ethernet0", p4(10, 0, 12, 2, 30)),
                ("Vlan10", p4(192, 168, 10, 1, 24)),
            ],
        );
        r2.routing.static_routes.push(static_route(
            DEFAULT_VRF,
            p4(10, 255, 0, 1, 32),
            StaticRouteNextHop::Ip {
                address: v4(10, 0, 12, 1),
            },
            1,
        ));
        r2.security_mut().ipv4_acls.insert(
            "SSM_MAP_ACL".into(),
            acl_v4(
                "SSM_MAP_ACL",
                &[(AclAction::Permit, Some(p4(232, 88, 0, 0, 16)))],
            ),
        );
        let m2 = r2.multicast_mut();
        m2.default_vrf_mut().enabled = true;
        m2.default_vrf_mut().ssm_enabled = true;
        m2.default_vrf_mut().spt_switchover = SptThreshold::Infinity;
        m2.default_vrf_mut()
            .rp_config
            .static_rps
            .push(static_rp(v4(10, 255, 0, 1)));
        m2.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        m2.interface_mut("Ethernet0").dr_priority = 200;
        let v10 = m2.interface_mut("Vlan10");
        v10.pim_mode = Some(PimMode::Sparse);
        v10.ssm_maps.push(IgmpSsmMap {
            group_acl: "SSM_MAP_ACL".into(),
            source_ip: v4(10, 255, 0, 1),
        });
        v10.static_joins.extend([
            join(v4(232, 88, 1, 1)),
            join(v4(232, 99, 1, 1)),
            join(v4(239, 50, 1, 1)),
        ]);
        let mut snoop = IgmpSnoopingVlanConfig::default();
        snoop.flood_unknown_multicast = false;
        snoop.static_mrouter_ifaces.insert("Ethernet20".into());
        m2.igmp_snooping_vlans.insert(10, snoop);

        let dp = Dataplane::from_snapshot(&snap([("r1", r1), ("r2", r2)]));
        assert_eq!(
            elect_pim_dr(dp.snapshot(), dp.topology(), "r1", "Ethernet0", false),
            Some("r2".into())
        );

        let r2_mfib = dp
            .multicast()
            .mfibs
            .get(&("r2".into(), DEFAULT_VRF.into()))
            .expect("r2 mfib");
        assert!(
            r2_mfib
                .iter()
                .any(|e| e.group == v4(232, 88, 1, 1) && e.source == Some(v4(10, 255, 0, 1)))
        );
        assert!(!r2_mfib.iter().any(|e| e.group == v4(232, 99, 1, 1)));
        assert!(
            !r2_mfib
                .iter()
                .any(|e| e.group == v4(239, 50, 1, 1) && e.source.is_some())
        );
        assert!(r2_mfib.iter().any(|e| e.group == v4(239, 50, 1, 1)
            && e.source.is_none()
            && e.phase == MulticastPhase::ShortestPathTree));
    }
}
