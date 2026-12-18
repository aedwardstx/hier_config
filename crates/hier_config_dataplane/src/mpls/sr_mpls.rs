//! SR-MPLS (RFC 8660), Adj-SID, RSVP-TE, SR-TE Policy, and On-Demand Next-Hop (ODN)
//! LFIB / FTN compilation with strict heterogeneous next-hop SRGB handling.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{IpPrefix, Ipv4Prefix, LabelBlock, SrCandidatePathKind, SrExplicitSegment};
use hier_config_topology::NetworkSnapshot;

use super::cspf::{CspfPath, CspfRequest, TrafficEngineeringDb, solve_cspf};
use super::flex_algo::FlexAlgoTables;
use super::lfib::{
    FtnEntry, LfibEntry, MPLS_EXPLICIT_NULL_V4, MPLS_EXPLICIT_NULL_V6, MplsFtn, MplsLfib,
    MplsProtocol, NhlfeAction, ResolvedTeTunnel, TeTunnelStatus,
};

/// Base label for deterministically synthesized dynamic Adj-SIDs on SR-enabled interfaces.
pub const DYNAMIC_ADJ_SID_BASE: u32 = 24_000;
/// Base label for deterministically allocated RSVP-TE transit swap labels.
const RSVP_TE_LABEL_BASE: u32 = 300_000;

/// Global Prefix-SID advertisement collected from a router's loopback / interface config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixSidRecord {
    /// Originating router hostname.
    pub owner: String,
    /// Advertised IP prefix (typically loopback `/32` or `/128`).
    pub prefix: IpPrefix,
    /// Algorithm ID (`0` = IGP, `1` = Strict-SPF, `128..=255` = Flex-Algo).
    pub algorithm: u8,
    /// SID index (relative to SRGB) or absolute label when `is_absolute == true`.
    pub value: u32,
    /// Whether `value` is an absolute label rather than an SRGB offset.
    pub is_absolute: bool,
    /// RFC 8660 `E-flag` (request Explicit-Null instead of PHP).
    pub explicit_null: bool,
    /// RFC 8660 `P-flag` (disable Penultimate Hop Popping).
    pub no_php: bool,
}

impl PrefixSidRecord {
    /// Resolves the concrete MPLS label for this Prefix-SID in `receiver_srgb` (RFC 8660).
    #[must_use]
    pub const fn label_in_srgb(&self, receiver_srgb: LabelBlock) -> Option<u32> {
        if self.is_absolute {
            return Some(self.value);
        }
        let label = receiver_srgb.start.saturating_add(self.value);
        if receiver_srgb.contains(label) {
            Some(label)
        } else {
            None
        }
    }
}

/// Resolved Adj-SID binding for a directed adjacency `(from_node, from_iface) -> to_node`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAdjSid {
    /// Local MPLS label allocated on `from_node`.
    pub label: u32,
    /// Source router hostname.
    pub from_node: String,
    /// Egress interface name.
    pub from_iface: String,
    /// Adjacent next-hop router hostname.
    pub to_node: String,
    /// Adjacent next-hop IP address (if known).
    pub next_hop_ip: Option<IpAddr>,
    /// Whether this Adj-SID is eligible for FRR protection.
    pub protected: bool,
}

/// Collected SR-MPLS domain metadata shared between LFIB compilation and RFC 9855 TI-LFA.
#[derive(Debug, Clone, Default)]
pub struct SrDomainIndex {
    /// Effective SRGB per router hostname.
    pub node_srgbs: BTreeMap<String, LabelBlock>,
    /// All global Prefix-SIDs across the network.
    pub prefix_sids: Vec<PrefixSidRecord>,
    /// Fast lookup: `(owner_node, algo_id) -> index into prefix_sids`.
    pub node_sid_map: BTreeMap<(String, u8), usize>,
    /// Resolved local Adj-SIDs keyed by `(from_node, from_iface, to_node)`.
    pub adj_sids: BTreeMap<(String, String, String), ResolvedAdjSid>,
    /// Whether a router has `sr-prefer` configured (prefer SR-MPLS over LDP in FTN).
    pub sr_prefer_nodes: BTreeSet<String>,
}

impl SrDomainIndex {
    /// Builds the [`SrDomainIndex`] from a [`NetworkSnapshot`] and [`TrafficEngineeringDb`].
    #[must_use]
    pub fn build(snapshot: &NetworkSnapshot, ted: &TrafficEngineeringDb) -> Self {
        let mut idx = Self::default();
        for (hostname, dev_cfg) in snapshot.devices() {
            let dev = &dev_cfg.neutral;
            let srgb = dev
                .routing
                .isis_processes
                .iter()
                .find_map(|p| p.srgb)
                .or_else(|| dev.routing.ospf_processes.iter().find_map(|p| p.srgb))
                .or_else(|| dev.mpls().and_then(|m| m.srgb))
                .unwrap_or_else(LabelBlock::default_srgb);
            idx.node_srgbs.insert(hostname.clone(), srgb);

            if dev.routing.isis_processes.iter().any(|p| p.sr_mpls_prefer)
                || dev.routing.ospf_processes.iter().any(|p| p.sr_mpls_prefer)
            {
                idx.sr_prefer_nodes.insert(hostname.clone());
            }

            // Collect Prefix-SIDs from interfaces (typically Loopback0).
            for iface in dev.interfaces.values() {
                let Some(isis) = iface.isis() else {
                    continue;
                };
                if isis.prefix_sids.is_empty() {
                    continue;
                }
                let pfx_v4 = iface.ipv4_addresses().first().copied().map(IpPrefix::V4);
                let pfx_v6 = iface.ipv6_addresses().first().copied().map(IpPrefix::V6);
                for sid in &isis.prefix_sids {
                    let Some(prefix) = pfx_v4.or(pfx_v6) else {
                        continue;
                    };
                    let algo = if sid.strict_spf {
                        1
                    } else {
                        sid.algorithm.unwrap_or(0)
                    };
                    let rec = PrefixSidRecord {
                        owner: hostname.clone(),
                        prefix,
                        algorithm: algo,
                        value: sid.value,
                        is_absolute: sid.is_absolute,
                        explicit_null: sid.explicit_null,
                        no_php: sid.no_php,
                    };
                    let pos = idx.prefix_sids.len();
                    idx.prefix_sids.push(rec);
                    idx.node_sid_map
                        .entry((hostname.clone(), algo))
                        .or_insert(pos);
                }
            }
        }

        // Resolve configured + deterministic dynamic Adj-SIDs for every TED link.
        for (node, links) in &ted.links_by_node {
            let dev = snapshot.device(node).map(|d| &d.neutral);
            let srlb_start = dev
                .and_then(|d| d.mpls())
                .and_then(|m| m.srlb.map(|b| b.start))
                .unwrap_or(15_000);
            let mut next_dyn = DYNAMIC_ADJ_SID_BASE;
            for link in links {
                let configured = dev
                    .and_then(|d| d.interfaces.get(&link.from_iface))
                    .and_then(|i| i.mpls())
                    .and_then(|m| m.adj_sids.first());
                let (label, protected) = if let Some(adj) = configured {
                    let lbl = if adj.is_absolute {
                        adj.value
                    } else {
                        srlb_start.saturating_add(adj.value)
                    };
                    (lbl, adj.protected)
                } else {
                    let lbl = next_dyn;
                    next_dyn = next_dyn.saturating_add(1);
                    (lbl, false)
                };
                idx.adj_sids.insert(
                    (node.clone(), link.from_iface.clone(), link.to.clone()),
                    ResolvedAdjSid {
                        label,
                        from_node: node.clone(),
                        from_iface: link.from_iface.clone(),
                        to_node: link.to.clone(),
                        next_hop_ip: link.to_ip,
                        protected,
                    },
                );
            }
        }

        idx
    }

    /// Returns the Node-SID record for `(router, algo)` if advertised.
    #[must_use]
    pub fn node_sid(&self, router: &str, algo: u8) -> Option<&PrefixSidRecord> {
        self.node_sid_map
            .get(&(router.to_string(), algo))
            .and_then(|&pos| self.prefix_sids.get(pos))
    }

    /// Returns the effective SRGB for `router`.
    #[must_use]
    pub fn srgb(&self, router: &str) -> LabelBlock {
        self.node_srgbs
            .get(router)
            .copied()
            .unwrap_or_else(LabelBlock::default_srgb)
    }

    /// Returns the local Adj-SID label on `from` for `(from, iface) -> to`.
    #[must_use]
    pub fn adj_sid_label(&self, from: &str, iface: &str, to: &str) -> Option<u32> {
        self.adj_sids
            .get(&(from.to_string(), iface.to_string(), to.to_string()))
            .map(|a| a.label)
    }
}

/// Compiles SR-MPLS Prefix-SID and Adj-SID LFIB/FTN entries across all routers using
/// RFC 8660 next-hop SRGB rules.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn compute_sr_mpls_tables(
    snapshot: &NetworkSnapshot,
    sr_idx: &SrDomainIndex,
    flex_algo: &FlexAlgoTables,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) {
    // 1. Install local Adj-SID PopForward entries on every SR-enabled router.
    for adj in sr_idx.adj_sids.values() {
        let lfib = lfibs.entry(adj.from_node.clone()).or_default();
        lfib.insert(LfibEntry {
            in_label: adj.label,
            fec: format!("Adj-SID {} -> {}", adj.from_iface, adj.to_node),
            protocol: MplsProtocol::SrMpls,
            algorithm: 0,
            primary: vec![NhlfeAction::PopForward {
                egress_iface: adj.from_iface.clone(),
                next_hop_ip: adj.next_hop_ip,
                next_hop_node: Some(adj.to_node.clone()),
            }],
            backup_frr: Vec::new(),
        });
    }

    // 2. Install Explicit-Null disposition entries and Prefix-SID LFIB/FTN entries.
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        let sr_on = dev.routing.isis_processes.iter().any(|p| p.sr_mpls_enabled)
            || dev.routing.ospf_processes.iter().any(|p| p.sr_mpls_enabled)
            || dev.mpls().is_some_and(|m| m.srgb.is_some());
        if !sr_on {
            continue;
        }
        let local_srgb = sr_idx.srgb(hostname);
        let sr_prefer = sr_idx.sr_prefer_nodes.contains(hostname);
        let lfib = lfibs.entry(hostname.clone()).or_default();
        let ftn = ftns.entry(hostname.clone()).or_default();

        // Explicit-Null v4/v6 disposition.
        lfib.insert(LfibEntry {
            in_label: MPLS_EXPLICIT_NULL_V4,
            fec: "IPv4 Explicit-Null".to_string(),
            protocol: MplsProtocol::SrMpls,
            algorithm: 0,
            primary: vec![NhlfeAction::PopAndLookup {
                vrf: "default".to_string(),
            }],
            backup_frr: Vec::new(),
        });
        lfib.insert(LfibEntry {
            in_label: MPLS_EXPLICIT_NULL_V6,
            fec: "IPv6 Explicit-Null".to_string(),
            protocol: MplsProtocol::SrMpls,
            algorithm: 0,
            primary: vec![NhlfeAction::PopAndLookup {
                vrf: "default".to_string(),
            }],
            backup_frr: Vec::new(),
        });

        for rec in &sr_idx.prefix_sids {
            let Some(in_label) = rec.label_in_srgb(local_srgb) else {
                continue;
            };
            if rec.owner == *hostname {
                // Ultimate-hop disposition for our own Prefix-SID (needed for no-php).
                lfib.insert(LfibEntry {
                    in_label,
                    fec: format!("{} (algo {}, local)", rec.prefix, rec.algorithm),
                    protocol: MplsProtocol::SrMpls,
                    algorithm: rec.algorithm,
                    primary: vec![NhlfeAction::PopAndLookup {
                        vrf: "default".to_string(),
                    }],
                    backup_frr: Vec::new(),
                });
                continue;
            }

            let Some(spf) = flex_algo.lookup(rec.algorithm, hostname, &rec.owner) else {
                continue;
            };

            let mut lfib_actions = Vec::new();
            let mut ftn_actions = Vec::new();
            for nh in &spf.next_hops {
                let nh_srgb = sr_idx.srgb(&nh.next_hop_node);
                if nh.next_hop_node == rec.owner {
                    if rec.explicit_null {
                        let exp = if matches!(rec.prefix, IpPrefix::V6(_)) {
                            MPLS_EXPLICIT_NULL_V6
                        } else {
                            MPLS_EXPLICIT_NULL_V4
                        };
                        lfib_actions.push(NhlfeAction::Swap {
                            out_label: exp,
                            egress_iface: nh.egress_iface.clone(),
                            next_hop_ip: nh.next_hop_ip,
                            next_hop_node: Some(nh.next_hop_node.clone()),
                        });
                        ftn_actions.push(NhlfeAction::Push {
                            labels: vec![exp],
                            egress_iface: nh.egress_iface.clone(),
                            next_hop_ip: nh.next_hop_ip,
                            next_hop_node: Some(nh.next_hop_node.clone()),
                        });
                    } else if rec.no_php {
                        if let Some(out_lbl) = rec.label_in_srgb(nh_srgb) {
                            lfib_actions.push(NhlfeAction::Swap {
                                out_label: out_lbl,
                                egress_iface: nh.egress_iface.clone(),
                                next_hop_ip: nh.next_hop_ip,
                                next_hop_node: Some(nh.next_hop_node.clone()),
                            });
                            ftn_actions.push(NhlfeAction::Push {
                                labels: vec![out_lbl],
                                egress_iface: nh.egress_iface.clone(),
                                next_hop_ip: nh.next_hop_ip,
                                next_hop_node: Some(nh.next_hop_node.clone()),
                            });
                        }
                    } else {
                        // Standard PHP: pop at penultimate hop.
                        lfib_actions.push(NhlfeAction::PopForward {
                            egress_iface: nh.egress_iface.clone(),
                            next_hop_ip: nh.next_hop_ip,
                            next_hop_node: Some(nh.next_hop_node.clone()),
                        });
                    }
                } else if let Some(out_lbl) = rec.label_in_srgb(nh_srgb) {
                    // RFC 8660: outgoing label uses RECEIVING next-hop's SRGB!
                    lfib_actions.push(NhlfeAction::Swap {
                        out_label: out_lbl,
                        egress_iface: nh.egress_iface.clone(),
                        next_hop_ip: nh.next_hop_ip,
                        next_hop_node: Some(nh.next_hop_node.clone()),
                    });
                    ftn_actions.push(NhlfeAction::Push {
                        labels: vec![out_lbl],
                        egress_iface: nh.egress_iface.clone(),
                        next_hop_ip: nh.next_hop_ip,
                        next_hop_node: Some(nh.next_hop_node.clone()),
                    });
                }
            }

            if !lfib_actions.is_empty() {
                lfib.insert(LfibEntry {
                    in_label,
                    fec: format!("{} (algo {})", rec.prefix, rec.algorithm),
                    protocol: MplsProtocol::SrMpls,
                    algorithm: rec.algorithm,
                    primary: lfib_actions,
                    backup_frr: Vec::new(),
                });
            }
            if !ftn_actions.is_empty() && rec.algorithm == 0 {
                let has_ldp = ftn.entries.iter().any(|e| {
                    e.prefix == rec.prefix && e.color.is_none() && e.protocol == MplsProtocol::Ldp
                });
                if !has_ldp || sr_prefer {
                    ftn.upsert(FtnEntry {
                        prefix: rec.prefix,
                        vrf: "default".to_string(),
                        protocol: MplsProtocol::SrMpls,
                        algorithm: 0,
                        color: None,
                        primary: ftn_actions,
                        backup_frr: Vec::new(),
                    });
                }
            }
        }
    }
}

/// Compiles RSVP-TE tunnels, SR-TE policies (explicit & dynamic CSPF), and ODN templates,
/// installing Binding-SID LFIB entries and colored/autoroute FTN entries.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn compute_te_tunnels(
    snapshot: &NetworkSnapshot,
    ted: &mut TrafficEngineeringDb,
    sr_idx: &SrDomainIndex,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) -> Vec<ResolvedTeTunnel> {
    let mut resolved = Vec::new();
    let mut next_rsvp_label = RSVP_TE_LABEL_BASE;

    // 1. RSVP-TE tunnels (sorted by setup_priority ascending so higher-priority tunnels reserve first).
    let mut rsvp_jobs: Vec<(u8, String, usize)> = Vec::new();
    for (hostname, dev_cfg) in snapshot.devices() {
        if let Some(mpls) = dev_cfg.neutral.mpls() {
            for (idx, t) in mpls.rsvp_tunnels.iter().enumerate() {
                rsvp_jobs.push((t.setup_priority, hostname.clone(), idx));
            }
        }
    }
    rsvp_jobs.sort();

    for (_prio, headend, t_idx) in rsvp_jobs {
        let Some(tunnel) = snapshot
            .device(&headend)
            .and_then(|d| d.neutral.mpls())
            .and_then(|m| m.rsvp_tunnels.get(t_idx))
        else {
            continue;
        };
        let explicit_paths = snapshot
            .device(&headend)
            .and_then(|d| d.neutral.mpls())
            .map(|m| &m.explicit_paths);
        let dest_node = ted.resolve_node(tunnel.destination).map(str::to_string);
        if !tunnel.enabled {
            resolved.push(ResolvedTeTunnel {
                headend,
                name: tunnel.name.clone(),
                kind: MplsProtocol::RsvpTe,
                destination: tunnel.destination,
                destination_node: dest_node,
                color: None,
                binding_sid: None,
                active_preference: None,
                path_nodes: Vec::new(),
                sid_stack: Vec::new(),
                total_cost: 0,
                status: TeTunnelStatus::Down,
                failure_reason: Some("administratively_down".to_string()),
                autoroute_announce: tunnel.autoroute_announce,
            });
            continue;
        }
        let Some(ref target) = dest_node else {
            resolved.push(ResolvedTeTunnel {
                headend,
                name: tunnel.name.clone(),
                kind: MplsProtocol::RsvpTe,
                destination: tunnel.destination,
                destination_node: None,
                color: None,
                binding_sid: None,
                active_preference: None,
                path_nodes: Vec::new(),
                sid_stack: Vec::new(),
                total_cost: 0,
                status: TeTunnelStatus::Down,
                failure_reason: Some("unknown_destination".to_string()),
                autoroute_announce: tunnel.autoroute_announce,
            });
            continue;
        };

        let mut options = tunnel.path_options.clone();
        if options.is_empty() {
            options.push(hier_config_ir::RsvpPathOption {
                priority: 1,
                explicit_path: None,
            });
        }
        options.sort_by_key(|o| o.priority);

        let mut chosen: Option<(u32, CspfPath)> = None;
        let mut last_err = "no_feasible_path".to_string();
        for opt in &options {
            let mut req = CspfRequest::simple(&headend, target, tunnel.metric_type);
            req.bandwidth_kbps = tunnel.bandwidth_kbps.unwrap_or(0);
            req.setup_priority = tunnel.setup_priority;
            req.require_rsvp = true;
            req.affinity_exclude_any
                .clone_from(&tunnel.affinity_exclude_any);
            req.affinity_include_any
                .clone_from(&tunnel.affinity_include_any);
            req.affinity_include_all
                .clone_from(&tunnel.affinity_include_all);
            if let Some(ep_name) = &opt.explicit_path
                && let Some(ep) = explicit_paths.and_then(|m| m.get(ep_name))
            {
                req.explicit_hops.clone_from(&ep.hops);
            }
            match solve_cspf(ted, &req) {
                Ok(path) => {
                    chosen = Some((opt.priority, path));
                    break;
                }
                Err(err) => {
                    last_err = format!("{err:?}");
                }
            }
        }

        if let Some((prio, path)) = chosen {
            if let Some(bw) = tunnel.bandwidth_kbps {
                ted.reserve_bandwidth(&path, bw, tunnel.holding_priority);
            }
            // Program hop-by-hop RSVP swap labels along transit hops (PHP at penultimate hop).
            let mut first_label: Option<u32> = None;
            let hop_count = path.hops.len();
            let mut hop_labels: Vec<u32> = Vec::new();
            for _ in 0..hop_count.saturating_sub(1) {
                hop_labels.push(next_rsvp_label);
                next_rsvp_label = next_rsvp_label.saturating_add(1);
            }
            for (i, hop) in path.hops.iter().enumerate() {
                if i == 0 {
                    first_label = hop_labels.first().copied();
                } else {
                    let in_lbl = hop_labels[i - 1];
                    let action = if i + 1 == hop_count {
                        NhlfeAction::PopForward {
                            egress_iface: hop.from_iface.clone(),
                            next_hop_ip: hop.next_hop_ip,
                            next_hop_node: Some(hop.to.clone()),
                        }
                    } else {
                        NhlfeAction::Swap {
                            out_label: hop_labels[i],
                            egress_iface: hop.from_iface.clone(),
                            next_hop_ip: hop.next_hop_ip,
                            next_hop_node: Some(hop.to.clone()),
                        }
                    };
                    lfibs
                        .entry(hop.from.clone())
                        .or_default()
                        .insert(LfibEntry {
                            in_label: in_lbl,
                            fec: format!("RSVP-TE {} ({headend}->{target})", tunnel.name),
                            protocol: MplsProtocol::RsvpTe,
                            algorithm: 0,
                            primary: vec![action],
                            backup_frr: Vec::new(),
                        });
                }
            }

            let sid_stack: Vec<u32> = first_label.into_iter().collect();
            if tunnel.autoroute_announce
                && let Some(first_hop) = path.hops.first()
                && let IpAddr::V4(v4) = tunnel.destination
                && let Ok(v4_pfx) = Ipv4Prefix::new(v4, 32)
            {
                let action = if sid_stack.is_empty() {
                    NhlfeAction::PopForward {
                        egress_iface: first_hop.from_iface.clone(),
                        next_hop_ip: first_hop.next_hop_ip,
                        next_hop_node: Some(first_hop.to.clone()),
                    }
                } else {
                    NhlfeAction::Push {
                        labels: sid_stack.clone(),
                        egress_iface: first_hop.from_iface.clone(),
                        next_hop_ip: first_hop.next_hop_ip,
                        next_hop_node: Some(first_hop.to.clone()),
                    }
                };
                ftns.entry(headend.clone()).or_default().upsert(FtnEntry {
                    prefix: IpPrefix::V4(v4_pfx),
                    vrf: "default".to_string(),
                    protocol: MplsProtocol::RsvpTe,
                    algorithm: 0,
                    color: None,
                    primary: vec![action],
                    backup_frr: Vec::new(),
                });
            }

            resolved.push(ResolvedTeTunnel {
                headend,
                name: tunnel.name.clone(),
                kind: MplsProtocol::RsvpTe,
                destination: tunnel.destination,
                destination_node: dest_node,
                color: None,
                binding_sid: None,
                active_preference: Some(prio),
                path_nodes: path.nodes,
                sid_stack,
                total_cost: path.total_cost,
                status: TeTunnelStatus::Up,
                failure_reason: None,
                autoroute_announce: tunnel.autoroute_announce,
            });
        } else {
            resolved.push(ResolvedTeTunnel {
                headend,
                name: tunnel.name.clone(),
                kind: MplsProtocol::RsvpTe,
                destination: tunnel.destination,
                destination_node: dest_node,
                color: None,
                binding_sid: None,
                active_preference: None,
                path_nodes: Vec::new(),
                sid_stack: Vec::new(),
                total_cost: 0,
                status: TeTunnelStatus::Down,
                failure_reason: Some(last_err),
                autoroute_announce: tunnel.autoroute_announce,
            });
        }
    }

    // 2. SR-TE Policies (explicit & dynamic CSPF) + Binding-SID LFIB + colored FTN.
    for (hostname, dev_cfg) in snapshot.devices() {
        let Some(mpls) = dev_cfg.neutral.mpls() else {
            continue;
        };
        let msd = mpls.maximum_sid_depth;
        for pol in &mpls.sr_policies {
            let tunnel = resolve_sr_policy(
                hostname,
                pol,
                &mpls.sr_segment_lists,
                msd,
                ted,
                sr_idx,
                lfibs,
                ftns,
            );
            resolved.push(tunnel);
        }

        // 3. SR-TE On-Demand Next-Hop (ODN) templates for every reachable remote router.
        for tmpl in mpls.sr_odn_colors.values() {
            let effective_msd = tmpl.maximum_sid_depth.or(msd);
            for (dest_node, &dest_ip) in &ted.node_router_id {
                if dest_node == hostname {
                    continue;
                }
                // Skip if an explicit static SR-TE policy already covers (color, endpoint).
                if mpls
                    .sr_policies
                    .iter()
                    .any(|p| p.color == tmpl.color && p.endpoint == dest_ip)
                {
                    continue;
                }
                let mut req = CspfRequest::simple(hostname, dest_node, tmpl.metric_type);
                req.max_metric = tmpl.max_metric;
                req.affinity_exclude_any
                    .clone_from(&tmpl.affinity_exclude_any);
                req.affinity_include_any
                    .clone_from(&tmpl.affinity_include_any);
                req.affinity_include_all
                    .clone_from(&tmpl.affinity_include_all);
                if let Ok(path) = solve_cspf(ted, &req) {
                    let sids = compress_path_to_sids(&path, sr_idx);
                    if effective_msd.is_some_and(|lim| sids.len() > usize::from(lim)) {
                        continue;
                    }
                    if let Some(first_hop) = path.hops.first()
                        && let IpAddr::V4(v4) = dest_ip
                        && let Ok(v4_pfx) = Ipv4Prefix::new(v4, 32)
                    {
                        ftns.entry(hostname.clone()).or_default().upsert(FtnEntry {
                            prefix: IpPrefix::V4(v4_pfx),
                            vrf: "default".to_string(),
                            protocol: MplsProtocol::SrTe,
                            algorithm: 0,
                            color: Some(tmpl.color),
                            primary: vec![NhlfeAction::Push {
                                labels: sids.clone(),
                                egress_iface: first_hop.from_iface.clone(),
                                next_hop_ip: first_hop.next_hop_ip,
                                next_hop_node: Some(first_hop.to.clone()),
                            }],
                            backup_frr: Vec::new(),
                        });
                    }
                    resolved.push(ResolvedTeTunnel {
                        headend: hostname.clone(),
                        name: format!("odn-color-{}-to-{dest_node}", tmpl.color),
                        kind: MplsProtocol::SrTe,
                        destination: dest_ip,
                        destination_node: Some(dest_node.clone()),
                        color: Some(tmpl.color),
                        binding_sid: None,
                        active_preference: Some(100),
                        path_nodes: path.nodes,
                        sid_stack: sids,
                        total_cost: path.total_cost,
                        status: TeTunnelStatus::Up,
                        failure_reason: None,
                        autoroute_announce: false,
                    });
                }
            }
        }
    }

    resolved
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_sr_policy(
    headend: &str,
    pol: &hier_config_ir::SrTePolicy,
    seg_lists: &BTreeMap<String, Vec<SrExplicitSegment>>,
    msd: Option<u8>,
    ted: &TrafficEngineeringDb,
    sr_idx: &SrDomainIndex,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) -> ResolvedTeTunnel {
    let dest_node = ted.resolve_node(pol.endpoint).map(str::to_string);
    // Higher preference wins per RFC 9256!
    let mut cps = pol.candidate_paths.clone();
    cps.sort_by_key(|a| std::cmp::Reverse(a.preference));

    for cp in &cps {
        match &cp.kind {
            SrCandidatePathKind::Explicit { segment_list, .. } => {
                let Some(segs) = seg_lists.get(segment_list) else {
                    continue;
                };
                let labels = materialize_explicit_segments(headend, segs, ted, sr_idx);
                if labels.is_empty() {
                    continue;
                }
                if msd.is_some_and(|lim| labels.len() > usize::from(lim)) {
                    continue;
                }
                // Determine first egress hop from headend's LFIB for labels[0] or TED.
                let first_hop = ted.links_by_node.get(headend).and_then(|l| l.first());
                if let Some(link) = first_hop {
                    install_sr_policy_bindings(
                        headend,
                        pol,
                        &labels,
                        &link.from_iface,
                        link.to_ip,
                        &link.to,
                        lfibs,
                        ftns,
                    );
                }
                return ResolvedTeTunnel {
                    headend: headend.to_string(),
                    name: pol.name.clone(),
                    kind: MplsProtocol::SrTe,
                    destination: pol.endpoint,
                    destination_node: dest_node.clone(),
                    color: Some(pol.color),
                    binding_sid: pol.binding_sid,
                    active_preference: Some(cp.preference),
                    path_nodes: dest_node.as_ref().map_or_else(
                        || vec![headend.to_string()],
                        |d| vec![headend.to_string(), d.clone()],
                    ),
                    sid_stack: labels,
                    total_cost: 0,
                    status: TeTunnelStatus::Up,
                    failure_reason: None,
                    autoroute_announce: pol.autoroute_announce,
                };
            }
            SrCandidatePathKind::Dynamic {
                metric_type,
                max_metric,
                affinity_exclude_any,
                affinity_include_any,
                affinity_include_all,
                ..
            } => {
                let Some(ref target) = dest_node else {
                    continue;
                };
                let mut req = CspfRequest::simple(headend, target, *metric_type);
                req.max_metric = *max_metric;
                req.affinity_exclude_any.clone_from(affinity_exclude_any);
                req.affinity_include_any.clone_from(affinity_include_any);
                req.affinity_include_all.clone_from(affinity_include_all);
                let Ok(path) = solve_cspf(ted, &req) else {
                    continue;
                };
                let labels = compress_path_to_sids(&path, sr_idx);
                if msd.is_some_and(|lim| labels.len() > usize::from(lim)) {
                    continue;
                }
                if let Some(first_hop) = path.hops.first() {
                    install_sr_policy_bindings(
                        headend,
                        pol,
                        &labels,
                        &first_hop.from_iface,
                        first_hop.next_hop_ip,
                        &first_hop.to,
                        lfibs,
                        ftns,
                    );
                }
                return ResolvedTeTunnel {
                    headend: headend.to_string(),
                    name: pol.name.clone(),
                    kind: MplsProtocol::SrTe,
                    destination: pol.endpoint,
                    destination_node: dest_node,
                    color: Some(pol.color),
                    binding_sid: pol.binding_sid,
                    active_preference: Some(cp.preference),
                    path_nodes: path.nodes,
                    sid_stack: labels,
                    total_cost: path.total_cost,
                    status: TeTunnelStatus::Up,
                    failure_reason: None,
                    autoroute_announce: pol.autoroute_announce,
                };
            }
        }
    }

    ResolvedTeTunnel {
        headend: headend.to_string(),
        name: pol.name.clone(),
        kind: MplsProtocol::SrTe,
        destination: pol.endpoint,
        destination_node: dest_node,
        color: Some(pol.color),
        binding_sid: pol.binding_sid,
        active_preference: None,
        path_nodes: Vec::new(),
        sid_stack: Vec::new(),
        total_cost: 0,
        status: TeTunnelStatus::Down,
        failure_reason: Some("no_feasible_candidate_path".to_string()),
        autoroute_announce: pol.autoroute_announce,
    }
}

#[allow(clippy::too_many_arguments)]
fn install_sr_policy_bindings(
    headend: &str,
    pol: &hier_config_ir::SrTePolicy,
    labels: &[u32],
    egress_iface: &str,
    next_hop_ip: Option<IpAddr>,
    next_hop_node: &str,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) {
    let push_action = NhlfeAction::Push {
        labels: labels.to_vec(),
        egress_iface: egress_iface.to_string(),
        next_hop_ip,
        next_hop_node: Some(next_hop_node.to_string()),
    };
    if let Some(bsid) = pol.binding_sid {
        lfibs
            .entry(headend.to_string())
            .or_default()
            .insert(LfibEntry {
                in_label: bsid,
                fec: format!("BSID {} (color {}, {})", pol.name, pol.color, pol.endpoint),
                protocol: MplsProtocol::SrTe,
                algorithm: 0,
                primary: vec![push_action.clone()],
                backup_frr: Vec::new(),
            });
    }
    if let IpAddr::V4(v4) = pol.endpoint
        && let Ok(v4_pfx) = Ipv4Prefix::new(v4, 32)
    {
        let pfx = IpPrefix::V4(v4_pfx);
        ftns.entry(headend.to_string())
            .or_default()
            .upsert(FtnEntry {
                prefix: pfx,
                vrf: "default".to_string(),
                protocol: MplsProtocol::SrTe,
                algorithm: 0,
                color: Some(pol.color),
                primary: vec![push_action.clone()],
                backup_frr: Vec::new(),
            });
        if pol.autoroute_announce {
            ftns.entry(headend.to_string())
                .or_default()
                .upsert(FtnEntry {
                    prefix: pfx,
                    vrf: "default".to_string(),
                    protocol: MplsProtocol::SrTe,
                    algorithm: 0,
                    color: None,
                    primary: vec![push_action],
                    backup_frr: Vec::new(),
                });
        }
    }
}

fn materialize_explicit_segments(
    headend: &str,
    segs: &[SrExplicitSegment],
    ted: &TrafficEngineeringDb,
    sr_idx: &SrDomainIndex,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut anchor = headend.to_string();
    for seg in segs {
        match seg {
            SrExplicitSegment::MplsLabel { label, .. } => out.push(*label),
            SrExplicitSegment::NodeAddress { address, .. } => {
                if let Some(node) = ted.resolve_node(*address)
                    && let Some(rec) = sr_idx.node_sid(node, 0)
                    && let Some(lbl) = rec.label_in_srgb(sr_idx.srgb(&anchor))
                {
                    out.push(lbl);
                    anchor = node.to_string();
                }
            }
            SrExplicitSegment::AdjacencyAddress { address, .. } => {
                if let Some(links) = ted.links_by_node.get(&anchor)
                    && let Some(link) = links.iter().find(|l| l.to_ip == Some(*address))
                    && let Some(lbl) = sr_idx.adj_sid_label(&anchor, &link.from_iface, &link.to)
                {
                    out.push(lbl);
                    anchor.clone_from(&link.to);
                }
            }
        }
    }
    out
}

/// Compresses a CSPF hop-by-hop path into a minimal MPLS SID label stack using Adj-SIDs
/// (for strict hop enforcement) or Node-SIDs when unambiguous, respecting anchor SRGBs.
#[must_use]
pub fn compress_path_to_sids(path: &CspfPath, sr_idx: &SrDomainIndex) -> Vec<u32> {
    let mut labels = Vec::new();
    // Skip hop[0] because headend sends directly out hop[0].from_iface to hop[0].to!
    for hop in path.hops.iter().skip(1) {
        if let Some(adj_lbl) = sr_idx.adj_sid_label(&hop.from, &hop.from_iface, &hop.to) {
            labels.push(adj_lbl);
        } else if let Some(rec) = sr_idx.node_sid(&hop.to, 0)
            && let Some(lbl) = rec.label_in_srgb(sr_idx.srgb(&hop.from))
        {
            labels.push(lbl);
        }
    }
    // If path has only 1 hop and destination has a Node-SID with explicit-null/no-php, push it.
    if labels.is_empty()
        && let Some(first) = path.hops.first()
        && let Some(rec) = sr_idx.node_sid(&first.to, 0)
    {
        if rec.explicit_null {
            labels.push(MPLS_EXPLICIT_NULL_V4);
        } else if rec.no_php
            && let Some(lbl) = rec.label_in_srgb(sr_idx.srgb(&first.to))
        {
            labels.push(lbl);
        }
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        IsisInterfaceConfig, IsisProcess, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        SrPrefixSid,
    };

    fn mk_sr_router(
        name: &str,
        lo_ip: [u8; 4],
        srgb: (u32, u32),
        sid_index: u32,
        explicit_null: bool,
    ) -> (String, NeutralDeviceConfig) {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.into());
        let mut proc = IsisProcess::new("CORE");
        proc.sr_mpls_enabled = true;
        proc.srgb = Some(LabelBlock::new(srgb.0, srgb.1));
        cfg.routing.isis_processes.push(proc);

        let mut lo = NeutralInterface::new("Loopback0");
        lo.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(std::net::Ipv4Addr::from(lo_ip), 32).expect("valid /32"));
        let mut ic = IsisInterfaceConfig::new(Some("CORE".into()));
        ic.prefix_sids.push(SrPrefixSid {
            value: sid_index,
            is_absolute: false,
            algorithm: None,
            explicit_null,
            no_php: false,
            n_flag_clear: false,
            strict_spf: false,
        });
        lo.protocols_mut().isis = Some(ic);
        cfg.interfaces.insert("Loopback0".into(), lo);
        (name.into(), NeutralDeviceConfig::from_model(cfg))
    }

    #[test]
    fn heterogeneous_srgb_uses_next_hop_srgb_per_rfc_8660() {
        // PE1 (SRGB 16000) -> P1 (SRGB 20000) -> PE2 (SRGB 30000, index 4, explicit-null)
        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            mk_sr_router("PE1", [10, 0, 0, 1], (16000, 23999), 1, false),
            mk_sr_router("P1", [10, 0, 0, 2], (20000, 27999), 2, false),
            mk_sr_router("PE2", [10, 0, 0, 4], (30000, 37999), 4, true),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        let mk = |from: &str, to: &str| super::super::cspf::TedLink {
            from: from.into(),
            from_iface: format!("to-{to}"),
            to: to.into(),
            to_iface: format!("to-{from}"),
            from_ip: None,
            to_ip: None,
            igp_metric: 10,
            te_metric: 10,
            delay_us: Some(100),
            affinities: BTreeSet::new(),
            srlgs: BTreeSet::new(),
            max_reservable_bw_kbps: None,
            unreserved_bw_kbps: [u64::MAX; 8],
            mpls_enabled: true,
            rsvp_enabled: false,
            ldp_enabled: false,
            is_broadcast: false,
        };
        ted.links_by_node
            .insert("PE1".into(), vec![mk("PE1", "P1")]);
        ted.links_by_node
            .insert("P1".into(), vec![mk("P1", "PE1"), mk("P1", "PE2")]);
        ted.links_by_node
            .insert("PE2".into(), vec![mk("PE2", "P1")]);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let sr_idx = SrDomainIndex::build(&snap, &ted);
        let mut lfibs = BTreeMap::new();
        let mut ftns = BTreeMap::new();
        compute_sr_mpls_tables(&snap, &sr_idx, &flex, &mut lfibs, &mut ftns);

        // PE1 pushing to P1 for PE2 (index 4) MUST use P1's SRGB (20000 + 4 = 20004)!
        let pe1_ftn = ftns
            .get("PE1")
            .unwrap()
            .lookup(
                "default",
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 4)),
                None,
            )
            .expect("PE1 FTN for PE2");
        assert!(matches!(
            &pe1_ftn.primary[0],
            NhlfeAction::Push { labels, .. } if labels == &vec![20004]
        ));

        // P1 swapping 20004 toward PE2 (explicit-null) MUST swap to 0 (IPv4 Explicit-Null)!
        let p1_lfib = lfibs
            .get("P1")
            .unwrap()
            .lookup(20004)
            .expect("P1 LFIB 20004");
        assert!(matches!(
            &p1_lfib.primary[0],
            NhlfeAction::Swap { out_label: 0, .. }
        ));
    }
}
