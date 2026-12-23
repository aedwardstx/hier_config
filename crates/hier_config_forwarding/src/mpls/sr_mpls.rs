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

            // Collect Prefix-SIDs from interfaces (IS-IS & OSPF, typically Loopback0).
            for iface in dev.interfaces.values() {
                let isis_sids = iface.isis().map_or(&[][..], |ic| ic.prefix_sids.as_slice());
                let ospf_sids = iface
                    .mpls()
                    .map_or(&[][..], |mc| mc.ospf_prefix_sids.as_slice());
                if isis_sids.is_empty() && ospf_sids.is_empty() {
                    continue;
                }
                let pfx_v4 = iface.ipv4_addresses().first().copied().map(IpPrefix::V4);
                let pfx_v6 = iface.ipv6_addresses().first().copied().map(IpPrefix::V6);
                let Some(prefix) = pfx_v4.or(pfx_v6) else {
                    continue;
                };
                for sid in isis_sids.iter().chain(ospf_sids.iter()) {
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
                    if idx.prefix_sids.contains(&rec) {
                        continue;
                    }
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
        lfibs
            .entry(adj.from_node.clone())
            .or_default()
            .insert(LfibEntry::new(
                adj.label,
                format!("Adj-SID {} -> {}", adj.from_iface, adj.to_node),
                MplsProtocol::SrMpls,
                0,
                vec![NhlfeAction::PopForward {
                    egress_iface: adj.from_iface.clone(),
                    next_hop_ip: adj.next_hop_ip,
                    next_hop_node: Some(adj.to_node.clone()),
                }],
            ));
    }

    // 2. Install Explicit-Null disposition entries and Prefix-SID LFIB/FTN entries.
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        let sr_on = dev.routing.isis_processes.iter().any(|p| p.sr_mpls_enabled)
            || dev.routing.ospf_processes.iter().any(|p| p.sr_mpls_enabled)
            || dev.mpls().is_some_and(|m| m.srgb.is_some())
            || dev
                .interfaces
                .values()
                .any(|i| i.mpls().is_some_and(|m| !m.ospf_prefix_sids.is_empty()));
        if !sr_on {
            continue;
        }
        let local_srgb = sr_idx.srgb(hostname);
        let sr_prefer = sr_idx.sr_prefer_nodes.contains(hostname);
        let lfib = lfibs.entry(hostname.clone()).or_default();
        let ftn = ftns.entry(hostname.clone()).or_default();

        // Explicit-Null v4/v6 disposition.
        let pop_default = || {
            vec![NhlfeAction::PopAndLookup {
                vrf: "default".to_string(),
            }]
        };
        for (in_label, fec) in [
            (MPLS_EXPLICIT_NULL_V4, "IPv4 Explicit-Null"),
            (MPLS_EXPLICIT_NULL_V6, "IPv6 Explicit-Null"),
        ] {
            lfib.insert(LfibEntry::new(
                in_label,
                fec,
                MplsProtocol::SrMpls,
                0,
                pop_default(),
            ));
        }

        for rec in &sr_idx.prefix_sids {
            let Some(in_label) = rec.label_in_srgb(local_srgb) else {
                continue;
            };
            if rec.owner == *hostname {
                lfib.insert(LfibEntry::new(
                    in_label,
                    format!("{} (algo {}, local)", rec.prefix, rec.algorithm),
                    MplsProtocol::SrMpls,
                    rec.algorithm,
                    pop_default(),
                ));
                continue;
            }

            let Some(spf) = flex_algo.lookup(rec.algorithm, hostname, &rec.owner) else {
                continue;
            };

            let mut lfib_actions = Vec::new();
            let mut ftn_actions = Vec::new();
            for nh in &spf.next_hops {
                let nh_srgb = sr_idx.srgb(&nh.next_hop_node);
                let out_lbl = if nh.next_hop_node == rec.owner {
                    if rec.explicit_null {
                        Some(if matches!(rec.prefix, IpPrefix::V6(_)) {
                            MPLS_EXPLICIT_NULL_V6
                        } else {
                            MPLS_EXPLICIT_NULL_V4
                        })
                    } else if rec.no_php {
                        rec.label_in_srgb(nh_srgb)
                    } else {
                        lfib_actions.push(NhlfeAction::pop_to(nh));
                        None
                    }
                } else {
                    // RFC 8660: outgoing label uses RECEIVING next-hop's SRGB!
                    rec.label_in_srgb(nh_srgb)
                };
                if let Some(lbl) = out_lbl {
                    lfib_actions.push(NhlfeAction::swap_to(lbl, nh));
                    ftn_actions.push(NhlfeAction::push_to(vec![lbl], nh));
                }
            }

            if !lfib_actions.is_empty() {
                lfib.insert(LfibEntry::new(
                    in_label,
                    format!("{} (algo {})", rec.prefix, rec.algorithm),
                    MplsProtocol::SrMpls,
                    rec.algorithm,
                    lfib_actions,
                ));
            }
            if !ftn_actions.is_empty() && rec.algorithm == 0 {
                let has_ldp = ftn.entries.iter().any(|e| {
                    e.prefix == rec.prefix && e.color.is_none() && e.protocol == MplsProtocol::Ldp
                });
                if !has_ldp || sr_prefer {
                    ftn.upsert(FtnEntry::default_vrf(
                        rec.prefix,
                        MplsProtocol::SrMpls,
                        None,
                        ftn_actions,
                    ));
                }
            }
        }
    }
}

fn v4_host_prefix(ip: IpAddr) -> Option<IpPrefix> {
    let IpAddr::V4(v4) = ip else { return None };
    Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4)
}

#[allow(clippy::too_many_arguments)]
fn resolved_te_tunnel_down(
    headend: String,
    name: String,
    kind: MplsProtocol,
    destination: IpAddr,
    destination_node: Option<String>,
    color: Option<u32>,
    binding_sid: Option<u32>,
    failure_reason: impl Into<String>,
    autoroute_announce: bool,
) -> ResolvedTeTunnel {
    ResolvedTeTunnel {
        headend,
        name,
        kind,
        destination,
        destination_node,
        color,
        binding_sid,
        active_preference: None,
        path_nodes: Vec::new(),
        sid_stack: Vec::new(),
        total_cost: 0,
        status: TeTunnelStatus::Down,
        failure_reason: Some(failure_reason.into()),
        autoroute_announce,
    }
}

/// Compiles RSVP-TE tunnels, SR-TE policies (explicit & dynamic CSPF), and ODN templates,
/// installing Binding-SID LFIB entries and colored/autoroute FTN entries.
pub fn compute_te_tunnels(
    snapshot: &NetworkSnapshot,
    ted: &mut TrafficEngineeringDb,
    sr_idx: &SrDomainIndex,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) -> Vec<ResolvedTeTunnel> {
    compute_te_tunnels_with_flex_algo(snapshot, ted, None, sr_idx, lfibs, ftns)
}

/// Compiles RSVP-TE tunnels, SR-TE policies (explicit & dynamic CSPF), and ODN templates
/// using optional converged [`FlexAlgoTables`] for explicit `NodeAddress` first-hop resolution.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn compute_te_tunnels_with_flex_algo(
    snapshot: &NetworkSnapshot,
    ted: &mut TrafficEngineeringDb,
    flex_algo: Option<&FlexAlgoTables>,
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
        let rsvp_down = |dest: Option<String>, reason: String| {
            resolved_te_tunnel_down(
                headend.clone(),
                tunnel.name.clone(),
                MplsProtocol::RsvpTe,
                tunnel.destination,
                dest,
                None,
                None,
                reason,
                tunnel.autoroute_announce,
            )
        };
        if !tunnel.enabled {
            resolved.push(rsvp_down(dest_node, "administratively_down".to_string()));
            continue;
        }
        let Some(ref target) = dest_node else {
            resolved.push(rsvp_down(None, "unknown_destination".to_string()));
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
            let mut req = CspfRequest::simple(&headend, target, tunnel.metric_type)
                .with_affinities(
                    &tunnel.affinity_exclude_any,
                    &tunnel.affinity_include_any,
                    &tunnel.affinity_include_all,
                );
            req.bandwidth_kbps = tunnel.bandwidth_kbps.unwrap_or(0);
            req.setup_priority = tunnel.setup_priority;
            req.require_rsvp = true;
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
                        NhlfeAction::pop_to(hop)
                    } else {
                        NhlfeAction::swap_to(hop_labels[i], hop)
                    };
                    lfibs
                        .entry(hop.from.clone())
                        .or_default()
                        .insert(LfibEntry::new(
                            in_lbl,
                            format!("RSVP-TE {} ({headend}->{target})", tunnel.name),
                            MplsProtocol::RsvpTe,
                            0,
                            vec![action],
                        ));
                }
            }

            let sid_stack: Vec<u32> = first_label.into_iter().collect();
            if tunnel.autoroute_announce
                && let Some(first_hop) = path.hops.first()
                && let Some(pfx) = v4_host_prefix(tunnel.destination)
            {
                let action = if sid_stack.is_empty() {
                    NhlfeAction::pop_to(first_hop)
                } else {
                    NhlfeAction::push_to(sid_stack.clone(), first_hop)
                };
                ftns.entry(headend.clone())
                    .or_default()
                    .upsert(FtnEntry::default_vrf(
                        pfx,
                        MplsProtocol::RsvpTe,
                        None,
                        vec![action],
                    ));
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
            resolved.push(rsvp_down(dest_node, last_err));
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
                flex_algo,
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
                let mut req = CspfRequest::simple(hostname, dest_node, tmpl.metric_type)
                    .with_affinities(
                        &tmpl.affinity_exclude_any,
                        &tmpl.affinity_include_any,
                        &tmpl.affinity_include_all,
                    );
                req.max_metric = tmpl.max_metric;
                if let Ok(path) = solve_cspf(ted, &req) {
                    let sids = compress_path_to_sids(&path, sr_idx);
                    if effective_msd.is_some_and(|lim| sids.len() > usize::from(lim)) {
                        continue;
                    }
                    if let Some(first_hop) = path.hops.first()
                        && let Some(pfx) = v4_host_prefix(dest_ip)
                    {
                        ftns.entry(hostname.clone())
                            .or_default()
                            .upsert(FtnEntry::default_vrf(
                                pfx,
                                MplsProtocol::SrTe,
                                Some(tmpl.color),
                                vec![NhlfeAction::push_to(sids.clone(), first_hop)],
                            ));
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
    flex_algo: Option<&FlexAlgoTables>,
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
                // Resolve first egress hop from `segs[0]` (Adj link, Node SPF, or headend LFIB).
                if let Some((egress_iface, next_hop_ip, next_hop_node)) = resolve_explicit_first_hop(
                    headend,
                    segs,
                    &labels,
                    dest_node.as_deref(),
                    ted,
                    flex_algo,
                    sr_idx,
                    lfibs,
                ) {
                    install_sr_policy_bindings(
                        headend,
                        pol,
                        &labels,
                        &egress_iface,
                        next_hop_ip,
                        &next_hop_node,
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
                let mut req = CspfRequest::simple(headend, target, *metric_type).with_affinities(
                    affinity_exclude_any,
                    affinity_include_any,
                    affinity_include_all,
                );
                req.max_metric = *max_metric;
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

    resolved_te_tunnel_down(
        headend.to_string(),
        pol.name.clone(),
        MplsProtocol::SrTe,
        pol.endpoint,
        dest_node,
        Some(pol.color),
        pol.binding_sid,
        "no_feasible_candidate_path",
        pol.autoroute_announce,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_explicit_first_hop(
    headend: &str,
    segs: &[SrExplicitSegment],
    labels: &[u32],
    dest_node: Option<&str>,
    ted: &TrafficEngineeringDb,
    flex_algo: Option<&FlexAlgoTables>,
    sr_idx: &SrDomainIndex,
    lfibs: &BTreeMap<String, MplsLfib>,
) -> Option<(String, Option<IpAddr>, String)> {
    let lookup_lfib_hop = |label: u32| -> Option<(String, Option<IpAddr>, String)> {
        let entry = lfibs.get(headend)?.lookup(label)?;
        for nhlfe in &entry.primary {
            match nhlfe {
                NhlfeAction::Push {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node: Some(nh_node),
                    ..
                }
                | NhlfeAction::Swap {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node: Some(nh_node),
                    ..
                }
                | NhlfeAction::SwapAndPush {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node: Some(nh_node),
                    ..
                }
                | NhlfeAction::PopForward {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node: Some(nh_node),
                    ..
                } => {
                    return Some((egress_iface.clone(), *next_hop_ip, nh_node.clone()));
                }
                _ => {}
            }
        }
        None
    };

    let lookup_node_hop = |target: &str| -> Option<(String, Option<IpAddr>, String)> {
        if let Some(nh) = flex_algo
            .and_then(|fa| fa.lookup(0, headend, target))
            .and_then(|spf| spf.next_hops.first())
        {
            return Some((
                nh.egress_iface.clone(),
                nh.next_hop_ip,
                nh.next_hop_node.clone(),
            ));
        }
        let req = CspfRequest::simple(headend, target, hier_config_ir::TeMetricType::Igp);
        solve_cspf(ted, &req).ok().and_then(|path| {
            path.hops
                .first()
                .map(|h| (h.from_iface.clone(), h.next_hop_ip, h.to.clone()))
        })
    };

    if let Some(first_seg) = segs.first() {
        match first_seg {
            SrExplicitSegment::AdjacencyAddress { address, .. } => {
                if let Some(links) = ted.links_by_node.get(headend)
                    && let Some(link) = links
                        .iter()
                        .find(|l| l.to_ip == Some(*address) || l.from_ip == Some(*address))
                {
                    return Some((link.from_iface.clone(), link.to_ip, link.to.clone()));
                }
            }
            SrExplicitSegment::NodeAddress { address, .. } => {
                if let Some(node) = ted.resolve_node(*address)
                    && let Some(hop) = lookup_node_hop(node)
                {
                    return Some(hop);
                }
            }
            SrExplicitSegment::MplsLabel { label, .. } => {
                if let Some(hop) = lookup_lfib_hop(*label) {
                    return Some(hop);
                }
                if let Some(adj) = sr_idx
                    .adj_sids
                    .values()
                    .find(|a| a.from_node == headend && a.label == *label)
                {
                    return Some((adj.from_iface.clone(), adj.next_hop_ip, adj.to_node.clone()));
                }
            }
        }
    }

    if let Some(&first_lbl) = labels.first()
        && let Some(hop) = lookup_lfib_hop(first_lbl)
    {
        return Some(hop);
    }

    dest_node.and_then(lookup_node_hop)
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
            .insert(LfibEntry::new(
                bsid,
                format!("BSID {} (color {}, {})", pol.name, pol.color, pol.endpoint),
                MplsProtocol::SrTe,
                0,
                vec![push_action.clone()],
            ));
    }
    if let IpAddr::V4(v4) = pol.endpoint
        && let Ok(v4_pfx) = Ipv4Prefix::new(v4, 32)
    {
        let pfx = IpPrefix::V4(v4_pfx);
        let ftn = ftns.entry(headend.to_string()).or_default();
        for color in std::iter::once(Some(pol.color)).chain(pol.autoroute_announce.then_some(None))
        {
            ftn.upsert(FtnEntry::default_vrf(
                pfx,
                MplsProtocol::SrTe,
                color,
                vec![push_action.clone()],
            ));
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
pub(crate) fn test_sr_router(
    name: &str,
    lo_ip: [u8; 4],
    srgb: (u32, u32),
    sid_index: u32,
    explicit_null: bool,
) -> (String, hier_config_ir::NeutralDeviceConfig) {
    use hier_config_ir::{
        IsisInterfaceConfig, IsisProcess, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        SrPrefixSid,
    };
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(name.into());
    let mut proc = IsisProcess::new("CORE");
    proc.sr_mpls_enabled = true;
    proc.srgb = Some(LabelBlock::new(srgb.0, srgb.1));
    cfg.routing_mut().isis_processes.push(proc);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heterogeneous_srgb_uses_next_hop_srgb_per_rfc_8660() {
        // PE1 (SRGB 16000) -> P1 (SRGB 20000) -> PE2 (SRGB 30000, index 4, explicit-null)
        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            test_sr_router("PE1", [10, 0, 0, 1], (16000, 23999), 1, false),
            test_sr_router("P1", [10, 0, 0, 2], (20000, 27999), 2, false),
            test_sr_router("PE2", [10, 0, 0, 4], (30000, 37999), 4, true),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        let mk = |from: &str, to: &str| {
            super::super::cspf::test_ted_link(from, &format!("to-{to}"), to, 10, Some(100))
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

    #[test]
    fn ospf_prefix_sids_populate_sr_domain_index_lfib_and_ftn() {
        use hier_config_ir::{
            MplsConfig, MplsInterfaceConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
            OspfProcess, SrPrefixSid,
        };

        let mk_ospf_sr = |name: &str, lo_ip: [u8; 4], sid_idx: u32| {
            let mut cfg = NeutralConfig::new();
            cfg.system.hostname = Some(name.into());
            let mut ospf = OspfProcess::new("1");
            ospf.sr_mpls_enabled = true;
            ospf.srgb = Some(LabelBlock::new(16000, 23999));
            cfg.routing_mut().ospf_processes.push(ospf);
            *cfg.mpls_mut() = MplsConfig {
                srgb: Some(LabelBlock::new(16000, 23999)),
                ..MplsConfig::default()
            };

            let mut lo = NeutralInterface::new("Loopback0");
            lo.l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(std::net::Ipv4Addr::from(lo_ip), 32).expect("valid /32"));
            lo.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
                ospf_prefix_sids: vec![SrPrefixSid {
                    value: sid_idx,
                    is_absolute: false,
                    algorithm: None,
                    explicit_null: false,
                    no_php: false,
                    n_flag_clear: false,
                    strict_spf: false,
                }],
                ..MplsInterfaceConfig::default()
            }));
            cfg.interfaces.insert("Loopback0".into(), lo);
            (name.to_string(), NeutralDeviceConfig::from_model(cfg))
        };

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            mk_ospf_sr("PE1", [10, 0, 0, 1], 1),
            mk_ospf_sr("P1", [10, 0, 0, 2], 2),
            mk_ospf_sr("PE2", [10, 0, 0, 3], 3),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        let mk = |from: &str, to: &str| {
            super::super::cspf::test_ted_link(from, &format!("to-{to}"), to, 10, Some(100))
        };
        ted.links_by_node
            .insert("PE1".into(), vec![mk("PE1", "P1")]);
        ted.links_by_node
            .insert("P1".into(), vec![mk("P1", "PE1"), mk("P1", "PE2")]);
        ted.links_by_node
            .insert("PE2".into(), vec![mk("PE2", "P1")]);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let sr_idx = SrDomainIndex::build(&snap, &ted);
        assert!(
            sr_idx.node_sid("PE2", 0).is_some(),
            "OSPF Prefix-SID must be collected in SrDomainIndex"
        );

        let mut lfibs = BTreeMap::new();
        let mut ftns = BTreeMap::new();
        compute_sr_mpls_tables(&snap, &sr_idx, &flex, &mut lfibs, &mut ftns);

        let pe1_ftn = ftns
            .get("PE1")
            .and_then(|t| {
                t.lookup(
                    "default",
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3)),
                    None,
                )
            })
            .expect("PE1 FTN for OSPF SR PE2");
        assert!(matches!(
            &pe1_ftn.primary[0],
            NhlfeAction::Push { labels, .. } if labels == &vec![16003]
        ));
        assert!(
            lfibs.get("P1").and_then(|t| t.lookup(16003)).is_some(),
            "P1 LFIB must contain OSPF Prefix-SID 16003"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn explicit_sr_te_policy_resolves_first_hop_from_first_segment_not_first_ted_link() {
        use hier_config_ir::{MplsConfig, SrCandidatePath, SrTePolicy};

        let mut snap = NetworkSnapshot::new();
        let (pe1_name, mut pe1) = test_sr_router("PE1", [10, 0, 0, 1], (16000, 23999), 1, false);
        let mut mpls = MplsConfig::default();
        mpls.sr_segment_lists.insert(
            "VIA_B_ADJ".into(),
            vec![
                SrExplicitSegment::AdjacencyAddress {
                    index: 10,
                    address: IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 2)),
                },
                SrExplicitSegment::NodeAddress {
                    index: 20,
                    address: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 4)),
                },
            ],
        );
        mpls.sr_segment_lists.insert(
            "VIA_B_NODE".into(),
            vec![SrExplicitSegment::NodeAddress {
                index: 10,
                address: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3)),
            }],
        );
        mpls.sr_policies.push(SrTePolicy {
            name: "POL_ADJ".into(),
            color: 100,
            endpoint: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 4)),
            binding_sid: Some(29001),
            autoroute_announce: false,
            candidate_paths: vec![SrCandidatePath {
                preference: 200,
                kind: SrCandidatePathKind::Explicit {
                    segment_list: "VIA_B_ADJ".into(),
                    weight: 1,
                },
            }],
        });
        mpls.sr_policies.push(SrTePolicy {
            name: "POL_NODE".into(),
            color: 200,
            endpoint: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3)),
            binding_sid: None,
            autoroute_announce: false,
            candidate_paths: vec![SrCandidatePath {
                preference: 200,
                kind: SrCandidatePathKind::Explicit {
                    segment_list: "VIA_B_NODE".into(),
                    weight: 1,
                },
            }],
        });
        *pe1.neutral.mpls_mut() = mpls;

        snap.insert_devices([
            (pe1_name, pe1),
            test_sr_router("A", [10, 0, 0, 2], (16000, 23999), 2, false),
            test_sr_router("B", [10, 0, 0, 3], (16000, 23999), 3, false),
            test_sr_router("PE2", [10, 0, 0, 4], (16000, 23999), 4, false),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        ted.ip_to_node.insert(
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            "PE1".into(),
        );
        ted.ip_to_node
            .insert(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)), "A".into());
        ted.ip_to_node
            .insert(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3)), "B".into());
        ted.ip_to_node.insert(
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 4)),
            "PE2".into(),
        );

        let mut pe1_to_a = super::super::cspf::test_ted_link("PE1", "to-A", "A", 10, Some(100));
        pe1_to_a.to_ip = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 1, 2)));
        let mut pe1_to_b = super::super::cspf::test_ted_link("PE1", "to-B", "B", 10, Some(100));
        pe1_to_b.to_ip = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 2)));
        // Put `to-A` FIRST so the buggy `.first()` picks `to-A` instead of `to-B`!
        ted.links_by_node
            .insert("PE1".into(), vec![pe1_to_a, pe1_to_b]);
        ted.links_by_node.insert(
            "A".into(),
            vec![
                super::super::cspf::test_ted_link("A", "to-PE1", "PE1", 10, Some(100)),
                super::super::cspf::test_ted_link("A", "to-PE2", "PE2", 10, Some(100)),
            ],
        );
        ted.links_by_node.insert(
            "B".into(),
            vec![
                super::super::cspf::test_ted_link("B", "to-PE1", "PE1", 10, Some(100)),
                super::super::cspf::test_ted_link("B", "to-PE2", "PE2", 10, Some(100)),
            ],
        );
        ted.links_by_node.insert(
            "PE2".into(),
            vec![
                super::super::cspf::test_ted_link("PE2", "to-A", "A", 10, Some(100)),
                super::super::cspf::test_ted_link("PE2", "to-B", "B", 10, Some(100)),
            ],
        );

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let sr_idx = SrDomainIndex::build(&snap, &ted);
        let mut lfibs = BTreeMap::new();
        let mut ftns = BTreeMap::new();
        compute_sr_mpls_tables(&snap, &sr_idx, &flex, &mut lfibs, &mut ftns);
        let _tunnels = compute_te_tunnels(&snap, &mut ted, &sr_idx, &mut lfibs, &mut ftns);

        // Both POL_ADJ (color 100) and POL_NODE (color 200) MUST exit via `to-B` -> `B`, NOT `to-A`!
        let ftn_adj = ftns
            .get("PE1")
            .unwrap()
            .lookup(
                "default",
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 4)),
                Some(100),
            )
            .expect("POL_ADJ FTN");
        assert_eq!(ftn_adj.primary[0].egress_iface(), Some("to-B"));
        assert_eq!(ftn_adj.primary[0].next_hop_node(), Some("B"));

        let ftn_node = ftns
            .get("PE1")
            .unwrap()
            .lookup(
                "default",
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 3)),
                Some(200),
            )
            .expect("POL_NODE FTN");
        assert_eq!(ftn_node.primary[0].egress_iface(), Some("to-B"));
        assert_eq!(ftn_node.primary[0].next_hop_node(), Some("B"));
    }
}
