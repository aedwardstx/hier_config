//! Pure-Rust bidirectional ECMP flow overlay, MPLS/`SRv6`/NAT/MTU/`CoPP` badge view models,
//! and transit-cone unfolding helpers for [`VisualGraph`].

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::builder::extract_site_pod;
use crate::model::{GraphOptions, NodeKind, VisualGraph, VisualNode};

/// Prefix used inside [`GraphOptions::expand_cohort`] to pop open specific transit-cone
/// devices while keeping the rest of a symmetry-folded or auto-folded topology compressed.
pub const TRANSIT_EXPAND_PREFIX: &str = "transit:";

/// Direction of a rendered packet-flow segment on the topology canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    /// Forward initiator-to-destination path (rendered as solid animated splines).
    Forward,
    /// Return destination-to-initiator path (rendered as dashed cyan/rose splines).
    Return,
}

/// Visual disposition bucket for coloring flow segments and drop markers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowSegmentDisposition {
    /// Accepted / delivered (`#34d399` forward, `#22d3ee` symmetric return).
    Accepted,
    /// Denied by ACL, zone policy, `CoPP`, or null/blackhole route (`#f87171` / `#fb7185`).
    Dropped,
    /// Routing loop, TTL exceeded, MTU exceeded, or broken MPLS LSP (`#f59e0b`).
    LoopOrMtu,
    /// Encapsulated overlay segment (MPLS, `SRv6`, VXLAN, `IPsec`/GRE; `#c084fc`).
    Overlay,
}

/// Semantic category of an inline transformation or drop badge on a hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowBadgeKind {
    /// Ingress MPLS label push (`PUSH [16004, 24055]`).
    MplsPush,
    /// Transit MPLS LFIB label swap (`SWAP 16004→16009`).
    MplsSwap,
    /// Penultimate/egress MPLS label pop (`POP` / `POP PHP`).
    MplsPop,
    /// Incomplete LDP/SR-MPLS LSP (`LSP BROKEN`).
    MplsLspBroken,
    /// Transit P-router label switch bypassing inner L3 IP ACLs (`MPLS-BYPASSED`).
    MplsAclBypassed,
    /// `SRv6` `uSID` / `End.DT4` / `End.DT6` segment action (`uSID ...`).
    Srv6Sid,
    /// VXLAN / EVPN encapsulation (`VXLAN VNI ...`).
    VxlanVni,
    /// Same-family SNAT / DNAT rewrite (`SNAT` / `DNAT`).
    NatTranslate,
    /// Cross-family IPv6 ↔ IPv4 stateful NAT64 / `NPTv6` translation (`NAT64`).
    Nat64Translate,
    /// Frame + encap overhead exceeded link/MPLS MTU (`MTU Drop ...`).
    MtuDrop,
    /// Transit or interface ACL / firewall policy drop (`ACL Drop ...`).
    AclDrop,
    /// Local-delivery control-plane / `lo0` receive policy drop (`COPP-DROP`).
    CoppDrop,
}

/// Wire-compatible per-hop trace input for [`build_flow_overlay_model`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowHopInput {
    /// Device hostname for this hop.
    pub node: String,
    /// Optional VRF name.
    #[serde(default)]
    pub vrf: Option<String>,
    /// Optional ingress interface.
    #[serde(default)]
    pub ingress_interface: Option<String>,
    /// Optional egress interface.
    #[serde(default)]
    pub egress_interface: Option<String>,
    /// Optional matched FIB prefix.
    #[serde(default)]
    pub matched_prefix: Option<String>,
    /// Optional route protocol (`bgp`, `ospf`, `isis`, `lfib`, etc.).
    #[serde(default)]
    pub route_protocol: Option<String>,
    /// Optional matched ACL or firewall policy name.
    #[serde(default)]
    pub acl_name: Option<String>,
    /// Optional matched ACL sequence or CLI rule text.
    #[serde(default)]
    pub acl_line: Option<String>,
    /// Optional structured security verdict (`PERMIT`, `DENY`, `MPLS_BYPASSED`, `COPP_DROP`, `FILTER_SKIPPED`).
    #[serde(default)]
    pub security_verdict: Option<String>,
    /// Optional pre-NAT address/tuple summary.
    #[serde(default)]
    pub nat_pre: Option<String>,
    /// Optional post-NAT address/tuple summary.
    #[serde(default)]
    pub nat_post: Option<String>,
    /// Optional generic tunnel/encapsulation description.
    #[serde(default)]
    pub encap: Option<String>,
    /// Optional VXLAN VNI.
    #[serde(default)]
    pub vni: Option<u32>,
    /// Active MPLS label stack (outermost first).
    #[serde(default)]
    pub mpls_labels: Vec<u32>,
    /// Optional MPLS LFIB operation (`PUSH [...]`, `SWAP ...`, `POP PHP`, `MPLS_LSP_BROKEN`).
    #[serde(default)]
    pub mpls_action: Option<String>,
    /// Active `SRv6` SID / `uSID` stack.
    #[serde(default)]
    pub srv6_sids: Vec<String>,
    /// Optional `SRv6` endpoint behavior (`End.DT4`, `End.DT6`, `H.Encaps.Red`).
    #[serde(default)]
    pub srv6_action: Option<String>,
    /// Whether wire packet size cleared interface/MPLS/tunnel MTU.
    #[serde(default)]
    pub mtu_ok: Option<bool>,
    /// Effective wire packet size including MPLS/VXLAN/`SRv6`/`IPsec` overhead.
    #[serde(default)]
    pub wire_packet_bytes: Option<u32>,
    /// Effective link/MPLS/tunnel MTU at this hop.
    #[serde(default)]
    pub effective_mtu: Option<u32>,
    /// Terminal or per-hop disposition token.
    #[serde(default)]
    pub disposition: Option<String>,
}

/// One ECMP branch (forward or return) inside [`FlowOverlayInput`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowBranchInput {
    /// Branch terminal disposition (`ACCEPTED`, `DENIED_IN`, `MTU_EXCEEDED`, `MPLS_LSP_BROKEN`, etc.).
    #[serde(default)]
    pub disposition: Option<String>,
    /// Ordered hops along this ECMP branch.
    #[serde(default)]
    pub hops: Vec<FlowHopInput>,
}

/// Complete bidirectional trace payload projected onto a [`VisualGraph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowOverlayInput {
    /// Forward ECMP branches (`src -> dst`).
    #[serde(default)]
    pub forward_traces: Vec<FlowBranchInput>,
    /// Optional return ECMP branches (`dst -> src`).
    #[serde(default)]
    pub return_traces: Vec<FlowBranchInput>,
    /// Optional explicit asymmetric-return flag from the analyzer.
    #[serde(default)]
    pub asymmetric_return: Option<bool>,
}

/// Projected segment between two visible [`VisualNode`] anchors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSegmentView {
    /// Forward (`solid`) vs. Return (`dashed`).
    pub direction: FlowDirection,
    /// Zero-based ECMP branch index.
    pub branch_index: usize,
    /// Zero-based hop index within the branch.
    pub hop_index: usize,
    /// Visible source [`VisualNode::id`].
    pub from_visual_id: String,
    /// Visible target [`VisualNode::id`].
    pub to_visual_id: String,
    /// `true` if either endpoint is currently a folded `×N` cohort node.
    pub touches_folded_cohort: bool,
    /// Visual color/disposition class.
    pub disposition: FlowSegmentDisposition,
    /// `true` when this is a return segment traversing an asymmetric return path.
    pub is_asymmetric: bool,
    /// Optional encapsulation pill label (`MPLS [...]`, `VXLAN VNI ...`, `uSID ...`).
    pub encap_label: Option<String>,
}

/// Inline transformation, bypass, or drop pill anchored to a visible node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowInlineBadge {
    /// Forward or Return pass where this badge occurred.
    pub direction: FlowDirection,
    /// Zero-based ECMP branch index.
    pub branch_index: usize,
    /// Zero-based hop index.
    pub hop_index: usize,
    /// Underlying device hostname.
    pub device: String,
    /// Visible [`VisualNode::id`] (either the device itself or its enclosing cohort).
    pub visual_node_id: String,
    /// Semantic badge kind.
    pub kind: FlowBadgeKind,
    /// Concise human-readable badge text rendered on canvas and hop cards.
    pub label: String,
}

/// Terminal drop, loop, MTU, or broken-LSP marker anchored on the dropping hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDropView {
    /// Forward or Return pass where the drop occurred.
    pub direction: FlowDirection,
    /// Zero-based ECMP branch index.
    pub branch_index: usize,
    /// Zero-based hop index.
    pub hop_index: usize,
    /// Dropping device hostname.
    pub device: String,
    /// Visible [`VisualNode::id`].
    pub visual_node_id: String,
    /// Disposition bucket (`Dropped` or `LoopOrMtu`).
    pub disposition: FlowSegmentDisposition,
    /// Concise drop reason (ACL rule, `CoPP` filter, MTU overrun, or disposition).
    pub reason: String,
}

/// Complete bidirectional flow overlay view model projected onto a [`VisualGraph`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowOverlayModel {
    /// Solid forward ECMP segments.
    pub forward_segments: Vec<FlowSegmentView>,
    /// Dashed cyan/rose return ECMP segments.
    pub return_segments: Vec<FlowSegmentView>,
    /// Inline MPLS, `SRv6`, NAT/NAT64, VXLAN, bypass, and MTU/ACL/`CoPP` badges.
    pub inline_badges: Vec<FlowInlineBadge>,
    /// Terminal drop/loop markers.
    pub drop_markers: Vec<FlowDropView>,
    /// `true` when return traffic traverses devices outside the forward transit set or hits an asymmetric drop.
    pub asymmetric_return: bool,
    /// Sorted return-only devices responsible for path asymmetry.
    pub asymmetric_devices: Vec<String>,
    /// Sorted union of all forward and return transit device hostnames.
    pub transit_devices: Vec<String>,
    /// `true` when at least one transit hop currently resolves to a folded `×N` cohort card.
    pub has_folded_transit: bool,
    /// Exact anchored `node_regex` (`^(dev1|dev2|...)$`) for 1-click `Isolate Path`.
    pub isolate_node_regex: String,
}

fn classify_disposition(raw: Option<&str>) -> FlowSegmentDisposition {
    let lower = raw.unwrap_or("accepted").to_ascii_lowercase();
    if ["loop", "ttl", "mtu", "lsp_broken", "mplslspbroken"]
        .iter()
        .any(|pat| lower.contains(pat))
    {
        return FlowSegmentDisposition::LoopOrMtu;
    }
    if [
        "deny",
        "denied",
        "drop",
        "no_route",
        "null",
        "blackhole",
        "unreach",
        "block",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
    {
        return FlowSegmentDisposition::Dropped;
    }
    FlowSegmentDisposition::Accepted
}

struct AnchorIndex<'a> {
    nodes_by_id: HashMap<&'a str, &'a VisualNode>,
    cohorts_by_member: HashMap<&'a str, &'a VisualNode>,
    cohorts_by_site: HashMap<&'a str, &'a VisualNode>,
}

impl<'a> AnchorIndex<'a> {
    fn build(graph: &'a VisualGraph) -> Self {
        let mut nodes_by_id = HashMap::with_capacity(graph.nodes.len());
        let mut cohorts_by_member = HashMap::new();
        let mut cohorts_by_site = HashMap::new();
        for node in &graph.nodes {
            nodes_by_id.insert(node.id.as_str(), node);
            if node.kind == NodeKind::FoldedCohort {
                for member in &node.folded_members {
                    cohorts_by_member.entry(member.as_str()).or_insert(node);
                }
                if let Some(site) = node.metadata.get("site") {
                    cohorts_by_site.entry(site.as_str()).or_insert(node);
                }
                if let Some(ms) = node.metadata.get("member_sites") {
                    for site in ms.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        cohorts_by_site.entry(site).or_insert(node);
                    }
                }
            }
        }
        Self {
            nodes_by_id,
            cohorts_by_member,
            cohorts_by_site,
        }
    }

    fn resolve(&self, device: &str) -> Option<(&'a VisualNode, bool)> {
        if let Some(&direct) = self.nodes_by_id.get(device) {
            return Some((direct, direct.kind == NodeKind::FoldedCohort));
        }
        if let Some(&cohort) = self.cohorts_by_member.get(device) {
            return Some((cohort, true));
        }
        if let Some(site_pod) = extract_site_pod(device)
            && let Some(&cohort) = self.cohorts_by_site.get(site_pod.as_str())
        {
            return Some((cohort, true));
        }
        if let Some((prefix, _)) = device.split_once('-')
            && let Some(&cohort) = self.cohorts_by_site.get(prefix)
        {
            return Some((cohort, true));
        }
        None
    }
}

fn encap_summary(hop: &FlowHopInput) -> Option<String> {
    if let Some(act) = hop
        .mpls_action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(act.to_string());
    }
    if !hop.mpls_labels.is_empty() {
        let joined = hop
            .mpls_labels
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("/");
        return Some(format!("MPLS [{joined}]"));
    }
    if let Some(sid) = hop.srv6_sids.first() {
        return Some(format!("uSID {sid}"));
    }
    if let Some(vni) = hop.vni {
        return Some(format!("VXLAN VNI {vni}"));
    }
    hop.encap
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn collect_mpls_badges(hop: &FlowHopInput, out: &mut Vec<(FlowBadgeKind, String)>) {
    let mut emitted_broken = false;
    if let Some(act) = hop
        .mpls_action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let upper = act.to_ascii_uppercase();
        if upper.contains("BROKEN") || upper.contains("UNLABELED") {
            emitted_broken = true;
            out.push((FlowBadgeKind::MplsLspBroken, act.to_string()));
        } else if upper.starts_with("PUSH") {
            out.push((FlowBadgeKind::MplsPush, act.to_string()));
        } else if upper.starts_with("SWAP") {
            out.push((FlowBadgeKind::MplsSwap, act.replace("->", "→")));
        } else if upper.starts_with("POP") || upper.contains("PHP") {
            out.push((FlowBadgeKind::MplsPop, act.to_string()));
        }
    } else if !hop.mpls_labels.is_empty() {
        let stack = hop
            .mpls_labels
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push((FlowBadgeKind::MplsPush, format!("MPLS [{stack}]")));
    }
    if !emitted_broken
        && hop
            .disposition
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains("lsp_broken"))
    {
        out.push((FlowBadgeKind::MplsLspBroken, "MPLS LSP Broken".to_string()));
    }
}

fn collect_encap_nat_and_security_badges(
    hop: &FlowHopInput,
    out: &mut Vec<(FlowBadgeKind, String)>,
) {
    if let Some(sid) = hop.srv6_sids.first() {
        let label = match hop.srv6_action.as_deref().filter(|s| !s.is_empty()) {
            Some(act) => format!("{act} uSID {sid}"),
            None => format!("uSID {sid}"),
        };
        out.push((FlowBadgeKind::Srv6Sid, label));
    }
    if let Some(vni) = hop.vni {
        out.push((FlowBadgeKind::VxlanVni, format!("VXLAN VNI {vni}")));
    }
    if let (Some(pre), Some(post)) = (
        hop.nat_pre.as_deref().filter(|s| !s.is_empty()),
        hop.nat_post.as_deref().filter(|s| !s.is_empty()),
    ) {
        if pre.contains(':') == post.contains(':') {
            out.push((FlowBadgeKind::NatTranslate, format!("NAT {pre} → {post}")));
        } else {
            out.push((
                FlowBadgeKind::Nat64Translate,
                format!("NAT64 {pre} → {post}"),
            ));
        }
    }
    if hop.mtu_ok == Some(false)
        || hop
            .disposition
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains("mtu"))
    {
        let label = match (hop.wire_packet_bytes, hop.effective_mtu) {
            (Some(pkt), Some(mtu)) => format!("MTU Drop {pkt}B > {mtu}B"),
            _ => "MTU Drop".to_string(),
        };
        out.push((FlowBadgeKind::MtuDrop, label));
    }
    if let Some(sec) = hop.security_verdict.as_deref() {
        let upper = sec.to_ascii_uppercase();
        let acl = hop.acl_name.as_deref().unwrap_or("ACL");
        if upper.contains("MPLS_BYPASSED") || upper.contains("MPLS-BYPASSED") {
            out.push((FlowBadgeKind::MplsAclBypassed, "MPLS-BYPASSED".to_string()));
        } else if upper.contains("COPP") {
            out.push((FlowBadgeKind::CoppDrop, format!("COPP-DROP ({acl})")));
        } else if upper == "DENY" || upper == "DENIED" {
            out.push((FlowBadgeKind::AclDrop, format!("ACL Drop ({acl})")));
        }
    }
}

fn push_hop_badges(
    badges: &mut Vec<FlowInlineBadge>,
    direction: FlowDirection,
    branch_index: usize,
    hop_index: usize,
    visual_node_id: &str,
    hop: &FlowHopInput,
) {
    let mut pairs = Vec::new();
    collect_mpls_badges(hop, &mut pairs);
    collect_encap_nat_and_security_badges(hop, &mut pairs);
    for (kind, label) in pairs {
        badges.push(FlowInlineBadge {
            direction,
            branch_index,
            hop_index,
            device: hop.node.clone(),
            visual_node_id: visual_node_id.to_string(),
            kind,
            label,
        });
    }
}

fn collect_branch_devices(branches: &[FlowBranchInput]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for br in branches {
        for h in &br.hops {
            if !h.node.is_empty() {
                set.insert(h.node.clone());
            }
        }
    }
    set
}

#[allow(clippy::too_many_arguments)]
fn project_branches(
    direction: FlowDirection,
    branches: &[FlowBranchInput],
    asymmetric_return: bool,
    anchors: &AnchorIndex<'_>,
    segments: &mut Vec<FlowSegmentView>,
    inline_badges: &mut Vec<FlowInlineBadge>,
    drop_markers: &mut Vec<FlowDropView>,
    has_folded_transit: &mut bool,
) {
    for (b_idx, branch) in branches.iter().enumerate() {
        let branch_disp = classify_disposition(branch.disposition.as_deref());
        for (h_idx, hop) in branch.hops.iter().enumerate() {
            let Some((anchor, folded)) = anchors.resolve(&hop.node) else {
                continue;
            };
            *has_folded_transit |= folded;
            push_hop_badges(inline_badges, direction, b_idx, h_idx, &anchor.id, hop);

            if let Some(next_hop) = branch.hops.get(h_idx + 1)
                && let Some((next_anchor, next_folded)) = anchors.resolve(&next_hop.node)
            {
                *has_folded_transit |= next_folded;
                let encap = encap_summary(hop);
                let seg_disp = if encap.is_some() && branch_disp == FlowSegmentDisposition::Accepted
                {
                    FlowSegmentDisposition::Overlay
                } else {
                    branch_disp
                };
                segments.push(FlowSegmentView {
                    direction,
                    branch_index: b_idx,
                    hop_index: h_idx,
                    from_visual_id: anchor.id.clone(),
                    to_visual_id: next_anchor.id.clone(),
                    touches_folded_cohort: folded || next_folded,
                    disposition: seg_disp,
                    is_asymmetric: direction == FlowDirection::Return && asymmetric_return,
                    encap_label: encap,
                });
            } else if matches!(
                branch_disp,
                FlowSegmentDisposition::Dropped | FlowSegmentDisposition::LoopOrMtu
            ) {
                let reason = hop
                    .acl_line
                    .clone()
                    .or_else(|| hop.acl_name.clone())
                    .or_else(|| hop.disposition.clone())
                    .or_else(|| branch.disposition.clone())
                    .unwrap_or_else(|| "dropped".to_string());
                drop_markers.push(FlowDropView {
                    direction,
                    branch_index: b_idx,
                    hop_index: h_idx,
                    device: hop.node.clone(),
                    visual_node_id: anchor.id.clone(),
                    disposition: branch_disp,
                    reason,
                });
            }
        }
    }
}

/// Projects forward and return ECMP traces onto `graph`, computing asymmetric return flags,
/// inline MPLS/`SRv6`/NAT64/MTU/`CoPP` badges, folded-cohort flags, and the `Isolate Path` regex.
#[must_use]
pub fn build_flow_overlay_model(input: &FlowOverlayInput, graph: &VisualGraph) -> FlowOverlayModel {
    let forward_devices = collect_branch_devices(&input.forward_traces);
    let return_devices = collect_branch_devices(&input.return_traces);

    let asymmetric_devices: Vec<String> = return_devices
        .difference(&forward_devices)
        .cloned()
        .collect();
    let has_asym_disp = input.return_traces.iter().any(|b| {
        b.disposition
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains("asymmetric"))
    });
    let asymmetric_return =
        input.asymmetric_return.unwrap_or(false) || !asymmetric_devices.is_empty() || has_asym_disp;

    let mut forward_segments = Vec::new();
    let mut return_segments = Vec::new();
    let mut inline_badges = Vec::new();
    let mut drop_markers = Vec::new();
    let mut has_folded_transit = false;

    let anchors = AnchorIndex::build(graph);

    project_branches(
        FlowDirection::Forward,
        &input.forward_traces,
        asymmetric_return,
        &anchors,
        &mut forward_segments,
        &mut inline_badges,
        &mut drop_markers,
        &mut has_folded_transit,
    );
    project_branches(
        FlowDirection::Return,
        &input.return_traces,
        asymmetric_return,
        &anchors,
        &mut return_segments,
        &mut inline_badges,
        &mut drop_markers,
        &mut has_folded_transit,
    );

    let transit_devices: Vec<String> = forward_devices.union(&return_devices).cloned().collect();
    let isolate_node_regex = build_isolate_path_regex(&transit_devices);

    FlowOverlayModel {
        forward_segments,
        return_segments,
        inline_badges,
        drop_markers,
        asymmetric_return,
        asymmetric_devices,
        transit_devices,
        has_folded_transit,
        isolate_node_regex,
    }
}

fn escape_regex_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        if matches!(
            ch,
            '.' | '*' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Builds an exact anchored regex (`^(dev1|dev2|...)$`) matching `transit_devices`.
#[must_use]
pub fn build_isolate_path_regex(transit_devices: &[String]) -> String {
    let escaped: Vec<String> = transit_devices
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(escape_regex_literal)
        .collect();
    if escaped.is_empty() {
        String::new()
    } else {
        format!("^({})$", escaped.join("|"))
    }
}

/// Returns updated [`GraphOptions`] that unfold ONLY `transit_devices` out of their
/// cohorts (`expand_cohort = Some("transit:...")`) while keeping the rest of the fleet folded.
#[must_use]
pub fn unfold_transit_cone_options(
    base: &GraphOptions,
    transit_devices: &[String],
) -> GraphOptions {
    let cleaned: Vec<&str> = transit_devices
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut next = base.clone();
    if !cleaned.is_empty() {
        next.expand_cohort = Some(format!("{TRANSIT_EXPAND_PREFIX}{}", cleaned.join(",")));
    }
    next
}

/// Returns updated [`GraphOptions`] spotlighting strictly `transit_devices` with zero folding (`Isolate Path`).
#[must_use]
pub fn isolate_transit_cone_options(
    base: &GraphOptions,
    transit_devices: &[String],
) -> GraphOptions {
    let regex = build_isolate_path_regex(transit_devices);
    let mut next = base.clone();
    next.fold_symmetry = false;
    next.expand_all = false;
    next.expand_cohort = None;
    next.node_regex = (!regex.is_empty()).then_some(regex);
    next
}

pub(crate) fn parse_transit_pinned_devices(expand_cohort: Option<&str>) -> BTreeSet<String> {
    let Some(raw) = expand_cohort.map(str::trim) else {
        return BTreeSet::new();
    };
    let Some(rest) = raw.strip_prefix(TRANSIT_EXPAND_PREFIX) else {
        return BTreeSet::new();
    };
    rest.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}
