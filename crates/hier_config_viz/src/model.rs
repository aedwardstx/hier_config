//! Pure-Rust `VisualGraph` scene IR types and options.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Errors returned while constructing a [`VisualGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VizError {
    /// Unknown semantic lens name.
    UnknownLens(String),
    /// Unknown grouping mode name.
    UnknownGroupBy(String),
    /// Unknown layout mode name.
    UnknownLayoutMode(String),
    /// Underlying network hydration or question execution failed.
    SnapshotError(String),
}

impl fmt::Display for VizError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownLens(name) => write!(f, "unknown visualization lens '{name}'"),
            Self::UnknownGroupBy(name) => write!(f, "unknown topology group_by mode '{name}'"),
            Self::UnknownLayoutMode(name) => write!(f, "unknown topology layout mode '{name}'"),
            Self::SnapshotError(msg) => write!(f, "snapshot visualization error: {msg}"),
        }
    }
}

impl std::error::Error for VizError {}

macro_rules! impl_viz_enum {
    (
        $ty:ident, err: $err_variant:ident,
        all: [$($all_var:ident),+ $(,)?],
        variants: [
            $( $var:ident => ($slug:literal, $label:literal, $($pat:literal)|+) ),+ $(,)?
        ]
    ) => {
        impl $ty {
            /// All canonical variants in UI order.
            pub const ALL: [Self; 0 $(+ { let _ = Self::$all_var; 1 })+] = [$(Self::$all_var),+];

            /// Short machine-readable slug matching serde serialization.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $slug,)+ }
            }

            /// Human-readable display label for UI controls.
            pub const fn label(self) -> &'static str {
                match self { $(Self::$var => $label,)+ }
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $ty {
            type Err = VizError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $($($pat)|+ => Ok(Self::$var),)+
                    other => Err(VizError::$err_variant(other.to_string())),
                }
            }
        }
    };
}

/// One of the seven semantic visualization lenses supported by `hier_config_viz`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Lens {
    /// Layer 1 physical wiring and interface inventory.
    L1Interfaces,
    /// Layer 2 switching, VLANs, MLAG peer-links, and per-VLAN STP roles.
    L2Stp,
    /// Layer 3 IP adjacencies plus BGP, OSPF, and IS-IS control-plane sessions.
    #[default]
    L3Routing,
    /// VRF segmentation, EVPN/VXLAN overlays, tunnels, SD-WAN, and multicast.
    VrfEvpnMulticast,
    /// Firewall zones, ACLs, NAT rules, `IPsec` tunnels, and VIP load balancers.
    SecurityNat,
    /// Epistemic trust heatmap (`Proven` / `Conditional` / `Unverifiable`) from the Unknowns Ledger.
    EpistemicTrust,
    /// Segmentation compliance: policy-enforcement points vs transit devices, overlaid with
    /// PCI DSS scope tiers, Purdue levels, and leak paths via
    /// [`apply_compliance_overlay`](crate::apply_compliance_overlay).
    Compliance,
}

impl_viz_enum! {
    Lens, err: UnknownLens,
    all: [L1Interfaces, L2Stp, L3Routing, VrfEvpnMulticast, SecurityNat, EpistemicTrust, Compliance],
    variants: [
        L1Interfaces => ("l1_interfaces", "L1 / Interfaces", "l1" | "l1_interfaces" | "interfaces"),
        L2Stp => ("l2_stp", "L2 / STP", "l2" | "l2_stp" | "stp"),
        L3Routing => ("l3_routing", "L3 / BGP & IGP", "l3" | "l3_routing" | "routing" | "bgp"),
        VrfEvpnMulticast => ("vrf_evpn_multicast", "VRF / EVPN / Multicast", "vrf" | "evpn" | "multicast" | "vrf_evpn_multicast"),
        SecurityNat => ("security_nat", "Security / NAT", "security" | "nat" | "security_nat" | "firewall"),
        EpistemicTrust => ("epistemic_trust", "Epistemic Trust", "epistemic" | "trust" | "unknowns" | "epistemic_trust"),
        Compliance => ("compliance", "Compliance / Segmentation", "compliance" | "segmentation" | "pci" | "purdue"),
    ]
}

/// Swimlane grouping strategy for organizing nodes on the topology canvas.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    /// Group devices by inferred architectural network layer (default).
    #[default]
    ArchitecturalLayer,
    /// Group devices by inferred site / pod prefix.
    SitePod,
    /// Group devices by primary BGP Autonomous System Number (`AS 65000`, ..., `No BGP`).
    BgpAsn,
    /// Group devices by MLAG / vPC / VSX redundancy domain (`MLAG: ...`, `vPC Domain ...`, `Standalone`).
    MlagVpc,
    /// Group devices by connected L2 switching / STP / shared-VLAN broadcast domain.
    L2Domain,
    /// Group devices by primary configured VRF (`VRF ...`, `Default / Global VRF`).
    Vrf,
    /// Legacy combined BGP AS / VRF grouping (kept for backward compatibility).
    BgpAsVrf,
    /// Group devices by graph connected component (separates islands cleanly).
    ConnectedComponent,
}

impl_viz_enum! {
    GroupBy, err: UnknownGroupBy,
    all: [ArchitecturalLayer, SitePod, BgpAsn, MlagVpc, L2Domain, Vrf, ConnectedComponent],
    variants: [
        ArchitecturalLayer => ("architectural_layer", "Architectural Layer", "" | "layer" | "tier" | "architectural_layer"),
        SitePod => ("site_pod", "Site / Pod", "site" | "pod" | "site_pod"),
        BgpAsn => ("bgp_asn", "BGP AS", "bgp" | "as" | "asn" | "bgp_as" | "bgp_asn"),
        MlagVpc => ("mlag_vpc", "MLAG / vPC", "mlag" | "vpc" | "vsx" | "mlag_vpc"),
        L2Domain => ("l2_domain", "L2 Domain", "l2" | "vlan" | "stp" | "l2_domain"),
        Vrf => ("vrf", "VRF", "vrf"),
        BgpAsVrf => ("bgp_as_vrf", "BGP AS / VRF", "bgp_as_vrf"),
        ConnectedComponent => ("connected_component", "Connected Component", "component" | "island" | "connected_component"),
    ]
}

/// Node-count threshold above which automatic layout selection switches from
/// [`LayoutMode::Hierarchical`] to [`LayoutMode::OrganicClustered`].
pub const ORGANIC_LAYOUT_AUTO_THRESHOLD: usize = 30;

/// Spatial layout engine used to position nodes and route edges on the topology canvas.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LayoutMode {
    /// Two-level compound force-directed layout (`fCoSE`-style) with convex cluster hulls,
    /// compact circular role glyphs, and curved cubic-Bézier highway edge bundling.
    /// Automatically engaged by default for topologies with `> 30` nodes.
    OrganicClustered,
    /// Classic top-down architectural tier lanes (Sugiyama crossing minimization).
    #[default]
    Hierarchical,
    /// Concentric radial hub-and-spoke layout radiating core -> distribution -> access pods.
    RadialHubSpoke,
}

impl_viz_enum! {
    LayoutMode, err: UnknownLayoutMode,
    all: [OrganicClustered, Hierarchical, RadialHubSpoke],
    variants: [
        OrganicClustered => ("organic_clustered", "Organic Force", "organic" | "force" | "clustered" | "organic_clustered" | "fcose"),
        Hierarchical => ("hierarchical", "Hierarchical", "hierarchical" | "tiers" | "sugiyama" | "layered"),
        RadialHubSpoke => ("radial_hub_spoke", "Radial Hub-Spoke", "radial" | "hub_spoke" | "radial_hub_spoke"),
    ]
}

impl LayoutMode {
    /// Returns `true` when this mode uses compact circular glyphs, convex cluster hulls,
    /// and curved gateway-bundled splines.
    pub const fn is_organic(self) -> bool {
        matches!(self, Self::OrganicClustered | Self::RadialHubSpoke)
    }

    /// Resolves an optional user override into a concrete [`LayoutMode`] for `node_count` nodes.
    pub const fn resolve(explicit: Option<Self>, node_count: usize) -> Self {
        match explicit {
            Some(mode) => mode,
            None if node_count > ORGANIC_LAYOUT_AUTO_THRESHOLD => Self::OrganicClustered,
            None => Self::Hierarchical,
        }
    }
}

/// Visual classification of a node in a [`VisualGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// Standard network device (router, switch, firewall, load balancer).
    Device,
    /// Symmetry-folded cohort representing `folded_count` structurally isomorphic devices/sites.
    FoldedCohort,
    /// End-host endpoint (`HostEndpoint`).
    Host,
    /// Load-balancer virtual server (VIP).
    VirtualServer,
    /// Multipoint shared L2/L3 broadcast segment or stretched-VLAN bus (`k >= 3` participants).
    SharedSegment,
}

/// Semantic health/operational status of a [`VisualEdge`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EdgeStatus {
    /// Active / compatible adjacency.
    #[default]
    Up,
    /// Degraded, warning, or partial compatibility.
    Degraded,
    /// Blocked (e.g., STP alternate/blocking port or deny policy).
    Blocked,
    /// Down or incompatible session.
    Down,
    /// Unknown or unverified status.
    Unknown,
}

impl EdgeStatus {
    /// Hex stroke color used by SVG and DOT exporters.
    pub const fn color_hex(self) -> &'static str {
        match self {
            Self::Up => "#22c55e",
            Self::Degraded => "#f59e0b",
            Self::Blocked => "#a855f7",
            Self::Down => "#ef4444",
            Self::Unknown => "#94a3b8",
        }
    }

    /// Returns `true` when this edge represents a down, degraded, or blocked relationship.
    pub const fn is_problem(self) -> bool {
        matches!(self, Self::Down | Self::Degraded | Self::Blocked)
    }

    /// Sort rank placing unhealthy/problem relationships first (`Down < Degraded < Blocked < Unknown < Up`).
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Down => 0,
            Self::Degraded => 1,
            Self::Blocked => 2,
            Self::Unknown => 3,
            Self::Up => 4,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

/// A single rendered node in the [`VisualGraph`] scene IR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualNode {
    /// Stable node identifier.
    pub id: String,
    /// Human-readable label (e.g., `"sitea (×2)"` when folded).
    pub label: String,
    /// Semantic node category.
    pub kind: NodeKind,
    /// Optional vendor platform name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Derived role tag (e.g., `"router"`, `"switch"`, `"firewall"`, `"cohort"`).
    pub role: String,
    /// Inferred architectural network tier (`0` = External/Provider, `1` = WAN/Security Border,
    /// `2` = Spine/Core, `3` = Leaf/Distribution, `4` = Access/L2 Switch,
    /// `5` = Hosts/VIPs/Shared Segments, `6` = Out-of-Band/Management).
    #[serde(default)]
    pub tier: u8,
    /// Unclamped swimlane / group rank (`0..=65535`) used by internal layout engines so
    /// fleets with `> 255` sites, ASNs, or components never collide into lane `255`.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub group_rank: u16,
    /// Human-readable label for the architectural tier lane.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tier_label: String,
    /// Explicit human-readable explanation of why this node was placed in its tier/lane.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tier_reason: String,
    /// Optional inferred site / pod clustering key (e.g., `"prod-shrd"`, `"an25"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_pod: Option<String>,
    /// Assigned affinity cluster ID when laid out with [`LayoutMode::OrganicClustered`]
    /// or [`LayoutMode::RadialHubSpoke`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    /// Deterministic X coordinate for SVG / canvas rendering.
    pub x: f64,
    /// Deterministic Y coordinate for SVG / canvas rendering.
    pub y: f64,
    /// Epistemic verdict (`"proven"`, `"conditional"`, `"unverifiable"`).
    pub epistemic_verdict: String,
    /// Number of unmodeled residual commands on this device.
    pub unknown_count: usize,
    /// Number of members represented (`1` for individual devices, `>= 2` for folded cohorts).
    pub folded_count: usize,
    /// Member device/site names when `kind == NodeKind::FoldedCohort`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folded_members: Vec<String>,
    /// `true` when flagged as a structural snowflake by `SiteSymmetryQuestion`.
    pub is_snowflake: bool,
    /// Structural delta summaries when `is_snowflake` is `true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snowflake_diffs: Vec<String>,
    /// Lens-specific key-value properties shown in the relationship/inspector drawer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl VisualNode {
    /// Returns the effective `u16` swimlane / group rank for layout sorting, falling back
    /// to `u16::from(self.tier)` when `group_rank` was omitted by a legacy caller or JSON payload.
    #[must_use]
    pub const fn effective_group_rank(&self) -> u16 {
        if self.group_rank != 0 {
            self.group_rank
        } else {
            self.tier as u16
        }
    }
}

const fn default_bundle_count() -> usize {
    1
}

/// Summary of an individual parallel link collapsed into a bundled [`VisualEdge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundledLinkSummary {
    /// Optional source interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Optional target interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_iface: Option<String>,
    /// Human-readable link label.
    pub label: String,
    /// Protocol family slug.
    pub protocol: String,
    /// Operational/health status of this member link.
    pub status: EdgeStatus,
    /// Optional shared subnet or VLAN tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet_or_vlan: Option<String>,
    /// Optional problem explanation when `status.is_problem()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_reason: Option<String>,
}

/// A single rendered relationship edge in the [`VisualGraph`] scene IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualEdge {
    /// Stable deterministic edge identifier.
    pub id: String,
    /// Source [`VisualNode::id`].
    pub source: String,
    /// Target [`VisualNode::id`].
    pub target: String,
    /// Optional source interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_iface: Option<String>,
    /// Optional target interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_iface: Option<String>,
    /// Concise edge label shown on diagrams.
    pub label: String,
    /// Protocol or relationship family (`"l1"`, `"stp"`, `"l3"`, `"bgp"`, `"ospf"`, `"isis"`, `"vxlan"`, `"zone_policy"`, etc.).
    pub protocol: String,
    /// Health/operational status.
    pub status: EdgeStatus,
    /// `true` when the relationship is undirected/bidirectional.
    pub bidirectional: bool,
    /// Number of parallel links collapsed into this edge (`1` for unbundled links, `>= 2` for bundles).
    #[serde(default = "default_bundle_count")]
    pub bundle_count: usize,
    /// Individual links collapsed into this edge when `bundle_count >= 2`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundled_items: Vec<BundledLinkSummary>,
    /// Lens-specific key-value attributes shown in the inspector drawer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

/// Logical grouping overlay (e.g., VRF, symmetry cohort, or security zone).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualGroup {
    /// Stable group identifier.
    pub id: String,
    /// Human-readable group title.
    pub label: String,
    /// Group kind (`"vrf"`, `"cohort"`, `"zone"`, `"stp_vlan"`).
    pub kind: String,
    /// Member [`VisualNode::id`] values.
    pub member_ids: Vec<String>,
}

/// Spatial affinity cluster bubble with precomputed centroid, radius, and padded
/// convex hull polygon vertices for organic force & radial layouts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualCluster {
    /// Stable cluster identifier matching [`VisualNode::cluster_id`].
    pub id: String,
    /// Human-readable cluster title (e.g. `"West IDF"` or `"AS 65001"`).
    pub label: String,
    /// Cluster affinity kind (`"affinity"`, `"bgp_asn"`, `"l2_domain"`, `"site_pod"`, `"mlag_vpc"`, `"vrf"`, `"component"`).
    pub kind: String,
    /// Member [`VisualNode::id`] values belonging to this cluster.
    pub member_ids: Vec<String>,
    /// Cluster centroid X coordinate.
    pub cx: f64,
    /// Cluster centroid Y coordinate.
    pub cy: f64,
    /// Enclosing disc radius around `(cx, cy)`.
    pub radius: f64,
    /// Padded counter-clockwise convex hull vertices `[x, y]` computed via Andrew's monotone chain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hull: Vec<[f64; 2]>,
}

/// Telemetry and viewport-budget counters for a [`VisualGraph`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualGraphStats {
    /// Total devices present in the underlying snapshot before folding/pruning.
    pub total_devices: usize,
    /// Visible node count in this projection.
    pub visible_nodes: usize,
    /// Visible edge count in this projection.
    pub visible_edges: usize,
    /// Number of folded `×N` cohort super-nodes.
    pub folded_cohorts: usize,
    /// Number of flagged structural snowflakes.
    pub snowflake_count: usize,
    /// `true` when elements were capped to `GraphOptions::max_elements`.
    pub truncated: bool,
    /// Number of Management/OOB edges filtered out when `include_mgmt == false`.
    #[serde(default)]
    pub hidden_mgmt_edges: usize,
    /// Number of pure-OOB devices hidden when `include_mgmt == false`.
    #[serde(default)]
    pub hidden_mgmt_nodes: usize,
}

/// Device-count threshold above which [`crate::build_visual_graph_from_snapshot`]
/// automatically engages cohort folding to keep initial SVG & layout rendering sub-100ms.
pub const LARGE_FLEET_FOLD_THRESHOLD: usize = 120;

/// Node-count threshold above which the Studio UI switches from inline SSR SVG
/// to the hardware-accelerated HTML5 `<canvas>` 2D renderer with compact JSON payloads.
pub const CANVAS_RENDER_NODE_THRESHOLD: usize = 120;

/// Node-count threshold above which [`crate::build_visual_graph_from_snapshot`]
/// uses the fast `O(V + E)` layered grid/pod-clustered layout instead of Sugiyama sweeps.
pub const LARGE_GRAPH_FAST_LAYOUT_THRESHOLD: usize = 200;

/// Maximum visible cohort/device nodes emitted when large-fleet auto-folding is active.
pub const MAX_AUTO_FOLD_NODES: usize = 100;

/// Maximum visible edges emitted when large-fleet auto-folding is active.
pub const MAX_AUTO_FOLD_EDGES: usize = 300;

/// Lightweight metadata for an unhydrated device used to build a zero-hydration
/// large-fleet cohort overview [`VisualGraph`] without parsing config files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LazyDeviceSummary {
    /// Canonical device hostname / identifier.
    pub id: String,
    /// Detected platform name (e.g., `"CISCO_IOS"`, `"ARISTA_EOS"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Inferred site or directory grouping key.
    pub site: String,
    /// Inferred device role (`"router"`, `"switch"`, `"firewall"`, `"load_balancer"`, `"device"`).
    pub role: String,
}

/// Deterministic, transport-agnostic topology scene intermediate representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualGraph {
    /// Semantic lens used to project this graph.
    pub lens: Lens,
    /// Swimlane grouping strategy used to organize nodes.
    #[serde(default)]
    pub group_by: GroupBy,
    /// Resolved spatial layout engine used to compute `(x, y)` coordinates and cluster hulls.
    #[serde(default)]
    pub layout_mode: LayoutMode,
    /// Whether Management / OOB plane links and pure-OOB devices were included.
    #[serde(default)]
    pub include_mgmt: bool,
    /// Whether symmetry folding was enabled.
    pub folded: bool,
    /// `true` when large-fleet auto-folding (`total_devices > LARGE_FLEET_FOLD_THRESHOLD`)
    /// was automatically applied to keep the canvas bounded and responsive.
    #[serde(default)]
    pub auto_folded: bool,
    /// Optional Cone-of-Influence root node(s) applied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coi_roots: Vec<String>,
    /// Visible nodes in deterministic sorted order.
    pub nodes: Vec<VisualNode>,
    /// Visible edges in deterministic sorted order.
    pub edges: Vec<VisualEdge>,
    /// Logical overlays (VRFs, cohorts, STP VLANs, zones).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<VisualGroup>,
    /// Spatial affinity clusters with precomputed convex hulls for organic/radial layouts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clusters: Vec<VisualCluster>,
    /// Optional deduplicated string table for repeated platform/role/tier labels in compact wire JSON.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_table: Vec<String>,
    /// Viewport and compression statistics.
    pub stats: VisualGraphStats,
}

impl VisualGraph {
    /// Returns a slim wire representation suitable for `compact=true` AJAX `/graph` swaps,
    /// omitting verbose per-member `bundled_items` arrays when `edges.len() > 200`, stripping
    /// drawer-only `iface_summary`/`ips` metadata above `120` nodes, and populating
    /// `string_table` with repeated platform/role/tier strings while preserving `bundle_count`,
    /// `label`, `status`, and `protocol`.
    #[must_use]
    pub fn into_compact(mut self) -> Self {
        if self.edges.len() > 200 {
            for edge in &mut self.edges {
                edge.bundled_items.clear();
            }
        }
        if self.nodes.len() > CANVAS_RENDER_NODE_THRESHOLD {
            for node in &mut self.nodes {
                node.metadata.remove("iface_summary");
                node.metadata.remove("ips");
            }
        }
        if self.auto_folded && self.stats.total_devices > 500 {
            for node in &mut self.nodes {
                node.folded_members.clear();
                node.tier_reason.clear();
            }
        }
        let mut interned: BTreeSet<String> = BTreeSet::new();
        for node in &self.nodes {
            if let Some(plat) = node.platform.as_deref().filter(|s| !s.is_empty()) {
                interned.insert(plat.to_string());
            }
            if !node.role.is_empty() {
                interned.insert(node.role.clone());
            }
            if !node.tier_label.is_empty() {
                interned.insert(node.tier_label.clone());
            }
        }
        self.string_table = interned.into_iter().collect();
        self
    }
}

/// Projection options controlling lens selection, grouping, OOB filtering,
/// symmetry folding, and `CoI` pruning.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOptions {
    /// Semantic lens to project.
    pub lens: Lens,
    /// Swimlane grouping strategy (default [`GroupBy::ArchitecturalLayer`]).
    #[serde(default)]
    pub group_by: GroupBy,
    /// Optional explicit spatial layout engine override. When `None`, automatically chooses
    /// [`LayoutMode::OrganicClustered`] for `> 30` visible nodes and [`LayoutMode::Hierarchical`]
    /// for `<= 30` nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout_mode: Option<LayoutMode>,
    /// Include Management / OOB plane links and pure-OOB devices (default `false`).
    #[serde(default)]
    pub include_mgmt: bool,
    /// Fold structurally isomorphic cohorts (`>= 2` members) into `×N` super-nodes.
    pub fold_symmetry: bool,
    /// Optional cohort ID to pop open (unfold) when `fold_symmetry` is `true`.
    pub expand_cohort: Option<String>,
    /// Optional regex filtering which devices appear on the topology canvas (e.g. `^ar-`).
    /// When set, matching devices render together without forced large-fleet auto-folding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_regex: Option<String>,
    /// Optional regex with capture group 1 (or full match fallback) grouping devices into
    /// custom location/campus cohorts (e.g. `^([a-z]{2,4})-`) without role/platform fragmentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_regex: Option<String>,
    /// When `true`, bypasses large-fleet auto-folding and element caps to show all devices.
    #[serde(default)]
    pub expand_all: bool,
    /// Optional Cone-of-Influence seed node IDs; empty disables `CoI` pruning.
    pub coi_nodes: Vec<String>,
    /// Maximum hop radius around `coi_nodes` (default `2`).
    pub coi_hops: usize,
    /// Maximum visible elements (`nodes + edges`) before deterministic truncation (default `300`).
    pub max_elements: usize,
    /// Collapse large degree-1/2 access-switch leaf fans (`>= 6` clean leaves sharing an
    /// identical upstream hub signature) into first-class `NodeKind::FoldedCohort` super-nodes
    /// (`id = "fan:<hub_sig>"`) before layout and export.
    #[serde(default)]
    pub condense_leaf_fans: bool,
    /// Optional deterministic warm-start canvas anchor coordinates (`node_id -> (x, y)`)
    /// from a previous lens or base snapshot to preserve mental-map stability across switches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub layout_anchors: BTreeMap<String, (i32, i32)>,
    /// Optional set of node IDs whose `(x, y)` coordinates remain strictly locked throughout
    /// relaxation and collision resolution passes.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pinned_nodes: BTreeSet<String>,
}

impl Default for GraphOptions {
    fn default() -> Self {
        Self {
            lens: Lens::L3Routing,
            group_by: GroupBy::ArchitecturalLayer,
            layout_mode: None,
            include_mgmt: false,
            fold_symmetry: false,
            expand_cohort: None,
            node_regex: None,
            cohort_regex: None,
            expand_all: false,
            coi_nodes: Vec::new(),
            coi_hops: 2,
            max_elements: 300,
            condense_leaf_fans: false,
            layout_anchors: BTreeMap::new(),
            pinned_nodes: BTreeSet::new(),
        }
    }
}
