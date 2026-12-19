//! Pure-Rust `VisualGraph` scene IR types and options.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Errors returned while constructing a [`VisualGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VizError {
    /// Unknown semantic lens name.
    UnknownLens(String),
    /// Underlying network hydration or question execution failed.
    SnapshotError(String),
}

impl fmt::Display for VizError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownLens(name) => write!(f, "unknown visualization lens '{name}'"),
            Self::SnapshotError(msg) => write!(f, "snapshot visualization error: {msg}"),
        }
    }
}

impl std::error::Error for VizError {}

/// One of the six semantic visualization lenses supported by `hier_config_viz`.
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
}

impl Lens {
    /// All six semantic lenses in canonical UI order.
    pub const ALL: [Self; 6] = [
        Self::L1Interfaces,
        Self::L2Stp,
        Self::L3Routing,
        Self::VrfEvpnMulticast,
        Self::SecurityNat,
        Self::EpistemicTrust,
    ];

    /// Short machine-readable slug matching serde serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1Interfaces => "l1_interfaces",
            Self::L2Stp => "l2_stp",
            Self::L3Routing => "l3_routing",
            Self::VrfEvpnMulticast => "vrf_evpn_multicast",
            Self::SecurityNat => "security_nat",
            Self::EpistemicTrust => "epistemic_trust",
        }
    }

    /// Human-readable display label for UI pills and legends.
    pub const fn label(self) -> &'static str {
        match self {
            Self::L1Interfaces => "L1 / Interfaces",
            Self::L2Stp => "L2 / STP",
            Self::L3Routing => "L3 / BGP & IGP",
            Self::VrfEvpnMulticast => "VRF / EVPN / Multicast",
            Self::SecurityNat => "Security / NAT",
            Self::EpistemicTrust => "Epistemic Trust",
        }
    }
}

impl fmt::Display for Lens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Lens {
    type Err = VizError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "l1" | "l1_interfaces" | "interfaces" => Ok(Self::L1Interfaces),
            "l2" | "l2_stp" | "stp" => Ok(Self::L2Stp),
            "l3" | "l3_routing" | "routing" | "bgp" => Ok(Self::L3Routing),
            "vrf" | "evpn" | "multicast" | "vrf_evpn_multicast" => Ok(Self::VrfEvpnMulticast),
            "security" | "nat" | "security_nat" | "firewall" => Ok(Self::SecurityNat),
            "epistemic" | "trust" | "unknowns" | "epistemic_trust" => Ok(Self::EpistemicTrust),
            other => Err(VizError::UnknownLens(other.to_string())),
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
    /// Inferred architectural network tier (`0` = Internet/Cloud, `1` = Border/FW/LB,
    /// `2` = Spine/Core, `3` = Leaf/Dist/Router, `4` = Access/Switch, `5` = Host/VIP).
    #[serde(default)]
    pub tier: u8,
    /// Human-readable label for the architectural tier lane.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tier_label: String,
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
}

/// Device-count threshold above which [`crate::build_visual_graph_from_snapshot`]
/// automatically engages cohort folding to keep initial SVG & layout rendering sub-100ms.
pub const LARGE_FLEET_FOLD_THRESHOLD: usize = 120;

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
    /// Viewport and compression statistics.
    pub stats: VisualGraphStats,
}

/// Projection options controlling lens selection, symmetry folding, and `CoI` pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOptions {
    /// Semantic lens to project.
    pub lens: Lens,
    /// Fold structurally isomorphic cohorts (`>= 2` members) into `×N` super-nodes.
    pub fold_symmetry: bool,
    /// Optional cohort ID to pop open (unfold) when `fold_symmetry` is `true`.
    pub expand_cohort: Option<String>,
    /// Optional Cone-of-Influence seed node IDs; empty disables `CoI` pruning.
    pub coi_nodes: Vec<String>,
    /// Maximum hop radius around `coi_nodes` (default `2`).
    pub coi_hops: usize,
    /// Maximum visible elements (`nodes + edges`) before deterministic truncation (default `300`).
    pub max_elements: usize,
}

impl Default for GraphOptions {
    fn default() -> Self {
        Self {
            lens: Lens::L3Routing,
            fold_symmetry: false,
            expand_cohort: None,
            coi_nodes: Vec::new(),
            coi_hops: 2,
            max_elements: 300,
        }
    }
}
