//! Core forwarding-plane packet envelope, trace hop, failure mask, L7 firewall,
//! NAT64, MTU, and Linux `tc` data types and stateless evaluators.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use hier_config_ir::UrpfMode;
use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, NatDirection, NeutralConfig, TcAction, TcClass, TcDirection, TcFilter,
    TcMatch, TcQdisc, TcQdiscKind, TunnelMode, ZonePolicyRule, effective_mtu,
    resolve_firewall_application,
};
use hier_config_route_arena::fib::FibAction;
use hier_config_topology::{NetworkSnapshot, RuntimeResolutions};
use serde::{Deserialize, Serialize};

use crate::firewall::{FirewallSessionTable, L7FlowContext, ip_prefix_contains};
use crate::header_space::Flow;
pub use hier_config_symbolic::{DEFAULT_PACKET_TTL, PacketMeta};

/// Action category recorded when an ingress Policy-Based Routing (PBR) entry matches.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PbrRuleActionKind {
    /// Overrode next-hop IP (`set ip/ipv6 next-hop`).
    NextHop,
    /// Overrode next-hop IP via default next-hop mode (`set ip/ipv6 default next-hop`).
    DefaultNextHop,
    /// Redirected lookup into another VRF (`set vrf` / FBF `routing-instance`).
    Vrf,
    /// Overrode outbound interface (`set interface <Tunnel0|...>`).
    Interface,
    /// Exempted matching packet from PBR (`route-map ... deny` / FBF `then accept` / PBF `no-pbf`), falling back to FIB.
    Bypass,
    /// Dropped packet (`set interface Null0` / `drop` / `discard`).
    Drop,
}

impl PbrRuleActionKind {
    /// Canonical kebab-case action label (`"next-hop"`, `"default-next-hop"`, `"vrf"`, `"interface"`, `"bypass"`, `"drop"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NextHop => "next-hop",
            Self::DefaultNextHop => "default-next-hop",
            Self::Vrf => "vrf",
            Self::Interface => "interface",
            Self::Bypass => "bypass",
            Self::Drop => "drop",
        }
    }
}

/// Default hard cap on hop count per trace branch to guarantee termination.
pub const MAX_TRACEROUTE_HOPS: usize = 32;

/// Default hard cap on terminal trace branches explored before halting DFS
/// to prevent exponential `W^D` ECMP memory/CPU blowup.
pub const DEFAULT_MAX_TRACE_BRANCHES: usize = 256;

/// MPLS TTL propagation behavior at ingress/egress LERs per RFC 3443.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MplsTtlMode {
    /// RFC 3443 Pipe model (carrier default): outer MPLS label TTL is initialized to `255`
    /// and decremented at transit LSRs while inner IP TTL is preserved across the LSP.
    #[default]
    Pipe,
    /// RFC 3443 Uniform model: outer MPLS label TTL inherits inner IP TTL on imposition
    /// and propagates the decremented TTL back to the inner IP header on disposition.
    Uniform,
}

/// Active `SRv6` outer IPv6 header and optional SRH carrier state carried inside [`OverlayFrame::Srv6`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Srv6PacketState {
    /// Outer IPv6 encapsulation source address.
    pub outer_src: Ipv6Addr,
    /// Current outer IPv6 Destination Address (active SID / uSID carrier).
    pub cur_da: Ipv6Addr,
    /// Ordered carrier list (`carriers[0]` is initial DA under `H.Encaps.Red`).
    pub carriers: Vec<Ipv6Addr>,
    /// Index of the active carrier in `carriers`.
    pub carrier_idx: usize,
    /// Outer IPv6 Hop-Limit (decremented at each transit hop).
    pub outer_hop_limit: u8,
    /// `true` when an IPv6 Segment Routing Header (SRH) is present on the wire
    /// (`carriers.len() > 1` under `H.Encaps.Red`; cleared on final carrier PSP transition).
    pub srh_present: bool,
    /// Optional egress VRF hint carried from the headend entry for L3VPN disposition fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_vrf_hint: Option<String>,
}

/// Single encapsulation header frame pushed onto [`OverlayStack`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "encap", rename_all = "snake_case")]
pub enum OverlayFrame {
    /// MPLS label stack (bottom-of-stack at index `0`, outermost top-of-stack at `.last()`).
    Mpls {
        /// Ordered 32-bit MPLS shim entries (outermost label is `.last()`).
        stack: Vec<crate::mpls::MplsLabelEntry>,
        /// Optional synthetic L3VPN `(service_label, "vpn:<vrf>")` tuple.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service_label: Option<(u32, String)>,
        /// Expected egress PE hostname for L3VPN / premature-PHP verification.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_egress_pe: Option<String>,
    },
    /// `SRv6` outer IPv6 (+ optional SRH) encapsulation state.
    Srv6(Srv6PacketState),
}

/// Zero-dependency inline overlay stack avoiding heap allocation for `0` or `1` encapsulation depth.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OverlayStack {
    /// Native unencapsulated IP packet.
    #[default]
    None,
    /// Single active encapsulation layer (zero outer `Vec` allocation).
    One(OverlayFrame),
    /// Nested encapsulation stack (e.g. `uB6.Encaps` over `SRv6` or stacked MPLS/SRv6).
    Many(Vec<OverlayFrame>),
}

impl OverlayStack {
    /// Returns `true` when no overlay headers are active.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Returns the number of active overlay frames.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::One(_) => 1,
            Self::Many(frames) => frames.len(),
        }
    }

    /// Returns a reference to the outermost active [`OverlayFrame`], if any.
    #[must_use]
    pub fn top(&self) -> Option<&OverlayFrame> {
        match self {
            Self::None => None,
            Self::One(frame) => Some(frame),
            Self::Many(frames) => frames.last(),
        }
    }

    /// Returns a mutable reference to the outermost active [`OverlayFrame`], if any.
    #[must_use]
    pub fn top_mut(&mut self) -> Option<&mut OverlayFrame> {
        match self {
            Self::None => None,
            Self::One(frame) => Some(frame),
            Self::Many(frames) => frames.last_mut(),
        }
    }

    /// Pushes a new outermost [`OverlayFrame`] onto the stack.
    pub fn push(&mut self, frame: OverlayFrame) {
        let prev = std::mem::take(self);
        *self = match prev {
            Self::None => Self::One(frame),
            Self::One(existing) => Self::Many(vec![existing, frame]),
            Self::Many(mut frames) => {
                frames.push(frame);
                Self::Many(frames)
            }
        };
    }

    /// Pops and returns the outermost [`OverlayFrame`], if any.
    pub fn pop(&mut self) -> Option<OverlayFrame> {
        let prev = std::mem::take(self);
        match prev {
            Self::None => None,
            Self::One(frame) => Some(frame),
            Self::Many(mut frames) => {
                let popped = frames.pop();
                *self = match frames.len() {
                    0 => Self::None,
                    1 => frames.pop().map_or(Self::None, Self::One),
                    _ => Self::Many(frames),
                };
                popped
            }
        }
    }
}

/// Unified packet state propagated hop-by-hop across native IP, MPLS, and `SRv6` forwarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketEnvelope {
    /// Inner L3/L4 packet header.
    pub inner_flow: Flow,
    /// Per-packet metadata (`dscp`, `ttl`, `fwmark`, `tracked`, `pre_dnat_flow`).
    pub meta: PacketMeta,
    /// Optional BGP Color (`color:0:<C>`) used for SR-TE / `SRv6` policy steering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp_color: Option<u32>,
    /// Active overlay encapsulation stack.
    #[serde(default)]
    pub overlay_stack: OverlayStack,
}

impl PacketEnvelope {
    /// Creates a native unencapsulated [`PacketEnvelope`].
    #[must_use]
    pub const fn new(inner_flow: Flow, meta: PacketMeta) -> Self {
        Self {
            inner_flow,
            meta,
            bgp_color: None,
            overlay_stack: OverlayStack::None,
        }
    }

    /// Attaches an optional BGP Color for SR-TE / `SRv6` policy steering.
    #[must_use]
    pub const fn with_color(mut self, color: Option<u32>) -> Self {
        self.bgp_color = color;
        self
    }

    /// Pushes an initial [`OverlayFrame`] onto `overlay_stack`.
    #[must_use]
    pub fn with_overlay(mut self, frame: OverlayFrame) -> Self {
        self.overlay_stack.push(frame);
        self
    }
}

/// Single hop node stored inside an arena-backed [`TraceDag`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDagNode {
    /// Parent node index in [`TraceDag::nodes`], or `None` for hop 0.
    pub parent: Option<u32>,
    /// Recorded hop at this vertex.
    pub hop: TraceHop,
}

/// Terminal leaf pointing to the tail node of one explored branch in a [`TraceDag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDagLeaf {
    /// Tail [`TraceDagNode`] index (`None` for zero-hop terminal dispositions).
    pub tail_node: Option<u32>,
    /// Final [`FlowDisposition`] of this branch.
    pub disposition: FlowDisposition,
}

/// Memory-bounded, parent-indexed arena DAG of all explored ECMP traceroute branches.
///
/// Common prefix hops are stored once in `nodes` (avoiding `O(B * H)` `Vec<TraceHop>` clones
/// during DFS). Exploration halts cleanly once `leaves.len() >= max_branches`, setting
/// `truncated = true`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDag {
    /// Append-only arena of hop nodes linked via parent indices.
    pub nodes: Vec<TraceDagNode>,
    /// Terminal leaves (capped at `max_branches`).
    pub leaves: Vec<TraceDagLeaf>,
    /// `true` if exploration halted because `max_branches` was reached.
    pub truncated: bool,
    /// Total number of terminal branches recorded.
    pub total_branches_explored: usize,
}

impl TraceDag {
    /// Materializes deterministic `Vec<Trace>` by walking each leaf back to its root.
    #[must_use]
    pub fn materialize_traces(&self) -> Vec<Trace> {
        let mut traces = Vec::with_capacity(self.leaves.len());
        for leaf in &self.leaves {
            let mut hops = Vec::new();
            let mut cur = leaf.tail_node;
            while let Some(idx) = cur {
                let Some(node) = self.nodes.get(idx as usize) else {
                    break;
                };
                hops.push(node.hop.clone());
                cur = node.parent;
            }
            hops.reverse();
            traces.push(Trace {
                disposition: leaf.disposition,
                hops,
            });
        }
        traces
    }
}

/// Final packet fate aligned with Batfish's `FlowDisposition` taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDisposition {
    /// Packet was accepted locally by a device or host owning the destination IP.
    Accepted,
    /// Packet exited onto a directly connected subnet with no matching L3 neighbor in snapshot.
    DeliveredToSubnet,
    /// Packet exited the modeled network via an interface-only route with no L3 neighbor.
    ExitsNetwork,
    /// Packet was dropped by an ingress ACL on an interface.
    DeniedIn,
    /// Packet was dropped by an egress ACL on an interface.
    DeniedOut,
    /// Packet matched no route in the current `(node, vrf)` FIB.
    NoRoute,
    /// Packet matched a `Null0` / discard route.
    NullRouted,
    /// Packet required ARP/ND resolution for a next-hop IP with no matching L3 neighbor.
    NeighborUnreachable,
    /// Packet revisited a `(node, vrf, ingress_interface)` state or exceeded max hops.
    Loop,
    /// Start location or flow was invalid or unresolvable in the snapshot.
    InsufficientInfo,
    /// Packet frame size (`packet_size_bytes + encap_overhead`) exceeded interface or MPLS MTU.
    MtuExceeded,
    /// MPLS label-switched path lacked an FTN/LFIB binding or popped unlabeled into a transit router.
    MplsLspBroken,
    /// Packet IPv4 TTL or IPv6 Hop-Limit reached zero before destination.
    TtlExceeded,
    /// Return packet was dropped by an unsynced stateful firewall that did not see the forward flow.
    AsymmetricFirewallDrop,
}

impl FlowDisposition {
    /// Returns `true` if this disposition represents successful delivery.
    pub const fn is_successful(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::DeliveredToSubnet | Self::ExitsNetwork
        )
    }
}

/// Origin point for a traceroute or symbolic reachability query.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StartLocation {
    /// Originate locally from a device/host VRF (skips ingress ACL).
    NodeVrf {
        /// Device or host name in [`hier_config_topology::NetworkSnapshot`].
        node: String,
        /// VRF name (e.g. `default`).
        vrf: String,
    },
    /// Enter a device/host on a specific interface (evaluates ingress ACL if configured).
    Interface {
        /// Device or host name in [`hier_config_topology::NetworkSnapshot`].
        node: String,
        /// Canonical interface name.
        interface: String,
    },
}

impl StartLocation {
    /// Creates a [`StartLocation::NodeVrf`].
    pub fn node_vrf(node: impl Into<String>, vrf: impl Into<String>) -> Self {
        Self::NodeVrf {
            node: node.into(),
            vrf: vrf.into(),
        }
    }

    /// Creates a [`StartLocation::Interface`].
    pub fn interface(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self::Interface {
            node: node.into(),
            interface: interface.into(),
        }
    }
}

/// Per-interface and default Unicast Reverse Path Forwarding (uRPF) configuration (#8078).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrpfConfig {
    /// Fallback uRPF mode for interfaces without an explicit entry in `interface_modes`.
    #[serde(default)]
    pub default_mode: UrpfMode,
    /// Explicit `(node, interface) -> UrpfMode` overrides.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_modes: BTreeMap<(String, String), UrpfMode>,
}

impl UrpfConfig {
    /// Creates an empty [`UrpfConfig`] with `UrpfMode::Disabled` as default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the default [`UrpfMode`] applied to all interfaces without an explicit override.
    #[must_use]
    pub const fn with_default_mode(mut self, mode: UrpfMode) -> Self {
        self.default_mode = mode;
        self
    }

    /// Configures `mode` for `(node, interface)`.
    #[must_use]
    pub fn with_interface_mode(
        mut self,
        node: impl Into<String>,
        interface: impl Into<String>,
        mode: UrpfMode,
    ) -> Self {
        self.interface_modes
            .insert((node.into(), interface.into()), mode);
        self
    }

    /// Returns the effective [`UrpfMode`] for `(node, interface)` without heap allocation.
    #[must_use]
    pub fn mode_for(&self, node: &str, interface: &str) -> UrpfMode {
        self.explicit_mode_for(node, interface)
            .unwrap_or(self.default_mode)
    }

    #[must_use]
    pub fn explicit_mode_for(&self, node: &str, interface: &str) -> Option<UrpfMode> {
        if self.interface_modes.is_empty() {
            return None;
        }
        self.interface_modes
            .iter()
            .find(|((n, i), _)| n == node && i == interface)
            .map(|(_, &mode)| mode)
    }
}

/// Individual step recorded at a single hop inside a [`Trace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum TraceHopStep {
    /// Packet entered `interface`.
    EnteredInterface {
        /// Ingress interface name.
        interface: String,
    },
    /// Packet was permitted by an ingress ACL.
    PermittedByIngressAcl {
        /// ACL name.
        acl_name: String,
        /// Zero-based matching line index, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_line: Option<usize>,
    },
    /// Packet was denied by an ingress ACL.
    DeniedByIngressAcl {
        /// ACL name.
        acl_name: String,
        /// Zero-based matching line index, or `None` for implicit deny.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_line: Option<usize>,
    },
    /// Packet matched a FIB entry in `vrf`.
    Routed {
        /// VRF in which FIB lookup occurred.
        vrf: String,
        /// Chosen FIB action for this branch.
        action: FibAction,
    },
    /// Packet was permitted by a security-zone policy or active stateful session.
    PermittedByZonePolicy {
        /// Ingress security zone name.
        src_zone: String,
        /// Egress security zone name.
        dst_zone: String,
        /// Matching policy rule name, if any (`None` for implicit intra-zone permit).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_name: Option<String>,
        /// `true` if permitted via an existing stateful return-flow session.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        matched_session: bool,
    },
    /// Packet was denied by a security-zone policy (explicit rule or implicit zone deny).
    DeniedByZonePolicy {
        /// Ingress security zone name.
        src_zone: String,
        /// Egress security zone name.
        dst_zone: String,
        /// Matching deny rule name, if any (`None` for implicit zone deny).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_name: Option<String>,
    },
    /// Packet was permitted by an egress ACL.
    PermittedByEgressAcl {
        /// ACL name.
        acl_name: String,
        /// Zero-based matching line index, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_line: Option<usize>,
    },
    /// Packet was denied by an egress ACL.
    DeniedByEgressAcl {
        /// ACL name.
        acl_name: String,
        /// Zero-based matching line index, or `None` for implicit deny.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_line: Option<usize>,
    },
    /// Packet was transmitted across a Layer 3 edge to a neighbor.
    Transmitted {
        /// Local egress interface.
        egress_iface: String,
        /// Remote neighbor node name.
        next_hop_node: String,
        /// Remote neighbor ingress interface.
        next_hop_iface: String,
    },
    /// Packet was accepted locally.
    Accepted {
        /// Accepting VRF.
        vrf: String,
    },
    /// Packet was delivered to a directly connected subnet.
    DeliveredToSubnet {
        /// Egress interface connected to the destination subnet.
        egress_iface: String,
    },
    /// Packet exited the modeled network.
    ExitsNetwork {
        /// Egress interface.
        egress_iface: String,
    },
    /// Packet was dropped by a `Null0` / discard route.
    NullRouted {
        /// VRF containing the discard route.
        vrf: String,
    },
    /// Packet matched no route in `vrf`.
    NoRoute {
        /// VRF in which lookup failed.
        vrf: String,
    },
    /// Packet failed ARP/ND neighbor resolution on `egress_iface`.
    NeighborUnreachable {
        /// Egress interface.
        egress_iface: String,
        /// Unresolved next-hop IP address.
        arp_ip: IpAddr,
    },
    /// Packet header was rewritten by a NAT translation rule.
    Transformed {
        /// Name of the NAT rule that rewrote the packet.
        rule_name: String,
        /// Translation direction (`Source` or `Destination`).
        direction: NatDirection,
        /// Original IP address before translation.
        original_ip: IpAddr,
        /// Translated IP address after translation.
        translated_ip: IpAddr,
    },
    /// Packet traversed a transparent L2/SFC inline NFV bump-in-the-wire bridge.
    TransparentNfvBridge {
        /// Name of the `TransparentBridgeChain` traversed.
        chain_name: String,
        /// Ingress interface on the NFV node.
        ingress_iface: String,
        /// Egress interface on the NFV node.
        egress_iface: String,
        /// Optional DSCP rewrite applied by the NFV chain.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rewrite_dscp: Option<u8>,
    },
    /// Packet was load-balanced by a virtual server to a backend pool member.
    LoadBalanced {
        /// Name of the matching virtual server.
        virtual_server: String,
        /// Name of the target backend pool.
        pool: String,
        /// Original virtual IP address.
        vip: IpAddr,
        /// Selected backend pool member IP address.
        member_ip: IpAddr,
        /// Selected backend pool member port.
        member_port: u16,
        /// Translated source IP when SNAT (`Automap` or `Pool`) was applied.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snat_ip: Option<IpAddr>,
    },
    /// Packet was dropped by a Linux `tc` filter action.
    TcDropped {
        /// Interface on which the `tc` filter dropped the packet.
        interface: String,
        /// Ingress or egress hook.
        direction: TcDirection,
        /// Priority of the matching `tc` filter.
        priority: u32,
    },
    /// Packet was redirected by a Linux `tc` `mirred` action to another interface.
    TcRedirected {
        /// Original interface where the `mirred` filter matched.
        from_iface: String,
        /// Target interface receiving the redirected packet.
        target_iface: String,
    },
    /// Packet was classified into a Linux `tc` `QoS` class on egress.
    TcClassified {
        /// Egress interface name.
        interface: String,
        /// Matched `tc` class handle (e.g. `"1:10"`).
        class_handle: String,
    },
    /// Packet matched a Linux policy routing rule (`ip rule`).
    LinuxPolicyRuleMatched {
        /// Matched rule priority.
        priority: u32,
        /// Selected routing table / VRF name, if `Lookup`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        table: Option<String>,
    },
    /// Packet matched an ingress Policy-Based Routing (PBR) entry.
    PbrMatched {
        /// PBR policy name applied on the ingress interface.
        policy_name: String,
        /// Matched PBR entry sequence number, if configured.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sequence: Option<u32>,
        /// Matched PBR entry/term/class name, if configured.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_name: Option<String>,
        /// PBR rule action (`next-hop`, `default-next-hop`, `vrf`, `interface`, `bypass`, `drop`).
        action: PbrRuleActionKind,
        /// Selected next-hop IP when `action` is `NextHop` or `DefaultNextHop`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_next_hop: Option<IpAddr>,
        /// Selected VRF or outbound interface target when applicable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        /// `true` when higher-priority tracked/unreachable candidate(s) failed over.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        failover: bool,
        /// `true` when all PBR targets were down/unreachable and routing fell back to FIB.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fell_back_to_fib: bool,
    },
    /// Packet failed Unicast Reverse Path Forwarding (uRPF) check on ingress (#8078).
    DeniedByUrpf {
        /// Ingress interface on which the uRPF check failed.
        interface: String,
        /// Effective uRPF mode (`strict` or `loose`).
        mode: UrpfMode,
        /// Source IP address that failed the reverse-path FIB check.
        src_ip: IpAddr,
    },
    /// Packet bypassed a configured ACL or firewall filter because `ignore_filters` was enabled (#7884).
    FilterSkipped {
        /// Name of the skipped ACL or zone policy.
        filter_name: String,
        /// Filter stage (`"ingress"`, `"egress"`, `"protect_re"`, or `"zone_policy"`).
        direction: String,
    },
    /// Packet had one or more MPLS labels pushed onto its stack at an ingress LER or FRR PLR.
    MplsLabelPushed {
        /// Labels pushed onto the stack (outermost first).
        labels: Vec<u32>,
        /// Control-plane protocol that programmed the FTN/tunnel.
        protocol: crate::mpls::MplsProtocol,
        /// Human-readable FEC / tunnel name.
        fec: String,
    },
    /// Packet's top MPLS label was swapped at a transit LSR.
    MplsLabelSwapped {
        /// Incoming top MPLS label.
        in_label: u32,
        /// Outgoing replacement MPLS label.
        out_label: u32,
        /// Control-plane protocol that programmed the LFIB entry.
        protocol: crate::mpls::MplsProtocol,
    },
    /// Packet's top MPLS label was popped (PHP, Adj-SID, or ultimate-hop disposition).
    MplsLabelPopped {
        /// Popped MPLS label.
        in_label: u32,
        /// Remaining label stack after pop (outermost first).
        remaining_stack: Vec<u32>,
        /// Disposition context (`"php"`, `"adj_sid"`, or `"ultimate_hop"`).
        disposition: String,
    },
    /// PLR invoked a pre-computed TI-LFA / FRR backup path upon primary link failure.
    MplsFastRerouted {
        /// Failed primary egress interface.
        protected_iface: String,
        /// Backup egress interface selected by TI-LFA.
        backup_iface: String,
        /// Repair MPLS label stack pushed by the PLR (outermost first).
        repair_labels: Vec<u32>,
        /// Achieved protection class (`link_protecting`, `node_protecting`, or `srlg_disjoint`).
        protection: crate::mpls::TiLfaProtectionType,
    },
    /// Headend encapsulated an inner IPv4/IPv6 packet into an outer `SRv6` IPv6 header (`H.Encaps.Red`).
    Srv6Encapsulated {
        /// Outer IPv6 encapsulation source address.
        outer_src: Ipv6Addr,
        /// Initial outer IPv6 destination address (`carriers[0]`).
        outer_dst: Ipv6Addr,
        /// Remaining `SRH` carrier SIDs (empty when compressed into a single `uSID` carrier).
        srh_sids: Vec<Ipv6Addr>,
        /// Headend behavior (`"H.Encaps.Red"`).
        behavior: String,
    },
    /// Router executed a Local SID (`uN`, `End`, `uA`, `End.X`) from its `MySID` table.
    Srv6SidExecuted {
        /// Matched incoming IPv6 destination address.
        sid: Ipv6Addr,
        /// Executed RFC 8986 / RFC 9800 endpoint behavior.
        behavior: hier_config_ir::Srv6Behavior,
        /// Next outer IPv6 destination address after `uSID` SHIFT or `SRH` advancement.
        next_dst: Option<Ipv6Addr>,
        /// Remaining `SRH` `SegmentsLeft`.
        segments_left: u8,
    },
    /// Egress PE decapsulated an `SRv6` packet (`uDT4`/`uDT6`/`uDT46`) and resumed IP lookup in `vrf`.
    Srv6Decapsulated {
        /// Matched service SID.
        sid: Ipv6Addr,
        /// Target VRF name for inner packet lookup.
        vrf: String,
    },
    /// PLR invoked a pre-computed `SRv6` TI-LFA backup path (`uN` + `uA` carrier) upon link failure.
    Srv6FastRerouted {
        /// Failed primary egress interface.
        protected_iface: String,
        /// Backup egress interface selected by TI-LFA.
        backup_iface: String,
        /// Compressed `uSID` repair carrier(s) pushed by the PLR.
        repair_sids: Vec<Ipv6Addr>,
        /// Achieved protection class.
        protection: crate::mpls::TiLfaProtectionType,
    },
    /// Pure MPLS label-switched transit hop bypassed a configured L3 IPv4/IPv6 ACL.
    MplsBypassedL3Acl {
        /// Transit interface carrying the bypassed L3 IP ACL.
        interface: String,
        /// Configured IPv4/IPv6 ACL name that was not evaluated on the MPLS frame.
        acl_name: String,
        /// Direction (`"ingress"` or `"egress"`).
        direction: String,
    },
    /// MPLS LSP continuity broke at this hop (missing FTN/LFIB label or premature PHP).
    MplsLspBroken {
        /// Diagnostic reason explaining why the LSP broke.
        reason: String,
        /// Intended next-hop router, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_hop_node: Option<String>,
        /// Outgoing interface toward the broken segment, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        egress_iface: Option<String>,
    },
    /// Packet frame size (including MPLS/VXLAN/`SRv6`/tunnel overhead) exceeded interface/MPLS MTU.
    MtuExceeded {
        /// Interface whose MTU was exceeded.
        interface: String,
        /// Inner IP packet size in bytes.
        packet_size_bytes: u32,
        /// Encapsulation overhead bytes (`4 * label_count`, VXLAN, `SRv6`, or GRE/`IPsec`).
        encap_overhead_bytes: u32,
        /// Effective L3 or MPLS MTU on `interface`.
        effective_mtu: u32,
        /// `true` when `DF=1` or IPv6/MPLS forbade fragmentation.
        df_bit: bool,
    },
    /// Packet TTL or IPv6 Hop-Limit expired before reaching the destination.
    TtlExceeded {
        /// Interface on which forwarding was halted, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
    },
    /// Control-plane / `lo0` receive filter (`CoPP` or `protect-RE`) evaluated on local accept.
    CoppOrLo0Evaluated {
        /// Evaluated `lo0` or `CoPP` filter name.
        filter_name: String,
        /// Whether the filter permitted the packet.
        permitted: bool,
        /// Zero-based matching line index, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_line: Option<usize>,
    },
    /// Stateful firewall return-flow session check outcome (symmetric HA vs. asymmetric drop).
    StatefulReturnDecision {
        /// Outcome (`StatefulSessionPermitted` or `AsymmetricFirewallDrop`).
        outcome: ReturnSessionOutcome,
        /// Firewall hostname evaluating the return packet.
        firewall_node: String,
        /// Optional HA cluster identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ha_group: Option<String>,
        /// Diagnostic detail.
        detail: String,
    },
    /// Firewall rule matched conditionally on unverified Layer-7 predicates (`App-ID` / `FQDN`).
    ConditionalL7Match {
        /// Matched rule name.
        rule_name: String,
        /// Unverified dynamic predicates on this rule (e.g. `"application=ms-teams"`).
        predicates: Vec<String>,
        /// `true` when optimistic mode assumed a match/permit; `false` when conservative rejected.
        assumed_permit: bool,
    },
    /// Stateful cross-family `NAT64` translation (`IPv6 <-> IPv4`, RFC 6146).
    Nat64Translated {
        /// NAT64 rule name.
        rule_name: String,
        /// Pre-translation source IP.
        original_src: IpAddr,
        /// Pre-translation destination IP.
        original_dst: IpAddr,
        /// Post-translation source IP.
        translated_src: IpAddr,
        /// Post-translation destination IP.
        translated_dst: IpAddr,
    },
    /// IPv6 Neighbor Discovery (`ICMPv6 Type 135/136`) link ACL verification step.
    Ipv6NeighborDiscoveryChecked {
        /// Interface checked for NS/NA reachability.
        interface: String,
        /// `true` when `ICMPv6` types 135 & 136 are permitted across link ACLs.
        permitted: bool,
        /// Blocking ACL description when `!permitted`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blocking_acl: Option<String>,
    },
    /// Forwarding loop or max-hop limit was encountered.
    LoopDetected,
}

/// Ordered steps taken by a packet at a single `(node, vrf)` hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceHop {
    /// Device or host name.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// Steps executed at this hop.
    pub steps: Vec<TraceHopStep>,
}

/// Complete single-path trace from start location to final [`FlowDisposition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// Final disposition of this trace path.
    pub disposition: FlowDisposition,
    /// Ordered hops traversed along this path.
    pub hops: Vec<TraceHop>,
}

/// Paired forward and stateful return-flow traces returned by
/// [`TracerouteEngine::trace_bidirectional`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BidirectionalTraceResult {
    /// Forward packet header.
    pub forward_flow: Flow,
    /// Forward trace path.
    pub forward_trace: Trace,
    /// Reverse packet header, if the forward trace succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_flow: Option<Flow>,
    /// Reverse trace branches evaluated with stateful sessions installed by the forward trace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reverse_traces: Vec<Trace>,
    /// Stateful firewall sessions installed during forward traversal.
    pub sessions: FirewallSessionTable,
    /// Summary of stateful return session verification (`StatefulSessionPermitted` vs. `AsymmetricFirewallDrop`).
    #[serde(default)]
    pub return_session_status: ReturnSessionStatus,
    /// `true` when any reverse branch traversed a different node sequence than the reversed forward path.
    #[serde(default)]
    pub asymmetric_return: bool,
    /// Optional `ICMPv6 Type 2 (Packet Too Big)` return reachability result when `check_ipv6_pmtud` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_pmtud_ok: Option<bool>,
    /// Optional `ICMPv6 Type 135/136 (ND)` check summary when `check_ipv6_nd` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_nd_ok: Option<bool>,
    /// Aggregated unverified L7 predicates (`App-ID` / `FQDN` / `ISDB` / `Webfilter`) encountered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_predicates: Vec<String>,
}

pub const fn rewrite_flow_nat_dir(
    mut flow: Flow,
    direction: NatDirection,
    ip: IpAddr,
    port: Option<u16>,
) -> Flow {
    match direction {
        NatDirection::Source => {
            flow.src_ip = ip;
            if let Some(p) = port {
                flow.src_port = p;
            }
        }
        NatDirection::Destination => {
            flow.dst_ip = ip;
            if let Some(p) = port {
                flow.dst_port = p;
            }
        }
    }
    flow
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum L7AssumptionMode {
    /// Assume unverified L7 predicates match (`Permit` rules pass conditionally; `Deny` rules skip),
    /// recording [`TraceHopStep::ConditionalL7Match`].
    #[default]
    Optimistic,
    /// Fail closed on unverified L7 predicates (`Permit` rules do not match; `Deny` rules match),
    /// recording [`TraceHopStep::ConditionalL7Match`].
    Conservative,
}

/// Per-hop stateful firewall return evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnSessionOutcome {
    /// Return packet matched an active forward session on the same firewall or synced HA pair.
    StatefulSessionPermitted,
    /// Return packet hit an unsynced stateful firewall with no matching forward session.
    AsymmetricFirewallDrop,
}

/// Summary of stateful return-path verification on a [`crate::traceroute::BidirectionalTraceResult`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReturnSessionStatus {
    /// No stateful firewall was traversed on the return path.
    #[default]
    NotApplicable,
    /// Return path was permitted by a matching forward stateful session (same FW or HA pair).
    StatefulSessionPermitted,
    /// Return path was permitted by a stateless rule without requiring a session.
    StatelessPermitted,
    /// Return path was dropped because it bypassed the forward firewall or hit an unsynced firewall.
    AsymmetricFirewallDrop,
}

/// Stateful cross-family `NAT64` session entry recorded during forward IPv6 -> IPv4 translation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nat64SessionEntry {
    /// Translating router/firewall hostname.
    pub node: String,
    /// NAT64 rule name.
    pub rule_name: String,
    /// Original IPv6 client source address.
    pub client_v6: Ipv6Addr,
    /// Original IPv6 destination address (e.g. `64:ff9b::c633:640a`).
    pub server_v6: Ipv6Addr,
    /// Translated IPv4 source address from NAT64 pool/prefix.
    pub translated_src_v4: Ipv4Addr,
    /// Extracted or mapped IPv4 server destination address (e.g. `198.51.100.10`).
    pub translated_dst_v4: Ipv4Addr,
    /// Original L4 protocol (`6`, `17`, or `58` for `ICMPv6`).
    pub client_proto: u8,
    /// Translated IPv4 protocol (`6`, `17`, or `1` for `ICMPv4`).
    pub translated_proto: u8,
    /// Source L4 port (or ICMP identifier).
    pub src_port: u16,
    /// Destination L4 port.
    pub dst_port: u16,
}

/// Ephemeral link/node failure mask applied during What-If reachability & traceroute evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureMask {
    /// Device or host names simulated as powered-off / failed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fail_nodes: BTreeSet<String>,
    /// Directed or undirected `(node, interface)` endpoints simulated as link-down.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fail_edges: BTreeSet<(String, String)>,
}

impl FailureMask {
    /// Creates an empty [`FailureMask`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no node or interface failures are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fail_nodes.is_empty() && self.fail_edges.is_empty()
    }

    /// Returns `true` if `node` is failed.
    #[must_use]
    pub fn is_node_failed(&self, node: &str) -> bool {
        self.fail_nodes.contains(node)
    }

    /// Returns `true` if `(node, iface)` is failed (or `node` itself is failed).
    #[must_use]
    pub fn is_interface_failed(&self, node: &str, iface: &str) -> bool {
        self.fail_nodes.contains(node)
            || self.fail_edges.iter().any(|(n, i)| n == node && i == iface)
    }
}

/// Resolves the optional HA state-sync cluster identifier for `node`.
///
/// Firewalls sharing the same `ha_group` synchronize stateful [`FirewallSessionTable`]
/// entries (Active/Standby or Active/Active HA cluster), whereas a secondary firewall
/// with a different or absent `ha_group` does not share session state.
#[must_use]
pub fn resolve_firewall_ha_group(snapshot: &NetworkSnapshot, node: &str) -> Option<String> {
    let dev = snapshot.device(node)?;
    if let Some(ve) = dev.vendor_ext.as_deref() {
        let data = ve.data();
        for key in ["ha_group", "ha_cluster_id", "session_sync_group"] {
            if let Some(val) = data.extra_attributes.get(key).map(|s| s.trim())
                && !val.is_empty()
            {
                return Some(val.to_string());
            }
        }
        if data.fabric_redundancy_mode.is_some()
            && let Some(mlag) = dev.neutral.mlag()
            && !mlag.domain_id.is_empty()
        {
            return Some(mlag.domain_id.clone());
        }
    }
    None
}

/// Returns `true` if `session_node` and `candidate_node` are the same device or belong
/// to the same state-synchronized HA firewall pair.
#[must_use]
pub fn firewall_nodes_share_state(
    snapshot: &NetworkSnapshot,
    session_node: &str,
    candidate_node: &str,
) -> bool {
    if session_node == candidate_node {
        return true;
    }
    match (
        resolve_firewall_ha_group(snapshot, session_node),
        resolve_firewall_ha_group(snapshot, candidate_node),
    ) {
        (Some(g1), Some(g2)) => g1 == g2,
        _ => false,
    }
}

/// Returns `true` if `device` acts as a stateful firewall (has zone policies or explicit
/// stateful session tracking with ACL `tracked` rules / CBAC).
#[must_use]
pub fn device_is_stateful_firewall(snapshot: &NetworkSnapshot, node: &str) -> bool {
    let Some(dev) = snapshot.device(node) else {
        return false;
    };
    let m = &dev.neutral;
    if !m.zone_policies().is_empty() {
        return m.firewall_sessions().enabled;
    }
    if dev
        .vendor_ext
        .as_deref()
        .is_some_and(|ve| !ve.data().cbac_groups.is_empty())
    {
        return true;
    }
    m.ipv4_acls()
        .into_iter()
        .flatten()
        .any(|(_, acl)| acl.lines.iter().any(|l| l.tracked))
        || m.ipv6_acls()
            .into_iter()
            .flatten()
            .any(|(_, acl)| acl.lines.iter().any(|l| l.tracked))
}

/// Inspects a [`ZonePolicyRule`] for dynamic Layer-7 predicates (`App-ID`, `FQDN`,
/// `ISDB`, `Webfilter`) that cannot be proven purely from static L3/L4 headers.
#[must_use]
pub fn extract_unverified_l7_predicates(
    config: &NeutralConfig,
    rule: &ZonePolicyRule,
    resolutions: Option<&RuntimeResolutions>,
    l7_context: Option<&L7FlowContext>,
) -> Vec<String> {
    let mut preds = Vec::new();

    let empty_app_groups = hier_config_ir::CatalogMap::new();
    let app_groups = config
        .security
        .as_deref()
        .map_or(&empty_app_groups, |s| &s.application_groups);

    for app in &rule.applications {
        for leaf in crate::firewall::expand_application_name(app, app_groups) {
            let lower = leaf.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "any" | "all") {
                continue;
            }
            let is_static_service = resolve_firewall_application(&leaf).is_some()
                || config
                    .security
                    .as_deref()
                    .is_some_and(|s| s.service_object_groups.contains_key(&leaf))
                || is_pure_l4_well_known_service(&lower);
            if !is_static_service {
                preds.push(format!("application={leaf}"));
            }
        }
    }

    for isdb in rule.internet_services() {
        let resolved = resolutions
            .and_then(|r| r.resolve_isdb(isdb))
            .is_some_and(|eps| !eps.is_empty());
        if !resolved {
            preds.push(format!("internet_service={isdb}"));
        }
    }

    for grp_name in rule
        .src_object_groups
        .iter()
        .chain(rule.dst_object_groups.iter())
    {
        if let Some(grp) = config
            .security
            .as_deref()
            .and_then(|s| s.network_object_groups.get(grp_name))
        {
            for fqdn in grp.fqdns() {
                let resolved = resolutions
                    .and_then(|r| r.resolve_fqdn(fqdn))
                    .is_some_and(|pfxs| !pfxs.is_empty());
                if !resolved {
                    preds.push(format!("fqdn={fqdn}"));
                }
            }
        } else if grp_name.contains('.') || grp_name.starts_with("*.") {
            let resolved = resolutions
                .and_then(|r| r.resolve_fqdn(grp_name))
                .is_some_and(|pfxs| !pfxs.is_empty());
            if !resolved {
                preds.push(format!("fqdn={grp_name}"));
            }
        }
    }

    if let Some(wf) = rule.webfilter_profile()
        && l7_context
            .and_then(|ctx| ctx.effective_host().or(ctx.http_url.as_deref()))
            .is_none()
    {
        preds.push(format!("webfilter_profile={wf}"));
    }

    preds.sort();
    preds.dedup();
    preds
}

fn is_pure_l4_well_known_service(lower: &str) -> bool {
    if lower.starts_with("tcp-")
        || lower.starts_with("udp-")
        || lower.starts_with("tcp/")
        || lower.starts_with("udp/")
        || lower.starts_with("junos-")
    {
        return resolve_firewall_application(lower).is_some();
    }
    matches!(
        lower,
        "http"
            | "https"
            | "ssh"
            | "dns"
            | "ntp"
            | "snmp"
            | "bgp"
            | "ldap"
            | "ldaps"
            | "smtp"
            | "smtps"
            | "pop3"
            | "imap"
            | "rdp"
            | "telnet"
            | "ftp"
            | "tftp"
            | "icmp"
            | "icmp6"
            | "icmpv6"
            | "ping"
            | "syslog"
            | "radius"
            | "ike"
            | "ipsec-nat-t"
            | "gre"
            | "esp"
            | "ospf"
    )
}

fn try_reverse_nat64(
    snapshot: Option<&NetworkSnapshot>,
    node: &str,
    flow: Flow,
    sessions: Option<&FirewallSessionTable>,
) -> Option<(Flow, TraceHopStep)> {
    let (IpAddr::V4(src4), IpAddr::V4(dst4)) = (flow.src_ip, flow.dst_ip) else {
        return None;
    };
    let table = sessions?;
    let entry = match snapshot {
        Some(snap) => table.find_reverse_nat64_ha(
            snap,
            node,
            src4,
            dst4,
            flow.ip_protocol,
            flow.src_port,
            flow.dst_port,
        )?,
        None => table.find_reverse_nat64(
            node,
            src4,
            dst4,
            flow.ip_protocol,
            flow.src_port,
            flow.dst_port,
        )?,
    };
    let (icmp_type, icmp_code) = match (flow.ip_protocol, flow.icmp_type) {
        (1, 0) => (129, 0),
        (1, 8) => (128, 0),
        _ => (flow.icmp_type, flow.icmp_code),
    };
    let rewritten = Flow {
        src_ip: IpAddr::V6(entry.server_v6),
        dst_ip: IpAddr::V6(entry.client_v6),
        ip_protocol: entry.client_proto,
        src_port: flow.src_port,
        dst_port: flow.dst_port,
        icmp_type,
        icmp_code,
        tcp_flags: flow.tcp_flags,
    };
    let step = TraceHopStep::Nat64Translated {
        rule_name: format!("reverse_nat64:{}", entry.rule_name),
        original_src: flow.src_ip,
        original_dst: flow.dst_ip,
        translated_src: rewritten.src_ip,
        translated_dst: rewritten.dst_ip,
    };
    Some((rewritten, step))
}

fn match_nat64_v6_to_v4_addrs(
    config: &NeutralConfig,
    rule: &hier_config_ir::NatRule,
    vrf: &str,
    src6: Ipv6Addr,
    dst6: Ipv6Addr,
) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (Some(IpPrefix::V6(v6_pfx)), Some(IpPrefix::V4(v4_pfx))) =
        (rule.match_prefix, rule.translated_prefix)
    else {
        return None;
    };
    let well_known_96 = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0);
    let dst_in_wkp = (dst6.to_bits() >> 32) == (well_known_96.to_bits() >> 32);
    if v6_pfx.contains(dst6) {
        let extracted_dst = if v6_pfx.prefix_len() == 96 {
            Ipv4Addr::from_bits((dst6.to_bits() & 0xFFFF_FFFF) as u32)
        } else {
            v4_pfx.addr()
        };
        let final_src = if v6_pfx.prefix_len() == 96 {
            v4_pfx.addr()
        } else {
            resolve_nat64_pool_v4(config, rule.pool_name.as_deref(), v4_pfx.addr(), vrf)
        };
        Some((final_src, extracted_dst))
    } else if v6_pfx.contains(src6) && dst_in_wkp {
        let extracted_dst = Ipv4Addr::from_bits((dst6.to_bits() & 0xFFFF_FFFF) as u32);
        Some((v4_pfx.addr(), extracted_dst))
    } else {
        None
    }
}

/// Evaluates forward stateful `NAT64` (`IPv6 -> IPv4`, RFC 6052 / RFC 6146) or reverse
/// `NAT64` (`IPv4 -> IPv6` via active [`FirewallSessionTable`]) on `(node, vrf, ingress_iface, egress_iface)`.
#[must_use]
pub fn eval_concrete_nat64(
    config: &NeutralConfig,
    node: &str,
    vrf: &str,
    ingress_iface: Option<&str>,
    egress_iface: Option<&str>,
    flow: Flow,
    sessions: Option<&mut FirewallSessionTable>,
) -> Option<(Flow, TraceHopStep)> {
    eval_concrete_nat64_ha(
        None,
        config,
        node,
        vrf,
        ingress_iface,
        egress_iface,
        flow,
        sessions,
    )
}

/// Evaluates forward or HA-synced reverse stateful `NAT64` on
/// `(node, vrf, ingress_iface, egress_iface)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn eval_concrete_nat64_ha(
    snapshot: Option<&NetworkSnapshot>,
    config: &NeutralConfig,
    node: &str,
    vrf: &str,
    ingress_iface: Option<&str>,
    egress_iface: Option<&str>,
    flow: Flow,
    mut sessions: Option<&mut FirewallSessionTable>,
) -> Option<(Flow, TraceHopStep)> {
    if let Some(rev) = try_reverse_nat64(snapshot, node, flow, sessions.as_deref()) {
        return Some(rev);
    }

    let (IpAddr::V6(src6), IpAddr::V6(dst6)) = (flow.src_ip, flow.dst_ip) else {
        return None;
    };
    for rule in config.nat_rules() {
        if !rule.is_nat64() || rule.vrf.as_deref().is_some_and(|rv| rv != vrf) {
            continue;
        }
        if let Some(rif) = &rule.interface {
            let iface_matches = match rule.direction {
                NatDirection::Destination => ingress_iface == Some(rif.as_str()),
                NatDirection::Source => egress_iface == Some(rif.as_str()),
            };
            if !iface_matches {
                continue;
            }
        }
        if rule.ip_protocol.is_some_and(|p| p != flow.ip_protocol) {
            continue;
        }
        let Some((src4, dst4)) = match_nat64_v6_to_v4_addrs(config, rule, vrf, src6, dst6) else {
            continue;
        };

        let (translated_proto, icmp_type, icmp_code) = match (flow.ip_protocol, flow.icmp_type) {
            (58, 128) => (1, 8, 0),
            (58, 129) => (1, 0, 0),
            (58, _) => (1, flow.icmp_type, flow.icmp_code),
            (p, t) => (p, t, flow.icmp_code),
        };
        let rewritten = Flow {
            src_ip: IpAddr::V4(src4),
            dst_ip: IpAddr::V4(dst4),
            ip_protocol: translated_proto,
            src_port: flow.src_port,
            dst_port: rule.translated_port.unwrap_or(flow.dst_port),
            icmp_type,
            icmp_code,
            tcp_flags: flow.tcp_flags,
        };
        if let Some(table) = sessions.as_deref_mut() {
            table.insert_nat64_session(Nat64SessionEntry {
                node: node.to_string(),
                rule_name: rule.name.clone(),
                client_v6: src6,
                server_v6: dst6,
                translated_src_v4: src4,
                translated_dst_v4: dst4,
                client_proto: flow.ip_protocol,
                translated_proto,
                src_port: rewritten.src_port,
                dst_port: rewritten.dst_port,
            });
        }
        let step = TraceHopStep::Nat64Translated {
            rule_name: rule.name.clone(),
            original_src: flow.src_ip,
            original_dst: flow.dst_ip,
            translated_src: rewritten.src_ip,
            translated_dst: rewritten.dst_ip,
        };
        return Some((rewritten, step));
    }
    None
}

fn resolve_nat64_pool_v4(
    config: &NeutralConfig,
    pool_name: Option<&str>,
    fallback: Ipv4Addr,
    vrf: &str,
) -> Ipv4Addr {
    if let Some(pname) = pool_name
        && let Some(pool) = config.nat_pools().and_then(|m| m.get(pname))
    {
        return pool.start_ip;
    }
    for iface in config.interfaces.values() {
        if iface.is_enabled()
            && iface.vrf().unwrap_or(DEFAULT_VRF) == vrf
            && let Some(p) = iface.ipv4_addresses().first()
        {
            return p.addr();
        }
    }
    fallback
}

/// Computes tunnel encapsulation overhead in bytes for a virtual tunnel interface.
#[must_use]
pub fn tunnel_encap_overhead_bytes(iface: &hier_config_ir::NeutralInterface) -> u32 {
    let Some(tun) = iface.tunnel.as_deref() else {
        return 0;
    };
    let is_v6_outer = tun.source_ip.is_some_and(|ip| ip.is_ipv6())
        || matches!(
            tun.mode,
            Some(TunnelMode::GreIpv6 | TunnelMode::GreMultipointIpv6 | TunnelMode::IpsecIpv6)
        );
    let base_ip = if is_v6_outer { 40 } else { 20 };
    match (tun.mode, tun.is_ipsec()) {
        (Some(TunnelMode::IpsecIpv4 | TunnelMode::IpsecIpv6), _) => base_ip + 36, // ESP + IV + trailer
        (_, true) => base_ip + 4 + 36, // GRE (4..8B) + IPsec ESP
        (Some(TunnelMode::Ipip), false) => base_ip,
        _ => base_ip + 4 + if tun.tunnel_key.is_some() { 4 } else { 0 }, // GRE
    }
}

/// Resolves the effective L3 / MPLS MTU on `(node, iface_name)`.
///
/// When `mpls_stack_depth > 0`, prefers `iface.mpls().mpls_mtu` if explicitly configured,
/// falling back to `effective_mtu(device, iface_name).mtu`.
#[must_use]
pub fn effective_link_mtu(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
    mpls_stack_depth: usize,
) -> Option<u32> {
    let dev = snapshot.device(node)?;
    let _ = dev.neutral.interfaces.get(iface_name)?;
    if mpls_stack_depth > 0
        && let Some(mpls_mtu) = dev
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().interface_extra_kv.get(iface_name))
            .and_then(|kv| kv.get("mpls_mtu").or_else(|| kv.get("mpls mtu")))
            .and_then(|s| s.trim().parse::<u32>().ok())
    {
        return Some(mpls_mtu);
    }
    Some(effective_mtu(dev, iface_name).mtu)
}

/// Checks whether a packet of `packet_size_bytes` + `encap_overhead_bytes` exceeds
/// the effective MTU of `(node, iface_name)` when fragmentation is forbidden
/// (`df_bit == true`, IPv6 transit, or MPLS label-switched frames).
#[must_use]
pub fn check_packet_mtu(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
    sizing: (u32, u32, usize),
    df_bit: bool,
    is_ipv6: bool,
) -> Option<TraceHopStep> {
    let (packet_size_bytes, encap_overhead_bytes, mpls_stack_depth) = sizing;
    if packet_size_bytes == 0 {
        return None;
    }
    let eff_mtu = effective_link_mtu(snapshot, node, iface_name, mpls_stack_depth)?;
    let total_wire_l3 = packet_size_bytes.saturating_add(encap_overhead_bytes);
    let cannot_fragment = df_bit || is_ipv6 || mpls_stack_depth > 0;
    if cannot_fragment && total_wire_l3 > eff_mtu {
        Some(TraceHopStep::MtuExceeded {
            interface: iface_name.to_string(),
            packet_size_bytes,
            encap_overhead_bytes,
            effective_mtu: eff_mtu,
            df_bit: df_bit || is_ipv6,
        })
    } else {
        None
    }
}

/// Outcome of evaluating all `tc` filters on an interface in a given direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcFilterOutcome {
    /// `true` if a `Drop` (or zero-rate `Police` with `exceed_drop`) action dropped the packet.
    pub dropped: bool,
    /// Priority of the dropping filter, if `dropped` is `true`.
    pub drop_priority: Option<u32>,
    /// Target interface if a `MirredRedirect` action redirected the packet.
    pub redirect_iface: Option<String>,
    /// Ordered NAT IP rewrites performed by `TcAction::Nat` (`(direction, original_ip, translated_ip)`).
    pub nat_transforms: Vec<(NatDirection, IpAddr, IpAddr)>,
    /// Resulting concrete [`Flow`] after any `TcAction::Nat` rewrites.
    pub flow: Flow,
    /// Resulting [`PacketMeta`] after any `SkbEditMark` / `SetDscp` actions.
    pub meta: PacketMeta,
    /// Matched `tc` class handle from `TcAction::Classify`, if any.
    pub class_handle: Option<String>,
    /// Last matching `TcAction::Police` rate in bits per second, if any.
    pub policed_rate_bps: Option<u64>,
}

/// Decision produced by evaluating [`hier_config_ir::LinuxPolicyRule`] (`ip rule`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxPolicyDecision {
    /// Route lookup matched a route in the specified canonical VRF/table name.
    LookupTable(String),
    /// Packet matched a `blackhole` rule (`NullRouted`).
    Blackhole,
    /// Packet matched an `unreachable` rule (`NoRoute`).
    Unreachable,
}

/// Result of classifying a flow through an interface's egress `tc` qdisc/class/filter hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcQosClassification {
    /// Interface on which classification occurred.
    pub interface: String,
    /// Root qdisc kind string (e.g. `"htb"`, `"prio"`, `"fq_codel"`).
    pub qdisc: String,
    /// Optional leaf qdisc kind attached to the matched class (e.g. `"fq_codel"`, `"sfq"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_qdisc: Option<String>,
    /// Matched or default class handle (e.g. `"1:10"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_handle: Option<String>,
    /// Guaranteed rate in bits per second from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bps: Option<u64>,
    /// Ceiling rate in bits per second from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceil_bps: Option<u64>,
    /// Scheduling priority from the matched [`TcClass`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    /// Effective 6-bit DSCP value after any `SetDscp` actions.
    pub dscp: u8,
    /// Effective firewall mark after any `SkbEditMark` actions.
    pub fwmark: u32,
    /// `true` if an egress `tc` filter dropped the flow.
    pub dropped: bool,
}

/// Evaluates whether a [`TcMatch`] predicate matches `(flow, meta)`.
#[must_use]
pub const fn tc_match_flow(matcher: &TcMatch, flow: Flow, meta: PacketMeta) -> bool {
    if let Some(src) = matcher.src_prefix
        && !ip_prefix_contains(src, flow.src_ip)
    {
        return false;
    }
    if let Some(dst) = matcher.dst_prefix
        && !ip_prefix_contains(dst, flow.dst_ip)
    {
        return false;
    }
    if let Some(proto) = matcher.protocol
        && let Some(num) = proto.to_number()
        && flow.ip_protocol != num
    {
        return false;
    }
    if let Some(sport) = matcher.src_port
        && !sport.contains(flow.src_port)
    {
        return false;
    }
    if let Some(dport) = matcher.dst_port
        && !dport.contains(flow.dst_port)
    {
        return false;
    }
    if let Some(dscp) = matcher.dscp
        && meta.dscp != dscp
    {
        return false;
    }
    if let Some(mark) = matcher.fwmark
        && meta.fwmark != mark
    {
        return false;
    }
    true
}

/// Evaluates all `tc` filters attached to `(interface, direction)` in ascending
/// priority order against `(flow, meta)`.
#[must_use]
pub fn eval_tc_filters(
    device: &hier_config_ir::DeviceConfig,
    interface: &str,
    direction: TcDirection,
    flow: Flow,
    meta: PacketMeta,
) -> TcFilterOutcome {
    let mut matching_filters: Vec<&TcFilter> = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_tc.filters.as_slice())
        .iter()
        .filter(|f| f.interface == interface && f.direction == direction)
        .collect();
    matching_filters.sort_by_key(|f| f.priority);

    let mut outcome = TcFilterOutcome {
        dropped: false,
        drop_priority: None,
        redirect_iface: None,
        nat_transforms: Vec::new(),
        flow,
        meta,
        class_handle: None,
        policed_rate_bps: None,
    };

    for filter in matching_filters {
        if !tc_match_flow(&filter.matcher, outcome.flow, outcome.meta) {
            continue;
        }
        if apply_tc_filter_actions(filter, &mut outcome) {
            break;
        }
    }

    outcome
}

/// Applies all actions of a matching `filter` to `outcome`.
/// Returns `true` if filter evaluation should terminate (drop, redirect, or classify).
fn apply_tc_filter_actions(filter: &TcFilter, outcome: &mut TcFilterOutcome) -> bool {
    let mut classified = false;
    for action in &filter.actions {
        match action {
            TcAction::Drop => {
                outcome.dropped = true;
                outcome.drop_priority = Some(filter.priority);
                return true;
            }
            TcAction::MirredRedirect { target_iface } => {
                outcome.redirect_iface = Some(target_iface.clone());
                return true;
            }
            TcAction::Nat {
                direction,
                translated_ip,
            } => {
                apply_tc_nat_action(*direction, *translated_ip, outcome);
            }
            TcAction::SkbEditMark(mark) => {
                outcome.meta.fwmark = *mark;
            }
            TcAction::SetDscp(dscp) => {
                outcome.meta.dscp = *dscp & 0x3f;
            }
            TcAction::Police {
                rate_bps,
                exceed_drop,
            } => {
                outcome.policed_rate_bps = Some(*rate_bps);
                if *exceed_drop && *rate_bps == 0 {
                    outcome.dropped = true;
                    outcome.drop_priority = Some(filter.priority);
                    return true;
                }
            }
            TcAction::Classify(cid) => {
                outcome.class_handle = Some(cid.clone());
                classified = true;
            }
        }
    }
    classified
}

fn apply_tc_nat_action(
    direction: NatDirection,
    translated_ip: IpAddr,
    outcome: &mut TcFilterOutcome,
) {
    let target = match direction {
        NatDirection::Source => &mut outcome.flow.src_ip,
        NatDirection::Destination => &mut outcome.flow.dst_ip,
    };
    if target.is_ipv4() == translated_ip.is_ipv4() {
        let orig = *target;
        *target = translated_ip;
        outcome
            .nat_transforms
            .push((direction, orig, translated_ip));
    }
}

/// Evaluates `iptables *mangle` / `nftables` marking rules on ingress, updating
/// `meta.fwmark` and `meta.dscp`.
#[must_use]
pub fn eval_linux_mangle(
    device: &hier_config_ir::DeviceConfig,
    ingress_iface: Option<&str>,
    flow: Flow,
    mut meta: PacketMeta,
) -> PacketMeta {
    let rules = device
        .vendor_ext
        .as_deref()
        .map_or(&[][..], |ve| ve.data().linux_mangle_rules.as_slice());
    for rule in rules {
        if let Some(req_iface) = &rule.interface
            && ingress_iface != Some(req_iface.as_str())
        {
            continue;
        }
        if !tc_match_flow(&rule.matcher, flow, meta) {
            continue;
        }
        if let Some(mark) = rule.set_mark {
            meta.fwmark = mark;
        }
        if let Some(dscp) = rule.set_dscp {
            meta.dscp = dscp & 0x3f;
        }
    }
    meta
}

/// Classifies `(flow, dscp, fwmark)` through `interface`'s egress `tc`
/// qdisc/class/filter hierarchy.
///
/// Returns `None` if no egress `tc` qdisc, class, or filter is configured on
/// `interface`.
#[must_use]
pub fn classify_tc_qos(
    device: &hier_config_ir::DeviceConfig,
    interface: &str,
    flow: Flow,
    dscp: u8,
    fwmark: u32,
) -> Option<TcQosClassification> {
    let tc = &device.vendor_ext.as_deref()?.data().linux_tc;
    let root_qdisc: Option<&TcQdisc> = tc.qdiscs.iter().find(|q| {
        q.interface == interface
            && q.parent.is_none()
            && !matches!(q.kind, TcQdiscKind::Ingress | TcQdiscKind::Clsact)
    });

    let has_egress_filters = tc
        .filters
        .iter()
        .any(|f| f.interface == interface && f.direction == TcDirection::Egress);

    let has_classes = tc.classes.iter().any(|c| c.interface == interface);

    if root_qdisc.is_none() && !has_egress_filters && !has_classes {
        return None;
    }

    let outcome = eval_tc_filters(
        device,
        interface,
        TcDirection::Egress,
        flow,
        PacketMeta {
            fwmark,
            dscp: dscp & 0x3f,
            ttl: None,
            tracked: false,
            packet_length: None,
            pre_dnat_flow: None,
        },
    );

    let class_handle = outcome.class_handle.or_else(|| {
        root_qdisc.and_then(|q| {
            q.default_class.as_ref().map(|def| {
                if def.contains(':') {
                    def.clone()
                } else {
                    let major = q.handle.trim_end_matches(':');
                    if major.is_empty() {
                        def.clone()
                    } else {
                        format!("{major}:{def}")
                    }
                }
            })
        })
    });

    let matched_class: Option<&TcClass> = class_handle.as_deref().and_then(|cid| {
        tc.classes
            .iter()
            .find(|c| c.interface == interface && c.handle == cid)
    });

    let leaf_qdisc: Option<String> = class_handle.as_deref().and_then(|cid| {
        tc.qdiscs
            .iter()
            .find(|q| q.interface == interface && q.parent.as_deref() == Some(cid))
            .map(|q| q.kind.as_str().to_string())
    });

    let qdisc_name = root_qdisc
        .map(|q| q.kind.as_str().to_string())
        .or_else(|| leaf_qdisc.clone())
        .unwrap_or_else(|| "clsact".to_string());

    Some(TcQosClassification {
        interface: interface.to_string(),
        qdisc: qdisc_name,
        leaf_qdisc,
        class_handle,
        rate_bps: matched_class.map(|c| c.rate_bps),
        ceil_bps: matched_class.and_then(|c| c.ceil_bps),
        priority: matched_class.and_then(|c| c.priority),
        dscp: outcome.meta.dscp,
        fwmark: outcome.meta.fwmark,
        dropped: outcome.dropped,
    })
}

/// Maps Linux table names `"main"` and `"default"` to [`DEFAULT_VRF`].
#[must_use]
pub fn canonical_linux_table(table: &str) -> &str {
    match table {
        "main" | "default" => DEFAULT_VRF,
        other => other,
    }
}
