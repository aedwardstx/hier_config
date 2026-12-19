//! Concrete hop-by-hop packet traceroute engine.
//!
//! Simulates a concrete [`Flow`] across a compiled [`Dataplane`] with ingress ACL
//! evaluation, per-VRF LPM FIB lookup, deterministic ECMP branching, egress ACL
//! evaluation, L3 neighbor hopping, visited-state loop detection, and a hard
//! [`MAX_TRACEROUTE_HOPS`] cap.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub use hier_config_ir::UrpfMode;
use hier_config_ir::firewall::InterfaceFilterContext;
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, Ipv6AccessList, NatDirection, TcDirection,
    is_loopback_interface_name,
};
use hier_config_topology::{Layer3Edge, NodeInterface, resolve_vtep_ip};
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::acl::{FilterResult, test_filter_full, test_ipv6_filter_full};
use crate::evpn::resolve_remote_vtep_vrf;
use crate::fib::FibAction;
use crate::firewall::{
    CbacSessionEntry, FirewallSessionTable, L7FlowContext, NatSessionEntry, build_return_flow,
    evaluate_zone_pair_with_context, evaluate_zone_transition_with_context,
    interface_security_zone, resolve_local_accept_zone,
};
use crate::header_space::{Flow, TcpFlags};
use crate::linux_tc::{
    LinuxPolicyDecision, PacketMeta, eval_linux_mangle, eval_linux_policy_rules, eval_tc_filters,
};
use crate::load_balancer::{ConcreteLbDecision, eval_concrete_lb};
use crate::nat_pbr::{ResolvedPbrAction, apply_concrete_nat, eval_concrete_pbr};
use crate::nfv_sdwan::eval_concrete_inline_nfv_chain;

/// Default hard cap on hop count per trace branch to guarantee termination.
pub const MAX_TRACEROUTE_HOPS: usize = 32;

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

    /// Returns the effective [`UrpfMode`] for `(node, interface)`.
    #[must_use]
    pub fn mode_for(&self, node: &str, interface: &str) -> UrpfMode {
        self.interface_modes
            .get(&(node.to_string(), interface.to_string()))
            .copied()
            .unwrap_or(self.default_mode)
    }
}

/// Resolves the effective `(UrpfMode, allow_default)` for `(node, ingress_iface)` by
/// combining any explicit [`UrpfConfig`] override with lowered `iface.urpf_mode()` /
/// `iface.urpf_allow_default()` on [`hier_config_ir::NeutralInterface`] (#8078).
#[must_use]
pub(crate) fn resolve_effective_urpf(
    dataplane: &Dataplane,
    urpf_override: Option<&UrpfConfig>,
    node: &str,
    ingress_iface: &str,
) -> (UrpfMode, bool) {
    let iface_cfg = dataplane
        .snapshot()
        .device(node)
        .and_then(|d| d.neutral.interfaces.get(ingress_iface));
    let iface_mode = iface_cfg.and_then(hier_config_ir::InterfaceConfig::urpf_mode);
    let iface_allow_default =
        iface_cfg.is_some_and(hier_config_ir::InterfaceConfig::urpf_allow_default);

    if let Some(urpf) = urpf_override {
        if let Some(&explicit_mode) = urpf
            .interface_modes
            .get(&(node.to_string(), ingress_iface.to_string()))
        {
            let allow_def = if iface_mode.is_some() {
                iface_allow_default
            } else {
                true
            };
            return (explicit_mode, allow_def);
        }
        if let Some(im) = iface_mode {
            return (im, iface_allow_default);
        }
        return (urpf.default_mode, true);
    }

    match iface_mode {
        Some(im) => (im, iface_allow_default),
        None => (UrpfMode::Disabled, false),
    }
}

/// Outcome of resolving `target_ip` against `iface.static_arp_entries()` (#6185).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StaticArpResolution {
    /// Static ARP resolved `target_ip` via `l2_interface` / L1 link to modeled peer(s).
    Peers {
        egress_iface: String,
        peers: Vec<NodeInterface>,
    },
    /// Static ARP resolved `target_ip` to a MAC address with no modeled L3 peer (`DeliveredToSubnet`).
    Deliver { egress_iface: String },
}

fn collect_static_arp_l1_peers(
    dataplane: &Dataplane,
    node: &str,
    candidate_ports: &[&str],
    target_ip: IpAddr,
) -> Vec<NodeInterface> {
    let mut peers = Vec::new();
    let Some(ref l1) = dataplane.topology().layer1 else {
        return peers;
    };
    let snapshot = dataplane.snapshot();
    for &port in candidate_ports {
        let ep = NodeInterface::new(node.to_string(), port.to_string());
        for nbr in l1.neighbors(&ep) {
            append_static_arp_neighbor_peers(snapshot, nbr, target_ip, &mut peers);
        }
    }
    peers
}

fn append_static_arp_neighbor_peers(
    snapshot: &hier_config_topology::NetworkSnapshot,
    nbr: &NodeInterface,
    target_ip: IpAddr,
    peers: &mut Vec<NodeInterface>,
) {
    if let Some(host) = snapshot.host(&nbr.node) {
        let owns = match target_ip {
            IpAddr::V4(v4) => host.ipv4_addresses.iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => host.ipv6_addresses.iter().any(|p| p.addr() == v6),
        };
        if host.enabled && host.interface == nbr.interface && owns {
            let peer_endpoint = NodeInterface::new(nbr.node.clone(), nbr.interface.clone());
            if !peers.contains(&peer_endpoint) {
                peers.push(peer_endpoint);
            }
        }
        return;
    }
    let Some(rem_dev) = snapshot.device(&nbr.node) else {
        return;
    };
    for rem_if in rem_dev.neutral.interfaces.values() {
        if !rem_if.is_enabled() {
            continue;
        }
        let same_port = rem_if.name == nbr.interface
            || rem_if
                .name
                .strip_prefix(&nbr.interface)
                .is_some_and(|rest| rest.starts_with('.'));
        if !same_port {
            continue;
        }
        let owns = match target_ip {
            IpAddr::V4(v4) => rem_if.ipv4_addresses().iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => rem_if.ipv6_addresses().iter().any(|p| p.addr() == v6),
        };
        if owns {
            let peer_endpoint = NodeInterface::new(nbr.node.clone(), rem_if.name.clone());
            if !peers.contains(&peer_endpoint) {
                peers.push(peer_endpoint);
            }
        }
    }
}

/// Checks whether `(node, iface_name)` has an active [`hier_config_ir::StaticArpEntry`]
/// for `target_ip` and resolves any `l2_interface` / Layer 1 peer endpoint (#6185).
#[must_use]
pub(crate) fn resolve_static_arp_target(
    dataplane: &Dataplane,
    node: &str,
    iface_name: &str,
    target_ip: IpAddr,
) -> Option<StaticArpResolution> {
    let device = dataplane.snapshot().device(node)?;
    let iface_cfg = device.neutral.interfaces.get(iface_name)?;
    if !iface_cfg.is_enabled() {
        return None;
    }
    let entry = iface_cfg
        .static_arp_entries()
        .iter()
        .find(|e| e.ip == target_ip)?;

    let mut candidate_ports: Vec<&str> = Vec::new();
    let out_iface = if let Some(ref l2_if) = entry.l2_interface {
        if device
            .neutral
            .interfaces
            .get(l2_if)
            .is_some_and(|i| !i.is_enabled())
        {
            return None;
        }
        if let Some((base, _)) = l2_if.split_once('.') {
            if device
                .neutral
                .interfaces
                .get(base)
                .is_some_and(|i| !i.is_enabled())
            {
                return None;
            }
            candidate_ports.push(l2_if.as_str());
            candidate_ports.push(base);
        } else {
            candidate_ports.push(l2_if.as_str());
        }
        l2_if.clone()
    } else {
        candidate_ports.push(iface_name);
        if let Some((base, _)) = iface_name.split_once('.') {
            candidate_ports.push(base);
        }
        iface_name.to_string()
    };

    let peers = collect_static_arp_l1_peers(dataplane, node, &candidate_ports, target_ip);
    if peers.is_empty() {
        Some(StaticArpResolution::Deliver {
            egress_iface: out_iface,
        })
    } else {
        Some(StaticArpResolution::Peers {
            egress_iface: out_iface,
            peers,
        })
    }
}

/// Returns L3 neighbor edges on `(node, iface_name)` whose remote router interface has
/// `local_proxy_arp == true` (#6128).
#[must_use]
pub(crate) fn local_proxy_arp_edges<'a>(
    dataplane: &'a Dataplane,
    node: &str,
    iface_name: &str,
    ingress_iface: Option<&str>,
    is_v6: bool,
) -> Vec<(&'a Layer3Edge, &'a hier_config_ir::NeutralInterface)> {
    if ingress_iface == Some(iface_name) {
        return Vec::new();
    }
    let endpoint = NodeInterface::new(node.to_string(), iface_name.to_string());
    dataplane
        .topology()
        .layer3
        .neighbors(&endpoint)
        .into_iter()
        .filter(|edge| edge.ip2.is_ipv6() == is_v6 && edge.node2.node != node)
        .filter_map(|edge| {
            let peer_if = dataplane
                .snapshot()
                .device(&edge.node2.node)?
                .neutral
                .interfaces
                .get(&edge.node2.interface)?;
            (peer_if.is_enabled() && peer_if.local_proxy_arp()).then_some((edge, peer_if))
        })
        .collect()
}

/// Returns `true` if a FIB lookup returning `actions` for `src_ip` satisfies uRPF `mode`
/// on `ingress_iface` (#8078).
#[must_use]
pub(crate) fn urpf_actions_pass(
    actions: &[FibAction],
    ingress_iface: &str,
    mode: UrpfMode,
) -> bool {
    match mode {
        UrpfMode::Disabled => true,
        UrpfMode::Loose => actions
            .iter()
            .any(|action| !matches!(action, FibAction::DropNullRoute)),
        UrpfMode::Strict => actions.iter().any(|action| match action {
            FibAction::Forward { egress_iface, .. } => egress_iface == ingress_iface,
            FibAction::DeliverToSubnet { iface } => iface == ingress_iface,
            FibAction::Accept | FibAction::DropNullRoute | FibAction::NextVrf(_) => false,
        }),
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
        outer_src: std::net::Ipv6Addr,
        /// Initial outer IPv6 destination address (`carriers[0]`).
        outer_dst: std::net::Ipv6Addr,
        /// Remaining `SRH` carrier SIDs (empty when compressed into a single `uSID` carrier).
        srh_sids: Vec<std::net::Ipv6Addr>,
        /// Headend behavior (`"H.Encaps.Red"`).
        behavior: String,
    },
    /// Router executed a Local SID (`uN`, `End`, `uA`, `End.X`) from its `MySID` table.
    Srv6SidExecuted {
        /// Matched incoming IPv6 destination address.
        sid: std::net::Ipv6Addr,
        /// Executed RFC 8986 / RFC 9800 endpoint behavior.
        behavior: hier_config_ir::Srv6Behavior,
        /// Next outer IPv6 destination address after `uSID` SHIFT or `SRH` advancement.
        next_dst: Option<std::net::Ipv6Addr>,
        /// Remaining `SRH` `SegmentsLeft`.
        segments_left: u8,
    },
    /// Egress PE decapsulated an `SRv6` packet (`uDT4`/`uDT6`/`uDT46`) and resumed IP lookup in `vrf`.
    Srv6Decapsulated {
        /// Matched service SID.
        sid: std::net::Ipv6Addr,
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
        repair_sids: Vec<std::net::Ipv6Addr>,
        /// Achieved protection class.
        protection: crate::mpls::TiLfaProtectionType,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalTraceResult {
    /// Forward packet header.
    pub forward_flow: Flow,
    /// Forward trace path.
    pub forward_trace: Trace,
    /// Reverse packet header, if the forward trace succeeded.
    pub reverse_flow: Option<Flow>,
    /// Reverse trace branches evaluated with stateful sessions installed by the forward trace.
    pub reverse_traces: Vec<Trace>,
    /// Stateful firewall sessions installed during forward traversal.
    pub sessions: FirewallSessionTable,
}

type VisitKey = (String, String, Option<String>);

/// Concrete hop-by-hop packet traceroute simulator over a [`Dataplane`].
#[derive(Debug, Clone, Copy)]
pub struct TracerouteEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
    l7_context: Option<&'a L7FlowContext>,
    ignore_filters: bool,
    urpf: Option<&'a UrpfConfig>,
    interface_filter_ctx: Option<&'a InterfaceFilterContext>,
}

impl<'a> TracerouteEngine<'a> {
    /// Creates a new [`TracerouteEngine`] using [`MAX_TRACEROUTE_HOPS`].
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
            l7_context: None,
            ignore_filters: false,
            urpf: None,
            interface_filter_ctx: None,
        }
    }

    /// Attaches optional L7 flow context (TLS SNI / HTTP host / URL) for
    /// evaluating L7 webfilter / URL-filter profiles on zone policies.
    #[must_use]
    pub const fn with_l7_context(mut self, l7: &'a L7FlowContext) -> Self {
        self.l7_context = Some(l7);
        self
    }

    /// Configures whether configured ACLs and zone policies are bypassed during
    /// tracing and reported as [`TraceHopStep::FilterSkipped`] (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Enables Unicast Reverse Path Forwarding (uRPF) verification using `urpf` (#8078).
    #[must_use]
    pub const fn with_urpf(mut self, urpf: &'a UrpfConfig) -> Self {
        self.urpf = Some(urpf);
        self
    }

    /// Attaches Junos `from interface` / `from interface-group` filter match context (#6186).
    #[must_use]
    pub const fn with_interface_filter_context(mut self, ctx: &'a InterfaceFilterContext) -> Self {
        self.interface_filter_ctx = Some(ctx);
        self
    }

    /// Overrides the maximum hop cap per trace branch.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Infers the source IP address for a packet originating at `start` toward `dst_ip`
    /// when `src_ip` is omitted (#2292).
    ///
    /// Selection precedence:
    /// 1. If `start` is [`StartLocation::Interface`], that interface's primary IP matching
    ///    `dst_ip`'s address family.
    /// 2. The primary IP of the egress interface chosen by the matching FIB route for
    ///    `dst_ip` in the start `(node, vrf)`.
    /// 3. An enabled loopback interface IP in the same VRF.
    /// 4. Any enabled interface IP in the same VRF (or host IP if `start` is a host).
    #[must_use]
    pub fn infer_source_ip(&self, start: &StartLocation, dst_ip: IpAddr) -> Option<IpAddr> {
        let is_v6 = dst_ip.is_ipv6();
        let (node, vrf, start_iface) = self.resolve_start(start)?;

        if let Some(host) = self.dataplane.snapshot().host(&node) {
            return if is_v6 {
                host.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr()))
            } else {
                host.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr()))
            };
        }

        let device = self.dataplane.snapshot().device(&node)?;
        let iface_first_ip = |iface: &hier_config_ir::NeutralInterface| -> Option<IpAddr> {
            if is_v6 {
                iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
            } else {
                iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
            }
        };
        let iface_primary_ip = |iface_name: &str| -> Option<IpAddr> {
            let iface = device.neutral.interfaces.get(iface_name)?;
            iface.is_enabled().then(|| iface_first_ip(iface)).flatten()
        };

        // 1. Explicit start interface IP if starting on an interface.
        if let Some(iface_name) = start_iface.as_deref()
            && let Some(ip) = iface_primary_ip(iface_name)
        {
            return Some(ip);
        }

        // 2. Egress interface IP of the matching FIB route in (node, vrf).
        if let Some(egress_ip) = self.fib_egress_source_ip(&node, &vrf, dst_ip, iface_primary_ip) {
            return Some(egress_ip);
        }

        // 3. Enabled loopback interface IP in the same VRF.
        let mut fallback_ip: Option<IpAddr> = None;
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
                continue;
            }
            let Some(ip) = iface_first_ip(iface) else {
                continue;
            };
            if is_loopback_interface_name(&iface.name) {
                return Some(ip);
            }
            if fallback_ip.is_none() {
                fallback_ip = Some(ip);
            }
        }

        // 4. Arbitrary enabled interface IP in the same VRF.
        fallback_ip
    }

    fn fib_egress_source_ip(
        &self,
        node: &str,
        start_vrf: &str,
        dst_ip: IpAddr,
        iface_primary_ip: impl Fn(&str) -> Option<IpAddr>,
    ) -> Option<IpAddr> {
        let mut curr_vrf = start_vrf.to_string();
        let mut visited_vrfs = BTreeSet::new();
        while visited_vrfs.insert(curr_vrf.clone()) {
            let actions = self
                .dataplane
                .vrf_fib(node, &curr_vrf)
                .and_then(|fib| fib.lookup(dst_ip))?;
            let mut next_vrf_candidate: Option<String> = None;
            for action in actions {
                match action {
                    FibAction::Forward { egress_iface, .. } => {
                        if let Some(ip) = iface_primary_ip(egress_iface) {
                            return Some(ip);
                        }
                    }
                    FibAction::DeliverToSubnet { iface } => {
                        if let Some(ip) = iface_primary_ip(iface) {
                            return Some(ip);
                        }
                    }
                    FibAction::NextVrf(next) => {
                        if next_vrf_candidate.is_none() {
                            next_vrf_candidate = Some(next.clone());
                        }
                    }
                    FibAction::Accept | FibAction::DropNullRoute => {}
                }
            }
            if let Some(next) = next_vrf_candidate {
                curr_vrf = next;
            } else {
                break;
            }
        }
        None
    }

    /// Traces a flow from `start` toward `dst_ip`, inferring `src_ip` via
    /// [`Self::infer_source_ip`] when `src_ip` is `None` (#2292).
    ///
    /// Returns `(resolved_src_ip, traces)`. If `src_ip` cannot be inferred, returns
    /// `(None, vec![Trace { disposition: InsufficientInfo, hops: vec![] }])`.
    pub fn trace_with_optional_src(
        &self,
        start: &StartLocation,
        src_ip: Option<IpAddr>,
        dst_ip: IpAddr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> (Option<IpAddr>, Vec<Trace>) {
        let Some(resolved_src) = src_ip.or_else(|| self.infer_source_ip(start, dst_ip)) else {
            return (
                None,
                vec![Trace {
                    disposition: FlowDisposition::InsufficientInfo,
                    hops: Vec::new(),
                }],
            );
        };
        let flow = Flow {
            src_ip: resolved_src,
            dst_ip,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: if ip_protocol == 1 {
                8
            } else if ip_protocol == 58 {
                128
            } else {
                0
            },
            icmp_code: 0,
            tcp_flags: if ip_protocol == 6 {
                TcpFlags::from_bits(TcpFlags::SYN)
            } else {
                TcpFlags::NONE
            },
        };
        (Some(resolved_src), self.trace(start, flow))
    }

    /// Traces `flow` starting at `start`, returning all deterministic ECMP [`Trace`] branches.
    pub fn trace(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::default(), None)
    }

    fn resolve_start_node_vrf<'b>(&'b self, start: &'b StartLocation) -> (&'b str, &'b str) {
        match start {
            StartLocation::NodeVrf { node, vrf } => (node.as_str(), vrf.as_str()),
            StartLocation::Interface { node, interface } => {
                let vrf = self
                    .dataplane
                    .snapshot()
                    .device(node)
                    .and_then(|d| d.neutral.interfaces.get(interface))
                    .and_then(|i| i.vrf())
                    .unwrap_or("default");
                (node.as_str(), vrf)
            }
        }
    }

    fn device_owns_ip(&self, node: &str, vrf: Option<&str>, dst_ip: IpAddr) -> bool {
        self.dataplane.snapshot().device(node).is_some_and(|d| {
            d.neutral.interfaces.values().any(|i| {
                vrf.is_none_or(|v| i.vrf().unwrap_or("default") == v)
                    && (i
                        .ipv4_addresses()
                        .iter()
                        .any(|p| IpAddr::V4(p.addr()) == dst_ip)
                        || i.ipv6_addresses()
                            .iter()
                            .any(|p| IpAddr::V6(p.addr()) == dst_ip))
            })
        })
    }

    fn finish_encap_egress_trace(
        &self,
        mut hops: Vec<TraceHop>,
        cur_node: String,
        target_vrf: String,
        mut steps: Vec<TraceHopStep>,
        flow: Flow,
        check_vrf: bool,
    ) -> Vec<Trace> {
        if self.device_owns_ip(
            &cur_node,
            check_vrf.then_some(target_vrf.as_str()),
            flow.dst_ip,
        ) {
            steps.push(TraceHopStep::Accepted {
                vrf: target_vrf.clone(),
            });
            return finish_hop_trace(
                hops,
                cur_node,
                &target_vrf,
                steps,
                FlowDisposition::Accepted,
            );
        }
        if !steps.is_empty() {
            hops.push(TraceHop {
                node: cur_node.clone(),
                vrf: target_vrf.clone(),
                steps,
            });
        }
        let tail = self.trace(
            &StartLocation::NodeVrf {
                node: cur_node,
                vrf: target_vrf,
            },
            flow,
        );
        tail.into_iter()
            .map(|mut t| {
                let mut full = hops.clone();
                full.append(&mut t.hops);
                Trace {
                    disposition: t.disposition,
                    hops: full,
                }
            })
            .collect()
    }

    /// Traces `flow` through the converged `SRv6` dataplane (`H.Encaps.Red`, RFC 9800 `uSID`
    /// `NEXT-C-SID` shift-and-forward, RFC 9252 L3VPN `uDT4`/`uDT6`/`uDT46` decapsulation, and
    /// RFC 9855 `SRv6` TI-LFA fast-reroute cutover when `failed_edges` contains a primary link).
    ///
    /// Falls back to [`Self::trace`] when `SRv6` is inactive or no headend entry matches at `start`.
    #[allow(clippy::too_many_lines, clippy::assigning_clones)]
    pub fn trace_srv6(
        &self,
        start: &StartLocation,
        flow: Flow,
        color: Option<u32>,
        failed_edges: &[(String, String)],
        fast_reroute: bool,
    ) -> Vec<Trace> {
        let srv6 = self.dataplane.srv6();
        if !srv6.is_active {
            return self.trace(start, flow);
        }
        let (start_node, start_vrf) = self.resolve_start_node_vrf(start);
        let Some(headend) = srv6.lookup_headend(start_node, start_vrf, flow.dst_ip, color) else {
            return self.trace(start, flow);
        };
        let Some(&first_da) = headend.carriers.first() else {
            return self.trace(start, flow);
        };

        let mut hops = Vec::new();
        let mut start_steps = Vec::new();
        let mut carriers = headend.carriers.clone();
        let mut carrier_idx = 0usize;
        let mut cur_da = first_da;

        let (egress_iface, next_node) = if failed_edges
            .iter()
            .any(|(n, i)| n == start_node && i == &headend.first_hop_iface)
        {
            if fast_reroute
                && let Some(frr) = srv6.ti_lfa_backups.iter().find(|b| {
                    b.plr == start_node
                        && b.protected_iface == headend.first_hop_iface
                        && b.dest_node == headend.egress_node
                })
                && let Some(&repair_da) = frr.usid_carriers.first()
            {
                start_steps.push(TraceHopStep::Srv6FastRerouted {
                    protected_iface: frr.protected_iface.clone(),
                    backup_iface: frr.backup_iface.clone(),
                    repair_sids: frr.usid_carriers.clone(),
                    protection: frr.protection,
                });
                let mut combined = frr.usid_carriers.clone();
                combined.extend(carriers.iter().copied());
                carriers = combined;
                cur_da = repair_da;
                (frr.backup_iface.clone(), frr.backup_neighbor.clone())
            } else {
                return finish_hop_trace(
                    hops,
                    start_node.to_string(),
                    start_vrf,
                    start_steps,
                    FlowDisposition::InsufficientInfo,
                );
            }
        } else {
            (
                headend.first_hop_iface.clone(),
                headend.first_hop_node.clone(),
            )
        };

        start_steps.push(TraceHopStep::Srv6Encapsulated {
            outer_src: headend.outer_src,
            outer_dst: cur_da,
            srh_sids: carriers.get(1..).unwrap_or(&[]).to_vec(),
            behavior: "H.Encaps.Red".to_string(),
        });
        start_steps.push(TraceHopStep::Transmitted {
            egress_iface,
            next_hop_node: next_node.clone(),
            next_hop_iface: String::new(),
        });
        hops.push(TraceHop {
            node: start_node.to_string(),
            vrf: start_vrf.to_string(),
            steps: start_steps,
        });

        let mut cur_node = next_node;
        let mut visited = BTreeSet::new();

        for _ in 0..MAX_TRACEROUTE_HOPS {
            if !visited.insert((cur_node.clone(), cur_da, carrier_idx)) {
                return finish_hop_trace(
                    hops,
                    cur_node,
                    "default",
                    vec![TraceHopStep::LoopDetected],
                    FlowDisposition::Loop,
                );
            }

            let mut steps = Vec::new();
            // 1. Check local SRv6 MySID table on `cur_node`.
            if let Some(sid_entry) = srv6.lookup_local_sid(&cur_node, cur_da) {
                match sid_entry.behavior {
                    hier_config_ir::Srv6Behavior::EndDt4
                    | hier_config_ir::Srv6Behavior::UDt4
                    | hier_config_ir::Srv6Behavior::EndDt6
                    | hier_config_ir::Srv6Behavior::UDt6
                    | hier_config_ir::Srv6Behavior::EndDt46
                    | hier_config_ir::Srv6Behavior::UDt46 => {
                        let target_vrf = sid_entry
                            .vrf
                            .clone()
                            .unwrap_or_else(|| headend.egress_vrf.clone());
                        steps.push(TraceHopStep::Srv6Decapsulated {
                            sid: cur_da,
                            vrf: target_vrf.clone(),
                        });
                        return self.finish_encap_egress_trace(
                            hops, cur_node, target_vrf, steps, flow, true,
                        );
                    }
                    hier_config_ir::Srv6Behavior::UN | hier_config_ir::Srv6Behavior::End => {
                        let next_da =
                            advance_srv6_da(cur_da, sid_entry.format, &carriers, &mut carrier_idx);
                        let sl = u8::try_from(carriers.len().saturating_sub(carrier_idx + 1))
                            .unwrap_or(0);
                        steps.push(TraceHopStep::Srv6SidExecuted {
                            sid: cur_da,
                            behavior: sid_entry.behavior,
                            next_dst: next_da,
                            segments_left: sl,
                        });
                        if let Some(nda) = next_da {
                            cur_da = nda;
                            hops.push(TraceHop {
                                node: cur_node.clone(),
                                vrf: "default".to_string(),
                                steps,
                            });
                            continue;
                        }
                        steps.push(TraceHopStep::Accepted {
                            vrf: "default".to_string(),
                        });
                        return finish_hop_trace(
                            hops,
                            cur_node,
                            "default",
                            steps,
                            FlowDisposition::Accepted,
                        );
                    }
                    hier_config_ir::Srv6Behavior::UA | hier_config_ir::Srv6Behavior::EndX => {
                        let next_da =
                            advance_srv6_da(cur_da, sid_entry.format, &carriers, &mut carrier_idx)
                                .unwrap_or(cur_da);
                        let sl = u8::try_from(carriers.len().saturating_sub(carrier_idx + 1))
                            .unwrap_or(0);
                        steps.push(TraceHopStep::Srv6SidExecuted {
                            sid: cur_da,
                            behavior: sid_entry.behavior,
                            next_dst: Some(next_da),
                            segments_left: sl,
                        });
                        let Some(ref next) = sid_entry.next_hop_node else {
                            return single_trace(FlowDisposition::InsufficientInfo, hops);
                        };
                        steps.push(TraceHopStep::Transmitted {
                            egress_iface: sid_entry.egress_iface.clone().unwrap_or_default(),
                            next_hop_node: next.clone(),
                            next_hop_iface: String::new(),
                        });
                        hops.push(TraceHop {
                            node: cur_node,
                            vrf: "default".to_string(),
                            steps,
                        });
                        cur_da = next_da;
                        cur_node = next.clone();
                        continue;
                    }
                    _ => {}
                }
            }

            // 2. Native IPv6 locator forwarding (no MPLS required in core!).
            let Some(route) = srv6.lookup_locator_route(&cur_node, cur_da) else {
                return finish_hop_trace(
                    hops,
                    cur_node,
                    "default",
                    steps,
                    FlowDisposition::NoRoute,
                );
            };
            steps.push(TraceHopStep::Transmitted {
                egress_iface: route.egress_iface.clone(),
                next_hop_node: route.next_hop_node.clone(),
                next_hop_iface: String::new(),
            });
            hops.push(TraceHop {
                node: cur_node,
                vrf: "default".to_string(),
                steps,
            });
            cur_node = route.next_hop_node.clone();
        }

        single_trace(FlowDisposition::Loop, hops)
    }

    /// Traces `flow` through the converged MPLS dataplane (LDP, SR-MPLS, RSVP-TE, SR-TE/ODN,
    /// and RFC 9855 TI-LFA fast-reroute cutover when `failed_edges` contains a primary link).
    ///
    /// Transit P routers switch strictly on the top MPLS label in the LFIB (BGP-free core,
    /// bypassing transit IP FIB, IP ACLs, NAT, and PBR). Falls back to [`Self::trace`] when
    /// no MPLS FTN matches at `start`.
    #[allow(clippy::too_many_lines, clippy::assigning_clones)]
    pub fn trace_mpls(
        &self,
        start: &StartLocation,
        flow: Flow,
        color: Option<u32>,
        failed_edges: &[(String, String)],
        fast_reroute: bool,
    ) -> Vec<Trace> {
        let mpls = self.dataplane.mpls();
        if !mpls.is_active {
            return self.trace(start, flow);
        }
        let (start_node, start_vrf) = self.resolve_start_node_vrf(start);
        let Some(ftn) = mpls.lookup_ftn(start_node, start_vrf, flow.dst_ip, color) else {
            return self.trace(start, flow);
        };

        let mut hops = Vec::new();
        let mut start_steps = Vec::new();
        let mut stack: Vec<u32> = Vec::new(); // top of stack = stack.last()

        let Some(prim) = ftn.primary.first() else {
            return single_trace(FlowDisposition::NoRoute, hops);
        };
        let Some(chosen_action) = select_mpls_action(
            prim,
            &ftn.backup_frr,
            start_node,
            failed_edges,
            fast_reroute,
            &mut start_steps,
        ) else {
            return finish_hop_trace(
                hops,
                start_node.to_string(),
                start_vrf,
                start_steps,
                FlowDisposition::InsufficientInfo,
            );
        };
        let cur_next = chosen_action.next_hop_node().map(str::to_string);

        match chosen_action {
            crate::mpls::NhlfeAction::Push {
                labels,
                egress_iface,
                ..
            } => {
                start_steps.push(TraceHopStep::MplsLabelPushed {
                    labels: labels.clone(),
                    protocol: ftn.protocol,
                    fec: format!("{}", ftn.prefix),
                });
                start_steps.push(TraceHopStep::Transmitted {
                    egress_iface: egress_iface.clone(),
                    next_hop_node: cur_next.clone().unwrap_or_default(),
                    next_hop_iface: String::new(),
                });
                stack.extend(labels.iter().rev().copied());
            }
            crate::mpls::NhlfeAction::PopForward { egress_iface, .. } => {
                start_steps.push(TraceHopStep::Transmitted {
                    egress_iface: egress_iface.clone(),
                    next_hop_node: cur_next.clone().unwrap_or_default(),
                    next_hop_iface: String::new(),
                });
            }
            _ => {}
        }
        hops.push(TraceHop {
            node: start_node.to_string(),
            vrf: start_vrf.to_string(),
            steps: start_steps,
        });

        let Some(mut cur_node) = cur_next else {
            return single_trace(FlowDisposition::InsufficientInfo, hops);
        };

        let mut visited = BTreeSet::new();
        for _ in 0..MAX_TRACEROUTE_HOPS {
            if !visited.insert((cur_node.clone(), stack.clone())) {
                return finish_hop_trace(
                    hops,
                    cur_node,
                    "default",
                    vec![TraceHopStep::LoopDetected],
                    FlowDisposition::Loop,
                );
            }

            let Some(top_label) = stack.pop() else {
                // Label stack empty (PHP arrived at egress PE): accept if owned, else IP trace!
                return self.finish_encap_egress_trace(
                    hops,
                    cur_node,
                    "default".to_string(),
                    Vec::new(),
                    flow,
                    false,
                );
            };

            let Some(lfib_entry) = mpls.lookup_lfib(&cur_node, top_label) else {
                return finish_hop_trace(
                    hops,
                    cur_node,
                    "default",
                    Vec::new(),
                    FlowDisposition::NoRoute,
                );
            };

            let mut steps = Vec::new();
            let Some(prim_act) = lfib_entry.primary.first() else {
                return single_trace(FlowDisposition::NoRoute, hops);
            };
            let Some(act) = select_mpls_action(
                prim_act,
                &lfib_entry.backup_frr,
                &cur_node,
                failed_edges,
                fast_reroute,
                &mut steps,
            ) else {
                return finish_hop_trace(
                    hops,
                    cur_node,
                    "default",
                    steps,
                    FlowDisposition::InsufficientInfo,
                );
            };

            let (egress_iface, next_hop_node) = match act {
                crate::mpls::NhlfeAction::PopAndLookup { vrf } => {
                    steps.push(TraceHopStep::MplsLabelPopped {
                        in_label: top_label,
                        remaining_stack: stack.iter().rev().copied().collect(),
                        disposition: "ultimate_hop".to_string(),
                    });
                    hops.push(TraceHop {
                        node: cur_node.clone(),
                        vrf: vrf.clone(),
                        steps,
                    });
                    continue;
                }
                crate::mpls::NhlfeAction::PopForward {
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    steps.push(TraceHopStep::MplsLabelPopped {
                        in_label: top_label,
                        remaining_stack: stack.iter().rev().copied().collect(),
                        disposition: if stack.is_empty() { "php" } else { "adj_sid" }.to_string(),
                    });
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::Swap {
                    out_label,
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    steps.push(TraceHopStep::MplsLabelSwapped {
                        in_label: top_label,
                        out_label: *out_label,
                        protocol: lfib_entry.protocol,
                    });
                    stack.push(*out_label);
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::SwapAndPush {
                    swap_label,
                    push_labels,
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    steps.push(TraceHopStep::MplsLabelSwapped {
                        in_label: top_label,
                        out_label: *swap_label,
                        protocol: lfib_entry.protocol,
                    });
                    steps.push(TraceHopStep::MplsLabelPushed {
                        labels: push_labels.clone(),
                        protocol: lfib_entry.protocol,
                        fec: lfib_entry.fec.clone(),
                    });
                    stack.push(*swap_label);
                    stack.extend(push_labels.iter().rev().copied());
                    (egress_iface.as_str(), next_hop_node)
                }
                crate::mpls::NhlfeAction::Push {
                    labels,
                    egress_iface,
                    next_hop_node,
                    ..
                } => {
                    steps.push(TraceHopStep::MplsLabelPushed {
                        labels: labels.clone(),
                        protocol: lfib_entry.protocol,
                        fec: lfib_entry.fec.clone(),
                    });
                    stack.extend(labels.iter().rev().copied());
                    (egress_iface.as_str(), next_hop_node)
                }
            };

            steps.push(TraceHopStep::Transmitted {
                egress_iface: egress_iface.to_string(),
                next_hop_node: next_hop_node.clone().unwrap_or_default(),
                next_hop_iface: String::new(),
            });
            hops.push(TraceHop {
                node: cur_node,
                vrf: "default".to_string(),
                steps,
            });
            let Some(next) = next_hop_node else {
                return single_trace(FlowDisposition::InsufficientInfo, hops);
            };
            cur_node = next.to_owned();
        }

        single_trace(FlowDisposition::Loop, hops)
    }

    /// Traces `flow` starting at `start` with an initial 6-bit IP DSCP value.
    pub fn trace_with_dscp(&self, start: &StartLocation, flow: Flow, dscp: u8) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::with_dscp(dscp), None)
    }

    /// Traces `flow` starting at `start` with explicit initial [`PacketMeta`].
    pub fn trace_with_meta(
        &self,
        start: &StartLocation,
        flow: Flow,
        meta: PacketMeta,
    ) -> Vec<Trace> {
        self.trace_internal(start, flow, meta, None)
    }

    /// Traces `flow` starting at `start` while recording new stateful firewall sessions
    /// and matching return flows against `sessions`.
    pub fn trace_with_sessions(
        &self,
        start: &StartLocation,
        flow: Flow,
        sessions: &mut FirewallSessionTable,
    ) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::default(), Some(sessions))
    }

    /// Traces `flow` in the forward direction, captures stateful firewall and NAT sessions
    /// created along the forward path, and automatically traces the return flow using the
    /// post-NAT final packet header so stateful return traffic and reverse NAT translation
    /// succeed cleanly (#8859, #8904).
    pub fn trace_bidirectional(
        &self,
        start: &StartLocation,
        flow: Flow,
    ) -> Vec<BidirectionalTraceResult> {
        let mut sessions = FirewallSessionTable::new();
        let forward_traces = self.trace_with_sessions(start, flow, &mut sessions);
        let mut out = Vec::with_capacity(forward_traces.len());

        for fwd in forward_traces {
            if let Some(rev_start) = reverse_start_for_trace(&fwd) {
                let effective_fwd = effective_final_flow_for_trace(flow, &fwd, &sessions);
                let rev_flow = build_return_flow(effective_fwd);
                let mut rev_sessions = sessions.clone();
                let rev_traces = self.trace_with_sessions(&rev_start, rev_flow, &mut rev_sessions);
                out.push(BidirectionalTraceResult {
                    forward_flow: flow,
                    forward_trace: fwd,
                    reverse_flow: Some(rev_flow),
                    reverse_traces: rev_traces,
                    sessions: rev_sessions,
                });
            } else {
                out.push(BidirectionalTraceResult {
                    forward_flow: flow,
                    forward_trace: fwd,
                    reverse_flow: None,
                    reverse_traces: Vec::new(),
                    sessions: sessions.clone(),
                });
            }
        }
        out
    }

    fn trace_internal(
        &self,
        start: &StartLocation,
        flow: Flow,
        meta: PacketMeta,
        sessions: Option<&mut FirewallSessionTable>,
    ) -> Vec<Trace> {
        if flow.src_ip.is_ipv6() != flow.dst_ip.is_ipv6() {
            return single_trace(FlowDisposition::InsufficientInfo, Vec::new());
        }
        let Some((node, vrf, ingress_iface)) = self.resolve_start(start) else {
            return single_trace(FlowDisposition::InsufficientInfo, Vec::new());
        };
        let mut ctx = TraceCtx {
            visited: BTreeSet::new(),
            hops: Vec::new(),
            results: Vec::new(),
            sessions,
        };
        self.visit_hop(
            &node,
            &vrf,
            ingress_iface.as_deref(),
            flow,
            meta,
            0,
            &mut ctx,
        );
        ctx.results
    }

    fn resolve_start(&self, start: &StartLocation) -> Option<(String, String, Option<String>)> {
        resolve_start_location(self.dataplane, start)
    }

    fn interface_vrf(&self, node: &str, interface: &str) -> Option<String> {
        lookup_interface_vrf(self.dataplane, node, interface)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn visit_hop(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        mut flow: Flow,
        mut meta: PacketMeta,
        depth: usize,
        ctx: &mut TraceCtx<'_>,
    ) {
        let key: VisitKey = (
            node.to_string(),
            vrf.to_string(),
            ingress_iface.map(ToString::to_string),
        );
        if depth >= self.max_hops || ctx.visited.contains(&key) {
            ctx.push_terminal(
                node,
                vrf,
                vec![TraceHopStep::LoopDetected],
                FlowDisposition::Loop,
            );
            return;
        }

        let mut steps = Vec::new();
        if let Some(iface) = ingress_iface {
            steps.push(TraceHopStep::EnteredInterface {
                interface: iface.to_string(),
            });

            // Linux `tc` ingress filters run before netfilter/ACL/routing.
            if let Some(device) = self.dataplane.snapshot().device(node)
                && device
                    .vendor_ext
                    .as_deref()
                    .is_some_and(|ve| !ve.data().linux_tc.filters.is_empty())
            {
                let tc_res = eval_tc_filters(device, iface, TcDirection::Ingress, flow, meta);
                record_tc_nat_steps(&tc_res.nat_transforms, "ingress", iface, &mut steps);
                flow = tc_res.flow;
                meta = tc_res.meta;
                if tc_res.dropped {
                    steps.push(TraceHopStep::TcDropped {
                        interface: iface.to_string(),
                        direction: TcDirection::Ingress,
                        priority: tc_res.drop_priority.unwrap_or(0),
                    });
                    ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
                    return;
                }
                if let Some(target_iface) = tc_res.redirect_iface {
                    steps.push(TraceHopStep::TcRedirected {
                        from_iface: iface.to_string(),
                        target_iface: target_iface.clone(),
                    });
                    ctx.visited.insert(key.clone());
                    self.handle_forward(
                        node,
                        vrf,
                        ingress_iface,
                        &target_iface,
                        None,
                        flow,
                        meta,
                        depth,
                        steps,
                        ctx,
                    );
                    ctx.visited.remove(&key);
                    return;
                }
            }

            meta = self.apply_linux_mangle(node, Some(iface), flow, meta);

            if !self.check_urpf(node, vrf, iface, flow, &mut steps) {
                ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
                return;
            }

            if !self.check_interface_acl(
                node,
                iface,
                true,
                flow,
                &mut meta,
                ctx.sessions.as_deref(),
                &mut steps,
            ) {
                ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
                return;
            }

            self.record_cbac_session(node, iface, false, flow, ctx.sessions.as_deref_mut());
        } else {
            meta = self.apply_linux_mangle(node, None, flow, meta);
        }

        let pre_dnat_flow = flow;
        let flow = self.apply_nat_step(
            node,
            vrf,
            ingress_iface,
            NatDirection::Destination,
            flow,
            ctx.sessions.as_deref_mut(),
            &mut steps,
        );
        meta.pre_dnat_flow = (flow != pre_dnat_flow).then_some(pre_dnat_flow);
        if let Some(iface) = ingress_iface
            && flow != pre_dnat_flow
        {
            self.record_cbac_session(node, iface, false, flow, ctx.sessions.as_deref_mut());
        }

        ctx.visited.insert(key.clone());

        if let Some(iface) = ingress_iface
            && let Some(pbr_action) = eval_concrete_pbr(self.dataplane, node, vrf, iface, flow)
        {
            self.execute_pbr_action(
                node,
                vrf,
                ingress_iface,
                &pbr_action,
                flow,
                meta,
                depth,
                &steps,
                ctx,
            );
            ctx.visited.remove(&key);
            return;
        }

        if let Some(lb_decision) = eval_concrete_lb(self.dataplane, node, vrf, flow) {
            self.execute_lb_decision(
                node,
                vrf,
                ingress_iface,
                lb_decision,
                meta,
                depth,
                &steps,
                ctx,
            );
            ctx.visited.remove(&key);
            return;
        }

        // Linux policy routing (`ip rule`) table selection / blackhole / unreachable.
        if let Some((priority, decision)) =
            eval_linux_policy_rules(self.dataplane, node, ingress_iface, flow, meta)
        {
            match decision {
                LinuxPolicyDecision::Blackhole => {
                    steps.push(TraceHopStep::LinuxPolicyRuleMatched {
                        priority,
                        table: None,
                    });
                    self.execute_fib_action(
                        node,
                        vrf,
                        ingress_iface,
                        &FibAction::DropNullRoute,
                        flow,
                        meta,
                        depth,
                        &steps,
                        ctx,
                    );
                    ctx.visited.remove(&key);
                    return;
                }
                LinuxPolicyDecision::Unreachable => {
                    steps.push(TraceHopStep::LinuxPolicyRuleMatched {
                        priority,
                        table: None,
                    });
                    steps.push(TraceHopStep::NoRoute {
                        vrf: vrf.to_string(),
                    });
                    ctx.push_terminal(node, vrf, steps, FlowDisposition::NoRoute);
                    ctx.visited.remove(&key);
                    return;
                }
                LinuxPolicyDecision::LookupTable(target_vrf) => {
                    steps.push(TraceHopStep::LinuxPolicyRuleMatched {
                        priority,
                        table: Some(target_vrf.clone()),
                    });
                    if let Some(actions) = self
                        .dataplane
                        .vrf_fib(node, &target_vrf)
                        .and_then(|fib| fib.lookup(flow.dst_ip))
                    {
                        for action in actions {
                            self.execute_fib_action(
                                node,
                                &target_vrf,
                                ingress_iface,
                                action,
                                flow,
                                meta,
                                depth,
                                &steps,
                                ctx,
                            );
                        }
                        ctx.visited.remove(&key);
                        return;
                    }
                }
            }
        }

        self.route_via_fib(node, vrf, ingress_iface, flow, meta, depth, &steps, ctx);
        ctx.visited.remove(&key);
    }

    fn apply_linux_mangle(
        &self,
        node: &str,
        ingress_iface: Option<&str>,
        flow: Flow,
        meta: PacketMeta,
    ) -> PacketMeta {
        if let Some(device) = self.dataplane.snapshot().device(node)
            && device
                .vendor_ext
                .as_deref()
                .is_some_and(|ve| !ve.data().linux_mangle_rules.is_empty())
        {
            eval_linux_mangle(device, ingress_iface, flow, meta)
        } else {
            meta
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn route_via_fib(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some(actions) = self
            .dataplane
            .vrf_fib(node, vrf)
            .and_then(|fib| fib.lookup(flow.dst_ip))
        else {
            let mut branch_steps = steps.to_vec();
            branch_steps.push(TraceHopStep::NoRoute {
                vrf: vrf.to_string(),
            });
            ctx.push_terminal(node, vrf, branch_steps, FlowDisposition::NoRoute);
            return;
        };

        for action in actions {
            self.execute_fib_action(
                node,
                vrf,
                ingress_iface,
                action,
                flow,
                meta,
                depth,
                steps,
                ctx,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_lb_decision(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        decision: ConcreteLbDecision,
        meta: PacketMeta,
        depth: usize,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        match decision {
            ConcreteLbDecision::DeniedBySourceAcl {
                acl_name,
                matched_line,
            } => {
                let mut steps = base_steps.to_vec();
                steps.push(TraceHopStep::DeniedByIngressAcl {
                    acl_name,
                    matched_line,
                });
                ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
            }
            ConcreteLbDecision::NoHealthyMembers => {
                let mut steps = base_steps.to_vec();
                steps.push(TraceHopStep::NoRoute {
                    vrf: vrf.to_string(),
                });
                ctx.push_terminal(node, vrf, steps, FlowDisposition::NoRoute);
            }
            ConcreteLbDecision::FanOut(branches) => {
                for branch in branches {
                    let mut steps = base_steps.to_vec();
                    steps.push(TraceHopStep::LoadBalanced {
                        virtual_server: branch.virtual_server,
                        pool: branch.pool,
                        vip: branch.vip,
                        member_ip: branch.member_ip,
                        member_port: branch.member_port,
                        snat_ip: branch.snat_ip,
                    });
                    if let Some(action) = &branch.fib_action {
                        self.execute_fib_action(
                            node,
                            vrf,
                            ingress_iface,
                            action,
                            branch.rewritten_flow,
                            meta,
                            depth,
                            &steps,
                            ctx,
                        );
                    } else {
                        steps.push(TraceHopStep::NoRoute {
                            vrf: vrf.to_string(),
                        });
                        ctx.push_terminal(node, vrf, steps, FlowDisposition::NoRoute);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_pbr_action(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        pbr_action: &ResolvedPbrAction,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let single;
        let actions: &[FibAction] = match pbr_action {
            ResolvedPbrAction::Drop => {
                single = [FibAction::DropNullRoute];
                &single
            }
            ResolvedPbrAction::NextVrf(next_vrf) => {
                single = [FibAction::NextVrf(next_vrf.clone())];
                &single
            }
            ResolvedPbrAction::Forward(pbr_actions) => pbr_actions,
        };
        for action in actions {
            self.execute_fib_action(
                node,
                vrf,
                ingress_iface,
                action,
                flow,
                meta,
                depth,
                steps,
                ctx,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_fib_action(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        action: &FibAction,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let mut steps = base_steps.to_vec();
        steps.push(TraceHopStep::Routed {
            vrf: vrf.to_string(),
            action: action.clone(),
        });

        match action {
            FibAction::Accept => {
                if !self.check_accept_zone_policy(
                    node,
                    vrf,
                    ingress_iface,
                    flow,
                    meta,
                    ctx.sessions.as_deref_mut(),
                    &mut steps,
                ) {
                    ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
                    return;
                }
                if self.ignore_filters {
                    if let Some(acl_name) = self.junos_protect_re_acl_name(
                        node,
                        vrf,
                        ingress_iface,
                        flow.dst_ip.is_ipv6(),
                    ) {
                        steps.push(TraceHopStep::FilterSkipped {
                            filter_name: acl_name,
                            direction: "protect_re".to_string(),
                        });
                    }
                } else if let Some((acl_name, res)) =
                    self.eval_junos_protect_re_filter(node, vrf, ingress_iface, flow, meta)
                {
                    if res.action == AclAction::Deny {
                        steps.push(TraceHopStep::DeniedByIngressAcl {
                            acl_name,
                            matched_line: res.matched_line,
                        });
                        ctx.push_terminal(node, vrf, steps, FlowDisposition::DeniedIn);
                        return;
                    }
                    steps.push(TraceHopStep::PermittedByIngressAcl {
                        acl_name,
                        matched_line: res.matched_line,
                    });
                }
                steps.push(TraceHopStep::Accepted {
                    vrf: vrf.to_string(),
                });
                ctx.push_terminal(node, vrf, steps, FlowDisposition::Accepted);
            }
            FibAction::DropNullRoute => {
                steps.push(TraceHopStep::NullRouted {
                    vrf: vrf.to_string(),
                });
                ctx.push_terminal(node, vrf, steps, FlowDisposition::NullRouted);
            }
            FibAction::NextVrf(next_vrf) => {
                ctx.hops.push(TraceHop {
                    node: node.to_string(),
                    vrf: vrf.to_string(),
                    steps,
                });
                self.visit_hop(node, next_vrf, None, flow, meta, depth + 1, ctx);
                ctx.hops.pop();
            }
            FibAction::DeliverToSubnet { iface } => {
                self.handle_deliver_to_subnet(
                    node,
                    vrf,
                    ingress_iface,
                    iface,
                    flow,
                    meta,
                    depth,
                    steps,
                    ctx,
                );
            }
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => {
                self.handle_forward(
                    node,
                    vrf,
                    ingress_iface,
                    egress_iface,
                    *arp_ip,
                    flow,
                    meta,
                    depth,
                    steps,
                    ctx,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_egress_pipeline(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flow: Flow,
        mut meta: PacketMeta,
        steps: &mut Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) -> Option<(Flow, PacketMeta, String)> {
        if !self.check_zone_policy(
            node,
            ingress_iface,
            egress_iface,
            flow,
            meta,
            ctx.sessions.as_deref_mut(),
            steps,
        ) {
            ctx.push_terminal(node, vrf, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        }
        let pre_snat_flow = flow;
        let flow = self.apply_nat_step(
            node,
            vrf,
            Some(egress_iface),
            NatDirection::Source,
            flow,
            ctx.sessions.as_deref_mut(),
            steps,
        );
        if !self.check_interface_acl(
            node,
            egress_iface,
            false,
            flow,
            &mut meta,
            ctx.sessions.as_deref(),
            steps,
        ) {
            ctx.push_terminal(node, vrf, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        }
        self.record_cbac_session(node, egress_iface, true, flow, ctx.sessions.as_deref_mut());
        if flow != pre_snat_flow {
            self.record_cbac_session(
                node,
                egress_iface,
                true,
                pre_snat_flow,
                ctx.sessions.as_deref_mut(),
            );
        }
        let Some(res) = self.apply_egress_tc(node, egress_iface, flow, meta, steps) else {
            ctx.push_terminal(node, vrf, std::mem::take(steps), FlowDisposition::DeniedOut);
            return None;
        };
        Some(res)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_resolve_static_arp(
        &self,
        node: &str,
        vrf: &str,
        effective_iface: &str,
        target_ip: IpAddr,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        steps: &mut Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let Some(arp_res) =
            resolve_static_arp_target(self.dataplane, node, effective_iface, target_ip)
        else {
            return false;
        };
        match arp_res {
            StaticArpResolution::Peers {
                egress_iface: resolved_iface,
                peers,
            } => {
                self.transmit_iter(
                    node,
                    vrf,
                    &resolved_iface,
                    peers.iter().map(|p| (p, vrf, &[][..])),
                    flow,
                    meta,
                    depth,
                    steps,
                    ctx,
                );
            }
            StaticArpResolution::Deliver {
                egress_iface: resolved_iface,
            } => {
                steps.push(TraceHopStep::DeliveredToSubnet {
                    egress_iface: resolved_iface,
                });
                ctx.push_terminal(
                    node,
                    vrf,
                    std::mem::take(steps),
                    FlowDisposition::DeliveredToSubnet,
                );
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_deliver_to_subnet(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        iface: &str,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some((flow, meta, effective_iface)) = self.apply_egress_pipeline(
            node,
            vrf,
            ingress_iface,
            iface,
            flow,
            meta,
            &mut steps,
            ctx,
        ) else {
            return;
        };

        let endpoint = NodeInterface::new(node.to_string(), effective_iface.clone());
        let matching_peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| edge.ip2 == flow.dst_ip)
            .collect();

        if matching_peers.is_empty() {
            self.finish_deliver_without_direct_peer(
                node,
                vrf,
                ingress_iface,
                &effective_iface,
                flow,
                meta,
                depth,
                steps,
                ctx,
            );
            return;
        }

        self.transmit_to_peers(
            node,
            vrf,
            &effective_iface,
            &matching_peers,
            flow,
            meta,
            depth,
            &steps,
            ctx,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_deliver_without_direct_peer(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        effective_iface: &str,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        if self.try_resolve_static_arp(
            node,
            vrf,
            effective_iface,
            flow.dst_ip,
            flow,
            meta,
            depth,
            &mut steps,
            ctx,
        ) {
            return;
        }

        let proxy_peers: Vec<&Layer3Edge> = local_proxy_arp_edges(
            self.dataplane,
            node,
            effective_iface,
            ingress_iface,
            flow.dst_ip.is_ipv6(),
        )
        .into_iter()
        .filter_map(|(edge, peer_if)| {
            let in_peer_subnet = match flow.dst_ip {
                IpAddr::V4(v4) => peer_if.ipv4_addresses().iter().any(|p| p.contains(v4)),
                IpAddr::V6(v6) => peer_if.ipv6_addresses().iter().any(|p| p.contains(v6)),
            };
            (in_peer_subnet && flow.dst_ip != edge.ip1).then_some(edge)
        })
        .collect();
        if !proxy_peers.is_empty() {
            self.transmit_to_peers(
                node,
                vrf,
                effective_iface,
                &proxy_peers,
                flow,
                meta,
                depth,
                &steps,
                ctx,
            );
            return;
        }

        if self.is_ip_owned_in_snapshot(flow.dst_ip) {
            steps.push(TraceHopStep::NeighborUnreachable {
                egress_iface: effective_iface.to_string(),
                arp_ip: flow.dst_ip,
            });
            ctx.push_terminal(node, vrf, steps, FlowDisposition::NeighborUnreachable);
        } else {
            steps.push(TraceHopStep::DeliveredToSubnet {
                egress_iface: effective_iface.to_string(),
            });
            ctx.push_terminal(node, vrf, steps, FlowDisposition::DeliveredToSubnet);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_forward(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        arp_ip: Option<IpAddr>,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        mut steps: Vec<TraceHopStep>,
        ctx: &mut TraceCtx<'_>,
    ) {
        let Some((flow, meta, effective_iface)) = self.apply_egress_pipeline(
            node,
            vrf,
            ingress_iface,
            egress_iface,
            flow,
            meta,
            &mut steps,
            ctx,
        ) else {
            return;
        };

        let endpoint = NodeInterface::new(node.to_string(), effective_iface.clone());
        let peer_is_v6 = arp_ip.map_or_else(|| flow.dst_ip.is_ipv6(), |ip| ip.is_ipv6());
        let all_peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| edge.ip2.is_ipv6() == peer_is_v6)
            .collect();

        if let Some(target_ip) = arp_ip {
            if self
                .try_handle_evpn_vtep_forward(node, vrf, target_ip, flow, meta, depth, &steps, ctx)
            {
                return;
            }
            let matching: Vec<&Layer3Edge> = all_peers
                .into_iter()
                .filter(|edge| edge.ip2 == target_ip)
                .collect();
            if matching.is_empty() {
                if self.try_resolve_static_arp(
                    node,
                    vrf,
                    &effective_iface,
                    target_ip,
                    flow,
                    meta,
                    depth,
                    &mut steps,
                    ctx,
                ) {
                    return;
                }
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: effective_iface,
                    arp_ip: target_ip,
                });
                ctx.push_terminal(node, vrf, steps, FlowDisposition::NeighborUnreachable);
                return;
            }
            self.transmit_to_peers(
                node,
                vrf,
                &effective_iface,
                &matching,
                flow,
                meta,
                depth,
                &steps,
                ctx,
            );
            return;
        }

        // Interface-only static route: prefer exact dst_ip peer, else any L3 neighbor, else ExitsNetwork.
        let exact: Vec<&Layer3Edge> = all_peers
            .iter()
            .copied()
            .filter(|edge| edge.ip2 == flow.dst_ip)
            .collect();
        let chosen = if exact.is_empty() { all_peers } else { exact };
        if chosen.is_empty() {
            steps.push(TraceHopStep::ExitsNetwork {
                egress_iface: effective_iface,
            });
            ctx.push_terminal(node, vrf, steps, FlowDisposition::ExitsNetwork);
            return;
        }

        self.transmit_to_peers(
            node,
            vrf,
            &effective_iface,
            &chosen,
            flow,
            meta,
            depth,
            &steps,
            ctx,
        );
    }

    fn is_ip_owned_in_snapshot(&self, ip: IpAddr) -> bool {
        self.dataplane.is_ip_owned(ip)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_handle_evpn_vtep_forward(
        &self,
        node: &str,
        vrf: &str,
        vtep_ip: IpAddr,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) -> bool {
        let Some(evpn_rib) = self.dataplane.evpn_rib(node) else {
            return false;
        };
        let matching_r5 = evpn_rib
            .type5_routes
            .iter()
            .filter(|r| {
                r.vrf == vrf
                    && r.vtep_ip == vtep_ip
                    && crate::firewall::ip_prefix_contains(r.prefix, flow.dst_ip)
            })
            .max_by_key(|r| r.prefix.prefix_len());
        let Some(r5) = matching_r5 else {
            return false;
        };

        let local_vtep_ip = self
            .dataplane
            .snapshot()
            .device(node)
            .and_then(|dev| {
                dev.neutral
                    .vxlan_vnis()
                    .and_then(|m| {
                        m.values()
                            .find(|cfg| cfg.is_l3 && cfg.vrf.as_deref() == Some(vrf))
                    })
                    .and_then(|cfg| resolve_vtep_ip(&dev.neutral, cfg))
            })
            .unwrap_or(flow.src_ip);

        let outer_flow = Flow {
            src_ip: local_vtep_ip,
            dst_ip: vtep_ip,
            ip_protocol: 17,
            src_port: 49_152,
            dst_port: 4_789,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let underlay_traces = self.trace(
            &StartLocation::NodeVrf {
                node: node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
            },
            outer_flow,
        );

        ctx.hops.push(TraceHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            steps: steps.to_vec(),
        });

        if underlay_traces.is_empty() {
            ctx.results.push(Trace {
                hops: ctx.hops.clone(),
                disposition: FlowDisposition::NoRoute,
            });
            ctx.hops.pop();
            return true;
        }

        for utrace in underlay_traces {
            let prev_len = ctx.hops.len();
            let remote_node = utrace.hops.last().map(|h| h.node.clone());
            ctx.hops.extend(utrace.hops);

            if utrace.disposition == FlowDisposition::Accepted
                && let Some(remote) = remote_node
                && let Some(target_vrf) = self
                    .dataplane
                    .snapshot()
                    .device(&remote)
                    .and_then(|dev| resolve_remote_vtep_vrf(&dev.neutral, r5))
            {
                self.visit_hop(&remote, &target_vrf, None, flow, meta, depth + 1, ctx);
            } else {
                let disp = if utrace.disposition == FlowDisposition::Accepted {
                    FlowDisposition::NoRoute
                } else {
                    utrace.disposition
                };
                ctx.results.push(Trace {
                    hops: ctx.hops.clone(),
                    disposition: disp,
                });
            }
            ctx.hops.truncate(prev_len);
        }

        ctx.hops.pop();
        true
    }

    fn apply_egress_tc(
        &self,
        node: &str,
        iface: &str,
        flow: Flow,
        meta: PacketMeta,
        steps: &mut Vec<TraceHopStep>,
    ) -> Option<(Flow, PacketMeta, String)> {
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return Some((flow, meta, iface.to_string()));
        };
        if device
            .vendor_ext
            .as_deref()
            .is_none_or(|ve| ve.data().linux_tc.filters.is_empty())
        {
            return Some((flow, meta, iface.to_string()));
        }
        let tc_res = eval_tc_filters(device, iface, TcDirection::Egress, flow, meta);
        record_tc_nat_steps(&tc_res.nat_transforms, "egress", iface, steps);
        if tc_res.dropped {
            steps.push(TraceHopStep::TcDropped {
                interface: iface.to_string(),
                direction: TcDirection::Egress,
                priority: tc_res.drop_priority.unwrap_or(0),
            });
            return None;
        }
        if let Some(cid) = tc_res.class_handle {
            steps.push(TraceHopStep::TcClassified {
                interface: iface.to_string(),
                class_handle: cid,
            });
        }
        if let Some(target_iface) = tc_res.redirect_iface {
            steps.push(TraceHopStep::TcRedirected {
                from_iface: iface.to_string(),
                target_iface: target_iface.clone(),
            });
            return Some((tc_res.flow, tc_res.meta, target_iface));
        }
        Some((tc_res.flow, tc_res.meta, iface.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_to_peers(
        &self,
        node: &str,
        vrf: &str,
        egress_iface: &str,
        peers: &[&Layer3Edge],
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        self.transmit_iter(
            node,
            vrf,
            egress_iface,
            peers
                .iter()
                .map(|p| (&p.node2, p.vrf.as_str(), p.inline_nfv_chain.as_slice())),
            flow,
            meta,
            depth,
            base_steps,
            ctx,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn transmit_iter<'b>(
        &self,
        node: &str,
        vrf: &str,
        egress_iface: &str,
        peers: impl IntoIterator<
            Item = (
                &'b NodeInterface,
                &'b str,
                &'b [hier_config_topology::InlineNfvHop],
            ),
        >,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        base_steps: &[TraceHopStep],
        ctx: &mut TraceCtx<'_>,
    ) {
        let next_meta =
            PacketMeta::with_dscp(meta.dscp).with_ttl(meta.effective_ttl().saturating_sub(1));
        for (peer, fallback_vrf, inline_nfv_chain) in peers {
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::Transmitted {
                egress_iface: egress_iface.to_string(),
                next_hop_node: peer.node.clone(),
                next_hop_iface: peer.interface.clone(),
            });
            ctx.hops.push(TraceHop {
                node: node.to_string(),
                vrf: vrf.to_string(),
                steps,
            });
            let mut pushed_nfv_hops = 0usize;
            if !inline_nfv_chain.is_empty() {
                let nfv_eval =
                    eval_concrete_inline_nfv_chain(self.dataplane, inline_nfv_chain, flow);
                pushed_nfv_hops = nfv_eval.hops.len();
                ctx.hops.extend(nfv_eval.hops);
                if !nfv_eval.permitted {
                    ctx.results.push(Trace {
                        disposition: FlowDisposition::DeniedIn,
                        hops: ctx.hops.clone(),
                    });
                    ctx.hops.truncate(ctx.hops.len() - pushed_nfv_hops);
                    ctx.hops.pop();
                    continue;
                }
            }
            let next_vrf = self
                .interface_vrf(&peer.node, &peer.interface)
                .unwrap_or_else(|| fallback_vrf.to_string());
            self.visit_hop(
                &peer.node,
                &next_vrf,
                Some(&peer.interface),
                flow,
                next_meta,
                depth + 1,
                ctx,
            );
            if pushed_nfv_hops > 0 {
                ctx.hops.truncate(ctx.hops.len() - pushed_nfv_hops);
            }
            ctx.hops.pop();
        }
    }

    fn record_cbac_session(
        &self,
        node: &str,
        iface: &str,
        on_egress: bool,
        flow: Flow,
        sessions: Option<&mut FirewallSessionTable>,
    ) {
        let Some(table) = sessions else {
            return;
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return;
        };
        if device.neutral.firewall_sessions().enabled
            && device.neutral.firewall_sessions().match_return_flows
            && device
                .neutral
                .security_zones()
                .is_none_or(BTreeMap::is_empty)
        {
            table.insert_forward_session(node, flow, "conntrack", "conntrack", "conntrack");
        }
        let Some(ext) = device
            .vendor_ext
            .as_deref()
            .map(hier_config_ir::VendorExtension::data)
        else {
            return;
        };
        let group_name = if on_egress {
            ext.interface_cbac_out.get(iface).map(String::as_str)
        } else {
            ext.interface_cbac_in.get(iface).map(String::as_str)
        };
        let Some(group_name) = group_name else {
            return;
        };
        let Some(group) = ext.cbac_groups.get(group_name) else {
            return;
        };
        if group.matches_packet(flow.ip_protocol, flow.src_port, flow.dst_port) {
            table.insert_cbac_session(CbacSessionEntry {
                node: node.to_string(),
                inspected_iface: iface.to_string(),
                inspected_on_egress: on_egress,
                src_ip: flow.src_ip,
                dst_ip: flow.dst_ip,
                ip_protocol: flow.ip_protocol,
                src_port: flow.src_port,
                dst_port: flow.dst_port,
                group_name: group.name.clone(),
            });
        }
    }

    fn check_urpf(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: &str,
        flow: Flow,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let (mode, allow_default) =
            resolve_effective_urpf(self.dataplane, self.urpf, node, ingress_iface);
        if mode == UrpfMode::Disabled {
            return true;
        }
        let passed = self
            .dataplane
            .vrf_fib(node, vrf)
            .and_then(|fib| fib.lookup_with_prefix_len(flow.src_ip))
            .is_some_and(|(plen, actions)| {
                (plen > 0 || allow_default) && urpf_actions_pass(actions, ingress_iface, mode)
            });
        if !passed {
            steps.push(TraceHopStep::DeniedByUrpf {
                interface: ingress_iface.to_string(),
                mode,
                src_ip: flow.src_ip,
            });
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn check_accept_zone_policy(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flow: Flow,
        meta: PacketMeta,
        mut sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let Some(ingress) = ingress_iface else {
            return true;
        };
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return true;
        };
        let Some(src_zone) = interface_security_zone(&device.neutral, ingress) else {
            return true;
        };
        let Some(dst_zone) = resolve_local_accept_zone(&device.neutral, vrf, flow.dst_ip) else {
            return true;
        };
        if dst_zone == src_zone.name {
            return true;
        }
        if self.ignore_filters {
            steps.push(TraceHopStep::FilterSkipped {
                filter_name: format!("zone_policy:{}->{dst_zone}", src_zone.name),
                direction: "zone_policy".to_string(),
            });
            return true;
        }
        let policy_flow = if device.neutral.firewall_sessions().pre_nat_zone_policy {
            meta.pre_dnat_flow.unwrap_or(flow)
        } else {
            flow
        };
        let decision = evaluate_zone_pair_with_context(
            node,
            &device.neutral,
            &src_zone.name,
            dst_zone,
            policy_flow,
            sessions.as_deref_mut(),
            Some(self.dataplane.snapshot().resolutions()),
            self.l7_context,
        );
        record_zone_decision(
            node,
            &device.neutral,
            flow,
            policy_flow,
            decision,
            sessions,
            steps,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_zone_policy(
        &self,
        node: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flow: Flow,
        meta: PacketMeta,
        mut sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return true;
        };
        if self.ignore_filters {
            if let Some(ingress) = ingress_iface
                && (!device
                    .neutral
                    .security_zones()
                    .is_none_or(BTreeMap::is_empty)
                    || !device.neutral.zone_policies().is_empty())
                && let (Some(src_zone), Some(dst_zone)) = (
                    interface_security_zone(&device.neutral, ingress),
                    interface_security_zone(&device.neutral, egress_iface),
                )
            {
                steps.push(TraceHopStep::FilterSkipped {
                    filter_name: format!("zone_policy:{}->{}", src_zone.name, dst_zone.name),
                    direction: "zone_policy".to_string(),
                });
            }
            return true;
        }
        let policy_flow = if device.neutral.firewall_sessions().pre_nat_zone_policy {
            meta.pre_dnat_flow.unwrap_or(flow)
        } else {
            flow
        };
        let Some(decision) = evaluate_zone_transition_with_context(
            node,
            &device.neutral,
            ingress_iface,
            egress_iface,
            policy_flow,
            sessions.as_deref_mut(),
            Some(self.dataplane.snapshot().resolutions()),
            self.l7_context,
        ) else {
            return true;
        };
        record_zone_decision(
            node,
            &device.neutral,
            flow,
            policy_flow,
            decision,
            sessions,
            steps,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flow: Flow,
        meta: &mut PacketMeta,
        sessions: Option<&FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        if self.ignore_filters {
            if let Some(acl_name) =
                self.lookup_acl_name(node, iface, ingress, flow.dst_ip.is_ipv6())
            {
                steps.push(TraceHopStep::FilterSkipped {
                    filter_name: acl_name,
                    direction: if ingress { "ingress" } else { "egress" }.to_string(),
                });
            }
            return true;
        }
        if sessions.is_some_and(|s| s.has_tracked_session(node, flow)) {
            meta.tracked = true;
        }
        let permitted_step = |acl_name, matched_line| {
            if ingress {
                TraceHopStep::PermittedByIngressAcl {
                    acl_name,
                    matched_line,
                }
            } else {
                TraceHopStep::PermittedByEgressAcl {
                    acl_name,
                    matched_line,
                }
            }
        };
        if sessions
            .and_then(|s| s.find_cbac_return_session(node, iface, ingress, flow))
            .is_some()
        {
            if let Some(acl_name) =
                self.lookup_acl_name(node, iface, ingress, flow.dst_ip.is_ipv6())
            {
                steps.push(permitted_step(acl_name, None));
            }
            return true;
        }
        if let Some((acl_name, res)) =
            self.eval_interface_acl(node, iface, ingress, flow, *meta, None)
        {
            if res.action == AclAction::Deny {
                steps.push(if ingress {
                    TraceHopStep::DeniedByIngressAcl {
                        acl_name,
                        matched_line: res.matched_line,
                    }
                } else {
                    TraceHopStep::DeniedByEgressAcl {
                        acl_name,
                        matched_line: res.matched_line,
                    }
                });
                return false;
            }
            steps.push(permitted_step(acl_name, res.matched_line));
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_nat_step(
        &self,
        node: &str,
        vrf: &str,
        iface: Option<&str>,
        direction: NatDirection,
        flow: Flow,
        sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> Flow {
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return flow;
        };
        if let Some(table) = sessions.as_deref()
            && let Some(entry) = table.find_reverse_nat(node, direction, flow)
        {
            let mut rewritten = flow;
            match direction {
                NatDirection::Destination => {
                    rewritten.dst_ip = entry.original_ip;
                    if matches!(flow.ip_protocol, 6 | 17) {
                        rewritten.dst_port = entry.original_port;
                    }
                }
                NatDirection::Source => {
                    rewritten.src_ip = entry.original_ip;
                    if matches!(flow.ip_protocol, 6 | 17) {
                        rewritten.src_port = entry.original_port;
                    }
                }
            }
            steps.push(TraceHopStep::Transformed {
                rule_name: format!("reverse_nat:{}", entry.rule_name),
                direction,
                original_ip: entry.translated_ip,
                translated_ip: entry.original_ip,
            });
            return rewritten;
        }
        if let Some(tr) = apply_concrete_nat(&device.neutral, vrf, iface, direction, flow) {
            if let Some(table) = sessions {
                let (orig_port, trans_port) = match direction {
                    NatDirection::Source => (flow.src_port, tr.flow.src_port),
                    NatDirection::Destination => (flow.dst_port, tr.flow.dst_port),
                };
                table.insert_nat_session(NatSessionEntry {
                    node: node.to_string(),
                    forward_direction: direction,
                    original_ip: tr.original_ip,
                    translated_ip: tr.translated_ip,
                    original_port: orig_port,
                    translated_port: trans_port,
                    ip_protocol: flow.ip_protocol,
                    rule_name: tr.rule_name.clone(),
                });
            }
            steps.push(TraceHopStep::Transformed {
                rule_name: tr.rule_name,
                direction: tr.direction,
                original_ip: tr.original_ip,
                translated_ip: tr.translated_ip,
            });
            return tr.flow;
        }
        flow
    }

    fn lookup_acl_name(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        is_v6: bool,
    ) -> Option<String> {
        if is_v6 {
            self.lookup_ipv6_acl(node, iface, ingress)
                .map(|acl| acl.name.clone())
        } else {
            self.lookup_ipv4_acl(node, iface, ingress)
                .map(|acl| acl.name.clone())
        }
    }

    fn junos_protect_re_acl_name(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        is_v6: bool,
    ) -> Option<String> {
        let lo_name = find_junos_protect_re_iface(self.dataplane, node, vrf, ingress_iface, is_v6)?;
        self.lookup_acl_name(node, lo_name, true, is_v6)
    }

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    fn eval_junos_protect_re_filter(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flow: Flow,
        meta: PacketMeta,
    ) -> Option<(String, FilterResult)> {
        let lo_name = find_junos_protect_re_iface(
            self.dataplane,
            node,
            vrf,
            ingress_iface,
            flow.dst_ip.is_ipv6(),
        )?;
        self.eval_interface_acl(node, lo_name, true, flow, meta, ingress_iface)
    }

    fn eval_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flow: Flow,
        meta: PacketMeta,
        match_iface: Option<&str>,
    ) -> Option<(String, FilterResult)> {
        let effective_iface = match_iface.unwrap_or(iface);
        let device_cfg = self.dataplane.snapshot().device(node).map(|d| &d.neutral);
        if flow.dst_ip.is_ipv4() {
            let acl = self.lookup_ipv4_acl(node, iface, ingress)?;
            let res = test_filter_full(
                device_cfg,
                acl,
                flow,
                meta,
                Some(effective_iface),
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        } else {
            let acl = self.lookup_ipv6_acl(node, iface, ingress)?;
            let res = test_ipv6_filter_full(
                device_cfg,
                acl,
                flow,
                meta,
                Some(effective_iface),
                self.interface_filter_ctx,
            );
            Some((acl.name.clone(), res))
        }
    }

    fn lookup_ipv4_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&IpAccessList> {
        lookup_ipv4_acl(self.dataplane, node, iface, ingress)
    }

    fn lookup_ipv6_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&Ipv6AccessList> {
        lookup_ipv6_acl(self.dataplane, node, iface, ingress)
    }
}

pub(crate) fn resolve_start_location(
    dataplane: &Dataplane,
    start: &StartLocation,
) -> Option<(String, String, Option<String>)> {
    match start {
        StartLocation::NodeVrf { node, vrf } => {
            dataplane.vrf_fib(node, vrf)?;
            Some((node.clone(), vrf.clone(), None))
        }
        StartLocation::Interface { node, interface } => {
            let endpoint = NodeInterface::new(node.clone(), interface.clone());
            if !dataplane.snapshot().is_interface_enabled(&endpoint) {
                return None;
            }
            let vrf = lookup_interface_vrf(dataplane, node, interface)?;
            Some((node.clone(), vrf, Some(interface.clone())))
        }
    }
}

pub(crate) fn lookup_interface_vrf(
    dataplane: &Dataplane,
    node: &str,
    interface: &str,
) -> Option<String> {
    if let Some(device) = dataplane.snapshot().device(node) {
        let iface = device.neutral.interfaces.get(interface)?;
        return Some(iface.vrf().unwrap_or(DEFAULT_VRF).to_string());
    }
    if let Some(host) = dataplane.snapshot().host(node)
        && host.interface == interface
    {
        return Some(host.effective_vrf().to_string());
    }
    None
}

pub(crate) fn find_junos_protect_re_iface<'a>(
    dataplane: &'a Dataplane,
    node: &str,
    vrf: &str,
    ingress_iface: Option<&str>,
    is_v6: bool,
) -> Option<&'a str> {
    let device = dataplane.snapshot().device(node)?;
    device
        .neutral
        .interfaces
        .values()
        .find(|iface| {
            let is_lo0 = iface.name == "lo0" || iface.name.starts_with("lo0.");
            let same_vrf = iface.vrf().unwrap_or(DEFAULT_VRF) == vrf;
            let has_acl = if is_v6 {
                iface.ingress_ipv6_acl().is_some()
            } else {
                iface.ingress_ipv4_acl().is_some()
            };
            iface.is_enabled()
                && is_lo0
                && ingress_iface != Some(iface.name.as_str())
                && same_vrf
                && has_acl
        })
        .map(|iface| iface.name.as_str())
}

pub(crate) fn lookup_ipv4_acl<'a>(
    dataplane: &'a Dataplane,
    node: &str,
    iface: &str,
    ingress: bool,
) -> Option<&'a IpAccessList> {
    if let Some(device) = dataplane.snapshot().device(node) {
        let iface_cfg = device.neutral.interfaces.get(iface)?;
        let name = if ingress {
            iface_cfg.ingress_ipv4_acl()?
        } else {
            iface_cfg.egress_ipv4_acl()?
        };
        return device.neutral.ipv4_acls().and_then(|m| m.get(name));
    }
    if let Some(host) = dataplane.snapshot().host(node)
        && host.interface == iface
    {
        return if ingress {
            host.ingress_ipv4_acl.as_ref()
        } else {
            host.egress_ipv4_acl.as_ref()
        };
    }
    None
}

pub(crate) fn lookup_ipv6_acl<'a>(
    dataplane: &'a Dataplane,
    node: &str,
    iface: &str,
    ingress: bool,
) -> Option<&'a Ipv6AccessList> {
    if let Some(device) = dataplane.snapshot().device(node) {
        let iface_cfg = device.neutral.interfaces.get(iface)?;
        let name = if ingress {
            iface_cfg.ingress_ipv6_acl()?
        } else {
            iface_cfg.egress_ipv6_acl()?
        };
        return device.neutral.ipv6_acls().and_then(|m| m.get(name));
    }
    if let Some(host) = dataplane.snapshot().host(node)
        && host.interface == iface
    {
        return if ingress {
            host.ingress_ipv6_acl.as_ref()
        } else {
            host.egress_ipv6_acl.as_ref()
        };
    }
    None
}

fn record_zone_decision(
    node: &str,
    config: &hier_config_ir::NeutralConfig,
    flow: Flow,
    policy_flow: Flow,
    decision: crate::firewall::ZonePolicyDecision,
    sessions: Option<&mut FirewallSessionTable>,
    steps: &mut Vec<TraceHopStep>,
) -> bool {
    if decision.action == AclAction::Deny {
        if policy_flow != flow
            && config.firewall_sessions().enabled
            && config.firewall_sessions().match_return_flows
            && let Some(ret) = sessions.as_deref().and_then(|s| {
                s.find_return_session(node, flow, &decision.src_zone, &decision.dst_zone)
            })
        {
            steps.push(TraceHopStep::PermittedByZonePolicy {
                src_zone: decision.src_zone,
                dst_zone: decision.dst_zone,
                rule_name: Some(ret.rule_name.clone()),
                matched_session: true,
            });
            return true;
        }
        steps.push(TraceHopStep::DeniedByZonePolicy {
            src_zone: decision.src_zone,
            dst_zone: decision.dst_zone,
            rule_name: decision.rule_name,
        });
        return false;
    }
    if policy_flow != flow
        && !decision.matched_session
        && config.firewall_sessions().enabled
        && let Some(table) = sessions
    {
        table.insert_forward_session(
            node,
            flow,
            &decision.src_zone,
            &decision.dst_zone,
            decision.rule_name.as_deref().unwrap_or(""),
        );
    }
    steps.push(TraceHopStep::PermittedByZonePolicy {
        src_zone: decision.src_zone,
        dst_zone: decision.dst_zone,
        rule_name: decision.rule_name,
        matched_session: decision.matched_session,
    });
    true
}

/// Reconstructs the effective post-NAT [`Flow`] that arrived at the final hop of `trace`
/// by replaying any [`TraceHopStep::Transformed`] and [`TraceHopStep::LoadBalanced`] steps
/// (including L4 port translations recorded in `sessions`) (#8859).
fn effective_final_flow_for_trace(
    initial: Flow,
    trace: &Trace,
    sessions: &FirewallSessionTable,
) -> Flow {
    let mut flow = initial;
    for hop in &trace.hops {
        for step in &hop.steps {
            match step {
                TraceHopStep::Transformed {
                    rule_name,
                    direction,
                    original_ip,
                    translated_ip,
                } => {
                    let nat_port = sessions.nat_entries().iter().find(|e| {
                        e.node == hop.node
                            && e.rule_name == *rule_name
                            && e.forward_direction == *direction
                            && e.original_ip == *original_ip
                            && e.translated_ip == *translated_ip
                    });
                    match direction {
                        NatDirection::Source => {
                            flow.src_ip = *translated_ip;
                            if let Some(entry) = nat_port {
                                flow.src_port = entry.translated_port;
                            }
                        }
                        NatDirection::Destination => {
                            flow.dst_ip = *translated_ip;
                            if let Some(entry) = nat_port {
                                flow.dst_port = entry.translated_port;
                            }
                        }
                    }
                }
                TraceHopStep::LoadBalanced {
                    member_ip,
                    member_port,
                    snat_ip,
                    ..
                } => {
                    flow.dst_ip = *member_ip;
                    flow.dst_port = *member_port;
                    if let Some(snat) = snat_ip {
                        flow.src_ip = *snat;
                    }
                }
                _ => {}
            }
        }
    }
    flow
}

fn reverse_start_for_trace(trace: &Trace) -> Option<StartLocation> {
    let last_hop = trace.hops.last()?;
    match trace.disposition {
        FlowDisposition::Accepted => Some(StartLocation::node_vrf(
            last_hop.node.clone(),
            last_hop.vrf.clone(),
        )),
        FlowDisposition::DeliveredToSubnet | FlowDisposition::ExitsNetwork => {
            last_hop.steps.iter().rev().find_map(|step| match step {
                TraceHopStep::DeliveredToSubnet { egress_iface }
                | TraceHopStep::ExitsNetwork { egress_iface } => Some(StartLocation::interface(
                    last_hop.node.clone(),
                    egress_iface.clone(),
                )),
                _ => None,
            })
        }
        _ => None,
    }
}

struct TraceCtx<'s> {
    visited: BTreeSet<VisitKey>,
    hops: Vec<TraceHop>,
    results: Vec<Trace>,
    sessions: Option<&'s mut FirewallSessionTable>,
}

impl TraceCtx<'_> {
    fn push_terminal(
        &mut self,
        node: &str,
        vrf: &str,
        steps: Vec<TraceHopStep>,
        disposition: FlowDisposition,
    ) {
        let mut branch_hops = self.hops.clone();
        branch_hops.push(TraceHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            steps,
        });
        self.results.push(Trace {
            disposition,
            hops: branch_hops,
        });
    }
}

fn single_trace(disposition: FlowDisposition, hops: Vec<TraceHop>) -> Vec<Trace> {
    vec![Trace { disposition, hops }]
}

fn finish_hop_trace(
    mut hops: Vec<TraceHop>,
    node: String,
    vrf: &str,
    steps: Vec<TraceHopStep>,
    disposition: FlowDisposition,
) -> Vec<Trace> {
    hops.push(TraceHop {
        node,
        vrf: vrf.to_string(),
        steps,
    });
    single_trace(disposition, hops)
}

fn advance_srv6_da(
    cur_da: std::net::Ipv6Addr,
    format: hier_config_ir::Srv6SidFormat,
    carriers: &[std::net::Ipv6Addr],
    carrier_idx: &mut usize,
) -> Option<std::net::Ipv6Addr> {
    if let Some(shifted) = crate::srv6::shift_usid_da(cur_da, format) {
        Some(shifted)
    } else if *carrier_idx + 1 < carriers.len() {
        *carrier_idx += 1;
        Some(carriers[*carrier_idx])
    } else {
        None
    }
}

fn select_mpls_action<'a>(
    prim: &'a crate::mpls::NhlfeAction,
    backups: &'a [crate::mpls::FrRerouteEntry],
    node: &str,
    failed_edges: &[(String, String)],
    fast_reroute: bool,
    steps: &mut Vec<TraceHopStep>,
) -> Option<&'a crate::mpls::NhlfeAction> {
    if prim
        .egress_iface()
        .is_some_and(|eg| failed_edges.iter().any(|(n, i)| n == node && i == eg))
    {
        if fast_reroute
            && let Some(eg) = prim.egress_iface()
            && let Some(frr) = backups.iter().find(|b| b.protected_iface == eg)
        {
            steps.push(TraceHopStep::MplsFastRerouted {
                protected_iface: frr.protected_iface.clone(),
                backup_iface: frr.backup_iface.clone(),
                repair_labels: frr.repair_labels.clone(),
                protection: frr.protection,
            });
            return Some(&frr.action);
        }
        return None;
    }
    Some(prim)
}

fn record_tc_nat_steps(
    transforms: &[(NatDirection, IpAddr, IpAddr)],
    dir_label: &str,
    iface: &str,
    steps: &mut Vec<TraceHopStep>,
) {
    for &(direction, original_ip, translated_ip) in transforms {
        steps.push(TraceHopStep::Transformed {
            rule_name: format!("tc_{dir_label}_{iface}"),
            direction,
            original_ip,
            translated_ip,
        });
    }
}

#[cfg(test)]
mod junos_protect_re_tests {
    use super::*;
    use hier_config_ir::{
        AclLine, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        PortRange,
    };
    use hier_config_topology::NetworkSnapshot;
    use std::net::Ipv4Addr;

    #[test]
    fn test_junos_2764_lo0_protect_re_filter_on_accepted_traffic() {
        let mut model = NeutralConfig::new();
        let mut ge0 = NeutralInterface::new("ge-0/0/0.0");
        ge0.l3_mut()
            .ipv4_addresses
            .push("10.0.0.1/30".parse::<Ipv4Prefix>().unwrap());
        model.interfaces.insert("ge-0/0/0.0".to_string(), ge0);

        let mut lo0 = NeutralInterface::new("lo0.0");
        lo0.l3_mut()
            .ipv4_addresses
            .push("192.0.2.1/32".parse::<Ipv4Prefix>().unwrap());
        lo0.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".to_string());
        model.interfaces.insert("lo0.0".to_string(), lo0);

        let mut allow_ssh = AclLine::new(AclAction::Permit);
        allow_ssh.name = Some("ALLOW_SSH".to_string());
        allow_ssh.protocol = IpProtocol::Tcp;
        allow_ssh.dst_ports = vec![PortRange::single(22)];
        let mut deny_all = AclLine::new(AclAction::Deny);
        deny_all.name = Some("DENY_ALL".to_string());
        model.security_mut().ipv4_acls.insert(
            "PROTECT_RE".to_string(),
            IpAccessList {
                name: "PROTECT_RE".to_string(),
                lines: vec![allow_ssh, deny_all],
            },
        );

        let snapshot =
            NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));
        let dp = Dataplane::from_snapshot(&snapshot);
        let engine = TracerouteEngine::new(&dp);

        // Telnet to device's ge-0/0/0.0 IP must be blocked by lo0.0 PROTECT_RE filter.
        let telnet_flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ip_protocol: 6,
            src_port: 45000,
            dst_port: 23,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let denied = engine.trace(&StartLocation::interface("r1", "ge-0/0/0.0"), telnet_flow);
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].disposition, FlowDisposition::DeniedIn);
        assert!(denied[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::DeniedByIngressAcl { acl_name, .. } if acl_name == "PROTECT_RE"
        )));

        // SSH to device's lo0.0 IP must be permitted by PROTECT_RE and Accepted.
        let ssh_flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ip_protocol: 6,
            src_port: 45001,
            dst_port: 22,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let allowed = engine.trace(&StartLocation::interface("r1", "ge-0/0/0.0"), ssh_flow);
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].disposition, FlowDisposition::Accepted);
        assert!(allowed[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::PermittedByIngressAcl { acl_name, .. } if acl_name == "PROTECT_RE"
        )));
    }
}
