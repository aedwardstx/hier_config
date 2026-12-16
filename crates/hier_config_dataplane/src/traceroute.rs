//! Concrete hop-by-hop packet traceroute engine.
//!
//! Simulates a concrete [`Flow`] across a compiled [`Dataplane`] with ingress ACL
//! evaluation, per-VRF LPM FIB lookup, deterministic ECMP branching, egress ACL
//! evaluation, L3 neighbor hopping, visited-state loop detection, and a hard
//! [`MAX_TRACEROUTE_HOPS`] cap.

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, IpPrefix, Ipv6AccessList, NatDirection, TcDirection,
};
use hier_config_topology::{Layer3Edge, NodeInterface, resolve_vtep_ip};
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::acl::{FilterResult, test_filter, test_ipv6_filter};
use crate::evpn::resolve_remote_vtep_vrf;
use crate::fib::FibAction;
use crate::firewall::{
    FirewallSessionTable, L7FlowContext, build_return_flow, evaluate_zone_transition_with_context,
};
use crate::header_space::{Flow, TcpFlags};
use crate::linux_tc::{
    LinuxPolicyDecision, PacketMeta, eval_linux_mangle, eval_linux_policy_rules, eval_tc_filters,
};
use crate::load_balancer::{ConcreteLbDecision, eval_concrete_lb};
use crate::nat_pbr::{
    ResolvedPbrAction, apply_concrete_nat, eval_concrete_pbr, expand_object_groups,
};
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
}

impl<'a> TracerouteEngine<'a> {
    /// Creates a new [`TracerouteEngine`] using [`MAX_TRACEROUTE_HOPS`].
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
            l7_context: None,
        }
    }

    /// Attaches optional L7 flow context (TLS SNI / HTTP host / URL) for
    /// evaluating L7 webfilter / URL-filter profiles on zone policies.
    #[must_use]
    pub const fn with_l7_context(mut self, l7: &'a L7FlowContext) -> Self {
        self.l7_context = Some(l7);
        self
    }

    /// Overrides the maximum hop cap per trace branch.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Traces `flow` starting at `start`, returning all deterministic ECMP [`Trace`] branches.
    pub fn trace(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        self.trace_internal(start, flow, PacketMeta::default(), None)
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

    /// Traces `flow` in the forward direction, captures stateful firewall sessions created
    /// along the forward path, and automatically traces the return flow so stateful return
    /// traffic succeeds even without an explicit reverse zone policy.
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
                let rev_flow = build_return_flow(flow);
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
            return vec![Trace {
                disposition: FlowDisposition::InsufficientInfo,
                hops: Vec::new(),
            }];
        }

        let Some((node, vrf, ingress_iface)) = self.resolve_start(start) else {
            return vec![Trace {
                disposition: FlowDisposition::InsufficientInfo,
                hops: Vec::new(),
            }];
        };

        let mut results = Vec::new();
        let mut visited = BTreeSet::new();
        let mut hops = Vec::new();
        self.visit_hop(
            &node,
            &vrf,
            ingress_iface.as_deref(),
            flow,
            meta,
            0,
            &mut visited,
            &mut hops,
            &mut results,
            sessions,
        );
        results
    }

    fn resolve_start(&self, start: &StartLocation) -> Option<(String, String, Option<String>)> {
        match start {
            StartLocation::NodeVrf { node, vrf } => {
                self.dataplane.vrf_fib(node, vrf)?;
                Some((node.clone(), vrf.clone(), None))
            }
            StartLocation::Interface { node, interface } => {
                let endpoint = NodeInterface::new(node.clone(), interface.clone());
                if !self.dataplane.snapshot().is_interface_enabled(&endpoint) {
                    return None;
                }
                let vrf = self.interface_vrf(node, interface)?;
                Some((node.clone(), vrf, Some(interface.clone())))
            }
        }
    }

    fn interface_vrf(&self, node: &str, interface: &str) -> Option<String> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface = device.model.interfaces.get(interface)?;
            return Some(iface.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string());
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
            && host.interface == interface
        {
            return Some(host.effective_vrf().to_string());
        }
        None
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        let key: VisitKey = (
            node.to_string(),
            vrf.to_string(),
            ingress_iface.map(ToString::to_string),
        );
        if depth >= self.max_hops || visited.contains(&key) {
            let mut branch_hops = hops.clone();
            branch_hops.push(TraceHop {
                node: node.to_string(),
                vrf: vrf.to_string(),
                steps: vec![TraceHopStep::LoopDetected],
            });
            results.push(Trace {
                disposition: FlowDisposition::Loop,
                hops: branch_hops,
            });
            return;
        }

        let mut steps = Vec::new();
        if let Some(iface) = ingress_iface {
            steps.push(TraceHopStep::EnteredInterface {
                interface: iface.to_string(),
            });

            // Linux `tc` ingress filters run before netfilter/ACL/routing.
            if let Some(device) = self.dataplane.snapshot().device(node)
                && !device.model.linux_tc.filters.is_empty()
            {
                let tc_res =
                    eval_tc_filters(&device.model, iface, TcDirection::Ingress, flow, meta);
                for (direction, original_ip, translated_ip) in tc_res.nat_transforms {
                    steps.push(TraceHopStep::Transformed {
                        rule_name: format!("tc_ingress_{iface}"),
                        direction,
                        original_ip,
                        translated_ip,
                    });
                }
                flow = tc_res.flow;
                meta = tc_res.meta;
                if tc_res.dropped {
                    steps.push(TraceHopStep::TcDropped {
                        interface: iface.to_string(),
                        direction: TcDirection::Ingress,
                        priority: tc_res.drop_priority.unwrap_or(0),
                    });
                    push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedIn);
                    return;
                }
                if let Some(target_iface) = tc_res.redirect_iface {
                    steps.push(TraceHopStep::TcRedirected {
                        from_iface: iface.to_string(),
                        target_iface: target_iface.clone(),
                    });
                    visited.insert(key.clone());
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
                        visited,
                        hops,
                        results,
                        sessions.as_deref_mut(),
                    );
                    visited.remove(&key);
                    return;
                }
            }

            if let Some(device) = self.dataplane.snapshot().device(node)
                && !device.model.linux_mangle_rules.is_empty()
            {
                meta = eval_linux_mangle(&device.model, Some(iface), flow, meta);
            }

            if let Some((acl_name, res)) = self.eval_interface_acl(node, iface, true, flow) {
                if res.action == AclAction::Deny {
                    steps.push(TraceHopStep::DeniedByIngressAcl {
                        acl_name,
                        matched_line: res.matched_line,
                    });
                    let mut branch_hops = hops.clone();
                    branch_hops.push(TraceHop {
                        node: node.to_string(),
                        vrf: vrf.to_string(),
                        steps,
                    });
                    results.push(Trace {
                        disposition: FlowDisposition::DeniedIn,
                        hops: branch_hops,
                    });
                    return;
                }
                steps.push(TraceHopStep::PermittedByIngressAcl {
                    acl_name,
                    matched_line: res.matched_line,
                });
            }
        } else if let Some(device) = self.dataplane.snapshot().device(node)
            && !device.model.linux_mangle_rules.is_empty()
        {
            meta = eval_linux_mangle(&device.model, None, flow, meta);
        }

        let flow = self.apply_nat_step(
            node,
            vrf,
            ingress_iface,
            NatDirection::Destination,
            flow,
            &mut steps,
        );

        visited.insert(key.clone());

        if let Some(iface) = ingress_iface
            && let Some(pbr_action) = eval_concrete_pbr(self.dataplane, node, vrf, iface, flow)
        {
            self.execute_pbr_action(
                node,
                vrf,
                ingress_iface,
                pbr_action,
                flow,
                meta,
                depth,
                &steps,
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
            );
            visited.remove(&key);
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
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
            );
            visited.remove(&key);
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
                        visited,
                        hops,
                        results,
                        sessions.as_deref_mut(),
                    );
                    visited.remove(&key);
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
                    push_terminal(results, hops, node, vrf, steps, FlowDisposition::NoRoute);
                    visited.remove(&key);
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
                                visited,
                                hops,
                                results,
                                sessions.as_deref_mut(),
                            );
                        }
                        visited.remove(&key);
                        return;
                    }
                }
            }
        }

        self.route_via_fib(
            node,
            vrf,
            ingress_iface,
            flow,
            meta,
            depth,
            &steps,
            visited,
            hops,
            results,
            sessions,
        );
        visited.remove(&key);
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        let actions = self
            .dataplane
            .vrf_fib(node, vrf)
            .and_then(|fib| fib.lookup(flow.dst_ip));

        let Some(actions) = actions else {
            let mut branch_steps = steps.to_vec();
            branch_steps.push(TraceHopStep::NoRoute {
                vrf: vrf.to_string(),
            });
            push_terminal(
                results,
                hops,
                node,
                vrf,
                branch_steps,
                FlowDisposition::NoRoute,
            );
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
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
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
                push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedIn);
            }
            ConcreteLbDecision::NoHealthyMembers => {
                let mut steps = base_steps.to_vec();
                steps.push(TraceHopStep::NoRoute {
                    vrf: vrf.to_string(),
                });
                push_terminal(results, hops, node, vrf, steps, FlowDisposition::NoRoute);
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
                            visited,
                            hops,
                            results,
                            sessions.as_deref_mut(),
                        );
                    } else {
                        steps.push(TraceHopStep::NoRoute {
                            vrf: vrf.to_string(),
                        });
                        push_terminal(results, hops, node, vrf, steps, FlowDisposition::NoRoute);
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
        pbr_action: ResolvedPbrAction,
        flow: Flow,
        meta: PacketMeta,
        depth: usize,
        steps: &[TraceHopStep],
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        match pbr_action {
            ResolvedPbrAction::Drop => {
                self.execute_fib_action(
                    node,
                    vrf,
                    ingress_iface,
                    &FibAction::DropNullRoute,
                    flow,
                    meta,
                    depth,
                    steps,
                    visited,
                    hops,
                    results,
                    sessions.as_deref_mut(),
                );
            }
            ResolvedPbrAction::NextVrf(next_vrf) => {
                self.execute_fib_action(
                    node,
                    vrf,
                    ingress_iface,
                    &FibAction::NextVrf(next_vrf),
                    flow,
                    meta,
                    depth,
                    steps,
                    visited,
                    hops,
                    results,
                    sessions.as_deref_mut(),
                );
            }
            ResolvedPbrAction::Forward(pbr_actions) => {
                for action in &pbr_actions {
                    self.execute_fib_action(
                        node,
                        vrf,
                        ingress_iface,
                        action,
                        flow,
                        meta,
                        depth,
                        steps,
                        visited,
                        hops,
                        results,
                        sessions.as_deref_mut(),
                    );
                }
            }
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        let mut steps = base_steps.to_vec();
        steps.push(TraceHopStep::Routed {
            vrf: vrf.to_string(),
            action: action.clone(),
        });

        match action {
            FibAction::Accept => {
                if let Some((acl_name, res)) =
                    self.eval_junos_protect_re_filter(node, vrf, ingress_iface, flow)
                {
                    if res.action == AclAction::Deny {
                        steps.push(TraceHopStep::DeniedByIngressAcl {
                            acl_name,
                            matched_line: res.matched_line,
                        });
                        push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedIn);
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
                push_terminal(results, hops, node, vrf, steps, FlowDisposition::Accepted);
            }
            FibAction::DropNullRoute => {
                steps.push(TraceHopStep::NullRouted {
                    vrf: vrf.to_string(),
                });
                push_terminal(results, hops, node, vrf, steps, FlowDisposition::NullRouted);
            }
            FibAction::NextVrf(next_vrf) => {
                hops.push(TraceHop {
                    node: node.to_string(),
                    vrf: vrf.to_string(),
                    steps,
                });
                self.visit_hop(
                    node,
                    next_vrf,
                    None,
                    flow,
                    meta,
                    depth + 1,
                    visited,
                    hops,
                    results,
                    sessions.as_deref_mut(),
                );
                hops.pop();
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
                    visited,
                    hops,
                    results,
                    sessions.as_deref_mut(),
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
                    visited,
                    hops,
                    results,
                    sessions,
                );
            }
        }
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        if !self.check_zone_policy(
            node,
            ingress_iface,
            iface,
            flow,
            sessions.as_deref_mut(),
            &mut steps,
        ) {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
            return;
        }
        let flow = self.apply_nat_step(
            node,
            vrf,
            Some(iface),
            NatDirection::Source,
            flow,
            &mut steps,
        );
        if !self.check_egress_acl(node, iface, flow, &mut steps) {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
            return;
        }

        let Some((flow, meta, effective_iface)) =
            self.apply_egress_tc(node, iface, flow, meta, &mut steps)
        else {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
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
            if self.is_ip_owned_in_snapshot(flow.dst_ip) {
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: effective_iface,
                    arp_ip: flow.dst_ip,
                });
                push_terminal(
                    results,
                    hops,
                    node,
                    vrf,
                    steps,
                    FlowDisposition::NeighborUnreachable,
                );
            } else {
                steps.push(TraceHopStep::DeliveredToSubnet {
                    egress_iface: effective_iface,
                });
                push_terminal(
                    results,
                    hops,
                    node,
                    vrf,
                    steps,
                    FlowDisposition::DeliveredToSubnet,
                );
            }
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
            visited,
            hops,
            results,
            sessions,
        );
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        if !self.check_zone_policy(
            node,
            ingress_iface,
            egress_iface,
            flow,
            sessions.as_deref_mut(),
            &mut steps,
        ) {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
            return;
        }
        let flow = self.apply_nat_step(
            node,
            vrf,
            Some(egress_iface),
            NatDirection::Source,
            flow,
            &mut steps,
        );
        if !self.check_egress_acl(node, egress_iface, flow, &mut steps) {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
            return;
        }

        let Some((flow, meta, effective_iface)) =
            self.apply_egress_tc(node, egress_iface, flow, meta, &mut steps)
        else {
            push_terminal(results, hops, node, vrf, steps, FlowDisposition::DeniedOut);
            return;
        };

        let endpoint = NodeInterface::new(node.to_string(), effective_iface.clone());
        let is_v6 = flow.dst_ip.is_ipv6();
        let all_peers: Vec<&Layer3Edge> = self
            .dataplane
            .topology()
            .layer3
            .neighbors(&endpoint)
            .into_iter()
            .filter(|edge| edge.ip2.is_ipv6() == is_v6)
            .collect();

        if let Some(target_ip) = arp_ip {
            if self.try_handle_evpn_vtep_forward(
                node,
                vrf,
                target_ip,
                flow,
                meta,
                depth,
                &steps,
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
            ) {
                return;
            }
            let matching: Vec<&Layer3Edge> = all_peers
                .into_iter()
                .filter(|edge| edge.ip2 == target_ip)
                .collect();
            if matching.is_empty() {
                steps.push(TraceHopStep::NeighborUnreachable {
                    egress_iface: effective_iface,
                    arp_ip: target_ip,
                });
                push_terminal(
                    results,
                    hops,
                    node,
                    vrf,
                    steps,
                    FlowDisposition::NeighborUnreachable,
                );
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
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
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
            push_terminal(
                results,
                hops,
                node,
                vrf,
                steps,
                FlowDisposition::ExitsNetwork,
            );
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
            visited,
            hops,
            results,
            sessions,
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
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
                    && match (r.prefix, flow.dst_ip) {
                        (IpPrefix::V4(p), IpAddr::V4(ip)) => p.contains(ip),
                        (IpPrefix::V6(p), IpAddr::V6(ip)) => p.contains(ip),
                        _ => false,
                    }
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
                dev.model
                    .vxlan_vnis
                    .values()
                    .find(|cfg| cfg.is_l3 && cfg.vrf.as_deref() == Some(vrf))
                    .and_then(|cfg| resolve_vtep_ip(&dev.model, cfg))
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

        hops.push(TraceHop {
            node: node.to_string(),
            vrf: vrf.to_string(),
            steps: steps.to_vec(),
        });

        if underlay_traces.is_empty() {
            results.push(Trace {
                hops: hops.clone(),
                disposition: FlowDisposition::NoRoute,
            });
            hops.pop();
            return true;
        }

        for utrace in underlay_traces {
            let prev_len = hops.len();
            let remote_node = utrace.hops.last().map(|h| h.node.clone());
            hops.extend(utrace.hops);

            if utrace.disposition == FlowDisposition::Accepted
                && let Some(remote) = remote_node
                && let Some(target_vrf) = self
                    .dataplane
                    .snapshot()
                    .device(&remote)
                    .and_then(|dev| resolve_remote_vtep_vrf(&dev.model, r5))
            {
                self.visit_hop(
                    &remote,
                    &target_vrf,
                    None,
                    flow,
                    meta,
                    depth + 1,
                    visited,
                    hops,
                    results,
                    sessions.as_deref_mut(),
                );
            } else {
                let disp = if utrace.disposition == FlowDisposition::Accepted {
                    FlowDisposition::NoRoute
                } else {
                    utrace.disposition
                };
                results.push(Trace {
                    hops: hops.clone(),
                    disposition: disp,
                });
            }
            hops.truncate(prev_len);
        }

        hops.pop();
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
        if device.model.linux_tc.filters.is_empty() {
            return Some((flow, meta, iface.to_string()));
        }
        let tc_res = eval_tc_filters(&device.model, iface, TcDirection::Egress, flow, meta);
        for (direction, original_ip, translated_ip) in tc_res.nat_transforms {
            steps.push(TraceHopStep::Transformed {
                rule_name: format!("tc_egress_{iface}"),
                direction,
                original_ip,
                translated_ip,
            });
        }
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
        visited: &mut BTreeSet<VisitKey>,
        hops: &mut Vec<TraceHop>,
        results: &mut Vec<Trace>,
        mut sessions: Option<&mut FirewallSessionTable>,
    ) {
        for peer in peers {
            let mut steps = base_steps.to_vec();
            steps.push(TraceHopStep::Transmitted {
                egress_iface: egress_iface.to_string(),
                next_hop_node: peer.node2.node.clone(),
                next_hop_iface: peer.node2.interface.clone(),
            });
            hops.push(TraceHop {
                node: node.to_string(),
                vrf: vrf.to_string(),
                steps,
            });
            let mut pushed_nfv_hops = 0usize;
            if !peer.inline_nfv_chain.is_empty() {
                let nfv_eval =
                    eval_concrete_inline_nfv_chain(self.dataplane, &peer.inline_nfv_chain, flow);
                pushed_nfv_hops = nfv_eval.hops.len();
                hops.extend(nfv_eval.hops);
                if !nfv_eval.permitted {
                    results.push(Trace {
                        disposition: FlowDisposition::DeniedIn,
                        hops: hops.clone(),
                    });
                    hops.truncate(hops.len() - pushed_nfv_hops);
                    hops.pop();
                    continue;
                }
            }
            let next_vrf = self
                .interface_vrf(&peer.node2.node, &peer.node2.interface)
                .unwrap_or_else(|| peer.vrf.clone());
            self.visit_hop(
                &peer.node2.node,
                &next_vrf,
                Some(&peer.node2.interface),
                flow,
                PacketMeta::with_dscp(meta.dscp),
                depth + 1,
                visited,
                hops,
                results,
                sessions.as_deref_mut(),
            );
            if pushed_nfv_hops > 0 {
                hops.truncate(hops.len() - pushed_nfv_hops);
            }
            hops.pop();
        }
    }

    fn check_zone_policy(
        &self,
        node: &str,
        ingress_iface: Option<&str>,
        egress_iface: &str,
        flow: Flow,
        sessions: Option<&mut FirewallSessionTable>,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return true;
        };
        let Some(decision) = evaluate_zone_transition_with_context(
            node,
            &device.model,
            ingress_iface,
            egress_iface,
            flow,
            sessions,
            Some(self.dataplane.snapshot().resolutions()),
            self.l7_context,
        ) else {
            return true;
        };
        if decision.action == AclAction::Deny {
            steps.push(TraceHopStep::DeniedByZonePolicy {
                src_zone: decision.src_zone,
                dst_zone: decision.dst_zone,
                rule_name: decision.rule_name,
            });
            return false;
        }
        steps.push(TraceHopStep::PermittedByZonePolicy {
            src_zone: decision.src_zone,
            dst_zone: decision.dst_zone,
            rule_name: decision.rule_name,
            matched_session: decision.matched_session,
        });
        true
    }

    fn check_egress_acl(
        &self,
        node: &str,
        iface: &str,
        flow: Flow,
        steps: &mut Vec<TraceHopStep>,
    ) -> bool {
        if let Some((acl_name, res)) = self.eval_interface_acl(node, iface, false, flow) {
            if res.action == AclAction::Deny {
                steps.push(TraceHopStep::DeniedByEgressAcl {
                    acl_name,
                    matched_line: res.matched_line,
                });
                return false;
            }
            steps.push(TraceHopStep::PermittedByEgressAcl {
                acl_name,
                matched_line: res.matched_line,
            });
        }
        true
    }

    fn apply_nat_step(
        &self,
        node: &str,
        vrf: &str,
        iface: Option<&str>,
        direction: NatDirection,
        flow: Flow,
        steps: &mut Vec<TraceHopStep>,
    ) -> Flow {
        let Some(device) = self.dataplane.snapshot().device(node) else {
            return flow;
        };
        if let Some(tr) = apply_concrete_nat(&device.model, vrf, iface, direction, flow) {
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

    /// Evaluates Junos `lo0` / `lo0.<unit>` input firewall filter (protect-RE) for
    /// control-plane / device-destined traffic (`FibAction::Accept`) (#2764).
    fn eval_junos_protect_re_filter(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        flow: Flow,
    ) -> Option<(String, FilterResult)> {
        let device = self.dataplane.snapshot().device(node)?;
        let lo_iface = device.model.interfaces.values().find(|iface| {
            if !iface.enabled {
                return false;
            }
            if iface.name != "lo0" && !iface.name.starts_with("lo0.") {
                return false;
            }
            if ingress_iface == Some(iface.name.as_str()) {
                return false;
            }
            if iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
                return false;
            }
            if flow.dst_ip.is_ipv4() {
                iface.ingress_ipv4_acl.is_some()
            } else {
                iface.ingress_ipv6_acl.is_some()
            }
        })?;
        self.eval_interface_acl(node, &lo_iface.name, true, flow)
    }

    fn eval_interface_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        flow: Flow,
    ) -> Option<(String, FilterResult)> {
        if flow.dst_ip.is_ipv4() {
            let acl = self.lookup_ipv4_acl(node, iface, ingress)?;
            let res = if let Some(device) = self.dataplane.snapshot().device(node) {
                let expanded = expand_object_groups(&device.model, acl);
                test_filter(&expanded, flow)
            } else {
                test_filter(acl, flow)
            };
            Some((acl.name.clone(), res))
        } else {
            let acl = self.lookup_ipv6_acl(node, iface, ingress)?;
            Some((acl.name.clone(), test_ipv6_filter(acl, flow)))
        }
    }

    fn lookup_ipv4_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&IpAccessList> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface_cfg = device.model.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv4_acl.as_deref()?
            } else {
                iface_cfg.egress_ipv4_acl.as_deref()?
            };
            return device.model.ipv4_acls.get(name);
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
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

    fn lookup_ipv6_acl(&self, node: &str, iface: &str, ingress: bool) -> Option<&Ipv6AccessList> {
        if let Some(device) = self.dataplane.snapshot().device(node) {
            let iface_cfg = device.model.interfaces.get(iface)?;
            let name = if ingress {
                iface_cfg.ingress_ipv6_acl.as_deref()?
            } else {
                iface_cfg.egress_ipv6_acl.as_deref()?
            };
            return device.model.ipv6_acls.get(name);
        }
        if let Some(host) = self.dataplane.snapshot().host(node)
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

fn push_terminal(
    results: &mut Vec<Trace>,
    hops: &[TraceHop],
    node: &str,
    vrf: &str,
    steps: Vec<TraceHopStep>,
    disposition: FlowDisposition,
) {
    let mut branch_hops = hops.to_vec();
    branch_hops.push(TraceHop {
        node: node.to_string(),
        vrf: vrf.to_string(),
        steps,
    });
    results.push(Trace {
        disposition,
        hops: branch_hops,
    });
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
        ge0.ipv4_addresses
            .push("10.0.0.1/30".parse::<Ipv4Prefix>().unwrap());
        model.interfaces.insert("ge-0/0/0.0".to_string(), ge0);

        let mut lo0 = NeutralInterface::new("lo0.0");
        lo0.ipv4_addresses
            .push("192.0.2.1/32".parse::<Ipv4Prefix>().unwrap());
        lo0.ingress_ipv4_acl = Some("PROTECT_RE".to_string());
        model.interfaces.insert("lo0.0".to_string(), lo0);

        model.ipv4_acls.insert(
            "PROTECT_RE".to_string(),
            IpAccessList {
                name: "PROTECT_RE".to_string(),
                lines: vec![
                    AclLine {
                        name: Some("ALLOW_SSH".to_string()),
                        sequence: None,
                        action: AclAction::Permit,
                        protocol: IpProtocol::Tcp,
                        src_prefix: None,
                        dst_prefix: None,
                        src_ports: Vec::new(),
                        dst_ports: vec![PortRange::single(22)],
                        tcp_flags: None,
                        icmp_type: None,
                        icmp_code: None,
                        log: false,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                    },
                    AclLine {
                        name: Some("DENY_ALL".to_string()),
                        sequence: None,
                        action: AclAction::Deny,
                        protocol: IpProtocol::Any,
                        src_prefix: None,
                        dst_prefix: None,
                        src_ports: Vec::new(),
                        dst_ports: Vec::new(),
                        tcp_flags: None,
                        icmp_type: None,
                        icmp_code: None,
                        log: false,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                    },
                ],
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
