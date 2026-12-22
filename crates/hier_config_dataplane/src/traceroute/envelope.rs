use super::{CompiledUrpf, Dataplane, FibAction, IpAddr, Layer3Edge, NodeInterface};

pub use hier_config_forwarding::trace_types::{
    BidirectionalTraceResult, DEFAULT_MAX_TRACE_BRANCHES, FlowDisposition, MAX_TRACEROUTE_HOPS,
    MplsTtlMode, OverlayFrame, OverlayStack, PacketEnvelope, Srv6PacketState, StartLocation, Trace,
    TraceDag, TraceDagLeaf, TraceDagNode, TraceHop, TraceHopStep, UrpfConfig, UrpfMode,
};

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
    resolve_effective_urpf_compiled(dataplane, urpf_override, None, node, ingress_iface)
}

#[must_use]
pub(super) fn resolve_effective_urpf_compiled(
    dataplane: &Dataplane,
    urpf_override: Option<&UrpfConfig>,
    compiled: Option<&CompiledUrpf>,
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
        let explicit = compiled.map_or_else(
            || urpf.explicit_mode_for(node, ingress_iface),
            |c| c.lookup(dataplane.interner(), urpf, node, ingress_iface),
        );
        if let Some(explicit_mode) = explicit {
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

pub(super) fn collect_static_arp_l1_peers(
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

pub(super) fn append_static_arp_neighbor_peers(
    snapshot: &hier_config_topology::NetworkSnapshot,
    nbr: &NodeInterface,
    target_ip: IpAddr,
    peers: &mut Vec<NodeInterface>,
) {
    let mut push_unique = |iface: &str| {
        let ep = NodeInterface::new(nbr.node.clone(), iface.to_string());
        if !peers.contains(&ep) {
            peers.push(ep);
        }
    };
    let owns_in =
        |v4s: &[hier_config_ir::Ipv4Prefix], v6s: &[hier_config_ir::Ipv6Prefix]| match target_ip {
            IpAddr::V4(v4) => v4s.iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => v6s.iter().any(|p| p.addr() == v6),
        };
    if let Some(host) = snapshot.host(&nbr.node) {
        if host.enabled
            && host.interface == nbr.interface
            && owns_in(&host.ipv4_addresses, &host.ipv6_addresses)
        {
            push_unique(&nbr.interface);
        }
        return;
    }
    let Some(rem_dev) = snapshot.device(&nbr.node) else {
        return;
    };
    for rem_if in rem_dev
        .neutral
        .interfaces
        .values()
        .filter(|i| i.is_enabled())
    {
        let same_port = rem_if.name == nbr.interface
            || rem_if
                .name
                .strip_prefix(&nbr.interface)
                .is_some_and(|rest| rest.starts_with('.'));
        if same_port && owns_in(rem_if.ipv4_addresses(), rem_if.ipv6_addresses()) {
            push_unique(&rem_if.name);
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

    let out_name = entry.l2_interface.as_deref().unwrap_or(iface_name);
    let mut candidate_ports = vec![out_name];
    if let Some((base, _)) = out_name.split_once('.') {
        candidate_ports.push(base);
    }
    if entry.l2_interface.is_some()
        && candidate_ports.iter().any(|p| {
            device
                .neutral
                .interfaces
                .get(*p)
                .is_some_and(|i| !i.is_enabled())
        })
    {
        return None;
    }

    let out_iface = out_name.to_string();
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
