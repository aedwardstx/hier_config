//! Batfish-analogous EVPN, VXLAN, MLAG/vPC, VRRP/HSRP, and `IPsec` tunnel questions.
//!
//! - [`VxlanEdgesQuestion`]: directed VXLAN L2/L3 VNI overlay edges.
//! - [`EvpnRibQuestion`]: converged EVPN Type-2, Type-3, and Type-5 routes per VTEP.
//! - [`VxlanVniPropertiesQuestion`]: per-device VXLAN VNI configuration properties.
//! - [`MlagPropertiesQuestion`]: per-device MLAG/vPC domain properties and peer pairing.
//! - [`VrrpHsrpPropertiesQuestion`]: VRRP/HSRP group configuration and active election state.
//! - [`IpsecEdgesQuestion`]: directed `IPsec` (and optionally GRE) tunnel overlay edges.

use hier_config_dataplane::Dataplane;
use hier_config_ir::DEFAULT_VRF;
use hier_config_topology::resolve_vtep_ip;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

// ---------------------------------------------------------------------------
// VxlanEdgesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `vxlanEdges` question returning directed VXLAN overlay edges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VxlanEdgesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VNI filter (empty inspects all VNIs).
    pub vnis: Vec<u32>,
}

impl VxlanEdgesQuestion {
    /// Creates a new [`VxlanEdgesQuestion`] covering all devices and VNIs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those originating from `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned edges to the specified VNI IDs.
    #[must_use]
    pub fn with_vnis(mut self, vnis: Vec<u32>) -> Self {
        self.vnis = vnis;
        self
    }

    /// Executes the VXLAN edges query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("vni", AnswerColumnType::Integer),
            AnswerColumn::new("is_l3", AnswerColumnType::Boolean),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vtep_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_vtep_ip", AnswerColumnType::String),
            AnswerColumn::new("udp_port", AnswerColumnType::Integer),
            AnswerColumn::new("vlan", AnswerColumnType::Integer),
            AnswerColumn::new("remote_vlan", AnswerColumnType::Integer),
            AnswerColumn::new("vrf", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for edge in &dataplane.topology().vxlan_edges {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &edge.node1) {
                continue;
            }
            if !self.vnis.is_empty() && !self.vnis.contains(&edge.vni) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("vni", i64::from(edge.vni))
                    .with_value("is_l3", edge.is_l3)
                    .with_value("node", edge.node1.as_str())
                    .with_value("vtep_ip", edge.vtep1.to_string())
                    .with_value("remote_node", edge.node2.as_str())
                    .with_value("remote_vtep_ip", edge.vtep2.to_string())
                    .with_value("udp_port", i64::from(edge.udp_port))
                    .with_value("vlan", edge.vlan1.map(i64::from))
                    .with_value("remote_vlan", edge.vlan2.map(i64::from))
                    .with_value("vrf", edge.vrf.clone()),
            );
        }

        AnswerTable::new("vxlan_edges", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// EvpnRibQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `evpnRib` question returning converged EVPN Type-2, Type-3,
/// and Type-5 routes across VTEPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvpnRibQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VNI filter (empty inspects all VNIs).
    pub vnis: Vec<u32>,
    /// Optional route-type filter (`"type2"`, `"type3"`, `"type5"`).
    pub route_types: Vec<String>,
}

impl EvpnRibQuestion {
    /// Creates a new [`EvpnRibQuestion`] covering all devices, VNIs, and EVPN route types.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned routes to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned routes to the specified VNI IDs.
    #[must_use]
    pub fn with_vnis(mut self, vnis: Vec<u32>) -> Self {
        self.vnis = vnis;
        self
    }

    /// Restricts returned routes to the specified EVPN route types (`"type2"`, `"type3"`, `"type5"`).
    #[must_use]
    pub fn with_route_types(mut self, route_types: Vec<String>) -> Self {
        self.route_types = route_types;
        self
    }

    /// Executes the EVPN RIB query over `dataplane`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("route_type", AnswerColumnType::String),
            AnswerColumn::new("vni", AnswerColumnType::Integer),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("prefix", AnswerColumnType::String),
            AnswerColumn::new("mac", AnswerColumnType::String),
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("vtep_ip", AnswerColumnType::String),
            AnswerColumn::new("route_distinguisher", AnswerColumnType::String),
            AnswerColumn::new("route_targets", AnswerColumnType::List),
            AnswerColumn::new("origin_node", AnswerColumnType::String),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, rib) in dataplane.evpn_ribs() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            if self.matches_type("type2") {
                for r2 in &rib.type2_routes {
                    if !self.vnis.is_empty() && !self.vnis.contains(&r2.vni) {
                        continue;
                    }
                    let rts: Vec<AnswerValue> = r2
                        .route_targets
                        .iter()
                        .map(|rt| AnswerValue::from(rt.as_str()))
                        .collect();
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("route_type", "type2")
                            .with_value("vni", i64::from(r2.vni))
                            .with_value("vrf", AnswerValue::Null)
                            .with_value("prefix", AnswerValue::Null)
                            .with_value("mac", r2.mac.as_str())
                            .with_value("ip", r2.ip.map(|ip| ip.to_string()))
                            .with_value("vtep_ip", r2.vtep_ip.to_string())
                            .with_value("route_distinguisher", r2.route_distinguisher.as_str())
                            .with_value("route_targets", AnswerValue::List(rts))
                            .with_value("origin_node", r2.origin_node.as_str())
                            .with_value("metric", 0_i64),
                    );
                }
            }
            if self.matches_type("type3") {
                for r3 in &rib.type3_routes {
                    if !self.vnis.is_empty() && !self.vnis.contains(&r3.vni) {
                        continue;
                    }
                    let rts: Vec<AnswerValue> = r3
                        .route_targets
                        .iter()
                        .map(|rt| AnswerValue::from(rt.as_str()))
                        .collect();
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("route_type", "type3")
                            .with_value("vni", i64::from(r3.vni))
                            .with_value("vrf", AnswerValue::Null)
                            .with_value("prefix", AnswerValue::Null)
                            .with_value("mac", AnswerValue::Null)
                            .with_value("ip", AnswerValue::Null)
                            .with_value("vtep_ip", r3.vtep_ip.to_string())
                            .with_value("route_distinguisher", r3.route_distinguisher.as_str())
                            .with_value("route_targets", AnswerValue::List(rts))
                            .with_value("origin_node", r3.origin_node.as_str())
                            .with_value("metric", 0_i64),
                    );
                }
            }
            if self.matches_type("type5") {
                for r5 in &rib.type5_routes {
                    if !self.vnis.is_empty() && !self.vnis.contains(&r5.vni) {
                        continue;
                    }
                    let rts: Vec<AnswerValue> = r5
                        .route_targets
                        .iter()
                        .map(|rt| AnswerValue::from(rt.as_str()))
                        .collect();
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("route_type", "type5")
                            .with_value("vni", i64::from(r5.vni))
                            .with_value("vrf", r5.vrf.as_str())
                            .with_value("prefix", r5.prefix.to_string())
                            .with_value("mac", AnswerValue::Null)
                            .with_value("ip", AnswerValue::Null)
                            .with_value("vtep_ip", r5.vtep_ip.to_string())
                            .with_value("route_distinguisher", r5.route_distinguisher.as_str())
                            .with_value("route_targets", AnswerValue::List(rts))
                            .with_value("origin_node", r5.origin_node.as_str())
                            .with_value("metric", i64::from(r5.metric)),
                    );
                }
            }
        }

        AnswerTable::new("evpn_rib", columns).with_rows(rows)
    }

    fn matches_type(&self, rt: &str) -> bool {
        self.route_types.is_empty() || self.route_types.iter().any(|t| t.eq_ignore_ascii_case(rt))
    }
}

// ---------------------------------------------------------------------------
// VxlanVniPropertiesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `vxlanVniProperties` question returning configured L2/L3 VNI properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VxlanVniPropertiesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VNI filter (empty inspects all VNIs).
    pub vnis: Vec<u32>,
}

impl VxlanVniPropertiesQuestion {
    /// Creates a new [`VxlanVniPropertiesQuestion`] covering all devices and VNIs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned rows to the specified VNI IDs.
    #[must_use]
    pub fn with_vnis(mut self, vnis: Vec<u32>) -> Self {
        self.vnis = vnis;
        self
    }

    /// Executes the VXLAN VNI properties query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vni", AnswerColumnType::Integer),
            AnswerColumn::new("is_l3", AnswerColumnType::Boolean),
            AnswerColumn::new("vlan", AnswerColumnType::Integer),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("source_interface", AnswerColumnType::String),
            AnswerColumn::new("vtep_ip", AnswerColumnType::String),
            AnswerColumn::new("udp_port", AnswerColumnType::Integer),
            AnswerColumn::new("flood_vteps", AnswerColumnType::List),
            AnswerColumn::new("route_distinguisher", AnswerColumnType::String),
            AnswerColumn::new("import_rts", AnswerColumnType::List),
            AnswerColumn::new("export_rts", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, dev) in dataplane.snapshot().devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for (&vni, cfg) in dev.neutral.vxlan_vnis().into_iter().flatten() {
                if !self.vnis.is_empty() && !self.vnis.contains(&vni) {
                    continue;
                }
                let vtep_ip = resolve_vtep_ip(&dev.neutral, cfg);
                let flood_vteps: Vec<AnswerValue> = cfg
                    .flood_vteps
                    .iter()
                    .map(|ip| AnswerValue::from(ip.to_string()))
                    .collect();
                let import_rts: Vec<AnswerValue> = cfg
                    .import_rts
                    .iter()
                    .map(|rt| AnswerValue::from(rt.as_str()))
                    .collect();
                let export_rts: Vec<AnswerValue> = cfg
                    .export_rts
                    .iter()
                    .map(|rt| AnswerValue::from(rt.as_str()))
                    .collect();
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vni", i64::from(vni))
                        .with_value("is_l3", cfg.is_l3)
                        .with_value("vlan", cfg.vlan.map(i64::from))
                        .with_value("vrf", cfg.vrf.clone())
                        .with_value("source_interface", cfg.source_interface.clone())
                        .with_value("vtep_ip", vtep_ip.map(|ip| ip.to_string()))
                        .with_value("udp_port", i64::from(cfg.udp_port))
                        .with_value("flood_vteps", AnswerValue::List(flood_vteps))
                        .with_value("route_distinguisher", cfg.route_distinguisher.clone())
                        .with_value("import_rts", AnswerValue::List(import_rts))
                        .with_value("export_rts", AnswerValue::List(export_rts)),
                );
            }
        }

        AnswerTable::new("vxlan_vni_properties", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// MlagPropertiesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `mlagProperties` question returning MLAG / vPC domain configuration
/// and synthesized peer pairing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MlagPropertiesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl MlagPropertiesQuestion {
    /// Creates a new [`MlagPropertiesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the MLAG properties query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("domain_id", AnswerColumnType::String),
            AnswerColumn::new("local_interface", AnswerColumnType::String),
            AnswerColumn::new("peer_address", AnswerColumnType::String),
            AnswerColumn::new("peer_link", AnswerColumnType::String),
            AnswerColumn::new("member_lags", AnswerColumnType::List),
            AnswerColumn::new("peer_node", AnswerColumnType::String),
            AnswerColumn::new("shared_mlag_ids", AnswerColumnType::List),
        ];

        let mlag_pairs = &dataplane.topology().mlag_pairs;
        let mut rows = Vec::new();
        for (node, dev) in dataplane.snapshot().devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let Some(mlag) = dev.neutral.mlag() else {
                continue;
            };
            let member_lags: Vec<AnswerValue> = mlag
                .member_lags
                .iter()
                .map(|(id, lag)| AnswerValue::from(format!("{id}:{lag}")))
                .collect();
            let pair = mlag_pairs
                .iter()
                .find(|p| p.domain_id == mlag.domain_id && (&p.node1 == node || &p.node2 == node));
            let peer_node = pair.map(|p| {
                if &p.node1 == node {
                    p.node2.clone()
                } else {
                    p.node1.clone()
                }
            });
            let shared_ids: Vec<AnswerValue> = pair.map_or_default(|p| {
                p.shared_member_lags
                    .iter()
                    .map(|(id, _, _)| AnswerValue::from(i64::from(*id)))
                    .collect()
            });

            rows.push(
                AnswerRow::new()
                    .with_value("node", node.as_str())
                    .with_value("domain_id", mlag.domain_id.as_str())
                    .with_value("local_interface", mlag.local_interface.clone())
                    .with_value("peer_address", mlag.peer_address.map(|ip| ip.to_string()))
                    .with_value("peer_link", mlag.peer_link.clone())
                    .with_value("member_lags", AnswerValue::List(member_lags))
                    .with_value("peer_node", peer_node)
                    .with_value("shared_mlag_ids", AnswerValue::List(shared_ids)),
            );
        }

        AnswerTable::new("mlag_properties", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// VrrpHsrpPropertiesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous VRRP / HSRP properties question returning per-interface FHRP
/// configuration alongside elected active gateway ownership.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VrrpHsrpPropertiesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl VrrpHsrpPropertiesQuestion {
    /// Creates a new [`VrrpHsrpPropertiesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the VRRP/HSRP properties query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("protocol", AnswerColumnType::String),
            AnswerColumn::new("group_id", AnswerColumnType::Integer),
            AnswerColumn::new("virtual_ip", AnswerColumnType::String),
            AnswerColumn::new("priority", AnswerColumnType::Integer),
            AnswerColumn::new("preempt", AnswerColumnType::Boolean),
            AnswerColumn::new("is_active", AnswerColumnType::Boolean),
            AnswerColumn::new("active_node", AnswerColumnType::String),
            AnswerColumn::new("active_interface", AnswerColumnType::String),
        ];

        let fhrp_active = &dataplane.topology().ip_owners.fhrp_active;
        let mut rows = Vec::new();
        for (node, dev) in dataplane.snapshot().devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for iface in dev.neutral.interfaces.values() {
                if iface.fhrp_groups().is_empty() {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                for g in iface.fhrp_groups() {
                    let elected = fhrp_active.iter().find(|a| {
                        a.vrf == vrf
                            && a.protocol == g.protocol
                            && a.group_id == g.group_id
                            && a.virtual_ip == g.virtual_ip
                            && ((a.active_node == *node && a.active_interface == iface.name)
                                || a.standby_endpoints
                                    .iter()
                                    .any(|s| s.node == *node && s.interface == iface.name))
                    });
                    let is_active = elected.is_some_and(|a| {
                        a.active_node == *node && a.active_interface == iface.name
                    });
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("interface", iface.name.as_str())
                            .with_value("vrf", vrf)
                            .with_value("protocol", g.protocol.as_str())
                            .with_value("group_id", i64::from(g.group_id))
                            .with_value("virtual_ip", g.virtual_ip.to_string())
                            .with_value("priority", i64::from(g.priority))
                            .with_value("preempt", g.preempt)
                            .with_value("is_active", is_active)
                            .with_value("active_node", elected.map(|a| a.active_node.clone()))
                            .with_value(
                                "active_interface",
                                elected.map(|a| a.active_interface.clone()),
                            ),
                    );
                }
            }
        }

        AnswerTable::new("vrrp_hsrp_properties", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// IpsecEdgesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `ipsecEdges` question returning directed `IPsec` tunnel overlay
/// edges (optionally including plain GRE tunnels when `include_gre` is `true`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpsecEdgesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// When `true`, also includes non-`IPsec` GRE tunnel edges.
    pub include_gre: bool,
}

impl IpsecEdgesQuestion {
    /// Creates a new [`IpsecEdgesQuestion`] covering all devices (`IPsec`-only by default).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those originating from `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Configures whether plain GRE tunnels (without `IPsec`) are included.
    #[must_use]
    pub const fn with_include_gre(mut self, include_gre: bool) -> Self {
        self.include_gre = include_gre;
        self
    }

    /// Executes the `IPsec` edges query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("source_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_interface", AnswerColumnType::String),
            AnswerColumn::new("destination_ip", AnswerColumnType::String),
            AnswerColumn::new("tunnel_key", AnswerColumnType::Integer),
            AnswerColumn::new("is_ipsec", AnswerColumnType::Boolean),
            AnswerColumn::new("ipsec_profile", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for edge in &dataplane.topology().tunnel_edges {
            if !self.include_gre && !edge.is_ipsec {
                continue;
            }
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &edge.node1.node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("node", edge.node1.node.as_str())
                    .with_value("interface", edge.node1.interface.as_str())
                    .with_value("source_ip", edge.source_ip.to_string())
                    .with_value("remote_node", edge.node2.node.as_str())
                    .with_value("remote_interface", edge.node2.interface.as_str())
                    .with_value("destination_ip", edge.destination_ip.to_string())
                    .with_value("tunnel_key", edge.tunnel_key.map(i64::from))
                    .with_value("is_ipsec", edge.is_ipsec)
                    .with_value("ipsec_profile", edge.ipsec_profile.clone())
                    .with_value("vrf", edge.vrf.as_str()),
            );
        }

        AnswerTable::new("ipsec_edges", columns).with_rows(rows)
    }
}
