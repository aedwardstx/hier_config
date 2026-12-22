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
use hier_config_questions_core::{
    answer_columns, answer_row, define_question, define_table_question,
};
use hier_config_topology::resolve_vtep_ip;

use crate::answer::{AnswerTable, AnswerValue};

// ---------------------------------------------------------------------------
// VxlanEdgesQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Batfish-analogous `vxlanEdges` question returning directed VXLAN overlay edges.
    pub struct VxlanEdgesQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional VNI filter (empty inspects all VNIs).
        vnis: Vec<u32> => set with_vnis,
    }
}

impl VxlanEdgesQuestion {
    /// Executes the VXLAN edges query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "vni": Int, "is_l3": Bool, "node": Str, "vtep_ip": Str,
            "remote_node": Str, "remote_vtep_ip": Str, "udp_port": Int, "vlan": Int,
            "remote_vlan": Int, "vrf": Str,
        };

        let mut rows = Vec::new();
        for edge in &dataplane.topology().vxlan_edges {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &edge.node1) {
                continue;
            }
            if !self.vnis.is_empty() && !self.vnis.contains(&edge.vni) {
                continue;
            }
            rows.push(answer_row! {
                "vni" => i64::from(edge.vni), "is_l3" => edge.is_l3,
                "node" => edge.node1.as_str(),
                "vtep_ip" => edge.vtep1.to_string(),
                "remote_node" => edge.node2.as_str(),
                "remote_vtep_ip" => edge.vtep2.to_string(),
                "udp_port" => i64::from(edge.udp_port),
                "vlan" => edge.vlan1.map(i64::from),
                "remote_vlan" => edge.vlan2.map(i64::from),
                "vrf" => edge.vrf.clone(),
            });
        }

        AnswerTable::new("vxlan_edges", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// EvpnRibQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Batfish-analogous `evpnRib` question returning converged EVPN Type-2, Type-3,
    /// and Type-5 routes across VTEPs.
    pub struct EvpnRibQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional VNI filter (empty inspects all VNIs).
        vnis: Vec<u32> => set with_vnis,
        /// Optional route-type filter (`"type2"`, `"type3"`, `"type5"`).
        route_types: Vec<String> => set with_route_types,
    }
}

impl EvpnRibQuestion {
    /// Executes the EVPN RIB query over `dataplane`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "route_type": Str, "vni": Int, "vrf": Str, "prefix": Str,
            "mac": Str, "ip": Str, "vtep_ip": Str, "route_distinguisher": Str,
            "route_targets": List, "origin_node": Str, "metric": Int,
        };

        let mut rows = Vec::new();
        for (node, rib) in dataplane.evpn_ribs() {
            if !crate::dsl::matches_filter(&self.nodes, node) {
                continue;
            }
            if self.matches_type("type2") {
                for r2 in rib
                    .type2_routes
                    .iter()
                    .filter(|r| self.vnis.is_empty() || self.vnis.contains(&r.vni))
                {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "route_type" => "type2",
                        "vni" => i64::from(r2.vni), "vrf" => AnswerValue::Null,
                        "prefix" => AnswerValue::Null, "mac" => r2.mac.as_str(),
                        "ip" => r2.ip.map(|ip| ip.to_string()),
                        "vtep_ip" => r2.vtep_ip.to_string(),
                        "route_distinguisher" => r2.route_distinguisher.as_str(),
                        "route_targets" => crate::dsl::str_list(r2.route_targets.iter().map(String::as_str)),
                        "origin_node" => r2.origin_node.as_str(), "metric" => 0_i64,
                    });
                }
            }
            if self.matches_type("type3") {
                for r3 in rib
                    .type3_routes
                    .iter()
                    .filter(|r| self.vnis.is_empty() || self.vnis.contains(&r.vni))
                {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "route_type" => "type3",
                        "vni" => i64::from(r3.vni), "vrf" => AnswerValue::Null,
                        "prefix" => AnswerValue::Null, "mac" => AnswerValue::Null,
                        "ip" => AnswerValue::Null, "vtep_ip" => r3.vtep_ip.to_string(),
                        "route_distinguisher" => r3.route_distinguisher.as_str(),
                        "route_targets" => crate::dsl::str_list(r3.route_targets.iter().map(String::as_str)),
                        "origin_node" => r3.origin_node.as_str(), "metric" => 0_i64,
                    });
                }
            }
            if self.matches_type("type5") {
                for r5 in rib
                    .type5_routes
                    .iter()
                    .filter(|r| self.vnis.is_empty() || self.vnis.contains(&r.vni))
                {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "route_type" => "type5",
                        "vni" => i64::from(r5.vni), "vrf" => r5.vrf.as_str(),
                        "prefix" => r5.prefix.to_string(), "mac" => AnswerValue::Null,
                        "ip" => AnswerValue::Null, "vtep_ip" => r5.vtep_ip.to_string(),
                        "route_distinguisher" => r5.route_distinguisher.as_str(),
                        "route_targets" => crate::dsl::str_list(r5.route_targets.iter().map(String::as_str)),
                        "origin_node" => r5.origin_node.as_str(), "metric" => i64::from(r5.metric),
                    });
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

define_table_question! {
    /// Batfish-analogous `vxlanVniProperties` question returning configured L2/L3 VNI properties.
    pub struct VxlanVniPropertiesQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional VNI filter (empty inspects all VNIs).
        vnis: Vec<u32> => set with_vnis,
    }
    table = "vxlan_vni_properties",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "vni": Int, "is_l3": Bool, "vlan": Int, "vrf": Str,
        "source_interface": Str, "vtep_ip": Str, "udp_port": Int,
        "flood_vteps": List, "route_distinguisher": Str, "import_rts": List,
        "export_rts": List,
    },
    rows(rows) {
        for (node, dev) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            for (&vni, cfg) in dev.neutral.vxlan_vnis().into_iter().flatten() {
                if !self.vnis.is_empty() && !self.vnis.contains(&vni) { continue; }
                rows.push(answer_row! {
                    "node" => node.as_str(), "vni" => i64::from(vni),
                    "is_l3" => cfg.is_l3, "vlan" => cfg.vlan.map(i64::from),
                    "vrf" => cfg.vrf.clone(), "source_interface" => cfg.source_interface.clone(),
                    "vtep_ip" => resolve_vtep_ip(&dev.neutral, cfg).map(|ip| ip.to_string()),
                    "udp_port" => i64::from(cfg.udp_port),
                    "flood_vteps" => crate::dsl::str_list(cfg.flood_vteps.iter().map(ToString::to_string)),
                    "route_distinguisher" => cfg.route_distinguisher.clone(),
                    "import_rts" => crate::dsl::str_list(cfg.import_rts.iter().map(String::as_str)),
                    "export_rts" => crate::dsl::str_list(cfg.export_rts.iter().map(String::as_str)),
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `mlagProperties` question returning MLAG / vPC domain configuration
    /// and synthesized peer pairing.
    pub struct MlagPropertiesQuestion(nodes);
    table = "mlag_properties",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "domain_id": Str, "local_interface": Str,
        "peer_address": Str, "peer_link": Str, "member_lags": List,
        "peer_node": Str, "shared_mlag_ids": List,
    },
    rows(rows) {
        let mlag_pairs = &dataplane.topology().mlag_pairs;
        for (node, dev) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            let Some(mlag) = dev.neutral.mlag() else { continue };
            let pair = mlag_pairs.iter().find(|p| p.domain_id == mlag.domain_id && (&p.node1 == node || &p.node2 == node));
            let peer_node = pair.map(|p| if &p.node1 == node { p.node2.clone() } else { p.node1.clone() });
            let shared_ids: Vec<AnswerValue> = pair.map_or_default(|p| {
                p.shared_member_lags.iter().map(|(id, _, _)| AnswerValue::from(i64::from(*id))).collect()
            });
            rows.push(answer_row! {
                "node" => node.as_str(), "domain_id" => mlag.domain_id.as_str(),
                "local_interface" => mlag.local_interface.clone(),
                "peer_address" => mlag.peer_address.map(|ip| ip.to_string()),
                "peer_link" => mlag.peer_link.clone(),
                "member_lags" => crate::dsl::str_list(mlag.member_lags.iter().map(|(id, lag)| format!("{id}:{lag}"))),
                "peer_node" => peer_node, "shared_mlag_ids" => AnswerValue::List(shared_ids),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// VrrpHsrpPropertiesQuestion
// ---------------------------------------------------------------------------

define_table_question! {
    /// Batfish-analogous VRRP / HSRP properties question returning per-interface FHRP
    /// configuration alongside elected active gateway ownership.
    pub struct VrrpHsrpPropertiesQuestion(nodes);
    table = "vrrp_hsrp_properties",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "interface": Str, "vrf": Str, "protocol": Str,
        "group_id": Int, "virtual_ip": Str, "priority": Int, "preempt": Bool,
        "is_active": Bool, "active_node": Str, "active_interface": Str,
    },
    rows(rows) {
        let fhrp_active = &dataplane.topology().ip_owners.fhrp_active;
        for (node, dev) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            for iface in dev.neutral.interfaces.values() {
                if iface.fhrp_groups().is_empty() { continue; }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                for g in iface.fhrp_groups() {
                    let elected = fhrp_active.iter().find(|a| {
                        a.vrf == vrf && a.protocol == g.protocol
                            && a.group_id == g.group_id && a.virtual_ip == g.virtual_ip
                            && ((a.active_node == *node && a.active_interface == iface.name)
                                || a.standby_endpoints.iter().any(|s| s.node == *node && s.interface == iface.name))
                    });
                    let is_active = elected.is_some_and(|a| a.active_node == *node && a.active_interface == iface.name);
                    rows.push(answer_row! {
                        "node" => node.as_str(), "interface" => iface.name.as_str(), "vrf" => vrf,
                        "protocol" => g.protocol.as_str(), "group_id" => i64::from(g.group_id),
                        "virtual_ip" => g.virtual_ip.to_string(), "priority" => i64::from(g.priority),
                        "preempt" => g.preempt, "is_active" => is_active,
                        "active_node" => elected.map(|a| a.active_node.clone()),
                        "active_interface" => elected.map(|a| a.active_interface.clone()),
                    });
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `ipsecEdges` question returning directed `IPsec` tunnel overlay
    /// edges (optionally including plain GRE tunnels when `include_gre` is `true`).
    pub struct IpsecEdgesQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// When `true`, also includes non-`IPsec` GRE tunnel edges.
        include_gre: bool => const_set with_include_gre,
    }
    table = "ipsec_edges",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "interface": Str, "source_ip": Str, "remote_node": Str,
        "remote_interface": Str, "destination_ip": Str, "tunnel_key": Int,
        "is_ipsec": Bool, "ipsec_profile": Str, "vrf": Str,
    },
    rows(rows) {
        for edge in &dataplane.topology().tunnel_edges {
            if (!self.include_gre && !edge.is_ipsec) || !crate::dsl::matches_filter(&self.nodes, &edge.node1.node) {
                continue;
            }
            rows.push(answer_row! {
                "node" => edge.node1.node.as_str(), "interface" => edge.node1.interface.as_str(),
                "source_ip" => edge.source_ip.to_string(), "remote_node" => edge.node2.node.as_str(),
                "remote_interface" => edge.node2.interface.as_str(),
                "destination_ip" => edge.destination_ip.to_string(),
                "tunnel_key" => edge.tunnel_key.map(i64::from), "is_ipsec" => edge.is_ipsec,
                "ipsec_profile" => edge.ipsec_profile.clone(), "vrf" => edge.vrf.as_str(),
            });
        }
    }
}
