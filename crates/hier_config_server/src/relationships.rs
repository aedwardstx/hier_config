//! Rich relationship detail extraction for `GET /api/v1/snapshots/{id}/relationships`.
//!
//! Aggregates L3, BGP, OSPF, IS-IS, L2, STP, VLAN/trunk, LAG/MLAG, VXLAN, and
//! endpoint security policy (ACL / NAT / zone) metadata, sorting down / degraded /
//! mismatched relationships FIRST (`is_problem == true`).

use std::collections::{BTreeMap, BTreeSet};

use hier_config_ir::NeutralInterface;
use hier_config_questions::{
    AnswerValue, BgpSessionCompatibilityQuestion, EdgeType, EdgesQuestion,
    IsisSessionCompatibilityQuestion, Layer3EdgesQuestion, OspfSessionCompatibilityQuestion,
    StpTopologyQuestion, VxlanEdgesQuestion,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;

/// Ingress/egress ACL, NAT, and zone security context attached to a relationship's endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RelationshipSecurityDto {
    /// Ingress IPv4/IPv6 ACL names applied on either endpoint.
    pub ingress_acls: Vec<String>,
    /// Egress IPv4/IPv6 ACL names applied on either endpoint.
    pub egress_acls: Vec<String>,
    /// NAT rule summaries referencing either endpoint interface or zone.
    pub nat_rules: Vec<String>,
    /// Security zone policies referencing either endpoint's security zone.
    pub zone_policies: Vec<String>,
}

/// Full structured metadata for a single network relationship / edge.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RelationshipDetail {
    /// Stable deterministic edge identifier.
    pub id: String,
    /// Relationship category (`"bgp"`, `"ospf"`, `"isis"`, `"l3"`, `"l2"`, `"stp"`, `"vxlan"`).
    pub kind: String,
    /// Source device hostname.
    pub source: String,
    /// Target device hostname (or remote peer IP if external/unmatched).
    pub target: String,
    /// Optional source interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_interface: Option<String>,
    /// Optional target interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_interface: Option<String>,
    /// Source endpoint IPv4/IPv6 addresses (CIDR).
    pub source_ips: Vec<String>,
    /// Target endpoint IPv4/IPv6 addresses (CIDR).
    pub target_ips: Vec<String>,
    /// Shared subnet CIDR, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    /// Effective link MTU (minimum of both endpoints if configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Source interface administrative status (`true` = up, `false` = shutdown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_admin_up: Option<bool>,
    /// Target interface administrative status (`true` = up, `false` = shutdown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_admin_up: Option<bool>,
    /// Normalized relationship status (`"up"`, `"compatible"`, `"down"`, `"incompatible"`, `"degraded"`, `"blocked"`).
    pub status: String,
    /// `true` when this relationship is down, degraded, or has a protocol/MTU/admin mismatch.
    pub is_problem: bool,
    /// Human-readable reason explaining why `is_problem` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_reason: Option<String>,
    /// BGP session details (ASNs, VRF, local/remote IPs, compatibility status).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<Value>,
    /// OSPF adjacency details (area, cost, auth, compatibility status).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Value>,
    /// IS-IS adjacency details (level, metric, compatibility status).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<Value>,
    /// Spanning-Tree port role / state details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp: Option<Value>,
    /// Associated VLANs / trunk VLAN ranges on the endpoints.
    pub vlans: Vec<String>,
    /// LAG / Port-Channel / MLAG membership details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lag: Option<Value>,
    /// VXLAN VNI / VTEP tunnel details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vxlan: Option<Value>,
    /// Endpoint ingress/egress ACLs, NAT rules, and zone policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<RelationshipSecurityDto>,
}

/// Response payload for `GET /api/v1/snapshots/{id}/relationships`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RelationshipsResponse {
    /// Snapshot ID.
    pub snapshot_id: String,
    /// Total relationships discovered.
    pub total: usize,
    /// Number of relationships flagged with `is_problem == true`.
    pub problem_count: usize,
    /// Rich relationship list sorted with problem/down/mismatched relationships FIRST.
    pub relationships: Vec<RelationshipDetail>,
    /// Monotonic server revision.
    pub revision: u64,
}

fn iface_ips(iface: &NeutralInterface) -> Vec<String> {
    let mut ips = Vec::new();
    for v4 in iface.ipv4_addresses() {
        ips.push(v4.to_string());
    }
    for v6 in iface.ipv6_addresses() {
        ips.push(v6.to_string());
    }
    ips
}

fn iface_vlans(iface: &NeutralInterface) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(l2) = &iface.l2 {
        if let Some(v) = l2.access_vlan {
            out.push(format!("access:{v}"));
        }
        if let Some(v) = l2.native_vlan {
            out.push(format!("native:{v}"));
        }
        for v in &l2.allowed_vlans {
            out.push(format!("trunk:{v}"));
        }
    }
    out
}

fn iface_lag(iface: &NeutralInterface) -> Option<Value> {
    let mut obj = serde_json::Map::new();
    if let Some(bundle) = &iface.bundle_id {
        obj.insert("bundle_id".to_string(), json!(bundle.as_str()));
    }
    if obj.is_empty() {
        None
    } else {
        Some(Value::Object(obj))
    }
}

fn collect_endpoint_security(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: Option<&str>,
    sec: &mut RelationshipSecurityDto,
) {
    let Some(dev) = snapshot.device(node) else {
        return;
    };
    let Some(if_name) = iface_name else {
        return;
    };
    let Some(iface) = dev.neutral.interfaces.get(if_name) else {
        return;
    };
    if let Some(isec) = &iface.security {
        if let Some(acl) = &isec.ingress_ipv4_acl {
            sec.ingress_acls.push(format!("{node}:{if_name}:{acl}"));
        }
        if let Some(acl) = &isec.egress_ipv4_acl {
            sec.egress_acls.push(format!("{node}:{if_name}:{acl}"));
        }
        if let Some(acl) = &isec.ingress_ipv6_acl {
            sec.ingress_acls.push(format!("{node}:{if_name}:{acl}"));
        }
        if let Some(acl) = &isec.egress_ipv6_acl {
            sec.egress_acls.push(format!("{node}:{if_name}:{acl}"));
        }
    }
    if let Some(dev_sec) = &dev.neutral.security {
        let mut iface_zones: BTreeSet<&str> = BTreeSet::new();
        for (zname, zone) in &dev_sec.security_zones {
            if zone.interfaces.iter().any(|i| i == if_name) {
                iface_zones.insert(zname.as_str());
            }
        }
        for zp in &dev_sec.zone_policies {
            let matches_zone = zp
                .src_zones
                .iter()
                .chain(zp.dst_zones.iter())
                .any(|z| iface_zones.contains(z));
            if matches_zone {
                let src_z = zp.src_zones.iter().collect::<Vec<_>>().join(",");
                let dst_z = zp.dst_zones.iter().collect::<Vec<_>>().join(",");
                sec.zone_policies
                    .push(format!("{node}:{} ({src_z}->{dst_z})", zp.name));
            }
        }
        for nat in &dev_sec.nat_rules {
            if nat.interface.as_deref() == Some(if_name) {
                let label = if nat.name.is_empty() {
                    "nat-rule"
                } else {
                    nat.name.as_str()
                };
                sec.nat_rules.push(format!("{node}:{label}"));
            }
        }
    }
}

fn enrich_from_interfaces(snapshot: &NetworkSnapshot, rel: &mut RelationshipDetail) {
    let src_if = rel
        .source_interface
        .as_deref()
        .and_then(|ifn| snapshot.device(&rel.source)?.neutral.interfaces.get(ifn));
    let dst_if = rel
        .target_interface
        .as_deref()
        .and_then(|ifn| snapshot.device(&rel.target)?.neutral.interfaces.get(ifn));

    let mut reasons: Vec<String> = Vec::new();
    if let Some(existing) = &rel.problem_reason {
        reasons.push(existing.clone());
    }

    if let Some(si) = src_if {
        if rel.source_ips.is_empty() {
            rel.source_ips = iface_ips(si);
        }
        let admin_up = si.enabled.unwrap_or(true);
        rel.source_admin_up = Some(admin_up);
        if !admin_up {
            rel.is_problem = true;
            rel.status = "down".to_string();
            reasons.push(format!(
                "source interface {}:{} is administratively down",
                rel.source, si.name
            ));
        }
        rel.vlans.extend(iface_vlans(si));
        if rel.lag.is_none() {
            rel.lag = iface_lag(si);
        }
    }

    if let Some(di) = dst_if {
        if rel.target_ips.is_empty() {
            rel.target_ips = iface_ips(di);
        }
        let admin_up = di.enabled.unwrap_or(true);
        rel.target_admin_up = Some(admin_up);
        if !admin_up {
            rel.is_problem = true;
            rel.status = "down".to_string();
            reasons.push(format!(
                "target interface {}:{} is administratively down",
                rel.target, di.name
            ));
        }
        rel.vlans.extend(iface_vlans(di));
        if rel.lag.is_none() {
            rel.lag = iface_lag(di);
        }
    }

    match (src_if.and_then(|i| i.mtu), dst_if.and_then(|i| i.mtu)) {
        (Some(m1), Some(m2)) => {
            rel.mtu = Some(m1.min(m2));
            if m1 != m2 {
                rel.is_problem = true;
                if rel.status == "up" || rel.status == "compatible" {
                    rel.status = "degraded".to_string();
                }
                reasons.push(format!("MTU mismatch ({m1} vs {m2})"));
            }
        }
        (Some(m), None) | (None, Some(m)) => {
            rel.mtu = Some(m);
        }
        (None, None) => {}
    }

    // Deduplicate VLANs
    let uniq_vlans: BTreeSet<String> = rel.vlans.drain(..).collect();
    rel.vlans = uniq_vlans.into_iter().collect();

    // Collect security context from both endpoints
    let mut sec = RelationshipSecurityDto::default();
    collect_endpoint_security(
        snapshot,
        &rel.source,
        rel.source_interface.as_deref(),
        &mut sec,
    );
    collect_endpoint_security(
        snapshot,
        &rel.target,
        rel.target_interface.as_deref(),
        &mut sec,
    );
    if !sec.ingress_acls.is_empty()
        || !sec.egress_acls.is_empty()
        || !sec.nat_rules.is_empty()
        || !sec.zone_policies.is_empty()
    {
        rel.security = Some(sec);
    }

    if !reasons.is_empty() {
        rel.problem_reason = Some(reasons.join("; "));
    }
}

fn row_str<'a>(row: &'a hier_config_questions::AnswerRow, key: &str) -> Option<&'a str> {
    row.get(key).and_then(AnswerValue::as_str)
}

fn row_u64(row: &hier_config_questions::AnswerRow, key: &str) -> Option<u64> {
    row.get(key).and_then(AnswerValue::as_u64)
}

/// Builds the full rich relationship list for `dataset`, sorted with `is_problem == true` FIRST.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if hydrating the snapshot or dataplane fails.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn build_relationships(
    dataset: &LoadedDataset,
    revision: u64,
) -> Result<RelationshipsResponse, ServerError> {
    let snapshot = dataset.snapshot()?;
    let dataplane = dataset.dataplane()?;
    let mut rels: Vec<RelationshipDetail> = Vec::new();

    // Index STP port roles by (node, interface) for L2 enrichment
    let stp_tbl = StpTopologyQuestion::new().execute_on_dataplane(&dataplane);
    let mut stp_index: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    for row in stp_tbl.rows() {
        if let (Some(node), Some(iface)) = (row_str(row, "node"), row_str(row, "interface")) {
            stp_index
                .entry((node.to_string(), iface.to_string()))
                .or_default()
                .push(json!({
                    "vlan": row_u64(row, "vlan"),
                    "port_role": row_str(row, "port_role"),
                    "port_state": row_str(row, "port_state"),
                    "root_bridge": row_str(row, "root_bridge"),
                }));
        }
    }

    // 1. BGP relationships
    let bgp_tbl = BgpSessionCompatibilityQuestion::new().execute(&dataplane);
    for (idx, row) in bgp_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node").unwrap_or("unknown").to_string();
        let dst = row_str(row, "remote_node")
            .or_else(|| row_str(row, "remote_ip"))
            .unwrap_or("unknown")
            .to_string();
        let local_ip = row_str(row, "local_ip").map(ToString::to_string);
        let remote_ip = row_str(row, "remote_ip").map(ToString::to_string);
        let cfg_status = row_str(row, "configured_status")
            .unwrap_or("UNKNOWN")
            .to_string();
        let is_compat = cfg_status.eq_ignore_ascii_case("UNIQUE_MATCH");
        let mut rel = RelationshipDetail {
            id: format!("bgp:{src}->{dst}:{idx}"),
            kind: "bgp".to_string(),
            source: src,
            target: dst,
            source_interface: row_str(row, "local_interface").map(ToString::to_string),
            target_interface: row_str(row, "remote_interface").map(ToString::to_string),
            source_ips: local_ip.clone().into_iter().collect(),
            target_ips: remote_ip.clone().into_iter().collect(),
            subnet: None,
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: if is_compat {
                "compatible".to_string()
            } else {
                "incompatible".to_string()
            },
            is_problem: !is_compat,
            problem_reason: (!is_compat).then(|| format!("BGP session status: {cfg_status}")),
            bgp: Some(json!({
                "vrf": row_str(row, "vrf"),
                "local_as": row_u64(row, "local_as"),
                "remote_as": row_u64(row, "remote_as"),
                "local_ip": local_ip,
                "remote_ip": remote_ip,
                "session_type": row_str(row, "session_type"),
                "configured_status": cfg_status,
            })),
            ospf: None,
            isis: None,
            stp: None,
            vlans: Vec::new(),
            lag: None,
            vxlan: None,
            security: None,
        };
        enrich_from_interfaces(&snapshot, &mut rel);
        rels.push(rel);
    }

    // 2. OSPF relationships
    let ospf_tbl = OspfSessionCompatibilityQuestion::new().execute(&dataplane);
    for (idx, row) in ospf_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node")
            .or_else(|| row_str(row, "local_node"))
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        let st = row_str(row, "session_status")
            .unwrap_or("UNKNOWN")
            .to_string();
        let is_compat =
            st.eq_ignore_ascii_case("UNIQUE_MATCH") || st.eq_ignore_ascii_case("COMPATIBLE");
        let mut rel = RelationshipDetail {
            id: format!("ospf:{src}->{dst}:{idx}"),
            kind: "ospf".to_string(),
            source: src,
            target: dst,
            source_interface: row_str(row, "interface")
                .or_else(|| row_str(row, "local_interface"))
                .map(ToString::to_string),
            target_interface: row_str(row, "remote_interface").map(ToString::to_string),
            source_ips: row_str(row, "ip").map_or_default(|s| vec![s.to_string()]),
            target_ips: row_str(row, "remote_ip").map_or_default(|s| vec![s.to_string()]),
            subnet: None,
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: if is_compat {
                "compatible".to_string()
            } else {
                "incompatible".to_string()
            },
            is_problem: !is_compat,
            problem_reason: (!is_compat).then(|| format!("OSPF session status: {st}")),
            bgp: None,
            ospf: Some(json!({
                "vrf": row_str(row, "vrf"),
                "area": row_str(row, "area"),
                "remote_area": row_str(row, "remote_area"),
                "session_status": st,
            })),
            isis: None,
            stp: None,
            vlans: Vec::new(),
            lag: None,
            vxlan: None,
            security: None,
        };
        enrich_from_interfaces(&snapshot, &mut rel);
        rels.push(rel);
    }

    // 3. IS-IS relationships
    let isis_tbl = IsisSessionCompatibilityQuestion::new().execute(&dataplane);
    for (idx, row) in isis_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node")
            .or_else(|| row_str(row, "local_node"))
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        let st = row_str(row, "status").unwrap_or("UNKNOWN").to_string();
        let is_compat = st.eq_ignore_ascii_case("COMPATIBLE")
            || st.eq_ignore_ascii_case("UNIQUE_MATCH")
            || st.eq_ignore_ascii_case("UP");
        let mut rel = RelationshipDetail {
            id: format!("isis:{src}->{dst}:{idx}"),
            kind: "isis".to_string(),
            source: src,
            target: dst,
            source_interface: row_str(row, "interface")
                .or_else(|| row_str(row, "local_interface"))
                .map(ToString::to_string),
            target_interface: row_str(row, "remote_interface").map(ToString::to_string),
            source_ips: Vec::new(),
            target_ips: Vec::new(),
            subnet: None,
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: if is_compat {
                "compatible".to_string()
            } else {
                "incompatible".to_string()
            },
            is_problem: !is_compat,
            problem_reason: (!is_compat).then(|| format!("IS-IS session status: {st}")),
            bgp: None,
            ospf: None,
            isis: Some(json!({
                "level": row_str(row, "level"),
                "status": st,
            })),
            stp: None,
            vlans: Vec::new(),
            lag: None,
            vxlan: None,
            security: None,
        };
        enrich_from_interfaces(&snapshot, &mut rel);
        rels.push(rel);
    }

    // 4. Layer 3 edges
    let l3_tbl = Layer3EdgesQuestion::new().execute(&snapshot);
    for (idx, row) in l3_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node")
            .or_else(|| row_str(row, "node1"))
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node")
            .or_else(|| row_str(row, "node2"))
            .unwrap_or("unknown")
            .to_string();
        let mut rel = RelationshipDetail {
            id: format!("l3:{src}->{dst}:{idx}"),
            kind: "l3".to_string(),
            source: src,
            target: dst,
            source_interface: row_str(row, "interface")
                .or_else(|| row_str(row, "interface1"))
                .map(ToString::to_string),
            target_interface: row_str(row, "remote_interface")
                .or_else(|| row_str(row, "interface2"))
                .map(ToString::to_string),
            source_ips: row_str(row, "ips")
                .or_else(|| row_str(row, "ip1"))
                .map_or_default(|s| vec![s.to_string()]),
            target_ips: row_str(row, "remote_ips")
                .or_else(|| row_str(row, "ip2"))
                .map_or_default(|s| vec![s.to_string()]),
            subnet: row_str(row, "subnet").map(ToString::to_string),
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: "up".to_string(),
            is_problem: false,
            problem_reason: None,
            bgp: None,
            ospf: None,
            isis: None,
            stp: None,
            vlans: Vec::new(),
            lag: None,
            vxlan: None,
            security: None,
        };
        enrich_from_interfaces(&snapshot, &mut rel);
        rels.push(rel);
    }

    // 5. Layer 2 edges (with STP role/state & VLAN enrichment)
    let l2_tbl = EdgesQuestion::new(EdgeType::Layer2).execute_dataplane(&dataplane);
    for (idx, row) in l2_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node")
            .or_else(|| row_str(row, "node1"))
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node")
            .or_else(|| row_str(row, "node2"))
            .unwrap_or("unknown")
            .to_string();
        let src_if = row_str(row, "interface")
            .or_else(|| row_str(row, "interface1"))
            .map(ToString::to_string);
        let dst_if = row_str(row, "remote_interface")
            .or_else(|| row_str(row, "interface2"))
            .map(ToString::to_string);

        let stp_info = src_if
            .as_ref()
            .and_then(|ifn| stp_index.get(&(src.clone(), ifn.clone())))
            .cloned();
        let is_stp_blocked = stp_info.as_ref().is_some_and(|entries| {
            entries.iter().any(|e| {
                e.get("port_role")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.eq_ignore_ascii_case("blocked"))
            })
        });

        let mut rel = RelationshipDetail {
            id: format!("l2:{src}->{dst}:{idx}"),
            kind: "l2".to_string(),
            source: src,
            target: dst,
            source_interface: src_if,
            target_interface: dst_if,
            source_ips: Vec::new(),
            target_ips: Vec::new(),
            subnet: None,
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: if is_stp_blocked {
                "blocked".to_string()
            } else {
                "up".to_string()
            },
            is_problem: false,
            problem_reason: None,
            bgp: None,
            ospf: None,
            isis: None,
            stp: stp_info.map(Value::Array),
            vlans: Vec::new(),
            lag: None,
            vxlan: None,
            security: None,
        };
        enrich_from_interfaces(&snapshot, &mut rel);
        rels.push(rel);
    }

    // 6. VXLAN tunnel edges
    let vxlan_tbl = VxlanEdgesQuestion::new().execute(&dataplane);
    for (idx, row) in vxlan_tbl.rows().iter().enumerate() {
        let src = row_str(row, "node").unwrap_or("unknown").to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        rels.push(RelationshipDetail {
            id: format!("vxlan:{src}->{dst}:{idx}"),
            kind: "vxlan".to_string(),
            source: src,
            target: dst,
            source_interface: None,
            target_interface: None,
            source_ips: row_str(row, "vtep_address").map_or_default(|s| vec![s.to_string()]),
            target_ips: row_str(row, "remote_vtep_address").map_or_default(|s| vec![s.to_string()]),
            subnet: None,
            mtu: None,
            source_admin_up: None,
            target_admin_up: None,
            status: "up".to_string(),
            is_problem: false,
            problem_reason: None,
            bgp: None,
            ospf: None,
            isis: None,
            stp: None,
            vlans: Vec::new(),
            lag: None,
            vxlan: Some(json!({
                "vni": row_u64(row, "vni"),
                "vtep_address": row_str(row, "vtep_address"),
                "remote_vtep_address": row_str(row, "remote_vtep_address"),
            })),
            security: None,
        });
    }

    // 7. Also surface any explicitly admin-down L3/L2 interfaces with configured IPs or descriptions
    // that weren't already surfaced in an edge, so down links are always visible at the top!
    let covered_ifaces: BTreeSet<(String, String)> = rels
        .iter()
        .flat_map(|r| {
            let a = r
                .source_interface
                .as_ref()
                .map(|i| (r.source.clone(), i.clone()));
            let b = r
                .target_interface
                .as_ref()
                .map(|i| (r.target.clone(), i.clone()));
            a.into_iter().chain(b)
        })
        .collect();

    for (dev_name, dev) in snapshot.devices() {
        for (if_name, iface) in &dev.neutral.interfaces {
            if iface.enabled == Some(false)
                && !covered_ifaces.contains(&(dev_name.clone(), if_name.clone()))
            {
                let ips = iface_ips(iface);
                if ips.is_empty() && iface.l2.is_none() {
                    continue;
                }
                let mut rel = RelationshipDetail {
                    id: format!("down:{dev_name}:{if_name}"),
                    kind: "l3".to_string(),
                    source: dev_name.clone(),
                    target: "unconnected".to_string(),
                    source_interface: Some(if_name.clone()),
                    target_interface: None,
                    source_ips: ips,
                    target_ips: Vec::new(),
                    subnet: None,
                    mtu: iface.mtu,
                    source_admin_up: Some(false),
                    target_admin_up: None,
                    status: "down".to_string(),
                    is_problem: true,
                    problem_reason: Some(format!(
                        "interface {dev_name}:{if_name} is administratively down"
                    )),
                    bgp: None,
                    ospf: None,
                    isis: None,
                    stp: None,
                    vlans: iface_vlans(iface),
                    lag: iface_lag(iface),
                    vxlan: None,
                    security: None,
                };
                let mut sec = RelationshipSecurityDto::default();
                collect_endpoint_security(&snapshot, dev_name, Some(if_name), &mut sec);
                if !sec.ingress_acls.is_empty()
                    || !sec.egress_acls.is_empty()
                    || !sec.nat_rules.is_empty()
                    || !sec.zone_policies.is_empty()
                {
                    rel.security = Some(sec);
                }
                rels.push(rel);
            }
        }
    }

    // Sort problem / down / mismatched relationships FIRST (`is_problem: true` before `false`),
    // then by kind, source, target, id.
    rels.sort_by(|a, b| {
        b.is_problem
            .cmp(&a.is_problem)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.id.cmp(&b.id))
    });

    let total = rels.len();
    let problem_count = rels.iter().filter(|r| r.is_problem).count();

    Ok(RelationshipsResponse {
        snapshot_id: dataset.id.clone(),
        total,
        problem_count,
        relationships: rels,
        revision,
    })
}
