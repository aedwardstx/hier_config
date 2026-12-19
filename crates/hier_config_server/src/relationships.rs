//! Rich relationship detail extraction for `GET /api/v1/snapshots/{id}/relationships`.
//!
//! Aggregates L3, BGP, OSPF, IS-IS, L2, STP, VLAN/trunk, LAG/MLAG, VXLAN, and
//! endpoint security policy (ACL / NAT / zone) metadata, sorting down / degraded /
//! mismatched relationships FIRST (`is_problem == true`).

use std::collections::{BTreeMap, BTreeSet};

use hier_config_dataplane::Dataplane;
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

const MAX_SCOPED_REL_DEVICES: usize = 60;
const MAX_LAZY_L1_EDGES: usize = 500;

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

impl RelationshipSecurityDto {
    const fn is_empty(&self) -> bool {
        self.ingress_acls.is_empty()
            && self.egress_acls.is_empty()
            && self.nat_rules.is_empty()
            && self.zone_policies.is_empty()
    }
}

/// Full structured metadata for a single network relationship / edge.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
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

impl RelationshipDetail {
    fn new(id: String, kind: &str, source: String, target: String, status: &str) -> Self {
        Self {
            id,
            kind: kind.to_string(),
            source,
            target,
            status: status.to_string(),
            ..Self::default()
        }
    }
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

fn apply_endpoint_iface(
    rel: &mut RelationshipDetail,
    iface: &NeutralInterface,
    is_source: bool,
    reasons: &mut Vec<String>,
) {
    let (side, node, ips, admin_up_slot) = if is_source {
        (
            "source",
            rel.source.as_str(),
            &mut rel.source_ips,
            &mut rel.source_admin_up,
        )
    } else {
        (
            "target",
            rel.target.as_str(),
            &mut rel.target_ips,
            &mut rel.target_admin_up,
        )
    };
    if ips.is_empty() {
        *ips = iface_ips(iface);
    }
    let admin_up = iface.enabled.unwrap_or(true);
    *admin_up_slot = Some(admin_up);
    if !admin_up {
        rel.is_problem = true;
        rel.status = "down".to_string();
        reasons.push(format!(
            "{side} interface {node}:{} is administratively down",
            iface.name
        ));
    }
    rel.vlans.extend(iface_vlans(iface));
    if rel.lag.is_none() {
        rel.lag = iface_lag(iface);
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

    let mut reasons: Vec<String> = rel.problem_reason.iter().cloned().collect();

    if let Some(si) = src_if {
        apply_endpoint_iface(rel, si, true, &mut reasons);
    }
    if let Some(di) = dst_if {
        apply_endpoint_iface(rel, di, false, &mut reasons);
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
        (Some(m), None) | (None, Some(m)) => rel.mtu = Some(m),
        (None, None) => {}
    }

    rel.vlans = rel
        .vlans
        .drain(..)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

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
    if !sec.is_empty() {
        rel.security = Some(sec);
    }
    if !reasons.is_empty() {
        rel.problem_reason = Some(reasons.join("; "));
    }
}

fn row_str<'a>(row: &'a hier_config_questions::AnswerRow, key: &str) -> Option<&'a str> {
    row.get(key).and_then(AnswerValue::as_str)
}

fn row_str_or<'a>(
    row: &'a hier_config_questions::AnswerRow,
    primary: &str,
    fallback: &str,
) -> Option<&'a str> {
    row_str(row, primary).or_else(|| row_str(row, fallback))
}

fn row_u64(row: &hier_config_questions::AnswerRow, key: &str) -> Option<u64> {
    row.get(key).and_then(AnswerValue::as_u64)
}

fn push_enriched(
    snapshot: &NetworkSnapshot,
    rels: &mut Vec<RelationshipDetail>,
    mut rel: RelationshipDetail,
) {
    enrich_from_interfaces(snapshot, &mut rel);
    rels.push(rel);
}

/// Builds the full rich relationship list for `dataset`, sorted with `is_problem == true` FIRST.
///
/// For large lazy file-backed fleets (`> 120` devices) when unscoped, returns zero-hydration
/// Layer 1 sidecar relationships (if present) instead of converging the entire fleet.
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if hydrating the snapshot or dataplane fails.
pub fn build_relationships(
    dataset: &LoadedDataset,
    revision: u64,
) -> Result<RelationshipsResponse, ServerError> {
    build_relationships_scoped(dataset, None, revision)
}

/// Builds relationships optionally scoped by a device/substring filter `query` so large lazy
/// fleets hydrate only the matched device neighborhood (`<= 60` devices).
///
/// # Errors
///
/// Returns [`ServerError::Internal`] if hydrating the scoped snapshot fails.
pub fn build_relationships_scoped(
    dataset: &LoadedDataset,
    query: Option<&str>,
    revision: u64,
) -> Result<RelationshipsResponse, ServerError> {
    if dataset.is_large_lazy_fleet() {
        let trimmed = query.map(str::trim).filter(|s| !s.is_empty());
        if let Some(q) = trimmed {
            let seeds = dataset.match_devices_substring(q, 25);
            if seeds.is_empty() {
                return Ok(RelationshipsResponse {
                    snapshot_id: dataset.id.clone(),
                    total: 0,
                    problem_count: 0,
                    relationships: Vec::new(),
                    revision,
                });
            }
            let scoped_names = dataset.expand_lazy_coi(&seeds, 1, MAX_SCOPED_REL_DEVICES);
            let scoped_snap = dataset.build_scoped_snapshot(&scoped_names)?;
            let scoped_dp = Dataplane::from_snapshot(&scoped_snap);
            return Ok(build_relationships_on_snapshot(
                &dataset.id,
                &scoped_snap,
                &scoped_dp,
                revision,
            ));
        }
        return Ok(build_lazy_l1_relationships(dataset, revision));
    }

    let snapshot = dataset.snapshot()?;
    let dataplane = dataset.dataplane()?;
    Ok(build_relationships_on_snapshot(
        &dataset.id,
        &snapshot,
        &dataplane,
        revision,
    ))
}

fn build_lazy_l1_relationships(dataset: &LoadedDataset, revision: u64) -> RelationshipsResponse {
    let mut rels = Vec::new();
    if let Some(l1) = &dataset.layer1_topology {
        for (idx, edge) in l1.edges().iter().take(MAX_LAZY_L1_EDGES).enumerate() {
            let mut rel = RelationshipDetail::new(
                format!("l1:{}->{}:{idx}", edge.node1.node, edge.node2.node),
                "l1",
                edge.node1.node.clone(),
                edge.node2.node.clone(),
                "up",
            );
            rel.source_interface = Some(edge.node1.interface.clone());
            rel.target_interface = Some(edge.node2.interface.clone());
            rels.push(rel);
        }
    }
    let total = rels.len();
    RelationshipsResponse {
        snapshot_id: dataset.id.clone(),
        total,
        problem_count: 0,
        relationships: rels,
        revision,
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_relationships_on_snapshot(
    snapshot_id: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    revision: u64,
) -> RelationshipsResponse {
    let mut rels: Vec<RelationshipDetail> = Vec::new();

    // Index STP port roles by (node, interface) for L2 enrichment
    let stp_tbl = StpTopologyQuestion::new().execute_on_dataplane(dataplane);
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
    for (idx, row) in BgpSessionCompatibilityQuestion::new()
        .execute(dataplane)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str(row, "node").unwrap_or("unknown").to_string();
        let dst = row_str_or(row, "remote_node", "remote_ip")
            .unwrap_or("unknown")
            .to_string();
        let local_ip = row_str(row, "local_ip").map(ToString::to_string);
        let remote_ip = row_str(row, "remote_ip").map(ToString::to_string);
        let cfg_status = row_str(row, "configured_status")
            .unwrap_or("UNKNOWN")
            .to_string();
        let is_compat = cfg_status.eq_ignore_ascii_case("UNIQUE_MATCH");
        let mut rel = RelationshipDetail::new(
            format!("bgp:{src}->{dst}:{idx}"),
            "bgp",
            src,
            dst,
            if is_compat {
                "compatible"
            } else {
                "incompatible"
            },
        );
        rel.source_interface = row_str(row, "local_interface").map(ToString::to_string);
        rel.target_interface = row_str(row, "remote_interface").map(ToString::to_string);
        rel.source_ips = local_ip.clone().into_iter().collect();
        rel.target_ips = remote_ip.clone().into_iter().collect();
        rel.is_problem = !is_compat;
        rel.problem_reason = (!is_compat).then(|| format!("BGP session status: {cfg_status}"));
        rel.bgp = Some(json!({
            "vrf": row_str(row, "vrf"),
            "local_as": row_u64(row, "local_as"),
            "remote_as": row_u64(row, "remote_as"),
            "local_ip": local_ip,
            "remote_ip": remote_ip,
            "session_type": row_str(row, "session_type"),
            "configured_status": cfg_status,
        }));
        push_enriched(snapshot, &mut rels, rel);
    }

    // 2. OSPF relationships
    for (idx, row) in OspfSessionCompatibilityQuestion::new()
        .execute(dataplane)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str_or(row, "node", "local_node")
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        let st = row_str(row, "session_status")
            .unwrap_or("UNKNOWN")
            .to_string();
        let is_compat =
            st.eq_ignore_ascii_case("UNIQUE_MATCH") || st.eq_ignore_ascii_case("COMPATIBLE");
        let mut rel = RelationshipDetail::new(
            format!("ospf:{src}->{dst}:{idx}"),
            "ospf",
            src,
            dst,
            if is_compat {
                "compatible"
            } else {
                "incompatible"
            },
        );
        rel.source_interface =
            row_str_or(row, "interface", "local_interface").map(ToString::to_string);
        rel.target_interface = row_str(row, "remote_interface").map(ToString::to_string);
        rel.source_ips = row_str(row, "ip").map_or_default(|s| vec![s.to_string()]);
        rel.target_ips = row_str(row, "remote_ip").map_or_default(|s| vec![s.to_string()]);
        rel.is_problem = !is_compat;
        rel.problem_reason = (!is_compat).then(|| format!("OSPF session status: {st}"));
        rel.ospf = Some(json!({
            "vrf": row_str(row, "vrf"),
            "area": row_str(row, "area"),
            "remote_area": row_str(row, "remote_area"),
            "session_status": st,
        }));
        push_enriched(snapshot, &mut rels, rel);
    }

    // 3. IS-IS relationships
    for (idx, row) in IsisSessionCompatibilityQuestion::new()
        .execute(dataplane)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str_or(row, "node", "local_node")
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        let st = row_str(row, "status").unwrap_or("UNKNOWN").to_string();
        let is_compat = ["COMPATIBLE", "UNIQUE_MATCH", "UP"]
            .iter()
            .any(|ok| st.eq_ignore_ascii_case(ok));
        let mut rel = RelationshipDetail::new(
            format!("isis:{src}->{dst}:{idx}"),
            "isis",
            src,
            dst,
            if is_compat {
                "compatible"
            } else {
                "incompatible"
            },
        );
        rel.source_interface =
            row_str_or(row, "interface", "local_interface").map(ToString::to_string);
        rel.target_interface = row_str(row, "remote_interface").map(ToString::to_string);
        rel.is_problem = !is_compat;
        rel.problem_reason = (!is_compat).then(|| format!("IS-IS session status: {st}"));
        rel.isis = Some(json!({ "level": row_str(row, "level"), "status": st }));
        push_enriched(snapshot, &mut rels, rel);
    }

    // 4. Layer 3 edges
    for (idx, row) in Layer3EdgesQuestion::new()
        .execute(snapshot)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str_or(row, "node", "node1")
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str_or(row, "remote_node", "node2")
            .unwrap_or("unknown")
            .to_string();
        let mut rel =
            RelationshipDetail::new(format!("l3:{src}->{dst}:{idx}"), "l3", src, dst, "up");
        rel.source_interface = row_str_or(row, "interface", "interface1").map(ToString::to_string);
        rel.target_interface =
            row_str_or(row, "remote_interface", "interface2").map(ToString::to_string);
        rel.source_ips = row_str_or(row, "ips", "ip1").map_or_default(|s| vec![s.to_string()]);
        rel.target_ips =
            row_str_or(row, "remote_ips", "ip2").map_or_default(|s| vec![s.to_string()]);
        rel.subnet = row_str(row, "subnet").map(ToString::to_string);
        push_enriched(snapshot, &mut rels, rel);
    }

    // 5. Layer 2 edges (with STP role/state & VLAN enrichment)
    for (idx, row) in EdgesQuestion::new(EdgeType::Layer2)
        .execute_dataplane(dataplane)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str_or(row, "node", "node1")
            .unwrap_or("unknown")
            .to_string();
        let dst = row_str_or(row, "remote_node", "node2")
            .unwrap_or("unknown")
            .to_string();
        let src_if = row_str_or(row, "interface", "interface1").map(ToString::to_string);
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
        let mut rel = RelationshipDetail::new(
            format!("l2:{src}->{dst}:{idx}"),
            "l2",
            src,
            dst,
            if is_stp_blocked { "blocked" } else { "up" },
        );
        rel.source_interface = src_if;
        rel.target_interface =
            row_str_or(row, "remote_interface", "interface2").map(ToString::to_string);
        rel.stp = stp_info.map(Value::Array);
        push_enriched(snapshot, &mut rels, rel);
    }

    // 6. VXLAN tunnel edges
    for (idx, row) in VxlanEdgesQuestion::new()
        .execute(dataplane)
        .rows()
        .iter()
        .enumerate()
    {
        let src = row_str(row, "node").unwrap_or("unknown").to_string();
        let dst = row_str(row, "remote_node").unwrap_or("unknown").to_string();
        let mut rel =
            RelationshipDetail::new(format!("vxlan:{src}->{dst}:{idx}"), "vxlan", src, dst, "up");
        rel.source_ips = row_str(row, "vtep_address").map_or_default(|s| vec![s.to_string()]);
        rel.target_ips =
            row_str(row, "remote_vtep_address").map_or_default(|s| vec![s.to_string()]);
        rel.vxlan = Some(json!({
            "vni": row_u64(row, "vni"),
            "vtep_address": row_str(row, "vtep_address"),
            "remote_vtep_address": row_str(row, "remote_vtep_address"),
        }));
        rels.push(rel);
    }

    // 7. Also surface any explicitly admin-down L3/L2 interfaces with configured IPs or descriptions
    // that weren't already surfaced in an edge, so down links are always visible at the top!
    let covered_ifaces: BTreeSet<(String, String)> = rels
        .iter()
        .flat_map(|r| {
            r.source_interface
                .as_ref()
                .map(|i| (r.source.clone(), i.clone()))
                .into_iter()
                .chain(
                    r.target_interface
                        .as_ref()
                        .map(|i| (r.target.clone(), i.clone())),
                )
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
                let mut rel = RelationshipDetail::new(
                    format!("down:{dev_name}:{if_name}"),
                    "l3",
                    dev_name.clone(),
                    "unconnected".to_string(),
                    "down",
                );
                rel.source_interface = Some(if_name.clone());
                rel.source_ips = ips;
                rel.mtu = iface.mtu;
                rel.source_admin_up = Some(false);
                rel.is_problem = true;
                rel.problem_reason = Some(format!(
                    "interface {dev_name}:{if_name} is administratively down"
                ));
                rel.vlans = iface_vlans(iface);
                rel.lag = iface_lag(iface);
                let mut sec = RelationshipSecurityDto::default();
                collect_endpoint_security(snapshot, dev_name, Some(if_name), &mut sec);
                if !sec.is_empty() {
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

    RelationshipsResponse {
        snapshot_id: snapshot_id.to_string(),
        total,
        problem_count,
        relationships: rels,
        revision,
    }
}
