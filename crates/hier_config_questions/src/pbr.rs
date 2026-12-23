//! Policy-Based Routing (PBR) and Filter-Based Forwarding (FBF) introspection
//! question (`pbr_policies`), reporting per-entry match criteria, configured
//! forwarding actions, object-tracking state, and live L3 next-hop reachability.

use hier_config_questions_core::{answer_row, define_table_question};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use hier_config_dataplane::{Dataplane, PbrRuleActionKind, resolve_pbr_entry_decision};
use hier_config_ir::{DEFAULT_VRF, PbrEntry};

use crate::answer::AnswerValue;
use crate::dsl::{filtered_devices, str_list};

define_table_question! {
    /// Topology-wide question reporting configured Policy-Based Routing (PBR)
    /// and Filter-Based Forwarding (FBF) entries, their bound ingress interfaces,
    /// match criteria, tracked object status, and live next-hop/interface
    /// forwarding resolution.
    pub struct PbrPoliciesQuestion {
        /// Optional device name filter (empty inspects all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional PBR policy name filter (empty inspects all policies).
        policies: Vec<String> => set with_policies,
    }
    table = "pbr_policies",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str,
        "policy_name": Str,
        "bound_interfaces": List,
        "address_families": List,
        "vrf": Str,
        "sequence": Int,
        "entry_name": Str,
        "action": Str,
        "match_acls": List,
        "match_prefix_lists": List,
        "match_criteria": Str,
        "configured_targets": List,
        "track_ids": List,
        "track_status": List,
        "active_target": Str,
        "failover": Bool,
        "status": Str,
    },
    rows(rows) {
        let empty_ribs = BTreeMap::new();
        for (device_name, device) in filtered_devices(dataplane.snapshot(), &self.nodes) {
            let Some(policies) = device.neutral.pbr_policies() else {
                continue;
            };
            let device_ribs = dataplane.device_ribs(device_name).unwrap_or(&empty_ribs);

            for (pol_name, policy) in policies {
                if !self.policies.is_empty() && !self.policies.iter().any(|p| p == pol_name) {
                    continue;
                }

                let mut vrf_bindings: BTreeMap<String, (Vec<String>, BTreeSet<&'static str>)> =
                    BTreeMap::new();
                for iface in device.neutral.interfaces.values() {
                    let binds_v4 = iface.pbr_policy() == Some(pol_name.as_str());
                    let binds_v6 = iface.ipv6_pbr_policy() == Some(pol_name.as_str());
                    if binds_v4 || binds_v6 {
                        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
                        let slot = vrf_bindings.entry(vrf).or_default();
                        slot.0.push(iface.name.to_string());
                        if binds_v4 {
                            slot.1.insert("ipv4");
                        }
                        if binds_v6 {
                            slot.1.insert("ipv6");
                        }
                    }
                }

                let scopes: Vec<(String, Vec<String>, Vec<&'static str>, bool)> =
                    if vrf_bindings.is_empty() {
                        vec![(
                            DEFAULT_VRF.to_string(),
                            Vec::new(),
                            infer_entry_afs(&policy.entries),
                            false,
                        )]
                    } else {
                        vrf_bindings
                            .into_iter()
                            .map(|(vrf, (mut ifaces, afs))| {
                                ifaces.sort();
                                ifaces.dedup();
                                (vrf, ifaces, afs.into_iter().collect(), true)
                            })
                            .collect()
                    };

                for (vrf, bound_ifaces, afs, is_bound) in &scopes {
                    for entry in &policy.entries {
                        let decision = resolve_pbr_entry_decision(
                            dataplane,
                            device_name,
                            vrf,
                            pol_name,
                            entry,
                        );
                        let (targets, track_ids, track_status) =
                            summarize_entry_targets(entry, &device.neutral, device_ribs, dataplane);
                        let active_target = decision
                            .selected_next_hop
                            .map(|ip| AnswerValue::String(ip.to_string()))
                            .or_else(|| decision.target.map(AnswerValue::String))
                            .unwrap_or(AnswerValue::Null);
                        let status = if *is_bound {
                            match decision.action_kind {
                                PbrRuleActionKind::Bypass => "bypass",
                                PbrRuleActionKind::Drop => "drop",
                                _ if decision.fell_back_to_fib => "fallback_to_fib",
                                _ if decision.failover => "failover",
                                _ => "active",
                            }
                        } else {
                            "unbound"
                        };

                        rows.push(answer_row! {
                            "node" => device_name.as_str(),
                            "policy_name" => pol_name.as_str(),
                            "bound_interfaces" => str_list(bound_ifaces.iter()),
                            "address_families" => str_list(afs.iter().copied()),
                            "vrf" => vrf.as_str(),
                            "sequence" => entry.sequence.map_or(AnswerValue::Null, |s| AnswerValue::UInt(u64::from(s))),
                            "entry_name" => entry.name.as_deref().map_or(AnswerValue::Null, |n| AnswerValue::String(n.to_string())),
                            "action" => decision.action_kind.as_str(),
                            "match_acls" => str_list(entry.effective_acls()),
                            "match_prefix_lists" => str_list(entry.match_prefix_lists.iter()),
                            "match_criteria" => format_entry_match_criteria(entry),
                            "configured_targets" => str_list(targets.iter()),
                            "track_ids" => str_list(track_ids.iter()),
                            "track_status" => str_list(track_status.iter()),
                            "active_target" => active_target,
                            "failover" => decision.failover,
                            "status" => status,
                        });
                    }
                }
            }
        }
    }
}

fn infer_entry_afs(entries: &[PbrEntry]) -> Vec<&'static str> {
    let mut afs = BTreeSet::new();
    for e in entries {
        for pfx in e.src_prefixes.iter().chain(&e.dst_prefixes) {
            afs.insert(if pfx.is_ipv6() { "ipv6" } else { "ipv4" });
        }
        for nh in e.effective_next_hops().iter() {
            afs.insert(if nh.address.is_ipv6() { "ipv6" } else { "ipv4" });
        }
    }
    if afs.is_empty() {
        vec!["ipv4"]
    } else {
        afs.into_iter().collect()
    }
}

fn format_entry_match_criteria(entry: &PbrEntry) -> String {
    let mut parts: Vec<String> = Vec::new();
    let acls = entry.effective_acls();
    if !acls.is_empty() {
        parts.push(format!("acl={}", acls.join("|")));
    }
    if !entry.match_prefix_lists.is_empty() {
        parts.push(format!(
            "prefix-list={}",
            entry.match_prefix_lists.join("|")
        ));
    }
    if !entry.src_prefixes.is_empty() {
        let s: Vec<String> = entry.src_prefixes.iter().map(ToString::to_string).collect();
        parts.push(format!("src={}", s.join("|")));
    }
    if !entry.dst_prefixes.is_empty() {
        let d: Vec<String> = entry.dst_prefixes.iter().map(ToString::to_string).collect();
        parts.push(format!("dst={}", d.join("|")));
    }
    if let Some(proto) = entry.protocol {
        parts.push(format!("proto={proto}"));
    }
    if !entry.src_ports.is_empty() {
        let p: Vec<String> = entry.src_ports.iter().map(ToString::to_string).collect();
        parts.push(format!("sport={}", p.join("|")));
    }
    if !entry.dst_ports.is_empty() {
        let p: Vec<String> = entry.dst_ports.iter().map(ToString::to_string).collect();
        parts.push(format!("dport={}", p.join("|")));
    }
    if !entry.dscps.is_empty() {
        let d: Vec<String> = entry.dscps.iter().map(u8::to_string).collect();
        parts.push(format!("dscp={}", d.join("|")));
    }
    if entry.packet_length_min.is_some() || entry.packet_length_max.is_some() {
        parts.push(format!(
            "len={}..{}",
            entry.packet_length_min.unwrap_or(0),
            entry.packet_length_max.unwrap_or(u16::MAX)
        ));
    }
    if parts.is_empty() {
        "any".to_string()
    } else {
        parts.join(", ")
    }
}

fn summarize_entry_targets(
    entry: &PbrEntry,
    config: &hier_config_ir::NeutralConfig,
    device_ribs: &BTreeMap<String, hier_config_route_arena::VrfRib>,
    dataplane: &Dataplane,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut targets = Vec::new();
    let mut track_ids = Vec::new();
    let mut track_status = Vec::new();

    if entry.bypass {
        targets.push("bypass".to_string());
        return (targets, track_ids, track_status);
    }
    if entry.drop {
        targets.push("drop".to_string());
        return (targets, track_ids, track_status);
    }

    for nh in entry.effective_next_hops().iter() {
        let mut desc = nh.address.to_string();
        if let Some(vrf) = &nh.vrf {
            let _ = write!(desc, "@{vrf}");
        }
        if let Some(tid) = nh.track_id {
            let _ = write!(desc, "(track:{tid})");
            track_ids.push(tid.to_string());
            let up = dataplane.tracks().is_track_up(tid, config, device_ribs);
            track_status.push(format!("{tid}:{}", if up { "up" } else { "down" }));
        }
        targets.push(desc);
    }
    if let Some(iface) = &entry.set_interface {
        targets.push(format!("interface:{iface}"));
    }
    if let Some(vrf) = &entry.set_next_vrf {
        targets.push(format!("vrf:{vrf}"));
    }
    (targets, track_ids, track_status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        DeviceConfig, NeutralConfig, NeutralInterface, PbrNextHop, PbrPolicy, TrackKind,
        TrackObject,
    };
    use hier_config_route_arena::TrackEvaluator;
    use hier_config_topology::NetworkSnapshot;
    use std::net::Ipv4Addr;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pbr_policies_question_reports_bypass_tracked_failover_and_unbound() {
        let mut r1 = NeutralConfig::new();
        r1.system.hostname = Some("r1".into());
        let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
        gi0.l3_mut()
            .ipv4_addresses
            .push("10.10.1.1/24".parse().unwrap());
        gi0.security_mut().pbr_policy = Some("PBR_EDGE".into());
        r1.interfaces.insert(gi0.name.to_string(), gi0);

        let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
        gi1.l3_mut()
            .ipv4_addresses
            .push("198.51.100.1/30".parse().unwrap());
        r1.interfaces.insert(gi1.name.to_string(), gi1);

        let mut gi2 = NeutralInterface::new("GigabitEthernet0/2");
        gi2.l3_mut()
            .ipv4_addresses
            .push("198.51.100.5/30".parse().unwrap());
        r1.interfaces.insert(gi2.name.to_string(), gi2);

        r1.routing_mut().track_objects.insert(
            10,
            TrackObject::new(
                10,
                TrackKind::IpSlaReachability {
                    sla_id: 10,
                    target: None,
                },
            ),
        );
        r1.routing_mut().track_objects.insert(
            20,
            TrackObject::new(
                20,
                TrackKind::IpSlaReachability {
                    sla_id: 20,
                    target: None,
                },
            ),
        );
        r1.overlays_mut().pbr_policies.insert(
            "PBR_EDGE".into(),
            PbrPolicy {
                name: "PBR_EDGE".into(),
                entries: vec![
                    PbrEntry {
                        sequence: Some(10),
                        bypass: true,
                        match_acls: vec!["ACL_CORP".into()],
                        ..PbrEntry::default()
                    },
                    PbrEntry {
                        sequence: Some(20),
                        match_acls: vec!["ACL_APP".into()],
                        next_hops: vec![
                            PbrNextHop {
                                address: Ipv4Addr::new(198, 51, 100, 2).into(),
                                track_id: Some(10),
                                vrf: None,
                            },
                            PbrNextHop {
                                address: Ipv4Addr::new(198, 51, 100, 6).into(),
                                track_id: Some(20),
                                vrf: None,
                            },
                        ],
                        ..PbrEntry::default()
                    },
                ],
            },
        );
        r1.overlays_mut().pbr_policies.insert(
            "PBR_UNUSED".into(),
            PbrPolicy {
                name: "PBR_UNUSED".into(),
                entries: vec![PbrEntry {
                    sequence: Some(10),
                    drop: true,
                    ..PbrEntry::default()
                }],
            },
        );

        let mut isp2 = NeutralConfig::new();
        isp2.system.hostname = Some("isp2".into());
        let mut isp2_gi = NeutralInterface::new("GigabitEthernet0/0");
        isp2_gi
            .l3_mut()
            .ipv4_addresses
            .push("198.51.100.6/30".parse().unwrap());
        isp2.interfaces.insert(isp2_gi.name.to_string(), isp2_gi);

        let snap = NetworkSnapshot::new()
            .with_device("r1", DeviceConfig::from_neutral(r1))
            .with_device("isp2", DeviceConfig::from_neutral(isp2));

        let tracks = TrackEvaluator::new()
            .with_override(10, false)
            .with_override(20, true);
        let dp = Dataplane::from_snapshot_with_tracks(&snap, &tracks);

        let tbl = PbrPoliciesQuestion::new().execute(&dp);
        assert_eq!(tbl.len(), 3);
        let rows = tbl.rows();
        assert_eq!(
            rows[0].get("policy_name"),
            Some(&AnswerValue::from("PBR_EDGE"))
        );
        assert_eq!(rows[0].get("status"), Some(&AnswerValue::from("bypass")));
        assert_eq!(rows[1].get("status"), Some(&AnswerValue::from("failover")));
        assert_eq!(
            rows[1].get("active_target"),
            Some(&AnswerValue::from("198.51.100.6"))
        );
        assert_eq!(rows[1].get("failover"), Some(&AnswerValue::Bool(true)));
        assert_eq!(
            rows[2].get("policy_name"),
            Some(&AnswerValue::from("PBR_UNUSED"))
        );
        assert_eq!(rows[2].get("status"), Some(&AnswerValue::from("unbound")));
    }
}
