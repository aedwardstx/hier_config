//! Parity and `Arc::ptr_eq` fast-path tests for `NeutralConfig::semantic_diff`
//! across `PolicyCatalog`, `RoutingConfig`, and `SecurityConfig`.

use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::secret::serialize_with_secrets;
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BfdProfile, BfdTimers,
    BgpNeighbor, BgpProcess, CatalogMap, ChangeKind, CommunityList, CommunityListEntry,
    EigrpProcess, FirewallSessionConfig, IpAccessList, IpPrefix, Ipv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix, IsisProcess, MulticastConfig, NatDirection, NatKind, NatPool, NatRule,
    NetworkObjectGroup, NeutralConfig, OspfProcess, Ospfv3Process, PrefixList, PrefixListEntry,
    RipProcess, RouteExistenceCondition, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    SecretValue, SecurityConfig, SecurityZone, SemanticDiff, SemanticDiffEntry, ServiceObjectGroup,
    StaticRoute, StaticRouteNextHop, TrackKind, TrackObject, VrfMulticastConfig, WebfilterProfile,
    ZonePolicyRule,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Reference full-JSON oracle replicating the legacy whole-domain `serde_json::to_value`
/// diffing algorithm for `NeutralConfig`, used to verify 100% bit-for-bit parity.
#[allow(clippy::too_many_lines)]
fn reference_full_json_diff(
    before: &NeutralConfig,
    after: &NeutralConfig,
    include_secrets: bool,
) -> SemanticDiff {
    fn is_empty_container(v: &Value) -> bool {
        match v {
            Value::Null => true,
            Value::Object(m) => m.is_empty(),
            Value::Array(a) => a.is_empty(),
            _ => false,
        }
    }

    fn array_element_key(path: &str, elem: &Value) -> Option<String> {
        let obj = elem.as_object()?;
        let leaf = path.rsplit('.').next().unwrap_or(path);
        match leaf {
            "bgp_processes" => {
                let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
                let asn = obj.get("local_as")?.as_u64()?;
                Some(format!("{vrf}:{asn}"))
            }
            "ospf_processes" | "ospfv3_processes" => {
                let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
                let pid = obj.get("process_id")?.as_str()?;
                Some(format!("{vrf}:{pid}"))
            }
            "isis_processes" => {
                let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
                let tag = obj.get("tag")?.as_str()?;
                Some(format!("{vrf}:{tag}"))
            }
            "eigrp_processes" => {
                let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
                let asn = obj.get("asn")?.as_u64()?;
                Some(format!("{vrf}:{asn}"))
            }
            "rip_processes" => {
                let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
                Some(vrf.to_string())
            }
            "fhrp_groups" => {
                let proto = obj.get("protocol")?.as_str()?;
                let gid = obj.get("group_id")?.as_u64()?;
                Some(format!("{proto}:{gid}"))
            }
            "neighbors" => obj.get("peer_ip").and_then(Value::as_str).map(String::from),
            "lines" | "statements" | "entries" => obj
                .get("sequence")
                .and_then(Value::as_u64)
                .map(|seq| seq.to_string()),
            "rsvp_p2mp_tunnels" => obj.get("name").and_then(Value::as_str).map(String::from),
            "sr_p2mp_policies" => obj
                .get("tree_id")
                .and_then(Value::as_u64)
                .map(|id| id.to_string()),
            _ => None,
        }
    }

    fn index_keyed_array<'a>(path: &str, arr: &'a [Value]) -> Option<BTreeMap<String, &'a Value>> {
        let mut map = BTreeMap::new();
        for item in arr {
            let key = array_element_key(path, item)?;
            if map.insert(key, item).is_some() {
                return None;
            }
        }
        Some(map)
    }

    fn diff_values(
        domain: &str,
        path: &str,
        before: Option<&Value>,
        after: Option<&Value>,
        out: &mut Vec<SemanticDiffEntry>,
    ) {
        match (before, after) {
            (None, None) => {}
            (None, Some(a)) => {
                if is_empty_container(a) {
                    return;
                }
                out.push(SemanticDiffEntry {
                    domain: domain.to_string(),
                    path: path.to_string(),
                    change_kind: ChangeKind::Added,
                    before: None,
                    after: Some(a.clone()),
                });
            }
            (Some(b), None) => {
                if is_empty_container(b) {
                    return;
                }
                out.push(SemanticDiffEntry {
                    domain: domain.to_string(),
                    path: path.to_string(),
                    change_kind: ChangeKind::Removed,
                    before: Some(b.clone()),
                    after: None,
                });
            }
            (Some(b), Some(a)) => {
                if b == a {
                    return;
                }
                if let (Value::Object(bm), Value::Object(am)) = (b, a) {
                    let keys: BTreeSet<&str> =
                        bm.keys().chain(am.keys()).map(String::as_str).collect();
                    for k in keys {
                        let child_path = if path.is_empty() {
                            k.to_string()
                        } else {
                            format!("{path}.{k}")
                        };
                        diff_values(domain, &child_path, bm.get(k), am.get(k), out);
                    }
                } else if let (Value::Array(ba), Value::Array(aa)) = (b, a)
                    && let (Some(bm), Some(am)) =
                        (index_keyed_array(path, ba), index_keyed_array(path, aa))
                {
                    let keys: BTreeSet<&str> =
                        bm.keys().chain(am.keys()).map(String::as_str).collect();
                    for k in keys {
                        let child_path = format!("{path}[{k}]");
                        diff_values(
                            domain,
                            &child_path,
                            bm.get(k).copied(),
                            am.get(k).copied(),
                            out,
                        );
                    }
                } else {
                    out.push(SemanticDiffEntry {
                        domain: domain.to_string(),
                        path: path.to_string(),
                        change_kind: ChangeKind::Modified,
                        before: Some(b.clone()),
                        after: Some(a.clone()),
                    });
                }
            }
        }
    }

    let mut entries = Vec::new();
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (
            serde_json::to_value(before).expect("val"),
            serde_json::to_value(after).expect("val"),
        )
    });
    let b_obj = bv.as_object().expect("obj");
    let a_obj = av.as_object().expect("obj");

    // Process domains in the same deterministic order as `semantic_diff_with_options`.
    for domain in [
        "custom",
        "interfaces",
        "management",
        "overlays",
        "policy",
        "routing",
        "secrets",
        "security",
        "services",
        "switching",
        "system",
        "vrfs",
    ] {
        diff_values(
            domain,
            domain,
            b_obj.get(domain),
            a_obj.get(domain),
            &mut entries,
        );
    }

    SemanticDiff { entries }
}

fn assert_parity(before: &NeutralConfig, after: &NeutralConfig) {
    assert_eq!(
        before.semantic_diff(after),
        reference_full_json_diff(before, after, false),
        "redacted semantic_diff drifted from full-JSON oracle"
    );
    assert_eq!(
        before.semantic_diff_with_options(after, true),
        reference_full_json_diff(before, after, true),
        "include_secrets semantic_diff drifted from full-JSON oracle"
    );
}

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix")
}

fn v6(seg0: u16, seg1: u16, len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(Ipv6Addr::new(seg0, seg1, 0, 0, 0, 0, 0, 0), len).expect("valid v6 prefix")
}

fn sample_prefix_list(name: &str, octet: u8) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: vec![PrefixListEntry {
            sequence: Some(10),
            action: AclAction::Permit,
            prefix: IpPrefix::V4(v4(10, octet, 0, 0, 16)),
            min_prefix_len: Some(24),
            max_prefix_len: Some(24),
        }],
    }
}

fn sample_route_policy(name: &str, local_pref: u32) -> RoutePolicy {
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.set_local_preference = Some(local_pref);
    RoutePolicy {
        name: name.to_string(),
        statements: vec![stmt],
    }
}

fn sample_ipv4_acl(name: &str, octet: u8) -> IpAccessList {
    let mut line = AclLine::new(AclAction::Permit);
    line.sequence = Some(10);
    line.src_prefix = Some(v4(10, octet, 0, 0, 16));
    IpAccessList {
        name: name.to_string(),
        lines: vec![line],
    }
}

fn sample_ipv6_acl(name: &str, seg1: u16) -> Ipv6AccessList {
    let mut line = Ipv6AclLine::new(AclAction::Permit);
    line.sequence = Some(10);
    line.src_prefix = Some(v6(0x2001, seg1, 32));
    Ipv6AccessList {
        name: name.to_string(),
        lines: vec![line],
    }
}

#[test]
fn policy_catalog_single_entry_mod_add_remove_and_empty_transitions_match_oracle() {
    let empty = NeutralConfig::default();

    let mut base = NeutralConfig::default();
    for i in 0u8..25 {
        let name = format!("PL_{i:02}");
        base.policy_mut()
            .prefix_lists
            .insert(name.clone(), sample_prefix_list(&name, i));
    }
    base.policy_mut().route_policies.insert(
        "RP_EDGE_IN".to_string(),
        sample_route_policy("RP_EDGE_IN", 100),
    );
    base.policy_mut().community_lists.insert(
        "CL_CORP".to_string(),
        CommunityList {
            name: "CL_CORP".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65000:100".to_string()],
            }],
        },
    );
    base.policy_mut().as_path_lists.insert(
        "AS_LOCAL".to_string(),
        AsPathAccessList {
            name: "AS_LOCAL".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^$".to_string(),
            }],
        },
    );

    // Whole-domain empty <-> populated
    assert_parity(&empty, &base);
    assert_parity(&base, &empty);

    // Single prefix-list modified, one added, one removed, route-policy modified,
    // and route_conditions transitions empty -> populated.
    let mut target = base.clone();
    target
        .policy_mut()
        .prefix_lists
        .insert("PL_12".to_string(), sample_prefix_list("PL_12", 250));
    target.policy_mut().prefix_lists.remove("PL_03");
    target
        .policy_mut()
        .prefix_lists
        .insert("PL_NEW".to_string(), sample_prefix_list("PL_NEW", 99));
    target.policy_mut().route_policies.insert(
        "RP_EDGE_IN".to_string(),
        sample_route_policy("RP_EDGE_IN", 200),
    );
    target.policy_mut().route_conditions.insert(
        "COND_DEFAULT".to_string(),
        RouteExistenceCondition {
            name: "COND_DEFAULT".to_string(),
            prefix: IpPrefix::V4(v4(0, 0, 0, 0, 0)),
            vrf: "default".to_string(),
        },
    );

    assert_parity(&base, &target);
    assert_parity(&target, &base);
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_config_acls_catalog_overlays_and_optional_states_match_oracle() {
    let none_sec = NeutralConfig::default();
    let empty_sec = NeutralConfig {
        security: Some(Arc::new(SecurityConfig::default())),
        ..NeutralConfig::default()
    };

    // Build a shared cohort base for CatalogMap overlays.
    let mut net_base = BTreeMap::new();
    let mut svc_base = BTreeMap::new();
    for i in 0u8..40 {
        let g = format!("NET_{i:02}");
        net_base.insert(
            Arc::<str>::from(g.as_str()),
            Arc::new(NetworkObjectGroup {
                name: g,
                prefixes: vec![v4(172, 16, i, 0, 24)],
                ..NetworkObjectGroup::default()
            }),
        );
        let s = format!("SVC_{i:02}");
        svc_base.insert(
            Arc::<str>::from(s.as_str()),
            Arc::new(ServiceObjectGroup {
                name: s,
                ..ServiceObjectGroup::default()
            }),
        );
    }
    let net_base = Arc::new(net_base);
    let svc_base = Arc::new(svc_base);

    let mut base = NeutralConfig::default();
    {
        let sec = base.security_mut();
        sec.ipv4_acls
            .insert("ACL_IN".to_string(), sample_ipv4_acl("ACL_IN", 1));
        sec.ipv4_acls
            .insert("ACL_OUT".to_string(), sample_ipv4_acl("ACL_OUT", 2));
        sec.ipv6_acls
            .insert("ACL6_IN".to_string(), sample_ipv6_acl("ACL6_IN", 0xdb8));
        sec.l2_acls
            .insert("L2_IN".to_string(), sample_ipv4_acl("L2_IN", 3));
        sec.network_object_groups =
            CatalogMap::from_overlay(Arc::clone(&net_base), BTreeMap::new());
        sec.service_object_groups =
            CatalogMap::from_overlay(Arc::clone(&svc_base), BTreeMap::new());
        sec.application_groups.insert(
            "WEB".to_string(),
            ApplicationGroup {
                name: "WEB".to_string(),
                members: vec!["http".to_string(), "https".to_string()],
            },
        );
        sec.nat_pools.insert(
            "POOL1".to_string(),
            NatPool {
                name: "POOL1".to_string(),
                start_ip: Ipv4Addr::new(198, 51, 100, 1),
                end_ip: Ipv4Addr::new(198, 51, 100, 10),
                prefix_len: 24,
            },
        );
        sec.security_zones
            .insert("TRUST".to_string(), SecurityZone::new("TRUST"));
        sec.webfilter_profiles
            .insert("WF1".to_string(), WebfilterProfile::new("WF1"));
        sec.zone_policies.push(Arc::new(ZonePolicyRule::new(
            "ALLOW_WEB",
            AclAction::Permit,
        )));
    }

    // None vs Some(empty) vs Some(populated)
    assert_parity(&none_sec, &empty_sec);
    assert_parity(&empty_sec, &none_sec);
    assert_parity(&none_sec, &base);
    assert_parity(&base, &none_sec);
    assert_parity(&empty_sec, &base);
    assert_parity(&base, &empty_sec);

    // Mutate single ACL, overlay entry (add, modify, tombstone), firewall_sessions, nat_rules, zone_policies
    let mut target = base.clone();
    {
        let sec = target.security_mut();
        sec.ipv4_acls
            .insert("ACL_IN".to_string(), sample_ipv4_acl("ACL_IN", 99));
        sec.network_object_groups.insert(
            "NET_10",
            Arc::new(NetworkObjectGroup {
                name: "NET_10".to_string(),
                prefixes: vec![v4(192, 0, 2, 0, 24)],
                ..NetworkObjectGroup::default()
            }),
        );
        sec.network_object_groups.remove("NET_05");
        sec.network_object_groups.insert(
            "NET_ZZ",
            Arc::new(NetworkObjectGroup {
                name: "NET_ZZ".to_string(),
                prefixes: vec![v4(203, 0, 113, 0, 24)],
                ..NetworkObjectGroup::default()
            }),
        );
        sec.firewall_sessions = FirewallSessionConfig {
            enabled: true,
            ..FirewallSessionConfig::default()
        };
        sec.nat_rules.push(NatRule {
            name: "NAT_1".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: None,
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: Some("POOL1".to_string()),
            interface: None,
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        });
        sec.zone_policies
            .push(Arc::new(ZonePolicyRule::new("DENY_ALL", AclAction::Deny)));
    }

    assert_parity(&base, &target);
    assert_parity(&target, &base);
}

#[test]
#[allow(clippy::too_many_lines)]
fn routing_config_processes_trackers_secrets_and_duplicate_keys_match_oracle() {
    let empty = NeutralConfig::default();

    let mut base = NeutralConfig::default();
    let mut bgp1 = BgpProcess::new(65001);
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    nbr1.remote_as = Some(65002);
    nbr1.password = Some(SecretValue::new("secret-alpha"));
    bgp1 = bgp1.with_neighbor(nbr1);
    base.routing_mut().bgp_processes.push(bgp1);
    base.routing_mut()
        .bgp_processes
        .push(BgpProcess::new(65009));

    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    base.routing_mut().ospf_processes.push(ospf);

    base.routing_mut()
        .ospfv3_processes
        .push(Ospfv3Process::new("1"));
    base.routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));
    base.routing_mut()
        .eigrp_processes
        .push(EigrpProcess::new(100));
    base.routing_mut().rip_processes.push(RipProcess::new());
    base.routing_mut().bfd_profiles.insert(
        "FAST".to_string(),
        BfdProfile {
            name: "FAST".to_string(),
            timers: BfdTimers {
                desired_min_tx_ms: 50,
                ..BfdTimers::default()
            },
            authentication_key: None,
        },
    );
    // Track IDs 1, 2, 10 test lexicographical string order ("1", "10", "2") vs numeric order!
    for id in [1u32, 2, 10] {
        base.routing_mut().track_objects.insert(
            id,
            TrackObject::new(
                id,
                TrackKind::InterfaceLineProtocol {
                    interface: format!("Ethernet{id}"),
                },
            ),
        );
    }
    base.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(v4(0, 0, 0, 0, 0)),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        },
    ));
    let mut mc = MulticastConfig::default();
    mc.vrfs.insert(
        "default".to_string(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    base.routing_mut().multicast = Some(Box::new(mc));

    // Whole-domain empty <-> populated
    assert_parity(&empty, &base);
    assert_parity(&base, &empty);

    // Rotate BGP secret, modify track 2 & 10, remove track 1, add track 20, modify OSPF router-id
    let mut target = base.clone();
    target.routing_mut().bgp_processes[0]
        .neighbors
        .get_mut(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .expect("nbr1")
        .password = Some(SecretValue::new("secret-beta"));
    target.routing_mut().ospf_processes[0].router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    target.routing_mut().track_objects.remove(&1);
    target
        .routing_mut()
        .track_objects
        .get_mut(&2)
        .expect("t2")
        .kind = TrackKind::InterfaceLineProtocol {
        interface: "Ethernet200".to_string(),
    };
    target
        .routing_mut()
        .track_objects
        .get_mut(&10)
        .expect("t10")
        .kind = TrackKind::InterfaceLineProtocol {
        interface: "Ethernet100".to_string(),
    };
    target.routing_mut().track_objects.insert(
        20,
        TrackObject::new(
            20,
            TrackKind::InterfaceLineProtocol {
                interface: "Ethernet20".to_string(),
            },
        ),
    );

    assert_parity(&base, &target);
    assert_parity(&target, &base);

    // Duplicate natural key in `bgp_processes` must fall back to whole-array diff identically.
    let mut dup_base = NeutralConfig::default();
    dup_base
        .routing_mut()
        .bgp_processes
        .push(BgpProcess::new(65001));
    dup_base
        .routing_mut()
        .bgp_processes
        .push(BgpProcess::new(65001));
    let mut dup_target = dup_base.clone();
    dup_target.routing_mut().bgp_processes[1].router_id = Some(Ipv4Addr::new(9, 9, 9, 9));
    assert_parity(&dup_base, &dup_target);
}
