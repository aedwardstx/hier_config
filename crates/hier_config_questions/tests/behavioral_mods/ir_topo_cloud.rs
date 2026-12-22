//! Vendor-neutral behavioral tests covering `hier_config_ir`,
//! `hier_config_topology`, and `hier_config_cloud`.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::needless_update,
    clippy::field_reassign_with_default,
    clippy::len_zero
)]

#[path = "ir_topo_cloud/cloud.rs"]
mod cloud;
#[path = "ir_topo_cloud/ir_core.rs"]
mod ir_core;
#[path = "ir_topo_cloud/ir_domains.rs"]
mod ir_domains;
#[path = "ir_topo_cloud/ir_routing.rs"]
mod ir_routing;
#[path = "ir_topo_cloud/ir_schema_merge.rs"]
mod ir_schema_merge;
#[path = "ir_topo_cloud/round2_gaps.rs"]
mod round2_gaps;
#[path = "ir_topo_cloud/round3_polish.rs"]
mod round3_polish;
#[path = "ir_topo_cloud/topology.rs"]
mod topology;

mod ir_cov_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use hier_config_ir::bfd::{BfdProfile, BfdTimers};
    use hier_config_ir::eigrp_rip::{EigrpProcess, RipProcess};
    use hier_config_ir::evpn::VxlanVniConfig;
    use hier_config_ir::firewall::{
        ApplicationGroup, CbacInspectGroup, FirewallSessionConfig, SecurityZone, WebfilterProfile,
        WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType, ZonePolicyRule,
        wildcard_match,
    };
    use hier_config_ir::ipv6_routing::Ospfv3Process;
    use hier_config_ir::isis::IsisProcess;
    use hier_config_ir::policy_fwd::NatPool;
    use hier_config_ir::routing::{
        AUTO_AS_PLACEHOLDER, AsExpr, BgpNeighbor, BgpProcess, BgpSessionContext, OspfProcess,
        PolicyEvalEnv, PolicyStatementOverride, PolicyVendorSemantics, RoutePolicyContext,
        RoutePolicyDirection, TrackKind, TrackObject, communities_equivalent,
        evaluate_policy_chain_with_default, evaluate_policy_chain_with_env,
        evaluate_redistribution_policy_with_interface, evaluate_route_policy_full_with_default,
        evaluate_route_policy_with_all_acls, evaluate_route_policy_with_env,
        expand_community_list_literals, is_extended_community, route_communities_contain_equiv,
        route_protocol_token_matches, well_known_community_numeric,
    };
    use hier_config_ir::schema::{Ipv6AccessList, Ipv6AclLine, StaticRoute, StaticRouteNextHop};
    use hier_config_ir::semantic_diff::ChangeKind;
    use hier_config_ir::{
        AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpOrigin, CatalogMap,
        CommunityList, CommunityListEntry, IpAccessList, IpProtocol, Ipv4Prefix, Ipv6Prefix,
        MetricOp, NetworkObjectGroup, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf,
        PortRange, PrefixList, PrefixListEntry, RouteMetricMatch, RoutePolicy, RoutePolicyAction,
        RoutePolicyStatement, RouteSourceProtocol, SecretValue, ServiceObjectGroup, SharedStrSet,
        TermFlow,
    };

    #[test]
    fn b95_catalog_shared_str_set_and_overlay_cow_lifecycle() {
        // SharedStrSet operations & traits.
        let empty = SharedStrSet::new();
        assert!(empty.is_empty());
        assert!(empty.ptr_eq(&SharedStrSet::from_sorted_arcs(Arc::from([]))));
        let mut set = SharedStrSet::new();
        assert!(set.insert("beta"));
        assert!(!set.insert("beta"));
        assert!(set.insert("alpha"));
        set.extend_strings(Vec::new());
        set.extend(["gamma".to_string(), "alpha".to_string()]);
        assert_eq!(set.len(), 3);
        assert!(set.contains("beta"));
        assert_eq!(set.as_arcs().len(), 3);
        assert_eq!(set.as_arc_slice().len(), 3);
        let mut it = set.iter();
        assert_eq!(it.len(), 3);
        assert_eq!(it.size_hint(), (3, Some(3)));
        assert_eq!(it.next(), Some("alpha"));
        assert_eq!(it.next_back(), Some("gamma"));
        assert_eq!(it.next(), Some("beta"));
        assert_eq!(it.next(), None);
        assert!(!format!("{set:?}").is_empty());

        let from_arcs: SharedStrSet = [Arc::from("z"), Arc::from("a"), Arc::from("z")]
            .into_iter()
            .collect();
        assert_eq!(from_arcs.len(), 2);
        let empty_from_str: SharedStrSet = std::iter::empty::<String>().collect();
        assert!(empty_from_str.is_empty());
        let empty_from_arc: SharedStrSet = std::iter::empty::<Arc<str>>().collect();
        assert!(empty_from_arc.is_empty());

        let json = serde_json::to_string(&set).expect("ser set");
        let rt: SharedStrSet = serde_json::from_str(&json).expect("de set");
        assert_eq!(set, rt);
        let empty_rt: SharedStrSet = serde_json::from_str("[]").expect("de empty set");
        assert!(empty_rt.is_empty());

        // CatalogMap Overlay full lifecycle.
        let mut base_map: BTreeMap<Arc<str>, Arc<Vec<u32>>> = BTreeMap::new();
        base_map.insert(Arc::from("b"), Arc::new(vec![1, 2]));
        base_map.insert(Arc::from("d"), Arc::new(vec![3, 4]));
        base_map.insert(Arc::from("f"), Arc::new(vec![5, 6]));
        let base = Arc::new(base_map);

        let mut ov_in: BTreeMap<Arc<str>, Option<Arc<Vec<u32>>>> = BTreeMap::new();
        ov_in.insert(Arc::from("a"), Some(Arc::new(vec![0]))); // added before base
        ov_in.insert(Arc::from("d"), None); // tombstone on base
        ov_in.insert(Arc::from("e"), None); // tombstone on missing (pruned by from_overlay)
        ov_in.insert(Arc::from("g"), Some(Arc::new(vec![7]))); // added after base

        let mut ov = CatalogMap::from_overlay(Arc::clone(&base), ov_in);
        assert!(ov.is_overlay());
        assert!(ov.base_arc().is_some());
        assert!(ov.overrides_map().is_some());
        assert_eq!(ov.override_count(), 3);
        assert_eq!(ov.len(), 4);
        assert!(!ov.is_empty());
        assert!(ov.contains_key("a"));
        assert!(ov.contains_key("b"));
        assert!(!ov.contains_key("d"));
        assert_eq!(ov["b"].as_slice(), &[1, 2]);
        assert!(!format!("{ov:?}").is_empty());

        // Fast-path PartialEq for overlays sharing the same base Arc.
        let ov_clone = ov.clone();
        assert_eq!(ov, ov_clone);

        // Iter / keys / values across all ordering arms (Less, Equal Some/None, Greater, trailing).
        let keys: Vec<&str> = ov.keys().map(AsRef::as_ref).collect();
        assert_eq!(keys, vec!["a", "b", "f", "g"]);
        assert_eq!(ov.values().count(), 4);
        assert!(!format!("{:?}", ov.iter()).is_empty());
        assert!(!format!("{:?}", ov.keys()).is_empty());
        assert!(!format!("{:?}", ov.values()).is_empty());

        // insert_val on Overlay: replace override, revive tombstone, override base, add new.
        assert!(ov.insert_val("a", vec![10]).is_some());
        assert!(ov.insert_val("d", vec![40]).is_none()); // revive tombstone
        assert!(ov.insert_val("b", vec![20]).is_some()); // override base
        assert!(ov.insert_val("h", vec![80]).is_none()); // add new
        assert_eq!(ov.len(), 6);

        // remove on Overlay: override-only, base+override, base-only, missing.
        assert!(ov.remove("h").is_some());
        assert!(ov.remove("b").is_some()); // now tombstone
        assert!(ov.remove("f").is_some()); // base-only -> tombstone
        assert!(ov.remove("missing").is_none());
        assert_eq!(ov.len(), 3);

        // entry_mut_or_insert_with on Overlay: occupied Some, occupied None (tombstone),
        // vacant in base (CoW), vacant not in base.
        ov.entry_mut_or_insert_with("a", Vec::new).push(11);
        assert_eq!(ov["a"].as_slice(), &[10, 11]);
        ov.entry_mut_or_insert_with("b", || vec![22]).push(23);
        assert_eq!(ov["b"].as_slice(), &[22, 23]);
        ov.entry_mut_or_insert_with("z", || vec![99]).push(100);
        assert_eq!(ov["z"].as_slice(), &[99, 100]);

        // Fresh overlay to test vacant-in-base CoW and get_mut on base key.
        let mut ov2 = CatalogMap::from_overlay(Arc::clone(&base), BTreeMap::new());
        ov2.entry_mut_or_insert_with("d", Vec::new).push(44);
        assert_eq!(ov2["d"].as_slice(), &[3, 4, 44]);
        assert!(ov2.get_mut("b").is_some()); // base key CoW into overrides
        assert!(ov2.get_mut("d").is_some()); // already in overrides
        assert!(ov2.get_mut("nope").is_none());

        // shrink_unshared on Overlay and Owned.
        let mut shrunk_ov = 0usize;
        ov2.shrink_unshared(|v| {
            v.shrink_to_fit();
            shrunk_ov += 1;
        });
        assert!(shrunk_ov >= 1);

        // Serde round-trip of Overlay.
        let ov_json = serde_json::to_string(&ov2).expect("ser catalog");
        let ov_rt: CatalogMap<Vec<u32>> = serde_json::from_str(&ov_json).expect("de catalog");
        assert_eq!(ov2, ov_rt);
        assert_ne!(ov2, CatalogMap::new());

        // entry / retain / values_mut materialize Owned from Overlay.
        let mut ov_mat = ov2.clone();
        ov_mat.entry("k").or_insert_with(|| Arc::new(vec![7]));
        assert!(!ov_mat.is_overlay());
        assert!(ov_mat.base_arc().is_none());
        assert!(ov_mat.overrides_map().is_none());
        assert_eq!(ov_mat.override_count(), 0);
        ov_mat.entry_mut_or_insert_with("k", Vec::new).push(8);
        ov_mat.shrink_unshared(Vec::shrink_to_fit);
        ov_mat.retain(|k, _| k.as_ref() != "k");
        assert_eq!(ov_mat.values_mut().count(), ov_mat.len());

        // Owned via FromIterator and clear.
        let mut owned: CatalogMap<Vec<u32>> = [("x", Arc::new(vec![1])), ("y", Arc::new(vec![2]))]
            .into_iter()
            .collect();
        assert_eq!(owned.len(), 2);
        assert!(owned.remove("x").is_some());
        owned.clear();
        assert!(owned.is_empty());

        let owned_from_ov = ov2.into_owned_map();
        assert_eq!(owned_from_ov.len(), 3);
    }

    #[test]
    fn b95_semantic_diff_all_domains_overlays_and_secrets() {
        assert_eq!(ChangeKind::Added.as_str(), "added");
        assert_eq!(ChangeKind::Removed.as_str(), "removed");
        assert_eq!(ChangeKind::Modified.as_str(), "modified");

        let mut before = NeutralConfig::new();
        before.set_hostname("edge-a");
        before
            .vrfs
            .insert("CUST".to_string(), NeutralVrf::default());
        before.custom_mut().insert(
            "site".to_string(),
            serde_json::Value::String("iad".to_string()),
        );
        before
            .secrets_mut()
            .insert("bgp_key".to_string(), SecretValue::new("super-secret-1"));
        before.management_mut().identity.domain_name = Some("old.example".to_string());
        before.services_mut().nac_global_enabled = true;
        before
            .switching_mut()
            .vlans
            .insert(10, NeutralVlan::new(10));
        before.overlays_mut().vxlan_vnis.insert(
            10010,
            VxlanVniConfig {
                vni: 10010,
                is_l3: false,
                vlan: Some(10),
                vrf: None,
                source_interface: None,
                vtep_ip: None,
                flood_vteps: BTreeSet::new(),
                multicast_group: None,
                udp_port: 4789,
                route_distinguisher: None,
                import_rts: BTreeSet::new(),
                export_rts: BTreeSet::new(),
            },
        );

        let mut if1 = NeutralInterface::new("Ethernet1");
        if1.mtu = Some(1500);
        before.interfaces.insert("Ethernet1".to_string(), if1);
        before
            .interfaces
            .insert("Ethernet2".to_string(), NeutralInterface::new("Ethernet2"));

        // Routing: all keyed vecs + BTreeMap<String> + BTreeMap<u32> + static_routes.
        {
            let r = before.routing_mut();
            r.bfd_profiles.insert(
                "FAST".to_string(),
                BfdProfile {
                    name: "FAST".to_string(),
                    timers: BfdTimers::default(),
                    authentication_key: None,
                },
            );
            r.bfd_profiles.insert(
                "OLD".to_string(),
                BfdProfile {
                    name: "OLD".to_string(),
                    timers: BfdTimers::default(),
                    authentication_key: None,
                },
            );
            r.track_objects.insert(
                1,
                TrackObject::new(
                    1,
                    TrackKind::InterfaceLineProtocol {
                        interface: "Ethernet1".to_string(),
                    },
                ),
            );
            r.track_objects.insert(
                2,
                TrackObject::new(
                    2,
                    TrackKind::InterfaceLineProtocol {
                        interface: "Ethernet2".to_string(),
                    },
                ),
            );
            let mut bgp = BgpProcess::new(65_001);
            let nbr_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
            bgp.neighbors.insert(nbr_ip, BgpNeighbor::new(nbr_ip));
            r.bgp_processes.push(bgp);
            r.ospf_processes.push(OspfProcess::new("1"));
            r.ospfv3_processes.push(Ospfv3Process::new("1"));
            r.isis_processes.push(IsisProcess::new("CORE"));
            r.eigrp_processes.push(EigrpProcess::new(100));
            r.rip_processes.push(RipProcess::default());
            r.static_routes.push(StaticRoute {
                prefix: "198.51.100.0/24".parse().expect("pfx"),
                vrf: "default".to_string(),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
                admin_distance: Some(1),
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }

        // Policy: CatalogMap cohort overlay sharing.
        let shared_pl = Arc::new(PrefixList {
            name: "PL_SHARED".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.0.0.0/8".parse().expect("pfx"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        });
        let base_pls: Arc<BTreeMap<Arc<str>, Arc<PrefixList>>> = Arc::new(BTreeMap::from([
            (Arc::from("PL_SHARED"), Arc::clone(&shared_pl)),
            (
                Arc::from("PL_REMOVED"),
                Arc::new(PrefixList {
                    name: "PL_REMOVED".to_string(),
                    entries: Vec::new(),
                }),
            ),
        ]));
        before.policy_mut().prefix_lists =
            CatalogMap::from_overlay(Arc::clone(&base_pls), BTreeMap::new());

        // Security: CatalogMap + BTreeMap + Arc<ZonePolicyRule> vec + firewall_sessions.
        let zrule = Arc::new(ZonePolicyRule::new("ALLOW_WEB", AclAction::Permit));
        {
            let s = before.security_mut();
            s.ipv4_acls.insert_val(
                "ACL_A",
                IpAccessList {
                    name: "ACL_A".to_string(),
                    lines: vec![AclLine::new(AclAction::Permit)],
                },
            );
            s.ipv6_acls.insert_val(
                "ACL6_A",
                Ipv6AccessList {
                    name: "ACL6_A".to_string(),
                    lines: vec![Ipv6AclLine::new(AclAction::Permit)],
                },
            );
            s.l2_acls.insert_val(
                "L2_A",
                IpAccessList {
                    name: "L2_A".to_string(),
                    lines: Vec::new(),
                },
            );
            s.nat_pools.insert(
                "POOL1".to_string(),
                NatPool {
                    name: "POOL1".to_string(),
                    start_ip: Ipv4Addr::new(198, 51, 100, 1),
                    end_ip: Ipv4Addr::new(198, 51, 100, 10),
                    prefix_len: 24,
                },
            );
            s.network_object_groups
                .insert_val("NG1", NetworkObjectGroup::new("NG1"));
            s.service_object_groups
                .insert_val("SG1", ServiceObjectGroup::new("SG1"));
            s.security_zones
                .insert("trust".to_string(), SecurityZone::new("trust"));
            s.application_groups
                .insert("AG1".to_string(), ApplicationGroup::new("AG1"));
            s.webfilter_profiles
                .insert("WF1".to_string(), WebfilterProfile::new("WF1"));
            s.zone_policies.push(Arc::clone(&zrule));
        }

        // Identical clone hits Arc::ptr_eq and == fast paths everywhere.
        let identical = before.clone();
        let empty_diff = before.semantic_diff(&identical);
        assert!(empty_diff.is_empty());
        assert_eq!(empty_diff.len(), 0);

        // Mutate target across all domains.
        let mut after = before.clone();
        after.set_hostname("edge-b");
        after
            .vrfs
            .insert("NEW_VRF".to_string(), NeutralVrf::default());
        after.custom_mut().insert(
            "site".to_string(),
            serde_json::Value::String("sjc".to_string()),
        );
        after
            .secrets_mut()
            .insert("bgp_key".to_string(), SecretValue::new("super-secret-2"));
        after.management_mut().identity.domain_name = Some("new.example".to_string());
        after.services_mut().nac_global_enabled = false;
        after.switching_mut().vlans.insert(20, NeutralVlan::new(20));
        after.overlays_mut().vxlan_vnis.remove(&10010);
        after.interfaces.get_mut("Ethernet1").expect("e1").mtu = Some(9000);
        after.interfaces.remove("Ethernet2");
        after
            .interfaces
            .insert("Ethernet3".to_string(), NeutralInterface::new("Ethernet3"));

        // Routing mutations: add/remove/modify across keyed vecs and maps.
        {
            let r = after.routing_mut();
            r.bfd_profiles.remove("OLD");
            r.bfd_profiles.insert(
                "NEW_BFD".to_string(),
                BfdProfile {
                    name: "NEW_BFD".to_string(),
                    timers: BfdTimers::default(),
                    authentication_key: None,
                },
            );
            r.track_objects.remove(&2);
            r.track_objects.insert(
                10,
                TrackObject::new(
                    10,
                    TrackKind::InterfaceLineProtocol {
                        interface: "Ethernet3".to_string(),
                    },
                ),
            );
            let nbr2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6));
            r.bgp_processes[0]
                .neighbors
                .insert(nbr2, BgpNeighbor::new(nbr2));
            r.bgp_processes.push(BgpProcess::new(65_099));
            r.ospf_processes.push(OspfProcess::new("2"));
            r.ospfv3_processes.clear();
            r.isis_processes.clear();
            r.eigrp_processes.clear();
            r.rip_processes.clear();
            r.static_routes.clear();
        }

        // Policy overlay mutations: shared Arc ptr_eq entry + removed + added.
        let mut after_ov: BTreeMap<Arc<str>, Option<Arc<PrefixList>>> = BTreeMap::new();
        after_ov.insert(Arc::from("PL_REMOVED"), None);
        after_ov.insert(
            Arc::from("PL_ADDED"),
            Arc::new(PrefixList {
                name: "PL_ADDED".to_string(),
                entries: Vec::new(),
            })
            .into(),
        );
        after.policy_mut().prefix_lists = CatalogMap::from_overlay(Arc::clone(&base_pls), after_ov);

        // Security mutations.
        {
            let s = after.security_mut();
            s.firewall_sessions = FirewallSessionConfig {
                enabled: false,
                match_return_flows: false,
                pre_nat_zone_policy: true,
            };
            s.ipv4_acls.insert_val(
                "ACL_A",
                IpAccessList {
                    name: "ACL_A".to_string(),
                    lines: vec![AclLine::new(AclAction::Deny)],
                },
            );
            s.ipv4_acls.insert_val(
                "ACL_B",
                IpAccessList {
                    name: "ACL_B".to_string(),
                    lines: vec![AclLine::new(AclAction::Permit)],
                },
            );
            s.zone_policies
                .push(Arc::new(ZonePolicyRule::new("DENY_ALL", AclAction::Deny)));
        }

        let diff_redacted = before.semantic_diff(&after);
        assert!(!diff_redacted.is_empty());
        assert!(!diff_redacted.by_domain("system").is_empty());
        assert!(!diff_redacted.by_domain("interfaces").is_empty());
        assert!(!diff_redacted.by_domain("routing").is_empty());
        assert!(!diff_redacted.by_domain("policy").is_empty());
        assert!(!diff_redacted.by_domain("security").is_empty());

        // Redacted diff must not contain cleartext secrets.
        let redacted_json = serde_json::to_string(&diff_redacted).expect("ser diff");
        assert!(!redacted_json.contains("super-secret-1"));
        assert!(!redacted_json.contains("super-secret-2"));

        // Unredacted diff includes cleartext secrets.
        let diff_secrets = before.semantic_diff_with_options(&after, true);
        let secrets_json = serde_json::to_string(&diff_secrets).expect("ser diff secrets");
        assert!(secrets_json.contains("super-secret-1"));
        assert!(secrets_json.contains("super-secret-2"));

        // Empty-to-populated and populated-to-empty domain fast paths.
        let empty = NeutralConfig::new();
        assert!(!empty.semantic_diff(&before).is_empty());
        assert!(!before.semantic_diff(&empty).is_empty());
    }

    #[test]
    fn b95_routing_policy_unified_env_expressions_and_mutations() {
        let mut prefix_lists = CatalogMap::new();
        prefix_lists.insert_val(
            "PL_V4",
            PrefixList {
                name: "PL_V4".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: "192.0.2.0/24".parse().expect("pfx"),
                    min_prefix_len: None,
                    max_prefix_len: None,
                }],
            },
        );
        let mut community_lists = CatalogMap::new();
        community_lists.insert_val(
            "CL_STD",
            CommunityList {
                name: "CL_STD".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:100".to_string(), "65001:200".to_string()],
                }],
            },
        );
        community_lists.insert_val(
            "CL_EXP",
            CommunityList {
                name: "CL_EXP".to_string(),
                expanded: true,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["^65001:.*$".to_string()],
                }],
            },
        );
        let mut as_path_lists = CatalogMap::new();
        as_path_lists.insert_val(
            "AP_65300",
            AsPathAccessList {
                name: "AP_65300".to_string(),
                entries: vec![AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: "_65300_".to_string(),
                }],
            },
        );
        let mut ipv4_acls = CatalogMap::new();
        let mut v4_line = AclLine::new(AclAction::Permit);
        v4_line.src_prefix = Some(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("v4"));
        ipv4_acls.insert_val(
            "ACL_V4",
            IpAccessList {
                name: "ACL_V4".to_string(),
                lines: vec![v4_line],
            },
        );
        let mut ipv6_acls = CatalogMap::new();
        let mut v6_line = Ipv6AclLine::new(AclAction::Permit);
        v6_line.src_prefix =
            Some(Ipv6Prefix::new("2001:db8:1::".parse::<Ipv6Addr>().expect("v6"), 48).expect("v6"));
        ipv6_acls.insert_val(
            "ACL_V6",
            Ipv6AccessList {
                name: "ACL_V6".to_string(),
                lines: vec![v6_line],
            },
        );

        // Helpers: community equivalence, extended community, protocol normalization, literal expansion.
        assert!(is_extended_community("rt:65001:1"));
        assert!(is_extended_community("soo:65001:1"));
        assert!(is_extended_community("target:65001:1"));
        assert!(is_extended_community("origin:65001:1"));
        assert!(!is_extended_community("65001:1"));
        assert_eq!(
            well_known_community_numeric("no-export"),
            Some("65535:65281")
        );
        assert!(communities_equivalent("no-export", "65535:65281"));
        assert!(route_communities_contain_equiv(
            &BTreeSet::from(["65535:65281".to_string()]),
            "no-export"
        ));
        assert!(route_protocol_token_matches("direct", "connected"));
        assert!(route_protocol_token_matches("ospf2", "ospf3"));
        assert_eq!(
            expand_community_list_literals("CL_STD", &community_lists).len(),
            2
        );
        assert!(expand_community_list_literals("CL_EXP", &community_lists).is_empty());
        assert_eq!(
            expand_community_list_literals("65001:9", &community_lists),
            vec!["65001:9"]
        );

        // Subpolicies for boolean expressions, !SUB, NextTerm, NextPolicy.
        let mut s_sub_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_sub_a.sequence = Some(10);
        s_sub_a.add_communities = vec!["CL_STD".to_string()];
        let sub_a = RoutePolicy {
            name: "SUB_A".to_string(),
            statements: vec![s_sub_a],
        };
        let sub_b = RoutePolicy {
            name: "SUB_B".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Deny)],
        };
        let mut s_next_pol = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s_next_pol.sequence = Some(10);
        s_next_pol.fallthrough = true;
        s_next_pol.on_match = TermFlow::NextPolicy {
            match_original: true,
        };
        s_next_pol.set_default_action = Some(RoutePolicyAction::Permit);
        let pol_fallthrough = RoutePolicy {
            name: "FALL_POL".to_string(),
            statements: vec![s_next_pol],
        };

        // Main policy exercising expr:(SUB_A || SUB_B) && !SUB_B, !SUB_B call_policy,
        // NextTerm with target_seq & match_original, scalar/metric/AS-path/community mutations.
        let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s1.sequence = Some(10);
        s1.match_policies = vec!["expr:(SUB_A || (SUB_B && !SUB_A)) && !SUB_B".to_string()];
        s1.match_metric = Some(RouteMetricMatch {
            target: 100,
            deviation: 10,
            external_only: true,
        });
        s1.match_color = Some(7);
        s1.match_color2 = Some(9);
        s1.match_conditions = vec!["COND_OK".to_string(), "!COND_BAD".to_string()];
        s1.match_instances = vec!["CUST.inet.0".to_string()];
        s1.match_protocols = vec!["direct".to_string()];
        s1.match_source_protocols = vec![RouteSourceProtocol::Connected];
        s1.match_interfaces = vec!["Ethernet1".to_string()];
        s1.match_as_path_lists = vec!["AP_65300".to_string()];
        s1.match_as_path_regex = Some("_65300_".to_string());
        s1.match_not_as_path_regex = Some("_65999_".to_string());
        s1.match_as_path_length_ge = Some(1);
        s1.match_as_path_length_le = Some(5);
        s1.set_weight = Some(32_768);
        s1.set_local_preference_op = Some(MetricOp::Add(50));
        s1.set_metric_multiplier = Some(2);
        s1.set_metric_offset = Some(10);
        s1.set_next_hop_self = true;
        s1.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        s1.set_color = Some(8);
        s1.set_color2 = Some(10);
        s1.set_origin = Some(BgpOrigin::Igp);
        s1.set_tag = Some(42);
        s1.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
        s1.call_policy = Some("!SUB_B".to_string());
        s1.on_match = TermFlow::NextTerm {
            target_seq: Some(20),
            match_original: true,
        };

        let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s2.sequence = Some(20);
        s2.set_communities = vec!["65001:300".to_string(), "rt:65001:300".to_string()];
        s2.delete_communities = vec!["CL_STD".to_string()];
        s2.on_match = TermFlow::Terminate;

        let main_pol = RoutePolicy {
            name: "MAIN".to_string(),
            statements: vec![s1, s2],
        };

        let mut v6_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        v6_stmt.sequence = Some(10);
        v6_stmt.match_acls = vec!["ACL_V6".to_string()];
        v6_stmt.clear_communities = true;
        let v6_pol = RoutePolicy {
            name: "V6_POL".to_string(),
            statements: vec![v6_stmt],
        };

        let mut all_policies = CatalogMap::new();
        all_policies.insert_val("SUB_A", sub_a);
        all_policies.insert_val("SUB_B", sub_b);
        all_policies.insert_val("FALL_POL", pol_fallthrough);
        all_policies.insert_val("MAIN", main_pol.clone());
        all_policies.insert_val("V6_POL", v6_pol.clone());

        let session = BgpSessionContext::new(RoutePolicyDirection::Out)
            .with_local_as(65_100)
            .with_remote_as(65_200);
        let stmt_override = PolicyStatementOverride {
            local_preference_op: Some(MetricOp::Subtract(10)),
            med_op: Some(MetricOp::Add(5)),
            as_path_replace_all: Some(AsExpr::LocalAs),
            as_path_prepend: vec![AsExpr::RemoteAs],
        };
        let overrides = BTreeMap::from([(("MAIN".to_string(), 0usize), stmt_override)]);
        let env = PolicyEvalEnv::new(&prefix_lists, &community_lists, &as_path_lists)
            .with_ipv4_acls(&ipv4_acls)
            .with_ipv6_acls(&ipv6_acls)
            .with_all_policies(&all_policies)
            .with_next_hop_interface(Some("Ethernet1"))
            .with_session(session)
            .with_statement_overrides(&overrides)
            .with_vendor_semantics_override(PolicyVendorSemantics::ReadOriginalMatches)
            .with_initial_default(Some(RoutePolicyAction::Permit));

        let mut ctx = RoutePolicyContext::new("192.0.2.0/24".parse().expect("v4"));
        ctx.metric = 105;
        ctx.local_preference = 100;
        ctx.is_external_route = true;
        ctx.color = Some(7);
        ctx.color2 = Some(9);
        ctx.satisfied_conditions = Arc::new(BTreeSet::from(["COND_OK".to_string()]));
        ctx.source_vrf = Some("CUST".to_string());
        ctx.protocol = Some("connected");
        ctx.source_protocol = Some(RouteSourceProtocol::Connected);
        ctx.as_path = vec![65_300];
        assert!(evaluate_route_policy_with_env(&main_pol, &mut ctx, &env));
        assert_eq!(ctx.local_preference, 90);
        assert_eq!(ctx.metric, 110);
        assert_eq!(ctx.weight, Some(32_768));
        assert_eq!(ctx.tag, Some(42));
        assert!(ctx.communities.contains("65001:300"));
        assert!(ctx.communities.contains("rt:65001:300"));

        // Chain with FALL_POL -> default permit.
        let mut ctx_chain = RoutePolicyContext::new("192.0.2.0/24".parse().expect("v4"));
        assert!(evaluate_policy_chain_with_env(
            &["FALL_POL".to_string()],
            &mut ctx_chain,
            &env,
        ));

        // IPv6 ACL evaluation via unified env + wrapper.
        let mut ctx_v6 = RoutePolicyContext::new("2001:db8:1::/48".parse().expect("v6"));
        ctx_v6.communities.insert("65001:1".to_string());
        assert!(evaluate_route_policy_with_env(&v6_pol, &mut ctx_v6, &env));
        assert!(ctx_v6.communities.is_empty());
        let mut ctx_v6_w = RoutePolicyContext::new("2001:db8:1::/48".parse().expect("v6"));
        assert!(evaluate_route_policy_with_all_acls(
            &v6_pol,
            &mut ctx_v6_w,
            &prefix_lists,
            &community_lists,
            &as_path_lists,
            &ipv4_acls,
            &ipv6_acls,
        ));

        // Redistribution wrapper rejects BGP-only community matches on non-BGP routes.
        let mut bgp_only_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        bgp_only_stmt.match_communities = vec!["65001:1".to_string()];
        let bgp_only_pol = RoutePolicy {
            name: "BGP_ONLY".to_string(),
            statements: vec![bgp_only_stmt],
        };
        let mut non_bgp_ctx = RoutePolicyContext::new("192.0.2.0/24".parse().expect("v4"));
        assert!(!evaluate_redistribution_policy_with_interface(
            &bgp_only_pol,
            &mut non_bgp_ctx,
            &prefix_lists,
            &community_lists,
            &as_path_lists,
            &ipv4_acls,
            &all_policies,
            Some("Ethernet1"),
        ));
        assert!(evaluate_route_policy_full_with_default(
            &bgp_only_pol,
            &mut non_bgp_ctx,
            &prefix_lists,
            &community_lists,
            &as_path_lists,
            &ipv4_acls,
            &all_policies,
            None,
            Some(RoutePolicyAction::Permit),
        ));
        assert!(evaluate_policy_chain_with_default(
            &["FALL_POL".to_string()],
            &mut non_bgp_ctx,
            &prefix_lists,
            &community_lists,
            &as_path_lists,
            &ipv4_acls,
            &all_policies,
            None,
            Some(RoutePolicyAction::Permit),
        ));
    }

    #[test]
    fn b95_firewall_wildcard_webfilter_regex_cache_and_cbac() {
        // wildcard_match edge cases.
        assert!(wildcard_match("*.example.com", "api.example.com"));
        assert!(wildcard_match("a?c*e", "abce"));
        assert!(wildcard_match("a*b*c", "axxxbyyyc"));
        assert!(wildcard_match("foo***", "foo"));
        assert!(!wildcard_match("*.example.com", "example.org"));
        assert!(!wildcard_match("abc", "ab"));

        // WebfilterUrlEntry::matches_l7 (disabled, empty, simple, wildcard, regex cache hit & invalid).
        let mut disabled = WebfilterUrlEntry::new(
            "bad.example",
            WebfilterUrlMatchType::Simple,
            WebfilterUrlAction::Block,
        );
        disabled.enabled = false;
        assert!(!disabled.matches_l7(Some("bad.example"), None));
        assert!(
            !WebfilterUrlEntry::new(
                "bad.example",
                WebfilterUrlMatchType::Simple,
                WebfilterUrlAction::Block,
            )
            .matches_l7(Some("   "), None)
        );

        let simple = WebfilterUrlEntry::new(
            "example.com/admin",
            WebfilterUrlMatchType::Simple,
            WebfilterUrlAction::Block,
        );
        assert!(simple.matches_l7(None, Some("https://example.com/admin/login")));

        let wild = WebfilterUrlEntry::new(
            "*.corp.example",
            WebfilterUrlMatchType::Wildcard,
            WebfilterUrlAction::Allow,
        );
        assert!(wild.matches_l7(Some("portal.corp.example"), None));

        let re_entry = WebfilterUrlEntry::new(
            r"^https?://[a-z]+\.example\.org/v[0-9]+$",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Monitor,
        );
        // Call twice to hit regex cache read path.
        assert!(re_entry.matches_l7(None, Some("https://api.example.org/v2")));
        assert!(re_entry.matches_l7(None, Some("http://web.example.org/v1")));
        let invalid_re = WebfilterUrlEntry::new(
            "[unclosed",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Exempt,
        );
        assert!(!invalid_re.matches_l7(Some("anything"), None));

        let prof = WebfilterProfile::new("corp-web")
            .with_entry(simple)
            .with_entry(wild)
            .with_entry(re_entry);
        assert_eq!(
            prof.evaluate_l7(Some("portal.corp.example"), None),
            Some(WebfilterUrlAction::Allow)
        );
        assert_eq!(prof.evaluate_l7(Some("other.invalid"), None), None);

        // CBAC & SecurityZone & ZonePolicyRule builders.
        let cbac = CbacInspectGroup::new("FW_INSP")
            .with_protocol("tcp")
            .with_protocol("udp")
            .with_protocol("icmp")
            .with_protocol("http");
        assert!(cbac.matches_packet(6, 50_000, 80));
        assert!(cbac.matches_packet(17, 50_000, 53));
        assert!(cbac.matches_packet(1, 0, 0));
        assert!(!cbac.matches_packet(47, 0, 0));
        let cbac_any = CbacInspectGroup::new("ANY").with_protocol("any");
        assert!(cbac_any.matches_packet(47, 0, 0));

        let zone = SecurityZone::new("trust")
            .with_interface("Ethernet1")
            .with_intra_zone_action(AclAction::Deny);
        assert_eq!(zone.intra_zone_action, AclAction::Deny);

        let rule = ZonePolicyRule::new("R1", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("any")
            .with_src_prefix("10.0.0.0/8".parse().expect("pfx"))
            .with_dst_prefix("192.0.2.0/24".parse().expect("pfx"))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443))
            .with_application("https")
            .with_src_object_group("SRC_G")
            .with_dst_object_group("DST_G")
            .with_internet_service("Example-SaaS")
            .with_webfilter_profile("corp-web")
            .with_match_ipv4_acl("ACL_V4")
            .with_match_ipv6_acl("ACL_V6")
            .with_negate_src_addresses(false)
            .with_negate_dst_addresses(false)
            .with_negate_services(false)
            .with_enabled(true)
            .with_stateful(true)
            .with_log(true)
            .with_match_all_selectors(true);
        assert!(rule.matches_zones("trust", "untrust"));
        assert!(!rule.matches_zones("dmz", "untrust"));
    }
}
