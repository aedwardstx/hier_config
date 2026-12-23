//! Supported verification question catalog and routing classifiers.

/// Lists all supported question names for UI autocomplete and MCP tool schemas.
pub const SUPPORTED_QUESTIONS: &[&str] = &[
    "a10_virtual_server_configuration",
    "aaa_authentication_login",
    "adjacency_obstructions",
    "assertions",
    "audit_suite",
    "bgp_edges",
    "bgp_peer_configuration",
    "bgp_process_configuration",
    "bgp_rib",
    "bgp_session_compatibility",
    "bgp_session_status",
    "bidirectional_reachability",
    "bidirectional_traceroute",
    "compare_filters",
    "compare_peer_group_policies",
    "compare_route_policies",
    "compare_same_name",
    "control_plane_security",
    "crypto_posture",
    "crypto_remediation_plan",
    "defined_structures",
    "destination_reachability",
    "detect_loops",
    "device_service_reachability",
    "dhcp_relay_reachability",
    "eigrp_edges",
    "evpn_esi_df",
    "evpn_l3_vni_properties",
    "evpn_multicast_smet",
    "evpn_rib",
    "f5_bigip_vip_configuration",
    "file_parse_status",
    "filter_line_reachability",
    "filter_table",
    "find_matching_filter_lines",
    "fleet_unknowns_summary",
    "inferred_arp_nd",
    "init_issues",
    "interface_mtu",
    "interface_properties",
    "ip_owners",
    "ipsec_edges",
    "ipsec_session_status",
    "isis_edges",
    "isis_process_config",
    "isis_session_compatibility",
    "layer1_edges",
    "layer2_edges",
    "layer2_summary_edges",
    "layer3_edges",
    "linux_tc_qos",
    "loopback_multipath_consistency",
    "lpm_routes",
    "management_posture",
    "mlag_properties",
    "modeling_coverage",
    "mpls_lfib",
    "mpls_te_tunnels",
    "multicast_mfib",
    "multicast_rp_status",
    "multicast_rpf_audit",
    "multicast_tree",
    "multipath_consistency",
    "mvpn_pmsi_status",
    "named_structures",
    "nat_rules",
    "neutral_query",
    "nfv_chains",
    "node_properties",
    "ospf_area_configuration",
    "ospf_edges",
    "ospf_interface_configuration",
    "ospf_process_configuration",
    "ospf_session_compatibility",
    "ospf_session_status",
    "outliers",
    "parse_warning",
    "pbr_policies",
    "pci_scope",
    "policy_path",
    "prefix_tracer",
    "reachability",
    "reachability_epistemic",
    "referenced_structures",
    "residual_agent_bundle",
    "resiliency_issues",
    "resiliency_scanner",
    "resolve_filter_specifier",
    "resolve_interface_specifier",
    "resolve_ip_specifier",
    "resolve_ips_of_location_specifier",
    "resolve_location_specifier",
    "resolve_node_specifier",
    "route_leak_simulation",
    "routes",
    "safe_prune",
    "scope_reduction",
    "sdwan_paths",
    "search_filters",
    "search_route_policies",
    "segmentation_audit",
    "segmentation_proofs",
    "segmentation_prune_pack",
    "semantic_compliance",
    "site_symmetry",
    "snmp_community_clients",
    "srv6_locators",
    "srv6_sid_table",
    "srv6_te_policies",
    "srv6_ti_lfa_backups",
    "stp_topology",
    "subnet_multipath_consistency",
    "switched_vlan_properties",
    "telemetry_and_flow",
    "test_filters",
    "test_filters_checked",
    "test_route_policies",
    "ti_lfa_backups",
    "traceroute",
    "traceroute_question",
    "transfer_bdd_validation",
    "undefined_references",
    "unique_ip_assignments",
    "unknowns_ledger",
    "unused_structures",
    "user_provided_layer1_edges",
    "vendor_extensions",
    "vi_conversion_status",
    "vi_conversion_warning",
    "vi_model",
    "virtual_servers",
    "vlan_properties",
    "vrf_leaks",
    "vrrp_hsrp_properties",
    "vrrp_properties",
    "vxlan_edges",
    "vxlan_underlay_reachability",
    "vxlan_vni_properties",
    "zone_policies",
];

pub(super) fn is_known_question_slug(q: &str) -> bool {
    SUPPORTED_QUESTIONS.binary_search(&q).is_ok()
        || matches!(
            q,
            "interfaces"
                | "unknowns"
                | "l3_edges"
                | "vlan_properties"
                | "shadowed_rules"
                | "bgp_sessions"
                | "ospf_sessions"
                | "isis_sessions"
                | "mlag"
                | "vrrp_hsrp"
                | "loops"
                | "multipath"
                | "stp"
        )
}

pub(super) fn is_path_cone_question(q: &str) -> bool {
    matches!(
        q,
        "reachability"
            | "reachability_epistemic"
            | "destination_reachability"
            | "bidirectional_reachability"
            | "traceroute"
            | "traceroute_question"
            | "bidirectional_traceroute"
            | "policy_path"
            | "loopback_multipath_consistency"
            | "subnet_multipath_consistency"
            | "multipath_consistency"
            | "multipath"
            | "detect_loops"
            | "loops"
            | "multicast_tree"
            | "vxlan_underlay_reachability"
            | "sdwan_paths"
            | "route_leak_simulation"
    )
}

pub(super) fn is_node_local_snapshot_question(q: &str) -> bool {
    matches!(
        q,
        "node_properties"
            | "bgp_peer_configuration"
            | "bgp_process_configuration"
            | "ospf_process_configuration"
            | "ospf_area_configuration"
            | "ospf_interface_configuration"
            | "nat_rules"
            | "unknowns_ledger"
            | "unknowns"
            | "aaa_authentication_login"
            | "file_parse_status"
            | "init_issues"
            | "parse_warning"
            | "vi_conversion_status"
            | "vi_conversion_warning"
            | "user_provided_layer1_edges"
            | "vi_model"
            | "resolve_node_specifier"
            | "resolve_interface_specifier"
            | "resolve_ip_specifier"
            | "resolve_filter_specifier"
            | "resolve_location_specifier"
            | "resolve_ips_of_location_specifier"
            | "interface_properties"
            | "interfaces"
            | "interface_mtu"
            | "switched_vlan_properties"
            | "vlan_properties"
            | "evpn_l3_vni_properties"
            | "vrrp_properties"
            | "filter_line_reachability"
            | "shadowed_rules"
            | "search_filters"
            | "compare_filters"
            | "find_matching_filter_lines"
            | "test_filters"
            | "test_filters_checked"
            | "search_route_policies"
            | "compare_route_policies"
            | "compare_peer_group_policies"
            | "test_route_policies"
            | "transfer_bdd_validation"
            | "zone_policies"
            | "control_plane_security"
            | "crypto_posture"
            | "crypto_remediation_plan"
            | "semantic_compliance"
            | "site_symmetry"
            | "unused_structures"
            | "undefined_references"
            | "defined_structures"
            | "referenced_structures"
            | "named_structures"
            | "compare_same_name"
            | "fleet_unknowns_summary"
            | "residual_agent_bundle"
            | "safe_prune"
            | "outliers"
            | "management_posture"
            | "telemetry_and_flow"
            | "vendor_extensions"
            | "snmp_community_clients"
            | "modeling_coverage"
    )
}
