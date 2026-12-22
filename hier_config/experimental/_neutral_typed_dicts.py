# pylint: disable=too-many-lines
"""Auto-generated stdlib TypedDicts for Ring 1 ``NeutralConfig``.

DO NOT EDIT BY HAND. Regenerate with:
    uv run --no-sync python scripts/generate_neutral_schema.py
"""

from __future__ import annotations

from typing import Literal, TypeAlias, TypedDict

AaaGroupProtocolLiteral: TypeAlias = Literal["tacacs_plus", "radius", "ldap"]
AclActionLiteral: TypeAlias = Literal["permit", "deny"]
BgpOriginLiteral: TypeAlias = Literal["igp", "egp", "incomplete"]
BierUnderlayLiteral: TypeAlias = Literal["isis", "ospf", "bgp"]
BitStringLengthLiteral: TypeAlias = Literal["bsl64", "bsl128", "bsl256"]
DeviceRoleLiteral: TypeAlias = Literal[
    "router",
    "l2_switch",
    "l2_l3_switch",
    "firewall",
    "load_balancer",
    "sd_wan_edge",
    "linux_host",
    "nfv_element",
]
FhrpProtocolLiteral: TypeAlias = Literal["vrrp", "hsrp", "active_gateway"]
FlowExportProtocolLiteral: TypeAlias = Literal["net_flow_v9", "ipfix", "sflow"]
IrLabelModeLiteral: TypeAlias = Literal["per_vrf", "per_tunnel"]
IsisAddressFamilyLiteral: TypeAlias = Literal["ipv4", "ipv6", "both"]
IsisLevelLiteral: TypeAlias = Literal["level1", "level2", "level1_2"]
IsisMetricStyleLiteral: TypeAlias = Literal["narrow", "wide", "transition"]
IsisNetworkTypeLiteral: TypeAlias = Literal["broadcast", "point_to_point"]
IsisRedistributeProtocolLiteral: TypeAlias = Literal[
    "connected",
    "static",
    "bgp",
    "ospf",
    "isis",
]
LbAlgorithmLiteral: TypeAlias = Literal[
    "round_robin",
    "weighted_round_robin",
    "least_connections",
    "source_ip_hash",
]
ManagementApiKindLiteral: TypeAlias = Literal[
    "netconf",
    "restconf",
    "gnmi",
    "http",
    "https",
]
MulticastEcmpModeLiteral: TypeAlias = Literal[
    "disabled",
    "source_hash",
    "source_group_hash",
]
MvpnSignalingModeLiteral: TypeAlias = Literal[
    "draft_rosen_gre",
    "bgp_ng_mvpn_rfc6514",
    "bgp_ng_mvpn_spt_only",
]
NacPortControlLiteral: TypeAlias = Literal[
    "auto",
    "force_authorized",
    "force_unauthorized",
]
NatDirectionLiteral: TypeAlias = Literal["source", "destination"]
NatKindLiteral: TypeAlias = Literal["static", "dynamic_pool"]
OspfAreaTypeLiteral: TypeAlias = Literal[
    "normal",
    "stub",
    "totally_stubby",
    "nssa",
    "totally_nssa",
]
OspfExternalMetricTypeLiteral: TypeAlias = Literal["e1", "e2"]
OspfNetworkTypeLiteral: TypeAlias = Literal["broadcast", "point_to_point", "loopback"]
Ospfv3AddressFamilyLiteral: TypeAlias = Literal[
    "ipv6_unicast",
    "ipv4_unicast",
    "ipv6_multicast",
]
PimModeLiteral: TypeAlias = Literal[
    "sparse",
    "sparse_dense",
    "dense",
    "ssm_only",
    "bidir",
    "passive",
]
QosClassMatchModeLiteral: TypeAlias = Literal["match_all", "match_any"]
RoutePolicyActionLiteral: TypeAlias = Literal["permit", "deny"]
RouteSourceProtocolLiteral: TypeAlias = Literal[
    "connected",
    "static",
    "bgp",
    "ospf",
    "rip",
    "eigrp_internal",
    "eigrp_external",
    "isis",
]
RouterIdSelectionOrderLiteral: TypeAlias = Literal[
    "highest_ip",
    "lowest_loopback_index",
]
RpfLookupModeLiteral: TypeAlias = Literal[
    "unicast_only",
    "mbgp_first",
    "static_mroute_first",
    "longest_prefix_across_all",
]
SnmpV3SecurityLevelLiteral: TypeAlias = Literal[
    "no_auth_no_priv",
    "auth_no_priv",
    "auth_priv",
]
Srv6BehaviorLiteral: TypeAlias = Literal[
    "end",
    "un",
    "end_x",
    "ua",
    "end_dt4",
    "u_dt4",
    "end_dt6",
    "u_dt6",
    "end_dt46",
    "u_dt46",
    "end_dx4",
    "end_dx6",
    "end_b6_encaps",
    "ub6_encaps",
]
Srv6BgpAllocModeLiteral: TypeAlias = Literal["per_vrf", "per_ce"]
StpModeLiteral: TypeAlias = Literal["pvst", "rapid_pvst", "mstp", "disabled"]
StructureKindLiteral: TypeAlias = Literal[
    "ipv4_acl",
    "ipv6_acl",
    "prefix_list",
    "route_policy",
    "vrf",
    "vlan",
    "interface",
    "network_object_group",
    "service_object_group",
    "community_list",
    "as_path_access_list",
    "nat_pool",
    "pbr_policy",
    "security_zone",
    "firewall_policy",
    "lb_pool",
    "virtual_server",
    "nac_user_role",
    "route_condition",
    "qos_class_map",
    "qos_policy_map",
    "bfd_profile",
]
SwitchportModeLiteral: TypeAlias = Literal["access", "trunk", "routed", "dot1q_tunnel"]
TeMetricTypeLiteral: TypeAlias = Literal["igp", "te", "delay", "hop_count"]
TiLfaTiebreakerKindLiteral: TypeAlias = Literal[
    "node_protecting",
    "srlg_disjoint",
    "lowest_backup_metric",
    "linecard_disjoint",
]
TunnelModeLiteral: TypeAlias = Literal[
    "gre_ip",
    "gre_multipoint",
    "gre_ipv6",
    "gre_multipoint_ipv6",
    "ipip",
    "ipsec_ipv4",
    "ipsec_ipv6",
]
UmhSelectionLiteral: TypeAlias = Literal[
    "highest_pe_ip",
    "hash_source_group",
    "bgp_single_forwarder",
]
UrpfModeLiteral: TypeAlias = Literal["disabled", "strict", "loose"]
WebfilterUrlActionLiteral: TypeAlias = Literal["allow", "block", "exempt", "monitor"]
WebfilterUrlMatchTypeLiteral: TypeAlias = Literal["simple", "wildcard", "regex"]


class AaaGroupMemberDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AaaGroupMember``."""

    host: str
    port: int
    key: str
    key_type: str
    timeout_secs: int
    retransmit: int
    time_windows: list[str]
    dyn_authorization: bool
    priority: int


class AaaLoginMethodListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AaaLoginMethodList``."""

    list_name: str
    methods: list[str]
    source_line: str


class AaaManagementConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AaaManagementConfig``."""

    server_groups: dict[str, AaaServerGroupDict]
    login_lists: list[AaaLoginMethodListDict]
    enable_lists: list[AaaLoginMethodListDict]
    authorization_lists: list[AaaMethodListDict]
    accounting_lists: list[AaaMethodListDict]
    local_users: dict[str, LocalUserDict]
    tacacs_timeout_secs: int
    tacacs_deadtime_mins: int
    tacacs_global_key: str
    tacacs_global_key_type: str
    radius_timeout_secs: int
    radius_deadtime_mins: int
    password_policy: str


class AaaMethodListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AaaMethodList``."""

    scope: str
    name: str
    methods: list[str]


class AaaServerGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AaaServerGroup``."""

    name: str
    protocol: AaaGroupProtocolLiteral
    vrf: str
    source_iface: str
    servers: list[AaaGroupMemberDict]


class AccessServicesConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AccessServicesConfig``."""

    ssh: SshServiceConfigDict
    vty_lines: list[LineAccessConfigDict]
    console: LineAccessConfigDict
    apis: list[ManagementApiConfigDict]
    telnet_listen_mode: str
    web_listen_mode: str
    web_ssl: bool


class AclLineDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AclLine``."""

    name: str
    sequence: int
    action: AclActionLiteral
    protocol: dict[str, object]
    src_prefix: str
    dst_prefix: str
    src_ports: list[PortRangeDict]
    dst_ports: list[PortRangeDict]
    tcp_flags: TcpFlagsDict
    icmp_type: int
    icmp_code: int
    log: bool
    src_object_group: str
    dst_object_group: str
    service_object_group: str
    dscps: list[int]
    ttl: TtlMatchDict
    tracked: bool
    interface_match: FilterInterfaceMatchDict


class ApplicationGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ApplicationGroup``."""

    name: str
    members: list[str]


class AsPathAccessListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AsPathAccessList``."""

    name: str
    entries: list[AsPathAccessListEntryDict]


class AsPathAccessListEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``AsPathAccessListEntry``."""

    action: AclActionLiteral
    regex: str


class BfdProfileDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BfdProfile``."""

    name: str
    timers: BfdTimersDict
    authentication_key: str


class BfdTimersDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BfdTimers``."""

    desired_min_tx_ms: int
    required_min_rx_ms: int
    detect_multiplier: int
    echo_mode: bool


class BgpAggregateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpAggregate``."""

    prefix: str
    summary_only: bool
    aggregator: BgpAggregatorDict
    attribute_policy: str


class BgpAggregatorDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpAggregator``."""

    asn: int
    router_id: str


class BgpConditionalAdvertisementDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpConditionalAdvertisement``."""

    advertise_map: str
    condition_map: str
    advertise_when_exists: bool


class BgpConditionalInjectionDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpConditionalInjection``."""

    inject_map: str
    exist_map: str
    copy_attributes: bool


class BgpDynamicPeerRangeDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpDynamicPeerRange``."""

    listen_range: str
    peer_group: str


class BgpInterfaceNeighborDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpInterfaceNeighbor``."""

    interface: str
    peer_group: str
    remote_as: int
    remote_as_external: bool
    extended_nexthop: bool
    enabled: bool


class BgpIpv6NeighborDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpIpv6Neighbor``."""

    peer_ip: str
    import_policy: str
    export_policy: str
    import_policy_chain: list[str]
    export_policy_chain: list[str]
    distribute_list_in: str
    distribute_list_out: str
    filter_list_in: str
    filter_list_out: str
    next_hop_self: bool
    route_reflector_client: bool
    send_community: bool
    send_extended_community: bool
    soft_reconfiguration_inbound: bool
    default_originate: bool
    default_originate_route_map: str
    allowas_in: int
    as_override: bool
    weight: int
    maximum_prefix: BgpMaximumPrefixDict
    add_path_send: bool
    add_path_receive: bool
    remove_private_as: bool


class BgpIpv6UnicastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpIpv6UnicastConfig``."""

    networks: list[str]
    activated_neighbors: list[BgpIpv6NeighborDict]
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_isis: bool
    redistribute_isis_policy: str


class BgpMaximumPrefixDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpMaximumPrefix``."""

    limit: int
    threshold_pct: int
    warning_only: bool
    restart_minutes: int


class BgpNeighborDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpNeighbor``."""

    peer_ip: str
    remote_as: int
    description: str
    update_source: str
    local_address: str
    ebgp_multihop: int
    import_policy: str
    export_policy: str
    import_policy_chain: list[str]
    export_policy_chain: list[str]
    distribute_list_in: str
    distribute_list_out: str
    filter_list_in: str
    filter_list_out: str
    password: str
    next_hop_self: bool
    route_reflector_client: bool
    send_community: bool
    send_extended_community: bool
    soft_reconfiguration_inbound: bool
    soft_reconfiguration_inbound_always: bool
    default_originate: bool
    default_originate_route_map: str
    add_path_send: bool
    add_path_receive: bool
    local_as: int
    local_as_no_prepend: bool
    local_as_replace_as: bool
    allowas_in: int
    as_override: bool
    remove_private_as: bool
    remove_private_as_all: bool
    remove_private_as_replace_as: bool
    weight: int
    maximum_prefix: BgpMaximumPrefixDict
    extended_nexthop: bool
    suppress_peer_as_on_export: bool
    advertise_peer_as: bool
    conditional_advertisements: list[BgpConditionalAdvertisementDict]
    enabled: bool
    activated: bool
    peer_group: str
    session_vrf: str
    advertise_external: bool


class BgpPeerGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpPeerGroup``."""

    name: str
    remote_as: int
    description: str
    update_source: str
    local_address: str
    ebgp_multihop: int
    import_policy: str
    export_policy: str
    import_policy_chain: list[str]
    export_policy_chain: list[str]
    distribute_list_in: str
    distribute_list_out: str
    filter_list_in: str
    filter_list_out: str
    password: str
    next_hop_self: bool
    route_reflector_client: bool
    send_community: bool
    send_extended_community: bool
    soft_reconfiguration_inbound: bool
    soft_reconfiguration_inbound_always: bool
    default_originate: bool
    default_originate_route_map: str
    add_path_send: bool
    add_path_receive: bool
    local_as: int
    local_as_no_prepend: bool
    local_as_replace_as: bool
    allowas_in: int
    as_override: bool
    remove_private_as: bool
    remove_private_as_all: bool
    remove_private_as_replace_as: bool
    weight: int
    maximum_prefix: BgpMaximumPrefixDict
    extended_nexthop: bool
    suppress_peer_as_on_export: bool
    advertise_peer_as: bool
    conditional_advertisements: list[BgpConditionalAdvertisementDict]
    enabled: bool


class BgpProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BgpProcess``."""

    local_as: int
    vrf: str
    router_id: str
    confederation_id: int
    confederation_peers: list[int]
    dynamic_peer_ranges: list[BgpDynamicPeerRangeDict]
    multipath_relax: bool
    peer_groups: dict[str, BgpPeerGroupDict]
    neighbors: dict[str, BgpNeighborDict]
    networks: list[str]
    aggregates: list[BgpAggregateDict]
    maximum_paths: int
    maximum_paths_ebgp: int
    maximum_paths_ibgp: int
    maximum_paths_eibgp: int
    distance_ebgp: int
    distance_ibgp: int
    distance_local: int
    maxas_limit: int
    bestpath_med_missing_as_worst: bool
    redistribute_internal: bool
    default_local_preference: int
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_ospf: bool
    redistribute_rip: bool
    redistribute_eigrp: bool
    redistribute_isis: bool
    redistribute_connected_policy: str
    redistribute_static_policy: str
    redistribute_ospf_policy: str
    redistribute_rip_policy: str
    redistribute_eigrp_policy: str
    redistribute_isis_policy: str
    ipv6_unicast: BgpIpv6UnicastConfigDict
    deterministic_med: bool
    always_compare_med: bool
    export_active_rib_routes: bool
    auto_summary: bool
    conditional_injections: list[BgpConditionalInjectionDict]
    resolution_import_policy: str
    distance_aggregate: int
    install_aggregate_discard_route: bool
    default_local_weight: int
    default_aggregate_origin: BgpOriginLiteral
    network_policies: dict[str, str]
    advertise_only_aggregates: list[str]
    aggregate_from_main_rib: bool
    undefined_route_map_permits: bool
    network_import_check_disabled: bool
    interface_neighbors: dict[str, BgpInterfaceNeighborDict]
    srv6_locator: str
    srv6_alloc_mode: Srv6BgpAllocModeLiteral
    update_wait_for_convergence: bool
    update_wait_install: bool
    update_delay_seconds: int


class BierSubDomainConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BierSubDomainConfig``."""

    sub_domain_id: int
    bfr_id: int
    bfr_prefix: str
    bsl: BitStringLengthLiteral
    encap: dict[str, object]
    underlay_igp: BierUnderlayLiteral


class BsrCandidateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``BsrCandidate``."""

    source_iface: str
    hash_mask_len: int
    priority: int
    scope_prefix: str


class CommunityListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``CommunityList``."""

    name: str
    expanded: bool
    entries: list[CommunityListEntryDict]


class CommunityListEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``CommunityListEntry``."""

    action: AclActionLiteral
    communities: list[str]


class ControlPlanePolicingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ControlPlanePolicingConfig``."""

    service_policy_in: str
    service_policy_out: str
    host_protect_acl_v4: str
    host_protect_acl_v6: str


class DhcpHelperAddressDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``DhcpHelperAddress``."""

    address: str
    source_interface: str
    vrf: str


class DnsServerEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``DnsServerEntry``."""

    address: str
    vrf: str
    source_iface: str


class EigrpInterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpInterfaceConfig``."""

    asn: int
    passive: bool
    bandwidth_kbps: int
    delay_tens_usec: int


class EigrpKValuesDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpKValues``."""

    k1: int
    k2: int
    k3: int
    k4: int
    k5: int
    k6: int


class EigrpNetworkDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpNetwork``."""

    prefix: str


class EigrpProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpProcess``."""

    vrf: str
    asn: int
    router_id: str
    k_values: EigrpKValuesDict
    networks: list[EigrpNetworkDict]
    passive_interfaces: list[str]
    passive_interface_default: bool
    active_interfaces: list[str]
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_bgp: bool
    default_metric: EigrpSeedMetricDict
    redistribute_eigrp: dict[str, EigrpRedistributeEntryDict]
    internal_ad: int
    external_ad: int
    rib_scale: int
    auto_summary: bool
    redistribute_connected_policy: str
    redistribute_static_policy: str
    redistribute_bgp_policy: str
    redistribute_ospf: bool
    redistribute_ospf_policy: str
    wide_metrics: bool


class EigrpRedistributeEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpRedistributeEntry``."""

    metric: EigrpSeedMetricDict
    route_map: str


class EigrpSeedMetricDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EigrpSeedMetric``."""

    bandwidth_kbps: int
    delay_tens_usec: int
    reliability: int
    load: int
    mtu: int


class EvpnEsiConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EvpnEsiConfig``."""

    esi: str
    all_active: bool


class EvpnMulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EvpnMulticastConfig``."""

    igmp_snooping_proxy: bool
    mld_snooping_proxy: bool
    smet_enabled: bool
    oism_enabled: bool
    sbd_vni: int
    underlay_tunnel: dict[str, object]


class EvpnType2RouteDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``EvpnType2Route``."""

    vni: int
    mac: str
    ip: str
    vtep_ip: str
    route_distinguisher: str
    route_targets: list[str]
    origin_node: str


class ExplicitPathDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ExplicitPath``."""

    name: str
    hops: list[ExplicitPathHopDict]


class ExplicitPathHopDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ExplicitPathHop``."""

    index: int
    target: str
    strict: bool


class FilterInterfaceMatchDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``FilterInterfaceMatch``."""

    interfaces: list[str]
    interface_groups: list[int]
    interface_group_except: list[int]
    named_interface_groups: list[str]
    named_interface_group_except: list[str]


class FirewallSessionConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``FirewallSessionConfig``."""

    enabled: bool
    match_return_flows: bool
    pre_nat_zone_policy: bool


class FirstHopRedundancyGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``FirstHopRedundancyGroup``."""

    protocol: FhrpProtocolLiteral
    group_id: int
    virtual_ip: str
    virtual_mac: str
    priority: int
    preempt: bool
    auth: str


class FlowExporterConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``FlowExporterConfig``."""

    name: str
    protocol: FlowExportProtocolLiteral
    destination: str
    port: int
    vrf: str
    source_iface: str
    sampling_rate: int


class IgmpSnoopingVlanConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IgmpSnoopingVlanConfig``."""

    enabled: bool
    querier_enabled: bool
    querier_ip: str
    static_mrouter_ifaces: list[str]
    immediate_leave: bool
    flood_unknown_multicast: bool
    static_member_ports: dict[str, list[str]]


class IgmpSsmMapDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IgmpSsmMap``."""

    group_acl: str
    source_ip: str


class InterfaceBfdConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceBfdConfig``."""

    enabled: bool
    timers: BfdTimersDict
    profile: str


class InterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceConfig``."""

    name: str
    description: str
    enabled: bool
    mtu: int
    bandwidth_kbps: int
    bundle_id: str
    l2: SwitchportConfigDict
    l3: Layer3InterfaceConfigDict
    security: InterfaceSecurityConfigDict
    protocols: InterfaceProtocolsDict
    tunnel: TunnelConfigDict
    services: InterfaceServicesConfigDict


class InterfaceMulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceMulticastConfig``."""

    pim_mode: PimModeLiteral
    pim_v6_mode: PimModeLiteral
    dr_priority: int
    hello_interval_secs: int
    bfd_enabled: bool
    boundary_acl: str
    ttl_threshold: int
    pim_auth_key: str
    pim_local_interface: str
    igmp_enabled: bool
    igmp_version: int
    mld_version: int
    static_joins: list[MulticastGroupJoinDict]
    igmp_join_groups: list[MulticastGroupJoinDict]
    ssm_maps: list[IgmpSsmMapDict]


class InterfaceProtocolsDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceProtocols``."""

    isis: IsisInterfaceConfigDict
    eigrp: EigrpInterfaceConfigDict
    ospfv3: Ospfv3InterfaceConfigDict
    mpls: MplsInterfaceConfigDict
    bfd: InterfaceBfdConfigDict
    fhrp_groups: list[FirstHopRedundancyGroupDict]
    stp: StpInterfaceConfigDict
    nac_policy: SwitchportNacPolicyDict
    evpn_esi: EvpnEsiConfigDict
    snmp_trap_link_status: bool


class InterfaceSecurityConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceSecurityConfig``."""

    ingress_ipv4_acl: str
    egress_ipv4_acl: str
    ingress_ipv6_acl: str
    egress_ipv6_acl: str
    pbr_policy: str
    ipv6_pbr_policy: str


class InterfaceServicesConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``InterfaceServicesConfig``."""

    dhcp_helpers: list[DhcpHelperAddressDict]
    voice_vlan: int
    voice_forwarding_class: str
    deactivated: bool
    poe_enabled: bool
    speed: str
    ip_redirects: bool
    ipv6_redirects: bool
    sflow_enabled: bool
    loop_protect: bool
    loop_protect_vlans: str
    qos_trust: str
    ipv6_enabled: bool
    ipv6_dhcp_mode: str
    switchport_description: str
    udld_mode: str
    cdp_enabled: bool
    flow_monitors: list[str]
    service_policy_in: str
    service_policy_out: str
    lacp_fallback_mode: str
    lacp_fallback_timeout: int
    storm_control: dict[str, str]


class IpAccessListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IpAccessList``."""

    name: str
    lines: list[AclLineDict]


class Ipv6AccessListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Ipv6AccessList``."""

    name: str
    lines: list[Ipv6AclLineDict]


class Ipv6AclLineDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Ipv6AclLine``."""

    name: str
    sequence: int
    action: AclActionLiteral
    protocol: dict[str, object]
    src_prefix: str
    dst_prefix: str
    src_ports: list[PortRangeDict]
    dst_ports: list[PortRangeDict]
    tcp_flags: TcpFlagsDict
    icmp_type: int
    icmp_code: int
    log: bool
    src_object_group: str
    dst_object_group: str
    service_object_group: str
    dscps: list[int]
    ttl: TtlMatchDict
    tracked: bool
    interface_match: FilterInterfaceMatchDict


class IsisFlexAlgoDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisFlexAlgo``."""

    id: int
    metric_type: str
    priority: int
    advertise_definition: bool
    affinity_exclude_any: list[str]
    affinity_include_any: list[str]
    affinity_include_all: list[str]


class IsisInterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisInterfaceConfig``."""

    process_tag: str
    level: IsisLevelLiteral
    metric_l1: int
    metric_l2: int
    passive: bool
    network_type: IsisNetworkTypeLiteral
    authentication_key: str
    bfd: InterfaceBfdConfigDict
    hello_interval_l1_secs: int
    hello_interval_l2_secs: int
    hold_time_l1_secs: int
    hold_time_l2_secs: int
    priority_l1: int
    priority_l2: int
    default_dis_hold_time_secs: int
    default_non_dis_hold_time_secs: int
    hello_padding_disable: bool
    prefix_sids: list[SrPrefixSidDict]
    frr_per_prefix: bool
    frr_ti_lfa: bool
    frr_tiebreaker_node_protecting: int
    ti_lfa: TiLfaConfigDict


class IsisL2ToL1LeakPolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisL2ToL1LeakPolicy``."""

    route_map: str
    prefix_list: str
    acl: str
    address_family: IsisAddressFamilyLiteral


class IsisNetAddressDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisNetAddress``."""

    raw: str
    area_id: str
    system_id: str
    nsel: str


class IsisProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisProcess``."""

    tag: str
    vrf: str
    net_address: IsisNetAddressDict
    level: IsisLevelLiteral
    metric_style: IsisMetricStyleLiteral
    passive_interfaces: list[str]
    passive_interface_default: bool
    active_interfaces: list[str]
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_bgp: bool
    redistribute_ospf: bool
    redistributions: list[IsisRedistributeRuleDict]
    l2_to_l1_leaks: list[IsisL2ToL1LeakPolicyDict]
    summary_addresses: list[IsisSummaryAddressDict]
    ipv6_enabled: bool
    ipv6_multi_topology: bool
    distribute_link_state: bool
    nsf_mode: str
    log_adjacency_changes: bool
    affinity_map: dict[str, int]
    flex_algos: dict[str, IsisFlexAlgoDict]
    explicit_metric_style: IsisMetricStyleLiteral
    microloop_avoidance_sr: bool
    sr_mpls_enabled: bool
    sr_mpls_prefer: bool
    srgb: LabelBlockDict
    ti_lfa: TiLfaConfigDict
    srv6_locators: list[str]


class IsisRedistributeRuleDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisRedistributeRule``."""

    protocol: IsisRedistributeProtocolLiteral
    source_process: str
    level: IsisLevelLiteral
    metric: int
    route_map: str
    address_family: IsisAddressFamilyLiteral


class IsisSummaryAddressDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``IsisSummaryAddress``."""

    prefix: str
    level: IsisLevelLiteral


class LabelBlockDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LabelBlock``."""

    start: int
    end: int


class Layer3InterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Layer3InterfaceConfig``."""

    vrf: str
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]
    unnumbered_donor: str
    ipv4_forwarding_enabled: bool
    urpf_mode: UrpfModeLiteral
    urpf_allow_default: bool
    local_proxy_arp: bool
    static_arp_entries: list[StaticArpEntryDict]


class LdpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LdpConfig``."""

    enabled: bool
    router_id: str
    explicit_null: bool
    label_range: LabelBlockDict
    interfaces: list[str]
    targeted_peers: list[str]
    igp_sync_delay_secs: int


class LineAccessConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LineAccessConfig``."""

    name: str
    transport_input: list[str]
    transport_output: list[str]
    acl_in_v4: str
    acl_in_v6: str
    vrf: str
    login_authentication: str
    exec_timeout_secs: int
    logging_synchronous: bool
    stopbits: int


class LldpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LldpConfig``."""

    interfaces: list[str]
    port_id_subtype: str
    port_description_type: str
    med_interfaces: list[str]


class LoadBalancerPoolDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LoadBalancerPool``."""

    name: str
    members: list[PoolMemberDict]
    algorithm: LbAlgorithmLiteral
    health_monitor: str


class LocalUserDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``LocalUser``."""

    username: str
    role: str
    privilege: int
    secret: str
    password_kind: str
    uid: int
    ssh_keys: list[str]


class ManagementApiConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ManagementApiConfig``."""

    kind: ManagementApiKindLiteral
    enabled: bool
    port: int
    vrf: str
    tls_profile: str
    acl: str


class ManagementConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ManagementConfig``."""

    identity: SystemIdentityConfigDict
    time_and_naming: TimeAndNamingConfigDict
    aaa: AaaManagementConfigDict
    access: AccessServicesConfigDict
    observability: ObservabilityConfigDict
    copp: ControlPlanePolicingConfigDict
    pki: PkiConfigDict


class MbgpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MbgpConfig``."""

    networks_v4: list[str]
    networks_v6: list[str]
    neighbors: list[MbgpNeighborDict]


class MbgpNeighborDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MbgpNeighbor``."""

    peer_ip: str
    remote_as: int
    activate_v4: bool
    activate_v6: bool
    import_policy: str
    export_policy: str
    password: str


class MlagDomainDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MlagDomain``."""

    domain_id: str
    local_interface: str
    peer_address: str
    peer_link: str
    member_lags: dict[str, str]
    reload_delay_lacp_standby: bool
    system_mac: str
    role: str
    keepalive_source: str
    keepalive_vrf: str
    sync_features: list[str]


class MplsConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MplsConfig``."""

    srgb: LabelBlockDict
    srlb: LabelBlockDict
    maximum_sid_depth: int
    affinity_map: dict[str, int]
    flex_algos: dict[str, IsisFlexAlgoDict]
    ldp: LdpConfigDict
    explicit_paths: dict[str, ExplicitPathDict]
    rsvp_tunnels: list[RsvpTeTunnelDict]
    sr_segment_lists: dict[str, list[dict[str, object]]]
    sr_policies: list[SrTePolicyDict]
    sr_odn_colors: dict[str, SrOdnTemplateDict]
    static_lsps: list[StaticMplsLspDict]


class MplsInterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MplsInterfaceConfig``."""

    mpls_enabled: bool
    ldp_enabled: bool
    ldp_igp_sync: bool
    rsvp_enabled: bool
    rsvp_bandwidth_kbps: int
    te_enabled: bool
    te_metric: int
    delay_us: int
    affinities: list[str]
    srlgs: list[str]
    adj_sids: list[SrAdjSidDict]
    ospf_prefix_sids: list[SrPrefixSidDict]
    ti_lfa: TiLfaConfigDict


class MplsMulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MplsMulticastConfig``."""

    mldp_enabled: bool
    mldp_in_band: bool
    mldp_recursive_fec: bool
    mldp_mofrr: bool
    rsvp_p2mp_tunnels: list[RsvpP2mpTunnelDict]
    sr_p2mp_policies: list[SrTreePolicyDict]
    bier_domains: dict[str, BierSubDomainConfigDict]


class MsdpPeerDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MsdpPeer``."""

    peer_ip: str
    connect_source: str
    mesh_group: str
    sa_filter_in: str
    sa_filter_out: str
    default_peer: bool
    password: str


class MsdpVrfConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MsdpVrfConfig``."""

    originator_id: str
    peers: list[MsdpPeerDict]


class MulticastActiveSourceDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MulticastActiveSource``."""

    source: str
    group: str
    ingress_iface: str
    rate_kbps: int


class MulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MulticastConfig``."""

    vrfs: dict[str, VrfMulticastConfigDict]
    interfaces: dict[str, InterfaceMulticastConfigDict]
    igmp_snooping_vlans: dict[str, IgmpSnoopingVlanConfigDict]
    mbgp: MbgpConfigDict
    mvpn_bgp: MvpnBgpConfigDict
    mpls: MplsMulticastConfigDict
    evpn: EvpnMulticastConfigDict


class MulticastGroupJoinDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MulticastGroupJoin``."""

    group: str
    source: str


class MvpnBgpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MvpnBgpConfig``."""

    neighbors: list[MvpnBgpNeighborDict]
    retain_route_target_all: bool


class MvpnBgpNeighborDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MvpnBgpNeighbor``."""

    peer_ip: str
    activate_v4: bool
    activate_v6: bool
    route_reflector_client: bool
    import_policy: str
    export_policy: str


class MvpnVrfConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``MvpnVrfConfig``."""

    mode: MvpnSignalingModeLiteral
    umh_selection: UmhSelectionLiteral
    auto_discovery_only: bool
    rpt_spt_mode: bool
    vrf_import_rt_override: str
    default_mdt_or_ipmsi: dict[str, object]
    data_mdt_or_spmsi: list[SPmsiPolicySpecDict]


class NacUserRoleDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NacUserRole``."""

    name: str
    vlan_id: int
    vlan_id_tagged: list[int]
    vlan_name: str
    vlan_name_tagged: list[str]
    policy: str
    captive_portal_profile: str
    reauth_period_secs: int
    cached_reauth_period_secs: int
    logoff_period_secs: int


class NatPoolDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NatPool``."""

    name: str
    start_ip: str
    end_ip: str
    prefix_len: int


class NatRuleDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NatRule``."""

    name: str
    direction: NatDirectionLiteral
    kind: NatKindLiteral
    match_acl: str
    match_prefix: str
    translated_prefix: str
    ip_protocol: int
    match_port: int
    translated_port: int
    pool_name: str
    interface: str
    vrf: str
    overload: bool
    match_route_map: str
    reversible: bool


class NetworkObjectGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NetworkObjectGroup``."""

    name: str
    prefixes: list[str]
    ipv6_prefixes: list[str]
    fqdns: list[str]
    nested_groups: list[str]


class NeutralConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NeutralConfig``."""

    system: SystemIdentityDict
    vrfs: dict[str, NeutralVrfDict]
    interfaces: dict[str, InterfaceConfigDict]
    routing: RoutingConfigDict
    policy: PolicyCatalogDict
    switching: SwitchingConfigDict
    security: SecurityConfigDict
    overlays: OverlayTeConfigDict
    services: ServiceConfigDict
    management: ManagementConfigDict
    custom: dict[str, object]
    secrets: dict[str, str]
    dormant_structures: list[StructureIdDict]


class NeutralVlanDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NeutralVlan``."""

    id: int
    name: str
    active: bool
    extensions: VlanExtensionsDict


class NeutralVrfDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NeutralVrf``."""

    name: str
    description: str
    route_distinguisher: str
    import_route_targets: list[str]
    export_route_targets: list[str]
    max_ecmp_paths: int
    leak_policy: VrfLeakConfigDict
    ipv4_routing: bool
    ipv6_routing: bool


class NtpServerEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``NtpServerEntry``."""

    address: str
    vrf: str
    source_iface: str
    prefer: bool
    key_id: int


class ObservabilityConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ObservabilityConfig``."""

    syslog_hosts: list[SyslogTargetDict]
    syslog_buffer_bytes: int
    syslog_source_iface: str
    syslog_files: dict[str, list[str]]
    snmp: SnmpConfigDict
    flow_exporters: list[FlowExporterConfigDict]
    telemetry_subscriptions: list[TelemetrySubscriptionDict]
    telemetry_sensor_groups: list[TelemetrySensorGroupDict]
    telemetry_destination_groups: list[TelemetryDestinationGroupDict]


class OspfAdvancedConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfAdvancedConfig``."""

    area_types: dict[str, OspfAreaTypeLiteral]
    nssa_no_redistribution: list[int]
    nssa_default_originate: list[int]
    default_information_originate: OspfDefaultOriginateDict
    max_metric_router_lsa: bool
    max_metric_include_stub: bool
    max_metric_summary_lsa: int
    default_metric: int
    admin_distance: int
    external_admin_distance: int
    redistribute_policies: dict[str, OspfRedistributePolicyDict]
    redistribute_eigrp: dict[str, OspfRedistributePolicyDict]
    ospf_network_type: dict[str, OspfNetworkTypeLiteral]
    ospf_non_broadcast_interfaces: list[str]
    ospf_priority: dict[str, int]
    ospf_hello_interval: dict[str, int]
    ospf_dead_interval: dict[str, int]
    virtual_links: list[OspfVirtualLinkDict]
    area_ranges: list[OspfAreaRangeDict]
    bfd_all_interfaces: bool
    bfd_interfaces: dict[str, InterfaceBfdConfigDict]
    ospf_mtu_ignore: list[str]
    ospf_cost_fallback: dict[str, tuple[int, int]]


class OspfAreaDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfArea``."""

    id: int
    stub: bool
    nssa: bool


class OspfAreaRangeDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfAreaRange``."""

    area_id: int
    prefix: str
    not_advertise: bool
    cost: int


class OspfDefaultOriginateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfDefaultOriginate``."""

    always: bool
    metric: int
    metric_type: OspfExternalMetricTypeLiteral
    route_map: str


class OspfNetworkDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfNetwork``."""

    prefix: str
    area: int


class OspfProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfProcess``."""

    process_id: str
    vrf: str
    router_id: str
    areas: dict[str, OspfAreaDict]
    networks: list[OspfNetworkDict]
    interface_areas: dict[str, int]
    passive_interfaces: list[str]
    passive_interface_default: bool
    active_interfaces: list[str]
    interface_costs: dict[str, int]
    redistribute_connected: bool
    redistribute_static: bool
    router_id_selection: RouterIdSelectionOrderLiteral
    sr_mpls_enabled: bool
    sr_mpls_prefer: bool
    srgb: LabelBlockDict
    ti_lfa: TiLfaConfigDict
    advanced: OspfAdvancedConfigDict


class OspfRedistributePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfRedistributePolicy``."""

    enabled: bool
    route_map: str
    metric: int
    metric_type: OspfExternalMetricTypeLiteral


class OspfVirtualLinkDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OspfVirtualLink``."""

    transit_area: OspfAreaDict
    peer_router_id: str


class Ospfv3InterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Ospfv3InterfaceConfig``."""

    process_id: str
    area: int
    cost: int
    passive: bool


class Ospfv3ProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Ospfv3Process``."""

    process_id: str
    vrf: str
    router_id: str
    areas: dict[str, OspfAreaDict]
    passive_interfaces: list[str]
    redistribute_connected: bool
    redistribute_static: bool
    address_family: Ospfv3AddressFamilyLiteral
    interfaces: dict[str, Ospfv3InterfaceConfigDict]
    summary_addresses: list[str]
    summary_not_advertise: list[str]


class OverlayTeConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``OverlayTeConfig``."""

    vxlan_vnis: dict[str, VxlanVniConfigDict]
    local_evpn_type2_routes: list[EvpnType2RouteDict]
    mpls: MplsConfigDict
    srv6: Srv6ConfigDict
    sdwan_overlay: SdWanOverlayConfigDict
    pbr_policies: dict[str, PbrPolicyDict]


class PbrEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PbrEntry``."""

    name: str
    sequence: int
    bypass: bool
    match_acl: str
    match_acls: list[str]
    match_prefix_lists: list[str]
    src_prefixes: list[str]
    dst_prefixes: list[str]
    protocol: dict[str, object]
    src_ports: list[PortRangeDict]
    dst_ports: list[PortRangeDict]
    dscps: list[int]
    packet_length_min: int
    packet_length_max: int
    set_next_hop: str
    next_hops: list[PbrNextHopDict]
    default_next_hop: bool
    set_next_vrf: str
    set_interface: str
    drop: bool


class PbrNextHopDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PbrNextHop``."""

    address: str
    track_id: int
    vrf: str


class PbrPolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PbrPolicy``."""

    name: str
    entries: list[PbrEntryDict]


class PkiConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PkiConfig``."""

    trustpoints: list[PkiTrustpointDict]
    ssl_profiles: list[TlsSslProfileDict]
    applications: list[str]


class PkiTrustpointDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PkiTrustpoint``."""

    name: str
    kind: str
    enrollment: str
    subject_name: str
    revocation_check: str
    rsakeypair: str
    ocsp_enforcement: str
    ocsp_vrf: str
    certificate_lines: list[str]


class PolicyCatalogDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PolicyCatalog``."""

    prefix_lists: dict[str, PrefixListDict]
    community_lists: dict[str, CommunityListDict]
    as_path_lists: dict[str, AsPathAccessListDict]
    route_policies: dict[str, RoutePolicyDict]
    route_conditions: dict[str, RouteExistenceConditionDict]


class PoolMemberDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PoolMember``."""

    address: str
    port: int
    weight: int
    enabled: bool
    track_id: int


class PortRangeDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PortRange``."""

    start: int
    end: int


class PrefixListDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PrefixList``."""

    name: str
    entries: list[PrefixListEntryDict]


class PrefixListEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``PrefixListEntry``."""

    sequence: int
    action: AclActionLiteral
    prefix: str
    min_prefix_len: int
    max_prefix_len: int


class QosClassMapDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``QosClassMap``."""

    name: str
    match_mode: QosClassMatchModeLiteral
    class_type: str
    description: str
    clauses: list[QosClassMatchClauseDict]


class QosClassMatchClauseDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``QosClassMatchClause``."""

    negated: bool
    criterion: dict[str, object]


class QosPolicyClassDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``QosPolicyClass``."""

    class_name: str
    priority: bool
    priority_kbps: int
    bandwidth_kbps: int
    bandwidth_percent: int
    shape_average_bps: int
    police_cir_bps: int
    set_dscp: int
    set_cos: int
    queue_limit_packets: int
    service_policy: str


class QosPolicyMapDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``QosPolicyMap``."""

    name: str
    classes: list[QosPolicyClassDict]


class RipProcessDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RipProcess``."""

    vrf: str
    version: int
    networks: list[str]
    passive_interfaces: list[str]
    passive_interface_default: bool
    active_interfaces: list[str]
    redistribute_connected: bool
    redistribute_static: bool
    admin_distance: int
    default_metric: int


class RouteExistenceConditionDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RouteExistenceCondition``."""

    name: str
    prefix: str
    vrf: str


class RouteMetricMatchDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RouteMetricMatch``."""

    target: int
    deviation: int
    external_only: bool


class RoutePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RoutePolicy``."""

    name: str
    statements: list[RoutePolicyStatementDict]


class RoutePolicyStatementDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RoutePolicyStatement``."""

    name: str
    sequence: int
    action: RoutePolicyActionLiteral
    match_prefix_lists: list[str]
    match_acls: list[str]
    match_communities: list[str]
    match_as_path_lists: list[str]
    match_as_path_regex: str
    set_local_preference: int
    set_metric: int
    set_next_hop: str
    set_as_path_prepend: list[int]
    set_communities: list[str]
    add_communities: list[str]
    delete_communities: list[str]
    set_origin: BgpOriginLiteral
    set_tag: int
    continue_seq: int
    call_policy: str
    match_as_path_length_ge: int
    match_as_path_length_le: int
    match_not_prefix_lists: list[str]
    match_not_communities: list[str]
    match_not_as_path_regex: str
    set_as_path_replace_all: int
    match_interfaces: list[str]
    match_color: int
    match_color2: int
    set_color: int
    set_color2: int
    match_policies: list[str]
    set_default_action: RoutePolicyActionLiteral
    fallthrough: bool
    set_metric_op: dict[str, object]
    match_conditions: list[str]
    match_instances: list[str]
    set_next_hop_self: bool
    set_metric_multiplier: int
    set_metric_offset: int
    match_protocols: list[str]
    set_weight: int
    clear_communities: bool
    match_metric: RouteMetricMatchDict
    match_source_protocols: list[RouteSourceProtocolLiteral]
    set_local_preference_op: dict[str, object]
    on_match: dict[str, object]


class RoutingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RoutingConfig``."""

    static_routes: list[StaticRouteDict]
    bgp_processes: list[BgpProcessDict]
    ospf_processes: list[OspfProcessDict]
    ospfv3_processes: list[Ospfv3ProcessDict]
    isis_processes: list[IsisProcessDict]
    eigrp_processes: list[EigrpProcessDict]
    rip_processes: list[RipProcessDict]
    bfd_profiles: dict[str, BfdProfileDict]
    track_objects: dict[str, TrackObjectDict]
    multicast: MulticastConfigDict


class RpCandidateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RpCandidate``."""

    source_iface: str
    group_acl: str
    group_prefixes: list[str]
    priority: int
    bidir: bool
    holdtime_secs: int


class RpDiscoveryConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RpDiscoveryConfig``."""

    static_rps: list[StaticRpEntryDict]
    bsr_candidate: BsrCandidateDict
    rp_candidates: list[RpCandidateDict]
    auto_rp_candidates: list[RpCandidateDict]
    auto_rp_mapping_agent: str
    auto_rp_listener: bool
    embedded_rp_v6: bool
    anycast_rp_peers: dict[str, list[str]]


class RsvpP2mpTunnelDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RsvpP2mpTunnel``."""

    name: str
    tunnel_id: int
    source: str
    leaves: list[str]
    metric_type: TeMetricTypeLiteral
    affinity_include: int
    affinity_exclude: int
    bandwidth_kbps: int
    fast_reroute_link_node: bool


class RsvpPathOptionDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RsvpPathOption``."""

    priority: int
    explicit_path: str


class RsvpTeTunnelDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``RsvpTeTunnel``."""

    name: str
    destination: str
    source_interface: str
    bandwidth_kbps: int
    setup_priority: int
    holding_priority: int
    metric_type: TeMetricTypeLiteral
    affinity_exclude_any: list[str]
    affinity_include_any: list[str]
    affinity_include_all: list[str]
    cspf: bool
    fast_reroute: bool
    autoroute_announce: bool
    enabled: bool
    path_options: list[RsvpPathOptionDict]


class SPmsiPolicySpecDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SPmsiPolicySpec``."""

    name: str
    c_source_prefix: str
    c_group_prefix: str
    acl_match: str
    threshold_kbps: int
    tunnel: dict[str, object]
    max_tunnels: int


class SdWanOverlayConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SdWanOverlayConfig``."""

    site_id: int
    system_ip: str
    topology_mode: dict[str, object]
    tunnel_colors: dict[str, str]
    sla_classes: dict[str, SdWanSlaClassDict]
    path_policies: list[SdWanPathPolicyDict]


class SdWanPathPolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SdWanPathPolicy``."""

    name: str
    match_dscp: int
    match_dst_prefix: str
    sla_class: str
    preferred_colors: list[str]
    backup_colors: list[str]


class SdWanSlaClassDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SdWanSlaClass``."""

    name: str
    max_latency_ms: int
    max_loss_pct_x100: int
    max_jitter_ms: int


class SecurityConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SecurityConfig``."""

    ipv4_acls: dict[str, IpAccessListDict]
    ipv6_acls: dict[str, Ipv6AccessListDict]
    l2_acls: dict[str, IpAccessListDict]
    network_object_groups: dict[str, NetworkObjectGroupDict]
    service_object_groups: dict[str, ServiceObjectGroupDict]
    nat_pools: dict[str, NatPoolDict]
    nat_rules: list[NatRuleDict]
    security_zones: dict[str, SecurityZoneDict]
    application_groups: dict[str, ApplicationGroupDict]
    zone_policies: list[ZonePolicyRuleDict]
    webfilter_profiles: dict[str, WebfilterProfileDict]
    firewall_sessions: FirewallSessionConfigDict


class SecurityZoneDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SecurityZone``."""

    name: str
    interfaces: list[str]
    intra_zone_action: AclActionLiteral


class ServiceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ServiceConfig``."""

    lb_pools: dict[str, LoadBalancerPoolDict]
    virtual_servers: dict[str, VirtualServerDict]
    qos_class_maps: dict[str, QosClassMapDict]
    qos_policy_maps: dict[str, QosPolicyMapDict]
    nac_global_enabled: bool
    nac_user_roles_enabled: bool
    nac_user_roles: dict[str, NacUserRoleDict]


class ServiceObjectEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ServiceObjectEntry``."""

    protocol: dict[str, object]
    src_ports: list[PortRangeDict]
    dst_ports: list[PortRangeDict]
    icmp_type: int
    icmp_code: int


class ServiceObjectGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ServiceObjectGroup``."""

    name: str
    entries: list[ServiceObjectEntryDict]
    nested_groups: list[str]


class SnmpCommunityDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpCommunity``."""

    community: str
    access_mode: str
    client_filter: str


class SnmpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpConfig``."""

    communities: list[SnmpCommunityDict]
    v3_views: list[SnmpV3ViewDict]
    v3_groups: list[SnmpV3GroupDict]
    v3_users: list[SnmpV3UserDict]
    trap_hosts: list[SnmpTrapHostDict]
    source_iface: str
    client_lists: dict[str, list[str]]
    contact: str
    location: str
    v3_enabled: bool
    v3_only: bool
    vrf: str
    listen_mode: str
    engine_id: str


class SnmpTrapHostDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpTrapHost``."""

    host: str
    version: str
    vrf: str
    credential: str


class SnmpV3GroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpV3Group``."""

    name: str
    security_level: SnmpV3SecurityLevelLiteral
    read_view: str
    write_view: str
    acl: str


class SnmpV3UserDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpV3User``."""

    username: str
    group: str
    auth_protocol: str
    auth_secret: str
    priv_protocol: str
    priv_secret: str
    acl: str
    localized_key: bool


class SnmpV3ViewDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SnmpV3View``."""

    name: str
    oid_subtree: str
    included: bool


class SrAdjSidDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrAdjSid``."""

    value: int
    is_absolute: bool
    protected: bool
    address_family: IsisAddressFamilyLiteral
    neighbor_ip: str


class SrCandidatePathDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrCandidatePath``."""

    preference: int
    kind: dict[str, object]


class SrOdnTemplateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrOdnTemplate``."""

    color: int
    metric_type: TeMetricTypeLiteral
    max_metric: int
    affinity_exclude_any: list[str]
    affinity_include_any: list[str]
    affinity_include_all: list[str]
    maximum_sid_depth: int


class SrPrefixSidDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrPrefixSid``."""

    algorithm: int
    value: int
    is_absolute: bool
    explicit_null: bool
    no_php: bool
    n_flag_clear: bool
    strict_spf: bool


class SrReplicationBranchDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrReplicationBranch``."""

    next_hop: str
    out_iface: str
    out_label: int
    out_srv6_sid: str


class SrReplicationNodeDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrReplicationNode``."""

    incoming_label: int
    incoming_srv6_sid: str
    downstream_branches: list[SrReplicationBranchDict]
    is_leaf: bool


class SrTePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrTePolicy``."""

    name: str
    color: int
    endpoint: str
    binding_sid: int
    autoroute_announce: bool
    candidate_paths: list[SrCandidatePathDict]


class SrTreePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SrTreePolicy``."""

    tree_id: int
    root: str
    leaves: list[str]
    replication_segments: dict[str, SrReplicationNodeDict]


class Srv6CandidatePathDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6CandidatePath``."""

    preference: int
    kind: dict[str, object]


class Srv6ConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6Config``."""

    enabled: bool
    encap_source_address: str
    formats: dict[str, dict[str, object]]
    locators: dict[str, Srv6LocatorDict]
    static_sids: list[Srv6StaticSidDict]
    te_segment_lists: dict[str, list[str]]
    te_policies: list[Srv6TePolicyDict]
    odn_colors: dict[str, Srv6OdnTemplateDict]
    max_srh_sids: int


class Srv6LocatorDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6Locator``."""

    name: str
    prefix: str
    algorithm: int
    format: dict[str, object]
    anycast: bool
    psp_usd: bool


class Srv6OdnTemplateDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6OdnTemplate``."""

    color: int
    locator: str
    metric_type: TeMetricTypeLiteral
    max_metric: int
    affinity_exclude_any: list[str]
    affinity_include_any: list[str]
    affinity_include_all: list[str]


class Srv6StaticSidDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6StaticSid``."""

    sid: str
    behavior: Srv6BehaviorLiteral
    vrf: str
    egress_iface: str
    next_hop: str


class Srv6TePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``Srv6TePolicy``."""

    name: str
    color: int
    endpoint: str
    locator: str
    binding_sid: str
    candidate_paths: list[Srv6CandidatePathDict]
    autoroute_announce: bool


class SshServiceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SshServiceConfig``."""

    enabled: bool
    version: int
    vrf: str
    source_iface: str
    acl_ipv4: str
    acl_ipv6: str
    ciphers: list[str]
    macs: list[str]
    kex: list[str]
    hostkey_algorithms: list[str]
    idle_timeout_secs: int
    auth_retries: int
    listen_mode: str
    filetransfer: bool
    vrf_overrides: list[tuple[str, bool]]


class StaticArpEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StaticArpEntry``."""

    ip: str
    mac: str
    l2_interface: str


class StaticMplsLspDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StaticMplsLsp``."""

    fec: str
    in_label: int
    out_labels: list[int]
    egress_interface: str
    next_hop_ip: str


class StaticMrouteDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StaticMroute``."""

    source_prefix: str
    rpf_neighbor: str
    rpf_iface: str
    admin_distance: int


class StaticRouteDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StaticRoute``."""

    vrf: str
    prefix: str
    next_hop: dict[str, object]
    admin_distance: int
    tag: int
    track_id: int
    as_path: list[int]
    color: int
    color2: int
    no_resolve: bool


class StaticRpEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StaticRpEntry``."""

    rp_addr: str
    group_acl: str
    group_prefixes: list[str]
    bidir: bool
    override_dynamic: bool


class StpConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StpConfig``."""

    mode: StpModeLiteral
    bridge_priority: int
    vlan_priorities: dict[str, int]
    bridge_mac: str
    bpdu_protection_timeout_secs: int
    vlan_hello_times: dict[str, int]
    extend_system_id: bool


class StpInterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StpInterfaceConfig``."""

    port_priority: int
    cost: int
    portfast: bool
    portfast_trunk: bool
    bpdu_guard: bool
    bpdu_filter: bool
    root_guard: bool
    loop_guard: bool
    network_port: bool


class StructureIdDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``StructureId``."""

    kind: StructureKindLiteral
    name: str


class SwitchingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SwitchingConfig``."""

    vlans: dict[str, NeutralVlanDict]
    stp: StpConfigDict
    mlag: MlagDomainDict
    transparent_bridges: list[TransparentBridgeChainDict]
    lldp: LldpConfigDict


class SwitchportConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SwitchportConfig``."""

    mode: SwitchportModeLiteral
    access_vlan: int
    native_vlan: int
    allowed_vlans: list[int]
    vlan_rewrite: dict[str, object]
    mac_limit: int
    mac_limit_action: str


class SwitchportNacPolicyDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SwitchportNacPolicy``."""

    dot1x_enabled: bool
    mab_enabled: bool
    port_control: NacPortControlLiteral
    auth_priority: list[str]
    reauth_period_secs: int
    cached_reauth_period_secs: int
    periodic_reauth: bool
    server_timeout_secs: int
    tx_period_secs: int
    max_reauth_req: int
    critical_auth_action: str
    server_alive_action: str
    controlled_direction: str
    unauth_vlan: int
    auth_vlan: int
    supplicant_timeout_secs: int
    logoff_period_secs: int
    host_mode: str
    auth_order: list[str]
    reauth_server: bool
    client_limit: int
    addr_limit: int
    quiet_period_secs: int
    retries: int


class SyslogTargetDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SyslogTarget``."""

    host: str
    vrf: str
    transport: str
    port: int
    facility: str
    min_severity: str
    source_iface: str


class SystemIdentityDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SystemIdentity``."""

    hostname: str
    device_role: DeviceRoleLiteral
    ip_forwarding: bool


class SystemIdentityConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``SystemIdentityConfig``."""

    domain_name: str
    domain_search: list[str]
    timezone: str
    login_banner: str
    motd_banner: str
    commit_synchronize: bool


class TcpFlagsDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TcpFlags``."""

    mask: int
    value: int


class TelemetryDestinationGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TelemetryDestinationGroup``."""

    name: str
    address_family: str
    address: str
    port: int
    encoding: str
    protocol: str


class TelemetrySensorGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TelemetrySensorGroup``."""

    name: str
    sensor_paths: list[str]


class TelemetrySubscriptionDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TelemetrySubscription``."""

    name: str
    sensor_paths: list[str]
    destination: str
    vrf: str
    sample_interval_ms: int
    encoding: str


class TiLfaConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TiLfaConfig``."""

    enabled: bool
    node_protection: bool
    srlg_protection: bool
    max_sr_labels: int
    tiebreakers: list[TiLfaTiebreakerDict]


class TiLfaTiebreakerDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TiLfaTiebreaker``."""

    kind: TiLfaTiebreakerKindLiteral
    index: int


class TimeAndNamingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TimeAndNamingConfig``."""

    ntp_servers: list[NtpServerEntryDict]
    ntp_keys: dict[str, str]
    ntp_source_iface: str
    dns_servers: list[DnsServerEntryDict]
    ntp_block_syntax: bool
    ntp_enabled: bool
    ntp_unicast: bool
    timesync_mode: str


class TlsSslProfileDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TlsSslProfile``."""

    name: str
    tls_versions: list[str]
    cipher_list: str
    certificate: str
    key_file: str


class TrackObjectDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TrackObject``."""

    id: int
    kind: dict[str, object]
    default_up: bool


class TransparentBridgeChainDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TransparentBridgeChain``."""

    name: str
    ingress_iface: str
    egress_iface: str
    inline_acl: str
    vlan_filter: list[int]
    rewrite_dscp: int
    fail_open: bool


class TtlMatchDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TtlMatch``."""

    start: int
    end: int
    negated: bool


class TunnelConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``TunnelConfig``."""

    source_ip: str
    destination_ip: str
    mode: TunnelModeLiteral
    tunnel_key: int
    ipsec_profile: str
    pre_shared_key: str


class VirtualServerDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VirtualServer``."""

    name: str
    vrf: str
    vip: str
    vip_port: int
    protocol: int
    pool_name: str
    snat: dict[str, object]
    enabled: bool
    source_filter_acl: str
    deny_self_hairpin: bool
    snat_pool_ips: list[str]


class VlanDhcpSecurityGroupDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VlanDhcpSecurityGroup``."""

    overrides: str
    interfaces: list[str]


class VlanExtensionsDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VlanExtensions``."""

    voice: bool
    trunk_groups: list[str]
    private_vlan_mode: str
    private_vlan_association: str
    dhcp_snooping_mine_v4: bool
    dhcp_snooping_mine_v6: bool
    dhcp_snooping_groups: dict[str, VlanDhcpSecurityGroupDict]
    switch_options_interfaces: list[str]


class VrfLeakConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VrfLeakConfig``."""

    vrf: str
    import_route_targets: list[str]
    export_route_targets: list[str]
    import_route_map: str
    export_route_map: str


class VrfMulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VrfMulticastConfig``."""

    enabled: bool
    ipv6_enabled: bool
    rpf_lookup_mode: RpfLookupModeLiteral
    multipath_mode: MulticastEcmpModeLiteral
    spt_switchover: dict[str, object]
    ssm_enabled: bool
    ssm_ranges_v4: list[str]
    ssm_ranges_v6: list[str]
    ssm_policy_acl: str
    static_mroutes: list[StaticMrouteDict]
    rp_config: RpDiscoveryConfigDict
    msdp: MsdpVrfConfigDict
    mvpn: MvpnVrfConfigDict
    active_sources: list[MulticastActiveSourceDict]


class VxlanVniConfigDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``VxlanVniConfig``."""

    vni: int
    is_l3: bool
    vlan: int
    vrf: str
    source_interface: str
    vtep_ip: str
    udp_port: int
    flood_vteps: list[str]
    multicast_group: str
    route_distinguisher: str
    import_rts: list[str]
    export_rts: list[str]


class WebfilterProfileDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``WebfilterProfile``."""

    name: str
    url_filter_id: int
    entries: list[WebfilterUrlEntryDict]


class WebfilterUrlEntryDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``WebfilterUrlEntry``."""

    url: str
    match_type: WebfilterUrlMatchTypeLiteral
    action: WebfilterUrlActionLiteral
    enabled: bool


class ZonePolicyRuleDict(TypedDict, total=False):
    """Typed dictionary schema for Rust IR ``ZonePolicyRule``."""

    name: str
    src_zones: list[str]
    dst_zones: list[str]
    src_prefixes: list[str]
    dst_prefixes: list[str]
    ip_protocols: list[dict[str, object]]
    dst_ports: list[PortRangeDict]
    applications: list[str]
    src_object_groups: list[str]
    dst_object_groups: list[str]
    internet_services: list[str]
    webfilter_profile: str
    negate_src_addresses: bool
    negate_dst_addresses: bool
    negate_services: bool
    action: AclActionLiteral
    enabled: bool
    stateful: bool
    log: bool
    match_ipv4_acls: list[str]
    match_ipv6_acls: list[str]
    match_all_selectors: bool


AclEntryDict: TypeAlias = AclLineDict
InterfaceMulticastDict: TypeAlias = InterfaceMulticastConfigDict
InterfaceSecurityDict: TypeAlias = InterfaceSecurityConfigDict
InterfaceServicesDict: TypeAlias = InterfaceServicesConfigDict
Layer3InterfaceDict: TypeAlias = Layer3InterfaceConfigDict
VlanConfigDict: TypeAlias = NeutralVlanDict
VrfConfigDict: TypeAlias = NeutralVrfDict

__all__ = (
    "AaaGroupMemberDict",
    "AaaGroupProtocolLiteral",
    "AaaLoginMethodListDict",
    "AaaManagementConfigDict",
    "AaaMethodListDict",
    "AaaServerGroupDict",
    "AccessServicesConfigDict",
    "AclActionLiteral",
    "AclEntryDict",
    "AclLineDict",
    "ApplicationGroupDict",
    "AsPathAccessListDict",
    "AsPathAccessListEntryDict",
    "BfdProfileDict",
    "BfdTimersDict",
    "BgpAggregateDict",
    "BgpAggregatorDict",
    "BgpConditionalAdvertisementDict",
    "BgpConditionalInjectionDict",
    "BgpDynamicPeerRangeDict",
    "BgpInterfaceNeighborDict",
    "BgpIpv6NeighborDict",
    "BgpIpv6UnicastConfigDict",
    "BgpMaximumPrefixDict",
    "BgpNeighborDict",
    "BgpOriginLiteral",
    "BgpPeerGroupDict",
    "BgpProcessDict",
    "BierSubDomainConfigDict",
    "BierUnderlayLiteral",
    "BitStringLengthLiteral",
    "BsrCandidateDict",
    "CommunityListDict",
    "CommunityListEntryDict",
    "ControlPlanePolicingConfigDict",
    "DeviceRoleLiteral",
    "DhcpHelperAddressDict",
    "DnsServerEntryDict",
    "EigrpInterfaceConfigDict",
    "EigrpKValuesDict",
    "EigrpNetworkDict",
    "EigrpProcessDict",
    "EigrpRedistributeEntryDict",
    "EigrpSeedMetricDict",
    "EvpnEsiConfigDict",
    "EvpnMulticastConfigDict",
    "EvpnType2RouteDict",
    "ExplicitPathDict",
    "ExplicitPathHopDict",
    "FhrpProtocolLiteral",
    "FilterInterfaceMatchDict",
    "FirewallSessionConfigDict",
    "FirstHopRedundancyGroupDict",
    "FlowExportProtocolLiteral",
    "FlowExporterConfigDict",
    "IgmpSnoopingVlanConfigDict",
    "IgmpSsmMapDict",
    "InterfaceBfdConfigDict",
    "InterfaceConfigDict",
    "InterfaceMulticastConfigDict",
    "InterfaceMulticastDict",
    "InterfaceProtocolsDict",
    "InterfaceSecurityConfigDict",
    "InterfaceSecurityDict",
    "InterfaceServicesConfigDict",
    "InterfaceServicesDict",
    "IpAccessListDict",
    "Ipv6AccessListDict",
    "Ipv6AclLineDict",
    "IrLabelModeLiteral",
    "IsisAddressFamilyLiteral",
    "IsisFlexAlgoDict",
    "IsisInterfaceConfigDict",
    "IsisL2ToL1LeakPolicyDict",
    "IsisLevelLiteral",
    "IsisMetricStyleLiteral",
    "IsisNetAddressDict",
    "IsisNetworkTypeLiteral",
    "IsisProcessDict",
    "IsisRedistributeProtocolLiteral",
    "IsisRedistributeRuleDict",
    "IsisSummaryAddressDict",
    "LabelBlockDict",
    "Layer3InterfaceConfigDict",
    "Layer3InterfaceDict",
    "LbAlgorithmLiteral",
    "LdpConfigDict",
    "LineAccessConfigDict",
    "LldpConfigDict",
    "LoadBalancerPoolDict",
    "LocalUserDict",
    "ManagementApiConfigDict",
    "ManagementApiKindLiteral",
    "ManagementConfigDict",
    "MbgpConfigDict",
    "MbgpNeighborDict",
    "MlagDomainDict",
    "MplsConfigDict",
    "MplsInterfaceConfigDict",
    "MplsMulticastConfigDict",
    "MsdpPeerDict",
    "MsdpVrfConfigDict",
    "MulticastActiveSourceDict",
    "MulticastConfigDict",
    "MulticastEcmpModeLiteral",
    "MulticastGroupJoinDict",
    "MvpnBgpConfigDict",
    "MvpnBgpNeighborDict",
    "MvpnSignalingModeLiteral",
    "MvpnVrfConfigDict",
    "NacPortControlLiteral",
    "NacUserRoleDict",
    "NatDirectionLiteral",
    "NatKindLiteral",
    "NatPoolDict",
    "NatRuleDict",
    "NetworkObjectGroupDict",
    "NeutralConfigDict",
    "NeutralVlanDict",
    "NeutralVrfDict",
    "NtpServerEntryDict",
    "ObservabilityConfigDict",
    "OspfAdvancedConfigDict",
    "OspfAreaDict",
    "OspfAreaRangeDict",
    "OspfAreaTypeLiteral",
    "OspfDefaultOriginateDict",
    "OspfExternalMetricTypeLiteral",
    "OspfNetworkDict",
    "OspfNetworkTypeLiteral",
    "OspfProcessDict",
    "OspfRedistributePolicyDict",
    "OspfVirtualLinkDict",
    "Ospfv3AddressFamilyLiteral",
    "Ospfv3InterfaceConfigDict",
    "Ospfv3ProcessDict",
    "OverlayTeConfigDict",
    "PbrEntryDict",
    "PbrNextHopDict",
    "PbrPolicyDict",
    "PimModeLiteral",
    "PkiConfigDict",
    "PkiTrustpointDict",
    "PolicyCatalogDict",
    "PoolMemberDict",
    "PortRangeDict",
    "PrefixListDict",
    "PrefixListEntryDict",
    "QosClassMapDict",
    "QosClassMatchClauseDict",
    "QosClassMatchModeLiteral",
    "QosPolicyClassDict",
    "QosPolicyMapDict",
    "RipProcessDict",
    "RouteExistenceConditionDict",
    "RouteMetricMatchDict",
    "RoutePolicyActionLiteral",
    "RoutePolicyDict",
    "RoutePolicyStatementDict",
    "RouteSourceProtocolLiteral",
    "RouterIdSelectionOrderLiteral",
    "RoutingConfigDict",
    "RpCandidateDict",
    "RpDiscoveryConfigDict",
    "RpfLookupModeLiteral",
    "RsvpP2mpTunnelDict",
    "RsvpPathOptionDict",
    "RsvpTeTunnelDict",
    "SPmsiPolicySpecDict",
    "SdWanOverlayConfigDict",
    "SdWanPathPolicyDict",
    "SdWanSlaClassDict",
    "SecurityConfigDict",
    "SecurityZoneDict",
    "ServiceConfigDict",
    "ServiceObjectEntryDict",
    "ServiceObjectGroupDict",
    "SnmpCommunityDict",
    "SnmpConfigDict",
    "SnmpTrapHostDict",
    "SnmpV3GroupDict",
    "SnmpV3SecurityLevelLiteral",
    "SnmpV3UserDict",
    "SnmpV3ViewDict",
    "SrAdjSidDict",
    "SrCandidatePathDict",
    "SrOdnTemplateDict",
    "SrPrefixSidDict",
    "SrReplicationBranchDict",
    "SrReplicationNodeDict",
    "SrTePolicyDict",
    "SrTreePolicyDict",
    "Srv6BehaviorLiteral",
    "Srv6BgpAllocModeLiteral",
    "Srv6CandidatePathDict",
    "Srv6ConfigDict",
    "Srv6LocatorDict",
    "Srv6OdnTemplateDict",
    "Srv6StaticSidDict",
    "Srv6TePolicyDict",
    "SshServiceConfigDict",
    "StaticArpEntryDict",
    "StaticMplsLspDict",
    "StaticMrouteDict",
    "StaticRouteDict",
    "StaticRpEntryDict",
    "StpConfigDict",
    "StpInterfaceConfigDict",
    "StpModeLiteral",
    "StructureIdDict",
    "StructureKindLiteral",
    "SwitchingConfigDict",
    "SwitchportConfigDict",
    "SwitchportModeLiteral",
    "SwitchportNacPolicyDict",
    "SyslogTargetDict",
    "SystemIdentityConfigDict",
    "SystemIdentityDict",
    "TcpFlagsDict",
    "TeMetricTypeLiteral",
    "TelemetryDestinationGroupDict",
    "TelemetrySensorGroupDict",
    "TelemetrySubscriptionDict",
    "TiLfaConfigDict",
    "TiLfaTiebreakerDict",
    "TiLfaTiebreakerKindLiteral",
    "TimeAndNamingConfigDict",
    "TlsSslProfileDict",
    "TrackObjectDict",
    "TransparentBridgeChainDict",
    "TtlMatchDict",
    "TunnelConfigDict",
    "TunnelModeLiteral",
    "UmhSelectionLiteral",
    "UrpfModeLiteral",
    "VirtualServerDict",
    "VlanConfigDict",
    "VlanDhcpSecurityGroupDict",
    "VlanExtensionsDict",
    "VrfConfigDict",
    "VrfLeakConfigDict",
    "VrfMulticastConfigDict",
    "VxlanVniConfigDict",
    "WebfilterProfileDict",
    "WebfilterUrlActionLiteral",
    "WebfilterUrlEntryDict",
    "WebfilterUrlMatchTypeLiteral",
    "ZonePolicyRuleDict",
)
