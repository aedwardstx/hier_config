"""Vendor-neutral configuration facade backed by ``hier_config_ir``.

Zero Pydantic dependencies: all validation happens natively in Rust via ``serde``
and static IDE/type-checker autocomplete is provided by stdlib ``TypedDict``s
covering all 10 Ring 1 domains. Domain properties on ``NeutralConfig`` return
O(1) ``Arc``-backed frozen lazy views without ``serde_json`` serialization.
"""

from __future__ import annotations

from typing import Literal, TypedDict

from hier_config._hier_config_rust import (
    BgpProcessView,
    DeviceConfig,
    InterfacesView,
    InterfaceView,
    NeutralConfig,
    OspfProcessView,
    RoutingView,
    SemanticDiff,
    SemanticDiffEntry,
    SystemView,
    UnmodeledResidualError,
    VrfsView,
    VrfView,
)


class SystemIdentityDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.system``."""

    hostname: str
    device_role: str
    ip_forwarding: bool


class VrfLeakConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``VrfConfigDict['leak_policy']``."""

    vrf: str
    import_route_targets: list[str]
    export_route_targets: list[str]
    import_route_map: str
    export_route_map: str


class VrfConfigDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``NeutralConfig.vrfs``."""

    name: str
    description: str
    route_distinguisher: str
    import_route_targets: list[str]
    export_route_targets: list[str]
    max_ecmp_paths: int
    ipv4_routing: bool
    ipv6_routing: bool
    leak_policy: VrfLeakConfigDict


class SwitchportConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['l2']``."""

    mode: Literal["access", "trunk", "routed"]
    access_vlan: int
    native_vlan: int
    allowed_vlans: list[int]
    vlan_rewrite: dict[str, object]


class StaticArpEntryDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``Layer3InterfaceDict['static_arp_entries']``."""

    ip: str
    mac: str
    l2_interface: str


class Layer3InterfaceDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['l3']``."""

    vrf: str
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]
    unnumbered_donor: str
    ipv4_forwarding_enabled: bool
    urpf_mode: Literal["disabled", "strict", "loose"]
    urpf_allow_default: bool
    local_proxy_arp: bool
    static_arp_entries: list[StaticArpEntryDict]


class InterfaceSecurityDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['security']``."""

    ingress_ipv4_acl: str
    egress_ipv4_acl: str
    ingress_ipv6_acl: str
    egress_ipv6_acl: str
    pbr_policy: str


class FirstHopRedundancyGroupDict(TypedDict, total=False):
    """Typed dictionary schema for an FHRP group (VRRP, HSRP, Active-Gateway)."""

    protocol: Literal["vrrp", "hsrp", "active_gateway"]
    group_id: int
    virtual_ip: str
    virtual_mac: str
    priority: int
    preempt: bool
    auth: str


class InterfaceProtocolsDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['protocols']``."""

    isis: dict[str, object]
    eigrp: dict[str, object]
    ospfv3: dict[str, object]
    mpls: dict[str, object]
    bfd: dict[str, object]
    fhrp_groups: list[FirstHopRedundancyGroupDict]
    stp: dict[str, object]
    nac_policy: dict[str, object]
    evpn_esi: dict[str, object]
    snmp_trap_link_status: bool


class TunnelConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['tunnel']``."""

    source_ip: str
    destination_ip: str
    tunnel_key: int
    ipsec_profile: str
    pre_shared_key: str


class DhcpHelperAddressDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``InterfaceServicesDict['dhcp_helpers']``."""

    address: str
    source_interface: str
    vrf: str


class InterfaceServicesDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['services']``."""

    dhcp_helpers: list[DhcpHelperAddressDict]
    voice_vlan: int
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


class InterfaceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``NeutralConfig.interfaces``."""

    name: str
    description: str
    enabled: bool
    mtu: int
    bandwidth_kbps: int
    bundle_id: str
    l2: SwitchportConfigDict
    l3: Layer3InterfaceDict
    security: InterfaceSecurityDict
    protocols: InterfaceProtocolsDict
    tunnel: TunnelConfigDict
    services: InterfaceServicesDict


class BgpNeighborDict(TypedDict, total=False):
    """Typed dictionary schema for a BGP neighbor in ``BgpProcessDict['neighbors']``."""

    peer_ip: str
    remote_as: int
    description: str
    peer_group: str
    update_source: str
    ebgp_multihop: int
    shutdown: bool
    route_policy_in: str
    route_policy_out: str
    next_hop_self: bool
    route_reflector_client: bool
    send_community: bool
    send_extended_community: bool
    default_originate: bool
    weight: int


class BgpProcessDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``RoutingConfigDict['bgp_processes']``."""

    local_as: int
    vrf: str
    router_id: str
    multipath_relax: bool
    maximum_paths: int
    neighbors: dict[str, BgpNeighborDict]
    networks: list[str]
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_ospf: bool


class OspfAreaDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``OspfProcessDict['areas']``."""

    id: int
    stub: bool
    nssa: bool


class OspfProcessDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``RoutingConfigDict['ospf_processes']``."""

    process_id: str
    vrf: str
    router_id: str
    reference_bandwidth_mbps: int
    areas: dict[str, OspfAreaDict]
    interface_areas: dict[str, int]
    interface_costs: dict[str, int]
    passive_interfaces: list[str]
    passive_default: bool
    redistribute_connected: bool
    redistribute_static: bool
    redistribute_bgp: bool


class StaticRouteDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``RoutingConfigDict['static_routes']``."""

    vrf: str
    prefix: str
    next_hop: dict[str, object]
    admin_distance: int
    tag: int
    track: int
    description: str


class InterfaceMulticastDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``MulticastConfigDict['interfaces']``."""

    pim_mode: Literal["sparse", "dense", "sparse_dense", "bidir", "ssm"]
    pim_v6_mode: Literal["sparse", "dense", "sparse_dense", "bidir", "ssm"]
    pim_local_interface: str
    igmp_enabled: bool
    dr_priority: int
    bfd_enabled: bool


class MulticastConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``RoutingConfigDict['multicast']``."""

    vrfs: dict[str, dict[str, object]]
    interfaces: dict[str, InterfaceMulticastDict]
    igmp_snooping_vlans: dict[str, dict[str, object]]


class RoutingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.routing``."""

    static_routes: list[StaticRouteDict]
    bgp_processes: list[BgpProcessDict]
    ospf_processes: list[OspfProcessDict]
    ospfv3_processes: list[dict[str, object]]
    isis_processes: list[dict[str, object]]
    eigrp_processes: list[dict[str, object]]
    rip_processes: list[dict[str, object]]
    bfd_profiles: dict[str, dict[str, object]]
    track_objects: dict[str, dict[str, object]]
    multicast: MulticastConfigDict


class PrefixListEntryDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``PrefixListDict['entries']``."""

    sequence: int
    action: Literal["permit", "deny"]
    prefix: str
    ge: int
    le: int


class PrefixListDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``PolicyCatalogDict['prefix_lists']``."""

    name: str
    entries: list[PrefixListEntryDict]


class RoutePolicyStatementDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``RoutePolicyDict['statements']``."""

    sequence: int
    name: str
    action: Literal["permit", "deny"]
    match_prefix_lists: list[str]
    set_local_preference: int
    set_med: int


class RoutePolicyDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``PolicyCatalogDict['route_policies']``."""

    name: str
    statements: list[RoutePolicyStatementDict]


class PolicyCatalogDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.policy``."""

    prefix_lists: dict[str, PrefixListDict]
    community_lists: dict[str, dict[str, object]]
    as_path_lists: dict[str, dict[str, object]]
    route_policies: dict[str, RoutePolicyDict]
    route_conditions: dict[str, dict[str, object]]


class VlanConfigDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``SwitchingConfigDict['vlans']``."""

    id: int
    name: str
    active: bool


class SwitchingConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.switching``."""

    vlans: dict[str, VlanConfigDict]
    stp: dict[str, object]
    mlag: dict[str, object]
    transparent_bridges: list[dict[str, object]]


class AclEntryDict(TypedDict, total=False):
    """Typed dictionary schema for an IPv4 or IPv6 ACL entry."""

    name: str
    sequence: int
    action: Literal["permit", "deny"]
    protocol: str
    src_prefix: str
    dst_prefix: str
    log: bool


class IpAccessListDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``SecurityConfigDict['ipv4_acls'|'ipv6_acls']``."""

    name: str
    lines: list[AclEntryDict]


class SecurityConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.security``."""

    ipv4_acls: dict[str, IpAccessListDict]
    ipv6_acls: dict[str, IpAccessListDict]
    network_object_groups: dict[str, dict[str, object]]
    service_object_groups: dict[str, dict[str, object]]
    nat_pools: dict[str, dict[str, object]]
    nat_rules: list[dict[str, object]]
    security_zones: dict[str, dict[str, object]]
    application_groups: dict[str, dict[str, object]]
    zone_policies: list[dict[str, object]]
    webfilter_profiles: dict[str, dict[str, object]]
    firewall_sessions: dict[str, object]


class OverlayTeConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.overlays``."""

    vxlan_vnis: dict[str, dict[str, object]]
    local_evpn_type2_routes: list[dict[str, object]]
    mpls: dict[str, object]
    srv6: dict[str, object]
    sdwan_overlay: dict[str, object]
    pbr_policies: dict[str, dict[str, object]]


class ServiceConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.services``."""

    lb_pools: dict[str, dict[str, object]]
    virtual_servers: dict[str, dict[str, object]]
    qos_class_maps: dict[str, dict[str, object]]
    nac_global_enabled: bool
    nac_user_roles: dict[str, dict[str, object]]


class ManagementConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.management``."""

    identity: dict[str, object]
    time_and_naming: dict[str, object]
    aaa: dict[str, object]
    access: dict[str, object]
    observability: dict[str, object]
    copp: dict[str, object]


class NeutralConfigDict(TypedDict, total=False):
    """Top-level ``TypedDict`` schema for ``NeutralConfig.from_dict()``."""

    system: SystemIdentityDict
    vrfs: dict[str, VrfConfigDict]
    interfaces: dict[str, InterfaceConfigDict]
    routing: RoutingConfigDict
    policy: PolicyCatalogDict
    switching: SwitchingConfigDict
    security: SecurityConfigDict
    overlays: OverlayTeConfigDict
    services: ServiceConfigDict
    management: ManagementConfigDict
    custom: dict[str, object]


__all__ = (
    "AclEntryDict",
    "BgpNeighborDict",
    "BgpProcessDict",
    "BgpProcessView",
    "DeviceConfig",
    "DhcpHelperAddressDict",
    "FirstHopRedundancyGroupDict",
    "InterfaceConfigDict",
    "InterfaceMulticastDict",
    "InterfaceProtocolsDict",
    "InterfaceSecurityDict",
    "InterfaceServicesDict",
    "InterfaceView",
    "InterfacesView",
    "IpAccessListDict",
    "Layer3InterfaceDict",
    "ManagementConfigDict",
    "MulticastConfigDict",
    "NeutralConfig",
    "NeutralConfigDict",
    "OspfAreaDict",
    "OspfProcessDict",
    "OspfProcessView",
    "OverlayTeConfigDict",
    "PolicyCatalogDict",
    "PrefixListDict",
    "PrefixListEntryDict",
    "RoutePolicyDict",
    "RoutePolicyStatementDict",
    "RoutingConfigDict",
    "RoutingView",
    "SecurityConfigDict",
    "SemanticDiff",
    "SemanticDiffEntry",
    "ServiceConfigDict",
    "StaticArpEntryDict",
    "StaticRouteDict",
    "SwitchingConfigDict",
    "SwitchportConfigDict",
    "SystemIdentityDict",
    "SystemView",
    "TunnelConfigDict",
    "UnmodeledResidualError",
    "VlanConfigDict",
    "VrfConfigDict",
    "VrfLeakConfigDict",
    "VrfView",
    "VrfsView",
)
