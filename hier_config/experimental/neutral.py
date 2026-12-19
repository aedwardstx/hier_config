"""Vendor-neutral configuration facade backed by ``hier_config_ir``.

Zero Pydantic dependencies: all validation happens natively in Rust via ``serde``
and static IDE/type-checker autocomplete is provided by stdlib ``TypedDict``s.
"""

from __future__ import annotations

from typing import Literal, TypedDict

from hier_config._hier_config_rust import (
    DeviceConfig,
    NeutralConfig,
    SemanticDiff,
    SemanticDiffEntry,
    UnmodeledResidualError,
)


class SystemIdentityDict(TypedDict, total=False):
    """Typed dictionary schema for ``NeutralConfig.system``."""

    hostname: str
    device_role: str
    ip_forwarding: bool


class VrfConfigDict(TypedDict, total=False):
    """Typed dictionary schema for an entry in ``NeutralConfig.vrfs``."""

    name: str
    description: str
    route_distinguisher: str
    import_route_targets: list[str]
    export_route_targets: list[str]
    max_ecmp_paths: int
    leak_policy: dict[str, object]


class SwitchportConfigDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['l2']``."""

    mode: Literal["access", "trunk", "routed"]
    access_vlan: int
    native_vlan: int
    allowed_vlans: list[int]
    vlan_rewrite: dict[str, object]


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
    static_arp_entries: list[dict[str, object]]


class InterfaceSecurityDict(TypedDict, total=False):
    """Typed dictionary schema for ``InterfaceConfigDict['security']``."""

    ingress_ipv4_acl: str
    egress_ipv4_acl: str
    ingress_ipv6_acl: str
    egress_ipv6_acl: str
    pbr_policy: str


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
    protocols: dict[str, object]
    tunnel: dict[str, object]


class NeutralConfigDict(TypedDict, total=False):
    """Top-level ``TypedDict`` schema for ``NeutralConfig.from_dict()``."""

    system: SystemIdentityDict
    vrfs: dict[str, VrfConfigDict]
    interfaces: dict[str, InterfaceConfigDict]
    routing: dict[str, object]
    policy: dict[str, object]
    switching: dict[str, object]
    security: dict[str, object]
    overlays: dict[str, object]
    services: dict[str, object]
    management: dict[str, object]
    custom: dict[str, object]


__all__ = (
    "DeviceConfig",
    "InterfaceConfigDict",
    "InterfaceSecurityDict",
    "Layer3InterfaceDict",
    "NeutralConfig",
    "NeutralConfigDict",
    "SemanticDiff",
    "SemanticDiffEntry",
    "SwitchportConfigDict",
    "SystemIdentityDict",
    "UnmodeledResidualError",
    "VrfConfigDict",
)
