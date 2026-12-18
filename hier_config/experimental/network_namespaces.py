"""Domain query namespaces (``routing``, ``security``, ``topology``, ``hygiene``) for :class:`Network`."""

from __future__ import annotations

import fnmatch
from typing import TYPE_CHECKING, cast

from hier_config.experimental.network_models import (
    BgpSessionRecord,
    Layer3LinkRecord,
    Packet,
    QueryResult,
    RouteRecord,
    ShadowedRuleRecord,
    StructureRecord,
    Traffic,
    Verdict,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from hier_config._hier_config_rust import (
        AnswerTable,
        Flow,
        LazySnapshot,
        NetworkSnapshot,
    )

    _NodeSelector = str | Sequence[str] | None


def as_str(value: object, default: str = "") -> str:
    """Safely extract a ``str`` cell value."""
    return value if isinstance(value, str) else default


def as_opt_str(value: object) -> str | None:
    """Safely extract an optional ``str`` cell value."""
    return value if isinstance(value, str) else None


def as_int(value: object, default: int = 0) -> int:
    """Safely extract an ``int`` cell value (excluding ``bool``)."""
    if isinstance(value, bool):
        return default
    return value if isinstance(value, int) else default


def as_opt_int(value: object) -> int | None:
    """Safely extract an optional ``int`` cell value (excluding ``bool``)."""
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def as_bool(value: object, *, default: bool = False) -> bool:
    """Safely extract a ``bool`` cell value."""
    return value if isinstance(value, bool) else default


def as_int_tuple(value: object) -> tuple[int, ...]:
    """Safely extract a tuple of ``int`` values from a list cell."""
    if not isinstance(value, list):
        return ()
    items = cast("list[object]", value)
    return tuple(
        item for item in items if isinstance(item, int) and not isinstance(item, bool)
    )


def resolve_nodes(lazy: LazySnapshot, selector: _NodeSelector) -> list[str] | None:
    """Expand a hostname, glob pattern, or sequence into matching device names."""
    if selector is None:
        return None
    patterns = [selector] if isinstance(selector, str) else list(selector)
    names = lazy.device_names
    matched: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        has_glob = any(ch in pat for ch in "*?[")
        candidates = fnmatch.filter(names, pat) if has_glob else [pat]
        for name in candidates:
            if name not in seen:
                seen.add(name)
                matched.append(name)
    return matched


def to_flow(packet: Packet | Flow) -> Flow:
    """Convert a :class:`Packet` or native :class:`Flow` into a :class:`Flow`."""
    return packet.to_flow() if isinstance(packet, Packet) else packet


def resolve_traffic_args(
    traffic: Traffic | None,
    src_ips: Sequence[str] | None,
    dst_ips: Sequence[str] | None,
    ip_protocols: Sequence[int] | None,
    dst_ports: Sequence[int] | None,
) -> tuple[list[str] | None, list[str] | None, list[int] | None, list[int] | None]:
    """Merge :class:`Traffic` fields with explicit keyword overrides."""
    resolved_src = (
        list(src_ips)
        if src_ips is not None
        else (list(traffic.src_ips) if traffic and traffic.src_ips else None)
    )
    resolved_dst = (
        list(dst_ips)
        if dst_ips is not None
        else (list(traffic.dst_ips) if traffic and traffic.dst_ips else None)
    )
    resolved_proto = (
        list(ip_protocols)
        if ip_protocols is not None
        else (list(traffic.ip_protocols) if traffic and traffic.ip_protocols else None)
    )
    resolved_dport = (
        list(dst_ports)
        if dst_ports is not None
        else (list(traffic.dst_ports) if traffic and traffic.dst_ports else None)
    )
    return resolved_src, resolved_dst, resolved_proto, resolved_dport


def _parse_structures(table: AnswerTable) -> QueryResult[StructureRecord]:
    records = tuple(
        StructureRecord(
            node=as_str(row.get("node")),
            structure_kind=as_str(row.get("structure_kind")),
            structure_name=as_str(row.get("structure_name")),
        )
        for row in table.rows()
    )
    return QueryResult(records, table=table)


class RoutingNamespace:
    """Routing analysis namespace (``net.routing``)."""

    def __init__(self, lazy: LazySnapshot) -> None:
        self._lazy = lazy

    def routes(
        self,
        nodes: _NodeSelector = None,
        *,
        vrf: str | Sequence[str] | None = None,
        prefix: str | None = None,
        protocol: str | Sequence[str] | None = None,
    ) -> QueryResult[RouteRecord]:
        """Return strongly-typed converged RIB routes with optional filters."""
        vrfs = (
            [vrf] if isinstance(vrf, str) else (list(vrf) if vrf is not None else None)
        )
        protocols = (
            [protocol]
            if isinstance(protocol, str)
            else (list(protocol) if protocol is not None else None)
        )
        table = self._lazy.routes(
            nodes=resolve_nodes(self._lazy, nodes),
            vrfs=vrfs,
            prefix=prefix,
            protocols=protocols,
        )
        records = tuple(
            RouteRecord(
                node=as_str(row.get("node")),
                vrf=as_str(row.get("vrf"), "default"),
                network=as_str(row.get("network")),
                protocol=as_str(row.get("protocol")),
                admin_distance=as_int(row.get("admin_distance")),
                metric=as_int(row.get("metric")),
                next_hop_type=as_str(row.get("next_hop_type")),
                next_hop_ip=as_opt_str(row.get("next_hop_ip")),
                next_hop_interface=as_opt_str(row.get("next_hop_interface")),
                next_vrf=as_opt_str(row.get("next_vrf")),
                tag=as_opt_int(row.get("tag")),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def bgp_sessions(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[BgpSessionRecord]:
        """Return strongly-typed BGP session compatibility records (Tier 1)."""
        table = self._lazy.bgp_session_compatibility(
            nodes=resolve_nodes(self._lazy, nodes),
        )
        records = tuple(
            BgpSessionRecord(
                node=as_str(row.get("node")),
                vrf=as_str(row.get("vrf"), "default"),
                local_as=as_opt_int(row.get("local_as")),
                local_ip=as_opt_str(row.get("local_ip")),
                remote_node=as_opt_str(row.get("remote_node")),
                remote_as=as_opt_int(row.get("remote_as")),
                remote_ip=as_opt_str(row.get("remote_ip")),
                session_type=as_str(row.get("session_type")),
                status=as_str(row.get("status")),
                reason=as_str(row.get("reason")),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def ospf_sessions(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return OSPF session compatibility table (Tier 1)."""
        return self._lazy.ospf_session_compatibility(
            nodes=resolve_nodes(self._lazy, nodes),
        )

    def loops(self) -> AnswerTable:
        """Detect forwarding loops across the network (Tier 3)."""
        return self._lazy.detect_loops()

    def isis_sessions(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Evaluate IS-IS session compatibility (Tier 1)."""
        return self._lazy.isis_session_compatibility(
            nodes=resolve_nodes(self._lazy, nodes),
        )

    def isis_edges(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return established IS-IS neighbor adjacencies (Tier 1)."""
        return self._lazy.isis_edges(nodes=resolve_nodes(self._lazy, nodes))

    def isis_process_config(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return IS-IS process configuration including SR-MPLS, SRGB, and TI-LFA."""
        return self._lazy.isis_process_config(nodes=resolve_nodes(self._lazy, nodes))

    def mpls_lfib(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID)."""
        return self._lazy.mpls_lfib(nodes=resolve_nodes(self._lazy, nodes))

    def ti_lfa_backups(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return RFC 9855 TI-LFA backup paths and loop-freedom verification."""
        return self._lazy.ti_lfa_backups(nodes=resolve_nodes(self._lazy, nodes))

    def mpls_te_tunnels(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels."""
        return self._lazy.mpls_te_tunnels(nodes=resolve_nodes(self._lazy, nodes))

    def srv6_locators(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return configured SRv6 locators across devices."""
        return self._lazy.srv6_locators(nodes=resolve_nodes(self._lazy, nodes))

    def srv6_sid_table(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return converged SRv6 Local SID Table (MySID) entries."""
        return self._lazy.srv6_sid_table(nodes=resolve_nodes(self._lazy, nodes))

    def srv6_te_policies(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return resolved SRv6 SR-TE policies and compressed uSID carriers."""
        return self._lazy.srv6_te_policies(nodes=resolve_nodes(self._lazy, nodes))

    def srv6_ti_lfa_backups(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return RFC 9855 SRv6 TI-LFA backups and loop-freedom verification."""
        return self._lazy.srv6_ti_lfa_backups(nodes=resolve_nodes(self._lazy, nodes))

    def evpn_rib(self, *, node: str | None = None) -> AnswerTable:
        """Return converged EVPN RIB routes (Tier 3)."""
        return self._lazy.evpn_rib(node=node)

    def bgp_rib(
        self,
        *,
        node: str | None = None,
        vrf: str | None = None,
    ) -> AnswerTable:
        """Return converged BGP Loc-RIB routes (Tier 3)."""
        return self._lazy.bgp_rib(node=node, vrf=vrf)

    def eigrp_edges(self) -> AnswerTable:
        """Return established EIGRP neighbor adjacencies (Tier 3)."""
        return self._lazy.eigrp_edges()

    def prefix_tracer(self, prefix: str) -> AnswerTable:
        """Trace routing installation and BGP propagation for ``prefix`` (Tier 3)."""
        return self._lazy.prefix_tracer(prefix)

    def compare_route_policies(
        self,
        node: str,
        policy_a: str,
        policy_b: str,
    ) -> AnswerTable:
        """Symbolically compare two BGP route policies on ``node`` (Tier 0)."""
        return self._lazy.compare_route_policies(node, policy_a, policy_b)


class SecurityNamespace:
    """Security analysis namespace (``net.security``)."""

    def __init__(self, lazy: LazySnapshot) -> None:
        self._lazy = lazy

    def shadowed_rules(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[ShadowedRuleRecord]:
        """Return strongly-typed shadowed / unreachable ACL lines (Tier 0)."""
        table = self._lazy.filter_line_reachability(
            nodes=resolve_nodes(self._lazy, nodes),
        )
        records = tuple(
            ShadowedRuleRecord(
                node=as_str(row.get("node")),
                filter_name=as_str(row.get("filter_name")),
                address_family=as_str(row.get("address_family")),
                unreachable_line_index=as_int(row.get("unreachable_line_index")),
                blocking_lines=as_int_tuple(row.get("blocking_lines")),
                independently_unmatchable=as_bool(
                    row.get("independently_unmatchable"),
                ),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def test_filter(
        self,
        packet: Packet | Flow,
        *,
        nodes: _NodeSelector = None,
        filter_name: str | None = None,
    ) -> AnswerTable:
        """Test configured filters against a concrete :class:`Packet` or :class:`Flow` (Tier 0)."""
        return self._lazy.test_filters(
            to_flow(packet),
            nodes=resolve_nodes(self._lazy, nodes),
            filter_name=filter_name,
        )

    def search_filters(
        self,
        traffic: Traffic | None = None,
        *,
        action: str = "permit",
        nodes: _NodeSelector = None,
        filter_name: str | None = None,
    ) -> AnswerTable:
        """Symbolically search filters for headers matching ``action`` (Tier 0)."""
        src_ips, dst_ips, ip_protocols, dst_ports = resolve_traffic_args(
            traffic,
            None,
            None,
            None,
            None,
        )
        src_ports = list(traffic.src_ports) if traffic and traffic.src_ports else None
        return self._lazy.search_filters(
            action,
            nodes=resolve_nodes(self._lazy, nodes),
            filter_name=filter_name,
            src_ips=src_ips,
            dst_ips=dst_ips,
            ip_protocols=ip_protocols,
            src_ports=src_ports,
            dst_ports=dst_ports,
        )

    def nat_rules(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return configured NAT rules (Tier 0)."""
        return self._lazy.nat_rules(nodes=resolve_nodes(self._lazy, nodes))

    def zone_policies(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return modeled security-zone firewall policies (Tier 0)."""
        return self._lazy.zone_policies(nodes=resolve_nodes(self._lazy, nodes))

    def compare_filters(
        self,
        node: str,
        filter_a: str,
        filter_b: str,
    ) -> AnswerTable:
        """Compare two IPv4 ACLs on ``node`` via symbolic BDD equivalence (Tier 0)."""
        return self._lazy.compare_filters(node, filter_a, filter_b)


class TopologyNamespace:
    """Topology analysis namespace (``net.topology``)."""

    def __init__(
        self,
        lazy: LazySnapshot,
        preload_fn: Callable[[], NetworkSnapshot],
        invalidate_fn: Callable[[], None],
    ) -> None:
        self._lazy = lazy
        self._preload = preload_fn
        self._invalidate = invalidate_fn

    def add_layer1_edge(
        self,
        node1: str,
        interface1: str,
        node2: str,
        interface2: str,
        *,
        bidirectional: bool = True,
    ) -> None:
        """Attach an explicit Layer 1 physical link for Tier 1/2/3 queries."""
        self._lazy.add_layer1_edge(
            node1,
            interface1,
            node2,
            interface2,
            bidirectional=bidirectional,
        )
        self._invalidate()

    def apply_facts_json(self, json_str: str) -> None:
        """Attach an ``OperationalFactBundle`` JSON document for Tier 1/2/3 queries."""
        self._lazy.apply_fact_bundle_json(json_str)
        self._invalidate()

    def layer3_links(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[Layer3LinkRecord]:
        """Return strongly-typed synthesized Layer 3 adjacencies (Tier 1)."""
        table = self._lazy.layer3_edges(nodes=resolve_nodes(self._lazy, nodes))
        records = tuple(
            Layer3LinkRecord(
                node1=as_str(row.get("node1")),
                interface1=as_str(row.get("interface1")),
                ip1=as_str(row.get("ip1")),
                node2=as_str(row.get("node2")),
                interface2=as_str(row.get("interface2")),
                ip2=as_str(row.get("ip2")),
                prefix=as_str(row.get("prefix")),
                vrf=as_str(row.get("vrf"), "default"),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def interfaces(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return interface properties (Tier 0)."""
        return self._lazy.interface_properties(nodes=resolve_nodes(self._lazy, nodes))

    def stp(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return Spanning Tree Protocol topology (Tier 1)."""
        return self._lazy.stp_topology(nodes=resolve_nodes(self._lazy, nodes))

    def site_symmetry(self, *, site_delimiter: str = "-") -> AnswerTable:
        """Cluster isomorphic sites and flag structural snowflakes (Tier 3)."""
        return self._preload().site_symmetry(site_delimiter=site_delimiter)

    def resiliency(self) -> AnswerTable:
        """Run zero-config resiliency scanning across the fleet (Tier 3)."""
        return self._preload().find_resiliency_issues()

    def ip_owners(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return active IP-to-interface ownership (Tier 1)."""
        return self._lazy.ip_owners(nodes=resolve_nodes(self._lazy, nodes))

    def mlag(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return MLAG/vPC domain properties (Tier 1)."""
        return self._lazy.mlag_properties(nodes=resolve_nodes(self._lazy, nodes))

    def vrrp_hsrp(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return VRRP/HSRP group configuration and election state (Tier 1)."""
        return self._lazy.vrrp_hsrp_properties(nodes=resolve_nodes(self._lazy, nodes))

    def vxlan_edges(self) -> AnswerTable:
        """Return directed VXLAN overlay edges (Tier 3)."""
        return self._lazy.vxlan_edges()

    def ipsec_edges(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return directed IPsec tunnel overlay edges (Tier 1)."""
        return self._lazy.ipsec_edges(nodes=resolve_nodes(self._lazy, nodes))

    def virtual_servers(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return configured load-balancer virtual servers (Tier 0)."""
        return self._lazy.virtual_servers(nodes=resolve_nodes(self._lazy, nodes))

    def sdwan_paths(self) -> AnswerTable:
        """Return active SD-WAN overlay paths (Tier 3)."""
        return self._lazy.sdwan_paths()


class HygieneNamespace:
    """Config hygiene namespace (``net.hygiene``)."""

    def __init__(self, lazy: LazySnapshot) -> None:
        self._lazy = lazy

    def unused_structures(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed unused named structures (Tier 0)."""
        return _parse_structures(
            self._lazy.unused_structures(nodes=resolve_nodes(self._lazy, nodes)),
        )

    def undefined_references(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed undefined structure references (Tier 0)."""
        return _parse_structures(
            self._lazy.undefined_references(nodes=resolve_nodes(self._lazy, nodes)),
        )

    def defined_structures(
        self,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed defined named structures (Tier 0)."""
        return _parse_structures(
            self._lazy.defined_structures(nodes=resolve_nodes(self._lazy, nodes)),
        )

    def unknowns(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return the Unknowns Ledger of unmodeled residual commands (Tier 0)."""
        return self._lazy.unknowns_ledger(nodes=resolve_nodes(self._lazy, nodes))

    def unknowns_verdict(self, nodes: _NodeSelector = None) -> Verdict:
        """Return the epistemic :class:`Verdict`."""
        return Verdict.parse(
            self._lazy.unknowns_verdict(nodes=resolve_nodes(self._lazy, nodes)),
        )

    def node_properties(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Return per-node configuration properties (Tier 0)."""
        return self._lazy.node_properties(nodes=resolve_nodes(self._lazy, nodes))

    def outliers(self) -> AnswerTable:
        """Detect devices deviating from fleet configuration majority (Tier 3)."""
        return self._lazy.outliers()

    def management_posture(
        self,
        nodes: _NodeSelector = None,
        *,
        failures_only: bool = False,
    ) -> AnswerTable:
        """Evaluate Ring 1b management-plane security & operational posture (Tier 0)."""
        return self._lazy.management_posture(
            nodes=resolve_nodes(self._lazy, nodes),
            failures_only=failures_only,
        )

    def telemetry_and_flow(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Inventory APIs, flow exporters, streaming telemetry, and agents (Tier 0)."""
        return self._lazy.telemetry_and_flow(nodes=resolve_nodes(self._lazy, nodes))

    def vendor_extensions(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Inventory Ring 2 vendor extensions and portability dispositions (Tier 0)."""
        return self._lazy.vendor_extensions(nodes=resolve_nodes(self._lazy, nodes))


class MulticastNamespace:
    """IP, BGP (NG-MVPN / EVPN SMET), and MPLS (mLDP / P2MP-TE / BIER) multicast namespace (``net.multicast``)."""

    def __init__(self, lazy: LazySnapshot) -> None:
        self._lazy = lazy

    def tree(
        self,
        start_node: str,
        source: str,
        group: str,
        *,
        vrf: str | None = None,
        phase: str | None = None,
    ) -> AnswerTable:
        """Trace a 1-to-N multicast replication tree for ``(source, group)``."""
        return self._lazy.multicast_tree(
            start_node, source, group, vrf=vrf, phase=phase
        )

    def rpf_audit(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Audit multicast RPF failures, PIM blackholes, and BIER anomalies."""
        return self._lazy.multicast_rpf_audit(nodes=resolve_nodes(self._lazy, nodes))

    def rp_status(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Audit elected RP mappings, conflicts, and MSDP SA counts."""
        return self._lazy.multicast_rp_status(nodes=resolve_nodes(self._lazy, nodes))

    def mvpn_pmsi_status(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Audit BGP NG-MVPN PMSI tunnel bindings and leaf PEs."""
        return self._lazy.mvpn_pmsi_status(nodes=resolve_nodes(self._lazy, nodes))

    def evpn_smet(self, nodes: _NodeSelector = None) -> AnswerTable:
        """Compare EVPN Type-3 IMET flood VTEPs against Type-6 SMET VTEPs."""
        return self._lazy.evpn_multicast_smet(nodes=resolve_nodes(self._lazy, nodes))
