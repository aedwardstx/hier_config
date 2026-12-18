"""Ergonomic, developer-focused Python API for ``hier_config`` network verification.

Provides a single unified :class:`Network` entrypoint (lazy by default, with
optional :meth:`Network.preload`), human-friendly :class:`Packet` (concrete) and
:class:`Traffic` (symbolic) builders, per-device :class:`DeviceHandle` indexing
(``net["fw-01"]``), four cohesive domain namespaces (``net.routing``,
``net.security``, ``net.topology``, ``net.hygiene``), strongly-typed
:class:`QueryResult` collections, and true Copy-on-Write candidate staging via
:meth:`Network.stage` and :meth:`Network.stage_cli` (:class:`StagedNetwork`).
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import TYPE_CHECKING, cast

from hier_config._hier_config_rust import (
    AnswerTable,
    AuditReport,
    Flow,
    HConfig,
    LazySnapshot,
    NetworkAuditSuite,
    NetworkSnapshot,
    NeutralConfig,
    WorkflowRemediation,
)
from hier_config.experimental.network_models import (
    BgpSessionRecord,
    HydrationStats,
    Layer3LinkRecord,
    Packet,
    PolicyPathResult,
    QueryResult,
    ReachabilityDiff,
    RouteRecord,
    ShadowedRuleRecord,
    StructureRecord,
    TraceResult,
    Traffic,
)
from hier_config.models import Platform

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from hier_config.platforms.view_base import HConfigViewBase

    _NodeSelector = str | Sequence[str] | None


def _as_str(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _as_opt_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    return value if isinstance(value, int) else default


def _as_opt_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _as_bool(value: object, *, default: bool = False) -> bool:
    return value if isinstance(value, bool) else default


def _as_int_tuple(value: object) -> tuple[int, ...]:
    if not isinstance(value, list):
        return ()
    items = cast("list[object]", value)
    return tuple(
        item for item in items if isinstance(item, int) and not isinstance(item, bool)
    )


def _resolve_nodes(lazy: LazySnapshot, selector: _NodeSelector) -> list[str] | None:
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


def _parse_structures(table: AnswerTable) -> QueryResult[StructureRecord]:
    records = tuple(
        StructureRecord(
            node=_as_str(row.get("node")),
            structure_kind=_as_str(row.get("structure_kind")),
            structure_name=_as_str(row.get("structure_name")),
        )
        for row in table.rows()
    )
    return QueryResult(records, table=table)


def _to_flow(packet: Packet | Flow) -> Flow:
    return packet.to_flow() if isinstance(packet, Packet) else packet


def _resolve_traffic_args(
    traffic: Traffic | None,
    src_ips: Sequence[str] | None,
    dst_ips: Sequence[str] | None,
    ip_protocols: Sequence[int] | None,
    dst_ports: Sequence[int] | None,
) -> tuple[list[str] | None, list[str] | None, list[int] | None, list[int] | None]:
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


class DeviceHandle:
    """Lazy per-device handle bridging fleet analysis and single-device ``HConfig``."""

    def __init__(self, network: Network, name: str) -> None:
        self._net = network
        self._name = name

    @property
    def name(self) -> str:
        """Registered hostname for this device."""
        return self._name

    @property
    def is_hydrated(self) -> bool:
        """Whether this device has already been parsed into the network cache."""
        return self._net.lazy_handle.is_hydrated(self._name)

    @property
    def hconfig(self) -> HConfig:
        """Lazily parsed single-device :class:`HConfig` (reads only this device)."""
        platform, text = self._net.lazy_handle.read_device_source(self._name)
        return HConfig.from_text(platform, text)

    @property
    def view(self) -> HConfigViewBase:
        """Lazily constructed vendor :class:`HConfigViewBase` for this device."""
        cfg = self.hconfig
        view_cls = cfg.driver.view_class
        if view_cls is None:
            msg = f"platform {cfg.driver.platform} does not define a view_class"
            raise TypeError(msg)
        return view_cls(cfg)

    @property
    def model(self) -> NeutralConfig:
        """Lazily lowered vendor-neutral :class:`NeutralConfig` for this device."""
        return NeutralConfig.from_hconfig(self.hconfig)

    def unknowns(self) -> AnswerTable:
        """Return the Tier 0 Unknowns Ledger for this device."""
        return self._net.lazy_handle.unknowns_ledger(nodes=[self._name])

    def unknowns_verdict(self) -> str:
        """Return the Tier 0 epistemic verdict (``proven``/``conditional``/``unverifiable``)."""
        return self._net.lazy_handle.unknowns_verdict(nodes=[self._name])

    def lpm(self, ip: str, *, vrf: str | None = None) -> AnswerTable:
        """Perform longest-prefix-match lookup for ``ip`` on this device."""
        return self._net.lazy_handle.lpm_routes(ip, node=self._name, vrf=vrf)


class RoutingNamespace:
    """Routing analysis namespace (``net.routing``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def routes(self, *, nodes: _NodeSelector = None) -> QueryResult[RouteRecord]:
        """Return strongly-typed converged RIB routes."""
        table = self.routes_table(nodes=nodes)
        records = tuple(
            RouteRecord(
                node=_as_str(row.get("node")),
                vrf=_as_str(row.get("vrf"), "default"),
                network=_as_str(row.get("network")),
                protocol=_as_str(row.get("protocol")),
                admin_distance=_as_int(row.get("admin_distance")),
                metric=_as_int(row.get("metric")),
                next_hop_type=_as_str(row.get("next_hop_type")),
                next_hop_ip=_as_opt_str(row.get("next_hop_ip")),
                next_hop_interface=_as_opt_str(row.get("next_hop_interface")),
                next_vrf=_as_opt_str(row.get("next_vrf")),
                tag=_as_opt_int(row.get("tag")),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def routes_table(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return raw :class:`AnswerTable` of converged RIB routes."""
        return self._net.lazy_handle.routes(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def bgp_sessions(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[BgpSessionRecord]:
        """Return strongly-typed BGP session compatibility records (Tier 1)."""
        table = self._net.lazy_handle.bgp_session_compatibility(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )
        records = tuple(
            BgpSessionRecord(
                node=_as_str(row.get("node")),
                vrf=_as_str(row.get("vrf"), "default"),
                local_as=_as_opt_int(row.get("local_as")),
                local_ip=_as_opt_str(row.get("local_ip")),
                remote_node=_as_opt_str(row.get("remote_node")),
                remote_as=_as_opt_int(row.get("remote_as")),
                remote_ip=_as_opt_str(row.get("remote_ip")),
                session_type=_as_str(row.get("session_type")),
                status=_as_str(row.get("status")),
                reason=_as_str(row.get("reason")),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def ospf_sessions(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return OSPF session compatibility table (Tier 1)."""
        return self._net.lazy_handle.ospf_session_compatibility(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def loops(self) -> AnswerTable:
        """Detect forwarding loops across the network (Tier 3)."""
        return self._net.lazy_handle.detect_loops()

    def isis_sessions(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Evaluate IS-IS session compatibility (Tier 1)."""
        return self._net.lazy_handle.isis_session_compatibility(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def isis_edges(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return established IS-IS neighbor adjacencies (Tier 1)."""
        return self._net.lazy_handle.isis_edges(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def evpn_rib(self, *, node: str | None = None) -> AnswerTable:
        """Return converged EVPN RIB routes (Tier 3)."""
        return self._net.lazy_handle.evpn_rib(node=node)

    def bgp_rib(
        self,
        *,
        node: str | None = None,
        vrf: str | None = None,
    ) -> AnswerTable:
        """Return converged BGP Loc-RIB routes (Tier 3)."""
        return self._net.lazy_handle.bgp_rib(node=node, vrf=vrf)

    def eigrp_edges(self) -> AnswerTable:
        """Return established EIGRP neighbor adjacencies (Tier 3)."""
        return self._net.lazy_handle.eigrp_edges()

    def prefix_tracer(self, prefix: str) -> AnswerTable:
        """Trace routing installation and BGP propagation for ``prefix`` (Tier 3)."""
        return self._net.lazy_handle.prefix_tracer(prefix)

    def compare_route_policies(
        self,
        node: str,
        policy_a: str,
        policy_b: str,
    ) -> AnswerTable:
        """Symbolically compare two BGP route policies on ``node`` (Tier 0)."""
        return self._net.lazy_handle.compare_route_policies(node, policy_a, policy_b)


class SecurityNamespace:
    """Security analysis namespace (``net.security``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def shadowed_rules(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[ShadowedRuleRecord]:
        """Return strongly-typed shadowed / unreachable ACL lines (Tier 0)."""
        table = self._net.lazy_handle.filter_line_reachability(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )
        records = tuple(
            ShadowedRuleRecord(
                node=_as_str(row.get("node")),
                filter_name=_as_str(row.get("filter_name")),
                address_family=_as_str(row.get("address_family")),
                unreachable_line_index=_as_int(row.get("unreachable_line_index")),
                blocking_lines=_as_int_tuple(row.get("blocking_lines")),
                independently_unmatchable=_as_bool(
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
        return self._net.lazy_handle.test_filters(
            _to_flow(packet),
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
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
        src_ips, dst_ips, ip_protocols, dst_ports = _resolve_traffic_args(
            traffic,
            None,
            None,
            None,
            None,
        )
        src_ports = list(traffic.src_ports) if traffic and traffic.src_ports else None
        return self._net.lazy_handle.search_filters(
            action,
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
            filter_name=filter_name,
            src_ips=src_ips,
            dst_ips=dst_ips,
            ip_protocols=ip_protocols,
            src_ports=src_ports,
            dst_ports=dst_ports,
        )

    def nat_rules(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return configured NAT rules (Tier 0)."""
        return self._net.lazy_handle.nat_rules(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def zone_policies(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return modeled security-zone firewall policies (Tier 0)."""
        return self._net.lazy_handle.zone_policies(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def compare_filters(
        self,
        node: str,
        filter_a: str,
        filter_b: str,
    ) -> AnswerTable:
        """Compare two IPv4 ACLs on ``node`` via symbolic BDD equivalence (Tier 0)."""
        return self._net.lazy_handle.compare_filters(node, filter_a, filter_b)


class TopologyNamespace:
    """Topology analysis namespace (``net.topology``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def layer3_links(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[Layer3LinkRecord]:
        """Return strongly-typed synthesized Layer 3 adjacencies (Tier 1)."""
        table = self._net.lazy_handle.layer3_edges(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )
        records = tuple(
            Layer3LinkRecord(
                node1=_as_str(row.get("node1")),
                interface1=_as_str(row.get("interface1")),
                ip1=_as_str(row.get("ip1")),
                node2=_as_str(row.get("node2")),
                interface2=_as_str(row.get("interface2")),
                ip2=_as_str(row.get("ip2")),
                prefix=_as_str(row.get("prefix")),
                vrf=_as_str(row.get("vrf"), "default"),
            )
            for row in table.rows()
        )
        return QueryResult(records, table=table)

    def interfaces(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return interface properties (Tier 0)."""
        return self._net.lazy_handle.interface_properties(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def stp(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return Spanning Tree Protocol topology (Tier 1)."""
        return self._net.lazy_handle.stp_topology(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def site_symmetry(self, *, site_delimiter: str = "-") -> AnswerTable:
        """Cluster isomorphic sites and flag structural snowflakes (Tier 3)."""
        return self._net.preload().site_symmetry(site_delimiter=site_delimiter)

    def resiliency(self) -> AnswerTable:
        """Run zero-config resiliency scanning across the fleet (Tier 3)."""
        return self._net.preload().find_resiliency_issues()

    def ip_owners(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return active IP-to-interface ownership (Tier 1)."""
        return self._net.lazy_handle.ip_owners(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def mlag(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return MLAG/vPC domain properties (Tier 1)."""
        return self._net.lazy_handle.mlag_properties(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def vrrp_hsrp(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return VRRP/HSRP group configuration and election state (Tier 1)."""
        return self._net.lazy_handle.vrrp_hsrp_properties(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def vxlan_edges(self) -> AnswerTable:
        """Return directed VXLAN overlay edges (Tier 3)."""
        return self._net.lazy_handle.vxlan_edges()

    def ipsec_edges(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return directed IPsec tunnel overlay edges (Tier 1)."""
        return self._net.lazy_handle.ipsec_edges(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def virtual_servers(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return configured load-balancer virtual servers (Tier 0)."""
        return self._net.lazy_handle.virtual_servers(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def sdwan_paths(self) -> AnswerTable:
        """Return active SD-WAN overlay paths (Tier 3)."""
        return self._net.lazy_handle.sdwan_paths()


class HygieneNamespace:
    """Config hygiene namespace (``net.hygiene``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def unused_structures(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed unused named structures (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.unused_structures(
                nodes=_resolve_nodes(self._net.lazy_handle, nodes),
            ),
        )

    def undefined_references(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed undefined structure references (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.undefined_references(
                nodes=_resolve_nodes(self._net.lazy_handle, nodes),
            ),
        )

    def defined_structures(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> QueryResult[StructureRecord]:
        """Return strongly-typed defined named structures (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.defined_structures(
                nodes=_resolve_nodes(self._net.lazy_handle, nodes),
            ),
        )

    def unknowns(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return the Unknowns Ledger of unmodeled residual commands (Tier 0)."""
        return self._net.lazy_handle.unknowns_ledger(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def unknowns_verdict(self, *, nodes: _NodeSelector = None) -> str:
        """Return the epistemic verdict (``proven``/``conditional``/``unverifiable``)."""
        return self._net.lazy_handle.unknowns_verdict(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def node_properties(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return per-node configuration properties (Tier 0)."""
        return self._net.lazy_handle.node_properties(
            nodes=_resolve_nodes(self._net.lazy_handle, nodes),
        )

    def outliers(self) -> AnswerTable:
        """Detect devices deviating from fleet configuration majority (Tier 3)."""
        return self._net.lazy_handle.outliers()


class StagedNetwork:
    """Lazy Copy-on-Write candidate change overlay on top of a baseline :class:`Network`.

    Supports differential reachability verification and closed-loop
    :class:`WorkflowRemediation` CLI and rollback generation without reading
    unchanged device files from disk during staging.
    """

    def __init__(
        self,
        baseline_network: Network,
        candidate_network: Network,
        baseline_texts: dict[str, tuple[Platform, str]],
        staged_texts: dict[str, tuple[Platform, str]],
        scope_nodes: tuple[str, ...] = (),
    ) -> None:
        self._baseline = baseline_network
        self._candidate = candidate_network
        self._baseline_texts = baseline_texts
        self._staged_texts = staged_texts
        self._scope_nodes = scope_nodes

    @property
    def network(self) -> Network:
        """Staged candidate :class:`Network` for arbitrary queries."""
        return self._candidate

    def diff_reachability(
        self,
        traffic: Traffic | None = None,
        *,
        src_ips: Sequence[str] | None = None,
        dst_ips: Sequence[str] | None = None,
        ip_protocols: Sequence[int] | None = None,
        dst_ports: Sequence[int] | None = None,
    ) -> ReachabilityDiff:
        """Compute scoped CoW symbolic differential reachability against baseline.

        Hydrates only the connected routing Cone of Influence around the staged
        device(s), leaving unrelated sites unread on disk.
        """
        r_src, r_dst, r_proto, r_dport = _resolve_traffic_args(
            traffic,
            src_ips,
            dst_ips,
            ip_protocols,
            dst_ports,
        )
        table = self._baseline.lazy_handle.differential_reachability_scoped(
            self._candidate.lazy_handle,
            scope_nodes=list(self._scope_nodes) if self._scope_nodes else None,
            src_ips=r_src,
            dst_ips=r_dst,
            ip_protocols=r_proto,
            dst_ports=r_dport,
        )
        rows = table.rows()
        dropped = 0
        added = 0
        for row in rows:
            ref_disp = _as_str(row.get("reference_disposition")).lower()
            cand_disp = _as_str(row.get("candidate_disposition")).lower()
            ref_ok = ref_disp in {"accepted", "deliveredtosubnet"}
            cand_ok = cand_disp in {"accepted", "deliveredtosubnet"}
            if ref_ok and not cand_ok:
                dropped += 1
            elif not ref_ok and cand_ok:
                added += 1
        return ReachabilityDiff(
            changed_flow_count=len(rows),
            dropped_count=dropped,
            added_count=added,
        )

    def remediations(self) -> dict[str, WorkflowRemediation]:
        """Generate minimal vendor CLI remediation and rollback plans per staged device."""
        plans: dict[str, WorkflowRemediation] = {}
        for hostname, (platform, target_text) in self._staged_texts.items():
            base_platform, base_text = self._baseline_texts.get(
                hostname,
                (platform, ""),
            )
            running = HConfig.from_text(base_platform, base_text)
            generated = HConfig.from_text(platform, target_text)
            plans[hostname] = WorkflowRemediation(running, generated)
        return plans


class Network:
    """Unified, lazy-by-default network verification entrypoint.

    Operates lazily on directories or config maps, supports glob node selectors
    (e.g. ``nodes="fw-*"``), per-device indexing (``net["fw-01"]``), four domain
    namespaces (``routing``, ``security``, ``topology``, ``hygiene``), and true
    Copy-on-Write staging via :meth:`stage` and :meth:`stage_cli`.
    """

    def __init__(
        self,
        lazy: LazySnapshot,
        platforms: dict[str, Platform] | None = None,
    ) -> None:
        self._lazy = lazy
        self._platforms = platforms or {}
        self._eager_cache: NetworkSnapshot | None = None

    def __getitem__(self, name: str) -> DeviceHandle:
        """Return a lazy :class:`DeviceHandle` for ``name``."""
        if name not in self._lazy.device_names:
            msg = f"unknown device: {name}"
            raise KeyError(msg)
        return DeviceHandle(self, name)

    @property
    def routing(self) -> RoutingNamespace:
        """Routing analysis namespace."""
        return RoutingNamespace(self)

    @property
    def security(self) -> SecurityNamespace:
        """Security analysis namespace."""
        return SecurityNamespace(self)

    @property
    def topology(self) -> TopologyNamespace:
        """Topology analysis namespace."""
        return TopologyNamespace(self)

    @property
    def hygiene(self) -> HygieneNamespace:
        """Config hygiene namespace."""
        return HygieneNamespace(self)

    @classmethod
    def open(cls, path: str | Path) -> Network:
        """Open a local snapshot directory lazily without reading configs upfront."""
        lazy = LazySnapshot.from_dir(str(Path(path)))
        return cls(lazy)

    @classmethod
    def from_files(cls, paths: Sequence[str | Path]) -> Network:
        """Register an explicit list of config files lazily."""
        lazy = LazySnapshot.from_files([str(Path(p)) for p in paths])
        return cls(lazy)

    @classmethod
    def from_configs(cls, configs: Mapping[str, str | HConfig]) -> Network:
        """Create a :class:`Network` from ``{hostname: raw_text_or_hconfig}``."""
        text_map: dict[str, str] = {}
        platforms: dict[str, Platform] = {}
        for name, cfg in configs.items():
            if isinstance(cfg, HConfig):
                joined = "\n".join(cfg.to_lines())
                text_map[name] = f"{joined}\n"
                if cfg.driver.platform is not None:
                    platforms[name] = cfg.driver.platform
            else:
                text_map[name] = cfg
        lazy = LazySnapshot.from_configs(text_map)
        return cls(lazy, platforms)

    @property
    def lazy_handle(self) -> LazySnapshot:
        """Underlying :class:`LazySnapshot` handle."""
        return self._lazy

    @property
    def device_names(self) -> tuple[str, ...]:
        """Sorted tuple of registered device names."""
        return tuple(self._lazy.device_names)

    def is_hydrated(self, name: str) -> bool:
        """Return ``True`` if ``name`` has already been read and parsed."""
        return self._lazy.is_hydrated(name)

    def stats(self) -> HydrationStats:
        """Return current hydration and pull-tier telemetry."""
        raw = json.loads(self._lazy.stats_json())
        return HydrationStats(**raw)

    def preload(self) -> NetworkSnapshot:
        """Eagerly hydrate all devices and return the materialized :class:`NetworkSnapshot`."""
        if self._eager_cache is None:
            self._eager_cache = self._lazy.materialize()
        return self._eager_cache

    def trace(self, start: str, packet: Packet | Flow) -> TraceResult:
        """Trace a concrete :class:`Packet` or :class:`Flow` (Tier 2) with epistemic verdict."""
        traces, accepted, verdict, unknowns, table = self._lazy.traceroute_detailed(
            start, _to_flow(packet)
        )
        return TraceResult(
            traces=tuple(traces),
            accepted=accepted,
            verdict=verdict,
            unknowns=unknowns,
            table=table,
        )

    def policy_path(self, start: str, packet: Packet | Flow) -> PolicyPathResult:
        """Compute firewall policy-path report as a typed :class:`PolicyPathResult` (Tier 2)."""
        raw = self._lazy.policy_path_json(start, _to_flow(packet))
        parsed: object = json.loads(raw)
        if not isinstance(parsed, dict):
            msg = f"unexpected policy_path payload type: {type(parsed).__name__}"
            raise TypeError(msg)
        mapping = cast("dict[object, object]", parsed)
        fwd = mapping.get("forward_paths")
        rev = mapping.get("reverse_paths")
        cut = mapping.get("minimal_enforcement_cut_set")
        cut_tuple = (
            tuple(item for item in cast("list[object]", cut) if isinstance(item, str))
            if isinstance(cut, list)
            else ()
        )
        return PolicyPathResult(
            forward_path_count=len(cast("list[object]", fwd))
            if isinstance(fwd, list)
            else 0,
            reverse_path_count=len(cast("list[object]", rev))
            if isinstance(rev, list)
            else 0,
            asymmetric_return_risk=_as_bool(mapping.get("asymmetric_return_risk")),
            minimal_cut_set=cut_tuple,
            verdict=_as_str(mapping.get("verdict"), "proven"),
            raw_json=raw,
        )

    def audit(self, suite: NetworkAuditSuite) -> AuditReport:
        """Evaluate a declarative :class:`NetworkAuditSuite` lazily."""
        return self._lazy.evaluate_audit(suite)

    def reachability(
        self,
        traffic: Traffic | None = None,
        *,
        start: str | None = None,
    ) -> AnswerTable:
        """Evaluate symbolic BDD reachability (Tier 2 when ``start`` is given)."""
        r_src, r_dst, r_proto, r_dport = _resolve_traffic_args(
            traffic,
            None,
            None,
            None,
            None,
        )
        return self._lazy.reachability(
            start_node=start,
            src_ips=r_src,
            dst_ips=r_dst,
            ip_protocols=r_proto,
            dst_ports=r_dport,
        )

    def stage(
        self,
        overrides: Mapping[str, str | HConfig | NeutralConfig],
    ) -> StagedNetwork:
        """Stage candidate overrides via a true Copy-on-Write lazy overlay.

        Accepts raw config text, :class:`HConfig`, or :class:`NeutralConfig`.
        Only overridden device(s) are read; unchanged devices stay unread on disk.
        """
        override_texts: dict[str, str] = {}
        neutral_overrides: dict[str, NeutralConfig] = {}
        candidate_platforms: dict[str, Platform] = dict(self._platforms)
        baseline_texts: dict[str, tuple[Platform, str]] = {}
        staged_texts: dict[str, tuple[Platform, str]] = {}

        known = set(self._lazy.device_names)
        for name, override in overrides.items():
            if isinstance(override, NeutralConfig):
                neutral_overrides[name] = override
                if override.source_platform is not None:
                    candidate_platforms[name] = override.source_platform
                continue

            if name in known:
                detected_plat, base_text = self._lazy.read_device_source(name)
                base_platform = self._platforms.get(name, detected_plat)
            else:
                base_text = ""
                base_platform = Platform.CISCO_IOS

            if isinstance(override, HConfig):
                joined = "\n".join(override.to_lines())
                target_text = f"{joined}\n"
                platform = override.driver.platform or base_platform
            else:
                target_text = override
                platform = self._platforms.get(name, base_platform)

            baseline_texts[name] = (base_platform, base_text)
            staged_texts[name] = (platform, target_text)
            override_texts[name] = target_text
            candidate_platforms[name] = platform

        candidate_lazy = self._lazy.fork_with_overrides(override_texts)
        if neutral_overrides:
            candidate_lazy = candidate_lazy.fork_with_neutral_overrides(
                neutral_overrides,
            )
        candidate_net = Network(candidate_lazy, candidate_platforms)
        return StagedNetwork(
            self,
            candidate_net,
            baseline_texts,
            staged_texts,
            scope_nodes=tuple(overrides.keys()),
        )

    def stage_cli(self, cli_patches: Mapping[str, str]) -> StagedNetwork:
        """Stage incremental vendor CLI patches using ``HConfig.future()``.

        Only the patched device(s) are read; all other devices stay unread on disk.
        """
        resolved_overrides: dict[str, HConfig] = {}
        for name, patch_text in cli_patches.items():
            platform, base_text = self._lazy.read_device_source(name)
            eff_platform = self._platforms.get(name, platform)
            running = HConfig.from_text(eff_platform, base_text)
            patch = HConfig.from_text(eff_platform, patch_text)
            resolved_overrides[name] = running.future(patch)
        return self.stage(resolved_overrides)
