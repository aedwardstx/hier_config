"""Ergonomic, developer-focused Python API for ``hier_config`` network verification.

Provides a single unified :class:`Network` entrypoint (lazy by default, with
optional :meth:`Network.preload`), human-friendly :class:`Packet` builders,
four cohesive domain namespaces (``net.routing``, ``net.security``,
``net.topology``, ``net.hygiene``), strongly-typed immutable result models,
and closed-loop change staging via :meth:`Network.stage` (:class:`StagedNetwork`).
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import TYPE_CHECKING, cast

from hier_config._hier_config_rust import (
    AnswerTable,
    Flow,
    HConfig,
    LazySnapshot,
    NetworkSnapshot,
    WorkflowRemediation,
)
from hier_config.models import BaseModel, Platform

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    _NodeSelector = str | Sequence[str] | None

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_ACK = 0x10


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


def _parse_structures(table: AnswerTable) -> tuple[StructureRecord, ...]:
    return tuple(
        StructureRecord(
            node=_as_str(row.get("node")),
            structure_kind=_as_str(row.get("structure_kind")),
            structure_name=_as_str(row.get("structure_name")),
        )
        for row in table.rows()
    )


def _detect_platform(text: str) -> Platform:
    for line in text.splitlines()[:8]:
        lower = line.strip().lower()
        if "rancid-content-type: arista" in lower:
            return Platform.ARISTA_EOS
        if "rancid-content-type: fortios" in lower or lower == "config system global":
            return Platform.FORTINET_FORTIOS
        if "rancid-content-type: cisco-nx" in lower or lower.startswith(
            ("!command: show running-config", "feature "),
        ):
            return Platform.CISCO_NXOS
        if "rancid-content-type: cisco-xr" in lower:
            return Platform.CISCO_XR
        if "rancid-content-type: juniper" in lower or lower.startswith("set system "):
            return Platform.JUNIPER_JUNOS
    return Platform.CISCO_IOS


class Packet(BaseModel):
    """Human-friendly packet header specification that converts to :class:`Flow`."""

    src_ip: str
    dst_ip: str
    ip_protocol: int
    src_port: int = 49152
    dst_port: int = 0
    icmp_type: int = 0
    icmp_code: int = 0
    tcp_flags: int = 0

    @classmethod
    def tcp(
        cls,
        src: str,
        dst: str,
        dport: int,
        *,
        sport: int = 49152,
        flags: str = "S",
    ) -> Packet:
        """Build a TCP packet using flag letters (``S``, ``A``, ``F``, ``R``)."""
        upper = flags.upper()
        bitmask = (
            (_TCP_SYN if "S" in upper else 0)
            | (_TCP_ACK if "A" in upper else 0)
            | (_TCP_FIN if "F" in upper else 0)
            | (_TCP_RST if "R" in upper else 0)
        )
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=6,
            src_port=sport,
            dst_port=dport,
            tcp_flags=bitmask,
        )

    @classmethod
    def udp(
        cls,
        src: str,
        dst: str,
        dport: int,
        *,
        sport: int = 49152,
    ) -> Packet:
        """Build a UDP packet."""
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=17,
            src_port=sport,
            dst_port=dport,
        )

    @classmethod
    def icmp(
        cls,
        src: str,
        dst: str,
        *,
        icmp_type: int = 8,
        icmp_code: int = 0,
    ) -> Packet:
        """Build an ICMP packet (defaults to Echo Request)."""
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=1,
            src_port=0,
            dst_port=0,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
        )

    def to_flow(self) -> Flow:
        """Convert to a native dataplane :class:`Flow`."""
        return Flow(
            self.src_ip,
            self.dst_ip,
            ip_protocol=self.ip_protocol,
            src_port=self.src_port,
            dst_port=self.dst_port,
            icmp_type=self.icmp_type,
            icmp_code=self.icmp_code,
            tcp_flags=self.tcp_flags,
        )


class HydrationStats(BaseModel):
    """Hydration and pull-tier telemetry for a :class:`Network`."""

    total_devices: int
    hydrated_devices: int
    blobs_read: int
    full_rehydrations: int
    ip_index_scans: int
    dataplane_builds: int
    tier0_queries: int
    tier1_queries: int
    tier2_queries: int
    tier3_queries: int


class BgpSessionRecord(BaseModel):
    """Strongly-typed BGP session compatibility result."""

    node: str
    vrf: str
    local_as: int | None
    local_ip: str | None
    remote_node: str | None
    remote_as: int | None
    remote_ip: str | None
    session_type: str
    status: str
    reason: str

    @property
    def is_established(self) -> bool:
        """Whether the session compatibility status is ``UNIQUE_MATCH``."""
        return self.status == "UNIQUE_MATCH"


class ShadowedRuleRecord(BaseModel):
    """Strongly-typed unreachable / shadowed ACL rule result."""

    node: str
    filter_name: str
    address_family: str
    unreachable_line_index: int
    blocking_lines: tuple[int, ...]
    independently_unmatchable: bool


class RouteRecord(BaseModel):
    """Strongly-typed converged RIB route entry."""

    node: str
    vrf: str
    network: str
    protocol: str
    admin_distance: int
    metric: int
    next_hop_type: str
    next_hop_ip: str | None
    next_hop_interface: str | None
    next_vrf: str | None
    tag: int | None


class Layer3LinkRecord(BaseModel):
    """Strongly-typed synthesized Layer 3 adjacency."""

    node1: str
    interface1: str
    ip1: str
    node2: str
    interface2: str
    ip2: str
    prefix: str
    vrf: str


class StructureRecord(BaseModel):
    """Strongly-typed named configuration structure entry."""

    node: str
    structure_kind: str
    structure_name: str


class ReachabilityDiff(BaseModel):
    """Differential reachability summary between baseline and staged networks."""

    changed_flow_count: int
    dropped_count: int
    added_count: int

    @property
    def has_regressions(self) -> bool:
        """Whether any previously accepted flow is now dropped."""
        return self.dropped_count > 0

    def raise_if_regressed(self) -> None:
        """Raise :class:`AssertionError` if any flow regressed from accepted to dropped."""
        if self.has_regressions:
            msg = (
                f"staged network introduced {self.dropped_count} reachability "
                f"regression(s) ({self.changed_flow_count} total changed flow classes)"
            )
            raise AssertionError(msg)


def _to_flow(packet: Packet | Flow) -> Flow:
    return packet.to_flow() if isinstance(packet, Packet) else packet


def _read_config_entry(entry: Path | str) -> str:
    if isinstance(entry, Path):
        return entry.read_text(encoding="utf-8")
    return entry


class RoutingNamespace:
    """Routing analysis namespace (``net.routing``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def routes(self, *, nodes: _NodeSelector = None) -> tuple[RouteRecord, ...]:
        """Return strongly-typed converged RIB routes."""
        table = self.routes_table(nodes=nodes)
        return tuple(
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

    def routes_table(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return raw :class:`AnswerTable` of converged RIB routes."""
        return self._net.lazy_handle.routes(nodes=self._net.resolve_nodes(nodes))

    def bgp_sessions(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[BgpSessionRecord, ...]:
        """Return strongly-typed BGP session compatibility records (Tier 1)."""
        table = self._net.lazy_handle.bgp_session_compatibility(
            nodes=self._net.resolve_nodes(nodes),
        )
        return tuple(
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

    def ospf_sessions(self, *, nodes: _NodeSelector = None) -> AnswerTable:
        """Return OSPF session compatibility table (Tier 1)."""
        return self._net.lazy_handle.ospf_session_compatibility(
            nodes=self._net.resolve_nodes(nodes),
        )

    def loops(self) -> AnswerTable:
        """Detect forwarding loops across the network (Tier 3)."""
        return self._net.lazy_handle.detect_loops()


class SecurityNamespace:
    """Security analysis namespace (``net.security``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def shadowed_rules(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[ShadowedRuleRecord, ...]:
        """Return strongly-typed shadowed / unreachable ACL lines (Tier 0)."""
        table = self._net.lazy_handle.filter_line_reachability(
            nodes=self._net.resolve_nodes(nodes),
        )
        return tuple(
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
            nodes=self._net.resolve_nodes(nodes),
            filter_name=filter_name,
        )


class TopologyNamespace:
    """Topology analysis namespace (``net.topology``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def layer3_links(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[Layer3LinkRecord, ...]:
        """Return strongly-typed synthesized Layer 3 adjacencies (Tier 1)."""
        table = self._net.lazy_handle.layer3_edges(
            nodes=self._net.resolve_nodes(nodes),
        )
        return tuple(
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

    def site_symmetry(self, *, site_delimiter: str = "-") -> AnswerTable:
        """Cluster isomorphic sites and flag structural snowflakes (Tier 3)."""
        return self._net.preload().site_symmetry(site_delimiter=site_delimiter)

    def resiliency(self) -> AnswerTable:
        """Run zero-config resiliency scanning across the fleet (Tier 3)."""
        return self._net.preload().find_resiliency_issues()


class HygieneNamespace:
    """Config hygiene namespace (``net.hygiene``)."""

    def __init__(self, network: Network) -> None:
        self._net = network

    def unused_structures(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[StructureRecord, ...]:
        """Return strongly-typed unused named structures (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.unused_structures(
                nodes=self._net.resolve_nodes(nodes),
            ),
        )

    def undefined_references(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[StructureRecord, ...]:
        """Return strongly-typed undefined structure references (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.undefined_references(
                nodes=self._net.resolve_nodes(nodes),
            ),
        )

    def defined_structures(
        self,
        *,
        nodes: _NodeSelector = None,
    ) -> tuple[StructureRecord, ...]:
        """Return strongly-typed defined named structures (Tier 0)."""
        return _parse_structures(
            self._net.lazy_handle.defined_structures(
                nodes=self._net.resolve_nodes(nodes),
            ),
        )


class StagedNetwork:
    """In-memory candidate change overlay on top of a baseline :class:`Network`.

    Supports differential reachability verification and closed-loop
    :class:`WorkflowRemediation` CLI and rollback generation.
    """

    def __init__(
        self,
        baseline_network: Network,
        candidate_network: Network,
        baseline_texts: dict[str, tuple[Platform, str]],
        staged_texts: dict[str, tuple[Platform, str]],
    ) -> None:
        self._baseline = baseline_network
        self._candidate = candidate_network
        self._baseline_texts = baseline_texts
        self._staged_texts = staged_texts

    @property
    def network(self) -> Network:
        """Staged candidate :class:`Network` for arbitrary queries."""
        return self._candidate

    def diff_reachability(
        self,
        *,
        src_ips: Sequence[str] | None = None,
        dst_ips: Sequence[str] | None = None,
        ip_protocols: Sequence[int] | None = None,
        dst_ports: Sequence[int] | None = None,
    ) -> ReachabilityDiff:
        """Compute symbolic differential reachability against the baseline network."""
        base_snap = self._baseline.preload()
        cand_snap = self._candidate.preload()
        table = base_snap.differential_reachability(
            cand_snap,
            src_ips=list(src_ips) if src_ips is not None else None,
            dst_ips=list(dst_ips) if dst_ips is not None else None,
            ip_protocols=list(ip_protocols) if ip_protocols is not None else None,
            dst_ports=list(dst_ports) if dst_ports is not None else None,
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
    (e.g. ``nodes="fw-*"``), groups queries into four domain namespaces
    (``routing``, ``security``, ``topology``, ``hygiene``), and supports
    closed-loop candidate staging via :meth:`stage`.
    """

    def __init__(
        self,
        lazy: LazySnapshot,
        raw_sources: dict[str, Path | str],
        platforms: dict[str, Platform] | None = None,
    ) -> None:
        self._lazy = lazy
        self._raw_sources = raw_sources
        self._platforms = platforms or {}
        self._eager_cache: NetworkSnapshot | None = None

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
        root = Path(path)
        lazy = LazySnapshot.from_dir(str(root))
        configs_dir = root / "configs" if (root / "configs").is_dir() else root
        raw_sources: dict[str, Path | str] = {}
        for entry in configs_dir.iterdir():
            if entry.is_file() and entry.stem in lazy.device_names:
                raw_sources[entry.stem] = entry
        return cls(lazy, raw_sources)

    @classmethod
    def from_files(cls, paths: Sequence[str | Path]) -> Network:
        """Register an explicit list of config files lazily."""
        resolved = [Path(p) for p in paths]
        lazy = LazySnapshot.from_files([str(p) for p in resolved])
        raw_sources: dict[str, Path | str] = {p.stem: p for p in resolved}
        return cls(lazy, raw_sources)

    @classmethod
    def from_configs(cls, configs: Mapping[str, str | HConfig]) -> Network:
        """Create a :class:`Network` from ``{hostname: raw_text_or_hconfig}``."""
        text_map: dict[str, str] = {}
        platforms: dict[str, Platform] = {}
        for name, cfg in configs.items():
            if isinstance(cfg, HConfig):
                joined = "\n".join(cfg.to_lines())
                text = f"{joined}\n"
                text_map[name] = text
                platforms[name] = cfg.driver.platform or _detect_platform(text)
            else:
                text_map[name] = cfg
        lazy = LazySnapshot.from_configs(text_map)
        raw_sources: dict[str, Path | str] = dict(text_map)
        return cls(lazy, raw_sources, platforms)

    @property
    def lazy_handle(self) -> LazySnapshot:
        """Underlying :class:`LazySnapshot` handle."""
        return self._lazy

    @property
    def device_names(self) -> tuple[str, ...]:
        """Sorted tuple of registered device names."""
        return tuple(self._lazy.device_names)

    def stats(self) -> HydrationStats:
        """Return current hydration and pull-tier telemetry."""
        raw = json.loads(self._lazy.stats_json())
        return HydrationStats(**raw)

    def resolve_nodes(self, selector: _NodeSelector) -> list[str] | None:
        """Expand a string, glob (e.g. ``"fw-*"``), or sequence into matching hostnames."""
        if selector is None:
            return None
        patterns = [selector] if isinstance(selector, str) else list(selector)
        names = self._lazy.device_names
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

    def preload(self) -> NetworkSnapshot:
        """Eagerly hydrate all devices and return the materialized :class:`NetworkSnapshot`."""
        if self._eager_cache is None:
            self._eager_cache = self._lazy.materialize()
        return self._eager_cache

    def trace(self, start: str, packet: Packet | Flow) -> AnswerTable:
        """Trace a concrete :class:`Packet` or :class:`Flow` (Tier 2)."""
        return self._lazy.traceroute(start, _to_flow(packet))

    def policy_path(self, start: str, packet: Packet | Flow) -> dict[str, object]:
        """Compute firewall policy-path awareness report as a structured dict (Tier 2)."""
        raw = self._lazy.policy_path_json(start, _to_flow(packet))
        parsed: object = json.loads(raw)
        if not isinstance(parsed, dict):
            msg = f"unexpected policy_path payload type: {type(parsed).__name__}"
            raise TypeError(msg)
        mapping = cast("dict[object, object]", parsed)
        return {str(k): v for k, v in mapping.items()}

    def reachability(
        self,
        *,
        start: str | None = None,
        src_ips: Sequence[str] | None = None,
        dst_ips: Sequence[str] | None = None,
        ip_protocols: Sequence[int] | None = None,
        dst_ports: Sequence[int] | None = None,
    ) -> AnswerTable:
        """Evaluate symbolic BDD reachability (Tier 2 when ``start`` is given)."""
        return self._lazy.reachability(
            start_node=start,
            src_ips=list(src_ips) if src_ips is not None else None,
            dst_ips=list(dst_ips) if dst_ips is not None else None,
            ip_protocols=list(ip_protocols) if ip_protocols is not None else None,
            dst_ports=list(dst_ports) if dst_ports is not None else None,
        )

    def stage(self, overrides: Mapping[str, str | HConfig]) -> StagedNetwork:
        """Stage candidate device config overrides for diffing and remediation."""
        candidate_configs: dict[str, str] = {}
        candidate_platforms: dict[str, Platform] = dict(self._platforms)
        baseline_texts: dict[str, tuple[Platform, str]] = {}
        staged_texts: dict[str, tuple[Platform, str]] = {}

        for name, entry in self._raw_sources.items():
            candidate_configs[name] = _read_config_entry(entry)

        for name, override in overrides.items():
            base_text = candidate_configs.get(name, "")
            if isinstance(override, HConfig):
                joined = "\n".join(override.to_lines())
                target_text = f"{joined}\n"
                platform = override.driver.platform or _detect_platform(
                    base_text or target_text,
                )
            else:
                target_text = override
                platform = self._platforms.get(
                    name,
                    _detect_platform(base_text or target_text),
                )
            base_platform = self._platforms.get(
                name,
                _detect_platform(base_text) if base_text else platform,
            )
            baseline_texts[name] = (base_platform, base_text)
            staged_texts[name] = (platform, target_text)
            candidate_configs[name] = target_text
            candidate_platforms[name] = platform

        candidate_lazy = LazySnapshot.from_configs(candidate_configs)
        candidate_raw: dict[str, Path | str] = dict(candidate_configs)
        candidate_net = Network(candidate_lazy, candidate_raw, candidate_platforms)
        return StagedNetwork(self, candidate_net, baseline_texts, staged_texts)
