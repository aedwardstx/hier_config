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

import json
from dataclasses import dataclass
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
    FlowChangeRecord,
    HydrationStats,
    Packet,
    PolicyPathResult,
    QueryResult,
    ReachabilityDiff,
    RouteRecord,
    ShadowedRuleRecord,
    TraceResult,
    Traffic,
    Verdict,
)
from hier_config.experimental.network_namespaces import (
    HygieneNamespace,
    MulticastNamespace,
    RoutingNamespace,
    SecurityNamespace,
    TopologyNamespace,
    as_bool,
    as_str,
    resolve_traffic_args,
    to_flow,
)
from hier_config.models import Platform

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from hier_config.platforms.view_base import HConfigViewBase


_OK_DISPOSITIONS = frozenset(
    {
        "accepted",
        "delivered_to_subnet",
        "deliveredtosubnet",
        "exits_network",
        "exitsnetwork",
    },
)
_PROTO_LABELS = {6: "TCP", 17: "UDP", 1: "ICMP"}
_PLATFORM_RANCID_BANNERS: dict[Platform, str] = {
    Platform.ARISTA_EOS: "!RANCID-CONTENT-TYPE: arista",
    Platform.CISCO_NXOS: "!RANCID-CONTENT-TYPE: cisco-nx",
    Platform.CISCO_XR: "!RANCID-CONTENT-TYPE: cisco-xr",
    Platform.FORTINET_FORTIOS: "#RANCID-CONTENT-TYPE: fortios",
    Platform.JUNIPER_JUNOS: "#RANCID-CONTENT-TYPE: juniper",
}


def _with_platform_banner(platform: Platform | None, text: str) -> str:
    if platform is None or "rancid-content-type:" in text[:256].lower():
        return text
    banner = _PLATFORM_RANCID_BANNERS.get(platform)
    return f"{banner}\n{text}" if banner is not None else text


def _format_flow_cell(row: Mapping[str, object]) -> str:
    flow_text = as_str(row.get("flow"))
    if flow_text:
        return flow_text
    witness = row.get("witness_flow")
    if not isinstance(witness, dict):
        return ""
    w = cast("dict[str, object]", witness)
    src = w.get("src_ip", "*")
    dst = w.get("dst_ip", "*")
    proto = w.get("ip_protocol")
    dport = w.get("dst_port")
    proto_label = _PROTO_LABELS.get(
        proto if isinstance(proto, int) else -1,
        f"proto={proto}",
    )
    port_suffix = f"/{dport}" if isinstance(dport, int) and dport else ""
    return f"{src} -> {dst} ({proto_label}{port_suffix})"


class DeviceHandle:
    """Lazy per-device handle bridging fleet analysis and single-device ``HConfig``."""

    def __init__(self, network: Network, lazy: LazySnapshot, name: str) -> None:
        self._net = network
        self._lazy = lazy
        self._name = name

    @property
    def name(self) -> str:
        """Registered hostname for this device."""
        return self._name

    @property
    def is_hydrated(self) -> bool:
        """Whether this device has already been parsed into the network cache."""
        return self._lazy.is_hydrated(self._name)

    @property
    def hconfig(self) -> HConfig:
        """Lazily parsed single-device :class:`HConfig` (reads only this device)."""
        platform, text = self._lazy.read_device_source(self._name)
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
        return self._lazy.unknowns_ledger(nodes=[self._name])

    def unknowns_verdict(self) -> Verdict:
        """Return the Tier 0 epistemic :class:`Verdict`."""
        return Verdict.parse(self._lazy.unknowns_verdict(nodes=[self._name]))

    def lpm(self, ip: str, *, vrf: str | None = None) -> AnswerTable:
        """Perform longest-prefix-match lookup for ``ip`` on this device."""
        return self._lazy.lpm_routes(ip, node=self._name, vrf=vrf)

    def routes(
        self,
        *,
        vrf: str | Sequence[str] | None = None,
        prefix: str | None = None,
        protocol: str | Sequence[str] | None = None,
    ) -> QueryResult[RouteRecord]:
        """Return converged RIB routes for this device."""
        return self._net.routing.routes(
            self._name,
            vrf=vrf,
            prefix=prefix,
            protocol=protocol,
        )

    def bgp_sessions(self) -> QueryResult[BgpSessionRecord]:
        """Return BGP session compatibility records for this device (Tier 1)."""
        return self._net.routing.bgp_sessions(self._name)

    def shadowed_rules(self) -> QueryResult[ShadowedRuleRecord]:
        """Return shadowed / unreachable ACL rules on this device (Tier 0)."""
        return self._net.security.shadowed_rules(self._name)

    def interfaces(self) -> AnswerTable:
        """Return interface properties for this device (Tier 0)."""
        return self._net.topology.interfaces(self._name)

    def trace(
        self,
        packet: Packet | Flow,
        *,
        vrf: str = "default",
        interface: str | None = None,
    ) -> TraceResult:
        """Trace a concrete packet originating from this device (Tier 2)."""
        return self._net.trace(self._name, packet, vrf=vrf, interface=interface)

    def __repr__(self) -> str:
        return f"DeviceHandle(name={self._name!r}, hydrated={self.is_hydrated!r})"


@dataclass(frozen=True, slots=True)
class _StageContext:
    baseline_lazy: LazySnapshot
    candidate_lazy: LazySnapshot
    baseline_texts: dict[str, tuple[Platform, str]]
    staged_texts: dict[str, tuple[Platform, str]]
    scope_nodes: tuple[str, ...] = ()


class StagedNetwork:
    """Lazy Copy-on-Write candidate change overlay on top of a baseline :class:`Network`.

    Supports direct namespace queries on the staged candidate, differential
    reachability verification, differential auditing, and closed-loop
    :class:`WorkflowRemediation` CLI and rollback generation without reading
    unchanged device files from disk during staging.
    """

    def __init__(
        self,
        baseline_network: Network,
        candidate_network: Network,
        ctx: _StageContext,
    ) -> None:
        self._baseline = baseline_network
        self._candidate = candidate_network
        self._baseline_lazy = ctx.baseline_lazy
        self._candidate_lazy = ctx.candidate_lazy
        self._baseline_texts = ctx.baseline_texts
        self._staged_texts = ctx.staged_texts
        self._scope_nodes = ctx.scope_nodes

    @property
    def baseline(self) -> Network:
        """Baseline :class:`Network` prior to staging."""
        return self._baseline

    @property
    def network(self) -> Network:
        """Staged candidate :class:`Network` for arbitrary queries."""
        return self._candidate

    @property
    def routing(self) -> RoutingNamespace:
        """Routing namespace on the staged candidate network."""
        return self._candidate.routing

    @property
    def security(self) -> SecurityNamespace:
        """Security namespace on the staged candidate network."""
        return self._candidate.security

    @property
    def topology(self) -> TopologyNamespace:
        """Topology namespace on the staged candidate network."""
        return self._candidate.topology

    @property
    def hygiene(self) -> HygieneNamespace:
        """Config hygiene namespace on the staged candidate network."""
        return self._candidate.hygiene

    @property
    def multicast(self) -> MulticastNamespace:
        """Multicast analysis namespace on the staged candidate network."""
        return self._candidate.multicast

    def __len__(self) -> int:
        return len(self._candidate)

    def __contains__(self, name: object) -> bool:
        return name in self._candidate

    def __iter__(self) -> Iterator[DeviceHandle]:
        return iter(self._candidate)

    def __getitem__(self, name: str) -> DeviceHandle:
        return self._candidate[name]

    def __repr__(self) -> str:
        return f"StagedNetwork(staged={self._scope_nodes!r})"

    def trace(
        self,
        start: str,
        packet: Packet | Flow,
        *,
        vrf: str = "default",
        interface: str | None = None,
    ) -> TraceResult:
        """Trace a concrete packet on the staged candidate network."""
        return self._candidate.trace(start, packet, vrf=vrf, interface=interface)

    def policy_path(
        self,
        start: str,
        packet: Packet | Flow,
        *,
        vrf: str = "default",
        interface: str | None = None,
    ) -> PolicyPathResult:
        """Compute firewall policy-path report on the staged candidate network."""
        return self._candidate.policy_path(start, packet, vrf=vrf, interface=interface)

    def reachability(
        self,
        traffic: Traffic | None = None,
        *,
        start: str | None = None,
    ) -> AnswerTable:
        """Evaluate symbolic BDD reachability on the staged candidate network."""
        return self._candidate.reachability(traffic, start=start)

    def audit(self, suite: NetworkAuditSuite) -> AuditReport:
        """Evaluate a :class:`NetworkAuditSuite` differentially against baseline and candidate."""
        return self._baseline_lazy.evaluate_differential_audit(
            self._candidate_lazy,
            suite,
            scope_nodes=list(self._scope_nodes) if self._scope_nodes else None,
        )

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
        r_src, r_dst, r_proto, r_dport = resolve_traffic_args(
            traffic,
            src_ips,
            dst_ips,
            ip_protocols,
            dst_ports,
        )
        table = self._baseline_lazy.differential_reachability_scoped(
            self._candidate_lazy,
            scope_nodes=list(self._scope_nodes) if self._scope_nodes else None,
            src_ips=r_src,
            dst_ips=r_dst,
            ip_protocols=r_proto,
            dst_ports=r_dport,
        )
        rows = table.rows()
        regressions: list[FlowChangeRecord] = []
        exposures: list[FlowChangeRecord] = []
        for row in rows:
            ref_disp = as_str(row.get("reference_disposition"))
            cand_disp = as_str(row.get("candidate_disposition"))
            change = as_str(row.get("change")).lower()
            ref_ok = ref_disp.lower() in _OK_DISPOSITIONS
            cand_ok = cand_disp.lower() in _OK_DISPOSITIONS
            rec = FlowChangeRecord(
                start_location=as_str(row.get("start_location")),
                flow=_format_flow_cell(row),
                reference_disposition=ref_disp,
                candidate_disposition=cand_disp,
            )
            if change == "decreased" or (ref_ok and not cand_ok):
                regressions.append(rec)
            elif change == "increased" or (not ref_ok and cand_ok):
                exposures.append(rec)
        return ReachabilityDiff(
            changed_flow_count=len(rows),
            dropped_count=len(regressions),
            added_count=len(exposures),
            regressions=tuple(regressions),
            exposures=tuple(exposures),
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

    Operates lazily on directories or config maps, supports Python container
    operations (``len(net)``, ``"fw-01" in net``, ``iter(net)``, ``net["fw-01"]``),
    positional glob selectors (``net.security.shadowed_rules("fw-*")``), four
    domain namespaces (``routing``, ``security``, ``topology``, ``hygiene``),
    and true Copy-on-Write staging via :meth:`stage` and :meth:`stage_cli`.
    """

    def __init__(
        self,
        lazy: LazySnapshot,
        platforms: dict[str, Platform] | None = None,
    ) -> None:
        self._lazy = lazy
        self._platforms = platforms or {}
        self._eager_cache: NetworkSnapshot | None = None
        self.routing = RoutingNamespace(lazy)
        self.security = SecurityNamespace(lazy)
        self.topology = TopologyNamespace(lazy, self.preload, self._invalidate_cache)
        self.hygiene = HygieneNamespace(lazy)

    def _invalidate_cache(self) -> None:
        self._eager_cache = None

    def __len__(self) -> int:
        return len(self._lazy.device_names)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._lazy.device_names

    def __iter__(self) -> Iterator[DeviceHandle]:
        for name in self._lazy.device_names:
            yield DeviceHandle(self, self._lazy, name)

    def __getitem__(self, name: str) -> DeviceHandle:
        """Return a lazy :class:`DeviceHandle` for ``name``."""
        if name not in self._lazy.device_names:
            msg = f"unknown device: {name}"
            raise KeyError(msg)
        return DeviceHandle(self, self._lazy, name)

    def __repr__(self) -> str:
        stats = self.stats()
        return (
            f"Network(devices={stats.total_devices}, hydrated={stats.hydrated_devices})"
        )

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
                plat = cfg.driver.platform
                text_map[name] = _with_platform_banner(plat, f"{joined}\n")
                if plat is not None:
                    platforms[name] = plat
            else:
                text_map[name] = cfg
        lazy = LazySnapshot.from_configs(text_map)
        return cls(lazy, platforms)

    @property
    def device_names(self) -> tuple[str, ...]:
        """Sorted tuple of registered device names."""
        return tuple(self._lazy.device_names)

    def is_hydrated(self, name: str) -> bool:
        """Return ``True`` if ``name`` has already been read and parsed."""
        return self._lazy.is_hydrated(name)

    @property
    def multicast(self) -> MulticastNamespace:
        """Multicast analysis namespace (``net.multicast``)."""
        return MulticastNamespace(self._lazy)

    def stats(self) -> HydrationStats:
        """Return current hydration and pull-tier telemetry."""
        raw = json.loads(self._lazy.stats_json())
        return HydrationStats(**raw)

    def preload(self) -> NetworkSnapshot:
        """Eagerly hydrate all devices and return the materialized :class:`NetworkSnapshot`."""
        if self._eager_cache is None:
            self._eager_cache = self._lazy.materialize()
        return self._eager_cache

    def trace(
        self,
        start: str,
        packet: Packet | Flow,
        *,
        vrf: str = "default",
        interface: str | None = None,
    ) -> TraceResult:
        """Trace a concrete :class:`Packet` or :class:`Flow` (Tier 2) with epistemic verdict."""
        traces, accepted, verdict, unknowns, table = self._lazy.traceroute_detailed(
            start,
            to_flow(packet),
            start_vrf=vrf,
            start_interface=interface,
        )
        return TraceResult(
            traces=tuple(traces),
            accepted=accepted,
            verdict=verdict,
            unknowns=unknowns,
            table=table,
        )

    def policy_path(
        self,
        start: str,
        packet: Packet | Flow,
        *,
        vrf: str = "default",
        interface: str | None = None,
    ) -> PolicyPathResult:
        """Compute firewall policy-path report as a typed :class:`PolicyPathResult` (Tier 2)."""
        raw = self._lazy.policy_path_json(
            start,
            to_flow(packet),
            start_vrf=vrf,
            start_interface=interface,
        )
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
            asymmetric_return_risk=as_bool(mapping.get("asymmetric_return_risk")),
            minimal_cut_set=cut_tuple,
            verdict=Verdict.parse(as_str(mapping.get("verdict"), "proven")),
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
        r_src, r_dst, r_proto, r_dport = resolve_traffic_args(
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
            if name in known:
                detected_plat, base_text = self._lazy.read_device_source(name)
                base_platform = self._platforms.get(name, detected_plat)
            else:
                base_text = ""
                base_platform = Platform.CISCO_IOS

            if isinstance(override, NeutralConfig):
                neutral_overrides[name] = override
                platform = override.source_platform or base_platform
                candidate_platforms[name] = platform
                rendered = override.to_hconfig(platform, strict=False)
                joined = "\n".join(rendered.to_lines())
                baseline_texts[name] = (base_platform, base_text)
                staged_texts[name] = (platform, f"{joined}\n")
                continue

            if isinstance(override, HConfig):
                joined = "\n".join(override.to_lines())
                target_text = f"{joined}\n"
                platform = override.driver.platform or base_platform
            else:
                target_text = override
                platform = self._platforms.get(name, base_platform)

            baseline_texts[name] = (base_platform, base_text)
            staged_texts[name] = (platform, target_text)
            override_texts[name] = _with_platform_banner(platform, target_text)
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
            _StageContext(
                baseline_lazy=self._lazy,
                candidate_lazy=candidate_lazy,
                baseline_texts=baseline_texts,
                staged_texts=staged_texts,
                scope_nodes=tuple(overrides.keys()),
            ),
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
