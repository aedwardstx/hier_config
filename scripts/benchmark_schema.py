"""Strict typed Pydantic schemas for benchmark JSON payloads and Batfish baselines.

Every stage key emitted by Rust (``bench_diverse_scale``), Python ``PyO3``
(``scripts/bench_diverse_scale.py hier``), and Batfish
(``scripts/bench_diverse_scale.py batfish``) is validated with ``extra="forbid"``
and zero silent ``0.0`` defaults.  A missing, renamed, extra, or zero-duration
core stage fails validation immediately and refuses to overwrite
``BENCHMARKS.md``.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from hier_config.models import BaseModel

MIB = 1024.0 * 1024.0
KIB_MIB = 1024.0

PositiveSeconds = Annotated[float, Field(gt=0.0)]
NonNegativeSeconds = Annotated[float, Field(ge=0.0)]


class ResourceMetrics(BaseModel):
    """OS kernel memory and retired instruction counters from ``/usr/bin/time -l``."""

    max_rss_bytes: int = Field(ge=0)
    peak_footprint_bytes: int = Field(ge=0)
    instructions_retired: int = Field(ge=0)

    @property
    def max_rss_mib(self) -> float:
        """Maximum resident set size in MiB."""
        return self.max_rss_bytes / MIB

    @property
    def peak_footprint_mib(self) -> float:
        """XNU peak memory footprint in MiB."""
        return self.peak_footprint_bytes / MIB

    @property
    def instructions_billions(self) -> float:
        """Retired instructions in billions."""
        return self.instructions_retired / 1e9


class HeavyPolicyStages(BaseModel):
    """Canonical stage timings for Heavy Enterprise Policy (20 devices, 32k ACL lines)."""

    load_and_lower: PositiveSeconds
    dataplane_converge: PositiveSeconds
    routes: PositiveSeconds
    filter_line_reachability: PositiveSeconds = Field(alias="filterLineReachability")
    test_filters: PositiveSeconds = Field(alias="testFilters")
    search_filters: PositiveSeconds = Field(alias="searchFilters")
    reachability: PositiveSeconds
    search_route_policies: PositiveSeconds = Field(alias="searchRoutePolicies")
    compare_route_policies: PositiveSeconds = Field(alias="compareRoutePolicies")
    multipath_consistency: PositiveSeconds = Field(alias="multipathConsistency")
    unused_structures: NonNegativeSeconds = Field(alias="unusedStructures")
    undefined_references: NonNegativeSeconds = Field(alias="undefinedReferences")


class ScaleStages(BaseModel):
    """Canonical stage timings for the multi-scale Clos topology (50..5,000 devices)."""

    load_and_lower: PositiveSeconds
    layer3_edges: NonNegativeSeconds = Field(alias="layer3Edges")
    dataplane_converge: PositiveSeconds
    routes_spine01: NonNegativeSeconds
    routes_all: NonNegativeSeconds
    bgp_session_compatibility: NonNegativeSeconds = Field(
        alias="bgpSessionCompatibility",
    )
    ospf_session_compatibility: NonNegativeSeconds = Field(
        alias="ospfSessionCompatibility",
    )
    filter_line_reachability: PositiveSeconds = Field(alias="filterLineReachability")
    test_filters: PositiveSeconds = Field(alias="testFilters")
    search_filters: PositiveSeconds = Field(alias="searchFilters")
    unused_structures: NonNegativeSeconds = Field(alias="unusedStructures")
    undefined_references: NonNegativeSeconds = Field(alias="undefinedReferences")
    traceroute: NonNegativeSeconds
    bidirectional_traceroute: NonNegativeSeconds = Field(
        alias="bidirectionalTraceroute",
    )
    reachability_single_src: PositiveSeconds
    reachability_all_sources: PositiveSeconds
    reachability_any_dst: PositiveSeconds
    multipath_consistency: NonNegativeSeconds = Field(alias="multipathConsistency")
    search_route_policies: PositiveSeconds = Field(alias="searchRoutePolicies")
    compare_route_policies: PositiveSeconds = Field(alias="compareRoutePolicies")
    detect_loops: NonNegativeSeconds = Field(alias="detectLoops")
    differential_reachability_fork: PositiveSeconds = Field(
        alias="differentialReachability_fork",
    )
    compare_filters_fork: NonNegativeSeconds = Field(alias="compareFilters_fork")
    # Optional engine/scale-specific stages (never defaulted to 0.0)
    routes_all_materialized: PositiveSeconds | None = None
    traceroute_v6: NonNegativeSeconds | None = None
    reachability_v6: NonNegativeSeconds | None = None
    concurrent_1000q: PositiveSeconds | None = None

    def shared_ipv4_core_total_s(self) -> float:
        """Sum of the 23 shared IPv4/core stages executed identically by all engines."""
        return (
            self.load_and_lower
            + self.layer3_edges
            + self.dataplane_converge
            + self.routes_spine01
            + self.routes_all
            + self.bgp_session_compatibility
            + self.ospf_session_compatibility
            + self.filter_line_reachability
            + self.test_filters
            + self.search_filters
            + self.unused_structures
            + self.undefined_references
            + self.traceroute
            + self.bidirectional_traceroute
            + self.reachability_single_src
            + self.reachability_all_sources
            + self.reachability_any_dst
            + self.multipath_consistency
            + self.search_route_policies
            + self.compare_route_policies
            + self.detect_loops
            + self.differential_reachability_fork
            + self.compare_filters_fork
        )


class ArchetypeStages(BaseModel):
    """Canonical stage timings for Enterprise WAN + Firewalls and SP Backbone."""

    load_and_lower: PositiveSeconds
    dataplane_converge: PositiveSeconds
    routes: NonNegativeSeconds
    bgp_session_compatibility: NonNegativeSeconds = Field(
        alias="bgpSessionCompatibility",
    )
    filter_line_reachability: NonNegativeSeconds = Field(alias="filterLineReachability")
    test_filters: NonNegativeSeconds = Field(alias="testFilters")
    search_filters: NonNegativeSeconds = Field(alias="searchFilters")
    unused_structures: NonNegativeSeconds = Field(alias="unusedStructures")
    undefined_references: NonNegativeSeconds = Field(alias="undefinedReferences")
    reachability: NonNegativeSeconds
    bidirectional_traceroute: NonNegativeSeconds = Field(
        alias="bidirectionalTraceroute",
    )
    multipath_consistency: NonNegativeSeconds = Field(alias="multipathConsistency")
    detect_loops: NonNegativeSeconds = Field(alias="detectLoops")
    # Optional archetype-specific stages
    search_route_policies: NonNegativeSeconds | None = Field(
        default=None,
        alias="searchRoutePolicies",
    )
    compare_route_policies: NonNegativeSeconds | None = Field(
        default=None,
        alias="compareRoutePolicies",
    )
    nat_rules_dnat: NonNegativeSeconds | None = Field(
        default=None,
        alias="natRules_dnat",
    )
    zone_policies: NonNegativeSeconds | None = Field(default=None, alias="zonePolicies")
    vrrp_hsrp_properties: NonNegativeSeconds | None = Field(
        default=None,
        alias="vrrpHsrpProperties",
    )


class BmpScaleStages(BaseModel):
    """Canonical stage timings for ``--bmp-scale`` (in-memory BMP Adj-RIB-In)."""

    bmp_ingest: PositiveSeconds
    bmp_adj_rib_in_queries: NonNegativeSeconds
    bmp_oracle_diff: NonNegativeSeconds


class AclScaleStages(BaseModel):
    """Canonical stage timings for ``--acl-scale`` (fleet content-addressed ACLs)."""

    acl_intern_250m_lines: PositiveSeconds
    og_100m_fdd_compile: PositiveSeconds


class HeavyBenchRun(BaseModel):
    """Validated Heavy Enterprise Policy run."""

    cold_total_s: PositiveSeconds
    warm_p50_total_s: PositiveSeconds | None = None
    cold_stages_s: HeavyPolicyStages
    warm_stages_s: HeavyPolicyStages | None = None
    counts: tuple[tuple[str, int], ...]
    resources: ResourceMetrics

    def count(self, key: str) -> int:
        """Return required integer count for ``key`` or raise ``KeyError``."""
        for k, v in self.counts:
            if k == key:
                return v
        msg = f"Missing required count key: {key!r}"
        raise KeyError(msg)

    def require_warm(self) -> tuple[float, HeavyPolicyStages]:
        """Return ``(warm_p50_total_s, warm_stages_s)`` or raise ``ValueError``."""
        if self.warm_p50_total_s is None or self.warm_stages_s is None:
            msg = "Expected multi-iteration HeavyBenchRun with warm_p50 stats"
            raise ValueError(msg)
        return self.warm_p50_total_s, self.warm_stages_s


class ScaleBenchRun(BaseModel):
    """Validated multi-scale Clos run."""

    cold_total_s: PositiveSeconds
    warm_p50_total_s: PositiveSeconds | None = None
    cold_stages_s: ScaleStages
    warm_stages_s: ScaleStages | None = None
    counts: tuple[tuple[str, int], ...]
    resources: ResourceMetrics

    def count(self, key: str) -> int:
        """Return required integer count for ``key`` or raise ``KeyError``."""
        for k, v in self.counts:
            if k == key:
                return v
        msg = f"Missing required count key: {key!r}"
        raise KeyError(msg)

    def require_warm(self) -> tuple[float, ScaleStages]:
        """Return ``(warm_p50_total_s, warm_stages_s)`` or raise ``ValueError``."""
        if self.warm_p50_total_s is None or self.warm_stages_s is None:
            msg = "Expected multi-iteration ScaleBenchRun with warm_p50 stats"
            raise ValueError(msg)
        return self.warm_p50_total_s, self.warm_stages_s


class ArchetypeBenchRun(BaseModel):
    """Validated Enterprise or Service Provider archetype run."""

    cold_total_s: PositiveSeconds
    warm_p50_total_s: PositiveSeconds | None = None
    cold_stages_s: ArchetypeStages
    warm_stages_s: ArchetypeStages | None = None
    counts: tuple[tuple[str, int], ...]
    resources: ResourceMetrics

    def count(self, key: str) -> int:
        """Return required integer count for ``key`` or raise ``KeyError``."""
        for k, v in self.counts:
            if k == key:
                return v
        msg = f"Missing required count key: {key!r}"
        raise KeyError(msg)


class BmpBenchRun(BaseModel):
    """Validated ``--bmp-scale`` run."""

    cold_total_s: PositiveSeconds
    cold_stages_s: BmpScaleStages
    counts: tuple[tuple[str, int], ...]
    resources: ResourceMetrics

    def count(self, key: str) -> int:
        """Return required integer count for ``key`` or raise ``KeyError``."""
        for k, v in self.counts:
            if k == key:
                return v
        msg = f"Missing required count key: {key!r}"
        raise KeyError(msg)


class AclBenchRun(BaseModel):
    """Validated ``--acl-scale`` run."""

    cold_total_s: PositiveSeconds
    cold_stages_s: AclScaleStages
    counts: tuple[tuple[str, int], ...]
    resources: ResourceMetrics

    def count(self, key: str) -> int:
        """Return required integer count for ``key`` or raise ``KeyError``."""
        for k, v in self.counts:
            if k == key:
                return v
        msg = f"Missing required count key: {key!r}"
        raise KeyError(msg)


class BatfishBaselines(BaseModel):
    """Recorded live Batfish JVM baselines persisted in ``scripts/batfish_baselines.json``."""

    batfish_version: str
    recorded_date: str
    scale_50: ScaleBenchRun
    scale_200: ScaleBenchRun
    scale_500: ScaleBenchRun
    heavy_policy: HeavyBenchRun
    enterprise_100: ArchetypeBenchRun


def format_duration(seconds: float) -> str:
    """Format a validated duration with adaptive precision (never ``0.0000 s``)."""
    if seconds >= 1.0:
        return f"{seconds:.3f} s"
    ms = seconds * 1000.0
    if ms >= 1.0:
        return f"{ms:.2f} ms"
    us = seconds * 1_000_000.0
    if us >= 1.0:
        return f"{us:.1f} us"
    return f"{seconds * 1e9:.0f} ns"
