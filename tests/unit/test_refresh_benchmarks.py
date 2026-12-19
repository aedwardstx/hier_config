"""Unit tests for strict benchmark schema validation in ``scripts/refresh_benchmarks.py``."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from scripts.benchmark_schema import (
    HeavyBenchRun,
    HeavyPolicyStages,
    ResourceMetrics,
    ScaleStages,
    format_duration,
)
from scripts.refresh_benchmarks import parse_bench_payload

_HEAVY_STAGES: dict[str, float] = {
    "load_and_lower": 0.0054,
    "dataplane_converge": 0.0019,
    "routes": 0.0004,
    "filterLineReachability": 0.0085,
    "testFilters": 0.0007,
    "searchFilters": 0.0012,
    "reachability": 0.00025,
    "searchRoutePolicies": 0.000042,
    "compareRoutePolicies": 0.000038,
    "multipathConsistency": 0.00012,
    "unusedStructures": 0.00005,
    "undefinedReferences": 0.00004,
}

_SCALE_STAGES: dict[str, float] = {
    "load_and_lower": 0.1,
    "layer3Edges": 0.01,
    "dataplane_converge": 0.17,
    "routes_spine01": 0.002,
    "routes_all": 0.005,
    "bgpSessionCompatibility": 0.003,
    "ospfSessionCompatibility": 0.002,
    "filterLineReachability": 0.012,
    "testFilters": 0.004,
    "searchFilters": 0.008,
    "unusedStructures": 0.003,
    "undefinedReferences": 0.002,
    "traceroute": 0.001,
    "bidirectionalTraceroute": 0.002,
    "reachability_single_src": 0.003,
    "reachability_all_sources": 0.006,
    "reachability_any_dst": 0.007,
    "multipathConsistency": 0.004,
    "searchRoutePolicies": 0.0002,
    "compareRoutePolicies": 0.0003,
    "detectLoops": 0.001,
    "differentialReachability_fork": 0.005,
    "compareFilters_fork": 0.003,
    "routes_all_materialized": 0.12,
    "traceroute_v6": 0.001,
    "reachability_v6": 0.004,
    "concurrent_1000q": 0.09,
}


@pytest.mark.parametrize(
    ("mutator", "key", "value"),
    (
        ("del", "reachability", 0.0),
        ("set", "converge_plus_routes_spine01", 0.002),
        ("set", "searchRoutePolicies", 0.0),
    ),
)
def test_heavy_stages_validation_errors(mutator: str, key: str, value: float) -> None:
    stages = dict(_HEAVY_STAGES)
    if mutator == "del":
        del stages[key]
    else:
        stages[key] = value
    with pytest.raises(ValidationError):
        HeavyPolicyStages.model_validate(stages)


def test_parse_bench_payload_scale_total_and_format_duration() -> None:
    payload: dict[str, object] = {
        "cold_total_s": 0.0282,
        "warm_p50_total_s": 0.0252,
        "cold_stages_s": _HEAVY_STAGES,
        "warm_p50_stages_s": _HEAVY_STAGES,
        "counts": {"devices": 20, "routes": 120},
    }
    res = ResourceMetrics(
        max_rss_bytes=64 * 1024 * 1024,
        peak_footprint_bytes=60 * 1024 * 1024,
        instructions_retired=1_000_000_000,
    )
    parsed = parse_bench_payload(payload, res, HeavyBenchRun)
    assert parsed.warm_stages_s is not None
    assert parsed.warm_stages_s.search_route_policies == pytest.approx(0.000042)
    assert parsed.count("devices") == 20
    with pytest.raises(KeyError):
        parsed.count("nonexistent_count")

    extras = {
        "routes_all_materialized",
        "traceroute_v6",
        "reachability_v6",
        "concurrent_1000q",
    }
    assert ScaleStages.model_validate(
        _SCALE_STAGES
    ).shared_ipv4_core_total_s() == pytest.approx(
        sum(v for k, v in _SCALE_STAGES.items() if k not in extras)
    )
    assert (
        format_duration(2.5),
        format_duration(0.0085),
        format_duration(0.000042),
        format_duration(0.0000005),
    ) == (
        "2.500 s",
        "8.50 ms",
        "42.0 us",
        "500 ns",
    )
