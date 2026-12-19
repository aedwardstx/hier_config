"""Performance benchmarks for hier_config.

These tests are skipped by default. Run with:
    uv run pytest -m benchmark -v
"""

import time
from collections.abc import Callable

import pytest

from hier_config import HConfig
from hier_config.models import Platform

pytestmark = pytest.mark.benchmark


def _generate_large_ios_config(num_interfaces: int = 1000) -> str:
    lines = [
        "hostname LARGE-ROUTER",
        "!",
        "ip name-server 8.8.8.8",
        "ip name-server 8.8.4.4",
        "!",
        "aaa new-model",
        "aaa authentication login default local",
        "aaa authorization exec default local",
        "!",
        "ip access-list extended MGMT_ACL",
        " 10 permit tcp 10.0.0.0 0.255.255.255 any eq 22",
        " 20 permit tcp 172.16.0.0 0.15.255.255 any eq 22",
        " 30 deny ip any any log",
        "!",
        "ip prefix-list DEFAULT_ONLY seq 10 permit 0.0.0.0/0",
        "!",
    ]
    for i in range(num_interfaces):
        lines.extend(
            (
                f"interface GigabitEthernet0/{i}",
                f" description Link to device {i}",
                f" ip address 10.{i // 256}.{i % 256}.1 255.255.255.252",
                " ip ospf cost 100",
                " ip ospf network point-to-point",
                " no shutdown",
                "!",
            )
        )
    lines.extend(
        (
            "router ospf 1",
            " router-id 10.0.0.1",
            " auto-cost reference-bandwidth 100000",
        )
    )
    lines.extend(
        f" network 10.{i // 256}.{i % 256}.0 0.0.0.3 area 0"
        for i in range(num_interfaces)
    )
    lines.extend(
        (
            "!",
            "router bgp 65000",
            " bgp router-id 10.0.0.1",
            " bgp log-neighbor-changes",
        )
    )
    for i in range(min(num_interfaces, 200)):
        lines.extend(
            (
                f" neighbor 10.{i // 256}.{i % 256}.2 remote-as 6500{i}",
                f" neighbor 10.{i // 256}.{i % 256}.2 description Peer-{i}",
            )
        )
    lines.extend(
        (
            "!",
            "line con 0",
            " exec-timeout 5 0",
            " logging synchronous",
            "line vty 0 4",
            " access-class MGMT_ACL in",
            " transport input ssh",
            "!",
        )
    )
    return "\n".join(lines)


def _generate_large_xr_config(num_interfaces: int = 1000) -> str:
    lines = [
        "hostname LARGE-XR-ROUTER",
        "logging console informational",
        "logging source-interface Loopback0",
    ]
    for i in range(num_interfaces):
        lines.extend(
            (
                f"interface GigabitEthernet0/0/0/{i}",
                f" description Link to device {i}",
                f" ipv4 address 10.{i // 256}.{i % 256}.1 255.255.255.252",
                " mtu 9000",
                " load-interval 30",
                "!",
            )
        )
    lines.extend(("router bgp 65000", " bgp router-id 10.0.0.1"))
    for i in range(num_interfaces):
        lines.extend(
            (
                f" neighbor 10.{i // 256}.{i % 256}.2",
                f"  remote-as 6500{i}",
                f"  description Peer {i}",
            )
        )
    lines.extend(("!", "router ospf 1", " router-id 10.0.0.1"))
    lines.extend(
        f" area 0 interface GigabitEthernet0/0/0/{i} cost 100"
        for i in range(num_interfaces)
    )
    lines.append("!")
    return "\n".join(lines)


def _time_fn(fn: Callable[[], object], iterations: int = 3) -> float:
    best = float("inf")
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - start)
    return best


class TestParsingBenchmarks:
    """Benchmarks for config parsing."""

    @staticmethod
    @pytest.mark.parametrize(
        ("platform", "gen_fn", "fast"),
        (
            (Platform.CISCO_IOS, _generate_large_ios_config, False),
            (Platform.CISCO_XR, _generate_large_xr_config, False),
            (Platform.CISCO_IOS, _generate_large_ios_config, True),
        ),
    )
    def test_parse_large_config(
        platform: Platform, gen_fn: Callable[[], str], *, fast: bool
    ) -> None:
        text = gen_fn()
        lines = tuple(text.splitlines())
        elapsed = _time_fn(
            (lambda: HConfig.from_lines(platform, lines))
            if fast
            else (lambda: HConfig.from_text(platform, text))
        )
        assert elapsed < 5.0, f"Parsing took {elapsed:.2f}s, expected < 5s"

    @staticmethod
    def test_fast_load_vs_get_hconfig() -> None:
        text = _generate_large_ios_config()
        lines = tuple(text.splitlines())
        time_full = _time_fn(lambda: HConfig.from_text(Platform.CISCO_IOS, text))
        time_fast = _time_fn(lambda: HConfig.from_lines(Platform.CISCO_IOS, lines))
        assert time_fast <= time_full * 1.1


class TestRemediationBenchmarks:
    """Benchmarks for remediation."""

    @staticmethod
    @pytest.mark.parametrize(("replace_count", "budget"), ((50, 5.0), (-1, 10.0)))
    def test_remediation_diff_sizes(replace_count: int, budget: float) -> None:
        running_text = _generate_large_ios_config()
        running = HConfig.from_text(Platform.CISCO_IOS, running_text)
        generated_text = running_text.replace(
            " ip ospf cost 100", " ip ospf cost 200", replace_count
        )
        generated = HConfig.from_text(Platform.CISCO_IOS, generated_text)
        elapsed = _time_fn(lambda: running.remediation(generated))
        assert elapsed < budget, (
            f"Remediation took {elapsed:.2f}s, expected < {budget}s"
        )

    @staticmethod
    def test_remediation_completely_different() -> None:
        running = HConfig.from_text(Platform.CISCO_IOS, _generate_large_ios_config(500))
        lines = ["hostname OTHER-ROUTER"]
        for i in range(500):
            lines.extend(
                (
                    f"interface Loopback{i}",
                    f" description Loopback {i}",
                    f" ip address 192.168.{i // 256}.{i % 256} 255.255.255.255",
                )
            )
        generated = HConfig.from_text(Platform.CISCO_IOS, "\n".join(lines))
        assert _time_fn(lambda: running.remediation(generated)) < 10.0


_TREE_OPS: tuple[tuple[Callable[[HConfig], object], float], ...] = (
    (lambda c: list(c.all_children_sorted()), 2.0),
    (lambda c: c.to_lines(), 2.0),
    (lambda c: c.deep_copy(), 5.0),
)


class TestIterationBenchmarks:  # pylint: disable=too-few-public-methods
    """Benchmarks for tree traversal and iteration."""

    @staticmethod
    @pytest.mark.parametrize(("op", "budget"), _TREE_OPS)
    def test_tree_operations(op: Callable[[HConfig], object], budget: float) -> None:
        config = HConfig.from_text(Platform.CISCO_IOS, _generate_large_ios_config())
        assert _time_fn(lambda: op(config)) < budget
