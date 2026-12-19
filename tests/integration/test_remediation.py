"""Integration tests for remediation, future, difference, and sectional overwrite."""

from dataclasses import FrozenInstanceError

import pytest

from hier_config import (
    FutureReport,
    HConfig,
    HConfigChild,
    WorkflowRemediation,
    get_hconfig_driver,
)
from hier_config.models import Platform


def test_remediation_basics(platform_a: Platform) -> None:
    running = HConfig.from_text(platform_a)
    running.add_child("interface Vlan2").add_child("ip address 192.168.1.1/24")
    generated = HConfig.from_text(platform_a)
    generated.add_child("interface Vlan3")
    assert len(tuple(running.remediation(generated).all_children())) == 2

    running2 = HConfig.from_text(platform_a)
    running2.add_child("do not add me")
    generated2 = HConfig.from_text(platform_a)
    generated2.add_child("do not add me")
    generated2.add_child("add me")
    delta = HConfig.from_text(platform_a)
    running2.remediation(generated2, delta)
    assert "do not add me" not in delta.children
    assert "add me" in delta.children


def test_future_config(platform_a: Platform) -> None:
    running = HConfig.from_text(platform_a)
    running.add_children_deep(("a", "aa", "aaa", "aaaa"))
    running.add_children_deep(("a", "ab", "aba", "abaa"))
    change = HConfig.from_text(platform_a)
    for path in (("a", "ac"), ("a", "no ab"), ("a", "no az")):
        change.add_children_deep(path)

    assert tuple(c.indented_text() for c in running.future(change).all_children()) == (
        "a",
        "  ac",
        "  no az",
        "  aa",
        "    aaa",
        "      aaaa",
    )


def test_future_preserves_bgp_neighbor_description() -> None:
    """Arista BGP neighbors keep untouched descriptions across future/rollback."""
    running = HConfig.from_text(
        Platform.ARISTA_EOS,
        "router bgp 1\n  neighbor 2.2.2.2 description neighbor2\n"
        "  neighbor 2.2.2.2 remote-as 2\n  !\n",
    )
    change = HConfig.from_text(
        Platform.ARISTA_EOS,
        "router bgp 1\n  neighbor 3.3.3.3 description neighbor3\n"
        "  neighbor 3.3.3.3 remote-as 3\n",
    )
    future = running.future(change)
    assert future.to_lines(sectional_exiting=True) == (
        "router bgp 1",
        "  neighbor 3.3.3.3 description neighbor3",
        "  neighbor 3.3.3.3 remote-as 3",
        "  neighbor 2.2.2.2 description neighbor2",
        "  neighbor 2.2.2.2 remote-as 2",
        "  exit",
    )
    assert future.remediation(running).to_lines(sectional_exiting=True) == (
        "router bgp 1",
        "  no neighbor 3.3.3.3 description neighbor3",
        "  no neighbor 3.3.3.3 remote-as 3",
        "  exit",
    )


@pytest.mark.parametrize(
    ("platform", "old_line", "new_line"),
    (
        (Platform.HP_PROCURVE, "untagged vlan 1", "untagged vlan 2"),
        (
            Platform.CISCO_IOS,
            "authentication host-mode multi-auth",
            "authentication host-mode multi-domain",
        ),
    ),
)
def test_idempotent_commands(platform: Platform, old_line: str, new_line: str) -> None:
    config_a = HConfig.from_text(platform)
    config_b = HConfig.from_text(platform)
    config_a.add_children_deep(("interface 1/1", old_line))
    config_b.add_children_deep(("interface 1/1", new_line))
    interface = config_a.remediation(config_b).get_child(equals="interface 1/1")
    assert interface is not None
    assert interface.get_child(equals=new_line)
    assert len(interface.children) == 1


def test_future_config_no_command_in_source() -> None:
    platform = Platform.HP_PROCURVE
    running = HConfig.from_text(platform)
    generated = HConfig.from_text(platform)
    generated.add_child("no service dhcp")

    remediation = running.remediation(generated)
    future = running.future(remediation)
    assert len(future.children) == 1
    assert future.get_child(equals="no service dhcp")
    assert not tuple(future.unified_diff(generated))

    rollback = future.remediation(running)
    assert len(rollback.children) == 1
    assert rollback.get_child(equals="service dhcp")
    restored = future.future(rollback)
    assert not restored.children
    assert not tuple(restored.unified_diff(running))


@pytest.mark.parametrize(
    ("running_raw", "generated_raw", "expected_raw"),
    (
        (
            "template test\n  a\n  b",
            "template test\n  a",
            "no template test\ntemplate test\n  a",
        ),
        (
            "as-path-set test\n  a\n  b",
            "as-path-set test\n  a",
            "as-path-set test\n  a",
        ),
        (
            "route-policy test\n  duplicate\n  not_duplicate1\n  duplicate\n  not_duplicate2",
            "route-policy test\n  duplicate\n  not_duplicate1",
            "route-policy test\n  duplicate\n  not_duplicate1",
        ),
    ),
)
def test_sectional_overwrite_rules(
    running_raw: str, generated_raw: str, expected_raw: str
) -> None:
    platform = Platform.CISCO_XR
    workflow = WorkflowRemediation(
        HConfig.from_lines(platform, running_raw),
        HConfig.from_lines(platform, generated_raw),
    )
    assert workflow.remediation_config == HConfig.from_lines(platform, expected_raw)


@pytest.mark.parametrize(
    ("running_raw", "generated_raw", "expected_raw", "negate"),
    (
        (
            "route-policy test\n  duplicate\n  not_duplicate\n  duplicate",
            "route-policy test\n  duplicate\n  not_duplicate",
            "no route-policy test\nroute-policy test\n  duplicate\n  not_duplicate",
            True,
        ),
        (
            "route-policy test\n  duplicate\n  not-duplicate\n  duplicate\n  duplicate",
            "route-policy test\n  duplicate\n  not-duplicate\n  duplicate",
            "route-policy test\n  duplicate\n  not-duplicate\n  duplicate",
            False,
        ),
    ),
)
def test_overwrite_with(
    running_raw: str, generated_raw: str, expected_raw: str, *, negate: bool
) -> None:
    platform = Platform.CISCO_XR
    running = HConfig.from_lines(platform, running_raw)
    generated = HConfig.from_lines(platform, generated_raw)
    delta = HConfig.from_text(platform)
    running.children["route-policy test"].overwrite_with(
        generated.children["route-policy test"], delta, negate=negate
    )
    assert delta == HConfig.from_lines(platform, expected_raw)


def test_remediation_parent_identity() -> None:
    running = HConfig.from_text(Platform.CISCO_IOS)
    running.add_children_deep(("interface Vlan2", "ip address 192.168.1.1/24"))
    generated = HConfig.from_text(Platform.CISCO_IOS)
    generated.add_child("interface Vlan2")
    rem = running.remediation(generated)
    iface = rem.get_child(equals="interface Vlan2")
    assert iface
    assert id(iface.parent) == id(rem)
    assert id(iface.root) == id(rem)


def test_difference_variants(platform_a: Platform) -> None:
    rc = "a\n a1\n a2\n a3\nb"
    step = "a\n a1\n a2\n a3\n a4\n a5\nb\nc\nd\n d1"
    for plat in (platform_a, Platform.CISCO_IOS):
        diff = HConfig.from_text(get_hconfig_driver(plat), step).difference(
            HConfig.from_text(get_hconfig_driver(plat), rc)
        )
        assert len(tuple(c.indented_text() for c in diff.all_children_sorted())) == 6
        if plat == platform_a:
            assert "c" in diff.children
            assert "d" in diff.children
            diff_a = diff.get_child(equals="a")
            assert isinstance(diff_a, HConfigChild)
            assert "a4" in diff_a.children
            assert "a5" in diff_a.children
            diff_d = diff.get_child(equals="d")
            assert isinstance(diff_d, HConfigChild)
            assert "d1" in diff_d.children

    acl_rc = HConfig.from_text(
        Platform.CISCO_IOS, "ip access-list extended test\n 10 a\n 20 b"
    )
    acl_step = HConfig.from_text(
        Platform.CISCO_IOS, "ip access-list extended test\n 10 a\n 20 b\n 30 c"
    )
    assert tuple(
        c.indented_text() for c in acl_step.difference(acl_rc).all_children_sorted()
    ) == ("ip access-list extended test", "  30 c")

    acl_only = HConfig.from_text(
        Platform.CISCO_IOS, "ip access-list extended test\n 10 permit ip any any"
    )
    assert (
        acl_only.difference(HConfig.from_text(Platform.CISCO_IOS)).get_child(
            equals="ip access-list extended test"
        )
        is not None
    )

    running = HConfig.from_text(
        Platform.CISCO_IOS,
        "interface GigabitEthernet0/0\nlogging console\n"
        "default interface GigabitEthernet0/1",
    )
    target = HConfig.from_text(Platform.CISCO_IOS, "interface GigabitEthernet0/0")
    diff2 = running.difference(target)
    assert diff2.get_child(equals="logging console") is not None
    assert diff2.get_child(startswith="default") is None


@pytest.mark.parametrize(
    ("platform", "running_text", "change_text", "present", "absent"),
    (
        (
            Platform.CISCO_IOS,
            "interface GigabitEthernet0/0",
            "no interface GigabitEthernet0/0",
            (),
            ("interface GigabitEthernet0/0",),
        ),
        (
            Platform.CISCO_IOS,
            "no logging console",
            "logging console",
            ("logging console",),
            ("no logging console",),
        ),
        (
            Platform.CISCO_IOS,
            "no ip routing",
            "ip routing",
            (),
            ("ip routing", "no ip routing"),
        ),
        (
            Platform.CISCO_IOS,
            "hostname router1\ninterface GigabitEthernet0/0",
            "hostname router2",
            ("hostname router2", "interface GigabitEthernet0/0"),
            (),
        ),
    ),
)
def test_future_negation_and_preservation(
    platform: Platform,
    running_text: str,
    change_text: str,
    present: tuple[str, ...],
    absent: tuple[str, ...],
) -> None:
    future = HConfig.from_text(platform, running_text).future(
        HConfig.from_text(platform, change_text)
    )
    for line in present:
        assert future.get_child(equals=line) is not None
    for line in absent:
        assert future.get_child(equals=line) is None


def test_future_with_idempotent_command() -> None:
    running = HConfig.from_text(
        Platform.HP_PROCURVE, "interface 1/1\n  untagged vlan 1"
    )
    change = HConfig.from_text(Platform.HP_PROCURVE, "interface 1/1\n  untagged vlan 2")
    future_if = running.future(change).get_child(equals="interface 1/1")
    assert future_if is not None
    assert future_if.get_child(equals="untagged vlan 2") is not None


@pytest.mark.parametrize(
    ("platform", "lines", "expected"),
    (
        (
            Platform.CISCO_XR,
            (
                "route-policy TEST",
                "prefix-set TEST",
                "policy-map TEST",
                "class-map TEST",
                "community-set TEST",
                "extcommunity-set TEST",
                "template TEST",
            ),
            True,
        ),
        (
            Platform.CISCO_XR,
            ("interface GigabitEthernet0/0/0/0", "router bgp 65000"),
            False,
        ),
        (
            Platform.CISCO_IOS,
            (
                "interface GigabitEthernet0/0",
                "router ospf 1",
                "line vty 0 4",
                "hostname TEST",
                "ntp server 10.0.0.1",
            ),
            False,
        ),
        (Platform.GENERIC, ("section test",), False),
    ),
)
def test_sectional_exit_text_parent_level(
    platform: Platform, lines: tuple[str, ...], *, expected: bool
) -> None:
    config = HConfig.from_text(platform)
    for line in lines:
        assert config.add_child(line).sectional_exit_text_parent_level is expected


def test_sectional_exit_text_parent_level_nested_and_indentation() -> None:
    config = HConfig.from_text(Platform.CISCO_XR)
    rp = config.add_child("route-policy TEST")
    nested = rp.add_child("if destination in (192.0.2.0/24) then")
    assert rp.sectional_exit_text_parent_level is True
    assert nested.sectional_exit_text_parent_level is False

    rp2 = HConfig.from_text(Platform.CISCO_XR)
    sec = rp2.add_child("route-policy TEST")
    sec.add_child("set local-preference 200")
    sec.add_child("pass")
    lines = list(rp2.lines(sectional_exiting=True))
    assert lines[-1] == "end-policy"
    assert not lines[-1].startswith(" ")


def test_remediation_does_not_mutate_inputs() -> None:
    """remediation() must not modify the running or generated configs (#224)."""
    running = HConfig.from_text(
        Platform.CISCO_IOS,
        "hostname old\ninterface GigabitEthernet0/0\n description keep\n shutdown\n",
    )
    generated = HConfig.from_text(
        Platform.CISCO_IOS,
        "hostname new\ninterface GigabitEthernet0/0\n description keep\n"
        " ip address 10.0.0.1 255.255.255.0\n",
    )
    running_before, generated_before = running.to_lines(), generated.to_lines()
    running.remediation(generated)
    assert running.to_lines() == running_before
    assert generated.to_lines() == generated_before


@pytest.mark.parametrize(
    ("platform", "running_text", "change_text", "prune", "expected"),
    (
        (
            Platform.ARISTA_EOS,
            (
                "router bgp 65000\n   neighbor 10.0.0.1 peer group PEERS\n"
                "   neighbor 10.0.0.1 description spine1\n"
            ),
            (
                "router bgp 65000\n no neighbor 10.0.0.1 peer group PEERS\n"
                " no neighbor 10.0.0.1 description spine1\n"
            ),
            False,
            ("router bgp 65000",),
        ),
        (
            Platform.ARISTA_EOS,
            "router bgp 65000\n   neighbor 10.0.0.1 description spine1\n",
            "router bgp 65000\n no neighbor 10.0.0.1 description stale-value\n",
            False,
            ("router bgp 65000", "  no neighbor 10.0.0.1 description stale-value"),
        ),
        (
            Platform.ARISTA_EOS,
            "interface Ethernet1\n   description foo\n   switchport access vlan 10\n",
            "interface Ethernet1\n no description\n",
            False,
            ("interface Ethernet1", "  switchport access vlan 10"),
        ),
        (
            Platform.ARISTA_EOS,
            "interface Ethernet1\n   switchport access vlan 10\n",
            "interface Ethernet1\n no description\n",
            False,
            ("interface Ethernet1", "  no description", "  switchport access vlan 10"),
        ),
        (
            Platform.CISCO_XR,
            "router static\n address-family ipv4 unicast\n  192.0.2.0/24 Null0\n",
            "router static\n address-family ipv4 unicast\n  no 192.0.2.0/24 Null0\n",
            True,
            (),
        ),
        (
            Platform.CISCO_XR,
            "router static\n address-family ipv4 unicast\n  192.0.2.0/24 Null0\n",
            "router static\n address-family ipv4 unicast\n  no 192.0.2.0/24 Null0\n",
            False,
            ("router static", "  address-family ipv4 unicast"),
        ),
        (
            Platform.CISCO_XR,
            "interface GigabitEthernet0/0/0/0\n",
            "hostname r1\n",
            True,
            ("hostname r1", "interface GigabitEthernet0/0/0/0"),
        ),
    ),
)
def test_future_edge_cases_and_pruning(
    platform: Platform,
    running_text: str,
    change_text: str,
    *,
    prune: bool,
    expected: tuple[str, ...],
) -> None:
    """Verify future() value/shorthand negations and branch pruning (#269)."""
    future = HConfig.from_text(platform, running_text).future(
        HConfig.from_text(platform, change_text), prune_empty_branches=prune
    )
    assert future.to_lines() == expected


def test_future_with_report_scenarios() -> None:
    """Verify FutureReport unresolved negations, idempotency replacements, and pruning (#285)."""
    # Unresolved negation + survives pruning
    for prune in (False, True):
        running = HConfig.from_text(
            Platform.ARISTA_EOS, "interface Ethernet1\n   switchport access vlan 10\n"
        )
        change = HConfig.from_text(
            Platform.ARISTA_EOS, "interface Ethernet1\n no description\n"
        )
        future, report = running.future_with_report(change, prune_empty_branches=prune)
        assert len(report.unresolved_negations) == 1
        assert tuple(report.unresolved_negations[0].path()) == (
            "interface Ethernet1",
            "no description",
        )
        iface = future.get_child(equals="interface Ethernet1")
        assert iface is not None
        assert report.unresolved_negations[0] is iface.get_child(
            equals="no description"
        )
        assert not report.idempotency_replacements

    # Clean change produces empty report
    _, clean_report = HConfig.from_text(
        Platform.ARISTA_EOS,
        "router bgp 65000\n   neighbor 10.0.0.1 peer group PEERS\n"
        "interface Ethernet1\n   description foo\n   switchport access vlan 10\n",
    ).future_with_report(
        HConfig.from_text(
            Platform.ARISTA_EOS,
            "router bgp 65000\n no neighbor 10.0.0.1 peer group PEERS\n"
            "interface Ethernet1\n no description\n",
        )
    )
    assert not clean_report.unresolved_negations
    assert not clean_report.idempotency_replacements

    # Stale-valued negation records idempotency replacement; positive update does not
    future_rep, rep_report = HConfig.from_text(
        Platform.ARISTA_EOS,
        "router bgp 65000\n   neighbor 10.0.0.1 description spine1\n",
    ).future_with_report(
        HConfig.from_text(
            Platform.ARISTA_EOS,
            "router bgp 65000\n no neighbor 10.0.0.1 description stale-value\n",
        )
    )
    bgp = future_rep.get_child(equals="router bgp 65000")
    assert bgp is not None
    rendered = bgp.get_child(equals="no neighbor 10.0.0.1 description stale-value")
    assert rendered is not None
    assert rep_report.idempotency_replacements == (rendered,)
    assert not rep_report.unresolved_negations

    future_pos, pos_report = HConfig.from_text(
        Platform.ARISTA_EOS,
        "router bgp 65000\n   neighbor 10.0.0.1 description spine1\n",
    ).future_with_report(
        HConfig.from_text(
            Platform.ARISTA_EOS,
            "router bgp 65000\n neighbor 10.0.0.1 description new-value\n",
        )
    )
    assert future_pos.to_lines() == (
        "router bgp 65000",
        "  neighbor 10.0.0.1 description new-value",
    )
    assert not pos_report.unresolved_negations
    assert not pos_report.idempotency_replacements


def test_future_with_report_accumulation_parity_and_immutability() -> None:
    """Verify multi-section accumulation, future() parity, and frozen report (#285)."""
    # Accumulates across sections
    _, multi_report = HConfig.from_text(
        Platform.ARISTA_EOS,
        "interface Ethernet1\n   switchport access vlan 10\n"
        "interface Ethernet2\n   switchport access vlan 20\n",
    ).future_with_report(
        HConfig.from_text(
            Platform.ARISTA_EOS,
            "interface Ethernet1\n no description\ninterface Ethernet2\n no shutdown\n",
        )
    )
    assert tuple(tuple(n.path()) for n in multi_report.unresolved_negations) == (
        ("interface Ethernet1", "no description"),
        ("interface Ethernet2", "no shutdown"),
    )

    # Output matches future() and FutureReport is frozen
    running_text = (
        "router bgp 65000\n   neighbor 10.0.0.1 peer group PEERS\n"
        "   neighbor 10.0.0.1 description spine1\ninterface Ethernet1\n   description foo\n"
    )
    change_text = (
        "router bgp 65000\n no neighbor 10.0.0.1 peer group PEERS\n"
        " no neighbor 10.0.0.1 description stale-value\n"
        "interface Ethernet1\n no description\n no shutdown\n"
    )
    for prune in (False, True):
        r = HConfig.from_text(Platform.ARISTA_EOS, running_text)
        c = HConfig.from_text(Platform.ARISTA_EOS, change_text)
        expected = r.future(c, prune_empty_branches=prune).to_lines()
        fut, _ = r.future_with_report(c, prune_empty_branches=prune)
        assert fut.to_lines() == expected

    frozen = FutureReport(unresolved_negations=(), idempotency_replacements=())
    with pytest.raises(FrozenInstanceError):
        frozen.unresolved_negations = ()  # type: ignore[misc]
