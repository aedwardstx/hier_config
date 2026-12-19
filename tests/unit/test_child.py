"""Tests for HConfigChild functionality."""

import operator
import types
from collections.abc import Callable

import pytest

from hier_config import HConfig, HConfigChild
from hier_config.exceptions import DuplicateChildError
from hier_config.models import Instance, MatchRule, Platform


def _ios_child(
    line: str = "interface GigabitEthernet0/0",
    subline: str | None = None,
) -> tuple[HConfig, HConfigChild]:
    config = HConfig.from_text(Platform.CISCO_IOS)
    child = config.add_child(line)
    return config, (child.add_child(subline) if subline is not None else child)


def test_add_ancestor_copy_of(platform_a: Platform) -> None:
    source_config = HConfig.from_text(platform_a)
    ipv4_address = source_config.add_children_deep(
        ("interface Vlan2", "ip address 192.168.1.0/24")
    )
    destination_config = HConfig.from_text(platform_a)
    destination_config.add_ancestor_copy_of(ipv4_address)

    assert len(tuple(destination_config.all_children())) == 2
    assert isinstance(destination_config.all_children(), types.GeneratorType)


def test_depth_and_path(platform_a: Platform) -> None:
    ip_address = HConfig.from_text(platform_a).add_children_deep(
        ("interface Vlan2", "ip address 192.168.1.1 255.255.255.0"),
    )
    assert ip_address.depth == 2
    config_aaa = HConfig.from_text(platform_a).add_children_deep(("a", "aa", "aaa"))
    assert tuple(config_aaa.path()) == ("a", "aa", "aaa")


def test_get_child_and_children(platform_a: Platform) -> None:
    hier = HConfig.from_text(platform_a)
    hier.add_child("interface Vlan2")
    hier.add_child("interface Vlan3")
    child = hier.get_child(equals="interface Vlan2")
    assert child is not None
    assert child.text == "interface Vlan2"

    children = tuple(hier.get_children(startswith="interface"))
    assert len(children) == 2
    assert all(c.text.startswith("interface Vlan") for c in children)


@pytest.mark.parametrize(
    ("rules", "expected_count"),
    (
        (
            (
                MatchRule(startswith="interface Vlan"),
                MatchRule(startswith="ip address "),
            ),
            3,
        ),
        (
            (
                MatchRule(startswith="interface Vlan1"),
                MatchRule(startswith="ip address "),
            ),
            1,
        ),
        (
            (
                MatchRule(equals="interface Vlan2"),
                MatchRule(equals="ip address 192.168.2.1 255.255.255.0"),
            ),
            1,
        ),
    ),
)
def test_get_child_deep(
    platform_a: Platform,
    rules: tuple[MatchRule, ...],
    expected_count: int,
) -> None:
    hier = HConfig.from_text(platform_a)
    for idx in (1, 2, 3):
        hier.add_child(f"interface Vlan{idx}").add_children(
            (f"ip address 192.168.{idx}.1 255.255.255.0", f"description asdf{idx}"),
        )
    assert len(tuple(hier.get_children_deep(rules))) == expected_count


def test_child_deep2() -> None:
    config = HConfig.from_text(Platform.CISCO_IOS)
    for leaf in ("b", "b1", "b2"):
        config.add_children_deep(("a", leaf))
    assert (
        len(
            tuple(
                config.get_children_deep(
                    (MatchRule(startswith="a"), MatchRule(startswith="b"))
                )
            )
        )
        == 3
    )
    assert (
        len(
            tuple(
                config.get_children_deep(
                    (MatchRule(equals="a"), MatchRule(startswith="b2"))
                )
            )
        )
        == 1
    )
    assert (
        config.get_child_deep((MatchRule(equals="interface GigabitEthernet0/1"),))
        is None
    )


def test_move(platform_a: Platform, platform_b: Platform) -> None:
    hier1 = HConfig.from_text(platform_a)
    interface1 = hier1.add_child("interface Vlan2")
    interface1.add_child("192.168.0.1/30")
    assert len(tuple(hier1.all_children())) == 2

    hier2 = HConfig.from_text(platform_b)
    assert not tuple(hier2.all_children())
    interface1.move(hier2)
    assert not tuple(hier1.all_children())
    assert len(tuple(hier2.all_children())) == 2


def test_delete_variants(platform_a: Platform) -> None:
    hier = HConfig.from_text(platform_a)
    hier.add_child("interface Vlan2")
    hier.children.delete("interface Vlan2")
    assert not tuple(hier.all_children())

    hier.add_child("interface Vlan2")
    child = hier.get_child(startswith="interface")
    assert child is not None
    hier.children.delete(child)
    assert not tuple(hier.all_children())

    hier.add_child("a").delete()
    assert not hier.children


@pytest.mark.parametrize(
    ("items", "expected_total"),
    (
        (("description switch-mgmt 192.168.1.0/24", "ip address 192.168.1.1/24"), 3),
        (("description switch-mgmt 192.168.1.0/24",), 2),
    ),
)
def test_add_children(
    platform_a: Platform, items: tuple[str, ...], expected_total: int
) -> None:
    hier = HConfig.from_text(platform_a)
    hier.add_child("interface Vlan2").add_children(items)
    assert len(tuple(hier.all_children())) == expected_total


def test_add_child_and_duplicates(platform_a: Platform) -> None:
    config = HConfig.from_text(platform_a)
    interface = config.add_child("interface Vlan2")
    assert interface.depth == 1
    assert interface.text == "interface Vlan2"
    with pytest.raises(DuplicateChildError):
        config.add_child("interface Vlan2")
    assert config.children.get("interface Vlan2") is interface

    ios_cfg = HConfig.from_text(Platform.CISCO_IOS)
    with pytest.raises(ValueError, match="text was empty"):
        ios_cfg.add_child("")
    child1 = ios_cfg.add_child("interface GigabitEthernet0/0")
    with pytest.raises(DuplicateChildError, match="Found a duplicate section"):
        ios_cfg.add_child(
            "interface GigabitEthernet0/0",
            check_if_present=True,
            return_if_present=False,
        )
    assert id(
        ios_cfg.add_child("interface GigabitEthernet0/0", return_if_present=True)
    ) == id(child1)


def test_add_deep_copy_of(platform_a: Platform, platform_b: Platform) -> None:
    interface1 = HConfig.from_text(platform_a).add_child("interface Vlan2")
    interface1.add_children(
        ("description switch-mgmt-192.168.1.0/24", "ip address 192.168.1.0/24"),
    )
    hier2 = HConfig.from_text(platform_b)
    hier2.add_deep_copy_of(interface1)
    assert len(tuple(hier2.all_children())) == 3
    assert isinstance(hier2.all_children(), types.GeneratorType)


def test_indented_text_and_styles(platform_a: Platform) -> None:
    ip_address = (
        HConfig.from_text(platform_a)
        .add_child("interface Vlan2")
        .add_child("ip address 192.168.1.1 255.255.255.0")
    )
    assert ip_address.indented_text() == "  ip address 192.168.1.1 255.255.255.0"
    assert isinstance(ip_address.indented_text(), str)

    _, child = _ios_child()
    child.comments.add("test comment")
    child.comments.add("another comment")
    assert "!" not in child.indented_text(style="without_comments")
    assert "!another comment, test comment" in child.indented_text(
        style="with_comments"
    )

    child.instances.append(
        Instance(
            id=1, comments=frozenset(["instance comment"]), tags=frozenset(["tag1"])
        )
    )
    line_merged = child.indented_text(style="merged", tag="tag1")
    assert "1 instance" in line_merged
    assert "instance comment" in line_merged
    assert "1 instance" in child.indented_text(style="merged")

    child.instances.append(
        Instance(id=2, comments=frozenset(), tags=frozenset(["tag1"]))
    )
    assert "2 instances" in child.indented_text(style="merged", tag="tag1")


_EMPTY_TAGS: frozenset[str] = frozenset()


@pytest.mark.parametrize(
    ("include", "exclude", "expected"),
    (
        (frozenset(("aaa",)), _EMPTY_TAGS, ["a", "aa", "aaa"]),
        (_EMPTY_TAGS, frozenset(("aab",)), ["a", "aa", "aaa", "ab"]),
        (frozenset(("aaa",)), frozenset(("aab",)), ["a", "aa", "aaa"]),
    ),
)
def test_all_children_sorted_by_tags(
    platform_a: Platform,
    include: frozenset[str],
    exclude: frozenset[str],
    expected: list[str],
) -> None:
    config = HConfig.from_text(platform_a)
    config_a = config.add_child("a")
    config_aa = config_a.add_child("aa")
    config_a.add_child("ab")
    config_aa.add_child("aaa").add_tags("aaa")
    config_aa.add_child("aab").add_tags("aab")
    assert [
        c.text for c in config.all_children_sorted_by_tags(include, exclude)
    ] == expected


def test_all_children_and_order_weight(platform_a: Platform) -> None:
    hier = HConfig.from_text(platform_a)
    hier.add_child("interface Vlan2").add_child("standby 1 ip 10.15.11.1")
    assert len(tuple(hier.all_children_sorted())) == 2
    assert len(tuple(hier.all_children())) == 2

    hier2 = HConfig.from_text(platform_a)
    child = hier2.add_child("no vlan filter")
    hier2.set_order_weight()
    assert child.order_weight == 200


def test_tag_operations(platform_a: Platform) -> None:
    config = HConfig.from_text(platform_a)
    interface = config.add_child("interface Vlan2")
    ip_address = interface.add_child("ip address 192.168.1.1/24")
    assert not interface.tags
    assert not ip_address.tags

    ip_address.add_tags("a")
    assert "a" in config.tags
    assert "a" in interface.tags
    assert "a" in ip_address.tags
    assert "b" not in interface.tags

    interface.add_tags("c")
    assert "c" in ip_address.tags
    interface.remove_tags("c")
    assert "c" not in ip_address.tags

    ip_address.remove_tags("a")
    assert "a" not in config.tags
    assert "a" not in interface.tags
    assert "a" not in ip_address.tags

    _, desc = _ios_child(subline="description test")
    desc.add_tags(frozenset(["tag1", "tag2", "tag3"]))
    desc.remove_tags(["tag1", "tag2"])
    assert desc.tags == frozenset({"tag3"})

    ios_cfg, ios_desc = _ios_child(subline="description test")
    ios_if = ios_cfg.children["interface GigabitEthernet0/0"]
    ios_if.tags = frozenset(["production", "critical"])
    assert {"production", "critical"} <= ios_desc.tags
    ios_if.remove_tags("production")
    assert "production" not in ios_desc.tags


def test_negate_and_default(platform_a: Platform) -> None:
    config = HConfig.from_text(platform_a)
    interface = config.add_child("interface Vlan2")
    interface.negate()
    assert interface.text == "no interface Vlan2"
    assert config.children.get("no interface Vlan2") is interface

    eos_cfg = HConfig.from_text(Platform.ARISTA_EOS)
    logging_event = eos_cfg.add_child("interface Ethernet1").add_child(
        "logging event link-status"
    )
    assert logging_event.negate().text == "default logging event link-status"

    _, desc = _ios_child(subline="description test")
    assert desc.negate().text == "no description test"

    _, desc2 = _ios_child(subline="description test")
    desc2._default()  # ruff:ignore[private-member-access]  # pyright: ignore[reportPrivateUsage]
    assert desc2.text == "default description test"


def test_add_shallow_copy_of(platform_a: Platform) -> None:
    base_config = HConfig.from_text(platform_a)
    source_config = HConfig.from_text(platform_a)
    interface_a = source_config.add_child("interface Vlan2")
    interface_a.add_tags(frozenset(("ta", "tb")))
    interface_a.comments.add("ca")
    interface_a.order_weight = 200

    copied = base_config.add_shallow_copy_of(interface_a, merged=True)
    assert copied.tags == frozenset(("ta", "tb"))
    assert copied.comments == frozenset(("ca",))
    assert copied.order_weight == 200
    assert copied.instances == [
        Instance(
            id=id(interface_a.root),
            comments=frozenset(interface_a.comments),
            tags=interface_a.tags,
        ),
    ]


@pytest.mark.parametrize(
    ("include", "exclude", "expected"),
    (
        (frozenset(("a",)), frozenset(("b",)), False),
        (_EMPTY_TAGS, frozenset(("a",)), False),
        (frozenset(("a",)), _EMPTY_TAGS, True),
        (_EMPTY_TAGS, _EMPTY_TAGS, False),
    ),
)
def test_line_inclusion_test(
    platform_a: Platform,
    include: frozenset[str],
    exclude: frozenset[str],
    *,
    expected: bool,
) -> None:
    ip_ab = HConfig.from_text(platform_a).add_children_deep(
        ("interface Vlan2", "ip address 192.168.2.1/24"),
    )
    ip_ab.add_tags(frozenset(("a", "b")))
    assert ip_ab.line_inclusion_test(include, exclude) is expected


def test_repr_sectional_exit_and_is_match() -> None:
    config, interface = _ios_child()
    subchild = interface.add_child("description test")
    assert "HConfigChild(HConfig, interface GigabitEthernet0/0)" in repr(interface)
    assert "HConfigChild(HConfigChild, description test)" in repr(subchild)
    assert interface.sectional_exit == "exit"
    assert config.add_child("hostname test").sectional_exit is None

    assert interface.is_match(endswith="Ethernet0/0")
    assert not interface.is_match(endswith="Ethernet0/1")
    assert interface.is_match(contains="Gigabit")
    assert not interface.is_match(contains="FastEthernet")
    assert interface.is_match(contains=("Gigabit", "FastEthernet"))
    assert not interface.is_match(contains=("TenGigabit", "FastEthernet"))


@pytest.mark.parametrize(
    "subline",
    ("ip address 192.168.1.1 255.255.255.0", "ip access-group test in"),
)
def test_child_is_idempotent_command(subline: str) -> None:
    _, child = _ios_child(subline=subline)
    assert isinstance(child.is_idempotent_command([]), bool)


@pytest.mark.parametrize("prepopulate_delta", (False, True))
def test_child_overwrite_with(*, prepopulate_delta: bool) -> None:
    _, running_if = _ios_child()
    running_if.add_child("description old")
    _, generated_if = _ios_child()
    generated_if.add_child("description new")
    delta_config = HConfig.from_text(Platform.CISCO_IOS)
    if prepopulate_delta:
        delta_config.add_child("interface GigabitEthernet0/0")
    running_if.overwrite_with(generated_if, delta_config, negate=True)
    assert delta_config.get_child(equals="interface GigabitEthernet0/0") is not None


def test_child_add_children_deep_and_base_methods() -> None:
    config, interface = _ios_child()
    result = interface.add_children_deep(
        ["ip access-group test in", "description test"]
    )
    assert result.text == "description test"
    assert result.depth == 3
    assert interface.root is config
    assert result.root is config
    assert interface.driver is not None
    assert config.driver is not None
    assert next(iter(result.lineage())) is interface
    assert config.depth == 0
    assert isinstance(hash(interface), int)
    assert list(config) == [interface]


def test_with_tags_recursive() -> None:
    config, interface = _ios_child()
    interface.tags = frozenset(["production"])
    desc = interface.add_child("description test")
    desc.tags = frozenset(["production"])
    tagged_config = config.with_tags(frozenset(["production"]))
    tagged_if = tagged_config.get_child(equals="interface GigabitEthernet0/0")
    assert tagged_if is not None
    assert tagged_if.get_child(equals="description test") is not None


def test_child_ordering() -> None:
    config = HConfig.from_text(Platform.CISCO_IOS)
    heavy = config.add_child("interface GigabitEthernet0/0")
    light = config.add_child("interface GigabitEthernet0/1")
    peer = config.add_child("interface GigabitEthernet0/2")
    heavy.order_weight = 100
    light.order_weight = 50
    peer.order_weight = 50

    assert light < heavy
    assert not heavy < light  # pylint: disable=unneeded-not
    assert light <= heavy
    assert light <= peer
    assert heavy > light
    assert heavy >= light
    assert peer >= light
    assert not heavy <= light  # pylint: disable=unneeded-not
    assert not light > peer  # pylint: disable=unneeded-not
    assert not light >= heavy  # pylint: disable=unneeded-not


@pytest.mark.parametrize(
    "compare", (operator.lt, operator.le, operator.gt, operator.ge)
)
def test_child_ordering_against_non_child_raises_type_error(
    compare: Callable[[object, object], object],
) -> None:
    _, child = _ios_child()
    with pytest.raises(TypeError, match="not supported"):
        compare(child, 1)


def test_duplicates_allowed_on_cisco_xr() -> None:
    config = HConfig.from_text(Platform.CISCO_XR)
    route_policy = config.add_child("route-policy test")
    child1 = route_policy.add_child("if destination in test then")
    child2 = route_policy.add_child("if destination in test then")
    route_policy.add_child("if source in test then")
    assert id(child1) != id(child2)
    assert child1.text == child2.text
    assert len(tuple(route_policy.get_children(startswith="if destination"))) == 2


def test_child_hash_eq_consistency() -> None:
    """Validate Python hash/eq invariants across metadata and tags (#185)."""
    _, c1 = _ios_child()
    _, c2 = _ios_child("interface GigabitEthernet0/1")
    assert c1 != c2

    _, c3 = _ios_child()
    assert c1 == c3
    assert hash(c1) == hash(c3)

    c1.new_in_config = False
    c3.new_in_config = True
    assert c1 == c3
    assert hash(c1) == hash(c3)
    assert len({c1, c3}) == 1

    c1.order_weight = 0
    c3.order_weight = 100
    assert c1 == c3
    assert hash(c1) == hash(c3)
    lookup: dict[HConfigChild, str] = {c1: "found"}
    assert lookup[c3] == "found"

    c1.tags = frozenset({"safe"})
    c3.tags = frozenset()
    assert c1 != c3
    assert hash(c1) != hash(c3)
