"""Tests for HConfig root node behavior."""

from pathlib import Path

import pytest

from hier_config import HConfig, get_hconfig_driver
from hier_config.exceptions import DuplicateChildError
from hier_config.models import ParentAllowsDuplicateChildRule, Platform


def test_bool_hash_and_merge(platform_a: Platform, platform_b: Platform) -> None:
    assert HConfig.from_text(platform_a)
    assert hash(HConfig.from_lines(platform_a, ("interface 1/1", "  untagged vlan 5")))

    hier1 = HConfig.from_text(platform_a)
    hier1.add_child("interface Vlan2")
    hier2 = HConfig.from_text(platform_b)
    hier2.add_child("interface Vlan3")
    hier1.merge(hier2)
    assert len(tuple(hier1.all_children())) == 2


def test_load_from_file_and_text(platform_a: Platform, tmp_path: Path) -> None:
    config_text = "interface Vlan2\n ip address 1.1.1.1 255.255.255.0"
    path = tmp_path / "cfg.conf"
    path.write_text(config_text, encoding="utf8")

    driver = get_hconfig_driver(platform_a)
    assert len(tuple(HConfig.from_text(driver, path).all_children())) == 2
    assert len(tuple(HConfig.from_text(driver, config_text).all_children())) == 2


def test_dump_and_load_from_dump_and_compare(platform_a: Platform) -> None:
    hier = HConfig.from_text(platform_a)
    b2 = hier.add_children_deep(("a1", "b2"))
    b2.order_weight = 400
    b2.add_tags("test")
    b2.comments.add("test comment")
    b2.new_in_config = True

    assert hier == HConfig.from_dump(hier.driver, hier.dump())


def test_unified_diff() -> None:
    config_a = HConfig.from_text(Platform.CISCO_IOS)
    config_b = HConfig.from_text(Platform.CISCO_IOS)
    config_a.add_children_deep(("a", "aa", "aaa", "aaaa"))
    config_b.add_children_deep(("a", "aa", "aab", "aaba"))
    config_a.add_children_deep(("b", "ba", "baa"))
    config_b.add_children_deep(("b", "ba", "baa"))
    config_a.add_children_deep(("c", "ca"))
    config_b.add_child("d")

    assert tuple(config_a.unified_diff(config_b)) == (
        "a",
        "  aa",
        "    - aaa",
        "      - aaaa",
        "    + aab",
        "      + aaba",
        "- c",
        "  - ca",
        "+ d",
    )


def test_root_properties_str_eq_tags_and_len() -> None:
    """Test __str__, __eq__, properties, tags setter, __len__, and empty deep add."""
    config = HConfig.from_text(Platform.CISCO_IOS)
    assert len(config) == 0
    assert config != "not an HConfig"
    assert config.real_indent_level == -1
    assert config.parent is config
    assert config.is_leaf is False
    with pytest.raises(TypeError, match="base was an HConfig object"):
        config.add_children_deep([])

    iface = config.add_child("interface GigabitEthernet0/0")
    desc = iface.add_child("description test")
    iface.add_child("ip address 192.0.2.1 255.255.255.0")
    config.add_child("hostname router1")

    assert len(config) == 4
    assert len(iface) == 2

    str_output = str(config)
    assert "hostname router1" in str_output
    assert "interface GigabitEthernet0/0" in str_output

    config.tags = frozenset(["production", "core"])
    assert {"production", "core"} <= desc.tags

    copy = config.deep_copy()
    assert copy is not config
    assert len(tuple(copy.all_children())) == len(tuple(config.all_children()))
    copied_iface = copy.get_child(equals="interface GigabitEthernet0/0")
    assert copied_iface is not None
    assert copied_iface is not iface
    assert copy.get_child(equals="hostname router1") is not None


def test_root_duplicate_children_rules() -> None:
    """Root duplicates are denied by default and allowed when a root rule exists (#215)."""
    driver = get_hconfig_driver(Platform.GENERIC)
    driver.rules.parent_allows_duplicate_child.append(
        ParentAllowsDuplicateChildRule(match_rules=())
    )
    config = HConfig.from_text(driver)
    c1 = config.add_child("ip prefix-list PL seq 10 permit 10.0.0.0/8")
    c2 = config.add_child("ip prefix-list PL seq 10 permit 10.0.0.0/8")
    assert c1 is not c2
    assert len(config.children) == 2

    ios = HConfig.from_text(Platform.CISCO_IOS)
    ios.add_child("hostname router1")
    with pytest.raises(DuplicateChildError):
        ios.add_child("hostname router1")
