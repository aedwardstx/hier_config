"""Tests verifying native post-load transformations and additive callback support."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from hier_config import Platform, get_hconfig
from hier_config.constructors import get_hconfig_driver

if TYPE_CHECKING:
    from hier_config.root import HConfig


@pytest.mark.parametrize(
    ("platform", "sample", "present", "absent"),
    (
        (
            Platform.CISCO_IOS,
            (
                "ip access-list extended TEST\n remark this remark is removed\n"
                " permit ip any any\n deny ip any any\n"
                "ipv6 access-list V6TEST\n sequence 10 permit ipv6 any any\n"
            ),
            (
                "  10 permit ip any any",
                "  20 deny ip any any",
                "  permit ipv6 any any",
            ),
            ("  remark this remark is removed",),
        ),
        (
            Platform.CISCO_XR,
            (
                "! a leading comment\ninterface GigabitEthernet0/0/0/0\n description core link\n!\n"
                "router bgp 65000\n bgp router-id 10.0.0.1\n"
            ),
            ("interface GigabitEthernet0/0/0/0", "router bgp 65000"),
            (),
        ),
        (
            Platform.HP_PROCURVE,
            (
                "vlan 10\n name VLAN10\n untagged 1-3\n tagged 6,7\n"
                "device-profile name PROFILE\n tagged-vlan 10,20\n"
                "aaa port-access authenticator 1-2\n"
            ),
            (
                "  tagged-vlan 10",
                "  tagged-vlan 20",
                "aaa port-access authenticator 1",
                "aaa port-access authenticator 2",
            ),
            (),
        ),
        (
            Platform.ARUBA_AOSCX,
            "interface 1/1/1\n vlan trunk allowed 10,20\n",
            ("  vlan trunk allowed 10", "  vlan trunk allowed 20"),
            (),
        ),
    ),
)
def test_native_post_load(
    platform: Platform,
    sample: str,
    present: tuple[str, ...],
    absent: tuple[str, ...],
) -> None:
    lines = get_hconfig(platform, sample).to_lines()
    for line in present:
        assert line in lines
    for line in absent:
        assert line not in lines


@pytest.mark.parametrize("platform", list(Platform))
def test_all_platforms_support_additive_callbacks(platform: Platform) -> None:
    driver = get_hconfig_driver(platform)
    call_log: list[str] = []

    def _custom_cb(config: HConfig) -> None:
        call_log.append("custom_invoked")
        config.add_child("tag-additive-test")

    driver.rules.post_load_callbacks.append(_custom_cb)
    try:  # pylint: disable=too-many-try-statements
        cfg = get_hconfig(driver, "interface Eth1\n description test\n")
        assert "custom_invoked" in call_log
        assert cfg.get_child(equals="tag-additive-test") is not None
    finally:
        driver.rules.post_load_callbacks.remove(_custom_cb)
