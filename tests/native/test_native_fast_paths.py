"""Guards that native fast paths and additive post-load callbacks function correctly."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from hier_config import get_hconfig, get_hconfig_fast_load
from hier_config.constructors import get_hconfig_driver
from hier_config.models import Platform

if TYPE_CHECKING:
    from hier_config.root import HConfig


@pytest.mark.parametrize("platform", list(Platform), ids=lambda p: p.value)
def test_stock_driver_runs_native_post_load(platform: Platform) -> None:
    config = get_hconfig(platform, "interface Eth1\n  description x\n")
    assert any("interface Eth1" in c.text for c in config.children)


def test_custom_and_subclassed_additive_callbacks() -> None:
    raw = "ipv6 access-list V6\n sequence 10 permit ipv6 any any\n"
    driver = get_hconfig_driver(Platform.CISCO_IOS)
    executed: list[str] = []

    def _custom(config: HConfig) -> None:
        executed.append("custom_ran")
        config.add_child("interface Loopback99")

    driver.rules.post_load_callbacks.append(_custom)
    try:  # pylint: disable=too-many-try-statements
        cfg = get_hconfig(driver, raw)
        v6 = cfg.get_child(equals="ipv6 access-list V6")
        assert v6 is not None
        assert v6.get_child(equals="permit ipv6 any any") is not None
        assert "custom_ran" in executed
        assert cfg.get_child(equals="interface Loopback99") is not None

        fast_cfg = get_hconfig_fast_load(driver, ["interface Eth1", "  description x"])
        assert fast_cfg.get_child(equals="interface Eth1") is not None
        assert len(executed) == 2
    finally:
        driver.rules.post_load_callbacks.remove(_custom)

    class CustomIos(type(get_hconfig_driver(Platform.CISCO_IOS))):  # type: ignore[misc] # pylint: disable=too-few-public-methods
        """Custom driver subclass for additive callback testing."""

    sub = CustomIos()
    seen = False

    def _flag(_config: HConfig) -> None:
        nonlocal seen
        seen = True

    sub.rules.post_load_callbacks.append(_flag)
    sub_cfg = get_hconfig(sub, raw)
    assert seen is True
    v6_sub = sub_cfg.get_child(equals="ipv6 access-list V6")
    assert v6_sub is not None
    assert v6_sub.get_child(equals="permit ipv6 any any") is not None
