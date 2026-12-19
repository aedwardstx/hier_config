"""Post-load callbacks must run in the order the driver declared them (#302)."""

import pytest

from hier_config import Platform
from hier_config.constructors import (
    _core_runs_post_load,  # pyright: ignore[reportPrivateUsage]
    hconfig_from_lines,
    hconfig_from_text,
)
from hier_config.registry import get_hconfig_driver
from hier_config.root import HConfig

_ACL_CONFIG = "ip access-list extended TEST\n  permit tcp any any eq 22\n"


def _append_permit_any(config: HConfig) -> None:
    for acl in config.get_children(startswith="ip access-list "):
        acl.add_child("permit ip any any")


@pytest.mark.parametrize(
    ("position", "expected_core"),
    ((None, True), ("append", True), ("insert", False)),
)
def test_core_runs_post_load_detection(
    position: str | None, *, expected_core: bool
) -> None:
    driver = get_hconfig_driver(Platform.CISCO_IOS)
    if position == "append":
        driver.rules.post_load_callbacks.append(_append_permit_any)
    elif position == "insert":
        driver.rules.post_load_callbacks.insert(0, _append_permit_any)
    assert _core_runs_post_load(driver) is expected_core


@pytest.mark.parametrize(
    ("position", "fast", "expected"),
    (
        ("insert", False, ["10 permit tcp any any eq 22", "20 permit ip any any"]),
        ("insert", True, ["10 permit tcp any any eq 22", "20 permit ip any any"]),
        ("append", False, ["10 permit tcp any any eq 22", "permit ip any any"]),
    ),
)
def test_post_load_callback_ordering(
    position: str, *, fast: bool, expected: list[str]
) -> None:
    driver = get_hconfig_driver(Platform.CISCO_IOS)
    if position == "insert":
        driver.rules.post_load_callbacks.insert(0, _append_permit_any)
    else:
        driver.rules.post_load_callbacks.append(_append_permit_any)
    config = (
        hconfig_from_lines(driver, tuple(_ACL_CONFIG.splitlines()))
        if fast
        else hconfig_from_text(driver, _ACL_CONFIG)
    )
    acl = config.get_child(startswith="ip access-list ")
    assert acl is not None
    assert [child.text for child in acl.children] == expected
    assert all(
        not child.text.startswith(("10 10 ", "20 20 ")) for child in acl.children
    )
