"""Unit tests for the Cisco IOS-XR platform driver."""

import pytest

from hier_config import HConfig
from hier_config.models import Platform
from hier_config.platforms.cisco_xr.driver import (
    HConfigDriverCiscoIOSXR,
    fixup_xr_comments,
)


def test_multiple_groups_no_duplicate_child_error() -> None:
    """Multiple group blocks don't raise DuplicateChildError (#209)."""
    config_text = (
        "hostname router1\n"
        "group core\n interface 'Bundle-Ether.*'\n  mtu 9188\n !\nend-group\n"
        "group edge\n interface 'Bundle-Ether.*'\n  mtu 9092\n !\nend-group\n"
    )
    children = [
        c.text for c in HConfig.from_text(Platform.CISCO_XR, config_text).children
    ]
    assert {"hostname router1", "group core", "group edge"} <= set(children)


@pytest.mark.parametrize(
    ("lines", "section", "parent_level", "expected"),
    (
        (
            ("route-policy TEST", "  set local-preference 200", "  pass"),
            "route-policy TEST",
            True,
            ("route-policy TEST", "  set local-preference 200", "  pass", "end-policy"),
        ),
        (
            ("prefix-set TEST_PREFIX", "  192.0.2.0/24", "  198.51.100.0/24"),
            "prefix-set TEST_PREFIX",
            True,
            (
                "prefix-set TEST_PREFIX",
                "  192.0.2.0/24",
                "  198.51.100.0/24",
                "end-set",
            ),
        ),
        (
            ("policy-map TEST_POLICY", "  class TEST_CLASS", "    set precedence 5"),
            "policy-map TEST_POLICY",
            True,
            (
                "policy-map TEST_POLICY",
                "  class TEST_CLASS",
                "    set precedence 5",
                "    exit",
                "end-policy-map",
            ),
        ),
        (
            ("class-map match-any TEST_CLASS", "  match access-group TEST_ACL"),
            "class-map match-any TEST_CLASS",
            True,
            (
                "class-map match-any TEST_CLASS",
                "  match access-group TEST_ACL",
                "end-class-map",
            ),
        ),
        (
            ("community-set TEST_COMM", "  65001:100", "  65001:200"),
            "community-set TEST_COMM",
            True,
            ("community-set TEST_COMM", "  65001:100", "  65001:200", "end-set"),
        ),
        (
            ("extcommunity-set rt TEST_RT", "  1:100", "  2:200"),
            "extcommunity-set rt TEST_RT",
            True,
            ("extcommunity-set rt TEST_RT", "  1:100", "  2:200", "end-set"),
        ),
        (
            ("template TEST_TEMPLATE", "  description test template"),
            "template TEST_TEMPLATE",
            True,
            ("template TEST_TEMPLATE", "  description test template", "end-template"),
        ),
        (
            (
                "interface GigabitEthernet0/0/0/0",
                "  description test interface",
                "  ipv4 address 192.0.2.1 255.255.255.0",
            ),
            "interface GigabitEthernet0/0/0/0",
            False,
            (
                "interface GigabitEthernet0/0/0/0",
                "  description test interface",
                "  ipv4 address 192.0.2.1 255.255.255.0",
                "  root",
            ),
        ),
        (
            (
                "router bgp 65000",
                "  bgp router-id 192.0.2.1",
                "  address-family ipv4 unicast",
            ),
            "router bgp 65000",
            False,
            (
                "router bgp 65000",
                "  bgp router-id 192.0.2.1",
                "  address-family ipv4 unicast",
                "  root",
            ),
        ),
    ),
)
def test_sectional_exit_text_levels(
    lines: tuple[str, ...],
    section: str,
    *,
    parent_level: bool,
    expected: tuple[str, ...],
) -> None:
    """Verify IOS-XR parent-level vs current-level sectional exit rendering."""
    config = HConfig.from_lines(Platform.CISCO_XR, lines)
    node = config.get_child(equals=section)
    assert node is not None
    assert node.sectional_exit_text_parent_level is parent_level
    assert config.to_lines(sectional_exiting=True) == expected


def test_sectional_exit_text_multiple_sections() -> None:
    """Test multiple sections with different exit text level behaviors."""
    config = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            "route-policy TEST1",
            "  pass",
            "!",
            "interface GigabitEthernet0/0/0/0",
            "  description test",
            "!",
            "prefix-set TEST_PREFIX",
            "  192.0.2.0/24",
        ),
    )
    for section, expected_parent in (
        ("route-policy TEST1", True),
        ("interface GigabitEthernet0/0/0/0", False),
        ("prefix-set TEST_PREFIX", True),
    ):
        node = config.get_child(equals=section)
        assert node is not None
        assert node.sectional_exit_text_parent_level is expected_parent

    assert config.to_lines(sectional_exiting=True) == (
        "route-policy TEST1",
        "  pass",
        "end-policy",
        "interface GigabitEthernet0/0/0/0",
        "  description test",
        "  root",
        "prefix-set TEST_PREFIX",
        "  192.0.2.0/24",
        "end-set",
    )


def test_indented_bang_section_separators_no_duplicate_child_error() -> None:
    """Indented ! section separators don't raise DuplicateChildError (#231)."""
    config_text = (
        "telemetry model-driven\n"
        " destination-group DEST-GROUP-1\n"
        "  address-family ipv4 10.0.0.1 port 57000\n"
        "   encoding self-describing-gpb\n   protocol tcp\n  !\n !\n"
        " destination-group DEST-GROUP-2\n"
        "  address-family ipv4 10.0.0.2 port 57000\n"
        "   encoding self-describing-gpb\n   protocol tcp\n  !\n !\n"
        " sensor-group SENSOR-1\n"
        "  sensor-path openconfig-platform:components/component/cpu\n"
        "  sensor-path openconfig-platform:components/component/memory\n !\n"
        " sensor-group SENSOR-2\n"
        "  sensor-path openconfig-interfaces:interfaces/interface/state/counters\n"
        " !\n!\n"
    )
    telemetry = HConfig.from_text(Platform.CISCO_XR, config_text).get_child(
        equals="telemetry model-driven"
    )
    assert telemetry is not None
    assert {
        "destination-group DEST-GROUP-1",
        "destination-group DEST-GROUP-2",
        "sensor-group SENSOR-1",
        "sensor-group SENSOR-2",
    } <= {c.text for c in telemetry.children}


_NO_COMMENTS: set[str] = set()


@pytest.mark.parametrize(
    ("text", "expected_comments", "use_fast_load"),
    (
        (
            (
                "router isis backbone\n"
                " ! ISIS network number should be encoded with 0-padded loopback IP\n"
                " net 49.0001.1921.2022.0222.00\n"
            ),
            {"ISIS network number should be encoded with 0-padded loopback IP"},
            False,
        ),
        (
            (
                "router isis backbone\n ! first comment\n ! second comment\n"
                " net 49.0001.1921.2022.0222.00\n"
            ),
            {"first comment", "second comment"},
            False,
        ),
        (
            "router isis backbone\n ! loopback comment\n net 49.0001.0000.0000.0001.00\n",
            {"loopback comment"},
            True,
        ),
        (
            (
                "router isis backbone\n ! !important note about ISIS\n"
                " net 49.0001.1921.2022.0222.00\n"
            ),
            {"!important note about ISIS"},
            False,
        ),
        (
            (
                "router isis backbone\n net 49.0001.1921.2022.0222.00\n"
                " ! trailing comment with no following sibling\n"
            ),
            _NO_COMMENTS,
            False,
        ),
    ),
)
def test_xr_inline_comments(
    text: str, expected_comments: set[str], *, use_fast_load: bool
) -> None:
    """IOS-XR inline ! comments attach to the next sibling and never become children."""
    config = (
        HConfig.from_lines(Platform.CISCO_XR, tuple(text.splitlines()))
        if use_fast_load
        else HConfig.from_text(Platform.CISCO_XR, text)
    )
    router_isis = config.get_child(equals="router isis backbone")
    assert router_isis is not None
    assert all(not c.text.startswith("!") for c in router_isis.all_children())
    net_child = router_isis.get_child(startswith="net ")
    assert net_child is not None
    assert net_child.comments == expected_comments


def test_xr_bang_delimiters_and_hash_comments_stripped() -> None:
    """Top-level ! delimiters and # comments are stripped."""
    config = HConfig.from_text(
        Platform.CISCO_XR,
        "hostname router1\n!\n# this should be stripped\n"
        "interface GigabitEthernet0/0/0/0\n description test\n!\n",
    )
    children = [c.text for c in config.children]
    assert "hostname router1" in children
    assert "interface GigabitEthernet0/0/0/0" in children
    assert "!" not in children
    assert all(not c.text.startswith("#") for c in config.all_children())


def test_default_post_load_callbacks_are_public() -> None:
    """Built-in XR post-load callbacks are public and pinned by identity (#286)."""
    assert fixup_xr_comments in HConfigDriverCiscoIOSXR().rules.post_load_callbacks
