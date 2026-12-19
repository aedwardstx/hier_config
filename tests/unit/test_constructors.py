"""Tests for hier_config/constructors.py."""

from pathlib import Path

import pytest

from hier_config import get_hconfig_driver, get_hconfig_view
from hier_config.constructors import (
    _load_from_string_lines,  # pyright: ignore[reportPrivateUsage]
)
from hier_config.exceptions import DriverNotFoundError, InvalidConfigError
from hier_config.models import Platform
from hier_config.platforms.arista_eos.view import HConfigViewAristaEOS
from hier_config.platforms.cisco_ios.driver import HConfigDriverCiscoIOS
from hier_config.platforms.cisco_ios.view import HConfigViewCiscoIOS
from hier_config.platforms.cisco_nxos.view import HConfigViewCiscoNXOS
from hier_config.platforms.cisco_xr.view import HConfigViewCiscoIOSXR
from hier_config.platforms.hp_procurve.view import HConfigViewHPProcurve
from hier_config.root import HConfig


def test_driver_and_view_resolution() -> None:
    """Test driver/view lookup errors, built-in dispatch, inheritance, and overrides."""
    with pytest.raises(
        DriverNotFoundError, match="Unsupported platform: invalid_platform"
    ):
        get_hconfig_driver("invalid_platform")

    forti_cfg = HConfig(driver=get_hconfig_driver(Platform.FORTINET_FORTIOS))
    with pytest.raises(
        DriverNotFoundError,
        match="No view registered for driver: HConfigDriverFortinetFortiOS",
    ):
        get_hconfig_view(forti_cfg)

    for platform, view_cls in (
        (Platform.ARISTA_EOS, HConfigViewAristaEOS),
        (Platform.CISCO_IOS, HConfigViewCiscoIOS),
        (Platform.CISCO_NXOS, HConfigViewCiscoNXOS),
        (Platform.CISCO_XR, HConfigViewCiscoIOSXR),
        (Platform.HP_PROCURVE, HConfigViewHPProcurve),
    ):
        assert isinstance(
            get_hconfig_view(HConfig(driver=get_hconfig_driver(platform))), view_cls
        )

    class ExtendedIOSDriver(HConfigDriverCiscoIOS):
        """Driver subclass without its own view_class."""

    assert isinstance(
        get_hconfig_view(HConfig(driver=ExtendedIOSDriver())), HConfigViewCiscoIOS
    )

    class CustomView(HConfigViewCiscoIOS):  # pylint: disable=too-few-public-methods
        """User-defined view."""

    class CustomDriver(HConfigDriverCiscoIOS):
        """User-defined driver registering its own view."""

        view_class = CustomView

    assert isinstance(get_hconfig_view(HConfig(driver=CustomDriver())), CustomView)


def test_loading_from_path_and_lines(tmp_path: Path) -> None:
    """Test loading HConfig from a Path object and from line sequences."""
    lines = [
        "hostname router1",
        "interface GigabitEthernet0/0",
        " description test",
    ]
    path = tmp_path / "config.conf"
    path.write_text("\n".join(lines), encoding="utf-8")

    driver = get_hconfig_driver(Platform.CISCO_IOS)
    for result in (
        HConfig.from_text(driver, path),
        HConfig.from_lines(Platform.GENERIC, lines),
        HConfig.from_lines(driver, lines),
    ):
        assert result.get_child(startswith="hostname") is not None
        assert len(result.children) > 0


@pytest.mark.parametrize(
    ("platform", "config_text", "prefix", "needle"),
    (
        (
            Platform.CISCO_IOS,
            (
                "hostname router1\nbanner motd ^C\nThis is line 1\nThis is line 2\n^C\n"
                "interface GigabitEthernet0/0\n"
            ),
            "banner motd",
            "^C",
        ),
        (
            Platform.CISCO_IOS,
            "banner motd ^C\nLine 1\n\nLine 3\n^C\n",
            "banner motd",
            None,
        ),
        (
            Platform.CISCO_IOS,
            (
                "banner exec %\nWelcome to the router\n"
                "Unauthorized access is prohibited\nContact: admin@example.com\n%\n"
            ),
            "banner exec",
            "%",
        ),
        (
            Platform.CISCO_IOS,
            "banner motd ^C\nMessage\n^C\ninterface GigabitEthernet0/0\n",
            "banner motd",
            None,
        ),
        (
            Platform.CISCO_IOS,
            "banner login !\nUnauthorized access prohibited\n!\n",
            "banner login",
            "!",
        ),
        (
            Platform.HP_PROCURVE,
            'banner motd "\nThis is a message\n"\n',
            "banner motd",
            None,
        ),
    ),
)
def test_load_from_string_lines_banners(
    platform: Platform,
    config_text: str,
    prefix: str,
    needle: str | None,
) -> None:
    """Test banner parsing across delimiters and multiline content."""
    config = HConfig(driver=get_hconfig_driver(platform))
    _load_from_string_lines(config, config_text)
    banner = config.get_child(startswith=prefix)
    assert banner is not None
    if needle is not None:
        assert needle in banner.text


def test_load_from_string_lines_with_incomplete_banner() -> None:
    """Test incomplete banner raises InvalidConfigError."""
    config = HConfig(driver=get_hconfig_driver(Platform.CISCO_IOS))
    with pytest.raises(
        InvalidConfigError, match="we are still in a banner for some reason"
    ):
        _load_from_string_lines(
            config, "banner motd ^C\nThis is line 1\nThis is line 2\n"
        )


def test_from_dump_depths_and_nesting() -> None:
    """Test depth calculation and parent traversal when restoring from dump."""
    driver = get_hconfig_driver(Platform.CISCO_IOS)
    text = (
        "hostname router1\n"
        "interface GigabitEthernet0/0\n"
        " description test\n"
        " ip address 10.0.0.1 255.255.255.0\n"
        " no shutdown\n"
        "router bgp 65000\n"
        " address-family ipv4\n"
        "  network 10.0.0.0 mask 255.255.255.0\n"
        "  neighbor 10.0.0.2 activate\n"
        " address-family ipv6\n"
        "  network 2001:db8::/32\n"
        "interface GigabitEthernet0/1\n"
        " description another\n"
    )
    restored = HConfig.from_dump(driver, HConfig.from_text(driver, text).dump())
    assert restored.get_child(startswith="hostname") is not None

    interface = restored.get_child(startswith="interface")
    assert interface is not None
    assert interface.depth == 1
    assert all(sub.depth == 2 for sub in interface.children)

    router_bgp = restored.get_child(startswith="router bgp")
    assert router_bgp is not None
    assert router_bgp.depth == 1
    assert len(router_bgp.children) >= 2
    for af_child in router_bgp.children:
        assert af_child.depth == 2
        assert len(af_child.children) >= 1
        assert all(nested.depth == 3 for nested in af_child.children)


@pytest.mark.parametrize(
    ("raw", "pattern", "via_lines"),
    (
        (
            '<?xml version="1.0"?><config><system><name>r1</name></system></config>',
            "appears to be XML",
            False,
        ),
        ('{"system": {"config": {"hostname": "r1"}}}', "appears to be JSON", False),
        ('{"system": {"config": {"hostname": "r1"}}}', "appears to be JSON", True),
    ),
)
def test_structured_format_guards_on_text_and_paths(
    tmp_path: Path, raw: str, pattern: str, *, via_lines: bool
) -> None:
    """XML and JSON input is rejected with a clear message (#232, #302)."""
    loader = HConfig.from_lines if via_lines else HConfig.from_text
    with pytest.raises(InvalidConfigError, match=pattern):
        loader(Platform.CISCO_IOS, raw)

    if not via_lines:
        path = tmp_path / "config.dat"
        path.write_text(raw, encoding="utf-8")
        with pytest.raises(InvalidConfigError, match=pattern):
            HConfig.from_text(Platform.CISCO_IOS, path)


def test_curly_brace_junos_config_still_parses(tmp_path: Path) -> None:
    """Junos hierarchical config is not misdetected as JSON (#232, #302)."""
    junos_text = "system {\n    host-name r1;\n}\n"
    path = tmp_path / "config.conf"
    path.write_text(junos_text, encoding="utf-8")
    for source in (junos_text, path):
        config = HConfig.from_text(Platform.JUNIPER_JUNOS, source)
        assert config.get_child(equals="set system host-name r1") is not None


def test_dump_round_trip_is_idempotent_for_collapsed_vlan_list() -> None:
    """A dump holds the post-callback tree, so reloading must not re-run them (#302)."""
    config = HConfig.from_text(
        Platform.CISCO_IOS,
        "vlan 10,20\nhostname router1\ninterface Vlan10\n description users\n",
    )
    original = tuple(child.text for child in config.all_children())
    restored = HConfig.from_dump(Platform.CISCO_IOS, config.dump())
    assert tuple(child.text for child in restored.all_children()) == original
    again = HConfig.from_dump(Platform.CISCO_IOS, restored.dump())
    assert tuple(child.text for child in again.all_children()) == original
