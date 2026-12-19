"""Tests for the Python-level platform helper functions."""

import pytest

from hier_config import Platform, get_hconfig
from hier_config.platforms import functions
from hier_config.platforms.functions import convert_to_set_commands, expand_range
from hier_config.platforms.utils import split_vlan_id_lists


@pytest.mark.parametrize(
    ("spec", "expected"),
    (("10,10-12", (10, 11, 12)), ("1-3,7", (1, 2, 3, 7))),
)
def test_expand_range_valid(spec: str, expected: tuple[int, ...]) -> None:
    assert expand_range(spec) == expected


@pytest.mark.parametrize("spec", ("1-2-3", "a", "5-1"))
def test_expand_range_rejects_malformed_segments(spec: str) -> None:
    with pytest.raises(ValueError, match=r".*"):
        expand_range(spec)


@pytest.mark.parametrize(
    ("lines", "deep", "expected"),
    (
        (
            ("vlan 1,10", "vlan 20-22"),
            False,
            ("vlan 1", "vlan 10", "vlan 20", "vlan 21", "vlan 22"),
        ),
        (("vlan 10",), False, ("vlan 10",)),
        (("vlan 10,20", "name legacy"), True, ("vlan 10,20", "  name legacy")),
        (("vlan 1-2-3",), False, ("vlan 1-2-3",)),
    ),
)
def test_split_vlan_id_lists(
    lines: tuple[str, ...], *, deep: bool, expected: tuple[str, ...]
) -> None:
    config = get_hconfig(Platform.CISCO_IOS)
    if deep:
        config.add_children_deep(lines)
    else:
        for line in lines:
            config.add_child(line)
    split_vlan_id_lists(config)
    assert config.dump_simple() == expected


def test_convert_to_set_commands_python_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_raw = (
        "system {\n    host-name router1;\n    services {\n        ssh;\n    }\n}\n"
        "set interfaces ge-0/0/0 unit 0"
    )
    native_result = convert_to_set_commands(config_raw)
    monkeypatch.setattr(functions, "_convert_to_set_commands_rust", None)
    fallback_result = convert_to_set_commands(config_raw)
    assert fallback_result == native_result
    for expected in (
        "set system host-name router1",
        "set system services ssh",
        "set interfaces ge-0/0/0 unit 0",
    ):
        assert expected in fallback_result
    assert (
        convert_to_set_commands("\n\nsystem {\n\n    host-name r1;\n}\n")
        == "set system host-name r1"
    )
