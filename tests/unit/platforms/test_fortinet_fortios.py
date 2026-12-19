import pytest

from hier_config import HConfig, Platform, WorkflowRemediation, get_hconfig_fast_load
from hier_config.child import HConfigChild


def _remediation(running: str, intended: str) -> tuple[str, ...]:
    workflow = WorkflowRemediation(
        get_hconfig_fast_load(Platform.FORTINET_FORTIOS, running),
        get_hconfig_fast_load(Platform.FORTINET_FORTIOS, intended),
    )
    return workflow.remediation_config.dump_simple()


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        ("unset description", "set description"),
        ('set description "Port 1"', "unset description"),
        ("set", "set"),
    ),
)
def test_negation(raw: str, expected: str) -> None:
    """FortiOS toggles `set`/`unset`, drops values on `unset`, and keeps bare `set` (#225)."""
    config = HConfig.from_text(Platform.FORTINET_FORTIOS)
    assert HConfigChild(config, raw).negate().text == expected


def test_same_attribute_is_replaced_not_negated() -> None:
    """Two `set` commands for the same attribute are idempotent (#225)."""
    assert _remediation(
        "config system dns\n    set primary 192.0.2.1\nend",
        "config system dns\n    set primary 192.0.2.3\nend",
    ) == ("config system dns", "  set primary 192.0.2.3")


def test_different_attribute_is_negated_then_set() -> None:
    """`set` commands for different attributes are not idempotent (#225)."""
    assert _remediation(
        "config system dns\n    set primary 192.0.2.1\nend",
        "config system dns\n    set secondary 192.0.2.3\nend",
    ) == ("config system dns", "  unset primary", "  set secondary 192.0.2.3")
