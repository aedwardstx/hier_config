"""Test full configuration workflows in a circular way."""

import pytest

from hier_config import HConfig, WorkflowRemediation
from hier_config.models import Platform


def _render_sorted(config: HConfig) -> str:
    return "\n".join(
        line.indented_text() for line in config.all_children_sorted()
    ).strip()


def _non_negated_lines(config: HConfig) -> set[str]:
    return {
        line.indented_text()
        for line in config.all_children_sorted()
        if not line.indented_text().strip().startswith(("no ", "delete "))
    }


@pytest.mark.parametrize(
    ("platform", "fixture_prefix"),
    (
        (Platform.ARUBA_AOSCX, "aruba_aoscx"),
        (Platform.CISCO_IOS, "ios"),
        (Platform.ARISTA_EOS, "eos"),
        (Platform.CISCO_NXOS, "nxos"),
        (Platform.CISCO_XR, "iosxr"),
        (Platform.JUNIPER_JUNOS, "junos"),
        (Platform.VYOS, "vyos"),
        (Platform.FORTINET_FORTIOS, "fortios"),
        (Platform.HP_COMWARE5, "comware5"),
        (Platform.HP_PROCURVE, "procurve"),
    ),
)
def test_circular_workflow(
    platform: Platform,
    fixture_prefix: str,
    request: pytest.FixtureRequest,
) -> None:
    """Validate load -> remediate -> future -> rollback -> rollback_future."""
    running_text: str = request.getfixturevalue(f"{fixture_prefix}_running_config")
    generated_text: str = request.getfixturevalue(f"{fixture_prefix}_generated_config")
    expected_remediation: str = request.getfixturevalue(
        f"{fixture_prefix}_remediation_config"
    )
    expected_rollback: str = request.getfixturevalue(
        f"{fixture_prefix}_rollback_config"
    )

    running_config = HConfig.from_text(platform, running_text)
    generated_config = HConfig.from_text(platform, generated_text)
    assert running_config.children
    assert generated_config.children
    assert _render_sorted(running_config) == running_text.strip()
    assert _render_sorted(generated_config) == generated_text.strip()

    workflow = WorkflowRemediation(running_config, generated_config)
    remediation_config = workflow.remediation_config
    assert _render_sorted(remediation_config) == expected_remediation.strip()

    future_config = running_config.future(remediation_config)
    assert not (
        _non_negated_lines(generated_config) - _non_negated_lines(future_config)
    )

    rollback_config = workflow.rollback_config
    assert _render_sorted(rollback_config) == expected_rollback.strip()

    rollback_future_config = future_config.future(rollback_config)
    assert not (
        _non_negated_lines(running_config) - _non_negated_lines(rollback_future_config)
    )
