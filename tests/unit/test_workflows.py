import pytest

from hier_config import HConfig, RemediationPlugin, WorkflowRemediation
from hier_config.exceptions import IncompatibleDriverError
from hier_config.models import Platform, TagRule


@pytest.fixture(name="wfr")
def workflow_remediation(
    running_config: str, generated_config: str
) -> WorkflowRemediation:
    return WorkflowRemediation(
        running_config=HConfig.from_text(Platform.CISCO_IOS, running_config),
        generated_config=HConfig.from_text(Platform.CISCO_IOS, generated_config),
    )


def test_workflow_basics_tags_and_rollback(
    wfr: WorkflowRemediation,
    tag_rules_ios: tuple[TagRule, ...],
    remediation_config_with_safe_tags: str,
    remediation_config_without_tags: str,
) -> None:
    assert wfr.running_config.children
    assert wfr.generated_config.children
    assert wfr.remediation_config.children
    assert wfr.rollback_config.children

    wfr.apply_remediation_tag_rules(tag_rules_ios)
    assert len(wfr.remediation_config.tags) > 0
    rem1 = wfr.remediation_config_filtered_text(set(), set())
    rem2 = wfr.remediation_config_filtered_text({"safe"}, set())
    assert rem1 != rem2
    assert rem1 == remediation_config_without_tags
    assert rem2 == remediation_config_with_safe_tags

    rollback_text = "\n".join(
        line.indented_text() for line in wfr.rollback_config.all_children_sorted()
    )
    assert rollback_text == (
        "no vlan 4\nno interface Vlan4\nvlan 3\n  name switch_mgmt_10.0.4.0/24\n"
        "interface Vlan2\n  no mtu 9000\n  no ip access-group TEST in\n  shutdown\n"
        "interface Vlan3\n  description switch_mgmt_10.0.4.0/24\n"
        "  ip address 10.0.4.1 255.255.0.0"
    )


def test_remediation_config_driver_mismatch() -> None:
    with pytest.raises(
        IncompatibleDriverError,
        match=r"The running and generated configs must use the same driver.",
    ):
        WorkflowRemediation(
            HConfig.from_text(Platform.CISCO_IOS, "dummy_config"),
            HConfig.from_text(Platform.JUNIPER_JUNOS, "dummy_config"),
        )


def test_remediation_transforms_and_plugins() -> None:
    class MarkerPlugin(RemediationPlugin):
        """Adds a marker line to every remediation."""

        @property
        def name(self) -> str:
            return "marker"

        def transform(self, remediation: HConfig) -> None:  # ruff:ignore[no-self-use]
            remediation.add_child("end")

    def add_marker(remediation: HConfig) -> None:
        remediation.add_child("end")

    running = HConfig.from_text(Platform.CISCO_IOS, "hostname old\n")
    generated = HConfig.from_text(Platform.CISCO_IOS, "hostname new\n")
    running.driver.rules.remediation_transform_callbacks.append(add_marker)
    assert (
        WorkflowRemediation(running, generated).remediation_config.get_child(
            equals="end"
        )
        is not None
    )

    plugin = MarkerPlugin()
    for plugins in ((plugin,), (add_marker,)):
        wf = WorkflowRemediation(
            HConfig.from_text(Platform.CISCO_IOS, "hostname old\n"),
            HConfig.from_text(Platform.CISCO_IOS, "hostname new\n"),
            plugins=plugins,
        )
        assert wf.remediation_config.get_child(equals="end") is not None
    assert not plugin.description
