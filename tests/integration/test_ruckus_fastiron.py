import re

import pytest

from hier_config import HConfig, Platform, WorkflowRemediation
from hier_config.platforms.ruckus_fastiron.functions import fastiron_expand_ports


def _load(lines: tuple[str, ...]) -> HConfig:
    return HConfig.from_lines(Platform.RUCKUS_FASTIRON, lines)


def _assert_rollback_restores(
    running_config: HConfig,
    remediation: HConfig,
) -> None:
    """Prove the change can be backed out, per docs/dev/testing.md."""
    running_after = running_config.future(remediation)
    rollback = running_after.remediation(running_config)
    running_after_rollback = running_after.future(rollback)
    assert not tuple(running_config.unified_diff(running_after_rollback))


def _ordered_remediation(
    running_config: HConfig,
    generated_config: HConfig,
) -> tuple[str, ...]:
    """Remediation as WorkflowRemediation emits it, i.e. with ordering applied."""
    return WorkflowRemediation(
        running_config, generated_config
    ).remediation_config.to_lines()


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        pytest.param(
            "SW01#sh run\nCurrent configuration:\n!\nver 08.0.30rT311\n!\n"
            "hostname SW01\n!\nend\n",
            ("hostname SW01",),
            id="per-line-sub-strips-banner-noise",
        ),
        pytest.param(
            "stack unit 1\n module 1 icx6450-48-port-management-module\n"
            " priority 128\nstack enable\nhostname SW01\n",
            ("hostname SW01",),
            id="stack-config-stripped",
        ),
        pytest.param(
            "vlan 101 name USERS by port\n tagged ethe 1/1/1 to 1/1/3 ethe 1/2/4\n"
            " untagged ethe 2/1/1\n",
            (
                "vlan 101",
                " untagged ethe 2/1/1",
                " vlan 101 name USERS by port",
                " tagged ethe 1/1/1",
                " tagged ethe 1/1/2",
                " tagged ethe 1/1/3",
                " tagged ethe 1/2/4",
            ),
            id="vlan-membership-expanded-per-port",
        ),
        pytest.param(
            "vlan 101\n tagged ethe 1/1/1\nhostname SW01\n"
            "vlan 101 name USERS by port\n router-interface ve 101\n",
            (
                "vlan 101",
                " tagged ethe 1/1/1",
                " vlan 101 name USERS by port",
                " router-interface ve 101",
                "hostname SW01",
            ),
            id="split-vlan-blocks-merged",
        ),
        pytest.param(
            "vlan 101 name USERS by port\n tagged ethe 1/1/1 to 2/1/3\n",
            (
                "vlan 101",
                " tagged ethe 1/1/1 to 2/1/3",
                " vlan 101 name USERS by port",
            ),
            id="unparsable-vlan-membership-left-alone",
        ),
        pytest.param(
            'lag "TEST" static id 100\n ports ethernet 1/1/12 to 1/1/14\n'
            " primary-port 1/1/12\n deploy\n",
            (
                'lag "TEST" static id 100',
                " primary-port 1/1/12",
                " deploy",
                " ports ethernet 1/1/12",
                " ports ethernet 1/1/13",
                " ports ethernet 1/1/14",
            ),
            id="lag-member-list-expanded-per-port",
        ),
        pytest.param(
            'lag "TEST" static id 100\n ports ethernet 1/1/11 to 2/1/12\n deploy\n',
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/11 to 2/1/12",
                " deploy",
            ),
            id="unparsable-lag-member-line-left-alone",
        ),
    ),
)
def test_fastiron_parsing(text: str, expected: tuple[str, ...]) -> None:
    assert HConfig.from_text(Platform.RUCKUS_FASTIRON, text).to_lines() == expected


@pytest.mark.parametrize(
    ("running", "generated", "expected", "check_rollback"),
    (
        pytest.param(
            (
                "stack unit 1",
                " module 1 icx6450-48-port-management-module",
                " priority 128",
                "stack enable",
                "hostname SW01",
            ),
            ("hostname SW01",),
            (),
            False,
            id="stack-config-not-remediated",
        ),
        pytest.param(
            (
                "vlan 101 name USERS by port",
                " tagged ethe 1/1/1",
                " router-interface ve 101",
            ),
            (
                "vlan 101",
                " tagged ethe 1/1/1",
                "vlan 101 name USERS by port",
                " router-interface ve 101",
            ),
            (),
            False,
            id="split-vlan-blocks-no-diff",
        ),
        pytest.param(
            ("vlan 101 name USERS by port", " tagged ethe 1/1/1 to 1/1/4"),
            ("vlan 101 name USERS by port", " tagged ethe 1/1/1 to 1/1/3"),
            ("vlan 101", " no tagged ethe 1/1/4"),
            False,
            id="single-port-change-only-touches-that-port",
        ),
        pytest.param(
            ("vlan 20 by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20 name USERS by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20", " vlan 20 name USERS by port"),
            True,
            id="naming-an-unnamed-vlan",
        ),
        pytest.param(
            ("vlan 20 name USERS by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20 by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20", " vlan 20 by port"),
            True,
            id="removing-a-vlan-name",
        ),
        pytest.param(
            ("vlan 20 name OLD by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20 name NEW by port", " tagged ethe 1/1/1 to 1/1/2"),
            ("vlan 20", " vlan 20 name NEW by port"),
            True,
            id="renaming-a-vlan-20",
        ),
        pytest.param(
            ("vlan 101 name OLD by port", " tagged ethe 1/1/1"),
            ("vlan 101 name NEW by port", " tagged ethe 1/1/1"),
            ("vlan 101", " vlan 101 name NEW by port"),
            True,
            id="vlan-rename-does-not-delete",
        ),
        pytest.param(
            ('lag "CORE_UPLINK" static id 10', " port-name OLD ethernet 1/1/31"),
            ('lag "CORE_UPLINK" static id 10', " port-name NEW ethernet 1/1/31"),
            ('lag "CORE_UPLINK" static id 10', " port-name NEW ethernet 1/1/31"),
            False,
            id="lag-member-description-idempotent",
        ),
        pytest.param(
            (
                "interface ve 106",
                " ip address 10.0.0.1 255.255.255.0",
                " ip address 10.0.1.1 255.255.255.0",
            ),
            ("interface ve 106", " ip address 10.0.0.1 255.255.255.0"),
            ("interface ve 106", " no ip address 10.0.1.1 255.255.255.0"),
            True,
            id="ip-addresses-diffed-one-line-at-a-time",
        ),
        pytest.param(
            ("interface ve 106", " ip address 10.0.0.1 255.255.255.0"),
            ("interface ve 106", " ip address 10.0.1.1 255.255.255.0"),
            (
                "interface ve 106",
                " no ip address 10.0.0.1 255.255.255.0",
                " ip address 10.0.1.1 255.255.255.0",
            ),
            True,
            id="changing-ip-address-removes-old-one",
        ),
        pytest.param(
            ("interface ethernet 1/1/1", " port-name OLD"),
            ("interface ethernet 1/1/1", " port-name NEW"),
            ("interface ethernet 1/1/1", " port-name NEW"),
            False,
            id="port-name-idempotent",
        ),
        pytest.param(
            ("interface ethernet 1/1/1", " dual-mode 101"),
            ("interface ethernet 1/1/1", " dual-mode 102"),
            ("interface ethernet 1/1/1", " no dual-mode 101", " dual-mode 102"),
            False,
            id="dual-mode-change-negates-old-vlan",
        ),
        pytest.param(
            (
                "ip access-list extended TEST-EXT",
                " permit ip host 1.1.1.1 any log",
                " permit ip host 3.3.3.3 any log",
            ),
            (
                "ip access-list extended TEST-EXT",
                " permit ip host 1.1.1.1 any log",
                " permit ip host 2.2.2.2 any log",
                " permit ip host 3.3.3.3 any log",
            ),
            (
                "no ip access-list extended TEST-EXT",
                "ip access-list extended TEST-EXT",
                " permit ip host 1.1.1.1 any log",
                " permit ip host 2.2.2.2 any log",
                " permit ip host 3.3.3.3 any log",
            ),
            True,
            id="changed-acl-rebuilt",
        ),
        pytest.param(
            ('lag "TEST" static id 100', " ports ethernet 1/1/12", " deploy"),
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/12 to 1/1/13",
                " deploy",
            ),
            ('lag "TEST" static id 100', " ports ethernet 1/1/13"),
            False,
            id="adding-lag-member-no-rewrite",
        ),
    ),
)
def test_fastiron_remediation(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
    *,
    check_rollback: bool,
) -> None:
    running_config = _load(running)
    remediation = running_config.remediation(_load(generated))
    assert remediation.to_lines() == expected
    if check_rollback:
        _assert_rollback_restores(running_config, remediation)


@pytest.mark.parametrize(
    ("running", "generated", "present", "absent"),
    (
        pytest.param(
            ("vlan 101 name USERS by port", " tagged ethe 1/1/1"),
            ("hostname SW01",),
            "no vlan 101",
            "no vlan 101 name USERS by port",
            id="vlan-negation-drops-inline-name",
        ),
        pytest.param(
            ('lag "CORE_UPLINK" static id 10', " ports ethernet 1/1/31", " deploy"),
            ("hostname SW01",),
            'no lag "CORE_UPLINK"',
            None,
            id="lag-negation-drops-static-id",
        ),
        pytest.param(
            ("interface ethernet 1/1/1", " port-name OLD"),
            ("interface ethernet 1/1/1", " loop-detection"),
            " no port-name",
            None,
            id="port-name-negation-takes-no-arg",
        ),
    ),
)
def test_fastiron_negation_forms(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    present: str,
    absent: str | None,
) -> None:
    lines = _load(running).remediation(_load(generated)).to_lines()
    assert present in lines
    if absent is not None:
        assert absent not in lines


@pytest.mark.parametrize(
    ("running", "generated", "pairs", "last_line", "check_rollback"),
    (
        pytest.param(
            (
                "vlan 101 name OLD by port",
                " untagged ethe 1/1/1",
                "vlan 102 name NEW by port",
            ),
            (
                "vlan 101 name OLD by port",
                "vlan 102 name NEW by port",
                " untagged ethe 1/1/1",
            ),
            ((" no untagged ethe 1/1/1", " untagged ethe 1/1/1"),),
            None,
            False,
            id="untagged-port-move-removes-before-adds",
        ),
        pytest.param(
            (
                "vlan 101 name USERS by port",
                " untagged ethe 1/1/1",
                "interface ethernet 1/1/2",
                " port-name OLD",
            ),
            (
                "vlan 101 name USERS by port",
                " untagged ethe 1/1/1",
                " untagged ethe 1/1/2",
            ),
            (("no interface ethernet 1/1/2", " untagged ethe 1/1/2"),),
            None,
            False,
            id="interface-reset-before-repopulate",
        ),
        pytest.param(
            ("interface ethernet 1/1/11",),
            (
                "interface ethernet 1/1/11",
                " mac filter-group 20",
                "mac filter 20 permit bbbb.bbbb.bbbb 0000.0000.0000 any",
            ),
            (
                (
                    "mac filter 20 permit bbbb.bbbb.bbbb 0000.0000.0000 any",
                    " mac filter-group 20",
                ),
            ),
            None,
            False,
            id="mac-filter-created-before-bind-binding-first",
        ),
        pytest.param(
            ("interface ethernet 1/1/11",),
            (
                "mac filter 20 permit bbbb.bbbb.bbbb 0000.0000.0000 any",
                "interface ethernet 1/1/11",
                " mac filter-group 20",
            ),
            (
                (
                    "mac filter 20 permit bbbb.bbbb.bbbb 0000.0000.0000 any",
                    " mac filter-group 20",
                ),
            ),
            None,
            False,
            id="mac-filter-created-before-bind-filter-first",
        ),
        pytest.param(
            (
                "mac filter 10 permit aaaa.aaaa.aaaa 0000.0000.0000 any",
                "interface ethernet 1/1/11",
                " mac filter-group 10",
            ),
            ("interface ethernet 1/1/11",),
            (
                (
                    " no mac filter-group 10",
                    "no mac filter 10 permit aaaa.aaaa.aaaa 0000.0000.0000 any",
                ),
            ),
            None,
            False,
            id="mac-filter-unbound-before-removed",
        ),
        pytest.param(
            ("interface ve 106", " ip address 10.0.0.1/24"),
            (
                "ip access-list extended NEW",
                " permit ip host 1.1.1.1 any",
                "interface ve 106",
                " ip address 10.0.0.1/24",
                " ip access-group NEW in",
            ),
            (("ip access-list extended NEW", " ip access-group NEW in"),),
            None,
            False,
            id="new-acl-before-interface-bind",
        ),
        pytest.param(
            (
                "ip access-list extended TEST-EXT",
                " permit ip host 1.1.1.1 any log",
                "interface ve 106",
                " ip access-group TEST-EXT in",
            ),
            ("interface ve 106",),
            (
                (
                    "no ip access-list extended TEST-EXT",
                    " no ip access-group TEST-EXT in",
                ),
            ),
            None,
            False,
            id="deleted-acl-before-unbind",
        ),
        pytest.param(
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/11 to 1/1/12",
                " primary-port 1/1/11",
            ),
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/12",
                " primary-port 1/1/12",
            ),
            ((" primary-port 1/1/12", " no ports ethernet 1/1/11"),),
            None,
            False,
            id="lag-primary-moves-before-old-member-dropped",
        ),
        pytest.param(
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/11",
                " primary-port 1/1/11",
                " deploy",
            ),
            (
                'lag "TEST" static id 100',
                " ports ethernet 1/1/12",
                " primary-port 1/1/12",
            ),
            (
                (" no deploy", " primary-port 1/1/12"),
                (" no deploy", " no ports ethernet 1/1/11"),
            ),
            None,
            False,
            id="lag-undeploy-wraps-section",
        ),
        pytest.param(
            ("ip access-list extended TEST-EXT", " permit ip host 1.1.1.1 any log"),
            (
                "ip access-list extended TEST-EXT",
                " permit ip host 1.1.1.1 any log",
                " permit ip host 2.2.2.2 any log",
            ),
            (
                (
                    "no ip access-list extended TEST-EXT",
                    "ip access-list extended TEST-EXT",
                ),
            ),
            " permit ip host 2.2.2.2 any log",
            False,
            id="acl-rebuild-negates-before-recreates",
        ),
        pytest.param(
            (
                "ip access-list extended OLD",
                " permit ip host 1.1.1.1 any",
                "mac filter 10 permit aaaa.aaaa.aaaa 0000.0000.0000 any",
                "interface ve 106",
                " ip access-group OLD in",
                "interface ethernet 1/1/11",
                " mac filter-group 10",
            ),
            (
                "ip access-list extended NEW",
                " permit ip host 2.2.2.2 any",
                "interface ve 106",
                " ip access-group NEW in",
                "interface ethernet 1/1/11",
            ),
            (
                ("no ip access-list extended OLD", "ip access-list extended NEW"),
                ("ip access-list extended NEW", " ip access-group NEW in"),
                (
                    " no mac filter-group 10",
                    "no mac filter 10 permit aaaa.aaaa.aaaa 0000.0000.0000 any",
                ),
            ),
            None,
            True,
            id="acl-and-mac-filter-ordering-compose",
        ),
    ),
)
def test_fastiron_ordering(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    pairs: tuple[tuple[str, str], ...],
    last_line: str | None,
    *,
    check_rollback: bool,
) -> None:
    running_config = _load(running)
    generated_config = _load(generated)
    lines = _ordered_remediation(running_config, generated_config)
    for earlier, later in pairs:
        assert lines.index(earlier) < lines.index(later)
    if last_line is not None:
        assert lines[-1] == last_line
    if check_rollback:
        _assert_rollback_restores(
            running_config, running_config.remediation(generated_config)
        )


def test_round_trip_against_real_configs(
    fastiron_running_config: str,
    fastiron_generated_config: str,
) -> None:
    """Round trip over a stacked ICX 6450 pair running the L2 (`S`) image."""
    running_config = HConfig.from_text(
        Platform.RUCKUS_FASTIRON, fastiron_running_config
    )
    remediation = running_config.remediation(
        HConfig.from_text(Platform.RUCKUS_FASTIRON, fastiron_generated_config)
    )
    assert remediation.to_lines()
    _assert_rollback_restores(running_config, remediation)


def test_round_trip_against_real_l3_configs(
    fastiron_l3_running_config: str,
    fastiron_l3_generated_config: str,
) -> None:
    """Round trip over an ICX 6650 pair running the L3 (`R`) image."""
    running_config = HConfig.from_text(
        Platform.RUCKUS_FASTIRON, fastiron_l3_running_config
    )
    assert running_config.get_child(startswith="lag ")
    assert tuple(running_config.get_children(startswith="interface ve "))
    remediation = running_config.remediation(
        HConfig.from_text(Platform.RUCKUS_FASTIRON, fastiron_l3_generated_config)
    )
    assert remediation.to_lines()
    _assert_rollback_restores(running_config, remediation)


@pytest.mark.parametrize(
    ("words", "expected_message"),
    (
        (("ethe", "1/1/1", "to", "1/2/3"), "spans multiple slots"),
        (("ethe", "1/1", "to", "1/1/3"), "unsupported port range"),
        (("ethe", "1/1/1/1", "to", "1/1/1/3"), "unsupported port range"),
        (("ethe", "1/1/x", "to", "1/1/3"), "unsupported port range"),
        (("ethe", "1/1/1", "to", "1/1/y"), "unsupported port range"),
        (("ethe", "1/1/-1", "to", "1/1/3"), "unsupported port range"),
        (("ethe", "1/1/\u00b2", "to", "1/1/3"), "unsupported port range"),
        (("ethe", "1/1/8", "to", "1/1/2"), "reversed port range"),
        (("1/1/1",), "unexpected token"),
        (("ethe", "1/1/1", "ethe"), "ended after a port keyword"),
        (("ethe", "1/1/1", "to"), "ended after 'to'"),
        ((), "empty port specification"),
    ),
)
def test_malformed_port_specifications_are_rejected(
    words: tuple[str, ...],
    expected_message: str,
) -> None:
    with pytest.raises(ValueError, match=re.escape(expected_message)):
        fastiron_expand_ports(words)


@pytest.mark.parametrize(
    ("words", "expected"),
    (
        (("ethe", "1/1/1"), ("1/1/1",)),
        (("ethernet", "1/1/1"), ("1/1/1",)),
        (("ethe", "1/1/1", "to", "1/1/3"), ("1/1/1", "1/1/2", "1/1/3")),
        (("ethe", "1/1/1", "to", "1/1/1"), ("1/1/1",)),
        (("ethe", "1/1/1", "ethe", "1/1/1"), ("1/1/1",)),
        (("ethe", "1/1", "to", "1/3"), ("1/1", "1/2", "1/3")),
        (
            ("ethe", "1/1/1", "to", "1/1/2", "ethe", "1/2/4"),
            ("1/1/1", "1/1/2", "1/2/4"),
        ),
        (
            ("ethe", "1/2/4", "ethe", "1/1/1", "to", "1/1/2"),
            ("1/2/4", "1/1/1", "1/1/2"),
        ),
    ),
)
def test_well_formed_port_specifications_are_expanded(
    words: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    assert fastiron_expand_ports(words) == expected
