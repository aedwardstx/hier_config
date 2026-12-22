import pytest

from hier_config import HConfig
from hier_config.models import Platform

_AAA_RUNNING = (
    "aaa port-access authenticator 1/1 tx-period 3",
    "aaa port-access authenticator 1/1 supplicant-timeout 3",
    "aaa port-access authenticator 1/1 client-limit 4",
    "aaa port-access mac-based 1/1 addr-limit 4",
    "aaa port-access mac-based 1/1 logoff-period 3",
    'aaa port-access 1/1 critical-auth user-role "allowall"',
)
_AAA_GENERATED = (
    "aaa port-access authenticator 1/1 tx-period 4",
    "aaa port-access authenticator 1/1 supplicant-timeout 4",
    "aaa port-access authenticator 1/1 client-limit 5",
    "aaa port-access mac-based 1/1 addr-limit 5",
    "aaa port-access mac-based 1/1 logoff-period 4",
    'aaa port-access 1/1 critical-auth user-role "allownone"',
)


@pytest.mark.parametrize(
    ("running", "generated", "expected"),
    (
        (
            _AAA_RUNNING,
            (),
            (
                "aaa port-access authenticator 1/1 tx-period 30",
                "aaa port-access authenticator 1/1 supplicant-timeout 30",
                "no aaa port-access authenticator 1/1 client-limit",
                "aaa port-access mac-based 1/1 addr-limit 1",
                "aaa port-access mac-based 1/1 logoff-period 300",
                "no aaa port-access 1/1 critical-auth user-role",
            ),
        ),
        (_AAA_RUNNING, _AAA_GENERATED, _AAA_GENERATED),
        (
            ("interface 1/1", "   speed-duplex auto"),
            ("interface 1/1",),
            ("interface 1/1", "  no speed-duplex auto"),
        ),
        (
            ("interface 1/1", "   disable"),
            ("interface 1/1",),
            ("interface 1/1", "  enable"),
        ),
    ),
)
def test_hp_procurve_remediation(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    running_config = HConfig.from_lines(Platform.HP_PROCURVE, running)
    generated_config = (
        HConfig.from_lines(Platform.HP_PROCURVE, generated)
        if generated
        else HConfig.from_text(Platform.HP_PROCURVE)
    )
    assert running_config.remediation(generated_config).to_lines() == expected


def test_future() -> None:
    running_config = HConfig.from_text(Platform.HP_PROCURVE)
    remediation_config = HConfig.from_lines(
        Platform.HP_PROCURVE,
        (
            "aaa port-access authenticator 3/34",
            "aaa port-access authenticator 3/34 tx-period 10",
            "aaa port-access authenticator 3/34 supplicant-timeout 10",
            "aaa port-access authenticator 3/34 client-limit 2",
            "aaa port-access mac-based 3/34",
            "aaa port-access mac-based 3/34 addr-limit 2",
            'aaa port-access 3/34 critical-auth user-role "allowall"',
        ),
    )
    future_config = running_config.future(remediation_config)
    assert not tuple(remediation_config.unified_diff(future_config))
