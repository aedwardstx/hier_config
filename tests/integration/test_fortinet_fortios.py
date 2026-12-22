import pytest

from hier_config import HConfig
from hier_config.models import Platform


def _forti_block(
    desc: str | None, status: str, secondary: str | None
) -> tuple[str, ...]:
    return (
        "config system interface",
        "  edit port1",
        *((f"    set description '{desc}'",) if desc is not None else ()),
        f"    set status {status}",
        "  next",
        "end",
        "config system dns",
        "  set primary 192.0.2.1",
        *((f"  set secondary {secondary}",) if secondary is not None else ()),
        "end",
    )


@pytest.mark.parametrize(
    ("running", "generated", "expected"),
    (
        (
            _forti_block("Port 1", "down", "192.0.2.2"),
            _forti_block(None, "down", None),
            (
                "config system interface",
                "  edit port1",
                "    unset description",
                "    next",
                "  end",
                "config system dns",
                "  unset secondary",
                "  end",
            ),
        ),
        (
            _forti_block("Old Description", "up", "192.0.2.2"),
            _forti_block("New Description", "up", "192.0.2.3"),
            (
                "config system interface",
                "  edit port1",
                "    set description 'New Description'",
                "    next",
                "  end",
                "config system dns",
                "  set secondary 192.0.2.3",
                "  end",
            ),
        ),
    ),
)
def test_fortios_remediation(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    remediation = HConfig.from_lines(Platform.FORTINET_FORTIOS, running).remediation(
        HConfig.from_lines(Platform.FORTINET_FORTIOS, generated)
    )
    assert remediation.to_lines(sectional_exiting=True) == expected


def test_future() -> None:
    running = HConfig.from_text(Platform.FORTINET_FORTIOS)
    remediation = HConfig.from_lines(
        Platform.FORTINET_FORTIOS,
        (
            "config system interface",
            "  edit port2",
            "    set description 'Port 2'",
            "    set status up",
            "  next",
            "end",
        ),
    )
    assert not tuple(remediation.unified_diff(running.future(remediation)))
