"""Fixtures for the integration test suite."""

import json
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import venv
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from scripts.generate_v3_baseline import V3_VERSION


def _fixture_file_read(filename: str) -> str:
    """Read a fixture file from the fixtures directory."""
    return str(
        Path(__file__)
        .resolve()
        .parent.joinpath("fixtures")
        .joinpath(filename)
        .read_text(encoding="utf8"),
    )


def _make_config_fixture(filename: str) -> object:
    @pytest.fixture(scope="module")
    def _fixture() -> str:
        return _fixture_file_read(filename)

    return _fixture


_FIXTURE_FILES: dict[str, str] = {
    "fastiron_running_config": "fastiron_running.conf",
    "fastiron_generated_config": "fastiron_generated.conf",
    "fastiron_l3_running_config": "fastiron_l3_running.conf",
    "fastiron_l3_generated_config": "fastiron_l3_generated.conf",
    **{
        f"{prefix}_{kind}_config": f"{prefix}_{kind}.conf"
        for prefix in (
            "aruba_aoscx",
            "ios",
            "eos",
            "nxos",
            "iosxr",
            "junos",
            "vyos",
            "fortios",
            "comware5",
            "procurve",
        )
        for kind in ("running", "generated", "remediation", "rollback")
    },
}
for _fixture_name, _fixture_file in _FIXTURE_FILES.items():
    globals()[_fixture_name] = _make_config_fixture(_fixture_file)


@pytest.fixture(scope="session")
def v3_output() -> dict[str, str]:
    """Run tests/integration/v3_scenarios.py inside a fresh v3 environment.

    Used only by the `v3_differential` tests, which are deselected by default,
    so the virtual environment is built only when they are selected.
    """
    scenarios = Path(__file__).resolve().parent / "v3_scenarios.py"
    fixtures = Path(__file__).resolve().parent.parent / "fixtures"

    with TemporaryDirectory(prefix="hier-config-v3-") as tmp:
        env_dir = Path(tmp) / "venv"
        venv.create(env_dir, with_pip=True)
        python = env_dir / "bin" / "python"
        subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--quiet",
                f"hier-config=={V3_VERSION}",
                # hier_config.utils imports yaml, but PyYAML is not a runtime
                # dependency of hier-config, so install it explicitly.
                "PyYAML",
            ],
            check=True,
        )
        result = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
            [str(python), str(scenarios), str(fixtures)],
            check=False,
            capture_output=True,
            text=True,
        )

    if result.returncode != 0:
        pytest.fail(f"v{V3_VERSION} scenarios failed:\n{result.stderr}")

    parsed: dict[str, str] = json.loads(result.stdout)
    return parsed
