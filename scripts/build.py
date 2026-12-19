#!/usr/bin/env python3
from __future__ import annotations

import os
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

from typer import Typer

if TYPE_CHECKING:
    from collections.abc import Iterable

app = Typer()

DEFAULT_MCDC_PACKAGES: tuple[str, ...] = (
    "hier_config_dataplane",
    "hier_config_questions",
    "hier_config_topology",
)

_STUB_GEN_CMD = (
    "cargo run --quiet --locked --package hier_config "
    "--no-default-features --bin gen-stubs"
)


def _py_script(name: str, args: str = "") -> str:
    return f"{sys.executable} scripts/{name}{f' {args}' if args else ''}"


def _lint_commands(
    *, fix: bool = False, include_pytest: bool = False
) -> tuple[str, ...]:
    cmds: list[str] = [
        f"ruff format {'' if fix else '--check '}{_python_base_paths_str()}",
        _ruff_check_command(fix=fix, unsafe_fixes=False, statistics=False),
        f"mypy {_python_base_paths_str()}",
        f"pyright {_python_base_paths_str()}",
        _pylint_command(),
    ]
    if include_pytest:
        cmds.append(_pytest_command())
    cmds.extend(
        (
            f"yamllint {_repo_path().relative_to(Path.cwd())}",
            f"flynt {'-tc' if fix else '-d -tc -f'} {_python_base_paths_str()}",
            _py_script("check_displacement_markers.py"),
            f"{_STUB_GEN_CMD} -- --check",
            _py_script("check_native_surface.py"),
            _stubtest_command(),
            _py_script("check_stub_types.py", "--check"),
            _py_script("gen_formats_corpus.py", "--check"),
            _py_script("check_pyo3_advisories.py"),
            _py_script("check_decision_hygiene.py"),
            _py_script("generate_neutral_schema.py", "--check"),
        ),
    )
    return tuple(cmds)


@app.callback()
def callback() -> None:
    """Build tools."""


@app.command()
def lint(*, fix: bool = False) -> None:
    """Run all linters and type checkers in order of importance - returns the first non-zero exit code or zero."""
    _run_commands_threaded(_lint_commands(fix=fix, include_pytest=False))


@app.command()
def lint_and_test(*, fix: bool = False) -> None:
    """Run all code fixs in order of importance - returns the first non-zero exit code or zero."""
    _run_commands_threaded(_lint_commands(fix=fix, include_pytest=True))


@app.command()
def check_neutral_schema() -> None:
    """Verify NeutralConfig JSON Schema and TypedDicts match Rust IR sources."""
    _run(_py_script("generate_neutral_schema.py", "--check"))


@app.command()
def ruff_format(*, fix: bool = False) -> None:
    """Run Ruff linter."""
    _run(f"ruff format {'' if fix else '--check '}{_python_base_paths_str()}")


@app.command()
def ruff_check(
    *,
    fix: bool = False,
    unsafe_fixes: bool = False,
    statistics: bool = False,
) -> None:
    """Run Ruff linter."""
    _run(_ruff_check_command(fix=fix, unsafe_fixes=unsafe_fixes, statistics=statistics))


def _ruff_check_command(*, fix: bool, unsafe_fixes: bool, statistics: bool) -> str:
    flags = (
        f"{'--fix ' if fix else ''}"
        f"{'--unsafe-fixes ' if unsafe_fixes else ''}"
        f"{'--statistics ' if statistics else ''}"
    )
    return f"ruff check --output-format=concise {flags}{_python_base_paths_str()}"


@app.command()
def pytest(
    *,
    profile: bool = False,
    coverage: bool = True,
    threaded: bool = False,
) -> None:
    """Run pytest unittests."""
    _run(
        _pytest_command(profile=profile, coverage=coverage, threaded=threaded),
        environment={"COVERAGE_CORE": "sysmon"},
    )


def _pytest_command(
    *,
    profile: bool = False,
    coverage: bool = True,
    threaded: bool = False,
) -> str:
    parts = ["pytest"]
    if profile:
        parts.append("--profile --profile-svg")
    if coverage:
        parts.append("--cov=hier_config --cov-fail-under=95 --cov-report=term-missing")
    if threaded:
        parts.append("-n auto")
    return " ".join(parts)


@app.command()
def check_displacement_markers() -> None:
    """Validate @pytest.mark.displaced_by targets."""
    _run(_py_script("check_displacement_markers.py"))


@app.command()
def generate_stubs() -> None:
    """Generate the canonical native stub from current PyO3 binding metadata."""
    _run(_STUB_GEN_CMD)


@app.command()
def check_stubs() -> None:
    """Fail on generated-stub drift without rewriting the committed artifact."""
    _run(f"{_STUB_GEN_CMD} -- --check")


@app.command()
def stubtest() -> None:
    """Fail when the type stubs disagree with the objects they describe."""
    _run(_stubtest_command())


def _stubtest_command() -> str:
    return (
        f"{sys.executable} -m mypy.stubtest"
        " --mypy-config-file pyproject.toml"
        " --ignore-disjoint-bases"
        " --allowlist tests/typing/stubtest-allowlist.txt"
        " hier_config"
    )


@app.command()
def check_stub_types() -> None:
    """Fail when a declared return type contradicts what the extension returns."""
    _run(_py_script("check_stub_types.py", "--check"))


@app.command()
def check_formats_corpus() -> None:
    """Compare formats with frozen reference and native regression snapshots."""
    _run(_py_script("gen_formats_corpus.py", "--check"))


@app.command()
def rust_coverage(*, fail_under: int = 90) -> None:
    """Run cargo-llvm-cov on hier_config_core with a line coverage floor."""
    _run(
        f"cargo llvm-cov --locked --package hier_config_core --fail-under-lines={fail_under}",
    )


def _run_checked(args: list[str]) -> None:
    print(f"\n======== {' '.join(args)} ========\n")  # ruff:ignore[print]
    result = subprocess.run(args, check=False)  # ruff:ignore[subprocess-without-shell-equals-true]
    if result.returncode != 0:
        sys.exit(result.returncode)


def _check_scenario_report(
    *,
    mode: str,
    ignore_regex: str,
    fail_under: float | None,
) -> None:
    report_cmd = [
        "cargo",
        "llvm-cov",
        "report",
        "--ignore-filename-regex",
        ignore_regex,
        "--json",
        "--summary-only",
    ]
    print(f"\n======== {' '.join(report_cmd)} ========\n")  # ruff:ignore[print]
    report = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        report_cmd,
        check=False,
        capture_output=True,
        text=True,
    )
    if report.returncode != 0:
        sys.stderr.write(report.stderr)
        sys.exit(report.returncode)

    checker_cmd = [
        sys.executable,
        "scripts/check_scenario_coverage.py",
        "--mode",
        mode,
        *(["--aggregate-floor", str(fail_under)] if fail_under is not None else []),
    ]
    check_res = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        checker_cmd,
        input=report.stdout,
        check=False,
        text=True,
    )
    if check_res.returncode != 0:
        sys.exit(check_res.returncode)


@app.command()
def scenario_coverage(
    *,
    pure_fail_under: float | None = None,
    combined_fail_under: float | None = None,
) -> None:
    """Run pure declarative JSON (6 modeling crates) + combined (all 8 crates) coverage."""
    _run_checked(["cargo", "llvm-cov", "clean", "--workspace"])
    base_ignore = (
        "(/tests/|/benches/|crates/hier_config_py/|crates/hier_config_batfish_compat/"
    )
    runs = (
        (
            "declarative_scenarios",
            "pure",
            f"{base_ignore}|crates/hier_config_core/|crates/hier_config_simd/)",
            pure_fail_under,
        ),
        (
            "engine_and_api_invariants",
            "combined",
            f"{base_ignore})",
            combined_fail_under,
        ),
    )
    for test_target, mode, ignore_regex, fail_under in runs:
        _run_checked(
            [
                "cargo",
                "llvm-cov",
                "--no-report",
                "--locked",
                "--package",
                "hier_config_questions",
                "--test",
                test_target,
            ],
        )
        _check_scenario_report(
            mode=mode,
            ignore_regex=ignore_regex,
            fail_under=fail_under,
        )


@app.command()
def yamllint() -> None:
    """Run yamllint to check YAML syntax."""
    _run(f"yamllint {_repo_path().relative_to(Path.cwd())}")


@app.command()
def pylint() -> None:
    """Run pylint linter."""
    _run(_pylint_command())


def _pylint_command() -> str:
    sources = (
        source
        for path in _python_base_paths()
        for source in (path.rglob("*.py") if path.is_dir() else (path,))
    )
    return f"pylint {' '.join(str(source) for source in sorted(sources))}"


@app.command()
def mypy() -> None:
    """Run mypy type checker."""
    _run(f"mypy {_python_base_paths_str()}")


@app.command()
def pyright() -> None:
    """Run pyright type checker."""
    _run(f"pyright {_python_base_paths_str()}")


@app.command()
def flynt(*, fix: bool = False) -> None:
    """Run flynt to enforce the use of f-strings."""
    _run(f"flynt {'-tc' if fix else '-d -tc -f'} {_python_base_paths_str()}")


@cache
def _python_base_paths_str() -> str:
    return " ".join(str(p) for p in _python_base_paths())


def _python_base_paths() -> Iterable[Path]:
    yield from (f.relative_to(Path.cwd()) for f in _project_base_paths("*.py"))


def _project_base_paths(glob: str) -> Iterable[Path]:
    for base_dir in ("hier_config", "_hier_config_rust", "tests", "scripts"):
        base_path = _repo_path().joinpath(base_dir)
        if not base_path.exists():
            message = f"{base_path=} does not exist"
            raise FileNotFoundError(message)
        if next(base_path.glob(glob), None):
            yield base_path
    yield from _repo_path().glob(glob)


def _run_commands_threaded(commands: tuple[str, ...]) -> NoReturn:
    return_codes: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=len(commands)) as executor:
        for future in as_completed(
            executor.submit(_run_for_thread, command) for command in commands
        ):
            command, return_code, output = future.result()
            if return_code:
                print(output)  # ruff:ignore[print]
            return_codes[command] = return_code

    failed = [(cmd, rc) for cmd, rc in return_codes.items() if rc != 0]
    for cmd, rc in failed:
        print(f"{cmd.split()[0]} -> {rc}")  # ruff:ignore[print]
    if failed:
        sys.exit(1)
    print("No issues found")  # ruff:ignore[print]
    sys.exit()


def _run(
    command: str,
    *,
    check: bool = True,
    environment: dict[str, str] | None = None,
) -> int:
    print(f"\n======== {command} ========\n")  # ruff:ignore[print]
    my_env = os.environ.copy()
    if environment:
        my_env.update(environment)
    result = subprocess.run(command.split(), check=False, env=my_env)  # ruff:ignore[subprocess-without-shell-equals-true]
    if check:
        sys.exit(result.returncode)
    return result.returncode


def _run_for_thread(command: str) -> tuple[str, int, str]:
    print(f"Running: {command}")  # ruff:ignore[print]
    result = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        command.split(),
        check=False,
        capture_output=True,
    )
    output = (
        f"\n======== {command} ========\n"
        f"{result.stdout.decode()}\n{result.stderr.decode()}"
    )
    return command, result.returncode, output


@app.command()
def mcdc(
    *,
    package: list[str] | None = None,
    html: bool = False,
    json_output: str | None = None,
    toolchain: str = "nightly",
) -> None:
    """Run optional local nightly Rust MC/DC coverage diagnostics (not required in CI)."""
    selected = tuple(package) if package else DEFAULT_MCDC_PACKAGES
    pkg_flags = " ".join(f"--package {pkg}" for pkg in selected)
    parts = [f"cargo +{toolchain} llvm-cov --branch --locked {pkg_flags}"]
    if html:
        parts.append("--html")
    if json_output is not None:
        parts.append(f"--json --output-path {json_output}")
    _run(" ".join(parts))


@cache
def _repo_path() -> Path:
    return Path(__file__).parents[1]


def main() -> None:
    app()


if __name__ == "__main__":
    main()
