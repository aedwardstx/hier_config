"""Regression tests for the installed-wheel diagnostic validator."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from scripts.check_wheel_typing import (
    Diagnostic,
    expected_diagnostics,
    parse_mypy,
    parse_pyright,
    run_isolated,
    validate_diagnostics,
)


def test_negative_and_positive_contracts() -> None:
    expected = frozenset(
        (
            Diagnostic("negative.py", 4, "arg-type"),
            Diagnostic("negative.py", 8, "assignment"),
        )
    )
    assert not validate_diagnostics(expected, expected, 1)
    assert validate_diagnostics(expected, frozenset(), 1)
    assert validate_diagnostics(expected, expected, 0)
    assert validate_diagnostics(expected, expected, 2)
    assert validate_diagnostics(
        expected,
        frozenset(
            (
                Diagnostic("negative.py", 4, "arg-type"),
                Diagnostic("negative.py", 8, "import-not-found"),
            )
        ),
        1,
    )
    assert validate_diagnostics(
        expected, expected | {Diagnostic("positive.py", 3, "assignment")}, 1
    )

    assert not validate_diagnostics(frozenset(), frozenset(), 0)
    assert validate_diagnostics(frozenset(), frozenset(), 1)
    assert validate_diagnostics(
        frozenset(), frozenset((Diagnostic("positive.py", 3, "assignment"),)), 0
    )


def test_mypy_and_pyright_parsers() -> None:
    mypy_out = (
        "/consumer/negative.py:4: error: Argument 1 has incompatible type  [arg-type]\n"
        "/consumer/negative.py:4: note: See documentation\n"
        "Found 1 error in 1 file (checked 1 source file)\n"
    )
    assert parse_mypy(mypy_out) == frozenset(
        (Diagnostic("negative.py", 4, "arg-type"),)
    )
    assert not parse_mypy("Success: no issues found in 1 source file\n")
    with pytest.raises(ValueError, match="did not analyze"):
        parse_mypy("")

    pyright_out = json.dumps(
        {
            "generalDiagnostics": [
                {
                    "file": "/consumer/negative.py",
                    "severity": "error",
                    "range": {"start": {"line": 7, "character": 0}},
                    "rule": "reportAssignmentType",
                }
            ],
            "summary": {"filesAnalyzed": 1},
        }
    )
    assert parse_pyright(pyright_out) == frozenset(
        (Diagnostic("negative.py", 8, "reportAssignmentType"),)
    )
    with pytest.raises(ValueError, match="did not analyze"):
        parse_pyright('{"generalDiagnostics": [], "summary": {"filesAnalyzed": 0}}')


@pytest.mark.parametrize("output", ("not json", "{}", '{"generalDiagnostics":[{}]}'))
def test_pyright_parser_rejects_malformed_results(output: str) -> None:
    with pytest.raises((TypeError, ValueError), match=r"Expecting|Missing"):
        parse_pyright(output)


def test_contract_markers_and_isolated_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = tmp_path / "negative.py"
    fixture.write_text(
        "first\nbad()  # error: mypy=arg-type pyright=reportArgumentType\n",
        encoding="utf-8",
    )
    assert expected_diagnostics(fixture, "mypy") == frozenset(
        (Diagnostic("negative.py", 2, "arg-type"),)
    )
    assert expected_diagnostics(fixture, "pyright") == frozenset(
        (Diagnostic("negative.py", 2, "reportArgumentType"),)
    )

    fixture.write_text(
        "bad()  # error: mypy=call-overload pyright=reportCallIssue,reportArgumentType\n",
        encoding="utf-8",
    )
    assert expected_diagnostics(fixture, "pyright") == frozenset(
        (
            Diagnostic("negative.py", 1, "reportCallIssue"),
            Diagnostic("negative.py", 1, "reportArgumentType"),
        )
    )

    for variable in ("PYTHONPATH", "MYPYPATH", "PYTHONHOME"):
        monkeypatch.setenv(variable, str(Path.cwd()))
    result = run_isolated(
        Path(sys.executable),
        (
            "-c",
            (
                "import os, sys; assert sys.flags.isolated == 1; "
                "assert not {'PYTHONPATH', 'MYPYPATH', 'PYTHONHOME'} & os.environ.keys(); print(os.getcwd())"
            ),
        ),
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).resolve() == tmp_path.resolve()
