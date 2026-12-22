from __future__ import annotations

from typing import TYPE_CHECKING

from scripts.check_max_file_lines import (
    DEFAULT_MAX_CRATE_LINES,
    DEFAULT_MAX_LINES,
    find_oversized_crates,
    find_oversized_files,
    main,
)

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _write_lines(path: Path, count: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x\n" * count, encoding="utf-8")


def test_files_at_or_under_limit_pass(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write_lines(tmp_path / "crates" / "demo" / "src" / "lib.rs", DEFAULT_MAX_LINES)
    _write_lines(tmp_path / "hier_config" / "ok.py", 100)
    _write_lines(tmp_path / "tests" / "unit" / "test_ok.py", 50)
    _write_lines(tmp_path / "scripts" / "tool.py", 25)
    _write_lines(tmp_path / "crates" / "ui" / "web" / "src" / "app.tsx", 500)

    exit_code = main(["--root", str(tmp_path)])

    assert exit_code == 0
    assert not capsys.readouterr().err


def test_files_over_limit_fail_sorted_descending(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write_lines(
        tmp_path / "crates" / "demo" / "src" / "big.rs",
        DEFAULT_MAX_LINES + 1,
    )
    _write_lines(
        tmp_path / "hier_config" / "huge.py",
        DEFAULT_MAX_LINES + 250,
    )
    _write_lines(
        tmp_path / "crates" / "ui" / "web" / "src" / "widget.ts",
        DEFAULT_MAX_LINES + 10,
    )
    _write_lines(tmp_path / "crates" / "demo" / "src" / "small.rs", 42)

    exit_code = main(["--root", str(tmp_path)])
    stderr = capsys.readouterr().err

    assert exit_code == 1
    expected_lines = [
        f"({DEFAULT_MAX_LINES + 250}, 'hier_config/huge.py')",
        f"({DEFAULT_MAX_LINES + 10}, 'crates/ui/web/src/widget.ts')",
        f"({DEFAULT_MAX_LINES + 1}, 'crates/demo/src/big.rs')",
    ]
    reported = [line for line in stderr.splitlines() if line.startswith("(")]
    assert reported == expected_lines


def test_custom_max_lines_flag(tmp_path: Path) -> None:
    _write_lines(tmp_path / "scripts" / "sample.py", 12)

    assert main(["--root", str(tmp_path), "--max-lines", "12"]) == 0
    assert main(["--root", str(tmp_path), "--max-lines", "11"]) == 1


def test_generated_and_dist_directories_are_skipped(tmp_path: Path) -> None:
    oversized = DEFAULT_MAX_LINES + 500
    skipped_files = (
        tmp_path / "crates" / "demo" / "target" / "generated.rs",
        tmp_path / "crates" / "ui" / "web" / "node_modules" / "pkg" / "index.ts",
        tmp_path / "crates" / "ui" / "assets" / "dist" / "bundle.ts",
        tmp_path / "crates" / "ui" / "web" / "src" / "generated" / "api.ts",
        tmp_path / "scripts" / ".venv" / "lib" / "mod.py",
        tmp_path / "hier_config" / "__pycache__" / "cached.py",
        tmp_path / "crates" / "demo" / "notes.md",
    )
    for skipped in skipped_files:
        _write_lines(skipped, oversized)

    assert not find_oversized_files(tmp_path)
    assert main(["--root", str(tmp_path)]) == 0


def test_crate_src_line_ceiling_enforced_and_sorted_descending(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Two crates whose individual files are under DEFAULT_MAX_LINES,
    # but whose aggregate src/**/*.rs lines exceed custom --max-crate-lines.
    _write_lines(tmp_path / "crates" / "crate_a" / "src" / "lib.rs", 60)
    _write_lines(tmp_path / "crates" / "crate_a" / "src" / "sub" / "mod.rs", 55)
    _write_lines(tmp_path / "crates" / "crate_b" / "src" / "lib.rs", 70)
    _write_lines(tmp_path / "crates" / "crate_b" / "src" / "extra.rs", 80)
    # Tests outside src/ must not count toward the crate src/ ceiling.
    _write_lines(tmp_path / "crates" / "crate_ok" / "src" / "lib.rs", 90)
    _write_lines(tmp_path / "crates" / "crate_ok" / "tests" / "big_test.rs", 500)

    assert DEFAULT_MAX_CRATE_LINES == 35000
    assert find_oversized_crates(tmp_path, max_crate_lines=100) == [
        (150, "crates/crate_b/src"),
        (115, "crates/crate_a/src"),
    ]
    assert main(["--root", str(tmp_path), "--max-crate-lines", "150"]) == 0
    assert not capsys.readouterr().err

    exit_code = main(["--root", str(tmp_path), "--max-crate-lines", "100"])
    stderr = capsys.readouterr().err
    assert exit_code == 1
    reported = [line for line in stderr.splitlines() if line.startswith("(")]
    assert reported == [
        "(150, 'crates/crate_b/src')",
        "(115, 'crates/crate_a/src')",
    ]
