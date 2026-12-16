"""Unit tests for the Tier A Rust decision-hygiene guardrail."""

from __future__ import annotations

from pathlib import Path

from scripts.check_decision_hygiene import check_repo, check_source


def test_clean_predicates_pass() -> None:
    """Predicates with <= 5 atomic conditions and no coupled guards pass."""
    source = """
fn is_ok(a: bool, b: bool, c: bool, d: bool, e: bool, items: &[u32]) -> bool {
    if a && b && c && d && e {
        return items.iter().any(|&x| x > 0);
    }
    false
}
"""
    assert not check_source("sample.rs", source)


def test_oversized_predicate_is_flagged() -> None:
    """Compound predicates with > 5 atomic conditions fail the guardrail."""
    source = """
fn too_many(a: bool, b: bool, c: bool, d: bool, e: bool, f: bool) -> bool {
    if a && b && c && d && e && f {
        return true;
    }
    false
}
"""
    violations = check_source("sample.rs", source)
    assert len(violations) == 1
    assert violations[0].rule == "max-conditions"
    assert violations[0].line == 3


def test_coupled_is_empty_and_any_is_flagged() -> None:
    """Coupled `!v.is_empty() && v.iter().any(...)` fails the guardrail."""
    source = """
fn has_match(items: &[u32]) -> bool {
    if !items.is_empty() && items.iter().any(|&x| x == 42) {
        return true;
    }
    false
}
"""
    violations = check_source("sample.rs", source)
    assert len(violations) == 1
    assert violations[0].rule == "coupled-condition"


def test_cfg_test_module_is_ignored() -> None:
    """Assertions inside `#[cfg(test)]` modules are excluded."""
    source = """
fn ok() -> bool { true }

#[cfg(test)]
mod tests {
    fn test_many(a: bool, b: bool, c: bool, d: bool, e: bool, f: bool) -> bool {
        if a && b && c && d && e && f { return true; }
        false
    }
}
"""
    assert not check_source("sample.rs", source)


def test_repo_tier_a_crates_pass_decision_hygiene() -> None:
    """All Tier A Rust source files in the repository satisfy decision hygiene."""
    repo_root = Path(__file__).resolve().parents[2]
    assert not check_repo(repo_root)
