"""Regression coverage for PR #302's native rule compatibility review."""

import pytest

from hier_config import HConfig
from hier_config.models import (
    FullTextSubRule,
    MatchRule,
    NegationDefaultWithRule,
    NegationRule,
    NegationStrategy,
    PerLineSubRule,
)
from hier_config.platforms.generic.driver import HConfigDriverGeneric


@pytest.mark.parametrize(
    ("rule", "text", "fast", "expected"),
    (
        (
            PerLineSubRule(
                search=r"^(?P<name>port) (\d+)$", replace=r"\g<name> \2_suffix $\1 \\1"
            ),
            "port 42",
            False,
            (r"port 42_suffix $port \1",),
        ),
        (
            PerLineSubRule(
                search=r"^(?P<name>port) (\d+)$", replace=r"\g<name> \2_suffix $\1 \\1"
            ),
            "port 42",
            True,
            (r"port 42_suffix $port \1",),
        ),
        (
            FullTextSubRule(
                search=r"(?m)^(?P<name>port) (\d+)$", replace=r"\g<name> \2_suffix $\1"
            ),
            "port 42",
            False,
            ("port 42_suffix $port",),
        ),
        (PerLineSubRule(search=r"bar\Z", replace="baz"), "foobar", True, ("foobaz",)),
        (
            PerLineSubRule(search=r"foo\\Z", replace="changed"),
            r"foo\Z",
            True,
            ("changed",),
        ),
    ),
)
def test_substitution_rules(
    rule: PerLineSubRule | FullTextSubRule,
    text: str,
    *,
    fast: bool,
    expected: tuple[str, ...],
) -> None:
    driver = HConfigDriverGeneric()
    if isinstance(rule, PerLineSubRule):
        driver.rules.per_line_sub.append(rule)
    else:
        driver.rules.full_text_sub.append(rule)
    cfg = (
        HConfig.from_lines(driver, (text,)) if fast else HConfig.from_text(driver, text)
    )
    assert cfg.to_lines() == expected


@pytest.mark.parametrize("pattern", ("(", r"foo(?=bar)"))
def test_unsupported_substitution_regex_is_an_explicit_error(pattern: str) -> None:
    driver = HConfigDriverGeneric()
    driver.rules.per_line_sub.append(PerLineSubRule(search=pattern, replace="changed"))
    with pytest.raises(ValueError, match="regex"):
        HConfig.from_lines(driver, ("foobar",))


def test_unified_replace_overrides_legacy_rule_and_round_trips() -> None:
    driver = HConfigDriverGeneric()
    driver.rules.negate_with.append(
        NegationDefaultWithRule(
            match_rules=(MatchRule(equals="shutdown"),), use="legacy override"
        )
    )
    driver.rules.negation.insert(
        0,
        NegationRule(
            strategy=NegationStrategy.REPLACE,
            match_rules=(MatchRule(equals="shutdown"),),
            use="user override",
        ),
    )
    running = HConfig.from_lines(driver, ("shutdown",))
    remediation = running.remediation(HConfig.from_lines(driver, ()))
    assert remediation.to_lines() == ("user override",)
    future = running.future(remediation)
    assert future.to_lines() == ()
    rollback = future.remediation(running)
    assert rollback.to_lines() == ("shutdown",)
    assert not tuple(future.future(rollback).unified_diff(running))
