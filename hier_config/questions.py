"""Network verification questions and assertions facade backed by `hier_config_questions`."""

from __future__ import annotations

from hier_config._hier_config_rust import (
    AnswerTable,
    AssertionResult,
    AuditFinding,
    AuditReport,
    Flow,
    NetworkAuditSuite,
    Trace,
    assert_all_flows_accepted,
    assert_no_flows_accepted,
    assert_no_shadowed_filter_lines,
    assert_zero_undefined_references,
)

__all__ = (
    "AnswerTable",
    "AssertionResult",
    "AuditFinding",
    "AuditReport",
    "Flow",
    "NetworkAuditSuite",
    "Trace",
    "assert_all_flows_accepted",
    "assert_no_flows_accepted",
    "assert_no_shadowed_filter_lines",
    "assert_zero_undefined_references",
)
