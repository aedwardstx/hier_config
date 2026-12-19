"""Comprehensive tests for RemediationReporter functionality."""
# pylint: disable=redefined-outer-name  # pytest fixtures

import json
from pathlib import Path

import pytest

from hier_config import (
    HConfig,
    MatchRule,
    Platform,
    RemediationReporter,
    TagRule,
    WorkflowRemediation,
)
from hier_config.models import ChangeDetail, ReportSummary

_NTP_SNMP_TAG_RULES = (
    TagRule(
        match_rules=(MatchRule(startswith="ntp"),),
        apply_tags=frozenset({"ntp", "time-sync"}),
    ),
    TagRule(
        match_rules=(MatchRule(startswith="snmp"),),
        apply_tags=frozenset({"snmp", "monitoring"}),
    ),
)


def _make_remediation(running: str, generated: str) -> HConfig:
    return WorkflowRemediation(
        HConfig.from_text(Platform.CISCO_IOS, running),
        HConfig.from_text(Platform.CISCO_IOS, generated),
    ).remediation_config


@pytest.fixture
def sample_remediations() -> tuple[HConfig, HConfig, HConfig]:
    """Create three sample IOS remediation configurations."""
    rem1 = _make_remediation(
        "interface Vlan2\n ip address 10.0.0.1 255.255.255.0\n"
        "line vty 0 4\n transport input ssh\nntp server 10.1.1.1",
        "interface Vlan2\n ip address 10.0.0.2 255.255.255.0\n"
        "line vty 0 4\n transport input ssh\n exec-timeout 5 0\n"
        "ntp server 10.2.2.2\nsnmp-server community public RO",
    )
    rem2 = _make_remediation(
        "interface Vlan3\n ip address 10.0.1.1 255.255.255.0\n"
        "line vty 0 4\n transport input telnet\nntp server 10.1.1.1",
        "interface Vlan3\n ip address 10.0.1.2 255.255.255.0\n"
        "line vty 0 4\n transport input ssh\n exec-timeout 5 0\n"
        "ntp server 10.2.2.2\nsnmp-server community public RO",
    )
    rem3 = _make_remediation(
        "interface Vlan4\n ip address 10.0.2.1 255.255.255.0\nntp server 10.1.1.1",
        "interface Vlan4\n ip address 10.0.2.2 255.255.255.0\nntp server 10.2.2.2",
    )
    return rem1, rem2, rem3


@pytest.fixture
def reporter_two(
    sample_remediations: tuple[HConfig, HConfig, HConfig],
) -> RemediationReporter:
    """Reporter loaded with two device remediations."""
    return RemediationReporter.from_remediations(list(sample_remediations[:2]))


@pytest.fixture
def reporter_three(
    sample_remediations: tuple[HConfig, HConfig, HConfig],
) -> RemediationReporter:
    """Reporter loaded with three device remediations."""
    return RemediationReporter.from_remediations(list(sample_remediations))


def test_reporter_initialization_and_empty_errors() -> None:
    """Test empty RemediationReporter state and error handling."""
    reporter = RemediationReporter()
    assert reporter.device_count == 0

    with pytest.raises(ValueError, match="No remediations have been added"):
        _ = reporter.merged_config
    with pytest.raises(ValueError, match="No remediations have been added"):
        reporter.summary()


def test_reporter_construction_variants(
    sample_remediations: tuple[HConfig, HConfig, HConfig],
) -> None:
    """Test single add, bulk add, from_remediations, and from_merged_config."""
    rem1, rem2, rem3 = sample_remediations

    single = RemediationReporter()
    single.add_remediation(rem1)
    assert single.device_count == 1
    assert single.merged_config is not None

    multi = RemediationReporter()
    multi.add_remediations([rem1, rem2, rem3])
    assert multi.device_count == 3

    from_rems = RemediationReporter.from_remediations([rem1, rem2])
    assert from_rems.device_count == 2
    assert from_rems.merged_config is not None

    merged = HConfig.from_text(Platform.CISCO_IOS)
    merged.merge([rem1, rem2])
    assert RemediationReporter.from_merged_config(merged).device_count == 2


def test_change_queries_and_details(reporter_two: RemediationReporter) -> None:
    """Test get_all_changes, get_device_count, and get_change_detail."""
    changes = reporter_two.get_all_changes()
    assert len(changes) > 0
    assert all(hasattr(change, "text") for change in changes)

    assert reporter_two.get_device_count("ntp server 10.2.2.2") == 2
    assert reporter_two.get_device_count("snmp-server community public RO") == 2

    detail = reporter_two.get_change_detail("ntp server 10.2.2.2")
    assert isinstance(detail, ChangeDetail)
    assert detail.line == "ntp server 10.2.2.2"
    assert detail.device_count == 2
    assert len(detail.device_ids) == 2

    assert reporter_two.get_change_detail("nonexistent line") is None


def test_thresholds_top_changes_and_distributions(
    reporter_three: RemediationReporter,
) -> None:
    """Test threshold filtering, top-N sorting, and impact distribution."""
    high_impact = reporter_three.get_changes_by_threshold(min_devices=2)
    assert len(high_impact) > 0
    assert all(len(change.instances) >= 2 for change in high_impact)

    low_impact = reporter_three.get_changes_by_threshold(min_devices=1, max_devices=1)
    assert all(len(change.instances) == 1 for change in low_impact)

    top_5 = reporter_three.get_top_changes(5)
    assert 0 < len(top_5) <= 5
    assert all(isinstance(item, tuple) and len(item) == 2 for item in top_5)
    counts = [count for _, count in top_5]
    assert counts == sorted(counts, reverse=True)

    distribution = reporter_three.get_impact_distribution()
    assert isinstance(distribution, dict)
    assert len(distribution) > 0
    assert all(isinstance(v, int) for v in distribution.values())


@pytest.mark.parametrize(
    ("pattern", "needle"),
    ((r"interface Vlan\d+", "interface vlan"), (r"ntp", "ntp")),
)
def test_get_changes_matching(
    reporter_two: RemediationReporter, pattern: str, needle: str
) -> None:
    """Test getting changes matching a regex pattern."""
    matches = reporter_two.get_changes_matching(pattern)
    assert len(matches) > 0
    assert all(needle in change.text.lower() for change in matches)


def test_summary_and_grouping(reporter_two: RemediationReporter) -> None:
    """Test summary, summary_text, and group_by_parent."""
    summary = reporter_two.summary()
    assert isinstance(summary, ReportSummary)
    assert summary.total_devices == 2
    assert summary.total_unique_changes > 0
    assert len(summary.most_common_changes) > 0
    assert isinstance(summary.changes_by_tag, dict)

    summary_text = reporter_two.summary_text(top_n=5)
    assert isinstance(summary_text, str)
    assert "Remediation Summary" in summary_text
    assert "Total devices: 2" in summary_text
    assert "Unique changes:" in summary_text

    grouped = reporter_two.group_by_parent()
    assert isinstance(grouped, dict)
    assert len(grouped) > 0
    assert "root" in grouped or len(grouped) > 0


def test_tag_rules_filtering_and_summaries(reporter_two: RemediationReporter) -> None:
    """Test apply_tag_rules, tag-filtered queries, summary_by_tags, and distribution."""
    reporter_two.apply_tag_rules(_NTP_SNMP_TAG_RULES)

    ntp_changes = reporter_two.get_all_changes(include_tags=["ntp"])
    assert len(ntp_changes) > 0
    assert all(change.text.startswith("ntp") for change in ntp_changes)

    snmp_changes = reporter_two.get_all_changes(include_tags=["snmp"])
    assert len(snmp_changes) > 0

    non_snmp = reporter_two.get_all_changes(exclude_tags=["snmp"])
    assert all(not change.text.startswith("snmp") for change in non_snmp)

    tag_summary = reporter_two.summary_by_tags(["ntp"])
    assert "ntp" in tag_summary
    assert {"device_count", "change_count", "changes"} <= set(tag_summary["ntp"])

    tag_dist = reporter_two.get_tag_distribution()
    assert isinstance(tag_dist, dict)
    assert "ntp" in tag_dist or "snmp" in tag_dist


def test_export_formats_and_tag_filter(
    reporter_two: RemediationReporter, tmp_path: Path
) -> None:
    """Test exporting to text, JSON, CSV, Markdown, export_all, and tag-filtered JSON."""
    txt_path = tmp_path / "report.txt"
    reporter_two.to_text(str(txt_path), style="merged")
    txt_content = txt_path.read_text(encoding="utf-8")
    assert txt_content
    assert "instance" in txt_content.lower()

    json_path = tmp_path / "report.json"
    reporter_two.to_json(str(json_path))
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert "summary" in data
    assert "changes" in data
    assert data["summary"]["total_devices"] == 2

    csv_path = tmp_path / "report.csv"
    reporter_two.to_csv(str(csv_path))
    assert (
        "line,device_count,percentage,tags,comments,device_ids"
        in csv_path.read_text(encoding="utf-8")
    )

    md_path = tmp_path / "report.md"
    reporter_two.to_markdown(str(md_path), top_n=5)
    md_content = md_path.read_text(encoding="utf-8")
    assert "# Remediation Report" in md_content
    assert "## Summary" in md_content
    assert "Total Devices" in md_content

    all_dir = tmp_path / "all"
    all_dir.mkdir()
    reporter_two.export_all(str(all_dir), formats=["json", "csv", "markdown", "text"])
    for ext in ("json", "csv", "md", "txt"):
        assert (all_dir / f"remediation_report.{ext}").exists()

    reporter_two.apply_tag_rules(_NTP_SNMP_TAG_RULES[:1])
    filtered_json = tmp_path / "filtered.json"
    reporter_two.to_json(str(filtered_json), include_tags=["ntp"])
    filtered_data = json.loads(filtered_json.read_text(encoding="utf-8"))
    assert all("ntp" in change["line"].lower() for change in filtered_data["changes"])


def test_reporter_with_empty_remediation() -> None:
    """Test reporter with empty remediation config."""
    reporter = RemediationReporter()
    reporter.add_remediation(HConfig.from_text(Platform.CISCO_IOS))
    assert reporter.device_count == 1
    assert reporter.summary().total_unique_changes == 0
