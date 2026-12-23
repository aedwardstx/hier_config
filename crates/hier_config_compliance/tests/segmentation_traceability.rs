//! Enforces the PCI DSS / Purdue / IEC 62443 traceability register
//! (`docs/experimental/verification/pci-purdue-traceability.md`) against the segmentation
//! check catalog so the documented compliance mapping cannot drift from the engine.

#![allow(
    clippy::assert_is_empty,
    reason = "explicit messages aid register triage"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hier_config_compliance::segmentation::SegmentationCheck;

const RELEVANCE: [&str; 3] = ["core", "supporting", "none"];
const STATUS: [&str; 4] = ["satisfied", "partial", "deficient", "not_applicable"];
const CONFIDENCE: [&str; 3] = ["high", "medium", "low"];
const STANDARD_STATUS: [&str; 2] = ["current", "future"];

struct Row {
    std: String,
    requirement: String,
    relevance: String,
    status: String,
    confidence: String,
    capabilities: Vec<String>,
    rationale: String,
}

struct Register {
    standards: BTreeMap<String, String>,
    capability_index: BTreeSet<String>,
    gaps: BTreeSet<String>,
    rows: Vec<Row>,
}

fn cells(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') || trimmed.starts_with("|---") {
        return None;
    }
    let inner = trimmed.trim_start_matches('|').trim_end_matches('|');
    Some(inner.split('|').map(|c| c.trim().to_string()).collect())
}

fn unquote(cell: &str) -> String {
    cell.trim_matches('`').to_string()
}

fn backticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(ToString::to_string)
        .collect()
}

fn gap_refs(text: &str) -> BTreeSet<String> {
    text.match_indices("GAP-")
        .filter_map(|(i, _)| text.get(i..i + 6))
        .filter(|g| g[4..].chars().all(|c| c.is_ascii_digit()))
        .map(ToString::to_string)
        .collect()
}

fn load_register() -> Register {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/experimental/verification/pci-purdue-traceability.md");
    let text = std::fs::read_to_string(&path).expect("read traceability register");
    let mut section = String::new();
    let mut reg = Register {
        standards: BTreeMap::new(),
        capability_index: BTreeSet::new(),
        gaps: BTreeSet::new(),
        rows: Vec::new(),
    };
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            section = h.to_string();
            continue;
        }
        let Some(c) = cells(line) else { continue };
        let first = unquote(&c[0]);
        if section.starts_with("1.") && c.len() == 6 && c[0].starts_with('`') {
            reg.standards.insert(first, c[4].clone());
        } else if section.starts_with("4.") && first.starts_with("GAP-") {
            reg.gaps.insert(first);
        } else if section.starts_with("5.") && c[0].starts_with('`') {
            reg.capability_index.insert(first);
        } else if section.starts_with("3.") && c.len() == 8 && c[0].starts_with('`') {
            reg.rows.push(Row {
                std: first,
                requirement: c[1].clone(),
                relevance: c[3].clone(),
                status: c[4].clone(),
                confidence: c[5].clone(),
                capabilities: backticked(&c[6]),
                rationale: c[7].clone(),
            });
        }
    }
    reg
}

fn check_ids() -> BTreeSet<&'static str> {
    SegmentationCheck::ALL.iter().map(|c| c.id()).collect()
}

#[test]
fn register_tracks_only_current_or_future_editions() {
    let reg = load_register();
    assert_eq!(
        reg.standards.keys().map(String::as_str).collect::<Vec<_>>(),
        ["62443-3-2", "62443-3-3", "PCI-4.0.1", "PURDUE-P1"]
    );
    for (id, status) in &reg.standards {
        assert!(
            STANDARD_STATUS.contains(&status.as_str()),
            "{id}: status '{status}' must be current or future (no legacy editions)"
        );
    }
    for row in &reg.rows {
        assert!(
            reg.standards.contains_key(&row.std),
            "{} {}: unknown standard",
            row.std,
            row.requirement
        );
    }
}

#[test]
fn every_row_uses_controlled_vocabulary_and_explains_itself() {
    let reg = load_register();
    assert!(reg.rows.len() > 60, "register looks truncated");
    for row in &reg.rows {
        let at = format!("{} {}", row.std, row.requirement);
        assert!(
            RELEVANCE.contains(&row.relevance.as_str()),
            "{at}: relevance"
        );
        assert!(STATUS.contains(&row.status.as_str()), "{at}: status");
        assert!(
            CONFIDENCE.contains(&row.confidence.as_str()),
            "{at}: confidence"
        );
        assert!(row.rationale.len() >= 20, "{at}: rationale too short");
        match row.status.as_str() {
            "satisfied" | "partial" => assert!(
                !row.capabilities.is_empty(),
                "{at}: {} rows must cite capabilities",
                row.status
            ),
            "not_applicable" => assert!(
                row.capabilities.is_empty(),
                "{at}: not_applicable rows cite no capabilities"
            ),
            _ => {}
        }
        if row.relevance == "none" {
            assert_eq!(row.status, "not_applicable", "{at}: relevance none");
        }
    }
}

#[test]
fn capabilities_resolve_and_every_check_is_mapped() {
    let reg = load_register();
    let checks = check_ids();
    assert!(!reg.capability_index.is_empty(), "capability index missing");
    let mut mapped = BTreeSet::new();
    for row in &reg.rows {
        for cap in &row.capabilities {
            assert!(
                checks.contains(cap.as_str()) || reg.capability_index.contains(cap),
                "{} {}: unknown capability '{cap}'",
                row.std,
                row.requirement
            );
            mapped.insert(cap.as_str());
        }
    }
    let unmapped: Vec<&&str> = checks.iter().filter(|c| !mapped.contains(**c)).collect();
    assert!(
        unmapped.is_empty(),
        "checks not traced to any requirement: {unmapped:?}"
    );
    let unused: Vec<&String> = reg
        .capability_index
        .iter()
        .filter(|c| !mapped.contains(c.as_str()))
        .collect();
    assert!(
        unused.is_empty(),
        "indexed capabilities never cited: {unused:?}"
    );
}

#[test]
fn deficiencies_reference_tracked_gaps() {
    let reg = load_register();
    let mut cited = BTreeSet::new();
    for row in &reg.rows {
        let refs = gap_refs(&row.rationale);
        if row.status == "deficient" {
            assert!(
                !refs.is_empty(),
                "{} {}: deficient rows must cite a GAP-NN",
                row.std,
                row.requirement
            );
        }
        for gap in refs {
            assert!(
                reg.gaps.contains(&gap),
                "{} {}: {gap} is not in the gap register",
                row.std,
                row.requirement
            );
            cited.insert(gap);
        }
    }
    let orphans: Vec<&String> = reg.gaps.difference(&cited).collect();
    assert!(
        orphans.is_empty(),
        "gaps cited by no requirement row: {orphans:?}"
    );
}

fn covered(reg: &Register, std: &str, pred: impl Fn(&str) -> bool) -> bool {
    reg.rows
        .iter()
        .any(|r| r.std == std && r.requirement.split(", ").any(&pred))
}

#[test]
fn every_requirement_family_is_dispositioned() {
    let reg = load_register();
    for n in 1..=12 {
        let p = n.to_string();
        assert!(
            covered(&reg, "PCI-4.0.1", |r| {
                r.strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '-']))
            }),
            "PCI DSS Requirement {n} not dispositioned"
        );
    }
    for a in ["A1", "A2", "A3"] {
        assert!(
            covered(&reg, "PCI-4.0.1", |r| r.starts_with(a)),
            "PCI DSS Appendix {a} not dispositioned"
        );
    }
    for fr in 1..=7 {
        let sr = format!("SR {fr}.");
        assert!(
            covered(&reg, "62443-3-3", |r| r.starts_with(&sr)),
            "IEC 62443-3-3 FR {fr} not dispositioned"
        );
    }
    for zcr in 1..=7 {
        let id = format!("ZCR {zcr}");
        assert!(
            covered(&reg, "62443-3-2", |r| r == id),
            "IEC 62443-3-2 {id} not dispositioned"
        );
    }
    for prd in 1..=10 {
        let id = format!("PRD-{prd}");
        assert!(
            covered(&reg, "PURDUE-P1", |r| r == id),
            "Purdue {id} not dispositioned"
        );
    }
}
