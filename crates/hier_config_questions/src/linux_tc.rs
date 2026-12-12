//! Linux Traffic Control (`tc`) `QoS` classification question and assertion
//! helpers.
//!
//! - [`LinuxTcQosQuestion`]: classifies a concrete [`Flow`] (with optional DSCP
//!   and `fwmark`) through a device interface's egress `tc` qdisc/class/filter
//!   hierarchy, returning `qdisc`, `leaf_qdisc`, `class_handle`, `rate_bps`,
//!   `ceil_bps`, `priority`, `dscp`, `fwmark`, and `dropped`.
//! - [`assert_qos_class`]: asserts that all classified rows map to a non-dropped
//!   `QoS` class meeting optional class-handle, priority ceiling, and minimum
//!   guaranteed `rate_bps` requirements (e.g. "DSCP EF maps to priority class
//!   with rate >= X bps").

use hier_config_dataplane::{Dataplane, Flow, classify_tc_qos};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;

/// Question that classifies a concrete flow through a Linux device interface's
/// egress `tc` qdisc/class/filter hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTcQosQuestion {
    /// Target device name in [`hier_config_topology::NetworkSnapshot`].
    pub node: String,
    /// Egress interface name on `node`.
    pub interface: String,
    /// Concrete packet flow to classify.
    pub flow: Flow,
    /// Initial 6-bit IP DSCP value (`0..=63`, e.g. `46` for EF).
    pub dscp: u8,
    /// Initial kernel firewall mark (`fwmark`).
    pub fwmark: u32,
}

impl LinuxTcQosQuestion {
    /// Creates a new [`LinuxTcQosQuestion`] with default `dscp = 0` and `fwmark = 0`.
    #[must_use]
    pub fn new(node: impl Into<String>, interface: impl Into<String>, flow: Flow) -> Self {
        Self {
            node: node.into(),
            interface: interface.into(),
            flow,
            dscp: 0,
            fwmark: 0,
        }
    }

    /// Sets the initial 6-bit IP DSCP value (`0..=63`, e.g. `46` for EF).
    #[must_use]
    pub const fn with_dscp(mut self, dscp: u8) -> Self {
        self.dscp = dscp & 0x3f;
        self
    }

    /// Sets the initial kernel firewall mark (`fwmark`).
    #[must_use]
    pub const fn with_fwmark(mut self, fwmark: u32) -> Self {
        self.fwmark = fwmark;
        self
    }

    /// Executes the `tc` `QoS` classification query against `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("qdisc", AnswerColumnType::String),
            AnswerColumn::new("leaf_qdisc", AnswerColumnType::String),
            AnswerColumn::new("class_handle", AnswerColumnType::String),
            AnswerColumn::new("rate_bps", AnswerColumnType::Integer),
            AnswerColumn::new("ceil_bps", AnswerColumnType::Integer),
            AnswerColumn::new("priority", AnswerColumnType::Integer),
            AnswerColumn::new("dscp", AnswerColumnType::Integer),
            AnswerColumn::new("fwmark", AnswerColumnType::Integer),
            AnswerColumn::new("dropped", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        if let Some(device) = dataplane.snapshot().device(&self.node)
            && let Some(res) = classify_tc_qos(
                &device.model,
                &self.interface,
                self.flow,
                self.dscp,
                self.fwmark,
            )
        {
            rows.push(
                AnswerRow::new()
                    .with_value("node", self.node.as_str())
                    .with_value("interface", res.interface.as_str())
                    .with_value("qdisc", res.qdisc.as_str())
                    .with_value(
                        "leaf_qdisc",
                        res.leaf_qdisc
                            .map_or(AnswerValue::Null, AnswerValue::String),
                    )
                    .with_value(
                        "class_handle",
                        res.class_handle
                            .map_or(AnswerValue::Null, AnswerValue::String),
                    )
                    .with_value(
                        "rate_bps",
                        res.rate_bps.map_or(AnswerValue::Null, AnswerValue::UInt),
                    )
                    .with_value(
                        "ceil_bps",
                        res.ceil_bps.map_or(AnswerValue::Null, AnswerValue::UInt),
                    )
                    .with_value(
                        "priority",
                        res.priority
                            .map_or(AnswerValue::Null, |p| AnswerValue::UInt(u64::from(p))),
                    )
                    .with_value("dscp", AnswerValue::UInt(u64::from(res.dscp)))
                    .with_value("fwmark", AnswerValue::UInt(u64::from(res.fwmark)))
                    .with_value("dropped", res.dropped),
            );
        }

        AnswerTable::new("linux_tc_qos", columns).with_rows(rows)
    }
}

/// Asserts that every row in a [`LinuxTcQosQuestion`] [`AnswerTable`] is not
/// dropped, optionally matches `expected_class`, optionally has `priority <= max_priority`,
/// and guarantees `rate_bps >= min_rate_bps`.
///
/// Example use case: assert that DSCP EF (`46`) maps to a priority class
/// (`priority <= 1`) with guaranteed rate `>= 10_000_000` bps (10 Mbps).
#[must_use]
pub fn assert_qos_class(
    table: &AnswerTable,
    expected_class: Option<&str>,
    max_priority: Option<u32>,
    min_rate_bps: u64,
) -> AssertionResult {
    const NAME: &str = "assert_qos_class";
    if table.is_empty() {
        return AssertionResult::fail(
            NAME,
            "no Linux tc QoS classification rows found",
            Vec::new(),
        );
    }

    let mut failing = Vec::new();
    for row in table.rows() {
        let dropped = row
            .get("dropped")
            .and_then(AnswerValue::as_bool)
            .unwrap_or(false);
        let class_ok = expected_class.is_none_or(|exp| {
            row.get("class_handle")
                .and_then(AnswerValue::as_str)
                .is_some_and(|actual| actual == exp)
        });
        let prio_ok = max_priority.is_none_or(|max_p| {
            row.get("priority")
                .and_then(AnswerValue::as_u64)
                .is_some_and(|actual| actual <= u64::from(max_p))
        });
        let rate_ok = row
            .get("rate_bps")
            .and_then(AnswerValue::as_u64)
            .is_some_and(|actual| actual >= min_rate_bps);

        if dropped || !class_ok || !prio_ok || !rate_ok {
            failing.push(row.clone());
        }
    }

    if failing.is_empty() {
        AssertionResult::pass(
            NAME,
            format!(
                "all {} QoS classification row(s) satisfy rate >= {} bps",
                table.len(),
                min_rate_bps
            ),
        )
    } else {
        AssertionResult::fail(
            NAME,
            format!(
                "{} of {} QoS classification row(s) violated QoS class constraints (min_rate_bps={})",
                failing.len(),
                table.len(),
                min_rate_bps
            ),
            failing,
        )
    }
}
