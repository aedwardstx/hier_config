//! Vendor-neutral `QoS` classification (`class-map`) intermediate representation (#1835).

use crate::primitives::IpProtocol;
use serde::{Deserialize, Serialize};

/// Logical combination mode for clauses inside a [`QosClassMap`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum QosClassMatchMode {
    /// Packet must satisfy every match clause (`class-map match-all`).
    #[default]
    MatchAll,
    /// Packet must satisfy at least one match clause (`class-map match-any`).
    MatchAny,
}

/// Single traffic classification criterion inside a [`QosClassMatchClause`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum QosMatchCriterion {
    /// `DiffServ` Code Point values (`0..=63`, `match [not] dscp ...`).
    Dscp(Vec<u8>),
    /// IEEE 802.1p Class of Service values (`0..=7`, `match [not] cos ...`).
    Cos(Vec<u8>),
    /// IP Precedence values (`0..=7`, `match [not] precedence ...`).
    Precedence(Vec<u8>),
    /// IPv4 access-group name (`match [not] access-group [ipv4] <acl>`).
    Ipv4AccessGroup(String),
    /// IPv6 access-group name (`match [not] access-group ipv6 <acl>`).
    Ipv6AccessGroup(String),
    /// IP protocol (`match [not] protocol <proto>`).
    Protocol(IpProtocol),
    /// Internal router QoS-group IDs (`match [not] qos-group ...`).
    QosGroup(Vec<u16>),
}

/// Single positive or negated match statement (`match [not] ...`) inside a [`QosClassMap`] (#1835).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosClassMatchClause {
    /// When `true`, inverts the criterion (`match not ...`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negated: bool,
    /// Underlying packet or ACL classification criterion.
    pub criterion: QosMatchCriterion,
}

impl QosClassMatchClause {
    /// Constructs a positive (`match ...`) clause.
    #[must_use]
    pub const fn positive(criterion: QosMatchCriterion) -> Self {
        Self {
            negated: false,
            criterion,
        }
    }

    /// Constructs a negated (`match not ...`) clause.
    #[must_use]
    pub const fn negated(criterion: QosMatchCriterion) -> Self {
        Self {
            negated: true,
            criterion,
        }
    }

    /// Evaluates whether a packet satisfies this positive or negated `QoS` clause.
    #[must_use]
    pub fn matches<F>(
        &self,
        dscp: u8,
        cos: Option<u8>,
        precedence: Option<u8>,
        ip_protocol: u8,
        qos_group: Option<u16>,
        acl_matches: &F,
    ) -> bool
    where
        F: Fn(&str, bool) -> bool,
    {
        let raw = match &self.criterion {
            QosMatchCriterion::Dscp(vals) => vals.contains(&dscp),
            QosMatchCriterion::Cos(vals) => cos.is_some_and(|c| vals.contains(&c)),
            QosMatchCriterion::Precedence(vals) => {
                let prec = precedence.unwrap_or(dscp >> 3);
                vals.contains(&prec)
            }
            QosMatchCriterion::Ipv4AccessGroup(acl) => acl_matches(acl, false),
            QosMatchCriterion::Ipv6AccessGroup(acl) => acl_matches(acl, true),
            QosMatchCriterion::Protocol(proto) => match proto.to_number() {
                None => true,
                Some(p) => p == ip_protocol,
            },
            QosMatchCriterion::QosGroup(groups) => qos_group.is_some_and(|g| groups.contains(&g)),
        };
        if self.negated { !raw } else { raw }
    }
}

/// Vendor-neutral `QoS` `class-map` definition (#1835).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosClassMap {
    /// Canonical `class-map` name.
    #[serde(default)]
    pub name: String,
    /// Clause combination semantics (`match-all` vs `match-any`).
    #[serde(default)]
    pub match_mode: QosClassMatchMode,
    /// Optional explicit class-map type token (e.g. `"qos"`, `"traffic"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_type: Option<String>,
    /// Optional human-readable description (`description ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Ordered match and `match not` clauses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clauses: Vec<QosClassMatchClause>,
}

impl QosClassMap {
    /// Creates an empty [`QosClassMap`] with the given name and match mode.
    pub fn new(name: impl Into<String>, match_mode: QosClassMatchMode) -> Self {
        Self {
            name: name.into(),
            match_mode,
            class_type: None,
            description: None,
            clauses: Vec::new(),
        }
    }

    /// Evaluates whether a packet satisfies this `class-map` according to `match_mode`.
    #[must_use]
    pub fn matches<F>(
        &self,
        dscp: u8,
        cos: Option<u8>,
        precedence: Option<u8>,
        ip_protocol: u8,
        qos_group: Option<u16>,
        acl_matches: F,
    ) -> bool
    where
        F: Fn(&str, bool) -> bool,
    {
        if self.clauses.is_empty() {
            return true;
        }
        match self.match_mode {
            QosClassMatchMode::MatchAll => self
                .clauses
                .iter()
                .all(|c| c.matches(dscp, cos, precedence, ip_protocol, qos_group, &acl_matches)),
            QosClassMatchMode::MatchAny => self
                .clauses
                .iter()
                .any(|c| c.matches(dscp, cos, precedence, ip_protocol, qos_group, &acl_matches)),
        }
    }
}

/// Per-class `QoS` action block inside a [`QosPolicyMap`] (`class <name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPolicyClass {
    /// Referenced [`QosClassMap`] name (or `"class-default"`).
    pub class_name: String,
    /// Whether strict-priority queueing (`priority`) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub priority: bool,
    /// Optional strict-priority bandwidth cap in kbps (`priority <kbps>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_kbps: Option<u64>,
    /// Optional guaranteed minimum bandwidth in kbps (`bandwidth <kbps>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_kbps: Option<u64>,
    /// Optional guaranteed minimum bandwidth percentage (`bandwidth percent <pct>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_percent: Option<u8>,
    /// Optional average traffic shaping rate in bps (`shape average <bps>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape_average_bps: Option<u64>,
    /// Optional policing Committed Information Rate in bps (`police cir <bps>` / `police <bps>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub police_cir_bps: Option<u64>,
    /// Optional DSCP remarking value (`0..=63`, `set dscp <val>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_dscp: Option<u8>,
    /// Optional IEEE 802.1p `CoS` remarking value (`0..=7`, `set cos <val>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_cos: Option<u8>,
    /// Optional queue limit in packets (`queue-limit <packets>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_limit_packets: Option<u32>,
    /// Optional nested child [`QosPolicyMap`] name (`service-policy <child>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_policy: Option<String>,
}

impl QosPolicyClass {
    /// Creates an empty [`QosPolicyClass`] for `class_name`.
    #[must_use]
    pub fn new(class_name: impl Into<String>) -> Self {
        Self {
            class_name: class_name.into(),
            ..Self::default()
        }
    }
}

/// Vendor-neutral `QoS` traffic policy (`policy-map`) containing ordered per-class actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPolicyMap {
    /// Canonical `policy-map` name.
    #[serde(default)]
    pub name: String,
    /// Ordered per-class `QoS` action entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<QosPolicyClass>,
}

impl QosPolicyMap {
    /// Creates an empty [`QosPolicyMap`] with the given canonical name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            classes: Vec::new(),
        }
    }
}
