//! URL-addressable query state for the Leptos Studio UI.

use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

fn deserialize_opt_from_str<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => s
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

fn deserialize_opt_bool_flexible<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" => Ok(Some(false)),
            other => Err(serde::de::Error::custom(format!(
                "invalid boolean value '{other}'"
            ))),
        },
    }
}

/// Query parameters driving the single-page URL-addressable Studio UI (`/?snapshot=...&tab=...`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioQuery {
    /// Active snapshot ID (e.g. `example:01_multivendor_change_impact` or `scenario:bgp_session_mcdc`).
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Active workspace tab (`explorer`, `workbench`, `topology`, `health`).
    #[serde(default)]
    pub tab: Option<String>,
    /// Selected device hostname in the 3-Pane Provenance Explorer.
    #[serde(default)]
    pub device: Option<String>,
    /// Active `NeutralConfig` domain tab (`system`, `interfaces`, `routing`, `security`, etc.).
    #[serde(default)]
    pub domain: Option<String>,
    /// Optional target vendor platform for live `translate_to()` preview.
    #[serde(default)]
    pub translate_to: Option<String>,
    /// Selected question slug in the Question Workbench.
    #[serde(default)]
    pub question: Option<String>,
    /// Optional node filter pattern in the Question Workbench.
    #[serde(default)]
    pub node_filter: Option<String>,
    /// Optional `neutral_query` dot/wildcard field path.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional `neutral_query` value filter (exact, substring, or regex).
    #[serde(default)]
    pub value_filter: Option<String>,
    /// Whether `neutral_query` groups and counts distinct values across the fleet.
    #[serde(default, deserialize_with = "deserialize_opt_bool_flexible")]
    pub distinct: Option<bool>,
    /// Optional max device cap for `neutral_query` on large lazy repos.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub max_devices: Option<usize>,
    /// Selected `VisualGraph` semantic lens slug.
    #[serde(default)]
    pub lens: Option<String>,
    /// Swimlane grouping strategy (`architectural_layer`, `site_pod`, `bgp_asn`, `mlag_vpc`, `l2_domain`, `vrf`, `connected_component`; legacy `bgp_as_vrf`).
    #[serde(default)]
    pub group_by: Option<String>,
    /// Optional spatial layout engine override (`auto`, `organic_clustered`, `hierarchical`, `radial_hub_spoke`).
    #[serde(default)]
    pub layout: Option<String>,
    /// Include Management / OOB plane links and pure-OOB devices (default `false`).
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub include_mgmt: Option<bool>,
    /// Whether symmetry folding (`×N` + snowflake pop-out) is active.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub fold: Option<bool>,
    /// Optional cohort ID to pop open when `fold=true`.
    #[serde(default)]
    pub expand_cohort: Option<String>,
    /// Optional custom regex device filter (e.g. `^ar-`).
    #[serde(default)]
    pub node_regex: Option<String>,
    /// Optional custom regex cohort grouping pattern (e.g. `^([a-z]{2,4})-`).
    #[serde(default)]
    pub cohort_regex: Option<String>,
    /// When `true`, bypasses large-fleet auto-folding to show all devices on the canvas.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub expand_all: Option<bool>,
    /// Optional Cone-of-Influence root device.
    #[serde(default)]
    pub coi: Option<String>,
    /// Optional Cone-of-Influence hop radius.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub coi_hops: Option<usize>,
    /// Optional trace source node.
    #[serde(default)]
    pub trace_src_node: Option<String>,
    /// Optional trace source IP.
    #[serde(default)]
    pub trace_src_ip: Option<String>,
    /// Optional trace destination IP.
    #[serde(default)]
    pub trace_dst_ip: Option<String>,
    /// Optional trace protocol (`tcp`, `udp`, `icmp`).
    #[serde(default)]
    pub trace_proto: Option<String>,
    /// Optional trace destination port.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub trace_port: Option<u16>,
    /// Optional 1-based page number for paginated device & relationship lists.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub page: Option<usize>,
    /// Optional device search filter for large-fleet pagination.
    #[serde(default)]
    pub device_q: Option<String>,
    /// Optional Reachability Studio mode (`trace`, `symbolic`, `control_plane_session`, `what_if`).
    #[serde(default)]
    pub reach_mode: Option<String>,
    /// Optional Reachability Studio `From` endpoint specifier.
    #[serde(default)]
    pub reach_src: Option<String>,
    /// Optional Reachability Studio `To` endpoint specifier.
    #[serde(default)]
    pub reach_dst: Option<String>,
    /// Optional Reachability Studio L4 protocol override.
    #[serde(default)]
    pub reach_proto: Option<String>,
    /// Optional Reachability Studio destination port override.
    #[serde(default, deserialize_with = "deserialize_opt_from_str")]
    pub reach_port: Option<u16>,
}

impl StudioQuery {
    /// Returns the active tab slug, defaulting to `"topology"`.
    pub fn active_tab(&self) -> &str {
        match self.tab.as_deref() {
            Some("explorer" | "workbench" | "topology" | "assertions" | "health") => {
                self.tab.as_deref().unwrap_or("topology")
            }
            _ => "topology",
        }
    }

    /// Returns the active `NeutralConfig` domain slug, defaulting to `"interfaces"`.
    pub fn active_domain(&self) -> &str {
        self.domain.as_deref().unwrap_or("interfaces")
    }

    /// Returns the active semantic lens slug, defaulting to `"l3_routing"`.
    pub fn active_lens(&self) -> &str {
        self.lens.as_deref().unwrap_or("l3_routing")
    }

    /// Returns the active swimlane grouping slug, defaulting to `"architectural_layer"`.
    pub fn active_group_by(&self) -> &str {
        self.group_by
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("architectural_layer")
    }

    /// Returns the active spatial layout mode slug, defaulting to `"auto"`.
    pub fn active_layout(&self) -> &str {
        self.layout
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("auto")
    }

    /// Returns `true` when a non-empty `CoI` root, expanded cohort, regex filter, or `expand_all` focus is active.
    pub fn has_focus(&self) -> bool {
        self.coi.as_deref().is_some_and(|s| !s.trim().is_empty())
            || self
                .expand_cohort
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .node_regex
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self
                .cohort_regex
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self.expand_all.unwrap_or(false)
    }

    /// Builds a properly URL-encoded Topology route preserving `snapshot`, `tab=topology`,
    /// `lens`, `group_by`, `include_mgmt`, `fold`, and optionally active focus
    /// (`coi`, `coi_hops`, `expand_cohort`, `node_regex`, `cohort_regex`, `expand_all`).
    pub fn topology_href(
        &self,
        snapshot_id: &str,
        lens: &str,
        fold: bool,
        preserve_focus: bool,
    ) -> String {
        let trimmed = |opt: &Option<String>| {
            opt.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        };
        let coi = preserve_focus.then(|| trimmed(&self.coi)).flatten();
        let expand_cohort = preserve_focus
            .then(|| trimmed(&self.expand_cohort))
            .flatten();
        let node_regex = preserve_focus.then(|| trimmed(&self.node_regex)).flatten();
        let cohort_regex = preserve_focus
            .then(|| trimmed(&self.cohort_regex))
            .flatten();
        let expand_all = if preserve_focus {
            self.expand_all.filter(|&v| v)
        } else {
            None
        };
        let q = Self {
            snapshot: Some(snapshot_id.to_string()),
            tab: Some("topology".to_string()),
            lens: Some(lens.to_string()),
            group_by: trimmed(&self.group_by),
            layout: trimmed(&self.layout),
            include_mgmt: self.include_mgmt,
            fold: Some(fold),
            coi_hops: coi.as_ref().and(self.coi_hops),
            coi,
            expand_cohort,
            node_regex,
            cohort_regex,
            expand_all,
            ..Self::default()
        };
        format!("/?{}", q.to_query_string())
    }

    /// Encodes this query state into a deterministic URL query string (without leading `?`).
    pub fn to_query_string(&self) -> String {
        let fields: [(&str, Option<String>); 29] = [
            ("snapshot", self.snapshot.clone()),
            ("tab", self.tab.clone()),
            ("device", self.device.clone()),
            ("domain", self.domain.clone()),
            ("translate_to", self.translate_to.clone()),
            ("question", self.question.clone()),
            ("node_filter", self.node_filter.clone()),
            ("path", self.path.clone()),
            ("value_filter", self.value_filter.clone()),
            ("distinct", self.distinct.map(|v| v.to_string())),
            ("max_devices", self.max_devices.map(|v| v.to_string())),
            ("lens", self.lens.clone()),
            ("group_by", self.group_by.clone()),
            ("layout", self.layout.clone()),
            ("include_mgmt", self.include_mgmt.map(|v| v.to_string())),
            ("fold", self.fold.map(|v| v.to_string())),
            ("expand_cohort", self.expand_cohort.clone()),
            ("node_regex", self.node_regex.clone()),
            ("cohort_regex", self.cohort_regex.clone()),
            ("expand_all", self.expand_all.map(|v| v.to_string())),
            ("coi", self.coi.clone()),
            ("coi_hops", self.coi_hops.map(|v| v.to_string())),
            ("page", self.page.map(|v| v.to_string())),
            ("device_q", self.device_q.clone()),
            ("reach_mode", self.reach_mode.clone()),
            ("reach_src", self.reach_src.clone()),
            ("reach_dst", self.reach_dst.clone()),
            ("reach_proto", self.reach_proto.clone()),
            ("reach_port", self.reach_port.map(|v| v.to_string())),
        ];
        fields
            .into_iter()
            .filter_map(|(k, v)| {
                v.filter(|val| !val.trim().is_empty())
                    .map(|val| format!("{k}={}", url_encode(&val)))
            })
            .collect::<Vec<_>>()
            .join("&")
    }
}

pub(crate) fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The 10 canonical `NeutralConfig` domains shown in the Provenance Explorer left pane.
pub const NEUTRAL_DOMAINS: &[(&str, &str)] = &[
    ("system", "System Identity"),
    ("vrfs", "VRFs"),
    ("interfaces", "Interfaces"),
    ("routing", "Routing (BGP/OSPF/IS-IS)"),
    ("policy", "Route Policies"),
    ("switching", "L2 / Switching / STP"),
    ("security", "Security / ACLs / NAT"),
    ("overlays", "Overlays / MPLS / SRv6"),
    ("services", "Services / VIP LB / QoS"),
    ("management", "Management Plane"),
];

/// Exact config blame location attached to a failing [`AssertionItem`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionBlame {
    /// Device hostname responsible for dropping or obstructing the flow/session.
    pub device: String,
    /// Optional physical, SVI, loopback, or tunnel interface name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional VRF name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Optional ACL, firewall zone-policy, `CoPP`, or route-map name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// Optional sequence number or term name within `rule_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_seq: Option<String>,
    /// Optional 1-based source config line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// Disambiguates why a tabular or session assertion returned `0 rows`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionZeroRowStage {
    /// Stage slug (`empty_node_scope`, `adjacency_obstructed`, or `row_filter_rejected`).
    pub stage: String,
    /// Actionable human-readable explanation of which stage eliminated rows.
    pub explanation: String,
    /// Optional correlated adjacency obstruction records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obstructions: Vec<serde_json::Value>,
}

/// Concrete counterexample or failing witness packet attached to [`AssertionFailureDiagnosis`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionWitness {
    /// Optional starting device hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_node: Option<String>,
    /// Optional source IPv4/IPv6 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    /// Optional destination IPv4/IPv6 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    /// Optional IP protocol (`tcp`, `udp`, `icmp`, `icmpv6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Optional L4 source port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    /// Optional L4 destination port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    /// Optional ingress VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Optional hop-by-hop witness trace for instant canvas replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<serde_json::Value>,
}

/// Structured source-configuration provenance citation (`file:L12-L15` + verbatim stanza).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigCitation {
    /// Canonical device hostname owning the cited stanza.
    pub device: String,
    /// Optional source file path or logical filename for the device configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// 1-based inclusive starting line number in the raw configuration text.
    pub line_start: usize,
    /// 1-based inclusive ending line number in the raw configuration text.
    pub line_end: usize,
    /// Verbatim vendor configuration stanza extracted from `line_start..=line_end`.
    pub stanza: String,
}

impl ConfigCitation {
    /// Formats a compact citation badge label such as `r1.cfg:L12-L15`.
    #[must_use]
    pub fn format_location(&self) -> String {
        let label = self
            .source_file
            .as_deref()
            .and_then(|p| p.rsplit(['/', '\\']).next())
            .filter(|s| !s.is_empty())
            .unwrap_or(self.device.as_str());
        if self.line_start == self.line_end {
            format!("{label}:L{}", self.line_start)
        } else {
            format!("{label}:L{}-L{}", self.line_start, self.line_end)
        }
    }
}

/// Structured root-cause attribution attached to a failing [`AssertionItem`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionFailureDiagnosis {
    /// Typed root-cause token (e.g. `BLOCKED_BY_ACL`, `BLOCKED_BY_COPP_OR_LO0`, `MPLS_LSP_BROKEN`).
    pub failure_kind: String,
    /// Optional pinpoint config blame location (`device`, `interface`, `vrf`, `rule_name`, `rule_seq`, `line`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blame: Option<AssertionBlame>,
    /// Optional 3-way disambiguation when a tabular/session check yielded `0 rows`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_row_stage: Option<AssertionZeroRowStage>,
    /// Optional concrete witness packet & hop trace for 1-click canvas replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<AssertionWitness>,
    /// Optional resolved source-configuration provenance citations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<ConfigCitation>,
}

/// Structured, human-auditable rule definition and sample witness rows attached to an [`AssertionItem`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionRule {
    /// Rule origin (`scenario_check`, `audit_suite`, `attached_suite`, `builtin`).
    pub kind: String,
    /// Underlying question name or audit assertion type.
    pub question: String,
    /// Explicit target devices/hosts scoped by this rule (empty when fleet-wide).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<String>,
    /// Raw JSON parameters passed to the question or audit assertion.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub params: serde_json::Value,
    /// Raw JSON expectation predicate.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub expect: serde_json::Value,
    /// Up to 8 sample witness rows returned by the underlying question.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_rows: Vec<std::collections::BTreeMap<String, serde_json::Value>>,
    /// Total rows returned before sample capping.
    #[serde(default)]
    pub total_rows: usize,
}

/// A single Pass / Fail assertion item displayed in the Assertions tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionItem {
    /// Human-readable assertion name.
    pub name: String,
    /// Canonical pillar slug (`routing`, `reachability`, `security`, `resiliency`, `fabric_overlay`, `cloud_wan`, `hygiene`).
    pub category: String,
    /// Multi-tag persona & technical sub-domain facets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// `true` when the assertion passed.
    pub passed: bool,
    /// Severity level (`critical`, `high`, `medium`, `info`).
    pub severity: String,
    /// One-line summary of the outcome.
    pub summary: String,
    /// Detailed failure witness or evidence.
    pub details: String,
    /// Expected state description.
    pub expected: String,
    /// Observed actual state description.
    pub actual: String,
    /// Optional structured root-cause diagnosis when `passed == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<AssertionFailureDiagnosis>,
    /// Optional structured rule definition and sample witness rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<AssertionRule>,
}
