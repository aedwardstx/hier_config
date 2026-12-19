//! Internal macros and shared helpers for question definitions, tabular schemas,
//! row construction, specifier filtering, and canonical sorting.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use hier_config_core::Platform;
use hier_config_dataplane::{Flow, StartLocation, SymbolicBgpRoute, Trace};
use hier_config_ir::{
    AclAction, BgpOrigin, DEFAULT_VRF, InterfaceConfig, NeutralDeviceConfig, RoutePolicyAction,
    SnatMode,
};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerRow, AnswerValue};
use crate::questions::disposition_name;

/// Maps short type tags to [`AnswerColumnType`].
macro_rules! answer_col_type {
    (Str) => {
        $crate::answer::AnswerColumnType::String
    };
    (Int) => {
        $crate::answer::AnswerColumnType::Integer
    };
    (Bool) => {
        $crate::answer::AnswerColumnType::Boolean
    };
    (List) => {
        $crate::answer::AnswerColumnType::List
    };
    (Obj) => {
        $crate::answer::AnswerColumnType::Object
    };
}

/// Builds a `Vec<AnswerColumn>` from concise `"name": Type` entries.
macro_rules! answer_columns {
    ( $( $name:literal : $ty:ident ),* $(,)? ) => {
        vec![
            $(
                $crate::answer::AnswerColumn::new($name, answer_col_type!($ty))
            ),*
        ]
    };
}

/// Builds an [`AnswerRow`] from concise `"column" => value` pairs.
macro_rules! answer_row {
    ( $( $key:literal => $val:expr ),* $(,)? ) => {
        $crate::answer::AnswerRow::new()
            $( .with_value($key, $val) )*
    };
}

/// Generates standard `new()` and `with_*()` builder methods for a `*Question` struct.
///
/// Supported entry forms:
/// - `new_default` — `pub fn new() -> Self { Self::default() }`
/// - `set $field: $ty => $method` — sets `self.$field = val`
/// - `const_set $field: $ty => $method` — `const fn` setting `self.$field = val`
/// - `into_set $field: $method` — takes `impl Into<String>`, sets `self.$field = val.into()`
/// - `some $field: $ty => $method` — sets `self.$field = Some(val)`
/// - `const_some $field: $ty => $method` — `const fn` setting `self.$field = Some(val)`
/// - `some_into $field => $method` — takes `impl Into<String>`, sets `self.$field = Some(val.into())`
/// - `push $field: $ty => $method` — pushes `val` onto `self.$field`
/// - `push_into $field => $method` — takes `impl Into<String>`, pushes `val.into()` onto `self.$field`
macro_rules! impl_question_builders {
    ( $ty:ident { $( $item:tt )* } ) => {
        impl $ty {
            impl_question_builders!(@items $( $item )*);
        }
    };
    (@items) => {};
    (@items new_default $(, $( $rest:tt )* )?) => {
        /// Creates a new instance with default parameters.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items set $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub fn $method(mut self, value: $fty) -> Self {
            self.$field = value;
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items const_set $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $fty) -> Self {
            self.$field = value;
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items into_set $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field = value.into();
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items const_some $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $fty) -> Self {
            self.$field = Some(value);
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items some_into $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field = Some(value.into());
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items push $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Appends a value to the corresponding question parameter list.
        #[must_use]
        pub fn $method(mut self, value: $fty) -> Self {
            self.$field.push(value);
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items push_into $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Appends a value to the corresponding question parameter list.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field.push(value.into());
            self
        }
        impl_question_builders!(@items $( $( $rest )* )?);
    };
}

/// Returns `true` if `filter` is empty or contains `candidate`.
#[inline]
pub(crate) fn matches_filter(filter: &[String], candidate: &str) -> bool {
    filter.is_empty() || filter.iter().any(|item| item == candidate)
}

/// Iterates snapshot devices matching the optional `nodes` filter.
pub(crate) fn filtered_devices<'a>(
    snapshot: &'a NetworkSnapshot,
    nodes: &'a [String],
) -> impl Iterator<Item = (&'a String, &'a NeutralDeviceConfig)> {
    snapshot
        .devices()
        .iter()
        .filter(move |(node, _)| matches_filter(nodes, node))
}

/// Iterates device interfaces matching optional `interfaces` and `vrfs` filters.
pub(crate) fn filtered_interfaces<'a>(
    device: &'a NeutralDeviceConfig,
    interfaces: &'a [String],
    vrfs: &'a [String],
) -> impl Iterator<Item = (&'a String, &'a InterfaceConfig)> {
    device
        .neutral
        .interfaces
        .iter()
        .filter(move |(name, iface)| {
            matches_filter(interfaces, name)
                && matches_filter(vrfs, iface.vrf().unwrap_or(DEFAULT_VRF))
        })
}

/// Extracts a string cell from `row`, defaulting to `""`.
#[inline]
pub(crate) fn row_str<'a>(row: &'a AnswerRow, col: &str) -> &'a str {
    row.get(col)
        .and_then(AnswerValue::as_str)
        .unwrap_or_default()
}

/// Extracts an unsigned integer cell from `row`, defaulting to `0`.
#[inline]
pub(crate) fn row_u64(row: &AnswerRow, col: &str) -> u64 {
    row.get(col).and_then(AnswerValue::as_u64).unwrap_or(0)
}

/// Sorts `rows` lexicographically by a sequence of string column names.
pub(crate) fn sort_rows_by_str_cols(rows: &mut [AnswerRow], cols: &[&str]) {
    rows.sort_by(|a, b| {
        for &col in cols {
            let ord = row_str(a, col).cmp(row_str(b, col));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    });
}

/// Formats an optional [`Platform`] as its canonical lowercase serde name (or `"neutral"`).
pub(crate) fn format_platform(platform: Option<Platform>) -> String {
    let Some(p) = platform else {
        return "neutral".to_string();
    };
    serde_json::to_value(p)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{p:?}").to_ascii_lowercase())
}

/// Formats a load-balancer [`SnatMode`] as its canonical string representation.
pub(crate) fn format_snat_mode(snat: SnatMode) -> String {
    match snat {
        SnatMode::None => "none".to_string(),
        SnatMode::Automap => "automap".to_string(),
        SnatMode::Pool(ip) => format!("pool:{ip}"),
    }
}

/// Canonical string name for an [`AclAction`].
pub(crate) const fn acl_action_name(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

/// Canonical string name for a [`BgpOrigin`].
pub(crate) const fn bgp_origin_name(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

/// Canonical string name for a [`RoutePolicyAction`].
pub(crate) const fn policy_action_name(action: RoutePolicyAction) -> &'static str {
    match action {
        RoutePolicyAction::Permit => "PERMIT",
        RoutePolicyAction::Deny => "DENY",
    }
}

/// Serializes a [`SymbolicBgpRoute`] into an [`AnswerValue::Map`].
pub(crate) fn symbolic_route_to_answer_value(route: &SymbolicBgpRoute) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "prefix".to_string(),
        AnswerValue::String(route.prefix.to_string()),
    );
    map.insert(
        "local_preference".to_string(),
        AnswerValue::Int(i64::from(route.local_preference)),
    );
    map.insert("med".to_string(), AnswerValue::Int(i64::from(route.med)));
    map.insert("tag".to_string(), AnswerValue::Int(i64::from(route.tag)));
    map.insert(
        "origin".to_string(),
        AnswerValue::String(bgp_origin_name(route.origin).to_string()),
    );
    map.insert(
        "communities".to_string(),
        AnswerValue::List(
            route
                .communities
                .iter()
                .cloned()
                .map(AnswerValue::String)
                .collect(),
        ),
    );
    map.insert(
        "as_path".to_string(),
        AnswerValue::List(
            route
                .as_path
                .iter()
                .map(|&asn| AnswerValue::Int(i64::from(asn)))
                .collect(),
        ),
    );
    map.insert(
        "next_hop".to_string(),
        route
            .next_hop
            .map_or(AnswerValue::Null, |ip| AnswerValue::String(ip.to_string())),
    );
    AnswerValue::Map(map)
}

/// Canonical string representation of a [`StartLocation`].
pub(crate) fn format_start_location(start: &StartLocation) -> String {
    match start {
        StartLocation::NodeVrf { node, vrf } => format!("{node}[vrf={vrf}]"),
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

/// Serializes a concrete [`Flow`] into an [`AnswerValue::Map`].
pub(crate) fn flow_to_value(flow: Flow) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "src_ip".to_string(),
        AnswerValue::from(flow.src_ip.to_string()),
    );
    map.insert(
        "dst_ip".to_string(),
        AnswerValue::from(flow.dst_ip.to_string()),
    );
    map.insert(
        "ip_protocol".to_string(),
        AnswerValue::from(flow.ip_protocol),
    );
    map.insert("src_port".to_string(), AnswerValue::from(flow.src_port));
    map.insert("dst_port".to_string(), AnswerValue::from(flow.dst_port));
    map.insert("icmp_type".to_string(), AnswerValue::from(flow.icmp_type));
    map.insert("icmp_code".to_string(), AnswerValue::from(flow.icmp_code));
    map.insert(
        "tcp_flags".to_string(),
        AnswerValue::from(flow.tcp_flags.bits()),
    );
    AnswerValue::Map(map)
}

/// Serializes a [`Trace`] into an [`AnswerValue::Map`].
pub(crate) fn trace_to_value(trace: &Trace) -> AnswerValue {
    let hops = trace
        .hops
        .iter()
        .map(|h| AnswerValue::from(format!("{}({})", h.node, h.vrf)))
        .collect();
    let mut map = BTreeMap::new();
    map.insert(
        "disposition".to_string(),
        AnswerValue::from(disposition_name(trace.disposition)),
    );
    map.insert("hops".to_string(), AnswerValue::List(hops));
    AnswerValue::Map(map)
}

/// Serializes a slice of [`Trace`]s into an [`AnswerValue::List`].
pub(crate) fn traces_to_value(traces: &[Trace]) -> AnswerValue {
    AnswerValue::List(traces.iter().map(trace_to_value).collect())
}

/// Collects all `(node, vrf)` start locations across devices and hosts in `snapshot`.
pub(crate) fn all_snapshot_start_locations(snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
    let mut locs = BTreeSet::new();
    for (node, device) in snapshot.devices() {
        locs.insert(StartLocation::node_vrf(node.clone(), DEFAULT_VRF));
        for vrf in device.neutral.vrfs.keys() {
            locs.insert(StartLocation::node_vrf(node.clone(), vrf.clone()));
        }
        for iface in device.neutral.interfaces.values() {
            if let Some(vrf) = iface.vrf() {
                locs.insert(StartLocation::node_vrf(node.clone(), vrf.to_string()));
            }
        }
    }
    for (host_name, host) in snapshot.hosts() {
        locs.insert(StartLocation::node_vrf(
            host_name.clone(),
            host.effective_vrf(),
        ));
    }
    locs.into_iter().collect()
}

/// Computes the worker thread count for batched parallel reachability/loop scans.
pub(crate) fn parallel_worker_count(item_count: usize) -> usize {
    if item_count >= 16 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(item_count / 8)
            .max(1)
    } else {
        1
    }
}
