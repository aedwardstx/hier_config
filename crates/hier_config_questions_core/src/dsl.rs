//! Internal macros and shared helpers for question definitions, tabular schemas,
//! row construction, specifier filtering, and canonical sorting.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{FlowDisposition, StartLocation, Trace};
use hier_config_ir::{
    AclAction, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, InterfaceConfig, NeutralConfig,
    NeutralDeviceConfig, OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    SecretValue, SnatMode, StructureKind,
};
use hier_config_minesweeper::SymbolicBgpRoute;
use hier_config_route_arena::{CompactNextHop, RouteProtocol};
use hier_config_symbolic::Flow;
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerRow, AnswerValue};
use crate::questions::disposition_name;

/// Successful packet delivery dispositions shared across reachability and audit checks.
pub const SUCCESS_DISPOSITIONS: [FlowDisposition; 3] = [
    FlowDisposition::Accepted,
    FlowDisposition::DeliveredToSubnet,
    FlowDisposition::ExitsNetwork,
];

/// Non-delivery / error dispositions shared across reachability and audit checks.
pub const FAILURE_DISPOSITIONS: [FlowDisposition; 10] = [
    FlowDisposition::DeniedIn,
    FlowDisposition::DeniedOut,
    FlowDisposition::NoRoute,
    FlowDisposition::NullRouted,
    FlowDisposition::NeighborUnreachable,
    FlowDisposition::Loop,
    FlowDisposition::MtuExceeded,
    FlowDisposition::MplsLspBroken,
    FlowDisposition::TtlExceeded,
    FlowDisposition::AsymmetricFirewallDrop,
];

/// Maps short type tags to [`AnswerColumnType`].
#[macro_export]
#[doc(hidden)]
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
#[macro_export]
#[doc(hidden)]
macro_rules! answer_columns {
    ( $( $name:literal : $ty:ident ),* $(,)? ) => {
        vec![
            $(
                $crate::answer::AnswerColumn::new($name, $crate::answer_col_type!($ty))
            ),*
        ]
    };
}

/// Builds a compact schema-backed [`AnswerRow`] from concise `"column" => value` pairs
/// without allocating owned `String` column keys or performing quadratic shifts.
#[macro_export]
#[doc(hidden)]
macro_rules! answer_row {
    ( $( $key:literal => $val:expr ),+ $(,)? ) => {{
        static PLAN: std::sync::OnceLock<$crate::answer::StaticRowPlan> =
            std::sync::OnceLock::new();
        let plan = PLAN.get_or_init(|| {
            $crate::answer::StaticRowPlan::from_static_keys(&[ $( $key ),+ ])
        });
        plan.build_row([ $( $crate::answer::AnswerValue::from($val) ),+ ])
    }};
}

/// Builds an [`AnswerValue::Map`] from concise `"key" => value` pairs.
#[macro_export]
#[doc(hidden)]
macro_rules! answer_map {
    ( $( $key:literal => $val:expr ),* $(,)? ) => {{
        let mut map = std::collections::BTreeMap::new();
        $( map.insert($key.to_string(), $crate::answer::AnswerValue::from($val)); )*
        $crate::answer::AnswerValue::Map(map)
    }};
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
#[macro_export]
#[doc(hidden)]
macro_rules! impl_question_builders {
    ( $ty:ident { $( $item:tt )* } ) => {
        impl $ty {
            $crate::impl_question_builders!(@items $( $item )*);
        }
    };
    (@items) => {};
    (@items new_default $(, $( $rest:tt )* )?) => {
        /// Creates a new instance with default parameters.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items set $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub fn $method(mut self, value: $fty) -> Self {
            self.$field = value;
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items const_set $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $fty) -> Self {
            self.$field = value;
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items into_set $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field = value.into();
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items const_some $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $fty) -> Self {
            self.$field = Some(value);
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items some_into $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field = Some(value.into());
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items push $field:ident : $fty:ty => $method:ident $(, $( $rest:tt )* )?) => {
        /// Appends a value to the corresponding question parameter list.
        #[must_use]
        pub fn $method(mut self, value: $fty) -> Self {
            self.$field.push(value);
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
    (@items push_into $field:ident => $method:ident $(, $( $rest:tt )* )?) => {
        /// Appends a value to the corresponding question parameter list.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field.push(value.into());
            self
        }
        $crate::impl_question_builders!(@items $( $( $rest )* )?);
    };
}

/// Defines a `Default`-constructible `*Question` struct together with `new()` and `with_*()` builders.
#[macro_export]
#[doc(hidden)]
macro_rules! define_question {
    (
        $(#[$meta:meta])*
        pub struct $name:ident (nodes);
    ) => {
        $crate::define_question! {
            $(#[$meta])*
            pub struct $name {
                /// Optional device name filter.
                nodes: Vec<String> => set with_nodes,
            }
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty => $kind:ident $(($inner:ty))? $method:ident
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $name {
            $(
                $(#[$fmeta])*
                pub $field: $ty,
            )*
        }

        impl $name {
            /// Creates a new instance with default parameters.
            #[must_use]
            pub fn new() -> Self {
                Self::default()
            }
            $(
                $crate::define_question!(@method $kind $(($inner))? $field : $ty => $method);
            )*
        }
    };
    (@method set $field:ident : $ty:ty => $method:ident) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub fn $method(mut self, value: $ty) -> Self {
            self.$field = value;
            self
        }
    };
    (@method const_set $field:ident : $ty:ty => $method:ident) => {
        /// Sets the corresponding question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $ty) -> Self {
            self.$field = value;
            self
        }
    };
    (@method const_some ($inner:ty) $field:ident : $ty:ty => $method:ident) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub const fn $method(mut self, value: $inner) -> Self {
            self.$field = Some(value);
            self
        }
    };
    (@method some_into $field:ident : $ty:ty => $method:ident) => {
        /// Sets the corresponding optional question parameter.
        #[must_use]
        pub fn $method(mut self, value: impl Into<String>) -> Self {
            self.$field = Some(value.into());
            self
        }
    };
    (@method push ($inner:ty) $field:ident : $ty:ty => $method:ident) => {
        /// Appends a value to the corresponding question parameter list.
        #[must_use]
        pub fn $method(mut self, value: $inner) -> Self {
            self.$field.push(value);
            self
        }
    };
}

/// Defines a `Default`-constructible `*Question` struct together with its
/// `execute(&self, input) -> AnswerTable` method, table name, and column schema.
#[macro_export]
#[doc(hidden)]
macro_rules! define_table_question {
    (
        $(#[$meta:meta])*
        pub struct $name:ident (nodes);
        table = $table:literal,
        input($self:ident, $inp:ident : $inp_ty:ty),
        columns = { $( $col:literal : $cty:ident ),* $(,)? },
        rows($rows:ident) $body:block
    ) => {
        $crate::define_table_question! {
            $(#[$meta])*
            pub struct $name {
                /// Optional device name filter.
                nodes: Vec<String> => set with_nodes,
            }
            table = $table,
            input($self, $inp: $inp_ty),
            columns = { $( $col: $cty ),* },
            rows($rows) $body
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty => $kind:ident $(($inner:ty))? $method:ident
            ),* $(,)?
        }
        table = $table:literal,
        input($self:ident, $inp:ident : $inp_ty:ty),
        columns = { $( $col:literal : $cty:ident ),* $(,)? },
        rows($rows:ident) $body:block
    ) => {
        $crate::define_question! {
            $(#[$meta])*
            pub struct $name {
                $( $(#[$fmeta])* $field: $ty => $kind $(($inner))? $method, )*
            }
        }
        impl $name {
            /// Executes this question and returns a deterministically sorted [`AnswerTable`].
            #[must_use]
            pub fn execute(&$self, $inp: $inp_ty) -> $crate::answer::AnswerTable {
                let mut $rows = Vec::new();
                $body
                $crate::answer::AnswerTable::new($table, $crate::answer_columns! { $( $col: $cty ),* })
                    .with_rows($rows)
            }
        }
    };
}

/// Implements `pub const fn as_str(self) -> &'static str` and `std::fmt::Display`
/// for a `Copy` enum whose variants map to static string labels.
#[macro_export]
#[doc(hidden)]
macro_rules! impl_str_enum {
    ( $ty:ident { $( $variant:ident => $label:literal ),* $(,)? } ) => {
        impl $ty {
            /// Returns the canonical string identifier for this variant.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $label, )*
                }
            }
        }
        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

/// Fast, non-cryptographic `BuildHasher` for short-lived internal lookup sets.
#[derive(Debug, Default, Clone, Copy)]
pub struct FastBuildHasher;

#[derive(Debug, Clone, Copy)]
pub struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }
}

/// Precompiled string-slice filter offering `O(1)` membership checks when
/// `filter.len() > 4` while avoiding heap allocation for empty or small filters.
#[derive(Debug)]
pub enum NodeFilter<'a> {
    All,
    Small(&'a [String]),
    Large(HashSet<&'a str, FastBuildHasher>),
}

impl<'a> NodeFilter<'a> {
    /// Compiles `filter` into an inline or hashed membership matcher.
    pub fn new(filter: &'a [String]) -> Self {
        if filter.is_empty() {
            Self::All
        } else if filter.len() <= 4 {
            Self::Small(filter)
        } else {
            let mut set = HashSet::with_capacity_and_hasher(filter.len(), FastBuildHasher);
            for item in filter {
                set.insert(item.as_str());
            }
            Self::Large(set)
        }
    }

    /// Returns `true` if `candidate` matches this filter.
    #[inline]
    pub fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::All => true,
            Self::Small(items) => items.iter().any(|item| item == candidate),
            Self::Large(set) => set.contains(candidate),
        }
    }
}

/// Returns `true` if `filter` is empty or contains `candidate`.
#[inline]
pub fn matches_filter(filter: &[String], candidate: &str) -> bool {
    filter.is_empty() || filter.iter().any(|item| item == candidate)
}

/// Iterates snapshot devices matching the optional `nodes` filter.
pub fn filtered_devices<'a>(
    snapshot: &'a NetworkSnapshot,
    nodes: &'a [String],
) -> impl Iterator<Item = (&'a String, &'a NeutralDeviceConfig)> {
    let node_filter = NodeFilter::new(nodes);
    snapshot
        .devices()
        .iter()
        .filter(move |(node, _)| node_filter.matches(node))
}

/// Iterates device interfaces matching optional `interfaces` and `vrfs` filters.
pub fn filtered_interfaces<'a>(
    device: &'a NeutralDeviceConfig,
    interfaces: &'a [String],
    vrfs: &'a [String],
) -> impl Iterator<Item = (&'a String, &'a InterfaceConfig)> {
    let iface_filter = NodeFilter::new(interfaces);
    let vrf_filter = NodeFilter::new(vrfs);
    device
        .neutral
        .interfaces
        .iter()
        .filter(move |(name, iface)| {
            iface_filter.matches(name) && vrf_filter.matches(iface.vrf().unwrap_or(DEFAULT_VRF))
        })
}

/// Extracts a string cell from `row`, defaulting to `""`.
#[inline]
pub fn row_str<'a>(row: &'a AnswerRow, col: &str) -> &'a str {
    row.get(col)
        .and_then(AnswerValue::as_str)
        .unwrap_or_default()
}

/// Extracts an unsigned integer cell from `row`, defaulting to `0`.
#[inline]
pub fn row_u64(row: &AnswerRow, col: &str) -> u64 {
    row.get(col).and_then(AnswerValue::as_u64).unwrap_or(0)
}

/// Sorts `rows` lexicographically by a sequence of string column names,
/// pre-resolving column ordinals once when rows share a [`crate::answer::RowSchema`].
pub fn sort_rows_by_str_cols(rows: &mut [AnswerRow], cols: &[&str]) {
    if rows.len() <= 1 || cols.is_empty() {
        return;
    }
    if let Some(schema) = rows.first().and_then(AnswerRow::shared_schema)
        && rows
            .iter()
            .all(|r| r.shared_schema().is_some_and(|s| Arc::ptr_eq(s, schema)))
    {
        let schema = Arc::clone(schema);
        let col_indices: Vec<usize> = cols.iter().filter_map(|&c| schema.index_of(c)).collect();
        if col_indices.is_empty() {
            return;
        }
        rows.sort_by(|a, b| {
            for &idx in &col_indices {
                let sa = a
                    .schema_col_value(&schema, idx)
                    .and_then(AnswerValue::as_str)
                    .unwrap_or_default();
                let sb = b
                    .schema_col_value(&schema, idx)
                    .and_then(AnswerValue::as_str)
                    .unwrap_or_default();
                let ord = sa.cmp(sb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        });
        return;
    }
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

/// Collects an iterator of string-like items into an [`AnswerValue::List`].
pub fn str_list<I, S>(iter: I) -> AnswerValue
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    AnswerValue::List(
        iter.into_iter()
            .map(|s| AnswerValue::String(s.into()))
            .collect(),
    )
}

/// Canonical lowercase `snake_case` name for a [`Platform`].
pub const fn platform_snake_name(platform: Platform) -> &'static str {
    match platform {
        Platform::AristaEos => "arista_eos",
        Platform::ArubaAoscx => "aruba_aoscx",
        Platform::CiscoIos => "cisco_ios",
        Platform::CiscoNxos => "cisco_nxos",
        Platform::CiscoXr => "cisco_xr",
        Platform::FortinetFortios => "fortinet_fortios",
        Platform::Generic => "generic",
        Platform::HpComware5 => "hp_comware5",
        Platform::HpProcurve => "hp_procurve",
        Platform::HuaweiVrp => "huawei_vrp",
        Platform::JuniperJunos => "juniper_junos",
        Platform::NokiaSrl => "nokia_srl",
        Platform::RuckusFastiron => "ruckus_fastiron",
        Platform::Vyos => "vyos",
    }
}

/// Formats an optional [`Platform`] as its canonical lowercase serde name (or `"neutral"`).
pub fn format_platform(platform: Option<Platform>) -> String {
    platform.map_or("neutral", platform_snake_name).to_string()
}

/// Formats a load-balancer [`SnatMode`] as its canonical string representation.
pub fn format_snat_mode(snat: SnatMode) -> String {
    match snat {
        SnatMode::None => "none".to_string(),
        SnatMode::Automap => "automap".to_string(),
        SnatMode::Pool(ip) => format!("pool:{ip}"),
    }
}

/// Canonical string name for an [`AclAction`].
pub const fn acl_action_name(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

/// Canonical string name for a [`BgpOrigin`].
pub const fn bgp_origin_name(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

/// Canonical string name for a [`RoutePolicyAction`].
pub const fn policy_action_name(action: RoutePolicyAction) -> &'static str {
    match action {
        RoutePolicyAction::Permit => "PERMIT",
        RoutePolicyAction::Deny => "DENY",
    }
}

/// Serializes a [`SymbolicBgpRoute`] into an [`AnswerValue::Map`].
///
/// Preserves all standard Batfish keys (`prefix`, `local_preference`, `med`, `tag`,
/// `origin`, `communities`, `as_path`, `next_hop`) and includes optional extended
/// Minesweeper attributes only when populated.
pub fn symbolic_route_to_answer_value(route: &SymbolicBgpRoute) -> AnswerValue {
    let mut map = std::collections::BTreeMap::new();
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
        str_list(route.communities.iter().cloned()),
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
    if route.next_hop_self {
        map.insert("next_hop_self".to_string(), AnswerValue::Bool(true));
    }
    if let Some(w) = route.weight {
        map.insert("weight".to_string(), AnswerValue::Int(i64::from(w)));
    }
    if let Some(c) = route.color {
        map.insert("color".to_string(), AnswerValue::Int(i64::from(c)));
    }
    if let Some(c2) = route.color2 {
        map.insert("color2".to_string(), AnswerValue::Int(i64::from(c2)));
    }
    if let Some(igp) = route.igp_metric {
        map.insert("igp_metric".to_string(), AnswerValue::Int(i64::from(igp)));
    }
    if let Some(iface) = &route.next_hop_interface {
        map.insert(
            "next_hop_interface".to_string(),
            AnswerValue::String(iface.clone()),
        );
    }
    if let Some(proto) = &route.protocol {
        map.insert("protocol".to_string(), AnswerValue::String(proto.clone()));
    }
    if let Some(sp) = route.source_protocol {
        map.insert(
            "source_protocol".to_string(),
            AnswerValue::String(format!("{sp:?}").to_ascii_lowercase()),
        );
    }
    if let Some(vrf) = &route.source_vrf {
        map.insert("source_vrf".to_string(), AnswerValue::String(vrf.clone()));
    }
    if route.is_external_route {
        map.insert("is_external_route".to_string(), AnswerValue::Bool(true));
    }
    if !route.satisfied_conditions.is_empty() {
        map.insert(
            "satisfied_conditions".to_string(),
            str_list(route.satisfied_conditions.iter().cloned()),
        );
    }
    AnswerValue::Map(map)
}

/// Canonical string representation of a [`StartLocation`].
pub fn format_start_location(start: &StartLocation) -> String {
    match start {
        StartLocation::NodeVrf { node, vrf } => format!("{node}[vrf={vrf}]"),
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

/// Serializes a concrete [`Flow`] into an [`AnswerValue::Map`].
pub fn flow_to_value(flow: Flow) -> AnswerValue {
    answer_map! {
        "src_ip" => flow.src_ip.to_string(),
        "dst_ip" => flow.dst_ip.to_string(),
        "ip_protocol" => flow.ip_protocol,
        "src_port" => flow.src_port,
        "dst_port" => flow.dst_port,
        "icmp_type" => flow.icmp_type,
        "icmp_code" => flow.icmp_code,
        "tcp_flags" => flow.tcp_flags.bits(),
    }
}

/// Serializes a [`Trace`]'s hops into an [`AnswerValue::List`] of `"node(vrf)"` strings.
pub fn trace_hops_to_value(trace: &Trace) -> AnswerValue {
    str_list(trace.hops.iter().map(|h| format!("{}({})", h.node, h.vrf)))
}

/// Serializes a [`Trace`] into an [`AnswerValue::Map`].
pub fn trace_to_value(trace: &Trace) -> AnswerValue {
    answer_map! {
        "disposition" => disposition_name(trace.disposition),
        "hops" => trace_hops_to_value(trace),
    }
}

/// Collects all OSPF area IDs referenced by `ospf` (explicit areas, networks, and interface areas).
pub fn ospf_area_ids(ospf: &OspfProcess) -> BTreeSet<u32> {
    ospf.areas
        .keys()
        .copied()
        .chain(ospf.networks.iter().map(|n| n.area))
        .chain(ospf.interface_areas.values().copied())
        .collect()
}

/// Evaluates `policy` against `ctx` using all policy tables (including IPv4 and
/// IPv6 ACLs) from `model`.
pub fn eval_route_policy_for_model(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    model: &NeutralConfig,
) -> bool {
    let mut env = hier_config_ir::PolicyEvalEnv::new(
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
    );
    env.ipv4_acls = model.ipv4_acls_or_empty();
    env.ipv6_acls = model.ipv6_acls_or_empty();
    env.all_policies = &model.policy.route_policies;
    hier_config_ir::evaluate_route_policy_with_env(policy, ctx, &env)
}

/// Decodes a [`CompactNextHop`] into `(nh_type, nh_ip, nh_iface, next_vrf)` using packed RIB tables.
pub fn decode_compact_next_hop<'a>(
    nh: CompactNextHop,
    ifaces: &'a [String],
    neighbors: &[std::net::IpAddr],
    next_vrfs: &'a [String],
) -> (
    &'static str,
    Option<std::net::IpAddr>,
    Option<&'a str>,
    Option<&'a str>,
) {
    match nh {
        CompactNextHop::Connected { iface } => (
            "connected",
            None,
            Some(ifaces.get(usize::from(iface.0)).map_or("", String::as_str)),
            None,
        ),
        CompactNextHop::Forward { iface, neighbor } => {
            let if_s = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
            if !neighbor.is_none()
                && let Some(&addr) = neighbors.get(usize::from(neighbor.0))
            {
                ("interface_and_ip", Some(addr), Some(if_s), None)
            } else {
                ("interface", None, Some(if_s), None)
            }
        }
        CompactNextHop::Ip { neighbor } => (
            "ip",
            neighbors.get(usize::from(neighbor.0)).copied(),
            None,
            None,
        ),
        CompactNextHop::Discard => ("discard", None, None, None),
        CompactNextHop::NextVrf { vrf } => (
            "next_vrf",
            None,
            None,
            Some(next_vrfs.get(usize::from(vrf.0)).map_or("", String::as_str)),
        ),
    }
}

/// Serializes a slice of [`Trace`]s into an [`AnswerValue::List`].
pub fn traces_to_value(traces: &[Trace]) -> AnswerValue {
    AnswerValue::List(traces.iter().map(trace_to_value).collect())
}

/// Collects all `(node, vrf)` start locations across devices and hosts in `snapshot`.
pub fn all_snapshot_start_locations(snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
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

/// Canonical string name for a [`RouteProtocol`].
pub const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::Connected => "connected",
        RouteProtocol::Static => "static",
        RouteProtocol::Ospf => "ospf",
        RouteProtocol::OspfInterArea => "ospf_inter_area",
        RouteProtocol::OspfE1 => "ospf_e1",
        RouteProtocol::OspfE2 => "ospf_e2",
        RouteProtocol::IsisL1 => "isis_l1",
        RouteProtocol::IsisL2 => "isis_l2",
        RouteProtocol::EigrpInternal => "eigrp_internal",
        RouteProtocol::EigrpExternal => "eigrp_external",
        RouteProtocol::Rip => "rip",
        RouteProtocol::Ebgp => "ebgp",
        RouteProtocol::Ibgp => "ibgp",
        RouteProtocol::EvpnType5 => "evpn_type5",
    }
}

/// Canonical string name for a [`StructureKind`].
pub const fn structure_kind_name(kind: StructureKind) -> &'static str {
    match kind {
        StructureKind::Ipv4Acl => "ipv4_acl",
        StructureKind::Ipv6Acl => "ipv6_acl",
        StructureKind::PrefixList => "prefix_list",
        StructureKind::RoutePolicy => "route_policy",
        StructureKind::Vrf => "vrf",
        StructureKind::Vlan => "vlan",
        StructureKind::Interface => "interface",
        StructureKind::NetworkObjectGroup => "network_object_group",
        StructureKind::ServiceObjectGroup => "service_object_group",
        StructureKind::CommunityList => "community_list",
        StructureKind::AsPathAccessList => "as_path_access_list",
        StructureKind::NatPool => "nat_pool",
        StructureKind::PbrPolicy => "pbr_policy",
        StructureKind::SecurityZone => "security_zone",
        StructureKind::FirewallPolicy => "firewall_policy",
        StructureKind::LbPool => "lb_pool",
        StructureKind::VirtualServer => "virtual_server",
        StructureKind::NacUserRole => "nac_user_role",
        StructureKind::RouteCondition => "route_condition",
        StructureKind::QosClassMap => "qos_class_map",
        StructureKind::QosPolicyMap => "qos_policy_map",
        StructureKind::BfdProfile => "bfd_profile",
    }
}

/// Resolves the effective BGP MD5/auth password for `nbr`, falling back to its peer-group.
pub fn effective_bgp_password<'a>(
    bgp: &'a BgpProcess,
    nbr: &'a BgpNeighbor,
) -> Option<&'a SecretValue> {
    nbr.password.as_ref().or_else(|| {
        nbr.peer_group
            .as_deref()
            .and_then(|pg| bgp.peer_groups.get(pg))
            .and_then(|pg| pg.password.as_ref())
    })
}

/// Evaluates `items` in parallel chunks across [`parallel_worker_count`] scoped threads,
/// concatenating each chunk's returned `Vec<R>`.
pub fn parallel_eval_chunks<T, R, E, F>(items: &[T], eval_chunk: F) -> Result<Vec<R>, E>
where
    T: Sync,
    R: Send,
    E: Send,
    F: Fn(&[T]) -> Result<Vec<R>, E> + Sync,
{
    let workers = parallel_worker_count(items.len());
    if workers <= 1 {
        return eval_chunk(items);
    }
    let chunk_len = items.len().div_ceil(workers);
    let eval_ref = &eval_chunk;
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(chunk_len)
            .map(|chunk| scope.spawn(move || eval_ref(chunk)))
            .collect();
        let mut all = Vec::new();
        for handle in handles {
            let part = handle
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
            all.extend(part);
        }
        Ok(all)
    })
}

/// Computes the worker thread count for batched parallel reachability/loop scans.
pub fn parallel_worker_count(item_count: usize) -> usize {
    if item_count >= 16 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(item_count / 8)
            .max(1)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_filter_small_and_large_match_identically() {
        let empty: Vec<String> = Vec::new();
        let all = NodeFilter::new(&empty);
        assert!(all.matches("anything"));

        let small: Vec<String> = vec!["r1".to_string(), "r2".to_string()];
        let small_f = NodeFilter::new(&small);
        assert!(small_f.matches("r1"));
        assert!(!small_f.matches("r3"));

        let large: Vec<String> = (0..64).map(|i| format!("leaf-{i:02}")).collect();
        let large_f = NodeFilter::new(&large);
        for i in 0..64 {
            let name = format!("leaf-{i:02}");
            assert!(large_f.matches(&name));
            assert!(matches_filter(&large, &name));
        }
        assert!(!large_f.matches("spine-01"));
        assert!(!matches_filter(&large, "spine-01"));
    }

    #[test]
    fn sort_rows_by_str_cols_fast_path_and_heterogeneous_fallback() {
        let mut rows = vec![
            answer_row! { "node" => "r2", "vrf" => "blue" },
            answer_row! { "node" => "r1", "vrf" => "red" },
            answer_row! { "node" => "r1", "vrf" => "blue" },
        ];
        sort_rows_by_str_cols(&mut rows, &["node", "vrf", "missing"]);
        let keys: Vec<(&str, &str)> = rows
            .iter()
            .map(|r| (row_str(r, "node"), row_str(r, "vrf")))
            .collect();
        assert_eq!(keys, vec![("r1", "blue"), ("r1", "red"), ("r2", "blue")]);

        let mut hetero = vec![
            AnswerRow::new().with_value("node", "r2"),
            answer_row! { "node" => "r1", "extra" => "x" },
        ];
        sort_rows_by_str_cols(&mut hetero, &["node"]);
        assert_eq!(row_str(&hetero[0], "node"), "r1");
        assert_eq!(row_str(&hetero[1], "node"), "r2");
    }

    #[test]
    fn format_platform_matches_serde_for_all_variants() {
        assert_eq!(format_platform(None), "neutral");
        for p in Platform::ALL {
            let serde_name = serde_json::to_value(p)
                .expect("serialize Platform")
                .as_str()
                .expect("platform string")
                .to_string();
            assert_eq!(platform_snake_name(p), serde_name);
            assert_eq!(format_platform(Some(p)), serde_name);
        }
    }
}
