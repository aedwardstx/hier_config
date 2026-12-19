//! Internal macros and shared helpers for question definitions, tabular schemas,
//! row construction, specifier filtering, and canonical sorting.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use hier_config_core::Platform;
use hier_config_dataplane::{
    CompactNextHop, Flow, FlowDisposition, RouteProtocol, StartLocation, SymbolicBgpRoute, Trace,
};
use hier_config_ir::{
    AclAction, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, InterfaceConfig, NeutralConfig,
    NeutralDeviceConfig, OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    SecretValue, SnatMode, StructureKind, evaluate_route_policy_full,
};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerRow, AnswerValue};
use crate::questions::disposition_name;

/// Successful packet delivery dispositions shared across reachability and audit checks.
pub(crate) const SUCCESS_DISPOSITIONS: [FlowDisposition; 3] = [
    FlowDisposition::Accepted,
    FlowDisposition::DeliveredToSubnet,
    FlowDisposition::ExitsNetwork,
];

/// Non-delivery / error dispositions shared across reachability and audit checks.
pub(crate) const FAILURE_DISPOSITIONS: [FlowDisposition; 6] = [
    FlowDisposition::DeniedIn,
    FlowDisposition::DeniedOut,
    FlowDisposition::NoRoute,
    FlowDisposition::NullRouted,
    FlowDisposition::NeighborUnreachable,
    FlowDisposition::Loop,
];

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

/// Builds an [`AnswerValue::Map`] from concise `"key" => value` pairs.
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

/// Defines a `Default`-constructible `*Question` struct together with `new()` and `with_*()` builders.
macro_rules! define_question {
    (
        $(#[$meta:meta])*
        pub struct $name:ident (nodes);
    ) => {
        define_question! {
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
                define_question!(@method $kind $(($inner))? $field : $ty => $method);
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
macro_rules! define_table_question {
    (
        $(#[$meta:meta])*
        pub struct $name:ident (nodes);
        table = $table:literal,
        input($self:ident, $inp:ident : $inp_ty:ty),
        columns = { $( $col:literal : $cty:ident ),* $(,)? },
        rows($rows:ident) $body:block
    ) => {
        define_table_question! {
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
        define_question! {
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
                $crate::answer::AnswerTable::new($table, answer_columns! { $( $col: $cty ),* })
                    .with_rows($rows)
            }
        }
    };
}

/// Implements `pub const fn as_str(self) -> &'static str` and `std::fmt::Display`
/// for a `Copy` enum whose variants map to static string labels.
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

/// Collects an iterator of string-like items into an [`AnswerValue::List`].
pub(crate) fn str_list<I, S>(iter: I) -> AnswerValue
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
    answer_map! {
        "prefix" => route.prefix.to_string(),
        "local_preference" => i64::from(route.local_preference),
        "med" => i64::from(route.med),
        "tag" => i64::from(route.tag),
        "origin" => bgp_origin_name(route.origin),
        "communities" => str_list(route.communities.iter().cloned()),
        "as_path" => AnswerValue::List(
            route
                .as_path
                .iter()
                .map(|&asn| AnswerValue::Int(i64::from(asn)))
                .collect(),
        ),
        "next_hop" => route.next_hop.map(|ip| ip.to_string()),
    }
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
pub(crate) fn trace_hops_to_value(trace: &Trace) -> AnswerValue {
    str_list(trace.hops.iter().map(|h| format!("{}({})", h.node, h.vrf)))
}

/// Serializes a [`Trace`] into an [`AnswerValue::Map`].
pub(crate) fn trace_to_value(trace: &Trace) -> AnswerValue {
    answer_map! {
        "disposition" => disposition_name(trace.disposition),
        "hops" => trace_hops_to_value(trace),
    }
}

/// Collects all OSPF area IDs referenced by `ospf` (explicit areas, networks, and interface areas).
pub(crate) fn ospf_area_ids(ospf: &OspfProcess) -> BTreeSet<u32> {
    ospf.areas
        .keys()
        .copied()
        .chain(ospf.networks.iter().map(|n| n.area))
        .chain(ospf.interface_areas.values().copied())
        .collect()
}

/// Evaluates `policy` against `ctx` using all policy tables from `model`.
pub(crate) fn eval_route_policy_for_model(
    policy: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    model: &NeutralConfig,
) -> bool {
    evaluate_route_policy_full(
        policy,
        ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    )
}

/// Decodes a [`CompactNextHop`] into `(nh_type, nh_ip, nh_iface, next_vrf)` using packed RIB tables.
pub(crate) fn decode_compact_next_hop<'a>(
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

/// Canonical string name for a [`RouteProtocol`].
pub(crate) const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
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
pub(crate) const fn structure_kind_name(kind: StructureKind) -> &'static str {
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
pub(crate) fn effective_bgp_password<'a>(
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
pub(crate) fn parallel_eval_chunks<T, R, E, F>(items: &[T], eval_chunk: F) -> Result<Vec<R>, E>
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
