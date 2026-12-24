use super::{
    AclAction, AnswerRow, AnswerTable, AnswerValue, BTreeMap, BTreeSet, BddArena, BddId,
    BddLimitError, DEFAULT_MAX_BDD_NODES, Flow, HeaderConstraint, HeaderSpace, HsIpPrefix,
    HsPortRange, IpAddr, IpVersion, Ipv4Addr, IrIpPrefix, NetworkSnapshot, QuestionError, TcpFlags,
    TcpFlagsMatch, acl_action_name, encode_ipv4_acl_line, encode_ipv6_acl_line,
    expand_application_name, expand_ipv6_object_groups_with_resolutions,
    expand_object_groups_with_resolutions, filter_line_reachability, flow_to_value,
    ipv6_filter_line_reachability, matches_filter_list, prefix_bounds_u128,
    resolve_network_object_group_with_resolutions, resolve_service_object_group, test_filter,
    test_ipv6_filter, zone_policy_line_reachability_with_resolutions,
};

// ============================================================================
// 3. TestFiltersQuestion, FilterLineReachabilityQuestion, SearchFiltersQuestion
// ============================================================================

/// Batfish-analogous `testFilters` question evaluating a concrete [`Flow`] against ACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFiltersQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all ACLs of the flow's address family).
    pub filters: Vec<String>,
    /// Concrete packet header to evaluate.
    pub flow: Flow,
}

impl_question_builders!(TestFiltersQuestion {
    set nodes: Vec<String> => with_nodes,
    set filters: Vec<String> => with_filters,
});

impl TestFiltersQuestion {
    /// Creates a new [`TestFiltersQuestion`] for `flow`.
    pub const fn new(flow: Flow) -> Self {
        Self {
            nodes: Vec::new(),
            filters: Vec::new(),
            flow,
        }
    }

    /// Restricts evaluation to the given ACL names.
    /// Validates that port constraints (`src_port` / `dst_port`) on [`Self::flow`]
    /// are paired with a port-bearing IP protocol (`TCP` = 6, `UDP` = 17, or
    /// `SCTP` = 132).
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] with an actionable diagnostic
    /// when non-zero ports are supplied for a non-TCP/UDP/SCTP protocol.
    pub fn validate(&self) -> Result<(), QuestionError> {
        if let Some(msg) = flow_port_protocol_diagnostic(self.flow) {
            return Err(QuestionError::InvalidParameter(msg));
        }
        Ok(())
    }

    /// Validates a [`HeaderConstraint`] intended for `testFilters`, rejecting
    /// port constraints (`src_ports` / `dst_ports`) that do not narrow
    /// `ip_protocols` exclusively to `TCP` (6), `UDP` (17), or `SCTP` (132).
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] with an actionable diagnostic
    /// when ports are constrained without narrowing IP protocols to TCP/UDP/SCTP.
    pub fn validate_header_constraint(headers: &HeaderConstraint) -> Result<(), QuestionError> {
        let has_ports = !headers.src_ports.is_empty() || !headers.dst_ports.is_empty();
        if !has_ports {
            return Ok(());
        }
        if headers.ip_protocols.is_empty() {
            return Err(QuestionError::InvalidParameter(
                "testFilters port constraint (src_ports/dst_ports) requires narrowing \
                 ip_protocols to TCP (6), UDP (17), or SCTP (132)"
                    .to_string(),
            ));
        }
        let non_port_protos: Vec<u8> = headers
            .ip_protocols
            .iter()
            .copied()
            .filter(|&p| !is_port_bearing_protocol(p))
            .collect();
        if !non_port_protos.is_empty() {
            return Err(QuestionError::InvalidParameter(format!(
                "testFilters port constraint (src_ports/dst_ports) is incompatible with \
                 IP protocol(s) {non_port_protos:?}; narrow ip_protocols to TCP (6), UDP (17), or SCTP (132)"
            )));
        }
        Ok(())
    }

    /// Validates [`Self::flow`] via [`Self::validate`] and then evaluates matching ACLs.
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if port constraints are given
    /// without narrowing `ip_protocol` to `TCP` (6), `UDP` (17), or `SCTP` (132).
    pub fn execute_checked(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        self.validate()?;
        Ok(self.execute(snapshot))
    }

    /// Evaluates matching ACLs across `snapshot` and returns a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "filter_name": Str, "address_family": Str, "action": Str,
            "matched_line": Int, "matched_line_name": Str, "flow": Obj,
            "diagnostic": Str, "citation": Obj,
        };

        let diagnostic = flow_port_protocol_diagnostic(self.flow);
        let is_v4 = matches!(
            (self.flow.src_ip, self.flow.dst_ip),
            (IpAddr::V4(_), IpAddr::V4(_))
        );
        let is_v6 = matches!(
            (self.flow.src_ip, self.flow.dst_ip),
            (IpAddr::V6(_), IpAddr::V6(_))
        );
        let flow_val = flow_to_value(self.flow);
        let mut rows = Vec::new();

        let mut push_filter_row =
            |node: &str, acl_name: &str, af: &str, res: hier_config_symbolic::FilterResult| {
                let detail = res
                    .matched_line_name
                    .clone()
                    .or_else(|| res.matched_line.map(|idx| format!("index {}", idx + 1)));
                let citation = crate::citations::resolve_stanza_citation(
                    snapshot,
                    node,
                    crate::citations::CitationKind::Acl,
                    acl_name,
                    detail.as_deref(),
                )
                .map_or(AnswerValue::Null, |c| {
                    crate::citations::citation_to_answer_value(&c)
                });
                rows.push(answer_row! {
                    "node" => node, "filter_name" => acl_name, "address_family" => af,
                    "action" => acl_action_name(res.action), "matched_line" => res.matched_line,
                    "matched_line_name" => res.matched_line_name, "flow" => flow_val.clone(),
                    "diagnostic" => diagnostic.clone(), "citation" => citation,
                });
            };

        for (node_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            if is_v4 {
                for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                    if matches_filter_list(&self.filters, acl_name) {
                        let expanded = expand_v4_acl_with_resolutions(
                            &device.neutral,
                            acl,
                            Some(snapshot.resolutions()),
                        );
                        push_filter_row(
                            node_name,
                            acl_name,
                            "ipv4",
                            test_filter(&expanded, self.flow),
                        );
                    }
                }
            }
            if is_v6 {
                for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                    if matches_filter_list(&self.filters, acl_name) {
                        let expanded = expand_v6_acl_with_resolutions(
                            &device.neutral,
                            acl,
                            Some(snapshot.resolutions()),
                        );
                        push_filter_row(
                            node_name,
                            acl_name,
                            "ipv6",
                            test_ipv6_filter(&expanded, self.flow),
                        );
                    }
                }
            }
        }

        AnswerTable::new("test_filters", columns).with_rows(rows)
    }
}

const fn is_port_bearing_protocol(ip_protocol: u8) -> bool {
    matches!(ip_protocol, 6 | 17 | 132)
}

fn flow_port_protocol_diagnostic(flow: Flow) -> Option<String> {
    let has_ports = flow.src_port != 0 || flow.dst_port != 0;
    if has_ports && !is_port_bearing_protocol(flow.ip_protocol) {
        Some(format!(
            "port constraint (src_port={}, dst_port={}) given without narrowing ip_protocol \
             (currently {}); narrow ip_protocol to TCP (6), UDP (17), or SCTP (132)",
            flow.src_port, flow.dst_port, flow.ip_protocol
        ))
    } else {
        None
    }
}

define_question! {
    /// Batfish-analogous `filterLineReachability` question detecting shadowed or
    /// independently unmatchable ACL lines via BDD analysis.
    pub struct FilterLineReachabilityQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
        filters: Vec<String> => set with_filters,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl FilterLineReachabilityQuestion {
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let max_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let columns = answer_columns! {
            "node": Str, "filter_name": Str, "address_family": Str,
            "unreachable_line_index": Int, "unreachable_line_name": Str,
            "blocking_lines": List, "independently_unmatchable": Bool,
        };

        let dedup = collect_deduplicated_acls(snapshot, &self.nodes, &self.filters, true, true);
        let v4_results: Vec<Vec<hier_config_symbolic::ShadowedLine>> =
            solve_parallel_items(&dedup.unique_v4, |acl| {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                filter_line_reachability(&mut bdd, acl).map_err(QuestionError::from)
            })?;
        let v6_results: Vec<Vec<hier_config_symbolic::ShadowedLine>> =
            solve_parallel_items(&dedup.unique_v6, |acl| {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                ipv6_filter_line_reachability(&mut bdd, acl).map_err(QuestionError::from)
            })?;

        let mut v4_pos = 0usize;
        let mut v6_pos = 0usize;
        let mut zone_cache: ShadowedCache<ResolvedZoneRuleKey> = BTreeMap::new();
        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            push_shadowed_rows(
                node_name,
                "ipv4",
                &dedup.v4_refs,
                &v4_results,
                &mut v4_pos,
                &mut rows,
            );
            push_shadowed_rows(
                node_name,
                "ipv6",
                &dedup.v6_refs,
                &v6_results,
                &mut v6_pos,
                &mut rows,
            );
            if !device.neutral.zone_policies().is_empty() {
                self.append_zone_policy_shadowed_rows(
                    node_name,
                    &device.neutral,
                    snapshot.resolutions(),
                    max_nodes,
                    &mut zone_cache,
                    &mut rows,
                )?;
            }
        }

        Ok(AnswerTable::new("filter_line_reachability", columns).with_rows(rows))
    }

    fn append_zone_policy_shadowed_rows(
        &self,
        node_name: &str,
        model: &hier_config_ir::NeutralConfig,
        resolutions: &hier_config_topology::RuntimeResolutions,
        max_nodes: usize,
        zone_cache: &mut ShadowedCache<ResolvedZoneRuleKey>,
        rows: &mut Vec<AnswerRow>,
    ) -> Result<(), QuestionError> {
        for (src_zone, dst_zone) in collect_zone_policy_pairs(model) {
            let policy_name = format!("{src_zone}->{dst_zone}");
            if !matches_filter_list(&self.filters, &policy_name) {
                continue;
            }
            let key = resolve_zone_policy_key(model, src_zone, dst_zone, resolutions);
            if key.is_empty() {
                continue;
            }
            let bucket = zone_cache.entry(key.len()).or_default();
            let shadowed_lines = if let Some((_, cached)) =
                bucket.iter().find(|(cached_key, _)| cached_key == &key)
            {
                cached.clone()
            } else {
                let mut bdd = BddArena::with_max_nodes(max_nodes);
                let computed = zone_policy_line_reachability_with_resolutions(
                    &mut bdd,
                    model,
                    src_zone,
                    dst_zone,
                    Some(resolutions),
                )?;
                bucket.push((key, computed.clone()));
                computed
            };
            for shadowed in &shadowed_lines {
                rows.push(shadowed_line_row(
                    node_name,
                    &policy_name,
                    "zone_policy",
                    shadowed,
                ));
            }
        }
        Ok(())
    }
}

type ShadowedCache<L> = BTreeMap<usize, Vec<(Vec<L>, Vec<hier_config_symbolic::ShadowedLine>)>>;

#[derive(PartialEq, Eq)]
struct ResolvedZoneRuleKey {
    rule_index: usize,
    name: String,
    has_src_constraint: bool,
    src_prefixes: Vec<IrIpPrefix>,
    has_dst_constraint: bool,
    dst_prefixes: Vec<IrIpPrefix>,
    internet_services: Vec<String>,
    ip_protocols: Vec<hier_config_ir::IpProtocol>,
    dst_ports: Vec<hier_config_ir::PortRange>,
    has_app_constraint: bool,
    expanded_apps: Vec<String>,
    resolved_services: Vec<hier_config_ir::ServiceObjectEntry>,
}

fn normalize_zones(zones: &hier_config_ir::SharedStrSet) -> Vec<&str> {
    if zones.is_empty() {
        return vec!["any"];
    }
    zones
        .iter()
        .map(|z| {
            if z.eq_ignore_ascii_case("any") {
                "any"
            } else {
                z
            }
        })
        .collect()
}

fn collect_zone_policy_pairs(config: &hier_config_ir::NeutralConfig) -> BTreeSet<(&str, &str)> {
    let mut pairs = BTreeSet::new();
    for rule in config.zone_policies().iter().filter(|r| r.enabled) {
        let srcs = normalize_zones(&rule.src_zones);
        let dsts = normalize_zones(&rule.dst_zones);
        for &s in &srcs {
            for &d in &dsts {
                pairs.insert((s, d));
            }
        }
    }
    pairs
}

fn resolve_zone_prefixes(
    config: &hier_config_ir::NeutralConfig,
    prefixes: &[IrIpPrefix],
    groups: &hier_config_ir::SharedStrSet,
    resolutions: &hier_config_topology::RuntimeResolutions,
) -> (bool, Vec<IrIpPrefix>) {
    let mut out = prefixes.to_vec();
    for group in groups {
        out.extend(resolve_network_object_group_with_resolutions(
            config,
            group,
            Some(resolutions),
        ));
    }
    (!prefixes.is_empty() || !groups.is_empty(), out)
}

fn resolve_zone_policy_key(
    config: &hier_config_ir::NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    resolutions: &hier_config_topology::RuntimeResolutions,
) -> Vec<ResolvedZoneRuleKey> {
    let mut key = Vec::new();
    for (idx, rule) in config.zone_policies().iter().enumerate() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        let (has_src_constraint, src_prefixes) = resolve_zone_prefixes(
            config,
            rule.src_prefixes(),
            &rule.src_object_groups,
            resolutions,
        );
        let (has_dst_constraint, dst_prefixes) = resolve_zone_prefixes(
            config,
            rule.dst_prefixes(),
            &rule.dst_object_groups,
            resolutions,
        );

        let has_app_constraint = !rule.applications.is_empty();
        let mut expanded_apps = Vec::new();
        let mut resolved_services = Vec::new();
        let empty_apps = hier_config_ir::CatalogMap::new();
        let app_groups = config
            .security
            .as_deref()
            .map_or(&empty_apps, |s| &s.application_groups);
        for app in &rule.applications {
            for leaf in expand_application_name(app, app_groups) {
                if config
                    .security
                    .as_deref()
                    .is_some_and(|s| s.service_object_groups.contains_key(&leaf))
                {
                    resolved_services.extend(resolve_service_object_group(config, &leaf));
                } else {
                    expanded_apps.push(leaf);
                }
            }
        }

        key.push(ResolvedZoneRuleKey {
            rule_index: idx,
            name: rule.name.to_string(),
            has_src_constraint,
            src_prefixes,
            has_dst_constraint,
            dst_prefixes,
            internet_services: rule
                .internet_services()
                .iter()
                .map(str::to_string)
                .collect(),
            ip_protocols: rule.ip_protocols().to_vec(),
            dst_ports: rule.dst_ports().to_vec(),
            has_app_constraint,
            expanded_apps,
            resolved_services,
        });
    }
    key
}

fn shadowed_line_row(
    node_name: &str,
    acl_name: &str,
    family: &str,
    shadowed: &hier_config_symbolic::ShadowedLine,
) -> AnswerRow {
    let blocking: Vec<AnswerValue> = shadowed
        .blocking_lines
        .iter()
        .map(|&idx| AnswerValue::from(idx))
        .collect();
    answer_row! {
        "node" => node_name, "filter_name" => acl_name, "address_family" => family,
        "unreachable_line_index" => shadowed.line_index,
        "unreachable_line_name" => shadowed.line_name.clone(),
        "blocking_lines" => AnswerValue::List(blocking),
        "independently_unmatchable" => shadowed.independently_unmatchable,
    }
}

/// Batfish-analogous `searchFilters` question finding concrete packet witnesses
/// matching a header space that are permitted or denied by ACLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFiltersQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
    pub filters: Vec<String>,
    /// Packet header space to search.
    pub headers: HeaderConstraint,
    /// Target ACL action (`Permit` or `Deny`).
    pub action: AclAction,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl_question_builders!(SearchFiltersQuestion {
    set nodes: Vec<String> => with_nodes,
    set filters: Vec<String> => with_filters,
    set headers: HeaderConstraint => with_headers,
    const_some max_bdd_nodes: usize => with_max_bdd_nodes,
});

impl SearchFiltersQuestion {
    /// Creates a new [`SearchFiltersQuestion`] searching for flows achieving `action`.
    pub fn new(action: AclAction) -> Self {
        Self {
            nodes: Vec::new(),
            filters: Vec::new(),
            headers: HeaderConstraint::default(),
            action,
            max_bdd_nodes: None,
        }
    }

    /// Restricts search to the given ACL names.
    /// Sets the [`HeaderConstraint`] restricting searched packets.
    /// Overrides the BDD node budget.
    /// Searches matching ACLs across `snapshot` and returns one concrete witness row per match.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let max_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let columns = answer_columns! {
            "node": Str, "filter_name": Str, "address_family": Str, "action": Str,
            "matched_line": Int, "matched_line_name": Str, "witness_flow": Obj,
        };

        let dedup = collect_deduplicated_acls(
            snapshot,
            &self.nodes,
            &self.filters,
            header_allows_ipv4(&self.headers),
            header_allows_ipv6(&self.headers),
        );
        let v4_witnesses = solve_parallel_items(&dedup.unique_v4, |acl| {
            search_ipv4_acl_witness(acl, &self.headers, self.action, max_nodes)
        })?;
        let v6_witnesses = solve_parallel_items(&dedup.unique_v6, |acl| {
            search_ipv6_acl_witness(acl, &self.headers, self.action, max_nodes)
        })?;

        let mut v4_pos = 0usize;
        let mut v6_pos = 0usize;
        let mut rows = Vec::new();
        for node_name in snapshot.devices().keys() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            push_witness_rows(
                node_name,
                "ipv4",
                &dedup.v4_refs,
                &v4_witnesses,
                &mut v4_pos,
                &mut rows,
            );
            push_witness_rows(
                node_name,
                "ipv6",
                &dedup.v6_refs,
                &v6_witnesses,
                &mut v6_pos,
                &mut rows,
            );
        }

        Ok(AnswerTable::new("search_filters", columns).with_rows(rows))
    }

    /// Differential search: for each ACL present (by node and name) in both
    /// snapshots, finds a witness flow within [`Self::headers`] that the
    /// `candidate` and `reference` versions treat differently.
    ///
    /// Emits up to two rows per ACL: one where only the candidate permits
    /// (`change` = `"increased"`) and one where only the reference permits
    /// (`change` = `"decreased"`). [`Self::action`] is not used, because both
    /// directions are reported, mirroring Batfish's differential
    /// `searchFilters` which returns the flows whose action changed.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_differential(
        &self,
        candidate: &NetworkSnapshot,
        reference: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let max_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let columns = answer_columns! {
            "node": Str, "filter_name": Str, "address_family": Str, "change": Str,
            "witness_flow": Obj,
            "candidate_action": Str, "candidate_matched_line": Int,
            "reference_action": Str, "reference_matched_line": Int,
        };
        let mut rows = Vec::new();
        let ref_res = Some(reference.resolutions());
        let cand_res = Some(candidate.resolutions());
        for (node_name, cand_dev) in candidate
            .devices()
            .iter()
            .filter(|(n, _)| matches_filter_list(&self.nodes, n))
        {
            let Some(ref_dev) = reference.devices().get(node_name.as_str()) else {
                continue;
            };
            if header_allows_ipv4(&self.headers) {
                let ref_acls = ref_dev.neutral.ipv4_acls_or_empty();
                for (acl_name, cand_acl) in cand_dev.neutral.ipv4_acls_or_empty() {
                    let Some(ref_acl) = ref_acls.get(acl_name.as_ref()) else {
                        continue;
                    };
                    if !matches_filter_list(&self.filters, acl_name) {
                        continue;
                    }
                    let cand =
                        expand_v4_acl_with_resolutions(&cand_dev.neutral, cand_acl, cand_res);
                    let refr = expand_v4_acl_with_resolutions(&ref_dev.neutral, ref_acl, ref_res);
                    if cand.lines == refr.lines {
                        continue;
                    }
                    let flows = diff_acl_witnesses(
                        &cand.lines,
                        &refr.lines,
                        &self.headers,
                        max_nodes,
                        |l| l.action,
                        HeaderSpace::encode_ipv4_only,
                        encode_ipv4_acl_line,
                    )?;
                    push_diff_rows(node_name, acl_name, "ipv4", flows, &mut rows, |f| {
                        (test_filter(&cand, f), test_filter(&refr, f))
                    });
                }
            }
            if header_allows_ipv6(&self.headers) {
                let ref_acls = ref_dev.neutral.ipv6_acls_or_empty();
                for (acl_name, cand_acl) in cand_dev.neutral.ipv6_acls_or_empty() {
                    let Some(ref_acl) = ref_acls.get(acl_name.as_ref()) else {
                        continue;
                    };
                    if !matches_filter_list(&self.filters, acl_name) {
                        continue;
                    }
                    let cand =
                        expand_v6_acl_with_resolutions(&cand_dev.neutral, cand_acl, cand_res);
                    let refr = expand_v6_acl_with_resolutions(&ref_dev.neutral, ref_acl, ref_res);
                    if cand.lines == refr.lines {
                        continue;
                    }
                    let flows = diff_acl_witnesses(
                        &cand.lines,
                        &refr.lines,
                        &self.headers,
                        max_nodes,
                        |l| l.action,
                        HeaderSpace::encode_ipv6_only,
                        encode_ipv6_acl_line,
                    )?;
                    push_diff_rows(node_name, acl_name, "ipv6", flows, &mut rows, |f| {
                        (test_ipv6_filter(&cand, f), test_ipv6_filter(&refr, f))
                    });
                }
            }
        }
        Ok(AnswerTable::new("search_filters", columns).with_rows(rows))
    }
}

/// Witness flows where only the candidate permits, and where only the reference permits.
type DiffWitnesses = (Option<Flow>, Option<Flow>);

fn permit_set<L>(
    arena: &mut BddArena,
    lines: &[L],
    universe: BddId,
    action_of: &impl Fn(&L) -> AclAction,
    encode_line: &impl Fn(&mut BddArena, &L) -> Result<BddId, BddLimitError>,
) -> Result<BddId, BddLimitError> {
    let mut remaining = universe;
    let mut permitted = BddId::FALSE;
    for line in lines {
        if !arena.is_sat(remaining) {
            break;
        }
        let line_bdd = encode_line(arena, line)?;
        let hit = arena.and(line_bdd, remaining)?;
        if action_of(line) == AclAction::Permit {
            permitted = arena.or(permitted, hit)?;
        }
        remaining = arena.diff(remaining, hit)?;
    }
    Ok(permitted)
}

fn diff_acl_witnesses<L>(
    candidate: &[L],
    reference: &[L],
    headers: &HeaderConstraint,
    max_nodes: usize,
    action_of: impl Fn(&L) -> AclAction,
    encode_family: impl Fn(&mut BddArena) -> Result<BddId, BddLimitError>,
    encode_line: impl Fn(&mut BddArena, &L) -> Result<BddId, BddLimitError>,
) -> Result<DiffWitnesses, QuestionError> {
    let mut arena = BddArena::with_max_nodes(max_nodes);
    let family = encode_family(&mut arena)?;
    let header = headers.encode(&mut arena)?;
    let universe = arena.and(family, header)?;
    let cand = permit_set(&mut arena, candidate, universe, &action_of, &encode_line)?;
    let refr = permit_set(&mut arena, reference, universe, &action_of, &encode_line)?;
    let increased = arena.diff(cand, refr)?;
    let decreased = arena.diff(refr, cand)?;
    let witness = |b| HeaderSpace::sat_witness(&arena, b).map(|w| w.flow);
    Ok((witness(increased), witness(decreased)))
}

fn push_diff_rows(
    node_name: &str,
    acl_name: &str,
    family: &str,
    (increased, decreased): DiffWitnesses,
    rows: &mut Vec<AnswerRow>,
    evaluate: impl Fn(
        Flow,
    ) -> (
        hier_config_symbolic::FilterResult,
        hier_config_symbolic::FilterResult,
    ),
) {
    for (change, flow) in [("increased", increased), ("decreased", decreased)] {
        let Some(flow) = flow else { continue };
        let (cand, refr) = evaluate(flow);
        rows.push(answer_row! {
            "node" => node_name.to_owned(),
            "filter_name" => acl_name.to_owned(),
            "address_family" => family,
            "change" => change,
            "witness_flow" => flow_to_value(flow),
            "candidate_action" => acl_action_name(cand.action),
            "candidate_matched_line" => cand.matched_line,
            "reference_action" => acl_action_name(refr.action),
            "reference_matched_line" => refr.matched_line,
        });
    }
}

struct DeduplicatedAcls<'a> {
    unique_v4: Vec<hier_config_ir::IpAccessList>,
    v4_refs: Vec<(&'a str, &'a str, usize)>,
    unique_v6: Vec<hier_config_ir::Ipv6AccessList>,
    v6_refs: Vec<(&'a str, &'a str, usize)>,
}

fn intern_acl<'a, A, L: PartialEq>(
    unique: &mut Vec<A>,
    index: &mut BTreeMap<usize, Vec<usize>>,
    refs: &mut Vec<(&'a str, &'a str, usize)>,
    node_name: &'a str,
    acl_name: &'a str,
    expanded: std::borrow::Cow<'_, A>,
    lines_of: fn(&A) -> &[L],
) where
    A: Clone,
{
    let lines = lines_of(expanded.as_ref());
    let bucket = index.entry(lines.len()).or_default();
    let uid = if let Some(&existing) = bucket.iter().find(|&&u| lines_of(&unique[u]) == lines) {
        existing
    } else {
        let id = unique.len();
        unique.push(expanded.into_owned());
        bucket.push(id);
        id
    };
    refs.push((node_name, acl_name, uid));
}

#[doc(hidden)]
pub fn expand_v4_acl_with_resolutions<'a>(
    config: &hier_config_ir::NeutralConfig,
    acl: &'a hier_config_ir::IpAccessList,
    resolutions: Option<&hier_config_topology::RuntimeResolutions>,
) -> std::borrow::Cow<'a, hier_config_ir::IpAccessList> {
    if acl.lines.iter().any(|l| {
        l.src_object_group.is_some()
            || l.dst_object_group.is_some()
            || l.service_object_group.is_some()
    }) {
        std::borrow::Cow::Owned(expand_object_groups_with_resolutions(
            config,
            acl,
            resolutions,
        ))
    } else {
        std::borrow::Cow::Borrowed(acl)
    }
}

#[doc(hidden)]
pub fn expand_v6_acl_with_resolutions<'a>(
    config: &hier_config_ir::NeutralConfig,
    acl: &'a hier_config_ir::Ipv6AccessList,
    resolutions: Option<&hier_config_topology::RuntimeResolutions>,
) -> std::borrow::Cow<'a, hier_config_ir::Ipv6AccessList> {
    if acl.lines.iter().any(|l| {
        l.src_object_group.is_some()
            || l.dst_object_group.is_some()
            || l.service_object_group.is_some()
    }) {
        std::borrow::Cow::Owned(expand_ipv6_object_groups_with_resolutions(
            config,
            acl,
            resolutions,
        ))
    } else {
        std::borrow::Cow::Borrowed(acl)
    }
}

fn collect_deduplicated_acls<'a>(
    snapshot: &'a NetworkSnapshot,
    nodes: &[String],
    filters: &[String],
    allow_v4: bool,
    allow_v6: bool,
) -> DeduplicatedAcls<'a> {
    let mut unique_v4 = Vec::new();
    let mut v4_index = BTreeMap::new();
    let mut v4_refs = Vec::new();
    let mut unique_v6 = Vec::new();
    let mut v6_index = BTreeMap::new();
    let mut v6_refs = Vec::new();
    let resolutions = Some(snapshot.resolutions());

    for (node_name, device) in snapshot
        .devices()
        .iter()
        .filter(|(n, _)| matches_filter_list(nodes, n))
    {
        if allow_v4 {
            for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                if matches_filter_list(filters, acl_name) {
                    intern_acl(
                        &mut unique_v4,
                        &mut v4_index,
                        &mut v4_refs,
                        node_name,
                        acl_name,
                        expand_v4_acl_with_resolutions(&device.neutral, acl, resolutions),
                        |a| &a.lines,
                    );
                }
            }
        }
        if allow_v6 {
            for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                if matches_filter_list(filters, acl_name) {
                    intern_acl(
                        &mut unique_v6,
                        &mut v6_index,
                        &mut v6_refs,
                        node_name,
                        acl_name,
                        expand_v6_acl_with_resolutions(&device.neutral, acl, resolutions),
                        |a| &a.lines,
                    );
                }
            }
        }
    }

    DeduplicatedAcls {
        unique_v4,
        v4_refs,
        unique_v6,
        v6_refs,
    }
}

fn push_shadowed_rows(
    node_name: &str,
    family: &str,
    refs: &[(&str, &str, usize)],
    results: &[Vec<hier_config_symbolic::ShadowedLine>],
    pos: &mut usize,
    rows: &mut Vec<AnswerRow>,
) {
    while let Some(&(n, acl_name, uid)) = refs.get(*pos)
        && n == node_name
    {
        for shadowed in &results[uid] {
            rows.push(shadowed_line_row(node_name, acl_name, family, shadowed));
        }
        *pos += 1;
    }
}

fn push_witness_rows(
    node_name: &str,
    family: &str,
    refs: &[(&str, &str, usize)],
    witnesses: &[Option<SearchFilterWitness>],
    pos: &mut usize,
    rows: &mut Vec<AnswerRow>,
) {
    while let Some(&(n, acl_name, uid)) = refs.get(*pos)
        && n == node_name
    {
        if let Some(hit) = &witnesses[uid] {
            rows.push(answer_row! {
                "node" => node_name.to_owned(),
                "filter_name" => acl_name.to_owned(), "address_family" => family,
                "action" => acl_action_name(hit.action),
                "matched_line" => hit.matched_line,
                "matched_line_name" => hit.matched_line_name.clone(),
                "witness_flow" => flow_to_value(hit.flow),
            });
        }
        *pos += 1;
    }
}

#[derive(Debug, Clone)]
struct SearchFilterWitness {
    action: AclAction,
    matched_line: Option<usize>,
    matched_line_name: Option<String>,
    flow: Flow,
}

fn solve_parallel_items<T, R, F>(items: &[T], solve: F) -> Result<Vec<R>, QuestionError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, QuestionError> + Sync,
{
    crate::dsl::parallel_eval_chunks(items, |chunk| chunk.iter().map(&solve).collect())
}

fn header_allows_version(headers: &HeaderConstraint, want: IpVersion) -> bool {
    let matches_v = |p: &HsIpPrefix| {
        matches!(
            (want, p),
            (IpVersion::V4, HsIpPrefix::V4(_)) | (IpVersion::V6, HsIpPrefix::V6(_))
        )
    };
    headers.ip_version.is_none_or(|v| v == want)
        && (headers.src_prefixes.is_empty() || headers.src_prefixes.iter().any(matches_v))
        && (headers.dst_prefixes.is_empty() || headers.dst_prefixes.iter().any(matches_v))
}

fn header_allows_ipv4(headers: &HeaderConstraint) -> bool {
    header_allows_version(headers, IpVersion::V4)
}

fn header_allows_ipv6(headers: &HeaderConstraint) -> bool {
    header_allows_version(headers, IpVersion::V6)
}

fn intersect_prefix_bits(
    l_lo: u128,
    l_hi: u128,
    header_prefixes: &[HsIpPrefix],
    version: IpVersion,
) -> Option<u128> {
    if header_prefixes.is_empty() {
        return Some(l_lo);
    }
    for &p in header_prefixes {
        let (h_lo, h_hi) = match (version, p) {
            (IpVersion::V4, HsIpPrefix::V4(hp)) => {
                prefix_bounds_u128(u128::from(hp.addr().to_bits()), hp.prefix_len(), 32)
            }
            (IpVersion::V6, HsIpPrefix::V6(hp)) => {
                prefix_bounds_u128(hp.addr().to_bits(), hp.prefix_len(), 128)
            }
            _ => continue,
        };
        let lo = l_lo.max(h_lo);
        if lo <= l_hi.min(h_hi) {
            return Some(lo);
        }
    }
    None
}

fn intersect_v4_prefix_with_header(
    line_pfx: Option<hier_config_ir::Ipv4Prefix>,
    header_prefixes: &[HsIpPrefix],
) -> Option<Ipv4Addr> {
    let (l_lo, l_hi) = match line_pfx {
        Some(p) if p.prefix_len() <= 32 => {
            prefix_bounds_u128(u128::from(p.network().to_bits()), p.prefix_len(), 32)
        }
        Some(_) => return None,
        None => (0, u128::from(u32::MAX)),
    };
    #[allow(clippy::cast_possible_truncation)]
    intersect_prefix_bits(l_lo, l_hi, header_prefixes, IpVersion::V4)
        .map(|bits| Ipv4Addr::from_bits(bits as u32))
}

fn intersect_ports_with_header(
    line_ports: &[hier_config_ir::PortRange],
    header_ports: &[HsPortRange],
) -> Option<u16> {
    if line_ports.is_empty() && header_ports.is_empty() {
        return Some(0);
    }
    if line_ports.is_empty() {
        return header_ports.first().map(|r| r.start());
    }
    if header_ports.is_empty() {
        return line_ports.first().map(|r| r.start());
    }
    for lp in line_ports {
        for hp in header_ports {
            let lo = lp.start().max(hp.start());
            let hi = lp.end().min(hp.end());
            if lo <= hi {
                return Some(lo);
            }
        }
    }
    None
}

fn intersect_u8_with_header(line_val: Option<u8>, header_vals: &[u8]) -> Option<u8> {
    match (line_val, header_vals.is_empty()) {
        (None, true) => Some(0),
        (None, false) => Some(header_vals[0]),
        (Some(v), true) => Some(v),
        (Some(v), false) => header_vals.contains(&v).then_some(v),
    }
}

const fn intersect_tcp_flags_with_header(
    line_flags: Option<hier_config_ir::TcpFlags>,
    header_flags: Option<TcpFlagsMatch>,
) -> Option<TcpFlags> {
    match (line_flags, header_flags) {
        (None, None) => Some(TcpFlags::NONE),
        (Some(lf), None) => Some(TcpFlags::from_bits(lf.value & lf.mask)),
        (None, Some(hf)) => Some(TcpFlags::from_bits(hf.value() & hf.mask())),
        (Some(lf), Some(hf)) => {
            let overlap = lf.mask & hf.mask();
            if (lf.value & overlap) != (hf.value() & overlap) {
                return None;
            }
            Some(TcpFlags::from_bits(
                (lf.value & lf.mask) | (hf.value() & hf.mask()),
            ))
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum DirectWitness {
    Witness(Flow),
    Disjoint,
    NeedsBdd,
}

const fn header_has_meta_constraints(headers: &HeaderConstraint) -> bool {
    !headers.dscps.is_empty() || headers.ttl_range.is_some() || headers.tracked.is_some()
}

const fn acl_entry_has_extended_constraints<P>(line: &hier_config_ir::AclEntry<P>) -> bool {
    !line.dscps.is_empty() || line.ttl.is_some() || line.tracked || line.interface_match.is_some()
}

/// Computes a concrete witness [`Flow`] from pre-resolved `(src_ip, dst_ip)` and
/// optional line constraints against `headers` in `O(1)` without BDD allocation.
///
/// Only fires when `dscps`/`ttl`/`tracked`/`interface_match` are empty on both the
/// line and `headers`, and any port constraints pair with a port-bearing protocol
/// (`TCP`, `UDP`, `SCTP`). Otherwise returns [`DirectWitness::NeedsBdd`].
#[allow(clippy::too_many_arguments)]
fn direct_header_witness(
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    protocol: Option<u8>,
    src_ports: &[hier_config_ir::PortRange],
    dst_ports: &[hier_config_ir::PortRange],
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    tcp_flags: Option<hier_config_ir::TcpFlags>,
    line_has_extended: bool,
    headers: &HeaderConstraint,
) -> DirectWitness {
    if line_has_extended || header_has_meta_constraints(headers) {
        return DirectWitness::NeedsBdd;
    }
    let (Some(src_ip), Some(dst_ip)) = (src_ip, dst_ip) else {
        return DirectWitness::Disjoint;
    };
    let Some(ip_protocol) = intersect_u8_with_header(protocol, &headers.ip_protocols) else {
        return DirectWitness::Disjoint;
    };
    let has_ports = !src_ports.is_empty()
        || !dst_ports.is_empty()
        || !headers.src_ports.is_empty()
        || !headers.dst_ports.is_empty();
    if has_ports && !is_port_bearing_protocol(ip_protocol) {
        return DirectWitness::NeedsBdd;
    }
    let (Some(src_port), Some(dst_port), Some(icmp_type), Some(icmp_code), Some(tcp_flags)) = (
        intersect_ports_with_header(src_ports, &headers.src_ports),
        intersect_ports_with_header(dst_ports, &headers.dst_ports),
        intersect_u8_with_header(icmp_type, &headers.icmp_types),
        intersect_u8_with_header(icmp_code, &headers.icmp_codes),
        intersect_tcp_flags_with_header(tcp_flags, headers.tcp_flags),
    ) else {
        return DirectWitness::Disjoint;
    };
    DirectWitness::Witness(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    })
}

/// Shared short-circuit restricted top-down symbolic search for IPv4 or IPv6 ACLs.
#[allow(clippy::too_many_arguments)]
fn search_acl_witness<L>(
    lines: &[L],
    headers: &HeaderConstraint,
    target_action: AclAction,
    max_nodes: usize,
    line_meta: impl Fn(&L) -> (AclAction, Option<&str>),
    direct_line: impl Fn(&L, &HeaderConstraint) -> DirectWitness,
    direct_any: impl Fn(&HeaderConstraint) -> DirectWitness,
    encode_family: impl Fn(&mut BddArena) -> Result<BddId, BddLimitError>,
    encode_line: impl Fn(&mut BddArena, &L) -> Result<BddId, BddLimitError>,
) -> Result<Option<SearchFilterWitness>, QuestionError> {
    let mut bdd_state: Option<(BddArena, BddId)> = None;

    for (idx, line) in lines.iter().enumerate() {
        let direct = direct_line(line, headers);
        if matches!(direct, DirectWitness::Disjoint) {
            continue;
        }
        let (action, name) = line_meta(line);

        if bdd_state.is_none() {
            if let DirectWitness::Witness(direct_flow) = direct
                && action == target_action
            {
                return Ok(Some(SearchFilterWitness {
                    action,
                    matched_line: Some(idx),
                    matched_line_name: name.map(str::to_owned),
                    flow: direct_flow,
                }));
            }
            let mut arena = BddArena::with_max_nodes(max_nodes);
            let family_bdd = encode_family(&mut arena)?;
            let header_bdd = headers.encode(&mut arena)?;
            let remaining = arena.and(family_bdd, header_bdd)?;
            if !arena.is_sat(remaining) {
                return Ok(None);
            }
            bdd_state = Some((arena, remaining));
        }

        if let Some((arena, remaining)) = bdd_state.as_mut() {
            let line_bdd = encode_line(arena, line)?;
            let hit = arena.and(line_bdd, *remaining)?;
            if !arena.is_sat(hit) {
                continue;
            }
            if action == target_action {
                let witness = HeaderSpace::sat_witness(arena, hit)
                    .expect("satisfiable BDD must produce a concrete witness flow")
                    .flow;
                return Ok(Some(SearchFilterWitness {
                    action,
                    matched_line: Some(idx),
                    matched_line_name: name.map(str::to_owned),
                    flow: witness,
                }));
            }
            *remaining = arena.diff(*remaining, hit)?;
            if !arena.is_sat(*remaining) {
                return Ok(None);
            }
        }
    }

    if target_action == AclAction::Deny {
        let witness = match &bdd_state {
            Some((arena, remaining)) => HeaderSpace::sat_witness(arena, *remaining).map(|w| w.flow),
            None => match direct_any(headers) {
                DirectWitness::Witness(flow) => Some(flow),
                DirectWitness::Disjoint => None,
                DirectWitness::NeedsBdd => {
                    let mut arena = BddArena::with_max_nodes(max_nodes);
                    let family_bdd = encode_family(&mut arena)?;
                    let header_bdd = headers.encode(&mut arena)?;
                    let remaining = arena.and(family_bdd, header_bdd)?;
                    HeaderSpace::sat_witness(&arena, remaining).map(|w| w.flow)
                }
            },
        };
        if let Some(flow) = witness {
            return Ok(Some(SearchFilterWitness {
                action: AclAction::Deny,
                matched_line: None,
                matched_line_name: None,
                flow,
            }));
        }
    }

    Ok(None)
}

fn search_ipv4_acl_witness(
    acl: &hier_config_ir::IpAccessList,
    headers: &HeaderConstraint,
    target_action: AclAction,
    max_nodes: usize,
) -> Result<Option<SearchFilterWitness>, QuestionError> {
    search_acl_witness(
        &acl.lines,
        headers,
        target_action,
        max_nodes,
        |l| (l.action, l.name.as_deref()),
        |l, h| {
            direct_header_witness(
                intersect_v4_prefix_with_header(l.src_prefix, &h.src_prefixes).map(IpAddr::V4),
                intersect_v4_prefix_with_header(l.dst_prefix, &h.dst_prefixes).map(IpAddr::V4),
                l.protocol.to_number(),
                &l.src_ports,
                &l.dst_ports,
                l.icmp_type,
                l.icmp_code,
                l.tcp_flags,
                acl_entry_has_extended_constraints(l),
                h,
            )
        },
        |h| {
            direct_header_witness(
                intersect_v4_prefix_with_header(None, &h.src_prefixes).map(IpAddr::V4),
                intersect_v4_prefix_with_header(None, &h.dst_prefixes).map(IpAddr::V4),
                None,
                &[],
                &[],
                None,
                None,
                None,
                false,
                h,
            )
        },
        HeaderSpace::encode_ipv4_only,
        encode_ipv4_acl_line,
    )
}

fn intersect_v6_prefix_with_header(
    line_pfx: Option<hier_config_ir::Ipv6Prefix>,
    header_prefixes: &[HsIpPrefix],
) -> Option<std::net::Ipv6Addr> {
    let (l_lo, l_hi) = match line_pfx {
        Some(p) if p.prefix_len() <= 128 => {
            prefix_bounds_u128(p.canonical().addr().to_bits(), p.prefix_len(), 128)
        }
        Some(_) => return None,
        None => (0, u128::MAX),
    };
    intersect_prefix_bits(l_lo, l_hi, header_prefixes, IpVersion::V6)
        .map(std::net::Ipv6Addr::from_bits)
}

fn search_ipv6_acl_witness(
    acl: &hier_config_ir::Ipv6AccessList,
    headers: &HeaderConstraint,
    target_action: AclAction,
    max_nodes: usize,
) -> Result<Option<SearchFilterWitness>, QuestionError> {
    search_acl_witness(
        &acl.lines,
        headers,
        target_action,
        max_nodes,
        |l| (l.action, l.name.as_deref()),
        |l, h| {
            direct_header_witness(
                intersect_v6_prefix_with_header(l.src_prefix, &h.src_prefixes).map(IpAddr::V6),
                intersect_v6_prefix_with_header(l.dst_prefix, &h.dst_prefixes).map(IpAddr::V6),
                l.protocol.to_number(),
                &l.src_ports,
                &l.dst_ports,
                l.icmp_type,
                l.icmp_code,
                l.tcp_flags,
                acl_entry_has_extended_constraints(l),
                h,
            )
        },
        |h| {
            direct_header_witness(
                intersect_v6_prefix_with_header(None, &h.src_prefixes).map(IpAddr::V6),
                intersect_v6_prefix_with_header(None, &h.dst_prefixes).map(IpAddr::V6),
                None,
                &[],
                &[],
                None,
                None,
                None,
                false,
                h,
            )
        },
        HeaderSpace::encode_ipv6_only,
        encode_ipv6_acl_line,
    )
}
