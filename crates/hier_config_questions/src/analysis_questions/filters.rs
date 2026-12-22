use super::*;

// ============================================================================
// 3. CompareFiltersQuestion (`compareFilters`)
// ============================================================================

define_question! {
    /// Batfish-analogous `compareFilters` question comparing two named IPv4 ACLs
    /// (within a single snapshot or across two snapshots) using BDD compilation and
    /// `BddArena::diff`, returning lines in filter A whose matched header space
    /// changed action in filter B.
    pub struct CompareFiltersQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// Candidate (filter A) ACL name filter (empty matches all IPv4 ACLs in differential mode).
        filters: Vec<String> => set with_filters,
        /// Optional explicit reference (filter B) ACL name (required for same-snapshot comparison).
        reference_filter: Option<String> => some_into with_reference_filter,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl CompareFiltersQuestion {
    /// Creates a [`CompareFiltersQuestion`] comparing `filter_a` against `filter_b`.
    pub fn pair(filter_a: impl Into<String>, filter_b: impl Into<String>) -> Self {
        Self {
            nodes: Vec::new(),
            filters: vec![filter_a.into()],
            reference_filter: Some(filter_b.into()),
            max_bdd_nodes: None,
        }
    }

    /// Restricts comparison to the given candidate ACL names.
    /// Sets the explicit reference ACL name.
    /// Overrides the BDD node budget.
    /// Compares filter(s) in `self.filters` against `self.reference_filter` within a
    /// single [`NetworkSnapshot`].
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if `reference_filter` or `filters` is missing,
    /// or [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_same_snapshot(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let Some(ref_name) = self.reference_filter.as_deref() else {
            return Err(QuestionError::InvalidParameter(
                "compareFilters within a single snapshot requires reference_filter".to_string(),
            ));
        };
        if self.filters.is_empty() {
            return Err(QuestionError::InvalidParameter(
                "compareFilters within a single snapshot requires at least one filter name"
                    .to_string(),
            ));
        }

        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let mut rows = Vec::new();
        let resolutions = Some(snapshot.resolutions());

        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            if let Some(ref_acl) = device.neutral.ipv4_acls_or_empty().get(ref_name) {
                let ref_expanded =
                    expand_v4_acl_with_resolutions(&device.neutral, ref_acl, resolutions);
                for cand_name in &self.filters {
                    let Some(cand_acl) = device.neutral.ipv4_acls_or_empty().get(cand_name) else {
                        continue;
                    };
                    let cand_expanded =
                        expand_v4_acl_with_resolutions(&device.neutral, cand_acl, resolutions);
                    compare_two_ipv4_acls(
                        &mut arena,
                        node_name,
                        cand_name,
                        &cand_expanded,
                        &ref_expanded,
                        &mut rows,
                    )?;
                }
            }
            if let Some(ref_acl) = device.neutral.ipv6_acls_or_empty().get(ref_name) {
                let ref_expanded =
                    expand_v6_acl_with_resolutions(&device.neutral, ref_acl, resolutions);
                for cand_name in &self.filters {
                    let Some(cand_acl) = device.neutral.ipv6_acls_or_empty().get(cand_name) else {
                        continue;
                    };
                    let cand_expanded =
                        expand_v6_acl_with_resolutions(&device.neutral, cand_acl, resolutions);
                    compare_two_ipv6_acls(
                        &mut arena,
                        node_name,
                        cand_name,
                        &cand_expanded,
                        &ref_expanded,
                        &mut rows,
                    )?;
                }
            }
            if !device.neutral.zone_policies().is_empty()
                && let Some(ref_pair) = parse_zone_pair_name(ref_name)
            {
                for cand_name in &self.filters {
                    let Some(cand_pair) = parse_zone_pair_name(cand_name) else {
                        continue;
                    };
                    compare_two_zone_policies(
                        &mut arena,
                        node_name,
                        cand_name,
                        &device.neutral,
                        cand_pair,
                        resolutions,
                        &device.neutral,
                        ref_pair,
                        resolutions,
                        &mut rows,
                    )?;
                }
            }
        }

        Ok(AnswerTable::new("compare_filters", compare_filters_columns()).with_rows(rows))
    }

    /// Compares named IPv4/IPv6 ACLs and `zone_policies` in `current` (filter A)
    /// against matching filters in `reference` (filter B) across two snapshots.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_differential(
        &self,
        current: &NetworkSnapshot,
        reference: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let mut rows = Vec::new();
        let cur_res = Some(current.resolutions());
        let ref_res = Some(reference.resolutions());

        for (node_name, cur_device) in current.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            let Some(ref_device) = reference.device(node_name) else {
                continue;
            };
            for (acl_name, cur_acl) in cur_device.neutral.ipv4_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let ref_lookup_name = self.reference_filter.as_deref().unwrap_or(acl_name);
                let Some(ref_acl) = ref_device.neutral.ipv4_acls_or_empty().get(ref_lookup_name)
                else {
                    continue;
                };
                let cur_expanded =
                    expand_v4_acl_with_resolutions(&cur_device.neutral, cur_acl, cur_res);
                let ref_expanded =
                    expand_v4_acl_with_resolutions(&ref_device.neutral, ref_acl, ref_res);
                compare_two_ipv4_acls(
                    &mut arena,
                    node_name,
                    acl_name,
                    &cur_expanded,
                    &ref_expanded,
                    &mut rows,
                )?;
            }
            for (acl_name, cur_acl) in cur_device.neutral.ipv6_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let ref_lookup_name = self.reference_filter.as_deref().unwrap_or(acl_name);
                let Some(ref_acl) = ref_device.neutral.ipv6_acls_or_empty().get(ref_lookup_name)
                else {
                    continue;
                };
                let cur_expanded =
                    expand_v6_acl_with_resolutions(&cur_device.neutral, cur_acl, cur_res);
                let ref_expanded =
                    expand_v6_acl_with_resolutions(&ref_device.neutral, ref_acl, ref_res);
                compare_two_ipv6_acls(
                    &mut arena,
                    node_name,
                    acl_name,
                    &cur_expanded,
                    &ref_expanded,
                    &mut rows,
                )?;
            }
            if !cur_device.neutral.zone_policies().is_empty()
                || !ref_device.neutral.zone_policies().is_empty()
            {
                let mut pairs = collect_zone_policy_pairs(&cur_device.neutral);
                pairs.extend(collect_zone_policy_pairs(&ref_device.neutral));
                for (src_z, dst_z) in pairs {
                    let policy_name = format!("{src_z}->{dst_z}");
                    if !matches_filter_list(&self.filters, &policy_name) {
                        continue;
                    }
                    let ref_pair = self
                        .reference_filter
                        .as_deref()
                        .and_then(parse_zone_pair_name)
                        .unwrap_or((src_z, dst_z));
                    compare_two_zone_policies(
                        &mut arena,
                        node_name,
                        &policy_name,
                        &cur_device.neutral,
                        (src_z, dst_z),
                        cur_res,
                        &ref_device.neutral,
                        ref_pair,
                        ref_res,
                        &mut rows,
                    )?;
                }
            }
        }

        Ok(AnswerTable::new("compare_filters", compare_filters_columns()).with_rows(rows))
    }
}

fn compare_filters_columns() -> Vec<AnswerColumn> {
    answer_columns! {
        "Node": Str, "Filter_Name": Str, "Line_Index": Int, "Line_Content": Str,
        "Reference_Line_Index": Int, "Reference_Line_Content": Str,
    }
}

fn union_bdds(arena: &mut BddArena, bdds: &[BddId]) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::FALSE;
    for &b in bdds {
        acc = arena.or(acc, b)?;
    }
    Ok(acc)
}

fn compare_two_ipv4_acls(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    acl_a: &IpAccessList,
    acl_b: &IpAccessList,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let compiled_a = compile_acl_to_bdds(arena, acl_a)?;
    let compiled_b = compile_acl_to_bdds(arena, acl_b)?;
    let ipv4_only = HeaderSpace::encode_ipv4_only(arena)?;

    let explicit_a = union_bdds(arena, &compiled_a.effective_line_bdds)?;
    let implicit_deny_a = arena.diff(ipv4_only, explicit_a)?;

    let explicit_b = union_bdds(arena, &compiled_b.effective_line_bdds)?;
    let implicit_deny_b = arena.diff(ipv4_only, explicit_b)?;

    for (idx_a, line_a) in acl_a.lines.iter().enumerate() {
        let eff_a = compiled_a.effective_line_bdds[idx_a];
        if eff_a.is_false() {
            continue;
        }
        let changed = match line_a.action {
            AclAction::Permit => arena.diff(eff_a, compiled_b.permit_bdd)?,
            AclAction::Deny => arena.diff(eff_a, compiled_b.deny_bdd)?,
        };
        if changed.is_false() {
            continue;
        }
        emit_changed_reference_matches(
            arena,
            node_name,
            filter_name,
            Some(idx_a),
            &format_ipv4_acl_line(line_a),
            changed,
            acl_b,
            &compiled_b.effective_line_bdds,
            implicit_deny_b,
            rows,
        )?;
    }

    if !implicit_deny_a.is_false() {
        let changed = arena.diff(implicit_deny_a, compiled_b.deny_bdd)?;
        if !changed.is_false() {
            emit_changed_reference_matches(
                arena,
                node_name,
                filter_name,
                None,
                "implicit deny",
                changed,
                acl_b,
                &compiled_b.effective_line_bdds,
                implicit_deny_b,
                rows,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_changed_reference_matches(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    line_index: Option<usize>,
    line_content: &str,
    changed: BddId,
    acl_b: &IpAccessList,
    eff_b_lines: &[BddId],
    implicit_deny_b: BddId,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let mut push_row = |ref_idx: Option<usize>, ref_content: String| {
        rows.push(answer_row! {
            "Node" => node_name, "Filter_Name" => filter_name,
            "Line_Index" => line_index, "Line_Content" => line_content,
            "Reference_Line_Index" => ref_idx, "Reference_Line_Content" => ref_content,
        });
    };
    for (idx_b, line_b) in acl_b.lines.iter().enumerate() {
        let overlap = arena.and(changed, eff_b_lines[idx_b])?;
        if !overlap.is_false() {
            push_row(Some(idx_b), format_ipv4_acl_line(line_b));
        }
    }

    let implicit_overlap = arena.and(changed, implicit_deny_b)?;
    if !implicit_overlap.is_false() {
        push_row(None, "implicit deny".to_string());
    }

    Ok(())
}

fn compare_two_ipv6_acls(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    acl_a: &Ipv6AccessList,
    acl_b: &Ipv6AccessList,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let compiled_a = compile_ipv6_acl_to_bdds(arena, acl_a)?;
    let compiled_b = compile_ipv6_acl_to_bdds(arena, acl_b)?;
    let ipv6_only = HeaderSpace::encode_ipv6_only(arena)?;

    let explicit_a = union_bdds(arena, &compiled_a.effective_line_bdds)?;
    let implicit_deny_a = arena.diff(ipv6_only, explicit_a)?;

    let explicit_b = union_bdds(arena, &compiled_b.effective_line_bdds)?;
    let implicit_deny_b = arena.diff(ipv6_only, explicit_b)?;

    for (idx_a, line_a) in acl_a.lines.iter().enumerate() {
        let eff_a = compiled_a.effective_line_bdds[idx_a];
        if eff_a.is_false() {
            continue;
        }
        let changed = match line_a.action {
            AclAction::Permit => arena.diff(eff_a, compiled_b.permit_bdd)?,
            AclAction::Deny => arena.diff(eff_a, compiled_b.deny_bdd)?,
        };
        if changed.is_false() {
            continue;
        }
        emit_changed_ipv6_reference_matches(
            arena,
            node_name,
            filter_name,
            Some(idx_a),
            &format_ipv6_acl_line(line_a),
            changed,
            acl_b,
            &compiled_b.effective_line_bdds,
            implicit_deny_b,
            rows,
        )?;
    }

    if !implicit_deny_a.is_false() {
        let changed = arena.diff(implicit_deny_a, compiled_b.deny_bdd)?;
        if !changed.is_false() {
            emit_changed_ipv6_reference_matches(
                arena,
                node_name,
                filter_name,
                None,
                "implicit deny",
                changed,
                acl_b,
                &compiled_b.effective_line_bdds,
                implicit_deny_b,
                rows,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_changed_ipv6_reference_matches(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    line_index: Option<usize>,
    line_content: &str,
    changed: BddId,
    acl_b: &Ipv6AccessList,
    eff_b_lines: &[BddId],
    implicit_deny_b: BddId,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let mut push_row = |ref_idx: Option<usize>, ref_content: String| {
        rows.push(answer_row! {
            "Node" => node_name, "Filter_Name" => filter_name,
            "Line_Index" => line_index, "Line_Content" => line_content,
            "Reference_Line_Index" => ref_idx, "Reference_Line_Content" => ref_content,
        });
    };
    for (idx_b, line_b) in acl_b.lines.iter().enumerate() {
        let overlap = arena.and(changed, eff_b_lines[idx_b])?;
        if !overlap.is_false() {
            push_row(Some(idx_b), format_ipv6_acl_line(line_b));
        }
    }

    let implicit_overlap = arena.and(changed, implicit_deny_b)?;
    if !implicit_overlap.is_false() {
        push_row(None, "implicit deny".to_string());
    }

    Ok(())
}

fn parse_zone_pair_name(name: &str) -> Option<(&str, &str)> {
    let (src, dst) = name.split_once("->")?;
    (!src.is_empty() && !dst.is_empty()).then_some((src, dst))
}

fn normalize_zone_names(zones: &hier_config_ir::SharedStrSet) -> Vec<&str> {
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

fn collect_zone_policy_pairs(config: &NeutralConfig) -> BTreeSet<(&str, &str)> {
    let mut pairs = BTreeSet::new();
    for rule in config.zone_policies().iter().filter(|r| r.enabled) {
        let srcs = normalize_zone_names(&rule.src_zones);
        let dsts = normalize_zone_names(&rule.dst_zones);
        for &s in &srcs {
            for &d in &dsts {
                pairs.insert((s, d));
            }
        }
    }
    pairs
}

fn matching_zone_rule_summary(
    config: &NeutralConfig,
    src_zone: &str,
    dst_zone: &str,
    flow: hier_config_symbolic::Flow,
    resolutions: Option<&hier_config_topology::RuntimeResolutions>,
    fallback_label: &str,
) -> (Option<usize>, String) {
    for (idx, rule) in config.zone_policies().iter().enumerate() {
        if !rule.enabled || !rule.matches_zones(src_zone, dst_zone) {
            continue;
        }
        if hier_config_forwarding::firewall::zone_rule_matches_flow_with_context(
            rule,
            flow,
            config,
            resolutions,
        ) {
            let label = format!("{} {}", acl_action_name(rule.action), rule.name);
            return (Some(idx), label);
        }
    }
    (None, fallback_label.to_string())
}

#[allow(clippy::too_many_arguments)]
fn compare_two_zone_policies(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    cur_cfg: &NeutralConfig,
    cur_pair: (&str, &str),
    cur_res: Option<&hier_config_topology::RuntimeResolutions>,
    ref_cfg: &NeutralConfig,
    ref_pair: (&str, &str),
    ref_res: Option<&hier_config_topology::RuntimeResolutions>,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let cur = compile_zone_policy_to_bdds_with_resolutions(
        arena, cur_cfg, cur_pair.0, cur_pair.1, cur_res,
    )?;
    let ref_c = compile_zone_policy_to_bdds_with_resolutions(
        arena, ref_cfg, ref_pair.0, ref_pair.1, ref_res,
    )?;

    let newly_permitted = arena.diff(cur.permit_bdd, ref_c.permit_bdd)?;
    if let Some(witness) = HeaderSpace::sat_witness(arena, newly_permitted) {
        let (cur_idx, cur_label) = matching_zone_rule_summary(
            cur_cfg,
            cur_pair.0,
            cur_pair.1,
            witness.flow,
            cur_res,
            "default permit",
        );
        let (ref_idx, ref_label) = matching_zone_rule_summary(
            ref_cfg,
            ref_pair.0,
            ref_pair.1,
            witness.flow,
            ref_res,
            "implicit deny",
        );
        rows.push(answer_row! {
            "Node" => node_name, "Filter_Name" => filter_name,
            "Line_Index" => cur_idx, "Line_Content" => cur_label,
            "Reference_Line_Index" => ref_idx, "Reference_Line_Content" => ref_label,
        });
    }

    let newly_denied = arena.diff(cur.deny_bdd, ref_c.deny_bdd)?;
    if let Some(witness) = HeaderSpace::sat_witness(arena, newly_denied) {
        let (cur_idx, cur_label) = matching_zone_rule_summary(
            cur_cfg,
            cur_pair.0,
            cur_pair.1,
            witness.flow,
            cur_res,
            "implicit deny",
        );
        let (ref_idx, ref_label) = matching_zone_rule_summary(
            ref_cfg,
            ref_pair.0,
            ref_pair.1,
            witness.flow,
            ref_res,
            "default permit",
        );
        rows.push(answer_row! {
            "Node" => node_name, "Filter_Name" => filter_name,
            "Line_Index" => cur_idx, "Line_Content" => cur_label,
            "Reference_Line_Index" => ref_idx, "Reference_Line_Content" => ref_label,
        });
    }

    Ok(())
}

// ============================================================================
// 4. FindMatchingFilterLinesQuestion (`findMatchingFilterLines`)
// ============================================================================

define_question! {
    /// Batfish-analogous `findMatchingFilterLines` question finding every ACL line
    /// whose header space intersects a [`HeaderConstraint`] (optionally filtered by
    /// [`AclAction`]).
    pub struct FindMatchingFilterLinesQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
        filters: Vec<String> => set with_filters,
        /// Query packet header constraint.
        headers: HeaderConstraint => set with_headers,
        /// Optional ACL action filter (`Permit` or `Deny`).
        action: Option<AclAction> => const_some(AclAction) with_action,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl FindMatchingFilterLinesQuestion {
    /// columns `Node`, `Filter`, `Line`, `Line_Index`, and `Action`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let query_bdd = self.headers.encode(&mut arena)?;

        let columns = answer_columns! {
            "Node": Str, "Filter": Str, "Line": Str, "Line_Index": Int, "Action": Str,
        };

        let mut rows = Vec::new();
        let resolutions = Some(snapshot.resolutions());
        for (node_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let expanded = expand_v4_acl_with_resolutions(&device.neutral, acl, resolutions);
                let compiled = compile_acl_to_bdds(&mut arena, &expanded)?;
                emit_matching_acl_lines(
                    &mut arena,
                    query_bdd,
                    self.action,
                    node_name,
                    acl_name,
                    &compiled.line_bdds,
                    expanded
                        .lines
                        .iter()
                        .map(|l| (l.action, format_ipv4_acl_line(l))),
                    &mut rows,
                )?;
            }
            for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let expanded = expand_v6_acl_with_resolutions(&device.neutral, acl, resolutions);
                let compiled = compile_ipv6_acl_to_bdds(&mut arena, &expanded)?;
                emit_matching_acl_lines(
                    &mut arena,
                    query_bdd,
                    self.action,
                    node_name,
                    acl_name,
                    &compiled.line_bdds,
                    expanded
                        .lines
                        .iter()
                        .map(|l| (l.action, format_ipv6_acl_line(l))),
                    &mut rows,
                )?;
            }
        }

        Ok(AnswerTable::new("find_matching_filter_lines", columns).with_rows(rows))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_matching_acl_lines(
    arena: &mut BddArena,
    query_bdd: BddId,
    action_filter: Option<AclAction>,
    node_name: &str,
    acl_name: &str,
    line_bdds: &[BddId],
    lines: impl Iterator<Item = (AclAction, String)>,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    for (idx, (action, formatted)) in lines.enumerate() {
        if action_filter.is_some_and(|want| want != action) {
            continue;
        }
        if !arena.and(line_bdds[idx], query_bdd)?.is_false() {
            rows.push(answer_row! {
                "Node" => node_name, "Filter" => acl_name,
                "Line" => formatted, "Line_Index" => idx,
                "Action" => acl_action_name(action),
            });
        }
    }
    Ok(())
}
