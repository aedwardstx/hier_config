#[allow(clippy::wildcard_imports)]
use super::*;

impl LazySnapshot {
    /// Executes `test_filters` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filters(
        &mut self,
        nodes: &[String],
        filter_name: Option<&str>,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        self.test_filters_shared(nodes, filter_name, flow)
    }

    /// Concurrent `&self` variant of [`Self::test_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn test_filters_shared(
        &self,
        nodes: &[String],
        filter_name: Option<&str>,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = TestFiltersQuestion::new(flow);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        Ok(q.execute(ctx.snapshot()))
    }

    /// Executes `search_filters` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD search fails.
    pub fn search_filters(
        &mut self,
        nodes: &[String],
        filter_name: Option<&str>,
        action: AclAction,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.search_filters_shared(nodes, filter_name, action, headers)
    }

    /// Concurrent `&self` variant of [`Self::search_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD search fails.
    pub fn search_filters_shared(
        &self,
        nodes: &[String],
        filter_name: Option<&str>,
        action: AclAction,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = SearchFiltersQuestion::new(action).with_headers(headers);
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if let Some(name) = filter_name {
            q = q.with_filters(vec![name.to_string()]);
        }
        q.execute(ctx.snapshot())
    }

    // ---------------------------------------------------------------------
    // Tier 2: Scoped Path & Cone-of-Influence Questions
    // ---------------------------------------------------------------------

    /// Executes concrete `traceroute` by hydrating only the connected routing
    /// Cone of Influence containing `start_node` and `flow.dst_ip`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        self.traceroute_shared(start_node, flow)
    }

    /// Concurrent `&self` variant of [`Self::traceroute`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_shared(
        &self,
        start_node: &str,
        flow: Flow,
    ) -> Result<AnswerTable, QuestionError> {
        let (key, ctx) =
            self.prepare_flow_cone_keyed(&[start_node.to_string()], &[], &[flow.dst_ip], &[])?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let start = StartLocation::node_vrf(start_node, DEFAULT_VRF);
        Ok(TracerouteQuestion::new(start, flow).execute(&dp))
    }

    /// Executes concrete `traceroute` and returns a strongly-typed [`TraceReport`]
    /// pairing ECMP [`Trace`]s with path-scoped [`EpistemicVerdict`] and Unknowns Ledger.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        self.traceroute_detailed_at_shared(StartLocation::node_vrf(start_node, DEFAULT_VRF), flow)
    }

    /// Executes concrete `traceroute` from an explicit [`StartLocation`] (node,
    /// VRF, or ingress interface) and returns a strongly-typed [`TraceReport`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed_at(
        &mut self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        self.traceroute_detailed_at_shared(start, flow)
    }

    /// Concurrent `&self` variant of [`Self::traceroute_detailed_at`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn traceroute_detailed_at_shared(
        &self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<TraceReport, QuestionError> {
        let start_node = start_location_node(&start).to_string();
        let (key, ctx) = self.prepare_flow_cone_keyed(
            std::slice::from_ref(&start_node),
            &[],
            &[flow.dst_ip],
            &[],
        )?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let traces = TracerouteEngine::new(&dp).trace(&start, flow);
        let accepted = traces.iter().any(|t| {
            matches!(
                t.disposition,
                FlowDisposition::Accepted | FlowDisposition::DeliveredToSubnet
            )
        });
        let (verdict, _) = epistemic_verdict_for_traces(ctx.snapshot(), &traces);
        let mut traversed: BTreeSet<String> = BTreeSet::new();
        for t in &traces {
            for hop in &t.hops {
                traversed.insert(hop.node.clone());
            }
        }
        let unknowns = if traversed.is_empty() {
            UnknownsLedgerQuestion::new()
                .with_nodes([start_node])
                .execute(ctx.snapshot())
        } else {
            UnknownsLedgerQuestion::new()
                .with_nodes(traversed)
                .execute(ctx.snapshot())
        };
        let table = TracerouteQuestion::new(start, flow).execute(&dp);
        Ok(TraceReport {
            traces,
            accepted,
            verdict,
            unknowns,
            table,
        })
    }

    /// Executes scoped Copy-on-Write symbolic differential reachability between
    /// `self` (baseline) and `candidate`, reusing unchanged FIBs in `O(1)` via
    /// [`Dataplane::fork_with_snapshot`] whenever routing inputs are unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn differential_reachability(
        &mut self,
        candidate: &mut Self,
        scope_nodes: &[String],
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.differential_reachability_shared(candidate, scope_nodes, headers)
    }

    /// Concurrent `&self` variant of [`Self::differential_reachability`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD evaluation fails.
    pub fn differential_reachability_shared(
        &self,
        candidate: &Self,
        scope_nodes: &[String],
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let (seed_ips, seed_prefixes) = header_constraint_seeds(&headers);
        let ((base_key, base_ctx), (_cand_key, cand_ctx)) = self.prepare_differential_ctxs(
            candidate,
            false,
            scope_nodes,
            &seed_ips,
            &seed_prefixes,
        )?;

        let base_dp = self.dataplane_for_ctx(base_key, &base_ctx);
        let cand_dp = self.fork_candidate_dataplane(&base_dp, candidate, cand_ctx.snapshot());
        DifferentialReachabilityQuestion::new()
            .with_headers(headers)
            .execute(&base_dp, &cand_dp)
    }

    fn fork_candidate_dataplane(
        &self,
        base_dp: &Dataplane,
        candidate: &Self,
        cand_snap: &NetworkSnapshot,
    ) -> Dataplane {
        if base_dp.shares_routing_inputs(cand_snap) {
            self.stats.fib_reuses.fetch_add(1, Ordering::Relaxed);
            return base_dp.fork_with_snapshot(cand_snap);
        }
        candidate
            .stats
            .dataplane_builds
            .fetch_add(1, Ordering::Relaxed);
        base_dp.fork_with_snapshot(cand_snap)
    }

    fn prepare_differential_ctxs(
        &self,
        candidate: &Self,
        needs_fleet: bool,
        seed_nodes: &[String],
        seed_ips: &[IpAddr],
        seed_prefixes: &[IpPrefix],
    ) -> Result<(KeyedScopedContext, KeyedScopedContext), QuestionError> {
        if needs_fleet || (seed_nodes.is_empty() && seed_ips.is_empty() && seed_prefixes.is_empty())
        {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            candidate
                .stats
                .tier3_queries
                .fetch_add(1, Ordering::Relaxed);
            return Ok((self.materialize_ctx()?, candidate.materialize_ctx()?));
        }
        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        candidate
            .stats
            .tier2_queries
            .fetch_add(1, Ordering::Relaxed);

        let mut union: BTreeSet<String> = self
            .expand_cone_shared(seed_nodes, &[], seed_ips, seed_prefixes)?
            .into_iter()
            .collect();
        union.extend(candidate.expand_cone_shared(seed_nodes, &[], seed_ips, seed_prefixes)?);
        if union.is_empty() {
            return Ok((self.materialize_ctx()?, candidate.materialize_ctx()?));
        }
        let ordered: Vec<String> = union.into_iter().collect();
        let base_present = self.filter_existing_nodes(&ordered);
        let cand_present = candidate.filter_existing_nodes(&ordered);
        Ok((
            self.build_scoped_ctx(&base_present, self.default_lowering_mode)?,
            candidate.build_scoped_ctx(&cand_present, candidate.default_lowering_mode)?,
        ))
    }

    /// Evaluates a declarative [`NetworkAuditSuite`] lazily by unioning the
    /// minimal demand scopes of all assertions in the suite.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_audit(
        &mut self,
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        self.evaluate_audit_shared(suite)
    }

    /// Concurrent `&self` variant of [`Self::evaluate_audit`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_audit_shared(
        &self,
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        let (seed_nodes, seed_ips, seed_prefixes, needs_fleet) =
            collect_audit_seeds(suite, &[], false);

        if needs_fleet || (seed_nodes.is_empty() && seed_ips.is_empty() && seed_prefixes.is_empty())
        {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let (key, ctx) = self.materialize_ctx()?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            return Ok(suite.evaluate(ctx.snapshot(), &dp));
        }

        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        let cone = self.expand_cone_shared(&seed_nodes, &[], &seed_ips, &seed_prefixes)?;
        if cone.is_empty() {
            let (key, ctx) = self.materialize_ctx()?;
            let dp = self.dataplane_for_ctx(key, &ctx);
            return Ok(suite.evaluate(ctx.snapshot(), &dp));
        }
        let (key, ctx) = self.build_scoped_ctx(&cone, self.default_lowering_mode)?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        Ok(suite.evaluate(ctx.snapshot(), &dp))
    }

    /// Evaluates a [`NetworkAuditSuite`] differentially between `self` (baseline)
    /// and `candidate`, hydrating only the connected Cone of Influence around
    /// `scope_nodes` when all assertions are scoped and reusing unchanged FIBs
    /// in `O(1)` via [`Dataplane::fork_with_snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_differential_audit(
        &mut self,
        candidate: &mut Self,
        scope_nodes: &[String],
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        self.evaluate_differential_audit_shared(candidate, scope_nodes, suite)
    }

    /// Concurrent `&self` variant of [`Self::evaluate_differential_audit`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evaluate_differential_audit_shared(
        &self,
        candidate: &Self,
        scope_nodes: &[String],
        suite: &NetworkAuditSuite,
    ) -> Result<AuditReport, QuestionError> {
        let (seed_nodes, seed_ips, seed_prefixes, needs_fleet) =
            collect_audit_seeds(suite, scope_nodes, true);
        let ((base_key, base_ctx), (_cand_key, cand_ctx)) = self.prepare_differential_ctxs(
            candidate,
            needs_fleet,
            &seed_nodes,
            &seed_ips,
            &seed_prefixes,
        )?;

        let base_dp = self.dataplane_for_ctx(base_key, &base_ctx);
        let cand_dp = self.fork_candidate_dataplane(&base_dp, candidate, cand_ctx.snapshot());
        Ok(suite.evaluate_differential(&base_dp, &cand_dp))
    }

    /// Executes `policy_path` over the scoped Cone of Influence.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path(
        &mut self,
        start_node: &str,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        self.policy_path_at_shared(StartLocation::node_vrf(start_node, DEFAULT_VRF), flow)
    }

    /// Executes `policy_path` from an explicit [`StartLocation`] (node, VRF, or ingress interface).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path_at(
        &mut self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        self.policy_path_at_shared(start, flow)
    }

    /// Concurrent `&self` variant of [`Self::policy_path_at`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn policy_path_at_shared(
        &self,
        start: StartLocation,
        flow: Flow,
    ) -> Result<PolicyPathReport, QuestionError> {
        let start_node = start_location_node(&start).to_string();
        let (key, ctx) = self.prepare_flow_cone_keyed(
            std::slice::from_ref(&start_node),
            &[],
            &[flow.dst_ip],
            &[],
        )?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let q = PolicyPathQuestion::new(start, flow);
        Ok(q.execute(&dp))
    }

    /// Executes symbolic `reachability` (Tier 2 when `start_node` is provided,
    /// honoring `headers.src_prefixes` and `headers.dst_prefixes`, escalating to
    /// Tier 3 for unconstrained fleet-wide reachability).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD reachability fails.
    pub fn reachability(
        &mut self,
        start_node: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        self.reachability_shared(start_node, headers)
    }

    /// Concurrent `&self` variant of [`Self::reachability`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD reachability fails.
    pub fn reachability_shared(
        &self,
        start_node: Option<&str>,
        headers: HeaderConstraint,
    ) -> Result<AnswerTable, QuestionError> {
        let (key, ctx) = if let Some(node) = start_node {
            let (seed_ips, seed_prefixes) = header_constraint_seeds(&headers);
            self.prepare_flow_cone_keyed(&[node.to_string()], &[], &seed_ips, &seed_prefixes)?
        } else {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            self.materialize_ctx()?
        };
        let dp = self.dataplane_for_ctx(key, &ctx);
        let mut q = ReachabilityQuestion::new().with_headers(headers);
        if let Some(node) = start_node {
            q = q.with_start_location(StartLocation::NodeVrf {
                node: node.to_string(),
                vrf: DEFAULT_VRF.to_string(),
            });
        }
        q.execute(&dp)
    }

    // ---------------------------------------------------------------------
    // Tier 3 & Parameterized Questions
    // ---------------------------------------------------------------------

    /// Executes `routes` (Tier 3; reuses all previously hydrated devices).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, &[], None, &[])
    }

    /// Concurrent `&self` variant of [`Self::routes`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn routes_shared(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, &[], None, &[])
    }

    /// Executes `routes` with optional `vrfs`, `prefix`, and `protocols` filters (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn routes_filtered(
        &mut self,
        nodes: &[String],
        vrfs: &[String],
        prefix: Option<&str>,
        protocols: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        self.routes_filtered_shared(nodes, vrfs, prefix, protocols)
    }

    /// Concurrent `&self` variant of [`Self::routes_filtered`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn routes_filtered_shared(
        &self,
        nodes: &[String],
        vrfs: &[String],
        prefix: Option<&str>,
        protocols: &[String],
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = RoutesQuestion::new();
        if !nodes.is_empty() {
            q = q.with_nodes(nodes.to_vec());
        }
        if !vrfs.is_empty() {
            q = q.with_vrfs(vrfs.to_vec());
        }
        if let Some(raw_prefix) = prefix {
            let parsed: IpPrefix = raw_prefix.parse().map_err(|err| {
                QuestionError::InvalidParameter(format!("invalid prefix '{raw_prefix}': {err}"))
            })?;
            q = q.with_prefix(parsed);
        }
        if !protocols.is_empty() {
            let mut parsed_protos = Vec::with_capacity(protocols.len());
            for raw in protocols {
                expand_route_protocols(raw, &mut parsed_protos)?;
            }
            q = q.with_protocols(parsed_protos);
        }
        Ok(q.execute(&dp))
    }

    /// Computes the epistemic [`EpistemicVerdict`] (`Proven`, `Conditional`,
    /// or `Unverifiable`) for `nodes` (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict(
        &mut self,
        nodes: &[String],
    ) -> Result<EpistemicVerdict, QuestionError> {
        self.unknowns_verdict_shared(nodes)
    }

    /// Concurrent `&self` variant of [`Self::unknowns_verdict`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn unknowns_verdict_shared(
        &self,
        nodes: &[String],
    ) -> Result<EpistemicVerdict, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let target: BTreeSet<String> = if nodes.is_empty() {
            ctx.snapshot().devices().keys().cloned().collect()
        } else {
            nodes.iter().cloned().collect()
        };
        let (verdict, _) = epistemic_verdict_for_devices(ctx.snapshot(), &target);
        Ok(verdict)
    }

    /// Evaluates Ring 1b management-plane security & operational posture (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn management_posture(
        &mut self,
        nodes: &[String],
        failures_only: bool,
    ) -> Result<AnswerTable, QuestionError> {
        self.management_posture_shared(nodes, failures_only)
    }

    /// Concurrent `&self` variant of [`Self::management_posture`].
    ///
    /// # Errors
    /// Returns [`QuestionError`] if hydration fails.
    pub fn management_posture_shared(
        &self,
        nodes: &[String],
        failures_only: bool,
    ) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let q = crate::management_questions::ManagementPostureQuestion {
            nodes: nodes.to_vec(),
            failures_only,
        };
        Ok(q.evaluate(ctx.snapshot()))
    }

    /// Performs longest-prefix-match lookup for `ip` (Tier 3; reuses hydrated devices).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn lpm_routes(
        &mut self,
        ip: IpAddr,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.lpm_routes_shared(ip, node, vrf)
    }

    /// Concurrent `&self` variant of [`Self::lpm_routes`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn lpm_routes_shared(
        &self,
        ip: IpAddr,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = LpmRoutesQuestion::new(ip);
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        if let Some(v) = vrf {
            q = q.with_vrfs(vec![v.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns modeled security-zone firewall policies (Tier 0 when `nodes` is non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn zone_policies(&mut self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        self.zone_policies_shared(nodes)
    }

    /// Concurrent `&self` variant of [`Self::zone_policies`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn zone_policies_shared(&self, nodes: &[String]) -> Result<AnswerTable, QuestionError> {
        let ctx = self.prepare_node_local_ctx(nodes, false)?;
        let mut q = ZonePoliciesQuestion::new();
        for node in nodes {
            q = q.with_node(node.clone());
        }
        Ok(q.execute(ctx.snapshot()))
    }

    /// Compares two IPv4 ACLs on `node` via symbolic BDD equivalence (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD comparison fails.
    pub fn compare_filters(
        &mut self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        self.compare_filters_shared(node, filter_a, filter_b)
    }

    /// Concurrent `&self` variant of [`Self::compare_filters`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration or BDD comparison fails.
    pub fn compare_filters_shared(
        &self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let target = vec![node.to_string()];
        let ctx = self.prepare_node_local_ctx(&target, false)?;
        CompareFiltersQuestion::pair(filter_a, filter_b)
            .with_nodes(target)
            .execute_same_snapshot(ctx.snapshot())
    }

    /// Resolves multicast-active devices directly from [`FleetRoutingSkeleton`]'s
    /// `has_multicast` flag (zero sequential full-repo disk re-reads!) and expands
    /// to their connected transit cone closure (`lazy == eager` parity).
    pub(super) fn multicast_scoped_ctx(
        &self,
        seed_node: Option<&str>,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();
        let mc_nodes: Vec<String> = skel
            .devices
            .iter()
            .filter(|(_, dev_skel)| dev_skel.has_multicast)
            .map(|(name, _)| name.clone())
            .collect();

        let total = self.read_state().total_devices();
        if mc_nodes.is_empty() {
            if let Some(s) = seed_node
                && self.read_state().contains_device(s)
            {
                return self.build_scoped_ctx(&[s.to_string()], self.default_lowering_mode);
            }
            return self.build_scoped_ctx(&[], self.default_lowering_mode);
        }
        if mc_nodes.len() == total {
            return self.materialize_ctx();
        }
        let mut seed_nodes = mc_nodes;
        if let Some(s) = seed_node {
            seed_nodes.push(s.to_string());
        }
        let cone = skel.expand_transit_cone(&seed_nodes, &[], &[]);
        let present = self.filter_existing_nodes(&cone);
        self.build_scoped_ctx(&present, self.default_lowering_mode)
    }

    /// Traces a `1-to-N` multicast replication tree (`ReplicationDag`) for `(source, group)`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails or `source`/`group` cannot be parsed.
    pub fn multicast_tree(
        &mut self,
        start_node: &str,
        source: &str,
        group: &str,
        vrf: Option<&str>,
        phase: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.multicast_tree_shared(start_node, source, group, vrf, phase)
    }

    /// Concurrent `&self` variant of [`Self::multicast_tree`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails or `source`/`group` cannot be parsed.
    pub fn multicast_tree_shared(
        &self,
        start_node: &str,
        source: &str,
        group: &str,
        vrf: Option<&str>,
        phase: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let src_ip: IpAddr = source.parse().map_err(|_| {
            QuestionError::InvalidParameter(format!("invalid multicast source IP '{source}'"))
        })?;
        let grp_ip: IpAddr = group.parse().map_err(|_| {
            QuestionError::InvalidParameter(format!("invalid multicast group IP '{group}'"))
        })?;
        let mphase = match phase.unwrap_or("spt").to_ascii_lowercase().as_str() {
            "rpt" | "shared" | "shared_tree" => hier_config_forwarding::MulticastPhase::SharedTree,
            "both" => hier_config_forwarding::MulticastPhase::Both,
            _ => hier_config_forwarding::MulticastPhase::ShortestPathTree,
        };
        self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
        let (key, ctx) = self.multicast_scoped_ctx(Some(start_node))?;
        let dp = self.dataplane_for_ctx(key, &ctx);
        let mut q =
            crate::MulticastTreeQuestion::new(start_node, src_ip, grp_ip).with_phase(mphase);
        if let Some(v) = vrf {
            q = q.with_vrf(v);
        }
        Ok(q.execute(&dp))
    }

    /// Returns converged EVPN Type-2/3/5 RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_rib(&mut self, node: Option<&str>) -> Result<AnswerTable, QuestionError> {
        self.evpn_rib_shared(node)
    }

    /// Concurrent `&self` variant of [`Self::evpn_rib`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn evpn_rib_shared(&self, node: Option<&str>) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = EvpnRibQuestion::new();
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns converged BGP Loc-RIB routes (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_rib(
        &mut self,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        self.bgp_rib_shared(node, vrf)
    }

    /// Concurrent `&self` variant of [`Self::bgp_rib`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn bgp_rib_shared(
        &self,
        node: Option<&str>,
        vrf: Option<&str>,
    ) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        let mut q = BgpRibQuestion::new();
        if let Some(n) = node {
            q = q.with_nodes(vec![n.to_string()]);
        }
        if let Some(v) = vrf {
            q = q.with_vrfs(vec![v.to_string()]);
        }
        Ok(q.execute(&dp))
    }

    /// Returns active SD-WAN overlay paths (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn sdwan_paths(&mut self) -> Result<AnswerTable, QuestionError> {
        self.sdwan_paths_shared()
    }

    /// Concurrent `&self` variant of [`Self::sdwan_paths`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn sdwan_paths_shared(&self) -> Result<AnswerTable, QuestionError> {
        let dp = self.prepare_tier3_dataplane_shared()?;
        Ok(SdWanPathsQuestion::new().execute(&dp, &SlaEvaluator::new()))
    }

    /// Traces routing installation and BGP propagation decisions for `prefix` (Tier 3).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn prefix_tracer(&mut self, prefix: &str) -> Result<AnswerTable, QuestionError> {
        self.prefix_tracer_shared(prefix)
    }

    /// Concurrent `&self` variant of [`Self::prefix_tracer`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if `prefix` is invalid or hydration fails.
    pub fn prefix_tracer_shared(&self, prefix: &str) -> Result<AnswerTable, QuestionError> {
        let parsed: IpPrefix = prefix.parse().map_err(|err| {
            QuestionError::InvalidParameter(format!("invalid IP prefix '{prefix}': {err}"))
        })?;
        let dp = self.prepare_tier3_dataplane_shared()?;
        Ok(PrefixTracerQuestion::new(parsed).execute(&dp))
    }

    /// Symbolically proves semantic equivalence of two BGP route policies on `node` (Tier 0).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn compare_route_policies(
        &mut self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        self.compare_route_policies_shared(node, policy_a, policy_b)
    }

    /// Concurrent `&self` variant of [`Self::compare_route_policies`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if hydration fails.
    pub fn compare_route_policies_shared(
        &self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> Result<AnswerTable, QuestionError> {
        let target = vec![node.to_string()];
        let ctx = self.prepare_node_local_ctx(&target, false)?;
        Ok(CompareRoutePoliciesQuestion::new(policy_a, policy_b)
            .with_nodes(target)
            .execute(ctx.snapshot()))
    }
}
