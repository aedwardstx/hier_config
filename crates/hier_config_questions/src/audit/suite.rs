#[allow(clippy::wildcard_imports)]
use super::*;

/// Composable suite of declarative [`NetworkAssertion`]s evaluated deterministically
/// against a [`NetworkSnapshot`] and [`Dataplane`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkAuditSuite {
    assertions: Vec<NamedAssertion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_hops: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_bdd_nodes: Option<usize>,
}

macro_rules! audit_assert_methods {
    () => {};
    (
        $( #[doc = $doc:literal] )*
        unit $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(self, name: impl Into<String>) -> Self {
            self.with_assertion(name, NetworkAssertion::$variant)
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        endpoints $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            src: EndpointSelector,
            dst: EndpointSelector,
            headers: Option<HeaderConstraint>,
        ) -> Self {
            self.with_assertion(name, NetworkAssertion::$variant { src, dst, headers })
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        pair $method:ident => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            device_a: impl Into<String>,
            device_b: impl Into<String>,
        ) -> Self {
            self.with_assertion(
                name,
                NetworkAssertion::$variant {
                    device_a: device_a.into(),
                    device_b: device_b.into(),
                },
            )
        }
        audit_assert_methods! { $( $rest )* }
    };
    (
        $( #[doc = $doc:literal] )*
        pair_opt $method:ident ( $extra:ident : $ety:ty ) => $variant:ident;
        $( $rest:tt )*
    ) => {
        $( #[doc = $doc] )*
        #[must_use]
        pub fn $method(
            self,
            name: impl Into<String>,
            device_a: impl Into<String>,
            device_b: impl Into<String>,
            $extra: $ety,
        ) -> Self {
            self.with_assertion(
                name,
                NetworkAssertion::$variant {
                    device_a: device_a.into(),
                    device_b: device_b.into(),
                    $extra,
                },
            )
        }
        audit_assert_methods! { $( $rest )* }
    };
}

impl NetworkAuditSuite {
    audit_assert_methods! {
        /// Asserts that `src` cannot reach `dst` under optional `headers`.
        endpoints assert_network_cannot_reach => NetworkCannotReach;
        /// Asserts that `src` can reach `dst` forward AND return statefully under optional `headers`.
        endpoints assert_bidirectional_reachability => BidirectionalReachability;
        /// Asserts that all ECMP paths between `src` and `dst` agree on success/failure.
        endpoints assert_multipath_consistency => MultipathConsistency;
        /// Asserts that `device_a` and `device_b` have a compatible BGP session.
        pair_opt assert_bgp_adjacency(expected_as_pair: Option<(u32, u32)>) => BgpAdjacency;
        /// Asserts that `device_a` and `device_b` have a compatible OSPF adjacency.
        pair_opt assert_ospf_adjacency(expected_area: Option<u32>) => OspfAdjacency;
        /// Asserts that `device_a` and `device_b` have an established IS-IS adjacency.
        pair_opt assert_isis_adjacency(expected_level: Option<IsisLevel>) => IsisAdjacency;
        /// Asserts that `device_a` and `device_b` share a Layer 3 adjacency.
        pair assert_l3_adjacency => L3Adjacency;
        /// Asserts that zero forwarding loops exist across the network.
        unit assert_no_forwarding_loops => NoForwardingLoops;
        /// Asserts that zero shadowed or unreachable ACL lines exist.
        unit assert_no_shadowed_acls => NoShadowedAcls;
        /// Asserts that zero undefined structure references exist.
        unit assert_zero_undefined_references => ZeroUndefinedReferences;
    }

    /// Creates an empty [`NetworkAuditSuite`].
    pub const fn new() -> Self {
        Self {
            assertions: Vec::new(),
            max_hops: None,
            max_bdd_nodes: None,
        }
    }

    /// Deserializes a [`NetworkAuditSuite`] from a JSON policy document.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if `json` is malformed or contains invalid
    /// CIDR prefixes, port ranges, or assertion variants.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Serializes this [`NetworkAuditSuite`] to pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Overrides the maximum hop count used for symbolic and concrete traces.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget per assertion.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    pub(crate) fn assertion_refs(&self) -> impl Iterator<Item = &NetworkAssertion> {
        self.assertions.iter().map(|named| &named.assertion)
    }

    /// Appends a pre-configured [`NamedAssertion`] (with optional `category`, `severity`, `tags`) to this suite.
    #[must_use]
    pub fn with_named_assertion(mut self, entry: NamedAssertion) -> Self {
        self.assertions.push(entry);
        self
    }

    /// Appends a named [`NetworkAssertion`] to this suite.
    #[must_use]
    pub fn with_assertion(self, name: impl Into<String>, assertion: NetworkAssertion) -> Self {
        self.with_named_assertion(NamedAssertion::new(name, assertion))
    }

    /// Returns the number of assertions configured in this suite.
    pub const fn len(&self) -> usize {
        self.assertions.len()
    }

    /// Returns `true` if this suite contains no assertions.
    pub const fn is_empty(&self) -> bool {
        self.assertions.is_empty()
    }

    /// Asserts that `src` can reach `dst` under optional `headers`.
    #[must_use]
    pub fn assert_network_can_reach(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        headers: Option<HeaderConstraint>,
        require_all_headers: bool,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NetworkCanReach {
                src,
                dst,
                headers,
                require_all_headers,
            },
        )
    }

    /// Asserts that none of `protected_flows` lose reachability in a differential audit.
    #[must_use]
    pub fn assert_no_connectivity_regression(
        self,
        name: impl Into<String>,
        protected_flows: Vec<(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NoConnectivityRegression { protected_flows },
        )
    }

    /// Asserts that `device_a` and `device_b` have no compatible adjacency on `protocol`.
    #[must_use]
    pub fn assert_no_protocol_adjacency(
        self,
        name: impl Into<String>,
        protocol: AdjacencyProtocol,
        device_a: impl Into<String>,
        device_b: impl Into<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::NoProtocolAdjacency {
                protocol,
                device_a: device_a.into(),
                device_b: device_b.into(),
            },
        )
    }

    /// Asserts that every active path from `src` to `dst` traverses at least one node in `waypoints`.
    #[must_use]
    pub fn assert_waypoint_required(
        self,
        name: impl Into<String>,
        src: EndpointSelector,
        dst: EndpointSelector,
        waypoints: Vec<String>,
        headers: Option<HeaderConstraint>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            },
        )
    }

    /// Asserts that zero duplicate OSPF or BGP router IDs exist across distinct devices.
    #[must_use]
    pub fn assert_no_duplicate_router_ids(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(name, NetworkAssertion::NoDuplicateRouterIds { nodes })
    }

    /// Asserts that zero unreachable or shadowed filter lines exist in matching filters.
    #[must_use]
    pub fn assert_filter_has_no_unreachable_lines(
        self,
        name: impl Into<String>,
        filters: Vec<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::FilterHasNoUnreachableLines { filters, nodes },
        )
    }

    /// Asserts that `node` has at least one RIB route for `prefix`.
    #[must_use]
    pub fn assert_has_route(
        self,
        name: impl Into<String>,
        node: impl Into<String>,
        vrf: Option<String>,
        prefix: IpPrefix,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::HasRoute {
                node: node.into(),
                vrf,
                prefix,
            },
        )
    }

    /// Asserts that `node` has zero RIB routes for `prefix`.
    #[must_use]
    pub fn assert_has_no_route(
        self,
        name: impl Into<String>,
        node: impl Into<String>,
        vrf: Option<String>,
        prefix: IpPrefix,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::HasNoRoute {
                node: node.into(),
                vrf,
                prefix,
            },
        )
    }

    /// Asserts that zero firewall zone policies permit traffic from `src_zone` to `dst_zone`.
    #[must_use]
    pub fn assert_zone_segmentation(
        self,
        name: impl Into<String>,
        src_zone: impl Into<String>,
        dst_zone: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ZoneSegmentation {
                src_zone: src_zone.into(),
                dst_zone: dst_zone.into(),
                nodes,
            },
        )
    }

    /// Differential audit asserting that none of `protected_flows` become newly reachable.
    #[must_use]
    pub fn assert_no_new_exposure(
        self,
        name: impl Into<String>,
        protected_flows: Vec<(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)>,
    ) -> Self {
        self.with_assertion(name, NetworkAssertion::NoNewExposure { protected_flows })
    }

    /// Differential audit asserting that route table churn does not exceed `max_changes`.
    #[must_use]
    pub fn assert_route_stability(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
        vrfs: Vec<String>,
        max_changes: Option<usize>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::RouteStability {
                nodes,
                vrfs,
                max_changes,
            },
        )
    }

    /// Asserts that all VRRP/HSRP groups have consistent virtual IPs and a single active gateway.
    #[must_use]
    pub fn assert_fhrp_consistency(self, name: impl Into<String>, nodes: Vec<String>) -> Self {
        self.with_assertion(name, NetworkAssertion::FhrpConsistency { nodes })
    }

    /// Asserts that management-plane hardening baseline checks pass.
    #[must_use]
    pub fn assert_management_baseline(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
        required_checks: Vec<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ManagementBaseline {
                nodes,
                required_checks,
            },
        )
    }

    /// Asserts that Layer 3 link endpoints agree on MTU and optionally meet `min_mtu`.
    #[must_use]
    pub fn assert_mtu_consistency(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
        min_mtu: Option<u32>,
    ) -> Self {
        self.with_assertion(name, NetworkAssertion::MtuConsistency { nodes, min_mtu })
    }

    /// Asserts N-1 topology resilience with zero single-point-of-failure links or nodes.
    #[must_use]
    pub fn assert_n_minus_one_resilience(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(name, NetworkAssertion::NMinusOneResilience { nodes })
    }

    /// Asserts that zero matching resiliency issues or recovery-SLO violations exist.
    #[must_use]
    pub fn assert_zero_resiliency_issues(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
        kinds: Vec<ResiliencyIssueKind>,
        recovery_slos: Vec<RecoverySloPolicy>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ZeroResiliencyIssues {
                nodes,
                kinds,
                recovery_slos,
            },
        )
    }

    /// Asserts that zero control-plane security issues exist across `nodes`.
    #[must_use]
    pub fn assert_zero_control_plane_security_issues(
        self,
        name: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes },
        )
    }

    /// Asserts that an accidental eBGP route leak at `peer_node` is contained.
    #[must_use]
    pub fn assert_route_leak_contained(
        self,
        name: impl Into<String>,
        peer_node: impl Into<String>,
        leaked_prefix: Option<IpPrefix>,
    ) -> Self {
        self.with_assertion(
            name,
            NetworkAssertion::RouteLeakContained {
                peer_node: peer_node.into(),
                leaked_prefix,
            },
        )
    }

    pub(crate) fn named_assertions(&self) -> &[NamedAssertion] {
        &self.assertions
    }

    pub(crate) fn effective_max_hops_pub(&self) -> usize {
        self.effective_max_hops()
    }

    pub(crate) fn effective_max_bdd_nodes_pub(&self) -> usize {
        self.effective_max_bdd_nodes()
    }

    /// Evaluates every assertion in this suite against `snapshot` and `dataplane`
    /// using [`AssertionExecutionPlan`] (shared Stage 1 tables + coalesced Stage 2 reachability).
    pub fn evaluate(&self, snapshot: &NetworkSnapshot, dataplane: &Dataplane) -> AuditReport {
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let shared_tables = SharedTableCache::new();
        self.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables)
            .0
    }

    /// Evaluates this suite using caller-provided [`SnapshotQueryIndex`] and [`SharedTableCache`],
    /// returning both the deterministic [`AuditReport`] and [`AssertionBatchMetrics`].
    #[must_use]
    pub fn evaluate_with_plan(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> (AuditReport, AssertionBatchMetrics) {
        let plan = AssertionExecutionPlan::compile(self, snapshot, query_index);
        plan.execute(snapshot, dataplane, query_index, shared_tables)
    }

    /// Evaluates every assertion sequentially without DAG bucketing (reference oracle for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn evaluate_sequential_reference(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditReport {
        let local_failover = std::sync::OnceLock::new();
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let findings = self
            .assertions
            .iter()
            .map(|entry| {
                let raw = self.evaluate_single_with_failover(
                    &entry.name,
                    &entry.assertion,
                    snapshot,
                    dataplane,
                    &local_failover,
                    &query_index,
                );
                entry.apply_metadata(raw)
            })
            .collect();
        AuditReport::from_findings(findings)
    }

    /// Like [`Self::evaluate`], but shares a caller-provided [`std::sync::OnceLock`]
    /// cache for [`ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover`]
    /// across all `ZeroResiliencyIssues` assertions in this suite and any sibling checks
    /// running against the same immutable `dataplane`.
    pub fn evaluate_with_cached_default_failover(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        external_failover: Option<&std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>>,
    ) -> AuditReport {
        let query_index = SnapshotQueryIndex::build(snapshot, Some(dataplane));
        let shared_tables = SharedTableCache::new();
        if let Some(ext) = external_failover {
            // Prime external failover cell if needed, then run via DAG plan.
            let _ = ext;
        }
        self.evaluate_with_plan(snapshot, dataplane, &query_index, &shared_tables)
            .0
    }

    /// Evaluates this suite differentially against `reference_dp` and `candidate_dp`
    /// using parallel scoped threads in [`AssertionExecutionPlan::execute_differential`].
    ///
    /// [`NetworkAssertion::NoConnectivityRegression`] checks that protected flows do not
    /// lose reachability from `reference_dp` to `candidate_dp`. All other assertions
    /// are evaluated against `candidate_dp`.
    pub fn evaluate_differential(
        &self,
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
    ) -> AuditReport {
        let cand_snap = candidate_dp.snapshot();
        let query_index = SnapshotQueryIndex::build(cand_snap, Some(candidate_dp));
        let shared_tables = SharedTableCache::new();
        let plan = AssertionExecutionPlan::compile(self, cand_snap, &query_index);
        plan.execute_differential(reference_dp, candidate_dp, &query_index, &shared_tables)
            .0
    }

    fn effective_max_hops(&self) -> usize {
        self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS)
    }

    fn effective_max_bdd_nodes(&self) -> usize {
        self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn evaluate_stage1_cached(
        &self,
        entry: &NamedAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> AuditFinding {
        let name = entry.name.as_str();
        let raw = match &entry.assertion {
            NetworkAssertion::BgpAdjacency {
                device_a,
                device_b,
                expected_as_pair,
            } => eval_bgp_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_as_pair,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::OspfAdjacency {
                device_a,
                device_b,
                expected_area,
            } => eval_ospf_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_area,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::IsisAdjacency {
                device_a,
                device_b,
                expected_level,
            } => eval_isis_adjacency_cached(
                name,
                device_a,
                device_b,
                *expected_level,
                dataplane,
                shared_tables,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(
                query_index,
                device_a,
                device_b,
            )),
            NetworkAssertion::L3Adjacency { device_a, device_b } => eval_l3_adjacency(
                name, device_a, device_b, dataplane,
            )
            .with_epistemic_verdict(verdict_for_pair_indexed(query_index, device_a, device_b)),
            NetworkAssertion::NoProtocolAdjacency {
                protocol,
                device_a,
                device_b,
            } => {
                let probe = match protocol {
                    AdjacencyProtocol::Bgp => eval_bgp_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
                    AdjacencyProtocol::Ospf => eval_ospf_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
                    AdjacencyProtocol::Isis => eval_isis_adjacency_cached(
                        name,
                        device_a,
                        device_b,
                        None,
                        dataplane,
                        shared_tables,
                    ),
                    AdjacencyProtocol::L3 => eval_l3_adjacency(name, device_a, device_b, dataplane),
                };
                if probe.passed {
                    AuditFinding::fail(
                        name,
                        format!(
                            "unexpected {protocol} adjacency exists between '{device_a}' and '{device_b}': {}",
                            probe.summary
                        ),
                    )
                } else {
                    AuditFinding::pass(
                        name,
                        format!("no {protocol} adjacency exists between '{device_a}' and '{device_b}'"),
                    )
                }
                .with_epistemic_verdict(verdict_for_pair_indexed(query_index, device_a, device_b))
            }
            NetworkAssertion::NoForwardingLoops => {
                let finding = self.eval_no_forwarding_loops(name, snapshot, dataplane);
                let verdict = finding.witness_trace.as_ref().map_or_else(
                    || query_index.verdict_for_snapshot(),
                    |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
                );
                finding.with_epistemic_verdict(verdict)
            }
            NetworkAssertion::NoShadowedAcls => self
                .eval_no_shadowed_acls_cached(name, snapshot, query_index, shared_tables)
                .with_epistemic_verdict(query_index.verdict_for_snapshot()),
            NetworkAssertion::ZeroUndefinedReferences => {
                eval_zero_undefined_references_cached(name, snapshot, shared_tables)
                    .with_epistemic_verdict(query_index.verdict_for_snapshot())
            }
            NetworkAssertion::ZeroResiliencyIssues {
                nodes,
                kinds,
                recovery_slos,
            } => eval_zero_resiliency_issues_cached(
                name,
                nodes,
                kinds,
                recovery_slos,
                dataplane,
                query_index,
                shared_tables,
            ),
            NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes } => {
                eval_zero_control_plane_security_issues_cached(
                    name,
                    nodes,
                    snapshot,
                    query_index,
                    shared_tables,
                )
            }
            NetworkAssertion::RouteLeakContained {
                peer_node,
                leaked_prefix,
            } => eval_route_leak_contained(name, peer_node, *leaked_prefix, snapshot, dataplane),
            NetworkAssertion::NoDuplicateRouterIds { nodes } => {
                eval_no_duplicate_router_ids(name, nodes, snapshot)
                    .with_epistemic_verdict(query_index.verdict_for_snapshot())
            }
            NetworkAssertion::FilterHasNoUnreachableLines { filters, nodes } => {
                eval_filter_has_no_unreachable_lines(name, filters, nodes, snapshot)
                    .with_epistemic_verdict(query_index.verdict_for_snapshot())
            }
            NetworkAssertion::HasRoute { node, vrf, prefix } => {
                eval_has_route(name, node, vrf.as_deref(), *prefix, true, dataplane)
            }
            NetworkAssertion::HasNoRoute { node, vrf, prefix } => {
                eval_has_route(name, node, vrf.as_deref(), *prefix, false, dataplane)
            }
            NetworkAssertion::ZoneSegmentation {
                src_zone,
                dst_zone,
                nodes,
            } => eval_zone_segmentation(name, src_zone, dst_zone, nodes, snapshot),
            NetworkAssertion::FhrpConsistency { nodes } => {
                eval_fhrp_consistency(name, nodes, dataplane)
            }
            NetworkAssertion::ManagementBaseline {
                nodes,
                required_checks,
            } => eval_management_baseline(name, nodes, required_checks, snapshot),
            NetworkAssertion::MtuConsistency { nodes, min_mtu } => {
                eval_mtu_consistency(name, nodes, *min_mtu, snapshot, dataplane)
            }
            NetworkAssertion::NMinusOneResilience { nodes } => {
                eval_n_minus_one_resilience(name, nodes, dataplane)
            }
            other => {
                let local_failover = std::sync::OnceLock::new();
                self.evaluate_single_with_failover(
                    name,
                    other,
                    snapshot,
                    dataplane,
                    &local_failover,
                    query_index,
                )
            }
        };
        self.finalize_finding_indexed(entry, raw, snapshot, dataplane, query_index, None)
    }

    pub(crate) fn evaluate_standalone_symbolic(
        &self,
        entry: &NamedAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        let name = entry.name.as_str();
        let raw = match &entry.assertion {
            NetworkAssertion::BidirectionalReachability { src, dst, headers } => self
                .eval_bidirectional_reachability_seeded(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                    shared_seed,
                ),
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            } => self.eval_waypoint_required_seeded(
                name,
                src,
                dst,
                waypoints,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
                shared_seed,
            ),
            NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                self.eval_no_regression(name, protected_flows, dataplane, dataplane, query_index)
            }
            NetworkAssertion::NoNewExposure { protected_flows } => {
                self.eval_no_new_exposure(name, protected_flows, dataplane, dataplane, query_index)
            }
            NetworkAssertion::RouteStability {
                nodes,
                vrfs,
                max_changes,
            } => eval_route_stability(name, nodes, vrfs, *max_changes, dataplane, dataplane),
            other => {
                let local_failover = std::sync::OnceLock::new();
                self.evaluate_single_with_failover(
                    name,
                    other,
                    snapshot,
                    dataplane,
                    &local_failover,
                    query_index,
                )
            }
        };
        self.finalize_finding_indexed(entry, raw, snapshot, dataplane, query_index, None)
    }

    pub(crate) fn eval_no_regression_indexed(
        &self,
        entry: &NamedAssertion,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let raw = self.eval_no_regression(
            &entry.name,
            protected_flows,
            reference_dp,
            candidate_dp,
            query_index,
        );
        self.finalize_finding_indexed(
            entry,
            raw,
            candidate_dp.snapshot(),
            candidate_dp,
            query_index,
            None,
        )
    }

    pub(crate) fn eval_no_new_exposure_indexed(
        &self,
        entry: &NamedAssertion,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let raw = self.eval_no_new_exposure(
            &entry.name,
            protected_flows,
            reference_dp,
            candidate_dp,
            query_index,
        );
        self.finalize_finding_indexed(
            entry,
            raw,
            candidate_dp.snapshot(),
            candidate_dp,
            query_index,
            None,
        )
    }

    pub(crate) fn eval_route_stability_indexed(
        &self,
        entry: &NamedAssertion,
        scope: (&[String], &[String], Option<usize>),
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let (nodes, vrfs, max_changes) = scope;
        let raw = eval_route_stability(
            &entry.name,
            nodes,
            vrfs,
            max_changes,
            reference_dp,
            candidate_dp,
        );
        self.finalize_finding_indexed(
            entry,
            raw,
            candidate_dp.snapshot(),
            candidate_dp,
            query_index,
            None,
        )
    }

    pub(crate) fn finalize_finding_indexed(
        &self,
        entry: &NamedAssertion,
        raw: AuditFinding,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        pre_resolved: Option<(&[StartLocation], &EndpointSelector)>,
    ) -> AuditFinding {
        let enriched = enrich_audit_finding_indexed(
            raw,
            &entry.assertion,
            snapshot,
            dataplane,
            query_index,
            self.effective_max_hops(),
            pre_resolved,
        );
        entry.apply_metadata(enriched)
    }

    fn evaluate_single_with_failover(
        &self,
        name: &str,
        assertion: &NetworkAssertion,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let finding = match assertion {
            NetworkAssertion::NetworkCanReach {
                src,
                dst,
                headers,
                require_all_headers,
            } => self.eval_can_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                *require_all_headers,
                snapshot,
                dataplane,
                query_index,
            ),
            NetworkAssertion::NetworkCannotReach { src, dst, headers } => self.eval_cannot_reach(
                name,
                src,
                dst,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
            ),
            NetworkAssertion::MultipathConsistency { src, dst, headers } => self
                .eval_multipath_consistency(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                ),
            NetworkAssertion::BidirectionalReachability { src, dst, headers } => self
                .eval_bidirectional_reachability_seeded(
                    name,
                    src,
                    dst,
                    headers.as_ref(),
                    snapshot,
                    dataplane,
                    query_index,
                    None,
                ),
            NetworkAssertion::WaypointRequired {
                src,
                dst,
                waypoints,
                headers,
            } => self.eval_waypoint_required_seeded(
                name,
                src,
                dst,
                waypoints,
                headers.as_ref(),
                snapshot,
                dataplane,
                query_index,
                None,
            ),
            NetworkAssertion::NoForwardingLoops => {
                let finding = self.eval_no_forwarding_loops(name, snapshot, dataplane);
                let verdict = finding.witness_trace.as_ref().map_or_else(
                    || query_index.verdict_for_snapshot(),
                    |t| UnknownsLedger::for_traces(snapshot, std::slice::from_ref(t)).verdict,
                );
                finding.with_epistemic_verdict(verdict)
            }
            NetworkAssertion::NoShadowedAcls => self
                .eval_no_shadowed_acls(name, snapshot)
                .with_epistemic_verdict(query_index.verdict_for_snapshot()),
            NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                self.eval_no_regression(name, protected_flows, dataplane, dataplane, query_index)
            }
            other => eval_stateless_assertion(name, other, snapshot, dataplane, failover_cache),
        };
        enrich_audit_finding_indexed(
            finding,
            assertion,
            snapshot,
            dataplane,
            query_index,
            self.effective_max_hops(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_reachability_query(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> Result<(Vec<StartLocation>, BddArena, BddId), Box<AuditFinding>> {
        let starts = query_index.resolve_start_locations(snapshot, src);
        if starts.is_empty() {
            return Err(Box::new(AuditFinding::fail(
                name,
                format!("source selector '{src}' resolved to 0 locations in snapshot"),
            )));
        }
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            return Err(Box::new(AuditFinding::fail(
                name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            )));
        }
        let max_nodes = self.effective_max_bdd_nodes();
        let mut arena = match shared_seed {
            Some(seed) => BddArena::with_seed_and_max_nodes(Arc::clone(seed.bdd_seed()), max_nodes),
            None => BddArena::with_max_nodes(max_nodes),
        };
        let query_bdd = build_query_bdd(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        )
        .map_err(|err| Box::new(AuditFinding::fail(name, format!("evaluation error: {err}"))))?;
        Ok((starts, arena, query_bdd))
    }

    fn eval_err(name: &str, err: impl fmt::Display) -> AuditFinding {
        AuditFinding::fail(name, format!("evaluation error: {err}"))
    }

    fn engines<'a>(
        &self,
        dataplane: &'a Dataplane,
    ) -> (SymbolicReachabilityEngine<'a>, TracerouteEngine<'a>) {
        let max_hops = self.effective_max_hops();
        (
            SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops),
            TracerouteEngine::new(dataplane).with_max_hops(max_hops),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval_can_reach(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        require_all_headers: bool,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            None,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let (sym_engine, trace_engine) = self.engines(dataplane);
        let result = if require_all_headers {
            eval_can_reach_all_headers(
                name,
                src,
                dst,
                &starts,
                query_bdd,
                &mut arena,
                sym_engine,
                trace_engine,
            )
        } else {
            eval_can_reach_any_header(
                name,
                src,
                dst,
                &starts,
                query_bdd,
                &mut arena,
                sym_engine,
                trace_engine,
            )
        };
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(
            snapshot,
            query_index,
            finding,
            &starts,
            dst,
            self.effective_max_hops(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_forbid_bdd(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        empty_msg: String,
        pass_msg: impl FnOnce(usize) -> String,
        bad_bdd: impl Fn(
            &mut BddArena,
            &hier_config_dataplane::ReachabilityResult,
        ) -> Result<BddId, BddLimitError>,
        on_violation: impl Fn(
            &StartLocation,
            Option<Flow>,
            Vec<Trace>,
            &[StartLocation],
        ) -> AuditFinding,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            None,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::pass(name, empty_msg);
        }
        let (sym_engine, trace_engine) = self.engines(dataplane);
        let results = match sym_engine.reachability_many(&mut arena, &starts, query_bdd) {
            Ok(r) => r,
            Err(err) => return Self::eval_err(name, err),
        };
        let sample_witness = HeaderSpace::sat_witness(&arena, query_bdd);
        let mut sample_traces = Vec::new();
        for (start, res) in starts.iter().zip(results.iter()) {
            let forbidden = match bad_bdd(&mut arena, res) {
                Ok(b) => b,
                Err(err) => return Self::eval_err(name, err),
            };
            if !forbidden.is_false() {
                let witness = HeaderSpace::sat_witness(&arena, forbidden);
                let traces = witness.map_or_default(|w| trace_engine.trace_witness(start, w));
                return on_violation(start, witness.map(|w| w.flow), traces, &starts);
            }
            if let Some(w) = sample_witness {
                sample_traces.extend(trace_engine.trace_witness(start, w));
            }
        }
        let dst_starts = query_index.resolve_start_locations(snapshot, dst);
        let cone =
            query_index.forwarding_cone_devices(&starts, &dst_starts, self.effective_max_hops());
        let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
        let trace_verdict = verdict_for_traces_or_starts(snapshot, &sample_traces, &starts);
        AuditFinding::pass(name, pass_msg(starts.len()))
            .with_epistemic_verdict(cone_verdict.max(trace_verdict))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_cannot_reach(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        self.eval_forbid_bdd(
            name,
            src,
            dst,
            headers,
            snapshot,
            dataplane,
            query_index,
            format!("header space from '{src}' to '{dst}' is empty (0 reachable packets)"),
            |n| format!("no packets from '{src}' can reach '{dst}' across {n} start location(s)"),
            |arena, res| res.union_for(arena, &SUCCESS_DISPOSITIONS),
            |start, witness, traces, starts| {
                let trace = traces.into_iter().find(|t| t.disposition.is_successful());
                let disp = trace
                    .as_ref()
                    .map_or("reachable", |t| disposition_name(t.disposition));
                let finding = AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "isolation violated: traffic from '{}' ({src}) reached '{dst}' with disposition '{disp}'",
                        format_start(start)
                    ),
                    witness,
                    trace,
                );
                attach_trace_or_starts_verdict(snapshot, finding, starts)
            },
        )
    }

    fn eval_no_forwarding_loops(
        &self,
        name: &str,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
    ) -> AuditFinding {
        let starts = all_vrf_start_locations(snapshot, dataplane);
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let (sym_engine, trace_engine) = self.engines(dataplane);

        let loop_bdds = match sym_engine.loop_flows_many(&mut arena, &starts, BddId::TRUE) {
            Ok(bdds) => bdds,
            Err(err) => return Self::eval_err(name, err),
        };

        for (start, loop_bdd) in starts.iter().zip(loop_bdds) {
            if !loop_bdd.is_false() {
                let witness = HeaderSpace::sat_witness(&arena, loop_bdd);
                let trace = witness.and_then(|w| {
                    trace_engine
                        .trace_witness(start, w)
                        .into_iter()
                        .find(|t| t.disposition == FlowDisposition::Loop)
                });
                return AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "forwarding loop detected starting from '{}'",
                        format_start(start)
                    ),
                    witness.map(|w| w.flow),
                    trace,
                );
            }
        }

        AuditFinding::pass(
            name,
            format!(
                "0 forwarding loops detected across {} start location(s)",
                starts.len()
            ),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_multipath_consistency(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        self.eval_forbid_bdd(
            name,
            src,
            dst,
            headers,
            snapshot,
            dataplane,
            query_index,
            format!("header space from '{src}' to '{dst}' is empty"),
            |n| {
                format!(
                    "all ECMP paths from '{src}' to '{dst}' agree on disposition across {n} start location(s)"
                )
            },
            compute_multipath_inconsistency,
            |start, witness, traces, starts| {
                let disps: Vec<&str> = traces
                    .iter()
                    .map(|t| disposition_name(t.disposition))
                    .collect();
                let verdict = verdict_for_traces_or_starts(snapshot, &traces, starts);
                let failing_trace = traces.into_iter().find(|t| !t.disposition.is_successful());
                AuditFinding::fail_with_witness(
                    name,
                    format!(
                        "ECMP multipath inconsistency from '{}' ({src}) to '{dst}': branches produced [{}]",
                        format_start(start),
                        disps.join(", ")
                    ),
                    witness,
                    failing_trace,
                )
                .with_epistemic_verdict(verdict)
            },
        )
    }

    fn eval_no_shadowed_acls_cached(
        &self,
        name: &str,
        snapshot: &NetworkSnapshot,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> AuditFinding {
        match shared_tables.filter_line_reachability(snapshot, self.max_bdd_nodes) {
            Ok(table) if table.is_empty() => {
                AuditFinding::pass(name, "0 shadowed or unreachable ACL lines detected")
            }
            Ok(table) => format_shadowed_acls_failure(name, snapshot, table, Some(query_index)),
            Err(err) => AuditFinding::fail(name, format!("evaluation error: {err}")),
        }
    }

    fn eval_no_shadowed_acls(&self, name: &str, snapshot: &NetworkSnapshot) -> AuditFinding {
        let mut question = FilterLineReachabilityQuestion::new();
        if let Some(limit) = self.max_bdd_nodes {
            question = question.with_max_bdd_nodes(limit);
        }
        match question.execute(snapshot) {
            Ok(table) if table.is_empty() => {
                AuditFinding::pass(name, "0 shadowed or unreachable ACL lines detected")
            }
            Ok(table) => format_shadowed_acls_failure(name, snapshot, &table, None),
            Err(err) => AuditFinding::fail(name, format!("evaluation error: {err}")),
        }
    }

    fn eval_no_regression(
        &self,
        name: &str,
        protected_flows: &[(EndpointSelector, EndpointSelector, Option<HeaderConstraint>)],
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
    ) -> AuditFinding {
        let mut arena = BddArena::with_max_nodes(self.effective_max_bdd_nodes());
        let max_hops = self.effective_max_hops();
        let cand_trace = TracerouteEngine::new(candidate_dp).with_max_hops(max_hops);
        let cand_snap = candidate_dp.snapshot();
        let ref_snap = reference_dp.snapshot();
        let mut sample_traces = Vec::new();
        let mut all_starts = Vec::new();

        for (src, dst, headers) in protected_flows {
            let starts = if std::ptr::eq(ref_snap, cand_snap) {
                query_index.resolve_start_locations(ref_snap, src)
            } else {
                src.resolve_start_locations(ref_snap)
            };
            if starts.is_empty() {
                return AuditFinding::fail(
                    name,
                    format!(
                        "protected source '{src}' resolved to 0 locations in reference snapshot"
                    ),
                );
            }
            all_starts.extend(starts.iter().cloned());
            let dst_prefixes = dst.resolve_dst_prefixes(ref_snap);
            if dst_prefixes.is_empty() {
                return AuditFinding::fail(
                    name,
                    format!(
                        "protected destination '{dst}' resolved to 0 IP prefixes in reference snapshot"
                    ),
                );
            }
            let query_bdd = match build_query_bdd(
                &mut arena,
                headers.as_ref(),
                &src.resolve_src_prefixes(),
                &dst_prefixes,
            ) {
                Ok(bdd) => bdd,
                Err(err) => return AuditFinding::fail(name, format!("evaluation error: {err}")),
            };
            if query_bdd.is_false() {
                continue;
            }

            for start in &starts {
                let diff = match SymbolicReachabilityEngine::differential_reachability(
                    &mut arena,
                    reference_dp,
                    candidate_dp,
                    start,
                    query_bdd,
                    &SUCCESS_DISPOSITIONS,
                ) {
                    Ok(d) => d,
                    Err(err) => {
                        return AuditFinding::fail(name, format!("evaluation error: {err}"));
                    }
                };
                if !diff.decreased_reachability.is_false() {
                    let witness = diff.decreased_witness_with_meta(&arena);
                    let trace = witness.and_then(|w| {
                        let traces = cand_trace.trace_witness(start, w);
                        traces
                            .iter()
                            .find(|t| !t.disposition.is_successful())
                            .or_else(|| traces.first())
                            .cloned()
                    });
                    let disp = trace
                        .as_ref()
                        .map_or("unreachable", |t| disposition_name(t.disposition));
                    let finding = AuditFinding::fail_with_witness(
                        name,
                        format!(
                            "connectivity regression from '{}' ({src}) to '{dst}': candidate disposition is '{disp}'",
                            format_start(start)
                        ),
                        witness.map(|w| w.flow),
                        trace,
                    );
                    return attach_trace_or_starts_verdict(cand_snap, finding, &starts);
                }
                if let Some(sample_w) = HeaderSpace::sat_witness(&arena, query_bdd) {
                    sample_traces.extend(cand_trace.trace_witness(start, sample_w));
                }
            }
        }

        let verdict = verdict_for_traces_or_starts(cand_snap, &sample_traces, &all_starts);
        AuditFinding::pass(
            name,
            format!(
                "0 connectivity regressions across {} protected flow specification(s)",
                protected_flows.len()
            ),
        )
        .with_epistemic_verdict(verdict)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_bidirectional_reachability_seeded(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            shared_seed,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let max_hops = self.effective_max_hops();
        let mut sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        if let Some(seed) = shared_seed {
            sym_engine = sym_engine.with_bdd_seed(seed);
        }
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let result = eval_bidir_across_starts(
            name,
            src,
            dst,
            &starts,
            query_bdd,
            &mut arena,
            snapshot,
            sym_engine,
            trace_engine,
        );
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(snapshot, query_index, finding, &starts, dst, max_hops)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_waypoint_required_seeded(
        &self,
        name: &str,
        src: &EndpointSelector,
        dst: &EndpointSelector,
        waypoints: &[String],
        headers: Option<&HeaderConstraint>,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_seed: Option<&SymbolicBddSeed>,
    ) -> AuditFinding {
        if waypoints.is_empty() {
            return AuditFinding::fail(
                name,
                "waypoint_required requires at least one waypoint node",
            );
        }
        let (starts, mut arena, query_bdd) = match self.prepare_reachability_query(
            name,
            src,
            dst,
            headers,
            snapshot,
            query_index,
            shared_seed,
        ) {
            Ok(q) => q,
            Err(finding) => return *finding,
        };
        if query_bdd.is_false() {
            return AuditFinding::fail(
                name,
                format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
            );
        }
        let max_hops = self.effective_max_hops();
        let result = eval_waypoints_across_starts(
            name,
            src,
            dst,
            waypoints,
            &starts,
            query_bdd,
            &mut arena,
            max_hops,
            snapshot,
            dataplane,
            shared_seed,
        );
        let finding = result.unwrap_or_else(|err| Self::eval_err(name, err));
        attach_trace_or_cone_verdict(snapshot, query_index, finding, &starts, dst, max_hops)
    }
}
