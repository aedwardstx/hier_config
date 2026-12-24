//! `SnapshotQueryIndex` and Multi-Assertion DAG Batch Planner (`AssertionExecutionPlan`).
//!
//! Eliminates redundant fleet-wide table executions, per-assertion `UnknownsLedger` scans,
//! linear `EndpointSelector::Network` interface scans, and N-fold symbolic reachability
//! propagations across multi-assertion compliance suites while preserving 100% deterministic
//! `original_idx` output ordering.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use hier_config_dataplane::{
    Dataplane, FactoredReachabilityEngine, FlowDisposition, MAX_TRACEROUTE_HOPS,
    ReachabilityResult, StartLocation, SymbolicBddSeed, SymbolicReachabilityEngine,
    TracerouteEngine,
};
use hier_config_ir::{IpPrefix, SwitchportMode};
use hier_config_symbolic::{
    BddArena, BddId, BddLimitError, FddArena, FlowWitness, HeaderSpace, IpPrefix as HsIpPrefix,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::analysis_questions::{DetectLoopsQuestion, MultipathConsistencyQuestion};
use crate::answer::{AnswerTable, AnswerValue};
use crate::audit::{
    AuditFinding, AuditReport, EndpointSelector, NetworkAssertion, NetworkAuditSuite,
};
use crate::citations::CitationCache;
use crate::dsl::{FastBuildHasher, SUCCESS_DISPOSITIONS, format_start_location, row_str};
use crate::isis::{IsisEdgesQuestion, IsisSessionCompatibilityQuestion};
use crate::management_questions::ManagementPostureQuestion;
use crate::questions::{
    FilterLineReachabilityQuestion, UndefinedReferencesQuestion, disposition_name,
};
use crate::resiliency_security::{
    ControlPlaneSecurityFinding, ControlPlaneSecurityQuestion, ResiliencyIssue,
    ResiliencyScannerQuestion,
};
use crate::routing_sessions::{
    AdjacencyObstructionsQuestion, BgpSessionCompatibilityQuestion,
    OspfSessionCompatibilityQuestion,
};
use crate::unknowns::{EpistemicVerdict, UnknownsLedger};

/// Per-device memoized epistemic summary computed once per snapshot/batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownsDigest {
    /// Worst-case [`EpistemicVerdict`] for this device.
    pub worst_verdict: EpistemicVerdict,
    /// Total non-dormant unknown residual + runtime entries on this device.
    pub unknown_count: usize,
    /// `true` when at least one `Critical`-impact residual exists (`Unverifiable`).
    pub has_critical_impact: bool,
}

/// Telemetry counters emitted by [`AssertionExecutionPlan`] and server batch orchestration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionBatchMetrics {
    /// Number of Stage 1 shared table/session lookups served from cache without recomputation.
    pub shared_table_hits: usize,
    /// Number of unique Stage 1 shared tables computed.
    pub shared_table_computes: usize,
    /// Number of coalesced Stage 2 reachability propagation buckets executed.
    pub reachability_buckets: usize,
    /// Number of Stage 2 buckets evaluated on the Layer 2 `FactoredReachabilityEngine` fast path.
    pub factored_buckets: usize,
    /// Number of Stage 2 buckets evaluated on the Layer 1 `SymbolicReachabilityEngine` (`Arc<BddSeed>`) path.
    pub bdd_buckets: usize,
    /// Total number of assertions evaluated.
    pub total_assertions: usize,
    /// Peak device count hydrated in a single snapshot or lazy connected-component batch.
    pub peak_batch_devices: usize,
    /// Number of connected-component / cone batches executed (`1` for eager snapshots).
    pub cone_batches_executed: usize,
}

#[derive(Debug, Clone, Copy)]
struct CsrTrieNode {
    child: [u32; 2],
    entry_offset: u32,
    entry_len: u16,
}

impl CsrTrieNode {
    const NONE: u32 = u32::MAX;

    const fn empty() -> Self {
        Self {
            child: [Self::NONE, Self::NONE],
            entry_offset: 0,
            entry_len: 0,
        }
    }
}

/// Flat CSR-backed binary prefix trie for `O(prefix_len)` IPv4/IPv6 `EndpointSelector::Network`
/// resolution with zero per-node `Vec` allocations.
#[derive(Debug, Clone)]
struct CsrPrefixTrie<const BITS: u8> {
    nodes: Box<[CsrTrieNode]>,
    entries: Box<[StartLocation]>,
}

impl<const BITS: u8> CsrPrefixTrie<BITS> {
    fn build(items: Vec<(u128, u8, StartLocation)>) -> Self {
        if items.is_empty() {
            return Self {
                nodes: Box::new([]),
                entries: Box::new([]),
            };
        }
        // Build temporary node array + per-node entry buckets, then flatten into CSR.
        let mut nodes: Vec<CsrTrieNode> = vec![CsrTrieNode::empty()];
        let mut buckets: Vec<Vec<StartLocation>> = vec![Vec::new()];

        for (bits, prefix_len, loc) in items {
            let depth = prefix_len.min(BITS);
            let mut cur = 0usize;
            for bit_idx in 0..depth {
                let shift = u32::from(BITS - 1 - bit_idx);
                let bit = ((bits >> shift) & 1) as usize;
                let next = nodes[cur].child[bit];
                if next == CsrTrieNode::NONE {
                    let new_idx = nodes.len();
                    let new_idx_u32 = u32::try_from(new_idx).unwrap_or(u32::MAX - 1);
                    nodes[cur].child[bit] = new_idx_u32;
                    nodes.push(CsrTrieNode::empty());
                    buckets.push(Vec::new());
                    cur = new_idx;
                } else {
                    cur = next as usize;
                }
            }
            buckets[cur].push(loc);
        }

        let mut flat_entries: Vec<StartLocation> = Vec::new();
        for (node, bucket) in nodes.iter_mut().zip(buckets) {
            if !bucket.is_empty() {
                let start = u32::try_from(flat_entries.len()).unwrap_or(u32::MAX);
                let len = u16::try_from(bucket.len()).unwrap_or(u16::MAX);
                node.entry_offset = start;
                node.entry_len = len;
                flat_entries.extend(bucket.into_iter().take(usize::from(len)));
            }
        }

        Self {
            nodes: nodes.into_boxed_slice(),
            entries: flat_entries.into_boxed_slice(),
        }
    }

    fn node_entries(&self, node_idx: usize) -> &[StartLocation] {
        let node = &self.nodes[node_idx];
        if node.entry_len == 0 {
            return &[];
        }
        let start = node.entry_offset as usize;
        let end = start.saturating_add(usize::from(node.entry_len));
        &self.entries[start..end.min(self.entries.len())]
    }

    /// Pass 1: collects all entries stored at or below `(bits, prefix_len)` (contained IPs).
    fn collect_subtree(&self, bits: u128, prefix_len: u8, out: &mut BTreeSet<StartLocation>) {
        if self.nodes.is_empty() {
            return;
        }
        let depth = prefix_len.min(BITS);
        let mut cur = 0usize;
        for bit_idx in 0..depth {
            let shift = u32::from(BITS - 1 - bit_idx);
            let bit = ((bits >> shift) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == CsrTrieNode::NONE {
                return;
            }
            cur = next as usize;
        }
        // Iterative DFS over subtree rooted at `cur`.
        let mut stack = vec![cur];
        while let Some(idx) = stack.pop() {
            for loc in self.node_entries(idx) {
                out.insert(loc.clone());
            }
            let node = &self.nodes[idx];
            if node.child[0] != CsrTrieNode::NONE {
                stack.push(node.child[0] as usize);
            }
            if node.child[1] != CsrTrieNode::NONE {
                stack.push(node.child[1] as usize);
            }
        }
    }

    /// Pass 2: collects all subnet entries along the path from root to `(bits, BITS)` (containing subnets).
    fn collect_ancestors(&self, bits: u128, out: &mut BTreeSet<StartLocation>) {
        if self.nodes.is_empty() {
            return;
        }
        let mut cur = 0usize;
        for loc in self.node_entries(cur) {
            out.insert(loc.clone());
        }
        for bit_idx in 0..BITS {
            let shift = u32::from(BITS - 1 - bit_idx);
            let bit = ((bits >> shift) & 1) as usize;
            let next = self.nodes[cur].child[bit];
            if next == CsrTrieNode::NONE {
                break;
            }
            cur = next as usize;
            for loc in self.node_entries(cur) {
                out.insert(loc.clone());
            }
        }
    }
}

/// Precomputed per-snapshot query index shared across all assertions in a batch.
///
/// Built once in `O(|Devices| + |Interfaces|)`:
/// - Flat CSR IPv4/IPv6 binary prefix tries for `EndpointSelector::Network`
/// - Single-pass per-device [`UnknownsDigest`] map
/// - Shared [`CitationCache`]
/// - Precomputed device-level neighbor graph for transitive forwarding-cone [`EpistemicVerdict`]s
#[derive(Debug)]
pub struct SnapshotQueryIndex {
    v4_host_trie: CsrPrefixTrie<32>,
    v4_subnet_trie: CsrPrefixTrie<32>,
    v6_host_trie: CsrPrefixTrie<128>,
    v6_subnet_trie: CsrPrefixTrie<128>,
    unknowns_by_device: HashMap<String, UnknownsDigest, FastBuildHasher>,
    snapshot_worst_verdict: EpistemicVerdict,
    citation_cache: CitationCache,
    device_neighbors: HashMap<String, Vec<String>, FastBuildHasher>,
}

impl SnapshotQueryIndex {
    /// Builds a [`SnapshotQueryIndex`] in a single pass over `snapshot` (and optional `dataplane`).
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn build(snapshot: &NetworkSnapshot, dataplane: Option<&Dataplane>) -> Self {
        let mut v4_hosts: Vec<(u128, u8, StartLocation)> = Vec::new();
        let mut v4_subnets: Vec<(u128, u8, StartLocation)> = Vec::new();
        let mut v6_hosts: Vec<(u128, u8, StartLocation)> = Vec::new();
        let mut v6_subnets: Vec<(u128, u8, StartLocation)> = Vec::new();

        for (host_name, host) in snapshot.hosts() {
            if !host.enabled {
                continue;
            }
            let loc = StartLocation::node_vrf(host_name.clone(), host.effective_vrf());
            for &p in &host.ipv4_addresses {
                v4_hosts.push((u128::from(u32::from(p.addr())), 32, loc.clone()));
                v4_subnets.push((
                    u128::from(u32::from(p.network())),
                    p.prefix_len(),
                    loc.clone(),
                ));
            }
            for &p in &host.ipv6_addresses {
                v6_hosts.push((u128::from(p.addr()), 128, loc.clone()));
                v6_subnets.push((u128::from(p.network()), p.prefix_len(), loc.clone()));
            }
        }

        for (dev_name, device) in snapshot.devices() {
            for iface in device.neutral.interfaces.values() {
                if !iface.is_enabled() || iface.bundle_id().is_some() {
                    continue;
                }
                if matches!(
                    iface.switchport_mode(),
                    Some(SwitchportMode::Access | SwitchportMode::Trunk)
                ) {
                    continue;
                }
                let loc = StartLocation::interface(dev_name.clone(), iface.name.clone());
                for &p in iface.ipv4_addresses() {
                    v4_hosts.push((u128::from(u32::from(p.addr())), 32, loc.clone()));
                    v4_subnets.push((
                        u128::from(u32::from(p.network())),
                        p.prefix_len(),
                        loc.clone(),
                    ));
                }
                for &p in iface.ipv6_addresses() {
                    v6_hosts.push((u128::from(p.addr()), 128, loc.clone()));
                    v6_subnets.push((u128::from(p.network()), p.prefix_len(), loc.clone()));
                }
            }
        }

        let mut unknowns_by_device: HashMap<String, UnknownsDigest, FastBuildHasher> =
            HashMap::with_capacity_and_hasher(snapshot.devices().len(), FastBuildHasher);
        let mut snapshot_worst_verdict = EpistemicVerdict::Proven;
        for name in snapshot.devices().keys() {
            let (worst_verdict, unknown_count) = UnknownsLedger::summarize_device(snapshot, name);
            if worst_verdict > snapshot_worst_verdict {
                snapshot_worst_verdict = worst_verdict;
            }
            unknowns_by_device.insert(
                name.clone(),
                UnknownsDigest {
                    worst_verdict,
                    unknown_count,
                    has_critical_impact: worst_verdict == EpistemicVerdict::Unverifiable,
                },
            );
        }

        let mut adj_sets: HashMap<String, BTreeSet<String>, FastBuildHasher> =
            HashMap::with_capacity_and_hasher(snapshot.devices().len(), FastBuildHasher);
        if let Some(dp) = dataplane {
            let topo = dp.topology();
            for edge in topo.layer3.edges() {
                adj_sets
                    .entry(edge.node1.node.clone())
                    .or_default()
                    .insert(edge.node2.node.clone());
                adj_sets
                    .entry(edge.node2.node.clone())
                    .or_default()
                    .insert(edge.node1.node.clone());
                for nfv in &edge.inline_nfv_chain {
                    adj_sets
                        .entry(edge.node1.node.clone())
                        .or_default()
                        .insert(nfv.node.clone());
                    adj_sets
                        .entry(edge.node2.node.clone())
                        .or_default()
                        .insert(nfv.node.clone());
                    adj_sets
                        .entry(nfv.node.clone())
                        .or_default()
                        .insert(edge.node1.node.clone());
                    adj_sets
                        .entry(nfv.node.clone())
                        .or_default()
                        .insert(edge.node2.node.clone());
                }
            }
            for edge in &topo.tunnel_edges {
                adj_sets
                    .entry(edge.node1.node.clone())
                    .or_default()
                    .insert(edge.node2.node.clone());
                adj_sets
                    .entry(edge.node2.node.clone())
                    .or_default()
                    .insert(edge.node1.node.clone());
            }
        }
        let device_neighbors: HashMap<String, Vec<String>, FastBuildHasher> = adj_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        Self {
            v4_host_trie: CsrPrefixTrie::build(v4_hosts),
            v4_subnet_trie: CsrPrefixTrie::build(v4_subnets),
            v6_host_trie: CsrPrefixTrie::build(v6_hosts),
            v6_subnet_trie: CsrPrefixTrie::build(v6_subnets),
            unknowns_by_device,
            snapshot_worst_verdict,
            citation_cache: CitationCache::new(),
            device_neighbors,
        }
    }

    /// Resolves `selector` into canonical [`StartLocation`]s, accelerating
    /// [`EndpointSelector::Network`] via the CSR prefix trie.
    #[must_use]
    pub fn resolve_start_locations(
        &self,
        snapshot: &NetworkSnapshot,
        selector: &EndpointSelector,
    ) -> Vec<StartLocation> {
        match selector {
            EndpointSelector::Network(prefix) => {
                let mut out = BTreeSet::new();
                match *prefix {
                    IpPrefix::V4(p) => {
                        let bits = u128::from(u32::from(p.network()));
                        self.v4_host_trie
                            .collect_subtree(bits, p.prefix_len(), &mut out);
                        if out.is_empty() {
                            self.v4_subnet_trie
                                .collect_ancestors(u128::from(u32::from(p.addr())), &mut out);
                        }
                    }
                    IpPrefix::V6(p) => {
                        let bits = u128::from(p.network());
                        self.v6_host_trie
                            .collect_subtree(bits, p.prefix_len(), &mut out);
                        if out.is_empty() {
                            self.v6_subnet_trie
                                .collect_ancestors(u128::from(p.addr()), &mut out);
                        }
                    }
                }
                out.into_iter().collect()
            }
            other => other.resolve_start_locations(snapshot),
        }
    }

    /// Returns the memoized [`UnknownsDigest`] for `device`.
    #[must_use]
    pub fn unknowns_digest(&self, device: &str) -> Option<&UnknownsDigest> {
        self.unknowns_by_device.get(device)
    }

    /// Returns the memoized [`EpistemicVerdict`] for `device` (`Proven` if unknown/host).
    #[must_use]
    pub fn verdict_for_device(&self, device: &str) -> EpistemicVerdict {
        self.unknowns_by_device
            .get(device)
            .map_or(EpistemicVerdict::Proven, |d| d.worst_verdict)
    }

    /// Returns the worst-case [`EpistemicVerdict`] across `devices` in `O(|devices|)`.
    pub fn verdict_for_devices<'a>(
        &self,
        devices: impl IntoIterator<Item = &'a str>,
    ) -> EpistemicVerdict {
        let mut worst = EpistemicVerdict::Proven;
        for dev in devices {
            let v = self.verdict_for_device(dev);
            if v > worst {
                worst = v;
                if worst == EpistemicVerdict::Unverifiable {
                    break;
                }
            }
        }
        worst
    }

    /// Returns the worst-case [`EpistemicVerdict`] across the entire snapshot in `O(1)`.
    #[must_use]
    pub const fn verdict_for_snapshot(&self) -> EpistemicVerdict {
        self.snapshot_worst_verdict
    }

    /// Returns the shared per-snapshot [`CitationCache`].
    #[must_use]
    pub const fn citation_cache(&self) -> &CitationCache {
        &self.citation_cache
    }

    /// Computes the transitive forwarding-cone device set between `src_starts` and `dst_starts`
    /// bounded by `max_hops` over synthesized L3/tunnel/inline-NFV adjacency edges.
    #[must_use]
    pub fn forwarding_cone_devices(
        &self,
        src_starts: &[StartLocation],
        dst_starts: &[StartLocation],
        max_hops: usize,
    ) -> BTreeSet<String> {
        let src_devs = start_nodes(src_starts);
        let dst_devs = start_nodes(dst_starts);
        let hop_limit = max_hops.min(MAX_TRACEROUTE_HOPS);

        let fwd = self.bfs_cone(&src_devs, hop_limit);
        if dst_devs.is_empty() {
            return fwd;
        }
        let bwd = self.bfs_cone(&dst_devs, hop_limit);
        let mut cone: BTreeSet<String> = fwd.intersection(&bwd).cloned().collect();
        if cone.is_empty() {
            cone = fwd;
        }
        cone.extend(src_devs);
        cone.extend(dst_devs);
        cone
    }

    fn bfs_cone(&self, seeds: &BTreeSet<String>, max_hops: usize) -> BTreeSet<String> {
        let mut visited: BTreeSet<String> = seeds.clone();
        let mut queue: VecDeque<(String, usize)> =
            seeds.iter().map(|s| (s.clone(), 0usize)).collect();
        while let Some((node, dist)) = queue.pop_front() {
            if dist >= max_hops {
                continue;
            }
            if let Some(neighbors) = self.device_neighbors.get(&node) {
                for nb in neighbors {
                    if visited.insert(nb.clone()) {
                        queue.push_back((nb.clone(), dist + 1));
                    }
                }
            }
        }
        visited
    }
}

fn start_nodes(starts: &[StartLocation]) -> BTreeSet<String> {
    starts
        .iter()
        .map(|s| match s {
            StartLocation::NodeVrf { node, .. } | StartLocation::Interface { node, .. } => {
                node.clone()
            }
        })
        .collect()
}

/// Canonical undirected device-pair key `(min, max)` for `O(1)` indexed adjacency lookups.
pub(crate) fn canonical_pair_key(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

/// Indexed adjacency table storing an `AnswerTable` plus `O(1)` `(node_a, node_b) -> row_indices` lookup.
#[derive(Debug)]
pub struct IndexedAdjacencyTable {
    /// Full underlying [`AnswerTable`].
    pub table: AnswerTable,
    pair_rows: HashMap<(String, String), Vec<usize>, FastBuildHasher>,
}

impl IndexedAdjacencyTable {
    fn from_table(table: AnswerTable) -> Self {
        let mut pair_rows: HashMap<(String, String), Vec<usize>, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        for (idx, row) in table.iter_cow().enumerate() {
            let node = row.get("node").and_then(AnswerValue::as_str);
            let remote = row.get("remote_node").and_then(AnswerValue::as_str);
            if let (Some(n), Some(r)) = (node, remote) {
                pair_rows
                    .entry(canonical_pair_key(n, r))
                    .or_default()
                    .push(idx);
            }
        }
        Self { table, pair_rows }
    }

    /// Returns row indices matching `(device_a, device_b)` in either direction.
    #[must_use]
    pub fn row_indices_for_pair(&self, device_a: &str, device_b: &str) -> &[usize] {
        self.pair_rows
            .get(&canonical_pair_key(device_a, device_b))
            .map_or(&[], Vec::as_slice)
    }
}

/// Stage 1 thread-safe shared table & hygiene cache ensuring every fleet-wide question
/// executes **at most once** across `NetworkAuditSuite`, `HygieneAccumulator`, `scenario_checks`,
/// and `custom_suite` checks on the same snapshot/dataplane.
#[derive(Debug, Default)]
pub struct SharedTableCache {
    bgp_compat: OnceLock<IndexedAdjacencyTable>,
    ospf_compat: OnceLock<IndexedAdjacencyTable>,
    isis_edges: OnceLock<IndexedAdjacencyTable>,
    isis_compat: OnceLock<IndexedAdjacencyTable>,
    adjacency_obstructions: OnceLock<AnswerTable>,
    filter_line_reachability: OnceLock<Result<AnswerTable, String>>,
    undefined_references: OnceLock<AnswerTable>,
    resiliency_failover: OnceLock<Vec<ResiliencyIssue>>,
    resiliency_table: OnceLock<AnswerTable>,
    cp_security_findings: OnceLock<Vec<ControlPlaneSecurityFinding>>,
    cp_security_table: OnceLock<AnswerTable>,
    detect_loops: OnceLock<Result<AnswerTable, String>>,
    multipath_consistency: OnceLock<Result<AnswerTable, String>>,
    management_posture: OnceLock<AnswerTable>,
    hits: AtomicUsize,
    computes: AtomicUsize,
}

impl SharedTableCache {
    /// Creates an empty [`SharedTableCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn record_lookup<'a, T>(&self, cell: &'a OnceLock<T>, compute: impl FnOnce() -> T) -> &'a T {
        if let Some(existing) = cell.get() {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return existing;
        }
        let mut computed = false;
        let val = cell.get_or_init(|| {
            computed = true;
            compute()
        });
        if computed {
            self.computes.fetch_add(1, Ordering::Relaxed);
        } else {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        val
    }

    /// Returns the number of cache hits served without recomputing a Stage 1 question.
    #[must_use]
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    /// Returns the number of unique Stage 1 tables computed.
    #[must_use]
    pub fn computes(&self) -> usize {
        self.computes.load(Ordering::Relaxed)
    }

    /// Shared fleet-wide [`BgpSessionCompatibilityQuestion`] table + pair index.
    pub fn bgp_compat(&self, dataplane: &Dataplane) -> &IndexedAdjacencyTable {
        self.record_lookup(&self.bgp_compat, || {
            IndexedAdjacencyTable::from_table(
                BgpSessionCompatibilityQuestion::new().execute(dataplane),
            )
        })
    }

    /// Shared fleet-wide [`OspfSessionCompatibilityQuestion`] table + pair index.
    pub fn ospf_compat(&self, dataplane: &Dataplane) -> &IndexedAdjacencyTable {
        self.record_lookup(&self.ospf_compat, || {
            IndexedAdjacencyTable::from_table(
                OspfSessionCompatibilityQuestion::new().execute(dataplane),
            )
        })
    }

    /// Shared fleet-wide [`IsisEdgesQuestion`] table + pair index.
    pub fn isis_edges(&self, dataplane: &Dataplane) -> &IndexedAdjacencyTable {
        self.record_lookup(&self.isis_edges, || {
            IndexedAdjacencyTable::from_table(IsisEdgesQuestion::new().execute(dataplane))
        })
    }

    /// Shared fleet-wide [`IsisSessionCompatibilityQuestion`] table + pair index.
    pub fn isis_compat(&self, dataplane: &Dataplane) -> &IndexedAdjacencyTable {
        self.record_lookup(&self.isis_compat, || {
            IndexedAdjacencyTable::from_table(
                IsisSessionCompatibilityQuestion::new().execute(dataplane),
            )
        })
    }

    /// Shared fleet-wide [`AdjacencyObstructionsQuestion`] table.
    pub fn adjacency_obstructions(&self, dataplane: &Dataplane) -> &AnswerTable {
        self.record_lookup(&self.adjacency_obstructions, || {
            AdjacencyObstructionsQuestion::new().execute(dataplane)
        })
    }

    /// Shared fleet-wide [`FilterLineReachabilityQuestion`] result.
    pub fn filter_line_reachability(
        &self,
        snapshot: &NetworkSnapshot,
        max_bdd_nodes: Option<usize>,
    ) -> &Result<AnswerTable, String> {
        self.record_lookup(&self.filter_line_reachability, || {
            let mut q = FilterLineReachabilityQuestion::new();
            if let Some(limit) = max_bdd_nodes {
                q = q.with_max_bdd_nodes(limit);
            }
            q.execute(snapshot).map_err(|e| e.to_string())
        })
    }

    /// Shared fleet-wide [`UndefinedReferencesQuestion`] table.
    pub fn undefined_references(&self, snapshot: &NetworkSnapshot) -> &AnswerTable {
        self.record_lookup(&self.undefined_references, || {
            UndefinedReferencesQuestion::new().execute(snapshot)
        })
    }

    /// Shared default asymmetric stateful failover scan for [`ResiliencyScannerQuestion`].
    pub fn resiliency_failover(&self, dataplane: &Dataplane) -> &[ResiliencyIssue] {
        self.record_lookup(&self.resiliency_failover, || {
            ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(dataplane)
        })
        .as_slice()
    }

    /// Shared fleet-wide [`ResiliencyScannerQuestion`] table.
    pub fn resiliency_table(&self, dataplane: &Dataplane) -> &AnswerTable {
        self.record_lookup(&self.resiliency_table, || {
            let cached = self.resiliency_failover(dataplane);
            ResiliencyScannerQuestion::new()
                .execute_table_with_cached_default_failover(dataplane, Some(cached))
        })
    }

    /// Shared fleet-wide [`ControlPlaneSecurityQuestion`] findings.
    pub fn cp_security_findings(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> &[ControlPlaneSecurityFinding] {
        self.record_lookup(&self.cp_security_findings, || {
            ControlPlaneSecurityQuestion::new().execute(snapshot)
        })
        .as_slice()
    }

    /// Shared fleet-wide [`ControlPlaneSecurityQuestion`] table.
    pub fn cp_security_table(&self, snapshot: &NetworkSnapshot) -> &AnswerTable {
        self.record_lookup(&self.cp_security_table, || {
            ControlPlaneSecurityQuestion::new().execute_table(snapshot)
        })
    }

    /// Shared fleet-wide [`DetectLoopsQuestion`] result.
    pub fn detect_loops(&self, dataplane: &Dataplane) -> &Result<AnswerTable, String> {
        self.record_lookup(&self.detect_loops, || {
            DetectLoopsQuestion::new()
                .execute(dataplane)
                .map_err(|e| e.to_string())
        })
    }

    /// Shared fleet-wide [`MultipathConsistencyQuestion`] result.
    pub fn multipath_consistency(&self, dataplane: &Dataplane) -> &Result<AnswerTable, String> {
        self.record_lookup(&self.multipath_consistency, || {
            MultipathConsistencyQuestion::new()
                .execute(dataplane)
                .map_err(|e| e.to_string())
        })
    }

    /// Shared fleet-wide [`ManagementPostureQuestion`] (`failures_only = true`) table.
    pub fn management_posture(&self, snapshot: &NetworkSnapshot) -> &AnswerTable {
        self.record_lookup(&self.management_posture, || {
            ManagementPostureQuestion {
                nodes: Vec::new(),
                failures_only: true,
            }
            .evaluate(snapshot)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct StandardBucketKey {
    starts: Vec<StartLocation>,
    max_hops: usize,
}

#[derive(Debug, Clone)]
enum PlannedWorkItem {
    /// Stage 1 tabular/session/hygiene/route-leak item at `original_idx`.
    Stage1(usize),
    /// Stage 2 coalesced standard reachability bucket (`NetworkCanReach`, `NetworkCannotReach`,
    /// `MultipathConsistency`) sharing `(starts, max_hops)`.
    StandardReachabilityBucket {
        starts: Vec<StartLocation>,
        max_hops: usize,
        member_indices: Vec<usize>,
    },
    /// Stage 2 standalone symbolic item (`BidirectionalReachability`, `WaypointRequired`,
    /// `NoConnectivityRegression`, or empty-start fallback).
    StandaloneSymbolic(usize),
}

/// Compiled Multi-Assertion DAG execution plan over a [`NetworkAuditSuite`].
///
/// Groups compatible reachability assertions into shared start-location buckets and routes
/// all tabular/session/hygiene assertions through [`SharedTableCache`], executing independent
/// work items across bounded scoped worker threads while writing results into `original_idx`
/// slots for 100% deterministic ordering.
#[derive(Debug)]
pub struct AssertionExecutionPlan<'a> {
    suite: &'a NetworkAuditSuite,
    work_items: Vec<PlannedWorkItem>,
    reachability_buckets: usize,
}

impl<'a> AssertionExecutionPlan<'a> {
    /// Compiles `suite` against `snapshot` and `query_index` into a staged execution plan.
    #[must_use]
    pub fn compile(
        suite: &'a NetworkAuditSuite,
        snapshot: &NetworkSnapshot,
        query_index: &SnapshotQueryIndex,
    ) -> Self {
        let max_hops = suite.effective_max_hops_pub();
        let mut work_items: Vec<PlannedWorkItem> = Vec::new();
        let mut standard_buckets: BTreeMap<StandardBucketKey, Vec<usize>> = BTreeMap::new();
        let mut reachability_buckets = 0usize;

        for (idx, entry) in suite.named_assertions().iter().enumerate() {
            match &entry.assertion {
                NetworkAssertion::NetworkCanReach { src, .. }
                | NetworkAssertion::NetworkCannotReach { src, .. }
                | NetworkAssertion::MultipathConsistency { src, .. } => {
                    let starts = query_index.resolve_start_locations(snapshot, src);
                    if starts.is_empty() {
                        work_items.push(PlannedWorkItem::StandaloneSymbolic(idx));
                    } else {
                        standard_buckets
                            .entry(StandardBucketKey { starts, max_hops })
                            .or_default()
                            .push(idx);
                    }
                }
                NetworkAssertion::BidirectionalReachability { .. }
                | NetworkAssertion::WaypointRequired { .. }
                | NetworkAssertion::NoConnectivityRegression { .. }
                | NetworkAssertion::NoNewExposure { .. }
                | NetworkAssertion::RouteStability { .. } => {
                    reachability_buckets += 1;
                    work_items.push(PlannedWorkItem::StandaloneSymbolic(idx));
                }
                _ => {
                    work_items.push(PlannedWorkItem::Stage1(idx));
                }
            }
        }

        for (key, member_indices) in standard_buckets {
            reachability_buckets += 1;
            work_items.push(PlannedWorkItem::StandardReachabilityBucket {
                starts: key.starts,
                max_hops: key.max_hops,
                member_indices,
            });
        }

        Self {
            suite,
            work_items,
            reachability_buckets,
        }
    }

    /// Returns the number of coalesced Stage 2 reachability buckets in this plan.
    #[must_use]
    pub const fn reachability_bucket_count(&self) -> usize {
        self.reachability_buckets
    }

    /// Executes the plan against `snapshot` and `dataplane` using shared `query_index`
    /// and `shared_tables`, returning deterministic `original_idx`-ordered findings and metrics.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> (AuditReport, AssertionBatchMetrics) {
        let total = self.suite.len();
        if total == 0 {
            return (
                AuditReport::from_findings_pub(Vec::new()),
                AssertionBatchMetrics {
                    peak_batch_devices: snapshot.devices().len(),
                    cone_batches_executed: 1,
                    ..AssertionBatchMetrics::default()
                },
            );
        }

        let max_bdd_nodes = self.suite.effective_max_bdd_nodes_pub();
        let shared_seed: Option<Arc<SymbolicBddSeed>> = if self.reachability_buckets > 0 {
            dataplane.symbolic_bdd_seed(max_bdd_nodes).ok()
        } else {
            None
        };

        let factored_buckets = AtomicUsize::new(0);
        let bdd_buckets = AtomicUsize::new(0);

        let slots: Vec<Mutex<Option<AuditFinding>>> =
            (0..total).map(|_| Mutex::new(None)).collect();
        let work_len = self.work_items.len();
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(8)
            .min(work_len.max(1));

        let run_work_item = |item: &PlannedWorkItem| match item {
            PlannedWorkItem::Stage1(idx) => {
                let entry = &self.suite.named_assertions()[*idx];
                let finding = self.suite.evaluate_stage1_cached(
                    entry,
                    snapshot,
                    dataplane,
                    query_index,
                    shared_tables,
                );
                if let Ok(mut guard) = slots[*idx].lock() {
                    *guard = Some(finding);
                }
            }
            PlannedWorkItem::StandaloneSymbolic(idx) => {
                let entry = &self.suite.named_assertions()[*idx];
                if matches!(
                    entry.assertion,
                    NetworkAssertion::BidirectionalReachability { .. }
                        | NetworkAssertion::WaypointRequired { .. }
                        | NetworkAssertion::NoConnectivityRegression { .. }
                ) {
                    bdd_buckets.fetch_add(1, Ordering::Relaxed);
                }
                let finding = self.suite.evaluate_standalone_symbolic(
                    entry,
                    snapshot,
                    dataplane,
                    query_index,
                    shared_seed.as_deref(),
                );
                if let Ok(mut guard) = slots[*idx].lock() {
                    *guard = Some(finding);
                }
            }
            PlannedWorkItem::StandardReachabilityBucket {
                starts,
                max_hops,
                member_indices,
            } => {
                let (used_factored, results) = evaluate_standard_reachability_bucket(
                    self.suite,
                    starts,
                    *max_hops,
                    member_indices,
                    snapshot,
                    dataplane,
                    query_index,
                    shared_seed.as_deref(),
                );
                if used_factored {
                    factored_buckets.fetch_add(1, Ordering::Relaxed);
                } else {
                    bdd_buckets.fetch_add(1, Ordering::Relaxed);
                }
                for (orig_idx, finding) in results {
                    if let Ok(mut guard) = slots[orig_idx].lock() {
                        *guard = Some(finding);
                    }
                }
            }
        };

        if workers <= 1 {
            for item in &self.work_items {
                run_work_item(item);
            }
        } else {
            let next_work = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            let wi = next_work.fetch_add(1, Ordering::Relaxed);
                            if wi >= work_len {
                                break;
                            }
                            run_work_item(&self.work_items[wi]);
                        }
                    });
                }
            });
        }

        let findings: Vec<AuditFinding> = slots
            .into_iter()
            .filter_map(|slot| slot.into_inner().ok().flatten())
            .collect();

        let metrics = AssertionBatchMetrics {
            shared_table_hits: shared_tables.hits(),
            shared_table_computes: shared_tables.computes(),
            reachability_buckets: self.reachability_buckets,
            factored_buckets: factored_buckets.load(Ordering::Relaxed),
            bdd_buckets: bdd_buckets.load(Ordering::Relaxed),
            total_assertions: total,
            peak_batch_devices: snapshot.devices().len(),
            cone_batches_executed: 1,
        };

        (AuditReport::from_findings_pub(findings), metrics)
    }

    /// Executes the plan differentially across `reference_dp` and `candidate_dp` using scoped
    /// worker threads and writing into `original_idx` slots for deterministic ordering.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute_differential(
        &self,
        reference_dp: &Dataplane,
        candidate_dp: &Dataplane,
        query_index: &SnapshotQueryIndex,
        shared_tables: &SharedTableCache,
    ) -> (AuditReport, AssertionBatchMetrics) {
        let cand_snap = candidate_dp.snapshot();
        let total = self.suite.len();
        if total == 0 {
            return (
                AuditReport::from_findings_pub(Vec::new()),
                AssertionBatchMetrics {
                    peak_batch_devices: cand_snap.devices().len(),
                    cone_batches_executed: 1,
                    ..AssertionBatchMetrics::default()
                },
            );
        }

        let max_bdd_nodes = self.suite.effective_max_bdd_nodes_pub();
        let shared_seed: Option<Arc<SymbolicBddSeed>> = if self.reachability_buckets > 0 {
            candidate_dp.symbolic_bdd_seed(max_bdd_nodes).ok()
        } else {
            None
        };

        let factored_buckets = AtomicUsize::new(0);
        let bdd_buckets = AtomicUsize::new(0);
        let slots: Vec<Mutex<Option<AuditFinding>>> =
            (0..total).map(|_| Mutex::new(None)).collect();
        let work_len = self.work_items.len();
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(8)
            .min(work_len.max(1));

        let run_work_item = |item: &PlannedWorkItem| match item {
            PlannedWorkItem::Stage1(idx) => {
                let entry = &self.suite.named_assertions()[*idx];
                let finding = self.suite.evaluate_stage1_cached(
                    entry,
                    cand_snap,
                    candidate_dp,
                    query_index,
                    shared_tables,
                );
                if let Ok(mut guard) = slots[*idx].lock() {
                    *guard = Some(finding);
                }
            }
            PlannedWorkItem::StandaloneSymbolic(idx) => {
                let entry = &self.suite.named_assertions()[*idx];
                bdd_buckets.fetch_add(1, Ordering::Relaxed);
                let finding = match &entry.assertion {
                    NetworkAssertion::NoConnectivityRegression { protected_flows } => {
                        self.suite.eval_no_regression_indexed(
                            entry,
                            protected_flows,
                            reference_dp,
                            candidate_dp,
                            query_index,
                        )
                    }
                    NetworkAssertion::NoNewExposure { protected_flows } => {
                        self.suite.eval_no_new_exposure_indexed(
                            entry,
                            protected_flows,
                            reference_dp,
                            candidate_dp,
                            query_index,
                        )
                    }
                    NetworkAssertion::RouteStability {
                        nodes,
                        vrfs,
                        max_changes,
                    } => self.suite.eval_route_stability_indexed(
                        entry,
                        (nodes, vrfs, *max_changes),
                        reference_dp,
                        candidate_dp,
                        query_index,
                    ),
                    _ => self.suite.evaluate_standalone_symbolic(
                        entry,
                        cand_snap,
                        candidate_dp,
                        query_index,
                        shared_seed.as_deref(),
                    ),
                };
                if let Ok(mut guard) = slots[*idx].lock() {
                    *guard = Some(finding);
                }
            }
            PlannedWorkItem::StandardReachabilityBucket {
                starts,
                max_hops,
                member_indices,
            } => {
                let (used_factored, results) = evaluate_standard_reachability_bucket(
                    self.suite,
                    starts,
                    *max_hops,
                    member_indices,
                    cand_snap,
                    candidate_dp,
                    query_index,
                    shared_seed.as_deref(),
                );
                if used_factored {
                    factored_buckets.fetch_add(1, Ordering::Relaxed);
                } else {
                    bdd_buckets.fetch_add(1, Ordering::Relaxed);
                }
                for (orig_idx, finding) in results {
                    if let Ok(mut guard) = slots[orig_idx].lock() {
                        *guard = Some(finding);
                    }
                }
            }
        };

        if workers <= 1 {
            for item in &self.work_items {
                run_work_item(item);
            }
        } else {
            let next_work = AtomicUsize::new(0);
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            let wi = next_work.fetch_add(1, Ordering::Relaxed);
                            if wi >= work_len {
                                break;
                            }
                            run_work_item(&self.work_items[wi]);
                        }
                    });
                }
            });
        }

        let findings: Vec<AuditFinding> = slots
            .into_iter()
            .filter_map(|slot| slot.into_inner().ok().flatten())
            .collect();

        let metrics = AssertionBatchMetrics {
            shared_table_hits: shared_tables.hits(),
            shared_table_computes: shared_tables.computes(),
            reachability_buckets: self.reachability_buckets,
            factored_buckets: factored_buckets.load(Ordering::Relaxed),
            bdd_buckets: bdd_buckets.load(Ordering::Relaxed),
            total_assertions: total,
            peak_batch_devices: cand_snap.devices().len(),
            cone_batches_executed: 1,
        };

        (AuditReport::from_findings_pub(findings), metrics)
    }
}

/// Evaluates a coalesced bucket of standard reachability assertions (`NetworkCanReach`,
/// `NetworkCannotReach`, `MultipathConsistency`) sharing `(starts, max_hops)` in a **single**
/// graph propagation pass.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_standard_reachability_bucket(
    suite: &NetworkAuditSuite,
    starts: &[StartLocation],
    max_hops: usize,
    member_indices: &[usize],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
    shared_seed: Option<&SymbolicBddSeed>,
) -> (bool, Vec<(usize, AuditFinding)>) {
    // Fast Path (Layer 2 FactoredReachabilityEngine): when eligible and bucket is a single
    // FDD-encodable IPv4/IPv6 assertion (NetworkCannotReach or existential NetworkCanReach).
    if member_indices.len() == 1
        && FactoredReachabilityEngine::is_eligible(dataplane)
        && let Some(finding) = try_eval_single_factored(
            suite,
            starts,
            max_hops,
            member_indices[0],
            snapshot,
            dataplane,
            query_index,
        )
    {
        return (true, vec![(member_indices[0], finding)]);
    }

    let max_bdd_nodes = suite.effective_max_bdd_nodes_pub();
    let mut arena = match shared_seed {
        Some(seed) => BddArena::with_seed_and_max_nodes(Arc::clone(seed.bdd_seed()), max_bdd_nodes),
        None => BddArena::with_max_nodes(max_bdd_nodes),
    };

    // Compile per-member query BDDs and compute their union envelope BDD.
    let mut prepared: Vec<(usize, Option<BddId>, Option<AuditFinding>)> =
        Vec::with_capacity(member_indices.len());
    let mut envelope_bdd = BddId::FALSE;

    for &orig_idx in member_indices {
        let entry = &suite.named_assertions()[orig_idx];
        let (src, dst, headers) = match &entry.assertion {
            NetworkAssertion::NetworkCanReach {
                src, dst, headers, ..
            }
            | NetworkAssertion::NetworkCannotReach { src, dst, headers }
            | NetworkAssertion::MultipathConsistency { src, dst, headers } => {
                (src, dst, headers.as_ref())
            }
            _ => continue,
        };
        let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
        if dst_prefixes.is_empty() {
            let raw = AuditFinding::fail_pub(
                &entry.name,
                format!("destination selector '{dst}' resolved to 0 IP prefixes in snapshot"),
            );
            let enriched = suite.finalize_finding_indexed(
                entry,
                raw,
                snapshot,
                dataplane,
                query_index,
                Some((starts, dst)),
            );
            prepared.push((orig_idx, None, Some(enriched)));
            continue;
        }
        match crate::audit::build_query_bdd_pub(
            &mut arena,
            headers,
            &src.resolve_src_prefixes(),
            &dst_prefixes,
        ) {
            Ok(qbdd) => {
                if !qbdd.is_false() {
                    match arena.or(envelope_bdd, qbdd) {
                        Ok(u) => envelope_bdd = u,
                        Err(err) => {
                            let raw = AuditFinding::fail_pub(
                                &entry.name,
                                format!("evaluation error: {err}"),
                            );
                            let enriched = suite.finalize_finding_indexed(
                                entry,
                                raw,
                                snapshot,
                                dataplane,
                                query_index,
                                Some((starts, dst)),
                            );
                            prepared.push((orig_idx, None, Some(enriched)));
                            continue;
                        }
                    }
                }
                prepared.push((orig_idx, Some(qbdd), None));
            }
            Err(err) => {
                let raw = AuditFinding::fail_pub(&entry.name, format!("evaluation error: {err}"));
                let enriched = suite.finalize_finding_indexed(
                    entry,
                    raw,
                    snapshot,
                    dataplane,
                    query_index,
                    Some((starts, dst)),
                );
                prepared.push((orig_idx, None, Some(enriched)));
            }
        }
    }

    // Run ONE symbolic propagation over the unioned `envelope_bdd` for all members in this bucket!
    let mut sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
    if let Some(seed) = shared_seed {
        sym_engine = sym_engine.with_bdd_seed(seed);
    }
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

    let bucket_results: Result<Vec<ReachabilityResult>, BddLimitError> = if envelope_bdd.is_false()
    {
        Ok(Vec::new())
    } else {
        sym_engine.reachability_many(&mut arena, starts, envelope_bdd)
    };

    let mut out = Vec::with_capacity(prepared.len());
    for (orig_idx, qbdd_opt, early_finding) in prepared {
        if let Some(f) = early_finding {
            out.push((orig_idx, f));
            continue;
        }
        let entry = &suite.named_assertions()[orig_idx];
        let qbdd = qbdd_opt.unwrap_or(BddId::FALSE);
        let finding = match &bucket_results {
            Err(err) => AuditFinding::fail_pub(&entry.name, format!("evaluation error: {err}")),
            Ok(results) => slice_member_from_bucket(
                entry,
                starts,
                qbdd,
                results,
                &mut arena,
                &trace_engine,
                snapshot,
                query_index,
                max_hops,
            ),
        };
        let dst_sel = match &entry.assertion {
            NetworkAssertion::NetworkCanReach { dst, .. }
            | NetworkAssertion::NetworkCannotReach { dst, .. }
            | NetworkAssertion::MultipathConsistency { dst, .. } => Some((starts, dst)),
            _ => None,
        };
        let enriched = suite.finalize_finding_indexed(
            entry,
            finding,
            snapshot,
            dataplane,
            query_index,
            dst_sel,
        );
        out.push((orig_idx, enriched));
    }

    (false, out)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn try_eval_single_factored(
    suite: &NetworkAuditSuite,
    starts: &[StartLocation],
    max_hops: usize,
    orig_idx: usize,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
) -> Option<AuditFinding> {
    let entry = &suite.named_assertions()[orig_idx];
    let (src, dst, headers, is_cannot_reach) = match &entry.assertion {
        NetworkAssertion::NetworkCanReach {
            src,
            dst,
            headers,
            require_all_headers: false,
        } => (src, dst, headers.as_ref(), false),
        NetworkAssertion::NetworkCannotReach { src, dst, headers } => {
            (src, dst, headers.as_ref(), true)
        }
        _ => return None,
    };

    let dst_prefixes = dst.resolve_dst_prefixes(snapshot);
    if dst_prefixes.is_empty() {
        return None;
    }
    let src_prefixes = src.resolve_src_prefixes();

    // Only use factored single-family path when prefixes are unambiguously IPv4 or IPv6.
    let all_v4 = dst_prefixes.iter().all(|p| matches!(p, HsIpPrefix::V4(_)))
        && src_prefixes.iter().all(|p| matches!(p, HsIpPrefix::V4(_)));
    let all_v6 = dst_prefixes.iter().all(|p| matches!(p, HsIpPrefix::V6(_)))
        && src_prefixes.iter().all(|p| matches!(p, HsIpPrefix::V6(_)));
    if !all_v4 && !all_v6 {
        return None;
    }

    let mut combined = headers.cloned().unwrap_or_default();
    if !src_prefixes.is_empty() {
        if !combined.src_prefixes.is_empty() {
            return None;
        }
        combined.src_prefixes.extend(src_prefixes.iter().copied());
    }
    if !combined.dst_prefixes.is_empty() {
        return None;
    }
    combined.dst_prefixes.extend(dst_prefixes.iter().copied());

    let mut fdd_arena = FddArena::new();
    let header_fdd = if all_v4 {
        combined.encode_ipv4_fdd(&mut fdd_arena)?
    } else {
        combined.encode_ipv6_fdd(&mut fdd_arena)?
    };
    if header_fdd.is_false() {
        return None;
    }

    let factored = FactoredReachabilityEngine::new(dataplane).with_max_hops(max_hops);
    let results = if all_v4 {
        factored.reachability_many(starts, &fdd_arena, header_fdd)
    } else {
        factored.reachability_many_v6(starts, &fdd_arena, header_fdd)
    };
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

    let raw = if is_cannot_reach {
        let mut sample_traces = Vec::new();
        for (start, res) in starts.iter().zip(results.iter()) {
            for &disp in &SUCCESS_DISPOSITIONS {
                if let Some(witness) = res.witness_with_meta_for(disp) {
                    let trace = trace_engine
                        .trace_witness(start, witness)
                        .into_iter()
                        .find(|t| t.disposition.is_successful());
                    let disp_str = trace
                        .as_ref()
                        .map_or("reachable", |t| disposition_name(t.disposition));
                    let f = AuditFinding::fail_with_witness_pub(
                        &entry.name,
                        format!(
                            "isolation violated: traffic from '{}' ({src}) reached '{dst}' with disposition '{disp_str}'",
                            format_start_location(start)
                        ),
                        Some(witness.flow),
                        trace,
                    );
                    return Some(suite.finalize_finding_indexed(
                        entry,
                        f,
                        snapshot,
                        dataplane,
                        query_index,
                        Some((starts, dst)),
                    ));
                }
            }
            if let Some(w) = res.witnesses_with_meta().into_values().next() {
                sample_traces.extend(trace_engine.trace_witness(start, w));
            }
        }
        let dst_starts = query_index.resolve_start_locations(snapshot, dst);
        let cone = query_index.forwarding_cone_devices(starts, &dst_starts, max_hops);
        let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
        let trace_verdict = if sample_traces.is_empty() {
            EpistemicVerdict::Proven
        } else {
            UnknownsLedger::for_traces(snapshot, &sample_traces).verdict
        };
        AuditFinding::pass_pub(
            &entry.name,
            format!(
                "no packets from '{src}' can reach '{dst}' across {} start location(s)",
                starts.len()
            ),
        )
        .with_epistemic_verdict_pub(cone_verdict.max(trace_verdict))
    } else {
        let mut sample_failure: Option<(
            StartLocation,
            FlowWitness,
            Option<hier_config_dataplane::Trace>,
        )> = None;
        for (start, res) in starts.iter().zip(results.iter()) {
            for &disp in &SUCCESS_DISPOSITIONS {
                if let Some(witness) = res.witness_with_meta_for(disp) {
                    let trace = trace_engine
                        .trace_witness(start, witness)
                        .into_iter()
                        .find(|t| t.disposition.is_successful());
                    let disp_str = trace
                        .as_ref()
                        .map_or("reachable", |t| disposition_name(t.disposition));
                    let f = AuditFinding::pass_with_witness_pub(
                        &entry.name,
                        format!(
                            "'{src}' can reach '{dst}' from '{}' ({disp_str})",
                            format_start_location(start)
                        ),
                        Some(witness.flow),
                        trace,
                    );
                    return Some(suite.finalize_finding_indexed(
                        entry,
                        f,
                        snapshot,
                        dataplane,
                        query_index,
                        Some((starts, dst)),
                    ));
                }
            }
            if sample_failure.is_none()
                && let Some(w) = res.witnesses_with_meta().into_values().next()
            {
                let tr = trace_engine.trace_witness(start, w).into_iter().next();
                sample_failure = Some((start.clone(), w, tr));
            }
        }
        if let Some((start, witness, trace)) = sample_failure {
            let disp = trace
                .as_ref()
                .map_or("unreachable", |t| disposition_name(t.disposition));
            AuditFinding::fail_with_witness_pub(
                &entry.name,
                format!(
                    "'{src}' cannot reach '{dst}' (e.g. from '{}' -> '{disp}')",
                    format_start_location(&start)
                ),
                Some(witness.flow),
                trace,
            )
        } else {
            AuditFinding::fail_pub(&entry.name, format!("'{src}' cannot reach '{dst}'"))
        }
    };

    Some(suite.finalize_finding_indexed(
        entry,
        raw,
        snapshot,
        dataplane,
        query_index,
        Some((starts, dst)),
    ))
}

/// Slices a single assertion's exact outcome out of the bucket's shared `ReachabilityResult`s
/// via `arena.and(res.bdd_for(d), query_bdd)` and replays concrete witnesses with `sat_witness`.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn slice_member_from_bucket(
    entry: &crate::audit::NamedAssertion,
    starts: &[StartLocation],
    query_bdd: BddId,
    bucket_results: &[ReachabilityResult],
    arena: &mut BddArena,
    trace_engine: &TracerouteEngine<'_>,
    snapshot: &NetworkSnapshot,
    query_index: &SnapshotQueryIndex,
    max_hops: usize,
) -> AuditFinding {
    let name = entry.name.as_str();
    match &entry.assertion {
        NetworkAssertion::NetworkCanReach {
            src,
            dst,
            require_all_headers,
            ..
        } => {
            if query_bdd.is_false() {
                return AuditFinding::fail_pub(
                    name,
                    format!("header constraints for '{src}' -> '{dst}' are unsatisfiable"),
                );
            }
            if *require_all_headers {
                let mut proof: Option<(FlowWitness, Option<hier_config_dataplane::Trace>)> = None;
                for (start, res) in starts.iter().zip(bucket_results.iter()) {
                    let success_bdd =
                        match sliced_union_for(arena, res, &SUCCESS_DISPOSITIONS, query_bdd) {
                            Ok(b) => b,
                            Err(e) => {
                                return AuditFinding::fail_pub(
                                    name,
                                    format!("evaluation error: {e}"),
                                );
                            }
                        };
                    let non_success_bdd = match sliced_union_for(
                        arena,
                        res,
                        &crate::audit::FAILURE_DISPOSITIONS_PUB,
                        query_bdd,
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                        }
                    };
                    let uncovered_bdd = match arena.diff(query_bdd, success_bdd) {
                        Ok(b) => b,
                        Err(e) => {
                            return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                        }
                    };
                    let failed_bdd = match arena.or(non_success_bdd, uncovered_bdd) {
                        Ok(b) => b,
                        Err(e) => {
                            return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                        }
                    };
                    if !failed_bdd.is_false() {
                        let witness = HeaderSpace::sat_witness(arena, failed_bdd);
                        let trace = witness.and_then(|w| {
                            let traces = trace_engine.trace_witness(start, w);
                            traces
                                .iter()
                                .find(|t| !t.disposition.is_successful())
                                .or_else(|| traces.first())
                                .cloned()
                        });
                        let disp = trace
                            .as_ref()
                            .map_or("unreachable", |t| disposition_name(t.disposition));
                        return AuditFinding::fail_with_witness_pub(
                            name,
                            format!(
                                "not all headers from '{}' ({src}) reach '{dst}' (counterexample disposition: '{disp}')",
                                format_start_location(start)
                            ),
                            witness.map(|w| w.flow),
                            trace,
                        );
                    }
                    if proof.is_none()
                        && let Some(w) = HeaderSpace::sat_witness(arena, success_bdd)
                    {
                        let trace = trace_engine
                            .trace_witness(start, w)
                            .into_iter()
                            .find(|t| t.disposition.is_successful());
                        proof = Some((w, trace));
                    }
                }
                let (flow, trace) = proof.map_or((None, None), |(w, t)| (Some(w.flow), t));
                AuditFinding::pass_with_witness_pub(
                    name,
                    format!(
                        "all matching headers from '{src}' reach '{dst}' across {} start location(s)",
                        starts.len()
                    ),
                    flow,
                    trace,
                )
            } else {
                let mut sample_failure: Option<(
                    StartLocation,
                    FlowWitness,
                    Option<hier_config_dataplane::Trace>,
                )> = None;
                for (start, res) in starts.iter().zip(bucket_results.iter()) {
                    let success_bdd =
                        match sliced_union_for(arena, res, &SUCCESS_DISPOSITIONS, query_bdd) {
                            Ok(b) => b,
                            Err(e) => {
                                return AuditFinding::fail_pub(
                                    name,
                                    format!("evaluation error: {e}"),
                                );
                            }
                        };
                    if !success_bdd.is_false() {
                        let witness = HeaderSpace::sat_witness(arena, success_bdd);
                        let trace = witness.and_then(|w| {
                            trace_engine
                                .trace_witness(start, w)
                                .into_iter()
                                .find(|t| t.disposition.is_successful())
                        });
                        let disp = trace
                            .as_ref()
                            .map_or("reachable", |t| disposition_name(t.disposition));
                        return AuditFinding::pass_with_witness_pub(
                            name,
                            format!(
                                "'{src}' can reach '{dst}' from '{}' ({disp})",
                                format_start_location(start)
                            ),
                            witness.map(|w| w.flow),
                            trace,
                        );
                    }
                    if sample_failure.is_none()
                        && let Some(w) = HeaderSpace::sat_witness(arena, query_bdd)
                    {
                        let trace = trace_engine.trace_witness(start, w).into_iter().next();
                        sample_failure = Some((start.clone(), w, trace));
                    }
                }
                if let Some((start, witness, trace)) = sample_failure {
                    let disp = trace
                        .as_ref()
                        .map_or("unreachable", |t| disposition_name(t.disposition));
                    AuditFinding::fail_with_witness_pub(
                        name,
                        format!(
                            "'{src}' cannot reach '{dst}' (e.g. from '{}' -> '{disp}')",
                            format_start_location(&start)
                        ),
                        Some(witness.flow),
                        trace,
                    )
                } else {
                    AuditFinding::fail_pub(name, format!("'{src}' cannot reach '{dst}'"))
                }
            }
        }
        NetworkAssertion::NetworkCannotReach { src, dst, .. } => {
            if query_bdd.is_false() {
                return AuditFinding::pass_pub(
                    name,
                    format!("header space from '{src}' to '{dst}' is empty (0 reachable packets)"),
                );
            }
            let sample_witness = HeaderSpace::sat_witness(arena, query_bdd);
            let mut sample_traces = Vec::new();
            for (start, res) in starts.iter().zip(bucket_results.iter()) {
                let forbidden = match sliced_union_for(arena, res, &SUCCESS_DISPOSITIONS, query_bdd)
                {
                    Ok(b) => b,
                    Err(e) => {
                        return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                    }
                };
                if !forbidden.is_false() {
                    let witness = HeaderSpace::sat_witness(arena, forbidden);
                    let trace = witness.and_then(|w| {
                        trace_engine
                            .trace_witness(start, w)
                            .into_iter()
                            .find(|t| t.disposition.is_successful())
                    });
                    let disp = trace
                        .as_ref()
                        .map_or("reachable", |t| disposition_name(t.disposition));
                    return AuditFinding::fail_with_witness_pub(
                        name,
                        format!(
                            "isolation violated: traffic from '{}' ({src}) reached '{dst}' with disposition '{disp}'",
                            format_start_location(start)
                        ),
                        witness.map(|w| w.flow),
                        trace,
                    );
                }
                if let Some(w) = sample_witness {
                    sample_traces.extend(trace_engine.trace_witness(start, w));
                }
            }
            let dst_starts = query_index.resolve_start_locations(snapshot, dst);
            let cone = query_index.forwarding_cone_devices(starts, &dst_starts, max_hops);
            let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
            let trace_verdict = if sample_traces.is_empty() {
                EpistemicVerdict::Proven
            } else {
                UnknownsLedger::for_traces(snapshot, &sample_traces).verdict
            };
            AuditFinding::pass_pub(
                name,
                format!(
                    "no packets from '{src}' can reach '{dst}' across {} start location(s)",
                    starts.len()
                ),
            )
            .with_epistemic_verdict_pub(cone_verdict.max(trace_verdict))
        }
        NetworkAssertion::MultipathConsistency { src, dst, .. } => {
            if query_bdd.is_false() {
                return AuditFinding::pass_pub(
                    name,
                    format!("header space from '{src}' to '{dst}' is empty"),
                );
            }
            let sample_witness = HeaderSpace::sat_witness(arena, query_bdd);
            let mut sample_traces = Vec::new();
            for (start, res) in starts.iter().zip(bucket_results.iter()) {
                let success_bdd =
                    match sliced_union_for(arena, res, &SUCCESS_DISPOSITIONS, query_bdd) {
                        Ok(b) => b,
                        Err(e) => {
                            return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                        }
                    };
                let failure_bdd = match sliced_union_for(
                    arena,
                    res,
                    &crate::audit::FAILURE_DISPOSITIONS_PUB,
                    query_bdd,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                    }
                };
                let inconsistent = match arena.and(success_bdd, failure_bdd) {
                    Ok(b) => b,
                    Err(e) => {
                        return AuditFinding::fail_pub(name, format!("evaluation error: {e}"));
                    }
                };
                if !inconsistent.is_false() {
                    let witness = HeaderSpace::sat_witness(arena, inconsistent);
                    let traces = witness.map_or_default(|w| trace_engine.trace_witness(start, w));
                    let disps: Vec<&str> = traces
                        .iter()
                        .map(|t| disposition_name(t.disposition))
                        .collect();
                    let verdict = if traces.is_empty() {
                        query_index
                            .verdict_for_devices(start_nodes(starts).iter().map(String::as_str))
                    } else {
                        UnknownsLedger::for_traces(snapshot, &traces).verdict
                    };
                    let failing_trace = traces.into_iter().find(|t| !t.disposition.is_successful());
                    return AuditFinding::fail_with_witness_pub(
                        name,
                        format!(
                            "ECMP multipath inconsistency from '{}' ({src}) to '{dst}': branches produced [{}]",
                            format_start_location(start),
                            disps.join(", ")
                        ),
                        witness.map(|w| w.flow),
                        failing_trace,
                    )
                    .with_epistemic_verdict_pub(verdict);
                }
                if let Some(w) = sample_witness {
                    sample_traces.extend(trace_engine.trace_witness(start, w));
                }
            }
            let dst_starts = query_index.resolve_start_locations(snapshot, dst);
            let cone = query_index.forwarding_cone_devices(starts, &dst_starts, max_hops);
            let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
            let trace_verdict = if sample_traces.is_empty() {
                EpistemicVerdict::Proven
            } else {
                UnknownsLedger::for_traces(snapshot, &sample_traces).verdict
            };
            AuditFinding::pass_pub(
                name,
                format!(
                    "all ECMP paths from '{src}' to '{dst}' agree on disposition across {} start location(s)",
                    starts.len()
                ),
            )
            .with_epistemic_verdict_pub(cone_verdict.max(trace_verdict))
        }
        _ => AuditFinding::fail_pub(name, "internal error: non-standard assertion in bucket"),
    }
}

fn sliced_union_for(
    arena: &mut BddArena,
    res: &ReachabilityResult,
    dispositions: &[FlowDisposition],
    query_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    let raw = res.union_for(arena, dispositions)?;
    arena.and(raw, query_bdd)
}

/// Evaluates `BgpAdjacency` against the pre-indexed [`SharedTableCache::bgp_compat`] table in `O(1)`.
pub(crate) fn eval_bgp_adjacency_cached(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_as_pair: Option<(u32, u32)>,
    dataplane: &Dataplane,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let indexed = shared_tables.bgp_compat(dataplane);
    let mut matched_as_pairs = Vec::new();
    let mut diagnostics = Vec::new();

    for &row_idx in indexed.row_indices_for_pair(device_a, device_b) {
        let Some(row) = indexed.table.slice_iter(row_idx, 1).next() else {
            continue;
        };
        let node = row.get("node").and_then(AnswerValue::as_str);
        let remote = row.get("remote_node").and_then(AnswerValue::as_str);
        let forward = if node == Some(device_a) && remote == Some(device_b) {
            true
        } else if node == Some(device_b) && remote == Some(device_a) {
            false
        } else {
            continue;
        };
        let status = row_str(&row, "status");
        if status == crate::routing_sessions::BgpSessionStatus::UniqueMatch.as_str() {
            let l_as = row
                .get("local_as")
                .and_then(AnswerValue::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let r_as = row
                .get("remote_as")
                .and_then(AnswerValue::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            if let (Some(l_as), Some(r_as)) = (l_as, r_as) {
                matched_as_pairs.push(if forward { (l_as, r_as) } else { (r_as, l_as) });
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(&row, "reason")));
        }
    }

    if let Some(&(a, b)) = matched_as_pairs.first() {
        return match expected_as_pair {
            Some((ea, eb)) if matched_as_pairs.contains(&(ea, eb)) => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible BGP adjacency between '{device_a}' (AS {ea}) and '{device_b}' (AS {eb})"
                ),
            ),
            Some((ea, eb)) => AuditFinding::fail_pub(
                name,
                format!(
                    "BGP adjacency between '{device_a}' and '{device_b}' has AS pair ({a}, {b}), expected ({ea}, {eb})"
                ),
            ),
            None => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible BGP adjacency between '{device_a}' (AS {a}) and '{device_b}' (AS {b})"
                ),
            ),
        };
    }

    if diagnostics.is_empty() {
        AuditFinding::fail_pub(
            name,
            format!("no BGP session configured between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail_pub(
            name,
            format!(
                "BGP session between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

/// Evaluates `OspfAdjacency` against the pre-indexed [`SharedTableCache::ospf_compat`] table in `O(1)`.
pub(crate) fn eval_ospf_adjacency_cached(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_area: Option<u32>,
    dataplane: &Dataplane,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let indexed = shared_tables.ospf_compat(dataplane);
    let mut matched_areas = Vec::new();
    let mut diagnostics = Vec::new();

    for &row_idx in indexed.row_indices_for_pair(device_a, device_b) {
        let Some(row) = indexed.table.slice_iter(row_idx, 1).next() else {
            continue;
        };
        let status = row_str(&row, "status");
        if status == crate::routing_sessions::OspfSessionStatus::UniqueMatch.as_str() {
            if let Some(a) = row
                .get("area")
                .and_then(AnswerValue::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            {
                matched_areas.push(a);
            }
        } else {
            diagnostics.push(format!("{status} ({})", row_str(&row, "reason")));
        }
    }

    if let Some(&act) = matched_areas.first() {
        return match expected_area {
            Some(exp) if matched_areas.contains(&exp) => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {exp}"
                ),
            ),
            Some(exp) => AuditFinding::fail_pub(
                name,
                format!(
                    "OSPF adjacency between '{device_a}' and '{device_b}' is in area {act}, expected area {exp}"
                ),
            ),
            None => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible OSPF adjacency between '{device_a}' and '{device_b}' in area {act}"
                ),
            ),
        };
    }

    if diagnostics.is_empty() {
        AuditFinding::fail_pub(
            name,
            format!("no OSPF adjacency found between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail_pub(
            name,
            format!(
                "OSPF adjacency between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

/// Evaluates `IsisAdjacency` against pre-indexed [`SharedTableCache::isis_edges`] and
/// [`SharedTableCache::isis_compat`] tables in `O(1)`.
pub(crate) fn eval_isis_adjacency_cached(
    name: &str,
    device_a: &str,
    device_b: &str,
    expected_level: Option<hier_config_ir::IsisLevel>,
    dataplane: &Dataplane,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let edges = shared_tables.isis_edges(dataplane);
    let mut matched_levels: Vec<String> = Vec::new();
    for &row_idx in edges.row_indices_for_pair(device_a, device_b) {
        if let Some(row) = edges.table.slice_iter(row_idx, 1).next()
            && let Some(lvl) = row.get("level").and_then(AnswerValue::as_str)
        {
            matched_levels.push(lvl.to_string());
        }
    }

    if let Some(act) = matched_levels.first() {
        return match expected_level.map(hier_config_ir::IsisLevel::as_str) {
            Some(exp) if matched_levels.iter().any(|l| l == exp) => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{exp}'"
                ),
            ),
            Some(exp) => AuditFinding::fail_pub(
                name,
                format!(
                    "IS-IS adjacency between '{device_a}' and '{device_b}' is at level '{act}', expected level '{exp}'"
                ),
            ),
            None => AuditFinding::pass_pub(
                name,
                format!(
                    "compatible IS-IS adjacency between '{device_a}' and '{device_b}' at level '{act}'"
                ),
            ),
        };
    }

    let compat = shared_tables.isis_compat(dataplane);
    let mut diagnostics = Vec::new();
    for &row_idx in compat.row_indices_for_pair(device_a, device_b) {
        if let Some(row) = compat.table.slice_iter(row_idx, 1).next() {
            let status = row_str(&row, "status");
            if status != crate::isis::IsisSessionStatus::UniqueMatch.as_str() {
                diagnostics.push(format!("{status} ({})", row_str(&row, "reason")));
            }
        }
    }

    if diagnostics.is_empty() {
        AuditFinding::fail_pub(
            name,
            format!("no IS-IS adjacency found between '{device_a}' and '{device_b}'"),
        )
    } else {
        AuditFinding::fail_pub(
            name,
            format!(
                "IS-IS adjacency between '{device_a}' and '{device_b}' is not compatible: {}",
                diagnostics.join("; ")
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::questions::HeaderConstraint;
    use crate::test_support::{add_v4_iface, cfg, ip_pfx, push_static_ip};
    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpProtocol, Ipv6Prefix, NeutralDeviceConfig,
        NeutralInterface, PortRange, TransparentBridgeChain,
    };
    use hier_config_symbolic::PortRange as HsPortRange;
    use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

    fn make_acl_line(
        seq: u32,
        action: AclAction,
        protocol: IpProtocol,
        dst_port: Option<u16>,
    ) -> AclLine {
        let mut line = AclLine::new(action);
        line.sequence = Some(seq);
        line.protocol = protocol;
        if let Some(p) = dst_port {
            line.dst_ports.push(PortRange::single(p));
        }
        line
    }

    fn make_three_hop_snapshot(add_critical_unknown_on_mid: bool) -> NetworkSnapshot {
        let mut r1 = cfg("r1");
        add_v4_iface(&mut r1, "Eth0", "10.0.12.1/30");
        add_v4_iface(&mut r1, "Eth1", "192.0.2.1/24");
        r1.interfaces
            .get_mut("Eth1")
            .unwrap()
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:1::1/64".parse::<Ipv6Prefix>().unwrap());
        push_static_ip(&mut r1, "198.51.100.0/24", "10.0.12.2");

        let mut mid = cfg("mid");
        add_v4_iface(&mut mid, "Eth0", "10.0.12.2/30");
        add_v4_iface(&mut mid, "Eth1", "10.0.23.1/30");
        // Block TCP/23 on mid ingress
        let acl = IpAccessList {
            name: "MID_IN".to_string(),
            lines: vec![
                make_acl_line(10, AclAction::Deny, IpProtocol::Tcp, Some(23)),
                make_acl_line(20, AclAction::Permit, IpProtocol::Any, None),
            ],
        };
        mid.security_mut()
            .ipv4_acls
            .insert("MID_IN".to_string(), acl);
        mid.interfaces
            .get_mut("Eth0")
            .unwrap()
            .security_mut()
            .ingress_ipv4_acl = Some("MID_IN".to_string());
        push_static_ip(&mut mid, "198.51.100.0/24", "10.0.23.2");
        push_static_ip(&mut mid, "192.0.2.0/24", "10.0.12.1");

        let mut r3 = cfg("r3");
        add_v4_iface(&mut r3, "Eth0", "10.0.23.2/30");
        add_v4_iface(&mut r3, "Eth1", "198.51.100.1/24");
        push_static_ip(&mut r3, "192.0.2.0/24", "10.0.23.1");

        let mut mid_dev = NeutralDeviceConfig::from_model(mid);
        if add_critical_unknown_on_mid {
            let root = mid_dev.residual.tree.root;
            let _ = mid_dev
                .residual
                .tree
                .add_child(root, "mpls ldp", false, false);
        }

        NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("mid", mid_dev)
            .with_device("r3", NeutralDeviceConfig::from_model(r3))
    }

    #[test]
    fn csr_prefix_trie_matches_selector_for_ipv4_and_ipv6_pass1_and_pass2() {
        let snap = make_three_hop_snapshot(false);
        let dp = Dataplane::from_snapshot(&snap);
        let idx = SnapshotQueryIndex::build(&snap, Some(&dp));

        for cidr in [
            "192.0.2.0/24",
            "192.0.2.42/32",
            "10.0.12.0/30",
            "198.51.100.0/24",
            "2001:db8:1::/64",
            "2001:db8:1::99/128",
            "203.0.113.0/24",
        ] {
            let sel = EndpointSelector::Network(ip_pfx(cidr));
            let expected = sel.resolve_start_locations(&snap);
            let actual = idx.resolve_start_locations(&snap, &sel);
            assert_eq!(actual, expected, "CSR trie mismatch for {cidr}");
        }
    }

    #[test]
    fn transitive_forwarding_cone_propagates_unverifiable_transit_router_to_isolation_verdict() {
        let snap = make_three_hop_snapshot(true);
        let dp = Dataplane::from_snapshot(&snap);

        // Verify r1 and r3 are clean while mid is Unverifiable
        let idx = SnapshotQueryIndex::build(&snap, Some(&dp));
        assert_eq!(idx.verdict_for_device("r1"), EpistemicVerdict::Proven);
        assert_eq!(idx.verdict_for_device("r3"), EpistemicVerdict::Proven);
        assert_eq!(
            idx.verdict_for_device("mid"),
            EpistemicVerdict::Unverifiable
        );

        // NetworkCannotReach on TCP/23 passes, but MUST NOT be stamped Proven because transit `mid` is Unverifiable!
        let suite = NetworkAuditSuite::new().assert_network_cannot_reach(
            "telnet_blocked",
            EndpointSelector::device("r1"),
            EndpointSelector::network(ip_pfx("198.51.100.0/24")),
            Some(
                HeaderConstraint::default()
                    .with_ip_protocol(6)
                    .with_dst_port(HsPortRange::single(23)),
            ),
        );
        let report = suite.evaluate(&snap, &dp);
        let finding = report.finding("telnet_blocked").expect("finding");
        assert!(finding.passed);
        assert_eq!(
            finding.epistemic_verdict,
            EpistemicVerdict::Unverifiable,
            "transitive transit router Unverifiable must propagate to isolation verdict"
        );
    }

    #[test]
    fn waypoint_required_catches_symbolic_bypass_even_when_inline_nfv_edge_exists() {
        // Diamond: r1 -> nfv-ips (bump-in-the-wire inline NFV) -> r3
        //      AND r1 -> bypass -> r3 (permitting only TCP/8080, bypassing nfv-ips!)
        let mut r1 = cfg("r1");
        add_v4_iface(&mut r1, "Eth0", "10.1.0.1/30");
        add_v4_iface(&mut r1, "Eth1", "10.2.0.1/30");
        add_v4_iface(&mut r1, "Eth2", "192.0.2.1/24");
        push_static_ip(&mut r1, "198.51.100.0/24", "10.1.0.2");
        push_static_ip(&mut r1, "198.51.100.0/24", "10.2.0.2");

        let mut nfv_cfg = cfg("nfv-ips");
        for iface in ["Eth1", "Eth2"] {
            nfv_cfg
                .interfaces
                .insert(iface.to_string(), NeutralInterface::new(iface));
        }
        nfv_cfg
            .switching_mut()
            .transparent_bridges
            .push(TransparentBridgeChain::new("ips-wire", "Eth1", "Eth2"));

        let mut bypass = cfg("bypass");
        add_v4_iface(&mut bypass, "Eth0", "10.2.0.2/30");
        add_v4_iface(&mut bypass, "Eth1", "10.3.0.1/30");
        let bacl = IpAccessList {
            name: "BYPASS_ONLY_8080".to_string(),
            lines: vec![
                make_acl_line(10, AclAction::Permit, IpProtocol::Tcp, Some(8080)),
                make_acl_line(20, AclAction::Deny, IpProtocol::Any, None),
            ],
        };
        bypass
            .security_mut()
            .ipv4_acls
            .insert("BYPASS_ONLY_8080".to_string(), bacl);
        bypass
            .interfaces
            .get_mut("Eth0")
            .unwrap()
            .security_mut()
            .ingress_ipv4_acl = Some("BYPASS_ONLY_8080".to_string());
        push_static_ip(&mut bypass, "198.51.100.0/24", "10.3.0.2");

        let mut r3 = cfg("r3");
        add_v4_iface(&mut r3, "Eth0", "10.1.0.2/30");
        add_v4_iface(&mut r3, "Eth1", "10.3.0.2/30");
        add_v4_iface(&mut r3, "Eth2", "198.51.100.1/24");

        let l1 = Layer1Topology::new()
            .with_bidirectional_edge(
                NodeInterface::new("r1", "Eth0"),
                NodeInterface::new("nfv-ips", "Eth1"),
            )
            .with_bidirectional_edge(
                NodeInterface::new("nfv-ips", "Eth2"),
                NodeInterface::new("r3", "Eth0"),
            )
            .with_bidirectional_edge(
                NodeInterface::new("r1", "Eth1"),
                NodeInterface::new("bypass", "Eth0"),
            )
            .with_bidirectional_edge(
                NodeInterface::new("bypass", "Eth1"),
                NodeInterface::new("r3", "Eth1"),
            );

        let snap = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("nfv-ips", NeutralDeviceConfig::from_model(nfv_cfg))
            .with_device("bypass", NeutralDeviceConfig::from_model(bypass))
            .with_device("r3", NeutralDeviceConfig::from_model(r3))
            .with_layer1(l1);
        let dp = Dataplane::from_snapshot(&snap);

        let suite = NetworkAuditSuite::new().assert_waypoint_required(
            "must_hit_nfv_ips",
            EndpointSelector::network(ip_pfx("192.0.2.0/24")),
            EndpointSelector::network(ip_pfx("198.51.100.0/24")),
            vec!["nfv-ips".to_string()],
            Some(HeaderConstraint::default().with_ip_protocol(6)),
        );
        let report = suite.evaluate(&snap, &dp);
        let finding = report.finding("must_hit_nfv_ips").expect("finding");
        assert!(
            !finding.passed,
            "symbolic bypass_engine must catch TCP/8080 bypass even when inline_nfv_chain exists: {finding}"
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn two_hundred_assertion_mixed_suite_matches_sequential_oracle_and_coalesces_buckets() {
        let snap = make_three_hop_snapshot(false);
        let dp = Dataplane::from_snapshot(&snap);

        let mut suite = NetworkAuditSuite::new();
        // 80 reachability assertions sharing the SAME start selector (r1) -> should coalesce into 1 bucket!
        for i in 0..40u16 {
            suite = suite.assert_network_can_reach(
                format!("can_reach_https_{i}"),
                EndpointSelector::device("r1"),
                EndpointSelector::network(ip_pfx("198.51.100.0/24")),
                Some(
                    HeaderConstraint::default()
                        .with_ip_protocol(6)
                        .with_dst_port(HsPortRange::single(443 + i)),
                ),
                true,
            );
            suite = suite.assert_network_cannot_reach(
                format!("cannot_reach_telnet_{i}"),
                EndpointSelector::device("r1"),
                EndpointSelector::network(ip_pfx("198.51.100.0/24")),
                Some(
                    HeaderConstraint::default()
                        .with_ip_protocol(6)
                        .with_dst_port(HsPortRange::single(23)),
                ),
            );
        }
        // 60 adjacency assertions -> should share 1 BGP / 1 OSPF / 1 IS-IS table computation!
        for i in 0..20 {
            suite = suite.assert_bgp_adjacency(format!("bgp_{i}"), "r1", "mid", None);
            suite = suite.assert_ospf_adjacency(format!("ospf_{i}"), "r1", "mid", None);
            suite = suite.assert_l3_adjacency(format!("l3_{i}"), "r1", "mid");
        }
        // 40 multipath + hygiene assertions
        for i in 0..20 {
            suite = suite.assert_multipath_consistency(
                format!("mp_{i}"),
                EndpointSelector::device("r1"),
                EndpointSelector::network(ip_pfx("198.51.100.0/24")),
                Some(
                    HeaderConstraint::default()
                        .with_ip_protocol(6)
                        .with_dst_port(HsPortRange::single(443)),
                ),
            );
            suite = suite.assert_zero_undefined_references(format!("undef_{i}"));
        }
        // 20 shadowed ACL assertions
        for i in 0..20 {
            suite = suite.assert_no_shadowed_acls(format!("shadow_{i}"));
        }
        assert_eq!(suite.len(), 200);

        let query_index = SnapshotQueryIndex::build(&snap, Some(&dp));
        let shared_tables = SharedTableCache::new();
        let (dag_report, metrics) =
            suite.evaluate_with_plan(&snap, &dp, &query_index, &shared_tables);
        let seq_report = suite.evaluate_sequential_reference(&snap, &dp);

        assert_eq!(dag_report.findings.len(), 200);
        assert_eq!(dag_report.passed_count, seq_report.passed_count);
        assert_eq!(dag_report.failed_count, seq_report.failed_count);
        assert_eq!(dag_report.epistemic_verdict, seq_report.epistemic_verdict);

        // Verify 100% deterministic ordering and outcome parity across all 200 assertions.
        for (a, b) in dag_report.findings.iter().zip(seq_report.findings.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.passed, b.passed, "mismatch on {}", a.name);
            assert_eq!(a.category, b.category);
            assert_eq!(a.severity, b.severity);
            assert_eq!(a.epistemic_verdict, b.epistemic_verdict);
        }

        // All 100 standard reachability assertions share 1 start selector ("r1") -> coalesced into 1 bucket!
        assert_eq!(
            metrics.reachability_buckets, 1,
            "100 same-start reachability assertions must coalesce into 1 propagation bucket"
        );
        // Stage 1 tables (BGP, OSPF, UndefinedReferences, FilterLineReachability) computed at most once each!
        assert!(
            metrics.shared_table_computes <= 4,
            "expected <= 4 unique Stage 1 computes, got {}",
            metrics.shared_table_computes
        );
        assert!(
            metrics.shared_table_hits >= 70,
            "expected high Stage 1 cache reuse, got {} hits",
            metrics.shared_table_hits
        );
    }

    #[test]
    fn evaluate_differential_is_parallel_and_deterministic() {
        let base_snap = make_three_hop_snapshot(false);
        let base_dp = Dataplane::from_snapshot(&base_snap);

        // Candidate drops TCP/443 on mid -> causes regression on protected flow.
        let mut cand_snap = make_three_hop_snapshot(false);
        if let Some(mid) = cand_snap.devices_mut().get_mut("mid") {
            let acl = mid
                .neutral
                .security_mut()
                .ipv4_acls
                .get_mut("MID_IN")
                .unwrap();
            Arc::make_mut(acl).lines.insert(
                0,
                make_acl_line(5, AclAction::Deny, IpProtocol::Tcp, Some(443)),
            );
        }
        let cand_dp = Dataplane::from_snapshot(&cand_snap);

        let suite = NetworkAuditSuite::new()
            .assert_no_connectivity_regression(
                "protect_https",
                vec![(
                    EndpointSelector::device("r1"),
                    EndpointSelector::network(ip_pfx("198.51.100.0/24")),
                    Some(
                        HeaderConstraint::default()
                            .with_ip_protocol(6)
                            .with_dst_port(HsPortRange::single(443)),
                    ),
                )],
            )
            .assert_network_cannot_reach(
                "telnet_still_blocked",
                EndpointSelector::device("r1"),
                EndpointSelector::network(ip_pfx("198.51.100.0/24")),
                Some(
                    HeaderConstraint::default()
                        .with_ip_protocol(6)
                        .with_dst_port(HsPortRange::single(23)),
                ),
            );

        let r1 = suite.evaluate_differential(&base_dp, &cand_dp);
        let r2 = suite.evaluate_differential(&base_dp, &cand_dp);
        assert_eq!(r1.to_json().unwrap(), r2.to_json().unwrap());
        assert!(!r1.finding("protect_https").unwrap().passed);
        assert!(r1.finding("telnet_still_blocked").unwrap().passed);
    }
}
