//! RFC 9350 Flex-Algorithm Definition (FAD) election and constrained SPF tables.
//!
//! Elects the winning Flex-Algorithm Definition (FAD) per algorithm ID (`128..=255`) using
//! highest `(priority, system_id / router_id)`, prunes links failing metric/affinity
//! constraints (including strict pruning of links without `delay_us` when `metric_type == "delay"`),
//! and computes per-`(router, algo_id)` constrained shortest paths and ECMP next-hops.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use hier_config_ir::{IsisFlexAlgo, TeMetricType};
use hier_config_topology::NetworkSnapshot;

use super::cspf::{TedLink, TrafficEngineeringDb};

/// Winning elected Flex-Algorithm Definition for an algorithm ID (`128..=255`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectedFad {
    /// Flex-Algorithm ID (`128..=255`).
    pub algo_id: u8,
    /// Hostname of the advertising router that won FAD election.
    pub originator: String,
    /// Winning FAD priority (`0..=255`, higher wins).
    pub priority: u8,
    /// Metric type (`Igp`, `Te`, `Delay`).
    pub metric_type: TeMetricType,
    /// Exclude links carrying any of these affinities.
    pub exclude_any: BTreeSet<String>,
    /// Include links carrying at least one of these affinities.
    pub include_any: BTreeSet<String>,
    /// Include links carrying all of these affinities.
    pub include_all: BTreeSet<String>,
    /// Set of routers participating in this Flex-Algorithm.
    pub participants: BTreeSet<String>,
}

/// Shortest-path next-hop entry inside a Flex-Algorithm SPF table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexAlgoNextHop {
    /// Egress interface name on the computing router.
    pub egress_iface: String,
    /// Next-hop neighbor hostname.
    pub next_hop_node: String,
    /// Next-hop IP address (if known).
    pub next_hop_ip: Option<std::net::IpAddr>,
}

/// Per-destination SPF result for a single `(router, algo_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlexAlgoSpfEntry {
    /// Total constrained metric to destination.
    pub cost: u64,
    /// ECMP next-hops toward destination.
    pub next_hops: Vec<FlexAlgoNextHop>,
}

/// Converged RFC 9350 Flex-Algorithm tables across the network.
#[derive(Debug, Clone, Default)]
pub struct FlexAlgoTables {
    /// Elected FAD per Flex-Algorithm ID (`128..=255`).
    pub elected_fads: BTreeMap<u8, ElectedFad>,
    /// Per-`(algo_id, source_node, dest_node)` constrained SPF entries.
    /// Includes Algorithm `0` (standard IGP), Algorithm `1` (Strict-SPF), and elected Flex-Algos `128..=255`.
    pub spf_tables: BTreeMap<u8, BTreeMap<String, BTreeMap<String, FlexAlgoSpfEntry>>>,
}

impl FlexAlgoTables {
    /// Computes RFC 9350 FAD elections and per-algorithm constrained SPF tables.
    #[must_use]
    pub fn compute(snapshot: &NetworkSnapshot, ted: &TrafficEngineeringDb) -> Self {
        let mut tables = Self::default();

        // 1. Collect all advertised FADs and participating routers per algo_id (128..=255).
        let mut participants: BTreeMap<u8, BTreeSet<String>> = BTreeMap::new();
        let mut candidates: BTreeMap<u8, Vec<(u8, String, String, &IsisFlexAlgo)>> =
            BTreeMap::new();

        for (hostname, dev_cfg) in snapshot.devices() {
            let dev = &dev_cfg.neutral;
            let sys_id = dev
                .routing
                .isis_processes
                .first()
                .and_then(|p| p.net_address.as_ref().map(|n| n.raw.clone()))
                .unwrap_or_else(|| hostname.clone());
            for proc in &dev.routing.isis_processes {
                for (&algo_id, fad) in &proc.flex_algos {
                    if algo_id < 128 {
                        continue;
                    }
                    participants
                        .entry(algo_id)
                        .or_default()
                        .insert(hostname.clone());
                    let prio = fad.priority.unwrap_or(128);
                    candidates.entry(algo_id).or_default().push((
                        prio,
                        sys_id.clone(),
                        hostname.clone(),
                        fad,
                    ));
                }
            }
            // Also count routers advertising a Prefix-SID for an algo_id >= 128 as participants.
            for iface in dev.interfaces.values() {
                if let Some(isis) = iface.isis() {
                    for sid in &isis.prefix_sids {
                        if let Some(algo) = sid.algorithm
                            && algo >= 128
                        {
                            participants
                                .entry(algo)
                                .or_default()
                                .insert(hostname.clone());
                        }
                    }
                }
            }
        }

        // 2. Elect winning FAD per algo_id by highest `(priority, system_id, hostname)`.
        for (algo_id, mut cands) in candidates {
            cands.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| b.2.cmp(&a.2))
            });
            let Some((priority, _sys_id, originator, fad)) = cands.first() else {
                continue;
            };
            let metric_type = parse_fad_metric(fad.metric_type.as_deref());
            let elected = ElectedFad {
                algo_id,
                originator: originator.clone(),
                priority: *priority,
                metric_type,
                exclude_any: fad.affinity_exclude_any.iter().cloned().collect(),
                include_any: fad.affinity_include_any.iter().cloned().collect(),
                include_all: fad.affinity_include_all.iter().cloned().collect(),
                participants: participants.remove(&algo_id).unwrap_or_default(),
            };
            tables.elected_fads.insert(algo_id, elected);
        }

        // 3. Compute Algo 0 (IGP) and Algo 1 (Strict-SPF) for all nodes in TED.
        let all_nodes: BTreeSet<String> = ted.links_by_node.keys().cloned().collect();
        let algo0 = compute_algo_spf_all(
            ted,
            &all_nodes,
            TeMetricType::Igp,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        tables.spf_tables.insert(0, algo0.clone());
        tables.spf_tables.insert(1, algo0);

        // 4. Compute constrained SPF for each elected Flex-Algorithm (128..=255).
        for (algo_id, fad) in &tables.elected_fads {
            let spf = compute_algo_spf_all(
                ted,
                &fad.participants,
                fad.metric_type,
                &fad.exclude_any,
                &fad.include_any,
                &fad.include_all,
            );
            tables.spf_tables.insert(*algo_id, spf);
        }

        tables
    }

    /// Returns the constrained SPF entry from `source` to `dest` under `algo_id`.
    #[must_use]
    pub fn lookup(&self, algo_id: u8, source: &str, dest: &str) -> Option<&FlexAlgoSpfEntry> {
        self.spf_tables
            .get(&algo_id)
            .and_then(|m| m.get(source))
            .and_then(|m| m.get(dest))
    }
}

fn parse_fad_metric(metric: Option<&str>) -> TeMetricType {
    match metric.map(str::to_ascii_lowercase).as_deref() {
        Some("te") => TeMetricType::Te,
        Some("delay" | "latency" | "min-delay") => TeMetricType::Delay,
        Some("hop-count") => TeMetricType::HopCount,
        _ => TeMetricType::Igp,
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct SpfState {
    cost: u64,
    node: String,
}

impl Ord for SpfState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for SpfState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compute_algo_spf_all(
    ted: &TrafficEngineeringDb,
    participants: &BTreeSet<String>,
    metric_type: TeMetricType,
    exclude_any: &BTreeSet<String>,
    include_any: &BTreeSet<String>,
    include_all: &BTreeSet<String>,
) -> BTreeMap<String, BTreeMap<String, FlexAlgoSpfEntry>> {
    let mut per_source = BTreeMap::new();
    for src in participants {
        let spf = compute_single_source_spf(
            ted,
            src,
            participants,
            metric_type,
            exclude_any,
            include_any,
            include_all,
        );
        per_source.insert(src.clone(), spf);
    }
    per_source
}

fn link_allowed(
    link: &TedLink,
    participants: &BTreeSet<String>,
    metric_type: TeMetricType,
    exclude_any: &BTreeSet<String>,
    include_any: &BTreeSet<String>,
    include_all: &BTreeSet<String>,
) -> Option<u64> {
    if !participants.contains(&link.to) {
        return None;
    }
    if !link.matches_affinities(exclude_any, include_any, include_all) {
        return None;
    }
    link.metric_cost(metric_type)
}

fn compute_single_source_spf(
    ted: &TrafficEngineeringDb,
    source: &str,
    participants: &BTreeSet<String>,
    metric_type: TeMetricType,
    exclude_any: &BTreeSet<String>,
    include_any: &BTreeSet<String>,
    include_all: &BTreeSet<String>,
) -> BTreeMap<String, FlexAlgoSpfEntry> {
    let mut dist: BTreeMap<String, u64> = BTreeMap::new();
    let mut first_hops: BTreeMap<String, Vec<FlexAlgoNextHop>> = BTreeMap::new();
    let mut heap = BinaryHeap::new();

    dist.insert(source.to_string(), 0);
    heap.push(SpfState {
        cost: 0,
        node: source.to_string(),
    });

    while let Some(SpfState { cost, node }) = heap.pop() {
        if dist.get(&node).is_some_and(|&best| cost > best) {
            continue;
        }
        let Some(links) = ted.links_by_node.get(&node) else {
            continue;
        };
        let parent_hops: Vec<FlexAlgoNextHop> = first_hops.get(&node).cloned().unwrap_or_default();

        for link in links {
            let Some(weight) = link_allowed(
                link,
                participants,
                metric_type,
                exclude_any,
                include_any,
                include_all,
            ) else {
                continue;
            };
            let next_cost = cost.saturating_add(weight);
            let candidate_hops = if node == source {
                vec![FlexAlgoNextHop {
                    egress_iface: link.from_iface.clone(),
                    next_hop_node: link.to.clone(),
                    next_hop_ip: link.to_ip,
                }]
            } else {
                parent_hops.clone()
            };

            match dist.get(&link.to).copied() {
                None => {
                    dist.insert(link.to.clone(), next_cost);
                    first_hops.insert(link.to.clone(), candidate_hops);
                    heap.push(SpfState {
                        cost: next_cost,
                        node: link.to.clone(),
                    });
                }
                Some(best) if next_cost < best => {
                    dist.insert(link.to.clone(), next_cost);
                    first_hops.insert(link.to.clone(), candidate_hops);
                    heap.push(SpfState {
                        cost: next_cost,
                        node: link.to.clone(),
                    });
                }
                Some(best) if next_cost == best => {
                    let entry = first_hops.entry(link.to.clone()).or_default();
                    for nh in candidate_hops {
                        if !entry.contains(&nh) {
                            entry.push(nh);
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }

    let mut out = BTreeMap::new();
    for (dest, cost) in dist {
        if dest == source {
            continue;
        }
        let mut next_hops = first_hops.remove(&dest).unwrap_or_default();
        next_hops.sort_by(|a, b| {
            a.next_hop_node
                .cmp(&b.next_hop_node)
                .then_with(|| a.egress_iface.cmp(&b.egress_iface))
        });
        out.insert(dest, FlexAlgoSpfEntry { cost, next_hops });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{IsisProcess, NeutralConfig, NeutralDeviceConfig};

    fn mk_flex_dev(hostname: &str, prio: u8, metric: &str) -> (String, NeutralDeviceConfig) {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(hostname.into());
        let mut proc = IsisProcess::new("CORE");
        proc.sr_mpls_enabled = true;
        proc.flex_algos.insert(
            128,
            IsisFlexAlgo {
                id: 128,
                priority: Some(prio),
                metric_type: Some(metric.into()),
                advertise_definition: true,
                affinity_exclude_any: Vec::new(),
                affinity_include_any: Vec::new(),
                affinity_include_all: Vec::new(),
            },
        );
        cfg.routing.isis_processes.push(proc);
        (hostname.into(), NeutralDeviceConfig::from_model(cfg))
    }

    #[test]
    fn flex_algo_fad_priority_election_and_delay_pruning() {
        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            mk_flex_dev("R1", 100, "igp"),
            mk_flex_dev("R2", 200, "delay"),
            mk_flex_dev("R3", 128, "igp"),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        let mk = |from: &str, to: &str, igp: u32, delay: Option<u32>| TedLink {
            from: from.into(),
            from_iface: format!("to-{to}"),
            to: to.into(),
            to_iface: format!("to-{from}"),
            from_ip: None,
            to_ip: None,
            igp_metric: igp,
            te_metric: igp,
            delay_us: delay,
            affinities: BTreeSet::new(),
            srlgs: BTreeSet::new(),
            max_reservable_bw_kbps: None,
            unreserved_bw_kbps: [u64::MAX; 8],
            mpls_enabled: true,
            rsvp_enabled: false,
            ldp_enabled: false,
            is_broadcast: false,
        };
        // R1->R3 direct has IGP=10 but NO delay_us (must be pruned by delay Flex-Algo 128!)
        // R1->R2->R3 has delay 300+400=700
        ted.links_by_node.insert(
            "R1".into(),
            vec![mk("R1", "R3", 10, None), mk("R1", "R2", 50, Some(300))],
        );
        ted.links_by_node
            .insert("R2".into(), vec![mk("R2", "R3", 50, Some(400))]);
        ted.links_by_node.insert("R3".into(), vec![]);

        let tables = FlexAlgoTables::compute(&snap, &ted);
        let fad = tables.elected_fads.get(&128).expect("Algo 128 elected");
        assert_eq!(fad.originator, "R2");
        assert_eq!(fad.priority, 200);
        assert_eq!(fad.metric_type, TeMetricType::Delay);

        let spf128 = tables.lookup(128, "R1", "R3").expect("R1->R3 in Algo 128");
        assert_eq!(spf128.cost, 700);
        assert_eq!(spf128.next_hops[0].next_hop_node, "R2");

        let spf0 = tables.lookup(0, "R1", "R3").expect("R1->R3 in Algo 0");
        assert_eq!(spf0.cost, 10);
        assert_eq!(spf0.next_hops[0].next_hop_node, "R3");
    }
}
