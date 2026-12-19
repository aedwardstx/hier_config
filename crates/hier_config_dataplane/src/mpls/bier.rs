#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::collapsible_if,
    clippy::cast_possible_truncation,
    clippy::type_complexity
)]
//! Stateless Bit Index Explicit Replication (`BIER`, `RFC 8279` / `RFC 8556`)
//! `256`-bit Bit Index Forwarding Table (`BIFT`) computation and bitmask
//! forwarding engine across `BSL` 64/128/256 and arbitrary Set Identifiers (`SI`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use hier_config_ir::{BierEncap, BitStringLength};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::mpls::cspf::TrafficEngineeringDb;

/// Maps a 1-based `bfr_id` (`1..=65535`) and `bsl` (`64 | 128 | 256`) to
/// `(set_id, bit_pos_1based)` per `RFC 8279 §2`:
/// - `SI = (bfr_id - 1) / BSL`
/// - `bit = ((bfr_id - 1) % BSL) + 1`
#[must_use]
pub const fn bfr_id_to_si_and_bit(bfr_id: u16, bsl: BitStringLength) -> Option<(u16, u16)> {
    if bfr_id == 0 {
        return None;
    }
    let width = bsl.bits();
    let zero_based = bfr_id - 1;
    Some((zero_based / width, (zero_based % width) + 1))
}

/// 256-bit BIER BitString (`[u64; 4]`) supporting `BSL` 64, 128, and 256.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct BierBitString(pub [u64; 4]);

impl BierBitString {
    /// Empty (all-zero) BitString.
    #[must_use]
    pub const fn empty() -> Self {
        Self([0; 4])
    }

    /// Sets the 1-based bit position `bit_pos` (`1..=256`). Out-of-range positions are ignored.
    pub const fn set_bfr(&mut self, bit_pos: u16) {
        if bit_pos == 0 || bit_pos > 256 {
            return;
        }
        let idx = (bit_pos - 1) as usize;
        self.0[idx / 64] |= 1u64 << (idx % 64);
    }

    /// Returns `true` if all 256 bits are zero.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    /// Bitwise AND (`packet_bs & f_bm`).
    #[must_use]
    pub const fn bitand(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    /// Bitwise AND-NOT (`packet_bs & !f_bm`, RFC 8279 §6.5 clearing rule).
    #[must_use]
    pub const fn bitand_not(self, other: Self) -> Self {
        Self([
            self.0[0] & !other.0[0],
            self.0[1] & !other.0[1],
            self.0[2] & !other.0[2],
            self.0[3] & !other.0[3],
        ])
    }

    /// Returns the sorted list of active 1-based bit positions (`1..=256`) in this BitString.
    #[must_use]
    pub fn active_bfr_ids(self) -> Vec<u16> {
        let mut out = Vec::new();
        for (word_idx, &word) in self.0.iter().enumerate() {
            if word == 0 {
                continue;
            }
            for bit in 0..64 {
                if (word & (1u64 << bit)) != 0 {
                    out.push((word_idx * 64 + bit + 1) as u16);
                }
            }
        }
        out
    }

    /// Returns the global `BFR-ID`s represented by `(set_id, bsl)` and this BitString.
    #[must_use]
    pub fn active_global_bfr_ids(self, set_id: u16, bsl: BitStringLength) -> Vec<u16> {
        let base = set_id.saturating_mul(bsl.bits());
        self.active_bfr_ids()
            .into_iter()
            .map(|bit| base.saturating_add(bit))
            .collect()
    }
}

/// Single `BIFT` (`RFC 8279 §6.4`) forwarding entry on a `BFR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BierBiftEntry {
    /// Local BFR device name.
    pub node: String,
    /// BIER sub-domain ID (`0..=255`).
    pub sub_domain_id: u8,
    /// BitStringLength (`64`, `128`, or `256`).
    pub bsl: BitStringLength,
    /// Set Identifier (`SI`, `0` for `BFR-ID` `1..=BSL`, `1` for `BSL+1..=2*BSL`, etc.).
    pub set_id: u16,
    /// Adjacent BFR neighbor node name.
    pub nbr_node: String,
    /// Outgoing interface toward `nbr_node`.
    pub out_iface: String,
    /// Outgoing MPLS BIFT-ID label allocated by `nbr_node` for `set_id` (`0` for BIERv6).
    pub out_bift_label: u32,
    /// Forwarding Bit Mask (`F-BM`): union of all `BFER`s in `set_id` reachable via `nbr_node`.
    pub f_bm: BierBitString,
}

/// Diagnostic record for duplicate `BFR-ID` collision in the same BIER sub-domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BierCollision {
    /// BIER sub-domain ID.
    pub sub_domain_id: u8,
    /// Conflicting `BFR-ID`.
    pub bfr_id: u16,
    /// Devices advertising the same `BFR-ID`.
    pub nodes: Vec<String>,
}

/// Diagnostic record for `BitStringLength` mismatch between BFRs in the same sub-domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BierBslMismatch {
    /// BIER sub-domain ID.
    pub sub_domain_id: u8,
    /// First BFR device name.
    pub node_a: String,
    /// First BFR's `BSL`.
    pub bsl_a: BitStringLength,
    /// Second BFR device name.
    pub node_b: String,
    /// Second BFR's `BSL`.
    pub bsl_b: BitStringLength,
}

/// Converged stateless `BIER` dataplane (`BIFT` tables + audit diagnostics).
#[derive(Debug, Clone, Default)]
pub struct BierDataplane {
    /// Per-BFR `BIFT` tables keyed by device name.
    pub bifts: BTreeMap<String, Vec<BierBiftEntry>>,
    /// Map `(sub_domain_id, bfr_id) -> node_name` for valid unique BFRs.
    pub bfr_id_map: BTreeMap<(u8, u16), String>,
    /// Detected duplicate `BFR-ID` collisions.
    pub collisions: Vec<BierCollision>,
    /// Detected `BSL` mismatches within a sub-domain.
    pub bsl_mismatches: Vec<BierBslMismatch>,
}

impl BierDataplane {
    /// Total `BIFT` entries across all BFRs.
    #[must_use]
    pub fn total_bift_entries(&self) -> usize {
        self.bifts.values().map(Vec::len).sum()
    }

    /// Returns `true` if no BIER state was converged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bifts.is_empty() && self.collisions.is_empty() && self.bsl_mismatches.is_empty()
    }

    /// Simulates stateless RFC 8279 §6.5 BIER bitmask forwarding from `bfir`
    /// to `target_bfr_ids` in `sub_domain_id`, returning the list of delivered
    /// `BFER` node names and hop-by-hop `(node, out_iface, next_node, masked_bs)` events.
    #[must_use]
    pub fn replicate_packet(
        &self,
        bfir: &str,
        sub_domain_id: u8,
        target_bfr_ids: &[u16],
    ) -> (Vec<String>, Vec<(String, String, String, BierBitString)>) {
        let bsl = self
            .bifts
            .get(bfir)
            .and_then(|v| v.iter().find(|e| e.sub_domain_id == sub_domain_id))
            .map_or(BitStringLength::Bsl256, |e| e.bsl);
        let (delivered, detailed) =
            self.replicate_packet_detailed(bfir, sub_domain_id, bsl, target_bfr_ids);
        let hops = detailed
            .into_iter()
            .map(|(n, oif, nbr, _si, _lbl, bs)| (n, oif, nbr, bs))
            .collect();
        (delivered, hops)
    }

    /// Detailed stateless BIER packet replication returning
    /// `(delivered_bfers, Vec<(node, out_iface, next_node, set_id, out_bift_label, copy_bs)>)`.
    #[must_use]
    pub fn replicate_packet_detailed(
        &self,
        bfir: &str,
        sub_domain_id: u8,
        bsl: BitStringLength,
        target_bfr_ids: &[u16],
    ) -> (
        Vec<String>,
        Vec<(String, String, String, u16, u32, BierBitString)>,
    ) {
        let mut by_si: BTreeMap<u16, BierBitString> = BTreeMap::new();
        for &id in target_bfr_ids {
            if let Some((si, bit)) = bfr_id_to_si_and_bit(id, bsl) {
                by_si.entry(si).or_default().set_bfr(bit);
            }
        }
        let mut delivered = Vec::new();
        let mut hops = Vec::new();

        for (set_id, initial_bs) in by_si {
            let mut queue: VecDeque<(String, BierBitString)> = VecDeque::new();
            let mut visited: BTreeSet<(String, BierBitString)> = BTreeSet::new();
            queue.push_back((bfir.to_string(), initial_bs));

            while let Some((cur_node, mut rem_bs)) = queue.pop_front() {
                if rem_bs.is_empty() || !visited.insert((cur_node.clone(), rem_bs)) {
                    continue;
                }
                // Check if `cur_node` itself is one of the target BFERs in `set_id`.
                for bit in rem_bs.active_bfr_ids() {
                    let global_id = set_id.saturating_mul(bsl.bits()).saturating_add(bit);
                    if self
                        .bfr_id_map
                        .get(&(sub_domain_id, global_id))
                        .is_some_and(|n| n == &cur_node)
                    {
                        if !delivered.contains(&cur_node) {
                            delivered.push(cur_node.clone());
                        }
                        let mut self_mask = BierBitString::empty();
                        self_mask.set_bfr(bit);
                        rem_bs = rem_bs.bitand_not(self_mask);
                    }
                }
                if rem_bs.is_empty() {
                    continue;
                }
                // RFC 8279 §6.5: for each BIFT entry matching (sub_domain_id, set_id) whose F-BM
                // intersects rem_bs, forward copy with (rem_bs & f_bm) and clear (rem_bs &= !f_bm).
                if let Some(entries) = self.bifts.get(&cur_node) {
                    for entry in entries
                        .iter()
                        .filter(|e| e.sub_domain_id == sub_domain_id && e.set_id == set_id)
                    {
                        let copy_bs = rem_bs.bitand(entry.f_bm);
                        if !copy_bs.is_empty() {
                            hops.push((
                                cur_node.clone(),
                                entry.out_iface.clone(),
                                entry.nbr_node.clone(),
                                set_id,
                                entry.out_bift_label,
                                copy_bs,
                            ));
                            rem_bs = rem_bs.bitand_not(entry.f_bm);
                            queue.push_back((entry.nbr_node.clone(), copy_bs));
                        }
                        if rem_bs.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
        delivered.sort();
        (delivered, hops)
    }
}

/// Computes IGP-metric shortest-path first-hops `dst_node -> (out_iface, nbr_node)` from `src_node`.
fn dijkstra_first_hops(
    src_node: &str,
    adj: &BTreeMap<String, Vec<(String, String, u64)>>,
) -> BTreeMap<String, (String, String)> {
    let mut dist: BTreeMap<String, u64> = BTreeMap::new();
    let mut first_hop: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u64, String, String, String)>> = BinaryHeap::new();

    dist.insert(src_node.to_string(), 0);
    if let Some(nbrs) = adj.get(src_node) {
        for (iface, nbr, cost) in nbrs {
            let w = (*cost).max(1);
            let fh = (iface.clone(), nbr.clone());
            let better = match dist.get(nbr) {
                None => true,
                Some(&best) => {
                    w < best || (w == best && first_hop.get(nbr).is_some_and(|cur| &fh < cur))
                }
            };
            if better {
                dist.insert(nbr.clone(), w);
                first_hop.insert(nbr.clone(), fh.clone());
                heap.push(Reverse((w, nbr.clone(), fh.0, fh.1)));
            }
        }
    }

    while let Some(Reverse((d, u, fh_if, fh_nbr))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| d > best) {
            continue;
        }
        let fh = (fh_if, fh_nbr);
        if first_hop.get(&u) != Some(&fh) {
            continue;
        }
        if let Some(nbrs) = adj.get(&u) {
            for (_iface, v, cost) in nbrs {
                let nd = d.saturating_add((*cost).max(1));
                let better = match dist.get(v) {
                    None => true,
                    Some(&best) => {
                        nd < best || (nd == best && first_hop.get(v).is_some_and(|cur| &fh < cur))
                    }
                };
                if better {
                    dist.insert(v.clone(), nd);
                    first_hop.insert(v.clone(), fh.clone());
                    heap.push(Reverse((nd, v.clone(), fh.0.clone(), fh.1.clone())));
                }
            }
        }
    }

    first_hop
}

/// Computes per-BFR `BIFT` tables (`[u64; 4]` `F-BM` bitmasks) across all configured
/// BIER sub-domains and Set Identifiers (`SI`), plus duplicate `BFR-ID` and `BSL` mismatch audits.
#[must_use]
pub fn compute_bier_dataplane(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> BierDataplane {
    let mut out = BierDataplane::default();

    // Collect BIER routers per sub-domain: sd -> Vec<(node, bfr_id, bsl, base_label, end_label)>
    let mut sd_routers: BTreeMap<u8, Vec<(String, u16, BitStringLength, u32, u32)>> =
        BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mpls_mcast) = dev_cfg.neutral.multicast().and_then(|m| m.mpls.as_ref()) else {
            continue;
        };
        for (&sd_id, sd) in &mpls_mcast.bier_domains {
            let (base_label, end_label) = match sd.encap {
                BierEncap::Mpls { label_block } => (label_block.start, label_block.end),
                BierEncap::Ipv6 => (0, 0),
            };
            sd_routers.entry(sd_id).or_default().push((
                dev_name.clone(),
                sd.bfr_id,
                sd.bsl,
                base_label,
                end_label,
            ));
        }
    }

    if sd_routers.is_empty() {
        return out;
    }

    // Build IGP-metric weighted L3 adjacency list via TED (`IS-IS` / `OSPF` interface metrics).
    let ted = TrafficEngineeringDb::from_snapshot(snapshot, topology, &[]);
    let mut adj: BTreeMap<String, Vec<(String, String, u64)>> = BTreeMap::new();
    for (from_node, links) in &ted.links_by_node {
        for l in links {
            adj.entry(from_node.clone()).or_default().push((
                l.from_iface.clone(),
                l.to.clone(),
                u64::from(l.igp_metric.max(1)),
            ));
        }
    }
    for edge in topology.layer3.edges() {
        let e1 = adj.entry(edge.node1.node.clone()).or_default();
        if !e1
            .iter()
            .any(|(i, n, _)| i == &edge.node1.interface && n == &edge.node2.node)
        {
            e1.push((edge.node1.interface.clone(), edge.node2.node.clone(), 10));
        }
        let e2 = adj.entry(edge.node2.node.clone()).or_default();
        if !e2
            .iter()
            .any(|(i, n, _)| i == &edge.node2.interface && n == &edge.node1.node)
        {
            e2.push((edge.node2.interface.clone(), edge.node1.node.clone(), 10));
        }
    }

    for (sd_id, routers) in &sd_routers {
        // 1. Detect duplicate BFR-ID collisions & BSL mismatches.
        let mut id_owners: BTreeMap<u16, Vec<String>> = BTreeMap::new();
        for (node, bfr_id, _bsl, _lbl, _end) in routers {
            if *bfr_id > 0 {
                id_owners.entry(*bfr_id).or_default().push(node.clone());
            }
        }
        for (bfr_id, nodes) in id_owners {
            if nodes.len() > 1 {
                out.collisions.push(BierCollision {
                    sub_domain_id: *sd_id,
                    bfr_id,
                    nodes,
                });
            } else if let Some(owner) = nodes.into_iter().next() {
                out.bfr_id_map.insert((*sd_id, bfr_id), owner);
            }
        }
        if let Some((first_node, _, first_bsl, _, _)) = routers.first() {
            for (node, _, bsl, _, _) in routers.iter().skip(1) {
                if bsl != first_bsl {
                    out.bsl_mismatches.push(BierBslMismatch {
                        sub_domain_id: *sd_id,
                        node_a: first_node.clone(),
                        bsl_a: *first_bsl,
                        node_b: node.clone(),
                        bsl_b: *bsl,
                    });
                }
            }
        }

        let label_by_node: BTreeMap<&str, (u32, u32)> = routers
            .iter()
            .map(|(n, _, _, start, end)| (n.as_str(), (*start, *end)))
            .collect();

        // 2. For every BFR, compute IGP Dijkstra SPT to every BFER and aggregate F-BM per (set_id, out_iface, nbr_node).
        for (bfr_node, _local_id, bsl, _local_lbl, _local_end) in routers {
            let first_hop = dijkstra_first_hops(bfr_node, &adj);

            let mut fbm_by_nbr_si: BTreeMap<(u16, String, String), BierBitString> = BTreeMap::new();
            for (dst_node, dst_bfr_id, _, _, _) in routers {
                if dst_node == bfr_node {
                    continue;
                }
                let Some((si, bit)) = bfr_id_to_si_and_bit(*dst_bfr_id, *bsl) else {
                    continue;
                };
                if let Some((out_if, nbr)) = first_hop.get(dst_node) {
                    fbm_by_nbr_si
                        .entry((si, out_if.clone(), nbr.clone()))
                        .or_default()
                        .set_bfr(bit);
                }
            }

            for ((set_id, out_iface, nbr_node), f_bm) in fbm_by_nbr_si {
                let out_bift_label =
                    label_by_node
                        .get(nbr_node.as_str())
                        .map_or(0, |(start, end)| {
                            if *start == 0 {
                                0
                            } else {
                                start.saturating_add(u32::from(set_id)).min(*end)
                            }
                        });
                out.bifts
                    .entry(bfr_node.clone())
                    .or_default()
                    .push(BierBiftEntry {
                        node: bfr_node.clone(),
                        sub_domain_id: *sd_id,
                        bsl: *bsl,
                        set_id,
                        nbr_node,
                        out_iface,
                        out_bift_label,
                        f_bm,
                    });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        BierSubDomainConfig, BierUnderlay, IpPrefix, Ipv4Prefix, LabelBlock, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, OspfProcess,
    };
    use std::net::Ipv4Addr;

    fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid")
    }

    fn iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
        let mut i = NeutralInterface::new(name);
        i.l3_mut().ipv4_addresses.push(ip);
        i
    }

    #[test]
    fn bier_bitstring_set_and_clear_invariants() {
        let mut pkt = BierBitString::empty();
        pkt.set_bfr(1);
        pkt.set_bfr(65);
        pkt.set_bfr(256);
        assert_eq!(pkt.active_bfr_ids(), vec![1, 65, 256]);

        let mut fbm = BierBitString::empty();
        fbm.set_bfr(1);
        fbm.set_bfr(65);

        let copy = pkt.bitand(fbm);
        assert_eq!(copy.active_bfr_ids(), vec![1, 65]);

        let rem = pkt.bitand_not(fbm);
        assert_eq!(rem.active_bfr_ids(), vec![256]);
    }

    #[test]
    fn bier_bsl64_multi_set_id_and_igp_metric_spt_work() {
        // bfir (id=1) has two paths to bfer (id=70, BSL=64 => SI=1, bit=6):
        //   - direct high-cost link Ethernet1 (OSPF cost 100)
        //   - 2-hop low-cost path via p1 on Ethernet2 (OSPF cost 5 + 5 = 10)
        // BIFT must choose p1 (Ethernet2) and allocate SI=1 label (16016 + 1 = 16017)!
        let make_bfr = |name: &str, lo: u8, bfr_id: u16, base_lbl: u32| {
            let mut n = NeutralConfig::new();
            n.system.hostname = Some(name.into());
            n.multicast_mut().mpls_mut().bier_domains.insert(
                0,
                BierSubDomainConfig {
                    sub_domain_id: 0,
                    bfr_id,
                    bfr_prefix: IpPrefix::V4(p4(10, 0, 0, lo, 32)),
                    bsl: BitStringLength::Bsl64,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock::new(base_lbl, base_lbl + 15),
                    },
                    underlay_igp: BierUnderlay::Ospf,
                },
            );
            n
        };

        let mut bfir = make_bfr("bfir", 1, 1, 16_000);
        bfir.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 13, 1, 30)));
        bfir.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 12, 1, 30)));
        let mut ospf_bfir = OspfProcess::new("1");
        ospf_bfir.interface_costs.insert("Ethernet1".into(), 100);
        ospf_bfir.interface_costs.insert("Ethernet2".into(), 5);
        bfir.routing.ospf_processes.push(ospf_bfir);

        let mut p1 = make_bfr("p1", 2, 0, 16_016);
        p1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 12, 2, 30)));
        p1.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 23, 1, 30)));
        let mut ospf_p1 = OspfProcess::new("1");
        ospf_p1.interface_costs.insert("Ethernet2".into(), 5);
        p1.routing.ospf_processes.push(ospf_p1);

        let mut bfer = make_bfr("bfer", 3, 70, 16_032);
        bfer.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 13, 2, 30)));
        bfer.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 23, 2, 30)));

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("bfir".into(), NeutralDeviceConfig::from_model(bfir)),
            ("p1".into(), NeutralDeviceConfig::from_model(p1)),
            ("bfer".into(), NeutralDeviceConfig::from_model(bfer)),
        ]);
        let dp = crate::Dataplane::from_snapshot(&snap);
        let bier = &dp.multicast().bier;

        let bfir_entry = bier
            .bifts
            .get("bfir")
            .unwrap()
            .iter()
            .find(|e| e.set_id == 1)
            .expect("SI=1 entry for BFR-ID 70 under BSL=64");
        assert_eq!(bfir_entry.nbr_node, "p1");
        assert_eq!(bfir_entry.out_iface, "Ethernet2");
        assert_eq!(bfir_entry.out_bift_label, 16_017);
        assert_eq!(
            bfir_entry
                .f_bm
                .active_global_bfr_ids(1, BitStringLength::Bsl64),
            vec![70]
        );

        let (delivered, hops) = bier.replicate_packet("bfir", 0, &[70]);
        assert_eq!(delivered, vec!["bfer"]);
        assert_eq!(hops.len(), 2);
    }
}
