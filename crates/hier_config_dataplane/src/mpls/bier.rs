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
//! forwarding engine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hier_config_ir::{BierEncap, BitStringLength};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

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

    /// Sets the bit for `bfr_id` (`1..=256`). Out-of-range IDs are ignored.
    pub const fn set_bfr(&mut self, bfr_id: u16) {
        if bfr_id == 0 || bfr_id > 256 {
            return;
        }
        let idx = (bfr_id - 1) as usize;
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

    /// Returns the sorted list of active 1-based `BFR-ID`s set in this BitString.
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
    /// Set Identifier (`SI`, `0` for `BFR-ID` `1..=BSL`).
    pub set_id: u16,
    /// Adjacent BFR neighbor node name.
    pub nbr_node: String,
    /// Outgoing interface toward `nbr_node`.
    pub out_iface: String,
    /// Outgoing MPLS BIFT-ID label allocated by `nbr_node` (`0` for BIERv6).
    pub out_bift_label: u32,
    /// Forwarding Bit Mask (`F-BM`): union of all `BFER`s reachable via `nbr_node`.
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
        let mut initial_bs = BierBitString::empty();
        for &id in target_bfr_ids {
            initial_bs.set_bfr(id);
        }
        let mut delivered = Vec::new();
        let mut hops = Vec::new();
        let mut queue: VecDeque<(String, BierBitString)> = VecDeque::new();
        let mut visited: BTreeSet<(String, BierBitString)> = BTreeSet::new();
        queue.push_back((bfir.to_string(), initial_bs));

        while let Some((cur_node, mut rem_bs)) = queue.pop_front() {
            if rem_bs.is_empty() || !visited.insert((cur_node.clone(), rem_bs)) {
                continue;
            }
            // Check if `cur_node` itself is one of the target BFERs.
            for &bid in &rem_bs.active_bfr_ids() {
                if self
                    .bfr_id_map
                    .get(&(sub_domain_id, bid))
                    .is_some_and(|n| n == &cur_node)
                {
                    if !delivered.contains(&cur_node) {
                        delivered.push(cur_node.clone());
                    }
                    let mut self_mask = BierBitString::empty();
                    self_mask.set_bfr(bid);
                    rem_bs = rem_bs.bitand_not(self_mask);
                }
            }
            if rem_bs.is_empty() {
                continue;
            }
            // RFC 8279 §6.5: for each BIFT entry whose F-BM intersects rem_bs,
            // forward copy with (rem_bs & f_bm) and clear (rem_bs &= !f_bm).
            if let Some(entries) = self.bifts.get(&cur_node) {
                for entry in entries.iter().filter(|e| e.sub_domain_id == sub_domain_id) {
                    let copy_bs = rem_bs.bitand(entry.f_bm);
                    if !copy_bs.is_empty() {
                        hops.push((
                            cur_node.clone(),
                            entry.out_iface.clone(),
                            entry.nbr_node.clone(),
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
        delivered.sort();
        (delivered, hops)
    }
}

/// Computes per-BFR `BIFT` tables (`[u64; 4]` `F-BM` bitmasks) across all configured
/// BIER sub-domains, plus duplicate `BFR-ID` and `BSL` mismatch audits.
#[must_use]
pub fn compute_bier_dataplane(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> BierDataplane {
    let mut out = BierDataplane::default();

    // Collect all BIER routers per sub-domain: sd -> Vec<(node, bfr_id, bsl, base_label)>
    let mut sd_routers: BTreeMap<u8, Vec<(String, u16, BitStringLength, u32)>> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mpls_mcast) = dev_cfg
            .model
            .multicast
            .as_deref()
            .and_then(|m| m.mpls.as_ref())
        else {
            continue;
        };
        for (&sd_id, sd) in &mpls_mcast.bier_domains {
            let base_label = match sd.encap {
                BierEncap::Mpls { label_block } => label_block.start,
                BierEncap::Ipv6 => 0,
            };
            sd_routers.entry(sd_id).or_default().push((
                dev_name.clone(),
                sd.bfr_id,
                sd.bsl,
                base_label,
            ));
        }
    }

    if sd_routers.is_empty() {
        return out;
    }

    // Build L3 adjacency list once for shortest-path SPT computation.
    let mut adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for edge in topology.layer3.edges() {
        adj.entry(edge.node1.node.clone())
            .or_default()
            .push((edge.node1.interface.clone(), edge.node2.node.clone()));
        adj.entry(edge.node2.node.clone())
            .or_default()
            .push((edge.node2.interface.clone(), edge.node1.node.clone()));
    }

    for (sd_id, routers) in &sd_routers {
        // 1. Detect duplicate BFR-ID collisions & BSL mismatches.
        let mut id_owners: BTreeMap<u16, Vec<String>> = BTreeMap::new();
        for (node, bfr_id, _bsl, _lbl) in routers {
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
        if let Some((first_node, _, first_bsl, _)) = routers.first() {
            for (node, _, bsl, _) in routers.iter().skip(1) {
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

        let label_by_node: BTreeMap<&str, u32> = routers
            .iter()
            .map(|(n, _, _, lbl)| (n.as_str(), *lbl))
            .collect();

        // 2. For every BFR, compute BFS SPT to every BFER and aggregate F-BM per (out_iface, nbr_node).
        for (bfr_node, _local_id, bsl, _local_lbl) in routers {
            // BFS from bfr_node -> track first-hop (out_iface, nbr_node) for every reachable node.
            let mut first_hop: BTreeMap<String, (String, String)> = BTreeMap::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            let mut visited: BTreeSet<String> = BTreeSet::new();
            visited.insert(bfr_node.clone());

            if let Some(nbrs) = adj.get(bfr_node) {
                for (iface, nbr) in nbrs {
                    if visited.insert(nbr.clone()) {
                        first_hop.insert(nbr.clone(), (iface.clone(), nbr.clone()));
                        queue.push_back(nbr.clone());
                    }
                }
            }
            while let Some(cur) = queue.pop_front() {
                let Some(fh) = first_hop.get(&cur).cloned() else {
                    continue;
                };
                if let Some(nbrs) = adj.get(&cur) {
                    for (_iface, next) in nbrs {
                        if visited.insert(next.clone()) {
                            first_hop.insert(next.clone(), fh.clone());
                            queue.push_back(next.clone());
                        }
                    }
                }
            }

            // Aggregate F-BM bitmasks by (out_iface, nbr_node).
            let mut fbm_by_nbr: BTreeMap<(String, String), BierBitString> = BTreeMap::new();
            for (dst_node, dst_bfr_id, _, _) in routers {
                if dst_node == bfr_node || *dst_bfr_id == 0 {
                    continue;
                }
                if let Some(fh) = first_hop.get(dst_node) {
                    fbm_by_nbr
                        .entry(fh.clone())
                        .or_default()
                        .set_bfr(*dst_bfr_id);
                }
            }

            for ((out_iface, nbr_node), f_bm) in fbm_by_nbr {
                let out_bift_label = label_by_node.get(nbr_node.as_str()).copied().unwrap_or(0);
                out.bifts
                    .entry(bfr_node.clone())
                    .or_default()
                    .push(BierBiftEntry {
                        node: bfr_node.clone(),
                        sub_domain_id: *sd_id,
                        bsl: *bsl,
                        set_id: 0,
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
}
