#![allow(clippy::doc_markdown)]
//! SRv6 Locators, Local SID Table (MySID), SRv6 SR-TE Policies, and RFC 9855 SRv6 TI-LFA questions.

use hier_config_dataplane::Dataplane;
use hier_config_forwarding::TeTunnelStatus;
use hier_config_questions_core::{answer_row, define_table_question};

use crate::dsl::{filtered_devices, matches_filter, str_list};

define_table_question! {
    /// Returns configured SRv6 locators across devices (`uSID` / full-128, algorithm, encap source).
    pub struct Srv6LocatorsQuestion(nodes);
    table = "srv6Locators",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "locator": Str, "prefix": Str, "algorithm": Int,
        "is_usid": Bool, "block_len": Int, "node_len": Int, "encap_source": Str,
    },
    rows(rows) {
        for (hostname, dev_cfg) in filtered_devices(dataplane.snapshot(), &self.nodes) {
            let Some(srv6) = dev_cfg.neutral.srv6() else { continue };
            let encap = srv6.encap_source_address.map(|a| a.to_string());
            for loc in srv6.locators.values() {
                let (b, n, _) = loc.format.bit_lengths();
                rows.push(answer_row! {
                    "node" => hostname.as_str(), "locator" => loc.name.as_str(),
                    "prefix" => loc.prefix.to_string(), "algorithm" => i64::from(loc.algorithm),
                    "is_usid" => loc.format.is_usid(), "block_len" => i64::from(b),
                    "node_len" => i64::from(n), "encap_source" => encap.clone(),
                });
            }
        }
    }
}

define_table_question! {
    /// Returns converged SRv6 Local SID Table (MySID) entries across devices (`uN`, `uA`, `uDT46`, etc.).
    pub struct Srv6SidTableQuestion(nodes);
    table = "srv6SidTable",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "sid_prefix": Str, "behavior": Str, "locator": Str,
        "vrf": Str, "egress_iface": Str, "next_hop_node": Str, "algorithm": Int,
    },
    rows(rows) {
        for (node, tbl) in &dataplane.srv6().sid_tables {
            if !matches_filter(&self.nodes, node) { continue; }
            for e in &tbl.entries {
                rows.push(answer_row! {
                    "node" => node.as_str(), "sid_prefix" => e.sid_prefix.to_string(),
                    "behavior" => e.behavior.as_str(), "locator" => e.locator.clone(),
                    "vrf" => e.vrf.clone(), "egress_iface" => e.egress_iface.clone(),
                    "next_hop_node" => e.next_hop_node.clone(), "algorithm" => i64::from(e.algorithm),
                });
            }
        }
    }
}

define_table_question! {
    /// Returns resolved SRv6 SR-TE policies and compressed `uSID` carriers.
    pub struct Srv6TePoliciesQuestion(nodes);
    table = "srv6TePolicies",
    input(self, dataplane: &Dataplane),
    columns = {
        "headend": Str, "name": Str, "color": Int, "destination": Str,
        "binding_sid": Str, "status": Str, "sids": List, "usid_carriers": List,
        "total_cost": Int,
    },
    rows(rows) {
        for p in &dataplane.srv6().te_policies {
            if !matches_filter(&self.nodes, &p.headend) { continue; }
            let status_s = match p.status { TeTunnelStatus::Up => "up", TeTunnelStatus::Down => "down" };
            rows.push(answer_row! {
                "headend" => p.headend.as_str(), "name" => p.name.as_str(),
                "color" => i64::from(p.color), "destination" => p.destination.to_string(),
                "binding_sid" => p.binding_sid.map(|b| b.to_string()), "status" => status_s,
                "sids" => str_list(p.sids.iter().map(ToString::to_string)),
                "usid_carriers" => str_list(p.usid_carriers.iter().map(ToString::to_string)),
                "total_cost" => i64::try_from(p.total_cost).unwrap_or(i64::MAX),
            });
        }
    }
}

define_table_question! {
    /// Returns pre-computed RFC 9855 SRv6 TI-LFA backup paths and loop-freedom verification results.
    pub struct Srv6TiLfaBackupsQuestion(nodes);
    table = "srv6TiLfaBackups",
    input(self, dataplane: &Dataplane),
    columns = {
        "plr": Str, "protected_iface": Str, "locator_prefix": Str,
        "backup_iface": Str, "backup_neighbor": Str, "protection": Str,
        "repair_sids": List, "usid_carriers": List, "verified_loop_free": Bool,
        "exceeds_msd": Bool,
    },
    rows(rows) {
        for b in &dataplane.srv6().ti_lfa_backups {
            if !matches_filter(&self.nodes, &b.plr) { continue; }
            rows.push(answer_row! {
                "plr" => b.plr.as_str(), "protected_iface" => b.protected_iface.as_str(),
                "locator_prefix" => b.locator_prefix.to_string(),
                "backup_iface" => b.backup_iface.as_str(),
                "backup_neighbor" => b.backup_neighbor.as_str(),
                "protection" => b.protection.as_str(),
                "repair_sids" => str_list(b.repair_sids.iter().map(ToString::to_string)),
                "usid_carriers" => str_list(b.usid_carriers.iter().map(ToString::to_string)),
                "verified_loop_free" => b.verified_loop_free, "exceeds_msd" => b.exceeds_msd,
            });
        }
    }
}
