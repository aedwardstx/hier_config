//! Check Point Gaia gateway CLI and Management API JSON codec.
//!
//! Lowers Check Point Gaia gateway configurations (`set hostname`,
//! `set interface <name> ipv4-address <ip> mask-length <len>`,
//! `set static-route <pfx> nexthop gateway address <ip>`) and Check Point
//! Management package JSON (`objects`, `access-rules`) into [`NeutralConfig`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::ZonePolicyRule;
use hier_config_ir::policy_fwd::NetworkObjectGroup;
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, StaticRoute, StaticRouteNextHop,
};

/// Parses a Check Point Gaia CLI or Management JSON package into [`NeutralConfig`].
#[must_use]
pub fn parse_checkpoint_config(input: &str) -> NeutralConfig {
    let trimmed = input.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return parse_checkpoint_management_json(&val);
    }
    parse_checkpoint_gaia_cli(trimmed)
}

fn parse_checkpoint_gaia_cli(input: &str) -> NeutralConfig {
    let mut model = NeutralConfig::new();

    for raw in input.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("set ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        match toks[0] {
            "hostname" if toks.len() >= 2 => {
                model.hostname = Some(toks[1].to_string());
            }
            "interface"
                if toks.len() >= 6 && toks[2] == "ipv4-address" && toks[4] == "mask-length" =>
            {
                let ifname = toks[1].to_string();
                if let (Ok(ip), Ok(plen)) = (toks[3].parse::<Ipv4Addr>(), toks[5].parse::<u8>())
                    && let Ok(pfx) = Ipv4Prefix::new(ip, plen)
                {
                    let iface = model
                        .interfaces
                        .entry(ifname.clone())
                        .or_insert_with(|| NeutralInterface::new(ifname));
                    if !iface.ipv4_addresses.contains(&pfx) {
                        iface.ipv4_addresses.push(pfx);
                    }
                }
            }
            "static-route"
                if toks.len() >= 6
                    && toks[2] == "nexthop"
                    && toks[3] == "gateway"
                    && toks[4] == "address" =>
            {
                if let (Ok(pfx), Ok(nh)) =
                    (toks[1].parse::<Ipv4Prefix>(), toks[5].parse::<Ipv4Addr>())
                {
                    model.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(nh),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                    });
                }
            }
            _ => {}
        }
    }

    model
}

#[allow(clippy::cognitive_complexity)]
fn parse_checkpoint_management_json(root: &serde_json::Value) -> NeutralConfig {
    let mut model = NeutralConfig::new();
    let mut obj_prefixes: BTreeMap<String, Ipv4Prefix> = BTreeMap::new();

    if let Some(name) = root.get("name").and_then(serde_json::Value::as_str) {
        model.hostname = Some(name.to_string());
    }

    // Index host and network objects by UID or name.
    if let Some(objects) = root.get("objects").and_then(serde_json::Value::as_array) {
        for obj in objects {
            let name = obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let uid = obj
                .get("uid")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(name);
            let pfx =
                if let Some(ip_str) = obj.get("ipv4-address").and_then(serde_json::Value::as_str) {
                    ip_str
                        .parse::<Ipv4Addr>()
                        .ok()
                        .and_then(|ip| Ipv4Prefix::new(ip, 32).ok())
                } else if let (Some(sub), Some(plen)) = (
                    obj.get("subnet4").and_then(serde_json::Value::as_str),
                    obj.get("mask-length4").and_then(serde_json::Value::as_u64),
                ) {
                    sub.parse::<Ipv4Addr>().ok().and_then(|ip| {
                        u8::try_from(plen)
                            .ok()
                            .and_then(|l| Ipv4Prefix::new(ip, l).ok())
                    })
                } else {
                    None
                };
            if let Some(prefix) = pfx {
                if !uid.is_empty() {
                    obj_prefixes.insert(uid.to_string(), prefix);
                }
                if !name.is_empty() {
                    obj_prefixes.insert(name.to_string(), prefix);
                    std::sync::Arc::make_mut(
                        model
                            .network_object_groups
                            .entry(name.to_string())
                            .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(name))),
                    )
                    .prefixes
                    .push(prefix);
                }
            }
        }
    }

    // Lower access rules into ZonePolicyRule entries.
    if let Some(rules) = root
        .get("access-rules")
        .and_then(serde_json::Value::as_array)
    {
        for (idx, rule) in rules.iter().enumerate() {
            let name = rule
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| format!("cp-rule-{}", idx + 1), ToOwned::to_owned);
            let act_str = rule
                .get("action")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("drop");
            let action = if act_str.eq_ignore_ascii_case("accept") {
                AclAction::Permit
            } else {
                AclAction::Deny
            };
            let mut zp = ZonePolicyRule::new(name, action);
            if let Some(srcs) = rule.get("source").and_then(serde_json::Value::as_array) {
                for s in srcs.iter().filter_map(serde_json::Value::as_str) {
                    if let Some(&pfx) = obj_prefixes.get(s) {
                        zp.src_prefixes.push(IpPrefix::V4(pfx));
                    }
                }
            }
            if let Some(dsts) = rule
                .get("destination")
                .and_then(serde_json::Value::as_array)
            {
                for d in dsts.iter().filter_map(serde_json::Value::as_str) {
                    if let Some(&pfx) = obj_prefixes.get(d) {
                        zp.dst_prefixes.push(IpPrefix::V4(pfx));
                    }
                }
            }
            std::sync::Arc::make_mut(&mut model.zone_policies).push(zp);
        }
    }

    model
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_checkpoint_gaia_and_management_json() {
        let gaia = concat!(
            "set hostname cp-gw-01\n",
            "set interface eth0 ipv4-address 192.0.2.1 mask-length 24\n",
            "set static-route 0.0.0.0/0 nexthop gateway address 192.0.2.254 on\n",
        );
        let m1 = parse_checkpoint_config(gaia);
        assert_eq!(m1.hostname.as_deref(), Some("cp-gw-01"));
        assert!(m1.interfaces.contains_key("eth0"));
        assert_eq!(m1.static_routes.len(), 1);

        let mgmt = r#"{
            "name": "cp-gw-01",
            "objects": [
                { "uid": "u1", "name": "CORP", "subnet4": "192.0.2.0", "mask-length4": 24 },
                { "uid": "u2", "name": "APP", "ipv4-address": "198.51.100.10" }
            ],
            "access-rules": [
                { "name": "allow-app", "source": ["u1"], "destination": ["u2"], "action": "accept" }
            ]
        }"#;
        let m2 = parse_checkpoint_config(mgmt);
        assert_eq!(m2.network_object_groups.len(), 2);
        assert_eq!(m2.zone_policies.len(), 1);
        assert_eq!(m2.zone_policies[0].action, AclAction::Permit);
        assert_eq!(m2.zone_policies[0].src_prefixes.len(), 1);
        assert_eq!(m2.zone_policies[0].dst_prefixes.len(), 1);
    }
}
