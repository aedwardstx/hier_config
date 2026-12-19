//! `OpenConfig` JSON/YANG configuration codec (RFC 7951) for `hier_config`.
//!
//! Parses and emits standard `OpenConfig` YANG JSON models into and from the
//! vendor-neutral [`NeutralConfig`] intermediate representation:
//!
//! - `openconfig-system:system` (hostname, DNS servers, NTP servers)
//! - `openconfig-interfaces:interfaces` (physical, LAG, loopback, SVI, and
//!   subinterfaces; admin-status/enabled, MTU, description, IPv4/IPv6
//!   addresses, LAG membership, and L2 access/trunk switchport configuration)
//! - `openconfig-vlan:vlans` (VLAN IDs, names, and active/suspended status)
//! - `openconfig-network-instance:network-instances` (`DEFAULT_INSTANCE` and
//!   `L3VRF` instances, interface bindings, static routes with next-hops and
//!   metrics, BGP global/peer-groups/neighbors/AFIs, and OSPF areas/interfaces)
//! - `openconfig-acl:acl` (IPv4 and IPv6 ACL sets, entries, L3/L4 match
//!   conditions, accept/drop actions, and interface ingress/egress bindings)
//! - `openconfig-routing-policy:routing-policy` (prefix-sets, BGP defined
//!   community/AS-path sets, and policy-definitions/statements)
//!
//! Both RFC 7951 module-prefixed keys (e.g. `"openconfig-interfaces:interfaces"`)
//! and unprefixed keys (e.g. `"interfaces"`) are accepted transparently.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpIpv6UnicastConfig, BgpNeighbor,
    BgpOrigin, BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, DEFAULT_VRF,
    IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix,
    NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf, OspfArea, OspfProcess, PortRange,
    PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef, SwitchportMode, TcpFlags,
    format_ospf_area_dotted, parse_ospf_area,
};
use serde_json::{Map, Value, json};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Error returned when parsing or emitting `OpenConfig` JSON fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenConfigError {
    /// Human-readable error message.
    pub message: String,
}

impl OpenConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for OpenConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for OpenConfigError {}

impl From<serde_json::Error> for OpenConfigError {
    fn from(err: serde_json::Error) -> Self {
        Self::new(format!("invalid OpenConfig JSON: {err}"))
    }
}

// ---------------------------------------------------------------------------
// Public entrypoints
// ---------------------------------------------------------------------------

/// Parses an `OpenConfig` RFC 7951 JSON payload into a vendor-neutral
/// [`NeutralConfig`].
///
/// If `openconfig-system:system` specifies a `hostname`, that value takes
/// precedence; otherwise `hostname` is used when non-empty. Both
/// module-prefixed keys (e.g. `"openconfig-interfaces:interfaces"`) and
/// unprefixed keys (e.g. `"interfaces"`) are supported.
///
/// # Errors
///
/// Returns [`OpenConfigError`] if `json_str` is not valid JSON, if the root
/// JSON value is not an object, or if a modeled field contains a malformed IP
/// address, prefix, port range, or VLAN identifier.
pub fn parse_openconfig_json(
    hostname: &str,
    json_str: &str,
) -> Result<NeutralConfig, OpenConfigError> {
    let mut model = NeutralConfig::new();
    parse_openconfig_json_into(hostname, json_str, &mut model)?;
    Ok(model)
}

/// Parses an `OpenConfig` RFC 7951 JSON payload and merges its entities into an
/// existing [`NeutralConfig`].
///
/// # Errors
///
/// Returns [`OpenConfigError`] on invalid JSON or malformed field values.
pub fn parse_openconfig_json_into(
    hostname: &str,
    json_str: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let root_val: Value = serde_json::from_str(json_str)?;
    let root = root_val
        .as_object()
        .ok_or_else(|| OpenConfigError::new("OpenConfig root JSON value must be an object"))?;

    if !hostname.trim().is_empty() && model.system.hostname.is_none() {
        model.system.hostname = Some(hostname.trim().to_string());
    }

    if let Some(sys) = get_obj(root, "system") {
        parse_system(sys, model);
    }
    if let Some(vlans) = get_obj(root, "vlans") {
        parse_vlans(vlans, model)?;
    }
    if let Some(ifaces) = get_obj(root, "interfaces") {
        parse_interfaces(ifaces, model)?;
    }
    if let Some(rp) = get_obj(root, "routing-policy") {
        parse_routing_policy(rp, model)?;
    }
    if let Some(acl) = get_obj(root, "acl") {
        parse_acl(acl, model)?;
    }
    if let Some(nis) = get_obj(root, "network-instances") {
        parse_network_instances(nis, model)?;
    }

    Ok(())
}

/// Emits a [`NeutralConfig`] as canonical pretty-printed `OpenConfig` RFC 7951
/// JSON with standard module-prefixed top-level containers.
///
/// # Errors
///
/// Returns [`OpenConfigError`] if JSON serialization fails.
pub fn emit_openconfig_json(model: &NeutralConfig) -> Result<String, OpenConfigError> {
    let mut root = Map::new();

    if let Some(sys) = emit_system(model) {
        root.insert("openconfig-system:system".to_string(), sys);
    }
    if let Some(ifaces) = emit_interfaces(model) {
        root.insert("openconfig-interfaces:interfaces".to_string(), ifaces);
    }
    if let Some(vlans) = emit_vlans(model) {
        root.insert("openconfig-vlan:vlans".to_string(), vlans);
    }
    if let Some(nis) = emit_network_instances(model) {
        root.insert(
            "openconfig-network-instance:network-instances".to_string(),
            nis,
        );
    }
    if let Some(acl) = emit_acl(model) {
        root.insert("openconfig-acl:acl".to_string(), acl);
    }
    if let Some(rp) = emit_routing_policy(model) {
        root.insert("openconfig-routing-policy:routing-policy".to_string(), rp);
    }

    serde_json::to_string_pretty(&Value::Object(root)).map_err(OpenConfigError::from)
}

// ---------------------------------------------------------------------------
// JSON key & value lookup helpers (module-prefix tolerant)
// ---------------------------------------------------------------------------

fn strip_module_prefix(key: &str) -> &str {
    key.rsplit_once(':').map_or(key, |(_, local)| local)
}

fn get_field<'a>(map: &'a Map<String, Value>, local_name: &str) -> Option<&'a Value> {
    if let Some(val) = map.get(local_name) {
        return Some(val);
    }
    map.iter()
        .find(|(k, _)| strip_module_prefix(k) == local_name)
        .map(|(_, v)| v)
}

fn get_obj<'a>(map: &'a Map<String, Value>, local_name: &str) -> Option<&'a Map<String, Value>> {
    get_field(map, local_name).and_then(Value::as_object)
}

fn get_array<'a>(map: &'a Map<String, Value>, local_name: &str) -> Option<&'a [Value]> {
    get_field(map, local_name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn value_as_u64(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    val.as_str().and_then(|s| s.trim().parse::<u64>().ok())
}

/// Looks up a field inside `parent["config"]`, falling back to `parent["state"]`
/// and finally `parent` itself.
fn get_cfg_field<'a>(parent: &'a Map<String, Value>, local_name: &str) -> Option<&'a Value> {
    if let Some(cfg) = get_obj(parent, "config")
        && let Some(v) = get_field(cfg, local_name)
    {
        return Some(v);
    }
    if let Some(state) = get_obj(parent, "state")
        && let Some(v) = get_field(state, local_name)
    {
        return Some(v);
    }
    get_field(parent, local_name)
}

fn get_cfg_str<'a>(parent: &'a Map<String, Value>, local_name: &str) -> Option<&'a str> {
    get_cfg_field(parent, local_name).and_then(Value::as_str)
}

fn get_cfg_bool(parent: &Map<String, Value>, local_name: &str) -> Option<bool> {
    get_cfg_field(parent, local_name).and_then(Value::as_bool)
}

fn get_cfg_u64(parent: &Map<String, Value>, local_name: &str) -> Option<u64> {
    get_cfg_field(parent, local_name).and_then(value_as_u64)
}

fn get_cfg_string_list(parent: &Map<String, Value>, local_name: &str) -> Vec<String> {
    let Some(val) = get_cfg_field(parent, local_name) else {
        return Vec::new();
    };
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if let Some(s) = val.as_str() {
        return vec![s.to_string()];
    }
    Vec::new()
}

fn record_ref(model: &mut NeutralConfig, kind: StructureKind, name: &str, context: String) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(kind, name),
        context,
        line_text: None,
    });
}

fn resolve_interface_name(base: &str, subif: Option<u32>) -> String {
    match subif {
        Some(idx) if idx > 0 && !base.contains('.') => format!("{base}.{idx}"),
        _ => base.to_string(),
    }
}

// ---------------------------------------------------------------------------
// 1. openconfig-system:system
// ---------------------------------------------------------------------------

fn parse_system(sys: &Map<String, Value>, model: &mut NeutralConfig) {
    if let Some(host) = get_cfg_str(sys, "hostname")
        && !host.trim().is_empty()
    {
        model.system.hostname = Some(host.trim().to_string());
    }

    if let Some(dns) = get_obj(sys, "dns")
        && let Some(servers) = get_obj(dns, "servers")
        && let Some(list) = get_array(servers, "server")
    {
        for entry in list {
            if let Some(obj) = entry.as_object()
                && let Some(addr) = get_cfg_str(obj, "address")
                && !addr.trim().is_empty()
            {
                let addr_s = addr.trim().to_string();
                let dns_list = &mut model.management_mut().time_and_naming.dns_servers;
                if !dns_list.iter().any(|e| e.address == addr_s) {
                    dns_list.push(hier_config_ir::DnsServerEntry {
                        address: addr_s,
                        vrf: None,
                        source_iface: None,
                    });
                }
            }
        }
    }

    if let Some(ntp) = get_obj(sys, "ntp")
        && let Some(servers) = get_obj(ntp, "servers")
        && let Some(list) = get_array(servers, "server")
    {
        for entry in list {
            if let Some(obj) = entry.as_object()
                && let Some(addr) = get_cfg_str(obj, "address")
                && !addr.trim().is_empty()
            {
                let addr_s = addr.trim().to_string();
                let ntp_list = &mut model.management_mut().time_and_naming.ntp_servers;
                if !ntp_list.iter().any(|e| e.address == addr_s) {
                    ntp_list.push(hier_config_ir::NtpServerEntry {
                        address: addr_s,
                        vrf: None,
                        source_iface: None,
                        prefer: false,
                        key_id: None,
                    });
                }
            }
        }
    }
}

fn emit_system(model: &NeutralConfig) -> Option<Value> {
    let dns_servers = model
        .management
        .as_deref()
        .map_or(&[][..], |m| m.time_and_naming.dns_servers.as_slice());
    let ntp_servers = model
        .management
        .as_deref()
        .map_or(&[][..], |m| m.time_and_naming.ntp_servers.as_slice());
    let has_any =
        model.system.hostname.is_some() || !dns_servers.is_empty() || !ntp_servers.is_empty();
    if !has_any {
        return None;
    }

    let mut sys = Map::new();
    if let Some(host) = &model.system.hostname {
        sys.insert("config".to_string(), json!({ "hostname": host }));
    }
    if !dns_servers.is_empty() {
        let servers: Vec<Value> = dns_servers
            .iter()
            .map(|entry| {
                json!({
                    "address": entry.address,
                    "config": { "address": entry.address }
                })
            })
            .collect();
        sys.insert(
            "dns".to_string(),
            json!({ "servers": { "server": servers } }),
        );
    }
    if !ntp_servers.is_empty() {
        let servers: Vec<Value> = ntp_servers
            .iter()
            .map(|entry| {
                json!({
                    "address": entry.address,
                    "config": { "address": entry.address }
                })
            })
            .collect();
        sys.insert(
            "ntp".to_string(),
            json!({ "servers": { "server": servers } }),
        );
    }
    Some(Value::Object(sys))
}

// ---------------------------------------------------------------------------
// 2. openconfig-vlan:vlans
// ---------------------------------------------------------------------------

fn parse_vlans(
    vlans_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let Some(list) = get_array(vlans_obj, "vlan") else {
        return Ok(());
    };
    for entry in list {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let raw_id = get_cfg_u64(obj, "vlan-id")
            .ok_or_else(|| OpenConfigError::new("VLAN entry missing vlan-id"))?;
        let id = u16::try_from(raw_id)
            .map_err(|_| OpenConfigError::new(format!("invalid VLAN ID: {raw_id}")))?;
        let name = get_cfg_str(obj, "name").map(str::to_string);
        let active = get_cfg_str(obj, "status")
            .is_none_or(|status| !strip_module_prefix(status).eq_ignore_ascii_case("SUSPENDED"));
        model.switching_mut().vlans.insert(
            id,
            NeutralVlan {
                id,
                name,
                active,
                extensions: None,
            },
        );
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Vlan, id.to_string()));
    }
    Ok(())
}

fn emit_vlans(model: &NeutralConfig) -> Option<Value> {
    let vlans = model.vlans()?;
    if vlans.is_empty() {
        return None;
    }
    let list: Vec<Value> = vlans
        .values()
        .map(|vlan| {
            let mut cfg = Map::new();
            cfg.insert("vlan-id".to_string(), json!(vlan.id));
            if let Some(name) = &vlan.name {
                cfg.insert("name".to_string(), json!(name));
            }
            let status = if vlan.active { "ACTIVE" } else { "SUSPENDED" };
            cfg.insert("status".to_string(), json!(status));
            json!({
                "vlan-id": vlan.id,
                "config": Value::Object(cfg)
            })
        })
        .collect();
    Some(json!({ "vlan": list }))
}

// ---------------------------------------------------------------------------
// 3. openconfig-interfaces:interfaces
// ---------------------------------------------------------------------------

fn parse_interfaces(
    ifaces_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let Some(list) = get_array(ifaces_obj, "interface") else {
        return Ok(());
    };
    for entry in list {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        parse_single_interface(obj, model)?;
    }
    Ok(())
}

fn parse_single_interface(
    obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(obj, "name")
        .ok_or_else(|| OpenConfigError::new("interface entry missing name"))?
        .to_string();

    let enabled = parse_interface_enabled(obj);
    let description = get_cfg_str(obj, "description").map(str::to_string);
    let mtu = get_cfg_u64(obj, "mtu")
        .map(|v| {
            u32::try_from(v)
                .map_err(|_| OpenConfigError::new(format!("invalid MTU {v} on interface {name}")))
        })
        .transpose()?;

    let mut iface = model
        .interfaces
        .remove(&name)
        .unwrap_or_else(|| NeutralInterface::new(name.clone()));
    iface.enabled = enabled;
    if let Some(desc) = description {
        iface.set_description(desc);
    }
    if mtu.is_some() {
        iface.mtu = mtu;
    }

    if let Some(eth) = get_obj(obj, "ethernet") {
        if let Some(agg) = get_cfg_str(eth, "aggregate-id") {
            iface.set_bundle_id(agg.to_string());
        }
        if let Some(sw) = get_obj(eth, "switched-vlan") {
            parse_switched_vlan(sw, &mut iface)?;
        }
    }

    if let Some(agg) = get_obj(obj, "aggregation")
        && let Some(sw) = get_obj(agg, "switched-vlan")
    {
        parse_switched_vlan(sw, &mut iface)?;
    }

    if let Some(routed) = get_obj(obj, "routed-vlan") {
        parse_ip_containers(routed, &mut iface)?;
    }

    let mut subinterfaces_to_insert: Vec<NeutralInterface> = Vec::new();
    if let Some(subifs_container) = get_obj(obj, "subinterfaces")
        && let Some(sub_list) = get_array(subifs_container, "subinterface")
    {
        for sub_val in sub_list {
            let Some(sub_obj) = sub_val.as_object() else {
                continue;
            };
            let raw_idx = get_cfg_u64(sub_obj, "index").unwrap_or(0);
            let idx = u32::try_from(raw_idx).map_err(|_| {
                OpenConfigError::new(format!("invalid subinterface index {raw_idx} on {name}"))
            })?;
            if idx == 0 {
                parse_subinterface_into(sub_obj, &mut iface)?;
            } else {
                let sub_name = format!("{name}.{idx}");
                let mut sub_iface = model
                    .interfaces
                    .remove(&sub_name)
                    .unwrap_or_else(|| NeutralInterface::new(sub_name));
                sub_iface.enabled = enabled && parse_interface_enabled(sub_obj);
                parse_subinterface_into(sub_obj, &mut sub_iface)?;
                subinterfaces_to_insert.push(sub_iface);
            }
        }
    }

    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, &iface.name));
    model.interfaces.insert(iface.name.clone(), iface);

    for sub in subinterfaces_to_insert {
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Interface, &sub.name));
        model.interfaces.insert(sub.name.clone(), sub);
    }
    Ok(())
}

fn parse_interface_enabled(obj: &Map<String, Value>) -> bool {
    if let Some(enabled) = get_cfg_bool(obj, "enabled") {
        return enabled;
    }
    if let Some(status) = get_cfg_str(obj, "admin-status") {
        return !strip_module_prefix(status).eq_ignore_ascii_case("DOWN");
    }
    true
}

fn parse_subinterface_into(
    sub_obj: &Map<String, Value>,
    iface: &mut NeutralInterface,
) -> Result<(), OpenConfigError> {
    if let Some(desc) = get_cfg_str(sub_obj, "description")
        && iface.description.is_none()
    {
        iface.set_description(desc.to_string());
    }
    if let Some(enabled) = get_cfg_bool(sub_obj, "enabled")
        && !enabled
    {
        iface.enabled = false;
    }
    if let Some(vlan_obj) = get_obj(sub_obj, "vlan")
        && let Some(vlan_id) = extract_subinterface_vlan_id(vlan_obj)
    {
        iface.l2_mut().access_vlan = Some(vlan_id);
    }
    parse_ip_containers(sub_obj, iface)
}

fn extract_subinterface_vlan_id(vlan_obj: &Map<String, Value>) -> Option<u16> {
    if let Some(id) = get_cfg_u64(vlan_obj, "vlan-id") {
        return u16::try_from(id).ok();
    }
    let match_obj = get_obj(vlan_obj, "match")?;
    let single = get_obj(match_obj, "single-tagged")?;
    get_cfg_u64(single, "vlan-id").and_then(|id| u16::try_from(id).ok())
}

fn parse_switched_vlan(
    sw: &Map<String, Value>,
    iface: &mut NeutralInterface,
) -> Result<(), OpenConfigError> {
    if let Some(mode) = get_cfg_str(sw, "interface-mode") {
        match strip_module_prefix(mode).to_ascii_uppercase().as_str() {
            "ACCESS" => iface.l2_mut().mode = Some(SwitchportMode::Access),
            "TRUNK" => iface.l2_mut().mode = Some(SwitchportMode::Trunk),
            _ => {}
        }
    }
    if let Some(raw) = get_cfg_u64(sw, "access-vlan") {
        let vid = u16::try_from(raw)
            .map_err(|_| OpenConfigError::new(format!("invalid access-vlan {raw}")))?;
        iface.l2_mut().access_vlan = Some(vid);
    }
    if let Some(raw) = get_cfg_u64(sw, "native-vlan") {
        let vid = u16::try_from(raw)
            .map_err(|_| OpenConfigError::new(format!("invalid native-vlan {raw}")))?;
        iface.l2_mut().native_vlan = Some(vid);
    }
    if let Some(val) = get_cfg_field(sw, "trunk-vlans")
        && let Some(arr) = val.as_array()
    {
        for item in arr {
            parse_vlan_range_item(item, &mut iface.l2_mut().allowed_vlans)?;
        }
    }
    Ok(())
}

fn parse_vlan_range_item(
    item: &Value,
    out: &mut hier_config_ir::VlanSet,
) -> Result<(), OpenConfigError> {
    if let Some(n) = item.as_u64() {
        let vid = u16::try_from(n)
            .map_err(|_| OpenConfigError::new(format!("invalid trunk VLAN ID {n}")))?;
        out.insert(vid);
        return Ok(());
    }
    let Some(s) = item.as_str() else {
        return Ok(());
    };
    let trimmed = s.trim();
    if let Some((start_s, end_s)) = trimmed.split_once("..").or_else(|| trimmed.split_once('-')) {
        let start = start_s
            .trim()
            .parse::<u16>()
            .map_err(|_| OpenConfigError::new(format!("invalid VLAN range start: {trimmed}")))?;
        let end = end_s
            .trim()
            .parse::<u16>()
            .map_err(|_| OpenConfigError::new(format!("invalid VLAN range end: {trimmed}")))?;
        if start > end {
            return Err(OpenConfigError::new(format!(
                "inverted VLAN range: {trimmed}"
            )));
        }
        for vid in start..=end {
            out.insert(vid);
        }
        return Ok(());
    }
    let vid = trimmed
        .parse::<u16>()
        .map_err(|_| OpenConfigError::new(format!("invalid trunk VLAN ID: {trimmed}")))?;
    out.insert(vid);
    Ok(())
}

fn parse_ip_containers(
    container: &Map<String, Value>,
    iface: &mut NeutralInterface,
) -> Result<(), OpenConfigError> {
    if let Some(v4) = get_obj(container, "ipv4") {
        if let Some(mtu) = get_cfg_u64(v4, "mtu")
            && iface.mtu.is_none()
        {
            iface.mtu = u32::try_from(mtu).ok();
        }
        if let Some(addrs) = get_obj(v4, "addresses")
            && let Some(list) = get_array(addrs, "address")
        {
            for entry in list {
                let Some(obj) = entry.as_object() else {
                    continue;
                };
                let prefix = parse_ipv4_address_entry(obj)?;
                if !iface.ipv4_addresses().contains(&prefix) {
                    iface.l3_mut().ipv4_addresses.push(prefix);
                }
            }
        }
    }

    if let Some(v6) = get_obj(container, "ipv6")
        && let Some(addrs) = get_obj(v6, "addresses")
        && let Some(list) = get_array(addrs, "address")
    {
        for entry in list {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let prefix = parse_ipv6_address_entry(obj)?;
            if !iface.ipv6_addresses().contains(&prefix) {
                iface.l3_mut().ipv6_addresses.push(prefix);
            }
        }
    }
    Ok(())
}

fn parse_ipv4_address_entry(obj: &Map<String, Value>) -> Result<Ipv4Prefix, OpenConfigError> {
    let raw_ip = get_cfg_str(obj, "ip")
        .ok_or_else(|| OpenConfigError::new("IPv4 address entry missing ip"))?;
    if raw_ip.contains('/') {
        return raw_ip
            .parse::<Ipv4Prefix>()
            .map_err(|e| OpenConfigError::new(format!("invalid IPv4 prefix {raw_ip}: {e}")));
    }
    let addr = raw_ip
        .parse::<Ipv4Addr>()
        .map_err(|_| OpenConfigError::new(format!("invalid IPv4 address: {raw_ip}")))?;
    let raw_len = get_cfg_u64(obj, "prefix-length").ok_or_else(|| {
        OpenConfigError::new(format!("IPv4 address {raw_ip} missing prefix-length"))
    })?;
    let len = u8::try_from(raw_len)
        .map_err(|_| OpenConfigError::new(format!("invalid IPv4 prefix-length: {raw_len}")))?;
    Ipv4Prefix::new(addr, len)
        .map_err(|e| OpenConfigError::new(format!("invalid IPv4 prefix {raw_ip}/{len}: {e}")))
}

fn parse_ipv6_address_entry(obj: &Map<String, Value>) -> Result<Ipv6Prefix, OpenConfigError> {
    let raw_ip = get_cfg_str(obj, "ip")
        .ok_or_else(|| OpenConfigError::new("IPv6 address entry missing ip"))?;
    if raw_ip.contains('/') {
        return raw_ip
            .parse::<Ipv6Prefix>()
            .map_err(|e| OpenConfigError::new(format!("invalid IPv6 prefix {raw_ip}: {e}")));
    }
    let addr = raw_ip
        .parse::<Ipv6Addr>()
        .map_err(|_| OpenConfigError::new(format!("invalid IPv6 address: {raw_ip}")))?;
    let raw_len = get_cfg_u64(obj, "prefix-length").ok_or_else(|| {
        OpenConfigError::new(format!("IPv6 address {raw_ip} missing prefix-length"))
    })?;
    let len = u8::try_from(raw_len)
        .map_err(|_| OpenConfigError::new(format!("invalid IPv6 prefix-length: {raw_len}")))?;
    Ipv6Prefix::new(addr, len)
        .map_err(|e| OpenConfigError::new(format!("invalid IPv6 prefix {raw_ip}/{len}: {e}")))
}

fn split_subinterface_name(name: &str) -> Option<(&str, u32)> {
    let (parent, suffix) = name.rsplit_once('.')?;
    if parent.is_empty() {
        return None;
    }
    let idx = suffix.parse::<u32>().ok()?;
    if idx == 0 {
        return None;
    }
    Some((parent, idx))
}

fn infer_interface_type(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("loopback") || lower.starts_with("lo") {
        return "iana-if-type:softwareLoopback";
    }
    if lower.starts_with("port-channel") || lower.starts_with("ae") || lower.starts_with("bundle") {
        return "iana-if-type:ieee8023adLag";
    }
    if lower.starts_with("vlan") || lower.starts_with("irb") || lower.starts_with("bvi") {
        return "iana-if-type:l3ipvlan";
    }
    "iana-if-type:ethernetCsmacd"
}

fn emit_interfaces(model: &NeutralConfig) -> Option<Value> {
    if model.interfaces.is_empty() {
        return None;
    }

    let mut subifs_by_parent: BTreeMap<&str, Vec<(u32, &NeutralInterface)>> = BTreeMap::new();
    let mut nested_names: BTreeSet<&str> = BTreeSet::new();

    for (name, iface) in &model.interfaces {
        if let Some((parent, idx)) = split_subinterface_name(name)
            && model.interfaces.contains_key(parent)
        {
            subifs_by_parent
                .entry(parent)
                .or_default()
                .push((idx, iface));
            nested_names.insert(name.as_str());
        }
    }

    let mut list = Vec::new();
    for (name, iface) in &model.interfaces {
        if nested_names.contains(name.as_str()) {
            continue;
        }
        let children = subifs_by_parent
            .get(name.as_str())
            .map_or(&[][..], Vec::as_slice);
        list.push(emit_single_interface(iface, children));
    }

    Some(json!({ "interface": list }))
}

fn emit_single_interface(iface: &NeutralInterface, children: &[(u32, &NeutralInterface)]) -> Value {
    let if_type = infer_interface_type(&iface.name);
    let mut cfg = Map::new();
    cfg.insert("name".to_string(), json!(iface.name));
    cfg.insert("type".to_string(), json!(if_type));
    cfg.insert("enabled".to_string(), json!(iface.enabled));
    if let Some(desc) = &iface.description {
        cfg.insert("description".to_string(), json!(desc));
    }
    if let Some(mtu) = iface.mtu {
        cfg.insert("mtu".to_string(), json!(mtu));
    }

    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(iface.name));
    obj.insert("config".to_string(), Value::Object(cfg));

    let is_lag = if_type == "iana-if-type:ieee8023adLag";
    let is_svi = if_type == "iana-if-type:l3ipvlan";

    if let Some(sw) = emit_switched_vlan(iface) {
        if is_lag {
            obj.insert(
                "openconfig-if-aggregate:aggregation".to_string(),
                json!({ "openconfig-vlan:switched-vlan": sw }),
            );
        } else {
            let mut eth = Map::new();
            if let Some(bundle) = &iface.bundle_id {
                eth.insert(
                    "config".to_string(),
                    json!({ "openconfig-if-aggregate:aggregate-id": bundle }),
                );
            }
            eth.insert("openconfig-vlan:switched-vlan".to_string(), sw);
            obj.insert(
                "openconfig-if-ethernet:ethernet".to_string(),
                Value::Object(eth),
            );
        }
    } else if let Some(bundle) = &iface.bundle_id {
        obj.insert(
            "openconfig-if-ethernet:ethernet".to_string(),
            json!({ "config": { "openconfig-if-aggregate:aggregate-id": bundle } }),
        );
    }

    if is_svi && (!iface.ipv4_addresses().is_empty() || !iface.ipv6_addresses().is_empty()) {
        let mut rv = Map::new();
        insert_ip_containers(&mut rv, iface);
        obj.insert("openconfig-vlan:routed-vlan".to_string(), Value::Object(rv));
    } else {
        let mut subifs = Vec::new();
        if !iface.ipv4_addresses().is_empty() || !iface.ipv6_addresses().is_empty() {
            subifs.push(emit_subinterface(0, iface, false));
        }
        for &(idx, child) in children {
            subifs.push(emit_subinterface(idx, child, true));
        }
        if !subifs.is_empty() {
            obj.insert(
                "subinterfaces".to_string(),
                json!({ "subinterface": subifs }),
            );
        }
    }

    Value::Object(obj)
}

fn emit_subinterface(idx: u32, iface: &NeutralInterface, include_meta: bool) -> Value {
    let mut cfg = Map::new();
    cfg.insert("index".to_string(), json!(idx));
    if include_meta {
        cfg.insert("enabled".to_string(), json!(iface.enabled));
        if let Some(desc) = &iface.description {
            cfg.insert("description".to_string(), json!(desc));
        }
    }

    let mut sub = Map::new();
    sub.insert("index".to_string(), json!(idx));
    sub.insert("config".to_string(), Value::Object(cfg));
    if include_meta && let Some(vid) = iface.access_vlan() {
        sub.insert(
            "openconfig-vlan:vlan".to_string(),
            json!({ "match": { "single-tagged": { "config": { "vlan-id": vid } } } }),
        );
    }
    insert_ip_containers(&mut sub, iface);
    Value::Object(sub)
}

fn insert_ip_containers(target: &mut Map<String, Value>, iface: &NeutralInterface) {
    if !iface.ipv4_addresses().is_empty() {
        let addrs: Vec<Value> = iface
            .ipv4_addresses()
            .iter()
            .map(|p| {
                let ip = p.addr().to_string();
                json!({
                    "ip": ip,
                    "config": { "ip": ip, "prefix-length": p.prefix_len() }
                })
            })
            .collect();
        target.insert(
            "openconfig-if-ip:ipv4".to_string(),
            json!({ "addresses": { "address": addrs } }),
        );
    }
    if !iface.ipv6_addresses().is_empty() {
        let addrs: Vec<Value> = iface
            .ipv6_addresses()
            .iter()
            .map(|p| {
                let ip = p.addr().to_string();
                json!({
                    "ip": ip,
                    "config": { "ip": ip, "prefix-length": p.prefix_len() }
                })
            })
            .collect();
        target.insert(
            "openconfig-if-ip:ipv6".to_string(),
            json!({ "addresses": { "address": addrs } }),
        );
    }
}

fn emit_switched_vlan(iface: &NeutralInterface) -> Option<Value> {
    let has_l2 = matches!(
        iface.switchport_mode(),
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) || iface.access_vlan().is_some()
        || iface.native_vlan().is_some()
        || iface.allowed_vlans().is_some();
    if !has_l2 {
        return None;
    }
    let mut cfg = Map::new();
    match iface.switchport_mode() {
        Some(SwitchportMode::Access) => {
            cfg.insert("interface-mode".to_string(), json!("ACCESS"));
        }
        Some(SwitchportMode::Trunk) => {
            cfg.insert("interface-mode".to_string(), json!("TRUNK"));
        }
        _ => {}
    }
    if let Some(vid) = iface.access_vlan() {
        cfg.insert("access-vlan".to_string(), json!(vid));
    }
    if let Some(vid) = iface.native_vlan() {
        cfg.insert("native-vlan".to_string(), json!(vid));
    }
    if let Some(allowed) = iface.allowed_vlans() {
        let vlans: Vec<Value> = allowed.iter().map(|v| json!(v)).collect();
        cfg.insert("trunk-vlans".to_string(), Value::Array(vlans));
    }
    Some(json!({ "config": Value::Object(cfg) }))
}

// ---------------------------------------------------------------------------
// 4. openconfig-network-instance:network-instances
// ---------------------------------------------------------------------------

fn parse_network_instances(
    nis_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let Some(list) = get_array(nis_obj, "network-instance") else {
        return Ok(());
    };
    for entry in list {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        parse_single_network_instance(obj, model)?;
    }
    Ok(())
}

fn parse_single_network_instance(
    ni: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let raw_name = get_cfg_str(ni, "name")
        .ok_or_else(|| OpenConfigError::new("network-instance missing name"))?;
    let ni_type = get_cfg_str(ni, "type").map(strip_module_prefix);
    let is_default =
        matches!(ni_type, Some("DEFAULT_INSTANCE")) || raw_name.eq_ignore_ascii_case(DEFAULT_VRF);

    let vrf_name = if is_default {
        DEFAULT_VRF.to_string()
    } else {
        raw_name.to_string()
    };

    if !is_default {
        let vrf = model
            .vrfs
            .entry(vrf_name.clone())
            .or_insert_with(|| NeutralVrf {
                name: vrf_name.clone(),
                ..NeutralVrf::default()
            });
        if let Some(desc) = get_cfg_str(ni, "description") {
            vrf.description = Some(desc.to_string());
        }
        if let Some(rd) = get_cfg_str(ni, "route-distinguisher") {
            vrf.route_distinguisher = Some(rd.to_string());
        }
        for rt in get_cfg_string_list(ni, "import-route-target") {
            vrf.import_route_targets.insert(rt);
        }
        for rt in get_cfg_string_list(ni, "export-route-target") {
            vrf.export_route_targets.insert(rt);
        }
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Vrf, &vrf_name));
    }

    if let Some(vlans) = get_obj(ni, "vlans") {
        parse_vlans(vlans, model)?;
    }

    parse_ni_interfaces(ni, &vrf_name, is_default, model);

    if let Some(protos) = get_obj(ni, "protocols")
        && let Some(list) = get_array(protos, "protocol")
    {
        for proto_val in list {
            let Some(proto) = proto_val.as_object() else {
                continue;
            };
            parse_ni_protocol(proto, &vrf_name, model)?;
        }
    }

    Ok(())
}

fn parse_ni_interfaces(
    ni: &Map<String, Value>,
    vrf_name: &str,
    is_default: bool,
    model: &mut NeutralConfig,
) {
    let Some(ifaces) = get_obj(ni, "interfaces") else {
        return;
    };
    let Some(list) = get_array(ifaces, "interface") else {
        return;
    };
    for entry in list {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let base = get_cfg_str(obj, "interface").or_else(|| get_cfg_str(obj, "id"));
        let Some(base_name) = base else {
            continue;
        };
        let subif = get_cfg_u64(obj, "subinterface").and_then(|v| u32::try_from(v).ok());
        let iface_name = resolve_interface_name(base_name, subif);

        if !is_default {
            let iface = model
                .interfaces
                .entry(iface_name.clone())
                .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
            iface.l3_mut().vrf = Some(vrf_name.to_string());
            record_ref(
                model,
                StructureKind::Vrf,
                vrf_name,
                format!("interface {iface_name} vrf"),
            );
        }
    }
}

fn parse_ni_protocol(
    proto: &Map<String, Value>,
    vrf_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let ident = get_cfg_str(proto, "identifier").map_or_default(strip_module_prefix);
    let proto_name = get_cfg_str(proto, "name").unwrap_or("default");

    match ident.to_ascii_uppercase().as_str() {
        "STATIC" => {
            if let Some(sr) = get_obj(proto, "static-routes") {
                parse_static_routes(sr, vrf_name, model)?;
            }
        }
        "BGP" => {
            if let Some(bgp_obj) = get_obj(proto, "bgp") {
                parse_bgp(bgp_obj, vrf_name, model)?;
            }
        }
        "OSPF" => {
            if let Some(ospf_obj) = get_obj(proto, "ospfv2") {
                parse_ospfv2(ospf_obj, vrf_name, proto_name, model)?;
            }
        }
        _ => {
            if let Some(sr) = get_obj(proto, "static-routes") {
                parse_static_routes(sr, vrf_name, model)?;
            }
            if let Some(bgp_obj) = get_obj(proto, "bgp") {
                parse_bgp(bgp_obj, vrf_name, model)?;
            }
            if let Some(ospf_obj) = get_obj(proto, "ospfv2") {
                parse_ospfv2(ospf_obj, vrf_name, proto_name, model)?;
            }
        }
    }
    Ok(())
}

fn parse_static_routes(
    sr_obj: &Map<String, Value>,
    vrf_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let Some(list) = get_array(sr_obj, "static") else {
        return Ok(());
    };
    for entry in list {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let raw_prefix = get_cfg_str(obj, "prefix")
            .ok_or_else(|| OpenConfigError::new("static route missing prefix"))?;
        let prefix = raw_prefix.parse::<IpPrefix>().map_err(|e| {
            OpenConfigError::new(format!("invalid static route prefix {raw_prefix}: {e}"))
        })?;
        let Some(next_hops_container) = get_obj(obj, "next-hops") else {
            continue;
        };
        let Some(nh_list) = get_array(next_hops_container, "next-hop") else {
            continue;
        };
        for nh_val in nh_list {
            let Some(nh_obj) = nh_val.as_object() else {
                continue;
            };
            let next_hop = parse_static_next_hop(nh_obj, raw_prefix)?;
            let admin_distance = get_cfg_u64(nh_obj, "metric")
                .or_else(|| get_cfg_u64(nh_obj, "preference"))
                .and_then(|m| u8::try_from(m).ok());
            let tag = get_cfg_u64(nh_obj, "tag").and_then(|t| u32::try_from(t).ok());
            model.routing.static_routes.push(StaticRoute {
                vrf: vrf_name.to_string(),
                prefix,
                next_hop,
                admin_distance,
                tag,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }
    }
    Ok(())
}

fn parse_static_next_hop(
    nh_obj: &Map<String, Value>,
    raw_prefix: &str,
) -> Result<StaticRouteNextHop, OpenConfigError> {
    let iface_ref = get_obj(nh_obj, "interface-ref").and_then(|ir| {
        let base = get_cfg_str(ir, "interface")?;
        let subif = get_cfg_u64(ir, "subinterface").and_then(|v| u32::try_from(v).ok());
        Some(resolve_interface_name(base, subif))
    });

    let raw_nh = get_cfg_str(nh_obj, "next-hop");
    if let Some(raw) = raw_nh {
        if let Ok(address) = raw.parse::<IpAddr>() {
            return Ok(match iface_ref {
                Some(interface) => StaticRouteNextHop::InterfaceAndIp { interface, address },
                None => StaticRouteNextHop::Ip { address },
            });
        }
        let ident = strip_module_prefix(raw);
        if ident.eq_ignore_ascii_case("DROP") {
            return Ok(StaticRouteNextHop::Discard);
        }
        if ident.eq_ignore_ascii_case("LOCAL_LINK") {
            return iface_ref
                .map(|interface| StaticRouteNextHop::Interface { interface })
                .ok_or_else(|| {
                    OpenConfigError::new(format!(
                        "static route {raw_prefix} LOCAL_LINK next-hop missing interface-ref"
                    ))
                });
        }
        return Err(OpenConfigError::new(format!(
            "invalid static route next-hop {raw} for {raw_prefix}"
        )));
    }
    iface_ref
        .map(|interface| StaticRouteNextHop::Interface { interface })
        .ok_or_else(|| {
            OpenConfigError::new(format!(
                "static route {raw_prefix} next-hop missing both next-hop and interface-ref"
            ))
        })
}

fn parse_bgp(
    bgp_obj: &Map<String, Value>,
    vrf_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let global = get_obj(bgp_obj, "global")
        .ok_or_else(|| OpenConfigError::new("BGP container missing global section"))?;
    let raw_as = get_cfg_u64(global, "as")
        .ok_or_else(|| OpenConfigError::new("BGP global missing local AS"))?;
    let local_as = u32::try_from(raw_as)
        .map_err(|_| OpenConfigError::new(format!("invalid BGP local AS: {raw_as}")))?;

    let mut proc = BgpProcess::new(local_as);
    proc.vrf = vrf_name.to_string();

    if let Some(rid_str) = get_cfg_str(global, "router-id") {
        let rid = rid_str
            .parse::<Ipv4Addr>()
            .map_err(|_| OpenConfigError::new(format!("invalid BGP router-id: {rid_str}")))?;
        proc.router_id = Some(rid);
    }

    parse_bgp_global_options(global, &mut proc);

    if let Some(pgs) = get_obj(bgp_obj, "peer-groups")
        && let Some(list) = get_array(pgs, "peer-group")
    {
        for entry in list {
            if let Some(obj) = entry.as_object() {
                parse_bgp_peer_group(obj, &mut proc, model)?;
            }
        }
    }

    if let Some(nbrs) = get_obj(bgp_obj, "neighbors")
        && let Some(list) = get_array(nbrs, "neighbor")
    {
        for entry in list {
            if let Some(obj) = entry.as_object() {
                parse_bgp_neighbor(obj, &mut proc, model)?;
            }
        }
    }

    model.routing.bgp_processes.push(proc);
    Ok(())
}

fn parse_bgp_global_options(global: &Map<String, Value>, proc: &mut BgpProcess) {
    if let Some(confed) = get_obj(global, "confederation") {
        proc.confederation_id =
            get_cfg_u64(confed, "identifier").and_then(|v| u32::try_from(v).ok());
        if let Some(val) = get_cfg_field(confed, "member-as")
            && let Some(arr) = val.as_array()
        {
            for item in arr {
                if let Some(n) = value_as_u64(item).and_then(|v| u32::try_from(v).ok()) {
                    proc.confederation_peers.push(n);
                }
            }
        }
    }

    if let Some(mp) = get_obj(global, "use-multiple-paths") {
        parse_bgp_multipath(mp, proc);
    }
    if let Some(dist) = get_obj(global, "default-route-distance") {
        proc.distance_ebgp =
            get_cfg_u64(dist, "external-route-distance").and_then(|v| u8::try_from(v).ok());
        proc.distance_ibgp =
            get_cfg_u64(dist, "internal-route-distance").and_then(|v| u8::try_from(v).ok());
    }
    if let Some(afis) = get_obj(global, "afi-safis")
        && let Some(list) = get_array(afis, "afi-safi")
    {
        for afi_val in list {
            if let Some(afi_obj) = afi_val.as_object()
                && let Some(mp) = get_obj(afi_obj, "use-multiple-paths")
            {
                parse_bgp_multipath(mp, proc);
            }
        }
    }
}

fn parse_bgp_multipath(mp: &Map<String, Value>, proc: &mut BgpProcess) {
    if let Some(ebgp) = get_obj(mp, "ebgp")
        && let Some(max_p) = get_cfg_u64(ebgp, "maximum-paths").and_then(|v| u32::try_from(v).ok())
    {
        proc.maximum_paths_ebgp = Some(max_p);
        if get_cfg_bool(ebgp, "allow-multiple-as") == Some(true) {
            proc.multipath_relax = true;
        }
    }
    if let Some(ibgp) = get_obj(mp, "ibgp")
        && let Some(max_p) = get_cfg_u64(ibgp, "maximum-paths").and_then(|v| u32::try_from(v).ok())
    {
        proc.maximum_paths_ibgp = Some(max_p);
    }
}

fn parse_bgp_peer_group(
    obj: &Map<String, Value>,
    proc: &mut BgpProcess,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(obj, "peer-group-name")
        .ok_or_else(|| OpenConfigError::new("BGP peer-group missing peer-group-name"))?
        .to_string();
    let mut pg = BgpPeerGroup::new(name.clone());

    if let Some(ras) = get_cfg_u64(obj, "peer-as") {
        pg.remote_as = Some(
            u32::try_from(ras)
                .map_err(|_| OpenConfigError::new(format!("invalid peer-as {ras} in {name}")))?,
        );
    }
    pg.local_as = get_cfg_u64(obj, "local-as").and_then(|v| u32::try_from(v).ok());
    pg.description = get_cfg_str(obj, "description").map(str::to_string);
    if let Some(en) = get_cfg_bool(obj, "enabled") {
        pg.enabled = en;
    }
    if let Some(sc) = get_cfg_str(obj, "send-community") {
        let norm = strip_module_prefix(sc).to_ascii_uppercase();
        if norm != "NONE" {
            pg.send_community = true;
        }
    }
    if let Some(rpa) = get_cfg_str(obj, "remove-private-as") {
        apply_remove_private_as(
            rpa,
            &mut pg.remove_private_as,
            &mut pg.remove_private_as_all,
            &mut pg.remove_private_as_replace_as,
        );
    }
    if let Some(transport) = get_obj(obj, "transport")
        && let Some(la) = get_cfg_str(transport, "local-address")
    {
        if let Ok(ip) = la.parse::<IpAddr>() {
            pg.local_address = Some(ip);
        } else {
            pg.update_source = Some(la.to_string());
        }
    }
    if let Some(mh) = get_obj(obj, "ebgp-multihop")
        && get_cfg_bool(mh, "enabled").unwrap_or(true)
    {
        pg.ebgp_multihop = get_cfg_u64(mh, "multihop-ttl").and_then(|v| u8::try_from(v).ok());
    }
    if let Some(rr) = get_obj(obj, "route-reflector")
        && get_cfg_bool(rr, "route-reflector-client") == Some(true)
    {
        pg.route_reflector_client = true;
    }

    let (imp, exp) = extract_bgp_apply_policy(obj);
    apply_policy_lists(
        &imp,
        &exp,
        &mut pg.import_policy,
        &mut pg.import_policy_chain,
        &mut pg.export_policy,
        &mut pg.export_policy_chain,
        model,
        &format!("bgp peer-group {name}"),
    );

    if let Some(afis) = get_obj(obj, "afi-safis")
        && let Some(list) = get_array(afis, "afi-safi")
    {
        for afi_val in list {
            if let Some(afi_obj) = afi_val.as_object() {
                let (a_imp, a_exp) = extract_bgp_apply_policy(afi_obj);
                apply_policy_lists(
                    &a_imp,
                    &a_exp,
                    &mut pg.import_policy,
                    &mut pg.import_policy_chain,
                    &mut pg.export_policy,
                    &mut pg.export_policy_chain,
                    model,
                    &format!("bgp peer-group {name} afi-safi"),
                );
                if let Some(v4) = get_obj(afi_obj, "ipv4-unicast")
                    && get_cfg_bool(v4, "send-default-route") == Some(true)
                {
                    pg.default_originate = true;
                }
            }
        }
    }

    proc.peer_groups.insert(name, pg);
    Ok(())
}

fn parse_bgp_neighbor(
    obj: &Map<String, Value>,
    proc: &mut BgpProcess,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let raw_ip = get_cfg_str(obj, "neighbor-address")
        .ok_or_else(|| OpenConfigError::new("BGP neighbor missing neighbor-address"))?;
    let peer_ip = raw_ip
        .parse::<IpAddr>()
        .map_err(|_| OpenConfigError::new(format!("invalid BGP neighbor address: {raw_ip}")))?;
    let mut nbr = BgpNeighbor::new(peer_ip);

    if let Some(ras) = get_cfg_u64(obj, "peer-as") {
        nbr.remote_as =
            Some(u32::try_from(ras).map_err(|_| {
                OpenConfigError::new(format!("invalid peer-as {ras} for {raw_ip}"))
            })?);
    }
    nbr.local_as = get_cfg_u64(obj, "local-as").and_then(|v| u32::try_from(v).ok());
    nbr.description = get_cfg_str(obj, "description").map(str::to_string);
    nbr.peer_group = get_cfg_str(obj, "peer-group").map(str::to_string);
    if let Some(en) = get_cfg_bool(obj, "enabled") {
        nbr.enabled = en;
    }
    if let Some(sc) = get_cfg_str(obj, "send-community") {
        let norm = strip_module_prefix(sc).to_ascii_uppercase();
        if norm != "NONE" {
            nbr.send_community = true;
        }
    }
    if let Some(rpa) = get_cfg_str(obj, "remove-private-as") {
        apply_remove_private_as(
            rpa,
            &mut nbr.remove_private_as,
            &mut nbr.remove_private_as_all,
            &mut nbr.remove_private_as_replace_as,
        );
    }
    if let Some(transport) = get_obj(obj, "transport")
        && let Some(la) = get_cfg_str(transport, "local-address")
    {
        if let Ok(ip) = la.parse::<IpAddr>() {
            nbr.local_address = Some(ip);
        } else {
            nbr.update_source = Some(la.to_string());
        }
    }
    if let Some(mh) = get_obj(obj, "ebgp-multihop")
        && get_cfg_bool(mh, "enabled").unwrap_or(true)
    {
        nbr.ebgp_multihop = get_cfg_u64(mh, "multihop-ttl").and_then(|v| u8::try_from(v).ok());
    }
    if let Some(rr) = get_obj(obj, "route-reflector")
        && get_cfg_bool(rr, "route-reflector-client") == Some(true)
    {
        nbr.route_reflector_client = true;
    }

    let (imp, exp) = extract_bgp_apply_policy(obj);
    apply_policy_lists(
        &imp,
        &exp,
        &mut nbr.import_policy,
        &mut nbr.import_policy_chain,
        &mut nbr.export_policy,
        &mut nbr.export_policy_chain,
        model,
        &format!("bgp neighbor {peer_ip}"),
    );

    parse_bgp_neighbor_afis(obj, peer_ip, &mut nbr, proc, model);

    if let Some(pg_name) = nbr.peer_group.clone()
        && let Some(pg) = proc.peer_groups.get(&pg_name)
    {
        nbr.apply_peer_group(pg);
    }

    proc.neighbors.insert(peer_ip, nbr);
    Ok(())
}

fn parse_bgp_neighbor_afis(
    obj: &Map<String, Value>,
    peer_ip: IpAddr,
    nbr: &mut BgpNeighbor,
    proc: &mut BgpProcess,
    model: &mut NeutralConfig,
) {
    let Some(afis) = get_obj(obj, "afi-safis") else {
        return;
    };
    let Some(list) = get_array(afis, "afi-safi") else {
        return;
    };
    for afi_val in list {
        let Some(afi_obj) = afi_val.as_object() else {
            continue;
        };
        let afi_name = get_cfg_str(afi_obj, "afi-safi-name")
            .map_or_default(strip_module_prefix)
            .to_ascii_uppercase();
        let afi_enabled = get_cfg_bool(afi_obj, "enabled");
        let (a_imp, a_exp) = extract_bgp_apply_policy(afi_obj);

        if afi_name == "IPV4_UNICAST" {
            if let Some(en) = afi_enabled {
                nbr.activated = Some(en);
            }
            apply_policy_lists(
                &a_imp,
                &a_exp,
                &mut nbr.import_policy,
                &mut nbr.import_policy_chain,
                &mut nbr.export_policy,
                &mut nbr.export_policy_chain,
                model,
                &format!("bgp neighbor {peer_ip} ipv4-unicast"),
            );
            if let Some(v4) = get_obj(afi_obj, "ipv4-unicast")
                && get_cfg_bool(v4, "send-default-route") == Some(true)
            {
                nbr.default_originate = true;
            }
        } else if afi_name == "IPV6_UNICAST"
            && afi_enabled != Some(false)
            && let IpAddr::V6(v6) = peer_ip
        {
            let v6_cfg = proc
                .ipv6_unicast
                .get_or_insert_with(BgpIpv6UnicastConfig::default);
            let v6_nbr = v6_cfg.ensure_neighbor_mut(v6);
            if let Some(p) = a_imp.first() {
                v6_nbr.route_policy_in = Some(p.clone());
                record_ref(
                    model,
                    StructureKind::RoutePolicy,
                    p,
                    format!("bgp neighbor {peer_ip} ipv6-unicast import"),
                );
            }
            if let Some(p) = a_exp.first() {
                v6_nbr.route_policy_out = Some(p.clone());
                record_ref(
                    model,
                    StructureKind::RoutePolicy,
                    p,
                    format!("bgp neighbor {peer_ip} ipv6-unicast export"),
                );
            }
        }
    }
}

fn apply_remove_private_as(raw: &str, rpa: &mut bool, all: &mut bool, replace: &mut bool) {
    match strip_module_prefix(raw).to_ascii_uppercase().as_str() {
        "PRIVATE_AS_REMOVE_ALL" => {
            *rpa = true;
            *all = true;
        }
        "PRIVATE_AS_REPLACE_ALL" => {
            *rpa = true;
            *all = true;
            *replace = true;
        }
        "PRIVATE_AS_REMOVE" => {
            *rpa = true;
        }
        _ => {}
    }
}

fn extract_bgp_apply_policy(obj: &Map<String, Value>) -> (Vec<String>, Vec<String>) {
    let Some(ap) = get_obj(obj, "apply-policy") else {
        return (Vec::new(), Vec::new());
    };
    let imp = get_cfg_string_list(ap, "import-policy");
    let exp = get_cfg_string_list(ap, "export-policy");
    (imp, exp)
}

#[allow(clippy::too_many_arguments)]
fn apply_policy_lists(
    imp: &[String],
    exp: &[String],
    import_policy: &mut Option<String>,
    import_chain: &mut Vec<String>,
    export_policy: &mut Option<String>,
    export_chain: &mut Vec<String>,
    model: &mut NeutralConfig,
    context: &str,
) {
    if !imp.is_empty() {
        *import_policy = Some(imp[0].clone());
        if imp.len() > 1 {
            *import_chain = imp.to_vec();
        }
        for p in imp {
            record_ref(
                model,
                StructureKind::RoutePolicy,
                p,
                format!("{context} import-policy"),
            );
        }
    }
    if !exp.is_empty() {
        *export_policy = Some(exp[0].clone());
        if exp.len() > 1 {
            *export_chain = exp.to_vec();
        }
        for p in exp {
            record_ref(
                model,
                StructureKind::RoutePolicy,
                p,
                format!("{context} export-policy"),
            );
        }
    }
}

fn parse_ospfv2(
    ospf_obj: &Map<String, Value>,
    vrf_name: &str,
    proto_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let mut proc = OspfProcess::new(proto_name);
    proc.vrf = vrf_name.to_string();

    if let Some(global) = get_obj(ospf_obj, "global")
        && let Some(rid_str) = get_cfg_str(global, "router-id")
    {
        let rid = rid_str
            .parse::<Ipv4Addr>()
            .map_err(|_| OpenConfigError::new(format!("invalid OSPF router-id: {rid_str}")))?;
        proc.router_id = Some(rid);
    }

    if let Some(areas_obj) = get_obj(ospf_obj, "areas")
        && let Some(area_list) = get_array(areas_obj, "area")
    {
        for area_val in area_list {
            let Some(area_obj) = area_val.as_object() else {
                continue;
            };
            let area_id = parse_ospf_area_field(area_obj)?;
            let stub = get_cfg_bool(area_obj, "stub").unwrap_or(false);
            let nssa = get_cfg_bool(area_obj, "nssa").unwrap_or(false);
            proc.areas.insert(
                area_id,
                OspfArea {
                    id: area_id,
                    stub,
                    nssa,
                },
            );

            if let Some(ifaces) = get_obj(area_obj, "interfaces")
                && let Some(iface_list) = get_array(ifaces, "interface")
            {
                for iface_val in iface_list {
                    let Some(iface_obj) = iface_val.as_object() else {
                        continue;
                    };
                    let Some(iface_id) = get_cfg_str(iface_obj, "id") else {
                        continue;
                    };
                    let iface_name = iface_id.to_string();
                    proc.interface_areas.insert(iface_name.clone(), area_id);
                    if get_cfg_bool(iface_obj, "passive") == Some(true) {
                        proc.passive_interfaces.insert(iface_name.clone());
                    }
                    if let Some(metric) =
                        get_cfg_u64(iface_obj, "metric").and_then(|v| u32::try_from(v).ok())
                    {
                        proc.interface_costs.insert(iface_name, metric);
                    }
                }
            }
        }
    }

    model.routing.ospf_processes.push(proc);
    Ok(())
}

fn parse_ospf_area_field(area_obj: &Map<String, Value>) -> Result<u32, OpenConfigError> {
    if let Some(s) = get_cfg_str(area_obj, "identifier") {
        return parse_ospf_area(s)
            .ok_or_else(|| OpenConfigError::new(format!("invalid OSPF area identifier: {s}")));
    }
    if let Some(n) = get_cfg_u64(area_obj, "identifier") {
        return u32::try_from(n)
            .map_err(|_| OpenConfigError::new(format!("invalid OSPF area identifier: {n}")));
    }
    Err(OpenConfigError::new("OSPF area missing identifier"))
}

fn emit_network_instances(model: &NeutralConfig) -> Option<Value> {
    let mut vrf_names: BTreeSet<String> = BTreeSet::new();
    for vrf in model.vrfs.keys() {
        vrf_names.insert(vrf.clone());
    }
    let has_default_data = model
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == DEFAULT_VRF)
        || model
            .routing
            .bgp_processes
            .iter()
            .any(|p| p.vrf == DEFAULT_VRF)
        || model
            .routing
            .ospf_processes
            .iter()
            .any(|p| p.vrf == DEFAULT_VRF);
    if has_default_data {
        vrf_names.insert(DEFAULT_VRF.to_string());
    }
    for r in &model.routing.static_routes {
        vrf_names.insert(r.vrf.clone());
    }
    for p in &model.routing.bgp_processes {
        vrf_names.insert(p.vrf.clone());
    }
    for p in &model.routing.ospf_processes {
        vrf_names.insert(p.vrf.clone());
    }

    if vrf_names.is_empty() {
        return None;
    }

    let list: Vec<Value> = vrf_names
        .iter()
        .map(|vrf_name| emit_single_network_instance(vrf_name, model))
        .collect();
    Some(json!({ "network-instance": list }))
}

fn emit_single_network_instance(vrf_name: &str, model: &NeutralConfig) -> Value {
    let is_default = vrf_name == DEFAULT_VRF;
    let ni_type = if is_default {
        "openconfig-network-instance-types:DEFAULT_INSTANCE"
    } else {
        "openconfig-network-instance-types:L3VRF"
    };

    let mut cfg = Map::new();
    cfg.insert("name".to_string(), json!(vrf_name));
    cfg.insert("type".to_string(), json!(ni_type));
    if let Some(vrf) = model.vrfs.get(vrf_name) {
        if let Some(desc) = &vrf.description {
            cfg.insert("description".to_string(), json!(desc));
        }
        if let Some(rd) = &vrf.route_distinguisher {
            cfg.insert("route-distinguisher".to_string(), json!(rd));
        }
        if !vrf.import_route_targets.is_empty() {
            cfg.insert(
                "import-route-target".to_string(),
                json!(vrf.import_route_targets),
            );
        }
        if !vrf.export_route_targets.is_empty() {
            cfg.insert(
                "export-route-target".to_string(),
                json!(vrf.export_route_targets),
            );
        }
    }

    let mut ni = Map::new();
    ni.insert("name".to_string(), json!(vrf_name));
    ni.insert("config".to_string(), Value::Object(cfg));

    if !is_default {
        let bound: Vec<Value> = model
            .interfaces
            .values()
            .filter(|i| i.vrf() == Some(vrf_name))
            .map(|i| {
                let (base, sub) = split_subinterface_name(&i.name)
                    .filter(|(p, _)| model.interfaces.contains_key(*p))
                    .map_or((i.name.as_str(), 0), |(p, idx)| (p, idx));
                json!({
                    "id": i.name,
                    "config": { "id": i.name, "interface": base, "subinterface": sub }
                })
            })
            .collect();
        if !bound.is_empty() {
            ni.insert("interfaces".to_string(), json!({ "interface": bound }));
        }
    }

    let mut protocols = Vec::new();
    if let Some(sr_proto) = emit_static_protocol(vrf_name, model) {
        protocols.push(sr_proto);
    }
    for bgp in model
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == vrf_name)
    {
        protocols.push(emit_bgp_protocol(bgp));
    }
    for ospf in model
        .routing
        .ospf_processes
        .iter()
        .filter(|p| p.vrf == vrf_name)
    {
        protocols.push(emit_ospf_protocol(ospf));
    }
    if !protocols.is_empty() {
        ni.insert("protocols".to_string(), json!({ "protocol": protocols }));
    }

    Value::Object(ni)
}

fn emit_static_protocol(vrf_name: &str, model: &NeutralConfig) -> Option<Value> {
    let mut by_prefix: BTreeMap<IpPrefix, Vec<&StaticRoute>> = BTreeMap::new();
    for route in model
        .routing
        .static_routes
        .iter()
        .filter(|r| r.vrf == vrf_name)
    {
        by_prefix.entry(route.prefix).or_default().push(route);
    }
    if by_prefix.is_empty() {
        return None;
    }

    let statics: Vec<Value> = by_prefix
        .into_iter()
        .map(|(prefix, routes)| {
            let prefix_str = prefix.to_string();
            let nhs: Vec<Value> = routes
                .into_iter()
                .enumerate()
                .map(|(idx, route)| emit_static_next_hop(idx, route))
                .collect();
            json!({
                "prefix": prefix_str,
                "config": { "prefix": prefix_str },
                "next-hops": { "next-hop": nhs }
            })
        })
        .collect();

    Some(json!({
        "identifier": "openconfig-policy-types:STATIC",
        "name": "DEFAULT",
        "config": {
            "identifier": "openconfig-policy-types:STATIC",
            "name": "DEFAULT"
        },
        "static-routes": { "static": statics }
    }))
}

fn emit_static_next_hop(idx: usize, route: &StaticRoute) -> Value {
    let index = idx.to_string();
    let mut cfg = Map::new();
    cfg.insert("index".to_string(), json!(index));
    if let Some(ad) = route.admin_distance {
        cfg.insert("metric".to_string(), json!(ad));
    }
    if let Some(tag) = route.tag {
        cfg.insert("tag".to_string(), json!(tag));
    }

    let mut nh_obj = Map::new();
    nh_obj.insert("index".to_string(), json!(index));
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => {
            cfg.insert("next-hop".to_string(), json!(address.to_string()));
        }
        StaticRouteNextHop::Interface { interface } => {
            cfg.insert(
                "next-hop".to_string(),
                json!("openconfig-local-routing:LOCAL_LINK"),
            );
            nh_obj.insert(
                "interface-ref".to_string(),
                json!({ "config": { "interface": interface } }),
            );
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            cfg.insert("next-hop".to_string(), json!(address.to_string()));
            nh_obj.insert(
                "interface-ref".to_string(),
                json!({ "config": { "interface": interface } }),
            );
        }
        StaticRouteNextHop::Discard => {
            cfg.insert(
                "next-hop".to_string(),
                json!("openconfig-local-routing:DROP"),
            );
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            cfg.insert("next-hop".to_string(), json!(vrf));
        }
    }
    nh_obj.insert("config".to_string(), Value::Object(cfg));
    Value::Object(nh_obj)
}

fn emit_bgp_protocol(bgp: &BgpProcess) -> Value {
    let mut global_cfg = Map::new();
    global_cfg.insert("as".to_string(), json!(bgp.local_as));
    if let Some(rid) = bgp.router_id {
        global_cfg.insert("router-id".to_string(), json!(rid.to_string()));
    }
    let mut global = Map::new();
    global.insert("config".to_string(), Value::Object(global_cfg));

    if bgp.confederation_id.is_some() || !bgp.confederation_peers.is_empty() {
        let mut c_cfg = Map::new();
        if let Some(cid) = bgp.confederation_id {
            c_cfg.insert("identifier".to_string(), json!(cid));
        }
        if !bgp.confederation_peers.is_empty() {
            c_cfg.insert("member-as".to_string(), json!(bgp.confederation_peers));
        }
        global.insert(
            "confederation".to_string(),
            json!({ "config": Value::Object(c_cfg) }),
        );
    }

    if bgp.maximum_paths_ebgp.is_some() || bgp.maximum_paths_ibgp.is_some() {
        let mut mp = Map::new();
        if let Some(ebgp) = bgp.maximum_paths_ebgp {
            let mut e_cfg = Map::new();
            e_cfg.insert("maximum-paths".to_string(), json!(ebgp));
            if bgp.multipath_relax {
                e_cfg.insert("allow-multiple-as".to_string(), json!(true));
            }
            mp.insert(
                "ebgp".to_string(),
                json!({ "config": Value::Object(e_cfg) }),
            );
        }
        if let Some(ibgp) = bgp.maximum_paths_ibgp {
            mp.insert(
                "ibgp".to_string(),
                json!({ "config": { "maximum-paths": ibgp } }),
            );
        }
        global.insert("use-multiple-paths".to_string(), Value::Object(mp));
    }

    if bgp.distance_ebgp.is_some() || bgp.distance_ibgp.is_some() {
        let mut d_cfg = Map::new();
        if let Some(e) = bgp.distance_ebgp {
            d_cfg.insert("external-route-distance".to_string(), json!(e));
        }
        if let Some(i) = bgp.distance_ibgp {
            d_cfg.insert("internal-route-distance".to_string(), json!(i));
        }
        global.insert(
            "default-route-distance".to_string(),
            json!({ "config": Value::Object(d_cfg) }),
        );
    }

    let mut bgp_map = Map::new();
    bgp_map.insert("global".to_string(), Value::Object(global));

    if !bgp.peer_groups.is_empty() {
        let pgs: Vec<Value> = bgp.peer_groups.values().map(emit_bgp_peer_group).collect();
        bgp_map.insert("peer-groups".to_string(), json!({ "peer-group": pgs }));
    }
    if !bgp.neighbors.is_empty() {
        let nbrs: Vec<Value> = bgp
            .neighbors
            .values()
            .map(|n| emit_bgp_neighbor(n, bgp.ipv6_unicast.as_ref()))
            .collect();
        bgp_map.insert("neighbors".to_string(), json!({ "neighbor": nbrs }));
    }

    json!({
        "identifier": "openconfig-policy-types:BGP",
        "name": "BGP",
        "config": {
            "identifier": "openconfig-policy-types:BGP",
            "name": "BGP"
        },
        "bgp": Value::Object(bgp_map)
    })
}

fn emit_bgp_peer_group(pg: &BgpPeerGroup) -> Value {
    let mut cfg = Map::new();
    cfg.insert("peer-group-name".to_string(), json!(pg.name));
    if let Some(ras) = pg.remote_as {
        cfg.insert("peer-as".to_string(), json!(ras));
    }
    if let Some(las) = pg.local_as {
        cfg.insert("local-as".to_string(), json!(las));
    }
    if let Some(desc) = &pg.description {
        cfg.insert("description".to_string(), json!(desc));
    }
    cfg.insert("enabled".to_string(), json!(pg.enabled));
    if pg.send_community {
        cfg.insert("send-community".to_string(), json!("STANDARD"));
    }
    if let Some(rpa) = format_remove_private_as(
        pg.remove_private_as,
        pg.remove_private_as_all,
        pg.remove_private_as_replace_as,
    ) {
        cfg.insert("remove-private-as".to_string(), json!(rpa));
    }

    let mut obj = Map::new();
    obj.insert("peer-group-name".to_string(), json!(pg.name));
    obj.insert("config".to_string(), Value::Object(cfg));
    insert_bgp_common_sections(
        &mut obj,
        pg.local_address,
        pg.update_source.as_deref(),
        pg.ebgp_multihop,
        pg.route_reflector_client,
        pg.import_policy.as_deref(),
        &pg.import_policy_chain,
        pg.export_policy.as_deref(),
        &pg.export_policy_chain,
    );
    if pg.default_originate {
        obj.insert(
            "afi-safis".to_string(),
            json!({
                "afi-safi": [{
                    "afi-safi-name": "openconfig-bgp-types:IPV4_UNICAST",
                    "config": { "afi-safi-name": "openconfig-bgp-types:IPV4_UNICAST", "enabled": true },
                    "ipv4-unicast": { "config": { "send-default-route": true } }
                }]
            }),
        );
    }
    Value::Object(obj)
}

fn emit_bgp_neighbor(nbr: &BgpNeighbor, v6_cfg: Option<&BgpIpv6UnicastConfig>) -> Value {
    let ip_str = nbr.peer_ip.to_string();
    let mut cfg = Map::new();
    cfg.insert("neighbor-address".to_string(), json!(ip_str));
    if let Some(ras) = nbr.remote_as {
        cfg.insert("peer-as".to_string(), json!(ras));
    }
    if let Some(las) = nbr.local_as {
        cfg.insert("local-as".to_string(), json!(las));
    }
    if let Some(desc) = &nbr.description {
        cfg.insert("description".to_string(), json!(desc));
    }
    if let Some(pg) = &nbr.peer_group {
        cfg.insert("peer-group".to_string(), json!(pg));
    }
    cfg.insert("enabled".to_string(), json!(nbr.enabled));
    if nbr.send_community {
        cfg.insert("send-community".to_string(), json!("STANDARD"));
    }
    if let Some(rpa) = format_remove_private_as(
        nbr.remove_private_as,
        nbr.remove_private_as_all,
        nbr.remove_private_as_replace_as,
    ) {
        cfg.insert("remove-private-as".to_string(), json!(rpa));
    }

    let mut obj = Map::new();
    obj.insert("neighbor-address".to_string(), json!(ip_str));
    obj.insert("config".to_string(), Value::Object(cfg));
    insert_bgp_common_sections(
        &mut obj,
        nbr.local_address,
        nbr.update_source.as_deref(),
        nbr.ebgp_multihop,
        nbr.route_reflector_client,
        nbr.import_policy.as_deref(),
        &nbr.import_policy_chain,
        nbr.export_policy.as_deref(),
        &nbr.export_policy_chain,
    );

    let mut afis = Vec::new();
    if nbr.activated.is_some() || nbr.default_originate {
        let mut v4_afi = Map::new();
        v4_afi.insert(
            "afi-safi-name".to_string(),
            json!("openconfig-bgp-types:IPV4_UNICAST"),
        );
        v4_afi.insert(
            "config".to_string(),
            json!({
                "afi-safi-name": "openconfig-bgp-types:IPV4_UNICAST",
                "enabled": nbr.activated.unwrap_or(true)
            }),
        );
        if nbr.default_originate {
            v4_afi.insert(
                "ipv4-unicast".to_string(),
                json!({ "config": { "send-default-route": true } }),
            );
        }
        afis.push(Value::Object(v4_afi));
    }
    if let IpAddr::V6(v6) = nbr.peer_ip
        && let Some(v6_nbr) = v6_cfg.and_then(|c| c.neighbor(v6))
    {
        let mut v6_afi = Map::new();
        v6_afi.insert(
            "afi-safi-name".to_string(),
            json!("openconfig-bgp-types:IPV6_UNICAST"),
        );
        v6_afi.insert(
            "config".to_string(),
            json!({
                "afi-safi-name": "openconfig-bgp-types:IPV6_UNICAST",
                "enabled": true
            }),
        );
        let mut ap_cfg = Map::new();
        if let Some(pin) = &v6_nbr.route_policy_in {
            ap_cfg.insert("import-policy".to_string(), json!([pin]));
        }
        if let Some(pout) = &v6_nbr.route_policy_out {
            ap_cfg.insert("export-policy".to_string(), json!([pout]));
        }
        if !ap_cfg.is_empty() {
            v6_afi.insert(
                "apply-policy".to_string(),
                json!({ "config": Value::Object(ap_cfg) }),
            );
        }
        afis.push(Value::Object(v6_afi));
    }
    if !afis.is_empty() {
        obj.insert("afi-safis".to_string(), json!({ "afi-safi": afis }));
    }

    Value::Object(obj)
}

const fn format_remove_private_as(rpa: bool, all: bool, replace: bool) -> Option<&'static str> {
    if !rpa {
        return None;
    }
    if replace {
        return Some("openconfig-bgp-types:PRIVATE_AS_REPLACE_ALL");
    }
    if all {
        return Some("openconfig-bgp-types:PRIVATE_AS_REMOVE_ALL");
    }
    Some("openconfig-bgp-types:PRIVATE_AS_REMOVE")
}

#[allow(clippy::too_many_arguments)]
fn insert_bgp_common_sections(
    obj: &mut Map<String, Value>,
    local_address: Option<IpAddr>,
    update_source: Option<&str>,
    ebgp_multihop: Option<u8>,
    rr_client: bool,
    import_policy: Option<&str>,
    import_chain: &[String],
    export_policy: Option<&str>,
    export_chain: &[String],
) {
    if let Some(la) = local_address {
        obj.insert(
            "transport".to_string(),
            json!({ "config": { "local-address": la.to_string() } }),
        );
    } else if let Some(us) = update_source {
        obj.insert(
            "transport".to_string(),
            json!({ "config": { "local-address": us } }),
        );
    }
    if let Some(ttl) = ebgp_multihop {
        obj.insert(
            "ebgp-multihop".to_string(),
            json!({ "config": { "enabled": true, "multihop-ttl": ttl } }),
        );
    }
    if rr_client {
        obj.insert(
            "route-reflector".to_string(),
            json!({ "config": { "route-reflector-client": true } }),
        );
    }
    let mut ap_cfg = Map::new();
    if !import_chain.is_empty() {
        ap_cfg.insert("import-policy".to_string(), json!(import_chain));
    } else if let Some(p) = import_policy {
        ap_cfg.insert("import-policy".to_string(), json!([p]));
    }
    if !export_chain.is_empty() {
        ap_cfg.insert("export-policy".to_string(), json!(export_chain));
    } else if let Some(p) = export_policy {
        ap_cfg.insert("export-policy".to_string(), json!([p]));
    }
    if !ap_cfg.is_empty() {
        obj.insert(
            "apply-policy".to_string(),
            json!({ "config": Value::Object(ap_cfg) }),
        );
    }
}

fn emit_ospf_protocol(ospf: &OspfProcess) -> Value {
    let mut global_cfg = Map::new();
    if let Some(rid) = ospf.router_id {
        global_cfg.insert("router-id".to_string(), json!(rid.to_string()));
    }

    let mut area_ids: BTreeSet<u32> = ospf.areas.keys().copied().collect();
    for &area in ospf.interface_areas.values() {
        area_ids.insert(area);
    }

    let areas: Vec<Value> = area_ids
        .into_iter()
        .map(|area_id| {
            let area_str = format_ospf_area_dotted(area_id);
            let mut a_cfg = Map::new();
            a_cfg.insert("identifier".to_string(), json!(area_str));
            if let Some(meta) = ospf.areas.get(&area_id) {
                if meta.stub {
                    a_cfg.insert("stub".to_string(), json!(true));
                }
                if meta.nssa {
                    a_cfg.insert("nssa".to_string(), json!(true));
                }
            }
            let ifaces: Vec<Value> = ospf
                .interface_areas
                .iter()
                .filter(|&(_, &aid)| aid == area_id)
                .map(|(iface_name, _)| {
                    let mut i_cfg = Map::new();
                    i_cfg.insert("id".to_string(), json!(iface_name));
                    if ospf.passive_interfaces.contains(iface_name) {
                        i_cfg.insert("passive".to_string(), json!(true));
                    }
                    if let Some(cost) = ospf.interface_costs.get(iface_name) {
                        i_cfg.insert("metric".to_string(), json!(cost));
                    }
                    json!({
                        "id": iface_name,
                        "config": Value::Object(i_cfg)
                    })
                })
                .collect();
            let mut area_obj = Map::new();
            area_obj.insert("identifier".to_string(), json!(area_str));
            area_obj.insert("config".to_string(), Value::Object(a_cfg));
            if !ifaces.is_empty() {
                area_obj.insert("interfaces".to_string(), json!({ "interface": ifaces }));
            }
            Value::Object(area_obj)
        })
        .collect();

    let mut ospfv2 = Map::new();
    if !global_cfg.is_empty() {
        ospfv2.insert(
            "global".to_string(),
            json!({ "config": Value::Object(global_cfg) }),
        );
    }
    if !areas.is_empty() {
        ospfv2.insert("areas".to_string(), json!({ "area": areas }));
    }

    json!({
        "identifier": "openconfig-policy-types:OSPF",
        "name": ospf.process_id,
        "config": {
            "identifier": "openconfig-policy-types:OSPF",
            "name": ospf.process_id
        },
        "ospfv2": Value::Object(ospfv2)
    })
}

// ---------------------------------------------------------------------------
// 5. openconfig-acl:acl
// ---------------------------------------------------------------------------

fn parse_acl(
    acl_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    if let Some(sets) = get_obj(acl_obj, "acl-sets")
        && let Some(list) = get_array(sets, "acl-set")
    {
        for entry in list {
            if let Some(obj) = entry.as_object() {
                parse_acl_set(obj, model)?;
            }
        }
    }

    if let Some(ifaces) = get_obj(acl_obj, "interfaces")
        && let Some(list) = get_array(ifaces, "interface")
    {
        for entry in list {
            if let Some(obj) = entry.as_object() {
                parse_acl_interface_binding(obj, model);
            }
        }
    }
    Ok(())
}

fn parse_acl_set(
    set_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(set_obj, "name")
        .ok_or_else(|| OpenConfigError::new("ACL set missing name"))?
        .to_string();
    let acl_type = get_cfg_str(set_obj, "type").map_or("ACL_IPV4", strip_module_prefix);
    let entries = get_obj(set_obj, "acl-entries")
        .and_then(|e| get_array(e, "acl-entry"))
        .unwrap_or(&[]);

    if acl_type.eq_ignore_ascii_case("ACL_IPV6") {
        let mut lines = Vec::new();
        for entry_val in entries {
            if let Some(entry_obj) = entry_val.as_object() {
                lines.push(parse_ipv6_acl_entry(entry_obj)?);
            }
        }
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Ipv6Acl, &name));
        model
            .security_mut()
            .ipv6_acls
            .insert(name.clone(), Ipv6AccessList { name, lines });
    } else {
        let mut lines = Vec::new();
        for entry_val in entries {
            if let Some(entry_obj) = entry_val.as_object() {
                lines.push(parse_ipv4_acl_entry(entry_obj)?);
            }
        }
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::Ipv4Acl, &name));
        model
            .security_mut()
            .ipv4_acls
            .insert(name.clone(), IpAccessList { name, lines });
    }
    Ok(())
}

fn parse_ipv4_acl_entry(entry: &Map<String, Value>) -> Result<AclLine, OpenConfigError> {
    let sequence = get_cfg_u64(entry, "sequence-id").and_then(|v| u32::try_from(v).ok());
    let name = get_cfg_str(entry, "description").map(str::to_string);
    let (action, log) = parse_acl_actions(entry);

    let mut protocol = IpProtocol::Any;
    let mut src_prefix = None;
    let mut dst_prefix = None;
    if let Some(v4) = get_obj(entry, "ipv4") {
        if let Some(src) = get_cfg_str(v4, "source-address") {
            src_prefix =
                Some(src.parse::<Ipv4Prefix>().map_err(|e| {
                    OpenConfigError::new(format!("invalid ACL IPv4 src {src}: {e}"))
                })?);
        }
        if let Some(dst) = get_cfg_str(v4, "destination-address") {
            dst_prefix =
                Some(dst.parse::<Ipv4Prefix>().map_err(|e| {
                    OpenConfigError::new(format!("invalid ACL IPv4 dst {dst}: {e}"))
                })?);
        }
        if let Some(p) = get_cfg_field(v4, "protocol") {
            protocol = parse_oc_protocol(p)?;
        }
    }

    let transport = parse_acl_transport(entry)?;
    let (icmp_type, icmp_code) = parse_acl_icmp(entry);

    Ok(AclLine {
        name,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: transport.src_ports,
        dst_ports: transport.dst_ports,
        tcp_flags: transport.tcp_flags,
        icmp_type,
        icmp_code,
        log,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn parse_ipv6_acl_entry(entry: &Map<String, Value>) -> Result<Ipv6AclLine, OpenConfigError> {
    let sequence = get_cfg_u64(entry, "sequence-id").and_then(|v| u32::try_from(v).ok());
    let name = get_cfg_str(entry, "description").map(str::to_string);
    let (action, log) = parse_acl_actions(entry);

    let mut protocol = IpProtocol::Any;
    let mut src_prefix = None;
    let mut dst_prefix = None;
    if let Some(v6) = get_obj(entry, "ipv6") {
        if let Some(src) = get_cfg_str(v6, "source-address") {
            src_prefix =
                Some(src.parse::<Ipv6Prefix>().map_err(|e| {
                    OpenConfigError::new(format!("invalid ACL IPv6 src {src}: {e}"))
                })?);
        }
        if let Some(dst) = get_cfg_str(v6, "destination-address") {
            dst_prefix =
                Some(dst.parse::<Ipv6Prefix>().map_err(|e| {
                    OpenConfigError::new(format!("invalid ACL IPv6 dst {dst}: {e}"))
                })?);
        }
        if let Some(p) = get_cfg_field(v6, "protocol") {
            protocol = parse_oc_protocol(p)?;
        }
    }

    let transport = parse_acl_transport(entry)?;
    let (icmp_type, icmp_code) = parse_acl_icmp(entry);

    Ok(Ipv6AclLine {
        name,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports: transport.src_ports,
        dst_ports: transport.dst_ports,
        tcp_flags: transport.tcp_flags,
        icmp_type,
        icmp_code,
        log,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    })
}

fn parse_acl_actions(entry: &Map<String, Value>) -> (AclAction, bool) {
    let Some(actions) = get_obj(entry, "actions") else {
        return (AclAction::Deny, false);
    };
    let action = match get_cfg_str(actions, "forwarding-action")
        .map(strip_module_prefix)
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("ACCEPT") => AclAction::Permit,
        _ => AclAction::Deny,
    };
    let log = get_cfg_str(actions, "log-action")
        .map(strip_module_prefix)
        .is_some_and(|l| l.eq_ignore_ascii_case("LOG_SYSLOG"));
    (action, log)
}

fn parse_oc_protocol(val: &Value) -> Result<IpProtocol, OpenConfigError> {
    if let Some(n) = val.as_u64() {
        let num = u8::try_from(n)
            .map_err(|_| OpenConfigError::new(format!("invalid IP protocol number: {n}")))?;
        return Ok(IpProtocol::from_number(num));
    }
    let Some(s) = val.as_str() else {
        return Ok(IpProtocol::Any);
    };
    let norm = strip_module_prefix(s).to_ascii_uppercase();
    match norm.as_str() {
        "IP_TCP" | "TCP" => Ok(IpProtocol::Tcp),
        "IP_UDP" | "UDP" => Ok(IpProtocol::Udp),
        "IP_ICMP" | "ICMP" => Ok(IpProtocol::Icmp),
        "IP_ICMPV6" | "ICMPV6" => Ok(IpProtocol::Icmpv6),
        "IP_GRE" | "GRE" => Ok(IpProtocol::Gre),
        "IP_OSPF" | "OSPF" => Ok(IpProtocol::Ospf),
        "IP_IGMP" | "IGMP" => Ok(IpProtocol::Igmp),
        "IP_AUTH" | "AH" => Ok(IpProtocol::Ah),
        "IP_ESP" | "ESP" => Ok(IpProtocol::Esp),
        "ANY" => Ok(IpProtocol::Any),
        other => other
            .parse::<u8>()
            .map(IpProtocol::from_number)
            .map_err(|_| OpenConfigError::new(format!("unknown OpenConfig IP protocol: {s}"))),
    }
}

struct ParsedAclTransport {
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    tcp_flags: Option<TcpFlags>,
}

fn parse_acl_transport(entry: &Map<String, Value>) -> Result<ParsedAclTransport, OpenConfigError> {
    let Some(tr) = get_obj(entry, "transport") else {
        return Ok(ParsedAclTransport {
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
        });
    };
    let mut src_ports = Vec::new();
    if let Some(sp) = get_cfg_field(tr, "source-port")
        && let Some(range) = parse_oc_port(sp)?
    {
        src_ports.push(range);
    }
    let mut dst_ports = Vec::new();
    if let Some(dp) = get_cfg_field(tr, "destination-port")
        && let Some(range) = parse_oc_port(dp)?
    {
        dst_ports.push(range);
    }
    let tcp_flags = parse_oc_tcp_flags(tr);
    Ok(ParsedAclTransport {
        src_ports,
        dst_ports,
        tcp_flags,
    })
}

fn parse_oc_port(val: &Value) -> Result<Option<PortRange>, OpenConfigError> {
    if let Some(n) = val.as_u64() {
        let port =
            u16::try_from(n).map_err(|_| OpenConfigError::new(format!("invalid L4 port: {n}")))?;
        return Ok(Some(PortRange::single(port)));
    }
    let Some(s) = val.as_str() else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("ANY") {
        return Ok(None);
    }
    if let Some((lo_s, hi_s)) = trimmed.split_once("..").or_else(|| trimmed.split_once('-')) {
        let lo = lo_s
            .trim()
            .parse::<u16>()
            .map_err(|_| OpenConfigError::new(format!("invalid port range start: {trimmed}")))?;
        let hi = hi_s
            .trim()
            .parse::<u16>()
            .map_err(|_| OpenConfigError::new(format!("invalid port range end: {trimmed}")))?;
        let range = PortRange::new(lo, hi)
            .map_err(|e| OpenConfigError::new(format!("invalid port range {trimmed}: {e}")))?;
        return Ok(Some(range));
    }
    let port = trimmed
        .parse::<u16>()
        .map_err(|_| OpenConfigError::new(format!("invalid L4 port: {trimmed}")))?;
    Ok(Some(PortRange::single(port)))
}

fn parse_oc_tcp_flags(tr: &Map<String, Value>) -> Option<TcpFlags> {
    let flags = get_cfg_string_list(tr, "tcp-flags");
    if flags.is_empty() {
        return None;
    }
    let mut bits = 0u8;
    for flag in flags {
        match strip_module_prefix(&flag).to_ascii_uppercase().as_str() {
            "TCP_FIN" | "FIN" => bits |= TcpFlags::FIN,
            "TCP_SYN" | "SYN" => bits |= TcpFlags::SYN,
            "TCP_RST" | "RST" => bits |= TcpFlags::RST,
            "TCP_PSH" | "PSH" => bits |= TcpFlags::PSH,
            "TCP_ACK" | "ACK" => bits |= TcpFlags::ACK,
            "TCP_URG" | "URG" => bits |= TcpFlags::URG,
            "TCP_ECE" | "ECE" => bits |= TcpFlags::ECE,
            "TCP_CWR" | "CWR" => bits |= TcpFlags::CWR,
            _ => {}
        }
    }
    if bits == 0 {
        None
    } else {
        Some(TcpFlags::require_all(bits))
    }
}

fn parse_acl_icmp(entry: &Map<String, Value>) -> (Option<u8>, Option<u8>) {
    let Some(icmp) = get_obj(entry, "icmp") else {
        return (None, None);
    };
    let icmp_type = get_cfg_u64(icmp, "type").and_then(|v| u8::try_from(v).ok());
    let icmp_code = get_cfg_u64(icmp, "code").and_then(|v| u8::try_from(v).ok());
    (icmp_type, icmp_code)
}

fn parse_acl_interface_binding(obj: &Map<String, Value>, model: &mut NeutralConfig) {
    let iface_name = get_obj(obj, "interface-ref")
        .and_then(|ir| {
            let base = get_cfg_str(ir, "interface")?;
            let sub = get_cfg_u64(ir, "subinterface").and_then(|v| u32::try_from(v).ok());
            Some(resolve_interface_name(base, sub))
        })
        .or_else(|| get_cfg_str(obj, "id").map(str::to_string));
    let Some(iface_name) = iface_name else {
        return;
    };

    if let Some(in_sets) = get_obj(obj, "ingress-acl-sets")
        && let Some(list) = get_array(in_sets, "ingress-acl-set")
    {
        for item in list {
            if let Some(set) = item.as_object()
                && let Some(set_name) = get_cfg_str(set, "set-name")
            {
                let is_v6 = get_cfg_str(set, "type")
                    .map(strip_module_prefix)
                    .is_some_and(|t| t.eq_ignore_ascii_case("ACL_IPV6"));
                let iface = model
                    .interfaces
                    .entry(iface_name.clone())
                    .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
                if is_v6 {
                    iface.security_mut().ingress_ipv6_acl = Some(set_name.to_string());
                    record_ref(
                        model,
                        StructureKind::Ipv6Acl,
                        set_name,
                        format!("interface {iface_name} ingress_ipv6_acl"),
                    );
                } else {
                    iface.security_mut().ingress_ipv4_acl = Some(set_name.to_string());
                    record_ref(
                        model,
                        StructureKind::Ipv4Acl,
                        set_name,
                        format!("interface {iface_name} ingress_ipv4_acl"),
                    );
                }
            }
        }
    }

    if let Some(out_sets) = get_obj(obj, "egress-acl-sets")
        && let Some(list) = get_array(out_sets, "egress-acl-set")
    {
        for item in list {
            if let Some(set) = item.as_object()
                && let Some(set_name) = get_cfg_str(set, "set-name")
            {
                let is_v6 = get_cfg_str(set, "type")
                    .map(strip_module_prefix)
                    .is_some_and(|t| t.eq_ignore_ascii_case("ACL_IPV6"));
                let iface = model
                    .interfaces
                    .entry(iface_name.clone())
                    .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
                if is_v6 {
                    iface.security_mut().egress_ipv6_acl = Some(set_name.to_string());
                    record_ref(
                        model,
                        StructureKind::Ipv6Acl,
                        set_name,
                        format!("interface {iface_name} egress_ipv6_acl"),
                    );
                } else {
                    iface.security_mut().egress_ipv4_acl = Some(set_name.to_string());
                    record_ref(
                        model,
                        StructureKind::Ipv4Acl,
                        set_name,
                        format!("interface {iface_name} egress_ipv4_acl"),
                    );
                }
            }
        }
    }
}

fn emit_acl(model: &NeutralConfig) -> Option<Value> {
    let has_bindings = model.interfaces.values().any(|i| {
        i.ingress_ipv4_acl().is_some()
            || i.egress_ipv4_acl().is_some()
            || i.ingress_ipv6_acl().is_some()
            || i.egress_ipv6_acl().is_some()
    });
    let empty_v4 = BTreeMap::new();
    let empty_v6 = BTreeMap::new();
    let ipv4_acls = model.ipv4_acls().unwrap_or(&empty_v4);
    let ipv6_acls = model.ipv6_acls().unwrap_or(&empty_v6);
    if ipv4_acls.is_empty() && ipv6_acls.is_empty() && !has_bindings {
        return None;
    }

    let mut acl_obj = Map::new();
    let mut sets = Vec::new();
    for acl in ipv4_acls.values() {
        let entries: Vec<Value> = acl
            .lines
            .iter()
            .enumerate()
            .map(|(idx, line)| emit_ipv4_acl_entry(idx, line))
            .collect();
        sets.push(json!({
            "name": acl.name,
            "type": "openconfig-acl:ACL_IPV4",
            "config": { "name": acl.name, "type": "openconfig-acl:ACL_IPV4" },
            "acl-entries": { "acl-entry": entries }
        }));
    }
    for acl in ipv6_acls.values() {
        let entries: Vec<Value> = acl
            .lines
            .iter()
            .enumerate()
            .map(|(idx, line)| emit_ipv6_acl_entry(idx, line))
            .collect();
        sets.push(json!({
            "name": acl.name,
            "type": "openconfig-acl:ACL_IPV6",
            "config": { "name": acl.name, "type": "openconfig-acl:ACL_IPV6" },
            "acl-entries": { "acl-entry": entries }
        }));
    }
    if !sets.is_empty() {
        acl_obj.insert("acl-sets".to_string(), json!({ "acl-set": sets }));
    }

    let mut bindings = Vec::new();
    for iface in model.interfaces.values() {
        if let Some(binding) = emit_acl_interface_binding(iface, model) {
            bindings.push(binding);
        }
    }
    if !bindings.is_empty() {
        acl_obj.insert("interfaces".to_string(), json!({ "interface": bindings }));
    }

    Some(Value::Object(acl_obj))
}

fn emit_ipv4_acl_entry(idx: usize, line: &AclLine) -> Value {
    let seq = line
        .sequence
        .unwrap_or_else(|| u32::try_from(idx + 1).map_or(u32::MAX, |n| n.saturating_mul(10)));
    let mut cfg = Map::new();
    cfg.insert("sequence-id".to_string(), json!(seq));
    if let Some(desc) = &line.name {
        cfg.insert("description".to_string(), json!(desc));
    }

    let mut entry = Map::new();
    entry.insert("sequence-id".to_string(), json!(seq));
    entry.insert("config".to_string(), Value::Object(cfg));

    let mut v4_cfg = Map::new();
    if let Some(src) = line.src_prefix {
        v4_cfg.insert("source-address".to_string(), json!(src.to_string()));
    }
    if let Some(dst) = line.dst_prefix {
        v4_cfg.insert("destination-address".to_string(), json!(dst.to_string()));
    }
    if let Some(proto_val) = emit_oc_protocol(line.protocol) {
        v4_cfg.insert("protocol".to_string(), proto_val);
    }
    if !v4_cfg.is_empty() {
        entry.insert(
            "ipv4".to_string(),
            json!({ "config": Value::Object(v4_cfg) }),
        );
    }

    insert_acl_transport_and_actions(
        &mut entry,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.action,
        line.log,
    );
    Value::Object(entry)
}

fn emit_ipv6_acl_entry(idx: usize, line: &Ipv6AclLine) -> Value {
    let seq = line
        .sequence
        .unwrap_or_else(|| u32::try_from(idx + 1).map_or(u32::MAX, |n| n.saturating_mul(10)));
    let mut cfg = Map::new();
    cfg.insert("sequence-id".to_string(), json!(seq));
    if let Some(desc) = &line.name {
        cfg.insert("description".to_string(), json!(desc));
    }

    let mut entry = Map::new();
    entry.insert("sequence-id".to_string(), json!(seq));
    entry.insert("config".to_string(), Value::Object(cfg));

    let mut v6_cfg = Map::new();
    if let Some(src) = line.src_prefix {
        v6_cfg.insert("source-address".to_string(), json!(src.to_string()));
    }
    if let Some(dst) = line.dst_prefix {
        v6_cfg.insert("destination-address".to_string(), json!(dst.to_string()));
    }
    if let Some(proto_val) = emit_oc_protocol(line.protocol) {
        v6_cfg.insert("protocol".to_string(), proto_val);
    }
    if !v6_cfg.is_empty() {
        entry.insert(
            "ipv6".to_string(),
            json!({ "config": Value::Object(v6_cfg) }),
        );
    }

    insert_acl_transport_and_actions(
        &mut entry,
        &line.src_ports,
        &line.dst_ports,
        line.tcp_flags,
        line.icmp_type,
        line.icmp_code,
        line.action,
        line.log,
    );
    Value::Object(entry)
}

#[allow(clippy::too_many_arguments)]
fn insert_acl_transport_and_actions(
    entry: &mut Map<String, Value>,
    src_ports: &[PortRange],
    dst_ports: &[PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    action: AclAction,
    log: bool,
) {
    let mut tr_cfg = Map::new();
    if let Some(sp) = src_ports.first() {
        tr_cfg.insert("source-port".to_string(), emit_oc_port(*sp));
    }
    if let Some(dp) = dst_ports.first() {
        tr_cfg.insert("destination-port".to_string(), emit_oc_port(*dp));
    }
    if let Some(flags) = tcp_flags {
        let names = emit_oc_tcp_flags(flags);
        if !names.is_empty() {
            tr_cfg.insert("tcp-flags".to_string(), json!(names));
        }
    }
    if !tr_cfg.is_empty() {
        entry.insert(
            "transport".to_string(),
            json!({ "config": Value::Object(tr_cfg) }),
        );
    }

    if icmp_type.is_some() || icmp_code.is_some() {
        let mut icmp_cfg = Map::new();
        if let Some(t) = icmp_type {
            icmp_cfg.insert("type".to_string(), json!(t));
        }
        if let Some(c) = icmp_code {
            icmp_cfg.insert("code".to_string(), json!(c));
        }
        entry.insert(
            "icmp".to_string(),
            json!({ "config": Value::Object(icmp_cfg) }),
        );
    }

    let mut act_cfg = Map::new();
    let fwd = match action {
        AclAction::Permit => "openconfig-acl:ACCEPT",
        AclAction::Deny => "openconfig-acl:DROP",
    };
    act_cfg.insert("forwarding-action".to_string(), json!(fwd));
    if log {
        act_cfg.insert("log-action".to_string(), json!("openconfig-acl:LOG_SYSLOG"));
    }
    entry.insert(
        "actions".to_string(),
        json!({ "config": Value::Object(act_cfg) }),
    );
}

fn emit_oc_protocol(proto: IpProtocol) -> Option<Value> {
    match proto {
        IpProtocol::Any => None,
        IpProtocol::Tcp => Some(json!("openconfig-packet-match-types:IP_TCP")),
        IpProtocol::Udp => Some(json!("openconfig-packet-match-types:IP_UDP")),
        IpProtocol::Icmp => Some(json!("openconfig-packet-match-types:IP_ICMP")),
        IpProtocol::Icmpv6 => Some(json!("openconfig-packet-match-types:IP_ICMPV6")),
        IpProtocol::Gre => Some(json!("openconfig-packet-match-types:IP_GRE")),
        IpProtocol::Ospf => Some(json!("openconfig-packet-match-types:IP_OSPF")),
        IpProtocol::Igmp => Some(json!("openconfig-packet-match-types:IP_IGMP")),
        IpProtocol::Ah => Some(json!("openconfig-packet-match-types:IP_AUTH")),
        IpProtocol::Esp => Some(json!(50)),
        IpProtocol::Number(n) => Some(json!(n)),
    }
}

fn emit_oc_port(range: PortRange) -> Value {
    if range.start() == range.end() {
        json!(range.start())
    } else {
        json!(format!("{}..{}", range.start(), range.end()))
    }
}

fn emit_oc_tcp_flags(flags: TcpFlags) -> Vec<&'static str> {
    let mut out = Vec::new();
    let bits = flags.value & flags.mask;
    if bits & TcpFlags::FIN != 0 {
        out.push("openconfig-packet-match-types:TCP_FIN");
    }
    if bits & TcpFlags::SYN != 0 {
        out.push("openconfig-packet-match-types:TCP_SYN");
    }
    if bits & TcpFlags::RST != 0 {
        out.push("openconfig-packet-match-types:TCP_RST");
    }
    if bits & TcpFlags::PSH != 0 {
        out.push("openconfig-packet-match-types:TCP_PSH");
    }
    if bits & TcpFlags::ACK != 0 {
        out.push("openconfig-packet-match-types:TCP_ACK");
    }
    if bits & TcpFlags::URG != 0 {
        out.push("openconfig-packet-match-types:TCP_URG");
    }
    if bits & TcpFlags::ECE != 0 {
        out.push("openconfig-packet-match-types:TCP_ECE");
    }
    if bits & TcpFlags::CWR != 0 {
        out.push("openconfig-packet-match-types:TCP_CWR");
    }
    out
}

fn emit_acl_interface_binding(iface: &NeutralInterface, model: &NeutralConfig) -> Option<Value> {
    let mut ingress = Vec::new();
    if let Some(name) = iface.ingress_ipv4_acl() {
        ingress.push(json!({
            "set-name": name,
            "type": "openconfig-acl:ACL_IPV4",
            "config": { "set-name": name, "type": "openconfig-acl:ACL_IPV4" }
        }));
    }
    if let Some(name) = iface.ingress_ipv6_acl() {
        ingress.push(json!({
            "set-name": name,
            "type": "openconfig-acl:ACL_IPV6",
            "config": { "set-name": name, "type": "openconfig-acl:ACL_IPV6" }
        }));
    }

    let mut egress = Vec::new();
    if let Some(name) = iface.egress_ipv4_acl() {
        egress.push(json!({
            "set-name": name,
            "type": "openconfig-acl:ACL_IPV4",
            "config": { "set-name": name, "type": "openconfig-acl:ACL_IPV4" }
        }));
    }
    if let Some(name) = iface.egress_ipv6_acl() {
        egress.push(json!({
            "set-name": name,
            "type": "openconfig-acl:ACL_IPV6",
            "config": { "set-name": name, "type": "openconfig-acl:ACL_IPV6" }
        }));
    }

    if ingress.is_empty() && egress.is_empty() {
        return None;
    }

    let (base, sub) = split_subinterface_name(&iface.name)
        .filter(|(p, _)| model.interfaces.contains_key(*p))
        .map_or((iface.name.as_str(), 0), |(p, idx)| (p, idx));

    let mut obj = Map::new();
    obj.insert("id".to_string(), json!(iface.name));
    obj.insert("config".to_string(), json!({ "id": iface.name }));
    obj.insert(
        "interface-ref".to_string(),
        json!({ "config": { "interface": base, "subinterface": sub } }),
    );
    if !ingress.is_empty() {
        obj.insert(
            "ingress-acl-sets".to_string(),
            json!({ "ingress-acl-set": ingress }),
        );
    }
    if !egress.is_empty() {
        obj.insert(
            "egress-acl-sets".to_string(),
            json!({ "egress-acl-set": egress }),
        );
    }
    Some(Value::Object(obj))
}

// ---------------------------------------------------------------------------
// 6. openconfig-routing-policy:routing-policy
// ---------------------------------------------------------------------------

fn parse_routing_policy(
    rp_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    if let Some(ds) = get_obj(rp_obj, "defined-sets") {
        if let Some(ps_obj) = get_obj(ds, "prefix-sets")
            && let Some(list) = get_array(ps_obj, "prefix-set")
        {
            for entry in list {
                if let Some(obj) = entry.as_object() {
                    parse_prefix_set(obj, model)?;
                }
            }
        }
        if let Some(bgp_ds) = get_obj(ds, "bgp-defined-sets") {
            parse_bgp_defined_sets(bgp_ds, model);
        }
    }

    if let Some(pds) = get_obj(rp_obj, "policy-definitions")
        && let Some(list) = get_array(pds, "policy-definition")
    {
        for entry in list {
            if let Some(obj) = entry.as_object() {
                parse_policy_definition(obj, model)?;
            }
        }
    }
    Ok(())
}

fn parse_prefix_set(
    ps_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(ps_obj, "name")
        .ok_or_else(|| OpenConfigError::new("prefix-set missing name"))?
        .to_string();
    let mut entries = Vec::new();
    if let Some(pfxs) = get_obj(ps_obj, "prefixes")
        && let Some(list) = get_array(pfxs, "prefix")
    {
        for (idx, p_val) in list.iter().enumerate() {
            let Some(prefix_entry) = p_val.as_object() else {
                continue;
            };
            let raw_pfx = get_cfg_str(prefix_entry, "ip-prefix").ok_or_else(|| {
                OpenConfigError::new(format!("prefix-set {name} missing ip-prefix"))
            })?;
            let prefix = raw_pfx.parse::<IpPrefix>().map_err(|e| {
                OpenConfigError::new(format!(
                    "invalid prefix {raw_pfx} in prefix-set {name}: {e}"
                ))
            })?;
            let (min_prefix_len, max_prefix_len) =
                parse_masklength_range(get_cfg_str(prefix_entry, "masklength-range"))?;
            let sequence = u32::try_from(idx + 1).ok().map(|n| n.saturating_mul(10));
            entries.push(PrefixListEntry {
                sequence,
                action: AclAction::Permit,
                prefix,
                min_prefix_len,
                max_prefix_len,
            });
        }
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::PrefixList, &name));
    model
        .policy_mut()
        .prefix_lists
        .insert(name.clone(), PrefixList { name, entries });
    Ok(())
}

fn parse_masklength_range(raw: Option<&str>) -> Result<(Option<u8>, Option<u8>), OpenConfigError> {
    let Some(s) = raw else {
        return Ok((None, None));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("exact") {
        return Ok((None, None));
    }
    let Some((lo_s, hi_s)) = trimmed.split_once("..") else {
        return Err(OpenConfigError::new(format!(
            "invalid masklength-range: {trimmed}"
        )));
    };
    let lo = lo_s
        .trim()
        .parse::<u8>()
        .map_err(|_| OpenConfigError::new(format!("invalid masklength-range min: {trimmed}")))?;
    let hi = hi_s
        .trim()
        .parse::<u8>()
        .map_err(|_| OpenConfigError::new(format!("invalid masklength-range max: {trimmed}")))?;
    Ok((Some(lo), Some(hi)))
}

fn parse_bgp_defined_sets(bgp_ds: &Map<String, Value>, model: &mut NeutralConfig) {
    if let Some(csets) = get_obj(bgp_ds, "community-sets")
        && let Some(list) = get_array(csets, "community-set")
    {
        for entry in list {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(name) = get_cfg_str(obj, "community-set-name") else {
                continue;
            };
            let members = get_cfg_string_list(obj, "community-member");
            let entries = members
                .into_iter()
                .map(|m| CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![m],
                })
                .collect();
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::CommunityList, name));
            model.policy_mut().community_lists.insert(
                name.to_string(),
                CommunityList {
                    name: name.to_string(),
                    expanded: false,
                    entries,
                },
            );
        }
    }

    if let Some(asets) = get_obj(bgp_ds, "as-path-sets")
        && let Some(list) = get_array(asets, "as-path-set")
    {
        for entry in list {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(name) = get_cfg_str(obj, "as-path-set-name") else {
                continue;
            };
            let members = get_cfg_string_list(obj, "as-path-set-member");
            let entries = members
                .into_iter()
                .map(|regex| AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex,
                })
                .collect();
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::AsPathAccessList, name));
            model.policy_mut().as_path_lists.insert(
                name.to_string(),
                AsPathAccessList {
                    name: name.to_string(),
                    entries,
                },
            );
        }
    }
}

fn parse_policy_definition(
    pd_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(pd_obj, "name")
        .ok_or_else(|| OpenConfigError::new("policy-definition missing name"))?
        .to_string();
    let mut statements = Vec::new();
    if let Some(stmts_obj) = get_obj(pd_obj, "statements")
        && let Some(list) = get_array(stmts_obj, "statement")
    {
        for stmt_val in list {
            if let Some(stmt_obj) = stmt_val.as_object() {
                statements.push(parse_policy_statement(stmt_obj, &name, model)?);
            }
        }
    }
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::RoutePolicy, &name));
    model
        .policy_mut()
        .route_policies
        .insert(name.clone(), RoutePolicy { name, statements });
    Ok(())
}

fn parse_policy_statement(
    stmt_obj: &Map<String, Value>,
    policy_name: &str,
    model: &mut NeutralConfig,
) -> Result<RoutePolicyStatement, OpenConfigError> {
    let stmt_name = get_cfg_str(stmt_obj, "name").map(str::to_string);
    let action = parse_policy_result(stmt_obj);
    let mut stmt = RoutePolicyStatement::new(action);
    stmt.name = stmt_name;

    if let Some(conds) = get_obj(stmt_obj, "conditions") {
        parse_policy_conditions(conds, policy_name, &mut stmt, model);
    }
    if let Some(actions) = get_obj(stmt_obj, "actions") {
        parse_policy_bgp_actions(actions, &mut stmt)?;
    }

    Ok(stmt)
}

fn parse_policy_result(stmt_obj: &Map<String, Value>) -> RoutePolicyAction {
    let Some(actions) = get_obj(stmt_obj, "actions") else {
        return RoutePolicyAction::Permit;
    };
    match get_cfg_str(actions, "policy-result")
        .map(strip_module_prefix)
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("REJECT_ROUTE") => RoutePolicyAction::Deny,
        _ => RoutePolicyAction::Permit,
    }
}

fn parse_policy_conditions(
    conds: &Map<String, Value>,
    policy_name: &str,
    stmt: &mut RoutePolicyStatement,
    model: &mut NeutralConfig,
) {
    if let Some(call) = get_cfg_str(conds, "call-policy") {
        stmt.call_policy = Some(call.to_string());
        record_ref(
            model,
            StructureKind::RoutePolicy,
            call,
            format!("route-policy {policy_name} call-policy"),
        );
    }
    if let Some(mps) = get_obj(conds, "match-prefix-set")
        && let Some(ps_name) = get_cfg_str(mps, "prefix-set")
    {
        let invert = get_cfg_str(mps, "match-set-options")
            .map(strip_module_prefix)
            .is_some_and(|o| o.eq_ignore_ascii_case("INVERT"));
        if invert {
            stmt.match_not_prefix_lists.push(ps_name.to_string());
        } else {
            stmt.match_prefix_lists.push(ps_name.to_string());
        }
        record_ref(
            model,
            StructureKind::PrefixList,
            ps_name,
            format!("route-policy {policy_name} match-prefix-set"),
        );
    }
    if let Some(mi) = get_obj(conds, "match-interface")
        && let Some(iface) = get_cfg_str(mi, "interface")
    {
        stmt.match_interfaces.push(iface.to_string());
    }
    if let Some(bgp_c) = get_obj(conds, "bgp-conditions") {
        if let Some(mcs) = get_obj(bgp_c, "match-community-set")
            && let Some(cs_name) = get_cfg_str(mcs, "community-set")
        {
            stmt.match_communities.push(cs_name.to_string());
            record_ref(
                model,
                StructureKind::CommunityList,
                cs_name,
                format!("route-policy {policy_name} match-community-set"),
            );
        }
        if let Some(mas) = get_obj(bgp_c, "match-as-path-set")
            && let Some(as_name) = get_cfg_str(mas, "as-path-set")
        {
            stmt.match_as_path_lists.push(as_name.to_string());
            record_ref(
                model,
                StructureKind::AsPathAccessList,
                as_name,
                format!("route-policy {policy_name} match-as-path-set"),
            );
        }
    }
}

fn parse_policy_bgp_actions(
    actions: &Map<String, Value>,
    stmt: &mut RoutePolicyStatement,
) -> Result<(), OpenConfigError> {
    let Some(bgp_a) = get_obj(actions, "bgp-actions") else {
        return Ok(());
    };
    stmt.set_local_preference =
        get_cfg_u64(bgp_a, "set-local-pref").and_then(|v| u32::try_from(v).ok());
    stmt.set_metric = get_cfg_u64(bgp_a, "set-med").and_then(|v| u32::try_from(v).ok());

    if let Some(nh) = get_cfg_str(bgp_a, "set-next-hop")
        && let Ok(ip) = nh.parse::<IpAddr>()
    {
        stmt.set_next_hop = Some(ip);
    }
    if let Some(orig) = get_cfg_str(bgp_a, "set-route-origin") {
        stmt.set_origin = match strip_module_prefix(orig).to_ascii_uppercase().as_str() {
            "IGP" => Some(BgpOrigin::Igp),
            "EGP" => Some(BgpOrigin::Egp),
            "INCOMPLETE" => Some(BgpOrigin::Incomplete),
            _ => None,
        };
    }
    if let Some(prepend) = get_obj(bgp_a, "set-as-path-prepend")
        && let Some(raw_asn) = get_cfg_u64(prepend, "asn")
    {
        let asn = u32::try_from(raw_asn)
            .map_err(|_| OpenConfigError::new(format!("invalid prepend ASN: {raw_asn}")))?;
        let repeat = get_cfg_u64(prepend, "repeat-n").unwrap_or(1);
        let count = usize::try_from(repeat).unwrap_or(1).min(32);
        for _ in 0..count {
            stmt.set_as_path_prepend.push(asn);
        }
    }
    if let Some(sc) = get_obj(bgp_a, "set-community") {
        let opt = get_cfg_str(sc, "options")
            .map_or("ADD", strip_module_prefix)
            .to_ascii_uppercase();
        let comms =
            get_obj(sc, "inline").map_or_default(|inl| get_cfg_string_list(inl, "communities"));
        match opt.as_str() {
            "REPLACE" => stmt.set_communities.extend(comms),
            "REMOVE" => stmt.delete_communities.extend(comms),
            _ => stmt.add_communities.extend(comms),
        }
    }
    Ok(())
}

fn emit_routing_policy(model: &NeutralConfig) -> Option<Value> {
    if model.policy.prefix_lists.is_empty()
        && model.policy.community_lists.is_empty()
        && model.policy.as_path_lists.is_empty()
        && model.policy.route_policies.is_empty()
    {
        return None;
    }

    let mut rp = Map::new();
    let mut defined_sets = Map::new();

    if let Some(psets) = emit_prefix_sets(model) {
        defined_sets.insert("prefix-sets".to_string(), psets);
    }
    if let Some(bgp_ds) = emit_bgp_defined_sets(model) {
        defined_sets.insert("openconfig-bgp-policy:bgp-defined-sets".to_string(), bgp_ds);
    }
    if !defined_sets.is_empty() {
        rp.insert("defined-sets".to_string(), Value::Object(defined_sets));
    }

    if !model.policy.route_policies.is_empty() {
        let pds: Vec<Value> = model
            .policy
            .route_policies
            .values()
            .map(emit_policy_definition)
            .collect();
        rp.insert(
            "policy-definitions".to_string(),
            json!({ "policy-definition": pds }),
        );
    }

    Some(Value::Object(rp))
}

fn emit_prefix_sets(model: &NeutralConfig) -> Option<Value> {
    if model.policy.prefix_lists.is_empty() {
        return None;
    }
    let psets: Vec<Value> = model
        .policy
        .prefix_lists
        .values()
        .map(|pl| {
            let prefixes: Vec<Value> = pl
                .entries
                .iter()
                .map(|e| {
                    let pfx_str = e.prefix.to_string();
                    let mask_range = match (e.min_prefix_len, e.max_prefix_len) {
                        (Some(lo), Some(hi)) => format!("{lo}..{hi}"),
                        (Some(lo), None) => {
                            let max = if e.prefix.is_ipv4() { 32 } else { 128 };
                            format!("{lo}..{max}")
                        }
                        (None, Some(hi)) => format!("{}..{hi}", e.prefix.prefix_len()),
                        (None, None) => "exact".to_string(),
                    };
                    json!({
                        "ip-prefix": pfx_str,
                        "masklength-range": mask_range,
                        "config": {
                            "ip-prefix": pfx_str,
                            "masklength-range": mask_range
                        }
                    })
                })
                .collect();
            json!({
                "name": pl.name,
                "config": { "name": pl.name },
                "prefixes": { "prefix": prefixes }
            })
        })
        .collect();
    Some(json!({ "prefix-set": psets }))
}

fn emit_bgp_defined_sets(model: &NeutralConfig) -> Option<Value> {
    if model.policy.community_lists.is_empty() && model.policy.as_path_lists.is_empty() {
        return None;
    }
    let mut bgp_ds = Map::new();
    if !model.policy.community_lists.is_empty() {
        let csets: Vec<Value> = model
            .policy
            .community_lists
            .values()
            .map(|cl| {
                let members: Vec<&str> = cl
                    .entries
                    .iter()
                    .flat_map(|e| e.communities.iter().map(String::as_str))
                    .collect();
                json!({
                    "community-set-name": cl.name,
                    "config": {
                        "community-set-name": cl.name,
                        "community-member": members
                    }
                })
            })
            .collect();
        bgp_ds.insert(
            "community-sets".to_string(),
            json!({ "community-set": csets }),
        );
    }
    if !model.policy.as_path_lists.is_empty() {
        let asets: Vec<Value> = model
            .policy
            .as_path_lists
            .values()
            .map(|al| {
                let members: Vec<&str> = al.entries.iter().map(|e| e.regex.as_str()).collect();
                json!({
                    "as-path-set-name": al.name,
                    "config": {
                        "as-path-set-name": al.name,
                        "as-path-set-member": members
                    }
                })
            })
            .collect();
        bgp_ds.insert("as-path-sets".to_string(), json!({ "as-path-set": asets }));
    }
    Some(Value::Object(bgp_ds))
}

fn emit_policy_definition(policy: &RoutePolicy) -> Value {
    let stmts: Vec<Value> = policy
        .statements
        .iter()
        .enumerate()
        .map(|(idx, s)| emit_policy_statement(idx, s))
        .collect();
    json!({
        "name": policy.name,
        "config": { "name": policy.name },
        "statements": { "statement": stmts }
    })
}

fn emit_policy_statement(idx: usize, stmt: &RoutePolicyStatement) -> Value {
    let name = stmt
        .name
        .clone()
        .unwrap_or_else(|| format!("term-{}", (idx + 1) * 10));

    let conds = emit_policy_conditions(stmt);
    let actions = emit_policy_actions(stmt);

    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(name));
    obj.insert("config".to_string(), json!({ "name": name }));
    if !conds.is_empty() {
        obj.insert("conditions".to_string(), Value::Object(conds));
    }
    obj.insert("actions".to_string(), Value::Object(actions));
    Value::Object(obj)
}

fn emit_policy_conditions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let mut conds = Map::new();
    if let Some(call) = &stmt.call_policy {
        conds.insert("config".to_string(), json!({ "call-policy": call }));
    }
    if let Some(ps) = stmt.match_prefix_lists.first() {
        conds.insert(
            "match-prefix-set".to_string(),
            json!({ "config": { "prefix-set": ps, "match-set-options": "ANY" } }),
        );
    } else if let Some(ps) = stmt.match_not_prefix_lists.first() {
        conds.insert(
            "match-prefix-set".to_string(),
            json!({ "config": { "prefix-set": ps, "match-set-options": "INVERT" } }),
        );
    }
    if let Some(iface) = stmt.match_interfaces.first() {
        conds.insert(
            "match-interface".to_string(),
            json!({ "config": { "interface": iface } }),
        );
    }
    let mut bgp_c = Map::new();
    if let Some(cs) = stmt.match_communities.first() {
        bgp_c.insert(
            "match-community-set".to_string(),
            json!({ "config": { "community-set": cs } }),
        );
    }
    if let Some(al) = stmt.match_as_path_lists.first() {
        bgp_c.insert(
            "match-as-path-set".to_string(),
            json!({ "config": { "as-path-set": al } }),
        );
    }
    if !bgp_c.is_empty() {
        conds.insert(
            "openconfig-bgp-policy:bgp-conditions".to_string(),
            Value::Object(bgp_c),
        );
    }
    conds
}

fn emit_policy_actions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let result = match stmt.action {
        RoutePolicyAction::Permit => "ACCEPT_ROUTE",
        RoutePolicyAction::Deny => "REJECT_ROUTE",
    };
    let mut actions = Map::new();
    actions.insert("config".to_string(), json!({ "policy-result": result }));

    let bgp_a = emit_policy_bgp_actions(stmt);
    if !bgp_a.is_empty() {
        actions.insert(
            "openconfig-bgp-policy:bgp-actions".to_string(),
            Value::Object(bgp_a),
        );
    }
    actions
}

fn emit_policy_bgp_actions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let mut bgp_a_cfg = Map::new();
    if let Some(lp) = stmt.set_local_preference {
        bgp_a_cfg.insert("set-local-pref".to_string(), json!(lp));
    }
    if let Some(med) = stmt.set_metric {
        bgp_a_cfg.insert("set-med".to_string(), json!(med));
    }
    if let Some(nh) = stmt.set_next_hop {
        bgp_a_cfg.insert("set-next-hop".to_string(), json!(nh.to_string()));
    }
    if let Some(orig) = stmt.set_origin {
        let orig_str = match orig {
            BgpOrigin::Igp => "IGP",
            BgpOrigin::Egp => "EGP",
            BgpOrigin::Incomplete => "INCOMPLETE",
        };
        bgp_a_cfg.insert("set-route-origin".to_string(), json!(orig_str));
    }

    let mut bgp_a = Map::new();
    if !bgp_a_cfg.is_empty() {
        bgp_a.insert("config".to_string(), Value::Object(bgp_a_cfg));
    }
    if let Some(&asn) = stmt.set_as_path_prepend.first() {
        bgp_a.insert(
            "set-as-path-prepend".to_string(),
            json!({ "config": { "asn": asn, "repeat-n": stmt.set_as_path_prepend.len() } }),
        );
    }
    if let Some((opt, comms)) = select_community_action(stmt) {
        bgp_a.insert(
            "set-community".to_string(),
            json!({
                "config": { "method": "INLINE", "options": opt },
                "inline": { "config": { "communities": comms } }
            }),
        );
    }
    bgp_a
}

fn select_community_action(stmt: &RoutePolicyStatement) -> Option<(&'static str, &[String])> {
    if !stmt.set_communities.is_empty() {
        return Some(("REPLACE", &stmt.set_communities));
    }
    if !stmt.add_communities.is_empty() {
        return Some(("ADD", &stmt.add_communities));
    }
    if !stmt.delete_communities.is_empty() {
        return Some(("REMOVE", &stmt.delete_communities));
    }
    None
}
