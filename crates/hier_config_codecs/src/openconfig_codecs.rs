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
    put_opt(&mut root, "openconfig-system:system", emit_system(model));
    put_opt(
        &mut root,
        "openconfig-interfaces:interfaces",
        emit_interfaces(model),
    );
    put_opt(&mut root, "openconfig-vlan:vlans", emit_vlans(model));
    put_opt(
        &mut root,
        "openconfig-network-instance:network-instances",
        emit_network_instances(model),
    );
    put_opt(&mut root, "openconfig-acl:acl", emit_acl(model));
    put_opt(
        &mut root,
        "openconfig-routing-policy:routing-policy",
        emit_routing_policy(model),
    );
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

fn get_cfg_u8(parent: &Map<String, Value>, local_name: &str) -> Option<u8> {
    get_cfg_u64(parent, local_name).and_then(|v| u8::try_from(v).ok())
}

fn get_cfg_u16(parent: &Map<String, Value>, local_name: &str) -> Option<u16> {
    get_cfg_u64(parent, local_name).and_then(|v| u16::try_from(v).ok())
}

fn get_cfg_u32(parent: &Map<String, Value>, local_name: &str) -> Option<u32> {
    get_cfg_u64(parent, local_name).and_then(|v| u32::try_from(v).ok())
}

fn array_objs<'a>(
    map: &'a Map<String, Value>,
    item_key: &str,
) -> impl Iterator<Item = &'a Map<String, Value>> {
    get_array(map, item_key)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

fn nested_objs<'a>(
    parent: &'a Map<String, Value>,
    container_key: &str,
    item_key: &str,
) -> impl Iterator<Item = &'a Map<String, Value>> {
    get_obj(parent, container_key)
        .and_then(|c| get_array(c, item_key))
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
}

fn put(map: &mut Map<String, Value>, key: &str, val: impl Into<Value>) {
    map.insert(key.to_string(), val.into());
}

fn put_opt<T: Into<Value>>(map: &mut Map<String, Value>, key: &str, val: Option<T>) {
    if let Some(v) = val {
        map.insert(key.to_string(), v.into());
    }
}

fn put_opt_display<T: fmt::Display>(map: &mut Map<String, Value>, key: &str, val: Option<T>) {
    if let Some(v) = val {
        map.insert(key.to_string(), Value::String(v.to_string()));
    }
}

fn put_if(map: &mut Map<String, Value>, key: &str, cond: bool, val: impl Into<Value>) {
    if cond {
        map.insert(key.to_string(), val.into());
    }
}

fn put_cfg(parent: &mut Map<String, Value>, key: &str, cfg: Map<String, Value>) {
    if !cfg.is_empty() {
        parent.insert(key.to_string(), json!({ "config": Value::Object(cfg) }));
    }
}

fn put_list(parent: &mut Map<String, Value>, container: &str, item: &str, items: Vec<Value>) {
    if !items.is_empty() {
        let mut inner = Map::new();
        inner.insert(item.to_string(), Value::Array(items));
        parent.insert(container.to_string(), Value::Object(inner));
    }
}

fn keyed_obj(
    key_name: &str,
    key_val: impl Into<Value>,
    cfg: Map<String, Value>,
) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert(key_name.to_string(), key_val.into());
    obj.insert("config".to_string(), Value::Object(cfg));
    obj
}

fn define_struct(model: &mut NeutralConfig, kind: StructureKind, name: impl Into<String>) {
    model
        .defined_structures_mut()
        .insert(StructureId::new(kind, name));
}

fn parse_interface_ref(obj: &Map<String, Value>) -> Option<String> {
    let ir = get_obj(obj, "interface-ref")?;
    let base = get_cfg_str(ir, "interface")?;
    Some(resolve_interface_name(
        base,
        get_cfg_u32(ir, "subinterface"),
    ))
}

fn split_interface_ref<'a>(iface_name: &'a str, model: &NeutralConfig) -> (&'a str, u32) {
    split_subinterface_name(iface_name)
        .filter(|(p, _)| model.interfaces.contains_key(*p))
        .unwrap_or((iface_name, 0))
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

fn parse_server_addresses(sys: &Map<String, Value>, section: &str) -> Vec<String> {
    get_obj(sys, section)
        .into_iter()
        .flat_map(|sec| nested_objs(sec, "servers", "server"))
        .filter_map(|obj| get_cfg_str(obj, "address"))
        .map(str::trim)
        .filter(|addr| !addr.is_empty())
        .map(str::to_string)
        .collect()
}

fn emit_server_section<'a>(addrs: impl Iterator<Item = &'a str>) -> Option<Value> {
    let servers: Vec<Value> = addrs
        .map(|a| json!({ "address": a, "config": { "address": a } }))
        .collect();
    (!servers.is_empty()).then(|| json!({ "servers": { "server": servers } }))
}

fn parse_system(sys: &Map<String, Value>, model: &mut NeutralConfig) {
    if let Some(host) = get_cfg_str(sys, "hostname")
        && !host.trim().is_empty()
    {
        model.system.hostname = Some(host.trim().to_string());
    }

    for addr_s in parse_server_addresses(sys, "dns") {
        let dns_list = &mut model.management_mut().time_and_naming.dns_servers;
        if !dns_list.iter().any(|e| e.address == addr_s) {
            dns_list.push(hier_config_ir::DnsServerEntry {
                address: addr_s,
                vrf: None,
                source_iface: None,
            });
        }
    }

    for addr_s in parse_server_addresses(sys, "ntp") {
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

fn emit_system(model: &NeutralConfig) -> Option<Value> {
    let dns_servers = model
        .management
        .as_deref()
        .map_or(&[][..], |m| m.time_and_naming.dns_servers.as_slice());
    let ntp_servers = model
        .management
        .as_deref()
        .map_or(&[][..], |m| m.time_and_naming.ntp_servers.as_slice());
    if model.system.hostname.is_none() && dns_servers.is_empty() && ntp_servers.is_empty() {
        return None;
    }

    let mut sys = Map::new();
    if let Some(host) = &model.system.hostname {
        put(&mut sys, "config", json!({ "hostname": host }));
    }
    put_opt(
        &mut sys,
        "dns",
        emit_server_section(dns_servers.iter().map(|e| e.address.as_str())),
    );
    put_opt(
        &mut sys,
        "ntp",
        emit_server_section(ntp_servers.iter().map(|e| e.address.as_str())),
    );
    Some(Value::Object(sys))
}

// ---------------------------------------------------------------------------
// 2. openconfig-vlan:vlans
// ---------------------------------------------------------------------------

fn parse_vlans(
    vlans_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    for obj in array_objs(vlans_obj, "vlan") {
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
        define_struct(model, StructureKind::Vlan, id.to_string());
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
            put(&mut cfg, "vlan-id", vlan.id);
            put_opt(&mut cfg, "name", vlan.name.as_deref());
            put(
                &mut cfg,
                "status",
                if vlan.active { "ACTIVE" } else { "SUSPENDED" },
            );
            Value::Object(keyed_obj("vlan-id", vlan.id, cfg))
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
    for obj in array_objs(ifaces_obj, "interface") {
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
    for sub_obj in nested_objs(obj, "subinterfaces", "subinterface") {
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

    for item in std::iter::once(iface).chain(subinterfaces_to_insert) {
        define_struct(model, StructureKind::Interface, &item.name);
        model.interfaces.insert(item.name.clone(), item);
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
    if let Some(id) = get_cfg_u16(vlan_obj, "vlan-id") {
        return Some(id);
    }
    let single = get_obj(vlan_obj, "match").and_then(|m| get_obj(m, "single-tagged"))?;
    get_cfg_u16(single, "vlan-id")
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

fn parse_u16_range_pair(trimmed: &str, kind: &str) -> Result<Option<(u16, u16)>, OpenConfigError> {
    let Some((lo_s, hi_s)) = trimmed.split_once("..").or_else(|| trimmed.split_once('-')) else {
        return Ok(None);
    };
    let lo = lo_s
        .trim()
        .parse::<u16>()
        .map_err(|_| OpenConfigError::new(format!("invalid {kind} range start: {trimmed}")))?;
    let hi = hi_s
        .trim()
        .parse::<u16>()
        .map_err(|_| OpenConfigError::new(format!("invalid {kind} range end: {trimmed}")))?;
    Ok(Some((lo, hi)))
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
    if let Some((start, end)) = parse_u16_range_pair(trimmed, "VLAN")? {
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
        if iface.mtu.is_none() {
            iface.mtu = get_cfg_u32(v4, "mtu");
        }
        for obj in nested_objs(v4, "addresses", "address") {
            let prefix =
                parse_ip_address_entry::<Ipv4Addr, Ipv4Prefix, _, _>(obj, "IPv4", Ipv4Prefix::new)?;
            if !iface.ipv4_addresses().contains(&prefix) {
                iface.l3_mut().ipv4_addresses.push(prefix);
            }
        }
    }

    if let Some(v6) = get_obj(container, "ipv6") {
        for obj in nested_objs(v6, "addresses", "address") {
            let prefix =
                parse_ip_address_entry::<Ipv6Addr, Ipv6Prefix, _, _>(obj, "IPv6", Ipv6Prefix::new)?;
            if !iface.ipv6_addresses().contains(&prefix) {
                iface.l3_mut().ipv6_addresses.push(prefix);
            }
        }
    }
    Ok(())
}

fn parse_ip_address_entry<A, P, E1, E2>(
    obj: &Map<String, Value>,
    family: &str,
    build: fn(A, u8) -> Result<P, E2>,
) -> Result<P, OpenConfigError>
where
    A: std::str::FromStr,
    P: std::str::FromStr<Err = E1>,
    E1: fmt::Display,
    E2: fmt::Display,
{
    let raw_ip = get_cfg_str(obj, "ip")
        .ok_or_else(|| OpenConfigError::new(format!("{family} address entry missing ip")))?;
    if raw_ip.contains('/') {
        return raw_ip
            .parse::<P>()
            .map_err(|e| OpenConfigError::new(format!("invalid {family} prefix {raw_ip}: {e}")));
    }
    let addr = raw_ip
        .parse::<A>()
        .map_err(|_| OpenConfigError::new(format!("invalid {family} address: {raw_ip}")))?;
    let raw_len = get_cfg_u64(obj, "prefix-length").ok_or_else(|| {
        OpenConfigError::new(format!("{family} address {raw_ip} missing prefix-length"))
    })?;
    let len = u8::try_from(raw_len)
        .map_err(|_| OpenConfigError::new(format!("invalid {family} prefix-length: {raw_len}")))?;
    build(addr, len)
        .map_err(|e| OpenConfigError::new(format!("invalid {family} prefix {raw_ip}/{len}: {e}")))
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
    put(&mut cfg, "name", iface.name.as_str());
    put(&mut cfg, "type", if_type);
    put(&mut cfg, "enabled", iface.enabled);
    put_opt(&mut cfg, "description", iface.description.as_deref());
    put_opt(&mut cfg, "mtu", iface.mtu);

    let mut obj = keyed_obj("name", iface.name.as_str(), cfg);
    let is_lag = if_type == "iana-if-type:ieee8023adLag";
    let is_svi = if_type == "iana-if-type:l3ipvlan";

    if let Some(sw) = emit_switched_vlan(iface) {
        if is_lag {
            put(
                &mut obj,
                "openconfig-if-aggregate:aggregation",
                json!({ "openconfig-vlan:switched-vlan": sw }),
            );
        } else {
            let mut eth = Map::new();
            if let Some(bundle) = &iface.bundle_id {
                put(
                    &mut eth,
                    "config",
                    json!({ "openconfig-if-aggregate:aggregate-id": bundle }),
                );
            }
            put(&mut eth, "openconfig-vlan:switched-vlan", sw);
            put(&mut obj, "openconfig-if-ethernet:ethernet", eth);
        }
    } else if let Some(bundle) = &iface.bundle_id {
        put(
            &mut obj,
            "openconfig-if-ethernet:ethernet",
            json!({ "config": { "openconfig-if-aggregate:aggregate-id": bundle } }),
        );
    }

    let has_ip = !iface.ipv4_addresses().is_empty() || !iface.ipv6_addresses().is_empty();
    if is_svi && has_ip {
        let mut rv = Map::new();
        insert_ip_containers(&mut rv, iface);
        put(&mut obj, "openconfig-vlan:routed-vlan", rv);
    } else {
        let mut subifs = Vec::new();
        if has_ip {
            subifs.push(emit_subinterface(0, iface, false));
        }
        for &(idx, child) in children {
            subifs.push(emit_subinterface(idx, child, true));
        }
        put_list(&mut obj, "subinterfaces", "subinterface", subifs);
    }

    Value::Object(obj)
}

fn emit_subinterface(idx: u32, iface: &NeutralInterface, include_meta: bool) -> Value {
    let mut cfg = Map::new();
    put(&mut cfg, "index", idx);
    if include_meta {
        put(&mut cfg, "enabled", iface.enabled);
        put_opt(&mut cfg, "description", iface.description.as_deref());
    }

    let mut sub = keyed_obj("index", idx, cfg);
    if include_meta && let Some(vid) = iface.access_vlan() {
        put(
            &mut sub,
            "openconfig-vlan:vlan",
            json!({ "match": { "single-tagged": { "config": { "vlan-id": vid } } } }),
        );
    }
    insert_ip_containers(&mut sub, iface);
    Value::Object(sub)
}

fn insert_ip_addr_list(
    target: &mut Map<String, Value>,
    key: &str,
    addrs: impl Iterator<Item = (String, u8)>,
) {
    let list: Vec<Value> = addrs
        .map(|(ip, len)| json!({ "ip": ip, "config": { "ip": ip, "prefix-length": len } }))
        .collect();
    if !list.is_empty() {
        put(target, key, json!({ "addresses": { "address": list } }));
    }
}

fn insert_ip_containers(target: &mut Map<String, Value>, iface: &NeutralInterface) {
    insert_ip_addr_list(
        target,
        "openconfig-if-ip:ipv4",
        iface
            .ipv4_addresses()
            .iter()
            .map(|p| (p.addr().to_string(), p.prefix_len())),
    );
    insert_ip_addr_list(
        target,
        "openconfig-if-ip:ipv6",
        iface
            .ipv6_addresses()
            .iter()
            .map(|p| (p.addr().to_string(), p.prefix_len())),
    );
}

fn emit_switched_vlan(iface: &NeutralInterface) -> Option<Value> {
    let mode_str = match iface.switchport_mode() {
        Some(SwitchportMode::Access) => Some("ACCESS"),
        Some(SwitchportMode::Trunk) => Some("TRUNK"),
        _ => None,
    };
    let mut cfg = Map::new();
    put_opt(&mut cfg, "interface-mode", mode_str);
    put_opt(&mut cfg, "access-vlan", iface.access_vlan());
    put_opt(&mut cfg, "native-vlan", iface.native_vlan());
    if let Some(allowed) = iface.allowed_vlans() {
        let vlans: Vec<Value> = allowed.iter().map(|v| json!(v)).collect();
        put(&mut cfg, "trunk-vlans", vlans);
    }
    (!cfg.is_empty()).then(|| json!({ "config": Value::Object(cfg) }))
}

// ---------------------------------------------------------------------------
// 4. openconfig-network-instance:network-instances
// ---------------------------------------------------------------------------

fn parse_network_instances(
    nis_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    for obj in array_objs(nis_obj, "network-instance") {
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
        vrf.import_route_targets
            .extend(get_cfg_string_list(ni, "import-route-target"));
        vrf.export_route_targets
            .extend(get_cfg_string_list(ni, "export-route-target"));
        define_struct(model, StructureKind::Vrf, &vrf_name);
    }

    if let Some(vlans) = get_obj(ni, "vlans") {
        parse_vlans(vlans, model)?;
    }

    parse_ni_interfaces(ni, &vrf_name, is_default, model);

    for proto in nested_objs(ni, "protocols", "protocol") {
        parse_ni_protocol(proto, &vrf_name, model)?;
    }

    Ok(())
}

fn parse_ni_interfaces(
    ni: &Map<String, Value>,
    vrf_name: &str,
    is_default: bool,
    model: &mut NeutralConfig,
) {
    if is_default {
        return;
    }
    for obj in nested_objs(ni, "interfaces", "interface") {
        let Some(base_name) = get_cfg_str(obj, "interface").or_else(|| get_cfg_str(obj, "id"))
        else {
            continue;
        };
        let iface_name = resolve_interface_name(base_name, get_cfg_u32(obj, "subinterface"));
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

fn parse_ni_protocol(
    proto: &Map<String, Value>,
    vrf_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let ident = get_cfg_str(proto, "identifier")
        .map_or_default(strip_module_prefix)
        .to_ascii_uppercase();
    let proto_name = get_cfg_str(proto, "name").unwrap_or("default");
    let all = !matches!(ident.as_str(), "STATIC" | "BGP" | "OSPF");

    if (all || ident == "STATIC")
        && let Some(sr) = get_obj(proto, "static-routes")
    {
        parse_static_routes(sr, vrf_name, model)?;
    }
    if (all || ident == "BGP")
        && let Some(bgp_obj) = get_obj(proto, "bgp")
    {
        parse_bgp(bgp_obj, vrf_name, model)?;
    }
    if (all || ident == "OSPF")
        && let Some(ospf_obj) = get_obj(proto, "ospfv2")
    {
        parse_ospfv2(ospf_obj, vrf_name, proto_name, model)?;
    }
    Ok(())
}

fn parse_static_routes(
    sr_obj: &Map<String, Value>,
    vrf_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    for obj in array_objs(sr_obj, "static") {
        let raw_prefix = get_cfg_str(obj, "prefix")
            .ok_or_else(|| OpenConfigError::new("static route missing prefix"))?;
        let prefix = raw_prefix.parse::<IpPrefix>().map_err(|e| {
            OpenConfigError::new(format!("invalid static route prefix {raw_prefix}: {e}"))
        })?;
        for nh_obj in nested_objs(obj, "next-hops", "next-hop") {
            let next_hop = parse_static_next_hop(nh_obj, raw_prefix)?;
            let admin_distance =
                get_cfg_u8(nh_obj, "metric").or_else(|| get_cfg_u8(nh_obj, "preference"));
            let tag = get_cfg_u32(nh_obj, "tag");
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
    let iface_ref = parse_interface_ref(nh_obj);

    if let Some(raw) = get_cfg_str(nh_obj, "next-hop") {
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
        proc.router_id = Some(
            rid_str
                .parse::<Ipv4Addr>()
                .map_err(|_| OpenConfigError::new(format!("invalid BGP router-id: {rid_str}")))?,
        );
    }

    parse_bgp_global_options(global, &mut proc);

    for obj in nested_objs(bgp_obj, "peer-groups", "peer-group") {
        parse_bgp_peer_group(obj, &mut proc, model)?;
    }
    for obj in nested_objs(bgp_obj, "neighbors", "neighbor") {
        parse_bgp_neighbor(obj, &mut proc, model)?;
    }

    model.routing.bgp_processes.push(proc);
    Ok(())
}

fn parse_bgp_global_options(global: &Map<String, Value>, proc: &mut BgpProcess) {
    if let Some(confed) = get_obj(global, "confederation") {
        proc.confederation_id = get_cfg_u32(confed, "identifier");
        if let Some(arr) = get_cfg_field(confed, "member-as").and_then(Value::as_array) {
            proc.confederation_peers.extend(
                arr.iter()
                    .filter_map(|item| value_as_u64(item).and_then(|v| u32::try_from(v).ok())),
            );
        }
    }

    if let Some(mp) = get_obj(global, "use-multiple-paths") {
        parse_bgp_multipath(mp, proc);
    }
    if let Some(dist) = get_obj(global, "default-route-distance") {
        proc.distance_ebgp = get_cfg_u8(dist, "external-route-distance");
        proc.distance_ibgp = get_cfg_u8(dist, "internal-route-distance");
    }
    for afi_obj in nested_objs(global, "afi-safis", "afi-safi") {
        if let Some(mp) = get_obj(afi_obj, "use-multiple-paths") {
            parse_bgp_multipath(mp, proc);
        }
    }
}

fn parse_bgp_multipath(mp: &Map<String, Value>, proc: &mut BgpProcess) {
    if let Some(ebgp) = get_obj(mp, "ebgp")
        && let Some(max_p) = get_cfg_u32(ebgp, "maximum-paths")
    {
        proc.maximum_paths_ebgp = Some(max_p);
        if get_cfg_bool(ebgp, "allow-multiple-as") == Some(true) {
            proc.multipath_relax = true;
        }
    }
    if let Some(ibgp) = get_obj(mp, "ibgp")
        && let Some(max_p) = get_cfg_u32(ibgp, "maximum-paths")
    {
        proc.maximum_paths_ibgp = Some(max_p);
    }
}

struct BgpPeerCommon {
    remote_as: Option<u32>,
    local_as: Option<u32>,
    description: Option<String>,
    enabled: Option<bool>,
    send_community: bool,
    rpa_flags: (bool, bool, bool),
    local_address: Option<IpAddr>,
    update_source: Option<String>,
    ebgp_multihop: Option<u8>,
    route_reflector_client: bool,
    import_policy: Option<String>,
    import_policy_chain: Vec<String>,
    export_policy: Option<String>,
    export_policy_chain: Vec<String>,
}

fn parse_bgp_peer_common(
    obj: &Map<String, Value>,
    as_err_ctx: &str,
    policy_ctx: &str,
    model: &mut NeutralConfig,
) -> Result<BgpPeerCommon, OpenConfigError> {
    let remote_as = get_cfg_u64(obj, "peer-as")
        .map(|ras| {
            u32::try_from(ras)
                .map_err(|_| OpenConfigError::new(format!("invalid peer-as {ras} {as_err_ctx}")))
        })
        .transpose()?;
    let send_community = get_cfg_str(obj, "send-community")
        .is_some_and(|sc| !strip_module_prefix(sc).eq_ignore_ascii_case("NONE"));
    let (mut rpa, mut rpa_all, mut rpa_replace) = (false, false, false);
    if let Some(raw) = get_cfg_str(obj, "remove-private-as") {
        apply_remove_private_as(raw, &mut rpa, &mut rpa_all, &mut rpa_replace);
    }
    let (mut local_address, mut update_source) = (None, None);
    if let Some(la) = get_obj(obj, "transport").and_then(|t| get_cfg_str(t, "local-address")) {
        if let Ok(ip) = la.parse::<IpAddr>() {
            local_address = Some(ip);
        } else {
            update_source = Some(la.to_string());
        }
    }
    let ebgp_multihop = get_obj(obj, "ebgp-multihop")
        .filter(|mh| get_cfg_bool(mh, "enabled").unwrap_or(true))
        .and_then(|mh| get_cfg_u8(mh, "multihop-ttl"));
    let route_reflector_client = get_obj(obj, "route-reflector")
        .is_some_and(|rr| get_cfg_bool(rr, "route-reflector-client") == Some(true));

    let (mut import_policy, mut import_policy_chain) = (None, Vec::new());
    let (mut export_policy, mut export_policy_chain) = (None, Vec::new());
    let (imp, exp) = extract_bgp_apply_policy(obj);
    apply_policy_lists(
        &imp,
        &exp,
        &mut import_policy,
        &mut import_policy_chain,
        &mut export_policy,
        &mut export_policy_chain,
        model,
        policy_ctx,
    );

    Ok(BgpPeerCommon {
        remote_as,
        local_as: get_cfg_u32(obj, "local-as"),
        description: get_cfg_str(obj, "description").map(str::to_string),
        enabled: get_cfg_bool(obj, "enabled"),
        send_community,
        rpa_flags: (rpa, rpa_all, rpa_replace),
        local_address,
        update_source,
        ebgp_multihop,
        route_reflector_client,
        import_policy,
        import_policy_chain,
        export_policy,
        export_policy_chain,
    })
}

macro_rules! apply_bgp_peer_common {
    ($dst:expr, $c:expr) => {
        $dst.remote_as = $c.remote_as;
        $dst.local_as = $c.local_as;
        $dst.description = $c.description;
        if let Some(en) = $c.enabled {
            $dst.enabled = en;
        }
        $dst.send_community = $c.send_community;
        (
            $dst.remove_private_as,
            $dst.remove_private_as_all,
            $dst.remove_private_as_replace_as,
        ) = $c.rpa_flags;
        $dst.local_address = $c.local_address;
        $dst.update_source = $c.update_source;
        $dst.ebgp_multihop = $c.ebgp_multihop;
        $dst.route_reflector_client = $c.route_reflector_client;
        $dst.import_policy = $c.import_policy;
        $dst.import_policy_chain = $c.import_policy_chain;
        $dst.export_policy = $c.export_policy;
        $dst.export_policy_chain = $c.export_policy_chain;
    };
}

fn parse_bgp_peer_group(
    obj: &Map<String, Value>,
    proc: &mut BgpProcess,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(obj, "peer-group-name")
        .ok_or_else(|| OpenConfigError::new("BGP peer-group missing peer-group-name"))?
        .to_string();
    let c = parse_bgp_peer_common(
        obj,
        &format!("in {name}"),
        &format!("bgp peer-group {name}"),
        model,
    )?;
    let mut pg = BgpPeerGroup::new(name.clone());
    apply_bgp_peer_common!(pg, c);

    for afi_obj in nested_objs(obj, "afi-safis", "afi-safi") {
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
        if get_obj(afi_obj, "ipv4-unicast")
            .is_some_and(|v4| get_cfg_bool(v4, "send-default-route") == Some(true))
        {
            pg.default_originate = true;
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
    let c = parse_bgp_peer_common(
        obj,
        &format!("for {raw_ip}"),
        &format!("bgp neighbor {peer_ip}"),
        model,
    )?;
    let mut nbr = BgpNeighbor::new(peer_ip);
    nbr.peer_group = get_cfg_str(obj, "peer-group").map(str::to_string);
    apply_bgp_peer_common!(nbr, c);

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
    for afi_obj in nested_objs(obj, "afi-safis", "afi-safi") {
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
            if get_obj(afi_obj, "ipv4-unicast")
                .is_some_and(|v4| get_cfg_bool(v4, "send-default-route") == Some(true))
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
        "PRIVATE_AS_REMOVE_ALL" => (*rpa, *all) = (true, true),
        "PRIVATE_AS_REPLACE_ALL" => (*rpa, *all, *replace) = (true, true, true),
        "PRIVATE_AS_REMOVE" => *rpa = true,
        _ => {}
    }
}

fn extract_bgp_apply_policy(obj: &Map<String, Value>) -> (Vec<String>, Vec<String>) {
    get_obj(obj, "apply-policy").map_or_else(
        || (Vec::new(), Vec::new()),
        |ap| {
            (
                get_cfg_string_list(ap, "import-policy"),
                get_cfg_string_list(ap, "export-policy"),
            )
        },
    )
}

fn apply_single_policy_list(
    list: &[String],
    primary: &mut Option<String>,
    chain: &mut Vec<String>,
    model: &mut NeutralConfig,
    ctx: &str,
) {
    if list.is_empty() {
        return;
    }
    *primary = Some(list[0].clone());
    if list.len() > 1 {
        *chain = list.to_vec();
    }
    for p in list {
        record_ref(model, StructureKind::RoutePolicy, p, ctx.to_string());
    }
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
    apply_single_policy_list(
        imp,
        import_policy,
        import_chain,
        model,
        &format!("{context} import-policy"),
    );
    apply_single_policy_list(
        exp,
        export_policy,
        export_chain,
        model,
        &format!("{context} export-policy"),
    );
}

fn parse_ospfv2(
    ospf_obj: &Map<String, Value>,
    vrf_name: &str,
    proto_name: &str,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let mut proc = OspfProcess::new(proto_name);
    proc.vrf = vrf_name.to_string();

    if let Some(rid_str) = get_obj(ospf_obj, "global").and_then(|g| get_cfg_str(g, "router-id")) {
        proc.router_id = Some(
            rid_str
                .parse::<Ipv4Addr>()
                .map_err(|_| OpenConfigError::new(format!("invalid OSPF router-id: {rid_str}")))?,
        );
    }

    for area_obj in nested_objs(ospf_obj, "areas", "area") {
        let area_id = parse_ospf_area_field(area_obj)?;
        proc.areas.insert(
            area_id,
            OspfArea {
                id: area_id,
                stub: get_cfg_bool(area_obj, "stub").unwrap_or(false),
                nssa: get_cfg_bool(area_obj, "nssa").unwrap_or(false),
            },
        );
        for iface_obj in nested_objs(area_obj, "interfaces", "interface") {
            let Some(iface_id) = get_cfg_str(iface_obj, "id") else {
                continue;
            };
            let iface_name = iface_id.to_string();
            proc.interface_areas.insert(iface_name.clone(), area_id);
            if get_cfg_bool(iface_obj, "passive") == Some(true) {
                proc.passive_interfaces.insert(iface_name.clone());
            }
            if let Some(metric) = get_cfg_u32(iface_obj, "metric") {
                proc.interface_costs.insert(iface_name, metric);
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
    let mut vrf_names: BTreeSet<String> = model.vrfs.keys().cloned().collect();
    vrf_names.extend(model.routing.static_routes.iter().map(|r| r.vrf.clone()));
    vrf_names.extend(model.routing.bgp_processes.iter().map(|p| p.vrf.clone()));
    vrf_names.extend(model.routing.ospf_processes.iter().map(|p| p.vrf.clone()));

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
    put(&mut cfg, "name", vrf_name);
    put(&mut cfg, "type", ni_type);
    if let Some(vrf) = model.vrfs.get(vrf_name) {
        put_opt(&mut cfg, "description", vrf.description.as_deref());
        put_opt(
            &mut cfg,
            "route-distinguisher",
            vrf.route_distinguisher.as_deref(),
        );
        put_if(
            &mut cfg,
            "import-route-target",
            !vrf.import_route_targets.is_empty(),
            json!(vrf.import_route_targets),
        );
        put_if(
            &mut cfg,
            "export-route-target",
            !vrf.export_route_targets.is_empty(),
            json!(vrf.export_route_targets),
        );
    }

    let mut ni = keyed_obj("name", vrf_name, cfg);

    if !is_default {
        let bound: Vec<Value> = model
            .interfaces
            .values()
            .filter(|i| i.vrf() == Some(vrf_name))
            .map(|i| {
                let (base, sub) = split_interface_ref(&i.name, model);
                json!({
                    "id": i.name,
                    "config": { "id": i.name, "interface": base, "subinterface": sub }
                })
            })
            .collect();
        put_list(&mut ni, "interfaces", "interface", bound);
    }

    let mut protocols = Vec::new();
    if let Some(sr_proto) = emit_static_protocol(vrf_name, model) {
        protocols.push(sr_proto);
    }
    protocols.extend(
        model
            .routing
            .bgp_processes
            .iter()
            .filter(|p| p.vrf == vrf_name)
            .map(emit_bgp_protocol),
    );
    protocols.extend(
        model
            .routing
            .ospf_processes
            .iter()
            .filter(|p| p.vrf == vrf_name)
            .map(emit_ospf_protocol),
    );
    put_list(&mut ni, "protocols", "protocol", protocols);

    Value::Object(ni)
}

fn emit_protocol_wrapper(ident: &str, name: &str, body_key: &str, body: Value) -> Value {
    let mut obj = Map::new();
    put(&mut obj, "identifier", ident);
    put(&mut obj, "name", name);
    put(
        &mut obj,
        "config",
        json!({ "identifier": ident, "name": name }),
    );
    put(&mut obj, body_key, body);
    Value::Object(obj)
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

    Some(emit_protocol_wrapper(
        "openconfig-policy-types:STATIC",
        "DEFAULT",
        "static-routes",
        json!({ "static": statics }),
    ))
}

fn emit_static_next_hop(idx: usize, route: &StaticRoute) -> Value {
    let index = idx.to_string();
    let mut cfg = Map::new();
    put(&mut cfg, "index", index.as_str());
    put_opt(&mut cfg, "metric", route.admin_distance);
    put_opt(&mut cfg, "tag", route.tag);

    let mut nh_obj = Map::new();
    put(&mut nh_obj, "index", index);
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => put(&mut cfg, "next-hop", address.to_string()),
        StaticRouteNextHop::Interface { interface } => {
            put(&mut cfg, "next-hop", "openconfig-local-routing:LOCAL_LINK");
            put(
                &mut nh_obj,
                "interface-ref",
                json!({ "config": { "interface": interface } }),
            );
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            put(&mut cfg, "next-hop", address.to_string());
            put(
                &mut nh_obj,
                "interface-ref",
                json!({ "config": { "interface": interface } }),
            );
        }
        StaticRouteNextHop::Discard => put(&mut cfg, "next-hop", "openconfig-local-routing:DROP"),
        StaticRouteNextHop::NextVrf { vrf } => put(&mut cfg, "next-hop", vrf.as_str()),
    }
    put(&mut nh_obj, "config", cfg);
    Value::Object(nh_obj)
}

fn emit_bgp_protocol(bgp: &BgpProcess) -> Value {
    let mut global_cfg = Map::new();
    put(&mut global_cfg, "as", bgp.local_as);
    put_opt_display(&mut global_cfg, "router-id", bgp.router_id);
    let mut global = Map::new();
    put(&mut global, "config", global_cfg);

    let mut c_cfg = Map::new();
    put_opt(&mut c_cfg, "identifier", bgp.confederation_id);
    put_if(
        &mut c_cfg,
        "member-as",
        !bgp.confederation_peers.is_empty(),
        json!(bgp.confederation_peers),
    );
    put_cfg(&mut global, "confederation", c_cfg);

    if bgp.maximum_paths_ebgp.is_some() || bgp.maximum_paths_ibgp.is_some() {
        let mut mp = Map::new();
        if let Some(ebgp) = bgp.maximum_paths_ebgp {
            let mut e_cfg = Map::new();
            put(&mut e_cfg, "maximum-paths", ebgp);
            put_if(&mut e_cfg, "allow-multiple-as", bgp.multipath_relax, true);
            put_cfg(&mut mp, "ebgp", e_cfg);
        }
        if let Some(ibgp) = bgp.maximum_paths_ibgp {
            put(
                &mut mp,
                "ibgp",
                json!({ "config": { "maximum-paths": ibgp } }),
            );
        }
        put(&mut global, "use-multiple-paths", mp);
    }

    let mut d_cfg = Map::new();
    put_opt(&mut d_cfg, "external-route-distance", bgp.distance_ebgp);
    put_opt(&mut d_cfg, "internal-route-distance", bgp.distance_ibgp);
    put_cfg(&mut global, "default-route-distance", d_cfg);

    let mut bgp_map = Map::new();
    put(&mut bgp_map, "global", global);
    put_list(
        &mut bgp_map,
        "peer-groups",
        "peer-group",
        bgp.peer_groups.values().map(emit_bgp_peer_group).collect(),
    );
    put_list(
        &mut bgp_map,
        "neighbors",
        "neighbor",
        bgp.neighbors
            .values()
            .map(|n| emit_bgp_neighbor(n, bgp.ipv6_unicast.as_ref()))
            .collect(),
    );

    emit_protocol_wrapper(
        "openconfig-policy-types:BGP",
        "BGP",
        "bgp",
        Value::Object(bgp_map),
    )
}

struct BgpPeerEmit<'a> {
    remote_as: Option<u32>,
    local_as: Option<u32>,
    description: Option<&'a str>,
    peer_group: Option<&'a str>,
    enabled: bool,
    send_community: bool,
    remove_private_as: Option<&'static str>,
    local_address: Option<IpAddr>,
    update_source: Option<&'a str>,
    ebgp_multihop: Option<u8>,
    route_reflector_client: bool,
    import_policy: Option<&'a str>,
    import_chain: &'a [String],
    export_policy: Option<&'a str>,
    export_chain: &'a [String],
}

fn build_bgp_peer_object(key_name: &str, key_val: &str, p: &BgpPeerEmit<'_>) -> Map<String, Value> {
    let mut cfg = Map::new();
    put(&mut cfg, key_name, key_val);
    put_opt(&mut cfg, "peer-as", p.remote_as);
    put_opt(&mut cfg, "local-as", p.local_as);
    put_opt(&mut cfg, "description", p.description);
    put_opt(&mut cfg, "peer-group", p.peer_group);
    put(&mut cfg, "enabled", p.enabled);
    put_if(&mut cfg, "send-community", p.send_community, "STANDARD");
    put_opt(&mut cfg, "remove-private-as", p.remove_private_as);

    let mut obj = keyed_obj(key_name, key_val, cfg);
    if let Some(la) = p.local_address {
        put(
            &mut obj,
            "transport",
            json!({ "config": { "local-address": la.to_string() } }),
        );
    } else if let Some(us) = p.update_source {
        put(
            &mut obj,
            "transport",
            json!({ "config": { "local-address": us } }),
        );
    }
    if let Some(ttl) = p.ebgp_multihop {
        put(
            &mut obj,
            "ebgp-multihop",
            json!({ "config": { "enabled": true, "multihop-ttl": ttl } }),
        );
    }
    put_if(
        &mut obj,
        "route-reflector",
        p.route_reflector_client,
        json!({ "config": { "route-reflector-client": true } }),
    );
    let mut ap_cfg = Map::new();
    if !p.import_chain.is_empty() {
        put(&mut ap_cfg, "import-policy", json!(p.import_chain));
    } else if let Some(pol) = p.import_policy {
        put(&mut ap_cfg, "import-policy", json!([pol]));
    }
    if !p.export_chain.is_empty() {
        put(&mut ap_cfg, "export-policy", json!(p.export_chain));
    } else if let Some(pol) = p.export_policy {
        put(&mut ap_cfg, "export-policy", json!([pol]));
    }
    put_cfg(&mut obj, "apply-policy", ap_cfg);
    obj
}

fn emit_bgp_afi_safi(afi_name: &str, enabled: bool) -> Map<String, Value> {
    let mut cfg = Map::new();
    put(&mut cfg, "afi-safi-name", afi_name);
    put(&mut cfg, "enabled", enabled);
    keyed_obj("afi-safi-name", afi_name, cfg)
}

macro_rules! bgp_peer_emit {
    ($p:expr, $pg:expr) => {
        BgpPeerEmit {
            remote_as: $p.remote_as,
            local_as: $p.local_as,
            description: $p.description.as_deref(),
            peer_group: $pg,
            enabled: $p.enabled,
            send_community: $p.send_community,
            remove_private_as: format_remove_private_as(
                $p.remove_private_as,
                $p.remove_private_as_all,
                $p.remove_private_as_replace_as,
            ),
            local_address: $p.local_address,
            update_source: $p.update_source.as_deref(),
            ebgp_multihop: $p.ebgp_multihop,
            route_reflector_client: $p.route_reflector_client,
            import_policy: $p.import_policy.as_deref(),
            import_chain: &$p.import_policy_chain,
            export_policy: $p.export_policy.as_deref(),
            export_chain: &$p.export_policy_chain,
        }
    };
}

fn emit_bgp_peer_group(pg: &BgpPeerGroup) -> Value {
    let mut obj = build_bgp_peer_object("peer-group-name", &pg.name, &bgp_peer_emit!(pg, None));
    if pg.default_originate {
        let mut v4_afi = emit_bgp_afi_safi("openconfig-bgp-types:IPV4_UNICAST", true);
        put(
            &mut v4_afi,
            "ipv4-unicast",
            json!({ "config": { "send-default-route": true } }),
        );
        put_list(
            &mut obj,
            "afi-safis",
            "afi-safi",
            vec![Value::Object(v4_afi)],
        );
    }
    Value::Object(obj)
}

fn emit_bgp_neighbor(nbr: &BgpNeighbor, v6_cfg: Option<&BgpIpv6UnicastConfig>) -> Value {
    let ip_str = nbr.peer_ip.to_string();
    let mut obj = build_bgp_peer_object(
        "neighbor-address",
        &ip_str,
        &bgp_peer_emit!(nbr, nbr.peer_group.as_deref()),
    );

    let mut afis = Vec::new();
    if nbr.activated.is_some() || nbr.default_originate {
        let mut v4_afi = emit_bgp_afi_safi(
            "openconfig-bgp-types:IPV4_UNICAST",
            nbr.activated.unwrap_or(true),
        );
        put_if(
            &mut v4_afi,
            "ipv4-unicast",
            nbr.default_originate,
            json!({ "config": { "send-default-route": true } }),
        );
        afis.push(Value::Object(v4_afi));
    }
    if let IpAddr::V6(v6) = nbr.peer_ip
        && let Some(v6_nbr) = v6_cfg.and_then(|c| c.neighbor(v6))
    {
        let mut v6_afi = emit_bgp_afi_safi("openconfig-bgp-types:IPV6_UNICAST", true);
        let mut ap_cfg = Map::new();
        if let Some(pin) = &v6_nbr.route_policy_in {
            put(&mut ap_cfg, "import-policy", json!([pin]));
        }
        if let Some(pout) = &v6_nbr.route_policy_out {
            put(&mut ap_cfg, "export-policy", json!([pout]));
        }
        put_cfg(&mut v6_afi, "apply-policy", ap_cfg);
        afis.push(Value::Object(v6_afi));
    }
    put_list(&mut obj, "afi-safis", "afi-safi", afis);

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

fn emit_ospf_protocol(ospf: &OspfProcess) -> Value {
    let mut global_cfg = Map::new();
    put_opt_display(&mut global_cfg, "router-id", ospf.router_id);

    let mut area_ids: BTreeSet<u32> = ospf.areas.keys().copied().collect();
    area_ids.extend(ospf.interface_areas.values().copied());

    let areas: Vec<Value> = area_ids
        .into_iter()
        .map(|area_id| {
            let area_str = format_ospf_area_dotted(area_id);
            let mut a_cfg = Map::new();
            put(&mut a_cfg, "identifier", area_str.as_str());
            if let Some(meta) = ospf.areas.get(&area_id) {
                put_if(&mut a_cfg, "stub", meta.stub, true);
                put_if(&mut a_cfg, "nssa", meta.nssa, true);
            }
            let ifaces: Vec<Value> = ospf
                .interface_areas
                .iter()
                .filter(|&(_, &aid)| aid == area_id)
                .map(|(iface_name, _)| {
                    let mut i_cfg = Map::new();
                    put(&mut i_cfg, "id", iface_name.as_str());
                    put_if(
                        &mut i_cfg,
                        "passive",
                        ospf.passive_interfaces.contains(iface_name),
                        true,
                    );
                    put_opt(
                        &mut i_cfg,
                        "metric",
                        ospf.interface_costs.get(iface_name).copied(),
                    );
                    Value::Object(keyed_obj("id", iface_name.as_str(), i_cfg))
                })
                .collect();
            let mut area_obj = keyed_obj("identifier", area_str, a_cfg);
            put_list(&mut area_obj, "interfaces", "interface", ifaces);
            Value::Object(area_obj)
        })
        .collect();

    let mut ospfv2 = Map::new();
    put_cfg(&mut ospfv2, "global", global_cfg);
    put_list(&mut ospfv2, "areas", "area", areas);

    emit_protocol_wrapper(
        "openconfig-policy-types:OSPF",
        &ospf.process_id,
        "ospfv2",
        Value::Object(ospfv2),
    )
}

// ---------------------------------------------------------------------------
// 5. openconfig-acl:acl
// ---------------------------------------------------------------------------

fn parse_acl(
    acl_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    for obj in nested_objs(acl_obj, "acl-sets", "acl-set") {
        parse_acl_set(obj, model)?;
    }
    for obj in nested_objs(acl_obj, "interfaces", "interface") {
        parse_acl_interface_binding(obj, model);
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
    let is_v6 = get_cfg_str(set_obj, "type")
        .map_or("ACL_IPV4", strip_module_prefix)
        .eq_ignore_ascii_case("ACL_IPV6");

    if is_v6 {
        let lines = nested_objs(set_obj, "acl-entries", "acl-entry")
            .map(parse_ipv6_acl_entry)
            .collect::<Result<Vec<_>, _>>()?;
        define_struct(model, StructureKind::Ipv6Acl, &name);
        model
            .security_mut()
            .ipv6_acls
            .insert(name.clone(), Ipv6AccessList { name, lines });
    } else {
        let lines = nested_objs(set_obj, "acl-entries", "acl-entry")
            .map(parse_ipv4_acl_entry)
            .collect::<Result<Vec<_>, _>>()?;
        define_struct(model, StructureKind::Ipv4Acl, &name);
        model
            .security_mut()
            .ipv4_acls
            .insert(name.clone(), IpAccessList { name, lines });
    }
    Ok(())
}

struct ParsedAclEntry<P> {
    sequence: Option<u32>,
    name: Option<String>,
    action: AclAction,
    log: bool,
    protocol: IpProtocol,
    src_prefix: Option<P>,
    dst_prefix: Option<P>,
    transport: ParsedAclTransport,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
}

fn parse_acl_entry_common<P, E>(
    entry: &Map<String, Value>,
    l3_key: &str,
    family: &str,
) -> Result<ParsedAclEntry<P>, OpenConfigError>
where
    P: std::str::FromStr<Err = E>,
    E: fmt::Display,
{
    let sequence = get_cfg_u32(entry, "sequence-id");
    let name = get_cfg_str(entry, "description").map(str::to_string);
    let (action, log) = parse_acl_actions(entry);

    let mut protocol = IpProtocol::Any;
    let mut src_prefix = None;
    let mut dst_prefix = None;
    if let Some(l3) = get_obj(entry, l3_key) {
        if let Some(src) = get_cfg_str(l3, "source-address") {
            src_prefix = Some(src.parse::<P>().map_err(|e| {
                OpenConfigError::new(format!("invalid ACL {family} src {src}: {e}"))
            })?);
        }
        if let Some(dst) = get_cfg_str(l3, "destination-address") {
            dst_prefix = Some(dst.parse::<P>().map_err(|e| {
                OpenConfigError::new(format!("invalid ACL {family} dst {dst}: {e}"))
            })?);
        }
        if let Some(p) = get_cfg_field(l3, "protocol") {
            protocol = parse_oc_protocol(p)?;
        }
    }

    let transport = parse_acl_transport(entry)?;
    let (icmp_type, icmp_code) = parse_acl_icmp(entry);
    Ok(ParsedAclEntry {
        sequence,
        name,
        action,
        log,
        protocol,
        src_prefix,
        dst_prefix,
        transport,
        icmp_type,
        icmp_code,
    })
}

macro_rules! acl_line_from_parsed {
    ($ty:ident, $e:expr) => {
        $ty {
            name: $e.name,
            sequence: $e.sequence,
            action: $e.action,
            protocol: $e.protocol,
            src_prefix: $e.src_prefix,
            dst_prefix: $e.dst_prefix,
            src_ports: $e.transport.src_ports,
            dst_ports: $e.transport.dst_ports,
            tcp_flags: $e.transport.tcp_flags,
            icmp_type: $e.icmp_type,
            icmp_code: $e.icmp_code,
            log: $e.log,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }
    };
}

fn parse_ipv4_acl_entry(entry: &Map<String, Value>) -> Result<AclLine, OpenConfigError> {
    Ok(acl_line_from_parsed!(
        AclLine,
        parse_acl_entry_common::<Ipv4Prefix, _>(entry, "ipv4", "IPv4")?
    ))
}

fn parse_ipv6_acl_entry(entry: &Map<String, Value>) -> Result<Ipv6AclLine, OpenConfigError> {
    Ok(acl_line_from_parsed!(
        Ipv6AclLine,
        parse_acl_entry_common::<Ipv6Prefix, _>(entry, "ipv6", "IPv6")?
    ))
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
    if let Some((lo, hi)) = parse_u16_range_pair(trimmed, "port")? {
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
    let mut bits = 0u8;
    for flag in get_cfg_string_list(tr, "tcp-flags") {
        let norm = strip_module_prefix(&flag);
        for &(bit, oc_name) in OC_TCP_FLAGS {
            let short = strip_module_prefix(oc_name);
            let bare = short.strip_prefix("TCP_").unwrap_or(short);
            if norm.eq_ignore_ascii_case(short) || norm.eq_ignore_ascii_case(bare) {
                bits |= bit;
            }
        }
    }
    (bits != 0).then(|| TcpFlags::require_all(bits))
}

fn parse_acl_icmp(entry: &Map<String, Value>) -> (Option<u8>, Option<u8>) {
    get_obj(entry, "icmp").map_or((None, None), |icmp| {
        (get_cfg_u8(icmp, "type"), get_cfg_u8(icmp, "code"))
    })
}

fn parse_acl_dir_bindings(
    obj: &Map<String, Value>,
    container: &str,
    item_key: &str,
    iface_name: &str,
    is_egress: bool,
    model: &mut NeutralConfig,
) {
    let dir = if is_egress { "egress" } else { "ingress" };
    for set in nested_objs(obj, container, item_key) {
        let Some(set_name) = get_cfg_str(set, "set-name") else {
            continue;
        };
        let is_v6 = get_cfg_str(set, "type")
            .map(strip_module_prefix)
            .is_some_and(|t| t.eq_ignore_ascii_case("ACL_IPV6"));
        let iface = model
            .interfaces
            .entry(iface_name.to_string())
            .or_insert_with(|| NeutralInterface::new(iface_name.to_string()));
        let sec = iface.security_mut();
        match (is_egress, is_v6) {
            (false, false) => sec.ingress_ipv4_acl = Some(set_name.to_string()),
            (false, true) => sec.ingress_ipv6_acl = Some(set_name.to_string()),
            (true, false) => sec.egress_ipv4_acl = Some(set_name.to_string()),
            (true, true) => sec.egress_ipv6_acl = Some(set_name.to_string()),
        }
        let (kind, fam) = if is_v6 {
            (StructureKind::Ipv6Acl, "ipv6")
        } else {
            (StructureKind::Ipv4Acl, "ipv4")
        };
        record_ref(
            model,
            kind,
            set_name,
            format!("interface {iface_name} {dir}_{fam}_acl"),
        );
    }
}

fn parse_acl_interface_binding(obj: &Map<String, Value>, model: &mut NeutralConfig) {
    let Some(iface_name) =
        parse_interface_ref(obj).or_else(|| get_cfg_str(obj, "id").map(str::to_string))
    else {
        return;
    };
    parse_acl_dir_bindings(
        obj,
        "ingress-acl-sets",
        "ingress-acl-set",
        &iface_name,
        false,
        model,
    );
    parse_acl_dir_bindings(
        obj,
        "egress-acl-sets",
        "egress-acl-set",
        &iface_name,
        true,
        model,
    );
}

fn make_acl_set_obj(name: &str, acl_type: &str, entries: Vec<Value>) -> Value {
    let mut inner = Map::new();
    inner.insert("acl-entry".to_string(), Value::Array(entries));
    json!({
        "name": name,
        "type": acl_type,
        "config": { "name": name, "type": acl_type },
        "acl-entries": Value::Object(inner)
    })
}

struct AclEntryEmit<'a> {
    l3_key: &'static str,
    sequence: Option<u32>,
    description: Option<&'a str>,
    src_addr: Option<String>,
    dst_addr: Option<String>,
    protocol: IpProtocol,
    src_ports: &'a [PortRange],
    dst_ports: &'a [PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    action: AclAction,
    log: bool,
}

macro_rules! acl_entry_emit {
    ($l3_key:expr, $line:expr) => {
        AclEntryEmit {
            l3_key: $l3_key,
            sequence: $line.sequence,
            description: $line.name.as_deref(),
            src_addr: $line.src_prefix.map(|p| p.to_string()),
            dst_addr: $line.dst_prefix.map(|p| p.to_string()),
            protocol: $line.protocol,
            src_ports: &$line.src_ports,
            dst_ports: &$line.dst_ports,
            tcp_flags: $line.tcp_flags,
            icmp_type: $line.icmp_type,
            icmp_code: $line.icmp_code,
            action: $line.action,
            log: $line.log,
        }
    };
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

    let mut sets: Vec<Value> = ipv4_acls
        .values()
        .map(|acl| {
            let entries = acl
                .lines
                .iter()
                .enumerate()
                .map(|(idx, line)| emit_acl_entry(idx, &acl_entry_emit!("ipv4", line)))
                .collect();
            make_acl_set_obj(&acl.name, "openconfig-acl:ACL_IPV4", entries)
        })
        .collect();
    sets.extend(ipv6_acls.values().map(|acl| {
        let entries = acl
            .lines
            .iter()
            .enumerate()
            .map(|(idx, line)| emit_acl_entry(idx, &acl_entry_emit!("ipv6", line)))
            .collect();
        make_acl_set_obj(&acl.name, "openconfig-acl:ACL_IPV6", entries)
    }));

    let mut acl_obj = Map::new();
    put_list(&mut acl_obj, "acl-sets", "acl-set", sets);
    let bindings: Vec<Value> = model
        .interfaces
        .values()
        .filter_map(|iface| emit_acl_interface_binding(iface, model))
        .collect();
    put_list(&mut acl_obj, "interfaces", "interface", bindings);

    Some(Value::Object(acl_obj))
}

fn emit_acl_entry(idx: usize, e: &AclEntryEmit<'_>) -> Value {
    let seq = e
        .sequence
        .unwrap_or_else(|| u32::try_from(idx + 1).map_or(u32::MAX, |n| n.saturating_mul(10)));
    let mut cfg = Map::new();
    put(&mut cfg, "sequence-id", seq);
    put_opt(&mut cfg, "description", e.description);
    let mut entry = keyed_obj("sequence-id", seq, cfg);

    let mut l3_cfg = Map::new();
    put_opt(&mut l3_cfg, "source-address", e.src_addr.as_deref());
    put_opt(&mut l3_cfg, "destination-address", e.dst_addr.as_deref());
    put_opt(&mut l3_cfg, "protocol", emit_oc_protocol(e.protocol));
    put_cfg(&mut entry, e.l3_key, l3_cfg);

    let mut tr_cfg = Map::new();
    put_opt(
        &mut tr_cfg,
        "source-port",
        e.src_ports.first().copied().map(emit_oc_port),
    );
    put_opt(
        &mut tr_cfg,
        "destination-port",
        e.dst_ports.first().copied().map(emit_oc_port),
    );
    if let Some(flags) = e.tcp_flags {
        let names = emit_oc_tcp_flags(flags);
        put_if(&mut tr_cfg, "tcp-flags", !names.is_empty(), json!(names));
    }
    put_cfg(&mut entry, "transport", tr_cfg);

    let mut icmp_cfg = Map::new();
    put_opt(&mut icmp_cfg, "type", e.icmp_type);
    put_opt(&mut icmp_cfg, "code", e.icmp_code);
    put_cfg(&mut entry, "icmp", icmp_cfg);

    let mut act_cfg = Map::new();
    let fwd = match e.action {
        AclAction::Permit => "openconfig-acl:ACCEPT",
        AclAction::Deny => "openconfig-acl:DROP",
    };
    put(&mut act_cfg, "forwarding-action", fwd);
    put_if(
        &mut act_cfg,
        "log-action",
        e.log,
        "openconfig-acl:LOG_SYSLOG",
    );
    put_cfg(&mut entry, "actions", act_cfg);
    Value::Object(entry)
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

const OC_TCP_FLAGS: &[(u8, &str)] = &[
    (TcpFlags::FIN, "openconfig-packet-match-types:TCP_FIN"),
    (TcpFlags::SYN, "openconfig-packet-match-types:TCP_SYN"),
    (TcpFlags::RST, "openconfig-packet-match-types:TCP_RST"),
    (TcpFlags::PSH, "openconfig-packet-match-types:TCP_PSH"),
    (TcpFlags::ACK, "openconfig-packet-match-types:TCP_ACK"),
    (TcpFlags::URG, "openconfig-packet-match-types:TCP_URG"),
    (TcpFlags::ECE, "openconfig-packet-match-types:TCP_ECE"),
    (TcpFlags::CWR, "openconfig-packet-match-types:TCP_CWR"),
];

fn emit_oc_tcp_flags(flags: TcpFlags) -> Vec<&'static str> {
    let bits = flags.value & flags.mask;
    OC_TCP_FLAGS
        .iter()
        .filter_map(|&(bit, name)| (bits & bit != 0).then_some(name))
        .collect()
}

fn push_acl_set_ref(out: &mut Vec<Value>, name: Option<&str>, acl_type: &str) {
    if let Some(n) = name {
        out.push(json!({
            "set-name": n,
            "type": acl_type,
            "config": { "set-name": n, "type": acl_type }
        }));
    }
}

fn emit_acl_interface_binding(iface: &NeutralInterface, model: &NeutralConfig) -> Option<Value> {
    let mut ingress = Vec::new();
    push_acl_set_ref(
        &mut ingress,
        iface.ingress_ipv4_acl(),
        "openconfig-acl:ACL_IPV4",
    );
    push_acl_set_ref(
        &mut ingress,
        iface.ingress_ipv6_acl(),
        "openconfig-acl:ACL_IPV6",
    );

    let mut egress = Vec::new();
    push_acl_set_ref(
        &mut egress,
        iface.egress_ipv4_acl(),
        "openconfig-acl:ACL_IPV4",
    );
    push_acl_set_ref(
        &mut egress,
        iface.egress_ipv6_acl(),
        "openconfig-acl:ACL_IPV6",
    );

    if ingress.is_empty() && egress.is_empty() {
        return None;
    }

    let (base, sub) = split_interface_ref(&iface.name, model);
    let mut obj = Map::new();
    put(&mut obj, "id", iface.name.as_str());
    put(&mut obj, "config", json!({ "id": iface.name }));
    put(
        &mut obj,
        "interface-ref",
        json!({ "config": { "interface": base, "subinterface": sub } }),
    );
    put_list(&mut obj, "ingress-acl-sets", "ingress-acl-set", ingress);
    put_list(&mut obj, "egress-acl-sets", "egress-acl-set", egress);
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
        for obj in nested_objs(ds, "prefix-sets", "prefix-set") {
            parse_prefix_set(obj, model)?;
        }
        if let Some(bgp_ds) = get_obj(ds, "bgp-defined-sets") {
            parse_bgp_defined_sets(bgp_ds, model);
        }
    }
    for obj in nested_objs(rp_obj, "policy-definitions", "policy-definition") {
        parse_policy_definition(obj, model)?;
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
    for (idx, prefix_entry) in nested_objs(ps_obj, "prefixes", "prefix").enumerate() {
        let raw_pfx = get_cfg_str(prefix_entry, "ip-prefix")
            .ok_or_else(|| OpenConfigError::new(format!("prefix-set {name} missing ip-prefix")))?;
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
    define_struct(model, StructureKind::PrefixList, &name);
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
    for obj in nested_objs(bgp_ds, "community-sets", "community-set") {
        let Some(name) = get_cfg_str(obj, "community-set-name") else {
            continue;
        };
        let entries = get_cfg_string_list(obj, "community-member")
            .into_iter()
            .map(|m| CommunityListEntry {
                action: AclAction::Permit,
                communities: vec![m],
            })
            .collect();
        define_struct(model, StructureKind::CommunityList, name);
        model.policy_mut().community_lists.insert(
            name.to_string(),
            CommunityList {
                name: name.to_string(),
                expanded: false,
                entries,
            },
        );
    }

    for obj in nested_objs(bgp_ds, "as-path-sets", "as-path-set") {
        let Some(name) = get_cfg_str(obj, "as-path-set-name") else {
            continue;
        };
        let entries = get_cfg_string_list(obj, "as-path-set-member")
            .into_iter()
            .map(|regex| AsPathAccessListEntry {
                action: AclAction::Permit,
                regex,
            })
            .collect();
        define_struct(model, StructureKind::AsPathAccessList, name);
        model.policy_mut().as_path_lists.insert(
            name.to_string(),
            AsPathAccessList {
                name: name.to_string(),
                entries,
            },
        );
    }
}

fn parse_policy_definition(
    pd_obj: &Map<String, Value>,
    model: &mut NeutralConfig,
) -> Result<(), OpenConfigError> {
    let name = get_cfg_str(pd_obj, "name")
        .ok_or_else(|| OpenConfigError::new("policy-definition missing name"))?
        .to_string();
    let statements = nested_objs(pd_obj, "statements", "statement")
        .map(|stmt_obj| parse_policy_statement(stmt_obj, &name, model))
        .collect::<Result<Vec<_>, _>>()?;
    define_struct(model, StructureKind::RoutePolicy, &name);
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
    stmt.set_local_preference = get_cfg_u32(bgp_a, "set-local-pref");
    stmt.set_metric = get_cfg_u32(bgp_a, "set-med");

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
        stmt.set_as_path_prepend
            .extend(std::iter::repeat_n(asn, count));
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
    put_opt(&mut defined_sets, "prefix-sets", emit_prefix_sets(model));
    put_opt(
        &mut defined_sets,
        "openconfig-bgp-policy:bgp-defined-sets",
        emit_bgp_defined_sets(model),
    );
    if !defined_sets.is_empty() {
        put(&mut rp, "defined-sets", defined_sets);
    }
    put_list(
        &mut rp,
        "policy-definitions",
        "policy-definition",
        model
            .policy
            .route_policies
            .values()
            .map(emit_policy_definition)
            .collect(),
    );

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
                "config": { "community-set-name": cl.name, "community-member": members }
            })
        })
        .collect();
    put_list(&mut bgp_ds, "community-sets", "community-set", csets);

    let asets: Vec<Value> = model
        .policy
        .as_path_lists
        .values()
        .map(|al| {
            let members: Vec<&str> = al.entries.iter().map(|e| e.regex.as_str()).collect();
            json!({
                "as-path-set-name": al.name,
                "config": { "as-path-set-name": al.name, "as-path-set-member": members }
            })
        })
        .collect();
    put_list(&mut bgp_ds, "as-path-sets", "as-path-set", asets);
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
    put(&mut obj, "name", name.as_str());
    put(&mut obj, "config", json!({ "name": name }));
    if !conds.is_empty() {
        put(&mut obj, "conditions", conds);
    }
    put(&mut obj, "actions", actions);
    Value::Object(obj)
}

fn put_single_cfg_opt(
    parent: &mut Map<String, Value>,
    container: &str,
    field: &str,
    val: Option<&String>,
) {
    if let Some(v) = val {
        let mut cfg = Map::new();
        put(&mut cfg, field, v.as_str());
        put_cfg(parent, container, cfg);
    }
}

fn emit_policy_conditions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let mut conds = Map::new();
    if let Some(call) = &stmt.call_policy {
        put(&mut conds, "config", json!({ "call-policy": call }));
    }
    if let Some(ps) = stmt.match_prefix_lists.first() {
        put(
            &mut conds,
            "match-prefix-set",
            json!({ "config": { "prefix-set": ps, "match-set-options": "ANY" } }),
        );
    } else if let Some(ps) = stmt.match_not_prefix_lists.first() {
        put(
            &mut conds,
            "match-prefix-set",
            json!({ "config": { "prefix-set": ps, "match-set-options": "INVERT" } }),
        );
    }
    put_single_cfg_opt(
        &mut conds,
        "match-interface",
        "interface",
        stmt.match_interfaces.first(),
    );
    let mut bgp_c = Map::new();
    put_single_cfg_opt(
        &mut bgp_c,
        "match-community-set",
        "community-set",
        stmt.match_communities.first(),
    );
    put_single_cfg_opt(
        &mut bgp_c,
        "match-as-path-set",
        "as-path-set",
        stmt.match_as_path_lists.first(),
    );
    if !bgp_c.is_empty() {
        put(&mut conds, "openconfig-bgp-policy:bgp-conditions", bgp_c);
    }
    conds
}

fn emit_policy_actions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let result = match stmt.action {
        RoutePolicyAction::Permit => "ACCEPT_ROUTE",
        RoutePolicyAction::Deny => "REJECT_ROUTE",
    };
    let mut actions = Map::new();
    put(&mut actions, "config", json!({ "policy-result": result }));

    let bgp_a = emit_policy_bgp_actions(stmt);
    if !bgp_a.is_empty() {
        put(&mut actions, "openconfig-bgp-policy:bgp-actions", bgp_a);
    }
    actions
}

fn emit_policy_bgp_actions(stmt: &RoutePolicyStatement) -> Map<String, Value> {
    let mut bgp_a_cfg = Map::new();
    put_opt(&mut bgp_a_cfg, "set-local-pref", stmt.set_local_preference);
    put_opt(&mut bgp_a_cfg, "set-med", stmt.set_metric);
    put_opt_display(&mut bgp_a_cfg, "set-next-hop", stmt.set_next_hop);
    put_opt(
        &mut bgp_a_cfg,
        "set-route-origin",
        stmt.set_origin.map(|orig| match orig {
            BgpOrigin::Igp => "IGP",
            BgpOrigin::Egp => "EGP",
            BgpOrigin::Incomplete => "INCOMPLETE",
        }),
    );

    let mut bgp_a = Map::new();
    if !bgp_a_cfg.is_empty() {
        put(&mut bgp_a, "config", bgp_a_cfg);
    }
    if let Some(&asn) = stmt.set_as_path_prepend.first() {
        put(
            &mut bgp_a,
            "set-as-path-prepend",
            json!({ "config": { "asn": asn, "repeat-n": stmt.set_as_path_prepend.len() } }),
        );
    }
    if let Some((opt, comms)) = select_community_action(stmt) {
        put(
            &mut bgp_a,
            "set-community",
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
