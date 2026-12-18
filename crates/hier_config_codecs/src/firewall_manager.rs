//! Central firewall manager inheritance flattening for Palo Alto Panorama and
//! Fortinet `FortiManager` ADOMs.
//!
//! Lowers hierarchical central-manager exports into per-device vendor-neutral
//! [`NeutralDeviceConfig`] envelopes with deterministic rulebase evaluation
//! order, object shadowing / dynamic mapping resolution, and cycle detection:
//!
//! - **Palo Alto Panorama**:
//!   - Arbitrary-depth `DeviceGroup` parent chains (`Shared` -> `ParentDG` ->
//!     `ChildDG` -> `DeviceLocal`) with cycle detection.
//!   - Object shadowing where child definitions override parent definitions of
//!     the same name (`Shared < Parent < Child < Local`) without mutating
//!     sibling device groups.
//!   - Exact Panorama security rulebase evaluation order:
//!     1. Ancestor `pre_rules` from root (`Shared`) down to leaf `DeviceGroup`
//!     2. Device-local `local_rules`
//!     3. Ancestor `post_rules` from leaf `DeviceGroup` up to root (`Shared`)
//! - **Fortinet `FortiManager` ADOM**:
//!   - Global ADOM `header_policies`, policy-package `policies` (with optional
//!     parent-package inheritance and cycle detection), and global ADOM
//!     `footer_policies`.
//!   - Per-device `dynamic_mappings` resolving device-specific address prefixes
//!     and interface/zone bindings from a shared policy package.
//!   - Exact `FortiManager` ADOM evaluation order:
//!     1. Global ADOM `header_policies` (enabled only)
//!     2. Policy-package `policies` (enabled only, parent -> leaf)
//!     3. Global ADOM `footer_policies` (enabled only)

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::firewall::{ApplicationGroup, SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{NetworkObjectGroup, ServiceObjectEntry, ServiceObjectGroup};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
    StaticRouteNextHop,
};
use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// Shared helper model
// ---------------------------------------------------------------------------

/// Static route entry attached to a centrally managed firewall device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagerStaticRoute {
    /// Destination CIDR prefix (e.g. `"0.0.0.0/0"` or `"192.0.2.0/24"`).
    pub prefix: String,
    /// Next-hop IP address or `"discard"` / `"blackhole"` (empty if interface-only).
    pub next_hop: String,
    /// Optional egress interface name.
    pub interface: Option<String>,
    /// Optional administrative distance / metric.
    pub admin_distance: Option<u8>,
    /// Optional VRF / virtual-router name (defaults to [`DEFAULT_VRF`]).
    pub vrf: Option<String>,
}

// ---------------------------------------------------------------------------
// Palo Alto Panorama models
// ---------------------------------------------------------------------------

/// Top-level Palo Alto Panorama export containing device groups and managed
/// firewall devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaExport {
    /// Optional HA role of this Panorama instance (`"active"`, `"passive"`, `"primary"`, `"secondary"`).
    pub ha_role: Option<String>,
    /// Optional HA peer hostname or IP address.
    pub ha_peer: Option<String>,
    /// Device groups keyed by canonical device-group name (e.g. `"Shared"`, `"Region-US"`).
    pub device_groups: BTreeMap<String, PanoramaDeviceGroup>,
    /// Managed firewall devices keyed by device name.
    pub devices: BTreeMap<String, PanoramaManagedDevice>,
}

/// Single Palo Alto Panorama `DeviceGroup` node in the inheritance hierarchy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaDeviceGroup {
    /// Device-group name (e.g. `"Shared"`, `"Region-US"`, `"Branch-DG"`).
    pub name: String,
    /// Optional parent device-group name (`None` for root).
    pub parent: Option<String>,
    /// Address objects defined at this device-group level.
    pub addresses: Vec<PanoramaAddressObject>,
    /// Address groups defined at this device-group level.
    pub address_groups: Vec<PanoramaAddressGroup>,
    /// Service objects defined at this device-group level.
    pub services: Vec<PanoramaServiceObject>,
    /// Custom application names defined at this device-group level.
    pub applications: Vec<String>,
    /// Application-group definitions (`group_name -> members`) at this device-group level.
    pub application_groups: BTreeMap<String, Vec<String>>,
    /// Pre-rulebase security rules evaluated top-down (root -> leaf).
    pub pre_rules: Vec<PanoramaSecurityRule>,
    /// Post-rulebase security rules evaluated bottom-up (leaf -> root).
    pub post_rules: Vec<PanoramaSecurityRule>,
    /// Security zones declared at this device-group / template level.
    pub zones: Vec<String>,
}

/// Palo Alto Panorama address object (`ip-netmask`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaAddressObject {
    /// Address object name.
    pub name: String,
    /// IPv4 CIDR prefix or host address (e.g. `"192.0.2.0/24"` or `"192.0.2.10"`).
    pub ip_netmask: String,
    /// Optional description.
    pub description: Option<String>,
}

/// Palo Alto Panorama static address group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaAddressGroup {
    /// Address group name.
    pub name: String,
    /// Member address object names, nested group names, or inline CIDRs.
    pub members: Vec<String>,
    /// Optional description.
    pub description: Option<String>,
}

/// Palo Alto Panorama L4 service object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaServiceObject {
    /// Service object name.
    pub name: String,
    /// IP protocol (`"tcp"`, `"udp"`, `"icmp"`, `"any"`, or protocol number).
    pub protocol: String,
    /// Destination port numbers or ranges (e.g. `["443"]`, `["8000-8080"]`).
    pub dst_ports: Vec<String>,
    /// Optional source port numbers or ranges.
    pub src_ports: Vec<String>,
}

/// Palo Alto Panorama security policy rule (pre-rule, local rule, or post-rule).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaSecurityRule {
    /// Rule name.
    pub name: String,
    /// Source security zones (`"any"` or empty matches any zone).
    pub src_zones: Vec<String>,
    /// Destination security zones (`"any"` or empty matches any zone).
    pub dst_zones: Vec<String>,
    /// Source address object names, group names, or inline CIDRs.
    pub src_addresses: Vec<String>,
    /// Destination address object names, group names, or inline CIDRs.
    pub dst_addresses: Vec<String>,
    /// Service object names or built-in Panorama services (`"service-https"`, `"any"`).
    pub services: Vec<String>,
    /// Application-ID selectors (e.g. `"ssl"`, `"web-browsing"`, `"any"`).
    pub applications: Vec<String>,
    /// Rule action (`"allow"` / `"permit"` vs `"deny"` / `"drop"` / `"reset-*"`).
    pub action: String,
    /// Whether this rule is administratively disabled (excluded when `true`).
    pub disabled: bool,
    /// Whether session logging is enabled on this rule.
    pub log: bool,
}

/// Managed Palo Alto firewall assigned to a leaf [`PanoramaDeviceGroup`]
/// (or per-vsys device-group assignments via [`Self::vsys_device_groups`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanoramaManagedDevice {
    /// Managed firewall hostname / device identifier.
    pub name: String,
    /// Leaf device-group name this firewall belongs to (used when `vsys_device_groups` is empty).
    pub device_group: String,
    /// Optional per-vsys device-group assignments (`vsys_name -> leaf_device_group_name`),
    /// supporting firewalls where different virtual systems belong to different Panorama device groups.
    pub vsys_device_groups: BTreeMap<String, String>,
    /// Ordered template stack names assigned to this firewall.
    pub template_stack: Vec<String>,
    /// Device-local address objects (highest precedence, overriding all device groups).
    pub local_addresses: Vec<PanoramaAddressObject>,
    /// Device-local address groups (highest precedence).
    pub local_address_groups: Vec<PanoramaAddressGroup>,
    /// Device-local service objects (highest precedence).
    pub local_services: Vec<PanoramaServiceObject>,
    /// Device-local custom application names.
    pub local_applications: Vec<String>,
    /// Device-local application-group definitions (`group_name -> members`, highest precedence).
    pub local_application_groups: BTreeMap<String, Vec<String>>,
    /// Device-local security rules evaluated between ancestor `pre_rules` and `post_rules`.
    pub local_rules: Vec<PanoramaSecurityRule>,
    /// Security zone -> member interface names.
    pub zones: BTreeMap<String, Vec<String>>,
    /// Interface name -> IPv4 CIDR addresses.
    pub interfaces: BTreeMap<String, Vec<String>>,
    /// Device static routes.
    pub static_routes: Vec<ManagerStaticRoute>,
    /// Optional pre-lowered base [`NeutralConfig`] to merge into during flattening.
    pub base_config: Option<NeutralConfig>,
}

// ---------------------------------------------------------------------------
// Fortinet FortiManager ADOM models
// ---------------------------------------------------------------------------

/// Top-level Fortinet `FortiManager` Administrative Domain (ADOM) export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FortiManagerAdom {
    /// ADOM name (e.g. `"root"`, `"corp-adom"`).
    pub name: String,
    /// ADOM-level shared address objects with optional per-device dynamic mappings.
    pub addresses: Vec<FortiManagerAddress>,
    /// Global ADOM header policies evaluated before every policy package.
    pub header_policies: Vec<FortiManagerPolicy>,
    /// Global ADOM footer policies evaluated after every policy package.
    pub footer_policies: Vec<FortiManagerPolicy>,
    /// Policy packages keyed by package name.
    pub policy_packages: BTreeMap<String, FortiManagerPolicyPackage>,
    /// Managed `FortiGate` devices keyed by device name.
    pub devices: BTreeMap<String, FortiManagerDevice>,
}

/// `FortiManager` policy package with optional parent package inheritance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FortiManagerPolicyPackage {
    /// Policy package name.
    pub name: String,
    /// Optional parent policy package name (inherited before this package's policies).
    pub parent: Option<String>,
    /// Package-scoped address object definitions / overrides.
    pub addresses: Vec<FortiManagerAddress>,
    /// Ordered firewall policies in this package.
    pub policies: Vec<FortiManagerPolicy>,
}

/// `FortiManager` firewall policy (global header, package policy, or global footer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FortiManagerPolicy {
    /// Numeric policy ID.
    pub id: u32,
    /// Policy name.
    pub name: String,
    /// Source interfaces or zone names (`"any"` or empty matches any).
    pub src_interfaces: Vec<String>,
    /// Destination interfaces or zone names (`"any"` or empty matches any).
    pub dst_interfaces: Vec<String>,
    /// Source address object names or inline CIDRs (`"all"` / `"any"` matches any).
    pub src_addresses: Vec<String>,
    /// Destination address object names or inline CIDRs (`"all"` / `"any"` matches any).
    pub dst_addresses: Vec<String>,
    /// Service names (e.g. `"HTTPS"`, `"HTTP"`, `"SSH"`, `"DNS"`, `"ALL"`).
    pub services: Vec<String>,
    /// Action (`"accept"` / `"allow"` / `"permit"` vs `"deny"` / `"drop"`).
    pub action: String,
    /// Whether this policy is administratively enabled (disabled policies are skipped).
    pub enabled: bool,
    /// Whether traffic logging is enabled on this policy.
    pub log: bool,
}

impl Default for FortiManagerPolicy {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            src_interfaces: Vec::new(),
            dst_interfaces: Vec::new(),
            src_addresses: Vec::new(),
            dst_addresses: Vec::new(),
            services: Vec::new(),
            action: "deny".to_string(),
            enabled: true,
            log: false,
        }
    }
}

/// `FortiManager` address object with optional per-device dynamic mappings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FortiManagerAddress {
    /// Canonical address object name (e.g. `"LAN_NET"`).
    pub name: String,
    /// Default CIDR prefixes used when no per-device dynamic mapping applies.
    pub default_prefixes: Vec<String>,
    /// Per-device dynamic mapping overrides: `device_name -> Vec<cidr_string>`.
    pub dynamic_mappings: BTreeMap<String, Vec<String>>,
}

/// Managed `FortiGate` device assigned to a [`FortiManagerPolicyPackage`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FortiManagerDevice {
    /// Managed `FortiGate` device name.
    pub name: String,
    /// Assigned policy package name.
    pub policy_package: String,
    /// Optional per-device dynamic object overrides: `object_name -> Vec<value>`
    /// (overrides both address CIDRs and dynamic interface/zone bindings).
    pub dynamic_mappings: BTreeMap<String, Vec<String>>,
    /// Security zone -> member interface names.
    pub zones: BTreeMap<String, Vec<String>>,
    /// Interface name -> IPv4 CIDR addresses.
    pub interfaces: BTreeMap<String, Vec<String>>,
    /// Device static routes.
    pub static_routes: Vec<ManagerStaticRoute>,
    /// Optional pre-lowered base [`NeutralConfig`] to merge into during flattening.
    pub base_config: Option<NeutralConfig>,
}

// ---------------------------------------------------------------------------
// Public JSON parsers
// ---------------------------------------------------------------------------

/// Parses a Palo Alto Panorama JSON export into a [`PanoramaExport`].
///
/// Supports both object-map and array representations for `device_groups` and
/// `devices`.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if `input` is invalid JSON or does not match
/// the expected Panorama export structure.
pub fn parse_panorama_export_json(input: &str) -> Result<PanoramaExport, serde_json::Error> {
    let root: Value = serde_json::from_str(input)?;
    let obj = require_object(&root, "PanoramaExport root")?;

    let mut device_groups = BTreeMap::new();
    if let Some(dgs_val) = obj.get("device_groups") {
        match dgs_val {
            Value::Object(map) => {
                for (key, val) in map {
                    let dg = parse_panorama_dg(val, Some(key))?;
                    device_groups.insert(dg.name.clone(), dg);
                }
            }
            Value::Array(arr) => {
                for val in arr {
                    let dg = parse_panorama_dg(val, None)?;
                    device_groups.insert(dg.name.clone(), dg);
                }
            }
            _ => {
                return Err(json_err(
                    "PanoramaExport.device_groups must be an object or array",
                ));
            }
        }
    }

    let mut devices = BTreeMap::new();
    if let Some(devs_val) = obj.get("devices") {
        match devs_val {
            Value::Object(map) => {
                for (key, val) in map {
                    let dev = parse_panorama_device(val, Some(key))?;
                    devices.insert(dev.name.clone(), dev);
                }
            }
            Value::Array(arr) => {
                for val in arr {
                    let dev = parse_panorama_device(val, None)?;
                    devices.insert(dev.name.clone(), dev);
                }
            }
            _ => {
                return Err(json_err(
                    "PanoramaExport.devices must be an object or array",
                ));
            }
        }
    }

    let ha_role = opt_str_field(obj, &["ha_role", "ha_state", "ha-role", "ha-state"]);
    let ha_peer = opt_str_field(obj, &["ha_peer", "ha-peer"]);

    Ok(PanoramaExport {
        ha_role,
        ha_peer,
        device_groups,
        devices,
    })
}

/// Parses a Fortinet `FortiManager` ADOM JSON export into a [`FortiManagerAdom`].
///
/// Supports both object-map and array representations for `policy_packages`
/// and `devices`.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if `input` is invalid JSON or does not match
/// the expected `FortiManager` ADOM export structure.
pub fn parse_fortimanager_adom_json(input: &str) -> Result<FortiManagerAdom, serde_json::Error> {
    let root: Value = serde_json::from_str(input)?;
    let obj = require_object(&root, "FortiManagerAdom root")?;

    let name = opt_str_field(obj, &["name", "adom"]).unwrap_or_else(|| "root".to_string());
    let addresses = parse_fmg_address_list(obj.get("addresses"))?;
    let header_policies = parse_fmg_policy_list(obj.get("header_policies"))?;
    let footer_policies = parse_fmg_policy_list(obj.get("footer_policies"))?;

    let mut policy_packages = BTreeMap::new();
    if let Some(pkgs_val) = obj.get("policy_packages") {
        match pkgs_val {
            Value::Object(map) => {
                for (key, val) in map {
                    let pkg = parse_fmg_package(val, Some(key))?;
                    policy_packages.insert(pkg.name.clone(), pkg);
                }
            }
            Value::Array(arr) => {
                for val in arr {
                    let pkg = parse_fmg_package(val, None)?;
                    policy_packages.insert(pkg.name.clone(), pkg);
                }
            }
            _ => {
                return Err(json_err(
                    "FortiManagerAdom.policy_packages must be an object or array",
                ));
            }
        }
    }

    let mut devices = BTreeMap::new();
    if let Some(devs_val) = obj.get("devices") {
        match devs_val {
            Value::Object(map) => {
                for (key, val) in map {
                    let dev = parse_fmg_device(val, Some(key))?;
                    devices.insert(dev.name.clone(), dev);
                }
            }
            Value::Array(arr) => {
                for val in arr {
                    let dev = parse_fmg_device(val, None)?;
                    devices.insert(dev.name.clone(), dev);
                }
            }
            _ => {
                return Err(json_err(
                    "FortiManagerAdom.devices must be an object or array",
                ));
            }
        }
    }

    Ok(FortiManagerAdom {
        name,
        addresses,
        header_policies,
        footer_policies,
        policy_packages,
        devices,
    })
}

// ---------------------------------------------------------------------------
// Public Panorama flatteners
// ---------------------------------------------------------------------------

/// Flattens the Panorama device-group inheritance hierarchy for `device_name`
/// into a [`NeutralDeviceConfig`].
///
/// # Errors
///
/// Returns `Err(String)` if `device_name` is not found in `export`, if any
/// referenced `DeviceGroup` is missing, or if a cycle is detected in the
/// `DeviceGroup` parent chain.
pub fn flatten_panorama_device(
    export: &PanoramaExport,
    device_name: &str,
) -> Result<NeutralDeviceConfig, String> {
    flatten_panorama_device_with_base(export, device_name, None)
}

/// Flattens the Panorama device-group inheritance hierarchy for `device_name`
/// into a [`NeutralDeviceConfig`], optionally merging into an existing lowered
/// `base` [`NeutralConfig`].
///
/// # Errors
///
/// Returns `Err(String)` if `device_name` is not found in `export`, if any
/// referenced `DeviceGroup` is missing, or if a cycle is detected in the
/// `DeviceGroup` parent chain.
pub fn flatten_panorama_device_with_base(
    export: &PanoramaExport,
    device_name: &str,
    base: Option<&NeutralConfig>,
) -> Result<NeutralDeviceConfig, String> {
    let device = export
        .devices
        .get(device_name)
        .ok_or_else(|| format!("unknown Panorama managed device '{device_name}'"))?;

    let mut model = base
        .cloned()
        .or_else(|| device.base_config.clone())
        .unwrap_or_else(NeutralConfig::new);
    model.hostname = Some(device.name.clone());

    apply_device_network_basics(
        &mut model,
        &device.zones,
        &device.interfaces,
        &device.static_routes,
    );

    if device.vsys_device_groups.is_empty() {
        apply_panorama_dg_chain_to_model(export, &device.device_group, device, None, &mut model)?;
    } else {
        for (vsys_name, dg_name) in &device.vsys_device_groups {
            apply_panorama_dg_chain_to_model(
                export,
                dg_name,
                device,
                Some(vsys_name.as_str()),
                &mut model,
            )?;
        }
    }

    Ok(NeutralDeviceConfig::from_model(model))
}

/// Flattens a single virtual system (`vsys_name`) on a multi-vsys Panorama
/// managed firewall into a [`NeutralDeviceConfig`].
///
/// # Errors
///
/// Returns `Err(String)` if `device_name` or `vsys_name` is unknown, or if the
/// assigned device-group parent chain is invalid or cyclic.
pub fn flatten_panorama_device_vsys(
    export: &PanoramaExport,
    device_name: &str,
    vsys_name: &str,
) -> Result<NeutralDeviceConfig, String> {
    let device = export
        .devices
        .get(device_name)
        .ok_or_else(|| format!("unknown Panorama managed device '{device_name}'"))?;
    let dg_name = device
        .vsys_device_groups
        .get(vsys_name)
        .or_else(|| (!device.device_group.is_empty()).then_some(&device.device_group))
        .ok_or_else(|| {
            format!("no Panorama device-group assignment for '{device_name}' vsys '{vsys_name}'")
        })?;

    let mut model = device
        .base_config
        .clone()
        .unwrap_or_else(NeutralConfig::new);
    model.hostname = Some(format!("{device_name}::{vsys_name}"));
    apply_device_network_basics(
        &mut model,
        &device.zones,
        &device.interfaces,
        &device.static_routes,
    );
    apply_panorama_dg_chain_to_model(export, dg_name, device, None, &mut model)?;
    Ok(NeutralDeviceConfig::from_model(model))
}

fn apply_panorama_dg_chain_to_model(
    export: &PanoramaExport,
    dg_name: &str,
    device: &PanoramaManagedDevice,
    vsys_prefix: Option<&str>,
    model: &mut NeutralConfig,
) -> Result<(), String> {
    let chain = resolve_panorama_chain(export, dg_name)?;
    let (resolved_addrs, resolved_groups, resolved_svcs) = resolve_panorama_objects(&chain, device);
    let resolved_app_groups = resolve_panorama_app_groups(&chain, device);

    // Populate device-group zones.
    for dg in &chain {
        for zone_name in &dg.zones {
            model
                .security_zones
                .entry(zone_name.clone())
                .or_insert_with(|| SecurityZone::new(zone_name.clone()));
        }
    }

    // Populate shadowed network_object_groups, service_object_groups, and application_groups.
    populate_panorama_object_groups(model, &resolved_addrs, &resolved_groups, &resolved_svcs);
    populate_panorama_app_groups(model, &resolved_app_groups);

    // Exact Panorama rulebase evaluation order:
    // 1. Ancestor pre_rules from root (Shared) down to leaf DeviceGroup
    for dg in &chain {
        for rule in &dg.pre_rules {
            if !rule.disabled {
                let mut lowered =
                    lower_panorama_rule(rule, &resolved_addrs, &resolved_groups, &resolved_svcs);
                if let Some(vsys) = vsys_prefix {
                    lowered.name = format!("{vsys}::{}", lowered.name);
                }
                model.zone_policies.push(Arc::new(lowered));
            }
        }
    }
    // 2. Device-local rules
    for rule in &device.local_rules {
        if !rule.disabled {
            let mut lowered =
                lower_panorama_rule(rule, &resolved_addrs, &resolved_groups, &resolved_svcs);
            if let Some(vsys) = vsys_prefix {
                lowered.name = format!("{vsys}::{}", lowered.name);
            }
            model.zone_policies.push(Arc::new(lowered));
        }
    }
    // 3. Ancestor post_rules from leaf DeviceGroup up to root (Shared)
    for dg in chain.iter().rev() {
        for rule in &dg.post_rules {
            if !rule.disabled {
                let mut lowered =
                    lower_panorama_rule(rule, &resolved_addrs, &resolved_groups, &resolved_svcs);
                if let Some(vsys) = vsys_prefix {
                    lowered.name = format!("{vsys}::{}", lowered.name);
                }
                model.zone_policies.push(Arc::new(lowered));
            }
        }
    }

    Ok(())
}

/// Merges an active/passive HA pair (or list) of [`PanoramaExport`] instances
/// gracefully without failing on duplicate managed devices.
///
/// Exports marked `"active"` or `"primary"` take precedence over `"passive"` or
/// `"secondary"` peers when both define the same device group or managed device;
/// unique definitions from peers are preserved.
///
/// # Errors
///
/// Returns `Err(String)` if `exports` is empty.
pub fn merge_panorama_ha_exports(exports: &[PanoramaExport]) -> Result<PanoramaExport, String> {
    if exports.is_empty() {
        return Err("cannot merge empty Panorama HA export list".to_string());
    }
    // Order so passive/secondary are inserted first and active/primary overwrite cleanly.
    let mut ranked: Vec<(u8, usize, &PanoramaExport)> = exports
        .iter()
        .enumerate()
        .map(|(idx, exp)| {
            let rank = match exp
                .ha_role
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("active" | "primary") => 2,
                Some("passive" | "secondary") => 0,
                _ => 1,
            };
            (rank, idx, exp)
        })
        .collect();
    // Sort ascending by rank; for equal rank, reverse index so earlier export wins.
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut merged = PanoramaExport {
        ha_role: Some("active".to_string()),
        ha_peer: None,
        device_groups: BTreeMap::new(),
        devices: BTreeMap::new(),
    };
    for (_, _, exp) in ranked {
        if exp.ha_peer.is_some() {
            merged.ha_peer.clone_from(&exp.ha_peer);
        }
        for (name, dg) in &exp.device_groups {
            merged.device_groups.insert(name.clone(), dg.clone());
        }
        for (name, dev) in &exp.devices {
            merged.devices.insert(name.clone(), dev.clone());
        }
    }
    Ok(merged)
}

/// Merges an active/passive HA Panorama export pair and flattens every managed
/// device into a deterministic map of `device_name -> NeutralDeviceConfig`.
///
/// # Errors
///
/// Returns `Err(String)` if `exports` is empty or if any device fails
/// device-group inheritance resolution.
pub fn flatten_panorama_ha_pair(
    exports: &[PanoramaExport],
) -> Result<BTreeMap<String, NeutralDeviceConfig>, String> {
    let merged = merge_panorama_ha_exports(exports)?;
    flatten_panorama_all(&merged)
}

/// Flattens every managed device in `export` into a deterministic map of
/// `device_name -> NeutralDeviceConfig`.
///
/// # Errors
///
/// Returns `Err(String)` if any device fails inheritance resolution (missing
/// device group or cycle).
pub fn flatten_panorama_all(
    export: &PanoramaExport,
) -> Result<BTreeMap<String, NeutralDeviceConfig>, String> {
    let mut out = BTreeMap::new();
    for device_name in export.devices.keys() {
        let cfg = flatten_panorama_device(export, device_name)?;
        out.insert(device_name.clone(), cfg);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Public FortiManager flatteners
// ---------------------------------------------------------------------------

/// Flattens the `FortiManager` ADOM global header/footer policies and assigned
/// policy package for `device_name` into a [`NeutralDeviceConfig`].
///
/// # Errors
///
/// Returns `Err(String)` if `device_name` is not found in `adom`, if its
/// policy package (or any ancestor package) is missing, or if a cycle is
/// detected in the policy-package parent chain.
pub fn flatten_fortimanager_device(
    adom: &FortiManagerAdom,
    device_name: &str,
) -> Result<NeutralDeviceConfig, String> {
    flatten_fortimanager_device_with_base(adom, device_name, None)
}

/// Flattens the `FortiManager` ADOM for `device_name` into a
/// [`NeutralDeviceConfig`], optionally merging into an existing lowered `base`
/// [`NeutralConfig`].
///
/// # Errors
///
/// Returns `Err(String)` if `device_name` is not found in `adom`, if its
/// policy package (or any ancestor package) is missing, or if a cycle is
/// detected in the policy-package parent chain.
pub fn flatten_fortimanager_device_with_base(
    adom: &FortiManagerAdom,
    device_name: &str,
    base: Option<&NeutralConfig>,
) -> Result<NeutralDeviceConfig, String> {
    let device = adom
        .devices
        .get(device_name)
        .ok_or_else(|| format!("unknown FortiManager managed device '{device_name}'"))?;

    let pkg_chain = resolve_fortimanager_package_chain(adom, &device.policy_package)?;
    let resolved_addrs = resolve_fortimanager_addresses(adom, &pkg_chain, device);

    let mut model = base
        .cloned()
        .or_else(|| device.base_config.clone())
        .unwrap_or_else(NeutralConfig::new);
    model.hostname = Some(device.name.clone());

    apply_device_network_basics(
        &mut model,
        &device.zones,
        &device.interfaces,
        &device.static_routes,
    );

    // Populate network_object_groups with resolved per-device prefixes.
    for (name, prefixes) in &resolved_addrs {
        let mut grp = NetworkObjectGroup::new(name.clone());
        grp.prefixes.clone_from(prefixes);
        model
            .network_object_groups
            .insert(name.clone(), Arc::new(grp));
    }

    // Exact FortiManager ADOM evaluation order:
    // 1. Global ADOM header_policies (enabled only)
    for policy in &adom.header_policies {
        if policy.enabled {
            model.zone_policies.push(Arc::new(lower_fortimanager_policy(
                policy,
                &resolved_addrs,
                &device.dynamic_mappings,
            )));
        }
    }
    // 2. Policy-package policies (parent -> leaf, enabled only)
    for pkg in &pkg_chain {
        for policy in &pkg.policies {
            if policy.enabled {
                model.zone_policies.push(Arc::new(lower_fortimanager_policy(
                    policy,
                    &resolved_addrs,
                    &device.dynamic_mappings,
                )));
            }
        }
    }
    // 3. Global ADOM footer_policies (enabled only)
    for policy in &adom.footer_policies {
        if policy.enabled {
            model.zone_policies.push(Arc::new(lower_fortimanager_policy(
                policy,
                &resolved_addrs,
                &device.dynamic_mappings,
            )));
        }
    }

    Ok(NeutralDeviceConfig::from_model(model))
}

/// Flattens every managed `FortiGate` device in `adom` into a deterministic map
/// of `device_name -> NeutralDeviceConfig`.
///
/// # Errors
///
/// Returns `Err(String)` if any device fails policy-package resolution.
pub fn flatten_fortimanager_all(
    adom: &FortiManagerAdom,
) -> Result<BTreeMap<String, NeutralDeviceConfig>, String> {
    let mut out = BTreeMap::new();
    for device_name in adom.devices.keys() {
        let cfg = flatten_fortimanager_device(adom, device_name)?;
        out.insert(device_name.clone(), cfg);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Panorama inheritance & lowering internals
// ---------------------------------------------------------------------------

/// Walks the Panorama `DeviceGroup` parent chain from `leaf_name` up to the
/// root, checking for missing groups and cycles, and returns the chain ordered
/// from **root down to leaf**.
fn resolve_panorama_chain<'a>(
    export: &'a PanoramaExport,
    leaf_name: &str,
) -> Result<Vec<&'a PanoramaDeviceGroup>, String> {
    let mut chain: Vec<&'a PanoramaDeviceGroup> = Vec::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut current = Some(leaf_name);

    while let Some(name) = current {
        if !visited.insert(name) {
            return Err(format!(
                "cycle detected in Panorama device-group hierarchy involving '{name}'"
            ));
        }
        let dg = export
            .device_groups
            .get(name)
            .ok_or_else(|| format!("unknown Panorama device group '{name}'"))?;
        chain.push(dg);
        current = match dg.parent.as_deref() {
            Some(p) => Some(p),
            None if dg.name != "Shared" && export.device_groups.contains_key("Shared") => {
                Some("Shared")
            }
            None => None,
        };
    }

    chain.reverse();
    Ok(chain)
}

type ResolvedPanoramaObjects = (
    BTreeMap<String, PanoramaAddressObject>,
    BTreeMap<String, PanoramaAddressGroup>,
    BTreeMap<String, PanoramaServiceObject>,
);

/// Resolves Panorama address objects, address groups, and service objects with
/// child shadowing parent (`Shared < Parent < Child < Local`).
fn resolve_panorama_objects(
    chain: &[&PanoramaDeviceGroup],
    device: &PanoramaManagedDevice,
) -> ResolvedPanoramaObjects {
    let mut addrs = BTreeMap::new();
    let mut groups = BTreeMap::new();
    let mut svcs = BTreeMap::new();

    for dg in chain {
        for a in &dg.addresses {
            addrs.insert(a.name.clone(), a.clone());
        }
        for g in &dg.address_groups {
            groups.insert(g.name.clone(), g.clone());
        }
        for s in &dg.services {
            svcs.insert(s.name.clone(), s.clone());
        }
    }
    for a in &device.local_addresses {
        addrs.insert(a.name.clone(), a.clone());
    }
    for g in &device.local_address_groups {
        groups.insert(g.name.clone(), g.clone());
    }
    for s in &device.local_services {
        svcs.insert(s.name.clone(), s.clone());
    }

    (addrs, groups, svcs)
}

/// Resolves Panorama application-groups across the `Shared -> ParentDG -> ChildDG -> Local`
/// inheritance chain, supporting child overrides and cross-namespace nested group expansion.
fn resolve_panorama_app_groups(
    chain: &[&PanoramaDeviceGroup],
    device: &PanoramaManagedDevice,
) -> BTreeMap<String, Vec<String>> {
    let mut raw_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dg in chain {
        for (name, members) in &dg.application_groups {
            raw_groups.insert(name.clone(), members.clone());
        }
    }
    for (name, members) in &device.local_application_groups {
        raw_groups.insert(name.clone(), members.clone());
    }

    let mut resolved = BTreeMap::new();
    for name in raw_groups.keys() {
        let mut expanded = Vec::new();
        let mut visited = BTreeSet::new();
        expand_panorama_app_group(name, &raw_groups, &mut visited, &mut expanded);
        resolved.insert(name.clone(), expanded);
    }
    resolved
}

fn expand_panorama_app_group<'a>(
    name: &'a str,
    groups: &'a BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<&'a str>,
    out: &mut Vec<String>,
) {
    if !visited.insert(name) {
        return;
    }
    if let Some(members) = groups.get(name) {
        for member in members {
            if groups.contains_key(member) {
                expand_panorama_app_group(member, groups, visited, out);
            } else if !out.contains(member) {
                out.push(member.clone());
            }
        }
    }
}

fn populate_panorama_app_groups(
    model: &mut NeutralConfig,
    app_groups: &BTreeMap<String, Vec<String>>,
) {
    for (name, members) in app_groups {
        let grp = model
            .application_groups
            .entry(name.clone())
            .or_insert_with(|| ApplicationGroup::new(name.clone()));
        for member in members {
            if !grp.members.contains(member) {
                grp.members.push(member.clone());
            }
        }
    }
}

fn populate_panorama_object_groups(
    model: &mut NeutralConfig,
    addrs: &BTreeMap<String, PanoramaAddressObject>,
    groups: &BTreeMap<String, PanoramaAddressGroup>,
    svcs: &BTreeMap<String, PanoramaServiceObject>,
) {
    for (name, addr) in addrs {
        let mut grp = NetworkObjectGroup::new(name.clone());
        if let Some(pfx) = parse_host_or_cidr(&addr.ip_netmask) {
            grp.prefixes.push(pfx);
        }
        model
            .network_object_groups
            .insert(name.clone(), Arc::new(grp));
    }

    for (name, group) in groups {
        let mut grp = NetworkObjectGroup::new(name.clone());
        let mut visited = BTreeSet::new();
        visited.insert(name.as_str());
        for member in &group.members {
            if groups.contains_key(member) {
                grp.nested_groups.push(member.clone());
            }
            expand_panorama_addr_member(member, addrs, groups, &mut visited, &mut grp.prefixes);
        }
        model
            .network_object_groups
            .insert(name.clone(), Arc::new(grp));
    }

    for (name, svc) in svcs {
        let mut sgrp = ServiceObjectGroup::new(name.clone());
        sgrp.entries.push(ServiceObjectEntry {
            protocol: parse_ip_protocol(&svc.protocol),
            src_ports: parse_port_list(&svc.src_ports),
            dst_ports: parse_port_list(&svc.dst_ports),
            icmp_type: None,
            icmp_code: None,
        });
        model
            .service_object_groups
            .insert(name.clone(), Arc::new(sgrp));
    }
}

fn expand_panorama_addr_member<'a>(
    member: &'a str,
    addrs: &'a BTreeMap<String, PanoramaAddressObject>,
    groups: &'a BTreeMap<String, PanoramaAddressGroup>,
    visited: &mut BTreeSet<&'a str>,
    out: &mut Vec<Ipv4Prefix>,
) {
    if member.eq_ignore_ascii_case("any") {
        return;
    }
    if let Some(addr) = addrs.get(member) {
        if let Some(pfx) = parse_host_or_cidr(&addr.ip_netmask)
            && !out.contains(&pfx)
        {
            out.push(pfx);
        }
        return;
    }
    if let Some(grp) = groups.get(member) {
        if !visited.insert(member) {
            return;
        }
        for child in &grp.members {
            expand_panorama_addr_member(child, addrs, groups, visited, out);
        }
        return;
    }
    if let Some(pfx) = parse_host_or_cidr(member)
        && !out.contains(&pfx)
    {
        out.push(pfx);
    }
}

fn lower_panorama_rule(
    rule: &PanoramaSecurityRule,
    addrs: &BTreeMap<String, PanoramaAddressObject>,
    groups: &BTreeMap<String, PanoramaAddressGroup>,
    svcs: &BTreeMap<String, PanoramaServiceObject>,
) -> ZonePolicyRule {
    let action = parse_acl_action(&rule.action);
    let mut zp = ZonePolicyRule::new(rule.name.clone(), action);
    zp.src_zones = rule
        .src_zones
        .iter()
        .filter(|z| !z.eq_ignore_ascii_case("any"))
        .cloned()
        .collect();
    zp.dst_zones = rule
        .dst_zones
        .iter()
        .filter(|z| !z.eq_ignore_ascii_case("any"))
        .cloned()
        .collect();

    let (src_prefixes, src_groups) =
        resolve_panorama_rule_addrs(&rule.src_addresses, addrs, groups);
    let (dst_prefixes, dst_groups) =
        resolve_panorama_rule_addrs(&rule.dst_addresses, addrs, groups);
    zp.src_prefixes = src_prefixes.into_iter().map(IpPrefix::V4).collect();
    zp.dst_prefixes = dst_prefixes.into_iter().map(IpPrefix::V4).collect();
    zp.src_object_groups = src_groups.into_iter().collect();
    zp.dst_object_groups = dst_groups.into_iter().collect();

    zp.applications = rule
        .applications
        .iter()
        .filter(|a| !a.eq_ignore_ascii_case("any"))
        .cloned()
        .collect();

    for svc_name in &rule.services {
        apply_panorama_service(svc_name, svcs, &mut zp);
    }
    zp.log = rule.log;
    zp
}

fn resolve_panorama_rule_addrs(
    refs: &[String],
    addrs: &BTreeMap<String, PanoramaAddressObject>,
    groups: &BTreeMap<String, PanoramaAddressGroup>,
) -> (Vec<Ipv4Prefix>, Vec<String>) {
    let mut prefixes = Vec::new();
    let mut group_refs = Vec::new();
    for r in refs {
        if r.eq_ignore_ascii_case("any") {
            continue;
        }
        if addrs.contains_key(r) || groups.contains_key(r) {
            group_refs.push(r.clone());
        }
        let mut visited = BTreeSet::new();
        expand_panorama_addr_member(r, addrs, groups, &mut visited, &mut prefixes);
    }
    (prefixes, group_refs)
}

fn apply_panorama_service(
    svc_name: &str,
    svcs: &BTreeMap<String, PanoramaServiceObject>,
    rule: &mut ZonePolicyRule,
) {
    if svc_name.eq_ignore_ascii_case("any") || svc_name.eq_ignore_ascii_case("application-default")
    {
        return;
    }
    if let Some(svc) = svcs.get(svc_name) {
        let proto = parse_ip_protocol(&svc.protocol);
        if proto != IpProtocol::Any && !rule.ip_protocols.contains(&proto) {
            rule.ip_protocols.push(proto);
        }
        for pr in parse_port_list(&svc.dst_ports) {
            if !rule.dst_ports.contains(&pr) {
                rule.dst_ports.push(pr);
            }
        }
        return;
    }
    apply_well_known_service(svc_name, rule);
}

// ---------------------------------------------------------------------------
// FortiManager inheritance & lowering internals
// ---------------------------------------------------------------------------

/// Walks the `FortiManager` policy-package parent chain from `leaf_name` up to
/// root, checking for missing packages and cycles, returning **root -> leaf**.
fn resolve_fortimanager_package_chain<'a>(
    adom: &'a FortiManagerAdom,
    leaf_name: &str,
) -> Result<Vec<&'a FortiManagerPolicyPackage>, String> {
    let mut chain: Vec<&'a FortiManagerPolicyPackage> = Vec::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut current = Some(leaf_name);

    while let Some(name) = current {
        if !visited.insert(name) {
            return Err(format!(
                "cycle detected in FortiManager policy-package hierarchy involving '{name}'"
            ));
        }
        let pkg = adom
            .policy_packages
            .get(name)
            .ok_or_else(|| format!("unknown FortiManager policy package '{name}'"))?;
        chain.push(pkg);
        current = pkg.parent.as_deref();
    }

    chain.reverse();
    Ok(chain)
}

/// Resolves all `FortiManager` address objects for `device`, applying:
/// `ADOM addresses < parent package < leaf package`, then per-device dynamic
/// overrides (`device.dynamic_mappings` > `addr.dynamic_mappings[device.name]`
/// > `addr.default_prefixes`).
fn resolve_fortimanager_addresses(
    adom: &FortiManagerAdom,
    pkg_chain: &[&FortiManagerPolicyPackage],
    device: &FortiManagerDevice,
) -> BTreeMap<String, Vec<Ipv4Prefix>> {
    let mut merged: BTreeMap<String, &FortiManagerAddress> = BTreeMap::new();
    for addr in &adom.addresses {
        merged.insert(addr.name.clone(), addr);
    }
    for pkg in pkg_chain {
        for addr in &pkg.addresses {
            merged.insert(addr.name.clone(), addr);
        }
    }

    let mut out: BTreeMap<String, Vec<Ipv4Prefix>> = BTreeMap::new();
    for (name, addr) in merged {
        let raw_list = device
            .dynamic_mappings
            .get(&name)
            .or_else(|| addr.dynamic_mappings.get(&device.name))
            .unwrap_or(&addr.default_prefixes);
        let prefixes: Vec<Ipv4Prefix> = raw_list
            .iter()
            .filter_map(|s| parse_host_or_cidr(s))
            .collect();
        out.insert(name, prefixes);
    }

    // Also include device-side dynamic mappings that define prefixes directly
    // even if not pre-declared in ADOM/package addresses.
    for (name, raw_list) in &device.dynamic_mappings {
        if out.contains_key(name) {
            continue;
        }
        let prefixes: Vec<Ipv4Prefix> = raw_list
            .iter()
            .filter_map(|s| parse_host_or_cidr(s))
            .collect();
        if !prefixes.is_empty() {
            out.insert(name.clone(), prefixes);
        }
    }

    out
}

fn lower_fortimanager_policy(
    policy: &FortiManagerPolicy,
    resolved_addrs: &BTreeMap<String, Vec<Ipv4Prefix>>,
    device_dynamic_mappings: &BTreeMap<String, Vec<String>>,
) -> ZonePolicyRule {
    let action = parse_acl_action(&policy.action);
    let rule_name = if policy.name.is_empty() {
        format!("policy-{}", policy.id)
    } else {
        policy.name.clone()
    };
    let mut zp = ZonePolicyRule::new(rule_name, action);

    zp.src_zones = resolve_fmg_interface_refs(&policy.src_interfaces, device_dynamic_mappings)
        .into_iter()
        .collect();
    zp.dst_zones = resolve_fmg_interface_refs(&policy.dst_interfaces, device_dynamic_mappings)
        .into_iter()
        .collect();

    let (src_prefixes, src_groups) = resolve_fmg_addr_refs(&policy.src_addresses, resolved_addrs);
    let (dst_prefixes, dst_groups) = resolve_fmg_addr_refs(&policy.dst_addresses, resolved_addrs);
    zp.src_prefixes = src_prefixes.into_iter().map(IpPrefix::V4).collect();
    zp.dst_prefixes = dst_prefixes.into_iter().map(IpPrefix::V4).collect();
    zp.src_object_groups = src_groups.into_iter().collect();
    zp.dst_object_groups = dst_groups.into_iter().collect();

    for svc in &policy.services {
        if svc.eq_ignore_ascii_case("all") || svc.eq_ignore_ascii_case("any") {
            continue;
        }
        zp.applications.insert(svc.clone());
        apply_well_known_service(svc, &mut zp);
    }
    zp.log = policy.log;
    zp
}

fn resolve_fmg_interface_refs(
    refs: &[String],
    device_dynamic_mappings: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for r in refs {
        if r.eq_ignore_ascii_case("any") || r.eq_ignore_ascii_case("all") {
            continue;
        }
        if let Some(mapped) = device_dynamic_mappings.get(r) {
            for m in mapped {
                if !m.eq_ignore_ascii_case("any") && !out.contains(m) {
                    out.push(m.clone());
                }
            }
        } else if !out.contains(r) {
            out.push(r.clone());
        }
    }
    out
}

fn resolve_fmg_addr_refs(
    refs: &[String],
    resolved_addrs: &BTreeMap<String, Vec<Ipv4Prefix>>,
) -> (Vec<Ipv4Prefix>, Vec<String>) {
    let mut prefixes = Vec::new();
    let mut group_refs = Vec::new();
    for r in refs {
        if r.eq_ignore_ascii_case("all") || r.eq_ignore_ascii_case("any") {
            continue;
        }
        if let Some(pfxs) = resolved_addrs.get(r) {
            group_refs.push(r.clone());
            for &pfx in pfxs {
                if !prefixes.contains(&pfx) {
                    prefixes.push(pfx);
                }
            }
        } else if let Some(pfx) = parse_host_or_cidr(r)
            && !prefixes.contains(&pfx)
        {
            prefixes.push(pfx);
        }
    }
    (prefixes, group_refs)
}

// ---------------------------------------------------------------------------
// Shared lowering helpers
// ---------------------------------------------------------------------------

fn apply_device_network_basics(
    model: &mut NeutralConfig,
    zones: &BTreeMap<String, Vec<String>>,
    interfaces: &BTreeMap<String, Vec<String>>,
    static_routes: &[ManagerStaticRoute],
) {
    for (zone_name, members) in zones {
        let zone = model
            .security_zones
            .entry(zone_name.clone())
            .or_insert_with(|| SecurityZone::new(zone_name.clone()));
        for m in members {
            zone.interfaces.insert(m.clone());
        }
    }

    for (iface_name, cidrs) in interfaces {
        let iface = model
            .interfaces
            .entry(iface_name.clone())
            .or_insert_with(|| NeutralInterface::new(iface_name.clone()));
        for cidr in cidrs {
            if let Some(pfx) = parse_host_or_cidr(cidr)
                && !iface.ipv4_addresses.contains(&pfx)
            {
                iface.ipv4_addresses.push(pfx);
            }
        }
    }

    for route in static_routes {
        if let Some(sr) = lower_static_route(route) {
            model.static_routes.push(sr);
        }
    }
}

fn lower_static_route(route: &ManagerStaticRoute) -> Option<StaticRoute> {
    let prefix = route
        .prefix
        .parse::<IpPrefix>()
        .ok()
        .or_else(|| parse_host_or_cidr(&route.prefix).map(IpPrefix::V4))?;

    let nh_trimmed = route.next_hop.trim();
    let next_hop = if nh_trimmed.eq_ignore_ascii_case("discard")
        || nh_trimmed.eq_ignore_ascii_case("blackhole")
        || nh_trimmed.eq_ignore_ascii_case("null0")
    {
        StaticRouteNextHop::Discard
    } else if let Ok(address) = nh_trimmed.parse::<IpAddr>() {
        match &route.interface {
            Some(iface) if !iface.is_empty() => StaticRouteNextHop::InterfaceAndIp {
                interface: iface.clone(),
                address,
            },
            _ => StaticRouteNextHop::Ip { address },
        }
    } else if let Some(iface) = &route.interface
        && !iface.is_empty()
    {
        StaticRouteNextHop::Interface {
            interface: iface.clone(),
        }
    } else {
        return None;
    };

    Some(StaticRoute {
        vrf: route.vrf.clone().unwrap_or_else(|| DEFAULT_VRF.to_string()),
        prefix,
        next_hop,
        admin_distance: route.admin_distance,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    })
}

fn parse_host_or_cidr(raw: &str) -> Option<Ipv4Prefix> {
    let trimmed = raw.trim();
    if trimmed.contains('/') {
        trimmed.parse::<Ipv4Prefix>().ok()
    } else {
        let ip = trimmed.parse::<Ipv4Addr>().ok()?;
        Ipv4Prefix::new(ip, 32).ok()
    }
}

fn parse_acl_action(raw: &str) -> AclAction {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "allow" | "permit" | "accept" => AclAction::Permit,
        _ => AclAction::Deny,
    }
}

fn parse_ip_protocol(raw: &str) -> IpProtocol {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        "icmp" => IpProtocol::Icmp,
        "icmpv6" => IpProtocol::Icmpv6,
        "gre" => IpProtocol::Gre,
        "esp" => IpProtocol::Esp,
        "ah" => IpProtocol::Ah,
        "ospf" => IpProtocol::Ospf,
        "igmp" => IpProtocol::Igmp,
        "" | "any" | "ip" => IpProtocol::Any,
        other => other
            .parse::<u8>()
            .map_or(IpProtocol::Any, IpProtocol::Number),
    }
}

fn parse_port_list(specs: &[String]) -> Vec<PortRange> {
    let mut out = Vec::new();
    for spec in specs {
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("any") {
                continue;
            }
            if let Some((start_s, end_s)) = trimmed.split_once('-') {
                if let (Ok(start), Ok(end)) =
                    (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                    && let Ok(pr) = PortRange::new(start, end)
                {
                    out.push(pr);
                }
            } else if let Ok(port) = trimmed.parse::<u16>()
                && let Ok(pr) = PortRange::new(port, port)
            {
                out.push(pr);
            }
        }
    }
    out
}

fn apply_well_known_service(service: &str, rule: &mut ZonePolicyRule) {
    let lower = service.trim().to_ascii_lowercase();
    let (proto, port) = match lower.as_str() {
        "http" | "service-http" => (IpProtocol::Tcp, Some(80)),
        "https" | "service-https" => (IpProtocol::Tcp, Some(443)),
        "ssh" | "service-ssh" => (IpProtocol::Tcp, Some(22)),
        "dns" | "service-dns" => (IpProtocol::Udp, Some(53)),
        "ntp" | "service-ntp" => (IpProtocol::Udp, Some(123)),
        "icmp" | "ping" | "all_icmp" => (IpProtocol::Icmp, None),
        _ => return,
    };
    if !rule.ip_protocols.contains(&proto) {
        rule.ip_protocols.push(proto);
    }
    if let Some(p) = port
        && let Ok(pr) = PortRange::new(p, p)
        && !rule.dst_ports.contains(&pr)
    {
        rule.dst_ports.push(pr);
    }
}

// ---------------------------------------------------------------------------
// JSON deserialization helpers
// ---------------------------------------------------------------------------

fn json_err(msg: impl Into<String>) -> serde_json::Error {
    serde_json::Error::io(io::Error::new(io::ErrorKind::InvalidData, msg.into()))
}

fn require_object<'a>(
    val: &'a Value,
    ctx: &str,
) -> Result<&'a Map<String, Value>, serde_json::Error> {
    val.as_object()
        .ok_or_else(|| json_err(format!("{ctx} must be a JSON object")))
}

fn opt_str_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    None
}

fn bool_field(obj: &Map<String, Value>, keys: &[&str], default: bool) -> bool {
    for &k in keys {
        if let Some(val) = obj.get(k) {
            if let Some(b) = val.as_bool() {
                return b;
            }
            if let Some(s) = val.as_str() {
                let lower = s.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "true" | "yes" | "enable" | "enabled" | "all"
                ) {
                    return true;
                }
                if matches!(lower.as_str(), "false" | "no" | "disable" | "disabled") {
                    return false;
                }
            }
        }
    }
    default
}

fn str_list_field(obj: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    for &k in keys {
        if let Some(val) = obj.get(k) {
            if let Some(arr) = val.as_array() {
                return arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect();
            }
            if let Some(s) = val.as_str() {
                return vec![s.to_string()];
            }
        }
    }
    Vec::new()
}

fn str_list_map_field(obj: &Map<String, Value>, key: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    if let Some(map) = obj.get(key).and_then(Value::as_object) {
        for (k, v) in map {
            let list = match v {
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect(),
                Value::String(s) => vec![s.clone()],
                _ => Vec::new(),
            };
            out.insert(k.clone(), list);
        }
    }
    out
}

fn parse_static_routes_json(
    val: Option<&Value>,
) -> Result<Vec<ManagerStaticRoute>, serde_json::Error> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = require_object(item, "static_route")?;
        let prefix = opt_str_field(obj, &["prefix", "destination", "dst"])
            .ok_or_else(|| json_err("static_route missing 'prefix'"))?;
        let next_hop = opt_str_field(obj, &["next_hop", "gateway"]).unwrap_or_default();
        let interface = opt_str_field(obj, &["interface", "device"]);
        let admin_distance = obj
            .get("admin_distance")
            .or_else(|| obj.get("distance"))
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok());
        let vrf = opt_str_field(obj, &["vrf", "virtual_router"]);
        out.push(ManagerStaticRoute {
            prefix,
            next_hop,
            interface,
            admin_distance,
            vrf,
        });
    }
    Ok(out)
}

fn parse_optional_base_config(
    obj: &Map<String, Value>,
) -> Result<Option<NeutralConfig>, serde_json::Error> {
    match obj.get("base_config") {
        Some(v) if !v.is_null() => serde_json::from_value::<NeutralConfig>(v.clone()).map(Some),
        _ => Ok(None),
    }
}

fn parse_panorama_dg(
    val: &Value,
    key_name: Option<&str>,
) -> Result<PanoramaDeviceGroup, serde_json::Error> {
    let obj = require_object(val, "PanoramaDeviceGroup")?;
    let name = opt_str_field(obj, &["name"])
        .or_else(|| key_name.map(ToOwned::to_owned))
        .ok_or_else(|| json_err("PanoramaDeviceGroup missing 'name'"))?;
    let parent = opt_str_field(obj, &["parent"]);
    let addresses = parse_panorama_addr_list(obj.get("addresses"))?;
    let address_groups = parse_panorama_addr_group_list(obj.get("address_groups"))?;
    let services = parse_panorama_service_list(obj.get("services"))?;
    let applications = str_list_field(obj, &["applications", "application"]);
    let application_groups = parse_panorama_app_group_map(
        obj.get("application_groups")
            .or_else(|| obj.get("application-groups")),
    )?;
    let pre_rules = parse_panorama_rule_list(obj.get("pre_rules"))?;
    let post_rules = parse_panorama_rule_list(obj.get("post_rules"))?;
    let zones = str_list_field(obj, &["zones"]);

    Ok(PanoramaDeviceGroup {
        name,
        parent,
        addresses,
        address_groups,
        services,
        applications,
        application_groups,
        pre_rules,
        post_rules,
        zones,
    })
}

fn parse_panorama_app_group_map(
    val: Option<&Value>,
) -> Result<BTreeMap<String, Vec<String>>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    match v {
        Value::Object(map) => {
            for (name, item) in map {
                let members = match item {
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect(),
                    Value::Object(obj) => str_list_field(obj, &["members"]),
                    _ => Vec::new(),
                };
                out.insert(name.clone(), members);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                let obj = require_object(item, "PanoramaApplicationGroup")?;
                let name = opt_str_field(obj, &["name"])
                    .ok_or_else(|| json_err("PanoramaApplicationGroup missing 'name'"))?;
                let members = str_list_field(obj, &["members"]);
                out.insert(name, members);
            }
        }
        _ => {
            return Err(json_err(
                "Panorama application_groups must be an object or array",
            ));
        }
    }
    Ok(out)
}

fn parse_panorama_addr_list(
    val: Option<&Value>,
) -> Result<Vec<PanoramaAddressObject>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    match v {
        Value::Array(arr) => {
            for item in arr {
                let obj = require_object(item, "PanoramaAddressObject")?;
                let name = opt_str_field(obj, &["name"])
                    .ok_or_else(|| json_err("PanoramaAddressObject missing 'name'"))?;
                let ip_netmask = opt_str_field(obj, &["ip_netmask", "ip-netmask", "cidr"])
                    .ok_or_else(|| json_err("PanoramaAddressObject missing 'ip_netmask'"))?;
                let description = opt_str_field(obj, &["description"]);
                out.push(PanoramaAddressObject {
                    name,
                    ip_netmask,
                    description,
                });
            }
        }
        Value::Object(map) => {
            for (name, item) in map {
                let ip_netmask = match item {
                    Value::String(s) => s.clone(),
                    Value::Object(obj) => opt_str_field(obj, &["ip_netmask", "ip-netmask", "cidr"])
                        .ok_or_else(|| json_err("PanoramaAddressObject missing 'ip_netmask'"))?,
                    _ => return Err(json_err("invalid PanoramaAddressObject value")),
                };
                let description = item
                    .as_object()
                    .and_then(|o| opt_str_field(o, &["description"]));
                out.push(PanoramaAddressObject {
                    name: name.clone(),
                    ip_netmask,
                    description,
                });
            }
        }
        _ => return Err(json_err("Panorama addresses must be an array or object")),
    }
    Ok(out)
}

fn parse_panorama_addr_group_list(
    val: Option<&Value>,
) -> Result<Vec<PanoramaAddressGroup>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            let obj = require_object(item, "PanoramaAddressGroup")?;
            let name = opt_str_field(obj, &["name"])
                .ok_or_else(|| json_err("PanoramaAddressGroup missing 'name'"))?;
            let members = str_list_field(obj, &["members", "static"]);
            let description = opt_str_field(obj, &["description"]);
            out.push(PanoramaAddressGroup {
                name,
                members,
                description,
            });
        }
    }
    Ok(out)
}

fn parse_panorama_service_list(
    val: Option<&Value>,
) -> Result<Vec<PanoramaServiceObject>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(arr) = v.as_array() {
        for item in arr {
            let obj = require_object(item, "PanoramaServiceObject")?;
            let name = opt_str_field(obj, &["name"])
                .ok_or_else(|| json_err("PanoramaServiceObject missing 'name'"))?;
            let protocol = opt_str_field(obj, &["protocol"]).unwrap_or_else(|| "tcp".to_string());
            let dst_ports = str_list_field(obj, &["dst_ports", "destination_port", "port"]);
            let src_ports = str_list_field(obj, &["src_ports", "source_port"]);
            out.push(PanoramaServiceObject {
                name,
                protocol,
                dst_ports,
                src_ports,
            });
        }
    }
    Ok(out)
}

fn parse_panorama_rule_list(
    val: Option<&Value>,
) -> Result<Vec<PanoramaSecurityRule>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| json_err("Panorama rule list must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = require_object(item, "PanoramaSecurityRule")?;
        let name = opt_str_field(obj, &["name"])
            .ok_or_else(|| json_err("PanoramaSecurityRule missing 'name'"))?;
        out.push(PanoramaSecurityRule {
            name,
            src_zones: str_list_field(obj, &["src_zones", "from"]),
            dst_zones: str_list_field(obj, &["dst_zones", "to"]),
            src_addresses: str_list_field(obj, &["src_addresses", "source"]),
            dst_addresses: str_list_field(obj, &["dst_addresses", "destination"]),
            services: str_list_field(obj, &["services", "service"]),
            applications: str_list_field(obj, &["applications", "application"]),
            action: opt_str_field(obj, &["action"]).unwrap_or_else(|| "deny".to_string()),
            disabled: bool_field(obj, &["disabled"], false),
            log: bool_field(obj, &["log", "log_end", "log_start"], false),
        });
    }
    Ok(out)
}

fn parse_panorama_device(
    val: &Value,
    key_name: Option<&str>,
) -> Result<PanoramaManagedDevice, serde_json::Error> {
    let obj = require_object(val, "PanoramaManagedDevice")?;
    let name = opt_str_field(obj, &["name"])
        .or_else(|| key_name.map(ToOwned::to_owned))
        .ok_or_else(|| json_err("PanoramaManagedDevice missing 'name'"))?;
    let vsys_device_groups = parse_str_map_field(
        obj.get("vsys_device_groups")
            .or_else(|| obj.get("vsys-device-groups")),
    );
    let device_group = opt_str_field(obj, &["device_group"]).unwrap_or_default();
    if device_group.is_empty() && vsys_device_groups.is_empty() {
        return Err(json_err(
            "PanoramaManagedDevice missing 'device_group' or 'vsys_device_groups'",
        ));
    }

    Ok(PanoramaManagedDevice {
        name,
        device_group,
        vsys_device_groups,
        template_stack: str_list_field(obj, &["template_stack"]),
        local_addresses: parse_panorama_addr_list(obj.get("local_addresses"))?,
        local_address_groups: parse_panorama_addr_group_list(obj.get("local_address_groups"))?,
        local_services: parse_panorama_service_list(obj.get("local_services"))?,
        local_applications: str_list_field(obj, &["local_applications"]),
        local_application_groups: parse_panorama_app_group_map(
            obj.get("local_application_groups"),
        )?,
        local_rules: parse_panorama_rule_list(obj.get("local_rules"))?,
        zones: str_list_map_field(obj, "zones"),
        interfaces: str_list_map_field(obj, "interfaces"),
        static_routes: parse_static_routes_json(obj.get("static_routes"))?,
        base_config: parse_optional_base_config(obj)?,
    })
}

fn parse_str_map_field(val: Option<&Value>) -> BTreeMap<String, String> {
    let Some(Value::Object(map)) = val else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_string());
        }
    }
    out
}

fn parse_fmg_address_list(
    val: Option<&Value>,
) -> Result<Vec<FortiManagerAddress>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| json_err("FortiManager addresses must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = require_object(item, "FortiManagerAddress")?;
        let name = opt_str_field(obj, &["name"])
            .ok_or_else(|| json_err("FortiManagerAddress missing 'name'"))?;
        let default_prefixes = str_list_field(obj, &["default_prefixes", "subnets", "subnet"]);
        let dynamic_mappings = str_list_map_field(obj, "dynamic_mappings");
        out.push(FortiManagerAddress {
            name,
            default_prefixes,
            dynamic_mappings,
        });
    }
    Ok(out)
}

fn parse_fmg_policy_list(
    val: Option<&Value>,
) -> Result<Vec<FortiManagerPolicy>, serde_json::Error> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| json_err("FortiManager policy list must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = require_object(item, "FortiManagerPolicy")?;
        let id = obj
            .get("id")
            .or_else(|| obj.get("policyid"))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let name = opt_str_field(obj, &["name"]).unwrap_or_else(|| format!("policy-{id}"));
        out.push(FortiManagerPolicy {
            id,
            name,
            src_interfaces: str_list_field(obj, &["src_interfaces", "srcintf", "src_zones"]),
            dst_interfaces: str_list_field(obj, &["dst_interfaces", "dstintf", "dst_zones"]),
            src_addresses: str_list_field(obj, &["src_addresses", "srcaddr"]),
            dst_addresses: str_list_field(obj, &["dst_addresses", "dstaddr"]),
            services: str_list_field(obj, &["services", "service"]),
            action: opt_str_field(obj, &["action"]).unwrap_or_else(|| "deny".to_string()),
            enabled: bool_field(obj, &["enabled", "status"], true),
            log: bool_field(obj, &["log", "logtraffic"], false),
        });
    }
    Ok(out)
}

fn parse_fmg_package(
    val: &Value,
    key_name: Option<&str>,
) -> Result<FortiManagerPolicyPackage, serde_json::Error> {
    let obj = require_object(val, "FortiManagerPolicyPackage")?;
    let name = opt_str_field(obj, &["name"])
        .or_else(|| key_name.map(ToOwned::to_owned))
        .ok_or_else(|| json_err("FortiManagerPolicyPackage missing 'name'"))?;
    let parent = opt_str_field(obj, &["parent"]);
    let addresses = parse_fmg_address_list(obj.get("addresses"))?;
    let policies = parse_fmg_policy_list(obj.get("policies"))?;
    Ok(FortiManagerPolicyPackage {
        name,
        parent,
        addresses,
        policies,
    })
}

fn parse_fmg_device(
    val: &Value,
    key_name: Option<&str>,
) -> Result<FortiManagerDevice, serde_json::Error> {
    let obj = require_object(val, "FortiManagerDevice")?;
    let name = opt_str_field(obj, &["name"])
        .or_else(|| key_name.map(ToOwned::to_owned))
        .ok_or_else(|| json_err("FortiManagerDevice missing 'name'"))?;
    let policy_package = opt_str_field(obj, &["policy_package"])
        .ok_or_else(|| json_err("FortiManagerDevice missing 'policy_package'"))?;
    Ok(FortiManagerDevice {
        name,
        policy_package,
        dynamic_mappings: str_list_map_field(obj, "dynamic_mappings"),
        zones: str_list_map_field(obj, "zones"),
        interfaces: str_list_map_field(obj, "interfaces"),
        static_routes: parse_static_routes_json(obj.get("static_routes"))?,
        base_config: parse_optional_base_config(obj)?,
    })
}
