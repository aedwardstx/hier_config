//! Vendor- and hierarchy-aware effective IP/L3 MTU resolution (`effective_mtu`).
//!
//! When an interface's `mtu` field is `None` (implicit), [`effective_mtu`]
//! resolves the effective IP/L3 MTU deterministically across a 5-level
//! precedence hierarchy:
//!
//! 1. [`MtuSource::Explicit`]: explicit `iface.mtu` (`Some(m)`).
//! 2. [`MtuSource::ParentInherited`]: subinterfaces (`Eth1/1.100`, `Gi0/0.200`,
//!    `ae0.100`, `Po1.50`) inheriting their parent interface's explicit MTU.
//! 3. [`MtuSource::DeviceDefault`]: device-level default MTU stanzas
//!    (Arista EOS `interface defaults` -> `mtu <N>`, Cisco IOS/IOS-XE
//!    `system mtu [routing|jumbo] <N>`, Cisco NX-OS `system jumbomtu <N>`,
//!    HP `ProCurve` VLAN `jumbo`).
//! 4. [`MtuSource::TunnelEncapDefault`]: tunnel interfaces (`Tunnel*`, `gre*`,
//!    `gr-*`, `st0*`, or typed `iface.tunnel`) defaulting to `1476` (GRE over
//!    IPv4) or `1420` (`IPsec` / GRE-over-`IPsec`).
//! 5. [`MtuSource::VendorDefault`]: standard `1500` for transit interfaces and
//!    `65535` for loopbacks.

use crate::device::DeviceConfig;
use crate::evpn::TunnelConfig;
use crate::interface::InterfaceConfig;
use crate::residual::ResidualConfig;
use crate::schema::NeutralConfig;
use crate::vendor_ext::VendorExtension;
use crate::vrf_leak::is_loopback_interface_name;
use serde::{Deserialize, Serialize};

/// Standard default IP/L3 MTU for Ethernet and transit interfaces (bytes).
pub const DEFAULT_ETHERNET_IP_MTU: u32 = 1500;

/// Default IP/L3 MTU for GRE-over-IPv4 tunnel interfaces (`1500 - 20B IPv4 - 4B GRE`).
pub const DEFAULT_GRE_IPV4_MTU: u32 = 1476;

/// Default IP/L3 MTU for `IPsec` / GRE-over-`IPsec` tunnel interfaces (bytes).
pub const DEFAULT_IPSEC_TUNNEL_MTU: u32 = 1420;

/// Default IP/L3 MTU for loopback interfaces (bytes).
pub const DEFAULT_LOOPBACK_MTU: u32 = 65535;

/// Default jumbo MTU enabled by HP `ProCurve` `vlan <id>` -> `jumbo` (bytes).
pub const DEFAULT_PROCURVE_JUMBO_MTU: u32 = 9216;

/// Provenance of an interface's resolved effective IP/L3 MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtuSource {
    /// Explicitly configured on the interface (`iface.mtu == Some(m)`).
    Explicit,
    /// Inherited from the parent physical or LAG interface (e.g. `Gi0/0.100` -> `Gi0/0`).
    ParentInherited,
    /// Derived from a device-level default MTU stanza (`interface defaults`,
    /// `system mtu`, `system jumbomtu`, or HP `ProCurve` VLAN `jumbo`).
    DeviceDefault,
    /// Derived from tunnel encapsulation overhead (`1476` for GRE, `1420` for `IPsec`).
    TunnelEncapDefault,
    /// Standard vendor default (`1500` for transit interfaces, `65535` for loopbacks).
    VendorDefault,
}

impl MtuSource {
    /// Returns the canonical `snake_case` name of this MTU source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::ParentInherited => "parent_inherited",
            Self::DeviceDefault => "device_default",
            Self::TunnelEncapDefault => "tunnel_encap_default",
            Self::VendorDefault => "vendor_default",
        }
    }
}

/// Resolved effective IP/L3 MTU for an interface along with its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EffectiveMtu {
    /// Effective IP/L3 MTU in bytes.
    pub mtu: u32,
    /// Provenance describing how [`Self::mtu`] was resolved.
    pub source: MtuSource,
}

impl EffectiveMtu {
    /// Constructs a new [`EffectiveMtu`].
    #[must_use]
    pub const fn new(mtu: u32, source: MtuSource) -> Self {
        Self { mtu, source }
    }
}

/// Resolves the effective IP/L3 MTU of `iface_name` on `device`, consulting
/// Ring 1 (`neutral`), Ring 2 (`vendor_ext`), and Ring 3 (`residual`).
#[must_use]
pub fn effective_mtu(device: &DeviceConfig, iface_name: &str) -> EffectiveMtu {
    effective_mtu_inner(
        &device.neutral,
        device.vendor_ext.as_deref(),
        Some(&device.residual),
        iface_name,
        DEFAULT_ETHERNET_IP_MTU,
    )
}

/// Resolves the effective IP/L3 MTU of `iface_name` on `device`, using
/// `vendor_default_mtu` when falling back to [`MtuSource::VendorDefault`] on a
/// non-loopback interface.
#[must_use]
pub fn effective_mtu_for_device_with_default(
    device: &DeviceConfig,
    iface_name: &str,
    vendor_default_mtu: u32,
) -> EffectiveMtu {
    effective_mtu_inner(
        &device.neutral,
        device.vendor_ext.as_deref(),
        Some(&device.residual),
        iface_name,
        vendor_default_mtu,
    )
}

/// Resolves the effective IP/L3 MTU of `iface_name` from a [`NeutralConfig`] and
/// optional Ring 2 [`VendorExtension`] (without a Ring 3 residual tree).
#[must_use]
pub fn effective_mtu_with_ext(
    config: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    iface_name: &str,
) -> EffectiveMtu {
    effective_mtu_inner(
        config,
        vendor_ext,
        None,
        iface_name,
        DEFAULT_ETHERNET_IP_MTU,
    )
}

fn effective_mtu_inner(
    config: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    residual: Option<&ResidualConfig>,
    iface_name: &str,
    vendor_default_mtu: u32,
) -> EffectiveMtu {
    let iface = config.interfaces.get(iface_name);

    // Precedence 1: Explicit interface MTU (`iface.mtu`, Ring 2 `ip mtu`, or Ring 3 residual `ip mtu`).
    if let Some(m) = iface
        .and_then(|i| i.mtu)
        .or_else(|| find_vendor_ext_interface_ip_mtu(vendor_ext, iface_name))
        .or_else(|| find_residual_interface_ip_mtu(residual, iface_name))
    {
        return EffectiveMtu::new(m, MtuSource::Explicit);
    }

    // Precedence 2: Parent-inherited MTU for subinterfaces (e.g. Gi0/0.100 -> Gi0/0).
    if let Some(parent_mtu) = resolve_parent_explicit_mtu(config, iface_name) {
        return EffectiveMtu::new(parent_mtu, MtuSource::ParentInherited);
    }

    let is_loopback = is_loopback_interface_name(iface_name);
    let is_tunnel = is_tunnel_interface(iface_name, iface);

    // Precedence 3: Device-level default MTU (non-loopback, non-tunnel).
    if !is_loopback
        && !is_tunnel
        && let Some(dev_mtu) = resolve_device_default_mtu(vendor_ext, residual, iface_name, iface)
    {
        return EffectiveMtu::new(dev_mtu, MtuSource::DeviceDefault);
    }

    // Precedence 4: Tunnel encapsulation default (GRE 1476, IPsec 1420).
    if is_tunnel {
        let is_ipsec = iface
            .and_then(|i| i.tunnel.as_deref())
            .is_some_and(TunnelConfig::is_ipsec)
            || is_ipsec_tunnel_name(iface_name);
        let tunnel_mtu = if is_ipsec {
            DEFAULT_IPSEC_TUNNEL_MTU
        } else {
            DEFAULT_GRE_IPV4_MTU
        };
        return EffectiveMtu::new(tunnel_mtu, MtuSource::TunnelEncapDefault);
    }

    // Precedence 5: Standard vendor default (65535 for loopbacks, 1500 otherwise).
    if is_loopback {
        EffectiveMtu::new(DEFAULT_LOOPBACK_MTU, MtuSource::VendorDefault)
    } else {
        EffectiveMtu::new(vendor_default_mtu, MtuSource::VendorDefault)
    }
}

fn resolve_parent_explicit_mtu(config: &NeutralConfig, iface_name: &str) -> Option<u32> {
    let mut current = iface_name;
    for _ in 0..4 {
        let (parent, _unit) = current.rsplit_once('.')?;
        if parent.is_empty() {
            return None;
        }
        if let Some(m) = config.interfaces.get(parent).and_then(|p| p.mtu) {
            return Some(m);
        }
        current = parent;
    }
    None
}

fn resolve_device_default_mtu(
    vendor_ext: Option<&VendorExtension>,
    residual: Option<&ResidualConfig>,
    iface_name: &str,
    iface: Option<&InterfaceConfig>,
) -> Option<u32> {
    // 3a. Arista EOS `interface defaults` stanza (Ring 2 vendor_ext or Ring 3 residual).
    if let Some(mtu) = resolve_eos_interface_defaults_mtu(vendor_ext, residual, iface_name) {
        return Some(mtu);
    }

    // 3b. Cisco IOS/IOS-XE `system mtu routing <N>` takes precedence over `system mtu jumbo <N>` for L3.
    if let Some(mtu) = find_residual_root_mtu(residual, "system mtu routing ") {
        return Some(mtu);
    }

    // 3c. HP ProCurve VLAN `jumbo` (defaults to 9216 or global `jumbo max-frame-size <N>`).
    if let Some(mtu) = resolve_procurve_vlan_jumbo_mtu(vendor_ext, residual, iface_name, iface) {
        return Some(mtu);
    }

    // 3d. Global `system_jumbomtu` from Ring 2 vendor_ext (IOS `system mtu [jumbo]`,
    //     NX-OS `system jumbomtu`, EOS `system jumbomtu`, ProCurve `jumbo max-frame-size`).
    if let Some(mtu) = vendor_ext.and_then(|ve| ve.data().system_jumbomtu) {
        return Some(mtu);
    }

    // 3e. Fallback to Ring 3 residual for unlowered global system MTU directives.
    for prefix in [
        "system mtu jumbo ",
        "system mtu ",
        "system jumbomtu ",
        "jumbo max-frame-size ",
    ] {
        if let Some(mtu) = find_residual_root_mtu(residual, prefix) {
            return Some(mtu);
        }
    }

    None
}

fn resolve_eos_interface_defaults_mtu(
    vendor_ext: Option<&VendorExtension>,
    residual: Option<&ResidualConfig>,
    iface_name: &str,
) -> Option<u32> {
    if let Some(lines) = vendor_ext.and_then(|ve| ve.data().stanzas.get("interface defaults"))
        && let Some(mtu) = parse_eos_interface_defaults_lines(lines, iface_name)
    {
        return Some(mtu);
    }

    let res = residual?;
    let tree = &res.tree;
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if node.text.trim().eq_ignore_ascii_case("interface defaults") {
            let mut collected = Vec::new();
            collect_tree_stanza_lines(tree, top_id, 0, &mut collected);
            if let Some(mtu) = parse_eos_interface_defaults_lines(&collected, iface_name) {
                return Some(mtu);
            }
        }
    }
    None
}

fn collect_tree_stanza_lines(
    tree: &hier_config_core::Tree,
    parent_id: hier_config_core::NodeId,
    depth: usize,
    out: &mut Vec<String>,
) {
    let indent = "  ".repeat(depth);
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if !text.is_empty() {
            out.push(format!("{indent}{text}"));
        }
        if child.is_branch() {
            collect_tree_stanza_lines(tree, cid, depth + 1, out);
        }
    }
}

fn parse_eos_interface_defaults_lines(lines: &[String], iface_name: &str) -> Option<u32> {
    let mut global_mtu: Option<u32> = None;
    let mut ethernet_mtu: Option<u32> = None;
    let mut subsection: Option<&str> = None;

    for raw in lines {
        let is_indented = raw.starts_with(' ') || raw.starts_with('\t');
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_indented {
            if let Some(mtu) = parse_mtu_directive(trimmed) {
                global_mtu = Some(mtu);
                subsection = None;
            } else {
                subsection = Some(trimmed);
            }
        } else if subsection.is_some_and(|s| s.eq_ignore_ascii_case("ethernet"))
            && let Some(mtu) = parse_mtu_directive(trimmed)
        {
            ethernet_mtu = Some(mtu);
        }
    }

    if is_ethernet_or_lag_interface(iface_name)
        && let Some(mtu) = ethernet_mtu
    {
        return Some(mtu);
    }
    global_mtu
}

fn parse_mtu_directive(trimmed: &str) -> Option<u32> {
    trimmed
        .strip_prefix("mtu ")
        .or_else(|| trimmed.strip_prefix("ip mtu "))
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn resolve_procurve_vlan_jumbo_mtu(
    vendor_ext: Option<&VendorExtension>,
    residual: Option<&ResidualConfig>,
    iface_name: &str,
    iface: Option<&InterfaceConfig>,
) -> Option<u32> {
    let is_procurve = matches!(vendor_ext, Some(VendorExtension::HpProcurve(_)))
        || residual
            .is_some_and(|r| r.tree.driver.platform == hier_config_core::Platform::HpProcurve);
    if !is_procurve {
        return None;
    }

    let vlan_id = parse_vlan_id_for_interface(iface_name, iface)?;
    let stanza_key = format!("vlan {vlan_id}");
    let has_jumbo = vendor_ext
        .and_then(|ve| ve.data().stanzas.get(&stanza_key))
        .is_some_and(|lines| lines.iter().any(|l| l.trim().eq_ignore_ascii_case("jumbo")))
        || residual_stanza_contains(residual, &stanza_key, "jumbo");

    if has_jumbo {
        let jumbo_mtu = vendor_ext
            .and_then(|ve| ve.data().system_jumbomtu)
            .unwrap_or(DEFAULT_PROCURVE_JUMBO_MTU);
        Some(jumbo_mtu)
    } else {
        None
    }
}

fn parse_vlan_id_for_interface(iface_name: &str, iface: Option<&InterfaceConfig>) -> Option<u16> {
    let lower = iface_name.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("vlan") {
        let trimmed = rest.trim_start_matches([' ', '.']);
        if let Ok(vid) = trimmed.parse::<u16>() {
            return Some(vid);
        }
    }
    iface.and_then(|i| i.access_vlan().or_else(|| i.native_vlan()))
}

fn residual_stanza_contains(
    residual: Option<&ResidualConfig>,
    header: &str,
    child_exact: &str,
) -> bool {
    let Some(res) = residual else {
        return false;
    };
    let tree = &res.tree;
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if node.text.trim().eq_ignore_ascii_case(header) {
            for cid in tree.arena[top_id].children.iter() {
                if let Some(child) = tree.get(cid)
                    && child.text.trim().eq_ignore_ascii_case(child_exact)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn find_vendor_ext_interface_ip_mtu(
    vendor_ext: Option<&VendorExtension>,
    iface_name: &str,
) -> Option<u32> {
    let kv = vendor_ext?.data().interface_extra_kv.get(iface_name)?;
    kv.get("ip mtu")
        .or_else(|| kv.get("mtu"))
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn find_residual_interface_ip_mtu(
    residual: Option<&ResidualConfig>,
    iface_name: &str,
) -> Option<u32> {
    let res = residual?;
    let tree = &res.tree;
    let header = format!("interface {iface_name}");
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if node.text.trim().eq_ignore_ascii_case(&header) {
            for cid in tree.arena[top_id].children.iter() {
                if let Some(child) = tree.get(cid)
                    && let Some(mtu) = parse_mtu_directive(child.text.trim())
                {
                    return Some(mtu);
                }
            }
        }
    }
    None
}

fn find_residual_root_mtu(residual: Option<&ResidualConfig>, prefix: &str) -> Option<u32> {
    let res = residual?;
    let tree = &res.tree;
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if let Some(rest) = node.text.trim().strip_prefix(prefix)
            && let Ok(mtu) = rest.trim().parse::<u32>()
        {
            return Some(mtu);
        }
    }
    None
}

fn is_ethernet_or_lag_interface(iface_name: &str) -> bool {
    let base = iface_name.split('.').next().unwrap_or(iface_name);
    let lower = base.to_ascii_lowercase();
    lower.starts_with("eth")
        || lower.starts_with("gi")
        || lower.starts_with("fa")
        || lower.starts_with("te")
        || lower.starts_with("fo")
        || lower.starts_with("hu")
        || lower.starts_with("tw")
        || lower.starts_with("po")
        || lower.starts_with("ae")
        || lower.starts_with("ge-")
        || lower.starts_with("xe-")
        || lower.starts_with("et-")
        || lower.starts_with("swp")
        || lower.starts_with("bundle-ether")
}

fn is_tunnel_interface(iface_name: &str, iface: Option<&InterfaceConfig>) -> bool {
    if iface.is_some_and(|i| i.tunnel.is_some()) {
        return true;
    }
    let base = iface_name.split('.').next().unwrap_or(iface_name);
    let lower = base.to_ascii_lowercase();
    lower.starts_with("tunnel")
        || lower.starts_with("gr-")
        || has_prefix_then_boundary(&lower, "gre")
        || has_prefix_then_boundary(&lower, "st0")
        || lower.starts_with("ipsec")
        || has_prefix_then_boundary(&lower, "vti")
}

fn is_ipsec_tunnel_name(iface_name: &str) -> bool {
    let base = iface_name.split('.').next().unwrap_or(iface_name);
    let lower = base.to_ascii_lowercase();
    has_prefix_then_boundary(&lower, "st0")
        || lower.starts_with("ipsec")
        || has_prefix_then_boundary(&lower, "vti")
}

fn has_prefix_then_boundary(lower: &str, prefix: &str) -> bool {
    let Some(rest) = lower.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty()
        || rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evpn::{TunnelConfig, TunnelMode};
    use crate::residual::{ConsumedNodes, ResidualConfig};
    use crate::vendor_ext::{PlatformExtensionData, VendorExtension};
    use hier_config_core::{Platform, Tree};

    #[test]
    fn explicit_mtu_overrides_parent_device_and_tunnel_defaults() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Gi0/0".into(), InterfaceConfig::new("Gi0/0").with_mtu(9000));
        neutral.interfaces.insert(
            "Gi0/0.100".into(),
            InterfaceConfig::new("Gi0/0.100").with_mtu(1400),
        );
        neutral.interfaces.insert(
            "Tunnel0".into(),
            InterfaceConfig::new("Tunnel0").with_mtu(1380),
        );
        let mut dev = DeviceConfig::from_neutral(neutral);
        dev.vendor_ext_mut(Platform::CiscoIos)
            .data_mut()
            .system_jumbomtu = Some(9216);

        assert_eq!(
            effective_mtu(&dev, "Gi0/0.100"),
            EffectiveMtu::new(1400, MtuSource::Explicit)
        );
        assert_eq!(
            effective_mtu(&dev, "Tunnel0"),
            EffectiveMtu::new(1380, MtuSource::Explicit)
        );
    }

    #[test]
    fn subinterface_inherits_parent_explicit_mtu() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Gi0/0".into(), InterfaceConfig::new("Gi0/0").with_mtu(9000));
        neutral
            .interfaces
            .insert("Gi0/0.100".into(), InterfaceConfig::new("Gi0/0.100"));
        let dev = DeviceConfig::from_neutral(neutral);

        assert_eq!(
            effective_mtu(&dev, "Gi0/0.100"),
            EffectiveMtu::new(9000, MtuSource::ParentInherited)
        );
    }

    #[test]
    fn arista_eos_interface_defaults_propagates_to_implicit_ethernet() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Ethernet1".into(), InterfaceConfig::new("Ethernet1"));
        neutral
            .interfaces
            .insert("Loopback0".into(), InterfaceConfig::new("Loopback0"));
        let mut dev = DeviceConfig::from_neutral(neutral);
        dev.vendor_ext_mut(Platform::AristaEos)
            .data_mut()
            .stanzas
            .insert("interface defaults".into(), vec!["mtu 9214".into()]);

        assert_eq!(
            effective_mtu(&dev, "Ethernet1"),
            EffectiveMtu::new(9214, MtuSource::DeviceDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "Loopback0"),
            EffectiveMtu::new(65535, MtuSource::VendorDefault)
        );
    }

    #[test]
    fn arista_eos_interface_defaults_ethernet_subsection() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Ethernet1".into(), InterfaceConfig::new("Ethernet1"));
        neutral
            .interfaces
            .insert("Vlan10".into(), InterfaceConfig::new("Vlan10"));
        let mut dev = DeviceConfig::from_neutral(neutral);
        dev.vendor_ext_mut(Platform::AristaEos)
            .data_mut()
            .stanzas
            .insert(
                "interface defaults".into(),
                vec!["ethernet".into(), "  mtu 9214".into()],
            );

        assert_eq!(
            effective_mtu(&dev, "Ethernet1"),
            EffectiveMtu::new(9214, MtuSource::DeviceDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "Vlan10"),
            EffectiveMtu::new(1500, MtuSource::VendorDefault)
        );
    }

    #[test]
    fn cisco_ios_system_mtu_routing_overrides_system_mtu_jumbo() {
        let mut neutral = NeutralConfig::new();
        neutral.interfaces.insert(
            "GigabitEthernet0/1".into(),
            InterfaceConfig::new("GigabitEthernet0/1"),
        );
        let tree =
            Tree::from_str(Platform::CiscoIos, "system mtu routing 1500\n").expect("parse tree");
        let residual =
            ResidualConfig::from_unconsumed(&tree, &ConsumedNodes::default()).expect("residual");
        let mut dev = DeviceConfig::new(neutral, residual);
        dev.vendor_ext = Some(Box::new(VendorExtension::CiscoIos(PlatformExtensionData {
            system_jumbomtu: Some(9000),
            ..PlatformExtensionData::default()
        })));

        assert_eq!(
            effective_mtu(&dev, "GigabitEthernet0/1"),
            EffectiveMtu::new(1500, MtuSource::DeviceDefault)
        );
    }

    #[test]
    fn procurve_vlan_jumbo_resolves_to_9216() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Vlan10".into(), InterfaceConfig::new("Vlan10"));
        neutral
            .interfaces
            .insert("Vlan20".into(), InterfaceConfig::new("Vlan20"));
        let mut dev = DeviceConfig::from_neutral(neutral);
        dev.vendor_ext_mut(Platform::HpProcurve)
            .data_mut()
            .stanzas
            .insert("vlan 10".into(), vec!["jumbo".into()]);

        assert_eq!(
            effective_mtu(&dev, "Vlan10"),
            EffectiveMtu::new(9216, MtuSource::DeviceDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "Vlan20"),
            EffectiveMtu::new(1500, MtuSource::VendorDefault)
        );
    }

    #[test]
    fn tunnel_interfaces_resolve_encap_defaults() {
        let mut neutral = NeutralConfig::new();
        neutral
            .interfaces
            .insert("Tunnel0".into(), InterfaceConfig::new("Tunnel0"));
        let mut ipsec_tun = InterfaceConfig::new("Tunnel1");
        ipsec_tun.tunnel = Some(Box::new(TunnelConfig {
            mode: Some(TunnelMode::IpsecIpv4),
            ..TunnelConfig::default()
        }));
        neutral.interfaces.insert("Tunnel1".into(), ipsec_tun);
        neutral
            .interfaces
            .insert("st0.0".into(), InterfaceConfig::new("st0.0"));
        neutral
            .interfaces
            .insert("gr-0/0/0.0".into(), InterfaceConfig::new("gr-0/0/0.0"));
        let dev = DeviceConfig::from_neutral(neutral);

        assert_eq!(
            effective_mtu(&dev, "Tunnel0"),
            EffectiveMtu::new(1476, MtuSource::TunnelEncapDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "Tunnel1"),
            EffectiveMtu::new(1420, MtuSource::TunnelEncapDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "st0.0"),
            EffectiveMtu::new(1420, MtuSource::TunnelEncapDefault)
        );
        assert_eq!(
            effective_mtu(&dev, "gr-0/0/0.0"),
            EffectiveMtu::new(1476, MtuSource::TunnelEncapDefault)
        );
    }
}
