#![allow(clippy::doc_markdown)]
//! Ring 2 typed `VendorExtension` IR covering non-portable hardware, ASIC, daemon, and OS-specific
//! stanzas across all 14 built-in `Platform` variants.
//!
//! Stored behind `Option<Box<VendorExtension>>` on [`crate::NeutralConfig`] (`8 B` when absent).
//! Exposes vendor-neutral projections (`telemetry_agent_postures()`, `flatten_entries()`) for
//! cohort symmetry (`SiteSymmetryQuestion`), compliance (`VendorExtensionsQuestion`), and
//! cross-vendor translation disposition (`MappedEquivalent` / `SafeTargetDefaultDrop` /
//! `ManualHardwareReview`).

use crate::firewall::CbacInspectGroup;
use crate::linux_tc::{LinuxMangleRule, LinuxPolicyRule, LinuxTrafficControl};
use crate::vrf_leak::RibGroup;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Junos SRX chassis cluster fabric redundancy mode (`set chassis fabric redundancy-mode ...`, #10400).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FabricRedundancyMode {
    /// Active/backup redundancy mode (`redundant`, Junos SRX default).
    Redundant,
    /// Active/active increased-bandwidth fabric mode (`increased-bandwidth`).
    IncreasedBandwidth,
}

/// VLAN Trunking Protocol (VTP) operating mode on Cisco/compatible switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VtpMode {
    /// VTP server mode.
    Server,
    /// VTP client mode.
    Client,
    /// VTP transparent mode (only locally defined VLANs are forwarded).
    Transparent,
    /// VTP disabled/off.
    Off,
}

/// Disposition classification when translating a Ring 2 vendor extension to another platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VendorExtDisposition {
    /// Has a known semantic equivalent on the target platform and was automatically mapped.
    MappedEquivalent,
    /// Platform-specific default/cosmetic toggle safely dropped on target platform.
    SafeTargetDefaultDrop,
    /// Hardware/ASIC/script directive with no automatic equivalent; requires manual review
    /// (fails closed in `RenderMode::Strict`).
    ManualHardwareReview,
}

impl VendorExtDisposition {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MappedEquivalent => "mapped_equivalent",
            Self::SafeTargetDefaultDrop => "safe_target_default_drop",
            Self::ManualHardwareReview => "manual_hardware_review",
        }
    }
}

/// Flattened deterministic row for `VendorExtensionsQuestion` & `SiteSymmetryQuestion`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VendorExtRow {
    /// Platform family tag (e.g., `"arista_eos"`, `"cisco_nxos"`).
    pub platform: String,
    /// Category (e.g., `"tcam"`, `"daemon"`, `"feature"`, `"hardware"`, `"script"`).
    pub category: String,
    /// Key identifier (e.g., `"tcam_profile"`, `"TerminAttr"`, `"nxos_feature"`).
    pub key: String,
    /// Stringified value.
    pub value: String,
    /// Cross-vendor portability classification.
    pub portability: VendorExtDisposition,
}

/// Vendor-neutral telemetry agent posture projection (e.g., EOS `TerminAttr`, XR `gRPC`, SRL `gnmi-server`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TelemetryAgentPosture {
    /// Agent/daemon name (e.g., `"TerminAttr"`, `"grpc"`).
    pub agent_name: String,
    /// Whether the agent is enabled/running.
    pub enabled: bool,
    /// Target collector(s) or listening address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
}

/// Shared structured hardware/OS extension payload used across all 14 `Platform` variants
/// and extended platforms (such as Linux).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformExtensionData {
    /// ASIC / TCAM forwarding profile (e.g., `"vxlan-routing"`, `"l3-heavy"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcam_profile: Option<String>,
    /// Global system jumbo MTU (`system jumbomtu <N>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_jumbomtu: Option<u32>,
    /// Transceiver / port breakout mappings (`interface -> mode`, e.g., `"Ethernet1/1" -> "4x25g"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub port_breakouts: BTreeMap<String, String>,
    /// Enabled OS feature toggles (e.g., NX-OS `feature bgp`, `feature nv overlay`, IOS `service timestamps`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub features: BTreeSet<String>,
    /// On-box daemons / agents (`name -> command/args`, e.g., EOS `daemon TerminAttr`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub daemons: BTreeMap<String, String>,
    /// On-box event scripts / handlers (`EEM`, `event-handler`, `SLAX`) — always `ManualHardwareReview`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub event_scripts: BTreeMap<String, String>,
    /// Additional typed hardware/OS key-value attributes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_attributes: BTreeMap<String, String>,
    /// Optional Cisco VTP (VLAN Trunking Protocol) mode (`vtp mode transparent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtp_mode: Option<VtpMode>,
    /// Cisco IOS/IOS-XE CBAC inspection groups (`ip inspect name <NAME> <proto>`, #1296).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cbac_groups: BTreeMap<String, CbacInspectGroup>,
    /// Cisco IOS per-interface inbound CBAC inspection group (`iface -> group_name`, #1296).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_cbac_in: BTreeMap<String, String>,
    /// Cisco IOS per-interface outbound CBAC inspection group (`iface -> group_name`, #1296).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_cbac_out: BTreeMap<String, String>,
    /// Junos `routing-options rib-groups` definitions keyed by rib-group name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rib_groups: BTreeMap<String, RibGroup>,
    /// Optional Junos SRX chassis cluster fabric redundancy mode (#10400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_redundancy_mode: Option<FabricRedundancyMode>,
    /// Junos per-interface `family inet|inet6 filter group <grp>` membership (`iface -> group`, #6186).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_filter_groups: BTreeMap<String, String>,
    /// Junos per-interface intra-device logical peer interface (`lt-*` `peer-unit`, `iface -> peer`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_peers: BTreeMap<String, String>,
    /// Arista EOS Virtual ARP (VARP) global virtual-router MAC address (`ip virtual-router mac-address`, #7863).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub varp_virtual_router_mac: Option<String>,
    /// Ring 2 per-interface vendor-specific non-secret CLI flags keyed by canonical interface name
    /// (e.g. IOS `"negotiation auto"`, `"nmsp attachment suppress"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_extra_flags: BTreeMap<String, BTreeSet<String>>,
    /// Ring 2 per-interface vendor-specific non-secret key-value directives keyed by canonical interface name
    /// (e.g. AOS-CX `"vsx-sync" -> "active-gateways policies"`, NX-OS `"fex associate" -> "101"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_extra_kv: BTreeMap<String, BTreeMap<String, String>>,
    /// Linux policy-based routing rules (`ip rule`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_policy_rules: Vec<LinuxPolicyRule>,
    /// Linux netfilter mangle rules (`iptables *mangle` / `nftables` mark/DSCP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_mangle_rules: Vec<LinuxMangleRule>,
    /// Linux Traffic Control (`tc`) qdiscs, classes, and filters.
    #[serde(default, skip_serializing_if = "LinuxTrafficControl::is_empty")]
    pub linux_tc: LinuxTrafficControl,
    /// Structured non-secret vendor-specific multi-line hardware/OS stanzas (`header -> lines`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stanzas: BTreeMap<String, Vec<String>>,
}

impl PlatformExtensionData {
    /// Returns `true` when no platform extension fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tcam_profile.is_none()
            && self.system_jumbomtu.is_none()
            && self.port_breakouts.is_empty()
            && self.features.is_empty()
            && self.daemons.is_empty()
            && self.event_scripts.is_empty()
            && self.extra_attributes.is_empty()
            && self.vtp_mode.is_none()
            && self.cbac_groups.is_empty()
            && self.interface_cbac_in.is_empty()
            && self.interface_cbac_out.is_empty()
            && self.rib_groups.is_empty()
            && self.fabric_redundancy_mode.is_none()
            && self.interface_filter_groups.is_empty()
            && self.interface_peers.is_empty()
            && self.varp_virtual_router_mac.is_none()
            && self.interface_extra_flags.is_empty()
            && self.interface_extra_kv.is_empty()
            && self.linux_policy_rules.is_empty()
            && self.linux_mangle_rules.is_empty()
            && self.linux_tc.is_empty()
            && self.stanzas.is_empty()
    }
}

/// Ring 2 typed vendor extension covering all 14 built-in `Platform` variants plus Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum VendorExtension {
    /// Arista EOS hardware, `TerminAttr` daemon, TCAM profile, and `event-handler` extensions.
    AristaEos(PlatformExtensionData),
    /// Aruba AOS-CX hardware & feature extensions.
    ArubaAoscx(PlatformExtensionData),
    /// Cisco IOS / IOS-XE `service` flags, `sdm prefer`, and `event manager applet` extensions.
    CiscoIos(PlatformExtensionData),
    /// Cisco NX-OS `feature <X>`, `hardware access-list tcam`, and `system jumbomtu` extensions.
    CiscoNxos(PlatformExtensionData),
    /// Cisco IOS-XR `hw-module profile`, `grpc`, and `call-home` extensions.
    CiscoXr(PlatformExtensionData),
    /// Fortinet FortiOS `config system global` hardware/acceleration extensions.
    FortinetFortios(PlatformExtensionData),
    /// Generic platform extension container.
    Generic(PlatformExtensionData),
    /// HP Comware 5 hardware/system extensions.
    HpComware5(PlatformExtensionData),
    /// HP ProCurve hardware/system extensions.
    HpProcurve(PlatformExtensionData),
    /// Huawei VRP hardware/system extensions.
    HuaweiVrp(PlatformExtensionData),
    /// Juniper Junos `chassis`, `event-options`, and `system scripts` extensions.
    JuniperJunos(PlatformExtensionData),
    /// Nokia SR Linux (`SRL`) hardware/agent extensions.
    NokiaSrl(PlatformExtensionData),
    /// Ruckus FastIron hardware/system extensions.
    RuckusFastiron(PlatformExtensionData),
    /// VyOS system/kernel extensions.
    Vyos(PlatformExtensionData),
    /// Linux networking (`ip rule`, `iptables`/`nftables` mangle, `tc`) extensions.
    Linux(PlatformExtensionData),
}

impl VendorExtension {
    /// Creates an empty [`VendorExtension`] for `platform`.
    #[must_use]
    pub fn for_platform(platform: hier_config_core::Platform) -> Self {
        let data = PlatformExtensionData::default();
        match platform {
            hier_config_core::Platform::AristaEos => Self::AristaEos(data),
            hier_config_core::Platform::ArubaAoscx => Self::ArubaAoscx(data),
            hier_config_core::Platform::CiscoIos => Self::CiscoIos(data),
            hier_config_core::Platform::CiscoNxos => Self::CiscoNxos(data),
            hier_config_core::Platform::CiscoXr => Self::CiscoXr(data),
            hier_config_core::Platform::FortinetFortios => Self::FortinetFortios(data),
            hier_config_core::Platform::Generic => Self::Generic(data),
            hier_config_core::Platform::HpComware5 => Self::HpComware5(data),
            hier_config_core::Platform::HpProcurve => Self::HpProcurve(data),
            hier_config_core::Platform::HuaweiVrp => Self::HuaweiVrp(data),
            hier_config_core::Platform::JuniperJunos => Self::JuniperJunos(data),
            hier_config_core::Platform::NokiaSrl => Self::NokiaSrl(data),
            hier_config_core::Platform::RuckusFastiron => Self::RuckusFastiron(data),
            hier_config_core::Platform::Vyos => Self::Vyos(data),
        }
    }

    /// Canonical snake_case platform label.
    #[must_use]
    pub const fn platform_name(&self) -> &'static str {
        match self {
            Self::AristaEos(_) => "arista_eos",
            Self::ArubaAoscx(_) => "aruba_aoscx",
            Self::CiscoIos(_) => "cisco_ios",
            Self::CiscoNxos(_) => "cisco_nxos",
            Self::CiscoXr(_) => "cisco_xr",
            Self::FortinetFortios(_) => "fortinet_fortios",
            Self::Generic(_) => "generic",
            Self::HpComware5(_) => "hp_comware5",
            Self::HpProcurve(_) => "hp_procurve",
            Self::HuaweiVrp(_) => "huawei_vrp",
            Self::JuniperJunos(_) => "juniper_junos",
            Self::NokiaSrl(_) => "nokia_srl",
            Self::RuckusFastiron(_) => "ruckus_fastiron",
            Self::Vyos(_) => "vyos",
            Self::Linux(_) => "linux",
        }
    }

    /// Immutable reference to the underlying [`PlatformExtensionData`].
    #[must_use]
    pub const fn data(&self) -> &PlatformExtensionData {
        match self {
            Self::AristaEos(d)
            | Self::ArubaAoscx(d)
            | Self::CiscoIos(d)
            | Self::CiscoNxos(d)
            | Self::CiscoXr(d)
            | Self::FortinetFortios(d)
            | Self::Generic(d)
            | Self::HpComware5(d)
            | Self::HpProcurve(d)
            | Self::HuaweiVrp(d)
            | Self::JuniperJunos(d)
            | Self::NokiaSrl(d)
            | Self::RuckusFastiron(d)
            | Self::Vyos(d)
            | Self::Linux(d) => d,
        }
    }

    /// Mutable reference to the underlying [`PlatformExtensionData`].
    pub const fn data_mut(&mut self) -> &mut PlatformExtensionData {
        match self {
            Self::AristaEos(d)
            | Self::ArubaAoscx(d)
            | Self::CiscoIos(d)
            | Self::CiscoNxos(d)
            | Self::CiscoXr(d)
            | Self::FortinetFortios(d)
            | Self::Generic(d)
            | Self::HpComware5(d)
            | Self::HpProcurve(d)
            | Self::HuaweiVrp(d)
            | Self::JuniperJunos(d)
            | Self::NokiaSrl(d)
            | Self::RuckusFastiron(d)
            | Self::Vyos(d)
            | Self::Linux(d) => d,
        }
    }

    /// Projects vendor-specific streaming telemetry agents (e.g., `TerminAttr`, `grpc`) into
    /// vendor-neutral [`TelemetryAgentPosture`] records.
    #[must_use]
    pub fn telemetry_agent_postures(&self) -> Vec<TelemetryAgentPosture> {
        let mut out = Vec::new();
        for (name, cmd) in &self.data().daemons {
            let lower = name.to_ascii_lowercase();
            if lower.contains("terminattr") || lower.contains("grpc") || lower.contains("gnmi") {
                let is_shut = cmd.split([';', '\n']).map(str::trim).any(|stmt| {
                    stmt.eq_ignore_ascii_case("shutdown")
                        || stmt.eq_ignore_ascii_case("disable")
                        || stmt.eq_ignore_ascii_case("disabled")
                });
                out.push(TelemetryAgentPosture {
                    agent_name: name.clone(),
                    enabled: !is_shut,
                    endpoints: vec![cmd.clone()],
                });
            }
        }
        out
    }

    /// Flattens all populated Ring 2 attributes into deterministic [`VendorExtRow`] records.
    #[must_use]
    pub fn flatten_entries(&self) -> Vec<VendorExtRow> {
        let plat = self.platform_name().to_string();
        let d = self.data();
        let mut rows = Vec::new();

        if let Some(ref prof) = d.tcam_profile {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "tcam".to_string(),
                key: "tcam_profile".to_string(),
                value: prof.clone(),
                portability: VendorExtDisposition::ManualHardwareReview,
            });
        }
        if let Some(mtu) = d.system_jumbomtu {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "hardware".to_string(),
                key: "system_jumbomtu".to_string(),
                value: mtu.to_string(),
                portability: VendorExtDisposition::MappedEquivalent,
            });
        }
        for (iface, mode) in &d.port_breakouts {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "hardware".to_string(),
                key: format!("breakout:{iface}"),
                value: mode.clone(),
                portability: VendorExtDisposition::ManualHardwareReview,
            });
        }
        for feat in &d.features {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "feature".to_string(),
                key: feat.clone(),
                value: "enabled".to_string(),
                portability: VendorExtDisposition::SafeTargetDefaultDrop,
            });
        }
        for (name, cmd) in &d.daemons {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "daemon".to_string(),
                key: name.clone(),
                value: cmd.clone(),
                portability: VendorExtDisposition::ManualHardwareReview,
            });
        }
        for (name, body) in &d.event_scripts {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "script".to_string(),
                key: name.clone(),
                value: body.clone(),
                portability: VendorExtDisposition::ManualHardwareReview,
            });
        }
        for (k, v) in &d.extra_attributes {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "attribute".to_string(),
                key: k.clone(),
                value: v.clone(),
                portability: VendorExtDisposition::SafeTargetDefaultDrop,
            });
        }
        for (hdr, lines) in &d.stanzas {
            rows.push(VendorExtRow {
                platform: plat.clone(),
                category: "stanza".to_string(),
                key: hdr.clone(),
                value: lines.join(" ; "),
                portability: VendorExtDisposition::ManualHardwareReview,
            });
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_extension_flattening_and_telemetry_projection() {
        let mut ext = VendorExtension::for_platform(hier_config_core::Platform::AristaEos);
        ext.data_mut().tcam_profile = Some("vxlan-routing".to_string());
        ext.data_mut().system_jumbomtu = Some(9214);
        ext.data_mut()
            .features
            .insert("service-routing-multi-agent".to_string());
        ext.data_mut().daemons.insert(
            "TerminAttr".to_string(),
            "exec /usr/bin/TerminAttr -cvaddr=192.0.2.50:9910 ; no shutdown".to_string(),
        );
        let rows = ext.flatten_entries();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().any(|r| r.key == "tcam_profile"
            && r.portability == VendorExtDisposition::ManualHardwareReview));
        assert!(rows.iter().any(|r| r.key == "system_jumbomtu"
            && r.portability == VendorExtDisposition::MappedEquivalent));
        let agents = ext.telemetry_agent_postures();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].agent_name, "TerminAttr");
        assert!(agents[0].enabled);

        ext.data_mut().daemons.insert(
            "TerminAttr".to_string(),
            "exec /usr/bin/TerminAttr -cvaddr=192.0.2.50:9910 ; shutdown".to_string(),
        );
        assert!(!ext.telemetry_agent_postures()[0].enabled);
    }
}
