//! Rust-native Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
//!
//! Exported directly from `hier_config_ir` with zero external runtime or Python
//! dependencies. Checked in at `schemas/neutral_config.v1.schema.json` and
//! enforced byte-for-byte by the drift gate test in `crates/hier_config_ir/tests/ir_core.rs`.

use crate::schema::NeutralConfig;

/// Canonical Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
pub const NEUTRAL_CONFIG_SCHEMA_V1: &str = r##"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://hier-config.readthedocs.io/schemas/neutral_config.v1.schema.json",
  "title": "NeutralConfig",
  "description": "Vendor-neutral declarative network device configuration intent (Ring 1 IR v1).",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "system": {
      "$ref": "#/$defs/SystemIdentity"
    },
    "vrfs": {
      "type": "object",
      "description": "Defined VRF instances keyed by canonical VRF name.",
      "additionalProperties": {
        "$ref": "#/$defs/NeutralVrf"
      }
    },
    "interfaces": {
      "type": "object",
      "description": "Configured network interfaces keyed by canonical interface name.",
      "additionalProperties": {
        "$ref": "#/$defs/InterfaceConfig"
      }
    },
    "routing": {
      "$ref": "#/$defs/RoutingConfig"
    },
    "policy": {
      "$ref": "#/$defs/PolicyCatalog"
    },
    "switching": {
      "$ref": "#/$defs/SwitchingConfig"
    },
    "security": {
      "$ref": "#/$defs/SecurityConfig"
    },
    "overlays": {
      "$ref": "#/$defs/OverlayTeConfig"
    },
    "services": {
      "$ref": "#/$defs/ServiceConfig"
    },
    "management": {
      "$ref": "#/$defs/ManagementConfig"
    },
    "custom": {
      "type": "object",
      "description": "Open user extension namespace (e.g. avd, netbox, anta).",
      "additionalProperties": true
    },
    "secrets": {
      "type": "object",
      "description": "Modeled credentials/secrets keyed by logical identifier (redacted by default).",
      "additionalProperties": {
        "type": "string"
      }
    },
    "dormant_structures": {
      "type": "array",
      "description": "Named structures intentionally left dormant during ActiveOnly lowering.",
      "items": {
        "$ref": "#/$defs/StructureId"
      }
    },
    "defined_structures": {
      "type": "array",
      "description": "Optional explicit structure definitions (superseded by derived StructureGraph).",
      "items": {
        "$ref": "#/$defs/StructureId"
      }
    },
    "structure_references": {
      "type": "array",
      "description": "Optional explicit structure references (superseded by derived StructureGraph).",
      "items": {
        "$ref": "#/$defs/StructureRef"
      }
    }
  },
  "$defs": {
    "SystemIdentity": {
      "type": "object",
      "description": "Core device identity and global forwarding flags.",
      "properties": {
        "hostname": { "type": "string" },
        "device_role": { "type": "string" },
        "ip_forwarding": { "type": "boolean" }
      },
      "additionalProperties": false
    },
    "NeutralVrf": {
      "type": "object",
      "description": "Virtual Routing and Forwarding (VRF) instance.",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "description": { "type": "string" },
        "route_distinguisher": { "type": "string" },
        "import_route_targets": { "type": "array", "items": { "type": "string" } },
        "export_route_targets": { "type": "array", "items": { "type": "string" } },
        "max_ecmp_paths": { "type": "integer", "minimum": 1 },
        "leak_policy": { "type": "object" }
      },
      "additionalProperties": false
    },
    "InterfaceConfig": {
      "type": "object",
      "description": "Compact vendor-neutral network interface definition.",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "description": { "type": "string" },
        "enabled": { "type": "boolean", "default": true },
        "mtu": { "type": "integer", "minimum": 68 },
        "bandwidth_kbps": { "type": "integer", "minimum": 0 },
        "bundle_id": { "type": "string" },
        "l2": { "$ref": "#/$defs/SwitchportConfig" },
        "l3": { "$ref": "#/$defs/Layer3InterfaceConfig" },
        "security": { "$ref": "#/$defs/InterfaceSecurityConfig" },
        "protocols": { "type": "object" },
        "tunnel": { "type": "object" }
      },
      "additionalProperties": false
    },
    "SwitchportConfig": {
      "type": "object",
      "properties": {
        "mode": { "type": "string", "enum": ["access", "trunk", "routed"] },
        "access_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "native_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "allowed_vlans": { "type": "array", "items": { "type": "integer", "minimum": 1, "maximum": 4094 } },
        "vlan_rewrite": { "type": "object" }
      },
      "additionalProperties": false
    },
    "Layer3InterfaceConfig": {
      "type": "object",
      "properties": {
        "vrf": { "type": "string" },
        "ipv4_addresses": { "type": "array", "items": { "type": "string" } },
        "ipv6_addresses": { "type": "array", "items": { "type": "string" } },
        "unnumbered_donor": { "type": "string" },
        "ipv4_forwarding_enabled": { "type": "boolean" },
        "local_proxy_arp": { "type": "boolean" },
        "urpf_mode": { "type": "string", "enum": ["disabled", "strict", "loose"] },
        "urpf_allow_default": { "type": "boolean" },
        "static_arp_entries": { "type": "array", "items": { "type": "object" } }
      },
      "additionalProperties": false
    },
    "InterfaceSecurityConfig": {
      "type": "object",
      "properties": {
        "ingress_ipv4_acl": { "type": "string" },
        "egress_ipv4_acl": { "type": "string" },
        "ingress_ipv6_acl": { "type": "string" },
        "egress_ipv6_acl": { "type": "string" },
        "pbr_policy": { "type": "string" }
      },
      "additionalProperties": false
    },
    "RoutingConfig": {
      "type": "object",
      "description": "Device-level routing protocol domain.",
      "properties": {
        "static_routes": { "type": "array", "items": { "type": "object" } },
        "bgp_processes": { "type": "array", "items": { "type": "object" } },
        "ospf_processes": { "type": "array", "items": { "type": "object" } },
        "ospfv3_processes": { "type": "array", "items": { "type": "object" } },
        "isis_processes": { "type": "array", "items": { "type": "object" } },
        "eigrp_processes": { "type": "array", "items": { "type": "object" } },
        "rip_processes": { "type": "array", "items": { "type": "object" } },
        "bfd_profiles": { "type": "object", "additionalProperties": { "type": "object" } },
        "track_objects": { "type": "object", "additionalProperties": { "type": "object" } },
        "multicast": { "type": "object" }
      },
      "additionalProperties": false
    },
    "PolicyCatalog": {
      "type": "object",
      "description": "Content-addressable routing policy catalog.",
      "properties": {
        "prefix_lists": { "type": "object", "additionalProperties": { "type": "object" } },
        "community_lists": { "type": "object", "additionalProperties": { "type": "object" } },
        "as_path_lists": { "type": "object", "additionalProperties": { "type": "object" } },
        "route_policies": { "type": "object", "additionalProperties": { "type": "object" } },
        "route_conditions": { "type": "object", "additionalProperties": { "type": "object" } }
      },
      "additionalProperties": false
    },
    "SwitchingConfig": {
      "type": "object",
      "description": "Layer 2 switching domain.",
      "properties": {
        "vlans": { "type": "object", "additionalProperties": { "type": "object" } },
        "stp": { "type": "object" },
        "mlag": { "type": "object" },
        "transparent_bridges": { "type": "array", "items": { "type": "object" } }
      },
      "additionalProperties": false
    },
    "SecurityConfig": {
      "type": "object",
      "description": "Packet filtering, NAT, and stateful firewall domain.",
      "properties": {
        "ipv4_acls": { "type": "object", "additionalProperties": { "type": "object" } },
        "ipv6_acls": { "type": "object", "additionalProperties": { "type": "object" } },
        "network_object_groups": { "type": "object", "additionalProperties": { "type": "object" } },
        "service_object_groups": { "type": "object", "additionalProperties": { "type": "object" } },
        "nat_pools": { "type": "object", "additionalProperties": { "type": "object" } },
        "nat_rules": { "type": "array", "items": { "type": "object" } },
        "security_zones": { "type": "object", "additionalProperties": { "type": "object" } },
        "application_groups": { "type": "object", "additionalProperties": { "type": "object" } },
        "zone_policies": { "type": "array", "items": { "type": "object" } },
        "webfilter_profiles": { "type": "object", "additionalProperties": { "type": "object" } },
        "firewall_sessions": { "type": "object" }
      },
      "additionalProperties": false
    },
    "OverlayTeConfig": {
      "type": "object",
      "description": "Overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain.",
      "properties": {
        "vxlan_vnis": { "type": "object", "additionalProperties": { "type": "object" } },
        "local_evpn_type2_routes": { "type": "array", "items": { "type": "object" } },
        "mpls": { "type": "object" },
        "srv6": { "type": "object" },
        "sdwan_overlay": { "type": "object" },
        "pbr_policies": { "type": "object", "additionalProperties": { "type": "object" } }
      },
      "additionalProperties": false
    },
    "ServiceConfig": {
      "type": "object",
      "description": "Network services domain (load balancing, QoS, NAC).",
      "properties": {
        "lb_pools": { "type": "object", "additionalProperties": { "type": "object" } },
        "virtual_servers": { "type": "object", "additionalProperties": { "type": "object" } },
        "qos_class_maps": { "type": "object", "additionalProperties": { "type": "object" } },
        "nac_global_enabled": { "type": "boolean" },
        "nac_user_roles": { "type": "object", "additionalProperties": { "type": "object" } }
      },
      "additionalProperties": false
    },
    "ManagementConfig": {
      "type": "object",
      "description": "Ring 1b vendor-neutral Management-Plane configuration.",
      "properties": {
        "identity": { "type": "object" },
        "time_and_naming": { "type": "object" },
        "aaa": { "type": "object" },
        "access": { "type": "object" },
        "observability": { "type": "object" },
        "copp": { "type": "object" }
      },
      "additionalProperties": false
    },
    "StructureId": {
      "type": "object",
      "required": ["kind", "name"],
      "properties": {
        "kind": { "type": "string" },
        "name": { "type": "string" }
      },
      "additionalProperties": false
    },
    "StructureRef": {
      "type": "object",
      "required": ["target", "context"],
      "properties": {
        "target": { "$ref": "#/$defs/StructureId" },
        "context": { "type": "string" },
        "line_text": { "type": "string" }
      },
      "additionalProperties": false
    }
  }
}
"##;

impl NeutralConfig {
    /// Returns the canonical Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
    #[must_use]
    pub const fn json_schema() -> &'static str {
        NEUTRAL_CONFIG_SCHEMA_V1
    }
}
