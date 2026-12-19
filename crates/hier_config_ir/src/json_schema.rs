//! Rust-native Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
//!
//! Exported directly from `hier_config_ir` with zero external runtime or Python
//! dependencies. Covers all 10 Ring 1 domains and their nested `$defs` with no
//! untyped `{ "type": "object" }` stubs for core models. Checked in at
//! `schemas/neutral_config.v1.schema.json` and enforced byte-for-byte by the
//! drift gate test in `crates/hier_config_ir/tests/ir_core.rs`.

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
    "VrfLeakConfig": {
      "type": "object",
      "description": "VRF route-target import/export and leak policy.",
      "required": ["vrf"],
      "properties": {
        "vrf": { "type": "string" },
        "import_route_targets": { "type": "array", "items": { "type": "string" } },
        "export_route_targets": { "type": "array", "items": { "type": "string" } },
        "import_route_map": { "type": "string" },
        "export_route_map": { "type": "string" }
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
        "ipv4_routing": { "type": "boolean" },
        "ipv6_routing": { "type": "boolean" },
        "leak_policy": { "$ref": "#/$defs/VrfLeakConfig" }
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
        "protocols": { "$ref": "#/$defs/InterfaceProtocols" },
        "tunnel": { "$ref": "#/$defs/TunnelConfig" },
        "services": { "$ref": "#/$defs/InterfaceServicesConfig" }
      },
      "additionalProperties": false
    },
    "VlanRewrite": {
      "type": "object",
      "description": "802.1Q VLAN tag rewrite action.",
      "required": ["action"],
      "properties": {
        "action": { "type": "string", "enum": ["pop", "push", "swap"] },
        "target_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "outer_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 }
      },
      "additionalProperties": true
    },
    "SwitchportConfig": {
      "type": "object",
      "properties": {
        "mode": { "type": "string", "enum": ["access", "trunk", "routed", "dot1q_tunnel"] },
        "access_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "native_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "allowed_vlans": { "type": "array", "items": { "type": "integer", "minimum": 1, "maximum": 4094 } },
        "vlan_rewrite": { "$ref": "#/$defs/VlanRewrite" }
      },
      "additionalProperties": false
    },
    "StaticArpEntry": {
      "type": "object",
      "required": ["ip"],
      "properties": {
        "ip": { "type": "string" },
        "mac": { "type": "string" },
        "l2_interface": { "type": "string" }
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
        "static_arp_entries": { "type": "array", "items": { "$ref": "#/$defs/StaticArpEntry" } }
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
    "FirstHopRedundancyGroup": {
      "type": "object",
      "description": "First-Hop Redundancy Protocol (VRRP, HSRP, or AOS-CX Active-Gateway) group.",
      "required": ["protocol", "group_id", "virtual_ip"],
      "properties": {
        "protocol": { "type": "string", "enum": ["vrrp", "hsrp", "active_gateway"] },
        "group_id": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "virtual_ip": { "type": "string" },
        "virtual_mac": { "type": "string" },
        "priority": { "type": "integer", "minimum": 0, "maximum": 65535, "default": 100 },
        "preempt": { "type": "boolean", "default": false },
        "auth": { "type": "string", "description": "FHRP authentication secret (redacted by default)." }
      },
      "additionalProperties": false
    },
    "InterfaceProtocols": {
      "type": "object",
      "description": "Per-interface dynamic routing, BFD, FHRP, STP, NAC, and EVPN ESI state.",
      "properties": {
        "isis": { "$ref": "#/$defs/IsisInterfaceConfig" },
        "eigrp": { "$ref": "#/$defs/EigrpInterfaceConfig" },
        "ospfv3": { "$ref": "#/$defs/Ospfv3InterfaceConfig" },
        "mpls": { "$ref": "#/$defs/MplsInterfaceConfig" },
        "bfd": { "$ref": "#/$defs/InterfaceBfdConfig" },
        "fhrp_groups": { "type": "array", "items": { "$ref": "#/$defs/FirstHopRedundancyGroup" } },
        "stp": { "$ref": "#/$defs/StpInterfaceConfig" },
        "nac_policy": { "$ref": "#/$defs/SwitchportNacPolicy" },
        "evpn_esi": { "$ref": "#/$defs/EvpnEsiConfig" },
        "snmp_trap_link_status": { "type": "boolean" }
      },
      "additionalProperties": false
    },
    "TunnelConfig": {
      "type": "object",
      "description": "GRE / IPsec overlay tunnel encapsulation.",
      "properties": {
        "source_ip": { "type": "string" },
        "destination_ip": { "type": "string" },
        "mode": {
          "type": "string",
          "enum": ["gre_ip", "gre_multipoint", "gre_ipv6", "gre_multipoint_ipv6", "ipip", "ipsec_ipv4", "ipsec_ipv6"]
        },
        "tunnel_key": { "type": "integer", "minimum": 0 },
        "ipsec_profile": { "type": "string" },
        "pre_shared_key": { "type": "string", "description": "Redacted by default." }
      },
      "additionalProperties": false
    },
    "DhcpHelperAddress": {
      "type": "object",
      "required": ["address"],
      "properties": {
        "address": { "type": "string" },
        "source_interface": { "type": "string" },
        "vrf": { "type": "string" }
      },
      "additionalProperties": false
    },
    "InterfaceServicesConfig": {
      "type": "object",
      "description": "Vendor-neutral L2/physical/QoS/DHCP-relay interface services.",
      "properties": {
        "dhcp_helpers": { "type": "array", "items": { "$ref": "#/$defs/DhcpHelperAddress" } },
        "voice_vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "poe_enabled": { "type": "boolean" },
        "speed": { "type": "string" },
        "ip_redirects": { "type": "boolean" },
        "ipv6_redirects": { "type": "boolean" },
        "sflow_enabled": { "type": "boolean" },
        "loop_protect": { "type": "boolean" },
        "loop_protect_vlans": { "type": "string" },
        "qos_trust": { "type": "string" },
        "ipv6_enabled": { "type": "boolean" },
        "ipv6_dhcp_mode": { "type": "string" },
        "switchport_description": { "type": "string" },
        "udld_mode": { "type": "string" },
        "cdp_enabled": { "type": "boolean" },
        "flow_monitors": { "type": "array", "items": { "type": "string" } },
        "service_policy_in": { "type": "string" },
        "service_policy_out": { "type": "string" },
        "lacp_fallback_mode": { "type": "string" },
        "lacp_fallback_timeout": { "type": "integer", "minimum": 0 },
        "storm_control": { "type": "object", "additionalProperties": { "type": "string" } }
      },
      "additionalProperties": false
    },
    "EvpnEsiConfig": {
      "type": "object",
      "properties": {
        "esi": { "type": "string" },
        "all_active": { "type": "boolean" }
      },
      "additionalProperties": false
    },
    "IsisInterfaceConfig": {
      "type": "object",
      "properties": {
        "level": { "type": "string" },
        "metric": { "type": "integer", "minimum": 0 },
        "passive": { "type": "boolean" },
        "point_to_point": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "EigrpInterfaceConfig": {
      "type": "object",
      "properties": {
        "delay_tens_of_usec": { "type": "integer", "minimum": 0 },
        "bandwidth_kbps": { "type": "integer", "minimum": 0 },
        "passive": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "Ospfv3InterfaceConfig": {
      "type": "object",
      "properties": {
        "process_id": { "type": "string" },
        "area": { "type": "integer", "minimum": 0 },
        "cost": { "type": "integer", "minimum": 1 },
        "passive": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "MplsInterfaceConfig": {
      "type": "object",
      "properties": {
        "ldp_enabled": { "type": "boolean" },
        "te_enabled": { "type": "boolean" },
        "te_metric": { "type": "integer", "minimum": 0 }
      },
      "additionalProperties": true
    },
    "InterfaceBfdConfig": {
      "type": "object",
      "properties": {
        "enabled": { "type": "boolean" },
        "profile": { "type": "string" },
        "min_tx_ms": { "type": "integer", "minimum": 1 },
        "min_rx_ms": { "type": "integer", "minimum": 1 },
        "multiplier": { "type": "integer", "minimum": 1 }
      },
      "additionalProperties": true
    },
    "StpInterfaceConfig": {
      "type": "object",
      "properties": {
        "portfast": { "type": "boolean" },
        "bpdu_guard": { "type": "boolean" },
        "root_guard": { "type": "boolean" },
        "network_port": { "type": "boolean" },
        "cost": { "type": "integer", "minimum": 1 }
      },
      "additionalProperties": true
    },
    "SwitchportNacPolicy": {
      "type": "object",
      "properties": {
        "dot1x_enabled": { "type": "boolean" },
        "mab_enabled": { "type": "boolean" },
        "host_mode": { "type": "string" }
      },
      "additionalProperties": true
    },
    "StaticRoute": {
      "type": "object",
      "description": "Vendor-neutral IPv4 or IPv6 static route.",
      "required": ["prefix", "next_hop"],
      "properties": {
        "vrf": { "type": "string", "default": "default" },
        "prefix": { "type": "string" },
        "next_hop": { "type": "object", "additionalProperties": true },
        "admin_distance": { "type": "integer", "minimum": 1, "maximum": 255 },
        "tag": { "type": "integer", "minimum": 0 },
        "track": { "type": "integer", "minimum": 1 },
        "description": { "type": "string" }
      },
      "additionalProperties": true
    },
    "BgpMaximumPrefix": {
      "type": "object",
      "description": "BGP per-peer received-prefix limit.",
      "required": ["limit"],
      "properties": {
        "limit": { "type": "integer", "minimum": 1 },
        "threshold_pct": { "type": "integer", "minimum": 1, "maximum": 100 },
        "warning_only": { "type": "boolean" },
        "restart_minutes": { "type": "integer", "minimum": 1 }
      },
      "additionalProperties": false
    },
    "BgpNeighbor": {
      "type": "object",
      "description": "BGP peer session and policy configuration.",
      "required": ["peer_ip"],
      "properties": {
        "peer_ip": { "type": "string" },
        "remote_as": { "type": "integer", "minimum": 1 },
        "description": { "type": "string" },
        "peer_group": { "type": "string" },
        "update_source": { "type": "string" },
        "ebgp_multihop": { "type": "integer", "minimum": 1 },
        "shutdown": { "type": "boolean" },
        "route_policy_in": { "type": "string" },
        "route_policy_out": { "type": "string" },
        "next_hop_self": { "type": "boolean" },
        "route_reflector_client": { "type": "boolean" },
        "send_community": { "type": "boolean" },
        "send_extended_community": { "type": "boolean" },
        "default_originate": { "type": "boolean" },
        "weight": { "type": "integer", "minimum": 0 },
        "maximum_prefix": { "$ref": "#/$defs/BgpMaximumPrefix" }
      },
      "additionalProperties": true
    },
    "BgpProcess": {
      "type": "object",
      "description": "BGP routing process instance scoped to `(vrf, local_as)`.",
      "required": ["local_as"],
      "properties": {
        "local_as": { "type": "integer", "minimum": 1 },
        "vrf": { "type": "string", "default": "default" },
        "router_id": { "type": "string" },
        "multipath_relax": { "type": "boolean" },
        "maximum_paths": { "type": "integer", "minimum": 1 },
        "neighbors": { "type": "object", "additionalProperties": { "$ref": "#/$defs/BgpNeighbor" } },
        "networks": { "type": "array", "items": { "type": "string" } },
        "redistribute_connected": { "type": "boolean" },
        "redistribute_static": { "type": "boolean" },
        "redistribute_ospf": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "OspfArea": {
      "type": "object",
      "required": ["id"],
      "properties": {
        "id": { "type": "integer", "minimum": 0 },
        "stub": { "type": "boolean" },
        "nssa": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "OspfProcess": {
      "type": "object",
      "description": "OSPFv2 process scoped to `(vrf, process_id)`.",
      "required": ["process_id"],
      "properties": {
        "process_id": { "type": "string" },
        "vrf": { "type": "string", "default": "default" },
        "router_id": { "type": "string" },
        "reference_bandwidth_mbps": { "type": "integer", "minimum": 1 },
        "areas": { "type": "object", "additionalProperties": { "$ref": "#/$defs/OspfArea" } },
        "interface_areas": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 0 } },
        "interface_costs": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 1 } },
        "passive_interfaces": { "type": "array", "items": { "type": "string" } },
        "passive_default": { "type": "boolean" },
        "redistribute_connected": { "type": "boolean" },
        "redistribute_static": { "type": "boolean" },
        "redistribute_bgp": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "Ospfv3Process": {
      "type": "object",
      "required": ["process_id"],
      "properties": {
        "process_id": { "type": "string" },
        "vrf": { "type": "string", "default": "default" },
        "router_id": { "type": "string" },
        "passive_default": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "IsisProcess": {
      "type": "object",
      "required": ["tag"],
      "properties": {
        "tag": { "type": "string" },
        "vrf": { "type": "string", "default": "default" },
        "net": { "type": "string" },
        "level": { "type": "string" }
      },
      "additionalProperties": true
    },
    "EigrpProcess": {
      "type": "object",
      "required": ["asn"],
      "properties": {
        "asn": { "type": "integer", "minimum": 1 },
        "vrf": { "type": "string", "default": "default" },
        "router_id": { "type": "string" }
      },
      "additionalProperties": true
    },
    "RipProcess": {
      "type": "object",
      "properties": {
        "vrf": { "type": "string", "default": "default" },
        "version": { "type": "integer", "minimum": 1, "maximum": 2 }
      },
      "additionalProperties": true
    },
    "BfdProfile": {
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "min_tx_ms": { "type": "integer", "minimum": 1 },
        "min_rx_ms": { "type": "integer", "minimum": 1 },
        "multiplier": { "type": "integer", "minimum": 1 }
      },
      "additionalProperties": true
    },
    "TrackObject": {
      "type": "object",
      "required": ["id"],
      "properties": {
        "id": { "type": "integer", "minimum": 1 },
        "kind": { "type": "string" }
      },
      "additionalProperties": true
    },
    "InterfaceMulticastConfig": {
      "type": "object",
      "properties": {
        "pim_mode": { "type": "string", "enum": ["sparse", "dense", "sparse_dense", "bidir", "ssm"] },
        "pim_v6_mode": { "type": "string", "enum": ["sparse", "dense", "sparse_dense", "bidir", "ssm"] },
        "pim_local_interface": { "type": "string" },
        "igmp_enabled": { "type": "boolean" },
        "dr_priority": { "type": "integer", "minimum": 0 },
        "bfd_enabled": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "MulticastConfig": {
      "type": "object",
      "description": "Device-level PIM / IGMP / MSDP / MVPN multicast domain.",
      "properties": {
        "vrfs": { "type": "object", "additionalProperties": { "type": "object", "additionalProperties": true } },
        "interfaces": { "type": "object", "additionalProperties": { "$ref": "#/$defs/InterfaceMulticastConfig" } },
        "igmp_snooping_vlans": { "type": "object", "additionalProperties": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "RoutingConfig": {
      "type": "object",
      "description": "Device-level routing protocol domain.",
      "properties": {
        "static_routes": { "type": "array", "items": { "$ref": "#/$defs/StaticRoute" } },
        "bgp_processes": { "type": "array", "items": { "$ref": "#/$defs/BgpProcess" } },
        "ospf_processes": { "type": "array", "items": { "$ref": "#/$defs/OspfProcess" } },
        "ospfv3_processes": { "type": "array", "items": { "$ref": "#/$defs/Ospfv3Process" } },
        "isis_processes": { "type": "array", "items": { "$ref": "#/$defs/IsisProcess" } },
        "eigrp_processes": { "type": "array", "items": { "$ref": "#/$defs/EigrpProcess" } },
        "rip_processes": { "type": "array", "items": { "$ref": "#/$defs/RipProcess" } },
        "bfd_profiles": { "type": "object", "additionalProperties": { "$ref": "#/$defs/BfdProfile" } },
        "track_objects": { "type": "object", "additionalProperties": { "$ref": "#/$defs/TrackObject" } },
        "multicast": { "$ref": "#/$defs/MulticastConfig" }
      },
      "additionalProperties": false
    },
    "PrefixListEntry": {
      "type": "object",
      "required": ["action", "prefix"],
      "properties": {
        "sequence": { "type": "integer", "minimum": 1 },
        "action": { "type": "string", "enum": ["permit", "deny"] },
        "prefix": { "type": "string" },
        "ge": { "type": "integer", "minimum": 0, "maximum": 128 },
        "le": { "type": "integer", "minimum": 0, "maximum": 128 }
      },
      "additionalProperties": false
    },
    "PrefixList": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "entries": { "type": "array", "items": { "$ref": "#/$defs/PrefixListEntry" } }
      },
      "additionalProperties": false
    },
    "CommunityList": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "entries": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "AsPathList": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "entries": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "RoutePolicyStatement": {
      "type": "object",
      "required": ["action"],
      "properties": {
        "sequence": { "type": "integer", "minimum": 0 },
        "name": { "type": "string" },
        "action": { "type": "string", "enum": ["permit", "deny"] },
        "match_prefix_lists": { "type": "array", "items": { "type": "string" } },
        "set_local_preference": { "type": "integer", "minimum": 0 },
        "set_med": { "type": "integer", "minimum": 0 }
      },
      "additionalProperties": true
    },
    "RoutePolicy": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "statements": { "type": "array", "items": { "$ref": "#/$defs/RoutePolicyStatement" } }
      },
      "additionalProperties": true
    },
    "PolicyCatalog": {
      "type": "object",
      "description": "Content-addressable routing policy catalog.",
      "properties": {
        "prefix_lists": { "type": "object", "additionalProperties": { "$ref": "#/$defs/PrefixList" } },
        "community_lists": { "type": "object", "additionalProperties": { "$ref": "#/$defs/CommunityList" } },
        "as_path_lists": { "type": "object", "additionalProperties": { "$ref": "#/$defs/AsPathList" } },
        "route_policies": { "type": "object", "additionalProperties": { "$ref": "#/$defs/RoutePolicy" } },
        "route_conditions": { "type": "object", "additionalProperties": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": false
    },
    "NeutralVlan": {
      "type": "object",
      "required": ["id"],
      "properties": {
        "id": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "name": { "type": "string" },
        "active": { "type": "boolean", "default": true }
      },
      "additionalProperties": true
    },
    "StpConfig": {
      "type": "object",
      "required": ["mode"],
      "properties": {
        "mode": { "type": "string" },
        "bridge_priority": { "type": "integer", "minimum": 0, "maximum": 65535 },
        "vlan_priorities": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 0, "maximum": 65535 } }
      },
      "additionalProperties": true
    },
    "MlagDomain": {
      "type": "object",
      "properties": {
        "domain_id": { "type": "string" },
        "peer_link": { "type": "string" },
        "local_interface": { "type": "string" },
        "peer_address": { "type": "string" },
        "member_lags": { "type": "object", "additionalProperties": { "type": "string" } }
      },
      "additionalProperties": true
    },
    "TransparentBridgeDomain": {
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "interfaces": { "type": "array", "items": { "type": "string" } }
      },
      "additionalProperties": true
    },
    "SwitchingConfig": {
      "type": "object",
      "description": "Layer 2 switching domain.",
      "properties": {
        "vlans": { "type": "object", "additionalProperties": { "$ref": "#/$defs/NeutralVlan" } },
        "stp": { "$ref": "#/$defs/StpConfig" },
        "mlag": { "$ref": "#/$defs/MlagDomain" },
        "transparent_bridges": { "type": "array", "items": { "$ref": "#/$defs/TransparentBridgeDomain" } }
      },
      "additionalProperties": false
    },
    "AclEntry": {
      "type": "object",
      "description": "Generic IPv4 or IPv6 Access Control Entry.",
      "required": ["action"],
      "properties": {
        "name": { "type": "string" },
        "sequence": { "type": "integer", "minimum": 0 },
        "action": { "type": "string", "enum": ["permit", "deny"] },
        "protocol": { "type": "string" },
        "src_prefix": { "type": "string" },
        "dst_prefix": { "type": "string" },
        "log": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "IpAccessList": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "lines": { "type": "array", "items": { "$ref": "#/$defs/AclEntry" } }
      },
      "additionalProperties": true
    },
    "ObjectGroup": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "members": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "NatPool": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "start_ip": { "type": "string" },
        "end_ip": { "type": "string" }
      },
      "additionalProperties": true
    },
    "NatRule": {
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "direction": { "type": "string" },
        "mode": { "type": "string" }
      },
      "additionalProperties": true
    },
    "SecurityZone": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "interfaces": { "type": "array", "items": { "type": "string" } }
      },
      "additionalProperties": true
    },
    "ZonePolicy": {
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "from_zone": { "type": "string" },
        "to_zone": { "type": "string" },
        "action": { "type": "string" }
      },
      "additionalProperties": true
    },
    "SecurityConfig": {
      "type": "object",
      "description": "Packet filtering, NAT, and stateful firewall domain.",
      "properties": {
        "ipv4_acls": { "type": "object", "additionalProperties": { "$ref": "#/$defs/IpAccessList" } },
        "ipv6_acls": { "type": "object", "additionalProperties": { "$ref": "#/$defs/IpAccessList" } },
        "network_object_groups": { "type": "object", "additionalProperties": { "$ref": "#/$defs/ObjectGroup" } },
        "service_object_groups": { "type": "object", "additionalProperties": { "$ref": "#/$defs/ObjectGroup" } },
        "nat_pools": { "type": "object", "additionalProperties": { "$ref": "#/$defs/NatPool" } },
        "nat_rules": { "type": "array", "items": { "$ref": "#/$defs/NatRule" } },
        "security_zones": { "type": "object", "additionalProperties": { "$ref": "#/$defs/SecurityZone" } },
        "application_groups": { "type": "object", "additionalProperties": { "$ref": "#/$defs/ObjectGroup" } },
        "zone_policies": { "type": "array", "items": { "$ref": "#/$defs/ZonePolicy" } },
        "webfilter_profiles": { "type": "object", "additionalProperties": { "type": "object", "additionalProperties": true } },
        "firewall_sessions": { "type": "object", "additionalProperties": true }
      },
      "additionalProperties": false
    },
    "VxlanVniConfig": {
      "type": "object",
      "required": ["vni"],
      "properties": {
        "vni": { "type": "integer", "minimum": 1 },
        "vlan": { "type": "integer", "minimum": 1, "maximum": 4094 },
        "vrf": { "type": "string" },
        "source_interface": { "type": "string" }
      },
      "additionalProperties": true
    },
    "PbrPolicy": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "terms": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "OverlayTeConfig": {
      "type": "object",
      "description": "Overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain.",
      "properties": {
        "vxlan_vnis": { "type": "object", "additionalProperties": { "$ref": "#/$defs/VxlanVniConfig" } },
        "local_evpn_type2_routes": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "mpls": { "type": "object", "additionalProperties": true },
        "srv6": { "type": "object", "additionalProperties": true },
        "sdwan_overlay": { "type": "object", "additionalProperties": true },
        "pbr_policies": { "type": "object", "additionalProperties": { "$ref": "#/$defs/PbrPolicy" } }
      },
      "additionalProperties": false
    },
    "LoadBalancerPool": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "members": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "VirtualServer": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "destination": { "type": "string" },
        "pool": { "type": "string" }
      },
      "additionalProperties": true
    },
    "QosClassMap": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "match_mode": { "type": "string" }
      },
      "additionalProperties": true
    },
    "NacUserRole": {
      "type": "object",
      "required": ["name"],
      "properties": {
        "name": { "type": "string" },
        "vlan_id": { "type": "integer", "minimum": 1, "maximum": 4094 }
      },
      "additionalProperties": true
    },
    "ServiceConfig": {
      "type": "object",
      "description": "Network services domain (load balancing, QoS, NAC).",
      "properties": {
        "lb_pools": { "type": "object", "additionalProperties": { "$ref": "#/$defs/LoadBalancerPool" } },
        "virtual_servers": { "type": "object", "additionalProperties": { "$ref": "#/$defs/VirtualServer" } },
        "qos_class_maps": { "type": "object", "additionalProperties": { "$ref": "#/$defs/QosClassMap" } },
        "nac_global_enabled": { "type": "boolean" },
        "nac_user_roles": { "type": "object", "additionalProperties": { "$ref": "#/$defs/NacUserRole" } }
      },
      "additionalProperties": false
    },
    "ManagementIdentityConfig": {
      "type": "object",
      "properties": {
        "domain_name": { "type": "string" },
        "timezone": { "type": "string" },
        "banner_motd": { "type": "string" },
        "banner_login": { "type": "string" }
      },
      "additionalProperties": true
    },
    "TimeAndNamingConfig": {
      "type": "object",
      "properties": {
        "ntp_servers": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "ntp_keys": { "type": "object", "additionalProperties": { "type": "string" } },
        "ntp_source_iface": { "type": "string" },
        "dns_servers": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "ntp_block_syntax": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "AaaManagementConfig": {
      "type": "object",
      "properties": {
        "tacacs_servers": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "radius_servers": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "local_users": { "type": "object", "additionalProperties": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "AccessServicesConfig": {
      "type": "object",
      "properties": {
        "ssh_enabled": { "type": "boolean" },
        "ssh_version": { "type": "integer", "minimum": 1, "maximum": 2 },
        "telnet_enabled": { "type": "boolean" }
      },
      "additionalProperties": true
    },
    "ObservabilityConfig": {
      "type": "object",
      "properties": {
        "syslog_hosts": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "syslog_buffer_bytes": { "type": "integer", "minimum": 0 },
        "syslog_source_iface": { "type": "string" },
        "snmp": { "type": "object", "additionalProperties": true },
        "flow_exporters": { "type": "array", "items": { "type": "object", "additionalProperties": true } },
        "telemetry_subscriptions": { "type": "array", "items": { "type": "object", "additionalProperties": true } }
      },
      "additionalProperties": true
    },
    "ControlPlanePolicingConfig": {
      "type": "object",
      "properties": {
        "policy_name": { "type": "string" },
        "filter_acl": { "type": "string" }
      },
      "additionalProperties": true
    },
    "ManagementConfig": {
      "type": "object",
      "description": "Ring 1b vendor-neutral Management-Plane configuration.",
      "properties": {
        "identity": { "$ref": "#/$defs/ManagementIdentityConfig" },
        "time_and_naming": { "$ref": "#/$defs/TimeAndNamingConfig" },
        "aaa": { "$ref": "#/$defs/AaaManagementConfig" },
        "access": { "$ref": "#/$defs/AccessServicesConfig" },
        "observability": { "$ref": "#/$defs/ObservabilityConfig" },
        "copp": { "$ref": "#/$defs/ControlPlanePolicingConfig" }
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
