//! Integration tests for central firewall manager inheritance flattening
//! (Palo Alto Panorama Device Groups & Fortinet `FortiManager` ADOMs).
//!
//! All IP prefixes in these tests strictly use RFC 5737 documentation blocks
//! (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

use hier_config_codecs::{
    FortiManagerAdom, FortiManagerDevice, FortiManagerPolicyPackage, PanoramaDeviceGroup,
    PanoramaExport, PanoramaManagedDevice, flatten_fortimanager_all, flatten_fortimanager_device,
    flatten_panorama_all, flatten_panorama_device, flatten_panorama_device_with_base,
    parse_fortimanager_adom_json, parse_panorama_export_json,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{AclAction, NeutralConfig, NeutralInterface, StaticRouteNextHop};
use std::collections::BTreeMap;

const PANORAMA_MULTI_LEVEL_JSON: &str = r#"{
  "device_groups": {
    "Shared": {
      "parent": null,
      "zones": ["trust", "untrust"],
      "addresses": [
        { "name": "CORP_NET", "ip_netmask": "192.0.2.0/24" },
        { "name": "SHARED_DNS", "ip_netmask": "203.0.113.53/32" }
      ],
      "address_groups": [
        { "name": "TRUSTED_NETS", "members": ["CORP_NET", "SHARED_DNS"] }
      ],
      "services": [
        { "name": "SVC_APP", "protocol": "tcp", "dst_ports": ["8443"] }
      ],
      "pre_rules": [
        {
          "name": "shared-pre-block-bad",
          "src_zones": ["untrust"],
          "dst_zones": ["trust"],
          "src_addresses": ["203.0.113.0/24"],
          "dst_addresses": ["CORP_NET"],
          "services": ["any"],
          "action": "deny",
          "log": true
        },
        {
          "name": "shared-pre-disabled",
          "src_zones": ["any"],
          "dst_zones": ["any"],
          "action": "allow",
          "disabled": true
        }
      ],
      "post_rules": [
        {
          "name": "shared-post-default-deny",
          "src_zones": ["any"],
          "dst_zones": ["any"],
          "action": "deny",
          "log": true
        }
      ]
    },
    "Region-US": {
      "parent": "Shared",
      "addresses": [
        { "name": "CORP_NET", "ip_netmask": "198.51.100.0/24" }
      ],
      "pre_rules": [
        {
          "name": "region-us-pre-allow-https",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "src_addresses": ["CORP_NET"],
          "dst_addresses": ["any"],
          "services": ["service-https"],
          "applications": ["ssl"],
          "action": "allow"
        }
      ],
      "post_rules": [
        {
          "name": "region-us-post-log-drop",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "action": "deny",
          "log": true
        }
      ]
    },
    "Branch-DG": {
      "parent": "Region-US",
      "addresses": [
        { "name": "CORP_NET", "ip_netmask": "203.0.113.0/24" }
      ],
      "services": [
        { "name": "SVC_APP", "protocol": "tcp", "dst_ports": ["9443"] }
      ],
      "pre_rules": [
        {
          "name": "branch-pre-allow-app",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "src_addresses": ["TRUSTED_NETS"],
          "dst_addresses": ["192.0.2.10/32"],
          "services": ["SVC_APP"],
          "action": "allow"
        }
      ],
      "post_rules": [
        {
          "name": "branch-post-catchall",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "action": "deny"
        }
      ]
    },
    "Sibling-DG": {
      "parent": "Region-US",
      "pre_rules": [
        {
          "name": "sibling-pre-allow",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "src_addresses": ["CORP_NET"],
          "dst_addresses": ["any"],
          "action": "allow"
        }
      ]
    }
  },
  "devices": {
    "fw-branch-1": {
      "device_group": "Branch-DG",
      "template_stack": ["Branch-Stack", "US-Base-Template"],
      "local_rules": [
        {
          "name": "local-allow-mgmt",
          "src_zones": ["trust"],
          "dst_zones": ["trust"],
          "src_addresses": ["192.0.2.1/32"],
          "dst_addresses": ["192.0.2.2/32"],
          "services": ["service-ssh"],
          "action": "allow"
        }
      ],
      "zones": {
        "trust": ["ethernet1/1"],
        "untrust": ["ethernet1/2"]
      },
      "interfaces": {
        "ethernet1/1": ["203.0.113.1/24"],
        "ethernet1/2": ["192.0.2.1/24"]
      },
      "static_routes": [
        {
          "prefix": "0.0.0.0/0",
          "next_hop": "192.0.2.254",
          "interface": "ethernet1/2",
          "admin_distance": 10
        }
      ]
    },
    "fw-sibling-1": {
      "device_group": "Sibling-DG",
      "zones": {
        "trust": ["ethernet1/1"],
        "untrust": ["ethernet1/2"]
      }
    },
    "fw-local-override": {
      "device_group": "Branch-DG",
      "local_addresses": [
        { "name": "CORP_NET", "ip_netmask": "192.0.2.128/25" }
      ],
      "local_rules": [
        {
          "name": "local-override-rule",
          "src_zones": ["trust"],
          "dst_zones": ["untrust"],
          "src_addresses": ["CORP_NET"],
          "dst_addresses": ["any"],
          "action": "allow"
        }
      ]
    }
  }
}"#;

#[test]
fn panorama_multi_level_rulebase_evaluation_order() {
    let export =
        parse_panorama_export_json(PANORAMA_MULTI_LEVEL_JSON).expect("parse panorama export json");
    let cfg = flatten_panorama_device(&export, "fw-branch-1").expect("flatten fw-branch-1");

    assert_eq!(cfg.neutral.system.hostname.as_deref(), Some("fw-branch-1"));

    let rule_names: Vec<&str> = cfg
        .neutral
        .zone_policies()
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        rule_names,
        vec![
            // Pre-rules: root (Shared) -> Region-US -> Branch-DG
            "shared-pre-block-bad",
            "region-us-pre-allow-https",
            "branch-pre-allow-app",
            // Local rules
            "local-allow-mgmt",
            // Post-rules: leaf (Branch-DG) -> Region-US -> Shared
            "branch-post-catchall",
            "region-us-post-log-drop",
            "shared-post-default-deny",
        ],
        "Panorama rulebase must follow Shared-pre -> Parent-pre -> Child-pre -> Local -> Child-post -> Parent-post -> Shared-post, excluding disabled rules"
    );

    // Verify service shadowing: Branch-DG overrides SVC_APP from 8443 -> 9443.
    let app_rule = &cfg.neutral.zone_policies()[2];
    assert_eq!(app_rule.action, AclAction::Permit);
    assert_eq!(app_rule.ip_protocols, vec![IpProtocol::Tcp]);
    assert_eq!(
        app_rule.dst_ports,
        vec![PortRange::new(9443, 9443).expect("port 9443")]
    );
    let svc_grp = cfg
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get("SVC_APP"))
        .expect("SVC_APP service object group");
    assert_eq!(
        svc_grp.entries[0].dst_ports,
        vec![PortRange::new(9443, 9443).expect("port 9443")]
    );

    // Verify zones, interfaces, and static routes are lowered cleanly.
    assert!(
        cfg.neutral.security_zones().unwrap()["trust"]
            .interfaces
            .contains("ethernet1/1")
    );
    assert!(
        cfg.neutral.security_zones().unwrap()["untrust"]
            .interfaces
            .contains("ethernet1/2")
    );
    assert_eq!(
        cfg.neutral.interfaces["ethernet1/1"].ipv4_addresses(),
        vec!["203.0.113.1/24".parse::<Ipv4Prefix>().expect("cidr")]
    );
    assert_eq!(cfg.neutral.routing.static_routes.len(), 1);
    assert_eq!(
        cfg.neutral.routing.static_routes[0].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "ethernet1/2".to_string(),
            address: "192.0.2.254".parse().expect("ip"),
        }
    );
}

#[test]
fn panorama_object_shadowing_does_not_mutate_sibling_device_groups() {
    let export =
        parse_panorama_export_json(PANORAMA_MULTI_LEVEL_JSON).expect("parse panorama export json");
    let all = flatten_panorama_all(&export).expect("flatten all panorama devices");

    // Branch-DG shadows Region-US (198.51.100.0/24) and Shared (192.0.2.0/24) with 203.0.113.0/24.
    let branch_cfg = &all["fw-branch-1"];
    assert_eq!(
        branch_cfg
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["CORP_NET"]
            .prefixes,
        vec!["203.0.113.0/24".parse::<Ipv4Prefix>().expect("cidr")]
    );
    // Address group TRUSTED_NETS defined in Shared expands using Branch-DG's shadowed CORP_NET.
    assert_eq!(
        branch_cfg
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["TRUSTED_NETS"]
            .prefixes,
        vec![
            "203.0.113.0/24".parse::<Ipv4Prefix>().expect("cidr"),
            "203.0.113.53/32".parse::<Ipv4Prefix>().expect("cidr"),
        ]
    );

    // Sibling-DG under Region-US is untouched by Branch-DG and sees Region-US's 198.51.100.0/24.
    let sibling_cfg = &all["fw-sibling-1"];
    assert_eq!(
        sibling_cfg
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["CORP_NET"]
            .prefixes,
        vec!["198.51.100.0/24".parse::<Ipv4Prefix>().expect("cidr")]
    );
    let sibling_rule = sibling_cfg
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "sibling-pre-allow")
        .expect("sibling-pre-allow");
    assert_eq!(
        sibling_rule.src_prefixes,
        vec![IpPrefix::V4(
            "198.51.100.0/24".parse::<Ipv4Prefix>().expect("cidr")
        )]
    );

    // Device-local override beats even leaf Branch-DG: Shared < Region-US < Branch-DG < Local.
    let local_cfg = &all["fw-local-override"];
    assert_eq!(
        local_cfg
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["CORP_NET"]
            .prefixes,
        vec!["192.0.2.128/25".parse::<Ipv4Prefix>().expect("cidr")]
    );
}

#[test]
fn panorama_cycle_detection_returns_error() {
    let mut export = PanoramaExport::default();
    export.device_groups.insert(
        "DG-A".to_string(),
        PanoramaDeviceGroup {
            name: "DG-A".to_string(),
            parent: Some("DG-B".to_string()),
            ..PanoramaDeviceGroup::default()
        },
    );
    export.device_groups.insert(
        "DG-B".to_string(),
        PanoramaDeviceGroup {
            name: "DG-B".to_string(),
            parent: Some("DG-A".to_string()),
            ..PanoramaDeviceGroup::default()
        },
    );
    export.devices.insert(
        "fw-loop".to_string(),
        PanoramaManagedDevice {
            name: "fw-loop".to_string(),
            device_group: "DG-A".to_string(),
            ..PanoramaManagedDevice::default()
        },
    );

    let err = flatten_panorama_device(&export, "fw-loop")
        .expect_err("cyclic Panorama device-group hierarchy must fail");
    assert!(
        err.to_ascii_lowercase().contains("cycle"),
        "expected cycle error message, got: {err}"
    );
}

#[test]
fn panorama_merges_with_existing_base_neutral_config() {
    let export =
        parse_panorama_export_json(PANORAMA_MULTI_LEVEL_JSON).expect("parse panorama export json");
    let mut base = NeutralConfig::new();
    let mut mgmt = NeutralInterface::new("mgmt0");
    mgmt.l3_mut()
        .ipv4_addresses
        .push("198.51.100.10/24".parse::<Ipv4Prefix>().expect("cidr"));
    base.interfaces.insert("mgmt0".to_string(), mgmt);

    let cfg = flatten_panorama_device_with_base(&export, "fw-branch-1", Some(&base))
        .expect("flatten with base");
    assert!(cfg.neutral.interfaces.contains_key("mgmt0"));
    assert!(cfg.neutral.interfaces.contains_key("ethernet1/1"));
    assert_eq!(cfg.neutral.zone_policies().len(), 7);
}

const FORTIMANAGER_ADOM_JSON: &str = r#"{
  "name": "corp-adom",
  "addresses": [
    {
      "name": "LAN_NET",
      "default_prefixes": ["203.0.113.0/24"],
      "dynamic_mappings": {
        "fg-site1": ["192.0.2.0/24"],
        "fg-site2": ["198.51.100.0/24"]
      }
    },
    {
      "name": "CORP_DC",
      "subnet": "203.0.113.10/32"
    }
  ],
  "header_policies": [
    {
      "id": 1001,
      "name": "global-header-block-bad",
      "src_interfaces": ["WAN_INTF"],
      "dst_interfaces": ["lan"],
      "src_addresses": ["203.0.113.200/32"],
      "dst_addresses": ["LAN_NET"],
      "services": ["ALL"],
      "action": "deny",
      "enabled": true,
      "log": true
    },
    {
      "id": 1002,
      "name": "global-header-disabled",
      "src_interfaces": ["any"],
      "dst_interfaces": ["any"],
      "action": "accept",
      "enabled": false
    }
  ],
  "footer_policies": [
    {
      "id": 9001,
      "name": "global-footer-disabled",
      "src_interfaces": ["any"],
      "dst_interfaces": ["any"],
      "action": "accept",
      "status": "disable"
    },
    {
      "id": 9002,
      "name": "global-footer-implicit-deny",
      "src_interfaces": ["any"],
      "dst_interfaces": ["any"],
      "src_addresses": ["all"],
      "dst_addresses": ["all"],
      "services": ["ALL"],
      "action": "deny",
      "enabled": true,
      "log": true
    }
  ],
  "policy_packages": {
    "base-pkg": {
      "policies": [
        {
          "id": 10,
          "name": "base-pkg-allow-dns",
          "src_interfaces": ["lan"],
          "dst_interfaces": ["WAN_INTF"],
          "src_addresses": ["LAN_NET"],
          "dst_addresses": ["CORP_DC"],
          "services": ["DNS"],
          "action": "accept",
          "enabled": true
        }
      ]
    },
    "branch-pkg": {
      "parent": "base-pkg",
      "policies": [
        {
          "id": 20,
          "name": "branch-pkg-allow-https",
          "src_interfaces": ["lan"],
          "dst_interfaces": ["WAN_INTF"],
          "src_addresses": ["LAN_NET"],
          "dst_addresses": ["all"],
          "services": ["HTTPS"],
          "action": "accept",
          "enabled": true
        },
        {
          "id": 21,
          "name": "branch-pkg-disabled-rule",
          "src_interfaces": ["lan"],
          "dst_interfaces": ["WAN_INTF"],
          "action": "accept",
          "enabled": false
        }
      ]
    }
  },
  "devices": {
    "fg-site1": {
      "policy_package": "branch-pkg",
      "dynamic_mappings": {
        "WAN_INTF": ["port1"]
      },
      "zones": {
        "lan": ["port2"],
        "wan": ["port1"]
      },
      "interfaces": {
        "port1": ["192.0.2.1/24"],
        "port2": ["192.0.2.254/24"]
      },
      "static_routes": [
        {
          "prefix": "0.0.0.0/0",
          "next_hop": "192.0.2.253",
          "interface": "port1"
        }
      ]
    },
    "fg-site2": {
      "policy_package": "branch-pkg",
      "dynamic_mappings": {
        "WAN_INTF": ["wan2"]
      },
      "zones": {
        "lan": ["internal"],
        "wan": ["wan2"]
      },
      "interfaces": {
        "wan2": ["198.51.100.1/24"]
      }
    }
  }
}"#;

#[test]
fn fortimanager_adom_header_package_footer_order_and_dynamic_mappings() {
    let adom =
        parse_fortimanager_adom_json(FORTIMANAGER_ADOM_JSON).expect("parse fortimanager adom json");
    let all = flatten_fortimanager_all(&adom).expect("flatten all fortimanager devices");

    let site1 = &all["fg-site1"];
    let site2 = &all["fg-site2"];

    // Exact evaluation order: header -> parent package -> leaf package -> footer,
    // with all disabled policies excluded.
    let expected_order = vec![
        "global-header-block-bad",
        "base-pkg-allow-dns",
        "branch-pkg-allow-https",
        "global-footer-implicit-deny",
    ];
    let site1_names: Vec<&str> = site1
        .neutral
        .zone_policies()
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    let site2_names: Vec<&str> = site2
        .neutral
        .zone_policies()
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(site1_names, expected_order);
    assert_eq!(site2_names, expected_order);

    // Per-device dynamic address mapping from the same shared package:
    // LAN_NET -> 192.0.2.0/24 on fg-site1, 198.51.100.0/24 on fg-site2.
    assert_eq!(
        site1
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["LAN_NET"]
            .prefixes,
        vec!["192.0.2.0/24".parse::<Ipv4Prefix>().expect("cidr")]
    );
    assert_eq!(
        site2
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["LAN_NET"]
            .prefixes,
        vec!["198.51.100.0/24".parse::<Ipv4Prefix>().expect("cidr")]
    );

    // Check resolved src_prefixes and dynamic WAN_INTF bindings in the package rule.
    let site1_https = &site1.neutral.zone_policies()[2];
    let site2_https = &site2.neutral.zone_policies()[2];
    assert_eq!(
        site1_https.src_prefixes,
        vec![IpPrefix::V4(
            "192.0.2.0/24".parse::<Ipv4Prefix>().expect("cidr")
        )]
    );
    assert_eq!(
        site2_https.src_prefixes,
        vec![IpPrefix::V4(
            "198.51.100.0/24".parse::<Ipv4Prefix>().expect("cidr")
        )]
    );
    assert!(site1_https.dst_zones.contains("port1"));
    assert!(site2_https.dst_zones.contains("wan2"));
    assert_eq!(site1_https.ip_protocols, vec![IpProtocol::Tcp]);
    assert_eq!(
        site1_https.dst_ports,
        vec![PortRange::new(443, 443).expect("port 443")]
    );

    // Verify site1 static route and zones.
    assert_eq!(site1.neutral.routing.static_routes.len(), 1);
    assert!(
        site1.neutral.security_zones().unwrap()["lan"]
            .interfaces
            .contains("port2")
    );
}

#[test]
fn fortimanager_package_cycle_detection_returns_error() {
    let mut pkgs = BTreeMap::new();
    pkgs.insert(
        "pkg-1".to_string(),
        FortiManagerPolicyPackage {
            name: "pkg-1".to_string(),
            parent: Some("pkg-2".to_string()),
            ..FortiManagerPolicyPackage::default()
        },
    );
    pkgs.insert(
        "pkg-2".to_string(),
        FortiManagerPolicyPackage {
            name: "pkg-2".to_string(),
            parent: Some("pkg-1".to_string()),
            ..FortiManagerPolicyPackage::default()
        },
    );
    let mut devices = BTreeMap::new();
    devices.insert(
        "fg-loop".to_string(),
        FortiManagerDevice {
            name: "fg-loop".to_string(),
            policy_package: "pkg-1".to_string(),
            ..FortiManagerDevice::default()
        },
    );
    let adom = FortiManagerAdom {
        name: "loop-adom".to_string(),
        policy_packages: pkgs,
        devices,
        ..FortiManagerAdom::default()
    };

    let err = flatten_fortimanager_device(&adom, "fg-loop")
        .expect_err("cyclic FortiManager policy package must fail");
    assert!(
        err.to_ascii_lowercase().contains("cycle"),
        "expected cycle error message, got: {err}"
    );
}

#[test]
fn invalid_json_exports_return_serde_json_error() {
    assert!(parse_panorama_export_json("{not valid json").is_err());
    assert!(parse_fortimanager_adom_json("[]").is_err());
}
