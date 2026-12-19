"""Unit tests for the zero-Pydantic NeutralConfig & DeviceConfig Python surface."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import (
    DeviceConfig,
    NeutralConfig,
    SemanticDiff,
    SemanticDiffEntry,
)
from hier_config.experimental.neutral import (
    ManagementView,
    OverlaysView,
    PolicyView,
    SecurityView,
    ServicesView,
    SwitchingView,
)

if TYPE_CHECKING:
    from hier_config.experimental.neutral import NeutralConfigDict


def test_neutral_facade_has_zero_pydantic_imports() -> None:
    """Ensure hier_config/experimental/neutral.py never imports pydantic."""
    neutral_py = (
        Path(__file__).resolve().parents[3]
        / "hier_config"
        / "experimental"
        / "neutral.py"
    )
    tree = ast.parse(neutral_py.read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.append(node.module)
    assert not any("pydantic" in name for name in imported)


def test_neutral_config_keyword_and_from_dict_validation() -> None:
    """Construct NeutralConfig via kwargs and from_dict with Rust serde validation."""
    payload: NeutralConfigDict = {
        "system": {"hostname": "leaf-01"},
        "vrfs": {
            "CORP": {
                "name": "CORP",
                "route_distinguisher": "65001:10",
            },
        },
        "interfaces": {
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "to-spine-01",
                "mtu": 9214,
                "l3": {
                    "vrf": "CORP",
                    "ipv4_addresses": ["10.1.0.1/31"],
                },
            },
        },
        "custom": {"avd": {"fabric": "dc1"}},
    }

    cfg = NeutralConfig.from_dict(dict(payload))
    assert cfg.hostname == "leaf-01"
    assert cfg.system["hostname"] == "leaf-01"
    assert "CORP" in cfg.vrfs
    assert "Ethernet1" in cfg.interfaces
    assert cfg.custom == {"avd": {"fabric": "dc1"}}
    assert cfg.switching is None
    assert cfg.overlays is None
    assert cfg.services is None
    assert cfg.management is None

    from_kwargs = NeutralConfig(
        hostname="leaf-01",
        vrfs={"CORP": {"name": "CORP", "route_distinguisher": "65001:10"}},
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "to-spine-01",
                "mtu": 9214,
                "l3": {"vrf": "CORP", "ipv4_addresses": ["10.1.0.1/31"]},
            },
        },
        custom={"avd": {"fabric": "dc1"}},
    )
    assert cfg == from_kwargs
    assert cfg.to_dict()["system"] == {"hostname": "leaf-01"}

    # Invalid IP prefix raises path-qualified ValueError directly from Rust serde.
    with pytest.raises(ValueError, match="validation error"):
        NeutralConfig.from_dict(
            {
                "interfaces": {
                    "Ethernet1": {
                        "name": "Ethernet1",
                        "l3": {"ipv4_addresses": ["not-an-ip-prefix"]},
                    },
                },
            },
        )


def test_neutral_config_merge_and_semantic_diff() -> None:
    """Verify hierarchical AVD-style merge associativity and semantic_diff."""
    fabric = NeutralConfig(
        hostname="fabric-default",
        vrfs={"CORP": {"name": "CORP", "route_distinguisher": "65000:10"}},
        custom={"avd": {"fabric": "dc1"}},
    )
    pod = NeutralConfig(
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "mtu": 9214,
                "l3": {"vrf": "CORP", "ipv4_addresses": ["10.1.0.1/31"]},
            },
        },
        custom={"avd": {"pod": "pod1"}},
    )
    leaf = NeutralConfig(
        hostname="leaf-01",
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "to-spine-01",
                "l3": {"ipv4_addresses": ["10.1.0.3/31"]},
            },
        },
    )

    left = fabric.merge(pod).merge(leaf)
    right = fabric.merge(pod.merge(leaf))
    assert left == right
    assert left.hostname == "leaf-01"
    assert left.custom == {"avd": {"fabric": "dc1", "pod": "pod1"}}

    replaced = fabric.merge(pod).merge(leaf, list_policy="replace")
    diff = left.semantic_diff(replaced)
    assert isinstance(diff, SemanticDiff)
    assert not diff.is_empty
    assert bool(diff)
    assert len(diff) >= 1
    iface_deltas = diff.by_domain("interfaces")
    assert len(iface_deltas) >= 1
    assert isinstance(iface_deltas[0], SemanticDiffEntry)
    assert iface_deltas[0].domain == "interfaces"
    assert iface_deltas[0].change_kind == "modified"
    assert len(diff.to_list()) == len(diff)

    # Identical configs have an empty semantic diff.
    empty_diff = left.semantic_diff(right)
    assert empty_diff.is_empty
    assert not bool(empty_diff)
    assert len(empty_diff) == 0

    with pytest.raises(ValueError, match="list_policy"):
        fabric.merge(pod, list_policy="invalid")


def test_neutral_config_structure_graph_and_json_schema() -> None:
    """Verify derived StructureGraph hygiene and Draft 2020-12 JSON Schema export."""
    cfg = NeutralConfig(
        hostname="edge-01",
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "security": {"ingress_ipv4_acl": "MISSING_ACL"},
            },
        },
        security={
            "ipv4_acls": {
                "ORPHAN_ACL": {"name": "ORPHAN_ACL", "lines": []},
            },
        },
    )

    undef = cfg.undefined_references()
    assert any(
        ref["kind"] == "ipv4_acl" and ref["name"] == "MISSING_ACL" for ref in undef
    )
    unused = cfg.unused_structures()
    assert any(
        item["kind"] == "ipv4_acl" and item["name"] == "ORPHAN_ACL" for item in unused
    )

    schema_str = NeutralConfig.json_schema()
    schema_doc = json.loads(schema_str)
    assert schema_doc["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema_doc["title"] == "NeutralConfig"

    codecs = NeutralConfig.registered_codecs()
    assert "arista_eos" in codecs
    assert "juniper_junos" in codecs
    assert "palo_alto" in codecs
    assert "linux" in codecs
    assert "openconfig" in codecs


def test_device_config_unified_from_text_and_translation() -> None:
    """Exercise 3-Ring DeviceConfig across built-in and extended CodecRegistry entries."""
    eos_text = (
        "hostname leaf-01\n"
        "interface Ethernet1\n"
        "   description to-spine-01\n"
        "   no switchport\n"
        "   ip address 10.1.0.1/31\n"
    )
    dev = DeviceConfig.from_text(Platform.ARISTA_EOS, eos_text)
    assert dev.hostname == "leaf-01"
    assert dev.source_platform == Platform.ARISTA_EOS
    assert isinstance(dev.neutral, NeutralConfig)
    assert dev.neutral.hostname == "leaf-01"
    assert "DeviceConfig(" in repr(dev)

    rendered_eos = dev.to_text(Platform.ARISTA_EOS)
    assert "hostname leaf-01" in rendered_eos
    assert "interface Ethernet1" in rendered_eos

    # Cross-vendor render of pure Ring 1 intent to Juniper Junos & Cisco NX-OS.
    junos_text = dev.neutral.to_text(Platform.JUNIPER_JUNOS)
    assert "leaf-01" in junos_text

    # Extended codec via unified DeviceConfig.from_text("palo_alto", ...).
    pan = DeviceConfig.from_text(
        "palo_alto",
        "set deviceconfig system hostname fw-01\n",
    )
    assert pan.hostname == "fw-01"
    assert "fw-01" in pan.to_text("palo_alto")

    # DeviceConfig.from_hconfig and DeviceConfig.from_neutral round-trip.
    hcfg = HConfig.from_text(Platform.ARISTA_EOS, eos_text)
    dev_from_hcfg = DeviceConfig.from_hconfig(hcfg)
    assert dev_from_hcfg.hostname == "leaf-01"
    dev_from_neutral = DeviceConfig.from_neutral(dev.neutral)
    assert not dev_from_neutral.has_residuals
    assert dev_from_neutral.vendor_ext is None
    assert dev_from_neutral.hostname == "leaf-01"

    # Translate to Cisco NX-OS via DeviceConfig.translate_to.
    translated = dev_from_neutral.translate_to(Platform.CISCO_NXOS, audit=True)
    assert "hostname leaf-01" in str(translated["rendered_text"])


def test_neutral_config_lazy_domain_views_and_deep_schema() -> None:
    """Verify O(1) Arc-backed frozen lazy views and deep Draft 2020-12 schema."""
    cfg = NeutralConfig(
        hostname="spine-01",
        vrfs={
            "CORP": {
                "name": "CORP",
                "route_distinguisher": "65001:10",
                "max_ecmp_paths": 8,
            },
        },
        interfaces={
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "to-leaf-01",
                "mtu": 9214,
                "l3": {
                    "vrf": "CORP",
                    "ipv4_addresses": ["10.1.0.1/31"],
                },
            },
        },
        routing={
            "bgp_processes": [
                {
                    "local_as": 65001,
                    "vrf": "CORP",
                    "router_id": "10.0.0.1",
                    "maximum_paths": 4,
                },
            ],
        },
    )

    assert cfg.system.hostname == "spine-01"
    assert cfg.system["hostname"] == "spine-01"
    assert "hostname" in cfg.system

    vrf = cfg.vrfs["CORP"]
    assert vrf.name == "CORP"
    assert vrf.route_distinguisher == "65001:10"
    assert vrf.max_ecmp_paths == 8
    assert len(cfg.vrfs) == 1

    eth1 = cfg.interfaces["Ethernet1"]
    assert eth1.name == "Ethernet1"
    assert eth1.description == "to-leaf-01"
    assert eth1.mtu == 9214
    assert eth1.is_enabled is True
    assert eth1.vrf == "CORP"
    assert eth1.ipv4_addresses == ["10.1.0.1/31"]
    assert list(cfg.interfaces) == ["Ethernet1"]

    assert len(cfg.routing.bgp_processes) == 1
    bgp = cfg.routing.bgp_processes[0]
    assert bgp.local_as == 65001
    assert bgp.vrf == "CORP"
    assert bgp.router_id == "10.0.0.1"
    assert bgp.maximum_paths == 4

    schema_doc = json.loads(NeutralConfig.json_schema())
    assert len(schema_doc["$defs"]) >= 50
    assert (
        schema_doc["$defs"]["InterfaceConfig"]["properties"]["services"]["$ref"]
        == "#/$defs/InterfaceServicesConfig"
    )


def test_all_ten_lazy_frozen_views_with_patch_validate_and_with_neutral() -> None:
    """Verify 10/10 O(1) frozen domain views, with_patch(), validate(), and with_neutral()."""
    cfg = NeutralConfig.from_dict(
        {
            "system": {"hostname": "leaf-e1"},
            "interfaces": {
                "Ethernet1": {
                    "name": "Ethernet1",
                    "description": "uplink-01",
                    "mtu": 9000,
                    "l3": {"ipv4_addresses": ["10.1.0.1/31"]},
                },
            },
            "policy": {
                "prefix_lists": {
                    "PL_CORE": {
                        "name": "PL_CORE",
                        "entries": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "prefix": "10.0.0.0/8",
                            },
                        ],
                    },
                },
            },
            "switching": {
                "vlans": {"100": {"id": 100, "name": "USERS"}},
            },
            "security": {
                "ipv4_acls": {"EDGE_IN": {"name": "EDGE_IN", "lines": []}},
            },
            "overlays": {
                "pbr_policies": {"PBR1": {"name": "PBR1", "entries": []}},
            },
            "services": {
                "nac_global_enabled": True,
                "qos_class_maps": {
                    "VOICE": {
                        "name": "VOICE",
                        "match_mode": "match_all",
                        "clauses": [],
                    },
                },
            },
            "management": {
                "identity": {"domain_name": "corp.example", "timezone": "UTC"},
            },
        },
    )

    # All 6 newly lazy-viewed domains return frozen Rust view objects.
    assert isinstance(cfg.policy, PolicyView)
    assert cfg.policy.prefix_list_names == ["PL_CORE"]
    assert "prefix_lists" in cfg.policy
    assert isinstance(cfg.policy.to_dict(), dict)

    assert isinstance(cfg.switching, SwitchingView)
    assert cfg.switching.vlan_ids == [100]
    assert cfg.switching.has_stp is False
    assert "vlans" in cfg.switching

    assert isinstance(cfg.security, SecurityView)
    assert cfg.security.ipv4_acl_names == ["EDGE_IN"]
    assert cfg.security.nat_rule_count == 0
    assert "ipv4_acls" in cfg.security

    assert isinstance(cfg.overlays, OverlaysView)
    assert cfg.overlays.pbr_policy_names == ["PBR1"]
    assert cfg.overlays.has_mpls is False

    assert isinstance(cfg.services, ServicesView)
    assert cfg.services.nac_global_enabled is True
    assert cfg.services.qos_class_map_names == ["VOICE"]

    assert isinstance(cfg.management, ManagementView)
    assert cfg.management.domain_name == "corp.example"
    assert cfg.management.timezone == "UTC"

    # Absent optional domains return None.
    empty = NeutralConfig()
    assert empty.switching is None
    assert empty.security is None
    assert empty.overlays is None
    assert empty.services is None
    assert empty.management is None

    # with_patch() deep-merges preserving existing fields and rejects unknown keys.
    patched = cfg.with_patch(
        {"interfaces": {"Ethernet1": {"name": "Ethernet1", "mtu": 9216}}},
    )
    assert patched.interfaces["Ethernet1"].mtu == 9216
    assert patched.interfaces["Ethernet1"].description == "uplink-01"
    assert patched.interfaces["Ethernet1"].ipv4_addresses == ["10.1.0.1/31"]

    with pytest.raises(ValueError, match="mtuu"):
        cfg.with_patch(
            {"interfaces": {"Ethernet1": {"name": "Ethernet1", "mtuu": 9000}}},
        )

    # validate() returns [] on valid config and diagnostics on invalid config.
    assert cfg.validate() == []
    bad = NeutralConfig.from_dict(
        {"switching": {"vlans": {"0": {"id": 0, "name": "BAD"}}}},
    )
    diags = bad.validate()
    assert any(
        d["code"] == "invalid_vlan_id" and d["severity"] == "error" for d in diags
    )

    # DeviceConfig.with_neutral() swaps Ring 1 while preserving Ring 3 residuals.
    ios_text = (
        "hostname leaf-01\n"
        "ip wccp 61\n"
        "interface Ethernet1\n"
        " description old\n"
        " ip address 10.1.0.1 255.255.255.254\n"
    )
    dev = DeviceConfig.from_text(Platform.CISCO_IOS, ios_text)
    assert dev.has_residuals is True
    updated_neutral = dev.neutral.with_patch(
        {
            "interfaces": {
                "Ethernet1": {"name": "Ethernet1", "description": "new-uplink"}
            }
        },
    )
    updated_dev = dev.with_neutral(updated_neutral)
    assert updated_dev.has_residuals is True
    rendered = updated_dev.to_text(Platform.CISCO_IOS)
    assert "description new-uplink" in rendered
    assert "ip wccp 61" in rendered


def test_v4_key_hydration_deep_views_tombstones_and_device_parity() -> None:
    """Milestone A/B/C/D/E: map-key hydration, deep O(1) views, tombstones, DeviceConfig parity."""
    # Auto-hydrated map keys without repeating inner name/id fields.
    cfg = NeutralConfig.from_dict(
        {
            "system": {"hostname": "leaf-v4"},
            "interfaces": {
                "Ethernet1": {"mtu": 9216},
                "Ethernet99": {"description": "decommission"},
            },
            "switching": {
                "vlans": {
                    "100": {"name": "USERS", "active": True},
                    "999": {"name": "OLD", "active": False},
                }
            },
            "security": {
                "ipv4_acls": {
                    "EDGE_IN": {
                        "lines": [
                            {
                                "action": "permit",
                                "protocol": "tcp",
                                "src_prefix": "10.0.0.0/8",
                                "dst_prefix": "0.0.0.0/0",
                            }
                        ]
                    }
                }
            },
            "policy": {
                "prefix_lists": {
                    "PL_IN": {
                        "entries": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "prefix": "10.0.0.0/8",
                            }
                        ]
                    }
                },
                "route_policies": {
                    "RM_OUT": {"statements": [{"sequence": 10, "action": "permit"}]}
                },
            },
            "services": {
                "qos_policy_maps": {
                    "WAN_OUT": {
                        "classes": [
                            {"class_name": "VOICE", "priority": True, "set_dscp": 46},
                            {"class_name": "class-default", "bandwidth_percent": 50},
                        ]
                    }
                }
            },
            "routing": {
                "bgp_processes": [
                    {
                        "local_as": 65001,
                        "multipath_relax": True,
                        "neighbors": {
                            "10.0.0.2": {"peer_ip": "10.0.0.2", "remote_as": 65002}
                        },
                    }
                ]
            },
        }
    )

    assert cfg.interfaces["Ethernet1"].name == "Ethernet1"
    assert cfg.interfaces["Ethernet1"].mtu == 9216

    # Mismatched inner key raises ValueError.
    with pytest.raises(ValueError, match="Ethernet2"):
        NeutralConfig.from_dict({"interfaces": {"Ethernet1": {"name": "Ethernet2"}}})

    # Deep O(1) sub-entity views.
    sw = cfg.switching
    assert sw is not None
    v100 = sw.vlans[100]
    assert v100.id == 100
    assert v100.name == "USERS"
    assert v100.active is True
    assert v100.is_active is True

    sec = cfg.security
    assert sec is not None
    acl = sec.ipv4_acls["EDGE_IN"]
    assert acl.name == "EDGE_IN"
    assert acl.line_count == 1
    assert len(acl) == 1

    rm = cfg.policy.route_policies["RM_OUT"]
    assert rm.name == "RM_OUT"
    assert rm.statement_count == 1

    pl = cfg.policy.prefix_lists["PL_IN"]
    assert pl.name == "PL_IN"
    assert pl.entry_count == 1

    svc = cfg.services
    assert svc is not None
    pm = svc.qos_policy_maps["WAN_OUT"]
    assert pm.name == "WAN_OUT"
    assert pm.class_names == ["VOICE", "class-default"]

    # Tombstones & bool_overrides on merge() and with_patch().
    pruned = cfg.merge(
        NeutralConfig.from_dict({}),
        remove_interfaces=["Ethernet99"],
        remove_vlans=[999],
        bool_overrides={"routing.bgp.default.65001.multipath_relax": False},
    )
    assert "Ethernet99" not in pruned.interfaces
    assert pruned.switching is not None
    assert 999 not in pruned.switching.vlans
    assert (
        pruned.routing.bgp_processes[0].to_dict().get("multipath_relax", False) is False
    )

    # DeviceConfig parity: .validate(), .with_patch(), and lazy domain getters.
    ios_cfg = (
        "hostname edge-v4\n"
        "ip wccp 61\n"
        "interface Ethernet1\n"
        " ip address 10.1.0.1 255.255.255.254\n"
    )
    dev = DeviceConfig.from_text(Platform.CISCO_IOS, ios_cfg)
    assert dev.system.hostname == "edge-v4"
    assert "Ethernet1" in dev.interfaces
    assert dev.validate() == []

    patched_dev = dev.with_patch({"interfaces": {"Ethernet1": {"mtu": 9216}}})
    assert patched_dev.interfaces["Ethernet1"].mtu == 9216
    assert patched_dev.has_residuals is True
    assert "ip wccp 61" in patched_dev.to_text(Platform.CISCO_IOS)
