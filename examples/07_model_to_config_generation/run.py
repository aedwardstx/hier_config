"""Scenario 07: Pure Model-to-Config Generation (Multi-Vendor + Secret Redaction).

Constructs a realistic, multi-feature leaf switch purely from a vendor-neutral
``NeutralConfig`` model — with zero vendor CLI input — spanning:

1. L2/L3 interfaces (Loopback0, routed uplink, L2 trunk, L2 access, VRF SVI).
2. VRF ``CORP``, VLANs, OSPF + eBGP routing, prefix-lists, route-maps, and IPv4 ACLs.
3. Ring 1b ``ManagementConfig`` with ``SecretValue``-redacted credentials
   (NTP key, TACACS+ shared secret, local admin password, SNMP community).
4. Derived ``StructureGraph`` hygiene + ``Network`` validation proving zero
   undefined references and live OSPF/BGP session compatibility + reachability.
5. Simultaneous rendering to **Arista EOS**, **Juniper Junos**, and **Cisco NX-OS**
   with re-ingestion sanity checks.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config import Platform  # noqa: E402
from hier_config.experimental import (  # noqa: E402
    DeviceConfig,
    Network,
    NetworkAuditSuite,
    NeutralConfig,
    Packet,
)

TOPOLOGY_ART = (
    "                 NeutralConfig (Single Source of Truth)",
    "        L2/L3 · VRF CORP · OSPF+BGP · ACL · Route-Map · Management",
    "                                  │",
    "            ┌─────────────────────┼─────────────────────┐",
    "            ▼                     ▼                     ▼",
    "      [Arista EOS]         [Juniper Junos]        [Cisco NX-OS]",
    "            └──────────▶ verified vs spine-01 (EOS) ◀───┘",
)


def build_leaf_model() -> NeutralConfig:
    """Build a realistic multi-feature leaf device purely from NeutralConfig."""
    return NeutralConfig(
        hostname="dc1-leaf-01",
        vrfs={
            "CORP": {
                "name": "CORP",
                "description": "Corporate campus tenant",
                "route_distinguisher": "65001:100",
                "import_route_targets": ["65001:100"],
                "export_route_targets": ["65001:100"],
            },
        },
        switching={
            "vlans": {
                "10": {"id": 10, "name": "CORP_USERS"},
                "20": {"id": 20, "name": "APP_SERVERS"},
            },
        },
        interfaces={
            "Loopback0": {
                "name": "Loopback0",
                "description": "Underlay Router-ID",
                "l3": {"ipv4_addresses": ["10.255.0.1/32"]},
            },
            "Ethernet1": {
                "name": "Ethernet1",
                "description": "Uplink to spine-01",
                "mtu": 9214,
                "l3": {"ipv4_addresses": ["10.0.12.1/30"]},
                "security": {"ingress_ipv4_acl": "EDGE_IN"},
            },
            "Ethernet2": {
                "name": "Ethernet2",
                "description": "Server rack trunk",
                "l2": {
                    "mode": "trunk",
                    "native_vlan": 10,
                    "allowed_vlans": [10, 20],
                },
            },
            "Ethernet3": {
                "name": "Ethernet3",
                "description": "Access workstation port",
                "l2": {
                    "mode": "access",
                    "access_vlan": 10,
                },
            },
            "Vlan10": {
                "name": "Vlan10",
                "description": "CORP_USERS gateway",
                "l3": {
                    "vrf": "CORP",
                    "ipv4_addresses": ["10.10.10.1/24"],
                },
            },
        },
        routing={
            "ospf_processes": [
                {
                    "process_id": "1",
                    "vrf": "default",
                    "router_id": "10.255.0.1",
                    "networks": [
                        {"prefix": "10.0.12.0/30", "area": 0},
                        {"prefix": "10.255.0.1/32", "area": 0},
                    ],
                },
            ],
            "bgp_processes": [
                {
                    "local_as": 65001,
                    "vrf": "default",
                    "router_id": "10.255.0.1",
                    "neighbors": {
                        "10.0.12.2": {
                            "peer_ip": "10.0.12.2",
                            "remote_as": 65000,
                            "description": "spine-01",
                            "export_policy": "RM_TO_SPINE",
                            "password": "s3cr3t-bgp-md5-key",
                        },
                    },
                    "networks": ["10.255.0.1/32"],
                },
            ],
        },
        policy={
            "prefix_lists": {
                "PL_CORP_LOOPBACKS": {
                    "name": "PL_CORP_LOOPBACKS",
                    "entries": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "prefix": "10.255.0.0/16",
                            "min_prefix_len": 32,
                            "max_prefix_len": 32,
                        },
                    ],
                },
            },
            "route_policies": {
                "RM_TO_SPINE": {
                    "name": "RM_TO_SPINE",
                    "statements": [
                        {
                            "sequence": 10,
                            "action": "permit",
                            "match_prefix_lists": ["PL_CORP_LOOPBACKS"],
                            "set_local_preference": 200,
                        },
                    ],
                },
            },
        },
        security={
            "ipv4_acls": {
                "EDGE_IN": {
                    "name": "EDGE_IN",
                    "lines": [
                        {
                            "sequence": 10,
                            "action": "deny",
                            "protocol": "tcp",
                            "dst_ports": [{"start": 23, "end": 23}],
                        },
                        {
                            "sequence": 20,
                            "action": "permit",
                            "protocol": "tcp",
                            "dst_ports": [{"start": 443, "end": 443}],
                        },
                        {
                            "sequence": 30,
                            "action": "permit",
                            "protocol": "any",
                        },
                    ],
                },
            },
        },
        management={
            "identity": {
                "domain_name": "corp.example.net",
                "timezone": "UTC",
            },
            "time_and_naming": {
                "ntp_servers": [
                    {"address": "192.0.2.123", "prefer": True, "key_id": 1},
                ],
                "ntp_keys": {"1": "super-secret-ntp-auth"},
                "dns_servers": [{"address": "192.0.2.53"}],
            },
            "aaa": {
                "server_groups": {
                    "TAC_CORP": {
                        "name": "TAC_CORP",
                        "protocol": "tacacs_plus",
                        "servers": [
                            {
                                "host": "192.0.2.49",
                                "key": "tacacs-shared-secret-99",
                            },
                        ],
                    },
                },
                "local_users": {
                    "netops": {
                        "username": "netops",
                        "privilege": 15,
                        "secret": "hashed-local-admin-secret",
                    },
                },
            },
            "access": {
                "ssh": {"version": 2},
            },
            "observability": {
                "syslog_hosts": [{"host": "192.0.2.51"}],
                "snmp": {
                    "communities": [
                        {"community": "corp-ro-secret-comm", "access_mode": "ro"},
                    ],
                },
            },
        },
    )


def main() -> None:
    """Run Scenario 07: Pure model-to-config generation across multiple vendors."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "07 · Pure Model-to-Config Generation (Multi-Vendor + Secret Redaction)",
        "NeutralConfig -> StructureGraph & Network Hygiene -> EOS / Junos / NX-OS",
        TOPOLOGY_ART,
    )

    # ── Step 1: Build NeutralConfig purely in Python ─────────────────────────
    ui.step(1, "Construct Multi-Feature Device Purely from NeutralConfig")
    t0 = time.perf_counter_ns()
    leaf = build_leaf_model()
    assert leaf.hostname == "dc1-leaf-01"
    assert not leaf.has_residuals
    ui.ok(
        f"Built {ui.cyan(leaf.hostname)} with {len(leaf.interfaces)} interfaces, "
        f"{len(leaf.vrfs)} VRF, OSPF+BGP, prefix-list/route-map, ACL, and ManagementConfig",
        ms=ui.ms_since(t0),
    )

    # ── Step 2: Prove SecretValue redaction by default ───────────────────────
    ui.step(2, "Verify SecretValue Redaction in Default Serialization")
    t1 = time.perf_counter_ns()
    redacted_json = leaf.to_json()
    revealed_json = leaf.to_json(include_secrets=True)
    secrets = (
        "s3cr3t-bgp-md5-key",
        "super-secret-ntp-auth",
        "tacacs-shared-secret-99",
        "hashed-local-admin-secret",
        "corp-ro-secret-comm",
    )
    for secret in secrets:
        assert secret not in redacted_json
        assert secret in revealed_json
    redacted_count = redacted_json.count("<REDACTED>")
    assert redacted_count >= len(secrets)
    secret_rows = [
        [
            "BGP Neighbor MD5",
            ui.green("<REDACTED>"),
            ui.dim("revealed only with include_secrets=True"),
        ],
        [
            "NTP Key #1",
            ui.green("<REDACTED>"),
            ui.dim("management.time_and_naming.ntp_keys"),
        ],
        [
            "TACACS+ Group Key",
            ui.green("<REDACTED>"),
            ui.dim("management.aaa.server_groups[0]"),
        ],
        [
            "Local Admin Secret",
            ui.green("<REDACTED>"),
            ui.dim("management.aaa.local_users[0]"),
        ],
        [
            "SNMP Community",
            ui.green("<REDACTED>"),
            ui.dim("management.observability.snmp"),
        ],
    ]
    ui.table(
        ["Credential Field", "Default JSON", "IR Domain Path"],
        secret_rows,
        title=f"SecretValue Redaction Audit ({redacted_count} fields redacted)",
    )
    ui.ok(
        f"All {len(secrets)} credentials automatically scrubbed from default to_dict()/to_json()",
        ms=ui.ms_since(t1),
    )

    # ── Step 3: Render to Arista EOS, Juniper Junos, and Cisco NX-OS ─────────
    ui.step(3, "Render Single NeutralConfig to Arista EOS, Juniper Junos & Cisco NX-OS")
    t2 = time.perf_counter_ns()
    assert not leaf.undefined_references()
    targets = (
        ("Arista EOS", Platform.ARISTA_EOS),
        ("Juniper Junos", Platform.JUNIPER_JUNOS),
        ("Cisco NX-OS", Platform.CISCO_NXOS),
    )
    rendered_texts: dict[str, str] = {}
    render_rows: list[list[str]] = []
    for label, platform in targets:
        text = leaf.to_text(platform)
        rendered_texts[label] = text
        reingested = DeviceConfig.from_text(platform, text)
        undef = reingested.neutral.undefined_references()
        assert not undef, f"{label} had undefined references: {undef}"
        render_rows.append(
            [
                ui.cyan(label),
                str(len(text.splitlines())),
                str(len(reingested.neutral.interfaces)),
                ui.green("0 undefined"),
                ui.green("PASS"),
            ]
        )
    ui.table(
        ["Target Vendor", "CLI Lines", "Interfaces", "Structure Hygiene", "Re-Ingest"],
        render_rows,
        title="Multi-Vendor Compilation Summary",
    )
    eos_preview = "\n".join(rendered_texts["Arista EOS"].splitlines()[:18])
    junos_preview = "\n".join(rendered_texts["Juniper Junos"].splitlines()[:14])
    ui.cli_block("Arista EOS Output Preview (first 18 lines):", eos_preview)
    ui.cli_block("Juniper Junos Output Preview (first 14 lines):", junos_preview)
    ui.ok(
        "Rendered and verified clean re-ingestion across all 3 vendors",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Validate through Network (Hygiene + Control-Plane + Trace) ───
    ui.step(4, "Validate Rendered Arista EOS Config Against spine-01 in Network")
    t3 = time.perf_counter_ns()
    spine_cfg = (SCENARIO_DIR / "configs" / "spine-01.cfg").read_text(encoding="utf-8")
    net = Network.from_configs(
        {
            "dc1-leaf-01": f"!RANCID-CONTENT-TYPE: arista\n{rendered_texts['Arista EOS']}",
            "spine-01": f"!RANCID-CONTENT-TYPE: arista\n{spine_cfg}",
        }
    )
    net.topology.add_layer1_edge("dc1-leaf-01", "Ethernet1", "spine-01", "Ethernet1")
    net.hygiene.undefined_references().assert_empty()
    net.security.shadowed_rules().assert_empty()

    suite = (
        NetworkAuditSuite()
        .assert_zero_undefined_references("zero_undef_refs")
        .assert_no_shadowed_acls("no_shadowed_acls")
        .assert_no_forwarding_loops("loop_free")
        .assert_ospf_adjacency(
            "ospf_leaf_spine", "dc1-leaf-01", "spine-01", expected_area=0
        )
        .assert_bgp_adjacency(
            "bgp_leaf_spine",
            "dc1-leaf-01",
            "spine-01",
            expected_as_pair=(65001, 65000),
        )
    )
    report = net.audit(suite)
    report.raise_for_failure()

    https_trace = net["dc1-leaf-01"].trace(
        Packet.tcp("10.255.0.1", "10.255.0.100", dport=443),
    )
    https_trace.assert_accepted()

    # Confirm JSON & dict round-trips preserve exact NeutralConfig equality
    assert NeutralConfig.from_json(revealed_json) == leaf
    assert NeutralConfig.from_dict(leaf.to_dict(include_secrets=True)) == leaf

    ui.ok(
        f"Network validation passed: 0 undefined refs, 0 shadowed ACLs, "
        f"OSPF+BGP UP, HTTPS trace => {ui.green(https_trace.traces[0].disposition.upper())}",
        ms=ui.ms_since(t3),
    )

    ui.footer("Scenario 07 (Model-to-Config Generation)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
