"""Smoke tests for the 5 device-class capability PyO3 FFI veneers.

Exercises STP/L2, Security Zones & Stateful Firewall Policies, VIP/Pool Load
Balancing, Transparent NFV/SFC & SD-WAN, and Linux Network Stack / ``tc`` QoS
strictly using RFC 5737 / RFC 3849 documentation IP ranges.
"""

from __future__ import annotations

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import AnswerTable, NetworkSnapshot, NeutralConfig


def test_stp_topology_ffi() -> None:
    """NetworkSnapshot.stp_topology() elects root bridge and reports port roles."""
    sw1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname sw1",
            "spanning-tree mode rapid-pvst",
            "spanning-tree vlan 10 priority 4096",
            "interface GigabitEthernet0/1",
            " switchport mode trunk",
            " switchport trunk allowed vlan 10",
            " no shutdown",
        ),
    )
    sw2 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname sw2",
            "spanning-tree mode rapid-pvst",
            "spanning-tree vlan 10 priority 32768",
            "interface GigabitEthernet0/1",
            " switchport mode trunk",
            " switchport trunk allowed vlan 10",
            " no shutdown",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("sw1", sw1)
    snap.add_hconfig("sw2", sw2)
    snap.add_layer1_edge("sw1", "GigabitEthernet0/1", "sw2", "GigabitEthernet0/1")

    table = snap.stp_topology(vlans=[10])
    assert isinstance(table, AnswerTable)
    assert table.question == "stp_topology"
    assert "root_bridge" in table.columns()
    assert len(table) == 2
    rows = table.rows()
    assert all(row["vlan"] == 10 for row in rows)
    assert all(row["root_bridge"] == "sw1" for row in rows)

    sw2_only = snap.stp_topology(vlans=[10], nodes=["sw2"])
    assert len(sw2_only) == 1
    assert sw2_only.rows()[0]["role"] == "root"
    assert sw2_only.rows()[0]["forwarding"] is True


def test_zone_policies_ffi() -> None:
    """NetworkSnapshot.zone_policies() reports lowered security-zone policies."""
    fw = HConfig.from_lines(
        Platform.FORTINET_FORTIOS,
        (
            "config system zone",
            ' edit "trust"',
            '  set interface "port1"',
            " next",
            ' edit "untrust"',
            '  set interface "port2"',
            " next",
            "end",
            "config firewall policy",
            " edit 1",
            '  set name "allow-https"',
            '  set srcintf "trust"',
            '  set dstintf "untrust"',
            '  set srcaddr "all"',
            '  set dstaddr "all"',
            '  set service "HTTPS"',
            "  set action accept",
            "  set logtraffic all",
            " next",
            "end",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("fw1", fw)

    table = snap.zone_policies(
        nodes=["fw1"], src_zones=["trust"], dst_zones=["untrust"]
    )
    assert isinstance(table, AnswerTable)
    assert table.question == "zone_policies"
    assert "rule_name" in table.columns()
    assert len(table) == 1
    row = table.rows()[0]
    assert row["node"] == "fw1"
    assert row["rule_name"] == "allow-https"
    assert row["action"] == "permit"
    assert row["stateful"] is True


def test_virtual_servers_nfv_chains_and_sdwan_paths_ffi() -> None:
    """VIP, NFV chain, and SD-WAN FFI methods return deterministic schemas and validate inputs."""
    r1 = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            "hostname r1",
            "interface GigabitEthernet0/0",
            " ip address 192.0.2.1 255.255.255.252",
            " no shutdown",
        ),
    )
    snap = NetworkSnapshot()
    snap.add_hconfig("r1", r1)

    vips = snap.virtual_servers(nodes=["r1"], vips=["203.0.113.10"])
    assert vips.question == "virtual_servers"
    assert "vip" in vips.columns()
    assert "healthy_members" in vips.columns()
    assert len(vips) == 0

    nfv = snap.nfv_chains(nodes=["vfw1"])
    assert nfv.question == "nfv_chains"
    assert "nfv_node" in nfv.columns()
    assert "inline_acl" in nfv.columns()
    assert len(nfv) == 0

    sdwan = snap.sdwan_paths(
        src_nodes=["r1"],
        dst_nodes=["r2"],
        dst_ip="198.51.100.10",
        dscp=46,
    )
    assert sdwan.question == "sdwan_paths"
    assert "selected_color" in sdwan.columns()
    assert "sla_compliant" in sdwan.columns()
    assert len(sdwan) == 0

    with pytest.raises(ValueError, match="invalid VIP address"):
        snap.virtual_servers(vips=["not-an-ip"])

    with pytest.raises(ValueError, match="invalid dst_ip"):
        snap.sdwan_paths(dst_ip="not-an-ip")


def test_linux_neutral_config_and_tc_qos_ffi() -> None:
    """NeutralConfig.from_linux_text() and NetworkSnapshot.linux_tc_qos() classify DSCP EF."""
    linux_snippet = (
        "ip addr add 192.0.2.1/24 dev eth0\n"
        "tc qdisc add dev eth0 root handle 1: htb default 20\n"
        "tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 200mbit prio 1\n"
        "tc class add dev eth0 parent 1: classid 1:20 htb rate 10mbit prio 2\n"
        "tc filter add dev eth0 protocol ip parent 1: prio 1 flower ip_tos 0xb8 classid 1:10\n"
    )
    linux_cfg = NeutralConfig.from_linux_text(linux_snippet)
    assert isinstance(linux_cfg, NeutralConfig)

    snap = NetworkSnapshot()
    snap.add_device("linux1", linux_cfg)

    ef_table = snap.linux_tc_qos(
        "linux1",
        "eth0",
        "192.0.2.10",
        "198.51.100.10",
        protocol="tcp",
        src_port=50000,
        dst_port=443,
        dscp=46,
    )
    assert isinstance(ef_table, AnswerTable)
    assert ef_table.question == "linux_tc_qos"
    assert len(ef_table) == 1
    ef_row = ef_table.rows()[0]
    assert ef_row["node"] == "linux1"
    assert ef_row["interface"] == "eth0"
    assert ef_row["class_handle"] == "1:10"
    assert ef_row["rate_bps"] == 100_000_000
    assert ef_row["priority"] == 1
    assert ef_row["dropped"] is False

    default_table = snap.linux_tc_qos(
        "linux1",
        "eth0",
        "192.0.2.10",
        "198.51.100.10",
        protocol="udp",
        dst_port=53,
        dscp=0,
    )
    assert len(default_table) == 1
    assert default_table.rows()[0]["class_handle"] == "1:20"

    with pytest.raises(ValueError, match="unknown protocol"):
        snap.linux_tc_qos(
            "linux1", "eth0", "192.0.2.10", "198.51.100.10", protocol="bogus"
        )

    with pytest.raises(ValueError, match="invalid src_ip"):
        snap.linux_tc_qos("linux1", "eth0", "not-an-ip", "198.51.100.10")
