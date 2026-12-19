"""Smoke tests for the 5 device-class capability PyO3 FFI veneers."""

from __future__ import annotations

import pytest

from hier_config import HConfig, Platform
from hier_config.experimental import AnswerTable, NetworkSnapshot, NeutralConfig


def _stp_switch(name: str, prio: int) -> HConfig:
    return HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            f"hostname {name}",
            "spanning-tree mode rapid-pvst",
            f"spanning-tree vlan 10 priority {prio}",
            "interface GigabitEthernet0/1",
            " switchport mode trunk",
            " switchport trunk allowed vlan 10",
            " no shutdown",
        ),
    )


def test_stp_topology_ffi() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig("sw1", _stp_switch("sw1", 4096))
    snap.add_hconfig("sw2", _stp_switch("sw2", 32768))
    snap.add_layer1_edge("sw1", "GigabitEthernet0/1", "sw2", "GigabitEthernet0/1")

    table = snap.stp_topology(vlans=[10])
    assert isinstance(table, AnswerTable)
    assert (table.question, len(table), "root_bridge" in table.columns()) == (
        "stp_topology",
        2,
        True,
    )
    assert all(
        row["vlan"] == 10 and row["root_bridge"] == "sw1" for row in table.rows()
    )

    sw2_only = snap.stp_topology(vlans=[10], nodes=["sw2"])
    assert len(sw2_only) == 1
    assert (sw2_only.rows()[0]["role"], sw2_only.rows()[0]["forwarding"]) == (
        "root",
        True,
    )


def test_zone_policies_ffi() -> None:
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
    assert (table.question, len(table), "rule_name" in table.columns()) == (
        "zone_policies",
        1,
        True,
    )
    row = table.rows()[0]
    assert (row["node"], row["rule_name"], row["action"], row["stateful"]) == (
        "fw1",
        "allow-https",
        "permit",
        True,
    )


def test_virtual_servers_nfv_chains_and_sdwan_paths_ffi() -> None:
    snap = NetworkSnapshot()
    snap.add_hconfig(
        "r1",
        HConfig.from_lines(
            Platform.CISCO_IOS,
            (
                "hostname r1",
                "interface GigabitEthernet0/0",
                " ip address 192.0.2.1 255.255.255.252",
                " no shutdown",
            ),
        ),
    )
    for tbl, q_name, cols in (
        (
            snap.virtual_servers(nodes=["r1"], vips=["203.0.113.10"]),
            "virtual_servers",
            ("vip", "healthy_members"),
        ),
        (snap.nfv_chains(nodes=["vfw1"]), "nfv_chains", ("nfv_node", "inline_acl")),
        (
            snap.sdwan_paths(
                src_nodes=["r1"], dst_nodes=["r2"], dst_ip="198.51.100.10", dscp=46
            ),
            "sdwan_paths",
            ("selected_color", "sla_compliant"),
        ),
    ):
        assert (tbl.question, len(tbl)) == (q_name, 0)
        for col in cols:
            assert col in tbl.columns()

    with pytest.raises(ValueError, match="invalid VIP address"):
        snap.virtual_servers(vips=["not-an-ip"])
    with pytest.raises(ValueError, match="invalid dst_ip"):
        snap.sdwan_paths(dst_ip="not-an-ip")


def test_linux_neutral_config_and_tc_qos_ffi() -> None:
    linux_cfg = NeutralConfig.from_linux_text(
        "ip addr add 192.0.2.1/24 dev eth0\n"
        "tc qdisc add dev eth0 root handle 1: htb default 20\n"
        "tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 200mbit prio 1\n"
        "tc class add dev eth0 parent 1: classid 1:20 htb rate 10mbit prio 2\n"
        "tc filter add dev eth0 protocol ip parent 1: prio 1 flower ip_tos 0xb8 classid 1:10\n"
    )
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
    assert (ef_table.question, len(ef_table)) == ("linux_tc_qos", 1)
    ef_row = ef_table.rows()[0]
    assert (
        ef_row["node"],
        ef_row["interface"],
        ef_row["class_handle"],
        ef_row["rate_bps"],
        ef_row["priority"],
        ef_row["dropped"],
    ) == (
        "linux1",
        "eth0",
        "1:10",
        100_000_000,
        1,
        False,
    )

    default_table = snap.linux_tc_qos(
        "linux1",
        "eth0",
        "192.0.2.10",
        "198.51.100.10",
        protocol="udp",
        dst_port=53,
        dscp=0,
    )
    assert (len(default_table), default_table.rows()[0]["class_handle"]) == (1, "1:20")

    with pytest.raises(ValueError, match="unknown protocol"):
        snap.linux_tc_qos(
            "linux1", "eth0", "192.0.2.10", "198.51.100.10", protocol="bogus"
        )
    with pytest.raises(ValueError, match="invalid src_ip"):
        snap.linux_tc_qos("linux1", "eth0", "not-an-ip", "198.51.100.10")
