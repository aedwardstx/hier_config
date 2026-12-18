"""Unit tests for IP, BGP NG-MVPN, MPLS P2MP/BIER, and EVPN SMET multicast questions."""

from __future__ import annotations

from hier_config.experimental import Network

_R1_CFG = """\
hostname R1
ip multicast-routing
ip pim rp-address 10.255.0.1
ip pim ssm default
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 ip pim sparse-mode
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 ip pim sparse-mode
ip route 10.255.0.1 255.255.255.255 10.0.12.2
"""

_RP_CFG = """\
hostname RP
ip multicast-routing
ip pim rp-address 10.255.0.1
ip pim ssm default
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip pim sparse-mode
interface GigabitEthernet0/1
 ip address 10.0.12.2 255.255.255.252
 ip pim sparse-mode
interface GigabitEthernet0/2
 ip address 10.0.23.1 255.255.255.252
 ip pim sparse-mode
ip route 192.168.1.0 255.255.255.0 10.0.12.1
"""

_R3_CFG = """\
hostname R3
ip multicast-routing
ip pim rp-address 10.255.0.1
ip pim ssm default
interface GigabitEthernet0/1
 ip address 10.0.23.2 255.255.255.252
 ip pim sparse-mode
interface GigabitEthernet0/0
 ip address 192.168.30.1 255.255.255.0
 ip pim sparse-mode
 ip igmp version 3
 ip igmp static-group 232.1.1.1 source 192.168.1.10
ip route 10.255.0.1 255.255.255.255 10.0.23.1
ip route 192.168.1.0 255.255.255.0 10.0.23.1
"""


def test_multicast_routing_namespace_questions() -> None:
    """All five multicast questions execute cleanly via Network.routing."""
    net = Network.from_configs(
        {
            "R1": _R1_CFG,
            "RP": _RP_CFG,
            "R3": _R3_CFG,
        }
    )

    tree = net.multicast.tree(
        "R1", "192.168.1.10", "232.1.1.1", vrf="default", phase="spt"
    )
    assert len(tree) >= 3
    assert any(
        row["node"] == "R3" and row["leaf_disposition"] == "delivered_to_receiver"
        for row in tree.rows()
    )

    rpf_audit = net.multicast.rpf_audit()
    assert len(rpf_audit) == 0

    rp_status = net.multicast.rp_status(nodes=["RP"])
    assert len(rp_status) == 1
    assert rp_status.rows()[0]["rp_addr"] == "10.255.0.1"

    mvpn = net.multicast.mvpn_pmsi_status()
    assert len(mvpn) == 0

    smet = net.multicast.evpn_smet()
    assert len(smet) == 0
