"""Unit tests for IP, BGP NG-MVPN, MPLS P2MP/BIER, and EVPN SMET multicast questions."""

from __future__ import annotations

from hier_config import HConfig, Platform
from hier_config.experimental import Network


def _pim_router(name: str, router_id: str, ifaces: str, extra: str = "") -> str:
    return (
        f"hostname {name}\nip multicast-routing\nip pim rp-address 10.255.0.1\n"
        f"ip pim ssm default\n{ifaces}router ospf 1\n router-id {router_id}\n{extra}"
    )


def _xr_pe(
    idx: int,
    peer_idx: int,
    link_ip: str,
    bfr_base: int,
    *,
    extra: tuple[str, str] = ("", ""),
) -> str:
    data_mdt, igmp = extra
    return (
        f"hostname PE{idx}\nvrf CUST_BIER\n address-family ipv4 unicast\n"
        "  import route-target\n   65000:500\n  !\n  export route-target\n   65000:500\n  !\n !\n!\n"
        f"interface Loopback0\n ipv4 address 10.200.0.{idx} 255.255.255.255\n!\n"
        f"interface GigabitEthernet0/0/0/0\n ipv4 address {link_ip} 255.255.255.252\n!\n"
        f"interface GigabitEthernet0/0/0/1\n vrf CUST_BIER\n ipv4 address 172.16.{idx}.1 255.255.255.0\n!\n"
        f"router ospf 1\n router-id 10.200.0.{idx}\n area 0\n  interface Loopback0\n  !\n"
        "  interface GigabitEthernet0/0/0/0\n   cost 10\n  !\n !\n!\n"
        f"router bgp 65000\n bgp router-id 10.200.0.{idx}\n address-family vpnv4 unicast\n !\n"
        f" address-family ipv4 mvpn\n  neighbor 10.200.0.{peer_idx} activate\n !\n"
        f" neighbor 10.200.0.{peer_idx}\n  remote-as 65000\n  update-source Loopback0\n"
        "  address-family vpnv4 unicast\n  !\n !\n"
        f" vrf CUST_BIER\n  rd 10.200.0.{idx}:500\n  address-family ipv4 unicast\n"
        "   redistribute connected\n  !\n !\n!\n"
        "multicast-routing\n address-family ipv4\n !\n vrf CUST_BIER\n  address-family ipv4\n"
        f"   mdt default bier sub-domain 0 bsl 256\n   mdt overlay use-bgp\n{data_mdt}  !\n !\n!\n"
        "router pim\n vrf CUST_BIER\n  address-family ipv4\n   interface GigabitEthernet0/0/0/1\n"
        f"    enable\n   !\n  !\n !\n!\n{igmp}"
        f"bier\n sub-domain 0\n  bfr-id {idx}\n  bfr-prefix 10.200.0.{idx}/32\n"
        f"  bit-string-length 256\n  encapsulation mpls {bfr_base} {bfr_base + 15}\n  underlay ospf\n !\n!\n"
    )


def _vtep(
    idx: int,
    links: str,
    peers: tuple[int, int],
    *,
    v20_extra: str = "",
    vrf_extra: str = "",
) -> str:
    nbrs = "".join(
        f"  neighbor 10.50.0.{p} remote-as 65500\n  neighbor 10.50.0.{p} update-source Loopback0\n"
        for p in peers
    )
    return (
        f"hostname VTEP{idx}\nvlan 10\n  name APP_SRC\nvlan 20\n  name APP_RCV\n"
        f"vrf instance TENANT_DC\n  rd 10.50.0.{idx}:50999\n"
        "  route-target import 65500:50999\n  route-target export 65500:50999\n"
        "ip routing vrf TENANT_DC\nrouter multicast\n  vrf TENANT_DC\n    ipv4\n      routing\n"
        "evpn\n  igmp-snooping proxy smet\n  oism sbd-vni 50999\n"
        f"interface Loopback0\n  ip address 10.50.0.{idx}/32\n  ip ospf area 0.0.0.0\n{links}"
        f"interface Vlan10\n  vrf TENANT_DC\n  ip address 10.100.10.{idx}/24\n  pim ipv4 sparse-mode\n"
        f"interface Vlan20\n  vrf TENANT_DC\n  ip address 10.100.20.{idx}/24\n  pim ipv4 sparse-mode\n{v20_extra}"
        "interface Vxlan1\n  vxlan source-interface Loopback0\n  vxlan udp-port 4789\n"
        "  vxlan vlan 10 vni 10010\n  vxlan vlan 20 vni 10020\n  vxlan vrf TENANT_DC vni 50999\n"
        f"router ospf 1\n  router-id 10.50.0.{idx}\nrouter bgp 65500\n  router-id 10.50.0.{idx}\n{nbrs}"
        f"  vlan 10\n    rd 10.50.0.{idx}:10010\n    route-target both 65500:10010\n"
        f"  vlan 20\n    rd 10.50.0.{idx}:10020\n    route-target both 65500:10020\n{vrf_extra}"
    )


_R1_CFG = _pim_router(
    "R1",
    "10.0.0.1",
    "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n ip pim sparse-mode\n ip ospf 1 area 0\n"
    "interface GigabitEthernet0/1\n ip address 10.0.12.1 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 10\n"
    "interface GigabitEthernet0/2\n ip address 10.0.13.1 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 5\n",
    "ip route 10.255.0.1 255.255.255.255 10.0.12.2\n",
)
_RP_CFG = _pim_router(
    "RP",
    "10.255.0.1",
    "interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n ip pim sparse-mode\n ip ospf 1 area 0\n"
    "interface GigabitEthernet0/1\n ip address 10.0.12.2 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 10\n"
    "interface GigabitEthernet0/2\n ip address 10.0.23.1 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 10\n",
    "ip route 192.168.1.0 255.255.255.0 10.0.12.1\n",
)
_R3_CFG = _pim_router(
    "R3",
    "10.0.0.3",
    "interface GigabitEthernet0/1\n ip address 10.0.23.2 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 10\n"
    "interface GigabitEthernet0/2\n ip address 10.0.13.2 255.255.255.252\n ip pim sparse-mode\n ip ospf 1 area 0\n ip ospf cost 5\n"
    "interface GigabitEthernet0/0\n ip address 192.168.30.1 255.255.255.0\n ip pim sparse-mode\n ip igmp version 3\n"
    " ip igmp static-group 232.1.1.1 source 192.168.1.10\n ip igmp static-group 239.1.1.1\n ip ospf 1 area 0\n",
)
_P1_CFG = (
    "hostname P1\ninterface Loopback0\n ipv4 address 10.200.0.100 255.255.255.255\n!\n"
    "interface GigabitEthernet0/0/0/0\n ipv4 address 10.200.12.2 255.255.255.252\n!\n"
    "interface GigabitEthernet0/0/0/1\n ipv4 address 10.200.23.1 255.255.255.252\n!\n"
    "router ospf 1\n router-id 10.200.0.100\n area 0\n  interface Loopback0\n  !\n"
    "  interface GigabitEthernet0/0/0/0\n   cost 10\n  !\n  interface GigabitEthernet0/0/0/1\n   cost 10\n  !\n !\n!\n"
    "bier\n sub-domain 0\n  bfr-id 100\n  bfr-prefix 10.200.0.100/32\n"
    "  bit-string-length 256\n  encapsulation mpls 16200 16215\n  underlay ospf\n !\n!\n"
)


def test_multicast_rpt_spt_both_phases_and_rp_status() -> None:
    net = Network.from_configs({"R1": _R1_CFG, "RP": _RP_CFG, "R3": _R3_CFG})
    ssm_tree = net.multicast.tree(
        "R1", "192.168.1.10", "232.1.1.1", vrf="default", phase="spt"
    )
    assert len(ssm_tree) >= 2
    assert any(
        row["node"] == "R3" and row["leaf_disposition"] == "delivered_to_receiver"
        for row in ssm_tree.rows()
    )

    asm_both = net.multicast.tree(
        "R1", "192.168.1.10", "239.1.1.1", vrf="default", phase="both"
    )
    assert {str(row["phase"]) for row in asm_both.rows()} == {"rpt", "spt"}
    assert any(row["phase"] == "rpt" and row["node"] == "RP" for row in asm_both.rows())
    assert any(
        row["phase"] == "spt"
        and row["node"] == "R3"
        and row["in_iface"] == "GigabitEthernet0/2"
        for row in asm_both.rows()
    )
    assert len(net.multicast.rpf_audit()) == 0
    rp_status = net.multicast.rp_status(nodes=["RP"])
    assert len(rp_status) == 1
    assert rp_status.rows()[0]["rp_addr"] == "10.255.0.1"


def test_mvpn_bier_transit_bfr_and_evpn_smet_oism_questions() -> None:
    pe1 = _xr_pe(
        1,
        2,
        "10.200.12.1",
        16100,
        extra=(
            "   mdt data bier sub-domain 0 bsl 256 group-prefix 239.200.1.0/24 threshold 0\n",
            "",
        ),
    )
    pe2 = _xr_pe(
        2,
        1,
        "10.200.23.2",
        16300,
        extra=(
            "",
            "router igmp\n interface GigabitEthernet0/0/0/1\n  version 3\n  static-group 239.200.1.1 source 172.16.1.10\n !\n!\n",
        ),
    )
    mvpn_net = Network.from_configs(
        {
            "PE1": HConfig.from_text(Platform.CISCO_XR, pe1),
            "P1": HConfig.from_text(Platform.CISCO_XR, _P1_CFG),
            "PE2": HConfig.from_text(Platform.CISCO_XR, pe2),
        }
    )
    pmsi = mvpn_net.multicast.mvpn_pmsi_status(nodes=["PE1"])
    assert {"i_pmsi", "s_pmsi"}.issubset({str(r["binding_kind"]) for r in pmsi.rows()})
    bier_tree = mvpn_net.multicast.tree(
        "PE1", "172.16.1.10", "239.200.1.1", vrf="CUST_BIER", phase="spt"
    )
    assert {"PE1", "P1", "PE2"}.issubset({str(r["node"]) for r in bier_tree.rows()})
    assert any(
        r["node"] == "PE2" and r["leaf_disposition"] == "delivered_to_receiver"
        for r in bier_tree.rows()
    )

    evpn_net = Network.from_configs(
        {
            "VTEP1": HConfig.from_text(
                Platform.ARISTA_EOS,
                _vtep(
                    1,
                    "interface Ethernet1\n  no switchport\n  ip address 10.50.12.1/30\n  ip ospf area 0.0.0.0\n"
                    "interface Ethernet2\n  no switchport\n  ip address 10.50.13.1/30\n  ip ospf area 0.0.0.0\n",
                    (2, 3),
                    vrf_extra="  vrf TENANT_DC\n    rd 10.50.0.1:50999\n    route-target export evpn 65500:50999\n    network 10.100.10.0/24\n",
                ),
            ),
            "VTEP2": HConfig.from_text(
                Platform.ARISTA_EOS,
                _vtep(
                    2,
                    "interface Ethernet1\n  no switchport\n  ip address 10.50.12.2/30\n  ip ospf area 0.0.0.0\n",
                    (1, 3),
                    v20_extra="  ip igmp version 3\n  ip igmp static-group 239.50.50.1 source 10.100.10.99\n",
                ),
            ),
            "VTEP3": HConfig.from_text(
                Platform.ARISTA_EOS,
                _vtep(
                    3,
                    "interface Ethernet1\n  no switchport\n  ip address 10.50.13.2/30\n  ip ospf area 0.0.0.0\n",
                    (1, 2),
                ),
            ),
        }
    )
    smet = evpn_net.multicast.evpn_smet(nodes=["VTEP1"])
    assert len(smet) >= 1
    assert any(
        r["group"] == "239.50.50.1"
        and r["smet_pruned_vteps"] == "VTEP2"
        and r["pruned_count"] == 1
        and r["oism_sbd_vni"] == 50999
        for r in smet.rows()
    )
    oism_tree = evpn_net.multicast.tree(
        "VTEP1", "10.100.10.99", "239.50.50.1", vrf="TENANT_DC", phase="spt"
    )
    assert any(
        r["node"] == "VTEP2" and r["leaf_disposition"] == "delivered_to_receiver"
        for r in oism_tree.rows()
    )
