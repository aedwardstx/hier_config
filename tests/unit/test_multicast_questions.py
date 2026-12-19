"""Unit tests for IP, BGP NG-MVPN, MPLS P2MP/BIER, and EVPN SMET multicast questions."""

from __future__ import annotations

from hier_config import HConfig, Platform
from hier_config.experimental import Network

_R1_CFG = """\
hostname R1
ip multicast-routing
ip pim rp-address 10.255.0.1
ip pim ssm default
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 ip pim sparse-mode
 ip ospf 1 area 0
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 ip pim sparse-mode
 ip ospf 1 area 0
 ip ospf cost 10
interface GigabitEthernet0/2
 ip address 10.0.13.1 255.255.255.252
 ip pim sparse-mode
 ip ospf 1 area 0
 ip ospf cost 5
router ospf 1
 router-id 10.0.0.1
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
 ip ospf 1 area 0
interface GigabitEthernet0/1
 ip address 10.0.12.2 255.255.255.252
 ip pim sparse-mode
 ip ospf 1 area 0
 ip ospf cost 10
interface GigabitEthernet0/2
 ip address 10.0.23.1 255.255.255.252
 ip pim sparse-mode
 ip ospf 1 area 0
 ip ospf cost 10
router ospf 1
 router-id 10.255.0.1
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
 ip ospf 1 area 0
 ip ospf cost 10
interface GigabitEthernet0/2
 ip address 10.0.13.2 255.255.255.252
 ip pim sparse-mode
 ip ospf 1 area 0
 ip ospf cost 5
interface GigabitEthernet0/0
 ip address 192.168.30.1 255.255.255.0
 ip pim sparse-mode
 ip igmp version 3
 ip igmp static-group 232.1.1.1 source 192.168.1.10
 ip igmp static-group 239.1.1.1
 ip ospf 1 area 0
router ospf 1
 router-id 10.0.0.3
"""

_PE1_CFG = """\
hostname PE1
vrf CUST_BIER
 address-family ipv4 unicast
  import route-target
   65000:500
  !
  export route-target
   65000:500
  !
 !
!
interface Loopback0
 ipv4 address 10.200.0.1 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.200.12.1 255.255.255.252
!
interface GigabitEthernet0/0/0/1
 vrf CUST_BIER
 ipv4 address 172.16.1.1 255.255.255.0
!
router ospf 1
 router-id 10.200.0.1
 area 0
  interface Loopback0
  !
  interface GigabitEthernet0/0/0/0
   cost 10
  !
 !
!
router bgp 65000
 bgp router-id 10.200.0.1
 address-family vpnv4 unicast
 !
 address-family ipv4 mvpn
  neighbor 10.200.0.2 activate
 !
 neighbor 10.200.0.2
  remote-as 65000
  update-source Loopback0
  address-family vpnv4 unicast
  !
 !
 vrf CUST_BIER
  rd 10.200.0.1:500
  address-family ipv4 unicast
   redistribute connected
  !
 !
!
multicast-routing
 address-family ipv4
 !
 vrf CUST_BIER
  address-family ipv4
   mdt default bier sub-domain 0 bsl 256
   mdt overlay use-bgp
   mdt data bier sub-domain 0 bsl 256 group-prefix 239.200.1.0/24 threshold 0
  !
 !
!
router pim
 vrf CUST_BIER
  address-family ipv4
   interface GigabitEthernet0/0/0/1
    enable
   !
  !
 !
!
bier
 sub-domain 0
  bfr-id 1
  bfr-prefix 10.200.0.1/32
  bit-string-length 256
  encapsulation mpls 16100 16115
  underlay ospf
 !
!
"""

_P1_CFG = """\
hostname P1
interface Loopback0
 ipv4 address 10.200.0.100 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.200.12.2 255.255.255.252
!
interface GigabitEthernet0/0/0/1
 ipv4 address 10.200.23.1 255.255.255.252
!
router ospf 1
 router-id 10.200.0.100
 area 0
  interface Loopback0
  !
  interface GigabitEthernet0/0/0/0
   cost 10
  !
  interface GigabitEthernet0/0/0/1
   cost 10
  !
 !
!
bier
 sub-domain 0
  bfr-id 100
  bfr-prefix 10.200.0.100/32
  bit-string-length 256
  encapsulation mpls 16200 16215
  underlay ospf
 !
!
"""

_PE2_CFG = """\
hostname PE2
vrf CUST_BIER
 address-family ipv4 unicast
  import route-target
   65000:500
  !
  export route-target
   65000:500
  !
 !
!
interface Loopback0
 ipv4 address 10.200.0.2 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.200.23.2 255.255.255.252
!
interface GigabitEthernet0/0/0/1
 vrf CUST_BIER
 ipv4 address 172.16.2.1 255.255.255.0
!
router ospf 1
 router-id 10.200.0.2
 area 0
  interface Loopback0
  !
  interface GigabitEthernet0/0/0/0
   cost 10
  !
 !
!
router bgp 65000
 bgp router-id 10.200.0.2
 address-family vpnv4 unicast
 !
 address-family ipv4 mvpn
  neighbor 10.200.0.1 activate
 !
 neighbor 10.200.0.1
  remote-as 65000
  update-source Loopback0
  address-family vpnv4 unicast
  !
 !
 vrf CUST_BIER
  rd 10.200.0.2:500
  address-family ipv4 unicast
   redistribute connected
  !
 !
!
multicast-routing
 address-family ipv4
 !
 vrf CUST_BIER
  address-family ipv4
   mdt default bier sub-domain 0 bsl 256
   mdt overlay use-bgp
  !
 !
!
router pim
 vrf CUST_BIER
  address-family ipv4
   interface GigabitEthernet0/0/0/1
    enable
   !
  !
 !
!
router igmp
 interface GigabitEthernet0/0/0/1
  version 3
  static-group 239.200.1.1 source 172.16.1.10
 !
!
bier
 sub-domain 0
  bfr-id 2
  bfr-prefix 10.200.0.2/32
  bit-string-length 256
  encapsulation mpls 16300 16315
  underlay ospf
 !
!
"""

_VTEP1_CFG = """\
hostname VTEP1
vlan 10
  name APP_SRC
vlan 20
  name APP_RCV
vrf instance TENANT_DC
  rd 10.50.0.1:50999
  route-target import 65500:50999
  route-target export 65500:50999
ip routing vrf TENANT_DC
router multicast
  vrf TENANT_DC
    ipv4
      routing
evpn
  igmp-snooping proxy smet
  oism sbd-vni 50999
interface Loopback0
  ip address 10.50.0.1/32
  ip ospf area 0.0.0.0
interface Ethernet1
  no switchport
  ip address 10.50.12.1/30
  ip ospf area 0.0.0.0
interface Ethernet2
  no switchport
  ip address 10.50.13.1/30
  ip ospf area 0.0.0.0
interface Vlan10
  vrf TENANT_DC
  ip address 10.100.10.1/24
  pim ipv4 sparse-mode
interface Vlan20
  vrf TENANT_DC
  ip address 10.100.20.1/24
  pim ipv4 sparse-mode
interface Vxlan1
  vxlan source-interface Loopback0
  vxlan udp-port 4789
  vxlan vlan 10 vni 10010
  vxlan vlan 20 vni 10020
  vxlan vrf TENANT_DC vni 50999
router ospf 1
  router-id 10.50.0.1
router bgp 65500
  router-id 10.50.0.1
  neighbor 10.50.0.2 remote-as 65500
  neighbor 10.50.0.2 update-source Loopback0
  neighbor 10.50.0.3 remote-as 65500
  neighbor 10.50.0.3 update-source Loopback0
  vlan 10
    rd 10.50.0.1:10010
    route-target both 65500:10010
  vlan 20
    rd 10.50.0.1:10020
    route-target both 65500:10020
  vrf TENANT_DC
    rd 10.50.0.1:50999
    route-target export evpn 65500:50999
    network 10.100.10.0/24
"""

_VTEP2_CFG = """\
hostname VTEP2
vlan 10
  name APP_SRC
vlan 20
  name APP_RCV
vrf instance TENANT_DC
  rd 10.50.0.2:50999
  route-target import 65500:50999
  route-target export 65500:50999
ip routing vrf TENANT_DC
router multicast
  vrf TENANT_DC
    ipv4
      routing
evpn
  igmp-snooping proxy smet
  oism sbd-vni 50999
interface Loopback0
  ip address 10.50.0.2/32
  ip ospf area 0.0.0.0
interface Ethernet1
  no switchport
  ip address 10.50.12.2/30
  ip ospf area 0.0.0.0
interface Vlan10
  vrf TENANT_DC
  ip address 10.100.10.2/24
  pim ipv4 sparse-mode
interface Vlan20
  vrf TENANT_DC
  ip address 10.100.20.2/24
  pim ipv4 sparse-mode
  ip igmp version 3
  ip igmp static-group 239.50.50.1 source 10.100.10.99
interface Vxlan1
  vxlan source-interface Loopback0
  vxlan udp-port 4789
  vxlan vlan 10 vni 10010
  vxlan vlan 20 vni 10020
  vxlan vrf TENANT_DC vni 50999
router ospf 1
  router-id 10.50.0.2
router bgp 65500
  router-id 10.50.0.2
  neighbor 10.50.0.1 remote-as 65500
  neighbor 10.50.0.1 update-source Loopback0
  neighbor 10.50.0.3 remote-as 65500
  neighbor 10.50.0.3 update-source Loopback0
  vlan 10
    rd 10.50.0.2:10010
    route-target both 65500:10010
  vlan 20
    rd 10.50.0.2:10020
    route-target both 65500:10020
"""

_VTEP3_CFG = """\
hostname VTEP3
vlan 10
  name APP_SRC
vlan 20
  name APP_RCV
vrf instance TENANT_DC
  rd 10.50.0.3:50999
  route-target import 65500:50999
  route-target export 65500:50999
ip routing vrf TENANT_DC
router multicast
  vrf TENANT_DC
    ipv4
      routing
evpn
  igmp-snooping proxy smet
  oism sbd-vni 50999
interface Loopback0
  ip address 10.50.0.3/32
  ip ospf area 0.0.0.0
interface Ethernet1
  no switchport
  ip address 10.50.13.2/30
  ip ospf area 0.0.0.0
interface Vlan10
  vrf TENANT_DC
  ip address 10.100.10.3/24
  pim ipv4 sparse-mode
interface Vlan20
  vrf TENANT_DC
  ip address 10.100.20.3/24
  pim ipv4 sparse-mode
interface Vxlan1
  vxlan source-interface Loopback0
  vxlan udp-port 4789
  vxlan vlan 10 vni 10010
  vxlan vlan 20 vni 10020
  vxlan vrf TENANT_DC vni 50999
router ospf 1
  router-id 10.50.0.3
router bgp 65500
  router-id 10.50.0.3
  neighbor 10.50.0.1 remote-as 65500
  neighbor 10.50.0.1 update-source Loopback0
  neighbor 10.50.0.2 remote-as 65500
  neighbor 10.50.0.2 update-source Loopback0
  vlan 10
    rd 10.50.0.3:10010
    route-target both 65500:10010
  vlan 20
    rd 10.50.0.3:10020
    route-target both 65500:10020
"""


def test_multicast_rpt_spt_both_phases_and_rp_status() -> None:
    """PIM-SM RPT (PIM Register -> RP) vs SPT shortcut and phase='both' work."""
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
    phases = {str(row["phase"]) for row in asm_both.rows()}
    assert phases == {"rpt", "spt"}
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
    """NG-MVPN over BIER (transit BFR hop) and EVPN SMET + OISM SBD verify cleanly."""
    mvpn_net = Network.from_configs(
        {
            "PE1": HConfig.from_text(Platform.CISCO_XR, _PE1_CFG),
            "P1": HConfig.from_text(Platform.CISCO_XR, _P1_CFG),
            "PE2": HConfig.from_text(Platform.CISCO_XR, _PE2_CFG),
        }
    )
    pmsi = mvpn_net.multicast.mvpn_pmsi_status(nodes=["PE1"])
    binding_kinds = {str(r["binding_kind"]) for r in pmsi.rows()}
    assert {"i_pmsi", "s_pmsi"}.issubset(binding_kinds)

    bier_tree = mvpn_net.multicast.tree(
        "PE1", "172.16.1.10", "239.200.1.1", vrf="CUST_BIER", phase="spt"
    )
    bier_nodes = {str(r["node"]) for r in bier_tree.rows()}
    assert {"PE1", "P1", "PE2"}.issubset(bier_nodes)
    assert any(
        r["node"] == "PE2" and r["leaf_disposition"] == "delivered_to_receiver"
        for r in bier_tree.rows()
    )

    evpn_net = Network.from_configs(
        {
            "VTEP1": HConfig.from_text(Platform.ARISTA_EOS, _VTEP1_CFG),
            "VTEP2": HConfig.from_text(Platform.ARISTA_EOS, _VTEP2_CFG),
            "VTEP3": HConfig.from_text(Platform.ARISTA_EOS, _VTEP3_CFG),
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
