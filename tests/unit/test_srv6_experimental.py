"""Python facade tests for SRv6 locators, MySID table, SR-TE policies, and TI-LFA backups."""

from hier_config.experimental import Network

_PE1 = """\
!RANCID-CONTENT-TYPE: cisco-xr
hostname PE1
vrf CUST_A
interface Loopback0
 ipv6 address fc00:0:1::1/128
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:12::1/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:14::1/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:1::1
  formats
   format usid-f3216
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:1::/48
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
router bgp 65000
 bgp router-id 10.0.0.1
 vrf CUST_A
  address-family ipv4 unicast
   segment-routing srv6
    locator MAIN
    alloc mode per-vrf
"""

_P1 = """\
!RANCID-CONTENT-TYPE: cisco-xr
hostname P1
interface Loopback0
 ipv6 address fc00:0:2::1/128
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:12::2/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:23::1/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:2::1
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:2::/48
router isis CORE
 net 49.0001.0010.0000.0002.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 10
"""

_PE2 = """\
!RANCID-CONTENT-TYPE: cisco-xr
hostname PE2
vrf CUST_A
interface Loopback0
 ipv6 address fc00:0:3::1/128
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:23::2/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:14::2/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:3::1
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:3::/48
router isis CORE
 net 49.0001.0010.0000.0003.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
router bgp 65000
 bgp router-id 10.0.0.3
 vrf CUST_A
  address-family ipv4 unicast
   segment-routing srv6
    locator MAIN
    alloc mode per-vrf
"""


def test_experimental_srv6_locators_sid_table_and_tilfa() -> None:
    """Verify SRv6 locators, MySID table, and TI-LFA backups through Network.routing."""
    net = Network.from_configs({"PE1": _PE1, "P1": _P1, "PE2": _PE2})

    locs = net.routing.srv6_locators("PE1").rows()
    assert len(locs) == 1
    assert locs[0]["locator"] == "MAIN"
    assert locs[0]["is_usid"] is True

    sids = net.routing.srv6_sid_table("PE2").rows()
    assert any(r["behavior"] == "uN" for r in sids)
    assert any(r["behavior"] == "uDT46" and r["vrf"] == "CUST_A" for r in sids)

    policies = net.routing.srv6_te_policies("PE1").rows()
    assert policies == []

    backups = net.routing.srv6_ti_lfa_backups("PE1").rows()
    assert len(backups) >= 1
    assert all(r["verified_loop_free"] is True for r in backups)
