"""Python facade tests for MPLS LFIB, SR-TE CSPF, RFC 9855 TI-LFA, and IS-IS process config."""

from hier_config.experimental import Network

_PE1 = """\
!RANCID-CONTENT-TYPE: cisco-xr
hostname PE1
interface Loopback0
 ipv4 address 10.0.0.1 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.12.1 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.14.1 255.255.255.252
segment-routing
 global-block 16000 23999
 traffic-eng
  policy POL-100
   color 100 end-point ipv4 10.0.0.3
   binding-sid mpls 25100
   candidate-paths
    preference 100
     dynamic
      metric type igp
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 1
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 10
"""

_P1 = """\
!RANCID-CONTENT-TYPE: cisco-xr
hostname P1
interface Loopback0
 ipv4 address 10.0.0.2 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.12.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.23.1 255.255.255.252
segment-routing
 global-block 16000 23999
router isis CORE
 net 49.0001.0010.0000.0002.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 2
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
interface Loopback0
 ipv4 address 10.0.0.3 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.23.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.14.2 255.255.255.252
segment-routing
 global-block 20000 27999
router isis CORE
 net 49.0001.0010.0000.0003.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 3
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
"""


def test_experimental_mpls_lfib_tilfa_te_and_isis_process_config() -> None:
    """Verify MPLS LFIB, TI-LFA, SR-TE, and IS-IS process config through Network.routing."""
    net = Network.from_configs({"PE1": _PE1, "P1": _P1, "PE2": _PE2})

    isis_cfg = net.routing.isis_process_config("PE1").rows()
    assert len(isis_cfg) == 1
    assert isis_cfg[0]["sr_mpls_enabled"] is True
    assert isis_cfg[0]["ti_lfa_enabled"] is True

    tunnels = net.routing.mpls_te_tunnels("PE1").rows()
    assert len(tunnels) == 1
    assert tunnels[0]["name"] == "POL-100"
    assert tunnels[0]["status"] == "up"
    assert tunnels[0]["binding_sid"] == 25100

    lfib = net.routing.mpls_lfib("PE1").rows()
    assert any(row["in_label"] == 25100 for row in lfib)

    backups = net.routing.ti_lfa_backups("PE1").rows()
    assert len(backups) >= 1
    assert all(row["verified_loop_free"] is True for row in backups)
