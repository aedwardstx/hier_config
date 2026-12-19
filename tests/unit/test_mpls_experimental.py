"""Python facade tests for MPLS LFIB, SR-TE CSPF, RFC 9855 TI-LFA, and IS-IS process config."""

from hier_config.experimental import Network


def _sr_router(
    name: str,
    idx: int,
    links: tuple[str, str, int],
    srgb: str = "16000 23999",
    *,
    extras: tuple[str, bool] = ("", False),
) -> str:
    g0, g1, g1_metric = links
    te_policy, tilfa = extras
    frr = (
        "   fast-reroute per-prefix\n   fast-reroute per-prefix ti-lfa\n"
        if tilfa
        else ""
    )
    return (
        f"!RANCID-CONTENT-TYPE: cisco-xr\nhostname {name}\n"
        f"interface Loopback0\n ipv4 address 10.0.0.{idx} 255.255.255.255\n"
        f"interface GigabitEthernet0/0/0/0\n ipv4 address {g0} 255.255.255.252\n"
        f"interface GigabitEthernet0/0/0/1\n ipv4 address {g1} 255.255.255.252\n"
        f"segment-routing\n global-block {srgb}\n{te_policy}"
        f"router isis CORE\n net 49.0001.0010.0000.000{idx}.00\n"
        " address-family ipv4 unicast\n  metric-style wide\n  segment-routing mpls\n"
        f" interface Loopback0\n  passive\n  address-family ipv4 unicast\n   prefix-sid index {idx}\n"
        f" interface GigabitEthernet0/0/0/0\n  point-to-point\n  address-family ipv4 unicast\n   metric 10\n{frr}"
        f" interface GigabitEthernet0/0/0/1\n  point-to-point\n  address-family ipv4 unicast\n   metric {g1_metric}\n"
    )


def test_experimental_mpls_lfib_tilfa_te_and_isis_process_config() -> None:
    te_policy = (
        " traffic-eng\n  policy POL-100\n   color 100 end-point ipv4 10.0.0.3\n"
        "   binding-sid mpls 25100\n   candidate-paths\n    preference 100\n"
        "     dynamic\n      metric type igp\n"
    )
    net = Network.from_configs(
        {
            "PE1": _sr_router(
                "PE1", 1, ("10.1.12.1", "10.1.14.1", 10), extras=(te_policy, True)
            ),
            "P1": _sr_router("P1", 2, ("10.1.12.2", "10.1.23.1", 10)),
            "PE2": _sr_router(
                "PE2", 3, ("10.1.23.2", "10.1.14.2", 50), srgb="20000 27999"
            ),
        }
    )
    isis_cfg = net.routing.isis_process_config("PE1").rows()
    assert (
        len(isis_cfg),
        isis_cfg[0]["sr_mpls_enabled"],
        isis_cfg[0]["ti_lfa_enabled"],
    ) == (1, True, True)
    tunnels = net.routing.mpls_te_tunnels("PE1").rows()
    assert (
        len(tunnels),
        tunnels[0]["name"],
        tunnels[0]["status"],
        tunnels[0]["binding_sid"],
    ) == (1, "POL-100", "up", 25100)
    assert any(row["in_label"] == 25100 for row in net.routing.mpls_lfib("PE1").rows())
    backups = net.routing.ti_lfa_backups("PE1").rows()
    assert len(backups) >= 1
    assert all(row["verified_loop_free"] is True for row in backups)
