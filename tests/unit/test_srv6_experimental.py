"""Python facade tests for SRv6 locators, MySID table, SR-TE policies, and TI-LFA backups."""

from hier_config.experimental import Network


def _srv6_router(
    name: str,
    idx: int,
    links: tuple[str, str, int],
    *,
    flags: tuple[bool, bool, bool] = (False, False, False),
) -> str:
    g0, g1, g1_metric = links
    is_pe, tilfa, usid_fmt = flags
    vrf_hdr = "vrf CUST_A\n" if is_pe else ""
    fmt = "  formats\n   format usid-f3216\n" if usid_fmt else ""
    frr = (
        "   fast-reroute per-prefix\n   fast-reroute per-prefix ti-lfa\n"
        if tilfa
        else ""
    )
    bgp = (
        f"router bgp 65000\n bgp router-id 10.0.0.{idx}\n vrf CUST_A\n"
        "  address-family ipv4 unicast\n   segment-routing srv6\n    locator MAIN\n    alloc mode per-vrf\n"
        if is_pe
        else ""
    )
    return (
        f"!RANCID-CONTENT-TYPE: cisco-xr\nhostname {name}\n{vrf_hdr}"
        f"interface Loopback0\n ipv6 address fc00:0:{idx}::1/128\n"
        f"interface GigabitEthernet0/0/0/0\n ipv6 address {g0}/64\n"
        f"interface GigabitEthernet0/0/0/1\n ipv6 address {g1}/64\n"
        f"segment-routing\n srv6\n  encapsulation\n   source-address fc00:0:{idx}::1\n{fmt}"
        f"  locators\n   locator MAIN\n    micro-segment behavior unode psp-usd\n    prefix fc00:0:{idx}::/48\n"
        f"router isis CORE\n net 49.0001.0010.0000.000{idx}.00\n"
        " address-family ipv6 unicast\n  metric-style wide\n  segment-routing srv6\n   locator MAIN\n"
        f" interface GigabitEthernet0/0/0/0\n  point-to-point\n  address-family ipv4 unicast\n   metric 10\n{frr}"
        f" interface GigabitEthernet0/0/0/1\n  point-to-point\n  address-family ipv4 unicast\n   metric {g1_metric}\n"
        f"{bgp}"
    )


def test_experimental_srv6_locators_sid_table_and_tilfa() -> None:
    net = Network.from_configs(
        {
            "PE1": _srv6_router(
                "PE1",
                1,
                ("2001:db8:12::1", "2001:db8:14::1", 50),
                flags=(True, True, True),
            ),
            "P1": _srv6_router("P1", 2, ("2001:db8:12::2", "2001:db8:23::1", 10)),
            "PE2": _srv6_router(
                "PE2",
                3,
                ("2001:db8:23::2", "2001:db8:14::2", 50),
                flags=(True, False, False),
            ),
        }
    )
    locs = net.routing.srv6_locators("PE1").rows()
    assert (len(locs), locs[0]["locator"], locs[0]["is_usid"]) == (1, "MAIN", True)
    sids = net.routing.srv6_sid_table("PE2").rows()
    assert any(r["behavior"] == "uN" for r in sids)
    assert any(r["behavior"] == "uDT46" and r["vrf"] == "CUST_A" for r in sids)
    assert net.routing.srv6_te_policies("PE1").rows() == []
    backups = net.routing.srv6_ti_lfa_backups("PE1").rows()
    assert len(backups) >= 1
    assert all(r["verified_loop_free"] is True for r in backups)
