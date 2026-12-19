"""Heavy Enterprise Policy & multi-vendor device generators for scale benchmarks."""

from __future__ import annotations

import shutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pathlib

_MIXED_V4_OFFSETS: tuple[tuple[int, int, str], ...] = (
    (0, 24, "255.255.255.0"),
    (0, 26, "255.255.255.192"),
    (64, 26, "255.255.255.192"),
    (128, 28, "255.255.255.240"),
    (144, 28, "255.255.255.240"),
    (160, 28, "255.255.255.240"),
    (176, 30, "255.255.255.252"),
    (180, 30, "255.255.255.252"),
    (200, 32, "255.255.255.255"),
    (201, 32, "255.255.255.255"),
)


def p2p_octets(base: int, idx: int) -> tuple[int, int]:
    """Return ``(octet_b, octet_c)`` for a /30 point-to-point link."""
    return base + (idx // 64), (idx % 64) * 4


def branch_lan_prefix(branch_idx: int) -> str:
    """Return the LAN /24 prefix base for branch ``branch_idx``.

    Indices ``< 1500`` use ``172.24..172.29``; indices ``>= 1500`` skip over
    ``172.30..172.39`` (reserved for WAN edge LANs) to ``172.40+`` so large
    topologies (e.g. 5,000 devices) never collide on LAN subnets.
    """
    octet_b = (
        24 + (branch_idx // 250)
        if branch_idx < 1500
        else 40 + ((branch_idx - 1500) // 250)
    )
    return f"172.{octet_b}.{branch_idx % 250 + 1}"


def eos_routed_eth(eth: int, ip: str, *extra: str) -> tuple[str, ...]:
    """Build routed Arista EOS Ethernet interface stanza lines."""
    return (
        f"interface Ethernet{eth}",
        "  no switchport",
        f"  ip address {ip}",
        *extra,
        "  no shutdown",
    )


def reset_configs_dir(out_dir: pathlib.Path) -> pathlib.Path:
    """Recreate ``out_dir / 'configs'`` cleanly and return it."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir = out_dir / "configs"
    configs_dir.mkdir(parents=True)
    return configs_dir


def write_cfg(configs_dir: pathlib.Path, filename: str, lines: list[str]) -> int:
    """Write ``lines`` to ``configs_dir / filename`` and return the line count."""
    text = "\n".join((*lines, ""))
    (configs_dir / filename).write_text(text, encoding="utf-8")
    return text.count("\n")


def _mixed_v6_statics(tier: int, idx: int) -> tuple[str, ...]:
    return (
        f"2001:db8:{tier}00:{idx:x}::/64",
        f"2001:db8:{tier}01:{idx:x}::/56",
        f"2001:db8:{(tier * 0x1000 + 0x100) + (idx & 0x0FFF):x}::/48",
        f"2001:db8:{tier}00:{idx:x}::100/128",
    )


def _write_heavy_spines(configs_dir: pathlib.Path) -> int:
    total_lines = 0
    for spine_idx in range(1, 5):
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname heavy-spine-{spine_idx:02d}",
            "ip routing",
            "ip as-path access-list AS_PARTNERS permit _6510[0-9]_",
            "ip as-path access-list AS_BLOCK permit _65999_",
            "ip community-list standard COMM_GOLD permit 65000:100",
            "ip community-list standard COMM_SILVER permit 65000:200",
            *(
                f"ip prefix-list PL_ENT_{p_i:02d} seq 10 permit 10.{p_i}.0.0/16 le 24"
                for p_i in range(1, 21)
            ),
            "route-map RM_ENT_POLICY deny 10",
            "  match as-path AS_BLOCK",
        ]
        for seq_i in range(2, 16):
            seq = seq_i * 10
            lines.extend(
                (
                    f"route-map RM_ENT_POLICY permit {seq}",
                    f"  match ip address prefix-list PL_ENT_{seq_i:02d}",
                    f"  set local-preference {100 + seq}",
                    f"  set metric {seq}",
                ),
            )
        lines.extend(
            (
                "route-map RM_ENT_POLICY permit 160",
                "  match community COMM_GOLD",
                "  set local-preference 300",
                "route-map RM_ENT_POLICY permit 200",
                "route-map RM_ENT_POLICY_ALT deny 10",
                "  match as-path AS_BLOCK",
                "route-map RM_ENT_POLICY_ALT permit 20",
                "  match ip address prefix-list PL_ENT_02",
                "  set local-preference 250",
                "route-map RM_ENT_POLICY_ALT permit 200",
                "interface Loopback0",
                f"  ip address 10.255.0.{spine_idx}/32",
            ),
        )
        ospf_nets = [f"10.255.0.{spine_idx}/32"]
        eth_idx = 1
        for edge_i in range(1, 5):
            global_edge = (spine_idx - 1) * 4 + edge_i
            lines.extend(eos_routed_eth(eth_idx, f"10.200.{global_edge}.1/30"))
            ospf_nets.append(f"10.200.{global_edge}.0/30")
            eth_idx += 1
        prev_s = 4 if spine_idx == 1 else spine_idx - 1
        for offset, (sub, host) in enumerate(((spine_idx, 1), (prev_s, 2))):
            lines.extend(eos_routed_eth(eth_idx + offset, f"10.250.{sub}.{host}/30"))
        ospf_nets.extend((f"10.250.{spine_idx}.0/30", f"10.250.{prev_s}.0/30"))
        lines.extend(("router ospf 1", f"  router-id 10.255.0.{spine_idx}"))
        lines.extend(f"  network {net} area 0.0.0.0" for net in ospf_nets)
        lines.extend(("router bgp 65000", f"  router-id 10.255.0.{spine_idx}"))
        for edge_i in range(1, 5):
            global_edge = (spine_idx - 1) * 4 + edge_i
            lines.extend(
                (
                    f"  neighbor 10.200.{global_edge}.2 remote-as {65100 + global_edge}",
                    f"  neighbor 10.200.{global_edge}.2 route-map RM_ENT_POLICY out",
                ),
            )
        total_lines += write_cfg(configs_dir, f"heavy-spine-{spine_idx:02d}.cfg", lines)
    return total_lines


def _write_heavy_edges(configs_dir: pathlib.Path) -> int:
    total_lines = 0
    for edge_idx in range(1, 17):
        variant = (edge_idx - 1) % 8
        lines = [
            f"hostname heavy-edge-{edge_idx:02d}",
            "object-group network OG_DC",
            " 10.1.0.0 255.255.0.0",
            f" 10.{2 + variant}.0.0 255.255.0.0",
            "object-group network OG_BRANCH",
            f" 10.{10 + variant}.0.0 255.255.0.0",
            f" 10.{20 + variant}.0.0 255.255.0.0",
            "object-group network OG_CORP_ALL",
            " group-object OG_DC",
            " group-object OG_BRANCH",
            f"object-group network OG_ORPHAN_LEGACY_{variant}",
            f" 198.51.{100 + variant}.0 255.255.255.0",
            "object-group service OG_WEB",
            " tcp eq 443",
            " tcp eq 80",
            "ip access-list extended HEAVY_IN",
            " permit tcp object-group OG_CORP_ALL any eq 443",
            f" permit tcp 10.{240 + variant}.0.0 0.0.255.255 any eq 443",
            *(
                f" permit {'tcp' if (r_i + variant) % 2 == 0 else 'udp'} "
                f"172.{16 + ((r_i + variant * 31) // 250)}.{((r_i + variant * 31) % 250) + 1}.0 0.0.0.255 "
                f"any eq {10000 + ((r_i + variant * 17) % 2000)}"
                for r_i in range(1, 1997)
            ),
            " deny tcp 10.1.1.0 0.0.0.255 any eq 443",
            " deny ip any any",
            "interface Loopback0",
            f" ip address 10.254.0.{edge_idx} 255.255.255.255",
            "interface GigabitEthernet0/0",
            f" ip address 10.200.{edge_idx}.2 255.255.255.252",
            " ip access-group HEAVY_IN in",
            " no shutdown",
            "interface GigabitEthernet0/1",
            f" ip address 172.30.{edge_idx}.1 255.255.255.0",
            " no shutdown",
            "router ospf 1",
            f" router-id 10.254.0.{edge_idx}",
            f" network 10.200.{edge_idx}.0 0.0.0.3 area 0",
            f" network 172.30.{edge_idx}.0 0.0.0.255 area 0",
            f"router bgp {65100 + edge_idx}",
            f" bgp router-id 10.254.0.{edge_idx}",
            f" neighbor 10.200.{edge_idx}.1 remote-as 65000",
            f" network 172.30.{edge_idx}.0 mask 255.255.255.0",
        ]
        total_lines += write_cfg(configs_dir, f"heavy-edge-{edge_idx:02d}.cfg", lines)
    return total_lines


def generate_dc_leaves(
    configs_dir: pathlib.Path,
    n_leaves: int,
) -> tuple[int, int, int]:
    """Write Cisco NX-OS DC leaf configs (VRFs, eBGP, OSPF, IPv6, shadowed ACLs)."""
    total_lines = 0
    for leaf_idx in range(1, n_leaves + 1):
        octet_b, octet_c = p2p_octets(100, leaf_idx)
        lan_base = f"172.{16 + (leaf_idx // 250)}.{leaf_idx % 250 + 1}"
        rid = f"10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}"
        super_oct, sub_oct = 168 + (leaf_idx // 250), leaf_idx % 250 + 1
        lines = [
            "!Command: show running-config",
            f"hostname dc-leaf-{leaf_idx:04d}",
            "feature ospf",
            "feature bgp",
            "vrf context CORP",
            "vrf context DMZ",
            "ip access-list LEAF_IN",
            "  10 permit tcp 10.0.0.0/8 any eq 443",
            "  20 permit tcp 10.0.0.0/8 any eq 80",
            "  30 permit tcp 10.0.0.0/8 any eq 22",
            *(
                f"  {rule_i * 10} permit tcp 172.16.{rule_i}.0/24 any eq {8000 + rule_i}"
                for rule_i in range(4, 19)
            ),
            "  190 deny tcp 10.1.0.0/16 any eq 443",
            "  200 permit ip any any",
            "interface loopback0",
            f"  ip address {rid}/32",
            f"  ipv6 address 2001:db8:fe:{leaf_idx:x}::1/128",
            "  ip router ospf 1 area 0.0.0.0",
            "interface Ethernet1/1",
            "  no switchport",
            f"  ip address 10.{octet_b}.{octet_c}.2/30",
            f"  ipv6 address 2001:db8:{octet_b:x}:{octet_c:x}::2/64",
            "  ip router ospf 1 area 0.0.0.0",
            "  ip access-group LEAF_IN in",
            "  no shutdown",
            "interface Ethernet1/2",
            "  no switchport",
            f"  ip address {lan_base}.1/24",
            f"  ipv6 address 2001:db8:a:{leaf_idx:x}::1/64",
            "  ip router ospf 1 area 0.0.0.0",
            "  no shutdown",
            *(
                f"ip route 192.{super_oct}.{sub_oct}.{host}/{plen} {lan_base}.254"
                for host, plen, _ in _MIXED_V4_OFFSETS
            ),
            *(
                f"ipv6 route {v6} 2001:db8:a:{leaf_idx:x}::fe"
                for v6 in _mixed_v6_statics(1, leaf_idx)
            ),
            "router ospf 1",
            f"  router-id {rid}",
            f"router bgp {65100 + (leaf_idx % 400)}",
            f"  router-id {rid}",
            f"  neighbor 10.{octet_b}.{octet_c}.1",
            "    remote-as 65000",
            "    address-family ipv4 unicast",
            "  address-family ipv4 unicast",
            f"    network {lan_base}.0/24",
        ]
        total_lines += write_cfg(configs_dir, f"dc-leaf-{leaf_idx:04d}.cfg", lines)
    return total_lines, n_leaves * 20, n_leaves * 14


def generate_branches(
    configs_dir: pathlib.Path,
    n_branches: int,
) -> tuple[int, int, int]:
    """Write Cisco IOS branch configs (OSPF, eBGP, EIGRP, NAT, shadowed ACLs)."""
    total_lines = 0
    for branch_idx in range(1, n_branches + 1):
        octet_b, octet_c = p2p_octets(120, branch_idx)
        lan_base = branch_lan_prefix(branch_idx)
        rid = f"10.253.{branch_idx // 250}.{branch_idx % 250 + 1}"
        br_oct_b, br_oct_c = 80 + (branch_idx // 250), branch_idx % 250 + 1
        ospf_v6 = [" ipv6 ospf 1 area 0"] if branch_idx == n_branches else []
        lines = [
            f"hostname branch-{branch_idx:04d}",
            "ipv6 unicast-routing",
            "ip access-list extended BRANCH_EDGE_IN",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 443",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 80",
            " permit icmp any any",
            *(
                f" permit udp 10.{rule_i}.0.0 0.0.255.255 any eq {5000 + rule_i}"
                for rule_i in range(1, 20)
            ),
            " deny tcp 10.10.0.0 0.0.255.255 any eq 443",
            " deny ip any any",
            "interface Loopback0",
            f" ip address {rid} 255.255.255.255",
            f" ipv6 address 2001:db8:fd:{branch_idx:x}::1/128",
            "interface GigabitEthernet0/0",
            f" ip address 10.{octet_b}.{octet_c}.2 255.255.255.252",
            f" ipv6 address 2001:db8:{octet_b:x}:{octet_c:x}::2/64",
            *ospf_v6,
            " ip access-group BRANCH_EDGE_IN in",
            " ip nat outside",
            " no shutdown",
            "interface GigabitEthernet0/1",
            f" ip address {lan_base}.1 255.255.255.0",
            f" ipv6 address 2001:db8:b:{branch_idx:x}::1/64",
            *ospf_v6,
            " ip nat inside",
            " no shutdown",
            f"ip nat inside source static {lan_base}.10 198.51.{100 + (branch_idx // 250)}.{branch_idx % 250 + 1}",
            f"ip route 100.{64 + (branch_idx // 250)}.{branch_idx % 250 + 1}.0 255.255.255.0 Null0",
            *(
                ["ipv6 router ospf 1", f" router-id {rid}"]
                if branch_idx == n_branches
                else []
            ),
            *(
                f"ip route 100.{br_oct_b}.{br_oct_c}.{host} {mask} {lan_base}.254"
                for host, _, mask in _MIXED_V4_OFFSETS
            ),
            *(
                f"ipv6 route {v6} 2001:db8:b:{branch_idx:x}::fe"
                for v6 in _mixed_v6_statics(2, branch_idx)
            ),
            "router ospf 1",
            f" router-id {rid}",
            f" network 10.{octet_b}.{octet_c}.0 0.0.0.3 area 0",
            f" network {lan_base}.0 0.0.0.255 area 0",
            "router eigrp 100",
            f" network {lan_base}.0 0.0.0.255",
            f"router bgp {65500 + (branch_idx % 400)}",
            f" bgp router-id {rid}",
            f" neighbor 10.{octet_b}.{octet_c}.1 remote-as 65000",
            f" network {lan_base}.0 mask 255.255.255.0",
        ]
        total_lines += write_cfg(configs_dir, f"branch-{branch_idx:04d}.cfg", lines)
    return total_lines, n_branches * 24, n_branches * 14


def generate_wan_edges(
    configs_dir: pathlib.Path,
    n_edges: int,
) -> tuple[int, int, int]:
    """Write Juniper Junos set-format WAN edge configs."""
    total_lines = 0
    for edge_idx in range(1, n_edges + 1):
        octet_b, octet_c = p2p_octets(160, edge_idx)
        lan_base = f"172.{30 + (edge_idx // 250)}.{edge_idx % 250 + 1}"
        rid = f"10.252.{edge_idx // 250}.{edge_idx % 250 + 1}"
        ed_oct_b, ed_oct_c = 100 + (edge_idx // 250), edge_idx % 250 + 1
        lines = [
            f"set system host-name edge-{edge_idx:04d}",
            f"set interfaces lo0 unit 0 family inet address {rid}/32",
            f"set interfaces lo0 unit 0 family inet6 address 2001:db8:fc:{edge_idx:x}::1/128",
            f"set interfaces ge-0/0/0 unit 0 family inet address 10.{octet_b}.{octet_c}.2/30",
            f"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:{octet_b:x}:{octet_c:x}::2/64",
            "set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_FILTER",
            f"set interfaces ge-0/0/1 unit 0 family inet address {lan_base}.1/24",
            f"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:e:{edge_idx:x}::1/64",
            f"set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:{octet_b:x}:{octet_c:x}::1",
            f"set routing-options router-id {rid}",
            f"set routing-options autonomous-system {65900 + (edge_idx % 400)}",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
            "set protocols ospf area 0.0.0.0 interface ge-0/0/1.0",
            "set protocols bgp group EBGP type external",
            f"set protocols bgp group EBGP neighbor 10.{octet_b}.{octet_c}.1 peer-as 65000",
            "set firewall family inet filter EDGE_FILTER term allow-https from protocol tcp",
            "set firewall family inet filter EDGE_FILTER term allow-https from destination-port 443",
            "set firewall family inet filter EDGE_FILTER term allow-https then accept",
            "set firewall family inet filter EDGE_FILTER term allow-icmp from protocol icmp",
            "set firewall family inet filter EDGE_FILTER term allow-icmp then accept",
            "set firewall family inet filter EDGE_FILTER term shadow-https from source-address 10.0.0.0/8",
            "set firewall family inet filter EDGE_FILTER term shadow-https from protocol tcp",
            "set firewall family inet filter EDGE_FILTER term shadow-https from destination-port 443",
            "set firewall family inet filter EDGE_FILTER term shadow-https then discard",
            "set firewall family inet filter EDGE_FILTER term default-allow then accept",
            *(
                f"set routing-options static route 100.{ed_oct_b}.{ed_oct_c}.{host}/{plen} next-hop {lan_base}.254"
                for host, plen, _ in _MIXED_V4_OFFSETS
            ),
            *(
                f"set routing-options rib inet6.0 static route {v6} next-hop 2001:db8:e:{edge_idx:x}::fe"
                for v6 in _mixed_v6_statics(3, edge_idx)
            ),
        ]
        total_lines += write_cfg(configs_dir, f"edge-{edge_idx:04d}.cfg", lines)
    return total_lines, n_edges * 4, n_edges * 14


def generate_heavy_policy_snapshot(out_dir: pathlib.Path) -> dict[str, object]:
    """Generate a 20-device Heavy Enterprise Policy snapshot (32k ACL lines + deep BGP route-maps)."""
    configs_dir = reset_configs_dir(out_dir)
    total_lines = _write_heavy_spines(configs_dir) + _write_heavy_edges(configs_dir)
    return {
        "devices": 20,
        "total_lines": total_lines,
        "acl_lines_per_edge": 2000,
        "total_acl_lines": 16 * 2000,
        "route_map_clauses_per_spine": 17,
    }
