"""Heavy Enterprise Policy snapshot generator for ``scripts/bench_diverse_scale.py``."""

from __future__ import annotations

import shutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pathlib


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
        ]
        lines.extend(
            f"ip prefix-list PL_ENT_{p_i:02d} seq 10 permit 10.{p_i}.0.0/16 le 24"
            for p_i in range(1, 21)
        )
        lines.extend(["route-map RM_ENT_POLICY deny 10", "  match as-path AS_BLOCK"])
        for seq_i in range(2, 16):
            seq = seq_i * 10
            lines.extend(
                [
                    f"route-map RM_ENT_POLICY permit {seq}",
                    f"  match ip address prefix-list PL_ENT_{seq_i:02d}",
                    f"  set local-preference {100 + seq}",
                    f"  set metric {seq}",
                ],
            )
        lines.extend(
            [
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
            ],
        )
        ospf_nets = [f"10.255.0.{spine_idx}/32"]
        eth_idx = 1
        for edge_i in range(1, 5):
            global_edge = (spine_idx - 1) * 4 + edge_i
            lines.extend(
                [
                    f"interface Ethernet{eth_idx}",
                    "  no switchport",
                    f"  ip address 10.200.{global_edge}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.200.{global_edge}.0/30")
            eth_idx += 1
        prev_s = 4 if spine_idx == 1 else spine_idx - 1
        lines.extend(
            [
                f"interface Ethernet{eth_idx}",
                "  no switchport",
                f"  ip address 10.250.{spine_idx}.1/30",
                "  no shutdown",
                f"interface Ethernet{eth_idx + 1}",
                "  no switchport",
                f"  ip address 10.250.{prev_s}.2/30",
                "  no shutdown",
            ],
        )
        ospf_nets.extend([f"10.250.{spine_idx}.0/30", f"10.250.{prev_s}.0/30"])
        lines.extend(["router ospf 1", f"  router-id 10.255.0.{spine_idx}"])
        lines.extend(f"  network {net} area 0.0.0.0" for net in ospf_nets)
        lines.extend(["router bgp 65000", f"  router-id 10.255.0.{spine_idx}"])
        for edge_i in range(1, 5):
            global_edge = (spine_idx - 1) * 4 + edge_i
            lines.extend(
                [
                    f"  neighbor 10.200.{global_edge}.2 remote-as {65100 + global_edge}",
                    f"  neighbor 10.200.{global_edge}.2 route-map RM_ENT_POLICY out",
                ],
            )
        text = "\n".join((*lines, ""))
        (configs_dir / f"heavy-spine-{spine_idx:02d}.cfg").write_text(
            text,
            encoding="utf-8",
        )
        total_lines += text.count("\n")
    return total_lines


def _write_heavy_edges(configs_dir: pathlib.Path) -> int:
    total_lines = 0
    for edge_idx in range(1, 17):
        # 8 distinct ACL/object-group variants across 16 edges (50% unique entropy)
        # so BDD compilation cannot collapse all edges into a single cached template.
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
        ]
        lines.extend(
            f" permit {'tcp' if (r_i + variant) % 2 == 0 else 'udp'} "
            f"172.{16 + ((r_i + variant * 31) // 250)}.{((r_i + variant * 31) % 250) + 1}.0 0.0.0.255 "
            f"any eq {10000 + ((r_i + variant * 17) % 2000)}"
            for r_i in range(1, 1997)
        )
        lines.extend(
            [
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
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"heavy-edge-{edge_idx:02d}.cfg").write_text(
            text,
            encoding="utf-8",
        )
        total_lines += text.count("\n")
    return total_lines


def _leaf_p2p(leaf_idx: int) -> tuple[int, int]:
    return 100 + (leaf_idx // 64), (leaf_idx % 64) * 4


def generate_dc_leaves(
    configs_dir: pathlib.Path,
    n_leaves: int,
) -> tuple[int, int, int]:
    """Write Cisco NX-OS DC leaf configs (VRFs, eBGP, OSPF, IPv6, shadowed ACLs)."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for leaf_idx in range(1, n_leaves + 1):
        octet_b, octet_c = _leaf_p2p(leaf_idx)
        lan_base = f"172.{16 + (leaf_idx // 250)}.{leaf_idx % 250 + 1}"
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
        ]
        lines.extend(
            f"  {rule_i * 10} permit tcp 172.16.{rule_i}.0/24 any eq {8000 + rule_i}"
            for rule_i in range(4, 19)
        )
        lines.extend(
            [
                "  190 deny tcp 10.1.0.0/16 any eq 443",
                "  200 permit ip any any",
                "interface loopback0",
                f"  ip address 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}/32",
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
            ],
        )
        total_acls += 20
        # Mixed IPv4 static prefix lengths (/24, /26, /28, /30, /32) with
        # overlapping supernet -> subnet chains to stress LPM trie depth & DEC intervals.
        super_oct = 168 + (leaf_idx // 250)
        sub_oct = leaf_idx % 250 + 1
        v4_statics = [
            f"192.{super_oct}.{sub_oct}.0/24",
            f"192.{super_oct}.{sub_oct}.0/26",
            f"192.{super_oct}.{sub_oct}.64/26",
            f"192.{super_oct}.{sub_oct}.128/28",
            f"192.{super_oct}.{sub_oct}.144/28",
            f"192.{super_oct}.{sub_oct}.160/28",
            f"192.{super_oct}.{sub_oct}.176/30",
            f"192.{super_oct}.{sub_oct}.180/30",
            f"192.{super_oct}.{sub_oct}.200/32",
            f"192.{super_oct}.{sub_oct}.201/32",
        ]
        for pfx_str in v4_statics:
            lines.append(f"ip route {pfx_str} {lan_base}.254")
            total_routes += 1
        # Mixed IPv6 static prefix lengths (/48, /56, /64, /128) with supernet -> subnet overlap.
        v6_statics = [
            f"2001:db8:100:{leaf_idx:x}::/64",
            f"2001:db8:101:{leaf_idx:x}::/56",
            f"2001:db8:{0x1100 + (leaf_idx & 0x0FFF):x}::/48",
            f"2001:db8:100:{leaf_idx:x}::100/128",
        ]
        for v6_pfx in v6_statics:
            lines.append(f"ipv6 route {v6_pfx} 2001:db8:a:{leaf_idx:x}::fe")
            total_routes += 1
        lines.extend(
            [
                "router ospf 1",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"router bgp {65100 + (leaf_idx % 400)}",
                f"  router-id 10.254.{leaf_idx // 250}.{leaf_idx % 250 + 1}",
                f"  neighbor 10.{octet_b}.{octet_c}.1",
                "    remote-as 65000",
                "    address-family ipv4 unicast",
                "  address-family ipv4 unicast",
                f"    network {lan_base}.0/24",
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"dc-leaf-{leaf_idx:04d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def _branch_p2p(branch_idx: int) -> tuple[int, int]:
    return 120 + (branch_idx // 64), (branch_idx % 64) * 4


def _edge_p2p(edge_idx: int) -> tuple[int, int]:
    return 160 + (edge_idx // 64), (edge_idx % 64) * 4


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


def generate_branches(
    configs_dir: pathlib.Path,
    n_branches: int,
) -> tuple[int, int, int]:
    """Write Cisco IOS branch configs (OSPF, eBGP, EIGRP, NAT, shadowed ACLs)."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for branch_idx in range(1, n_branches + 1):
        octet_b, octet_c = _branch_p2p(branch_idx)
        lan_base = branch_lan_prefix(branch_idx)
        lines = [
            f"hostname branch-{branch_idx:04d}",
            "ipv6 unicast-routing",
            "ip access-list extended BRANCH_EDGE_IN",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 443",
            " permit tcp 10.0.0.0 0.255.255.255 any eq 80",
            " permit icmp any any",
        ]
        lines.extend(
            f" permit udp 10.{rule_i}.0.0 0.0.255.255 any eq {5000 + rule_i}"
            for rule_i in range(1, 20)
        )
        lines.extend(
            [
                " deny tcp 10.10.0.0 0.0.255.255 any eq 443",
                " deny ip any any",
                "interface Loopback0",
                f" ip address 10.253.{branch_idx // 250}.{branch_idx % 250 + 1} 255.255.255.255",
                f" ipv6 address 2001:db8:fd:{branch_idx:x}::1/128",
                "interface GigabitEthernet0/0",
                f" ip address 10.{octet_b}.{octet_c}.2 255.255.255.252",
                f" ipv6 address 2001:db8:{octet_b:x}:{octet_c:x}::2/64",
                *([" ipv6 ospf 1 area 0"] if branch_idx == n_branches else []),
                " ip access-group BRANCH_EDGE_IN in",
                " ip nat outside",
                " no shutdown",
                "interface GigabitEthernet0/1",
                f" ip address {lan_base}.1 255.255.255.0",
                f" ipv6 address 2001:db8:b:{branch_idx:x}::1/64",
                *([" ipv6 ospf 1 area 0"] if branch_idx == n_branches else []),
                " ip nat inside",
                " no shutdown",
                f"ip nat inside source static {lan_base}.10 198.51.{100 + (branch_idx // 250)}.{branch_idx % 250 + 1}",
                f"ip route 100.{64 + (branch_idx // 250)}.{branch_idx % 250 + 1}.0 255.255.255.0 Null0",
            ],
        )
        if branch_idx == n_branches:
            lines.extend(
                [
                    "ipv6 router ospf 1",
                    f" router-id 10.253.{branch_idx // 250}.{branch_idx % 250 + 1}",
                ],
            )
        total_acls += 24
        # Mixed IPv4 static prefix lengths (/24, /26, /28, /30, /32) with supernet -> subnet overlap.
        br_oct_b = 80 + (branch_idx // 250)
        br_oct_c = branch_idx % 250 + 1
        br_v4_statics = [
            (f"100.{br_oct_b}.{br_oct_c}.0", "255.255.255.0"),
            (f"100.{br_oct_b}.{br_oct_c}.0", "255.255.255.192"),
            (f"100.{br_oct_b}.{br_oct_c}.64", "255.255.255.192"),
            (f"100.{br_oct_b}.{br_oct_c}.128", "255.255.255.240"),
            (f"100.{br_oct_b}.{br_oct_c}.144", "255.255.255.240"),
            (f"100.{br_oct_b}.{br_oct_c}.160", "255.255.255.240"),
            (f"100.{br_oct_b}.{br_oct_c}.176", "255.255.255.252"),
            (f"100.{br_oct_b}.{br_oct_c}.180", "255.255.255.252"),
            (f"100.{br_oct_b}.{br_oct_c}.200", "255.255.255.255"),
            (f"100.{br_oct_b}.{br_oct_c}.201", "255.255.255.255"),
        ]
        for net, mask in br_v4_statics:
            lines.append(f"ip route {net} {mask} {lan_base}.254")
            total_routes += 1
        br_v6_statics = [
            f"2001:db8:200:{branch_idx:x}::/64",
            f"2001:db8:201:{branch_idx:x}::/56",
            f"2001:db8:{0x2100 + (branch_idx & 0x0FFF):x}::/48",
            f"2001:db8:200:{branch_idx:x}::100/128",
        ]
        for v6_pfx in br_v6_statics:
            lines.append(f"ipv6 route {v6_pfx} 2001:db8:b:{branch_idx:x}::fe")
            total_routes += 1
        lines.extend(
            [
                "router ospf 1",
                f" router-id 10.253.{branch_idx // 250}.{branch_idx % 250 + 1}",
                f" network 10.{octet_b}.{octet_c}.0 0.0.0.3 area 0",
                f" network {lan_base}.0 0.0.0.255 area 0",
                "router eigrp 100",
                f" network {lan_base}.0 0.0.0.255",
                f"router bgp {65500 + (branch_idx % 400)}",
                f" bgp router-id 10.253.{branch_idx // 250}.{branch_idx % 250 + 1}",
                f" neighbor 10.{octet_b}.{octet_c}.1 remote-as 65000",
                f" network {lan_base}.0 mask 255.255.255.0",
            ],
        )
        text = "\n".join((*lines, ""))
        (configs_dir / f"branch-{branch_idx:04d}.cfg").write_text(
            text,
            encoding="utf-8",
        )
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def generate_wan_edges(
    configs_dir: pathlib.Path,
    n_edges: int,
) -> tuple[int, int, int]:
    """Write Juniper Junos set-format WAN edge configs."""
    total_lines = 0
    total_acls = 0
    total_routes = 0
    for edge_idx in range(1, n_edges + 1):
        octet_b, octet_c = _edge_p2p(edge_idx)
        lan_base = f"172.{30 + (edge_idx // 250)}.{edge_idx % 250 + 1}"
        lines = [
            f"set system host-name edge-{edge_idx:04d}",
            f"set interfaces lo0 unit 0 family inet address 10.252.{edge_idx // 250}.{edge_idx % 250 + 1}/32",
            f"set interfaces lo0 unit 0 family inet6 address 2001:db8:fc:{edge_idx:x}::1/128",
            f"set interfaces ge-0/0/0 unit 0 family inet address 10.{octet_b}.{octet_c}.2/30",
            f"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8:{octet_b:x}:{octet_c:x}::2/64",
            "set interfaces ge-0/0/0 unit 0 family inet filter input EDGE_FILTER",
            f"set interfaces ge-0/0/1 unit 0 family inet address {lan_base}.1/24",
            f"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:e:{edge_idx:x}::1/64",
            f"set routing-options rib inet6.0 static route ::/0 next-hop 2001:db8:{octet_b:x}:{octet_c:x}::1",
            f"set routing-options router-id 10.252.{edge_idx // 250}.{edge_idx % 250 + 1}",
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
        ]
        total_acls += 4
        ed_oct_b = 100 + (edge_idx // 250)
        ed_oct_c = edge_idx % 250 + 1
        ed_v4_statics = [
            f"100.{ed_oct_b}.{ed_oct_c}.0/24",
            f"100.{ed_oct_b}.{ed_oct_c}.0/26",
            f"100.{ed_oct_b}.{ed_oct_c}.64/26",
            f"100.{ed_oct_b}.{ed_oct_c}.128/28",
            f"100.{ed_oct_b}.{ed_oct_c}.144/28",
            f"100.{ed_oct_b}.{ed_oct_c}.160/28",
            f"100.{ed_oct_b}.{ed_oct_c}.176/30",
            f"100.{ed_oct_b}.{ed_oct_c}.180/30",
            f"100.{ed_oct_b}.{ed_oct_c}.200/32",
            f"100.{ed_oct_b}.{ed_oct_c}.201/32",
        ]
        for pfx_str in ed_v4_statics:
            lines.append(
                f"set routing-options static route {pfx_str} next-hop {lan_base}.254",
            )
            total_routes += 1
        ed_v6_statics = [
            f"2001:db8:300:{edge_idx:x}::/64",
            f"2001:db8:301:{edge_idx:x}::/56",
            f"2001:db8:{0x3100 + (edge_idx & 0x0FFF):x}::/48",
            f"2001:db8:300:{edge_idx:x}::100/128",
        ]
        for v6_pfx in ed_v6_statics:
            lines.append(
                f"set routing-options rib inet6.0 static route {v6_pfx} "
                f"next-hop 2001:db8:e:{edge_idx:x}::fe",
            )
            total_routes += 1
        text = "\n".join((*lines, ""))
        (configs_dir / f"edge-{edge_idx:04d}.cfg").write_text(text, encoding="utf-8")
        total_lines += text.count("\n")
    return total_lines, total_acls, total_routes


def generate_heavy_policy_snapshot(out_dir: pathlib.Path) -> dict[str, object]:
    """Generate a 20-device Heavy Enterprise Policy snapshot (32k ACL lines + deep BGP route-maps)."""
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir = out_dir / "configs"
    configs_dir.mkdir(parents=True)
    total_lines = _write_heavy_spines(configs_dir) + _write_heavy_edges(configs_dir)
    return {
        "devices": 20,
        "total_lines": total_lines,
        "acl_lines_per_edge": 2000,
        "total_acl_lines": 16 * 2000,
        "route_map_clauses_per_spine": 17,
    }
