"""Large-scale network archetype snapshot generators for benchmarking.

Generates two realistic multi-vendor topologies complementing the Hyperscaler
Clos scaling curve in ``scripts/bench_diverse_scale.py``:

- **Enterprise (`generate_enterprise_snapshot`)**: Mixed OSPF + eBGP core hubs,
  hundreds of FortiOS stateful zone firewalls with address/service object-groups,
  and hundreds of IOS-XE branches with 400-line extended ACLs (`>100k` deployed
  ACL/firewall policy lines across 500 devices).
- **Service Provider (`generate_sp_snapshot`)**: IS-IS L2 underlay, iBGP Route
  Reflectors, IOS-XR P core routers, and multi-VRF Arista EOS EVPN Type-5 PEs
  (`640` VRFs + complex multi-clause BGP route-maps across 200 devices).
"""

from __future__ import annotations

import json
import shutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pathlib


def _write_ent_cores(
    configs_dir: pathlib.Path,
    n_cores: int,
    n_fws: int,
    n_branches: int,
) -> int:
    total_lines = 0
    for core_idx in range(1, n_cores + 1):
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname ent-core-{core_idx:02d}",
            "ip routing",
            "ip prefix-list PL_ENT_CORP seq 10 permit 10.0.0.0/8 le 24",
            "ip prefix-list PL_ENT_CORP seq 20 permit 172.16.0.0/12 le 24",
            "ip prefix-list PL_ENT_DENY seq 10 permit 192.0.2.0/24",
            "route-map RM_ENT_CORE deny 10",
            "  match ip address prefix-list PL_ENT_DENY",
            "route-map RM_ENT_CORE permit 20",
            "  match ip address prefix-list PL_ENT_CORP",
            "  set local-preference 200",
            "  set community 65000:100",
            "route-map RM_ENT_CORE permit 30",
            "  set local-preference 150",
            "route-map RM_ENT_CORE_ALT deny 10",
            "  match ip address prefix-list PL_ENT_DENY",
            "route-map RM_ENT_CORE_ALT permit 20",
            "  match ip address prefix-list PL_ENT_CORP",
            "  set local-preference 180",
            "  set community 65000:200",
            "route-map RM_ENT_CORE_ALT permit 30",
            "interface Loopback0",
            f"  ip address 10.255.0.{core_idx}/32",
        ]
        bgp_nbrs: list[tuple[str, int]] = []
        ospf_nets: list[str] = [f"10.255.0.{core_idx}/32"]
        eth = 1

        for fw_idx in range(core_idx, n_fws + 1, n_cores):
            oct_b = 100 + (fw_idx // 64)
            oct_c = (fw_idx % 64) * 4
            lines.extend(
                [
                    f"interface Ethernet{eth}",
                    "  no switchport",
                    f"  ip address 10.{oct_b}.{oct_c}.1/30",
                    "  no shutdown",
                ],
            )
            bgp_nbrs.append((f"10.{oct_b}.{oct_c}.2", 65200 + (fw_idx % 300)))
            eth += 1

        for br_idx in range(core_idx, n_branches + 1, n_cores):
            oct_b = 140 + (br_idx // 64)
            oct_c = (br_idx % 64) * 4
            lines.extend(
                [
                    f"interface Ethernet{eth}",
                    "  no switchport",
                    f"  ip address 10.{oct_b}.{oct_c}.1/30",
                    "  no shutdown",
                ],
            )
            ospf_nets.append(f"10.{oct_b}.{oct_c}.0/30")
            bgp_nbrs.append((f"10.{oct_b}.{oct_c}.2", 65600 + (br_idx % 300)))
            eth += 1

        prev_core = n_cores if core_idx == 1 else core_idx - 1
        lines.extend(
            [
                f"interface Ethernet{eth}",
                "  no switchport",
                f"  ip address 10.250.{core_idx}.1/30",
                "  no shutdown",
                f"interface Ethernet{eth + 1}",
                "  no switchport",
                f"  ip address 10.250.{prev_core}.2/30",
                "  no shutdown",
            ],
        )
        ospf_nets.extend([f"10.250.{core_idx}.0/30", f"10.250.{prev_core}.0/30"])
        lines.extend(["router ospf 1", f"  router-id 10.255.0.{core_idx}"])
        lines.extend(f"  network {net} area 0.0.0.0" for net in ospf_nets)
        lines.extend(
            [
                f"router bgp {65000 + core_idx}",
                f"  router-id 10.255.0.{core_idx}",
                f"  network 10.255.0.{core_idx}/32",
                f"  neighbor 10.250.{core_idx}.2 remote-as {65000 + (core_idx % n_cores) + 1}",
                f"  neighbor 10.250.{prev_core}.1 remote-as {65000 + prev_core}",
            ],
        )
        for peer_ip, peer_as in bgp_nbrs:
            lines.extend(
                [
                    f"  neighbor {peer_ip} remote-as {peer_as}",
                    f"  neighbor {peer_ip} route-map RM_ENT_CORE out",
                ],
            )
        lines.append("end")
        total_lines += len(lines)
        (configs_dir / f"ent-core-{core_idx:02d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines


def _write_ent_firewalls(
    configs_dir: pathlib.Path,
    n_cores: int,
    n_fws: int,
    rules_per_fw: int,
) -> tuple[int, int]:
    total_lines = 0
    total_rules = 0
    for fw_idx in range(1, n_fws + 1):
        core_idx = ((fw_idx - 1) % n_cores) + 1
        oct_b = 100 + (fw_idx // 64)
        oct_c = (fw_idx % 64) * 4
        lan_b = 16 + (fw_idx // 250)
        lan_c = (fw_idx % 250) + 1
        local_as = 65200 + (fw_idx % 300)
        is_custom_site = (fw_idx % 10) < 3
        lines = [
            "#config-version=FGT60F-7.2.5",
            "config system global",
            f'    set hostname "ent-fw-{fw_idx:03d}"',
            "end",
            "config system interface",
            '    edit "port1"',
            f"        set ip 10.{oct_b}.{oct_c}.2 255.255.255.252",
            "    next",
            '    edit "port2"',
            f"        set ip 172.{lan_b}.{lan_c}.1 255.255.255.0",
            "    next",
            "end",
            "config system zone",
            '    edit "WAN_ZONE"',
            '        set interface "port1"',
            "    next",
            '    edit "LAN_ZONE"',
            '        set interface "port2"',
            "    next",
            "end",
            "config firewall address",
            '    edit "NET_CORP"',
            "        set subnet 10.0.0.0 255.0.0.0",
            "    next",
            '    edit "NET_BRANCHES"',
            "        set subnet 172.16.0.0 255.240.0.0",
            "    next",
            '    edit "NET_SITE_LAN"',
            f"        set subnet 172.{lan_b}.{lan_c}.0 255.255.255.0",
            "    next",
            "end",
            "config firewall addrgrp",
            '    edit "GRP_TRUSTED"',
            '        set member "NET_CORP" "NET_BRANCHES"',
            "    next",
            "end",
            "config firewall vip",
            f'    edit "VIP_APP_{fw_idx:03d}"',
            f"        set extip 203.0.{113 + (fw_idx // 250)}.{lan_c}",
            f'        set mappedip "172.{lan_b}.{lan_c}.10"',
            '        set extintf "port1"',
            "        set portforward enable",
            "        set protocol tcp",
            "        set extport 443",
            f"        set mappedport {8443 + (fw_idx % 10) if is_custom_site else 8443}",
            "    next",
            "end",
            "config firewall policy",
        ]
        for r_idx in range(1, rules_per_fw + 1):
            src_addr = "GRP_TRUSTED" if r_idx % 2 == 0 else "NET_CORP"
            dst_addr = "NET_SITE_LAN" if r_idx == rules_per_fw else "NET_BRANCHES"
            # 30% of firewalls carry unique per-site action/service cadence (partial sharing).
            if is_custom_site:
                action = "accept" if (r_idx + fw_idx) % 4 != 0 else "deny"
                svc = "HTTP" if (r_idx + fw_idx) % 3 == 0 else "HTTPS"
            else:
                action = "accept" if r_idx % 5 != 0 else "deny"
                svc = "HTTPS"
            lines.extend(
                [
                    f"    edit {r_idx}",
                    '        set srcintf "WAN_ZONE"',
                    '        set dstintf "LAN_ZONE"',
                    f'        set srcaddr "{src_addr}"',
                    f'        set dstaddr "{dst_addr}"',
                    f"        set action {action}",
                    f'        set service "{svc}"',
                    "    next",
                ],
            )
            total_rules += 1
        lines.extend(
            [
                "end",
                "config router bgp",
                f"    set as {local_as}",
                f"    set router-id 172.{lan_b}.{lan_c}.1",
                "    config neighbor",
                f'        edit "10.{oct_b}.{oct_c}.1"',
                f"            set remote-as {65000 + core_idx}",
                "        next",
                "    end",
                "    config network",
                "        edit 1",
                f"            set prefix 172.{lan_b}.{lan_c}.0 255.255.255.0",
                "        next",
                "    end",
                "end",
            ],
        )
        total_lines += len(lines)
        (configs_dir / f"ent-fw-{fw_idx:03d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines, total_rules


def _write_ent_branches(
    configs_dir: pathlib.Path,
    n_cores: int,
    n_branches: int,
    acl_lines_per_branch: int,
) -> tuple[int, int]:
    total_lines = 0
    total_acl_lines = 0
    for br_idx in range(1, n_branches + 1):
        core_idx = ((br_idx - 1) % n_cores) + 1
        oct_b = 140 + (br_idx // 64)
        oct_c = (br_idx % 64) * 4
        lan_b = 24 + (br_idx // 250)
        lan_c = (br_idx % 250) + 1
        local_as = 65600 + (br_idx % 300)
        # 30% of branches get unique per-site ACLs (partial-sharing stress tier); 70% share 8 templates.
        is_custom_branch = (br_idx % 10) < 3
        tpl = br_idx if is_custom_branch else (br_idx % 8)
        lines = [
            f"hostname ent-br-{br_idx:03d}",
            "ipv6 unicast-routing",
            "ip access-list extended ACL_BRANCH_IN",
        ]
        for rule_i in range(acl_lines_per_branch - 4):
            port = 1000 + ((rule_i + (br_idx if is_custom_branch else 0)) % 500)
            src_oct = 1 + ((rule_i + tpl) % 200)
            action = "permit" if rule_i % 7 != 0 else "deny"
            lines.append(
                f" {action} tcp 10.{src_oct}.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq {port}",
            )
        lines.extend(
            [
                " permit tcp 10.0.0.0 0.255.255.255 172.16.0.0 0.15.255.255 eq 443",
                " permit tcp 10.1.0.0 0.0.255.255 172.16.0.0 0.15.255.255 eq 443",
                " permit ip 10.0.0.0 0.255.255.255 any",
                " deny ip any any",
            ],
        )
        total_acl_lines += acl_lines_per_branch
        lines.extend(
            [
                "interface Loopback0",
                f" ip address 10.253.{br_idx // 250}.{br_idx % 250 + 1} 255.255.255.255",
                f" ipv6 address 2001:db8:ed:{br_idx:x}::1/128",
                "interface GigabitEthernet0/0",
                f" ip address 10.{oct_b}.{oct_c}.2 255.255.255.252",
                " ip access-group ACL_BRANCH_IN in",
                " ip nat outside",
                " no shutdown",
                "interface GigabitEthernet0/1",
                f" ip address 172.{lan_b}.{lan_c}.1 255.255.255.0",
                f" ipv6 address 2001:db8:ee:{br_idx:x}::1/64",
                f" standby 1 ip 172.{lan_b}.{lan_c}.254",
                " standby 1 priority 110",
                " ip nat inside",
                " no shutdown",
                f"ip nat outside source static tcp 172.{lan_b}.{lan_c}.10 8080 198.51.{120 + (br_idx // 250)}.{lan_c} 80",
                f"ip route 100.{90 + (br_idx // 250)}.{lan_c}.0 255.255.255.0 172.{lan_b}.{lan_c}.254",
                f"ip route 100.{90 + (br_idx // 250)}.{lan_c}.0 255.255.255.192 172.{lan_b}.{lan_c}.254",
                f"ip route 100.{90 + (br_idx // 250)}.{lan_c}.128 255.255.255.240 172.{lan_b}.{lan_c}.254",
                f"ip route 100.{90 + (br_idx // 250)}.{lan_c}.200 255.255.255.255 172.{lan_b}.{lan_c}.254",
                f"ipv6 route 2001:db8:{0x4000 + br_idx:x}::/48 2001:db8:ee:{br_idx:x}::fe",
                f"ipv6 route 2001:db8:ef:{br_idx:x}::/64 2001:db8:ee:{br_idx:x}::fe",
                "router ospf 1",
                f" router-id 10.253.{br_idx // 250}.{br_idx % 250 + 1}",
                f" network 10.{oct_b}.{oct_c}.0 0.0.0.3 area 0",
                f" network 172.{lan_b}.{lan_c}.0 0.0.0.255 area 0",
                f" router bgp {local_as}",
                f" bgp router-id 10.253.{br_idx // 250}.{br_idx % 250 + 1}",
                f" network 172.{lan_b}.{lan_c}.0 mask 255.255.255.0",
                f" neighbor 10.{oct_b}.{oct_c}.1 remote-as {65000 + core_idx}",
                "end",
            ],
        )
        total_lines += len(lines)
        (configs_dir / f"ent-br-{br_idx:03d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines, total_acl_lines


def generate_enterprise_snapshot(
    out_dir: pathlib.Path,
    *,
    devices: int = 500,
) -> dict[str, object]:
    """Generate a 500-device Enterprise WAN + Firewall + Heavy ACL snapshot."""
    configs_dir = out_dir / "configs"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir.mkdir(parents=True)

    n_cores = 8
    rem = max(2, devices - n_cores)
    n_fws = rem // 2
    n_branches = rem - n_fws

    core_lines = _write_ent_cores(configs_dir, n_cores, n_fws, n_branches)
    fw_lines, fw_rules = _write_ent_firewalls(
        configs_dir,
        n_cores,
        n_fws,
        rules_per_fw=40,
    )
    br_lines, br_acls = _write_ent_branches(
        configs_dir,
        n_cores,
        n_branches,
        acl_lines_per_branch=400,
    )

    last_br_b = 24 + (n_branches // 250)
    last_br_c = (n_branches % 250) + 1
    meta: dict[str, object] = {
        "archetype": "enterprise",
        "devices": devices,
        "start_edge": "ent-br-001",
        "start_src_ip": "172.24.2.10",
        "start_src_prefix": "172.24.2.0/24",
        "target_dst_prefix": f"172.{last_br_b}.{last_br_c}.0/24",
        "target_dst_ip": f"172.{last_br_b}.{last_br_c}.10",
        "policy_node": "ent-core-01",
        "policy_name": "RM_ENT_CORE",
        "policy_alt": "RM_ENT_CORE_ALT",
        "policy_prefix": "10.1.0.0/16",
        "delta_dir": "",
        "total_lines": core_lines + fw_lines + br_lines,
        "total_acl_lines": br_acls,
        "total_firewall_rules": fw_rules,
        "firewalls": n_fws,
    }
    meta_path = out_dir.with_name(f"{out_dir.name}_meta.json")
    meta_path.write_text(f"{json.dumps(meta, indent=2)}\n", encoding="utf-8")
    return meta


def _write_sp_rrs(
    configs_dir: pathlib.Path,
    n_rr: int,
    n_p: int,
    n_pe: int,
) -> int:
    total_lines = 0
    for rr_idx in range(1, n_rr + 1):
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname sp-rr-{rr_idx:02d}",
            "ip routing",
            "ip prefix-list PL_SP_CUST seq 10 permit 100.64.0.0/10 le 24",
            "ip prefix-list PL_SP_CUST seq 20 permit 172.16.0.0/12 le 24",
            "ip prefix-list PL_SP_BOGON seq 10 permit 192.0.2.0/24",
            "route-map RM_SP_EXPORT deny 10",
            "  match ip address prefix-list PL_SP_BOGON",
            "route-map RM_SP_EXPORT permit 20",
            "  match ip address prefix-list PL_SP_CUST",
            "  set local-preference 250",
            "  set community 65500:100",
            "route-map RM_SP_EXPORT permit 30",
            "route-map RM_SP_EXPORT_ALT deny 10",
            "  match ip address prefix-list PL_SP_BOGON",
            "route-map RM_SP_EXPORT_ALT permit 20",
            "  match ip address prefix-list PL_SP_CUST",
            "  set local-preference 200",
            "  set community 65500:200",
            "route-map RM_SP_EXPORT_ALT permit 30",
            "interface Loopback0",
            f"  ip address 10.255.1.{rr_idx}/32",
            "  isis enable CORE",
        ]
        eth = 1
        for p_idx in range(rr_idx, n_p + 1, n_rr):
            lines.extend(
                [
                    f"interface Ethernet{eth}",
                    "  no switchport",
                    f"  ip address 10.200.{p_idx}.1/30",
                    "  isis enable CORE",
                    "  no shutdown",
                ],
            )
            eth += 1
        prev_rr = n_rr if rr_idx == 1 else rr_idx - 1
        lines.extend(
            [
                f"interface Ethernet{eth}",
                "  no switchport",
                f"  ip address 10.201.{rr_idx}.1/30",
                "  isis enable CORE",
                "  no shutdown",
                f"interface Ethernet{eth + 1}",
                "  no switchport",
                f"  ip address 10.201.{prev_rr}.2/30",
                "  isis enable CORE",
                "  no shutdown",
                "router isis CORE",
                f"  net 49.0001.0000.0000.{rr_idx:04d}.00",
                "  is-type level-2",
                "router bgp 65500",
                f"  router-id 10.255.1.{rr_idx}",
                f"  network 10.255.1.{rr_idx}/32",
            ],
        )
        for other_rr in range(1, n_rr + 1):
            if other_rr != rr_idx:
                lines.extend(
                    [
                        f"  neighbor 10.255.1.{other_rr} remote-as 65500",
                        f"  neighbor 10.255.1.{other_rr} update-source Loopback0",
                    ],
                )
        for pe_idx in range(rr_idx, n_pe + 1, n_rr):
            pe_lo = f"10.255.{4 + (pe_idx // 250)}.{pe_idx % 250 + 1}"
            lines.extend(
                [
                    f"  neighbor {pe_lo} remote-as 65500",
                    f"  neighbor {pe_lo} update-source Loopback0",
                    f"  neighbor {pe_lo} route-reflector-client",
                    f"  neighbor {pe_lo} route-map RM_SP_EXPORT out",
                ],
            )
        lines.append("end")
        total_lines += len(lines)
        (configs_dir / f"sp-rr-{rr_idx:02d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines


def _write_sp_ps(configs_dir: pathlib.Path, n_p: int, n_pe: int) -> int:
    total_lines = 0
    for p_idx in range(1, n_p + 1):
        lines = [
            "!! IOS XR Configuration",
            f"hostname sp-p-{p_idx:02d}",
            "interface Loopback0",
            f" ipv4 address 10.255.3.{p_idx} 255.255.255.255",
            "!",
            "interface GigabitEthernet0/0/0/0",
            f" ipv4 address 10.200.{p_idx}.2 255.255.255.252",
            " no shutdown",
            "!",
        ]
        isis_ifaces = ["Loopback0", "GigabitEthernet0/0/0/0"]
        for port, pe_idx in enumerate(range(p_idx, n_pe + 1, n_p), start=1):
            p2p_b = 210 + (pe_idx // 64)
            p2p_c = (pe_idx % 64) * 4
            lines.extend(
                [
                    f"interface GigabitEthernet0/0/0/{port}",
                    f" ipv4 address 10.{p2p_b}.{p2p_c}.1 255.255.255.252",
                    " no shutdown",
                    "!",
                ],
            )
            isis_ifaces.append(f"GigabitEthernet0/0/0/{port}")
        lines.extend(
            [
                "router isis CORE",
                " is-type level-2-only",
                f" net 49.0001.0000.0001.{p_idx:04d}.00",
            ],
        )
        for ifname in isis_ifaces:
            lines.extend(
                [f" interface {ifname}", "  address-family ipv4 unicast", " !"]
            )
        lines.append("end")
        total_lines += len(lines)
        (configs_dir / f"sp-p-{p_idx:02d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines


def _write_sp_pes(
    configs_dir: pathlib.Path,
    n_rr: int,
    n_pe: int,
    vrfs: tuple[str, ...],
) -> int:
    total_lines = 0
    for pe_idx in range(1, n_pe + 1):
        rr_idx = ((pe_idx - 1) % n_rr) + 1
        pe_lo_b = 4 + (pe_idx // 250)
        pe_lo_c = pe_idx % 250 + 1
        p2p_b = 210 + (pe_idx // 64)
        p2p_c = (pe_idx % 64) * 4
        lines = [
            "!RANCID-CONTENT-TYPE: arista",
            f"hostname sp-pe-{pe_idx:03d}",
            "ip routing",
        ]
        for vrf_name in vrfs:
            lines.extend([f"vrf instance {vrf_name}", f"ip routing vrf {vrf_name}"])
        lines.extend(
            [
                "interface Loopback0",
                f"  ip address 10.255.{pe_lo_b}.{pe_lo_c}/32",
                "  isis enable CORE",
                "interface Ethernet1",
                "  no switchport",
                f"  ip address 10.{p2p_b}.{p2p_c}.2/30",
                "  isis enable CORE",
                "  no shutdown",
            ],
        )
        for v_i, vrf_name in enumerate(vrfs, start=1):
            vrf_b = 64 + (v_i - 1) * 4 + (pe_idx // 250)
            lines.extend(
                [
                    f"interface Vlan{100 * v_i}",
                    f"  vrf {vrf_name}",
                    f"  ip address 100.{vrf_b}.{pe_lo_c}.1/24",
                    "  no shutdown",
                ],
            )
        lines.extend(["interface Vxlan1", "  vxlan source-interface Loopback0"])
        lines.extend(
            f"  vxlan vrf {vrf_name} vni {10000 + v_i}"
            for v_i, vrf_name in enumerate(vrfs, start=1)
        )
        lines.extend(
            [
                "router isis CORE",
                f"  net 49.0001.0000.0002.{pe_idx:04d}.00",
                "  is-type level-2",
                "router bgp 65500",
                f"  router-id 10.255.{pe_lo_b}.{pe_lo_c}",
                f"  network 10.255.{pe_lo_b}.{pe_lo_c}/32",
                f"  neighbor 10.255.1.{rr_idx} remote-as 65500",
                f"  neighbor 10.255.1.{rr_idx} update-source Loopback0",
                f"  neighbor 10.255.1.{rr_idx} next-hop-self",
            ],
        )
        for v_i, vrf_name in enumerate(vrfs, start=1):
            lines.extend(
                [
                    f"  vrf {vrf_name}",
                    f"    rd 65500:{pe_idx * 10 + v_i}",
                    f"    route-target import evpn 65500:{10000 + v_i}",
                    f"    route-target export evpn 65500:{10000 + v_i}",
                    "    redistribute connected",
                ],
            )
        lines.append("end")
        total_lines += len(lines)
        (configs_dir / f"sp-pe-{pe_idx:03d}.cfg").write_text(
            "\n".join((*lines, "")),
            encoding="utf-8",
        )
    return total_lines


def generate_sp_snapshot(
    out_dir: pathlib.Path,
    *,
    devices: int = 500,
) -> dict[str, object]:
    """Generate a 500-device Service Provider IS-IS + iBGP RR + EVPN/VRF snapshot."""
    configs_dir = out_dir / "configs"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    configs_dir.mkdir(parents=True)

    n_rr = 8
    n_p = 32
    n_pe = max(4, devices - n_rr - n_p)
    vrfs = ("VRF_CORP", "VRF_VOICE", "VRF_CLOUD", "VRF_MGMT")
    total_lines = (
        _write_sp_rrs(configs_dir, n_rr, n_p, n_pe)
        + _write_sp_ps(configs_dir, n_p, n_pe)
        + _write_sp_pes(configs_dir, n_rr, n_pe, vrfs)
    )
    last_pe_b = 4 + (n_pe // 250)
    last_pe_c = n_pe % 250 + 1
    meta: dict[str, object] = {
        "archetype": "service_provider",
        "devices": devices,
        "vrfs": n_pe * len(vrfs),
        "start_edge": "sp-pe-001",
        "start_src_ip": "10.255.4.2",
        "start_src_prefix": "10.255.4.2/32",
        "target_dst_prefix": f"10.255.{last_pe_b}.{last_pe_c}/32",
        "target_dst_ip": f"10.255.{last_pe_b}.{last_pe_c}",
        "policy_node": "sp-rr-01",
        "policy_name": "RM_SP_EXPORT",
        "policy_alt": "RM_SP_EXPORT_ALT",
        "policy_prefix": "100.64.0.0/16",
        "delta_dir": "",
        "total_lines": total_lines,
    }
    meta_path = out_dir.with_name(f"{out_dir.name}_meta.json")
    meta_path.write_text(f"{json.dumps(meta, indent=2)}\n", encoding="utf-8")
    return meta
