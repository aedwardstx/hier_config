"""Vendor CLI `show` output and `sickbay.yaml` parsers for `lab-validation` snapshots."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeAlias

import yaml

if TYPE_CHECKING:
    from pathlib import Path

MAX_EMBEDDED_CLI_BYTES = 20_000

JsonScalar: TypeAlias = bool | int | float | str | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

MGMT_IFACE_PREFIXES: tuple[str, ...] = (
    "management",
    "ma1",
    "mgmt",
    "mgmteth",
    "fxp",
    "em0",
    "bme",
    "vme",
    "mif",
    "docker0",
    "fortilink",
)

MGMT_VRFS: frozenset[str] = frozenset(
    {
        "management",
        "mgmt",
        "mgmt-intf",
        "mgmt_junos",
        "__juniper_private1__",
        "__juniper_private2__",
        "__juniper_private4__",
        "__master.anon__",
    }
)

PLATFORM_TEXT_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("!rancid-content-type: arista", "eos-"), "ARISTA_EOS"),
    (("!command: show running-config", "\nvdc "), "CISCO_NXOS"),
    (("config system global", "config firewall policy"), "FORTINET_FORTIOS"),
    (("set system host-name", "system {\n    host-name"), "JUNIPER_JUNOS"),
    (("version aos-cx",), "ARUBA_AOSCX"),
    (("frr version ", "\niface "), "FRR_CUMULUS_SONIC"),
    (("set deviceconfig system", "deviceconfig {"), "PALO_ALTO"),
    (("timos-", "\n    router base", "configure router"), "NOKIA_SROS"),
)

EOS_PROTO_MAP: dict[str, str] = {
    "connected": "connected",
    "static": "static",
    "eBGP": "ebgp",
    "iBGP": "ibgp",
    "ospf": "ospf",
    "ospfInterArea": "ospf_inter_area",
    "ospfE1": "ospf_e1",
    "ospfE2": "ospf_e2",
    "isisLevel1": "isis_l1",
    "isisLevel2": "isis_l2",
}

IOS_OSPF_SUBCODES: dict[str | None, str] = {
    None: "ospf",
    "IA": "ospf_inter_area",
    "E1": "ospf_e1",
    "E2": "ospf_e2",
}

APP_PORT_DEFAULTS: dict[str, tuple[str, int]] = {
    "ssh": ("tcp", 22),
    "http": ("tcp", 80),
    "www": ("tcp", 80),
    "https": ("tcp", 443),
    "dns": ("udp", 53),
}

_IOS_SUBNETTED_RE = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)/(\d+)\s+is\s+(?:variably\s+)?subnetted"
)
_IOS_ROUTE_RE = re.compile(
    r"^([CSOBDRiL])(?:\*|\s)\s*(IA|E1|E2|N1|N2|EX|L1|L2)?\s+"
    r"(\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s+(?:\[(\d+)/(\d+)\])?(.*)$"
)


@dataclass(frozen=True)
class SickbayRule:
    """Parsed entry from `validation/sickbay.yaml`."""

    hostname_pattern: str
    test_name: str
    skip_type: str | None
    reason: str


def try_load_json(text: str) -> JsonValue | None:
    """Parse JSON text into `JsonValue`, returning `None` on syntax error."""
    try:
        parsed: JsonValue = json.loads(text)
    except json.JSONDecodeError:
        return None
    return parsed


def load_yaml_value(text: str) -> JsonValue:
    """Parse YAML text into `JsonValue`."""
    parsed: JsonValue = yaml.safe_load(text)
    return parsed


def json_str(val: JsonValue, default: str = "") -> str:
    """Coerce a scalar `JsonValue` to `str`, returning `default` for containers/None."""
    if val is None or isinstance(val, (bool, list, dict)):
        return default
    return str(val)


def json_int(val: JsonValue, default: int = 0) -> int:
    """Coerce an integer or digit-string `JsonValue` to `int`."""
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.isdigit():
        return int(val)
    return default


def canonical_ipv4_prefix(cidr: str) -> str | None:
    """Return canonical `a.b.c.d/len` for valid data-plane IPv4 prefixes."""
    try:
        net = ipaddress.IPv4Network(cidr.strip(), strict=False)
    except ValueError:
        return None
    addr = net.network_address
    if addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return None
    return f"{addr}/{net.prefixlen}"


def is_mgmt_iface(ifname: str | None, vendor: str = "") -> bool:
    """Return True if `ifname` is an out-of-band Containerlab/vrnetlab management port."""
    if not ifname:
        return False
    low = ifname.strip().lower()
    if low.startswith(MGMT_IFACE_PREFIXES):
        return True
    return vendor in {"frr", "cumulus", "sonic"} and low == "eth0"


def is_mgmt_vrf(vrf: str) -> bool:
    """Return True if `vrf` is a management or internal platform VRF."""
    return vrf.strip().lower() in MGMT_VRFS


def _parse_sickbay_item(item: JsonValue) -> SickbayRule | None:
    if not isinstance(item, dict):
        return None
    host_pat = json_str(item.get("hostname"), "*") or "*"
    test_name = json_str(item.get("test_name"), "*") or "*"
    skip_obj = item.get("skip")
    if not isinstance(skip_obj, dict):
        return SickbayRule(host_pat, test_name, None, "")
    st = skip_obj.get("skip_type")
    skip_type = st if isinstance(st, str) else None
    reason = json_str(skip_obj.get("reason"))
    return SickbayRule(host_pat, test_name, skip_type, reason)


def load_sickbay(lab_dir: Path) -> list[SickbayRule]:
    """Load `validation/sickbay.yaml` entries if present."""
    sb_path = lab_dir / "validation" / "sickbay.yaml"
    if not sb_path.is_file():
        return []
    raw = load_yaml_value(sb_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return []
    entries = raw.get("entries")
    if not isinstance(entries, list):
        return []
    return [r for item in entries if (r := _parse_sickbay_item(item)) is not None]


def is_dont_run(host: str, test_name: str, rules: list[SickbayRule]) -> bool:
    """Return True only when sickbay marks `(host, test_name)` as `dont_run`."""
    for rule in rules:
        if rule.skip_type != "dont_run" or rule.test_name not in {"*", test_name}:
            continue
        if rule.hostname_pattern == "*" or re.fullmatch(rule.hostname_pattern, host):
            return True
    return False


def infer_platform_from_text(text: str) -> str:
    """Fallback platform inference when `host_nos.txt` omits a config node."""
    low = text.lower()
    if "ios xr" in low or ("route-policy " in low and "end-policy" in low):
        return "CISCO_XR"
    if "# configuration of " in low and "set installer " in low:
        return "CHECKPOINT"
    for markers, platform in PLATFORM_TEXT_RULES:
        if any(m in low for m in markers):
            return platform
    return "CISCO_IOS"


def _fortios_dhcp_ifaces(config_text: str) -> set[str]:
    dhcp_ifaces: set[str] = set()
    cur_edit: str | None = None
    in_sys_if = False
    for raw in config_text.splitlines():
        line = raw.strip()
        if line == "config system interface":
            in_sys_if = True
        elif in_sys_if and line == "end":
            in_sys_if = False
            cur_edit = None
        elif in_sys_if and line.startswith("edit "):
            cur_edit = line[5:].strip().strip('"')
        elif in_sys_if and cur_edit and line == "set mode dhcp":
            dhcp_ifaces.add(cur_edit)
    return dhcp_ifaces


def dhcp_interfaces_in_config(config_text: str, platform: str) -> set[str]:
    """Identify interfaces configured with DHCP so Containerlab Docker leases are skipped."""
    if platform == "FORTINET_FORTIOS":
        return _fortios_dhcp_ifaces(config_text)
    if platform not in {"CISCO_IOS", "ARUBA_AOSCX", "CISCO_NXOS"}:
        return set()
    dhcp_ifaces: set[str] = set()
    cur_if: str | None = None
    for raw in config_text.splitlines():
        if not raw.startswith((" ", "\t")):
            stripped = raw.strip()
            cur_if = (
                stripped[10:].strip() if stripped.startswith("interface ") else None
            )
        elif cur_if and raw.strip() in {"ip address dhcp", "ip dhcp"}:
            dhcp_ifaces.add(cur_if)
    return dhcp_ifaces


def filename_to_cli_command(fname: str) -> tuple[str, str]:
    """Convert a `show/` filename back to `(cli_command, format)`."""
    stem = fname
    fmt = "text"
    if stem.endswith(".json"):
        stem = stem[:-5]
        fmt = "json"
    elif stem.endswith(".txt"):
        stem = stem[:-4]
    cmd = stem.replace("_|_", " | ").replace("_", " ")
    if "json" in cmd.lower():
        fmt = "json"
    return cmd, fmt


def _format_cli_entry(fname: str, raw: str) -> JsonObject:
    cmd, fmt = filename_to_cli_command(fname)
    truncated = False
    if fmt == "json":
        parsed = try_load_json(raw)
        if parsed is None:
            fmt = "text"
        else:
            raw = json.dumps(parsed, separators=(",", ":"), sort_keys=True)
    if len(raw) > MAX_EMBEDDED_CLI_BYTES:
        raw = raw[:MAX_EMBEDDED_CLI_BYTES]
        truncated = True
    entry: JsonObject = {"command": cmd, "format": fmt, "output": raw}
    if truncated:
        entry["truncated"] = True
    return entry


def collect_device_cli_outputs(show_host_dir: Path) -> list[JsonValue]:
    """Collect representative CLI outputs from `show/<host>/` with safe size bounding."""
    if not show_host_dir.is_dir():
        return []
    keywords = ("route", "bgp", "ospf", "isis", "interface", "vrf")
    outputs: list[JsonValue] = []
    for path in sorted(show_host_dir.iterdir()):
        if not path.is_file() or path.name.startswith(("ping_", "nmap_", ".")):
            continue
        low = path.name.lower()
        if not any(k in low for k in keywords):
            continue
        has_json_twin = (
            not low.endswith(("json.json", "json.txt"))
            and (show_host_dir / f"{path.stem}_|_json.json").is_file()
        )
        if has_json_twin:
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        outputs.append(_format_cli_entry(path.name, raw))
    return outputs


def _eos_vias_all_mgmt(vias: JsonValue, dhcp_ifaces: set[str]) -> bool:
    if not isinstance(vias, list) or not vias:
        return False
    for via in vias:
        if not isinstance(via, dict):
            return False
        ifname = json_str(via.get("interface"))
        if not (is_mgmt_iface(ifname, "arista") or ifname in dhcp_ifaces):
            return False
    return True


def _parse_eos_vrf_routes(
    host: str,
    vrf_name: str,
    routes: dict[str, JsonValue],
    dhcp_ifaces: set[str],
    evpn_vtep_prefixes: set[tuple[str, str]],
) -> list[JsonObject]:
    rows: list[JsonObject] = []
    for pfx_str, r_obj in sorted(routes.items()):
        canon = canonical_ipv4_prefix(pfx_str)
        if canon is None or not isinstance(r_obj, dict):
            continue
        vias = r_obj.get("vias")
        rtype = json_str(r_obj.get("routeType"))
        if rtype in {"local", "hsrp", "vrrp", "hmm"} or _eos_vias_all_mgmt(
            vias, dhcp_ifaces
        ):
            continue
        has_vtep = isinstance(vias, list) and any(
            isinstance(v, dict) and bool(v.get("vtepAddr") or v.get("tunnelId"))
            for v in vias
        )
        row: JsonObject = {"node": host, "vrf": vrf_name, "network": canon}
        if has_vtep and rtype in {"eBGP", "iBGP"}:
            row["protocol"] = "evpn_type5"
            evpn_vtep_prefixes.add((vrf_name, canon))
        elif rtype in EOS_PROTO_MAP:
            row["protocol"] = EOS_PROTO_MAP[rtype]
        rows.append(row)
    return rows


def _eos_has_active_best_path(paths: JsonValue) -> bool:
    if not isinstance(paths, list):
        return False
    for path in paths:
        if not isinstance(path, dict):
            continue
        rt_type = path.get("routeType")
        if (
            isinstance(rt_type, dict)
            and bool(rt_type.get("active"))
            and bool(rt_type.get("valid"))
        ):
            return True
    return False


def _parse_eos_vrf_bgp(
    host: str,
    vrf_name: str,
    entries: dict[str, JsonValue],
    evpn_vtep_prefixes: set[tuple[str, str]],
) -> list[JsonObject]:
    rows: list[JsonObject] = []
    for pfx_str, e_obj in sorted(entries.items()):
        canon = canonical_ipv4_prefix(pfx_str)
        if canon is None or not isinstance(e_obj, dict):
            continue
        if (vrf_name, canon) in evpn_vtep_prefixes:
            continue
        if _eos_has_active_best_path(e_obj.get("bgpRoutePaths")):
            rows.append(
                {
                    "node": host,
                    "vrf": vrf_name,
                    "network": canon,
                    "best_path": True,
                }
            )
    return rows


def _load_first_vrfs_dict(
    show_dir: Path, names: tuple[str, ...]
) -> dict[str, JsonValue]:
    for fname in names:
        cand = show_dir / fname
        if not cand.is_file():
            continue
        data = try_load_json(cand.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict) and isinstance(data.get("vrfs"), dict):
            vrfs = data["vrfs"]
            if isinstance(vrfs, dict):
                return vrfs
        break
    return {}


def parse_eos_routes_and_bgp(
    host: str,
    show_dir: Path,
    dhcp_ifaces: set[str],
) -> tuple[list[JsonObject], list[JsonObject]]:
    """Parse Arista EOS `show ip route vrf all | json` and `show ip bgp vrf all | json`."""
    route_rows: list[JsonObject] = []
    bgp_rows: list[JsonObject] = []
    evpn_vtep_prefixes: set[tuple[str, str]] = set()

    route_vrfs = _load_first_vrfs_dict(
        show_dir,
        ("show_ip_route_vrf_all_|_json.json", "show_ip_route_vrf_all_|_json.txt"),
    )
    for vrf_name, vrf_obj in sorted(route_vrfs.items()):
        if is_mgmt_vrf(vrf_name) or not isinstance(vrf_obj, dict):
            continue
        routes = vrf_obj.get("routes")
        if isinstance(routes, dict):
            route_rows.extend(
                _parse_eos_vrf_routes(
                    host, vrf_name, routes, dhcp_ifaces, evpn_vtep_prefixes
                )
            )

    bgp_vrfs = _load_first_vrfs_dict(
        show_dir,
        ("show_ip_bgp_vrf_all_|_json.json", "show_ip_bgp_vrf_all_|_json.txt"),
    )
    for vrf_name, vrf_obj in sorted(bgp_vrfs.items()):
        if is_mgmt_vrf(vrf_name) or not isinstance(vrf_obj, dict):
            continue
        entries = vrf_obj.get("bgpRouteEntries")
        if isinstance(entries, dict):
            bgp_rows.extend(
                _parse_eos_vrf_bgp(host, vrf_name, entries, evpn_vtep_prefixes)
            )

    return route_rows, bgp_rows


def _junos_val(obj: JsonValue, key: str) -> str | None:
    if not isinstance(obj, dict):
        return None
    arr = obj.get(key)
    if isinstance(arr, list) and arr and isinstance(arr[0], dict):
        data = arr[0].get("data")
        if data is not None and not isinstance(data, (list, dict)):
            return str(data)
    return None


def _junos_down_pif_entries(pif: JsonValue) -> list[JsonValue]:
    pname = (_junos_val(pif, "name") or "").strip()
    if not pname or is_mgmt_iface(pname, "junos"):
        return []
    oper = (_junos_val(pif, "oper-status") or "").strip().lower()
    if oper != "down":
        return []
    admin_up = (_junos_val(pif, "admin-status") or "up").strip().lower() == "up"
    entries: list[JsonValue] = [
        {"interface": pname, "oper_up": False, "admin_up": admin_up}
    ]
    if isinstance(pif, dict):
        lifs = pif.get("logical-interface")
        if isinstance(lifs, list):
            for lif in lifs:
                lname = (_junos_val(lif, "name") or "").strip()
                if lname:
                    entries.append(
                        {"interface": lname, "oper_up": False, "admin_up": admin_up}
                    )
    return entries


def parse_oper_down_interfaces(platform: str, show_dir: Path) -> list[JsonValue]:
    """Extract operationally down data-plane interfaces from Junos show captures."""
    if platform != "JUNIPER_JUNOS" or not show_dir.is_dir():
        return []
    cand = show_dir / "show_interfaces_|_display_json.txt"
    if not cand.is_file():
        return []
    data = try_load_json(cand.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return []
    info = data.get("interface-information")
    if not (isinstance(info, list) and info and isinstance(info[0], dict)):
        return []
    pifs = info[0].get("physical-interface")
    if not isinstance(pifs, list):
        return []
    out: list[JsonValue] = []
    for pif in pifs:
        out.extend(_junos_down_pif_entries(pif))
    return out


def _parse_junos_rt(host: str, vrf: str, rt: JsonValue) -> JsonObject | None:
    dest = _junos_val(rt, "rt-destination")
    if not dest or not isinstance(rt, dict):
        return None
    canon = canonical_ipv4_prefix(dest)
    entries = rt.get("rt-entry")
    if canon is None or not isinstance(entries, list):
        return None
    for ent in entries:
        if _junos_val(ent, "active-tag") not in {"*", "+"}:
            continue
        proto = _junos_val(ent, "protocol-name") or ""
        if proto in {"Local", "Access-internal", "ARP"}:
            continue
        nhs = ent.get("nh") if isinstance(ent, dict) else None
        if (
            isinstance(nhs, list)
            and nhs
            and all(
                is_mgmt_iface(
                    _junos_val(nh, "via") or _junos_val(nh, "nh-local-interface"),
                    "junos",
                )
                for nh in nhs
            )
        ):
            continue
        row: JsonObject = {"node": host, "vrf": vrf, "network": canon}
        if proto == "Direct":
            row["protocol"] = "connected"
        elif proto == "Static":
            row["protocol"] = "static"
        return row
    return None


def parse_junos_routes(host: str, show_dir: Path) -> list[JsonObject]:
    """Parse Junos `show route | display json` into canonical route assertions."""
    cand = show_dir / "show_route_|_display_json.txt"
    if not cand.is_file():
        return []
    data = try_load_json(cand.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return []
    rinfo = data.get("route-information")
    if not (isinstance(rinfo, list) and rinfo and isinstance(rinfo[0], dict)):
        return []
    tables = rinfo[0].get("route-table")
    if not isinstance(tables, list):
        return []
    rows: list[JsonObject] = []
    for tbl in tables:
        tname = _junos_val(tbl, "table-name")
        if not tname or (not tname.endswith(".inet.0") and tname != "inet.0"):
            continue
        vrf = "default" if tname == "inet.0" else tname[: -len(".inet.0")]
        if is_mgmt_vrf(vrf) or not isinstance(tbl, dict):
            continue
        rts = tbl.get("rt")
        if isinstance(rts, list):
            rows.extend(
                row for rt in rts if (row := _parse_junos_rt(host, vrf, rt)) is not None
            )
    return rows


def _parse_frr_prefix_entries(
    host: str,
    vrf_name: str,
    canon: str,
    entries: list[JsonValue],
) -> JsonObject | None:
    for ent in entries:
        if not isinstance(ent, dict) or not (ent.get("selected") or ent.get("fib")):
            continue
        proto = json_str(ent.get("protocol")).lower()
        if proto in {"local", "kernel"}:
            continue
        nhs = ent.get("nexthops")
        if (
            isinstance(nhs, list)
            and nhs
            and all(
                isinstance(nh, dict)
                and is_mgmt_iface(json_str(nh.get("interfaceName")), "frr")
                for nh in nhs
            )
        ):
            continue
        row: JsonObject = {"node": host, "vrf": vrf_name, "network": canon}
        if proto in {"connected", "static"}:
            row["protocol"] = proto
        return row
    return None


def parse_frr_routes(host: str, show_dir: Path) -> list[JsonObject]:
    """Parse FRR / Cumulus / SONiC `vtysh -c 'show ip route vrf all json'`."""
    cand = show_dir / "vtysh_-c_'show_ip_route_vrf_all_json'.txt"
    if not cand.is_file():
        return []
    data = try_load_json(cand.read_text(encoding="utf-8", errors="replace").strip())
    if not isinstance(data, dict):
        return []
    vrf_maps: dict[str, JsonValue] = (
        {"default": data} if any("/" in k for k in data) else data
    )
    rows: list[JsonObject] = []
    for vrf_name, pfx_map in sorted(vrf_maps.items()):
        if is_mgmt_vrf(vrf_name) or not isinstance(pfx_map, dict):
            continue
        for pfx_str, entries in sorted(pfx_map.items()):
            canon = canonical_ipv4_prefix(pfx_str)
            if (
                canon is None
                or canon.startswith("172.20.20.")
                or not isinstance(entries, list)
            ):
                continue
            row = _parse_frr_prefix_entries(host, vrf_name, canon, entries)
            if row is not None:
                rows.append(row)
    return rows


def _ios_protocol_name(code: str, subcode: str | None, ad_s: str | None) -> str | None:
    simple = {"C": "connected", "S": "static", "R": "rip"}
    if code in simple:
        return simple[code]
    if code == "D":
        return "eigrp_external" if subcode == "EX" else "eigrp_internal"
    if code == "O":
        return IOS_OSPF_SUBCODES.get(subcode)
    if code == "B" and ad_s in {"20", "200"}:
        return "ebgp" if ad_s == "20" else "ibgp"
    return None


def _parse_ios_route_line(
    host: str,
    vrf: str,
    raw: str,
    default_plen: int | None,
    dhcp_ifaces: set[str],
) -> JsonObject | None:
    rm = _IOS_ROUTE_RE.match(raw)
    if not rm:
        return None
    code, subcode, pfx_tok, ad_s, _metric_s, tail = rm.groups()
    if code == "L" or ("/" not in pfx_tok and default_plen is None):
        return None
    full_pfx = pfx_tok if "/" in pfx_tok else f"{pfx_tok}/{default_plen}"
    canon = canonical_ipv4_prefix(full_pfx)
    if canon is None:
        return None
    skip_tail = any(
        tok.rstrip(",") == "Null0"
        or is_mgmt_iface(tok.rstrip(","), "ios")
        or tok.rstrip(",") in dhcp_ifaces
        for tok in tail.split()
    )
    if skip_tail:
        return None
    row: JsonObject = {"node": host, "vrf": vrf, "network": canon}
    proto = _ios_protocol_name(code, subcode, ad_s)
    if proto is not None:
        row["protocol"] = proto
    return row


def parse_ios_routes(
    host: str,
    show_dir: Path,
    dhcp_ifaces: set[str],
) -> list[JsonObject]:
    """Parse Cisco IOS / IOS-XE `show_ip_route.txt`."""
    cand = show_dir / "show_ip_route.txt"
    if not cand.is_file():
        return []
    rows: list[JsonObject] = []
    default_plen: int | None = None
    vrf = "default"
    for raw in cand.read_text(encoding="utf-8", errors="replace").splitlines():
        vrf_m = re.match(r"^\s*Routing Table:\s*(\S+)", raw)
        if vrf_m:
            vrf = vrf_m.group(1)
            default_plen = None
        elif not is_mgmt_vrf(vrf):
            sub_m = _IOS_SUBNETTED_RE.match(raw)
            if sub_m:
                default_plen = int(sub_m.group(2))
            elif (
                row := _parse_ios_route_line(host, vrf, raw, default_plen, dhcp_ifaces)
            ) is not None:
                rows.append(row)
    return rows


def parse_nxos_routes(host: str, show_dir: Path) -> list[JsonObject]:
    """Parse Cisco NX-OS `show_ip_route_vrf_all.txt`."""
    cand = show_dir / "show_ip_route_vrf_all.txt"
    if not cand.is_file():
        return []
    rows: list[JsonObject] = []
    vrf = "default"
    cur_pfx: str | None = None
    recorded_cur = False
    for raw in cand.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = raw.strip()
        vm = re.match(r'^IP Route Table for VRF "([^"]+)"', stripped)
        if vm:
            vrf, cur_pfx, recorded_cur = vm.group(1), None, False
            continue
        if is_mgmt_vrf(vrf):
            continue
        pm = re.match(r"^(\d+\.\d+\.\d+\.\d+/\d+),\s+ubest/mbest:", stripped)
        if pm:
            cur_pfx, recorded_cur = canonical_ipv4_prefix(pm.group(1)), False
        elif cur_pfx and not recorded_cur and raw.lstrip().startswith("*via "):
            recorded_cur = True
            if any(
                k in stripped for k in (", local", ", hsrp", ", vrrp", ", hmm", "mgmt0")
            ):
                continue
            row: JsonObject = {"node": host, "vrf": vrf, "network": cur_pfx}
            if stripped.endswith(", direct"):
                row["protocol"] = "connected"
            elif stripped.endswith(", static"):
                row["protocol"] = "static"
            rows.append(row)
    return rows


def _parse_iosxr_line(host: str, vrf: str, raw: str) -> JsonObject | None:
    rm = _IOS_ROUTE_RE.match(raw)
    if not rm:
        return None
    code, _subcode, pfx_tok, ad_s, _m_s, tail = rm.groups()
    if code == "L" or "/" not in pfx_tok or "MgmtEth" in tail or "Null0" in tail:
        return None
    canon = canonical_ipv4_prefix(pfx_tok)
    if canon is None:
        return None
    row: JsonObject = {"node": host, "vrf": vrf, "network": canon}
    if code == "C":
        row["protocol"] = "connected"
    elif code == "S":
        row["protocol"] = "static"
    elif code == "B" and ad_s in {"20", "200"}:
        is_evpn = ad_s == "200" and "nexthop in vrf " in tail
        row["protocol"] = (
            "evpn_type5" if is_evpn else ("ebgp" if ad_s == "20" else "ibgp")
        )
    return row


def parse_iosxr_routes(host: str, show_dir: Path) -> list[JsonObject]:
    """Parse Cisco IOS-XR `show_route_vrf_all.txt` or `show_route.txt`."""
    rows: list[JsonObject] = []
    for fname in ("show_route.txt", "show_route_vrf_all.txt"):
        cand = show_dir / fname
        if not cand.is_file():
            continue
        vrf = "default"
        for raw in cand.read_text(encoding="utf-8", errors="replace").splitlines():
            vm = re.match(r"^\s*VRF:\s*(\S+)", raw)
            if vm:
                vrf = vm.group(1)
            elif (
                not is_mgmt_vrf(vrf)
                and (row := _parse_iosxr_line(host, vrf, raw)) is not None
            ):
                rows.append(row)
    return rows


def parse_fortios_routes(
    host: str,
    show_dir: Path,
    dhcp_ifaces: set[str],
) -> list[JsonObject]:
    """Parse FortiOS `get_router_info_routing-table_all.txt`."""
    cand = show_dir / "get_router_info_routing-table_all.txt"
    if not cand.is_file():
        return []
    rows: list[JsonObject] = []
    vrf = "root"
    route_re = re.compile(
        r"^([CSOBK])(?:\*|\s)\s*(IA|E1|E2|N1|N2)?\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(.*)$"
    )
    for raw in cand.read_text(encoding="utf-8", errors="replace").splitlines():
        vm = re.match(r"^\s*Routing table for VRF=(\S+?)(?:\(\d+\))?\s*$", raw)
        if vm:
            vrf = "root" if vm.group(1) in {"0", "default", "root"} else vm.group(1)
            continue
        rm = route_re.match(raw)
        if not rm or rm.group(1) == "K":
            continue
        code, _sub, pfx_tok, tail = rm.groups()
        is_dhcp_or_mgmt = (
            "172.20.20." in pfx_tok
            or "172.20.20." in tail
            or any(f", {dif}" in tail or tail.endswith(dif) for dif in dhcp_ifaces)
        )
        canon = None if is_dhcp_or_mgmt else canonical_ipv4_prefix(pfx_tok)
        if canon is None:
            continue
        row: JsonObject = {"node": host, "vrf": vrf, "network": canon}
        if code in {"C", "S"}:
            row["protocol"] = "connected" if code == "C" else "static"
        rows.append(row)
    return rows


def parse_sros_routes(host: str, show_dir: Path) -> list[JsonObject]:
    """Parse Nokia SR-OS `show_router_route-table.txt`."""
    cand = show_dir / "show_router_route-table.txt"
    if not cand.is_file():
        return []
    rows: list[JsonObject] = []
    sros_re = re.compile(
        r"^(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:Local|Remote)\s+(Local|Static|BGP|OSPF|ISIS)\s+"
    )
    for raw in cand.read_text(encoding="utf-8", errors="replace").splitlines():
        match = sros_re.match(raw.strip())
        if not match:
            continue
        canon = canonical_ipv4_prefix(match.group(1))
        if canon is None:
            continue
        row: JsonObject = {"node": host, "vrf": "default", "network": canon}
        if match.group(2) in {"Local", "Static"}:
            row["protocol"] = "connected" if match.group(2) == "Local" else "static"
        rows.append(row)
    return rows


def deduplicate_rows(rows: list[JsonObject]) -> list[JsonValue]:
    """Sort and deduplicate JSON check rows deterministically into `list[JsonValue]`."""
    seen: set[str] = set()
    out: list[JsonValue] = []
    for row in sorted(rows, key=lambda r: json.dumps(r, sort_keys=True)):
        key = json.dumps(row, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out


def _resolve_app_proto_port(app: str) -> tuple[str, int | None]:
    if "/" in app:
        proto, port_s = app.split("/", 1)
        return proto, int(port_s) if port_s.isdigit() else None
    if app in APP_PORT_DEFAULTS:
        proto, port = APP_PORT_DEFAULTS[app]
        return proto, port
    return "icmp", None


def _parse_connectivity_entry(
    item: JsonValue,
    device_ips: dict[str, str],
) -> JsonObject | None:
    if not isinstance(item, dict):
        return None
    src_host = json_str(item.get("src_hostname"))
    disp = json_str(item.get("disposition")).lower()
    flow = item.get("flow")
    if not src_host or not isinstance(flow, dict) or src_host not in device_ips:
        return None
    dst_ip = json_str(flow.get("dst_ip"))
    if not dst_ip:
        return None
    src_ip = json_str(flow.get("src_ip")) or device_ips[src_host]
    app = (json_str(flow.get("application")) or "icmp").lower()
    proto, dst_port = _resolve_app_proto_port(app)
    probe: JsonObject = {
        "source_node": src_host,
        "command": f"connectivity-matrix {src_host} -> {dst_ip} ({app})",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto,
        "expected_success": disp == "success",
    }
    if dst_port is not None:
        probe["dst_port"] = dst_port
    return probe


def parse_connectivity_yaml(
    lab_dir: Path,
    device_ips: dict[str, str],
    sickbay: list[SickbayRule],
) -> list[JsonValue]:
    """Convert `show/connectivity.yaml` into `ScenarioConnectivityProbe` dicts."""
    conn_file = lab_dir / "show" / "connectivity.yaml"
    if not conn_file.is_file() or is_dont_run("*", "test_connectivity_matrix", sickbay):
        return []
    if any(
        r.test_name == "test_connectivity_matrix"
        and "not implemented" in r.reason.lower()
        for r in sickbay
    ):
        return []
    raw = load_yaml_value(conn_file.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return []
    entries = raw.get("entries")
    if not isinstance(entries, list):
        return []
    return [
        probe
        for item in entries
        if (probe := _parse_connectivity_entry(item, device_ips)) is not None
    ]
