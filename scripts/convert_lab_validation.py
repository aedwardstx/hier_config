"""Convert `batfish/lab-validation` hardware snapshots into DeclarativeScenario JSON.

Produces deterministic, provenance-pinned `DeclarativeScenario` JSON files
(`schema_version: 1`) embedding:
- Device configurations (`configs/`, `sonic_configs/`, `hosts/`)
- Physical/cloud/ISP topology (`layer1_topology.json`, `isp_config.json`, `aws_configs/`)
- Captured live-device CLI `show` outputs (`cli_outputs` per device)
- Captured live-lab `ping` / `nmap` / `connectivity.yaml` probes (`connectivity_probes`)
- Ground-truth `routes` and `bgp_rib` checks parsed from the captured CLI outputs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from scripts.lab_validation_aws import (
    SCHEMA_VERSION,
    convert_aws_lab,
    serialize_sickbay,
)
from scripts.lab_validation_show import (
    JsonObject,
    JsonValue,
    SickbayRule,
    collect_device_cli_outputs,
    deduplicate_rows,
    dhcp_interfaces_in_config,
    infer_platform_from_text,
    is_dont_run,
    json_str,
    load_sickbay,
    parse_connectivity_yaml,
    parse_eos_routes_and_bgp,
    parse_fortios_routes,
    parse_frr_routes,
    parse_ios_routes,
    parse_iosxr_routes,
    parse_junos_routes,
    parse_nxos_routes,
    parse_oper_down_interfaces,
    parse_sros_routes,
    try_load_json,
)

VENDOR_TO_PLATFORM: dict[str, str] = {
    "a10_acos": "A10_ACOS",
    "aoscx": "ARUBA_AOSCX",
    "arista": "ARISTA_EOS",
    "checkpoint_gw": "CHECKPOINT",
    "cumulus": "CUMULUS",
    "fortigate": "FORTINET_FORTIOS",
    "fortios": "FORTINET_FORTIOS",
    "frr": "FRR",
    "ios": "CISCO_IOS",
    "iosxe": "CISCO_IOS",
    "iosxr": "CISCO_XR",
    "junos": "JUNIPER_JUNOS",
    "nokia_sros": "NOKIA_SROS",
    "nx": "CISCO_NXOS",
    "nxos": "CISCO_NXOS",
    "paloalto": "PALO_ALTO",
    "panos": "PALO_ALTO",
    "sonic": "SONIC",
    "sros": "NOKIA_SROS",
    "ubuntu": "LINUX",
}

EXCLUDED_LABS: frozenset[str] = frozenset(
    {
        "aws_tgw_multi_az_intra_region_nacl_test",
        "aws_vnd_panos_single_fw",
        "eos_bgp_weight_behavior_ribd",
        "eos_multicast_base",
        "sonic_bgp_lab",
        "traditional_dc_T107",
    }
)

CURATED_LABS: tuple[str, ...] = (
    "aoscx_static",
    "aws_shared_vpc",
    "aws_traffic_in_igw_out_ngw",
    "aws_vpc_endpoints",
    "checkpoint_simple_routing",
    "cisco_xr_ios_vpnv4",
    "cumulusfrr_bgp_community",
    "eos_bgp_aggregate",
    "eos_ceos_bgp_unnumbered",
    "eos_bgp_weight_behavior_multi_agent",
    "eos_ebgp_loop_prevention",
    "eos_ospf_max_metric_router_lsa",
    "fortios_bgp_prefix_list",
    "frr_bgp_graceful_shutdown",
    "frr_bgp_no_export_subconfed",
    "frr_bgp_remove_private_as_replace_as",
    "ios_example_network",
    "iosxe_bgp_confederation",
    "iosxr_ebgp_basic",
    "juniper_from_condition",
    "juniper_resolution",
    "junos_policy_color",
    "junos_policy_default_action",
    "junos_static_route_defaults",
    "junos_then_action_conflicts",
    "nxos_bgp_redist_connected",
    "nxos_redistribution",
    "palo_alto_nat_9",
    "panos_ebgp_loop_prevention",
    "sonic_ebgp",
    "sros_bgp_policy",
    "sros_ecmp",
)


def _empty_json_list() -> list[JsonValue]:
    return []


def _empty_str_map() -> dict[str, str]:
    return {}


def _empty_obj_list() -> list[JsonObject]:
    return []


def _empty_json_map() -> dict[str, JsonValue]:
    return {}


@dataclass
class _LabCollector:
    sickbay: list[SickbayRule]
    devices: list[JsonValue] = field(default_factory=_empty_json_list)
    device_ips: dict[str, str] = field(default_factory=_empty_str_map)
    route_rows: list[JsonObject] = field(default_factory=_empty_obj_list)
    bgp_rows: list[JsonObject] = field(default_factory=_empty_obj_list)
    oper_facts_devices: dict[str, JsonValue] = field(default_factory=_empty_json_map)

    def collect_platform_routes(
        self,
        dev_name: str,
        platform: str,
        show_host_dir: Path,
        cfg_text: str,
    ) -> None:
        if is_dont_run(dev_name, "test_main_rib_routes", self.sickbay):
            return
        dhcp_ifs = dhcp_interfaces_in_config(cfg_text, platform)
        if platform == "ARISTA_EOS":
            r_rows, b_rows = parse_eos_routes_and_bgp(dev_name, show_host_dir, dhcp_ifs)
            self.route_rows.extend(r_rows)
            if not is_dont_run(dev_name, "test_bgp_rib_routes", self.sickbay):
                self.bgp_rows.extend(b_rows)
            return
        if platform in {"CISCO_IOS", "FORTINET_FORTIOS"}:
            parser_dhcp = (
                parse_ios_routes if platform == "CISCO_IOS" else parse_fortios_routes
            )
            self.route_rows.extend(parser_dhcp(dev_name, show_host_dir, dhcp_ifs))
            return
        simple_parsers = {
            "JUNIPER_JUNOS": parse_junos_routes,
            "FRR": parse_frr_routes,
            "CUMULUS": parse_frr_routes,
            "SONIC": parse_frr_routes,
            "FRR_CUMULUS_SONIC": parse_frr_routes,
            "CISCO_NXOS": parse_nxos_routes,
            "CISCO_XR": parse_iosxr_routes,
            "NOKIA_SROS": parse_sros_routes,
        }
        if platform in simple_parsers:
            self.route_rows.extend(simple_parsers[platform](dev_name, show_host_dir))


def first_interface_ipv4(config_text: str) -> str | None:
    """Extract the first configured IPv4 host address on a device for probe `src_ip`."""
    m_cidr = re.search(r"\b(\d+\.\d+\.\d+\.\d+)/(\d+)\b", config_text)
    if m_cidr and not m_cidr.group(1).startswith(("0.", "127.", "255.")):
        return m_cidr.group(1)
    m_mask = re.search(
        r"\bip address (\d+\.\d+\.\d+\.\d+)\s+255\.\d+\.\d+\.\d+",
        config_text,
    )
    return m_mask.group(1) if m_mask else None


def _load_host_nos(lab_dir: Path) -> dict[str, str]:
    host_nos_file = lab_dir / "show" / "host_nos.txt"
    if not host_nos_file.is_file():
        return {}
    loaded = try_load_json(host_nos_file.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    return {k: json_str(v).lower() for k, v in loaded.items()}


def _read_config_entry(entry: Path) -> tuple[str, str] | None:
    if entry.name.startswith("."):
        return None
    if entry.is_dir():
        cfg_files = sorted(
            p for p in entry.rglob("*") if p.is_file() and not p.name.startswith(".")
        )
        if not cfg_files:
            return None
        joined = "\n".join(
            p.read_text(encoding="utf-8", errors="replace") for p in cfg_files
        )
        return entry.name, joined
    if entry.is_file():
        dev_name = (
            entry.stem if entry.suffix in {".cfg", ".conf", ".txt"} else entry.name
        )
        return dev_name, entry.read_text(encoding="utf-8", errors="replace")
    return None


def _collect_standard_configs(
    lab_dir: Path,
    host_nos: dict[str, str],
    collector: _LabCollector,
) -> None:
    cfg_root = lab_dir / "configs"
    if not cfg_root.is_dir():
        return
    for entry in sorted(cfg_root.iterdir()):
        loaded = _read_config_entry(entry)
        if loaded is None:
            continue
        dev_name, cfg_text = loaded
        vendor_raw = host_nos.get(dev_name, "")
        platform = VENDOR_TO_PLATFORM.get(vendor_raw) or infer_platform_from_text(
            cfg_text
        )
        first_ip = first_interface_ipv4(cfg_text)
        if first_ip:
            collector.device_ips[dev_name] = first_ip

        show_host_dir = lab_dir / "show" / dev_name
        cli_outputs = collect_device_cli_outputs(show_host_dir)
        dev_obj: JsonObject = {
            "name": dev_name,
            "platform": platform,
            "config": cfg_text,
        }
        if cli_outputs:
            dev_obj["cli_outputs"] = cli_outputs
        collector.devices.append(dev_obj)

        down_ifs = parse_oper_down_interfaces(platform, show_host_dir)
        if down_ifs:
            status_obj: JsonObject = {"interface_status": down_ifs}
            collector.oper_facts_devices[dev_name] = status_obj

        collector.collect_platform_routes(dev_name, platform, show_host_dir, cfg_text)


def _collect_sonic_configs(
    lab_dir: Path,
    sickbay: list[SickbayRule],
    collector: _LabCollector,
) -> None:
    sonic_root = lab_dir / "sonic_configs"
    if not sonic_root.is_dir():
        return
    for entry in sorted(sonic_root.iterdir()):
        if not entry.is_dir():
            continue
        dev_name = entry.name
        cdb_path = entry / "config_db.json"
        frr_path = entry / "frr.conf"
        if cdb_path.is_file():
            cdb_obj = try_load_json(cdb_path.read_text(encoding="utf-8"))
            if isinstance(cdb_obj, dict) and frr_path.is_file():
                cdb_obj["frr_conf"] = frr_path.read_text(
                    encoding="utf-8", errors="replace"
                )
            cfg_text = json.dumps(cdb_obj, indent=2, sort_keys=True)
        elif frr_path.is_file():
            cfg_text = frr_path.read_text(encoding="utf-8", errors="replace")
        else:
            continue

        show_host_dir = lab_dir / "show" / dev_name
        cli_outputs = collect_device_cli_outputs(show_host_dir)
        dev_obj: JsonObject = {
            "name": dev_name,
            "platform": "SONIC",
            "config": cfg_text,
        }
        if cli_outputs:
            dev_obj["cli_outputs"] = cli_outputs
        collector.devices.append(dev_obj)
        if not is_dont_run(dev_name, "test_main_rib_routes", sickbay):
            collector.route_rows.extend(parse_frr_routes(dev_name, show_host_dir))


def _collect_hosts(lab_dir: Path, device_ips: dict[str, str]) -> list[JsonValue]:
    hosts_dir = lab_dir / "hosts"
    if not hosts_dir.is_dir():
        return []
    hosts: list[JsonValue] = []
    for hp in sorted(hosts_dir.glob("*.json")):
        hdata = try_load_json(hp.read_text(encoding="utf-8"))
        if not isinstance(hdata, dict):
            continue
        hname = json_str(hdata.get("hostname")) or hp.stem
        hifaces = hdata.get("hostInterfaces")
        if not (isinstance(hifaces, dict) and hifaces):
            continue
        if_name = min(hifaces.keys())
        if_val = hifaces[if_name]
        if not isinstance(if_val, dict):
            continue
        pfx = json_str(if_val.get("prefix"))
        gw = if_val.get("gateway")
        addrs: list[JsonValue] = [pfx] if pfx else []
        host_entry: JsonObject = {
            "name": hname,
            "interface": if_name,
            "ipv4_addresses": addrs,
        }
        if isinstance(gw, str) and gw:
            host_entry["gateway_ipv4"] = gw
        if pfx and "/" in pfx:
            device_ips[hname] = pfx.split("/", 1)[0]
        hosts.append(host_entry)
    return hosts


def _parse_l1_edge(
    edge: JsonValue,
    seen_edges: set[tuple[str, str, str, str]],
) -> JsonObject | None:
    if not isinstance(edge, dict):
        return None
    n1 = edge.get("node1")
    n2 = edge.get("node2")
    if not (isinstance(n1, dict) and isinstance(n2, dict)):
        return None
    h1, i1 = json_str(n1.get("hostname")), json_str(n1.get("interfaceName"))
    h2, i2 = json_str(n2.get("hostname")), json_str(n2.get("interfaceName"))
    if not (h1 and i1 and h2 and i2):
        return None
    if re.match(r"^NIC\d+$", i1) is not None or re.match(r"^NIC\d+$", i2) is not None:
        return None
    first, second = sorted(((h1, i1), (h2, i2)))
    flat = (first[0], first[1], second[0], second[1])
    if flat in seen_edges:
        return None
    seen_edges.add(flat)
    return {"node1": h1, "iface1": i1, "node2": h2, "iface2": i2}


def _collect_layer1_edges(lab_dir: Path) -> list[JsonValue]:
    l1_path = lab_dir / "batfish" / "layer1_topology.json"
    if not l1_path.is_file():
        return []
    l1_raw = try_load_json(l1_path.read_text(encoding="utf-8"))
    if not isinstance(l1_raw, dict):
        return []
    edges = l1_raw.get("edges")
    if not isinstance(edges, list):
        return []
    seen_edges: set[tuple[str, str, str, str]] = set()
    return [
        parsed
        for edge in edges
        if (parsed := _parse_l1_edge(edge, seen_edges)) is not None
    ]


def _load_isp_config(lab_dir: Path) -> JsonValue:
    for isp_name in ("isp_config.json", "isp_configuration.json"):
        isp_path = lab_dir / "batfish" / isp_name
        if isp_path.is_file():
            raw_isp = isp_path.read_text(encoding="utf-8").lstrip()
            if raw_isp:
                parsed: JsonValue
                parsed, _ = json.JSONDecoder().raw_decode(raw_isp)
                return parsed
            break
    return None


def _build_checks(
    collector: _LabCollector,
    *,
    has_probes: bool,
) -> list[JsonValue]:
    checks: list[JsonValue] = []
    dedup_routes = deduplicate_rows(collector.route_rows)
    if dedup_routes:
        r_params: JsonObject = {}
        r_expect: JsonObject = {"mode": "subset", "rows": dedup_routes}
        r_check: JsonObject = {
            "question": "routes",
            "params": r_params,
            "expect": r_expect,
        }
        checks.append(r_check)
    dedup_bgp = deduplicate_rows(collector.bgp_rows)
    if dedup_bgp:
        b_params: JsonObject = {"best_only": True}
        b_expect: JsonObject = {"mode": "subset", "rows": dedup_bgp}
        b_check: JsonObject = {
            "question": "bgp_rib",
            "params": b_params,
            "expect": b_expect,
        }
        checks.append(b_check)
    if not checks and not has_probes:
        s_params: JsonObject = {}
        s_expect: JsonObject = {"mode": "subset", "min_rows": len(collector.devices)}
        s_check: JsonObject = {
            "question": "node_properties",
            "params": s_params,
            "expect": s_expect,
        }
        checks.append(s_check)
    return checks


def convert_lab(lab_dir: Path) -> JsonObject | None:
    """Convert one `batfish/lab-validation/snapshots/<lab>` folder to Schema v1 JSON."""
    lab_name = lab_dir.name
    if lab_name in EXCLUDED_LABS:
        return None

    sickbay = load_sickbay(lab_dir)
    has_device_configs = (lab_dir / "configs").is_dir() or (
        lab_dir / "sonic_configs"
    ).is_dir()
    if not has_device_configs:
        return convert_aws_lab(lab_dir, sickbay)

    host_nos = _load_host_nos(lab_dir)
    collector = _LabCollector(sickbay)
    _collect_standard_configs(lab_dir, host_nos, collector)
    _collect_sonic_configs(lab_dir, sickbay, collector)
    if not collector.devices:
        return None

    hosts = _collect_hosts(lab_dir, collector.device_ips)
    l1_edges = _collect_layer1_edges(lab_dir)
    isp_cfg = _load_isp_config(lab_dir)
    connectivity_probes = parse_connectivity_yaml(
        lab_dir, collector.device_ips, sickbay
    )
    checks = _build_checks(collector, has_probes=bool(connectivity_probes))

    provenance: JsonObject = {
        "source": "batfish/lab-validation",
        "license": "Apache-2.0",
        "upstream_ref": f"snapshots/{lab_name}",
        "sickbay": serialize_sickbay(sickbay),
    }
    scenario: JsonObject = {
        "schema_version": SCHEMA_VERSION,
        "name": f"lv_{lab_name}",
        "description": (
            f"Hardware-validated lab scenario converted from batfish/lab-validation "
            f"'snapshots/{lab_name}' with captured CLI show outputs."
        ),
        "provenance": provenance,
        "require_identical_neutral_emit": False,
        "devices": collector.devices,
        "checks": checks,
    }
    if l1_edges:
        scenario["layer1_edges"] = l1_edges
    if hosts:
        scenario["hosts"] = hosts
    if isp_cfg is not None:
        scenario["isp_configuration"] = isp_cfg
    if collector.oper_facts_devices:
        oper_obj: JsonObject = {"devices": collector.oper_facts_devices}
        scenario["operational_facts"] = oper_obj
    if connectivity_probes:
        scenario["connectivity_probes"] = connectivity_probes
    return scenario


def write_scenario_file(path: Path, scenario: JsonObject) -> str:
    """Write canonical JSON and return its SHA-256 hex digest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = f"{json.dumps(scenario, indent=2, sort_keys=False)}\n"
    path.write_text(rendered, encoding="utf-8")
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Convert batfish/lab-validation snapshots to Schema v1 scenarios."
    )
    parser.add_argument("--lab", type=Path, help="Single lab snapshot directory.")
    parser.add_argument("--output", type=Path, help="Output JSON path for --lab.")
    parser.add_argument(
        "--snapshots-dir",
        type=Path,
        help="Batch snapshots root directory.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Batch output directory for converted scenarios.",
    )
    parser.add_argument(
        "--curated-only",
        action="store_true",
        help="Only emit the curated CI subset (CURATED_LABS) into --output-dir.",
    )
    parser.add_argument(
        "--upstream-commit",
        type=str,
        default="HEAD",
        help="Upstream batfish/lab-validation commit SHA recorded in manifest.json.",
    )
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Write deterministic manifest.json inside --output-dir.",
    )
    return parser


def _run_single_lab(lab_dir: Path, output: Path | None) -> int:
    if output is None:
        sys.stderr.write("--output is required with --lab\n")
        return 2
    scen = convert_lab(lab_dir)
    if scen is None:
        sys.stderr.write(f"Skipped excluded or empty lab: {lab_dir}\n")
        return 1
    write_scenario_file(output, scen)
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = build_arg_parser().parse_args(argv)
    if args.lab is not None:
        return _run_single_lab(args.lab, args.output)

    if args.snapshots_dir is None or args.output_dir is None:
        sys.stderr.write(
            "Provide either (--lab and --output) or (--snapshots-dir and --output-dir)\n"
        )
        return 2

    snapshots_dir: Path = args.snapshots_dir
    output_dir: Path = args.output_dir
    upstream_commit: str = args.upstream_commit
    curated_only: bool = bool(args.curated_only)
    write_manifest: bool = bool(args.write_manifest)

    manifest_entries: list[JsonValue] = []
    labs = sorted(p for p in snapshots_dir.iterdir() if p.is_dir())
    converted = 0
    for lab_dir in labs:
        if curated_only and lab_dir.name not in CURATED_LABS:
            continue
        scen = convert_lab(lab_dir)
        if scen is None:
            continue
        out_file = output_dir / f"lv_{lab_dir.name}.json"
        digest = write_scenario_file(out_file, scen)
        converted += 1
        entry: JsonObject = {
            "lab": lab_dir.name,
            "scenario": out_file.name,
            "sha256": digest,
        }
        manifest_entries.append(entry)

    if write_manifest:
        manifest: JsonObject = {
            "source_repo": "https://github.com/batfish/lab-validation",
            "license": "Apache-2.0",
            "upstream_commit": upstream_commit,
            "schema_version": SCHEMA_VERSION,
            "count": converted,
            "scenarios": manifest_entries,
        }
        mpath = output_dir / "manifest.json"
        mpath.write_text(f"{json.dumps(manifest, indent=2)}\n", encoding="utf-8")

    sys.stdout.write(
        f"Converted {converted} lab-validation scenarios into {output_dir}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
