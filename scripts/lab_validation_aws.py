"""AWS cloud snapshot and live `ping`/`nmap` probe converters for `lab-validation`."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from scripts.lab_validation_show import (
    MAX_EMBEDDED_CLI_BYTES,
    JsonObject,
    JsonValue,
    SickbayRule,
    is_dont_run,
    json_int,
    json_str,
    try_load_json,
)

if TYPE_CHECKING:
    from pathlib import Path

SCHEMA_VERSION = 1


def load_json_dict_list(path: Path, top_key: str) -> list[JsonObject]:
    """Load `path` and return dict elements under `top_key`."""
    if not path.is_file():
        return []
    raw = try_load_json(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return []
    arr = raw.get(top_key)
    if not isinstance(arr, list):
        return []
    return [item for item in arr if isinstance(item, dict)]


def _str_list_field(obj: JsonObject, key: str) -> list[JsonValue]:
    raw = obj.get(key)
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str)]


def _group_ids_field(obj: JsonObject, key: str) -> list[JsonValue]:
    raw = obj.get(key)
    if not isinstance(raw, list):
        return []
    return [
        item["GroupId"]
        for item in raw
        if isinstance(item, dict) and isinstance(item.get("GroupId"), str)
    ]


def _parse_aws_vpcs(region_dir: Path) -> list[JsonValue]:
    vpcs: list[JsonValue] = []
    for vpc in load_json_dict_list(region_dir / "Vpcs.json", "Vpcs"):
        primary = json_str(vpc.get("CidrBlock"))
        vpc_entry: JsonObject = {
            "VpcId": json_str(vpc.get("VpcId")),
            "CidrBlock": primary,
        }
        assoc = vpc.get("CidrBlockAssociationSet")
        if isinstance(assoc, list):
            sec: list[JsonValue] = []
            for item in assoc:
                if not isinstance(item, dict):
                    continue
                cidr = item.get("CidrBlock")
                state = item.get("CidrBlockState")
                is_assoc = (
                    not isinstance(state, dict) or state.get("State") == "associated"
                )
                if isinstance(cidr, str) and cidr != primary and is_assoc:
                    sec.append(cidr)
            if sec:
                vpc_entry["SecondaryCidrBlocks"] = sec
        vpcs.append(vpc_entry)
    return vpcs


def _parse_aws_subnets(region_dir: Path) -> tuple[list[JsonValue], list[JsonObject]]:
    subnets_val: list[JsonValue] = []
    subnets_dict: list[JsonObject] = []
    for sub in load_json_dict_list(region_dir / "Subnets.json", "Subnets"):
        entry: JsonObject = {
            "SubnetId": json_str(sub.get("SubnetId")),
            "VpcId": json_str(sub.get("VpcId")),
            "CidrBlock": json_str(sub.get("CidrBlock")),
        }
        az = sub.get("AvailabilityZone")
        if isinstance(az, str):
            entry["AvailabilityZone"] = az
        subnets_val.append(entry)
        subnets_dict.append(entry)
    return subnets_val, subnets_dict


def _parse_aws_igws_and_ngws(
    region_dir: Path,
) -> tuple[list[JsonValue], list[JsonValue]]:
    igws: list[JsonValue] = []
    for igw in load_json_dict_list(
        region_dir / "InternetGateways.json", "InternetGateways"
    ):
        atts = igw.get("Attachments")
        vpc_ids: list[JsonValue] = [
            att["VpcId"]
            for att in (atts if isinstance(atts, list) else [])
            if isinstance(att, dict) and isinstance(att.get("VpcId"), str)
        ]
        igw_obj: JsonObject = {
            "InternetGatewayId": json_str(igw.get("InternetGatewayId")),
            "VpcIds": vpc_ids,
        }
        igws.append(igw_obj)

    ngws: list[JsonValue] = []
    for ngw in load_json_dict_list(region_dir / "NatGateways.json", "NatGateways"):
        if (json_str(ngw.get("State")) or "available") not in {"available", ""}:
            continue
        addrs = ngw.get("NatGatewayAddresses")
        first_addr = (
            addrs[0]
            if isinstance(addrs, list) and addrs and isinstance(addrs[0], dict)
            else None
        )
        ngw_obj: JsonObject = {
            "NatGatewayId": json_str(ngw.get("NatGatewayId")),
            "SubnetId": json_str(ngw.get("SubnetId")),
            "PublicIp": json_str(first_addr.get("PublicIp")) if first_addr else "",
            "PrivateIp": json_str(first_addr.get("PrivateIp")) if first_addr else "",
        }
        if isinstance(ngw.get("VpcId"), str):
            ngw_obj["VpcId"] = ngw["VpcId"]
        ngws.append(ngw_obj)
    return igws, ngws


def _parse_aws_prefix_lists(
    region_dir: Path,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    pl_by_id: dict[str, list[str]] = {}
    pl_by_service: dict[str, list[str]] = {}
    for pl in load_json_dict_list(region_dir / "PrefixLists.json", "PrefixLists"):
        raw_cidrs = pl.get("Cidrs")
        cidrs = [
            c
            for c in (raw_cidrs if isinstance(raw_cidrs, list) else [])
            if isinstance(c, str)
        ]
        pl_id = json_str(pl.get("PrefixListId"))
        svc = json_str(pl.get("PrefixListName")) or json_str(pl.get("ServiceName"))
        if pl_id and cidrs:
            pl_by_id[pl_id] = cidrs
        if svc and cidrs:
            pl_by_service[svc] = cidrs
    return pl_by_id, pl_by_service


def _convert_aws_route(
    route: JsonValue,
    pl_by_id: dict[str, list[str]],
) -> list[JsonValue]:
    if not isinstance(route, dict) or route.get("State") == "blackhole":
        return []
    pl_ref = route.get("DestinationPrefixListId")
    gw_ref = route.get("GatewayId")
    if (
        isinstance(pl_ref, str)
        and pl_ref in pl_by_id
        and isinstance(gw_ref, str)
        and gw_ref.startswith("vpce-")
    ):
        return [
            {"DestinationCidrBlock": pl_cidr, "VpcEndpointId": gw_ref}
            for pl_cidr in pl_by_id[pl_ref]
        ]
    dst = route.get("DestinationCidrBlock")
    if not isinstance(dst, str):
        return []
    ro: JsonObject = {"DestinationCidrBlock": dst}
    target_keys = (
        "GatewayId",
        "NatGatewayId",
        "TransitGatewayId",
        "VpcPeeringConnectionId",
        "NetworkInterfaceId",
    )
    for key in target_keys:
        val = route.get(key)
        if isinstance(val, str):
            ro[key] = val
    if isinstance(gw_ref, str) and gw_ref.startswith("vpce-"):
        ro["VpcEndpointId"] = gw_ref
        ro.pop("GatewayId", None)
    return [ro]


def _rtb_subnet_ids(
    rtb: JsonObject,
    vpc_id: str,
    subnets: list[JsonObject],
    explicit_subs: set[str],
) -> list[JsonValue]:
    assocs = rtb.get("Associations")
    sub_ids: list[JsonValue] = []
    is_main = False
    if isinstance(assocs, list):
        for assoc in assocs:
            if not isinstance(assoc, dict):
                continue
            is_main = is_main or assoc.get("Main") is True
            sub_val = assoc.get("SubnetId")
            if isinstance(sub_val, str):
                sub_ids.append(sub_val)
    if is_main and not sub_ids:
        sub_ids.extend(
            sub["SubnetId"]
            for sub in subnets
            if sub.get("VpcId") == vpc_id
            and json_str(sub.get("SubnetId")) not in explicit_subs
        )
    return sub_ids


def _parse_aws_route_tables(
    region_dir: Path,
    subnets: list[JsonObject],
    pl_by_id: dict[str, list[str]],
) -> list[JsonValue]:
    raw_rtbs = load_json_dict_list(region_dir / "RouteTables.json", "RouteTables")
    explicit_subs: set[str] = set()
    for rtb in raw_rtbs:
        assocs = rtb.get("Associations")
        if isinstance(assocs, list):
            explicit_subs.update(
                json_str(assoc.get("SubnetId"))
                for assoc in assocs
                if isinstance(assoc, dict) and isinstance(assoc.get("SubnetId"), str)
            )
    rtbs: list[JsonValue] = []
    for rtb in raw_rtbs:
        vpc_id = json_str(rtb.get("VpcId"))
        routes_out: list[JsonValue] = []
        r_list = rtb.get("Routes")
        if isinstance(r_list, list):
            for route in r_list:
                routes_out.extend(_convert_aws_route(route, pl_by_id))
        rtb_obj: JsonObject = {
            "RouteTableId": json_str(rtb.get("RouteTableId")),
            "VpcId": vpc_id,
            "SubnetIds": _rtb_subnet_ids(rtb, vpc_id, subnets, explicit_subs),
            "Routes": routes_out,
        }
        rtbs.append(rtb_obj)
    return rtbs


def _parse_nacl_entry(entry: JsonValue) -> JsonObject | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("CidrBlock"), str):
        return None
    eo: JsonObject = {
        "RuleNumber": json_int(entry.get("RuleNumber"), 32767),
        "Protocol": json_str(entry.get("Protocol")) or "-1",
        "RuleAction": json_str(entry.get("RuleAction")) or "deny",
        "Egress": bool(entry.get("Egress")),
        "CidrBlock": entry["CidrBlock"],
    }
    pr = entry.get("PortRange")
    if isinstance(pr, dict):
        if isinstance(pr.get("From"), int):
            eo["FromPort"] = pr["From"]
        if isinstance(pr.get("To"), int):
            eo["ToPort"] = pr["To"]
    return eo


def _parse_aws_nacls(region_dir: Path) -> list[JsonValue]:
    nacls: list[JsonValue] = []
    for nacl in load_json_dict_list(region_dir / "NetworkAcls.json", "NetworkAcls"):
        assocs = nacl.get("Associations")
        sub_ids: list[JsonValue] = [
            assoc["SubnetId"]
            for assoc in (assocs if isinstance(assocs, list) else [])
            if isinstance(assoc, dict) and isinstance(assoc.get("SubnetId"), str)
        ]
        ents = nacl.get("Entries")
        entries_out: list[JsonValue] = [
            eo
            for item in (ents if isinstance(ents, list) else [])
            if (eo := _parse_nacl_entry(item)) is not None
        ]
        nacl_obj: JsonObject = {
            "NetworkAclId": json_str(nacl.get("NetworkAclId")),
            "VpcId": json_str(nacl.get("VpcId")),
            "SubnetIds": sub_ids,
            "Entries": entries_out,
        }
        nacls.append(nacl_obj)
    return nacls


def _build_sg_rule(
    proto: str,
    target_key: str,
    target_val: str,
    fp: int | None,
    tp: int | None,
) -> JsonObject:
    rule: JsonObject = {"IpProtocol": proto, target_key: target_val}
    if fp is not None:
        rule["FromPort"] = fp
    if tp is not None:
        rule["ToPort"] = tp
    return rule


def _convert_sg_perms(perms: JsonValue) -> list[JsonValue]:
    if not isinstance(perms, list):
        return []
    out_rules: list[JsonValue] = []
    for perm in perms:
        if not isinstance(perm, dict):
            continue
        proto = json_str(perm.get("IpProtocol")) or "-1"
        fp_raw = perm.get("FromPort")
        tp_raw = perm.get("ToPort")
        fp = (
            fp_raw if isinstance(fp_raw, int) and not isinstance(fp_raw, bool) else None
        )
        tp = (
            tp_raw if isinstance(tp_raw, int) and not isinstance(tp_raw, bool) else None
        )
        ip_ranges = perm.get("IpRanges")
        if isinstance(ip_ranges, list):
            out_rules.extend(
                _build_sg_rule(proto, "CidrIp", json_str(ir.get("CidrIp")), fp, tp)
                for ir in ip_ranges
                if isinstance(ir, dict) and isinstance(ir.get("CidrIp"), str)
            )
        ug_pairs = perm.get("UserIdGroupPairs")
        if isinstance(ug_pairs, list):
            out_rules.extend(
                _build_sg_rule(
                    proto, "SourceSecurityGroupId", json_str(ug.get("GroupId")), fp, tp
                )
                for ug in ug_pairs
                if isinstance(ug, dict) and isinstance(ug.get("GroupId"), str)
            )
    return out_rules


def _parse_aws_security_groups(region_dir: Path) -> list[JsonValue]:
    sgs: list[JsonValue] = []
    for sg in load_json_dict_list(region_dir / "SecurityGroups.json", "SecurityGroups"):
        sg_obj: JsonObject = {
            "GroupId": json_str(sg.get("GroupId")),
            "VpcId": json_str(sg.get("VpcId")),
            "Ingress": _convert_sg_perms(sg.get("IpPermissions")),
        }
        egress = _convert_sg_perms(sg.get("IpPermissionsEgress"))
        if egress:
            sg_obj["Egress"] = egress
        sgs.append(sg_obj)
    return sgs


def _eni_attachment_fields(ni: JsonObject) -> tuple[str | None, int | None, str]:
    att = ni.get("Attachment")
    inst_id: str | None = None
    dev_idx: int | None = None
    if isinstance(att, dict):
        raw_inst = att.get("InstanceId")
        if isinstance(raw_inst, str):
            inst_id = raw_inst
        raw_idx = att.get("DeviceIndex")
        if isinstance(raw_idx, int) and not isinstance(raw_idx, bool):
            dev_idx = raw_idx
    assoc = ni.get("Association")
    pub_ip = json_str(assoc.get("PublicIp")) if isinstance(assoc, dict) else ""
    return inst_id, dev_idx, pub_ip


def _parse_aws_enis(
    region_dir: Path,
    ip_owner_map: dict[str, tuple[str, str]],
) -> tuple[list[JsonValue], dict[str, str]]:
    enis_out: list[JsonValue] = []
    vpce_eni_ip_by_id: dict[str, str] = {}
    for ni in load_json_dict_list(
        region_dir / "NetworkInterfaces.json", "NetworkInterfaces"
    ):
        status = json_str(ni.get("Status")) or "in-use"
        if_type = json_str(ni.get("InterfaceType"))
        ni_id = json_str(ni.get("NetworkInterfaceId"))
        ni_sub = json_str(ni.get("SubnetId"))
        ni_priv = json_str(ni.get("PrivateIpAddress"))
        if (
            status not in {"in-use", "available"}
            or if_type == "nat_gateway"
            or not (ni_id and ni_sub and ni_priv)
        ):
            continue
        if if_type == "vpc_endpoint":
            vpce_eni_ip_by_id[ni_id] = ni_priv
            continue
        inst_id_ref, dev_idx_ref, ni_pub = _eni_attachment_fields(ni)
        owner_id = inst_id_ref or ni_id
        ip_owner_map.setdefault(ni_priv, (owner_id, ni_pub))
        if ni_pub:
            ip_owner_map.setdefault(ni_pub, (owner_id, ni_pub))
        eni_entry: JsonObject = {
            "NetworkInterfaceId": ni_id,
            "SubnetId": ni_sub,
            "PrivateIp": ni_priv,
            "SecurityGroupIds": _group_ids_field(ni, "Groups"),
        }
        if isinstance(ni.get("VpcId"), str):
            eni_entry["VpcId"] = ni["VpcId"]
        if inst_id_ref:
            eni_entry["InstanceId"] = inst_id_ref
        if dev_idx_ref is not None:
            eni_entry["DeviceIndex"] = dev_idx_ref
        if ni_pub:
            eni_entry["PublicIp"] = ni_pub
        enis_out.append(eni_entry)
    return enis_out, vpce_eni_ip_by_id


def _parse_instance_nis(
    inst: JsonObject,
    iid: str,
    default_sub: str,
    ip_owner_map: dict[str, tuple[str, str]],
) -> tuple[list[JsonObject], str]:
    nis_raw = inst.get("NetworkInterfaces")
    if not isinstance(nis_raw, list):
        return [], ""
    nis_out: list[JsonObject] = []
    found_pub = ""
    for idx_ni, ni in enumerate(nis_raw):
        if not isinstance(ni, dict):
            continue
        ni_id = json_str(ni.get("NetworkInterfaceId")) or f"eni-{idx_ni}"
        ni_sub = json_str(ni.get("SubnetId")) or default_sub
        ni_priv = json_str(ni.get("PrivateIpAddress"))
        _inst_ref, dev_idx_opt, ni_pub = _eni_attachment_fields(ni)
        if ni_priv:
            ip_owner_map[ni_priv] = (iid, ni_pub)
        if ni_pub:
            ip_owner_map[ni_pub] = (iid, ni_pub)
            found_pub = found_pub or ni_pub
        nis_out.append(
            {
                "NetworkInterfaceId": ni_id,
                "SubnetId": ni_sub,
                "PrivateIp": ni_priv,
                "DeviceIndex": idx_ni if dev_idx_opt is None else dev_idx_opt,
                "SecurityGroupIds": _group_ids_field(ni, "Groups"),
            }
        )
    return nis_out, found_pub


def _convert_single_instance(
    inst: JsonValue,
    ip_owner_map: dict[str, tuple[str, str]],
) -> JsonObject | None:
    if not isinstance(inst, dict):
        return None
    state = inst.get("State")
    if isinstance(state, dict) and state.get("Name") not in {None, "running"}:
        return None
    iid = json_str(inst.get("InstanceId"))
    sub_id = json_str(inst.get("SubnetId"))
    priv_ip = json_str(inst.get("PrivateIpAddress"))
    pub_ip = json_str(inst.get("PublicIpAddress"))
    nis_dicts, ni_pub = _parse_instance_nis(inst, iid, sub_id, ip_owner_map)
    pub_ip = pub_ip or ni_pub
    if not priv_ip and nis_dicts:
        priv_ip = json_str(nis_dicts[0].get("PrivateIp"))
        sub_id = json_str(nis_dicts[0].get("SubnetId")) or sub_id
    if not (iid and sub_id and priv_ip):
        return None
    ip_owner_map[priv_ip] = (iid, pub_ip)
    if pub_ip:
        ip_owner_map[pub_ip] = (iid, pub_ip)
    inst_obj: JsonObject = {
        "InstanceId": iid,
        "SubnetId": sub_id,
        "PrivateIp": priv_ip,
        "SecurityGroupIds": _group_ids_field(inst, "SecurityGroups"),
    }
    if pub_ip:
        inst_obj["PublicIp"] = pub_ip
    if len(nis_dicts) > 1:
        nis_vals: list[JsonValue] = list(nis_dicts)
        inst_obj["NetworkInterfaces"] = nis_vals
    return inst_obj


def _parse_aws_instances(
    region_dir: Path,
    ip_owner_map: dict[str, tuple[str, str]],
) -> list[JsonValue]:
    instances: list[JsonValue] = []
    for res in load_json_dict_list(region_dir / "Reservations.json", "Reservations"):
        inst_list = res.get("Instances")
        if not isinstance(inst_list, list):
            continue
        for inst in inst_list:
            conv = _convert_single_instance(inst, ip_owner_map)
            if conv is not None:
                instances.append(conv)
    return instances


def _parse_aws_peering(region_dir: Path) -> list[JsonValue]:
    pcxs: list[JsonValue] = []
    for pcx in load_json_dict_list(
        region_dir / "VpcPeeringConnections.json", "VpcPeeringConnections"
    ):
        status = pcx.get("Status")
        if isinstance(status, dict) and status.get("Code") not in {None, "active"}:
            continue
        req = pcx.get("RequesterVpcInfo")
        acc = pcx.get("AccepterVpcInfo")
        if isinstance(req, dict) and isinstance(acc, dict):
            pcx_obj: JsonObject = {
                "VpcPeeringConnectionId": json_str(pcx.get("VpcPeeringConnectionId")),
                "RequesterVpcId": json_str(req.get("VpcId")),
                "AccepterVpcId": json_str(acc.get("VpcId")),
            }
            pcxs.append(pcx_obj)
    return pcxs


def _parse_aws_endpoints(
    region_dir: Path,
    pl_by_service: dict[str, list[str]],
    vpce_eni_ip_by_id: dict[str, str],
    ip_owner_map: dict[str, tuple[str, str]],
) -> list[JsonValue]:
    vpces: list[JsonValue] = []
    for ep in load_json_dict_list(region_dir / "VpcEndpoints.json", "VpcEndpoints"):
        if (json_str(ep.get("State")) or "available") not in {"available", ""}:
            continue
        svc = json_str(ep.get("ServiceName"))
        ep_id = json_str(ep.get("VpcEndpointId"))
        ep_obj: JsonObject = {
            "VpcEndpointId": ep_id,
            "VpcId": json_str(ep.get("VpcId")),
            "ServiceName": svc,
            "EndpointType": json_str(ep.get("VpcEndpointType")) or "Gateway",
            "SubnetIds": _str_list_field(ep, "SubnetIds"),
            "RouteTableIds": _str_list_field(ep, "RouteTableIds"),
        }
        svc_cidrs = pl_by_service.get(svc)
        if svc_cidrs:
            cidr_vals: list[JsonValue] = list(svc_cidrs)
            ep_obj["TargetServiceCidrs"] = cidr_vals
        for nid in _str_list_field(ep, "NetworkInterfaceIds"):
            if isinstance(nid, str) and nid in vpce_eni_ip_by_id:
                ep_ip = vpce_eni_ip_by_id[nid]
                ep_obj["PrivateIp"] = ep_ip
                ip_owner_map.setdefault(ep_ip, (ep_id, ""))
                break
        ep_sgs = _group_ids_field(ep, "Groups")
        if ep_sgs:
            ep_obj["SecurityGroupIds"] = ep_sgs
        vpces.append(ep_obj)
    return vpces


def convert_aws_region_dir(
    region_dir: Path,
) -> tuple[JsonObject, dict[str, tuple[str, str]]]:
    """Convert one `aws_configs/<region>/` folder into an `AwsSnapshot` dict and IP map."""
    aws_out: JsonObject = {}
    ip_owner_map: dict[str, tuple[str, str]] = {}

    subnets_val, subnets_dict = _parse_aws_subnets(region_dir)
    igws, ngws = _parse_aws_igws_and_ngws(region_dir)
    pl_by_id, pl_by_service = _parse_aws_prefix_lists(region_dir)
    enis_out, vpce_eni_ips = _parse_aws_enis(region_dir, ip_owner_map)

    sections: tuple[tuple[str, list[JsonValue]], ...] = (
        ("Vpcs", _parse_aws_vpcs(region_dir)),
        ("Subnets", subnets_val),
        ("InternetGateways", igws),
        ("NatGateways", ngws),
        ("RouteTables", _parse_aws_route_tables(region_dir, subnets_dict, pl_by_id)),
        ("NetworkAcls", _parse_aws_nacls(region_dir)),
        ("SecurityGroups", _parse_aws_security_groups(region_dir)),
        ("NetworkInterfaces", enis_out),
        ("Instances", _parse_aws_instances(region_dir, ip_owner_map)),
        ("VpcPeeringConnections", _parse_aws_peering(region_dir)),
        (
            "VpcEndpoints",
            _parse_aws_endpoints(region_dir, pl_by_service, vpce_eni_ips, ip_owner_map),
        ),
    )
    for key, items in sections:
        if items:
            aws_out[key] = items

    return aws_out, ip_owner_map


def _merge_aws_region_into(dst: JsonObject, src: JsonObject) -> None:
    for key, val in src.items():
        if isinstance(val, list):
            existing = dst.get(key)
            if isinstance(existing, list):
                existing.extend(val)
            else:
                dst[key] = list(val)
        elif key not in dst:
            dst[key] = val


def _has_unsupported_aws_gateways(region_dirs: list[Path]) -> bool:
    for rdir in region_dirs:
        if load_json_dict_list(rdir / "LoadBalancers.json", "LoadBalancers"):
            return True
        for fname, key in (
            ("TransitGateways.json", "TransitGateways"),
            ("VpnConnections.json", "VpnConnections"),
        ):
            if any(
                (json_str(item.get("State")) or "available")
                not in {"deleted", "deleting"}
                for item in load_json_dict_list(rdir / fname, key)
            ):
                return True
    return False


def _parse_probe_file(
    pfile: Path,
    source_node: str,
    src_ip: str,
) -> JsonObject | None:
    contents = pfile.read_text(encoding="utf-8", errors="replace")
    cmd = pfile.stem.replace("_", " ")
    if "ping statistics" in contents:
        rx_m = re.search(
            r"packets transmitted,\s*(\d+)(?:\s+packets)?\s+received", contents
        )
        ip_m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3})\)", contents)
        if not (rx_m and ip_m) or ip_m.group(1) == src_ip:
            return None
        return {
            "source_node": source_node,
            "src_ip": src_ip,
            "dst_ip": ip_m.group(1),
            "protocol": "icmp",
            "expected_success": int(rx_m.group(1)) > 0,
            "command": cmd,
            "raw_output": contents[:MAX_EMBEDDED_CLI_BYTES],
        }
    if "Nmap scan report" in contents:
        nm = re.search(r"(\d+)/(tcp|udp)\s+(\S+)", contents)
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", contents)
        if not (nm and ip_m) or ip_m.group(1) == src_ip:
            return None
        return {
            "source_node": source_node,
            "src_ip": src_ip,
            "dst_ip": ip_m.group(1),
            "protocol": nm.group(2),
            "dst_port": int(nm.group(1)),
            "expected_success": nm.group(3) in {"open", "closed"},
            "command": cmd,
            "raw_output": contents[:MAX_EMBEDDED_CLI_BYTES],
        }
    return None


def _collect_aws_probes(
    show_dir: Path,
    ip_owner_map: dict[str, tuple[str, str]],
    sickbay: list[SickbayRule],
) -> list[JsonValue]:
    if not show_dir.is_dir():
        return []
    probes: list[JsonValue] = []
    for src_dir in sorted(p for p in show_dir.iterdir() if p.is_dir()):
        src_ip = src_dir.name
        if is_dont_run(src_ip, "test_connectivity", sickbay):
            continue
        source_node = (
            "internet"
            if src_ip == "8.8.8.8"
            else (ip_owner_map[src_ip][0] if src_ip in ip_owner_map else "")
        )
        if not source_node:
            continue
        for pfile in sorted(src_dir.glob("*.txt")):
            probe = _parse_probe_file(pfile, source_node, src_ip)
            if probe is not None:
                probes.append(probe)
    return probes


def _build_aws_snapshot(
    accounts_root: Path,
    region_dirs: list[Path],
) -> tuple[JsonObject | None, dict[str, tuple[str, str]]]:
    ip_owner_map: dict[str, tuple[str, str]] = {}
    aws_snapshot: JsonObject = {"SynthesizeInternet": True}
    if accounts_root.is_dir():
        accounts_list: list[JsonValue] = []
        for acct_dir in sorted(p for p in accounts_root.iterdir() if p.is_dir()):
            acct_merged: JsonObject = {"AccountId": acct_dir.name}
            for rdir in sorted(p for p in acct_dir.iterdir() if p.is_dir()):
                r_obj, r_ips = convert_aws_region_dir(rdir)
                _merge_aws_region_into(acct_merged, r_obj)
                ip_owner_map.update(r_ips)
            if len(acct_merged) > 1:
                accounts_list.append(acct_merged)
        if not accounts_list:
            return None, ip_owner_map
        aws_snapshot["Accounts"] = accounts_list
        return aws_snapshot, ip_owner_map

    for rdir in region_dirs:
        r_obj, r_ips = convert_aws_region_dir(rdir)
        _merge_aws_region_into(aws_snapshot, r_obj)
        ip_owner_map.update(r_ips)
    return aws_snapshot, ip_owner_map


def serialize_sickbay(sickbay: list[SickbayRule]) -> list[JsonValue]:
    """Serialize `SickbayRule` entries into JSON-compatible dicts."""
    out: list[JsonValue] = []
    for rule in sickbay:
        entry: JsonObject = {
            "hostname": rule.hostname_pattern,
            "test_name": rule.test_name,
            "skip_type": rule.skip_type,
            "reason": rule.reason,
        }
        out.append(entry)
    return out


def convert_aws_lab(lab_dir: Path, sickbay: list[SickbayRule]) -> JsonObject | None:
    """Convert a pure AWS `batfish/lab-validation` snapshot into a Schema v1 scenario."""
    aws_root = lab_dir / "aws_configs"
    if not aws_root.is_dir():
        return None
    accounts_root = aws_root / "accounts"
    region_dirs = (
        [
            rdir
            for acct in sorted(p for p in accounts_root.iterdir() if p.is_dir())
            for rdir in sorted(p for p in acct.iterdir() if p.is_dir())
        ]
        if accounts_root.is_dir()
        else sorted(
            p for p in aws_root.iterdir() if p.is_dir() and p.name != "accounts"
        )
    )
    if not region_dirs or _has_unsupported_aws_gateways(region_dirs):
        return None

    aws_snapshot, ip_owner_map = _build_aws_snapshot(accounts_root, region_dirs)
    if aws_snapshot is None:
        return None

    probes = _collect_aws_probes(lab_dir / "show", ip_owner_map, sickbay)
    lab_name = lab_dir.name
    provenance: JsonObject = {
        "source": "batfish/lab-validation",
        "license": "Apache-2.0",
        "upstream_ref": f"snapshots/{lab_name}",
        "sickbay": serialize_sickbay(sickbay),
    }
    cloud_obj: JsonObject = {"aws_json": aws_snapshot}
    empty_devices: list[JsonValue] = []
    smoke_params: JsonObject = {}
    smoke_expect: JsonObject = {"mode": "subset", "min_rows": 1}
    smoke_check: JsonObject = {
        "question": "node_properties",
        "params": smoke_params,
        "expect": smoke_expect,
    }
    checks_list: list[JsonValue] = [smoke_check]
    scenario: JsonObject = {
        "schema_version": SCHEMA_VERSION,
        "name": f"lv_{lab_name}",
        "description": (
            f"Live AWS cloud scenario converted from batfish/lab-validation "
            f"'snapshots/{lab_name}' with captured ping/nmap connectivity probes."
        ),
        "provenance": provenance,
        "require_identical_neutral_emit": False,
        "cloud": cloud_obj,
        "devices": empty_devices,
        "checks": checks_list,
    }
    if probes:
        scenario["connectivity_probes"] = probes
    return scenario
