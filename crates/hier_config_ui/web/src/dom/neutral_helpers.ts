import {
  asArray,
  asRecordArray,
  asRecordOrNull,
  asStringArray,
  type BucketDef,
  escapeHtml,
  formatRedacted,
  getProp,
  getRec,
  isEmptyVal,
  isRecord,
  type JsonObj,
  objEntries,
  objKeys,
  objValues,
  pill,
  type RenderCtx,
  str,
  type UsageIndex,
  type VlanIfaceItem,
  type VlanInterfaceAssoc,
} from "./types";

export const drillChip = (
  kind: string,
  name: string,
  label?: unknown,
  extraCls = "",
  device = "",
  extra = "",
): string => {
  const devAttr = device ? ` data-drill-device="${escapeHtml(device)}"` : "";
  const extraAttr = extra ? ` data-drill-extra="${escapeHtml(extra)}"` : "";
  return `<button type="button" class="drill-chip mono${extraCls ? ` ${extraCls}` : ""}" data-drill-kind="${escapeHtml(kind)}" data-drill-name="${escapeHtml(name)}"${devAttr}${extraAttr}>${escapeHtml(label ?? name)}</button>`;
};

export const REF_KEY_KINDS: Record<string, string> = {
  vrf: "vrf",
  session_vrf: "vrf",
  set_next_vrf: "vrf",
  keepalive_vrf: "vrf",
  update_source: "interface",
  ntp_source_iface: "interface",
  source_interface: "interface",
  source_iface: "interface",
  syslog_source_iface: "interface",
  tacacs_source_interface: "interface",
  interface: "interface",
  ingress_iface: "interface",
  egress_iface: "interface",
  egress_interface: "interface",
  pim_local_interface: "interface",
  lag_parent: "interface",
  peer_link: "interface",
  local_interface: "interface",
  in_interface: "interface",
  out_interface: "interface",
  from_zone: "security_zone",
  to_zone: "security_zone",
  security_zone: "security_zone",
  zone: "security_zone",
  peer_group: "bgp_peer_group",
  bfd_profile: "bfd_profile",
  track_id: "track_object",
  track_object: "track_object",
  nat_pool: "nat_pool",
  lb_pool: "lb_pool",
  webfilter_profile: "webfilter_profile",
  import_policy: "route_policy",
  export_policy: "route_policy",
  route_map_in: "route_policy",
  route_map_out: "route_policy",
  default_originate_route_map: "route_policy",
  call_policy: "route_policy",
  match_route_map: "route_policy",
  prefix_list_in: "prefix_list",
  prefix_list_out: "prefix_list",
  distribute_list_in: "ipv4_acl",
  distribute_list_out: "ipv4_acl",
  filter_list_in: "as_path_list",
  filter_list_out: "as_path_list",
  ingress_ipv4_acl: "ipv4_acl",
  egress_ipv4_acl: "ipv4_acl",
  inbound_acl: "ipv4_acl",
  outbound_acl: "ipv4_acl",
  ingress_ipv6_acl: "ipv6_acl",
  egress_ipv6_acl: "ipv6_acl",
  ipv6_inbound_acl: "ipv6_acl",
  ipv6_outbound_acl: "ipv6_acl",
  host_protect_acl_v4: "ipv4_acl",
  host_protect_acl_v6: "ipv6_acl",
  acl_ipv4: "ipv4_acl",
  acl_ipv6: "ipv6_acl",
  acl_in_v4: "ipv4_acl",
  acl_in_v6: "ipv6_acl",
  boundary_acl: "ipv4_acl",
  ssm_policy_acl: "ipv4_acl",
  inline_acl: "ipv4_acl",
  source_filter_acl: "ipv4_acl",
  match_acl: "ipv4_acl",
  acl: "ipv4_acl",
  pbr_policy: "pbr_policy",
  policy_route_map: "pbr_policy",
  service_policy_in: "qos_policy_map",
  service_policy_out: "qos_policy_map",
  service_policy: "qos_policy_map",
  class_name: "qos_class_map",
  qos_class_map: "qos_class_map",
  access_vlan: "vlan",
  native_vlan: "vlan",
  voice_vlan: "vlan",
  vlan: "vlan",
  vlan_id: "vlan",
  vni: "vxlan_vni",
  device: "device",
  node: "device",
  hostname: "device",
};

export const LIST_REF_KEY_KINDS: Record<string, string> = {
  match_prefix_lists: "prefix_list",
  match_not_prefix_lists: "prefix_list",
  match_acls: "ipv4_acl",
  ingress_acls: "ipv4_acl",
  egress_acls: "ipv4_acl",
  match_ipv4_acls: "ipv4_acl",
  match_ipv6_acls: "ipv6_acl",
  match_communities: "community_list",
  match_as_path_lists: "as_path_list",
  match_policies: "route_policy",
  import_policy_chain: "route_policy",
  export_policy_chain: "route_policy",
  match_conditions: "route_condition",
  interfaces: "interface",
  member_interfaces: "interface",
  match_interfaces: "interface",
  passive_interfaces: "interface",
  active_interfaces: "interface",
  from_zones: "security_zone",
  to_zones: "security_zone",
  zones: "security_zone",
  applications: "app_group",
  src_object_groups: "object_group",
  dst_object_groups: "object_group",
};

// Bidirectional reverse-reference helpers (computed on-the-fly from single-source-of-truth NeutralConfig).
export const collectInterfaceZones = (
  neutral: JsonObj | null | undefined,
  ifaceName: string,
): string[] => {
  const out: string[] = [];
  const seen = new Set<string>();
  const ifaceZone = str(
    getProp(getRec(getRec(neutral, "interfaces")[ifaceName], "security"), "zone"),
  );
  if (ifaceZone) {
    seen.add(ifaceZone);
    out.push(ifaceZone);
  }
  for (const [zName, z] of objEntries(getRec(neutral, "security").security_zones)) {
    const zIfaces = getProp(z, "interfaces");
    if (Array.isArray(zIfaces) && zIfaces.includes(ifaceName) && !seen.has(zName)) {
      seen.add(zName);
      out.push(zName);
    }
  }
  return out;
};

export const collectLagMembers = (
  neutral: JsonObj | null | undefined,
  lagName: string,
): string[] => {
  const lagIdMatch = /(?:port-channel|po|ae|lag|bond|bundle-ether|eth-trunk)\s*(\d+)$/i.exec(
    lagName || "",
  );
  const lagNum = lagIdMatch ? Number(lagIdMatch[1]) : null;
  const members: string[] = [];
  for (const [iname, iface] of objEntries(neutral?.interfaces)) {
    if (iname === lagName) continue;
    const l2 = getRec(iface, "l2");
    if (
      l2.lag_parent === lagName ||
      (lagNum !== null && l2.channel_group !== undefined && Number(l2.channel_group) === lagNum)
    ) {
      members.push(iname);
    }
  }
  return members;
};

export const collectStructureCallers = (
  neutral: JsonObj | null | undefined,
  kind: string,
  name: string,
  dev: string,
): string[] => {
  const callers: string[] = [];
  const seen = new Set<string>();
  const add = (cKind: string, cName: string, label: string, cls = "", extra = ""): void => {
    const k = `${cKind}:${cName}:${label}`;
    if (seen.has(k)) return;
    seen.add(k);
    callers.push(drillChip(cKind, cName, label, cls, dev, extra));
  };
  const has = (arrVal: unknown): boolean => Array.isArray(arrVal) && arrVal.includes(name);
  for (const [iname, iface] of objEntries(neutral?.interfaces)) {
    const sec = getRec(iface, "security");
    const l3 = getRec(iface, "l3");
    if (kind === "ipv4_acl") {
      if (sec.ingress_ipv4_acl === name) add("interface", iname, `${iname} (in)`);
      if (sec.egress_ipv4_acl === name) add("interface", iname, `${iname} (out)`);
    } else if (kind === "ipv6_acl") {
      if (sec.ingress_ipv6_acl === name) add("interface", iname, `${iname} (in v6)`);
      if (sec.egress_ipv6_acl === name) add("interface", iname, `${iname} (out v6)`);
    } else if (
      (kind === "route_policy" || kind === "pbr_policy") &&
      (sec.pbr_policy === name || sec.ipv6_pbr_policy === name || l3.pbr_policy === name)
    ) {
      add("interface", iname, `${iname} (${sec.ipv6_pbr_policy === name ? "pbr6" : "pbr"})`);
    }
  }
  for (const [rpName, rp] of objEntries(getRec(neutral, "policy").route_policies)) {
    if (kind === "route_policy" && rpName === name) continue;
    for (const st of asRecordArray(getProp(rp, "statements"))) {
      if (kind === "prefix_list" && (has(st.match_prefix_lists) || has(st.match_not_prefix_lists)))
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
      if (kind === "community_list" && has(st.match_communities))
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
      if (kind === "as_path_list" && has(st.match_as_path_lists))
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
      if (
        (kind === "ipv4_acl" || kind === "ipv6_acl") &&
        (has(st.match_acls) || has(st.match_ipv4_acls) || has(st.match_ipv6_acls))
      )
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
      if (kind === "route_policy" && (st.call_policy === name || has(st.match_policies)))
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
      if (kind === "route_condition" && has(st.match_conditions))
        add("route_policy", rpName, `route-policy ${rpName}`, "policy-chip-route");
    }
  }
  asRecordArray(getRec(neutral, "routing").bgp_processes).forEach((proc, pIdx) => {
    const checkBgp = (
      objVal: unknown,
      cKind: string,
      cName: string,
      lbl: string,
      extra: string,
    ): void => {
      if (!isRecord(objVal)) return;
      const fields =
        kind === "route_policy"
          ? [
              "import_policy",
              "export_policy",
              "route_map_in",
              "route_map_out",
              "default_originate_route_map",
            ]
          : kind === "prefix_list"
            ? ["prefix_list_in", "prefix_list_out"]
            : kind === "ipv4_acl"
              ? ["distribute_list_in", "distribute_list_out"]
              : kind === "as_path_list"
                ? ["filter_list_in", "filter_list_out"]
                : [];
      if (
        fields.some((f) => objVal[f] === name) ||
        (kind === "route_policy" &&
          (has(objVal.import_policy_chain) || has(objVal.export_policy_chain)))
      ) {
        add(cKind, cName, lbl, "", extra);
      }
    };
    for (const [pgName, pg] of objEntries(proc.peer_groups)) {
      checkBgp(pg, "bgp_peer_group", pgName, `peer-group ${pgName}`, String(pIdx));
    }
    const nbrs = Array.isArray(proc.neighbors)
      ? asRecordArray(proc.neighbors)
      : objValues(proc.neighbors).filter(isRecord);
    nbrs.forEach((n, nIdx) => {
      const ip = str(n.peer_ip || n.ip || n.address);
      if (ip) checkBgp(n, "bgp_neighbor", ip, `BGP ${ip}`, `${pIdx}:${nIdx}`);
    });
  });
  if (kind === "object_group") {
    asRecordArray(getRec(neutral, "security").zone_policies).forEach((zp, idx) => {
      if (has(zp.src_object_groups) || has(zp.dst_object_groups)) {
        const zLbl = str(zp.name) || `Policy #${idx + 1}`;
        const fromZone = str(zp.from_zone);
        if (fromZone) add("security_zone", fromZone, `Zone Policy ${zLbl} (${fromZone})`);
        else callers.push(`<span class="pill mono">${escapeHtml(`Zone Policy ${zLbl}`)}</span>`);
      }
    });
  }
  if (kind === "prefix_list") {
    for (const [pbrName, pbr] of objEntries(getRec(neutral, "overlays").pbr_policies)) {
      if (asRecordArray(getProp(pbr, "entries")).some((e) => has(e.match_prefix_lists)))
        add("pbr_policy", pbrName, `PBR ${pbrName}`, "policy-chip-pbr");
    }
  }
  if (kind === "ipv4_acl" || kind === "ipv6_acl") {
    for (const [pbrName, pbr] of objEntries(getRec(neutral, "overlays").pbr_policies)) {
      if (
        asRecordArray(getProp(pbr, "entries")).some(
          (e) => e.match_acl === name || has(e.match_acls),
        )
      )
        add("pbr_policy", pbrName, `PBR ${pbrName}`, "policy-chip-pbr");
    }
    for (const [cmName, cm] of objEntries(getRec(neutral, "services").qos_class_maps)) {
      if (asRecordArray(getProp(cm, "clauses")).some((c) => c.acl === name || c.match_acl === name))
        add("qos_class_map", cmName, `Class-Map ${cmName}`, "policy-chip-qos");
    }
    asRecordArray(getRec(getRec(neutral, "management"), "access").vty_lines).forEach((vty, idx) => {
      if (
        vty.inbound_acl === name ||
        vty.outbound_acl === name ||
        vty.ipv6_inbound_acl === name ||
        vty.ipv6_outbound_acl === name
      ) {
        callers.push(
          `<span class="pill mono">${escapeHtml(`VTY ${str(vty.range, String(idx))}`)}</span>`,
        );
      }
    });
  }
  return callers;
};

export const PRIMARY_ITEM_KEYS: readonly string[] = [
  "address",
  "host",
  "ip",
  "peer_ip",
  "list_name",
  "name",
  "prefix",
  "device",
  "node",
  "interface",
  "scope",
  "id",
  "rule",
  "seq",
  "sequence",
];

export const isPrimitive = (v: unknown): boolean =>
  v === null || v === undefined || typeof v !== "object";

export const VLAN_CHIP_THRESHOLD = 12;
export const INLINE_VLAN_RANGE_LIMIT = 8;

export const compressVlanRanges = (vlans: unknown[]): [number, number][] => {
  const sorted = [
    ...new Set(vlans.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 4095)),
  ].sort((a, b) => a - b);
  const first = sorted[0];
  if (first === undefined) return [];
  const ranges: [number, number][] = [];
  let start = first;
  let end = first;
  for (let i = 1; i < sorted.length; i++) {
    const cur = sorted[i];
    if (cur === undefined) continue;
    if (cur === end + 1) end = cur;
    else {
      ranges.push([start, end]);
      start = cur;
      end = cur;
    }
  }
  ranges.push([start, end]);
  return ranges;
};

export const formatVlanRange = ([s, e]: [number, number]): string =>
  s === e ? String(s) : `${s}\u2013${e}`;

export const renderVlanSetHtml = (vlans: unknown[], dev = ""): string => {
  const sorted = [
    ...new Set(vlans.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 4095)),
  ].sort((a, b) => a - b);
  if (!sorted.length) return '<span class="muted">—</span>';
  if (sorted.length <= VLAN_CHIP_THRESHOLD) {
    return `<div class="sv-chips">${sorted.map((v) => drillChip("vlan", String(v), String(v), "", dev)).join("")}</div>`;
  }
  const ranges = compressVlanRanges(sorted);
  const pills = ranges
    .slice(0, INLINE_VLAN_RANGE_LIMIT)
    .map((r) => `<span class="pill mono">${escapeHtml(formatVlanRange(r))}</span>`)
    .join("");
  const cntLabel = `(${sorted.length.toLocaleString()} VLAN${sorted.length === 1 ? "" : "s"})`;
  const details =
    ranges.length > INLINE_VLAN_RANGE_LIMIT
      ? `<details class="stp-ranges-details"><summary class="muted" style="cursor:pointer;font-size:11px;">Show all ${ranges.length} ranges ${cntLabel}</summary><div class="mono" style="font-size:11px;margin-top:4px;word-break:break-word;">${escapeHtml(ranges.map(formatVlanRange).join(", "))}</div></details>`
      : "";
  return `<div class="stp-ranges-wrap"><div class="sv-chips">${pills}<span class="muted mono" style="font-size:11px;">${escapeHtml(cntLabel)}</span></div>${details}</div>`;
};

export const renderStpVlanPriorities = (prioMap: unknown, dev = ""): string => {
  if (!isRecord(prioMap)) return '<span class="muted">—</span>';
  const byPrio = new Map<number, number[]>();
  for (const [k, v] of Object.entries(prioMap)) {
    const vid = Number(k);
    const prio = Number(v);
    if (!(Number.isInteger(vid) && Number.isInteger(prio))) continue;
    const existing = byPrio.get(prio);
    if (existing) existing.push(vid);
    else byPrio.set(prio, [vid]);
  }
  if (!byPrio.size) return '<span class="muted">—</span>';
  const sortedPrios = [...byPrio.keys()].sort((a, b) => a - b);
  return (
    `<div class="stp-prio-groups" data-testid="stp-vlan-priorities">` +
    sortedPrios
      .map((prio) => {
        const vlans = byPrio.get(prio) || [];
        const [cls, tag] =
          prio <= 4096
            ? ["pill-ok", " · Root"]
            : prio === 8192
              ? ["pill-accent", " · Secondary"]
              : prio === 32768
                ? ["", " · Default"]
                : ["pill-warn", ""];
        return `<div class="stp-prio-row"><span class="pill${cls ? ` ${cls}` : ""} mono">Priority ${escapeHtml(prio)}${tag}</span>${renderVlanSetHtml(vlans, dev)}</div>`;
      })
      .join("") +
    `</div>`
  );
};

export const vlanSetContains = (allowed: unknown, vlanId: unknown): boolean => {
  const vid = Number(vlanId);
  if (!Number.isInteger(vid) || allowed === null || allowed === undefined) return false;
  if (typeof allowed === "number") return allowed === vid;
  if (typeof allowed === "string") {
    const s = allowed.trim().toLowerCase();
    if (!s || s === "none") return false;
    if (s === "all" || s === "any") return vid >= 1 && vid <= 4094;
    for (const tok of s.split(/[\s,]+/)) {
      if (!tok) continue;
      const m = tok.match(/^(\d+)\s*[-–]\s*(\d+)$/);
      if (m) {
        const lo = Number(m[1]);
        const hi = Number(m[2]);
        if (vid >= lo && vid <= hi) return true;
      } else if (Number(tok) === vid) {
        return true;
      }
    }
    return false;
  }
  if (Array.isArray(allowed)) {
    return allowed.some((item) => {
      if (typeof item === "number") return item === vid;
      if (typeof item === "string") return vlanSetContains(item, vid);
      if (Array.isArray(item) && item.length === 2)
        return vid >= Number(item[0]) && vid <= Number(item[1]);
      if (isRecord(item)) {
        const lo = Number(item.start ?? item.min ?? item.from ?? Number.NaN);
        const hi = Number(item.end ?? item.max ?? item.to ?? Number.NaN);
        if (Number.isInteger(lo) && Number.isInteger(hi)) return vid >= lo && vid <= hi;
      }
      return false;
    });
  }
  if (isRecord(allowed)) {
    if (allowed.all === true) return vid >= 1 && vid <= 4094;
    for (const key of ["ranges", "vlans", "items", "ids"]) {
      if (allowed[key] !== undefined && vlanSetContains(allowed[key], vid)) return true;
    }
  }
  return false;
};

export const isSviForVlan = (ifaceName: string, iface: JsonObj, vid: number): boolean => {
  const m = String(ifaceName || "")
    .trim()
    .match(/^(?:vlan|vl|vlanif|irb|bvi|bdi|ve|rvi|svi)[.\s/-]?0*(\d+)$/i);
  if (m && Number(m[1]) === vid) return true;
  return Number(getRec(iface, "l2").vlan_id) === vid && Boolean(iface.l3);
};

export const collectVlanInterfaces = (
  neutral: JsonObj | null | undefined,
  vlanId: unknown,
): VlanInterfaceAssoc => {
  const vid = Number(vlanId);
  const out: VlanInterfaceAssoc = {
    svi: [],
    access: [],
    voice: [],
    trunkNative: [],
    trunkAllowed: [],
    other: [],
    totalUnique: 0,
  };
  if (!Number.isInteger(vid)) return out;
  const seen = new Set<string>();
  const entries = objEntries(neutral?.interfaces).sort(([a], [b]) => a.localeCompare(b));
  for (const [name, iface] of entries) {
    if (!isRecord(iface)) continue;
    const l2 = getRec(iface, "l2");
    const svc = getRec(iface, "services");
    const mode = String(l2.mode || iface.switchport_mode || "").toLowerCase();
    const isTunnel = mode === "dot1q_tunnel" || mode === "dot1q-tunnel" || mode === "qinq";
    const accVlan = l2.access_vlan ?? iface.access_vlan;
    const voiceVlan = svc.voice_vlan ?? l2.voice_vlan ?? iface.voice_vlan;
    const natVlan = l2.native_vlan ?? iface.native_vlan;
    const allowed = l2.allowed_vlans ?? iface.allowed_vlans;
    const rewrite = l2.vlan_rewrite;
    const rewriteHit =
      isRecord(rewrite) &&
      [rewrite.vlan, rewrite.outer_vlan, rewrite.inner_vlan, rewrite.tag].some(
        (x) => Number(x) === vid,
      );

    let matched = false;
    if (isSviForVlan(name, iface, vid)) {
      out.svi.push({ name, iface });
      matched = true;
    }
    if (
      isTunnel &&
      (Number(accVlan) === vid || Number(natVlan) === vid || vlanSetContains(allowed, vid))
    ) {
      out.other.push({ name, iface, role: "dot1q-tunnel" });
      matched = true;
    } else {
      if (Number(accVlan) === vid) {
        out.access.push({ name, iface });
        matched = true;
      }
      if (Number(natVlan) === vid) {
        out.trunkNative.push({ name, iface });
        matched = true;
      }
      if (vlanSetContains(allowed, vid)) {
        out.trunkAllowed.push({ name, iface });
        matched = true;
      }
    }
    if (Number(voiceVlan) === vid) {
      out.voice.push({ name, iface });
      matched = true;
    }
    if (rewriteHit && !isTunnel) {
      out.other.push({ name, iface, role: "vlan-rewrite" });
      matched = true;
    }
    if (matched) seen.add(name);
  }
  out.totalUnique = seen.size;
  return out;
};

export const formatVlanUsageBadges = (assoc: VlanInterfaceAssoc): string => {
  const parts: string[] = [];
  if (assoc.svi.length)
    parts.push(
      `<span class="pill pill-ok mono" style="padding:1px 6px;font-size:10.5px;">SVI${assoc.svi.length > 1 ? ` (${assoc.svi.length})` : ""}</span>`,
    );
  if (assoc.access.length)
    parts.push(
      `<span class="pill pill-accent mono" style="padding:1px 6px;font-size:10.5px;">${assoc.access.length} access</span>`,
    );
  if (assoc.voice.length)
    parts.push(
      `<span class="pill pill-purple mono" style="padding:1px 6px;font-size:10.5px;">${assoc.voice.length} voice</span>`,
    );
  if (assoc.trunkNative.length)
    parts.push(
      `<span class="pill pill-warn mono" style="padding:1px 6px;font-size:10.5px;">${assoc.trunkNative.length} native</span>`,
    );
  if (assoc.trunkAllowed.length)
    parts.push(
      `<span class="pill mono" style="padding:1px 6px;font-size:10.5px;">${assoc.trunkAllowed.length} trunk</span>`,
    );
  if (assoc.other.length)
    parts.push(
      `<span class="pill mono" style="padding:1px 6px;font-size:10.5px;">${assoc.other.length} tunnel/other</span>`,
    );
  return parts.length
    ? `<div class="sv-chips">${parts.join("")}</div>`
    : '<span class="muted">—</span>';
};

export const renderVlanAssociatedInterfacesHtml = (
  neutral: JsonObj | null | undefined,
  vlanId: unknown,
  dev: string,
): string => {
  const assoc = collectVlanInterfaces(neutral, vlanId);
  if (!assoc.totalUnique) {
    return `<div class="nm-empty" data-testid="vlan-associated-interfaces">No interfaces on <span class="mono">${escapeHtml(dev || "this device")}</span> are associated with VLAN <span class="mono">${escapeHtml(vlanId)}</span>.</div>`;
  }
  const summaryPills = [
    assoc.svi.length ? pill(`SVI (${assoc.svi.length})`, "pill-ok mono") : "",
    assoc.access.length ? pill(`Access (${assoc.access.length})`, "pill-accent mono") : "",
    assoc.voice.length ? pill(`Voice (${assoc.voice.length})`, "pill-purple mono") : "",
    assoc.trunkNative.length
      ? pill(`Trunk Native (${assoc.trunkNative.length})`, "pill-warn mono")
      : "",
    assoc.trunkAllowed.length ? pill(`Trunk Allowed (${assoc.trunkAllowed.length})`, "mono") : "",
    assoc.other.length ? pill(`Other / Tunnel / QinQ (${assoc.other.length})`, "mono") : "",
  ]
    .filter(Boolean)
    .join("");

  const ifaceChip = ({ name, iface, role }: VlanIfaceItem): string => {
    const down = iface.enabled === false;
    const lbl = `${name}${role ? ` (${role})` : ""}${down ? " [down]" : ""}`;
    return drillChip("interface", name, lbl, down ? "policy-undef" : "", dev);
  };

  let groupsHtml = "";
  if (assoc.svi.length) {
    groupsHtml +=
      `<div class="vlan-role-group" data-vlan-role="svi"><div class="vlan-role-head"><span>SVI / L3 Interface</span><span class="pill pill-ok mono">${assoc.svi.length}</span></div>` +
      assoc.svi
        .map(({ name, iface }) => {
          const up = iface.enabled !== false;
          const l3 = getRec(iface, "l3");
          const ips = [
            ...asStringArray(l3.ipv4_addresses),
            ...asStringArray(l3.ipv6_addresses),
          ].join(", ");
          const vrf = str(l3.vrf);
          return (
            `<div class="vlan-svi-row">${drillChip("interface", name, name, "policy-chip-in", dev)}` +
            `${up ? pill("up", "pill-ok") : pill("down", "pill-err")}` +
            `${vrf && vrf !== "default" ? drillChip("vrf", vrf, `VRF ${vrf}`, "", dev) : pill("VRF default", "mono")}` +
            `${ips ? `<span class="mono" style="font-size:11.5px;">${escapeHtml(ips)}</span>` : '<span class="muted mono" style="font-size:11px;">no IP</span>'}` +
            `${iface.description ? `<span class="muted" style="font-size:11px;">— ${escapeHtml(iface.description)}</span>` : ""}</div>`
          );
        })
        .join("") +
      `</div>`;
  }

  const roleGroups: [string, string, VlanIfaceItem[], string][] = [
    ["access", "Access Ports", assoc.access, "pill-accent"],
    ["voice", "Voice VLAN Ports", assoc.voice, "pill-purple"],
    ["trunk_native", "Trunk Native VLAN Ports", assoc.trunkNative, "pill-warn"],
    ["trunk_allowed", "Trunk Allowed VLAN Ports", assoc.trunkAllowed, ""],
    ["other", "Other / Tunnel / QinQ Ports", assoc.other, ""],
  ];
  for (const [roleKey, title, items, badgeCls] of roleGroups) {
    if (!items.length) continue;
    groupsHtml +=
      `<div class="vlan-role-group" data-vlan-role="${roleKey}"><div class="vlan-role-head"><span>${escapeHtml(title)}</span><span class="pill${badgeCls ? ` ${badgeCls}` : ""} mono">${items.length}</span></div>` +
      `<div class="sv-chips">${items.map(ifaceChip).join("")}</div></div>`;
  }

  return (
    `<div class="nm-card" data-testid="vlan-associated-interfaces">` +
    `<div class="nm-card-title"><span>Associated Interfaces by Role</span><span class="pill pill-accent mono">${assoc.totalUnique} interface${assoc.totalUnique === 1 ? "" : "s"}</span></div>` +
    `<div class="sv-chips" style="margin-bottom:8px;">${summaryPills}</div>${groupsHtml}</div>`
  );
};

export const renderStructuredValue = (val: unknown, ctx: RenderCtx = {}, depth = 0): string => {
  const dev = ctx.device || "";
  const keySlug = String(ctx.key || "")
    .toLowerCase()
    .replace(/\s+/g, "_");
  if (val === null || val === undefined || val === "") return '<span class="muted">—</span>';
  if (keySlug === "vlan_priorities" && isRecord(val)) {
    return renderStpVlanPriorities(val, dev);
  }
  if (
    keySlug === "allowed_vlans" &&
    Array.isArray(val) &&
    val.length &&
    val.every((x) => Number.isInteger(Number(x)))
  ) {
    return renderVlanSetHtml(val, dev);
  }
  if (depth >= 6) {
    if (Array.isArray(val)) return pill(`${val.length} item(s)`, "mono");
    if (isRecord(val)) return pill(`${Object.keys(val).length} field(s)`, "mono");
    return formatRedacted(val);
  }
  if (typeof val === "boolean")
    return val ? '<span class="pill pill-ok">true</span>' : '<span class="pill">false</span>';
  if (typeof val === "number") {
    const refKind = REF_KEY_KINDS[keySlug];
    if (refKind === "vlan" && Number.isInteger(val) && val >= 1 && val <= 4094) {
      return drillChip("vlan", String(val), `VLAN ${val}`, "", dev);
    }
    if (refKind === "vxlan_vni" && Number.isInteger(val) && val > 0) {
      return drillChip("vxlan_vni", String(val), `VNI ${val}`, "", dev);
    }
    if (refKind === "track_object" && Number.isInteger(val)) {
      return drillChip("track_object", String(val), `Track ${val}`, "", dev);
    }
    return `<span class="mono">${escapeHtml(val)}</span>`;
  }
  if (typeof val === "string") {
    if (val.includes("<REDACTED>")) return formatRedacted(val);
    const refKind = REF_KEY_KINDS[keySlug];
    if (refKind && val !== "—" && val !== "default") {
      return drillChip(refKind, val, val, "", dev);
    }
    return formatRedacted(val);
  }
  if (Array.isArray(val)) {
    if (!val.length) return '<span class="muted">—</span>';
    if (val.every(isPrimitive)) {
      const listKind = LIST_REF_KEY_KINDS[keySlug];
      return (
        `<div class="sv-chips">` +
        val
          .map((item) => {
            const s = String(item ?? "");
            if (s.includes("<REDACTED>")) return formatRedacted(s);
            return listKind
              ? drillChip(listKind, s, s, "", dev)
              : `<span class="pill mono">${escapeHtml(s)}</span>`;
          })
          .join("") +
        `</div>`
      );
    }
    return (
      `<div class="sv-list">` +
      val
        .slice(0, 100)
        .map((item) => {
          if (!isRecord(item)) {
            return `<div class="sv-item">${renderStructuredValue(item, { device: dev }, depth + 1)}</div>`;
          }
          const pKey = PRIMARY_ITEM_KEYS.find(
            (k) =>
              item[k] !== undefined && item[k] !== null && item[k] !== "" && isPrimitive(item[k]),
          );
          const srcLine =
            typeof item.source_line === "string" && item.source_line.trim()
              ? item.source_line
              : null;
          const entries = Object.entries(item).filter(
            ([k, v]) =>
              k !== pKey && k !== "source_line" && v !== null && v !== undefined && v !== "",
          );
          const scalarBadges: string[] = [];
          const nestedRows: [string, unknown][] = [];
          entries.forEach(([k, v]) => {
            if (pKey && isPrimitive(v)) {
              const rendered = renderStructuredValue(v, { key: k, device: dev }, depth + 1);
              scalarBadges.push(
                `<span class="pill mono">${escapeHtml(k.replace(/_/g, " "))}: ${rendered}</span>`,
              );
            } else {
              nestedRows.push([k, v]);
            }
          });
          let h = `<div class="sv-item">`;
          if (pKey) {
            h += `<div class="sv-item-head"><span class="mono"><strong>${formatRedacted(item[pKey])}</strong></span>${scalarBadges.join("")}</div>`;
          }
          if (nestedRows.length) {
            h +=
              `<div class="sv-kv">` +
              nestedRows
                .map(
                  ([k, v]) =>
                    `<span class="kv-key">${escapeHtml(k.replace(/_/g, " "))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev }, depth + 1)}</span>`,
                )
                .join("") +
              `</div>`;
          }
          if (srcLine) h += `<div class="sv-source-line mono">${formatRedacted(srcLine)}</div>`;
          return `${h}</div>`;
        })
        .join("") +
      (val.length > 100
        ? `<span class="muted" style="font-size:11px;">… and ${val.length - 100} more item(s)</span>`
        : "") +
      `</div>`
    );
  }
  // Object / Map
  const entries = objEntries(val).filter(
    ([, v]) =>
      v !== null &&
      v !== undefined &&
      v !== "" &&
      !(Array.isArray(v) && !v.length) &&
      !(isRecord(v) && !Object.keys(v).length),
  );
  if (!entries.length) return '<span class="muted">—</span>';
  const allObjects = entries.every(([, v]) => isRecord(v));
  if (allObjects) {
    const mapKind =
      keySlug === "server_groups"
        ? "aaa_server_group"
        : keySlug === "peer_groups"
          ? "bgp_peer_group"
          : null;
    return (
      `<div class="sv-list">` +
      entries
        .map(([k, v]) => {
          const inner: JsonObj = {};
          for (const [ik, iv] of objEntries(v)) {
            if (!(ik === "name" && iv === k)) inner[ik] = iv;
          }
          const head = mapKind
            ? drillChip(mapKind, k, k, "", dev)
            : `<strong class="mono">${escapeHtml(k)}</strong>`;
          return `<div class="sv-subcard"><div class="sv-subcard-head">${head}</div>${renderStructuredValue(inner, { device: dev }, depth + 1)}</div>`;
        })
        .join("") +
      `</div>`
    );
  }
  return (
    `<div class="sv-kv">` +
    entries
      .map(
        ([k, v]) =>
          `<span class="kv-key">${escapeHtml(k.replace(/_/g, " "))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev }, depth + 1)}</span>`,
      )
      .join("") +
    `</div>`
  );
};

export const rawJsonStore = new Map<string, unknown>();
let rawJsonSeq = 0;
export const MAX_RAW_JSON_ENTRIES = 64;
export const registerRawJson = (val: unknown): string => {
  const id = String(++rawJsonSeq);
  rawJsonStore.set(id, val);
  if (rawJsonStore.size > MAX_RAW_JSON_ENTRIES) {
    const oldest = rawJsonStore.keys().next().value;
    if (oldest !== undefined) rawJsonStore.delete(oldest);
  }
  return id;
};
export const rawJsonToggle = (label: string, val: unknown, maxH = 220, marginTop = 6): string => {
  const id = registerRawJson(val);
  return (
    `<details class="sv-raw-toggle" data-raw-json-id="${id}" style="margin-top:${marginTop}px;"><summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Raw JSON: ${escapeHtml(label)}</summary>` +
    `<pre style="max-height:${maxH}px;margin-top:6px;"></pre></details>`
  );
};

export function bindRawJsonDelegation(): void {
  document.addEventListener(
    "toggle",
    (ev) => {
      const det = ev.target;
      if (!(det instanceof HTMLDetailsElement && det.dataset.rawJsonId)) return;
      const pre = det.querySelector("pre");
      if (!pre) return;
      if (det.open) {
        const val = rawJsonStore.get(det.dataset.rawJsonId);
        if (val !== undefined) {
          pre.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2);
        }
      } else {
        pre.textContent = "";
      }
    },
    true,
  );
}

export const kvEntriesFrom = (obj: unknown, skip: Set<string> | null = null): [string, unknown][] =>
  objEntries(obj)
    .filter(
      ([k, v]) =>
        !skip?.has(k) &&
        v !== null &&
        v !== undefined &&
        v !== "" &&
        !(Array.isArray(v) && !v.length),
    )
    .map(([k, v]) => [k.replace(/_/g, " "), v]);
export const chipsCard = (title: string, chips: string[], badgeCls = "pill-accent"): string =>
  chips.length
    ? `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill ${badgeCls} mono">${chips.length}</span></div><div class="sv-chips">${chips.join("")}</div></div>`
    : "";

export const renderJsonOrTextDetails = (raw: unknown, rawLabel = "details", dev = ""): string => {
  const rawStr = typeof raw === "string" ? raw.trim() : "";
  let parsed: unknown = null;
  if (raw && typeof raw === "object") parsed = raw;
  else if (rawStr && (rawStr.startsWith("{") || rawStr.startsWith("["))) {
    try {
      parsed = JSON.parse(rawStr) as unknown;
    } catch {}
  }
  if (parsed !== null) {
    return (
      `<div class="sv-root">${renderStructuredValue(parsed, { device: dev })}</div>` +
      rawJsonToggle(rawLabel, typeof raw === "string" ? raw : parsed, 220, 4)
    );
  }
  return rawStr
    ? `<div class="mono" style="font-size:12px;white-space:pre-wrap;">${formatRedacted(rawStr)}</div>`
    : `<div class="muted" style="font-size:12px;">No additional details.</div>`;
};

export const kvGrid = (entries: [string, unknown][], style = "", dev = ""): string => {
  const rows = entries.filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (!rows.length) return "";
  return (
    `<div class="kv-grid"${style ? ` style="${style}"` : ""}>` +
    rows
      .map(
        ([k, v]) =>
          `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev })}</span>`,
      )
      .join("") +
    `</div>`
  );
};

export const renderKvCard = (
  title: string,
  entries: [string, unknown][],
  badge = "",
  dev = "",
): string => {
  const grid = kvGrid(entries, "", dev);
  return grid
    ? `<div class="nm-card"><div class="nm-card-title"><span>${escapeHtml(title)}</span>${badge}</div>${grid}</div>`
    : "";
};

export const renderTable = (
  headers: string[],
  bodyHtml: string,
  maxH = 360,
  tableCls = "",
): string =>
  `<div class="table-wrap" style="max-height:${maxH}px;"><table${tableCls ? ` class="${tableCls}"` : ""}><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`;

export const collectInterfacePolicies = (iface: unknown, dev = ""): string[] => {
  const sec = getRec(iface, "security");
  const svc = getRec(iface, "services");
  const items: [string, unknown, string, string][] = [
    ["ipv4_acl", sec.ingress_ipv4_acl || sec.inbound_acl, "in: ", "policy-chip-in"],
    ["ipv4_acl", sec.egress_ipv4_acl || sec.outbound_acl, "out: ", "policy-chip-out"],
    ["ipv6_acl", sec.ingress_ipv6_acl || sec.ipv6_inbound_acl, "in6: ", "policy-chip-in"],
    ["ipv6_acl", sec.egress_ipv6_acl || sec.ipv6_outbound_acl, "out6: ", "policy-chip-out"],
    ["pbr_policy", sec.pbr_policy || sec.policy_route_map, "pbr: ", "policy-chip-pbr"],
    ["pbr_policy", sec.ipv6_pbr_policy, "pbr6: ", "policy-chip-pbr"],
    ["qos_policy_map", svc.service_policy_in, "qos-in: ", "policy-chip-qos"],
    ["qos_policy_map", svc.service_policy_out, "qos-out: ", "policy-chip-qos"],
    ["bfd_profile", getProp(iface, "bfd_profile") || svc.bfd_profile, "bfd: ", ""],
  ];
  return items
    .filter(([, name]) => Boolean(name))
    .map(([kind, name, prefix, cls]) => {
      const sName = str(name);
      return drillChip(kind, sName, `${prefix}${sName}`, cls, dev);
    });
};

export const getNacPolicy = (iface: unknown): JsonObj | null => {
  const nac = asRecordOrNull(getRec(iface, "protocols").nac_policy);
  return nac && Object.keys(nac).length > 0 ? nac : null;
};

export const collectNacInterfaces = (neutral: JsonObj | null | undefined): [string, JsonObj][] =>
  objEntries(neutral?.interfaces)
    .map(([name, iface]): [string, JsonObj | null] => [name, getNacPolicy(iface)])
    .filter((pair): pair is [string, JsonObj] => pair[1] !== null)
    .sort(([a], [b]) => a.localeCompare(b));

export const hasDeviceNac = (neutral: JsonObj | null | undefined): boolean => {
  const svc = getRec(neutral, "services");
  return Boolean(
    svc.nac_global_enabled === true ||
      objEntries(svc.nac_user_roles).length > 0 ||
      collectNacInterfaces(neutral).length > 0,
  );
};

export const nacModeSummaryLabel = (nac: JsonObj): string => {
  const parts: string[] = [];
  if (nac.dot1x_enabled === true) parts.push("802.1X");
  if (nac.mab_enabled === true) parts.push("MAB");
  if (typeof nac.host_mode === "string" && nac.host_mode) parts.push(nac.host_mode);
  return parts.length ? parts.join(" · ") : "NAC";
};

export const collectInterfaceNacBadges = (
  nac: JsonObj,
  nacRoleNames: Set<string>,
  dev = "",
): string[] => {
  const badges: string[] = [];
  const dot1x = nac.dot1x_enabled === true;
  const mab = nac.mab_enabled === true;
  if (dot1x) badges.push('<span class="pill pill-ok mono">802.1X</span>');
  if (mab) badges.push('<span class="pill pill-accent mono">MAB</span>');
  if (!(dot1x || mab)) badges.push('<span class="pill pill-purple mono">NAC</span>');
  if (typeof nac.host_mode === "string" && nac.host_mode) {
    badges.push(`<span class="pill pill-purple mono">${escapeHtml(nac.host_mode)}</span>`);
  }
  if (typeof nac.port_control === "string" && nac.port_control) {
    badges.push(`<span class="pill mono">ctrl: ${escapeHtml(nac.port_control)}</span>`);
  }
  if (nac.auth_vlan !== undefined && nac.auth_vlan !== null) {
    const s = str(nac.auth_vlan);
    badges.push(drillChip("vlan", s, `auth-vlan ${s}`, "", dev));
  }
  if (nac.unauth_vlan !== undefined && nac.unauth_vlan !== null) {
    const s = str(nac.unauth_vlan);
    badges.push(drillChip("vlan", s, `unauth-vlan ${s}`, "", dev));
  }
  for (const key of ["critical_auth_action", "server_alive_action"] as const) {
    const action = str(nac[key]);
    if (action && nacRoleNames.has(action)) {
      badges.push(drillChip("nac_user_role", action, `role: ${action}`, "pill-purple", dev));
    }
  }
  return badges;
};

export const renderInterfaceNacPolicyCard = (
  nac: JsonObj,
  neutral: JsonObj,
  dev: string,
): string => {
  const nacRolesRec = getRec(getRec(neutral, "services"), "nac_user_roles");
  const nacRoleNames = new Set(objKeys(nacRolesRec));
  const kvRows: [string, string][] = [];
  const handled = new Set<string>();
  const addBool = (key: string, label: string): void => {
    handled.add(key);
    if (typeof nac[key] === "boolean") {
      kvRows.push([label, nac[key] ? pill("Enabled", "pill-ok") : pill("Disabled")]);
    }
  };
  const addText = (key: string, label: string, suffix = ""): void => {
    handled.add(key);
    if (nac[key] !== undefined && nac[key] !== null && nac[key] !== "") {
      kvRows.push([label, `<span class="mono">${escapeHtml(nac[key])}${suffix}</span>`]);
    }
  };
  const addVlan = (key: string, label: string): void => {
    handled.add(key);
    if (nac[key] !== undefined && nac[key] !== null) {
      const s = str(nac[key]);
      kvRows.push([label, drillChip("vlan", s, `VLAN ${s}`, "", dev)]);
    }
  };
  const addAction = (key: string, label: string): void => {
    handled.add(key);
    const val = str(nac[key]);
    if (!val) return;
    kvRows.push([
      label,
      nacRoleNames.has(val)
        ? drillChip("nac_user_role", val, val, "pill-purple", dev)
        : `<span class="mono">${escapeHtml(val)}</span>`,
    ]);
  };
  const addList = (key: string, label: string): void => {
    handled.add(key);
    const arr = asStringArray(nac[key]);
    if (arr.length) {
      kvRows.push([
        label,
        `<div class="sv-chips">${arr.map((x) => `<span class="pill mono">${escapeHtml(x)}</span>`).join("")}</div>`,
      ]);
    }
  };

  addBool("dot1x_enabled", "802.1X");
  addBool("mab_enabled", "MAB");
  addText("port_control", "Port Control");
  addText("host_mode", "Host Mode");
  addList("auth_priority", "Auth Priority");
  addList("auth_order", "Auth Order");
  addVlan("auth_vlan", "Authorized VLAN");
  addVlan("unauth_vlan", "Unauthorized VLAN");
  addAction("critical_auth_action", "Critical Auth Action");
  addAction("server_alive_action", "Server Alive Action");
  addText("controlled_direction", "Controlled Direction");
  addText("reauth_period_secs", "Reauth Period", "s");
  addText("cached_reauth_period_secs", "Cached Reauth Period", "s");
  addBool("periodic_reauth", "Periodic Reauth");
  addBool("reauth_server", "AAA Server Reauth");
  addText("server_timeout_secs", "Server Timeout", "s");
  addText("tx_period_secs", "TX Period", "s");
  addText("supplicant_timeout_secs", "Supplicant Timeout", "s");
  addText("logoff_period_secs", "Logoff Period", "s");
  addText("quiet_period_secs", "Quiet Period", "s");
  addText("max_reauth_req", "Max Reauth Requests");
  addText("retries", "Retries");
  addText("client_limit", "Client Limit");
  addText("addr_limit", "MAC Addr Limit");

  for (const [k, v] of Object.entries(nac)) {
    if (handled.has(k) || isEmptyVal(v)) continue;
    kvRows.push([k.replace(/_/g, " "), renderStructuredValue(v, { device: dev, key: k })]);
  }

  const refRoleChips: string[] = [];
  const seenRoles = new Set<string>();
  const addRoleChip = (roleName: string, reason: string): void => {
    if (seenRoles.has(roleName)) return;
    seenRoles.add(roleName);
    refRoleChips.push(
      drillChip("nac_user_role", roleName, `${roleName} (${reason})`, "pill-purple", dev),
    );
  };
  for (const [k, tag] of [
    ["critical_auth_action", "critical-auth"],
    ["server_alive_action", "server-alive"],
  ] as const) {
    const action = str(nac[k]);
    if (action && nacRoleNames.has(action)) addRoleChip(action, tag);
  }
  const authVlanStr =
    nac.auth_vlan !== undefined && nac.auth_vlan !== null ? str(nac.auth_vlan) : "";
  const unauthVlanStr =
    nac.unauth_vlan !== undefined && nac.unauth_vlan !== null ? str(nac.unauth_vlan) : "";
  for (const [rName, rRaw] of objEntries(nacRolesRec)) {
    const rVlan = getProp(rRaw, "vlan_id");
    if (rVlan === undefined || rVlan === null) continue;
    const rVlanStr = str(rVlan);
    if (authVlanStr && rVlanStr === authVlanStr) addRoleChip(rName, `auth-vlan ${rVlanStr}`);
    else if (unauthVlanStr && rVlanStr === unauthVlanStr)
      addRoleChip(rName, `unauth-vlan ${rVlanStr}`);
  }

  const kvHtml = kvRows
    .map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${v}</span>`)
    .join("");
  const rolesBar = refRoleChips.length
    ? `<div style="margin-top:8px;"><div class="muted" style="font-size:11.5px;font-weight:600;margin-bottom:4px;">Referenced NAC User Roles</div><div class="sv-chips">${refRoleChips.join("")}</div></div>`
    : "";
  return (
    `<div class="nm-card" data-testid="interface-nac-policy">` +
    `<div class="nm-card-title"><span>NAC / 802.1X Policy</span><span class="pill pill-purple mono">${escapeHtml(nacModeSummaryLabel(nac))}</span></div>` +
    `<div class="sv-kv">${kvHtml}</div>${rolesBar}</div>`
  );
};

export const renderSecurityNacBanner = (
  neutral: JsonObj | null | undefined,
  dev: string,
): string => {
  const svc = getRec(neutral, "services");
  const nacGlobal = svc.nac_global_enabled === true;
  const nacRoles = objEntries(svc.nac_user_roles);
  const nacIfaces = collectNacInterfaces(neutral);
  if (!(nacGlobal || nacRoles.length || nacIfaces.length)) return "";

  const statusPill = nacGlobal
    ? '<span class="pill pill-ok">NAC Global: Enabled</span>'
    : '<span class="pill">NAC Global: Disabled</span>';
  const badges =
    `<span class="sv-chips">${statusPill}` +
    `<span class="pill pill-purple mono">${nacRoles.length} role${nacRoles.length === 1 ? "" : "s"}</span>` +
    `<span class="pill pill-accent mono">${nacIfaces.length} interface${nacIfaces.length === 1 ? "" : "s"}</span></span>`;
  const links = [
    `<button type="button" class="drill-chip mono pill-accent" data-nav-domain="services" data-nav-scroll="services-nac">Services → NAC ↗</button>`,
    `<button type="button" class="drill-chip mono" data-nav-domain="interfaces">Interfaces ↗</button>`,
    ...nacRoles
      .slice(0, 6)
      .map(([rName]) => drillChip("nac_user_role", rName, `role: ${rName}`, "pill-purple", dev)),
    ...nacIfaces.slice(0, 6).map(([ifName]) => drillChip("interface", ifName, ifName, "", dev)),
  ];
  return (
    `<div class="nm-card" data-testid="security-nac-banner">` +
    `<div class="nm-card-title"><span>Network Access Control (NAC / 802.1X)</span>${badges}</div>` +
    `<div class="sv-chips" style="align-items:center;">${links.join("")}</div></div>`
  );
};

export const collectBgpNeighborPolicies = (n: unknown, pgObj: unknown, dev = ""): string[] => {
  const chips: string[] = [];
  const seen = new Set<string>();
  const add = (
    kind: string,
    nameVal: unknown,
    prefix: string,
    cls: string,
    inherited = false,
  ): void => {
    const name = str(nameVal);
    if (!name) return;
    const sig = `${kind}:${prefix}:${name}`;
    if (!seen.has(sig)) {
      seen.add(sig);
      chips.push(drillChip(kind, name, `${prefix}${name}${inherited ? " (pg)" : ""}`, cls, dev));
    }
  };
  const scanObj = (obj: unknown, inherited: boolean, afTag = ""): void => {
    if (!isRecord(obj)) return;
    const t = afTag ? `[${afTag}] ` : "";
    const tuples: [string, unknown, string, string][] = [
      ["route_policy", obj.import_policy || obj.route_map_in, "in: ", "policy-chip-in"],
      ["route_policy", obj.export_policy || obj.route_map_out, "out: ", "policy-chip-out"],
      ["prefix_list", obj.prefix_list_in, "pl-in: ", "policy-chip-in"],
      ["prefix_list", obj.prefix_list_out, "pl-out: ", "policy-chip-out"],
      ["ipv4_acl", obj.distribute_list_in, "dl-in: ", "policy-chip-in"],
      ["ipv4_acl", obj.distribute_list_out, "dl-out: ", "policy-chip-out"],
      ["as_path_list", obj.filter_list_in, "fl-in: ", "policy-chip-in"],
      ["as_path_list", obj.filter_list_out, "fl-out: ", "policy-chip-out"],
      ["route_policy", obj.default_originate_route_map, "def-orig: ", "policy-chip-out"],
    ];
    for (const [kind, val, pfx, cls] of tuples) {
      add(kind, val, `${t}${pfx}`, cls, inherited);
    }
    for (const p of asArray(obj.import_policy_chain)) {
      add("route_policy", p, `${t}in: `, "policy-chip-in", inherited);
    }
    for (const p of asArray(obj.export_policy_chain)) {
      add("route_policy", p, `${t}out: `, "policy-chip-out", inherited);
    }
  };
  scanObj(n, false);
  for (const afMap of [getProp(n, "af_settings"), getProp(n, "address_families")]) {
    if (isRecord(afMap)) {
      for (const [af, cfg] of Object.entries(afMap)) {
        scanObj(cfg, false, af);
      }
    }
  }
  if (pgObj) scanObj(pgObj, true);
  return chips;
};

export const BUCKET_DRILL_KINDS: Record<string, string> = {
  route_policies: "route_policy",
  prefix_lists: "prefix_list",
  community_lists: "community_list",
  as_path_lists: "as_path_list",
  route_conditions: "route_condition",
  ipv4_acls: "ipv4_acl",
  ipv6_acls: "ipv6_acl",
  pbr_policies: "pbr_policy",
  qos_class_maps: "qos_class_map",
  qos_policy_maps: "qos_policy_map",
  network_object_groups: "object_group",
  service_object_groups: "object_group",
  security_zones: "security_zone",
  nat_pools: "nat_pool",
  application_groups: "app_group",
  webfilter_profiles: "webfilter_profile",
  lb_pools: "lb_pool",
  bfd_profiles: "bfd_profile",
};

export const renderRemainingKeysHtml = (data: unknown, handled: Set<string>, dev = ""): string => {
  if (!isRecord(data)) return "";
  return Object.entries(data)
    .filter(([k, v]) => !(handled.has(k) || isEmptyVal(v)))
    .map(([k, v]) => {
      const sub: [string, unknown][] = isRecord(v)
        ? Object.entries(v)
            .filter(([, sv]) => !isEmptyVal(sv))
            .map(([sk, sv]) => [sk.replace(/_/g, " "), sv])
        : [[k.replace(/_/g, " "), v]];
      return sub.length ? renderKvCard(k.replace(/_/g, " ").toUpperCase(), sub, "", dev) : "";
    })
    .filter(Boolean)
    .join("");
};

export const STRUCTURE_DRILL_MAP: Record<string, string> = {
  ipv4_acl: "ipv4_acl",
  ipv6_acl: "ipv6_acl",
  prefix_list: "prefix_list",
  route_policy: "route_policy",
  vrf: "vrf",
  vlan: "vlan",
  interface: "interface",
  network_object_group: "object_group",
  service_object_group: "object_group",
  community_list: "community_list",
  as_path_access_list: "as_path_list",
  nat_pool: "nat_pool",
  pbr_policy: "pbr_policy",
  security_zone: "security_zone",
  firewall_policy: "zone_policy",
  lb_pool: "lb_pool",
  virtual_server: "virtual_server",
  nac_user_role: "nac_user_role",
  route_condition: "route_condition",
  qos_class_map: "qos_class_map",
  qos_policy_map: "qos_policy_map",
  bfd_profile: "bfd_profile",
};

export const renderDormantStructuresHtml = (
  neutral: JsonObj | null | undefined,
  dev = "",
): string => {
  const items = asRecordArray(neutral?.dormant_structures);
  if (!items.length) return "";
  const rows = items
    .map((s) => {
      const kind = str(s.kind, "unknown");
      const name = str(s.name);
      const dKind = STRUCTURE_DRILL_MAP[kind] || kind;
      return drillRow(
        dKind,
        name,
        dev,
        `<td><span class="pill pill-warn mono">${escapeHtml(kind.replace(/_/g, " "))}</span></td>` +
          `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
          `<td>${drillChip(dKind, name, "Inspect ↗", "", dev)}</td>`,
      );
    })
    .join("");
  return (
    `<div class="nm-card" data-testid="dormant-structures-section" style="margin-top:10px;">` +
    `<div class="nm-card-title"><span>Dormant / Unused Structures</span><span class="pill pill-warn mono">${items.length} unused</span></div>` +
    renderTable(["Kind", "Structure Name", "Action"], rows, 240) +
    `</div>`
  );
};

export const inferSecretCategory = (key: string): string => {
  const k = String(key || "").toLowerCase();
  if (k.includes("bgp")) return "BGP";
  if (
    k.includes("ospf") ||
    k.includes("isis") ||
    k.includes("bfd") ||
    k.includes("eigrp") ||
    k.includes("rip")
  )
    return "Routing";
  if (k.includes("snmp")) return "SNMP";
  if (
    k.includes("tacacs") ||
    k.includes("radius") ||
    k.includes("aaa") ||
    k.includes("user") ||
    k.includes("enable")
  )
    return "AAA";
  if (k.includes("ntp")) return "NTP";
  if (k.includes("pki") || k.includes("tls") || k.includes("ssl") || k.includes("cert"))
    return "PKI";
  if (k.includes("ipsec") || k.includes("ike") || k.includes("vpn")) return "VPN / Crypto";
  return "Secret";
};

export const renderSecretsInventoryHtml = (neutral: JsonObj | null | undefined): string => {
  const secrets = neutral?.secrets;
  if (!isRecord(secrets)) return "";
  const keys = Object.keys(secrets).sort();
  if (!keys.length) return "";
  const rows = keys
    .map(
      (k) =>
        `<tr><td class="mono"><strong>${escapeHtml(k)}</strong></td>` +
        `<td><span class="pill mono">${escapeHtml(inferSecretCategory(k))}</span></td>` +
        `<td><span class="secret-badge">🔒 REDACTED</span></td></tr>`,
    )
    .join("");
  return (
    `<div class="nm-card" data-testid="secrets-inventory">` +
    `<div class="nm-card-title"><span>Secrets Inventory</span><span class="secret-badge">${keys.length} 🔒 REDACTED</span></div>` +
    renderTable(["Secret Key", "Category", "Value"], rows, 240) +
    `</div>`
  );
};

export const formatIpProto = (p: unknown): string => {
  const n = Number(p);
  if (n === 6) return "TCP (6)";
  if (n === 17) return "UDP (17)";
  if (n === 1) return "ICMP (1)";
  if (n === 47) return "GRE (47)";
  if (n === 50) return "ESP (50)";
  return p !== null && p !== undefined && p !== "" ? String(p) : "—";
};

export const formatTrackKind = (kind: unknown, dev = ""): string => {
  if (!isRecord(kind)) return escapeHtml(String(kind || "—"));
  const t = str(kind.type, "track");
  const extras: string[] = [];
  if (kind.interface) {
    const ifaceStr = str(kind.interface);
    extras.push(drillChip("interface", ifaceStr, ifaceStr, "", dev));
  }
  if (kind.prefix) extras.push(`<span class="pill mono">${escapeHtml(kind.prefix)}</span>`);
  if (kind.vrf) extras.push(vrfCell(str(kind.vrf), dev));
  if (kind.sla_id !== undefined)
    extras.push(`<span class="pill mono">SLA #${escapeHtml(kind.sla_id)}</span>`);
  if (Array.isArray(kind.members) && kind.members.length) {
    extras.push(
      ...kind.members.map((m) =>
        drillChip("track_object", String(m), `Track ${String(m)}`, "", dev),
      ),
    );
  }
  return `<div class="sv-chips"><span class="pill pill-accent mono">${escapeHtml(t.replace(/_/g, " "))}</span>${extras.join("")}</div>`;
};

export const formatQosActions = (cls: JsonObj, dev = ""): string => {
  const parts: string[] = [];
  if (cls.priority)
    parts.push(
      `<span class="pill pill-warn mono">priority${cls.priority_kbps ? ` ${str(cls.priority_kbps)} kbps` : ""}</span>`,
    );
  if (cls.bandwidth_kbps)
    parts.push(`<span class="pill mono">bw ${str(cls.bandwidth_kbps)} kbps</span>`);
  if (cls.bandwidth_percent)
    parts.push(`<span class="pill mono">bw ${str(cls.bandwidth_percent)}%</span>`);
  if (cls.shape_average_bps)
    parts.push(`<span class="pill mono">shape ${str(cls.shape_average_bps)} bps</span>`);
  if (cls.police_cir_bps)
    parts.push(`<span class="pill pill-err mono">police ${str(cls.police_cir_bps)} bps</span>`);
  if (cls.set_dscp !== undefined && cls.set_dscp !== null)
    parts.push(`<span class="pill pill-accent mono">set dscp ${str(cls.set_dscp)}</span>`);
  if (cls.set_cos !== undefined && cls.set_cos !== null)
    parts.push(`<span class="pill pill-accent mono">set cos ${str(cls.set_cos)}</span>`);
  if (cls.queue_limit_packets)
    parts.push(`<span class="pill mono">q-limit ${str(cls.queue_limit_packets)} pkts</span>`);
  if (cls.service_policy) {
    const sp = str(cls.service_policy);
    parts.push(drillChip("qos_policy_map", sp, `child: ${sp}`, "policy-chip-qos", dev));
  }
  return parts.length
    ? `<div class="sv-chips">${parts.join("")}</div>`
    : '<span class="muted">—</span>';
};

export const formatQosClause = (cl: unknown, dev = ""): string => {
  const neg = getProp(cl, "negated") ? '<span class="pill pill-err mono">NOT</span>' : "";
  const c = getProp(cl, "criterion");
  if (!isRecord(c)) return `${neg}<span class="pill mono">${escapeHtml(String(c ?? "—"))}</span>`;
  const t = str(c.type) || Object.keys(c)[0] || "match";
  const acl = str(c.acl || c.access_group || c.acl_name);
  if (acl) return `${neg}${drillChip("ipv4_acl", acl, `acl: ${acl}`, "policy-chip-in", dev)}`;
  const vals = Object.entries(c)
    .filter(([k]) => k !== "type")
    .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(",") : String(v)}`)
    .join(" ");
  return `${neg}<span class="pill mono">${escapeHtml(t)}${vals ? `: ${escapeHtml(vals)}` : ""}</span>`;
};

export const DRILL_TO_STRUCT_KINDS: Record<string, string[]> = {
  route_policy: ["route_policy"],
  prefix_list: ["prefix_list"],
  community_list: ["community_list"],
  as_path_list: ["as_path_access_list"],
  route_condition: ["route_condition"],
  ipv4_acl: ["ipv4_acl"],
  ipv6_acl: ["ipv6_acl"],
  object_group: ["network_object_group", "service_object_group"],
  nat_pool: ["nat_pool"],
  pbr_policy: ["pbr_policy"],
  lb_pool: ["lb_pool"],
  nac_user_role: ["nac_user_role"],
  qos_class_map: ["qos_class_map"],
  qos_policy_map: ["qos_policy_map"],
  bfd_profile: ["bfd_profile"],
};

export const isStructureUnused = (
  usage: UsageIndex | null | undefined,
  drillKind: string | undefined,
  name: string,
): boolean => {
  if (!(usage?.unused && drillKind && name)) return false;
  const kinds = DRILL_TO_STRUCT_KINDS[drillKind] || [drillKind];
  return kinds.some((k) => {
    const list = usage.unused?.[k];
    return Array.isArray(list) && list.includes(name);
  });
};

export const getAuthoritativeRefs = (
  usage: UsageIndex | null | undefined,
  drillKind: string,
  name: string,
): JsonObj[] => {
  if (!(usage?.referenced_by && drillKind && name)) return [];
  const kinds = DRILL_TO_STRUCT_KINDS[drillKind] || [drillKind];
  const out: JsonObj[] = [];
  for (const k of kinds) {
    const list = usage.referenced_by[`${k}:${name}`];
    if (Array.isArray(list)) out.push(...list.filter(isRecord));
  }
  return out;
};

document.addEventListener("click", (ev) => {
  const target = ev.target;
  if (!(target instanceof Element)) return;
  const btn = target.closest('[data-toggle-unused="true"]');
  if (!btn) return;
  const card = btn.closest(".nm-card");
  if (!card) return;
  const hiding = card.classList.toggle("hide-unused");
  btn.textContent = hiding ? "Show unused" : "Hide unused";
});

export const renderBuckets = (
  data: JsonObj,
  defs: BucketDef[],
  fallbackPrefix: string,
  countKeys: string[],
  unit = "",
  dev = "",
  usage: UsageIndex | null = null,
): string => {
  let html = "";
  for (const [key, title, badge = "pill-accent"] of defs) {
    const bucket = data[key];
    const entries: [string, unknown][] = bucket
      ? Array.isArray(bucket)
        ? bucket.map((v, i) => [str(getProp(v, "name")) || `${fallbackPrefix}${i + 1}`, v])
        : objEntries(bucket)
      : [];
    if (!entries.length) continue;
    const drillKind = BUCKET_DRILL_KINDS[key];
    let unusedCnt = 0;
    const chipsHtml = entries
      .map(([name, obj]) => {
        const found = countKeys.find((ck) => Array.isArray(getProp(obj, ck)));
        const foundArr = found ? getProp(obj, found) : null;
        const cnt = Array.isArray(foundArr) ? foundArr.length : null;
        const unused = isStructureUnused(usage, drillKind, name);
        if (unused) unusedCnt += 1;
        const lbl = `${name}${cnt !== null ? ` (${cnt}${unit})` : ""}${unused ? " · unused" : ""}`;
        const cls = unused ? "chip-unused" : "";
        const chip = drillKind
          ? drillChip(drillKind, name, lbl, cls, dev)
          : `<span class="pill mono${cls ? ` ${cls}` : ""}">${escapeHtml(lbl)}</span>`;
        return unused
          ? `<span data-unused="true" title="Unused on ${escapeHtml(dev || "this device")}">${chip}</span>`
          : chip;
      })
      .join("");
    const countBadge =
      unusedCnt > 0
        ? `<span style="display:inline-flex;align-items:center;gap:6px;"><span class="pill ${badge} mono">${entries.length}</span><span class="pill pill-warn mono">${unusedCnt} unused</span><button type="button" class="btn-ghost btn-sm" style="padding:1px 7px;font-size:10.5px;" data-toggle-unused="true">Hide unused</button></span>`
        : `<span class="pill ${badge} mono">${entries.length}</span>`;
    html +=
      `<div class="nm-card"><div class="nm-card-title"><span>${title}</span>${countBadge}</div>` +
      `<div style="display:flex;flex-wrap:wrap;gap:6px;">${chipsHtml}</div></div>`;
  }
  return html;
};

export const vrfCell = (vrf: unknown, dev: string): string => {
  const v = str(vrf);
  return v && v !== "default"
    ? drillChip("vrf", v, v, "", dev)
    : '<span class="mono muted">default</span>';
};
export const drillRow = (
  kind: string,
  name: string,
  dev: string,
  cells: string,
  extra = "",
): string =>
  `<tr class="drill-row" data-drill-kind="${kind}" data-drill-name="${escapeHtml(name)}" data-drill-device="${escapeHtml(dev)}"${extra ? ` data-drill-extra="${escapeHtml(extra)}"` : ""} title="Click to inspect ${kind.replace(/_/g, " ")} ${escapeHtml(name)}">${cells}</tr>`;
export const statusPill = (st: unknown): string => {
  const s = String(st || "up").toLowerCase();
  return pill(
    s,
    s === "down" ? "pill-err" : s === "degraded" || s === "blocked" ? "pill-warn" : "pill-ok",
  );
};
