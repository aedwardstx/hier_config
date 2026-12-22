/**
 * Schema-Driven Question Workbench controller (Fleet Model Query, dynamic
 * question parameter forms, example query gallery, and live AnswerTable).
 */

import { escHtml as esc } from "./assertion_rule";

interface FieldSpec {
  key: string;
  label: string;
  type: "node" | "text" | "select" | "number" | "list" | "int_list" | "bool";
  placeholder?: string;
  options?: string[];
  defaultVal?: string;
}

export interface WorkbenchDeps {
  snapshot: string;
  snapApi: (suffix: string) => string;
  postJson: (url: string, body: unknown) => Promise<Response>;
}

const FLOW_FIELDS: FieldSpec[] = [
  {
    key: "start_node",
    label: "Start Node",
    type: "node",
    placeholder: "defaults to first matched node",
  },
  { key: "start_vrf", label: "Start VRF", type: "text", placeholder: "default" },
  { key: "src_ip", label: "Source IP", type: "text", placeholder: "e.g. 10.0.0.1" },
  { key: "dst_ip", label: "Destination IP", type: "text", placeholder: "e.g. 10.0.1.1" },
  {
    key: "protocol",
    label: "Protocol",
    type: "select",
    options: ["tcp", "udp", "icmp"],
    defaultVal: "tcp",
  },
  { key: "dst_port", label: "Dst Port", type: "number", placeholder: "443" },
];

const REACH_FIELDS: FieldSpec[] = [
  {
    key: "start_node",
    label: "Start Node / Glob",
    type: "node",
    placeholder: "optional source node",
  },
  {
    key: "dst_nodes",
    label: "Dst Nodes",
    type: "list",
    placeholder: "comma-separated nodes/globs",
  },
  { key: "src_ips", label: "Source IPs / CIDRs", type: "list", placeholder: "e.g. 10.0.0.0/24" },
  { key: "dst_ips", label: "Dst IPs / CIDRs", type: "list", placeholder: "e.g. 10.1.0.0/24" },
  { key: "ip_protocols", label: "Protocols", type: "list", placeholder: "e.g. tcp, udp" },
  { key: "dst_ports", label: "Dst Ports", type: "list", placeholder: "e.g. 443, 80-81" },
  { key: "actions", label: "Actions", type: "list", placeholder: "e.g. accepted, denied_in" },
  { key: "ignore_filters", label: "Ignore Filters", type: "bool" },
];

const SPECIFIER_FIELD: FieldSpec[] = [
  {
    key: "specifier",
    label: "Specifier Expression",
    type: "text",
    placeholder: "e.g. .* or GigabitEthernet.* or 10.0.0.0/8",
  },
];

export const QUESTION_PARAM_SCHEMAS: Record<string, FieldSpec[]> = {
  traceroute: [
    ...FLOW_FIELDS,
    { key: "ignore_filters", label: "Ignore Filters", type: "bool" },
    { key: "max_hops", label: "Max Hops", type: "number", placeholder: "32" },
  ],
  bidirectional_traceroute: [
    ...FLOW_FIELDS,
    { key: "max_hops", label: "Max Hops", type: "number", placeholder: "32" },
  ],
  policy_path: FLOW_FIELDS,
  reachability: REACH_FIELDS,
  reachability_epistemic: REACH_FIELDS,
  bidirectional_reachability: REACH_FIELDS,
  destination_reachability: REACH_FIELDS,
  routes: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "e.g. default, PROD" },
    { key: "protocols", label: "Protocols", type: "list", placeholder: "e.g. bgp, ospf, static" },
    { key: "prefix", label: "Prefix", type: "text", placeholder: "e.g. 10.0.0.0/24" },
    { key: "limit", label: "Limit", type: "number", placeholder: "optional max rows" },
  ],
  lpm_routes: [
    { key: "ip", label: "Target IP", type: "text", placeholder: "e.g. 10.0.0.1" },
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated" },
  ],
  prefix_tracer: [
    { key: "prefix", label: "Prefix CIDR", type: "text", placeholder: "e.g. 0.0.0.0/0" },
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated" },
  ],
  bgp_rib: [{ key: "vrf", label: "VRF", type: "text", placeholder: "optional VRF" }],
  inferred_arp_nd: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated" },
  ],
  multicast_mfib: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated" },
  ],
  vrf_leaks: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated" },
  ],
  vxlan_underlay_reachability: [
    { key: "inner_mtu", label: "Inner MTU", type: "number", placeholder: "optional inner MTU" },
  ],
  evpn_rib: [
    { key: "vnis", label: "VNIs", type: "int_list", placeholder: "e.g. 10010, 10020" },
    { key: "route_types", label: "Route Types", type: "list", placeholder: "e.g. type2, type5" },
  ],
  test_filters: [
    {
      key: "filters",
      label: "Filters / ACLs",
      type: "list",
      placeholder: "comma-separated ACL names",
    },
    { key: "src_ip", label: "Source IP", type: "text", placeholder: "e.g. 10.0.0.1" },
    { key: "dst_ip", label: "Dst IP", type: "text", placeholder: "e.g. 10.0.1.1" },
    {
      key: "protocol",
      label: "Protocol",
      type: "select",
      options: ["tcp", "udp", "icmp"],
      defaultVal: "tcp",
    },
    { key: "dst_port", label: "Dst Port", type: "number", placeholder: "443" },
  ],
  test_filters_checked: [
    {
      key: "filters",
      label: "Filters / ACLs",
      type: "list",
      placeholder: "comma-separated ACL names",
    },
    { key: "src_ip", label: "Source IP", type: "text", placeholder: "e.g. 10.0.0.1" },
    { key: "dst_ip", label: "Dst IP", type: "text", placeholder: "e.g. 10.0.1.1" },
    {
      key: "protocol",
      label: "Protocol",
      type: "select",
      options: ["tcp", "udp", "icmp"],
      defaultVal: "tcp",
    },
    { key: "dst_port", label: "Dst Port", type: "number", placeholder: "443" },
  ],
  search_filters: [
    { key: "filters", label: "Filters / ACLs", type: "list", placeholder: "optional ACL names" },
    {
      key: "action",
      label: "Action",
      type: "select",
      options: ["permit", "deny"],
      defaultVal: "permit",
    },
    { key: "src_ips", label: "Source IPs", type: "list", placeholder: "e.g. 10.0.0.0/8" },
    { key: "dst_ips", label: "Dst IPs", type: "list", placeholder: "e.g. 192.168.0.0/16" },
    { key: "dst_ports", label: "Dst Ports", type: "list", placeholder: "e.g. 22, 443" },
  ],
  compare_filters: [
    { key: "filters", label: "Filters", type: "list", placeholder: "comma-separated ACL names" },
    {
      key: "reference_filter",
      label: "Reference Filter",
      type: "text",
      placeholder: "baseline ACL name",
    },
  ],
  filter_line_reachability: [
    {
      key: "filters",
      label: "Filters / ACLs",
      type: "list",
      placeholder: "optional comma-separated",
    },
  ],
  test_route_policies: [
    {
      key: "policies",
      label: "Route Policies",
      type: "list",
      placeholder: "optional route-map names",
    },
    {
      key: "direction",
      label: "Direction",
      type: "select",
      options: ["in", "out"],
      defaultVal: "in",
    },
    { key: "prefix", label: "Prefix", type: "text", placeholder: "e.g. 10.0.0.0/24" },
    { key: "communities", label: "Communities", type: "list", placeholder: "e.g. 65000:100" },
  ],
  search_route_policies: [
    {
      key: "policies",
      label: "Route Policies",
      type: "list",
      placeholder: "optional route-map names",
    },
    {
      key: "action",
      label: "Action",
      type: "select",
      options: ["permit", "deny"],
      defaultVal: "permit",
    },
    {
      key: "direction",
      label: "Direction",
      type: "select",
      options: ["in", "out"],
      defaultVal: "in",
    },
  ],
  compare_route_policies: [
    { key: "policy_a", label: "Policy A", type: "text", placeholder: "first route-policy name" },
    { key: "policy_b", label: "Policy B", type: "text", placeholder: "second route-policy name" },
  ],
  compare_bgp_peer_groups: [
    { key: "peer_group_a", label: "Peer Group A", type: "text", placeholder: "first peer-group" },
    { key: "peer_group_b", label: "Peer Group B", type: "text", placeholder: "second peer-group" },
    {
      key: "direction",
      label: "Direction",
      type: "select",
      options: ["in", "out"],
      defaultVal: "in",
    },
  ],
  zone_policies: [
    { key: "src_zone", label: "From Zone", type: "text", placeholder: "optional source zone" },
    { key: "dst_zone", label: "To Zone", type: "text", placeholder: "optional destination zone" },
    {
      key: "action",
      label: "Action",
      type: "select",
      options: ["", "permit", "deny"],
      defaultVal: "",
    },
  ],
  multicast_tree: [
    { key: "start_node", label: "Start Node", type: "node", placeholder: "source router" },
    { key: "source", label: "Source IP", type: "text", placeholder: "e.g. 10.0.0.1" },
    { key: "group", label: "Group IP", type: "text", placeholder: "e.g. 239.0.0.1" },
    { key: "vrf", label: "VRF", type: "text", placeholder: "default" },
    {
      key: "phase",
      label: "Tree Phase",
      type: "select",
      options: ["spt", "rpt", "both"],
      defaultVal: "spt",
    },
  ],
  interface_mtu: [
    {
      key: "comparator",
      label: "Comparator",
      type: "select",
      options: ["<", "<=", "==", ">=", ">"],
      defaultVal: "<",
    },
    {
      key: "threshold_bytes",
      label: "MTU Threshold (bytes)",
      type: "number",
      placeholder: "e.g. 9000",
    },
  ],
  unused_structures: [
    {
      key: "structure_kinds",
      label: "Structure Kinds",
      type: "list",
      placeholder: "e.g. community_list, prefix_list, ipv4_acl",
    },
  ],
  undefined_references: [
    {
      key: "structure_kinds",
      label: "Structure Kinds",
      type: "list",
      placeholder: "e.g. route_policy, ipv4_acl",
    },
  ],
  defined_structures: [
    {
      key: "structure_kinds",
      label: "Structure Kinds",
      type: "list",
      placeholder: "e.g. community_list, prefix_list",
    },
  ],
  vxlan_edges: [
    { key: "vnis", label: "VNIs", type: "int_list", placeholder: "optional comma-separated VNIs" },
  ],
  vxlan_vni_properties: [
    { key: "vnis", label: "VNIs", type: "int_list", placeholder: "optional comma-separated VNIs" },
  ],
  stp_topology: [
    {
      key: "vlans",
      label: "VLANs",
      type: "int_list",
      placeholder: "optional comma-separated VLANs",
    },
  ],
  ip_owners: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated VRFs" },
  ],
  unique_ip_assignments: [
    { key: "vrfs", label: "VRFs", type: "list", placeholder: "optional comma-separated VRFs" },
  ],
  sdwan_paths: [
    {
      key: "src_nodes",
      label: "Source Nodes",
      type: "list",
      placeholder: "comma-separated nodes/globs",
    },
    {
      key: "dst_nodes",
      label: "Dst Nodes",
      type: "list",
      placeholder: "comma-separated nodes/globs",
    },
  ],
  resolve_node_specifier: SPECIFIER_FIELD,
  resolve_interface_specifier: SPECIFIER_FIELD,
  resolve_ip_specifier: SPECIFIER_FIELD,
  resolve_location_specifier: SPECIFIER_FIELD,
  resolve_ips_of_location_specifier: SPECIFIER_FIELD,
  resolve_filter_specifier: SPECIFIER_FIELD,
};

function renderSampleNodesHtml(raw: unknown): string {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  const idx = trimmed.indexOf(" (+");
  const nodesPart = idx >= 0 ? trimmed.slice(0, idx) : trimmed;
  const suffix = idx >= 0 ? trimmed.slice(idx).trim() : "";
  const chips = nodesPart
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map(
      (n) =>
        `<button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${esc(n)}">${esc(n)}</button>`,
    )
    .join(" ");
  return suffix
    ? `${chips} <span class="muted" style="font-size:11.5px;">${esc(suffix)}</span>`
    : chips;
}

function renderWbCell(colLower: string, val: unknown): string {
  if (val === null || val === undefined) return '<td class="mono"></td>';
  if (typeof val === "string") {
    const lower = val.toLowerCase();
    if (
      [
        "unique_match",
        "compatible",
        "permit",
        "accepted",
        "deny",
        "dropped",
        "incompatible",
        "no_route",
        "proven",
        "conditional",
        "unverifiable",
      ].includes(lower)
    ) {
      const cls = ["unique_match", "compatible", "permit", "accepted", "proven"].includes(lower)
        ? "pill pill-ok"
        : lower === "conditional"
          ? "pill pill-warn"
          : "pill pill-err";
      return `<td><span class="${cls}">${esc(val)}</span></td>`;
    }
    if (["node", "device", "hostname", "local_node", "remote_node"].includes(colLower) && val) {
      return `<td class="mono"><button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${esc(val)}">${esc(val)}</button></td>`;
    }
    if (["samplenodes", "sample_nodes"].includes(colLower) && val) {
      return `<td class="mono">${renderSampleNodesHtml(val)}</td>`;
    }
    return `<td class="mono">${esc(val)}</td>`;
  }
  if (typeof val === "number" || typeof val === "boolean") {
    return `<td class="mono">${esc(String(val))}</td>`;
  }
  return `<td class="mono">${esc(JSON.stringify(val))}</td>`;
}

export function renderDynamicWbParams(wbDynamicParams: HTMLElement | null, q: string): void {
  if (!wbDynamicParams) return;
  if (q === "neutral_query") {
    wbDynamicParams.style.display = "none";
    wbDynamicParams.innerHTML = "";
    return;
  }
  const fields = QUESTION_PARAM_SCHEMAS[q];
  if (!fields?.length) {
    wbDynamicParams.style.display = "none";
    wbDynamicParams.innerHTML = "";
    return;
  }
  const urlP = new URLSearchParams(window.location.search);
  wbDynamicParams.innerHTML = fields
    .map((f) => {
      const id = `wb-param-${f.key}`;
      const existing = urlP.get(f.key) ?? f.defaultVal ?? "";
      if (f.type === "bool") {
        const checked = existing === "true" ? " checked" : "";
        return `<label class="nq-check" for="${id}"><input type="checkbox" id="${id}" data-wb-param="${f.key}" data-wb-type="bool"${checked}/><span>${esc(f.label)}</span></label>`;
      }
      if (f.type === "select") {
        const opts = (f.options || [])
          .map(
            (o) =>
              `<option value="${esc(o)}"${o === existing ? " selected" : ""}>${esc(o || "(any)")}</option>`,
          )
          .join("");
        return `<div class="nq-field" style="min-width:120px;flex:0 1 150px;"><label for="${id}">${esc(f.label)}</label><select id="${id}" data-wb-param="${f.key}" data-wb-type="text">${opts}</select></div>`;
      }
      const listAttr = f.type === "node" ? ' list="studio-nodes"' : "";
      const inputType = f.type === "number" ? "number" : "text";
      return `<div class="nq-field" style="min-width:155px;flex:1 1 180px;"><label for="${id}">${esc(f.label)}</label><input type="${inputType}" id="${id}" class="mono" data-wb-param="${f.key}" data-wb-type="${f.type}" value="${esc(existing)}" placeholder="${esc(f.placeholder || "")}"${listAttr}/></div>`;
    })
    .join("");
  wbDynamicParams.style.display = "";
}

export function collectDynamicWbParams(
  wbDynamicParams: HTMLElement | null,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!wbDynamicParams) return out;
  wbDynamicParams
    .querySelectorAll<HTMLInputElement | HTMLSelectElement>("[data-wb-param]")
    .forEach((el) => {
      const key = el.getAttribute("data-wb-param");
      const kind = el.getAttribute("data-wb-type") || "text";
      if (!key) return;
      if (kind === "bool") {
        if ((el as HTMLInputElement).checked) out[key] = true;
        return;
      }
      const raw = String(el.value || "").trim();
      if (!raw) return;
      if (kind === "number") {
        const n = Number(raw);
        if (Number.isFinite(n)) out[key] = n;
      } else if (kind === "list") {
        const items = raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (items.length) out[key] = items;
      } else if (kind === "int_list") {
        const items = raw
          .split(",")
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isFinite(n));
        if (items.length) out[key] = items;
      } else {
        out[key] = raw;
      }
    });
  return out;
}

export function initWorkbench(deps: WorkbenchDeps): void {
  const byId = (id: string) => document.getElementById(id);
  const wbForm = byId("workbench-form") as HTMLFormElement | null;
  const wbSelect = byId("wb-question-select") as HTMLSelectElement | null;
  const nqControls = byId("nq-controls");
  const wbDynamicParams = byId("wb-dynamic-params");
  const nqPath = byId("nq-path") as HTMLInputElement | null;
  const nqFilter = byId("nq-filter") as HTMLInputElement | null;
  const nqDistinct = byId("nq-distinct") as HTMLInputElement | null;
  const wbNodeFilter = byId("wb-node-filter") as HTMLInputElement | null;
  const wbErrorBanner = byId("wb-error-banner");
  const wbVerdictPill = byId("wb-verdict-pill");
  const wbTableTitle = byId("wb-table-title");
  const wbCsvLink = byId("wb-csv-link") as HTMLAnchorElement | null;
  const wbTable = byId("workbench-table");
  const wbSnippet = byId("rust-snippet-pre");

  const syncNqControls = () => {
    if (!wbSelect) return;
    if (nqControls) nqControls.style.display = wbSelect.value === "neutral_query" ? "" : "none";
    renderDynamicWbParams(wbDynamicParams, wbSelect.value);
  };
  wbSelect?.addEventListener("change", syncNqControls);
  syncNqControls();

  const nqChips = Array.from(document.querySelectorAll<HTMLElement>("[data-nq-example]"));
  nqChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      if (wbSelect) wbSelect.value = "neutral_query";
      syncNqControls();
      if (nqPath) nqPath.value = chip.getAttribute("data-nq-path") || "";
      if (nqFilter) nqFilter.value = chip.getAttribute("data-nq-filter") || "";
      if (nqDistinct) nqDistinct.checked = chip.getAttribute("data-nq-distinct") === "true";
      nqChips.forEach((el) => {
        el.classList.toggle("active", el === chip);
      });
      if (wbErrorBanner) wbErrorBanner.style.display = "none";
      nqPath?.focus();
    });
  });

  wbForm?.addEventListener("submit", async (ev) => {
    if (!(deps.snapshot && wbSelect && wbTable)) return;
    ev.preventDefault();
    const q = wbSelect.value || "routes";
    const nodeFilter = (wbNodeFilter?.value || "").trim();
    const pathVal = (nqPath?.value || "").trim();
    const filterVal = (nqFilter?.value || "").trim();
    const distinctVal = Boolean(nqDistinct?.checked);

    const params =
      q === "neutral_query"
        ? {
            path: pathVal,
            ...(filterVal ? { value_filter: filterVal } : {}),
            distinct: distinctVal,
          }
        : collectDynamicWbParams(wbDynamicParams);
    const payload = {
      question: q,
      nodes: nodeFilter ? [nodeFilter] : [],
      params,
    };

    const urlParams = new URLSearchParams({
      snapshot: deps.snapshot,
      tab: "workbench",
      question: q,
    });
    if (nodeFilter) urlParams.set("node_filter", nodeFilter);
    if (q === "neutral_query") {
      if (pathVal) urlParams.set("path", pathVal);
      if (filterVal) urlParams.set("value_filter", filterVal);
      if (distinctVal) urlParams.set("distinct", "true");
    } else {
      Object.entries(params).forEach(([k, v]) => {
        urlParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
      });
    }
    try {
      history.replaceState(null, "", `/?${urlParams.toString()}`);
    } catch {
      /* ignore */
    }

    if (wbErrorBanner) {
      wbErrorBanner.style.display = "none";
      wbErrorBanner.textContent = "";
    }
    if (wbVerdictPill) wbVerdictPill.textContent = "Running...";

    try {
      const res = await deps.postJson(deps.snapApi("/questions"), payload);
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const errJson = (await res.json()) as { error?: string; message?: string };
          msg = errJson?.error || errJson?.message || msg;
        } catch {
          const txt = await res.text();
          if (txt) msg = txt;
        }
        if (wbErrorBanner) {
          wbErrorBanner.textContent = msg;
          wbErrorBanner.style.display = "";
        }
        if (wbVerdictPill) wbVerdictPill.textContent = "Error";
        return;
      }
      const data = (await res.json()) as {
        table?: {
          columns?: Array<string | { name?: string }>;
          rows?: Array<Record<string, unknown> | unknown[]>;
        };
        row_count?: number;
        epistemic_verdict?: string;
      };
      const tbl = data?.table || {};
      const cols = Array.isArray(tbl.columns)
        ? tbl.columns.map((c) => (typeof c === "string" ? c : c?.name || ""))
        : [];
      const rows = Array.isArray(tbl.rows) ? tbl.rows : [];
      const totalRows = typeof data?.row_count === "number" ? data.row_count : rows.length;
      const verdict = data?.epistemic_verdict || "proven";

      if (wbVerdictPill) {
        wbVerdictPill.className =
          verdict === "proven"
            ? "pill pill-ok"
            : verdict === "conditional"
              ? "pill pill-warn"
              : "pill pill-err";
        wbVerdictPill.textContent = `Verdict: ${verdict} · ${totalRows} rows`;
      }
      if (wbTableTitle) wbTableTitle.textContent = `AnswerTable: ${q}`;
      if (wbCsvLink) {
        const csvP = new URLSearchParams({
          snapshot: deps.snapshot,
          question: q,
          node_filter: nodeFilter,
        });
        if (q === "neutral_query") {
          csvP.set("path", pathVal);
          csvP.set("value_filter", filterVal);
          csvP.set("distinct", String(distinctVal));
        }
        wbCsvLink.href = `/ui/export.csv?${csvP.toString()}`;
      }
      if (wbSnippet && q === "neutral_query") {
        wbSnippet.textContent = `curl -X POST /api/v1/snapshots/${encodeURIComponent(deps.snapshot)}/questions \\\n  -H 'content-type: application/json' \\\n  -d '${JSON.stringify(payload)}'`;
      }

      const thead = wbTable.querySelector("thead");
      const tbody = wbTable.querySelector("tbody");
      if (thead) thead.innerHTML = `<tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>`;
      if (tbody) {
        const colsLower = cols.map((c) => c.toLowerCase());
        tbody.innerHTML = rows
          .slice(0, 250)
          .map((row) => {
            const vals = Array.isArray(row)
              ? row
              : cols.map((c) => {
                  const r = row as Record<string, unknown> & { values?: Record<string, unknown> };
                  return r?.values?.[c] ?? r?.[c];
                });
            return `<tr>${vals.map((v, ci) => renderWbCell(colsLower[ci] || "", v)).join("")}</tr>`;
          })
          .join("");
      }
    } catch (err) {
      if (wbErrorBanner) {
        wbErrorBanner.textContent = String(err instanceof Error ? err.message : err);
        wbErrorBanner.style.display = "";
      }
      if (wbVerdictPill) wbVerdictPill.textContent = "Error";
    }
  });
}
