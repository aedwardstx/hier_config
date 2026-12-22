/**
 * Lazy-loaded Inferred Control-Plane & Topology State inspector for the
 * 3-Pane Provenance Explorer, Topology Node Inspector Drawer, and Full Neutral Model modal.
 *
 * Never runs eagerly on device open — only queries device-scoped inferred tables
 * via `POST /api/v1/snapshots/{id}/questions` when the user explicitly opens the
 * Inferred State tab and selects a sub-table.
 */

import { escHtml as esc } from "./assertion_rule";
import { normalizeQuestionRows } from "./rib_fib";

export type InferredCategory = "addressing" | "sessions" | "l2_overlays" | "services";

export type InferredSubTab =
  | "inferred_arp_nd"
  | "ip_owners"
  | "unique_ip_assignments"
  | "adjacency_obstructions"
  | "bgp_session_status"
  | "ospf_session_compatibility"
  | "isis_session_compatibility"
  | "eigrp_edges"
  | "stp_topology"
  | "vrrp_hsrp_properties"
  | "mlag_properties"
  | "vxlan_vni_properties"
  | "vxlan_underlay_reachability"
  | "evpn_esi_df"
  | "pbr_policies"
  | "nat_rules"
  | "virtual_servers"
  | "sdwan_paths"
  | "nfv_chains"
  | "ipsec_session_status";

export interface InferredSubTabDef {
  slug: InferredSubTab;
  label: string;
  category: InferredCategory;
  description: string;
}

export interface InferredStateMountOptions {
  container: HTMLElement;
  snapshot: string;
  device: string;
  vrfs: string[];
  epistemicVerdict?: string;
  residualCount?: number;
  snapApi: (suffix: string) => string;
  postJson: (url: string, body: unknown) => Promise<Response>;
}

interface QuestionApiResponse {
  question?: string;
  row_count?: number;
  columns?: Array<string | { name?: string }>;
  rows?: Array<Record<string, unknown>>;
  table?: {
    columns?: Array<string | { name?: string }>;
    rows?: Array<Record<string, unknown> | unknown[]>;
  };
  epistemic?: { verdict?: string; summary?: string };
  epistemic_verdict?: string;
  stats?: { hydrated_devices?: number; total_devices?: number; elapsed_ms?: number };
}

export const INFERRED_CATEGORIES: ReadonlyArray<[InferredCategory, string]> = [
  ["addressing", "ARP / ND & IP"],
  ["sessions", "Sessions & Obstructions"],
  ["l2_overlays", "L2 / Redundancy / VXLAN"],
  ["services", "PBR / NAT / LB / SD-WAN"],
];

export const INFERRED_SUB_TABS: ReadonlyArray<InferredSubTabDef> = [
  {
    slug: "inferred_arp_nd",
    label: "Inferred ARP / ND",
    category: "addressing",
    description:
      "Partial / inferred IPv4 ARP & IPv6 ND table synthesized from static ARP, shared L3 broadcast-domain peers, proxy-ARP settings, and elected FHRP VIPs.",
  },
  {
    slug: "ip_owners",
    label: "IP Owners",
    category: "addressing",
    description:
      "Active IPv4/IPv6 ownership across interfaces, VRFs, and elected FHRP virtual IPs.",
  },
  {
    slug: "unique_ip_assignments",
    label: "IP Conflicts",
    category: "addressing",
    description: "Detects duplicate or overlapping IP address assignments across devices and VRFs.",
  },
  {
    slug: "adjacency_obstructions",
    label: "Obstructions",
    category: "sessions",
    description:
      "Root-cause explanations for why BGP, OSPF, IS-IS, IPsec, or VXLAN adjacencies failed to establish.",
  },
  {
    slug: "bgp_session_status",
    label: "BGP Sessions",
    category: "sessions",
    description: "Converged BGP peer establishment status, local/remote ASNs, and session state.",
  },
  {
    slug: "ospf_session_compatibility",
    label: "OSPF Sessions",
    category: "sessions",
    description:
      "OSPF neighbor compatibility checks (area, timers, MTU, authentication, network type).",
  },
  {
    slug: "isis_session_compatibility",
    label: "IS-IS Sessions",
    category: "sessions",
    description: "IS-IS L1/L2 adjacency compatibility, area/level matching, and BFD alignment.",
  },
  {
    slug: "eigrp_edges",
    label: "EIGRP Adjacencies",
    category: "sessions",
    description: "Synthesized EIGRP neighbor adjacencies and AS/K-value compatibility.",
  },
  {
    slug: "stp_topology",
    label: "STP Roles",
    category: "l2_overlays",
    description:
      "Per-VLAN Spanning Tree root bridge election, port roles, and forwarding/blocking state.",
  },
  {
    slug: "vrrp_hsrp_properties",
    label: "FHRP (VRRP/HSRP)",
    category: "l2_overlays",
    description:
      "First-Hop Redundancy Protocol active/standby election, priorities, and virtual IPs.",
  },
  {
    slug: "mlag_properties",
    label: "MLAG / vPC",
    category: "l2_overlays",
    description: "Multi-chassis LAG peer-link pairing, domain IDs, and peer status.",
  },
  {
    slug: "vxlan_vni_properties",
    label: "VXLAN VNIs",
    category: "l2_overlays",
    description: "L2/L3 VNI bindings, VTEP source interfaces, VLAN/VRF mappings, and flood lists.",
  },
  {
    slug: "vxlan_underlay_reachability",
    label: "VXLAN Underlay",
    category: "l2_overlays",
    description:
      "VTEP-to-VTEP underlay reachability, encapsulation overhead, and outer MTU checks.",
  },
  {
    slug: "evpn_esi_df",
    label: "EVPN ESI DF",
    category: "l2_overlays",
    description: "RFC 7432 Ethernet Segment Identifier (ESI) Designated Forwarder election.",
  },
  {
    slug: "pbr_policies",
    label: "PBR Policies",
    category: "services",
    description: "Policy-Based Routing rules, match criteria, and resolved next-hop reachability.",
  },
  {
    slug: "nat_rules",
    label: "NAT Rules",
    category: "services",
    description: "Source/destination NAT translation rules and pool bindings.",
  },
  {
    slug: "virtual_servers",
    label: "LB VIPs",
    category: "services",
    description: "Load balancer virtual server (VIP) to backend pool member mappings.",
  },
  {
    slug: "sdwan_paths",
    label: "SD-WAN SLA",
    category: "services",
    description: "SD-WAN overlay path selection, transport color, and SLA compliance.",
  },
  {
    slug: "nfv_chains",
    label: "NFV Chains",
    category: "services",
    description: "Synthesized transparent bump-in-the-wire inline NFV service chains.",
  },
  {
    slug: "ipsec_session_status",
    label: "IPsec Sessions",
    category: "services",
    description: "IPsec / IKE tunnel peer establishment and proposal compatibility.",
  },
];

const PREFERRED_COLS: Record<InferredSubTab, string[]> = {
  inferred_arp_nd: [
    "vrf",
    "interface",
    "ip",
    "family",
    "source",
    "mac",
    "peer_node",
    "peer_interface",
    "proxy_arp",
  ],
  ip_owners: ["vrf", "ip", "mask", "interface", "active", "node"],
  unique_ip_assignments: ["vrf", "ip", "nodes", "interfaces", "duplicate"],
  adjacency_obstructions: ["protocol", "vrf", "interface", "peer", "obstruction_kind", "reason"],
  bgp_session_status: [
    "vrf",
    "local_as",
    "local_ip",
    "remote_node",
    "remote_as",
    "remote_ip",
    "session_type",
    "established_status",
    "status",
  ],
  ospf_session_compatibility: [
    "vrf",
    "interface",
    "ip",
    "area",
    "remote_node",
    "remote_interface",
    "remote_ip",
    "session_status",
    "status",
  ],
  isis_session_compatibility: [
    "interface",
    "level",
    "remote_node",
    "remote_interface",
    "status",
    "reason",
  ],
  eigrp_edges: ["vrf", "interface", "ip", "remote_node", "remote_interface", "remote_ip", "asn"],
  stp_topology: ["vlan", "interface", "role", "state", "root_bridge", "cost", "priority"],
  vrrp_hsrp_properties: [
    "vrf",
    "interface",
    "protocol",
    "group_id",
    "virtual_ip",
    "role",
    "active_node",
    "priority",
  ],
  mlag_properties: ["domain_id", "peer_node", "peer_link", "local_interface", "status"],
  vxlan_vni_properties: [
    "vni",
    "vlan",
    "vrf",
    "local_vtep_ip",
    "vtep_flood_list",
    "udp_port",
    "is_l3",
  ],
  vxlan_underlay_reachability: [
    "vni",
    "src_node",
    "dst_node",
    "src_vtep",
    "dst_vtep",
    "reachable",
    "mtu_ok",
    "required_outer_mtu",
    "encap_overhead_bytes",
  ],
  evpn_esi_df: ["esi", "service_id", "designated_forwarder", "candidate_nodes", "all_active"],
  pbr_policies: ["policy", "sequence", "interface", "vrf", "next_hop", "action", "status"],
  nat_rules: ["rule", "type", "vrf", "src_match", "dst_match", "translated_ip", "interface"],
  virtual_servers: ["name", "vip", "port", "protocol", "pool", "members", "status"],
  sdwan_paths: [
    "src_node",
    "dst_node",
    "policy_name",
    "sla_class",
    "selected_color",
    "selected_iface",
    "sla_compliant",
    "used_backup",
    "latency_ms",
  ],
  nfv_chains: ["vrf", "src_node", "dst_node", "nfv_node", "ingress_iface", "egress_iface"],
  ipsec_session_status: [
    "tunnel_interface",
    "responder_node",
    "local_ip",
    "remote_ip",
    "status",
    "reason",
  ],
};

const INFERRED_CACHE = new Map<string, QuestionApiResponse>();

function fmtCell(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.map(fmtCell).join(", ") : "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** Picks ordered display columns for an inferred-state table response. */
export function selectInferredColumns(
  subTab: InferredSubTab,
  rows: Array<Record<string, unknown>>,
  serverCols?: string[],
): string[] {
  const present = new Set<string>();
  if (Array.isArray(serverCols)) {
    for (const c of serverCols) present.add(c);
  }
  for (const r of rows.slice(0, 20)) {
    if (r && typeof r === "object") {
      for (const k of Object.keys(r)) present.add(k);
    }
  }
  // Hide redundant `node` column on single-device-scoped tables unless the table compares peers
  if (
    subTab !== "vxlan_underlay_reachability" &&
    subTab !== "sdwan_paths" &&
    subTab !== "evpn_esi_df"
  ) {
    present.delete("node");
  }
  const ordered: string[] = [];
  for (const col of PREFERRED_COLS[subTab]) {
    if (present.has(col)) {
      ordered.push(col);
      present.delete(col);
    }
  }
  for (const col of [...present].sort()) {
    ordered.push(col);
  }
  return ordered.slice(0, 12);
}

/** Builds a Workbench deep-link URL scoped to the active device and inferred question. */
export function buildInferredWorkbenchUrl(
  snapshot: string,
  device: string,
  question: InferredSubTab,
  vrf?: string,
): string {
  const qs = new URLSearchParams({
    snapshot,
    tab: "workbench",
    question,
    nodes: device,
  });
  if (vrf) qs.set("vrf", vrf);
  return `/?${qs.toString()}`;
}

function pillClassForCell(col: string, rawVal: unknown, formatted: string): string | null {
  const lower = formatted.toLowerCase();
  if (col === "obstruction_kind") return "pill pill-err mono";
  if (
    col === "reachable" ||
    col === "mtu_ok" ||
    col === "rpf_ok" ||
    col === "sla_compliant" ||
    col === "active"
  ) {
    if (rawVal === true || lower === "true") return "pill pill-ok mono";
    if (rawVal === false || lower === "false") return "pill pill-err mono";
  }
  if (col === "duplicate" || col === "used_backup") {
    if (rawVal === true || lower === "true") return "pill pill-warn mono";
  }
  if (
    col === "status" ||
    col === "established_status" ||
    col === "session_status" ||
    col === "state" ||
    col === "source" ||
    col === "protocol" ||
    col === "role" ||
    col === "family"
  ) {
    if (
      lower.includes("established") ||
      lower === "up" ||
      lower === "compatible" ||
      lower === "forwarding" ||
      lower === "active" ||
      lower === "static_arp"
    ) {
      return "pill pill-ok mono";
    }
    if (
      lower.includes("down") ||
      lower.includes("mismatch") ||
      lower.includes("unreach") ||
      lower.includes("incompatible") ||
      lower.includes("error") ||
      lower.includes("fail")
    ) {
      return "pill pill-err mono";
    }
    if (
      lower.includes("block") ||
      lower.includes("standby") ||
      lower.includes("backup") ||
      lower.includes("inferred")
    ) {
      return "pill pill-warn mono";
    }
    return "pill mono";
  }
  return null;
}

/** Renders the inferred-state table rows into HTML (pure helper for testing + DOM updates). */
export function renderInferredTableHtml(
  subTab: InferredSubTab,
  data: QuestionApiResponse,
  opts: { filterText?: string; vrfFilter?: string },
): { html: string; shown: number; total: number } {
  const { columns: serverCols, rows: allRows, total } = normalizeQuestionRows(data);
  const q = (opts.filterText || "").trim().toLowerCase();
  const vrfF = (opts.vrfFilter || "").trim().toLowerCase();

  const filtered = allRows.filter((row) => {
    if (vrfF && row.vrf !== undefined && String(row.vrf ?? "").toLowerCase() !== vrfF) {
      return false;
    }
    if (q) {
      const blob = Object.values(row)
        .map((v) => fmtCell(v))
        .join(" ")
        .toLowerCase();
      if (!blob.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    return {
      html: `<div class="nm-empty">No ${esc(subTab.replace(/_/g, " "))} entries found for this device${q || vrfF ? " matching the current filter" : ""}.</div>`,
      shown: 0,
      total,
    };
  }

  const cols = selectInferredColumns(subTab, filtered, serverCols);
  const head = cols.map((c) => `<th class="mono">${esc(c.replace(/_/g, " "))}</th>`).join("");
  const body = filtered
    .slice(0, 500)
    .map(
      (r) =>
        `<tr>${cols
          .map((c) => {
            const raw = r[c];
            const val = fmtCell(raw);
            const pillCls = pillClassForCell(c, raw, val);
            return pillCls
              ? `<td><span class="${pillCls}">${esc(val)}</span></td>`
              : `<td class="mono">${esc(val)}</td>`;
          })
          .join("")}</tr>`,
    )
    .join("");

  return {
    html: `<div style="overflow-x:auto;max-height:420px;"><table class="data-table" data-testid="inferred-state-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`,
    shown: Math.min(filtered.length, 500),
    total,
  };
}

/** Mounts the lazy Inferred State panel inside `opts.container` and fetches on demand. */
export function mountInferredStateView(opts: InferredStateMountOptions): void {
  const { container, snapshot, device, vrfs, epistemicVerdict, residualCount, snapApi, postJson } =
    opts;
  if (!(container && snapshot && device)) {
    if (container) {
      container.innerHTML = `<div class="nm-empty">Select a snapshot and device to inspect its inferred control-plane and topology state.</div>`;
    }
    return;
  }

  let activeCategory: InferredCategory = "addressing";
  let activeSubTab: InferredSubTab = "inferred_arp_nd";
  let vrfFilter = "";
  let textFilter = "";

  const vrfList = Array.from(new Set(["default", ...vrfs.filter(Boolean)])).sort();
  const verdict = (epistemicVerdict || "proven").toLowerCase();
  const warnBanner =
    verdict !== "proven" || (residualCount && residualCount > 0)
      ? `<div class="status-banner is-warn" style="margin-bottom:10px;font-size:12px;">` +
        `<strong>Epistemic notice (${esc(verdict)}):</strong> ` +
        `${residualCount ? `${residualCount} unmodeled residual config line(s) on ${esc(device)}` : "Partial model coverage"} — ` +
        `inferred control-plane &amp; ARP/ND tables reflect modeled config state.</div>`
      : "";

  const renderCategorySubTabs = (): string =>
    INFERRED_SUB_TABS.filter((t) => t.category === activeCategory)
      .map(
        (t) =>
          `<button type="button" class="lens-pill${t.slug === activeSubTab ? " active" : ""}" data-inf-subtab="${t.slug}" title="${esc(t.description)}">${esc(t.label)}</button>`,
      )
      .join("");

  const currentDef = (): InferredSubTabDef | undefined =>
    INFERRED_SUB_TABS.find((t) => t.slug === activeSubTab);

  container.innerHTML =
    `<div data-testid="inferred-state-panel">` +
    warnBanner +
    `<div class="nm-card" style="margin-bottom:10px;">` +
    `<div class="nm-card-title"><span>Inferred Control-Plane &amp; Topology State — <span class="mono">${esc(device)}</span></span>` +
    `<div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">` +
    `<span class="pill mono" data-inf-scope-pill>On demand…</span>` +
    `<button type="button" class="btn-ghost btn-sm" data-inf-refresh>↻ Refresh</button>` +
    `<a class="btn-ghost btn-sm" data-inf-wb-link href="${esc(buildInferredWorkbenchUrl(snapshot, device, activeSubTab))}">▶ Open in Workbench</a>` +
    `</div></div>` +
    `<div style="display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 6px;" data-inf-cats>` +
    INFERRED_CATEGORIES.map(
      ([cat, label]) =>
        `<button type="button" class="nm-tab${cat === activeCategory ? " active" : ""}" style="padding:4px 10px;font-size:11.5px;" data-inf-cat="${cat}">${esc(label)}</button>`,
    ).join("") +
    `</div>` +
    `<div style="display:flex;gap:6px;flex-wrap:wrap;margin:6px 0;" data-inf-subtabs>${renderCategorySubTabs()}</div>` +
    `<div class="muted" data-inf-desc style="font-size:11.5px;margin:4px 0 8px;">${esc(currentDef()?.description ?? "")}</div>` +
    `<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">` +
    `<select data-inf-vrf style="width:140px;"><option value="">All VRFs</option>${vrfList
      .map((v) => `<option value="${esc(v)}">${esc(v)}</option>`)
      .join("")}</select>` +
    `<input type="text" data-inf-search placeholder="Filter IP, peer, interface, status…" style="flex:1;min-width:160px;" />` +
    `<span class="muted mono" data-inf-count style="font-size:11.5px;"></span>` +
    `</div></div>` +
    `<div data-inf-table-host><div class="muted" style="padding:12px;">Computing inferred state…</div></div>` +
    `</div>`;

  const subTabsHost = container.querySelector<HTMLElement>("[data-inf-subtabs]");
  const descEl = container.querySelector<HTMLElement>("[data-inf-desc]");
  const tableHost = container.querySelector<HTMLElement>("[data-inf-table-host]");
  const countEl = container.querySelector<HTMLElement>("[data-inf-count]");
  const scopePill = container.querySelector<HTMLElement>("[data-inf-scope-pill]");
  const wbLink = container.querySelector<HTMLAnchorElement>("[data-inf-wb-link]");
  const vrfSel = container.querySelector<HTMLSelectElement>("[data-inf-vrf]");
  const searchInp = container.querySelector<HTMLInputElement>("[data-inf-search]");

  let lastData: QuestionApiResponse | null = null;

  const paintTable = () => {
    if (!(tableHost && lastData)) return;
    const { html, shown, total } = renderInferredTableHtml(activeSubTab, lastData, {
      filterText: textFilter,
      vrfFilter,
    });
    tableHost.innerHTML = html;
    if (countEl) {
      countEl.textContent =
        shown < total ? `${shown} shown of ${total}` : `${total} row${total === 1 ? "" : "s"}`;
    }
  };

  const loadSubTab = async (forceRefresh: boolean) => {
    if (descEl) descEl.textContent = currentDef()?.description ?? "";
    if (wbLink) {
      wbLink.href = buildInferredWorkbenchUrl(
        snapshot,
        device,
        activeSubTab,
        vrfFilter || undefined,
      );
    }
    const key = `${snapshot}::${device}::${activeSubTab}`;
    if (!forceRefresh && INFERRED_CACHE.has(key)) {
      lastData = INFERRED_CACHE.get(key) || null;
      paintTable();
      return;
    }
    if (tableHost) {
      tableHost.innerHTML = `<div class="muted" style="padding:12px;">Computing ${esc(activeSubTab.replace(/_/g, " "))} for ${esc(device)}…</div>`;
    }
    try {
      const res = await postJson(snapApi("/questions"), {
        question: activeSubTab,
        nodes: [device],
        params: {},
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = (await res.json()) as QuestionApiResponse;
      INFERRED_CACHE.set(key, data);
      lastData = data;
      if (scopePill) {
        const hyd = data.stats?.hydrated_devices;
        const tot = data.stats?.total_devices;
        const ms = data.stats?.elapsed_ms;
        const scopeTxt =
          hyd && tot && hyd < tot
            ? `Neighborhood (${hyd}/${tot} devices)`
            : tot
              ? `Converged (${tot} devices)`
              : "Converged";
        scopePill.textContent = ms !== undefined ? `${scopeTxt} · ${ms}ms` : scopeTxt;
      }
      paintTable();
    } catch (err) {
      if (tableHost) {
        tableHost.innerHTML = `<div class="status-banner is-err">Failed to load ${esc(activeSubTab)}: ${esc(err instanceof Error ? err.message : String(err))}</div>`;
      }
    }
  };

  const bindSubTabButtons = () => {
    container.querySelectorAll<HTMLButtonElement>("[data-inf-subtab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const slug = btn.getAttribute("data-inf-subtab") as InferredSubTab | null;
        if (!slug) return;
        activeSubTab = slug;
        container.querySelectorAll("[data-inf-subtab]").forEach((b) => {
          b.classList.toggle("active", b.getAttribute("data-inf-subtab") === activeSubTab);
        });
        loadSubTab(false);
      });
    });
  };

  container.querySelectorAll<HTMLButtonElement>("[data-inf-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.getAttribute("data-inf-cat") as InferredCategory | null;
      if (!cat) return;
      activeCategory = cat;
      container.querySelectorAll("[data-inf-cat]").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-inf-cat") === activeCategory);
      });
      const firstInCat = INFERRED_SUB_TABS.find((t) => t.category === activeCategory);
      if (firstInCat) activeSubTab = firstInCat.slug;
      if (subTabsHost) {
        subTabsHost.innerHTML = renderCategorySubTabs();
        bindSubTabButtons();
      }
      loadSubTab(false);
    });
  });

  bindSubTabButtons();
  container.querySelector("[data-inf-refresh]")?.addEventListener("click", () => loadSubTab(true));
  vrfSel?.addEventListener("change", () => {
    vrfFilter = vrfSel.value || "";
    if (wbLink) {
      wbLink.href = buildInferredWorkbenchUrl(
        snapshot,
        device,
        activeSubTab,
        vrfFilter || undefined,
      );
    }
    paintTable();
  });
  searchInp?.addEventListener("input", () => {
    textFilter = searchInp.value || "";
    paintTable();
  });

  loadSubTab(false);
}
