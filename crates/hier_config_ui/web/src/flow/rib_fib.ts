/**
 * Lazy-loaded RIB / FIB & Forwarding Tables inspector for both the 3-Pane Provenance Explorer
 * and the Full Neutral Model modal.
 *
 * Never runs eagerly on device open — only queries `routes`, `bgp_rib`, `evpn_rib`,
 * `mpls_lfib`, MPLS TE / TI-LFA, SRv6, Multicast MFIB / RP / MVPN / SMET, `vrf_leaks`,
 * and `lpm_routes` via `POST /api/v1/snapshots/{id}/questions` when the user explicitly
 * opens the RIB / FIB tab.
 */

import { escHtml as esc } from "./assertion_rule";

export type RibSubTab =
  | "routes"
  | "bgp_rib"
  | "evpn_rib"
  | "mpls_lfib"
  | "mpls_te_tunnels"
  | "ti_lfa_backups"
  | "srv6_sid_table"
  | "srv6_locators"
  | "srv6_te_policies"
  | "srv6_ti_lfa_backups"
  | "multicast_mfib"
  | "multicast_rp_status"
  | "mvpn_pmsi_status"
  | "evpn_multicast_smet"
  | "vrf_leaks";

export interface RibFibMountOptions {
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

/** Normalizes both flat `{ columns, rows }` and server `{ table: { columns, rows } }` payloads. */
export function normalizeQuestionRows(data: QuestionApiResponse): {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  total: number;
} {
  const rawCols = data.table?.columns ?? data.columns ?? [];
  const columns = rawCols
    .map((c) => (typeof c === "string" ? c : String(c?.name ?? "")))
    .filter(Boolean);
  const rawRows = data.table?.rows ?? data.rows ?? [];
  const rows: Array<Record<string, unknown>> = rawRows.map((row) => {
    if (Array.isArray(row)) {
      const obj: Record<string, unknown> = {};
      columns.forEach((c, i) => {
        obj[c] = row[i];
      });
      return obj;
    }
    if (row && typeof row === "object") {
      const vals = (row as { values?: unknown }).values;
      if (vals && typeof vals === "object" && !Array.isArray(vals)) {
        return vals as Record<string, unknown>;
      }
      return row;
    }
    return {};
  });
  const total = Number(data.row_count ?? rows.length);
  return { columns, rows, total };
}

export const SUB_TABS: ReadonlyArray<[RibSubTab, string]> = [
  ["routes", "Main RIB / FIB"],
  ["bgp_rib", "BGP RIB"],
  ["evpn_rib", "EVPN RIB"],
  ["mpls_lfib", "MPLS LFIB"],
  ["mpls_te_tunnels", "MPLS TE"],
  ["ti_lfa_backups", "MPLS TI-LFA"],
  ["srv6_sid_table", "SRv6 SIDs"],
  ["srv6_locators", "SRv6 Locators"],
  ["srv6_te_policies", "SRv6 Policies"],
  ["srv6_ti_lfa_backups", "SRv6 TI-LFA"],
  ["multicast_mfib", "Multicast MFIB"],
  ["multicast_rp_status", "PIM RP / MSDP"],
  ["mvpn_pmsi_status", "MVPN PMSI"],
  ["evpn_multicast_smet", "EVPN SMET"],
  ["vrf_leaks", "VRF Leaks"],
];

const PREFERRED_COLS: Record<RibSubTab, string[]> = {
  routes: [
    "vrf",
    "network",
    "prefix",
    "protocol",
    "next_hop",
    "next_hop_ip",
    "next_hop_interface",
    "interface",
    "admin_distance",
    "metric",
    "tag",
    "best",
  ],
  bgp_rib: [
    "vrf",
    "network",
    "prefix",
    "next_hop",
    "next_hop_ip",
    "local_preference",
    "med",
    "as_path",
    "origin",
    "communities",
    "status",
    "best",
  ],
  evpn_rib: [
    "vrf",
    "vni",
    "route_type",
    "rd",
    "prefix",
    "mac",
    "ip",
    "next_hop",
    "vtep",
    "route_targets",
  ],
  mpls_lfib: [
    "in_label",
    "out_label",
    "action",
    "operation",
    "prefix",
    "next_hop",
    "next_hop_interface",
    "fec",
  ],
  mpls_te_tunnels: [
    "tunnel",
    "name",
    "protocol",
    "destination",
    "status",
    "label_stack",
    "hops",
    "metric",
    "reason",
  ],
  ti_lfa_backups: [
    "prefix",
    "protected_interface",
    "protection_type",
    "backup_next_hop",
    "repair_list",
    "sid_stack",
  ],
  srv6_sid_table: ["sid", "locator", "behavior", "vrf", "next_hop", "interface", "usid"],
  srv6_locators: ["name", "prefix", "block_len", "node_len", "func_len", "arg_len", "usid"],
  srv6_te_policies: ["name", "color", "endpoint", "status", "sid_list", "preference", "vrf"],
  srv6_ti_lfa_backups: [
    "prefix",
    "protected_interface",
    "protection_type",
    "backup_next_hop",
    "repair_sids",
  ],
  multicast_mfib: ["vrf", "source", "group", "phase", "iif", "oifs", "rp_addr", "is_ssm", "rpf_ok"],
  multicast_rp_status: ["vrf", "group_prefix", "rp_address", "origin", "priority", "status"],
  mvpn_pmsi_status: ["vrf", "route_type", "tunnel_type", "pmsi_label", "umh_pe", "status"],
  evpn_multicast_smet: ["vrf", "vni", "group", "source", "smet_peers", "imet_peers", "pruned"],
  vrf_leaks: ["source_vrf", "target_vrf", "prefix", "mechanism"],
};

const RIB_CACHE = new Map<string, QuestionApiResponse>();

function fmtCell(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.map(fmtCell).join(", ") : "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

/** Picks ordered display columns for a RIB/FIB table response. */
export function selectRibColumns(
  subTab: RibSubTab,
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
  // Hide redundant `node` column since we are already scoped to a single device
  present.delete("node");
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

/** Builds a Workbench deep-link URL scoped to the active device and RIB question. */
export function buildRibWorkbenchUrl(
  snapshot: string,
  device: string,
  question: RibSubTab | "lpm_routes",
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

/** Builds a Reachability Studio trace URL starting from the active device to an LPM IP. */
export function buildTraceFromDeviceUrl(snapshot: string, device: string, dstIp: string): string {
  const qs = new URLSearchParams({
    snapshot,
    tab: "topology",
    reach_src: device,
    reach_dst: dstIp,
  });
  return `/?${qs.toString()}`;
}

/** Renders the RIB/FIB table rows into HTML (pure helper for testing + DOM updates). */
export function renderRibTableHtml(
  subTab: RibSubTab,
  data: QuestionApiResponse,
  opts: { filterText?: string; vrfFilter?: string; protoFilter?: string },
): { html: string; shown: number; total: number } {
  const { columns: serverCols, rows: allRows, total } = normalizeQuestionRows(data);
  const q = (opts.filterText || "").trim().toLowerCase();
  const vrfF = (opts.vrfFilter || "").trim().toLowerCase();
  const protoF = (opts.protoFilter || "").trim().toLowerCase();

  const filtered = allRows.filter((row) => {
    if (vrfF) {
      const rowVrf = String(row.vrf ?? "").toLowerCase();
      const srcVrf = String(row.source_vrf ?? "").toLowerCase();
      const tgtVrf = String(row.target_vrf ?? "").toLowerCase();
      if (rowVrf !== vrfF && srcVrf !== vrfF && tgtVrf !== vrfF) return false;
    }
    if (protoF && String(row.protocol ?? "").toLowerCase() !== protoF) return false;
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
      html: `<div class="nm-empty">No ${esc(subTab.replace("_", " ").toUpperCase())} entries match the current filter.</div>`,
      shown: 0,
      total,
    };
  }

  const cols = selectRibColumns(subTab, filtered, serverCols);
  const head = cols.map((c) => `<th class="mono">${esc(c.replace(/_/g, " "))}</th>`).join("");
  const body = filtered
    .slice(0, 500)
    .map(
      (r) =>
        `<tr>${cols
          .map((c) => {
            const val = fmtCell(r[c]);
            const cls =
              c === "protocol" || c === "status" || c === "action"
                ? `<td><span class="pill mono">${esc(val)}</span></td>`
                : `<td class="mono">${esc(val)}</td>`;
            return cls;
          })
          .join("")}</tr>`,
    )
    .join("");

  return {
    html: `<div style="overflow-x:auto;max-height:420px;"><table class="data-table" data-testid="rib-fib-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`,
    shown: Math.min(filtered.length, 500),
    total,
  };
}

/** Renders the inline LPM lookup result card. */
export function renderLpmResultHtml(
  snapshot: string,
  device: string,
  ip: string,
  data: QuestionApiResponse,
): string {
  const { rows } = normalizeQuestionRows(data);
  if (rows.length === 0) {
    return `<div class="status-banner is-warn" data-testid="rib-lpm-result" style="margin-top:8px;">No matching route for <span class="mono">${esc(ip)}</span> on <span class="mono">${esc(device)}</span> (packet would be dropped / NO_ROUTE).</div>`;
  }
  const traceUrl = buildTraceFromDeviceUrl(snapshot, device, ip);
  const items = rows
    .slice(0, 8)
    .map((r) => {
      const pfx = fmtCell(r.network ?? r.prefix);
      const vrf = fmtCell(r.vrf ?? "default");
      const proto = fmtCell(r.protocol);
      const nh = fmtCell(r.next_hop ?? r.next_hop_ip);
      const iface = fmtCell(r.next_hop_interface ?? r.interface);
      const ad = r.admin_distance !== undefined ? ` AD ${esc(r.admin_distance)}` : "";
      const metric = r.metric !== undefined ? ` metric ${esc(r.metric)}` : "";
      return (
        `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:4px 0;border-bottom:1px solid var(--border);font-size:12px;">` +
        `<span class="pill pill-ok mono">${esc(pfx)}</span>` +
        `<span class="pill mono">${esc(proto)}</span>` +
        `<span class="muted">VRF</span><span class="mono">${esc(vrf)}</span>` +
        `<span class="muted">via</span><span class="mono">${esc(nh)}</span>` +
        (iface !== "—"
          ? `<span class="muted">dev</span><span class="mono">${esc(iface)}</span>`
          : "") +
        `<span class="muted mono">${ad}${metric}</span>` +
        `</div>`
      );
    })
    .join("");
  return (
    `<div class="nm-card" data-testid="rib-lpm-result" style="margin-top:8px;border-color:var(--accent);">` +
    `<div class="nm-card-title"><span>LPM Match for <span class="mono">${esc(ip)}</span> (${rows.length} path${rows.length === 1 ? "" : "s"})</span>` +
    `<a class="btn-ghost btn-sm" href="${esc(traceUrl)}">▶ Trace from here</a></div>` +
    items +
    `</div>`
  );
}

/** Mounts the lazy RIB / FIB panel inside `opts.container` and fetches on demand. */
export function mountRibFibView(opts: RibFibMountOptions): void {
  const { container, snapshot, device, vrfs, epistemicVerdict, residualCount, snapApi, postJson } =
    opts;
  if (!(container && snapshot && device)) {
    if (container) {
      container.innerHTML = `<div class="nm-empty">Select a snapshot and device to inspect its converged RIB / FIB.</div>`;
    }
    return;
  }

  let activeSubTab: RibSubTab = "routes";
  let vrfFilter = "";
  let protoFilter = "";
  let textFilter = "";

  const vrfList = Array.from(new Set(["default", ...vrfs.filter(Boolean)])).sort();
  const verdict = (epistemicVerdict || "proven").toLowerCase();
  const warnBanner =
    verdict !== "proven" || (residualCount && residualCount > 0)
      ? `<div class="status-banner is-warn" style="margin-bottom:10px;font-size:12px;">` +
        `<strong>Epistemic notice (${esc(verdict)}):</strong> ` +
        `${residualCount ? `${residualCount} unmodeled residual config line(s) on ${esc(device)}` : "Partial model coverage"} — ` +
        `converged RIB/FIB reflects modeled routing &amp; policy state.</div>`
      : "";

  container.innerHTML =
    `<div data-testid="rib-fib-panel">` +
    warnBanner +
    `<div class="nm-card" style="margin-bottom:10px;">` +
    `<div class="nm-card-title"><span>Converged RIB / FIB — <span class="mono">${esc(device)}</span></span>` +
    `<div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">` +
    `<span class="pill mono" data-rib-scope-pill>Converging on demand…</span>` +
    `<button type="button" class="btn-ghost btn-sm" data-rib-refresh>↻ Refresh</button>` +
    `<a class="btn-ghost btn-sm" data-rib-wb-link href="${esc(buildRibWorkbenchUrl(snapshot, device, "routes"))}">▶ Open in Workbench</a>` +
    `</div></div>` +
    `<div style="display:flex;gap:6px;flex-wrap:wrap;margin:8px 0;" data-rib-subtabs>` +
    SUB_TABS.map(
      ([slug, label]) =>
        `<button type="button" class="lens-pill${slug === activeSubTab ? " active" : ""}" data-rib-subtab="${slug}">${esc(label)}</button>`,
    ).join("") +
    `</div>` +
    `<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px;">` +
    `<select data-rib-vrf style="width:140px;"><option value="">All VRFs</option>${vrfList
      .map((v) => `<option value="${esc(v)}">${esc(v)}</option>`)
      .join("")}</select>` +
    `<select data-rib-proto style="width:130px;"><option value="">All Protocols</option>` +
    `<option value="connected">connected</option><option value="local">local</option><option value="static">static</option>` +
    `<option value="ospf">ospf</option><option value="isis">isis</option><option value="bgp">bgp</option><option value="ebgp">ebgp</option><option value="ibgp">ibgp</option>` +
    `</select>` +
    `<input type="text" data-rib-search placeholder="Filter prefix, next-hop, iface…" style="flex:1;min-width:160px;" />` +
    `<span class="muted mono" data-rib-count style="font-size:11.5px;"></span>` +
    `</div>` +
    `<form data-rib-lpm-form style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:10px;padding-top:10px;border-top:1px solid var(--border);">` +
    `<span class="muted mono" style="font-size:11.5px;">show ip route</span>` +
    `<input type="text" data-rib-lpm-ip placeholder="Destination IPv4/IPv6 (e.g. 10.20.30.1)" style="flex:1;min-width:180px;" />` +
    `<button type="submit" class="btn btn-sm">LPM Lookup</button>` +
    `</form>` +
    `<div data-rib-lpm-host></div>` +
    `</div>` +
    `<div data-rib-table-host><div class="muted" style="padding:12px;">Loading converged RIB / FIB…</div></div>` +
    `</div>`;

  const tableHost = container.querySelector<HTMLElement>("[data-rib-table-host]");
  const countEl = container.querySelector<HTMLElement>("[data-rib-count]");
  const scopePill = container.querySelector<HTMLElement>("[data-rib-scope-pill]");
  const wbLink = container.querySelector<HTMLAnchorElement>("[data-rib-wb-link]");
  const vrfSel = container.querySelector<HTMLSelectElement>("[data-rib-vrf]");
  const protoSel = container.querySelector<HTMLSelectElement>("[data-rib-proto]");
  const searchInp = container.querySelector<HTMLInputElement>("[data-rib-search]");
  const lpmForm = container.querySelector<HTMLFormElement>("[data-rib-lpm-form]");
  const lpmIpInp = container.querySelector<HTMLInputElement>("[data-rib-lpm-ip]");
  const lpmHost = container.querySelector<HTMLElement>("[data-rib-lpm-host]");

  let lastData: QuestionApiResponse | null = null;

  const paintTable = () => {
    if (!(tableHost && lastData)) return;
    const { html, shown, total } = renderRibTableHtml(activeSubTab, lastData, {
      filterText: textFilter,
      vrfFilter,
      protoFilter: activeSubTab === "routes" ? protoFilter : "",
    });
    tableHost.innerHTML = html;
    if (countEl) {
      countEl.textContent =
        shown < total ? `${shown} shown of ${total}` : `${total} row${total === 1 ? "" : "s"}`;
    }
  };

  const loadSubTab = async (forceRefresh: boolean) => {
    if (wbLink)
      wbLink.href = buildRibWorkbenchUrl(snapshot, device, activeSubTab, vrfFilter || undefined);
    if (protoSel) protoSel.style.display = activeSubTab === "routes" ? "" : "none";
    const key = `${snapshot}::${device}::${activeSubTab}`;
    if (!forceRefresh && RIB_CACHE.has(key)) {
      lastData = RIB_CACHE.get(key) || null;
      paintTable();
      return;
    }
    if (tableHost) {
      tableHost.innerHTML = `<div class="muted" style="padding:12px;">Computing ${esc(activeSubTab.replace("_", " ").toUpperCase())} for ${esc(device)}…</div>`;
    }
    try {
      const params: Record<string, unknown> = activeSubTab === "routes" ? { limit: 500 } : {};
      const res = await postJson(snapApi("/questions"), {
        question: activeSubTab,
        nodes: [device],
        params,
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = (await res.json()) as QuestionApiResponse;
      RIB_CACHE.set(key, data);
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

  container.querySelectorAll<HTMLButtonElement>("[data-rib-subtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const slug = btn.getAttribute("data-rib-subtab") as RibSubTab | null;
      if (!slug) return;
      activeSubTab = slug;
      container.querySelectorAll("[data-rib-subtab]").forEach((b) => {
        b.classList.toggle("active", b.getAttribute("data-rib-subtab") === activeSubTab);
      });
      loadSubTab(false);
    });
  });

  container.querySelector("[data-rib-refresh]")?.addEventListener("click", () => loadSubTab(true));
  vrfSel?.addEventListener("change", () => {
    vrfFilter = vrfSel.value || "";
    if (wbLink)
      wbLink.href = buildRibWorkbenchUrl(snapshot, device, activeSubTab, vrfFilter || undefined);
    paintTable();
  });
  protoSel?.addEventListener("change", () => {
    protoFilter = protoSel.value || "";
    paintTable();
  });
  searchInp?.addEventListener("input", () => {
    textFilter = searchInp.value || "";
    paintTable();
  });

  lpmForm?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const ip = (lpmIpInp?.value || "").trim();
    if (!(ip && lpmHost)) return;
    lpmHost.innerHTML = `<div class="muted" style="margin-top:6px;font-size:12px;">Running LPM lookup for ${esc(ip)}…</div>`;
    try {
      const params: Record<string, unknown> = { ip };
      if (vrfFilter) params.vrfs = [vrfFilter];
      const res = await postJson(snapApi("/questions"), {
        question: "lpm_routes",
        nodes: [device],
        params,
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = (await res.json()) as QuestionApiResponse;
      lpmHost.innerHTML = renderLpmResultHtml(snapshot, device, ip, data);
    } catch (err) {
      lpmHost.innerHTML = `<div class="status-banner is-err" style="margin-top:8px;">LPM lookup failed: ${esc(err instanceof Error ? err.message : String(err))}</div>`;
    }
  });

  loadSubTab(false);
}
