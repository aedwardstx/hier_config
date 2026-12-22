/**
 * Studio Chrome helpers: Saved Custom Regex Cohorts, Resizable UI Panels,
 * and Diagnostics Capture Mode drawer/beacon.
 */

import { escHtml as esc } from "./assertion_rule";
import { initPagination } from "./pagination";

export { formatPageSummary, initPagination, paginateSlice } from "./pagination";

function readStore(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStore(key: string, val: string): void {
  try {
    localStorage.setItem(key, val);
  } catch {
    /* ignore quota/private-mode errors */
  }
}

export function initSavedCohorts(): void {
  const bar = document.getElementById("saved-cohorts-bar");
  const saveBtn = document.getElementById("save-cohort-btn");
  const form = document.getElementById("topo-projection-form") as HTMLFormElement | null;
  if (!(bar && form)) return;
  const STORE_KEY = "hc_saved_cohorts";
  interface SavedCohort {
    label: string;
    node_regex?: string;
    cohort_regex?: string;
  }
  const loadSaved = (): SavedCohort[] => {
    try {
      const v = JSON.parse(readStore(STORE_KEY) || "[]");
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  };
  const persist = (items: SavedCohort[]) =>
    writeStore(STORE_KEY, JSON.stringify(items.slice(0, 20)));
  const renderBar = () => {
    const items = loadSaved();
    if (!items.length) {
      bar.style.display = "none";
      bar.innerHTML = "";
      return;
    }
    bar.style.display = "flex";
    bar.innerHTML =
      `<span class="muted" style="font-weight:600;">Saved Cohorts:</span>` +
      items
        .map(
          (it, idx) =>
            `<span class="saved-cohort-chip" data-saved-idx="${idx}" title="Apply ${esc(it.node_regex || "")} ${esc(it.cohort_regex || "")}">${esc(it.label)}<button type="button" class="saved-cohort-del" data-del-idx="${idx}" aria-label="Delete cohort">×</button></span>`,
        )
        .join("");
    bar.querySelectorAll<HTMLElement>(".saved-cohort-chip").forEach((chip) => {
      chip.addEventListener("click", (ev) => {
        if ((ev.target as HTMLElement | null)?.closest(".saved-cohort-del")) return;
        const it = loadSaved()[Number(chip.getAttribute("data-saved-idx"))];
        if (!it) return;
        const nr = form.querySelector<HTMLInputElement>('[name="node_regex"]');
        const cr = form.querySelector<HTMLInputElement>('[name="cohort_regex"]');
        if (nr) nr.value = it.node_regex || "";
        if (cr) cr.value = it.cohort_regex || "";
        form.requestSubmit();
      });
    });
    bar.querySelectorAll<HTMLElement>(".saved-cohort-del").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const idx = Number(btn.getAttribute("data-del-idx"));
        const items = loadSaved();
        items.splice(idx, 1);
        persist(items);
        renderBar();
      });
    });
  };
  saveBtn?.addEventListener("click", () => {
    const nr = (form.querySelector<HTMLInputElement>('[name="node_regex"]')?.value || "").trim();
    const cr = (form.querySelector<HTMLInputElement>('[name="cohort_regex"]')?.value || "").trim();
    if (!(nr || cr)) return;
    const defaultLabel = nr || cr;
    const label = (window.prompt("Cohort preset label:", defaultLabel) || defaultLabel).trim();
    if (!label) return;
    const items = loadSaved().filter((x) => x.label !== label);
    items.unshift({ label, node_regex: nr, cohort_regex: cr });
    persist(items);
    renderBar();
  });
  renderBar();
}

export function initResizablePanels(): void {
  const sizeKey = (k: string) => `hc_panel_size:${k}`;
  const syncDrawer = () =>
    (window as unknown as { __hcSyncDrawerReserve?: () => void }).__hcSyncDrawerReserve?.();

  document
    .querySelectorAll<HTMLElement>(".panel-resize-handle[data-resize-target]")
    .forEach((handle) => {
      const key = handle.getAttribute("data-resize-key") || "";
      const target = document.getElementById(handle.getAttribute("data-resize-target") || "");
      const axis = handle.getAttribute("data-resize-axis") || "x-left";
      const minV = Number(handle.getAttribute("data-resize-min") || 260);
      const maxV = Number(handle.getAttribute("data-resize-max") || 1100);
      const defV = Number(handle.getAttribute("data-resize-default") || 420);
      if (!target) return;

      const applyVal = (v: number) => {
        const clamped = Math.max(minV, Math.min(maxV, Math.round(v)));
        if (axis === "x-left") {
          target.style.width = `${clamped}px`;
          syncDrawer();
        } else if (axis === "y-bottom") {
          target.style.height = `${clamped}px`;
          target.style.maxHeight = `${maxV}px`;
        }
        window.__hcCanvasRedraw?.();
      };
      const saved = Number(readStore(sizeKey(key)));
      if (saved && !Number.isNaN(saved)) applyVal(saved);

      handle.addEventListener("dblclick", (ev) => {
        ev.stopPropagation();
        try {
          localStorage.removeItem(sizeKey(key));
        } catch {
          /* ignore */
        }
        applyVal(defV);
      });
      handle.addEventListener("pointerdown", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        handle.classList.add("is-dragging");
        document.body.classList.add("is-resizing");
        const startX = ev.clientX;
        const startY = ev.clientY;
        const rect = target.getBoundingClientRect();
        const startSize = axis === "x-left" ? rect.width : rect.height;
        const onMove = (me: PointerEvent) => {
          const delta = axis === "x-left" ? startX - me.clientX : me.clientY - startY;
          applyVal(startSize + delta);
        };
        const onUp = () => {
          handle.classList.remove("is-dragging");
          document.body.classList.remove("is-resizing");
          const cur =
            axis === "x-left"
              ? target.getBoundingClientRect().width
              : target.getBoundingClientRect().height;
          if (key) writeStore(sizeKey(key), String(Math.round(cur)));
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      });
    });

  document.querySelectorAll<HTMLElement>("[data-split-key]").forEach((grid) => {
    const key = grid.getAttribute("data-split-key") || "";
    const savedTracks = readStore(sizeKey(key));
    if (savedTracks) grid.style.setProperty("--split-tracks", savedTracks);
    grid.querySelectorAll<HTMLElement>(".panel-resize-col[data-resize-grid]").forEach((handle) => {
      const colIdx = Number(handle.getAttribute("data-resize-col") || 0);
      handle.addEventListener("dblclick", (ev) => {
        ev.stopPropagation();
        try {
          localStorage.removeItem(sizeKey(key));
        } catch {
          /* ignore */
        }
        grid.style.removeProperty("--split-tracks");
      });
      handle.addEventListener("pointerdown", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        handle.classList.add("is-dragging");
        document.body.classList.add("is-resizing");
        const children = Array.from(grid.children).filter(
          (el): el is HTMLElement => !el.classList.contains("panel-resize-col"),
        );
        const widths = children.map((el) => el.getBoundingClientRect().width);
        const startX = ev.clientX;
        const onMove = (me: PointerEvent) => {
          const dx = me.clientX - startX;
          const next = widths.slice();
          const minCol = 200;
          const wLeft = widths[colIdx] ?? minCol;
          const wRight = widths[colIdx + 1] ?? minCol;
          const pairTotal = wLeft + wRight;
          const leftW = Math.max(minCol, Math.min(pairTotal - minCol, wLeft + dx));
          next[colIdx] = leftW;
          next[colIdx + 1] = pairTotal - leftW;
          const totalW = next.reduce((a, b) => a + b, 0) || 1;
          const frs = next.map((w) => `${((w / totalW) * next.length).toFixed(3)}fr`);
          grid.style.setProperty("--split-tracks", frs.join(" 8px "));
        };
        const onUp = () => {
          handle.classList.remove("is-dragging");
          document.body.classList.remove("is-resizing");
          const tracks = grid.style.getPropertyValue("--split-tracks");
          if (key && tracks) writeStore(sizeKey(key), tracks);
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      });
    });
  });

  initPagination();
}

export interface DiagnosticsDeps {
  snapshot: string;
  pill: (text: string, cls?: string) => string;
  copyText: (text: string) => Promise<void>;
}

export function initDiagnostics(deps: DiagnosticsDeps): void {
  const byId = (id: string) => document.getElementById(id);
  const rawFetch = window.fetch.bind(window);
  const diagTrigger = byId("studio-diag-trigger");
  const diagDrawer = byId("studio-diag-drawer");
  const diagBody = byId("diag-drawer-body");
  const diagPathEl = byId("diag-log-path");
  const diagCopyStatus = byId("diag-copy-status");
  const syncDrawer = () =>
    (window as unknown as { __hcSyncDrawerReserve?: () => void }).__hcSyncDrawerReserve?.();
  let latestBundle: { markdown?: string } | null = null;
  const updateDiagPill = (count: number) => {
    if (diagTrigger) diagTrigger.textContent = `Diag (${count})`;
  };
  const sendClientDiag = (payload: Record<string, unknown>) => {
    try {
      rawFetch("/api/v1/diagnostics/client", {
        method: "POST",
        headers: { "content-type": "application/json" },
        keepalive: true,
        body: JSON.stringify({
          route: location.pathname + location.search,
          snapshot_id: deps.snapshot || null,
          ...payload,
        }),
      })
        .then((r) => (r.ok ? r.json() : null))
        .then((d: { total_events?: number } | null) => {
          if (d && typeof d.total_events === "number") updateDiagPill(d.total_events);
        })
        .catch(() => {});
    } catch {
      /* ignore */
    }
  };

  window.addEventListener("error", (ev) =>
    sendClientDiag({
      level: "error",
      kind: "window_error",
      message: ev.message || "Uncaught window error",
      source: ev.filename || null,
      line: ev.lineno || null,
      column: ev.colno || null,
      stack: ev.error?.stack ? String(ev.error.stack).slice(0, 512) : null,
    }),
  );
  window.addEventListener("unhandledrejection", (ev) => {
    const r = ev.reason;
    sendClientDiag({
      level: "error",
      kind: "unhandledrejection",
      message: r instanceof Error ? r.message : String(r || "Unhandled promise rejection"),
      stack: r instanceof Error && r.stack ? String(r.stack).slice(0, 512) : null,
    });
  });
  window.fetch = (async (...args: Parameters<typeof fetch>) => {
    const first = args[0];
    const reqUrl =
      typeof first === "string" ? first : first instanceof URL ? first.href : first.url || "";
    const isDiag = reqUrl.includes("/api/v1/diagnostics/client");
    try {
      const res = await rawFetch(...args);
      if (!(isDiag || res.ok)) {
        sendClientDiag({
          level: res.status >= 500 ? "error" : "warn",
          kind: "fetch_error",
          route: reqUrl,
          status: res.status,
          message: `fetch ${reqUrl} failed with HTTP ${res.status}`,
        });
      }
      return res;
    } catch (err) {
      if (!isDiag) {
        sendClientDiag({
          level: "error",
          kind: "fetch_error",
          route: reqUrl,
          message: `fetch ${reqUrl} network error: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      throw err;
    }
  }) as typeof fetch;

  interface DiagGroup {
    rank: number;
    count: number;
    level: string;
    category: string;
    sample_message: string;
    sample_route?: string;
    suggested_entrypoints?: string[];
  }
  const renderDiagBundle = (bundle: {
    total_events?: number;
    log_path?: string;
    category_counts?: Record<string, number>;
    groups?: DiagGroup[];
    markdown?: string;
  }) => {
    latestBundle = bundle;
    updateDiagPill(bundle.total_events || 0);
    if (diagPathEl && bundle.log_path) diagPathEl.textContent = bundle.log_path;
    if (!diagBody) return;
    const cats = Object.entries(bundle.category_counts || {})
      .map(([k, v]) => deps.pill(`${k}: ${v}`, "mono"))
      .join(" ");
    const groups = Array.isArray(bundle.groups) ? bundle.groups : [];
    if (!groups.length) {
      diagBody.innerHTML = `<div class="empty-ok">No warnings or errors captured in this session.</div>`;
      return;
    }
    const rowsHtml = groups
      .map((g) => {
        const eps = (g.suggested_entrypoints || []).map((p) => `<code>${esc(p)}</code>`).join(", ");
        return (
          `<div class="nm-card"><div class="nm-card-title"><span>#${g.rank} ${deps.pill(`${g.count}×`, "mono")} ${deps.pill(g.level, g.level === "error" ? "pill-err" : "pill-warn")} ${deps.pill(g.category, "mono")}</span></div>` +
          `<div class="mono" style="font-size:11.5px;margin-bottom:4px;word-break:break-word;">${esc(g.sample_message)}</div>` +
          `<div class="muted" style="font-size:11px;">Route: <code>${esc(g.sample_route || "-")}</code>${eps ? ` • Fix: ${eps}` : ""}</div></div>`
        );
      })
      .join("");
    diagBody.innerHTML =
      (cats
        ? `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;">${cats}</div>`
        : "") + rowsHtml;
  };

  const refreshDiagBundle = async () => {
    try {
      const res = await rawFetch("/api/v1/diagnostics/bundle");
      if (res.ok) renderDiagBundle(await res.json());
    } catch {
      /* ignore */
    }
  };
  byId("studio-diag-trigger")?.addEventListener("click", () => {
    if (diagDrawer) {
      diagDrawer.classList.add("is-open");
      syncDrawer();
      void refreshDiagBundle();
    }
  });
  byId("diag-close")?.addEventListener("click", () => {
    diagDrawer?.classList.remove("is-open");
    syncDrawer();
  });
  byId("diag-refresh-btn")?.addEventListener("click", () => void refreshDiagBundle());
  byId("diag-clear-btn")?.addEventListener("click", async () => {
    try {
      await rawFetch("/api/v1/diagnostics/clear", { method: "POST" });
      if (diagCopyStatus) diagCopyStatus.textContent = "Diagnostics buffer cleared.";
      void refreshDiagBundle();
    } catch {
      /* ignore */
    }
  });
  byId("diag-copy-prompt-btn")?.addEventListener("click", async () => {
    if (!latestBundle) await refreshDiagBundle();
    try {
      await deps.copyText(latestBundle?.markdown || "No diagnostics captured.");
      if (diagCopyStatus) {
        diagCopyStatus.textContent =
          "Copied sanitized Agent Prompt (Markdown + JSONL path) to clipboard.";
      }
    } catch {
      if (diagCopyStatus) {
        diagCopyStatus.textContent =
          "Clipboard unavailable — fetch GET /api/v1/diagnostics/bundle directly.";
      }
    }
  });
}

export interface FlowAndPaletteDeps {
  meta: { snapshot?: string; tab?: string; lens?: string; largeFleet?: boolean };
  graph: {
    nodes?: Array<{
      id: string;
      label: string;
      x: number;
      y: number;
      role?: string;
      platform?: string;
      epistemic_verdict?: string;
      metadata?: { ips?: string; vrf_list?: string };
    }>;
    edges?: Array<{ id: string; source: string; target: string; protocol: string; label: string }>;
  } | null;
  catalog: Array<{
    id: string;
    kind: string;
    device_count: number;
    preset_count: number;
    loaded?: boolean;
  }>;
  traceData: Record<string, unknown> | null;
  svg: Element | null;
  snapApi: (suffix: string) => string;
  topoHref: (extra: string) => string;
  postJson: (url: string, body: unknown) => Promise<Response>;
  pill: (text: string, cls?: string) => string;
  bindModal: (modal: Element | null, closeId: string | null) => () => void;
  bindFilterPills: (root: ParentNode, attr: string, onSelect: (cat: string) => void) => void;
  focusNode: (id: string) => void;
  openDeviceInspector: (id: string) => void;
  openEdgeInspector: (id: string) => void;
  closeDrillModal: () => void;
  closeModelModal: () => void;
  closeDrawer: () => void;
  fitCanvas: () => void;
}

export function initFlowAndPalette(deps: FlowAndPaletteDeps): void {
  const byId = (id: string) => document.getElementById(id);
  const { meta, graph, catalog, svg } = deps;
  let playTimer: ReturnType<typeof setInterval> | null = null;
  let currentTrace = deps.traceData;

  const renderFlowPlayback = (report: Record<string, unknown> | null) => {
    const timelineHost = byId("flow-timeline-host");
    const flowLayer = byId("viz-flow-layer");
    if (!(timelineHost && report)) return;
    if (playTimer) {
      clearInterval(playTimer);
      playTimer = null;
    }
    if (flowLayer) flowLayer.innerHTML = "";

    const hops: Array<{ node: string; action: string }> = [];
    const traces = report.traces;
    const firstTrace = Array.isArray(traces)
      ? (traces[0] as { hops?: Array<Record<string, unknown>> })
      : null;
    if (firstTrace && Array.isArray(firstTrace.hops)) {
      firstTrace.hops.forEach((h) => {
        const node = String(h.node || h.device || h.hostname || "");
        const steps = Array.isArray(h.steps) ? (h.steps as Array<{ action?: string }>) : [];
        const action = String(
          h.disposition || h.action || steps[steps.length - 1]?.action || "FORWARD",
        );
        if (node) hops.push({ node, action });
      });
    }
    const tbl = report.table as { rows?: Array<Record<string, unknown>> } | undefined;
    if (!hops.length && Array.isArray(tbl?.rows)) {
      tbl.rows.forEach((r) => {
        const vals = (r.values as Record<string, unknown> | undefined) || r;
        const node = vals.node || vals.hop_node || vals.start_node;
        if (node && !hops.some((x) => x.node === String(node))) {
          hops.push({
            node: String(node),
            action: String(vals.disposition || vals.status || "HOP"),
          });
        }
      });
    }

    const badge = `<span class="pill ${report.accepted ? "pill-ok" : "pill-err"}">${report.accepted ? "ACCEPTED / DELIVERED" : "DROPPED / UNREACHABLE"}</span>`;
    if (!hops.length) {
      timelineHost.innerHTML = `<div class="hop-timeline">${badge}<span class="muted">Epistemic: ${esc(report.epistemic_verdict || "proven")}</span></div>`;
      return;
    }

    let activeStep = 0;
    const drawOverlay = (upTo: number) => {
      if (!(flowLayer && graph?.nodes)) return;
      const nodeMap = new Map(graph.nodes.map((n) => [n.id, n]));
      let markup = "";
      for (let i = 0; i < Math.min(upTo, hops.length - 1); i++) {
        const a = nodeMap.get(hops[i]?.node ?? "");
        const b = nodeMap.get(hops[i + 1]?.node ?? "");
        if (a && b) {
          markup += `<line class="viz-flow-path" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" marker-end="url(#viz-arrow-flow)"/>`;
        }
      }
      for (let i = 0; i <= Math.min(upTo, hops.length - 1); i++) {
        const n = nodeMap.get(hops[i]?.node ?? "");
        if (n) {
          markup +=
            `<g><circle cx="${n.x - 74}" cy="${n.y - 24}" r="11" fill="#0284c7" stroke="#fff" stroke-width="1.8"/>` +
            `<text x="${n.x - 74}" y="${n.y - 20}" fill="#fff" font-family="ui-monospace,monospace" font-size="10" font-weight="700" text-anchor="middle">${i + 1}</text></g>`;
        }
      }
      flowLayer.innerHTML = markup;
      timelineHost.querySelectorAll(".hop-step").forEach((el, idx) => {
        el.classList.toggle("is-active", idx === upTo);
      });
    };

    timelineHost.innerHTML =
      `<div class="hop-timeline">${badge}` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-play-btn">▶ Play</button>` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-clear-btn">Clear</button>` +
      hops
        .map(
          (h, i) =>
            `<button type="button" class="hop-step" data-hop-idx="${i}"><span class="mono">${i + 1}.</span> ${esc(h.node)} <span class="muted">${esc(h.action)}</span></button>`,
        )
        .join('<span class="muted">→</span>') +
      `</div>`;

    drawOverlay(hops.length - 1);
    timelineHost.querySelectorAll(".hop-step").forEach((el) => {
      el.addEventListener("click", () => {
        activeStep = Number(el.getAttribute("data-hop-idx") || 0);
        drawOverlay(activeStep);
        const hop = hops[activeStep];
        if (hop) deps.focusNode(hop.node);
      });
    });
    byId("hop-play-btn")?.addEventListener("click", () => {
      if (playTimer) {
        clearInterval(playTimer);
        playTimer = null;
        return;
      }
      activeStep = 0;
      drawOverlay(0);
      playTimer = setInterval(() => {
        activeStep = (activeStep + 1) % hops.length;
        drawOverlay(activeStep);
      }, 900);
    });
    byId("hop-clear-btn")?.addEventListener("click", () => {
      if (playTimer) {
        clearInterval(playTimer);
        playTimer = null;
      }
      if (flowLayer) flowLayer.innerHTML = "";
      timelineHost.innerHTML = "";
    });
  };
  if (currentTrace) renderFlowPlayback(currentTrace);

  const traceForm = byId("studio-trace-form") as HTMLFormElement | null;
  if (traceForm && meta.snapshot) {
    traceForm.addEventListener("submit", async (ev) => {
      const val = (name: string) =>
        (
          traceForm.querySelector<HTMLInputElement | HTMLSelectElement>(`[name="${name}"]`)
            ?.value || ""
        ).trim();
      const startNode = val("trace_src_node");
      const srcIp = val("trace_src_ip");
      const dstIp = val("trace_dst_ip");
      const mode = val("trace_mode") || "trace";
      if (!(startNode && srcIp && dstIp)) return;
      ev.preventDefault();
      const timelineHost = byId("flow-timeline-host");
      if (timelineHost) {
        timelineHost.innerHTML = `<div class="hop-timeline"><span class="muted">Running ${esc(mode)} from ${esc(startNode)} (${esc(srcIp)} → ${esc(dstIp)})...</span></div>`;
      }
      try {
        const res = await deps.postJson(
          deps.snapApi(mode === "policy_path" ? "/policy-path" : "/trace"),
          {
            start_node: startNode,
            src_ip: srcIp,
            dst_ip: dstIp,
            protocol: "tcp",
            dst_port: 443,
          },
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        currentTrace = (await res.json()) as Record<string, unknown>;
        renderFlowPlayback(currentTrace);
      } catch (err) {
        if (timelineHost) {
          timelineHost.innerHTML = `<div class="hop-timeline"><span class="pill pill-err">Trace failed: ${esc(err instanceof Error ? err.message : String(err))}</span></div>`;
        }
      }
    });
  }

  const hiddenProtos = new Set<string>();
  document.querySelectorAll("[data-proto-toggle]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const proto = chip.getAttribute("data-proto-toggle") || "";
      const off = !hiddenProtos.has(proto);
      if (off) hiddenProtos.add(proto);
      else hiddenProtos.delete(proto);
      chip.classList.toggle("is-off", off);
      if (svg) {
        svg.querySelectorAll<HTMLElement>(".viz-edge").forEach((el) => {
          el.style.display = hiddenProtos.has(el.getAttribute("data-protocol") || "") ? "none" : "";
        });
      }
    });
  });

  // Global Command Palette
  const cmdModal = byId("studio-cmd-modal");
  const cmdInput = byId("studio-cmd-input") as HTMLInputElement | null;
  const cmdList = byId("studio-cmd-list") as
    | (HTMLElement & { _filtered?: Array<{ action: () => void }> })
    | null;
  interface CmdItem {
    type: string;
    title: string;
    sub: string;
    action: () => void;
  }
  let cmdItems: CmdItem[] = [];
  let cmdIndex = 0;
  let cmdSearchTimer: ReturnType<typeof setTimeout> | null = null;
  let cmdRemoteItems: CmdItem[] = [];
  let cmdLastRemoteQuery = "";
  const closeCmd = deps.bindModal(cmdModal, null);

  const buildCommandItems = (): CmdItem[] => {
    const out: CmdItem[] = [];
    const snapEnc = encodeURIComponent(meta.snapshot || "");
    (graph?.nodes || []).forEach((n) => {
      out.push({
        type: "Device",
        title: n.label,
        sub:
          [n.role, n.platform, n.metadata?.ips, n.metadata?.vrf_list].filter(Boolean).join(" ") ||
          n.epistemic_verdict ||
          "",
        action: () => {
          closeCmd();
          deps.focusNode(n.id);
          deps.openDeviceInspector(n.id);
        },
      });
    });
    (graph?.edges || []).forEach((e) => {
      out.push({
        type: "Link",
        title: `${e.source} ↔ ${e.target}`,
        sub: `${e.protocol.toUpperCase()} · ${e.label}`,
        action: () => {
          closeCmd();
          deps.openEdgeInspector(e.id);
        },
      });
    });
    catalog.forEach((c) => {
      out.push({
        type: c.kind === "example_dir" ? "Example" : "Scenario",
        title: c.id,
        sub: `${c.device_count} devices · ${c.preset_count} presets${c.loaded ? " · loaded" : ""}`,
        action: () => {
          const f = document.createElement("form");
          f.method = "post";
          f.action = "/ui/load-dataset";
          f.innerHTML = `<input type="hidden" name="dataset_id" value="${esc(c.id)}"/><input type="hidden" name="tab" value="${esc(meta.tab || "topology")}"/>`;
          document.body.appendChild(f);
          f.submit();
        },
      });
    });
    if (meta.snapshot) {
      [
        "neutral_query",
        "routes",
        "bgp_session_compatibility",
        "ospf_session_compatibility",
        "interfaces",
        "site_symmetry",
        "unknowns",
      ].forEach((q) => {
        out.push({
          type: "Question",
          title: q,
          sub: "Run in Question Workbench",
          action: () => {
            window.location.href = `/?snapshot=${snapEnc}&tab=workbench&question=${encodeURIComponent(q)}`;
          },
        });
      });
    }
    return out;
  };

  const renderCmdItemsNow = (needle: string) => {
    if (!cmdList) return;
    const combined = [
      ...cmdRemoteItems,
      ...cmdItems.filter(
        (it) => !needle || `${it.type} ${it.title} ${it.sub}`.toLowerCase().includes(needle),
      ),
    ].slice(0, 40);
    cmdIndex = Math.min(cmdIndex, Math.max(0, combined.length - 1));
    cmdList._filtered = combined;
    if (!combined.length) {
      cmdList.innerHTML = `<div class="muted" style="padding:18px;text-align:center;">No matching devices, links, datasets, or questions.</div>`;
      return;
    }
    cmdList.innerHTML = combined
      .map(
        (it, idx) =>
          `<div class="cmd-item${idx === cmdIndex ? " is-active" : ""}" data-cmd-idx="${idx}">` +
          `<div><strong>${esc(it.title)}</strong><div class="muted" style="font-size:11.5px;">${esc(it.sub)}</div></div>${deps.pill(it.type)}</div>`,
      )
      .join("");
    cmdList.querySelectorAll(".cmd-item").forEach((el) => {
      el.addEventListener("click", () => {
        combined[Number(el.getAttribute("data-cmd-idx"))]?.action();
      });
    });
  };

  const renderCmdList = (q: string) => {
    if (!cmdList) return;
    const needle = (q || "").trim().toLowerCase();
    if (!needle) {
      cmdRemoteItems = [];
      cmdLastRemoteQuery = "";
    }
    renderCmdItemsNow(needle);
    if (meta.largeFleet && meta.snapshot && needle.length >= 1 && needle !== cmdLastRemoteQuery) {
      if (cmdSearchTimer) clearTimeout(cmdSearchTimer);
      cmdSearchTimer = setTimeout(async () => {
        cmdLastRemoteQuery = needle;
        try {
          const res = await fetch(
            deps.snapApi(`/devices?q=${encodeURIComponent(needle)}&limit=25`),
          );
          if (!res.ok || cmdLastRemoteQuery !== needle) return;
          const devs = (await res.json()) as unknown;
          cmdRemoteItems = (Array.isArray(devs) ? devs : []).map((dev) => ({
            type: "Focus CoI",
            title: String(dev),
            sub: "Hydrate device + 2-hop Cone of Influence on canvas",
            action: () => {
              window.location.href = deps.topoHref(
                `coi=${encodeURIComponent(String(dev))}&coi_hops=2`,
              );
            },
          }));
          renderCmdItemsNow(needle);
        } catch {
          /* ignore */
        }
      }, 120);
    }
  };

  const openCmd = () => {
    if (!cmdModal) return;
    cmdItems = buildCommandItems();
    cmdIndex = 0;
    cmdModal.classList.add("is-open");
    if (cmdInput) {
      cmdInput.value = "";
      cmdInput.focus();
    }
    renderCmdList("");
  };

  byId("studio-cmd-trigger")?.addEventListener("click", openCmd);
  cmdInput?.addEventListener("input", () => {
    cmdIndex = 0;
    renderCmdList(cmdInput.value);
  });
  cmdInput?.addEventListener("keydown", (ev) => {
    const list = cmdList?._filtered || [];
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      cmdIndex = Math.min(list.length - 1, cmdIndex + 1);
      renderCmdList(cmdInput.value);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      cmdIndex = Math.max(0, cmdIndex - 1);
      renderCmdList(cmdInput.value);
    } else if (ev.key === "Enter" && list[cmdIndex]) {
      ev.preventDefault();
      list[cmdIndex]?.action();
    } else if (ev.key === "Escape") {
      closeCmd();
    }
  });

  // Dataset Switcher Modal
  const dsModal = byId("studio-dataset-modal");
  const dsInput = byId("studio-dataset-search") as HTMLInputElement | null;
  let dsCat = "all";
  const filterDatasets = () => {
    const q = (dsInput?.value || "").trim().toLowerCase();
    document.querySelectorAll<HTMLElement>(".dataset-card").forEach((card) => {
      const text = (card.getAttribute("data-ds-search") || "").toLowerCase();
      const kind = card.getAttribute("data-ds-kind") || "";
      const loaded = card.getAttribute("data-ds-loaded") === "true";
      const catOk = dsCat === "all" || (dsCat === "loaded" ? loaded : kind === dsCat);
      card.style.display = catOk && (!q || text.includes(q)) ? "" : "none";
    });
  };
  const closeDsModal = deps.bindModal(dsModal, "studio-dataset-close");
  byId("studio-dataset-trigger")?.addEventListener("click", () => {
    dsModal?.classList.add("is-open");
    dsInput?.focus();
    filterDatasets();
  });
  dsInput?.addEventListener("input", filterDatasets);
  deps.bindFilterPills(document, "data-ds-filter", (cat) => {
    dsCat = cat;
    filterDatasets();
  });

  window.addEventListener("keydown", (ev) => {
    const tag = ((ev.target as HTMLElement | null)?.tagName || "").toLowerCase();
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      openCmd();
      return;
    }
    if (ev.key === "Escape") {
      closeCmd();
      deps.closeDrillModal();
      deps.closeModelModal();
      closeDsModal();
      deps.closeDrawer();
      return;
    }
    if (tag === "input" || tag === "textarea" || tag === "select") return;
    if (ev.key === "/") {
      ev.preventDefault();
      openCmd();
    } else if (ev.key === "+" || ev.key === "=") {
      byId("viz-zoom-in")?.click();
    } else if (ev.key === "-") {
      byId("viz-zoom-out")?.click();
    } else if (ev.key === "0") {
      deps.fitCanvas();
    }
  });
}

export function initDirectoryLoader(
  tab: string,
  postJson: (url: string, body: unknown) => Promise<Response>,
): void {
  const byId = (id: string) => document.getElementById(id);
  byId("studio-load-dir-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const path = ((byId("studio-load-dir-path") as HTMLInputElement | null)?.value || "").trim();
    const name = ((byId("studio-load-dir-name") as HTMLInputElement | null)?.value || "").trim();
    const statusEl = byId("studio-load-dir-status");
    if (!path) return;
    if (statusEl) statusEl.textContent = "Loading directory...";
    try {
      const res = await postJson(
        "/api/v1/datasets/load-directory",
        name ? { path, name } : { path },
      );
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const summary = (await res.json()) as { id?: string };
      window.location.href = `/?snapshot=${encodeURIComponent(summary.id || "")}&tab=${encodeURIComponent(tab)}`;
    } catch (err) {
      if (statusEl) {
        statusEl.style.color = "var(--err)";
        statusEl.textContent = `Load failed: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
  });
}
