import type { FlowAndPaletteDeps } from "../flow/chrome";
import { kvGrid, renderJsonOrTextDetails } from "./neutral_helpers";
import {
  $,
  $$,
  bindFilterPills,
  bindModal,
  bindTextFilter,
  copyText,
  type InspectorController,
  loadJson,
  type ModalController,
  pill,
  postJson,
  type StudioRuntime,
} from "./types";

export function initStudioControls(
  runtime: StudioRuntime,
  modals: ModalController,
  inspector: InspectorController,
): void {
  const { meta, graph, catalog, traceData, snapApi, topoHref } = runtime;
  const { closeDrillModal, closeModelModal } = modals;
  const { svg, focusNode, openDeviceInspector, openEdgeInspector, closeDrawer, fitCanvas } =
    inspector;
  // 2c & 2d. Saved Custom Regex Cohorts & Resizable UI Panels
  window.__hcStudio?.chrome?.initSavedCohorts?.();
  window.__hcStudio?.chrome?.initResizablePanels?.();

  // 3, 4 & 5. Flow Playback, Protocol Filters, Command Palette & Dataset Switcher
  window.__hcStudio?.chrome?.initFlowAndPalette?.({
    meta,
    graph: graph as FlowAndPaletteDeps["graph"],
    catalog: catalog as unknown as FlowAndPaletteDeps["catalog"],
    traceData,
    svg,
    snapApi,
    topoHref,
    postJson,
    pill,
    bindModal,
    bindFilterPills,
    focusNode,
    openDeviceInspector,
    openEdgeInspector,
    closeDrillModal,
    closeModelModal,
    closeDrawer,
    fitCanvas,
  });

  // 6. Sortable & Filterable Tables, Edge Row Clicks, Clipboard & CLI Filter
  $$("[data-table-filter]").forEach((inp) => {
    if (!(inp instanceof HTMLInputElement)) return;
    const tbl = $(inp.getAttribute("data-table-filter") || "");
    if (tbl) {
      bindTextFilter(inp, () =>
        Array.from($$("tbody tr", tbl)).filter(
          (el): el is HTMLElement => el instanceof HTMLElement,
        ),
      );
    }
  });

  // Delegated universal column sorting for all static & dynamically rendered tables (natural numeric + IPv4-aware).
  const isEmptySortVal = (v: string): boolean => !v || v === "—" || v === "-" || v === "–";
  const parseIpv4Key = (v: string): [number, number] | null => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?(?:\s|$)/.exec(v);
    if (!m) return null;
    const o0 = Number(m[1]);
    const o1 = Number(m[2]);
    const o2 = Number(m[3]);
    const o3 = Number(m[4]);
    if (o0 > 255 || o1 > 255 || o2 > 255 || o3 > 255) return null;
    const ipNum = ((o0 * 256 + o1) * 256 + o2) * 256 + o3;
    return [ipNum, m[5] !== undefined ? Number(m[5]) : 32];
  };
  const parseNumericKey = (v: string): number | null => {
    const cleaned = v
      .replace(/,/g, "")
      .replace(/(%|ms|s)$/i, "")
      .trim();
    if (!(cleaned && /^-?\d+(?:\.\d+)?$/.test(cleaned))) return null;
    const numVal = Number(cleaned);
    return Number.isFinite(numVal) ? numVal : null;
  };
  const compareTableCells = (av: string, bv: string, asc: boolean): number => {
    const ae = isEmptySortVal(av);
    const be = isEmptySortVal(bv);
    if (ae && be) return 0;
    if (ae) return 1;
    if (be) return -1;
    const ipA = parseIpv4Key(av);
    const ipB = parseIpv4Key(bv);
    let cmp: number;
    if (ipA && ipB) {
      cmp = ipA[0] - ipB[0] || ipA[1] - ipB[1];
    } else {
      const na = parseNumericKey(av);
      const nb = parseNumericKey(bv);
      cmp =
        na !== null && nb !== null
          ? na - nb
          : av.localeCompare(bv, undefined, { numeric: true, sensitivity: "base" });
    }
    return asc ? cmp : -cmp;
  };
  document.addEventListener("click", (ev) => {
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) return;
    const th = target.closest("thead th");
    if (!(th instanceof HTMLTableCellElement) || target.closest("input, button, select, a")) return;
    const table = th.closest("table");
    if (
      !table ||
      table.getAttribute("data-sortable") === "false" ||
      th.getAttribute("data-sortable") === "false"
    )
      return;
    const tbody = table.tBodies?.[0] || table.querySelector("tbody");
    if (!tbody) return;
    const colIdx = th.cellIndex;
    if (colIdx < 0) return;
    const nextDir = th.getAttribute("data-sort-dir") === "asc" ? "desc" : "asc";
    table.querySelectorAll("thead th").forEach((other) => {
      if (other !== th) {
        other.removeAttribute("data-sort-dir");
        other.removeAttribute("aria-sort");
      }
    });
    th.setAttribute("data-sort-dir", nextDir);
    th.setAttribute("aria-sort", nextDir === "asc" ? "ascending" : "descending");
    const asc = nextDir === "asc";
    const rows = Array.from(tbody.rows).map((tr, idx) => ({
      tr,
      idx,
      val: (
        tr.cells[colIdx]?.getAttribute("data-sort-val") ??
        tr.cells[colIdx]?.textContent ??
        ""
      ).trim(),
    }));
    rows.sort((a, b) => compareTableCells(a.val, b.val, asc) || a.idx - b.idx);
    const frag = document.createDocumentFragment();
    for (const { tr } of rows) {
      frag.appendChild(tr);
    }
    tbody.appendChild(frag);
  });

  $$("tr[data-edge-row]").forEach((tr) => {
    if (tr instanceof HTMLElement) tr.style.cursor = "pointer";
    tr.addEventListener("click", () => {
      const id = tr.getAttribute("data-edge-row");
      if (id) openEdgeInspector(id);
    });
  });
  $$("[data-copy-target]").forEach((b) => {
    b.addEventListener("click", async () => {
      const el = $(b.getAttribute("data-copy-target") || "");
      if (!el) return;
      try {
        await copyText(el.textContent || "");
        const p = b.textContent;
        b.textContent = "✓ Copied";
        setTimeout(() => {
          b.textContent = p;
        }, 1400);
      } catch {}
    });
  });
  const cliSearchInp = $("cli-search-input");
  if (cliSearchInp instanceof HTMLInputElement) {
    bindTextFilter(cliSearchInp, () =>
      Array.from($$(".cli-line")).filter((el): el is HTMLElement => el instanceof HTMLElement),
    );
  }

  // 8. Dataset Switcher — Generic Local Config Directory Loader
  window.__hcStudio?.chrome?.initDirectoryLoader?.(meta.tab || "topology", postJson);

  // 9. Assertions Tab & Bounded-RAM Full-Fleet Streaming Scans
  window.__hcStudio?.assertions?.initAssertionsTab?.({
    snapshot: meta.snapshot || "",
    snapApi,
    postJson,
    loadJson,
    pill,
    kvGrid,
    renderJsonOrTextDetails,
  });
  window.__hcStudio?.assertions?.bindStreamingFleetScan?.({
    startBtnId: "btn-scan-fleet-health",
    cancelBtnId: "btn-cancel-health-scan",
    wrapId: "health-scan-progress",
    statusId: "health-scan-status",
    pctId: "health-scan-pct",
    barId: "health-scan-bar",
    kind: "fleet-health",
    snapshot: meta.snapshot || "",
    snapApi,
    onDone: () => {
      window.location.reload();
    },
  });
  window.__hcStudio?.assertions?.bindStreamingFleetScan?.({
    startBtnId: "btn-scan-fleet-assertions",
    cancelBtnId: "btn-cancel-assertions-scan",
    wrapId: "assertions-scan-progress",
    statusId: "assertions-scan-status",
    pctId: "assertions-scan-pct",
    barId: "assertions-scan-bar",
    kind: "assertions",
    snapshot: meta.snapshot || "",
    snapApi,
    onDone: () => {
      window.location.reload();
    },
  });

  // 9b. Question Workbench — Fleet Model Query (neutral_query) & Example Queries Gallery
  window.__hcStudio?.initWorkbench?.({
    snapshot: meta.snapshot || "",
    snapApi,
    postJson,
  });

  /* Diagnostics Capture Mode: browser error beacon + Diag (N) drawer + Copy Agent Prompt */
  if (meta.diagEnabled) {
    window.__hcStudio?.chrome?.initDiagnostics?.({ snapshot: meta.snapshot || "", pill, copyText });
  }
}
